/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kallsyms.h>
#include <hotpatch.h>
#include <cache.h>
#include <linux/vmalloc.h>

#include "core/api/uapi.h"
#include "core/log.h"
#include "core/defs/errno.h"
#include "core/uaccess.h"
#include "mem/phys/phys.h"
#include "mem/walk/walk.h"
#include "mem/text/text.h"

#define SIDBG_TEXT_MAX_LEN    4096
#define SIDBG_BB_RECORDS      8

#define SIDBG_ADDR_MASK       0x0000fffffffff000ull
#define SIDBG_DESC_TABLE      3ull
#define SIDBG_PTE_VALID       1ull
#define SIDBG_PTE_RDONLY      (1ull << 7)
#define SIDBG_PTE_DBM         (1ull << 51)
#define SIDBG_PTE_CONT        (1ull << 52)
#define SIDBG_TTBR_BADDR      0x0000fffffffffffeull

/*
 * hp:  in-place word writes through the KernelPatch hotpatch primitive.
 * bb:  private shadow page, descriptor swapped under stop_machine; the
 *      original page keeps its bytes until restore.
 */
typedef struct {
    uint64_t phys;
    volatile uint64_t *entry_va;
    uint64_t old_desc;
    uint32_t block_bits;
    void *shadow_va;
} bb_rec_t;

static bb_rec_t g_rec[SIDBG_BB_RECORDS];

static int g_ready;
static int g_failed;
static int g_bb_failed;
static uint64_t g_stext_pa;
static uint64_t g_etext_pa;
static long (*kf_stop_machine)(int (*fn)(void *), void *data, const void *cpus);

/* Architecture: 4k pages group 16 entries, 16k pages 128, 64k pages 32. */
static uint32_t cont_ptes(void)
{
    uint32_t ps = sidbg_kernel_page_shift();

    if (ps == 14)
        return 128;
    if (ps == 16)
        return 32;
    return 16;
}

static int in_text(uint64_t phys)
{
    return phys >= g_stext_pa && phys < g_etext_pa;
}

/* Reads a data symbol by address; 1 on success. */
static int sym_u64(const char *name, uint64_t *out)
{
    uint64_t addr = kallsyms_lookup_name(name);

    if (!addr || sidbg_copy_from_kn(out, (const void *)addr, 8))
        return 0;
    return 1;
}

static int guard_ready(void)
{
    uint64_t stext;
    uint64_t etext;
    uint64_t voff;

    if (g_ready)
        return 0;
    if (g_failed)
        return -1;

    stext = kallsyms_lookup_name("_stext");
    etext = kallsyms_lookup_name("_etext");
    if (!stext || !etext ||
        !sym_u64("kimage_voffset", &voff) || !voff) {
        kpm_err("text guard unresolved stext=%llx etext=%llx\n",
                (unsigned long long)stext, (unsigned long long)etext);
        g_failed = 1;
        return -1;
    }
    g_stext_pa = stext - voff;
    g_etext_pa = etext - voff;
    kpm_dbg("text range [%llx, %llx)\n",
             (unsigned long long)g_stext_pa, (unsigned long long)g_etext_pa);
    g_ready = 1;
    return 0;
}

/*
 * Only stop_machine is required up front; the root table is read from
 * TTBR1_EL1 at walk time and needs no symbol.
 */
static int bb_ready(void)
{
    if (g_bb_failed)
        return -1;

    if (!kf_stop_machine) {
        kf_stop_machine =
            (long (*)(int (*)(void *), void *, const void *))
                kallsyms_lookup_name("stop_machine");
        if (!kf_stop_machine) {
            kpm_err("text bb unavailable: stop_machine missing\n");
            g_bb_failed = 1;
            return -1;
        }
    }
    return 0;
}

static void tlbi_range(uint64_t va, uint32_t pages)
{
    uint32_t ps = sidbg_kernel_page_shift();
    uint64_t i;

    /* The TLBI argument carries the page number of the granule. */
    asm volatile("dsb ishst");
    for (i = 0; i < pages; i++)
        asm volatile("tlbi vaale1is, %0" :: "r"((va + ((uint64_t)i << ps)) >> ps));
    asm volatile("dsb ish");
    asm volatile("isb");
}

/*
 * Walks the kernel page tables and reports the leaf entry location, its
 * descriptor and the block size exponent. Table pages are reached through
 * the calibrated linear map.
 */
static int kern_walk(uint64_t va, uint64_t *entry_va, uint64_t *desc,
                     uint32_t *block_bits)
{
    uint32_t ps = sidbg_kernel_page_shift();
    int va_bits = sidbg_kernel_va_bits();
    int shift = sidbg_pgdir_shift(va_bits, ps);
    uint64_t idx_mask;
    uint64_t ttbr1 = 0;
    uint64_t tbl_va;
    uint64_t e_va = 0;
    uint64_t d = 0;

    if (!shift || shift >= va_bits || va_bits - shift > 16)
        return -1;
    idx_mask = (1ULL << (va_bits - shift)) - 1;

    asm volatile("mrs %0, ttbr1_el1" : "=r"(ttbr1));
    tbl_va = sidbg_phys_to_va(ttbr1 & SIDBG_TTBR_BADDR);
    if (!tbl_va || !ps || !sidbg_phys_po_ok()) {
        kpm_warn("kern walk root ttbr=%llx tbl=%llx po_ok=%d\n",
                 (unsigned long long)ttbr1, (unsigned long long)tbl_va,
                 sidbg_phys_po_ok());
        return -1;
    }

    for (;;) {
        uint64_t idx = (va >> shift) & idx_mask;

        e_va = tbl_va + idx * 8;
        if (sidbg_copy_from_kn(&d, (const void *)e_va, 8)) {
            kpm_warn("kern walk read fail va=%llx shift=%u\n",
                     (unsigned long long)e_va, (unsigned)shift);
            return -1;
        }
        if (!(d & SIDBG_PTE_VALID)) {
            kpm_warn("kern walk invalid entry va=%llx shift=%u d=%llx\n",
                     (unsigned long long)e_va, (unsigned)shift,
                     (unsigned long long)d);
            return -1;
        }

        if (shift == (int)ps) {
            /* Level 3 leaf descriptors carry the software table bit on
             * arm64 (PTE_TYPE_PAGE is 3, pgtable-hwdef.h), so both 01
             * and 11 encode a page here. */
            *entry_va = e_va;
            *desc = d;
            *block_bits = ps;
            return 0;
        }
        if ((d & 3) == SIDBG_DESC_TABLE) {
            tbl_va = sidbg_phys_to_va(d & SIDBG_ADDR_MASK);
            if (!tbl_va) {
                kpm_warn("kern walk table unreachable pa=%llx shift=%u\n",
                         (unsigned long long)(d & SIDBG_ADDR_MASK),
                         (unsigned)shift);
                return -1;
            }
            shift -= 9;
            idx_mask = 0x1ffull;
            continue;
        }

        *entry_va = e_va;
        *desc = d;
        *block_bits = (uint32_t)shift;
        return 0;
    }
}

static uint64_t walk_phys(uint64_t va)
{
    uint64_t e_va;
    uint64_t d;
    uint32_t bits;

    uint64_t pa;

    if (kern_walk(va, &e_va, &d, &bits))
        return 0;
    pa = (d & (SIDBG_ADDR_MASK & ~((1ull << bits) - 1))) |
         (va & ((1ull << bits) - 1));
    if (!pa)
        kpm_warn("walk phys zero va=%llx entry=%llx d=%llx bits=%u\n",
                 (unsigned long long)va, (unsigned long long)e_va,
                 (unsigned long long)d, bits);
    return pa;
}

/* ---------- hotpatch path ---------- */

long sidbg_text_hp(uint64_t phys, const void *ubuf, int len)
{
    uint64_t off = phys & 3;
    uint64_t base_va;
    void **addrs;
    uint32_t *values;
    uint8_t *ub;
    uint64_t words;
    uint64_t i;
    int rc;

    if (guard_ready())
        return -SIDBG_EFAULT;
    if (!in_text(phys) || !in_text(phys + (uint64_t)len - 1)) {
        kpm_dbg("hp range phys=%llx len=%d\n",
                (unsigned long long)phys, len);
        return -SIDBG_EFAULT;
    }
    if (len <= 0 || (uint64_t)len > SIDBG_TEXT_MAX_LEN)
        return -SIDBG_EINVAL;
    base_va = sidbg_phys_to_va(phys & ~3ull);
    if (!base_va)
        return -SIDBG_ENODEV;

    ub = kf_vmalloc((uint64_t)len);
    words = (off + (uint64_t)len + 3) / 4;
    addrs = kf_vmalloc(words * 8);
    values = kf_vmalloc(words * 4);
    if (!ub || !addrs || !values) {
        if (ub) kf_vfree(ub);
        if (addrs) kf_vfree(addrs);
        if (values) kf_vfree(values);
        return -SIDBG_ENOMEM;
    }
    if (sidbg_buf_read(ub, ubuf, (unsigned long)len)) {
        kpm_dbg("hp payload copy failed\n");
        kf_vfree(ub); kf_vfree(addrs); kf_vfree(values);
        return -SIDBG_EFAULT;
    }

    for (i = 0; i < words; i++) {
        uint32_t orig = 0;
        uint32_t val = 0;
        int b;

        addrs[i] = (void *)(base_va + i * 4);
        if (sidbg_copy_from_kn(&orig, addrs[i], 4)) {
            kpm_dbg("hp orig read failed va=%llx i=%llu\n",
                    (unsigned long long)(uintptr_t)addrs[i], (unsigned long long)i);
            kf_vfree(ub); kf_vfree(addrs); kf_vfree(values);
            return -SIDBG_EFAULT;
        }
        for (b = 0; b < 4; b++) {
            /* Word byte b covers memory offset i*4+b; user bytes start at off. */
            long j = (long)(i * 4 + (uint64_t)b) - (long)off;
            uint32_t byte;

            if (j >= 0 && j < (long)len)
                byte = ub[j];
            else
                byte = (orig >> (8 * b)) & 0xff;
            val |= byte << (8 * b);
        }
        values[i] = val;
    }
    kf_vfree(ub);

    rc = hotpatch(addrs, values, (int)words);
    kpm_dbg("hp words=%llu rc=%d va=%llx\n", (unsigned long long)words, rc,
            (unsigned long long)base_va);
    kf_vfree(addrs);
    kf_vfree(values);
    if (rc < 0) {
        kpm_warn("hp write failed phys=%llx len=%d rc=%d\n",
                 (unsigned long long)phys, len, rc);
        return rc;
    }
    return len;
}

/* ---------- shadow page path ---------- */

typedef struct {
    volatile uint64_t *entry_va;
    uint64_t new_desc;
    uint64_t tlb_va;
    uint32_t tlb_pages;
    /* group_clear drops the contiguous bit on arm; group_set restores it
     * on rollback, since a group with mismatched bits maps nothing. */
    uint32_t group_clear;
    uint32_t group_set;
} bb_sm_t;

static int bb_switch_cb(void *arg)
{
    bb_sm_t *w = arg;
    uint32_t cp = cont_ptes();
    volatile uint64_t *grp =
        (volatile uint64_t *)((uintptr_t)w->entry_va &
                              ~(uintptr_t)(cp * 8 - 1));
    int i;

    if (w->group_clear)
        for (i = 0; i < (int)cp; i++)
            grp[i] &= ~SIDBG_PTE_CONT;

    if (w->group_set) {
        for (i = 0; i < (int)cp; i++)
            if (&grp[i] != w->entry_va)
                grp[i] |= SIDBG_PTE_CONT;
    }

    *w->entry_va &= ~SIDBG_PTE_VALID;
    tlbi_range(w->tlb_va, w->tlb_pages);

    *w->entry_va = w->new_desc;
    tlbi_range(w->tlb_va, w->tlb_pages);
    return 0;
}

static bb_rec_t *rec_find(uint64_t page)
{
    int i;

    for (i = 0; i < SIDBG_BB_RECORDS; i++)
        if (g_rec[i].shadow_va && g_rec[i].phys == page)
            return &g_rec[i];
    return 0;
}

static bb_rec_t *rec_slot(void)
{
    int i;

    for (i = 0; i < SIDBG_BB_RECORDS; i++)
        if (!g_rec[i].shadow_va)
            return &g_rec[i];
    return 0;
}

/* Fills a split table page whose target entry points at shadow_pa. */
static void fill_split_table(void *tbl_va, uint64_t block_desc,
                             uint64_t block_phys, uint32_t block_bits,
                             uint64_t shadow_pa, uint64_t va)
{
    uint32_t ps = sidbg_kernel_page_shift();
    uint64_t attr = block_desc & ~(SIDBG_ADDR_MASK | SIDBG_PTE_CONT);
    uint64_t idx = (va & ((1ull << block_bits) - 1)) >> ps;
    uint64_t i;
    volatile uint64_t *tbl = tbl_va;

    for (i = 0; i < 512; i++) {
        uint64_t pa = block_phys + i * (1ull << ps);

        /* Leaf entries match the kernel convention with bit 1 set. */
        tbl[i] = attr | (pa & SIDBG_ADDR_MASK) |
                 SIDBG_PTE_VALID | (1ull << 1);
    }
    tbl[idx] = attr | (shadow_pa & SIDBG_ADDR_MASK) |
               SIDBG_PTE_VALID | (1ull << 1);
}

long sidbg_text_bb(uint64_t phys, const void *ubuf, int len)
{
    uint32_t ps = sidbg_kernel_page_shift();
    uint64_t page = 1ull << ps;
    uint64_t page_base = phys & ~(page - 1);
    uint64_t off = phys & (page - 1);
    uint64_t va;
    uint64_t e_va;
    uint64_t desc;
    uint32_t bbits;
    uint64_t block_phys;
    uint64_t shadow_pa;
    uint64_t new_desc;
    void *shadow_va;
    void *tbl_va = 0;
    bb_rec_t *rec;
    bb_sm_t sm;
    int rc;

    if (guard_ready())
        return -SIDBG_EFAULT;
    if (!in_text(phys) || !in_text(phys + (uint64_t)len - 1)) {
        kpm_dbg("bb range phys=%llx len=%d\n",
                (unsigned long long)phys, len);
        return -SIDBG_EFAULT;
    }
    if (len <= 0 || (uint64_t)len > SIDBG_TEXT_MAX_LEN)
        return -SIDBG_EINVAL;
    if (off + (uint64_t)len > page)
        return -SIDBG_EINVAL;
    if (!kf_vmalloc || !kf_vfree)
        return -SIDBG_ENODEV;
    if (rec_find(page_base))
        return -SIDBG_EBUSY;
    rec = rec_slot();
    if (!rec)
        return -SIDBG_ENOMEM;
    if (!sidbg_phys_po_ok())
        return -SIDBG_ENODEV;

    va = sidbg_phys_to_va(page_base);
    if (!va)
        return -SIDBG_ENODEV;
    if (bb_ready() || kern_walk(va, &e_va, &desc, &bbits)) {
        kpm_warn("bb walk failed va=%llx\n", (unsigned long long)va);
        return -SIDBG_EFAULT;
    }
    kpm_dbg("bb desc va=%llx entry=%llx d=%llx bits=%u cont=%d\n",
            (unsigned long long)va, (unsigned long long)e_va,
            (unsigned long long)desc, bbits,
            (int)((desc >> 52) & 1));
    if (bbits == 30) {
        kpm_warn("bb refuses a 1g block phys=%llx\n",
                 (unsigned long long)phys);
        return -SIDBG_ENODEV;
    }

    shadow_va = kf_vmalloc(page);
    if (!shadow_va)
        return -SIDBG_ENOMEM;
    if (sidbg_copy_from_kn(shadow_va, (const void *)va, page)) {
        kpm_warn("bb page copy failed va=%llx\n", (unsigned long long)va);
        kf_vfree(shadow_va);
        return -SIDBG_EFAULT;
    }
    if (sidbg_buf_read((char *)shadow_va + off, ubuf,
                       (unsigned long)len)) {
        kpm_warn("bb payload copy failed\n");
        kf_vfree(shadow_va);
        return -SIDBG_EFAULT;
    }
    shadow_pa = walk_phys((uint64_t)shadow_va);
    if (!shadow_pa) {
        kpm_warn("bb shadow pa unresolved va=%llx\n",
                 (unsigned long long)shadow_va);
        kf_vfree(shadow_va);
        return -SIDBG_EFAULT;
    }

    /* A level-3 descriptor that no longer points at the target page is a
     * leftover shadow from an unload without restore; the original page is
     * intact and the rollback descriptor is rebuilt from the page base.
     * Block descriptors carry the block base, so they never match here. */
    if (bbits == ps &&
        ((desc & SIDBG_ADDR_MASK) >> ps) != (page_base >> ps)) {
        desc = (desc & ~(SIDBG_ADDR_MASK | SIDBG_PTE_CONT)) |
               (page_base & SIDBG_ADDR_MASK) | SIDBG_PTE_VALID |
               (1ull << 1);
        kpm_warn("bb leftover shadow repaired phys=%llx\n",
                 (unsigned long long)page_base);
    }

    sm.entry_va = (volatile uint64_t *)e_va;
    sm.tlb_pages = 1;
    sm.group_clear = 0;

    if (bbits > ps) {
        /* Split the block into a persistent level-3 table page. */
        block_phys = desc & (SIDBG_ADDR_MASK & ~((1ull << bbits) - 1));
        tbl_va = kf_vmalloc(page);
        if (!tbl_va) {
            kf_vfree(shadow_va);
            return -SIDBG_ENOMEM;
        }
        {
            uint64_t tbl_pa = walk_phys((uint64_t)tbl_va);

            if (!tbl_pa) {
                kf_vfree(tbl_va);
                kf_vfree(shadow_va);
                return -SIDBG_EFAULT;
            }
            fill_split_table(tbl_va, desc, block_phys, bbits,
                             shadow_pa, va);
            new_desc = (tbl_pa & SIDBG_ADDR_MASK) | SIDBG_DESC_TABLE;
        }
        sm.tlb_va = va & ~((1ull << bbits) - 1);
        sm.tlb_pages = 1u << (bbits - ps);
    } else {
        new_desc = (desc & ~(SIDBG_ADDR_MASK | SIDBG_PTE_CONT)) |
                   (shadow_pa & SIDBG_ADDR_MASK) | SIDBG_PTE_VALID;
        if (desc & SIDBG_PTE_CONT) {
            sm.group_clear = 1;
            sm.tlb_va = va & ~((cont_ptes() << ps) - 1);
            sm.tlb_pages = cont_ptes();
        } else {
            sm.tlb_va = va;
        }
    }

    sm.new_desc = new_desc;
    rc = (int)kf_stop_machine(bb_switch_cb, &sm, 0);
    if (rc) {
        kf_vfree(shadow_va);
        if (tbl_va)
            kf_vfree(tbl_va);
        kpm_warn("bb switch failed phys=%llx rc=%d\n",
                 (unsigned long long)phys, rc);
        return rc;
    }
    flush_icache_all();

    rec->phys = page_base;
    rec->entry_va = sm.entry_va;
    rec->old_desc = desc;
    rec->block_bits = bbits;
    rec->shadow_va = shadow_va;
    kpm_dbg("bb armed phys=%llx shadow_pa=%llx split=%u old=%llx new=%llx\n",
            (unsigned long long)phys, (unsigned long long)shadow_pa,
            tbl_va != 0, (unsigned long long)rec->old_desc,
            (unsigned long long)new_desc);
    return len;
}

long sidbg_text_restore(uint64_t phys)
{
    uint32_t ps = sidbg_kernel_page_shift();
    uint64_t page = 1ull << ps;
    uint64_t page_base = phys & ~(page - 1);
    bb_rec_t *rec;
    bb_sm_t sm;
    int rc;

    if (guard_ready() || bb_ready())
        return -SIDBG_EFAULT;
    rec = rec_find(page_base);
    if (!rec)
        return -SIDBG_ENODEV;

    sm.entry_va = rec->entry_va;
    sm.new_desc = rec->old_desc;
    kpm_dbg("bb restore entry=%llx old=%llx bits=%u cont=%d\n",
            (unsigned long long)(uintptr_t)rec->entry_va,
            (unsigned long long)rec->old_desc, rec->block_bits,
            (int)((rec->old_desc >> 52) & 1));
    if (rec->block_bits > ps) {
        sm.tlb_va = page_base & ~((1ull << rec->block_bits) - 1);
        sm.tlb_pages = 1u << (rec->block_bits - ps);
    } else if (rec->old_desc & SIDBG_PTE_CONT) {
        sm.tlb_va = page_base & ~((cont_ptes() << ps) - 1);
        sm.tlb_pages = cont_ptes();
        sm.group_set = 1;
    } else {
        sm.tlb_va = page_base;
        sm.tlb_pages = 1;
    }
    sm.group_clear = 0;

    rc = (int)kf_stop_machine(bb_switch_cb, &sm, 0);
    if (rc) {
        kpm_warn("bb restore failed phys=%llx rc=%d\n",
                 (unsigned long long)phys, rc);
        return rc;
    }
    flush_icache_all();
    kf_vfree(rec->shadow_va);
    rec->shadow_va = 0;
    kpm_dbg("bb restored phys=%llx\n", (unsigned long long)page_base);
    (void)page_base;
    return 0;
}

/* Restores any shadow still armed; called from module exit. */
void sidbg_text_exit(void)
{
    uint32_t ps = sidbg_kernel_page_shift();
    int i;

    for (i = 0; i < SIDBG_BB_RECORDS; i++) {
        uint64_t addr;

        if (!g_rec[i].shadow_va)
            continue;
        addr = g_rec[i].old_desc & SIDBG_ADDR_MASK;
        if (g_rec[i].block_bits > ps) {
            /* A rollback block descriptor must be block aligned. */
            if (addr & ((1ull << g_rec[i].block_bits) - 1)) {
                kpm_err("bb exit skips a bad block desc phys=%llx\n",
                        (unsigned long long)g_rec[i].phys);
                continue;
            }
        } else if (addr != g_rec[i].phys) {
            /* A rollback page descriptor must name the original page. */
            kpm_err("bb exit skips a bad page desc phys=%llx\n",
                    (unsigned long long)g_rec[i].phys);
            continue;
        }
        sidbg_text_restore(g_rec[i].phys);
    }
}

/* ---------- ioctl ---------- */

long sidbg_ioc_text(unsigned int cmd, unsigned long arg)
{
    struct sidbg_phys_req req;
    long r;

    if (!arg)
        return -SIDBG_EINVAL;
    if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
        return -SIDBG_EFAULT;
    if (req.rsvd)
        return -SIDBG_EINVAL;
    if (!sidbg_pgd_offset())
        (void)sidbg_proc_calibrate(arg);

    switch (cmd) {
    case SIDBG_IOC_TEXT_WRITE_HP:
        if (req.len == 0)
            return -SIDBG_EINVAL;
        r = sidbg_text_hp(req.phys, (const void *)(uintptr_t)req.buf,
                          (int)req.len);
        break;
    case SIDBG_IOC_TEXT_WRITE_BB:
        if (req.len == 0)
            return -SIDBG_EINVAL;
        r = sidbg_text_bb(req.phys, (const void *)(uintptr_t)req.buf,
                          (int)req.len);
        break;
    case SIDBG_IOC_TEXT_RESTORE:
        r = sidbg_text_restore(req.phys);
        break;
    default:
        return -SIDBG_ENOTTY;
    }
    if (r < 0)
        kpm_dbg("text cmd=%u phys=%llx len=%u ret=%ld\n",
                cmd & 0xff, (unsigned long long)req.phys, req.len, r);
    return r;
}
