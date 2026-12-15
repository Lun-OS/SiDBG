/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kallsyms.h>

#include "mem/phys/phys.h"
#include "mem/walk/walk.h"
#include "core/uaccess.h"
#include "core/log.h"
#include "core/defs/errno.h"

#define SIDBG_PHYS_MAX     0x4000000000ULL
#define SIDBG_SIZE_2M      0x200000ULL
#define SIDBG_SIZE_1G      0x40000000ULL

#define SIDBG_FAMILY_4X    0
#define SIDBG_FAMILY_510   1
#define SIDBG_FAMILY_OTHER 2

/* Exported by KernelPatch: major << 16 | minor << 8 | patch. */
extern uint32_t kver;

static int64_t g_memstart;
static uint64_t g_page_offset;
static uint64_t g_vmemmap;
static uint32_t g_page_shift;
static uint32_t g_sps_size;
static int g_po_known;
static int g_upper_half;
static int g_vmem_ok;
static uint64_t g_mair;
static uint64_t g_kernel_pa;
static int g_lpa2;
static int g_family;
static int g_po_src;
static int g_major;
static int g_minor;

static int ver_ge(int major, int minor)
{
    return g_major > major || (g_major == major && g_minor >= minor);
}

static uint64_t read_mair(void)
{
    uint64_t v;

    asm volatile("mrs %0, mair_el1" : "=r"(v));
    return v;
}

static int mair_index(uint64_t mair, uint8_t attr)
{
    int i;

    for (i = 0; i < 8; i++) {
        if ((uint8_t)((mair >> (i * 8)) & 0xff) == attr)
            return i;
    }
    return -1;
}

/*
 * Attribute positions identify the layout generation: nGnRnE at index 0 is
 * 4.19/5.4, Normal at index 0 with NC at index 2 is 5.10 and later.
 */
static int family_of(uint64_t mair)
{
    int dev = mair_index(mair, 0x00);
    int nc = mair_index(mair, 0x44);

    if (dev == 0 && nc == 3)
        return SIDBG_FAMILY_4X;
    if (nc == 2 && dev >= 3)
        return SIDBG_FAMILY_510;
    return SIDBG_FAMILY_OTHER;
}

static int read_ok(uint64_t va)
{
    uint64_t v = 0;

    return sidbg_copy_from_kn(&v, (const void *)va, 8) == 0;
}

static int sym_u64(const char *name, uint64_t *out)
{
    uint64_t addr = kallsyms_lookup_name(name);
    uint64_t val = 0;

    if (!addr)
        return 0;
    if (sidbg_copy_from_kn(&val, (const void *)addr, 8))
        return 0;
    *out = val;
    return 1;
}

static uint32_t ceil_log2(uint32_t v)
{
    uint32_t s = 0;

    while ((1U << s) < v)
        s++;
    return s;
}

/* Linear address of a known image byte must carry the same eight bytes. */
static int text_match(uint64_t po, int64_t ms, uint64_t text_va, uint64_t text_pa)
{
    uint64_t expect = 0;
    uint64_t got = 0;
    uint64_t va;

    if (!text_va || !text_pa)
        return 0;
    if (sidbg_copy_from_kn(&expect, (const void *)text_va, 8))
        return 0;
    va = (uint64_t)((int64_t)text_pa - ms) + po;
    if (sidbg_copy_from_kn(&got, (const void *)va, 8))
        return 0;
    return got == expect;
}

static int po_matches(uint64_t po, uint64_t text_va, uint64_t kernel_pa)
{
    if (!kernel_pa || (int64_t)kernel_pa < g_memstart)
        return 0;
    return text_match(po, g_memstart, text_va, kernel_pa);
}

/*
 * The symbol value and the mapping base are not independent: a device whose
 * linear map starts at physical zero reports a memstart that shifts every
 * lookup. Calibrate both against known image bytes instead of trusting either.
 */
static int calibrate_base(int va_bits, uint64_t text_va, uint64_t text_pa)
{
    int64_t ms_cands[8];
    uint64_t po_new = (uint64_t)(-(int64_t)(1LL << va_bits));
    uint64_t po_old = (uint64_t)(-(int64_t)(1LL << (va_bits - 1)));
    int i;
    int n = 0;

    if (!text_va || !text_pa)
        return -1;

    /* The symbol value first: a randomized 4.19 offset is signed and sits
     * far below zero, and the linear base follows it. */
    ms_cands[n++] = g_memstart;
    ms_cands[n++] = 0x0;
    ms_cands[n++] = 0x40000000;
    ms_cands[n++] = 0x80000000;
    ms_cands[n++] = 0x100000000LL;
    ms_cands[n++] = 0x200000000LL;
    ms_cands[n++] = 0x400000000LL;
    ms_cands[n++] = 0x800000000LL;

    for (i = 0; i < n; i++) {
        if (text_match(po_new, ms_cands[i], text_va, text_pa)) {
            g_memstart = ms_cands[i];
            g_page_offset = po_new;
            g_upper_half = 0;
            g_po_src = 7;
            return 0;
        }
        if (text_match(po_old, ms_cands[i], text_va, text_pa)) {
            g_memstart = ms_cands[i];
            g_page_offset = po_old;
            g_upper_half = 1;
            g_po_src = 7;
            return 0;
        }
    }
    return -1;
}

/* Kernel image pages carry one small, identical flags word on every page. */
static int anchor_flags(uint64_t vmemmap, uint32_t ps, uint32_t sps, uint64_t kernel_pa,
                        uint64_t *out_first)
{
    uint64_t base;
    uint64_t first = 0;
    int i;

    if (!vmemmap || !kernel_pa || !ps || !sps)
        return 0;
    if ((int64_t)kernel_pa < g_memstart)
        return 0;
    if (((uint64_t)((int64_t)kernel_pa - g_memstart)) & ((1ULL << ps) - 1))
        return 0;
    /* vmemmap is VMEMMAP_START adjusted by memstart, so index on the delta. */
    base = vmemmap + ((uint64_t)((int64_t)kernel_pa - g_memstart) >> ps) * (uint64_t)sps;
    for (i = 0; i < 4; i++) {
        uint64_t flags = 0;

        if (sidbg_copy_from_kn(&flags, (const void *)(base + (uint64_t)i * sps), 8))
            return 0;
        /* High flag bits carry node/cpupid/kasan metadata whose layout is
         * version specific, so only equality and a non-trivial value hold. */
        if (!flags || flags == ~0ULL)
            return 0;
        if (i == 0)
            first = flags;
        else if (flags != first)
            return 0;
    }
    if (out_first)
        *out_first = first;
    return 1;
}

static uint64_t vmem_4x(int va_bits, uint32_t ps, uint32_t sps, uint32_t ssh, uint64_t po)
{
    (void)sps;
    return po - (1ULL << (va_bits - ps - 1 + ssh));
}

static uint64_t vmem_54(int va_bits, uint32_t ps, uint32_t sps, uint32_t ssh, uint64_t po)
{
    int vmin = va_bits > 48 ? 48 : va_bits;
    uint64_t page_end = (uint64_t)(-(int64_t)(1LL << (vmin - 1)));
    uint64_t size = (page_end - po) >> (ps - ssh);

    (void)sps;
    return (uint64_t)(-(int64_t)size) - SIDBG_SIZE_2M;
}

static uint64_t vmem_515(int va_bits, uint32_t ps, uint32_t sps, uint32_t ssh, uint64_t po)
{
    (void)ps;
    (void)sps;
    (void)po;
    return (uint64_t)(-(int64_t)(1ULL << (va_bits - (ps - ssh))));
}

static uint64_t vmem_612(int va_bits, uint32_t ps, uint32_t sps, uint32_t ssh, uint64_t po)
{
    uint64_t size = ((1ULL << (va_bits - 1)) >> ps) * (uint64_t)sps;

    (void)ssh;
    (void)po;
    return (uint64_t)(-(int64_t)SIDBG_SIZE_1G) - size;
}

typedef uint64_t (*vmem_fn)(int, uint32_t, uint32_t, uint32_t, uint64_t);

/* Half-range layouts before 5.4 plus the fixed bases seen on arm64. */

static void pick_page_offset(int va_bits)
{
    uint64_t lvo = 0;
    uint64_t first;
    uint64_t second;
    uint64_t po;

    /* KernelPatch keeps the exact linear offset read from the boot preset. */
    if (sym_u64("linear_voffset", &lvo) && lvo) {
        po = (uint64_t)(g_memstart + (int64_t)lvo);
        if (read_ok(po)) {
            g_page_offset = po;
            g_upper_half = !ver_ge(5, 4);
            g_po_src = 2;
            return;
        }
    }

    /* PAGE_OFFSET follows the kernel generation and the address width. */
    if (ver_ge(5, 4)) {
        first = (uint64_t)(-(int64_t)(1LL << va_bits));
        second = (uint64_t)(-(int64_t)(1LL << (va_bits - 1)));
    } else {
        first = (uint64_t)(-(int64_t)(1LL << (va_bits - 1)));
        second = (uint64_t)(-(int64_t)(1LL << va_bits));
    }

    g_upper_half = !ver_ge(5, 4);
    g_page_offset = read_ok(first) ? first : second;
    g_po_src = read_ok(first) ? 5 : 6;
}




int sidbg_phys_init(void)
{
    static const uint32_t sps_cands[] = { 56, 64, 72, 80, 88, 96 };
    int va_bits;
    uint64_t kernel_pa = 0;
    uint64_t text_va;
    uint64_t voffset = 0;
    uint64_t first = 0;
    vmem_fn fns[3];
    int vfy;
    int k;

    sidbg_va_params_init();
    va_bits = sidbg_kernel_va_bits();
    g_page_shift = sidbg_kernel_page_shift();
    g_major = (int)((kver >> 16) & 0xff);
    g_minor = (int)((kver >> 8) & 0xff);

    if (!sym_u64("memstart_addr", (uint64_t *)&g_memstart)) {
        kpm_err("memstart_addr unavailable\n");
        return -SIDBG_ENODEV;
    }

    g_mair = read_mair();
    g_lpa2 = (int)((sidbg_tcr() >> 59) & 1);
    g_family = family_of(g_mair);

    text_va = kallsyms_lookup_name("_text");
    if (text_va && sym_u64("kimage_voffset", &voffset))
        kernel_pa = text_va - voffset;
    if (!kernel_pa) {
        /* Loader preset carries the image base, a fallback for missing symbols. */
        uint64_t kp_pa = 0;

        if (sym_u64("kernel_pa", &kp_pa) && kp_pa)
            kernel_pa = kp_pa;
    }

    {
        int64_t sym_ms = g_memstart;
        int rc = calibrate_base(va_bits, text_va, kernel_pa);

        if (rc == 0) {
            if (g_memstart != sym_ms)
                kpm_warn("memstart %llx overrides symbol %llx\n",
                        (unsigned long long)g_memstart,
                        (unsigned long long)sym_ms);
        } else {
            pick_page_offset(va_bits);
        }
    }

    /* The base itself maps physical memstart, which a randomized 4.19
     * offset keeps outside the ram; validate at the image instead. */
    {
        uint64_t probe = kernel_pa
            ? g_page_offset + (uint64_t)((int64_t)kernel_pa - g_memstart)
            : g_page_offset;

        if (!read_ok(probe)) {
            kpm_err("linear base %llx unreadable at %llx (kver=%d.%d va=%d kpa=%llx ms=%llx)\n",
                    (unsigned long long)g_page_offset, (unsigned long long)probe,
                    g_major, g_minor, va_bits, (unsigned long long)kernel_pa,
                    (unsigned long long)g_memstart);
            return -SIDBG_ENODEV;
        }
    }
    g_kernel_pa = kernel_pa;
    vfy = po_matches(g_page_offset, text_va, kernel_pa);
    g_po_known = 1;

    fns[0] = vmem_54;
    fns[1] = vmem_515;
    fns[2] = vmem_612;
    if (g_upper_half) {
        fns[0] = vmem_4x;
        fns[1] = vmem_54;
        fns[2] = vmem_612;
    }

    for (k = 0; k < 3 && !g_vmem_ok; k++) {
        int s;

        for (s = 0; s < (int)(sizeof(sps_cands) / sizeof(sps_cands[0])); s++) {
            uint32_t sps = sps_cands[s];
            uint32_t ssh = ceil_log2(sps);
            uint64_t vmem = fns[k](va_bits, g_page_shift, sps, ssh, g_page_offset);

            if (!anchor_flags(vmem, g_page_shift, sps, kernel_pa, &first))
                continue;
            g_vmemmap = vmem;
            g_sps_size = sps;
            g_vmem_ok = 1;
            break;
        }
    }

#ifdef SIDBG_LOG_DEBUG
    if (!g_vmem_ok) {
        uint64_t probe = 0;
        uint64_t tv = 0;
        uint64_t lv = 0;
        uint64_t vmem = fns[1](va_bits, g_page_shift, 64, 6, g_page_offset);
        uint64_t delta = (uint64_t)((int64_t)kernel_pa - g_memstart);
        uint64_t f[4];
        long tr = sidbg_copy_from_kn(&tv, (const void *)text_va, 8);
        long lr = sidbg_copy_from_kn(&lv, (const void *)(g_page_offset +
                          (uint64_t)((int64_t)kernel_pa - g_memstart)), 8);
        int i;

        for (i = 0; i < 4; i++)
            (void)sidbg_copy_from_kn(&f[i], (const void *)(vmem + (delta >> g_page_shift) * 64 +
                                     (uint64_t)i * 64), 8);

        kpm_dbg("anchor miss kpa=%llx vmem=%llx delta=%llx f=%llx,%llx,%llx,%llx\n",
                (unsigned long long)kernel_pa, (unsigned long long)vmem,
                (unsigned long long)delta, (unsigned long long)f[0],
                (unsigned long long)f[1], (unsigned long long)f[2],
                (unsigned long long)f[3]);
        kpm_dbg("text probe va=%llx r=%ld v=%llx lin r=%ld v=%llx\n",
                (unsigned long long)text_va, tr, (unsigned long long)tv, lr,
                (unsigned long long)lv);
        (void)probe;
    }
#endif

    kpm_info("layout kver=%d.%d src=%d vfy=%d po=%llx va=%d page=%u upper=%d kpa=%llx ms=%llx vmemmap=%llx struct_page=%u flags=%llx lpa2=%d\n",
            g_major, g_minor, g_po_src, vfy, (unsigned long long)g_page_offset, va_bits,
            (unsigned)g_page_shift, g_upper_half, (unsigned long long)kernel_pa,
            (unsigned long long)g_memstart, (unsigned long long)g_vmemmap,
            (unsigned)g_sps_size, (unsigned long long)first, g_lpa2);

    sidbg_phys_guard_init();
    return 0;
}

uint64_t sidbg_phys_page_offset(void)
{
    return g_page_offset;
}

uint32_t sidbg_phys_sps(void)
{
    return g_sps_size;
}

void sidbg_phys_sps_set(uint32_t sps)
{
    g_sps_size = sps;
}

uint64_t sidbg_phys_kernel_pa(void)
{
    return g_kernel_pa;
}

uint64_t sidbg_phys_memstart(void)
{
    return (uint64_t)g_memstart;
}

uint32_t sidbg_phys_page_shift(void)
{
    return g_page_shift;
}

int sidbg_phys_po_ok(void)
{
    return g_po_known;
}

int sidbg_phys_vmemmap_ok(void)
{
    return g_vmem_ok;
}

uint64_t sidbg_phys_to_va(uint64_t phys)
{
    uint64_t va;

    if (!g_po_known)
        return 0;
    if ((int64_t)phys < g_memstart)
        return 0;

    va = (uint64_t)((int64_t)phys - g_memstart) + g_page_offset;

    if (g_upper_half) {
        if (!(va & (1ULL << (sidbg_kernel_va_bits() - 1))))
            return 0;
    } else if (va < g_page_offset) {
        return 0;
    }
    return va;
}

/* KASLR kernels execute kernel symbols at the kimage alias, not the
 * linear alias; symbol addresses convert through kimage_voffset. */
uint64_t sidbg_phys_to_kimg(uint64_t phys)
{
    static uint64_t voff;

    if (!voff && !sym_u64("kimage_voffset", &voff))
        return 0;
    return phys + voff;
}

void *sidbg_phys_page(uint64_t phys)
{
    uint64_t delta;

    if (!g_vmem_ok)
        return 0;
    if (phys >= SIDBG_PHYS_MAX)
        return 0;
    if ((int64_t)phys < g_memstart)
        return 0;

    /* vmemmap is VMEMMAP_START adjusted by memstart, so index on the delta. */
    delta = (uint64_t)((int64_t)phys - g_memstart);
    return (void *)(g_vmemmap + (delta >> g_page_shift) * (uint64_t)g_sps_size);
}

int sidbg_phys_mair_index(uint8_t attr)
{
    return mair_index(g_mair, attr);
}

int sidbg_phys_lpa2(void)
{
    return g_lpa2;
}

uint64_t sidbg_phys_prot(uint8_t attr)
{
    int idx = mair_index(g_mair, attr);
    uint64_t base;

    if (idx < 0)
        return 0;
    /* page | AF | PXN | UXN. LPA2 keeps bit[9:8] for the physical address. */
    base = g_lpa2 ? 0x0060000000000403ULL : 0x0060000000000703ULL;
    return base | ((uint64_t)idx << 2);
}
