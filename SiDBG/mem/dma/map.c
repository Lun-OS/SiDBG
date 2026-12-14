/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <linux/vmalloc.h>

#include "mem/dma/dma.h"
#include "mem/phys/phys.h"
#include "core/log.h"
#include "core/uaccess.h"

#define SIDBG_BATCH_PAGES 32

/* Device memory rejects unaligned access; NC accepts byte access. */
static void map_copy(void *dev, void *buf, int n, int is_write, int aligned)
{
    uint8_t *d = (uint8_t *)dev;
    uint8_t *b = (uint8_t *)buf;
    int i = 0;
    int pre = 0;
    int k;

    if (aligned) {
        uint64_t addr = (uint64_t)dev;

        pre = (int)((addr & 7) ? (8 - (addr & 7)) : 0);
        if (pre > n)
            pre = n;
    }

    for (i = 0; i < pre; i++) {
        if (is_write)
            d[i] = b[i];
        else
            b[i] = d[i];
    }
    i = pre;

    while (aligned && n - i >= 8) {
        uint64_t v = 0;

        if (is_write) {
            for (k = 0; k < 8; k++)
                v |= (uint64_t)b[i + k] << (k * 8);
            *(volatile uint64_t *)(d + i) = v;
        } else {
            v = *(volatile uint64_t *)(d + i);
            for (k = 0; k < 8; k++)
                b[i + k] = (uint8_t)(v >> (k * 8));
        }
        i += 8;
    }

    while (i < n) {
        if (is_write)
            d[i] = b[i];
        else
            b[i] = d[i];
        i++;
    }
}

/*
 * The vmemmap base alone does not pin struct page size: every entry of the
 * array looks alike. Compare one mapped page against its linear alias and
 * keep the size that reproduces the same eight bytes.
 */
static int g_verified;

static int struct_page_plausible(uint64_t phys, uint32_t sps)
{
    uint64_t page = (uint64_t)sidbg_phys_page(phys);
    uint64_t flags = 0;
    uint32_t bits = 0;
    int i;

    (void)sps;
    if (!page)
        return 0;
    if (sidbg_copy_from_kn(&flags, (const void *)page, 8))
        return 0;
    if (!flags || flags == ~0ULL)
        return 0;
    for (i = 0; i < 64; i++)
        bits += (uint32_t)((flags >> i) & 1);
    return bits <= 12;
}

static int verify_sps(uint64_t phys, uint32_t *out)
{
    static const uint32_t cands[] = { 64, 56, 72, 80, 88, 96 };
    uint64_t expect = 0;
    uint64_t prot;
    uint32_t keep = sidbg_phys_sps();
    int i;

    if (sidbg_wb_rw(phys, &expect, 8, 0) != 8)
        return -1;
    prot = sidbg_phys_prot(SIDBG_MAIR_DEV);
    if (!prot || !kfunc(vmap) || !kfunc(vunmap))
        return -1;

    for (i = 0; i < (int)(sizeof(cands) / sizeof(cands[0])); i++) {
        struct page *page;
        uint64_t got = 0;
        void *map;

        sidbg_phys_sps_set(cands[i]);
        if (!struct_page_plausible(phys, cands[i]))
            continue;
        page = (struct page *)sidbg_phys_page(phys);
        map = vmap(&page, 1, VM_MAP, (pgprot_t)prot);
        if (!map)
            continue;
        got = *(volatile uint64_t *)map;
        vunmap(map);
        if (got != expect)
            continue;
        *out = cands[i];
        kpm_info("vmemmap verified sps=%u\n", cands[i]);
        return 0;
    }

    sidbg_phys_sps_set(keep);
    kpm_warn("vmemmap verify failed phys=%llx\n", (unsigned long long)phys);
    return -1;
}

int sidbg_map_rw(uint64_t phys, void *kbuf, int len, int is_write, uint8_t attr)
{
    uint32_t ps = sidbg_phys_page_shift();
    uint64_t psz = 1ULL << ps;
    uint64_t prot = sidbg_phys_prot(attr);
    uint64_t cur = phys;
    int total = 0;
    int aligned = (attr == SIDBG_MAIR_DEV);

    if (!prot || len <= 0 || !phys)
        return -2;
    if (!kfunc(vmap) || !kfunc(vunmap))
        return -2;

    if (!g_verified) {
        uint32_t sps = 0;

        if (verify_sps(phys, &sps) < 0)
            return -2;
        sidbg_phys_sps_set(sps);
        g_verified = 1;
    }

    while (total < len) {
        struct page *pages[SIDBG_BATCH_PAGES];
        int npages = 0;
        int batch = 0;
        int want = len - total;
        uint64_t p = cur;
        uint64_t off;
        void *map;

        while (npages < SIDBG_BATCH_PAGES && batch < want) {
            uint64_t avail = psz - (p & (psz - 1));
            int take = want - batch;

            if ((uint64_t)take > avail)
                take = (int)avail;
            if (!sidbg_phys_is_safe_ram(p))
                return total ? total : -1;

            pages[npages] = (struct page *)sidbg_phys_page(p);
            if (!pages[npages])
                return total ? total : -1;
            npages++;
            batch += take;
            p += (uint64_t)take;
        }
        if (!npages || batch <= 0)
            break;

        off = cur & (psz - 1);
        map = vmap(pages, (unsigned int)npages, VM_MAP, (pgprot_t)prot);
        if (!map && npages > 1) {
            npages = 1;
            batch = (int)(psz - off);
            if (batch > want)
                batch = want;
            map = vmap(pages, 1, VM_MAP, (pgprot_t)prot);
        }
        if (!map)
            return total ? total : -1;

        if (is_write)
            sidbg_phys_civac(cur, (uint64_t)batch);

        map_copy((uint8_t *)map + off, (uint8_t *)kbuf + total, batch, is_write, aligned);

        vunmap(map);

        if (is_write)
            sidbg_phys_civac(cur, (uint64_t)batch);

        total += batch;
        cur += (uint64_t)batch;
    }

    return total ? total : -1;
}
