/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "mem/walk/walk.h"
#include "mem/phys/phys.h"
#include "core/uaccess.h"

#define SIDBG_PTE_ADDR_MASK   0x0000FFFFFFFFFFFFULL
#define SIDBG_INDEX_MASK      0x1ffULL
#define SIDBG_TTBR_BADDR      0x0000FFFFFFFFFFFEULL

static int read_u64(uint64_t va, uint64_t *out)
{
    return sidbg_copy_from_kn(out, (const void *)va, 8) ? -1 : 0;
}

static int walk_pgd(uint64_t pgd_va, uint64_t vaddr, uint64_t *out_phys,
                    int va_bits, uint32_t ps)
{
    uint64_t table = pgd_va;
    uint64_t entry;
    int shift;

    if (!pgd_va || !out_phys || !ps)
        return -1;
    if (va_bits != 39 && va_bits != 48 && va_bits != 52)
        return -1;

    /* 39-bit VA starts at the PUD level. */
    shift = (va_bits >= 48) ? (int)(ps + 27) : (int)(ps + 18);

    for (;;) {
        uint64_t idx = (vaddr >> shift) & SIDBG_INDEX_MASK;

        if (read_u64(table + idx * 8, &entry) < 0)
            return -1;
        if (!(entry & 1))
            return -1;

        if ((entry & 3) == 1) {
            uint64_t mask = ~((1ULL << shift) - 1);

            *out_phys = (entry & SIDBG_PTE_ADDR_MASK & mask) | (vaddr & ~mask);
            return 0;
        }

        if (shift == (int)ps) {
            uint64_t off = vaddr & ((1ULL << ps) - 1);

            *out_phys = (entry & SIDBG_PTE_ADDR_MASK & ~((1ULL << ps) - 1)) | off;
            return 0;
        }

        {
            uint64_t next = entry & SIDBG_PTE_ADDR_MASK & ~0xfffULL;

            table = sidbg_phys_to_va(next);
            if (!table)
                return -1;
        }
        shift -= 9;
    }
}

int sidbg_walk(uint64_t pgd_va, uint64_t vaddr, uint64_t *out_phys)
{
    return walk_pgd(pgd_va, vaddr, out_phys, sidbg_user_va_bits(),
                    sidbg_user_page_shift());
}

int sidbg_walk_kernel(uint64_t vaddr, uint64_t *out_phys)
{
    uint64_t ttbr1;
    uint64_t root;

    asm volatile("mrs %0, ttbr1_el1" : "=r"(ttbr1));
    root = sidbg_phys_to_va(ttbr1 & SIDBG_TTBR_BADDR);
    if (!root)
        return -1;
    return walk_pgd(root, vaddr, out_phys, sidbg_kernel_va_bits(),
                    sidbg_kernel_page_shift());
}
