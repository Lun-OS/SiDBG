/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "mem/walk/walk.h"
#include "mem/phys/phys.h"
#include "core/uaccess.h"

#define SIDBG_PTE_ADDR_MASK   0x0000FFFFFFFFFFFFULL
#define SIDBG_INDEX_MASK      0x1ffULL

static int read_u64(uint64_t va, uint64_t *out)
{
    return sidbg_copy_from_kn(out, (const void *)va, 8) ? -1 : 0;
}

int sidbg_walk(uint64_t pgd_va, uint64_t vaddr, uint64_t *out_phys)
{
    uint32_t ps = sidbg_user_page_shift();
    int va_bits = sidbg_user_va_bits();
    uint64_t table = pgd_va;
    uint64_t entry;
    int shift;

    if (!pgd_va || !out_phys || !ps)
        return -1;
    if (va_bits != 39 && va_bits != 48 && va_bits != 52)
        return -1;

    /* 39-bit user VA starts at the PUD level. */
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
