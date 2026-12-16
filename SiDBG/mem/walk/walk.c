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

/* ARM64_HW_PGTABLE_LEVEL_SHIFT: PGDIR_SHIFT = (ps - 3) * levels + 3. */
int sidbg_pgdir_shift(int va_bits, uint32_t ps)
{
    int levels;

    if (ps != 12 && ps != 14 && ps != 16)
        return 0;
    if (va_bits < 32 || va_bits > 52)
        return 0;
    levels = (va_bits - 4) / (int)(ps - 3);
    if (levels < 1 || levels > 5)
        return 0;
    return (int)(ps - 3) * levels + 3;
}

static int walk_leaf(uint64_t pgd_va, uint64_t vaddr, int va_bits, uint32_t ps,
                     uint64_t *entry, uint32_t *bits, uint32_t *level)
{
    uint64_t table = pgd_va;
    uint64_t e;
    uint64_t idx_mask;
    int shift;

    if (!pgd_va || !entry || !bits || !level || !ps)
        return -1;
    shift = sidbg_pgdir_shift(va_bits, ps);
    if (!shift || shift >= va_bits || va_bits - shift > 16)
        return -1;
    /* The root table holds PTRS_PER_PGD entries; lower levels hold 512. */
    idx_mask = (1ULL << (va_bits - shift)) - 1;
    *entry = 0;
    *bits = ps;
    *level = 0;

    for (;;) {
        uint64_t idx = (vaddr >> shift) & idx_mask;

        if (read_u64(table + idx * 8, &e) < 0)
            return -1;
        if (!(e & 1)) {
            *entry = e;
            *bits = (uint32_t)shift;
            *level = 0;
            return 0;
        }
        if (shift == (int)ps) {
            *entry = e;
            *bits = ps;
            *level = 2;
            return 0;
        }
        if ((e & 3) == 1) {
            *entry = e;
            *bits = (uint32_t)shift;
            *level = 1;
            return 0;
        }
        {
            uint64_t next = e & SIDBG_PTE_ADDR_MASK & ~0xfffULL;

            table = sidbg_phys_to_va(next);
            if (!table)
                return -1;
        }
        shift -= 9;
        idx_mask = SIDBG_INDEX_MASK;
    }
}

static int walk_to_phys(uint64_t pgd_va, uint64_t vaddr, int va_bits, uint32_t ps,
                        uint64_t *out_phys)
{
    uint64_t e;
    uint32_t bits;
    uint32_t level;

    if (!out_phys)
        return -1;
    if (walk_leaf(pgd_va, vaddr, va_bits, ps, &e, &bits, &level) < 0)
        return -1;
    if (!level)
        return -1;
    *out_phys = (e & SIDBG_PTE_ADDR_MASK & ~((1ULL << bits) - 1)) |
                (vaddr & ((1ULL << bits) - 1));
    return 0;
}

int sidbg_walk(uint64_t pgd_va, uint64_t vaddr, uint64_t *out_phys)
{
    return walk_to_phys(pgd_va, vaddr, sidbg_user_va_bits(),
                        sidbg_user_page_shift(), out_phys);
}

int sidbg_walk_kernel(uint64_t vaddr, uint64_t *out_phys)
{
    uint64_t ttbr1;
    uint64_t root;

    asm volatile("mrs %0, ttbr1_el1" : "=r"(ttbr1));
    root = sidbg_phys_to_va(ttbr1 & SIDBG_TTBR_BADDR);
    if (!root)
        return -1;
    return walk_to_phys(root, vaddr, sidbg_kernel_va_bits(),
                        sidbg_kernel_page_shift(), out_phys);
}

int sidbg_walk_entry(uint64_t pgd_va, uint64_t vaddr, uint64_t *entry,
                     uint32_t *bits, uint32_t *level)
{
    return walk_leaf(pgd_va, vaddr, sidbg_user_va_bits(),
                     sidbg_user_page_shift(), entry, bits, level);
}

int sidbg_walk_entry_kernel(uint64_t vaddr, uint64_t *entry,
                            uint32_t *bits, uint32_t *level)
{
    uint64_t ttbr1;
    uint64_t root;

    asm volatile("mrs %0, ttbr1_el1" : "=r"(ttbr1));
    root = sidbg_phys_to_va(ttbr1 & SIDBG_TTBR_BADDR);
    if (!root)
        return -1;
    return walk_leaf(root, vaddr, sidbg_kernel_va_bits(),
                     sidbg_kernel_page_shift(), entry, bits, level);
}
