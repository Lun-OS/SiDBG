/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "mem/phys/phys.h"
#include "core/uaccess.h"

void sidbg_phys_civac(uint64_t phys, uint64_t size)
{
    uint64_t va;
    uint64_t end;
    uint64_t a;

    if (!phys || !size)
        return;
    if (!sidbg_phys_is_safe_ram(phys))
        return;

    va = sidbg_phys_to_va(phys);
    if (!va)
        return;

    /* dc has no fault fallback; require a readable linear VA first. */
    {
        uint64_t probe = 0;

        if (sidbg_copy_from_kn(&probe, (const void *)va, 8))
            return;
    }

    end = va + size;
    for (a = va & ~63ULL; a < end; a += 64)
        asm volatile("dc civac, %0" : : "r"(a) : "memory");
    asm volatile("dsb ish" : : : "memory");
}
