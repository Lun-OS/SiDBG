/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "mem/dma/dma.h"
#include "mem/phys/phys.h"
#include "core/uaccess.h"
#include "core/log.h"

int sidbg_wb_rw(uint64_t phys, void *kbuf, int len, int is_write)
{
    uint64_t va;

    if (!phys || len <= 0)
        return -1;
    if (!sidbg_phys_is_safe_ram(phys))
        return -1;

    va = sidbg_phys_to_va(phys);
    if (!va) {
        kpm_dbg("wb: no linear va phys=%llx\n", (unsigned long long)phys);
        return -1;
    }

    if (is_write) {
        int done = sidbg_copy_to_kn((void *)va, kbuf, (unsigned long)len) == 0;

        if (!done) {
            uint8_t *d = (uint8_t *)va;
            const uint8_t *s = (const uint8_t *)kbuf;
            int i;

            for (i = 0; i < len; i++)
                d[i] = s[i];
            done = 1;
        }
        if (!done)
            return -1;
    } else {
        if (sidbg_copy_from_kn(kbuf, (const void *)va, (unsigned long)len)) {
            kpm_dbg("wb: read failed va=%llx len=%d\n",
                    (unsigned long long)va, len);
            return -1;
        }
    }

    sidbg_phys_civac(phys, (uint64_t)len);
    return len;
}
