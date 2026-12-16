/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "ioctl/dispatch.h"
#include "core/api/uapi.h"
#include "bp/bp.h"
#include "bp/halt.h"

/* Command number range 21-31 is the bp/trap family. The encoded cmd value
 * is not monotonic in nr because size varies within the family. */
long sidbg_ioctl_dispatch(unsigned int cmd, unsigned long arg)
{
    unsigned int nr = cmd & 0xffu;

    if (cmd == SIDBG_IOC_STATUS)
        return sidbg_ioc_status(arg);
    if (cmd == SIDBG_IOC_PTE_READ)
        return sidbg_ioc_pte(arg);
    if (nr >= 21 && nr <= 36)
        return sidbg_ioc_bp(cmd, arg);

    return sidbg_ioc_mem(cmd, arg);
}
