/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "ioctl/dispatch.h"
#include "core/api/uapi.h"

long sidbg_ioctl_dispatch(unsigned int cmd, unsigned long arg)
{
    if (cmd == SIDBG_IOC_STATUS)
        return sidbg_ioc_status(arg);

    return sidbg_ioc_mem(cmd, arg);
}
