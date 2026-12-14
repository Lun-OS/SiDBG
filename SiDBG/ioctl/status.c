/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "ioctl/dispatch.h"
#include "core/state.h"
#include "core/uaccess.h"
#include "core/defs/errno.h"

long sidbg_ioc_status(unsigned long arg)
{
    uint64_t state = sidbg_state_get();

    if (!arg)
        return (long)state;
    if (sidbg_copy_to_user((void __user *)arg, &state, sizeof(state)))
        return -SIDBG_EFAULT;
    return 0;
}
