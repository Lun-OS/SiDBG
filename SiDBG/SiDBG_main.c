/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kpmodule.h>

#include "core/log.h"
#include "core/defs/errno.h"
#include "prctl/prctl.h"

static long sidbg_init(const char *args, const char *event, void *reserved)
{
    long ret;

    (void)args;
    (void)event;
    (void)reserved;

    kpm_log_init();
    ret = kpm_prctl_init();
    if (ret < 0) {
        kpm_dbg("init failed: %ld\n", ret);
        return ret;
    }
    return 0;
}

static long sidbg_ctl0(const char *ctl_args, char *__user out_msg, int outlen)
{
    (void)ctl_args;
    (void)out_msg;
    (void)outlen;
    return -KPM_E_DISABLED;
}

static long sidbg_ctl1(void *a1, void *a2, void *a3)
{
    (void)a1;
    (void)a2;
    (void)a3;
    return -KPM_E_DISABLED;
}

static long sidbg_exit(void *reserved)
{
    (void)reserved;
    kpm_prctl_exit();
    kpm_dbg("exit\n");
    return 0;
}

KPM_INIT(sidbg_init);
KPM_CTL0(sidbg_ctl0);
KPM_CTL1(sidbg_ctl1);
KPM_EXIT(sidbg_exit);
