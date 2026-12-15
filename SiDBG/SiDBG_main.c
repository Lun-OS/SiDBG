/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kpmodule.h>

#include "core/channel.h"
#include "core/ksyms.h"
#include "core/log.h"
#include "core/state.h"
#include "core/defs/errno.h"
#include "core/defs/state.h"
#include "mem/dma/dma.h"
#include "mem/text/text.h"
#include "bp/bp.h"
#include "reboot/reboot.h"

static long sidbg_init(const char *args, const char *event, void *reserved)
{
    long ret;

    (void)args;
    (void)event;
    (void)reserved;

    kpm_log_init();

    ret = sidbg_ksyms_init();
    if (ret < 0) {
        kpm_err("ksyms init failed: %ld\n", ret);
        return ret;
    }

    ret = sidbg_channel_init();
    if (ret < 0) {
        kpm_err("channel init failed: %ld\n", ret);
        return ret;
    }

    ret = sidbg_reboot_init();
    if (ret < 0) {
        kpm_err("reboot init failed: %ld\n", ret);
        sidbg_channel_off();
        return ret;
    }

    ret = sidbg_mem_init();
    if (ret < 0)
        kpm_err("mem init failed: %ld\n", ret);
    else
        sidbg_state_set(SIDBG_STATE_MEM_DMA_OK);

    ret = sidbg_bp_init();
    if (ret < 0)
        kpm_err("bp init failed: %ld\n", ret);

    sidbg_state_set(SIDBG_STATE_CHANNEL_ON);
    kpm_info("channel up\n");
    return 0;
}

static long sidbg_ctl0(const char *ctl_args, char *__user out_msg, int outlen)
{
    (void)ctl_args;
    (void)out_msg;
    (void)outlen;
    return -SIDBG_ENOSYS;
}

static long sidbg_ctl1(void *a1, void *a2, void *a3)
{
    (void)a1;
    (void)a2;
    (void)a3;
    return -SIDBG_ENOSYS;
}

static long sidbg_exit(void *reserved)
{
    (void)reserved;
    sidbg_state_clear(SIDBG_STATE_CHANNEL_ON);
    sidbg_state_clear(SIDBG_STATE_MEM_DMA_OK);
    sidbg_bp_exit();
    sidbg_text_exit();
    sidbg_reboot_exit();
    sidbg_channel_off();
    kpm_info("channel down\n");
    return 0;
}

KPM_INIT(sidbg_init);
KPM_CTL0(sidbg_ctl0);
KPM_CTL1(sidbg_ctl1);
KPM_EXIT(sidbg_exit);
