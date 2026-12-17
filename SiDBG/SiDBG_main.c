/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kpmodule.h>

#include "core/channel.h"
#include "core/extcmd.h"
#include "core/ksyms.h"
#include "core/log.h"
#include "core/modbus.h"
#include "core/state.h"
#include "core/defs/errno.h"
#include "core/defs/state.h"
#include "core/api/uapi.h"
#include "ioctl/kcmd.h"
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
    sidbg_mod_announce();
    return 0;
}

static long sidbg_ctl0(const char *ctl_args, char *__user out_msg, int outlen)
{
    (void)ctl_args;
    (void)out_msg;
    (void)outlen;
    return -SIDBG_ENOSYS;
}

static int event_name_is(const char *event, const char *want)
{
    while (*event && *event == *want) {
        event++;
        want++;
    }
    return *event == 0 && *want == 0;
}

/* sidbg_iface event: hands the kernel call entry to the asking module. */
static long sidbg_event(const char *event, const char *args, void *reserved)
{
    struct sidbg_iface_req *req;

    (void)reserved;
    if (!event || !args)
        return 0;
    if (event_name_is(event, SIDBG_MOD_EVENT))
        return sidbg_mod_event(args);
    if (!event_name_is(event, "sidbg_iface"))
        return 0;
    req = (struct sidbg_iface_req *)(void *)args;
    if (req->magic != SIDBG_IFACE_MAGIC || req->abi != SIDBG_IFACE_ABI) {
        req->status = -SIDBG_EINVAL;
        return -SIDBG_EINVAL;
    }
    req->addr = (uint64_t)(uintptr_t)sidbg_kcmd;
    req->status = 0;
    return 1;
}

static long sidbg_ctl1(void *a1, void *a2, void *a3)
{
    (void)a2;
    (void)a3;
    if ((uintptr_t)a1 != (uintptr_t)SIDBG_IFACE_MAGIC)
        return -SIDBG_ENOSYS;
    return (long)(uintptr_t)sidbg_kcmd;
}

static long sidbg_exit(void *reserved)
{
    (void)reserved;
    sidbg_mod_unload();
    sidbg_state_clear(SIDBG_STATE_CHANNEL_ON);
    sidbg_state_clear(SIDBG_STATE_MEM_DMA_OK);
    sidbg_bp_exit();
    sidbg_text_exit();
    sidbg_reboot_exit();
    sidbg_channel_off();
    sidbg_ext_clear();
    kpm_info("channel down\n");
    return 0;
}

KPM_INIT(sidbg_init);
KPM_CTL0(sidbg_ctl0);
KPM_CTL1(sidbg_ctl1);
KPM_EVENT(sidbg_event);
KPM_EXIT(sidbg_exit);
