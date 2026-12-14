/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <asm/ptrace.h>

#include "reboot/reboot.h"
#include "core/channel.h"
#include "core/inflight.h"
#include "core/log.h"
#include "core/api/uapi.h"
#include "core/defs/errno.h"

#define SIDBG_REBOOT_NR  142

#define SIDBG_MODE_NONE   0
#define SIDBG_MODE_DIRECT 1
#define SIDBG_MODE_CHAIN  2

typedef long (*reboot_regs_fn)(const struct pt_regs *regs);
typedef long (*reboot_raw_fn)(unsigned int magic1, unsigned int magic2,
                              unsigned int cmd, void __user *arg);

extern uintptr_t *sys_call_table;

static uintptr_t g_slot;
static uintptr_t g_origin;
static int g_mode;

/* Returns 1 when the call belongs to the channel; ret holds its result. */
static int reboot_take(uint64_t magic1, uint64_t magic2, void __user *uarg, long *ret)
{
    if ((uint32_t)magic1 != SIDBG_BOOT_MAGIC1 || (uint32_t)magic2 != SIDBG_BOOT_MAGIC2)
        return 0;
    *ret = sidbg_channel_open(uarg);
    return 1;
}

static long reboot_regs_entry(const struct pt_regs *regs)
{
    long ret;

    sidbg_inflight_inc();
    if (reboot_take(regs->regs[0], regs->regs[1], (void __user *)regs->regs[3], &ret)) {
        sidbg_inflight_dec();
        return ret;
    }
    sidbg_inflight_dec();
    return ((reboot_regs_fn)g_origin)(regs);
}

static long reboot_raw_entry(unsigned int magic1, unsigned int magic2,
                             unsigned int cmd, void __user *arg)
{
    long ret;

    sidbg_inflight_inc();
    if (reboot_take(magic1, magic2, arg, &ret)) {
        sidbg_inflight_dec();
        return ret;
    }
    sidbg_inflight_dec();
    return ((reboot_raw_fn)g_origin)(magic1, magic2, cmd, arg);
}

/* Chain fallback, argno 1: the table entry receives pt_regs. */
static void reboot_regs_before(hook_fargs4_t *fa, void *udata)
{
    const struct pt_regs *regs = (const struct pt_regs *)fa->arg0;
    long ret;

    (void)udata;
    sidbg_inflight_inc();
    if (reboot_take(regs->regs[0], regs->regs[1], (void __user *)regs->regs[3], &ret)) {
        fa->ret = (uint64_t)ret;
        fa->skip_origin = 1;
    }
    sidbg_inflight_dec();
}

/* Chain fallback, argno 4: the table entry receives four raw arguments. */
static void reboot_raw_before(hook_fargs4_t *fa, void *udata)
{
    long ret;

    (void)udata;
    sidbg_inflight_inc();
    if (reboot_take(fa->arg0, fa->arg1, (void __user *)fa->arg3, &ret)) {
        fa->ret = (uint64_t)ret;
        fa->skip_origin = 1;
    }
    sidbg_inflight_dec();
}

static void *reboot_before_fn(void)
{
    return has_syscall_wrapper ? (void *)reboot_regs_before : (void *)reboot_raw_before;
}

long sidbg_reboot_init(void)
{
    hook_err_t err;
    void *entry;
    int argno;

    if (g_slot)
        return -SIDBG_EBUSY;
    if (!sys_call_table) {
        kpm_err("sys_call_table unavailable\n");
        return -SIDBG_ENODEV;
    }

    g_slot = (uintptr_t)&sys_call_table[SIDBG_REBOOT_NR];
    if (has_syscall_wrapper) {
        entry = (void *)reboot_regs_entry;
        argno = 1;
    } else {
        entry = (void *)reboot_raw_entry;
        argno = 4;
    }

    fp_hook(g_slot, entry, (void **)&g_origin);
    if (sys_call_table[SIDBG_REBOOT_NR] == (uintptr_t)entry) {
        g_mode = SIDBG_MODE_DIRECT;
        return 0;
    }

    kpm_warn("table write rejected, retry through chain\n");
    if (g_origin)
        fp_unhook(g_slot, (void *)g_origin);

    err = fp_hook_wrap(g_slot, argno, reboot_before_fn(), 0, 0);
    if (err != HOOK_NO_ERR) {
        kpm_err("reboot hook failed: %d\n", (int)err);
        g_slot = 0;
        return -SIDBG_ENODEV;
    }

    g_mode = SIDBG_MODE_CHAIN;
    return 0;
}

void sidbg_reboot_exit(void)
{
    if (!g_slot)
        return;

    if (g_mode == SIDBG_MODE_DIRECT) {
        if (g_origin)
            fp_unhook(g_slot, (void *)g_origin);
    } else {
        fp_hook_unwrap(g_slot, reboot_before_fn(), 0);
    }

    g_mode = SIDBG_MODE_NONE;
    g_slot = 0;
    sidbg_inflight_drain();
}
