/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kpmodule.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>

#include "prctl.h"
#include "status.h"
#include "core/api/cmd.h"
#include "core/defs/errno.h"
#include "core/defs/state.h"
#include "core/log.h"

#define SIDBG_PRCTL_NR     167
#define SIDBG_DRAIN_MAX    100000000UL

static volatile int g_inflight;
static int g_hooked;

static void inflight_inc(void)
{
    int old;
    int newv;
    int ret;

    asm volatile(
        "1: ldaxr %w[old], %[mem]\n"
        "   add   %w[new], %w[old], #1\n"
        "   stlxr %w[ret], %w[new], %[mem]\n"
        "   cbnz  %w[ret], 1b\n"
        : [old] "=&r"(old), [new] "=&r"(newv), [ret] "=&r"(ret),
          [mem] "+Q"(g_inflight)
        :
        : "memory");
}

static void inflight_dec(void)
{
    int old;
    int newv;
    int ret;

    asm volatile(
        "1: ldaxr %w[old], %[mem]\n"
        "   sub   %w[new], %w[old], #1\n"
        "   stlxr %w[ret], %w[new], %[mem]\n"
        "   cbnz  %w[ret], 1b\n"
        : [old] "=&r"(old), [new] "=&r"(newv), [ret] "=&r"(ret),
          [mem] "+Q"(g_inflight)
        :
        : "memory");
}

static int inflight_read(void)
{
    int v;

    asm volatile("ldr %w0, %1\n"
                 "dmb ishld\n"
                 : "=r"(v)
                 : "Q"(g_inflight)
                 : "memory");
    return v;
}

/* Waits for running callbacks to leave; bounded so unload cannot hang. */
static void prctl_drain(void)
{
    unsigned long spins = 0;
    int tries;

    for (tries = 0; tries < 3; tries++) {
        while (inflight_read() != 0) {
            if (++spins > SIDBG_DRAIN_MAX) {
                kpm_dbg("drain timeout, inflight=%d\n", inflight_read());
                return;
            }
            asm volatile("yield" ::: "memory");
        }
        asm volatile("dmb ish" ::: "memory");
        if (inflight_read() == 0)
            return;
    }
}

static void prctl_before(hook_fargs5_t *fa, void *udata)
{
    uint64_t *a;
    uint32_t cmd;
    long ret;

    (void)udata;
    inflight_inc();

    a = syscall_args(fa);
    cmd = (uint32_t)a[0];
    if (current_uid() != 0 || cmd < SIDBG_CMD_MIN || cmd > SIDBG_CMD_MAX) {
        fa->skip_origin = 0;
        goto out;
    }

    ret = (cmd == SIDBG_CMD_STATUS) ? kpm_status_query()
                                    : -KPM_E_DISABLED;
    fa->ret = (uint64_t)ret;
    fa->skip_origin = 1;

out:
    inflight_dec();
}

static void prctl_after(hook_fargs5_t *fa, void *udata)
{
    (void)fa;
    (void)udata;
}

long kpm_prctl_init(void)
{
    hook_err_t err;

    if (g_hooked)
        return -KPM_E_BUSY;

    err = fp_hook_syscalln(SIDBG_PRCTL_NR, 5, prctl_before, prctl_after, 0);
    if (err != HOOK_NO_ERR) {
        kpm_dbg("prctl hook failed: %d\n", (int)err);
        return -KPM_E_DISABLED;
    }

    g_hooked = 1;
    kpm_state_set(SIDBG_STATE_PRCTL_ON);
    kpm_dbg("prctl hook on\n");
    return 0;
}

void kpm_prctl_exit(void)
{
    if (!g_hooked)
        return;

    fp_unhook_syscalln(SIDBG_PRCTL_NR, prctl_before, prctl_after);
    g_hooked = 0;
    prctl_drain();
    kpm_state_clear(SIDBG_STATE_PRCTL_ON);
    kpm_dbg("prctl hook off\n");
}

int kpm_prctl_active(void)
{
    return g_hooked;
}
