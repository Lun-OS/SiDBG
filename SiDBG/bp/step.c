/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <hook.h>

#include "core/api/uapi.h"
#include "core/log.h"
#include "core/defs/errno.h"
#include "core/ksyms.h"
#include "bp/trace.h"

/* Two report paths, selected at probe mount time:
 * - die chain (4.19: register_step_hook, 5.10-6.12: register_user_step_hook)
 * - full replacement of do_el0_softstep (6.13+, where the hook API is gone)
 * Both record 34 registers per step of a target task and swallow the
 * exception; every other task is passed through untouched. */

struct step_hook_k {
    void *node[2];            /* list_head */
    int (*fn)(void *regs, uint64_t esr);
};

static void *g_softstep_backup;
static uint32_t g_probe_mode;    /* 1 = die chain, 2 = replace */
static uint32_t g_step_hooked;

static void *trace_current(void)
{
    uint64_t cur;

    asm volatile("mrs %0, sp_el0" : "=r"(cur));
    return (void *)(uintptr_t)cur;
}

static void step_snapshot(void *regs, uint64_t esr,
                          struct sidbg_trace_step *e)
{
    uint64_t *r = regs;
    uint32_t i;

    e->esr = esr;
    for (i = 0; i < 31; i++)
        e->regs.regs[i] = r[i];
    e->regs.sp = r[31];
    e->regs.pc = r[32];
    e->regs.pstate = r[33];
}

static int step_hook_fn(void *regs, uint64_t esr)
{
    struct trace_target *t = trace_step_find(trace_current());
    struct sidbg_trace_step e;
    uint64_t *r = regs;

    if (t) {
        if (t->stopping) {
            r[33] &= ~(uint64_t)DBG_SPSR_SS;
            trace_step_stop_complete(t->task);
            return DBG_HOOK_HANDLED;
        }
        step_snapshot(regs, esr, &e);
        trace_step_push(&e);
        return DBG_HOOK_HANDLED;
    }
    return DBG_HOOK_ERROR;
}

static struct step_hook_k g_step_hook = {
    .fn = step_hook_fn,
};

/* 6.13+ replacement for do_el0_softstep(esr, regs). */
static void softstep_replace(uint64_t esr, void *regs)
{
    struct trace_target *t = trace_step_find(trace_current());
    struct sidbg_trace_step e;
    uint64_t *r = regs;
    void (*orig)(uint64_t, void *) = g_softstep_backup;

    if (t) {
        if (t->stopping) {
            r[33] &= ~(uint64_t)DBG_SPSR_SS;
            trace_step_stop_complete(t->task);
            return;
        }
        step_snapshot(regs, esr, &e);
        trace_step_push(&e);
        return;
    }
    orig(esr, regs);
}

int trace_step_probe_on(void)
{
    if (g_step_hooked)
        return 0;
    if (kf_step_hook_register) {
        g_probe_mode = 1;
        kf_step_hook_register(&g_step_hook);
        g_step_hooked = 1;
        return 0;
    }
    if (kf_do_el0_softstep) {
        g_probe_mode = 2;
        if (hook(kf_do_el0_softstep, softstep_replace,
                 &g_softstep_backup) != 0)
            return -SIDBG_ENODEV;
        g_step_hooked = 1;
        return 0;
    }
    return -SIDBG_ENODEV;
}

void trace_step_probe_off(void)
{
    if (!g_step_hooked)
        return;
    if (g_probe_mode == 1)
        kf_step_hook_unregister(&g_step_hook);
    else
        unhook(kf_do_el0_softstep);
    g_probe_mode = 0;
    g_step_hooked = 0;
}
