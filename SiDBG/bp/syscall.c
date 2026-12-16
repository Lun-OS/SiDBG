/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "core/api/uapi.h"
#include "core/log.h"
#include "core/defs/errno.h"
#include "core/ksyms.h"
#include "bp/trace.h"

/* Records sys_enter / sys_exit through the kernel syscall tracepoints.
 * Callbacks run at syscall entry with IRQs enabled and preemption
 * possible; the pid-table lookup is the only per-syscall cost. */

static uint32_t g_sys_probes_on;

static void *trace_current(void)
{
    uint64_t cur;

    asm volatile("mrs %0, sp_el0" : "=r"(cur));
    return (void *)(uintptr_t)cur;
}

static void sys_enter_cb(void *data, void *regs, long id)
{
    struct trace_target *t = trace_sys_find(trace_current());
    struct sidbg_trace_sys e;
    uint64_t *r = regs;
    uint32_t i;

    (void)data;
    if (!t)
        return;
    e.nr = (uint32_t)id;
    e.pid = t->pid;
    e.flags = 0;
    e.ret = 0;
    for (i = 0; i < 8; i++)
        e.regs[i] = r[i];
    trace_sys_push(&e);
}

static void sys_exit_cb(void *data, void *regs, long ret)
{
    struct trace_target *t = trace_sys_find(trace_current());
    struct sidbg_trace_sys e;
    uint64_t *r = regs;

    (void)data;
    if (!t)
        return;
    /* pt_regs.syscallno sits at offset 280, after the user register area. */
    e.nr = (uint32_t)r[35];
    e.pid = t->pid;
    e.flags = SIDBG_TRACE_FLG_EXIT;
    e.ret = ret;
    e.regs[0] = r[0];
    trace_sys_push(&e);
}

int trace_sys_probe_on(void)
{
    long rc;

    if (g_sys_probes_on)
        return 0;
    if (!kf_tracepoint_probe_register || !kf_tracepoint_probe_unregister ||
        !kf_tp_sys_enter || !kf_tp_sys_exit)
        return -SIDBG_ENODEV;
    rc = kf_tracepoint_probe_register(kf_tp_sys_enter, sys_enter_cb, 0);
    if (rc != 0)
        return -SIDBG_ENODEV;
    rc = kf_tracepoint_probe_register(kf_tp_sys_exit, sys_exit_cb, 0);
    if (rc != 0) {
        kf_tracepoint_probe_unregister(kf_tp_sys_enter, sys_enter_cb, 0);
        return -SIDBG_ENODEV;
    }
    g_sys_probes_on = 1;
    return 0;
}

void trace_sys_probe_off(void)
{
    if (!g_sys_probes_on)
        return;
    kf_tracepoint_probe_unregister(kf_tp_sys_enter, sys_enter_cb, 0);
    kf_tracepoint_probe_unregister(kf_tp_sys_exit, sys_exit_cb, 0);
    g_sys_probes_on = 0;
}
