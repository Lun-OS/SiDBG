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
 * possible; the per-cpu ring push takes the ring spinlock. */

static uint32_t g_sys_probes_on;

static void block_zero(void *dst, uint32_t n)
{
    uint64_t *d = dst;

    for (; n >= 8; n -= 8)
        *d++ = 0;
}

static void *trace_current(void)
{
    uint64_t cur;

    asm volatile("mrs %0, sp_el0" : "=r"(cur));
    return (void *)(uintptr_t)cur;
}

static void sys_enter_cb(void *data, void *regs, long id)
{
    void *task = trace_current();
    struct trace_sys_target *t = trace_sys_find(task);
    struct sidbg_trace_sys e;
    uint64_t *r = regs;
    uint32_t i;

    (void)data;
    if (!t)
        return;
    block_zero(&e, (uint32_t)sizeof(e));
    trace_hdr_fill(&e.hdr, task, sidbg_trace_cpu(), 0, t->pid);
    e.nr = (uint32_t)id;
    for (i = 0; i < 8; i++)
        e.regs[i] = r[i];
    trace_sys_push(&e);
}

static void sys_exit_cb(void *data, void *regs, long ret)
{
    void *task = trace_current();
    struct trace_sys_target *t = trace_sys_find(task);
    struct sidbg_trace_sys e;
    uint64_t *r = regs;

    (void)data;
    if (!t)
        return;
    block_zero(&e, (uint32_t)sizeof(e));
    trace_hdr_fill(&e.hdr, task, sidbg_trace_cpu(), SIDBG_TRACE_HDR_EXIT,
                   t->pid);
    /* pt_regs.syscallno sits at offset 280, after the user register area. */
    e.nr = (uint32_t)r[35];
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
        !kf_tp_sys_enter || !kf_tp_sys_exit || !trace_lock_ok())
        return -SIDBG_ENODEV;
    rc = kf_tracepoint_probe_register(kf_tp_sys_enter, sys_enter_cb, 0);
    if (rc != 0)
        return -SIDBG_ENODEV;
    rc = kf_tracepoint_probe_register(kf_tp_sys_exit, sys_exit_cb, 0);
    if (rc != 0) {
        kf_tracepoint_probe_unregister(kf_tp_sys_enter, sys_enter_cb, 0);
        sidbg_tracepoint_sync_unregister();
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
    sidbg_tracepoint_sync_unregister();
    g_sys_probes_on = 0;
}
