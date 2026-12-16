/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kallsyms.h>
#include <linux/pid.h>
#include <linux/vmalloc.h>

#include "core/api/uapi.h"
#include "core/log.h"
#include "core/defs/errno.h"
#include "core/uaccess.h"
#include "core/ksyms.h"
#include "mem/walk/walk.h"
#include "bp/trace.h"
#include "bp/kfunc.h"

/* Rings are allocated on first enable and freed when the target count
 * reaches zero; nothing is resident while no task is traced. */
static struct sidbg_trace_step *g_step_ring;
static uint32_t g_step_head;
static uint32_t g_step_fill;
static uint32_t g_step_dropped;
static uint64_t g_step_count;

static struct sidbg_trace_sys *g_sys_ring;
static uint32_t g_sys_head;
static uint32_t g_sys_fill;
static uint32_t g_sys_dropped;
static uint64_t g_sys_count;

static struct trace_target g_step_targets[SIDBG_TRACE_TARGETS];
static uint32_t g_step_targets_n;
static struct trace_target g_sys_targets[SIDBG_TRACE_TARGETS];
static uint32_t g_sys_targets_n;

/* Report hooks stay mounted while the count is nonzero; zero unwinds
 * them (zero-residency rule). */
static uint32_t g_step_need;
static uint32_t g_sys_need;
static int g_exit_tp_on;

/* Fixed-size block moves that the compiler expands into loads and stores
 * (large builtins would pull in memset/memcpy, which do not link here). */
static void block_copy(void *dst, const void *src, uint32_t n)
{
    uint64_t *d = dst;
    const uint64_t *s = src;

    for (; n >= 8; n -= 8)
        *d++ = *s++;
}

static void block_zero(void *dst, uint32_t n)
{
    uint64_t *d = dst;

    for (; n >= 8; n -= 8)
        *d++ = 0;
}

static struct trace_target *target_find(struct trace_target *tbl,
                                        uint32_t n, void *task)
{
    uint32_t i;

    for (i = 0; i < n; i++)
        if (!tbl[i].dead && tbl[i].task == task)
            return &tbl[i];
    return 0;
}

static struct trace_target *target_add(struct trace_target *tbl,
                                       uint32_t *n, void *task,
                                       uint32_t pid)
{
    struct trace_target *t;

    if (*n >= SIDBG_TRACE_TARGETS)
        return 0;
    t = &tbl[(*n)++];
    t->task = task;
    t->pid = pid;
    t->dead = 0;
    return t;
}

/* Drops the held task reference, removes the entry and unwinds the
 * report hook when the last target leaves. */
static void target_drop(struct trace_target *tbl, uint32_t *n,
                        struct trace_target *t, uint32_t *need,
                        void (*probe_off)(void))
{
    uint32_t last = *n - 1;

    sidbg_task_put(t->task);
    if (t != &tbl[last])
        *t = tbl[last];
    (*n)--;
    if (*need) {
        (*need)--;
        if (!*need)
            probe_off();
    }
}

/* Mark the traced entry for pruning. */
static void step_exit_cb(void *data, void *task)
{
    uint32_t i;

    (void)data;
    for (i = 0; i < g_step_targets_n; i++)
        if (g_step_targets[i].task == task)
            g_step_targets[i].dead = 1;
}

/* Drop dead entries. Runs in ioctl context. */
static void step_prune(void)
{
    uint32_t i = 0;

    while (i < g_step_targets_n) {
        struct trace_target *t = &g_step_targets[i];

        if (!t->dead) {
            i++;
            continue;
        }
        target_drop(g_step_targets, &g_step_targets_n, t, &g_step_need,
                    trace_step_probe_off);
    }
}

struct trace_target *trace_step_find(void *task)
{
    return target_find(g_step_targets, g_step_targets_n, task);
}

struct trace_target *trace_sys_find(void *task)
{
    return target_find(g_sys_targets, g_sys_targets_n, task);
}

void trace_step_push(const struct sidbg_trace_step *e)
{
    if (!g_step_ring) {
        g_step_dropped++;
        return;
    }
    block_copy(&g_step_ring[g_step_head], e, sizeof(*e));
    g_step_head = (g_step_head + 1) % SIDBG_TRACE_STEP_ENTRIES;
    if (g_step_fill < SIDBG_TRACE_STEP_ENTRIES)
        g_step_fill++;
    g_step_count++;
}

void trace_sys_push(const struct sidbg_trace_sys *e)
{
    if (!g_sys_ring) {
        g_sys_dropped++;
        return;
    }
    block_copy(&g_sys_ring[g_sys_head], e, sizeof(*e));
    g_sys_head = (g_sys_head + 1) % SIDBG_TRACE_SYS_ENTRIES;
    if (g_sys_fill < SIDBG_TRACE_SYS_ENTRIES)
        g_sys_fill++;
    g_sys_count++;
}

static void *trace_task(uint32_t pid)
{
    void *pidp = kf_find_get_pid((int)pid);
    void *task;

    if (!pidp)
        return 0;
    task = kf_get_pid_task(pidp, 0);
    kf_put_pid(pidp);
    return task;
}

long sidbg_trace_set(const struct sidbg_trace_set_req *req)
{
    void *task;
    struct trace_target *t;
    long rc;

    step_prune();

    if (req->kind != SIDBG_TRACE_KIND_STEP &&
        req->kind != SIDBG_TRACE_KIND_SYSCALL)
        return -SIDBG_EINVAL;

    task = trace_task(req->pid);
    if (!task)
        return -SIDBG_ESRCH;

    if (req->kind == SIDBG_TRACE_KIND_STEP) {
        if (target_find(g_step_targets, g_step_targets_n, task)) {
            sidbg_task_put(task);
            return 0;
        }

        rc = trace_step_probe_on();
        if (rc != 0) {
            sidbg_task_put(task);
            return rc;
        }
        if (!g_step_ring) {
            g_step_ring = kf_vmalloc(SIDBG_TRACE_STEP_ENTRIES *
                                     sizeof(struct sidbg_trace_step));
            if (!g_step_ring) {
                trace_step_probe_off();
                sidbg_task_put(task);
                return -SIDBG_ENOMEM;
            }
            block_zero(g_step_ring, SIDBG_TRACE_STEP_ENTRIES *
                       (uint32_t)sizeof(struct sidbg_trace_step));
            g_step_head = 0;
            g_step_fill = 0;
        }
        t = target_add(g_step_targets, &g_step_targets_n, task, req->pid);
        if (!t) {
            trace_step_probe_off();
            sidbg_task_put(task);
            return -SIDBG_ENOMEM;
        }
        g_step_need++;
        trace_step_enable(task);
        return 0;
    }

    /* syscall */
    if (target_find(g_sys_targets, g_sys_targets_n, task)) {
        sidbg_task_put(task);
        return 0;
    }
    rc = trace_sys_probe_on();
    if (rc != 0) {
        sidbg_task_put(task);
        return rc;
    }
    if (!g_sys_ring) {
        g_sys_ring = kf_vmalloc(SIDBG_TRACE_SYS_ENTRIES *
                                sizeof(struct sidbg_trace_sys));
        if (!g_sys_ring) {
            trace_sys_probe_off();
            sidbg_task_put(task);
            return -SIDBG_ENOMEM;
        }
        block_zero(g_sys_ring, SIDBG_TRACE_SYS_ENTRIES *
                   (uint32_t)sizeof(struct sidbg_trace_sys));
        g_sys_head = 0;
        g_sys_fill = 0;
    }
    t = target_add(g_sys_targets, &g_sys_targets_n, task, req->pid);
    if (!t) {
        trace_sys_probe_off();
        sidbg_task_put(task);
        return -SIDBG_ENOMEM;
    }
    g_sys_need++;
    return 0;
}

long sidbg_trace_fetch(const struct sidbg_trace_list_req *req)
{
    uint32_t avail;
    uint32_t esz;
    uint32_t head;
    uint32_t entries;
    void *ring;
    uint32_t n;

    step_prune();
    if (req->kind == SIDBG_TRACE_KIND_KFUNC)
        return sidbg_kfunc_fetch(req);

    if (req->kind == SIDBG_TRACE_KIND_STEP) {
        avail = g_step_fill;
        esz = (uint32_t)sizeof(struct sidbg_trace_step);
        head = g_step_head;
        entries = SIDBG_TRACE_STEP_ENTRIES;
        ring = g_step_ring;
    } else if (req->kind == SIDBG_TRACE_KIND_SYSCALL) {
        avail = g_sys_fill;
        esz = (uint32_t)sizeof(struct sidbg_trace_sys);
        head = g_sys_head;
        entries = SIDBG_TRACE_SYS_ENTRIES;
        ring = g_sys_ring;
    } else {
        return -SIDBG_EINVAL;
    }

    if (req->max > entries)
        return -SIDBG_EINVAL;
    if (!ring)
        return 0;

    for (n = 0; n < req->max && n < avail; n++) {
        uint32_t pos = (head + entries - 1 - n) % entries;

        if (sidbg_copy_to_user((void __user *)(unsigned long)(req->buf +
                               n * esz), (char *)ring + pos * esz, esz))
            return -SIDBG_EFAULT;
    }
    return (long)n;
}

void sidbg_trace_clear(const struct sidbg_trace_clear_req *req)
{
    if (req->kind == SIDBG_TRACE_KIND_KFUNC || req->kind == 0xffffffffu)
        sidbg_kfunc_clear();
    if (req->kind == SIDBG_TRACE_KIND_STEP ||
        req->kind == 0xffffffffu) {
        if (g_step_ring)
            block_zero(g_step_ring, SIDBG_TRACE_STEP_ENTRIES *
                       (uint32_t)sizeof(struct sidbg_trace_step));
        g_step_head = 0;
        g_step_fill = 0;
        g_step_dropped = 0;
        g_step_count = 0;
    }
    if (req->kind == SIDBG_TRACE_KIND_SYSCALL ||
        req->kind == 0xffffffffu) {
        if (g_sys_ring)
            block_zero(g_sys_ring, SIDBG_TRACE_SYS_ENTRIES *
                       (uint32_t)sizeof(struct sidbg_trace_sys));
        g_sys_head = 0;
        g_sys_fill = 0;
        g_sys_dropped = 0;
        g_sys_count = 0;
    }
}

void sidbg_trace_state(struct sidbg_trace_state *out)
{
    step_prune();


    out->step_support = kf_do_el0_softstep != 0 ||
                        g_user_en_addr != 0 ? 0 : -SIDBG_ENODEV;
    out->sys_support = kf_tracepoint_probe_register != 0 &&
                       kf_tracepoint_probe_unregister != 0 &&
                       kf_tp_sys_enter != 0 && kf_tp_sys_exit != 0
                       ? 0 : -SIDBG_ENODEV;
    out->step_targets = g_step_targets_n;
    out->sys_targets = g_sys_targets_n;
    out->step_dropped = g_step_dropped;
    out->sys_dropped = g_sys_dropped;
    out->step_count = g_step_count;
    out->sys_count = g_sys_count;
    out->diag_tif = g_diag_tif;
    out->diag_stack = g_diag_stack;
    out->diag_pstate = g_diag_pstate;
    /* Live HWSS slot value: our handler means the takeover still holds. */
    out->diag_rsvd = g_fault_info_slot();
    /* Poll MDSCR.SS on this (pinned) CPU; 1 seen once proves the
     * ret-to-user enable path runs for the target. */
    {
        uint64_t seen = 0;
        uint32_t n;

        for (n = 0; n < 400000u && !seen; n++) {
            uint64_t v;

            asm volatile("mrs %0, mdscr_el1" : "=r"(v));
            seen = v & 1;
        }
        g_diag_pstate = seen;
    }
    kpm_dbg("diag: soft_calls=%u mode=%u\n", g_soft_calls, g_probe_mode);
}

/* Stops one target. The step target leaves the table immediately: the
 * module disables stepping, drops the entry, and restores the fault
 * slot in one go, so the task's stray step lands in the original
 * handler instead of racing with table teardown. */
long sidbg_trace_stop(const struct sidbg_trace_set_req *req)
{
    void *task = trace_task(req->pid);
    struct trace_target *t;

    step_prune();

    if (!task)
        return -SIDBG_ESRCH;

    if (req->kind == SIDBG_TRACE_KIND_STEP) {
        t = target_find(g_step_targets, g_step_targets_n, task);
        if (!t) {
            sidbg_task_put(task);
            return -SIDBG_ESRCH;
        }
        trace_step_disable(t->task);
        target_drop(g_step_targets, &g_step_targets_n, t, &g_step_need,
                    trace_step_probe_off);
        trace_step_cpu_clear();
        sidbg_task_put(task);
        return 0;
    }

    t = target_find(g_sys_targets, g_sys_targets_n, task);
    if (!t) {
        sidbg_task_put(task);
        return -SIDBG_ESRCH;
    }
    sidbg_task_put(task);
    target_drop(g_sys_targets, &g_sys_targets_n, t, &g_sys_need,
                trace_sys_probe_off);
    return 0;
}

int sidbg_trace_init(void)
{
    if (!kf_tracepoint_probe_register || !kf_tp_sched_exit) {
        kpm_warn("exit tracepoint unavailable\n");
        return 0;
    }
    if (kf_tracepoint_probe_register(kf_tp_sched_exit, step_exit_cb, 0) != 0) {
        kpm_warn("exit tracepoint register failed\n");
        return 0;
    }
    g_exit_tp_on = 1;
    return 0;
}

void sidbg_trace_exit(void)
{
    uint32_t i;

    /* Step targets lose their single-step state; a pending stray step on
     * an unloading module lands in the original handler and may signal
     * the target once. Callers stop traces before unloading. */
    for (i = 0; i < g_step_targets_n; i++)
        trace_step_disable(g_step_targets[i].task);
    for (i = 0; i < g_step_targets_n; i++)
        sidbg_task_put(g_step_targets[i].task);
    g_step_targets_n = 0;
    for (i = 0; i < g_sys_targets_n; i++)
        sidbg_task_put(g_sys_targets[i].task);
    g_sys_targets_n = 0;

    g_step_need = 0;
    g_sys_need = 0;
    trace_step_probe_off();
    trace_sys_probe_off();
    trace_step_cpu_clear();
    if (g_exit_tp_on) {
        kf_tracepoint_probe_unregister(kf_tp_sched_exit, step_exit_cb, 0);
        g_exit_tp_on = 0;
    }

    if (g_step_ring)
        kf_vfree(g_step_ring);
    if (g_sys_ring)
        kf_vfree(g_sys_ring);
    g_step_ring = 0;
    g_sys_ring = 0;
    g_step_head = 0;
    g_step_fill = 0;
    g_sys_head = 0;
    g_sys_fill = 0;
}
