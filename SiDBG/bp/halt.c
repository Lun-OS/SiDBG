/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "core/api/uapi.h"
#include "core/log.h"
#include "core/defs/errno.h"
#include "core/uaccess.h"
#include "core/ksyms.h"
#include "bp/halt.h"

#define SIDBG_TRAP_SLOTS     8
#define SIDBG_TRAP_POLL_MS   100u

#define SIDBG_TRAP_ST_FREE     0
#define SIDBG_TRAP_ST_TRAPPED  1
#define SIDBG_TRAP_ST_RELEASE  2

/* task_work callback head; the work sits first in the slot so the callback
 * recovers the slot with a plain cast. */
struct trap_slot {
    void *tw_next;
    void (*tw_func)(void *head);
    uint32_t state;
    uint32_t bp_slot;
    uint32_t type;
    uint32_t pid;
    uint32_t exec_inst;
    void *task;
    void *live_regs;
    uint32_t timeout_polls;
    uint32_t polls;
    uint64_t hit_count;
    uint64_t addr;
    uint64_t pc;
    struct sidbg_bp_regs snap;
    struct sidbg_bp_regs mods;
    uint64_t mod_mask;
};

static struct trap_slot g_traps[SIDBG_TRAP_SLOTS];
static int g_ok;

static void *current_task(void)
{
    uint64_t sp = 0;

    asm volatile("mrs %0, sp_el0" : "=r"(sp));
    return (void *)(uintptr_t)sp;
}

/* task_work callback in the docked thread, at the return-to-user boundary. */
static void snapshot_from(const void *regs, struct sidbg_bp_regs *out);

/* Runs in the docked thread at the return-to-user boundary. */
static void dock_run(void *head)
{
    struct trap_slot *t = (struct trap_slot *)head;

    while (t->state == SIDBG_TRAP_ST_TRAPPED &&
           t->polls < t->timeout_polls) {
        kf_schedule_timeout_interruptible(
            kf_msecs_to_jiffies(SIDBG_TRAP_POLL_MS));
        t->polls++;
    }

    if (t->live_regs) {
        uint64_t *r = t->live_regs;
        int i;

        for (i = 0; i < 31; i++)
            if (t->mod_mask & (1ULL << i))
                r[i] = t->mods.regs[i];
        if (t->mod_mask & (1ULL << 31))
            r[31] = t->mods.sp;
        if (t->mod_mask & (1ULL << 32))
            r[32] = t->mods.pc;
        else if (t->type == SIDBG_BP_TYPE_X && !t->exec_inst)
            r[32] = t->pc + 4;
        if (t->mod_mask & (1ULL << 33))
            r[33] = t->mods.pstate;
    }
    t->live_regs = 0;
    t->task = 0;
    t->state = SIDBG_TRAP_ST_FREE;
}

/* Called from the overflow handler in exception context. Returns 0 when the
 * thread is docked, nonzero to fall back to the observe path. */
int sidbg_trap_hit(uint32_t bp_slot, uint32_t type, uint32_t pid,
                   uint64_t addr, uint64_t hit_count, void *regs)
{
    struct trap_slot *t = 0;
    void *task = current_task();
    int i;

    if (!g_ok || !task)
        return -1;

    for (i = 0; i < SIDBG_TRAP_SLOTS; i++)
        if (g_traps[i].state == SIDBG_TRAP_ST_FREE) {
            t = &g_traps[i];
            break;
        }
    if (!t)
        return -1;

    t->tw_next = 0;
    t->tw_func = dock_run;
    t->state = SIDBG_TRAP_ST_TRAPPED;
    t->bp_slot = bp_slot;
    t->type = type;
    t->pid = pid;
    t->exec_inst = 0;
    t->task = task;
    t->live_regs = regs;
    t->timeout_polls = 50;   /* 50 × 100 ms = 5 s */
    t->polls = 0;
    t->hit_count = hit_count;
    t->addr = addr;
    t->pc = 0;
    t->mod_mask = 0;
    for (i = 0; i < 34; i++)
        ((uint64_t *)&t->mods)[i] = 0;
    snapshot_from((const void *)regs, &t->snap);
    t->pc = t->snap.pc;

    /* Notify value 1 (true / TWA_RESUME) makes the work run at the
     * return-to-user boundary on every kernel version. */
    if (kf_task_work_add(task, (void *)t, 1) != 0) {
        t->state = SIDBG_TRAP_ST_FREE;
        t->live_regs = 0;
        t->task = 0;
        return -1;
    }
    return 0;
}

static void snapshot_from(const void *regs, struct sidbg_bp_regs *out)
{
    const uint64_t *r = regs;
    int i;

    for (i = 0; i < 31; i++)
        out->regs[i] = r[i];
    out->sp = r[31];
    out->pc = r[32];
    out->pstate = r[33];
}

int sidbg_trap_init(void)
{
    int i;

    for (i = 0; i < (int)(sizeof(g_traps) / sizeof(g_traps[0])); i++)
        g_traps[i].state = SIDBG_TRAP_ST_FREE;
    g_ok = (kf_task_work_add && kf_schedule_timeout_interruptible &&
            kf_msecs_to_jiffies && kf_wake_up_process) ? 1 : 0;
    kpm_dbg("trap dock %s\n", g_ok ? "available" : "unavailable");
    return 0;
}

void sidbg_trap_exit(void)
{
    sidbg_trap_release_all();
    g_ok = 0;
}

long sidbg_trap_get(uint32_t trap_id, struct sidbg_bp_regs *out)
{
    if (trap_id >= SIDBG_TRAP_SLOTS ||
        g_traps[trap_id].state != SIDBG_TRAP_ST_TRAPPED)
        return -SIDBG_EINVAL;
    {
        const struct sidbg_bp_regs *src = &g_traps[trap_id].snap;
        int k;

        for (k = 0; k < 34; k++)
            ((uint64_t *)out)[k] = ((const uint64_t *)src)[k];
    }
    return 0;
}

long sidbg_trap_get_out(void *dst)
{
    struct sidbg_bp_idx_req req;
    struct sidbg_bp_regs regs;
    long r;

    if (sidbg_buf_read(&req, dst, sizeof(req)))
        return -SIDBG_EFAULT;
    r = sidbg_trap_get(req.idx, &regs);
    if (r)
        return r;
    if (sidbg_buf_write(dst, &regs, sizeof(regs)))
        return -SIDBG_EFAULT;
    return 0;
}

long sidbg_trap_set(uint32_t trap_id, uint64_t mask,
                    const struct sidbg_bp_regs *regs)
{
    struct trap_slot *t;

    if (trap_id >= SIDBG_TRAP_SLOTS ||
        g_traps[trap_id].state != SIDBG_TRAP_ST_TRAPPED)
        return -SIDBG_EINVAL;
    t = &g_traps[trap_id];
    {
        int k;

        for (k = 0; k < 34; k++)
            ((uint64_t *)&t->mods)[k] = ((const uint64_t *)regs)[k];
    }
    t->mod_mask = mask;
    return 0;
}

long sidbg_trap_resume(uint32_t trap_id, uint32_t flags)
{
    struct trap_slot *t;

    if (trap_id >= SIDBG_TRAP_SLOTS ||
        g_traps[trap_id].state != SIDBG_TRAP_ST_TRAPPED)
        return -SIDBG_EINVAL;
    t = &g_traps[trap_id];
    t->exec_inst = (flags & 1u);
    t->state = SIDBG_TRAP_ST_RELEASE;
    kf_wake_up_process(t->task);
    return 0;
}

long sidbg_trap_list(struct sidbg_bp_trap_info *out, uint32_t max)
{
    uint32_t n = 0;
    int i;

    for (i = 0; i < SIDBG_TRAP_SLOTS && n < max; i++) {
        if (g_traps[i].state == SIDBG_TRAP_ST_FREE)
            continue;
        out[n].trap_id = (uint32_t)i;
        out[n].state = g_traps[i].state;
        out[n].bp_slot = (int32_t)g_traps[i].bp_slot;
        out[n].pid = g_traps[i].pid;
        out[n].addr = g_traps[i].addr;
        out[n].pc = g_traps[i].pc;
        out[n].hit_count = (uint32_t)g_traps[i].hit_count;
        n++;
    }
    return (long)n;
}

long sidbg_trap_list_out(const struct sidbg_bp_list_req *req)
{
    struct sidbg_bp_trap_info out[8];
    long n;

    if (req->max > 8)
        return -SIDBG_EINVAL;
    n = sidbg_trap_list(out, req->max);
    if (n > 0 && sidbg_buf_write((void *)(uintptr_t)req->buf, out,
                                 (unsigned long)n * sizeof(out[0])))
        return -SIDBG_EFAULT;
    return n;
}

void sidbg_trap_release_all(void)
{
    int i;

    for (i = 0; i < SIDBG_TRAP_SLOTS; i++) {
        if (g_traps[i].state == SIDBG_TRAP_ST_TRAPPED) {
            g_traps[i].state = SIDBG_TRAP_ST_RELEASE;
            g_traps[i].timeout_polls = g_traps[i].polls;
            kf_wake_up_process(g_traps[i].task);
        }
    }
}
