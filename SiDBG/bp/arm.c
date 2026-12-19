/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kallsyms.h>
#include <hook.h>
#include <symbol.h>
#include <kputils.h>
#include <linux/fs.h>
#include <linux/pid.h>
#include <linux/vmalloc.h>

#include "core/api/uapi.h"
#include "core/log.h"
#include "core/defs/errno.h"
#include "core/uaccess.h"
#include "core/ksyms.h"
#include "mem/walk/walk.h"
#include "bp/attr.h"
#include "bp/bp.h"
#include "bp/trace.h"
#include "bp/arm.h"

#define SIDBG_ARM_SLOTS        8
#define SIDBG_ARM_GATE_SLOTS   32
#define SIDBG_ARM_PID           0
#define SIDBG_ARM_TGID          1
#define SIDBG_ARM_PROT_EXEC     4u
#define SIDBG_ARM_MAP_FIXED     0x10u
#define SIDBG_ARM_PTR_MAX       4095UL

#define GATE_FREE      0u
#define GATE_PENDING   1u
#define GATE_GATED     2u
#define GATE_HIT       3u
#define GATE_TRACING   4u
#define GATE_ERROR     5u
#define GATE_DEAD      6u

#define GATE_TW_INSTALL 1u
#define GATE_TW_SWITCH  2u
#define GATE_TW_CLEANUP 3u

struct arm_gate {
    void *tw_next;
    void (*tw_func)(void *head);
    uint32_t state;
    uint32_t arm_id;
    uint32_t tid;
    uint32_t tgid;
    uint32_t tw_kind;
    uint32_t tw_pending;
    uint32_t target_id;
    int32_t  error;
    void *task;
    void *event;
    void *live_regs;
    uint64_t entry_addr;
    uint64_t module_base;
};

struct arm_ring {
    void *block;
    uint32_t bytes;
    uint32_t claimed;
};

struct trace_arm {
    uint32_t used;
    uint32_t id;
    uint32_t state;
    uint32_t flags;
    uint32_t attach_flags;
    uint32_t target_uid;
    uint32_t owner_tgid;
    uint32_t match_tid;
    uint32_t max_tids;
    uint32_t ring_pool;
    uint32_t entries;
    uint32_t nr_ranges;
    uint32_t bound_tgid;
    uint32_t target_flags;
    int32_t  error;
    char match_name[64];
    uint64_t match_pgoff;
    uint64_t match_seg_vaddr;
    uint64_t match_file_size;
    uint64_t entry_off;
    uint64_t module_base;
    uint64_t entry_addr;
    uint64_t map_addr;
    uint64_t matched_pgoff;
    uint64_t matched_file_size;
    uint64_t gate_hits;
    uint64_t gate_errors;
    struct sidbg_trace_range ranges[SIDBG_TRACE_SET2_MAX_RANGES];
    struct arm_ring rings[SIDBG_ARM_GATE_SLOTS];
};

struct gate_action {
    void *event;
    void *task;
    uint32_t target_id;
};

static struct trace_arm g_arms[SIDBG_ARM_SLOTS];
static struct arm_gate g_gates[SIDBG_ARM_GATE_SLOTS];
static uint32_t g_next_arm_id = 1;
static uint32_t g_arm_lock;
static uint32_t g_arm_armed;
static uint32_t g_arm_tgid_live;
static int g_mmap_hooked;
static int g_fork_tp_on;
static int g_probe_pinned;

extern uint32_t kver;

typedef long (*btf_member_fn)(const char *, const char *);
typedef int (*btf_avail_fn)(void);
static btf_member_fn g_btf_member;
static int g_offsets_ready;
static int g_file_f_path_off = -1;
static int g_file_f_inode_off = -1;
static int g_path_mnt_off = -1;
static int g_path_dentry_off = -1;
static int g_inode_i_size_off = -1;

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

static uint32_t arm_load_acq32(const void *p)
{
    uint32_t v;

    asm volatile("ldar %w0, [%1]" : "=r"(v) : "r"(p) : "memory");
    return v;
}

static void arm_store_rel32(void *p, uint32_t v)
{
    asm volatile("stlr %w0, [%1]" :: "r"(v), "r"(p) : "memory");
}

static int arm_raw_lock(unsigned long *flags)
{
    if (kf_raw_spin_lock_irqsave && kf_raw_spin_unlock_irqrestore) {
        *flags = kf_raw_spin_lock_irqsave(&g_arm_lock);
        return 1;
    }
    if (kf_raw_spin_lock && kf_raw_spin_unlock) {
        kf_raw_spin_lock(&g_arm_lock);
        *flags = 0;
        return 2;
    }
    *flags = 0;
    return 0;
}

static void arm_raw_unlock(unsigned long flags, int mode)
{
    if (mode == 1)
        kf_raw_spin_unlock_irqrestore(&g_arm_lock, flags);
    else if (mode == 2)
        kf_raw_spin_unlock(&g_arm_lock);
}

static void *arm_current_task(void)
{
    uint64_t cur = 0;

    asm volatile("mrs %0, sp_el0" : "=r"(cur));
    return (void *)(uintptr_t)cur;
}

static uint32_t arm_pid_nr(void *task, int type)
{
    if (!kf_task_pid_nr_ns || !task)
        return 0;
    return (uint32_t)kf_task_pid_nr_ns(task, type, 0);
}

static void *arm_task_get(uint32_t tid)
{
    void *pidp;
    void *task;

    if (!kf_find_get_pid || !kf_get_pid_task || !kf_put_pid)
        return 0;
    pidp = kf_find_get_pid((int)tid);
    if (!pidp)
        return 0;
    task = kf_get_pid_task(pidp, 0);
    kf_put_pid(pidp);
    return task;
}

static int arm_ptr_ok(const void *p)
{
    return p && (uintptr_t)p < (uintptr_t)-SIDBG_ARM_PTR_MAX;
}

static int arm_str_eq(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static int arm_btf_off(const char *type, const char *name, int max)
{
    long off;

    if (!g_btf_member)
        return -1;
    off = g_btf_member(type, name);
    if (off < 0 || off > max)
        return -1;
    return (int)off;
}

static void arm_offsets_init(void)
{
    btf_avail_fn avail;
    btf_member_fn member;
    uint32_t maj;
    uint32_t min;
    int off;

    if (g_offsets_ready)
        return;
    g_offsets_ready = 1;
    avail = (btf_avail_fn)(uintptr_t)symbol_lookup_name("kp_btf_available");
    member = (btf_member_fn)(uintptr_t)symbol_lookup_name("kp_btf_member_offset");
    if (member && (!avail || avail())) {
        g_btf_member = member;
        off = arm_btf_off("file", "f_path", 255);
        if (off >= 0)
            g_file_f_path_off = off;
        off = arm_btf_off("file", "f_inode", 255);
        if (off >= 0)
            g_file_f_inode_off = off;
        off = arm_btf_off("path", "mnt", 15);
        if (off >= 0)
            g_path_mnt_off = off;
        off = arm_btf_off("path", "dentry", 15);
        if (off >= 0)
            g_path_dentry_off = off;
        off = arm_btf_off("inode", "i_size", 1023);
        if (off >= 0)
            g_inode_i_size_off = off;
    }
    maj = (kver >> 16) & 0xff;
    min = (kver >> 8) & 0xff;
    if (maj < 6 || (maj == 6 && min < 6)) {
        if (g_file_f_path_off < 0)
            g_file_f_path_off = 0x10;
        if (g_file_f_inode_off < 0)
            g_file_f_inode_off = 0x20;
        if (g_path_mnt_off < 0)
            g_path_mnt_off = 0;
        if (g_path_dentry_off < 0)
            g_path_dentry_off = 8;
    }
}

static int arm_basename_ready(void)
{
    arm_offsets_init();
    if (g_file_f_path_off < 0)
        return 0;
    if (kf_dentry_path_raw && g_path_dentry_off >= 0 &&
        g_path_dentry_off <= 8)
        return 1;
    if (kf_d_path && g_path_mnt_off >= 0 && g_path_mnt_off <= 8 &&
        g_path_dentry_off >= 0 && g_path_dentry_off <= 8)
        return 1;
    return 0;
}

static int arm_file_basename(void *file, char *out, uint32_t out_sz)
{
    struct {
        uint64_t mnt;
        uint64_t dentry;
    } path;
    uint8_t raw[16];
    uint64_t dentry = 0;
    char buf[256];
    char *p;
    uint32_t i;
    uint32_t start = 0;
    uint32_t n = 0;

    if (!arm_basename_ready())
        return -SIDBG_ENODEV;
    block_zero(buf, sizeof(buf));
    if (kf_dentry_path_raw && g_path_dentry_off >= 0 &&
        g_path_dentry_off <= 8) {
        if (sidbg_copy_from_kn(&dentry,
                               (const char *)file + g_file_f_path_off +
                               g_path_dentry_off, 8))
            return -SIDBG_EFAULT;
        if (!dentry ||
            !sidbg_ptr_is_kernel((const void *)(uintptr_t)dentry))
            return -SIDBG_EINVAL;
        p = kf_dentry_path_raw((const void *)(uintptr_t)dentry,
                               buf, (int)sizeof(buf));
    } else {
        block_zero(&path, sizeof(path));
        block_zero(raw, sizeof(raw));
        if (sidbg_copy_from_kn(raw,
                               (const char *)file + g_file_f_path_off,
                               (unsigned long)sizeof(raw)))
            return -SIDBG_EFAULT;
        block_copy(&path.mnt, raw + g_path_mnt_off, 8);
        block_copy(&path.dentry, raw + g_path_dentry_off, 8);
        if (!path.mnt || !path.dentry ||
            !sidbg_ptr_is_kernel((const void *)(uintptr_t)path.mnt) ||
            !sidbg_ptr_is_kernel((const void *)(uintptr_t)path.dentry))
            return -SIDBG_EINVAL;
        p = kf_d_path(&path, buf, (int)sizeof(buf));
    }
    if (!p)
        return -SIDBG_EINVAL;
    if ((uintptr_t)p < (uintptr_t)buf ||
        (uintptr_t)p >= (uintptr_t)(buf + sizeof(buf)))
        return -SIDBG_EINVAL;
    for (i = 0; i + 1 < sizeof(buf) && p[i]; i++)
        if (p[i] == '/')
            start = i + 1;
    while (p[start + n] && n + 1 < out_sz) {
        out[n] = p[start + n];
        n++;
    }
    out[n] = 0;
    return n ? 0 : -SIDBG_EINVAL;
}

static int arm_file_size(void *file, uint64_t *out)
{
    uint64_t inode = 0;
    uint64_t size = 0;

    arm_offsets_init();
    if (g_file_f_inode_off < 0 || g_inode_i_size_off < 0)
        return -SIDBG_ENODEV;
    if (sidbg_copy_from_kn(&inode, (const char *)file + g_file_f_inode_off, 8))
        return -SIDBG_EFAULT;
    if (!inode || !sidbg_ptr_is_kernel((const void *)(uintptr_t)inode))
        return -SIDBG_EINVAL;
    if (sidbg_copy_from_kn(&size,
                           (const char *)(uintptr_t)inode + g_inode_i_size_off,
                           8))
        return -SIDBG_EFAULT;
    *out = size;
    return 0;
}

static uint32_t arm_target_flags(uint32_t flags)
{
    uint32_t tf = 0;

    if (flags & SIDBG_TRACE_ARM_FLAG_FP)
        tf |= SIDBG_TRACE_SET_FP;
    if (flags & SIDBG_TRACE_ARM_FLAG_STOP_FULL)
        tf |= SIDBG_TRACE_SET2_STOP_FULL;
    if (flags & SIDBG_TRACE_ARM_FLAG_AUTO_RESUME)
        tf |= SIDBG_TRACE_SET2_AUTO_RESUME;
    return tf;
}

static struct trace_arm *arm_find_id_locked(uint32_t id)
{
    uint32_t i;

    for (i = 0; i < SIDBG_ARM_SLOTS; i++)
        if (g_arms[i].used && g_arms[i].id == id)
            return &g_arms[i];
    return 0;
}

static uint32_t arm_count_gates_locked(uint32_t arm_id)
{
    uint32_t i;
    uint32_t n = 0;

    for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++)
        if (g_gates[i].state != GATE_FREE && g_gates[i].arm_id == arm_id)
            n++;
    return n;
}

/* A task can hold one gate per arm, so several modules can gate the
 * same task without sharing a trace target. */
static int arm_gate_for_arm_tid_locked(uint32_t arm_id, uint32_t tid)
{
    uint32_t i;

    for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++)
        if (g_gates[i].state != GATE_FREE &&
            g_gates[i].arm_id == arm_id && g_gates[i].tid == tid)
            return 1;
    return 0;
}

static struct arm_gate *arm_gate_alloc_locked(void)
{
    uint32_t i;

    for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++)
        if (g_gates[i].state == GATE_FREE)
            return &g_gates[i];
    return 0;
}

static struct arm_gate *arm_gate_by_event_locked(void *event)
{
    uint32_t i;

    for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++)
        if (g_gates[i].state != GATE_FREE && g_gates[i].event == event)
            return &g_gates[i];
    return 0;
}

static void arm_set_state_locked(struct trace_arm *arm, uint32_t state)
{
    uint32_t old = arm->state;

    if (!arm->used || old == state)
        return;
    if (old == SIDBG_TRACE_ARM_STATE_ARMED)
        arm_store_rel32(&g_arm_armed, g_arm_armed ? g_arm_armed - 1 : 0);
    if ((old == SIDBG_TRACE_ARM_STATE_GATED ||
         old == SIDBG_TRACE_ARM_STATE_TRACING) &&
        (arm->attach_flags & SIDBG_TRACE_ARM_ATTACH_TGID))
        arm_store_rel32(&g_arm_tgid_live,
                        g_arm_tgid_live ? g_arm_tgid_live - 1 : 0);
    if (state == SIDBG_TRACE_ARM_STATE_ARMED)
        arm_store_rel32(&g_arm_armed, g_arm_armed + 1);
    if ((state == SIDBG_TRACE_ARM_STATE_GATED ||
         state == SIDBG_TRACE_ARM_STATE_TRACING) &&
        (arm->attach_flags & SIDBG_TRACE_ARM_ATTACH_TGID))
        arm_store_rel32(&g_arm_tgid_live, g_arm_tgid_live + 1);
    arm->state = state;
}

static int arm_ranges_abs_locked(struct trace_arm *arm, uint64_t base)
{
    uint32_t i;

    for (i = 0; i < arm->nr_ranges; i++) {
        uint64_t lo = arm->ranges[i].lo;
        uint64_t hi = arm->ranges[i].hi;

        if (base > ~0ULL - hi)
            return -SIDBG_EINVAL;
        arm->ranges[i].lo = base + lo;
        arm->ranges[i].hi = base + hi;
    }
    return 0;
}

static void arm_gate_work(void *head);

static void arm_gate_task_work(void *head);

static void arm_gate_overflow(void *event, void *data, void *regs);

static void arm_gate_work(void *head)
{
    arm_gate_task_work(head);
}

static void arm_gate_task_work(void *head)
{
    struct arm_gate *g = (struct arm_gate *)head;
    void *cur = arm_current_task();
    void *task = 0;
    void *evt = 0;
    struct trace_arm *arm;
    unsigned long lf = 0;
    int lm;
    uint32_t kind;
    uint32_t arm_id;
    uint32_t tid;
    uint32_t tgid;
    uint64_t entry_addr;
    uint32_t state;
    uint32_t arm_flags = 0;
    uint32_t arm_ok = 0;

    if (!g)
        return;
    lm = arm_raw_lock(&lf);
    kind = g->tw_kind;
    arm_id = g->arm_id;
    tid = g->tid;
    tgid = g->tgid;
    entry_addr = g->entry_addr;
    state = g->state;
    arm = arm_find_id_locked(arm_id);
    if (arm) {
        arm_flags = arm->flags;
        if (arm->state != SIDBG_TRACE_ARM_STATE_STOPPED &&
            arm->state != SIDBG_TRACE_ARM_STATE_ERROR)
            arm_ok = 1;
    }
    arm_raw_unlock(lf, lm);

    if (kind == GATE_TW_CLEANUP) {
        lm = arm_raw_lock(&lf);
        evt = g->event;
        task = g->task;
        g->event = 0;
        g->task = 0;
        g->live_regs = 0;
        g->tw_pending = 0;
        g->state = GATE_FREE;
        arm_raw_unlock(lf, lm);
        if (evt)
            kf_unregister_hw_breakpoint(evt);
        if (task)
            sidbg_task_put(task);
        return;
    }

    if (kind == GATE_TW_SWITCH) {
        uint32_t target_id = 0;
        void *live_regs = 0;

        lm = arm_raw_lock(&lf);
        evt = g->event;
        task = g->task;
        target_id = g->target_id;
        live_regs = g->live_regs;
        g->event = 0;
        g->task = 0;
        arm_raw_unlock(lf, lm);
        if (evt)
            kf_unregister_hw_breakpoint(evt);
        if (task)
            sidbg_task_put(task);
        lm = arm_raw_lock(&lf);
        arm = arm_find_id_locked(arm_id);
        arm_ok = arm && arm->state != SIDBG_TRACE_ARM_STATE_STOPPED &&
                 arm->state != SIDBG_TRACE_ARM_STATE_ERROR;
        arm_raw_unlock(lf, lm);
        if (state == GATE_HIT && arm_ok && target_id &&
            trace_target_enable_regs(target_id, cur, live_regs) == 0) {
            lm = arm_raw_lock(&lf);
            if (g->state == GATE_HIT)
                g->state = GATE_TRACING;
            arm = arm_find_id_locked(arm_id);
            if (arm && arm->state == SIDBG_TRACE_ARM_STATE_GATED)
                arm_set_state_locked(arm, SIDBG_TRACE_ARM_STATE_TRACING);
            g->live_regs = 0;
            g->tw_pending = 0;
            arm_raw_unlock(lf, lm);
        } else {
            lm = arm_raw_lock(&lf);
            if (g->state != GATE_FREE && g->state != GATE_DEAD) {
                g->state = GATE_ERROR;
                if (!g->error)
                    g->error = -SIDBG_ESRCH;
            }
            g->live_regs = 0;
            g->tw_pending = 0;
            arm_raw_unlock(lf, lm);
        }
        return;
    }

    /* GATE_TW_INSTALL */
    if (state != GATE_PENDING || !arm_ok) {
        lm = arm_raw_lock(&lf);
        g->state = GATE_ERROR;
        g->error = -SIDBG_ESRCH;
        g->tw_pending = 0;
        g->task = 0;
        g->event = 0;
        arm_raw_unlock(lf, lm);
        return;
    }

    task = arm_task_get(tid);
    if (!task || task != cur) {
        if (task)
            sidbg_task_put(task);
        lm = arm_raw_lock(&lf);
        g->state = GATE_ERROR;
        g->error = -SIDBG_ESRCH;
        g->tw_pending = 0;
        if (arm_find_id_locked(arm_id))
            g->arm_id = arm_id;
        arm_raw_unlock(lf, lm);
        return;
    }

    if (!(arm_flags & SIDBG_TRACE_ARM_FLAG_ENTRY)) {
        uint32_t slot;
        struct trace_target *t = 0;

        lm = arm_raw_lock(&lf);
        arm = arm_find_id_locked(arm_id);
        if (g->state != GATE_PENDING || !arm ||
            arm->state == SIDBG_TRACE_ARM_STATE_STOPPED ||
            arm->state == SIDBG_TRACE_ARM_STATE_ERROR) {
            g->state = GATE_ERROR;
            g->error = -SIDBG_ESRCH;
            g->tw_pending = 0;
            arm_raw_unlock(lf, lm);
            sidbg_task_put(task);
            return;
        }
        for (slot = 0; slot < arm->ring_pool; slot++)
            if (arm->rings[slot].block && !arm->rings[slot].claimed)
                break;
        if (slot < arm->ring_pool) {
            t = trace_target_bind_ring(task, tid, tid, tgid,
                                       arm->target_flags, arm->entries,
                                       arm->ranges, arm->nr_ranges,
                                       arm->rings[slot].block,
                                       arm->rings[slot].bytes);
        }
        if (!t) {
            g->state = GATE_ERROR;
            g->error = -SIDBG_ENOMEM;
            g->tw_pending = 0;
            arm->error = -SIDBG_ENOMEM;
            arm->gate_errors++;
            arm_raw_unlock(lf, lm);
            sidbg_task_put(task);
            return;
        }
        arm->rings[slot].claimed = 1;
        g->task = 0;
        g->target_id = t->id;
        g->state = GATE_TRACING;
        arm->gate_hits++;
        arm_set_state_locked(arm, SIDBG_TRACE_ARM_STATE_TRACING);
        arm_raw_unlock(lf, lm);
        if (trace_target_enable_if_live(g->target_id, task) != 0) {
            lm = arm_raw_lock(&lf);
            if (g->state != GATE_FREE && g->state != GATE_DEAD) {
                g->state = GATE_ERROR;
                g->error = -SIDBG_ESRCH;
            }
            g->tw_pending = 0;
            arm_raw_unlock(lf, lm);
        } else {
            lm = arm_raw_lock(&lf);
            g->tw_pending = 0;
            arm_raw_unlock(lf, lm);
        }
        return;
    }

    {
        struct sidbg_perf_attr pa;

        sidbg_bp_attr_fill_x(&pa, entry_addr);
        evt = kf_register_user_hw_breakpoint(&pa, arm_gate_overflow, g, task);
        if (!arm_ptr_ok(evt)) {
            long kerr = -SIDBG_ENODEV;

            if (evt && (unsigned long)evt >= (unsigned long)-SIDBG_ARM_PTR_MAX)
                kerr = (long)evt;
            else if (!evt)
                kerr = -SIDBG_ENOMEM;
            lm = arm_raw_lock(&lf);
            g->state = GATE_ERROR;
            g->error = (int32_t)kerr;
            g->tw_pending = 0;
            arm = arm_find_id_locked(arm_id);
            if (arm) {
                arm->error = (int32_t)kerr;
                arm->gate_errors++;
            }
            arm_raw_unlock(lf, lm);
            sidbg_task_put(task);
            return;
        }
        kf_perf_event_enable(evt);
    }

    lm = arm_raw_lock(&lf);
    arm = arm_find_id_locked(arm_id);
    if (g->state != GATE_PENDING || !arm ||
        arm->state == SIDBG_TRACE_ARM_STATE_STOPPED ||
        arm->state == SIDBG_TRACE_ARM_STATE_ERROR) {
        g->state = GATE_ERROR;
        g->error = -SIDBG_ESRCH;
        g->tw_pending = 0;
        arm_raw_unlock(lf, lm);
        kf_unregister_hw_breakpoint(evt);
        sidbg_task_put(task);
        return;
    }
    g->event = evt;
    g->task = task;
    g->state = GATE_GATED;
    g->tw_pending = 0;
    arm_raw_unlock(lf, lm);
}

/* Registered as the perf overflow handler. */
static void arm_gate_overflow(void *event, void *data, void *regs)
{
    uint64_t *r = regs;
    void *cur = arm_current_task();
    struct arm_gate *g = 0;
    struct trace_arm *arm = 0;
    unsigned long lf = 0;
    int lm;
    uint32_t slot;
    uint32_t ok = 0;

    (void)data;
    if (!r)
        return;
    lm = arm_raw_lock(&lf);
    g = arm_gate_by_event_locked(event);
    if (!g) {
        arm_raw_unlock(lf, lm);
        return;
    }
    if (g->state != GATE_GATED) {
        if (g->entry_addr && r[32] == g->entry_addr)
            r[32] = g->entry_addr + 4;
        arm_raw_unlock(lf, lm);
        return;
    }
    if (g->task != cur || r[32] != g->entry_addr || (r[33] & 0xF) != 0) {
        arm_raw_unlock(lf, lm);
        return;
    }
    arm = arm_find_id_locked(g->arm_id);
    if (!arm || arm->state == SIDBG_TRACE_ARM_STATE_STOPPED ||
        arm->state == SIDBG_TRACE_ARM_STATE_ERROR) {
        g->state = GATE_HIT;
        g->error = -SIDBG_ESRCH;
        g->live_regs = regs;
        g->tw_kind = GATE_TW_SWITCH;
        g->tw_pending = 1;
        g->tw_next = 0;
        g->tw_func = arm_gate_work;
        if (kf_task_work_add(cur, g, 1) != 0) {
            g->tw_pending = 0;
            g->state = GATE_ERROR;
            r[32] = g->entry_addr + 4;
        }
        arm_raw_unlock(lf, lm);
        return;
    }

    for (slot = 0; slot < arm->ring_pool; slot++)
        if (arm->rings[slot].block && !arm->rings[slot].claimed)
            break;
    if (slot < arm->ring_pool) {
        struct trace_target *t = trace_target_bind_ring(
            g->task, g->tid, g->tid, g->tgid, arm->target_flags,
            arm->entries, arm->ranges, arm->nr_ranges,
            arm->rings[slot].block, arm->rings[slot].bytes);

        if (t) {
            arm->rings[slot].claimed = 1;
            g->task = 0;
            g->target_id = t->id;
            arm->gate_hits++;
            trace_arm_record_gate(t, regs);
            arm_set_state_locked(arm, SIDBG_TRACE_ARM_STATE_TRACING);
            ok = 1;
        }
    }
    if (!ok) {
        g->error = -SIDBG_ENOMEM;
        arm->error = g->error;
        arm->gate_errors++;
    }
    g->state = GATE_HIT;
    g->live_regs = regs;
    g->tw_kind = GATE_TW_SWITCH;
    g->tw_pending = 1;
    g->tw_next = 0;
    g->tw_func = arm_gate_work;
    if (kf_task_work_add(cur, g, 1) != 0) {
        g->tw_pending = 0;
        g->state = GATE_ERROR;
        g->error = -SIDBG_EBUSY;
        arm->gate_errors++;
        r[32] = g->entry_addr + 4;
    }
    arm_raw_unlock(lf, lm);
}

static void arm_mmap_after(hook_fargs8_t *fargs, void *udata)
{
    void *file;
    unsigned long prot;
    unsigned long pgoff;
    unsigned long ret;
    uint32_t uid;
    void *cur;
    uint32_t cur_tid;
    uint32_t cur_tgid;
    char base[64];
    int base_err = 0;
    int base_ready = 0;
    uint64_t fsize = 0;
    int fsize_err = 0;
    int fsize_ready = 0;
    int need_base = 0;
    int need_size = 0;
    uint32_t i;
    unsigned long lf = 0;
    int lm;

    (void)udata;
    if (!arm_load_acq32(&g_arm_armed))
        return;
    file = (void *)(uintptr_t)fargs->arg0;
    prot = (unsigned long)fargs->arg3;
    pgoff = (unsigned long)fargs->arg5;
    ret = (unsigned long)fargs->ret;
    if (!file)
        return;
    if ((long)ret < 0 || ret >= (unsigned long)-SIDBG_ARM_PTR_MAX)
        return;
    if (!((unsigned long)fargs->arg4 & SIDBG_ARM_MAP_FIXED))
        return;
    uid = (uint32_t)current_uid();
    cur = arm_current_task();
    cur_tid = arm_pid_nr(cur, SIDBG_ARM_PID);
    cur_tgid = arm_pid_nr(cur, SIDBG_ARM_TGID);
    if (!cur_tid)
        return;

    lm = arm_raw_lock(&lf);
    for (i = 0; i < SIDBG_ARM_SLOTS; i++) {
        struct trace_arm *a = &g_arms[i];

        if (!a->used || a->state != SIDBG_TRACE_ARM_STATE_ARMED)
            continue;
        if (a->target_uid != uid)
            continue;
        if (a->match_tid && a->match_tid != cur_tid)
            continue;
        if (a->flags & SIDBG_TRACE_ARM_FLAG_HAS_PGOFF) {
            if (!(prot & SIDBG_ARM_PROT_EXEC) || pgoff != a->match_pgoff)
                continue;
        } else if (pgoff != 0) {
            continue;
        }
        if (a->match_name[0])
            need_base = 1;
        if (a->match_file_size && !a->match_name[0])
            need_size = 1;
    }
    arm_raw_unlock(lf, lm);

    if (!need_base && !need_size)
        return;
    if (need_base) {
        base_err = arm_file_basename(file, base, sizeof(base));
        base_ready = (base_err == 0);
    }
    if (need_size) {
        fsize_err = arm_file_size(file, &fsize);
        fsize_ready = (fsize_err == 0);
    }

    lm = arm_raw_lock(&lf);
    for (i = 0; i < SIDBG_ARM_SLOTS; i++) {
        struct trace_arm *a = &g_arms[i];
        uint64_t module_base;
        uint64_t map_addr = (uint64_t)ret;
        struct arm_gate *g;

        if (!a->used || a->state != SIDBG_TRACE_ARM_STATE_ARMED)
            continue;
        if (a->target_uid != uid)
            continue;
        if (a->match_tid && a->match_tid != cur_tid)
            continue;
        if (a->flags & SIDBG_TRACE_ARM_FLAG_HAS_PGOFF) {
            if (!(prot & SIDBG_ARM_PROT_EXEC) || pgoff != a->match_pgoff)
                continue;
            if (a->match_name[0]) {
                if (!base_ready || !arm_str_eq(base, a->match_name))
                    continue;
            } else if (a->match_file_size) {
                if (!fsize_ready || fsize != a->match_file_size)
                    continue;
            }
            if ((uint64_t)ret < a->match_seg_vaddr)
                continue;
            module_base = (uint64_t)ret - a->match_seg_vaddr;
        } else {
            if (pgoff != 0)
                continue;
            if (!base_ready || !arm_str_eq(base, a->match_name))
                continue;
            module_base = (uint64_t)ret;
        }
        if (arm_gate_for_arm_tid_locked(a->id, cur_tid)) {
            a->error = -SIDBG_EBUSY;
            a->gate_errors++;
            arm_set_state_locked(a, SIDBG_TRACE_ARM_STATE_ERROR);
            continue;
        }
        g = arm_gate_alloc_locked();
        if (!g) {
            a->error = -SIDBG_ENOMEM;
            a->gate_errors++;
            arm_set_state_locked(a, SIDBG_TRACE_ARM_STATE_ERROR);
            continue;
        }
        if (arm_ranges_abs_locked(a, module_base) != 0) {
            a->error = -SIDBG_EINVAL;
            a->gate_errors++;
            arm_set_state_locked(a, SIDBG_TRACE_ARM_STATE_ERROR);
            continue;
        }
        block_zero(g, (uint32_t)sizeof(*g));
        g->state = GATE_PENDING;
        g->arm_id = a->id;
        g->tid = cur_tid;
        g->tgid = cur_tgid;
        g->tw_kind = GATE_TW_INSTALL;
        g->tw_pending = 1;
        g->tw_func = arm_gate_work;
        g->module_base = module_base;
        if (a->flags & SIDBG_TRACE_ARM_FLAG_ENTRY) {
            if (a->entry_off && module_base > ~0ULL - a->entry_off) {
                block_zero(g, (uint32_t)sizeof(*g));
                a->error = -SIDBG_EINVAL;
                a->gate_errors++;
                arm_set_state_locked(a, SIDBG_TRACE_ARM_STATE_ERROR);
                continue;
            }
            g->entry_addr = module_base + a->entry_off;
        }
        a->module_base = module_base;
        a->entry_addr = g->entry_addr;
        a->map_addr = map_addr;
        a->matched_pgoff = (uint64_t)pgoff;
        a->matched_file_size = fsize_ready ? fsize : 0;
        a->bound_tgid = cur_tgid;
        a->error = 0;
        arm_set_state_locked(a, SIDBG_TRACE_ARM_STATE_GATED);
        if (kf_task_work_add(cur, g, 1) != 0) {
            block_zero(g, (uint32_t)sizeof(*g));
            a->error = -SIDBG_ENOMEM;
            a->gate_errors++;
            arm_set_state_locked(a, SIDBG_TRACE_ARM_STATE_ERROR);
        }
    }
    arm_raw_unlock(lf, lm);
}

static void arm_fork_cb(void *data, void *parent, void *child)
{
    uint32_t ptgid;
    uint32_t ctid;
    uint32_t i;
    unsigned long lf = 0;
    int lm;

    (void)data;
    if (!arm_load_acq32(&g_arm_tgid_live))
        return;
    if (!parent || !child)
        return;
    ptgid = arm_pid_nr(parent, SIDBG_ARM_TGID);
    ctid = arm_pid_nr(child, SIDBG_ARM_PID);
    if (!ptgid || !ctid)
        return;
    lm = arm_raw_lock(&lf);
    for (i = 0; i < SIDBG_ARM_SLOTS; i++) {
        struct trace_arm *a = &g_arms[i];
        struct arm_gate *g;

        if (!a->used || a->state == SIDBG_TRACE_ARM_STATE_STOPPED ||
            a->state == SIDBG_TRACE_ARM_STATE_ERROR)
            continue;
        if (!(a->attach_flags & SIDBG_TRACE_ARM_ATTACH_TGID))
            continue;
        if (a->state == SIDBG_TRACE_ARM_STATE_ARMED ||
            a->bound_tgid != ptgid)
            continue;
        if (arm_count_gates_locked(a->id) >= a->max_tids)
            continue;
        if (arm_gate_for_arm_tid_locked(a->id, ctid))
            continue;
        g = arm_gate_alloc_locked();
        if (!g) {
            a->error = -SIDBG_ENOMEM;
            a->gate_errors++;
            continue;
        }
        block_zero(g, (uint32_t)sizeof(*g));
        g->state = GATE_PENDING;
        g->arm_id = a->id;
        g->tid = ctid;
        g->tgid = ptgid;
        g->tw_kind = GATE_TW_INSTALL;
        g->tw_pending = 1;
        g->tw_func = arm_gate_work;
        g->module_base = a->module_base;
        g->entry_addr = a->entry_addr;
        if (kf_task_work_add(child, g, 1) != 0) {
            block_zero(g, (uint32_t)sizeof(*g));
            a->error = -SIDBG_ENOMEM;
            a->gate_errors++;
        }
    }
    arm_raw_unlock(lf, lm);
}

int trace_arm_any_live(void)
{
    uint32_t i;
    unsigned long lf = 0;
    int lm;

    /* The step probe and TIF hook are kept mounted after first use until
     * module exit; hook_unwrap_remove frees the hook chain without
     * synchronizing concurrent callers. */
    if (g_probe_pinned)
        return 1;
    lm = arm_raw_lock(&lf);

    for (i = 0; i < SIDBG_ARM_SLOTS; i++) {
        if (g_arms[i].used &&
            (g_arms[i].state == SIDBG_TRACE_ARM_STATE_ARMED ||
             g_arms[i].state == SIDBG_TRACE_ARM_STATE_GATED ||
             g_arms[i].state == SIDBG_TRACE_ARM_STATE_TRACING)) {
            arm_raw_unlock(lf, lm);
            return 1;
        }
    }
    for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++) {
        if (g_gates[i].state != GATE_FREE) {
            arm_raw_unlock(lf, lm);
            return 1;
        }
    }
    arm_raw_unlock(lf, lm);
    return 0;
}

void trace_arm_target_stopped(uint32_t target_id)
{
    uint32_t i;
    unsigned long lf = 0;
    int lm;

    if (!target_id)
        return;
    lm = arm_raw_lock(&lf);
    for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++) {
        struct arm_gate *g = &g_gates[i];

        if (g->state != GATE_FREE && g->target_id == target_id) {
            if (g->state == GATE_TRACING || g->state == GATE_HIT)
                g->state = GATE_DEAD;
        }
    }
    arm_raw_unlock(lf, lm);
}

void trace_arm_event_released(void *event)
{
    uint32_t i;
    unsigned long lf = 0;
    int lm;

    if (!event)
        return;
    lm = arm_raw_lock(&lf);
    for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++) {
        struct arm_gate *g = &g_gates[i];

        if (g->state != GATE_FREE && g->event == event) {
            g->event = 0;
            if (g->state == GATE_GATED)
                g->state = GATE_DEAD;
        }
    }
    arm_raw_unlock(lf, lm);
}

static void arm_free_pool_locked(struct trace_arm *a,
                                 void **blocks, uint32_t *bytes,
                                 uint32_t *count)
{
    uint32_t i;

    for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++) {
        if (a->rings[i].block && !a->rings[i].claimed) {
            if (*count < SIDBG_ARM_GATE_SLOTS) {
                blocks[*count] = a->rings[i].block;
                bytes[*count] = a->rings[i].bytes;
                (*count)++;
            }
            a->rings[i].block = 0;
            a->rings[i].bytes = 0;
        }
    }
}

static int arm_cleanup_one_locked(uint32_t arm_id, int stop_targets)
{
    struct trace_arm *a;
    struct gate_action actions[SIDBG_ARM_GATE_SLOTS];
    struct gate_action pending_targets[SIDBG_ARM_GATE_SLOTS];
    void *pool_blocks[SIDBG_ARM_GATE_SLOTS];
    uint32_t pool_bytes[SIDBG_ARM_GATE_SLOTS];
    uint32_t n_actions = 0;
    uint32_t n_pending = 0;
    uint32_t n_pool = 0;
    uint32_t i;
    unsigned long lf = 0;
    int lm;

    lm = arm_raw_lock(&lf);
    a = arm_find_id_locked(arm_id);
    if (!a) {
        arm_raw_unlock(lf, lm);
        return -SIDBG_ESRCH;
    }
    arm_set_state_locked(a, SIDBG_TRACE_ARM_STATE_STOPPED);
    for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++) {
        struct arm_gate *g = &g_gates[i];

        if (g->state == GATE_FREE || g->arm_id != arm_id)
            continue;
        if (g->tw_pending) {
            g->state = GATE_DEAD;
            if (g->target_id && stop_targets &&
                n_pending < SIDBG_ARM_GATE_SLOTS) {
                pending_targets[n_pending].event = 0;
                pending_targets[n_pending].task = 0;
                pending_targets[n_pending].target_id = g->target_id;
                n_pending++;
            }
            continue;
        }
        if (n_actions < SIDBG_ARM_GATE_SLOTS) {
            actions[n_actions].event = g->event;
            actions[n_actions].task = g->task;
            actions[n_actions].target_id = g->target_id;
            n_actions++;
        }
        block_zero(g, (uint32_t)sizeof(*g));
    }
    arm_free_pool_locked(a, pool_blocks, pool_bytes, &n_pool);
    block_zero(a, (uint32_t)sizeof(*a));
    arm_raw_unlock(lf, lm);

    for (i = 0; i < n_actions; i++) {
        if (actions[i].event)
            kf_unregister_hw_breakpoint(actions[i].event);
        if (actions[i].task)
            sidbg_task_put(actions[i].task);
        if (stop_targets && actions[i].target_id)
            (void)trace_target_stop_id_locked(actions[i].target_id);
    }
    for (i = 0; i < n_pending; i++) {
        if (stop_targets && pending_targets[i].target_id)
            (void)trace_target_stop_id_locked(pending_targets[i].target_id);
    }
    for (i = 0; i < n_pool; i++)
        trace_ring_pool_free(pool_blocks[i], pool_bytes[i]);
    return 0;
}

static void arm_prune_locked(void)
{
    uint32_t i;
    struct gate_action actions[SIDBG_ARM_GATE_SLOTS];
    uint32_t n = 0;
    unsigned long lf = 0;
    int lm;

    lm = arm_raw_lock(&lf);
    for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++) {
        struct arm_gate *g = &g_gates[i];

        if (g->state == GATE_FREE || g->tw_pending)
            continue;
        if (g->state != GATE_ERROR && g->state != GATE_DEAD)
            continue;
        if (g->event || g->task || g->target_id) {
            if (n < SIDBG_ARM_GATE_SLOTS) {
                actions[n].event = g->event;
                actions[n].task = g->task;
                actions[n].target_id = g->target_id;
                n++;
            }
        }
        block_zero(g, (uint32_t)sizeof(*g));
    }
    arm_raw_unlock(lf, lm);
    for (i = 0; i < n; i++) {
        if (actions[i].event)
            kf_unregister_hw_breakpoint(actions[i].event);
        if (actions[i].task)
            sidbg_task_put(actions[i].task);
        if (actions[i].target_id)
            (void)trace_target_stop_id_locked(actions[i].target_id);
    }
    {
        uint32_t stopped[SIDBG_ARM_SLOTS];
        uint32_t n_stopped = 0;

        lm = arm_raw_lock(&lf);
        for (i = 0; i < SIDBG_ARM_SLOTS; i++) {
            if (g_arms[i].used &&
                g_arms[i].state == SIDBG_TRACE_ARM_STATE_STOPPED &&
                n_stopped < SIDBG_ARM_SLOTS)
                stopped[n_stopped++] = g_arms[i].id;
        }
        arm_raw_unlock(lf, lm);
        for (i = 0; i < n_stopped; i++)
            (void)arm_cleanup_one_locked(stopped[i], 1);
    }
    trace_probe_maybe_off();
}

long sidbg_trace_arm2(const struct sidbg_trace_arm_req *req)
{
    uint32_t flags;
    uint32_t entries;
    uint32_t max_tids;
    uint32_t ring_pool;
    uint32_t attach_flags;
    uint32_t shift;
    uint32_t i;
    uint32_t n;
    struct sidbg_trace_range ranges[SIDBG_TRACE_SET2_MAX_RANGES];
    struct trace_arm *a = 0;
    void *pool[SIDBG_ARM_GATE_SLOTS];
    uint32_t pool_bytes[SIDBG_ARM_GATE_SLOTS];
    uint32_t pool_count = 0;
    long rc = 0;
    unsigned long lf = 0;
    int lm;

    if (!req)
        return -SIDBG_EINVAL;
    flags = req->flags;
    if (flags & ~(SIDBG_TRACE_ARM_FLAG_FP | SIDBG_TRACE_ARM_FLAG_ENTRY |
                  SIDBG_TRACE_ARM_FLAG_HAS_PGOFF |
                  SIDBG_TRACE_ARM_FLAG_STOP_FULL |
                  SIDBG_TRACE_ARM_FLAG_AUTO_RESUME |
                  SIDBG_TRACE_ARM_FLAG_STEP_FALLBACK))
        return -SIDBG_EINVAL;
    if (flags & SIDBG_TRACE_ARM_FLAG_STEP_FALLBACK)
        return -SIDBG_ENODEV;
    n = 0;
    while (n < sizeof(req->match_name) && req->match_name[n])
        n++;
    if (n >= sizeof(req->match_name))
        return -SIDBG_EINVAL;
    if ((flags & SIDBG_TRACE_ARM_FLAG_FP) && !trace_fpsimd_ok())
        return -SIDBG_ENODEV;
    entries = req->entries ? req->entries : SIDBG_TRACE_DEFAULT_ENTRIES;
    if (entries < SIDBG_TRACE_MIN_ENTRIES ||
        entries > SIDBG_TRACE_MAX_ENTRIES || (entries & (entries - 1)))
        return -SIDBG_EINVAL;
    if (req->nr_ranges > SIDBG_TRACE_SET2_MAX_RANGES)
        return -SIDBG_EINVAL;
    block_zero(ranges, (uint32_t)sizeof(ranges));
    if (req->nr_ranges) {
        if (!req->ranges ||
            sidbg_buf_read(ranges, (const void *)(uintptr_t)req->ranges,
                           req->nr_ranges * (uint32_t)sizeof(ranges[0])))
            return -SIDBG_EFAULT;
        for (i = 0; i < req->nr_ranges; i++) {
            if (ranges[i].lo >= ranges[i].hi || (ranges[i].hi >> 47))
                return -SIDBG_EINVAL;
        }
    }
    if ((flags & SIDBG_TRACE_ARM_FLAG_ENTRY) && (req->entry_off & 3))
        return -SIDBG_EINVAL;
    if (!(flags & SIDBG_TRACE_ARM_FLAG_ENTRY) && req->entry_off)
        return -SIDBG_EINVAL;
    if (flags & SIDBG_TRACE_ARM_FLAG_HAS_PGOFF) {
        sidbg_va_params_init();
        shift = sidbg_kernel_page_shift();
        if (shift < 12 || shift > 16)
            shift = 12;
        if (req->match_seg_vaddr & ((1ULL << shift) - 1))
            return -SIDBG_EINVAL;
        if (!req->match_name[0] && !req->match_file_size)
            return -SIDBG_EINVAL;
    } else {
        if (!req->match_name[0])
            return -SIDBG_EINVAL;
    }
    if (req->match_name[0] && !arm_basename_ready())
        return -SIDBG_ENODEV;
    if (req->match_file_size && !req->match_name[0]) {
        arm_offsets_init();
        if (g_file_f_inode_off < 0 || g_inode_i_size_off < 0)
            return -SIDBG_ENODEV;
    }
    attach_flags = req->attach_flags;
    if (!attach_flags)
        attach_flags = SIDBG_TRACE_ARM_ATTACH_SELF;
    if (attach_flags != SIDBG_TRACE_ARM_ATTACH_SELF &&
        attach_flags != SIDBG_TRACE_ARM_ATTACH_TGID)
        return -SIDBG_EINVAL;
    if ((attach_flags & SIDBG_TRACE_ARM_ATTACH_TGID) &&
        (!kf_tp_sched_fork || !kf_tracepoint_probe_register ||
         !kf_tracepoint_probe_unregister))
        return -SIDBG_ENODEV;
    max_tids = req->max_tids ? req->max_tids : 1;
    ring_pool = req->ring_pool ? req->ring_pool : 1;
    if (max_tids > SIDBG_ARM_GATE_SLOTS || ring_pool > max_tids)
        return -SIDBG_EINVAL;
    if (!kf_vm_mmap_pgoff || !kf_register_user_hw_breakpoint ||
        !kf_unregister_hw_breakpoint || !kf_perf_event_enable ||
        !kf_task_work_add || !kf_find_get_pid || !kf_get_pid_task ||
        !kf_put_pid || !kf_task_pid_nr_ns || !trace_lock_ok())
        return -SIDBG_ENODEV;

    if (sidbg_trace_ctrl_lock())
        return -SIDBG_EBUSY;
    arm_prune_locked();

    lm = arm_raw_lock(&lf);
    for (i = 0; i < SIDBG_ARM_SLOTS; i++) {
        if (!g_arms[i].used) {
            a = &g_arms[i];
            break;
        }
    }
    if (a) {
        uint32_t free_gates = 0;

        for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++)
            if (g_gates[i].state == GATE_FREE)
                free_gates++;
        if (free_gates < max_tids)
            a = 0;
    }
    if (!a) {
        arm_raw_unlock(lf, lm);
        sidbg_trace_ctrl_unlock();
        return -SIDBG_ENOMEM;
    }
    if (sidbg_trace_target_free_slots() < ring_pool) {
        arm_raw_unlock(lf, lm);
        sidbg_trace_ctrl_unlock();
        return -SIDBG_ENOMEM;
    }
    block_zero(a, (uint32_t)sizeof(*a));
    a->id = g_next_arm_id++;
    if (!a->id)
        a->id = g_next_arm_id++;
    a->flags = flags;
    a->attach_flags = attach_flags;
    a->target_uid = req->target_uid;
    a->owner_tgid = arm_pid_nr(arm_current_task(), SIDBG_ARM_TGID);
    a->match_tid = req->match_tid;
    a->max_tids = max_tids;
    a->ring_pool = ring_pool;
    a->entries = entries;
    a->nr_ranges = req->nr_ranges;
    a->target_flags = arm_target_flags(flags);
    a->match_pgoff = req->match_pgoff;
    a->match_seg_vaddr = req->match_seg_vaddr;
    a->match_file_size = req->match_file_size;
    a->entry_off = req->entry_off;
    for (i = 0; i < sizeof(a->match_name) - 1 && req->match_name[i]; i++)
        a->match_name[i] = req->match_name[i];
    a->match_name[i] = 0;
    if (req->nr_ranges)
        block_copy(a->ranges, ranges,
                   req->nr_ranges * (uint32_t)sizeof(ranges[0]));
    arm_raw_unlock(lf, lm);

    for (i = 0; i < ring_pool; i++) {
        uint32_t bytes = 0;
        void *block = trace_ring_pool_alloc(entries, arm_target_flags(flags),
                                            &bytes);

        if (!block) {
            rc = -SIDBG_ENOMEM;
            goto fail_pool;
        }
        pool[i] = block;
        pool_bytes[i] = bytes;
        pool_count++;
    }

    rc = trace_step_probe_on();
    if (rc != 0)
        goto fail_pool;
    if ((flags & SIDBG_TRACE_ARM_FLAG_FP) && trace_step_is_replace_mode()) {
        rc = -SIDBG_ENODEV;
        trace_probe_maybe_off();
        goto fail_pool;
    }
    g_probe_pinned = 1;
    if (!g_mmap_hooked) {
        hook_err_t err = hook_wrap(kf_vm_mmap_pgoff, 6, 0,
                                   (void *)arm_mmap_after, 0);

        if (err != HOOK_NO_ERR) {
            rc = -SIDBG_ENODEV;
            trace_probe_maybe_off();
            goto fail_pool;
        }
        g_mmap_hooked = 1;
    }
    if ((attach_flags & SIDBG_TRACE_ARM_ATTACH_TGID) && !g_fork_tp_on) {
        if (kf_tracepoint_probe_register(kf_tp_sched_fork, arm_fork_cb, 0) != 0) {
            rc = -SIDBG_ENODEV;
            trace_probe_maybe_off();
            goto fail_pool;
        }
        g_fork_tp_on = 1;
    }

    lm = arm_raw_lock(&lf);
    for (i = 0; i < pool_count; i++) {
        a->rings[i].block = pool[i];
        a->rings[i].bytes = pool_bytes[i];
        a->rings[i].claimed = 0;
    }
    a->used = 1;
    a->state = SIDBG_TRACE_ARM_STATE_ARMED;
    arm_store_rel32(&g_arm_armed, g_arm_armed + 1);
    rc = (long)a->id;
    arm_raw_unlock(lf, lm);
    sidbg_trace_ctrl_unlock();
    return rc;

fail_pool:
    for (i = 0; i < pool_count; i++)
        trace_ring_pool_free(pool[i], pool_bytes[i]);
    lm = arm_raw_lock(&lf);
    block_zero(a, (uint32_t)sizeof(*a));
    arm_raw_unlock(lf, lm);
    sidbg_trace_ctrl_unlock();
    return rc;
}

long sidbg_trace_arm_state2(const struct sidbg_trace_arm_state_req *req)
{
    struct sidbg_trace_arm_state_rsp rsp;
    struct sidbg_trace_arm_tid_rsp trsp;
    struct trace_arm *a;
    struct arm_gate *found = 0;
    uint32_t i;
    uint32_t idx = 0;
    uint32_t matched = 0;
    unsigned long lf = 0;
    int lm;
    long rc = 0;

    if (!req || !req->rsp)
        return -SIDBG_EINVAL;
    if (sidbg_trace_ctrl_lock())
        return -SIDBG_EBUSY;
    arm_prune_locked();
    block_zero(&rsp, (uint32_t)sizeof(rsp));
    block_zero(&trsp, (uint32_t)sizeof(trsp));
    lm = arm_raw_lock(&lf);
    a = arm_find_id_locked(req->arm_id);
    if (!a) {
        arm_raw_unlock(lf, lm);
        sidbg_trace_ctrl_unlock();
        return -SIDBG_ESRCH;
    }
    rsp.arm_id = a->id;
    rsp.state = a->state;
    rsp.max_tids = a->max_tids;
    rsp.ring_pool = a->ring_pool;
    rsp.uid = a->target_uid;
    rsp.owner_tgid = a->owner_tgid;
    rsp.attach_flags = a->attach_flags;
    rsp.error = a->error;
    rsp.module_base = a->module_base;
    rsp.entry_addr = a->entry_addr;
    rsp.map_addr = a->map_addr;
    rsp.match_pgoff = a->matched_pgoff;
    rsp.file_size = a->matched_file_size;
    rsp.gate_hits = a->gate_hits;
    rsp.gate_errors = a->gate_errors;
    for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++) {
        struct arm_gate *g = &g_gates[i];

        if (g->state == GATE_FREE || g->arm_id != a->id)
            continue;
        if (req->tid_rsp && idx == req->index)
            found = g;
        idx++;
    }
    matched = idx;
    rsp.matched = matched;
    if (req->tid_rsp) {
        if (!found) {
            arm_raw_unlock(lf, lm);
            sidbg_trace_ctrl_unlock();
            return -SIDBG_ESRCH;
        }
        trsp.tid = found->tid;
        trsp.tgid = found->tgid;
        trsp.target_id = found->target_id;
        trsp.error = found->error;
        trsp.module_base = found->module_base;
        trsp.entry_addr = found->entry_addr;
        if (found->state == GATE_TRACING || found->state == GATE_HIT)
            trsp.state = SIDBG_TRACE_ARM_TID_TRACING;
        else if (found->state == GATE_ERROR)
            trsp.state = SIDBG_TRACE_ARM_TID_ERROR;
        else if (found->state == GATE_DEAD)
            trsp.state = SIDBG_TRACE_ARM_TID_DEAD;
        else
            trsp.state = SIDBG_TRACE_ARM_TID_GATED;
    }
    arm_raw_unlock(lf, lm);
    if (sidbg_buf_write((void *)(uintptr_t)req->rsp, &rsp,
                        (uint32_t)sizeof(rsp)))
        rc = -SIDBG_EFAULT;
    if (!rc && req->tid_rsp &&
        sidbg_buf_write((void *)(uintptr_t)req->tid_rsp, &trsp,
                        (uint32_t)sizeof(trsp)))
        rc = -SIDBG_EFAULT;
    sidbg_trace_ctrl_unlock();
    return rc;
}

long sidbg_trace_arm_stop2(const struct sidbg_trace_arm_stop_req *req)
{
    long rc = 0;

    if (!req || !req->arm_id)
        return -SIDBG_EINVAL;
    if (sidbg_trace_ctrl_lock())
        return -SIDBG_EBUSY;
    arm_prune_locked();
    if (!req->tid) {
        rc = arm_cleanup_one_locked(req->arm_id, 1);
    } else {
        struct arm_gate *g = 0;
        struct gate_action act;
        uint32_t i;
        unsigned long lf = 0;
        int lm;

        block_zero(&act, (uint32_t)sizeof(act));
        lm = arm_raw_lock(&lf);
        for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++) {
            struct arm_gate *c = &g_gates[i];

            if (c->state != GATE_FREE && c->arm_id == req->arm_id &&
                c->tid == req->tid) {
                g = c;
                break;
            }
        }
        if (!g) {
            arm_raw_unlock(lf, lm);
            sidbg_trace_ctrl_unlock();
            return -SIDBG_ESRCH;
        }
        if (g->tw_pending) {
            g->state = GATE_DEAD;
            act.target_id = g->target_id;
        } else {
            act.event = g->event;
            act.task = g->task;
            act.target_id = g->target_id;
            block_zero(g, (uint32_t)sizeof(*g));
        }
        arm_raw_unlock(lf, lm);
        if (act.event)
            kf_unregister_hw_breakpoint(act.event);
        if (act.task)
            sidbg_task_put(act.task);
        if (act.target_id)
            (void)trace_target_stop_id_locked(act.target_id);
    }
    trace_probe_maybe_off();
    sidbg_trace_ctrl_unlock();
    return rc;
}

void trace_arm_on_task_exit(void *task)
{
    uint32_t tgid;
    uint32_t i;
    unsigned long lf = 0;
    int lm;

    if (!task)
        return;
    tgid = arm_pid_nr(task, SIDBG_ARM_TGID);
    lm = arm_raw_lock(&lf);
    for (i = 0; i < SIDBG_ARM_SLOTS; i++) {
        struct trace_arm *a = &g_arms[i];

        if (!a->used)
            continue;
        if (tgid && a->owner_tgid == tgid &&
            a->state != SIDBG_TRACE_ARM_STATE_STOPPED) {
            a->error = -SIDBG_ESRCH;
            arm_set_state_locked(a, SIDBG_TRACE_ARM_STATE_STOPPED);
        }
    }
    for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++) {
        struct arm_gate *g = &g_gates[i];
        struct trace_arm *a;

        if (g->state == GATE_FREE)
            continue;
        a = arm_find_id_locked(g->arm_id);
        if (g->task == task) {
            g->state = GATE_DEAD;
            g->live_regs = 0;
            if (g->target_id)
                trace_target_pause_id(g->target_id);
            if (g->event && !g->tw_pending) {
                g->tw_kind = GATE_TW_CLEANUP;
                g->tw_pending = 1;
                g->tw_next = 0;
                g->tw_func = arm_gate_work;
                if (kf_task_work_add(task, g, 1) != 0)
                    g->tw_pending = 0;
            }
            continue;
        }
        if (!a || a->state != SIDBG_TRACE_ARM_STATE_STOPPED)
            continue;
        if (g->state == GATE_GATED && !g->tw_pending && g->task) {
            g->state = GATE_DEAD;
            g->tw_kind = GATE_TW_CLEANUP;
            g->tw_pending = 1;
            g->tw_next = 0;
            g->tw_func = arm_gate_work;
            if (kf_task_work_add(g->task, g, 1) != 0)
                g->tw_pending = 0;
        } else if ((g->state == GATE_TRACING || g->state == GATE_HIT) &&
                   g->target_id) {
            g->state = GATE_DEAD;
            trace_target_pause_id(g->target_id);
        }
    }
    arm_raw_unlock(lf, lm);
}

void trace_arm_exit(void)
{
    struct gate_action actions[SIDBG_ARM_GATE_SLOTS];
    void *pool_blocks[SIDBG_ARM_SLOTS * SIDBG_ARM_GATE_SLOTS];
    uint32_t pool_bytes[SIDBG_ARM_SLOTS * SIDBG_ARM_GATE_SLOTS];
    uint32_t n_actions = 0;
    uint32_t n_pool = 0;
    uint32_t i;
    uint32_t j;
    unsigned long lf = 0;
    int lm;

    if (g_mmap_hooked && kf_vm_mmap_pgoff) {
        hook_unwrap(kf_vm_mmap_pgoff, 0, (void *)arm_mmap_after);
        g_mmap_hooked = 0;
    }
    g_probe_pinned = 0;
    if (g_fork_tp_on && kf_tp_sched_fork) {
        kf_tracepoint_probe_unregister(kf_tp_sched_fork, arm_fork_cb, 0);
        sidbg_tracepoint_sync_unregister();
        g_fork_tp_on = 0;
    }
    lm = arm_raw_lock(&lf);
    for (i = 0; i < SIDBG_ARM_GATE_SLOTS; i++) {
        struct arm_gate *g = &g_gates[i];

        if (g->state == GATE_FREE)
            continue;
        if (n_actions < SIDBG_ARM_GATE_SLOTS) {
            actions[n_actions].event = g->event;
            actions[n_actions].task = g->task;
            actions[n_actions].target_id = 0;
            n_actions++;
        }
        block_zero(g, (uint32_t)sizeof(*g));
    }
    for (i = 0; i < SIDBG_ARM_SLOTS; i++) {
        struct trace_arm *a = &g_arms[i];

        if (!a->used)
            continue;
        for (j = 0; j < SIDBG_ARM_GATE_SLOTS; j++) {
            if (a->rings[j].block && !a->rings[j].claimed &&
                n_pool < SIDBG_ARM_SLOTS * SIDBG_ARM_GATE_SLOTS) {
                pool_blocks[n_pool] = a->rings[j].block;
                pool_bytes[n_pool] = a->rings[j].bytes;
                n_pool++;
            }
        }
        block_zero(a, (uint32_t)sizeof(*a));
    }
    g_arm_armed = 0;
    g_arm_tgid_live = 0;
    arm_raw_unlock(lf, lm);

    for (i = 0; i < n_actions; i++) {
        if (actions[i].event)
            kf_unregister_hw_breakpoint(actions[i].event);
        if (actions[i].task)
            sidbg_task_put(actions[i].task);
    }
    for (i = 0; i < n_pool; i++)
        trace_ring_pool_free(pool_blocks[i], pool_bytes[i]);
}
