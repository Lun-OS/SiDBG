/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kallsyms.h>
#include <hook.h>
#include <linux/fs.h>

#include "core/api/uapi.h"
#include "core/log.h"
#include "core/defs/errno.h"
#include "core/uaccess.h"
#include "core/ksyms.h"
#include "mem/phys/phys.h"
#include "mem/walk/walk.h"
#include "bp/attr.h"
#include "bp/trace.h"
#include "bp/arm.h"
#include "bp/bp.h"
#include "bp/halt.h"
#include "bp/kfunc.h"
#include <linux/pid.h>
#include <linux/vmalloc.h>

#define SIDBG_BP_SLOTS      16
#define SIDBG_RING_ENTRIES  256
#define SIDBG_MAX_CPUS      64

/* attr.size follows the kernel generation: 112 before 5.10, 120 in
 * 5.10-5.14, 128 in 5.15-6.5, 136 from 6.6. KernelPatch exports kver as
 * major << 16 | minor << 8 | patch. */
extern uint32_t kver;

static uint32_t attr_size(void)
{
    uint32_t maj = (kver >> 16) & 0xff;
    uint32_t min = (kver >> 8) & 0xff;

    if (maj < 5 || (maj == 5 && min < 10))
        return 112u;
    if (maj == 5 && min < 15)
        return 120u;
    if (maj == 5 || (maj == 6 && min < 6))
        return 128u;
    return 136u;
}

enum slot_state {
    SLOT_FREE = 0,
    SLOT_DEAD,      /* event released by the kernel, pointer invalid */
    SLOT_LIVE,
};

struct bp_slot {
    uint32_t state;
    uint32_t kind;
    uint32_t mode;
    uint32_t type;
    uint32_t pid;
    uint32_t len;
    uint64_t addr;
    void *task;
    void *event;
    struct perf_event **cpu_events;
    void *cpu_evt[SIDBG_MAX_CPUS];
    uint64_t hit_count;
    struct sidbg_bp_regs window;
    uint64_t win_mask;
    uint32_t win_active;
    uint32_t uses_default;   /* event relies on the output hook */
};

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

static struct bp_slot g_slots[SIDBG_BP_SLOTS];
static struct sidbg_bp_log *g_ring;
static uint32_t g_ring_head;
static uint32_t g_ring_dropped;
static int g_probe_status;
static uint32_t g_active;
static uint32_t g_nr_cpus;
static uint32_t g_release_hooked;

static uint32_t perf_bp_type(uint32_t type)
{
    if (type == SIDBG_BP_TYPE_W)
        return SIDBG_HWBP_W;
    if (type == SIDBG_HWBP_RW)
        return SIDBG_HWBP_RW;
    if (type == SIDBG_BP_TYPE_RW)
        return SIDBG_HWBP_RW;
    return SIDBG_HWBP_X;
}

/* A kernel pointer that is not an ERR_PTR. */
static int ptr_ok(void *p)
{
    /* IS_ERR-style check only: raw percpu pointers may be small positive
     * values and kernel pointers large negative values. */
    return p && (uintptr_t)p < (uintptr_t)-4095;
}

static struct bp_slot *slot_of_event(void *event)
{
    int i;
    int c;

    for (i = 0; i < SIDBG_BP_SLOTS; i++) {
        struct bp_slot *s = &g_slots[i];

        if (s->state != SLOT_LIVE)
            continue;
        if (s->event == event)
            return s;
        for (c = 0; c < (int)g_nr_cpus; c++)
            if (s->cpu_evt[c] == event)
                return s;
    }
    return 0;
}

/* The kernel calls this on every perf event release; the slot pointer dies
 * here and CLEAR afterwards only drops the record. */
static void release_hook(hook_fargs1_t *fargs, void *udata)
{
    void *event = (void *)(uintptr_t)fargs->arg0;
    struct bp_slot *s;

    (void)udata;
    trace_arm_event_released(event);
    s = slot_of_event(event);
    if (!s)
        return;
    kpm_dbg("bp event released slot=%u\n", (unsigned)(s - g_slots));
    s->state = SLOT_DEAD;
    s->event = 0;
    s->cpu_events = 0;
}

void sidbg_bp_attr_fill_x(struct sidbg_perf_attr *pa, uint64_t addr)
{
    block_zero(pa, sizeof(*pa));
    pa->type = SIDBG_PERF_TYPE_BREAKPOINT;
    pa->size = attr_size();
    pa->flags = SIDBG_PA_PINNED | SIDBG_PA_EXCLUDE_HV |
                SIDBG_PA_EXCLUDE_KERNEL;
    pa->sample_period = 1;
    pa->bp_type = SIDBG_HWBP_X;
    pa->bp_addr = addr;
    pa->bp_len = 4;
}

static void attr_fill(struct sidbg_perf_attr *pa,
                      const struct sidbg_bp_req *req, uint64_t addr)
{
    block_zero(pa, sizeof(*pa));
    pa->type = SIDBG_PERF_TYPE_BREAKPOINT;
    pa->size = attr_size();
    /* Pinned and sampling: the callback runs on every hit. Kernel-space
     * breakpoints need exclude_kernel clear (hw_breakpoint_parse). */
    pa->flags = SIDBG_PA_PINNED | SIDBG_PA_EXCLUDE_HV;
    if (req->kind == SIDBG_BP_KIND_USER)
        pa->flags |= SIDBG_PA_EXCLUDE_KERNEL;
    pa->sample_period = 1;
    pa->bp_type = perf_bp_type(req->type);
    pa->bp_addr = addr;
    pa->bp_len = (req->type == SIDBG_BP_TYPE_X) ? 4 : req->len;
}

static void snapshot_regs(struct sidbg_bp_regs *out, void *regs)
{
    uint64_t *r = regs;

    block_copy(out->regs, r, sizeof(out->regs));
    out->sp = r[31];
    out->pc = r[32];
    out->pstate = r[33];
}

static void apply_window(struct bp_slot *s, void *regs)
{
    uint64_t *r = regs;
    int i;

    if (!s->win_active)
        return;
    for (i = 0; i < 31; i++)
        if (s->win_mask & (1ULL << i))
            r[i] = s->window.regs[i];
    if (s->win_mask & (1ULL << 31))
        r[31] = s->window.sp;
    if (s->win_mask & (1ULL << 32))
        r[32] = s->window.pc;
    if (s->win_mask & (1ULL << 33))
        r[33] = s->window.pstate;
}

static void ring_push(uint32_t slot, const struct sidbg_bp_regs *snap)
{
    struct sidbg_bp_log *e;
    struct bp_slot *s = &g_slots[slot];

    if (!g_ring) {
        g_ring_dropped++;
        return;
    }
    e = &g_ring[g_ring_head];
    block_zero(e, sizeof(*e));
    e->addr = s->addr;
    e->pid = s->pid;
    e->slot = slot;
    e->type = s->type;
    e->hit_count = (uint32_t)s->hit_count;
    block_copy(e->regs, snap->regs, sizeof(snap->regs));
    e->sp = snap->sp;
    e->pc = snap->pc;
    e->pstate = snap->pstate;
    g_ring_head = (g_ring_head + 1) % SIDBG_RING_ENTRIES;
}

static uint32_t g_cb_calls;
static uint32_t g_out_hooked;
static uint32_t g_out_need;
static uint32_t g_wp_hooked;
static uint32_t g_wp_calls;

/* Overflow handlers receive (event, sample_data, regs); the context is not
 * passed, so the slot is recovered from the event pointer. */
static void bp_record(struct bp_slot *s, void *regs)
{
    uint64_t *r = regs;
    struct sidbg_bp_regs snap;

    if (!s || s->state != SLOT_LIVE)
        return;

    s->hit_count++;
    snapshot_regs(&snap, regs);

    if (s->kind == SIDBG_BP_KIND_USER && (snap.pstate & 0xF) != 0)
        return;   /* kernel-mode entry on a user event: count only */

    /* HALT docks the thread; on failure the observe path records the hit. */
    if (s->mode == SIDBG_BP_MODE_HALT) {
        uint64_t pc = snap.pc;

        if (sidbg_trap_hit((uint32_t)(s - g_slots), s->type, s->pid,
                           s->addr, s->hit_count, regs) == 0)
            return;
        if (s->type == SIDBG_BP_TYPE_X)
            r[32] = pc + 4;
        ring_push((uint32_t)(s - g_slots), &snap);
        return;
    }

    apply_window(s, regs);

    /* X keeps the hit instruction from committing; W/RW already committed. */
    if (s->type == SIDBG_BP_TYPE_X && !(s->win_mask & (1ULL << 32)))
        r[32] = snap.pc + 4;

    ring_push((uint32_t)(s - g_slots), &snap);
}

static void bp_on_hit(void *event, void *data, void *regs)
{
    (void)data;

    g_cb_calls++;
    if (g_cb_calls <= 8 || (g_cb_calls & 0x3ff) == 0)
        kpm_dbg("bp cb n=%u\n", g_cb_calls);
    bp_record(slot_of_event(event), regs);
}

/* per_cpu_ptr is an inline macro on the kernel side; rebuild it from the
 * exported __per_cpu_offset array. */
static void *sidbg_cpu_evt(void *percpu_base, unsigned int cpu)
{
    uint64_t off = 0;
    uint64_t evt = 0;

    if (!kf_per_cpu_offset || !percpu_base)
        return 0;
    if (sidbg_copy_from_kn(&off, (const void *)(kf_per_cpu_offset +
                           cpu * 8), 8))
        return 0;
    evt = (uint64_t)(uintptr_t)percpu_base + off;
    if (sidbg_copy_from_kn(&evt, (const void *)evt, 8))
        return 0;
    if (!evt || evt >= 0xfffffffffffff000ULL)
        return 0;
    return (void *)(uintptr_t)evt;
}

/* W/RW events register with the kernel default overflow handler so the
 * kernel arms the single step that keeps the faulting access from
 * re-triggering the watchpoint; hits are recorded via the perf_bp_event
 * hook below. */

/* Possible CPUs from sysfs, in the "0-7" / "0-3,5-7" cpulist form. The
 * module cannot know the kernel's NR_CPUS, so the cpulist is the only
 * source that stays correct when nr_cpu_ids is compiled out. Returns 0
 * when the file cannot be read. */
static uint32_t cpu_count_sysfs(void)
{
    char buf[96];
    loff_t pos = 0;
    long n;
    uint32_t max = 0;
    uint32_t cur = 0;
    int have = 0;
    int i;
    void *f;

    if (!kf_filp_open || !kf_kernel_read || !kf_filp_close)
        return 0;
    f = (void *)kf_filp_open("/sys/devices/system/cpu/possible", 0, 0);
    if (!ptr_ok(f))
        return 0;
    n = (long)kf_kernel_read(f, buf, sizeof(buf) - 1, &pos);
    kf_filp_close(f, 0);
    if (n <= 0)
        return 0;
    buf[n] = 0;

    for (i = 0; i < (int)n; i++) {
        char c = buf[i];

        if (c >= '0' && c <= '9') {
            cur = cur * 10 + (uint32_t)(c - '0');
            have = 1;
        } else {
            if (have && cur > max)
                max = cur;
            cur = 0;
            have = 0;
        }
    }
    if (have && cur > max)
        max = cur;
    return max + 1;
}

static int probe(void)
{
    struct sidbg_perf_attr pa;
    void *task = 0;
    void *pid;
    void *evt;

    block_zero(&pa, sizeof(pa));
    pa.type = SIDBG_PERF_TYPE_BREAKPOINT;
    pa.size = attr_size();
    pa.flags = SIDBG_PA_PINNED | SIDBG_PA_EXCLUDE_KERNEL | SIDBG_PA_EXCLUDE_HV;
    pa.sample_period = 1;
    pa.bp_type = SIDBG_HWBP_W;
    pa.bp_addr = 0x1000;
    pa.bp_len = 1;

    pid = kf_find_get_pid(1);
    if (pid) {
        task = kf_get_pid_task(pid, 0);
        kf_put_pid(pid);
    }
    if (!task) {
        kpm_err("bp probe: pid 1 task unavailable\n");
        return -SIDBG_ENODEV;
    }

    evt = kf_register_user_hw_breakpoint(&pa, bp_on_hit, 0, task);
    if (!ptr_ok(evt)) {
        sidbg_task_put(task);
        kpm_err("bp probe: register failed %ld\n", (long)evt);
        return -SIDBG_ENODEV;
    }
    kf_perf_event_enable(evt);
    kf_unregister_hw_breakpoint(evt);
    sidbg_task_put(task);
    kpm_dbg("bp probe ok\n");
    return 0;
}

int sidbg_bp_init(void)
{
    long (*release)(void *);
    int rc;

    block_zero(g_slots, sizeof(g_slots));
    g_ring = kf_vmalloc((uint64_t)SIDBG_RING_ENTRIES * sizeof(*g_ring));
    if (!g_ring) {
        kpm_err("bp ring alloc failed\n");
        return -SIDBG_ENOMEM;
    }
    block_zero(g_ring, SIDBG_RING_ENTRIES * (uint32_t)sizeof(*g_ring));

    sidbg_trap_init();

    rc = probe();
    g_probe_status = (rc == 0) ? 1 : 2;

    {
        uint64_t v = 0;
        void *addr = (void *)kallsyms_lookup_name("nr_cpu_ids");
        uint32_t src = 0;

        if (addr && !sidbg_copy_from_kn(&v, addr, 4) && v) {
            g_nr_cpus = (uint32_t)v;
            src = 1;
        } else {
            g_nr_cpus = cpu_count_sysfs();
            src = g_nr_cpus ? 2 : 0;
        }
        if (!g_nr_cpus)
            g_nr_cpus = 8;
        if (g_nr_cpus > SIDBG_MAX_CPUS)
            g_nr_cpus = SIDBG_MAX_CPUS;
        kpm_dbg("bp cpus=%u src=%u\n", g_nr_cpus, src);
        (void)src;
    }

    release = (long (*)(void *))kallsyms_lookup_name("perf_event_release_kernel");
    if (release) {
        rc = (int)hook_wrap((void *)release, 1, release_hook, 0, 0);
        if (rc == 0)
            g_release_hooked = 1;
        else
            kpm_err("bp release hook failed rc=%d\n", rc);
    } else {
        kpm_err("bp release symbol missing\n");
    }

    rc = sidbg_trace_init();
    kpm_dbg("bp init probe=%d ring=%u cpus=%u hook=%d\n",
             g_probe_status, SIDBG_RING_ENTRIES, g_nr_cpus,
             g_release_hooked);
    return rc;
}

/* The report hook is installed only while an event that relies on it is
 * live, and unwrapped before any other exit work. */

static void wp_pre_hook(hook_fargs2_t *fargs, void *udata)
{
    (void)fargs;
    (void)udata;
    g_wp_calls++;
    if (g_wp_calls <= 8 || (g_wp_calls & 0x3ff) == 0)
        kpm_dbg("wp exc n=%u addr=%llx esr=%llx\n", g_wp_calls,
                fargs->arg0, fargs->arg1);
}

/* Pre-hook on the kernel breakpoint report path: called for every hardware
 * breakpoint hit before the sampling gates in perf_bp_event, so W/RW and
 * wide events record here. X events record in their own overflow handler. */
static void bpev_pre_hook(hook_fargs2_t *fargs, void *udata)
{
    struct bp_slot *s;
    void *evt = (void *)(uintptr_t)fargs->arg0;

    (void)udata;
    if (!g_active)
        return;
    s = slot_of_event(evt);
    if (s && s->uses_default)
        bp_record(s, (void *)(uintptr_t)fargs->arg1);
}


static int sidbg_out_hook_on(void)
{
    int rc;
    void *bpev = (void *)kallsyms_lookup_name("perf_bp_event");

    if (g_out_hooked)
        return 0;
    if (!bpev)
        return -SIDBG_ENODEV;
    rc = (int)hook_wrap(bpev, 2, bpev_pre_hook, 0, 0);
    if (rc != 0)
        return rc;
    g_out_hooked = 1;
    {
        void *wp = (void *)kallsyms_lookup_name("watchpoint_handler");

        if (wp && hook_wrap(wp, 2, wp_pre_hook, 0, 0) == 0)
            g_wp_hooked = 1;
    }
    return 0;
}

static void sidbg_out_hook_off(void)
{
    void *bpev = (void *)kallsyms_lookup_name("perf_bp_event");

    if (!g_out_hooked)
        return;
    if (bpev)
        hook_unwrap(bpev, bpev_pre_hook, 0);
    if (g_wp_hooked) {
        void *wp = (void *)kallsyms_lookup_name("watchpoint_handler");

        if (wp)
            hook_unwrap(wp, wp_pre_hook, 0);
        g_wp_hooked = 0;
    }
    g_out_hooked = 0;
    kpm_dbg("bp cb total=%u wp=%u\n", g_cb_calls, g_wp_calls);
}

void sidbg_bp_exit(void)
{
    int i;

    sidbg_trace_exit();
    sidbg_kfunc_exit();
    sidbg_out_hook_off();

    for (i = 0; i < SIDBG_BP_SLOTS; i++)
        if (g_slots[i].state != SLOT_FREE)
            sidbg_bp_clear((uint32_t)i);

    sidbg_trap_exit();

    if (g_release_hooked) {
        void *release = (void *)kallsyms_lookup_name("perf_event_release_kernel");

        hook_unwrap(release, release_hook, 0);
        g_release_hooked = 0;
    }
    if (g_ring)
        kf_vfree(g_ring);
    g_ring = 0;
}

long sidbg_bp_set(const struct sidbg_bp_req *req)
{
    struct bp_slot *s = 0;
    struct sidbg_perf_attr pa;
    void *pid;
    void *task = 0;
    void *evt;
    struct perf_event **wide;
    int i;

    if (g_probe_status != 1)
        return -SIDBG_ENODEV;
    if (req->rsvd || req->len == 0)
        return -SIDBG_EINVAL;
    if (req->mode == SIDBG_BP_MODE_HALT && req->kind == SIDBG_BP_KIND_KERNEL)
        return -SIDBG_EINVAL;
    /* Docking is execution-only: W/RW relies on the kernel's own single
     * step handling, which only the default overflow handler provides. */
    if (req->mode == SIDBG_BP_MODE_HALT && req->type != SIDBG_BP_TYPE_X)
        return -SIDBG_EINVAL;
    if (req->type != SIDBG_BP_TYPE_X && !kf_default_overflow)
        return -SIDBG_EINVAL;
    if (req->type != SIDBG_BP_TYPE_X &&
        req->len != 1 && req->len != 2 && req->len != 4 && req->len != 8)
        return -SIDBG_EINVAL;
    if (req->kind == SIDBG_BP_KIND_KERNEL &&
        !sidbg_phys_to_kimg(req->addr & ~0xfffull))
        return -SIDBG_EFAULT;

    for (i = 0; i < SIDBG_BP_SLOTS; i++)
        if (g_slots[i].state == SLOT_FREE) {
            s = &g_slots[i];
            break;
        }
    if (!s)
        return -SIDBG_ENOMEM;

    /* Kernel-space addresses arrive as physical addresses and are armed at
     * the kimage alias, where the kernel executes its symbols. */
    if (req->kind == SIDBG_BP_KIND_KERNEL)
        s->addr = sidbg_phys_to_kimg(req->addr & ~0xfffull) + (req->addr & 0xfff);
    else
        s->addr = req->addr;
    attr_fill(&pa, req, s->addr);
    s->uses_default = (req->kind == SIDBG_BP_KIND_KERNEL ||
                       req->type != SIDBG_BP_TYPE_X);
    if (s->uses_default) {
        g_out_need++;
        if (sidbg_out_hook_on() != 0) {
            g_out_need--;
            return -SIDBG_ENODEV;
        }
    }

    if (req->kind == SIDBG_BP_KIND_USER) {
        pid = kf_find_get_pid((int)req->pid);
        if (!pid)
            return -SIDBG_ESRCH;
        task = kf_get_pid_task(pid, 0);
        kf_put_pid(pid);
        if (!task)
            return -SIDBG_ESRCH;

        {
            void *handler = (req->type == SIDBG_BP_TYPE_X)
                            ? (void *)bp_on_hit : kf_default_overflow;

            evt = kf_register_user_hw_breakpoint(&pa, handler, s, task);
        }
        if (!ptr_ok(evt)) {
            sidbg_task_put(task);
            s->uses_default = 0;
            g_out_need--;
            if (!g_out_need)
                sidbg_out_hook_off();
            kpm_err("bp register failed %ld pid=%u\n", (long)evt, req->pid);
            return -SIDBG_ENODEV;
        }
        kf_perf_event_enable(evt);
        s->event = evt;
        s->task = task;
        {
            uint64_t wvr = 0;
            uint64_t wcr = 0;

            asm volatile("mrs %0, dbgwvr0_el1" : "=r"(wvr));
            asm volatile("mrs %0, dbgwcr0_el1" : "=r"(wcr));
            kpm_dbg("diag: user wvr0=%llx wcr0=%llx addr=%llx\n",
                    wvr, wcr, s->addr);
        }
    } else {
        wide = kf_register_wide_hw_breakpoint(&pa, kf_default_overflow, s);
        if (!ptr_ok(wide)) {
            s->uses_default = 0;
            g_out_need--;
            if (!g_out_need)
                sidbg_out_hook_off();
            kpm_err("bp wide register failed %ld\n", (long)wide);
            return -SIDBG_ENODEV;
        }
        for (i = 0; i < (int)g_nr_cpus; i++) {
            void *evt = sidbg_cpu_evt(wide, (unsigned int)i);

            if (i < 4)
                kpm_dbg("wide cpu=%u evt=%llx\n", i, (uint64_t)(uintptr_t)evt);
            if (evt) {
                s->cpu_evt[i] = evt;
                kf_perf_event_enable(evt);
            }
        }
        {
            uint64_t wvr = 0;
            uint64_t wcr = 0;

            asm volatile("mrs %0, dbgwvr0_el1" : "=r"(wvr));
            asm volatile("mrs %0, dbgwcr0_el1" : "=r"(wcr));
            kpm_dbg("diag: wvr0=%llx wcr0=%llx\n", wvr, wcr);
        }
        s->cpu_events = wide;
    }

    s->state = SLOT_LIVE;
    s->kind = req->kind;
    s->mode = req->mode;
    s->type = req->type;
    s->pid = req->pid;
    s->len = (req->type == SIDBG_BP_TYPE_X) ? 4 : (uint32_t)req->len;
    g_active++;
    kpm_dbg("bp set slot=%u kind=%u mode=%u type=%u pid=%u addr=%llx len=%u\n",
             (unsigned)(s - g_slots), req->kind, req->mode, req->type,
             req->pid, (unsigned long long)s->addr, s->len);
    return (long)(s - g_slots);
}

long sidbg_bp_clear(uint32_t idx)
{
    struct bp_slot *s;
    int i;

    if (idx >= SIDBG_BP_SLOTS || g_slots[idx].state == SLOT_FREE)
        return -SIDBG_EINVAL;
    s = &g_slots[idx];

    if (s->state == SLOT_LIVE) {
        if (s->kind == SIDBG_BP_KIND_USER) {
            if (ptr_ok(s->event))
                kf_unregister_hw_breakpoint(s->event);
            if (s->task)
                sidbg_task_put(s->task);
        } else if (ptr_ok(s->cpu_events)) {
            for (i = 0; i < (int)g_nr_cpus; i++) {
                void *evt = s->cpu_evt[i];

                if (evt)
                    kf_perf_event_disable(evt);
            }
            kf_unregister_wide_hw_breakpoint(s->cpu_events);
        }
    }
    {
        uint32_t used = s->uses_default;

        block_zero(s, sizeof(*s));
        if (used && g_out_need) {
            g_out_need--;
            if (!g_out_need)
                sidbg_out_hook_off();
        }
    }
    g_active--;
    return 0;
}

long sidbg_bp_list(const struct sidbg_bp_list_req *req)
{
    struct sidbg_bp_slot out[SIDBG_BP_SLOTS];
    uint32_t n = 0;
    int i;

    for (i = 0; i < SIDBG_BP_SLOTS && n < req->max; i++) {
        if (g_slots[i].state == SLOT_FREE)
            continue;
        out[n].idx = (uint32_t)i;
        out[n].kind = g_slots[i].kind;
        out[n].mode = g_slots[i].mode;
        out[n].type = g_slots[i].type;
        out[n].pid = g_slots[i].pid;
        out[n].alive = (g_slots[i].state == SLOT_LIVE);
        out[n].addr = g_slots[i].addr;
        out[n].len = g_slots[i].len;
        out[n].hit_count = (uint32_t)g_slots[i].hit_count;
        n++;
    }
    if (n && sidbg_buf_write((void *)(uintptr_t)req->buf, out,
                             n * sizeof(out[0])))
        return -SIDBG_EFAULT;
    return (long)n;
}

long sidbg_bp_info(struct sidbg_bp_info *out)
{
    out->probe_status = g_probe_status;
    out->active = g_active;
    out->ring_dropped = g_ring_dropped;
    out->traps_active = 0;
    out->rsvd = 0;
    out->buf_ptr = 0;
    return 0;
}

long sidbg_bp_info_out(void *dst)
{
    struct sidbg_bp_info info;
    long r;

    r = sidbg_bp_info(&info);
    if (r)
        return r;
    if (sidbg_buf_write(dst, &info, sizeof(info)))
        return -SIDBG_EFAULT;
    return 0;
}

long sidbg_bp_log_fetch(const struct sidbg_bp_list_req *req)
{
    uint32_t n;

    if (req->max > SIDBG_RING_ENTRIES)
        return -SIDBG_EINVAL;
    if (!g_ring)
        return 0;

    for (n = 0; n < req->max; n++) {
        uint32_t pos = (g_ring_head + SIDBG_RING_ENTRIES - 1 - n)
                       % SIDBG_RING_ENTRIES;
        struct sidbg_bp_log *e = &g_ring[pos];

        if (!e->hit_count && !e->pc && !e->addr)
            break;
        if (sidbg_buf_write((void *)(uintptr_t)(req->buf +
                             n * sizeof(*e)), e, sizeof(*e)))
            return -SIDBG_EFAULT;
    }
    return (long)n;
}

void sidbg_bp_log_clear(void)
{
    if (g_ring)
        block_zero(g_ring, SIDBG_RING_ENTRIES * (uint32_t)sizeof(*g_ring));
    g_ring_head = 0;
    g_ring_dropped = 0;
}

long sidbg_bp_regmod_set(const struct sidbg_bp_regmod_req *req)
{
    struct bp_slot *s;

    if (req->idx >= SIDBG_BP_SLOTS || g_slots[req->idx].state == SLOT_FREE)
        return -SIDBG_EINVAL;
    s = &g_slots[req->idx];
    /* The request was copied from user memory with the registers inline. */
    block_copy(&s->window, req->regs, sizeof(s->window));
    s->win_mask = req->mask;
    s->win_active = (req->mask != 0);
    return 0;
}
