/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kallsyms.h>
#include <linux/fs.h>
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

#define SIDBG_PIDTYPE_PID   0
#define SIDBG_PIDTYPE_TGID  1

/* Each cpu owns one ring per kind. step producers run in the debug
 * exception context with IRQs masked and are lock-free; syscall and kfunc
 * producers can be preempted and take the per-cpu raw spinlock. Readers
 * snapshot the monotonic total and verify the event seq around the copy. */
struct trace_cpu_ring {
    struct sidbg_trace_step *step;
    uint64_t step_total;
    struct sidbg_trace_sys *sys;
    uint64_t sys_total;
    struct sidbg_trace_kfunc *kfunc;
    uint64_t kfunc_total;
    uint32_t lock;
};

struct fetch_slot {
    void *ring;
    uint64_t total;
    uint64_t k;
    uint64_t seq;
    uint32_t active;
};

static struct trace_cpu_ring *g_rings;
static uint32_t g_nr_cpus;
static int g_cpu_reg;               /* 1 = tpidr_el1, 2 = tpidr_el2 */
static void *g_step_buf;
static void *g_sys_buf;
static void *g_kfunc_buf;
static int g_fp_ok = -1;
static uint64_t g_seq;
static uint32_t g_ctrl_busy;

static struct trace_target g_step_targets[SIDBG_TRACE_TARGETS];
static uint32_t g_step_targets_n;
static uint32_t g_step_gen;
static uint32_t g_step_tbl_lock;
static struct trace_target g_sys_targets[SIDBG_TRACE_TARGETS];
static uint32_t g_sys_targets_n;
static uint32_t g_sys_gen;
static uint32_t g_sys_tbl_lock;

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

static uint64_t load_acq64(const void *p)
{
    uint64_t v;

    asm volatile("ldar %0, [%1]" : "=r"(v) : "r"(p) : "memory");
    return v;
}

static void store_rel64(void *p, uint64_t v)
{
    asm volatile("stlr %0, [%1]" :: "r"(v), "r"(p) : "memory");
}

static uint32_t load_acq32(const void *p)
{
    uint32_t v;

    asm volatile("ldar %w0, [%1]" : "=r"(v) : "r"(p) : "memory");
    return v;
}

static void store_rel32(void *p, uint32_t v)
{
    asm volatile("stlr %w0, [%1]" :: "r"(v), "r"(p) : "memory");
}

static uint32_t atomic_inc32(void *p)
{
    uint32_t old;
    uint32_t newv;
    uint32_t err;

    asm volatile(
        "1: ldaxr %w[old], [%[mem]]\n"
        "   add   %w[new], %w[old], #1\n"
        "   stlxr %w[err], %w[new], [%[mem]]\n"
        "   cbnz  %w[err], 1b\n"
        : [old] "=&r"(old), [new] "=&r"(newv), [err] "=&r"(err)
        : [mem] "r"(p)
        : "memory");
    return old;
}

static uint32_t atomic_xchg32(void *p, uint32_t v)
{
    uint32_t old;
    uint32_t err;

    asm volatile(
        "1: ldaxr %w[old], [%[mem]]\n"
        "   stlxr %w[err], %w[new], [%[mem]]\n"
        "   cbnz  %w[err], 1b\n"
        : [old] "=&r"(old), [err] "=&r"(err)
        : [new] "r"(v), [mem] "r"(p)
        : "memory");
    return old;
}

static uint64_t seq_next(void)
{
    uint64_t old;
    uint64_t newv;
    uint32_t err;

    asm volatile(
        "1: ldaxr %[old], [%[mem]]\n"
        "   add   %[new], %[old], #1\n"
        "   stlxr %w[err], %[new], [%[mem]]\n"
        "   cbnz  %w[err], 1b\n"
        : [old] "=&r"(old), [new] "=&r"(newv), [err] "=&r"(err)
        : [mem] "r"(&g_seq)
        : "memory");
    return old + 1;
}

static int raw_lock(void *lock, unsigned long *flags)
{
    if (kf_raw_spin_lock_irqsave && kf_raw_spin_unlock_irqrestore) {
        *flags = kf_raw_spin_lock_irqsave(lock);
        return 1;
    }
    if (kf_raw_spin_lock && kf_raw_spin_unlock) {
        kf_raw_spin_lock(lock);
        *flags = 0;
        return 2;
    }
    *flags = 0;
    return 0;
}

static void raw_unlock(void *lock, unsigned long flags, int mode)
{
    if (mode == 1)
        kf_raw_spin_unlock_irqrestore(lock, flags);
    else if (mode == 2)
        kf_raw_spin_unlock(lock);
}

int trace_lock_ok(void)
{
    return (kf_raw_spin_lock_irqsave && kf_raw_spin_unlock_irqrestore) ||
           (kf_raw_spin_lock && kf_raw_spin_unlock);
}

int trace_fpsimd_ok(void)
{
    uint64_t pfr;

    if (g_fp_ok < 0) {
        asm volatile("mrs %0, id_aa64pfr0_el1" : "=r"(pfr));
        g_fp_ok = (kf_fpsimd_save_state &&
                   ((pfr >> 16) & 0xf) != 0xf) ? 1 : 0;
    }
    return g_fp_ok;
}

/* Serializes ioctl-side structural changes and fetch. It is a busy flag
 * rather than a spinlock because vmalloc and user copies may sleep. */
static int ctrl_lock(void)
{
    int i;

    for (i = 0; i < 100000; i++) {
        if (atomic_xchg32(&g_ctrl_busy, 1) == 0)
            return 0;
        asm volatile("yield" ::: "memory");
    }
    return -SIDBG_EBUSY;
}

static void ctrl_unlock(void)
{
    store_rel32(&g_ctrl_busy, 0);
}

static int trace_ptr_ok(void *p)
{
    return p && (uintptr_t)p < (uintptr_t)-4095;
}

/* Possible CPUs from sysfs, same fallback as bp.c. */
static uint32_t trace_cpu_count_sysfs(void)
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
    if (!trace_ptr_ok(f))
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

static int trace_cpu_match(uint64_t tp, uint32_t *out)
{
    const uint64_t *off = (const uint64_t *)kf_per_cpu_offset;
    uint32_t i;

    if (!off)
        return 0;
    for (i = 0; i < g_nr_cpus; i++) {
        if (off[i] == tp) {
            *out = i;
            return 1;
        }
    }
    return 0;
}

/* Picks the sysreg that carries __my_cpu_offset once at init. tpidr_el1
 * is tried first; a miss with a valid offset table means the kernel runs
 * with VHE and uses tpidr_el2. */
static void trace_cpus_init(void)
{
    uint64_t v = 0;
    uint64_t tp = 0;
    void *addr;
    uint32_t i = 0;
    int src = 0;

    if (g_nr_cpus)
        return;
    addr = (void *)kallsyms_lookup_name("nr_cpu_ids");
    if (addr && !sidbg_copy_from_kn(&v, addr, 4) && v) {
        g_nr_cpus = (uint32_t)v;
        src = 1;
    } else {
        g_nr_cpus = trace_cpu_count_sysfs();
        src = g_nr_cpus ? 2 : 0;
    }
    if (!g_nr_cpus)
        g_nr_cpus = 8;
    if (g_nr_cpus > SIDBG_TRACE_MAX_CPUS)
        g_nr_cpus = SIDBG_TRACE_MAX_CPUS;

    if (kf_per_cpu_offset) {
        asm volatile("mrs %0, tpidr_el1" : "=r"(tp));
        if (trace_cpu_match(tp, &i)) {
            g_cpu_reg = 1;
        } else {
            asm volatile("mrs %0, tpidr_el2" : "=r"(tp));
            if (trace_cpu_match(tp, &i))
                g_cpu_reg = 2;
        }
    }
    kpm_dbg("trace cpus=%u src=%d reg=%d\n", g_nr_cpus, src, g_cpu_reg);
    (void)src;
}

uint32_t sidbg_trace_cpu(void)
{
    uint64_t tp = 0;
    uint32_t i = 0;

    if (g_cpu_reg == 1)
        asm volatile("mrs %0, tpidr_el1" : "=r"(tp));
    else if (g_cpu_reg == 2)
        asm volatile("mrs %0, tpidr_el2" : "=r"(tp));
    else
        return 0;
    if (trace_cpu_match(tp, &i))
        return i;
    return 0;
}

static int trace_pid_nr(void *task, int type)
{
    if (!kf_task_pid_nr_ns || !task)
        return 0;
    return kf_task_pid_nr_ns(task, type, 0);
}

void trace_hdr_fill(struct sidbg_trace_hdr *h, void *task, uint32_t cpu,
                    uint16_t flags, uint32_t fallback_pid)
{
    uint32_t tgid = (uint32_t)trace_pid_nr(task, SIDBG_PIDTYPE_TGID);
    uint32_t tid = (uint32_t)trace_pid_nr(task, SIDBG_PIDTYPE_PID);

    if (!tgid)
        tgid = fallback_pid;
    if (!tid)
        tid = fallback_pid;
    h->ts = kpm_now_ns();
    h->seq = seq_next();
    h->tgid = tgid;
    h->tid = tid;
    h->cpu = cpu;
    h->flags = flags;
    h->rsvd = 0;
}

/* ---- per-cpu ring storage ---- */

static void *ring_alloc_buf(uint32_t entries, uint32_t esz)
{
    uint64_t total = (uint64_t)g_nr_cpus * entries * esz;
    void *p;

    if (!g_nr_cpus)
        return 0;
    p = kf_vmalloc(total);
    if (!p)
        return 0;
    block_zero(p, (uint32_t)total);
    return p;
}

static int trace_step_ring_alloc(void)
{
    uint32_t c;

    if (!g_rings)
        return -SIDBG_ENOMEM;
    if (g_step_buf)
        return 0;
    g_step_buf = ring_alloc_buf(SIDBG_TRACE_STEP_ENTRIES,
                                sizeof(struct sidbg_trace_step));
    if (!g_step_buf)
        return -SIDBG_ENOMEM;
    for (c = 0; c < g_nr_cpus; c++) {
        g_rings[c].step = (struct sidbg_trace_step *)((char *)g_step_buf +
            (uint64_t)c * SIDBG_TRACE_STEP_ENTRIES *
            sizeof(struct sidbg_trace_step));
        g_rings[c].step_total = 0;
    }
    return 0;
}

static void trace_step_ring_free(void)
{
    uint32_t c;

    if (!g_step_buf)
        return;
    kf_vfree(g_step_buf);
    g_step_buf = 0;
    for (c = 0; c < g_nr_cpus; c++) {
        g_rings[c].step = 0;
        g_rings[c].step_total = 0;
    }
}

static int trace_sys_ring_alloc(void)
{
    uint32_t c;

    if (!g_rings)
        return -SIDBG_ENOMEM;
    if (g_sys_buf)
        return 0;
    g_sys_buf = ring_alloc_buf(SIDBG_TRACE_SYS_ENTRIES,
                               sizeof(struct sidbg_trace_sys));
    if (!g_sys_buf)
        return -SIDBG_ENOMEM;
    for (c = 0; c < g_nr_cpus; c++) {
        g_rings[c].sys = (struct sidbg_trace_sys *)((char *)g_sys_buf +
            (uint64_t)c * SIDBG_TRACE_SYS_ENTRIES *
            sizeof(struct sidbg_trace_sys));
        g_rings[c].sys_total = 0;
    }
    return 0;
}

/* Tracepoint callbacks are RCU-protected; wait for a grace period before
 * releasing the buffer. Without synchronize_rcu the buffer stays resident
 * until module exit instead of risking a use-after-free. */
static void trace_sys_ring_free(int force)
{
    uint32_t c;

    if (!g_sys_buf)
        return;
    if (kf_synchronize_rcu)
        kf_synchronize_rcu();
    else if (!force)
        return;
    kf_vfree(g_sys_buf);
    g_sys_buf = 0;
    for (c = 0; c < g_nr_cpus; c++) {
        g_rings[c].sys = 0;
        g_rings[c].sys_total = 0;
    }
}

int trace_kfunc_ring_alloc(void)
{
    uint32_t c;

    if (!g_rings)
        return -SIDBG_ENOMEM;
    if (g_kfunc_buf)
        return 0;
    g_kfunc_buf = ring_alloc_buf(SIDBG_TRACE_KFUNC_ENTRIES,
                                 sizeof(struct sidbg_trace_kfunc));
    if (!g_kfunc_buf)
        return -SIDBG_ENOMEM;
    for (c = 0; c < g_nr_cpus; c++) {
        g_rings[c].kfunc = (struct sidbg_trace_kfunc *)((char *)g_kfunc_buf +
            (uint64_t)c * SIDBG_TRACE_KFUNC_ENTRIES *
            sizeof(struct sidbg_trace_kfunc));
        g_rings[c].kfunc_total = 0;
    }
    return 0;
}

static void trace_kfunc_ring_free_impl(int force)
{
    uint32_t c;

    if (!g_kfunc_buf)
        return;
    if (kf_synchronize_rcu)
        kf_synchronize_rcu();
    else if (!force)
        return;
    kf_vfree(g_kfunc_buf);
    g_kfunc_buf = 0;
    for (c = 0; c < g_nr_cpus; c++) {
        g_rings[c].kfunc = 0;
        g_rings[c].kfunc_total = 0;
    }
}

void trace_kfunc_ring_free(void)
{
    trace_kfunc_ring_free_impl(0);
}

static void *kind_ring(struct trace_cpu_ring *r, uint32_t kind)
{
    if (kind == SIDBG_TRACE_KIND_STEP)
        return r->step;
    if (kind == SIDBG_TRACE_KIND_SYSCALL)
        return r->sys;
    if (kind == SIDBG_TRACE_KIND_KFUNC)
        return r->kfunc;
    return 0;
}

static void *kind_total(struct trace_cpu_ring *r, uint32_t kind)
{
    if (kind == SIDBG_TRACE_KIND_STEP)
        return &r->step_total;
    if (kind == SIDBG_TRACE_KIND_SYSCALL)
        return &r->sys_total;
    if (kind == SIDBG_TRACE_KIND_KFUNC)
        return &r->kfunc_total;
    return 0;
}

static uint32_t kind_entries(uint32_t kind)
{
    if (kind == SIDBG_TRACE_KIND_STEP)
        return SIDBG_TRACE_STEP_ENTRIES;
    if (kind == SIDBG_TRACE_KIND_SYSCALL)
        return SIDBG_TRACE_SYS_ENTRIES;
    return SIDBG_TRACE_KFUNC_ENTRIES;
}

static uint32_t kind_esz(uint32_t kind)
{
    if (kind == SIDBG_TRACE_KIND_STEP)
        return (uint32_t)sizeof(struct sidbg_trace_step);
    if (kind == SIDBG_TRACE_KIND_SYSCALL)
        return (uint32_t)sizeof(struct sidbg_trace_sys);
    return (uint32_t)sizeof(struct sidbg_trace_kfunc);
}

/* ---- push ---- */

void trace_step_push(uint32_t cpu, const struct sidbg_trace_step *e)
{
    struct trace_cpu_ring *r;
    uint64_t t;

    if (!g_rings || cpu >= g_nr_cpus)
        return;
    r = &g_rings[cpu];
    if (!r->step)
        return;
    t = r->step_total;
    block_copy(&r->step[t % SIDBG_TRACE_STEP_ENTRIES], e, sizeof(*e));
    store_rel64(&r->step_total, t + 1);
}

void trace_sys_push(const struct sidbg_trace_sys *e)
{
    struct trace_cpu_ring *r;
    uint32_t cpu = e->hdr.cpu;
    unsigned long flags = 0;
    int mode;
    uint64_t t;

    if (!g_rings || cpu >= g_nr_cpus)
        return;
    r = &g_rings[cpu];
    if (!r->sys)
        return;
    mode = raw_lock(&r->lock, &flags);
    t = r->sys_total;
    block_copy(&r->sys[t % SIDBG_TRACE_SYS_ENTRIES], e, sizeof(*e));
    store_rel64(&r->sys_total, t + 1);
    raw_unlock(&r->lock, flags, mode);
}

void trace_kfunc_push(const struct sidbg_trace_kfunc *e)
{
    struct trace_cpu_ring *r;
    uint32_t cpu = e->hdr.cpu;
    unsigned long flags = 0;
    int mode;
    uint64_t t;

    if (!g_rings || cpu >= g_nr_cpus)
        return;
    r = &g_rings[cpu];
    if (!r->kfunc)
        return;
    mode = raw_lock(&r->lock, &flags);
    t = r->kfunc_total;
    block_copy(&r->kfunc[t % SIDBG_TRACE_KFUNC_ENTRIES], e, sizeof(*e));
    store_rel64(&r->kfunc_total, t + 1);
    raw_unlock(&r->lock, flags, mode);
}

/* ---- fetch ---- */

static uint64_t ring_seq_at(const void *ring, uint64_t k, uint32_t entries,
                            uint32_t esz)
{
    const char *slot = (const char *)ring +
        (k % entries) * (uint64_t)esz;

    return load_acq64(slot);
}

static int ring_copy_event(void *dst, const void *ring, uint64_t k,
                           uint32_t entries, uint32_t esz, uint64_t *seq_out)
{
    int attempt;

    for (attempt = 0; attempt < 3; attempt++) {
        const char *slot = (const char *)ring +
            (k % entries) * (uint64_t)esz;
        uint64_t s1 = load_acq64(slot);
        uint64_t s2;

        block_copy(dst, slot, esz);
        s2 = load_acq64(slot);
        if (s1 && s1 == s2) {
            *seq_out = s1;
            return 0;
        }
    }
    return -1;
}

static void fetch_advance(struct fetch_slot *st, uint32_t entries,
                          uint32_t esz, uint64_t cursor)
{
    uint64_t seq;

    while (st->k < st->total) {
        seq = ring_seq_at(st->ring, st->k, entries, esz);
        if (seq > cursor) {
            st->seq = seq;
            st->active = 1;
            return;
        }
        st->k++;
    }
    st->active = 0;
}

static long trace_fetch_kind(uint32_t kind,
                             const struct sidbg_trace_list_req *req)
{
    struct fetch_slot st[SIDBG_TRACE_MAX_CPUS];
    union {
        struct sidbg_trace_step step;
        struct sidbg_trace_sys sys;
        struct sidbg_trace_kfunc kfunc;
    } ev;
    uint32_t entries = kind_entries(kind);
    uint32_t esz = kind_esz(kind);
    uint32_t cpu;
    uint32_t n = 0;
    uint32_t guard = 0;
    uint32_t guard_max;
    uint64_t cursor = req->cursor;

    if (!g_rings)
        return 0;
    if (req->max > entries)
        return -SIDBG_EINVAL;
    for (cpu = 0; cpu < g_nr_cpus; cpu++) {
        struct trace_cpu_ring *r = &g_rings[cpu];
        uint64_t total;
        uint64_t fill;

        st[cpu].active = 0;
        st[cpu].ring = kind_ring(r, kind);
        if (!st[cpu].ring)
            continue;
        total = load_acq64(kind_total(r, kind));
        fill = total < entries ? total : entries;
        st[cpu].total = total;
        st[cpu].k = total - fill;
        fetch_advance(&st[cpu], entries, esz, cursor);
    }

    guard_max = req->max * 4u + 64u;
    while (n < req->max) {
        int best = -1;
        uint64_t best_seq = 0;
        uint64_t cseq = 0;
        uint32_t i;

        if (guard++ > guard_max)
            break;
        for (i = 0; i < g_nr_cpus; i++) {
            if (!st[i].active)
                continue;
            if (best < 0 || st[i].seq < best_seq) {
                best = (int)i;
                best_seq = st[i].seq;
            }
        }
        if (best < 0)
            break;
        if (ring_copy_event(&ev, st[best].ring, st[best].k, entries, esz,
                            &cseq) != 0) {
            st[best].k++;
            fetch_advance(&st[best], entries, esz, cursor);
            continue;
        }
        if (cseq <= cursor) {
            st[best].k++;
            fetch_advance(&st[best], entries, esz, cursor);
            continue;
        }
        if (cseq != st[best].seq) {
            /* Slot was overwritten during the copy: re-select with the
             * sequence actually read. */
            st[best].seq = cseq;
            continue;
        }
        if (sidbg_buf_write((void *)(uintptr_t)(req->buf + (uint64_t)n * esz),
                            &ev, esz))
            return -SIDBG_EFAULT;
        n++;
        st[best].k++;
        fetch_advance(&st[best], entries, esz, cursor);
    }
    return (long)n;
}

long trace_kfunc_fetch(const struct sidbg_trace_list_req *req)
{
    return trace_fetch_kind(SIDBG_TRACE_KIND_KFUNC, req);
}

static void trace_clear_kind(uint32_t kind)
{
    uint32_t cpu;

    if (!g_rings)
        return;
    for (cpu = 0; cpu < g_nr_cpus; cpu++) {
        struct trace_cpu_ring *r = &g_rings[cpu];
        unsigned long flags = 0;
        int mode = raw_lock(&r->lock, &flags);

        store_rel64(kind_total(r, kind), 0);
        raw_unlock(&r->lock, flags, mode);
    }
}

void trace_kfunc_clear(void)
{
    trace_clear_kind(SIDBG_TRACE_KIND_KFUNC);
}

/* ---- target tables ---- */

static void table_write_begin(uint32_t *gen)
{
    atomic_inc32(gen);
    asm volatile("dmb ish" ::: "memory");
}

static void table_write_end(uint32_t *gen)
{
    asm volatile("dmb ish" ::: "memory");
    atomic_inc32(gen);
}

static struct trace_target *target_find(struct trace_target *tbl,
                                        uint32_t *np, uint32_t *genp,
                                        void *task)
{
    int attempt;

    for (attempt = 0; attempt < 4; attempt++) {
        uint32_t g1 = load_acq32(genp);
        uint32_t n;
        uint32_t i;

        if (g1 & 1)
            continue;
        n = *np;
        if (n > SIDBG_TRACE_TARGETS)
            n = SIDBG_TRACE_TARGETS;
        for (i = 0; i < n; i++) {
            struct trace_target *t = &tbl[i];

            if (!t->dead && t->task == task) {
                uint32_t g2 = load_acq32(genp);

                if (g1 == g2 && !(g2 & 1))
                    return t;
                goto retry;
            }
        }
        if (load_acq32(genp) == g1)
            return 0;
retry:
        ;
    }
    return 0;
}

static struct trace_target *target_insert(struct trace_target *tbl,
                                          uint32_t *n, uint32_t *genp,
                                          void *lock, void *task,
                                          uint32_t pid, uint32_t flags)
{
    struct trace_target *t = 0;
    unsigned long lf = 0;
    int lm = raw_lock(lock, &lf);

    table_write_begin(genp);
    if (*n < SIDBG_TRACE_TARGETS) {
        t = &tbl[*n];
        t->task = task;
        t->pid = pid;
        t->flags = flags;
        t->dead = 0;
        (*n)++;
    }
    table_write_end(genp);
    raw_unlock(lock, lf, lm);
    return t;
}

static void target_remove(struct trace_target *tbl, uint32_t *n,
                          uint32_t *genp, void *lock, struct trace_target *t,
                          uint32_t *need, void (*probe_off)(void))
{
    void *task = t->task;
    unsigned long lf = 0;
    int lm = raw_lock(lock, &lf);
    uint32_t last;

    table_write_begin(genp);
    last = *n - 1;
    if (t != &tbl[last])
        *t = tbl[last];
    (*n)--;
    table_write_end(genp);
    raw_unlock(lock, lf, lm);

    sidbg_task_put(task);
    if (*need) {
        (*need)--;
        if (!*need)
            probe_off();
    }
}

static void target_set_flags(uint32_t *genp, void *lock,
                             struct trace_target *t, uint32_t flags)
{
    unsigned long lf = 0;
    int lm = raw_lock(lock, &lf);

    table_write_begin(genp);
    t->flags = flags;
    table_write_end(genp);
    raw_unlock(lock, lf, lm);
}

/* Mark the traced entries for pruning. */
static void step_exit_cb(void *data, void *task)
{
    uint32_t i;
    unsigned long lf = 0;
    int lm;

    (void)data;
    lm = raw_lock(&g_step_tbl_lock, &lf);
    table_write_begin(&g_step_gen);
    for (i = 0; i < g_step_targets_n; i++)
        if (g_step_targets[i].task == task)
            g_step_targets[i].dead = 1;
    table_write_end(&g_step_gen);
    raw_unlock(&g_step_tbl_lock, lf, lm);
}

/* Drop dead entries. Runs in ioctl context under ctrl_lock. */
static void step_prune(void)
{
    uint32_t i = 0;

    while (i < g_step_targets_n) {
        struct trace_target *t = &g_step_targets[i];

        if (!t->dead) {
            i++;
            continue;
        }
        target_remove(g_step_targets, &g_step_targets_n, &g_step_gen,
                      &g_step_tbl_lock, t, &g_step_need,
                      trace_step_probe_off);
    }
    if (!g_step_targets_n && !g_step_need && g_step_buf) {
        trace_step_cpu_clear();
        trace_step_ring_free();
    }
}

struct trace_target *trace_step_find(void *task)
{
    return target_find(g_step_targets, &g_step_targets_n, &g_step_gen, task);
}

struct trace_target *trace_sys_find(void *task)
{
    return target_find(g_sys_targets, &g_sys_targets_n, &g_sys_gen, task);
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
    long rc = 0;

    if (req->kind != SIDBG_TRACE_KIND_STEP &&
        req->kind != SIDBG_TRACE_KIND_SYSCALL)
        return -SIDBG_EINVAL;
    if (req->flags & ~SIDBG_TRACE_SET_FP)
        return -SIDBG_EINVAL;
    if (req->kind != SIDBG_TRACE_KIND_STEP && req->flags)
        return -SIDBG_EINVAL;
    if ((req->flags & SIDBG_TRACE_SET_FP) && !trace_fpsimd_ok())
        return -SIDBG_ENODEV;

    if (ctrl_lock())
        return -SIDBG_EBUSY;
    step_prune();

    task = trace_task(req->pid);
    if (!task) {
        rc = -SIDBG_ESRCH;
        goto out;
    }

    if (req->kind == SIDBG_TRACE_KIND_STEP) {
        t = target_find(g_step_targets, &g_step_targets_n, &g_step_gen,
                        task);
        if (t) {
            if (t->flags != req->flags)
                target_set_flags(&g_step_gen, &g_step_tbl_lock, t,
                                 req->flags);
            sidbg_task_put(task);
            goto out;
        }
        rc = trace_step_probe_on();
        if (rc != 0) {
            sidbg_task_put(task);
            goto out;
        }
        rc = trace_step_ring_alloc();
        if (rc != 0) {
            if (!g_step_need)
                trace_step_probe_off();
            sidbg_task_put(task);
            goto out;
        }
        t = target_insert(g_step_targets, &g_step_targets_n, &g_step_gen,
                          &g_step_tbl_lock, task, req->pid, req->flags);
        if (!t) {
            if (!g_step_need)
                trace_step_probe_off();
            sidbg_task_put(task);
            rc = -SIDBG_ENOMEM;
            goto out;
        }
        g_step_need++;
        trace_step_enable(task);
        rc = 0;
        goto out;
    }

    /* syscall */
    t = target_find(g_sys_targets, &g_sys_targets_n, &g_sys_gen, task);
    if (t) {
        sidbg_task_put(task);
        goto out;
    }
    if (!trace_lock_ok()) {
        sidbg_task_put(task);
        rc = -SIDBG_ENODEV;
        goto out;
    }
    rc = trace_sys_probe_on();
    if (rc != 0) {
        sidbg_task_put(task);
        goto out;
    }
    rc = trace_sys_ring_alloc();
    if (rc != 0) {
        if (!g_sys_need)
            trace_sys_probe_off();
        sidbg_task_put(task);
        goto out;
    }
    t = target_insert(g_sys_targets, &g_sys_targets_n, &g_sys_gen,
                      &g_sys_tbl_lock, task, req->pid, 0);
    if (!t) {
        if (!g_sys_need)
            trace_sys_probe_off();
        sidbg_task_put(task);
        rc = -SIDBG_ENOMEM;
        goto out;
    }
    g_sys_need++;
    rc = 0;
out:
    ctrl_unlock();
    return rc;
}

long sidbg_trace_fetch(const struct sidbg_trace_list_req *req)
{
    long rc;

    if (req->kind != SIDBG_TRACE_KIND_STEP &&
        req->kind != SIDBG_TRACE_KIND_SYSCALL &&
        req->kind != SIDBG_TRACE_KIND_KFUNC)
        return -SIDBG_EINVAL;
    if (ctrl_lock())
        return -SIDBG_EBUSY;
    step_prune();
    if (req->kind == SIDBG_TRACE_KIND_KFUNC)
        rc = sidbg_kfunc_fetch(req);
    else
        rc = trace_fetch_kind(req->kind, req);
    ctrl_unlock();
    return rc;
}

void sidbg_trace_clear(const struct sidbg_trace_clear_req *req)
{
    if (req->kind != SIDBG_TRACE_KIND_STEP &&
        req->kind != SIDBG_TRACE_KIND_SYSCALL &&
        req->kind != SIDBG_TRACE_KIND_KFUNC &&
        req->kind != 0xffffffffu)
        return;
    if (ctrl_lock())
        return;
    if (req->kind == SIDBG_TRACE_KIND_KFUNC || req->kind == 0xffffffffu)
        sidbg_kfunc_clear();
    if (req->kind == SIDBG_TRACE_KIND_STEP || req->kind == 0xffffffffu)
        trace_clear_kind(SIDBG_TRACE_KIND_STEP);
    if (req->kind == SIDBG_TRACE_KIND_SYSCALL || req->kind == 0xffffffffu)
        trace_clear_kind(SIDBG_TRACE_KIND_SYSCALL);
    ctrl_unlock();
}

void sidbg_trace_state(struct sidbg_trace_state *out)
{
    uint64_t step_drop = 0;
    uint64_t step_cnt = 0;
    uint64_t sys_drop = 0;
    uint64_t sys_cnt = 0;
    uint64_t kf_drop = 0;
    uint64_t kf_cnt = 0;
    uint32_t c;
    int locked = (ctrl_lock() == 0);

    if (locked)
        step_prune();
    block_zero(out, (uint32_t)sizeof(*out));
    for (c = 0; c < g_nr_cpus && g_rings; c++) {
        uint64_t t;

        t = load_acq64(&g_rings[c].step_total);
        step_cnt += t;
        if (t > SIDBG_TRACE_STEP_ENTRIES)
            step_drop += t - SIDBG_TRACE_STEP_ENTRIES;
        t = load_acq64(&g_rings[c].sys_total);
        sys_cnt += t;
        if (t > SIDBG_TRACE_SYS_ENTRIES)
            sys_drop += t - SIDBG_TRACE_SYS_ENTRIES;
        t = load_acq64(&g_rings[c].kfunc_total);
        kf_cnt += t;
        if (t > SIDBG_TRACE_KFUNC_ENTRIES)
            kf_drop += t - SIDBG_TRACE_KFUNC_ENTRIES;
    }

    out->step_support = kf_do_el0_softstep != 0 ||
                        g_user_en_addr != 0 ? 0 : -SIDBG_ENODEV;
    out->sys_support = kf_tracepoint_probe_register != 0 &&
                       kf_tracepoint_probe_unregister != 0 &&
                       kf_tp_sys_enter != 0 && kf_tp_sys_exit != 0 &&
                       trace_lock_ok() ? 0 : -SIDBG_ENODEV;
    out->step_targets = g_step_targets_n;
    out->sys_targets = g_sys_targets_n;
    out->nr_cpus = g_nr_cpus;
    out->step_entries = SIDBG_TRACE_STEP_ENTRIES;
    out->sys_entries = SIDBG_TRACE_SYS_ENTRIES;
    out->step_dropped = step_drop;
    out->sys_dropped = sys_drop;
    out->step_count = step_cnt;
    out->sys_count = sys_cnt;
    out->kfunc_dropped = kf_drop;
    out->kfunc_count = kf_cnt;
    out->diag_tif = g_diag_tif;
    out->diag_stack = g_diag_stack;
    out->diag_pstate = g_diag_pstate;
    /* Live HWSS slot value: our handler means the takeover still holds. */
    out->diag_rsvd = g_fault_info_slot();
    if (locked)
        ctrl_unlock();
    kpm_dbg("diag: soft_calls=%u mode=%u\n", g_soft_calls, g_probe_mode);
}

long sidbg_trace_state_out(void *dst)
{
    struct sidbg_trace_state st;

    sidbg_trace_state(&st);
    if (sidbg_buf_write(dst, &st, sizeof(st)))
        return -SIDBG_EFAULT;
    return 0;
}

/* Stops one target. The step target leaves the table immediately: the
 * module disables stepping, drops the entry, and restores the fault
 * slot in one go, so the task's stray step lands in the original
 * handler instead of racing with table teardown. */
long sidbg_trace_stop(const struct sidbg_trace_set_req *req)
{
    void *task;
    struct trace_target *t;
    long rc = 0;

    if (ctrl_lock())
        return -SIDBG_EBUSY;
    step_prune();
    task = trace_task(req->pid);
    if (!task) {
        rc = -SIDBG_ESRCH;
        goto out;
    }

    if (req->kind == SIDBG_TRACE_KIND_STEP) {
        t = target_find(g_step_targets, &g_step_targets_n, &g_step_gen,
                        task);
        if (!t) {
            sidbg_task_put(task);
            rc = -SIDBG_ESRCH;
            goto out;
        }
        trace_step_disable(t->task);
        target_remove(g_step_targets, &g_step_targets_n, &g_step_gen,
                      &g_step_tbl_lock, t, &g_step_need,
                      trace_step_probe_off);
        if (!g_step_need) {
            trace_step_cpu_clear();
            if (g_step_buf)
                trace_step_ring_free();
        }
        sidbg_task_put(task);
        rc = 0;
        goto out;
    }

    t = target_find(g_sys_targets, &g_sys_targets_n, &g_sys_gen, task);
    if (!t) {
        sidbg_task_put(task);
        rc = -SIDBG_ESRCH;
        goto out;
    }
    sidbg_task_put(task);
    target_remove(g_sys_targets, &g_sys_targets_n, &g_sys_gen,
                  &g_sys_tbl_lock, t, &g_sys_need, trace_sys_probe_off);
    if (!g_sys_targets_n)
        trace_sys_ring_free(0);
    rc = 0;
out:
    ctrl_unlock();
    return rc;
}

int sidbg_trace_init(void)
{
    g_fp_ok = -1;
    trace_cpus_init();
    if (!g_rings) {
        g_rings = kf_vmalloc((uint64_t)g_nr_cpus * sizeof(*g_rings));
        if (g_rings)
            block_zero(g_rings, g_nr_cpus * (uint32_t)sizeof(*g_rings));
        else
            kpm_warn("trace ring table alloc failed\n");
    }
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

    trace_step_ring_free();
    trace_sys_ring_free(1);
    trace_kfunc_ring_free_impl(1);
    if (g_rings)
        kf_vfree(g_rings);
    g_rings = 0;
}
