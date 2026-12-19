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
#include "bp/arm.h"
#include "bp/kfunc.h"

#define SIDBG_PIDTYPE_PID   0
#define SIDBG_PIDTYPE_TGID  1
#define TRACE_HASH_BUCKETS  256

extern uint32_t kver;

/* syscall and kfunc events use per-cpu rings; step targets own a base
 * ring and an optional FP side ring. */
struct trace_cpu_ring {
    struct sidbg_trace_sys *sys;
    uint64_t sys_total;
    uint64_t sys_served_k;
    uint64_t sys_lost;
    struct sidbg_trace_kfunc *kfunc;
    uint64_t kfunc_total;
    uint64_t kfunc_served_k;
    uint64_t kfunc_lost;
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
static void *g_sys_buf;
static void *g_kfunc_buf;
static int g_fp_ok = -1;
static uint64_t g_seq;
static uint32_t g_ctrl_busy;

static struct trace_target g_targets[SIDBG_TRACE_TARGETS];
static struct trace_target *g_buckets[TRACE_HASH_BUCKETS];
static uint32_t g_next_target_id = 1;
static uint64_t g_bytes_used;
static uint32_t g_tbl_lock;

static void *trace_task(uint32_t pid);

static struct trace_sys_target g_sys_targets[SIDBG_TRACE_TARGETS];
static uint32_t g_sys_targets_n;
static uint32_t g_sys_gen;
static uint32_t g_sys_tbl_lock;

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
    uint64_t sve;

    if (g_fp_ok < 0) {
        asm volatile("mrs %0, id_aa64pfr0_el1" : "=r"(pfr));
        sve = (pfr >> 32) & 0xf;
        /* Full SVE state is not captured; reject targets on SVE kernels. */
        g_fp_ok = (kf_fpsimd_save_state &&
                   ((pfr >> 16) & 0xf) != 0xf &&
                   (sve == 0 || sve == 0xf)) ? 1 : 0;
    }
    return g_fp_ok;
}

static int trace_fp_capture_ok(struct trace_target *t)
{
    uint32_t maj;
    uint32_t min;
    uint32_t bit;
    uint64_t flags;

    if (!t || !t->task || !trace_fpsimd_ok())
        return 0;
    if (trace_step_is_replace_mode())
        return 0;
    maj = (kver >> 16) & 0xff;
    min = (kver >> 8) & 0xff;
    bit = (maj > 6 || (maj == 6 && min >= 18)) ? 4u : 3u;
    flags = *(uint64_t *)(uintptr_t)t->task;
    if (flags & (1ULL << bit))
        return 0;
    return 1;
}

void sidbg_tracepoint_sync_unregister(void)
{
    uint32_t maj = (kver >> 16) & 0xff;
    uint32_t min = (kver >> 8) & 0xff;

    if (maj > 6 || (maj == 6 && min >= 18)) {
        if (kf_synchronize_rcu_tasks_trace)
            kf_synchronize_rcu_tasks_trace();
        if (kf_synchronize_rcu)
            kf_synchronize_rcu();
        return;
    }
    if (kf_synchronize_srcu && kf_tracepoint_srcu)
        kf_synchronize_srcu(kf_tracepoint_srcu);
    if ((maj < 5 || (maj == 5 && min < 4)) && kf_synchronize_sched)
        kf_synchronize_sched();
    else if (kf_synchronize_rcu)
        kf_synchronize_rcu();
}

/* Serializes ioctl-side structural changes and fetch. Callers may sleep
 * while holding it. */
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

/* Reads the possible CPU list from sysfs. */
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

/* ---- per-cpu rings for syscall and kfunc ---- */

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
        g_rings[c].sys_served_k = 0;
        g_rings[c].sys_lost = 0;
    }
    return 0;
}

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
        g_rings[c].sys_served_k = 0;
        g_rings[c].sys_lost = 0;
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
        g_rings[c].kfunc_served_k = 0;
        g_rings[c].kfunc_lost = 0;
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
        g_rings[c].kfunc_served_k = 0;
        g_rings[c].kfunc_lost = 0;
    }
}

void trace_kfunc_ring_free(void)
{
    trace_kfunc_ring_free_impl(0);
}

static void *kind_ring(struct trace_cpu_ring *r, uint32_t kind)
{
    if (kind == SIDBG_TRACE_KIND_SYSCALL)
        return r->sys;
    if (kind == SIDBG_TRACE_KIND_KFUNC)
        return r->kfunc;
    return 0;
}

static uint64_t *kind_total_ptr(struct trace_cpu_ring *r, uint32_t kind)
{
    if (kind == SIDBG_TRACE_KIND_SYSCALL)
        return &r->sys_total;
    if (kind == SIDBG_TRACE_KIND_KFUNC)
        return &r->kfunc_total;
    return 0;
}

static uint64_t *kind_served_ptr(struct trace_cpu_ring *r, uint32_t kind)
{
    if (kind == SIDBG_TRACE_KIND_SYSCALL)
        return &r->sys_served_k;
    if (kind == SIDBG_TRACE_KIND_KFUNC)
        return &r->kfunc_served_k;
    return 0;
}

static uint64_t *kind_lost_ptr(struct trace_cpu_ring *r, uint32_t kind)
{
    if (kind == SIDBG_TRACE_KIND_SYSCALL)
        return &r->sys_lost;
    if (kind == SIDBG_TRACE_KIND_KFUNC)
        return &r->kfunc_lost;
    return 0;
}

static uint32_t kind_entries(uint32_t kind)
{
    if (kind == SIDBG_TRACE_KIND_SYSCALL)
        return SIDBG_TRACE_SYS_ENTRIES;
    return SIDBG_TRACE_KFUNC_ENTRIES;
}

static uint32_t kind_esz(uint32_t kind)
{
    if (kind == SIDBG_TRACE_KIND_SYSCALL)
        return (uint32_t)sizeof(struct sidbg_trace_sys);
    return (uint32_t)sizeof(struct sidbg_trace_kfunc);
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

/* ---- per-cpu fetch (syscall and kfunc) ---- */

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
    uint64_t first_k[SIDBG_TRACE_MAX_CPUS];
    uint64_t last_k[SIDBG_TRACE_MAX_CPUS];
    uint32_t started[SIDBG_TRACE_MAX_CPUS];
    union {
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

        started[cpu] = 0;
        first_k[cpu] = 0;
        last_k[cpu] = 0;
        st[cpu].active = 0;
        st[cpu].ring = kind_ring(r, kind);
        if (!st[cpu].ring)
            continue;
        total = load_acq64(kind_total_ptr(r, kind));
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
        {
            uint64_t k = st[best].k;

            if (ring_copy_event(&ev, st[best].ring, k, entries, esz,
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
                st[best].seq = cseq;
                continue;
            }
            if (sidbg_buf_write((void *)(uintptr_t)(req->buf + (uint64_t)n * esz),
                                &ev, esz))
                return -SIDBG_EFAULT;
            if (!started[best]) {
                started[best] = 1;
                first_k[best] = k;
            }
            last_k[best] = k;
            n++;
            st[best].k++;
            fetch_advance(&st[best], entries, esz, cursor);
        }
    }

    for (cpu = 0; cpu < g_nr_cpus; cpu++) {
        struct trace_cpu_ring *r = &g_rings[cpu];
        uint64_t *served = kind_served_ptr(r, kind);
        uint64_t *lost = kind_lost_ptr(r, kind);

        if (!started[cpu] || !served || !lost)
            continue;
        if (first_k[cpu] > *served)
            *lost += first_k[cpu] - *served;
        if (last_k[cpu] + 1 > *served)
            *served = last_k[cpu] + 1;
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

        store_rel64(kind_total_ptr(r, kind), 0);
        *kind_served_ptr(r, kind) = 0;
        *kind_lost_ptr(r, kind) = 0;
        raw_unlock(&r->lock, flags, mode);
    }
}

void trace_kfunc_clear(void)
{
    trace_clear_kind(SIDBG_TRACE_KIND_KFUNC);
}

/* ---- step target table ---- */

static uint32_t task_hash(void *task)
{
    uint64_t v = (uint64_t)(uintptr_t)task;

    return (uint32_t)((v >> 4) ^ (v >> 12) ^ (v >> 20)) &
           (TRACE_HASH_BUCKETS - 1);
}

static void target_hash_insert_locked(struct trace_target *t)
{
    uint32_t b = task_hash(t->task);

    t->hnext = g_buckets[b];
    asm volatile("dmb ish" ::: "memory");
    g_buckets[b] = t;
}

static void target_hash_remove_locked(struct trace_target *t)
{
    uint32_t b = task_hash(t->task);
    struct trace_target **pp = &g_buckets[b];

    while (*pp) {
        if (*pp == t) {
            *pp = t->hnext;
            t->hnext = 0;
            asm volatile("dmb ish" ::: "memory");
            break;
        }
        pp = &(*pp)->hnext;
    }
}

static void target_hash_remove(struct trace_target *t)
{
    unsigned long lf = 0;
    int lm = raw_lock(&g_tbl_lock, &lf);

    target_hash_remove_locked(t);
    raw_unlock(&g_tbl_lock, lf, lm);
}

struct trace_target *trace_step_find(void *task)
{
    uint32_t b = task_hash(task);
    struct trace_target *t;

    if (!task)
        return 0;
    for (t = g_buckets[b]; t; t = t->hnext) {
        if (t->task == task && !t->dead)
            return t;
    }
    return 0;
}

/* Deliver one step to every live target of a task. Returns -1 when no
 * target owns the task, 0 when targets exist but none keeps stepping,
 * and 1 when stepping must continue. */
int trace_step_dispatch(void *task, void *regs, uint64_t esr)
{
    uint32_t b;
    struct trace_target *t;
    int found = 0;
    int keep = 0;

    if (!task)
        return -1;
    b = task_hash(task);
    for (t = g_buckets[b]; t; t = t->hnext) {
        if (t->task != task || t->dead)
            continue;
        found = 1;
        if (trace_step_event(t, regs, esr))
            keep = 1;
    }
    if (!found)
        return -1;
    return keep ? 1 : 0;
}

int trace_step_any_active(void *task)
{
    uint32_t b;
    struct trace_target *t;

    if (!task)
        return 0;
    b = task_hash(task);
    for (t = g_buckets[b]; t; t = t->hnext) {
        if (t->task == task && !t->dead && !t->paused)
            return 1;
    }
    return 0;
}

static struct trace_target *target_find_id(uint32_t id)
{
    uint32_t i;

    for (i = 0; i < SIDBG_TRACE_TARGETS; i++) {
        if (g_targets[i].used && g_targets[i].id == id)
            return &g_targets[i];
    }
    return 0;
}

static struct trace_target *target_find_task(void *task)
{
    uint32_t i;

    for (i = 0; i < SIDBG_TRACE_TARGETS; i++) {
        if (g_targets[i].used && !g_targets[i].dead &&
            g_targets[i].task == task)
            return &g_targets[i];
    }
    return 0;
}

static int pc_in_ranges(const struct trace_target *t, uint64_t pc)
{
    uint32_t i;

    for (i = 0; i < t->nr_ranges; i++) {
        if (pc >= t->ranges[i].lo && pc < t->ranges[i].hi)
            return 1;
    }
    return 0;
}

static void mark_push(struct trace_target *t, uint32_t type, uint64_t ts,
                      uint64_t pc, uint64_t tseq, uint64_t gseq)
{
    uint64_t seq = t->mark_seq + 1;
    uint32_t idx = (uint32_t)((seq - 1) % SIDBG_TRACE_MARKS);
    struct sidbg_trace_mark *m = &t->marks[idx];

    store_rel64(&m->seq, 0);
    m->type = type;
    m->cpu = sidbg_trace_cpu();
    m->ts = ts;
    m->pc = pc;
    m->tseq = tseq;
    m->gseq = gseq;
    m->arg = 0;
    store_rel64(&m->seq, seq);
    t->mark_seq = seq;
    t->mark_fill = seq < SIDBG_TRACE_MARKS ? (uint32_t)seq : SIDBG_TRACE_MARKS;
    if (seq > SIDBG_TRACE_MARKS)
        t->mark_overwritten = seq - SIDBG_TRACE_MARKS;
}

static uint32_t target_block_bytes(uint32_t entries, uint32_t flags)
{
    uint32_t base_bytes = entries * (uint32_t)sizeof(struct sidbg_trace_step_base);
    uint32_t fp_bytes = (flags & SIDBG_TRACE_SET_FP) ?
        entries * (uint32_t)sizeof(struct sidbg_trace_fp_rec) : 0;
    uint32_t mark_bytes = SIDBG_TRACE_MARKS * (uint32_t)sizeof(struct sidbg_trace_mark);

    return base_bytes + fp_bytes + mark_bytes;
}

static void *ring_block_alloc(uint32_t entries, uint32_t flags,
                              uint32_t *bytes_out)
{
    uint32_t block = target_block_bytes(entries, flags);
    void *p;

    if (g_bytes_used + block > SIDBG_TRACE_MAX_BYTES)
        return 0;
    p = kf_vmalloc(block);
    if (!p)
        return 0;
    block_zero(p, block);
    g_bytes_used += block;
    *bytes_out = block;
    return p;
}

void *trace_ring_pool_alloc(uint32_t entries, uint32_t flags,
                            uint32_t *bytes_out)
{
    return ring_block_alloc(entries, flags, bytes_out);
}

void trace_ring_pool_free(void *block, uint32_t bytes)
{
    if (!block)
        return;
    if (g_bytes_used >= bytes)
        g_bytes_used -= bytes;
    kf_vfree(block);
}

static void target_init_from_ring(struct trace_target *t, void *task,
                                  uint32_t pid, uint32_t tid, uint32_t tgid,
                                  uint32_t flags, uint32_t entries,
                                  const struct sidbg_trace_range *ranges,
                                  uint32_t nr_ranges, void *block,
                                  uint32_t block_bytes)
{
    uint32_t base_bytes = entries * (uint32_t)sizeof(struct sidbg_trace_step_base);
    uint32_t fp_bytes = (flags & SIDBG_TRACE_SET_FP) ?
        entries * (uint32_t)sizeof(struct sidbg_trace_fp_rec) : 0;

    block_zero(t, (uint32_t)sizeof(*t));
    t->used = 1;
    t->id = g_next_target_id++;
    if (!t->id)
        t->id = g_next_target_id++;
    t->task = task;
    t->pid = pid;
    t->tid = tid ? tid : pid;
    t->tgid = tgid ? tgid : pid;
    t->flags = flags;
    t->entries = entries;
    t->nr_ranges = nr_ranges;
    if (nr_ranges)
        block_copy(t->ranges, ranges,
                   nr_ranges * (uint32_t)sizeof(struct sidbg_trace_range));
    t->base = (struct sidbg_trace_step_base *)block;
    t->fp = fp_bytes ?
        (struct sidbg_trace_fp_rec *)((char *)block + base_bytes) : 0;
    t->marks = (struct sidbg_trace_mark *)((char *)block + base_bytes + fp_bytes);
    t->served_next = 1;
    t->bytes_base = base_bytes;
    t->bytes_fp = fp_bytes;
    t->block_bytes = block_bytes;
}

struct trace_target *trace_target_bind_ring(void *task, uint32_t pid,
                                            uint32_t tid, uint32_t tgid,
                                            uint32_t flags, uint32_t entries,
                                            const struct sidbg_trace_range *ranges,
                                            uint32_t nr_ranges,
                                            void *block, uint32_t block_bytes)
{
    struct trace_target *t = 0;
    unsigned long lf = 0;
    int lm;
    uint32_t i;

    if (!task || !block || block_bytes != target_block_bytes(entries, flags))
        return 0;
    lm = raw_lock(&g_tbl_lock, &lf);
    for (i = 0; i < SIDBG_TRACE_TARGETS; i++) {
        if (!g_targets[i].used) {
            t = &g_targets[i];
            break;
        }
    }
    if (t) {
        target_init_from_ring(t, task, pid, tid, tgid, flags, entries,
                              ranges, nr_ranges, block, block_bytes);
        target_hash_insert_locked(t);
    }
    raw_unlock(&g_tbl_lock, lf, lm);
    return t;
}

static struct trace_target *target_alloc(void *task, uint32_t pid,
                                         uint32_t flags, uint32_t entries,
                                         const struct sidbg_trace_range *ranges,
                                         uint32_t nr_ranges)
{
    uint32_t block_bytes = 0;
    void *p;
    uint32_t tid;
    uint32_t tgid;

    p = ring_block_alloc(entries, flags, &block_bytes);
    if (!p)
        return 0;
    tid = (uint32_t)trace_pid_nr(task, SIDBG_PIDTYPE_PID);
    tgid = (uint32_t)trace_pid_nr(task, SIDBG_PIDTYPE_TGID);
    if (!tid)
        tid = pid;
    if (!tgid)
        tgid = pid;
    {
        struct trace_target *t = trace_target_bind_ring(task, pid, tid, tgid,
                                                        flags, entries,
                                                        ranges, nr_ranges,
                                                        p, block_bytes);

        if (!t)
            trace_ring_pool_free(p, block_bytes);
        return t;
    }
}

static void target_free(struct trace_target *t)
{
    void *task = t->task;
    uint32_t block = t->block_bytes;
    void *p = t->base;
    uint32_t id = t->id;
    unsigned long lf = 0;
    int lm;

    lm = raw_lock(&g_tbl_lock, &lf);
    target_hash_remove_locked(t);
    block_zero(t, (uint32_t)sizeof(*t));
    raw_unlock(&g_tbl_lock, lf, lm);
    if (g_bytes_used >= block)
        g_bytes_used -= block;
    if (p)
        kf_vfree(p);
    if (task)
        sidbg_task_put(task);
    if (id)
        trace_arm_target_stopped(id);
}

static int any_live_step_target(void)
{
    uint32_t i;

    for (i = 0; i < SIDBG_TRACE_TARGETS; i++) {
        if (g_targets[i].used && !g_targets[i].dead)
            return 1;
    }
    return 0;
}

static void maybe_step_probe_off(void)
{
    if (any_live_step_target() || trace_arm_any_live())
        return;
    trace_step_probe_off();
    trace_step_cpu_clear();
}

void trace_probe_maybe_off(void)
{
    maybe_step_probe_off();
}

int sidbg_trace_ctrl_lock(void)
{
    return ctrl_lock();
}

void sidbg_trace_ctrl_unlock(void)
{
    ctrl_unlock();
}

void *sidbg_trace_task_get(uint32_t tid)
{
    return trace_task(tid);
}

uint32_t sidbg_trace_target_free_slots(void)
{
    uint32_t i;
    uint32_t n = 0;
    unsigned long lf = 0;
    int lm = raw_lock(&g_tbl_lock, &lf);

    for (i = 0; i < SIDBG_TRACE_TARGETS; i++)
        if (!g_targets[i].used)
            n++;
    raw_unlock(&g_tbl_lock, lf, lm);
    return n;
}

static void legacy_prune_dead(void)
{
    uint32_t i;

    for (i = 0; i < SIDBG_TRACE_TARGETS; i++) {
        if (g_targets[i].used && g_targets[i].dead)
            target_free(&g_targets[i]);
    }
    maybe_step_probe_off();
}

static uint64_t target_oldest_tseq(const struct trace_target *t)
{
    if (!t->total)
        return 0;
    if (t->total > t->entries)
        return t->total - t->entries + 1;
    return 1;
}

static uint64_t target_unread_lost(const struct trace_target *t)
{
    uint64_t oldest = target_oldest_tseq(t);
    uint64_t pending = oldest > t->served_next ?
        oldest - t->served_next : 0;

    return t->lost_unread + pending;
}

/* Copy one base event by its 0-based ring index k. The slot's first word
 * is tseq; a mismatch means the slot was overwritten during the copy. */
static int target_copy_base(struct trace_target *t, uint64_t k,
                            struct sidbg_trace_step_base *out)
{
    uint32_t idx = (uint32_t)(k & (t->entries - 1));
    int attempt;

    for (attempt = 0; attempt < 3; attempt++) {
        uint64_t s1 = load_acq64(&t->base[idx]);
        uint64_t s2;

        block_copy(out, &t->base[idx], (uint32_t)sizeof(*out));
        s2 = load_acq64(&t->base[idx]);
        if (s1 && s1 == s2 && s1 == k + 1)
            return 0;
    }
    return -1;
}

static int target_copy_fp(struct trace_target *t, uint64_t k,
                          struct sidbg_fpsimd_state *out)
{
    uint32_t idx = (uint32_t)(k & (t->entries - 1));
    int attempt;

    if (!t->fp)
        return 0;
    for (attempt = 0; attempt < 3; attempt++) {
        uint64_t s1 = load_acq64(&t->fp[idx]);
        uint64_t s2;

        if (s1 != k + 1)
            return 0;
        block_copy(out, &t->fp[idx].fp, (uint32_t)sizeof(*out));
        s2 = load_acq64(&t->fp[idx]);
        if (s1 == s2 && s1 == k + 1)
            return 1;
    }
    return 0;
}

static uint64_t target_gseq_at(struct trace_target *t, uint64_t k)
{
    uint32_t idx = (uint32_t)(k & (t->entries - 1));
    char *slot = (char *)&t->base[idx];

    return load_acq64(slot + 8);
}

static uint64_t target_find_gt(struct trace_target *t, uint64_t cursor,
                               uint64_t oldest_k)
{
    uint64_t lo = oldest_k;
    uint64_t hi = t->total;

    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;

        if (target_gseq_at(t, mid) <= cursor)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

/* Handler-side record. Returns 1 to keep SPSR.SS set, 0 to stop stepping. */
int trace_step_event(struct trace_target *t, void *regs, uint64_t esr)
{
    uint64_t *r = regs;
    struct sidbg_trace_step_base ev;
    struct sidbg_fpsimd_state fp;
    uint32_t cpu;
    uint16_t flags = 0;
    uint64_t tseq;
    uint64_t now;
    uint32_t idx;
    uint32_t i;

    if (!t || t->dead || t->paused)
        return 0;
    if (t->nr_ranges && !pc_in_ranges(t, r[32])) {
        t->filtered++;
        return 1;
    }
    block_zero(&ev, (uint32_t)sizeof(ev));
    if (r[33] & 0xF)
        flags |= SIDBG_TRACE_HDR_EL1;
    if ((t->flags & SIDBG_TRACE_SET_FP) && t->fp && trace_fp_capture_ok(t)) {
        kf_fpsimd_save_state(&fp);
        flags |= SIDBG_TRACE_HDR_FP;
    }
    tseq = t->total + 1;
    if ((t->flags & SIDBG_TRACE_SET2_STOP_FULL) && t->total >= t->entries) {
        uint64_t oldest = t->total - t->entries + 1;

        if (oldest >= t->served_next) {
            now = kpm_now_ns();
            t->paused = 1;
            t->pause_count++;
            t->pause_ts = now;
            t->pause_pc = r[32];
            t->pause_tseq = tseq;
            mark_push(t, SIDBG_TRACE_MARK_PAUSE, now, r[32], tseq, 0);
            return 0;
        }
    }
    now = kpm_now_ns();
    ev.hdr.tseq = tseq;
    ev.hdr.gseq = seq_next();
    ev.hdr.ts = now;
    ev.hdr.tgid = t->tgid;
    ev.hdr.tid = t->tid;
    cpu = sidbg_trace_cpu();
    ev.hdr.cpu = cpu;
    if (t->resumed_pending) {
        flags |= SIDBG_TRACE_HDR_RESUMED;
        t->resumed_pending = 0;
    }
    ev.hdr.flags = flags;
    ev.esr = esr;
    for (i = 0; i < 31; i++)
        ev.regs.regs[i] = r[i];
    ev.regs.sp = r[31];
    ev.regs.pc = r[32];
    ev.regs.pstate = r[33];

    idx = (uint32_t)((tseq - 1) & (t->entries - 1));
    if (t->fp && (flags & SIDBG_TRACE_HDR_FP)) {
        t->fp[idx].tseq = tseq;
        block_copy(&t->fp[idx].fp, &fp,
                   (uint32_t)sizeof(struct sidbg_fpsimd_state));
        asm volatile("dmb ishst" ::: "memory");
    }
    block_copy(&t->base[idx], &ev, (uint32_t)sizeof(ev));
    store_rel64(&t->total, tseq);
    if (flags & SIDBG_TRACE_HDR_RESUMED)
        mark_push(t, SIDBG_TRACE_MARK_RESUME, now, r[32], tseq, ev.hdr.gseq);
    return 1;
}

int trace_arm_record_gate(struct trace_target *t, void *regs)
{
    uint64_t *r = regs;
    struct sidbg_trace_step_base ev;
    struct sidbg_fpsimd_state fp;
    uint16_t flags = SIDBG_TRACE_HDR_GATE;
    uint32_t i;
    uint64_t now;

    if (!t || !t->base || t->dead)
        return 0;
    block_zero(&ev, (uint32_t)sizeof(ev));
    if (t->fp && (t->flags & SIDBG_TRACE_SET_FP) && trace_fp_capture_ok(t)) {
        kf_fpsimd_save_state(&fp);
        flags |= SIDBG_TRACE_HDR_FP;
    }
    now = kpm_now_ns();
    ev.hdr.tseq = 1;
    ev.hdr.gseq = seq_next();
    ev.hdr.ts = now;
    ev.hdr.tgid = t->tgid;
    ev.hdr.tid = t->tid;
    ev.hdr.cpu = sidbg_trace_cpu();
    ev.hdr.flags = flags;
    ev.esr = 0;
    for (i = 0; i < 31; i++)
        ev.regs.regs[i] = r[i];
    ev.regs.sp = r[31];
    ev.regs.pc = r[32];
    ev.regs.pstate = r[33];
    if (t->fp && (flags & SIDBG_TRACE_HDR_FP)) {
        t->fp[0].tseq = 1;
        block_copy(&t->fp[0].fp, &fp,
                   (uint32_t)sizeof(struct sidbg_fpsimd_state));
        asm volatile("dmb ishst" ::: "memory");
    }
    block_copy(&t->base[0], &ev, (uint32_t)sizeof(ev));
    store_rel64(&t->total, 1);
    return 1;
}

int trace_step_target_paused(const struct trace_target *t)
{
    return t && (t->paused || t->dead);
}

/* ---- syscall target table ---- */

static void sys_table_write_begin(uint32_t *gen)
{
    atomic_inc32(gen);
    asm volatile("dmb ish" ::: "memory");
}

static void sys_table_write_end(uint32_t *gen)
{
    asm volatile("dmb ish" ::: "memory");
    atomic_inc32(gen);
}

static struct trace_sys_target *sys_target_find(void *task)
{
    int attempt;

    for (attempt = 0; attempt < 4; attempt++) {
        uint32_t g1 = load_acq32(&g_sys_gen);
        uint32_t n;
        uint32_t i;

        if (g1 & 1)
            continue;
        n = g_sys_targets_n;
        if (n > SIDBG_TRACE_TARGETS)
            n = SIDBG_TRACE_TARGETS;
        for (i = 0; i < n; i++) {
            struct trace_sys_target *t = &g_sys_targets[i];

            if (!t->dead && t->task == task) {
                uint32_t g2 = load_acq32(&g_sys_gen);

                if (g1 == g2 && !(g2 & 1))
                    return t;
                goto retry;
            }
        }
        if (load_acq32(&g_sys_gen) == g1)
            return 0;
retry:
        ;
    }
    return 0;
}

struct trace_sys_target *trace_sys_find(void *task)
{
    return sys_target_find(task);
}

static struct trace_sys_target *sys_target_insert(void *task, uint32_t pid)
{
    struct trace_sys_target *t = 0;
    unsigned long lf = 0;
    int lm = raw_lock(&g_sys_tbl_lock, &lf);

    sys_table_write_begin(&g_sys_gen);
    if (g_sys_targets_n < SIDBG_TRACE_TARGETS) {
        t = &g_sys_targets[g_sys_targets_n];
        t->task = task;
        t->pid = pid;
        t->dead = 0;
        g_sys_targets_n++;
    }
    sys_table_write_end(&g_sys_gen);
    raw_unlock(&g_sys_tbl_lock, lf, lm);
    return t;
}

static void sys_target_remove(struct trace_sys_target *t)
{
    void *task = t->task;
    unsigned long lf = 0;
    int lm = raw_lock(&g_sys_tbl_lock, &lf);
    uint32_t last;

    sys_table_write_begin(&g_sys_gen);
    last = g_sys_targets_n - 1;
    if (t != &g_sys_targets[last])
        *t = g_sys_targets[last];
    g_sys_targets_n--;
    sys_table_write_end(&g_sys_gen);
    raw_unlock(&g_sys_tbl_lock, lf, lm);

    sidbg_task_put(task);
}

static void sys_prune(void)
{
    uint32_t i = 0;

    while (i < g_sys_targets_n) {
        if (!g_sys_targets[i].dead) {
            i++;
            continue;
        }
        sys_target_remove(&g_sys_targets[i]);
    }
    if (!g_sys_targets_n) {
        trace_sys_probe_off();
        trace_sys_ring_free(0);
    }
}

/* Mark the traced entries for pruning on task exit. */
static void step_exit_cb(void *data, void *task, void *group_dead)
{
    uint32_t i;
    unsigned long lf = 0;
    int lm;

    (void)data;
    (void)group_dead;
    lm = raw_lock(&g_tbl_lock, &lf);
    for (i = 0; i < SIDBG_TRACE_TARGETS; i++) {
        struct trace_target *t = &g_targets[i];

        if (!t->used || t->dead || t->task != task)
            continue;
        t->dead = 1;
        {
            uint32_t b = task_hash(task);
            struct trace_target **pp = &g_buckets[b];

            while (*pp) {
                if (*pp == t) {
                    *pp = t->hnext;
                    t->hnext = 0;
                    asm volatile("dmb ish" ::: "memory");
                    break;
                }
                pp = &(*pp)->hnext;
            }
        }
    }
    raw_unlock(&g_tbl_lock, lf, lm);

    trace_arm_on_task_exit(task);

    lm = raw_lock(&g_sys_tbl_lock, &lf);
    sys_table_write_begin(&g_sys_gen);
    for (i = 0; i < g_sys_targets_n; i++) {
        if (g_sys_targets[i].task == task)
            g_sys_targets[i].dead = 1;
    }
    sys_table_write_end(&g_sys_gen);
    raw_unlock(&g_sys_tbl_lock, lf, lm);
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

static int ranges_valid(const struct sidbg_trace_range *r, uint32_t n)
{
    uint32_t i;

    if (n > SIDBG_TRACE_SET2_MAX_RANGES)
        return 0;
    for (i = 0; i < n; i++) {
        if (r[i].lo >= r[i].hi)
            return 0;
        if ((r[i].lo >> 47) || (r[i].hi >> 47))
            return 0;
    }
    return 1;
}

/* ---- new per-target ABI ---- */

long sidbg_trace_set2(const struct sidbg_trace_set2_req *req)
{
    struct sidbg_trace_range ranges[SIDBG_TRACE_SET2_MAX_RANGES];
    uint32_t entries;
    uint32_t flags;
    void *task;
    struct trace_target *t;
    long rc = 0;

    if (req->kind != SIDBG_TRACE_KIND_STEP)
        return -SIDBG_EINVAL;
    flags = req->flags;
    if (flags & ~(SIDBG_TRACE_SET2_FP | SIDBG_TRACE_SET2_STOP_FULL |
                  SIDBG_TRACE_SET2_AUTO_RESUME))
        return -SIDBG_EINVAL;
    if ((flags & SIDBG_TRACE_SET2_FP) && !trace_fpsimd_ok())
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
        if (!ranges_valid(ranges, req->nr_ranges))
            return -SIDBG_EINVAL;
    }
    if (!req->pid)
        return -SIDBG_EINVAL;
    if (ctrl_lock())
        return -SIDBG_EBUSY;

    task = trace_task(req->pid);
    if (!task) {
        rc = -SIDBG_ESRCH;
        goto out;
    }
    t = target_find_task(task);
    if (t) {
        uint32_t r;

        sidbg_task_put(task);
        rc = (long)t->id;
        if (t->flags != flags || t->entries != entries ||
            t->nr_ranges != req->nr_ranges)
            rc = -SIDBG_EBUSY;
        else {
            for (r = 0; r < req->nr_ranges; r++) {
                if (t->ranges[r].lo != ranges[r].lo ||
                    t->ranges[r].hi != ranges[r].hi) {
                    rc = -SIDBG_EBUSY;
                    break;
                }
            }
        }
        goto out;
    }
    if (!trace_lock_ok()) {
        sidbg_task_put(task);
        rc = -SIDBG_ENODEV;
        goto out;
    }
    rc = trace_step_probe_on();
    if (rc != 0) {
        sidbg_task_put(task);
        goto out;
    }
    if ((flags & SIDBG_TRACE_SET2_FP) && trace_step_is_replace_mode()) {
        sidbg_task_put(task);
        maybe_step_probe_off();
        rc = -SIDBG_ENODEV;
        goto out;
    }
    t = target_alloc(task, req->pid, flags, entries, ranges,
                     req->nr_ranges);
    if (!t) {
        sidbg_task_put(task);
        maybe_step_probe_off();
        rc = -SIDBG_ENOMEM;
        goto out;
    }
    trace_step_enable(task);
    rc = (long)t->id;
out:
    ctrl_unlock();
    return rc;
}

static long target_get2_locked(struct trace_target *t,
                               const struct sidbg_trace_get2_req *req)
{
    struct sidbg_trace_get2_rsp rsp;
    uint64_t oldest_k;
    uint64_t oldest_tseq;
    uint64_t newest_tseq;
    uint64_t start_k;
    uint64_t gap = 0;
    uint64_t cursor = req->cursor;
    uint64_t first_seq = 0;
    uint64_t last_seq = 0;
    uint32_t out_sz;
    uint32_t n = 0;
    uint64_t k;

    if (req->mode != SIDBG_TRACE_GET2_BASE &&
        req->mode != SIDBG_TRACE_GET2_FULL)
        return -SIDBG_EINVAL;
    if (!req->buf || !req->max)
        return -SIDBG_EINVAL;
    if (req->max > t->entries)
        return -SIDBG_EINVAL;
    out_sz = req->mode == SIDBG_TRACE_GET2_FULL ?
        (uint32_t)sizeof(struct sidbg_trace_step_full) :
        (uint32_t)sizeof(struct sidbg_trace_step_base);
    newest_tseq = t->total;
    oldest_tseq = target_oldest_tseq(t);
    oldest_k = t->total > t->entries ? t->total - t->entries : 0;
    if (!cursor) {
        start_k = oldest_k;
    } else if (oldest_tseq && cursor < oldest_tseq) {
        gap = oldest_tseq - cursor - 1;
        start_k = oldest_k;
    } else {
        start_k = cursor;
    }
    if (start_k < oldest_k)
        start_k = oldest_k;

    for (k = start_k; k < t->total && n < req->max; k++) {
        struct sidbg_trace_step_base base;
        struct sidbg_trace_step_full full;

        if (target_copy_base(t, k, &base) != 0)
            continue;
        if (req->mode == SIDBG_TRACE_GET2_FULL) {
            block_zero(&full, (uint32_t)sizeof(full));
            block_copy(&full.base, &base, (uint32_t)sizeof(base));
            if ((base.hdr.flags & SIDBG_TRACE_HDR_FP) &&
                target_copy_fp(t, k, &full.fp)) {
                /* FP copied. */
            } else if (base.hdr.flags & SIDBG_TRACE_HDR_FP) {
                full.base.hdr.flags &= (uint16_t)~SIDBG_TRACE_HDR_FP;
            }
            if (sidbg_buf_write((void *)(uintptr_t)(req->buf +
                                (uint64_t)n * out_sz), &full, out_sz))
                return -SIDBG_EFAULT;
        } else {
            if (sidbg_buf_write((void *)(uintptr_t)(req->buf +
                                (uint64_t)n * out_sz), &base, out_sz))
                return -SIDBG_EFAULT;
        }
        if (!n)
            first_seq = k + 1;
        last_seq = k + 1;
        n++;
    }
    if (n) {
        if (first_seq > t->served_next)
            t->lost_unread += first_seq - t->served_next;
        if (last_seq + 1 > t->served_next)
            t->served_next = last_seq + 1;
        if (last_seq > t->served_tseq)
            t->served_tseq = last_seq;
    }
    block_zero(&rsp, (uint32_t)sizeof(rsp));
    rsp.count = n;
    rsp.next_cursor = n ? last_seq : cursor;
    rsp.oldest_tseq = oldest_tseq;
    rsp.newest_tseq = newest_tseq;
    rsp.gap = gap;
    rsp.epoch = t->epoch;
    rsp.filtered = t->filtered;
    if (req->rsp &&
        sidbg_buf_write((void *)(uintptr_t)req->rsp, &rsp, (uint32_t)sizeof(rsp)))
        return -SIDBG_EFAULT;

    if (n && t->paused &&
        (t->flags & SIDBG_TRACE_SET2_AUTO_RESUME) &&
        t->served_next > oldest_tseq) {
        t->paused = 0;
        t->resumed_pending = 1;
        t->resume_count++;
        trace_step_enable(t->task);
    }
    return (long)n;
}

long sidbg_trace_get2(const struct sidbg_trace_get2_req *req)
{
    struct trace_target *t;
    long rc;

    if (ctrl_lock())
        return -SIDBG_EBUSY;
    t = target_find_id(req->target_id);
    if (!t) {
        rc = -SIDBG_ESRCH;
        goto out;
    }
    rc = target_get2_locked(t, req);
out:
    ctrl_unlock();
    return rc;
}

long sidbg_trace_state2(const struct sidbg_trace_state2_req *req)
{
    struct trace_target *t;
    struct sidbg_trace_state2_rsp rsp;
    long rc = 0;

    if (!req->rsp)
        return -SIDBG_EINVAL;
    if (ctrl_lock())
        return -SIDBG_EBUSY;
    t = target_find_id(req->target_id);
    if (!t) {
        rc = -SIDBG_ESRCH;
        goto out;
    }
    block_zero(&rsp, (uint32_t)sizeof(rsp));
    rsp.target_id = t->id;
    rsp.kind = SIDBG_TRACE_KIND_STEP;
    rsp.pid = t->pid;
    rsp.tgid = (uint32_t)trace_pid_nr(t->task, SIDBG_PIDTYPE_TGID);
    rsp.tid = (uint32_t)trace_pid_nr(t->task, SIDBG_PIDTYPE_PID);
    if (!rsp.tid)
        rsp.tid = t->pid;
    rsp.flags = t->flags;
    rsp.entries = t->entries;
    rsp.dead = t->dead;
    rsp.paused_overflow = t->paused;
    rsp.total = t->total;
    rsp.oldest_tseq = target_oldest_tseq(t);
    rsp.newest_tseq = t->total;
    rsp.overwritten_total = t->total > t->entries ?
        t->total - t->entries : 0;
    rsp.served_tseq = t->served_tseq;
    rsp.unread_lost = target_unread_lost(t);
    rsp.filtered = t->filtered;
    rsp.pause_count = t->pause_count;
    rsp.resume_count = t->resume_count;
    rsp.pause_ts = t->pause_ts;
    rsp.pause_pc = t->pause_pc;
    rsp.pause_tseq = t->pause_tseq;
    rsp.bytes_base = t->bytes_base;
    rsp.bytes_fp = t->bytes_fp;
    rsp.marker_overwritten = t->mark_overwritten;
    if (sidbg_buf_write((void *)(uintptr_t)req->rsp, &rsp,
                        (uint32_t)sizeof(rsp)))
        rc = -SIDBG_EFAULT;
out:
    ctrl_unlock();
    return rc;
}

static int target_other_live_task(void *task, struct trace_target *skip)
{
    uint32_t i;
    unsigned long lf = 0;
    int lm = raw_lock(&g_tbl_lock, &lf);
    int found = 0;

    for (i = 0; i < SIDBG_TRACE_TARGETS; i++) {
        struct trace_target *o = &g_targets[i];

        if (o->used && !o->dead && o != skip && o->task == task) {
            found = 1;
            break;
        }
    }
    raw_unlock(&g_tbl_lock, lf, lm);
    return found;
}

static void stop_target_locked(struct trace_target *t)
{
    void *task = t->task;
    int was_live = !t->dead;

    if (was_live) {
        unsigned long lf = 0;
        int lm = raw_lock(&g_tbl_lock, &lf);

        target_hash_remove_locked(t);
        t->dead = 1;
        raw_unlock(&g_tbl_lock, lf, lm);
        if (!target_other_live_task(task, t)) {
            trace_step_disable(task);
            if (!any_live_step_target())
                trace_step_cpu_clear();
        }
    }
    target_free(t);
    maybe_step_probe_off();
}

int trace_target_stop_id_locked(uint32_t target_id)
{
    struct trace_target *t = target_find_id(target_id);

    if (!t)
        return -SIDBG_ESRCH;
    stop_target_locked(t);
    return 0;
}

int trace_target_enable_if_live(uint32_t target_id, void *task)
{
    return trace_target_enable_regs(target_id, task, 0);
}

int trace_target_enable_regs(uint32_t target_id, void *task, void *regs)
{
    struct trace_target *t;

    if (ctrl_lock())
        return -SIDBG_EBUSY;
    t = target_find_id(target_id);
    if (!t || t->dead || t->task != task) {
        ctrl_unlock();
        return -SIDBG_ESRCH;
    }
    trace_step_enable(task);
    if (regs)
        ((uint64_t *)regs)[33] |= DBG_SPSR_SS;
    ctrl_unlock();
    return 0;
}

void trace_target_pause_id(uint32_t target_id)
{
    struct trace_target *t;
    unsigned long lf = 0;
    int lm = raw_lock(&g_tbl_lock, &lf);

    t = target_find_id(target_id);
    if (t && !t->dead)
        t->paused = 1;
    raw_unlock(&g_tbl_lock, lf, lm);
}

long sidbg_trace_stop2(const struct sidbg_trace_stop2_req *req)
{
    struct trace_target *t;
    long rc = 0;

    if (ctrl_lock())
        return -SIDBG_EBUSY;
    t = target_find_id(req->target_id);
    if (!t) {
        rc = -SIDBG_ESRCH;
        goto out;
    }
    stop_target_locked(t);
out:
    ctrl_unlock();
    return rc;
}

long sidbg_trace_resume(const struct sidbg_trace_stop2_req *req)
{
    struct trace_target *t;
    long rc = 0;

    if (ctrl_lock())
        return -SIDBG_EBUSY;
    t = target_find_id(req->target_id);
    if (!t) {
        rc = -SIDBG_ESRCH;
        goto out;
    }
    if (t->dead) {
        rc = -SIDBG_ESRCH;
        goto out;
    }
    if (t->paused) {
        t->paused = 0;
        t->resumed_pending = 1;
        t->resume_count++;
        trace_step_enable(t->task);
    }
out:
    ctrl_unlock();
    return rc;
}

long sidbg_trace_reap2(const struct sidbg_trace_stop2_req *req)
{
    struct trace_target *t;
    long rc = 0;

    if (ctrl_lock())
        return -SIDBG_EBUSY;
    t = target_find_id(req->target_id);
    if (!t) {
        rc = -SIDBG_ESRCH;
        goto out;
    }
    if (!t->dead) {
        rc = -SIDBG_EBUSY;
        goto out;
    }
    target_free(t);
    maybe_step_probe_off();
out:
    ctrl_unlock();
    return rc;
}

long sidbg_trace_mark_get(const struct sidbg_trace_mark_req *req)
{
    struct trace_target *t;
    struct sidbg_trace_mark_rsp rsp;
    uint64_t oldest;
    uint64_t seq;
    uint64_t cursor = req->cursor;
    uint32_t n = 0;
    long rc = 0;

    if (!req->buf || !req->max || req->max > SIDBG_TRACE_MARKS)
        return -SIDBG_EINVAL;
    if (ctrl_lock())
        return -SIDBG_EBUSY;
    t = target_find_id(req->target_id);
    if (!t) {
        rc = -SIDBG_ESRCH;
        goto out;
    }
    oldest = t->mark_seq > SIDBG_TRACE_MARKS ?
        t->mark_seq - SIDBG_TRACE_MARKS + 1 : (t->mark_seq ? 1 : 0);
    seq = cursor ? cursor + 1 : oldest;
    if (seq < oldest)
        seq = oldest;
    for (; seq <= t->mark_seq && n < req->max; seq++) {
        struct sidbg_trace_mark m;
        uint32_t idx = (uint32_t)((seq - 1) % SIDBG_TRACE_MARKS);
        uint64_t s1 = load_acq64(&t->marks[idx].seq);
        uint64_t s2;

        if (s1 != seq)
            continue;
        block_copy(&m, &t->marks[idx], (uint32_t)sizeof(m));
        s2 = load_acq64(&t->marks[idx].seq);
        if (s1 != s2 || m.seq != seq)
            continue;
        if (sidbg_buf_write((void *)(uintptr_t)(req->buf +
                            (uint64_t)n * sizeof(m)), &m, (uint32_t)sizeof(m))) {
            rc = -SIDBG_EFAULT;
            goto out;
        }
        n++;
        cursor = seq;
    }
    block_zero(&rsp, (uint32_t)sizeof(rsp));
    rsp.count = n;
    rsp.overwritten = (uint32_t)(t->mark_overwritten > 0xffffffffULL ?
        0xffffffffu : t->mark_overwritten);
    rsp.next_cursor = cursor;
    if (req->rsp &&
        sidbg_buf_write((void *)(uintptr_t)req->rsp, &rsp, (uint32_t)sizeof(rsp)))
        rc = -SIDBG_EFAULT;
out:
    ctrl_unlock();
    return rc;
}

/* ---- legacy ABI (32-36) ---- */

static long legacy_fetch_step(const struct sidbg_trace_list_req *req)
{
    struct {
        struct trace_target *t;
        uint64_t k;
        uint64_t total;
        uint64_t gseq;
        uint64_t first_seq;
        uint64_t last_seq;
        uint32_t active;
        uint32_t started;
    } st[SIDBG_TRACE_TARGETS];
    uint32_t n_targets = 0;
    uint32_t i;
    uint32_t n = 0;
    uint64_t cursor = req->cursor;

    if (req->max > SIDBG_TRACE_STEP_ENTRIES)
        return -SIDBG_EINVAL;
    for (i = 0; i < SIDBG_TRACE_TARGETS; i++) {
        struct trace_target *t = &g_targets[i];
        uint64_t oldest_k;
        uint64_t k;

        if (!t->used)
            continue;
        oldest_k = t->total > t->entries ? t->total - t->entries : 0;
        k = cursor ? target_find_gt(t, cursor, oldest_k) : oldest_k;
        if (k >= t->total)
            continue;
        st[n_targets].t = t;
        st[n_targets].k = k;
        st[n_targets].total = t->total;
        st[n_targets].gseq = target_gseq_at(t, k);
        st[n_targets].active = st[n_targets].gseq != 0;
        st[n_targets].started = 0;
        st[n_targets].first_seq = 0;
        st[n_targets].last_seq = 0;
        n_targets++;
    }
    while (n < req->max) {
        int best = -1;
        uint64_t best_seq = 0;
        struct sidbg_trace_step ev;
        struct sidbg_trace_step_base base;
        uint32_t j;

        for (j = 0; j < n_targets; j++) {
            if (!st[j].active)
                continue;
            if (best < 0 || st[j].gseq < best_seq) {
                best = (int)j;
                best_seq = st[j].gseq;
            }
        }
        if (best < 0)
            break;
        {
            uint64_t k = st[best].k;

            if (target_copy_base(st[best].t, k, &base) != 0) {
                st[best].k++;
                if (st[best].k >= st[best].total)
                    st[best].active = 0;
                else
                    st[best].gseq = target_gseq_at(st[best].t, st[best].k);
                continue;
            }
            block_zero(&ev, (uint32_t)sizeof(ev));
            ev.hdr.seq = base.hdr.gseq;
            ev.hdr.ts = base.hdr.ts;
            ev.hdr.tgid = base.hdr.tgid;
            ev.hdr.tid = base.hdr.tid;
            ev.hdr.cpu = base.hdr.cpu;
            ev.hdr.flags = base.hdr.flags;
            ev.hdr.rsvd = 0;
            ev.esr = base.esr;
            block_copy(&ev.regs, &base.regs, (uint32_t)sizeof(ev.regs));
            if (base.hdr.flags & SIDBG_TRACE_HDR_FP) {
                if (!target_copy_fp(st[best].t, k, &ev.fp))
                    ev.hdr.flags &= (uint16_t)~SIDBG_TRACE_HDR_FP;
            }
            if (sidbg_buf_write((void *)(uintptr_t)(req->buf +
                                (uint64_t)n * sizeof(ev)), &ev, (uint32_t)sizeof(ev)))
                return -SIDBG_EFAULT;
            if (!st[best].started) {
                st[best].started = 1;
                st[best].first_seq = k + 1;
            }
            st[best].last_seq = k + 1;
            n++;
            st[best].k++;
            if (st[best].k >= st[best].total)
                st[best].active = 0;
            else
                st[best].gseq = target_gseq_at(st[best].t, st[best].k);
        }
    }
    for (i = 0; i < n_targets; i++) {
        struct trace_target *t = st[i].t;

        if (!st[i].started)
            continue;
        if (st[i].first_seq > t->served_next)
            t->lost_unread += st[i].first_seq - t->served_next;
        if (st[i].last_seq + 1 > t->served_next)
            t->served_next = st[i].last_seq + 1;
        if (st[i].last_seq > t->served_tseq)
            t->served_tseq = st[i].last_seq;
    }
    return (long)n;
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
    legacy_prune_dead();
    sys_prune();

    task = trace_task(req->pid);
    if (!task) {
        rc = -SIDBG_ESRCH;
        goto out;
    }

    if (req->kind == SIDBG_TRACE_KIND_STEP) {
        t = target_find_task(task);
        if (t) {
            sidbg_task_put(task);
            rc = t->flags == req->flags ? 0 : -SIDBG_EBUSY;
            goto out;
        }
        if (!trace_lock_ok()) {
            sidbg_task_put(task);
            rc = -SIDBG_ENODEV;
            goto out;
        }
        rc = trace_step_probe_on();
        if (rc != 0) {
            sidbg_task_put(task);
            goto out;
        }
        if ((req->flags & SIDBG_TRACE_SET_FP) &&
            trace_step_is_replace_mode()) {
            sidbg_task_put(task);
            maybe_step_probe_off();
            rc = -SIDBG_ENODEV;
            goto out;
        }
        t = target_alloc(task, req->pid, req->flags,
                         SIDBG_TRACE_STEP_ENTRIES, 0, 0);
        if (!t) {
            sidbg_task_put(task);
            maybe_step_probe_off();
            rc = -SIDBG_ENOMEM;
            goto out;
        }
        trace_step_enable(task);
        rc = 0;
        goto out;
    }

    if (sys_target_find(task)) {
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
        if (!g_sys_targets_n)
            trace_sys_probe_off();
        sidbg_task_put(task);
        goto out;
    }
    if (!sys_target_insert(task, req->pid)) {
        if (!g_sys_targets_n)
            trace_sys_probe_off();
        sidbg_task_put(task);
        rc = -SIDBG_ENOMEM;
        goto out;
    }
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
    legacy_prune_dead();
    sys_prune();
    if (req->kind == SIDBG_TRACE_KIND_KFUNC)
        rc = sidbg_kfunc_fetch(req);
    else if (req->kind == SIDBG_TRACE_KIND_STEP)
        rc = legacy_fetch_step(req);
    else
        rc = trace_fetch_kind(req->kind, req);
    ctrl_unlock();
    return rc;
}

void sidbg_trace_clear(const struct sidbg_trace_clear_req *req)
{
    uint32_t i;

    if (req->kind != SIDBG_TRACE_KIND_STEP &&
        req->kind != SIDBG_TRACE_KIND_SYSCALL &&
        req->kind != SIDBG_TRACE_KIND_KFUNC &&
        req->kind != 0xffffffffu)
        return;
    if (ctrl_lock())
        return;
    legacy_prune_dead();
    sys_prune();
    if (req->kind == SIDBG_TRACE_KIND_KFUNC || req->kind == 0xffffffffu)
        sidbg_kfunc_clear();
    if (req->kind == SIDBG_TRACE_KIND_SYSCALL || req->kind == 0xffffffffu)
        trace_clear_kind(SIDBG_TRACE_KIND_SYSCALL);
    if (req->kind == SIDBG_TRACE_KIND_STEP || req->kind == 0xffffffffu) {
        for (i = 0; i < SIDBG_TRACE_TARGETS; i++) {
            struct trace_target *t = &g_targets[i];

            if (!t->used)
                continue;
            t->total = 0;
            t->served_tseq = 0;
            t->served_next = 1;
            t->lost_unread = 0;
            t->filtered = 0;
            t->mark_seq = 0;
            t->mark_fill = 0;
            t->mark_head = 0;
            t->mark_overwritten = 0;
            t->paused = 0;
            t->resumed_pending = 0;
            t->epoch++;
        }
    }
    ctrl_unlock();
}

void sidbg_trace_state(struct sidbg_trace_state *out)
{
    uint64_t step_drop = 0;
    uint64_t step_cnt = 0;
    uint64_t step_targets = 0;
    uint64_t sys_drop = 0;
    uint64_t sys_cnt = 0;
    uint64_t kf_drop = 0;
    uint64_t kf_cnt = 0;
    uint32_t c;
    uint32_t i;
    int locked = (ctrl_lock() == 0);

    if (locked) {
        legacy_prune_dead();
        sys_prune();
    }
    block_zero(out, (uint32_t)sizeof(*out));
    for (i = 0; i < SIDBG_TRACE_TARGETS; i++) {
        struct trace_target *t = &g_targets[i];

        if (!t->used)
            continue;
        step_targets++;
        step_cnt += t->total;
        step_drop += target_unread_lost(t);
    }
    for (c = 0; c < g_nr_cpus && g_rings; c++) {
        struct trace_cpu_ring *r = &g_rings[c];
        uint64_t total;
        uint64_t oldest_k;
        uint64_t pending;

        total = load_acq64(&r->sys_total);
        sys_cnt += total;
        oldest_k = total > SIDBG_TRACE_SYS_ENTRIES ?
            total - SIDBG_TRACE_SYS_ENTRIES : 0;
        pending = oldest_k > r->sys_served_k ?
            oldest_k - r->sys_served_k : 0;
        sys_drop += r->sys_lost + pending;

        total = load_acq64(&r->kfunc_total);
        kf_cnt += total;
        oldest_k = total > SIDBG_TRACE_KFUNC_ENTRIES ?
            total - SIDBG_TRACE_KFUNC_ENTRIES : 0;
        pending = oldest_k > r->kfunc_served_k ?
            oldest_k - r->kfunc_served_k : 0;
        kf_drop += r->kfunc_lost + pending;
    }

    out->step_support = kf_do_el0_softstep != 0 ||
                        g_user_en_addr != 0 ? 0 : -SIDBG_ENODEV;
    out->sys_support = kf_tracepoint_probe_register != 0 &&
                       kf_tracepoint_probe_unregister != 0 &&
                       kf_tp_sys_enter != 0 && kf_tp_sys_exit != 0 &&
                       trace_lock_ok() ? 0 : -SIDBG_ENODEV;
    out->step_targets = (uint32_t)step_targets;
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

long sidbg_trace_stop(const struct sidbg_trace_set_req *req)
{
    void *task;
    struct trace_target *t;
    long rc = 0;

    if (ctrl_lock())
        return -SIDBG_EBUSY;
    legacy_prune_dead();
    sys_prune();
    task = trace_task(req->pid);
    if (!task) {
        rc = -SIDBG_ESRCH;
        goto out;
    }

    if (req->kind == SIDBG_TRACE_KIND_STEP) {
        t = target_find_task(task);
        sidbg_task_put(task);
        if (!t) {
            rc = -SIDBG_ESRCH;
            goto out;
        }
        stop_target_locked(t);
        rc = 0;
        goto out;
    }

    {
        struct trace_sys_target *st = sys_target_find(task);

        sidbg_task_put(task);
        if (!st) {
            rc = -SIDBG_ESRCH;
            goto out;
        }
        sys_target_remove(st);
        if (!g_sys_targets_n)
            trace_sys_ring_free(0);
    }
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

    if (g_exit_tp_on) {
        kf_tracepoint_probe_unregister(kf_tp_sched_exit, step_exit_cb, 0);
        sidbg_tracepoint_sync_unregister();
        g_exit_tp_on = 0;
    }
    trace_arm_exit();
    trace_sys_probe_off();
    for (i = 0; i < SIDBG_TRACE_TARGETS; i++) {
        struct trace_target *t = &g_targets[i];

        if (!t->used)
            continue;
        if (!t->dead)
            trace_step_disable(t->task);
        target_hash_remove(t);
        if (t->base)
            kf_vfree(t->base);
        if (t->task)
            sidbg_task_put(t->task);
        block_zero(t, (uint32_t)sizeof(*t));
    }
    for (i = 0; i < g_sys_targets_n; i++)
        sidbg_task_put(g_sys_targets[i].task);
    g_sys_targets_n = 0;
    g_bytes_used = 0;
    block_zero(g_buckets, (uint32_t)sizeof(g_buckets));

    trace_step_probe_off();
    trace_step_cpu_clear();

    trace_sys_ring_free(1);
    trace_kfunc_ring_free_impl(1);
    if (g_rings)
        kf_vfree(g_rings);
    g_rings = 0;
}
