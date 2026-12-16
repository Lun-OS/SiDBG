/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

/* Declared before the framework headers so the wrappers share one tag. */
struct mm_struct;
struct task_struct;
struct pid;

#include <linux/pid.h>
#include <linux/sched/mm.h>

#include "mem/walk/walk.h"
#include "mem/phys/phys.h"
#include <kallsyms.h>
#include <symbol.h>

#include "core/uaccess.h"
#include "core/log.h"
#include "core/defs/errno.h"

#define SIDBG_MM_SCAN_LEN     0x400
#define SIDBG_TASK_SCAN_LEN   0x300
#define SIDBG_REFCOUNT_MAX    0x1000000U
#define SIDBG_USAGE_CANDS     8

/* Leading fields of KernelPatch's exported mm_struct_offset. */
struct sidbg_kp_mm_offsets {
    int16_t mmap_base_offset;
    int16_t task_size_offset;
    int16_t pgd_offset;
};

static int g_pgd_off;
static int g_usage_off;
static void (*g_put_task)(struct task_struct *task);

void *sidbg_current(void)
{
    uint64_t task;

    /* arm64 keeps current in sp_el0. */
    asm volatile("mrs %0, sp_el0" : "=r"(task));
    return (void *)task;
}

int sidbg_pgd_offset(void)
{
    return g_pgd_off;
}

static uint64_t read_mm_pgd(void *mm)
{
    uint64_t pgd = 0;

    if (!mm || g_pgd_off <= 0)
        return 0;
    if (sidbg_copy_from_kn(&pgd, (const char *)mm + g_pgd_off, 8))
        return 0;
    return pgd;
}

static void task_put(void *task)
{
    uint32_t old;
    uint32_t newv;
    uint32_t rc;

    if (!task)
        return;
    if (g_usage_off <= 0) {
        kpm_warn("task ref leaked, usage offset unknown\n");
        return;
    }

    {
        volatile uint32_t *counter = (volatile uint32_t *)((char *)task + g_usage_off);

        asm volatile(
            "1: ldaxr %w[old], %[mem]\n"
            "   subs  %w[new], %w[old], #1\n"
            "   stlxr %w[rc], %w[new], %[mem]\n"
            "   cbnz  %w[rc], 1b\n"
            : [old] "=&r"(old), [new] "=&r"(newv), [rc] "=&r"(rc),
              [mem] "+Q"(*counter)
            :
            : "memory");
    }

    if (newv == 0) {
        if (g_put_task)
            g_put_task((struct task_struct *)task);
        else
            kpm_warn("__put_task_struct unavailable\n");
    }
}

/*
 * Locates task_struct.usage: the only field that rises by exactly one when
 * the task takes one more reference. Refcount sits on a 4-byte boundary, so
 * the scan steps by 4 and keeps the field that init_task also pins low.
 */
static int probe_usage_offset(void)
{
    static uint8_t before[SIDBG_TASK_SCAN_LEN];
    static uint8_t after[SIDBG_TASK_SCAN_LEN];
    uint32_t cands[SIDBG_USAGE_CANDS];
    uint32_t hits = 0;
    void *pid;
    void *task;
    void *task2;
    uint64_t init_task;
    int refs = 0;
    int off;
    int i;

    pid = find_get_pid(1);
    if (!pid) {
        kpm_dbg("usage probe: find_get_pid failed\n");
        return -1;
    }
    task = get_pid_task((struct pid *)pid, PIDTYPE_PID);
    if (!task) {
        kpm_dbg("usage probe: get_pid_task failed\n");
        put_pid((struct pid *)pid);
        return -1;
    }
    refs++;

    if (sidbg_copy_from_kn(before, task, SIDBG_TASK_SCAN_LEN)) {
        kpm_dbg("usage probe: snapshot unreadable\n");
        put_pid((struct pid *)pid);
        return -1;
    }

    task2 = get_pid_task((struct pid *)pid, PIDTYPE_PID);
    if (!task2 || task2 != task) {
        kpm_dbg("usage probe: unexpected task handle\n");
        put_pid((struct pid *)pid);
        return -1;
    }
    refs++;

    if (sidbg_copy_from_kn(after, task, SIDBG_TASK_SCAN_LEN)) {
        kpm_dbg("usage probe: snapshot unreadable\n");
        put_pid((struct pid *)pid);
        return -1;
    }

    for (off = 0; off + 4 <= SIDBG_TASK_SCAN_LEN; off += 4) {
        uint32_t a;
        uint32_t b;

        __builtin_memcpy(&a, before + off, 4);
        __builtin_memcpy(&b, after + off, 4);
        if (b != a + 1 || a < 1 || a >= SIDBG_REFCOUNT_MAX)
            continue;
        if (hits < SIDBG_USAGE_CANDS)
            cands[hits] = (uint32_t)off;
        hits++;
    }

    /* Other counters can rise by one too; init_task pins usage at 1..4. */
    if (hits > 1) {
        uint32_t keep[SIDBG_USAGE_CANDS];
        uint32_t kept = 0;

        init_task = kallsyms_lookup_name("init_task");
        for (i = 0; i < (int)hits && i < SIDBG_USAGE_CANDS; i++) {
            uint32_t v = 0;

            if (!init_task)
                break;
            if (sidbg_copy_from_kn(&v, (const char *)init_task + cands[i], 4))
                continue;
            if (v >= 1 && v <= 4)
                keep[kept++] = cands[i];
        }
        for (i = 0; i < (int)kept; i++)
            cands[i] = keep[i];
        hits = kept;
    }

    if (hits == 1) {
        uint32_t a;
        uint32_t b;
        void *task3;

        __builtin_memcpy(&a, before + cands[0], 4);
        task3 = get_pid_task((struct pid *)pid, PIDTYPE_PID);
        if (task3) {
            refs++;
            if (!sidbg_copy_from_kn(&b, (const char *)task + cands[0], 4) &&
                b == a + 2)
                g_usage_off = (int)cands[0];
        }
    }

    /* task_put needs the offset, so the drop happens after it is known. */
    if (g_usage_off > 0) {
        for (i = 0; i < refs; i++)
            task_put(task);
        put_pid((struct pid *)pid);
        kpm_dbg("usage offset %d\n", g_usage_off);
        return 0;
    }

    kpm_dbg("usage probe: hits=%u no unique field (refs=%d kept)\n", hits, refs);
    put_pid((struct pid *)pid);
    return -1;
}

/* Returns the live TTBR1 root as an image-mapped address; 0 when unknown. */
static uint64_t ttbr1_root_va(void)
{
    uint64_t ttbr1;
    uint64_t pa;
    uint32_t ps = sidbg_kernel_page_shift();

    if (!ps)
        return 0;
    asm volatile("mrs %0, ttbr1_el1" : "=r"(ttbr1));
    pa = ttbr1 & 0x0000fffffffffffeULL;
    pa &= ~((1ULL << ps) - 1);
    if (!pa)
        return 0;
    return sidbg_phys_to_kimg(pa);
}

/* Matches init_mm fields against the live TTBR1 root; -1 when unavailable. */
static int probe_pgd_offset_init_mm(void)
{
    uint64_t init_mm = kallsyms_lookup_name("init_mm");
    uint64_t root = ttbr1_root_va();
    int off;

    if (!init_mm || !root)
        return -1;
    for (off = 0; off + 8 <= SIDBG_MM_SCAN_LEN; off += 8) {
        uint64_t cand = 0;

        if (sidbg_copy_from_kn(&cand, (const void *)(init_mm + (uint64_t)off), 8))
            continue;
        if (cand == root)
            return off;
    }
    return -1;
}

/* Reads the pgd offset KernelPatch resolved; -1 when absent or out of range. */
static int probe_pgd_offset_kp(void)
{
    struct sidbg_kp_mm_offsets offs;
    unsigned long addr = symbol_lookup_name("mm_struct_offset");

    if (!addr)
        return -1;
    if (sidbg_copy_from_kn(&offs, (const void *)addr, sizeof(offs)))
        return -1;
    if (offs.pgd_offset <= 0 || offs.pgd_offset > SIDBG_MM_SCAN_LEN - 8)
        return -1;
    return (int)offs.pgd_offset;
}

int sidbg_proc_init(void)
{
    g_put_task = (void (*)(struct task_struct *))kallsyms_lookup_name("__put_task_struct");
    if (probe_usage_offset() < 0) {
        kpm_err("task usage offset unresolved\n");
        return -SIDBG_ENODEV;
    }

    g_pgd_off = probe_pgd_offset_init_mm();
    if (g_pgd_off > 0) {
        kpm_dbg("pgd offset %d src=init_mm\n", g_pgd_off);
        return 0;
    }
    g_pgd_off = probe_pgd_offset_kp();
    if (g_pgd_off > 0)
        kpm_dbg("pgd offset %d src=kp\n", g_pgd_off);
    else
        kpm_dbg("pgd offset pending lazy probe\n");
    return 0;
}

/* Finds mm->pgd offset by walking a VA known to be valid in this mm. */
int sidbg_proc_calibrate(uint64_t known_va)
{
    void *mm;
    void *task;
    int off;
    int shift;
    uint64_t align_mask;
    uint64_t phys;

    if (g_pgd_off > 0)
        return 0;
    if (!known_va)
        return -1;

    shift = sidbg_pgdir_shift(sidbg_user_va_bits(), sidbg_user_page_shift());
    if (!shift || shift >= sidbg_user_va_bits())
        return -1;
    align_mask = (8ULL << (sidbg_user_va_bits() - shift)) - 1;

    task = sidbg_current();
    if (!task)
        return -1;
    mm = get_task_mm((struct task_struct *)task);
    if (!mm)
        return -1;

    for (off = 0; off + 8 <= SIDBG_MM_SCAN_LEN; off += 8) {
        uint64_t cand = 0;

        if (sidbg_copy_from_kn(&cand, (const char *)mm + off, 8))
            continue;
        if (!cand || (cand & align_mask))
            continue;
        g_pgd_off = off;
        if (sidbg_walk(cand, known_va, &phys) == 0) {
            mmput((struct mm_struct *)mm);
            kpm_dbg("pgd offset %d src=lazy\n", off);
            return 0;
        }
        g_pgd_off = 0;
    }

    mmput((struct mm_struct *)mm);
    kpm_err("mm->pgd offset unresolved\n");
    return -1;
}

int sidbg_proc_acquire(int pid, sidbg_proc_t *out)
{
    void *pid_struct;
    void *task;
    void *mm;

    if (!out)
        return -SIDBG_EINVAL;
    out->pid = 0;
    out->task = 0;
    out->mm = 0;
    out->pgd = 0;

    if (g_pgd_off <= 0 || g_usage_off <= 0)
        return -SIDBG_ENODEV;

    pid_struct = find_get_pid(pid);
    if (!pid_struct)
        return -SIDBG_ESRCH;

    task = get_pid_task((struct pid *)pid_struct, PIDTYPE_PID);
    if (!task) {
        put_pid((struct pid *)pid_struct);
        return -SIDBG_ESRCH;
    }

    mm = get_task_mm((struct task_struct *)task);
    if (!mm) {
        task_put(task);
        put_pid((struct pid *)pid_struct);
        return -SIDBG_ESRCH;
    }

    out->pid = pid_struct;
    out->task = task;
    out->mm = mm;
    out->pgd = read_mm_pgd(mm);
    if (!out->pgd) {
        sidbg_proc_release(out);
        return -SIDBG_EFAULT;
    }
    return 0;
}

void sidbg_proc_release(sidbg_proc_t *p)
{
    if (!p)
        return;
    if (p->mm)
        mmput((struct mm_struct *)p->mm);
    if (p->task)
        task_put(p->task);
    if (p->pid)
        put_pid((struct pid *)p->pid);
    p->pid = 0;
    p->task = 0;
    p->mm = 0;
    p->pgd = 0;
}

/* Releases one task reference taken by the caller; no-op without the
 * __put_task_struct symbol. */
void sidbg_task_put(void *task)
{
    task_put(task);
}
