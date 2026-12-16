/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <hook.h>
#include <linux/vmalloc.h>

#include "core/api/uapi.h"
#include "core/log.h"
#include "core/ksyms.h"
#include "core/uaccess.h"
#include "core/defs/errno.h"
#include "bp/kfunc.h"
#include "mem/walk/walk.h"

#define SIDBG_KFUNC_SLOTS    8
#define SIDBG_KFUNC_ENTRIES  1024
#define SIDBG_PIDTYPE_PID    0
#define SIDBG_PIDTYPE_TGID   1

struct kfunc_slot {
    uint32_t used;
    uint32_t argno;
    uint32_t pid;
    uint64_t addr;
};

static struct kfunc_slot g_slots[SIDBG_KFUNC_SLOTS];
static struct sidbg_trace_kfunc *g_ring;
static uint32_t g_head;
static uint32_t g_fill;
static uint32_t g_dropped;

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

static void *kfunc_current(void)
{
    uint64_t sp = 0;

    asm volatile("mrs %0, sp_el0" : "=r"(sp));
    return (void *)(uintptr_t)sp;
}

static int kfunc_nr(void *task, int type)
{
    if (!kf_task_pid_nr_ns)
        return 0;
    return kf_task_pid_nr_ns(task, type, 0);
}

static void kfunc_push(const struct sidbg_trace_kfunc *e)
{
    if (!g_ring) {
        g_dropped++;
        return;
    }
    block_copy(&g_ring[g_head], e, sizeof(*e));
    g_head = (g_head + 1) % SIDBG_KFUNC_ENTRIES;
    if (g_fill < SIDBG_KFUNC_ENTRIES)
        g_fill++;
}

static int slot_any_used(void)
{
    int i;

    for (i = 0; i < SIDBG_KFUNC_SLOTS; i++)
        if (g_slots[i].used)
            return 1;
    return 0;
}

static void kfunc_ring_drop(void)
{
    if (g_ring)
        kf_vfree(g_ring);
    g_ring = 0;
    g_head = 0;
    g_fill = 0;
    g_dropped = 0;
}

static void kfunc_before(hook_fargs8_t *fa, void *udata)
{
    uint32_t id = (uint32_t)(uintptr_t)udata;
    struct kfunc_slot *s;
    struct sidbg_trace_kfunc e;
    void *task;
    uint32_t i;

    if (id >= SIDBG_KFUNC_SLOTS)
        return;
    s = &g_slots[id];
    if (!s->used)
        return;
    task = kfunc_current();
    if (s->pid && kfunc_nr(task, SIDBG_PIDTYPE_TGID) != (int)s->pid)
        return;

    block_zero(&e, sizeof(e));
    e.ts = kpm_now_ns();
    e.func = s->addr;
    e.id = id;
    e.flags = 2;
    e.tgid = (uint32_t)kfunc_nr(task, SIDBG_PIDTYPE_TGID);
    e.tid = (uint32_t)kfunc_nr(task, SIDBG_PIDTYPE_PID);
    for (i = 0; i < s->argno && i < 6; i++)
        e.args[i] = fa->args[i];
    kfunc_push(&e);
}

static void kfunc_after(hook_fargs8_t *fa, void *udata)
{
    uint32_t id = (uint32_t)(uintptr_t)udata;
    struct kfunc_slot *s;
    struct sidbg_trace_kfunc e;
    void *task;

    if (id >= SIDBG_KFUNC_SLOTS)
        return;
    s = &g_slots[id];
    if (!s->used)
        return;
    task = kfunc_current();
    if (s->pid && kfunc_nr(task, SIDBG_PIDTYPE_TGID) != (int)s->pid)
        return;

    block_zero(&e, sizeof(e));
    e.ts = kpm_now_ns();
    e.func = s->addr;
    e.id = id;
    e.flags = 1;
    e.tgid = (uint32_t)kfunc_nr(task, SIDBG_PIDTYPE_TGID);
    e.tid = (uint32_t)kfunc_nr(task, SIDBG_PIDTYPE_PID);
    e.ret = fa->ret;
    kfunc_push(&e);
}

long sidbg_kfunc_add(const struct sidbg_kfunc_req *req)
{
    uint64_t kernel_base;
    hook_err_t err;
    int id = -1;
    int i;

    if (!req->addr || (req->addr & 3) || req->argno > 6)
        return -SIDBG_EINVAL;
    kernel_base = ~0ULL << sidbg_kernel_va_bits();
    if (req->addr < kernel_base)
        return -SIDBG_EINVAL;

    for (i = 0; i < SIDBG_KFUNC_SLOTS; i++) {
        if (g_slots[i].used && g_slots[i].addr == req->addr)
            return -SIDBG_EBUSY;
        if (!g_slots[i].used && id < 0)
            id = i;
    }
    if (id < 0)
        return -SIDBG_ENOMEM;

    if (!g_ring) {
        g_ring = kf_vmalloc(SIDBG_KFUNC_ENTRIES * sizeof(*g_ring));
        if (!g_ring)
            return -SIDBG_ENOMEM;
        block_zero(g_ring, SIDBG_KFUNC_ENTRIES * (uint32_t)sizeof(*g_ring));
        g_head = 0;
        g_fill = 0;
        g_dropped = 0;
    }

    block_zero(&g_slots[id], sizeof(g_slots[id]));
    g_slots[id].used = 1;
    g_slots[id].argno = req->argno;
    g_slots[id].pid = req->pid;
    g_slots[id].addr = req->addr;

    err = hook_wrap((void *)(uintptr_t)req->addr, (int32_t)req->argno,
                    kfunc_before, kfunc_after, (void *)(uintptr_t)id);
    if (err != HOOK_NO_ERR) {
        block_zero(&g_slots[id], sizeof(g_slots[id]));
        if (!slot_any_used())
            kfunc_ring_drop();
        return -SIDBG_ENODEV;
    }
    return id;
}

long sidbg_kfunc_del(uint32_t id)
{
    if (id >= SIDBG_KFUNC_SLOTS || !g_slots[id].used)
        return -SIDBG_EINVAL;

    hook_unwrap((void *)(uintptr_t)g_slots[id].addr, kfunc_before,
                kfunc_after);
    block_zero(&g_slots[id], sizeof(g_slots[id]));
    if (!slot_any_used())
        kfunc_ring_drop();
    return 0;
}

long sidbg_kfunc_fetch(const struct sidbg_trace_list_req *req)
{
    uint32_t n;

    if (req->max > SIDBG_KFUNC_ENTRIES)
        return -SIDBG_EINVAL;
    if (!g_ring)
        return 0;

    for (n = 0; n < req->max && n < g_fill; n++) {
        uint32_t pos = (g_head + SIDBG_KFUNC_ENTRIES - 1 - n)
                       % SIDBG_KFUNC_ENTRIES;

        if (sidbg_copy_to_user((void __user *)(unsigned long)(req->buf +
                               n * sizeof(*g_ring)), &g_ring[pos],
                               sizeof(*g_ring)))
            return -SIDBG_EFAULT;
    }
    return (long)n;
}

void sidbg_kfunc_clear(void)
{
    if (g_ring)
        block_zero(g_ring, SIDBG_KFUNC_ENTRIES * (uint32_t)sizeof(*g_ring));
    g_head = 0;
    g_fill = 0;
    g_dropped = 0;
}

void sidbg_kfunc_exit(void)
{
    uint32_t i;

    for (i = 0; i < SIDBG_KFUNC_SLOTS; i++)
        if (g_slots[i].used)
            sidbg_kfunc_del(i);
}
