/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "core/extcmd.h"
#include "core/ksyms.h"
#include "core/log.h"
#include "core/modbus.h"
#include "core/uaccess.h"
#include "core/defs/errno.h"

#define SIDBG_EXT_MAX_RANGES 16

enum ext_state {
    EXT_FREE = 0,
    EXT_ACTIVE,
    EXT_DEAD,
    EXT_REMOVING,
};

struct ext_entry {
    uint32_t state;
    uint32_t active;
    char name[SIDBG_MOD_NAME_LEN];
    uint64_t module_addr;
    uint64_t handler;
    uint32_t lo;
    uint32_t hi;
};

static struct ext_entry g_ext[SIDBG_EXT_MAX_RANGES];
static volatile uint32_t g_ext_lock;

static void ext_zero(void *dst, uint32_t n)
{
    uint64_t *d = dst;

    for (; n >= 8; n -= 8)
        *d++ = 0;
}

static void ext_lock(void)
{
    uint32_t old;
    uint32_t bad;
    uint32_t one = 1;

    asm volatile(
        "1: ldaxr %w[old], %[mem]\n"
        "   cbnz  %w[old], 1b\n"
        "   stlxr %w[bad], %w[one], %[mem]\n"
        "   cbnz  %w[bad], 1b\n"
        : [old] "=&r"(old), [bad] "=&r"(bad), [mem] "+Q"(g_ext_lock)
        : [one] "r"(one)
        : "memory");
}

static void ext_unlock(void)
{
    uint32_t zero = 0;

    asm volatile("stlr %w[zero], %[mem]"
                 :
                 : [zero] "r"(zero), [mem] "Q"(g_ext_lock)
                 : "memory");
}

static int ext_name_valid(const char *name)
{
    int i;

    for (i = 0; i < SIDBG_MOD_NAME_LEN; i++) {
        if (!name[i])
            return i > 0;
    }
    return 0;
}

static int ext_name_eq(const char *a, const char *b)
{
    int i;

    for (i = 0; i < SIDBG_MOD_NAME_LEN; i++) {
        if (a[i] != b[i])
            return 0;
        if (!a[i])
            return 1;
    }
    return 1;
}

static void ext_name_copy(char *dst, const char *src)
{
    int i;

    for (i = 0; i < SIDBG_MOD_NAME_LEN - 1 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = 0;
}

static int ext_handler_valid(uint64_t handler)
{
    if (!handler || (handler & 3u))
        return 0;
    return sidbg_ptr_is_kernel((const void *)(uintptr_t)handler);
}

/* Caller holds the table lock. */
static void ext_reap_locked(void)
{
    int i;

    for (i = 0; i < SIDBG_EXT_MAX_RANGES; i++) {
        struct ext_entry *e = &g_ext[i];

        if (e->state == EXT_DEAD && !e->active)
            ext_zero(e, (uint32_t)sizeof(*e));
    }
}

/* Caller must be in process context; submodule exit calls UNREG. */
static void ext_wait_zero(int idx)
{
    for (;;) {
        uint32_t active;
        long ticks;

        ext_lock();
        active = g_ext[idx].active;
        ext_unlock();
        if (!active)
            return;

        ticks = kf_msecs_to_jiffies ? kf_msecs_to_jiffies(10) : 1;
        if (ticks <= 0)
            ticks = 1;
        if (kf_schedule_timeout_uninterruptible)
            kf_schedule_timeout_uninterruptible(ticks);
        else if (kf_schedule_timeout_interruptible)
            kf_schedule_timeout_interruptible(ticks);
        else
            asm volatile("yield" ::: "memory");
    }
}

static long ext_reg_finish(struct sidbg_ext_cmd_reg *req, long rc)
{
    if (req)
        req->status = (int32_t)rc;
    return rc;
}

static long ext_unreg_finish(struct sidbg_ext_cmd_unreg *req, long rc)
{
    if (req)
        req->status = (int32_t)rc;
    return rc;
}

long sidbg_ext_register(struct sidbg_ext_cmd_reg *req)
{
    struct ext_entry *e = 0;
    uint64_t peer = 0;
    int i;
    int slot = -1;
    long rc = 0;

    if (!req)
        return -SIDBG_EINVAL;
    if (req->magic != SIDBG_EXT_MAGIC || req->abi != SIDBG_EXT_ABI ||
        !ext_name_valid(req->name) ||
        ext_name_eq(req->name, SIDBG_MOD_SELF) ||
        !req->module_addr || !ext_handler_valid(req->handler) ||
        req->lo < SIDBG_IOC_EXT_NR_MIN ||
        req->hi > SIDBG_IOC_EXT_NR_MAX || req->lo > req->hi)
        return ext_reg_finish(req, -SIDBG_EINVAL);

    ext_lock();
    ext_reap_locked();
    if (sidbg_mod_peer_get(req->name, &peer) < 0 ||
        peer != req->module_addr) {
        rc = -SIDBG_ENODEV;
        goto out;
    }

    for (i = 0; i < SIDBG_EXT_MAX_RANGES; i++) {
        struct ext_entry *cur = &g_ext[i];

        if (cur->state == EXT_FREE) {
            if (slot < 0)
                slot = i;
            continue;
        }
        if (req->lo <= cur->hi && cur->lo <= req->hi) {
            rc = -SIDBG_EBUSY;
            goto out;
        }
    }
    if (slot < 0) {
        rc = -SIDBG_ENOMEM;
        goto out;
    }

    e = &g_ext[slot];
    ext_zero(e, (uint32_t)sizeof(*e));
    ext_name_copy(e->name, req->name);
    e->module_addr = req->module_addr;
    e->handler = req->handler;
    e->lo = req->lo;
    e->hi = req->hi;
    e->active = 0;
    e->state = EXT_ACTIVE;
    asm volatile("dmb ishst" ::: "memory");
out:
    ext_unlock();
    return ext_reg_finish(req, rc);
}

long sidbg_ext_unregister(struct sidbg_ext_cmd_unreg *req)
{
    int wildcard;
    int matched = 0;
    long rc = 0;

    if (!req)
        return -SIDBG_EINVAL;
    if (req->magic != SIDBG_EXT_MAGIC || req->abi != SIDBG_EXT_ABI ||
        !ext_name_valid(req->name) ||
        ext_name_eq(req->name, SIDBG_MOD_SELF) || !req->module_addr)
        return ext_unreg_finish(req, -SIDBG_EINVAL);

    wildcard = (req->lo == 0 && req->hi == 0);
    if (!wildcard &&
        (req->lo < SIDBG_IOC_EXT_NR_MIN ||
         req->hi > SIDBG_IOC_EXT_NR_MAX || req->lo > req->hi))
        return ext_unreg_finish(req, -SIDBG_EINVAL);

    for (;;) {
        int idx = -1;
        int i;

        ext_lock();
        ext_reap_locked();
        for (i = 0; i < SIDBG_EXT_MAX_RANGES; i++) {
            struct ext_entry *e = &g_ext[i];

            if (e->state == EXT_FREE)
                continue;
            if (!ext_name_eq(e->name, req->name) ||
                e->module_addr != req->module_addr)
                continue;
            if (!wildcard && (e->lo != req->lo || e->hi != req->hi))
                continue;
            idx = i;
            break;
        }
        if (idx < 0) {
            ext_unlock();
            break;
        }
        if (g_ext[idx].state == EXT_ACTIVE ||
            g_ext[idx].state == EXT_DEAD)
            g_ext[idx].state = EXT_REMOVING;
        ext_unlock();

        matched = 1;
        ext_wait_zero(idx);

        ext_lock();
        if (g_ext[idx].state == EXT_REMOVING && !g_ext[idx].active)
            ext_zero(&g_ext[idx], (uint32_t)sizeof(g_ext[idx]));
        ext_unlock();
        if (!wildcard)
            break;
    }

    if (!matched)
        rc = -SIDBG_ESRCH;
    return ext_unreg_finish(req, rc);
}

long sidbg_ext_dispatch(uint32_t cmd, unsigned long arg)
{
    uint32_t nr = cmd & 0xffu;
    uint64_t handler = 0;
    int slot = -1;
    int i;
    long rc;

    ext_lock();
    for (i = 0; i < SIDBG_EXT_MAX_RANGES; i++) {
        struct ext_entry *e = &g_ext[i];

        if (e->state != EXT_ACTIVE)
            continue;
        if (nr < e->lo || nr > e->hi)
            continue;
        e->active++;
        handler = e->handler;
        slot = i;
        break;
    }
    ext_unlock();

    if (!handler)
        return -SIDBG_ENOTTY;

    rc = ((sidbg_ext_cmd_fn)(uintptr_t)handler)(cmd, arg);

    ext_lock();
    if (slot >= 0 && g_ext[slot].active)
        g_ext[slot].active--;
    ext_unlock();
    return rc;
}

/* Called from the sidbg_mod event path under RCU; must not sleep. */
void sidbg_ext_module_gone(const char *name, uint64_t module_addr)
{
    int i;

    if (!name || !module_addr)
        return;

    ext_lock();
    for (i = 0; i < SIDBG_EXT_MAX_RANGES; i++) {
        struct ext_entry *e = &g_ext[i];

        if (e->state == EXT_FREE)
            continue;
        if (!ext_name_eq(e->name, name) || e->module_addr != module_addr)
            continue;
        if (e->state == EXT_ACTIVE)
            e->state = EXT_DEAD;
        if (e->state == EXT_DEAD && !e->active)
            ext_zero(e, (uint32_t)sizeof(*e));
    }
    ext_unlock();
}

void sidbg_ext_clear(void)
{
    ext_lock();
    ext_zero(g_ext, (uint32_t)sizeof(g_ext));
    ext_unlock();
}
