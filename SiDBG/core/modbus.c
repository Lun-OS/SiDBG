/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "core/modbus.h"
#include "core/api/uapi.h"
#include "core/extcmd.h"
#include "core/log.h"
#include "core/defs/errno.h"
#include "ioctl/kcmd.h"

extern long notify_modules_event(const char *event, const char *args,
                                 void *reserved);

typedef long (*entry_fn)(uint32_t cmd, void *karg);

struct mod_peer {
    char name[SIDBG_MOD_NAME_LEN];
    uint64_t addr;
    uint32_t used;
};

static struct mod_peer g_peers[SIDBG_MOD_MAX_PEERS];
static volatile uint32_t g_lock;
static int g_announced;

static void msg_zero(struct sidbg_mod_msg *msg)
{
    uint8_t *p = (uint8_t *)msg;
    unsigned long i;

    for (i = 0; i < sizeof(*msg); i++)
        p[i] = 0;
}

static int name_valid(const char *name)
{
    int i;

    for (i = 0; i < SIDBG_MOD_NAME_LEN; i++) {
        if (!name[i])
            return i > 0;
    }
    return 0;
}

static int name_eq(const char *a, const char *b)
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

static void name_copy(char *dst, const char *src)
{
    int i;

    for (i = 0; i < SIDBG_MOD_NAME_LEN - 1 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = 0;
}

static void table_lock(void)
{
    uint32_t old;
    uint32_t bad;
    uint32_t one = 1;

    asm volatile(
        "1: ldaxr %w[old], %[mem]\n"
        "   cbnz  %w[old], 1b\n"
        "   stlxr %w[bad], %w[one], %[mem]\n"
        "   cbnz  %w[bad], 1b\n"
        : [old] "=&r"(old), [bad] "=&r"(bad), [mem] "+Q"(g_lock)
        : [one] "r"(one)
        : "memory");
}

static void table_unlock(void)
{
    uint32_t zero = 0;

    asm volatile("stlr %w[zero], %[mem]"
                 :
                 : [zero] "r"(zero), [mem] "Q"(g_lock)
                 : "memory");
}

/* Caller holds the table lock. */
static int peer_seek(const char *name)
{
    int i;

    for (i = 0; i < SIDBG_MOD_MAX_PEERS; i++) {
        if (g_peers[i].used && name_eq(g_peers[i].name, name))
            return i;
    }
    return -1;
}

static int peer_put(const char *name, uint64_t addr)
{
    int idx;
    int i;
    int changed = 0;
    uint64_t old_addr = 0;

    table_lock();
    idx = peer_seek(name);
    if (idx < 0) {
        for (i = 0; i < SIDBG_MOD_MAX_PEERS; i++) {
            if (!g_peers[i].used) {
                idx = i;
                break;
            }
        }
    } else if (g_peers[idx].addr != addr) {
        changed = 1;
        old_addr = g_peers[idx].addr;
    }
    if (idx < 0) {
        table_unlock();
        kpm_warn("mod: peer table full\n");
        return -SIDBG_ENOMEM;
    }
    if (!g_peers[idx].used) {
        name_copy(g_peers[idx].name, name);
        g_peers[idx].used = 1;
    }
    g_peers[idx].addr = addr;
    table_unlock();
    if (changed) {
        kpm_warn("mod: peer %s address changed\n", name);
        sidbg_ext_module_gone(name, old_addr);
    }
    return 0;
}

static void peer_del(const char *name, uint64_t addr)
{
    int idx;

    table_lock();
    idx = peer_seek(name);
    if (idx >= 0 && g_peers[idx].addr == addr)
        g_peers[idx].used = 0;
    table_unlock();
    sidbg_ext_module_gone(name, addr);
}

int sidbg_mod_peer_get(const char *name, uint64_t *addr)
{
    int idx;
    int rc = -SIDBG_ENODEV;

    if (!name || !addr || !name_valid(name))
        return -SIDBG_EINVAL;
    table_lock();
    idx = peer_seek(name);
    if (idx >= 0) {
        *addr = g_peers[idx].addr;
        rc = 0;
    }
    table_unlock();
    return rc;
}

/* Status 0 from the event bus: register the sender and answer with 1. */
static long handle_announce(const struct sidbg_mod_msg *msg)
{
    struct sidbg_mod_msg reply;
    entry_fn fn;
    long rc;

    if (!msg->addr)
        return -SIDBG_EINVAL;
    if (peer_put(msg->name, msg->addr) < 0)
        return -SIDBG_ENOMEM;

    msg_zero(&reply);
    name_copy(reply.name, SIDBG_MOD_SELF);
    reply.status = SIDBG_MOD_ST_REPLY;
    reply.addr = (uint64_t)(uintptr_t)sidbg_kcmd;

    fn = (entry_fn)(uintptr_t)msg->addr;
    rc = fn(SIDBG_MOD_CMD_NOTIFY, &reply);
    if (rc < 0)
        kpm_warn("mod: reply to %s failed rc=%ld\n", msg->name, rc);
    kpm_dbg("mod: peer %s online\n", msg->name);
    return 0;
}

long sidbg_mod_event(const char *args)
{
    const struct sidbg_mod_msg *msg =
        (const struct sidbg_mod_msg *)(const void *)args;

    if (!msg || !name_valid(msg->name))
        return -SIDBG_EINVAL;
    if (name_eq(msg->name, SIDBG_MOD_SELF))
        return 0;

    if (msg->status == SIDBG_MOD_ST_INIT)
        return handle_announce(msg);
    if (msg->status == SIDBG_MOD_ST_UNLOAD) {
        peer_del(msg->name, msg->addr);
        kpm_dbg("mod: peer %s offline\n", msg->name);
    }
    return 0;
}

/* Entry command 0x80000000: status 1 reply delivered by direct call. */
long sidbg_mod_notify_cmd(void *karg)
{
    const struct sidbg_mod_msg *msg =
        (const struct sidbg_mod_msg *)(const void *)karg;

    if (!msg || !name_valid(msg->name))
        return -SIDBG_EINVAL;
    if (msg->status != SIDBG_MOD_ST_REPLY || !msg->addr)
        return -SIDBG_EINVAL;
    if (name_eq(msg->name, SIDBG_MOD_SELF))
        return -SIDBG_EINVAL;
    return peer_put(msg->name, msg->addr);
}

int sidbg_mod_announce(void)
{
    struct sidbg_mod_msg msg;

    msg_zero(&msg);
    name_copy(msg.name, SIDBG_MOD_SELF);
    msg.status = SIDBG_MOD_ST_INIT;
    msg.addr = (uint64_t)(uintptr_t)sidbg_kcmd;
    g_announced = 1;
    (void)notify_modules_event(SIDBG_MOD_EVENT, (const char *)&msg, 0);
    kpm_dbg("mod: announced\n");
    return 0;
}

void sidbg_mod_unload(void)
{
    struct sidbg_mod_msg msg;

    if (!g_announced)
        return;
    g_announced = 0;
    msg_zero(&msg);
    name_copy(msg.name, SIDBG_MOD_SELF);
    msg.status = SIDBG_MOD_ST_UNLOAD;
    msg.addr = (uint64_t)(uintptr_t)sidbg_kcmd;
    (void)notify_modules_event(SIDBG_MOD_EVENT, (const char *)&msg, 0);
    kpm_dbg("mod: unloaded\n");
}
