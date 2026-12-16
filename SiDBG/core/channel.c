/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kallsyms.h>
#include <kputils.h>

#include "core/channel.h"
#include "core/inflight.h"
#include "core/log.h"
#include "core/uaccess.h"
#include "core/api/uapi.h"
#include "core/defs/errno.h"
#include "ioctl/dispatch.h"

#define SIDBG_FOPS_SLOTS  24
#define SIDBG_ERR_PTR_MAX 4095UL
#define SIDBG_ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

struct file;

typedef struct file *(*getfile_fn)(const char *name, const void *fops, void *priv, int flags);
typedef int (*getfd_fn)(unsigned int flags);
typedef void (*putfd_fn)(unsigned int fd);
typedef void (*fdinstall_fn)(unsigned int fd, struct file *file);

static uintptr_t g_fops[SIDBG_FOPS_SLOTS];
static int g_on;

static getfile_fn g_getfile;
static getfd_fn g_getfd;
static putfd_fn g_putfd;
static fdinstall_fn g_fdinstall;

/* Runs as f_op->unlocked_ioctl of the channel handle. */
static long channel_ioctl(void *file, unsigned int cmd, unsigned long arg)
{
    long ret;

    (void)file;

    if (!g_on)
        return -SIDBG_ENODEV;

    /* Fd possession is the capability; issuance is gated at open. */
    sidbg_inflight_inc();
    ret = sidbg_ioctl_dispatch(cmd, arg);
    sidbg_inflight_dec();
    return ret;
}

/* Resolves the unlocked_ioctl index from a live fops with a known handler. */
static int channel_fops_slot(void)
{
    static const char *const names[] = {
        "proc_reg_file_ops",
        "proc_reg_file_ops_no_compat",
        "proc_reg_file_ops_compat",
    };
    uintptr_t handler = kallsyms_lookup_name("proc_reg_unlocked_ioctl");
    uintptr_t base;
    int i;
    unsigned int n;

    if (!handler)
        return -1;

    for (n = 0; n < SIDBG_ARRAY_LEN(names); n++) {
        base = kallsyms_lookup_name(names[n]);
        if (!base)
            continue;
        for (i = 1; i < SIDBG_FOPS_SLOTS; i++) {
            if (*(uintptr_t *)(base + (uintptr_t)i * sizeof(uintptr_t)) == handler)
                return i;
        }
    }
    return -1;
}

long sidbg_channel_init(void)
{
    int slot;
    long ret;

    if (g_on)
        return -SIDBG_EBUSY;

    ret = sidbg_uaccess_init();
    if (ret < 0)
        return ret;

    slot = channel_fops_slot();
    if (slot < 0) {
        kpm_err("fops slot unresolved\n");
        return -SIDBG_ENODEV;
    }

    g_getfile = (getfile_fn)kallsyms_lookup_name("anon_inode_getfile");
    g_getfd = (getfd_fn)kallsyms_lookup_name("get_unused_fd_flags");
    g_putfd = (putfd_fn)kallsyms_lookup_name("put_unused_fd");
    g_fdinstall = (fdinstall_fn)kallsyms_lookup_name("fd_install");

    if (!g_getfile || !g_getfd || !g_putfd || !g_fdinstall) {
        kpm_err("channel symbols missing\n");
        return -SIDBG_ENODEV;
    }

    g_fops[slot] = (uintptr_t)channel_ioctl;
    g_on = 1;
    return 0;
}

void sidbg_channel_off(void)
{
    g_on = 0;
}

/* Returns 0 after the fd number is copied out. */
long sidbg_channel_open(void __user *uout)
{
    struct file *file;
    uintptr_t addr;
    int fd;
    int ufd;

    if (!g_on)
        return -SIDBG_ENODEV;
    if (!uout)
        return -SIDBG_EINVAL;
    if (current_uid() != 0)
        return -SIDBG_EPERM;

    fd = g_getfd(SIDBG_O_CLOEXEC);
    if (fd < 0)
        return (long)fd;

    file = g_getfile("sidbg", g_fops, 0, SIDBG_O_RDONLY);
    addr = (uintptr_t)file;
    if (addr >= (uintptr_t)-SIDBG_ERR_PTR_MAX) {
        g_putfd((unsigned int)fd);
        return (long)addr;
    }

    g_fdinstall((unsigned int)fd, file);

    ufd = fd;
    if (sidbg_copy_to_user(uout, &ufd, sizeof(ufd))) {
        kpm_warn("fd copy failed, fd %d stays open\n", fd);
        return -SIDBG_EFAULT;
    }
    return 0;
}
