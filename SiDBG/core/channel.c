/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kallsyms.h>
#include <kputils.h>

#include "core/channel.h"
#include "core/inflight.h"
#include "core/log.h"
#include "core/state.h"
#include "core/api/uapi.h"
#include "core/defs/errno.h"

#define SIDBG_FOPS_SLOTS  24
#define SIDBG_ERRNO_MAX   4095UL
#define SIDBG_ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

struct file;

typedef struct file *(*sidbg_getfile_fn)(const char *name, const void *fops,
                                         void *priv, int flags);
typedef int (*sidbg_getfd_fn)(unsigned int flags);
typedef void (*sidbg_putfd_fn)(unsigned int fd);
typedef void (*sidbg_fdinstall_fn)(unsigned int fd, struct file *file);
typedef long (*sidbg_copyout_fn)(void __user *to, const void *from, unsigned long n);

static uintptr_t g_fops[SIDBG_FOPS_SLOTS];
static int g_fops_slot = -1;
static int g_on;

static sidbg_getfile_fn g_getfile;
static sidbg_getfd_fn g_getfd;
static sidbg_putfd_fn g_putfd;
static sidbg_fdinstall_fn g_fdinstall;
static sidbg_copyout_fn g_copyout;

static long channel_copy_out(void __user *to, const void *from, unsigned long n)
{
    if (!g_copyout)
        return -SIDBG_ENODEV;
    return g_copyout(to, from, n) ? -SIDBG_EFAULT : 0;
}

/* Runs as f_op->unlocked_ioctl of the channel handle. */
static long channel_ioctl(void *file, unsigned int cmd, unsigned long arg)
{
    uint64_t state;
    long ret;

    (void)file;

    if (!g_on)
        return -SIDBG_ENODEV;
    if (current_uid() != 0)
        return -SIDBG_EPERM;

    sidbg_inflight_inc();
    switch (cmd) {
    case SIDBG_IOC_STATUS:
        if (!arg) {
            ret = -SIDBG_EINVAL;
            break;
        }
        state = sidbg_state_get();
        ret = channel_copy_out((void __user *)arg, &state, sizeof(state));
        break;
    default:
        ret = -SIDBG_ENOTTY;
        break;
    }
    sidbg_inflight_dec();
    return ret;
}

/*
 * Resolve the unlocked_ioctl field index from a live file_operations whose
 * handler symbol is known, so the layout follows the running kernel.
 */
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

    if (g_on)
        return -SIDBG_EBUSY;

    slot = channel_fops_slot();
    if (slot < 0) {
        kpm_dbg("fops slot unresolved\n");
        return -SIDBG_ENODEV;
    }

    g_getfile = (sidbg_getfile_fn)kallsyms_lookup_name("anon_inode_getfile");
    g_getfd = (sidbg_getfd_fn)kallsyms_lookup_name("get_unused_fd_flags");
    g_putfd = (sidbg_putfd_fn)kallsyms_lookup_name("put_unused_fd");
    g_fdinstall = (sidbg_fdinstall_fn)kallsyms_lookup_name("fd_install");
    g_copyout = (sidbg_copyout_fn)kallsyms_lookup_name("_copy_to_user");
    if (!g_copyout)
        g_copyout = (sidbg_copyout_fn)kallsyms_lookup_name("__arch_copy_to_user");

    if (!g_getfile || !g_getfd || !g_putfd || !g_fdinstall || !g_copyout) {
        kpm_dbg("channel symbols missing\n");
        return -SIDBG_ENODEV;
    }

    g_fops[slot] = (uintptr_t)channel_ioctl;
    g_fops_slot = slot;
    g_on = 1;
    return 0;
}

void sidbg_channel_off(void)
{
    g_on = 0;
}

/* Returns 0 after the fd number is copied out, or a negative errno. */
long sidbg_channel_open(void __user *uout)
{
    struct file *file;
    uintptr_t addr;
    int fd;
    int ufd;
    long ret;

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
    if (addr >= (uintptr_t)-SIDBG_ERRNO_MAX) {
        g_putfd((unsigned int)fd);
        return (long)addr;
    }

    g_fdinstall((unsigned int)fd, file);

    ufd = fd;
    ret = channel_copy_out(uout, &ufd, sizeof(ufd));
    if (ret < 0)
        kpm_dbg("fd copy failed, fd %d stays open\n", fd);
    return ret;
}
