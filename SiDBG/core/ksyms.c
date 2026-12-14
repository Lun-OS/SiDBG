/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kallsyms.h>

struct mm_struct;
struct task_struct;
struct pid;

#include <linux/fs.h>
#include <linux/pid.h>
#include <linux/sched/mm.h>
#include <linux/vmalloc.h>

#include "core/ksyms.h"
#include "core/log.h"
#include "core/defs/errno.h"

/* The framework headers declare these pointers; the module owns them. */
typeof(kf_vmap) kf_vmap;
typeof(kf_vunmap) kf_vunmap;
typeof(kf_vmalloc) kf_vmalloc;
typeof(kf_vmalloc_noprof) kf_vmalloc_noprof;
typeof(kf_vfree) kf_vfree;
typeof(kf_filp_open) kf_filp_open;
typeof(kf_filp_close) kf_filp_close;
typeof(kf_kernel_read) kf_kernel_read;
typeof(kf_find_get_pid) kf_find_get_pid;
typeof(kf_get_pid_task) kf_get_pid_task;
typeof(kf_put_pid) kf_put_pid;
typeof(kf_get_task_mm) kf_get_task_mm;
typeof(kf_mmput) kf_mmput;

#define SIDBG_RESOLVE(name, sym)                                            \
    do {                                                                    \
        if (!kf_##name)                                                     \
            kf_##name = (typeof(kf_##name))kallsyms_lookup_name(sym);        \
    } while (0)

int sidbg_ksyms_init(void)
{
    SIDBG_RESOLVE(vmap, "vmap");
    SIDBG_RESOLVE(vunmap, "vunmap");
    SIDBG_RESOLVE(vmalloc, "vmalloc");
    SIDBG_RESOLVE(vmalloc_noprof, "vmalloc_noprof");
    SIDBG_RESOLVE(vfree, "vfree");
    SIDBG_RESOLVE(filp_open, "filp_open");
    SIDBG_RESOLVE(filp_close, "filp_close");
    SIDBG_RESOLVE(kernel_read, "kernel_read");
    SIDBG_RESOLVE(find_get_pid, "find_get_pid");
    SIDBG_RESOLVE(get_pid_task, "get_pid_task");
    SIDBG_RESOLVE(put_pid, "put_pid");
    SIDBG_RESOLVE(get_task_mm, "get_task_mm");
    SIDBG_RESOLVE(mmput, "mmput");

    kpm_info("ksyms vmap=%d vfree=%d file=%d pid=%d mm=%d\n",
            kf_vmap != 0, kf_vfree != 0,
            kf_filp_open != 0 && kf_kernel_read != 0,
            kf_find_get_pid != 0 && kf_get_pid_task != 0 && kf_put_pid != 0,
            kf_get_task_mm != 0 && kf_mmput != 0);

    if (!kf_vmalloc || !kf_vfree) {
        kpm_err("vmalloc symbols missing\n");
        return -SIDBG_ENODEV;
    }
    return 0;
}
