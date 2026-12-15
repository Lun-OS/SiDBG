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
#include "bp/attr.h"
#include "core/log.h"
#include "core/defs/errno.h"

/* Hardware breakpoint and docking primitives, resolved from kallsyms. */
void *(*kf_register_user_hw_breakpoint)(void *attr, sidbg_overflow_fn handler,
                                        void *context, void *task);
void (*kf_unregister_hw_breakpoint)(void *event);
struct perf_event **(*kf_register_wide_hw_breakpoint)(void *attr,
                                                      sidbg_overflow_fn handler,
                                                      void *context);
void (*kf_unregister_wide_hw_breakpoint)(struct perf_event **events);
void (*kf_perf_event_enable)(void *event);
void (*kf_perf_event_disable)(void *event);
void *kf_per_cpu_offset;
void (*kf_step_hook_register)(void *hook);
void (*kf_step_hook_unregister)(void *hook);
void (*kf_user_enable_single_step)(void *task);
void (*kf_user_disable_single_step)(void *task);
void *kf_do_el0_softstep;
int (*kf_tracepoint_probe_register)(void *tp, void *cb, void *data);
int (*kf_tracepoint_probe_unregister)(void *tp, void *cb, void *data);
void *kf_tp_sys_enter;
void *kf_tp_sys_exit;
int (*kf_task_work_add)(void *task, void *work, int urgent);
void *kf_default_overflow;
long (*kf_schedule_timeout_interruptible)(long timeout);
long (*kf_msecs_to_jiffies)(unsigned int m);
int (*kf_wake_up_process)(void *task);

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
    kf_register_user_hw_breakpoint =
        (void *)kallsyms_lookup_name("register_user_hw_breakpoint");
    kf_unregister_hw_breakpoint =
        (void *)kallsyms_lookup_name("unregister_hw_breakpoint");
    kf_register_wide_hw_breakpoint =
        (void *)kallsyms_lookup_name("register_wide_hw_breakpoint");
    kf_unregister_wide_hw_breakpoint =
        (void *)kallsyms_lookup_name("unregister_wide_hw_breakpoint");
    kf_perf_event_enable =
        (void *)kallsyms_lookup_name("perf_event_enable");
    kf_perf_event_disable =
        (void *)kallsyms_lookup_name("perf_event_disable");
    kf_per_cpu_offset = (void *)(uintptr_t)kallsyms_lookup_name("__per_cpu_offset");
    kf_user_enable_single_step =
        (void *)kallsyms_lookup_name("user_enable_single_step");
    kf_user_disable_single_step =
        (void *)kallsyms_lookup_name("user_disable_single_step");
    kf_tracepoint_probe_register =
        (void *)kallsyms_lookup_name("tracepoint_probe_register");
    kf_tracepoint_probe_unregister =
        (void *)kallsyms_lookup_name("tracepoint_probe_unregister");
    kf_tp_sys_enter = (void *)kallsyms_lookup_name("__tracepoint_sys_enter");
    kf_tp_sys_exit = (void *)kallsyms_lookup_name("__tracepoint_sys_exit");
    kf_do_el0_softstep = (void *)kallsyms_lookup_name("do_el0_softstep");
    kf_step_hook_register =
        (void *)kallsyms_lookup_name("register_user_step_hook");
    if (!kf_step_hook_register)
        kf_step_hook_register =
            (void *)kallsyms_lookup_name("register_step_hook");
    kf_step_hook_unregister =
        (void *)kallsyms_lookup_name("unregister_user_step_hook");
    if (!kf_step_hook_unregister)
        kf_step_hook_unregister =
            (void *)kallsyms_lookup_name("unregister_step_hook");
    kf_task_work_add = (void *)kallsyms_lookup_name("task_work_add");
    kf_default_overflow =
        (void *)kallsyms_lookup_name("perf_event_output_forward");
    kf_schedule_timeout_interruptible =
        (void *)kallsyms_lookup_name("schedule_timeout_interruptible");
    kf_msecs_to_jiffies = (void *)kallsyms_lookup_name("__msecs_to_jiffies");
    if (!kf_msecs_to_jiffies)
        kf_msecs_to_jiffies = (void *)kallsyms_lookup_name("msecs_to_jiffies");
    kf_wake_up_process = (void *)kallsyms_lookup_name("wake_up_process");

    kpm_info("ksyms hbp=%d wide=%d enable=%d twa=%d\n",
            kf_register_user_hw_breakpoint != 0 &&
            kf_unregister_hw_breakpoint != 0,
            kf_register_wide_hw_breakpoint != 0 &&
            kf_unregister_wide_hw_breakpoint != 0,
            kf_perf_event_enable != 0,
            kf_task_work_add != 0 && kf_wake_up_process != 0);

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
