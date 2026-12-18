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
void *kf_do_el0_softstep;
int (*kf_tracepoint_probe_register)(void *tp, void *cb, void *data);
int (*kf_tracepoint_probe_unregister)(void *tp, void *cb, void *data);
void *kf_tp_sys_enter;
void *kf_tp_sys_exit;
void *kf_tp_sched_exit;
void *kf_tp_sched_fork;
void *kf_vm_mmap_pgoff;
char *(*kf_d_path)(const void *path, char *buf, int buflen);
char *(*kf_dentry_path_raw)(const void *dentry, char *buf, int buflen);
void (*kf_user_fastforward_single_step)(void *task);
int (*kf_task_work_add)(void *task, void *work, int urgent);
void *kf_default_overflow;
long (*kf_schedule_timeout_interruptible)(long timeout);
long (*kf_schedule_timeout_uninterruptible)(long timeout);
long (*kf_msecs_to_jiffies)(unsigned int m);
int (*kf_wake_up_process)(void *task);
int (*kf_task_pid_nr_ns)(void *task, int type, void *ns);
void (*kf_fpsimd_save_state)(void *state);
unsigned long (*kf_raw_spin_lock_irqsave)(void *lock);
void (*kf_raw_spin_unlock_irqrestore)(void *lock, unsigned long flags);
void (*kf_raw_spin_lock)(void *lock);
void (*kf_raw_spin_unlock)(void *lock);
void (*kf_synchronize_rcu)(void);
void (*kf_synchronize_srcu)(void *ssp);
void (*kf_synchronize_sched)(void);
void (*kf_synchronize_rcu_tasks_trace)(void);
void *kf_tracepoint_srcu;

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
    kf_tracepoint_probe_register =
        (void *)kallsyms_lookup_name("tracepoint_probe_register");
    kf_tracepoint_probe_unregister =
        (void *)kallsyms_lookup_name("tracepoint_probe_unregister");
    kf_tp_sys_enter = (void *)kallsyms_lookup_name("__tracepoint_sys_enter");
    kf_tp_sys_exit = (void *)kallsyms_lookup_name("__tracepoint_sys_exit");
    kf_tp_sched_exit =
        (void *)kallsyms_lookup_name("__tracepoint_sched_process_exit");
    kf_tp_sched_fork =
        (void *)kallsyms_lookup_name("__tracepoint_sched_process_fork");
    kf_vm_mmap_pgoff = (void *)kallsyms_lookup_name("vm_mmap_pgoff");
    kf_d_path = (char *(*)(const void *, char *, int))
        kallsyms_lookup_name("d_path");
    kf_dentry_path_raw = (char *(*)(const void *, char *, int))
        kallsyms_lookup_name("dentry_path_raw");
    kf_user_fastforward_single_step =
        (void *)kallsyms_lookup_name("user_fastforward_single_step");
    kf_do_el0_softstep = (void *)kallsyms_lookup_name("do_el0_softstep");
    kf_task_work_add = (void *)kallsyms_lookup_name("task_work_add");
    kf_default_overflow =
        (void *)kallsyms_lookup_name("perf_event_output_forward");
    kf_schedule_timeout_interruptible =
        (void *)kallsyms_lookup_name("schedule_timeout_interruptible");
    kf_schedule_timeout_uninterruptible =
        (void *)kallsyms_lookup_name("schedule_timeout_uninterruptible");
    kf_msecs_to_jiffies = (void *)kallsyms_lookup_name("__msecs_to_jiffies");
    if (!kf_msecs_to_jiffies)
        kf_msecs_to_jiffies = (void *)kallsyms_lookup_name("msecs_to_jiffies");
    kf_wake_up_process = (void *)kallsyms_lookup_name("wake_up_process");
    kf_task_pid_nr_ns =
        (void *)kallsyms_lookup_name("__task_pid_nr_ns");
    kf_fpsimd_save_state =
        (void *)kallsyms_lookup_name("fpsimd_save_state");
    kf_raw_spin_lock_irqsave =
        (void *)kallsyms_lookup_name("_raw_spin_lock_irqsave");
    kf_raw_spin_unlock_irqrestore =
        (void *)kallsyms_lookup_name("_raw_spin_unlock_irqrestore");
    kf_raw_spin_lock =
        (void *)kallsyms_lookup_name("_raw_spin_lock");
    kf_raw_spin_unlock =
        (void *)kallsyms_lookup_name("_raw_spin_unlock");
    kf_synchronize_rcu =
        (void *)kallsyms_lookup_name("synchronize_rcu");
    kf_synchronize_srcu = (void *)kallsyms_lookup_name("synchronize_srcu");
    kf_synchronize_sched = (void *)kallsyms_lookup_name("synchronize_sched");
    kf_synchronize_rcu_tasks_trace =
        (void *)kallsyms_lookup_name("synchronize_rcu_tasks_trace");
    kf_tracepoint_srcu =
        (void *)kallsyms_lookup_name("tracepoint_srcu");

    kpm_dbg("ksyms hbp=%d wide=%d enable=%d twa=%d\n",
            kf_register_user_hw_breakpoint != 0 &&
            kf_unregister_hw_breakpoint != 0,
            kf_register_wide_hw_breakpoint != 0 &&
            kf_unregister_wide_hw_breakpoint != 0,
            kf_perf_event_enable != 0,
            kf_task_work_add != 0 && kf_wake_up_process != 0);

    kpm_dbg("ksyms vmap=%d vfree=%d file=%d pid=%d mm=%d\n",
            kf_vmap != 0, kf_vfree != 0,
            kf_filp_open != 0 && kf_kernel_read != 0,
            kf_find_get_pid != 0 && kf_get_pid_task != 0 && kf_put_pid != 0,
            kf_get_task_mm != 0 && kf_mmput != 0);

    kpm_dbg("ksyms fpsimd=%d spin=%d rcu=%d\n",
            kf_fpsimd_save_state != 0,
            kf_raw_spin_lock_irqsave != 0 && kf_raw_spin_unlock_irqrestore != 0,
            kf_synchronize_rcu != 0);

    if (!kf_vmalloc || !kf_vfree) {
        kpm_err("vmalloc symbols missing\n");
        return -SIDBG_ENODEV;
    }
    return 0;
}
