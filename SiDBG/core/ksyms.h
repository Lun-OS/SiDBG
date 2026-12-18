/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_KSYMS_H
#define SIDBG_KSYMS_H

#include "bp/attr.h"

int sidbg_ksyms_init(void);

extern void *(*kf_register_user_hw_breakpoint)(void *attr,
                                               sidbg_overflow_fn handler,
                                               void *context, void *task);
extern void (*kf_unregister_hw_breakpoint)(void *event);
extern struct perf_event **(*kf_register_wide_hw_breakpoint)(void *attr,
                                                             sidbg_overflow_fn handler,
                                                             void *context);
extern void (*kf_unregister_wide_hw_breakpoint)(struct perf_event **events);
extern void (*kf_perf_event_enable)(void *event);
extern void (*kf_perf_event_disable)(void *event);
extern void *kf_per_cpu_offset;
extern void *kf_do_el0_softstep;
extern int (*kf_tracepoint_probe_register)(void *tp, void *cb, void *data);
extern int (*kf_tracepoint_probe_unregister)(void *tp, void *cb, void *data);
extern void *kf_tp_sys_enter;
extern void *kf_tp_sys_exit;
extern void *kf_tp_sched_exit;
extern void *kf_tp_sched_fork;
extern void *kf_vm_mmap_pgoff;
extern char *(*kf_d_path)(const void *path, char *buf, int buflen);
extern char *(*kf_dentry_path_raw)(const void *dentry, char *buf, int buflen);
extern void (*kf_user_fastforward_single_step)(void *task);
extern void *kf_default_overflow;
extern int (*kf_task_work_add)(void *task, void *work, int urgent);
extern long (*kf_schedule_timeout_interruptible)(long timeout);
extern long (*kf_schedule_timeout_uninterruptible)(long timeout);
extern long (*kf_msecs_to_jiffies)(unsigned int m);
extern int (*kf_wake_up_process)(void *task);
extern int (*kf_task_pid_nr_ns)(void *task, int type, void *ns);
extern void (*kf_fpsimd_save_state)(void *state);
extern unsigned long (*kf_raw_spin_lock_irqsave)(void *lock);
extern void (*kf_raw_spin_unlock_irqrestore)(void *lock, unsigned long flags);
extern void (*kf_raw_spin_lock)(void *lock);
extern void (*kf_raw_spin_unlock)(void *lock);
extern void (*kf_synchronize_rcu)(void);
extern void (*kf_synchronize_srcu)(void *ssp);
extern void (*kf_synchronize_sched)(void);
extern void (*kf_synchronize_rcu_tasks_trace)(void);
extern void *kf_tracepoint_srcu;

#endif /* SIDBG_KSYMS_H */
