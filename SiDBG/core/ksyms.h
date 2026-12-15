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
extern void (*kf_step_hook_register)(void *hook);
extern void (*kf_step_hook_unregister)(void *hook);
extern void (*kf_user_enable_single_step)(void *task);
extern void (*kf_user_disable_single_step)(void *task);
extern void *kf_do_el0_softstep;
extern int (*kf_tracepoint_probe_register)(void *tp, void *cb, void *data);
extern int (*kf_tracepoint_probe_unregister)(void *tp, void *cb, void *data);
extern void *kf_tp_sys_enter;
extern void *kf_tp_sys_exit;
extern void *kf_default_overflow;
extern int (*kf_task_work_add)(void *task, void *work, int urgent);
extern long (*kf_schedule_timeout_interruptible)(long timeout);
extern long (*kf_msecs_to_jiffies)(unsigned int m);
extern int (*kf_wake_up_process)(void *task);

#endif /* SIDBG_KSYMS_H */
