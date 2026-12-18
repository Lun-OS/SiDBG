/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_ARM_H
#define SIDBG_ARM_H

#include <ktypes.h>
#include "core/api/uapi.h"

/* Returns 1 while any arm record or gate slot is live. */
int trace_arm_any_live(void);

/* Called from the sched_process_exit tracepoint with the exiting task. */
void trace_arm_on_task_exit(void *task);

/* Called from target_free after a step target is released. */
void trace_arm_target_stopped(uint32_t target_id);

/* Called from the perf_event_release_kernel hook. */
void trace_arm_event_released(void *event);

/* Releases all arm state, gates and hooks at module exit. */
void trace_arm_exit(void);

long sidbg_trace_arm2(const struct sidbg_trace_arm_req *req);
long sidbg_trace_arm_state2(const struct sidbg_trace_arm_state_req *req);
long sidbg_trace_arm_stop2(const struct sidbg_trace_arm_stop_req *req);

#endif /* SIDBG_ARM_H */
