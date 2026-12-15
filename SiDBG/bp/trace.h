/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_TRACE_H
#define SIDBG_TRACE_H

#include "core/api/uapi.h"

#define SIDBG_TRACE_STEP_ENTRIES 1024
#define SIDBG_TRACE_SYS_ENTRIES  1024
#define SIDBG_TRACE_TARGETS      16

#define DBG_SPSR_SS              (1u << 21)
#define DBG_HOOK_HANDLED         0
#define DBG_HOOK_ERROR           1

/* One traced task. The task reference is held from TRACE_SET until the
 * target stops or dies, so a recycled pid never matches a new task. */
struct trace_target {
    void *task;
    uint32_t pid;
    uint8_t stopping;
};

int sidbg_trace_init(void);
void sidbg_trace_exit(void);
long sidbg_trace_set(const struct sidbg_trace_set_req *req);
long sidbg_trace_stop(const struct sidbg_trace_set_req *req);
long sidbg_trace_fetch(const struct sidbg_trace_list_req *req);
void sidbg_trace_clear(const struct sidbg_trace_clear_req *req);
void sidbg_trace_state(struct sidbg_trace_state *out);

/* step.c: keep the die-chain hook / do_el0_softstep replacement mounted
 * while at least one target is live. */
int trace_step_probe_on(void);
void trace_step_probe_off(void);
struct trace_target *trace_step_find(void *task);
void trace_step_stop_complete(void *task);
void trace_step_push(const struct sidbg_trace_step *e);
uint32_t trace_step_pids(uint32_t *out, uint32_t max);

/* syscall.c: same lifecycle for the sys_enter/sys_exit tracepoints. */
struct trace_target *trace_sys_find(void *task);
int trace_sys_probe_on(void);
void trace_sys_probe_off(void);
void trace_sys_push(const struct sidbg_trace_sys *e);

#endif /* SIDBG_TRACE_H */
