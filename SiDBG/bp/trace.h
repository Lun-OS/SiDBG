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
int trace_step_probe_on(uint64_t fault_info_addr, uint64_t ssh_addr,
                        uint64_t user_en_addr, uint64_t user_dis_addr,
                        uint64_t on_each_cpu_addr, uint64_t smp_call_fn_addr);
void trace_step_enable(void *task);
void trace_step_disable(void *task);
void trace_step_probe_off(void);
void trace_step_cpu_clear(void);
struct trace_target *trace_step_find(void *task);
extern uint32_t g_soft_calls;
extern uint32_t g_probe_mode;
extern uint64_t g_diag_tif;
extern uint64_t g_diag_stack;
extern uint64_t g_diag_pstate;
extern uint64_t g_fault_info_slot(void);
extern uint64_t g_user_en_addr;
extern uint64_t g_user_dis_addr;
void trace_step_push(const struct sidbg_trace_step *e);
uint32_t trace_step_pids(uint32_t *out, uint32_t max);

/* syscall.c: same lifecycle for the sys_enter/sys_exit tracepoints. */
struct trace_target *trace_sys_find(void *task);
int trace_sys_probe_on(void);
void trace_sys_probe_off(void);
void trace_sys_push(const struct sidbg_trace_sys *e);

#endif /* SIDBG_TRACE_H */
