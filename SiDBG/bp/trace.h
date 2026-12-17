/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_TRACE_H
#define SIDBG_TRACE_H

#include "core/api/uapi.h"

#define SIDBG_TRACE_STEP_ENTRIES  256
#define SIDBG_TRACE_SYS_ENTRIES   256
#define SIDBG_TRACE_KFUNC_ENTRIES 256
#define SIDBG_TRACE_MAX_CPUS      64
#define SIDBG_TRACE_TARGETS       16

#define DBG_SPSR_SS              (1u << 21)

/* One traced task. The task reference is held from TRACE_SET until the
 * target stops or dies, so a recycled pid never matches a new task.
 * flags carries SIDBG_TRACE_SET_* options. */
struct trace_target {
    void *task;
    uint32_t pid;
    uint32_t flags;
    uint32_t dead;   /* marked by the exit tracepoint */
};

int sidbg_trace_init(void);
void sidbg_trace_exit(void);
long sidbg_trace_set(const struct sidbg_trace_set_req *req);
long sidbg_trace_stop(const struct sidbg_trace_set_req *req);
long sidbg_trace_fetch(const struct sidbg_trace_list_req *req);
void sidbg_trace_clear(const struct sidbg_trace_clear_req *req);
void sidbg_trace_state(struct sidbg_trace_state *out);
long sidbg_trace_state_out(void *dst);

/* Shared ring helpers used by step.c, syscall.c and kfunc.c. */
int trace_lock_ok(void);
int trace_fpsimd_ok(void);
uint32_t sidbg_trace_cpu(void);
void trace_hdr_fill(struct sidbg_trace_hdr *h, void *task, uint32_t cpu,
                    uint16_t flags, uint32_t fallback_pid);
void trace_step_push(uint32_t cpu, const struct sidbg_trace_step *e);
void trace_sys_push(const struct sidbg_trace_sys *e);
void trace_kfunc_push(const struct sidbg_trace_kfunc *e);
int trace_kfunc_ring_alloc(void);
void trace_kfunc_ring_free(void);
long trace_kfunc_fetch(const struct sidbg_trace_list_req *req);
void trace_kfunc_clear(void);

/* step.c: keep the fault slot takeover / do_el0_softstep replacement
 * mounted while at least one target is live. */
int trace_step_probe_on(void);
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

/* syscall.c: same lifecycle for the sys_enter/sys_exit tracepoints. */
struct trace_target *trace_sys_find(void *task);
int trace_sys_probe_on(void);
void trace_sys_probe_off(void);

#endif /* SIDBG_TRACE_H */
