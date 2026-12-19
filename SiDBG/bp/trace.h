/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_TRACE_H
#define SIDBG_TRACE_H

#include "core/api/uapi.h"

#define SIDBG_TRACE_STEP_ENTRIES  256
#define SIDBG_TRACE_SYS_ENTRIES   256
#define SIDBG_TRACE_KFUNC_ENTRIES 256
#define SIDBG_TRACE_MAX_CPUS      64
#define SIDBG_TRACE_TARGETS       64
#define SIDBG_TRACE_MARKS         16
#define SIDBG_TRACE_DEFAULT_ENTRIES 1024
#define SIDBG_TRACE_MIN_ENTRIES   256
#define SIDBG_TRACE_MAX_ENTRIES   8192
#define SIDBG_TRACE_MAX_BYTES     (64ULL * 1024 * 1024)

#define DBG_SPSR_SS              (1u << 21)

/* One traced thread. The task reference is held until the target stops or
 * dies, so a recycled pid never matches a new task. Step targets carry a
 * per-target ring pair (base events and optional FP side records) and a
 * marker ring; the legacy ioctl numbers map onto the same structure. */
struct trace_target {
    uint32_t used;
    uint32_t id;
    void *task;
    uint32_t pid;
    uint32_t tid;          /* cached at bind for the event hot path */
    uint32_t tgid;
    uint32_t flags;        /* SIDBG_TRACE_SET2_* / SIDBG_TRACE_SET_FP */
    uint32_t dead;         /* marked by the exit tracepoint */
    uint32_t entries;      /* power of two */
    uint32_t nr_ranges;
    struct sidbg_trace_range ranges[SIDBG_TRACE_SET2_MAX_RANGES];
    struct sidbg_trace_step_base *base;
    struct sidbg_trace_fp_rec *fp;
    struct sidbg_trace_mark *marks;
    uint64_t total;        /* recorded events, tseq max */
    uint64_t served_tseq;  /* highest tseq returned to a reader */
    uint64_t served_next;  /* next tseq expected to be delivered */
    uint64_t lost_unread;  /* events skipped by readers before eviction */
    uint64_t filtered;     /* steps skipped by the PC ranges */
    uint32_t epoch;        /* incremented by CLEAR */
    uint32_t paused;       /* stop-on-full sampling paused */
    uint32_t resumed_pending;
    uint32_t mark_head;
    uint32_t mark_fill;
    uint64_t mark_seq;
    uint64_t mark_overwritten;
    uint64_t pause_count;
    uint64_t resume_count;
    uint64_t pause_ts;
    uint64_t pause_pc;
    uint64_t pause_tseq;
    uint64_t bytes_base;
    uint64_t bytes_fp;
    uint32_t block_bytes;
    struct trace_target *hnext;
};

struct trace_sys_target {
    void *task;
    uint32_t pid;
    uint32_t dead;
};

int sidbg_trace_init(void);
void sidbg_trace_exit(void);

/* Legacy ABI (32-36), mapped onto the per-target model where applicable. */
long sidbg_trace_set(const struct sidbg_trace_set_req *req);
long sidbg_trace_stop(const struct sidbg_trace_set_req *req);
long sidbg_trace_fetch(const struct sidbg_trace_list_req *req);
void sidbg_trace_clear(const struct sidbg_trace_clear_req *req);
void sidbg_trace_state(struct sidbg_trace_state *out);
long sidbg_trace_state_out(void *dst);

/* Per-target ABI (40-46). */
long sidbg_trace_set2(const struct sidbg_trace_set2_req *req);
long sidbg_trace_get2(const struct sidbg_trace_get2_req *req);
long sidbg_trace_stop2(const struct sidbg_trace_stop2_req *req);
long sidbg_trace_state2(const struct sidbg_trace_state2_req *req);
long sidbg_trace_resume(const struct sidbg_trace_stop2_req *req);
long sidbg_trace_mark_get(const struct sidbg_trace_mark_req *req);
long sidbg_trace_reap2(const struct sidbg_trace_stop2_req *req);

/* Shared ring helpers used by step.c, syscall.c and kfunc.c. */
int trace_lock_ok(void);
int trace_fpsimd_ok(void);
void sidbg_tracepoint_sync_unregister(void);
uint32_t sidbg_trace_cpu(void);
void trace_hdr_fill(struct sidbg_trace_hdr *h, void *task, uint32_t cpu,
                    uint16_t flags, uint32_t fallback_pid);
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
int trace_step_is_replace_mode(void);
struct trace_target *trace_step_find(void *task);
int trace_step_dispatch(void *task, void *regs, uint64_t esr);
int trace_step_any_active(void *task);
int trace_step_event(struct trace_target *t, void *regs, uint64_t esr);
int trace_step_target_paused(const struct trace_target *t);
extern uint32_t g_soft_calls;
extern uint32_t g_probe_mode;
extern uint64_t g_diag_tif;
extern uint64_t g_diag_stack;
extern uint64_t g_diag_pstate;
extern uint64_t g_fault_info_slot(void);
extern uint64_t g_user_en_addr;
extern uint64_t g_user_dis_addr;

/* syscall.c: same lifecycle for the sys_enter/sys_exit tracepoints. */
struct trace_sys_target *trace_sys_find(void *task);
int trace_sys_probe_on(void);
void trace_sys_probe_off(void);

/* Helpers exported for bp/arm.c. */
int sidbg_trace_ctrl_lock(void);
void sidbg_trace_ctrl_unlock(void);
void *sidbg_trace_task_get(uint32_t tid);
uint32_t sidbg_trace_target_free_slots(void);
void *trace_ring_pool_alloc(uint32_t entries, uint32_t flags,
                            uint32_t *bytes_out);
void trace_ring_pool_free(void *block, uint32_t bytes);
struct trace_target *trace_target_bind_ring(void *task, uint32_t pid,
                                            uint32_t tid, uint32_t tgid,
                                            uint32_t flags, uint32_t entries,
                                            const struct sidbg_trace_range *ranges,
                                            uint32_t nr_ranges,
                                            void *block, uint32_t bytes);
int trace_target_enable_if_live(uint32_t target_id, void *task);
int trace_target_enable_regs(uint32_t target_id, void *task, void *regs);
int trace_target_stop_id_locked(uint32_t target_id);
void trace_target_pause_id(uint32_t target_id);
int trace_arm_record_gate(struct trace_target *t, void *regs);
void trace_probe_maybe_off(void);

#endif /* SIDBG_TRACE_H */
