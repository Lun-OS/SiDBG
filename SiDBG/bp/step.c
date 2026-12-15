/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <hook.h>

#include "core/api/uapi.h"
#include "core/log.h"
#include "core/defs/errno.h"
#include "core/ksyms.h"
#include "bp/trace.h"

/* Two report paths, selected at probe mount time:
 * - slot takeover (4.4-6.12): the HWSS entry of debug_fault_info points
 *   at the module handler; the controller passes the array base and the
 *   original handler, the module performs no symbol resolution
 * - full replacement of do_el0_softstep (6.13+, where the fault slot is
 *   reached through a static call and cannot be swapped)
 * Both record 34 registers per step of a target task and swallow the
 * exception; every other fault is delegated to the saved handler. */

static uint64_t *g_fault_info;       /* debug_fault_info base */
static uint64_t g_saved_fn;          /* pre-swap fault_info[1].fn */
static uint64_t g_ssh_addr;          /* original single_step_handler */
uint64_t g_user_en_addr;             /* user_enable_single_step */
uint64_t g_user_dis_addr;            /* user_disable_single_step */
static uint64_t g_on_each_cpu_addr;  /* on_each_cpu for MDSCR cleanup */
static uint64_t g_smp_call_fn_addr;  /* smp_call_function alternative */
static void *g_softstep_backup;
uint32_t g_probe_mode;               /* 3 = slot takeover, 2 = replace */
static uint32_t g_step_hooked;
uint32_t g_soft_calls;               /* softstep handler invocation count */
uint64_t g_diag_tif;                 /* last enable: target thread flags */
uint64_t g_diag_stack;               /* last enable: target kernel stack */
uint64_t g_diag_pstate;              /* last enable: saved pstate candidate */

static void *trace_current(void)
{
    uint64_t cur;

    asm volatile("mrs %0, sp_el0" : "=r"(cur));
    return (void *)(uintptr_t)cur;
}

static void step_snapshot(void *regs, uint64_t esr,
                          struct sidbg_trace_step *e)
{
    uint64_t *r = regs;
    uint32_t i;

    e->esr = esr;
    for (i = 0; i < 31; i++)
        e->regs.regs[i] = r[i];
    e->regs.sp = r[31];
    e->regs.pc = r[32];
    e->regs.pstate = r[33];
}

/* Delegate a non-target fault to the saved original handler so that
 * reinstall_suspended_bps, kprobes, ptrace and other step consumers
 * keep their semantics. */
static long softstep_delegate(unsigned long addr, unsigned int esr,
                              void *regs)
{
    long (*fn)(unsigned long, unsigned int, void *) =
        (long (*)(unsigned long, unsigned int, void *))(uintptr_t)g_ssh_addr;

    return fn(addr, esr, regs);
}

/* HWSS slot handler: record targets, swallow their exceptions, delegate
 * everything else. A zero return marks the fault handled. */
static long sidbg_softstep_handler(unsigned long addr, unsigned int esr,
                                   void *regs)
{
    struct trace_target *t;
    struct sidbg_trace_step e;
    uint64_t *r = regs;

    g_soft_calls++;
    t = trace_step_find(trace_current());

    if (t) {
        step_snapshot(regs, esr, &e);
        trace_step_push(&e);
        /* The hardware cleared SPSR.SS when taking this step; set it
         * again so the task keeps stepping after the ERET. */
        r[33] |= (uint64_t)DBG_SPSR_SS;
        return 0;
    }
    return softstep_delegate(addr, esr, regs);
}

/* 6.13+ replacement for do_el0_softstep(esr, regs). */
static void softstep_replace(uint64_t esr, void *regs)
{
    struct trace_target *t = trace_step_find(trace_current());
    struct sidbg_trace_step e;
    uint64_t *r = regs;
    void (*orig)(uint64_t, void *) = g_softstep_backup;

    if (t) {
        step_snapshot(regs, esr, &e);
        trace_step_push(&e);
        r[33] |= (uint64_t)DBG_SPSR_SS;
        return;
    }
    orig(esr, regs);
}

/* fault_info_addr is the debug_fault_info array base, ssh_addr the
 * original single_step_handler; both are resolved by the controller.
 * Each fault_info entry is 24 bytes with fn at offset 0; slot 1 (HWSS)
 * starts at offset 24. */
/* Clear MDSCR.SS on every CPU. Leftover SS=1 on a CPU that later
 * enters idle or other kernel code raises a step exception in a
 * context with no process to receive it. */
static void clear_ss_wa(void *info)
{
    uint64_t v;

    (void)info;
    asm volatile("mrs %0, mdscr_el1" : "=r"(v));
    v &= ~(uint64_t)1;
    asm volatile("msr mdscr_el1, %0" :: "r"(v));
}

void trace_step_cpu_clear(void)
{
    void (*fn)(void (*)(void *), void *, int) =
        (void (*)(void (*)(void *), void *, int))(uintptr_t)g_on_each_cpu_addr;

    clear_ss_wa(0);                    /* current CPU first */
    if (fn)
        fn(clear_ss_wa, 0, 1);         /* all CPUs (incl. this one) */
    else if (g_smp_call_fn_addr) {
        fn = (void (*)(void (*)(void *), void *, int))
            (uintptr_t)g_smp_call_fn_addr;
        fn(clear_ss_wa, 0, 1);         /* other CPUs */
    }
}

int trace_step_probe_on(uint64_t fault_info_addr, uint64_t ssh_addr,
                        uint64_t user_en_addr, uint64_t user_dis_addr,
                        uint64_t on_each_cpu_addr, uint64_t smp_call_fn_addr)
{
    uint64_t *dfi = (uint64_t *)(uintptr_t)fault_info_addr;

    if (g_step_hooked) {
        /* Dead targets leave the probe mounted; rewriting the slot is
         * idempotent and keeps new targets covered even after the
         * previous holder died. */
        if (g_probe_mode == 3 && dfi == g_fault_info)
            dfi[3] = (uint64_t)(uintptr_t)sidbg_softstep_handler;
        return 0;
    }
    if (kf_do_el0_softstep) {
        g_probe_mode = 2;
        if (hook(kf_do_el0_softstep, softstep_replace,
                 &g_softstep_backup) != 0)
            return -SIDBG_ENODEV;
        g_step_hooked = 1;
        return 0;
    }
    if (!dfi || !ssh_addr || !user_en_addr || !user_dis_addr ||
        (!on_each_cpu_addr && !smp_call_fn_addr))
        return -SIDBG_EINVAL;
    g_fault_info = dfi;
    g_ssh_addr = ssh_addr;
    g_user_en_addr = user_en_addr;
    g_user_dis_addr = user_dis_addr;
    g_on_each_cpu_addr = on_each_cpu_addr;
    g_smp_call_fn_addr = smp_call_fn_addr;
    g_smp_call_fn_addr = smp_call_fn_addr;
    g_saved_fn = dfi[3];
    dfi[3] = (uint64_t)(uintptr_t)sidbg_softstep_handler;
    g_probe_mode = 3;
    g_step_hooked = 1;
    kpm_dbg("swap: base=%llx old=%llx new=%llx read=%llx\n",
        fault_info_addr, g_saved_fn,
        (uint64_t)(uintptr_t)sidbg_softstep_handler, dfi[3]);
    return 0;
}

/* Single-step enable/disable on a target, addresses controller-supplied. */
void trace_step_enable(void *task)
{
    void (*fn)(void *) = (void (*)(void *))(uintptr_t)g_user_en_addr;

    fn(task);
    /* Capture one live sample for TRACE_STATE: thread flags at offset 0
     * (TIF_SINGLESTEP = 0x200000). task_struct.stack holds a physical
     * address on this kernel and must not be dereferenced as a VA. */
    g_diag_tif = *(uint64_t *)(uintptr_t)task;
    g_diag_stack = 0;
    g_diag_pstate = 0;
}

void trace_step_disable(void *task)
{
    void (*fn)(void *) = (void (*)(void *))(uintptr_t)g_user_dis_addr;

    fn(task);
}

/* Current HWSS slot fn value; 0 when the probe is not mounted. */
uint64_t g_fault_info_slot(void)
{
    if (!g_step_hooked || g_probe_mode != 3 || !g_fault_info)
        return 0;
    return g_fault_info[3];
}

void trace_step_probe_off(void)
{
    if (!g_step_hooked)
        return;
    if (g_probe_mode == 3)
        g_fault_info[3] = g_saved_fn;
    else
        unhook(kf_do_el0_softstep);
    g_probe_mode = 0;
    g_step_hooked = 0;
}
