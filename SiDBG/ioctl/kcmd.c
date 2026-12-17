/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "ioctl/kcmd.h"
#include "core/api/uapi.h"
#include "core/extcmd.h"
#include "core/modbus.h"
#include "core/state.h"
#include "core/defs/errno.h"
#include "mem/dma/dma.h"
#include "mem/walk/walk.h"
#include "mem/text/text.h"
#include "bp/bp.h"
#include "bp/halt.h"
#include "bp/trace.h"
#include "bp/kfunc.h"

/* Maps a memory command to its access mode. 1 on success. */
static int kcmd_desc(unsigned int cmd, int *is_write, int *path, int *is_phys)
{
    *is_phys = 0;
    switch (cmd) {
    case SIDBG_IOC_MEM_READ:
        *is_write = 0;
        *path = SIDBG_PATH_AUTO;
        return 1;
    case SIDBG_IOC_MEM_WRITE:
        *is_write = 1;
        *path = SIDBG_PATH_AUTO;
        return 1;
    case SIDBG_IOC_MEM_READ_DMA:
        *is_write = 0;
        *path = SIDBG_PATH_DMA;
        return 1;
    case SIDBG_IOC_MEM_WRITE_DMA:
        *is_write = 1;
        *path = SIDBG_PATH_DMA;
        return 1;
    case SIDBG_IOC_MEM_READ_NC:
        *is_write = 0;
        *path = SIDBG_PATH_NC;
        return 1;
    case SIDBG_IOC_MEM_WRITE_NC:
        *is_write = 1;
        *path = SIDBG_PATH_NC;
        return 1;
    case SIDBG_IOC_MEM_READ_WB:
        *is_write = 0;
        *path = SIDBG_PATH_WB;
        return 1;
    case SIDBG_IOC_MEM_WRITE_WB:
        *is_write = 1;
        *path = SIDBG_PATH_WB;
        return 1;
    case SIDBG_IOC_PHYS_READ:
    case SIDBG_IOC_PHYS_READ_DMA:
    case SIDBG_IOC_PHYS_READ_NC:
    case SIDBG_IOC_PHYS_READ_WB:
        *is_phys = 1;
        *is_write = 0;
        *path = (cmd == SIDBG_IOC_PHYS_READ_DMA) ? SIDBG_PATH_DMA
                : (cmd == SIDBG_IOC_PHYS_READ_NC) ? SIDBG_PATH_NC
                : (cmd == SIDBG_IOC_PHYS_READ_WB) ? SIDBG_PATH_WB
                : SIDBG_PATH_AUTO;
        return 1;
    case SIDBG_IOC_PHYS_WRITE:
    case SIDBG_IOC_PHYS_WRITE_DMA:
    case SIDBG_IOC_PHYS_WRITE_NC:
    case SIDBG_IOC_PHYS_WRITE_WB:
        *is_phys = 1;
        *is_write = 1;
        *path = (cmd == SIDBG_IOC_PHYS_WRITE_DMA) ? SIDBG_PATH_DMA
                : (cmd == SIDBG_IOC_PHYS_WRITE_NC) ? SIDBG_PATH_NC
                : (cmd == SIDBG_IOC_PHYS_WRITE_WB) ? SIDBG_PATH_WB
                : SIDBG_PATH_AUTO;
        return 1;
    default:
        return 0;
    }
}

static long kcmd_pte(struct sidbg_mem_req *req)
{
    struct sidbg_pte_reply *out = (struct sidbg_pte_reply *)(uintptr_t)req->buf;
    uint64_t entry = 0;
    uint32_t bits = 0;
    uint32_t level = 0;
    long r;

    if (!out)
        return -SIDBG_EINVAL;
    if (req->pid == 0) {
        if (req->addr < (~0ULL << sidbg_kernel_va_bits()))
            return -SIDBG_EINVAL;
        r = sidbg_walk_entry_kernel(req->addr, &entry, &bits, &level);
    } else {
        sidbg_proc_t proc;

        if (req->addr >= (1ULL << sidbg_user_va_bits()))
            return -SIDBG_EINVAL;
        r = sidbg_proc_acquire((int)req->pid, &proc);
        if (r < 0)
            return r;
        r = sidbg_walk_entry(proc.pgd, req->addr, &entry, &bits, &level);
        sidbg_proc_release(&proc);
    }
    if (r < 0)
        return -SIDBG_EFAULT;
    out->entry = entry;
    out->bits = bits;
    out->level = level;
    return 0;
}

/* The payload address may be a user or a kernel address. */
static long kcmd_text(unsigned int cmd, const struct sidbg_phys_req *req)
{
    if (!req || req->rsvd)
        return -SIDBG_EINVAL;
    if (cmd == SIDBG_IOC_TEXT_RESTORE)
        return sidbg_text_restore(req->phys);
    if (!req->len || !req->buf)
        return -SIDBG_EINVAL;
    if (cmd == SIDBG_IOC_TEXT_WRITE_HP)
        return sidbg_text_hp(req->phys, (const void *)(uintptr_t)req->buf,
                             (int)req->len);
    return sidbg_text_bb(req->phys, (const void *)(uintptr_t)req->buf,
                         (int)req->len);
}

long sidbg_kcmd(unsigned int cmd, void *karg)
{
    int is_write;
    int path;
    int is_phys;

    if (cmd == SIDBG_MOD_CMD_NOTIFY)
        return sidbg_mod_notify_cmd(karg);
    if (cmd == SIDBG_MOD_CMD_EXT_REG)
        return karg ? sidbg_ext_register(karg) : -SIDBG_EINVAL;
    if (cmd == SIDBG_MOD_CMD_EXT_UNREG)
        return karg ? sidbg_ext_unregister(karg) : -SIDBG_EINVAL;

    switch (cmd) {
    case SIDBG_IOC_STATUS:
        if (!karg)
            return -SIDBG_EINVAL;
        *(uint64_t *)karg = sidbg_state_get();
        return 0;
    case SIDBG_IOC_PTE_READ:
        if (!karg)
            return -SIDBG_EINVAL;
        return kcmd_pte((struct sidbg_mem_req *)karg);
    case SIDBG_IOC_TEXT_WRITE_HP:
    case SIDBG_IOC_TEXT_WRITE_BB:
    case SIDBG_IOC_TEXT_RESTORE:
        return kcmd_text(cmd, karg);
    case SIDBG_IOC_BP_SET:
        return karg ? sidbg_bp_set(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_BP_CLEAR: {
        const struct sidbg_bp_idx_req *req = karg;

        return req ? sidbg_bp_clear(req->idx) : -SIDBG_EINVAL;
    }
    case SIDBG_IOC_BP_LIST:
        return karg ? sidbg_bp_list(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_BP_INFO:
        return karg ? sidbg_bp_info_out(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_BP_LOG_FETCH:
        return karg ? sidbg_bp_log_fetch(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_BP_LOG_CLEAR:
        sidbg_bp_log_clear();
        return 0;
    case SIDBG_IOC_BP_REGMOD_SET:
        return karg ? sidbg_bp_regmod_set(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_TRAP_GET:
        return karg ? sidbg_trap_get_out(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_TRAP_SET: {
        const struct sidbg_bp_trap_set_req *req = karg;

        if (!req)
            return -SIDBG_EINVAL;
        return sidbg_trap_set(req->idx, req->mask, &req->regs);
    }
    case SIDBG_IOC_TRAP_RESUME: {
        const struct sidbg_bp_idx_req *req = karg;

        return req ? sidbg_trap_resume(req->idx, req->flags)
                   : -SIDBG_EINVAL;
    }
    case SIDBG_IOC_TRAP_LIST:
        return karg ? sidbg_trap_list_out(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_TRACE_SET:
        return karg ? sidbg_trace_set(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_TRACE_GET:
        return karg ? sidbg_trace_fetch(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_TRACE_CLEAR:
        if (!karg)
            return -SIDBG_EINVAL;
        sidbg_trace_clear(karg);
        return 0;
    case SIDBG_IOC_TRACE_STATE:
        return karg ? sidbg_trace_state_out(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_TRACE_STOP:
        return karg ? sidbg_trace_stop(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_TRACE_SET2:
        return karg ? sidbg_trace_set2(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_TRACE_GET2:
        return karg ? sidbg_trace_get2(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_TRACE_STOP2:
        return karg ? sidbg_trace_stop2(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_TRACE_STATE2:
        return karg ? sidbg_trace_state2(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_TRACE_RESUME:
        return karg ? sidbg_trace_resume(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_TRACE_MARK_GET:
        return karg ? sidbg_trace_mark_get(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_TRACE_REAP2:
        return karg ? sidbg_trace_reap2(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_KFUNC_ADD:
        return karg ? sidbg_kfunc_add(karg) : -SIDBG_EINVAL;
    case SIDBG_IOC_KFUNC_DEL: {
        const struct sidbg_kfunc_idx *req = karg;

        return req ? sidbg_kfunc_del(req->id) : -SIDBG_EINVAL;
    }
    default:
        break;
    }

    if (!kcmd_desc(cmd, &is_write, &path, &is_phys))
        return -SIDBG_ENOTTY;
    if (!karg)
        return -SIDBG_EINVAL;

    if (is_phys) {
        struct sidbg_phys_req *req = karg;

        if (req->rsvd || !req->len || !req->buf)
            return -SIDBG_EINVAL;
        return sidbg_mem_phys_rw_k(req->phys, (void *)(uintptr_t)req->buf,
                                   (int)req->len, is_write, path);
    }

    {
        struct sidbg_mem_req *req = karg;

        if (!req->len || !req->buf)
            return -SIDBG_EINVAL;
        if (req->pid == 0)
            return sidbg_mem_kva_rw_k(req->addr, (void *)(uintptr_t)req->buf,
                                      (int)req->len, is_write, path);
        return sidbg_mem_rw_k((int)req->pid, req->addr,
                              (void *)(uintptr_t)req->buf, (int)req->len,
                              is_write, path);
    }
}
