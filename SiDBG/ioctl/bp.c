/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "core/api/uapi.h"
#include "core/log.h"
#include "core/defs/errno.h"
#include "core/uaccess.h"
#include "bp/bp.h"
#include "bp/halt.h"
#include "bp/trace.h"
#include "bp/kfunc.h"

long sidbg_ioc_bp(unsigned int cmd, unsigned long arg)
{
    if (!arg)
        return -SIDBG_EINVAL;

    switch (cmd) {
    case SIDBG_IOC_BP_SET: {
        struct sidbg_bp_req req;
        long r;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        r = sidbg_bp_set(&req);
        if (r < 0)
            kpm_dbg("bp set kind=%u mode=%u type=%u pid=%u ret=%ld\n",
                    req.kind, req.mode, req.type, req.pid, r);
        return r;
    }
    case SIDBG_IOC_BP_CLEAR: {
        struct sidbg_bp_idx_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_bp_clear(req.idx);
    }
    case SIDBG_IOC_BP_LIST: {
        struct sidbg_bp_list_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_bp_list(&req);
    }
    case SIDBG_IOC_BP_INFO: {
        struct sidbg_bp_info info;
        long r = sidbg_bp_info(&info);

        if (r)
            return r;
        if (sidbg_copy_to_user((void __user *)arg, &info, sizeof(info)))
            return -SIDBG_EFAULT;
        return 0;
    }
    case SIDBG_IOC_BP_LOG_FETCH: {
        struct sidbg_bp_list_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_bp_log_fetch(&req);
    }
    case SIDBG_IOC_BP_LOG_CLEAR:
        sidbg_bp_log_clear();
        return 0;
    case SIDBG_IOC_BP_REGMOD_SET: {
        struct sidbg_bp_regmod_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_bp_regmod_set(&req);
    }
    case SIDBG_IOC_TRAP_GET: {
        struct sidbg_bp_idx_req req;
        struct sidbg_bp_regs regs;
        long r;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        r = sidbg_trap_get(req.idx, &regs);
        if (r)
            return r;
        if (sidbg_copy_to_user((void __user *)arg, &regs, sizeof(regs)))
            return -SIDBG_EFAULT;
        return 0;
    }
    case SIDBG_IOC_TRAP_SET: {
        struct sidbg_bp_trap_set_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trap_set(req.idx, req.mask, &req.regs);
    }
    case SIDBG_IOC_TRAP_RESUME: {
        struct sidbg_bp_idx_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trap_resume(req.idx, req.flags);
    }
    case SIDBG_IOC_TRAP_LIST: {
        struct sidbg_bp_list_req req;
        struct sidbg_bp_trap_info out[8];
        long n;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        if (req.max > 8)
            return -SIDBG_EINVAL;
        n = sidbg_trap_list(out, req.max);
        if (n > 0 &&
            sidbg_copy_to_user((void __user *)(unsigned long)req.buf, out,
                               (unsigned long)n * sizeof(out[0])))
            return -SIDBG_EFAULT;
        return n;
    }
    case SIDBG_IOC_TRACE_SET: {
        struct sidbg_trace_set_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trace_set(&req);
    }
    case SIDBG_IOC_TRACE_STOP: {
        struct sidbg_trace_set_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trace_stop(&req);
    }
    case SIDBG_IOC_TRACE_GET: {
        struct sidbg_trace_list_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trace_fetch(&req);
    }
    case SIDBG_IOC_TRACE_CLEAR: {
        struct sidbg_trace_clear_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        sidbg_trace_clear(&req);
        return 0;
    }
    case SIDBG_IOC_TRACE_STATE: {
        struct sidbg_trace_state st;

        sidbg_trace_state(&st);
        if (sidbg_copy_to_user((void __user *)arg, &st, sizeof(st)))
            return -SIDBG_EFAULT;
        return 0;
    }
    case SIDBG_IOC_KFUNC_ADD: {
        struct sidbg_kfunc_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_kfunc_add(&req);
    }
    case SIDBG_IOC_KFUNC_DEL: {
        struct sidbg_kfunc_idx req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_kfunc_del(req.id);
    }
    default:
        return -SIDBG_ENOTTY;
    }
}
