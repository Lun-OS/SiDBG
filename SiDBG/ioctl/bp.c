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
#include "bp/arm.h"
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
    case SIDBG_IOC_BP_INFO:
        return sidbg_bp_info_out((void __user *)arg);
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
    case SIDBG_IOC_TRAP_GET:
        return sidbg_trap_get_out((void __user *)arg);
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

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trap_list_out(&req);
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
    case SIDBG_IOC_TRACE_STATE:
        return sidbg_trace_state_out((void __user *)arg);
    case SIDBG_IOC_TRACE_SET2: {
        struct sidbg_trace_set2_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trace_set2(&req);
    }
    case SIDBG_IOC_TRACE_GET2: {
        struct sidbg_trace_get2_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trace_get2(&req);
    }
    case SIDBG_IOC_TRACE_STOP2: {
        struct sidbg_trace_stop2_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trace_stop2(&req);
    }
    case SIDBG_IOC_TRACE_STATE2: {
        struct sidbg_trace_state2_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trace_state2(&req);
    }
    case SIDBG_IOC_TRACE_RESUME: {
        struct sidbg_trace_stop2_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trace_resume(&req);
    }
    case SIDBG_IOC_TRACE_MARK_GET: {
        struct sidbg_trace_mark_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trace_mark_get(&req);
    }
    case SIDBG_IOC_TRACE_REAP2: {
        struct sidbg_trace_stop2_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trace_reap2(&req);
    }
    case SIDBG_IOC_TRACE_ARM2: {
        struct sidbg_trace_arm_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trace_arm2(&req);
    }
    case SIDBG_IOC_TRACE_ARM_STATE2: {
        struct sidbg_trace_arm_state_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trace_arm_state2(&req);
    }
    case SIDBG_IOC_TRACE_ARM_STOP2: {
        struct sidbg_trace_arm_stop_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        return sidbg_trace_arm_stop2(&req);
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
