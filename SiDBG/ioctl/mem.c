/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "ioctl/dispatch.h"
#include "mem/dma/dma.h"
#include "mem/text/text.h"
#include "mem/walk/walk.h"
#include "core/api/uapi.h"
#include "core/log.h"
#include "core/uaccess.h"
#include "core/defs/errno.h"

typedef struct {
    uint8_t is_write;
    uint8_t path;
    uint8_t is_phys;
} ioc_desc_t;

static int desc_of(unsigned int cmd, ioc_desc_t *d)
{
    d->is_phys = (cmd == SIDBG_IOC_PHYS_READ || cmd == SIDBG_IOC_PHYS_WRITE ||
                  cmd == SIDBG_IOC_PHYS_READ_DMA || cmd == SIDBG_IOC_PHYS_WRITE_DMA ||
                  cmd == SIDBG_IOC_PHYS_READ_NC || cmd == SIDBG_IOC_PHYS_WRITE_NC ||
                  cmd == SIDBG_IOC_PHYS_READ_WB || cmd == SIDBG_IOC_PHYS_WRITE_WB);

    switch (cmd) {
    case SIDBG_IOC_MEM_READ:
    case SIDBG_IOC_PHYS_READ:
        d->is_write = 0;
        d->path = SIDBG_PATH_AUTO;
        return 0;
    case SIDBG_IOC_MEM_WRITE:
    case SIDBG_IOC_PHYS_WRITE:
        d->is_write = 1;
        d->path = SIDBG_PATH_AUTO;
        return 0;
    case SIDBG_IOC_MEM_READ_DMA:
    case SIDBG_IOC_PHYS_READ_DMA:
        d->is_write = 0;
        d->path = SIDBG_PATH_DMA;
        return 0;
    case SIDBG_IOC_MEM_WRITE_DMA:
    case SIDBG_IOC_PHYS_WRITE_DMA:
        d->is_write = 1;
        d->path = SIDBG_PATH_DMA;
        return 0;
    case SIDBG_IOC_MEM_READ_NC:
    case SIDBG_IOC_PHYS_READ_NC:
        d->is_write = 0;
        d->path = SIDBG_PATH_NC;
        return 0;
    case SIDBG_IOC_MEM_WRITE_NC:
    case SIDBG_IOC_PHYS_WRITE_NC:
        d->is_write = 1;
        d->path = SIDBG_PATH_NC;
        return 0;
    case SIDBG_IOC_MEM_READ_WB:
    case SIDBG_IOC_PHYS_READ_WB:
        d->is_write = 0;
        d->path = SIDBG_PATH_WB;
        return 0;
    case SIDBG_IOC_MEM_WRITE_WB:
    case SIDBG_IOC_PHYS_WRITE_WB:
        d->is_write = 1;
        d->path = SIDBG_PATH_WB;
        return 0;
    default:
        return -1;
    }
}

long sidbg_ioc_mem(unsigned int cmd, unsigned long arg)
{
    ioc_desc_t desc;

    if (!arg)
        return -SIDBG_EINVAL;
    if (cmd == SIDBG_IOC_TEXT_WRITE_HP || cmd == SIDBG_IOC_TEXT_WRITE_BB ||
        cmd == SIDBG_IOC_TEXT_RESTORE)
        return sidbg_ioc_text(cmd, arg);
    if (desc_of(cmd, &desc) < 0)
        return -SIDBG_ENOTTY;

    if (desc.is_phys) {
        struct sidbg_phys_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req))) {
            kpm_dbg("ioc: phys req copy failed arg=%llx\n",
                    (unsigned long long)arg);
            return -SIDBG_EFAULT;
        }
        if (req.rsvd || req.len == 0)
            return -SIDBG_EINVAL;
        {
            long r = sidbg_mem_phys_rw(req.phys, (void __user *)req.buf,
                                       (int)req.len, desc.is_write, desc.path);

            if (r < 0)
                kpm_dbg("ioc: phys phys=%llx len=%u path=%d w=%d ret=%ld\n",
                        (unsigned long long)req.phys, req.len, desc.path,
                        desc.is_write, r);
            return r;
        }
    }

    {
        struct sidbg_mem_req req;

        if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -SIDBG_EFAULT;
        if (req.len == 0)
            return -SIDBG_EINVAL;
        if (req.pid == 0)
            return sidbg_mem_kva_rw(req.addr, (void __user *)req.buf,
                                    (int)req.len, desc.is_write, desc.path);
        if (!sidbg_pgd_offset())
            (void)sidbg_proc_calibrate(arg);
        return sidbg_mem_rw((int)req.pid, req.addr, (void __user *)req.buf,
                            (int)req.len, desc.is_write, desc.path);
    }
}

long sidbg_ioc_pte(unsigned long arg)
{
    struct sidbg_mem_req req;
    struct sidbg_pte_reply rep;
    long r;

    if (!arg)
        return -SIDBG_EINVAL;
    if (sidbg_copy_from_user(&req, (const void __user *)arg, sizeof(req)))
        return -SIDBG_EFAULT;
    if (!req.buf)
        return -SIDBG_EINVAL;

    if (req.pid == 0) {
        if (req.addr < (~0ULL << sidbg_kernel_va_bits()))
            return -SIDBG_EINVAL;
        r = sidbg_walk_entry_kernel(req.addr, &rep.entry, &rep.bits,
                                    &rep.level);
    } else {
        sidbg_proc_t proc;

        if (req.addr >= (1ULL << sidbg_user_va_bits()))
            return -SIDBG_EINVAL;
        if (!sidbg_pgd_offset())
            (void)sidbg_proc_calibrate((uint64_t)arg);
        r = sidbg_proc_acquire((int)req.pid, &proc);
        if (r < 0)
            return r;
        r = sidbg_walk_entry(proc.pgd, req.addr, &rep.entry, &rep.bits,
                             &rep.level);
        sidbg_proc_release(&proc);
    }
    if (r < 0)
        return -SIDBG_EFAULT;
    if (sidbg_copy_to_user((void __user *)req.buf, &rep, sizeof(rep)))
        return -SIDBG_EFAULT;
    return 0;
}
