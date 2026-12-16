/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "ioctl/kcmd.h"
#include "core/api/uapi.h"
#include "core/state.h"
#include "core/defs/errno.h"
#include "mem/dma/dma.h"
#include "mem/walk/walk.h"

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

long sidbg_kcmd(unsigned int cmd, void *karg)
{
    int is_write;
    int path;
    int is_phys;

    if (cmd == SIDBG_IOC_STATUS) {
        if (!karg)
            return -SIDBG_EINVAL;
        *(uint64_t *)karg = sidbg_state_get();
        return 0;
    }
    if (cmd == SIDBG_IOC_PTE_READ) {
        if (!karg)
            return -SIDBG_EINVAL;
        return kcmd_pte((struct sidbg_mem_req *)karg);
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
