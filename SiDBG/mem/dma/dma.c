/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <linux/vmalloc.h>

#include "mem/dma/dma.h"
#include "mem/walk/walk.h"
#include "mem/phys/phys.h"
#include "core/uaccess.h"
#include "core/log.h"
#include "core/defs/errno.h"

static int g_ready;
static int g_dma_ok;
static int g_nc_ok;

int sidbg_mem_init(void)
{
    sidbg_va_params_init();

    if (sidbg_phys_init() < 0) {
        kpm_err("mem paths disabled\n");
        return -SIDBG_ENODEV;
    }
    if (!sidbg_phys_vmemmap_ok())
        kpm_warn("vmemmap unresolved, wb only\n");

    if (kfunc(vmap) && kfunc(vunmap) && sidbg_phys_vmemmap_ok()) {
        g_dma_ok = sidbg_phys_prot(SIDBG_MAIR_DEV) != 0;
        g_nc_ok = sidbg_phys_prot(SIDBG_MAIR_NC) != 0;
    }

    (void)sidbg_proc_init();
    g_ready = 1;
    kpm_dbg("mem paths dma=%d nc=%d wb=1\n", g_dma_ok, g_nc_ok);
    return 0;
}

static int access_phys(uint64_t phys, void *buf, int len, int is_write, int path)
{
    int r;

    switch (path) {
    case SIDBG_PATH_DMA:
        if (!g_dma_ok)
            return -2;
        r = sidbg_map_rw(phys, buf, len, is_write, SIDBG_MAIR_DEV);
        return r > 0 ? r : -1;
    case SIDBG_PATH_NC:
        if (!g_nc_ok)
            return -2;
        r = sidbg_map_rw(phys, buf, len, is_write, SIDBG_MAIR_NC);
        return r > 0 ? r : -1;
    case SIDBG_PATH_WB:
        r = sidbg_wb_rw(phys, buf, len, is_write);
        return r > 0 ? r : -1;
    default:
        if (g_dma_ok) {
            r = sidbg_map_rw(phys, buf, len, is_write, SIDBG_MAIR_DEV);
            if (r > 0)
                return r;
        }
        if (g_nc_ok) {
            r = sidbg_map_rw(phys, buf, len, is_write, SIDBG_MAIR_NC);
            if (r > 0)
                return r;
        }
        r = sidbg_wb_rw(phys, buf, len, is_write);
        return r > 0 ? r : -1;
    }
}

static long mem_run(uint64_t pgd, uint64_t addr, void *kbuf, int len, int is_write,
                    int path, int have_pgd)
{
    uint32_t ps = have_pgd ? sidbg_user_page_shift() : sidbg_phys_page_shift();
    uint64_t step = 1ULL << ps;
    long total = 0;
    uint64_t off = 0;

    while (off < (uint64_t)len) {
        uint64_t cur = have_pgd ? (addr + off) : (uint64_t)(addr + off);
        uint64_t base = cur & ~(step - 1);
        uint64_t boundary = base + step;
        uint64_t left = (uint64_t)len - off;
        int chunk = (int)((boundary - cur) < left ? (boundary - cur) : left);
        uint64_t phys = 0;
        int got;

        if (have_pgd) {
            if (sidbg_walk(pgd, cur, &phys) < 0) {
                if (!total)
                    total = -SIDBG_EFAULT;
                break;
            }
        } else {
            phys = cur;
        }

        got = access_phys(phys, (uint8_t *)kbuf + off, chunk, is_write, path);
        if (got < 0) {
            if (!total)
                total = (got == -2) ? -SIDBG_ENODEV : -SIDBG_EFAULT;
            break;
        }
        total += got;
        off += (uint64_t)got;
        if (got < chunk)
            break;
    }

    return total;
}

long sidbg_mem_rw(int pid, uint64_t addr, void __user *ubuf, int len,
                  int is_write, int path)
{
    sidbg_proc_t proc;
    void *kbuf;
    long total;
    int ret;

    if (!g_ready)
        return -SIDBG_ENODEV;
    if (len <= 0 || len > SIDBG_MEM_MAX_LEN || !ubuf)
        return -SIDBG_EINVAL;

    ret = sidbg_proc_acquire(pid, &proc);
    if (ret < 0)
        return ret;

    kbuf = vmalloc((unsigned long)len);
    if (!kbuf) {
        sidbg_proc_release(&proc);
        return -SIDBG_ENOMEM;
    }

    if (is_write && sidbg_copy_from_user(kbuf, ubuf, (unsigned long)len)) {
        vfree(kbuf);
        sidbg_proc_release(&proc);
        return -SIDBG_EFAULT;
    }

    total = mem_run(proc.pgd, addr, kbuf, len, is_write, path, 1);

    if (!is_write && total > 0 && sidbg_copy_to_user(ubuf, kbuf, (unsigned long)total))
        total = -SIDBG_EFAULT;

    vfree(kbuf);
    sidbg_proc_release(&proc);
    return total;
}

long sidbg_mem_phys_rw(uint64_t phys, void __user *ubuf, int len,
                       int is_write, int path)
{
    void *kbuf;
    long total;

    if (!g_ready)
        return -SIDBG_ENODEV;
    if (len <= 0 || len > SIDBG_MEM_MAX_LEN || !ubuf)
        return -SIDBG_EINVAL;

    kbuf = vmalloc((unsigned long)len);
    if (!kbuf)
        return -SIDBG_ENOMEM;

    if (is_write && sidbg_copy_from_user(kbuf, ubuf, (unsigned long)len)) {
        vfree(kbuf);
        return -SIDBG_EFAULT;
    }

    total = mem_run(0, phys, kbuf, len, is_write, path, 0);

    if (!is_write && total > 0 && sidbg_copy_to_user(ubuf, kbuf, (unsigned long)total))
        total = -SIDBG_EFAULT;

    vfree(kbuf);
    return total;
}

static long kva_run(uint64_t addr, void *kbuf, int len, int is_write, int path)
{
    uint32_t ps = sidbg_kernel_page_shift();
    uint64_t step = 1ULL << ps;
    long total = 0;
    uint64_t off = 0;

    while (off < (uint64_t)len) {
        uint64_t cur = addr + off;
        uint64_t base = cur & ~(step - 1);
        uint64_t boundary = base + step;
        uint64_t left = (uint64_t)len - off;
        int chunk = (int)((boundary - cur) < left ? (boundary - cur) : left);
        uint64_t phys = 0;
        int got;

        if (sidbg_walk_kernel(cur, &phys) < 0) {
            if (!total)
                total = -SIDBG_EFAULT;
            break;
        }
        got = access_phys(phys, (uint8_t *)kbuf + off, chunk, is_write, path);
        if (got < 0) {
            if (!total)
                total = (got == -2) ? -SIDBG_ENODEV : -SIDBG_EFAULT;
            break;
        }
        total += got;
        off += (uint64_t)got;
        if (got < chunk)
            break;
    }

    return total;
}

long sidbg_mem_kva_rw(uint64_t addr, void __user *ubuf, int len,
                      int is_write, int path)
{
    void *kbuf;
    long total;

    if (!g_ready)
        return -SIDBG_ENODEV;
    if (len <= 0 || len > SIDBG_MEM_MAX_LEN || !ubuf)
        return -SIDBG_EINVAL;

    kbuf = vmalloc((unsigned long)len);
    if (!kbuf)
        return -SIDBG_ENOMEM;

    if (is_write && sidbg_copy_from_user(kbuf, ubuf, (unsigned long)len)) {
        vfree(kbuf);
        return -SIDBG_EFAULT;
    }

    total = kva_run(addr, kbuf, len, is_write, path);

    if (!is_write && total > 0 && sidbg_copy_to_user(ubuf, kbuf, (unsigned long)total))
        total = -SIDBG_EFAULT;

    vfree(kbuf);
    return total;
}

long sidbg_mem_rw_k(int pid, uint64_t addr, void *kbuf, int len,
                    int is_write, int path)
{
    sidbg_proc_t proc;
    long total;
    int ret;

    if (!g_ready)
        return -SIDBG_ENODEV;
    if (len <= 0 || len > SIDBG_MEM_MAX_LEN || !kbuf)
        return -SIDBG_EINVAL;

    ret = sidbg_proc_acquire(pid, &proc);
    if (ret < 0)
        return ret;
    total = mem_run(proc.pgd, addr, kbuf, len, is_write, path, 1);
    sidbg_proc_release(&proc);
    return total;
}

long sidbg_mem_phys_rw_k(uint64_t phys, void *kbuf, int len,
                         int is_write, int path)
{
    if (!g_ready)
        return -SIDBG_ENODEV;
    if (len <= 0 || len > SIDBG_MEM_MAX_LEN || !kbuf)
        return -SIDBG_EINVAL;
    return mem_run(0, phys, kbuf, len, is_write, path, 0);
}

long sidbg_mem_kva_rw_k(uint64_t addr, void *kbuf, int len,
                        int is_write, int path)
{
    if (!g_ready)
        return -SIDBG_ENODEV;
    if (len <= 0 || len > SIDBG_MEM_MAX_LEN || !kbuf)
        return -SIDBG_EINVAL;
    return kva_run(addr, kbuf, len, is_write, path);
}
