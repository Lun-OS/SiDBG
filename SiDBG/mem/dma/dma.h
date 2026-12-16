/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_DMA_H
#define SIDBG_DMA_H

#include <ktypes.h>

#define SIDBG_PATH_AUTO   0
#define SIDBG_PATH_DMA    1
#define SIDBG_PATH_NC     2
#define SIDBG_PATH_WB     3

/* MAIR attribute bytes: Device-nGnRnE and Normal Non-Cacheable. */
#define SIDBG_MAIR_DEV    0x00
#define SIDBG_MAIR_NC     0x44

#define SIDBG_MEM_MAX_LEN 32768

int sidbg_mem_init(void);

long sidbg_mem_rw(int pid, uint64_t addr, void __user *ubuf, int len,
                  int is_write, int path);
long sidbg_mem_phys_rw(uint64_t phys, void __user *ubuf, int len,
                       int is_write, int path);
long sidbg_mem_kva_rw(uint64_t addr, void __user *ubuf, int len,
                      int is_write, int path);

/* Kernel-buffer variants for module callers. */
long sidbg_mem_rw_k(int pid, uint64_t addr, void *kbuf, int len,
                    int is_write, int path);
long sidbg_mem_phys_rw_k(uint64_t phys, void *kbuf, int len,
                         int is_write, int path);
long sidbg_mem_kva_rw_k(uint64_t addr, void *kbuf, int len,
                        int is_write, int path);

/* Return bytes transferred, -1 on failure, -2 when the path is unavailable. */
int sidbg_map_rw(uint64_t phys, void *kbuf, int len, int is_write, uint8_t attr);
int sidbg_wb_rw(uint64_t phys, void *kbuf, int len, int is_write);

#endif /* SIDBG_DMA_H */
