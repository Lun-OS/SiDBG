/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_WALK_H
#define SIDBG_WALK_H

#include <ktypes.h>

void sidbg_va_params_init(void);
uint64_t sidbg_tcr(void);
int sidbg_user_va_bits(void);
uint32_t sidbg_user_page_shift(void);
int sidbg_kernel_va_bits(void);
uint32_t sidbg_kernel_page_shift(void);

/* PGDIR_SHIFT for the VA width and page shift; 0 when unsupported. */
int sidbg_pgdir_shift(int va_bits, uint32_t ps);

/* Resolves phys for vaddr through the pgd at pgd_va. 0 on success. */
int sidbg_walk(uint64_t pgd_va, uint64_t vaddr, uint64_t *out_phys);

/* Resolves phys for a kernel VA through TTBR1. 0 on success. */
int sidbg_walk_kernel(uint64_t vaddr, uint64_t *out_phys);

/* Returns the leaf descriptor and its level: 0 not mapped, 1 block, 2 leaf.
 * 0 on success. */
int sidbg_walk_entry(uint64_t pgd_va, uint64_t vaddr, uint64_t *entry,
                     uint32_t *bits, uint32_t *level);
int sidbg_walk_entry_kernel(uint64_t vaddr, uint64_t *entry,
                            uint32_t *bits, uint32_t *level);

typedef struct {
    void *pid;
    void *task;
    void *mm;
    uint64_t pgd;
} sidbg_proc_t;

void *sidbg_current(void);
int sidbg_proc_init(void);
int sidbg_proc_calibrate(uint64_t known_va);
int sidbg_proc_acquire(int pid, sidbg_proc_t *out);
void sidbg_proc_release(sidbg_proc_t *p);
void sidbg_task_put(void *task);
int sidbg_pgd_offset(void);

#endif /* SIDBG_WALK_H */
