/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_PHYS_H
#define SIDBG_PHYS_H

#include <ktypes.h>

int sidbg_phys_init(void);

uint64_t sidbg_phys_page_offset(void);
uint64_t sidbg_phys_memstart(void);
uint64_t sidbg_phys_kernel_pa(void);
uint32_t sidbg_phys_sps(void);
void sidbg_phys_sps_set(uint32_t sps);
uint32_t sidbg_phys_page_shift(void);
int sidbg_phys_po_ok(void);
int sidbg_phys_vmemmap_ok(void);

/* 0 when phys lies outside the linear map. */
uint64_t sidbg_phys_to_va(uint64_t phys);
uint64_t sidbg_phys_to_kimg(uint64_t phys);
void *sidbg_phys_page(uint64_t phys);

int sidbg_phys_is_safe_ram(uint64_t phys);
void sidbg_phys_civac(uint64_t phys, uint64_t size);

uint64_t sidbg_phys_ram_start(void);
uint64_t sidbg_phys_ram_end(void);
void sidbg_phys_guard_init(void);

int sidbg_phys_mair_index(uint8_t attr);
int sidbg_phys_lpa2(void);
uint64_t sidbg_phys_prot(uint8_t attr);

#endif /* SIDBG_PHYS_H */
