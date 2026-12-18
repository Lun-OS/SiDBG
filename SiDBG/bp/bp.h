/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_BP_H
#define SIDBG_BP_H

#include <ktypes.h>
#include "core/api/uapi.h"
#include "bp/attr.h"

int sidbg_bp_init(void);
void sidbg_bp_exit(void);

long sidbg_bp_set(const struct sidbg_bp_req *req);
long sidbg_bp_clear(uint32_t idx);
long sidbg_bp_list(const struct sidbg_bp_list_req *req);
long sidbg_bp_info(struct sidbg_bp_info *out);
long sidbg_bp_info_out(void *dst);
long sidbg_bp_log_fetch(const struct sidbg_bp_list_req *req);
void sidbg_bp_log_clear(void);
long sidbg_bp_regmod_set(const struct sidbg_bp_regmod_req *req);
long sidbg_ioc_bp(unsigned int cmd, unsigned long arg);

/* Fills a pinned user execute-breakpoint perf attr for the gate path. */
void sidbg_bp_attr_fill_x(struct sidbg_perf_attr *pa, uint64_t addr);

#endif /* SIDBG_BP_H */
