/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_HALT_H
#define SIDBG_HALT_H

#include <ktypes.h>
#include "core/api/uapi.h"

int sidbg_trap_init(void);
int sidbg_trap_hit(uint32_t bp_slot, uint32_t type, uint32_t pid,
                   uint64_t addr, uint64_t hit_count, void *regs);
void sidbg_trap_exit(void);

/* Registers the halt dock for a live slot; called from bp SET. */
int sidbg_trap_arm(uint32_t slot);

long sidbg_trap_get(uint32_t trap_id, struct sidbg_bp_regs *out);
long sidbg_trap_get_out(void *dst);
long sidbg_trap_set(uint32_t trap_id, uint64_t mask,
                    const struct sidbg_bp_regs *regs);
long sidbg_trap_resume(uint32_t trap_id, uint32_t flags);
long sidbg_trap_list(struct sidbg_bp_trap_info *out, uint32_t max);
long sidbg_trap_list_out(const struct sidbg_bp_list_req *req);
void sidbg_trap_release_all(void);

#endif /* SIDBG_HALT_H */
