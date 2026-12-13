/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_STATE_STORE_H
#define SIDBG_STATE_STORE_H

void sidbg_state_set(uint32_t bits);
void sidbg_state_clear(uint32_t bits);
uint64_t sidbg_state_get(void);

#endif /* SIDBG_STATE_STORE_H */
