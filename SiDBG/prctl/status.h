/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_STATUS_H
#define SIDBG_STATUS_H

void kpm_state_set(uint32_t bits);
void kpm_state_clear(uint32_t bits);
long kpm_status_query(void);

#endif /* SIDBG_STATUS_H */
