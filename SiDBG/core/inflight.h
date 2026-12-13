/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_INFLIGHT_H
#define SIDBG_INFLIGHT_H

void sidbg_inflight_inc(void);
void sidbg_inflight_dec(void);
void sidbg_inflight_drain(void);

#endif /* SIDBG_INFLIGHT_H */
