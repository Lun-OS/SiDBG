/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_PRCTL_H
#define SIDBG_PRCTL_H

long kpm_prctl_init(void);
void kpm_prctl_exit(void);
int  kpm_prctl_active(void);

#endif /* SIDBG_PRCTL_H */
