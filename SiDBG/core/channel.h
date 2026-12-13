/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_CHANNEL_H
#define SIDBG_CHANNEL_H

#include <ktypes.h>

long sidbg_channel_init(void);
void sidbg_channel_off(void);
long sidbg_channel_open(void __user *uout);

#endif /* SIDBG_CHANNEL_H */
