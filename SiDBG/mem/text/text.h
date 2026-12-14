/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_TEXT_H
#define SIDBG_TEXT_H

#include <ktypes.h>

/* Return bytes written, or a negative errno. */
long sidbg_text_hp(uint64_t phys, void __user *ubuf, int len);
long sidbg_text_bb(uint64_t phys, void __user *ubuf, int len);
long sidbg_text_restore(uint64_t phys);
long sidbg_ioc_text(unsigned int cmd, unsigned long arg);
void sidbg_text_exit(void);

#endif /* SIDBG_TEXT_H */
