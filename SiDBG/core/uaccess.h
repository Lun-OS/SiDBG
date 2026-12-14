/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_UACCESS_H
#define SIDBG_UACCESS_H

#include <ktypes.h>

int sidbg_uaccess_init(void);
int sidbg_uaccess_ready(void);

/* Return 0 on success, -1 when the copy leaves bytes behind. */
long sidbg_copy_to_user(void __user *to, const void *from, unsigned long n);
long sidbg_copy_from_user(void *to, const void __user *from, unsigned long n);
long sidbg_copy_from_kn(void *to, const void *from, unsigned long n);
long sidbg_copy_to_kn(void *to, const void *from, unsigned long n);

#endif /* SIDBG_UACCESS_H */
