/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_IOCTL_DISPATCH_H
#define SIDBG_IOCTL_DISPATCH_H

long sidbg_ioctl_dispatch(unsigned int cmd, unsigned long arg);

long sidbg_ioc_status(unsigned long arg);
long sidbg_ioc_mem(unsigned int cmd, unsigned long arg);
long sidbg_ioc_pte(unsigned long arg);

#endif /* SIDBG_IOCTL_DISPATCH_H */
