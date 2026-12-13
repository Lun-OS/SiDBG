/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_UAPI_H
#define SIDBG_UAPI_H

/* reboot() args 1 and 2 carry the channel selector; they grant nothing. */
#define SIDBG_BOOT_MAGIC1  0x53444247u
#define SIDBG_BOOT_MAGIC2  0x44454731u

#define SIDBG_IOC_NRSHIFT    0
#define SIDBG_IOC_TYPESHIFT  8
#define SIDBG_IOC_SIZESHIFT  16
#define SIDBG_IOC_DIRSHIFT   30

#define SIDBG_IOC_WRITE  1u
#define SIDBG_IOC_READ   2u

#define SIDBG_IOC(dir, type, nr, size)                                  \
    (((dir) << SIDBG_IOC_DIRSHIFT) | ((type) << SIDBG_IOC_TYPESHIFT) |  \
     ((nr) << SIDBG_IOC_NRSHIFT) | ((size) << SIDBG_IOC_SIZESHIFT))

/* arg is a uint64_t state bitmap. */
#define SIDBG_IOC_STATUS SIDBG_IOC(SIDBG_IOC_READ | SIDBG_IOC_WRITE, 'S', 1, 8)

#define SIDBG_O_RDONLY   0
#define SIDBG_O_CLOEXEC  0x80000

#endif /* SIDBG_UAPI_H */
