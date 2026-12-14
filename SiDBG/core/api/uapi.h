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
#define SIDBG_IOC_RW     (SIDBG_IOC_READ | SIDBG_IOC_WRITE)

#define SIDBG_IOC(dir, type, nr, size)                                  \
    (((dir) << SIDBG_IOC_DIRSHIFT) | ((type) << SIDBG_IOC_TYPESHIFT) |  \
     ((nr) << SIDBG_IOC_NRSHIFT) | ((size) << SIDBG_IOC_SIZESHIFT))

/* arg is a uint64_t state bitmap. */
#define SIDBG_IOC_STATUS         SIDBG_IOC(SIDBG_IOC_RW, 'S', 1, 8)

/* arg is struct sidbg_mem_req / struct sidbg_phys_req, 24 bytes. */
#define SIDBG_IOC_MEM_READ       SIDBG_IOC(SIDBG_IOC_RW, 'S', 2, 24)
#define SIDBG_IOC_MEM_WRITE      SIDBG_IOC(SIDBG_IOC_RW, 'S', 3, 24)
#define SIDBG_IOC_MEM_READ_DMA   SIDBG_IOC(SIDBG_IOC_RW, 'S', 4, 24)
#define SIDBG_IOC_MEM_WRITE_DMA  SIDBG_IOC(SIDBG_IOC_RW, 'S', 5, 24)
#define SIDBG_IOC_MEM_READ_NC    SIDBG_IOC(SIDBG_IOC_RW, 'S', 6, 24)
#define SIDBG_IOC_MEM_WRITE_NC   SIDBG_IOC(SIDBG_IOC_RW, 'S', 7, 24)
#define SIDBG_IOC_MEM_READ_WB    SIDBG_IOC(SIDBG_IOC_RW, 'S', 8, 24)
#define SIDBG_IOC_MEM_WRITE_WB   SIDBG_IOC(SIDBG_IOC_RW, 'S', 9, 24)
#define SIDBG_IOC_PHYS_READ      SIDBG_IOC(SIDBG_IOC_RW, 'S', 10, 24)
#define SIDBG_IOC_PHYS_WRITE     SIDBG_IOC(SIDBG_IOC_RW, 'S', 11, 24)
#define SIDBG_IOC_PHYS_READ_DMA  SIDBG_IOC(SIDBG_IOC_RW, 'S', 12, 24)
#define SIDBG_IOC_PHYS_WRITE_DMA SIDBG_IOC(SIDBG_IOC_RW, 'S', 13, 24)
#define SIDBG_IOC_PHYS_READ_NC   SIDBG_IOC(SIDBG_IOC_RW, 'S', 14, 24)
#define SIDBG_IOC_PHYS_WRITE_NC  SIDBG_IOC(SIDBG_IOC_RW, 'S', 15, 24)
#define SIDBG_IOC_PHYS_READ_WB   SIDBG_IOC(SIDBG_IOC_RW, 'S', 16, 24)
#define SIDBG_IOC_PHYS_WRITE_WB  SIDBG_IOC(SIDBG_IOC_RW, 'S', 17, 24)

/* arg is struct sidbg_phys_req; buf carries the bytes to write. */
#define SIDBG_IOC_TEXT_WRITE_HP  SIDBG_IOC(SIDBG_IOC_RW, 'S', 18, 24)
#define SIDBG_IOC_TEXT_WRITE_BB  SIDBG_IOC(SIDBG_IOC_RW, 'S', 19, 24)
#define SIDBG_IOC_TEXT_RESTORE   SIDBG_IOC(SIDBG_IOC_RW, 'S', 20, 24)

struct sidbg_mem_req {
    uint32_t pid;
    uint32_t len;
    uint64_t addr;
    uint64_t buf;
};

struct sidbg_phys_req {
    uint32_t len;
    uint32_t rsvd;
    uint64_t phys;
    uint64_t buf;
};

#define SIDBG_O_RDONLY   0
#define SIDBG_O_CLOEXEC  0x80000

#endif /* SIDBG_UAPI_H */
