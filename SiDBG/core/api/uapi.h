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

/* arg is struct sidbg_mem_req; the reply is written to req.buf. */
#define SIDBG_IOC_PTE_READ       SIDBG_IOC(SIDBG_IOC_RW, 'S', 37, 16)

/* Kernel function trace. */
#define SIDBG_IOC_KFUNC_ADD      SIDBG_IOC(SIDBG_IOC_RW, 'S', 38, 16)
#define SIDBG_IOC_KFUNC_DEL      SIDBG_IOC(SIDBG_IOC_RW, 'S', 39, 8)

/* KFUNC_ADD request, 16 bytes; ret is the slot id. pid 0 traces all
 * tasks, argno is the register argument count (0..6). */
struct sidbg_kfunc_req {
    uint64_t addr;
    uint32_t argno;
    uint32_t pid;
};

/* KFUNC_DEL request, 8 bytes. */
struct sidbg_kfunc_idx {
    uint32_t id;
    uint32_t rsvd;
};

/* KFUNC event, 88 bytes. flags bit0 = exit, bit1 = enter. */
struct sidbg_trace_kfunc {
    uint64_t ts;
    uint64_t func;
    uint64_t ret;
    uint64_t args[6];
    uint32_t id;
    uint32_t tgid;
    uint32_t tid;
    uint32_t flags;
};

/* Hardware breakpoints. */
#define SIDBG_IOC_BP_SET         SIDBG_IOC(SIDBG_IOC_RW, 'S', 21, 32)
#define SIDBG_IOC_BP_CLEAR       SIDBG_IOC(SIDBG_IOC_RW, 'S', 22, 8)
#define SIDBG_IOC_BP_LIST        SIDBG_IOC(SIDBG_IOC_RW, 'S', 23, 16)
#define SIDBG_IOC_BP_INFO        SIDBG_IOC(SIDBG_IOC_RW, 'S', 24, 32)
#define SIDBG_IOC_BP_LOG_FETCH   SIDBG_IOC(SIDBG_IOC_RW, 'S', 25, 16)
#define SIDBG_IOC_BP_LOG_CLEAR   SIDBG_IOC(SIDBG_IOC_RW, 'S', 26, 0)
#define SIDBG_IOC_BP_REGMOD_SET  SIDBG_IOC(SIDBG_IOC_RW, 'S', 27, 296)
#define SIDBG_IOC_TRAP_GET       SIDBG_IOC(SIDBG_IOC_RW, 'S', 28, 8)
#define SIDBG_IOC_TRAP_SET       SIDBG_IOC(SIDBG_IOC_RW, 'S', 29, 288)
#define SIDBG_IOC_TRAP_RESUME    SIDBG_IOC(SIDBG_IOC_RW, 'S', 30, 8)
#define SIDBG_IOC_TRAP_LIST      SIDBG_IOC(SIDBG_IOC_RW, 'S', 31, 16)
#define SIDBG_IOC_TRACE_SET      SIDBG_IOC(SIDBG_IOC_RW, 'S', 32, 8)
#define SIDBG_IOC_TRACE_GET      SIDBG_IOC(SIDBG_IOC_RW, 'S', 33, 16)
#define SIDBG_IOC_TRACE_CLEAR    SIDBG_IOC(SIDBG_IOC_RW, 'S', 34, 8)
#define SIDBG_IOC_TRACE_STATE    SIDBG_IOC(SIDBG_IOC_RW, 'S', 35, 64)
#define SIDBG_IOC_TRACE_STOP     SIDBG_IOC(SIDBG_IOC_RW, 'S', 36, 8)

#define SIDBG_TRACE_KIND_STEP    0
#define SIDBG_TRACE_KIND_SYSCALL 1
#define SIDBG_TRACE_KIND_KFUNC   2
#define SIDBG_TRACE_FLG_EXIT     1

struct sidbg_mem_req {
    uint32_t pid;         /* >0: process address space; 0: kernel VA */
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

/* PTE_READ reply, 16 bytes. */
struct sidbg_pte_reply {
    uint64_t entry;   /* raw leaf descriptor */
    uint32_t bits;    /* page size exponent: 12/14/16/21/30 */
    uint32_t level;   /* 0 not mapped, 1 block, 2 leaf */
};

/* Interface discovery: another module broadcasts the sidbg_iface event with
 * this request and receives the kernel call entry in addr. Deprecated in
 * favor of the sidbg_mod convention below. */
#define SIDBG_IFACE_MAGIC 0x53444643u
#define SIDBG_IFACE_ABI   1u

struct sidbg_iface_req {
    uint32_t magic;
    uint32_t abi;
    uint64_t addr;
    int64_t  status;
};

/* Module load/unload notification: {name, status, addr}, 48 bytes.
 * status 0: init broadcast; 1: passive reply to 0; 3: unload broadcast.
 * A module entry takes (cmd, karg); cmd 0x80000000 delivers status 1. */
#define SIDBG_MOD_NAME_LEN   32
#define SIDBG_MOD_EVENT      "sidbg_mod"
#define SIDBG_MOD_CMD_NOTIFY 0x80000000u

#define SIDBG_MOD_ST_INIT    0u
#define SIDBG_MOD_ST_REPLY   1u
#define SIDBG_MOD_ST_UNLOAD  3u

struct sidbg_mod_msg {
    char name[SIDBG_MOD_NAME_LEN];
    uint32_t status;
    uint64_t addr;
};

#define SIDBG_O_RDONLY   0
#define SIDBG_O_CLOEXEC  0x80000

/* Hardware breakpoint kinds, modes and types. */
#define SIDBG_BP_KIND_USER    0
#define SIDBG_BP_KIND_KERNEL  1
#define SIDBG_BP_MODE_OBSERVE 0
#define SIDBG_BP_MODE_HALT    1
#define SIDBG_BP_TYPE_X       0
#define SIDBG_BP_TYPE_W       1
#define SIDBG_BP_TYPE_RW      2

/* BP_SET request, 32 bytes. */
struct sidbg_bp_req {
    uint32_t kind;
    uint32_t mode;
    uint32_t type;
    uint32_t pid;
    uint64_t addr;
    uint64_t len;
    uint32_t timeout_ms;
    uint32_t rsvd;
};

/* OBSERVE ring entry, 312 bytes. */
struct sidbg_bp_log {
    uint64_t ts;
    uint64_t addr;
    uint32_t pid;
    uint32_t slot;
    uint32_t type;
    uint32_t hit_count;
    uint64_t rsvd;
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
};

/* Register snapshot, 272 bytes (regs[31] / sp / pc / pstate). */
struct sidbg_bp_regs {
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
};

/* BP_REGMOD_SET request, 296 bytes. */
struct sidbg_bp_regmod_req {
    uint32_t idx;
    uint32_t rsvd;
    uint64_t mask;
    uint64_t regs[34];
};

/* BP_CLEAR / TRAP_GET / TRAP_RESUME request, 8 bytes. */
struct sidbg_bp_idx_req {
    uint32_t idx;
    uint32_t flags;       /* TRAP_RESUME bit0 = EXEC_INST */
};

/* BP_LIST / BP_LOG_FETCH / TRAP_LIST request, 16 bytes. */
struct sidbg_bp_list_req {
    uint32_t max;
    uint32_t rsvd;
    uint64_t buf;
};

/* BP_INFO reply, 32 bytes. */
struct sidbg_bp_info {
    int32_t  probe_status;
    uint32_t active;
    uint32_t ring_dropped;
    uint32_t traps_active;
    uint32_t rsvd;
    uint64_t buf_ptr;
};

/* BP_LIST slot summary, 48 bytes. */
struct sidbg_bp_slot {
    uint32_t idx;
    uint32_t kind;
    uint32_t mode;
    uint32_t type;
    uint32_t pid;
    uint32_t alive;       /* 1 while the event pointer is valid */
    uint64_t addr;
    uint64_t len;
    uint64_t hit_count;
};

/* TRAP_SET request, 288 bytes. */
struct sidbg_bp_trap_set_req {
    uint32_t idx;
    uint32_t rsvd;
    uint64_t mask;
    struct sidbg_bp_regs regs;
};

/* TRAP_LIST slot summary, 40 bytes. */
struct sidbg_bp_trap_info {
    uint32_t trap_id;
    uint32_t state;
    int32_t  bp_slot;
    uint32_t pid;
    uint64_t addr;
    uint64_t pc;
    uint64_t hit_count;
};

/* TRACE_SET / TRACE_STOP request, 8 bytes: kind and pid. Step mode
 * resolves its kernel symbols inside the module. */
struct sidbg_trace_set_req {
    uint32_t kind;
    uint32_t pid;
};

/* TRACE_CLEAR request, 8 bytes. kind = 0xffffffff clears both rings. */
struct sidbg_trace_clear_req {
    uint32_t kind;
    uint32_t rsvd;
};

/* TRACE_GET request, 16 bytes. */
struct sidbg_trace_list_req {
    uint32_t max;
    uint32_t kind;
    uint64_t buf;
};

/* Step trace ring entry, 288 bytes. */
struct sidbg_trace_step {
    uint64_t esr;
    struct sidbg_bp_regs regs;
};

/* Syscall trace ring entry, 80 bytes. regs holds x0-x7 at entry; at exit
 * regs[0] holds the return value. */
struct sidbg_trace_sys {
    uint32_t nr;
    uint32_t pid;
    uint32_t flags;
    uint32_t rsvd;
    int64_t ret;
    uint64_t regs[8];
};

/* TRACE_STATE reply, 64 bytes. The diag fields carry one live sample
 * captured at trace enable: thread flags, the task stack pointer, and
 * two candidates of the saved pstate from the kernel stack top. */
struct sidbg_trace_state {
    int32_t  step_support;
    int32_t  sys_support;
    uint32_t step_targets;
    uint32_t sys_targets;
    uint32_t step_dropped;
    uint32_t sys_dropped;
    uint64_t step_count;
    uint64_t sys_count;
    uint64_t diag_tif;
    uint64_t diag_stack;
    uint64_t diag_pstate;
    uint64_t diag_rsvd;
};

#endif /* SIDBG_UAPI_H */
