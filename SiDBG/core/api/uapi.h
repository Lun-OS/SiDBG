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

#define SIDBG_IOC_NR(cmd)   (((cmd) >> SIDBG_IOC_NRSHIFT) & 0xffu)
#define SIDBG_IOC_TYPE(cmd) (((cmd) >> SIDBG_IOC_TYPESHIFT) & 0xffu)
#define SIDBG_IOC_SIZE(cmd) (((cmd) >> SIDBG_IOC_SIZESHIFT) & 0x3fffu)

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
#define SIDBG_IOC_TRACE_SET      SIDBG_IOC(SIDBG_IOC_RW, 'S', 32, 16)
#define SIDBG_IOC_TRACE_GET      SIDBG_IOC(SIDBG_IOC_RW, 'S', 33, 32)
#define SIDBG_IOC_TRACE_CLEAR    SIDBG_IOC(SIDBG_IOC_RW, 'S', 34, 8)
#define SIDBG_IOC_TRACE_STATE    SIDBG_IOC(SIDBG_IOC_RW, 'S', 35, 112)
#define SIDBG_IOC_TRACE_STOP     SIDBG_IOC(SIDBG_IOC_RW, 'S', 36, 16)

/* Per-target trace ABI (40-46): independent thread rings with per-target
 * sequence numbers, optional FP side records, PC ranges and pause/resume. */
#define SIDBG_IOC_TRACE_SET2     SIDBG_IOC(SIDBG_IOC_RW, 'S', 40, 32)
#define SIDBG_IOC_TRACE_GET2     SIDBG_IOC(SIDBG_IOC_RW, 'S', 41, 40)
#define SIDBG_IOC_TRACE_STOP2    SIDBG_IOC(SIDBG_IOC_RW, 'S', 42, 16)
#define SIDBG_IOC_TRACE_STATE2   SIDBG_IOC(SIDBG_IOC_RW, 'S', 43, 16)
#define SIDBG_IOC_TRACE_RESUME   SIDBG_IOC(SIDBG_IOC_RW, 'S', 44, 16)
#define SIDBG_IOC_TRACE_MARK_GET SIDBG_IOC(SIDBG_IOC_RW, 'S', 45, 40)
#define SIDBG_IOC_TRACE_REAP2    SIDBG_IOC(SIDBG_IOC_RW, 'S', 46, 16)

/* Deferred arm ABI (47-49): wait for a module mapping, gate on entry. */
#define SIDBG_IOC_TRACE_ARM2        SIDBG_IOC(SIDBG_IOC_RW, 'S', 47, 144)
#define SIDBG_IOC_TRACE_ARM_STATE2  SIDBG_IOC(SIDBG_IOC_RW, 'S', 48, 32)
#define SIDBG_IOC_TRACE_ARM_STOP2   SIDBG_IOC(SIDBG_IOC_RW, 'S', 49, 16)

#define SIDBG_TRACE_KIND_STEP    0
#define SIDBG_TRACE_KIND_SYSCALL 1
#define SIDBG_TRACE_KIND_KFUNC   2

/* Event header flags. */
#define SIDBG_TRACE_HDR_EXIT     (1u << 0)  /* syscall exit */
#define SIDBG_TRACE_HDR_ENTER    (1u << 1)  /* kfunc enter */
#define SIDBG_TRACE_HDR_EL1      (1u << 2)  /* event taken in kernel mode */
#define SIDBG_TRACE_HDR_FP       (1u << 3)  /* fp tail captured and valid */

/* TRACE_SET flags. */
#define SIDBG_TRACE_SET_FP       (1u << 0)

/* Common header of every trace event, 32 bytes. */
struct sidbg_trace_hdr {
    uint64_t seq;      /* global monotonic; 0 invalid, gaps mean lost events */
    uint64_t ts;       /* ktime from the arch counter */
    uint32_t tgid;
    uint32_t tid;
    uint32_t cpu;
    uint16_t flags;
    uint16_t rsvd;
};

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

/* Submodule command registration: type 'S', nr 0x80..0xff.
 * User ioctls in this range are forwarded to the registered handler. */
#define SIDBG_IOC_EXT_NR_MIN 0x80u
#define SIDBG_IOC_EXT_NR_MAX 0xffu
#define SIDBG_IOC_EXT(nr, size) \
    SIDBG_IOC(SIDBG_IOC_RW, 'S', (nr), (size))

#define SIDBG_MOD_CMD_EXT_REG   0x80000001u
#define SIDBG_MOD_CMD_EXT_UNREG 0x80000002u
#define SIDBG_EXT_MAGIC         0x53444558u
#define SIDBG_EXT_ABI           1u

typedef long (*sidbg_ext_cmd_fn)(uint32_t cmd, unsigned long arg);

/* EXT_REG request, 72 bytes. module_addr matches the sidbg_mod peer entry;
 * handler runs in the ioctl caller's context and receives the raw arg. */
struct sidbg_ext_cmd_reg {
    uint32_t magic;
    uint32_t abi;
    char name[SIDBG_MOD_NAME_LEN];
    uint64_t module_addr;
    uint64_t handler;
    uint32_t lo;
    uint32_t hi;
    uint32_t flags;
    int32_t status;
};

/* EXT_UNREG request, 64 bytes. lo = hi = 0 removes all ranges of the owner. */
struct sidbg_ext_cmd_unreg {
    uint32_t magic;
    uint32_t abi;
    char name[SIDBG_MOD_NAME_LEN];
    uint64_t module_addr;
    uint32_t lo;
    uint32_t hi;
    uint32_t flags;
    int32_t status;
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

/* TRACE_SET / TRACE_STOP request, 16 bytes: kind, pid and flags. Step
 * mode resolves its kernel symbols inside the module. */
struct sidbg_trace_set_req {
    uint32_t kind;
    uint32_t pid;
    uint32_t flags;   /* SIDBG_TRACE_SET_FP */
    uint32_t rsvd;
};

/* TRACE_CLEAR request, 8 bytes. kind = 0xffffffff clears all rings. */
struct sidbg_trace_clear_req {
    uint32_t kind;
    uint32_t rsvd;
};

/* TRACE_GET request, 32 bytes. cursor is the last consumed hdr.seq; 0
 * starts from the oldest retained event. */
struct sidbg_trace_list_req {
    uint32_t max;
    uint32_t kind;
    uint64_t buf;
    uint64_t cursor;
    uint64_t rsvd;
};

/* FP/SIMD state, 520 bytes; layout matches the kernel user_fpsimd_state. */
struct sidbg_fpsimd_state {
    uint64_t vregs[32][2];
    uint32_t fpsr;
    uint32_t fpcr;
};

/* Step trace event, 832 bytes. The fp tail is zeroed unless hdr.flags
 * has SIDBG_TRACE_HDR_FP. */
struct sidbg_trace_step {
    struct sidbg_trace_hdr hdr;
    uint64_t esr;
    struct sidbg_bp_regs regs;
    struct sidbg_fpsimd_state fp;
};

/* Syscall trace event, 112 bytes. regs holds x0-x7 at entry; at exit
 * regs[0] holds the return value and hdr.flags has SIDBG_TRACE_HDR_EXIT. */
struct sidbg_trace_sys {
    struct sidbg_trace_hdr hdr;
    uint32_t nr;
    uint32_t rsvd;
    int64_t ret;
    uint64_t regs[8];
};

/* KFUNC event, 104 bytes. hdr.flags bit0 = exit, bit1 = enter. */
struct sidbg_trace_kfunc {
    struct sidbg_trace_hdr hdr;
    uint64_t func;
    uint64_t ret;
    uint64_t args[6];
    uint32_t id;
    uint32_t rsvd;
};

/* ---- per-target trace ABI ---- */

#define SIDBG_TRACE_HDR_RESUMED  (1u << 4)  /* first event after pause */
#define SIDBG_TRACE_HDR_GATE     (1u << 5)  /* entry gate pre-state event */

/* Per-target event header, 40 bytes. tseq is the first word of a ring slot
 * and is used for torn-read validation. */
struct sidbg_trace_hdr2 {
    uint64_t tseq;      /* per-target monotonic, recorded events only, from 1 */
    uint64_t gseq;      /* global monotonic, recorded events only, from 1 */
    uint64_t ts;
    uint32_t tgid;
    uint32_t tid;
    uint32_t cpu;
    uint16_t flags;
    uint16_t rsvd;
};

/* Base step event, 320 bytes. */
struct sidbg_trace_step_base {
    struct sidbg_trace_hdr2 hdr;
    uint64_t esr;
    struct sidbg_bp_regs regs;
};

/* FP side record, 528 bytes; associated by tseq. */
struct sidbg_trace_fp_rec {
    uint64_t tseq;
    struct sidbg_fpsimd_state fp;
};

/* Full step event view returned by GET2 mode FULL, 840 bytes. */
struct sidbg_trace_step_full {
    struct sidbg_trace_step_base base;
    struct sidbg_fpsimd_state fp;
};

/* Trace marker, 56 bytes. */
#define SIDBG_TRACE_MARK_PAUSE  1u
#define SIDBG_TRACE_MARK_RESUME 2u

struct sidbg_trace_mark {
    uint64_t seq;       /* per-target marker sequence, from 1 */
    uint32_t type;
    uint32_t cpu;
    uint64_t ts;
    uint64_t pc;
    uint64_t tseq;      /* boundary: next unrecorded tseq at pause, first resumed tseq */
    uint64_t gseq;
    uint64_t arg;
};

struct sidbg_trace_range {
    uint64_t lo;
    uint64_t hi;
};

/* TRACE_SET2 flags. */
#define SIDBG_TRACE_SET2_FP          (1u << 0)
#define SIDBG_TRACE_SET2_STOP_FULL   (1u << 1)
#define SIDBG_TRACE_SET2_AUTO_RESUME (1u << 2)
#define SIDBG_TRACE_SET2_MAX_RANGES  8u

/* TRACE_SET2 request, 32 bytes. Returns the target id (>= 0). */
struct sidbg_trace_set2_req {
    uint32_t kind;       /* SIDBG_TRACE_KIND_STEP */
    uint32_t flags;
    uint32_t pid;        /* thread id */
    uint32_t entries;    /* power of two, 256..8192; 0 = 1024 */
    uint32_t nr_ranges;
    uint32_t rsvd;
    uint64_t ranges;     /* struct sidbg_trace_range array */
};

/* TRACE_GET2 modes. */
#define SIDBG_TRACE_GET2_BASE 0u
#define SIDBG_TRACE_GET2_FULL 1u

/* TRACE_GET2 request, 40 bytes. */
struct sidbg_trace_get2_req {
    uint32_t target_id;
    uint32_t max;
    uint32_t mode;
    uint32_t flags;
    uint64_t buf;
    uint64_t cursor;
    uint64_t rsp;        /* optional struct sidbg_trace_get2_rsp */
};

/* TRACE_GET2 reply, 56 bytes. */
struct sidbg_trace_get2_rsp {
    uint32_t count;
    uint32_t flags;
    uint64_t next_cursor;
    uint64_t oldest_tseq;
    uint64_t newest_tseq;
    uint64_t gap;
    uint32_t epoch;
    uint32_t rsvd;
    uint64_t filtered;
};

/* TRACE_STOP2 / TRACE_RESUME / TRACE_REAP2 request, 16 bytes. */
struct sidbg_trace_stop2_req {
    uint32_t target_id;
    uint32_t flags;
    uint32_t rsvd;
    uint32_t rsvd2;
};

/* TRACE_STATE2 request, 16 bytes. */
struct sidbg_trace_state2_req {
    uint32_t target_id;
    uint32_t flags;
    uint64_t rsp;        /* struct sidbg_trace_state2_rsp */
};

/* TRACE_STATE2 reply, 168 bytes. */
struct sidbg_trace_state2_rsp {
    uint32_t target_id;
    uint32_t kind;
    uint32_t pid;
    uint32_t tgid;
    uint32_t tid;
    uint32_t flags;
    uint32_t entries;
    uint32_t dead;
    uint32_t paused_overflow;
    uint32_t rsvd;
    uint64_t total;
    uint64_t oldest_tseq;
    uint64_t newest_tseq;
    uint64_t overwritten_total;
    uint64_t served_tseq;
    uint64_t unread_lost;
    uint64_t filtered;
    uint64_t pause_count;
    uint64_t resume_count;
    uint64_t pause_ts;
    uint64_t pause_pc;
    uint64_t pause_tseq;
    uint64_t bytes_base;
    uint64_t bytes_fp;
    uint64_t marker_overwritten;
    uint64_t rsvd2;
};

/* TRACE_MARK_GET request, 40 bytes. */
struct sidbg_trace_mark_req {
    uint32_t target_id;
    uint32_t max;
    uint32_t rsvd;
    uint32_t rsvd2;
    uint64_t buf;
    uint64_t cursor;
    uint64_t rsp;        /* optional struct sidbg_trace_mark_rsp */
};

/* TRACE_MARK_GET reply, 24 bytes. */
struct sidbg_trace_mark_rsp {
    uint32_t count;
    uint32_t overwritten;
    uint32_t rsvd;
    uint32_t rsvd2;
    uint64_t next_cursor;
};

/* TRACE_ARM2 flags. */
#define SIDBG_TRACE_ARM_FLAG_FP            (1u << 0)
#define SIDBG_TRACE_ARM_FLAG_ENTRY         (1u << 1)
#define SIDBG_TRACE_ARM_FLAG_HAS_PGOFF     (1u << 2)
#define SIDBG_TRACE_ARM_FLAG_STOP_FULL     (1u << 3)
#define SIDBG_TRACE_ARM_FLAG_AUTO_RESUME   (1u << 4)
#define SIDBG_TRACE_ARM_FLAG_STEP_FALLBACK (1u << 5)

#define SIDBG_TRACE_ARM_ATTACH_SELF        (1u << 0)
#define SIDBG_TRACE_ARM_ATTACH_TGID        (1u << 1)

#define SIDBG_TRACE_ARM_STATE_ARMED        0u
#define SIDBG_TRACE_ARM_STATE_GATED        1u
#define SIDBG_TRACE_ARM_STATE_TRACING      2u
#define SIDBG_TRACE_ARM_STATE_ERROR        3u
#define SIDBG_TRACE_ARM_STATE_STOPPED      4u

#define SIDBG_TRACE_ARM_TID_GATED          0u
#define SIDBG_TRACE_ARM_TID_TRACING        1u
#define SIDBG_TRACE_ARM_TID_ERROR          2u
#define SIDBG_TRACE_ARM_TID_DEAD           3u

/* TRACE_ARM2 request, 144 bytes. Returns arm_id (>= 0). */
struct sidbg_trace_arm_req {
    uint32_t flags;
    uint32_t target_uid;
    char     match_name[64];
    uint64_t match_pgoff;          /* page index for HAS_PGOFF */
    uint64_t match_seg_vaddr;      /* page-aligned segment vaddr for HAS_PGOFF */
    uint64_t match_file_size;      /* optional size check; required for empty name */
    uint64_t entry_off;            /* entry offset; ENTRY flag */
    uint32_t entries;              /* power of two 256..8192; 0 = 1024 */
    uint32_t nr_ranges;            /* relative ranges, max 8 */
    uint64_t ranges;               /* user pointer to sidbg_trace_range[] */
    uint32_t attach_flags;         /* SELF default or TGID */
    uint32_t match_tid;            /* 0 = any; nonzero = only that tid */
    uint32_t max_tids;             /* max gate slots; 0 = 1 */
    uint32_t ring_pool;            /* preallocated rings; 1..max_tids */
    uint32_t fallback_timeout_ms;  /* only with STEP_FALLBACK */
    uint32_t rsvd;
};

/* TRACE_ARM_STATE2 request, 32 bytes. */
struct sidbg_trace_arm_state_req {
    uint32_t arm_id;
    uint32_t index;       /* per-tid entry index when tid_rsp is set */
    uint32_t flags;
    uint32_t rsvd;
    uint64_t rsp;         /* struct sidbg_trace_arm_state_rsp */
    uint64_t tid_rsp;     /* optional struct sidbg_trace_arm_tid_rsp */
};

/* TRACE_ARM_STATE2 arm reply, 96 bytes. */
struct sidbg_trace_arm_state_rsp {
    uint32_t arm_id;
    uint32_t state;
    uint32_t matched;
    uint32_t max_tids;
    uint32_t ring_pool;
    uint32_t uid;
    uint32_t owner_tgid;
    uint32_t attach_flags;
    int32_t  error;
    uint32_t rsvd;
    uint64_t module_base;
    uint64_t entry_addr;
    uint64_t map_addr;
    uint64_t match_pgoff;
    uint64_t file_size;
    uint64_t gate_hits;
    uint64_t gate_errors;
};

/* TRACE_ARM_STATE2 per-tid reply, 40 bytes. */
struct sidbg_trace_arm_tid_rsp {
    uint32_t tid;
    uint32_t tgid;
    uint32_t target_id;
    uint32_t state;
    int32_t  error;
    uint32_t rsvd;
    uint64_t module_base;
    uint64_t entry_addr;
};

/* TRACE_ARM_STOP2 request, 16 bytes. */
struct sidbg_trace_arm_stop_req {
    uint32_t arm_id;
    uint32_t tid;      /* 0 = whole arm; nonzero = one tid */
    uint32_t flags;
    uint32_t rsvd;
};

/* TRACE_STATE reply, 112 bytes. Ring counters are summed over all cpus.
 * The diag fields carry one live sample captured at trace enable: thread
 * flags, the task stack pointer, and the saved pstate candidate. */
struct sidbg_trace_state {
    int32_t  step_support;
    int32_t  sys_support;
    uint32_t step_targets;
    uint32_t sys_targets;
    uint32_t nr_cpus;
    uint32_t step_entries;
    uint32_t sys_entries;
    uint32_t rsvd;
    uint64_t step_dropped;
    uint64_t sys_dropped;
    uint64_t step_count;
    uint64_t sys_count;
    uint64_t kfunc_dropped;
    uint64_t kfunc_count;
    uint64_t diag_tif;
    uint64_t diag_stack;
    uint64_t diag_pstate;
    uint64_t diag_rsvd;
};

#endif /* SIDBG_UAPI_H */
