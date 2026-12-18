/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_BP_ATTR_H
#define SIDBG_BP_ATTR_H

#include <ktypes.h>

struct perf_event;

/*
 * perf_event_attr layout through config3. Offsets 0-111 are identical in
 * 4.19 through 6.18; the tail fields exist from 5.10 (aux_sample_size),
 * 5.15 (sig_data) and 6.6 (config3). The kernel copies the whole struct
 * into event->attr without checking attr.size, so the buffer must cover
 * the kernel's sizeof (136 since 6.6).
 */
struct sidbg_perf_attr {
    uint32_t type;
    uint32_t size;
    uint64_t config;
    uint64_t sample_period;
    uint64_t sample_type;
    uint64_t read_format;
    uint64_t flags;
    uint32_t wakeup_events;
    uint32_t bp_type;
    uint64_t bp_addr;
    uint64_t bp_len;
    uint64_t branch_sample_type;
    uint64_t sample_regs_user;
    uint32_t sample_stack_user;
    uint32_t clockid;
    uint64_t sample_regs_intr;
    uint32_t aux_watermark;
    uint16_t sample_max_stack;
    uint16_t rsvd2;
    uint32_t aux_sample_size;
    uint32_t rsvd3;
    uint64_t sig_data;
    uint64_t config3;
};

typedef char sidbg_perf_attr_size_check[
    sizeof(struct sidbg_perf_attr) == 136 ? 1 : -1];
typedef char sidbg_perf_attr_bptype_check[
    __builtin_offsetof(struct sidbg_perf_attr, bp_type) == 52 ? 1 : -1];
typedef char sidbg_perf_attr_bpaddr_check[
    __builtin_offsetof(struct sidbg_perf_attr, bp_addr) == 56 ? 1 : -1];
typedef char sidbg_perf_attr_bplen_check[
    __builtin_offsetof(struct sidbg_perf_attr, bp_len) == 64 ? 1 : -1];
typedef char sidbg_perf_attr_config3_check[
    __builtin_offsetof(struct sidbg_perf_attr, config3) == 128 ? 1 : -1];

/* flags field bits (little-endian bitfield of the uapi struct). */
#define SIDBG_PA_DISABLED        (1ULL << 0)
#define SIDBG_PA_PINNED          (1ULL << 2)
#define SIDBG_PA_EXCLUDE_USER    (1ULL << 4)
#define SIDBG_PA_EXCLUDE_KERNEL  (1ULL << 5)
#define SIDBG_PA_EXCLUDE_HV      (1ULL << 6)

#define SIDBG_PERF_TYPE_BREAKPOINT 5u

#define SIDBG_HWBP_X   4u
#define SIDBG_HWBP_W   2u
#define SIDBG_HWBP_R   1u
#define SIDBG_HWBP_RW  3u

typedef void (*sidbg_overflow_fn)(void *event, void *data, void *regs);

#endif /* SIDBG_BP_ATTR_H */
