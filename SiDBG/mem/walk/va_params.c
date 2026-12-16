/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>

#include "mem/walk/walk.h"

/* TCR_EL1 fields are stable across 4.19..6.18. */
#define SIDBG_TCR_T0SZ_SHIFT   0
#define SIDBG_TCR_TG0_SHIFT    14
#define SIDBG_TCR_T1SZ_SHIFT   16
#define SIDBG_TCR_TG1_SHIFT    30
#define SIDBG_TCR_DS           (1ULL << 59)

#define SIDBG_TCR_SZ_MASK      0x3fULL
#define SIDBG_TCR_TG_MASK      3ULL

static int g_inited;
static int g_user_va_bits;
static int g_kernel_va_bits;
static uint32_t g_user_page_shift;
static uint32_t g_kernel_page_shift;
static uint64_t g_tcr;

static uint32_t page_shift_of_tg0(uint64_t tg)
{
    if (tg == 1)
        return 16;   /* 64K */
    if (tg == 2)
        return 14;   /* 16K */
    return 12;       /* 4K */
}

static uint32_t page_shift_of_tg1(uint64_t tg)
{
    if (tg == 1)
        return 14;   /* 16K */
    if (tg == 3)
        return 16;   /* 64K */
    return 12;       /* 4K */
}

void sidbg_va_params_init(void)
{
    uint64_t tcr;
    int t0sz;
    int t1sz;

    if (g_inited)
        return;

    asm volatile("mrs %0, tcr_el1" : "=r"(tcr));
    g_tcr = tcr;

    t0sz = (int)((tcr >> SIDBG_TCR_T0SZ_SHIFT) & SIDBG_TCR_SZ_MASK);
    t1sz = (int)((tcr >> SIDBG_TCR_T1SZ_SHIFT) & SIDBG_TCR_SZ_MASK);

    g_user_va_bits = 64 - t0sz;
    g_kernel_va_bits = 64 - t1sz;
    g_user_page_shift = page_shift_of_tg0((tcr >> SIDBG_TCR_TG0_SHIFT) & SIDBG_TCR_TG_MASK);
    g_kernel_page_shift = page_shift_of_tg1((tcr >> SIDBG_TCR_TG1_SHIFT) & SIDBG_TCR_TG_MASK);

    if (g_user_va_bits < 32 || g_user_va_bits > 52)
        g_user_va_bits = 48;
    if (g_kernel_va_bits < 32 || g_kernel_va_bits > 52)
        g_kernel_va_bits = 48;

    g_inited = 1;
}

uint64_t sidbg_tcr(void)
{
    return g_tcr;
}

int sidbg_user_va_bits(void)
{
    return g_user_va_bits;
}

uint32_t sidbg_user_page_shift(void)
{
    return g_user_page_shift;
}

int sidbg_kernel_va_bits(void)
{
    return g_kernel_va_bits;
}

uint32_t sidbg_kernel_page_shift(void)
{
    return g_kernel_page_shift;
}
