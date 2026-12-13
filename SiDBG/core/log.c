/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <ktypes.h>
#include <kallsyms.h>

#include "log.h"

#define SIDBG_LOG_WINDOW_NS   5000000000ULL
#define SIDBG_LOG_WINDOW_MAX  16

void (*g_sidbg_printk)(const char *fmt, ...);

static uint64_t g_win_start;
static uint32_t g_win_lines;
static uint32_t g_win_drop;

static uint64_t cntvct_ns(void)
{
    uint64_t ct;
    uint64_t frq;

    asm volatile("mrs %0, cntvct_el0" : "=r"(ct));
    asm volatile("mrs %0, cntfrq_el0" : "=r"(frq));
    if (!frq)
        return 0;
    return ct * 1000000000ULL / frq;
}

void kpm_log_init(void)
{
    if (g_sidbg_printk)
        return;
    g_sidbg_printk = (void (*)(const char *, ...))
        kallsyms_lookup_name("_printk");
    if (!g_sidbg_printk)
        g_sidbg_printk = (void (*)(const char *, ...))
            kallsyms_lookup_name("printk");
}

int kpm_log_allow(void)
{
    uint64_t now = cntvct_ns();

    if (now - g_win_start >= SIDBG_LOG_WINDOW_NS) {
        if (g_win_drop && g_sidbg_printk)
            g_sidbg_printk("SiDBG: suppressed %u\n", g_win_drop);
        g_win_drop = 0;
        g_win_lines = 0;
        g_win_start = now;
    }
    if (g_win_lines >= SIDBG_LOG_WINDOW_MAX) {
        g_win_drop++;
        return 0;
    }
    g_win_lines++;
    return 1;
}
