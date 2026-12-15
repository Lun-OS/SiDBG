/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kallsyms.h>

#include "log.h"

#define SIDBG_LOG_WINDOW_NS   5000000000ULL
#define SIDBG_LOG_WINDOW_MAX  16

typedef __builtin_va_list va_list;
#define va_start(ap, last) __builtin_va_start(ap, last)
#define va_end(ap)         __builtin_va_end(ap)

/* vprintk formats with a va_list; printk cannot forward one. */
static int (*g_vprintk)(const char *fmt, va_list args);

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
    if (g_vprintk)
        return;
    g_vprintk = (int (*)(const char *, va_list))
        kallsyms_lookup_name("vprintk");
}

static void log_direct(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    g_vprintk(fmt, ap);
    va_end(ap);
}

/* Shared rate limit: 16 lines per 5 s window, drops counted and reported. */
static int log_allow(void)
{
    uint64_t now = cntvct_ns();

    if (now - g_win_start >= SIDBG_LOG_WINDOW_NS) {
        if (g_win_drop && g_vprintk)
            log_direct("SiDBG: suppressed %u\n", g_win_drop);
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

/* Ungated line, for diagnostics only: bypasses the shared rate limit. */
void kpm_log_direct_line(const char *fmt, ...)
{
    va_list ap;

    if (!g_vprintk)
        return;
    va_start(ap, fmt);
    g_vprintk(fmt, ap);
    va_end(ap);
}

void kpm_log_v(const char *fmt, ...)
{
    va_list ap;

    if (!g_vprintk || !log_allow())
        return;
    va_start(ap, fmt);
    g_vprintk(fmt, ap);
    va_end(ap);
}
