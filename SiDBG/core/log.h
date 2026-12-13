/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_LOG_H
#define SIDBG_LOG_H

extern void (*g_sidbg_printk)(const char *fmt, ...);

void kpm_log_init(void);

/* Returns 1 when the line may be printed, 0 when rate limited. */
int kpm_log_allow(void);

#define kpm_dbg(fmt, ...)                                                \
    do {                                                                 \
        if (g_sidbg_printk && kpm_log_allow())                           \
            g_sidbg_printk("SiDBG: " fmt, ##__VA_ARGS__);                \
    } while (0)

#endif /* SIDBG_LOG_H */
