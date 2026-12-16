/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_LOG_H
#define SIDBG_LOG_H

extern void (*g_sidbg_printk)(const char *fmt, ...);

void kpm_log_init(void);
void kpm_log_v(const char *fmt, ...);
uint64_t kpm_now_ns(void);

/* Levelled output, all subject to the shared rate limit window.
 * err: init failure or a feature left disabled.
 * warn: degradation, fallback taken, service continues.
 * info: one-shot lifecycle and calibration summaries.
 * dbg: per-request tracing, compiled out unless SIDBG_LOG_DEBUG. */
#define kpm_err(fmt, ...)   kpm_log_v("SiDBG: err: " fmt, ##__VA_ARGS__)
#define kpm_warn(fmt, ...)  kpm_log_v("SiDBG: warn: " fmt, ##__VA_ARGS__)
#define kpm_info(fmt, ...)  kpm_log_v("SiDBG: " fmt, ##__VA_ARGS__)

#ifdef SIDBG_LOG_DEBUG
#define kpm_dbg(fmt, ...)   kpm_log_v("SiDBG: dbg: " fmt, ##__VA_ARGS__)
#else
#define kpm_dbg(fmt, ...)   do { } while (0)
#endif

#endif /* SIDBG_LOG_H */

void kpm_log_direct_line(const char *fmt, ...);
