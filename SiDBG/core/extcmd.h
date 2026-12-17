/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_EXTCMD_H
#define SIDBG_EXTCMD_H

#include <ktypes.h>

#include "core/api/uapi.h"

/* Register a command range for an announced peer. Writes req->status and
 * returns 0 or a negative errno. Non-sleeping; safe in event callbacks. */
long sidbg_ext_register(struct sidbg_ext_cmd_reg *req);

/* Remove a range, or all ranges of the owner when lo = hi = 0. Marks the
 * entry unavailable first and blocks until active handlers return. */
long sidbg_ext_unregister(struct sidbg_ext_cmd_unreg *req);

/* Dispatch a user ioctl in the extension nr window to its registered handler. */
long sidbg_ext_dispatch(uint32_t cmd, unsigned long arg);

/* Remove registrations owned by a departed peer. Non-sleeping. */
void sidbg_ext_module_gone(const char *name, uint64_t module_addr);

/* Drop all registrations during module exit. */
void sidbg_ext_clear(void);

#endif /* SIDBG_EXTCMD_H */
