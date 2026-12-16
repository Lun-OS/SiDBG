/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_KFUNC_H
#define SIDBG_KFUNC_H

#include <ktypes.h>
#include "core/api/uapi.h"

long sidbg_kfunc_add(const struct sidbg_kfunc_req *req);
long sidbg_kfunc_del(uint32_t id);
long sidbg_kfunc_fetch(const struct sidbg_trace_list_req *req);
void sidbg_kfunc_clear(void);
void sidbg_kfunc_exit(void);

#endif /* SIDBG_KFUNC_H */
