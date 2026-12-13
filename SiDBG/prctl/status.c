/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <ktypes.h>

#include "status.h"
#include "core/defs/state.h"

static uint64_t g_state = SIDBG_STATE_INIT_OK;

void kpm_state_set(uint32_t bits)
{
    g_state |= bits;
}

void kpm_state_clear(uint32_t bits)
{
    g_state &= ~(uint64_t)bits;
}

long kpm_status_query(void)
{
    return (long)g_state;
}
