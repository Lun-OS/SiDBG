/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <ktypes.h>

#include "core/state.h"
#include "core/defs/state.h"

static uint64_t g_state = SIDBG_STATE_INIT_OK;

void sidbg_state_set(uint32_t bits)
{
    g_state |= bits;
}

void sidbg_state_clear(uint32_t bits)
{
    g_state &= ~(uint64_t)bits;
}

uint64_t sidbg_state_get(void)
{
    return g_state;
}
