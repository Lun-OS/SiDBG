/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <ktypes.h>

#include "core/inflight.h"

#define SIDBG_DRAIN_SPINS  100000000UL

static volatile int g_inflight;

void sidbg_inflight_inc(void)
{
    int old;
    int newv;
    int ret;

    asm volatile(
        "1: ldaxr %w[old], %[mem]\n"
        "   add   %w[new], %w[old], #1\n"
        "   stlxr %w[ret], %w[new], %[mem]\n"
        "   cbnz  %w[ret], 1b\n"
        : [old] "=&r"(old), [new] "=&r"(newv), [ret] "=&r"(ret),
          [mem] "+Q"(g_inflight)
        :
        : "memory");
}

void sidbg_inflight_dec(void)
{
    int old;
    int newv;
    int ret;

    asm volatile(
        "1: ldaxr %w[old], %[mem]\n"
        "   sub   %w[new], %w[old], #1\n"
        "   stlxr %w[ret], %w[new], %[mem]\n"
        "   cbnz  %w[ret], 1b\n"
        : [old] "=&r"(old), [new] "=&r"(newv), [ret] "=&r"(ret),
          [mem] "+Q"(g_inflight)
        :
        : "memory");
}

static int inflight_read(void)
{
    int v;

    asm volatile("ldr %w0, %1\n"
                 "dmb ishld\n"
                 : "=r"(v)
                 : "Q"(g_inflight)
                 : "memory");
    return v;
}

/* Waits for callers inside the module to leave; bounded so unload cannot hang. */
void sidbg_inflight_drain(void)
{
    unsigned long spins = 0;
    int tries;

    for (tries = 0; tries < 3; tries++) {
        while (inflight_read() != 0) {
            if (++spins > SIDBG_DRAIN_SPINS)
                return;
            asm volatile("yield" ::: "memory");
        }
        asm volatile("dmb ish" ::: "memory");
        if (inflight_read() == 0)
            return;
    }
}
