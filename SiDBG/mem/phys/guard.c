/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <linux/fs.h>

#include "mem/phys/phys.h"
#include "core/uaccess.h"
#include "core/log.h"
#include "core/api/uapi.h"

#define SIDBG_GUARD_FALLBACK   (16ULL << 30)
#define SIDBG_ERR_PTR_LIMIT    4095ULL

static uint64_t g_lo;
static uint64_t g_hi;

static uint64_t hexval(const char *s, int n)
{
    uint64_t v = 0;
    int i;

    for (i = 0; i < n; i++) {
        char c = s[i];
        int d;

        if (c >= '0' && c <= '9')
            d = c - '0';
        else if (c >= 'a' && c <= 'f')
            d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F')
            d = c - 'A' + 10;
        else
            return v;
        v = (v << 4) | (uint64_t)d;
    }
    return v;
}

static int has_ram(const char *s, int n)
{
    static const char tag[] = "System RAM";
    int i;

    for (i = 0; i + (int)sizeof(tag) - 1 <= n; i++) {
        int k;

        for (k = 0; k < (int)sizeof(tag) - 1; k++) {
            if (s[i + k] != tag[k])
                break;
        }
        if (k == (int)sizeof(tag) - 1)
            return 1;
    }
    return 0;
}

/* Lines look like "%*s%0*llx-%0*llx : System RAM"; parse on the colon. */
static long g_parse_n;
static int g_parse_rc;

static int parse_iomem(void)
{
    struct file *fp;
    loff_t pos = 0;
    char buf[4096];
    long n;
    int i = 0;
    uint64_t lo = 0;
    uint64_t hi = 0;

    if (!kfunc(filp_open) || !kfunc(kernel_read) || !kfunc(filp_close))
        return -1;

    fp = kfunc(filp_open)("/proc/iomem", SIDBG_O_RDONLY, 0);
    if (!fp || (uintptr_t)fp >= (uintptr_t)-SIDBG_ERR_PTR_LIMIT)
        return -2;

    n = kfunc(kernel_read)(fp, buf, sizeof(buf) - 1, &pos);
    kfunc(filp_close)(fp, 0);
    g_parse_n = n;
    if (n <= 0)
        return -3;

    while (i < n) {
        int j = i;
        int k;
        int dash = -1;
        int colon = -1;
        uint64_t s = 0;
        uint64_t e = 0;

        while (j < n && buf[j] != '\n')
            j++;

        for (k = i; k < j; k++) {
            if (dash < 0 && buf[k] == '-')
                dash = k;
            else if (buf[k] == ':') {
                colon = k;
                break;
            }
        }

        if (dash > i && colon > dash && has_ram(buf + colon, j - colon)) {
            int n1 = dash - i;
            int n2 = colon - dash - 1;

            while (n2 > 0 && buf[dash + 1 + n2 - 1] == ' ')
                n2--;
            s = hexval(buf + i, n1);
            e = hexval(buf + dash + 1, n2);
            if (s && e > s) {
                if (!lo || s < lo)
                    lo = s;
                if (e > hi)
                    hi = e;
            }
        }
        i = j + 1;
    }

    if (hi > lo) {
        g_lo = lo;
        g_hi = hi;
        return 0;
    }
    return -4;
}

void sidbg_phys_guard_init(void)
{
    int64_t memstart = (int64_t)sidbg_phys_memstart();
    uint64_t kpa = sidbg_phys_kernel_pa();

    g_parse_rc = parse_iomem();

    if (!g_hi) {
        uint64_t base = 0;

        if (memstart > 0)
            base = (uint64_t)memstart;
        else if (kpa)
            /* 4 GB alignment keeps the image and the ram below it covered
             * when iomem is unreadable and the offset is signed; zero is a
             * valid base and only a missing image skips the fallback. */
            base = kpa & ~0xffffffffULL;

        if (kpa || base) {
            g_lo = base;
            g_hi = base + SIDBG_GUARD_FALLBACK;
        }
    }

    if (!g_hi) {
        kpm_err("ram guard unresolved rc=%d n=%ld kpa=%llx ms=%llx\n",
                g_parse_rc, g_parse_n, (unsigned long long)kpa,
                (unsigned long long)sidbg_phys_memstart());
        return;
    }
    kpm_info("ram [%llx, %llx) rc=%d\n", (unsigned long long)g_lo,
            (unsigned long long)g_hi, g_parse_rc);
}

uint64_t sidbg_phys_ram_start(void)
{
    return g_lo;
}

uint64_t sidbg_phys_ram_end(void)
{
    return g_hi;
}

int sidbg_phys_is_safe_ram(uint64_t phys)
{
    if (!phys || !g_hi) {
        kpm_dbg("guard: range not set phys=%llx hi=%llx\n",
                (unsigned long long)phys, (unsigned long long)g_hi);
        return 0;
    }
    if (phys < g_lo || phys >= g_hi) {
        kpm_dbg("guard: outside [%llx,%llx) phys=%llx\n",
                (unsigned long long)g_lo, (unsigned long long)g_hi,
                (unsigned long long)phys);
        return 0;
    }

    if (sidbg_phys_vmemmap_ok()) {
        uint64_t page = (uint64_t)sidbg_phys_page(phys);
        uint64_t flags = 0;

        if (!page)
            return 0;
        if (sidbg_copy_from_kn(&flags, (const void *)page, 8)) {
            kpm_dbg("guard: page unreadable page=%llx phys=%llx\n",
                    (unsigned long long)page, (unsigned long long)phys);
            return 0;
        }
        if (!flags || flags == ~0ULL) {
            kpm_dbg("guard: odd flags page=%llx f=%llx\n",
                    (unsigned long long)page, (unsigned long long)flags);
            return 0;
        }
    }
    return 1;
}
