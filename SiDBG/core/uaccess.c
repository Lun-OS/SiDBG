/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <kallsyms.h>

#include "core/uaccess.h"
#include "core/log.h"
#include "core/defs/errno.h"

typedef unsigned long (*copy_user_fn)(void *to, const void *from, unsigned long n);
typedef long (*copy_kn_fn)(void *dst, const void *src, unsigned long n);

static copy_user_fn g_to_user;
static copy_user_fn g_from_user;
static copy_kn_fn g_from_kn;
static copy_kn_fn g_to_kn;

int sidbg_uaccess_init(void)
{
    unsigned long sym;

    if (g_to_user && g_from_user && g_from_kn)
        return 0;

    g_to_user = (copy_user_fn)kallsyms_lookup_name("_copy_to_user");
    if (!g_to_user)
        g_to_user = (copy_user_fn)kallsyms_lookup_name("__arch_copy_to_user");

    g_from_user = (copy_user_fn)kallsyms_lookup_name("_copy_from_user");
    if (!g_from_user)
        g_from_user = (copy_user_fn)kallsyms_lookup_name("__arch_copy_from_user");

    /* copy_*_kernel_nofault since 5.8, probe_kernel_* before that. */
    sym = kallsyms_lookup_name("copy_from_kernel_nofault");
    if (!sym)
        sym = kallsyms_lookup_name("probe_kernel_read");
    g_from_kn = (copy_kn_fn)sym;

    sym = kallsyms_lookup_name("copy_to_kernel_nofault");
    if (!sym)
        sym = kallsyms_lookup_name("probe_kernel_write");
    g_to_kn = (copy_kn_fn)sym;

    if (!g_to_user || !g_from_user || !g_from_kn || !g_to_kn) {
        kpm_err("uaccess symbols missing\n");
        return -SIDBG_ENODEV;
    }
    return 0;
}

int sidbg_uaccess_ready(void)
{
    return g_to_user && g_from_user && g_from_kn;
}

long sidbg_copy_to_user(void __user *to, const void *from, unsigned long n)
{
    if (!g_to_user)
        return -1;
    return g_to_user(to, from, n) ? -1 : 0;
}

long sidbg_copy_from_user(void *to, const void __user *from, unsigned long n)
{
    if (!g_from_user)
        return -1;
    return g_from_user(to, from, n) ? -1 : 0;
}

long sidbg_copy_from_kn(void *to, const void *from, unsigned long n)
{
    if (!g_from_kn)
        return -1;
    return g_from_kn(to, from, n) ? -1 : 0;
}

long sidbg_copy_to_kn(void *to, const void *from, unsigned long n)
{
    if (!g_to_kn)
        return -1;
    return g_to_kn(to, from, n) ? -1 : 0;
}

int sidbg_ptr_is_kernel(const void *p)
{
    return ((uintptr_t)p >> 63) != 0;
}

long sidbg_buf_write(void *dst, const void *src, unsigned long n)
{
    if (!n)
        return 0;
    if (!dst || !src)
        return -1;
    if (!sidbg_ptr_is_kernel(dst))
        return sidbg_copy_to_user((void __user *)dst, src, n);
    return sidbg_copy_to_kn(dst, src, n);
}

long sidbg_buf_read(void *dst, const void *src, unsigned long n)
{
    if (!n)
        return 0;
    if (!dst || !src)
        return -1;
    if (!sidbg_ptr_is_kernel(src))
        return sidbg_copy_from_user(dst, (const void __user *)src, n);
    return sidbg_copy_from_kn(dst, src, n);
}
