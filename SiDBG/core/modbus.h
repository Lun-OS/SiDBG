/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SIDBG_MODBUS_H
#define SIDBG_MODBUS_H

#define SIDBG_MOD_SELF       "SiDBG"
#define SIDBG_MOD_MAX_PEERS  16

int sidbg_mod_announce(void);
void sidbg_mod_unload(void);
long sidbg_mod_event(const char *args);
long sidbg_mod_notify_cmd(void *karg);
int sidbg_mod_peer_get(const char *name, uint64_t *addr);

#endif /* SIDBG_MODBUS_H */
