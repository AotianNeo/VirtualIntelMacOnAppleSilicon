/* SPDX-License-Identifier: GPL-2.0-or-later */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qapi/qapi-commands-misc-i386.h"
#include "hw/i386/vmport_hgfs.h"

VMPortTcloSendResult *qmp_x_vmport_tclo_send(const char *app,
                                             const char *payload_b64,
                                             Error **errp)
{
    error_setg(errp, "VMPort support is not compiled in");
    return NULL;
}

VMPortTcloPollResult *qmp_x_vmport_tclo_poll(uint64_t id,
                                             bool has_remove,
                                             bool remove,
                                             Error **errp)
{
    error_setg(errp, "VMPort support is not compiled in");
    return NULL;
}

VMPortInfo *qmp_x_vmport_info(Error **errp)
{
    error_setg(errp, "VMPort support is not compiled in");
    return NULL;
}

VMPortGuestInfoValue *qmp_x_vmport_guestinfo_get(const char *key,
                                                 Error **errp)
{
    error_setg(errp, "VMPort support is not compiled in");
    return NULL;
}

void qmp_x_vmport_guestinfo_set(const char *key,
                                const char *value,
                                Error **errp)
{
    error_setg(errp, "VMPort support is not compiled in");
}

void qmp_x_vmport_hgfs_add(const char *name,
                           const char *path,
                           bool has_readonly,
                           bool readonly,
                           Error **errp)
{
    error_setg(errp, "VMPort support is not compiled in");
}

void qmp_x_vmport_hgfs_remove(const char *name, Error **errp)
{
    error_setg(errp, "VMPort support is not compiled in");
}

VMPortHgfsListResult *qmp_x_vmport_hgfs_list(Error **errp)
{
    error_setg(errp, "VMPort support is not compiled in");
    return NULL;
}

void qmp_x_vmport_hgfs_enable(bool enabled, Error **errp)
{
    error_setg(errp, "VMPort support is not compiled in");
}

void vmport_hgfs_share_snapshot_free(gpointer data)
{
    VMPortHgfsShareSnapshot *snap = data;

    if (!snap) {
        return;
    }
    g_free(snap->name);
    g_free(snap->host_path);
    g_free(snap);
}

bool vmport_runtime_available(void)
{
    return false;
}

bool vmport_runtime_hgfs_is_enabled(void)
{
    return false;
}

bool vmport_runtime_hgfs_set_enabled(bool enabled, Error **errp)
{
    error_setg(errp, "VMPort support is not compiled in");
    return false;
}

bool vmport_runtime_hgfs_add_share(const char *name,
                                   const char *host_path,
                                   bool read_only,
                                   Error **errp)
{
    error_setg(errp, "VMPort support is not compiled in");
    return false;
}

bool vmport_runtime_hgfs_remove_share(const char *name, Error **errp)
{
    error_setg(errp, "VMPort support is not compiled in");
    return false;
}

bool vmport_runtime_hgfs_set_share_readonly(const char *name,
                                            bool read_only,
                                            Error **errp)
{
    error_setg(errp, "VMPort support is not compiled in");
    return false;
}

GPtrArray *vmport_runtime_hgfs_list_shares(void)
{
    return g_ptr_array_new_with_free_func(vmport_hgfs_share_snapshot_free);
}

bool vmport_runtime_cp_is_enabled(void)
{
    return g_strcmp0(getenv("VMPORT_COPYPASTE"), "0") != 0;
}

void vmport_runtime_cp_set_enabled(bool enabled)
{
    (void)enabled;
}

void vmport_runtime_set_host_refresh_hz(uint32_t hz)
{
    (void)hz;
}

uint32_t vmport_runtime_get_host_refresh_hz(void)
{
    return 0;
}

uint32_t vmport_runtime_get_effective_vsync_hz(void)
{
    return 0;
}

void vmport_tclo_request_hz_sync(uint32_t width, uint32_t height)
{
    (void)width;
    (void)height;
}

bool vmport_tclo_is_hz_nudge_size(uint32_t width, uint32_t height)
{
    (void)width;
    (void)height;
    return false;
}

void qmp_x_vmport_set_host_refresh_hz(uint32_t hz, Error **errp)
{
    (void)hz;
    error_setg(errp, "VMPort is not available");
}
