/*
 * VMware HGFS (Host-Guest File System) server over VMPort RPCI ("f ").
 *
 * Compatible with unmodified VMware Tools vmhgfs.sys (Win7 10.3.10+ and
 * Windows 10/11/Server 2022 13.x), exposing configured host directories
 * under \\vmware-host\Shared Folders\<ShareName>.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef HW_I386_VMPORT_HGFS_H
#define HW_I386_VMPORT_HGFS_H

#include "qapi/error.h"

typedef struct VMPortHgfsState VMPortHgfsState;

typedef struct VMPortHgfsShareSnapshot {
    char *name;
    char *host_path;
    bool read_only;
} VMPortHgfsShareSnapshot;

void vmport_hgfs_share_snapshot_free(gpointer data);

/*
 * Initialize HGFS server state and load initial shares from the
 * VMPORT_SHARED_FOLDERS environment variable:
 *   "Name1=/abs/host/dir1;Name2=/abs/host/dir2:ro"
 */
VMPortHgfsState *vmport_hgfs_init(void);

/* Close active sessions/handles on VM reset while keeping configured shares. */
void vmport_hgfs_reset(VMPortHgfsState *hgfs);

/* Release all resources held by the HGFS server. */
void vmport_hgfs_destroy(VMPortHgfsState *hgfs);

/*
 * Handle one binary HGFS RPCI payload (bytes immediately following "f ").
 * Returns a newly g_malloc'd RPCI reply buffer beginning with "1 " followed
 * by the raw HGFS reply packet, with total length written to *reply_len.
 * Returns NULL only on fatal internal allocation/framing failure.
 */
uint8_t *vmport_hgfs_handle_request(VMPortHgfsState *hgfs,
                                    const uint8_t *req,
                                    size_t req_len,
                                    size_t *reply_len);

/* Thread-safe dynamic share management (for QMP / vmrun / UI integration). */
bool vmport_hgfs_add_share(VMPortHgfsState *hgfs,
                           const char *name,
                           const char *host_path,
                           bool read_only,
                           Error **errp);

bool vmport_hgfs_remove_share(VMPortHgfsState *hgfs, const char *name);

bool vmport_hgfs_set_share_readonly(VMPortHgfsState *hgfs,
                                    const char *name,
                                    bool read_only,
                                    Error **errp);

void vmport_hgfs_set_enabled(VMPortHgfsState *hgfs, bool enabled);

bool vmport_hgfs_is_enabled(VMPortHgfsState *hgfs);

size_t vmport_hgfs_share_count(VMPortHgfsState *hgfs);

bool vmport_hgfs_get_share(const VMPortHgfsState *hgfs,
                           size_t index,
                           const char **name_out,
                           const char **path_out,
                           bool *read_only_out);

/* Returns a GPtrArray of VMPortHgfsShareSnapshot* (caller unrefs). */
GPtrArray *vmport_hgfs_list_shares(VMPortHgfsState *hgfs);

/*
 * Global runtime VMware Tools / HGFS controls bridged through VMPort
 * (stubbed for non-i386 targets so target-independent UI code links cleanly).
 */
bool vmport_runtime_available(void);
bool vmport_runtime_hgfs_is_enabled(void);
bool vmport_runtime_hgfs_set_enabled(bool enabled, Error **errp);
bool vmport_runtime_hgfs_add_share(const char *name,
                                   const char *host_path,
                                   bool read_only,
                                   Error **errp);
bool vmport_runtime_hgfs_remove_share(const char *name, Error **errp);
bool vmport_runtime_hgfs_set_share_readonly(const char *name,
                                            bool read_only,
                                            Error **errp);
GPtrArray *vmport_runtime_hgfs_list_shares(void);
bool vmport_runtime_cp_is_enabled(void);
void vmport_runtime_cp_set_enabled(bool enabled);
void vmport_runtime_set_host_refresh_hz(uint32_t hz);
uint32_t vmport_runtime_get_host_refresh_hz(void);
uint32_t vmport_runtime_get_effective_vsync_hz(void);
void vmport_tclo_request_hz_sync(uint32_t width, uint32_t height);
bool vmport_tclo_is_hz_nudge_size(uint32_t width, uint32_t height);

#endif /* HW_I386_VMPORT_HGFS_H */
