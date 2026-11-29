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

/* Dynamic share management (for QMP / vmrun integration). */
bool vmport_hgfs_add_share(VMPortHgfsState *hgfs,
                           const char *name,
                           const char *host_path,
                           bool read_only,
                           Error **errp);

bool vmport_hgfs_remove_share(VMPortHgfsState *hgfs, const char *name);

size_t vmport_hgfs_share_count(const VMPortHgfsState *hgfs);

bool vmport_hgfs_get_share(const VMPortHgfsState *hgfs,
                           size_t index,
                           const char **name_out,
                           const char **path_out,
                           bool *read_only_out);

#endif /* HW_I386_VMPORT_HGFS_H */
