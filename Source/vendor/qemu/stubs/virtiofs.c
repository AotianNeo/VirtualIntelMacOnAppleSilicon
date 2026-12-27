/*
 * QMP stubs for in-process VirtIO-FS when CONFIG_VIRTIO_FS is disabled.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qapi/qapi-commands-virtio.h"

#ifdef CONFIG_POSIX
VirtioFSUpdateSharesResult *qmp_virtiofs_update_shares(const char *id,
                                                       VirtioFSShareList *shares,
                                                       Error **errp)
{
    error_setg(errp, "VirtIO-FS is not enabled in this binary");
    return NULL;
}

VirtioFSShareInfoList *qmp_query_virtiofs_shares(const char *id, Error **errp)
{
    error_setg(errp, "VirtIO-FS is not enabled in this binary");
    return NULL;
}

VirtioFSStats *qmp_query_virtiofs_stats(const char *id,
                                        bool has_reset, bool reset,
                                        Error **errp)
{
    error_setg(errp, "VirtIO-FS is not enabled in this binary");
    return NULL;
}
#endif
