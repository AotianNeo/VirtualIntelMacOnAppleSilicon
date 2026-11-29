/* SPDX-License-Identifier: GPL-2.0-or-later */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qapi/qapi-commands-misc-i386.h"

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
