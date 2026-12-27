/*
 * In-process VirtIO-FS PCI proxy (modern VirtIO 1.0+ non-transitional)
 *
 * Copyright (c) 2026 Virtual Aero Glass Contributors
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or
 * (at your option) any later version.  See the COPYING file in the
 * top-level directory.
 */

#include "qemu/osdep.h"
#include "hw/core/qdev-properties.h"
#include "hw/virtio/virtio-fs.h"
#include "hw/virtio/virtio-pci.h"
#include "qom/object.h"

struct VirtIOFSPCI {
    VirtIOPCIProxy parent_obj;
    VirtIOFS vdev;
};

typedef struct VirtIOFSPCI VirtIOFSPCI;

#define TYPE_VIRTIO_FS_PCI "virtio-fs-pci-base"

DECLARE_INSTANCE_CHECKER(VirtIOFSPCI, VIRTIO_FS_PCI, TYPE_VIRTIO_FS_PCI)

static const Property virtio_fs_pci_properties[] = {
    DEFINE_PROP_UINT32("vectors", VirtIOPCIProxy, nvectors,
                       DEV_NVECTORS_UNSPECIFIED),
};

static void virtio_fs_pci_realize(VirtIOPCIProxy *vpci_dev, Error **errp)
{
    VirtIOFSPCI *dev = VIRTIO_FS_PCI(vpci_dev);
    DeviceState *vdev = DEVICE(&dev->vdev);

    if (vpci_dev->nvectors == DEV_NVECTORS_UNSPECIFIED) {
        /* 1 config change vector + 1 hiprio VQ + N request VQs */
        vpci_dev->nvectors = dev->vdev.conf.num_request_queues + 2;
    }

    qdev_realize(vdev, BUS(&vpci_dev->bus), errp);
}

static void virtio_fs_pci_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    VirtioPCIClass *k = VIRTIO_PCI_CLASS(klass);
    PCIDeviceClass *pcidev_k = PCI_DEVICE_CLASS(klass);

    k->realize = virtio_fs_pci_realize;
    set_bit(DEVICE_CATEGORY_STORAGE, dc->categories);
    device_class_set_props(dc, virtio_fs_pci_properties);

    pcidev_k->vendor_id = PCI_VENDOR_ID_REDHAT_QUMRANET;
    pcidev_k->device_id = 0; /* Set by virtio-pci from VIRTIO_ID_FS -> 0x105A */
    pcidev_k->revision = 0x01;
    pcidev_k->class_id = PCI_CLASS_STORAGE_OTHER;
}

static void virtio_fs_pci_instance_init(Object *obj)
{
    VirtIOFSPCI *dev = VIRTIO_FS_PCI(obj);

    virtio_instance_init_common(obj, &dev->vdev, sizeof(dev->vdev),
                                TYPE_VIRTIO_FS);
}

static const VirtioPCIDeviceTypeInfo virtio_fs_pci_info = {
    .base_name             = TYPE_VIRTIO_FS_PCI,
    .non_transitional_name = "virtio-fs-pci",
    .instance_size         = sizeof(VirtIOFSPCI),
    .instance_init         = virtio_fs_pci_instance_init,
    .class_init            = virtio_fs_pci_class_init,
};

static void virtio_fs_pci_register(void)
{
    virtio_pci_types_register(&virtio_fs_pci_info);
}

type_init(virtio_fs_pci_register);
