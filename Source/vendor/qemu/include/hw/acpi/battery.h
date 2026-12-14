/*
 * Virtual ACPI Control Method Battery (PNP0C0A) and AC Adapter (ACPI0003)
 * with macOS host power status passthrough.
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#ifndef HW_ACPI_BATTERY_H
#define HW_ACPI_BATTERY_H

#include "hw/isa/isa.h"
#include "hw/acpi/aml-build.h"
#include "qom/object.h"

#define TYPE_ACPI_BATTERY "acpi-battery"
OBJECT_DECLARE_SIMPLE_TYPE(AcpiBatteryState, ACPI_BATTERY)

#define ACPI_BATTERY_DEFAULT_IOBASE     0x0A30
#define ACPI_BATTERY_IO_LEN             0x30

/* 32-bit little-endian I/O register offsets */
#define ACPI_BATTERY_REG_STATUS         0x00
#define ACPI_BATTERY_REG_BST_STATE      0x04
#define ACPI_BATTERY_REG_BST_RATE       0x08
#define ACPI_BATTERY_REG_BST_REMAINING  0x0C
#define ACPI_BATTERY_REG_BST_VOLTAGE    0x10
#define ACPI_BATTERY_REG_BIF_DESIGN_CAP 0x14
#define ACPI_BATTERY_REG_BIF_LAST_FULL  0x18
#define ACPI_BATTERY_REG_BIF_DESIGN_VLT 0x1C
#define ACPI_BATTERY_REG_BIF_WARN_CAP   0x20
#define ACPI_BATTERY_REG_BIF_LOW_CAP    0x24
#define ACPI_BATTERY_REG_EVENTS         0x28

/* ACPI_BATTERY_REG_STATUS bits */
#define ACPI_BATTERY_STAT_AC_ONLINE     (1U << 0)
#define ACPI_BATTERY_STAT_PRESENT       (1U << 1)

/* ACPI _BST state bits (ACPI 6.x Table 10.2) */
#define ACPI_BATTERY_BST_DISCHARGING    (1U << 0)
#define ACPI_BATTERY_BST_CHARGING       (1U << 1)
#define ACPI_BATTERY_BST_CRITICAL       (1U << 2)

/* ACPI_BATTERY_REG_EVENTS read-to-clear notification bits */
#define ACPI_BATTERY_EV_AC_CHANGED      (1U << 0)
#define ACPI_BATTERY_EV_BST_CHANGED     (1U << 1)
#define ACPI_BATTERY_EV_BIF_CHANGED     (1U << 2)

#define ACPI_BATTERY_UNKNOWN_RATE       0xFFFFFFFFU

void acpi_battery_build_aml(AcpiBatteryState *s, Aml *dsdt);

#endif /* HW_ACPI_BATTERY_H */
