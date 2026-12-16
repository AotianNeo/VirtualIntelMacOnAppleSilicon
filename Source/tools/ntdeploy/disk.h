// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

enum { Sector = 512, MiB = 1048576 };
typedef struct {
    uint64_t start, bytes;             // Byte ranges, exclusive end.
    uint8_t guid[16];                  // Windows on-disk byte order.
} Partition;
typedef struct {
    uint64_t bytes;
    bool gpt;
    uint8_t id[16];
    Partition esp, msr, windows; // esp and msr are empty for BIOS.
} Layout;
void fail(const char *fmt, ...) __attribute__((noreturn,format(printf,1,2)));
void check(int ok, const char *what);
void nbd_open(const char *path, uint64_t size);
void nbd_close(void);
int flush_disk(void);
int transfer(Partition p, uint64_t offset, void *data, size_t count, bool writing);
void put(Partition p, uint64_t offset, const void *data, size_t count);
void get(Partition p, uint64_t offset, void *data, size_t count);
void select_partition(Partition p);
void format_ntfs(Partition p, const char *name);
bool firmware_supported(int major,int minor,int arch,const char *mode);
Layout plan(uint64_t bytes, bool gpt, int major);
void write_layout(const Layout *disk, const uint8_t *mbr);
void verify_layout(const Layout *disk);
void verify_ntfs(Partition p);
void install_boot(const Layout *disk, int arch, const char *scratch, const char *bootsect);
