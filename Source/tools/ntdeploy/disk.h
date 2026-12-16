// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <signal.h>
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
typedef struct {
    int index;
    int arch;                          // 0 = x86, 9 = x64
    int major;                         // 5 (Windows 2000/XP/2003)
    int minor;                         // 0, 1, or 2
    int build;                         // e.g. 2195, 2600, 3790
    char arch_dir[64];                 // ISO directory name ("I386" or "AMD64")
    char name[256];
} NT5Image;
void fail(const char *fmt, ...) __attribute__((noreturn,format(printf,1,2)));
void check(int ok, const char *what);
void report_progress(const char *phase, uint64_t completed, uint64_t total);
void report_detail(const char *fmt, ...) __attribute__((format(printf,1,2)));
void nbd_open(const char *path, uint64_t size);
void nbd_close(void);
int flush_disk(void);
int transfer(Partition p, uint64_t offset, void *data, size_t count, bool writing);
void put(Partition p, uint64_t offset, const void *data, size_t count);
void get(Partition p, uint64_t offset, void *data, size_t count);
void select_partition(Partition p);
void format_ntfs(Partition p, const char *name);
void format_ntfs_version(Partition p, const char *name, uint8_t minor_ver);
bool firmware_supported(int major,int minor,int arch,const char *mode);
Layout plan(uint64_t bytes, bool gpt, int major);
void write_layout(const Layout *disk, const uint8_t *mbr);
void verify_layout(const Layout *disk);
void verify_ntfs(Partition p);
void install_boot(const Layout *disk, int arch, const char *scratch, const char *bootsect);
bool nt5_decompress_buffer(const uint8_t *in, size_t in_size, uint8_t **out_data, size_t *out_size);
int nt5_probe_iso(const char *mountpoint, NT5Image out[4]);
uint64_t nt5_estimate_bytes(const char *mountpoint, const NT5Image *img, bool cache_source);
void nt5_deploy_iso(const Layout *disk, const char *mountpoint, const NT5Image *img,
                    const char *scratch_dir, bool cache_source, unsigned cpu_count,
                    const char *oem_driver_dir, char *out_win_dir, size_t out_win_dir_cap,
                    volatile sig_atomic_t *cancelled);
void nt5_verify_disk(const Layout *disk, const NT5Image *img, bool cache_source, const char *win_dir);

typedef struct {
    char win_dir[64];        // e.g. "WINNT" (Win2000) or "WINDOWS" (XP/2003)
    char ansi_cp[16];        // e.g. "1252", "936"
    char ansi_file[32];      // e.g. "c_1252.nls"
    char oem_cp[16];         // e.g. "437"
    char oem_file[32];       // e.g. "c_437.nls"
    char oem_cp2[16];        // optional secondary OEM cp e.g. "850"
    char oem_file2[32];      // e.g. "c_850.nls"
    char mac_cp[16];         // e.g. "10000"
    char mac_file[32];       // e.g. "c_10000.nls"
    char lang_id[16];        // e.g. "0409", "0804"
    char intl_file[32];      // e.g. "l_intl.nls"
    char oem_font[32];       // e.g. "vgaoem.fon"
    char default_layout[16]; // e.g. "00000409"
    char product_type[16];   // "WinNT", "ServerNT", "LanmanNT"
    char product_suites[4][32]; // e.g. "Enterprise", "DataCenter", "Personal", "Blade"
    size_t product_suite_count;
    char setup_pid[32];      // SETUPP.INI [Pid] Pid (e.g. "76487270")
    unsigned cpu_count;      // 1 = UP kernel/HAL, >=2 = MP kernel/HAL
    char oem_driver_dir[1024]; // optional directory containing TXTSETUP.OEM (F6 / $OEM$/TEXTMODE)
} NT5Config;

void nt5_build_hives(const Layout *disk, const char *mountpoint, const NT5Image *img,
                     const char *txtsetup_text, const NT5Config *cfg,
                     const char *scratch_dir,
                     void (*write_ntfs_file)(void *vol, const char *rel, const uint8_t *data, size_t len),
                     void *ntfs_vol, volatile sig_atomic_t *cancelled);
