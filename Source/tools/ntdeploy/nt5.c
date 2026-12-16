// SPDX-License-Identifier: GPL-3.0-or-later
// Offline Windows NT 5.x (2000/XP/Server 2003, x86 & x64) ISO deployment.
// Performs Stage 1 (Text-Mode Setup) completely offline:
//   1. Expands TXTSETUP.SIF [WinntDirectories] and [SourceDisksFiles*] into \WINDOWS\
//      (including kernel, PAE kernel, ACPI APIC MP HAL, NLS, keyboard & boot drivers,
//      DriverCabName CAB fallback, and [asmcabs] WinSxS assemblies).
//   2. By default leaves Stage 2 installation media on the mounted ISO (\Device\CdRom0,
//      MsDosInitiated="0"), copying only $OEM$\$$ and $OEM$\$1 into the disk; optional
//      --cache-source stages local installation media into \$WIN_NT$.~LS\ for disc-free runs.
//   3. Compiles offline NT5 regf v1.5 registry hives (system, software, default, userdiff)
//      via nt5_hive.c with SystemSetupInProgress=1 and CmdLine="setup -newsetup".
//   4. Writes \WINDOWS\system32\$winnt$.inf, real \NTLDR, \NTDETECT.COM, \boot.ini,
//      and official NT52 NTFS VBR extracted from ISO AUTOFMT.EXE/UNTFS.DLL.
// First boot launches directly into Windows GUI-Mode Stage 2 Setup (T-39).
// Never runs any guest executable during offline deployment.
#include "disk.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <limits.h>
#include <mspack.h>
#include <ntfs-3g/attrib.h>
#include <ntfs-3g/dir.h>
#include <ntfs-3g/unistr.h>
#include <ntfs-3g/volume.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    uint8_t *data;
    size_t size;
} Buffer;

static const size_t kMaxNT5Blob = 64 * MiB;
static const size_t kCopyChunk = 256 * 1024;

// 16-bit x86 EDD LBA MBR chainloader (relocates 0x7C00->0x0600, boots active
// 0x80 partition via INT 13h AH=42h, preserving DL and DS:SI for NT52 VBR).
static const uint8_t kNT5MBRBoot[98] = {
    0xfa, 0x31, 0xc0, 0x8e, 0xd8, 0x8e, 0xc0, 0x8e, 0xd0, 0xbc, 0x00, 0x7c, 0xfb, 0xbe, 0x00, 0x7c,
    0xbf, 0x00, 0x06, 0xb9, 0x00, 0x01, 0xfc, 0xf3, 0xa5, 0xea, 0x1e, 0x06, 0x00, 0x00, 0xbe, 0xbe,
    0x07, 0xb9, 0x04, 0x00, 0x80, 0x3c, 0x80, 0x74, 0x0a, 0x83, 0xc6, 0x10, 0xe2, 0xf6, 0xcd, 0x18,
    0xf4, 0xeb, 0xfd, 0x6a, 0x00, 0x6a, 0x00, 0xff, 0x74, 0x0a, 0xff, 0x74, 0x08, 0x6a, 0x00, 0x68,
    0x00, 0x7c, 0x6a, 0x01, 0x6a, 0x10, 0xb4, 0x42, 0x89, 0xf3, 0x89, 0xe6, 0xcd, 0x13, 0x72, 0xde,
    0x83, 0xc4, 0x10, 0x89, 0xde, 0x81, 0x3e, 0xfe, 0x7d, 0x55, 0xaa, 0x75, 0xd1, 0xea, 0x00, 0x7c,
    0x00, 0x00
};

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

// ---------------- Memory-backed libmspack decompressor ----------------

typedef struct {
    struct mspack_system sys;
    const uint8_t *in_buf;
    size_t in_size;
    uint8_t *out_buf;
    size_t out_size;
    size_t out_cap;
    bool out_overflow;
} MemSys;

typedef struct {
    MemSys *owner;
    bool writing;
    size_t pos;
} MemHandle;

static struct mspack_file *mem_open(struct mspack_system *self, const char *name, int mode)
{
    MemSys *ms = (MemSys *)self;
    if (!name) return NULL;
    if (mode == MSPACK_SYS_OPEN_READ && !strcmp(name, "in")) {
        MemHandle *h = calloc(1, sizeof(*h));
        if (!h) return NULL;
        h->owner = ms;
        h->writing = false;
        return (struct mspack_file *)h;
    }
    if (mode == MSPACK_SYS_OPEN_WRITE && !strcmp(name, "out")) {
        free(ms->out_buf);
        ms->out_buf = NULL;
        ms->out_size = 0;
        ms->out_cap = 0;
        ms->out_overflow = false;
        MemHandle *h = calloc(1, sizeof(*h));
        if (!h) return NULL;
        h->owner = ms;
        h->writing = true;
        return (struct mspack_file *)h;
    }
    return NULL;
}

static void mem_close(struct mspack_file *file) { free(file); }

static int mem_read(struct mspack_file *file, void *buf, int bytes)
{
    MemHandle *h = (MemHandle *)file;
    if (!h || h->writing || bytes < 0) return -1;
    if (h->pos >= h->owner->in_size) return 0;
    size_t avail = h->owner->in_size - h->pos;
    size_t n = (size_t)bytes < avail ? (size_t)bytes : avail;
    memcpy(buf, h->owner->in_buf + h->pos, n);
    h->pos += n;
    return (int)n;
}

static int mem_write(struct mspack_file *file, void *buf, int bytes)
{
    MemHandle *h = (MemHandle *)file;
    if (!h || !h->writing || bytes < 0) return -1;
    if (bytes == 0) return 0;
    MemSys *ms = h->owner;
    size_t need = h->pos + (size_t)bytes;
    if (need > kMaxNT5Blob) {
        ms->out_overflow = true;
        return -1;
    }
    if (need > ms->out_cap) {
        size_t cap = ms->out_cap ? ms->out_cap : 65536;
        while (cap < need) cap = cap > kMaxNT5Blob / 2 ? kMaxNT5Blob : cap * 2;
        uint8_t *grown = realloc(ms->out_buf, cap);
        if (!grown) return -1;
        ms->out_buf = grown;
        ms->out_cap = cap;
    }
    memcpy(ms->out_buf + h->pos, buf, (size_t)bytes);
    h->pos += (size_t)bytes;
    if (h->pos > ms->out_size) ms->out_size = h->pos;
    return bytes;
}

static int mem_seek(struct mspack_file *file, off_t offset, int mode)
{
    MemHandle *h = (MemHandle *)file;
    if (!h) return 1;
    size_t size = h->writing ? h->owner->out_size : h->owner->in_size;
    int64_t base = 0;
    if (mode == MSPACK_SYS_SEEK_START) base = 0;
    else if (mode == MSPACK_SYS_SEEK_CUR) base = (int64_t)h->pos;
    else if (mode == MSPACK_SYS_SEEK_END) base = (int64_t)size;
    else return 1;
    int64_t target = base + (int64_t)offset;
    if (target < 0 || (uint64_t)target > (uint64_t)kMaxNT5Blob) return 1;
    h->pos = (size_t)target;
    return 0;
}

static off_t mem_tell(struct mspack_file *file)
{
    MemHandle *h = (MemHandle *)file;
    return h ? (off_t)h->pos : -1;
}

static void mem_msg(struct mspack_file *file, const char *fmt, ...)
{
    (void)file;
    (void)fmt;
}

static void *mem_alloc(struct mspack_system *self, size_t bytes)
{
    (void)self;
    return malloc(bytes ? bytes : 1);
}

static void mem_free(void *ptr) { free(ptr); }
static void mem_copy(void *src, void *dest, size_t bytes) { memcpy(dest, src, bytes); }

static bool decompress_nt5_buffer(const uint8_t *in, size_t in_size, Buffer *out)
{
    memset(out, 0, sizeof(*out));
    int test = 0;
    MSPACK_SYS_SELFTEST(test);
    check(test == MSPACK_ERR_OK, "libmspack selftest");

    bool is_cab = in_size >= 36 && !memcmp(in, "MSCF\0\0\0\0", 8);
    bool is_szdd = in_size >= 14 &&
        (!memcmp(in, "SZDD\x88\xf0\x27\x33", 8) || !memcmp(in, "SZ  \x88\xf0\x27\x33", 8));
    bool is_kwaj = in_size >= 14 && !memcmp(in, "KWAJ\x88\xf0\x27\xd1", 8);

    if (!is_cab && !is_szdd && !is_kwaj) {
        out->data = malloc(in_size ? in_size : 1);
        check(out->data != NULL, "copy buffer");
        if (in_size) memcpy(out->data, in, in_size);
        out->size = in_size;
        return true;
    }

    MemSys ms = {
        .sys = {
            .open = mem_open, .close = mem_close, .read = mem_read, .write = mem_write,
            .seek = mem_seek, .tell = mem_tell, .message = mem_msg,
            .alloc = mem_alloc, .free = mem_free, .copy = mem_copy, .null_ptr = NULL
        },
        .in_buf = in,
        .in_size = in_size
    };

    int err = MSPACK_ERR_DATAFORMAT;
    if (is_cab) {
        struct mscab_decompressor *d = mspack_create_cab_decompressor(&ms.sys);
        if (!d) return false;
        struct mscabd_cabinet *cab = d->open(d, "in");
        if (cab && cab->files) {
            err = d->extract(d, cab->files, "out");
            d->close(d, cab);
        }
        mspack_destroy_cab_decompressor(d);
    } else if (is_szdd) {
        struct msszdd_decompressor *d = mspack_create_szdd_decompressor(&ms.sys);
        if (!d) return false;
        err = d->decompress(d, "in", "out");
        mspack_destroy_szdd_decompressor(d);
    } else if (is_kwaj) {
        struct mskwaj_decompressor *d = mspack_create_kwaj_decompressor(&ms.sys);
        if (!d) return false;
        err = d->decompress(d, "in", "out");
        mspack_destroy_kwaj_decompressor(d);
    }

    if (err != MSPACK_ERR_OK || ms.out_overflow || !ms.out_buf) {
        free(ms.out_buf);
        return false;
    }
    out->data = ms.out_buf;
    out->size = ms.out_size;
    return true;
}

// Hybrid libmspack system: reads multi-file CAB (driver.cab / sp2.cab / sp3.cab)
// directly from host fd/FILE* and writes extracted member into a memory buffer.
typedef struct {
    struct mspack_system sys;
    const char *cab_path;
    uint8_t *out_buf;
    size_t out_size;
    size_t out_cap;
    bool out_overflow;
} HostCabSys;

typedef struct {
    HostCabSys *owner;
    bool writing;
    FILE *fp;
    size_t pos;
} HostCabHandle;

static struct mspack_file *hcab_open(struct mspack_system *self, const char *name, int mode)
{
    HostCabSys *hs = (HostCabSys *)self;
    if (!name) return NULL;
    if (mode == MSPACK_SYS_OPEN_READ) {
        FILE *fp = fopen(name, "rb");
        if (!fp) return NULL;
        HostCabHandle *h = calloc(1, sizeof(*h));
        if (!h) { fclose(fp); return NULL; }
        h->owner = hs;
        h->fp = fp;
        return (struct mspack_file *)h;
    }
    if (mode == MSPACK_SYS_OPEN_WRITE && !strcmp(name, "@mem")) {
        free(hs->out_buf);
        hs->out_buf = NULL;
        hs->out_size = 0;
        hs->out_cap = 0;
        hs->out_overflow = false;
        HostCabHandle *h = calloc(1, sizeof(*h));
        if (!h) return NULL;
        h->owner = hs;
        h->writing = true;
        return (struct mspack_file *)h;
    }
    return NULL;
}

static void hcab_close(struct mspack_file *file)
{
    HostCabHandle *h = (HostCabHandle *)file;
    if (!h) return;
    if (h->fp) fclose(h->fp);
    free(h);
}

static int hcab_read(struct mspack_file *file, void *buf, int bytes)
{
    HostCabHandle *h = (HostCabHandle *)file;
    if (!h || h->writing || !h->fp || bytes < 0) return -1;
    size_t n = fread(buf, 1, (size_t)bytes, h->fp);
    return (n == 0 && ferror(h->fp)) ? -1 : (int)n;
}

static int hcab_write(struct mspack_file *file, void *buf, int bytes)
{
    HostCabHandle *h = (HostCabHandle *)file;
    if (!h || !h->writing || bytes < 0) return -1;
    if (bytes == 0) return 0;
    HostCabSys *hs = h->owner;
    size_t need = h->pos + (size_t)bytes;
    if (need > kMaxNT5Blob) {
        hs->out_overflow = true;
        return -1;
    }
    if (need > hs->out_cap) {
        size_t cap = hs->out_cap ? hs->out_cap : 65536;
        while (cap < need) cap = cap > kMaxNT5Blob / 2 ? kMaxNT5Blob : cap * 2;
        uint8_t *grown = realloc(hs->out_buf, cap);
        if (!grown) return -1;
        hs->out_buf = grown;
        hs->out_cap = cap;
    }
    memcpy(hs->out_buf + h->pos, buf, (size_t)bytes);
    h->pos += (size_t)bytes;
    if (h->pos > hs->out_size) hs->out_size = h->pos;
    return bytes;
}

static int hcab_seek(struct mspack_file *file, off_t offset, int mode)
{
    HostCabHandle *h = (HostCabHandle *)file;
    if (!h) return 1;
    if (!h->writing) {
        int wh = SEEK_SET;
        if (mode == MSPACK_SYS_SEEK_CUR) wh = SEEK_CUR;
        else if (mode == MSPACK_SYS_SEEK_END) wh = SEEK_END;
        return fseeko(h->fp, offset, wh) == 0 ? 0 : 1;
    }
    int64_t base = 0;
    if (mode == MSPACK_SYS_SEEK_CUR) base = (int64_t)h->pos;
    else if (mode == MSPACK_SYS_SEEK_END) base = (int64_t)h->owner->out_size;
    int64_t target = base + (int64_t)offset;
    if (target < 0 || (uint64_t)target > (uint64_t)kMaxNT5Blob) return 1;
    h->pos = (size_t)target;
    return 0;
}

static off_t hcab_tell(struct mspack_file *file)
{
    HostCabHandle *h = (HostCabHandle *)file;
    if (!h) return -1;
    return h->writing ? (off_t)h->pos : ftello(h->fp);
}

// ---------------- Safe case-insensitive ISO file & directory cache ----------------

static bool is_regular_file(const char *path)
{
    struct stat st;
    return !lstat(path, &st) && S_ISREG(st.st_mode);
}

static bool is_directory(const char *path)
{
    struct stat st;
    return !lstat(path, &st) && S_ISDIR(st.st_mode);
}

static bool inside_root(const char *root, const char *candidate, char *resolved, size_t cap)
{
    char real_root[PATH_MAX], real_cand[PATH_MAX];
    if (!realpath(root, real_root) || !realpath(candidate, real_cand)) return false;
    size_t rlen = strlen(real_root);
    if (strncmp(real_cand, real_root, rlen) != 0) return false;
    if (real_cand[rlen] != '\0' && real_cand[rlen] != '/') return false;
    return strlcpy(resolved, real_cand, cap) < cap;
}

static bool iso_resolve_ci(const char *mountpoint, const char *rel, char *out, size_t out_cap)
{
    char cur[PATH_MAX];
    if (strlcpy(cur, mountpoint, sizeof(cur)) >= sizeof(cur)) return false;
    char copy[PATH_MAX];
    if (strlcpy(copy, rel, sizeof(copy)) >= sizeof(copy)) return false;
    for (char *p = copy; *p; p++) if (*p == '\\') *p = '/';

    char *cursor = copy;
    while (*cursor) {
        while (*cursor == '/') cursor++;
        if (!*cursor) break;
        char *slash = strchr(cursor, '/');
        if (slash) *slash = '\0';
        if (!strcmp(cursor, ".") || !strcmp(cursor, "..")) return false;

        DIR *d = opendir(cur);
        if (!d) return false;
        char matched[NAME_MAX + 1] = {0};
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
            if (!strcasecmp(ent->d_name, cursor)) {
                strlcpy(matched, ent->d_name, sizeof(matched));
                break;
            }
        }
        closedir(d);
        if (!matched[0]) return false;

        size_t len = strlen(cur);
        if (len + 1 + strlen(matched) >= sizeof(cur)) return false;
        cur[len] = '/';
        strlcpy(cur + len + 1, matched, sizeof(cur) - len - 1);
        if (!slash) break;
        cursor = slash + 1;
    }
    return inside_root(mountpoint, cur, out, out_cap);
}

// Sorted per-directory filename cache so 4,000+ TXTSETUP.SIF lookups run in O(log N).
typedef struct {
    char *dir_rel;
    char *dir_abs;
    char **names;
    size_t count;
} CachedIsoDir;

typedef struct {
    const char *mountpoint;
    CachedIsoDir *dirs;
    size_t count, cap;
} IsoDirCache;

static int cmp_str_ci(const void *a, const void *b)
{
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcasecmp(sa, sb);
}

static void iso_cache_free(IsoDirCache *c)
{
    for (size_t i = 0; i < c->count; i++) {
        free(c->dirs[i].dir_rel);
        free(c->dirs[i].dir_abs);
        for (size_t j = 0; j < c->dirs[i].count; j++) free(c->dirs[i].names[j]);
        free(c->dirs[i].names);
    }
    free(c->dirs);
    memset(c, 0, sizeof(*c));
}

static CachedIsoDir *iso_cache_get_dir(IsoDirCache *c, const char *dir_rel)
{
    const char *norm = dir_rel ? dir_rel : "";
    while (*norm == '/' || *norm == '\\') norm++;
    for (size_t i = 0; i < c->count; i++) {
        if (!strcasecmp(c->dirs[i].dir_rel, norm)) return &c->dirs[i];
    }
    if (c->count == c->cap) {
        c->cap = c->cap ? c->cap * 2 : 16;
        c->dirs = realloc(c->dirs, c->cap * sizeof(*c->dirs));
        check(c->dirs != NULL, "IsoDirCache");
    }
    CachedIsoDir *cd = &c->dirs[c->count++];
    memset(cd, 0, sizeof(*cd));
    cd->dir_rel = strdup(norm);
    check(cd->dir_rel != NULL, "IsoDirCache rel");

    char abs[PATH_MAX];
    if (iso_resolve_ci(c->mountpoint, norm, abs, sizeof(abs)) && is_directory(abs)) {
        cd->dir_abs = strdup(abs);
        check(cd->dir_abs != NULL, "IsoDirCache abs");
        DIR *d = opendir(abs);
        if (d) {
            size_t cap = 128;
            cd->names = malloc(cap * sizeof(char *));
            check(cd->names != NULL, "IsoDirCache names");
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
                if (cd->count == cap) {
                    cap *= 2;
                    cd->names = realloc(cd->names, cap * sizeof(char *));
                    check(cd->names != NULL, "IsoDirCache names realloc");
                }
                cd->names[cd->count] = strdup(ent->d_name);
                check(cd->names[cd->count] != NULL, "IsoDirCache name");
                cd->count++;
            }
            closedir(d);
            if (cd->count > 1) qsort(cd->names, cd->count, sizeof(char *), cmp_str_ci);
        }
    }
    return cd;
}

static const char *iso_dir_find_name(const CachedIsoDir *cd, const char *name)
{
    if (!cd || !cd->dir_abs || cd->count == 0) return NULL;
    const char *key = name;
    char **hit = bsearch(&key, cd->names, cd->count, sizeof(char *), cmp_str_ci);
    return hit ? *hit : NULL;
}

static bool iso_cache_resolve_file(IsoDirCache *c, const char *dir_rel, const char *name,
                                   char *out_host, size_t out_cap, bool *out_compressed)
{
    CachedIsoDir *cd = iso_cache_get_dir(c, dir_rel);
    if (!cd || !cd->dir_abs) return false;
    const char *hit = iso_dir_find_name(cd, name);
    bool comp = false;
    if (!hit) {
        size_t len = strlen(name);
        if (len >= 2 && name[len - 1] != '_') {
            char alt[NAME_MAX + 1];
            if (len < sizeof(alt)) {
                memcpy(alt, name, len + 1);
                alt[len - 1] = '_';
                hit = iso_dir_find_name(cd, alt);
                if (hit) comp = true;
            }
        }
    }
    if (!hit) return false;
    if (snprintf(out_host, out_cap, "%s/%s", cd->dir_abs, hit) >= (int)out_cap) return false;
    if (!is_regular_file(out_host)) return false;
    if (out_compressed) *out_compressed = comp;
    return true;
}

static bool iso_resolve_file_or_compressed(const char *mountpoint, const char *dir_rel,
                                           const char *name, char *out, size_t out_cap,
                                           bool *out_compressed)
{
    char rel[PATH_MAX];
    if (dir_rel && *dir_rel) {
        if (snprintf(rel, sizeof(rel), "%s/%s", dir_rel, name) >= (int)sizeof(rel)) return false;
    } else {
        if (strlcpy(rel, name, sizeof(rel)) >= sizeof(rel)) return false;
    }
    if (iso_resolve_ci(mountpoint, rel, out, out_cap) && is_regular_file(out)) {
        if (out_compressed) *out_compressed = false;
        return true;
    }
    size_t len = strlen(rel);
    if (len >= 2 && rel[len - 1] != '/' && rel[len - 1] != '_') {
        rel[len - 1] = '_';
        if (iso_resolve_ci(mountpoint, rel, out, out_cap) && is_regular_file(out)) {
            if (out_compressed) *out_compressed = true;
            return true;
        }
    }
    return false;
}

static Buffer read_host_file(const char *path, size_t max_bytes)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    check(fd >= 0, path);
    struct stat st;
    check(!fstat(fd, &st) && S_ISREG(st.st_mode), path);
    check(st.st_size >= 0 && (uint64_t)st.st_size <= max_bytes, path);
    Buffer b = {.data = malloc(st.st_size ? (size_t)st.st_size : 1), .size = (size_t)st.st_size};
    check(b.data != NULL, "read buffer");
    size_t off = 0;
    while (off < b.size) {
        ssize_t n = read(fd, b.data + off, b.size - off);
        if (n < 0 && errno == EINTR) continue;
        check(n > 0, path);
        off += (size_t)n;
    }
    close(fd);
    return b;
}

static char *read_text_file(const char *path)
{
    Buffer b = read_host_file(path, 16 * MiB);
    char *text = NULL;
    if (b.size >= 2 && b.data[0] == 0xFF && b.data[1] == 0xFE) {
        size_t chars = (b.size - 2) / 2;
        text = malloc(chars + 1);
        check(text != NULL, "text buffer");
        for (size_t i = 0; i < chars; i++) {
            uint16_t w = OSReadLittleInt16(b.data, 2 + i * 2);
            text[i] = (w < 128 && w != 0) ? (char)w : (w == 0 ? ' ' : '?');
        }
        text[chars] = '\0';
    } else {
        size_t start = (b.size >= 3 && b.data[0] == 0xEF && b.data[1] == 0xBB && b.data[2] == 0xBF) ? 3 : 0;
        size_t len = b.size - start;
        text = malloc(len + 1);
        check(text != NULL, "text buffer");
        if (len) memcpy(text, b.data + start, len);
        text[len] = '\0';
        for (size_t i = 0; i < len; i++) if (!text[i]) text[i] = ' ';
    }
    free(b.data);
    return text;
}

// ---------------- INF / SIF parsing helpers ----------------

static char *trim_inplace(char *s)
{
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    return s;
}

static void strip_comment(char *s)
{
    bool quoted = false;
    for (char *p = s; *p; p++) {
        if (*p == '"') quoted = !quoted;
        else if (*p == ';' && !quoted) { *p = '\0'; break; }
    }
}

static char *unquote_inplace(char *s)
{
    s = trim_inplace(s);
    size_t n = strlen(s);
    if (n >= 2 && s[0] == '"' && s[n - 1] == '"') {
        memmove(s, s + 1, n - 2);
        s[n - 2] = '\0';
    }
    return s;
}

static bool inf_get_value(const char *text, const char *section, const char *key,
                          char *out, size_t out_cap)
{
    bool in_section = false;
    const char *p = text;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[1024];
        if (len >= sizeof(line)) len = sizeof(line) - 1;
        memcpy(line, p, len);
        line[len] = '\0';
        p = nl ? nl + 1 : p + strlen(p);

        strip_comment(line);
        char *s = trim_inplace(line);
        if (!*s) continue;
        if (s[0] == '[') {
            char *rb = strchr(s, ']');
            if (rb) {
                *rb = '\0';
                in_section = !strcasecmp(trim_inplace(s + 1), section);
            }
            continue;
        }
        if (!in_section) continue;
        char *eq = strchr(s, '=');
        if (!eq) continue;
        *eq = '\0';
        if (!strcasecmp(trim_inplace(s), key)) {
            char *v = unquote_inplace(eq + 1);
            strlcpy(out, v, out_cap);
            return true;
        }
    }
    return false;
}

// Split CSV fields preserving empty slots (important for TXTSETUP.SIF 1,,,,,,,21,0,0,name!).
static int split_csv_preserve_empty(char *line, char *fields[], int max_fields)
{
    int count = 0;
    char *p = line;
    while (count < max_fields) {
        char *start = p;
        bool quoted = false;
        while (*p && (quoted || *p != ',')) {
            if (*p == '"') quoted = !quoted;
            p++;
        }
        bool has_more = (*p == ',');
        *p = '\0';
        fields[count++] = unquote_inplace(start);
        if (!has_more) break;
        p++;
    }
    return count;
}

// ---------------- NT5 ISO detection (--list & metadata) ----------------

static int detect_service_pack(const char *mountpoint, const char *dosnet_text)
{
    char sp[64] = {0};
    if (inf_get_value(dosnet_text, "Miscellaneous", "ServicePack", sp, sizeof(sp)) && sp[0]) {
        int n = atoi(sp);
        if (n > 0 && n <= 9) return n;
    }
    DIR *d = opendir(mountpoint);
    if (!d) return 0;
    int best = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        const char *name = ent->d_name;
        if (!strncasecmp(name, "cdromsp", 7) && isdigit((unsigned char)name[7])) {
            int n = name[7] - '0';
            if (n > best) best = n;
        } else if (!strncasecmp(name, "win51", 5)) {
            const char *dot = strrchr(name, '.');
            if (dot && !strncasecmp(dot, ".sp", 3) && isdigit((unsigned char)dot[3])) {
                int n = dot[3] - '0';
                if (n > best) best = n;
            }
        }
    }
    closedir(d);
    return best;
}

static void probe_nt5_arch(const char *mountpoint, const char *cand_dir, int arch,
                           NT5Image *out, int *count)
{
    char dir_path[PATH_MAX], txt_path[PATH_MAX], dos_path[PATH_MAX];
    if (!iso_resolve_ci(mountpoint, cand_dir, dir_path, sizeof(dir_path)) || !is_directory(dir_path))
        return;
    char rel_txt[128], rel_dos[128];
    snprintf(rel_txt, sizeof(rel_txt), "%s/TXTSETUP.SIF", cand_dir);
    snprintf(rel_dos, sizeof(rel_dos), "%s/DOSNET.INF", cand_dir);
    if (!iso_resolve_ci(mountpoint, rel_txt, txt_path, sizeof(txt_path)) || !is_regular_file(txt_path))
        return;
    if (!iso_resolve_ci(mountpoint, rel_dos, dos_path, sizeof(dos_path)) || !is_regular_file(dos_path))
        return;

    NT5Image img;
    memset(&img, 0, sizeof(img));
    img.index = *count + 1;
    img.arch = arch;
    img.major = 5;
    img.minor = arch ? 2 : 1;
    img.build = arch ? 3790 : 2600;
    const char *base = strrchr(dir_path, '/');
    strlcpy(img.arch_dir, base ? base + 1 : cand_dir, sizeof(img.arch_dir));

    char *dos_text = read_text_file(dos_path);
    char *txt_text = read_text_file(txt_path);

    char ver[128] = {0};
    if (!inf_get_value(dos_text, "Version", "DriverVer", ver, sizeof(ver)))
        inf_get_value(txt_text, "Version", "DriverVer", ver, sizeof(ver));
    char *comma = strchr(ver, ',');
    const char *vstr = comma ? comma + 1 : ver;
    int maj = 0, min = 0, bld = 0;
    if (sscanf(vstr, "%d.%d.%d", &maj, &min, &bld) == 3 && maj == 5 && min >= 0 && min <= 2) {
        img.major = maj;
        img.minor = min;
        img.build = bld;
    }

    char prod[192] = {0};
    char prod_path[PATH_MAX], rel_prod[128];
    snprintf(rel_prod, sizeof(rel_prod), "%s/PRODSPEC.INI", img.arch_dir);
    if (iso_resolve_ci(mountpoint, rel_prod, prod_path, sizeof(prod_path)) && is_regular_file(prod_path)) {
        char *ps = read_text_file(prod_path);
        inf_get_value(ps, "Product Specification", "Product", prod, sizeof(prod));
        free(ps);
    }
    if (!prod[0]) {
        static const char *keys[] = {"productname", "wks_id", "srv_id", "wkscd", "cdname"};
        for (size_t i = 0; i < sizeof(keys) / sizeof(*keys); i++) {
            if (inf_get_value(txt_text, "Strings", keys[i], prod, sizeof(prod)) && prod[0]) break;
        }
    }
    if (!prod[0]) strlcpy(prod, arch ? "Windows XP / Server 2003 x64" : "Windows XP / Server 2003", sizeof(prod));

    int sp = detect_service_pack(mountpoint, dos_text);
    char sp_tag[16] = {0};
    if (sp > 0) snprintf(sp_tag, sizeof(sp_tag), "SP%d", sp);
    if (sp > 0 && !strcasestr(prod, sp_tag) && !strcasestr(prod, "Service Pack")) {
        strlcat(prod, " ", sizeof(prod));
        strlcat(prod, sp_tag, sizeof(prod));
    }

    char setupp_path[PATH_MAX], rel_setupp[128];
    snprintf(rel_setupp, sizeof(rel_setupp), "%s/SETUPP.INI", img.arch_dir);
    if (iso_resolve_ci(mountpoint, rel_setupp, setupp_path, sizeof(setupp_path)) && is_regular_file(setupp_path)) {
        char *sp_text = read_text_file(setupp_path);
        char pid[64] = {0};
        if (inf_get_value(sp_text, "Pid", "Pid", pid, sizeof(pid)) && strlen(pid) >= 3) {
            const char *tail = pid + strlen(pid) - 3;
            if (!strcasecmp(tail, "270")) strlcat(prod, " (Volume License)", sizeof(prod));
            else if (!strcasecmp(tail, "OEM")) strlcat(prod, " (OEM)", sizeof(prod));
            else strlcat(prod, " (Retail)", sizeof(prod));
        }
        free(sp_text);
    }

    strlcpy(img.name, prod, sizeof(img.name));
    free(dos_text);
    free(txt_text);
    out[(*count)++] = img;
}

int nt5_probe_iso(const char *mountpoint, NT5Image out[4])
{
    int count = 0;
    probe_nt5_arch(mountpoint, "AMD64", 9, out, &count);
    probe_nt5_arch(mountpoint, "I386", 0, out, &count);
    return count;
}

// ---------------- NTFS-3G streaming writers ----------------

static ntfs_inode *ntfs_ensure_dir(ntfs_volume *v, const char *rel_dir)
{
    ntfs_inode *dir = ntfs_inode_open(v, FILE_root);
    check(dir != NULL, "open NTFS root");
    if (!rel_dir || !*rel_dir) return dir;

    char copy[PATH_MAX];
    check(strlcpy(copy, rel_dir, sizeof(copy)) < sizeof(copy), "NTFS dir path");
    for (char *p = copy; *p; p++) if (*p == '\\') *p = '/';

    char *rest = copy;
    char *comp;
    while ((comp = strsep(&rest, "/")) != NULL) {
        if (!*comp) continue;
        check(strcmp(comp, ".") && strcmp(comp, "..") && !strchr(comp, ':'), rel_dir);
        ntfs_inode *child = ntfs_pathname_to_inode(v, dir, comp);
        if (!child) {
            ntfschar *ucs = NULL;
            int ulen = ntfs_mbstoucs(comp, &ucs);
            check(ulen > 0 && ulen <= 255, rel_dir);
            child = ntfs_create(dir, 0, ucs, (u8)ulen, S_IFDIR);
            free(ucs);
            check(child != NULL, rel_dir);
        } else {
            check((child->mrec->flags & MFT_RECORD_IS_DIRECTORY) != 0, rel_dir);
        }
        check(!ntfs_inode_close(dir), rel_dir);
        dir = child;
    }
    return dir;
}

static ntfs_inode *ntfs_open_or_create_file(ntfs_volume *v, ntfs_inode *dir, const char *name)
{
    check(name && *name && strcmp(name, ".") && strcmp(name, "..") && !strpbrk(name, "/\\:"), name);
    ntfs_inode *node = ntfs_pathname_to_inode(v, dir, name);
    if (node) {
        check((node->mrec->flags & MFT_RECORD_IS_DIRECTORY) == 0, name);
        ntfs_attr *a = ntfs_attr_open(node, AT_DATA, AT_UNNAMED, 0);
        check(a != NULL, name);
        if (a->data_size > 0) check(!ntfs_attr_truncate(a, 0), name);
        ntfs_attr_close(a);
        return node;
    }
    ntfschar *ucs = NULL;
    int ulen = ntfs_mbstoucs(name, &ucs);
    check(ulen > 0 && ulen <= 255, name);
    node = ntfs_create(dir, 0, ucs, (u8)ulen, S_IFREG);
    free(ucs);
    check(node != NULL, name);
    return node;
}

static void ntfs_write_buffer(ntfs_volume *v, const char *rel_path, const uint8_t *data, size_t size)
{
    char copy[PATH_MAX];
    check(strlcpy(copy, rel_path, sizeof(copy)) < sizeof(copy), "NTFS file path");
    for (char *p = copy; *p; p++) if (*p == '\\') *p = '/';
    char *p = copy;
    while (*p == '/') p++;
    char *slash = strrchr(p, '/');
    const char *leaf = slash ? slash + 1 : p;
    if (slash) *slash = '\0';
    ntfs_inode *dir = ntfs_ensure_dir(v, slash ? p : "");
    ntfs_inode *node = ntfs_open_or_create_file(v, dir, leaf);

    if (size > 0) {
        ntfs_attr *a = ntfs_attr_open(node, AT_DATA, AT_UNNAMED, 0);
        check(a != NULL, rel_path);
        size_t off = 0;
        while (off < size) {
            size_t n = size - off;
            if (n > kCopyChunk) n = kCopyChunk;
            s64 w = ntfs_attr_pwrite(a, (s64)off, (s64)n, data + off);
            check(w == (s64)n, rel_path);
            off += n;
        }
        ntfs_attr_close(a);
    }
    check(!ntfs_inode_close_in_dir(node, dir), rel_path);
    check(!ntfs_inode_close(dir), rel_path);
}

static void ntfs_write_buffer_cb(void *vol, const char *rel, const uint8_t *data, size_t len)
{
    ntfs_write_buffer((ntfs_volume *)vol, rel, data, len);
}

static bool ntfs_file_exists(ntfs_volume *v, const char *rel_path)
{
    char norm[PATH_MAX];
    if (snprintf(norm, sizeof(norm), "/%s", rel_path[0] == '/' ? rel_path + 1 : rel_path) >= (int)sizeof(norm))
        return false;
    for (char *p = norm; *p; p++) if (*p == '\\') *p = '/';
    ntfs_inode *ni = ntfs_pathname_to_inode(v, NULL, norm);
    if (!ni) return false;
    bool ok = (ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) == 0;
    ntfs_inode_close(ni);
    return ok;
}

typedef struct {
    uint64_t total_bytes;
    uint64_t done_bytes;
    int last_pct;
    uint64_t last_detail_ms;
    volatile sig_atomic_t *cancelled;
    uint8_t *io_buf;
} CopyCtx;

static void copy_ctx_advance(CopyCtx *ctx, uint64_t delta, const char *detail_tag, const char *detail_path)
{
    if (!ctx) return;
    if (ctx->total_bytes) {
        ctx->done_bytes += delta;
        if (ctx->done_bytes > ctx->total_bytes) ctx->done_bytes = ctx->total_bytes;
        int pct = (int)(100.0 * (double)ctx->done_bytes / (double)ctx->total_bytes);
        if (pct > ctx->last_pct) {
            if (ctx->last_pct < 0 || pct / 5 != ctx->last_pct / 5)
                fprintf(stderr, "NTFS %d%%\n", pct);
            ctx->last_pct = pct;
            report_progress("extract", ctx->done_bytes, ctx->total_bytes);
        }
    }
    if (detail_tag && detail_path) {
        uint64_t now = monotonic_ms();
        if (now - ctx->last_detail_ms >= 65) {
            ctx->last_detail_ms = now;
            report_detail("%s %s", detail_tag, detail_path);
        }
    }
}

static void stream_host_file_to_ntfs(ntfs_volume *v, const char *host_path,
                                     const char *ntfs_rel, CopyCtx *ctx, const char *tag)
{
    if (ctx && ctx->cancelled && *ctx->cancelled) fail("cancelled");
    char copy[PATH_MAX];
    check(strlcpy(copy, ntfs_rel, sizeof(copy)) < sizeof(copy), "NTFS file path");
    for (char *p = copy; *p; p++) if (*p == '\\') *p = '/';
    char *p = copy;
    while (*p == '/') p++;
    char *slash = strrchr(p, '/');
    const char *leaf = slash ? slash + 1 : p;
    if (slash) *slash = '\0';

    int fd = open(host_path, O_RDONLY | O_NOFOLLOW);
    check(fd >= 0, host_path);
    struct stat st;
    check(!fstat(fd, &st) && S_ISREG(st.st_mode), host_path);

    ntfs_inode *dir = ntfs_ensure_dir(v, slash ? p : "");
    ntfs_inode *node = ntfs_open_or_create_file(v, dir, leaf);
    if (st.st_size > 0) {
        ntfs_attr *a = ntfs_attr_open(node, AT_DATA, AT_UNNAMED, 0);
        check(a != NULL, ntfs_rel);
        uint8_t stack_buf[65536];
        uint8_t *buf = (ctx && ctx->io_buf) ? ctx->io_buf : stack_buf;
        size_t buf_cap = (ctx && ctx->io_buf) ? kCopyChunk : sizeof(stack_buf);
        s64 off = 0;
        while (off < st.st_size) {
            if (ctx && ctx->cancelled && *ctx->cancelled) {
                ntfs_attr_close(a);
                ntfs_inode_close_in_dir(node, dir);
                ntfs_inode_close(dir);
                close(fd);
                fail("cancelled");
            }
            ssize_t r = read(fd, buf, buf_cap);
            if (r < 0 && errno == EINTR) continue;
            check(r > 0, host_path);
            s64 w = ntfs_attr_pwrite(a, off, r, buf);
            check(w == r, ntfs_rel);
            off += r;
            copy_ctx_advance(ctx, (uint64_t)r, tag, ntfs_rel);
        }
        ntfs_attr_close(a);
    }
    close(fd);
    check(!ntfs_inode_close_in_dir(node, dir), ntfs_rel);
    check(!ntfs_inode_close(dir), ntfs_rel);
}

static void expand_or_copy_to_ntfs(ntfs_volume *v, const char *host_path, const char *ntfs_rel,
                                   bool is_compressed, CopyCtx *ctx, const char *tag)
{
    if (!is_compressed) {
        stream_host_file_to_ntfs(v, host_path, ntfs_rel, ctx, tag);
        return;
    }
    Buffer raw = read_host_file(host_path, kMaxNT5Blob);
    Buffer out = {0};
    if (decompress_nt5_buffer(raw.data, raw.size, &out)) {
        ntfs_write_buffer(v, ntfs_rel, out.data, out.size);
        free(out.data);
    } else {
        // Fallback: write raw if a trailing-'_' file wasn't actually compressed.
        ntfs_write_buffer(v, ntfs_rel, raw.data, raw.size);
    }
    copy_ctx_advance(ctx, raw.size, tag, ntfs_rel);
    free(raw.data);
}

static uint64_t sum_tree_bytes(const char *host_dir, int depth)
{
    check(depth < 32, "ISO directory depth");
    DIR *d = opendir(host_dir);
    if (!d) return 0;
    uint64_t sum = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
        char child[PATH_MAX];
        if (snprintf(child, sizeof(child), "%s/%s", host_dir, ent->d_name) >= (int)sizeof(child))
            fail("ISO path too long");
        struct stat st;
        if (lstat(child, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) sum += sum_tree_bytes(child, depth + 1);
        else if (S_ISREG(st.st_mode)) sum += (uint64_t)st.st_size;
    }
    closedir(d);
    return sum;
}

static void copy_host_file_to_dir(ntfs_volume *v, ntfs_inode *dir_ni, const char *host_path,
                                  const char *name, const char *ntfs_rel_display, CopyCtx *ctx)
{
    if (ctx && ctx->cancelled && *ctx->cancelled) fail("cancelled");
    int fd = open(host_path, O_RDONLY | O_NOFOLLOW);
    check(fd >= 0, host_path);
    struct stat st;
    check(!fstat(fd, &st) && S_ISREG(st.st_mode), host_path);

    ntfs_inode *node = ntfs_open_or_create_file(v, dir_ni, name);
    if (st.st_size > 0) {
        ntfs_attr *a = ntfs_attr_open(node, AT_DATA, AT_UNNAMED, 0);
        check(a != NULL, name);
        uint8_t stack_buf[65536];
        uint8_t *buf = (ctx && ctx->io_buf) ? ctx->io_buf : stack_buf;
        size_t buf_cap = (ctx && ctx->io_buf) ? kCopyChunk : sizeof(stack_buf);
        s64 off = 0;
        while (off < st.st_size) {
            if (ctx && ctx->cancelled && *ctx->cancelled) {
                ntfs_attr_close(a);
                ntfs_inode_close_in_dir(node, dir_ni);
                close(fd);
                fail("cancelled");
            }
            ssize_t r = read(fd, buf, buf_cap);
            if (r < 0 && errno == EINTR) continue;
            check(r > 0, host_path);
            s64 w = ntfs_attr_pwrite(a, off, r, buf);
            check(w == r, name);
            off += r;
            copy_ctx_advance(ctx, (uint64_t)r, "Staging", ntfs_rel_display);
        }
        ntfs_attr_close(a);
    }
    close(fd);
    check(!ntfs_inode_close_in_dir(node, dir_ni), name);
}

static void copy_tree_to_ntfs(ntfs_volume *v, const char *host_dir, const char *ntfs_rel,
                              CopyCtx *ctx, int depth)
{
    check(depth < 32, "ISO directory depth");
    if (ctx && ctx->cancelled && *ctx->cancelled) fail("cancelled");

    char **subdirs = NULL;
    size_t subdir_count = 0, subdir_cap = 0;

    ntfs_inode *dir_ni = ntfs_ensure_dir(v, ntfs_rel);
    DIR *d = opendir(host_dir);
    check(d != NULL, host_dir);
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
        if (strpbrk(ent->d_name, "/\\:")) continue;
        char child_host[PATH_MAX];
        check(snprintf(child_host, sizeof(child_host), "%s/%s", host_dir, ent->d_name) < (int)sizeof(child_host),
              "ISO child path");
        struct stat st;
        if (lstat(child_host, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (subdir_count == subdir_cap) {
                subdir_cap = subdir_cap ? subdir_cap * 2 : 16;
                subdirs = realloc(subdirs, subdir_cap * sizeof(*subdirs));
                check(subdirs != NULL, "subdir list");
            }
            subdirs[subdir_count] = strdup(ent->d_name);
            check(subdirs[subdir_count] != NULL, "subdir name");
            subdir_count++;
        } else if (S_ISREG(st.st_mode)) {
            char disp[PATH_MAX];
            if (*ntfs_rel) snprintf(disp, sizeof(disp), "%s/%s", ntfs_rel, ent->d_name);
            else strlcpy(disp, ent->d_name, sizeof(disp));
            copy_host_file_to_dir(v, dir_ni, child_host, ent->d_name, disp, ctx);
        }
    }
    closedir(d);
    check(!ntfs_inode_close(dir_ni), ntfs_rel);

    for (size_t i = 0; i < subdir_count; i++) {
        char child_host[PATH_MAX], child_ntfs[PATH_MAX];
        check(snprintf(child_host, sizeof(child_host), "%s/%s", host_dir, subdirs[i]) < (int)sizeof(child_host),
              "ISO subdir path");
        if (*ntfs_rel) {
            check(snprintf(child_ntfs, sizeof(child_ntfs), "%s/%s", ntfs_rel, subdirs[i]) < (int)sizeof(child_ntfs),
                  "NTFS subdir path");
        } else {
            strlcpy(child_ntfs, subdirs[i], sizeof(child_ntfs));
        }
        free(subdirs[i]);
        copy_tree_to_ntfs(v, child_host, child_ntfs, ctx, depth + 1);
    }
    free(subdirs);
}

// ---------------- TXTSETUP.SIF Stage 1 tables & file expansion ----------------

typedef struct {
    char id[32];
    char rel[256]; // relative to WINDOWS ("" for dir 1)
} WinntDirEntry;

typedef struct {
    WinntDirEntry *items;
    size_t count, cap;
} WinntDirTable;

typedef struct {
    char id[32];
    char subdir[256]; // relative to ISO root (e.g. "i386", "amd64", "i386/lang")
} DiskNameEntry;

typedef struct {
    DiskNameEntry *items;
    size_t count, cap;
} DiskNameTable;

typedef struct {
    char src_dir[256];
    char src_name[128];
    char dst_rel[512]; // e.g. "WINDOWS/system32/ntoskrnl.exe"
} Stage1File;

typedef struct {
    Stage1File *items;
    size_t count, cap;
} Stage1List;

static void wdt_add(WinntDirTable *t, const char *id, const char *rel)
{
    for (size_t i = 0; i < t->count; i++) {
        if (!strcasecmp(t->items[i].id, id)) {
            strlcpy(t->items[i].rel, rel, sizeof(t->items[i].rel));
            return;
        }
    }
    if (t->count == t->cap) {
        t->cap = t->cap ? t->cap * 2 : 128;
        t->items = realloc(t->items, t->cap * sizeof(*t->items));
        check(t->items != NULL, "WinntDirTable");
    }
    strlcpy(t->items[t->count].id, id, sizeof(t->items[0].id));
    strlcpy(t->items[t->count].rel, rel, sizeof(t->items[0].rel));
    t->count++;
}

static const char *wdt_lookup(const WinntDirTable *t, const char *id)
{
    for (size_t i = 0; i < t->count; i++) {
        if (!strcasecmp(t->items[i].id, id)) return t->items[i].rel;
    }
    return NULL;
}

static void dnt_add(DiskNameTable *t, const char *id, const char *sub)
{
    for (size_t i = 0; i < t->count; i++) {
        if (!strcasecmp(t->items[i].id, id)) {
            strlcpy(t->items[i].subdir, sub, sizeof(t->items[i].subdir));
            return;
        }
    }
    if (t->count == t->cap) {
        t->cap = t->cap ? t->cap * 2 : 32;
        t->items = realloc(t->items, t->cap * sizeof(*t->items));
        check(t->items != NULL, "DiskNameTable");
    }
    strlcpy(t->items[t->count].id, id, sizeof(t->items[0].id));
    strlcpy(t->items[t->count].subdir, sub, sizeof(t->items[0].subdir));
    t->count++;
}

static const char *dnt_lookup(const DiskNameTable *t, const char *id)
{
    for (size_t i = 0; i < t->count; i++) {
        if (!strcasecmp(t->items[i].id, id)) return t->items[i].subdir;
    }
    return NULL;
}

static void s1_add(Stage1List *l, const char *src_dir, const char *src_name, const char *dst_rel)
{
    if (l->count == l->cap) {
        l->cap = l->cap ? l->cap * 2 : 1024;
        l->items = realloc(l->items, l->cap * sizeof(*l->items));
        check(l->items != NULL, "Stage1List");
    }
    Stage1File *f = &l->items[l->count++];
    strlcpy(f->src_dir, src_dir, sizeof(f->src_dir));
    strlcpy(f->src_name, src_name, sizeof(f->src_name));
    strlcpy(f->dst_rel, dst_rel, sizeof(f->dst_rel));
}

static void cfg_add_suite(NT5Config *cfg, const char *suite)
{
    for (size_t i = 0; i < cfg->product_suite_count; i++) {
        if (!strcasecmp(cfg->product_suites[i], suite)) return;
    }
    if (cfg->product_suite_count < 4) {
        strlcpy(cfg->product_suites[cfg->product_suite_count++], suite,
                sizeof(cfg->product_suites[0]));
    }
}

static bool has_ci_substr(const char *hay, const char *needle)
{
    if (!hay || !needle || !*needle) return false;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        if (!strncasecmp(p, needle, nlen)) return true;
    }
    return false;
}

static bool iso_root_file_exists(const char *mountpoint, const char *name)
{
    char resolved[PATH_MAX];
    return iso_resolve_ci(mountpoint, name, resolved, sizeof(resolved)) && is_regular_file(resolved);
}

static void parse_nt5_config(const char *txt, const char *mountpoint, NT5Config *cfg,
                             char *load_id, size_t load_cap,
                             char *primary_lang_id, size_t plang_cap)
{
    memset(cfg, 0, sizeof(*cfg));
    strlcpy(cfg->ansi_cp, "1252", sizeof(cfg->ansi_cp));
    strlcpy(cfg->ansi_file, "c_1252.nls", sizeof(cfg->ansi_file));
    strlcpy(cfg->oem_cp, "437", sizeof(cfg->oem_cp));
    strlcpy(cfg->oem_file, "c_437.nls", sizeof(cfg->oem_file));
    strlcpy(cfg->mac_cp, "10000", sizeof(cfg->mac_cp));
    strlcpy(cfg->mac_file, "c_10000.nls", sizeof(cfg->mac_file));
    strlcpy(cfg->lang_id, "0409", sizeof(cfg->lang_id));
    strlcpy(cfg->intl_file, "l_intl.nls", sizeof(cfg->intl_file));
    strlcpy(cfg->oem_font, "vgaoem.fon", sizeof(cfg->oem_font));
    strlcpy(cfg->default_layout, "00000409", sizeof(cfg->default_layout));
    strlcpy(cfg->product_type, "WinNT", sizeof(cfg->product_type));

    char buf[256];
    char *f[8];
    if (inf_get_value(txt, "NLS", "AnsiCodepage", buf, sizeof(buf))) {
        int nf = split_csv_preserve_empty(buf, f, 4);
        if (nf >= 1 && *f[0]) strlcpy(cfg->ansi_file, f[0], sizeof(cfg->ansi_file));
        if (nf >= 2 && *f[1]) strlcpy(cfg->ansi_cp, f[1], sizeof(cfg->ansi_cp));
    }
    if (inf_get_value(txt, "NLS", "OemCodepage", buf, sizeof(buf))) {
        int nf = split_csv_preserve_empty(buf, f, 4);
        if (nf >= 1 && *f[0]) strlcpy(cfg->oem_file, f[0], sizeof(cfg->oem_file));
        if (nf >= 2 && *f[1]) strlcpy(cfg->oem_cp, f[1], sizeof(cfg->oem_cp));
        if (nf >= 3 && *f[2]) strlcpy(cfg->oem_file2, f[2], sizeof(cfg->oem_file2));
        if (nf >= 4 && *f[3]) strlcpy(cfg->oem_cp2, f[3], sizeof(cfg->oem_cp2));
    }
    if (inf_get_value(txt, "NLS", "MacCodepage", buf, sizeof(buf))) {
        int nf = split_csv_preserve_empty(buf, f, 4);
        if (nf >= 1 && *f[0]) strlcpy(cfg->mac_file, f[0], sizeof(cfg->mac_file));
        if (nf >= 2 && *f[1]) strlcpy(cfg->mac_cp, f[1], sizeof(cfg->mac_cp));
    }
    if (inf_get_value(txt, "NLS", "UnicodeCasetable", buf, sizeof(buf))) {
        int nf = split_csv_preserve_empty(buf, f, 4);
        if (nf >= 1 && *f[0]) strlcpy(cfg->intl_file, f[0], sizeof(cfg->intl_file));
        if (nf >= 2 && *f[1]) strlcpy(cfg->lang_id, f[1], sizeof(cfg->lang_id));
    }
    if (inf_get_value(txt, "NLS", "OemHalFont", buf, sizeof(buf)) && *buf)
        strlcpy(cfg->oem_font, buf, sizeof(cfg->oem_font));
    if (inf_get_value(txt, "NLS", "DefaultLayout", buf, sizeof(buf)) && *buf)
        strlcpy(cfg->default_layout, buf, sizeof(cfg->default_layout));

    unsigned long lid = strtoul(cfg->lang_id, NULL, 16);
    snprintf(primary_lang_id, plang_cap, "%04lx", lid & 0x03FFUL);

    load_id[0] = '\0';
    if (inf_get_value(txt, "SetupData", "LoadIdentifier", buf, sizeof(buf)) && *buf) {
        if (buf[0] == '%' && buf[strlen(buf) - 1] == '%' && strlen(buf) > 2) {
            buf[strlen(buf) - 1] = '\0';
            inf_get_value(txt, "Strings", buf + 1, load_id, load_cap);
        } else {
            strlcpy(load_id, buf, load_cap);
        }
    }

    int pt = 0;
    if (inf_get_value(txt, "SetupData", "ProductType", buf, sizeof(buf)) && *buf) {
        pt = atoi(buf);
    }
    if (pt != 0 && pt != 4) {
        strlcpy(cfg->product_type, "ServerNT", sizeof(cfg->product_type));
    }

    // Derive Control\ProductOptions\ProductSuite (VER_SUITE_* flags) so edition-specific
    // optional components (e.g. clusocm on Win2000/2003 Datacenter & Enterprise, XP Home
    // Personal, Server 2003 Web Edition) recognize the exact Windows SKU on Boot #1.
    bool is_datacenter = (pt == 3) ||
                         iso_root_file_exists(mountpoint, "CDROM_ID.5") ||
                         iso_root_file_exists(mountpoint, "WIN51ID") ||
                         iso_root_file_exists(mountpoint, "WIN51AD") ||
                         has_ci_substr(load_id, "Datacenter");
    bool is_enterprise = (pt == 2) ||
                         iso_root_file_exists(mountpoint, "CDROM_IA.5") ||
                         iso_root_file_exists(mountpoint, "WIN51IA") ||
                         iso_root_file_exists(mountpoint, "WIN51AA") ||
                         has_ci_substr(load_id, "Advanced Server") ||
                         has_ci_substr(load_id, "Enterprise");
    bool is_personal   = (pt == 4) ||
                         iso_root_file_exists(mountpoint, "WIN51IC") ||
                         has_ci_substr(load_id, "Home Edition");
    bool is_blade      = (pt == 6) ||
                         iso_root_file_exists(mountpoint, "WIN51IB") ||
                         has_ci_substr(load_id, "Web Edition");
    bool is_sbs        = (pt == 7) ||
                         has_ci_substr(load_id, "Small Business");

    if (is_datacenter) {
        strlcpy(cfg->product_type, "ServerNT", sizeof(cfg->product_type));
        cfg_add_suite(cfg, "Enterprise");
        cfg_add_suite(cfg, "DataCenter");
    } else if (is_enterprise) {
        strlcpy(cfg->product_type, "ServerNT", sizeof(cfg->product_type));
        cfg_add_suite(cfg, "Enterprise");
    } else if (is_blade) {
        strlcpy(cfg->product_type, "ServerNT", sizeof(cfg->product_type));
        cfg_add_suite(cfg, "Blade");
    } else if (is_sbs) {
        strlcpy(cfg->product_type, "ServerNT", sizeof(cfg->product_type));
        cfg_add_suite(cfg, "Small Business");
    } else if (is_personal) {
        strlcpy(cfg->product_type, "WinNT", sizeof(cfg->product_type));
        cfg_add_suite(cfg, "Personal");
    }
}

static void parse_winnt_directories(const char *txt, const char *primary_lang_id, WinntDirTable *wdt)
{
    bool active = false;
    const char *p = txt;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[1024];
        if (len >= sizeof(line)) len = sizeof(line) - 1;
        memcpy(line, p, len);
        line[len] = '\0';
        p = nl ? nl + 1 : p + strlen(p);

        strip_comment(line);
        char *s = trim_inplace(line);
        if (!*s) continue;
        if (s[0] == '[') {
            char *rb = strchr(s, ']');
            if (rb) { *rb = '\0'; active = !strcasecmp(trim_inplace(s + 1), "WinntDirectories"); }
            continue;
        }
        if (!active) continue;
        char *eq = strchr(s, '=');
        if (!eq) continue;
        *eq = '\0';
        char *id = trim_inplace(s);
        char *val = unquote_inplace(eq + 1);
        char expanded[256];
        if (!strcasecmp(val, "%MUI_PRIMARY_LANG_ID_DIR%")) {
            snprintf(expanded, sizeof(expanded), "system32/mui/%s", primary_lang_id);
        } else if (!strcasecmp(val, "%MUI_PRIMARY_LANG_ID_DIR_SYSWOW64%")) {
            snprintf(expanded, sizeof(expanded), "SysWOW64/mui/%s", primary_lang_id);
        } else {
            strlcpy(expanded, val, sizeof(expanded));
            for (char *c = expanded; *c; c++) if (*c == '\\') *c = '/';
        }
        char *e = expanded;
        while (*e == '/') e++;
        size_t elen = strlen(e);
        while (elen > 0 && e[elen - 1] == '/') e[--elen] = '\0';
        wdt_add(wdt, id, e);
    }
}

static void parse_source_disk_names(const char *txt, const NT5Image *img, DiskNameTable *dnt)
{
    const char *arch_sec = img->arch ? "SourceDisksNames.amd64" : "SourceDisksNames.x86";
    const char *secs[2] = {"SourceDisksNames", arch_sec};
    for (int pass = 0; pass < 2; pass++) {
        bool active = false;
        const char *p = txt;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char line[1024];
            if (len >= sizeof(line)) len = sizeof(line) - 1;
            memcpy(line, p, len);
            line[len] = '\0';
            p = nl ? nl + 1 : p + strlen(p);

            strip_comment(line);
            char *s = trim_inplace(line);
            if (!*s) continue;
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) { *rb = '\0'; active = !strcasecmp(trim_inplace(s + 1), secs[pass]); }
                continue;
            }
            if (!active) continue;
            char *eq = strchr(s, '=');
            if (!eq) continue;
            *eq = '\0';
            char *id = trim_inplace(s);
            char *f[8] = {0};
            int nf = split_csv_preserve_empty(eq + 1, f, 8);
            char sub[256] = {0};
            if (nf >= 4 && *f[3]) {
                strlcpy(sub, f[3], sizeof(sub));
                for (char *c = sub; *c; c++) if (*c == '\\') *c = '/';
                char *q = sub;
                while (*q == '/') q++;
                size_t ql = strlen(q);
                while (ql > 0 && q[ql - 1] == '/') q[--ql] = '\0';
                dnt_add(dnt, id, *q ? q : img->arch_dir);
            } else {
                dnt_add(dnt, id, img->arch_dir);
            }
        }
    }
}

static void make_win_dst_path(const WinntDirTable *wdt, const char *dir_id, const char *name,
                              char *out, size_t out_cap)
{
    const char *sub = wdt_lookup(wdt, dir_id);
    if (sub && *sub) snprintf(out, out_cap, "WINDOWS/%s/%s", sub, name);
    else snprintf(out, out_cap, "WINDOWS/%s", name);
}

static void parse_stage1_files(const char *txt, const NT5Image *img, const NT5Config *cfg,
                               const WinntDirTable *wdt, const DiskNameTable *dnt, Stage1List *out)
{
    const char *arch_sec = img->arch ? "SourceDisksFiles.amd64" : "SourceDisksFiles.x86";
    const char *secs[2] = {"SourceDisksFiles", arch_sec};

    for (int pass = 0; pass < 2; pass++) {
        bool active = false;
        const char *p = txt;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char line[1024];
            if (len >= sizeof(line)) len = sizeof(line) - 1;
            memcpy(line, p, len);
            line[len] = '\0';
            p = nl ? nl + 1 : p + strlen(p);

            strip_comment(line);
            char *s = trim_inplace(line);
            if (!*s) continue;
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) { *rb = '\0'; active = !strcasecmp(trim_inplace(s + 1), secs[pass]); }
                continue;
            }
            if (!active) continue;
            char *eq = strchr(s, '=');
            if (!eq) continue;
            *eq = '\0';
            char *src_name = unquote_inplace(s);
            if (!*src_name) continue;

            char *f[16] = {0};
            int nf = split_csv_preserve_empty(eq + 1, f, 16);
            if (nf < 10) continue;
            const char *tdir = f[7];
            const char *disp = f[9];
            if (!*tdir || !strcmp(tdir, "0")) continue;
            // Clean-install Stage 1 copy disposition: 0 = always, 2 = if not present.
            if (strcmp(disp, "0") != 0 && strcmp(disp, "2") != 0) continue;

            const char *disk_dir = dnt_lookup(dnt, f[0]);
            if (!disk_dir || !*disk_dir) disk_dir = img->arch_dir;
            char src_dir[256];
            if (*f[1]) {
                char sub[128];
                strlcpy(sub, f[1], sizeof(sub));
                for (char *c = sub; *c; c++) if (*c == '\\') *c = '/';
                char *q = sub;
                while (*q == '/') q++;
                snprintf(src_dir, sizeof(src_dir), "%s/%s", disk_dir, q);
            } else {
                strlcpy(src_dir, disk_dir, sizeof(src_dir));
            }

            const char *dst_name = (nf >= 11 && *f[10]) ? f[10] : src_name;
            char expanded_dst[256];
            size_t dlen = strlen(dst_name);
            if (dlen > 2 && dst_name[0] == '%' && dst_name[dlen - 1] == '%' && dlen < sizeof(expanded_dst)) {
                char skey[256];
                memcpy(skey, dst_name + 1, dlen - 2);
                skey[dlen - 2] = '\0';
                if (inf_get_value(txt, "Strings", skey, expanded_dst, sizeof(expanded_dst)) && expanded_dst[0]) {
                    dst_name = expanded_dst;
                }
            }
            // Ignore any unsafe rename tokens
            if (strpbrk(dst_name, "/\\:")) continue;
            char dst_rel[512];
            make_win_dst_path(wdt, tdir, dst_name, dst_rel, sizeof(dst_rel));
            s1_add(out, src_dir, src_name, dst_rel);
        }
    }

    // Add [SpecialFiles]: MP kernel -> ntoskrnl.exe, PAE kernel -> ntkrnlpa.exe, kbd/mou class.
    char val[256], *sf[4];
    if (inf_get_value(txt, "SpecialFiles", "Multiprocessor", val, sizeof(val)) ||
        inf_get_value(txt, "SpecialFiles", "Uniprocessor", val, sizeof(val))) {
        int nf = split_csv_preserve_empty(val, sf, 4);
        if (nf >= 2 && *sf[0] && *sf[1]) {
            char dst[512];
            make_win_dst_path(wdt, sf[1], (nf >= 3 && *sf[2]) ? sf[2] : "ntoskrnl.exe", dst, sizeof(dst));
            s1_add(out, img->arch_dir, sf[0], dst);
        }
    }
    if (inf_get_value(txt, "SpecialFiles", "MPKrnlPa", val, sizeof(val)) ||
        inf_get_value(txt, "SpecialFiles", "UPKrnlPa", val, sizeof(val))) {
        int nf = split_csv_preserve_empty(val, sf, 4);
        if (nf >= 2 && *sf[0] && *sf[1]) {
            char dst[512];
            make_win_dst_path(wdt, sf[1], (nf >= 3 && *sf[2]) ? sf[2] : "ntkrnlpa.exe", dst, sizeof(dst));
            s1_add(out, img->arch_dir, sf[0], dst);
        }
    }

    // Add [Hal]: ACPI APIC Multiprocessor HAL -> WINDOWS/system32/hal.dll
    if (inf_get_value(txt, "Hal", "acpiapic_mp", val, sizeof(val)) ||
        inf_get_value(txt, "Hal", "acpiapic_up", val, sizeof(val))) {
        int nf = split_csv_preserve_empty(val, sf, 4);
        if (nf >= 2 && *sf[0] && *sf[1]) {
            char dst[512];
            make_win_dst_path(wdt, sf[1], (nf >= 3 && *sf[2]) ? sf[2] : "hal.dll", dst, sizeof(dst));
            s1_add(out, img->arch_dir, sf[0], dst);
        }
    }

    // Add [files.*] hardware driver lists required for boot & Stage 2 input/display/storage.
    static const char *const kFileSecs[] = {
        "files.acpi", "files.pci", "files.intelide", "files.pciide",
        "files.i8042", "files.vga", "files.isapnp",
        "files.uhcd", "files.openhci", "files.usbuhci", "files.usbehci",
        "files.usbhub", "files.hidusb", "files.mouhid", "files.kbdhid", NULL
    };
    for (size_t sidx = 0; kFileSecs[sidx]; sidx++) {
        bool active = false;
        const char *p = txt;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char line[512];
            if (len >= sizeof(line)) len = sizeof(line) - 1;
            memcpy(line, p, len);
            line[len] = '\0';
            p = nl ? nl + 1 : p + strlen(p);
            strip_comment(line);
            char *s = trim_inplace(line);
            if (!*s) continue;
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) { *rb = '\0'; active = !strcasecmp(trim_inplace(s + 1), kFileSecs[sidx]); }
                continue;
            }
            if (!active) continue;
            char *ff[4] = {0};
            int nf = split_csv_preserve_empty(s, ff, 4);
            if (nf >= 2 && *ff[0] && *ff[1]) {
                char dst[512];
                make_win_dst_path(wdt, ff[1], (nf >= 3 && *ff[2]) ? ff[2] : ff[0], dst, sizeof(dst));
                s1_add(out, img->arch_dir, ff[0], dst);
            }
        }
    }

    // Guaranteed boot-critical drivers & system DLLs (many have cols[9]=3 in SourceDisksFiles).
    static const char *const kBootDrivers[] = {
        "acpi.sys", "acpiec.sys", "oprghdlr.sys", "pci.sys", "isapnp.sys",
        "intelide.sys", "pciide.sys", "pciidex.sys", "atapi.sys",
        "disk.sys", "partmgr.sys", "ftdisk.sys", "mountmgr.sys", "volsnap.sys",
        "dmio.sys", "dmboot.sys", "dmload.sys", "ksecdd.sys",
        "ntfs.sys", "fastfat.sys", "cdfs.sys", "cdrom.sys",
        "fdc.sys", "flpydisk.sys", "sfloppy.sys", "classpnp.sys",
        "scsiport.sys", "storport.sys", "i8042prt.sys", "kbdclass.sys", "mouclass.sys",
        "vga.sys", "uhcd.sys", "openhci.sys", "usbehci.sys", "usbohci.sys", "usbuhci.sys",
        "usbport.sys", "usbd.sys", "usbhub.sys", "usbhub20.sys", "usbccgp.sys",
        "hidusb.sys", "hidclass.sys", "hidparse.sys", "kbdhid.sys", "mouhid.sys", "usbstor.sys",
        "swenum.sys", "update.sys", "mssmbios.sys", NULL
    };
    for (size_t i = 0; kBootDrivers[i]; i++) {
        char dst[512];
        snprintf(dst, sizeof(dst), "WINDOWS/system32/drivers/%s", kBootDrivers[i]);
        s1_add(out, img->arch_dir, kBootDrivers[i], dst);
    }

    static const char *const kBootSys32[] = {
        "bootvid.dll", "kdcom.dll", "ntdll.dll", "smss.exe", NULL
    };
    for (size_t i = 0; kBootSys32[i]; i++) {
        char dst[512];
        snprintf(dst, sizeof(dst), "WINDOWS/system32/%s", kBootSys32[i]);
        s1_add(out, img->arch_dir, kBootSys32[i], dst);
    }

    // NLS codepages, OEM font, and default keyboard layout DLL.
    const char *nls_sys32[] = {cfg->ansi_file, cfg->oem_file, cfg->oem_file2, cfg->mac_file, cfg->intl_file};
    for (size_t i = 0; i < 5; i++) {
        if (*nls_sys32[i]) {
            char dst[512];
            snprintf(dst, sizeof(dst), "WINDOWS/system32/%s", nls_sys32[i]);
            s1_add(out, img->arch_dir, nls_sys32[i], dst);
        }
    }
    if (*cfg->oem_font) {
        char dst[512];
        snprintf(dst, sizeof(dst), "WINDOWS/Fonts/%s", cfg->oem_font);
        s1_add(out, img->arch_dir, cfg->oem_font, dst);
    }
    if (inf_get_value(txt, "Files.KeyboardLayout", cfg->default_layout, val, sizeof(val))) {
        int nf = split_csv_preserve_empty(val, sf, 4);
        if (nf >= 2 && *sf[0] && *sf[1]) {
            char dst[512];
            make_win_dst_path(wdt, sf[1], sf[0], dst, sizeof(dst));
            s1_add(out, img->arch_dir, sf[0], dst);
        }
    }
}

// ---------------- $winnt$.inf, setup.log, boot.ini, and real NTLDR ----------------

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} StrBuf;

static void sb_append(StrBuf *sb, const char *s)
{
    size_t n = strlen(s);
    if (sb->len + n + 1 > sb->cap) {
        size_t cap = sb->cap ? sb->cap * 2 : 4096;
        while (cap < sb->len + n + 1) cap *= 2;
        char *grown = realloc(sb->data, cap);
        check(grown != NULL, "string buffer");
        sb->data = grown;
        sb->cap = cap;
    }
    memcpy(sb->data + sb->len, s, n + 1);
    sb->len += n;
}

static bool key_in_list(const char *key, const char *const *list)
{
    for (size_t i = 0; list[i]; i++) {
        if (!strcasecmp(key, list[i])) return true;
    }
    return false;
}

// Generate \WINDOWS\system32\$winnt$.inf matching Stage 1 -> Stage 2 handoff.
// Preserves ISO WINNT.SIF sections ([UserData], [GuiUnattended], [RegionalSettings],
// [Identification], etc.) while enforcing mounted-ISO (\Device\CdRom0) or cached
// local-source (\$WIN_NT$.~LS) Stage 2 settings.
static void write_stage2_winnt_inf(ntfs_volume *v, const char *mountpoint,
                                   const NT5Image *img, const NT5Config *cfg,
                                   bool has_oem_dir, bool cache_source)
{
    static const char *const kOverrideData[] = {
        "floppylessbootpath", "producttype", "standardserverupgrade", "winntupgrade",
        "win9xupgrade", "win31upgrade", "sourcepath", "MsDosInitiated", "FloppyLess",
        "UnattendedInstall", "AutoPartition", "EulaComplete", "UseSignatures", "InstallDir",
        NULL
    };
    static const char *const kOverrideUnattended[] = {
        "OemPreinstall", "OemSkipEula", "TargetPath", "FileSystem", "WaitForReboot", "Repartition",
        NULL
    };

    char existing_path[PATH_MAX];
    char *existing = NULL;
    bool comp = false;
    if (iso_resolve_file_or_compressed(mountpoint, img->arch_dir, "WINNT.SIF",
                                       existing_path, sizeof(existing_path), &comp)) {
        existing = read_text_file(existing_path);
    }

    StrBuf out = {0};
    bool has_unattend_mode = false;
    bool want_oem_preinstall = has_oem_dir;
    if (existing) {
        char tmp[64];
        has_unattend_mode = inf_get_value(existing, "Unattended", "UnattendMode", tmp, sizeof(tmp)) && tmp[0];
        if (inf_get_value(existing, "Unattended", "OemPreinstall", tmp, sizeof(tmp)) &&
            !strcasecmp(tmp, "Yes")) {
            want_oem_preinstall = true;
        }

        // Preserve non-[Data]/non-[Unattended] sections first (same order as usetup output)
        bool copy_sec = false;
        const char *p = existing;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char raw[1024];
            if (len >= sizeof(raw)) len = sizeof(raw) - 1;
            memcpy(raw, p, len);
            raw[len] = '\0';
            p = nl ? nl + 1 : p + strlen(p);
            while (len > 0 && (raw[len - 1] == '\r' || raw[len - 1] == '\n')) raw[--len] = '\0';

            char probe[1024];
            strlcpy(probe, raw, sizeof(probe));
            strip_comment(probe);
            char *s = trim_inplace(probe);
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) {
                    *rb = '\0';
                    char *sec = trim_inplace(s + 1);
                    copy_sec = strcasecmp(sec, "Data") != 0 && strcasecmp(sec, "Unattended") != 0;
                    if (copy_sec) {
                        sb_append(&out, raw);
                        sb_append(&out, "\r\n");
                    }
                    continue;
                }
            }
            if (copy_sec && *s) {
                sb_append(&out, raw);
                sb_append(&out, "\r\n");
            }
        }
    }

    char unatt_hdr[512];
    snprintf(unatt_hdr, sizeof(unatt_hdr),
             "[Unattended]\r\n"
             "OemPreinstall = \"%s\"\r\n"
             "OemSkipEula = \"Yes\"\r\n"
             "TargetPath = \"\\WINDOWS\"\r\n"
             "FileSystem = \"LeaveAlone\"\r\n"
             "WaitForReboot = \"No\"\r\n",
             want_oem_preinstall ? "Yes" : "No");
    sb_append(&out, unatt_hdr);
    if (!has_unattend_mode) sb_append(&out, "UnattendMode = \"ProvideDefault\"\r\n");

    if (existing) {
        bool in_unatt = false;
        const char *p = existing;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char raw[1024];
            if (len >= sizeof(raw)) len = sizeof(raw) - 1;
            memcpy(raw, p, len);
            raw[len] = '\0';
            p = nl ? nl + 1 : p + strlen(p);
            while (len > 0 && (raw[len - 1] == '\r' || raw[len - 1] == '\n')) raw[--len] = '\0';

            char probe[1024];
            strlcpy(probe, raw, sizeof(probe));
            strip_comment(probe);
            char *s = trim_inplace(probe);
            if (!*s) continue;
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) { *rb = '\0'; in_unatt = !strcasecmp(trim_inplace(s + 1), "Unattended"); }
                continue;
            }
            if (!in_unatt) continue;
            char *eq = strchr(s, '=');
            if (!eq) continue;
            *eq = '\0';
            if (key_in_list(trim_inplace(s), kOverrideUnattended)) continue;
            sb_append(&out, raw);
            sb_append(&out, "\r\n");
        }
    }

    const char *ptype = (!strcasecmp(cfg->product_type, "ServerNt")) ? "servernt" : "winnt";
    char data_hdr[1024];
    if (cache_source) {
        snprintf(data_hdr, sizeof(data_hdr),
                 "[Data]\r\n"
                 "floppylessbootpath = \"\\Device\\HardDisk0\\partition1\"\r\n"
                 "producttype = \"%s\"\r\n"
                 "standardserverupgrade = \"no\"\r\n"
                 "winntupgrade = \"no\"\r\n"
                 "win9xupgrade = \"no\"\r\n"
                 "win31upgrade = \"no\"\r\n"
                 "sourcepath = \"\\device\\harddisk0\\partition1\\$win_nt$.~ls\"\r\n"
                 "MsDosInitiated = \"1\"\r\n"
                 "FloppyLess = \"1\"\r\n"
                 "UnattendedInstall = \"yes\"\r\n"
                 "AutoPartition = \"1\"\r\n"
                 "EulaComplete = \"1\"\r\n"
                 "UseSignatures = \"yes\"\r\n"
                 "InstallDir = \"\\WINDOWS\"\r\n",
                 ptype);
    } else {
        snprintf(data_hdr, sizeof(data_hdr),
                 "[Data]\r\n"
                 "producttype = \"%s\"\r\n"
                 "standardserverupgrade = \"no\"\r\n"
                 "winntupgrade = \"no\"\r\n"
                 "win9xupgrade = \"no\"\r\n"
                 "win31upgrade = \"no\"\r\n"
                 "sourcepath = \"\\device\\cdrom0\\\"\r\n"
                 "MsDosInitiated = \"0\"\r\n"
                 "UnattendedInstall = \"yes\"\r\n"
                 "AutoPartition = \"1\"\r\n"
                 "EulaComplete = \"1\"\r\n"
                 "UseSignatures = \"yes\"\r\n"
                 "InstallDir = \"\\WINDOWS\"\r\n",
                 ptype);
    }
    sb_append(&out, data_hdr);

    if (existing) {
        bool in_data = false;
        const char *p = existing;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char raw[1024];
            if (len >= sizeof(raw)) len = sizeof(raw) - 1;
            memcpy(raw, p, len);
            raw[len] = '\0';
            p = nl ? nl + 1 : p + strlen(p);
            while (len > 0 && (raw[len - 1] == '\r' || raw[len - 1] == '\n')) raw[--len] = '\0';

            char probe[1024];
            strlcpy(probe, raw, sizeof(probe));
            strip_comment(probe);
            char *s = trim_inplace(probe);
            if (!*s) continue;
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) { *rb = '\0'; in_data = !strcasecmp(trim_inplace(s + 1), "Data"); }
                continue;
            }
            if (!in_data) continue;
            char *eq = strchr(s, '=');
            if (!eq) continue;
            *eq = '\0';
            if (key_in_list(trim_inplace(s), kOverrideData)) continue;
            sb_append(&out, raw);
            sb_append(&out, "\r\n");
        }
    }

    ntfs_write_buffer(v, "WINDOWS/system32/$winnt$.inf", (const uint8_t *)out.data, out.len);
    free(out.data);
    free(existing);
}

static void write_repair_setup_log(ntfs_volume *v, const NT5Image *img)
{
    char content[512];
    int n = snprintf(content, sizeof(content),
                     "[Paths]\r\n"
                     "TargetDirectory = \"\\WINDOWS\"\r\n"
                     "TargetDevice = \"\\Device\\Harddisk0\\Partition1\"\r\n"
                     "SystemPartitionDirectory = \"\\\"\r\n"
                     "SystemPartition = \"\\Device\\Harddisk0\\Partition1\"\r\n"
                     "[Signature]\r\n"
                     "Version = \"WinNt%d.%d\"\r\n"
                     "[Files.SystemPartition]\r\n"
                     "[Files.WinNt]\r\n",
                     img->major, img->minor);
    check(n > 0 && n < (int)sizeof(content), "setup.log");
    ntfs_write_buffer(v, "WINDOWS/repair/setup.log", (const uint8_t *)content, (size_t)n);
}

static void install_stage2_root_boot_files(ntfs_volume *v, const char *mountpoint,
                                           const NT5Image *img, const char *load_id)
{
    char host[PATH_MAX];
    bool comp = false;

    // Install REAL \NTLDR (arch_dir first so x64 gets 64-bit NTLDR, NOT x86 SETUPLDR.BIN!).
    report_detail("Installing real NTLDR, NTDETECT.COM, and boot.ini");
    check(iso_resolve_file_or_compressed(mountpoint, img->arch_dir, "NTLDR", host, sizeof(host), &comp) ||
          iso_resolve_file_or_compressed(mountpoint, "I386", "NTLDR", host, sizeof(host), &comp),
          "NTLDR");
    expand_or_copy_to_ntfs(v, host, "NTLDR", comp, NULL, NULL);

    check(iso_resolve_file_or_compressed(mountpoint, img->arch_dir, "NTDETECT.COM", host, sizeof(host), &comp) ||
          iso_resolve_file_or_compressed(mountpoint, "I386", "NTDETECT.COM", host, sizeof(host), &comp),
          "NTDETECT.COM");
    expand_or_copy_to_ntfs(v, host, "NTDETECT.COM", comp, NULL, NULL);

    // Optional CJK boot font (BOOTFONT.BIN) when present in ISO root or arch dir.
    if (iso_resolve_file_or_compressed(mountpoint, "", "BOOTFONT.BIN", host, sizeof(host), &comp) ||
        iso_resolve_file_or_compressed(mountpoint, img->arch_dir, "BOOTFONT.BIN", host, sizeof(host), &comp) ||
        iso_resolve_file_or_compressed(mountpoint, "I386", "BOOTFONT.BIN", host, sizeof(host), &comp)) {
        expand_or_copy_to_ntfs(v, host, "BOOTFONT.BIN", comp, NULL, NULL);
    }

    const char *label = (load_id && *load_id) ? load_id : img->name;
    const char *load_opts = (img->major == 5 && img->minor == 0)
                            ? "/fastdetect"
                            : "/noexecute=optin /fastdetect";
    char boot_ini[512];
    int n = snprintf(boot_ini, sizeof(boot_ini),
                     "[boot loader]\r\n"
                     "timeout=1\r\n"
                     "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
                     "[operating systems]\r\n"
                     "multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"%s\" %s\r\n",
                     label, load_opts);
    check(n > 0 && n < (int)sizeof(boot_ini), "boot.ini");
    ntfs_write_buffer(v, "boot.ini", (const uint8_t *)boot_ini, (size_t)n);
}

static void apply_ie8_mui_fix(ntfs_volume *v, const char *mountpoint)
{
    static const struct { const char *src; const char *dst; } pairs[] = {
        {"I386/ie4uinit.mui", "$WIN_NT$.~LS/I386/ie4uinit.mu_"},
        {"I386/iedkcs32.mui", "$WIN_NT$.~LS/I386/iedkcs32.mu_"},
        {"I386/ieframe.mui",  "$WIN_NT$.~LS/I386/ieframe.mu_"},
        {"I386/mshta.mui",    "$WIN_NT$.~LS/I386/mshta.mu_"},
        {"I386/msrating.mui", "$WIN_NT$.~LS/I386/msrating.mu_"},
        {"I386/sqmapi.dll",   "$WIN_NT$.~LS/I386/sqmapi.dl_"},
    };
    char probe[PATH_MAX];
    if (!iso_resolve_file_or_compressed(mountpoint, "I386", "ie4uinit.mui", probe, sizeof(probe), NULL))
        return;
    for (size_t i = 0; i < sizeof(pairs) / sizeof(*pairs); i++) {
        if (ntfs_file_exists(v, pairs[i].dst)) continue;
        char host[PATH_MAX];
        if (!iso_resolve_ci(mountpoint, pairs[i].src, host, sizeof(host)) || !is_regular_file(host))
            continue;
        Buffer b = read_host_file(host, kMaxNT5Blob);
        ntfs_write_buffer(v, pairs[i].dst, b.data, b.size);
        free(b.data);
    }
}

// ---------------- NT52 MBR + NTFS VBR installation ----------------

static bool find_nt52_vbr(const uint8_t *buf, size_t size, uint8_t out_vbr[8192])
{
    static const uint8_t kPCATPrologue[] = {
        0xfa, 0x33, 0xc0, 0x8e, 0xd0, 0xbc, 0x00, 0x7c, 0xfb, 0xb8, 0xc0, 0x07, 0x8e, 0xd8
    };
    if (size < 8192) return false;
    for (size_t i = 0; i + 8192 <= size; i++) {
        const uint8_t *s = buf + i;
        if (s[0] != 0xeb || s[1] != 0x52 || s[2] != 0x90) continue;
        if (memcmp(s + 3, "NTFS    ", 8) != 0) continue;
        if (s[510] != 0x55 || s[511] != 0xaa) continue;
        if (memcmp(s + 84, kPCATPrologue, sizeof(kPCATPrologue)) != 0) continue;
        if (!memmem(s + 512, 8192 - 512, "N\0T\0L\0D\0R\0", 10)) continue;
        memcpy(out_vbr, s, 8192);
        return true;
    }
    return false;
}

static void extract_nt52_vbr_from_iso(const char *mountpoint, const NT5Image *img, uint8_t out_vbr[8192])
{
    const char *dirs[] = {img->arch_dir, "I386"};
    const char *files[] = {"AUTOFMT.EXE", "UNTFS.DLL"};
    for (size_t d = 0; d < 2; d++) {
        for (size_t f = 0; f < 2; f++) {
            char host[PATH_MAX];
            bool comp = false;
            if (!iso_resolve_file_or_compressed(mountpoint, dirs[d], files[f], host, sizeof(host), &comp))
                continue;
            Buffer raw = read_host_file(host, kMaxNT5Blob);
            Buffer dec = {0};
            bool ok = comp ? decompress_nt5_buffer(raw.data, raw.size, &dec)
                           : (dec = raw, raw.data = NULL, true);
            free(raw.data);
            if (!ok) continue;
            bool found = find_nt52_vbr(dec.data, dec.size, out_vbr);
            free(dec.data);
            if (found) return;
        }
    }
    fail("NT52 NTFS boot code not found in ISO AUTOFMT.EXE or UNTFS.DLL");
}

static void install_nt52_boot_records(const Layout *disk, const char *mountpoint, const NT5Image *img)
{
    report_detail("Writing NT52 MBR chainloader and NTFS NTLDR boot record");
    uint8_t vbr[8192];
    extract_nt52_vbr_from_iso(mountpoint, img, vbr);

    uint8_t mbr[440] = {0};
    memcpy(mbr, kNT5MBRBoot, sizeof(kNT5MBRBoot));
    write_layout(disk, mbr);

    uint8_t sector[512];
    get(disk->windows, 0, sector, sizeof(sector));
    // Preserve mkntfs BPB, volume serial, hidden sectors and geometry (bytes 3..83).
    memcpy(sector, vbr, 3);
    memcpy(sector + 84, vbr + 84, sizeof(sector) - 84);
    put(disk->windows, 0, sector, sizeof(sector));
    put(disk->windows, 512, vbr + 512, sizeof(vbr) - 512);
    put(disk->windows, disk->windows.bytes - 512, sector, sizeof(sector));
}

// ---------------- Public NT5 entry points ----------------

static bool resolve_oem_dir(const char *mountpoint, const NT5Image *img, char *out, size_t cap)
{
    if (iso_resolve_ci(mountpoint, "$OEM$", out, cap) && is_directory(out)) return true;
    char alt[128];
    snprintf(alt, sizeof(alt), "%s/$OEM$", img->arch_dir);
    if (iso_resolve_ci(mountpoint, alt, out, cap) && is_directory(out)) return true;
    if (iso_resolve_ci(mountpoint, "I386/$OEM$", out, cap) && is_directory(out)) return true;
    return false;
}

uint64_t nt5_estimate_bytes(const char *mountpoint, const NT5Image *img, bool cache_source)
{
    uint64_t total = 0;
    const char *folders[] = {"I386", "AMD64", "CMPNENTS", "OEM"};
    for (size_t i = 0; i < sizeof(folders) / sizeof(*folders); i++) {
        char path[PATH_MAX];
        if (iso_resolve_ci(mountpoint, folders[i], path, sizeof(path)) && is_directory(path)) {
            uint64_t sz = sum_tree_bytes(path, 0);
            total += sz;
            if (cache_source && !strcmp(folders[i], "OEM")) total += sz;
        }
    }
    char oem_path[PATH_MAX];
    if (resolve_oem_dir(mountpoint, img, oem_path, sizeof(oem_path)))
        total += sum_tree_bytes(oem_path, 0);
    return total;
}

void nt5_deploy_iso(const Layout *disk, const char *mountpoint, const NT5Image *img,
                    const char *scratch_dir, bool cache_source, volatile sig_atomic_t *cancelled)
{
    check(!disk->gpt && img->major == 5, "NT5 requires BIOS/MBR layout");

    char txt_path[PATH_MAX], rel_txt[128];
    snprintf(rel_txt, sizeof(rel_txt), "%s/TXTSETUP.SIF", img->arch_dir);
    check(iso_resolve_ci(mountpoint, rel_txt, txt_path, sizeof(txt_path)) &&
          is_regular_file(txt_path), "TXTSETUP.SIF");
    char *txt_text = read_text_file(txt_path);

    NT5Config cfg;
    char load_id[256] = {0}, primary_lang_id[16] = {0};
    parse_nt5_config(txt_text, mountpoint, &cfg, load_id, sizeof(load_id), primary_lang_id, sizeof(primary_lang_id));

    char setupp_path[PATH_MAX], rel_setupp[128];
    snprintf(rel_setupp, sizeof(rel_setupp), "%s/SETUPP.INI", img->arch_dir);
    if (iso_resolve_ci(mountpoint, rel_setupp, setupp_path, sizeof(setupp_path)) && is_regular_file(setupp_path)) {
        char *sp_text = read_text_file(setupp_path);
        inf_get_value(sp_text, "Pid", "Pid", cfg.setup_pid, sizeof(cfg.setup_pid));
        free(sp_text);
    }

    WinntDirTable wdt = {0};
    DiskNameTable dnt = {0};
    Stage1List s1 = {0};
    parse_winnt_directories(txt_text, primary_lang_id, &wdt);
    parse_source_disk_names(txt_text, img, &dnt);
    parse_stage1_files(txt_text, img, &cfg, &wdt, &dnt, &s1);

    size_t extra_dir_count = cache_source ? 4 : 3;
    select_partition(disk->windows);
    report_progress("structure", 0, wdt.count + extra_dir_count);
    report_detail("Parsing %s/TXTSETUP.SIF (%zu directories, %zu Stage 1 files, %s)",
                  img->arch_dir, wdt.count, s1.count,
                  cache_source ? "cached $WIN_NT$.~LS" : "mounted ISO");

    ntfs_volume *v = ntfs_mount("@partition", 0);
    check(v != NULL, "mount NTFS for NT5");
    NVolClearCaseSensitive(v);

    // Phase 1: Create Windows directory skeleton ([WinntDirectories] + repair/Temp/WinSxS)
    uint64_t last_dir_ms = 0;
    for (size_t i = 0; i < wdt.count; i++) {
        if (cancelled && *cancelled) fail("cancelled");
        char rel[512];
        if (wdt.items[i].rel[0]) snprintf(rel, sizeof(rel), "WINDOWS/%s", wdt.items[i].rel);
        else strlcpy(rel, "WINDOWS", sizeof(rel));
        ntfs_inode *d = ntfs_ensure_dir(v, rel);
        check(!ntfs_inode_close(d), rel);
        uint64_t now = monotonic_ms();
        if (now - last_dir_ms >= 65) {
            last_dir_ms = now;
            report_progress("structure", i + 1, wdt.count + extra_dir_count);
            report_detail("Creating %s", rel);
        }
    }
    static const char *const kExtraDirs[] = {
        "WINDOWS/repair", "WINDOWS/Temp", "WINDOWS/WinSxS", "$WIN_NT$.~LS/$OEM$"
    };
    for (size_t i = 0; i < extra_dir_count; i++) {
        ntfs_inode *d = ntfs_ensure_dir(v, kExtraDirs[i]);
        check(!ntfs_inode_close(d), kExtraDirs[i]);
    }
    report_progress("structure", wdt.count + extra_dir_count, wdt.count + extra_dir_count);

    // Phase 2: Resolve Stage 1 ISO paths & calculate exact byte budget for what will be copied.
    IsoDirCache cache = {.mountpoint = mountpoint};
    char **s1_host = calloc(s1.count, sizeof(char *));
    bool *s1_comp = calloc(s1.count, sizeof(bool));
    check(s1_host && s1_comp, "s1 resolve arrays");

    uint64_t s1_bytes = 0;
    size_t s1_resolved = 0;
    for (size_t i = 0; i < s1.count; i++) {
        char host[PATH_MAX];
        bool comp = false;
        bool ok = iso_cache_resolve_file(&cache, s1.items[i].src_dir, s1.items[i].src_name,
                                         host, sizeof(host), &comp);
        if (!ok && strcasecmp(s1.items[i].src_dir, img->arch_dir) != 0) {
            ok = iso_cache_resolve_file(&cache, img->arch_dir, s1.items[i].src_name,
                                        host, sizeof(host), &comp);
        }
        if (!ok && strcasecmp(img->arch_dir, "I386") != 0) {
            ok = iso_cache_resolve_file(&cache, "I386", s1.items[i].src_name,
                                        host, sizeof(host), &comp);
        }
        if (!ok) continue;
        struct stat st;
        if (lstat(host, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        s1_host[i] = strdup(host);
        check(s1_host[i] != NULL, "s1 host");
        s1_comp[i] = comp;
        s1_bytes += (uint64_t)st.st_size;
        s1_resolved++;
    }

    char oem_dir[PATH_MAX];
    bool has_oem_dir = resolve_oem_dir(mountpoint, img, oem_dir, sizeof(oem_dir));
    uint64_t extra_bytes = cache_source ? nt5_estimate_bytes(mountpoint, img, true) : 0;
    if (has_oem_dir) {
        char sub[PATH_MAX];
        if (iso_resolve_ci(oem_dir, "$$", sub, sizeof(sub)) && is_directory(sub))
            extra_bytes += sum_tree_bytes(sub, 0);
        if (iso_resolve_ci(oem_dir, "$1", sub, sizeof(sub)) && is_directory(sub))
            extra_bytes += sum_tree_bytes(sub, 0);
    }
    uint64_t total_bytes = s1_bytes + extra_bytes;
    uint8_t *io_buf = malloc(kCopyChunk);
    check(io_buf != NULL, "copy buffer");
    CopyCtx ctx = {
        .total_bytes = total_bytes,
        .done_bytes = 0,
        .last_pct = -1,
        .last_detail_ms = 0,
        .cancelled = cancelled,
        .io_buf = io_buf
    };

    report_detail("Expanding %zu Stage 1 system files into \\WINDOWS", s1_resolved);
    for (size_t i = 0; i < s1.count; i++) {
        if (!s1_host[i]) continue;
        if (cancelled && *cancelled) fail("cancelled");
        expand_or_copy_to_ntfs(v, s1_host[i], s1.items[i].dst_rel, s1_comp[i], &ctx, "Expanding");
        free(s1_host[i]);
        s1_host[i] = NULL;
    }

    // Fallback for Stage 1 files packed inside DriverCabName CABs (e.g. sp2.cab, sp3.cab, driver.cab).
    // On XP x64 SP2 and slipstreamed SP2/SP3 ISOs, critical drivers like mouclass.sys, swenum.sys,
    // mssmbios.sys, and intelppm.sys live inside sp2.cab/driver.cab rather than loose in AMD64/I386.
    char cab_list_raw[256] = {0};
    if (!inf_get_value(txt_text, "SetupData", "DriverCabName", cab_list_raw, sizeof(cab_list_raw))) {
        strlcpy(cab_list_raw, "driver.cab", sizeof(cab_list_raw));
    }
    char *cab_names[8] = {0};
    int ncab = split_csv_preserve_empty(cab_list_raw, cab_names, 8);
    // Track which Stage 1 entries are still missing on NTFS (iterate SP cabs newest-first).
    bool *s1_needed = calloc(s1.count, sizeof(bool));
    check(s1_needed != NULL, "s1 needed");
    size_t missing_cnt = 0;
    for (size_t i = 0; i < s1.count; i++) {
        if (!ntfs_file_exists(v, s1.items[i].dst_rel)) {
            s1_needed[i] = true;
            missing_cnt++;
        }
    }
    if (missing_cnt > 0 && ncab > 0) {
        HostCabSys hcs = {
            .sys = {
                .open = hcab_open, .close = hcab_close, .read = hcab_read, .write = hcab_write,
                .seek = hcab_seek, .tell = hcab_tell, .message = mem_msg,
                .alloc = mem_alloc, .free = mem_free, .copy = mem_copy, .null_ptr = NULL
            }
        };
        struct mscab_decompressor *cabd = mspack_create_cab_decompressor(&hcs.sys);
        check(cabd != NULL, "cab decompressor");
        // Search newest Service Pack CAB first (reverse order of DriverCabName=driver.cab,sp2.cab).
        for (int ci = ncab - 1; ci >= 0 && missing_cnt > 0; ci--) {
            if (!cab_names[ci] || !*cab_names[ci]) continue;
            char cab_host[PATH_MAX];
            if (!iso_cache_resolve_file(&cache, img->arch_dir, cab_names[ci], cab_host, sizeof(cab_host), NULL) &&
                !iso_cache_resolve_file(&cache, "I386", cab_names[ci], cab_host, sizeof(cab_host), NULL))
                continue;
            struct mscabd_cabinet *cab = cabd->open(cabd, cab_host);
            if (!cab) continue;
            report_detail("Extracting Service Pack & driver files from %s", cab_names[ci]);
            for (struct mscabd_file *cf = cab->files; cf && missing_cnt > 0; cf = cf->next) {
                if (cancelled && *cancelled) fail("cancelled");
                if (!cf->filename) continue;
                const char *base = strrchr(cf->filename, '\\');
                base = base ? base + 1 : cf->filename;
                bool extracted = false;
                for (size_t i = 0; i < s1.count; i++) {
                    if (!s1_needed[i]) continue;
                    if (strcasecmp(s1.items[i].src_name, base) != 0) continue;
                    if (!extracted) {
                        int err = cabd->extract(cabd, cf, "@mem");
                        if (err != MSPACK_ERR_OK || hcs.out_overflow || !hcs.out_buf) break;
                        extracted = true;
                    }
                    ntfs_write_buffer(v, s1.items[i].dst_rel, hcs.out_buf, hcs.out_size);
                    s1_needed[i] = false;
                    missing_cnt--;
                    copy_ctx_advance(&ctx, 0, "Extracting CAB", s1.items[i].dst_rel);
                }
                if (extracted) {
                    free(hcs.out_buf);
                    hcs.out_buf = NULL;
                    hcs.out_size = hcs.out_cap = 0;
                }
            }
            cabd->close(cabd, cab);
        }
        mspack_destroy_cab_decompressor(cabd);
        free(hcs.out_buf);
    }
    free(s1_needed);
    free(s1_host);
    free(s1_comp);

    // Extract [asmcabs] side-by-side assembly CABs (e.g. asms01.cab -> WINDOWS\WinSxS on XP x64/2003).
    {
        bool in_asmcabs = false;
        const char *p = txt_text;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char line[512];
            if (len >= sizeof(line)) len = sizeof(line) - 1;
            memcpy(line, p, len);
            line[len] = '\0';
            p = nl ? nl + 1 : p + strlen(p);

            strip_comment(line);
            char *s = trim_inplace(line);
            if (!*s) continue;
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) { *rb = '\0'; in_asmcabs = !strcasecmp(trim_inplace(s + 1), "asmcabs"); }
                continue;
            }
            if (!in_asmcabs) continue;
            char *eq = strchr(s, '=');
            if (!eq) continue;
            *eq = '\0';
            char *cab_name = unquote_inplace(s);
            char *ff[4] = {0};
            int nf = split_csv_preserve_empty(eq + 1, ff, 4);
            if (!*cab_name || nf < 2) continue;

            const char *src_dir = dnt_lookup(&dnt, ff[0]);
            if (!src_dir || !*src_dir) src_dir = img->arch_dir;
            char cab_host[PATH_MAX];
            if (!iso_cache_resolve_file(&cache, src_dir, cab_name, cab_host, sizeof(cab_host), NULL) &&
                !iso_cache_resolve_file(&cache, img->arch_dir, cab_name, cab_host, sizeof(cab_host), NULL))
                continue;

            const char *dst_sub = wdt_lookup(&wdt, ff[1]);
            char dst_base[256];
            if (dst_sub && *dst_sub) snprintf(dst_base, sizeof(dst_base), "WINDOWS/%s", dst_sub);
            else strlcpy(dst_base, "WINDOWS/WinSxS", sizeof(dst_base));

            HostCabSys hcs = {
                .sys = {
                    .open = hcab_open, .close = hcab_close, .read = hcab_read, .write = hcab_write,
                    .seek = hcab_seek, .tell = hcab_tell, .message = mem_msg,
                    .alloc = mem_alloc, .free = mem_free, .copy = mem_copy, .null_ptr = NULL
                }
            };
            struct mscab_decompressor *cabd = mspack_create_cab_decompressor(&hcs.sys);
            check(cabd != NULL, "asmcab decompressor");
            struct mscabd_cabinet *cab = cabd->open(cabd, cab_host);
            if (cab) {
                report_detail("Extracting WinSxS assemblies from %s into %s", cab_name, dst_base);
                for (struct mscabd_file *cf = cab->files; cf; cf = cf->next) {
                    if (cancelled && *cancelled) fail("cancelled");
                    if (!cf->filename || !*cf->filename) continue;
                    char rel_member[512];
                    strlcpy(rel_member, cf->filename, sizeof(rel_member));
                    for (char *c = rel_member; *c; c++) if (*c == '\\') *c = '/';
                    char *rm = rel_member;
                    while (*rm == '/') rm++;
                    if (!*rm || strstr(rm, "..") || strchr(rm, ':')) continue;
                    int err = cabd->extract(cabd, cf, "@mem");
                    check(err == MSPACK_ERR_OK && !hcs.out_overflow && hcs.out_buf, cf->filename);
                    char dst_path[PATH_MAX];
                    check(snprintf(dst_path, sizeof(dst_path), "%s/%s", dst_base, rm) < (int)sizeof(dst_path),
                          "asmcab dst");
                    ntfs_write_buffer(v, dst_path, hcs.out_buf, hcs.out_size);
                    free(hcs.out_buf);
                    hcs.out_buf = NULL;
                    hcs.out_size = hcs.out_cap = 0;
                    copy_ctx_advance(&ctx, 0, "Extracting WinSxS", dst_path);
                }
                cabd->close(cabd, cab);
            }
            mspack_destroy_cab_decompressor(cabd);
            free(hcs.out_buf);
        }
    }
    iso_cache_free(&cache);

    if (cache_source) {
        // Optional disc-free mode: stage installation media under \$WIN_NT$.~LS.
        report_detail("Staging local Stage 2 source media into \\$WIN_NT$.~LS");
        const char *folders[] = {"I386", "AMD64", "CMPNENTS", "OEM"};
        for (size_t i = 0; i < sizeof(folders) / sizeof(*folders); i++) {
            char host_dir[PATH_MAX];
            if (!iso_resolve_ci(mountpoint, folders[i], host_dir, sizeof(host_dir)) || !is_directory(host_dir))
                continue;
            char dst_ls[128];
            snprintf(dst_ls, sizeof(dst_ls), "$WIN_NT$.~LS/%s", folders[i]);
            copy_tree_to_ntfs(v, host_dir, dst_ls, &ctx, 0);
            if (!strcmp(folders[i], "OEM")) {
                copy_tree_to_ntfs(v, host_dir, "OEM", &ctx, 0);
            }
        }
        if (has_oem_dir) {
            copy_tree_to_ntfs(v, oem_dir, "$WIN_NT$.~LS/$OEM$", &ctx, 0);
        }
    } else {
        report_detail("Stage 2 will read setup media directly from mounted ISO (\\Device\\CdRom0)");
    }
    if (has_oem_dir) {
        // Apply $OEM$\$$ -> \WINDOWS and $OEM$\$1 -> \ root just like Text-Mode Setup.
        char sub[PATH_MAX];
        if (iso_resolve_ci(oem_dir, "$$", sub, sizeof(sub)) && is_directory(sub))
            copy_tree_to_ntfs(v, sub, "WINDOWS", &ctx, 0);
        if (iso_resolve_ci(oem_dir, "$1", sub, sizeof(sub)) && is_directory(sub))
            copy_tree_to_ntfs(v, sub, "", &ctx, 0);
    }
    free(io_buf);

    if (cancelled && *cancelled) {
        ntfs_umount(v, 0);
        fail("cancelled");
    }
    if (total_bytes) report_progress("extract", total_bytes, total_bytes);

    if (cache_source) apply_ie8_mui_fix(v, mountpoint);

    // Phase 3: Compile offline regf v1.5 registry hives (SYSTEM, SOFTWARE, DEFAULT, userdiff).
    nt5_build_hives(disk, mountpoint, img, txt_text, &cfg, scratch_dir,
                    ntfs_write_buffer_cb, v, cancelled);

    // Phase 4: Stage 2 handoff files + real \NTLDR + \boot.ini + NT52 boot sectors.
    report_progress("boot", 0, 0);
    report_detail("Writing WINDOWS/system32/$winnt$.inf (%s) and WINDOWS/repair/setup.log",
                  cache_source ? "$WIN_NT$.~LS" : "\\Device\\CdRom0");
    write_stage2_winnt_inf(v, mountpoint, img, &cfg, has_oem_dir, cache_source);
    write_repair_setup_log(v, img);
    install_stage2_root_boot_files(v, mountpoint, img, load_id);

    check(!ntfs_umount(v, 0), "unmount NTFS after NT5 deploy");
    free(wdt.items);
    free(dnt.items);
    free(s1.items);
    free(txt_text);

    install_nt52_boot_records(disk, mountpoint, img);
}

void nt5_verify_disk(const Layout *disk, const NT5Image *img, bool cache_source)
{
    report_detail("Verifying NT52 boot sector, NTLDR, kernel, HAL, and registry hives");
    uint8_t vbr[8192];
    get(disk->windows, 0, vbr, sizeof(vbr));
    check(vbr[0] == 0xeb && vbr[1] == 0x52 && vbr[2] == 0x90 &&
          !memcmp(vbr + 3, "NTFS    ", 8) && vbr[510] == 0x55 && vbr[511] == 0xaa &&
          memmem(vbr + 512, sizeof(vbr) - 512, "N\0T\0L\0D\0R\0", 10) != NULL,
          "NT52 NTFS VBR readback");

    select_partition(disk->windows);
    ntfs_volume *v = ntfs_mount("@partition", NTFS_MNT_RDONLY);
    check(v != NULL, "reopen NTFS for NT5 verification");
    NVolClearCaseSensitive(v);

    const char *required[] = {
        "NTLDR",
        "NTDETECT.COM",
        "boot.ini",
        "WINDOWS/inf/layout.inf",
        "WINDOWS/system32/ntoskrnl.exe",
        "WINDOWS/system32/hal.dll",
        "WINDOWS/system32/smss.exe",
        "WINDOWS/system32/winlogon.exe",
        "WINDOWS/system32/setup.exe",
        "WINDOWS/system32/$winnt$.inf",
        "WINDOWS/system32/config/system",
        "WINDOWS/system32/config/software",
        "WINDOWS/system32/config/default",
        "WINDOWS/system32/config/userdiff",
        "WINDOWS/system32/drivers/acpi.sys",
        "WINDOWS/system32/drivers/pci.sys",
        "WINDOWS/system32/drivers/intelide.sys",
        "WINDOWS/system32/drivers/atapi.sys",
        "WINDOWS/system32/drivers/disk.sys",
        "WINDOWS/system32/drivers/ntfs.sys",
        "WINDOWS/system32/drivers/cdrom.sys",
        "WINDOWS/system32/drivers/cdfs.sys",
    };
    for (size_t i = 0; i < sizeof(required) / sizeof(*required); i++) {
        check(ntfs_file_exists(v, required[i]), required[i]);
    }
    if (cache_source) {
        char ls_dosnet[128];
        snprintf(ls_dosnet, sizeof(ls_dosnet), "$WIN_NT$.~LS/%s/DOSNET.INF", img->arch_dir);
        check(ntfs_file_exists(v, ls_dosnet), ls_dosnet);
    } else {
        ntfs_inode *ls_ni = ntfs_pathname_to_inode(v, NULL, "/$WIN_NT$.~LS");
        if (ls_ni) {
            ntfs_inode_close(ls_ni);
            fail("unexpected $WIN_NT$.~LS in mounted-ISO mode");
        }
    }
    check(!ntfs_umount(v, 0), "close verified NT5 NTFS");
    report_detail("NT5 Stage 2 ready (%s): verified boot loader, kernel, drivers, and 4 hives",
                  cache_source ? "cached source" : "mounted ISO");
}
