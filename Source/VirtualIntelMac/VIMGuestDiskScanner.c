#include "VIMGuestDiskScanner.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

#pragma mark - Little/Big Endian Readers

static inline uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static inline uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}
static inline uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline uint64_t rd_be64(const uint8_t *p) {
    return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

static bool pread_full(int fd, void *buf, size_t len, uint64_t off) {
    uint8_t *dst = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, dst + done, len - done, (off_t)(off + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) {
            memset(dst + done, 0, len - done);
            return true;
        }
        done += (size_t)n;
    }
    return true;
}

#pragma mark - Virtual Disk Block Reader (RAW + QCOW2 v2/v3)

#define QCOW2_L2_CACHE_SLOTS 32

typedef struct {
    uint64_t l2_host_off;
    uint64_t *entries; // cluster_size / 8 entries (host-endian)
    uint64_t age;
} Qcow2L2CacheSlot;

typedef struct DiskReader {
    int fd;
    bool is_qcow2;
    uint64_t virtual_size;
    // QCOW2 metadata
    uint32_t cluster_bits;
    uint32_t cluster_size;
    uint32_t l2_entries;
    uint32_t l1_size;
    uint64_t *l1_table; // host-endian
    Qcow2L2CacheSlot l2_cache[QCOW2_L2_CACHE_SLOTS];
    uint64_t l2_clock;
    uint8_t *comp_in_buf;
    uint8_t *comp_out_buf;
    size_t comp_in_cap;
    // Optional backing file (single chain level)
    struct DiskReader *backing;
} DiskReader;

static void disk_reader_close(DiskReader *d) {
    if (!d) return;
    if (d->fd >= 0) close(d->fd);
    free(d->l1_table);
    for (int i = 0; i < QCOW2_L2_CACHE_SLOTS; i++) {
        free(d->l2_cache[i].entries);
    }
    free(d->comp_in_buf);
    free(d->comp_out_buf);
    if (d->backing) {
        disk_reader_close(d->backing);
        free(d->backing);
    }
    memset(d, 0, sizeof(*d));
    d->fd = -1;
}

static bool disk_reader_open(DiskReader *d, const char *path, const char *format_hint, char *err, size_t err_sz) {
    memset(d, 0, sizeof(*d));
    d->fd = open(path, O_RDONLY);
    if (d->fd < 0) {
        snprintf(err, err_sz, "Failed to open disk image: %s", strerror(errno));
        return false;
    }
    struct stat st;
    if (fstat(d->fd, &st) != 0 || st.st_size < 512) {
        snprintf(err, err_sz, "Disk image is too small or unreadable");
        disk_reader_close(d);
        return false;
    }
    uint8_t hdr[104];
    if (!pread_full(d->fd, hdr, sizeof(hdr), 0)) {
        snprintf(err, err_sz, "Failed to read disk header");
        disk_reader_close(d);
        return false;
    }
    bool magic_qcow2 = (hdr[0] == 'Q' && hdr[1] == 'F' && hdr[2] == 'I' && hdr[3] == 0xfb);
    if (magic_qcow2 && (!format_hint || strcmp(format_hint, "raw") != 0)) {
        uint32_t ver = rd_be32(hdr + 4);
        if (ver != 2 && ver != 3) {
            snprintf(err, err_sz, "Unsupported QCOW2 version %u", ver);
            disk_reader_close(d);
            return false;
        }
        uint32_t crypt_method = rd_be32(hdr + 32);
        if (crypt_method != 0) {
            snprintf(err, err_sz, "Encrypted QCOW2 images are not supported");
            disk_reader_close(d);
            return false;
        }
        d->is_qcow2 = true;
        d->cluster_bits = rd_be32(hdr + 20);
        if (d->cluster_bits < 9 || d->cluster_bits > 21) {
            snprintf(err, err_sz, "Invalid QCOW2 cluster_bits %u", d->cluster_bits);
            disk_reader_close(d);
            return false;
        }
        d->cluster_size = 1U << d->cluster_bits;
        d->l2_entries = d->cluster_size / 8;
        d->virtual_size = rd_be64(hdr + 24);
        d->l1_size = rd_be32(hdr + 36);
        uint64_t l1_off = rd_be64(hdr + 40);
        if (d->l1_size == 0 || d->l1_size > (16U << 20)) {
            snprintf(err, err_sz, "Invalid QCOW2 L1 size %u", d->l1_size);
            disk_reader_close(d);
            return false;
        }
        d->l1_table = (uint64_t *)malloc((size_t)d->l1_size * sizeof(uint64_t));
        if (!d->l1_table) {
            snprintf(err, err_sz, "Out of memory allocating QCOW2 L1 table");
            disk_reader_close(d);
            return false;
        }
        if (!pread_full(d->fd, d->l1_table, (size_t)d->l1_size * 8, l1_off)) {
            snprintf(err, err_sz, "Failed to read QCOW2 L1 table");
            disk_reader_close(d);
            return false;
        }
        for (uint32_t i = 0; i < d->l1_size; i++) {
            d->l1_table[i] = rd_be64((const uint8_t *)&d->l1_table[i]);
        }
        // Optional backing file
        uint64_t back_off = rd_be64(hdr + 8);
        uint32_t back_sz = rd_be32(hdr + 16);
        if (back_off > 0 && back_sz > 0 && back_sz < 4096) {
            char back_path[4096];
            if (pread_full(d->fd, back_path, back_sz, back_off)) {
                back_path[back_sz] = '\0';
                char full_back[4096];
                if (back_path[0] == '/') {
                    snprintf(full_back, sizeof(full_back), "%s", back_path);
                } else {
                    const char *slash = strrchr(path, '/');
                    if (slash) {
                        size_t dlen = (size_t)(slash - path);
                        snprintf(full_back, sizeof(full_back), "%.*s/%s", (int)dlen, path, back_path);
                    } else {
                        snprintf(full_back, sizeof(full_back), "%s", back_path);
                    }
                }
                d->backing = (DiskReader *)calloc(1, sizeof(DiskReader));
                if (d->backing) {
                    char berr[128];
                    if (!disk_reader_open(d->backing, full_back, NULL, berr, sizeof(berr))) {
                        free(d->backing);
                        d->backing = NULL;
                    }
                }
            }
        }
    } else {
        d->is_qcow2 = false;
        d->virtual_size = (uint64_t)st.st_size;
    }
    return true;
}

static const uint64_t *qcow2_get_l2(DiskReader *d, uint64_t l2_off) {
    int victim = 0;
    uint64_t oldest = UINT64_MAX;
    for (int i = 0; i < QCOW2_L2_CACHE_SLOTS; i++) {
        if (d->l2_cache[i].entries && d->l2_cache[i].l2_host_off == l2_off) {
            d->l2_cache[i].age = ++d->l2_clock;
            return d->l2_cache[i].entries;
        }
        if (!d->l2_cache[i].entries) {
            victim = i;
            oldest = 0;
            break;
        }
        if (d->l2_cache[i].age < oldest) {
            oldest = d->l2_cache[i].age;
            victim = i;
        }
    }
    if (!d->l2_cache[victim].entries) {
        d->l2_cache[victim].entries = (uint64_t *)malloc((size_t)d->l2_entries * sizeof(uint64_t));
        if (!d->l2_cache[victim].entries) return NULL;
    }
    if (!pread_full(d->fd, d->l2_cache[victim].entries, (size_t)d->l2_entries * 8, l2_off)) {
        return NULL;
    }
    for (uint32_t i = 0; i < d->l2_entries; i++) {
        d->l2_cache[victim].entries[i] = rd_be64((const uint8_t *)&d->l2_cache[victim].entries[i]);
    }
    d->l2_cache[victim].l2_host_off = l2_off;
    d->l2_cache[victim].age = ++d->l2_clock;
    return d->l2_cache[victim].entries;
}

static bool disk_read(DiskReader *d, uint64_t guest_off, void *buf, size_t len) {
    if (len == 0) return true;
    if (guest_off >= d->virtual_size) {
        memset(buf, 0, len);
        return true;
    }
    if (!d->is_qcow2) {
        return pread_full(d->fd, buf, len, guest_off);
    }

    uint8_t *dst = (uint8_t *)buf;
    size_t rem = len;
    uint64_t off = guest_off;

    while (rem > 0) {
        uint64_t cluster_idx = off >> d->cluster_bits;
        uint32_t in_cluster = (uint32_t)(off & (d->cluster_size - 1));
        size_t chunk = d->cluster_size - in_cluster;
        if (chunk > rem) chunk = rem;

        uint64_t l1_idx = cluster_idx / d->l2_entries;
        uint32_t l2_idx = (uint32_t)(cluster_idx % d->l2_entries);
        if (l1_idx >= d->l1_size) {
            memset(dst, 0, chunk);
            dst += chunk; off += chunk; rem -= chunk;
            continue;
        }
        uint64_t l1_ent = d->l1_table[l1_idx] & 0x00fffffffffffe00ULL;
        if (l1_ent == 0) {
            if (d->backing) {
                if (!disk_read(d->backing, off, dst, chunk)) return false;
            } else {
                memset(dst, 0, chunk);
            }
            dst += chunk; off += chunk; rem -= chunk;
            continue;
        }
        const uint64_t *l2 = qcow2_get_l2(d, l1_ent);
        if (!l2) return false;
        uint64_t l2_ent = l2[l2_idx];
        bool compressed = (l2_ent & (1ULL << 62)) != 0;
        if (compressed) {
            uint32_t csize_shift = 62 - (d->cluster_bits - 8);
            uint64_t coff_mask = (1ULL << csize_shift) - 1ULL;
            uint64_t coff = l2_ent & coff_mask;
            uint32_t nb_csectors = (uint32_t)((l2_ent >> csize_shift) & ((1ULL << (62 - csize_shift)) - 1ULL)) + 1U;
            size_t cbytes = (size_t)nb_csectors * 512U - (size_t)(coff & 511ULL);
            if (cbytes > d->comp_in_cap) {
                uint8_t *nb = (uint8_t *)realloc(d->comp_in_buf, cbytes);
                if (!nb) return false;
                d->comp_in_buf = nb;
                d->comp_in_cap = cbytes;
            }
            if (!d->comp_out_buf) {
                d->comp_out_buf = (uint8_t *)malloc(d->cluster_size);
                if (!d->comp_out_buf) return false;
            }
            if (!pread_full(d->fd, d->comp_in_buf, cbytes, coff)) return false;
            z_stream zs;
            memset(&zs, 0, sizeof(zs));
            zs.next_in = d->comp_in_buf;
            zs.avail_in = (uInt)cbytes;
            zs.next_out = d->comp_out_buf;
            zs.avail_out = d->cluster_size;
            if (inflateInit2(&zs, -12) != Z_OK) {
                memset(dst, 0, chunk);
            } else {
                int zrc = inflate(&zs, Z_FINISH);
                inflateEnd(&zs);
                if (zrc != Z_STREAM_END && zrc != Z_OK && zrc != Z_BUF_ERROR) {
                    memset(dst, 0, chunk);
                } else {
                    memcpy(dst, d->comp_out_buf + in_cluster, chunk);
                }
            }
        } else {
            bool zero_flag = (l2_ent & 1ULL) != 0;
            uint64_t host_cluster = l2_ent & 0x00fffffffffffe00ULL;
            if (zero_flag) {
                memset(dst, 0, chunk);
            } else if (host_cluster == 0) {
                if (d->backing) {
                    if (!disk_read(d->backing, off, dst, chunk)) return false;
                } else {
                    memset(dst, 0, chunk);
                }
            } else {
                if (!pread_full(d->fd, dst, chunk, host_cluster + in_cluster)) return false;
            }
        }
        dst += chunk; off += chunk; rem -= chunk;
    }
    return true;
}

#pragma mark - NTFS $MFT Reader

typedef struct {
    uint64_t lcn; // UINT64_MAX for sparse run
    uint64_t len_clusters;
} NtfsRun;

typedef struct {
    NtfsRun *runs;
    size_t count;
    size_t cap;
    uint64_t total_clusters;
} NtfsRunList;

static bool ntfs_parse_runlist(const uint8_t *p, size_t max_len, NtfsRunList *out) {
    memset(out, 0, sizeof(*out));
    size_t pos = 0;
    int64_t cur_lcn = 0;
    while (pos < max_len) {
        uint8_t header = p[pos++];
        if (header == 0) break;
        uint8_t len_bytes = header & 0x0F;
        uint8_t off_bytes = (header >> 4) & 0x0F;
        if (len_bytes == 0 || len_bytes > 8 || off_bytes > 8 || pos + len_bytes + off_bytes > max_len) {
            break;
        }
        uint64_t run_len = 0;
        for (uint8_t i = 0; i < len_bytes; i++) {
            run_len |= ((uint64_t)p[pos++]) << (i * 8);
        }
        uint64_t run_lcn = UINT64_MAX;
        if (off_bytes > 0) {
            int64_t rel = 0;
            for (uint8_t i = 0; i < off_bytes; i++) {
                rel |= ((int64_t)p[pos++]) << (i * 8);
            }
            if (off_bytes < 8 && (rel & (1LL << (off_bytes * 8 - 1)))) {
                rel |= (~0LL) << (off_bytes * 8);
            }
            cur_lcn += rel;
            if (cur_lcn >= 0) run_lcn = (uint64_t)cur_lcn;
        }
        if (out->count == out->cap) {
            size_t ncap = out->cap ? out->cap * 2 : 16;
            NtfsRun *nr = (NtfsRun *)realloc(out->runs, ncap * sizeof(NtfsRun));
            if (!nr) { free(out->runs); memset(out, 0, sizeof(*out)); return false; }
            out->runs = nr;
            out->cap = ncap;
        }
        out->runs[out->count++] = (NtfsRun){.lcn = run_lcn, .len_clusters = run_len};
        out->total_clusters += run_len;
    }
    return out->count > 0;
}

static bool ntfs_apply_fixup(uint8_t *rec, uint32_t rec_size, uint32_t sector_size) {
    if (rec_size < 48 || memcmp(rec, "FILE", 4) != 0) return false;
    uint16_t usa_off = rd_le16(rec + 4);
    uint16_t usa_cnt = rd_le16(rec + 6);
    if (usa_cnt < 2 || (uint32_t)usa_off + (uint32_t)usa_cnt * 2 > rec_size) return false;
    uint16_t usn = rd_le16(rec + usa_off);
    for (uint16_t i = 1; i < usa_cnt; i++) {
        uint32_t end_off = (uint32_t)i * sector_size;
        if (end_off > rec_size || end_off < 2) break;
        if (rd_le16(rec + end_off - 2) != usn) return false;
        rec[end_off - 2] = rec[usa_off + i * 2];
        rec[end_off - 1] = rec[usa_off + i * 2 + 1];
    }
    return true;
}

static char *utf16le_to_utf8(const uint8_t *src, size_t nchars) {
    // Worst-case 3 UTF-8 bytes per UTF-16 code unit
    char *out = (char *)malloc(nchars * 3 + 1);
    if (!out) return NULL;
    size_t w = 0;
    for (size_t i = 0; i < nchars; i++) {
        uint32_t ch = rd_le16(src + i * 2);
        if (ch >= 0xD800 && ch <= 0xDBFF && i + 1 < nchars) {
            uint32_t lo = rd_le16(src + (i + 1) * 2);
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                ch = 0x10000 + (((ch - 0xD800) << 10) | (lo - 0xDC00));
                i++;
            }
        }
        if (ch < 0x80) {
            out[w++] = (char)ch;
        } else if (ch < 0x800) {
            out[w++] = (char)(0xC0 | (ch >> 6));
            out[w++] = (char)(0x80 | (ch & 0x3F));
        } else if (ch < 0x10000) {
            out[w++] = (char)(0xE0 | (ch >> 12));
            out[w++] = (char)(0x80 | ((ch >> 6) & 0x3F));
            out[w++] = (char)(0x80 | (ch & 0x3F));
        } else {
            out[w++] = (char)(0xF0 | (ch >> 18));
            out[w++] = (char)(0x80 | ((ch >> 12) & 0x3F));
            out[w++] = (char)(0x80 | ((ch >> 6) & 0x3F));
            out[w++] = (char)(0x80 | (ch & 0x3F));
        }
    }
    out[w] = '\0';
    return out;
}

static bool ends_with_ci(const char *s, const char *suffix) {
    size_t sl = strlen(s), su = strlen(suffix);
    if (sl < su) return false;
    const char *p = s + (sl - su);
    for (size_t i = 0; i < su; i++) {
        if (tolower((unsigned char)p[i]) != tolower((unsigned char)suffix[i])) return false;
    }
    return true;
}

static bool starts_with_ci(const char *s, const char *prefix) {
    while (*prefix) {
        if (tolower((unsigned char)*s++) != tolower((unsigned char)*prefix++)) return false;
    }
    return true;
}

static bool path_is_under_ci(const char *rel_path, const char *prefix) {
    size_t plen = strlen(prefix);
    if (!starts_with_ci(rel_path, prefix)) return false;
    char next = rel_path[plen];
    return next == '\0' || next == '\\';
}

static bool is_system_rel_dir_path(const char *rel_path) {
    if (!rel_path) return false;
    return path_is_under_ci(rel_path, "\\Windows") ||
           path_is_under_ci(rel_path, "\\$Recycle.Bin") ||
           path_is_under_ci(rel_path, "\\RECYCLER") ||
           path_is_under_ci(rel_path, "\\System Volume Information") ||
           path_is_under_ci(rel_path, "\\ProgramData\\Package Cache") ||
           path_is_under_ci(rel_path, "\\Recovery") ||
           path_is_under_ci(rel_path, "\\PerfLogs") ||
           path_is_under_ci(rel_path, "\\Boot");
}

// Compact directory hash table (MFT record index -> parent index + name)
typedef struct {
    uint64_t mft_id;
    uint64_t parent_id;
    char *name;
} DirEntry;

typedef struct {
    DirEntry *slots;
    size_t cap; // power of 2
    size_t count;
} DirMap;

static void dirmap_init(DirMap *m, size_t initial_cap) {
    m->cap = initial_cap;
    m->count = 0;
    m->slots = (DirEntry *)calloc(m->cap, sizeof(DirEntry));
}

static void dirmap_free(DirMap *m) {
    if (!m->slots) return;
    for (size_t i = 0; i < m->cap; i++) free(m->slots[i].name);
    free(m->slots);
    memset(m, 0, sizeof(*m));
}

static void dirmap_put(DirMap *m, uint64_t id, uint64_t parent, char *owned_name) {
    if (!m->slots || id == 0) { free(owned_name); return; }
    if ((m->count + 1) * 10 >= m->cap * 7) {
        size_t ncap = m->cap * 2;
        DirEntry *ns = (DirEntry *)calloc(ncap, sizeof(DirEntry));
        if (!ns) { free(owned_name); return; }
        for (size_t i = 0; i < m->cap; i++) {
            if (!m->slots[i].name) continue;
            size_t idx = (size_t)((m->slots[i].mft_id * 11400714819323198485ULL) >> 32) & (ncap - 1);
            while (ns[idx].name) idx = (idx + 1) & (ncap - 1);
            ns[idx] = m->slots[i];
        }
        free(m->slots);
        m->slots = ns;
        m->cap = ncap;
    }
    size_t idx = (size_t)((id * 11400714819323198485ULL) >> 32) & (m->cap - 1);
    while (m->slots[idx].name) {
        if (m->slots[idx].mft_id == id) {
            free(m->slots[idx].name);
            m->slots[idx].name = owned_name;
            m->slots[idx].parent_id = parent;
            return;
        }
        idx = (idx + 1) & (m->cap - 1);
    }
    m->slots[idx] = (DirEntry){.mft_id = id, .parent_id = parent, .name = owned_name};
    m->count++;
}

static const DirEntry *dirmap_get(const DirMap *m, uint64_t id) {
    if (!m->slots || id == 0) return NULL;
    size_t idx = (size_t)((id * 11400714819323198485ULL) >> 32) & (m->cap - 1);
    while (m->slots[idx].name) {
        if (m->slots[idx].mft_id == id) return &m->slots[idx];
        idx = (idx + 1) & (m->cap - 1);
    }
    return NULL;
}

typedef struct {
    uint64_t parent_id;
    char *name;
    uint64_t size;
} RawExeCandidate;

static char *reconstruct_dir_path(const DirMap *dirs, uint64_t parent_id, char drive_letter, bool *out_is_sys) {
    const char *parts[32];
    int depth = 0;
    uint64_t cur = parent_id;
    while (cur != 5 && cur != 0 && depth < 32) {
        const DirEntry *de = dirmap_get(dirs, cur);
        if (!de || !de->name) break;
        if (de->name[0] == '$') {
            if (out_is_sys) *out_is_sys = true;
        }
        parts[depth++] = de->name;
        if (de->parent_id == cur) break;
        cur = de->parent_id;
    }
    size_t total = 3; // "C:" + NUL
    for (int i = 0; i < depth; i++) total += 1 + strlen(parts[i]);
    if (depth == 0) total += 1; // "C:\"
    char *path = (char *)malloc(total + 1);
    if (!path) return NULL;
    size_t pos = 0;
    path[pos++] = drive_letter;
    path[pos++] = ':';
    if (depth == 0) {
        path[pos++] = '\\';
    } else {
        for (int i = depth - 1; i >= 0; i--) {
            path[pos++] = '\\';
            size_t len = strlen(parts[i]);
            memcpy(path + pos, parts[i], len);
            pos += len;
        }
    }
    path[pos] = '\0';
    if (out_is_sys) {
        if (is_system_rel_dir_path(path + 2)) {
            *out_is_sys = true;
        }
    }
    return path;
}

static bool scan_ntfs_partition(DiskReader *disk, uint64_t part_off, char drive_letter, VIMGuestExeList *out) {
    uint8_t boot[512];
    if (!disk_read(disk, part_off, boot, sizeof(boot))) return false;
    if (memcmp(boot + 3, "NTFS    ", 8) != 0) return false;

    uint16_t bps = rd_le16(boot + 11);
    uint8_t spc = boot[13];
    if (bps < 512 || bps > 4096 || (bps & (bps - 1)) != 0 || spc == 0) return false;
    uint32_t cluster_bytes = (uint32_t)bps * (uint32_t)spc;
    uint64_t mft_lcn = rd_le64(boot + 48);
    int8_t mft_rec_raw = (int8_t)boot[64];
    uint32_t mft_rec_size = (mft_rec_raw < 0) ? (1U << (unsigned)(-mft_rec_raw)) : ((uint32_t)mft_rec_raw * cluster_bytes);
    if (mft_rec_size < 512 || mft_rec_size > 4096) return false;

    // Read MFT record #0 ($MFT) to discover all $MFT data runs
    uint8_t mft0[4096];
    if (!disk_read(disk, part_off + mft_lcn * cluster_bytes, mft0, mft_rec_size)) return false;
    if (!ntfs_apply_fixup(mft0, mft_rec_size, bps)) return false;

    NtfsRunList mft_runs;
    memset(&mft_runs, 0, sizeof(mft_runs));
    uint64_t mft_data_bytes = 0;

    uint16_t attr_off = rd_le16(mft0 + 20);
    while (attr_off + 16 <= mft_rec_size) {
        uint32_t atype = rd_le32(mft0 + attr_off);
        if (atype == 0xFFFFFFFFU) break;
        uint32_t alen = rd_le32(mft0 + attr_off + 4);
        if (alen < 16 || attr_off + alen > mft_rec_size) break;
        uint8_t non_res = mft0[attr_off + 8];
        uint8_t name_len = mft0[attr_off + 9];
        if (atype == 0x80 && name_len == 0 && non_res == 1 && alen >= 64) {
            uint16_t run_off = rd_le16(mft0 + attr_off + 32);
            mft_data_bytes = rd_le64(mft0 + attr_off + 48);
            if (run_off < alen) {
                ntfs_parse_runlist(mft0 + attr_off + run_off, alen - run_off, &mft_runs);
            }
            break;
        }
        attr_off += (uint16_t)alen;
    }
    if (mft_runs.count == 0) {
        free(mft_runs.runs);
        return false;
    }

    // Cap MFT scan to 1,000,000 records (~1 GB) to protect against malformed disks.
    uint64_t total_records = mft_data_bytes / mft_rec_size;
    if (total_records == 0) total_records = (mft_runs.total_clusters * cluster_bytes) / mft_rec_size;
    if (total_records > 1000000ULL) total_records = 1000000ULL;

    DirMap dirs;
    dirmap_init(&dirs, 16384);

    RawExeCandidate *cands = NULL;
    size_t cand_cnt = 0, cand_cap = 0;

    // Stream MFT runs in 256 KiB chunks for fast sequential I/O
    const size_t chunk_bytes = 256U * 1024U;
    uint8_t *io_buf = (uint8_t *)malloc(chunk_bytes);
    if (!io_buf) {
        dirmap_free(&dirs);
        free(mft_runs.runs);
        return false;
    }

    uint64_t rec_id = 0;
    for (size_t ri = 0; ri < mft_runs.count && rec_id < total_records; ri++) {
        uint64_t run_bytes = mft_runs.runs[ri].len_clusters * cluster_bytes;
        uint64_t run_off = 0;
        if (mft_runs.runs[ri].lcn == UINT64_MAX) {
            rec_id += run_bytes / mft_rec_size;
            continue;
        }
        uint64_t run_disk_off = part_off + mft_runs.runs[ri].lcn * cluster_bytes;
        while (run_off < run_bytes && rec_id < total_records) {
            size_t to_read = chunk_bytes;
            if (run_bytes - run_off < to_read) to_read = (size_t)(run_bytes - run_off);
            // Align down to mft_rec_size
            to_read = (to_read / mft_rec_size) * mft_rec_size;
            if (to_read == 0) break;
            if (!disk_read(disk, run_disk_off + run_off, io_buf, to_read)) break;

            size_t nrecs = to_read / mft_rec_size;
            for (size_t k = 0; k < nrecs && rec_id < total_records; k++, rec_id++) {
                uint8_t *rec = io_buf + k * mft_rec_size;
                if (memcmp(rec, "FILE", 4) != 0) continue;
                uint16_t flags = rd_le16(rec + 22);
                if (!(flags & 0x0001)) continue; // unused
                uint64_t base_ref = rd_le64(rec + 32) & 0x0000FFFFFFFFFFFFULL;
                if (base_ref != 0) continue; // extension record
                if (!ntfs_apply_fixup(rec, mft_rec_size, bps)) continue;

                bool is_dir = (flags & 0x0002) != 0;
                uint64_t best_parent = 0;
                const uint8_t *best_name_u16 = NULL;
                size_t best_name_len = 0;
                int best_ns_score = -1;
                uint64_t file_size = 0;
                bool has_data_size = false;

                uint16_t ao = rd_le16(rec + 20);
                while (ao + 16 <= mft_rec_size) {
                    uint32_t at = rd_le32(rec + ao);
                    if (at == 0xFFFFFFFFU) break;
                    uint32_t al = rd_le32(rec + ao + 4);
                    if (al < 16 || ao + al > mft_rec_size) break;
                    uint8_t nr = rec[ao + 8];
                    if (at == 0x30 && nr == 0 && al >= 24) {
                        uint32_t vlen = rd_le32(rec + ao + 16);
                        uint16_t voff = rd_le16(rec + ao + 20);
                        if (voff + vlen <= al && vlen >= 66) {
                            const uint8_t *fn = rec + ao + voff;
                            uint8_t nlen = fn[64];
                            uint8_t ns = fn[65];
                            if (66U + (uint32_t)nlen * 2U <= vlen && nlen > 0) {
                                // Prefer Win32+DOS (3) > Win32 (1) > POSIX (0) > DOS-only (2)
                                int score = (ns == 3) ? 4 : (ns == 1 ? 3 : (ns == 0 ? 2 : 1));
                                if (score > best_ns_score) {
                                    best_ns_score = score;
                                    best_parent = rd_le64(fn) & 0x0000FFFFFFFFFFFFULL;
                                    best_name_u16 = fn + 66;
                                    best_name_len = nlen;
                                    if (!has_data_size) {
                                        file_size = rd_le64(fn + 48);
                                    }
                                }
                            }
                        }
                    } else if (at == 0x80 && rec[ao + 9] == 0 && !is_dir) {
                        if (nr == 0 && al >= 24) {
                            file_size = rd_le32(rec + ao + 16);
                            has_data_size = true;
                        } else if (nr == 1 && al >= 56) {
                            file_size = rd_le64(rec + ao + 48);
                            has_data_size = true;
                        }
                    }
                    ao += (uint16_t)al;
                }

                if (!best_name_u16 || best_name_len == 0) continue;
                if (is_dir) {
                    char *dname = utf16le_to_utf8(best_name_u16, best_name_len);
                    if (dname) dirmap_put(&dirs, rec_id, best_parent, dname);
                } else if (best_name_len > 4) {
                    // Quick UTF-16LE suffix check for ".exe" before allocating UTF-8!
                    uint16_t c0 = rd_le16(best_name_u16 + (best_name_len - 4) * 2);
                    uint16_t c1 = rd_le16(best_name_u16 + (best_name_len - 3) * 2);
                    uint16_t c2 = rd_le16(best_name_u16 + (best_name_len - 2) * 2);
                    uint16_t c3 = rd_le16(best_name_u16 + (best_name_len - 1) * 2);
                    if (c0 == '.' && (c1 == 'e' || c1 == 'E') && (c2 == 'x' || c2 == 'X') && (c3 == 'e' || c3 == 'E')) {
                        char *fname = utf16le_to_utf8(best_name_u16, best_name_len);
                        if (fname && ends_with_ci(fname, ".exe")) {
                            if (cand_cnt == cand_cap) {
                                size_t ncap = cand_cap ? cand_cap * 2 : 512;
                                RawExeCandidate *nc = (RawExeCandidate *)realloc(cands, ncap * sizeof(RawExeCandidate));
                                if (!nc) { free(fname); continue; }
                                cands = nc;
                                cand_cap = ncap;
                            }
                            cands[cand_cnt++] = (RawExeCandidate){
                                .parent_id = best_parent,
                                .name = fname,
                                .size = file_size,
                            };
                        } else {
                            free(fname);
                        }
                    }
                }
            }
            run_off += to_read;
        }
    }

    out->ntfs_partitions_scanned++;
    out->mft_records_scanned += rec_id;

    // Resolve directory paths for all discovered .exe candidates
    for (size_t i = 0; i < cand_cnt; i++) {
        bool is_sys = false;
        char *dir_path = reconstruct_dir_path(&dirs, cands[i].parent_id, drive_letter, &is_sys);
        if (!dir_path) {
            free(cands[i].name);
            continue;
        }
        if (out->count == out->capacity) {
            size_t ncap = out->capacity ? out->capacity * 2 : 512;
            VIMGuestExeEntry *ni = (VIMGuestExeEntry *)realloc(out->items, ncap * sizeof(VIMGuestExeEntry));
            if (!ni) {
                free(dir_path);
                free(cands[i].name);
                continue;
            }
            out->items = ni;
            out->capacity = ncap;
        }
        out->items[out->count++] = (VIMGuestExeEntry){
            .name = cands[i].name,
            .directory = dir_path,
            .size = cands[i].size,
            .is_system = is_sys,
        };
    }

    free(cands);
    free(io_buf);
    dirmap_free(&dirs);
    free(mft_runs.runs);
    return true;
}

#pragma mark - Partition Table Discovery (MBR + GPT)

static int cmp_exe_entries(const void *a, const void *b) {
    const VIMGuestExeEntry *ea = (const VIMGuestExeEntry *)a;
    const VIMGuestExeEntry *eb = (const VIMGuestExeEntry *)b;
    // Non-system apps first, then alphabetical by filename, then by directory.
    if (ea->is_system != eb->is_system) return ea->is_system ? 1 : -1;
    int c = strcasecmp(ea->name ? ea->name : "", eb->name ? eb->name : "");
    if (c != 0) return c;
    return strcasecmp(ea->directory ? ea->directory : "", eb->directory ? eb->directory : "");
}

bool vim_scan_guest_disk_exes(const char *disk_path, const char *format_hint, VIMGuestExeList *out) {
    memset(out, 0, sizeof(*out));
    if (!disk_path || !disk_path[0]) {
        snprintf(out->error, sizeof(out->error), "No disk path specified");
        return false;
    }
    DiskReader disk;
    if (!disk_reader_open(&disk, disk_path, format_hint, out->error, sizeof(out->error))) {
        return false;
    }

    uint8_t mbr[512];
    if (!disk_read(&disk, 0, mbr, sizeof(mbr))) {
        snprintf(out->error, sizeof(out->error), "Failed to read MBR");
        disk_reader_close(&disk);
        return false;
    }

    char next_drive = 'C';
    // Check if the image itself is a raw unpartitioned NTFS volume
    if (memcmp(mbr + 3, "NTFS    ", 8) == 0) {
        scan_ntfs_partition(&disk, 0, next_drive++, out);
    } else if (mbr[510] == 0x55 && mbr[511] == 0xAA) {
        bool has_gpt_protective = false;
        for (int i = 0; i < 4; i++) {
            if (mbr[446 + i * 16 + 4] == 0xEE) {
                has_gpt_protective = true;
                break;
            }
        }
        if (has_gpt_protective) {
            uint8_t gpt_hdr[512];
            if (disk_read(&disk, 512, gpt_hdr, sizeof(gpt_hdr)) && memcmp(gpt_hdr, "EFI PART", 8) == 0) {
                uint64_t ent_lba = rd_le64(gpt_hdr + 72);
                uint32_t num_ents = rd_le32(gpt_hdr + 80);
                uint32_t ent_sz = rd_le32(gpt_hdr + 84);
                if (num_ents > 128) num_ents = 128;
                if (ent_sz >= 128 && ent_sz <= 512) {
                    uint8_t *ents = (uint8_t *)malloc((size_t)num_ents * ent_sz);
                    if (ents && disk_read(&disk, ent_lba * 512ULL, ents, (size_t)num_ents * ent_sz)) {
                        for (uint32_t i = 0; i < num_ents; i++) {
                            const uint8_t *e = ents + (size_t)i * ent_sz;
                            bool empty = true;
                            for (int b = 0; b < 16; b++) if (e[b]) { empty = false; break; }
                            if (empty) continue;
                            uint64_t first_lba = rd_le64(e + 32);
                            uint64_t last_lba = rd_le64(e + 40);
                            if (first_lba > 0 && last_lba > first_lba) {
                                if (scan_ntfs_partition(&disk, first_lba * 512ULL, next_drive, out)) {
                                    if (next_drive < 'Z') next_drive++;
                                }
                            }
                        }
                    }
                    free(ents);
                }
            }
        } else {
            for (int i = 0; i < 4; i++) {
                const uint8_t *pe = mbr + 446 + i * 16;
                uint8_t ptype = pe[4];
                uint32_t lba = rd_le32(pe + 8);
                uint32_t secs = rd_le32(pe + 12);
                if (ptype != 0 && lba > 0 && secs > 0) {
                    if (scan_ntfs_partition(&disk, (uint64_t)lba * 512ULL, next_drive, out)) {
                        if (next_drive < 'Z') next_drive++;
                    }
                }
            }
        }
    }

    disk_reader_close(&disk);
    if (out->count > 1) {
        qsort(out->items, out->count, sizeof(VIMGuestExeEntry), cmp_exe_entries);
    }
    if (out->ntfs_partitions_scanned == 0) {
        snprintf(out->error, sizeof(out->error), "No readable NTFS partition found in disk image");
        return false;
    }
    return true;
}

void vim_free_guest_exe_list(VIMGuestExeList *list) {
    if (!list) return;
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i].name);
        free(list->items[i].directory);
    }
    free(list->items);
    memset(list, 0, sizeof(*list));
}

#pragma mark - PE Executable Page XXH64 Hash Extractor (HVPRIO01)

// Exact same XXH64 implementation and seed as Source/HybridHypervisor/Sources/CEngine/aot_cache.c
#define VIM_XXH_PAGE_SEED 0x4856444254504147ULL // "HVDBTPAG"
#define VIM_XXH_P1        0x9E3779B185EBCA87ULL
#define VIM_XXH_P2        0xC2B2AE3D27D4EB4FULL
#define VIM_XXH_P3        0x165667B19E3779F9ULL
#define VIM_XXH_P4        0x85EBCA77C2B2AE63ULL
#define VIM_XXH_P5        0x27D4EB2F165667C5ULL

#define VIM_PRIO_MAX_PAGES_PER_EXE         131072U
#define VIM_PRIO_MAX_TOTAL_PAGES           262144U
#define VIM_PRIO_MAX_COMPANION_DLL_BYTES   (32ULL << 20)
#define VIM_PRIO_MAX_COMPANION_TOTAL_BYTES (128ULL << 20)
#define VIM_PRIO_HASH_MAX_PAGES_PER_MOD    8192U
#define VIM_PRIO_HASH_MAX_TOTAL_PAGES      16384U

typedef struct {
    char     magic[8];
    uint32_t version;
    uint32_t count;
} VimHvPrioHeader;

typedef struct {
    uint64_t page_hash;
    uint8_t  tier;
    uint8_t  pad[7];
} VimHvPrioEntry;

_Static_assert(sizeof(VimHvPrioHeader) == 16, "VimHvPrioHeader must be 16 bytes");
_Static_assert(sizeof(VimHvPrioEntry) == 16, "VimHvPrioEntry must be 16 bytes");

static inline uint64_t vim_xxh_rotl64(uint64_t x, int r) {
    return (x << r) | (x >> (64 - r));
}

static inline uint64_t vim_xxh_read64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint32_t vim_xxh_read32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint64_t vim_xxh_round(uint64_t acc, uint64_t input) {
    acc += input * VIM_XXH_P2;
    acc = vim_xxh_rotl64(acc, 31);
    acc *= VIM_XXH_P1;
    return acc;
}

static inline uint64_t vim_xxh_merge_round(uint64_t acc, uint64_t val) {
    val = vim_xxh_round(0, val);
    acc ^= val;
    acc = acc * VIM_XXH_P1 + VIM_XXH_P4;
    return acc;
}

static uint64_t vim_xxh64(const void *data, size_t len, uint64_t seed) {
    const uint8_t *p = (const uint8_t *)data;
    const uint8_t *end = p + len;
    uint64_t h64;

    if (len >= 32) {
        const uint8_t *limit = end - 32;
        uint64_t v1 = seed + VIM_XXH_P1 + VIM_XXH_P2;
        uint64_t v2 = seed + VIM_XXH_P2;
        uint64_t v3 = seed;
        uint64_t v4 = seed - VIM_XXH_P1;
        do {
            v1 = vim_xxh_round(v1, vim_xxh_read64(p)); p += 8;
            v2 = vim_xxh_round(v2, vim_xxh_read64(p)); p += 8;
            v3 = vim_xxh_round(v3, vim_xxh_read64(p)); p += 8;
            v4 = vim_xxh_round(v4, vim_xxh_read64(p)); p += 8;
        } while (p <= limit);

        h64 = vim_xxh_rotl64(v1, 1) + vim_xxh_rotl64(v2, 7) + vim_xxh_rotl64(v3, 12) + vim_xxh_rotl64(v4, 18);
        h64 = vim_xxh_merge_round(h64, v1);
        h64 = vim_xxh_merge_round(h64, v2);
        h64 = vim_xxh_merge_round(h64, v3);
        h64 = vim_xxh_merge_round(h64, v4);
    } else {
        h64 = seed + VIM_XXH_P5;
    }

    h64 += (uint64_t)len;

    while (p + 8 <= end) {
        uint64_t k1 = vim_xxh_round(0, vim_xxh_read64(p));
        h64 ^= k1;
        h64 = vim_xxh_rotl64(h64, 27) * VIM_XXH_P1 + VIM_XXH_P4;
        p += 8;
    }
    if (p + 4 <= end) {
        h64 ^= (uint64_t)vim_xxh_read32(p) * VIM_XXH_P1;
        h64 = vim_xxh_rotl64(h64, 23) * VIM_XXH_P2 + VIM_XXH_P3;
        p += 4;
    }
    while (p < end) {
        h64 ^= (uint64_t)(*p++) * VIM_XXH_P5;
        h64 = vim_xxh_rotl64(h64, 11) * VIM_XXH_P1;
    }

    h64 ^= h64 >> 33;
    h64 *= VIM_XXH_P2;
    h64 ^= h64 >> 29;
    h64 *= VIM_XXH_P3;
    h64 ^= h64 >> 32;
    return h64;
}

static inline uint64_t vim_hash_page_4096(const uint8_t page[4096]) {
    return vim_xxh64(page, 4096, VIM_XXH_PAGE_SEED);
}

static bool page_is_all_zero(const uint8_t page[4096]) {
    uint64_t acc = 0;
    for (size_t i = 0; i < 4096; i += 8) {
        uint64_t v;
        memcpy(&v, page + i, sizeof(v));
        acc |= v;
        if (acc != 0) return false;
    }
    return true;
}

typedef struct {
    uint64_t hash;
    uint8_t  tier; // 0 = empty, 1 = High, 2 = Max
} PrioHashSlot;

typedef struct {
    PrioHashSlot *slots;
    size_t cap; // power of 2
    size_t count;
} PrioHashSet;

static bool prio_set_init(PrioHashSet *s, size_t init_cap) {
    memset(s, 0, sizeof(*s));
    s->slots = (PrioHashSlot *)calloc(init_cap, sizeof(PrioHashSlot));
    if (!s->slots) return false;
    s->cap = init_cap;
    return true;
}

static void prio_set_free(PrioHashSet *s) {
    free(s->slots);
    memset(s, 0, sizeof(*s));
}

static bool prio_set_grow(PrioHashSet *s) {
    size_t ncap = s->cap ? s->cap * 2 : 4096;
    PrioHashSlot *ns = (PrioHashSlot *)calloc(ncap, sizeof(PrioHashSlot));
    if (!ns) return false;
    size_t mask = ncap - 1;
    for (size_t i = 0; i < s->cap; i++) {
        if (s->slots[i].tier == 0) continue;
        size_t idx = (size_t)s->slots[i].hash & mask;
        while (ns[idx].tier != 0) idx = (idx + 1) & mask;
        ns[idx] = s->slots[i];
    }
    free(s->slots);
    s->slots = ns;
    s->cap = ncap;
    return true;
}

static bool prio_set_insert(PrioHashSet *s, uint64_t hash, uint8_t tier) {
    if (tier < 1) return false;
    if (tier > 5) tier = 5;
    if (s->count >= VIM_PRIO_MAX_TOTAL_PAGES) return false;
    if ((s->count + 1) * 10 >= s->cap * 6) {
        if (!prio_set_grow(s)) return false;
    }
    size_t mask = s->cap - 1;
    size_t idx = (size_t)hash & mask;
    while (s->slots[idx].tier != 0) {
        if (s->slots[idx].hash == hash) {
            if (tier > s->slots[idx].tier) s->slots[idx].tier = tier;
            return true;
        }
        idx = (idx + 1) & mask;
    }
    s->slots[idx].hash = hash;
    s->slots[idx].tier = tier;
    s->count++;
    return true;
}

typedef struct {
    char *pattern;      // normalized lowercase with '\' separators
    char *basename;     // pointer into pattern (lowercase)
    size_t pattern_len;
    size_t basename_len;
    bool has_sep;
    bool basename_ascii;
    uint8_t tier;       // 1 = High, 2 = Max
} PrioTargetSpec;

static bool utf16le_equals_ascii_ci(const uint8_t *u16, size_t u16_len, const char *lower_ascii, size_t len) {
    if (u16_len != len) return false;
    for (size_t i = 0; i < len; i++) {
        uint16_t ch = rd_le16(u16 + i * 2);
        if (ch >= 'A' && ch <= 'Z') ch = (uint16_t)(ch + ('a' - 'A'));
        if (ch != (uint8_t)lower_ascii[i]) return false;
    }
    return true;
}

static bool path_matches_suffix_ci(const char *full_path, const char *pattern_lower, size_t pattern_len) {
    size_t flen = strlen(full_path);
    if (flen < pattern_len) return false;
    size_t start = flen - pattern_len;
    if (start > 0 && full_path[start - 1] != '\\' && full_path[start - 1] != '/' && pattern_lower[0] != '\\') {
        return false;
    }
    for (size_t i = 0; i < pattern_len; i++) {
        char fc = full_path[start + i];
        if (fc == '/') fc = '\\';
        else fc = (char)tolower((unsigned char)fc);
        if (fc != pattern_lower[i]) return false;
    }
    return true;
}

typedef struct {
    bool resident;
    uint8_t *res_data;
    uint64_t real_size;
    uint64_t init_size;
    NtfsRunList runs;
} NtfsFileData;

static void ntfs_file_data_free(NtfsFileData *fd) {
    free(fd->res_data);
    free(fd->runs.runs);
    memset(fd, 0, sizeof(*fd));
}

static bool ntfs_read_mft_record(DiskReader *disk,
                                 uint64_t part_off,
                                 uint32_t cluster_bytes,
                                 const NtfsRunList *mft_runs,
                                 uint32_t mft_rec_size,
                                 uint32_t bps,
                                 uint64_t rec_id,
                                 uint8_t *out_rec) {
    uint64_t byte_off = rec_id * (uint64_t)mft_rec_size;
    uint64_t vcn = byte_off / cluster_bytes;
    uint64_t in_cluster = byte_off % cluster_bytes;
    uint64_t cur_vcn = 0;
    for (size_t i = 0; i < mft_runs->count; i++) {
        uint64_t rlen = mft_runs->runs[i].len_clusters;
        if (vcn >= cur_vcn && vcn < cur_vcn + rlen) {
            if (mft_runs->runs[i].lcn == UINT64_MAX) return false;
            uint64_t disk_off = part_off + (mft_runs->runs[i].lcn + (vcn - cur_vcn)) * cluster_bytes + in_cluster;
            // Handle rare case where an MFT record straddles a cluster boundary across runs
            if (in_cluster + mft_rec_size <= cluster_bytes) {
                if (!disk_read(disk, disk_off, out_rec, mft_rec_size)) return false;
            } else {
                size_t first = (size_t)(cluster_bytes - in_cluster);
                if (!disk_read(disk, disk_off, out_rec, first)) return false;
                uint64_t next_vcn = vcn + 1;
                uint64_t nv = 0;
                bool got_second = false;
                for (size_t j = 0; j < mft_runs->count; j++) {
                    uint64_t rl = mft_runs->runs[j].len_clusters;
                    if (next_vcn >= nv && next_vcn < nv + rl) {
                        if (mft_runs->runs[j].lcn == UINT64_MAX) return false;
                        uint64_t off2 = part_off + (mft_runs->runs[j].lcn + (next_vcn - nv)) * cluster_bytes;
                        if (!disk_read(disk, off2, out_rec + first, mft_rec_size - first)) return false;
                        got_second = true;
                        break;
                    }
                    nv += rl;
                }
                if (!got_second) return false;
            }
            return ntfs_apply_fixup(out_rec, mft_rec_size, bps);
        }
        cur_vcn += rlen;
    }
    return false;
}

typedef struct {
    uint64_t lowest_vcn;
    NtfsRunList runs;
} NtfsDataExtent;

static int cmp_data_extent(const void *a, const void *b) {
    const NtfsDataExtent *ea = (const NtfsDataExtent *)a;
    const NtfsDataExtent *eb = (const NtfsDataExtent *)b;
    if (ea->lowest_vcn < eb->lowest_vcn) return -1;
    if (ea->lowest_vcn > eb->lowest_vcn) return 1;
    return 0;
}

static bool ntfs_collect_data_from_record(const uint8_t *rec,
                                          uint32_t mft_rec_size,
                                          NtfsFileData *out,
                                          NtfsDataExtent **extents,
                                          size_t *ext_cnt,
                                          size_t *ext_cap,
                                          bool *out_unsupported) {
    bool found_any = false;
    uint16_t ao = rd_le16(rec + 20);
    while (ao + 16 <= mft_rec_size) {
        uint32_t at = rd_le32(rec + ao);
        if (at == 0xFFFFFFFFU) break;
        uint32_t al = rd_le32(rec + ao + 4);
        if (al < 16 || ao + al > mft_rec_size) break;
        uint8_t nr = rec[ao + 8];
        uint8_t name_len = rec[ao + 9];
        uint16_t aflags = rd_le16(rec + ao + 12);
        if (at == 0x80 && name_len == 0) {
            if ((aflags & 0x0001U) || (aflags & 0x4000U)) {
                *out_unsupported = true;
                return false;
            }
            if (nr == 0 && al >= 24) {
                uint32_t vlen = rd_le32(rec + ao + 16);
                uint16_t voff = rd_le16(rec + ao + 20);
                if (voff + vlen <= al && vlen > 0) {
                    out->resident = true;
                    out->real_size = vlen;
                    out->init_size = vlen;
                    out->res_data = (uint8_t *)malloc(vlen);
                    if (!out->res_data) return false;
                    memcpy(out->res_data, rec + ao + voff, vlen);
                    return true;
                }
            } else if (nr == 1 && al >= 64) {
                uint64_t low_vcn = rd_le64(rec + ao + 16);
                uint16_t run_off = rd_le16(rec + ao + 32);
                if (low_vcn == 0) {
                    out->real_size = rd_le64(rec + ao + 48);
                    out->init_size = rd_le64(rec + ao + 56);
                    if (out->init_size == 0 || out->init_size > out->real_size) {
                        out->init_size = out->real_size;
                    }
                }
                if (run_off < al) {
                    NtfsRunList rl;
                    if (ntfs_parse_runlist(rec + ao + run_off, al - run_off, &rl)) {
                        if (*ext_cnt == *ext_cap) {
                            size_t nc = *ext_cap ? *ext_cap * 2 : 8;
                            NtfsDataExtent *ne = (NtfsDataExtent *)realloc(*extents, nc * sizeof(NtfsDataExtent));
                            if (!ne) { free(rl.runs); return false; }
                            *extents = ne;
                            *ext_cap = nc;
                        }
                        (*extents)[(*ext_cnt)++] = (NtfsDataExtent){.lowest_vcn = low_vcn, .runs = rl};
                        found_any = true;
                    }
                }
            }
        }
        ao += (uint16_t)al;
    }
    return found_any;
}

static bool ntfs_extract_file_data(DiskReader *disk,
                                   uint64_t part_off,
                                   uint32_t cluster_bytes,
                                   const NtfsRunList *mft_runs,
                                   uint32_t mft_rec_size,
                                   uint32_t bps,
                                   uint64_t rec_id,
                                   NtfsFileData *out) {
    memset(out, 0, sizeof(*out));
    uint8_t rec[4096];
    if (!ntfs_read_mft_record(disk, part_off, cluster_bytes, mft_runs, mft_rec_size, bps, rec_id, rec)) {
        return false;
    }
    uint16_t base_flags = rd_le16(rec + 22);
    if (!(base_flags & 0x0001U) || (base_flags & 0x0002U)) {
        return false;
    }

    NtfsDataExtent *extents = NULL;
    size_t ext_cnt = 0, ext_cap = 0;
    bool unsupported = false;

    // Collect $DATA directly present in base MFT record
    (void)ntfs_collect_data_from_record(rec, mft_rec_size, out, &extents, &ext_cnt, &ext_cap, &unsupported);
    if (unsupported) {
        for (size_t i = 0; i < ext_cnt; i++) free(extents[i].runs.runs);
        free(extents);
        ntfs_file_data_free(out);
        return false;
    }
    if (out->resident) {
        for (size_t i = 0; i < ext_cnt; i++) free(extents[i].runs.runs);
        free(extents);
        return true;
    }

    // Check for $ATTRIBUTE_LIST (0x20) referencing extension MFT records with additional $DATA runs
    uint16_t ao = rd_le16(rec + 20);
    while (ao + 16 <= mft_rec_size) {
        uint32_t at = rd_le32(rec + ao);
        if (at == 0xFFFFFFFFU) break;
        uint32_t al = rd_le32(rec + ao + 4);
        if (al < 16 || ao + al > mft_rec_size) break;
        uint8_t nr = rec[ao + 8];
        if (at == 0x20) {
            uint8_t *al_buf = NULL;
            size_t al_len = 0;
            if (nr == 0 && al >= 24) {
                uint32_t vlen = rd_le32(rec + ao + 16);
                uint16_t voff = rd_le16(rec + ao + 20);
                if (voff + vlen <= al && vlen > 0 && vlen <= 65536U) {
                    al_buf = (uint8_t *)malloc(vlen);
                    if (al_buf) { memcpy(al_buf, rec + ao + voff, vlen); al_len = vlen; }
                }
            } else if (nr == 1 && al >= 64) {
                uint16_t roff = rd_le16(rec + ao + 32);
                uint64_t rsz = rd_le64(rec + ao + 48);
                if (roff < al && rsz > 0 && rsz <= 65536U) {
                    NtfsRunList al_runs;
                    if (ntfs_parse_runlist(rec + ao + roff, al - roff, &al_runs)) {
                        al_buf = (uint8_t *)calloc(1, (size_t)rsz);
                        if (al_buf) {
                            size_t done = 0;
                            for (size_t r = 0; r < al_runs.count && done < (size_t)rsz; r++) {
                                size_t chunk = (size_t)(al_runs.runs[r].len_clusters * cluster_bytes);
                                if (chunk > (size_t)rsz - done) chunk = (size_t)rsz - done;
                                if (al_runs.runs[r].lcn != UINT64_MAX) {
                                    (void)disk_read(disk, part_off + al_runs.runs[r].lcn * cluster_bytes, al_buf + done, chunk);
                                }
                                done += chunk;
                            }
                            al_len = (size_t)rsz;
                        }
                        free(al_runs.runs);
                    }
                }
            }
            if (al_buf && al_len >= 26) {
                uint64_t seen_recs[64];
                size_t seen_cnt = 0;
                seen_recs[seen_cnt++] = rec_id;
                size_t pos = 0;
                uint8_t ext_rec[4096];
                while (pos + 26 <= al_len) {
                    uint32_t etype = rd_le32(al_buf + pos);
                    uint16_t elen = rd_le16(al_buf + pos + 4);
                    uint8_t ename_len = al_buf[pos + 6];
                    if (elen < 26 || pos + elen > al_len) break;
                    if (etype == 0x80 && ename_len == 0) {
                        uint64_t target_id = rd_le64(al_buf + pos + 16) & 0x0000FFFFFFFFFFFFULL;
                        bool dup = false;
                        for (size_t s = 0; s < seen_cnt; s++) {
                            if (seen_recs[s] == target_id) { dup = true; break; }
                        }
                        if (!dup && seen_cnt < 64) {
                            seen_recs[seen_cnt++] = target_id;
                            if (ntfs_read_mft_record(disk, part_off, cluster_bytes, mft_runs, mft_rec_size, bps, target_id, ext_rec)) {
                                (void)ntfs_collect_data_from_record(ext_rec, mft_rec_size, out, &extents, &ext_cnt, &ext_cap, &unsupported);
                                if (unsupported) break;
                            }
                        }
                    }
                    pos += elen;
                }
            }
            free(al_buf);
            break;
        }
        ao += (uint16_t)al;
    }

    if (unsupported || (ext_cnt == 0 && !out->resident)) {
        for (size_t i = 0; i < ext_cnt; i++) free(extents[i].runs.runs);
        free(extents);
        ntfs_file_data_free(out);
        return false;
    }

    if (!out->resident) {
        if (ext_cnt > 1) qsort(extents, ext_cnt, sizeof(NtfsDataExtent), cmp_data_extent);
        size_t total_runs = 0;
        for (size_t i = 0; i < ext_cnt; i++) total_runs += extents[i].runs.count;
        out->runs.runs = (NtfsRun *)malloc(total_runs * sizeof(NtfsRun));
        if (!out->runs.runs) {
            for (size_t i = 0; i < ext_cnt; i++) free(extents[i].runs.runs);
            free(extents);
            ntfs_file_data_free(out);
            return false;
        }
        size_t w = 0;
        uint64_t total_c = 0;
        for (size_t i = 0; i < ext_cnt; i++) {
            for (size_t j = 0; j < extents[i].runs.count; j++) {
                out->runs.runs[w++] = extents[i].runs.runs[j];
                total_c += extents[i].runs.runs[j].len_clusters;
            }
            free(extents[i].runs.runs);
        }
        out->runs.count = w;
        out->runs.cap = total_runs;
        out->runs.total_clusters = total_c;
        if (out->real_size == 0) {
            out->real_size = total_c * cluster_bytes;
            out->init_size = out->real_size;
        }
    } else {
        for (size_t i = 0; i < ext_cnt; i++) free(extents[i].runs.runs);
    }
    free(extents);
    return out->real_size > 0;
}

static bool ntfs_file_read(DiskReader *disk,
                           uint64_t part_off,
                           uint32_t cluster_bytes,
                           const NtfsFileData *fd,
                           uint64_t file_off,
                           void *buf,
                           size_t len) {
    if (len == 0) return true;
    uint8_t *dst = (uint8_t *)buf;
    if (file_off >= fd->init_size) {
        memset(dst, 0, len);
        return true;
    }
    size_t valid_len = len;
    if (file_off + valid_len > fd->init_size) {
        valid_len = (size_t)(fd->init_size - file_off);
        memset(dst + valid_len, 0, len - valid_len);
    }
    if (fd->resident) {
        memcpy(dst, fd->res_data + file_off, valid_len);
        return true;
    }

    size_t rem = valid_len;
    uint64_t cur = file_off;
    uint64_t run_byte_start = 0;
    size_t ri = 0;
    while (ri < fd->runs.count && rem > 0) {
        uint64_t run_bytes = fd->runs.runs[ri].len_clusters * (uint64_t)cluster_bytes;
        uint64_t run_byte_end = run_byte_start + run_bytes;
        if (cur < run_byte_end) {
            uint64_t in_run = cur - run_byte_start;
            size_t chunk = (size_t)(run_bytes - in_run);
            if (chunk > rem) chunk = rem;
            if (fd->runs.runs[ri].lcn == UINT64_MAX) {
                memset(dst, 0, chunk);
            } else {
                uint64_t disk_off = part_off + fd->runs.runs[ri].lcn * (uint64_t)cluster_bytes + in_run;
                if (!disk_read(disk, disk_off, dst, chunk)) return false;
            }
            dst += chunk;
            cur += chunk;
            rem -= chunk;
        }
        if (cur >= run_byte_end) {
            run_byte_start = run_byte_end;
            ri++;
        }
    }
    if (rem > 0) memset(dst, 0, rem);
    return true;
}

static bool pe_hash_executable_pages(DiskReader *disk,
                                     uint64_t part_off,
                                     uint32_t cluster_bytes,
                                     const NtfsFileData *fd,
                                     uint8_t tier,
                                     size_t max_mod_pages,
                                     size_t max_total_pages,
                                     PrioHashSet *out_set,
                                     uint8_t *scratch_256k) {
    if (fd->real_size < 128) return false;
    uint8_t dos[64];
    if (!ntfs_file_read(disk, part_off, cluster_bytes, fd, 0, dos, sizeof(dos))) return false;
    if (dos[0] != 'M' || dos[1] != 'Z') return false;
    uint32_t e_lfanew = rd_le32(dos + 60);
    if (e_lfanew < 64 || (uint64_t)e_lfanew + 24ULL > fd->real_size || e_lfanew > (16U << 20)) return false;

    uint8_t coff[24];
    if (!ntfs_file_read(disk, part_off, cluster_bytes, fd, e_lfanew, coff, sizeof(coff))) return false;
    if (memcmp(coff, "PE\0\0", 4) != 0) return false;
    uint16_t machine = rd_le16(coff + 4);
    if (machine != 0x014CU && machine != 0x8664U) return false; // x86 / x86-64 only
    uint16_t num_secs = rd_le16(coff + 6);
    uint16_t opt_sz = rd_le16(coff + 20);
    if (num_secs == 0 || num_secs > 128 || opt_sz < 68 || opt_sz > 4096) return false;

    uint64_t opt_off = (uint64_t)e_lfanew + 24ULL;
    if (opt_off + opt_sz > fd->real_size) return false;
    uint8_t opt_hdr[68];
    if (!ntfs_file_read(disk, part_off, cluster_bytes, fd, opt_off, opt_hdr, sizeof(opt_hdr))) return false;
    uint16_t opt_magic = rd_le16(opt_hdr);
    if (opt_magic != 0x010BU && opt_magic != 0x020BU) return false; // PE32 or PE32+
    uint32_t sec_align = rd_le32(opt_hdr + 32);
    uint32_t file_align = rd_le32(opt_hdr + 36);
    (void)file_align;
    if (sec_align == 0) sec_align = 4096U;

    uint64_t sec_tbl_off = opt_off + opt_sz;
    size_t sec_tbl_bytes = (size_t)num_secs * 40U;
    if (sec_tbl_off + sec_tbl_bytes > fd->real_size) return false;
    uint8_t sec_tbl[128 * 40];
    if (!ntfs_file_read(disk, part_off, cluster_bytes, fd, sec_tbl_off, sec_tbl, sec_tbl_bytes)) return false;

    size_t exe_pages_hashed = 0;
    uint8_t page[4096];

    if (max_mod_pages == 0) max_mod_pages = VIM_PRIO_MAX_PAGES_PER_EXE;
    if (max_total_pages == 0) max_total_pages = VIM_PRIO_MAX_TOTAL_PAGES;

    for (uint16_t s = 0; s < num_secs && exe_pages_hashed < max_mod_pages && out_set->count < max_total_pages; s++) {
        const uint8_t *sh = sec_tbl + (size_t)s * 40U;
        uint32_t virt_sz = rd_le32(sh + 8);
        uint32_t virt_addr = rd_le32(sh + 12);
        uint32_t raw_sz = rd_le32(sh + 16);
        uint32_t raw_off = rd_le32(sh + 20);
        uint32_t chars = rd_le32(sh + 36);

        // Executable or code section (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)
        if ((chars & (0x20000000U | 0x00000020U)) == 0) continue;

        uint64_t mapped_sz = virt_sz ? (uint64_t)virt_sz : (uint64_t)raw_sz;
        if (mapped_sz == 0) continue;

        uint64_t init_sz = (raw_sz < mapped_sz) ? (uint64_t)raw_sz : mapped_sz;
        if ((uint64_t)raw_off >= fd->real_size) {
            init_sz = 0;
        } else if ((uint64_t)raw_off + init_sz > fd->real_size) {
            init_sz = fd->real_size - (uint64_t)raw_off;
        }
        if (init_sz == 0) continue;

        if (sec_align < 4096U) {
            // Low-alignment PE: Windows maps the raw file 1:1 from offset 0.
            uint64_t p_start = (uint64_t)virt_addr & ~0xFFFULL;
            uint64_t p_end = ((uint64_t)virt_addr + mapped_sz + 0xFFFULL) & ~0xFFFULL;
            for (uint64_t vp = p_start; vp < p_end && exe_pages_hashed < max_mod_pages && out_set->count < max_total_pages; vp += 4096ULL) {
                memset(page, 0, sizeof(page));
                if (!ntfs_file_read(disk, part_off, cluster_bytes, fd, vp, page, sizeof(page))) break;
                if (page_is_all_zero(page)) continue;
                uint64_t h = vim_hash_page_4096(page);
                if (prio_set_insert(out_set, h, tier)) exe_pages_hashed++;
            }
            continue;
        }

        // Standard 4KB-aligned PE section mapping: reconstruct each 4096-byte virtual page in batched 256 KiB reads.
        uint64_t sec_va = (uint64_t)virt_addr;
        uint64_t init_end = sec_va + init_sz;
        uint64_t first_page = sec_va & ~0xFFFULL;
        uint64_t last_init_page = (init_end + 0xFFFULL) & ~0xFFFULL;

        if ((sec_va & 0xFFFULL) == 0 && scratch_256k != NULL) {
            // Fast path: 4KB-aligned section (99.99% of PE32/PE32+ binaries) -> batched 256 KiB reads.
            const uint64_t batch_bytes = 256ULL * 1024ULL;
            uint64_t off_in_sec = 0;
            while (off_in_sec < init_sz && exe_pages_hashed < max_mod_pages && out_set->count < max_total_pages) {
                uint64_t rem = init_sz - off_in_sec;
                size_t to_read = (rem > batch_bytes) ? (size_t)batch_bytes : (size_t)rem;
                size_t padded = (to_read + 4095U) & ~(size_t)4095U;
                if (padded > to_read) memset(scratch_256k + to_read, 0, padded - to_read);
                if (!ntfs_file_read(disk, part_off, cluster_bytes, fd, (uint64_t)raw_off + off_in_sec, scratch_256k, to_read)) break;
                for (size_t p_off = 0; p_off < padded && exe_pages_hashed < max_mod_pages && out_set->count < max_total_pages; p_off += 4096U) {
                    const uint8_t *pg = scratch_256k + p_off;
                    if (page_is_all_zero(pg)) continue;
                    uint64_t h = vim_hash_page_4096(pg);
                    if (prio_set_insert(out_set, h, tier)) exe_pages_hashed++;
                }
                off_in_sec += to_read;
            }
        } else {
            // General path (non-4KB-aligned VirtualAddress)
            for (uint64_t vp = first_page; vp < last_init_page && exe_pages_hashed < max_mod_pages && out_set->count < max_total_pages; vp += 4096ULL) {
                memset(page, 0, sizeof(page));
                uint64_t c_start = (vp > sec_va) ? vp : sec_va;
                uint64_t c_end = (vp + 4096ULL < init_end) ? (vp + 4096ULL) : init_end;
                if (c_end > c_start) {
                    size_t dst_off = (size_t)(c_start - vp);
                    uint64_t src_off = (uint64_t)raw_off + (c_start - sec_va);
                    size_t clen = (size_t)(c_end - c_start);
                    if (!ntfs_file_read(disk, part_off, cluster_bytes, fd, src_off, page + dst_off, clen)) break;
                }
                if (page_is_all_zero(page)) continue;
                uint64_t h = vim_hash_page_4096(page);
                if (prio_set_insert(out_set, h, tier)) exe_pages_hashed++;
            }
        }
    }
    return true;
}

// Flat string arena for zero-fragmentation filename storage during MFT scans.
typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} StrArena;

static bool arena_init(StrArena *a, size_t init_cap) {
    memset(a, 0, sizeof(*a));
    a->buf = (char *)malloc(init_cap);
    if (!a->buf) return false;
    a->cap = init_cap;
    return true;
}

static void arena_free(StrArena *a) {
    free(a->buf);
    memset(a, 0, sizeof(*a));
}

static bool arena_append_utf16le(StrArena *a,
                                 const uint8_t *src,
                                 size_t nchars,
                                 uint32_t *out_off,
                                 uint16_t *out_len) {
    size_t max_need = nchars * 3U + 1U;
    if (a->len > (size_t)UINT32_MAX - max_need - 16U) return false;
    if (a->len + max_need > a->cap) {
        size_t ncap = a->cap ? a->cap * 2U : (256U * 1024U);
        while (ncap < a->len + max_need) ncap *= 2U;
        char *nb = (char *)realloc(a->buf, ncap);
        if (!nb) return false;
        a->buf = nb;
        a->cap = ncap;
    }
    size_t start = a->len;
    char *dst = a->buf + start;
    size_t w = 0;
    for (size_t i = 0; i < nchars; i++) {
        uint32_t ch = rd_le16(src + i * 2U);
        if (ch >= 0xD800U && ch <= 0xDBFFU && i + 1U < nchars) {
            uint32_t lo = rd_le16(src + (i + 1U) * 2U);
            if (lo >= 0xDC00U && lo <= 0xDFFFU) {
                ch = 0x10000U + (((ch - 0xD800U) << 10) | (lo - 0xDC00U));
                i++;
            }
        }
        if (ch < 0x80U) {
            dst[w++] = (char)ch;
        } else if (ch < 0x800U) {
            dst[w++] = (char)(0xC0U | (ch >> 6));
            dst[w++] = (char)(0x80U | (ch & 0x3FU));
        } else if (ch < 0x10000U) {
            dst[w++] = (char)(0xE0U | (ch >> 12));
            dst[w++] = (char)(0x80U | ((ch >> 6) & 0x3FU));
            dst[w++] = (char)(0x80U | (ch & 0x3FU));
        } else {
            dst[w++] = (char)(0xF0U | (ch >> 18));
            dst[w++] = (char)(0x80U | ((ch >> 12) & 0x3FU));
            dst[w++] = (char)(0x80U | ((ch >> 6) & 0x3FU));
            dst[w++] = (char)(0x80U | (ch & 0x3FU));
        }
    }
    dst[w] = '\0';
    a->len = start + w + 1U;
    *out_off = (uint32_t)start;
    *out_len = (uint16_t)(w > 65535U ? 65535U : w);
    return true;
}

static bool utf16le_ends_with_dll_ci(const uint8_t *u16, size_t nchars) {
    if (nchars <= 4U) return false;
    uint16_t c0 = rd_le16(u16 + (nchars - 4U) * 2U);
    uint16_t c1 = rd_le16(u16 + (nchars - 3U) * 2U);
    uint16_t c2 = rd_le16(u16 + (nchars - 2U) * 2U);
    uint16_t c3 = rd_le16(u16 + (nchars - 1U) * 2U);
    return c0 == '.' && (c1 == 'd' || c1 == 'D') && (c2 == 'l' || c2 == 'L') && (c3 == 'l' || c3 == 'L');
}

typedef struct {
    uint64_t rec_id;
    uint64_t parent_id;
    uint64_t file_size;
    uint32_t name_off;
    uint16_t name_len;
} DllLink;

typedef struct {
    uint64_t key_hash;
    uint32_t idx_plus_1; // 0 = empty, else index in all_dlls + 1
} DllMapSlot;

typedef struct {
    DllMapSlot *slots;
    size_t cap; // power of 2
} DllByParentName;

static uint64_t hash_parent_name_ci(uint64_t parent_id, const char *name) {
    uint64_t h = 14695981039346656037ULL ^ (parent_id * 11400714819323198485ULL);
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        h ^= (uint64_t)(unsigned char)tolower(*p);
        h *= 1099511628211ULL;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}

static bool dllmap_build(DllByParentName *m, const DllLink *dlls, size_t cnt, const StrArena *arena) {
    memset(m, 0, sizeof(*m));
    size_t cap = 1024U;
    while (cap < cnt * 2U) cap *= 2U;
    m->slots = (DllMapSlot *)calloc(cap, sizeof(DllMapSlot));
    if (!m->slots) return false;
    m->cap = cap;
    size_t mask = cap - 1U;
    for (size_t i = 0; i < cnt; i++) {
        const char *name = arena->buf + dlls[i].name_off;
        uint64_t h = hash_parent_name_ci(dlls[i].parent_id, name);
        size_t idx = (size_t)h & mask;
        while (m->slots[idx].idx_plus_1 != 0) {
            const DllLink *ex = &dlls[m->slots[idx].idx_plus_1 - 1U];
            if (ex->parent_id == dlls[i].parent_id &&
                strcasecmp(arena->buf + ex->name_off, name) == 0) {
                goto next_dll;
            }
            idx = (idx + 1U) & mask;
        }
        m->slots[idx].key_hash = h;
        m->slots[idx].idx_plus_1 = (uint32_t)(i + 1U);
    next_dll:;
    }
    return true;
}

static void dllmap_free(DllByParentName *m) {
    free(m->slots);
    memset(m, 0, sizeof(*m));
}

static const DllLink *dllmap_find(const DllByParentName *m,
                                  const DllLink *dlls,
                                  const StrArena *arena,
                                  uint64_t parent_id,
                                  const char *name) {
    if (!m->slots || m->cap == 0 || parent_id == 0 || !name || !name[0]) return NULL;
    uint64_t h = hash_parent_name_ci(parent_id, name);
    size_t mask = m->cap - 1U;
    size_t idx = (size_t)h & mask;
    while (m->slots[idx].idx_plus_1 != 0) {
        if (m->slots[idx].key_hash == h) {
            const DllLink *cand = &dlls[m->slots[idx].idx_plus_1 - 1U];
            if (cand->parent_id == parent_id &&
                strcasecmp(arena->buf + cand->name_off, name) == 0) {
                return cand;
            }
        }
        idx = (idx + 1U) & mask;
    }
    return NULL;
}

typedef struct {
    uint64_t dir_id;
    uint8_t tier; // 0 = empty, 1 = High, 2 = Max
} DirTierSlot;

typedef struct {
    DirTierSlot *slots;
    size_t cap;
    size_t count;
} DirTierMap;

static bool dirtier_init(DirTierMap *m, size_t init_cap) {
    memset(m, 0, sizeof(*m));
    m->slots = (DirTierSlot *)calloc(init_cap, sizeof(DirTierSlot));
    if (!m->slots) return false;
    m->cap = init_cap;
    return true;
}

static void dirtier_free(DirTierMap *m) {
    free(m->slots);
    memset(m, 0, sizeof(*m));
}

static bool dirtier_put(DirTierMap *m, uint64_t dir_id, uint8_t tier) {
    if (!m->slots || dir_id == 0 || tier == 0) return false;
    if ((m->count + 1U) * 10U >= m->cap * 7U) {
        size_t ncap = m->cap * 2U;
        DirTierSlot *ns = (DirTierSlot *)calloc(ncap, sizeof(DirTierSlot));
        if (!ns) return false;
        size_t nmask = ncap - 1U;
        for (size_t i = 0; i < m->cap; i++) {
            if (m->slots[i].tier == 0) continue;
            size_t idx = (size_t)((m->slots[i].dir_id * 11400714819323198485ULL) >> 32) & nmask;
            while (ns[idx].tier != 0) idx = (idx + 1U) & nmask;
            ns[idx] = m->slots[i];
        }
        free(m->slots);
        m->slots = ns;
        m->cap = ncap;
    }
    size_t mask = m->cap - 1U;
    size_t idx = (size_t)((dir_id * 11400714819323198485ULL) >> 32) & mask;
    while (m->slots[idx].tier != 0) {
        if (m->slots[idx].dir_id == dir_id) {
            if (tier > m->slots[idx].tier) m->slots[idx].tier = tier;
            return true;
        }
        idx = (idx + 1U) & mask;
    }
    m->slots[idx].dir_id = dir_id;
    m->slots[idx].tier = tier;
    m->count++;
    return true;
}

static uint8_t dirtier_get(const DirTierMap *m, uint64_t dir_id) {
    if (!m->slots || dir_id == 0) return 0;
    size_t mask = m->cap - 1U;
    size_t idx = (size_t)((dir_id * 11400714819323198485ULL) >> 32) & mask;
    while (m->slots[idx].tier != 0) {
        if (m->slots[idx].dir_id == dir_id) return m->slots[idx].tier;
        idx = (idx + 1U) & mask;
    }
    return 0;
}

// Small 16 KiB single-window cache over ntfs_file_read for fast PE header & import table parsing.
typedef struct {
    DiskReader *disk;
    uint64_t part_off;
    uint32_t cluster_bytes;
    const NtfsFileData *fd;
    uint64_t win_off;
    size_t win_len;
    uint8_t buf[16384];
} PeBufferedReader;

static void pe_buf_init(PeBufferedReader *r,
                        DiskReader *disk,
                        uint64_t part_off,
                        uint32_t cluster_bytes,
                        const NtfsFileData *fd) {
    r->disk = disk;
    r->part_off = part_off;
    r->cluster_bytes = cluster_bytes;
    r->fd = fd;
    r->win_off = 0;
    r->win_len = 0;
}

static bool pe_buf_read(PeBufferedReader *r, uint64_t off, void *dst, size_t len) {
    if (len == 0) return true;
    if (off >= r->fd->real_size || len > r->fd->real_size - off) return false;
    if (r->win_len > 0 && off >= r->win_off && off + len <= r->win_off + r->win_len) {
        memcpy(dst, r->buf + (off - r->win_off), len);
        return true;
    }
    if (len <= sizeof(r->buf) / 2U) {
        uint64_t woff = off & ~4095ULL;
        uint64_t avail = r->fd->real_size - woff;
        size_t wlen = (avail > sizeof(r->buf)) ? sizeof(r->buf) : (size_t)avail;
        if (off + len > woff + wlen) {
            woff = off;
            avail = r->fd->real_size - woff;
            wlen = (avail > sizeof(r->buf)) ? sizeof(r->buf) : (size_t)avail;
        }
        if (!ntfs_file_read(r->disk, r->part_off, r->cluster_bytes, r->fd, woff, r->buf, wlen)) {
            r->win_len = 0;
            return false;
        }
        r->win_off = woff;
        r->win_len = wlen;
        memcpy(dst, r->buf + (off - r->win_off), len);
        return true;
    }
    return ntfs_file_read(r->disk, r->part_off, r->cluster_bytes, r->fd, off, dst, len);
}

typedef struct {
    bool valid;
    bool is_pe64;
    bool is_dll_flag;
    uint64_t file_size;
} PeHeaderInfo;

typedef struct {
    char **names;
    size_t count;
    size_t cap;
} PeImportList;

static void pe_import_list_free(PeImportList *l) {
    if (!l) return;
    for (size_t i = 0; i < l->count; i++) free(l->names[i]);
    free(l->names);
    memset(l, 0, sizeof(*l));
}

static void pe_import_list_add(PeImportList *l, const char *raw_name) {
    if (!l || !raw_name || !raw_name[0]) return;
    // Strip any accidental path prefix
    const char *base = raw_name;
    for (const char *p = raw_name; *p; p++) {
        if (*p == '\\' || *p == '/') base = p + 1;
    }
    size_t blen = strlen(base);
    if (blen == 0 || blen > 240U) return;
    for (size_t i = 0; i < blen; i++) {
        unsigned char c = (unsigned char)base[i];
        if (c < 0x20U || c > 0x7EU) return;
    }
    bool need_ext = (strchr(base, '.') == NULL);
    char norm[256];
    if (need_ext) {
        snprintf(norm, sizeof(norm), "%s.dll", base);
    } else {
        snprintf(norm, sizeof(norm), "%s", base);
    }
    for (size_t i = 0; i < l->count; i++) {
        if (strcasecmp(l->names[i], norm) == 0) return;
    }
    if (l->count >= 512U) return;
    if (l->count == l->cap) {
        size_t nc = l->cap ? l->cap * 2U : 32U;
        char **nn = (char **)realloc(l->names, nc * sizeof(char *));
        if (!nn) return;
        l->names = nn;
        l->cap = nc;
    }
    char *dup = strdup(norm);
    if (!dup) return;
    l->names[l->count++] = dup;
}

static uint64_t pe_rva_to_file_off(const uint8_t *sec_tbl,
                                   uint16_t num_secs,
                                   uint32_t sec_align,
                                   uint32_t size_of_headers,
                                   uint64_t file_size,
                                   uint32_t rva,
                                   uint64_t *out_avail) {
    if (out_avail) *out_avail = 0;
    if (sec_align < 4096U) {
        if ((uint64_t)rva >= file_size) return UINT64_MAX;
        if (out_avail) *out_avail = file_size - (uint64_t)rva;
        return (uint64_t)rva;
    }
    for (uint16_t s = 0; s < num_secs; s++) {
        const uint8_t *sh = sec_tbl + (size_t)s * 40U;
        uint32_t virt_sz = rd_le32(sh + 8);
        uint32_t virt_addr = rd_le32(sh + 12);
        uint32_t raw_sz = rd_le32(sh + 16);
        uint32_t raw_off = rd_le32(sh + 20);
        uint64_t vspan = virt_sz ? (uint64_t)virt_sz : (uint64_t)raw_sz;
        if ((uint64_t)raw_sz > vspan) vspan = (uint64_t)raw_sz;
        if ((uint64_t)rva >= (uint64_t)virt_addr && (uint64_t)rva < (uint64_t)virt_addr + vspan) {
            uint64_t delta = (uint64_t)rva - (uint64_t)virt_addr;
            if (delta >= (uint64_t)raw_sz) return UINT64_MAX;
            uint64_t foff = (uint64_t)raw_off + delta;
            if (foff >= file_size) return UINT64_MAX;
            uint64_t avail = (uint64_t)raw_sz - delta;
            if (foff + avail > file_size) avail = file_size - foff;
            if (out_avail) *out_avail = avail;
            return foff;
        }
    }
    if (rva < size_of_headers && (uint64_t)rva < file_size) {
        uint64_t avail = (uint64_t)size_of_headers - (uint64_t)rva;
        if ((uint64_t)rva + avail > file_size) avail = file_size - (uint64_t)rva;
        if (out_avail) *out_avail = avail;
        return (uint64_t)rva;
    }
    return UINT64_MAX;
}

static void pe_read_import_name_at_rva(PeBufferedReader *br,
                                       const uint8_t *sec_tbl,
                                       uint16_t num_secs,
                                       uint32_t sec_align,
                                       uint32_t size_of_headers,
                                       uint32_t name_rva,
                                       PeImportList *out_imports) {
    uint64_t avail = 0;
    uint64_t foff = pe_rva_to_file_off(sec_tbl, num_secs, sec_align, size_of_headers,
                                       br->fd->real_size, name_rva, &avail);
    if (foff == UINT64_MAX || avail == 0) return;
    size_t to_read = (avail > 255U) ? 255U : (size_t)avail;
    char name_buf[256];
    if (!pe_buf_read(br, foff, name_buf, to_read)) return;
    name_buf[to_read] = '\0';
    pe_import_list_add(out_imports, name_buf);
}

static bool pe_parse_headers_and_imports(DiskReader *disk,
                                         uint64_t part_off,
                                         uint32_t cluster_bytes,
                                         const NtfsFileData *fd,
                                         PeHeaderInfo *out_info,
                                         PeImportList *out_imports) {
    memset(out_info, 0, sizeof(*out_info));
    out_info->file_size = fd->real_size;
    if (fd->real_size < 128ULL) return false;

    PeBufferedReader br;
    pe_buf_init(&br, disk, part_off, cluster_bytes, fd);

    uint8_t dos[64];
    if (!pe_buf_read(&br, 0, dos, sizeof(dos))) return false;
    if (dos[0] != 'M' || dos[1] != 'Z') return false;
    uint32_t e_lfanew = rd_le32(dos + 60);
    if (e_lfanew < 64U || (uint64_t)e_lfanew + 24ULL > fd->real_size || e_lfanew > (16U << 20)) return false;

    uint8_t coff[24];
    if (!pe_buf_read(&br, e_lfanew, coff, sizeof(coff))) return false;
    if (memcmp(coff, "PE\0\0", 4) != 0) return false;
    uint16_t machine = rd_le16(coff + 4);
    if (machine != 0x014CU && machine != 0x8664U) return false;
    uint16_t num_secs = rd_le16(coff + 6);
    uint16_t opt_sz = rd_le16(coff + 20);
    uint16_t coff_chars = rd_le16(coff + 22);
    if (num_secs == 0 || num_secs > 128U || opt_sz < 68U || opt_sz > 4096U) return false;

    uint64_t opt_off = (uint64_t)e_lfanew + 24ULL;
    if (opt_off + opt_sz > fd->real_size) return false;

    uint8_t opt_hdr[240];
    memset(opt_hdr, 0, sizeof(opt_hdr));
    size_t opt_read = (opt_sz < sizeof(opt_hdr)) ? (size_t)opt_sz : sizeof(opt_hdr);
    if (!pe_buf_read(&br, opt_off, opt_hdr, opt_read)) return false;

    uint16_t opt_magic = rd_le16(opt_hdr);
    if (opt_magic != 0x010BU && opt_magic != 0x020BU) return false;

    out_info->valid = true;
    out_info->is_pe64 = (opt_magic == 0x020BU);
    out_info->is_dll_flag = (coff_chars & 0x2000U) != 0;

    if (!out_imports) return true;

    uint32_t sec_align = rd_le32(opt_hdr + 32);
    if (sec_align == 0) sec_align = 4096U;
    uint32_t size_of_headers = rd_le32(opt_hdr + 60);
    uint64_t image_base = out_info->is_pe64 ? rd_le64(opt_hdr + 24) : (uint64_t)rd_le32(opt_hdr + 28);

    uint32_t dd_cnt_off = out_info->is_pe64 ? 108U : 92U;
    uint32_t dd_base_off = out_info->is_pe64 ? 112U : 96U;
    uint32_t num_dd = (opt_read >= dd_cnt_off + 4U) ? rd_le32(opt_hdr + dd_cnt_off) : 0U;
    if (num_dd > 16U) num_dd = 16U;

    uint32_t imp_rva = 0, imp_sz = 0;
    uint32_t delay_rva = 0, delay_sz = 0;
    if (num_dd > 1U && opt_read >= dd_base_off + 2U * 8U) {
        imp_rva = rd_le32(opt_hdr + dd_base_off + 1U * 8U);
        imp_sz  = rd_le32(opt_hdr + dd_base_off + 1U * 8U + 4U);
    }
    if (num_dd > 13U && opt_read >= dd_base_off + 14U * 8U) {
        delay_rva = rd_le32(opt_hdr + dd_base_off + 13U * 8U);
        delay_sz  = rd_le32(opt_hdr + dd_base_off + 13U * 8U + 4U);
    }
    if (imp_rva == 0 && delay_rva == 0) return true;

    uint64_t sec_tbl_off = opt_off + opt_sz;
    size_t sec_tbl_bytes = (size_t)num_secs * 40U;
    if (sec_tbl_off + sec_tbl_bytes > fd->real_size) return true;
    uint8_t sec_tbl[128 * 40];
    if (!pe_buf_read(&br, sec_tbl_off, sec_tbl, sec_tbl_bytes)) return true;

    // Parse PE Import Directory (data_dir[1], 20-byte IMAGE_IMPORT_DESCRIPTOR entries)
    if (imp_rva != 0) {
        uint64_t avail = 0;
        uint64_t imp_foff = pe_rva_to_file_off(sec_tbl, num_secs, sec_align, size_of_headers,
                                               fd->real_size, imp_rva, &avail);
        if (imp_foff != UINT64_MAX && avail >= 20ULL) {
            size_t max_descs = (size_t)(avail / 20ULL);
            if (imp_sz >= 20U && (size_t)(imp_sz / 20U) < max_descs) {
                max_descs = (size_t)(imp_sz / 20U);
            }
            if (max_descs > 512U) max_descs = 512U;
            uint8_t dbuf[64 * 20];
            size_t idx = 0;
            bool done = false;
            while (idx < max_descs && !done) {
                size_t batch = max_descs - idx;
                if (batch > 64U) batch = 64U;
                if (!pe_buf_read(&br, imp_foff + (uint64_t)idx * 20ULL, dbuf, batch * 20U)) break;
                for (size_t b = 0; b < batch; b++) {
                    const uint8_t *d = dbuf + b * 20U;
                    uint32_t oft = rd_le32(d + 0);
                    uint32_t name_rva = rd_le32(d + 12);
                    uint32_t ft = rd_le32(d + 16);
                    if (oft == 0 && name_rva == 0 && ft == 0) {
                        done = true;
                        break;
                    }
                    if (name_rva != 0) {
                        pe_read_import_name_at_rva(&br, sec_tbl, num_secs, sec_align,
                                                   size_of_headers, name_rva, out_imports);
                    }
                }
                idx += batch;
            }
        }
    }

    // Parse PE Delay-Load Import Directory (data_dir[13], 32-byte ImgDelayDescr entries)
    if (delay_rva != 0) {
        uint64_t avail = 0;
        uint64_t delay_foff = pe_rva_to_file_off(sec_tbl, num_secs, sec_align, size_of_headers,
                                                 fd->real_size, delay_rva, &avail);
        if (delay_foff != UINT64_MAX && avail >= 32ULL) {
            size_t max_descs = (size_t)(avail / 32ULL);
            if (delay_sz >= 32U && (size_t)(delay_sz / 32U) < max_descs) {
                max_descs = (size_t)(delay_sz / 32U);
            }
            if (max_descs > 512U) max_descs = 512U;
            uint8_t dbuf[64 * 32];
            size_t idx = 0;
            bool done = false;
            while (idx < max_descs && !done) {
                size_t batch = max_descs - idx;
                if (batch > 64U) batch = 64U;
                if (!pe_buf_read(&br, delay_foff + (uint64_t)idx * 32ULL, dbuf, batch * 32U)) break;
                for (size_t b = 0; b < batch; b++) {
                    const uint8_t *d = dbuf + b * 32U;
                    uint32_t gr_attrs = rd_le32(d + 0);
                    uint32_t raw_name = rd_le32(d + 4);
                    uint32_t rva_iat  = rd_le32(d + 12);
                    if (raw_name == 0 && rva_iat == 0) {
                        done = true;
                        break;
                    }
                    if (raw_name == 0) continue;
                    uint32_t name_rva = 0;
                    if ((gr_attrs & 1U) != 0) {
                        name_rva = raw_name;
                    } else if ((uint64_t)raw_name >= image_base &&
                               ((uint64_t)raw_name - image_base) <= (uint64_t)UINT32_MAX) {
                        name_rva = (uint32_t)((uint64_t)raw_name - image_base);
                    } else {
                        continue;
                    }
                    pe_read_import_name_at_rva(&br, sec_tbl, num_secs, sec_align,
                                               size_of_headers, name_rva, out_imports);
                }
                idx += batch;
            }
        }
    }

    return true;
}

typedef enum {
    PE_ROLE_DIRECT_TARGET = 0,
    PE_ROLE_APP_COMPANION = 1,
    PE_ROLE_SYSTEM_IMPORT = 2,
} PeDiscoveryRole;

typedef struct {
    uint32_t part_idx;
    uint64_t part_off;
    uint32_t cluster_bytes;
    uint32_t mft_rec_size;
    uint16_t bps;
    char drive_letter;
    NtfsRunList mft_runs;
} NtfsPartitionCtx;

static void ntfs_part_ctx_free(NtfsPartitionCtx *p) {
    free(p->mft_runs.runs);
    memset(p, 0, sizeof(*p));
}

typedef struct {
    uint32_t part_idx;
    uint64_t rec_id;
    uint64_t parent_id;
    char *name;
    char *guest_path;
    uint8_t tier;
    PeDiscoveryRole role;
    bool is_sys_dir;
    bool is_dll;
    bool is_pe64;
    bool pe_parsed;
    bool pe_valid;
    uint64_t file_size;
    int path_pref;
} DiscoveredPE;

static void discovered_pe_free(DiscoveredPE *p) {
    free(p->name);
    free(p->guest_path);
    memset(p, 0, sizeof(*p));
}

typedef struct {
    DiscoveredPE *items;
    size_t count;
    size_t cap;
    uint32_t *ht_idx_plus_1; // open-addressing map rec_id -> index + 1
    size_t ht_cap;
} PartDiscoveredMap;

static bool pdisc_init(PartDiscoveredMap *m, size_t init_ht_cap) {
    memset(m, 0, sizeof(*m));
    m->ht_idx_plus_1 = (uint32_t *)calloc(init_ht_cap, sizeof(uint32_t));
    if (!m->ht_idx_plus_1) return false;
    m->ht_cap = init_ht_cap;
    return true;
}

static void pdisc_free(PartDiscoveredMap *m) {
    for (size_t i = 0; i < m->count; i++) discovered_pe_free(&m->items[i]);
    free(m->items);
    free(m->ht_idx_plus_1);
    memset(m, 0, sizeof(*m));
}

static bool pdisc_rehash(PartDiscoveredMap *m, size_t ncap) {
    uint32_t *nht = (uint32_t *)calloc(ncap, sizeof(uint32_t));
    if (!nht) return false;
    size_t mask = ncap - 1U;
    for (size_t i = 0; i < m->count; i++) {
        size_t slot = (size_t)((m->items[i].rec_id * 11400714819323198485ULL) >> 32) & mask;
        while (nht[slot] != 0) slot = (slot + 1U) & mask;
        nht[slot] = (uint32_t)(i + 1U);
    }
    free(m->ht_idx_plus_1);
    m->ht_idx_plus_1 = nht;
    m->ht_cap = ncap;
    return true;
}

static ssize_t pdisc_find(const PartDiscoveredMap *m, uint64_t rec_id) {
    if (!m->ht_idx_plus_1 || m->ht_cap == 0) return -1;
    size_t mask = m->ht_cap - 1U;
    size_t slot = (size_t)((rec_id * 11400714819323198485ULL) >> 32) & mask;
    while (m->ht_idx_plus_1[slot] != 0) {
        size_t idx = (size_t)(m->ht_idx_plus_1[slot] - 1U);
        if (m->items[idx].rec_id == rec_id) return (ssize_t)idx;
        slot = (slot + 1U) & mask;
    }
    return -1;
}

static ssize_t pdisc_upsert(PartDiscoveredMap *m,
                            uint32_t part_idx,
                            uint64_t rec_id,
                            uint64_t parent_id,
                            const char *name,
                            const char *guest_path,
                            uint8_t tier,
                            PeDiscoveryRole role,
                            bool is_sys_dir,
                            bool is_dll,
                            int path_pref) {
    if (tier < 1U) return -1;
    if (tier > 5U) tier = 5U;
    ssize_t existing = pdisc_find(m, rec_id);
    if (existing >= 0) {
        DiscoveredPE *e = &m->items[existing];
        if (tier > e->tier) e->tier = tier;
        if (role < e->role) e->role = role;
        if (is_dll && role == PE_ROLE_DIRECT_TARGET && e->role == PE_ROLE_DIRECT_TARGET) {
            e->is_dll = e->is_dll && is_dll;
        }
        if (path_pref > e->path_pref) {
            char *nn = strdup(name);
            char *ng = strdup(guest_path);
            if (nn && ng) {
                free(e->name);
                free(e->guest_path);
                e->name = nn;
                e->guest_path = ng;
                e->parent_id = parent_id;
                e->is_sys_dir = is_sys_dir;
                e->path_pref = path_pref;
            } else {
                free(nn);
                free(ng);
            }
        }
        return existing;
    }
    if ((m->count + 1U) * 10U >= m->ht_cap * 7U) {
        if (!pdisc_rehash(m, m->ht_cap * 2U)) return -1;
    }
    if (m->count == m->cap) {
        size_t ncap = m->cap ? m->cap * 2U : 64U;
        DiscoveredPE *ni = (DiscoveredPE *)realloc(m->items, ncap * sizeof(DiscoveredPE));
        if (!ni) return -1;
        m->items = ni;
        m->cap = ncap;
    }
    char *dup_name = strdup(name);
    char *dup_path = strdup(guest_path);
    if (!dup_name || !dup_path) {
        free(dup_name);
        free(dup_path);
        return -1;
    }
    size_t idx = m->count++;
    m->items[idx] = (DiscoveredPE){
        .part_idx = part_idx,
        .rec_id = rec_id,
        .parent_id = parent_id,
        .name = dup_name,
        .guest_path = dup_path,
        .tier = tier,
        .role = role,
        .is_sys_dir = is_sys_dir,
        .is_dll = is_dll,
        .is_pe64 = false,
        .pe_parsed = false,
        .pe_valid = false,
        .file_size = 0,
        .path_pref = path_pref,
    };
    size_t mask = m->ht_cap - 1U;
    size_t slot = (size_t)((rec_id * 11400714819323198485ULL) >> 32) & mask;
    while (m->ht_idx_plus_1[slot] != 0) slot = (slot + 1U) & mask;
    m->ht_idx_plus_1[slot] = (uint32_t)(idx + 1U);
    return (ssize_t)idx;
}

static char *build_guest_full_path(const char *dir_path, const char *name) {
    size_t dl = strlen(dir_path);
    size_t nl = strlen(name);
    bool trailing = (dl > 0 && dir_path[dl - 1U] == '\\');
    size_t sz = dl + (trailing ? 0U : 1U) + nl + 1U;
    char *full = (char *)malloc(sz);
    if (!full) return NULL;
    snprintf(full, sz, "%s%s%s", dir_path, trailing ? "" : "\\", name);
    return full;
}

static int compute_path_pref(const char *dir_path, bool is_sys_dir) {
    if (!is_sys_dir) return 3;
    const char *rel = (dir_path && strlen(dir_path) >= 2U) ? (dir_path + 2U) : "";
    if (path_is_under_ci(rel, "\\Windows\\WinSxS") ||
        path_is_under_ci(rel, "\\$Recycle.Bin") ||
        path_is_under_ci(rel, "\\RECYCLER")) {
        return 1;
    }
    return 2;
}

typedef struct {
    uint64_t rec_id;
    uint64_t parent_id;
    uint32_t name_off;
    uint16_t name_len;
    uint8_t base_tier;
    bool is_dll;
} DirectCand;

typedef struct {
    uint64_t parent_id;
    uint64_t real_size;
    const uint8_t *u16;
    size_t len;
    int score;
} MftFnLink;

static bool is_windows_core_os_dll_name(const char *name) {
    if (!name || !name[0]) return false;
    static const char *const kCoreOsDlls[] = {
        "ntdll.dll", "kernel32.dll", "kernelbase.dll",
        "user32.dll", "gdi32.dll", "gdi32full.dll", "win32u.dll",
        "advapi32.dll", "sechost.dll", "rpcrt4.dll",
        "ole32.dll", "oleaut32.dll", "combase.dll",
        "ucrtbase.dll", "msvcrt.dll",
        "shlwapi.dll", "shell32.dll", "ws2_32.dll",
        "bcrypt.dll", "crypt32.dll", "cfgmgr32.dll",
        "imm32.dll", "setupapi.dll",
    };
    for (size_t i = 0; i < sizeof(kCoreOsDlls) / sizeof(kCoreOsDlls[0]); i++) {
        if (strcasecmp(name, kCoreOsDlls[i]) == 0) return true;
    }
    return starts_with_ci(name, "api-ms-win-") || starts_with_ci(name, "ext-ms-win-");
}

static void resolve_and_add_sys_dll(DiskReader *disk,
                                    const NtfsPartitionCtx *pctx,
                                    const DirMap *dirs,
                                    const DllByParentName *dll_map,
                                    const DllLink *all_dlls,
                                    const StrArena *arena,
                                    uint64_t system32_dir_id,
                                    uint64_t syswow64_dir_id,
                                    const char *dll_name,
                                    bool want_pe64,
                                    uint8_t tier,
                                    PartDiscoveredMap *disc) {
    const DllLink *hit = NULL;
    bool via_wow64_fallback = false;
    if (want_pe64) {
        if (system32_dir_id != 0) {
            hit = dllmap_find(dll_map, all_dlls, arena, system32_dir_id, dll_name);
        }
    } else {
        if (syswow64_dir_id != 0) {
            hit = dllmap_find(dll_map, all_dlls, arena, syswow64_dir_id, dll_name);
        }
        if (!hit && system32_dir_id != 0) {
            hit = dllmap_find(dll_map, all_dlls, arena, system32_dir_id, dll_name);
            via_wow64_fallback = (syswow64_dir_id != 0);
        }
    }
    if (!hit) return;

    // If this PE32 fell back from SysWOW64 to System32 on a 64-bit Windows volume,
    // verify the candidate in System32 is genuinely PE32 before attaching it.
    PeHeaderInfo probed;
    bool have_probe = false;
    if (via_wow64_fallback) {
        ssize_t ex = pdisc_find(disc, hit->rec_id);
        if (ex >= 0 && disc->items[ex].pe_parsed) {
            if (!disc->items[ex].pe_valid || disc->items[ex].is_pe64) return;
        } else {
            NtfsFileData fd;
            if (!ntfs_extract_file_data(disk, pctx->part_off, pctx->cluster_bytes, &pctx->mft_runs,
                                        pctx->mft_rec_size, pctx->bps, hit->rec_id, &fd)) {
                return;
            }
            bool ok = pe_parse_headers_and_imports(disk, pctx->part_off, pctx->cluster_bytes, &fd, &probed, NULL);
            ntfs_file_data_free(&fd);
            if (!ok || !probed.valid || probed.is_pe64) return;
            have_probe = true;
        }
    }

    const char *hit_name = arena->buf + hit->name_off;
    bool is_sys = false;
    char *dir_path = reconstruct_dir_path(dirs, hit->parent_id, pctx->drive_letter, &is_sys);
    if (!dir_path) return;
    char *full_path = build_guest_full_path(dir_path, hit_name);
    int pref = compute_path_pref(dir_path, true);
    free(dir_path);
    if (!full_path) return;

    ssize_t idx = pdisc_upsert(disc, pctx->part_idx, hit->rec_id, hit->parent_id,
                               hit_name, full_path, tier, PE_ROLE_SYSTEM_IMPORT,
                               true, true, pref);
    free(full_path);
    if (idx >= 0 && have_probe && !disc->items[idx].pe_parsed) {
        disc->items[idx].pe_parsed = true;
        disc->items[idx].pe_valid = probed.valid;
        disc->items[idx].is_pe64 = probed.is_pe64;
        disc->items[idx].is_dll = disc->items[idx].is_dll || probed.is_dll_flag;
        disc->items[idx].file_size = probed.file_size;
    }
}

static bool scan_partition_priority_closure(DiskReader *disk,
                                            uint64_t part_off,
                                            char drive_letter,
                                            uint32_t part_idx,
                                            const PrioTargetSpec *targets,
                                            size_t target_cnt,
                                            uint8_t max_sys_tier,
                                            NtfsPartitionCtx *out_pctx,
                                            DiscoveredPE **global_pes,
                                            size_t *global_cnt,
                                            size_t *global_cap) {
    memset(out_pctx, 0, sizeof(*out_pctx));
    uint8_t boot[512];
    if (!disk_read(disk, part_off, boot, sizeof(boot))) return false;
    if (memcmp(boot + 3, "NTFS    ", 8) != 0) return false;

    uint16_t bps = rd_le16(boot + 11);
    uint8_t spc = boot[13];
    if (bps < 512U || bps > 4096U || (bps & (bps - 1U)) != 0 || spc == 0) return false;
    uint32_t cluster_bytes = (uint32_t)bps * (uint32_t)spc;
    uint64_t mft_lcn = rd_le64(boot + 48);
    int8_t mft_rec_raw = (int8_t)boot[64];
    uint32_t mft_rec_size = (mft_rec_raw < 0)
                                ? (1U << (unsigned)(-mft_rec_raw))
                                : ((uint32_t)mft_rec_raw * cluster_bytes);
    if (mft_rec_size < 512U || mft_rec_size > 4096U) return false;

    uint8_t mft0[4096];
    if (!disk_read(disk, part_off + mft_lcn * cluster_bytes, mft0, mft_rec_size)) return false;
    if (!ntfs_apply_fixup(mft0, mft_rec_size, bps)) return false;

    NtfsRunList mft_runs;
    memset(&mft_runs, 0, sizeof(mft_runs));
    uint64_t mft_data_bytes = 0;

    uint16_t attr_off = rd_le16(mft0 + 20);
    while (attr_off + 16U <= mft_rec_size) {
        uint32_t atype = rd_le32(mft0 + attr_off);
        if (atype == 0xFFFFFFFFU) break;
        uint32_t alen = rd_le32(mft0 + attr_off + 4);
        if (alen < 16U || attr_off + alen > mft_rec_size) break;
        uint8_t non_res = mft0[attr_off + 8];
        uint8_t name_len = mft0[attr_off + 9];
        if (atype == 0x80U && name_len == 0 && non_res == 1U && alen >= 64U) {
            uint16_t run_off = rd_le16(mft0 + attr_off + 32);
            mft_data_bytes = rd_le64(mft0 + attr_off + 48);
            if (run_off < alen) {
                ntfs_parse_runlist(mft0 + attr_off + run_off, alen - run_off, &mft_runs);
            }
            break;
        }
        attr_off += (uint16_t)alen;
    }
    if (mft_runs.count == 0) {
        free(mft_runs.runs);
        return false;
    }

    out_pctx->part_idx = part_idx;
    out_pctx->part_off = part_off;
    out_pctx->cluster_bytes = cluster_bytes;
    out_pctx->mft_rec_size = mft_rec_size;
    out_pctx->bps = bps;
    out_pctx->drive_letter = drive_letter;
    out_pctx->mft_runs = mft_runs;

    uint64_t total_records = mft_data_bytes / mft_rec_size;
    if (total_records == 0) total_records = (mft_runs.total_clusters * cluster_bytes) / mft_rec_size;
    if (total_records > 1000000ULL) total_records = 1000000ULL;

    DirMap dirs;
    dirmap_init(&dirs, 16384U);

    StrArena arena;
    if (!arena_init(&arena, 256U * 1024U)) {
        dirmap_free(&dirs);
        return true;
    }

    DirectCand *direct_cands = NULL;
    size_t direct_cnt = 0, direct_cap = 0;

    DllLink *all_dlls = NULL;
    size_t dll_cnt = 0, dll_cap = 0;

    const size_t chunk_bytes = 256U * 1024U;
    uint8_t *io_buf = (uint8_t *)malloc(chunk_bytes);
    if (!io_buf) {
        arena_free(&arena);
        dirmap_free(&dirs);
        return true;
    }

    // Single sequential MFT pass: collect directory tree, direct target matches, and all .dll links.
    // Preserves ALL unique parent hardlinks per MFT record (crucial for WinSxS + System32/SysWOW64!).
    uint64_t rec_id = 0;
    for (size_t ri = 0; ri < mft_runs.count && rec_id < total_records; ri++) {
        uint64_t run_bytes = mft_runs.runs[ri].len_clusters * cluster_bytes;
        uint64_t run_off = 0;
        if (mft_runs.runs[ri].lcn == UINT64_MAX) {
            rec_id += run_bytes / mft_rec_size;
            continue;
        }
        uint64_t run_disk_off = part_off + mft_runs.runs[ri].lcn * cluster_bytes;
        while (run_off < run_bytes && rec_id < total_records) {
            size_t to_read = chunk_bytes;
            if (run_bytes - run_off < to_read) to_read = (size_t)(run_bytes - run_off);
            to_read = (to_read / mft_rec_size) * mft_rec_size;
            if (to_read == 0) break;
            if (!disk_read(disk, run_disk_off + run_off, io_buf, to_read)) break;

            size_t nrecs = to_read / mft_rec_size;
            for (size_t k = 0; k < nrecs && rec_id < total_records; k++, rec_id++) {
                uint8_t *rec = io_buf + k * mft_rec_size;
                if (memcmp(rec, "FILE", 4) != 0) continue;
                uint16_t flags = rd_le16(rec + 22);
                if (!(flags & 0x0001U)) continue;
                uint64_t base_ref = rd_le64(rec + 32) & 0x0000FFFFFFFFFFFFULL;
                bool is_dir = (flags & 0x0002U) != 0;
                if (base_ref != 0 && is_dir) continue;
                if (!ntfs_apply_fixup(rec, mft_rec_size, bps)) continue;

                uint64_t owner_id = (base_ref != 0) ? base_ref : rec_id;

                if (is_dir) {
                    uint64_t best_parent = 0;
                    const uint8_t *best_u16 = NULL;
                    size_t best_len = 0;
                    int best_score = -1;
                    uint16_t ao = rd_le16(rec + 20);
                    while (ao + 16U <= mft_rec_size) {
                        uint32_t at = rd_le32(rec + ao);
                        if (at == 0xFFFFFFFFU) break;
                        uint32_t al = rd_le32(rec + ao + 4);
                        if (al < 16U || ao + al > mft_rec_size) break;
                        if (at == 0x30U && rec[ao + 8] == 0 && al >= 24U) {
                            uint32_t vlen = rd_le32(rec + ao + 16);
                            uint16_t voff = rd_le16(rec + ao + 20);
                            if (voff + vlen <= al && vlen >= 66U) {
                                const uint8_t *fn = rec + ao + voff;
                                uint8_t nlen = fn[64];
                                uint8_t ns = fn[65];
                                if (66U + (uint32_t)nlen * 2U <= vlen && nlen > 0) {
                                    int score = (ns == 3) ? 4 : (ns == 1 ? 3 : (ns == 0 ? 2 : 1));
                                    if (score > best_score) {
                                        best_score = score;
                                        best_parent = rd_le64(fn) & 0x0000FFFFFFFFFFFFULL;
                                        best_u16 = fn + 66;
                                        best_len = nlen;
                                    }
                                }
                            }
                        }
                        ao += (uint16_t)al;
                    }
                    if (best_u16 && best_len > 0) {
                        char *dname = utf16le_to_utf8(best_u16, best_len);
                        if (dname) dirmap_put(&dirs, rec_id, best_parent, dname);
                    }
                    continue;
                }

                // File record (or file extension record): keep best $FILE_NAME per unique parent_id
                MftFnLink links[32];
                size_t link_cnt = 0;
                uint64_t data_size = 0;
                bool have_data_size = false;
                uint16_t ao = rd_le16(rec + 20);
                while (ao + 16U <= mft_rec_size) {
                    uint32_t at = rd_le32(rec + ao);
                    if (at == 0xFFFFFFFFU) break;
                    uint32_t al = rd_le32(rec + ao + 4);
                    if (al < 16U || ao + al > mft_rec_size) break;
                    if (at == 0x80U && rec[ao + 9] == 0) {
                        uint8_t nr = rec[ao + 8];
                        if (nr == 0 && al >= 24U) {
                            data_size = rd_le32(rec + ao + 16);
                            have_data_size = true;
                        } else if (nr == 1 && al >= 64U && rd_le64(rec + ao + 16) == 0) {
                            data_size = rd_le64(rec + ao + 48);
                            have_data_size = true;
                        }
                    } else if (at == 0x30U && rec[ao + 8] == 0 && al >= 24U) {
                        uint32_t vlen = rd_le32(rec + ao + 16);
                        uint16_t voff = rd_le16(rec + ao + 20);
                        if (voff + vlen <= al && vlen >= 66U) {
                            const uint8_t *fn = rec + ao + voff;
                            uint8_t nlen = fn[64];
                            uint8_t ns = fn[65];
                            if (66U + (uint32_t)nlen * 2U <= vlen && nlen > 0) {
                                uint64_t pid = rd_le64(fn) & 0x0000FFFFFFFFFFFFULL;
                                uint64_t fn_real = rd_le64(fn + 48);
                                int score = (ns == 3) ? 4 : (ns == 1 ? 3 : (ns == 0 ? 2 : 1));
                                ssize_t found = -1;
                                for (size_t j = 0; j < link_cnt; j++) {
                                    if (links[j].parent_id == pid) { found = (ssize_t)j; break; }
                                }
                                if (found >= 0) {
                                    if (fn_real > links[found].real_size) {
                                        links[found].real_size = fn_real;
                                    }
                                    if (score > links[found].score) {
                                        links[found].u16 = fn + 66;
                                        links[found].len = nlen;
                                        links[found].score = score;
                                    }
                                } else if (link_cnt < 32U) {
                                    links[link_cnt++] = (MftFnLink){
                                        .parent_id = pid,
                                        .real_size = fn_real,
                                        .u16 = fn + 66,
                                        .len = nlen,
                                        .score = score,
                                    };
                                }
                            }
                        }
                    }
                    ao += (uint16_t)al;
                }

                for (size_t li = 0; li < link_cnt; li++) {
                    const uint8_t *nu16 = links[li].u16;
                    size_t nlen = links[li].len;
                    uint64_t pid = links[li].parent_id;

                    bool is_dll_suffix = utf16le_ends_with_dll_ci(nu16, nlen);
                    bool any_base_match = false;
                    uint8_t max_base_tier = 0;
                    bool have_arena_name = false;
                    uint32_t name_off = 0;
                    uint16_t name_len = 0;

                    for (size_t t = 0; t < target_cnt; t++) {
                        bool hit = false;
                        if (targets[t].basename_ascii) {
                            hit = utf16le_equals_ascii_ci(nu16, nlen,
                                                          targets[t].basename, targets[t].basename_len);
                        } else {
                            if (!have_arena_name) {
                                have_arena_name = arena_append_utf16le(&arena, nu16, nlen, &name_off, &name_len);
                            }
                            if (have_arena_name &&
                                strcasecmp(arena.buf + name_off, targets[t].basename) == 0) {
                                hit = true;
                            }
                        }
                        if (hit) {
                            any_base_match = true;
                            if (!targets[t].has_sep && targets[t].tier > max_base_tier) {
                                max_base_tier = targets[t].tier;
                            }
                        }
                    }

                    if (!any_base_match && !is_dll_suffix) continue;

                    if (!have_arena_name) {
                        if (!arena_append_utf16le(&arena, nu16, nlen, &name_off, &name_len)) continue;
                    }

                    if (any_base_match) {
                        if (direct_cnt == direct_cap) {
                            size_t nc = direct_cap ? direct_cap * 2U : 32U;
                            DirectCand *arr = (DirectCand *)realloc(direct_cands, nc * sizeof(DirectCand));
                            if (arr) { direct_cands = arr; direct_cap = nc; }
                        }
                        if (direct_cnt < direct_cap) {
                            direct_cands[direct_cnt++] = (DirectCand){
                                .rec_id = owner_id,
                                .parent_id = pid,
                                .name_off = name_off,
                                .name_len = name_len,
                                .base_tier = max_base_tier,
                                .is_dll = is_dll_suffix,
                            };
                        }
                    }

                    if (is_dll_suffix) {
                        if (dll_cnt == dll_cap) {
                            size_t nc = dll_cap ? dll_cap * 2U : 2048U;
                            DllLink *arr = (DllLink *)realloc(all_dlls, nc * sizeof(DllLink));
                            if (arr) { all_dlls = arr; dll_cap = nc; }
                        }
                        if (dll_cnt < dll_cap) {
                            all_dlls[dll_cnt++] = (DllLink){
                                .rec_id = owner_id,
                                .parent_id = pid,
                                .file_size = have_data_size ? data_size : links[li].real_size,
                                .name_off = name_off,
                                .name_len = name_len,
                            };
                        }
                    }
                }
            }
            run_off += to_read;
        }
    }

    free(io_buf);

    if (direct_cnt == 0) {
        free(direct_cands);
        free(all_dlls);
        arena_free(&arena);
        dirmap_free(&dirs);
        return true;
    }

    // Locate \Windows, \Windows\System32, and \Windows\SysWOW64 on this NTFS partition.
    uint64_t windows_dir_id = 0;
    uint64_t system32_dir_id = 0;
    uint64_t syswow64_dir_id = 0;
    for (size_t i = 0; i < dirs.cap; i++) {
        if (!dirs.slots[i].name) continue;
        if (dirs.slots[i].parent_id == 5ULL) {
            if (strcasecmp(dirs.slots[i].name, "Windows") == 0) {
                windows_dir_id = dirs.slots[i].mft_id;
                break;
            }
        }
    }
    if (windows_dir_id == 0) {
        for (size_t i = 0; i < dirs.cap; i++) {
            if (!dirs.slots[i].name) continue;
            if (dirs.slots[i].parent_id == 5ULL && strcasecmp(dirs.slots[i].name, "WINNT") == 0) {
                windows_dir_id = dirs.slots[i].mft_id;
                break;
            }
        }
    }
    if (windows_dir_id != 0) {
        for (size_t i = 0; i < dirs.cap; i++) {
            if (!dirs.slots[i].name) continue;
            if (dirs.slots[i].parent_id == windows_dir_id) {
                if (strcasecmp(dirs.slots[i].name, "System32") == 0) {
                    system32_dir_id = dirs.slots[i].mft_id;
                } else if (strcasecmp(dirs.slots[i].name, "SysWOW64") == 0) {
                    syswow64_dir_id = dirs.slots[i].mft_id;
                }
            }
        }
    }

    PartDiscoveredMap disc;
    if (!pdisc_init(&disc, 256U)) {
        free(direct_cands);
        free(all_dlls);
        arena_free(&arena);
        dirmap_free(&dirs);
        return true;
    }

    // Closure Phase A: evaluate direct targets (including path-suffix rules) & deduplicate by rec_id.
    for (size_t i = 0; i < direct_cnt; i++) {
        const char *name = arena.buf + direct_cands[i].name_off;
        bool is_sys = false;
        char *dir_path = reconstruct_dir_path(&dirs, direct_cands[i].parent_id, drive_letter, &is_sys);
        if (!dir_path) continue;
        char *full_path = build_guest_full_path(dir_path, name);
        if (!full_path) {
            free(dir_path);
            continue;
        }
        uint8_t tier = direct_cands[i].base_tier;
        for (size_t t = 0; t < target_cnt; t++) {
            if (!targets[t].has_sep) continue;
            if (path_matches_suffix_ci(full_path, targets[t].pattern, targets[t].pattern_len)) {
                if (targets[t].tier > tier) tier = targets[t].tier;
            }
        }
        if (tier >= 1U) {
            int pref = compute_path_pref(dir_path, is_sys);
            pdisc_upsert(&disc, part_idx, direct_cands[i].rec_id, direct_cands[i].parent_id,
                         name, full_path, tier, PE_ROLE_DIRECT_TARGET,
                         is_sys, direct_cands[i].is_dll, pref);
        }
        free(full_path);
        free(dir_path);
    }

    free(direct_cands);
    direct_cands = NULL;

    if (disc.count == 0) {
        pdisc_free(&disc);
        free(all_dlls);
        arena_free(&arena);
        dirmap_free(&dirs);
        return true;
    }

    // Closure Phase B: for every matched non-system .exe, collect ALL .dll files in its
    // same NTFS parent directory AND 1-level non-system child directories.
    DirTierMap exe_parent_dirs;
    DirTierMap companion_dirs;
    if (dirtier_init(&exe_parent_dirs, 64U) && dirtier_init(&companion_dirs, 128U)) {
        for (size_t i = 0; i < disc.count; i++) {
            const DiscoveredPE *pe = &disc.items[i];
            if (pe->role != PE_ROLE_DIRECT_TARGET || pe->is_sys_dir || pe->is_dll) continue;
            if (pe->parent_id == 0) continue;
            dirtier_put(&companion_dirs, pe->parent_id, pe->tier);
            if (pe->parent_id != 5ULL) {
                dirtier_put(&exe_parent_dirs, pe->parent_id, pe->tier);
            }
        }
        if (exe_parent_dirs.count > 0) {
            for (size_t i = 0; i < dirs.cap; i++) {
                if (!dirs.slots[i].name) continue;
                uint64_t cpid = dirs.slots[i].parent_id;
                if (cpid == 0 || dirs.slots[i].mft_id == cpid) continue;
                uint8_t ptier = dirtier_get(&exe_parent_dirs, cpid);
                if (ptier == 0) continue;
                if (dirs.slots[i].name[0] == '$') continue;
                bool child_sys = false;
                char *cpath = reconstruct_dir_path(&dirs, dirs.slots[i].mft_id, drive_letter, &child_sys);
                free(cpath);
                if (!child_sys) {
                    dirtier_put(&companion_dirs, dirs.slots[i].mft_id, ptier);
                }
            }
        }
        if (companion_dirs.count > 0) {
            uint64_t companion_bytes_budget = 0;
            for (size_t i = 0; i < dll_cnt; i++) {
                uint8_t ctier = dirtier_get(&companion_dirs, all_dlls[i].parent_id);
                if (ctier == 0) continue;
                // Skip DLLs explicitly matched in Phase A as direct targets (already added)
                if (pdisc_find(&disc, all_dlls[i].rec_id) >= 0) continue;
                // Enforce per-DLL size cap (32 MiB) and total companion discovery budget (128 MiB)
                // so bloated runtime/CUDA/TensorRT DLLs do not stall boot or bloat HVPRIO01.
                if (all_dlls[i].file_size > VIM_PRIO_MAX_COMPANION_DLL_BYTES) continue;
                if (all_dlls[i].file_size > 0 &&
                    companion_bytes_budget + all_dlls[i].file_size > VIM_PRIO_MAX_COMPANION_TOTAL_BYTES) {
                    continue;
                }
                const char *dname = arena.buf + all_dlls[i].name_off;
                if (max_sys_tier == 0U && is_windows_core_os_dll_name(dname)) continue;
                bool dsys = false;
                char *dpath = reconstruct_dir_path(&dirs, all_dlls[i].parent_id, drive_letter, &dsys);
                if (!dpath) continue;
                if (!dsys) {
                    char *full = build_guest_full_path(dpath, dname);
                    if (full) {
                        if (pdisc_upsert(&disc, part_idx, all_dlls[i].rec_id, all_dlls[i].parent_id,
                                         dname, full, ctier, PE_ROLE_APP_COMPANION,
                                         false, true, 3) >= 0) {
                            companion_bytes_budget += all_dlls[i].file_size;
                        }
                        free(full);
                    }
                }
                free(dpath);
            }
        }
    }
    dirtier_free(&exe_parent_dirs);
    dirtier_free(&companion_dirs);

    // Build O(1) (parent_id, dll_name_ci) lookup index over all .dll links on this partition.
    DllByParentName dll_map;
    bool has_dll_map = dllmap_build(&dll_map, all_dlls, dll_cnt, &arena);

    // Closure Phase C: 1-hop PE32/PE32+ Import (data_dir[1]) + Delay-Load Import (data_dir[13])
    // resolution for every matched target AND every discovered non-system companion DLL.
    size_t seed_cnt = disc.count;
    uint64_t *child_ids = NULL;
    size_t child_cap = 0;

    for (size_t i = 0; i < seed_cnt; i++) {
        NtfsFileData fd;
        if (!ntfs_extract_file_data(disk, part_off, cluster_bytes, &mft_runs,
                                    mft_rec_size, bps, disc.items[i].rec_id, &fd)) {
            disc.items[i].pe_parsed = true;
            disc.items[i].pe_valid = false;
            continue;
        }
        if (disc.items[i].role == PE_ROLE_APP_COMPANION &&
            fd.real_size > VIM_PRIO_MAX_COMPANION_DLL_BYTES) {
            disc.items[i].file_size = fd.real_size;
            ntfs_file_data_free(&fd);
            disc.items[i].pe_parsed = true;
            disc.items[i].pe_valid = false;
            continue;
        }

        PeHeaderInfo hinfo;
        PeImportList imports;
        memset(&imports, 0, sizeof(imports));
        bool parsed_ok = pe_parse_headers_and_imports(disk, part_off, cluster_bytes, &fd,
                                                      &hinfo, has_dll_map ? &imports : NULL);
        ntfs_file_data_free(&fd);

        disc.items[i].pe_parsed = true;
        disc.items[i].pe_valid = parsed_ok && hinfo.valid;
        disc.items[i].is_pe64 = hinfo.is_pe64;
        disc.items[i].is_dll = disc.items[i].is_dll || hinfo.is_dll_flag;
        disc.items[i].file_size = hinfo.file_size;

        if (!disc.items[i].pe_valid || !has_dll_map || imports.count == 0) {
            pe_import_list_free(&imports);
            continue;
        }

        // Snapshot scalar fields before pdisc_upsert may realloc disc.items
        uint64_t seed_parent = disc.items[i].parent_id;
        bool seed_is_sys = disc.items[i].is_sys_dir;
        bool seed_is_pe64 = disc.items[i].is_pe64;
        uint8_t seed_tier = disc.items[i].tier;

        // Collect 1-level non-system child dirs of this non-system PE once
        size_t child_cnt = 0;
        if (!seed_is_sys && seed_parent != 0 && seed_parent != 5ULL) {
            for (size_t d = 0; d < dirs.cap; d++) {
                if (!dirs.slots[d].name) continue;
                if (dirs.slots[d].parent_id == seed_parent &&
                    dirs.slots[d].mft_id != seed_parent &&
                    dirs.slots[d].name[0] != '$') {
                    if (child_cnt == child_cap) {
                        size_t nc = child_cap ? child_cap * 2U : 32U;
                        uint64_t *arr = (uint64_t *)realloc(child_ids, nc * sizeof(uint64_t));
                        if (!arr) break;
                        child_ids = arr;
                        child_cap = nc;
                    }
                    child_ids[child_cnt++] = dirs.slots[d].mft_id;
                }
            }
        }

        for (size_t k = 0; k < imports.count; k++) {
            const char *imp_name = imports.names[k];
            bool found_local = false;

            // (a) Same directory / 1-level child directory of non-system importing PE
            if (!seed_is_sys && seed_parent != 0) {
                const DllLink *lhit = dllmap_find(&dll_map, all_dlls, &arena, seed_parent, imp_name);
                if (!lhit) {
                    for (size_t c = 0; c < child_cnt; c++) {
                        lhit = dllmap_find(&dll_map, all_dlls, &arena, child_ids[c], imp_name);
                        if (lhit) break;
                    }
                }
                if (lhit && lhit->file_size <= VIM_PRIO_MAX_COMPANION_DLL_BYTES) {
                    const char *lname = arena.buf + lhit->name_off;
                    if (max_sys_tier > 0U || !is_windows_core_os_dll_name(lname)) {
                        bool lsys = false;
                        char *ldir = reconstruct_dir_path(&dirs, lhit->parent_id, drive_letter, &lsys);
                        if (ldir) {
                            if (!lsys) {
                                char *lfull = build_guest_full_path(ldir, lname);
                                if (lfull) {
                                    pdisc_upsert(&disc, part_idx, lhit->rec_id, lhit->parent_id,
                                                 lname, lfull, seed_tier, PE_ROLE_APP_COMPANION,
                                                 false, true, 3);
                                    free(lfull);
                                    found_local = true;
                                }
                            }
                            free(ldir);
                        }
                    }
                }
            }

            // (b) Architecture-matched Windows system directory on the same NTFS partition.
            // Never propagate per-process Tier-1/Tier-2 cap overrides (tier 4/5) to shared System32/SysWOW64 DLLs,
            // and cap/skip shared OS DLLs per max_sys_tier (0 skips cross-process OS DLLs in HVPRIO01).
            if (max_sys_tier > 0U && seed_tier <= 3U) {
                uint8_t sys_tier = (seed_tier > max_sys_tier) ? max_sys_tier : seed_tier;
                if (!found_local) {
                    resolve_and_add_sys_dll(disk, out_pctx, &dirs, &dll_map, all_dlls, &arena,
                                            system32_dir_id, syswow64_dir_id,
                                            imp_name, seed_is_pe64, sys_tier, &disc);
                }

                // Windows API-Set virtual DLL resolution
                if (starts_with_ci(imp_name, "api-ms-win-crt-")) {
                    resolve_and_add_sys_dll(disk, out_pctx, &dirs, &dll_map, all_dlls, &arena,
                                            system32_dir_id, syswow64_dir_id,
                                            "ucrtbase.dll", seed_is_pe64, sys_tier, &disc);
                } else if (starts_with_ci(imp_name, "api-ms-win-core-")) {
                    resolve_and_add_sys_dll(disk, out_pctx, &dirs, &dll_map, all_dlls, &arena,
                                            system32_dir_id, syswow64_dir_id,
                                            "kernelbase.dll", seed_is_pe64, sys_tier, &disc);
                    resolve_and_add_sys_dll(disk, out_pctx, &dirs, &dll_map, all_dlls, &arena,
                                            system32_dir_id, syswow64_dir_id,
                                            "ntdll.dll", seed_is_pe64, sys_tier, &disc);
                }
            }
        }

        pe_import_list_free(&imports);
    }

    free(child_ids);
    if (has_dll_map) dllmap_free(&dll_map);
    free(all_dlls);
    arena_free(&arena);
    dirmap_free(&dirs);

    // Header-validate all newly added Phase C DLLs (imported system DLLs & any local-import app DLLs).
    for (size_t i = seed_cnt; i < disc.count; i++) {
        if (disc.items[i].pe_parsed) continue;
        NtfsFileData fd;
        if (!ntfs_extract_file_data(disk, part_off, cluster_bytes, &mft_runs,
                                    mft_rec_size, bps, disc.items[i].rec_id, &fd)) {
            disc.items[i].pe_parsed = true;
            disc.items[i].pe_valid = false;
            continue;
        }
        if (disc.items[i].role == PE_ROLE_APP_COMPANION &&
            fd.real_size > VIM_PRIO_MAX_COMPANION_DLL_BYTES) {
            disc.items[i].file_size = fd.real_size;
            ntfs_file_data_free(&fd);
            disc.items[i].pe_parsed = true;
            disc.items[i].pe_valid = false;
            continue;
        }
        PeHeaderInfo hinfo;
        bool ok = pe_parse_headers_and_imports(disk, part_off, cluster_bytes, &fd, &hinfo, NULL);
        ntfs_file_data_free(&fd);
        disc.items[i].pe_parsed = true;
        disc.items[i].pe_valid = ok && hinfo.valid;
        disc.items[i].is_pe64 = hinfo.is_pe64;
        disc.items[i].is_dll = disc.items[i].is_dll || hinfo.is_dll_flag;
        disc.items[i].file_size = hinfo.file_size;
    }

    // Move valid PEs into global array (transferring owned strings)
    for (size_t i = 0; i < disc.count; i++) {
        if (!disc.items[i].pe_valid) continue;
        if (*global_cnt == *global_cap) {
            size_t nc = *global_cap ? (*global_cap) * 2U : 64U;
            DiscoveredPE *arr = (DiscoveredPE *)realloc(*global_pes, nc * sizeof(DiscoveredPE));
            if (!arr) continue;
            *global_pes = arr;
            *global_cap = nc;
        }
        (*global_pes)[(*global_cnt)++] = disc.items[i];
        disc.items[i].name = NULL;
        disc.items[i].guest_path = NULL;
    }

    pdisc_free(&disc);
    return true;
}

static int cmp_discovered_pe(const void *a, const void *b) {
    const DiscoveredPE *pa = (const DiscoveredPE *)a;
    const DiscoveredPE *pb = (const DiscoveredPE *)b;
    // Priority order:
    //   0: direct matched targets (non-system first, then system)
    //   1: non-system companion DLLs
    //   2: imported system DLLs
    if (pa->role != pb->role) return (pa->role < pb->role) ? -1 : 1;
    if (pa->is_sys_dir != pb->is_sys_dir) return pa->is_sys_dir ? 1 : -1;
    if (pa->tier != pb->tier) return (pa->tier > pb->tier) ? -1 : 1;
    int c = strcasecmp(pa->guest_path ? pa->guest_path : "", pb->guest_path ? pb->guest_path : "");
    if (c != 0) return c;
    if (pa->part_idx != pb->part_idx) return (pa->part_idx < pb->part_idx) ? -1 : 1;
    if (pa->rec_id != pb->rec_id) return (pa->rec_id < pb->rec_id) ? -1 : 1;
    return 0;
}

static bool parse_priority_targets(const char *const *exeNames,
                                   const uint8_t *tiers,
                                   size_t exeCount,
                                   PrioTargetSpec **out_targets,
                                   size_t *out_cnt) {
    *out_targets = NULL;
    *out_cnt = 0;
    if (!exeNames || exeCount == 0) return true;
    PrioTargetSpec *targets = (PrioTargetSpec *)calloc(exeCount, sizeof(PrioTargetSpec));
    if (!targets) return false;
    size_t tcnt = 0;

    for (size_t i = 0; i < exeCount; i++) {
        const char *raw = exeNames[i];
        if (!raw || !raw[0]) continue;
        uint8_t tier = tiers ? tiers[i] : 2U;
        if (tier == 0) continue;
        if (tier > 5U) tier = 5U;

        size_t rlen = strlen(raw);
        char *norm = (char *)malloc(rlen + 1U);
        if (!norm) continue;
        bool has_sep = false;
        for (size_t j = 0; j < rlen; j++) {
            char c = raw[j];
            if (c == '/') { c = '\\'; has_sep = true; }
            else if (c == '\\') { has_sep = true; }
            else c = (char)tolower((unsigned char)c);
            norm[j] = c;
        }
        norm[rlen] = '\0';
        char *base = norm;
        if (has_sep) {
            char *last = strrchr(norm, '\\');
            if (last && last[1]) base = last + 1;
        }
        size_t blen = strlen(base);
        if (blen == 0) { free(norm); continue; }
        bool ascii = true;
        for (size_t j = 0; j < blen; j++) {
            if ((unsigned char)base[j] >= 0x80U) { ascii = false; break; }
        }
        targets[tcnt++] = (PrioTargetSpec){
            .pattern = norm,
            .basename = base,
            .pattern_len = rlen,
            .basename_len = blen,
            .has_sep = has_sep,
            .basename_ascii = ascii,
            .tier = tier,
        };
    }

    *out_targets = targets;
    *out_cnt = tcnt;
    return true;
}

static void free_priority_targets(PrioTargetSpec *targets, size_t tcnt) {
    if (!targets) return;
    for (size_t i = 0; i < tcnt; i++) free(targets[i].pattern);
    free(targets);
}

static void discover_disk_priority_closure(DiskReader *disk,
                                           const PrioTargetSpec *targets,
                                           size_t tcnt,
                                           uint8_t max_sys_tier,
                                           NtfsPartitionCtx **out_parts,
                                           size_t *out_part_cnt,
                                           DiscoveredPE **out_pes,
                                           size_t *out_pe_cnt) {
    *out_parts = NULL;
    *out_part_cnt = 0;
    *out_pes = NULL;
    *out_pe_cnt = 0;

    uint64_t part_offs[128];
    size_t cand_parts = 0;

    uint8_t mbr[512];
    if (!disk_read(disk, 0, mbr, sizeof(mbr))) return;

    if (memcmp(mbr + 3, "NTFS    ", 8) == 0) {
        part_offs[cand_parts++] = 0;
    } else if (mbr[510] == 0x55 && mbr[511] == 0xAA) {
        bool has_gpt_protective = false;
        for (int i = 0; i < 4; i++) {
            if (mbr[446 + i * 16 + 4] == 0xEE) { has_gpt_protective = true; break; }
        }
        if (has_gpt_protective) {
            uint8_t gpt_hdr[512];
            if (disk_read(disk, 512, gpt_hdr, sizeof(gpt_hdr)) && memcmp(gpt_hdr, "EFI PART", 8) == 0) {
                uint64_t ent_lba = rd_le64(gpt_hdr + 72);
                uint32_t num_ents = rd_le32(gpt_hdr + 80);
                uint32_t ent_sz = rd_le32(gpt_hdr + 84);
                if (num_ents > 128U) num_ents = 128U;
                if (ent_sz >= 128U && ent_sz <= 512U) {
                    uint8_t *ents = (uint8_t *)malloc((size_t)num_ents * ent_sz);
                    if (ents && disk_read(disk, ent_lba * 512ULL, ents, (size_t)num_ents * ent_sz)) {
                        for (uint32_t i = 0; i < num_ents && cand_parts < 128U; i++) {
                            const uint8_t *e = ents + (size_t)i * ent_sz;
                            bool empty = true;
                            for (int b = 0; b < 16; b++) if (e[b]) { empty = false; break; }
                            if (empty) continue;
                            uint64_t first_lba = rd_le64(e + 32);
                            uint64_t last_lba = rd_le64(e + 40);
                            if (first_lba > 0 && last_lba > first_lba) {
                                part_offs[cand_parts++] = first_lba * 512ULL;
                            }
                        }
                    }
                    free(ents);
                }
            }
        } else {
            for (int i = 0; i < 4 && cand_parts < 128U; i++) {
                const uint8_t *pe = mbr + 446 + i * 16;
                uint8_t ptype = pe[4];
                uint32_t lba = rd_le32(pe + 8);
                uint32_t secs = rd_le32(pe + 12);
                if (ptype != 0 && lba > 0 && secs > 0) {
                    part_offs[cand_parts++] = (uint64_t)lba * 512ULL;
                }
            }
        }
    }

    if (cand_parts == 0) return;

    NtfsPartitionCtx *parts = (NtfsPartitionCtx *)calloc(cand_parts, sizeof(NtfsPartitionCtx));
    if (!parts) return;
    size_t part_cnt = 0;
    DiscoveredPE *pes = NULL;
    size_t pe_cnt = 0, pe_cap = 0;
    char next_drive = 'C';

    for (size_t i = 0; i < cand_parts; i++) {
        NtfsPartitionCtx ctx;
        if (scan_partition_priority_closure(disk, part_offs[i], next_drive, (uint32_t)part_cnt,
                                            targets, tcnt, max_sys_tier, &ctx, &pes, &pe_cnt, &pe_cap)) {
            parts[part_cnt++] = ctx;
            if (next_drive < 'Z') next_drive++;
        }
    }

    if (pe_cnt > 1U) {
        qsort(pes, pe_cnt, sizeof(DiscoveredPE), cmp_discovered_pe);
    }

    *out_parts = parts;
    *out_part_cnt = part_cnt;
    *out_pes = pes;
    *out_pe_cnt = pe_cnt;
}

static int cmp_hvprio_entry(const void *a, const void *b) {
    const VimHvPrioEntry *ea = (const VimHvPrioEntry *)a;
    const VimHvPrioEntry *eb = (const VimHvPrioEntry *)b;
    if (ea->page_hash < eb->page_hash) return -1;
    if (ea->page_hash > eb->page_hash) return 1;
    return 0;
}

static bool write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t w = write(fd, p, len);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        p += (size_t)w;
        len -= (size_t)w;
    }
    return true;
}

static bool write_hvprio_atomic(const char *outBinPath, const PrioHashSet *set) {
    size_t count = set->count;
    size_t total_bytes = sizeof(VimHvPrioHeader) + count * sizeof(VimHvPrioEntry);
    uint8_t *buf = (uint8_t *)calloc(1, total_bytes);
    if (!buf) return false;

    VimHvPrioHeader *hdr = (VimHvPrioHeader *)buf;
    memcpy(hdr->magic, VIM_HVPRIO_MAGIC, 8);
    hdr->version = VIM_HVPRIO_VERSION;
    hdr->count = (uint32_t)count;

    VimHvPrioEntry *ents = (VimHvPrioEntry *)(buf + sizeof(VimHvPrioHeader));
    size_t w = 0;
    for (size_t i = 0; i < set->cap; i++) {
        if (set->slots[i].tier == 0) continue;
        ents[w].page_hash = set->slots[i].hash;
        ents[w].tier = set->slots[i].tier;
        w++;
    }
    if (w > 1) qsort(ents, w, sizeof(VimHvPrioEntry), cmp_hvprio_entry);

    size_t plen = strlen(outBinPath);
    char *tmp_path = (char *)malloc(plen + 64);
    if (!tmp_path) { free(buf); return false; }
    snprintf(tmp_path, plen + 64, "%s.tmp.%ld", outBinPath, (long)getpid());

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    bool ok = false;
    if (fd >= 0) {
        bool wrote = write_all_fd(fd, buf, total_bytes);
        bool synced = wrote && (fsync(fd) == 0);
        bool closed = (close(fd) == 0);
        if (synced && closed && rename(tmp_path, outBinPath) == 0) {
            ok = true;
        } else {
            unlink(tmp_path);
        }
    }
    free(tmp_path);
    free(buf);
    return ok;
}

int VIMGuestDiskExtractPriorityPageHashes(const char *diskPath,
                                          const char *const *exeNames,
                                          const uint8_t *tiers,
                                          size_t exeCount,
                                          const char *outBinPath,
                                          size_t *outMatchedExes,
                                          size_t *outHashedPages) {
    if (outMatchedExes) *outMatchedExes = 0;
    if (outHashedPages) *outHashedPages = 0;
    if (!diskPath || !diskPath[0] || !outBinPath || !outBinPath[0]) return -1;

    PrioHashSet set;
    if (!prio_set_init(&set, 4096U)) return -1;

    PrioTargetSpec *targets = NULL;
    size_t tcnt = 0;
    if (!parse_priority_targets(exeNames, tiers, exeCount, &targets, &tcnt)) {
        prio_set_free(&set);
        return -1;
    }

    if (tcnt == 0) {
        free_priority_targets(targets, tcnt);
        bool ok = write_hvprio_atomic(outBinPath, &set);
        prio_set_free(&set);
        return ok ? 0 : -1;
    }

    char err[256];
    memset(err, 0, sizeof(err));
    DiskReader disk;
    if (!disk_reader_open(&disk, diskPath, NULL, err, sizeof(err))) {
        free_priority_targets(targets, tcnt);
        prio_set_free(&set);
        return -1;
    }

    NtfsPartitionCtx *parts = NULL;
    size_t part_cnt = 0;
    DiscoveredPE *pes = NULL;
    size_t pe_cnt = 0;
    // Do NOT promote Windows core OS DLLs (System32/SysWOW64/WinSxS) into HVPRIO01 cross-process.
    discover_disk_priority_closure(&disk, targets, tcnt, 0U, &parts, &part_cnt, &pes, &pe_cnt);

    uint8_t *scratch_256k = (uint8_t *)malloc(256U * 1024U);
    size_t matched_exes = 0;
    uint64_t companion_bytes_hashed = 0;

    for (size_t i = 0; i < pe_cnt && set.count < VIM_PRIO_HASH_MAX_TOTAL_PAGES; i++) {
        const DiscoveredPE *pe = &pes[i];
        if (pe->role == PE_ROLE_SYSTEM_IMPORT) continue;
        if (pe->role == PE_ROLE_APP_COMPANION) {
            if (pe->file_size > VIM_PRIO_MAX_COMPANION_DLL_BYTES) continue;
            if (companion_bytes_hashed + pe->file_size > VIM_PRIO_MAX_COMPANION_TOTAL_BYTES) continue;
        }
        const NtfsPartitionCtx *pctx = &parts[pe->part_idx];
        NtfsFileData fd;
        if (ntfs_extract_file_data(&disk, pctx->part_off, pctx->cluster_bytes,
                                   &pctx->mft_runs, pctx->mft_rec_size, pctx->bps,
                                   pe->rec_id, &fd)) {
            if (pe->role == PE_ROLE_APP_COMPANION &&
                (fd.real_size > VIM_PRIO_MAX_COMPANION_DLL_BYTES ||
                 companion_bytes_hashed + fd.real_size > VIM_PRIO_MAX_COMPANION_TOTAL_BYTES)) {
                ntfs_file_data_free(&fd);
                continue;
            }
            size_t mod_cap = (pe->role == PE_ROLE_APP_COMPANION)
                ? VIM_PRIO_HASH_MAX_PAGES_PER_MOD
                : VIM_PRIO_HASH_MAX_TOTAL_PAGES;
            if (pe_hash_executable_pages(&disk, pctx->part_off, pctx->cluster_bytes,
                                         &fd, pe->tier, mod_cap, VIM_PRIO_HASH_MAX_TOTAL_PAGES,
                                         &set, scratch_256k)) {
                matched_exes++;
                if (pe->role == PE_ROLE_APP_COMPANION) {
                    companion_bytes_hashed += fd.real_size;
                }
            }
            ntfs_file_data_free(&fd);
        }
    }

    free(scratch_256k);
    for (size_t i = 0; i < pe_cnt; i++) discovered_pe_free(&pes[i]);
    free(pes);
    for (size_t i = 0; i < part_cnt; i++) ntfs_part_ctx_free(&parts[i]);
    free(parts);
    disk_reader_close(&disk);
    free_priority_targets(targets, tcnt);

    bool wrote = write_hvprio_atomic(outBinPath, &set);
    if (outMatchedExes) *outMatchedExes = matched_exes;
    if (outHashedPages) *outHashedPages = set.count;
    prio_set_free(&set);
    return wrote ? 0 : -1;
}

// ============================================================================
// Read-Only Priority PE Binary Extractor (for Offline Tier-3 LLVM Optimization)
// ============================================================================

static bool ensure_dir_exists(const char *path) {
    if (!path || !path[0]) return false;
    struct stat st;
    if (stat(path, &st) == 0) {
        return S_ISDIR(st.st_mode);
    }
    size_t len = strlen(path);
    char *tmp = (char *)malloc(len + 1U);
    if (!tmp) return false;
    memcpy(tmp, path, len + 1U);
    while (len > 1U && tmp[len - 1U] == '/') tmp[--len] = '\0';

    for (size_t i = 1U; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                free(tmp);
                return false;
            }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        free(tmp);
        return false;
    }
    free(tmp);
    return (stat(path, &st) == 0) && S_ISDIR(st.st_mode);
}

static void sanitize_pe_filename(const char *name, char *out, size_t out_sz) {
    if (!name || !name[0] || out_sz < 12U) {
        snprintf(out, out_sz, "module.bin");
        return;
    }
    const char *dot = strrchr(name, '.');
    size_t nlen = strlen(name);
    size_t ext_len = (dot && dot != name && strlen(dot) <= 12U) ? strlen(dot) : 0U;
    size_t max_base = (out_sz > ext_len + 1U) ? (out_sz - 1U - ext_len) : 1U;
    if (max_base > 100U) max_base = 100U;
    size_t base_src_len = ext_len ? (size_t)(dot - name) : nlen;
    if (base_src_len > max_base) base_src_len = max_base;

    size_t w = 0;
    for (size_t i = 0; i < base_src_len && w + 1U < out_sz; i++) {
        unsigned char c = (unsigned char)name[i];
        out[w++] = (isalnum(c) || c == '_' || c == '-' || c == '.') ? (char)c : '_';
    }
    if (ext_len > 0U) {
        for (size_t i = 0; i < ext_len && w + 1U < out_sz; i++) {
            unsigned char c = (unsigned char)dot[i];
            out[w++] = (isalnum(c) || c == '.' || c == '_' || c == '-') ? (char)c : '_';
        }
    }
    if (w == 0) {
        snprintf(out, out_sz, "module.bin");
        return;
    }
    out[w] = '\0';
    for (size_t i = 0; i + 1U < w; i++) {
        if (out[i] == '.' && out[i + 1U] == '.') out[i] = '_';
    }
}

void VIMGuestFreeExtractedPEList(VIMGuestExtractedPEList *list) {
    if (!list) return;
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i].guest_path);
        free(list->items[i].local_path);
    }
    free(list->items);
    memset(list, 0, sizeof(*list));
}

int VIMGuestDiskExtractPriorityPEFiles(const char *diskPath,
                                       const char *const *exeNames,
                                       const uint8_t *tiers,
                                       size_t exeCount,
                                       const char *outDir,
                                       uint64_t maxTotalBytes,
                                       uint64_t maxSingleFileBytes,
                                       VIMGuestExtractedPEList *outList) {
    if (!outList) return -1;
    memset(outList, 0, sizeof(*outList));
    if (!diskPath || !diskPath[0]) {
        snprintf(outList->error, sizeof(outList->error), "No disk path specified");
        return -1;
    }
    if (!outDir || !outDir[0]) {
        snprintf(outList->error, sizeof(outList->error), "No output directory specified");
        return -1;
    }
    if (!ensure_dir_exists(outDir)) {
        snprintf(outList->error, sizeof(outList->error), "Failed to create output directory: %s", strerror(errno));
        return -1;
    }

    if (maxTotalBytes == 0) maxTotalBytes = 512ULL << 20;
    if (maxSingleFileBytes == 0) maxSingleFileBytes = 256ULL << 20;

    PrioTargetSpec *targets = NULL;
    size_t tcnt = 0;
    if (!parse_priority_targets(exeNames, tiers, exeCount, &targets, &tcnt)) {
        snprintf(outList->error, sizeof(outList->error), "Out of memory parsing priority targets");
        return -1;
    }
    if (tcnt == 0) {
        free_priority_targets(targets, tcnt);
        return 0;
    }

    DiskReader disk;
    if (!disk_reader_open(&disk, diskPath, NULL, outList->error, sizeof(outList->error))) {
        free_priority_targets(targets, tcnt);
        return -1;
    }

    NtfsPartitionCtx *parts = NULL;
    size_t part_cnt = 0;
    DiscoveredPE *pes = NULL;
    size_t pe_cnt = 0;
    // Never extract Windows core OS DLLs (ntdll/kernel32/user32/gdi32/...) into offline Tier-3:
    // keep 100% of Tier-3 loop budget on user target apps and never touch boot-critical OS DLLs.
    discover_disk_priority_closure(&disk, targets, tcnt, 0U, &parts, &part_cnt, &pes, &pe_cnt);

    const size_t io_chunk = 256U * 1024U;
    uint8_t *io_buf = (uint8_t *)malloc(io_chunk);
    if (!io_buf) {
        snprintf(outList->error, sizeof(outList->error), "Out of memory allocating IO buffer");
        for (size_t i = 0; i < pe_cnt; i++) discovered_pe_free(&pes[i]);
        free(pes);
        for (size_t i = 0; i < part_cnt; i++) ntfs_part_ctx_free(&parts[i]);
        free(parts);
        disk_reader_close(&disk);
        free_priority_targets(targets, tcnt);
        return -1;
    }

    size_t dir_len = strlen(outDir);
    while (dir_len > 1U && outDir[dir_len - 1U] == '/') dir_len--;

    int rc = 0;
    for (size_t i = 0; i < pe_cnt; i++) {
        const DiscoveredPE *pe = &pes[i];
        if (pe->file_size == 0 || pe->file_size > maxSingleFileBytes) continue;
        if (pe->file_size > maxTotalBytes || outList->total_bytes > maxTotalBytes - pe->file_size) continue;

        const NtfsPartitionCtx *pctx = &parts[pe->part_idx];
        NtfsFileData fd;
        if (!ntfs_extract_file_data(&disk, pctx->part_off, pctx->cluster_bytes,
                                    &pctx->mft_runs, pctx->mft_rec_size, pctx->bps,
                                    pe->rec_id, &fd)) {
            continue;
        }
        uint64_t fsize = fd.real_size;
        if (fsize == 0 || fsize > maxSingleFileBytes ||
            fsize > maxTotalBytes || outList->total_bytes > maxTotalBytes - fsize) {
            ntfs_file_data_free(&fd);
            continue;
        }

        char safe_name[128];
        sanitize_pe_filename(pe->name, safe_name, sizeof(safe_name));
        size_t lpath_sz = dir_len + 1U + 16U + strlen(safe_name) + 1U;
        char *local_path = (char *)malloc(lpath_sz);
        if (!local_path) {
            ntfs_file_data_free(&fd);
            snprintf(outList->error, sizeof(outList->error), "Out of memory allocating output path");
            rc = -1;
            break;
        }
        snprintf(local_path, lpath_sz, "%.*s/%03zu_%s",
                 (int)dir_len, outDir, outList->count, safe_name);

        int ofd = open(local_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (ofd < 0) {
            snprintf(outList->error, sizeof(outList->error), "Failed to create %s: %s", local_path, strerror(errno));
            free(local_path);
            ntfs_file_data_free(&fd);
            rc = -1;
            break;
        }

        bool io_ok = true;
        uint64_t off = 0;
        while (off < fsize) {
            uint64_t rem = fsize - off;
            size_t chunk = (rem > io_chunk) ? io_chunk : (size_t)rem;
            if (!ntfs_file_read(&disk, pctx->part_off, pctx->cluster_bytes, &fd, off, io_buf, chunk) ||
                !write_all_fd(ofd, io_buf, chunk)) {
                io_ok = false;
                break;
            }
            off += chunk;
        }
        if (close(ofd) != 0) io_ok = false;
        ntfs_file_data_free(&fd);

        if (!io_ok) {
            unlink(local_path);
            snprintf(outList->error, sizeof(outList->error), "Failed writing extracted PE %s", local_path);
            free(local_path);
            rc = -1;
            break;
        }

        if (outList->count == outList->capacity) {
            size_t ncap = outList->capacity ? outList->capacity * 2U : 32U;
            VIMGuestExtractedPE *ni = (VIMGuestExtractedPE *)realloc(outList->items,
                                                                     ncap * sizeof(VIMGuestExtractedPE));
            if (!ni) {
                unlink(local_path);
                free(local_path);
                snprintf(outList->error, sizeof(outList->error), "Out of memory growing extracted PE list");
                rc = -1;
                break;
            }
            outList->items = ni;
            outList->capacity = ncap;
        }

        char *gpath_dup = strdup(pe->guest_path ? pe->guest_path : "");
        if (!gpath_dup) {
            unlink(local_path);
            free(local_path);
            snprintf(outList->error, sizeof(outList->error), "Out of memory duplicating guest path");
            rc = -1;
            break;
        }

        outList->items[outList->count++] = (VIMGuestExtractedPE){
            .guest_path = gpath_dup,
            .local_path = local_path,
            .tier = pe->tier,
            .is_dll = pe->is_dll,
            .is_pe64 = pe->is_pe64,
            .size = fsize,
        };
        outList->total_bytes += fsize;
    }

    free(io_buf);
    for (size_t i = 0; i < pe_cnt; i++) discovered_pe_free(&pes[i]);
    free(pes);
    for (size_t i = 0; i < part_cnt; i++) ntfs_part_ctx_free(&parts[i]);
    free(parts);
    disk_reader_close(&disk);
    free_priority_targets(targets, tcnt);

    if (rc != 0) {
        char saved_err[256];
        memcpy(saved_err, outList->error, sizeof(saved_err));
        VIMGuestFreeExtractedPEList(outList);
        memcpy(outList->error, saved_err, sizeof(saved_err));
    }
    return rc;
}

static int cmp_u64_asc(const void *a, const void *b) {
    uint64_t ua = *(const uint64_t *)a;
    uint64_t ub = *(const uint64_t *)b;
    if (ua < ub) return -1;
    if (ua > ub) return 1;
    return 0;
}

static bool prio_set_contains(const PrioHashSet *s, uint64_t hash) {
    if (!s || !s->slots || s->cap == 0) return false;
    size_t mask = s->cap - 1U;
    size_t idx = (size_t)hash & mask;
    while (s->slots[idx].tier != 0) {
        if (s->slots[idx].hash == hash) return true;
        idx = (idx + 1U) & mask;
    }
    return false;
}

static bool export_sorted_hashes(const PrioHashSet *src,
                                 const PrioHashSet *exclude,
                                 uint64_t **out_hashes,
                                 size_t *out_count) {
    if (out_hashes) *out_hashes = NULL;
    if (out_count) *out_count = 0;
    if (!out_hashes && !out_count) return true;

    size_t n = 0;
    for (size_t i = 0; i < src->cap; i++) {
        if (src->slots[i].tier == 0) continue;
        if (exclude && prio_set_contains(exclude, src->slots[i].hash)) continue;
        n++;
    }
    if (out_count) *out_count = n;
    if (!out_hashes || n == 0) return true;

    uint64_t *arr = (uint64_t *)malloc(n * sizeof(uint64_t));
    if (!arr) {
        if (out_count) *out_count = 0;
        return false;
    }
    size_t w = 0;
    for (size_t i = 0; i < src->cap; i++) {
        if (src->slots[i].tier == 0) continue;
        if (exclude && prio_set_contains(exclude, src->slots[i].hash)) continue;
        arr[w++] = src->slots[i].hash;
    }
    if (w > 1U) qsort(arr, w, sizeof(uint64_t), cmp_u64_asc);
    *out_hashes = arr;
    if (out_count) *out_count = w;
    return true;
}

void VIMGuestFreeProcessPageHashes(uint64_t *ownHashes,
                                   uint64_t *sysHashes,
                                   char **ownModules,
                                   size_t ownModuleCount) {
    free(ownHashes);
    free(sysHashes);
    if (ownModules) {
        for (size_t i = 0; i < ownModuleCount; i++) {
            free(ownModules[i]);
        }
        free(ownModules);
    }
}

int VIMGuestDiskExtractProcessPageHashes(const char *diskPath,
                                         const char *exeName,
                                         uint64_t **outOwnHashes,
                                         size_t *outOwnCount,
                                         uint64_t **outSysHashes,
                                         size_t *outSysCount,
                                         char ***outOwnModules,
                                         size_t *outOwnModuleCount) {
    if (outOwnHashes) *outOwnHashes = NULL;
    if (outOwnCount) *outOwnCount = 0;
    if (outSysHashes) *outSysHashes = NULL;
    if (outSysCount) *outSysCount = 0;
    if (outOwnModules) *outOwnModules = NULL;
    if (outOwnModuleCount) *outOwnModuleCount = 0;

    if (!diskPath || !diskPath[0] || !exeName || !exeName[0]) return -1;

    const char *names[1] = { exeName };
    const uint8_t tiers[1] = { VIM_HVPRIO_TIER_MAX };
    PrioTargetSpec *targets = NULL;
    size_t tcnt = 0;
    if (!parse_priority_targets(names, tiers, 1U, &targets, &tcnt)) {
        return -1;
    }
    if (tcnt == 0) {
        free_priority_targets(targets, tcnt);
        return 0;
    }

    char err[256];
    memset(err, 0, sizeof(err));
    DiskReader disk;
    if (!disk_reader_open(&disk, diskPath, NULL, err, sizeof(err))) {
        free_priority_targets(targets, tcnt);
        return -1;
    }

    PrioHashSet own_set;
    PrioHashSet sys_set;
    if (!prio_set_init(&own_set, 512U)) {
        disk_reader_close(&disk);
        free_priority_targets(targets, tcnt);
        return -1;
    }
    if (!prio_set_init(&sys_set, 512U)) {
        prio_set_free(&own_set);
        disk_reader_close(&disk);
        free_priority_targets(targets, tcnt);
        return -1;
    }

    NtfsPartitionCtx *parts = NULL;
    size_t part_cnt = 0;
    DiscoveredPE *pes = NULL;
    size_t pe_cnt = 0;
    discover_disk_priority_closure(&disk, targets, tcnt, VIM_HVPRIO_TIER_MAX, &parts, &part_cnt, &pes, &pe_cnt);

    uint8_t *scratch_256k = (uint8_t *)malloc(256U * 1024U);
    char **mods = NULL;
    size_t mod_cnt = 0, mod_cap = 0;

    for (size_t i = 0; i < pe_cnt; i++) {
        const DiscoveredPE *pe = &pes[i];
        const NtfsPartitionCtx *pctx = &parts[pe->part_idx];
        bool is_own = (pe->role == PE_ROLE_DIRECT_TARGET || pe->role == PE_ROLE_APP_COMPANION);
        PrioHashSet *dst = is_own ? &own_set : &sys_set;
        if (!is_own && !outSysHashes && !outSysCount) continue;

        NtfsFileData fd;
        if (ntfs_extract_file_data(&disk, pctx->part_off, pctx->cluster_bytes,
                                   &pctx->mft_runs, pctx->mft_rec_size, pctx->bps,
                                   pe->rec_id, &fd)) {
            bool hashed = pe_hash_executable_pages(&disk, pctx->part_off, pctx->cluster_bytes,
                                                   &fd, VIM_HVPRIO_TIER_MAX,
                                                   VIM_PRIO_MAX_PAGES_PER_EXE, VIM_PRIO_MAX_TOTAL_PAGES,
                                                   dst, scratch_256k);
            ntfs_file_data_free(&fd);
            if (hashed && is_own && outOwnModules && pe->name && pe->name[0]) {
                bool dup = false;
                for (size_t m = 0; m < mod_cnt; m++) {
                    if (strcasecmp(mods[m], pe->name) == 0) { dup = true; break; }
                }
                if (!dup) {
                    if (mod_cnt == mod_cap) {
                        size_t ncap = mod_cap ? mod_cap * 2U : 16U;
                        char **nm = (char **)realloc(mods, ncap * sizeof(char *));
                        if (nm) { mods = nm; mod_cap = ncap; }
                    }
                    if (mod_cnt < mod_cap) {
                        char *copy = strdup(pe->name);
                        if (copy) mods[mod_cnt++] = copy;
                    }
                }
            }
        }
    }

    free(scratch_256k);
    for (size_t i = 0; i < pe_cnt; i++) discovered_pe_free(&pes[i]);
    free(pes);
    for (size_t i = 0; i < part_cnt; i++) ntfs_part_ctx_free(&parts[i]);
    free(parts);
    disk_reader_close(&disk);
    free_priority_targets(targets, tcnt);

    uint64_t *own_arr = NULL;
    size_t own_n = 0;
    uint64_t *sys_arr = NULL;
    size_t sys_n = 0;
    bool ok = export_sorted_hashes(&own_set, NULL, outOwnHashes ? &own_arr : NULL, &own_n)
           && export_sorted_hashes(&sys_set, &own_set, outSysHashes ? &sys_arr : NULL, &sys_n);

    prio_set_free(&own_set);
    prio_set_free(&sys_set);

    if (!ok) {
        VIMGuestFreeProcessPageHashes(own_arr, sys_arr, mods, mod_cnt);
        return -1;
    }

    if (outOwnHashes) *outOwnHashes = own_arr;
    if (outOwnCount) *outOwnCount = own_n;
    if (outSysHashes) *outSysHashes = sys_arr;
    if (outSysCount) *outSysCount = sys_n;
    if (outOwnModules) {
        *outOwnModules = mods;
        if (outOwnModuleCount) *outOwnModuleCount = mod_cnt;
    } else {
        if (outOwnModuleCount) *outOwnModuleCount = mod_cnt;
        VIMGuestFreeProcessPageHashes(NULL, NULL, mods, mod_cnt);
    }
    return 0;
}
