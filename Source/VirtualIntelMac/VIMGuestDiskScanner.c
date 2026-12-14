#include "VIMGuestDiskScanner.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
        if (starts_with_ci(path + 2, "\\Windows") ||
            starts_with_ci(path + 2, "\\$Recycle.Bin") ||
            starts_with_ci(path + 2, "\\System Volume Information") ||
            starts_with_ci(path + 2, "\\ProgramData\\Package Cache") ||
            starts_with_ci(path + 2, "\\Recovery") ||
            starts_with_ci(path + 2, "\\PerfLogs") ||
            starts_with_ci(path + 2, "\\Boot")) {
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
    int c = strcasecmp(ea->name ?: "", eb->name ?: "");
    if (c != 0) return c;
    return strcasecmp(ea->directory ?: "", eb->directory ?: "");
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

#define VIM_PRIO_MAX_PAGES_PER_EXE 16384U
#define VIM_PRIO_MAX_TOTAL_PAGES   65536U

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
    if (tier > 2) tier = 2;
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
    uint64_t rec_id;
    uint64_t parent_id;
    char *name;
    uint8_t tier;
} PrioMftCandidate;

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

    for (uint16_t s = 0; s < num_secs && exe_pages_hashed < VIM_PRIO_MAX_PAGES_PER_EXE && out_set->count < VIM_PRIO_MAX_TOTAL_PAGES; s++) {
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
            for (uint64_t vp = p_start; vp < p_end && exe_pages_hashed < VIM_PRIO_MAX_PAGES_PER_EXE && out_set->count < VIM_PRIO_MAX_TOTAL_PAGES; vp += 4096ULL) {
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
            while (off_in_sec < init_sz && exe_pages_hashed < VIM_PRIO_MAX_PAGES_PER_EXE && out_set->count < VIM_PRIO_MAX_TOTAL_PAGES) {
                uint64_t rem = init_sz - off_in_sec;
                size_t to_read = (rem > batch_bytes) ? (size_t)batch_bytes : (size_t)rem;
                size_t padded = (to_read + 4095U) & ~(size_t)4095U;
                if (padded > to_read) memset(scratch_256k + to_read, 0, padded - to_read);
                if (!ntfs_file_read(disk, part_off, cluster_bytes, fd, (uint64_t)raw_off + off_in_sec, scratch_256k, to_read)) break;
                for (size_t p_off = 0; p_off < padded && exe_pages_hashed < VIM_PRIO_MAX_PAGES_PER_EXE && out_set->count < VIM_PRIO_MAX_TOTAL_PAGES; p_off += 4096U) {
                    const uint8_t *pg = scratch_256k + p_off;
                    if (page_is_all_zero(pg)) continue;
                    uint64_t h = vim_hash_page_4096(pg);
                    if (prio_set_insert(out_set, h, tier)) exe_pages_hashed++;
                }
                off_in_sec += to_read;
            }
        } else {
            // General path (non-4KB-aligned VirtualAddress)
            for (uint64_t vp = first_page; vp < last_init_page && exe_pages_hashed < VIM_PRIO_MAX_PAGES_PER_EXE && out_set->count < VIM_PRIO_MAX_TOTAL_PAGES; vp += 4096ULL) {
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

static bool extract_priority_from_ntfs_partition(DiskReader *disk,
                                                 uint64_t part_off,
                                                 char drive_letter,
                                                 const PrioTargetSpec *targets,
                                                 size_t target_cnt,
                                                 bool need_dir_map,
                                                 PrioHashSet *out_set,
                                                 size_t *out_matched_exes,
                                                 uint8_t *scratch_256k) {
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

    uint64_t total_records = mft_data_bytes / mft_rec_size;
    if (total_records == 0) total_records = (mft_runs.total_clusters * cluster_bytes) / mft_rec_size;
    if (total_records > 1000000ULL) total_records = 1000000ULL;

    DirMap dirs;
    memset(&dirs, 0, sizeof(dirs));
    if (need_dir_map) dirmap_init(&dirs, 16384);

    PrioMftCandidate *cands = NULL;
    size_t cand_cnt = 0, cand_cap = 0;

    const size_t chunk_bytes = 256U * 1024U;
    uint8_t *io_buf = (uint8_t *)malloc(chunk_bytes);
    if (!io_buf) {
        if (need_dir_map) dirmap_free(&dirs);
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
            to_read = (to_read / mft_rec_size) * mft_rec_size;
            if (to_read == 0) break;
            if (!disk_read(disk, run_disk_off + run_off, io_buf, to_read)) break;

            size_t nrecs = to_read / mft_rec_size;
            for (size_t k = 0; k < nrecs && rec_id < total_records; k++, rec_id++) {
                uint8_t *rec = io_buf + k * mft_rec_size;
                if (memcmp(rec, "FILE", 4) != 0) continue;
                uint16_t flags = rd_le16(rec + 22);
                if (!(flags & 0x0001)) continue;
                uint64_t base_ref = rd_le64(rec + 32) & 0x0000FFFFFFFFFFFFULL;
                if (base_ref != 0) continue;
                bool is_dir = (flags & 0x0002) != 0;
                if (is_dir && !need_dir_map) continue;
                if (!ntfs_apply_fixup(rec, mft_rec_size, bps)) continue;

                uint64_t best_parent = 0;
                const uint8_t *best_name_u16 = NULL;
                size_t best_name_len = 0;
                int best_ns_score = -1;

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
                                int score = (ns == 3) ? 4 : (ns == 1 ? 3 : (ns == 0 ? 2 : 1));
                                if (score > best_ns_score) {
                                    best_ns_score = score;
                                    best_parent = rd_le64(fn) & 0x0000FFFFFFFFFFFFULL;
                                    best_name_u16 = fn + 66;
                                    best_name_len = nlen;
                                }
                            }
                        }
                    }
                    ao += (uint16_t)al;
                }

                if (!best_name_u16 || best_name_len == 0) continue;
                if (is_dir) {
                    char *dname = utf16le_to_utf8(best_name_u16, best_name_len);
                    if (dname) dirmap_put(&dirs, rec_id, best_parent, dname);
                    continue;
                }

                // Fast inline basename check against target specs
                bool any_base_match = false;
                uint8_t max_base_tier = 0;
                char *utf8_name = NULL;
                for (size_t t = 0; t < target_cnt; t++) {
                    bool hit = false;
                    if (targets[t].basename_ascii) {
                        hit = utf16le_equals_ascii_ci(best_name_u16, best_name_len,
                                                      targets[t].basename, targets[t].basename_len);
                    } else {
                        if (!utf8_name) utf8_name = utf16le_to_utf8(best_name_u16, best_name_len);
                        if (utf8_name && strcasecmp(utf8_name, targets[t].basename) == 0) hit = true;
                    }
                    if (hit) {
                        any_base_match = true;
                        if (!targets[t].has_sep && targets[t].tier > max_base_tier) {
                            max_base_tier = targets[t].tier;
                        }
                    }
                }
                if (!any_base_match) {
                    free(utf8_name);
                    continue;
                }
                if (need_dir_map && !utf8_name) {
                    utf8_name = utf16le_to_utf8(best_name_u16, best_name_len);
                }
                if (cand_cnt == cand_cap) {
                    size_t nc = cand_cap ? cand_cap * 2 : 32;
                    PrioMftCandidate *arr = (PrioMftCandidate *)realloc(cands, nc * sizeof(PrioMftCandidate));
                    if (!arr) { free(utf8_name); continue; }
                    cands = arr;
                    cand_cap = nc;
                }
                cands[cand_cnt++] = (PrioMftCandidate){
                    .rec_id = rec_id,
                    .parent_id = best_parent,
                    .name = utf8_name,
                    .tier = max_base_tier,
                };
            }
            run_off += to_read;
        }
    }

    // Extract PE executable pages for matched candidates
    for (size_t i = 0; i < cand_cnt; i++) {
        uint8_t tier = cands[i].tier;
        if (need_dir_map && cands[i].name) {
            char *dir_path = reconstruct_dir_path(&dirs, cands[i].parent_id, drive_letter, NULL);
            if (dir_path) {
                size_t dl = strlen(dir_path);
                size_t nl = strlen(cands[i].name);
                char *full = (char *)malloc(dl + 1 + nl + 1);
                if (full) {
                    bool trailing = (dl > 0 && dir_path[dl - 1] == '\\');
                    snprintf(full, dl + 1 + nl + 1, "%s%s%s", dir_path, trailing ? "" : "\\", cands[i].name);
                    for (size_t t = 0; t < target_cnt; t++) {
                        if (!targets[t].has_sep) continue;
                        if (path_matches_suffix_ci(full, targets[t].pattern, targets[t].pattern_len)) {
                            if (targets[t].tier > tier) tier = targets[t].tier;
                        }
                    }
                    free(full);
                }
                free(dir_path);
            }
        }
        if (tier >= 1 && out_set->count < VIM_PRIO_MAX_TOTAL_PAGES) {
            NtfsFileData fd;
            if (ntfs_extract_file_data(disk, part_off, cluster_bytes, &mft_runs, mft_rec_size, bps, cands[i].rec_id, &fd)) {
                if (pe_hash_executable_pages(disk, part_off, cluster_bytes, &fd, tier, out_set, scratch_256k)) {
                    (*out_matched_exes)++;
                }
                ntfs_file_data_free(&fd);
            }
        }
        free(cands[i].name);
    }

    free(cands);
    free(io_buf);
    if (need_dir_map) dirmap_free(&dirs);
    free(mft_runs.runs);
    return true;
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
    if (!prio_set_init(&set, 4096)) return -1;

    if (!exeNames || exeCount == 0) {
        bool ok = write_hvprio_atomic(outBinPath, &set);
        prio_set_free(&set);
        return ok ? 0 : -1;
    }

    PrioTargetSpec *targets = (PrioTargetSpec *)calloc(exeCount, sizeof(PrioTargetSpec));
    if (!targets) { prio_set_free(&set); return -1; }
    size_t tcnt = 0;
    bool need_dir_map = false;

    for (size_t i = 0; i < exeCount; i++) {
        const char *raw = exeNames[i];
        if (!raw || !raw[0]) continue;
        uint8_t tier = tiers ? tiers[i] : 2U;
        if (tier == 0) continue;
        if (tier > 2U) tier = 2U;

        size_t rlen = strlen(raw);
        char *norm = (char *)malloc(rlen + 1);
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
            need_dir_map = true;
        }
        size_t blen = strlen(base);
        if (blen == 0) { free(norm); continue; }
        bool ascii = true;
        for (size_t j = 0; j < blen; j++) {
            if ((unsigned char)base[j] >= 0x80) { ascii = false; break; }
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

    if (tcnt == 0) {
        free(targets);
        bool ok = write_hvprio_atomic(outBinPath, &set);
        prio_set_free(&set);
        return ok ? 0 : -1;
    }

    char err[256];
    memset(err, 0, sizeof(err));
    DiskReader disk;
    if (!disk_reader_open(&disk, diskPath, NULL, err, sizeof(err))) {
        for (size_t i = 0; i < tcnt; i++) free(targets[i].pattern);
        free(targets);
        prio_set_free(&set);
        return -1;
    }

    uint8_t *scratch_256k = (uint8_t *)malloc(256U * 1024U);
    size_t matched_exes = 0;
    uint8_t mbr[512];
    if (disk_read(&disk, 0, mbr, sizeof(mbr))) {
        char next_drive = 'C';
        if (memcmp(mbr + 3, "NTFS    ", 8) == 0) {
            extract_priority_from_ntfs_partition(&disk, 0, next_drive++, targets, tcnt, need_dir_map,
                                                 &set, &matched_exes, scratch_256k);
        } else if (mbr[510] == 0x55 && mbr[511] == 0xAA) {
            bool has_gpt_protective = false;
            for (int i = 0; i < 4; i++) {
                if (mbr[446 + i * 16 + 4] == 0xEE) { has_gpt_protective = true; break; }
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
                                    if (extract_priority_from_ntfs_partition(&disk, first_lba * 512ULL, next_drive,
                                                                             targets, tcnt, need_dir_map,
                                                                             &set, &matched_exes, scratch_256k)) {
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
                        if (extract_priority_from_ntfs_partition(&disk, (uint64_t)lba * 512ULL, next_drive,
                                                                 targets, tcnt, need_dir_map,
                                                                 &set, &matched_exes, scratch_256k)) {
                            if (next_drive < 'Z') next_drive++;
                        }
                    }
                }
            }
        }
    }

    free(scratch_256k);
    disk_reader_close(&disk);
    for (size_t i = 0; i < tcnt; i++) free(targets[i].pattern);
    free(targets);

    bool wrote = write_hvprio_atomic(outBinPath, &set);
    if (outMatchedExes) *outMatchedExes = matched_exes;
    if (outHashedPages) *outHashedPages = set.count;
    prio_set_free(&set);
    return wrote ? 0 : -1;
}
