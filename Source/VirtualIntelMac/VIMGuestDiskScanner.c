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
