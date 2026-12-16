// SPDX-License-Identifier: GPL-3.0-or-later
// Offline Windows NT 5.x (2000/XP/Server 2003) registry hive compiler.
// Parses TXTSETUP.SIF [HiveInfs.Fresh] INF files (HIVESYS, HIVESFT, HIVECLS,
// HIVEDEF, HIVEUSD, HIVESXS, DMREG, HIVSFT32, HIVCLS32) into compact regf v1.3
// (Windows 2000) or regf v1.5 (XP/Server 2003) hives using the security
// descriptor from ISO SETUPREG.HIV, then applies the Stage 1 -> Stage 2
// (GUI setup) boot handoff configuration.
// Never executes any guest binary.
#include "disk.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <hivex.h>
#include <iconv.h>
#include <libkern/OSByteOrder.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

// ---------------- In-memory registry tree ----------------

typedef struct RegVal {
    char *name;            // UTF-8 ("" for default value)
    uint32_t type;         // REG_SZ=1, REG_EXPAND_SZ=2, REG_BINARY=3, REG_DWORD=4, REG_MULTI_SZ=7, ...
    uint8_t *data;
    size_t len;
} RegVal;

typedef struct RegKey {
    char *name;            // UTF-8 key name
    struct RegKey **kids;
    size_t nkids, ckids;
    RegVal *vals;
    size_t nvals, cvals;
    // Serialized cell offset (relative to 0x1000) during regf emission
    uint32_t nk_off;
} RegKey;

static RegKey *rk_new(const char *name)
{
    RegKey *k = calloc(1, sizeof(*k));
    check(k != NULL, "RegKey alloc");
    k->name = strdup(name);
    check(k->name != NULL, "RegKey name");
    return k;
}

static void rk_free(RegKey *k)
{
    if (!k) return;
    for (size_t i = 0; i < k->nkids; i++) rk_free(k->kids[i]);
    free(k->kids);
    for (size_t i = 0; i < k->nvals; i++) {
        free(k->vals[i].name);
        free(k->vals[i].data);
    }
    free(k->vals);
    free(k->name);
    free(k);
}

// Case-insensitive comparison matching Windows Cm upper-case ASCII/UTF-8 order.
static int ci_cmp(const char *a, const char *b)
{
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    while (*pa && *pb) {
        int ca = (*pa < 128) ? toupper(*pa) : *pa;
        int cb = (*pb < 128) ? toupper(*pb) : *pb;
        if (ca != cb) return ca - cb;
        pa++;
        pb++;
    }
    return (int)*pa - (int)*pb;
}

static RegKey *rk_find_or_add_child(RegKey *parent, const char *name, bool create)
{
    // Binary search on sorted parent->kids
    size_t lo = 0, hi = parent->nkids;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = ci_cmp(parent->kids[mid]->name, name);
        if (c == 0) return parent->kids[mid];
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    if (!create) return NULL;
    if (parent->nkids == parent->ckids) {
        parent->ckids = parent->ckids ? parent->ckids * 2 : 8;
        parent->kids = realloc(parent->kids, parent->ckids * sizeof(*parent->kids));
        check(parent->kids != NULL, "RegKey kids realloc");
    }
    RegKey *child = rk_new(name);
    if (lo < parent->nkids) {
        memmove(parent->kids + lo + 1, parent->kids + lo,
                (parent->nkids - lo) * sizeof(*parent->kids));
    }
    parent->kids[lo] = child;
    parent->nkids++;
    return child;
}

static RegKey *rk_open_path(RegKey *root, const char *path, bool create)
{
    if (!path || !*path) return root;
    char buf[2048];
    if (strlcpy(buf, path, sizeof(buf)) >= sizeof(buf)) return NULL;
    RegKey *cur = root;
    char *p = buf;
    while (*p) {
        while (*p == '\\') p++;
        if (!*p) break;
        char *sep = p;
        while (*sep && *sep != '\\') sep++;
        char saved = *sep;
        *sep = '\0';
        cur = rk_find_or_add_child(cur, p, create);
        if (!cur) return NULL;
        p = saved ? sep + 1 : sep;
    }
    return cur;
}

static RegVal *rk_find_val(RegKey *k, const char *name)
{
    for (size_t i = 0; i < k->nvals; i++) {
        if (!ci_cmp(k->vals[i].name, name)) return &k->vals[i];
    }
    return NULL;
}

static void rk_set_val(RegKey *k, const char *name, uint32_t type,
                       const uint8_t *data, size_t len, bool noclobber, bool overwrite_only)
{
    RegVal *v = rk_find_val(k, name);
    if (v) {
        if (noclobber) return;
        free(v->data);
        v->data = len ? malloc(len) : NULL;
        if (len) {
            check(v->data != NULL, "RegVal data");
            memcpy(v->data, data, len);
        }
        v->type = type;
        v->len = len;
        return;
    }
    if (overwrite_only) return;
    if (k->nvals == k->cvals) {
        k->cvals = k->cvals ? k->cvals * 2 : 4;
        k->vals = realloc(k->vals, k->cvals * sizeof(*k->vals));
        check(k->vals != NULL, "RegVal list realloc");
    }
    RegVal *nv = &k->vals[k->nvals++];
    nv->name = strdup(name);
    check(nv->name != NULL, "RegVal name");
    nv->type = type;
    nv->len = len;
    nv->data = len ? malloc(len) : NULL;
    if (len) {
        check(nv->data != NULL, "RegVal data");
        memcpy(nv->data, data, len);
    }
}

static void rk_del_val(RegKey *k, const char *name)
{
    for (size_t i = 0; i < k->nvals; i++) {
        if (!ci_cmp(k->vals[i].name, name)) {
            free(k->vals[i].name);
            free(k->vals[i].data);
            if (i + 1 < k->nvals) {
                memmove(&k->vals[i], &k->vals[i + 1],
                        (k->nvals - i - 1) * sizeof(*k->vals));
            }
            k->nvals--;
            return;
        }
    }
}

static void rk_set_dword(RegKey *k, const char *name, uint32_t val)
{
    uint8_t b[4];
    OSWriteLittleInt32(b, 0, val);
    rk_set_val(k, name, 4, b, 4, false, false);
}

static void rk_set_ascii_str(RegKey *k, const char *name, uint32_t type, const char *s)
{
    size_t n = strlen(s);
    uint8_t *buf = calloc(n + 1, 2);
    check(buf != NULL, "UTF-16 str");
    for (size_t i = 0; i < n; i++) OSWriteLittleInt16(buf, i * 2, (uint8_t)s[i]);
    rk_set_val(k, name, type, buf, (n + 1) * 2, false, false);
    free(buf);
}

static void rk_set_ascii_multisz(RegKey *k, const char *name, const char *const *items, size_t count)
{
    size_t chars = 1; // trailing extra NUL
    for (size_t i = 0; i < count; i++) chars += strlen(items[i]) + 1;
    if (count == 0) chars = 1; // single NUL if empty (matches ref hives [""])
    uint8_t *buf = calloc(chars, 2);
    check(buf != NULL, "UTF-16 multisz");
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        size_t n = strlen(items[i]);
        for (size_t j = 0; j < n; j++) OSWriteLittleInt16(buf, (pos++) * 2, (uint8_t)items[i][j]);
        pos++; // NUL terminator
    }
    rk_set_val(k, name, 7, buf, chars * 2, false, false);
    free(buf);
}

// ---------------- Compact regf v1.3 / v1.5 writer ----------------

typedef struct {
    uint8_t *buf;
    size_t bins_len;     // total hbin bytes (multiple of 4096)
    size_t cap;          // allocated bytes (4096 + cap_bins)
    size_t cur_hbin;     // offset relative to 0x1000 of current hbin start
    size_t cur_hbin_sz;  // size of current hbin
    size_t cur_pos;      // next free offset relative to 0x1000
    uint32_t sk_off;     // shared sk cell offset (relative to 0x1000)
    uint32_t sk_refcnt;  // count of nk nodes referencing sk_off
    uint64_t filetime;   // Windows FILETIME
    uint32_t minor_ver;  // 3 for NT 5.0 (Win2000: lf, no db), 5 for NT 5.1/5.2 (XP/2003: lh, db)
} HiveWriter;

static void hw_grow_hbin(HiveWriter *hw, size_t min_cell_bytes)
{
    // Close remaining space in previous hbin as a free positive-size cell.
    if (hw->cur_hbin_sz > 0) {
        size_t end = hw->cur_hbin + hw->cur_hbin_sz;
        if (hw->cur_pos < end) {
            int32_t rem = (int32_t)(end - hw->cur_pos);
            OSWriteLittleInt32(hw->buf, 0x1000 + hw->cur_pos, (uint32_t)rem);
        }
    }
    size_t need = (32 + min_cell_bytes + 4095) & ~(size_t)4095;
    if (need < 4096) need = 4096;
    size_t new_total = 0x1000 + hw->bins_len + need;
    if (new_total > hw->cap) {
        size_t ncap = hw->cap ? hw->cap * 2 : 65536;
        while (ncap < new_total) ncap *= 2;
        hw->buf = realloc(hw->buf, ncap);
        check(hw->buf != NULL, "HiveWriter realloc");
        hw->cap = ncap;
    }
    size_t hbin_rel = hw->bins_len;
    uint8_t *hp = hw->buf + 0x1000 + hbin_rel;
    memset(hp, 0, need);
    memcpy(hp, "hbin", 4);
    OSWriteLittleInt32(hp, 4, (uint32_t)hbin_rel);
    OSWriteLittleInt32(hp, 8, (uint32_t)need);

    hw->cur_hbin = hbin_rel;
    hw->cur_hbin_sz = need;
    hw->cur_pos = hbin_rel + 32;
    hw->bins_len += need;
}

static uint32_t hw_alloc_cell(HiveWriter *hw, size_t body_bytes)
{
    size_t cell_sz = (4 + body_bytes + 7) & ~(size_t)7;
    if (hw->cur_hbin_sz == 0 || hw->cur_pos + cell_sz > hw->cur_hbin + hw->cur_hbin_sz) {
        hw_grow_hbin(hw, cell_sz);
    }
    uint32_t off = (uint32_t)hw->cur_pos;
    uint8_t *p = hw->buf + 0x1000 + off;
    memset(p, 0, cell_sz);
    int32_t neg = -(int32_t)cell_sz;
    OSWriteLittleInt32(p, 0, (uint32_t)neg);
    hw->cur_pos += cell_sz;
    return off;
}

static bool is_pure_ascii(const char *s)
{
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p >= 128) return false;
    }
    return true;
}

// Convert UTF-8 string to UTF-16LE (no trailing NUL). Returns byte length.
static size_t utf8_to_utf16le_raw(const char *s, uint8_t **out)
{
    size_t slen = strlen(s);
    size_t cap = (slen + 1) * 4;
    uint8_t *dst = malloc(cap);
    check(dst != NULL, "utf16 temp");
    iconv_t cd = iconv_open("UTF-16LE", "UTF-8");
    check(cd != (iconv_t)-1, "iconv UTF-8->UTF-16LE");
    char *inptr = (char *)s;
    size_t inleft = slen;
    char *outptr = (char *)dst;
    size_t outleft = cap;
    size_t r = iconv(cd, &inptr, &inleft, &outptr, &outleft);
    iconv_close(cd);
    if (r == (size_t)-1) {
        // Lossy ASCII fallback
        size_t pos = 0;
        for (size_t i = 0; i < slen; i++) {
            OSWriteLittleInt16(dst, pos, (uint8_t)s[i]);
            pos += 2;
        }
        *out = dst;
        return pos;
    }
    *out = dst;
    return cap - outleft;
}

static uint32_t lh_hash(const char *name)
{
    uint32_t h = 0;
    if (is_pure_ascii(name)) {
        for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
            uint32_t c = (*p >= 'a' && *p <= 'z') ? (uint32_t)(*p - 32) : (uint32_t)*p;
            h = h * 37U + c;
        }
        return h;
    }
    uint8_t *u16 = NULL;
    size_t ulen = utf8_to_utf16le_raw(name, &u16);
    for (size_t i = 0; i + 2 <= ulen; i += 2) {
        uint16_t c = OSReadLittleInt16(u16, i);
        if (c >= 'a' && c <= 'z') c = (uint16_t)(c - 32);
        h = h * 37U + c;
    }
    free(u16);
    return h;
}

static void lf_hint(const char *name, uint8_t out[4])
{
    memset(out, 0, 4);
    if (is_pure_ascii(name)) {
        for (size_t i = 0; i < 4 && name[i]; i++) out[i] = (uint8_t)name[i];
        return;
    }
    uint8_t *u16 = NULL;
    size_t ulen = utf8_to_utf16le_raw(name, &u16);
    for (size_t i = 0; i < 4 && i * 2 + 2 <= ulen; i++) {
        uint16_t c = OSReadLittleInt16(u16, i * 2);
        out[i] = (c < 256) ? (uint8_t)c : 0;
    }
    free(u16);
}

static uint32_t hw_emit_subkey_leaf(HiveWriter *hw, RegKey **kids, size_t count)
{
    uint32_t off = hw_alloc_cell(hw, 4 + count * 8);
    uint8_t *leaf = hw->buf + 0x1000 + off + 4;
    leaf[0] = 'l';
    leaf[1] = (hw->minor_ver >= 5) ? 'h' : 'f';
    OSWriteLittleInt16(leaf, 2, (uint16_t)count);
    for (size_t i = 0; i < count; i++) {
        OSWriteLittleInt32(leaf, 4 + i * 8, kids[i]->nk_off);
        if (hw->minor_ver >= 5) {
            OSWriteLittleInt32(leaf, 4 + i * 8 + 4, lh_hash(kids[i]->name));
        } else {
            lf_hint(kids[i]->name, leaf + 4 + i * 8 + 4);
        }
    }
    return off;
}

// Allocate data cell (supports regf 1.5 Big Data 'db' blocks when minor_ver >= 5 && len > 16344).
static uint32_t hw_write_data(HiveWriter *hw, const uint8_t *data, size_t len)
{
    if (len <= 16344 || hw->minor_ver < 5) {
        uint32_t off = hw_alloc_cell(hw, len);
        memcpy(hw->buf + 0x1000 + off + 4, data, len);
        return off;
    }
    // regf v1.5 Big Data ('db') cell: splits into <= 16344 byte chunks.
    size_t chunk_sz = 16344;
    size_t nchunks = (len + chunk_sz - 1) / chunk_sz;
    uint32_t *chunk_offs = malloc(nchunks * sizeof(uint32_t));
    check(chunk_offs != NULL, "db chunks");
    for (size_t i = 0; i < nchunks; i++) {
        size_t off_in = i * chunk_sz;
        size_t n = len - off_in;
        if (n > chunk_sz) n = chunk_sz;
        chunk_offs[i] = hw_alloc_cell(hw, n);
        memcpy(hw->buf + 0x1000 + chunk_offs[i] + 4, data + off_in, n);
    }
    uint32_t list_off = hw_alloc_cell(hw, nchunks * 4);
    for (size_t i = 0; i < nchunks; i++) {
        OSWriteLittleInt32(hw->buf, 0x1000 + list_off + 4 + i * 4, chunk_offs[i]);
    }
    free(chunk_offs);
    uint32_t db_off = hw_alloc_cell(hw, 8);
    uint8_t *db = hw->buf + 0x1000 + db_off + 4;
    db[0] = 'd'; db[1] = 'b';
    OSWriteLittleInt16(db, 2, (uint16_t)nchunks);
    OSWriteLittleInt32(db, 4, list_off);
    return db_off;
}

// Recursively emit an nk node and all of its values and subkeys.
static uint32_t hw_emit_key(HiveWriter *hw, RegKey *k, uint32_t parent_off, bool is_root)
{
    // 1. Emit nk cell first so children can point back to parent_off.
    bool ascii = is_pure_ascii(k->name);
    uint8_t *u16_name = NULL;
    size_t name_bytes = ascii ? strlen(k->name) : utf8_to_utf16le_raw(k->name, &u16_name);
    uint32_t nk_off = hw_alloc_cell(hw, 76 + name_bytes);
    k->nk_off = nk_off;
    hw->sk_refcnt++;

    {
        uint8_t *nk = hw->buf + 0x1000 + nk_off + 4;
        nk[0] = 'n'; nk[1] = 'k';
        uint16_t flags = (uint16_t)((is_root ? 0x000c : 0x0000) | (ascii ? 0x0020 : 0x0000));
        OSWriteLittleInt16(nk, 2, flags);
        OSWriteLittleInt64(nk, 4, hw->filetime);
        OSWriteLittleInt32(nk, 16, parent_off);
        OSWriteLittleInt32(nk, 20, (uint32_t)k->nkids);
        OSWriteLittleInt32(nk, 24, 0);          // volatile subkeys
        OSWriteLittleInt32(nk, 28, 0xFFFFFFFFU); // subkey list (patched below)
        OSWriteLittleInt32(nk, 32, 0xFFFFFFFFU); // volatile subkey list
        OSWriteLittleInt32(nk, 36, (uint32_t)k->nvals);
        OSWriteLittleInt32(nk, 40, 0xFFFFFFFFU); // value list (patched below)
        OSWriteLittleInt32(nk, 44, hw->sk_off);
        OSWriteLittleInt32(nk, 48, 0xFFFFFFFFU); // class name
        OSWriteLittleInt16(nk, 72, (uint16_t)name_bytes);
        OSWriteLittleInt16(nk, 74, 0);
        if (ascii) memcpy(nk + 76, k->name, name_bytes);
        else memcpy(nk + 76, u16_name, name_bytes);
    }
    free(u16_name);

    // 2. Emit values and value list.
    uint32_t max_vname = 0, max_vdata = 0;
    uint32_t val_list_off = 0xFFFFFFFFU;
    if (k->nvals > 0) {
        uint32_t *voffs = malloc(k->nvals * sizeof(uint32_t));
        check(voffs != NULL, "vk offsets");
        for (size_t i = 0; i < k->nvals; i++) {
            RegVal *v = &k->vals[i];
            bool vascii = is_pure_ascii(v->name);
            uint8_t *vu16 = NULL;
            size_t vnbytes = vascii ? strlen(v->name) : utf8_to_utf16le_raw(v->name, &vu16);
            uint32_t vn_u16_bytes = (uint32_t)(vascii ? vnbytes * 2 : vnbytes);
            if (vn_u16_bytes > max_vname) max_vname = vn_u16_bytes;
            if ((uint32_t)v->len > max_vdata) max_vdata = (uint32_t)v->len;

            uint32_t data_off = 0xFFFFFFFFU;
            uint32_t raw_len = (uint32_t)v->len;
            if (v->len == 0) {
                data_off = 0xFFFFFFFFU;
            } else if (v->len <= 4) {
                raw_len = (uint32_t)v->len | 0x80000000U;
                uint8_t tmp[4] = {0};
                memcpy(tmp, v->data, v->len);
                data_off = OSReadLittleInt32(tmp, 0);
            } else {
                data_off = hw_write_data(hw, v->data, v->len);
            }

            uint32_t vk_off = hw_alloc_cell(hw, 20 + vnbytes);
            uint8_t *vk = hw->buf + 0x1000 + vk_off + 4;
            vk[0] = 'v'; vk[1] = 'k';
            OSWriteLittleInt16(vk, 2, (uint16_t)vnbytes);
            OSWriteLittleInt32(vk, 4, raw_len);
            OSWriteLittleInt32(vk, 8, data_off);
            OSWriteLittleInt32(vk, 12, v->type);
            OSWriteLittleInt16(vk, 16, (uint16_t)((vnbytes > 0 && vascii) ? 0x0001 : 0x0000));
            OSWriteLittleInt16(vk, 18, 0);
            if (vnbytes > 0) {
                if (vascii) memcpy(vk + 20, v->name, vnbytes);
                else memcpy(vk + 20, vu16, vnbytes);
            }
            free(vu16);
            voffs[i] = vk_off;
        }
        val_list_off = hw_alloc_cell(hw, k->nvals * 4);
        for (size_t i = 0; i < k->nvals; i++) {
            OSWriteLittleInt32(hw->buf, 0x1000 + val_list_off + 4 + i * 4, voffs[i]);
        }
        free(voffs);
    }

    // 3. Recursively emit sorted children and build lh (or ri -> lh chunks of <= 500).
    uint32_t max_cname = 0;
    uint32_t subkey_list_off = 0xFFFFFFFFU;
    if (k->nkids > 0) {
        for (size_t i = 0; i < k->nkids; i++) {
            RegKey *c = k->kids[i];
            bool cascii = is_pure_ascii(c->name);
            uint32_t cn_u16 = (uint32_t)(cascii ? strlen(c->name) * 2 : strlen(c->name) * 2);
            if (cn_u16 > max_cname) max_cname = cn_u16;
            hw_emit_key(hw, c, nk_off, false);
        }

        enum { kMaxLeafEntries = 500 };
        if (k->nkids <= kMaxLeafEntries) {
            subkey_list_off = hw_emit_subkey_leaf(hw, k->kids, k->nkids);
        } else {
            size_t nblocks = (k->nkids + kMaxLeafEntries - 1) / kMaxLeafEntries;
            uint32_t *leaf_offs = malloc(nblocks * sizeof(uint32_t));
            check(leaf_offs != NULL, "ri blocks");
            for (size_t b = 0; b < nblocks; b++) {
                size_t start = b * kMaxLeafEntries;
                size_t cnt = k->nkids - start;
                if (cnt > kMaxLeafEntries) cnt = kMaxLeafEntries;
                leaf_offs[b] = hw_emit_subkey_leaf(hw, k->kids + start, cnt);
            }
            subkey_list_off = hw_alloc_cell(hw, 4 + nblocks * 4);
            uint8_t *ri = hw->buf + 0x1000 + subkey_list_off + 4;
            ri[0] = 'r'; ri[1] = 'i';
            OSWriteLittleInt16(ri, 2, (uint16_t)nblocks);
            for (size_t b = 0; b < nblocks; b++) {
                OSWriteLittleInt32(ri, 4 + b * 4, leaf_offs[b]);
            }
            free(leaf_offs);
        }
    }

    // Patch nk header pointers & max-length fields (buffer may have reallocated!).
    uint8_t *nk = hw->buf + 0x1000 + nk_off + 4;
    OSWriteLittleInt32(nk, 28, subkey_list_off);
    OSWriteLittleInt32(nk, 40, val_list_off);
    OSWriteLittleInt32(nk, 52, max_cname);
    OSWriteLittleInt32(nk, 56, 0);
    OSWriteLittleInt32(nk, 60, max_vname);
    OSWriteLittleInt32(nk, 64, max_vdata);
    return nk_off;
}

static void serialize_hive(RegKey *root, const uint8_t *sd, size_t sd_len,
                           const char *hive_label, uint32_t minor_ver,
                           uint8_t **out_data, size_t *out_size)
{
    HiveWriter hw = {0};
    hw.cap = 65536;
    hw.buf = calloc(1, hw.cap);
    check(hw.buf != NULL, "hive buffer");
    // Windows FILETIME: 100ns ticks since 1601-01-01
    hw.filetime = ((uint64_t)time(NULL) + 11644473600ULL) * 10000000ULL;
    hw.minor_ver = minor_ver;

    // Reserve first hbin, emit root nk first at 0x20, then sk right after, wait:
    // Root nk needs hw->sk_off, so allocate sk at 0x20? No: Windows puts root nk at 0x20!
    // Emit sk cell first? Actually root_off in regf header can point to nk_off at any valid offset,
    // OR we pre-compute root nk size (96 bytes for "$$$PROTO.HIV") so root nk is at 0x20 and sk is at 0x80!
    // Putting sk at 0x20 and root nk at 0x20 + sk_cell_sz is also 100% valid in Windows & hivex,
    // wait: putting root nk at 0x20 and sk at 0x80 matches Microsoft's exact layout byte-for-byte!
    // Let's do: allocate sk first? Wait - if we know root is "$$$PROTO.HIV" (12 bytes),
    // root nk cell is ALWAYS (4 + 76 + 12 + 7) & ~7 = 96 (0x60) bytes -> 0x20..0x80!
    // So if we allocate sk AFTER root nk (or pre-allocate sk_off = 0x80), wait: hw_emit_key allocates
    // root nk first (at 0x20), then immediately allocates values/children — if we allocate sk BEFORE
    // hw_emit_key, sk is at 0x20 and root nk is at 0x20 + sk_cell_sz, and regf->root_off = nk_off.
    // Let's check: does NTLDR or Windows require root_off == 0x20? No, NTLDR reads regf->RootCell (offset 0x24)!
    // Even better: emit sk right at 0x20? No, let's reserve 0x20..0x80 for root nk (it's only 5 lines!),
    // put sk at 0x80, then let root nk sit at 0x20! Wait: hw_emit_key emits root nk + recurses into kids.
    // If we put sk at 0x20, wait: let's check if hivex / Windows cares whether sk is at 0x20 or 0x80.
    // Neither cares, BUT putting root nk at 0x20 and sk at 0x80 is trivial: just reserve sk right after
    // root nk is allocated inside hw_emit_root! Even simpler: allocate sk at 0x20 first? Let's keep it
    // exact to Microsoft: allocate root nk (0x20), allocate sk (0x80), patch root nk->sk = 0x80!
    hw_grow_hbin(&hw, 256);

    // Pre-allocate sk cell at 0x20? No, pre-allocate sk_off = 0x20 works too, OR reserve sk after root:
    // Let's emit sk first? Wait: root nk has 0 values in SYSTEM/SOFTWARE/DEFAULT/userdiff,
    // and root name is always "$$$PROTO.HIV" (12 ASCII bytes -> cell size 0x60).
    // Let's reserve sk cell right at 0x20 + 0x60 = 0x80 by setting hw.sk_off = 0x80? No, what if
    // root has values? Just allocate sk cell first at 0x20 — regf header offset 0x24 explicitly stores
    // root_off! Wait: let's check if ANY NT5 code hardcodes 0x20. `SETUPREG.HIV` and `SYSTEM` both have
    // root_off = 0x20, and putting root nk at 0x20 takes literally 3 extra lines (allocate sk inside
    // hw_emit_key right after root nk when is_root==true!). Let's do THAT!
    hw.sk_off = 0xFFFFFFFFU;

    // Emit sk cell right after root nk when is_root is true — let's do a dedicated root wrapper:
    // 1) Allocate root nk at 0x20
    size_t rname_len = strlen(root->name);
    uint32_t root_off = hw_alloc_cell(&hw, 76 + rname_len);
    root->nk_off = root_off;
    // 2) Allocate sk cell immediately after root nk (at 0x80!)
    hw.sk_off = hw_alloc_cell(&hw, 20 + sd_len);
    {
        uint8_t *sk = hw.buf + 0x1000 + hw.sk_off + 4;
        sk[0] = 's'; sk[1] = 'k';
        OSWriteLittleInt16(sk, 2, 0);
        OSWriteLittleInt32(sk, 4, hw.sk_off);  // flink -> self
        OSWriteLittleInt32(sk, 8, hw.sk_off);  // blink -> self
        OSWriteLittleInt32(sk, 12, 1);         // refcnt (updated at end)
        OSWriteLittleInt32(sk, 16, (uint32_t)sd_len);
        memcpy(sk + 20, sd, sd_len);
    }
    hw.sk_refcnt = 1;

    // Initialize root nk header
    {
        uint8_t *nk = hw.buf + 0x1000 + root_off + 4;
        nk[0] = 'n'; nk[1] = 'k';
        OSWriteLittleInt16(nk, 2, 0x002c); // KEY_HIVE_ENTRY | KEY_NO_DELETE | KEY_COMP_NAME
        OSWriteLittleInt64(nk, 4, hw.filetime);
        OSWriteLittleInt32(nk, 16, 0xFFFFFFFFU);
        OSWriteLittleInt32(nk, 20, (uint32_t)root->nkids);
        OSWriteLittleInt32(nk, 24, 0);
        OSWriteLittleInt32(nk, 28, 0xFFFFFFFFU);
        OSWriteLittleInt32(nk, 32, 0xFFFFFFFFU);
        OSWriteLittleInt32(nk, 36, (uint32_t)root->nvals);
        OSWriteLittleInt32(nk, 40, 0xFFFFFFFFU);
        OSWriteLittleInt32(nk, 44, hw.sk_off);
        OSWriteLittleInt32(nk, 48, 0xFFFFFFFFU);
        OSWriteLittleInt16(nk, 72, (uint16_t)rname_len);
        memcpy(nk + 76, root->name, rname_len);
    }

    // Emit root children (root itself has no values in NT5 hives)
    uint32_t max_cname = 0;
    uint32_t sub_off = 0xFFFFFFFFU;
    if (root->nkids > 0) {
        for (size_t i = 0; i < root->nkids; i++) {
            uint32_t cn_u16 = (uint32_t)(strlen(root->kids[i]->name) * 2);
            if (cn_u16 > max_cname) max_cname = cn_u16;
            hw_emit_key(&hw, root->kids[i], root_off, false);
        }
        enum { kMaxLeaf = 500 };
        if (root->nkids <= kMaxLeaf) {
            sub_off = hw_emit_subkey_leaf(&hw, root->kids, root->nkids);
        } else {
            size_t nblocks = (root->nkids + kMaxLeaf - 1) / kMaxLeaf;
            uint32_t *leaf_offs = malloc(nblocks * sizeof(uint32_t));
            check(leaf_offs != NULL, "root ri");
            for (size_t b = 0; b < nblocks; b++) {
                size_t start = b * kMaxLeaf;
                size_t cnt = root->nkids - start;
                if (cnt > kMaxLeaf) cnt = kMaxLeaf;
                leaf_offs[b] = hw_emit_subkey_leaf(&hw, root->kids + start, cnt);
            }
            sub_off = hw_alloc_cell(&hw, 4 + nblocks * 4);
            uint8_t *ri = hw.buf + 0x1000 + sub_off + 4;
            ri[0] = 'r'; ri[1] = 'i';
            OSWriteLittleInt16(ri, 2, (uint16_t)nblocks);
            for (size_t b = 0; b < nblocks; b++) OSWriteLittleInt32(ri, 4 + b * 4, leaf_offs[b]);
            free(leaf_offs);
        }
    }

    // Patch root nk and sk refcnt
    OSWriteLittleInt32(hw.buf, 0x1000 + root_off + 4 + 28, sub_off);
    OSWriteLittleInt32(hw.buf, 0x1000 + root_off + 4 + 52, max_cname);
    OSWriteLittleInt32(hw.buf, 0x1000 + hw.sk_off + 4 + 12, hw.sk_refcnt);

    // Close trailing free space in final hbin
    size_t end = hw.cur_hbin + hw.cur_hbin_sz;
    if (hw.cur_pos < end) {
        int32_t rem = (int32_t)(end - hw.cur_pos);
        OSWriteLittleInt32(hw.buf, 0x1000 + hw.cur_pos, (uint32_t)rem);
    }

    // Populate regf v1.3 / v1.5 header (4096 bytes)
    uint8_t *hdr = hw.buf;
    memset(hdr, 0, 4096);
    memcpy(hdr, "regf", 4);
    OSWriteLittleInt32(hdr, 4, 1);                // seq1
    OSWriteLittleInt32(hdr, 8, 1);                // seq2
    OSWriteLittleInt64(hdr, 12, hw.filetime);     // last write timestamp
    OSWriteLittleInt32(hdr, 20, 1);               // major version = 1
    OSWriteLittleInt32(hdr, 24, minor_ver);       // 3 for Win2000 (lf), 5 for XP/2003 (lh/db)
    OSWriteLittleInt32(hdr, 28, 0);               // type = standard
    OSWriteLittleInt32(hdr, 32, 1);               // format = direct memory load
    OSWriteLittleInt32(hdr, 36, root_off);        // root cell offset (0x20)
    OSWriteLittleInt32(hdr, 40, (uint32_t)hw.bins_len); // hbin data size
    OSWriteLittleInt32(hdr, 44, 1);               // clustering factor
    // Store UTF-16LE hive path label in bytes 48..111 (max 31 chars + NUL)
    for (size_t i = 0; hive_label[i] && i < 31; i++) {
        OSWriteLittleInt16(hdr, 48 + i * 2, (uint8_t)hive_label[i]);
    }
    // XOR-32 checksum over first 127 DWORDs (0..507)
    uint32_t xsum = 0;
    for (size_t i = 0; i < 127; i++) xsum ^= OSReadLittleInt32(hdr, i * 4);
    if (xsum == 0xFFFFFFFFU) xsum = 0xFFFFFFFEU;
    else if (xsum == 0) xsum = 1;
    OSWriteLittleInt32(hdr, 508, xsum);

    *out_data = hw.buf;
    *out_size = 0x1000 + hw.bins_len;
}

// ---------------- Extract security descriptor from ISO SETUPREG.HIV ----------------

static bool resolve_ci_in(const char *root, const char *rel, char *out, size_t cap)
{
    char cur[PATH_MAX];
    if (strlcpy(cur, root, sizeof(cur)) >= sizeof(cur)) return false;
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
        char match[NAME_MAX + 1] = {0};
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (!strcasecmp(e->d_name, cursor)) {
                strlcpy(match, e->d_name, sizeof(match));
                break;
            }
        }
        closedir(d);
        if (!match[0]) return false;
        size_t len = strlen(cur);
        if (len + 1 + strlen(match) >= sizeof(cur)) return false;
        cur[len] = '/';
        strlcpy(cur + len + 1, match, sizeof(cur) - len - 1);
        if (!slash) break;
        cursor = slash + 1;
    }
    char rroot[PATH_MAX], rcand[PATH_MAX];
    if (!realpath(root, rroot) || !realpath(cur, rcand)) return false;
    size_t rlen = strlen(rroot);
    if (strncmp(rcand, rroot, rlen) || (rcand[rlen] != '\0' && rcand[rlen] != '/')) return false;
    return strlcpy(out, rcand, cap) < cap;
}

static bool resolve_ci_file_or_comp(const char *root, const char *dir_rel, const char *name,
                                    char *out, size_t cap, bool *out_comp)
{
    char rel[PATH_MAX];
    if (dir_rel && *dir_rel) {
        if (snprintf(rel, sizeof(rel), "%s/%s", dir_rel, name) >= (int)sizeof(rel)) return false;
    } else {
        if (strlcpy(rel, name, sizeof(rel)) >= sizeof(rel)) return false;
    }
    if (resolve_ci_in(root, rel, out, cap)) {
        if (out_comp) *out_comp = false;
        return true;
    }
    char comp_rel[PATH_MAX];
    const char *slash = strrchr(rel, '/');
    const char *base = slash ? slash + 1 : rel;
    const char *dot = strrchr(base, '.');
    size_t len = strlen(rel);
    if (len > 0 && rel[len - 1] != '_' && rel[len - 1] != '/') {
        bool ok = false;
        if (!dot) ok = snprintf(comp_rel, sizeof(comp_rel), "%s._", rel) < (int)sizeof(comp_rel);
        else if (strlen(dot + 1) <= 2) ok = snprintf(comp_rel, sizeof(comp_rel), "%s_", rel) < (int)sizeof(comp_rel);
        else if (len < sizeof(comp_rel)) { memcpy(comp_rel, rel, len + 1); comp_rel[len - 1] = '_'; ok = true; }
        if (ok && resolve_ci_in(root, comp_rel, out, cap)) {
            if (out_comp) *out_comp = true;
            return true;
        }
    }
    return false;
}

static void extract_setupreg_sd(const char *setupreg_path,
                                uint8_t **sd_out, size_t *sd_len_out)
{
    int fd = open(setupreg_path, O_RDONLY | O_NOFOLLOW);
    check(fd >= 0, setupreg_path);
    uint8_t buf[8192];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    check(n >= 4096 + 256 && !memcmp(buf, "regf", 4), "SETUPREG.HIV header");
    uint32_t root_off = OSReadLittleInt32(buf, 36);
    check(root_off < 4096 - 80, "SETUPREG.HIV root offset");
    const uint8_t *nk = buf + 0x1000 + root_off + 4;
    check(nk[0] == 'n' && nk[1] == 'k', "SETUPREG.HIV root nk");
    uint32_t sk_off = OSReadLittleInt32(nk, 44);
    check(sk_off < 4096 - 24 && 0x1000 + sk_off + 24 < (size_t)n, "SETUPREG.HIV sk offset");
    const uint8_t *sk = buf + 0x1000 + sk_off + 4;
    check(sk[0] == 's' && sk[1] == 'k', "SETUPREG.HIV sk cell");
    uint32_t sd_len = OSReadLittleInt32(sk, 16);
    check(sd_len >= 20 && sd_len <= 2048 && 0x1000 + sk_off + 24 + sd_len <= (size_t)n,
          "SETUPREG.HIV security descriptor");
    uint8_t *copy = malloc(sd_len);
    check(copy != NULL, "SD copy");
    memcpy(copy, sk + 20, sd_len);
    *sd_out = copy;
    *sd_len_out = sd_len;
}

static void import_hivex_subtree(hive_h *h, hive_node_h src, RegKey *dst)
{
    hive_value_h *vals = hivex_node_values(h, src);
    if (vals) {
        for (size_t i = 0; vals[i]; i++) {
            char *k = hivex_value_key(h, vals[i]);
            hive_type t = 0;
            size_t len = 0;
            char *raw = hivex_value_value(h, vals[i], &t, &len);
            if (k && (raw || len == 0)) {
                // Keep existing HIVESYS.INF values (noclobber=true) while importing all
                // missing Arbiters, IDConfigDB, HAL, PciIrqRouting, and Parameters values.
                rk_set_val(dst, k, (uint32_t)t, (const uint8_t *)raw, len, true, false);
            }
            free(raw);
            free(k);
        }
        free(vals);
    }
    hive_node_h *kids = hivex_node_children(h, src);
    if (kids) {
        for (size_t i = 0; kids[i]; i++) {
            char *name = hivex_node_name(h, kids[i]);
            if (name && *name) {
                RegKey *child = rk_find_or_add_child(dst, name, true);
                import_hivex_subtree(h, kids[i], child);
            }
            free(name);
        }
        free(kids);
    }
}

static hive_node_h hivex_open_rel(hive_h *h, hive_node_h base, const char *rel)
{
    char copy[512];
    if (strlcpy(copy, rel, sizeof(copy)) >= sizeof(copy)) return 0;
    hive_node_h cur = base;
    char *p = copy;
    while (*p && cur) {
        while (*p == '\\') p++;
        if (!*p) break;
        char *sep = strchr(p, '\\');
        if (sep) *sep = '\0';
        cur = hivex_node_get_child(h, cur, p);
        p = sep ? sep + 1 : p + strlen(p);
    }
    return cur;
}

static void migrate_setupreg_keys(RegKey *sys, const char *setupreg_path, const char *txtsetup_text)
{
    hive_h *h = hivex_open(setupreg_path, 0);
    check(h != NULL, "open SETUPREG.HIV for migration");
    hive_node_h cs1 = hivex_node_get_child(h, hivex_root(h), "ControlSet001");
    if (!cs1) { hivex_close(h); return; }

    RegKey *dst_cs1 = rk_open_path(sys, "ControlSet001", true);
    bool in_mig = false;
    bool migrated_any = false;
    const char *p = txtsetup_text;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[512];
        if (len >= sizeof(line)) len = sizeof(line) - 1;
        memcpy(line, p, len);
        line[len] = '\0';
        p = nl ? nl + 1 : p + strlen(p);

        // Strip comments outside quotes
        bool q = false;
        for (char *c = line; *c; c++) {
            if (*c == '"') q = !q;
            else if (*c == ';' && !q) { *c = '\0'; break; }
        }
        char *s = line;
        while (*s && isspace((unsigned char)*s)) s++;
        size_t sl = strlen(s);
        while (sl > 0 && isspace((unsigned char)s[sl - 1])) s[--sl] = '\0';
        if (!*s) continue;
        if (s[0] == '[') {
            char *rb = strchr(s, ']');
            if (rb) {
                *rb = '\0';
                char *sec = s + 1;
                while (*sec && isspace((unsigned char)*sec)) sec++;
                size_t secl = strlen(sec);
                while (secl > 0 && isspace((unsigned char)sec[secl - 1])) sec[--secl] = '\0';
                in_mig = !strcasecmp(sec, "SetupKeysToMigrate");
            }
            continue;
        }
        if (!in_mig) continue;
        char *eq = strchr(s, '=');
        if (!eq) continue;
        *eq = '\0';
        // Trim & unquote key path
        char *k = s;
        while (*k && isspace((unsigned char)*k)) k++;
        size_t kl = strlen(k);
        while (kl > 0 && isspace((unsigned char)k[kl - 1])) k[--kl] = '\0';
        if (kl >= 2 && k[0] == '"' && k[kl - 1] == '"') { k[kl - 1] = '\0'; k++; }
        if (!*k || !strcasecmp(k, "Enum")) continue;

        hive_node_h src_node = hivex_open_rel(h, cs1, k);
        if (!src_node) continue;
        RegKey *dst_node = rk_open_path(dst_cs1, k, true);
        if (dst_node) {
            import_hivex_subtree(h, src_node, dst_node);
            migrated_any = true;
        }
    }

    if (!migrated_any) {
        static const char *const kDefaultMig[] = {
            "Control\\Arbiters", "Control\\Class", "Control\\COM Name Arbiter",
            "Control\\HAL", "Control\\IDConfigDB", "Control\\PnP\\Pci",
            "Control\\PnP\\PciIrqRouting", "Control\\UsbFlags", "Hardware Profiles", NULL
        };
        for (size_t i = 0; kDefaultMig[i]; i++) {
            hive_node_h src_node = hivex_open_rel(h, cs1, kDefaultMig[i]);
            if (src_node) import_hivex_subtree(h, src_node, rk_open_path(dst_cs1, kDefaultMig[i], true));
        }
    }
    hivex_close(h);
}

// ---------------- INF [Strings] + [AddReg] parser ----------------

typedef struct {
    char *key;
    char *val;
} StrEntry;

typedef struct {
    StrEntry *items;
    size_t count, cap;
} StrTable;

static void st_free(StrTable *t)
{
    for (size_t i = 0; i < t->count; i++) {
        free(t->items[i].key);
        free(t->items[i].val);
    }
    free(t->items);
    t->items = NULL;
    t->count = t->cap = 0;
}

static void st_add(StrTable *t, const char *k, const char *v)
{
    for (size_t i = 0; i < t->count; i++) {
        if (!strcasecmp(t->items[i].key, k)) {
            free(t->items[i].val);
            t->items[i].val = strdup(v);
            check(t->items[i].val != NULL, "StrTable val");
            return;
        }
    }
    if (t->count == t->cap) {
        t->cap = t->cap ? t->cap * 2 : 64;
        t->items = realloc(t->items, t->cap * sizeof(*t->items));
        check(t->items != NULL, "StrTable realloc");
    }
    t->items[t->count].key = strdup(k);
    t->items[t->count].val = strdup(v);
    check(t->items[t->count].key && t->items[t->count].val, "StrTable entry");
    t->count++;
}

static const char *st_get(const StrTable *t, const char *k)
{
    for (size_t i = 0; i < t->count; i++) {
        if (!strcasecmp(t->items[i].key, k)) return t->items[i].val;
    }
    return NULL;
}

static char *trim_ws(char *s)
{
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    return s;
}

static void strip_inf_comment(char *s)
{
    bool q = false;
    for (char *p = s; *p; p++) {
        if (*p == '"') q = !q;
        else if (*p == ';' && !q) { *p = '\0'; break; }
    }
}

// Read an INF file from ISO into UTF-8 (expanding .in_ if compressed, then decoding UTF-16LE BOM or CP<ansi_cp>).
static char *read_inf_utf8(const char *path, const char *ansi_cp, bool is_compressed)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    check(fd >= 0, path);
    struct stat st;
    check(!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size >= 0 && st.st_size <= 16 * MiB, path);
    size_t sz = (size_t)st.st_size;
    uint8_t *raw = malloc(sz + 2);
    check(raw != NULL, "inf raw");
    size_t off = 0;
    while (off < sz) {
        ssize_t r = read(fd, raw + off, sz - off);
        if (r < 0 && errno == EINTR) continue;
        check(r > 0, path);
        off += (size_t)r;
    }
    close(fd);
    if (is_compressed) {
        uint8_t *dec = NULL;
        size_t dec_sz = 0;
        if (nt5_decompress_buffer(raw, sz, &dec, &dec_sz)) {
            free(raw);
            raw = dec;
            sz = dec_sz;
        }
    }

    const char *src_enc = NULL;
    size_t start = 0;
    char cp_name[32];
    if (sz >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) {
        src_enc = "UTF-16LE";
        start = 2;
    } else if (sz >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) {
        char *u = malloc(sz - 3 + 1);
        check(u != NULL, "inf utf8");
        memcpy(u, raw + 3, sz - 3);
        u[sz - 3] = '\0';
        free(raw);
        return u;
    } else {
        snprintf(cp_name, sizeof(cp_name), "CP%s", (ansi_cp && *ansi_cp) ? ansi_cp : "1252");
        src_enc = cp_name;
    }

    iconv_t cd = iconv_open("UTF-8", src_enc);
    if (cd == (iconv_t)-1) cd = iconv_open("UTF-8", "WINDOWS-1252");
    if (cd == (iconv_t)-1) cd = iconv_open("UTF-8", "ISO-8859-1");
    check(cd != (iconv_t)-1, "iconv INF->UTF-8");

    size_t out_cap = (sz - start + 1) * 4 + 64;
    char *out = malloc(out_cap);
    check(out != NULL, "inf utf8 out");
    char *inptr = (char *)(raw + start);
    size_t inleft = sz - start;
    char *outptr = out;
    size_t outleft = out_cap - 1;
    while (inleft > 0) {
        size_t r = iconv(cd, &inptr, &inleft, &outptr, &outleft);
        if (r == (size_t)-1) {
            if (errno == EILSEQ || errno == EINVAL) {
                if (outleft > 0) { *outptr++ = '?'; outleft--; }
                size_t step = (!strcmp(src_enc, "UTF-16LE") && inleft >= 2) ? 2 : 1;
                inptr += step;
                inleft -= step;
            } else {
                break;
            }
        }
    }
    *outptr = '\0';
    iconv_close(cd);
    free(raw);
    return out;
}

// Unquote an INF token (converting doubled "" inside quotes to literal ").
static char *unquote_inf_token(const char *s)
{
    while (*s && isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) len--;

    char *out = malloc(len + 1);
    check(out != NULL, "unquote");
    size_t j = 0;
    if (len >= 2 && s[0] == '"' && s[len - 1] == '"') {
        for (size_t i = 1; i + 1 < len; i++) {
            if (s[i] == '"' && i + 2 < len && s[i + 1] == '"') {
                out[j++] = '"';
                i++;
            } else {
                out[j++] = s[i];
            }
        }
    } else {
        memcpy(out, s, len);
        j = len;
    }
    out[j] = '\0';
    return out;
}

// Expand %StringKey% tokens using [Strings]; leave unknown tokens (like %SystemRoot%) intact.
static char *expand_inf_strings(const char *s, const StrTable *st)
{
    size_t cap = strlen(s) * 2 + 64;
    char *out = malloc(cap);
    check(out != NULL, "expand_inf");
    size_t o = 0;
    const char *p = s;
    while (*p) {
        if (*p == '%') {
            if (p[1] == '%') {
                if (o + 2 > cap) { cap *= 2; out = realloc(out, cap); check(out != NULL, "expand"); }
                out[o++] = '%';
                p += 2;
                continue;
            }
            const char *end = strchr(p + 1, '%');
            if (end && end > p + 1 && (size_t)(end - p - 1) < 128) {
                char key[128];
                memcpy(key, p + 1, (size_t)(end - p - 1));
                key[end - p - 1] = '\0';
                const char *rep = st_get(st, key);
                if (rep) {
                    size_t rlen = strlen(rep);
                    while (o + rlen + 2 > cap) {
                        cap *= 2;
                        out = realloc(out, cap);
                        check(out != NULL, "expand");
                    }
                    memcpy(out + o, rep, rlen);
                    o += rlen;
                    p = end + 1;
                    continue;
                }
            }
        }
        if (o + 2 > cap) { cap *= 2; out = realloc(out, cap); check(out != NULL, "expand"); }
        out[o++] = *p++;
    }
    out[o] = '\0';
    return out;
}

// Parse an unsigned integer (0x... = hex, else decimal; avoids octal traps like 0000000002).
static bool parse_u32_inf(const char *s, uint32_t *out)
{
    while (*s && isspace((unsigned char)*s)) s++;
    if (!*s) return false;
    int base = 10;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        s += 2;
    }
    char *end = NULL;
    unsigned long v = strtoul(s, &end, base);
    if (end == s) return false;
    *out = (uint32_t)v;
    return true;
}

typedef struct {
    RegKey *system;
    RegKey *software;
    RegKey *defuser;
    RegKey *userdiff;
} HiveSet;

// Split a logical INF line into comma-separated raw tokens respecting double quotes ("" escaped).
static size_t split_inf_csv(const char *line, char ***out_tokens)
{
    size_t count = 0, cap = 16;
    char **toks = malloc(cap * sizeof(char *));
    check(toks != NULL, "csv toks");
    const char *p = line;
    for (;;) {
        const char *start = p;
        bool q = false;
        while (*p) {
            if (*p == '"') {
                if (q && p[1] == '"') { p += 2; continue; }
                q = !q;
            } else if (*p == ',' && !q) {
                break;
            }
            p++;
        }
        size_t len = (size_t)(p - start);
        char *t = malloc(len + 1);
        check(t != NULL, "csv tok");
        memcpy(t, start, len);
        t[len] = '\0';
        if (count == cap) {
            cap *= 2;
            toks = realloc(toks, cap * sizeof(char *));
            check(toks != NULL, "csv realloc");
        }
        toks[count++] = t;
        if (*p == ',') p++;
        else break;
    }
    *out_tokens = toks;
    return count;
}

static size_t utf8_to_utf16le_z(const char *s, uint8_t **out)
{
    uint8_t *raw = NULL;
    size_t n = utf8_to_utf16le_raw(s, &raw);
    uint8_t *z = malloc(n + 2);
    check(z != NULL, "utf16z");
    if (n) memcpy(z, raw, n);
    z[n] = 0;
    z[n + 1] = 0;
    free(raw);
    *out = z;
    return n + 2;
}

static void rk_set_utf8_str(RegKey *k, const char *name, uint32_t type, const char *utf8, bool noclobber)
{
    uint8_t *u16 = NULL;
    size_t ulen = utf8_to_utf16le_z(utf8, &u16);
    rk_set_val(k, name, type, u16, ulen, noclobber, false);
    free(u16);
}

static void apply_addreg_line(HiveSet *hs, const char *line, const StrTable *st, bool is_userdiff)
{
    char **toks = NULL;
    size_t nt = split_inf_csv(line, &toks);
    if (nt < 2) goto done;

    char *root_str = unquote_inf_token(toks[0]);
    char *sub_raw = unquote_inf_token(toks[1]);
    char *sub_exp = expand_inf_strings(sub_raw, st);
    free(sub_raw);

    RegKey *hive = NULL;
    char key_path[2048] = {0};

    if (!strcasecmp(root_str, "HKLM")) {
        if (!strncasecmp(sub_exp, "SYSTEM\\CurrentControlSet\\", 25)) {
            hive = hs->system;
            snprintf(key_path, sizeof(key_path), "ControlSet001\\%s", sub_exp + 25);
        } else if (!strcasecmp(sub_exp, "SYSTEM\\CurrentControlSet")) {
            hive = hs->system;
            strlcpy(key_path, "ControlSet001", sizeof(key_path));
        } else if (!strncasecmp(sub_exp, "SYSTEM\\", 7)) {
            hive = hs->system;
            strlcpy(key_path, sub_exp + 7, sizeof(key_path));
        } else if (!strcasecmp(sub_exp, "SYSTEM")) {
            hive = hs->system;
        } else if (!strncasecmp(sub_exp, "SOFTWARE\\", 9)) {
            hive = hs->software;
            strlcpy(key_path, sub_exp + 9, sizeof(key_path));
        } else if (!strcasecmp(sub_exp, "SOFTWARE")) {
            hive = hs->software;
        }
    } else if (!strcasecmp(root_str, "HKCR")) {
        hive = hs->software;
        if (*sub_exp) snprintf(key_path, sizeof(key_path), "Classes\\%s", sub_exp);
        else strlcpy(key_path, "Classes", sizeof(key_path));
    } else if (!strcasecmp(root_str, "HKCU")) {
        hive = hs->defuser;
        strlcpy(key_path, sub_exp, sizeof(key_path));
    } else if (!strcasecmp(root_str, "HKU")) {
        if (!strncasecmp(sub_exp, ".DEFAULT\\", 9)) {
            hive = hs->defuser;
            strlcpy(key_path, sub_exp + 9, sizeof(key_path));
        } else if (!strcasecmp(sub_exp, ".DEFAULT")) {
            hive = hs->defuser;
        } else if (is_userdiff) {
            hive = hs->userdiff;
            strlcpy(key_path, sub_exp, sizeof(key_path));
        }
    } else if (!strcasecmp(root_str, "HKR") && is_userdiff) {
        hive = hs->userdiff;
        strlcpy(key_path, sub_exp, sizeof(key_path));
    }

    free(root_str);
    free(sub_exp);
    if (!hive) goto done;

    RegKey *node = rk_open_path(hive, key_path, true);
    if (!node) goto done;

    // Key-only form: HKLM,"subkey" or HKLM,"subkey",,0x10
    if (nt == 2) goto done;

    char *vname_raw = unquote_inf_token(toks[2]);
    char *vname = expand_inf_strings(vname_raw, st);
    free(vname_raw);

    uint32_t flags = 0;
    if (nt >= 4) {
        char *fraw = unquote_inf_token(toks[3]);
        char *fexp = expand_inf_strings(fraw, st);
        parse_u32_inf(fexp, &flags);
        free(fraw);
        free(fexp);
    }

    // FLG_ADDREG_DELVAL (0x04): delete existing value from this key.
    if (flags & 0x00000004U) {
        rk_del_val(node, vname);
        free(vname);
        goto done;
    }
    // FLG_ADDREG_KEYONLY (0x10) or FLG_ADDREG_KEYONLY_COMMON (0x2000): key already created.
    if (flags & 0x00002010U) {
        free(vname);
        goto done;
    }

    bool noclobber = (flags & 0x00000002U) != 0;
    bool append_msz = (flags & 0x00000008U) != 0;
    bool overwrite_only = (flags & 0x00000020U) != 0;

    // Decode SetupAPI FLG_ADDREG type
    uint32_t hi = (flags >> 16) & 0xFFFFU;
    bool bin_bit = (flags & 0x00000001U) != 0;
    uint32_t reg_type = 1; // REG_SZ
    if (!bin_bit) {
        if (hi == 0) reg_type = 1;       // REG_SZ
        else if (hi == 1) reg_type = 7;  // REG_MULTI_SZ
        else if (hi == 2) reg_type = 2;  // REG_EXPAND_SZ
        else reg_type = hi;
    } else {
        if (hi == 0) reg_type = 3;       // REG_BINARY
        else if (hi == 1) reg_type = 4;  // REG_DWORD
        else if (hi == 2) reg_type = 0;  // REG_NONE
        else reg_type = hi;              // 3=BINARY, 8=RESOURCE_LIST, 10=REQ_LIST, 11=QWORD
    }

    if (reg_type == 1 || reg_type == 2) {
        // REG_SZ / REG_EXPAND_SZ
        char *val_raw = (nt >= 5) ? unquote_inf_token(toks[4]) : strdup("");
        char *val_exp = expand_inf_strings(val_raw, st);
        free(val_raw);
        uint8_t *u16 = NULL;
        size_t ulen = utf8_to_utf16le_z(val_exp, &u16);
        rk_set_val(node, vname, reg_type, u16, ulen, noclobber, overwrite_only);
        free(u16);
        free(val_exp);
    } else if (reg_type == 7) {
        // REG_MULTI_SZ (tokens 4..nt-1)
        uint8_t *acc = NULL;
        size_t acc_len = 0;
        if (append_msz) {
            RegVal *existing = rk_find_val(node, vname);
            if (existing && existing->type == 7 && existing->len >= 2) {
                // Strip trailing final NUL before appending
                size_t keep = existing->len;
                while (keep >= 2 && existing->data[keep - 2] == 0 && existing->data[keep - 1] == 0)
                    keep -= 2;
                if (keep > 0) {
                    acc = malloc(keep + 2);
                    check(acc != NULL, "msz append");
                    memcpy(acc, existing->data, keep);
                    acc[keep] = 0; acc[keep + 1] = 0;
                    acc_len = keep + 2;
                }
            }
        }
        bool added_any = false;
        for (size_t i = 4; i < nt; i++) {
            char *r = unquote_inf_token(toks[i]);
            char *e = expand_inf_strings(r, st);
            free(r);
            // Skip completely empty single trailing token if nt == 5 and value is ""
            if (nt == 5 && *e == '\0' && !acc_len) {
                free(e);
                continue;
            }
            uint8_t *u16 = NULL;
            size_t ulen = utf8_to_utf16le_z(e, &u16);
            free(e);
            acc = realloc(acc, acc_len + ulen);
            check(acc != NULL, "msz acc");
            memcpy(acc + acc_len, u16, ulen);
            acc_len += ulen;
            free(u16);
            added_any = true;
        }
        // Final extra NUL (or single NUL if empty list)
        acc = realloc(acc, acc_len + 2);
        check(acc != NULL, "msz nul");
        acc[acc_len] = 0;
        acc[acc_len + 1] = 0;
        acc_len += 2;
        (void)added_any;
        rk_set_val(node, vname, 7, acc, acc_len, noclobber && !append_msz, overwrite_only);
        free(acc);
    } else if (reg_type == 4) {
        // REG_DWORD: either single integer in toks[4], or 4 hex bytes in toks[4..7]
        uint8_t b[4] = {0};
        if (nt >= 8) {
            for (size_t i = 0; i < 4; i++) {
                char *r = unquote_inf_token(toks[4 + i]);
                char *e = expand_inf_strings(r, st);
                unsigned long bv = strtoul(trim_ws(e), NULL, 16);
                b[i] = (uint8_t)bv;
                free(e);
                free(r);
            }
        } else if (nt >= 5) {
            char *r = unquote_inf_token(toks[4]);
            char *e = expand_inf_strings(r, st);
            uint32_t dv = 0;
            parse_u32_inf(e, &dv);
            OSWriteLittleInt32(b, 0, dv);
            free(r);
            free(e);
        }
        rk_set_val(node, vname, 4, b, 4, noclobber, overwrite_only);
    } else {
        // REG_BINARY / REG_NONE / REG_QWORD / RESOURCE_LIST: comma-separated hex bytes.
        // Expand [Strings] tokens first (e.g. %USER_PREF_MASK_0% = "9e" in HIVEDEF.INF /
        // HIVEUSD.INF; otherwise UserPreferencesMask is truncated to 3 bytes and crashes
        // post-EOL XP x64 win32k.sys xxxSystemParametersInfo with STOP 0x3B on Boot 2).
        size_t cap = (nt > 4) ? (nt - 4) : 0;
        uint8_t *b = cap ? malloc(cap) : NULL;
        if (cap) check(b != NULL, "bin val");
        size_t out_n = 0;
        for (size_t i = 4; i < nt; i++) {
            char *r = unquote_inf_token(toks[i]);
            char *e = expand_inf_strings(r, st);
            free(r);
            char *p = e;
            while (p && *p) {
                char *comma = strchr(p, ',');
                if (comma) *comma = '\0';
                char *tr = trim_ws(p);
                if (*tr) {
                    char *end = NULL;
                    unsigned long bv = strtoul(tr, &end, 16);
                    if (end != tr) {
                        if (out_n == cap) {
                            cap = cap ? cap * 2 : 16;
                            b = realloc(b, cap);
                            check(b != NULL, "bin val realloc");
                        }
                        b[out_n++] = (uint8_t)bv;
                    }
                }
                p = comma ? comma + 1 : NULL;
            }
            free(e);
        }
        rk_set_val(node, vname, reg_type, b, out_n, noclobber, overwrite_only);
        free(b);
    }

    free(vname);
done:
    for (size_t i = 0; i < nt; i++) free(toks[i]);
    free(toks);
}

static void process_hive_inf(HiveSet *hs, const char *inf_path, const char *target_section,
                             const char *ansi_cp, bool is_userdiff, bool is_compressed)
{
    char *text = read_inf_utf8(inf_path, ansi_cp, is_compressed);

    // Pass 1: collect [Strings]
    StrTable st = {0};
    {
        bool in_strings = false;
        const char *p = text;
        char *acc = NULL;
        size_t acc_len = 0, acc_cap = 0;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            const char *line_start = p;
            p = nl ? nl + 1 : p + strlen(p);

            size_t clean_len = len;
            while (clean_len > 0 && (line_start[clean_len - 1] == '\r' || line_start[clean_len - 1] == '\n'))
                clean_len--;
            char *chunk = malloc(clean_len + 1);
            check(chunk != NULL, "inf line");
            memcpy(chunk, line_start, clean_len);
            chunk[clean_len] = '\0';
            size_t cl = clean_len;
            while (cl > 0 && isspace((unsigned char)chunk[cl - 1])) cl--;
            bool cont = (cl > 0 && chunk[cl - 1] == '\\');
            if (cont) chunk[cl - 1] = '\0';

            size_t add_len = strlen(chunk);
            if (acc_len + add_len + 1 > acc_cap) {
                acc_cap = (acc_len + add_len + 1) * 2 + 256;
                acc = realloc(acc, acc_cap);
                check(acc != NULL, "inf acc");
            }
            memcpy(acc + acc_len, chunk, add_len + 1);
            acc_len += add_len;
            free(chunk);
            if (cont) continue;

            strip_inf_comment(acc);
            char *s = trim_ws(acc);
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) {
                    *rb = '\0';
                    in_strings = !strcasecmp(trim_ws(s + 1), "Strings");
                }
            } else if (in_strings && *s) {
                char *eq = strchr(s, '=');
                if (eq) {
                    *eq = '\0';
                    char *k = trim_ws(s);
                    char *v = unquote_inf_token(eq + 1);
                    if (*k) st_add(&st, k, v);
                    free(v);
                }
            }
            acc_len = 0;
            if (acc) acc[0] = '\0';
        }
        free(acc);
    }

    // Pass 2: execute all sections matching target_section (multiple [AddReg] sections are valid!)
    {
        bool active = false;
        const char *p = text;
        char *acc = NULL;
        size_t acc_len = 0, acc_cap = 0;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            const char *line_start = p;
            p = nl ? nl + 1 : p + strlen(p);

            size_t clean_len = len;
            while (clean_len > 0 && (line_start[clean_len - 1] == '\r' || line_start[clean_len - 1] == '\n'))
                clean_len--;
            char *chunk = malloc(clean_len + 1);
            check(chunk != NULL, "inf line2");
            memcpy(chunk, line_start, clean_len);
            chunk[clean_len] = '\0';

            // Strip trailing comment BEFORE checking backslash continuation?
            // In Windows INF, comments cannot follow '\'; strip comments only outside quotes if no '\'.
            size_t cl = clean_len;
            while (cl > 0 && isspace((unsigned char)chunk[cl - 1])) cl--;
            bool cont = (cl > 0 && chunk[cl - 1] == '\\');
            if (cont) chunk[cl - 1] = '\0';

            size_t add_len = strlen(chunk);
            if (acc_len + add_len + 1 > acc_cap) {
                acc_cap = (acc_len + add_len + 1) * 2 + 256;
                acc = realloc(acc, acc_cap);
                check(acc != NULL, "inf acc2");
            }
            memcpy(acc + acc_len, chunk, add_len + 1);
            acc_len += add_len;
            free(chunk);
            if (cont) continue;

            strip_inf_comment(acc);
            char *s = trim_ws(acc);
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) {
                    *rb = '\0';
                    active = !strcasecmp(trim_ws(s + 1), target_section);
                }
            } else if (active && *s) {
                apply_addreg_line(hs, s, &st, is_userdiff);
            }
            acc_len = 0;
            if (acc) acc[0] = '\0';
        }
        free(acc);
    }

    st_free(&st);
    free(text);
}

// ---------------- Stage 1 -> Stage 2 boot configuration ----------------

static bool is_boot_cdd_service(const char *svc)
{
    static const char *const kAllow[] = {
        "acpi", "pci", "isapnp", "intelide", "pciide", "atapi",
        "disk", "cdrom", "i8042prt", "volsnap", "fdc", "flpydisk",
        "sfloppy", "uhcd", "openhci", "usbehci", "usbohci", "usbuhci",
        "usbhub", "usbhub20", "usbccgp", "hidusb", "kbdhid", "mouhid", "usbstor",
        NULL
    };
    for (size_t i = 0; kAllow[i]; i++) {
        if (!strcasecmp(svc, kAllow[i])) return true;
    }
    return false;
}

static void add_cdd_entry(RegKey *cdd, const char *hwid, const char *service, const char *class_guid)
{
    char key[256];
    strlcpy(key, hwid, sizeof(key));
    for (char *p = key; *p; p++) {
        if (*p == '\\') *p = '#';
    }
    RegKey *k = rk_open_path(cdd, key, true);
    if (!k) return;
    rk_set_ascii_str(k, "Service", 1, service);
    if (class_guid && *class_guid) rk_set_ascii_str(k, "ClassGUID", 1, class_guid);
}

static void ensure_pnp_driver_service(RegKey *svcs, const char *name, const char *image_path,
                                      uint32_t start_type, uint32_t err_ctrl, const char *group)
{
    RegKey *sk = rk_open_path(svcs, name, true);
    if (!sk) return;
    rk_set_dword(sk, "Type", 1);
    rk_set_dword(sk, "Start", start_type);
    rk_set_dword(sk, "ErrorControl", err_ctrl);
    if (group && *group) rk_set_ascii_str(sk, "Group", 1, group);
    if (image_path && *image_path) rk_set_ascii_str(sk, "ImagePath", 2, image_path);
}

static void read_setupdd_licensing(const char *setupreg_path, uint32_t *out_eval_minutes,
                                   uint32_t *out_licensed_cpus)
{
    *out_eval_minutes = 0;
    *out_licensed_cpus = 0;
    hive_h *h = hivex_open(setupreg_path, 0);
    if (!h) return;
    hive_node_h node = hivex_open_rel(h, hivex_root(h), "ControlSet001\\Services\\setupdd");
    if (node) {
        hive_value_h vh = hivex_node_get_value(h, node, "");
        if (vh) {
            hive_type t = 0;
            size_t len = 0;
            char *raw = hivex_value_value(h, vh, &t, &len);
            if (raw && t == hive_t_binary && len == 16) {
                *out_eval_minutes = OSReadLittleInt32(raw, 0);
                *out_licensed_cpus = OSReadLittleInt32(raw, 8);
            }
            free(raw);
        }
    }
    hivex_close(h);
}

static void populate_stage2_system_overrides(RegKey *sys, const Layout *disk, const NT5Image *img,
                                             const char *txtsetup_text, const NT5Config *cfg,
                                             uint32_t eval_minutes, uint32_t licensed_cpus)
{
    // 1. SYSTEM\Select
    RegKey *sel = rk_open_path(sys, "Select", true);
    rk_set_dword(sel, "Current", 0);
    rk_set_dword(sel, "Default", 1);
    rk_set_dword(sel, "Failed", 0);
    rk_set_dword(sel, "LastKnownGood", 1);

    // 2. SYSTEM\Setup (launches winlogon -> "setup -newsetup" GUI Stage 2!)
    RegKey *setup = rk_open_path(sys, "Setup", true);
    rk_set_dword(setup, "SetupType", 1);
    rk_set_dword(setup, "SystemSetupInProgress", 1);
    rk_set_ascii_str(setup, "CmdLine", 1, "setup -newsetup");
    rk_set_ascii_str(setup, "SystemPartition", 1, "\\Device\\Harddisk0\\Partition1");
    rk_set_dword(setup, "RestartSetup", 0);
    // Construct bit-exact NT5 SystemPrefix matching setupdd.sys SpSetSystemPrefix():
    //   - random bits only in mask 0xFBFFE0000000181F (bits 0..4, 11..12, 45..57, 59..63)
    //   - bits 13..44: 32-bit evaluation duration in minutes (0 = non-evaluation retail/VLK!)
    //   - bits 5..10 : licensed CPU count (x86: ~(N-1)&0x1F, cap 32; x64: log2(N)&0x1F, cap 64)
    //   - bit  58    : Server SKU flag (HighPart bit 26 = 0x04000000)
    uint64_t r = 0;
    arc4random_buf(&r, sizeof(r));
    uint64_t sp = r & 0xFBFFE0000000181FULL;
    sp |= ((uint64_t)eval_minutes << 13);
    bool is_server = cfg->product_type[0] && strcasecmp(cfg->product_type, "WinNT") != 0;
    uint32_t max_cpus = licensed_cpus;
    bool over_limit = false;
    if (img->arch == 9) {
        if (max_cpus == 0) max_cpus = 2;
        else if (max_cpus > 64) { max_cpus = 64; over_limit = true; }
        uint32_t l2 = 0, tmp = max_cpus;
        while (tmp > 1) { tmp >>= 1; l2++; }
        sp |= ((uint64_t)(l2 & 0x1FU) << 5);
    } else {
        if (max_cpus == 0) max_cpus = (img->major == 5 && img->minor == 0 && is_server) ? 4U : 2U;
        else if (max_cpus > 32) { max_cpus = 32; over_limit = true; }
        sp |= ((uint64_t)((~(max_cpus - 1U)) & 0x1FU) << 5);
    }
    if (over_limit) sp |= (1ULL << 10);
    if (is_server) sp |= (1ULL << 58);
    uint8_t prefix[8];
    OSWriteLittleInt64(prefix, 0, sp);
    rk_set_val(setup, "SystemPrefix", 3, prefix, sizeof(prefix), false, false);
    if (cfg->setup_pid[0]) {
        RegKey *pidk = rk_open_path(setup, "Pid", true);
        rk_set_ascii_str(pidk, "Pid", 1, cfg->setup_pid);
    }

    RegKey *csetup = rk_open_path(sys, "ControlSet001\\Control\\Setup", true);
    rk_set_ascii_str(csetup, "keyboard", 1, "STANDARD");
    rk_set_ascii_str(csetup, "pointer", 1, "msps2");
    rk_set_ascii_str(csetup, "video", 1, "VGA");

    // 3. SYSTEM\MountedDevices (\DosDevices\C: = 4-byte MBR sig + 8-byte LE partition start)
    RegKey *md = rk_open_path(sys, "MountedDevices", true);
    uint8_t md_blob[12];
    memcpy(md_blob, disk->id, 4);
    OSWriteLittleInt64(md_blob, 4, disk->windows.start);
    rk_set_val(md, "\\DosDevices\\C:", 3, md_blob, sizeof(md_blob), false, false);

    // 4. ControlSet001\Control\{ProductOptions, ComputerName, Nls, Session Manager, Windows}
    RegKey *prod = rk_open_path(sys, "ControlSet001\\Control\\ProductOptions", true);
    rk_set_ascii_str(prod, "ProductType", 1, cfg->product_type[0] ? cfg->product_type : "WinNT");
    if (cfg->product_suite_count > 0) {
        const char *suites[4];
        for (size_t i = 0; i < cfg->product_suite_count && i < 4; i++) {
            suites[i] = cfg->product_suites[i];
        }
        rk_set_ascii_multisz(prod, "ProductSuite", suites, cfg->product_suite_count);
    } else {
        rk_set_ascii_multisz(prod, "ProductSuite", NULL, 0);
    }

    RegKey *comp = rk_open_path(sys, "ControlSet001\\Control\\ComputerName\\ComputerName", true);
    rk_set_ascii_str(comp, "ComputerName", 1, "MACHINENAME");

    RegKey *cp = rk_open_path(sys, "ControlSet001\\Control\\Nls\\CodePage", true);
    rk_set_ascii_str(cp, "ACP", 1, cfg->ansi_cp);
    rk_set_ascii_str(cp, "OEMCP", 1, cfg->oem_cp);
    rk_set_ascii_str(cp, "MACCP", 1, cfg->mac_cp);
    rk_set_ascii_str(cp, "OEMHAL", 1, cfg->oem_font);
    rk_set_ascii_str(cp, cfg->ansi_cp, 1, cfg->ansi_file);
    rk_set_ascii_str(cp, cfg->oem_cp, 1, cfg->oem_file);
    if (cfg->oem_cp2[0] && cfg->oem_file2[0])
        rk_set_ascii_str(cp, cfg->oem_cp2, 1, cfg->oem_file2);
    rk_set_ascii_str(cp, cfg->mac_cp, 1, cfg->mac_file);

    RegKey *lang = rk_open_path(sys, "ControlSet001\\Control\\Nls\\Language", true);
    rk_set_ascii_str(lang, "Default", 1, cfg->lang_id);
    rk_set_ascii_str(lang, "InstallLanguage", 1, cfg->lang_id);
    rk_set_ascii_str(lang, cfg->lang_id, 1, cfg->intl_file);

    RegKey *loc = rk_open_path(sys, "ControlSet001\\Control\\Nls\\Locale", true);
    char full_loc[16];
    snprintf(full_loc, sizeof(full_loc), "0000%s", cfg->lang_id);
    rk_set_ascii_str(loc, "", 1, full_loc);
    rk_set_ascii_str(loc, full_loc, 1, "1");

    RegKey *sm = rk_open_path(sys, "ControlSet001\\Control\\Session Manager", true);
    const char *boot_exec[] = {"autocheck autochk *"};
    rk_set_ascii_multisz(sm, "BootExecute", boot_exec, 1);

    RegKey *mm = rk_open_path(sys, "ControlSet001\\Control\\Session Manager\\Memory Management", true);
    const char *pagefile[] = {"?:\\pagefile.sys 115 250"};
    rk_set_ascii_multisz(mm, "PagingFiles", pagefile, 1);

    RegKey *win = rk_open_path(sys, "ControlSet001\\Control\\Windows", true);
    rk_set_dword(win, "NoPopupsOnBoot", 1);

    // Ensure Hardware Profiles\0000 exists
    rk_open_path(sys, "ControlSet001\\Hardware Profiles\\0000\\Software", true);
    rk_open_path(sys, "ControlSet001\\Hardware Profiles\\0000\\System", true);

    // 5. Boot-critical Services (HIVESYS.INF ships ACPI/PCI/IntelIde/PCIIde/atapi disabled with Start=4)
    RegKey *svcs = rk_open_path(sys, "ControlSet001\\Services", true);

    // i8042prt and USB/HID services are not declared in HIVESYS.INF; usetup creates them
    // explicitly so both PS/2 and USB HID mouse/tablet/keyboard work immediately in Stage 2!
    ensure_pnp_driver_service(svcs, "i8042prt", "System32\\Drivers\\i8042prt.sys", 1, 0, "Pointer Port");
    if (img->major == 5 && img->minor == 0) {
        // Windows 2000 USB stack: uhcd.sys (UHCI) + usbehci.sys (SP4 EHCI) + usbhub/usbhub20
        ensure_pnp_driver_service(svcs, "uhcd",     "System32\\Drivers\\uhcd.sys",     3, 1, "Base");
        ensure_pnp_driver_service(svcs, "usbehci",  "System32\\Drivers\\usbehci.sys",  3, 1, "Base");
        ensure_pnp_driver_service(svcs, "usbhub",   "System32\\Drivers\\usbhub.sys",   3, 1, "Base");
        ensure_pnp_driver_service(svcs, "usbhub20", "System32\\Drivers\\usbhub20.sys", 3, 1, "Base");
    } else {
        // Windows XP / Server 2003 USB stack: usbuhci.sys + usbehci.sys + usbhub.sys + usbccgp.sys
        ensure_pnp_driver_service(svcs, "usbuhci",  "System32\\Drivers\\usbuhci.sys",  3, 1, "Base");
        ensure_pnp_driver_service(svcs, "usbehci",  "System32\\Drivers\\usbehci.sys",  3, 1, "Base");
        ensure_pnp_driver_service(svcs, "usbhub",   "System32\\Drivers\\usbhub.sys",   3, 1, "Base");
        ensure_pnp_driver_service(svcs, "usbccgp",  "System32\\Drivers\\usbccgp.sys",  3, 1, "Base");
    }
    ensure_pnp_driver_service(svcs, "HidUsb", "System32\\Drivers\\hidusb.sys", 3, 0, "extended base");
    ensure_pnp_driver_service(svcs, "kbdhid", "System32\\Drivers\\kbdhid.sys", 3, 0, "Keyboard Port");
    ensure_pnp_driver_service(svcs, "mouhid", "System32\\Drivers\\mouhid.sys", 3, 0, "Pointer Port");
    {
        RegKey *mp = rk_open_path(svcs, "mouhid\\Parameters", true);
        rk_set_dword(mp, "UseOnlyMice", 0);
        rk_set_dword(mp, "TreatAbsoluteAsRelative", 0);
        rk_set_dword(mp, "TreatAbsolutePointerAsAbsolute", 0);
    }
    // Disable USB Selective Suspend globally so XP x64 / Server 2003 SP2 RTM
    // usbhub.sys does not race on IOCTL_INTERNAL_USB_SUBMIT_IDLE_NOTIFICATION
    // (STOP 0x44 MULTIPLE_IRP_COMPLETE_REQUESTS in USBH_CompletePendingIdleIrps)
    // when Stage 2 PnP re-enumerates the pre-enabled USB HID stack on SMP guests.
    {
        RegKey *usbk = rk_open_path(svcs, "USB", true);
        rk_set_dword(usbk, "DisableSelectiveSuspend", 1);
        RegKey *hubg = rk_open_path(svcs, "usbhub\\HubG", true);
        rk_set_dword(hubg, "DisableSelectiveSuspend", 1);
        RegKey *hidp = rk_open_path(svcs, "HidUsb\\Parameters", true);
        rk_set_dword(hidp, "SelectiveSuspendEnabled", 0);
        rk_set_dword(hidp, "SelectiveSuspendOn", 0);
    }

    static const char *const kStart0[] = {
        "ACPI", "PCI", "isapnp", "IntelIde", "PCIIde", "atapi",
        "Disk", "PartMgr", "Ftdisk", "MountMgr", "VolSnap", "KSecDD",
        "dmio", "dmboot", "dmload", "Mup", "NDIS", "Fdc", NULL
    };
    for (size_t i = 0; kStart0[i]; i++) {
        RegKey *sk = rk_open_path(svcs, kStart0[i], false);
        if (sk) rk_set_dword(sk, "Start", 0);
    }

    static const char *const kStart1[] = {
        "i8042prt", "Kbdclass", "Mouclass", "VgaSave", "Cdrom",
        "Fs_Rec", "Msfs", "Npfs", "Null", "Beep", "AFD", "Fips",
        "Flpydisk", "Sfloppy", "WS2IFSL", NULL
    };
    for (size_t i = 0; kStart1[i]; i++) {
        RegKey *sk = rk_open_path(svcs, kStart1[i], false);
        if (sk) rk_set_dword(sk, "Start", 1);
    }

    // 6. Ensure core storage/input Class UpperFilters exist without clobbering HIVESYS.INF.
    // Note: Do NOT force {71A27CDD-...}\UpperFilters=["VolSnap"] here — NT 5.1 HIVESYS.INF sets
    // VolSnap as an UpperFilter, whereas NT 5.2 (XP x64/2003) registers VolSnap as the function
    // driver via CriticalDeviceDatabase\STORAGE#Volume; mixing both deadlocks NT 5.2 boot!
    RegKey *cdisk = rk_open_path(sys, "ControlSet001\\Control\\Class\\{4D36E967-E325-11CE-BFC1-08002BE10318}", true);
    if (!rk_find_val(cdisk, "UpperFilters")) {
        const char *uf_part[] = {"PartMgr"};
        rk_set_ascii_multisz(cdisk, "UpperFilters", uf_part, 1);
    }
    RegKey *ckbd = rk_open_path(sys, "ControlSet001\\Control\\Class\\{4D36E96B-E325-11CE-BFC1-08002BE10318}", true);
    if (!rk_find_val(ckbd, "UpperFilters")) {
        const char *uf_kbd[] = {"kbdclass"};
        rk_set_ascii_str(ckbd, "Class", 1, "Keyboard");
        rk_set_ascii_multisz(ckbd, "UpperFilters", uf_kbd, 1);
    }
    RegKey *cmou = rk_open_path(sys, "ControlSet001\\Control\\Class\\{4D36E96F-E325-11CE-BFC1-08002BE10318}", true);
    if (!rk_find_val(cmou, "UpperFilters")) {
        const char *uf_mou[] = {"mouclass"};
        rk_set_ascii_str(cmou, "Class", 1, "Mouse");
        rk_set_ascii_multisz(cmou, "UpperFilters", uf_mou, 1);
    }

    // 7. CriticalDeviceDatabase: import boot-essential IDs from TXTSETUP.SIF [HardwareIdsDatabase]
    // so NT5 PnP binds ACPI -> PCI -> IntelIde/PCIIde -> atapi -> Disk -> VolSnap & PS/2 on Boot #1.
    RegKey *cdd = rk_open_path(sys, "ControlSet001\\Control\\CriticalDeviceDatabase", true);
    {
        bool in_hwid = false;
        const char *p = txtsetup_text;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char line[512];
            if (len >= sizeof(line)) len = sizeof(line) - 1;
            memcpy(line, p, len);
            line[len] = '\0';
            p = nl ? nl + 1 : p + strlen(p);

            strip_inf_comment(line);
            char *s = trim_ws(line);
            if (!*s) continue;
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) {
                    *rb = '\0';
                    in_hwid = !strcasecmp(trim_ws(s + 1), "HardwareIdsDatabase");
                }
                continue;
            }
            if (!in_hwid) continue;
            char *eq = strchr(s, '=');
            if (!eq) continue;
            *eq = '\0';
            char *hwid = unquote_inf_token(s);
            char *rhs = eq + 1;
            char *comma = strchr(rhs, ',');
            char *guid = NULL;
            if (comma) {
                *comma = '\0';
                guid = unquote_inf_token(comma + 1);
            }
            char *svc = unquote_inf_token(rhs);
            if (*hwid && *svc && is_boot_cdd_service(svc)) {
                add_cdd_entry(cdd, hwid, svc, guid);
            }
            free(hwid);
            free(svc);
            free(guid);
        }
    }

    // Explicit core bindings that guarantee QEMU pc (PIIX3 IDE + ACPI APIC + PS/2) boots cleanly.
    static const struct { const char *id; const char *svc; const char *guid; } kCoreCDD[] = {
        {"ACPI_HAL#PNP0C08",      "ACPI",     NULL},
        {"*PNP0C08",              "ACPI",     NULL},
        {"*PNP0A03",              "PCI",      NULL},
        {"PCI#CC_0604",           "PCI",      "{4D36E97D-E325-11CE-BFC1-08002BE10318}"},
        {"*PNP0A00",              "isapnp",   NULL},
        {"PCI#VEN_8086&DEV_7000", "isapnp",   NULL},
        {"PCI#VEN_8086&DEV_7010", "IntelIde", NULL},
        {"PCI#VEN_8086&DEV_7111", "IntelIde", NULL},
        {"PCI#CC_0101",           "PCIIde",   NULL},
        {"Primary_IDE_Channel",   "atapi",    NULL},
        {"Secondary_IDE_Channel", "atapi",    NULL},
        {"*PNP0600",              "atapi",    NULL},
        {"GenDisk",               "Disk",     "{4D36E967-E325-11CE-BFC1-08002BE10318}"},
        {"GenCdRom",              "CdRom",    "{4D36E965-E325-11CE-BFC1-08002BE10318}"},
        {"*PNP0303",              "i8042prt", "{4D36E96B-E325-11CE-BFC1-08002BE10318}"},
        {"*PNP0F13",              "i8042prt", "{4D36E96F-E325-11CE-BFC1-08002BE10318}"},
        {"PS2_KEYBOARD",          "i8042prt", "{4D36E96B-E325-11CE-BFC1-08002BE10318}"},
        {"PS2_MOUSE",             "i8042prt", "{4D36E96F-E325-11CE-BFC1-08002BE10318}"},
        {"PCI#CC_0C0320",         "usbehci",  "{36FC9E60-C465-11CF-8056-444553540000}"},
        {"USB#ROOT_HUB",          "usbhub",   "{36FC9E60-C465-11CF-8056-444553540000}"},
        {"USB#CLASS_09",          "usbhub",   "{36FC9E60-C465-11CF-8056-444553540000}"},
        {"USB#CLASS_09&SUBCLASS_01", "usbhub", "{36FC9E60-C465-11CF-8056-444553540000}"},
        {"USB#Class_03",          "HidUsb",   "{745A17A0-74D3-11D0-B6FE-00A0C90F57DA}"},
        {"USB#Class_03&SubClass_01", "HidUsb", "{745A17A0-74D3-11D0-B6FE-00A0C90F57DA}"},
        {"USB#Class_03&SubClass_01&Prot_02", "HidUsb", "{745A17A0-74D3-11D0-B6FE-00A0C90F57DA}"},
        {"HID_DEVICE_SYSTEM_MOUSE", "mouhid", "{4D36E96F-E325-11CE-BFC1-08002BE10318}"},
        {"HID_DEVICE_SYSTEM_KEYBOARD", "kbdhid", "{4D36E96B-E325-11CE-BFC1-08002BE10318}"},
    };
    for (size_t i = 0; i < sizeof(kCoreCDD) / sizeof(*kCoreCDD); i++) {
        add_cdd_entry(cdd, kCoreCDD[i].id, kCoreCDD[i].svc, kCoreCDD[i].guid);
    }
    if (img->major == 5 && img->minor == 0) {
        add_cdd_entry(cdd, "PCI#CC_0C0300", "uhcd", "{36FC9E60-C465-11CF-8056-444553540000}");
        add_cdd_entry(cdd, "USB#ROOT_HUB20", "usbhub20", "{36FC9E60-C465-11CF-8056-444553540000}");
    } else {
        add_cdd_entry(cdd, "PCI#CC_0C0300", "usbuhci", "{36FC9E60-C465-11CF-8056-444553540000}");
        add_cdd_entry(cdd, "USB#ROOT_HUB20", "usbhub", "{36FC9E60-C465-11CF-8056-444553540000}");
    }

    // 8. Minimal root-enumerated devices matching Stage 1 handoff (ACPI_HAL, ftdisk, dmio).
    RegKey *hal0 = rk_open_path(sys, "ControlSet001\\Enum\\Root\\ACPI_HAL\\0000", true);
    rk_set_dword(hal0, "ConfigFlags", 0x00000400U);
    rk_set_dword(hal0, "Legacy", 0);
    rk_set_dword(hal0, "DeviceReported", 1);
    rk_set_dword(hal0, "Capabilities", 0);
    rk_set_ascii_str(hal0, "Service", 1, "\\Driver\\ACPI_HAL");
    const char *hal_hwid[] = {(cfg->cpu_count == 1) ? "acpiapic_up" : "acpiapic_mp"};
    const char *hal_cid[] = {"DETECTEDInternal\\ACPI_HAL", "DETECTED\\ACPI_HAL"};
    rk_set_ascii_multisz(hal0, "HardwareID", hal_hwid, 1);
    rk_set_ascii_multisz(hal0, "CompatibleIDs", hal_cid, 2);
    rk_open_path(hal0, "LogConf", true);

    RegKey *ft0 = rk_open_path(sys, "ControlSet001\\Enum\\Root\\ftdisk\\0000", true);
    rk_set_dword(ft0, "NoResourceAtInitTime", 1);
    rk_set_dword(ft0, "ConfigFlags", 0x00000400U);
    rk_set_dword(ft0, "Legacy", 0);
    rk_set_dword(ft0, "DeviceReported", 1);
    rk_set_dword(ft0, "Capabilities", 0x60);
    rk_set_ascii_str(ft0, "Service", 1, "ftdisk");
    const char *ft_hwid[] = {"ROOT\\FTDISK"};
    const char *ft_cid[] = {"DETECTEDInternal\\ftdisk", "DETECTED\\ftdisk"};
    rk_set_ascii_multisz(ft0, "HardwareID", ft_hwid, 1);
    rk_set_ascii_multisz(ft0, "CompatibleIDs", ft_cid, 2);
    rk_open_path(ft0, "LogConf", true);

    RegKey *dm0 = rk_open_path(sys, "ControlSet001\\Enum\\Root\\dmio\\0000", true);
    rk_set_dword(dm0, "NoResourceAtInitTime", 1);
    rk_set_dword(dm0, "ConfigFlags", 0x00000400U);
    rk_set_dword(dm0, "Legacy", 0);
    rk_set_dword(dm0, "DeviceReported", 1);
    rk_set_dword(dm0, "Capabilities", 0x60);
    rk_set_ascii_str(dm0, "Service", 1, "dmio");
    const char *dm_hwid[] = {"ROOT\\DMIO"};
    const char *dm_cid[] = {"DETECTEDInternal\\dmio", "DETECTED\\dmio"};
    rk_set_ascii_multisz(dm0, "HardwareID", dm_hwid, 1);
    rk_set_ascii_multisz(dm0, "CompatibleIDs", dm_cid, 2);
    rk_open_path(dm0, "LogConf", true);
}

static bool sif_get_value(const char *text, const char *section, const char *key,
                          char *out, size_t out_cap)
{
    bool active = false;
    const char *p = text;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[512];
        if (len >= sizeof(line)) len = sizeof(line) - 1;
        memcpy(line, p, len);
        line[len] = '\0';
        p = nl ? nl + 1 : p + strlen(p);
        strip_inf_comment(line);
        char *s = trim_ws(line);
        if (!*s) continue;
        if (s[0] == '[') {
            char *rb = strchr(s, ']');
            if (rb) {
                *rb = '\0';
                active = !strcasecmp(trim_ws(s + 1), section);
            }
            continue;
        }
        if (!active) continue;
        char *eq = strchr(s, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = unquote_inf_token(s);
        bool match = !strcasecmp(k, key);
        free(k);
        if (match) {
            char *v = unquote_inf_token(eq + 1);
            strlcpy(out, v, out_cap);
            free(v);
            return true;
        }
    }
    return false;
}

// Register default keyboard layout (fixing Stage 2 "<unknown> keyboard layout" and
// supporting non-US/CJK layouts) and [FontListE] early GUI fonts (COURE/SSERIFE/TAHOMA/SIMSUN/etc.).
static void populate_stage2_keyboard_and_fonts(HiveSet *hs, const char *txtsetup_text,
                                               const NT5Config *cfg)
{
    const char *layout_id = cfg->default_layout[0] ? cfg->default_layout : "00000409";

    // 1. DEFAULT\Keyboard Layout\Preload\1 and Active
    RegKey *kl_root = rk_open_path(hs->defuser, "Keyboard Layout", true);
    rk_set_utf8_str(kl_root, "Active", 1, layout_id, false);
    RegKey *kl_preload = rk_open_path(hs->defuser, "Keyboard Layout\\Preload", true);
    rk_set_utf8_str(kl_preload, "1", 1, layout_id, false);

    // 2. SYSTEM\ControlSet001\Control\Keyboard Layouts\<layout_id> (noclobber preserves HIVESYS.INF!)
    char kbd_file_raw[256] = {0}, kbd_text[256] = {0}, kbd_subid[64] = {0};
    sif_get_value(txtsetup_text, "Files.KeyboardLayout", layout_id, kbd_file_raw, sizeof(kbd_file_raw));
    char *comma = strchr(kbd_file_raw, ',');
    if (comma) *comma = '\0';
    char *kbd_file = trim_ws(kbd_file_raw);

    if (!sif_get_value(txtsetup_text, "\"Keyboard Layout\"", layout_id, kbd_text, sizeof(kbd_text))) {
        sif_get_value(txtsetup_text, "Keyboard Layout", layout_id, kbd_text, sizeof(kbd_text));
    }
    sif_get_value(txtsetup_text, "KeyboardLayoutId", layout_id, kbd_subid, sizeof(kbd_subid));

    char kl_sys_path[128];
    snprintf(kl_sys_path, sizeof(kl_sys_path), "ControlSet001\\Control\\Keyboard Layouts\\%s", layout_id);
    RegKey *kl_sys = rk_open_path(hs->system, kl_sys_path, true);
    if (*kbd_file) rk_set_utf8_str(kl_sys, "Layout File", 1, kbd_file, true);
    if (*kbd_text) rk_set_utf8_str(kl_sys, "Layout Text", 1, kbd_text, true);
    if (*kbd_subid) rk_set_utf8_str(kl_sys, "Layout Id", 1, kbd_subid, true);

    // 3. SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts from [FontListE]
    RegKey *fonts = rk_open_path(hs->software, "Microsoft\\Windows NT\\CurrentVersion\\Fonts", true);
    bool in_fl = false;
    const char *p = txtsetup_text;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[512];
        if (len >= sizeof(line)) len = sizeof(line) - 1;
        memcpy(line, p, len);
        line[len] = '\0';
        p = nl ? nl + 1 : p + strlen(p);
        strip_inf_comment(line);
        char *s = trim_ws(line);
        if (!*s) continue;
        if (s[0] == '[') {
            char *rb = strchr(s, ']');
            if (rb) {
                *rb = '\0';
                in_fl = !strcasecmp(trim_ws(s + 1), "FontListE");
            }
            continue;
        }
        if (!in_fl) continue;
        char *eq = strchr(s, '=');
        if (!eq) continue;
        *eq = '\0';
        char *fname = unquote_inf_token(s);
        char *ffile = unquote_inf_token(eq + 1);
        if (*fname && *ffile) {
            rk_set_utf8_str(fonts, fname, 1, ffile, false);
        }
        free(fname);
        free(ffile);
    }
}

// Register F6 / $OEM$/TEXTMODE mass-storage driver from TXTSETUP.OEM into Services & CDD.
static void apply_oem_mass_storage_hive(RegKey *sys, const NT5Config *cfg)
{
    if (!cfg->oem_driver_dir[0]) return;
    char oem_inf[PATH_MAX];
    if (!resolve_ci_in(cfg->oem_driver_dir, "TXTSETUP.OEM", oem_inf, sizeof(oem_inf))) return;

    char *text = read_inf_utf8(oem_inf, cfg->ansi_cp, false);
    char scsi_id[128] = {0};
    if (!sif_get_value(text, "Defaults", "scsi", scsi_id, sizeof(scsi_id)) || !scsi_id[0]) {
        bool in_scsi = false;
        const char *p = text;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char line[256];
            if (len >= sizeof(line)) len = sizeof(line) - 1;
            memcpy(line, p, len);
            line[len] = '\0';
            p = nl ? nl + 1 : p + strlen(p);
            strip_inf_comment(line);
            char *s = trim_ws(line);
            if (!*s) continue;
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) { *rb = '\0'; in_scsi = !strcasecmp(trim_ws(s + 1), "scsi"); }
                continue;
            }
            if (!in_scsi) continue;
            char *eq = strchr(s, '=');
            if (eq) {
                *eq = '\0';
                char *k = unquote_inf_token(s);
                strlcpy(scsi_id, k, sizeof(scsi_id));
                free(k);
                break;
            }
        }
    }
    if (!scsi_id[0]) { free(text); return; }

    RegKey *svcs = rk_open_path(sys, "ControlSet001\\Services", true);
    RegKey *cdd = rk_open_path(sys, "ControlSet001\\Control\\CriticalDeviceDatabase", true);
    char primary_svc[128] = {0};

    // 1. [Files.scsi.<id>] -> driver = <disk>, <file.sys>, <svc>
    char sec_files[192];
    snprintf(sec_files, sizeof(sec_files), "Files.scsi.%s", scsi_id);
    {
        bool active = false;
        const char *p = text;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char line[512];
            if (len >= sizeof(line)) len = sizeof(line) - 1;
            memcpy(line, p, len);
            line[len] = '\0';
            p = nl ? nl + 1 : p + strlen(p);
            strip_inf_comment(line);
            char *s = trim_ws(line);
            if (!*s) continue;
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) { *rb = '\0'; active = !strcasecmp(trim_ws(s + 1), sec_files); }
                continue;
            }
            if (!active) continue;
            char *eq = strchr(s, '=');
            if (!eq) continue;
            *eq = '\0';
            if (strcasecmp(trim_ws(s), "driver") != 0) continue;
            char **toks = NULL;
            size_t nt = split_inf_csv(eq + 1, &toks);
            if (nt >= 3) {
                char *sysfile = unquote_inf_token(toks[1]);
                char *svc = unquote_inf_token(toks[2]);
                if (*sysfile && *svc) {
                    char img_path[256];
                    snprintf(img_path, sizeof(img_path), "System32\\Drivers\\%s", sysfile);
                    ensure_pnp_driver_service(svcs, svc, img_path, 0, 1, "SCSI miniport");
                    if (!primary_svc[0]) strlcpy(primary_svc, svc, sizeof(primary_svc));
                }
                free(sysfile);
                free(svc);
            }
            for (size_t i = 0; i < nt; i++) free(toks[i]);
            free(toks);
        }
    }

    // 2. [HardwareIds.scsi.<id>] -> id = "PCI\VEN_...", "svc"
    char sec_hwid[192];
    snprintf(sec_hwid, sizeof(sec_hwid), "HardwareIds.scsi.%s", scsi_id);
    {
        bool active = false;
        const char *p = text;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char line[512];
            if (len >= sizeof(line)) len = sizeof(line) - 1;
            memcpy(line, p, len);
            line[len] = '\0';
            p = nl ? nl + 1 : p + strlen(p);
            strip_inf_comment(line);
            char *s = trim_ws(line);
            if (!*s) continue;
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) { *rb = '\0'; active = !strcasecmp(trim_ws(s + 1), sec_hwid); }
                continue;
            }
            if (!active) continue;
            char *eq = strchr(s, '=');
            if (!eq) continue;
            *eq = '\0';
            if (strcasecmp(trim_ws(s), "id") != 0) continue;
            char **toks = NULL;
            size_t nt = split_inf_csv(eq + 1, &toks);
            if (nt >= 2) {
                char *hwid = unquote_inf_token(toks[0]);
                char *svc = unquote_inf_token(toks[1]);
                if (*hwid && *svc) {
                    add_cdd_entry(cdd, hwid, svc, "{4D36E97B-E325-11CE-BFC1-08002BE10318}");
                }
                free(hwid);
                free(svc);
            }
            for (size_t i = 0; i < nt; i++) free(toks[i]);
            free(toks);
        }
    }

    // 3. [Config.<svc>] -> value = subkey, name, REG_*, data
    if (primary_svc[0]) {
        char sec_cfg[192];
        snprintf(sec_cfg, sizeof(sec_cfg), "Config.%s", primary_svc);
        RegKey *svc_node = rk_open_path(svcs, primary_svc, true);
        bool active = false;
        const char *p = text;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char line[512];
            if (len >= sizeof(line)) len = sizeof(line) - 1;
            memcpy(line, p, len);
            line[len] = '\0';
            p = nl ? nl + 1 : p + strlen(p);
            strip_inf_comment(line);
            char *s = trim_ws(line);
            if (!*s) continue;
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) { *rb = '\0'; active = !strcasecmp(trim_ws(s + 1), sec_cfg); }
                continue;
            }
            if (!active) continue;
            char *eq = strchr(s, '=');
            if (!eq) continue;
            *eq = '\0';
            if (strcasecmp(trim_ws(s), "value") != 0) continue;
            char **toks = NULL;
            size_t nt = split_inf_csv(eq + 1, &toks);
            if (nt >= 4) {
                char *sub = unquote_inf_token(toks[0]);
                char *vname = unquote_inf_token(toks[1]);
                char *vtype = unquote_inf_token(toks[2]);
                char *vdata = unquote_inf_token(toks[3]);
                RegKey *dst = *sub ? rk_open_path(svc_node, sub, true) : svc_node;
                if (dst) {
                    if (!strcasecmp(vtype, "REG_DWORD")) {
                        uint32_t dv = 0;
                        parse_u32_inf(vdata, &dv);
                        rk_set_dword(dst, vname, dv);
                    } else if (!strcasecmp(vtype, "REG_EXPAND_SZ")) {
                        rk_set_utf8_str(dst, vname, 2, vdata, false);
                    } else if (!strcasecmp(vtype, "REG_SZ")) {
                        rk_set_utf8_str(dst, vname, 1, vdata, false);
                    }
                }
                free(sub); free(vname); free(vtype); free(vdata);
            }
            for (size_t i = 0; i < nt; i++) free(toks[i]);
            free(toks);
        }
    }
    free(text);
}

// Verify each emitted regf v1.5 hive parses cleanly with libhivex before writing to NTFS.
static void verify_hive_with_hivex(const char *scratch_dir, const char *name,
                                   const uint8_t *data, size_t size)
{
    char tmp[PATH_MAX];
    check(snprintf(tmp, sizeof(tmp), "%s/verify_%s.hiv", scratch_dir, name) < (int)sizeof(tmp), "hive tmp");
    FILE *fp = fopen(tmp, "wb");
    check(fp && fwrite(data, 1, size, fp) == size && !fclose(fp), tmp);
    hive_h *h = hivex_open(tmp, 0);
    check(h != NULL, name);
    hive_node_h root = hivex_root(h);
    check(root != 0, name);
    hive_node_h *kids = hivex_node_children(h, root);
    check(kids != NULL && kids[0] != 0, name);
    free(kids);
    check(!hivex_close(h), name);
    unlink(tmp);
}

// ---------------- Public entry point ----------------

void nt5_build_hives(const Layout *disk, const char *mountpoint, const NT5Image *img,
                     const char *txtsetup_text, const NT5Config *cfg,
                     const char *scratch_dir,
                     void (*write_ntfs_file)(void *vol, const char *rel, const uint8_t *data, size_t len),
                     void *ntfs_vol, volatile sig_atomic_t *cancelled)
{
    char rel_srh[256], setupreg_path[PATH_MAX];
    snprintf(rel_srh, sizeof(rel_srh), "%s/SETUPREG.HIV", img->arch_dir);
    if (!resolve_ci_in(mountpoint, rel_srh, setupreg_path, sizeof(setupreg_path))) {
        check(resolve_ci_in(mountpoint, "I386/SETUPREG.HIV", setupreg_path, sizeof(setupreg_path)), "SETUPREG.HIV");
    }

    uint8_t *sd = NULL;
    size_t sd_len = 0;
    extract_setupreg_sd(setupreg_path, &sd, &sd_len);

    HiveSet hs = {
        .system = rk_new("$$$PROTO.HIV"),
        .software = rk_new("$$$PROTO.HIV"),
        .defuser = rk_new("$$$PROTO.HIV"),
        .userdiff = rk_new("$$$PROTO.HIV"),
    };

    // Collect [HiveInfs.Fresh] entries from TXTSETUP.SIF
    typedef struct { char inf[128]; char sec[128]; } HiveInfTask;
    HiveInfTask tasks[32];
    size_t ntasks = 0;
    {
        bool in_hi = false;
        const char *p = txtsetup_text;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char line[512];
            if (len >= sizeof(line)) len = sizeof(line) - 1;
            memcpy(line, p, len);
            line[len] = '\0';
            p = nl ? nl + 1 : p + strlen(p);

            strip_inf_comment(line);
            char *s = trim_ws(line);
            if (!*s) continue;
            if (s[0] == '[') {
                char *rb = strchr(s, ']');
                if (rb) {
                    *rb = '\0';
                    in_hi = !strcasecmp(trim_ws(s + 1), "HiveInfs.Fresh");
                }
                continue;
            }
            if (!in_hi || ntasks >= 32) continue;
            char *eq = strchr(s, '=');
            if (!eq) continue;
            *eq = '\0';
            if (strcasecmp(trim_ws(s), "AddReg") != 0) continue;
            char *rhs = trim_ws(eq + 1);
            char *comma = strchr(rhs, ',');
            if (!comma) continue;
            *comma = '\0';
            char *inf = unquote_inf_token(rhs);
            char *sec = unquote_inf_token(comma + 1);
            if (*inf && *sec) {
                strlcpy(tasks[ntasks].inf, inf, sizeof(tasks[0].inf));
                strlcpy(tasks[ntasks].sec, sec, sizeof(tasks[0].sec));
                ntasks++;
            }
            free(inf);
            free(sec);
        }
    }

    if (ntasks == 0) {
        static const HiveInfTask kFallback[] = {
            {"hivedef.inf", "AddReg"},
            {"hivesys.inf", "AddReg"},
            {"hivesft.inf", "AddReg"},
            {"hivecls.inf", "AddReg"},
            {"hiveusd.inf", "AddReg"},
            {"dmreg.inf",   "DM.AddReg"},
        };
        memcpy(tasks, kFallback, sizeof(kFallback));
        ntasks = sizeof(kFallback) / sizeof(*kFallback);
    }

    size_t total_steps = ntasks + 5; // INFs + overrides + 4 serialized hives
    for (size_t i = 0; i < ntasks; i++) {
        if (cancelled && *cancelled) fail("cancelled");
        report_progress("hive", i, total_steps);
        char host[PATH_MAX];
        bool comp = false;
        if (!resolve_ci_file_or_comp(mountpoint, img->arch_dir, tasks[i].inf, host, sizeof(host), &comp) &&
            !resolve_ci_file_or_comp(mountpoint, "I386", tasks[i].inf, host, sizeof(host), &comp))
            continue;
        report_detail("Compiling registry %s [%s]", tasks[i].inf, tasks[i].sec);
        bool is_usd = !strcasecmp(tasks[i].inf, "hiveusd.inf");
        process_hive_inf(&hs, host, tasks[i].sec, cfg->ansi_cp, is_usd, comp);
    }

    report_progress("hive", ntasks, total_steps);
    report_detail("Migrating SETUPREG.HIV arbiters, HAL, PCI, and hardware profiles");
    migrate_setupreg_keys(hs.system, setupreg_path, txtsetup_text);
    uint32_t eval_minutes = 0, licensed_cpus = 0;
    read_setupdd_licensing(setupreg_path, &eval_minutes, &licensed_cpus);
    report_detail("Configuring NT5 boot drivers, PnP database, keyboard layout, fonts, and Stage 2 handoff");
    populate_stage2_system_overrides(hs.system, disk, img, txtsetup_text, cfg, eval_minutes, licensed_cpus);
    populate_stage2_keyboard_and_fonts(&hs, txtsetup_text, cfg);
    apply_oem_mass_storage_hive(hs.system, cfg);

    // Also ensure SOFTWARE\Microsoft\Windows\CurrentVersion\Setup has DriverCachePath
    RegKey *sw_setup = rk_open_path(hs.software, "Microsoft\\Windows\\CurrentVersion\\Setup", true);
    rk_set_ascii_str(sw_setup, "DriverCachePath", 2, "%SystemRoot%\\Driver Cache");

    const char *wdir = cfg->win_dir[0] ? cfg->win_dir : "WINDOWS";
    struct {
        const char *name;
        bool write_sav;
        bool write_alt;
        RegKey *root;
    } out_hives[] = {
        {"system",   true,  (img->major == 5 && img->minor == 0), hs.system},
        {"software", true,  false,                                hs.software},
        {"default",  true,  false,                                hs.defuser},
        {"userdiff", false, false,                                hs.userdiff},
    };

    uint32_t regf_minor = (img->major == 5 && img->minor == 0) ? 3U : 5U;
    for (size_t i = 0; i < 4; i++) {
        if (cancelled && *cancelled) fail("cancelled");
        char label[128], ntfs_path[128], sav_path[128], alt_path[128];
        snprintf(label, sizeof(label), "%s\\SYSTEM32\\CONFIG\\%s", wdir, out_hives[i].name);
        snprintf(ntfs_path, sizeof(ntfs_path), "%s/system32/config/%s", wdir, out_hives[i].name);
        snprintf(sav_path, sizeof(sav_path), "%s/system32/config/%s.sav", wdir, out_hives[i].name);
        snprintf(alt_path, sizeof(alt_path), "%s/system32/config/%s.alt", wdir, out_hives[i].name);

        uint8_t *blob = NULL;
        size_t blen = 0;
        serialize_hive(out_hives[i].root, sd, sd_len, label, regf_minor, &blob, &blen);
        verify_hive_with_hivex(scratch_dir, out_hives[i].name, blob, blen);
        report_detail("Writing %s (%zu KiB, regf 1.%u)", ntfs_path, (blen + 1023) / 1024, regf_minor);
        write_ntfs_file(ntfs_vol, ntfs_path, blob, blen);
        if (out_hives[i].write_sav) {
            write_ntfs_file(ntfs_vol, sav_path, blob, blen);
        }
        if (out_hives[i].write_alt) {
            write_ntfs_file(ntfs_vol, alt_path, blob, blen);
        }
        free(blob);
        report_progress("hive", ntasks + 1 + i, total_steps);
    }

    report_progress("hive", total_steps, total_steps);
    rk_free(hs.system);
    rk_free(hs.software);
    rk_free(hs.defuser);
    rk_free(hs.userdiff);
    free(sd);
}
