// HVDBT Translation-Layer Split-R/X DSE Compatibility Engine.
//
// Design invariants:
//   1. ZERO bytes are ever written to guest physical RAM or guest page tables.
//      All inspection callbacks accept `const uint8_t *` / read-only `DseReadFn`.
//   2. When mode == DSE_MODE_OFF (default), the fast-path predicate is a single
//      relaxed atomic load returning false (zero hooks, zero allocations).
//   3. All hooked blocks are marked no-aot (tr_aot_cap.ineligible = true) and
//      never served from or persisted to the persistent AOT cache.
//   4. When a new module is discovered after a target GVA was already translated,
//      `inval_cb(gva)` kills existing blocks across all views and clears dead_slots
//      so stale unpatched ARM64 translations can never execute.
//   5. In DSE_MODE_WHITELIST, both the allow stub and passthrough block use
//      DSE_UNCACHED_KEY so callers re-enter HC_TRANSLATE on every invocation.
#include "dse_compat.h"
#include "engine_abi.h"

#include <ctype.h>
#include <dlfcn.h>
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DSE_MAX_MODULES 512U
#define DSE_NEG_CACHE_SIZE 1024U
#define DSE_NEG_RANGES 64U
#define DSE_MAX_HOOKS 64U
#define DSE_MAX_WHITELIST 32U
#define DSE_MAX_STUB_CACHE 64U
#define DSE_MAX_PE_SIZE (64U << 20)
#define DSE_MAX_WIN_CERT_SIZE (16U << 20)
#define DSE_MAX_SCAN_IMAGE (32U << 20)
#define DSE_MAX_WALK_PAGES 8192U
#define DSE_RETRY_STRIDE 32U
#define DSE_MAX_MOD_RETRIES (DSE_RETRY_STRIDE * 16U)
#define DSE_MAX_CI_CB_ATTEMPTS 16U

#define DSE_CALG_SHA_256 0x0000800Cu
#define DSE_WIN_CERT_REV_2_0 0x0200u

#define DSE_STATUS_IMAGE_HASH_INVALID 0xC0000428u
#define DSE_STATUS_IMAGE_CERT_EXPIRED 0xC0000605u
#define DSE_PE_DOS_MAGIC 0x5A4Du
#define DSE_PE_NT_SIG 0x00004550u
#define DSE_PE_MACH_AMD64 0x8664u
#define DSE_PE_MACH_I386 0x014Cu
#define DSE_PE_OPT32_MAGIC 0x010Bu
#define DSE_PE_OPT64_MAGIC 0x020Bu
#define DSE_WIN_CERT_TYPE_PKCS7 0x0002u

#define DSE_SEC_MEM_EXECUTE 0x20000000u

// VirtualAeroGlass VioGpu3D Test Signing certificate DER SHA-256 (identical in win2022-pkg & win7-pkg).
const uint8_t DSE_VIOGPU_TEST_CERT_SHA256[32] = {
    0xC9, 0x62, 0xE1, 0x92, 0x74, 0x61, 0xEF, 0xB6,
    0x80, 0xD8, 0xE0, 0x1E, 0x23, 0x1B, 0xB7, 0x31,
    0x77, 0x82, 0xF4, 0x11, 0xA1, 0x7A, 0x8E, 0xD9,
    0x15, 0x95, 0x9A, 0x03, 0xB9, 0xDC, 0x47, 0x72,
};

// VirtualAeroGlass VioGpu3D Test Signing certificate DER SPKI SHA-256 (294-byte RSA-2048 SubjectPublicKeyInfo).
const uint8_t DSE_VIOGPU_TEST_SPKI_SHA256[32] = {
    0xBD, 0x1A, 0x27, 0x7B, 0x2C, 0x2E, 0x19, 0x9B,
    0xFC, 0x37, 0x81, 0x83, 0xAC, 0x35, 0x51, 0xFE,
    0xCD, 0x8D, 0x80, 0xBA, 0xB6, 0x6F, 0xE8, 0x63,
    0x77, 0xA9, 0x0D, 0xA0, 0x87, 0xA1, 0x32, 0xB7,
};

// win2022-pkg/viogpu3d.sys whole-file SHA-256 (100.6.101.58076 with DIRQL-safe source sync).
const uint8_t DSE_VIOGPU_WIN2022_SYS_SHA256[32] = {
    0x5B, 0x33, 0x4C, 0xA5, 0x77, 0xCD, 0x2E, 0x90,
    0x5B, 0xB9, 0x94, 0xA5, 0x5F, 0xCA, 0x87, 0xF6,
    0x88, 0xC8, 0xB9, 0x99, 0x19, 0x7A, 0x6A, 0x12,
    0xF3, 0x5B, 0x5F, 0xFB, 0xD4, 0xE3, 0x67, 0x47,
};

// Previous win2022-pkg/viogpu3d.sys whole-file SHA-256 (100.6.101.58075 with hardware cursor, retained for installed guests).
static const uint8_t DSE_VIOGPU_WIN2022_SYS_PREV_SHA256[32] = {
    0x12, 0x7B, 0x63, 0xFB, 0xAA, 0xF2, 0x69, 0xC4,
    0x44, 0x45, 0x2B, 0xBB, 0x1E, 0x33, 0x16, 0x6F,
    0x7B, 0xE1, 0x44, 0xB7, 0x63, 0x29, 0x8B, 0x2D,
    0x3A, 0xED, 0xE1, 0xE4, 0x28, 0x22, 0xC7, 0x8D,
};

// Legacy win2022-pkg/viogpu3d.sys whole-file SHA-256 (100.6.101.58074 #114 build, retained for existing guest installs).
static const uint8_t DSE_VIOGPU_WIN2022_SYS_LEGACY_SHA256[32] = {
    0xBE, 0xDF, 0x78, 0x8C, 0x8C, 0x92, 0x6D, 0xF2,
    0xF0, 0x65, 0x19, 0x20, 0x9B, 0x8C, 0x93, 0xB0,
    0x59, 0x29, 0xB8, 0xF3, 0xBD, 0x88, 0xFC, 0xA4,
    0x0A, 0x26, 0xE6, 0x90, 0x9D, 0xD8, 0x3C, 0x54,
};

typedef struct {
    uint64_t base;
    uint32_t size;
    uint32_t timestamp;
    uint32_t kind;          // DseModuleKind
    uint32_t pending_retry; // non-zero if a paged-out section prevented full hook discovery
    uint32_t retry_ctr;
    uint32_t valid;
} DseModuleRec;

typedef struct {
    uint32_t part;
    uint32_t key;
    uint64_t rip;
    uint64_t allow_arm;
    uint64_t pass_arm;
    uint32_t valid;
    uint32_t pad;
} DseStubRec;

// Exact 32-byte buggy sequence in stock VMware vm3dmp.sys VSyncThreadProc (9.17.11.4 / 9.17.11.5+).
//   +09: 48 0f 46 c1  cmovbe rax, rcx  -> 48 0f 47 c1  cmova rax, rcx
//   +30: 7e 1f        jle +0x1f        -> 7d 1f        jge +0x1f
const uint8_t DSE_VM3D_VSYNC_BUG_SIG[32] = {
    0x4D, 0x03, 0xE6,                         // add r12, r14
    0x49, 0x2B, 0xCC,                         // sub rcx, r12
    0x4D, 0x3B, 0xE0,                         // cmp r12, r8
    0x48, 0x0F, 0x46, 0xC1,                   // cmovbe rax, rcx
    0xEB, 0x07,                               // jmp +7
    0x48, 0xC7, 0xC0, 0x00, 0xBA, 0x3C, 0xDC, // mov rax, -600000000
    0x48, 0x89, 0x44, 0x24, 0x30,             // mov [rsp+0x30], rax
    0x48, 0x85, 0xC0,                         // test rax, rax
    0x7E, 0x1F,                               // jle +0x1f
};

static pthread_mutex_t g_dse_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_dse_mode; // atomic
static uint32_t g_vm3d_vsync_fix = 1u; // atomic, default ON even when DSE_COMPAT=0
static uint64_t g_vm3d_site1_hits;
static uint64_t g_vm3d_site2_hits;
static uint32_t g_vm3d_site1_logged;
static uint32_t g_vm3d_site2_logged;

static uint8_t *g_priv;
static const uint8_t *g_ram; // const: enforces zero guest RAM writes at compile time
static uint64_t g_ram_size;
static uint64_t g_ram_below_4g;
static EngineCtx *g_ctx0;
static DseInvalidateFn g_inval_cb;
static void *g_inval_opaque;

static DseModuleRec g_modules[DSE_MAX_MODULES];
static uint32_t g_module_count; // guarded by g_dse_lock
static uint32_t g_module_next;
static uint64_t g_mod_seq; // seqlock: even = stable, odd = updating
static uint32_t g_mod_pub_count; // atomic relaxed under g_mod_seq
static uint32_t g_mod_last_idx;  // atomic relaxed MRU hint
static uint64_t g_mod_pub_base[DSE_MAX_MODULES]; // atomic relaxed under g_mod_seq
static uint64_t g_mod_pub_end[DSE_MAX_MODULES];  // atomic relaxed under g_mod_seq
static uint8_t  g_mod_pub_slow[DSE_MAX_MODULES]; // atomic relaxed under g_mod_seq
static uint64_t g_neg_pages[DSE_NEG_CACHE_SIZE]; // atomic release/acquire: page | 1ULL
static uint64_t g_neg_rng_seq; // seqlock for contiguous non-PE backward-walk ranges
static uint64_t g_neg_rng_lo[DSE_NEG_RANGES];
static uint64_t g_neg_rng_hi[DSE_NEG_RANGES];
static uint32_t g_neg_rng_count;
static uint32_t g_neg_rng_next;
static uint32_t g_ci_settled; // atomic release/acquire: 1 once CI.dll fully hooked & pending_retry==0

static DseHookEntry g_hooks[DSE_MAX_HOOKS];
static uint32_t g_hook_count; // guarded by g_dse_lock
static uint32_t g_hook_count_pub; // atomic release/acquire
static uint64_t g_hook_seq;       // seqlock: even = stable, odd = updating
static uint64_t g_hook_min_gva;   // atomic relaxed under g_hook_seq
static uint64_t g_hook_max_gva;   // atomic relaxed under g_hook_seq
static uint64_t g_hook_pub_gvas[DSE_MAX_HOOKS]; // atomic relaxed under g_hook_seq

static uint8_t g_cert_hashes[DSE_MAX_WHITELIST][32];
static uint32_t g_cert_hash_count;
static uint8_t g_spki_hashes[DSE_MAX_WHITELIST][32];
static uint32_t g_spki_hash_count;
static uint8_t g_image_hashes[DSE_MAX_WHITELIST][32];
static uint32_t g_image_hash_count;

static DseStubRec g_stubs[DSE_MAX_STUB_CACHE];
static uint32_t g_stub_count; // guarded by g_dse_lock
static uint32_t g_stub_next;
static uint32_t g_stub_live_count; // atomic release/acquire
static uint64_t g_stub_seq;        // seqlock: even = stable, odd = updating
static uint64_t g_stub_pub_allow[DSE_MAX_STUB_CACHE]; // atomic relaxed under g_stub_seq
static uint64_t g_stub_pub_pass[DSE_MAX_STUB_CACHE];  // atomic relaxed under g_stub_seq
static uint32_t g_stub_pub_count;  // atomic relaxed under g_stub_seq

static uint64_t g_ci_base;
static uint64_t g_se_ci_callbacks_gva;
static uint32_t g_se_ci_cb_attempts;
static uint32_t g_se_ci_cb_poll_ctr;
static uint32_t g_ci_ready_rva;
static uint64_t g_ci_ready_base;
static uint32_t g_ci_ready_hits;
static uint32_t g_ci_ready_scan_tries;
static uint64_t g_ci_root_base;
static uint32_t g_ci_root_entry_rva;
#define DSE_MAX_MATCHED_SPKIS 8U
typedef struct {
    uint32_t len;
    uint8_t sha256[32];
    uint8_t der[1024];
} DseMatchedSpki;
static DseMatchedSpki g_matched_spkis[DSE_MAX_MATCHED_SPKIS];
static uint32_t g_matched_spki_count;
static uint32_t g_matched_spki_next;
static uint64_t g_runtime_gen; // incremented on init/reset under g_dse_lock

static uint64_t g_stat_modules_scanned;
static uint64_t g_stat_hooks_registered;
static uint64_t g_stat_calls_allowed;
static uint64_t g_stat_calls_passthrough;
static uint64_t g_stat_stub_hits;

// ---- Self-contained RFC 6234 SHA-256 (zero external dependencies) ----

static const uint32_t K256[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u,
};

static inline uint32_t ror32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

typedef struct {
    uint32_t h[8];
    uint64_t total;
    uint8_t buf[64];
    size_t buf_len;
} DseSha256Ctx;

static void sha256_init(DseSha256Ctx *c) {
    c->h[0] = 0x6a09e667u; c->h[1] = 0xbb67ae85u; c->h[2] = 0x3c6ef372u; c->h[3] = 0xa54ff53au;
    c->h[4] = 0x510e527fu; c->h[5] = 0x9b05688cu; c->h[6] = 0x1f83d9abu; c->h[7] = 0x5be0cd19u;
    c->total = 0;
    c->buf_len = 0;
}

static void sha256_block(DseSha256Ctx *c, const uint8_t b[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)b[i * 4] << 24) | ((uint32_t)b[i * 4 + 1] << 16) |
               ((uint32_t)b[i * 4 + 2] << 8) | (uint32_t)b[i * 4 + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = c->h[0], bv = c->h[1], cv = c->h[2], d = c->h[3];
    uint32_t e = c->h[4], f = c->h[5], g = c->h[6], hv = c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hv + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & bv) ^ (a & cv) ^ (bv & cv);
        uint32_t t2 = S0 + maj;
        hv = g; g = f; f = e; e = d + t1;
        d = cv; cv = bv; bv = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += bv; c->h[2] += cv; c->h[3] += d;
    c->h[4] += e; c->h[5] += f;  c->h[6] += g;  c->h[7] += hv;
}

static void sha256_update(DseSha256Ctx *c, const uint8_t *data, size_t len) {
    c->total += len;
    while (len > 0) {
        size_t take = 64 - c->buf_len;
        if (take > len) take = len;
        memcpy(c->buf + c->buf_len, data, take);
        c->buf_len += take;
        data += take;
        len -= take;
        if (c->buf_len == 64) {
            sha256_block(c, c->buf);
            c->buf_len = 0;
        }
    }
}

static void sha256_final(DseSha256Ctx *c, uint8_t out[32]) {
    uint64_t bits = c->total * 8ULL;
    uint8_t pad = 0x80u;
    sha256_update(c, &pad, 1);
    uint8_t zero = 0;
    while (c->buf_len != 56)
        sha256_update(c, &zero, 1);
    uint8_t lenb[8];
    for (int i = 0; i < 8; i++)
        lenb[7 - i] = (uint8_t)(bits >> (i * 8));
    sha256_update(c, lenb, 8);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(c->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(c->h[i]);
    }
}

void dse_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    DseSha256Ctx c;
    sha256_init(&c);
    if (len > 0 && data)
        sha256_update(&c, data, len);
    sha256_final(&c, out);
}

// ---- Little-endian safe read helpers ----

static inline uint16_t rd_u16(const uint8_t *p) {
    uint16_t v;
    memcpy(&v, p, sizeof v);
    return v;
}
static inline uint32_t rd_u32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof v);
    return v;
}
static inline int32_t rd_i32(const uint8_t *p) {
    int32_t v;
    memcpy(&v, p, sizeof v);
    return v;
}
static inline uint64_t rd_u64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof v);
    return v;
}

static int ascii_strcasecmp(const char *a, const char *b) {
    while (*a && *b) {
        int ca = tolower((unsigned char)*a++);
        int cb = tolower((unsigned char)*b++);
        if (ca != cb) return ca - cb;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

static const char *basename_any(const char *s) {
    const char *last = s;
    for (const char *p = s; *p; p++) {
        if (*p == '\\' || *p == '/')
            last = p + 1;
    }
    return last;
}

static DseModuleKind classify_module_name(const char *raw_name) {
    if (!raw_name || !raw_name[0]) return DSE_MOD_NONE;
    const char *b = basename_any(raw_name);
    if (!ascii_strcasecmp(b, "winload.efi") || !ascii_strcasecmp(b, "winload.sys") ||
        !ascii_strcasecmp(b, "winload.exe") || !ascii_strcasecmp(b, "winload_prod.pdb") ||
        !ascii_strcasecmp(b, "winload.pdb"))
        return DSE_MOD_WINLOAD;
    if (!ascii_strcasecmp(b, "ci.dll") || !ascii_strcasecmp(b, "ci.pdb"))
        return DSE_MOD_CI;
    if (!ascii_strcasecmp(b, "ntoskrnl.exe") || !ascii_strcasecmp(b, "ntkrnlmp.pdb") ||
        !ascii_strcasecmp(b, "ntkrnlpa.pdb") || !ascii_strcasecmp(b, "ntoskrnl.pdb"))
        return DSE_MOD_NTOSKRNL;
    return DSE_MOD_NONE;
}

// ---- Lifecycle & configuration ----

static void seed_defaults_locked(void) {
    g_cert_hash_count = 0;
    g_spki_hash_count = 0;
    g_image_hash_count = 0;
    memcpy(g_cert_hashes[g_cert_hash_count++], DSE_VIOGPU_TEST_CERT_SHA256, 32);
    memcpy(g_spki_hashes[g_spki_hash_count++], DSE_VIOGPU_TEST_SPKI_SHA256, 32);
    memcpy(g_image_hashes[g_image_hash_count++], DSE_VIOGPU_WIN2022_SYS_SHA256, 32);
    memcpy(g_image_hashes[g_image_hash_count++], DSE_VIOGPU_WIN2022_SYS_PREV_SHA256, 32);
    memcpy(g_image_hashes[g_image_hash_count++], DSE_VIOGPU_WIN2022_SYS_LEGACY_SHA256, 32);
}

static uint32_t parse_mode_env(const char *s) {
    if (!s || !s[0]) return DSE_MODE_OFF;
    if (!strcmp(s, "0") || !ascii_strcasecmp(s, "off") || !ascii_strcasecmp(s, "false"))
        return DSE_MODE_OFF;
    if (!strcmp(s, "1") || !ascii_strcasecmp(s, "whitelist") || !ascii_strcasecmp(s, "allowlist"))
        return DSE_MODE_WHITELIST;
    if (!strcmp(s, "2") || !ascii_strcasecmp(s, "permissive") || !ascii_strcasecmp(s, "all"))
        return DSE_MODE_PERMISSIVE;
    return DSE_MODE_OFF;
}

static uint32_t parse_bool_default_on_env(const char *s) {
    if (!s || !s[0]) return 1u;
    if (!strcmp(s, "0") || !ascii_strcasecmp(s, "off") ||
        !ascii_strcasecmp(s, "false") || !ascii_strcasecmp(s, "no"))
        return 0u;
    return 1u;
}

static void sync_all_ctx_mode(uint32_t mode) {
    if (!g_ctx0) return;
    uint32_t vc = __atomic_load_n(&g_ctx0->vcpu_count, __ATOMIC_ACQUIRE);
    if (vc == 0) vc = 1;
    if (vc > MAX_VCPUS) vc = MAX_VCPUS;
    if (g_priv) {
        for (uint32_t i = 0; i < vc; i++) {
            EngineCtx *c = (EngineCtx *)(g_priv + OFF_CTX + (uint64_t)i * CTX_SLOT);
            __atomic_store_n(&c->dse_compat_mode, mode, __ATOMIC_RELEASE);
        }
    } else {
        __atomic_store_n(&g_ctx0->dse_compat_mode, mode, __ATOMIC_RELEASE);
    }
}

void dse_compat_sync_ctx_mode(void *ctx) {
    if (!ctx) return;
    pthread_mutex_lock(&g_dse_lock);
    uint32_t m = __atomic_load_n(&g_dse_mode, __ATOMIC_RELAXED);
    __atomic_store_n(&((EngineCtx *)ctx)->dse_compat_mode, m, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_dse_lock);
}

static inline uint32_t dse_neg_hash(uint64_t page) {
    return (uint32_t)(((page >> 12) ^ (page >> 21) ^ (page >> 30)) & (DSE_NEG_CACHE_SIZE - 1U));
}

static void publish_stubs_locked(void) {
    uint64_t seq = __atomic_load_n(&g_stub_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_stub_seq, seq + 1ULL, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    uint32_t live = 0;
    for (uint32_t i = 0; i < g_stub_count; i++) {
        uint64_t a = g_stubs[i].valid ? g_stubs[i].allow_arm : 0ULL;
        uint64_t p = g_stubs[i].valid ? g_stubs[i].pass_arm : 0ULL;
        __atomic_store_n(&g_stub_pub_allow[i], a, __ATOMIC_RELAXED);
        __atomic_store_n(&g_stub_pub_pass[i], p, __ATOMIC_RELAXED);
        if (a || p)
            live++;
    }
    __atomic_store_n(&g_stub_pub_count, g_stub_count, __ATOMIC_RELAXED);
    __atomic_store_n(&g_stub_seq, seq + 2ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_stub_live_count, live, __ATOMIC_RELEASE);
}

static void publish_hooks_locked(void) {
    uint64_t seq = __atomic_load_n(&g_hook_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_hook_seq, seq + 1ULL, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    uint64_t lo = UINT64_MAX, hi = 0;
    for (uint32_t i = 0; i < g_hook_count; i++) {
        uint64_t g = g_hooks[i].gva;
        __atomic_store_n(&g_hook_pub_gvas[i], g, __ATOMIC_RELAXED);
        if (g < lo) lo = g;
        if (g > hi) hi = g;
    }
    __atomic_store_n(&g_hook_min_gva, g_hook_count ? lo : 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_hook_max_gva, g_hook_count ? hi : 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_hook_seq, seq + 2ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_hook_count_pub, g_hook_count, __ATOMIC_RELEASE);
}

static bool ci_callbacks_registered_locked(uint64_t base);

static void publish_mods_locked(void) {
    uint64_t seq = __atomic_load_n(&g_mod_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_mod_seq, seq + 1ULL, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    uint64_t cb_gva = g_se_ci_callbacks_gva;
    bool ci_ok = false;
    bool ci_pending = false;
    for (uint32_t i = 0; i < g_module_count; i++) {
        uint64_t b = g_modules[i].valid ? g_modules[i].base : 0ULL;
        uint64_t e = g_modules[i].valid ? (b + (uint64_t)g_modules[i].size) : 0ULL;
        uint8_t s = (g_modules[i].valid &&
                     (g_modules[i].pending_retry != 0 ||
                      (g_modules[i].kind == DSE_MOD_CI && cb_gva != 0))) ? 1u : 0u;
        if (g_modules[i].valid && g_modules[i].kind == DSE_MOD_CI && g_modules[i].base == g_ci_base) {
            ci_ok = true;
            if (g_modules[i].pending_retry != 0)
                ci_pending = true;
        }
        __atomic_store_n(&g_mod_pub_base[i], b, __ATOMIC_RELAXED);
        __atomic_store_n(&g_mod_pub_end[i], e, __ATOMIC_RELAXED);
        __atomic_store_n(&g_mod_pub_slow[i], s, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&g_mod_pub_count, g_module_count, __ATOMIC_RELAXED);
    __atomic_store_n(&g_mod_seq, seq + 2ULL, __ATOMIC_RELEASE);
    uint32_t settled = (g_ci_base != 0 && ci_ok && !ci_pending && cb_gva == 0 &&
                        ci_callbacks_registered_locked(g_ci_base)) ? 1u : 0u;
    __atomic_store_n(&g_ci_settled, settled, __ATOMIC_RELEASE);
}

static void reset_neg_ranges_locked(void) {
    uint64_t seq = __atomic_load_n(&g_neg_rng_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_neg_rng_seq, seq + 1ULL, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    g_neg_rng_count = 0;
    g_neg_rng_next = 0;
    for (uint32_t i = 0; i < DSE_NEG_RANGES; i++) {
        __atomic_store_n(&g_neg_rng_lo[i], 0ULL, __ATOMIC_RELAXED);
        __atomic_store_n(&g_neg_rng_hi[i], 0ULL, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&g_neg_rng_seq, seq + 2ULL, __ATOMIC_RELEASE);
}

static void record_neg_range_locked(uint64_t lo, uint64_t hi) {
    if (lo >= hi)
        return;
    uint64_t seq = __atomic_load_n(&g_neg_rng_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_neg_rng_seq, seq + 1ULL, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    uint32_t slot = (g_neg_rng_count < DSE_NEG_RANGES) ? g_neg_rng_count++
                                                       : (g_neg_rng_next++ % DSE_NEG_RANGES);
    __atomic_store_n(&g_neg_rng_lo[slot], lo, __ATOMIC_RELAXED);
    __atomic_store_n(&g_neg_rng_hi[slot], hi, __ATOMIC_RELAXED);
    __atomic_store_n(&g_neg_rng_seq, seq + 2ULL, __ATOMIC_RELEASE);
}

static bool neg_range_contains_lockfree(uint64_t page) {
    for (;;) {
        uint64_t s1 = __atomic_load_n(&g_neg_rng_seq, __ATOMIC_ACQUIRE);
        if (s1 & 1ULL)
            continue;
        uint32_t n = __atomic_load_n(&g_neg_rng_count, __ATOMIC_RELAXED);
        bool hit = false;
        for (uint32_t i = 0; i < n && i < DSE_NEG_RANGES; i++) {
            uint64_t lo = __atomic_load_n(&g_neg_rng_lo[i], __ATOMIC_RELAXED);
            uint64_t hi = __atomic_load_n(&g_neg_rng_hi[i], __ATOMIC_RELAXED);
            if (page >= lo && page < hi) {
                hit = true;
                break;
            }
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (s1 == __atomic_load_n(&g_neg_rng_seq, __ATOMIC_RELAXED))
            return hit;
    }
}

static void reset_stubs_locked(void) {
    g_stub_count = 0;
    g_stub_next = 0;
    memset(g_stubs, 0, sizeof g_stubs);
    publish_stubs_locked();
}

static void reset_runtime_locked(void) {
    g_runtime_gen++;
    g_module_count = 0;
    g_module_next = 0;
    g_hook_count = 0;
    reset_stubs_locked();
    memset(g_modules, 0, sizeof g_modules);
    memset(g_hooks, 0, sizeof g_hooks);
    g_ci_base = 0;
    g_se_ci_callbacks_gva = 0;
    g_se_ci_cb_attempts = 0;
    g_se_ci_cb_poll_ctr = 0;
    g_ci_ready_rva = 0;
    g_ci_ready_base = 0;
    g_ci_ready_hits = 0;
    g_ci_ready_scan_tries = 0;
    g_ci_root_base = 0;
    g_ci_root_entry_rva = 0;
    g_matched_spki_count = 0;
    g_matched_spki_next = 0;
    memset(g_matched_spkis, 0, sizeof g_matched_spkis);
    __atomic_store_n(&g_mod_last_idx, 0u, __ATOMIC_RELAXED);
    for (uint32_t i = 0; i < DSE_NEG_CACHE_SIZE; i++)
        __atomic_store_n(&g_neg_pages[i], 0ULL, __ATOMIC_RELEASE);
    reset_neg_ranges_locked();
    __atomic_store_n(&g_ci_settled, 0u, __ATOMIC_RELEASE);
    publish_hooks_locked();
    publish_mods_locked();
}

void dse_compat_init(void *priv, const void *ram, uint64_t ram_size, uint64_t ram_below_4g,
                     void *ctx0, DseInvalidateFn inval_cb, void *inval_opaque) {
    pthread_mutex_lock(&g_dse_lock);
    g_priv = (uint8_t *)priv;
    g_ram = (const uint8_t *)ram;
    g_ram_size = ram_size;
    g_ram_below_4g = ram_below_4g;
    g_ctx0 = (EngineCtx *)ctx0;
    g_inval_cb = inval_cb;
    g_inval_opaque = inval_opaque;
    reset_runtime_locked();
    g_stat_modules_scanned = 0;
    g_stat_hooks_registered = 0;
    g_stat_calls_allowed = 0;
    g_stat_calls_passthrough = 0;
    g_stat_stub_hits = 0;
    seed_defaults_locked();
    uint32_t env_mode = parse_mode_env(getenv("LC_HVDBT_DSE_COMPAT"));
    __atomic_store_n(&g_dse_mode, env_mode, __ATOMIC_RELEASE);
    uint32_t env_vm3d = parse_bool_default_on_env(getenv("LC_HVDBT_VM3D_VSYNC_FIX"));
    __atomic_store_n(&g_vm3d_vsync_fix, env_vm3d, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vm3d_site1_hits, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_vm3d_site2_hits, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_vm3d_site1_logged, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&g_vm3d_site2_logged, 0u, __ATOMIC_RELAXED);
    sync_all_ctx_mode(env_mode);
    pthread_mutex_unlock(&g_dse_lock);
}

void dse_compat_init_from_env(void) {
    dse_compat_set_mode(parse_mode_env(getenv("LC_HVDBT_DSE_COMPAT")));
}

void dse_compat_reset_runtime(void) {
    pthread_mutex_lock(&g_dse_lock);
    reset_runtime_locked();
    pthread_mutex_unlock(&g_dse_lock);
}

void dse_compat_flush_stubs(void) {
    pthread_mutex_lock(&g_dse_lock);
    reset_stubs_locked();
    pthread_mutex_unlock(&g_dse_lock);
}

uint32_t dse_compat_get_mode(void) {
    return __atomic_load_n(&g_dse_mode, __ATOMIC_RELAXED);
}

static void set_mode_impl(uint32_t mode, EngineCtx *ctx) {
    if (mode > DSE_MODE_PERMISSIVE)
        mode = DSE_MODE_OFF;
    uint64_t inval_list[DSE_MAX_HOOKS];
    size_t n_inval = 0;
    DseInvalidateFn cb = NULL;
    void *opaque = NULL;
    pthread_mutex_lock(&g_dse_lock);
    uint32_t old = __atomic_load_n(&g_dse_mode, __ATOMIC_RELAXED);
    __atomic_store_n(&g_dse_mode, mode, __ATOMIC_RELEASE);
    sync_all_ctx_mode(mode);
    if (ctx)
        __atomic_store_n(&ctx->dse_compat_mode, mode, __ATOMIC_RELEASE);
    if (old != mode) {
        reset_stubs_locked();
        for (uint32_t i = 0; i < g_hook_count && n_inval < DSE_MAX_HOOKS; i++)
            inval_list[n_inval++] = g_hooks[i].gva;
        cb = g_inval_cb;
        opaque = g_inval_opaque;
    }
    pthread_mutex_unlock(&g_dse_lock);
    if (cb) {
        for (size_t i = 0; i < n_inval; i++)
            cb(opaque, inval_list[i]);
    }
}

void dse_compat_set_mode(uint32_t mode) {
    set_mode_impl(mode, NULL);
}

void dse_compat_set_mode_for_ctx(uint32_t mode, void *ctx) {
    set_mode_impl(mode, (EngineCtx *)ctx);
}

void dse_compat_clear_whitelist(void) {
    pthread_mutex_lock(&g_dse_lock);
    g_cert_hash_count = 0;
    g_spki_hash_count = 0;
    g_image_hash_count = 0;
    g_matched_spki_count = 0;
    g_matched_spki_next = 0;
    memset(g_matched_spkis, 0, sizeof g_matched_spkis);
    pthread_mutex_unlock(&g_dse_lock);
}

void dse_compat_seed_default_whitelist(void) {
    pthread_mutex_lock(&g_dse_lock);
    seed_defaults_locked();
    pthread_mutex_unlock(&g_dse_lock);
}

static bool add_hash_unique(uint8_t table[DSE_MAX_WHITELIST][32], uint32_t *count, const uint8_t sha256[32]) {
    if (!sha256) return false;
    for (uint32_t i = 0; i < *count; i++) {
        if (memcmp(table[i], sha256, 32) == 0)
            return true;
    }
    if (*count >= DSE_MAX_WHITELIST)
        return false;
    memcpy(table[(*count)++], sha256, 32);
    return true;
}

bool dse_compat_add_cert_sha256(const uint8_t sha256[32]) {
    pthread_mutex_lock(&g_dse_lock);
    bool ok = add_hash_unique(g_cert_hashes, &g_cert_hash_count, sha256);
    pthread_mutex_unlock(&g_dse_lock);
    return ok;
}

bool dse_compat_add_spki_sha256(const uint8_t sha256[32]) {
    pthread_mutex_lock(&g_dse_lock);
    bool ok = add_hash_unique(g_spki_hashes, &g_spki_hash_count, sha256);
    pthread_mutex_unlock(&g_dse_lock);
    return ok;
}

bool dse_compat_add_image_sha256(const uint8_t sha256[32]) {
    pthread_mutex_lock(&g_dse_lock);
    bool ok = add_hash_unique(g_image_hashes, &g_image_hash_count, sha256);
    pthread_mutex_unlock(&g_dse_lock);
    return ok;
}

// ---- Fast-path predicates (OFF mode is a single lock-free relaxed load) ----

bool dse_compat_enabled(void) {
    return __atomic_load_n(&g_dse_mode, __ATOMIC_RELAXED) != DSE_MODE_OFF;
}

static bool hook_gva_exists_lockfree(uint64_t rip) {
    uint32_t hc = __atomic_load_n(&g_hook_count_pub, __ATOMIC_ACQUIRE);
    if (__builtin_expect(hc == 0u, 1))
        return false;
    for (;;) {
        uint64_t s1 = __atomic_load_n(&g_hook_seq, __ATOMIC_ACQUIRE);
        if (s1 & 1ULL)
            continue;
        uint32_t n = __atomic_load_n(&g_hook_count_pub, __ATOMIC_RELAXED);
        uint64_t lo = __atomic_load_n(&g_hook_min_gva, __ATOMIC_RELAXED);
        uint64_t hi = __atomic_load_n(&g_hook_max_gva, __ATOMIC_RELAXED);
        bool hit = false;
        if (n > 0u && rip >= lo && rip <= hi) {
            for (uint32_t i = 0; i < n && i < DSE_MAX_HOOKS; i++) {
                if (__atomic_load_n(&g_hook_pub_gvas[i], __ATOMIC_RELAXED) == rip) {
                    hit = true;
                    break;
                }
            }
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (s1 == __atomic_load_n(&g_hook_seq, __ATOMIC_RELAXED))
            return hit;
    }
}

bool dse_compat_match_hook(uint64_t rip, DseHookEntry *out) {
    if (!dse_compat_enabled() || !hook_gva_exists_lockfree(rip))
        return false;
    if (!out)
        return true;
    bool hit = false;
    pthread_mutex_lock(&g_dse_lock);
    for (uint32_t i = 0; i < g_hook_count; i++) {
        if (g_hooks[i].gva == rip) {
            *out = g_hooks[i];
            hit = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_dse_lock);
    return hit;
}

bool dse_compat_needs_slow_path(int cpl, uint64_t rip) {
    if (!dse_compat_enabled() || cpl != 0)
        return false;
    if (hook_gva_exists_lockfree(rip))
        return true;
    // Once CI.dll is fully hooked (pending_retry==0, SeCiCallbacks resolved), no other
    // module or non-PE kernel region can produce a DSE hook.
    if (__builtin_expect(__atomic_load_n(&g_ci_settled, __ATOMIC_ACQUIRE) != 0u, 1))
        return false;
    // Lock-free module range lookup (with 1-slot MRU hint) so settled drivers never lock g_dse_lock.
    for (;;) {
        uint64_t s1 = __atomic_load_n(&g_mod_seq, __ATOMIC_ACQUIRE);
        if (s1 & 1ULL)
            continue;
        uint32_t n = __atomic_load_n(&g_mod_pub_count, __ATOMIC_RELAXED);
        bool matched = false;
        bool slow = false;
        if (n > 0u) {
            uint32_t hint = __atomic_load_n(&g_mod_last_idx, __ATOMIC_RELAXED);
            if (hint < n && hint < DSE_MAX_MODULES) {
                uint64_t b = __atomic_load_n(&g_mod_pub_base[hint], __ATOMIC_RELAXED);
                uint64_t e = __atomic_load_n(&g_mod_pub_end[hint], __ATOMIC_RELAXED);
                if (b && rip >= b && rip < e) {
                    matched = true;
                    slow = __atomic_load_n(&g_mod_pub_slow[hint], __ATOMIC_RELAXED) != 0;
                }
            }
            if (!matched) {
                for (uint32_t i = 0; i < n && i < DSE_MAX_MODULES; i++) {
                    uint64_t b = __atomic_load_n(&g_mod_pub_base[i], __ATOMIC_RELAXED);
                    uint64_t e = __atomic_load_n(&g_mod_pub_end[i], __ATOMIC_RELAXED);
                    if (b && rip >= b && rip < e) {
                        matched = true;
                        slow = __atomic_load_n(&g_mod_pub_slow[i], __ATOMIC_RELAXED) != 0;
                        __atomic_store_n(&g_mod_last_idx, i, __ATOMIC_RELAXED);
                        break;
                    }
                }
            }
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (s1 == __atomic_load_n(&g_mod_seq, __ATOMIC_RELAXED)) {
            if (matched)
                return slow;
            break;
        }
    }
    uint64_t page = rip & ~0xFFFULL;
    if (__atomic_load_n(&g_neg_pages[dse_neg_hash(page)], __ATOMIC_ACQUIRE) == (page | 1ULL))
        return false;
    if (neg_range_contains_lockfree(page))
        return false;
    // Unscanned CPL=0 region: route once through single-lock discovery.
    return true;
}

bool dse_compat_is_stub_arm(uint64_t arm) {
    if (!arm || !dse_compat_enabled())
        return false;
    if (__builtin_expect(__atomic_load_n(&g_stub_live_count, __ATOMIC_ACQUIRE) == 0u, 1))
        return false;
    for (;;) {
        uint64_t s1 = __atomic_load_n(&g_stub_seq, __ATOMIC_ACQUIRE);
        if (s1 & 1ULL)
            continue;
        uint32_t n = __atomic_load_n(&g_stub_pub_count, __ATOMIC_RELAXED);
        bool hit = false;
        for (uint32_t i = 0; i < n && i < DSE_MAX_STUB_CACHE; i++) {
            if (__atomic_load_n(&g_stub_pub_allow[i], __ATOMIC_RELAXED) == arm ||
                __atomic_load_n(&g_stub_pub_pass[i], __ATOMIC_RELAXED) == arm) {
                hit = true;
                break;
            }
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (s1 == __atomic_load_n(&g_stub_seq, __ATOMIC_RELAXED))
            return hit;
    }
}

void dse_compat_record_stub(uint32_t part, uint32_t key, uint64_t rip,
                            uint64_t allow_arm, uint64_t pass_arm) {
    pthread_mutex_lock(&g_dse_lock);
    for (uint32_t i = 0; i < g_stub_count; i++) {
        if (g_stubs[i].valid && g_stubs[i].part == part && g_stubs[i].key == key && g_stubs[i].rip == rip) {
            if (allow_arm) g_stubs[i].allow_arm = allow_arm;
            if (pass_arm) g_stubs[i].pass_arm = pass_arm;
            publish_stubs_locked();
            pthread_mutex_unlock(&g_dse_lock);
            return;
        }
    }
    uint32_t slot;
    if (g_stub_count < DSE_MAX_STUB_CACHE) {
        slot = g_stub_count++;
    } else {
        slot = g_stub_next++ % DSE_MAX_STUB_CACHE;
    }
    g_stubs[slot].part = part;
    g_stubs[slot].key = key;
    g_stubs[slot].rip = rip;
    g_stubs[slot].allow_arm = allow_arm;
    g_stubs[slot].pass_arm = pass_arm;
    g_stubs[slot].valid = 1u;
    publish_stubs_locked();
    pthread_mutex_unlock(&g_dse_lock);
}

bool dse_compat_lookup_stub(uint32_t part, uint32_t key, uint64_t rip,
                            uint64_t *allow_arm, uint64_t *pass_arm) {
    pthread_mutex_lock(&g_dse_lock);
    for (uint32_t i = 0; i < g_stub_count; i++) {
        if (g_stubs[i].valid && g_stubs[i].part == part && g_stubs[i].key == key && g_stubs[i].rip == rip) {
            if (allow_arm) *allow_arm = g_stubs[i].allow_arm;
            if (pass_arm) *pass_arm = g_stubs[i].pass_arm;
            g_stat_stub_hits++;
            pthread_mutex_unlock(&g_dse_lock);
            return true;
        }
    }
    pthread_mutex_unlock(&g_dse_lock);
    return false;
}

void dse_compat_evict_stubs_for_rip(uint64_t rip) {
    bool evicted = false;
    pthread_mutex_lock(&g_dse_lock);
    for (uint32_t i = 0; i < g_stub_count; i++) {
        if (g_stubs[i].valid && g_stubs[i].rip == rip) {
            g_stubs[i].allow_arm = 0;
            g_stubs[i].pass_arm = 0;
            g_stubs[i].valid = 0;
            evicted = true;
        }
    }
    if (evicted)
        publish_stubs_locked();
    pthread_mutex_unlock(&g_dse_lock);
}

// ---- PE32 / PE32+ parser & multi-version scanners ----

typedef struct {
    char name[16];
    uint32_t va;
    uint32_t vsize;
    uint32_t raw;
    uint32_t rsize;
    uint32_t chars;
} PeSec;

typedef struct {
    bool is64;
    uint16_t machine;
    uint16_t num_sections;
    uint32_t timestamp;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint64_t image_base;
    uint32_t checksum_off;
    uint32_t dd_off;
    uint32_t num_dd;
    uint32_t dd[16][2]; // [va_or_fileoff, size]
    PeSec secs[32];
} PeInfo;

static bool pe_parse_headers(const uint8_t *hdr, size_t hdr_len, PeInfo *out) {
    memset(out, 0, sizeof *out);
    if (hdr_len < 0x40 || rd_u16(hdr) != DSE_PE_DOS_MAGIC)
        return false;
    uint32_t lfanew = rd_u32(hdr + 0x3C);
    if (lfanew < 0x40 || lfanew > 0x1000 || (size_t)lfanew + 24 > hdr_len)
        return false;
    if (rd_u32(hdr + lfanew) != DSE_PE_NT_SIG)
        return false;
    uint32_t coff = lfanew + 4;
    uint16_t mach = rd_u16(hdr + coff);
    if (mach != DSE_PE_MACH_AMD64 && mach != DSE_PE_MACH_I386)
        return false;
    uint16_t nsec = rd_u16(hdr + coff + 2);
    uint32_t ts = rd_u32(hdr + coff + 4);
    uint16_t optsz = rd_u16(hdr + coff + 16);
    uint32_t opt = coff + 20;
    if (nsec == 0 || nsec > 32 || (size_t)opt + optsz > hdr_len || optsz < 96)
        return false;
    uint16_t magic = rd_u16(hdr + opt);
    bool is64 = (magic == DSE_PE_OPT64_MAGIC);
    if (!is64 && magic != DSE_PE_OPT32_MAGIC)
        return false;
    uint32_t dd_base = is64 ? 112u : 96u;
    if (optsz < dd_base)
        return false;
    uint32_t num_dd = rd_u32(hdr + opt + dd_base - 4u);
    if (num_dd > 16) num_dd = 16;
    if ((size_t)opt + dd_base + (size_t)num_dd * 8 > hdr_len)
        return false;
    uint32_t size_img = rd_u32(hdr + opt + 56);
    uint32_t size_hdr = rd_u32(hdr + opt + 60);
    if (size_img < 0x1000 || size_img > DSE_MAX_SCAN_IMAGE)
        return false;
    uint32_t sec_off = opt + optsz;
    if ((size_t)sec_off + (size_t)nsec * 40 > hdr_len)
        return false;
    out->is64 = is64;
    out->machine = mach;
    out->num_sections = nsec;
    out->timestamp = ts;
    out->size_of_image = size_img;
    out->size_of_headers = size_hdr;
    out->image_base = is64 ? rd_u64(hdr + opt + 24) : (uint64_t)rd_u32(hdr + opt + 28);
    out->checksum_off = opt + 64u;
    out->dd_off = opt + dd_base;
    out->num_dd = num_dd;
    for (uint32_t i = 0; i < num_dd; i++) {
        out->dd[i][0] = rd_u32(hdr + opt + dd_base + i * 8);
        out->dd[i][1] = rd_u32(hdr + opt + dd_base + i * 8 + 4);
    }
    for (uint16_t i = 0; i < nsec; i++) {
        const uint8_t *s = hdr + sec_off + (size_t)i * 40;
        memcpy(out->secs[i].name, s, 8);
        out->secs[i].name[8] = '\0';
        out->secs[i].vsize = rd_u32(s + 8);
        out->secs[i].va = rd_u32(s + 12);
        out->secs[i].rsize = rd_u32(s + 16);
        out->secs[i].raw = rd_u32(s + 20);
        out->secs[i].chars = rd_u32(s + 36);
    }
    return true;
}

static bool pe_rva_to_off(const PeInfo *pe, size_t file_len, uint32_t rva, size_t *out_off) {
    if (rva < pe->size_of_headers && rva < file_len) {
        *out_off = rva;
        return true;
    }
    for (uint16_t i = 0; i < pe->num_sections; i++) {
        uint32_t span = pe->secs[i].vsize > pe->secs[i].rsize ? pe->secs[i].vsize : pe->secs[i].rsize;
        if (rva >= pe->secs[i].va && rva - pe->secs[i].va < span) {
            uint32_t delta = rva - pe->secs[i].va;
            if (delta < pe->secs[i].rsize && (size_t)pe->secs[i].raw + delta < file_len) {
                *out_off = (size_t)pe->secs[i].raw + delta;
                return true;
            }
            return false;
        }
    }
    return false;
}

static bool pe_rva_is_exec(const PeInfo *pe, uint32_t rva) {
    for (uint16_t i = 0; i < pe->num_sections; i++) {
        uint32_t span = pe->secs[i].vsize ? pe->secs[i].vsize : pe->secs[i].rsize;
        if (rva >= pe->secs[i].va && rva - pe->secs[i].va < span)
            return (pe->secs[i].chars & DSE_SEC_MEM_EXECUTE) != 0;
    }
    return false;
}

// Unified read abstraction for both raw file PE buffers and mapped guest virtual PE images.
typedef struct {
    bool is_mapped;
    const uint8_t *buf;
    size_t len;
    uint64_t image_base;
    DseReadFn read_va;
    void *read_opaque;
    const PeInfo *pe;
} PeAccessor;

static bool pe_acc_read(const PeAccessor *acc, uint32_t rva, void *out, size_t n) {
    if (n == 0) return true;
    if (rva >= acc->pe->size_of_image || n > acc->pe->size_of_image - rva)
        return false;
    if (acc->is_mapped)
        return acc->read_va(acc->read_opaque, acc->image_base + rva, out, n);
    size_t off = 0;
    if (!pe_rva_to_off(acc->pe, acc->len, rva, &off) || n > acc->len - off)
        return false;
    memcpy(out, acc->buf + off, n);
    return true;
}

static bool pe_acc_read_cstr(const PeAccessor *acc, uint32_t rva, char *out, size_t cap) {
    if (!cap) return false;
    size_t pos = 0;
    while (pos + 1 < cap) {
        uint8_t ch = 0;
        if (!pe_acc_read(acc, rva + (uint32_t)pos, &ch, 1))
            break;
        out[pos++] = (char)ch;
        if (ch == 0)
            return true;
    }
    out[pos] = '\0';
    return pos > 0;
}

static DseModuleKind pe_identify_module(const PeAccessor *acc) {
    const PeInfo *pe = acc->pe;
    // 1. Export directory DLL name.
    if (pe->num_dd > 0 && pe->dd[0][0] && pe->dd[0][1] >= 40) {
        uint8_t edir[40];
        if (pe_acc_read(acc, pe->dd[0][0], edir, sizeof edir)) {
            uint32_t name_rva = rd_u32(edir + 12);
            char name[128];
            if (name_rva && pe_acc_read_cstr(acc, name_rva, name, sizeof name)) {
                DseModuleKind k = classify_module_name(name);
                if (k != DSE_MOD_NONE) return k;
            }
        }
    }
    // 2. Debug directory RSDS PDB name.
    if (pe->num_dd > 6 && pe->dd[6][0] && pe->dd[6][1] >= 28) {
        uint32_t cnt = pe->dd[6][1] / 28;
        if (cnt > 16) cnt = 16;
        for (uint32_t i = 0; i < cnt; i++) {
            uint8_t ent[28];
            if (!pe_acc_read(acc, pe->dd[6][0] + i * 28, ent, sizeof ent))
                continue;
            uint32_t dtype = rd_u32(ent + 12);
            uint32_t dsz = rd_u32(ent + 16);
            uint32_t drva = rd_u32(ent + 20);
            if (dtype == 2 && dsz >= 25 && drva) {
                uint8_t rsds[24];
                if (pe_acc_read(acc, drva, rsds, sizeof rsds) && memcmp(rsds, "RSDS", 4) == 0) {
                    char pdb[160];
                    if (pe_acc_read_cstr(acc, drva + 24, pdb, sizeof pdb)) {
                        DseModuleKind k = classify_module_name(pdb);
                        if (k != DSE_MOD_NONE) return k;
                    }
                }
            }
        }
    }
    // 3. Fallback heuristic on export names for stripped CI.dll.
    if (pe->num_dd > 0 && pe->dd[0][0] && pe->dd[0][1] >= 40) {
        uint8_t edir[40];
        if (pe_acc_read(acc, pe->dd[0][0], edir, sizeof edir)) {
            uint32_t nnames = rd_u32(edir + 24);
            uint32_t anames = rd_u32(edir + 32);
            if (nnames > 0 && nnames <= 64 && anames) {
                for (uint32_t i = 0; i < nnames; i++) {
                    uint8_t nr[4];
                    char fn[64];
                    if (pe_acc_read(acc, anames + i * 4, nr, 4) &&
                        pe_acc_read_cstr(acc, rd_u32(nr), fn, sizeof fn)) {
                        if (!strcmp(fn, "CiInitialize") || !strcmp(fn, "CiCheckSignedFile"))
                            return DSE_MOD_CI;
                    }
                }
            }
        }
    }
    return DSE_MOD_OTHER;
}

static bool pe_find_export_rva(const PeAccessor *acc, const char *target, uint32_t *out_rva) {
    const PeInfo *pe = acc->pe;
    if (pe->num_dd == 0 || !pe->dd[0][0] || pe->dd[0][1] < 40)
        return false;
    uint8_t edir[40];
    if (!pe_acc_read(acc, pe->dd[0][0], edir, sizeof edir))
        return false;
    uint32_t nfuncs = rd_u32(edir + 20);
    uint32_t nnames = rd_u32(edir + 24);
    uint32_t afuncs = rd_u32(edir + 28);
    uint32_t anames = rd_u32(edir + 32);
    uint32_t aords = rd_u32(edir + 36);
    if (!nfuncs || !nnames || nnames > 16384)
        return false;
    for (uint32_t i = 0; i < nnames; i++) {
        uint8_t nr[4], ob[2], fb[4];
        char fn[96];
        if (!pe_acc_read(acc, anames + i * 4, nr, 4))
            continue;
        if (!pe_acc_read_cstr(acc, rd_u32(nr), fn, sizeof fn))
            continue;
        if (strcmp(fn, target) != 0)
            continue;
        if (!pe_acc_read(acc, aords + i * 2, ob, 2))
            return false;
        uint16_t ord = rd_u16(ob);
        if (ord >= nfuncs)
            return false;
        if (!pe_acc_read(acc, afuncs + (uint32_t)ord * 4, fb, 4))
            return false;
        uint32_t frva = rd_u32(fb);
        // Reject forwarded exports pointing inside export directory.
        if (frva >= pe->dd[0][0] && frva < pe->dd[0][0] + pe->dd[0][1])
            return false;
        *out_rva = frva;
        return true;
    }
    return false;
}

static bool pe_pdata_find_fn(const PeAccessor *acc, uint32_t rva, uint32_t *out_begin, uint32_t *out_end) {
    const PeInfo *pe = acc->pe;
    if (!pe->is64 || pe->num_dd <= 3 || !pe->dd[3][0] || pe->dd[3][1] < 12)
        return false;
    uint32_t count = pe->dd[3][1] / 12;
    if (count > 65536) count = 65536;
    uint32_t lo = 0, hi = count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        uint8_t rf[12];
        if (!pe_acc_read(acc, pe->dd[3][0] + mid * 12, rf, 12))
            return false;
        uint32_t b = rd_u32(rf);
        uint32_t e = rd_u32(rf + 4);
        if (rva < b) {
            hi = mid;
        } else if (rva >= e) {
            lo = mid + 1;
        } else {
            *out_begin = b;
            *out_end = e;
            return true;
        }
    }
    return false;
}

static void push_hook_local(DseHookEntry *dst, size_t max_dst, size_t *cnt,
                            uint64_t image_base, uint32_t image_size,
                            uint32_t rva, DseHookKind kind, DseModuleKind mod) {
    if (!rva || *cnt >= max_dst) return;
    for (size_t i = 0; i < *cnt; i++) {
        if (dst[i].rva == rva && dst[i].image_base == image_base)
            return;
    }
    DseHookEntry *h = &dst[(*cnt)++];
    h->gva = image_base + rva;
    h->image_base = image_base;
    h->image_size = image_size;
    h->rva = rva;
    h->kind = (uint32_t)kind;
    h->module = (uint32_t)mod;
}

static bool scan_buffer_for_u32(const uint8_t *buf, size_t len, uint32_t val) {
    if (len < 4) return false;
    uint8_t pat[4] = {
        (uint8_t)(val & 0xFFu), (uint8_t)((val >> 8) & 0xFFu),
        (uint8_t)((val >> 16) & 0xFFu), (uint8_t)((val >> 24) & 0xFFu),
    };
    for (size_t i = 0; i + 4 <= len; i++) {
        if (buf[i] == pat[0] && memcmp(buf + i, pat, 4) == 0)
            return true;
    }
    return false;
}

static bool scan_winload(const PeAccessor *acc, DseHookEntry *out, size_t max_out,
                         size_t *out_cnt, bool *out_incomplete) {
    const PeInfo *pe = acc->pe;
    uint32_t text_va = 0, text_sz = 0;
    for (uint16_t i = 0; i < pe->num_sections; i++) {
        if ((pe->secs[i].chars & DSE_SEC_MEM_EXECUTE) && strcmp(pe->secs[i].name, ".text") == 0) {
            text_va = pe->secs[i].va;
            text_sz = pe->secs[i].vsize ? pe->secs[i].vsize : pe->secs[i].rsize;
            break;
        }
    }
    if (!text_va || text_sz < 64)
        return false;
    if (text_sz > (8U << 20))
        text_sz = (8U << 20);
    uint8_t *text = malloc(text_sz);
    if (!text) return false;

    // Read .text chunk by chunk (tolerate individual unmapped pages in guest boot transitions).
    uint32_t mapped_pages = 0;
    for (uint32_t off = 0; off < text_sz; off += 4096) {
        size_t chunk = text_sz - off < 4096 ? text_sz - off : 4096;
        if (pe_acc_read(acc, text_va + off, text + off, chunk)) {
            mapped_pages++;
        } else {
            memset(text + off, 0xCC, chunk);
            if (out_incomplete) *out_incomplete = true;
        }
    }
    if (mapped_pages == 0) {
        free(text);
        return false;
    }

    uint32_t filter_rva = 0;
    // Pattern 1: ImgpFilterValidationFailure(FileName, Status=EDX, Flags=R8D) checks both
    // STATUS_INVALID_IMAGE_HASH (0xC0000428) and STATUS_IMAGE_CERT_EXPIRED (0xC0000605) on EDX.
    // Run exact EDX pass before any EAX fallback to avoid false hits in unrelated helpers.
    for (int pass = 0; pass < 2 && !filter_rva; pass++) {
        for (uint32_t i = 0; i + 24 < text_sz; i++) {
            bool hit_edx = (pass == 0 && text[i] == 0x81 && text[i + 1] == 0xFA &&
                            rd_u32(text + i + 2) == DSE_STATUS_IMAGE_HASH_INVALID);
            bool hit_eax = (pass == 1 && text[i] == 0x3D &&
                            rd_u32(text + i + 1) == DSE_STATUS_IMAGE_HASH_INVALID);
            if (!hit_edx && !hit_eax)
                continue;
            size_t step = hit_edx ? 6 : 5;
            if (text[i + step] != 0x74 && text[i + step] != 0x75 &&
                !(text[i + step] == 0x0F && (text[i + step + 1] == 0x84 || text[i + step + 1] == 0x85)))
                continue;
            for (size_t j = step + 2; j <= step + 12 && i + j + 6 <= text_sz; j++) {
                bool hit2 = (hit_edx && text[i + j] == 0x81 && text[i + j + 1] == 0xFA &&
                             rd_u32(text + i + j + 2) == DSE_STATUS_IMAGE_CERT_EXPIRED) ||
                            (hit_eax && text[i + j] == 0x3D &&
                             rd_u32(text + i + j + 1) == DSE_STATUS_IMAGE_CERT_EXPIRED);
                if (!hit2) continue;
                uint32_t b = 0, e = 0;
                if (pe_pdata_find_fn(acc, text_va + i, &b, &e) && (e - b) >= 0x40 && (e - b) <= 0x200) {
                    filter_rva = b;
                    break;
                }
                // Prologue fallback for PE32/BIOS winload.exe or stripped .pdata.
                for (uint32_t k = 1; k <= 64 && k <= i; k++) {
                    uint32_t p = i - k;
                    if ((text[p] == 0x48 && text[p + 1] == 0x8B && text[p + 2] == 0xC4) ||
                        (text[p] == 0x48 && text[p + 1] == 0x89 && text[p + 2] == 0x5C && text[p + 3] == 0x24) ||
                        (!pe->is64 && text[p] == 0x8B && text[p + 1] == 0xFF && text[p + 2] == 0x55 && text[p + 3] == 0x8B)) {
                        filter_rva = text_va + p;
                        break;
                    }
                }
                if (filter_rva) break;
            }
            if (filter_rva) break;
        }
    }

    if (filter_rva) {
        push_hook_local(out, max_out, out_cnt, acc->image_base, pe->size_of_image,
                        filter_rva, DSE_HOOK_WINLOAD_FILTER_FAILURE, DSE_MOD_WINLOAD);
    }

    // Pattern 2: ImgpValidateImageHash via callers of ImgpFilterValidationFailure.
    uint32_t validate_rva = 0;
    if (filter_rva) {
        for (uint32_t i = 0; i + 5 <= text_sz && !validate_rva; i++) {
            if (text[i] != 0xE8) continue;
            int32_t rel = rd_i32(text + i + 1);
            uint32_t tgt = (uint32_t)((int64_t)(text_va + i + 5) + rel);
            if (tgt != filter_rva) continue;
            // Walk backward up to 128 bytes in caller for the preceding call to ImgpValidateImageHash.
            uint32_t back_lim = i > 128 ? 128 : i;
            for (uint32_t back = 5; back <= back_lim; back++) {
                uint32_t cp = i - back;
                if (text[cp] != 0xE8) continue;
                int32_t crel = rd_i32(text + cp + 1);
                uint32_t ctgt = (uint32_t)((int64_t)(text_va + cp + 5) + crel);
                if (ctgt == filter_rva || ctgt < text_va || ctgt >= text_va + text_sz)
                    continue;
                uint32_t b = 0, e = 0;
                if (pe_pdata_find_fn(acc, ctgt, &b, &e) && b == ctgt &&
                    (e - b) >= 0x400 && (e - b) <= 0x2000) {
                    uint32_t boff = b - text_va;
                    uint32_t blen = e - b;
                    if (boff + blen <= text_sz && scan_buffer_for_u32(text + boff, blen, DSE_STATUS_IMAGE_HASH_INVALID)) {
                        validate_rva = ctgt;
                        break;
                    }
                }
            }
        }
    }

    // Fallback for builds where ImgpFilterValidationFailure wasn't located or caller layout differs.
    if (!validate_rva && pe->is64) {
        static const uint8_t pat_val[] = {
            0x48, 0x8B, 0xC4, 0x4C, 0x89, 0x48, 0x20,
            0x44, 0x89, 0x40, 0x18, 0x48, 0x89, 0x50, 0x10,
            0x48, 0x89, 0x48, 0x08,
        };
        for (uint32_t i = 0; i + sizeof pat_val <= text_sz; i++) {
            if (text[i] == pat_val[0] && memcmp(text + i, pat_val, sizeof pat_val) == 0) {
                uint32_t b = 0, e = 0;
                if (pe_pdata_find_fn(acc, text_va + i, &b, &e) && b == text_va + i &&
                    (e - b) >= 0x400 && (e - b) <= 0x2000 &&
                    (b - text_va) + (e - b) <= text_sz &&
                    scan_buffer_for_u32(text + (b - text_va), e - b, DSE_STATUS_IMAGE_HASH_INVALID)) {
                    validate_rva = b;
                    break;
                }
            }
        }
    }

    if (validate_rva) {
        push_hook_local(out, max_out, out_cnt, acc->image_base, pe->size_of_image,
                        validate_rva, DSE_HOOK_WINLOAD_VALIDATE_IMAGE_HASH, DSE_MOD_WINLOAD);
    }

    free(text);
    return filter_rva != 0 || validate_rva != 0;
}

static size_t read_va_prefix(const PeAccessor *acc, uint32_t rva, uint8_t *dst,
                             size_t max_len, size_t chunk_sz, bool *out_truncated) {
    size_t got = 0;
    bool trunc = false;
    while (got < max_len) {
        size_t take = max_len - got < chunk_sz ? max_len - got : chunk_sz;
        if (!pe_acc_read(acc, rva + (uint32_t)got, dst + got, take)) {
            trunc = true;
            break;
        }
        got += take;
    }
    if (out_truncated) *out_truncated = trunc;
    return got;
}

static bool scan_ci_init_callbacks(const PeAccessor *acc, uint32_t ci_init_rva,
                                   uint32_t *out_hdr_rva, uint32_t *out_data_rva,
                                   bool *out_incomplete) {
    *out_hdr_rva = 0;
    *out_data_rva = 0;
    uint8_t stub[0x60];
    bool stub_trunc = false;
    size_t stub_len = read_va_prefix(acc, ci_init_rva, stub, sizeof stub, 16, &stub_trunc);
    if (stub_len < 5) {
        if (out_incomplete) *out_incomplete = true;
        return false;
    }
    // Check CiInitialize itself and any direct E8 callees within its first stub_len bytes (e.g. CipInitialize).
    uint32_t cands[8];
    size_t ncands = 0;
    cands[ncands++] = ci_init_rva;
    for (size_t i = 0; i + 5 <= stub_len && ncands < 8; i++) {
        if (stub[i] != 0xE8) continue;
        int32_t rel = rd_i32(stub + i + 1);
        int64_t tgt = (int64_t)(ci_init_rva + i + 5) + rel;
        if (tgt > 0 && (uint64_t)tgt < acc->pe->size_of_image && pe_rva_is_exec(acc->pe, (uint32_t)tgt))
            cands[ncands++] = (uint32_t)tgt;
    }
    bool any_trunc = stub_trunc;
    for (size_t c = 0; c < ncands; c++) {
        uint8_t body[0x600];
        bool body_trunc = false;
        size_t body_len = read_va_prefix(acc, cands[c], body, sizeof body, 64, &body_trunc);
        if (body_len < 14) {
            any_trunc = true;
            continue;
        }
        if (body_trunc)
            any_trunc = true;
        uint32_t h_rva = 0, d_rva = 0;
        for (size_t i = 0; i + 14 <= body_len; i++) {
            // Match `lea rax/rcx/rdx/..., [rip+disp32]` (48/4C 8D ModRM where mod=00, rm=101).
            if (body[i] != 0x48 && body[i] != 0x4C)
                continue;
            if (body[i + 1] != 0x8D)
                continue;
            uint8_t modrm = body[i + 2];
            if ((modrm & 0xC7u) != 0x05u)
                continue;
            uint8_t src_reg = ((body[i] & 0x04u) ? 8u : 0u) | ((modrm >> 3) & 7u);
            int32_t disp = rd_i32(body + i + 3);
            int64_t fn = (int64_t)(cands[c] + i + 7) + disp;
            if (fn <= 0 || (uint64_t)fn >= acc->pe->size_of_image || !pe_rva_is_exec(acc->pe, (uint32_t)fn))
                continue;
            // Followed immediately by `mov [base + disp8], src_reg` (48/49 89 ModRM disp8).
            size_t j = i + 7;
            if ((body[j] == 0x48 || body[j] == 0x49) && body[j + 1] == 0x89) {
                uint8_t m2 = body[j + 2];
                uint8_t m2_mod = m2 >> 6;
                uint8_t m2_reg = ((body[j] & 0x04u) ? 8u : 0u) | ((m2 >> 3) & 7u);
                uint8_t m2_rm = m2 & 7u;
                if (m2_reg == src_reg && m2_rm != 4 && m2_rm != 5 && m2_mod == 1) {
                    uint8_t off = body[j + 3];
                    if (off == 0x20u) h_rva = (uint32_t)fn;
                    else if (off == 0x28u) d_rva = (uint32_t)fn;
                }
            }
        }
        if (h_rva && d_rva) {
            *out_hdr_rva = h_rva;
            *out_data_rva = d_rva;
            return true;
        }
    }
    if (any_trunc && out_incomplete)
        *out_incomplete = true;
    return false;
}

static uint32_t scan_ci_lazy_init_list_rva(const PeAccessor *acc, uint32_t ci_hdr_rva) {
    if (!ci_hdr_rva || !acc || !acc->pe)
        return 0;
    uint8_t hbuf[0x200];
    bool trunc = false;
    size_t hlen = read_va_prefix(acc, ci_hdr_rva, hbuf, sizeof hbuf, 64, &trunc);
    if (hlen < 5)
        return 0;
    uint8_t tbuf[0x400];
    for (size_t i = 0; i + 5 <= hlen; i++) {
        if (hbuf[i] != 0xE8)
            continue;
        int32_t rel = rd_i32(hbuf + i + 1);
        int64_t tgt = (int64_t)(ci_hdr_rva + i + 5) + rel;
        if (tgt <= 0 || (uint64_t)tgt >= acc->pe->size_of_image || !pe_rva_is_exec(acc->pe, (uint32_t)tgt))
            continue;
        size_t tlen = read_va_prefix(acc, (uint32_t)tgt, tbuf, sizeof tbuf, 64, &trunc);
        for (size_t j = 0; j + 21 <= tlen; j++) {
            // Match InitializeListHead(&g_list): lea rax, [rip+d1]; ...; mov [rip+d2], rax; mov [rip+d3], rax
            if (tbuf[j] != 0x48 || tbuf[j + 1] != 0x8D || tbuf[j + 2] != 0x05)
                continue;
            int32_t d1 = rd_i32(tbuf + j + 3);
            int64_t list_rva = tgt + (int64_t)j + 7 + d1;
            if (list_rva <= 0 || (uint64_t)list_rva + 8 > acc->pe->size_of_image ||
                pe_rva_is_exec(acc->pe, (uint32_t)list_rva))
                continue;
            bool saw_f = false, saw_b = false;
            size_t lim = j + 35 < tlen ? j + 35 : tlen;
            for (size_t k = j + 7; k + 7 <= lim; k++) {
                if (tbuf[k] != 0x48 || tbuf[k + 1] != 0x89 || tbuf[k + 2] != 0x05)
                    continue;
                int32_t d2 = rd_i32(tbuf + k + 3);
                int64_t wr = tgt + (int64_t)k + 7 + d2;
                if (wr == list_rva) saw_f = true;
                else if (wr == list_rva + 8) saw_b = true;
            }
            if (saw_f && saw_b)
                return (uint32_t)list_rva;
        }
    }
    return 0;
}

bool dse_compat_ci_ready_for_stub(uint64_t ci_base, uint64_t ci_hdr_rva,
                                  DseReadFn read_va, void *read_opaque) {
    if (!ci_base || !read_va)
        return false;
    uint32_t ready_rva = 0;
    uint64_t gen = 0;
    uint32_t scan_tries = 0;
    pthread_mutex_lock(&g_dse_lock);
    gen = g_runtime_gen;
    if (g_ci_ready_base != ci_base) {
        g_ci_ready_base = ci_base;
        g_ci_ready_rva = 0;
        g_ci_ready_hits = 0;
        g_ci_ready_scan_tries = 0;
    }
    ready_rva = g_ci_ready_rva;
    scan_tries = g_ci_ready_scan_tries;
    pthread_mutex_unlock(&g_dse_lock);

    if (!ready_rva && ci_hdr_rva && scan_tries < DSE_MAX_CI_CB_ATTEMPTS) {
        uint8_t hdr[4096];
        PeInfo pe;
        uint32_t found_rva = 0;
        if (read_va(read_opaque, ci_base, hdr, sizeof hdr) && pe_parse_headers(hdr, sizeof hdr, &pe)) {
            PeAccessor acc = {
                .is_mapped = true,
                .image_base = ci_base,
                .read_va = read_va,
                .read_opaque = read_opaque,
                .pe = &pe,
            };
            found_rva = scan_ci_lazy_init_list_rva(&acc, (uint32_t)ci_hdr_rva);
        }
        pthread_mutex_lock(&g_dse_lock);
        if (gen == g_runtime_gen && g_ci_ready_base == ci_base) {
            if (found_rva) {
                g_ci_ready_rva = found_rva;
                ready_rva = found_rva;
            } else {
                g_ci_ready_scan_tries++;
            }
            scan_tries = g_ci_ready_scan_tries;
        }
        pthread_mutex_unlock(&g_dse_lock);
    }

    if (ready_rva) {
        uint8_t flink_raw[8];
        if (!read_va(read_opaque, ci_base + (uint64_t)ready_rva, flink_raw, sizeof flink_raw))
            return false;
        if (rd_u64(flink_raw) == 0ULL)
            return false;
        pthread_mutex_lock(&g_dse_lock);
        bool ok = false;
        if (gen == g_runtime_gen && g_ci_ready_base == ci_base) {
            // Let at least 2 calls pass through once Flink != 0 so an in-flight SMP call #1
            // completes the rest of CI.dll's lazy initializer (ERESOURCE/pushlock release).
            if (g_ci_ready_hits < 2u)
                g_ci_ready_hits++;
            ok = (g_ci_ready_hits >= 2u);
        }
        pthread_mutex_unlock(&g_dse_lock);
        return ok;
    }

    // Fallback when a different CI.dll build lacks the InitializeListHead pattern:
    // pass through the first 2 calls so one-time lazy init still completes.
    if (scan_tries >= DSE_MAX_CI_CB_ATTEMPTS) {
        pthread_mutex_lock(&g_dse_lock);
        bool ok = false;
        if (gen == g_runtime_gen && g_ci_ready_base == ci_base) {
            if (g_ci_ready_hits < 2u)
                g_ci_ready_hits++;
            ok = (g_ci_ready_hits >= 2u);
        }
        pthread_mutex_unlock(&g_dse_lock);
        return ok;
    }
    return false;
}

// Version-independent scanner for CI.dll's internal known-root SPKI table lookup
// (Win11 26H2/25H2: RVA 0xdb318 scanning 19 x 0x28-byte entries at 0xfa140).
// Returns the function RVA and selects a preferred root entry RVA (flags == 0x20, fallback 0x40/0x02)
// so DSE_MODE_WHITELIST lets CI.dll finish its own Authenticode PE hash + RSA-SHA256 verification
// while trusting only SPKIs explicitly present in g_spki_hashes[].
static bool scan_ci_root_table(const PeAccessor *acc, uint32_t *out_fn_rva,
                               uint32_t *out_entry_rva, uint32_t *out_verify_sig_rva,
                               bool *out_incomplete) {
    *out_fn_rva = 0;
    *out_entry_rva = 0;
    *out_verify_sig_rva = 0;
    static const uint8_t pat_loop[] = {
        0x8B, 0x06,                         // mov eax, [rsi]
        0x48, 0x8D, 0x3C, 0x9B,             // lea rdi, [rbx + rbx*4]
        0x41, 0x3B, 0x44, 0xFE, 0x10,       // cmp [r14 + rdi*8 + 0x10], eax
    };
    const PeInfo *pe = acc->pe;
    uint64_t ptr_base = acc->is_mapped ? acc->image_base : pe->image_base;
    for (uint16_t s = 0; s < pe->num_sections; s++) {
        if ((pe->secs[s].chars & DSE_SEC_MEM_EXECUTE) == 0)
            continue;
        uint32_t sec_va = pe->secs[s].va;
        uint32_t sec_sz = pe->secs[s].vsize ? pe->secs[s].vsize : pe->secs[s].rsize;
        if (sec_sz < 64) continue;
        if (sec_sz > (4U << 20)) sec_sz = (4U << 20);
        uint8_t *buf = malloc(sec_sz);
        if (!buf) continue;
        uint32_t mapped = 0;
        for (uint32_t off = 0; off < sec_sz; off += 4096) {
            size_t chunk = sec_sz - off < 4096 ? sec_sz - off : 4096;
            if (pe_acc_read(acc, sec_va + off, buf + off, chunk)) {
                mapped++;
            } else {
                memset(buf + off, 0xCC, chunk);
                if (out_incomplete) *out_incomplete = true;
            }
        }
        if (mapped == 0) {
            free(buf);
            continue;
        }
        for (uint32_t i = 0; i + sizeof pat_loop <= sec_sz; i++) {
            if (buf[i] != pat_loop[0] || memcmp(buf + i, pat_loop, sizeof pat_loop) != 0)
                continue;
            uint32_t hit_rva = sec_va + i;
            uint32_t fn_b = 0, fn_e = 0;
            if (!pe_pdata_find_fn(acc, hit_rva, &fn_b, &fn_e) ||
                (fn_e - fn_b) < 0x40u || (fn_e - fn_b) > 0x120u)
                continue;
            uint32_t win_start = i > 32u ? i - 32u : 0u;
            uint32_t table_rva = 0, count = 0;
            for (uint32_t j = i; j >= win_start + 7u; j--) {
                uint32_t p = j - 7u;
                if (buf[p] == 0x4C && buf[p + 1] == 0x8D && buf[p + 2] == 0x35) {
                    int64_t t = (int64_t)(sec_va + p + 7u) + rd_i32(buf + p + 3u);
                    if (t > 0 && (uint64_t)t < pe->size_of_image)
                        table_rva = (uint32_t)t;
                    break;
                }
            }
            for (uint32_t j = i; j >= win_start + 3u; j--) {
                uint32_t p = j - 3u;
                if (buf[p] == 0x83 && buf[p + 1] == 0xFB) {
                    count = buf[p + 2];
                    break;
                }
            }
            if (!table_rva || count == 0 || count > 64u ||
                (uint64_t)table_rva + (uint64_t)count * 0x28ULL > pe->size_of_image)
                continue;
            uint32_t pick_20 = 0, pick_40 = 0, pick_02 = 0;
            for (uint32_t k = 0; k < count; k++) {
                uint32_t ent_rva = table_rva + k * 0x28u;
                uint8_t ent[0x28];
                if (!pe_acc_read(acc, ent_rva, ent, sizeof ent))
                    continue;
                uint32_t cb = rd_u32(ent + 0x10);
                uint64_t pb = rd_u64(ent + 0x18);
                uint32_t flags = rd_u32(ent + 0x20);
                if (cb < 32u || cb > 1024u || (flags & 0xFFFF0000u) != 0)
                    continue;
                if (pb < ptr_base || pb - ptr_base >= pe->size_of_image ||
                    cb > pe->size_of_image - (pb - ptr_base))
                    continue;
                uint8_t tag = 0;
                if (!pe_acc_read(acc, (uint32_t)(pb - ptr_base), &tag, 1) || tag != 0x30u)
                    continue;
                if (flags == 0x20u && !pick_20) pick_20 = ent_rva;
                else if (flags == 0x40u && !pick_40) pick_40 = ent_rva;
                else if (flags == 0x02u && !pick_02) pick_02 = ent_rva;
            }
            uint32_t chosen = pick_20 ? pick_20 : (pick_40 ? pick_40 : pick_02);
            if (!chosen)
                continue;
            // Locate MinCryptVerifySignature (0x93748) via the caller of lookup_root (0x92930):
            // right before the call, `mov [rsp+0x20], r15` (4C 89 7C 24 20) passes pRootPubKeyBlob.
            uint32_t verify_sig_rva = 0;
            for (uint32_t ci = 0; ci + 5 <= sec_sz && !verify_sig_rva; ci++) {
                if (buf[ci] != 0xE8) continue;
                int64_t ct = (int64_t)(sec_va + ci + 5u) + rd_i32(buf + ci + 1u);
                if (ct != (int64_t)fn_b) continue;
                uint32_t cb_b = 0, cb_e = 0;
                if (!pe_pdata_find_fn(acc, sec_va + ci, &cb_b, &cb_e) ||
                    cb_b < sec_va || cb_e > sec_va + sec_sz || (cb_e - cb_b) < 0x100u)
                    continue;
                uint32_t f_off = cb_b - sec_va;
                uint32_t f_len = cb_e - cb_b;
                for (uint32_t j = 0; j + 5 <= f_len && !verify_sig_rva; j++) {
                    if (buf[f_off + j] == 0x4C && buf[f_off + j + 1] == 0x89 &&
                        buf[f_off + j + 2] == 0x7C && buf[f_off + j + 3] == 0x24 &&
                        buf[f_off + j + 4] == 0x20) {
                        uint32_t lim = j + 48u < f_len ? j + 48u : f_len;
                        for (uint32_t k = j + 5u; k + 5u <= lim; k++) {
                            if (buf[f_off + k] != 0xE8) continue;
                            int64_t vt = (int64_t)(cb_b + k + 5u) + rd_i32(buf + f_off + k + 1u);
                            if (vt > 0 && (uint64_t)vt < pe->size_of_image && pe_rva_is_exec(pe, (uint32_t)vt)) {
                                verify_sig_rva = (uint32_t)vt;
                                break;
                            }
                        }
                    }
                }
            }
            if (verify_sig_rva) {
                *out_fn_rva = fn_b;
                *out_entry_rva = chosen;
                *out_verify_sig_rva = verify_sig_rva;
                free(buf);
                return true;
            }
        }
        free(buf);
    }
    return false;
}

static bool scan_ci(const PeAccessor *acc, DseHookEntry *out, size_t max_out,
                    size_t *out_cnt, uint32_t *out_root_entry_rva, bool *out_incomplete) {
    if (out_root_entry_rva) *out_root_entry_rva = 0;
    uint32_t ci_init = 0, ci_check = 0, ci_cat = 0;
    bool got_init = pe_find_export_rva(acc, "CiInitialize", &ci_init);
    bool got_check = pe_find_export_rva(acc, "CiCheckSignedFile", &ci_check);
    bool got_cat = pe_find_export_rva(acc, "CiVerifyHashInCatalog", &ci_cat);
    if (!got_init && !got_check && !got_cat) {
        if (out_incomplete) *out_incomplete = true;
        return false;
    }
    if (got_init) {
        push_hook_local(out, max_out, out_cnt, acc->image_base, acc->pe->size_of_image,
                        ci_init, DSE_HOOK_CI_INITIALIZE, DSE_MOD_CI);
        uint32_t hdr_rva = 0, data_rva = 0;
        if (scan_ci_init_callbacks(acc, ci_init, &hdr_rva, &data_rva, out_incomplete)) {
            push_hook_local(out, max_out, out_cnt, acc->image_base, acc->pe->size_of_image,
                            hdr_rva, DSE_HOOK_CI_VALIDATE_IMAGE_HEADER, DSE_MOD_CI);
            push_hook_local(out, max_out, out_cnt, acc->image_base, acc->pe->size_of_image,
                            data_rva, DSE_HOOK_CI_VALIDATE_IMAGE_DATA, DSE_MOD_CI);
        }
    }
    if (got_check) {
        push_hook_local(out, max_out, out_cnt, acc->image_base, acc->pe->size_of_image,
                        ci_check, DSE_HOOK_CI_CHECK_SIGNED_FILE, DSE_MOD_CI);
    }
    if (got_cat) {
        push_hook_local(out, max_out, out_cnt, acc->image_base, acc->pe->size_of_image,
                        ci_cat, DSE_HOOK_CI_VERIFY_HASH_IN_CATALOG, DSE_MOD_CI);
    }
    uint32_t root_fn_rva = 0, root_entry_rva = 0, verify_sig_rva = 0;
    bool root_incomplete = false;
    if (scan_ci_root_table(acc, &root_fn_rva, &root_entry_rva, &verify_sig_rva, &root_incomplete)) {
        push_hook_local(out, max_out, out_cnt, acc->image_base, acc->pe->size_of_image,
                        root_fn_rva, DSE_HOOK_CI_LOOKUP_ROOT, DSE_MOD_CI);
        push_hook_local(out, max_out, out_cnt, acc->image_base, acc->pe->size_of_image,
                        verify_sig_rva, DSE_HOOK_CI_VERIFY_SIG, DSE_MOD_CI);
        if (out_root_entry_rva) *out_root_entry_rva = root_entry_rva;
    } else if (root_incomplete && out_incomplete) {
        *out_incomplete = true;
    }
    return *out_cnt > 0;
}

bool dse_compat_scan_pe_buffer(const uint8_t *pe_buf, size_t pe_len, uint64_t image_base,
                               DseModuleKind *out_kind, DseHookEntry *out_hooks,
                               size_t max_hooks, size_t *out_count) {
    if (out_kind) *out_kind = DSE_MOD_NONE;
    if (out_count) *out_count = 0;
    if (!pe_buf || pe_len < 0x100) return false;
    PeInfo pe;
    if (!pe_parse_headers(pe_buf, pe_len < 4096 ? pe_len : 4096, &pe))
        return false;
    PeAccessor acc = {
        .is_mapped = false,
        .buf = pe_buf,
        .len = pe_len,
        .image_base = image_base,
        .pe = &pe,
    };
    DseModuleKind kind = pe_identify_module(&acc);
    if (out_kind) *out_kind = kind;
    size_t cnt = 0;
    bool incomplete = false;
    uint32_t root_entry_rva = 0;
    if (kind == DSE_MOD_WINLOAD)
        scan_winload(&acc, out_hooks, max_hooks, &cnt, &incomplete);
    else if (kind == DSE_MOD_CI)
        scan_ci(&acc, out_hooks, max_hooks, &cnt, &root_entry_rva, &incomplete);
    if (out_count) *out_count = cnt;
    return kind != DSE_MOD_NONE;
}

static size_t register_hooks_locked(const DseHookEntry *hooks, size_t n,
                                    uint64_t *new_gvas, size_t max_new) {
    size_t added = 0;
    for (size_t i = 0; i < n; i++) {
        uint32_t hc = g_hook_count;
        bool exists = false;
        for (uint32_t j = 0; j < hc; j++) {
            if (g_hooks[j].gva == hooks[i].gva) {
                exists = true;
                break;
            }
        }
        if (exists || hc >= DSE_MAX_HOOKS)
            continue;
        g_hooks[hc] = hooks[i];
        g_hook_count = hc + 1U;
        g_stat_hooks_registered++;
        if (new_gvas && added < max_new)
            new_gvas[added++] = hooks[i].gva;
    }
    if (added > 0)
        publish_hooks_locked();
    return added;
}

static bool is_pinned_module_kind(uint32_t kind) {
    return kind == DSE_MOD_WINLOAD || kind == DSE_MOD_CI || kind == DSE_MOD_NTOSKRNL;
}

static bool ci_callbacks_registered_locked(uint64_t base) {
    if (!base) return false;
    bool got_hdr = false, got_data = false;
    for (uint32_t i = 0; i < g_hook_count; i++) {
        if (g_hooks[i].image_base != base)
            continue;
        if (g_hooks[i].kind == DSE_HOOK_CI_VALIDATE_IMAGE_HEADER) got_hdr = true;
        else if (g_hooks[i].kind == DSE_HOOK_CI_VALIDATE_IMAGE_DATA) got_data = true;
    }
    return got_hdr && got_data;
}

void dse_compat_note_ci_callbacks(uint64_t ci_base, uint64_t se_ci_callbacks_gva,
                                  DseReadFn read_va, void *read_opaque,
                                  uint64_t *new_gvas, size_t max_new, size_t *out_new_count) {
    if (out_new_count) *out_new_count = 0;
    if (!se_ci_callbacks_gva || !read_va) return;
    pthread_mutex_lock(&g_dse_lock);
    uint64_t gen = g_runtime_gen;
    if (ci_base) g_ci_base = ci_base;
    uint64_t base = g_ci_base;
    if (ci_callbacks_registered_locked(base)) {
        g_se_ci_callbacks_gva = 0ULL;
        g_se_ci_cb_attempts = 0;
        for (uint32_t i = 0; i < g_module_count; i++) {
            if (g_modules[i].valid && g_modules[i].kind == DSE_MOD_CI && g_modules[i].base == base)
                g_modules[i].pending_retry = 0u;
        }
        publish_mods_locked();
        pthread_mutex_unlock(&g_dse_lock);
        return;
    }
    if (g_se_ci_callbacks_gva != se_ci_callbacks_gva) {
        g_se_ci_callbacks_gva = se_ci_callbacks_gva;
        g_se_ci_cb_attempts = 0;
        publish_mods_locked();
    }
    uint32_t mod_sz = 0;
    for (uint32_t i = 0; i < g_module_count; i++) {
        if (g_modules[i].valid && g_modules[i].kind == DSE_MOD_CI && g_modules[i].base == base) {
            mod_sz = g_modules[i].size;
            break;
        }
    }
    pthread_mutex_unlock(&g_dse_lock);
    if (!base || !mod_sz) return;

    uint8_t cb_buf[0x30];
    bool parsed_ok = false;
    DseHookEntry found[2];
    size_t nf = 0;
    if (read_va(read_opaque, se_ci_callbacks_gva, cb_buf, sizeof cb_buf)) {
        uint32_t sz_field = rd_u32(cb_buf);
        if (sz_field >= 0x30 && sz_field <= 0x400) {
            uint64_t fn_hdr = rd_u64(cb_buf + 0x20);
            uint64_t fn_data = rd_u64(cb_buf + 0x28);
            if (fn_hdr >= base && fn_hdr < base + mod_sz)
                push_hook_local(found, 2, &nf, base, mod_sz, (uint32_t)(fn_hdr - base),
                                DSE_HOOK_CI_VALIDATE_IMAGE_HEADER, DSE_MOD_CI);
            if (fn_data >= base && fn_data < base + mod_sz)
                push_hook_local(found, 2, &nf, base, mod_sz, (uint32_t)(fn_data - base),
                                DSE_HOOK_CI_VALIDATE_IMAGE_DATA, DSE_MOD_CI);
            if (nf > 0)
                parsed_ok = true;
        }
    }

    pthread_mutex_lock(&g_dse_lock);
    if (gen != g_runtime_gen || g_se_ci_callbacks_gva != se_ci_callbacks_gva) {
        pthread_mutex_unlock(&g_dse_lock);
        return;
    }
    if (!parsed_ok) {
        if (++g_se_ci_cb_attempts >= DSE_MAX_CI_CB_ATTEMPTS) {
            g_se_ci_callbacks_gva = 0ULL;
            g_se_ci_cb_attempts = 0;
            publish_mods_locked();
        }
        pthread_mutex_unlock(&g_dse_lock);
        return;
    }
    size_t added = register_hooks_locked(found, nf, new_gvas, max_new);
    // Clear unconditionally once parsed (even if added == 0 because hooks were already registered)
    // so dse_compat_needs_slow_path() never traps every ci.dll block in a slow-path livelock.
    g_se_ci_callbacks_gva = 0ULL;
    g_se_ci_cb_attempts = 0;
    if (ci_callbacks_registered_locked(base)) {
        for (uint32_t i = 0; i < g_module_count; i++) {
            if (g_modules[i].valid && g_modules[i].kind == DSE_MOD_CI && g_modules[i].base == base)
                g_modules[i].pending_retry = 0u;
        }
    }
    publish_mods_locked();
    pthread_mutex_unlock(&g_dse_lock);
    if (out_new_count) *out_new_count = added;
}

bool dse_compat_discover_at_va(int cpl, uint64_t va, DseReadFn read_va, void *read_opaque,
                               uint64_t *new_gvas, size_t max_new, size_t *out_new_count) {
    if (out_new_count) *out_new_count = 0;
    if (!dse_compat_enabled() || cpl != 0 || !read_va)
        return false;

    // Check pending dynamic SeCiCallbacks and module cache atomically under g_dse_lock.
    uint64_t pending_cb = 0;
    uint64_t retry_base = 0;
    uint64_t gen = 0;
    bool poll_cb = false;
    pthread_mutex_lock(&g_dse_lock);
    gen = g_runtime_gen;
    if (g_se_ci_callbacks_gva) {
        if (ci_callbacks_registered_locked(g_ci_base)) {
            g_se_ci_callbacks_gva = 0ULL;
            g_se_ci_cb_attempts = 0;
            publish_mods_locked();
        } else if ((++g_se_ci_cb_poll_ctr % DSE_RETRY_STRIDE) == 1U) {
            pending_cb = g_se_ci_callbacks_gva;
            poll_cb = true;
        }
    }
    pthread_mutex_unlock(&g_dse_lock);

    if (poll_cb && pending_cb) {
        size_t added = 0;
        dse_compat_note_ci_callbacks(0, pending_cb, read_va, read_opaque, new_gvas, max_new, &added);
        if (added > 0) {
            if (out_new_count) *out_new_count = added;
            return true;
        }
    }

    pthread_mutex_lock(&g_dse_lock);
    gen = g_runtime_gen;
    for (uint32_t i = 0; i < g_module_count; i++) {
        DseModuleRec *m = &g_modules[i];
        if (!m->valid) continue;
        if (va >= m->base && va < m->base + (uint64_t)m->size) {
            if (!m->pending_retry) {
                pthread_mutex_unlock(&g_dse_lock);
                return false;
            }
            if (m->retry_ctr >= DSE_MAX_MOD_RETRIES) {
                m->pending_retry = 0u;
                publish_mods_locked();
                pthread_mutex_unlock(&g_dse_lock);
                return false;
            }
            if ((++m->retry_ctr % DSE_RETRY_STRIDE) != 1U) {
                pthread_mutex_unlock(&g_dse_lock);
                return false;
            }
            retry_base = m->base;
            break;
        }
    }
    pthread_mutex_unlock(&g_dse_lock);

    uint64_t mod_base = retry_base;
    uint8_t hdr[4096];
    PeInfo pe;
    bool have_pe = false;

    uint64_t walk_lo = va & ~0xFFFULL;
    bool walk_valid = false;
    bool cache_neg_page = false;
    if (mod_base) {
        if (read_va(read_opaque, mod_base, hdr, sizeof hdr) && pe_parse_headers(hdr, sizeof hdr, &pe))
            have_pe = true;
    } else {
        uint64_t page = va & ~0xFFFULL;
        walk_lo = page;
        bool stopped_unmapped = false;
        uint32_t last_step = 0;
        for (uint32_t step = 0; step < DSE_MAX_WALK_PAGES; step++) {
            uint64_t cand = page - (uint64_t)step * 4096ULL;
            if (cand > page) break; // wrapped
            uint8_t sig[2];
            if (!read_va(read_opaque, cand, sig, 2)) {
                stopped_unmapped = true;
                last_step = step;
                break; // stop cleanly at unmapped boundary
            }
            walk_lo = cand;
            last_step = step;
            if (sig[0] != 'M' || sig[1] != 'Z')
                continue;
            if (read_va(read_opaque, cand, hdr, sizeof hdr) && pe_parse_headers(hdr, sizeof hdr, &pe)) {
                if (va >= cand && va < cand + (uint64_t)pe.size_of_image) {
                    mod_base = cand;
                    have_pe = true;
                    break;
                }
            }
        }
        // Only cache the single page if we read at least the starting page (never cache transient
        // unmapped/faulted page 0). Only cache a contiguous negative range if the full walk stayed
        // mapped without finding a matching PE header (never let a paged-out header blacklist text).
        cache_neg_page = (!have_pe && (!stopped_unmapped || last_step > 0u));
        walk_valid = (!have_pe && !stopped_unmapped);
    }
    if (!have_pe) {
        if (!retry_base && cache_neg_page) {
            uint64_t page = va & ~0xFFFULL;
            pthread_mutex_lock(&g_dse_lock);
            if (gen == g_runtime_gen) {
                __atomic_store_n(&g_neg_pages[dse_neg_hash(page)], page | 1ULL, __ATOMIC_RELEASE);
                if (walk_valid && walk_lo < page)
                    record_neg_range_locked(walk_lo, page + 4096ULL);
            }
            pthread_mutex_unlock(&g_dse_lock);
        }
        return false;
    }

    PeAccessor acc = {
        .is_mapped = true,
        .image_base = mod_base,
        .read_va = read_va,
        .read_opaque = read_opaque,
        .pe = &pe,
    };
    DseModuleKind kind = pe_identify_module(&acc);
    DseHookEntry found[16];
    size_t nf = 0;
    bool incomplete = false;
    uint32_t root_entry_rva = 0;
    if (kind == DSE_MOD_WINLOAD)
        scan_winload(&acc, found, 16, &nf, &incomplete);
    else if (kind == DSE_MOD_CI)
        scan_ci(&acc, found, 16, &nf, &root_entry_rva, &incomplete);

    pthread_mutex_lock(&g_dse_lock);
    if (gen != g_runtime_gen) {
        pthread_mutex_unlock(&g_dse_lock);
        return false;
    }
    uint32_t slot = DSE_MAX_MODULES;
    for (uint32_t i = 0; i < g_module_count; i++) {
        if (g_modules[i].valid && g_modules[i].base == mod_base) {
            slot = i;
            break;
        }
    }
    if (slot == DSE_MAX_MODULES) {
        if (g_module_count < DSE_MAX_MODULES) {
            slot = g_module_count++;
        } else {
            // Never evict pinned WINLOAD/CI/NTOSKRNL slots under driver churn.
            for (uint32_t off = 0; off < DSE_MAX_MODULES; off++) {
                uint32_t cand = (g_module_next + off) % DSE_MAX_MODULES;
                if (!is_pinned_module_kind(g_modules[cand].kind)) {
                    slot = cand;
                    g_module_next = (cand + 1U) % DSE_MAX_MODULES;
                    break;
                }
            }
        }
        if (slot < DSE_MAX_MODULES)
            g_stat_modules_scanned++;
    }
    if (slot < DSE_MAX_MODULES) {
        g_modules[slot].base = mod_base;
        g_modules[slot].size = pe.size_of_image;
        g_modules[slot].timestamp = pe.timestamp;
        g_modules[slot].kind = (uint32_t)kind;
        g_modules[slot].pending_retry =
            (kind == DSE_MOD_WINLOAD || kind == DSE_MOD_CI) && (incomplete || nf == 0) ? 1u : 0u;
        g_modules[slot].valid = 1u;
    }
    if (kind == DSE_MOD_CI) {
        g_ci_base = mod_base;
        if (root_entry_rva) {
            g_ci_root_base = mod_base;
            g_ci_root_entry_rva = root_entry_rva;
        }
    }

    size_t added = register_hooks_locked(found, nf, new_gvas, max_new);
    publish_mods_locked();
    pthread_mutex_unlock(&g_dse_lock);
    if (out_new_count) *out_new_count = added;
    return added > 0;
}

// ---- Minimal DER ASN.1 & Authenticode PKCS#7 whitelist verifier ----

typedef struct {
    uint8_t tag;
    const uint8_t *raw;   // starts at tag byte
    size_t raw_len;
    const uint8_t *val;   // starts at content byte
    size_t val_len;
} DerElem;

static bool der_read_elem(const uint8_t *p, size_t len, DerElem *out, size_t *out_consumed) {
    if (len < 2) return false;
    uint8_t tag = p[0];
    uint8_t l0 = p[1];
    size_t hdr = 2;
    size_t vlen = 0;
    if ((l0 & 0x80u) == 0) {
        vlen = l0;
    } else {
        size_t nbytes = l0 & 0x7Fu;
        if (nbytes == 0 || nbytes > 4 || len < 2 + nbytes)
            return false;
        hdr = 2 + nbytes;
        for (size_t i = 0; i < nbytes; i++)
            vlen = (vlen << 8) | p[2 + i];
    }
    if (hdr > len || vlen > len - hdr)
        return false;
    out->tag = tag;
    out->raw = p;
    out->raw_len = hdr + vlen;
    out->val = p + hdr;
    out->val_len = vlen;
    if (out_consumed) *out_consumed = hdr + vlen;
    return true;
}

static bool pe_compute_authenticode_sha256(const uint8_t *pe, size_t pe_len, const PeInfo *info,
                                           uint32_t sec_off, uint32_t sec_sz, uint8_t out[32]) {
    if (info->checksum_off + 4 > pe_len || info->dd_off + 40 > pe_len)
        return false;
    if ((size_t)sec_off > pe_len || (size_t)sec_sz > pe_len - sec_off)
        return false;
    uint32_t sec_dd = info->dd_off + 32u; // DataDirectory[4] (SECURITY)
    if (sec_dd + 8 <= info->checksum_off || sec_dd < info->checksum_off + 4)
        return false;
    DseSha256Ctx c;
    sha256_init(&c);
    sha256_update(&c, pe, info->checksum_off);
    sha256_update(&c, pe + info->checksum_off + 4, sec_dd - (info->checksum_off + 4));
    uint32_t after_dd = sec_dd + 8;
    if (after_dd > sec_off)
        return false;
    sha256_update(&c, pe + after_dd, sec_off - after_dd);
    size_t tail_off = (size_t)sec_off + sec_sz;
    if (tail_off < pe_len)
        sha256_update(&c, pe + tail_off, pe_len - tail_off);
    sha256_final(&c, out);
    return true;
}

typedef struct {
    const uint8_t *raw;
    size_t raw_len;
    const uint8_t *issuer_raw;
    size_t issuer_len;
    const uint8_t *serial_val;
    size_t serial_len;
} ParsedCert;

static bool parse_x509_cert_id(const DerElem *cert, ParsedCert *out) {
    memset(out, 0, sizeof *out);
    if (cert->tag != 0x30) return false;
    size_t c = 0;
    DerElem tbs;
    if (!der_read_elem(cert->val, cert->val_len, &tbs, &c) || tbs.tag != 0x30)
        return false;
    const uint8_t *p = tbs.val;
    size_t rem = tbs.val_len;
    DerElem el;
    // Optional [0] version
    if (!der_read_elem(p, rem, &el, &c)) return false;
    if (el.tag == 0xA0) {
        p += c; rem -= c;
        if (!der_read_elem(p, rem, &el, &c)) return false;
    }
    // serialNumber INTEGER
    if (el.tag != 0x02) return false;
    out->serial_val = el.val;
    out->serial_len = el.val_len;
    p += c; rem -= c;
    // signature AlgorithmIdentifier SEQUENCE
    if (!der_read_elem(p, rem, &el, &c) || el.tag != 0x30) return false;
    p += c; rem -= c;
    // issuer Name SEQUENCE
    if (!der_read_elem(p, rem, &el, &c) || el.tag != 0x30) return false;
    out->issuer_raw = el.raw;
    out->issuer_len = el.raw_len;
    out->raw = cert->raw;
    out->raw_len = cert->raw_len;
    return true;
}

// Cryptographic RSA-PKCS#1-v1.5-SHA256 verifier via Security.framework dlopen (zero Package.swift edits).
typedef const void *DseCFTypeRef;
typedef const void *DseCFDataRef;
typedef const void *DseCFDictRef;
typedef const void *DseCFAllocatorRef;
typedef const void *DseCFErrorRef;
typedef const void *DseSecCertRef;
typedef const void *DseSecKeyRef;
static DseCFDataRef (*g_pCFDataCreate)(DseCFAllocatorRef, const uint8_t *, long);
static DseCFDictRef (*g_pCFDictCreate)(DseCFAllocatorRef, const void **, const void **, long, const void *, const void *);
static void (*g_pCFRelease)(DseCFTypeRef);
static DseSecCertRef (*g_pSecCertCreate)(DseCFAllocatorRef, DseCFDataRef);
static DseSecKeyRef (*g_pSecCertCopyKey)(DseSecCertRef);
static DseSecKeyRef (*g_pSecKeyCreateWithData)(DseCFDataRef, DseCFDictRef, DseCFErrorRef *);
static unsigned char (*g_pSecKeyVerify)(DseSecKeyRef, DseCFTypeRef, DseCFDataRef, DseCFDataRef, DseCFErrorRef *);
static DseCFTypeRef g_pAlgRsaSha256;
static DseCFTypeRef g_pAlgRsaDigestSha256;
static DseCFTypeRef g_pAttrKeyType;
static DseCFTypeRef g_pAttrKeyTypeRSA;
static DseCFTypeRef g_pAttrKeyClass;
static DseCFTypeRef g_pAttrKeyClassPublic;
static pthread_once_t g_sec_once = PTHREAD_ONCE_INIT;

static void dse_sec_load_once(void) {
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY | RTLD_LOCAL);
    void *sec = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY | RTLD_LOCAL);
    if (cf && sec) {
        g_pCFDataCreate = (DseCFDataRef (*)(DseCFAllocatorRef, const uint8_t *, long))dlsym(cf, "CFDataCreate");
        g_pCFDictCreate = (DseCFDictRef (*)(DseCFAllocatorRef, const void **, const void **, long, const void *, const void *))dlsym(cf, "CFDictionaryCreate");
        g_pCFRelease = (void (*)(DseCFTypeRef))dlsym(cf, "CFRelease");
        g_pSecCertCreate = (DseSecCertRef (*)(DseCFAllocatorRef, DseCFDataRef))dlsym(sec, "SecCertificateCreateWithData");
        g_pSecCertCopyKey = (DseSecKeyRef (*)(DseSecCertRef))dlsym(sec, "SecCertificateCopyKey");
        g_pSecKeyCreateWithData = (DseSecKeyRef (*)(DseCFDataRef, DseCFDictRef, DseCFErrorRef *))dlsym(sec, "SecKeyCreateWithData");
        g_pSecKeyVerify = (unsigned char (*)(DseSecKeyRef, DseCFTypeRef, DseCFDataRef, DseCFDataRef, DseCFErrorRef *))dlsym(sec, "SecKeyVerifySignature");
        DseCFTypeRef *p;
        p = (DseCFTypeRef *)dlsym(sec, "kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256");
        g_pAlgRsaSha256 = p ? *p : NULL;
        p = (DseCFTypeRef *)dlsym(sec, "kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256");
        g_pAlgRsaDigestSha256 = p ? *p : NULL;
        p = (DseCFTypeRef *)dlsym(sec, "kSecAttrKeyType");
        g_pAttrKeyType = p ? *p : NULL;
        p = (DseCFTypeRef *)dlsym(sec, "kSecAttrKeyTypeRSA");
        g_pAttrKeyTypeRSA = p ? *p : NULL;
        p = (DseCFTypeRef *)dlsym(sec, "kSecAttrKeyClass");
        g_pAttrKeyClass = p ? *p : NULL;
        p = (DseCFTypeRef *)dlsym(sec, "kSecAttrKeyClassPublic");
        g_pAttrKeyClassPublic = p ? *p : NULL;
    }
}

static bool verify_rsa_sha256_spki_digest(const uint8_t *spki_der, size_t spki_len,
                                          const uint8_t hash32[32],
                                          const uint8_t *sig, size_t sig_len) {
    if (!spki_der || spki_len < 32 || !hash32 || !sig || sig_len < 128)
        return false;
    DerElem seq, alg, bs;
    size_t c = 0;
    if (!der_read_elem(spki_der, spki_len, &seq, &c) || seq.tag != 0x30)
        return false;
    if (!der_read_elem(seq.val, seq.val_len, &alg, &c) || alg.tag != 0x30)
        return false;
    if (!der_read_elem(seq.val + c, seq.val_len - c, &bs, &c) || bs.tag != 0x03 ||
        bs.val_len < 32 || bs.val[0] != 0x00 || bs.val[1] != 0x30)
        return false;
    const uint8_t *rsapub = bs.val + 1;
    size_t rsapub_len = bs.val_len - 1;

    pthread_once(&g_sec_once, dse_sec_load_once);
    if (!g_pCFDataCreate || !g_pCFDictCreate || !g_pCFRelease || !g_pSecKeyCreateWithData ||
        !g_pSecKeyVerify || !g_pAlgRsaDigestSha256 || !g_pAttrKeyType || !g_pAttrKeyTypeRSA ||
        !g_pAttrKeyClass || !g_pAttrKeyClassPublic)
        return false;

    const void *keys[2] = { g_pAttrKeyType, g_pAttrKeyClass };
    const void *vals[2] = { g_pAttrKeyTypeRSA, g_pAttrKeyClassPublic };
    DseCFDictRef attrs = g_pCFDictCreate(NULL, keys, vals, 2, NULL, NULL);
    DseCFDataRef kdata = g_pCFDataCreate(NULL, rsapub, (long)rsapub_len);
    DseCFDataRef hdata = g_pCFDataCreate(NULL, hash32, 32);
    DseCFDataRef sdata = g_pCFDataCreate(NULL, sig, (long)sig_len);
    DseCFErrorRef err = NULL;
    DseSecKeyRef key = (kdata && attrs) ? g_pSecKeyCreateWithData(kdata, attrs, &err) : NULL;
    if (err) { g_pCFRelease(err); err = NULL; }
    bool ok = false;
    if (key && hdata && sdata) {
        ok = g_pSecKeyVerify(key, g_pAlgRsaDigestSha256, hdata, sdata, &err) != 0;
        if (err) g_pCFRelease(err);
    }
    if (key) g_pCFRelease(key);
    if (sdata) g_pCFRelease(sdata);
    if (hdata) g_pCFRelease(hdata);
    if (kdata) g_pCFRelease(kdata);
    if (attrs) g_pCFRelease(attrs);
    return ok;
}

static bool verify_rsa_sha256_cert_sig(const uint8_t *cert_der, size_t cert_len,
                                       const uint8_t *signed_attrs_raw, size_t signed_attrs_len,
                                       const uint8_t *sig, size_t sig_len) {
    if (!cert_der || !cert_len || !signed_attrs_raw || !signed_attrs_len || !sig || !sig_len)
        return false;
    pthread_once(&g_sec_once, dse_sec_load_once);
    if (!g_pCFDataCreate || !g_pCFRelease || !g_pSecCertCreate || !g_pSecCertCopyKey || !g_pSecKeyVerify || !g_pAlgRsaSha256)
        return false;

    // RFC 5652 §5.4: replace IMPLICIT [0] tag (0xA0) with SET OF (0x31) before hashing/verifying.
    uint8_t *attrs_set = malloc(signed_attrs_len);
    if (!attrs_set) return false;
    memcpy(attrs_set, signed_attrs_raw, signed_attrs_len);
    attrs_set[0] = 0x31u;

    bool ok = false;
    DseCFDataRef cdata = g_pCFDataCreate(NULL, cert_der, (long)cert_len);
    DseCFDataRef mdata = g_pCFDataCreate(NULL, attrs_set, (long)signed_attrs_len);
    DseCFDataRef sdata = g_pCFDataCreate(NULL, sig, (long)sig_len);
    DseSecCertRef cert = cdata ? g_pSecCertCreate(NULL, cdata) : NULL;
    DseSecKeyRef key = cert ? g_pSecCertCopyKey(cert) : NULL;
    if (key && mdata && sdata) {
        DseCFErrorRef err = NULL;
        ok = g_pSecKeyVerify(key, g_pAlgRsaSha256, mdata, sdata, &err) != 0;
        if (err) g_pCFRelease(err);
    }
    if (key) g_pCFRelease(key);
    if (cert) g_pCFRelease(cert);
    if (sdata) g_pCFRelease(sdata);
    if (mdata) g_pCFRelease(mdata);
    if (cdata) g_pCFRelease(cdata);
    free(attrs_set);
    return ok;
}

static bool pkcs7_verify_authenticode(const uint8_t *p7, size_t p7_len,
                                      const uint8_t auth_sha256[32],
                                      const uint8_t cert_wl[DSE_MAX_WHITELIST][32], uint32_t cert_wl_n,
                                      const char **out_reason) {
    static const uint8_t OID_SIGNED_DATA[] = { 0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x02 };
    static const uint8_t OID_SPC_INDIRECT[] = { 0x2B,0x06,0x01,0x04,0x01,0x82,0x37,0x02,0x01,0x04 };
    static const uint8_t OID_SHA256[] = { 0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01 };
    static const uint8_t OID_MSG_DIGEST[] = { 0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x09,0x04 };

    if (out_reason) *out_reason = NULL;
    DerElem ci, oid, c0, sd, ver, dalgs, eci;
    size_t cons = 0;
    if (!der_read_elem(p7, p7_len, &ci, &cons) || ci.tag != 0x30) {
        if (out_reason) *out_reason = "bad ContentInfo";
        return false;
    }
    const uint8_t *p = ci.val;
    size_t rem = ci.val_len;
    if (!der_read_elem(p, rem, &oid, &cons) || oid.tag != 0x06 ||
        oid.val_len != sizeof OID_SIGNED_DATA || memcmp(oid.val, OID_SIGNED_DATA, sizeof OID_SIGNED_DATA) != 0) {
        if (out_reason) *out_reason = "not pkcs7-signedData";
        return false;
    }
    p += cons; rem -= cons;
    if (!der_read_elem(p, rem, &c0, &cons) || c0.tag != 0xA0) return false;
    if (!der_read_elem(c0.val, c0.val_len, &sd, &cons) || sd.tag != 0x30) return false;

    p = sd.val; rem = sd.val_len;
    if (!der_read_elem(p, rem, &ver, &cons) || ver.tag != 0x02) return false;
    p += cons; rem -= cons;
    if (!der_read_elem(p, rem, &dalgs, &cons) || dalgs.tag != 0x31) return false;
    p += cons; rem -= cons;
    if (!der_read_elem(p, rem, &eci, &cons) || eci.tag != 0x30) return false;
    p += cons; rem -= cons;

    // Extract & verify SpcIndirectDataContent SHA-256 digest matches computed PE Authenticode digest.
    DerElem eci_oid, eci_c0, spc, spc_data, spc_msg, spc_alg, spc_alg_oid, spc_dig;
    size_t ec = 0;
    const uint8_t *ep = eci.val;
    size_t erem = eci.val_len;
    if (!der_read_elem(ep, erem, &eci_oid, &ec) || eci_oid.tag != 0x06 ||
        eci_oid.val_len != sizeof OID_SPC_INDIRECT || memcmp(eci_oid.val, OID_SPC_INDIRECT, sizeof OID_SPC_INDIRECT) != 0) {
        if (out_reason) *out_reason = "not SpcIndirectDataContent";
        return false;
    }
    ep += ec; erem -= ec;
    if (!der_read_elem(ep, erem, &eci_c0, &ec) || eci_c0.tag != 0xA0) return false;
    if (!der_read_elem(eci_c0.val, eci_c0.val_len, &spc, &ec) || spc.tag != 0x30) return false;
    ep = spc.val; erem = spc.val_len;
    if (!der_read_elem(ep, erem, &spc_data, &ec) || spc_data.tag != 0x30) return false;
    ep += ec; erem -= ec;
    if (!der_read_elem(ep, erem, &spc_msg, &ec) || spc_msg.tag != 0x30) return false;
    ep = spc_msg.val; erem = spc_msg.val_len;
    if (!der_read_elem(ep, erem, &spc_alg, &ec) || spc_alg.tag != 0x30) return false;
    ep += ec; erem -= ec;
    if (!der_read_elem(ep, erem, &spc_dig, &ec) || spc_dig.tag != 0x04) return false;
    if (!der_read_elem(spc_alg.val, spc_alg.val_len, &spc_alg_oid, &ec) || spc_alg_oid.tag != 0x06 ||
        spc_alg_oid.val_len != sizeof OID_SHA256 || memcmp(spc_alg_oid.val, OID_SHA256, sizeof OID_SHA256) != 0 ||
        spc_dig.val_len != 32) {
        if (out_reason) *out_reason = "unsupported Authenticode digest alg";
        return false;
    }
    if (memcmp(spc_dig.val, auth_sha256, 32) != 0) {
        if (out_reason) *out_reason = "PE Authenticode digest mismatch";
        return false;
    }

    // Optional certificates [0] IMPLICIT
    ParsedCert certs[16];
    size_t ncerts = 0;
    DerElem el;
    if (!der_read_elem(p, rem, &el, &cons)) return false;
    if (el.tag == 0xA0) {
        const uint8_t *cp = el.val;
        size_t crem = el.val_len;
        while (crem > 0 && ncerts < 16) {
            DerElem cert_el;
            size_t cc = 0;
            if (!der_read_elem(cp, crem, &cert_el, &cc)) break;
            if (parse_x509_cert_id(&cert_el, &certs[ncerts]))
                ncerts++;
            cp += cc; crem -= cc;
        }
        p += cons; rem -= cons;
        if (!der_read_elem(p, rem, &el, &cons)) return false;
    }
    if (el.tag == 0xA1) { // optional crls [1] IMPLICIT
        p += cons; rem -= cons;
        if (!der_read_elem(p, rem, &el, &cons)) return false;
    }
    if (el.tag != 0x31 || ncerts == 0) {
        if (out_reason) *out_reason = "missing signerInfos/certificates";
        return false;
    }

    // Match SignerInfo.sid (issuerAndSerialNumber), messageDigest attr, and RSA-SHA256 signature.
    uint8_t spc_content_sha256[32];
    dse_sha256(spc.val, spc.val_len, spc_content_sha256);
    const uint8_t *sp = el.val;
    size_t srem = el.val_len;
    while (srem > 0) {
        DerElem si, sver, sid, s_iss, s_ser, s_dalg, s_dalg_oid, s_attrs, s_sigalg, s_sig;
        size_t sc = 0;
        if (!der_read_elem(sp, srem, &si, &sc) || si.tag != 0x30) break;
        const uint8_t *ip = si.val;
        size_t irem = si.val_len;
        size_t ic = 0;
        bool ok_si = der_read_elem(ip, irem, &sver, &ic) && sver.tag == 0x02;
        if (ok_si) { ip += ic; irem -= ic; ok_si = der_read_elem(ip, irem, &sid, &ic) && sid.tag == 0x30; }
        if (ok_si) { ip += ic; irem -= ic; ok_si = der_read_elem(ip, irem, &s_dalg, &ic) && s_dalg.tag == 0x30; }
        if (ok_si) {
            ip += ic; irem -= ic;
            if (!der_read_elem(s_dalg.val, s_dalg.val_len, &s_dalg_oid, &ic) || s_dalg_oid.tag != 0x06 ||
                s_dalg_oid.val_len != sizeof OID_SHA256 || memcmp(s_dalg_oid.val, OID_SHA256, sizeof OID_SHA256) != 0)
                ok_si = false;
        }
        bool have_attrs = false;
        memset(&s_attrs, 0, sizeof s_attrs);
        if (ok_si) {
            if (der_read_elem(ip, irem, &s_attrs, &ic) && s_attrs.tag == 0xA0) {
                have_attrs = true;
                ip += ic; irem -= ic;
            } else {
                ok_si = false;
            }
        }
        if (ok_si) { ok_si = der_read_elem(ip, irem, &s_sigalg, &ic) && s_sigalg.tag == 0x30; ip += ic; irem -= ic; }
        if (ok_si) { ok_si = der_read_elem(ip, irem, &s_sig, &ic) && s_sig.tag == 0x04; }
        if (ok_si && have_attrs) {
            // Confirm authenticatedAttributes messageDigest == SHA256(SpcIndirectDataContent.val).
            bool md_ok = false;
            const uint8_t *ap = s_attrs.val;
            size_t arem = s_attrs.val_len;
            while (arem > 0) {
                DerElem attr, aoid, aset, aval;
                size_t ac = 0, ac2 = 0;
                if (!der_read_elem(ap, arem, &attr, &ac) || attr.tag != 0x30) break;
                if (der_read_elem(attr.val, attr.val_len, &aoid, &ac2) && aoid.tag == 0x06 &&
                    aoid.val_len == sizeof OID_MSG_DIGEST && memcmp(aoid.val, OID_MSG_DIGEST, sizeof OID_MSG_DIGEST) == 0 &&
                    der_read_elem(attr.val + ac2, attr.val_len - ac2, &aset, &ac2) && aset.tag == 0x31 &&
                    der_read_elem(aset.val, aset.val_len, &aval, &ac2) && aval.tag == 0x04 &&
                    aval.val_len == 32 && memcmp(aval.val, spc_content_sha256, 32) == 0) {
                    md_ok = true;
                    break;
                }
                ap += ac; arem -= ac;
            }
            size_t kc = 0;
            if (!md_ok) {
                if (out_reason) *out_reason = "messageDigest mismatch";
            } else if (der_read_elem(sid.val, sid.val_len, &s_iss, &kc) && s_iss.tag == 0x30) {
                const uint8_t *kp = sid.val + kc;
                size_t krem = sid.val_len - kc;
                if (der_read_elem(kp, krem, &s_ser, &kc) && s_ser.tag == 0x02) {
                    for (size_t i = 0; i < ncerts; i++) {
                        if (certs[i].issuer_len == s_iss.raw_len &&
                            memcmp(certs[i].issuer_raw, s_iss.raw, s_iss.raw_len) == 0 &&
                            certs[i].serial_len == s_ser.val_len &&
                            memcmp(certs[i].serial_val, s_ser.val, s_ser.val_len) == 0) {
                            uint8_t csha[32];
                            dse_sha256(certs[i].raw, certs[i].raw_len, csha);
                            bool wl_hit = false;
                            for (uint32_t w = 0; w < cert_wl_n; w++) {
                                if (memcmp(csha, cert_wl[w], 32) == 0) { wl_hit = true; break; }
                            }
                            if (wl_hit) {
                                if (verify_rsa_sha256_cert_sig(certs[i].raw, certs[i].raw_len,
                                                               s_attrs.raw, s_attrs.raw_len,
                                                               s_sig.val, s_sig.val_len)) {
                                    if (out_reason) *out_reason = "cert+authenticode-rsa-sha256 match";
                                    return true;
                                }
                                if (out_reason) *out_reason = "PKCS#7 RSA signature invalid";
                            }
                        }
                    }
                }
            }
        }
        sp += sc; srem -= sc;
    }
    if (out_reason && !*out_reason) *out_reason = "signer cert not in whitelist";
    return false;
}

bool dse_compat_verify_digest_whitelist(const uint8_t *digest, size_t digest_len) {
    if (!digest || digest_len != 32) return false;
    pthread_mutex_lock(&g_dse_lock);
    bool match = false;
    for (uint32_t i = 0; i < g_image_hash_count; i++) {
        if (memcmp(g_image_hashes[i], digest, 32) == 0) {
            match = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_dse_lock);
    return match;
}

bool dse_compat_verify_pe_whitelist(const uint8_t *pe, size_t pe_len, const char **out_reason) {
    if (out_reason) *out_reason = "invalid PE";
    if (!pe || pe_len < 0x100 || pe_len > DSE_MAX_PE_SIZE)
        return false;

    uint8_t file_sha[32];
    dse_sha256(pe, pe_len, file_sha);

    uint8_t cert_wl[DSE_MAX_WHITELIST][32];
    uint32_t cert_wl_n = 0;
    pthread_mutex_lock(&g_dse_lock);
    for (uint32_t i = 0; i < g_image_hash_count; i++) {
        if (memcmp(g_image_hashes[i], file_sha, 32) == 0) {
            pthread_mutex_unlock(&g_dse_lock);
            if (out_reason) *out_reason = "exact image SHA-256 match";
            return true;
        }
    }
    cert_wl_n = g_cert_hash_count;
    memcpy(cert_wl, g_cert_hashes, (size_t)cert_wl_n * 32);
    pthread_mutex_unlock(&g_dse_lock);

    if (cert_wl_n == 0) {
        if (out_reason) *out_reason = "empty cert whitelist";
        return false;
    }

    PeInfo info;
    if (!pe_parse_headers(pe, pe_len < 4096 ? pe_len : 4096, &info))
        return false;
    if (info.num_dd <= 4 || !info.dd[4][0] || info.dd[4][1] < 8) {
        if (out_reason) *out_reason = "unsigned PE (no security directory)";
        return false;
    }
    uint32_t sec_off = info.dd[4][0];
    uint32_t sec_sz = info.dd[4][1];
    if ((size_t)sec_off > pe_len || (size_t)sec_sz > pe_len - sec_off) {
        if (out_reason) *out_reason = "security directory out of bounds";
        return false;
    }
    uint8_t auth_sha256[32];
    if (!pe_compute_authenticode_sha256(pe, pe_len, &info, sec_off, sec_sz, auth_sha256)) {
        if (out_reason) *out_reason = "failed Authenticode hash";
        return false;
    }
    size_t pos = 0;
    while (pos + 8 <= sec_sz) {
        uint32_t dw_len = rd_u32(pe + sec_off + pos);
        uint16_t cert_type = rd_u16(pe + sec_off + pos + 6);
        if (dw_len < 8 || dw_len > sec_sz - pos)
            break;
        if (cert_type == DSE_WIN_CERT_TYPE_PKCS7 && dw_len > 8) {
            if (pkcs7_verify_authenticode(pe + sec_off + pos + 8, dw_len - 8,
                                          auth_sha256, cert_wl, cert_wl_n, out_reason))
                return true;
        }
        size_t adv = ((size_t)dw_len + 7u) & ~7u;
        if (adv > sec_sz - pos) break;
        pos += adv;
    }
    return false;
}

static bool try_eval_guest_pe(uint64_t va, uint64_t sz_hint, DseReadFn read_va, void *read_opaque,
                              bool require_win_cert) {
    if (!va || !read_va) return false;
    uint8_t sig[2];
    if (!read_va(read_opaque, va, sig, sizeof sig) || sig[0] != 'M' || sig[1] != 'Z')
        return false;
    uint8_t hdr[4096];
    if (!read_va(read_opaque, va, hdr, sizeof hdr))
        return false;
    PeInfo info;
    if (!pe_parse_headers(hdr, sizeof hdr, &info))
        return false;
    uint64_t sz = sz_hint;
    if (sz == 0 && info.num_dd > 4 && info.dd[4][0] && info.dd[4][1])
        sz = (uint64_t)info.dd[4][0] + info.dd[4][1];
    if (sz < 0x100 || sz > DSE_MAX_PE_SIZE)
        return false;
    if (require_win_cert) {
        // Fast reject for section-aligned mapped PE headers (avoids malloc+copying multi-MB images).
        if (info.num_dd <= 4 || !info.dd[4][0] || info.dd[4][1] < 12u ||
            (uint64_t)info.dd[4][0] + info.dd[4][1] > sz)
            return false;
        uint8_t wc[8];
        if (!read_va(read_opaque, va + (uint64_t)info.dd[4][0], wc, sizeof wc))
            return false;
        uint32_t dw_len = rd_u32(wc);
        uint16_t w_rev = rd_u16(wc + 4);
        uint16_t w_type = rd_u16(wc + 6);
        if (w_rev != DSE_WIN_CERT_REV_2_0 || w_type != DSE_WIN_CERT_TYPE_PKCS7 ||
            dw_len <= 8u || dw_len > info.dd[4][1])
            return false;
    }
    uint8_t *buf = malloc((size_t)sz);
    if (!buf) return false;
    bool ok = false;
    if (read_va(read_opaque, va, buf, (size_t)sz))
        ok = dse_compat_verify_pe_whitelist(buf, (size_t)sz, NULL);
    free(buf);
    return ok;
}

// Win11 26H2/25H2 CI!CiCheckSignedFile(DigestBuffer=RCX, DigestSize=RDX, DigestAlgId=R8D,
//                                       WinCert=R9, [RSP+0x28]=WinCertSize, ...).
static bool try_eval_ci_signed_file(uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9,
                                    uint64_t rsp, DseReadFn read_va, void *read_opaque) {
    if (!rcx || !r9 || !rsp || !read_va)
        return false;
    if ((rdx & 0xFFFFFFFFULL) != 32ULL || (r8 & 0xFFFFFFFFULL) != DSE_CALG_SHA_256)
        return false;
    uint8_t auth_sha256[32];
    if (!read_va(read_opaque, rcx, auth_sha256, sizeof auth_sha256))
        return false;
    uint8_t sz_raw[4];
    if (!read_va(read_opaque, rsp + 0x28ULL, sz_raw, sizeof sz_raw))
        return false;
    uint32_t win_cert_sz = rd_u32(sz_raw);
    if (win_cert_sz < 12u || win_cert_sz > DSE_MAX_WIN_CERT_SIZE)
        return false;
    uint8_t wc_hdr[8];
    if (!read_va(read_opaque, r9, wc_hdr, sizeof wc_hdr))
        return false;
    uint32_t dw_len = rd_u32(wc_hdr);
    uint16_t w_rev = rd_u16(wc_hdr + 4);
    uint16_t w_type = rd_u16(wc_hdr + 6);
    if (w_rev != DSE_WIN_CERT_REV_2_0 || w_type != DSE_WIN_CERT_TYPE_PKCS7 ||
        dw_len <= 8u || dw_len > win_cert_sz)
        return false;

    uint8_t cert_wl[DSE_MAX_WHITELIST][32];
    uint32_t cert_wl_n = 0;
    pthread_mutex_lock(&g_dse_lock);
    cert_wl_n = g_cert_hash_count;
    memcpy(cert_wl, g_cert_hashes, (size_t)cert_wl_n * 32);
    pthread_mutex_unlock(&g_dse_lock);
    if (cert_wl_n == 0)
        return false;

    size_t p7_len = (size_t)dw_len - 8u;
    uint8_t *p7 = malloc(p7_len);
    if (!p7)
        return false;
    bool ok = false;
    if (read_va(read_opaque, r9 + 8ULL, p7, p7_len))
        ok = pkcs7_verify_authenticode(p7, p7_len, auth_sha256, cert_wl, cert_wl_n, NULL);
    free(p7);
    return ok;
}

static bool try_eval_ci_lookup_root(const DseHookEntry *hook, uint64_t rcx,
                                    DseReadFn read_va, void *read_opaque,
                                    uint64_t *out_ret) {
    if (out_ret) *out_ret = 0;
    if (!hook || !rcx || !read_va || !out_ret)
        return false;
    uint32_t entry_rva = 0;
    uint8_t spki_wl[DSE_MAX_WHITELIST][32];
    uint32_t spki_wl_n = 0;
    pthread_mutex_lock(&g_dse_lock);
    if (g_ci_root_base == hook->image_base && g_ci_root_entry_rva != 0)
        entry_rva = g_ci_root_entry_rva;
    spki_wl_n = g_spki_hash_count;
    memcpy(spki_wl, g_spki_hashes, (size_t)spki_wl_n * 32);
    pthread_mutex_unlock(&g_dse_lock);
    if (!entry_rva || spki_wl_n == 0)
        return false;

    uint8_t blob[16];
    if (!read_va(read_opaque, rcx, blob, sizeof blob))
        return false;
    uint32_t cb = rd_u32(blob);
    uint64_t pb = rd_u64(blob + 8);
    if (cb < 32u || cb > 1024u || !pb)
        return false;
    uint8_t spki[1024];
    if (!read_va(read_opaque, pb, spki, cb))
        return false;
    uint8_t sha[32];
    dse_sha256(spki, cb, sha);
    for (uint32_t i = 0; i < spki_wl_n; i++) {
        if (memcmp(sha, spki_wl[i], 32) == 0) {
            pthread_mutex_lock(&g_dse_lock);
            bool found = false;
            for (uint32_t j = 0; j < g_matched_spki_count; j++) {
                if (memcmp(g_matched_spkis[j].sha256, sha, 32) == 0) { found = true; break; }
            }
            if (!found) {
                uint32_t slot = g_matched_spki_count < DSE_MAX_MATCHED_SPKIS
                                    ? g_matched_spki_count++
                                    : (g_matched_spki_next++ % DSE_MAX_MATCHED_SPKIS);
                g_matched_spkis[slot].len = cb;
                memcpy(g_matched_spkis[slot].sha256, sha, 32);
                memcpy(g_matched_spkis[slot].der, spki, cb);
            }
            pthread_mutex_unlock(&g_dse_lock);
            *out_ret = hook->image_base + (uint64_t)entry_rva;
            return true;
        }
    }
    return false;
}

// CI!MinCryptVerifySignature(AlgId=ECX, Hash=RDX, HashLen=R8D, SigBlob=R9, [RSP+0x28]=PubKeyBlob).
// Only intercepts the exact synthetic root-entry PubKeyBlob returned by try_eval_ci_lookup_root()
// and cryptographically verifies the self-signed root RSA-SHA256 digest signature against the
// matched whitelisted SPKI DER bytes. Every other call passes straight through untouched.
static bool try_eval_ci_verify_sig(const DseHookEntry *hook,
                                   uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9,
                                   uint64_t rsp, DseReadFn read_va, void *read_opaque) {
    if (!hook || !rdx || !r9 || !rsp || !read_va)
        return false;
    if ((rcx & 0xFFFFFFFFULL) != DSE_CALG_SHA_256 || (r8 & 0xFFFFFFFFULL) != 32ULL)
        return false;
    uint32_t entry_rva = 0;
    pthread_mutex_lock(&g_dse_lock);
    if (g_ci_root_base == hook->image_base && g_ci_root_entry_rva != 0)
        entry_rva = g_ci_root_entry_rva;
    pthread_mutex_unlock(&g_dse_lock);
    if (!entry_rva)
        return false;

    uint8_t pk_raw[8];
    if (!read_va(read_opaque, rsp + 0x28ULL, pk_raw, sizeof pk_raw))
        return false;
    if (rd_u64(pk_raw) != hook->image_base + (uint64_t)entry_rva + 0x10ULL)
        return false;

    DseMatchedSpki snap[DSE_MAX_MATCHED_SPKIS];
    uint32_t nsnap = 0;
    pthread_mutex_lock(&g_dse_lock);
    nsnap = g_matched_spki_count;
    if (nsnap > 0)
        memcpy(snap, g_matched_spkis, (size_t)nsnap * sizeof snap[0]);
    pthread_mutex_unlock(&g_dse_lock);
    if (nsnap == 0)
        return false;

    uint8_t hash32[32];
    if (!read_va(read_opaque, rdx, hash32, sizeof hash32))
        return false;
    uint8_t sig_blob[16];
    if (!read_va(read_opaque, r9, sig_blob, sizeof sig_blob))
        return false;
    uint32_t cb_sig = rd_u32(sig_blob);
    uint64_t pb_sig = rd_u64(sig_blob + 8);
    if (cb_sig < 128u || cb_sig > 1024u || !pb_sig)
        return false;
    uint8_t sig[1024];
    if (!read_va(read_opaque, pb_sig, sig, cb_sig))
        return false;

    for (uint32_t i = 0; i < nsnap; i++) {
        if (verify_rsa_sha256_spki_digest(snap[i].der, snap[i].len, hash32, sig, cb_sig))
            return true;
    }
    return false;
}

DseDecision dse_compat_eval_call_ret(const DseHookEntry *hook,
                                     uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9,
                                     uint64_t rsp, DseReadFn read_va, void *read_opaque,
                                     uint64_t *out_ret) {
    if (out_ret) *out_ret = 0;
    uint32_t mode = dse_compat_get_mode();
    if (!hook || mode == DSE_MODE_OFF)
        return DSE_DECISION_PASSTHROUGH;

    if (mode == DSE_MODE_PERMISSIVE) {
        if (hook->kind == DSE_HOOK_CI_INITIALIZE ||
            hook->kind == DSE_HOOK_CI_LOOKUP_ROOT ||
            hook->kind == DSE_HOOK_CI_VERIFY_SIG)
            return DSE_DECISION_PASSTHROUGH;
        pthread_mutex_lock(&g_dse_lock);
        g_stat_calls_allowed++;
        pthread_mutex_unlock(&g_dse_lock);
        return DSE_DECISION_ALLOW;
    }

    // DSE_MODE_WHITELIST
    bool allow = false;
    switch (hook->kind) {
    case DSE_HOOK_CI_INITIALIZE:
        // Never suppress CiInitialize; caller lets it populate SeCiCallbacks cleanly.
        allow = false;
        break;
    case DSE_HOOK_CI_LOOKUP_ROOT:
        // Real Win11 26H2/25H2 CiValidateImageHeader path:
        //   ci.dll has already read WIN_CERTIFICATE, verified PE Authenticode SHA-256 against
        //   SpcIndirectDataContent (0xe464c), and verified the signer RSA-SHA256 signature (0x92878).
        //   Only the hardcoded known-root SPKI table lookup (0xdb318) fails on local test certs.
        allow = try_eval_ci_lookup_root(hook, rcx, read_va, read_opaque, out_ret);
        break;
    case DSE_HOOK_CI_VERIFY_SIG:
        // Companion to DSE_HOOK_CI_LOOKUP_ROOT: verifies self-signed root RSA-SHA256 signature
        // against the matched whitelisted SPKI when arg5 points to the selected root entry.
        allow = try_eval_ci_verify_sig(hook, rcx, rdx, r8, r9, rsp, read_va, read_opaque);
        break;
    case DSE_HOOK_CI_CHECK_SIGNED_FILE:
        // Primary real Win11 26H2/25H2 5-arg signature:
        //   (DigestBuffer=RCX, DigestSize=32, DigestAlgId=0x800C, WinCert=R9, [RSP+0x28]=WinCertSize)
        if ((rdx & 0xFFFFFFFFULL) == 32ULL && r9 != 0 && rsp != 0) {
            allow = try_eval_ci_signed_file(rcx, rdx, r8, r9, rsp, read_va, read_opaque);
        } else if ((rdx & 0xFFFFFFFFULL) >= 0x100ULL && (rdx & 0xFFFFFFFFULL) <= DSE_MAX_PE_SIZE) {
            // Raw PE fallback for synthetic/legacy callers where (RCX=ImageBase, RDX=ImageSize).
            allow = try_eval_guest_pe(rcx, rdx & 0xFFFFFFFFULL, read_va, read_opaque, false);
        }
        break;
    case DSE_HOOK_CI_VERIFY_HASH_IN_CATALOG:
        // CiVerifyHashInCatalog(Hash=RCX, HashLen=RDX, AlgId=R8D, ...)
        if (rcx && (rdx & 0xFFFFFFFFULL) == 32ULL && read_va) {
            uint8_t digest[32];
            if (read_va(read_opaque, rcx, digest, 32))
                allow = dse_compat_verify_digest_whitelist(digest, 32);
        }
        break;
    case DSE_HOOK_WINLOAD_VALIDATE_IMAGE_HASH:
        // ImgpValidateImageHash(FileName=RCX, ImageBase=RDX, ImageSize=R8D, 0)
        allow = try_eval_guest_pe(rdx, r8 & 0xFFFFFFFFULL, read_va, read_opaque, false);
        break;
    case DSE_HOOK_CI_VALIDATE_IMAGE_HEADER:
    case DSE_HOOK_CI_VALIDATE_IMAGE_DATA: {
        // Real Win11 26H2/25H2 mapped images pass through here so ci.dll completes
        // Authenticode digest + RSA-SHA256 verification and hits DSE_HOOK_CI_LOOKUP_ROOT.
        uint64_t sz_c = rdx & 0xFFFFFFFFULL;
        uint64_t sz_d = r8 & 0xFFFFFFFFULL;
        if (rcx && sz_c >= 0x100ULL && sz_c <= DSE_MAX_PE_SIZE)
            allow = try_eval_guest_pe(rcx, sz_c, read_va, read_opaque, true);
        if (!allow && rdx >= 0xFFFF800000000000ULL && sz_d >= 0x100ULL && sz_d <= DSE_MAX_PE_SIZE)
            allow = try_eval_guest_pe(rdx, sz_d, read_va, read_opaque, true);
        break;
    }
    default:
        allow = false;
        break;
    }

    pthread_mutex_lock(&g_dse_lock);
    if (allow) g_stat_calls_allowed++;
    else g_stat_calls_passthrough++;
    pthread_mutex_unlock(&g_dse_lock);
    return allow ? DSE_DECISION_ALLOW : DSE_DECISION_PASSTHROUGH;
}

DseDecision dse_compat_eval_call_ex(const DseHookEntry *hook,
                                    uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9,
                                    uint64_t rsp, DseReadFn read_va, void *read_opaque) {
    return dse_compat_eval_call_ret(hook, rcx, rdx, r8, r9, rsp, read_va, read_opaque, NULL);
}

DseDecision dse_compat_eval_call(const DseHookEntry *hook,
                                 uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9,
                                 DseReadFn read_va, void *read_opaque) {
    return dse_compat_eval_call_ex(hook, rcx, rdx, r8, r9, 0, read_va, read_opaque);
}

// ---- ARM64 translation-layer stub emitter & atomic patch helper ----

size_t dse_emit_return_u64_stub_ex(uint32_t *out, size_t cap_words,
                                   uint64_t stub_va, uint64_t ret_miss_va,
                                   uint64_t ret_val, bool compat32) {
    size_t min_words = ret_val == 0 ? 7 : 10;
    if (!out || cap_words < min_words)
        return 0;
    size_t n = 0;
    if (ret_val == 0) {
        out[n++] = 0xAA1F03E0u; // mov  x0, xzr              (RAX/EAX = STATUS_SUCCESS = 0)
    } else {
        out[n++] = 0xD2800000u | (((uint32_t)(ret_val & 0xFFFFu)) << 5);
        out[n++] = 0xF2A00000u | (((uint32_t)((ret_val >> 16) & 0xFFFFu)) << 5);
        out[n++] = 0xF2C00000u | (((uint32_t)((ret_val >> 32) & 0xFFFFu)) << 5);
        out[n++] = 0xF2E00000u | (((uint32_t)((ret_val >> 48) & 0xFFFFu)) << 5);
    }
    out[n++] = compat32
        ? 0xB8404490u       // ldr  w16, [x4], #4        (compat32: pop EIP, ESP += 4; matches translate.c)
        : 0xF8408490u;      // ldr  x16, [x4], #8        (64-bit: pop RIP, RSP += 8)
    out[n++] = 0xA8C17B51u; // ldp  x17, x30, [x26], #16 (pop shadow return stack entry)
    out[n++] = 0xCA100231u; // eor  x17, x17, x16        (0 iff prediction matches guest RIP/EIP)
    out[n++] = 0xB5000051u; // cbnz x17, +8              (mismatch -> branch to ret_miss)
    out[n++] = 0xD65F03C0u; // ret  x30                  (fast predicted return)
    if (ret_miss_va != 0) {
        int64_t b_va = (int64_t)(stub_va + (uint64_t)n * 4ULL);
        int64_t d = ((int64_t)ret_miss_va - b_va) / 4;
        if (d >= -(1LL << 25) && d < (1LL << 25)) {
            out[n++] = 0x14000000u | ((uint32_t)d & 0x03FFFFFFu); // b ret_miss_va
        } else {
            if (cap_words < n + 4)
                return 0;
            out[n++] = 0x58000051u; // ldr  x17, #8
            out[n++] = 0xD61F0220u; // br   x17
            out[n++] = (uint32_t)(ret_miss_va & 0xFFFFFFFFu);
            out[n++] = (uint32_t)(ret_miss_va >> 32);
        }
    } else {
        out[n++] = 0xD65F03C0u; // ret x30 (standalone test fallback)
    }
    sys_icache_invalidate(out, n * sizeof(uint32_t));
    return n;
}

size_t dse_emit_return_success_stub_ex(uint32_t *out, size_t cap_words,
                                       uint64_t stub_va, uint64_t ret_miss_va,
                                       bool compat32) {
    return dse_emit_return_u64_stub_ex(out, cap_words, stub_va, ret_miss_va, 0, compat32);
}

size_t dse_emit_return_success_stub(uint32_t *out, size_t cap_words,
                                    uint64_t stub_va, uint64_t ret_miss_va) {
    return dse_emit_return_success_stub_ex(out, cap_words, stub_va, ret_miss_va, false);
}

bool dse_patch_entry_branch(uint32_t *entry, uint64_t entry_va, uint64_t target_va) {
    if (!entry || entry_va == target_va || ((target_va - entry_va) & 3ULL) != 0)
        return false;
    int64_t d = ((int64_t)target_va - (int64_t)entry_va) / 4;
    if (d < -(1LL << 25) || d >= (1LL << 25))
        return false;
    uint32_t insn = 0x14000000u | ((uint32_t)d & 0x03FFFFFFu);
    __atomic_store_n(entry, insn, __ATOMIC_RELEASE);
    sys_icache_invalidate(entry, sizeof(uint32_t));
    return true;
}

// ---- Stock vm3dmp.sys VSyncThreadProc Split-R/X fix (zero guest RAM writes) ----

bool dse_vm3d_vsync_fix_enabled(void) {
    return __atomic_load_n(&g_vm3d_vsync_fix, __ATOMIC_RELAXED) != 0u;
}

void dse_vm3d_vsync_fix_set_enabled(bool enabled) {
    uint32_t next = enabled ? 1u : 0u;
    DseInvalidateFn cb = NULL;
    void *opaque = NULL;
    bool changed = false;
    pthread_mutex_lock(&g_dse_lock);
    uint32_t old = __atomic_load_n(&g_vm3d_vsync_fix, __ATOMIC_RELAXED);
    __atomic_store_n(&g_vm3d_vsync_fix, next, __ATOMIC_RELEASE);
    if (old != next) {
        changed = true;
        cb = g_inval_cb;
        opaque = g_inval_opaque;
    }
    pthread_mutex_unlock(&g_dse_lock);
    if (changed && cb)
        cb(opaque, 0);
}

void dse_vm3d_vsync_fix_init_from_env(void) {
    dse_vm3d_vsync_fix_set_enabled(parse_bool_default_on_env(getenv("LC_HVDBT_VM3D_VSYNC_FIX")) != 0u);
}

bool dse_vm3d_vsync_patch_insn(int cpl, bool compat32, uint64_t pc,
                               uint8_t *insn_bytes, size_t max_len,
                               DseReadFn read_va, void *read_opaque) {
    if (__builtin_expect(!dse_vm3d_vsync_fix_enabled() || cpl != 0 || compat32 ||
                         !insn_bytes || !read_va, 1))
        return false;
    if (max_len >= 4U &&
        insn_bytes[0] == 0x48u && insn_bytes[1] == 0x0Fu &&
        insn_bytes[2] == 0x46u && insn_bytes[3] == 0xC1u) {
        if (pc < 9ULL)
            return false;
        uint8_t win[32];
        if (!read_va(read_opaque, pc - 9ULL, win, sizeof win))
            return false;
        if (memcmp(win, DSE_VM3D_VSYNC_BUG_SIG, sizeof win) != 0)
            return false;
        insn_bytes[2] = 0x47u; // cmova rax, rcx (translator-local copy only)
        __atomic_fetch_add(&g_vm3d_site1_hits, 1ULL, __ATOMIC_RELAXED);
        if (__atomic_exchange_n(&g_vm3d_site1_logged, 1u, __ATOMIC_RELAXED) == 0u) {
            fprintf(stderr,
                    "[hvdbt-quirk] vm3dmp VSyncThreadProc cmovbe->cmova @ 0x%llx (zero guest RAM writes)\n",
                    (unsigned long long)pc);
        }
        return true;
    }
    if (max_len >= 2U && insn_bytes[0] == 0x7Eu && insn_bytes[1] == 0x1Fu) {
        if (pc < 30ULL)
            return false;
        uint8_t win[32];
        if (!read_va(read_opaque, pc - 30ULL, win, sizeof win))
            return false;
        if (memcmp(win, DSE_VM3D_VSYNC_BUG_SIG, sizeof win) != 0)
            return false;
        insn_bytes[0] = 0x7Du; // jge +0x1f (translator-local copy only)
        __atomic_fetch_add(&g_vm3d_site2_hits, 1ULL, __ATOMIC_RELAXED);
        if (__atomic_exchange_n(&g_vm3d_site2_logged, 1u, __ATOMIC_RELAXED) == 0u) {
            fprintf(stderr,
                    "[hvdbt-quirk] vm3dmp VSyncThreadProc jle->jge @ 0x%llx (zero guest RAM writes)\n",
                    (unsigned long long)pc);
        }
        return true;
    }
    return false;
}

void dse_vm3d_vsync_get_stats(uint64_t *site1_hits, uint64_t *site2_hits) {
    if (site1_hits)
        *site1_hits = __atomic_load_n(&g_vm3d_site1_hits, __ATOMIC_RELAXED);
    if (site2_hits)
        *site2_hits = __atomic_load_n(&g_vm3d_site2_hits, __ATOMIC_RELAXED);
}

void dse_compat_get_stats(DseCompatStats *out) {
    if (!out) return;
    pthread_mutex_lock(&g_dse_lock);
    out->modules_scanned = g_stat_modules_scanned;
    out->hooks_registered = g_stat_hooks_registered;
    out->calls_allowed = g_stat_calls_allowed;
    out->calls_passthrough = g_stat_calls_passthrough;
    out->stub_hits = g_stat_stub_hits;
    out->ram_writes = 0; // invariant: dse_compat never writes guest RAM
    pthread_mutex_unlock(&g_dse_lock);
}
