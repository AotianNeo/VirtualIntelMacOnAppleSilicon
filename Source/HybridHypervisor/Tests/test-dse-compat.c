// Comprehensive unit & integration test for HVDBT Translation-Layer Split-R/X DSE Compatibility Engine.
// Covers:
//   1. Real Win11 26H2/25H2 winload.efi (ImgpFilterValidationFailure & ImgpValidateImageHash) scanner
//      (skips gracefully if /tmp/dse-samples/idx1/winload.efi is absent).
//   2. Real Win11 26H2/25H2 CI.dll export discovery + static SeCiCallbacks+0x20/+0x28 extraction
//      + dynamic CiInitialize SeCiCallbacks fallback.
//   3. Whitelist verification: real viogpu3d.sys + viogpu_test.cer PASS, tampered viogpu3d.sys
//      (1-bit flip in .text while keeping viogpu_test.cer!) FAIL, unsigned synthetic PE FAIL,
//      custom cert/image SHA-256 whitelist add PASS, CiVerifyHashInCatalog digest match/reject.
//   4. Live execution check of emitted ARM64 return-success stub (RAX=0, RSP popped, shadow RS
//      match fast-return AND mismatch ret_miss branch!).
//   5. In-place ARM64 entry branch patch + sys_icache_invalidate live execution check.
//   6. Post-discovery block invalidation callback + no-aot / DSE_UNCACHED_KEY contract + mode toggle.
//   7. Byte-for-byte guest RAM immutability assertion (SHA-256 before == after across every op).
//   8. EngineCtx size & offset check (<= 32768 bytes, room remaining for hvdbt-core).
//   9. Multi-threaded SMP lock/race stress test across 4 threads.
#include "../Sources/CEngine/include/dse_compat.h"
#include "../Sources/CEngine/include/engine_abi.h"

#include <assert.h>
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

static uint8_t *load_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return NULL; }
    uint8_t *buf = malloc((size_t)sz);
    assert(buf != NULL);
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    assert(got == (size_t)sz);
    *out_len = (size_t)sz;
    return buf;
}

typedef struct {
    const uint8_t *base_ptr;
    uint64_t image_base;
    size_t image_size;
    bool skip_page;
    uint64_t skip_va;
} MockGuest;

static bool mock_read_va(void *opaque, uint64_t va, void *out, size_t len) {
    MockGuest *g = (MockGuest *)opaque;
    if (va < g->image_base || len > g->image_size || va - g->image_base > g->image_size - len)
        return false;
    if (g->skip_page) {
        uint64_t p_lo = g->skip_va & ~0xFFFULL;
        uint64_t p_hi = p_lo + 4096ULL;
        if (va < p_hi && va + len > p_lo)
            return false;
    }
    memcpy(out, g->base_ptr + (va - g->image_base), len);
    return true;
}

// Expand a raw PE file into a section-aligned mapped image (read-only snapshot) for VA discovery tests.
static uint8_t *map_pe_image(const uint8_t *raw, size_t raw_len, size_t *out_img_len) {
    assert(raw_len >= 0x200);
    uint32_t lfanew;
    memcpy(&lfanew, raw + 0x3C, 4);
    uint16_t nsec, optsz;
    memcpy(&nsec, raw + lfanew + 6, 2);
    memcpy(&optsz, raw + lfanew + 20, 2);
    uint32_t opt = lfanew + 24;
    uint32_t img_sz, hdr_sz;
    memcpy(&img_sz, raw + opt + 56, 4);
    memcpy(&hdr_sz, raw + opt + 60, 4);
    uint8_t *img = calloc(1, img_sz);
    assert(img != NULL);
    size_t copy_hdr = hdr_sz < raw_len ? hdr_sz : raw_len;
    if (copy_hdr > img_sz) copy_hdr = img_sz;
    memcpy(img, raw, copy_hdr);
    for (uint16_t i = 0; i < nsec; i++) {
        const uint8_t *s = raw + opt + optsz + (size_t)i * 40;
        uint32_t va, rsz, rptr;
        memcpy(&va, s + 12, 4);
        memcpy(&rsz, s + 16, 4);
        memcpy(&rptr, s + 20, 4);
        if (rptr < raw_len && va < img_sz) {
            size_t n = rsz;
            if (rptr + n > raw_len) n = raw_len - rptr;
            if (va + n > img_sz) n = img_sz - va;
            memcpy(img + va, raw + rptr, n);
        }
    }
    *out_img_len = img_sz;
    return img;
}

static uint64_t g_inval_seen[64];
static size_t g_inval_cnt;
static void test_inval_cb(void *opaque, uint64_t gva) {
    (void)opaque;
    if (g_inval_cnt < 64)
        g_inval_seen[g_inval_cnt++] = gva;
}

static void test_sha256_vector(void) {
    uint8_t dig[32];
    const uint8_t expected[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad,
    };
    dse_sha256((const uint8_t *)"abc", 3, dig);
    assert(memcmp(dig, expected, 32) == 0);
    printf("PASS sha256 RFC6234 vector\n");
}

static void test_engine_ctx_size(void) {
    printf("INFO sizeof(EngineCtx)=%zu (headroom=%zu bytes)\n",
           sizeof(EngineCtx), 32768 - sizeof(EngineCtx));
    assert(sizeof(EngineCtx) <= 32768 - 264); // leave >= 264B for hvdbt-core additions
    assert(dse_compat_get_mode() == DSE_MODE_OFF || dse_compat_get_mode() <= DSE_MODE_PERMISSIVE);
    printf("PASS EngineCtx size & headroom\n");
}

static void test_arm64_stub_execution(void) {
    // Allocate RWX JIT page using MAP_JIT on Apple Silicon.
    size_t pgsz = 16384;
    uint32_t *jit = mmap(NULL, pgsz, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
    assert(jit != MAP_FAILED);

    // Layout:
    //   jit[0..15]  : stub returning STATUS_SUCCESS (0) + x64 RET
    //   jit[64..71] : ret_miss target -> sets x0 = 0xDEAD, returns via x25 (saved host LR)
    //   jit[128..135]: entry block originally returning x0 = 0xC0000428; patched to branch to jit[0]
    uint64_t stub_va = (uint64_t)(uintptr_t)&jit[0];
    uint64_t miss_va = (uint64_t)(uintptr_t)&jit[64];
    uint64_t entry_va = (uint64_t)(uintptr_t)&jit[128];

    pthread_jit_write_protect_np(0);
    size_t nwords = dse_emit_return_success_stub(&jit[0], 32, stub_va, miss_va);
    assert(nwords == 7);
    assert(jit[0] == 0xAA1F03E0u); // mov x0, xzr
    assert(jit[1] == 0xF8408490u); // ldr x16, [x4], #8
    assert(jit[2] == 0xA8C17B51u); // ldp x17, x30, [x26], #16
    assert(jit[3] == 0xCA100231u); // eor x17, x17, x16
    assert(jit[4] == 0xB5000051u); // cbnz x17, +8
    assert(jit[5] == 0xD65F03C0u); // ret x30
    assert((jit[6] & 0xFC000000u) == 0x14000000u); // b ret_miss

    // Test fast-return target: sets x0 = x0 | 0x5500, returns to caller via x25.
    uint32_t fast_ret_fn[] = {
        0xD28AA009u, // mov x9, #0x5500
        0xAA090000u, // orr x0, x0, x9
        0xD65F0320u, // ret x25
    };
    memcpy(&jit[32], fast_ret_fn, sizeof fast_ret_fn);
    // Test ret_miss target: sets x0 = 0xDEAD, returns via x25.
    uint32_t miss_fn[] = {
        0xD29BD5A0u, // mov x0, #0xDEAD
        0xD65F0320u, // ret x25
    };
    memcpy(&jit[64], miss_fn, sizeof miss_fn);
    // Original unpatched entry returns 0xC0000428 via x25.
    uint32_t orig_entry[] = {
        0x52808500u, // mov w0, #0x428
        0x72B80000u, // movk w0, #0xC000, lsl #16
        0xD65F0320u, // ret x25
    };
    memcpy(&jit[128], orig_entry, sizeof orig_entry);
    sys_icache_invalidate(jit, pgsz);
    pthread_jit_write_protect_np(1);

    // Helper macro to invoke stub with synthetic x4 (guest RSP), x26 (shadow RS), x0=0xC0000428.
    uint64_t guest_stack[2] = { 0xFFFFF80012345678ULL, 0 };
    uint64_t fast_ret_addr = (uint64_t)(uintptr_t)&jit[32];
    uint64_t shadow_rs[2] = { 0xFFFFF80012345678ULL, fast_ret_addr };

    uint64_t out_x0 = 0x9999, out_x4 = 0, out_x26 = 0;
    __asm__ volatile(
        "mov x0, #0x1234\n"
        "mov x4, %[sp]\n"
        "mov x26, %[rs]\n"
        "adr x25, 1f\n"
        "br %[tgt]\n"
        "1:\n"
        "mov %[ox0], x0\n"
        "mov %[ox4], x4\n"
        "mov %[ox26], x26\n"
        : [ox0] "=r"(out_x0), [ox4] "=r"(out_x4), [ox26] "=r"(out_x26)
        : [sp] "r"(guest_stack), [rs] "r"(shadow_rs), [tgt] "r"(stub_va)
        : "x0", "x4", "x9", "x16", "x17", "x25", "x26", "x30", "memory");
    assert(out_x0 == 0x5500ULL); // RAX was 0, OR'd 0x5500 in fast_ret_fn
    assert(out_x4 == (uint64_t)(uintptr_t)&guest_stack[1]);
    assert(out_x26 == (uint64_t)(uintptr_t)&shadow_rs[2]);

    // Shadow RS mismatch -> must jump to ret_miss (returns 0xDEAD).
    shadow_rs[0] = 0xFFFFF800DEADBEEFULL;
    __asm__ volatile(
        "mov x0, #0x1234\n"
        "mov x4, %[sp]\n"
        "mov x26, %[rs]\n"
        "adr x25, 1f\n"
        "br %[tgt]\n"
        "1:\n"
        "mov %[ox0], x0\n"
        : [ox0] "=r"(out_x0)
        : [sp] "r"(guest_stack), [rs] "r"(shadow_rs), [tgt] "r"(stub_va)
        : "x0", "x4", "x9", "x16", "x17", "x25", "x26", "x30", "memory");
    assert(out_x0 == 0xDEADULL);

    // Run original unpatched entry -> returns 0xC0000428.
    shadow_rs[0] = 0xFFFFF80012345678ULL;
    __asm__ volatile(
        "adr x25, 1f\n"
        "br %[tgt]\n"
        "1:\n"
        "mov %[ox0], x0\n"
        : [ox0] "=r"(out_x0)
        : [tgt] "r"(entry_va)
        : "x0", "x25", "memory");
    assert(out_x0 == 0xC0000428ULL);

    // Now atomically patch entry branch to stub_va + sys_icache_invalidate -> returns 0x5500!
    pthread_jit_write_protect_np(0);
    assert(dse_patch_entry_branch(&jit[128], entry_va, stub_va));
    pthread_jit_write_protect_np(1);
    __asm__ volatile(
        "mov x0, #0x9999\n"
        "mov x4, %[sp]\n"
        "mov x26, %[rs]\n"
        "adr x25, 1f\n"
        "br %[tgt]\n"
        "1:\n"
        "mov %[ox0], x0\n"
        : [ox0] "=r"(out_x0)
        : [sp] "r"(guest_stack), [rs] "r"(shadow_rs), [tgt] "r"(entry_va)
        : "x0", "x4", "x9", "x16", "x17", "x25", "x26", "x30", "memory");
    assert(out_x0 == 0x5500ULL);

    // Out-of-range far ret_miss_va must emit ldr x17, #8; br x17; .quad.
    pthread_jit_write_protect_np(0);
    size_t nfar = dse_emit_return_success_stub(&jit[200], 16, stub_va, 0x0000F00000100000ULL);
    assert(nfar == 10);
    assert(jit[206] == 0x58000051u && jit[207] == 0xD61F0220u);
    assert(jit[208] == 0x00100000u && jit[209] == 0x0000F000u);

    // 32-bit compat stub must emit ldr w16, [x4], #4 (0xB8404490) and advance ESP by 4, not 8.
    uint64_t stub32_va = (uint64_t)(uintptr_t)&jit[224];
    size_t n32 = dse_emit_return_success_stub_ex(&jit[224], 32, stub32_va, miss_va, true);
    assert(n32 == 7);
    assert(jit[225] == 0xB8404490u);
    sys_icache_invalidate(&jit[224], n32 * sizeof(uint32_t));
    pthread_jit_write_protect_np(1);

    uint32_t guest_stack32[2] = { 0x12345678u, 0xCAFEBABEu };
    uint64_t shadow_rs32[2] = { 0x0000000012345678ULL, fast_ret_addr };
    __asm__ volatile(
        "mov x0, #0x4321\n"
        "mov x4, %[sp]\n"
        "mov x26, %[rs]\n"
        "adr x25, 1f\n"
        "br %[tgt]\n"
        "1:\n"
        "mov %[ox0], x0\n"
        "mov %[ox4], x4\n"
        "mov %[ox26], x26\n"
        : [ox0] "=r"(out_x0), [ox4] "=r"(out_x4), [ox26] "=r"(out_x26)
        : [sp] "r"(guest_stack32), [rs] "r"(shadow_rs32), [tgt] "r"(stub32_va)
        : "x0", "x4", "x9", "x16", "x17", "x25", "x26", "x30", "memory");
    assert(out_x0 == 0x5500ULL);
    assert(out_x4 == (uint64_t)(uintptr_t)&guest_stack32[1]);
    assert(out_x26 == (uint64_t)(uintptr_t)&shadow_rs32[2]);

    // 64-bit non-zero return-value stub (used by DSE_HOOK_CI_LOOKUP_ROOT to return RootEntry*).
    uint64_t stub_u64_va = (uint64_t)(uintptr_t)&jit[256];
    const uint64_t exp_ret_ptr = 0xFFFFF801400FA230ULL;
    pthread_jit_write_protect_np(0);
    size_t nu64 = dse_emit_return_u64_stub_ex(&jit[256], 32, stub_u64_va, miss_va, exp_ret_ptr, false);
    assert(nu64 == 10);
    // Replace fast_ret_fn target temporarily with plain ret x25 so x0 is returned untouched.
    uint32_t plain_ret[] = { 0xD65F0320u };
    memcpy(&jit[32], plain_ret, sizeof plain_ret);
    sys_icache_invalidate(&jit[32], sizeof plain_ret);
    sys_icache_invalidate(&jit[256], nu64 * sizeof(uint32_t));
    pthread_jit_write_protect_np(1);
    shadow_rs[0] = 0xFFFFF80012345678ULL;
    __asm__ volatile(
        "mov x0, #0\n"
        "mov x4, %[sp]\n"
        "mov x26, %[rs]\n"
        "adr x25, 1f\n"
        "br %[tgt]\n"
        "1:\n"
        "mov %[ox0], x0\n"
        "mov %[ox4], x4\n"
        "mov %[ox26], x26\n"
        : [ox0] "=r"(out_x0), [ox4] "=r"(out_x4), [ox26] "=r"(out_x26)
        : [sp] "r"(guest_stack), [rs] "r"(shadow_rs), [tgt] "r"(stub_u64_va)
        : "x0", "x4", "x9", "x16", "x17", "x25", "x26", "x30", "memory");
    assert(out_x0 == exp_ret_ptr);
    assert(out_x4 == (uint64_t)(uintptr_t)&guest_stack[1]);
    assert(out_x26 == (uint64_t)(uintptr_t)&shadow_rs[2]);

    munmap(jit, pgsz);
    printf("PASS ARM64 stub execution (fast-ret, ret-miss, entry-patch + icache, far-miss, compat32, u64-ret)\n");
}

typedef struct {
    const uint8_t *buf;
    uint64_t va;
    size_t len;
} MockSeg;

typedef struct {
    MockSeg segs[4];
    size_t nsegs;
} MultiMockGuest;

static bool multi_read_va(void *opaque, uint64_t va, void *out, size_t len) {
    MultiMockGuest *g = (MultiMockGuest *)opaque;
    for (size_t i = 0; i < g->nsegs; i++) {
        if (va >= g->segs[i].va && len <= g->segs[i].len && va - g->segs[i].va <= g->segs[i].len - len) {
            memcpy(out, g->segs[i].buf + (va - g->segs[i].va), len);
            return true;
        }
    }
    return false;
}

static bool test_compute_auth_sha256(const uint8_t *pe, size_t pe_len,
                                     uint32_t *out_sec_off, uint32_t *out_sec_sz,
                                     uint8_t out_dig[32]) {
    uint32_t lfanew, num_dd, sec_off, sec_sz;
    memcpy(&lfanew, pe + 0x3C, 4);
    uint32_t opt = lfanew + 24;
    uint32_t csum_off = opt + 64;
    uint32_t dd_off = opt + 112;
    memcpy(&num_dd, pe + dd_off - 4, 4);
    if (num_dd <= 4) return false;
    uint32_t sec_dd = dd_off + 32;
    memcpy(&sec_off, pe + sec_dd, 4);
    memcpy(&sec_sz, pe + sec_dd + 4, 4);
    if ((size_t)sec_off + sec_sz > pe_len) return false;
    size_t stripped_len = (size_t)sec_off - 12 + (pe_len - ((size_t)sec_off + sec_sz));
    uint8_t *tmp = malloc(stripped_len);
    assert(tmp != NULL);
    size_t pos = 0;
    memcpy(tmp + pos, pe, csum_off); pos += csum_off;
    memcpy(tmp + pos, pe + csum_off + 4, sec_dd - (csum_off + 4)); pos += sec_dd - (csum_off + 4);
    memcpy(tmp + pos, pe + sec_dd + 8, sec_off - (sec_dd + 8)); pos += sec_off - (sec_dd + 8);
    if ((size_t)sec_off + sec_sz < pe_len) {
        size_t tail = pe_len - ((size_t)sec_off + sec_sz);
        memcpy(tmp + pos, pe + sec_off + sec_sz, tail);
        pos += tail;
    }
    dse_sha256(tmp, pos, out_dig);
    free(tmp);
    *out_sec_off = sec_off;
    *out_sec_sz = sec_sz;
    return true;
}

static void test_whitelist_real_and_synthetic(void) {
    dse_compat_init(NULL, NULL, 0, 0, NULL, test_inval_cb, NULL);
    dse_compat_set_mode(DSE_MODE_WHITELIST);

    const char *repo_sys = "/Users/admin/.gemini/antigravity/scratch/ChimeraVM-wt-qemu/Source/drivers/viogpu3d/win2022-pkg/viogpu3d.sys";
    const char *repo_cer = "/Users/admin/.gemini/antigravity/scratch/ChimeraVM-wt-qemu/Source/drivers/viogpu3d/win2022-pkg/viogpu_test.cer";
    const char *pack_sys = "/Users/admin/.gemini/antigravity/scratch/viogpu3d-neptune-macos-pack/drivers/win2022-pkg/viogpu3d.sys";
    const char *pack_cer = "/Users/admin/.gemini/antigravity/scratch/viogpu3d-neptune-macos-pack/drivers/win2022-pkg/viogpu_test.cer";
    size_t sys_len = 0, cer_len = 0;
    uint8_t *sys_buf = load_file(repo_sys, &sys_len);
    bool using_repo_sys = (sys_buf != NULL);
    if (!sys_buf) sys_buf = load_file(pack_sys, &sys_len);
    uint8_t *cer_buf = load_file(repo_cer, &cer_len);
    if (!cer_buf) cer_buf = load_file(pack_cer, &cer_len);
    if (!sys_buf || !cer_buf) {
        printf("SKIP viogpu3d.sys whitelist test (driver files absent)\n");
        free(sys_buf); free(cer_buf);
        return;
    }

    // Verify embedded cert SHA-256 constant matches disk viogpu_test.cer.
    uint8_t cer_sha[32], sys_sha[32];
    dse_sha256(cer_buf, cer_len, cer_sha);
    dse_sha256(sys_buf, sys_len, sys_sha);
    assert(memcmp(cer_sha, DSE_VIOGPU_TEST_CERT_SHA256, 32) == 0);
    if (using_repo_sys)
        assert(memcmp(sys_sha, DSE_VIOGPU_WIN2022_SYS_SHA256, 32) == 0);

    // 1. Default pre-seeded whitelist matches real win2022 viogpu3d.sys.
    const char *reason = NULL;
    assert(dse_compat_verify_pe_whitelist(sys_buf, sys_len, &reason));
    printf("  viogpu3d.sys (default): ALLOW (%s)\n", reason);

    // 2. Cert-ONLY whitelist (remove image SHA-256) MUST still allow via PKCS#7 Authenticode RSA-SHA256!
    dse_compat_clear_whitelist();
    assert(dse_compat_add_cert_sha256(cer_sha));
    assert(dse_compat_verify_pe_whitelist(sys_buf, sys_len, &reason));
    printf("  viogpu3d.sys (cert-only): ALLOW (%s)\n", reason);
    assert(strcmp(reason, "cert+authenticode-rsa-sha256 match") == 0);

    // 3. Single-bit tamper inside .text (keeping intact cert & PKCS#7!) MUST be REJECTED!
    uint8_t *tampered = malloc(sys_len);
    memcpy(tampered, sys_buf, sys_len);
    tampered[0x1000] ^= 0x01u;
    assert(!dse_compat_verify_pe_whitelist(tampered, sys_len, &reason));
    printf("  viogpu3d.sys (1-bit tampered): REJECT (%s)\n", reason);

    // 3b. Single-bit tamper inside encryptedDigest (keeping valid PE digest & cert!) MUST be REJECTED!
    uint8_t *bad_sig = malloc(sys_len);
    memcpy(bad_sig, sys_buf, sys_len);
    bad_sig[sys_len - 16] ^= 0x01u;
    assert(!dse_compat_verify_pe_whitelist(bad_sig, sys_len, &reason));
    printf("  viogpu3d.sys (bad RSA sig): REJECT (%s)\n", reason);
    assert(strcmp(reason, "PKCS#7 RSA signature invalid") == 0);
    free(bad_sig);

    // 4. Win7 viogpu3d.sys (different PE hash, same viogpu_test.cer) if present:
    const char *w7_path = "/Users/admin/.gemini/antigravity/scratch/viogpu3d-neptune-macos-pack/drivers/win7-pkg/viogpu3d.sys";
    size_t w7_len = 0;
    uint8_t *w7_buf = load_file(w7_path, &w7_len);
    if (w7_buf) {
        bool w7_ok = dse_compat_verify_pe_whitelist(w7_buf, w7_len, &reason);
        printf("  win7 viogpu3d.sys (cert-only): %s (%s)\n", w7_ok ? "ALLOW" : "REJECT", reason);
        free(w7_buf);
    }

    // 5. Unsigned synthetic PE MUST be REJECTED in whitelist mode, ALLOWED in permissive mode.
    uint8_t synth[4096];
    memset(synth, 0, sizeof synth);
    synth[0] = 'M'; synth[1] = 'Z';
    uint32_t lfanew = 0x80; memcpy(synth + 0x3C, &lfanew, 4);
    memcpy(synth + lfanew, "PE\0\0", 4);
    uint16_t mach = 0x8664, nsec = 1, optsz = 0xF0, omagic = 0x20B;
    memcpy(synth + lfanew + 4, &mach, 2);
    memcpy(synth + lfanew + 6, &nsec, 2);
    memcpy(synth + lfanew + 20, &optsz, 2);
    memcpy(synth + lfanew + 24, &omagic, 2);
    uint32_t img_sz = 0x1000, hdr_sz = 0x400, num_dd = 16;
    memcpy(synth + lfanew + 24 + 56, &img_sz, 4);
    memcpy(synth + lfanew + 24 + 60, &hdr_sz, 4);
    memcpy(synth + lfanew + 24 + 108, &num_dd, 4);
    assert(!dse_compat_verify_pe_whitelist(synth, sizeof synth, &reason));
    printf("  unsigned synth PE (whitelist): REJECT (%s)\n", reason);

    // 6. Explicit image SHA-256 allowlist allows synthetic PE.
    uint8_t synth_sha[32];
    dse_sha256(synth, sizeof synth, synth_sha);
    assert(dse_compat_add_image_sha256(synth_sha));
    assert(dse_compat_verify_pe_whitelist(synth, sizeof synth, &reason));
    assert(dse_compat_verify_digest_whitelist(synth_sha, 32));
    uint8_t bad_dig[32]; memset(bad_dig, 0xAA, 32);
    assert(!dse_compat_verify_digest_whitelist(bad_dig, 32));

    // 7. eval_call in whitelist vs permissive mode using MockGuest (raw fallback + real 5-arg Win11 CI signature).
    dse_compat_seed_default_whitelist();
    DseHookEntry ci_check_hook = { .kind = DSE_HOOK_CI_CHECK_SIGNED_FILE };
    MockGuest mg_ok = { .base_ptr = sys_buf, .image_base = 0xFFFFF80010000000ULL, .image_size = sys_len };
    MockGuest mg_bad = { .base_ptr = tampered, .image_base = 0xFFFFF80020000000ULL, .image_size = sys_len };
    assert(dse_compat_eval_call(&ci_check_hook, mg_ok.image_base, sys_len, 0, 0, mock_read_va, &mg_ok) == DSE_DECISION_ALLOW);
    assert(dse_compat_eval_call(&ci_check_hook, mg_bad.image_base, sys_len, 0, 0, mock_read_va, &mg_bad) == DSE_DECISION_PASSTHROUGH);

    // 7b. Real Win11 26H2/25H2 5-arg CiCheckSignedFile(Digest, 32, 0x800C, WinCert, [RSP+0x28]=WinCertSize) with cert-only whitelist!
    dse_compat_clear_whitelist();
    assert(dse_compat_add_cert_sha256(cer_sha));
    uint32_t sec_off = 0, sec_sz = 0;
    uint8_t auth_dig[32], bad_dig_auth[32];
    assert(test_compute_auth_sha256(sys_buf, sys_len, &sec_off, &sec_sz, auth_dig));
    memcpy(bad_dig_auth, auth_dig, 32);
    bad_dig_auth[0] ^= 0x01u;
    uint8_t *bad_wc = malloc(sec_sz);
    assert(bad_wc != NULL);
    memcpy(bad_wc, sys_buf + sec_off, sec_sz);
    bad_wc[sec_sz - 16] ^= 0x01u;
    uint8_t fake_rsp[0x40];
    memset(fake_rsp, 0, sizeof fake_rsp);
    memcpy(fake_rsp + 0x28, &sec_sz, 4);
    uint64_t dig_va = 0xFFFFF80030001000ULL, wc_va = 0xFFFFF80030002000ULL, rsp_va = 0xFFFFF80030004000ULL;
    MultiMockGuest mmg = {
        .segs = {
            { auth_dig, dig_va, 32 },
            { sys_buf + sec_off, wc_va, sec_sz },
            { fake_rsp, rsp_va, sizeof fake_rsp },
        },
        .nsegs = 3,
    };
    assert(dse_compat_eval_call_ex(&ci_check_hook, dig_va, 32, 0x800Cu, wc_va, rsp_va, multi_read_va, &mmg) == DSE_DECISION_ALLOW);
    // Wrong alg id (SHA-1 0x8004) -> passthrough.
    assert(dse_compat_eval_call_ex(&ci_check_hook, dig_va, 32, 0x8004u, wc_va, rsp_va, multi_read_va, &mmg) == DSE_DECISION_PASSTHROUGH);
    // Truncated WinCertSize -> passthrough.
    uint32_t short_sz = sec_sz - 16;
    memcpy(fake_rsp + 0x28, &short_sz, 4);
    assert(dse_compat_eval_call_ex(&ci_check_hook, dig_va, 32, 0x800Cu, wc_va, rsp_va, multi_read_va, &mmg) == DSE_DECISION_PASSTHROUGH);
    memcpy(fake_rsp + 0x28, &sec_sz, 4);
    // 1-bit flipped Authenticode digest -> passthrough.
    mmg.segs[0].buf = bad_dig_auth;
    assert(dse_compat_eval_call_ex(&ci_check_hook, dig_va, 32, 0x800Cu, wc_va, rsp_va, multi_read_va, &mmg) == DSE_DECISION_PASSTHROUGH);
    // 1-bit flipped RSA signature inside WIN_CERTIFICATE -> passthrough.
    mmg.segs[0].buf = auth_dig;
    mmg.segs[1].buf = bad_wc;
    assert(dse_compat_eval_call_ex(&ci_check_hook, dig_va, 32, 0x800Cu, wc_va, rsp_va, multi_read_va, &mmg) == DSE_DECISION_PASSTHROUGH);
    free(bad_wc);

    // 7c. Win11 CiValidateImageHeader / Data with PFILE_OBJECT + mapped PE header must NOT misclassify in whitelist mode
    // and must fast-reject without copying multi-MB mapped sections (at most 2 header/cert peeks).
    dse_compat_seed_default_whitelist();
    size_t mapped_sys_sz = 0;
    uint8_t *mapped_sys = map_pe_image(sys_buf, sys_len, &mapped_sys_sz);
    uint8_t fake_file_obj[256];
    memset(fake_file_obj, 0x5A, sizeof fake_file_obj);
    uint64_t fobj_va = 0xFFFFB00000100000ULL, mhdr_va = 0xFFFFF80040000000ULL;
    MultiMockGuest mmg_hdr = {
        .segs = {
            { fake_file_obj, fobj_va, sizeof fake_file_obj },
            { mapped_sys, mhdr_va, mapped_sys_sz },
        },
        .nsegs = 2,
    };
    DseHookEntry ci_hdr_hook = { .kind = DSE_HOOK_CI_VALIDATE_IMAGE_HEADER };
    DseHookEntry ci_data_hook = { .kind = DSE_HOOK_CI_VALIDATE_IMAGE_DATA };
    assert(dse_compat_eval_call_ex(&ci_hdr_hook, fobj_va, mhdr_va, mapped_sys_sz, 0, rsp_va, multi_read_va, &mmg_hdr) == DSE_DECISION_PASSTHROUGH);
    assert(dse_compat_eval_call_ex(&ci_data_hook, fobj_va, mhdr_va, mapped_sys_sz, 0, rsp_va, multi_read_va, &mmg_hdr) == DSE_DECISION_PASSTHROUGH);
    free(mapped_sys);

    // In permissive mode, tampered/unsigned & mapped CiValidateImageHeader are allowed while CiInitialize passes through.
    dse_compat_set_mode(DSE_MODE_PERMISSIVE);
    assert(dse_compat_eval_call(&ci_check_hook, mg_bad.image_base, sys_len, 0, 0, mock_read_va, &mg_bad) == DSE_DECISION_ALLOW);
    assert(dse_compat_eval_call_ex(&ci_hdr_hook, fobj_va, mhdr_va, mapped_sys_sz, 0, rsp_va, multi_read_va, &mmg_hdr) == DSE_DECISION_ALLOW);
    DseHookEntry ci_init_hook = { .kind = DSE_HOOK_CI_INITIALIZE };
    assert(dse_compat_eval_call(&ci_init_hook, 0, 0, 0, 0, mock_read_va, &mg_bad) == DSE_DECISION_PASSTHROUGH);

    free(tampered); free(sys_buf); free(cer_buf);
    printf("PASS whitelist & permissive evaluation (incl. 5-arg Win11 CiCheckSignedFile & mapped header safety)\n");
}

static void test_real_win11_binaries(void) {
    size_t wl_len = 0, ci_len = 0;
    uint8_t *wl = load_file("/tmp/dse-samples/idx1/winload.efi", &wl_len);
    uint8_t *ci = load_file("/tmp/dse-samples/idx1/ci.dll", &ci_len);
    if (!wl || !ci) {
        printf("SKIP real Win11 26H2/25H2 binary scan (/tmp/dse-samples/idx1 absent)\n");
        free(wl); free(ci);
        return;
    }

    // 1. Direct PE file buffer scan of winload.efi & ci.dll + RAM immutability check.
    uint8_t wl_pre[32], ci_pre[32], wl_post[32], ci_post[32];
    dse_sha256(wl, wl_len, wl_pre);
    dse_sha256(ci, ci_len, ci_pre);

    DseModuleKind kind = DSE_MOD_NONE;
    DseHookEntry hooks[16];
    size_t n = 0;
    assert(dse_compat_scan_pe_buffer(wl, wl_len, 0x180000000ULL, &kind, hooks, 16, &n));
    assert(kind == DSE_MOD_WINLOAD && n >= 2);
    bool got_filter = false, got_val = false;
    for (size_t i = 0; i < n; i++) {
        printf("  winload.efi hook kind=%u rva=0x%x gva=0x%llx\n",
               hooks[i].kind, hooks[i].rva, (unsigned long long)hooks[i].gva);
        if (hooks[i].kind == DSE_HOOK_WINLOAD_FILTER_FAILURE) { assert(hooks[i].rva == 0x19b198u); got_filter = true; }
        if (hooks[i].kind == DSE_HOOK_WINLOAD_VALIDATE_IMAGE_HASH) { assert(hooks[i].rva == 0x19a460u); got_val = true; }
    }
    assert(got_filter && got_val);

    assert(dse_compat_scan_pe_buffer(ci, ci_len, 0xFFFFF80050000000ULL, &kind, hooks, 16, &n));
    assert(kind == DSE_MOD_CI && n >= 7);
    bool got_init = false, got_hdr = false, got_data = false, got_chk = false, got_cat = false, got_root = false, got_vsig = false;
    for (size_t i = 0; i < n; i++) {
        printf("  ci.dll hook kind=%u rva=0x%x gva=0x%llx\n",
               hooks[i].kind, hooks[i].rva, (unsigned long long)hooks[i].gva);
        if (hooks[i].kind == DSE_HOOK_CI_INITIALIZE) { assert(hooks[i].rva == 0x559c0u); got_init = true; }
        if (hooks[i].kind == DSE_HOOK_CI_VALIDATE_IMAGE_HEADER) { assert(hooks[i].rva == 0x5c800u); got_hdr = true; }
        if (hooks[i].kind == DSE_HOOK_CI_VALIDATE_IMAGE_DATA) { assert(hooks[i].rva == 0x94c20u); got_data = true; }
        if (hooks[i].kind == DSE_HOOK_CI_CHECK_SIGNED_FILE) { assert(hooks[i].rva == 0x8c080u); got_chk = true; }
        if (hooks[i].kind == DSE_HOOK_CI_VERIFY_HASH_IN_CATALOG) { assert(hooks[i].rva == 0x8c1b0u); got_cat = true; }
        if (hooks[i].kind == DSE_HOOK_CI_LOOKUP_ROOT) { assert(hooks[i].rva == 0xdb318u); got_root = true; }
        if (hooks[i].kind == DSE_HOOK_CI_VERIFY_SIG) { assert(hooks[i].rva == 0x93748u); got_vsig = true; }
    }
    assert(got_init && got_hdr && got_data && got_chk && got_cat && got_root && got_vsig);

    // Also verify Win11 25H2 (idx3) ci.dll if extracted.
    size_t ci25_len = 0;
    uint8_t *ci25 = load_file("/tmp/dse-samples/idx3/ci.dll", &ci25_len);
    if (ci25) {
        DseModuleKind k25 = DSE_MOD_NONE;
        DseHookEntry h25[16];
        size_t n25 = 0;
        assert(dse_compat_scan_pe_buffer(ci25, ci25_len, 0xFFFFF80060000000ULL, &k25, h25, 16, &n25));
        assert(k25 == DSE_MOD_CI);
        bool r25 = false, v25 = false;
        for (size_t i = 0; i < n25; i++) {
            if (h25[i].kind == DSE_HOOK_CI_LOOKUP_ROOT && h25[i].rva == 0xdb318u) r25 = true;
            if (h25[i].kind == DSE_HOOK_CI_VERIFY_SIG && h25[i].rva == 0x93748u) v25 = true;
        }
        assert(r25 && v25);
        free(ci25);
        printf("  ci.dll 25H2 (idx3) DSE_HOOK_CI_LOOKUP_ROOT=0xdb318 + VERIFY_SIG=0x93748 verified\n");
    }

    // 2. Mapped guest VA downward page-walk discovery + byte-for-byte RAM immutability assertion.
    size_t wl_img_sz = 0, ci_img_sz = 0;
    uint8_t *wl_img = map_pe_image(wl, wl_len, &wl_img_sz);
    uint8_t *ci_img = map_pe_image(ci, ci_len, &ci_img_sz);
    uint8_t wl_img_pre[32], ci_img_pre[32], wl_img_post[32], ci_img_post[32];
    dse_sha256(wl_img, wl_img_sz, wl_img_pre);
    dse_sha256(ci_img, ci_img_sz, ci_img_pre);

    dse_compat_init(NULL, NULL, 0, 0, NULL, test_inval_cb, NULL);
    dse_compat_set_mode(DSE_MODE_PERMISSIVE);
    g_inval_cnt = 0;

    MockGuest mg_wl = { .base_ptr = wl_img, .image_base = 0x10000000ULL, .image_size = wl_img_sz };
    MockGuest mg_ci = { .base_ptr = ci_img, .image_base = 0xFFFFF80140000000ULL, .image_size = ci_img_sz };
    uint64_t new_gvas[16];
    size_t n_new = 0;
    // Discover starting mid-.text (simulates CPL=0 execution after blocks were already translated).
    assert(dse_compat_discover_at_va(0, mg_wl.image_base + 0x195000ULL, mock_read_va, &mg_wl, new_gvas, 16, &n_new));
    assert(n_new >= 2);
    assert(dse_compat_match_hook(mg_wl.image_base + 0x19b198ULL, NULL));
    assert(dse_compat_match_hook(mg_wl.image_base + 0x19a460ULL, NULL));
    // Re-running on same module must hit fast cache (no new hooks, needs_slow_path == false for non-hook).
    assert(!dse_compat_needs_slow_path(0, mg_wl.image_base + 0x2000ULL));
    assert(dse_compat_needs_slow_path(0, mg_wl.image_base + 0x19b198ULL));
    assert(!dse_compat_discover_at_va(0, mg_wl.image_base + 0x2000ULL, mock_read_va, &mg_wl, new_gvas, 16, &n_new));
    // CPL=3 must never trigger slow path.
    assert(!dse_compat_needs_slow_path(3, mg_wl.image_base + 0x19b198ULL));

    // Discover CI.dll mid-.text (simulate relocated mapped image: relocate known-root table pb pointers
    // in a temporary relocated copy just like the Windows kernel loader does, leaving ci_img untouched).
    uint8_t *ci_reloc = malloc(ci_img_sz);
    assert(ci_reloc != NULL);
    memcpy(ci_reloc, ci_img, ci_img_sz);
    uint64_t ci_base = mg_ci.image_base;
    for (uint32_t k = 0; k < 19; k++) {
        uint64_t pb = 0;
        memcpy(&pb, ci_reloc + 0xfa140u + k * 0x28u + 0x18u, 8);
        if (pb >= 0x180000000ULL && pb < 0x180000000ULL + ci_img_sz) {
            pb = ci_base + (pb - 0x180000000ULL);
            memcpy(ci_reloc + 0xfa140u + k * 0x28u + 0x18u, &pb, 8);
        }
    }
    MockGuest mg_ci_reloc = { .base_ptr = ci_reloc, .image_base = ci_base, .image_size = ci_img_sz };
    assert(dse_compat_discover_at_va(0, ci_base + 0x1000ULL, mock_read_va, &mg_ci_reloc, new_gvas, 16, &n_new));
    assert(n_new >= 7);
    assert(dse_compat_match_hook(ci_base + 0x5c800ULL, NULL));
    assert(dse_compat_match_hook(ci_base + 0x94c20ULL, NULL));
    DseHookEntry root_hook, vsig_hook;
    assert(dse_compat_match_hook(ci_base + 0xdb318ULL, &root_hook));
    assert(root_hook.kind == DSE_HOOK_CI_LOOKUP_ROOT);
    assert(dse_compat_match_hook(ci_base + 0x93748ULL, &vsig_hook));
    assert(vsig_hook.kind == DSE_HOOK_CI_VERIFY_SIG);

    // Bug #5 regression: DSE_HOOK_CI_LOOKUP_ROOT + DSE_HOOK_CI_VERIFY_SIG must PASSTHROUGH in
    // PERMISSIVE mode, and in WHITELIST mode return ci_base + 0xfa230 (flags=0x20, rid=13) and
    // verify the real TBSCertificate RSA-SHA256 self-signature ONLY for viogpu_test.cer's SPKI.
    uint64_t root_ret = 0x1234;
    assert(dse_compat_eval_call_ret(&root_hook, 0, 0, 0, 0, 0, mock_read_va, &mg_ci_reloc, &root_ret) == DSE_DECISION_PASSTHROUGH);
    assert(root_ret == 0);
    assert(dse_compat_eval_call_ret(&vsig_hook, 0x800Cu, 0, 32, 0, 0, mock_read_va, &mg_ci_reloc, &root_ret) == DSE_DECISION_PASSTHROUGH);
    // Extract exact 294-byte DER SPKI, TBSCertificate SHA-256, & 256-byte RSA sig from viogpu_test.cer.
    const char *cer_path = "/Users/admin/.gemini/antigravity/scratch/viogpu3d-neptune-macos-pack/drivers/win2022-pkg/viogpu_test.cer";
    size_t cer_len = 0;
    uint8_t *cer_der = load_file(cer_path, &cer_len);
    if (cer_der) {
        // Parse outer Certificate SEQUENCE { TBSCertificate, signatureAlgorithm, signatureValue }.
        assert(cer_len > 8 && cer_der[0] == 0x30 && cer_der[1] == 0x82);
        size_t outer_hdr = 4;
        assert(cer_der[outer_hdr] == 0x30 && cer_der[outer_hdr + 1] == 0x82);
        size_t tbs_len = 4 + (((size_t)cer_der[outer_hdr + 2] << 8) | cer_der[outer_hdr + 3]);
        const uint8_t *tbs_ptr = cer_der + outer_hdr;
        uint8_t tbs_sha[32];
        dse_sha256(tbs_ptr, tbs_len, tbs_sha);
        size_t sig_alg_off = outer_hdr + tbs_len;
        assert(cer_der[sig_alg_off] == 0x30);
        size_t sig_alg_len = 2 + cer_der[sig_alg_off + 1];
        size_t sig_bs_off = sig_alg_off + sig_alg_len;
        assert(cer_der[sig_bs_off] == 0x03 && cer_der[sig_bs_off + 1] == 0x82);
        size_t sig_bs_len = ((size_t)cer_der[sig_bs_off + 2] << 8) | cer_der[sig_bs_off + 3];
        assert(sig_bs_len == 257 && cer_der[sig_bs_off + 4] == 0x00);
        const uint8_t *sig_ptr = cer_der + sig_bs_off + 5;

        // Locate RSA-2048 SubjectPublicKeyInfo ASN.1 header inside viogpu_test.cer DER.
        static const uint8_t spki_hdr[] = { 0x30,0x82,0x01,0x22,0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01,0x05,0x00 };
        const uint8_t *spki_ptr = NULL;
        for (size_t off = 0; off + 294 <= cer_len; off++) {
            if (memcmp(cer_der + off, spki_hdr, sizeof spki_hdr) == 0) {
                spki_ptr = cer_der + off;
                break;
            }
        }
        assert(spki_ptr != NULL);
        uint8_t spki_sha[32];
        dse_sha256(spki_ptr, 294, spki_sha);
        assert(memcmp(spki_sha, DSE_VIOGPU_TEST_SPKI_SHA256, 32) == 0);
        uint8_t bad_spki[294];
        memcpy(bad_spki, spki_ptr, 294);
        bad_spki[200] ^= 0x01u;
        uint64_t blob_va = 0xFFFFB00001000000ULL, spki_va = 0xFFFFB00001001000ULL;
        uint8_t spki_blob[16];
        memset(spki_blob, 0, sizeof spki_blob);
        uint32_t spki_cb = 294;
        memcpy(spki_blob, &spki_cb, 4);
        memcpy(spki_blob + 8, &spki_va, 8);
        MultiMockGuest mg_spki = {
            .segs = {
                { spki_blob, blob_va, sizeof spki_blob },
                { spki_ptr, spki_va, 294 },
            },
            .nsegs = 2,
        };
        dse_compat_set_mode(DSE_MODE_WHITELIST);
        assert(dse_compat_eval_call_ret(&root_hook, blob_va, 0, 0, 0, 0, multi_read_va, &mg_spki, &root_ret) == DSE_DECISION_ALLOW);
        assert(root_ret == ci_base + 0xfa230ULL);

        // Verify companion DSE_HOOK_CI_VERIFY_SIG checks arg5 == ci_base + 0xfa240 + real RSA-SHA256 digest sig.
        uint64_t hash_va = 0xFFFFB00002000000ULL, sblob_va = 0xFFFFB00002001000ULL;
        uint64_t sbytes_va = 0xFFFFB00002002000ULL, vrsp_va = 0xFFFFB00002003000ULL;
        uint8_t sblob[16];
        memset(sblob, 0, sizeof sblob);
        uint32_t sig_cb = 256;
        memcpy(sblob, &sig_cb, 4);
        memcpy(sblob + 8, &sbytes_va, 8);
        uint8_t v_rsp[0x40];
        memset(v_rsp, 0, sizeof v_rsp);
        uint64_t syn_pk_va = ci_base + 0xfa240ULL;
        memcpy(v_rsp + 0x28, &syn_pk_va, 8);
        uint8_t bad_tbs_sha[32], bad_sig[256];
        memcpy(bad_tbs_sha, tbs_sha, 32); bad_tbs_sha[0] ^= 0x01u;
        memcpy(bad_sig, sig_ptr, 256); bad_sig[128] ^= 0x01u;
        MultiMockGuest mg_vsig = {
            .segs = {
                { tbs_sha, hash_va, 32 },
                { sblob, sblob_va, sizeof sblob },
                { sig_ptr, sbytes_va, 256 },
                { v_rsp, vrsp_va, sizeof v_rsp },
            },
            .nsegs = 4,
        };
        assert(dse_compat_eval_call_ret(&vsig_hook, 0x800Cu, hash_va, 32, sblob_va, vrsp_va, multi_read_va, &mg_vsig, &root_ret) == DSE_DECISION_ALLOW);
        assert(root_ret == 0);
        // Non-synthetic pubkey blob -> immediate PASSTHROUGH (normal ci.dll verification).
        uint64_t other_pk_va = ci_base + 0xfa150ULL;
        memcpy(v_rsp + 0x28, &other_pk_va, 8);
        assert(dse_compat_eval_call_ret(&vsig_hook, 0x800Cu, hash_va, 32, sblob_va, vrsp_va, multi_read_va, &mg_vsig, &root_ret) == DSE_DECISION_PASSTHROUGH);
        memcpy(v_rsp + 0x28, &syn_pk_va, 8);
        // 1-bit flipped TBSCertificate hash -> PASSTHROUGH.
        mg_vsig.segs[0].buf = bad_tbs_sha;
        assert(dse_compat_eval_call_ret(&vsig_hook, 0x800Cu, hash_va, 32, sblob_va, vrsp_va, multi_read_va, &mg_vsig, &root_ret) == DSE_DECISION_PASSTHROUGH);
        // 1-bit flipped RSA signature -> PASSTHROUGH.
        mg_vsig.segs[0].buf = tbs_sha;
        mg_vsig.segs[2].buf = bad_sig;
        assert(dse_compat_eval_call_ret(&vsig_hook, 0x800Cu, hash_va, 32, sblob_va, vrsp_va, multi_read_va, &mg_vsig, &root_ret) == DSE_DECISION_PASSTHROUGH);
        mg_vsig.segs[2].buf = sig_ptr;

        // 1-bit flipped SPKI -> PASSTHROUGH.
        mg_spki.segs[1].buf = bad_spki;
        assert(dse_compat_eval_call_ret(&root_hook, blob_va, 0, 0, 0, 0, multi_read_va, &mg_spki, &root_ret) == DSE_DECISION_PASSTHROUGH);
        assert(root_ret == 0);
        // Cleared whitelist -> both LOOKUP_ROOT and VERIFY_SIG fail closed (PASSTHROUGH).
        mg_spki.segs[1].buf = spki_ptr;
        dse_compat_clear_whitelist();
        assert(dse_compat_eval_call_ret(&root_hook, blob_va, 0, 0, 0, 0, multi_read_va, &mg_spki, &root_ret) == DSE_DECISION_PASSTHROUGH);
        assert(dse_compat_eval_call_ret(&vsig_hook, 0x800Cu, hash_va, 32, sblob_va, vrsp_va, multi_read_va, &mg_vsig, &root_ret) == DSE_DECISION_PASSTHROUGH);
        // Explicit SPKI add -> both ALLOW again.
        assert(dse_compat_add_spki_sha256(spki_sha));
        assert(dse_compat_eval_call_ret(&root_hook, blob_va, 0, 0, 0, 0, multi_read_va, &mg_spki, &root_ret) == DSE_DECISION_ALLOW);
        assert(root_ret == ci_base + 0xfa230ULL);
        assert(dse_compat_eval_call_ret(&vsig_hook, 0x800Cu, hash_va, 32, sblob_va, vrsp_va, multi_read_va, &mg_vsig, &root_ret) == DSE_DECISION_ALLOW);
        dse_compat_seed_default_whitelist();
        dse_compat_set_mode(DSE_MODE_PERMISSIVE);
        free(cer_der);
        printf("  Bug #5 DSE_HOOK_CI_LOOKUP_ROOT + VERIFY_SIG real RSA-SHA256 allow/reject/clear/re-add verified\n");
    }
    free(ci_reloc);

    // Bug #2 regression: Win11 26H2 CI.dll lazy init (LIST_ENTRY at +0x46828 inside CiValidateImageHeader -> 0x55a1c).
    // Must stay false while Flink == 0, then return true after lazy init populates Flink + 2 calls complete.
    dse_compat_reset_runtime();
    uint64_t saved_flink = 0, zero_flink = 0;
    memcpy(&saved_flink, ci_img + 0x46828, 8);
    memcpy(ci_img + 0x46828, &zero_flink, 8);
    assert(!dse_compat_ci_ready_for_stub(ci_base, 0x5c800u, mock_read_va, &mg_ci));
    assert(!dse_compat_ci_ready_for_stub(ci_base, 0x5c800u, mock_read_va, &mg_ci));
    uint64_t init_flink = ci_base + 0x46828ULL;
    memcpy(ci_img + 0x46828, &init_flink, 8);
    assert(!dse_compat_ci_ready_for_stub(ci_base, 0x5c800u, mock_read_va, &mg_ci)); // call #1 post-init waits for SMP safety
    assert(dse_compat_ci_ready_for_stub(ci_base, 0x5c800u, mock_read_va, &mg_ci));  // call #2+ ready to stub!
    memcpy(ci_img + 0x46828, &saved_flink, 8); // restore ci_img before RAM immutability SHA-256 check

    // Test dynamic SeCiCallbacks fallback directly.
    dse_compat_reset_runtime();
    // Register CI module first with paged-out CiInitialize page so static extraction misses.
    mg_ci.skip_page = true;
    mg_ci.skip_va = ci_base + 0x559c0ULL;
    dse_compat_discover_at_va(0, ci_base + 0x1000ULL, mock_read_va, &mg_ci, new_gvas, 16, &n_new);
    mg_ci.skip_page = false;
    uint8_t fake_cb[0x118];
    memset(fake_cb, 0, sizeof fake_cb);
    uint32_t cb_sz = 0x118;
    uint64_t fn_hdr = ci_base + 0x5c800ULL, fn_data = ci_base + 0x94c20ULL;
    memcpy(fake_cb + 0x00, &cb_sz, 4);
    memcpy(fake_cb + 0x20, &fn_hdr, 8);
    memcpy(fake_cb + 0x28, &fn_data, 8);
    MockGuest mg_cb = { .base_ptr = fake_cb, .image_base = 0xFFFFF80199000000ULL, .image_size = sizeof fake_cb };
    dse_compat_note_ci_callbacks(ci_base, mg_cb.image_base, mock_read_va, &mg_cb, new_gvas, 16, &n_new);
    assert(n_new == 2);
    assert(dse_compat_match_hook(fn_hdr, NULL) && dse_compat_match_hook(fn_data, NULL));

    // Bug #1 regression: re-noting SeCiCallbacks when hooks are already registered (added == 0)
    // must clear g_se_ci_callbacks_gva immediately so non-hook ci.dll blocks stay on the fast path.
    dse_compat_note_ci_callbacks(ci_base, mg_cb.image_base, mock_read_va, &mg_cb, new_gvas, 16, &n_new);
    assert(n_new == 0);
    assert(!dse_compat_needs_slow_path(0, ci_base + 0x2000ULL));

    // Bug #1 regression: invalid/unreadable SeCiCallbacks AND persistently incomplete module must both
    // clear after bounded retries (no permanent slow-path livelock).
    dse_compat_reset_runtime();
    mg_ci.skip_page = true;
    mg_ci.skip_va = ci_base + 0x559c0ULL;
    dse_compat_discover_at_va(0, ci_base + 0x1000ULL, mock_read_va, &mg_ci, new_gvas, 16, &n_new);
    uint8_t bad_cb[0x30];
    memset(bad_cb, 0, sizeof bad_cb);
    MockGuest mg_bad_cb = { .base_ptr = bad_cb, .image_base = 0xFFFFF801AA000000ULL, .image_size = sizeof bad_cb };
    for (int t = 0; t < 20; t++)
        dse_compat_note_ci_callbacks(ci_base, mg_bad_cb.image_base, mock_read_va, &mg_bad_cb, new_gvas, 16, &n_new);
    for (int t = 0; t < 520; t++)
        dse_compat_discover_at_va(0, ci_base + 0x2000ULL, mock_read_va, &mg_ci, new_gvas, 16, &n_new);
    mg_ci.skip_page = false;
    assert(!dse_compat_needs_slow_path(0, ci_base + 0x2000ULL));

    // Restore valid hooks before stub-cache & mode-change invalidation check.
    dse_compat_note_ci_callbacks(ci_base, mg_cb.image_base, mock_read_va, &mg_cb, new_gvas, 16, &n_new);
    assert(n_new == 2);

    // Stub cache, per-RIP eviction, & mode-change invalidation check.
    dse_compat_record_stub(0, 1, fn_hdr, 0xF00000010000ULL, 0xF00000010040ULL);
    dse_compat_record_stub(0, 1, fn_data, 0xF00000011000ULL, 0xF00000011040ULL);
    assert(dse_compat_is_stub_arm(0xF00000010000ULL));
    assert(dse_compat_is_stub_arm(0xF00000010040ULL));
    uint64_t aa = 0, pa = 0;
    assert(dse_compat_lookup_stub(0, 1, fn_hdr, &aa, &pa) && aa == 0xF00000010000ULL && pa == 0xF00000010040ULL);
    dse_compat_evict_stubs_for_rip(fn_hdr);
    assert(!dse_compat_lookup_stub(0, 1, fn_hdr, &aa, &pa));
    assert(!dse_compat_is_stub_arm(0xF00000010000ULL));
    assert(dse_compat_lookup_stub(0, 1, fn_data, &aa, &pa) && aa == 0xF00000011000ULL);
    dse_compat_set_mode(DSE_MODE_OFF);
    assert(!dse_compat_enabled());
    assert(!dse_compat_is_stub_arm(0xF00000011000ULL));
    assert(g_inval_cnt >= 2);

    // Byte-for-byte guest RAM immutability assertion.
    dse_sha256(wl, wl_len, wl_post);
    dse_sha256(ci, ci_len, ci_post);
    dse_sha256(wl_img, wl_img_sz, wl_img_post);
    dse_sha256(ci_img, ci_img_sz, ci_img_post);
    assert(memcmp(wl_pre, wl_post, 32) == 0);
    assert(memcmp(ci_pre, ci_post, 32) == 0);
    assert(memcmp(wl_img_pre, wl_img_post, 32) == 0);
    assert(memcmp(ci_img_pre, ci_img_post, 32) == 0);

    DseCompatStats st;
    dse_compat_get_stats(&st);
    assert(st.ram_writes == 0);

    free(wl_img); free(ci_img); free(wl); free(ci);
    printf("PASS real Win11 26H2/25H2 winload.efi + CI.dll scan, dynamic SeCiCallbacks, and RAM immutability\n");
}

static bool reset_during_read_va(void *opaque, uint64_t va, void *out, size_t len) {
    dse_compat_reset_runtime();
    return mock_read_va(opaque, va, out, len);
}

static void build_synth_ci_short(uint8_t img[0x2000], uint32_t *out_hdr_rva, uint32_t *out_data_rva) {
    memset(img, 0, 0x2000);
    img[0] = 'M'; img[1] = 'Z';
    uint32_t lfanew = 0x80; memcpy(img + 0x3C, &lfanew, 4);
    memcpy(img + lfanew, "PE\0\0", 4);
    uint16_t mach = 0x8664, nsec = 1, optsz = 0xF0, omagic = 0x20B;
    memcpy(img + lfanew + 4, &mach, 2);
    memcpy(img + lfanew + 6, &nsec, 2);
    memcpy(img + lfanew + 20, &optsz, 2);
    memcpy(img + lfanew + 24, &omagic, 2);
    uint32_t img_sz = 0x2000, hdr_sz = 0x400, num_dd = 16;
    memcpy(img + lfanew + 24 + 56, &img_sz, 4);
    memcpy(img + lfanew + 24 + 60, &hdr_sz, 4);
    memcpy(img + lfanew + 24 + 108, &num_dd, 4);
    // Export directory at RVA 0x1000, size 0x100.
    uint32_t edir_rva = 0x1000, edir_sz = 0x100;
    memcpy(img + lfanew + 24 + 112, &edir_rva, 4);
    memcpy(img + lfanew + 24 + 116, &edir_sz, 4);
    // .text section at RVA 0x1000, size 0x1000 (end of image 0x2000), RWX/RX.
    uint32_t sec = lfanew + 24 + optsz;
    memcpy(img + sec, ".text", 5);
    uint32_t svsz = 0x1000, sva = 0x1000, srsz = 0x1000, sraw = 0x1000, schars = 0x60000020u;
    memcpy(img + sec + 8, &svsz, 4);
    memcpy(img + sec + 12, &sva, 4);
    memcpy(img + sec + 16, &srsz, 4);
    memcpy(img + sec + 20, &sraw, 4);
    memcpy(img + sec + 36, &schars, 4);
    // Export table with single "CiInitialize" at RVA 0x1200.
    uint32_t one = 1, name_rva = 0x1060, afuncs = 0x1040, anames = 0x1044, aords = 0x1048, fn_rva = 0x1200;
    uint16_t ord0 = 0;
    memcpy(img + edir_rva + 12, &name_rva, 4);
    memcpy(img + edir_rva + 20, &one, 4);
    memcpy(img + edir_rva + 24, &one, 4);
    memcpy(img + edir_rva + 28, &afuncs, 4);
    memcpy(img + edir_rva + 32, &anames, 4);
    memcpy(img + edir_rva + 36, &aords, 4);
    memcpy(img + afuncs, &fn_rva, 4);
    uint32_t exp_name_rva = 0x1070;
    memcpy(img + anames, &exp_name_rva, 4);
    memcpy(img + aords, &ord0, 2);
    strcpy((char *)(img + name_rva), "ci.dll");
    strcpy((char *)(img + exp_name_rva), "CiInitialize");
    // Place CiInitialize at 0x1200 calling CipInitialize at 0x1F80 (only 0x80 bytes before end of image, < 0x600!).
    uint32_t cip_rva = 0x1F80, hdr_rva = 0x1100, data_rva = 0x1120;
    img[fn_rva] = 0xE8;
    int32_t call_rel = (int32_t)(cip_rva - (fn_rva + 5));
    memcpy(img + fn_rva + 1, &call_rel, 4);
    img[fn_rva + 5] = 0xC3;
    // CipInitialize: lea rax,[rip+disp]; mov [rcx+0x20],rax; lea rax,[rip+disp]; mov [rcx+0x28],rax; ret
    uint32_t p = cip_rva;
    img[p++] = 0x48; img[p++] = 0x8D; img[p++] = 0x05;
    int32_t d1 = (int32_t)(hdr_rva - (p + 4)); memcpy(img + p, &d1, 4); p += 4;
    img[p++] = 0x48; img[p++] = 0x89; img[p++] = 0x41; img[p++] = 0x20;
    img[p++] = 0x48; img[p++] = 0x8D; img[p++] = 0x05;
    int32_t d2 = (int32_t)(data_rva - (p + 4)); memcpy(img + p, &d2, 4); p += 4;
    img[p++] = 0x48; img[p++] = 0x89; img[p++] = 0x41; img[p++] = 0x28;
    img[p++] = 0xC3;
    *out_hdr_rva = hdr_rva;
    *out_data_rva = data_rva;
}

static void build_synth_other_pe(uint8_t img[0x2000]) {
    memset(img, 0, 0x2000);
    img[0] = 'M'; img[1] = 'Z';
    uint32_t lfanew = 0x80; memcpy(img + 0x3C, &lfanew, 4);
    memcpy(img + lfanew, "PE\0\0", 4);
    uint16_t mach = 0x8664, nsec = 1, optsz = 0xF0, omagic = 0x20B;
    memcpy(img + lfanew + 4, &mach, 2);
    memcpy(img + lfanew + 6, &nsec, 2);
    memcpy(img + lfanew + 20, &optsz, 2);
    memcpy(img + lfanew + 24, &omagic, 2);
    uint32_t img_sz = 0x2000, hdr_sz = 0x400, num_dd = 16;
    memcpy(img + lfanew + 24 + 56, &img_sz, 4);
    memcpy(img + lfanew + 24 + 60, &hdr_sz, 4);
    memcpy(img + lfanew + 24 + 108, &num_dd, 4);
    uint32_t sec = lfanew + 24 + optsz;
    memcpy(img + sec, ".text", 5);
    uint32_t svsz = 0x1000, sva = 0x1000, srsz = 0x1000, sraw = 0x1000, schars = 0x60000020u;
    memcpy(img + sec + 8, &svsz, 4);
    memcpy(img + sec + 12, &sva, 4);
    memcpy(img + sec + 16, &srsz, 4);
    memcpy(img + sec + 20, &sraw, 4);
    memcpy(img + sec + 36, &schars, 4);
}

static bool nop_mapped_read_va(void *opaque, uint64_t va, void *out, size_t len) {
    (void)opaque;
    (void)va;
    memset(out, 0x90, len);
    return true;
}

static bool fail_all_read_va(void *opaque, uint64_t va, void *out, size_t len) {
    (void)opaque; (void)va; (void)out; (void)len;
    return false;
}

static void test_pinning_reset_and_short_ci(void) {
    EngineCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    dse_compat_init(NULL, NULL, 0, 0, &ctx, test_inval_cb, NULL);
    dse_compat_set_mode_for_ctx(DSE_MODE_WHITELIST, &ctx);
    assert(ctx.dse_compat_mode == DSE_MODE_WHITELIST);
    dse_compat_set_mode(DSE_MODE_PERMISSIVE);
    dse_compat_sync_ctx_mode(&ctx);
    assert(ctx.dse_compat_mode == DSE_MODE_PERMISSIVE);

    // 1. Short-read CipInitialize (< 0x600 bytes before end-of-image).
    uint8_t short_ci[0x2000];
    uint32_t exp_hdr = 0, exp_data = 0;
    build_synth_ci_short(short_ci, &exp_hdr, &exp_data);
    MockGuest mg_short = { .base_ptr = short_ci, .image_base = 0xFFFFF80150000000ULL, .image_size = sizeof short_ci };
    uint64_t new_gvas[16];
    size_t n_new = 0;
    assert(dse_compat_discover_at_va(0, mg_short.image_base + 0x1200ULL, mock_read_va, &mg_short, new_gvas, 16, &n_new));
    assert(dse_compat_match_hook(mg_short.image_base + exp_hdr, NULL));
    assert(dse_compat_match_hook(mg_short.image_base + exp_data, NULL));

    // 2. Module pinning: >512 synthetic DSE_MOD_OTHER modules must not evict pinned CI module.
    uint8_t other_pe[0x2000];
    build_synth_other_pe(other_pe);
    for (uint32_t i = 0; i < 530; i++) {
        uint64_t base = 0xFFFFF80200000000ULL + (uint64_t)i * 0x10000ULL;
        MockGuest mg_o = { .base_ptr = other_pe, .image_base = base, .image_size = sizeof other_pe };
        (void)dse_compat_discover_at_va(0, base + 0x1000ULL, mock_read_va, &mg_o, new_gvas, 16, &n_new);
    }
    assert(!dse_compat_needs_slow_path(0, mg_short.image_base + 0x1300ULL));
    // 2c. Once CI.dll is fully hooked (g_ci_settled == 1), unrelated CPL=0 VAs skip slow-path immediately.
    assert(!dse_compat_needs_slow_path(0, 0xFFFFF80600001234ULL));
    assert(dse_compat_needs_slow_path(0, mg_short.image_base + exp_hdr));

    // 2b. Negative-page & negative-range cache safety before CI settles:
    //   - Unreadable page 0 must NOT be negative-cached.
    //   - Walk stopped at unmapped boundary caches only the starting page (no range blacklist).
    //   - Full mapped walk without MZ caches the entire contiguous range.
    dse_compat_reset_runtime();
    uint64_t unmapped_va = 0xFFFFF80510000100ULL;
    assert(!dse_compat_discover_at_va(0, unmapped_va, fail_all_read_va, NULL, new_gvas, 16, &n_new));
    assert(dse_compat_needs_slow_path(0, unmapped_va));

    uint8_t non_pe[0x4000];
    memset(non_pe, 0x90, sizeof non_pe);
    uint64_t neg_va = 0xFFFFF80500003234ULL;
    uint64_t neg_earlier_va = 0xFFFFF80500001234ULL;
    MockGuest mg_neg = { .base_ptr = non_pe, .image_base = 0xFFFFF80500000000ULL, .image_size = sizeof non_pe };
    assert(dse_compat_needs_slow_path(0, neg_va));
    assert(!dse_compat_discover_at_va(0, neg_va, mock_read_va, &mg_neg, new_gvas, 16, &n_new));
    assert(!dse_compat_needs_slow_path(0, neg_va));
    assert(dse_compat_needs_slow_path(0, neg_earlier_va)); // boundary-stopped walk must NOT blacklist range

    uint64_t full_va = 0xFFFFF80522000234ULL;
    uint64_t full_earlier_va = 0xFFFFF80521000234ULL; // 16 MiB below full_va (< 32 MiB walk)
    assert(!dse_compat_discover_at_va(0, full_va, nop_mapped_read_va, NULL, new_gvas, 16, &n_new));
    assert(!dse_compat_needs_slow_path(0, full_va));
    assert(!dse_compat_needs_slow_path(0, full_earlier_va));
    dse_compat_reset_runtime();
    assert(dse_compat_needs_slow_path(0, neg_va));
    assert(dse_compat_needs_slow_path(0, full_va));
    assert(dse_compat_needs_slow_path(0, full_earlier_va));

    // 3. g_runtime_gen reset guard: reset inside read_va during note_ci_callbacks must abort stale hook write-back.
    dse_compat_reset_runtime();
    mg_short.skip_page = true;
    mg_short.skip_va = mg_short.image_base + 0x1200ULL;
    (void)dse_compat_discover_at_va(0, mg_short.image_base + 0x1000ULL, mock_read_va, &mg_short, new_gvas, 16, &n_new);
    mg_short.skip_page = false;
    uint8_t fake_cb[0x118];
    memset(fake_cb, 0, sizeof fake_cb);
    uint32_t cb_sz = 0x118;
    uint64_t fn_hdr = mg_short.image_base + 0x1100ULL, fn_data = mg_short.image_base + 0x1120ULL;
    memcpy(fake_cb + 0x00, &cb_sz, 4);
    memcpy(fake_cb + 0x20, &fn_hdr, 8);
    memcpy(fake_cb + 0x28, &fn_data, 8);
    MockGuest mg_cb = { .base_ptr = fake_cb, .image_base = 0xFFFFF80199000000ULL, .image_size = sizeof fake_cb };
    n_new = 99;
    dse_compat_note_ci_callbacks(mg_short.image_base, mg_cb.image_base, reset_during_read_va, &mg_cb, new_gvas, 16, &n_new);
    assert(n_new == 0);
    assert(!dse_compat_match_hook(fn_hdr, NULL));
    assert(!dse_compat_match_hook(fn_data, NULL));

    // 3b. Lock-free stub fast path: record -> hit -> evict -> miss.
    dse_compat_record_stub(0, 1, 0xFFFFF80150001100ULL, 0xF00000090000ULL, 0xF00000090040ULL);
    assert(dse_compat_is_stub_arm(0xF00000090000ULL));
    assert(dse_compat_is_stub_arm(0xF00000090040ULL));
    assert(!dse_compat_is_stub_arm(0xF00000090080ULL));
    dse_compat_evict_stubs_for_rip(0xFFFFF80150001100ULL);
    assert(!dse_compat_is_stub_arm(0xF00000090000ULL));

    printf("PASS module pinning (>512), negative-page cache, lock-free stubs, set_mode_for_ctx, g_runtime_gen reset guard, and short CipInitialize scan\n");
}

static EngineCtx g_smp_ctx;
static uint8_t g_smp_other_pe[0x2000];

static void *smp_worker(void *arg) {
    int id = *(int *)arg;
    for (int i = 0; i < 2000; i++) {
        (void)dse_compat_needs_slow_path(0, 0xFFFFF80140000000ULL + (uint64_t)((id * 4096 + i * 16) & 0xFFFF));
        (void)dse_compat_match_hook(0xFFFFF8014005C800ULL, NULL);
        if ((i & 7) == 0) {
            uint64_t arm = 0xF00000020000ULL + (uint64_t)(id * 0x1000 + (i & 0x7F) * 16);
            dse_compat_record_stub(0, (uint32_t)(i & 0x7F), 0xFFFFF8014005C800ULL + (uint64_t)(i & 0xF), arm, arm + 8);
            (void)dse_compat_is_stub_arm(arm);
        }
        if ((i & 63) == 0) {
            uint64_t base = 0xFFFFF80300000000ULL + (uint64_t)((id * 32 + (i >> 6)) * 0x10000ULL);
            MockGuest mg = { .base_ptr = g_smp_other_pe, .image_base = base, .image_size = sizeof g_smp_other_pe };
            (void)dse_compat_discover_at_va(0, base + 0x1000ULL, mock_read_va, &mg, NULL, 0, NULL);
        }
        if ((i & 127) == 0) {
            dse_compat_flush_stubs();
            dse_compat_set_mode_for_ctx(((i >> 7) + id) & 1 ? DSE_MODE_WHITELIST : DSE_MODE_PERMISSIVE, &g_smp_ctx);
            dse_compat_sync_ctx_mode(&g_smp_ctx);
        }
    }
    return NULL;
}

static void test_smp_concurrency(void) {
    memset(&g_smp_ctx, 0, sizeof g_smp_ctx);
    build_synth_other_pe(g_smp_other_pe);
    dse_compat_init(NULL, NULL, 0, 0, &g_smp_ctx, test_inval_cb, NULL);
    dse_compat_set_mode_for_ctx(DSE_MODE_WHITELIST, &g_smp_ctx);
    pthread_t th[4];
    int ids[4] = {0, 1, 2, 3};
    for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, smp_worker, &ids[i]) == 0);
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
    dse_compat_set_mode_for_ctx(DSE_MODE_OFF, &g_smp_ctx);
    assert(g_smp_ctx.dse_compat_mode == DSE_MODE_OFF);
    printf("PASS SMP concurrent read/hook/stub/mode/recycle stress\n");
}

static uint32_t g_vm3d_inval_calls;
static void vm3d_inval_cb(void *opaque, uint64_t gva) {
    (void)opaque;
    (void)gva;
    g_vm3d_inval_calls++;
}

static void test_vm3d_vsync_unit(void) {
    // Prepare a 2-page guest buffer with VSYNC_BUG_SIG straddling the page boundary.
    uint8_t guest[8192];
    memset(guest, 0x90, sizeof guest);
    const uint64_t base = 0xFFFFF80010000000ULL;
    const size_t sig_off = 4096 - 16; // +09 at 0xFF9 (page 0), +30 at 0x100E (page 1)
    memcpy(guest + sig_off, DSE_VM3D_VSYNC_BUG_SIG, 32);

    // Also place a near-miss copy (1 byte flipped) in page 1 well after the first.
    const size_t bad_off = 4096 + 128;
    memcpy(guest + bad_off, DSE_VM3D_VSYNC_BUG_SIG, 32);
    guest[bad_off + 2] ^= 0x01; // corrupt add r12, r14

    uint8_t sha_before[32], sha_after[32];
    dse_sha256(guest, sizeof guest, sha_before);

    // Default ON even when DSE_COMPAT=0.
    unsetenv("LC_HVDBT_DSE_COMPAT");
    unsetenv("LC_HVDBT_VM3D_VSYNC_FIX");
    g_vm3d_inval_calls = 0;
    dse_compat_init(NULL, NULL, 0, 0, NULL, vm3d_inval_cb, NULL);
    assert(dse_compat_get_mode() == DSE_MODE_OFF);
    assert(dse_vm3d_vsync_fix_enabled() == true);

    MockGuest mg = { .base_ptr = guest, .image_base = base, .image_size = sizeof guest };

    // Site 1 (+9): cmovbe -> cmova on local copy only (cross-page read).
    uint8_t local1[4] = { 0x48, 0x0F, 0x46, 0xC1 };
    assert(dse_vm3d_vsync_patch_insn(0, false, base + sig_off + 9, local1, sizeof local1, mock_read_va, &mg));
    assert(local1[0] == 0x48 && local1[1] == 0x0F && local1[2] == 0x47 && local1[3] == 0xC1);

    // Site 2 (+30): jle -> jge on local copy only (cross-page read back into page 0).
    uint8_t local2[2] = { 0x7E, 0x1F };
    assert(dse_vm3d_vsync_patch_insn(0, false, base + sig_off + 30, local2, sizeof local2, mock_read_va, &mg));
    assert(local2[0] == 0x7D && local2[1] == 0x1F);

    // Second placement with Site 1 itself on page 1 (0x1001) reading back into page 0 (0xFF8).
    const size_t sig_off2 = 4096 - 8;
    uint8_t guest2[8192];
    memset(guest2, 0x90, sizeof guest2);
    memcpy(guest2 + sig_off2, DSE_VM3D_VSYNC_BUG_SIG, 32);
    uint8_t g2_before[32], g2_after[32];
    dse_sha256(guest2, sizeof guest2, g2_before);
    MockGuest mg2 = { .base_ptr = guest2, .image_base = base, .image_size = sizeof guest2 };
    uint8_t l1b[4] = { 0x48, 0x0F, 0x46, 0xC1 };
    assert(dse_vm3d_vsync_patch_insn(0, false, base + sig_off2 + 9, l1b, sizeof l1b, mock_read_va, &mg2));
    assert(l1b[2] == 0x47);
    dse_sha256(guest2, sizeof guest2, g2_after);
    assert(memcmp(g2_before, g2_after, 32) == 0);

    // Unmapped preceding page must fail cleanly without modifying local bytes.
    mg.skip_page = true;
    mg.skip_va = base;
    uint8_t lu[2] = { 0x7E, 0x1F };
    assert(!dse_vm3d_vsync_patch_insn(0, false, base + sig_off + 30, lu, sizeof lu, mock_read_va, &mg));
    assert(lu[0] == 0x7E && lu[1] == 0x1F);
    mg.skip_page = false;

    // CPL=3, compat32, short max_len, wraparound pc, and 1-byte mismatch must all be untouched.
    uint8_t lc[4] = { 0x48, 0x0F, 0x46, 0xC1 };
    assert(!dse_vm3d_vsync_patch_insn(3, false, base + sig_off + 9, lc, sizeof lc, mock_read_va, &mg));
    assert(!dse_vm3d_vsync_patch_insn(0, true, base + sig_off + 9, lc, sizeof lc, mock_read_va, &mg));
    assert(!dse_vm3d_vsync_patch_insn(0, false, base + sig_off + 9, lc, 3, mock_read_va, &mg));
    assert(!dse_vm3d_vsync_patch_insn(0, false, 4, lc, sizeof lc, mock_read_va, &mg));
    assert(!dse_vm3d_vsync_patch_insn(0, false, base + bad_off + 9, lc, sizeof lc, mock_read_va, &mg));
    assert(lc[2] == 0x46);
    uint8_t lbad2[2] = { 0x7E, 0x1F };
    assert(!dse_vm3d_vsync_patch_insn(0, false, 16, lbad2, sizeof lbad2, mock_read_va, &mg));
    assert(!dse_vm3d_vsync_patch_insn(0, false, base + bad_off + 30, lbad2, sizeof lbad2, mock_read_va, &mg));
    assert(lbad2[0] == 0x7E);

    // Hit counters reflect the exact 2 site1 hits + 1 site2 hit.
    uint64_t s1 = 0, s2 = 0;
    dse_vm3d_vsync_get_stats(&s1, &s2);
    assert(s1 == 2 && s2 == 1);

    // API toggle off invalidates CPL0 blocks & disables patching; toggle on restores.
    dse_vm3d_vsync_fix_set_enabled(false);
    assert(!dse_vm3d_vsync_fix_enabled());
    assert(g_vm3d_inval_calls == 1);
    uint8_t loff[4] = { 0x48, 0x0F, 0x46, 0xC1 };
    assert(!dse_vm3d_vsync_patch_insn(0, false, base + sig_off + 9, loff, sizeof loff, mock_read_va, &mg));
    assert(loff[2] == 0x46);

    dse_vm3d_vsync_fix_set_enabled(true);
    assert(dse_vm3d_vsync_fix_enabled());
    assert(g_vm3d_inval_calls == 2);

    // Env toggle LC_HVDBT_VM3D_VSYNC_FIX=0 disables even when DSE_COMPAT=0.
    setenv("LC_HVDBT_VM3D_VSYNC_FIX", "0", 1);
    dse_vm3d_vsync_fix_init_from_env();
    assert(!dse_vm3d_vsync_fix_enabled());
    assert(g_vm3d_inval_calls == 3);
    dse_compat_init(NULL, NULL, 0, 0, NULL, vm3d_inval_cb, NULL);
    assert(!dse_vm3d_vsync_fix_enabled());
    unsetenv("LC_HVDBT_VM3D_VSYNC_FIX");
    dse_vm3d_vsync_fix_init_from_env();
    assert(dse_vm3d_vsync_fix_enabled());

    // Zero bytes modified in guest memory.
    dse_sha256(guest, sizeof guest, sha_after);
    assert(memcmp(sha_before, sha_after, 32) == 0);
    printf("PASS vm3dmp VSyncThreadProc unit & cross-page/toggle/immutability checks\n");
}

int main(void) {
    test_sha256_vector();
    test_engine_ctx_size();
    test_arm64_stub_execution();
    test_whitelist_real_and_synthetic();
    test_real_win11_binaries();
    test_pinning_reset_and_short_ci();
    test_vm3d_vsync_unit();
    test_smp_concurrency();
    printf("ALL test-dse-compat checks PASSED\n");
    return 0;
}
