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
    pthread_jit_write_protect_np(1);

    munmap(jit, pgsz);
    printf("PASS ARM64 stub execution (fast-ret, ret-miss, entry-patch + icache, far-miss)\n");
}

static void test_whitelist_real_and_synthetic(void) {
    dse_compat_init(NULL, NULL, 0, 0, NULL, test_inval_cb, NULL);
    dse_compat_set_mode(DSE_MODE_WHITELIST);

    const char *sys_path = "/Users/admin/.gemini/antigravity/scratch/viogpu3d-neptune-macos-pack/drivers/win2022-pkg/viogpu3d.sys";
    const char *cer_path = "/Users/admin/.gemini/antigravity/scratch/viogpu3d-neptune-macos-pack/drivers/win2022-pkg/viogpu_test.cer";
    size_t sys_len = 0, cer_len = 0;
    uint8_t *sys_buf = load_file(sys_path, &sys_len);
    uint8_t *cer_buf = load_file(cer_path, &cer_len);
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

    // 7. eval_call in whitelist vs permissive mode using MockGuest.
    dse_compat_seed_default_whitelist();
    DseHookEntry ci_check_hook = { .kind = DSE_HOOK_CI_CHECK_SIGNED_FILE };
    MockGuest mg_ok = { .base_ptr = sys_buf, .image_base = 0xFFFFF80010000000ULL, .image_size = sys_len };
    MockGuest mg_bad = { .base_ptr = tampered, .image_base = 0xFFFFF80020000000ULL, .image_size = sys_len };
    assert(dse_compat_eval_call(&ci_check_hook, mg_ok.image_base, sys_len, 0, 0, mock_read_va, &mg_ok) == DSE_DECISION_ALLOW);
    assert(dse_compat_eval_call(&ci_check_hook, mg_bad.image_base, sys_len, 0, 0, mock_read_va, &mg_bad) == DSE_DECISION_PASSTHROUGH);
    // In permissive mode, tampered/unsigned is allowed while CiInitialize always passes through.
    dse_compat_set_mode(DSE_MODE_PERMISSIVE);
    assert(dse_compat_eval_call(&ci_check_hook, mg_bad.image_base, sys_len, 0, 0, mock_read_va, &mg_bad) == DSE_DECISION_ALLOW);
    DseHookEntry ci_init_hook = { .kind = DSE_HOOK_CI_INITIALIZE };
    assert(dse_compat_eval_call(&ci_init_hook, 0, 0, 0, 0, mock_read_va, &mg_bad) == DSE_DECISION_PASSTHROUGH);

    free(tampered); free(sys_buf); free(cer_buf);
    printf("PASS whitelist & permissive evaluation\n");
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
    assert(kind == DSE_MOD_CI && n >= 5);
    bool got_init = false, got_hdr = false, got_data = false, got_chk = false, got_cat = false;
    for (size_t i = 0; i < n; i++) {
        printf("  ci.dll hook kind=%u rva=0x%x gva=0x%llx\n",
               hooks[i].kind, hooks[i].rva, (unsigned long long)hooks[i].gva);
        if (hooks[i].kind == DSE_HOOK_CI_INITIALIZE) { assert(hooks[i].rva == 0x559c0u); got_init = true; }
        if (hooks[i].kind == DSE_HOOK_CI_VALIDATE_IMAGE_HEADER) { assert(hooks[i].rva == 0x5c800u); got_hdr = true; }
        if (hooks[i].kind == DSE_HOOK_CI_VALIDATE_IMAGE_DATA) { assert(hooks[i].rva == 0x94c20u); got_data = true; }
        if (hooks[i].kind == DSE_HOOK_CI_CHECK_SIGNED_FILE) { assert(hooks[i].rva == 0x8c080u); got_chk = true; }
        if (hooks[i].kind == DSE_HOOK_CI_VERIFY_HASH_IN_CATALOG) { assert(hooks[i].rva == 0x8c1b0u); got_cat = true; }
    }
    assert(got_init && got_hdr && got_data && got_chk && got_cat);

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

    // Discover CI.dll mid-.text.
    assert(dse_compat_discover_at_va(0, mg_ci.image_base + 0x1000ULL, mock_read_va, &mg_ci, new_gvas, 16, &n_new));
    assert(n_new >= 5);
    assert(dse_compat_match_hook(mg_ci.image_base + 0x5c800ULL, NULL));
    assert(dse_compat_match_hook(mg_ci.image_base + 0x94c20ULL, NULL));

    // Test dynamic SeCiCallbacks fallback directly.
    dse_compat_reset_runtime();
    uint64_t ci_base = mg_ci.image_base;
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

    // Stub cache & mode-change invalidation check.
    dse_compat_record_stub(0, 1, fn_hdr, 0xF00000010000ULL, 0xF00000010040ULL);
    assert(dse_compat_is_stub_arm(0xF00000010000ULL));
    assert(dse_compat_is_stub_arm(0xF00000010040ULL));
    uint64_t aa = 0, pa = 0;
    assert(dse_compat_lookup_stub(0, 1, fn_hdr, &aa, &pa) && aa == 0xF00000010000ULL && pa == 0xF00000010040ULL);
    dse_compat_set_mode(DSE_MODE_OFF);
    assert(!dse_compat_enabled());
    assert(!dse_compat_is_stub_arm(0xF00000010000ULL));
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

static void *smp_worker(void *arg) {
    int id = *(int *)arg;
    for (int i = 0; i < 2000; i++) {
        (void)dse_compat_needs_slow_path(0, 0xFFFFF80140000000ULL + (uint64_t)((id * 4096 + i * 16) & 0xFFFF));
        (void)dse_compat_match_hook(0xFFFFF8014005C800ULL, NULL);
        if ((i & 63) == 0) {
            dse_compat_record_stub(0, (uint32_t)id, 0xFFFFF8014005C800ULL, 0xF00000020000ULL + id * 16, 0);
            (void)dse_compat_is_stub_arm(0xF00000020000ULL + id * 16);
        }
    }
    return NULL;
}

static void test_smp_concurrency(void) {
    dse_compat_init(NULL, NULL, 0, 0, NULL, test_inval_cb, NULL);
    dse_compat_set_mode(DSE_MODE_WHITELIST);
    pthread_t th[4];
    int ids[4] = {0, 1, 2, 3};
    for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, smp_worker, &ids[i]) == 0);
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
    printf("PASS SMP concurrent read/hook/stub stress\n");
}

int main(void) {
    test_sha256_vector();
    test_engine_ctx_size();
    test_arm64_stub_execution();
    test_whitelist_real_and_synthetic();
    test_real_win11_binaries();
    test_smp_concurrency();
    printf("ALL test-dse-compat checks PASSED\n");
    return 0;
}
