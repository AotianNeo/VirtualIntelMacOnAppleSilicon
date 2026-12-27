// Translation-layer Split-R/X Driver Signature Compatibility Engine.
// Operates strictly on the host ARM64 code cache — ZERO bytes are written to guest RAM.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    DSE_MODE_OFF = 0,
    DSE_MODE_WHITELIST = 1,
    DSE_MODE_PERMISSIVE = 2,
} DseMode;

typedef enum {
    DSE_MOD_NONE = 0,
    DSE_MOD_OTHER = 1,
    DSE_MOD_WINLOAD = 2,
    DSE_MOD_CI = 3,
    DSE_MOD_NTOSKRNL = 4,
} DseModuleKind;

typedef enum {
    DSE_HOOK_NONE = 0,
    DSE_HOOK_WINLOAD_FILTER_FAILURE = 1,     // ImgpFilterValidationFailure(FileName, Status, Flags)
    DSE_HOOK_WINLOAD_VALIDATE_IMAGE_HASH = 2,// ImgpValidateImageHash(FileName, ImageBase, ImageSize, ...)
    DSE_HOOK_CI_INITIALIZE = 3,              // CI!CiInitialize(CiOptions, BootArgs, Count, SeCiCallbacks, ...)
    DSE_HOOK_CI_VALIDATE_IMAGE_HEADER = 4,   // SeCiCallbacks+0x20
    DSE_HOOK_CI_VALIDATE_IMAGE_DATA = 5,     // SeCiCallbacks+0x28
    DSE_HOOK_CI_CHECK_SIGNED_FILE = 6,       // CI!CiCheckSignedFile(ImageBase, ImageSize, ...)
    DSE_HOOK_CI_VERIFY_HASH_IN_CATALOG = 7,  // CI!CiVerifyHashInCatalog(Hash, HashLen, ...)
    DSE_HOOK_CI_LOOKUP_ROOT = 8,             // CI!MinCryptLookupKnownRoot(pSpkiBlob) -> RootEntry*
    DSE_HOOK_CI_VERIFY_SIG = 9,              // CI!MinCryptVerifySignature(AlgId, Hash, HashLen, SigBlob, PubKeyBlob)
} DseHookKind;

typedef enum {
    DSE_DECISION_PASSTHROUGH = 0, // Run unmodified translated guest instructions
    DSE_DECISION_ALLOW = 1,       // Emit/run ARM64 stub returning STATUS_SUCCESS (0) + x64 RET
} DseDecision;

typedef struct {
    uint64_t gva;
    uint64_t image_base;
    uint32_t image_size;
    uint32_t rva;
    uint32_t kind;   // DseHookKind
    uint32_t module; // DseModuleKind
} DseHookEntry;

typedef struct {
    uint64_t modules_scanned;
    uint64_t hooks_registered;
    uint64_t calls_allowed;
    uint64_t calls_passthrough;
    uint64_t stub_hits;
    uint64_t ram_writes; // Architectural invariant: always 0
} DseCompatStats;

// Strictly read-only guest virtual-memory reader.
typedef bool (*DseReadFn)(void *opaque, uint64_t va, void *out, size_t len);
// Translator callback to invalidate any already-translated ARM64 block at `gva`.
typedef void (*DseInvalidateFn)(void *opaque, uint64_t gva);

// Reserved BlockEntry.key sentinel for whitelist trampolines so neither monitor.c link_here(),
// tr_link(), block_map, nor hash_table caches an allow/passthrough decision across calls.
#define DSE_UNCACHED_KEY 0xFFFFFFFEu

// Pre-seeded local test-signing cert (viogpu_test.cer), its DER SPKI, & driver PE (win2022-pkg/viogpu3d.sys) SHA-256.
extern const uint8_t DSE_VIOGPU_TEST_CERT_SHA256[32];
extern const uint8_t DSE_VIOGPU_TEST_SPKI_SHA256[32];
extern const uint8_t DSE_VIOGPU_WIN2022_SYS_SHA256[32];

void dse_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

// Initialization & configuration (reads LC_HVDBT_DSE_COMPAT if not overridden).
void dse_compat_init(void *priv, const void *ram, uint64_t ram_size, uint64_t ram_below_4g,
                     void *ctx0, DseInvalidateFn inval_cb, void *inval_opaque);
void dse_compat_init_from_env(void);
void dse_compat_reset_runtime(void);
void dse_compat_flush_stubs(void);

uint32_t dse_compat_get_mode(void);
void dse_compat_set_mode(uint32_t mode);
void dse_compat_set_mode_for_ctx(uint32_t mode, void *ctx);
void dse_compat_sync_ctx_mode(void *ctx);

bool dse_compat_add_cert_sha256(const uint8_t sha256[32]);
bool dse_compat_add_spki_sha256(const uint8_t sha256[32]);
bool dse_compat_add_image_sha256(const uint8_t sha256[32]);
void dse_compat_clear_whitelist(void);
void dse_compat_seed_default_whitelist(void);

// Lock-free fast-path predicates.
bool dse_compat_enabled(void);
bool dse_compat_needs_slow_path(int cpl, uint64_t rip);
bool dse_compat_match_hook(uint64_t rip, DseHookEntry *out);
bool dse_compat_is_stub_arm(uint64_t arm);

// Read-only PE discovery & signature scanning.
bool dse_compat_discover_at_va(int cpl, uint64_t va, DseReadFn read_va, void *read_opaque,
                               uint64_t *new_gvas, size_t max_new, size_t *out_new_count);
bool dse_compat_scan_pe_buffer(const uint8_t *pe, size_t pe_len, uint64_t image_base,
                               DseModuleKind *out_kind, DseHookEntry *out_hooks,
                               size_t max_hooks, size_t *out_count);
void dse_compat_note_ci_callbacks(uint64_t ci_base, uint64_t se_ci_callbacks_gva,
                                  DseReadFn read_va, void *read_opaque,
                                  uint64_t *new_gvas, size_t max_new, size_t *out_new_count);
// Returns true once CI.dll's lazy initialization (discovered dynamically from CiValidateImageHeader)
// has completed so permissive mode never leaves internal LIST_ENTRY/ERESOURCE globals NULL.
bool dse_compat_ci_ready_for_stub(uint64_t ci_base, uint64_t ci_hdr_rva,
                                  DseReadFn read_va, void *read_opaque);

// Whitelist policy evaluation (read-only).
bool dse_compat_verify_pe_whitelist(const uint8_t *pe, size_t pe_len, const char **out_reason);
bool dse_compat_verify_digest_whitelist(const uint8_t *digest, size_t digest_len);
DseDecision dse_compat_eval_call(const DseHookEntry *hook,
                                 uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9,
                                 DseReadFn read_va, void *read_opaque);
DseDecision dse_compat_eval_call_ex(const DseHookEntry *hook,
                                    uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9,
                                    uint64_t rsp, DseReadFn read_va, void *read_opaque);
DseDecision dse_compat_eval_call_ret(const DseHookEntry *hook,
                                     uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9,
                                     uint64_t rsp, DseReadFn read_va, void *read_opaque,
                                     uint64_t *out_ret);

// Host ARM64 translation-layer stub emission & atomic entry patching.
// Returns words written (0 if insufficient capacity).
size_t dse_emit_return_success_stub(uint32_t *out, size_t cap_words,
                                    uint64_t stub_va, uint64_t ret_miss_va);
size_t dse_emit_return_success_stub_ex(uint32_t *out, size_t cap_words,
                                       uint64_t stub_va, uint64_t ret_miss_va,
                                       bool compat32);
size_t dse_emit_return_u64_stub_ex(uint32_t *out, size_t cap_words,
                                   uint64_t stub_va, uint64_t ret_miss_va,
                                   uint64_t ret_val, bool compat32);
bool dse_patch_entry_branch(uint32_t *entry, uint64_t entry_va, uint64_t target_va);

// Per-(part, key, rip) trampoline cache for whitelist mode (prevents code-cache growth).
void dse_compat_record_stub(uint32_t part, uint32_t key, uint64_t rip,
                            uint64_t allow_arm, uint64_t pass_arm);
bool dse_compat_lookup_stub(uint32_t part, uint32_t key, uint64_t rip,
                            uint64_t *allow_arm, uint64_t *pass_arm);
void dse_compat_evict_stubs_for_rip(uint64_t rip);

// Stock VMware vm3dmp.sys VSyncThreadProc Split-R/X compatibility fix (zero guest RAM writes).
// Enabled by default even when DSE_COMPAT=0; opt out with LC_HVDBT_VM3D_VSYNC_FIX=0.
extern const uint8_t DSE_VM3D_VSYNC_BUG_SIG[32];
bool dse_vm3d_vsync_fix_enabled(void);
void dse_vm3d_vsync_fix_set_enabled(bool enabled);
void dse_vm3d_vsync_fix_init_from_env(void);
bool dse_vm3d_vsync_patch_insn(int cpl, bool compat32, uint64_t pc,
                               uint8_t *insn_bytes, size_t max_len,
                               DseReadFn read_va, void *read_opaque);
void dse_vm3d_vsync_get_stats(uint64_t *site1_hits, uint64_t *site2_hits);

void dse_compat_get_stats(DseCompatStats *out);

#ifdef __cplusplus
}
#endif
