// HVDBT Translation-Layer Split-R/X Hardware-IRQ VSync + Live Host Hz Engine
// for stock Microsoft-signed VMware SVGA 3D WDDM miniport (vm3dmp.sys).
//
// Zero bytes are ever written to vm3dmp.sys code pages or guest page tables.
// Runtime data updates (devExt->irqMask, vsyncDefaultHz, vsyncMaxHz, g_modeTable,
// g_customModes, and Win64 synthetic call frames on the guest stack) use safe,
// bounds-checked guest-VA helpers and atomic 32-bit RMWs.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VM3D_SVGA_REG_IRQMASK       0x21u
#define VM3D_SVGA_REG_HOST_VSYNC_HZ 85u
#define VM3D_SVGA_IRQFLAG_HOST_VSYNC 0x100u
#define VM3D_HW_MAX_HOOKS           16U
#define VM3D_REENTRY_DEPTH          2U

typedef enum {
    VM3D_HK_NONE = 0,
    VM3D_HK_SET_VSYNC_ENABLE = 1, // Hook 2: SetVSyncTimerInterval_Inner call site
    VM3D_HK_VSYNC_DISABLE = 2,    // Hook 3: VM3D_CancelTimer call site (two-phase)
    VM3D_HK_GET_IRQMASK = 3,      // Hook 4: VM3D_EnableInterrupts (DIRQL, preserves ZF/flags)
    VM3D_HK_ISR_VSYNC = 4,        // Hook 5: DxgkDdiInterruptRoutine (DIRQL, two-phase)
    VM3D_HK_CUSTOM_MODE_HZ = 5,   // Hook 6: ValidateCustomMode call site
    VM3D_HK_TOPO_SCREEN_HZ = 6,   // Hook 7: NormalizeTopologyScreen 18B block
    VM3D_HK_FILL_TARGET_MODE = 7, // Hook 8: FillTargetMode 6B prologue
    VM3D_HK_REC_VIDPN_HZ = 8,     // Hook 9: DxgkDdiRecommendFunctionalVidPn 5B prologue
    VM3D_HK_ENUM_VIDPN_HZ = 9,    // Hook 10: DxgkDdiEnumVidPnCofuncModality 5B prologue
    VM3D_HK_QUERY_ADAPTER_HZ = 10,// Hook 11: DxgkDdiQueryAdapterInfo 9B block (W22 only)
    VM3D_HK_REC_MON_MODES_HZ = 11,// Hook 12: AddAllModesToMonitorSourceModeSet 5B prologue
} Vm3dHookKind;

typedef enum {
    VM3D_ACT_FALLBACK = 0, // Execute original unmodified guest instructions at rip (uncached)
    VM3D_ACT_JUMP = 1,     // Jump via cached ARM64 stub to target_rip (with optional R_RS (0,0) push)
} Vm3dActionKind;

typedef struct {
    uint64_t gva;
    uint64_t image_base;
    uint32_t image_size;
    uint32_t rva;
    uint8_t kind;     // Vm3dHookKind
    uint8_t len;      // Original instruction sequence byte length
    uint8_t prof_idx; // Index into g_profiles[]
    uint8_t site_idx;
} Vm3dHookEntry;

typedef struct {
    uint64_t x[16]; // Guest x86 GPRs: rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8..r15
    uint64_t spsr;  // ARM64 SPSR (NZCV in bits [31:28])
    uint64_t pf;    // Lazy PF (R_PF / x21)
    uint64_t af;    // Lazy AF (R_AF / x25)
    uint8_t cr8;    // Guest CR8 / TPR (apic_tpr >> 4)
} Vm3dCpuRegs;

typedef struct {
    Vm3dActionKind kind;
    uint64_t target_rip;
    bool push_rs_zero;
} Vm3dEvalResult;

typedef struct {
    uint64_t modules_scanned;
    uint64_t modules_skipped_patched;
    uint64_t hooks_registered;
    uint64_t irq_count;
    uint64_t sync_count;
    uint64_t hook_hits[16];
    uint32_t wanted;
    uint32_t active_profile; // 0 = none, 1 = win2022_9.17.11.5, 2 = win7_9.17.6.5
} Vm3dHwVsyncStats;

typedef bool (*Vm3dReadFn)(void *opaque, uint64_t va, void *out, size_t len);
typedef bool (*Vm3dWriteFn)(void *opaque, uint64_t va, const void *in, size_t len);
typedef bool (*Vm3dRmwU32Fn)(void *opaque, uint64_t va, uint32_t and_mask, uint32_t or_mask,
                             uint32_t *out_new);
typedef void (*Vm3dInvalidateFn)(void *opaque, uint64_t gva);
typedef uint32_t (*Vm3dLiveHzFn)(void);
typedef int (*Vm3dHostEnabledFn)(void);

// Weak QEMU bridge symbols (default weak stubs in vm3d_hwvsync.c return 0 so standalone
// builds/tests link cleanly without QEMU; strong definitions in QEMU override automatically).
uint32_t vmsvga_hvdbt_get_live_hz(void);
int vmsvga_hvdbt_host_vsync_irq_enabled(void);

// Lifecycle & configuration.
// Env LC_HVDBT_VM3D_HWVSYNC: unset/empty = auto (follows host_vsync_irq_enabled()),
// "0"/"off"/"false"/"no" = force off, "1"/"on"/"true"/"yes" = force on.
void vm3d_hwvsync_init(Vm3dInvalidateFn inval_cb, void *inval_opaque);
void vm3d_hwvsync_init_from_env(void);
void vm3d_hwvsync_reset_runtime(void);
void vm3d_hwvsync_flush_stubs(void);
void vm3d_hwvsync_set_mode(int mode); // -1 = auto, 0 = off, 1 = on
int vm3d_hwvsync_get_mode(void);
void vm3d_hwvsync_set_host_callbacks(Vm3dLiveHzFn live_hz_fn, Vm3dHostEnabledFn enabled_fn);

// Fast predicates (`enabled`, `has_active_reentry`, `page_has_hook` are lock-free;
// `needs_slow_path` and `match_hook` may acquire `g_hw_lock`).
bool vm3d_hwvsync_enabled(void);
bool vm3d_hwvsync_has_active_reentry(void);
bool vm3d_hwvsync_needs_slow_path(int cpl, uint64_t rip);
bool vm3d_hwvsync_page_has_hook(uint64_t page_va);
bool vm3d_hwvsync_match_hook(uint64_t rip, Vm3dHookEntry *out);

// Discovery & buffer scanner.
bool vm3d_hwvsync_discover_at_va(int cpl, uint64_t va, Vm3dReadFn read_va, void *read_opaque,
                                 uint64_t *new_gvas, size_t max_new, size_t *out_new_count);
bool vm3d_hwvsync_scan_pe_buffer(const uint8_t *pe, size_t pe_len, uint64_t image_base,
                                 const char **out_profile_id, bool *out_skipped_patched,
                                 Vm3dHookEntry *out_hooks, size_t max_hooks, size_t *out_count);

// Hook evaluation (runs on host during HC_TRANSLATE for matched hook RIPs).
Vm3dEvalResult vm3d_hwvsync_eval(const Vm3dHookEntry *hook, uint32_t vcpu_idx,
                                 Vm3dCpuRegs *regs,
                                 Vm3dReadFn read_va, Vm3dWriteFn write_va,
                                 Vm3dRmwU32Fn rmw_u32, void *mem_opaque);

// Host ARM64 stub emitters & stub cache.
size_t vm3d_hwvsync_emit_trap_stub(uint32_t *out, size_t cap_words,
                                   uint32_t svc_num, uint64_t rip);
size_t vm3d_hwvsync_emit_jump_stub(uint32_t *out, size_t cap_words,
                                   uint64_t stub_va, uint64_t stub_lookup_va,
                                   uint64_t target_rip, bool push_rs_zero);
bool vm3d_hwvsync_lookup_stub(uint32_t part, uint32_t key, uint64_t rip,
                              uint64_t target_rip, bool push_rs_zero, uint64_t *out_arm);
void vm3d_hwvsync_record_stub(uint32_t part, uint32_t key, uint64_t rip,
                              uint64_t target_rip, bool push_rs_zero, uint64_t arm);
bool vm3d_hwvsync_is_stub_arm(uint64_t arm);
void vm3d_hwvsync_evict_stubs_for_rip(uint64_t rip);

void vm3d_hwvsync_get_stats(Vm3dHwVsyncStats *out);

#ifdef __cplusplus
}
#endif
