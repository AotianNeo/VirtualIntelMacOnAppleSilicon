// HVDBT Translation-Layer Split-R/X Hardware-IRQ VSync + Live Host Hz Engine
// for stock Microsoft-signed VMware SVGA 3D WDDM miniport (vm3dmp.sys).
//
// Replaces the offline PE patch in Source/tools/patch-vm3dmp-hwvsync.py at
// translation time: zero bytes are written to vm3dmp.sys code pages, original
// Authenticode signatures stay intact, and offline-patched drivers (.hvsync/.hvsdat)
// are detected and auto-skipped.
#include "vm3d_hwvsync.h"
#include "engine_abi.h"

#include <ctype.h>
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VM3D_MAX_MODULES    256U
#define VM3D_NEG_CACHE_SIZE 512U
#define VM3D_MAX_STUB_CACHE 256U
#define VM3D_MAX_WALK_PAGES 512U
#define VM3D_RETRY_STRIDE   16U
#define VM3D_MAX_RETRIES    (VM3D_RETRY_STRIDE * 32U)

#define VM3D_PE_DOS_MAGIC   0x5A4Du
#define VM3D_PE_NT_SIG      0x00004550u
#define VM3D_PE_MACH_AMD64  0x8664u
#define VM3D_PE_OPT64_MAGIC 0x020Bu

#define VM3D_MIN_HZ 24u
#define VM3D_MAX_HZ 240u
#define VM3D_MAX_MODE_COUNT 44u
#define VM3D_CUSTOM_MODE_SLOTS 16u

// Weak default QEMU bridge stubs (overridden by strong symbols when linked with QEMU).
__attribute__((weak)) uint32_t vmsvga_hvdbt_get_live_hz(void) { return 0u; }
__attribute__((weak)) int vmsvga_hvdbt_host_vsync_irq_enabled(void) { return 0; }

typedef struct {
    const char *name;
    uint64_t va; // Canonical unslid VA from patch-vm3dmp-hwvsync.py (base 0x140000000)
    uint8_t kind;
    uint8_t len;
    uint8_t expected[18];
} Vm3dSiteSpec;

typedef struct {
    const char *id;
    uint32_t profile_num; // 1 = W22, 2 = W7
    uint64_t image_base;
    uint32_t file_size;
    uint64_t va_svga_write_reg;
    uint64_t va_queue_dpc;
    uint64_t va_set_vsync_inner;
    uint64_t va_cancel_timer;
    uint64_t va_validate_custom_mode;
    uint64_t va_mode_table;
    uint64_t va_mode_count;
    uint64_t va_custom_modes;
    uint64_t va_query_adapter_hz;
    uint8_t isr_status_reg; // 6 = esi (W22), 7 = edi (W7)
    uint32_t vsync_thread_offset; // 0x1968 on W22, 0 (absent) on W7
    uint32_t vsync_default_hz_offset;
    uint32_t irq_mask_offset;
    uint32_t mmio_flag_offset;
    uint32_t site_count;
    const Vm3dSiteSpec *sites;
} Vm3dProfile;

static const Vm3dSiteSpec g_w22_sites[] = {
    { "start_timers_vsync", 0x1400128C0ULL, VM3D_HK_SET_VSYNC_ENABLE, 5,
      { 0xE8, 0x93, 0x00, 0x00, 0x00 } },
    { "set_vsync_interval", 0x140012940ULL, VM3D_HK_SET_VSYNC_ENABLE, 5,
      { 0xE8, 0x13, 0x00, 0x00, 0x00 } },
    { "control_interrupt_disable", 0x140011B05ULL, VM3D_HK_VSYNC_DISABLE, 5,
      { 0xE8, 0xF6, 0x57, 0x00, 0x00 } },
    { "enable_interrupts_dirql", 0x140013C26ULL, VM3D_HK_GET_IRQMASK, 6,
      { 0x41, 0xB8, 0x19, 0x00, 0x00, 0x00 } },
    { "isr_dispatch", 0x140011C7DULL, VM3D_HK_ISR_VSYNC, 8,
      { 0x8B, 0x43, 0x64, 0x45, 0x33, 0xF6, 0x23, 0xF0 } },
    { "escape_custom_mode_hz", 0x14002C00CULL, VM3D_HK_CUSTOM_MODE_HZ, 5,
      { 0xE8, 0x2F, 0x65, 0xFF, 0xFF } },
    { "escape_custom_mode_hz_page", 0x140054B1FULL, VM3D_HK_CUSTOM_MODE_HZ, 5,
      { 0xE8, 0x1C, 0xDA, 0xFC, 0xFF } },
    { "normalize_topo_screen_hz", 0x140023A1EULL, VM3D_HK_TOPO_SCREEN_HZ, 18,
      { 0x41, 0x83, 0x78, 0x20, 0x00, 0x75, 0x0B, 0x41, 0x8B, 0x83,
        0x60, 0x19, 0x00, 0x00, 0x41, 0x89, 0x40, 0x20 } },
    { "fill_target_mode_autofit_hz", 0x140021A70ULL, VM3D_HK_FILL_TARGET_MODE, 6,
      { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x55 } },
    { "rec_vidpn_hz", 0x140054A50ULL, VM3D_HK_REC_VIDPN_HZ, 5,
      { 0x48, 0x89, 0x5C, 0x24, 0x18 } },
    { "enum_vidpn_hz", 0x1400545A0ULL, VM3D_HK_ENUM_VIDPN_HZ, 5,
      { 0x48, 0x89, 0x5C, 0x24, 0x18 } },
    { "rec_mon_modes_hz", 0x1400227A8ULL, VM3D_HK_REC_MON_MODES_HZ, 5,
      { 0x48, 0x89, 0x5C, 0x24, 0x10 } },
    { "query_adapter_hz", 0x140017691ULL, VM3D_HK_QUERY_ADAPTER_HZ, 9,
      { 0x8B, 0x83, 0x60, 0x19, 0x00, 0x00, 0x89, 0x47, 0x48 } },
};

static const Vm3dSiteSpec g_w7_sites[] = {
    { "start_timers_vsync", 0x140011607ULL, VM3D_HK_SET_VSYNC_ENABLE, 5,
      { 0xE8, 0xA0, 0x00, 0x00, 0x00 } },
    { "set_vsync_interval", 0x14001168FULL, VM3D_HK_SET_VSYNC_ENABLE, 5,
      { 0xE8, 0x18, 0x00, 0x00, 0x00 } },
    { "control_interrupt1_disable", 0x140010DF5ULL, VM3D_HK_VSYNC_DISABLE, 5,
      { 0xE8, 0xB6, 0x57, 0x00, 0x00 } },
    { "control_interrupt2_disable", 0x140010E4CULL, VM3D_HK_VSYNC_DISABLE, 5,
      { 0xE8, 0x5F, 0x57, 0x00, 0x00 } },
    { "enable_interrupts_dirql", 0x1400129B6ULL, VM3D_HK_GET_IRQMASK, 6,
      { 0x41, 0xB8, 0x19, 0x00, 0x00, 0x00 } },
    { "isr_dispatch", 0x140011011ULL, VM3D_HK_ISR_VSYNC, 8,
      { 0x8B, 0x43, 0x64, 0x45, 0x33, 0xF6, 0x23, 0xF8 } },
    { "escape_custom_mode_hz", 0x14002AF16ULL, VM3D_HK_CUSTOM_MODE_HZ, 5,
      { 0xE8, 0xF9, 0x62, 0xFF, 0xFF } },
    { "escape_custom_mode_hz_page", 0x14005291FULL, VM3D_HK_CUSTOM_MODE_HZ, 5,
      { 0xE8, 0xF0, 0xE8, 0xFC, 0xFF } },
    { "normalize_topo_screen_hz", 0x14002273AULL, VM3D_HK_TOPO_SCREEN_HZ, 18,
      { 0x41, 0x83, 0x78, 0x20, 0x00, 0x75, 0x0B, 0x41, 0x8B, 0x83,
        0x80, 0x17, 0x00, 0x00, 0x41, 0x89, 0x40, 0x20 } },
    { "fill_target_mode_autofit_hz", 0x14002079CULL, VM3D_HK_FILL_TARGET_MODE, 6,
      { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x55 } },
    { "rec_vidpn_hz", 0x140052850ULL, VM3D_HK_REC_VIDPN_HZ, 5,
      { 0x48, 0x89, 0x5C, 0x24, 0x18 } },
    { "enum_vidpn_hz", 0x1400523A0ULL, VM3D_HK_ENUM_VIDPN_HZ, 5,
      { 0x48, 0x89, 0x5C, 0x24, 0x18 } },
    { "rec_mon_modes_hz", 0x140021484ULL, VM3D_HK_REC_MON_MODES_HZ, 5,
      { 0x48, 0x89, 0x5C, 0x24, 0x10 } },
};

static const Vm3dProfile g_profiles[2] = {
    {
        .id = "win2022_9.17.11.5",
        .profile_num = 1,
        .image_base = 0x140000000ULL,
        .file_size = 347728u,
        .va_svga_write_reg = 0x1400169E0ULL,
        .va_queue_dpc = 0x14001A420ULL,
        .va_set_vsync_inner = 0x140012958ULL,
        .va_cancel_timer = 0x140017300ULL,
        .va_validate_custom_mode = 0x140022540ULL,
        .va_mode_table = 0x14004D7C0ULL,
        .va_mode_count = 0x14004D9D0ULL,
        .va_custom_modes = 0x140049D70ULL,
        .va_query_adapter_hz = 0x140017691ULL,
        .isr_status_reg = 6, // esi
        .vsync_thread_offset = 0x1968u,
        .vsync_default_hz_offset = 0x1960u,
        .irq_mask_offset = 0x64u,
        .mmio_flag_offset = 0x60u,
        .site_count = (uint32_t)(sizeof g_w22_sites / sizeof g_w22_sites[0]),
        .sites = g_w22_sites,
    },
    {
        .id = "win7_9.17.6.5",
        .profile_num = 2,
        .image_base = 0x140000000ULL,
        .file_size = 338984u,
        .va_svga_write_reg = 0x140015BECULL,
        .va_queue_dpc = 0x14001987CULL,
        .va_set_vsync_inner = 0x1400116ACULL,
        .va_cancel_timer = 0x1400165B0ULL,
        .va_validate_custom_mode = 0x140021214ULL,
        .va_mode_table = 0x140049A20ULL,
        .va_mode_count = 0x140049C30ULL,
        .va_custom_modes = 0x140046D00ULL,
        .va_query_adapter_hz = 0ULL,
        .isr_status_reg = 7, // edi
        .vsync_thread_offset = 0u,
        .vsync_default_hz_offset = 0x1780u,
        .irq_mask_offset = 0x64u,
        .mmio_flag_offset = 0x60u,
        .site_count = (uint32_t)(sizeof g_w7_sites / sizeof g_w7_sites[0]),
        .sites = g_w7_sites,
    },
};

typedef struct {
    uint64_t base;
    uint32_t size;
    uint32_t timestamp;
    uint32_t is_vm3d;
    uint32_t skipped_patched;
    uint32_t pending_retry;
    uint32_t retry_ctr;
    uint32_t valid;
} Vm3dModRec;

typedef struct {
    uint32_t part;
    uint32_t key;
    uint64_t rip;
    uint64_t target_rip;
    uint64_t arm;
    uint8_t push_rs_zero;
    uint8_t valid;
} Vm3dStubRec;

typedef struct {
    uint8_t active;
    uint8_t kind; // VM3D_HK_VSYNC_DISABLE or VM3D_HK_ISR_VSYNC
    uint64_t expected_rip;
    uint64_t expected_rsp;
    uint64_t saved_x[16];
    uint64_t saved_spsr;
    uint64_t saved_pf;
    uint64_t saved_af;
} Vm3dReentrySlot;

static pthread_mutex_t g_hw_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_hz_max_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_hw_mode = -1; // atomic: -1 = auto, 0 = off, 1 = on
static Vm3dLiveHzFn g_live_hz_fn;
static Vm3dHostEnabledFn g_host_enabled_fn;
static Vm3dInvalidateFn g_hw_inval_cb;
static void *g_hw_inval_opaque;

static Vm3dModRec g_mods[VM3D_MAX_MODULES];
static uint32_t g_mod_count;
static uint32_t g_mod_next;
static uint64_t g_hw_mod_seq; // seqlock: even = stable, odd = updating
static uint32_t g_hw_mod_pub_count;
static uint32_t g_hw_mod_last_idx;
static uint64_t g_hw_mod_pub_base[VM3D_MAX_MODULES];
static uint64_t g_hw_mod_pub_end[VM3D_MAX_MODULES];
static uint8_t  g_hw_mod_pub_retry[VM3D_MAX_MODULES];
static uint64_t g_hw_neg_pages[VM3D_NEG_CACHE_SIZE]; // atomic release/acquire: page | 1ULL

static Vm3dHookEntry g_hooks[VM3D_HW_MAX_HOOKS];
static uint32_t g_hook_count; // atomic release/acquire
static uint64_t g_hook_page_seq; // seqlock: even = stable, odd = updating
static uint64_t g_hook_pages[VM3D_HW_MAX_HOOKS]; // atomic relaxed under seqlock
static uint32_t g_hook_page_count; // atomic relaxed under seqlock
static uint64_t g_active_base; // atomic relaxed
static uint32_t g_active_size; // atomic relaxed
static uint32_t g_active_profile; // 0 none, 1 W22, 2 W7
static uint32_t g_hook_registered_mask; // bit site_idx set when registered
static uint64_t g_runtime_gen; // incremented on reset_runtime/init

static Vm3dStubRec g_stubs[VM3D_MAX_STUB_CACHE];
static uint32_t g_stub_count;
static uint32_t g_stub_next;

static Vm3dReentrySlot g_reentry[MAX_VCPUS][VM3D_REENTRY_DEPTH];
static uint32_t g_active_reentries; // atomic: outstanding Hook 3 / Hook 5 Phase-1 calls

static uint32_t g_wanted;
static uint64_t g_irq_count;
static uint64_t g_irq_p2_count;
static uint64_t g_sync_count;
static uint64_t g_stat_modules_scanned;
static uint64_t g_stat_modules_skipped_patched;
static uint64_t g_stat_hook_hits[16];
static uint32_t g_logged_profile;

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

static int parse_hwvsync_env(const char *s) {
    if (!s || !s[0]) return -1;
    if (!strcmp(s, "0") || !ascii_strcasecmp(s, "off") ||
        !ascii_strcasecmp(s, "false") || !ascii_strcasecmp(s, "no"))
        return 0;
    if (!strcmp(s, "1") || !ascii_strcasecmp(s, "on") ||
        !ascii_strcasecmp(s, "true") || !ascii_strcasecmp(s, "yes"))
        return 1;
    return -1;
}

static uint32_t query_live_hz(void) {
    Vm3dLiveHzFn fn = __atomic_load_n(&g_live_hz_fn, __ATOMIC_ACQUIRE);
    uint32_t hz = fn ? fn() : vmsvga_hvdbt_get_live_hz();
    return (hz >= VM3D_MIN_HZ && hz <= VM3D_MAX_HZ) ? hz : 0u;
}

static int query_host_enabled(void) {
    Vm3dHostEnabledFn fn = __atomic_load_n(&g_host_enabled_fn, __ATOMIC_ACQUIRE);
    return fn ? fn() : vmsvga_hvdbt_host_vsync_irq_enabled();
}

static void reset_stubs_locked(void) {
    __atomic_store_n(&g_stub_count, 0u, __ATOMIC_RELEASE);
    g_stub_next = 0;
    memset(g_stubs, 0, sizeof g_stubs);
}

static void hook_pages_begin_write_locked(void) {
    uint64_t seq = __atomic_load_n(&g_hook_page_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_hook_page_seq, seq + 1ULL, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);
}

static void hook_pages_end_write_locked(void) {
    uint64_t seq = __atomic_load_n(&g_hook_page_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_hook_page_seq, seq + 1ULL, __ATOMIC_RELEASE);
}

static void clear_active_hooks_locked(void) {
    __atomic_store_n(&g_hook_count, 0u, __ATOMIC_RELEASE);
    hook_pages_begin_write_locked();
    __atomic_store_n(&g_hook_page_count, 0u, __ATOMIC_RELAXED);
    for (uint32_t i = 0; i < VM3D_HW_MAX_HOOKS; i++)
        __atomic_store_n(&g_hook_pages[i], 0ULL, __ATOMIC_RELAXED);
    hook_pages_end_write_locked();
    __atomic_store_n(&g_active_base, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_active_size, 0u, __ATOMIC_RELAXED);
    g_active_profile = 0;
    g_hook_registered_mask = 0;
    memset(g_hooks, 0, sizeof g_hooks);
    reset_stubs_locked();
}

static inline uint32_t hw_neg_hash(uint64_t page) {
    return (uint32_t)(((page >> 12) ^ (page >> 21) ^ (page >> 30)) & (VM3D_NEG_CACHE_SIZE - 1U));
}

static void publish_hw_mods_locked(void) {
    uint64_t seq = __atomic_load_n(&g_hw_mod_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_hw_mod_seq, seq + 1ULL, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    for (uint32_t i = 0; i < g_mod_count; i++) {
        uint64_t b = g_mods[i].valid ? g_mods[i].base : 0ULL;
        uint64_t e = g_mods[i].valid ? (b + (uint64_t)g_mods[i].size) : 0ULL;
        uint8_t r = (g_mods[i].valid && g_mods[i].is_vm3d &&
                     g_mods[i].pending_retry && !g_mods[i].skipped_patched) ? 1u : 0u;
        __atomic_store_n(&g_hw_mod_pub_base[i], b, __ATOMIC_RELAXED);
        __atomic_store_n(&g_hw_mod_pub_end[i], e, __ATOMIC_RELAXED);
        __atomic_store_n(&g_hw_mod_pub_retry[i], r, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&g_hw_mod_pub_count, g_mod_count, __ATOMIC_RELAXED);
    __atomic_store_n(&g_hw_mod_seq, seq + 2ULL, __ATOMIC_RELEASE);
}

static void reset_runtime_locked(void) {
    g_runtime_gen++;
    g_mod_count = 0;
    g_mod_next = 0;
    g_logged_profile = 0;
    __atomic_store_n(&g_wanted, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_active_reentries, 0u, __ATOMIC_RELEASE);
    memset(g_mods, 0, sizeof g_mods);
    memset(g_reentry, 0, sizeof g_reentry);
    __atomic_store_n(&g_hw_mod_last_idx, 0u, __ATOMIC_RELAXED);
    for (uint32_t i = 0; i < VM3D_NEG_CACHE_SIZE; i++)
        __atomic_store_n(&g_hw_neg_pages[i], 0ULL, __ATOMIC_RELEASE);
    publish_hw_mods_locked();
    clear_active_hooks_locked();
}

void vm3d_hwvsync_init(Vm3dInvalidateFn inval_cb, void *inval_opaque) {
    pthread_mutex_lock(&g_hw_lock);
    g_hw_inval_cb = inval_cb;
    g_hw_inval_opaque = inval_opaque;
    reset_runtime_locked();
    __atomic_store_n(&g_irq_count, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_irq_p2_count, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_sync_count, 0ULL, __ATOMIC_RELAXED);
    g_stat_modules_scanned = 0;
    g_stat_modules_skipped_patched = 0;
    memset(g_stat_hook_hits, 0, sizeof g_stat_hook_hits);
    int mode = parse_hwvsync_env(getenv("LC_HVDBT_VM3D_HWVSYNC"));
    __atomic_store_n(&g_hw_mode, mode, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_hw_lock);
}

void vm3d_hwvsync_init_from_env(void) {
    vm3d_hwvsync_set_mode(parse_hwvsync_env(getenv("LC_HVDBT_VM3D_HWVSYNC")));
}

void vm3d_hwvsync_reset_runtime(void) {
    pthread_mutex_lock(&g_hw_lock);
    reset_runtime_locked();
    pthread_mutex_unlock(&g_hw_lock);
}

void vm3d_hwvsync_flush_stubs(void) {
    pthread_mutex_lock(&g_hw_lock);
    reset_stubs_locked();
    pthread_mutex_unlock(&g_hw_lock);
}

void vm3d_hwvsync_set_mode(int mode) {
    if (mode < -1 || mode > 1) mode = -1;
    Vm3dInvalidateFn cb = NULL;
    void *opaque = NULL;
    bool changed = false;
    pthread_mutex_lock(&g_hw_lock);
    int old = __atomic_load_n(&g_hw_mode, __ATOMIC_RELAXED);
    __atomic_store_n(&g_hw_mode, mode, __ATOMIC_RELEASE);
    if (old != mode) {
        changed = true;
        if (mode == 0)
            __atomic_store_n(&g_wanted, 0u, __ATOMIC_RELEASE);
        reset_stubs_locked();
        cb = g_hw_inval_cb;
        opaque = g_hw_inval_opaque;
    }
    pthread_mutex_unlock(&g_hw_lock);
    if (changed && cb)
        cb(opaque, 0);
}

int vm3d_hwvsync_get_mode(void) {
    return __atomic_load_n(&g_hw_mode, __ATOMIC_RELAXED);
}

void vm3d_hwvsync_set_host_callbacks(Vm3dLiveHzFn live_hz_fn, Vm3dHostEnabledFn enabled_fn) {
    __atomic_store_n(&g_live_hz_fn, live_hz_fn, __ATOMIC_RELEASE);
    __atomic_store_n(&g_host_enabled_fn, enabled_fn, __ATOMIC_RELEASE);
}

bool vm3d_hwvsync_enabled(void) {
    int mode = __atomic_load_n(&g_hw_mode, __ATOMIC_RELAXED);
    if (mode == 0) return false;
    if (mode == 1) return true;
    return query_host_enabled() != 0;
}

bool vm3d_hwvsync_has_active_reentry(void) {
    return __atomic_load_n(&g_active_reentries, __ATOMIC_ACQUIRE) != 0u;
}

bool vm3d_hwvsync_needs_slow_path(int cpl, uint64_t rip) {
    if (cpl != 0)
        return false;
    if (!vm3d_hwvsync_enabled())
        return vm3d_hwvsync_has_active_reentry() && vm3d_hwvsync_page_has_hook(rip);
    if (vm3d_hwvsync_page_has_hook(rip))
        return true;
    // Lock-free module range lookup (with 1-slot MRU hint) so non-vm3dmp drivers never lock g_hw_lock.
    for (;;) {
        uint64_t s1 = __atomic_load_n(&g_hw_mod_seq, __ATOMIC_ACQUIRE);
        if (s1 & 1ULL)
            continue;
        uint32_t n = __atomic_load_n(&g_hw_mod_pub_count, __ATOMIC_RELAXED);
        bool matched = false;
        bool need = false;
        if (n > 0u) {
            uint32_t hint = __atomic_load_n(&g_hw_mod_last_idx, __ATOMIC_RELAXED);
            if (hint < n && hint < VM3D_MAX_MODULES) {
                uint64_t b = __atomic_load_n(&g_hw_mod_pub_base[hint], __ATOMIC_RELAXED);
                uint64_t e = __atomic_load_n(&g_hw_mod_pub_end[hint], __ATOMIC_RELAXED);
                if (b && rip >= b && rip < e) {
                    matched = true;
                    need = __atomic_load_n(&g_hw_mod_pub_retry[hint], __ATOMIC_RELAXED) != 0;
                }
            }
            if (!matched) {
                for (uint32_t i = 0; i < n && i < VM3D_MAX_MODULES; i++) {
                    uint64_t b = __atomic_load_n(&g_hw_mod_pub_base[i], __ATOMIC_RELAXED);
                    uint64_t e = __atomic_load_n(&g_hw_mod_pub_end[i], __ATOMIC_RELAXED);
                    if (b && rip >= b && rip < e) {
                        matched = true;
                        need = __atomic_load_n(&g_hw_mod_pub_retry[i], __ATOMIC_RELAXED) != 0;
                        __atomic_store_n(&g_hw_mod_last_idx, i, __ATOMIC_RELAXED);
                        break;
                    }
                }
            }
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (s1 == __atomic_load_n(&g_hw_mod_seq, __ATOMIC_RELAXED)) {
            if (matched)
                return need;
            break;
        }
    }
    uint64_t page = rip & ~0xFFFULL;
    if (__atomic_load_n(&g_hw_neg_pages[hw_neg_hash(page)], __ATOMIC_ACQUIRE) == (page | 1ULL))
        return false;
    return rip >= 0xFFFF000000000000ULL;
}

bool vm3d_hwvsync_page_has_hook(uint64_t page_va) {
    uint32_t hc = __atomic_load_n(&g_hook_count, __ATOMIC_ACQUIRE);
    if (__builtin_expect(hc == 0u, 1))
        return false;
    uint64_t pg = page_va & ~0xFFFULL;
    for (;;) {
        uint64_t s1 = __atomic_load_n(&g_hook_page_seq, __ATOMIC_ACQUIRE);
        if (s1 & 1ULL)
            continue;
        uint32_t pc = __atomic_load_n(&g_hook_page_count, __ATOMIC_RELAXED);
        bool hit = false;
        for (uint32_t i = 0; i < pc && i < VM3D_HW_MAX_HOOKS; i++) {
            if (__atomic_load_n(&g_hook_pages[i], __ATOMIC_RELAXED) == pg) {
                hit = true;
                break;
            }
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint64_t s2 = __atomic_load_n(&g_hook_page_seq, __ATOMIC_RELAXED);
        if (s1 == s2)
            return hit;
    }
}

bool vm3d_hwvsync_match_hook(uint64_t rip, Vm3dHookEntry *out) {
    uint32_t n = __atomic_load_n(&g_hook_count, __ATOMIC_ACQUIRE);
    if (__builtin_expect(n == 0u, 1))
        return false;
    if (!vm3d_hwvsync_enabled() && !vm3d_hwvsync_has_active_reentry())
        return false;
    uint64_t base = __atomic_load_n(&g_active_base, __ATOMIC_RELAXED);
    uint32_t sz = __atomic_load_n(&g_active_size, __ATOMIC_RELAXED);
    if (base && (rip < base || rip - base >= sz))
        return false;
    pthread_mutex_lock(&g_hw_lock);
    bool found = false;
    for (uint32_t i = 0; i < g_hook_count; i++) {
        if (g_hooks[i].gva == rip) {
            if (out) *out = g_hooks[i];
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_hw_lock);
    return found;
}

static bool has_offline_patch_section_names(const uint8_t *sec_tbl, uint16_t num_secs) {
    for (uint16_t i = 0; i < num_secs; i++) {
        const uint8_t *s = sec_tbl + (size_t)i * 40U;
        if (!memcmp(s, ".hvsync", 7) && (s[7] == '\0'))
            return true;
        if (!memcmp(s, ".hvsdat", 7) && (s[7] == '\0'))
            return true;
    }
    return false;
}

static bool pe_header_info(Vm3dReadFn read_va, void *opaque, uint64_t base,
                           uint32_t *out_size, uint32_t *out_ts,
                           uint32_t *out_sec_off, uint16_t *out_num_secs) {
    uint8_t dos[0x40];
    if (!read_va(opaque, base, dos, sizeof dos))
        return false;
    if (rd_u16(dos) != VM3D_PE_DOS_MAGIC)
        return false;
    uint32_t pe_off = rd_u32(dos + 0x3C);
    if (pe_off < 0x40u || pe_off > 0x400u)
        return false;
    uint8_t nt[0x18 + 0x70];
    if (!read_va(opaque, base + pe_off, nt, sizeof nt))
        return false;
    if (rd_u32(nt) != VM3D_PE_NT_SIG)
        return false;
    if (rd_u16(nt + 4) != VM3D_PE_MACH_AMD64)
        return false;
    uint16_t num_secs = rd_u16(nt + 6);
    uint32_t ts = rd_u32(nt + 8);
    uint16_t opt_sz = rd_u16(nt + 20);
    if (num_secs == 0 || num_secs > 64 || opt_sz < 0x70u || opt_sz > 0x400u)
        return false;
    if (rd_u16(nt + 24) != VM3D_PE_OPT64_MAGIC)
        return false;
    uint32_t size_of_image = rd_u32(nt + 24 + 56);
    if (size_of_image < 0x10000u || size_of_image > (16U << 20))
        return false;
    *out_size = size_of_image;
    *out_ts = ts;
    *out_sec_off = pe_off + 24u + opt_sz;
    *out_num_secs = num_secs;
    return true;
}

static bool pe_is_offline_patched(Vm3dReadFn read_va, void *opaque, uint64_t base,
                                  uint32_t sec_off, uint16_t num_secs) {
    uint8_t sec_tbl[64 * 40];
    size_t sz = (size_t)num_secs * 40U;
    if (sz > sizeof sec_tbl) return false;
    if (!read_va(opaque, base + sec_off, sec_tbl, sz))
        return false;
    return has_offline_patch_section_names(sec_tbl, num_secs);
}

static bool verify_profile_at_va(Vm3dReadFn read_va, void *opaque, uint64_t base,
                                 uint32_t image_size, const Vm3dProfile *p,
                                 uint32_t *out_matched_mask, bool *out_any_paged_out,
                                 bool *out_mismatch) {
    uint32_t matched = 0;
    bool paged_out = false;
    bool mismatch = false;
    uint32_t core_mask = 0u;
    for (uint32_t i = 0; i < p->site_count; i++) {
        const Vm3dSiteSpec *s = &p->sites[i];
        uint64_t rva = s->va - p->image_base;
        if (rva + s->len > image_size) {
            mismatch = true;
            break;
        }
        uint8_t buf[18];
        if (!read_va(opaque, base + rva, buf, s->len)) {
            paged_out = true;
            continue;
        }
        if (memcmp(buf, s->expected, s->len) != 0) {
            mismatch = true;
            break;
        }
        matched |= (1u << i);
        if (s->kind == VM3D_HK_SET_VSYNC_ENABLE)
            core_mask |= 1u;
        else if (s->kind == VM3D_HK_VSYNC_DISABLE)
            core_mask |= 2u;
        else if (s->kind == VM3D_HK_GET_IRQMASK)
            core_mask |= 4u;
        else if (s->kind == VM3D_HK_ISR_VSYNC)
            core_mask |= 8u;
    }
    *out_matched_mask = matched;
    *out_any_paged_out = paged_out;
    *out_mismatch = mismatch;
    // Require all 4 distinct core .text anchor kinds (prevents false match from duplicate sites).
    return !mismatch && core_mask == 0xFu;
}

static void record_hook_page_locked(uint64_t gva, uint8_t len) {
    uint64_t p0 = gva & ~0xFFFULL;
    uint64_t p1 = (gva + (len ? (uint64_t)len - 1ULL : 0ULL)) & ~0xFFFULL;
    uint64_t pgs[2] = { p0, p1 };
    int n = (p1 != p0) ? 2 : 1;
    uint32_t pc = __atomic_load_n(&g_hook_page_count, __ATOMIC_RELAXED);
    for (int k = 0; k < n; k++) {
        bool exists = false;
        for (uint32_t i = 0; i < pc; i++) {
            if (__atomic_load_n(&g_hook_pages[i], __ATOMIC_RELAXED) == pgs[k]) {
                exists = true;
                break;
            }
        }
        if (!exists && pc < VM3D_HW_MAX_HOOKS) {
            hook_pages_begin_write_locked();
            __atomic_store_n(&g_hook_pages[pc], pgs[k], __ATOMIC_RELAXED);
            pc++;
            __atomic_store_n(&g_hook_page_count, pc, __ATOMIC_RELAXED);
            hook_pages_end_write_locked();
        }
    }
}

static bool register_profile_sites_locked(uint64_t base, uint32_t image_size,
                                          uint32_t prof_idx, uint32_t matched_mask,
                                          uint64_t *new_gvas, size_t max_new,
                                          size_t *out_added) {
    const Vm3dProfile *p = &g_profiles[prof_idx];
    size_t added = 0;
    if (g_active_base != base || g_active_profile != p->profile_num) {
        clear_active_hooks_locked();
        __atomic_store_n(&g_active_base, base, __ATOMIC_RELAXED);
        __atomic_store_n(&g_active_size, image_size, __ATOMIC_RELAXED);
        g_active_profile = p->profile_num;
    }
    uint32_t count = g_hook_count;
    for (uint32_t i = 0; i < p->site_count; i++) {
        if (!(matched_mask & (1u << i))) continue;
        if (g_hook_registered_mask & (1u << i)) continue;
        if (count >= VM3D_HW_MAX_HOOKS) break;
        const Vm3dSiteSpec *s = &p->sites[i];
        uint32_t rva = (uint32_t)(s->va - p->image_base);
        uint64_t gva = base + rva;
        g_hooks[count] = (Vm3dHookEntry){
            .gva = gva,
            .image_base = base,
            .image_size = image_size,
            .rva = rva,
            .kind = s->kind,
            .len = s->len,
            .prof_idx = (uint8_t)prof_idx,
            .site_idx = (uint8_t)i,
        };
        record_hook_page_locked(gva, s->len);
        g_hook_registered_mask |= (1u << i);
        count++;
        if (new_gvas && added < max_new)
            new_gvas[added++] = gva;
    }
    __atomic_store_n(&g_hook_count, count, __ATOMIC_RELEASE);
    *out_added = added;
    if (added > 0 && g_logged_profile != p->profile_num) {
        g_logged_profile = p->profile_num;
        fprintf(stderr,
                "[hvdbt-hwvsync] attached stock %s @ 0x%llx (size=0x%x, hooks=%u, zero code-page writes)\n",
                p->id, (unsigned long long)base, image_size, count);
    }
    return added > 0;
}

bool vm3d_hwvsync_discover_at_va(int cpl, uint64_t va, Vm3dReadFn read_va, void *read_opaque,
                                 uint64_t *new_gvas, size_t max_new, size_t *out_new_count) {
    if (out_new_count) *out_new_count = 0;
    if (cpl != 0 || !read_va || !vm3d_hwvsync_enabled())
        return false;

    uint64_t cur_page = va & ~0xFFFULL;
    // Fast-check already-known modules under lock.
    int retry_mod = -1;
    uint64_t retry_base = 0;
    uint32_t retry_size = 0;
    uint32_t retry_ts = 0;
    uint64_t gen_snap = 0;
    uint32_t pnum_snap = 0;
    pthread_mutex_lock(&g_hw_lock);
    gen_snap = g_runtime_gen;
    for (uint32_t i = 0; i < g_mod_count; i++) {
        if (!g_mods[i].valid) continue;
        if (cur_page >= g_mods[i].base && cur_page - g_mods[i].base < g_mods[i].size) {
            if (!g_mods[i].is_vm3d || !g_mods[i].pending_retry || g_mods[i].skipped_patched) {
                pthread_mutex_unlock(&g_hw_lock);
                return false;
            }
            if (++g_mods[i].retry_ctr > VM3D_MAX_RETRIES) {
                g_mods[i].pending_retry = 0;
                publish_hw_mods_locked();
                pthread_mutex_unlock(&g_hw_lock);
                return false;
            }
            if ((g_mods[i].retry_ctr % VM3D_RETRY_STRIDE) != 0) {
                pthread_mutex_unlock(&g_hw_lock);
                return false;
            }
            retry_mod = (int)i;
            retry_base = g_mods[i].base;
            retry_size = g_mods[i].size;
            retry_ts = g_mods[i].timestamp;
            pnum_snap = (g_active_base == retry_base) ? g_active_profile : 0u;
            break;
        }
    }
    pthread_mutex_unlock(&g_hw_lock);

    if (retry_mod >= 0) {
        size_t added = 0;
        if (pnum_snap >= 1 && pnum_snap <= 2) {
            uint32_t pidx = pnum_snap - 1u;
            uint32_t mask = 0;
            bool paged_out = false, mismatch = false;
            bool ok = verify_profile_at_va(read_va, read_opaque, retry_base, retry_size,
                                           &g_profiles[pidx], &mask, &paged_out, &mismatch);
            pthread_mutex_lock(&g_hw_lock);
            if (g_runtime_gen == gen_snap && g_mods[retry_mod].valid &&
                g_mods[retry_mod].base == retry_base &&
                g_mods[retry_mod].size == retry_size &&
                g_mods[retry_mod].timestamp == retry_ts &&
                g_active_profile == pnum_snap && g_active_base == retry_base) {
                if (ok) {
                    register_profile_sites_locked(retry_base, retry_size, pidx, mask,
                                                  new_gvas, max_new, &added);
                    if (!paged_out) {
                        g_mods[retry_mod].pending_retry = 0;
                        publish_hw_mods_locked();
                    }
                } else if (mismatch) {
                    g_mods[retry_mod].pending_retry = 0;
                    g_mods[retry_mod].is_vm3d = 0;
                    publish_hw_mods_locked();
                    clear_active_hooks_locked();
                }
            }
            pthread_mutex_unlock(&g_hw_lock);
        } else {
            // Initial scan hit paged-out core sites before any profile locked on.
            uint32_t matched_prof = 0xFFFFFFFFu;
            uint32_t matched_mask = 0;
            bool matched_paged_out = false;
            bool any_cand_paged_out = false;
            for (uint32_t p = 0; p < 2u; p++) {
                uint32_t mask = 0;
                bool paged_out = false, mismatch = false;
                if (verify_profile_at_va(read_va, read_opaque, retry_base, retry_size,
                                         &g_profiles[p], &mask, &paged_out, &mismatch)) {
                    matched_prof = p;
                    matched_mask = mask;
                    matched_paged_out = paged_out;
                    break;
                }
                if (!mismatch && paged_out)
                    any_cand_paged_out = true;
            }
            pthread_mutex_lock(&g_hw_lock);
            if (g_runtime_gen == gen_snap && g_mods[retry_mod].valid &&
                g_mods[retry_mod].base == retry_base &&
                g_mods[retry_mod].size == retry_size &&
                g_mods[retry_mod].timestamp == retry_ts) {
                if (matched_prof != 0xFFFFFFFFu) {
                    g_mods[retry_mod].is_vm3d = 1u;
                    g_mods[retry_mod].pending_retry = matched_paged_out ? 1u : 0u;
                    publish_hw_mods_locked();
                    register_profile_sites_locked(retry_base, retry_size, matched_prof, matched_mask,
                                                  new_gvas, max_new, &added);
                } else if (!any_cand_paged_out) {
                    g_mods[retry_mod].is_vm3d = 0u;
                    g_mods[retry_mod].pending_retry = 0u;
                    publish_hw_mods_locked();
                }
            }
            pthread_mutex_unlock(&g_hw_lock);
        }
        if (out_new_count) *out_new_count = added;
        return added > 0;
    }

    // Walk backward page-by-page to find the containing PE64 image base.
    uint64_t found_base = 0;
    uint32_t found_size = 0, found_ts = 0, sec_off = 0;
    uint16_t num_secs = 0;
    bool stopped_unmapped = false;
    uint32_t last_step = 0;
    for (uint32_t step = 0; step < VM3D_MAX_WALK_PAGES; step++) {
        uint64_t cand = cur_page - (uint64_t)step * 4096ULL;
        if (step > 0 && cand > cur_page) break;
        uint8_t mz[2];
        if (!read_va(read_opaque, cand, mz, sizeof mz)) {
            stopped_unmapped = true;
            last_step = step;
            break;
        }
        last_step = step;
        if (mz[0] == 'M' && mz[1] == 'Z') {
            if (pe_header_info(read_va, read_opaque, cand, &found_size, &found_ts,
                               &sec_off, &num_secs) &&
                cur_page < cand + found_size) {
                found_base = cand;
                break;
            }
        }
    }
    if (!found_base) {
        if (!stopped_unmapped || last_step > 0u) {
            pthread_mutex_lock(&g_hw_lock);
            if (g_runtime_gen == gen_snap)
                __atomic_store_n(&g_hw_neg_pages[hw_neg_hash(cur_page)], cur_page | 1ULL, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&g_hw_lock);
        }
        return false;
    }

    bool patched = pe_is_offline_patched(read_va, read_opaque, found_base, sec_off, num_secs);
    uint32_t matched_prof = 0xFFFFFFFFu;
    uint32_t matched_mask = 0;
    bool any_paged_out = false;
    bool any_cand_paged_out = false;
    if (!patched) {
        for (uint32_t p = 0; p < 2u; p++) {
            uint32_t mask = 0;
            bool paged_out = false, mismatch = false;
            if (verify_profile_at_va(read_va, read_opaque, found_base, found_size,
                                     &g_profiles[p], &mask, &paged_out, &mismatch)) {
                matched_prof = p;
                matched_mask = mask;
                any_paged_out = paged_out;
                break;
            }
            if (!mismatch && paged_out)
                any_cand_paged_out = true;
        }
    }

    size_t added = 0;
    pthread_mutex_lock(&g_hw_lock);
    g_stat_modules_scanned++;
    // Avoid duplicate module record.
    int slot = -1;
    for (uint32_t i = 0; i < g_mod_count; i++) {
        if (g_mods[i].valid && g_mods[i].base == found_base &&
            g_mods[i].size == found_size && g_mods[i].timestamp == found_ts) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) {
        if (g_mod_count < VM3D_MAX_MODULES) {
            slot = (int)g_mod_count++;
        } else {
            // Never evict the active vm3d module record.
            uint32_t cand = g_mod_next++ % VM3D_MAX_MODULES;
            if (g_mods[cand].is_vm3d)
                cand = (cand + 1u) % VM3D_MAX_MODULES;
            slot = (int)cand;
        }
    }
    bool keep_retry = !patched && ((matched_prof != 0xFFFFFFFFu && any_paged_out) ||
                                   (matched_prof == 0xFFFFFFFFu && any_cand_paged_out));
    g_mods[slot] = (Vm3dModRec){
        .base = found_base,
        .size = found_size,
        .timestamp = found_ts,
        .is_vm3d = (matched_prof != 0xFFFFFFFFu || keep_retry) ? 1u : 0u,
        .skipped_patched = patched ? 1u : 0u,
        .pending_retry = keep_retry ? 1u : 0u,
        .retry_ctr = 0,
        .valid = 1u,
    };
    publish_hw_mods_locked();
    if (patched) {
        g_stat_modules_skipped_patched++;
        fprintf(stderr,
                "[hvdbt-hwvsync] auto-skipped offline-patched module (.hvsync/.hvsdat) @ 0x%llx\n",
                (unsigned long long)found_base);
    } else if (matched_prof != 0xFFFFFFFFu) {
        register_profile_sites_locked(found_base, found_size, matched_prof, matched_mask,
                                      new_gvas, max_new, &added);
    }
    pthread_mutex_unlock(&g_hw_lock);
    if (out_new_count) *out_new_count = added;
    return added > 0;
}

typedef struct {
    const uint8_t *raw;
    size_t len;
    uint64_t image_base;
} BufReader;

static bool buf_read_pe(void *opaque, uint64_t va, void *out, size_t len) {
    const BufReader *r = (const BufReader *)opaque;
    if (va < r->image_base || r->len < 0x100) return false;
    uint64_t rva = va - r->image_base;
    if (rd_u16(r->raw) != VM3D_PE_DOS_MAGIC) return false;
    uint32_t pe_off = rd_u32(r->raw + 0x3C);
    if (pe_off < 0x40u || (size_t)pe_off > r->len || r->len - (size_t)pe_off < 24u + 64u)
        return false;
    if (rd_u32(r->raw + pe_off) != VM3D_PE_NT_SIG) return false;
    uint16_t num_secs = rd_u16(r->raw + pe_off + 6);
    uint16_t opt_sz = rd_u16(r->raw + pe_off + 20);
    if (opt_sz < 64u) return false;
    uint32_t hdr_sz = rd_u32(r->raw + pe_off + 24u + 60u);
    if (rva < hdr_sz && len <= (uint64_t)hdr_sz - rva &&
        rva <= r->len && len <= r->len - (size_t)rva) {
        memcpy(out, r->raw + (size_t)rva, len);
        return true;
    }
    size_t after_opt = r->len - (size_t)pe_off - 24u;
    size_t sec_hdr_bytes = (size_t)num_secs * 40u;
    if ((size_t)opt_sz > after_opt || sec_hdr_bytes > after_opt - (size_t)opt_sz)
        return false;
    size_t sec_tbl = (size_t)pe_off + 24u + (size_t)opt_sz;
    for (uint16_t i = 0; i < num_secs; i++) {
        const uint8_t *s = r->raw + sec_tbl + (size_t)i * 40u;
        uint32_t sv = rd_u32(s + 12);
        uint32_t sraw_sz = rd_u32(s + 16);
        uint32_t sraw_ptr = rd_u32(s + 20);
        if (rva >= sv && (rva - sv) < sraw_sz && len <= (uint64_t)sraw_sz - (rva - sv)) {
            size_t rel = (size_t)(rva - sv);
            if ((size_t)sraw_ptr <= r->len && rel <= r->len - (size_t)sraw_ptr &&
                len <= r->len - (size_t)sraw_ptr - rel) {
                memcpy(out, r->raw + (size_t)sraw_ptr + rel, len);
                return true;
            }
        }
    }
    return false;
}

bool vm3d_hwvsync_scan_pe_buffer(const uint8_t *pe, size_t pe_len, uint64_t image_base,
                                 const char **out_profile_id, bool *out_skipped_patched,
                                 Vm3dHookEntry *out_hooks, size_t max_hooks, size_t *out_count) {
    if (out_profile_id) *out_profile_id = NULL;
    if (out_skipped_patched) *out_skipped_patched = false;
    if (out_count) *out_count = 0;
    if (!pe || pe_len < 0x100) return false;

    BufReader br = { .raw = pe, .len = pe_len, .image_base = image_base };
    uint32_t image_size = 0, ts = 0, sec_off = 0;
    uint16_t num_secs = 0;
    if (!pe_header_info(buf_read_pe, &br, image_base, &image_size, &ts, &sec_off, &num_secs))
        return false;
    if (pe_is_offline_patched(buf_read_pe, &br, image_base, sec_off, num_secs)) {
        if (out_skipped_patched) *out_skipped_patched = true;
        return false;
    }
    for (uint32_t p = 0; p < 2u; p++) {
        uint32_t mask = 0;
        bool paged_out = false, mismatch = false;
        if (verify_profile_at_va(buf_read_pe, &br, image_base, image_size,
                                 &g_profiles[p], &mask, &paged_out, &mismatch)) {
            if (out_profile_id) *out_profile_id = g_profiles[p].id;
            size_t cnt = 0;
            for (uint32_t i = 0; i < g_profiles[p].site_count && cnt < max_hooks; i++) {
                if (!(mask & (1u << i))) continue;
                const Vm3dSiteSpec *s = &g_profiles[p].sites[i];
                uint32_t rva = (uint32_t)(s->va - g_profiles[p].image_base);
                if (out_hooks) {
                    out_hooks[cnt] = (Vm3dHookEntry){
                        .gva = image_base + rva,
                        .image_base = image_base,
                        .image_size = image_size,
                        .rva = rva,
                        .kind = s->kind,
                        .len = s->len,
                        .prof_idx = (uint8_t)p,
                        .site_idx = (uint8_t)i,
                    };
                }
                cnt++;
            }
            if (out_count) *out_count = cnt;
            return true;
        }
    }
    return false;
}

// ---- Safe guest memory helpers ----

static inline bool read_u32_va(Vm3dReadFn r, void *o, uint64_t va, uint32_t *out) {
    uint8_t b[4];
    if (!r(o, va, b, 4)) return false;
    *out = rd_u32(b);
    return true;
}

static inline bool read_u64_va(Vm3dReadFn r, void *o, uint64_t va, uint64_t *out) {
    uint8_t b[8];
    if (!r(o, va, b, 8)) return false;
    *out = rd_u64(b);
    return true;
}

static inline bool write_u32_va(Vm3dWriteFn w, void *o, uint64_t va, uint32_t val) {
    return w(o, va, &val, 4);
}

static inline bool write_u64_va(Vm3dWriteFn w, void *o, uint64_t va, uint64_t val) {
    return w(o, va, &val, 8);
}

static inline void set_logic32_flags(Vm3dCpuRegs *regs, uint32_t val) {
    // x86 `and r32, r32`: CF=0, OF=0, SF=(val>>31), ZF=(val==0), PF=even(val&0xff).
    // ARM64 SPSR NZCV: N=bit31, Z=bit30, C=bit29 (inverted CF -> 1 means CF=0!), V=bit28.
    uint64_t s = regs->spsr & ~(0xFULL << 28);
    s |= (1ULL << 29); // CF = 0
    if (val & 0x80000000u) s |= (1ULL << 31);
    if (val == 0u) s |= (1ULL << 30);
    regs->spsr = s;
    regs->pf = (uint64_t)(val & 0xFFu);
    regs->af = regs->pf; // AF undefined; keep clean
}

// Replicates helper_sync_host_hz(rcx = devExt) from patch-vm3dmp-hwvsync.py:740-803.
static uint32_t helper_sync_host_hz(const Vm3dProfile *p, uint64_t base, uint64_t dev_ext,
                                    uint8_t cr8, Vm3dReadFn read_va, Vm3dWriteFn write_va,
                                    void *mem_opaque) {
    if (!dev_ext || cr8 > 2u)
        return 0u;
    uint64_t iobase = 0;
    if (!read_u64_va(read_va, mem_opaque, dev_ext + 0x10ULL, &iobase) || iobase == 0ULL)
        return 0u;
    uint32_t live_hz = query_live_hz();
    if (live_hz < VM3D_MIN_HZ || live_hz > VM3D_MAX_HZ)
        return 0u;

    uint64_t def_va = dev_ext + p->vsync_default_hz_offset;
    uint64_t max_va = def_va + 4ULL;
    if (!write_u32_va(write_va, mem_opaque, def_va, live_hz))
        return 0u;
    pthread_mutex_lock(&g_hz_max_lock);
    uint32_t cur_max = 0;
    bool max_ok = true;
    if (read_u32_va(read_va, mem_opaque, max_va, &cur_max) && cur_max < live_hz)
        max_ok = write_u32_va(write_va, mem_opaque, max_va, live_hz);
    pthread_mutex_unlock(&g_hz_max_lock);
    if (!max_ok)
        return 0u;

    uint32_t mhz = live_hz * 1000u;
    uint64_t mc_va = base + (p->va_mode_count - p->image_base);
    uint64_t mt_va = base + (p->va_mode_table - p->image_base);
    uint32_t mode_cnt = 0;
    if (read_u32_va(read_va, mem_opaque, mc_va, &mode_cnt) &&
        mode_cnt > 0u && mode_cnt <= VM3D_MAX_MODE_COUNT) {
        for (uint32_t i = 0; i < mode_cnt; i++) {
            (void)write_u32_va(write_va, mem_opaque, mt_va + (uint64_t)i * 12ULL + 8ULL, mhz);
        }
    }
    uint64_t cm_va = base + (p->va_custom_modes - p->image_base);
    for (uint32_t i = 0; i < VM3D_CUSTOM_MODE_SLOTS; i++) {
        uint64_t ent = cm_va + (uint64_t)i * 12ULL;
        uint32_t w = 0, h = 0;
        if (read_u32_va(read_va, mem_opaque, ent, &w) && w != 0u &&
            read_u32_va(read_va, mem_opaque, ent + 4ULL, &h) && h != 0u) {
            (void)write_u32_va(write_va, mem_opaque, ent + 8ULL, mhz);
        }
    }
    __atomic_fetch_add(&g_sync_count, 1ULL, __ATOMIC_RELAXED);
    return live_hz;
}

static bool push_win64_ret(uint64_t orig_rsp, uint64_t ret_rip,
                           Vm3dWriteFn write_va, void *mem_opaque,
                           uint64_t *out_rsp_aligned, uint64_t *out_rsp_new) {
    if (orig_rsp < 0x30ULL) return false;
    uint64_t rsp_aligned = (orig_rsp - 0x20ULL) & ~0xFULL;
    if (rsp_aligned < 8ULL) return false;
    uint64_t rsp_new = rsp_aligned - 8ULL;
    if (!write_u64_va(write_va, mem_opaque, rsp_new, ret_rip))
        return false;
    *out_rsp_aligned = rsp_aligned;
    *out_rsp_new = rsp_new;
    return true;
}

Vm3dEvalResult vm3d_hwvsync_eval(const Vm3dHookEntry *hook, uint32_t vcpu_idx,
                                 Vm3dCpuRegs *regs,
                                 Vm3dReadFn read_va, Vm3dWriteFn write_va,
                                 Vm3dRmwU32Fn rmw_u32, void *mem_opaque) {
    Vm3dEvalResult out = { .kind = VM3D_ACT_FALLBACK, .target_rip = 0, .push_rs_zero = false };
    if (!hook || !regs || !read_va || !write_va || !rmw_u32 || hook->prof_idx >= 2)
        return out;
    if (vcpu_idx >= MAX_VCPUS) vcpu_idx = 0;

    const Vm3dProfile *p = &g_profiles[hook->prof_idx];
    uint64_t base = hook->image_base;
    uint64_t rip = hook->gva;
    uint64_t next_rip = rip + hook->len;
    bool enabled = vm3d_hwvsync_enabled();

    if (hook->kind < 16u)
        __atomic_fetch_add(&g_stat_hook_hits[hook->kind], 1ULL, __ATOMIC_RELAXED);

    switch (hook->kind) {
    case VM3D_HK_SET_VSYNC_ENABLE: {
        // Hook 2: replaces `call SetVSyncTimerInterval_Inner` (rcx = devExt).
        if (!enabled) return out;
        uint64_t dev_ext = regs->x[1];
        if (!dev_ext) return out;
        if (p->vsync_thread_offset != 0u) {
            uint8_t vt = 1u;
            if (!read_va(mem_opaque, dev_ext + p->vsync_thread_offset, &vt, 1) || vt != 0u)
                return out; // Honor guest vsyncThread=TRUE fallback
        }
        uint32_t mask = 0;
        if (!read_u32_va(read_va, mem_opaque, dev_ext + p->irq_mask_offset, &mask))
            return out;
        if (mask == 0u) {
            // Interrupts not enabled yet; Hook 4 will OR 0x100 during VM3D_EnableInterrupts.
            __atomic_store_n(&g_wanted, 1u, __ATOMIC_RELEASE);
            out.kind = VM3D_ACT_JUMP;
            out.target_rip = next_rip;
            return out;
        }
        // Verify and write return address before mutating devExt->irqMask or g_wanted.
        if (regs->x[4] < 8ULL || !write_u64_va(write_va, mem_opaque, regs->x[4] - 8ULL, next_rip))
            return out;
        uint32_t new_mask = 0;
        if (!rmw_u32(mem_opaque, dev_ext + p->irq_mask_offset,
                     0xFFFFFFFFu, VM3D_SVGA_IRQFLAG_HOST_VSYNC, &new_mask))
            return out;
        __atomic_store_n(&g_wanted, 1u, __ATOMIC_RELEASE);
        regs->x[4] -= 8ULL;
        regs->x[2] = VM3D_SVGA_REG_IRQMASK; // edx = 0x21
        regs->x[8] = new_mask;              // r8d = devExt->irqMask
        out.kind = VM3D_ACT_JUMP;
        out.target_rip = base + (p->va_svga_write_reg - p->image_base);
        out.push_rs_zero = true;
        return out;
    }

    case VM3D_HK_VSYNC_DISABLE: {
        // Hook 3: replaces `call VM3D_CancelTimer(rcx=devExt, edx=2)` (two-phase reentry).
        // Phase 2 ALWAYS completes even if disabled mid-flight (preserves guest rsp/regs).
        Vm3dReentrySlot *slots = g_reentry[vcpu_idx];
        for (int s = (int)VM3D_REENTRY_DEPTH - 1; s >= 0; s--) {
            if (slots[s].active && slots[s].kind == VM3D_HK_VSYNC_DISABLE &&
                slots[s].expected_rip == rip && regs->x[4] == slots[s].expected_rsp) {
                uint64_t saved_rcx = slots[s].saved_x[1];
                uint64_t saved_rbx = slots[s].saved_x[3];
                uint64_t orig_rsp = slots[s].saved_x[4];
                slots[s].active = 0;
                __atomic_fetch_sub(&g_active_reentries, 1u, __ATOMIC_RELEASE);
                if (orig_rsp < 8ULL || !write_u64_va(write_va, mem_opaque, orig_rsp - 8ULL, next_rip)) {
                    regs->x[4] = orig_rsp;
                    regs->x[1] = saved_rcx;
                    regs->x[2] = 2u;
                    regs->x[3] = saved_rbx;
                    return out;
                }
                regs->x[4] = orig_rsp - 8ULL;
                regs->x[1] = saved_rcx;
                regs->x[2] = 2u;
                regs->x[3] = saved_rbx;
                out.kind = VM3D_ACT_JUMP;
                out.target_rip = base + (p->va_cancel_timer - p->image_base);
                out.push_rs_zero = true;
                return out;
            }
        }
        if (!enabled) return out;
        uint64_t dev_ext = regs->x[1];
        if (!dev_ext) {
            __atomic_store_n(&g_wanted, 0u, __ATOMIC_RELEASE);
            return out;
        }
        uint32_t mask = 0;
        if (!read_u32_va(read_va, mem_opaque, dev_ext + p->irq_mask_offset, &mask))
            return out;
        if (!(mask & VM3D_SVGA_IRQFLAG_HOST_VSYNC)) {
            __atomic_store_n(&g_wanted, 0u, __ATOMIC_RELEASE);
            return out;
        }
        // Find free reentry slot (skip if nested same-RIP or stack full).
        int free_idx = -1;
        for (int s = 0; s < (int)VM3D_REENTRY_DEPTH; s++) {
            if (slots[s].active && slots[s].expected_rip == rip)
                return out;
            if (!slots[s].active && free_idx < 0)
                free_idx = s;
        }
        if (free_idx < 0) return out;
        // Write synthetic Win64 call frame BEFORE clearing irqMask or g_wanted.
        uint64_t orig_rsp = regs->x[4];
        uint64_t rsp_aligned = 0, rsp_new = 0;
        if (!push_win64_ret(orig_rsp, rip, write_va, mem_opaque, &rsp_aligned, &rsp_new))
            return out;
        uint32_t new_mask = 0;
        if (!rmw_u32(mem_opaque, dev_ext + p->irq_mask_offset,
                     ~VM3D_SVGA_IRQFLAG_HOST_VSYNC, 0u, &new_mask))
            return out;
        __atomic_store_n(&g_wanted, 0u, __ATOMIC_RELEASE);
        Vm3dReentrySlot *sl = &slots[free_idx];
        memset(sl, 0, sizeof *sl);
        sl->active = 1u;
        sl->kind = VM3D_HK_VSYNC_DISABLE;
        sl->expected_rip = rip;
        sl->expected_rsp = rsp_aligned;
        memcpy(sl->saved_x, regs->x, sizeof sl->saved_x);
        sl->saved_spsr = regs->spsr;
        sl->saved_pf = regs->pf;
        sl->saved_af = regs->af;
        __atomic_fetch_add(&g_active_reentries, 1u, __ATOMIC_RELEASE);

        regs->x[4] = rsp_new;
        regs->x[2] = VM3D_SVGA_REG_IRQMASK; // edx = 0x21
        regs->x[8] = new_mask;              // r8d = devExt->irqMask
        out.kind = VM3D_ACT_JUMP;
        out.target_rip = base + (p->va_svga_write_reg - p->image_base);
        out.push_rs_zero = true;
        return out;
    }

    case VM3D_HK_GET_IRQMASK: {
        // Hook 4: replaces `mov r8d, 0x19` (6B) at DIRQL inside VM3D_EnableInterrupts.
        // Host helper leaves regs->spsr, pf, af strictly untouched (preserves ZF from cmp [rcx+0x60],0!).
        uint32_t mask = 0x19u;
        if (enabled && __atomic_load_n(&g_wanted, __ATOMIC_ACQUIRE) != 0u)
            mask |= VM3D_SVGA_IRQFLAG_HOST_VSYNC;
        regs->x[8] = mask;
        out.kind = VM3D_ACT_JUMP;
        out.target_rip = next_rip;
        return out;
    }

    case VM3D_HK_ISR_VSYNC: {
        // Hook 5: replaces 8B `mov eax,[rbx+0x64]; xor r14d,r14d; and <esi|edi>,eax` at DIRQL.
        // Phase 2 ALWAYS completes even if disabled mid-flight (preserves guest regs/spsr/rsp).
        Vm3dReentrySlot *slots = g_reentry[vcpu_idx];
        for (int s = (int)VM3D_REENTRY_DEPTH - 1; s >= 0; s--) {
            if (slots[s].active && slots[s].kind == VM3D_HK_ISR_VSYNC &&
                slots[s].expected_rip == rip && regs->x[4] == slots[s].expected_rsp) {
                memcpy(regs->x, slots[s].saved_x, sizeof regs->x);
                regs->spsr = slots[s].saved_spsr;
                regs->pf = slots[s].saved_pf;
                regs->af = slots[s].saved_af;
                slots[s].active = 0;
                __atomic_fetch_sub(&g_active_reentries, 1u, __ATOMIC_RELEASE);
                uint64_t p2 = __atomic_fetch_add(&g_irq_p2_count, 1ULL, __ATOMIC_RELAXED) + 1ULL;
                if (p2 == 1ULL)
                    fprintf(stderr, "[hvdbt-hwvsync] ISR VSync Phase-2 restored (irq_p2=1)\n");
                out.kind = VM3D_ACT_JUMP;
                out.target_rip = next_rip;
                return out;
            }
        }
        uint64_t dev_ext = regs->x[3]; // rbx
        uint32_t mask = 0;
        if (!read_u32_va(read_va, mem_opaque, dev_ext + p->irq_mask_offset, &mask))
            return out;
        uint32_t stat_reg = p->isr_status_reg; // 6 (esi) or 7 (edi)
        uint32_t masked = (uint32_t)regs->x[stat_reg] & mask;
        regs->x[0] = (uint64_t)mask;
        regs->x[14] = 0ULL;
        regs->x[stat_reg] = (uint64_t)masked;
        set_logic32_flags(regs, masked);

        if (!enabled || !(masked & VM3D_SVGA_IRQFLAG_HOST_VSYNC)) {
            out.kind = VM3D_ACT_JUMP;
            out.target_rip = next_rip;
            return out;
        }
        int free_idx = -1;
        for (int s = 0; s < (int)VM3D_REENTRY_DEPTH; s++) {
            if (slots[s].active && slots[s].expected_rip == rip) {
                // Already in reentry for this RIP on this vCPU; do not corrupt outer slot.
                out.kind = VM3D_ACT_JUMP;
                out.target_rip = next_rip;
                return out;
            }
            if (!slots[s].active && free_idx < 0)
                free_idx = s;
        }
        if (free_idx < 0) {
            out.kind = VM3D_ACT_JUMP;
            out.target_rip = next_rip;
            return out;
        }
        uint64_t orig_rsp = regs->x[4];
        uint64_t rsp_aligned = 0, rsp_new = 0;
        if (!push_win64_ret(orig_rsp, rip, write_va, mem_opaque, &rsp_aligned, &rsp_new)) {
            out.kind = VM3D_ACT_JUMP;
            out.target_rip = next_rip;
            return out;
        }
        Vm3dReentrySlot *sl = &slots[free_idx];
        memset(sl, 0, sizeof *sl);
        sl->active = 1u;
        sl->kind = VM3D_HK_ISR_VSYNC;
        sl->expected_rip = rip;
        sl->expected_rsp = rsp_aligned;
        memcpy(sl->saved_x, regs->x, sizeof sl->saved_x);
        sl->saved_spsr = regs->spsr;
        sl->saved_pf = regs->pf;
        sl->saved_af = regs->af;
        __atomic_fetch_add(&g_active_reentries, 1u, __ATOMIC_RELEASE);

        uint64_t cnt = __atomic_fetch_add(&g_irq_count, 1ULL, __ATOMIC_RELAXED) + 1ULL;
        if (cnt == 1ULL || (cnt % 1000ULL) == 0ULL) {
            fprintf(stderr,
                    "[hvdbt-hwvsync] ISR VSync IRQ fired (irq_count=%llu, wanted=%u, live_hz=%u)\n",
                    (unsigned long long)cnt,
                    __atomic_load_n(&g_wanted, __ATOMIC_RELAXED),
                    query_live_hz());
        }
        regs->x[4] = rsp_new;
        regs->x[1] = dev_ext; // rcx = rbx
        regs->x[2] = 2u;      // edx = 2 (VSync DPC slot)
        out.kind = VM3D_ACT_JUMP;
        out.target_rip = base + (p->va_queue_dpc - p->image_base);
        out.push_rs_zero = true;
        return out;
    }

    case VM3D_HK_CUSTOM_MODE_HZ: {
        // Hook 6: replaces `call ValidateCustomMode(rcx=devExt, rdx=&entry)`.
        if (enabled && regs->x[2]) {
            uint64_t dev_ext = regs->x[1];
            uint32_t live = helper_sync_host_hz(p, base, dev_ext, regs->cr8, read_va, write_va, mem_opaque);
            if (live >= VM3D_MIN_HZ) {
                (void)write_u32_va(write_va, mem_opaque, regs->x[2] + 0x0CULL, live * 1000u);
            } else if (dev_ext) {
                uint32_t def_hz = 0, cur_mhz = 0;
                if (read_u32_va(read_va, mem_opaque, dev_ext + p->vsync_default_hz_offset, &def_hz) &&
                    def_hz >= VM3D_MIN_HZ && def_hz <= VM3D_MAX_HZ &&
                    read_u32_va(read_va, mem_opaque, regs->x[2] + 0x0CULL, &cur_mhz) &&
                    (cur_mhz == 0u || cur_mhz == 60000u || cur_mhz == 64000u)) {
                    (void)write_u32_va(write_va, mem_opaque, regs->x[2] + 0x0CULL, def_hz * 1000u);
                }
            }
        }
        // Fall back to execute original `call ValidateCustomMode` natively (preserves R_RS & stack).
        return out;
    }

    case VM3D_HK_TOPO_SCREEN_HZ: {
        // Hook 7: replaces 18B block (r11 = devExt, r8 = &screen). Preserves all regs except eax.
        if (!enabled) return out;
        uint64_t dev_ext = regs->x[11];
        uint64_t scr = regs->x[8];
        if (!scr) return out;
        uint32_t live = helper_sync_host_hz(p, base, dev_ext, regs->cr8, read_va, write_va, mem_opaque);
        if (live >= VM3D_MIN_HZ) {
            if (!write_u32_va(write_va, mem_opaque, scr + 0x20ULL, live))
                return out;
            regs->x[0] = (uint64_t)live;
        } else {
            uint32_t cur_hz = 0, def_hz = 0;
            if (!read_u32_va(read_va, mem_opaque, scr + 0x20ULL, &cur_hz))
                return out;
            uint32_t final_hz = cur_hz;
            if ((cur_hz == 0u || cur_hz == 60u || cur_hz == 64u) && dev_ext &&
                read_u32_va(read_va, mem_opaque, dev_ext + p->vsync_default_hz_offset, &def_hz) &&
                def_hz >= VM3D_MIN_HZ && def_hz <= VM3D_MAX_HZ) {
                if (!write_u32_va(write_va, mem_opaque, scr + 0x20ULL, def_hz))
                    return out;
                final_hz = def_hz;
            }
            regs->x[0] = (uint64_t)final_hz;
        }
        out.kind = VM3D_ACT_JUMP;
        out.target_rip = next_rip;
        return out;
    }

    case VM3D_HK_FILL_TARGET_MODE: {
        // Hook 8: FillTargetMode prologue (rcx = devExt, [rsp+0x28] = refreshMHz).
        if (enabled) {
            uint64_t dev_ext = regs->x[1];
            uint32_t live = helper_sync_host_hz(p, base, dev_ext, regs->cr8, read_va, write_va, mem_opaque);
            if (live >= VM3D_MIN_HZ) {
                (void)write_u32_va(write_va, mem_opaque, regs->x[4] + 0x28ULL, live * 1000u);
            } else if (dev_ext) {
                uint32_t cur_mhz = 0, def_hz = 0;
                if (read_u32_va(read_va, mem_opaque, regs->x[4] + 0x28ULL, &cur_mhz) && cur_mhz == 60000u &&
                    read_u32_va(read_va, mem_opaque, dev_ext + p->vsync_default_hz_offset, &def_hz) &&
                    def_hz > 60u && def_hz <= VM3D_MAX_HZ) {
                    (void)write_u32_va(write_va, mem_opaque, regs->x[4] + 0x28ULL, def_hz * 1000u);
                }
            }
        }
        // Run original prologue (`mov [rsp+8], rbx; push rbp`) natively.
        return out;
    }

    case VM3D_HK_REC_VIDPN_HZ:
    case VM3D_HK_ENUM_VIDPN_HZ:
    case VM3D_HK_REC_MON_MODES_HZ: {
        // Hooks 9, 10, 12: prologues taking rcx = devExt; execute original prologue natively after sync.
        if (enabled)
            (void)helper_sync_host_hz(p, base, regs->x[1], regs->cr8, read_va, write_va, mem_opaque);
        return out;
    }

    case VM3D_HK_QUERY_ADAPTER_HZ: {
        // Hook 11: replaces 9B `mov eax,[rbx+vsyncDefaultHz]; mov [rdi+0x48],eax` (W22 only).
        if (!enabled) return out;
        uint64_t dev_ext = regs->x[3]; // rbx
        (void)helper_sync_host_hz(p, base, dev_ext, regs->cr8, read_va, write_va, mem_opaque);
        uint32_t hz = 0;
        if (!read_u32_va(read_va, mem_opaque, dev_ext + p->vsync_default_hz_offset, &hz))
            return out;
        if (!write_u32_va(write_va, mem_opaque, regs->x[7] + 0x48ULL, hz))
            return out;
        regs->x[0] = (uint64_t)hz;
        out.kind = VM3D_ACT_JUMP;
        out.target_rip = next_rip;
        return out;
    }

    default:
        return out;
    }
}

// ---- ARM64 jump stub emitter & bounded cache ----

static size_t emit_mov64(uint32_t *out, size_t n, int rd, uint64_t val) {
    out[n++] = 0xD2800000u | (((uint32_t)(val & 0xFFFFu)) << 5) | (uint32_t)rd;
    out[n++] = 0xF2A00000u | (((uint32_t)((val >> 16) & 0xFFFFu)) << 5) | (uint32_t)rd;
    out[n++] = 0xF2C00000u | (((uint32_t)((val >> 32) & 0xFFFFu)) << 5) | (uint32_t)rd;
    out[n++] = 0xF2E00000u | (((uint32_t)((val >> 48) & 0xFFFFu)) << 5) | (uint32_t)rd;
    return n;
}

size_t vm3d_hwvsync_emit_trap_stub(uint32_t *out, size_t cap_words,
                                   uint32_t svc_num, uint64_t rip) {
    if (!out || cap_words < 3)
        return 0;
    out[0] = 0xD4000001u | ((svc_num & 0xFFFFu) << 5);
    out[1] = (uint32_t)(rip & 0xFFFFFFFFu);
    out[2] = (uint32_t)(rip >> 32);
    sys_icache_invalidate(out, 3 * sizeof(uint32_t));
    return 3;
}

size_t vm3d_hwvsync_emit_jump_stub(uint32_t *out, size_t cap_words,
                                   uint64_t stub_va, uint64_t stub_lookup_va,
                                   uint64_t target_rip, bool push_rs_zero) {
    if (!out || cap_words < 16)
        return 0;
    size_t n = 0;
    if (push_rs_zero) {
        // Balance callee `ret` shadow-return pop without risking `br 0` or underflow:
        // if (x26 > ctx->rs_top - RSTACK_BYTES + 16) stp xzr, xzr, [x26, #-16]!
        // When callee returns, pred_rip (0) != ret_rip -> _stub_ret_miss resets R_RS & calls HC_TRANSLATE.
        out[n++] = 0xF9409650u; // ldr  x16, [x18, #296]  (CTX_RS_TOP)
        out[n++] = 0xD1401211u; // sub  x17, x16, #4, lsl #12 (16384 = RSTACK_BYTES)
        out[n++] = 0x91004231u; // add  x17, x17, #16
        out[n++] = 0xEB11035Fu; // cmp  x26, x17
        out[n++] = 0x54000049u; // b.ls +8 (skip stp)
        out[n++] = 0xA9BF7F5Fu; // stp  xzr, xzr, [x26, #-16]!
    }
    n = emit_mov64(out, n, 16, target_rip);
    int64_t bl_va = (int64_t)(stub_va + (uint64_t)n * 4ULL);
    int64_t d = ((int64_t)stub_lookup_va - bl_va) / 4;
    if (stub_lookup_va != 0 && d >= -(1LL << 25) && d < (1LL << 25)) {
        out[n++] = 0x94000000u | ((uint32_t)d & 0x03FFFFFFu); // bl stub_lookup
    } else if (stub_lookup_va != 0) {
        if (cap_words < n + 6) return 0;
        n = emit_mov64(out, n, 17, stub_lookup_va);
        out[n++] = 0xD63F0220u; // blr x17
    } else {
        // Standalone unit-test fallback: return x16 = target_rip to caller via x30.
        out[n++] = 0xAA1003E0u; // mov x0, x16
        out[n++] = 0xD65F03C0u; // ret x30
        sys_icache_invalidate(out, n * sizeof(uint32_t));
        return n;
    }
    out[n++] = 0xD61F02C0u; // br x22
    sys_icache_invalidate(out, n * sizeof(uint32_t));
    return n;
}

bool vm3d_hwvsync_lookup_stub(uint32_t part, uint32_t key, uint64_t rip,
                              uint64_t target_rip, bool push_rs_zero, uint64_t *out_arm) {
    if (out_arm) *out_arm = 0;
    if (!target_rip)
        return false;
    uint8_t prs = push_rs_zero ? 1u : 0u;
    bool hit = false;
    pthread_mutex_lock(&g_hw_lock);
    for (uint32_t i = 0; i < g_stub_count; i++) {
        if (g_stubs[i].valid && g_stubs[i].part == part && g_stubs[i].key == key &&
            g_stubs[i].rip == rip && g_stubs[i].target_rip == target_rip &&
            g_stubs[i].push_rs_zero == prs) {
            if (out_arm) *out_arm = g_stubs[i].arm;
            hit = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_hw_lock);
    return hit;
}

void vm3d_hwvsync_record_stub(uint32_t part, uint32_t key, uint64_t rip,
                              uint64_t target_rip, bool push_rs_zero, uint64_t arm) {
    if (!arm) return;
    uint8_t prs = push_rs_zero ? 1u : 0u;
    pthread_mutex_lock(&g_hw_lock);
    int slot = -1;
    int free_hole = -1;
    uint32_t cnt = g_stub_count;
    for (uint32_t i = 0; i < cnt; i++) {
        if (!g_stubs[i].valid) {
            if (free_hole < 0)
                free_hole = (int)i;
            continue;
        }
        if (g_stubs[i].part == part && g_stubs[i].key == key &&
            g_stubs[i].rip == rip && g_stubs[i].target_rip == target_rip &&
            g_stubs[i].push_rs_zero == prs) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) {
        if (free_hole >= 0) {
            slot = free_hole;
        } else if (cnt < VM3D_MAX_STUB_CACHE) {
            slot = (int)cnt;
            cnt++;
        } else {
            slot = (int)(g_stub_next++ % VM3D_MAX_STUB_CACHE);
        }
    }
    g_stubs[slot] = (Vm3dStubRec){
        .part = part,
        .key = key,
        .rip = rip,
        .target_rip = target_rip,
        .arm = arm,
        .push_rs_zero = prs,
        .valid = 1u,
    };
    __atomic_store_n(&g_stub_count, cnt, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_hw_lock);
}

bool vm3d_hwvsync_is_stub_arm(uint64_t arm) {
    if (!arm || __atomic_load_n(&g_stub_count, __ATOMIC_ACQUIRE) == 0u)
        return false;
    bool hit = false;
    pthread_mutex_lock(&g_hw_lock);
    for (uint32_t i = 0; i < g_stub_count; i++) {
        if (g_stubs[i].valid && g_stubs[i].arm == arm) {
            hit = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_hw_lock);
    return hit;
}

void vm3d_hwvsync_evict_stubs_for_rip(uint64_t rip) {
    pthread_mutex_lock(&g_hw_lock);
    for (uint32_t i = 0; i < g_stub_count; i++) {
        if (g_stubs[i].valid && g_stubs[i].rip == rip) {
            g_stubs[i].valid = 0;
            g_stubs[i].arm = 0;
        }
    }
    pthread_mutex_unlock(&g_hw_lock);
}

void vm3d_hwvsync_get_stats(Vm3dHwVsyncStats *out) {
    if (!out) return;
    pthread_mutex_lock(&g_hw_lock);
    out->modules_scanned = g_stat_modules_scanned;
    out->modules_skipped_patched = g_stat_modules_skipped_patched;
    out->hooks_registered = __atomic_load_n(&g_hook_count, __ATOMIC_RELAXED);
    out->irq_count = __atomic_load_n(&g_irq_count, __ATOMIC_RELAXED);
    out->sync_count = __atomic_load_n(&g_sync_count, __ATOMIC_RELAXED);
    for (size_t i = 0; i < 16; i++)
        out->hook_hits[i] = __atomic_load_n(&g_stat_hook_hits[i], __ATOMIC_RELAXED);
    out->wanted = __atomic_load_n(&g_wanted, __ATOMIC_RELAXED);
    out->active_profile = g_active_profile;
    pthread_mutex_unlock(&g_hw_lock);
}
