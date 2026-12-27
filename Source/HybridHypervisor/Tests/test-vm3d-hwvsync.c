// Comprehensive unit & ARM64-stub verification test for HVDBT Split-R/X
// vm3dmp.sys Hardware-IRQ VSync + Live Host Hz engine (vm3d_hwvsync.{h,c}).
#include "../Sources/CEngine/include/vm3d_hwvsync.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

// Canonical unslid profile constants (mirrors Source/tools/patch-vm3dmp-hwvsync.py).
static const uint64_t BASE_W22 = 0xFFFFF80140000000ULL;
static const uint64_t BASE_W7  = 0xFFFFF80250000000ULL;
static const uint32_t IMG_SIZE = 0x60000u;

typedef struct { uint32_t rva; uint8_t len; uint8_t bytes[18]; } SiteDef;

static const SiteDef W22_SITES[13] = {
    { 0x128C0u, 5, { 0xE8, 0x93, 0x00, 0x00, 0x00 } },
    { 0x12940u, 5, { 0xE8, 0x13, 0x00, 0x00, 0x00 } },
    { 0x11B05u, 5, { 0xE8, 0xF6, 0x57, 0x00, 0x00 } },
    { 0x13C26u, 6, { 0x41, 0xB8, 0x19, 0x00, 0x00, 0x00 } },
    { 0x11C7Du, 8, { 0x8B, 0x43, 0x64, 0x45, 0x33, 0xF6, 0x23, 0xF0 } },
    { 0x2C00Cu, 5, { 0xE8, 0x2F, 0x65, 0xFF, 0xFF } },
    { 0x54B1Fu, 5, { 0xE8, 0x1C, 0xDA, 0xFC, 0xFF } },
    { 0x23A1Eu, 18, { 0x41, 0x83, 0x78, 0x20, 0x00, 0x75, 0x0B, 0x41, 0x8B, 0x83,
                      0x60, 0x19, 0x00, 0x00, 0x41, 0x89, 0x40, 0x20 } },
    { 0x21A70u, 6, { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x55 } },
    { 0x54A50u, 5, { 0x48, 0x89, 0x5C, 0x24, 0x18 } },
    { 0x545A0u, 5, { 0x48, 0x89, 0x5C, 0x24, 0x18 } },
    { 0x227A8u, 5, { 0x48, 0x89, 0x5C, 0x24, 0x10 } },
    { 0x17691u, 9, { 0x8B, 0x83, 0x60, 0x19, 0x00, 0x00, 0x89, 0x47, 0x48 } },
};

static const SiteDef W7_SITES[13] = {
    { 0x11607u, 5, { 0xE8, 0xA0, 0x00, 0x00, 0x00 } },
    { 0x1168Fu, 5, { 0xE8, 0x18, 0x00, 0x00, 0x00 } },
    { 0x10DF5u, 5, { 0xE8, 0xB6, 0x57, 0x00, 0x00 } },
    { 0x10E4Cu, 5, { 0xE8, 0x5F, 0x57, 0x00, 0x00 } },
    { 0x129B6u, 6, { 0x41, 0xB8, 0x19, 0x00, 0x00, 0x00 } },
    { 0x11011u, 8, { 0x8B, 0x43, 0x64, 0x45, 0x33, 0xF6, 0x23, 0xF8 } },
    { 0x2AF16u, 5, { 0xE8, 0xF9, 0x62, 0xFF, 0xFF } },
    { 0x5291Fu, 5, { 0xE8, 0xF0, 0xE8, 0xFC, 0xFF } },
    { 0x2273Au, 18, { 0x41, 0x83, 0x78, 0x20, 0x00, 0x75, 0x0B, 0x41, 0x8B, 0x83,
                      0x80, 0x17, 0x00, 0x00, 0x41, 0x89, 0x40, 0x20 } },
    { 0x2079Cu, 6, { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x55 } },
    { 0x52850u, 5, { 0x48, 0x89, 0x5C, 0x24, 0x18 } },
    { 0x523A0u, 5, { 0x48, 0x89, 0x5C, 0x24, 0x18 } },
    { 0x21484u, 5, { 0x48, 0x89, 0x5C, 0x24, 0x10 } },
};

static uint32_t g_test_live_hz;
static int g_test_host_enabled;
static uint32_t g_test_inval_calls;

static uint32_t cb_live_hz(void) { return g_test_live_hz; }
static int cb_host_enabled(void) { return g_test_host_enabled; }
static void cb_inval(void *opaque, uint64_t gva) {
    (void)opaque; (void)gva;
    g_test_inval_calls++;
}

typedef struct {
    uint64_t base;
    uint8_t *buf;
    size_t len;
} MemRegion;

typedef struct {
    MemRegion regions[4];
    int count;
    bool skip_page;
    uint64_t skip_va;
    bool deny_write;
} MockMem;

static uint8_t *mock_resolve(MockMem *m, uint64_t va, size_t len) {
    if (m->skip_page) {
        uint64_t plo = m->skip_va & ~0xFFFULL;
        if (va < plo + 4096ULL && va + len > plo)
            return NULL;
    }
    for (int i = 0; i < m->count; i++) {
        MemRegion *r = &m->regions[i];
        if (va >= r->base && len <= r->len && va - r->base <= r->len - len)
            return r->buf + (va - r->base);
    }
    return NULL;
}

static bool mock_read(void *o, uint64_t va, void *out, size_t len) {
    uint8_t *p = mock_resolve((MockMem *)o, va, len);
    if (!p) return false;
    memcpy(out, p, len);
    return true;
}

static bool mock_write(void *o, uint64_t va, const void *in, size_t len) {
    MockMem *m = (MockMem *)o;
    if (m->deny_write) return false;
    uint8_t *p = mock_resolve(m, va, len);
    if (!p) return false;
    memcpy(p, in, len);
    return true;
}

static bool mock_rmw_u32(void *o, uint64_t va, uint32_t and_m, uint32_t or_m, uint32_t *out_new) {
    MockMem *m = (MockMem *)o;
    if (m->deny_write || (va & 3ULL) != 0) return false;
    uint32_t *p = (uint32_t *)mock_resolve(m, va, 4);
    if (!p) return false;
    uint32_t v = (*p & and_m) | or_m;
    *p = v;
    if (out_new) *out_new = v;
    return true;
}

static void wr_u16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void wr_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void wr_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static uint32_t rd_u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd_u64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static void build_synth_pe(uint8_t *img, const SiteDef *sites, int n_sites, bool add_hvsync) {
    memset(img, 0, IMG_SIZE);
    wr_u16(img + 0x00, 0x5A4Du); // MZ
    wr_u32(img + 0x3C, 0x80u);   // e_lfanew
    wr_u32(img + 0x80, 0x00004550u); // PE\0\0
    wr_u16(img + 0x84, 0x8664u);     // AMD64
    uint16_t nsec = add_hvsync ? 4u : 2u;
    wr_u16(img + 0x86, nsec);
    wr_u32(img + 0x88, 0x67001234u); // timestamp
    wr_u16(img + 0x94, 0xF0u);       // SizeOfOptionalHeader
    wr_u16(img + 0x98, 0x020Bu);     // PE32+
    wr_u32(img + 0x98 + 56, IMG_SIZE);
    wr_u32(img + 0x98 + 60, 0x400u); // SizeOfHeaders

    uint8_t *st = img + 0x98 + 0xF0;
    // .text (mapped 1:1 in synthetic flat memory image)
    memcpy(st + 0, ".text", 5);
    wr_u32(st + 8, 0x40000u); wr_u32(st + 12, 0x1000u);
    wr_u32(st + 16, 0x40000u); wr_u32(st + 20, 0x1000u);
    // PAGE
    memcpy(st + 40, "PAGE", 4);
    wr_u32(st + 48, 0x1E000u); wr_u32(st + 52, 0x41000u);
    wr_u32(st + 56, 0x1E000u); wr_u32(st + 60, 0x41000u);
    if (add_hvsync) {
        memcpy(st + 80, ".hvsync", 7);
        wr_u32(st + 88, 0x800u); wr_u32(st + 92, 0x5F000u);
        memcpy(st + 120, ".hvsdat", 7);
        wr_u32(st + 128, 0x200u); wr_u32(st + 132, 0x5F800u);
    }
    for (int i = 0; i < n_sites; i++)
        memcpy(img + sites[i].rva, sites[i].bytes, sites[i].len);
}

static void test_weak_defaults_and_env(void) {
    assert(vmsvga_hvdbt_get_live_hz() == 0u);
    assert(vmsvga_hvdbt_host_vsync_irq_enabled() == 0);
    unsetenv("LC_HVDBT_VM3D_HWVSYNC");
    vm3d_hwvsync_set_host_callbacks(NULL, NULL);
    vm3d_hwvsync_init(cb_inval, NULL);
    assert(vm3d_hwvsync_get_mode() == -1);
    assert(!vm3d_hwvsync_enabled());

    g_test_inval_calls = 0;
    g_test_host_enabled = 1;
    vm3d_hwvsync_set_host_callbacks(cb_live_hz, cb_host_enabled);
    assert(vm3d_hwvsync_enabled());

    setenv("LC_HVDBT_VM3D_HWVSYNC", "0", 1);
    vm3d_hwvsync_init_from_env();
    assert(!vm3d_hwvsync_enabled());
    assert(g_test_inval_calls == 1);

    setenv("LC_HVDBT_VM3D_HWVSYNC", "1", 1);
    vm3d_hwvsync_init_from_env();
    assert(vm3d_hwvsync_enabled());
    assert(g_test_inval_calls == 2);

    unsetenv("LC_HVDBT_VM3D_HWVSYNC");
    vm3d_hwvsync_init_from_env();
    assert(vm3d_hwvsync_enabled());
    assert(g_test_inval_calls == 3);
    printf("PASS weak bridge defaults, env toggle, and invalidation callbacks\n");
}

static void test_scan_and_autoskip(void) {
    uint8_t *w22 = calloc(1, IMG_SIZE);
    uint8_t *w7  = calloc(1, IMG_SIZE);
    uint8_t *pat = calloc(1, IMG_SIZE);
    uint8_t *bad = calloc(1, IMG_SIZE);
    assert(w22 && w7 && pat && bad);

    build_synth_pe(w22, W22_SITES, 13, false);
    build_synth_pe(w7,  W7_SITES,  13, false);
    build_synth_pe(pat, W22_SITES, 13, true);
    build_synth_pe(bad, W22_SITES, 13, false);
    bad[W22_SITES[4].rva + 2] ^= 0xFF; // corrupt isr_dispatch anchor

    const char *pid = NULL;
    bool skipped = false;
    Vm3dHookEntry hooks[16];
    size_t cnt = 0;

    assert(vm3d_hwvsync_scan_pe_buffer(w22, IMG_SIZE, BASE_W22, &pid, &skipped, hooks, 16, &cnt));
    assert(pid && strcmp(pid, "win2022_9.17.11.5") == 0 && !skipped && cnt == 13);
    assert(hooks[12].kind == VM3D_HK_QUERY_ADAPTER_HZ);

    assert(vm3d_hwvsync_scan_pe_buffer(w7, IMG_SIZE, BASE_W7, &pid, &skipped, hooks, 16, &cnt));
    assert(pid && strcmp(pid, "win7_9.17.6.5") == 0 && !skipped && cnt == 13);

    assert(!vm3d_hwvsync_scan_pe_buffer(pat, IMG_SIZE, BASE_W22, &pid, &skipped, hooks, 16, &cnt));
    assert(skipped && cnt == 0);

    assert(!vm3d_hwvsync_scan_pe_buffer(bad, IMG_SIZE, BASE_W22, &pid, &skipped, hooks, 16, &cnt));
    assert(!skipped && cnt == 0);

    // Discover offline-patched PE at VA -> auto-skipped & zero hooks registered.
    g_test_host_enabled = 1;
    vm3d_hwvsync_init(cb_inval, NULL);
    MockMem mm = { .regions = {{ BASE_W22, pat, IMG_SIZE }}, .count = 1 };
    uint64_t new_gvas[16];
    size_t nnew = 0;
    assert(!vm3d_hwvsync_discover_at_va(0, BASE_W22 + 0x12000u, mock_read, &mm, new_gvas, 16, &nnew));
    Vm3dHwVsyncStats st;
    vm3d_hwvsync_get_stats(&st);
    assert(st.modules_skipped_patched == 1 && st.hooks_registered == 0);

    // Paged-out PAGE section retry test on W22.
    vm3d_hwvsync_init(cb_inval, NULL);
    mm.regions[0].buf = w22;
    mm.skip_page = true;
    mm.skip_va = BASE_W22 + 0x54000u; // hides 0x54B1F, 0x54A50, 0x545A0
    assert(vm3d_hwvsync_discover_at_va(0, BASE_W22 + 0x12000u, mock_read, &mm, new_gvas, 16, &nnew));
    assert(nnew == 10); // 13 - 3 paged-out PAGE hooks
    assert(vm3d_hwvsync_page_has_hook(BASE_W22 + 0x11000u));
    assert(!vm3d_hwvsync_page_has_hook(BASE_W22 + 0x54000u));
    mm.skip_page = false;
    size_t added_retry = 0;
    for (int i = 0; i < 32 && added_retry == 0; i++) {
        size_t nn = 0;
        if (vm3d_hwvsync_discover_at_va(0, BASE_W22 + 0x54100u, mock_read, &mm, new_gvas, 16, &nn))
            added_retry = nn;
    }
    assert(added_retry == 3);
    assert(vm3d_hwvsync_page_has_hook(BASE_W22 + 0x54000u));

    free(w22); free(w7); free(pat); free(bad);
    printf("PASS scan (W22 + W7), offline-patched auto-skip, mismatch reject, and PAGE retry\n");
}

static void test_hooks_w22_full_flow(void) {
    uint8_t *img = calloc(1, IMG_SIZE);
    uint8_t *img_orig = calloc(1, IMG_SIZE);
    uint8_t *dev_ext = calloc(1, 0x2000);
    uint8_t *stack = calloc(1, 0x4000);
    uint8_t *aux = calloc(1, 0x1000);
    assert(img && img_orig && dev_ext && stack && aux);

    build_synth_pe(img, W22_SITES, 13, false);
    memcpy(img_orig, img, IMG_SIZE);

    const uint64_t DEV_VA   = 0xFFFFF80180000000ULL;
    const uint64_t STACK_VA = 0xFFFFF80190000000ULL;
    const uint64_t AUX_VA   = 0xFFFFF801A0000000ULL;

    wr_u64(dev_ext + 0x10, 0xD000ULL);   // iobase != 0
    wr_u32(dev_ext + 0x64, 0u);          // irqMask initially 0
    wr_u32(dev_ext + 0x1960, 60u);       // vsyncDefaultHz
    wr_u32(dev_ext + 0x1964, 60u);       // vsyncMaxHz
    dev_ext[0x1968] = 0u;                // vsyncThread = FALSE

    // Populate g_modeCount=2, g_modeTable[0..1], g_customModes[0..1] (slot 1 empty)
    wr_u32(img + 0x4D9D0, 2u);
    wr_u32(img + 0x4D7C0 + 0, 1920u); wr_u32(img + 0x4D7C0 + 4, 1080u); wr_u32(img + 0x4D7C0 + 8, 60000u);
    wr_u32(img + 0x4D7C0 + 12, 2560u); wr_u32(img + 0x4D7C0 + 16, 1440u); wr_u32(img + 0x4D7C0 + 20, 60000u);
    wr_u32(img + 0x49D70 + 0, 3840u); wr_u32(img + 0x49D70 + 4, 2160u); wr_u32(img + 0x49D70 + 8, 60000u);
    wr_u32(img + 0x49D70 + 12, 0u);   wr_u32(img + 0x49D70 + 16, 0u);   wr_u32(img + 0x49D70 + 20, 12345u);

    MockMem mm = {
        .regions = {
            { BASE_W22, img, IMG_SIZE },
            { DEV_VA, dev_ext, 0x2000 },
            { STACK_VA, stack, 0x4000 },
            { AUX_VA, aux, 0x1000 },
        },
        .count = 4,
    };

    g_test_host_enabled = 1;
    g_test_live_hz = 120u;
    vm3d_hwvsync_init(cb_inval, NULL);
    uint64_t new_gvas[16];
    size_t nnew = 0;
    assert(vm3d_hwvsync_discover_at_va(0, BASE_W22 + 0x12000u, mock_read, &mm, new_gvas, 16, &nnew));
    assert(nnew == 13);

    Vm3dHookEntry hk;
    Vm3dCpuRegs r;
    Vm3dEvalResult act;

    // Hook 2: vsyncThread == 1 must fall back without setting wanted.
    dev_ext[0x1968] = 1u;
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x128C0u, &hk));
    memset(&r, 0, sizeof r);
    r.x[1] = DEV_VA; r.x[4] = STACK_VA + 0x3000;
    act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_FALLBACK);
    Vm3dHwVsyncStats st;
    vm3d_hwvsync_get_stats(&st);
    assert(st.wanted == 0);

    // Hook 2: vsyncThread == 0, irqMask == 0 -> sets wanted=1, skips call to next_rip.
    dev_ext[0x1968] = 0u;
    act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W22 + 0x128C5u && !act.push_rs_zero);
    vm3d_hwvsync_get_stats(&st);
    assert(st.wanted == 1 && rd_u32(dev_ext + 0x64) == 0u);

    // Hook 4: DIRQL EnableInterrupts returns 0x119 AND preserves all SPSR flags (ZF=1 and ZF=0!).
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x13C26u, &hk));
    memset(&r, 0, sizeof r);
    r.spsr = (0x5ULL << 28); // Z=1, V=1
    r.pf = 0xAA; r.af = 0x55;
    act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W22 + 0x13C2Cu && !act.push_rs_zero);
    assert(r.x[8] == 0x119u && r.spsr == (0x5ULL << 28) && r.pf == 0xAA && r.af == 0x55);
    r.spsr = (0xAULL << 28); // N=1, C=1, Z=0
    act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(r.x[8] == 0x119u && r.spsr == (0xAULL << 28));

    // Hook 2: irqMask == 0x19 -> ORs 0x100, tail-calls va_svga_write_reg with edx=0x21, r8d=0x119.
    wr_u32(dev_ext + 0x64, 0x19u);
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x12940u, &hk));
    memset(&r, 0, sizeof r);
    r.x[1] = DEV_VA; r.x[4] = STACK_VA + 0x3000;
    act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W22 + 0x169E0u && act.push_rs_zero);
    assert(rd_u32(dev_ext + 0x64) == 0x119u && r.x[2] == 0x21u && r.x[8] == 0x119u);
    assert(r.x[4] == STACK_VA + 0x2FF8 && rd_u64(stack + 0x2FF8) == BASE_W22 + 0x12945u);

    // Hook 5: ISR with bit 0x100 CLEAR -> updates eax/r14d/esi, skips QueueDpc.
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x11C7Du, &hk));
    memset(&r, 0, sizeof r);
    r.x[3] = DEV_VA; r.x[6] = 0x01u; r.x[14] = 0xDEAD; r.x[4] = STACK_VA + 0x2008;
    act = vm3d_hwvsync_eval(&hk, 1, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W22 + 0x11C85u && !act.push_rs_zero);
    assert(r.x[0] == 0x119u && r.x[14] == 0u && r.x[6] == 0x01u);
    vm3d_hwvsync_get_stats(&st);
    assert(st.irq_count == 0);

    // Hook 5: ISR with bit 0x100 SET & unaligned orig_rsp -> Phase 1 pushes aligned frame, calls QueueDpc.
    const uint64_t orig_isr_rsp = STACK_VA + 0x2F78; // misaligned % 16 == 8
    memset(&r, 0, sizeof r);
    r.x[0] = 0xAAA; r.x[1] = 0xBBB; r.x[2] = 0xCCC; r.x[3] = DEV_VA;
    r.x[4] = orig_isr_rsp; r.x[5] = 0x555; r.x[6] = 0x101u; r.x[7] = 0x777;
    r.x[8] = 0x888; r.x[9] = 0x999; r.x[10] = 0x1010; r.x[11] = 0x1111; r.x[14] = 0xEEEE;
    act = vm3d_hwvsync_eval(&hk, 1, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W22 + 0x1A420u && act.push_rs_zero);
    uint64_t exp_aligned = (orig_isr_rsp - 0x20ULL) & ~0xFULL;
    assert((exp_aligned & 0xFULL) == 0 && (r.x[4] & 0xFULL) == 8 && r.x[4] == exp_aligned - 8);
    assert(rd_u64(stack + (r.x[4] - STACK_VA)) == BASE_W22 + 0x11C7Du);
    assert(r.x[1] == DEV_VA && r.x[2] == 2u);
    vm3d_hwvsync_get_stats(&st);
    assert(st.irq_count == 1);

    // Nested same-RIP ISR attempt with different RSP must NOT corrupt outer reentry slot.
    Vm3dCpuRegs rn = r;
    rn.x[4] = STACK_VA + 0x1800; rn.x[6] = 0x100u;
    act = vm3d_hwvsync_eval(&hk, 1, &rn, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W22 + 0x11C85u && !act.push_rs_zero);
    vm3d_hwvsync_get_stats(&st);
    assert(st.irq_count == 1);

    // Hook 5 Phase 2: simulate ret from QueueDpc with clobbered volatiles -> restores exact state!
    r.x[0] = 0; r.x[1] = 0xDEAD1; r.x[2] = 0xDEAD2; r.x[8] = 0xDEAD8;
    r.x[4] = exp_aligned; r.spsr = 0; r.pf = 0xFF; r.af = 0xFF;
    act = vm3d_hwvsync_eval(&hk, 1, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W22 + 0x11C85u && !act.push_rs_zero);
    assert(r.x[0] == 0x119u && r.x[1] == 0xBBB && r.x[2] == 0xCCC && r.x[3] == DEV_VA);
    assert(r.x[4] == orig_isr_rsp && r.x[6] == 0x101u && r.x[14] == 0u && r.x[8] == 0x888);
    assert((r.spsr & (0xFULL << 28)) == (1ULL << 29) && r.pf == 0x01u);

    // Hook 5 stack write fault safety (deny_write=true -> skips QueueDpc cleanly).
    mm.deny_write = true;
    r.x[4] = orig_isr_rsp; r.x[6] = 0x100u;
    act = vm3d_hwvsync_eval(&hk, 1, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W22 + 0x11C85u && !act.push_rs_zero);
    mm.deny_write = false;

    // Hook 3: Disable two-phase reentry (clears wanted & 0x100, calls write_reg, restores rbx/rcx/edx, calls CancelTimer).
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x11B05u, &hk));
    memset(&r, 0, sizeof r);
    const uint64_t orig_dis_rsp = STACK_VA + 0x3018;
    r.x[1] = DEV_VA; r.x[2] = 2u; r.x[3] = 0xC0000001u; r.x[4] = orig_dis_rsp;
    act = vm3d_hwvsync_eval(&hk, 2, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W22 + 0x169E0u && act.push_rs_zero);
    uint64_t dis_aligned = (orig_dis_rsp - 0x20ULL) & ~0xFULL;
    assert(rd_u32(dev_ext + 0x64) == 0x19u && r.x[2] == 0x21u && r.x[8] == 0x19u);
    vm3d_hwvsync_get_stats(&st);
    assert(st.wanted == 0);
    // Clobber rcx/rdx/rbx, return at dis_aligned -> Phase 2 chains to CancelTimer!
    r.x[1] = 0x999; r.x[2] = 0x888; r.x[3] = 0x777; r.x[4] = dis_aligned;
    act = vm3d_hwvsync_eval(&hk, 2, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W22 + 0x17300u && act.push_rs_zero);
    assert(r.x[1] == DEV_VA && r.x[2] == 2u && r.x[3] == 0xC0000001u);
    assert(r.x[4] == orig_dis_rsp - 8 && rd_u64(stack + (r.x[4] - STACK_VA)) == BASE_W22 + 0x11B0Au);

    // Hook 4 with wanted==0 returns 0x19.
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x13C26u, &hk));
    act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(r.x[8] == 0x19u);

    // Hooks 6–12: CR8 > 2 guard skips sync; CR8 == 2 updates devExt + g_modeTable + g_customModes.
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x2C00Cu, &hk));
    memset(&r, 0, sizeof r);
    r.x[1] = DEV_VA; r.x[2] = AUX_VA; r.cr8 = 3u;
    wr_u32(aux + 0x0C, 60000u);
    act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_FALLBACK && rd_u32(dev_ext + 0x1960) == 60u && rd_u32(aux + 0x0C) == 60000u);

    r.cr8 = 2u;
    act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_FALLBACK);
    assert(rd_u32(dev_ext + 0x1960) == 120u && rd_u32(dev_ext + 0x1964) == 120u);
    assert(rd_u32(img + 0x4D7C0 + 8) == 120000u && rd_u32(img + 0x4D7C0 + 20) == 120000u);
    assert(rd_u32(img + 0x49D70 + 8) == 120000u && rd_u32(img + 0x49D70 + 20) == 12345u); // empty slot untouched
    assert(rd_u32(aux + 0x0C) == 120000u);

    // vsyncMaxHz=240 must NOT be lowered when liveHz=144.
    wr_u32(dev_ext + 0x1964, 240u);
    g_test_live_hz = 144u;
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x23A1Eu, &hk)); // Hook 7
    memset(&r, 0, sizeof r);
    r.x[11] = DEV_VA; r.x[8] = AUX_VA + 0x100; r.x[5] = 0x12345;
    wr_u32(aux + 0x120, 60u);
    act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W22 + 0x23A30u);
    assert(rd_u32(aux + 0x120) == 144u && rd_u32(dev_ext + 0x1960) == 144u && rd_u32(dev_ext + 0x1964) == 240u);
    assert(r.x[5] == 0x12345 && r.x[0] == 144u);

    // Hook 8: FillTargetMode [rsp+0x28] update & fallback when liveHz == 0.
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x21A70u, &hk));
    memset(&r, 0, sizeof r);
    r.x[1] = DEV_VA; r.x[4] = STACK_VA + 0x1000;
    wr_u32(stack + 0x1028, 60000u);
    g_test_live_hz = 0u; // fallback uses vsyncDefaultHz (144)
    act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_FALLBACK && rd_u32(stack + 0x1028) == 144000u);

    // Hooks 9, 10, 12 sync liveHz; Hook 11 QueryAdapterInfo updates [rdi+0x48] & eax.
    g_test_live_hz = 165u;
    const uint32_t pro_rvas[3] = { 0x54A50u, 0x545A0u, 0x227A8u };
    for (int i = 0; i < 3; i++) {
        assert(vm3d_hwvsync_match_hook(BASE_W22 + pro_rvas[i], &hk));
        memset(&r, 0, sizeof r);
        r.x[1] = DEV_VA;
        act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
        assert(act.kind == VM3D_ACT_FALLBACK && rd_u32(dev_ext + 0x1960) == 165u);
    }
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x17691u, &hk));
    memset(&r, 0, sizeof r);
    r.x[3] = DEV_VA; r.x[7] = AUX_VA + 0x200;
    g_test_live_hz = 240u;
    act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W22 + 0x1769Au);
    assert(rd_u32(aux + 0x248) == 240u && r.x[0] == 240u);

    // Out-of-range liveHz (300) ignored cleanly.
    g_test_live_hz = 300u;
    act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(rd_u32(dev_ext + 0x1960) == 240u);

    // Zero code-page bytes modified (only data sections 0x49D70/0x4D7C0/0x4D9D0 changed).
    for (int i = 0; i < 13; i++) {
        assert(memcmp(img + W22_SITES[i].rva, img_orig + W22_SITES[i].rva, W22_SITES[i].len) == 0);
    }

    free(img); free(img_orig); free(dev_ext); free(stack); free(aux);
    printf("PASS W22 Hook 2-12 semantics, reentry, flags, alignment, guards, and code immutability\n");
}

static void test_hooks_w7_edi_and_rbx(void) {
    uint8_t *img = calloc(1, IMG_SIZE);
    uint8_t *dev_ext = calloc(1, 0x2000);
    uint8_t *stack = calloc(1, 0x4000);
    assert(img && dev_ext && stack);
    build_synth_pe(img, W7_SITES, 13, false);
    wr_u64(dev_ext + 0x10, 0xD000ULL);
    wr_u32(dev_ext + 0x64, 0x19u);
    wr_u32(dev_ext + 0x1780, 60u);
    wr_u32(dev_ext + 0x1784, 60u);

    MockMem mm = {
        .regions = {
            { BASE_W7, img, IMG_SIZE },
            { 0xFFFFF80280000000ULL, dev_ext, 0x2000 },
            { 0xFFFFF80290000000ULL, stack, 0x4000 },
        },
        .count = 3,
    };
    g_test_host_enabled = 1;
    g_test_live_hz = 120u;
    vm3d_hwvsync_init(cb_inval, NULL);
    uint64_t new_gvas[16];
    size_t nnew = 0;
    assert(vm3d_hwvsync_discover_at_va(0, BASE_W7 + 0x11000u, mock_read, &mm, new_gvas, 16, &nnew));
    assert(nnew == 13);

    // W7 Hook 2 enables without checking +0x1968.
    Vm3dHookEntry hk;
    Vm3dCpuRegs r;
    assert(vm3d_hwvsync_match_hook(BASE_W7 + 0x11607u, &hk));
    memset(&r, 0, sizeof r);
    r.x[1] = 0xFFFFF80280000000ULL; r.x[4] = 0xFFFFF80290003000ULL;
    Vm3dEvalResult act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W7 + 0x15BECu);
    assert(rd_u32(dev_ext + 0x64) == 0x119u);

    // W7 Hook 5 masks EDI (x[7]), NOT ESI (x[6]).
    assert(vm3d_hwvsync_match_hook(BASE_W7 + 0x11011u, &hk));
    memset(&r, 0, sizeof r);
    r.x[3] = 0xFFFFF80280000000ULL; r.x[6] = 0xCAFEBABEULL; r.x[7] = 0x102u; r.x[4] = 0xFFFFF80290002008ULL;
    act = vm3d_hwvsync_eval(&hk, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W7 + 0x1987Cu && act.push_rs_zero);
    assert(r.x[6] == 0xCAFEBABEULL); // esi untouched

    free(img); free(dev_ext); free(stack);
    printf("PASS W7 9.17.6.5 profile (no vsyncThread gate, EDI ISR mask)\n");
}

static void test_arm64_jump_stub_and_cache(void) {
    uint32_t *rx = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    assert(rx != MAP_FAILED);
    const uint64_t target = 0xFFFFF801400169E0ULL;
    size_t nw = vm3d_hwvsync_emit_jump_stub(rx, 64, (uint64_t)(uintptr_t)rx, 0, target, false);
    assert(nw == 6);
    assert(mprotect(rx, 4096, PROT_READ | PROT_EXEC) == 0);
    uint64_t (*fn)(void) = (uint64_t (*)(void))rx;
    assert(fn() == target);
    munmap(rx, 4096);

    // Verify push_rs_zero encoding emits exact R_RS guard + stp + 4x mov + bl + br x22.
    uint32_t buf[32];
    uint64_t stub_va = 0xF00000600000ULL;
    uint64_t lookup_va = 0xF00000400000ULL; // -2 MB -> in ±128 MB bl range
    size_t nw2 = vm3d_hwvsync_emit_jump_stub(buf, 32, stub_va, lookup_va, target, true);
    assert(nw2 == 12);
    assert(buf[0] == 0xF9409650u); // ldr x16, [x18, #296]
    assert(buf[1] == 0xD1401211u); // sub x17, x16, #4, lsl #12
    assert(buf[2] == 0x91004231u); // add x17, x17, #16
    assert(buf[3] == 0xEB11035Fu); // cmp x26, x17
    assert(buf[4] == 0x54000049u); // b.ls +8
    assert(buf[5] == 0xA9BF7F5Fu); // stp xzr, xzr, [x26, #-16]!
    assert((buf[10] & 0xFC000000u) == 0x94000000u); // bl
    assert(buf[11] == 0xD61F02C0u); // br x22

    // Stub cache record/lookup/is_stub_arm/evict (incl. fallback arm target_rip==0).
    uint32_t trap_buf[8];
    const uint64_t trap_rip = 0xFFFFF80314911C7DULL;
    assert(vm3d_hwvsync_emit_trap_stub(trap_buf, 2, 79u, trap_rip) == 0);
    assert(vm3d_hwvsync_emit_trap_stub(trap_buf, 8, 79u, trap_rip) == 3);
    assert(trap_buf[0] == (0xD4000001u | (79u << 5)));
    assert(trap_buf[1] == (uint32_t)(trap_rip & 0xFFFFFFFFu));
    assert(trap_buf[2] == (uint32_t)(trap_rip >> 32));

    vm3d_hwvsync_flush_stubs();
    uint64_t arm = 0;
    assert(!vm3d_hwvsync_is_stub_arm(0xF00000601000ULL));
    assert(!vm3d_hwvsync_lookup_stub(0, 1, 0x100, target, true, &arm));
    vm3d_hwvsync_record_stub(0, 1, 0x100, target, true, 0xF00000601000ULL);
    assert(vm3d_hwvsync_is_stub_arm(0xF00000601000ULL));
    assert(vm3d_hwvsync_lookup_stub(0, 1, 0x100, target, true, &arm) && arm == 0xF00000601000ULL);
    assert(!vm3d_hwvsync_lookup_stub(0, 1, 0x100, target, false, &arm));
    vm3d_hwvsync_record_stub(0, 1, 0x200, 0, false, 0xF00000602000ULL);
    assert(vm3d_hwvsync_is_stub_arm(0xF00000602000ULL));
    assert(!vm3d_hwvsync_lookup_stub(0, 1, 0x200, 0, false, &arm));
    vm3d_hwvsync_evict_stubs_for_rip(0x100);
    assert(!vm3d_hwvsync_is_stub_arm(0xF00000601000ULL));
    assert(!vm3d_hwvsync_lookup_stub(0, 1, 0x100, target, true, &arm));
    assert(vm3d_hwvsync_is_stub_arm(0xF00000602000ULL));
    vm3d_hwvsync_evict_stubs_for_rip(0x200);
    assert(!vm3d_hwvsync_is_stub_arm(0xF00000602000ULL));
    printf("PASS ARM64 jump stub live exec, R_RS push encoding, and stub cache/is_stub_arm\n");
}

static void test_needs_slow_path_and_real_binaries(void) {
    uint8_t *w22 = calloc(1, IMG_SIZE);
    assert(w22);
    build_synth_pe(w22, W22_SITES, 13, false);
    MockMem mm = { .regions = {{ BASE_W22, w22, IMG_SIZE }}, .count = 1 };
    g_test_host_enabled = 1;
    vm3d_hwvsync_init(cb_inval, NULL);
    uint64_t new_gvas[16];
    size_t nnew = 0;
    assert(vm3d_hwvsync_discover_at_va(0, BASE_W22 + 0x12000u, mock_read, &mm, new_gvas, 16, &nnew));
    // Hooked page -> slow path; non-hooked page of scanned vm3dmp -> fast path!
    assert(vm3d_hwvsync_needs_slow_path(0, BASE_W22 + 0x128C0u));
    assert(vm3d_hwvsync_needs_slow_path(0, BASE_W22 + 0x12000u));
    assert(!vm3d_hwvsync_needs_slow_path(0, BASE_W22 + 0x14000u));
    assert(!vm3d_hwvsync_needs_slow_path(3, BASE_W22 + 0x128C0u));
    free(w22);

    // Optional real stock / offline-patched vm3dmp.sys scan check.
    const char *orig_path = "/Users/admin/.gemini/antigravity/brain/71fa2913-271b-4712-8ed7-3359f6ac1588/scratch/vm3dmp.orig.sys";
    const char *pat_path  = "/Users/admin/.gemini/antigravity/brain/71fa2913-271b-4712-8ed7-3359f6ac1588/scratch/vm3dmp.hwvsync.sys";
    FILE *f = fopen(orig_path, "rb");
    if (f) {
        fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
        uint8_t *buf = malloc((size_t)sz); assert(buf);
        assert(fread(buf, 1, (size_t)sz, f) == (size_t)sz); fclose(f);
        const char *pid = NULL; bool skipped = false; size_t cnt = 0;
        Vm3dHookEntry hooks[16];
        assert(vm3d_hwvsync_scan_pe_buffer(buf, (size_t)sz, BASE_W22, &pid, &skipped, hooks, 16, &cnt));
        assert(pid && strcmp(pid, "win2022_9.17.11.5") == 0 && !skipped && cnt == 13);
        free(buf);
        printf("PASS real stock vm3dmp.orig.sys (9.17.11.5): 13 hooks matched\n");
    }
    f = fopen(pat_path, "rb");
    if (f) {
        fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
        uint8_t *buf = malloc((size_t)sz); assert(buf);
        assert(fread(buf, 1, (size_t)sz, f) == (size_t)sz); fclose(f);
        const char *pid = NULL; bool skipped = false; size_t cnt = 0;
        Vm3dHookEntry hooks[16];
        assert(!vm3d_hwvsync_scan_pe_buffer(buf, (size_t)sz, BASE_W22, &pid, &skipped, hooks, 16, &cnt));
        assert(skipped && cnt == 0);
        free(buf);
        printf("PASS real offline-patched vm3dmp.hwvsync.sys: auto-skipped\n");
    }
    printf("PASS needs_slow_path hooked-vs-nonhooked page filtering\n");
}

static bool fail_write(void *opaque, uint64_t va, const void *in, size_t len) {
    (void)opaque; (void)va; (void)in; (void)len;
    return false;
}

typedef struct {
    MockMem *mm;
    uint64_t fault_cutoff_va;
} PagedReadCtx;

static bool paged_read(void *opaque, uint64_t va, void *out, size_t len) {
    const PagedReadCtx *pr = (const PagedReadCtx *)opaque;
    if (pr->fault_cutoff_va && va >= pr->fault_cutoff_va)
        return false;
    return mock_read(pr->mm, va, out, len);
}

typedef struct {
    MockMem *mm;
    volatile int stop;
} StressCtx;

static void *stress_reader(void *arg) {
    StressCtx *sc = (StressCtx *)arg;
    Vm3dHwVsyncStats st;
    Vm3dHookEntry hk;
    for (int i = 0; i < 2000 && !__atomic_load_n(&sc->stop, __ATOMIC_RELAXED); i++) {
        (void)vm3d_hwvsync_page_has_hook(BASE_W22 + 0x12000u + (uint64_t)(i & 3) * 0x1000u);
        (void)vm3d_hwvsync_needs_slow_path(0, BASE_W22 + 0x128C0u);
        (void)vm3d_hwvsync_match_hook(BASE_W22 + 0x128C0u, &hk);
        vm3d_hwvsync_get_stats(&st);
    }
    return NULL;
}

static void *stress_writer(void *arg) {
    StressCtx *sc = (StressCtx *)arg;
    uint64_t gvas[16];
    size_t cnt = 0;
    for (int i = 0; i < 200; i++) {
        (void)vm3d_hwvsync_discover_at_va(0, BASE_W22 + 0x12000u, mock_read, sc->mm, gvas, 16, &cnt);
        if ((i % 7) == 0)
            vm3d_hwvsync_reset_runtime();
    }
    return NULL;
}

static void test_audit_161_regressions(void) {
    // P1 #3: Reject PE that has 4 matching sites with duplicate kinds (missing GET_IRQMASK & ISR_VSYNC).
    uint8_t *dup_pe = calloc(1, IMG_SIZE);
    assert(dup_pe);
    build_synth_pe(dup_pe, W22_SITES, 2, false); // 2x SET_VSYNC_ENABLE only
    memcpy(dup_pe + W22_SITES[2].rva, W22_SITES[2].bytes, W22_SITES[2].len); // 1x VSYNC_DISABLE
    memcpy(dup_pe + W22_SITES[5].rva, W22_SITES[5].bytes, W22_SITES[5].len); // 1x CUSTOM_MODE_HZ
    const char *pid = NULL; bool skipped = false; size_t cnt = 0;
    Vm3dHookEntry hooks[16];
    assert(!vm3d_hwvsync_scan_pe_buffer(dup_pe, IMG_SIZE, BASE_W22, &pid, &skipped, hooks, 16, &cnt));
    free(dup_pe);

    // P1 #8: Overflow-safe pe_off bounds check.
    uint8_t bad_pe[0x200];
    memset(bad_pe, 0, sizeof bad_pe);
    bad_pe[0] = 'M'; bad_pe[1] = 'Z';
    wr_u32(bad_pe + 0x3C, 0xFFFFFFE0u);
    assert(!vm3d_hwvsync_scan_pe_buffer(bad_pe, sizeof bad_pe, BASE_W22, &pid, &skipped, hooks, 16, &cnt));
    wr_u32(bad_pe + 0x3C, 0x1D0u); // pe_off + 24 + 64 > 0x200
    assert(!vm3d_hwvsync_scan_pe_buffer(bad_pe, sizeof bad_pe, BASE_W22, &pid, &skipped, hooks, 16, &cnt));

    // P1 #4: Initial scan with paged-out core sites retains pending_retry and attaches once faulted in.
    uint8_t *w22 = calloc(1, IMG_SIZE);
    uint8_t *dev_ext = calloc(1, 0x2000);
    uint8_t *stack = calloc(1, 0x4000);
    uint8_t *aux = calloc(1, 0x1000);
    assert(w22 && dev_ext && stack && aux);
    build_synth_pe(w22, W22_SITES, 13, false);
    wr_u64(dev_ext + 0x10, 0xD000ULL);
    wr_u32(dev_ext + 0x64, 0x19u);
    wr_u32(dev_ext + 0x1960, 60u);
    wr_u32(dev_ext + 0x1964, 60u);
    w22[0] = 'M'; w22[1] = 'Z';
    MockMem mm = {
        .regions = {
            { BASE_W22, w22, IMG_SIZE },
            { 0xFFFFF80180000000ULL, dev_ext, 0x2000 },
            { 0xFFFFF80190000000ULL, stack, 0x4000 },
            { 0xFFFFF801A0000000ULL, aux, 0x1000 },
        },
        .count = 4,
    };
    g_test_host_enabled = 1;
    g_test_live_hz = 120u;
    vm3d_hwvsync_init(cb_inval, NULL);
    PagedReadCtx pr = { .mm = &mm, .fault_cutoff_va = BASE_W22 + 0x12000ULL };
    uint64_t new_gvas[16];
    size_t nnew = 0;
    assert(!vm3d_hwvsync_discover_at_va(0, BASE_W22 + 0x1000ULL, paged_read, &pr, new_gvas, 16, &nnew));
    assert(vm3d_hwvsync_needs_slow_path(0, BASE_W22 + 0x11000ULL));
    pr.fault_cutoff_va = 0; // fault all pages in
    bool attached = false;
    for (int t = 0; t < 32 && !attached; t++)
        attached = vm3d_hwvsync_discover_at_va(0, BASE_W22 + 0x1000ULL, paged_read, &pr, new_gvas, 16, &nnew);
    assert(attached && nnew == 13);

    // P1 #1: Write failure leaves g_wanted, irqMask, rsp, and has_active_reentry untouched.
    Vm3dHookEntry hk2, hk3, hk5, hk7, hk10;
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x128C0u, &hk2));
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x11B05u, &hk3));
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x11C7Du, &hk5));
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x23A1Eu, &hk7));
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x545A0u, &hk10));

    Vm3dCpuRegs r;
    memset(&r, 0, sizeof r);
    r.x[1] = 0xFFFFF80180000000ULL;
    r.x[4] = 0xFFFFF80190003000ULL;
    Vm3dEvalResult act = vm3d_hwvsync_eval(&hk2, 0, &r, mock_read, fail_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_FALLBACK);
    assert(rd_u32(dev_ext + 0x64) == 0x19u);
    assert(r.x[4] == 0xFFFFF80190003000ULL);
    Vm3dHwVsyncStats st;
    vm3d_hwvsync_get_stats(&st);
    assert(st.wanted == 0u && !vm3d_hwvsync_has_active_reentry());

    // Now enable Hook 2 normally, then test Hook 3 fail_write leaves irqMask=0x119 & wanted=1.
    act = vm3d_hwvsync_eval(&hk2, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && rd_u32(dev_ext + 0x64) == 0x119u);
    r.x[4] = 0xFFFFF80190003000ULL;
    act = vm3d_hwvsync_eval(&hk3, 0, &r, mock_read, fail_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_FALLBACK && rd_u32(dev_ext + 0x64) == 0x119u);
    vm3d_hwvsync_get_stats(&st);
    assert(st.wanted == 1u && !vm3d_hwvsync_has_active_reentry());

    // P1 #2: Disable mid-flight during Hook 3 Phase 1 -> Phase 2 still completes!
    r.x[1] = 0xFFFFF80180000000ULL;
    r.x[3] = 0xABCD1234ULL;
    r.x[4] = 0xFFFFF80190003000ULL;
    act = vm3d_hwvsync_eval(&hk3, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && vm3d_hwvsync_has_active_reentry());
    vm3d_hwvsync_set_mode(0); // live disable mid-flight!
    assert(!vm3d_hwvsync_enabled());
    vm3d_hwvsync_get_stats(&st);
    assert(st.wanted == 0u);
    assert(vm3d_hwvsync_needs_slow_path(0, BASE_W22 + 0x11B05u));
    assert(vm3d_hwvsync_match_hook(BASE_W22 + 0x11B05u, NULL));
    r.x[4] += 8ULL; // pop synthetic retaddr
    r.x[3] = 0;     // clobbered by callee
    act = vm3d_hwvsync_eval(&hk3, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W22 + 0x17300ULL);
    assert(r.x[3] == 0xABCD1234ULL && r.x[4] == 0xFFFFF80190002FF8ULL);
    assert(!vm3d_hwvsync_has_active_reentry());
    assert(!vm3d_hwvsync_match_hook(BASE_W22 + 0x11B05u, NULL));

    // P1 #2 (Hook 5): Disable mid-flight during Hook 5 Phase 1 -> Phase 2 still restores regs/spsr!
    vm3d_hwvsync_set_mode(1);
    wr_u32(dev_ext + 0x64, 0x119u);
    memset(&r, 0, sizeof r);
    r.x[3] = 0xFFFFF80180000000ULL;
    r.x[6] = 0x104u;
    r.x[4] = 0xFFFFF80190002008ULL;
    r.x[9] = 0xFEEDFACEULL;
    act = vm3d_hwvsync_eval(&hk5, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && vm3d_hwvsync_has_active_reentry());
    vm3d_hwvsync_set_mode(0);
    assert(vm3d_hwvsync_needs_slow_path(0, BASE_W22 + 0x11C7Du));
    r.x[4] += 8ULL;
    r.x[9] = 0xDEADu;
    act = vm3d_hwvsync_eval(&hk5, 0, &r, mock_read, mock_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_JUMP && act.target_rip == BASE_W22 + 0x11C85ULL);
    assert(r.x[9] == 0xFEEDFACEULL && !vm3d_hwvsync_has_active_reentry());

    // P2 #3: Hook 7 write failure falls back without mutating rax; sync_host_hz write failure doesn't bump sync_count.
    vm3d_hwvsync_set_mode(1);
    vm3d_hwvsync_get_stats(&st);
    uint64_t sync_before = st.sync_count;
    memset(&r, 0, sizeof r);
    r.x[0] = 0x7777ULL;
    r.x[11] = 0xFFFFF80180000000ULL;
    r.x[8] = 0xFFFFF801A0000000ULL;
    act = vm3d_hwvsync_eval(&hk7, 0, &r, mock_read, fail_write, mock_rmw_u32, &mm);
    assert(act.kind == VM3D_ACT_FALLBACK && r.x[0] == 0x7777ULL);
    r.x[1] = 0xFFFFF80180000000ULL;
    (void)vm3d_hwvsync_eval(&hk10, 0, &r, mock_read, fail_write, mock_rmw_u32, &mm);
    vm3d_hwvsync_get_stats(&st);
    assert(st.sync_count == sync_before);

    // P2 #4: Stub cache reuses evicted holes instead of evicting live entries.
    vm3d_hwvsync_flush_stubs();
    for (uint64_t i = 0; i < 256; i++)
        vm3d_hwvsync_record_stub(0, 1, 0x10000 + i, 0x20000 + i, false, 0xF00000700000ULL + i * 4);
    vm3d_hwvsync_evict_stubs_for_rip(0x10005);
    vm3d_hwvsync_record_stub(0, 1, 0x99999, 0xAAAAA, false, 0xF00000800000ULL);
    assert(vm3d_hwvsync_is_stub_arm(0xF00000800000ULL));
    assert(vm3d_hwvsync_is_stub_arm(0xF00000700000ULL)); // entry 0 was NOT round-robin evicted!

    // Unreadable starting page must NOT be negative-cached; mapped non-PE page IS negative-cached.
    uint8_t *non_pe = calloc(1, 0x2000);
    assert(non_pe);
    MockMem mm_neg = { .regions = {{ 0xFFFFF80500000000ULL, non_pe, 0x2000 }}, .count = 1 };
    uint64_t unmapped_va = 0xFFFFF80590001200ULL;
    assert(!vm3d_hwvsync_discover_at_va(0, unmapped_va, mock_read, &mm_neg, new_gvas, 16, &nnew));
    assert(vm3d_hwvsync_needs_slow_path(0, unmapped_va));
    assert(vm3d_hwvsync_needs_slow_path(0, 0xFFFFF80500001200ULL));
    assert(!vm3d_hwvsync_discover_at_va(0, 0xFFFFF80500001200ULL, mock_read, &mm_neg, new_gvas, 16, &nnew));
    assert(!vm3d_hwvsync_needs_slow_path(0, 0xFFFFF80500001200ULL));
    vm3d_hwvsync_reset_runtime();
    assert(vm3d_hwvsync_needs_slow_path(0, 0xFFFFF80500001200ULL));
    free(non_pe);

    // P1 #5: Multi-threaded TSan stress across hook_pages / needs_slow_path / match_hook / get_stats / reset.
    StressCtx sc = { .mm = &mm, .stop = 0 };
    pthread_t tw, tr[3];
    assert(pthread_create(&tw, NULL, stress_writer, &sc) == 0);
    for (int i = 0; i < 3; i++)
        assert(pthread_create(&tr[i], NULL, stress_reader, &sc) == 0);
    pthread_join(tw, NULL);
    __atomic_store_n(&sc.stop, 1, __ATOMIC_RELAXED);
    for (int i = 0; i < 3; i++)
        pthread_join(tr[i], NULL);

    free(w22); free(dev_ext); free(stack); free(aux);
    printf("PASS audit #161 regressions (P1 #1-#8, P2 #2-#4, TSan stress)\n");
}

int main(void) {
    test_weak_defaults_and_env();
    test_scan_and_autoskip();
    test_hooks_w22_full_flow();
    test_hooks_w7_edi_and_rbx();
    test_arm64_jump_stub_and_cache();
    test_needs_slow_path_and_real_binaries();
    test_audit_161_regressions();
    printf("ALL test-vm3d-hwvsync checks PASSED\n");
    return 0;
}
