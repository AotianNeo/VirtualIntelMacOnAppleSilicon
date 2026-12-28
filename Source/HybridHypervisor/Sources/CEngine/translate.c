// Block builder: decodes x86 into a superblock, runs flag liveness, emits AArch64 and side exits, and owns block bookkeeping.
#include <dlfcn.h>
#include <libkern/OSCacheControl.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include "tr_internal.h"
#include "dse_compat.h"
#include "vm3d_hwvsync.h"

extern void sse_mmx_cache_reset(void);

_Thread_local u64 tr_ad_page = ~0ULL;
_Thread_local u16 tr_zext8 = 0, tr_zext16 = 0;
_Thread_local u16 tr_const_gpr_mask = 0;
_Thread_local u64 tr_const_gpr_val[16];
bool tr_opt_peep = true, tr_opt_ymm_cache = true;
static bool native_dag = true, native_l1 = true;
static bool p0_ring_enabled = false;
static bool par_translate_enabled = true;
static int no_uframe_share = 0;

typedef struct {
    void (*x86_decode)(u64 rip, Insn *in);
    bool (*insn_is_terminator)(const Insn *in);
    void (*emit_int)(const Insn *in, int live);
    void (*emit_sse)(const Insn *in, int live);
    void (*emit_x87)(const Insn *in);
    void (*emit_ext)(const Insn *in, int live);
    void (*movimm)(int rd, u64 v);
    void (*emit_parity)(int rd);
} TrBackend;

static TrBackend tr_be = {
    .x86_decode = x86_decode,
    .insn_is_terminator = insn_is_terminator,
    .emit_int = emit_int,
    .emit_sse = emit_sse,
    .emit_x87 = emit_x87,
    .emit_ext = emit_ext,
    .movimm = movimm,
    .emit_parity = emit_parity,
};

bool tr_reload_backend(const char *dylib_path) {
    if (!dylib_path || !dylib_path[0])
        return false;
    void *h = dlopen(dylib_path, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        fprintf(stderr, "hvdbt: tr_reload_backend dlopen(%s) failed: %s\n", dylib_path, dlerror());
        return false;
    }
    TrBackend next = {
        .x86_decode = dlsym(h, "x86_decode"),
        .insn_is_terminator = dlsym(h, "insn_is_terminator"),
        .emit_int = dlsym(h, "emit_int"),
        .emit_sse = dlsym(h, "emit_sse"),
        .emit_x87 = dlsym(h, "emit_x87"),
        .emit_ext = dlsym(h, "emit_ext"),
        .movimm = dlsym(h, "movimm"),
        .emit_parity = dlsym(h, "emit_parity"),
    };
    if (!next.x86_decode || !next.insn_is_terminator || !next.emit_int || !next.emit_sse ||
        !next.emit_x87 || !next.emit_ext || !next.movimm || !next.emit_parity) {
        fprintf(stderr, "hvdbt: tr_reload_backend(%s) missing required backend symbols\n", dylib_path);
        dlclose(h);
        return false;
    }
    tr_be = next;
    fprintf(stderr, "hvdbt: hot-reloaded JIT backend from %s\n", dylib_path);
    return true;
}

#define x86_decode tr_be.x86_decode
#define insn_is_terminator tr_be.insn_is_terminator
#define emit_int tr_be.emit_int
#define emit_sse tr_be.emit_sse
#define emit_x87 tr_be.emit_x87
#define emit_ext tr_be.emit_ext
#define movimm tr_be.movimm
#define emit_parity tr_be.emit_parity

#define MAX_INSNS 384
#define MAX_PENDING (MAX_INSNS * 2)
#define MAX_FWD_FIX (MAX_INSNS * 2)
#define MAX_L1_MISS MAX_INSNS
#define MAX_DAG_BLOCKS 36
#define MAX_DAG_SPAN 1024
#define T2_MAX_INNER_LOOPS 4
#define T2_MAX_INNER_LEN 80
#define STUB_OFF_LOOKUP_L1 0x860ULL
#define STUB_OFF_LOOKUP_L1_FAST 0x900ULL
#define STUB_OFF_RET_MISS_L1 0x930ULL
#define MAP_BITS 22
#define MAP_SIZE (1u << MAP_BITS)

_Thread_local u32 *tr_cc;
bool tr_precise_flags, tr_has_tzcnt, tr_hybrid, tr_no_bulk_rep;
bool tr_fpcr_merges_scalar;
static bool tr_no_afp;
bool tr_has_isa_dp, tr_has_isa_i8mm, tr_has_isa_cssc;
bool tr_opt_hw_popcnt = true, tr_opt_inline_pic = true;
static bool tr_opt_poly_pic = false;
bool tr_opt_dead_ymm_zero = true, tr_opt_sdot_gemm = true;
bool tr_opt_sha1 = true, tr_opt_mxcsr = true;
bool tr_opt_pmovmskb_shrn = true, tr_opt_const_pext = true, tr_opt_rmif_adx = true;
bool tr_x87_turbo, tr_recip_tables;
static bool tr_timing = true;
void tr_set_timing(bool on) { __atomic_store_n(&tr_timing, on, __ATOMIC_RELAXED); }
static inline u64 translation_clock(void) {
    return __atomic_load_n(&tr_timing, __ATOMIC_RELAXED) ? mach_absolute_time() : 0;
}
u32 tr_x87_stubs_mask;
static bool tr_no_isa_dp, tr_no_isa_i8mm, tr_no_isa_cssc, tr_no_x87_res, tr_no_x87_fold;
static bool tr_host_dp, tr_host_i8mm, tr_host_cssc;
bool tr_profile_shift_helpers;
bool tr_inline_shr8;
bool tr_page_rep;
_Thread_local int tr_cpl;
_Thread_local bool tr_compat;
_Thread_local bool tr_t2_mode;
static _Thread_local bool tr_vm3d_vsync_patched;
static _Thread_local EngineCtx *tr_caller_ctx;
static bool tr_aot_vm3d_vsync_fix;
static bool tr_aot_vm3d_hwvsync;
static void tr_vm3d_vsync_check_insn(u64 rip, Insn *in);
#define TR_AOT_PROCESS_VM3D_VSYNC_FIX (1ULL << 63)
#define TR_AOT_PROCESS_VM3D_HWVSYNC   (1ULL << 62)

void tr_set_caller_ctx(void *ctx) {
    tr_caller_ctx = (EngineCtx *)ctx;
}
_Thread_local bool tr_single_step;
_Thread_local bool tr_par_active;
_Thread_local u32 *tr_par_block_start;
bool tr_aot_active;
_Thread_local AotCapture tr_aot_cap;
_Thread_local u32 *tr_aot_block_start;
static AotCache *aot_cache;
static AotStubTable aot_stubs;
static u64 aot_abi_hash;
static bool aot_eager_link = true;
static bool aot_atexit_registered;
u64 tr_stub_lookup, tr_stub_ret_miss, tr_stub_pushf, tr_stub_sahf;

static TrConfig cfg;
static u32 *cc_base;
static u64 cc_limit;
static BlockEntry *block_table;
static PcMap *pc_map;
static BlockEntry *t2_block_table;
static PcMap *t2_pc_map;
static T2TrapMeta *t2_trap_meta;
// The code cache has two parts, each with its share of the block table and pc maps. Shared domains go in the first: the kernel and system libraries, which every
// process needs and which live long. Blocks of one view go in the second, and most die with their process, unusable until a reset. Links join blocks of one key, so
// none crosses between the parts, and the second can reset alone without taking the first with it.
#define PCMAP_ENTRIES (PCMAP_BYTES / sizeof(PcMap))
static u32 pc_map_used[2] = {0, (OFF_PCMAP2 - OFF_PCMAP) / sizeof(PcMap)};
static u32 *cc_cursor[2];
_Thread_local int cur_part;
static EngineCtx *ctx_ptr;
static void code_published(void);

// Cross-file Tier-2 Wave 3 extensions (implemented across translate.c / tier2.c without changing tr_internal.h).
void tr_t2_set_snapshot_cal(u64 cal_va, const u8 *cal_bytes, u32 cal_len);
void t2_register_loop_ex(u32 t1_idx, u32 part, u32 p0_slot, u32 entry_word, u32 arm_words,
                         u32 patch_word, u64 entry_rip, u64 head_rip, u64 frame0,
                         u64 frame1, bool frame1_prev, u16 min_off, u16 span_bytes,
                         u64 cal_va, u16 cal_len, u64 cal_frame,
                         u32 key, u8 cpl, bool compat, u64 epoch);
bool tr_t2_publish_ex(u32 t1_idx, u32 part, u32 p0_slot, u64 start_epoch, u64 head_rip, u64 pcm_base_rip,
                      u32 key, u8 cpl, bool compat, u32 patch_word, u64 frame0, u64 frame1, bool frame1_prev,
                      u16 snap_off, u16 snap_len, const u8 *snap_bytes,
                      u64 cal_va, u16 cal_len, const u8 *cal_bytes,
                      const u32 *code, u32 code_words, const PcMap *pcm, u32 pcm_count,
                      const T2TrapMeta *trap_meta, const u32 *bail_sites, u32 bail_cnt);
bool tr_try_emit_mov_reg_op(const Insn *in, const Insn *nx, int live_in, int live_nx);
bool tr_try_emit_shift_alu(const Insn *in, const Insn *nx, int live_in, int live_nx);

// Part 0 4-slot ring-generation state (active when p0_ring_enabled == true).
static u32 *p0_cc_cursor[P0_SLOTS];
static u32 p0_block_count[P0_SLOTS];
static u32 p0_pcmap_used[P0_SLOTS];
static u64 p0_slot_gen[P0_SLOTS];
static u64 p0_gen_seq;
static u32 p0_cur_slot;
static bool p0_ring_need_evict;

// Monomorphic inline PIC shared cached-RIP table (1 MiB at OFF_PIC_TABLE, EL0/EL1 rw).
// Slot 0 is permanently reserved as ~0ULL sentinel for graceful fallback if a partition fills.
static u64 *pic_table;
static u32 pic_p0_next[P0_SLOTS];
static u32 pic_linear_next[2];

static _Thread_local u32 walk_paging_flags;

static bool tr_host_probe_u32(const char *name) {
    u32 v = 0;
    size_t len = sizeof(v);
    return sysctlbyname(name, &v, &len, NULL, 0) == 0 && v != 0;
}

static inline void tr_refresh_isa_features(void) {
    u32 feats = ctx_ptr ? __atomic_load_n(&ctx_ptr->isa_features, __ATOMIC_ACQUIRE) : 0;
    __atomic_store_n(&tr_has_isa_dp, !tr_no_isa_dp && tr_host_dp && ((feats & ISA_FEAT_DP) != 0), __ATOMIC_RELAXED);
    __atomic_store_n(&tr_has_isa_i8mm, !tr_no_isa_i8mm && tr_host_i8mm && ((feats & ISA_FEAT_I8MM) != 0), __ATOMIC_RELAXED);
    __atomic_store_n(&tr_has_isa_cssc, !tr_no_isa_cssc && tr_host_cssc, __ATOMIC_RELAXED);
    u32 x87_res_dis = ctx_ptr ? __atomic_load_n(&ctx_ptr->x87_res_disabled, __ATOMIC_RELAXED) : 0;
    bool res_x87 = !tr_no_x87_res && tr_compat && !x87_res_dis;
    // In compat mode (legacy32 + WOW64) x87 occupies d8..d15, YMM0..7 highs occupy q16..q23.
    // Use the translating vCPU's snapshot, including on background workers.
    bool avx_cap = (walk_paging_flags & TR_WALK_AVX) != 0;
    x87_set_resident_mode(res_x87);
    ext_set_avx_mode(avx_cap, avx_cap);
}

void tr_x87_pcm_cb(void *vctx, u64 insn_rip) {
    TrX87PcMapCtx *c = (TrX87PcMapCtx *)vctx;
    if (c->cap && *c->n >= c->cap) {
        if (c->overflow)
            *c->overflow = true;
        return;
    }
    u16 aw = (u16)(tr_cc - c->start);
    if (*c->n > 0 && c->dst[*c->n - 1].arm_word == aw)
        return;
    c->dst[*c->n].arm_word = aw;
    c->dst[*c->n].rip_off = (u16)(insn_rip - c->base_rip);
    (*c->n)++;
}

bool tr_x87_fold_enabled(void) { return !tr_no_x87_fold; }

bool tr_x87_insn_info(const Insn *in, int *delta_depth, int *req_depth,
                      bool *stores_mem, int *mem_bytes, bool *writes_eax) {
    if (!in || in->op != OP_X87)
        return false;
    int delta = 0, req = 0, mbytes = 0;
    bool stores = false, weax = false, ok = false;
    if (in->rm_reg) {
        int esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
        if (esc == 8) {
            ok = true; // FWAIT
        } else if (esc == 7 && m == 0xE0) {
            weax = true; ok = true; // FNSTSW AX
        } else if (esc == 1 && m == 0xD0) {
            ok = true; // FNOP
        } else if (esc == 1 && m >= 0xE8 && m <= 0xEE) {
            delta = 1; ok = true; // FLD1..FLDZ
        } else if (esc == 1 && (m == 0xE0 || m == 0xE1 || m == 0xE4 || m == 0xFA || m == 0xFC)) {
            req = 1; ok = true; // FCHS/FABS/FTST/FSQRT/FRNDINT
        } else if (esc == 1 && reg == 0) {
            delta = 1; req = rm + 1; ok = true; // FLD ST(i)
        } else if (esc == 1 && reg == 1) {
            req = rm + 1; ok = true; // FXCH ST(i)
        } else if (esc == 5 && (reg == 2 || reg == 3)) {
            req = 1; delta = (reg == 3) ? -1 : 0; ok = true; // FST/FSTP ST(i)
        } else if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) {
            req = 2; delta = -2; ok = true; // FCOMPP/FUCOMPP
        } else if ((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) {
            req = rm + 1; delta = (esc == 7) ? -1 : 0; ok = true; // FCOMI*/FUCOMI*
        } else if ((esc == 0 && (reg == 2 || reg == 3)) || (esc == 5 && (reg == 4 || reg == 5))) {
            req = rm + 1; delta = (reg & 1) ? -1 : 0; ok = true; // FCOM*/FUCOM*
        } else if ((esc == 0 || esc == 4 || esc == 6) && (reg == 0 || reg == 1 || reg >= 4)) {
            req = rm + 1; delta = (esc == 6) ? -1 : 0; ok = true; // bin arith
        }
    } else {
        int esc = in->sub, reg = (in->opc >> 3) & 7;
        if ((esc == 1 || esc == 5) && reg == 0) {
            mbytes = (esc == 1) ? 4 : 8; delta = 1; ok = true; // FLD m32/m64
        } else if ((esc == 3 || esc == 7) && reg == 0) {
            mbytes = (esc == 3) ? 4 : 2; delta = 1; ok = true; // FILD m32/m16
        } else if ((esc == 1 || esc == 5) && (reg == 2 || reg == 3)) {
            mbytes = (esc == 1) ? 4 : 8; stores = true; req = 1; delta = (reg == 3) ? -1 : 0; ok = true;
        } else if ((esc == 3 || esc == 7) && (reg == 1 || reg == 2 || reg == 3)) {
            mbytes = (esc == 3) ? 4 : 2; stores = true; req = 1; delta = (reg != 2) ? -1 : 0; ok = true; // FISTTP/FIST/FISTP m32/m16
        } else if ((esc == 7 && reg == 7) || (esc == 5 && reg == 1)) {
            mbytes = 8; stores = true; req = 1; delta = -1; ok = true; // FISTP / FISTTP m64
        } else if (esc == 0 || esc == 2 || esc == 4 || esc == 6) {
            mbytes = (esc == 0 || esc == 2) ? 4 : (esc == 4 ? 8 : 2);
            req = 1; delta = (reg == 3) ? -1 : 0; ok = true;
        } else if ((esc == 1 && reg == 7) || (esc == 5 && reg == 7)) {
            mbytes = 2; stores = true; ok = true; // FNSTCW / FNSTSW m16
        }
    }
    if (delta_depth) *delta_depth = delta;
    if (req_depth) *req_depth = req;
    if (stores_mem) *stores_mem = stores;
    if (mem_bytes) *mem_bytes = mbytes;
    if (writes_eax) *writes_eax = weax;
    return ok;
}

bool tr_t2_x87_region_balanced(const Insn *insns, const int *tgt, const int *fall,
                               const u8 *cold_mask, int n) {
    if ((!tr_x87_resident && !t2_x87_res_enabled()) || tr_precise_flags || tr_no_x87_fold || n < 2 || n > MAX_INSNS)
        return false;
    int depth_at[MAX_INSNS];
    for (int i = 0; i < n; i++)
        depth_at[i] = -999;
    depth_at[0] = 0;
    int min_need_below = 0, max_d = 0, backedges = 0;
    for (int i = 0; i < n; i++) {
        int d = depth_at[i];
        if (d == -999)
            continue;
        if (cold_mask && cold_mask[i])
            continue;
        const Insn *in = &insns[i];
        if (in->op == OP_X87) {
            int delta = 0, req = 0;
            if (!tr_x87_insn_info(in, &delta, &req, NULL, NULL, NULL))
                return false;
            if (req - d > min_need_below)
                min_need_below = req - d;
            d += delta;
            if (d > max_d)
                max_d = d;
            if (d < -8 || max_d + min_need_below > 8)
                return false;
        }
        int t = tgt[i];
        if (t == -2) {
            if (d != 0)
                return false;
            backedges++;
        } else if (t > i && t < n) {
            if (depth_at[t] == -999)
                depth_at[t] = d;
            else if (depth_at[t] != d)
                return false;
        } else if (t >= 0 && t <= i) {
            return false;
        }
        int f = fall[i];
        if (f == -2) {
            if (d != 0)
                return false;
            backedges++;
        } else if (f > i && f < n) {
            if (depth_at[f] == -999)
                depth_at[f] = d;
            else if (depth_at[f] != d)
                return false;
        }
    }
    return backedges > 0 && (max_d + min_need_below) <= 8;
}

static void pic_reset_all(void) {
    if (pic_table)
        memset(&pic_table[(size_t)PIC_FIRST_SLOT * 2U], 0,
               (size_t)(PIC_TABLE_ENTRIES - PIC_FIRST_SLOT) * PIC_ENTRY_BYTES);
    for (u32 s = 0; s < P0_SLOTS; s++)
        pic_p0_next[s] = s == 0 ? PIC_FIRST_SLOT : s * PIC_P0_SLOTS_PER_RING;
    pic_linear_next[0] = PIC_FIRST_SLOT;
    pic_linear_next[1] = PIC_P1_BASE;
}

static void pic_reset_p0_slot(u32 slot) {
    if (slot >= P0_SLOTS)
        return;
    u32 base = slot == 0 ? PIC_FIRST_SLOT : slot * PIC_P0_SLOTS_PER_RING;
    u32 end = (slot + 1U) * PIC_P0_SLOTS_PER_RING;
    if (pic_table)
        memset(&pic_table[(size_t)base * 2U], 0, (size_t)(end - base) * PIC_ENTRY_BYTES);
    pic_p0_next[slot] = base;
}

static void pic_reset_part1(void) {
    if (pic_table)
        memset(&pic_table[(size_t)PIC_P1_BASE * 2U], 0, (size_t)(PIC_TABLE_ENTRIES - PIC_P1_BASE) * PIC_ENTRY_BYTES);
    pic_linear_next[1] = PIC_P1_BASE;
}

static void pic_init_epochs(void) {
    if (!ctx_ptr || !cfg.priv || !pic_table)
        return;
    memset(pic_table, 0, (size_t)PIC_FIRST_SLOT * PIC_ENTRY_BYTES);
    PicEpochTable *et = (PicEpochTable *)pic_table;
    u64 seq = 1ULL;
    for (u32 v = 0; v < MAX_VIEWS; v++)
        __atomic_store_n(&et->view_epoch[v], ++seq, __ATOMIC_RELAXED);
    __atomic_store_n(&et->seq, seq, __ATOMIC_RELEASE);
    u64 ep0 = et->view_epoch[0];
    for (u32 vi = 0; vi < MAX_VCPUS; vi++) {
        EngineCtx *vc_ctx = (EngineCtx *)(cfg.priv + OFF_CTX + (u64)vi * CTX_SLOT);
        __atomic_store_n(&vc_ctx->pic_epoch, ep0, __ATOMIC_RELEASE);
    }
}

static void pic_bump_view_epoch(int view) {
    if (view < 0 || view >= MAX_VIEWS || !ctx_ptr || !cfg.priv || !pic_table)
        return;
    PicEpochTable *et = (PicEpochTable *)pic_table;
    u64 ep = __atomic_add_fetch(&et->seq, 1ULL, __ATOMIC_SEQ_CST);
    if (ep < 2ULL)
        ep = __atomic_add_fetch(&et->seq, 2ULL, __ATOMIC_SEQ_CST);
    __atomic_store_n(&et->view_epoch[view], ep, __ATOMIC_SEQ_CST);
    u32 vc = ctx_ptr->vcpu_count ? ctx_ptr->vcpu_count : 1U;
    if (vc > MAX_VCPUS)
        vc = MAX_VCPUS;
    for (u32 vi = 0; vi < vc; vi++) {
        EngineCtx *vc_ctx = (EngineCtx *)(cfg.priv + OFF_CTX + (u64)vi * CTX_SLOT);
        if (__atomic_load_n(&vc_ctx->view, __ATOMIC_SEQ_CST) == (u32)view)
            __atomic_store_n(&vc_ctx->pic_epoch, ep, __ATOMIC_RELEASE);
    }
}

static inline bool pic_has_capacity(int part) {
    if (!pic_table)
        return false;
    if (part == 0 && p0_ring_enabled) {
        u32 s = __atomic_load_n(&p0_cur_slot, __ATOMIC_RELAXED);
        if (s >= P0_SLOTS)
            return false;
        u32 limit = (s + 1U) * PIC_P0_SLOTS_PER_RING;
        return __atomic_load_n(&pic_p0_next[s], __ATOMIC_RELAXED) + 64U < limit;
    }
    if (part == 0)
        return __atomic_load_n(&pic_linear_next[0], __ATOMIC_RELAXED) + 64U < PIC_P1_BASE;
    return __atomic_load_n(&pic_linear_next[1], __ATOMIC_RELAXED) + 64U < PIC_TABLE_ENTRIES;
}

// Strict capacity gating for polymorphic 2-way inline PIC (P2 #12):
//   OP_CALLI (call reg / call [reg+off]): 2-way when <60% full, else 0 (inline L1).
//   OP_JMPI  (jmp [reg+off] non-indexed): 2-way when <50% full, else 0 (inline L1).
static inline u8 pic_poly_ways(int part, bool is_call) {
    if (!pic_table)
        return 0;
    u32 cur, base, limit;
    if (part == 0 && p0_ring_enabled) {
        u32 s = __atomic_load_n(&p0_cur_slot, __ATOMIC_RELAXED);
        if (s >= P0_SLOTS)
            return 0;
        base = s == 0 ? PIC_FIRST_SLOT : s * PIC_P0_SLOTS_PER_RING;
        limit = (s + 1U) * PIC_P0_SLOTS_PER_RING;
        cur = __atomic_load_n(&pic_p0_next[s], __ATOMIC_RELAXED);
    } else if (part == 0) {
        base = PIC_FIRST_SLOT;
        limit = PIC_P1_BASE;
        cur = __atomic_load_n(&pic_linear_next[0], __ATOMIC_RELAXED);
    } else {
        base = PIC_P1_BASE;
        limit = PIC_TABLE_ENTRIES;
        cur = __atomic_load_n(&pic_linear_next[1], __ATOMIC_RELAXED);
    }
    if (cur + 64U >= limit || limit <= base)
        return 0;
    u32 used = cur > base ? (cur - base) : 0U;
    u32 cap = limit - base;
    if (is_call)
        return (used * 100U < cap * 60U) ? 2U : 0U;
    return (used * 100U < cap * 50U) ? 2U : 0U;
}

static u32 pic_slot_alloc_n(int part, u32 alloc_slot, u8 ways) {
    if (!pic_table)
        return PIC_SLOT_NONE;
    u32 n = (ways == 4U) ? 4U : (ways == 2U ? 2U : 1U);
    if (part == 0 && p0_ring_enabled) {
        u32 limit = (alloc_slot + 1U) * PIC_P0_SLOTS_PER_RING;
        u32 cur = __atomic_load_n(&pic_p0_next[alloc_slot], __ATOMIC_RELAXED);
        u32 aligned = (cur + n - 1U) & ~(n - 1U);
        if (aligned + n > limit)
            return PIC_SLOT_NONE;
        __atomic_store_n(&pic_p0_next[alloc_slot], aligned + n, __ATOMIC_RELAXED);
        return aligned;
    }
    if (part == 0) {
        u32 cur = __atomic_load_n(&pic_linear_next[0], __ATOMIC_RELAXED);
        u32 aligned = (cur + n - 1U) & ~(n - 1U);
        if (aligned + n > PIC_P1_BASE)
            return PIC_SLOT_NONE;
        __atomic_store_n(&pic_linear_next[0], aligned + n, __ATOMIC_RELAXED);
        return aligned;
    }
    u32 cur = __atomic_load_n(&pic_linear_next[1], __ATOMIC_RELAXED);
    u32 aligned = (cur + n - 1U) & ~(n - 1U);
    if (aligned + n > PIC_TABLE_ENTRIES)
        return PIC_SLOT_NONE;
    __atomic_store_n(&pic_linear_next[1], aligned + n, __ATOMIC_RELAXED);
    return aligned;
}

static u32 pic_bind_site(u32 *start, u32 code_words, int part, u32 alloc_slot,
                         u32 add_off, u32 meta_slot_off, u32 cold_add_off, u8 ways_enc) {
    bool is_call = (ways_enc & 0x80U) != 0;
    u8 ways = ways_enc & 0x7FU;
    if (ways != 2U && ways != 4U)
        ways = 1U;
    u32 cold_stride = is_call ? 11U : 8U;
    if (add_off + 2U >= code_words || meta_slot_off >= code_words || meta_slot_off < 3U)
        return PIC_SLOT_NONE;
    if (ways > 1U && (cold_add_off == 0U || cold_add_off + 1U + (u32)(ways - 1U) * cold_stride > code_words ||
                      meta_slot_off + (u32)(ways - 1U) * 5U >= code_words))
        return PIC_SLOT_NONE;
    u32 slot = pic_slot_alloc_n(part, alloc_slot, ways);
    if (slot == PIC_SLOT_NONE) {
        // Table partition full: point all ways to permanent {0,0} sentinel at slot 255 (offset 4080 in page 0)
        // and disable all one-time fill traps so site runs pure EL0 lookup forever.
        start[add_off] = (start[add_off] & ~(0xFFFU << 10)) | (0x100U << 10);
        start[add_off + 1U] = (start[add_off + 1U] & ~(0xFFFU << 10)) | (510U << 10);
        start[add_off + 2U] = (start[add_off + 2U] & ~(0xFFFU << 10)) | (511U << 10);
        if (ways > 1U) {
            start[cold_add_off] = (start[cold_add_off] & ~(0xFFFU << 10)) | (0x100U << 10);
            for (u8 w = 1U; w < ways; w++) {
                u32 wb = cold_add_off + 1U + (u32)(w - 1U) * cold_stride;
                start[wb] = (start[wb] & ~(0xFFFU << 10)) | (510U << 10);
                start[wb + 1U] = (start[wb + 1U] & ~(0xFFFU << 10)) | (511U << 10);
            }
        } else if (cold_add_off != 0U && cold_add_off + 3U < code_words) {
            // Disable cold-miss IC recorder STRs when no PIC slot is available.
            start[cold_add_off] = (start[cold_add_off] & ~(0xFFFU << 10)) | (0x100U << 10);
            start[cold_add_off + 1U] = (start[cold_add_off + 1U] & ~(0xFFFU << 10)) | (511U << 10);
            start[cold_add_off + 3U] = 0xD503201Fu; // WORD_NOP
            if (cold_add_off + 10U < code_words &&
                (start[cold_add_off + 10U] & 0xFFC003FFu) == (0xF9000000u | ((u32)S2 << 5) | (u32)S3))
                start[cold_add_off + 10U] = 0xD503201Fu; // WORD_NOP
        }
        for (u8 w = 0U; w < ways; w++) {
            u32 ms_off = meta_slot_off + (u32)w * 5U;
            u32 init_off = ms_off - 3U;
            u32 off_gate = start[ms_off - 1U];
            if (off_gate > 0 && off_gate <= init_off)
                start[init_off - off_gate] = 0xD503201Fu; // WORD_NOP
            start[ms_off] = PIC_SLOT_NONE;
        }
        return PIC_SLOT_NONE;
    }
    for (u8 w = 0U; w < ways; w++) {
        __atomic_store_n(&pic_table[(size_t)(slot + w) * 2U], 0ULL, __ATOMIC_RELAXED);
        __atomic_store_n(&pic_table[(size_t)(slot + w) * 2U + 1U], 0ULL, __ATOMIC_RELEASE);
    }
    // Each 16-byte PicEntry: 256 entries per 4 KiB page (slot >> 8 in 1..511 -> page_imm 0x101..0x2FF).
    // Aligned allocation guarantees slot .. slot + ways - 1 all live on the exact same 4 KiB page!
    u32 page_imm = (0x100U + (slot >> 8)) & 0xFFFU;
    u32 ldr_imm0 = (slot & 255U) * 2U;
    start[add_off] = (start[add_off] & ~(0xFFFU << 10)) | (page_imm << 10);
    start[add_off + 1U] = (start[add_off + 1U] & ~(0xFFFU << 10)) | (ldr_imm0 << 10);
    start[add_off + 2U] = (start[add_off + 2U] & ~(0xFFFU << 10)) | ((ldr_imm0 + 1U) << 10);
    start[meta_slot_off] = slot;
    if (ways > 1U) {
        start[cold_add_off] = (start[cold_add_off] & ~(0xFFFU << 10)) | (page_imm << 10);
        for (u8 w = 1U; w < ways; w++) {
            u32 wb = cold_add_off + 1U + (u32)(w - 1U) * cold_stride;
            u32 ldr_w0 = ((slot + w) & 255U) * 2U;
            start[wb] = (start[wb] & ~(0xFFFU << 10)) | (ldr_w0 << 10);
            start[wb + 1U] = (start[wb + 1U] & ~(0xFFFU << 10)) | ((ldr_w0 + 1U) << 10);
            start[meta_slot_off + (u32)w * 5U] = slot + w;
        }
    } else if (cold_add_off != 0U && cold_add_off + 3U < code_words) {
        // 1-way IC recorder + polymorphic detector in Lpic_lookup:
        // +0 add x22, +1 ldr x23 [target], +2 cbnz +3, +3 str x16 [target], ..., +10 str ~0 [target].
        start[cold_add_off] = (start[cold_add_off] & ~(0xFFFU << 10)) | (page_imm << 10);
        start[cold_add_off + 1U] = (start[cold_add_off + 1U] & ~(0xFFFU << 10)) | (ldr_imm0 << 10);
        start[cold_add_off + 3U] = (start[cold_add_off + 3U] & ~(0xFFFU << 10)) | (ldr_imm0 << 10);
        if (cold_add_off + 10U < code_words &&
            (start[cold_add_off + 10U] & 0xFFC003FFu) == (0xF9000000u | ((u32)S2 << 5) | (u32)S3))
            start[cold_add_off + 10U] = (start[cold_add_off + 10U] & ~(0xFFFU << 10)) | (ldr_imm0 << 10);
    }
    return slot;
}
static u64 p0_ring_evictions;

// Tier-2 code cache state (CC_T2 mid-cache islands at +120..+124 MiB of part 0 and part 1).
typedef struct {
    u64 rip;
    u32 view;
    u32 entry_word;
    u32 arm_words;
    u32 t1_idx;
    u8 cpl;
    u8 p0_slot;
    bool compat;
    bool dead;
} T2BlockMeta;
static pthread_mutex_t t2_pub_lock = PTHREAD_MUTEX_INITIALIZER;
static u32 *cc_t2_cursor[2];
static u32 t2_block_cnt[2];
static u32 t2_pcmap_used[2];
static u64 t2_epoch[2];
static T2BlockMeta *t2_meta[2];

#define HB_MAX_FRAMES T2_MAX_PAGES
typedef struct {
    u64 rip;
    u32 view;
    u32 entry_word; // arm_off
    u64 frame[HB_MAX_FRAMES];         // ~0 when unused; frame[0] always backs (rip & ~0xfffULL)
    u64 extra_page[HB_MAX_FRAMES - 1]; // 4KB-aligned guest VA backed by frame[1..2], or ~0ULL
    u32 next_on_frame[HB_MAX_FRAMES]; // block index + 1
    u32 next_on_page[HB_MAX_FRAMES];  // block index + 1: the x86 pages it was read from, for a change to their mappings
    u32 next_in_view; // block index + 1: blocks of one view, not of a shared kernel domain
    bool dead, registered;
    // For reuse. Only a block on one frame is ever reused, so the chains here are its first ones.
    bool on_frame, on_page, on_view, compat, avx;
    u8 cpl;
    u8 p0_slot;
    bool t2_has_loop;
    bool callee_page; // frame[1] pins a non-sequential inlined helper
    bool hot_smc;
    u16 read_off, read_bytes; // what translating it read of its frame, a copy of which is at read_copy. 0 bytes: never reused
    bool t2_dynamic_ic; // A same-page IC callee may extend past the T1 read copy.
    u32 read_copy;
    u32 first_word; // its entry word, which a kill overwrites
    u32 t2_patch_word; // word holding WORD_NOP OSR anchor (may equal entry_word)
    u32 t2_entry_word; // nonzero if promoted into CC_T2
    u32 t2_meta_idx;   // index into t2_meta[part] + 1
} HostBlock;

static inline u64 hb_next_page_frame(const HostBlock *hb) {
    u64 next_pg = (hb->rip & ~0xfffULL) + 4096ULL;
    if (hb->compat && (walk_paging_flags & TR_WALK_LEGACY32))
        next_pg = (u32)next_pg;
    for (int f = 1; f < HB_MAX_FRAMES; f++) {
        if (hb->frame[f] != ~0ULL && hb->extra_page[f - 1] == next_pg)
            return hb->frame[f];
    }
    return ~0ULL;
}

static void result_second_frame(TrResult *result, const HostBlock *hb) {
    result->frames[1] = hb->callee_page ? hb->frame[1] : hb_next_page_frame(hb);
    result->page1 = hb->callee_page ? hb->extra_page[0] : 0; // zero denotes sequential
}

// Lock-free seqlock cache mapping (view, cpl, compat, page_va) -> frame_gpa for background Tier-2 dynamic IC callee resolution.
#define TR_CODE_PAGE_CACHE_SZ 2048U
typedef struct {
    u32 seq;
    u16 view;
    u8  cpl;
    u8  compat;
    u64 page_va;
    u64 frame_gpa;
} TrCodePageEnt;
static TrCodePageEnt tr_code_page_cache[TR_CODE_PAGE_CACHE_SZ];

static inline u32 tr_code_page_hash(u16 view, u64 page_va) {
    return (u32)(((page_va >> 12) ^ ((u64)view * 0x9E3779B97F4A7C15ULL)) * 0xBF58476D1CE4E5B9ULL >> 53) &
           (TR_CODE_PAGE_CACHE_SZ - 1U);
}

static void tr_code_page_note(int view, int cpl, bool compat, u64 page_va, u64 frame_gpa) {
    if (view < 0 || view >= MAX_VIEWS || frame_gpa == ~0ULL || frame_gpa >= cfg.ram_size)
        return;
    u64 pva = page_va & ~0xfffULL;
    u64 fgpa = frame_gpa & ~0xfffULL;
    TrCodePageEnt *e = &tr_code_page_cache[tr_code_page_hash((u16)view, pva)];
    u32 s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
    __atomic_store_n(&e->seq, s + 1U, __ATOMIC_RELEASE);
    // The reader must not see new fields (e.g. a colliding VA) with
    // the old even sequence. Pair with its acquire fence before retry.
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&e->view, (u16)view, __ATOMIC_RELAXED);
    __atomic_store_n(&e->cpl, (u8)cpl, __ATOMIC_RELAXED);
    __atomic_store_n(&e->compat, compat ? 1U : 0U, __ATOMIC_RELAXED);
    __atomic_store_n(&e->page_va, pva, __ATOMIC_RELAXED);
    __atomic_store_n(&e->frame_gpa, fgpa, __ATOMIC_RELAXED);
    __atomic_store_n(&e->seq, s + 2U, __ATOMIC_RELEASE);
}

static void tr_code_page_inval_frame(u64 frame_gpa) {
    u64 fgpa = frame_gpa & ~0xfffULL;
    for (u32 i = 0; i < TR_CODE_PAGE_CACHE_SZ; i++) {
        if (__atomic_load_n(&tr_code_page_cache[i].frame_gpa, __ATOMIC_RELAXED) == fgpa) {
            u32 s = __atomic_load_n(&tr_code_page_cache[i].seq, __ATOMIC_RELAXED);
            __atomic_store_n(&tr_code_page_cache[i].seq, s + 1U, __ATOMIC_RELEASE);
            __atomic_store_n(&tr_code_page_cache[i].frame_gpa, ~0ULL, __ATOMIC_RELAXED);
            __atomic_store_n(&tr_code_page_cache[i].seq, s + 2U, __ATOMIC_RELEASE);
        }
    }
}

static void tr_code_page_inval_view_va(int view, u64 va) {
    if (view < 0 || view >= MAX_VIEWS)
        return;
    u64 pva = va & ~0xfffULL;
    TrCodePageEnt *e = &tr_code_page_cache[tr_code_page_hash((u16)view, pva)];
    if (__atomic_load_n(&e->view, __ATOMIC_RELAXED) == (u16)view &&
        __atomic_load_n(&e->page_va, __ATOMIC_RELAXED) == pva) {
        u32 s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
        __atomic_store_n(&e->seq, s + 1U, __ATOMIC_RELEASE);
        __atomic_store_n(&e->frame_gpa, ~0ULL, __ATOMIC_RELAXED);
        __atomic_store_n(&e->seq, s + 2U, __ATOMIC_RELEASE);
    }
}

static void tr_code_page_inval_view(int view) {
    if (view < 0 || view >= MAX_VIEWS)
        return;
    for (u32 i = 0; i < TR_CODE_PAGE_CACHE_SZ; i++) {
        if (__atomic_load_n(&tr_code_page_cache[i].view, __ATOMIC_RELAXED) == (u16)view &&
            __atomic_load_n(&tr_code_page_cache[i].frame_gpa, __ATOMIC_RELAXED) != ~0ULL) {
            u32 s = __atomic_load_n(&tr_code_page_cache[i].seq, __ATOMIC_RELAXED);
            __atomic_store_n(&tr_code_page_cache[i].seq, s + 1U, __ATOMIC_RELEASE);
            __atomic_store_n(&tr_code_page_cache[i].frame_gpa, ~0ULL, __ATOMIC_RELAXED);
            __atomic_store_n(&tr_code_page_cache[i].seq, s + 2U, __ATOMIC_RELEASE);
        }
    }
}

static void tr_code_page_clear_all(void) {
    for (u32 i = 0; i < TR_CODE_PAGE_CACHE_SZ; i++) {
        u32 s = __atomic_load_n(&tr_code_page_cache[i].seq, __ATOMIC_RELAXED);
        __atomic_store_n(&tr_code_page_cache[i].seq, s + 1U, __ATOMIC_RELEASE);
        __atomic_store_n(&tr_code_page_cache[i].frame_gpa, ~0ULL, __ATOMIC_RELAXED);
        __atomic_store_n(&tr_code_page_cache[i].seq, s + 2U, __ATOMIC_RELEASE);
    }
}

bool tr_t2_lookup_code_frame(u16 view, u8 cpl, bool compat, u64 va, u64 *out_frame_gpa) {
    if (!out_frame_gpa || !cfg.priv)
        return false;
    u64 pva = va & ~0xfffULL;
    TrCodePageEnt *e = &tr_code_page_cache[tr_code_page_hash(view, pva)];
    for (int tries = 0; tries < 4; tries++) {
        u32 s0 = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
        if (s0 & 1U)
            continue;
        u16 ev = __atomic_load_n(&e->view, __ATOMIC_RELAXED);
        u8 ecpl = __atomic_load_n(&e->cpl, __ATOMIC_RELAXED);
        u8 ecomp = __atomic_load_n(&e->compat, __ATOMIC_RELAXED);
        u64 epva = __atomic_load_n(&e->page_va, __ATOMIC_RELAXED);
        u64 ef = __atomic_load_n(&e->frame_gpa, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&e->seq, __ATOMIC_ACQUIRE) != s0)
            continue;
        if (ev == view && ecpl == cpl && ecomp == (compat ? 1U : 0U) && epva == pva &&
            ef != ~0ULL && ef < cfg.ram_size) {
            u8 pi = __atomic_load_n(&cfg.priv[OFF_PAGEINFO + (ef >> 12)], __ATOMIC_ACQUIRE);
            if ((pi & (PI_CODE | PI_HOT_SMC)) == PI_CODE) {
                *out_frame_gpa = ef;
                return true;
            }
        }
        return false;
    }
    return false;
}

// Lock-free map (key, site_rip) -> pic_slot for Tier-2 monomorphic IC target lookup.
#define TR_IC_MAP_SZ 1024U
typedef struct {
    u32 seq;
    u32 key;
    u64 site_rip;
    u32 pic_slot;
    u32 pad;
} TrIcSiteEnt;
static TrIcSiteEnt tr_ic_site_map[TR_IC_MAP_SZ];

static inline u32 tr_ic_site_hash(u32 key, u64 site_rip) {
    return (u32)((site_rip ^ ((u64)key * 0x9E3779B97F4A7C15ULL)) * 0xBF58476D1CE4E5B9ULL >> 54) & (TR_IC_MAP_SZ - 1U);
}

static void tr_ic_site_note(u32 key, u64 site_rip, u32 pic_slot) {
    if (!site_rip || pic_slot == PIC_SLOT_NONE || pic_slot < PIC_FIRST_SLOT || pic_slot >= PIC_TABLE_ENTRIES)
        return;
    TrIcSiteEnt *e = &tr_ic_site_map[tr_ic_site_hash(key, site_rip)];
    u32 s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
    __atomic_store_n(&e->seq, s + 1U, __ATOMIC_RELEASE);
    __atomic_store_n(&e->key, key, __ATOMIC_RELAXED);
    __atomic_store_n(&e->site_rip, site_rip, __ATOMIC_RELAXED);
    __atomic_store_n(&e->pic_slot, pic_slot, __ATOMIC_RELAXED);
    __atomic_store_n(&e->seq, s + 2U, __ATOMIC_RELEASE);
}

static void tr_ic_site_clear_all(void) {
    for (u32 i = 0; i < TR_IC_MAP_SZ; i++) {
        u32 s = __atomic_load_n(&tr_ic_site_map[i].seq, __ATOMIC_RELAXED);
        __atomic_store_n(&tr_ic_site_map[i].seq, s + 1U, __ATOMIC_RELEASE);
        __atomic_store_n(&tr_ic_site_map[i].pic_slot, PIC_SLOT_NONE, __ATOMIC_RELAXED);
        __atomic_store_n(&tr_ic_site_map[i].seq, s + 2U, __ATOMIC_RELEASE);
    }
}

u64 tr_t2_ic_lookup_target_ex(u32 key, u64 site_rip, u32 hint_pic_slot, bool *out_poly) {
    if (out_poly)
        *out_poly = false;
    if (!pic_table)
        return 0ULL;
    u32 slot = hint_pic_slot;
    if (slot == PIC_SLOT_NONE || slot < PIC_FIRST_SLOT || slot >= PIC_TABLE_ENTRIES) {
        TrIcSiteEnt *e = &tr_ic_site_map[tr_ic_site_hash(key, site_rip)];
        slot = PIC_SLOT_NONE;
        for (int tries = 0; tries < 4; tries++) {
            u32 s0 = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
            if (s0 & 1U)
                continue;
            u32 ek = __atomic_load_n(&e->key, __ATOMIC_RELAXED);
            u64 er = __atomic_load_n(&e->site_rip, __ATOMIC_RELAXED);
            u32 es = __atomic_load_n(&e->pic_slot, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&e->seq, __ATOMIC_ACQUIRE) != s0)
                continue;
            if (ek == key && er == site_rip)
                slot = es;
            break;
        }
    }
    if (slot == PIC_SLOT_NONE || slot < PIC_FIRST_SLOT || slot >= PIC_TABLE_ENTRIES)
        return 0ULL;
    u64 tgt = __atomic_load_n(&pic_table[(size_t)slot * 2U], __ATOMIC_ACQUIRE);
    if (tgt == ~0ULL) {
        if (out_poly)
            *out_poly = true;
        return 0ULL;
    }
    return tgt;
}

u64 tr_t2_ic_lookup_target(u32 key, u64 site_rip, u32 hint_pic_slot) {
    return tr_t2_ic_lookup_target_ex(key, site_rip, hint_pic_slot, NULL);
}

// Dynamic extra-page watch table (guarded by t2_pub_lock; fast-path skipped when t2_extra_watch_cnt == 0).
// Tracks any cross-page callee dynamically inlined by Tier-2 (e.g. monomorphic IC leaf) that was not in hb->frame[].
#define T2_EXTRA_WATCH_MAX 256U
typedef struct {
    u64 frame_gpa;
    u64 page_va;
    u32 t1_idx;
    u32 view;
} T2ExtraWatch;
static T2ExtraWatch t2_extra_watch[T2_EXTRA_WATCH_MAX];
static u32 t2_extra_watch_cnt;

static void t2_extra_watch_remove_block_locked(u32 t1_idx) {
    u32 cnt = __atomic_load_n(&t2_extra_watch_cnt, __ATOMIC_RELAXED);
    u32 dst = 0;
    for (u32 i = 0; i < cnt; i++) {
        if (t2_extra_watch[i].t1_idx != t1_idx)
            t2_extra_watch[dst++] = t2_extra_watch[i];
    }
    if (dst != cnt)
        __atomic_store_n(&t2_extra_watch_cnt, dst, __ATOMIC_RELEASE);
}

static void t2_extra_watch_clear_locked(bool clear_p0, int victim_p0_slot, bool clear_p1) {
    u32 cnt = __atomic_load_n(&t2_extra_watch_cnt, __ATOMIC_RELAXED);
    if (cnt == 0)
        return;
    if (clear_p0 && clear_p1) {
        __atomic_store_n(&t2_extra_watch_cnt, 0U, __ATOMIC_RELEASE);
        return;
    }
    u32 dst = 0;
    for (u32 i = 0; i < cnt; i++) {
        u32 idx = t2_extra_watch[i].t1_idx;
        bool drop = clear_p0 && idx < BLOCKS_MAX;
        if (clear_p1 && idx >= BLOCKS_MAX)
            drop = true;
        if (victim_p0_slot >= 0 && idx < BLOCKS_MAX && p0_ring_enabled &&
            (idx / P0_BLOCKS_PER_SLOT) == (u32)victim_p0_slot)
            drop = true;
        if (!drop)
            t2_extra_watch[dst++] = t2_extra_watch[i];
    }
    if (dst != cnt)
        __atomic_store_n(&t2_extra_watch_cnt, dst, __ATOMIC_RELEASE);
}
static HostBlock *hblocks;
static u32 hblock_count[2];
// Only domain blocks (part 0) need this sidecar: 32 bytes * BLOCKS_MAX = 16 MiB, allocated only for the prototype.
// Bits are a superset: replacement, forgetting and view reuse may leave stale bits, never omit a published target.
static u64 (*shared_hash_views)[MAX_VIEWS / 64];
#define BLOCK_BASE(part) ((part) ? BLOCKS_MAX : 0)
#define PART_BLOCKS_MAX(part) ((part) ? BLOCKS_MAX_PRIV : BLOCKS_MAX)
#define BLOCK_TABLE_PART2 ((OFF_BLOCKS2 - OFF_BLOCKS) / sizeof(BlockEntry))
#define KEY_PART(key) (((key) & KEY_DOMAIN) ? 0 : 1)
static u32 *frame_head; // per GPA frame: block index + 1
#define PAGE_HEADS (1u << 18)
static u32 *page_head; // by x86 page number, modulo PAGE_HEADS: block index + 1
static u32 view_head[MAX_VIEWS]; // block index + 1

static inline u32 page_slot(u64 va) { return (u32)(va >> 12) & (PAGE_HEADS - 1); }

// Lookup: (view, rip) to block index + 1. Open addressing, deleted entries keep probing.
typedef struct {
    u64 rip;
    u32 view;
    u32 block; // 0 empty, ~0 deleted, otherwise index + 1
} MapEntry;
static MapEntry *block_map;

static TrStats stats;
static mach_timebase_info_data_t invalidation_timebase;

static u64 invalidation_ns(u64 ticks) {
    return (u64)((__uint128_t)ticks * invalidation_timebase.numer / invalidation_timebase.denom);
}

static pthread_mutex_t stop_reason_lock = PTHREAD_MUTEX_INITIALIZER;
static const char *stop_reasons[4096];
static u32 stop_reason_count;

// Monotonic invalidation/flush sequence counters for lock-free parallel translate commit verification.
#define PAR_GEN_BUCKETS 4096U
static u64 tr_frame_inval_gen[PAR_GEN_BUCKETS];
static u64 tr_pt_inval_gen;
static u64 tr_flush_gen;

u64 tr_cc_va(const u32 *p) {
    if (__builtin_expect(tr_par_active, 0))
        return PRIV_VA + (cur_part ? OFF_CC2 : OFF_CC) + (u64)((const u8 *)p - (const u8 *)tr_par_block_start);
    return PRIV_VA + OFF_CC + (u64)((const u8 *)p - (const u8 *)cc_base);
}
static u32 *cc_host(u64 va) { return (u32 *)((u8 *)cc_base + (va - PRIV_VA - OFF_CC)); }

static u32 map_hash(int view, u64 rip) { return (u32)((rip ^ ((u64)view << 40)) * 0x9E3779B97F4A7C15ULL >> (64 - MAP_BITS)); }

static u32 map_find(int view, u64 rip) {
    for (u32 h = map_hash(view, rip);; h = (h + 1) & (MAP_SIZE - 1)) {
        MapEntry *e = &block_map[h];
        if (!e->block)
            return 0;
        if (e->block != ~0u && e->rip == rip && e->view == (u32)view)
            return e->block;
    }
}
// Live and deleted entry counts. Deleted entries only go away on a flush, and
// a long-running guest that kills millions of blocks fills the table with them
// until every miss probes thousands of slots, so rebuild once live plus deleted
// passes half the table. Concurrent lock-free map_find_hint() readers observe
// map_rebuilding + map_rebuild_seq and conservatively return true while a
// rebuild is active or raced with the probe.
static u32 map_live, map_dead;
static u32 map_rebuilding;
static u32 map_rebuild_seq;
static void map_rebuild(void);

// Advisory lock-free probe used ONLY to avoid taking translatorLock before parallel prepare.
// Authoritative lookup always runs under translatorLock in tr_translate_fast / tr_translate_commit.
static bool map_find_hint(int view, u64 rip) {
    if (__atomic_load_n(&map_rebuilding, __ATOMIC_ACQUIRE))
        return true;
    u32 seq0 = __atomic_load_n(&map_rebuild_seq, __ATOMIC_ACQUIRE);
    if (seq0 & 1u)
        return true;
    u32 h = map_hash(view, rip);
    for (u32 probes = 0; probes < 32; probes++, h = (h + 1) & (MAP_SIZE - 1)) {
        MapEntry *e = &block_map[h];
        u32 blk = __atomic_load_n(&e->block, __ATOMIC_ACQUIRE);
        if (!blk) {
            if (__atomic_load_n(&map_rebuilding, __ATOMIC_ACQUIRE) ||
                __atomic_load_n(&map_rebuild_seq, __ATOMIC_ACQUIRE) != seq0)
                return true; // compaction ran concurrently -> let locked fast path decide
            return false;
        }
        if (blk != ~0u &&
            __atomic_load_n(&e->rip, __ATOMIC_RELAXED) == rip &&
            __atomic_load_n(&e->view, __ATOMIC_RELAXED) == (u32)view)
            return true;
    }
    return true; // long chain -> let locked fast path decide
}
static void map_insert(int view, u64 rip, u32 block) {
    if (map_live + map_dead >= MAP_SIZE / 2 && map_dead >= MAP_SIZE / 8)
        map_rebuild();
    for (u32 h = map_hash(view, rip);; h = (h + 1) & (MAP_SIZE - 1)) {
        MapEntry *e = &block_map[h];
        if (!e->block || e->block == ~0u) {
            if (e->block)
                map_dead--;
            map_live++;
            __atomic_store_n(&e->rip, rip, __ATOMIC_RELAXED);
            __atomic_store_n(&e->view, (u32)view, __ATOMIC_RELAXED);
            __atomic_store_n(&e->block, block, __ATOMIC_RELEASE);
            return;
        }
    }
}
static void map_remove_exact(int view, u64 rip, u32 block) {
    for (u32 h = map_hash(view, rip);; h = (h + 1) & (MAP_SIZE - 1)) {
        MapEntry *e = &block_map[h];
        if (!e->block)
            return;
        if (e->block == block && e->rip == rip && e->view == (u32)view) {
            __atomic_store_n(&e->block, ~0u, __ATOMIC_RELEASE);
            map_live--;
            map_dead++;
            return;
        }
    }
}
static void map_rebuild(void) {
    u32 n = 0;
    for (u32 i = 0; i < MAP_SIZE; i++)
        n += block_map[i].block && block_map[i].block != ~0u;
    MapEntry *keep = malloc((size_t)(n ? n : 1) * sizeof(MapEntry));
    if (!keep)
        return;
    n = 0;
    for (u32 i = 0; i < MAP_SIZE; i++)
        if (block_map[i].block && block_map[i].block != ~0u)
            keep[n++] = block_map[i];
    __atomic_store_n(&map_rebuilding, 1u, __ATOMIC_SEQ_CST);
    __atomic_fetch_add(&map_rebuild_seq, 1u, __ATOMIC_SEQ_CST);
    memset(block_map, 0, MAP_SIZE * sizeof(MapEntry));
    map_live = map_dead = 0;
    stats.map_rebuilds++;
    for (u32 i = 0; i < n; i++) {
        for (u32 h = map_hash((int)keep[i].view, keep[i].rip);; h = (h + 1) & (MAP_SIZE - 1)) {
            if (!block_map[h].block) {
                __atomic_store_n(&block_map[h].rip, keep[i].rip, __ATOMIC_RELAXED);
                __atomic_store_n(&block_map[h].view, keep[i].view, __ATOMIC_RELAXED);
                __atomic_store_n(&block_map[h].block, keep[i].block, __ATOMIC_RELEASE);
                map_live++;
                break;
            }
        }
    }
    __atomic_fetch_add(&map_rebuild_seq, 1u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&map_rebuilding, 0u, __ATOMIC_RELEASE);
    free(keep);
}

static u8 *ram_at(u64 gpa) { return cfg.ram + (cfg.ram_below_4g && gpa >= 1ULL << 32 ? gpa - (1ULL << 32) + cfg.ram_below_4g : gpa); }
static bool is_ram(u64 gpa) { return gpa < cfg.ram_size && (cfg.priv[OFF_PAGEINFO + (gpa >> 12)] & PI_RAM); }

// Ring-0 code in the high half is shared by every address space that reaches it through the same PML4 entry target: an x86 kernel keeps
// those entries identical, and a change to them invalidates through the page-table write path. Everything else belongs to one view.
#define KEY_DOMAIN 0x40000000
#define KEY_USER_FRAME (KEY_DOMAIN | 0x20000000)
#define KEY_FP_TRAP (1 << 26)
static u32 shared_hash_used;
static u32 *frame_first_cr3;
#define FRAME_SHARED_BIT 0x80000000u
static inline int translation_mode_key(void) {
    int key = (walk_paging_flags & TR_WALK_FP_TRAP) ? KEY_FP_TRAP : 0;
    if (cfg.has_tzcnt_lzcnt && !(walk_paging_flags & TR_WALK_AVX))
        key |= KEY_PFN_AVX_OFF;
    return key;
}
static int view_high;
// A rip under a page directory that several address spaces share maps the same bytes in all of them, so one translation serves them all. The last page stays out,
// as a block starting there could run into the next directory.
void tr_set_walk_mode(uint32_t flags) {
    walk_paging_flags = flags;
}

bool tr_walk_is_legacy32(void) {
    return (walk_paging_flags & TR_WALK_LEGACY32) != 0;
}

bool tr_is_fp_trap(void) {
    return (walk_paging_flags & TR_WALK_FP_TRAP) != 0;
}

static int shared_user_key(u64 cr3, int cpl, u64 rip) {
    if (walk_paging_flags & TR_WALK_LEGACY32)
        return 0;
    bool compat = tr_compat && engine_shared_compat_address(rip);
    if ((cpl != 3 && !(compat && cpl == 0)) || !ctx_ptr->shared_dir_count ||
        (!compat && (tr_compat || !engine_shared_user_pt_address(rip))))
        return 0;
    u64 table = cr3 & 0x000FFFFFFFFFF000ULL;
    if (!is_ram(table))
        return 0;
    u64 e = *(u64 *)(ram_at(table) + ((rip >> 39) & 0x1ff) * 8);
    table = e & 0x000FFFFFFFFFF000ULL;
    if (!(e & 1) || !is_ram(table))
        return 0;
    e = *(u64 *)(ram_at(table) + ((rip >> 30) & 0x1ff) * 8);
    if (!(e & 1) || (e & 0x80))
        return 0;
    u64 directory = e & 0x000FFFFFFFFFF000ULL;
    if (compat) {
        if (!is_ram(directory))
            return 0;
        e = *(u64 *)(ram_at(directory) + ((rip >> 21) & 0x1ff) * 8);
        if (!(e & 1) || (e & 0x80))
            return 0;
        u64 page_table = e & 0x000FFFFFFFFFF000ULL;
        if (!is_ram(page_table))
            return 0;
        directory = engine_shared_compat_domain(rip, page_table);
        if (cpl == 0)
            directory |= SHARED_COMPAT_KERNEL;
    }
    int fp_bit = translation_mode_key();
    u32 shared_cnt = __atomic_load_n(&ctx_ptr->shared_dir_count, __ATOMIC_ACQUIRE);
    for (u32 i = 0; i < shared_cnt; i++)
        if ((compat || engine_shared_user_address(rip)) && ctx_ptr->shared_dirs[i] == directory)
            return (compat ? (int)(0xC0000000u | (i & 0x03FFFFFFu))
                           : (KEY_DOMAIN | (int)((directory >> 12) & 0x03FFFFFF))) | fp_bit;
    if (!compat && is_ram(directory)) {
        e = *(u64 *)(ram_at(directory) + ((rip >> 21) & 0x1ff) * 8);
        u64 pt = e & 0x000FFFFFFFFFF000ULL;
        if ((e & 0x81) == 1 && is_ram(pt)) {
            u64 tag = engine_shared_user_pt_domain(rip, pt);
            for (u32 i = 0; i < shared_cnt; i++)
                if (ctx_ptr->shared_dirs[i] == tag)
                    return (int)(0xc0000000u | i) | fp_bit;
        }
    }
    return 0;
}

#define UFRAME_PRIV_CAP 131072U // power-of-2 per-RIP open-addressed table: ((pfn << 12) | (rip & 0xfffULL)) + 1ULL
static u64 *uframe_priv_rips;

static inline u32 uframe_priv_hash(u64 tok) {
    tok ^= tok >> 33;
    tok *= 0xff51afd7ed558ccdULL;
    tok ^= tok >> 33;
    return (u32)tok & (UFRAME_PRIV_CAP - 1U);
}

static inline bool uframe_priv_is_set(u64 pfn, u64 rip) {
    if (!uframe_priv_rips)
        return false;
    u64 tok = ((pfn << 12) | (rip & 0xfffULL)) + 1ULL;
    u32 mask = UFRAME_PRIV_CAP - 1U;
    u32 s = uframe_priv_hash(tok);
    for (u32 step = 0; step < 256U; step++) {
        u64 cur = __atomic_load_n(&uframe_priv_rips[(s + step) & mask], __ATOMIC_RELAXED);
        if (cur == tok)
            return true;
        if (cur == 0ULL)
            return false;
    }
    return false;
}

static inline void uframe_priv_mark(u64 pfn, u64 rip) {
    if (!uframe_priv_rips)
        return;
    u64 tok = ((pfn << 12) | (rip & 0xfffULL)) + 1ULL;
    u32 mask = UFRAME_PRIV_CAP - 1U;
    u32 s = uframe_priv_hash(tok);
    for (u32 step = 0; step < 256U; step++) {
        u32 idx = (s + step) & mask;
        u64 cur = __atomic_load_n(&uframe_priv_rips[idx], __ATOMIC_RELAXED);
        if (cur == tok)
            return;
        if (cur == 0ULL) {
            u64 expected = 0ULL;
            if (__atomic_compare_exchange_n(&uframe_priv_rips[idx], &expected, tok, false,
                                            __ATOMIC_RELAXED, __ATOMIC_RELAXED) ||
                expected == tok)
                return;
        }
    }
}

static inline bool key_counts_shared(int key, int cpl) {
    return (key & KEY_DOMAIN) && (cpl == 3 || (key & KEY_USER_FRAME) == KEY_USER_FRAME);
}

static _Thread_local u64 walk_cr3;
static _Thread_local int walk_cpl;
static _Thread_local bool fetch_cache_valid;
static bool fetch_walk(u64 va, u64 *gpa);

// Frame chains include both cache parts and up to three physical frames
// per Tier-2 region. Only the serialized translator may follow these links.
static bool frame_has_live_other_private_block(u64 pfn, int view, int cpl) {
    u64 frame = pfn << 12;
    for (u32 it = frame_head[pfn]; it;) {
        HostBlock *hb = &hblocks[it - 1];
        if (!hb->dead && !(hb->view & KEY_DOMAIN) && hb->view != (u32)view &&
            hb->cpl == cpl && hb->compat == tr_compat)
            return true;
        int f = 0;
        while (f < HB_MAX_FRAMES && hb->frame[f] != frame)
            f++;
        if (f == HB_MAX_FRAMES)
            break;
        it = hb->next_on_frame[f];
    }
    return false;
}

// An unlocked preparation may predict the key but cannot promote a frame.
// tr_translate_commit checks the key again while holding translatorLock.
static int pfn_user_key(int view, u64 cr3, int cpl, u64 rip, bool locked) {
    bool legacy = (walk_paging_flags & TR_WALK_LEGACY32) != 0;
    bool kern32 = legacy && cpl == 0 && (u32)rip >= 0x80000000u;
    if (!frame_first_cr3 || (cpl != 3 && !kern32) || rip < 0x50000000ULL ||
        (rip & 0xfffULL) >= 4096 - 16)
        return 0;
    u64 gpa;
    if (!fetch_walk(rip, &gpa) || !is_ram(gpa))
        return 0;
    u64 pfn = gpa >> 12;
    if (pfn > 0x00ffffffu || uframe_priv_is_set(pfn, rip))
        return 0;
    u32 tag = (u32)(cr3 >> (legacy && (walk_paging_flags & TR_WALK_PAE) ? 5 : 12)) & ~FRAME_SHARED_BIT;
    if (!tag) tag = 1;
    u32 seen = __atomic_load_n(&frame_first_cr3[pfn], __ATOMIC_RELAXED);
    if (!(seen & FRAME_SHARED_BIT)) {
        if (!locked || seen == tag)
            return 0;
        if (!seen || !frame_has_live_other_private_block(pfn, view, cpl)) {
            __atomic_store_n(&frame_first_cr3[pfn], tag, __ATOMIC_RELAXED);
            return 0;
        }
        __atomic_store_n(&frame_first_cr3[pfn], FRAME_SHARED_BIT, __ATOMIC_RELAXED);
    }
    return KEY_PFN_USER | (tr_compat ? KEY_PFN_COMPAT : 0) | (kern32 ? KEY_PFN_KERN : 0) |
           (legacy ? KEY_PFN_LEGACY : 0) | translation_mode_key() | (u32)pfn;
}

static int block_key(int view, u64 cr3, int cpl, u64 rip, bool locked) {
    walk_cr3 = cr3;
    walk_cpl = cpl;
    fetch_cache_valid = false;
    if (walk_paging_flags & TR_WALK_LEGACY32) {
        int uframe = pfn_user_key(view, cr3, cpl, rip, locked);
        return uframe ? uframe : view;
    }
    if (cpl == 0 && (rip >> 47)) {
        u64 table = cr3 & 0x000FFFFFFFFFF000ULL;
        if (is_ram(table)) {
            u64 e = *(u64 *)(ram_at(table) + ((rip >> 39) & 0x1ff) * 8);
            int fp_bit = translation_mode_key();
            return KEY_DOMAIN | fp_bit | (int)(((e & 0x000FFFFFFFFFF000ULL) >> 12) & 0x03FFFFFF);
        }
    }
    int shared = shared_user_key(cr3, cpl, rip);
    if (shared)
        return shared;
    int uframe = pfn_user_key(view, cr3, cpl, rip, locked);
    return uframe ? uframe : view;
}

// ---- Guest memory, host's read-only view (thread-local for 16-core parallel translate) ----
#define X_P 1ULL
#define X_US 4ULL
#define X_PS 0x80ULL
#define X_NX (1ULL << 63)
#define X_ADDR 0x000FFFFFFFFFF000ULL

// Instruction-fetch walk. Returns false for anything that would be a fetch fault. Permission intersection as the monitor does it.
static bool fetch_walk(u64 va, u64 *gpa) {
    if (!(walk_paging_flags & TR_WALK_LEGACY32)) {
        u64 table = walk_cr3 & X_ADDR;
        bool user = true, nx = false;
        for (int level = 3; level >= 0; level--) {
            if (!is_ram(table))
                return false;
            u64 e = *(u64 *)(ram_at(table) + ((va >> (12 + 9 * level)) & 0x1ff) * 8);
            if (!(e & X_P))
                return false;
            user = user && (e & X_US);
            nx = nx || (e & X_NX);
            if (level && level < 3 && (e & X_PS)) {
                u64 size = 1ULL << (12 + 9 * level);
                u64 base = e & X_ADDR & ~(size - 1);
                *gpa = base | (va & (size - 1));
                goto ok;
            }
            if (!level) {
                *gpa = (e & X_ADDR) | (va & 0xfff);
                goto ok;
            }
            table = e & X_ADDR;
        }
        return false;
    ok:
        if (nx || (walk_cpl == 3 && !user))
            return false;
        return is_ram(*gpa);
    }

    // 32-bit Legacy Protected Mode (EFER.LMA == 0).
    va = (u32)va;
    if (walk_paging_flags & TR_WALK_PAE) {
        // 3-level PAE paging: 4 x 8B PDPTE at (CR3 & 0xffffffe0) with X_P check only, then 512 x 8B PD and PT.
        u64 pdpt_gpa = (walk_cr3 & 0xffffffe0ULL) + ((va >> 30) & 3ULL) * 8ULL;
        if (!is_ram(pdpt_gpa))
            return false;
        u64 pdpte = *(u64 *)ram_at(pdpt_gpa);
        if (!(pdpte & X_P))
            return false;
        u64 table = pdpte & X_ADDR;
        bool user = true, nx = false;
        bool nxe = (walk_paging_flags & TR_WALK_NXE) != 0;
        for (int level = 1; level >= 0; level--) {
            if (!is_ram(table))
                return false;
            u64 e = *(u64 *)(ram_at(table) + ((va >> (12 + 9 * level)) & 0x1ffULL) * 8ULL);
            if (!(e & X_P))
                return false;
            user = user && (e & X_US);
            if (nxe && (e & X_NX))
                nx = true;
            if (level == 1 && (e & X_PS)) {
                u64 size = 1ULL << 21;
                u64 base = e & X_ADDR & ~(size - 1);
                *gpa = base | (va & (size - 1));
                goto ok_pae;
            }
            if (level == 0) {
                *gpa = (e & X_ADDR) | (va & 0xfffULL);
                goto ok_pae;
            }
            table = e & X_ADDR;
        }
        return false;
    ok_pae:
        if (nx || (walk_cpl == 3 && !user))
            return false;
        return is_ram(*gpa);
    }

    // 2-level Non-PAE paging: 1024 x 4B PDE at (CR3 & 0xfffff000), optional 4 MiB PSE/PSE-36, 1024 x 4B PTE; no NX.
    u64 pd_gpa = walk_cr3 & 0xfffff000ULL;
    if (!is_ram(pd_gpa))
        return false;
    u32 pde = *(u32 *)(ram_at(pd_gpa) + ((va >> 22) & 0x3ffULL) * 4ULL);
    if (!(pde & (u32)X_P))
        return false;
    bool user = (pde & (u32)X_US) != 0;
    if ((walk_paging_flags & TR_WALK_PSE) && (pde & (u32)X_PS)) {
        u64 base = (u64)(pde & 0xffc00000u) | (((u64)(pde >> 13) & 0xffu) << 32);
        *gpa = base | (va & 0x3fffffULL);
        if (walk_cpl == 3 && !user)
            return false;
        return is_ram(*gpa);
    }
    u64 pt_gpa = (u64)(pde & 0xfffff000u);
    if (!is_ram(pt_gpa))
        return false;
    u32 pte = *(u32 *)(ram_at(pt_gpa) + ((va >> 12) & 0x3ffULL) * 4ULL);
    if (!(pte & (u32)X_P))
        return false;
    user = user && ((pte & (u32)X_US) != 0);
    *gpa = (u64)(pte & 0xfffff000u) | (va & 0xfffULL);
    if (walk_cpl == 3 && !user)
        return false;
    return is_ram(*gpa);
}

static _Thread_local u64 fetch_lo, fetch_hi; // all a translation has read
static _Thread_local u64 fetch_cache_va_page, fetch_cache_gpa_page, fetch_cache_cr3;
static _Thread_local const u8 *fetch_cache_host_page;
static _Thread_local int fetch_cache_cpl;
static _Thread_local u32 fetch_cache_paging_flags;

// ---- Inert analyzed-input recurrence census ----
// One entry per direct-mapped identity, full population: this is not a sampled cache with an inflated retention budget.
// Canonical zero holes plus an exact occupancy mask describe only bytes actually returned by tr_fetch, including liveness.
// No executable pointers, cached instructions, extra guest reads, or changes to compilation decisions live here.
#define COMPILE_INPUT_SLOTS 8192u
#define COMPILE_INPUT_PAGE 4096u
typedef struct {
    u64 rip, config, frame;
    u32 key;
    u8 cpl;
    bool compat, valid;
    u64 mask[COMPILE_INPUT_PAGE / 64];
    u8 bytes[COMPILE_INPUT_PAGE];
} CompileInputEntry;
typedef struct {
    CompileInputEntry input;
    u32 reject;
    bool active;
} CompileInputCapture;
_Static_assert(sizeof(CompileInputEntry) * COMPILE_INPUT_SLOTS + sizeof(CompileInputCapture) <= 40u * 1024 * 1024,
               "compile-input census must remain bounded by 40 MiB");
static CompileInputEntry *compile_inputs_table;
static CompileInputCapture *compile_inputs_capture;

static void compile_inputs_init(void) {
    free(compile_inputs_table);
    free(compile_inputs_capture);
    compile_inputs_table = NULL;
    compile_inputs_capture = NULL;
    stats.compile_inputs_enabled = cfg.profile_compile_inputs;
    stats.compile_inputs_available = stats.compile_inputs_bytes = stats.compile_inputs_allocation_failures = 0;
    stats.compile_inputs_sampling_shift = stats.compile_inputs_config_base = 0;
    stats.compile_inputs_attempts = stats.compile_inputs_admitted = 0;
    memset(stats.compile_inputs_reject, 0, sizeof stats.compile_inputs_reject);
    stats.compile_inputs_empty = stats.compile_inputs_evictions = stats.compile_inputs_prior = stats.compile_inputs_exact = 0;
    stats.compile_inputs_coverage_mismatch = stats.compile_inputs_bytes_mismatch = 0;
    stats.compile_inputs_exact_same_key = stats.compile_inputs_exact_different_key = 0;
    stats.compile_inputs_exact_same_pfn = stats.compile_inputs_exact_different_pfn = 0;
    memset(stats.compile_inputs_exact_joint, 0, sizeof stats.compile_inputs_exact_joint);
    if (!cfg.profile_compile_inputs)
        return;
    // Schema 1. The table is cleared only here, so this tr_init is its fixed configuration epoch.
    stats.compile_inputs_config_base = 1ULL << 32 | (u64)cfg.precise_flags | (u64)cfg.has_tzcnt_lzcnt << 1 |
        (u64)cfg.hybrid << 2 | (u64)cfg.keep_kernel_tables << 3 | (u64)cfg.no_bulk_rep << 4 |
        (u64)cfg.no_return_prediction << 5 | (u64)cfg.all_flags_live << 6 |
        (u64)cfg.profile_shift_helpers << 7 | (u64)cfg.inline_shr8 << 8 | (u64)cfg.page_rep << 9;
    compile_inputs_table = calloc(COMPILE_INPUT_SLOTS, sizeof *compile_inputs_table);
    compile_inputs_capture = calloc(1, sizeof *compile_inputs_capture);
    if (!compile_inputs_table || !compile_inputs_capture) {
        free(compile_inputs_table);
        free(compile_inputs_capture);
        compile_inputs_table = NULL;
        compile_inputs_capture = NULL;
        stats.compile_inputs_allocation_failures = 1;
        return;
    }
    stats.compile_inputs_available = 1;
    stats.compile_inputs_bytes = sizeof(CompileInputEntry) * COMPILE_INPUT_SLOTS + sizeof(CompileInputCapture);
}

static void compile_inputs_begin(u64 rip, int cpl, bool compat, u32 key, u64 frame, bool single) {
    if (!cfg.profile_compile_inputs)
        return;
    stats.compile_inputs_attempts++;
    if (compile_inputs_capture)
        compile_inputs_capture->active = false;
    if (single || !compile_inputs_capture) {
        stats.compile_inputs_reject[single ? TR_CI_SINGLE : TR_CI_UNAVAILABLE]++;
        return;
    }
    memset(compile_inputs_capture, 0, sizeof *compile_inputs_capture);
    CompileInputCapture *c = compile_inputs_capture;
    c->active = true;
    c->reject = TR_CI_REJECT_KINDS;
    c->input.rip = rip;
    // vcpu_count is installed after tr_init and can grow on SMP attachment: capture the emitter-relevant bit now.
    c->input.config = stats.compile_inputs_config_base | (u64)(ctx_ptr->vcpu_count > 1) << 16;
    c->input.frame = frame;
    c->input.key = key;
    c->input.cpl = (u8)cpl;
    c->input.compat = compat;
}

static void compile_inputs_reject(u32 reason) {
    CompileInputCapture *c = compile_inputs_capture;
    if (cfg.profile_compile_inputs && c && c->active && c->reject == TR_CI_REJECT_KINDS)
        c->reject = reason;
}

static void compile_inputs_request(u64 va, int n) {
    CompileInputCapture *c = compile_inputs_capture;
    if (!c || !c->active)
        return;
    u64 page = c->input.rip & ~0xfffULL;
    if (n <= 0)
        compile_inputs_reject(TR_CI_EMPTY);
    else if (va < page || va - page >= COMPILE_INPUT_PAGE || (u64)n > COMPILE_INPUT_PAGE - (va - page))
        compile_inputs_reject(TR_CI_CROSS_PAGE);
}

static void compile_inputs_read(u64 va, const u8 *bytes, int n, u64 gpa) {
    CompileInputCapture *c = compile_inputs_capture;
    if (!c || !c->active || c->reject != TR_CI_REJECT_KINDS)
        return;
    compile_inputs_request(va, n);
    if (c->reject != TR_CI_REJECT_KINDS)
        return;
    if ((gpa & ~0xfffULL) != c->input.frame) {
        compile_inputs_reject(TR_CI_MIXED_FRAME);
        return;
    }
    u32 off = (u32)(va & 0xfff);
    for (int i = 0; i < n; i++) {
        u32 at = off + (u32)i;
        u64 bit = 1ULL << (at & 63);
        if ((c->input.mask[at >> 6] & bit) && c->input.bytes[at] != bytes[i]) {
            compile_inputs_reject(TR_CI_INCONSISTENT);
            return;
        }
        c->input.mask[at >> 6] |= bit;
        c->input.bytes[at] = bytes[i];
    }
}

static void compile_inputs_finish(void) {
    CompileInputCapture *c = compile_inputs_capture;
    if (!cfg.profile_compile_inputs || !c || !c->active)
        return;
    c->active = false;
    bool any = false;
    for (u32 i = 0; i < COMPILE_INPUT_PAGE / 64; i++)
        any |= c->input.mask[i] != 0;
    if (!any && c->reject == TR_CI_REJECT_KINDS)
        c->reject = TR_CI_EMPTY;
    if (c->reject != TR_CI_REJECT_KINDS) {
        stats.compile_inputs_reject[c->reject]++;
        return;
    }
    stats.compile_inputs_admitted++;
    CompileInputEntry *in = &c->input;
    u64 hash = (in->rip ^ in->config ^ (u64)in->cpl << 61 ^ (u64)in->compat << 60) * 0x9E3779B97F4A7C15ULL;
    CompileInputEntry *old = &compile_inputs_table[hash >> (64 - 13)];
    if (!old->valid) {
        stats.compile_inputs_empty++;
    } else if (old->rip != in->rip || old->config != in->config || old->cpl != in->cpl || old->compat != in->compat) {
        stats.compile_inputs_evictions++;
    } else {
        stats.compile_inputs_prior++;
        if (memcmp(old->mask, in->mask, sizeof in->mask)) {
            stats.compile_inputs_coverage_mismatch++;
        } else if (memcmp(old->bytes, in->bytes, sizeof in->bytes)) {
            stats.compile_inputs_bytes_mismatch++;
        } else {
            stats.compile_inputs_exact++;
            bool dk = old->key != in->key, df = old->frame != in->frame;
            if (dk) stats.compile_inputs_exact_different_key++; else stats.compile_inputs_exact_same_key++;
            if (df) stats.compile_inputs_exact_different_pfn++; else stats.compile_inputs_exact_same_pfn++;
            stats.compile_inputs_exact_joint[dk * 2 + df]++;
        }
    }
    // Keep only the most recent observation of this identity, including mismatches; no multi-version history.
    *old = *in;
    old->valid = true;
}
// ---- End inert analyzed-input recurrence census ----

static _Thread_local int t2_snap_cnt;
static _Thread_local u64 t2_snap_base[T2_MAX_PAGES];
static _Thread_local const u8 *t2_snap_ptr[T2_MAX_PAGES];
static _Thread_local u32 t2_snap_len[T2_MAX_PAGES];

void tr_t2_set_snapshot_slices(int cnt, const u64 *base_vas, const u8 *const *ptrs, const u32 *lens) {
    if (cnt < 0) cnt = 0;
    if (cnt > (int)T2_MAX_PAGES) cnt = (int)T2_MAX_PAGES;
    t2_snap_cnt = cnt;
    for (int i = 0; i < cnt; i++) {
        t2_snap_base[i] = base_vas[i];
        t2_snap_ptr[i] = ptrs[i];
        t2_snap_len[i] = lens[i];
    }
}

void tr_t2_set_snapshot(u64 base_va, const u8 *bytes, u32 len) {
    t2_snap_cnt = bytes && len ? 1 : 0;
    t2_snap_base[0] = base_va;
    t2_snap_ptr[0] = bytes;
    t2_snap_len[0] = len;
}

void tr_t2_set_snapshot_cal(u64 cal_va, const u8 *cal_bytes, u32 cal_len) {
    if (!cal_bytes || !cal_len)
        return;
    if (t2_snap_cnt < (int)T2_MAX_PAGES) {
        int i = t2_snap_cnt++;
        t2_snap_base[i] = cal_va;
        t2_snap_ptr[i] = cal_bytes;
        t2_snap_len[i] = cal_len;
    }
}

void tr_t2_clear_snapshot(void) {
    t2_snap_cnt = 0;
    for (u32 i = 0; i < T2_MAX_PAGES; i++) {
        t2_snap_base[i] = 0;
        t2_snap_ptr[i] = NULL;
        t2_snap_len[i] = 0;
    }
}

int tr_fetch(u64 va, u8 *out, int n) {
    if (__builtin_expect(tr_t2_mode, 0)) {
        int got = 0;
        while (got < n) {
            u64 cur = va + (u64)got;
            int found = -1;
            for (int s = 0; s < t2_snap_cnt; s++) {
                if (t2_snap_ptr[s] && cur >= t2_snap_base[s] && cur < t2_snap_base[s] + t2_snap_len[s]) {
                    found = s;
                    break;
                }
            }
            if (found < 0)
                break;
            u64 avail = (t2_snap_base[found] + t2_snap_len[found]) - cur;
            int chunk = (u64)(n - got) < avail ? (n - got) : (int)avail;
            memcpy(out + got, t2_snap_ptr[found] + (cur - t2_snap_base[found]), (size_t)chunk);
            got += chunk;
        }
        return got;
    }
    if (walk_paging_flags & TR_WALK_LEGACY32)
        va = (u32)va;
    int got = 0;
    if (cfg.profile_compile_inputs)
        compile_inputs_request(va, n);
    if (va < fetch_lo)
        fetch_lo = va;
    if (va + (u64)n > fetch_hi)
        fetch_hi = va + (u64)n;
    while (got < n) {
        u64 cur = va + (u64)got;
        if (walk_paging_flags & TR_WALK_LEGACY32)
            cur = (u32)cur;
        u64 cur_pg = cur & ~0xfffULL;
        u64 gpa;
        if (fetch_cache_valid && cur_pg == fetch_cache_va_page &&
            walk_cr3 == fetch_cache_cr3 && walk_cpl == fetch_cache_cpl &&
            (walk_paging_flags & ~TR_WALK_FP_TRAP) == (fetch_cache_paging_flags & ~TR_WALK_FP_TRAP)) {
            gpa = fetch_cache_gpa_page | (cur & 0xfffULL);
        } else {
            if (!fetch_walk(cur, &gpa)) {
                compile_inputs_reject(TR_CI_PARTIAL);
                return got;
            }
            fetch_cache_va_page = cur_pg;
            fetch_cache_gpa_page = gpa & ~0xfffULL;
            fetch_cache_host_page = ram_at(fetch_cache_gpa_page);
            fetch_cache_cr3 = walk_cr3;
            fetch_cache_cpl = walk_cpl;
            fetch_cache_paging_flags = walk_paging_flags;
            fetch_cache_valid = true;
        }
        int chunk = 4096 - (int)(cur & 0xfff);
        if (chunk > n - got)
            chunk = n - got;
        memcpy(out + got, ram_at(gpa), chunk);
        if (cfg.profile_compile_inputs)
            compile_inputs_read(cur, out + got, chunk, gpa);
        got += chunk;
    }
    return got;
}

const u8 *tr_fetch_fast(u64 va, int *avail) {
    if (__builtin_expect(tr_t2_mode || cfg.profile_compile_inputs, 0))
        return NULL;
    if (walk_paging_flags & TR_WALK_LEGACY32)
        va = (u32)va;
    u64 off = va & 0xfffULL;
    if (__builtin_expect(off > 4096ULL - 32ULL, 0))
        return NULL;
    u64 cur_pg = va & ~0xfffULL;
    if (__builtin_expect(!(fetch_cache_valid && cur_pg == fetch_cache_va_page &&
                           walk_cr3 == fetch_cache_cr3 && walk_cpl == fetch_cache_cpl &&
                           (walk_paging_flags & ~TR_WALK_FP_TRAP) == (fetch_cache_paging_flags & ~TR_WALK_FP_TRAP)), 0)) {
        u64 gpa;
        if (!fetch_walk(va, &gpa))
            return NULL;
        fetch_cache_va_page = cur_pg;
        fetch_cache_gpa_page = gpa & ~0xfffULL;
        fetch_cache_host_page = ram_at(fetch_cache_gpa_page);
        fetch_cache_cr3 = walk_cr3;
        fetch_cache_cpl = walk_cpl;
        fetch_cache_paging_flags = walk_paging_flags;
        fetch_cache_valid = true;
    }
    if (va < fetch_lo)
        fetch_lo = va;
    if (va + 15ULL > fetch_hi)
        fetch_hi = va + 15ULL;
    *avail = 15;
    return fetch_cache_host_page + off;
}

// With several vCPUs a block is found the moment it exists, by vCPUs that may already have seen a later store. So its bytes must be read
// protected. A writer clears the mark before it takes the translator lock to kill, so a mark seen here means any later store kills what this reads.
static inline bool frame_is_hot_smc(u64 frame) {
    return cfg.priv && frame < cfg.ram_size &&
           (__atomic_load_n(&cfg.priv[OFF_PAGEINFO + (frame >> 12)], __ATOMIC_ACQUIRE) & PI_HOT_SMC) != 0;
}

static inline bool frame_allows_hot_smc(u64 frame, int cpl, bool compat) {
    return cpl == 3 && (!compat || (walk_paging_flags & TR_WALK_LEGACY32)) && frame_is_hot_smc(frame);
}

static bool frame_unprotected(u64 va, u64 *frame) {
    u64 gpa;
    if (ctx_ptr->vcpu_count < 2 || !fetch_walk(va, &gpa))
        return false;
    *frame = gpa & ~0xfffULL;
    bool allow_hot = tr_cpl == 3 && (!tr_compat || (walk_paging_flags & TR_WALK_LEGACY32));
    u8 mask = (u8)(PI_CODE | (allow_hot ? PI_HOT_SMC : 0U));
    return !(__atomic_load_n(&cfg.priv[OFF_PAGEINFO + (gpa >> 12)], __ATOMIC_ACQUIRE) & mask);
}

static bool extra_frame_unprotected(u64 va, u64 *frame) {
    u64 gpa;
    if (!cfg.priv || !fetch_walk(va, &gpa) || gpa >= cfg.ram_size)
        return false;
    *frame = gpa & ~0xfffULL;
    bool allow_hot = tr_cpl == 3 && (!tr_compat || (walk_paging_flags & TR_WALK_LEGACY32));
    u8 mask = (u8)(PI_CODE | (allow_hot ? PI_HOT_SMC : 0U));
    return !(__atomic_load_n(&cfg.priv[OFF_PAGEINFO + (gpa >> 12)], __ATOMIC_ACQUIRE) & mask);
}

static inline bool cal_frame_unprotected(u64 cal_va, u64 *frame) {
    return extra_frame_unprotected(cal_va, frame);
}

// ---- Liveness ----
static int insn_reads(const Insn *in) {
    int r = in->reads;
    if (tr_precise_flags && in->memop)
        r = F_ARITH; // a fault here shows every flag in the x86 exception frame
    return r;
}

// Which flags can be read from `rip` on before being overwritten. Only looks inside the page `page`: anything else can change
// without invalidating the block asking, so it counts as all live.
// Use the instructions this block will actually emit when a local branch or
// loop returns into it. Apart from avoiding repeated decoding/page walks, this
// keeps its flag analysis consistent with that decoded input. Nothing survives
// this translation: other targets still go through the normal tracked fetch.
static void flags_decode(u64 rip, Insn *out, const Insn *block, int count) {
    int lo = 0, hi = count;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (block[mid].rip < rip)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo < count && block[lo].rip == rip)
        *out = block[lo];
    else {
        x86_decode(rip, out);
        tr_vm3d_vsync_check_insn(rip, out);
    }
}

static int flags_needed_at(u64 rip, u64 page, int depth, const Insn *block, int count) {
    int need = 0, written = 0;
    for (int i = 0; i < 32; i++) {
        if ((rip & ~0xfffULL) != page || ((rip + 15) & ~0xfffULL) != page)
            return need | (F_ARITH & ~written);
        Insn in;
        flags_decode(rip, &in, block, count);
        need |= insn_reads(&in) & ~written;
        written |= in.writes;
        if ((written & F_ARITH) == F_ARITH)
            return need;
        if (in.op == OP_JCC || in.op == OP_JRCXZ) {
            if (!depth)
                return need | (F_ARITH & ~written);
            return need | ((flags_needed_at(in.target, page, depth - 1, block, count) | flags_needed_at(in.next, page, depth - 1, block, count)) & ~written);
        }
        if (in.op == OP_JMP) {
            rip = in.target;
            continue;
        }
        if (in.op == OP_CALL && !tr_precise_flags && depth > 0 &&
            (in.target & ~0xfffULL) == page && ((in.target + 15) & ~0xfffULL) == page) {
            return need | (flags_needed_at(in.target, page, depth - 1, block, count) & ~written);
        }
        if (insn_is_terminator(&in) || in.op == OP_CALL || in.op == OP_CALLI)
            return need | (F_ARITH & ~written);
        rip = in.next;
    }
    return need | (F_ARITH & ~written);
}

// ---- Stubs ----
typedef struct {
    u32 *site; // the branch to fix up, or NULL for a plain fall-through stub
    u64 target;
    int kind; // SVC_DIRECT, SVC_JCC, SVC_CALL
    int form; // 0 b.cond/cbz (19-bit), 1 b/bl (26-bit), 2 tbz (unused)
} Pending;
static _Thread_local Pending pend[MAX_PENDING];
static _Thread_local int pend_count;

void emit_stop(u64 rip, const char *why) {
    compile_inputs_reject(TR_CI_UNSUPPORTED);
    aot_capture_mark_ineligible(&tr_aot_cap);
    (void)rip;
    pthread_mutex_lock(&stop_reason_lock);
    u32 idx = stop_reason_count;
    for (u32 i = 0; i < stop_reason_count; i++)
        if (stop_reasons[i] == why || !strcmp(stop_reasons[i], why)) {
            idx = i;
            break;
        }
    if (idx == stop_reason_count && stop_reason_count < 4096) {
        stop_reasons[stop_reason_count] = why;
        __atomic_store_n(&stop_reason_count, stop_reason_count + 1U, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&stop_reason_lock);
    svc(SVC_STOP);
    E(idx);
}

const char *tr_stop_reason(uint32_t index) {
    return index < __atomic_load_n(&stop_reason_count, __ATOMIC_ACQUIRE) ? stop_reasons[index] : "?";
}

static void add_pending(u32 *site, u64 target, int kind, int form) {
    pend[pend_count].site = site;
    pend[pend_count].target = target;
    pend[pend_count].kind = kind;
    pend[pend_count].form = form;
    pend_count++;
}

// Reserves a b.cond/cbz/b word to be resolved to a stub at the block end.
static void stub_lit(u64 target) {
    tr_aot_note_gva64_lit(tr_cc);
    E((u32)target);
    E((u32)(target >> 32));
}

static inline bool use_native_l1(int cpl, bool compat) {
    (void)compat;
    return native_l1 && cpl == 3;
}

bool tr_use_native_l1(int cpl, bool compat) {
    return use_native_l1(cpl, compat);
}

typedef struct {
    u32 *site1; // cbz x16, miss
    u32 *site2; // cbnz x23, miss
    u32 *blr_site; // for OP_CALLI: jump back to blr x22
    bool is_call;
} L1Miss;
static _Thread_local L1Miss l1_miss[MAX_L1_MISS];
static _Thread_local int l1_miss_count;

typedef struct {
    u32 *add_site;       // add x20, x20, #(0x100+page), lsl #12 (followed by ldr x17, [x20, #off])
    u32 *cbnz_site;      // cbnz x17, Lpic_miss
    u32 *br_site;        // Lpic_br: initially b Lpic_lookup; patched ONCE to B/BL cached_arm
    u32 *landing_pad;    // for OP_CALLI: next x86 instruction address right after Lpic_br
    u32 *meta_slot_site; // Way-0 meta[2] (Way-w is at meta_slot_site + 5*w)
    u32 *cold_add_site;  // ways>1: Ways 1..ways-1 add; ways==1 && record_ic: Lpic_lookup IC recorder add
    u64 site_rip;        // guest RIP of OP_CALLI/OP_JMPI when record_ic == true (else 0)
    u8 ways;             // 1, 2, or 4
    bool is_call;
    bool record_ic;
} PicSite;
#define MAX_PIC_SITES MAX_INSNS
static _Thread_local PicSite pic_sites[MAX_PIC_SITES];
static _Thread_local int pic_site_count;
static _Thread_local u64 cur_t2_ic_rips[T2_MAX_IC_SITES];
static _Thread_local u8 cur_t2_ic_cnt;

static inline bool t2_is_cur_ic_site(u64 rip) {
    for (u8 i = 0; i < cur_t2_ic_cnt; i++)
        if (cur_t2_ic_rips[i] == rip)
            return true;
    return false;
}

static _Thread_local int cur_key;
static _Thread_local u64 cur_entry_rip, cur_page;
static _Thread_local bool cur_single;

static u32 *try_direct_link_target(int key, u64 entry_rip, u64 page, u64 target, bool single) {
    if (single || target == entry_rip || tr_par_active || (tr_aot_active && tr_aot_cap.active))
        return NULL;
    if ((key & KEY_USER_FRAME) == KEY_USER_FRAME && (target & ~0xfffULL) != page)
        return NULL;
    u32 hit = map_find(key, target);
    if (!hit)
        return NULL;
    HostBlock *hb = &hblocks[hit - 1];
    if (hb->dead || hb->view != (u32)key || hb->cpl != (u8)tr_cpl || hb->compat != tr_compat)
        return NULL;
    if (p0_ring_enabled && cur_part == 0 && p0_slot_gen[p0_cur_slot] > p0_slot_gen[hb->p0_slot])
        return NULL; // never directly link newer ring slot -> older slot (prevents dangling links on ring recycle)
    return cc_base + hb->entry_word;
}

static void emit_pic_check(bool is_call, u8 ways, u64 site_rip, bool record_ic) {
    // View-epoch-guarded inline PIC (1-way monomorphic, or 2/4-way polymorphic with cold ways at Lpic_miss).
    // Way-0 hot path is identical regardless of ways (0 extra instructions on monomorphic hits!),
    // preserving NZCV and leaving c->pic_epoch in x20 for out-of-line Ways 1..ways-1.
    tr_ad_page = ~0ULL;
    if (is_call) {
        // landing_pad sits at +12 words from adr (adr, stp, and, add, ldr, ldr, ldr, eor, eor, orr, cbnz, b/bl, landing_pad).
        adr_words(AD, 12);
        E(0xA9800000u | ((u32)-2 & 0x7f) << 15 | AD << 10 | RS << 5 | S1);
    }
    E(0x926CAE54u);                                  // and x20, x18, #0xfffffffffff00000 (PRIV_VA + OFF_CTX)
    u32 *add_site = tr_cc;
    add_imm_lsl12(1, 0, 0, AD, AD, 0x100);           // add x20, x20, #(0x100 + page), lsl #12 (bound at commit)
    E(0xF9400000u | (u32)AD << 5 | (u32)S1);         // ldr x17, [x20, #(idx*16)]     (cached_rip, bound at commit)
    E(0xF9400000u | (u32)AD << 5 | (u32)S3);         // ldr x23, [x20, #(idx*16 + 8)] (cached_epoch, bound at commit)
    E(0xF9400000u | ((u32)(offsetof(EngineCtx, pic_epoch) >> 3) << 10) | (u32)CTX << 5 | (u32)AD); // ldr x20, [x18, #pic_epoch]
    logic_reg(1, 2, 0, S1, S1, S0);                  // eor x17, x17, x16
    logic_reg(1, 2, 0, S3, S3, AD);                  // eor x23, x23, x20
    logic_reg(1, 1, 0, S1, S1, S3);                  // orr x17, x17, x23
    u32 *cbnz_site = tr_cc;
    cbz(1, 1, S1, 0);                                // cbnz x17, Lpic_miss
    u32 *br_site = tr_cc;
    b_rel(0);                                        // Lpic_br: b Lpic_lookup -> patched ONCE to bl/b cached_arm
    pic_sites[pic_site_count++] = (PicSite){
        add_site, cbnz_site, br_site, is_call ? tr_cc : NULL, NULL, NULL,
        record_ic ? site_rip : 0ULL, ways, is_call, record_ic
    };
}

// The view hash uses Chimera's CRC32C selector. Order the key, address
// and key recheck exactly as in _stub_lookup. An ISB or a collision is
// handled by that stub. Preserve NZCV and never use the FEX marker as a PC.
static void emit_inline_hash_probe(void) {
    _Static_assert(HASH_ENTRIES == (1ULL << 17), "view hash mask");
    tr_ad_cache_forget();
    u32 *miss[5];
    miss[0] = tr_cc; cbz(0, 1, S0, 0);
    ldst(1, 8, S4, (Addr){.base = CTX, .imm = CTX_CODE_SYNCED_OFFSET});
    E(0x9AC05C00u | S0 << 16 | 31 << 5 | S1); // crc32cx w17, wzr, x16
    ubfiz(1, S1, S1, 4, 17);
    add_reg(1, 0, 0, S3, R_HASH, S1, 0);
    ldst(1, 8, AD, (Addr){.base = S3});
    logic_reg(1, 2, 0, AD, AD, S0);
    miss[1] = tr_cc; cbz(1, 1, AD, 0);
    add_reg(1, 0, 0, S3, S3, AD, 0);
    ldst(1, 8, S2, (Addr){.base = S3, .imm = 8});
    miss[2] = tr_cc; cbz(0, 1, S2, 0);
    logic_reg(1, 2, 0, AD, S2, S2);
    add_reg(1, 0, 0, AD, S3, AD, 0);
    ldst(1, 8, AD, (Addr){.base = AD});
    logic_reg(1, 2, 0, AD, AD, S0);
    miss[3] = tr_cc; cbz(1, 1, AD, 0);
    logic_reg(1, 2, 0, S3, S2, S2);
    add_reg(1, 0, 0, S3, CTX, S3, 0);
    ldst(1, 8, S1, (Addr){.base = S3, .imm = CTX_CODE_GEN_OFFSET});
    logic_reg(1, 2, 0, S3, S4, S1);
    miss[4] = tr_cc; cbz(1, 1, S3, 0);
    E(0x927ffad6u); // and x22, x22, #~1
    b_rel(2);
    for (int i = 0; i < 5; i++)
        *miss[i] |= (u32)(tr_cc - miss[i]) << 5;
    tr_aot_note_stub(tr_cc, AOT_STUB_LOOKUP, true);
    bl_rel((int)((i64)(STUB(tr_stub_lookup) - tr_cc_va(tr_cc)) / 4));
}

static void emit_indirect_tail(bool monomorphic_hint, bool poly_vtable_hint, u64 site_rip, bool t2_ic_site) {
    // x16 holds the x86 target. Lookup returns the translation in x22, and the branch stays here so that each site has
    // its own predictor entry.
    // RIP-relative IAT tail-call thunks and Tier-2 IC loop sites get 1-way PIC; non-indexed jmp [reg+off] virtual
    // tail-calls get capacity-gated 2-way PIC; other jump tables keep the 9-insn polymorphic inline L1 probe!
    if (tr_opt_inline_pic && !cur_single && use_native_l1(tr_cpl, tr_compat) && pic_site_count < MAX_PIC_SITES) {
        if ((t2_ic_site || monomorphic_hint) && pic_has_capacity(cur_part)) {
            emit_pic_check(false, 1U, site_rip, t2_ic_site);
            return;
        }
        if ((tr_opt_poly_pic || tr_compat) && poly_vtable_hint) {
            u8 ways = pic_poly_ways(cur_part, false);
            if (ways > 0) {
                emit_pic_check(false, ways, 0ULL, false);
                return;
            }
        }
    }
    if (use_native_l1(tr_cpl, tr_compat) && l1_miss_count < MAX_L1_MISS) {
        tr_ad_page = ~0ULL;
        u32 *s1 = tr_cc;
        cbz(0, 1, S0, 0);
        add_imm_lsl12(1, 0, 0, AD, CTX, 0x400);
        logic_sh(1, 2, 0, S1, S0, S0, 1, 4); // eor x17, x16, x16, lsr #4
        ubfiz(1, S1, S1, 4, 12);
        add_reg(1, 0, 0, AD, AD, S1, 0);
        E(0xA9400000u | (u32)S3 << 10 | (u32)AD << 5 | (u32)S2); // ldp x22, x23, [x20]
        logic_reg(1, 2, 0, S3, S3, S0);
        u32 *s2 = tr_cc;
        cbz(1, 1, S3, 0);
        br(S2);
        l1_miss[l1_miss_count++] = (L1Miss){s1, s2, NULL, false};
        return;
    }
    emit_inline_hash_probe();
    br(S2);
}

static _Thread_local const Insn *block_insns;
static _Thread_local u32 *insn_arm[MAX_INSNS];
static _Thread_local int insn_total;

typedef struct {
    u32 *site;
    int target_idx;
    int form;
} FwdFix;
static _Thread_local FwdFix fwd_fix[MAX_FWD_FIX];
static _Thread_local int fwd_count;

typedef struct {
    u32 *site;
    int form;
} PeelFix;
enum { MAX_PEEL_FIX = 32 };
static _Thread_local PeelFix peel_fix[MAX_PEEL_FIX];
static _Thread_local int peel_fix_count;
static _Thread_local bool tr_peel_pass0;
static _Thread_local u64 tr_peel_loop_rip;
static _Thread_local int tr_peel_phase_lo;

static bool try_add_peel_fix(u32 *site, u64 target, int form) {
    if (!tr_peel_pass0 || target != tr_peel_loop_rip || peel_fix_count >= MAX_PEEL_FIX)
        return false;
    peel_fix[peel_fix_count++] = (PeelFix){site, form};
    return true;
}

// If target is an instruction already emitted in this block (within the current phase), returns where.
static u32 *internal_target(u64 target, int upto) {
    for (int i = tr_peel_phase_lo; i <= upto && i < insn_total; i++)
        if (block_insns[i].rip == target)
            return insn_arm[i];
    return NULL;
}

// If target is a later instruction in this same superblock, returns its index.
static int forward_target_idx(u64 target, int from) {
    for (int i = from + 1; i < insn_total; i++)
        if (block_insns[i].rip == target)
            return i;
    return -1;
}

static void add_fwd(u32 *site, int target_idx, int form) {
    if (fwd_count < MAX_FWD_FIX)
        fwd_fix[fwd_count++] = (FwdFix){site, target_idx, form};
}

static void emit_monitor_op(const Insn *in);

static void emit_control(const Insn *in, int idx, int live_after) {
    switch (in->op) {
        case OP_JCC: {
            u32 *back = internal_target(in->target, idx);
            int fwd = back ? -1 : forward_target_idx(in->target, idx);
            u32 *direct = (back || fwd >= 0) ? NULL : try_direct_link_target(cur_key, cur_entry_rip, cur_page, in->target, cur_single);
            int acc = x86_to_arm_cc[in->cc];
            if (acc < 0) {
                emit_parity(S4);
                i64 dd = direct ? (direct - tr_cc) : 0;
                if (direct && (dd < -(1 << 18) || dd >= (1 << 18)))
                    direct = NULL;
                if (try_add_peel_fix(tr_cc, in->target, 0)) {
                    cbz(in->cc == 10, 0, S4, 0);
                } else if (back) {
                    cbz(in->cc == 10, 0, S4, (int)(back - tr_cc));
                } else if (fwd >= 0) {
                    add_fwd(tr_cc, fwd, 0);
                    cbz(in->cc == 10, 0, S4, 0);
                } else if (direct) {
                    cbz(in->cc == 10, 0, S4, (int)dd);
                } else {
                    add_pending(tr_cc, in->target, SVC_JCC, 0);
                    cbz(in->cc == 10, 0, S4, 0);
                }
            } else {
                i64 dd = direct ? (direct - tr_cc) : 0;
                if (direct && (dd < -(1 << 18) || dd >= (1 << 18)))
                    direct = NULL;
                if (try_add_peel_fix(tr_cc, in->target, 0)) {
                    b_cond(acc, 0);
                } else if (back) {
                    b_cond(acc, (int)(back - tr_cc));
                } else if (fwd >= 0) {
                    add_fwd(tr_cc, fwd, 0);
                    b_cond(acc, 0);
                } else if (direct) {
                    b_cond(acc, (int)dd);
                } else {
                    add_pending(tr_cc, in->target, SVC_JCC, 0);
                    b_cond(acc, 0);
                }
            }
            break;
        }
        case OP_JRCXZ: {
            u32 *back = internal_target(in->target, idx);
            int fwd = back ? -1 : forward_target_idx(in->target, idx);
            u32 *direct = (back || fwd >= 0) ? NULL : try_direct_link_target(cur_key, cur_entry_rip, cur_page, in->target, cur_single);
            int sub = in->sub;
            int sf = in->addr32 ? 0 : 1; // with 67h the count is ecx
            if (in->addr16) { // 32-bit code with 67h: the count is cx, and ecx's top half stays
                if (sub >= 2) {
                    add_imm(0, 1, 0, S0, 1, 1);
                    bfi(1, 1, S0, 0, 16);
                }
                ubfx(0, S0, 1, 0, 16);
                u32 *over = 0;
                if (sub >= 3) {
                    over = tr_cc;
                    b_cond(sub == 3 ? 1 : 0, 0);
                }
                i64 dd = direct ? (direct - tr_cc) : 0;
                if (direct && (dd < -(1 << 18) || dd >= (1 << 18)))
                    direct = NULL;
                if (try_add_peel_fix(tr_cc, in->target, 0)) {
                    cbz(sub >= 2, 0, S0, 0);
                } else {
                    if (!back && !direct) {
                        if (fwd >= 0)
                            add_fwd(tr_cc, fwd, 0);
                        else
                            add_pending(tr_cc, in->target, SVC_JCC, 0);
                    }
                    cbz(sub >= 2, 0, S0, back ? (int)(back - tr_cc) : direct ? (int)dd : 0);
                }
                if (over)
                    *over |= ((u32)(tr_cc - over) & 0x7ffff) << 5;
                break;
            }
            if (sub >= 2)
                add_imm(sf, 1, 0, 1, 1, 1);
            if (sub == 0 || sub == 1) {
                i64 dd = direct ? (direct - tr_cc) : 0;
                if (direct && (dd < -(1 << 18) || dd >= (1 << 18)))
                    direct = NULL;
                if (try_add_peel_fix(tr_cc, in->target, 0)) {
                    cbz(0, sub == 1 ? 0 : 1, 1, 0);
                } else {
                    if (!back && !direct) {
                        if (fwd >= 0)
                            add_fwd(tr_cc, fwd, 0);
                        else
                            add_pending(tr_cc, in->target, SVC_JCC, 0);
                    }
                    cbz(0, sub == 1 ? 0 : 1, 1, back ? (int)(back - tr_cc) : direct ? (int)dd : 0);
                }
            } else if (sub == 2) {
                i64 dd = direct ? (direct - tr_cc) : 0;
                if (direct && (dd < -(1 << 18) || dd >= (1 << 18)))
                    direct = NULL;
                if (try_add_peel_fix(tr_cc, in->target, 0)) {
                    cbz(1, sf, 1, 0);
                } else {
                    if (!back && !direct) {
                        if (fwd >= 0)
                            add_fwd(tr_cc, fwd, 0);
                        else
                            add_pending(tr_cc, in->target, SVC_JCC, 0);
                    }
                    cbz(1, sf, 1, back ? (int)(back - tr_cc) : direct ? (int)dd : 0);
                }
            } else {
                u32 *over = tr_cc;
                b_cond(sub == 3 ? 1 : 0, 0); // loope leaves when ZF is clear, loopne when it is set
                i64 dd = direct ? (direct - tr_cc) : 0;
                if (direct && (dd < -(1 << 18) || dd >= (1 << 18)))
                    direct = NULL;
                if (try_add_peel_fix(tr_cc, in->target, 0)) {
                    cbz(1, sf, 1, 0);
                } else {
                    if (!back && !direct) {
                        if (fwd >= 0)
                            add_fwd(tr_cc, fwd, 0);
                        else
                            add_pending(tr_cc, in->target, SVC_JCC, 0);
                    }
                    cbz(1, sf, 1, back ? (int)(back - tr_cc) : direct ? (int)dd : 0);
                }
                *over |= ((u32)(tr_cc - over) & 0x7ffff) << 5;
            }
            break;
        }
        case OP_JMP: {
            u32 *back = internal_target(in->target, idx);
            int fwd = back ? -1 : forward_target_idx(in->target, idx);
            if (try_add_peel_fix(tr_cc, in->target, 1)) {
                b_rel(0);
            } else if (back) {
                b_rel((int)(back - tr_cc));
            } else if (fwd >= 0) {
                add_fwd(tr_cc, fwd, 1);
                b_rel(0);
            } else {
                u32 *direct = try_direct_link_target(cur_key, cur_entry_rip, cur_page, in->target, cur_single);
                i64 dd = direct ? (direct - tr_cc) : 0;
                if (direct && dd >= -(1 << 25) && dd < (1 << 25)) {
                    b_rel((int)dd);
                } else {
                    // Inline direct-link stub avoids b stub -> b target double-jump once linked.
                    u32 *svc_site = tr_cc;
                    svc(SVC_DIRECT);
                    tr_aot_note_cc_branch(svc_site, AOT_CC_DIRECT, tr_cc);
                    stub_lit(in->target);
                }
            }
            break;
        }
        case OP_CALL: {
            // Guest push first (it can fault), shadow pair next, then a real bl so that the matching ret is predicted.
            tr_emit_movimm_gva(S0, in->next, tr_compat);
            if (tr_compat)
                E(0xB8000C00u | ((u32)-4 & 0x1ff) << 12 | 4 << 5 | S0);
            else
                E(0xF8000C00u | ((u32)-8 & 0x1ff) << 12 | 4 << 5 | S0);
            adr_words(S1, 3);
            E(0xA9800000u | ((u32)-2 & 0x7f) << 15 | S1 << 10 | RS << 5 | S0); // stp x16, x17, [x26, #-16]!
            u32 *direct = try_direct_link_target(cur_key, cur_entry_rip, cur_page, in->target, cur_single);
            i64 dd = direct ? (direct - tr_cc) : 0;
            if (direct && dd >= -(1 << 25) && dd < (1 << 25)) {
                bl_rel((int)dd);
            } else {
                add_pending(tr_cc, in->target, SVC_CALL, 1);
                bl_rel(0);
            }
            break;
        }
        case OP_CALLI: {
            if (in->rm_reg) {
                if (in->sz < 4)
                    ubfx(0, S0, in->rm, 0, in->sz * 8);
                else
                    mov_reg(!tr_compat, S0, in->rm);
            } else {
                ldst(1, in->sz, S0, addr_prepare(in, in->sz));
            }
            tr_emit_movimm_gva(S1, in->next, tr_compat);
            if (tr_compat)
                E(0xB8000C00u | ((u32)-4 & 0x1ff) << 12 | 4 << 5 | S1);
            else
                E(0xF8000C00u | ((u32)-8 & 0x1ff) << 12 | 4 << 5 | S1);
            // Default: 1-way monomorphic inline PIC for RIP-relative (64-bit) / disp32 (32-bit) IAT/fnptr calls;
            // in 32-bit legacy32 (or when LC_HVDBT_POLY_PIC=1), capacity-gated 2-way PIC covers call reg / call [reg+off].
            if (tr_opt_inline_pic && !cur_single && use_native_l1(tr_cpl, tr_compat) && pic_site_count < MAX_PIC_SITES) {
                bool t2_ic_site = t2_is_cur_ic_site(in->rip);
                bool mono_iat = tr_compat
                                    ? (!in->rm_reg && !in->riprel && in->no_base && in->no_index && !in->addr16 && in->seg == 0)
                                    : (!in->rm_reg && in->riprel);
                bool poly_call = tr_compat
                                     ? (in->rm_reg || (!in->riprel && !in->no_base && in->no_index))
                                     : (in->rm_reg || (!in->riprel && in->no_index));
                if (t2_ic_site || mono_iat) {
                    if (pic_has_capacity(cur_part)) {
                        emit_pic_check(true, 1U, in->rip, t2_ic_site);
                        break;
                    }
                } else if ((tr_opt_poly_pic || tr_compat) && poly_call) {
                    u8 ways = pic_poly_ways(cur_part, true);
                    if (ways > 0) {
                        emit_pic_check(true, ways, 0ULL, false);
                        break;
                    }
                }
            }
            if (use_native_l1(tr_cpl, tr_compat)) {
                tr_ad_page = ~0ULL;
                adr_words(AD, 4);
                E(0xA9800000u | ((u32)-2 & 0x7f) << 15 | AD << 10 | RS << 5 | S1);
                tr_aot_note_stub(tr_cc, AOT_STUB_LOOKUP_L1_FAST, true);
                bl_rel((int)((i64)(STUB(PRIV_VA + OFF_STUBS + STUB_OFF_LOOKUP_L1_FAST) - tr_cc_va(tr_cc)) / 4));
                blr(S2);
                break;
            }
            u32 *ret_pc = tr_cc;
            adr_words(AD, 0);
            E(0xA9800000u | ((u32)-2 & 0x7f) << 15 | AD << 10 | RS << 5 | S1);
            emit_inline_hash_probe();
            blr(S2);
            *ret_pc |= (u32)(tr_cc - ret_pc) << 5;
            break;
        }
        case OP_JMPI: {
            if (in->rm_reg) {
                if (in->sz < 4)
                    ubfx(0, S0, in->rm, 0, in->sz * 8);
                else
                    mov_reg(!tr_compat, S0, in->rm);
            } else {
                ldst(1, in->sz, S0, addr_prepare(in, in->sz));
            }
            bool t2_ic_site = t2_is_cur_ic_site(in->rip);
            bool mono_iat = tr_compat
                                ? (!in->rm_reg && !in->riprel && in->no_base && in->no_index && !in->addr16 && in->seg == 0)
                                : (!in->rm_reg && in->riprel);
            bool poly_vtable = tr_compat
                                   ? (!in->rm_reg && !in->riprel && !in->no_base && in->no_index)
                                   : (!in->rm_reg && !in->riprel && in->no_index);
            emit_indirect_tail(mono_iat, poly_vtable, in->rip, t2_ic_site);
            break;
        }
        case OP_RET: {
            // shortcut: post-index leaves esp past 4 GB for a stack at the very top of memory. No XNU process has one, as the commpage sits there
            if (tr_compat)
                E(0xB8400400u | 4 << 12 | 4 << 5 | S0); // ldr w16, [x4], #4
            else
                E(0xF8400400u | 8 << 12 | 4 << 5 | S0); // ldr x16, [x4], #8
            if (in->imm) {
                if (in->imm < 4096)
                    add_imm(!tr_compat, 0, 0, 4, 4, (u32)in->imm);
                else {
                    movimm(S1, (u64)in->imm);
                    add_reg(!tr_compat, 0, 0, 4, 4, S1, 0);
                }
            }
            bool use_l1_ret = use_native_l1(tr_cpl, tr_compat);
            u64 ret_miss_va = use_l1_ret
                                  ? STUB(PRIV_VA + OFF_STUBS + STUB_OFF_RET_MISS_L1)
                                  : STUB(tr_stub_ret_miss);
            AotStubId ret_sid = use_l1_ret ? AOT_STUB_RET_MISS_L1 : AOT_STUB_RET_MISS;
            if (cfg.no_return_prediction) { // the guest's value decides, by lookup
                tr_aot_note_stub(tr_cc, ret_sid, false);
                b_rel((int)((i64)(ret_miss_va - tr_cc_va(tr_cc)) / 4));
                break;
            }
            E(0xA8C00000u | 2 << 15 | LR << 10 | RS << 5 | S1); // ldp x17, x30, [x26], #16
            logic_reg(1, 2, 0, S1, S1, S0);
            cbz(1, 1, S1, 2);
            ret_reg(LR);
            tr_aot_note_stub(tr_cc, ret_sid, false);
            b_rel((int)((i64)(ret_miss_va - tr_cc_va(tr_cc)) / 4));
            break;
        }
        default:
            break;
    }
    (void)live_after;
}

static void tr_x87_jcc_cb(void *vctx, const Insn *in, int idx, int arm_cc, int test_reg, int test_nz) {
    (void)vctx;
    if (arm_cc < 0 && test_reg < 0) {
        emit_control(in, idx, 0);
        return;
    }
    u32 *back = internal_target(in->target, idx);
    int fwd = back ? -1 : forward_target_idx(in->target, idx);
    u32 *direct = (back || fwd >= 0) ? NULL : try_direct_link_target(cur_key, cur_entry_rip, cur_page, in->target, cur_single);
    i64 dd = direct ? (direct - tr_cc) : 0;
    if (direct && (dd < -(1 << 18) || dd >= (1 << 18)))
        direct = NULL;
    if (try_add_peel_fix(tr_cc, in->target, 0)) {
        if (arm_cc >= 0) b_cond(arm_cc, 0);
        else cbz(test_nz, 0, test_reg, 0);
    } else if (back) {
        if (arm_cc >= 0) b_cond(arm_cc, (int)(back - tr_cc));
        else cbz(test_nz, 0, test_reg, (int)(back - tr_cc));
    } else if (fwd >= 0) {
        add_fwd(tr_cc, fwd, 0);
        if (arm_cc >= 0) b_cond(arm_cc, 0);
        else cbz(test_nz, 0, test_reg, 0);
    } else if (direct) {
        if (arm_cc >= 0) b_cond(arm_cc, (int)dd);
        else cbz(test_nz, 0, test_reg, (int)dd);
    } else {
        add_pending(tr_cc, in->target, SVC_JCC, 0);
        if (arm_cc >= 0) b_cond(arm_cc, 0);
        else cbz(test_nz, 0, test_reg, 0);
    }
}

static void tr_x87_call_cb(void *vctx, const Insn *in, int idx) {
    (void)vctx;
    emit_control(in, idx, 0);
}

u32 *tr_internal_target(u64 target, int upto) { return internal_target(target, upto); }
bool tr_can_add_pending(void) { return pend_count < MAX_PENDING; }
void tr_add_pending(u32 *site, u64 target, int kind, int form) { add_pending(site, target, kind, form); }

static bool tr_match_fstp_cvttsd2si(const Insn *in, const Insn *next) {
    if (in->op != OP_X87 || in->rm_reg || in->sub != 5 || ((in->opc >> 3) & 7) != 3)
        return false;
    // Reject RIP-relative forms: equal displacements resolve to different addresses at adjacent RIPs.
    if (in->riprel || next->riprel)
        return false;
    return next->op == OP_SSE && next->sub == 0 && next->pfx == 0xF2 && next->opc == 0x2C &&
           !next->rm_reg && next->sz == 4 &&
           next->seg == in->seg && next->addr16 == in->addr16 && next->addr32 == in->addr32 &&
           next->riprel == in->riprel && next->no_base == in->no_base && next->no_index == in->no_index &&
           (in->no_base || next->base == in->base) &&
           (in->no_index || (next->index == in->index && next->scale == in->scale)) &&
           next->disp == in->disp;
}

// Recognize the MSVC helper before liveness and resident-span planning. A
// cross-page match is committed only in the serialized translator, where
// both the guest mapping and the code-frame watch can be registered together.
static bool mark_ftol2_calls(Insn *list, int count, int key, u64 rip, u64 frame0,
                             u64 *frame1, u64 *page1, bool preparing, u64 *unprotected) {
    if (!tr_compat || !tr_x87_resident || tr_x87_mode < X87_MODE_BALANCED ||
        tr_no_x87_fold || tr_is_fp_trap() || (key & KEY_DOMAIN) || cfg.all_flags_live ||
        cfg.profile_compile_inputs || frame_allows_hot_smc(frame0, tr_cpl, tr_compat))
        return true;

    const u64 page = rip & ~0xfffULL;
    for (int k = 0; k < count; ++k) {
        Insn *in = &list[k];
        if (in->op != OP_CALL || in->sub != 0)
            continue;
        u64 t = in->target, pg = t & ~0xfffULL, gpa;
        // PcMap offsets are signed 16-bit distances from the block entry.
        if ((t & 4095) > 4096 - 28 || t + 32768 < rip || t + 27 > rip + 32767 ||
            !fetch_walk(t, &gpa) || !is_ram(gpa))
            continue;
        u64 fr = gpa & ~0xfffULL;
        if (pg == page ? fr != frame0 :
            (fr == frame0 || page_slot(pg) == page_slot(page) ||
             (*frame1 != ~0ULL && (*frame1 != fr || *page1 != pg)) ||
             frame_allows_hot_smc(fr, tr_cpl, tr_compat)))
            continue;

        const u8 *b = ram_at(gpa);
        if (b[0] != 0x83 || b[1] != 0x3d || b[6] != 0 || b[7] != 0x74 ||
            memcmp(b + 9, "\x55\x8b\xec\x83\xec\x08\x83\xe4\xf8\xdd\x1c\x24\xf2\x0f\x2c\x04\x24\xc9\xc3", 19))
            continue;
        if (pg != page) {
            if (preparing)
                return false;
            u64 frame;
            if (frame_unprotected(t, &frame)) {
                *unprotected = frame + 1;
                return false;
            }
            *frame1 = fr;
            *page1 = pg;
        } else {
            // Include helper bytes in dead-block comparisons and AOT snapshots.
            if (t < fetch_lo) fetch_lo = t;
            if (t + 28 > fetch_hi) fetch_hi = t + 28;
        }
        u32 flag_va;
        memcpy(&flag_va, b + 2, sizeof flag_va);
        in->imm = flag_va;
        in->sub = CALL_SUB_FTOL2_SSE;
    }
    return true;
}

// Keep intermediate AES state private only on uninterrupted paths. Memory
// chains branch to a copy of the original instructions for precise faults.
static int try_aes_span(const Insn *list, int i, int hi, const bool *target,
                        int t2_head, u32 **done, int *end) {
    const Insn *in = &list[i];
    if (in->op != OP_SSE || tr_is_fp_trap() || tr_sha1_rev_mask ||
        (in->sub != 3 && in->opc != 0x57 && in->opc != 0xef))
        return 0;
    int limit = i + 1;
    while (limit <= hi && !target[limit] && limit != t2_head &&
           list[limit].op == OP_SSE && list[limit - 1].next == list[limit].rip)
        ++limit;
    if (limit == i + 1)
        return 0;

    ext_ymm_cache_flush_and_drop();
    sse_mmx_cache_reset();
    tr_sha256_cache_invalidate();
    int n = emit_aes_chain(list, i, limit, done);
    if (n > 0) {
        tr_alignment_forget();
        tr_ad_cache_forget();
        if (*done) {
            *end = i + n;
            return 0; // emit the cold path normally with individual PcMap entries
        }
    }
    return n;
}

static bool stack_slot(const Insn *in) {
    return !in->rm_reg && !in->no_base && (in->base == 4 || in->base == 5) &&
           in->no_index && !in->seg && !in->riprel && !in->addr16 &&
           (!in->addr32 || tr_compat) && !in->lock && (in->sz == 4 || in->sz == 8);
}

// Forward only from a dominating store in this straight-line run. Never
// infer store width/direction from the scalar operand size of a SIMD op.
// Whitelist loads and disjoint immediate bit updates. A register bit index
// can move the address to an arbitrary neighbouring word.
static bool forward_stack_load(const Insn *list, int lo, int i, const bool *target) {
    const Insn *load = &list[i];
    if (load->op != OP_MOV || !load->to_reg || load->has_imm || !stack_slot(load) ||
        tr_cpl != 3 || ctx_ptr->vcpu_count > 1)
        return false;
    for (int j = i - 1; j >= lo && j >= i - 8; --j) {
        const Insn *p = &list[j];
        if (target[j + 1] || p->next != list[j + 1].rip)
            return false;
        if (p->op == OP_NOP ||
            (p->op == OP_SSE && p->sub == 0 && (p->opc == 0x10 || p->opc == 0x28)) ||
            (p->op == OP_EXT && !p->vsib && p->ext.op_cnt == 2 &&
             p->ext.op_type[0] == EXT_OP_VEC && p->ext.op_type[1] == EXT_OP_MEM))
            continue;
        if (!stack_slot(p) || p->base != load->base ||
            (p->op != OP_MOV && !(p->op == OP_BT && p->has_imm)) || p->to_reg)
            return false;
        if (p->op == OP_MOV && !p->has_imm && p->sz == load->sz && p->disp == load->disp) {
            mov_reg(load->sz == 8, load->reg, p->reg);
            return true;
        }
        if (p->disp < load->disp + load->sz && load->disp < p->disp + p->sz)
            return false;
    }
    return false;
}

// Patch helper: resolves a forward reference.
static void fix(u32 *site, int form, u32 *to) {
    i64 d = to - site;
    if (form == 0)
        *site = (*site & ~(0x7ffffu << 5)) | ((u32)d & 0x7ffff) << 5;
    else if (form == 2)
        *site = (*site & ~(0x3fffu << 5)) | ((u32)d & 0x3fff) << 5;
    else
        *site = (*site & 0xFC000000u) | ((u32)d & 0x3ffffff);
}

static bool p0_slot_full(u32 s) {
    u32 *base = cc_base + engine_p0_slot_word_base(s);
    // Reserve 2 MiB (~43k lookup tails) per slot so cross-slot tr_lookup_tail never starves.
    return (u8 *)p0_cc_cursor[s] - (u8 *)base > (long)(P0_SLOT_BYTES - (2ULL << 20)) ||
           p0_block_count[s] >= P0_BLOCKS_PER_SLOT - 32 ||
           p0_pcmap_used[s] + MAX_INSNS + 1024 >= (s + 1U) * P0_PCMAP_PER_SLOT;
}

// Chronological 4-slot ring (0 -> 1 -> 2 -> 3 -> 0): older slots can permanently direct-link into newer slots;
// newer slots linking into older slots use fast inline L1 lookup tails (tr_lookup_tail).
static inline u32 p0_next_ring_slot(u32 cur) {
    return (cur + 1U) & (P0_SLOTS - 1U);
}

static bool p0_try_advance_empty_slot(void) {
    if (!p0_ring_enabled || !p0_slot_full(p0_cur_slot))
        return true;
    u32 next = p0_next_ring_slot(p0_cur_slot);
    if (p0_block_count[next] == 0) {
        p0_cur_slot = next;
        p0_slot_gen[next] = ++p0_gen_seq;
        __atomic_store_n(&ctx_ptr->p0_slot_gen[next], p0_slot_gen[next], __ATOMIC_RELEASE);
        p0_ring_need_evict = false;
        return true;
    }
    p0_ring_need_evict = true;
    return false;
}

static bool part_full(int part) {
    if (part == 0 && p0_ring_enabled) {
        if (!p0_slot_full(p0_cur_slot))
            return false;
        u32 next = p0_next_ring_slot(p0_cur_slot);
        if (p0_block_count[next] == 0)
            return false; // can advance to empty ring slot inline without parking
        p0_ring_need_evict = true;
        return true;
    }
    u32 *start = cc_base + part * CC_PART2_WORD;
    u32 first_map = part ? (OFF_PCMAP2 - OFF_PCMAP) / sizeof(PcMap) : 0;
    u64 lim = part == 1 && cc_limit >= CC_SIZE ? CC_SIZE - (4ULL << 20) : cc_limit;
    return (u8 *)cc_cursor[part] - (u8 *)start > (long)(lim - 0x80000) ||
           hblock_count[part] >= PART_BLOCKS_MAX(part) - 32 ||
           pc_map_used[part] + MAX_INSNS + 1024 >= first_map + PCMAP_ENTRIES;
}

bool tr_needs_flush(void) { return part_full(0) || part_full(1); }

static void flush_everything(void) {
    tr_flush_all();
}

// ---- Reusing dead blocks ----
// Blocks often die with nothing wrong with them: a view reused, a mapping rewritten. A block is a function of its x86 address, the bytes translating it read,
// its CPL and code size, and settings fixed for the run. So if those match it can come back, under the protection a new translation would read them under.
#define DEAD_SLOTS (1u << 20)
#define READ_COPY_BYTES (512u << 20) // virtual: touched as used. Past it, blocks just aren't reusable until the next reset
#define WORD_NOP 0xD503201Fu
#define WORD_DEAD (0xD4000001u | SVC_DEAD << 5)
static u32 *dead_slots; // by key and rip: a block index + 1, the last to die there. A lost entry only means translating again
static u8 *read_copies;
static u32 read_copied[2] = {1, READ_COPY_BYTES / 2};

static inline u32 dead_slot(u32 key, u64 rip) { return (u32)((rip * 0x9E3779B97F4A7C15ULL + key) >> 40) & (DEAD_SLOTS - 1); }

static void flush_dead_slots(bool everything) {
    if (!cfg.retain_shared_dead) {
        memset(dead_slots, 0, DEAD_SLOTS * sizeof(u32));
        return;
    }
    // Values are encoded block index + 1. A private reset preserves P0's code,
    // HostBlocks and saved bytes; P1 indices will be recycled. Keep only existing
    // allocated P0 hints, without repopulating candidates lost to a collision.
    // Reuse still applies every original key/frame/byte/permission/entry guard.
    u32 shared_count = hblock_count[0];
    for (u32 slot = 0; slot < DEAD_SLOTS; slot++) {
        u32 hint = dead_slots[slot];
        if (!hint)
            continue;
        if (!everything && hint <= shared_count && hint <= BLOCKS_MAX) {
            stats.shared_dead_retained_hints++;
        } else {
            dead_slots[slot] = 0;
            stats.shared_dead_cleared_hints++;
        }
    }
}

static void remember_reads(HostBlock *hb, u64 rip) {
    u64 page_end = (rip & ~0xfffULL) + 4096, lo = fetch_lo, hi = fetch_hi < page_end ? fetch_hi : page_end;
    u32 end = cur_part ? READ_COPY_BYTES : READ_COPY_BYTES / 2;
    if (cfg.no_reuse || hb->frame[1] != ~0ULL || hb->frame[2] != ~0ULL ||
        hb->frame[0] >= cfg.ram_size || read_copied[cur_part] + (hi - lo) > end)
        return;
    memcpy(read_copies + read_copied[cur_part], ram_at(hb->frame[0] + (lo & 0xfff)), hi - lo);
    hb->read_copy = read_copied[cur_part];
    hb->read_off = (u16)(lo & 0xfff);
    hb->read_bytes = (u16)(hi - lo);
    read_copied[cur_part] += (u32)(hi - lo);
}

static inline bool reuse_rejected(u32 reason) {
    if (cfg.profile_invalidations)
        stats.reuse_reject[reason]++;
    return false;
}

// The T1 read copy remains valid for T1 reuse, but cannot bound a callee
// selected later by Tier-2 from a monomorphic indirect call.
static inline bool smc_has_exact_range(const HostBlock *hb) {
    return !hb->t2_dynamic_ic && hb->frame[1] == ~0ULL && hb->frame[2] == ~0ULL && hb->read_bytes > 0;
}

static inline void smc_max_note_block(const HostBlock *hb, int f) {
    if (!cfg.priv || hb->frame[f] == ~0ULL || hb->frame[f] >= cfg.ram_size)
        return;
    u32 fr = (u32)(hb->frame[f] >> 12);
    u32 end = (f == 0 && smc_has_exact_range(hb))
                  ? ((u32)hb->read_off + (u32)hb->read_bytes)
                  : 4096U;
    u8 chunk = end >= 4080U ? 255U : (u8)((end + 15U) >> 4);
    u8 *mc = &cfg.priv[OFF_SMC_MAX + fr];
    u8 old = __atomic_load_n(mc, __ATOMIC_RELAXED);
    while (chunk > old && !__atomic_compare_exchange_n(mc, &old, chunk, true,
                                                       __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
        // Never lower a concurrent T2 watch's upper bound.
    }
}

static bool reuse_dead_block(u32 key, int cpl, u64 rip, TrResult *res) {
    if (__builtin_expect(dse_compat_match_hook(rip, NULL) || vm3d_hwvsync_page_has_hook(rip), 0))
        return reuse_rejected(TR_REUSE_DISABLED);
    if (cfg.profile_invalidations)
        stats.reuse_attempts++;
    u32 it = cfg.no_reuse ? 0 : dead_slots[dead_slot(key, rip)];
    if (!it)
        return reuse_rejected(cfg.no_reuse ? TR_REUSE_DISABLED : TR_REUSE_NO_SLOT);
    HostBlock *hb = &hblocks[it - 1];
    u64 gpa;
    // Keep the original short-circuit order, especially the permission walk, byte comparison and entry CAS.
    if (!hb->dead) return reuse_rejected(TR_REUSE_NOT_DEAD);
    if (hb->rip != rip) return reuse_rejected(TR_REUSE_RIP);
    if (hb->view != key) return reuse_rejected(TR_REUSE_KEY);
    if (!hb->read_bytes) return reuse_rejected(TR_REUSE_NO_READ_COPY);
    if (hb->cpl != cpl) return reuse_rejected(TR_REUSE_CPL);
    if (hb->compat != tr_compat || hb->avx != ((walk_paging_flags & TR_WALK_AVX) != 0))
        return reuse_rejected(TR_REUSE_COMPAT);
    if (!fetch_walk(rip, &gpa)) return reuse_rejected(TR_REUSE_FETCH);
    u64 new_frame = gpa & ~0xfffULL;
    if (IS_KEY_PFN_USER(key) && (new_frame != ((u64)(key & 0x00ffffffu) << 12) || new_frame != hb->frame[0]))
        return reuse_rejected(TR_REUSE_FRAME);
    if (new_frame != hb->frame[0] && (new_frame >= cfg.ram_size || hb->frame[1] != ~0ULL ||
        hb->frame[2] != ~0ULL || hb->t2_has_loop || hb->hot_smc || frame_allows_hot_smc(new_frame, cpl, tr_compat)))
        return reuse_rejected(TR_REUSE_FRAME);
    bool want_hot = false;
    for (int fi = 0; fi < HB_MAX_FRAMES; fi++) {
        if (hb->frame[fi] != ~0ULL && frame_allows_hot_smc(hb->frame[fi], cpl, tr_compat))
            want_hot = true;
    }
    if (hb->hot_smc != want_hot)
        return reuse_rejected(TR_REUSE_FRAME);
    if (hb->t2_has_loop && hb->t2_patch_word != hb->entry_word)
        return reuse_rejected(TR_REUSE_SMP_ENTRY);
    if (ctx_ptr->vcpu_count > 1 && hb->first_word != WORD_NOP) // only a nop can come back under a peer running it
        return reuse_rejected(TR_REUSE_SMP_ENTRY);
    if (memcmp(ram_at(new_frame + hb->read_off), read_copies + hb->read_copy, hb->read_bytes))
        return reuse_rejected(TR_REUSE_BYTES);
    u32 *entry = cc_base + hb->entry_word, dead = WORD_DEAD;
    if (!__atomic_compare_exchange_n(entry, &dead, hb->first_word, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return reuse_rejected(TR_REUSE_ENTRY_CAS); // something that ran into it has since been sent on to a newer block, for good
    hb->t2_entry_word = 0;
    hb->t2_meta_idx = 0;
    sys_icache_invalidate(entry, 4);
    if (entry[1] == 0x10000050u) {
        entry[3] = WORD_NOP;
        sys_icache_invalidate(entry + 3, 4);
    }
    code_published();
    hb->dead = false;
    u32 idx = it - 1;
    if (new_frame != hb->frame[0]) {
        // Detach a dead view entry before changing its frame identity.
        if (hb->on_frame) {
            u32 *link = &frame_head[hb->frame[0] >> 12];
            while (*link && *link != it) {
                HostBlock *other = &hblocks[*link - 1];
                int f = 0;
                while (f < HB_MAX_FRAMES && other->frame[f] != hb->frame[0]) f++;
                if (f == HB_MAX_FRAMES) break;
                link = &other->next_on_frame[f];
            }
            if (*link == it) *link = hb->next_on_frame[0];
            hb->on_frame = false;
        }
        hb->frame[0] = new_frame;
    }
    if (!hb->on_frame) {
        u32 *head = &frame_head[hb->frame[0] >> 12];
        hb->next_on_frame[0] = *head;
        *head = idx + 1;
        hb->on_frame = true;
    }
    smc_max_note_block(hb, 0);
    if (!hb->on_page) {
        u32 *head = &page_head[page_slot(rip)];
        hb->next_on_page[0] = *head;
        *head = idx + 1;
        hb->on_page = true;
    }
    if (!(key & KEY_DOMAIN) && !hb->on_view) {
        hb->next_in_view = view_head[key];
        view_head[key] = idx + 1;
        hb->on_view = true;
    }
    map_insert((int)key, rip, idx + 1);
    res->arm = tr_cc_va(entry);
    res->frames[0] = hb->frame[0];
    res->key = (int)key;
    stats.reused++;
    return true;
}

// A block joins the chains that find it to kill it (supporting up to HB_MAX_FRAMES = 3 distinct pages/frames).
static void link_block(u32 idx) {
    HostBlock *hb = &hblocks[idx];
    for (int f = 0; f < HB_MAX_FRAMES; f++) {
        hb->next_on_frame[f] = 0;
        if (hb->frame[f] == ~0ULL || hb->frame[f] >= cfg.ram_size)
            continue;
        bool dup = false;
        for (int p = 0; p < f; p++) {
            if (hb->frame[p] == hb->frame[f]) { dup = true; break; }
        }
        if (dup)
            continue;
        u32 fr = (u32)(hb->frame[f] >> 12);
        u32 *head = &frame_head[fr];
        hb->next_on_frame[f] = *head;
        *head = idx + 1;
        smc_max_note_block(hb, f);
    }
    u32 seen_slots[HB_MAX_FRAMES];
    int nseen = 0;
    for (int p = 0; p < HB_MAX_FRAMES; p++) {
        hb->next_on_page[p] = 0;
        u64 pva = (p == 0) ? (hb->rip & ~0xfffULL) : hb->extra_page[p - 1];
        if (p > 0 && (hb->frame[p] == ~0ULL || pva == ~0ULL))
            continue;
        u32 sl = page_slot(pva);
        bool dup = false;
        for (int q = 0; q < nseen; q++) {
            if (seen_slots[q] == sl) { dup = true; break; }
        }
        if (dup)
            continue;
        seen_slots[nseen++] = sl;
        u32 *head = &page_head[sl];
        hb->next_on_page[p] = *head;
        *head = idx + 1;
    }
    if (!(hb->view & KEY_DOMAIN)) {
        hb->next_in_view = view_head[hb->view];
        view_head[hb->view] = idx + 1;
    }
    hb->on_frame = hb->on_page = hb->on_view = true;
}

void tr_set_lock_hooks(void (*unlock)(void *), void (*relock)(void *), void *ctx) {
    (void)unlock;
    (void)relock;
    (void)ctx;
}

static bool is_monitor_or_stop_op(u8 op) {
    switch (op) {
        case OP_BAD: case OP_UD:
        case OP_SERIALIZE: case OP_RDRAND: case OP_RDPID:
        case OP_SYSCALL: case OP_SYSRET: case OP_IRET: case OP_INT: case OP_INT3:
        case OP_HLT: case OP_CPUID: case OP_RDTSC: case OP_RDTSCP:
        case OP_RDMSR: case OP_WRMSR: case OP_CLI: case OP_STI:
        case OP_MOV_CR: case OP_MOV_DR: case OP_INVLPG: case OP_INVPCID:
        case OP_WBINVD: case OP_CLTS: case OP_LGDT: case OP_LTR: case OP_LAR: case OP_XSETBV:
        case OP_MOV_SEG: case OP_IN: case OP_OUT: case OP_SWAPGS:
        case OP_SYSENTER: case OP_SYSEXIT: case OP_FAR:
        case OP_FXSAVE: case OP_FXRSTOR:
            return true;
        default:
            return false;
    }
}

static inline bool is_uncond_term_op(u8 op) {
    return op == OP_JMP || op == OP_JMPI || op == OP_RET || op == OP_BAD || op == OP_UD || op == OP_IRET;
}

static int idx_of_rip(const Insn *list, int count, u64 target) {
    int lo = 0, hi = count;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (list[mid].rip < target)
            lo = mid + 1;
        else
            hi = mid;
    }
    return (lo < count && list[lo].rip == target) ? lo : -1;
}

static int linear_find_rip(const Insn *list, int count, u64 target) {
    for (int i = 0; i < count; i++)
        if (list[i].rip == target)
            return i;
    return -1;
}

static bool overlaps_any(const Insn *list, int count, u64 start_rip, u64 end_rip) {
    for (int i = 0; i < count; i++)
        if (!(end_rip <= list[i].rip || start_rip >= list[i].next))
            return true;
    return false;
}

static int est_insn_words(const Insn *in) {
    if (in->op == OP_EXT) return 24;
    if (in->op == OP_SSE || in->op == OP_X87 || in->op == OP_STRING) return 16;
    return 4;
}

// Quick Tier-2 loop feasibility filter used before prematurely splitting a Tier-1 block on backward JCC.
static inline bool t2_call_inline_candidate(const Insn *in, u64 head_rip, u64 page, bool allow_cross_page) {
    if (!t2_inline_enabled() || in->op != OP_CALL || in->target == head_rip)
        return false;
    u64 cpage = in->target & ~0xfffULL;
    if (cpage == page)
        return true;
    if (!allow_cross_page || !t2_multipage_enabled())
        return false;
    u64 diff = in->target > head_rip ? (in->target - head_rip) : (head_rip - in->target);
    return diff <= 60000ULL;
}

static bool t2_backedge_worth_break(const Insn *list, int count, u64 target_rip, bool allow_prev_page) {
    if (tr_precise_flags || count < 2)
        return false;
    int head_i = -1;
    for (int i = 0; i < count; i++) {
        if (list[i].rip == target_rip) {
            head_i = i;
            break;
        }
    }
    if (head_i < 0)
        return false;
    int body_cnt = count - head_i;
    if (body_cnt < 2 || body_cnt > t2_max_body_insns())
        return false;
    u64 page = target_rip & ~0xfffULL;
    if (!t2_multipage_enabled() && list[count - 1].next > page + 4096ULL)
        return false;
    if ((list[count - 1].next - list[head_i].rip) > (t2_multipage_enabled() ? 12288ULL : 4096ULL))
        return false;
    if (!t2_multipage_enabled() && list[count - 1].next > page + 4096ULL)
        allow_prev_page = false;
    int inner_h[T2_MAX_INNER_LOOPS], inner_t[T2_MAX_INNER_LOOPS];
    int inner_cnt = 0;
    int ic_cnt = 0;
    int jcc_cnt = 0;
    int ext_cnt = 0;
    int sse_cnt = 0;
    int inline_cnt = 0;
    bool has_x87 = false;
    for (int k = head_i; k < count; k++) {
        const Insn *in = &list[k];
        if (is_monitor_or_stop_op(in->op) || in->lock)
            return false;
        if (in->op == OP_POPF || in->op == OP_IRET || in->op == OP_RET || in->op == OP_JMPI)
            return false;
        if (in->op == OP_CALLI) {
            if (!t2_ic_enabled() || ic_cnt >= (int)T2_MAX_IC_SITES)
                return false;
            ic_cnt++;
            continue;
        }
        if (in->op == OP_X87) {
            has_x87 = true;
            if ((!tr_x87_resident && !t2_x87_res_enabled()) || tr_no_x87_fold || !tr_x87_insn_info(in, NULL, NULL, NULL, NULL, NULL))
                return false;
        }
        if (in->op == OP_EXT)
            ext_cnt++;
        else if (in->op == OP_SSE)
            sse_cnt++;
        if (in->op == OP_CALL) {
            if (!t2_call_inline_candidate(in, target_rip, page, allow_prev_page))
                return false;
            inline_cnt++;
        }
        if (k < count - 1 && (in->op == OP_JCC || in->op == OP_JRCXZ))
            jcc_cnt++;
        if (k < count - 1 && (in->op == OP_JCC || in->op == OP_JRCXZ || in->op == OP_JMP) &&
            in->target >= target_rip && in->target < in->rip) {
            if (in->target == target_rip || inner_cnt >= T2_MAX_INNER_LOOPS)
                return false;
            int ih = -1;
            for (int j = head_i + 1; j < k; j++) {
                if (list[j].rip == in->target) {
                    ih = j;
                    break;
                }
            }
            if (ih <= head_i || (k - ih + 1) > T2_MAX_INNER_LEN)
                return false;
            if (inner_cnt > 0 && ih <= inner_t[inner_cnt - 1])
                return false;
            inner_h[inner_cnt] = ih;
            inner_t[inner_cnt] = k;
            inner_cnt++;
        }
    }
    if (inner_cnt > 0) {
        if (has_x87)
            return false;
        for (int m = 0; m < inner_cnt; m++) {
            for (int k = inner_h[m]; k <= inner_t[m]; k++) {
                if (list[k].op == OP_CALL || list[k].op == OP_CALLI || list[k].op == OP_JMPI)
                    return false;
            }
            u64 in_lo = list[inner_h[m]].rip, in_hi = list[inner_t[m]].rip;
            for (int k = head_i; k < count; k++) {
                if (k >= inner_h[m] && k <= inner_t[m])
                    continue;
                const Insn *in = &list[k];
                if ((in->op == OP_JCC || in->op == OP_JRCXZ || in->op == OP_JMP) &&
                    in->target > in_lo && in->target <= in_hi)
                    return false;
            }
        }
    }
    if (!has_x87 && ext_cnt == 0 && sse_cnt == 0 && inline_cnt == 0 && ic_cnt == 0 &&
        (body_cnt > 48 || jcc_cnt > 6))
        return false;
    return true;
}

static bool t2_inner_lookahead_worth(const Insn *list, int count, u64 target_rip) {
    if (tr_precise_flags || count < 3)
        return false;
    int ih = -1;
    for (int i = 1; i < count - 1; i++) {
        if (list[i].rip == target_rip) {
            ih = i;
            break;
        }
    }
    if (ih <= 0 || (count - ih) > T2_MAX_INNER_LEN)
        return false;
    for (int k = ih; k < count; k++) {
        const Insn *in = &list[k];
        if (in->op == OP_X87 || in->op == OP_CALL || in->op == OP_CALLI ||
            in->op == OP_JMPI || in->op == OP_RET || tr_t2_op_hard_forbidden(in))
            return false;
    }
    return true;
}

static void expand_forward_dag(Insn *list, int *count_p, int key, u64 entry_rip, u64 page) {
    if (!tr_compat)
        return; // Win2022 64-bit kernel Forward-DAG triggers BugCheck 0x50 (task-3129 seq=10671); preserve 100% of 32-bit compat DAG
    int count = *count_p;
    bool has_outer_backedge = false;
    for (int i = 0; i < count; i++) {
        u8 op = list[i].op;
        if ((op == OP_JCC || op == OP_JRCXZ || op == OP_JMP) &&
            list[i].target == entry_rip) {
            has_outer_backedge = true;
            break;
        }
    }
    int max_dag_blocks = tr_cpl == 0 ? 4 : MAX_DAG_BLOCKS;
    int max_dag_insns = tr_cpl == 0 ? 96 : 320;
    u64 max_dag_span = tr_cpl == 0 ? 384 : 1024;
    int max_est_words = tr_cpl == 0 ? 1200 : 2600;
    if (count <= 0 || count >= max_dag_insns)
        return;
    int est_words = 0;
    u64 max_end = entry_rip;
    for (int i = 0; i < count; i++) {
        if (is_monitor_or_stop_op(list[i].op) || list[i].op == OP_POPF)
            return;
        est_words += est_insn_words(&list[i]);
        if (list[i].next > max_end)
            max_end = list[i].next;
    }
    if (est_words >= max_est_words)
        return;

    u64 loop_end = has_outer_backedge ? list[count - 1].next : ~0ULL;
    u64 q[MAX_DAG_BLOCKS * 2];
    int qh = 0, qt = 0;
    for (int i = 0; i < count; i++) {
        u8 op = list[i].op;
        if (op != OP_JCC && op != OP_JRCXZ && op != OP_JMP)
            continue;
        u64 nt = list[i].target;
        bool queue_fall = (i == count - 1 && (op == OP_JCC || op == OP_JRCXZ) &&
                           nt > entry_rip && nt < list[i].rip && t2_enabled());
        for (int kstep = 0; kstep < (queue_fall ? 2 : 1); kstep++) {
            u64 t = kstep == 0 ? nt : list[i].next;
            if (kstep == 0 && t <= list[i].rip)
                continue;
            if (t < entry_rip || t >= entry_rip + max_dag_span || t >= loop_end)
                continue;
            if ((t & ~0xfffULL) != page || (t & 0xfffULL) > 4096 - 16)
                continue;
            if (t < max_end && linear_find_rip(list, count, t) >= 0)
                continue;
            bool dup = false;
            for (int k = 0; k < qt; k++)
                if (q[k] == t) { dup = true; break; }
            if (!dup && qt < MAX_DAG_BLOCKS * 2)
                q[qt++] = t;
        }
    }

    int blocks_added = 0;
    Insn tmp[MAX_INSNS];
    while (qh < qt && blocks_added < max_dag_blocks && count < max_dag_insns && est_words < max_est_words) {
        u64 t = q[qh++];
        if (t < max_end && linear_find_rip(list, count, t) >= 0)
            continue;
        if (!cfg.profile_compile_inputs && !tr_par_active) {
            u32 hit = map_find(key, t);
            if (hit && !hblocks[hit - 1].dead)
                continue;
        }
        int tc = 0, test_w = 0;
        u64 spc = t;
        bool ok = true;
        while (count + tc < max_dag_insns && est_words + test_w < max_est_words) {
            if (spc < max_end && linear_find_rip(list, count, spc) >= 0)
                break;
            if ((spc & ~0xfffULL) != page || (spc & 0xfffULL) > 4096 - 15) {
                ok = false;
                break;
            }
            x86_decode(spc, &tmp[tc]);
            tr_vm3d_vsync_check_insn(spc, &tmp[tc]);
            Insn *in = &tmp[tc];
            if (in->next > page + 4096 || in->next <= in->rip ||
                is_monitor_or_stop_op(in->op) || in->op == OP_POPF) {
                ok = false;
                break;
            }
            if (in->rip < max_end && overlaps_any(list, count, in->rip, in->next)) {
                ok = false;
                break;
            }
            test_w += est_insn_words(in);
            spc = in->next;
            tc++;
            bool hit_inner_backedge = (t2_enabled() && (in->op == OP_JCC || in->op == OP_JRCXZ) &&
                                       in->target >= entry_rip && in->target < in->rip);
            if (insn_is_terminator(in) || hit_inner_backedge)
                break;
        }
        if (!ok || tc == 0)
            continue;
        memcpy(&list[count], tmp, (size_t)tc * sizeof(Insn));
        int base = count;
        count += tc;
        est_words += test_w;
        blocks_added++;
        if (tmp[tc - 1].next > max_end)
            max_end = tmp[tc - 1].next;
        for (int i = base; i < count; i++) {
            u8 op = list[i].op;
            if (op != OP_JCC && op != OP_JRCXZ && op != OP_JMP)
                continue;
            u64 nt = list[i].target;
            bool queue_fall = (i == count - 1 && (op == OP_JCC || op == OP_JRCXZ) &&
                               nt > entry_rip && nt < list[i].rip && t2_enabled());
            for (int kstep = 0; kstep < (queue_fall ? 2 : 1); kstep++) {
                u64 cand = kstep == 0 ? nt : list[i].next;
                if (kstep == 0 && cand <= list[i].rip)
                    continue;
                if (cand < entry_rip || cand >= entry_rip + max_dag_span || cand >= loop_end)
                    continue;
                if ((cand & ~0xfffULL) != page || (cand & 0xfffULL) > 4096 - 16)
                    continue;
                if (cand < max_end && linear_find_rip(list, count, cand) >= 0)
                    continue;
                bool dup = false;
                for (int k = 0; k < qt; k++)
                    if (q[k] == cand) { dup = true; break; }
                if (!dup && qt < MAX_DAG_BLOCKS * 2)
                    q[qt++] = cand;
            }
        }
    }

    if (blocks_added > 0) {
        for (int i = 1; i < count; i++) {
            Insn cur = list[i];
            int j = i - 1;
            while (j >= 0 && list[j].rip > cur.rip) {
                list[j + 1] = list[j];
                j--;
            }
            list[j + 1] = cur;
        }
        *count_p = count;
    }
}

static inline bool ad_page_safe_op(u8 op) {
    switch (op) {
        case OP_SSE: case OP_EXT:
        case OP_MOV: case OP_ALU: case OP_LEA: case OP_MOVZX: case OP_MOVSX:
        case OP_INCDEC: case OP_CMOV: case OP_SETCC:
        case OP_SHIFT: case OP_SHD: case OP_NEG: case OP_NOT:
        case OP_PUSH: case OP_POP: case OP_LEAVE:
        case OP_BSWAP: case OP_CBW: case OP_CWD:
        case OP_JCC: case OP_JRCXZ: case OP_JMP:
        case OP_NOP: case OP_CLC: case OP_STC: case OP_CMC: case OP_CLD: case OP_STD:
        case OP_PREFETCH: case OP_FENCE:
        case OP_BSF: case OP_BSR: case OP_TZCNT: case OP_LZCNT: case OP_POPCNT: case OP_CRC32:
        case OP_MOVBE: case OP_XCHG: case OP_XADD: case OP_CMPXCHG:
            return true;
        default:
            return false;
    }
}

static inline int gpr_phys(int r, bool high) {
    return high ? (r - 4) : r;
}

static void update_zext(const Insn *in) {
    switch (in->op) {
        case OP_NOP: case OP_FENCE: case OP_PREFETCH: case OP_CLFLUSH:
        case OP_JCC: case OP_JMP:
        case OP_SAHF: case OP_CMC: case OP_CLC: case OP_STC: case OP_CLD: case OP_STD:
        case OP_LDMXCSR: case OP_STMXCSR:
            return;
        case OP_MOV: {
            if (!in->to_reg && !in->rm_reg)
                return;
            bool high = in->to_reg ? in->high_reg : in->high_rm;
            int d = gpr_phys(in->to_reg ? in->reg : in->rm, high);
            u16 bit = (u16)(1u << d);
            tr_zext8 &= (u16)~bit;
            tr_zext16 &= (u16)~bit;
            tr_const_gpr_mask &= (u16)~bit;
            if (in->has_imm && !high && in->sz >= 4) {
                u64 v = in->sz == 4 ? (u32)in->imm : (u64)in->imm;
                if (v <= 0xffULL) { tr_zext8 |= bit; tr_zext16 |= bit; }
                else if (v <= 0xffffULL) tr_zext16 |= bit;
                if (d >= 0 && d < 16) {
                    tr_const_gpr_val[d] = v;
                    tr_const_gpr_mask |= bit;
                }
            } else if (!in->has_imm && in->rm_reg && !high && in->sz >= 4) {
                int s = in->to_reg ? in->rm : in->reg;
                bool sh = in->to_reg ? in->high_rm : in->high_reg;
                if (!sh) {
                    if (tr_zext8 & (1u << s)) tr_zext8 |= bit;
                    if (tr_zext16 & (1u << s)) tr_zext16 |= bit;
                    if (s >= 0 && s < 16 && d >= 0 && d < 16 && (tr_const_gpr_mask & (1u << s))) {
                        tr_const_gpr_val[d] = in->sz == 4 ? (u32)tr_const_gpr_val[s] : tr_const_gpr_val[s];
                        tr_const_gpr_mask |= bit;
                    }
                }
            }
            return;
        }
        case OP_MOVZX: {
            u16 bit = (u16)(1u << in->reg);
            tr_zext8 &= (u16)~bit;
            tr_zext16 &= (u16)~bit;
            tr_const_gpr_mask &= (u16)~bit;
            if (in->sz >= 4) {
                if (in->srcsz == 1) { tr_zext8 |= bit; tr_zext16 |= bit; }
                else if (in->srcsz == 2) tr_zext16 |= bit;
            }
            return;
        }
        case OP_ALU: {
            if (in->sub == ALU_CMP || in->sub == ALU_TEST)
                return;
            if (!in->to_reg && !in->rm_reg)
                return;
            bool high = in->to_reg ? in->high_reg : in->high_rm;
            int d = gpr_phys(in->to_reg ? in->reg : in->rm, high);
            u16 bit = (u16)(1u << d);
            tr_zext8 &= (u16)~bit;
            tr_zext16 &= (u16)~bit;
            tr_const_gpr_mask &= (u16)~bit;
            if (!high && in->sz >= 4) {
                if ((in->sub == ALU_XOR || in->sub == ALU_SUB) && !in->has_imm && in->rm_reg &&
                    in->reg == in->rm && !in->high_reg && !in->high_rm) {
                    tr_zext8 |= bit;
                    tr_zext16 |= bit;
                    if (d >= 0 && d < 16) {
                        tr_const_gpr_val[d] = 0;
                        tr_const_gpr_mask |= bit;
                    }
                } else if (in->sub == ALU_AND && in->has_imm) {
                    u64 m = in->sz == 4 ? (u32)in->imm : (u64)in->imm;
                    if ((m & ~0xffULL) == 0) { tr_zext8 |= bit; tr_zext16 |= bit; }
                    else if ((m & ~0xffffULL) == 0) tr_zext16 |= bit;
                }
            }
            return;
        }
        case OP_SHIFT: {
            if (!in->rm_reg)
                return;
            int d = gpr_phys(in->rm, in->high_rm);
            u16 bit = (u16)(1u << d);
            tr_zext8 &= (u16)~bit;
            tr_zext16 &= (u16)~bit;
            tr_const_gpr_mask &= (u16)~bit;
            if (in->sub == SH_SHR && !in->by_cl && !in->high_rm) {
                int amt = (int)(in->imm & (in->sz == 8 ? 63 : 31));
                if ((in->sz == 4 && amt >= 24) || (in->sz == 8 && amt >= 56)) {
                    tr_zext8 |= bit;
                    tr_zext16 |= bit;
                } else if ((in->sz == 4 && amt >= 16) || (in->sz == 8 && amt >= 48)) {
                    tr_zext16 |= bit;
                }
            }
            return;
        }
        case OP_INCDEC: case OP_NEG: case OP_NOT: case OP_BSWAP: case OP_SETCC: case OP_SHD:
            if (in->rm_reg) {
                int d = gpr_phys(in->rm, in->high_rm);
                tr_zext8 &= (u16)~(1u << d);
                tr_zext16 &= (u16)~(1u << d);
                tr_const_gpr_mask &= (u16)~(1u << d);
            }
            return;
        case OP_BT:
            if (in->sub != 0 && in->rm_reg) {
                tr_zext8 &= (u16)~(1u << in->rm);
                tr_zext16 &= (u16)~(1u << in->rm);
                tr_const_gpr_mask &= (u16)~(1u << in->rm);
            }
            return;
        case OP_LEA: case OP_MOVSX: case OP_CMOV: case OP_IMUL:
        case OP_BSF: case OP_BSR: case OP_TZCNT: case OP_LZCNT: case OP_POPCNT: case OP_CRC32:
            tr_zext8 &= (u16)~(1u << in->reg);
            tr_zext16 &= (u16)~(1u << in->reg);
            tr_const_gpr_mask &= (u16)~(1u << in->reg);
            return;
        case OP_MOVBE:
            if (in->to_reg) {
                tr_zext8 &= (u16)~(1u << in->reg);
                tr_zext16 &= (u16)~(1u << in->reg);
                tr_const_gpr_mask &= (u16)~(1u << in->reg);
            }
            return;
        case OP_PUSH: case OP_PUSHF: case OP_POPF:
            tr_zext8 &= (u16)~(1u << 4);
            tr_zext16 &= (u16)~(1u << 4);
            tr_const_gpr_mask &= (u16)~(1u << 4);
            return;
        case OP_POP: {
            u16 clr = (u16)(1u << 4) | (in->rm_reg ? (u16)(1u << in->rm) : 0);
            tr_zext8 &= (u16)~clr;
            tr_zext16 &= (u16)~clr;
            tr_const_gpr_mask &= (u16)~clr;
            return;
        }
        case OP_LEAVE: case OP_ENTER:
            tr_zext8 &= (u16)~((1u << 4) | (1u << 5));
            tr_zext16 &= (u16)~((1u << 4) | (1u << 5));
            tr_const_gpr_mask &= (u16)~((1u << 4) | (1u << 5));
            return;
        case OP_XCHG: case OP_XADD: {
            int dr = gpr_phys(in->reg, in->high_reg);
            u16 clr = (u16)(1u << dr) | (in->rm_reg ? (u16)(1u << gpr_phys(in->rm, in->high_rm)) : 0);
            tr_zext8 &= (u16)~clr;
            tr_zext16 &= (u16)~clr;
            tr_const_gpr_mask &= (u16)~clr;
            return;
        }
        case OP_CBW: case OP_XLAT: case OP_LAHF: case OP_AAD:
            tr_zext8 &= (u16)~1u;
            tr_zext16 &= (u16)~1u;
            tr_const_gpr_mask &= (u16)~1u;
            return;
        case OP_FSGSBASE:
            if (in->sub < 2) {
                u16 clr = (u16)(1u << in->rm);
                tr_zext8 &= (u16)~clr;
                tr_zext16 &= (u16)~clr;
                tr_const_gpr_mask &= (u16)~clr;
            }
            return;
        case OP_CWD:
            tr_zext8 &= (u16)~(1u << 2);
            tr_zext16 &= (u16)~(1u << 2);
            tr_const_gpr_mask &= (u16)~(1u << 2);
            return;
        case OP_JRCXZ:
            if (in->sub >= 2) {
                tr_zext8 &= (u16)~(1u << 1);
                tr_zext16 &= (u16)~(1u << 1);
                tr_const_gpr_mask &= (u16)~(1u << 1);
            }
            return;
        case OP_EXT:
            tr_zext8 = 0;
            tr_zext16 = 0;
            tr_const_gpr_mask &= (u16)~ext_insn_written_gprs(in);
            return;
        default:
            tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
            return;
    }
}

u8 tr_insn_reads(const Insn *in) { return (u8)insn_reads(in); }
void tr_update_zext(const Insn *in) { update_zext(in); }
bool tr_ad_page_safe_op(u8 op) { return ad_page_safe_op(op); }
bool tr_is_monitor_or_stop_op(u8 op) { return is_monitor_or_stop_op(op); }

// Dead-FPSR OP_STMXCSR peephole (e.g. ucrtbase!fesetexceptflag in PDF Viewer #04):
// Returns k > idx if straight-line fault-free integer instructions overwrite [base+disp] (base in {RSP,RBP}, sz==4)
// before exit, and every intervening read of [base+disp] immediately masks off bits [5:0] (FPSR exception flags).
static bool stmxcsr_insn_writes_gpr(const Insn *m, int r) {
    switch (m->op) {
        case OP_NOP:
            return false;
        case OP_ALU:
            if (m->sub == ALU_CMP || m->sub == ALU_TEST)
                return false;
            if (m->to_reg)
                return gpr_phys(m->reg, m->high_reg) == r;
            return m->rm_reg && gpr_phys(m->rm, m->high_rm) == r;
        case OP_MOV:
            if (m->to_reg)
                return gpr_phys(m->reg, m->high_reg) == r;
            return m->rm_reg && gpr_phys(m->rm, m->high_rm) == r;
        case OP_LEA: case OP_MOVZX: case OP_MOVSX: case OP_CMOV: case OP_IMUL:
            return gpr_phys(m->reg, m->high_reg) == r;
        case OP_INCDEC: case OP_NEG: case OP_NOT: case OP_SHIFT: case OP_BSWAP: case OP_SETCC:
            return m->rm_reg && gpr_phys(m->rm, m->high_rm) == r;
        case OP_CBW:
            return r == 0;
        case OP_CWD:
            return r == 2;
        default:
            return true;
    }
}

static int stmxcsr_ctrl_only_until(const Insn *list, int idx, int count, const bool *is_target) {
    const Insn *in = &list[idx];
    if (!tr_opt_mxcsr || !tr_opt_peep || tr_precise_flags)
        return -1;
    if (in->op != OP_STMXCSR || in->rm_reg || in->riprel || in->no_base || !in->no_index ||
        in->seg != 0 || (in->addr32 && !tr_compat) || in->addr16 || (in->base != 4 && in->base != 5))
        return -1;
    int base = in->base;
    i64 disp = in->disp;
    int limit = idx + 40 < count ? idx + 40 : count - 1;
    for (int k = idx + 1; k <= limit; k++) {
        if (is_target[k] || list[k].rip != list[k - 1].next)
            return -1;
        const Insn *m = &list[k];
        if (m->lock || m->rep || m->seg != 0)
            return -1;
        switch (m->op) {
            case OP_NOP: case OP_ALU: case OP_MOV: case OP_LEA: case OP_MOVZX: case OP_MOVSX:
            case OP_INCDEC: case OP_NEG: case OP_NOT: case OP_SHIFT: case OP_BSWAP:
            case OP_CMOV: case OP_SETCC: case OP_IMUL: case OP_CBW: case OP_CWD:
                break;
            default:
                return -1;
        }
        if (stmxcsr_insn_writes_gpr(m, base))
            return -1;
        if (m->memop) {
            if (m->rm_reg || m->riprel || m->no_base || !m->no_index || (m->addr32 && !tr_compat) || m->addr16 ||
                m->base != base || m->disp != disp || m->sz != 4)
                return -1;
            if (m->op == OP_MOV && !m->to_reg)
                return k; // Full 32-bit overwrite of [base+disp]: low 6 bits of STMXCSR are provably dead.
            if (m->op == OP_MOV && m->to_reg && !m->has_imm) {
                if (k + 1 > limit || is_target[k + 1] || list[k + 1].rip != m->next)
                    return -1;
                const Insn *and_in = &list[k + 1];
                if (and_in->op == OP_ALU && and_in->sub == ALU_AND && and_in->rm_reg &&
                    and_in->has_imm && and_in->sz == 4 && !and_in->to_reg && !and_in->high_rm &&
                    and_in->rm == m->reg && (((u32)and_in->imm & 0x3Fu) == 0U)) {
                    k++;
                    continue;
                }
                return -1;
            }
            return -1;
        }
    }
    return -1;
}

bool tr_t2_op_hard_forbidden(const Insn *in) {
    if (in->lock || is_monitor_or_stop_op(in->op))
        return true;
    if (tr_is_fp_trap()) {
        if (in->op == OP_X87 || in->op == OP_SSE || in->op == OP_LDMXCSR || in->op == OP_STMXCSR)
            return true;
        if (in->op == OP_EXT && !ext_insn_is_pure_gpr(in->ext.mnem))
            return true;
    }
    switch (in->op) {
        case OP_BAD: case OP_UD:
        case OP_POPF: case OP_PUSHF: case OP_LAHF: case OP_SAHF:
        case OP_STRING:
        case OP_ENTER: case OP_LEAVE: case OP_FAR:
        case OP_PUSHA: case OP_XLAT: case OP_AAD: case OP_FSGSBASE:
        case OP_CMPXCHG: case OP_XADD:
            return true;
        case OP_X87:
            return (!tr_x87_resident && !t2_x87_res_enabled()) || tr_precise_flags || tr_no_x87_fold ||
                   !tr_x87_insn_info(in, NULL, NULL, NULL, NULL, NULL);
        case OP_XCHG:
            return in->memop;
        case OP_EXT:
            return ext_insn_t2_forbidden(in);
        default:
            return false;
    }
}

static inline bool t2_is_call_or_ret_op(u8 op) {
    return op == OP_CALL || op == OP_CALLI || op == OP_JMPI || op == OP_RET;
}

// Identify the highest-value clean single-entry loop [head_i .. tail_i] eligible for Tier-2 OSR.
// Supports multi-page loops, cross-page branching leaf CALL inlining, monomorphic IC CALLI/JMPI,
// up to T2_MAX_INNER_LOOPS disjoint single-entry inner loops, and cold non-spine side-exits.
static int t2_find_clean_loop(const Insn *list, int count, const int *tgt_idx, u64 page) {
    if (!t2_enabled() || count < 2)
        return -1;
    int max_body = t2_max_body_insns();
    int best_head = -1, best_score = -1000000;
    for (int i = 0; i < count; i++) {
        u8 op = list[i].op;
        if (op != OP_JCC && op != OP_JRCXZ && op != OP_JMP)
            continue;
        int h = tgt_idx[i];
        if (h < 0 || h > i)
            continue;
        int len = i - h + 1;
        if (len < 2 || len > max_body)
            continue;
        bool loop_crossed = false;
        for (int j = h; j <= i; j++) {
            if (list[j].next > page + 4096ULL) {
                loop_crossed = true;
                break;
            }
        }
        if (loop_crossed && !t2_multipage_enabled())
            continue;
        bool allow_cross_cal = t2_multipage_enabled();
        bool ok = true;
        int cold_cnt = 0;
        int ext_cnt = 0, ymm_hi_cnt = 0, x87_cnt = 0, inline_cnt = 0, ic_cnt = 0;
        int inner_h[T2_MAX_INNER_LOOPS], inner_t[T2_MAX_INNER_LOOPS];
        int inner_cnt = 0;
        for (int j = h; j <= i; j++) {
            const Insn *lj = &list[j];
            if (tr_t2_op_hard_forbidden(lj)) { ok = false; break; }
            if (lj->op == OP_X87)
                x87_cnt++;
            if (t2_is_call_or_ret_op(lj->op)) {
                if (t2_call_inline_candidate(lj, list[h].rip, page, allow_cross_cal)) {
                    inline_cnt++;
                } else if (t2_ic_enabled() && (lj->op == OP_CALLI || lj->op == OP_JMPI) &&
                           ic_cnt < (int)T2_MAX_IC_SITES) {
                    ic_cnt++;
                } else if (t2_cold_exit_enabled() && j > h && cold_cnt < 2) {
                    cold_cnt++;
                } else {
                    ok = false;
                    break;
                }
            }
            int tj = tgt_idx[j];
            if (tj > h && tj <= j) {
                if (inner_cnt >= T2_MAX_INNER_LOOPS || (j - tj + 1) > T2_MAX_INNER_LEN ||
                    (inner_cnt > 0 && tj <= inner_t[inner_cnt - 1])) {
                    ok = false;
                    break;
                }
                inner_h[inner_cnt] = tj;
                inner_t[inner_cnt] = j;
                inner_cnt++;
            }
            if (lj->op == OP_EXT) {
                ext_cnt++;
                u16 r256 = 0, wany = 0;
                ext_insn_ymm_rw(lj, &r256, &wany);
                if ((r256 | wany) & 0xFF00u)
                    ymm_hi_cnt++;
            }
        }
        if (ok && inner_cnt > 0) {
            if (x87_cnt > 0)
                ok = false;
            for (int m = 0; ok && m < inner_cnt; m++) {
                for (int j = inner_h[m]; ok && j <= inner_t[m]; j++) {
                    if (t2_is_call_or_ret_op(list[j].op))
                        ok = false;
                }
                for (int j = h; ok && j <= i; j++) {
                    if (j >= inner_h[m] && j <= inner_t[m])
                        continue;
                    int tj = tgt_idx[j];
                    if (tj > inner_h[m] && tj <= inner_t[m])
                        ok = false;
                }
            }
        }
        // Skip tiny scalar cold-exit loops that rarely amortize Tier-2 OSR registration & exit overhead.
        if (ok && cold_cnt > 0 && ext_cnt == 0 && len < 8)
            ok = false;
        // Single-entry check: no instruction before h may jump strictly inside (h..i].
        for (int j = 0; ok && j < h; j++) {
            int tj = tgt_idx[j];
            if (tj > h && tj <= i)
                ok = false;
        }
        // If cold CALL/CALLI/RET/JMPI exits exist inside [h..i], verify a hot spine reaches the backedge at i without hitting them.
        if (ok && cold_cnt > 0) {
            bool reach[MAX_INSNS];
            memset(&reach[h], 0, (size_t)len * sizeof(bool));
            reach[h] = true;
            for (int j = h; j < i; j++) {
                if (!reach[j])
                    continue;
                const Insn *lj = &list[j];
                bool is_ic = t2_ic_enabled() && (lj->op == OP_CALLI || lj->op == OP_JMPI);
                if (t2_is_call_or_ret_op(lj->op) && !is_ic &&
                    !t2_call_inline_candidate(lj, list[h].rip, page, allow_cross_cal))
                    continue; // cold side-exit terminates its Tier-2 path
                if (lj->op == OP_JCC || lj->op == OP_JRCXZ || lj->op == OP_JMP) {
                    int tj = tgt_idx[j];
                    if (tj > j && tj <= i)
                        reach[tj] = true;
                }
                if (!is_uncond_term_op(lj->op) && list[j + 1].rip == lj->next)
                    reach[j + 1] = true;
            }
            if (!reach[i])
                ok = false;
        }
        if (ok && x87_cnt > 0) {
            if (inline_cnt > 0 || ic_cnt > 0 || len > MAX_INSNS) {
                ok = false;
            } else {
                int tgt_rel[MAX_INSNS], fall_rel[MAX_INSNS];
                u8 cold_rel[MAX_INSNS];
                for (int j = h; j <= i; j++) {
                    int k = j - h;
                    const Insn *lj = &list[j];
                    cold_rel[k] = (t2_is_call_or_ret_op(lj->op) && !t2_call_inline_candidate(lj, list[h].rip, page, allow_cross_cal)) ? 1 : 0;
                    int tj = tgt_idx[j];
                    tgt_rel[k] = (tj == h) ? -2 : (tj > h && tj <= i) ? (tj - h) : -1;
                    fall_rel[k] = (!is_uncond_term_op(lj->op) && j < i && list[j + 1].rip == lj->next) ? (k + 1) : -1;
                }
                if (!tr_t2_x87_region_balanced(&list[h], tgt_rel, fall_rel, cold_rel, len))
                    ok = false;
            }
        }
        if (ok) {
            int score = (ymm_hi_cnt > 0 ? 10000 : 0) + (ext_cnt >= 2 ? 2000 : 0) +
                        (x87_cnt >= 2 ? 1500 : 0) + (inner_cnt > 0 ? 500 : 0) +
                        (ic_cnt > 0 ? 400 : 0) + (inline_cnt > 0 ? 300 : 0) +
                        ext_cnt * 10 + x87_cnt * 8 - len;
            if (score > best_score) {
                best_score = score;
                best_head = h;
            }
        }
    }
    return best_head;
}

// Acyclic hot superblock / diamond CFG admission fallback for Tier-2 when no loop exists in the block.
// Strictly gated to true 256-bit AVX2 YMM8..15 kernels (>=6 insns with 256-bit reads of YMM8..15)
// with zero non-inlineable CALL/RET cold exits (never touches 128-bit XMM blocks or scalar functions).
static int t2_find_acyclic_candidate(const Insn *list, int count, u64 page) {
    if (!t2_enabled() || !t2_acyclic_enabled() || tr_precise_flags)
        return -1;
    int max_body = t2_max_body_insns();
    if (count < 8 || count > max_body)
        return -1;
    // Ultra-cheap pre-filter: bail before forbidden/rw scans on scalar/SSE blocks (98%+ of cold Clang blocks).
    int ext_c = 0;
    for (int i = 0; i < count; i++) {
        if (list[i].op == OP_EXT)
            ext_c++;
    }
    if (ext_c < 6)
        return -1;
    int ymm256_hi_insns = 0;
    for (int i = 0; i < count; i++) {
        const Insn *in = &list[i];
        if (in->op == OP_X87 || tr_t2_op_hard_forbidden(in))
            return -1;
        if (t2_is_call_or_ret_op(in->op)) {
            if (!t2_call_inline_candidate(in, list[0].rip, page, false))
                return -1;
        }
        if (in->op == OP_EXT) {
            u16 r256 = 0, wany = 0;
            ext_insn_ymm_rw(in, &r256, &wany);
            if (r256 & 0xFF00u)
                ymm256_hi_insns++;
        }
    }
    if (ymm256_hi_insns >= 6)
        return 0;
    return -1;
}

static int t2_rp_add_page(T2RegionPages *rp, u32 p_lo[T2_MAX_PAGES], u32 p_hi[T2_MAX_PAGES],
                          u64 va_pg, u64 known_frame, int cpl, u8 max_pages, u64 head_page) {
    va_pg &= ~0xfffULL;
    for (u8 i = 0; i < rp->n_pages; i++) {
        if (rp->pages[i].page_va == va_pg)
            return (int)i;
    }
    if (rp->n_pages >= max_pages)
        return -1;
    u64 diff = va_pg > head_page ? (va_pg - head_page) : (head_page - va_pg);
    if (diff > 60000ULL)
        return -1;
    u64 fr = known_frame;
    if (fr == ~0ULL) {
        u64 gpa = 0;
        if (!fetch_walk(va_pg, &gpa))
            return -1;
        fr = gpa & ~0xfffULL;
    }
    if (fr >= cfg.ram_size || frame_allows_hot_smc(fr, cpl, tr_compat))
        return -1;
    int idx = (int)rp->n_pages++;
    rp->pages[idx].page_va = va_pg;
    rp->pages[idx].frame_gpa = fr;
    rp->pages[idx].snap_off = 0;
    rp->pages[idx].snap_len = 0;
    p_lo[idx] = 4096U;
    p_hi[idx] = 0U;
    return idx;
}

static void t2_rp_cover_range(T2RegionPages *rp, u32 p_lo[T2_MAX_PAGES], u32 p_hi[T2_MAX_PAGES],
                              u64 start_va, u64 end_va) {
    u64 cur = start_va;
    while (cur < end_va) {
        u64 pg = cur & ~0xfffULL;
        u64 seg_end = pg + 4096ULL;
        if (seg_end > end_va) seg_end = end_va;
        for (u8 i = 0; i < rp->n_pages; i++) {
            if (rp->pages[i].page_va == pg) {
                u32 lo = (u32)(cur - pg);
                u32 hi = (u32)(seg_end - pg);
                if (lo < p_lo[i]) p_lo[i] = lo;
                if (hi > p_hi[i]) p_hi[i] = hi;
                break;
            }
        }
        cur = seg_end;
    }
}

static bool t2_rp_finalize(T2RegionPages *rp, u32 p_lo[T2_MAX_PAGES], u32 p_hi[T2_MAX_PAGES]) {
    if (rp->n_pages == 0 || rp->n_pages > T2_MAX_PAGES)
        return false;
    u64 min_va = ~0ULL, max_va = 0ULL;
    for (u8 i = 0; i < rp->n_pages; i++) {
        if (p_hi[i] <= p_lo[i] || p_hi[i] > 4096U)
            return false;
        // Include up to 64B pre/post padding within each page for exit flag peeks.
        u32 lo = p_lo[i] >= 64U ? (p_lo[i] - 64U) : 0U;
        u32 hi = p_hi[i] + 64U <= 4096U ? (p_hi[i] + 64U) : 4096U;
        rp->pages[i].snap_off = (u16)lo;
        rp->pages[i].snap_len = (u16)(hi - lo);
        u64 sva = rp->pages[i].page_va + lo;
        u64 eva = rp->pages[i].page_va + hi;
        if (sva < min_va) min_va = sva;
        if (eva > max_va) max_va = eva;
    }
    return max_va > min_va && (max_va - min_va) <= 65000ULL;
}

static bool t2_build_region_pages(const Insn *list, int count, const int *tgt_idx,
                                  int t2_head_i, int view, u64 page, u64 frame0, u64 frame1,
                                  int cpl, T2RegionPages *out_rp) {
    memset(out_rp, 0, sizeof *out_rp);
    out_rp->view = (u16)(view >= 0 && view < MAX_VIEWS ? view : 0);
    int t2_tail_i = t2_head_i;
    bool has_backedge = false;
    for (int k = t2_head_i; k < count; k++) {
        u8 op = list[k].op;
        if ((op == OP_JCC || op == OP_JRCXZ || op == OP_JMP) && tgt_idx[k] == t2_head_i) {
            t2_tail_i = k;
            has_backedge = true;
        }
    }
    if (!has_backedge)
        t2_tail_i = count - 1;
    out_rp->has_backedge = has_backedge ? 1U : 0U;
    u64 head_rip = list[t2_head_i].rip;
    if ((head_rip & ~0xfffULL) != page)
        return false;
    u8 max_pages = t2_multipage_enabled() ? (u8)T2_MAX_PAGES : 1U;
    u32 p_lo[T2_MAX_PAGES], p_hi[T2_MAX_PAGES];
    if (t2_rp_add_page(out_rp, p_lo, p_hi, page, frame0, cpl, max_pages, page) < 0)
        return false;

    for (int k = t2_head_i; k <= t2_tail_i; k++) {
        const Insn *in = &list[k];
        if (in->next <= in->rip)
            return false;
        u64 p0 = in->rip & ~0xfffULL;
        u64 p1 = (in->next - 1ULL) & ~0xfffULL;
        u64 fr0 = (p0 == page) ? frame0 : (p0 == page + 4096ULL ? frame1 : ~0ULL);
        u64 fr1 = (p1 == page) ? frame0 : (p1 == page + 4096ULL ? frame1 : ~0ULL);
        if (t2_rp_add_page(out_rp, p_lo, p_hi, p0, fr0, cpl, max_pages, page) < 0)
            return false;
        if (p1 != p0 && t2_rp_add_page(out_rp, p_lo, p_hi, p1, fr1, cpl, max_pages, page) < 0)
            return false;
        t2_rp_cover_range(out_rp, p_lo, p_hi, in->rip, in->next);
        if (t2_ic_enabled() && (in->op == OP_CALLI || in->op == OP_JMPI) &&
            out_rp->ic_cnt < T2_MAX_IC_SITES) {
            out_rp->ic[out_rp->ic_cnt++] = (T2IcSite){ in->rip, PIC_SLOT_NONE, in->op == OP_CALLI ? 1U : 0U, {0, 0, 0} };
        }
    }

    // Add snapshot slices for static inlineable leaf OP_CALL targets (same-page or cross-page within 3-page budget).
    for (int k = t2_head_i; k <= t2_tail_i; k++) {
        const Insn *in = &list[k];
        if (!t2_call_inline_candidate(in, head_rip, page, t2_multipage_enabled()))
            continue;
        u64 cva = in->target;
        u64 cpg = cva & ~0xfffULL;
        u64 cfr = (cpg == page) ? frame0 : (cpg == page + 4096ULL ? frame1 : ~0ULL);
        if (t2_rp_add_page(out_rp, p_lo, p_hi, cpg, cfr, cpl, max_pages, page) < 0)
            continue;
        u64 cend = cva + 1024ULL;
        if (cend > cpg + 4096ULL) {
            // If callee sits near page end and another page slot fits, include the spill page too.
            u64 npg = cpg + 4096ULL;
            u64 nfr = (npg == page) ? frame0 : (npg == page + 4096ULL ? frame1 : ~0ULL);
            if (t2_rp_add_page(out_rp, p_lo, p_hi, npg, nfr, cpl, max_pages, page) < 0)
                cend = cpg + 4096ULL;
        }
        t2_rp_cover_range(out_rp, p_lo, p_hi, cva, cend);
    }
    return t2_rp_finalize(out_rp, p_lo, p_hi);
}

// Read-only multi-page & switch-JMPI Tier-2 loop probe starting at list[0].rip (head_rip == rip).
// Discovers 2/3-page loops (incl. 64-bit if/else diamonds across 4KB boundaries and >4KB 3-page loops)
// and OP_JMPI jump-table loops without modifying Tier-1 emission or fetch_lo/fetch_hi.
static bool t2_probe_multipage_loop(int view, int key, const Insn *list, int count,
                                    u64 page, u64 frame0, u64 frame1, int cpl, T2RegionPages *out_rp) {
    if (!t2_enabled() || (!t2_multipage_enabled() && !t2_ic_enabled()) ||
        count < 1 || frame0 == ~0ULL || frame0 >= cfg.ram_size)
        return false;
    if (tr_t2_op_hard_forbidden(&list[0]) || list[0].op == OP_RET ||
        list[0].op == OP_BAD || list[0].op == OP_UD)
        return false;
    const Insn *last = &list[count - 1];
    bool interesting = (t2_ic_enabled() && last->op == OP_JMPI);
    if (!interesting && t2_multipage_enabled()) {
        if (last->next >= page + 4096ULL - 15ULL) {
            interesting = true;
        } else if (last->op == OP_JMP && last->target > list[0].rip &&
                   (last->target & ~0xfffULL) != page) {
            u64 d = last->target > page ? (last->target - page) : (page - last->target);
            if (d <= 60000ULL)
                interesting = true;
        } else {
            for (int i = 0; i < count; i++) {
                u8 op = list[i].op;
                if ((op == OP_JCC || op == OP_JRCXZ) && (list[i].target & ~0xfffULL) != page) {
                    u64 d = list[i].target > page ? (list[i].target - page) : (page - list[i].target);
                    if (d <= 60000ULL) { interesting = true; break; }
                }
            }
        }
    }
    if (!interesting)
        return false;

    u64 saved_lo = fetch_lo, saved_hi = fetch_hi;
    u64 head_rip = list[0].rip;
    u8 max_pages = t2_multipage_enabled() ? (u8)T2_MAX_PAGES : 1U;
    T2RegionPages rp;
    memset(&rp, 0, sizeof rp);
    rp.view = (u16)(view >= 0 && view < MAX_VIEWS ? view : 0);
    u32 p_lo[T2_MAX_PAGES], p_hi[T2_MAX_PAGES];
    if (t2_rp_add_page(&rp, p_lo, p_hi, page, frame0, cpl, max_pages, page) < 0) {
        fetch_lo = saved_lo; fetch_hi = saved_hi;
        return false;
    }

    Insn pbuf[512];
    int pcnt = 0;
    u64 q[96];
    int qh = 0, qt = 0;
    q[qt++] = head_rip;
    bool found_backedge = false;
    bool has_jmpi = false;
    int ic_total = 0;

    while (qh < qt && pcnt < 512) {
        u64 spc = q[qh++];
        bool seen = false;
        for (int i = 0; i < pcnt; i++)
            if (pbuf[i].rip == spc) { seen = true; break; }
        if (seen)
            continue;
        Insn bb[256];
        int bc = 0;
        bool ok = true;
        while (pcnt + bc < 512 && bc < 256) {
            bool hit = false;
            for (int i = 0; i < pcnt; i++)
                if (pbuf[i].rip == spc) { hit = true; break; }
            for (int i = 0; !hit && i < bc; i++)
                if (bb[i].rip == spc) { hit = true; break; }
            if (hit)
                break;
            u64 spg = spc & ~0xfffULL;
            u64 sfr = (spg == page) ? frame0 : (spg == page + 4096ULL ? frame1 : ~0ULL);
            if (t2_rp_add_page(&rp, p_lo, p_hi, spg, sfr, cpl, max_pages, page) < 0) {
                ok = false; break;
            }
            memset(&bb[bc], 0, sizeof(Insn));
            x86_decode(spc, &bb[bc]);
            tr_vm3d_vsync_check_insn(spc, &bb[bc]);
            Insn *in = &bb[bc];
            if (in->op == OP_BAD || in->op == OP_UD || in->next <= in->rip || tr_t2_op_hard_forbidden(in)) {
                ok = false; break;
            }
            u64 epg = (in->next - 1ULL) & ~0xfffULL;
            if (epg != spg) {
                u64 efr = (epg == page) ? frame0 : (epg == page + 4096ULL ? frame1 : ~0ULL);
                if (t2_rp_add_page(&rp, p_lo, p_hi, epg, efr, cpl, max_pages, page) < 0) {
                    ok = false; break;
                }
            }
            if (overlaps_any(pbuf, pcnt, in->rip, in->next)) {
                ok = false; break;
            }
            bool stop_bb = false;
            if (t2_is_call_or_ret_op(in->op)) {
                if (t2_call_inline_candidate(in, head_rip, page, t2_multipage_enabled())) {
                    u64 cpg = in->target & ~0xfffULL;
                    u64 cfr = (cpg == page) ? frame0 : (cpg == page + 4096ULL ? frame1 : ~0ULL);
                    if (t2_rp_add_page(&rp, p_lo, p_hi, cpg, cfr, cpl, max_pages, page) < 0) {
                        if (t2_cold_exit_enabled() && (pcnt + bc) > 0) stop_bb = true;
                        else { ok = false; break; }
                    }
                } else if (t2_ic_enabled() && in->op == OP_CALLI && ic_total < (int)T2_MAX_IC_SITES) {
                    ic_total++;
                } else if (t2_ic_enabled() && in->op == OP_JMPI && ic_total < (int)T2_MAX_IC_SITES) {
                    ic_total++;
                    has_jmpi = true;
                    stop_bb = true;
                    // Speculatively enqueue immediately following switch case (in->next) and any known IC target.
                    u64 cands[2] = { in->next, tr_t2_ic_lookup_target((u32)key, in->rip, PIC_SLOT_NONE) };
                    for (int ci = 0; ci < 2; ci++) {
                        u64 t = cands[ci];
                        if (t > head_rip && (t - head_rip) < 60000ULL && qt < 96) {
                            bool dup = false;
                            for (int k = 0; k < qt; k++) if (q[k] == t) { dup = true; break; }
                            if (!dup) q[qt++] = t;
                        }
                    }
                } else if (t2_cold_exit_enabled() && (pcnt + bc) > 0) {
                    stop_bb = true;
                } else {
                    ok = false; break;
                }
            }
            if ((in->op == OP_JCC || in->op == OP_JRCXZ || in->op == OP_JMP) && in->target == head_rip)
                found_backedge = true;
            spc = in->next;
            bc++;
            if (stop_bb || insn_is_terminator(in) ||
                ((in->op == OP_JCC || in->op == OP_JRCXZ) && in->target == head_rip))
                break;
        }
        if (!ok || bc == 0) {
            if (pcnt == 0) {
                fetch_lo = saved_lo; fetch_hi = saved_hi;
                return false;
            }
            continue;
        }
        memcpy(&pbuf[pcnt], bb, (size_t)bc * sizeof(Insn));
        int base = pcnt;
        pcnt += bc;
        for (int i = base; i < pcnt; i++) {
            u8 op = pbuf[i].op;
            if (op != OP_JCC && op != OP_JRCXZ && op != OP_JMP)
                continue;
            u64 t = pbuf[i].target;
            if (t <= pbuf[i].rip || t < head_rip || (t - head_rip) >= 60000ULL)
                continue;
            bool dup = false;
            for (int k = 0; k < qt; k++) if (q[k] == t) { dup = true; break; }
            if (!dup && qt < 96)
                q[qt++] = t;
        }
    }

    fetch_lo = saved_lo;
    fetch_hi = saved_hi;
    if (!found_backedge || pcnt < 2)
        return false;

    for (int i = 1; i < pcnt; i++) {
        Insn cur = pbuf[i];
        int j = i - 1;
        while (j >= 0 && pbuf[j].rip > cur.rip) {
            pbuf[j + 1] = pbuf[j];
            j--;
        }
        pbuf[j + 1] = cur;
    }
    if (pbuf[0].rip != head_rip)
        return false;
    int last_back = -1;
    for (int i = 0; i < pcnt; i++) {
        u8 op = pbuf[i].op;
        if ((op == OP_JCC || op == OP_JRCXZ || op == OP_JMP) && pbuf[i].target == head_rip)
            last_back = i;
    }
    if (last_back < 1)
        return false;
    pcnt = last_back + 1;

    // Rebuild exact T2RegionPages over the trimmed loop body [0 .. pcnt-1] (dropping any unreachable/post-loop pages).
    T2RegionPages final_rp;
    memset(&final_rp, 0, sizeof final_rp);
    final_rp.has_backedge = 1U;
    final_rp.view = rp.view;
    if (t2_rp_add_page(&final_rp, p_lo, p_hi, page, frame0, cpl, max_pages, page) < 0)
        return false;
    for (int i = 0; i < pcnt; i++) {
        const Insn *in = &pbuf[i];
        u64 p0 = in->rip & ~0xfffULL;
        u64 p1 = (in->next - 1ULL) & ~0xfffULL;
        u64 fr0 = (p0 == page) ? frame0 : (p0 == page + 4096ULL ? frame1 : ~0ULL);
        u64 fr1 = (p1 == page) ? frame0 : (p1 == page + 4096ULL ? frame1 : ~0ULL);
        if (t2_rp_add_page(&final_rp, p_lo, p_hi, p0, fr0, cpl, max_pages, page) < 0)
            return false;
        if (p1 != p0 && t2_rp_add_page(&final_rp, p_lo, p_hi, p1, fr1, cpl, max_pages, page) < 0)
            return false;
        t2_rp_cover_range(&final_rp, p_lo, p_hi, in->rip, in->next);
        if (t2_ic_enabled() && (in->op == OP_CALLI || in->op == OP_JMPI) &&
            final_rp.ic_cnt < T2_MAX_IC_SITES) {
            final_rp.ic[final_rp.ic_cnt++] = (T2IcSite){ in->rip, PIC_SLOT_NONE, in->op == OP_CALLI ? 1U : 0U, {0, 0, 0} };
        }
    }
    for (int i = 0; i < pcnt; i++) {
        const Insn *in = &pbuf[i];
        if (!t2_call_inline_candidate(in, head_rip, page, t2_multipage_enabled()))
            continue;
        u64 cva = in->target;
        u64 cpg = cva & ~0xfffULL;
        u64 cfr = (cpg == page) ? frame0 : (cpg == page + 4096ULL ? frame1 : ~0ULL);
        if (t2_rp_add_page(&final_rp, p_lo, p_hi, cpg, cfr, cpl, max_pages, page) < 0)
            continue;
        u64 cend = cva + 1024ULL;
        if (cend > cpg + 4096ULL)
            cend = cpg + 4096ULL;
        t2_rp_cover_range(&final_rp, p_lo, p_hi, cva, cend);
    }
    if (final_rp.n_pages <= 1 && !has_jmpi)
        return false;
    if (!t2_rp_finalize(&final_rp, p_lo, p_hi))
        return false;
    *out_rp = final_rp;
    return true;
}

static bool t2_cross_page_loop_ok(const Insn *list, int count, u64 page, u64 frame0, u64 f1_cand, int cpl) {
    if (!t2_enabled() || !t2_multipage_enabled() || count < 2 || f1_cand == ~0ULL || f1_cand >= cfg.ram_size)
        return false;
    int tgt_idx[MAX_INSNS];
    for (int i = 0; i < count; i++) {
        tgt_idx[i] = -1;
        u8 op = list[i].op;
        if (op == OP_JCC || op == OP_JRCXZ || op == OP_JMP)
            tgt_idx[i] = idx_of_rip(list, count, list[i].target);
    }
    int h = t2_find_clean_loop(list, count, tgt_idx, page);
    if (h < 0 || (list[h].rip & ~0xfffULL) != page)
        return false;
    int tail_i = -1;
    for (int k = h; k < count; k++) {
        u8 op = list[k].op;
        if ((op == OP_JCC || op == OP_JRCXZ || op == OP_JMP) && tgt_idx[k] == h)
            tail_i = k;
    }
    if (tail_i <= h)
        return false;
    bool crosses = false;
    for (int k = h; k <= tail_i; k++) {
        if (list[k].next > page + 4096ULL) {
            crosses = true;
            break;
        }
    }
    if (!crosses)
        return false;
    T2RegionPages tmp_rp;
    return t2_build_region_pages(list, count, tgt_idx, h, 0, page, frame0, f1_cand, cpl, &tmp_rp);
}

static u16 aot_build_flags(void) {
    u16 f = t2_ablation_flags();
    if (!tr_opt_sha1) f |= AOT_FLAG_NO_SHA1_OPT;
    if (!tr_opt_mxcsr) f |= AOT_FLAG_NO_MXCSR_OPT;
    if (tr_opt_poly_pic) f |= AOT_FLAG_POLY_PIC;
    if (walk_paging_flags & TR_WALK_LEGACY32) f |= AOT_FLAG_LEGACY32;
    if (tr_no_x87_res || tr_no_x87_fold) f |= AOT_FLAG_NO_X87_OPT;
    if (__atomic_load_n(&tr_has_isa_cssc, __ATOMIC_RELAXED)) f |= AOT_FLAG_HOST_CSSC;
    if (walk_paging_flags & TR_WALK_FP_TRAP) f |= AOT_FLAG_FP_TRAP;
    return f;
}

static inline u64 t2_current_epoch(u32 part, u32 p0_slot) {
    if (part == 0 && p0_ring_enabled) {
        u64 sgen = __atomic_load_n(&p0_slot_gen[p0_slot & (P0_SLOTS - 1U)], __ATOMIC_RELAXED);
        u64 tep = __atomic_load_n(&t2_epoch[0], __ATOMIC_RELAXED);
        return (tep << 32) | (sgen & 0xFFFFFFFFULL);
    }
    return __atomic_load_n(&t2_epoch[part], __ATOMIC_RELAXED);
}

// ---- Persistent AOT Cache Helpers ----
static u32 aot_build_mode_bits(int cpl, bool compat, bool is_t2) {
    u32 m = (u32)(cpl & 3);
    if (compat) m |= AOT_MODE_COMPAT;
    if (is_t2) m |= AOT_MODE_IS_T2;
    if (ctx_ptr->vcpu_count > 1) m |= AOT_MODE_SMP;
    if (tr_precise_flags) m |= AOT_MODE_PRECISE_FLAGS;
    if (tr_has_tzcnt) m |= AOT_MODE_TZCNT_LZCNT;
    if (tr_hybrid) m |= AOT_MODE_HYBRID;
    if (tr_fpcr_merges_scalar) m |= AOT_MODE_FPCR_MERGE;
    if (native_dag) m |= AOT_MODE_NATIVE_DAG;
    if (native_l1) m |= AOT_MODE_NATIVE_L1;
    if (tr_opt_peep) m |= AOT_MODE_OPT_PEEP;
    if (walk_paging_flags & TR_WALK_AVX) m |= AOT_MODE_AVX;
    if (t2_enabled()) m |= AOT_MODE_T2_ENABLED;
    if (cfg.keep_kernel_tables) m |= AOT_MODE_KEEP_KPTI;
    if (cfg.no_bulk_rep) m |= AOT_MODE_NO_BULK_REP;
    if (cfg.no_return_prediction) m |= AOT_MODE_NO_RET_PRED;
    if (cfg.all_flags_live) m |= AOT_MODE_ALL_FLAGS_LIVE;
    if (cfg.profile_shift_helpers) m |= AOT_MODE_PROF_SHIFT;
    if (cfg.inline_shr8) m |= AOT_MODE_INLINE_SHR8;
    if (cfg.page_rep) m |= AOT_MODE_PAGE_REP;
    m |= t2_ablation_bits();
    if (__atomic_load_n(&tr_has_isa_dp, __ATOMIC_RELAXED)) m |= AOT_MODE_ISA_DP;
    if (__atomic_load_n(&tr_has_isa_i8mm, __ATOMIC_RELAXED)) m |= AOT_MODE_ISA_I8MM;
    if (tr_opt_hw_popcnt) m |= AOT_MODE_HW_POPCNT;
    if (tr_opt_inline_pic) m |= AOT_MODE_INLINE_PIC;
    if (!tr_opt_dead_ymm_zero) m |= AOT_MODE_NO_DEAD_YMM_Z;
    if (!tr_opt_sdot_gemm) m |= AOT_MODE_NO_SDOT_GEMM;
    return m;
}

typedef struct {
    int key;
    u64 entry_rip;
    u64 page;
} AotLinkCtx;

static u64 aot_resolve_live_target(void *vctx, u64 target_rip) {
    if (!aot_eager_link)
        return 0;
    const AotLinkCtx *lc = (const AotLinkCtx *)vctx;
    if (target_rip == lc->entry_rip)
        return 0;
    if ((lc->key & KEY_USER_FRAME) == KEY_USER_FRAME && (target_rip & ~0xfffULL) != lc->page)
        return 0;
    u32 hit = map_find(lc->key, target_rip);
    if (!hit)
        return 0;
    HostBlock *hb = &hblocks[hit - 1];
    if (hb->dead || hb->view != (u32)lc->key || hb->cpl != (u8)tr_cpl || hb->compat != tr_compat)
        return 0;
    if (p0_ring_enabled && cur_part == 0 && p0_slot_gen[p0_cur_slot] > p0_slot_gen[hb->p0_slot])
        return 0;
    return tr_cc_va(cc_base + hb->entry_word);
}

static void aot_apply_live_eager_links(u32 *start, u32 code_words, const AotCapture *cap,
                                       const AotLinkCtx *lc) {
    if (!aot_eager_link || !cap || !cap->count)
        return;
    u64 base_va = tr_cc_va(start);
    for (u32 i = 0; i < cap->count; i++) {
        const AotReloc *r = &cap->relocs[i];
        if (r->type != AOT_RELOC_CC_BRANCH)
            continue;
        u32 w = r->word_off, lit_w = r->aux2;
        if (w >= code_words || lit_w + 1U >= code_words)
            continue;
        u64 target_rip = (u64)start[lit_w] | ((u64)start[lit_w + 1U] << 32);
        u64 target_arm = aot_resolve_live_target((void *)lc, target_rip);
        if (!target_arm)
            continue;
        i64 d = (i64)(target_arm - (base_va + (u64)w * 4ULL)) / 4;
        if (r->aux == AOT_CC_DIRECT && d >= -(1LL << 25) && d < (1LL << 25))
            start[w] = 0x14000000u | ((u32)d & 0x3FFFFFFu);
        else if (r->aux == AOT_CC_CALL && d >= -(1LL << 25) && d < (1LL << 25))
            start[w] = 0x94000000u | ((u32)d & 0x3FFFFFFu);
        else if (r->aux == AOT_CC_JCC && d >= -(1LL << 18) && d < (1LL << 18))
            start[w] = (start[w] & ~(0x7FFFFu << 5)) | (((u32)d & 0x7FFFFu) << 5);
    }
}

// After Tier-2 releases t2_pub_lock a store can kill the new block
// before its AOT record is built. Bind the key and the comparison to
// the same page copy so old code cannot be saved under the new hash.
static bool aot_hash_verified_t2_page(const T2PageSlice *s, const u8 *expected, u64 *out) {
    if (!expected || !s->snap_len || (u32)s->snap_off + s->snap_len > 4096U)
        return false;
    u8 page[4096];
    memcpy(page, ram_at(s->frame_gpa), sizeof page);
    if (memcmp(page + s->snap_off, expected, s->snap_len) != 0)
        return false;
    *out = aot_hash_page(page);
    return true;
}

static u64 aot_combine_t2_page_hashes(const T2RegionPages *rp, const u64 *hashes);

// Only the post-publication record path provides expected slices.
// Lookup keeps its lock-free per-frame cache hit path.
static u64 aot_compute_mp_page_hash(const T2RegionPages *rp, const u8 *const *expected) {
    if (!aot_cache || !rp || rp->n_pages == 0 || rp->n_pages > T2_MAX_PAGES)
        return 0ULL;
    u64 hashes[T2_MAX_PAGES];
    for (u8 i = 0; i < rp->n_pages; ++i) {
        const T2PageSlice *s = &rp->pages[i];
        if ((s->frame_gpa & 0xfffULL) || s->frame_gpa >= cfg.ram_size || cfg.ram_size - s->frame_gpa < 4096U)
            return 0ULL;
        if (expected) {
            if (!aot_hash_verified_t2_page(s, expected[i], &hashes[i]))
                return 0ULL;
        } else {
            hashes[i] = aot_hash_frame_cached(aot_cache, s->frame_gpa, ram_at(s->frame_gpa));
        }
    }
    return aot_combine_t2_page_hashes(rp, hashes);
}

// The caller has validated n_pages and the per-page inputs.
static u64 aot_combine_t2_page_hashes(const T2RegionPages *rp, const u64 *hashes) {
    if (rp->n_pages == 1)
        return hashes[0];
    u64 p0 = rp->pages[0].page_va;
    int ord[T2_MAX_PAGES];
    for (int i = 0; i < rp->n_pages; i++)
        ord[i] = i;
    for (int i = 1; i < rp->n_pages; i++) {
        for (int j = i + 1; j < rp->n_pages; j++) {
            i64 di = (i64)(rp->pages[ord[i]].page_va - p0);
            i64 dj = (i64)(rp->pages[ord[j]].page_va - p0);
            if (dj < di) {
                int tmp = ord[i]; ord[i] = ord[j]; ord[j] = tmp;
            }
        }
    }
    u64 buf[1 + T2_MAX_PAGES * 2];
    int n = 0;
    buf[n++] = (u64)rp->n_pages | (0x54324D50ULL << 32);
    for (int i = 0; i < rp->n_pages; i++) {
        const T2PageSlice *s = &rp->pages[ord[i]];
        buf[n++] = (u64)(s->page_va - p0);
        buf[n++] = hashes[ord[i]];
    }
    return aot_xxh64(buf, (size_t)n * sizeof(u64), 0xA0772A07ULL);
}

// A cached key can predate a guest write. Rehash private page copies only
// after a direct AOT hit. The publisher then checks these same byte slices
// under t2_pub_lock, closing the window between the lookup and publication.
// The copies are consumed synchronously, before this thread's next lookup.
static bool aot_snapshot_t2_hit(const T2RegionPages *rp, u64 key_hash, const u8 **slices) {
    // Keep up to 12 KiB out of the already large materialization stack frame.
    static _Thread_local u8 pages[T2_MAX_PAGES][4096];
    u64 hashes[T2_MAX_PAGES];
    if (!rp || !rp->n_pages || rp->n_pages > T2_MAX_PAGES || !key_hash)
        return false;
    for (u8 i = 0; i < rp->n_pages; ++i) {
        const T2PageSlice *s = &rp->pages[i];
        if (!s->snap_len || (u32)s->snap_off + s->snap_len > 4096U ||
            (s->frame_gpa & 0xfffULL) || s->frame_gpa >= cfg.ram_size ||
            cfg.ram_size - s->frame_gpa < 4096U)
            return false;
        memcpy(pages[i], ram_at(s->frame_gpa), 4096);
        hashes[i] = aot_hash_page(pages[i]);
        slices[i] = pages[i] + s->snap_off;
    }
    return aot_combine_t2_page_hashes(rp, hashes) == key_hash;
}

static inline u8 tr_t2_detect_priority(const T2RegionPages *rp, bool have_page0_hash, u64 page0_hash) {
    if (!aot_priority_active() || !rp || rp->n_pages == 0)
        return 0;
    u8 best = 0;
    for (u8 i = 0; i < rp->n_pages && i < T2_MAX_PAGES; i++) {
        u64 fr = rp->pages[i].frame_gpa;
        if (fr == ~0ULL || fr >= cfg.ram_size)
            continue;
        u64 h;
        if (i == 0 && have_page0_hash)
            h = page0_hash;
        else if (aot_cache)
            h = aot_hash_frame_cached(aot_cache, fr, ram_at(fr));
        else
            h = aot_hash_page(ram_at(fr));
        u8 t = aot_priority_lookup(h);
        if (t > best) {
            best = t;
            if (best >= 2U)
                break;
        }
    }
    return best;
}

static AotKey aot_t2_key(const T2RegionPages *rp, u64 page_hash, u64 head_rip, u8 cpl, bool compat) {
    return (AotKey){
        .page_hash = page_hash,
        .abi_hash = aot_abi_hash,
        .mode_bits = aot_build_mode_bits(cpl, compat, true),
        .page_offset = (u16)(head_rip & 0xfffULL),
        .flags = (u16)(aot_build_flags() | t2_aot_region_flags(rp)),
    };
}

void tr_aot_record_t2_mp(const T2RegionPages *rp, const u8 *const *expected,
                         u64 head_rip, u64 pcm_base_rip, u8 cpl, bool compat,
                         const u32 *code, u32 code_words, const PcMap *pcm, u32 pcm_count,
                         const T2TrapMeta *trap_meta, const u32 *bail_sites, u32 bail_cnt,
                         const AotCapture *cap) {
    if (!tr_aot_active || !aot_cache || !cap || cap->ineligible || !rp || rp->n_pages == 0 || rp->n_pages > T2_MAX_PAGES)
        return;
    if (pcm_base_rip > head_rip || (head_rip - pcm_base_rip) > 0xFFFFULL)
        return;
    AotCapture full_cap = *cap;
    for (u32 k = 0; k < bail_cnt; k++)
        aot_capture_add(&full_cap, bail_sites[k], AOT_RELOC_T2_BAILOUT, 0, 0);
    if (full_cap.ineligible)
        return;
    if (!expected)
        return;
    u64 page_hash = aot_compute_mp_page_hash(rp, expected);
    if (!page_hash)
        return;
    AotBlockView v;
    memset(&v, 0, sizeof v);
    v.key = aot_t2_key(rp, page_hash, head_rip, cpl, compat);
    v.orig_rip = head_rip;
    v.code = code;
    v.code_words = code_words;
    v.pcm = pcm;
    v.pcm_count = (u16)pcm_count;
    v.relocs = full_cap.relocs;
    v.reloc_count = (u16)full_cap.count;
    v.t2_patch_word_off = AOT_NO_PATCH_WORD;
    v.t2_head_off = (u16)(head_rip - pcm_base_rip);
    v.priority = (rp->prio_tier >= 1) ? AOT_PRIO_PINNED : AOT_PRIO_TIER2;
    if (trap_meta) {
        v.has_t2_meta = true;
        v.t2_meta = *trap_meta;
    }
    if (aot_record(aot_cache, &v))
        aot_maybe_save_async(aot_cache, 65536U);
}

void tr_aot_record_t2(u64 frame0, const u8 snapshot[4096], u64 head_rip, u8 cpl, bool compat,
                      const u32 *code, u32 code_words, const PcMap *pcm, u32 pcm_count,
                      const T2TrapMeta *trap_meta, const u32 *bail_sites, u32 bail_cnt,
                      const AotCapture *cap) {
    T2RegionPages rp;
    memset(&rp, 0, sizeof rp);
    rp.n_pages = 1;
    rp.pages[0] = (T2PageSlice){ head_rip & ~0xfffULL, frame0, 0, 4096 };
    tr_aot_record_t2_mp(&rp, &snapshot, head_rip, head_rip, cpl, compat, code, code_words, pcm, pcm_count,
                        trap_meta, bail_sites, bail_cnt, cap);
}

void tr_aot_flush(void) {
    if (aot_cache)
        (void)aot_save(aot_cache);
}

static void tr_aot_atexit_flush(void) {
    t2_quiesce_for_exit();
    if (aot_cache) {
        AotCache *c = aot_cache;
        aot_cache = NULL;
        tr_aot_active = false;
        aot_close(c, true);
    }
}

// ---- 16-Core Lock-Free Parallel Translation Pipeline ----
#define PAR_CODE_CAP 32768U
#define PAR_PCM_CAP (MAX_INSNS * 2U + 256U)
#define PAR_MAX_STUBS 512U
#define PAR_MAX_LINKS (MAX_PENDING + 64U)

typedef struct {
    u32 word_off;
    u8 stub_id;
    u8 is_bl;
} ParStubSite;

typedef struct {
    u32 word_off;
    u32 lit_off;
    u8 kind;
} ParLinkSite;

typedef enum {
    PAR_RES_NONE = 0,
    PAR_RES_AOT_HIT,
    PAR_RES_COLD,
    PAR_RES_FETCH_FAULT,
    PAR_RES_UNPROTECTED,
    PAR_RES_FALLBACK_LOCKED,
} ParResKind;

typedef struct {
    u64 op_mask_lo, op_mask_hi;
    u32 op_insns_d[128];
    u32 op_words_d[128];
    u32 insn_count;
    u32 exit_words;
} BlockStatsDelta;

static inline void block_stats_reset(BlockStatsDelta *d) {
    d->op_mask_lo = 0;
    d->op_mask_hi = 0;
    d->insn_count = 0;
    d->exit_words = 0;
}

static inline void block_stats_touch_op(BlockStatsDelta *d, u8 op) {
    u32 o = op & 127u;
    if (o < 64u) {
        u64 bit = 1ULL << o;
        if (!(d->op_mask_lo & bit)) {
            d->op_mask_lo |= bit;
            d->op_insns_d[o] = 0;
            d->op_words_d[o] = 0;
        }
    } else {
        u64 bit = 1ULL << (o - 64u);
        if (!(d->op_mask_hi & bit)) {
            d->op_mask_hi |= bit;
            d->op_insns_d[o] = 0;
            d->op_words_d[o] = 0;
        }
    }
}

static inline void block_stats_add_insn(BlockStatsDelta *d, u8 op) {
    block_stats_touch_op(d, op);
    d->op_insns_d[op & 127u]++;
    d->insn_count++;
}

static inline void block_stats_add_words(BlockStatsDelta *d, u8 op, u32 words) {
    block_stats_touch_op(d, op);
    d->op_words_d[op & 127u] += words;
}

static void block_stats_merge(const BlockStatsDelta *d) {
    stats.insns += d->insn_count;
    stats.exit_words += d->exit_words;
    u64 m = d->op_mask_lo;
    while (m) {
        u32 o = (u32)__builtin_ctzll(m);
        m &= m - 1ULL;
        stats.op_insns[o] += d->op_insns_d[o];
        stats.op_words[o] += d->op_words_d[o];
    }
    m = d->op_mask_hi;
    while (m) {
        u32 o = 64u + (u32)__builtin_ctzll(m);
        m &= m - 1ULL;
        stats.op_insns[o] += d->op_insns_d[o];
        stats.op_words[o] += d->op_words_d[o];
    }
}

typedef struct {
    // Captured before parallel prepare
    int view, key, cpl;
    u64 cr3, rip, page;
    bool compat;
    u32 walk_flags;
    u64 prep_ticks;
    u64 fgen_flush;
    u64 pt_gen;
    u64 fgen0, fgen1;
    bool have_gpa0;
    u64 frame0, frame1;

    // Produced unlocked in tr_translate_prepare()
    ParResKind res_kind;
    u64 fault_or_unprot;
    u32 code_words;
    u32 pcm_count;
    u32 stub_cnt;
    u32 link_cnt;
    u32 pic_cnt;
    bool par_overflow;

    // Guest read-bytes snapshot for remember_reads()
    u16 snap_off, snap_len;
    u8 snap_bytes[4096];

    // AOT / Tier-2 metadata
    bool aot_have_page_hash;
    u64 aot_page_hash;
    bool aot_record_eligible;
    bool t2_has_loop;
    bool callee_page; // frame[1] pins a non-sequential inlined helper
    bool t2_rp_ok;
    u32 t2_patch_off; // word offset relative to start, or ~0U
    u16 aot_t2_patch_off, aot_t2_head_off, aot_t2_min_off, aot_t2_span_bytes;
    u64 t2_head_rip;
    T2RegionPages t2_rp;
    u64 t2_fgen[T2_MAX_PAGES];

    BlockStatsDelta sdelta;

    // Post-commit state executed unlocked in tr_translate_post()
    bool need_post;
    bool post_is_aot_hit;
    u32 pub_idx, pub_part, pub_slot;
    u32 pub_entry_word, pub_arm_words, pub_t2_patch_word;
    u16 pub_read_off, pub_read_bytes;
    u64 pub_t2_epoch;

    // Per-vCPU scratch buffers (heap-allocated once per thread)
    u32 code[PAR_CODE_CAP];
    PcMap pcm[PAR_PCM_CAP];
    Insn list[MAX_INSNS];
    ParStubSite stubs[PAR_MAX_STUBS];
    ParLinkSite links[PAR_MAX_LINKS];
    struct { u32 add_off; u32 meta_slot_off; u32 cold_add_off; u8 ways; u64 site_rip; } pics[MAX_PIC_SITES];
    AotCapture aot_cap;
} ParScratch;

static _Thread_local ParScratch *tls_par;

static ParScratch *par_scratch_get(void) {
    if (__builtin_expect(!tls_par, 0))
        tls_par = (ParScratch *)calloc(1, sizeof(ParScratch));
    return tls_par;
}

void tr_par_record_stub(u32 word_off, AotStubId id, bool is_bl) {
    ParScratch *ps = tls_par;
    if (!ps || ps->stub_cnt >= PAR_MAX_STUBS) {
        if (ps)
            ps->par_overflow = true;
        return;
    }
    ps->stubs[ps->stub_cnt++] = (ParStubSite){ word_off, (u8)id, is_bl ? 1u : 0u };
}

void tr_par_record_cc_branch(u32 word_off, AotCcBranchKind kind, u32 lit_off) {
    ParScratch *ps = tls_par;
    if (!ps || ps->link_cnt >= PAR_MAX_LINKS) {
        if (ps)
            ps->par_overflow = true;
        return;
    }
    ps->links[ps->link_cnt++] = (ParLinkSite){ word_off, lit_off, (u8)kind };
}

void tr_par_record_pic(u32 add_off, u32 meta_slot_off, u32 cold_add_off, u8 ways, u64 site_rip) {
    ParScratch *ps = tls_par;
    if (!ps || ps->pic_cnt >= MAX_PIC_SITES) {
        if (ps)
            ps->par_overflow = true;
        return;
    }
    ps->pics[ps->pic_cnt].add_off = add_off;
    ps->pics[ps->pic_cnt].meta_slot_off = meta_slot_off;
    ps->pics[ps->pic_cnt].cold_add_off = cold_add_off;
    ps->pics[ps->pic_cnt].ways = ways;
    ps->pics[ps->pic_cnt].site_rip = site_rip;
    ps->pic_cnt++;
}

bool tr_par_enabled(void) {
    return par_translate_enabled && !cfg.profile_compile_inputs;
}

static bool emit_peep_tbz_internal(const Insn *list, int i, u64 target, int reg, int bit, int nz, u32 **insn_arm) {
    if (tr_peel_pass0 && target == tr_peel_loop_rip)
        return false;
    u32 *back = internal_target(target, i);
    int fwd = back ? -1 : forward_target_idx(target, i + 1);
    bool back_ok = back && (back - tr_cc) >= -(1 << 13) + 16 && (back - tr_cc) < (1 << 13) - 16;
    bool fwd_ok = false;
    if (fwd >= 0 && (fwd - (i + 1)) <= 48 && fwd_count < MAX_FWD_FIX) {
        fwd_ok = true;
        for (int k = i + 2; k < fwd; k++) {
            u8 kop = list[k].op;
            if (kop == OP_EXT || kop == OP_SSE || kop == OP_X87 || kop == OP_STRING) {
                fwd_ok = false;
                break;
            }
        }
    }
    if (!back_ok && !fwd_ok)
        return false;
    if (back_ok) {
        tbz(nz, reg, bit, (int)(back - tr_cc));
    } else {
        add_fwd(tr_cc, fwd, 2);
        tbz(nz, reg, bit, 0);
    }
    insn_arm[i + 1] = insn_arm[i];
    return true;
}

static bool emit_peep_cmp_pow2_jcc(const Insn *in, const Insn *nx, int idx, u32 **insn_arm) {
    if (in->sub != ALU_CMP || !in->has_imm || !in->rm_reg || in->high_rm || (in->sz != 4 && in->sz != 8))
        return false;
    if (nx->cc != 2 && nx->cc != 3)
        return false;
    int sf = in->sz == 8;
    u64 p = sf ? (u64)in->imm : (u32)in->imm;
    if (p < 4096ULL || (p & (p - 1ULL)) != 0)
        return false;
    u64 mask = ~(p - 1ULL);
    if (!sf)
        mask &= 0xffffffffULL;
    u32 enc = 0;
    if (!logimm(mask, sf, &enc))
        return false;
    E((u32)sf << 31 | 0x7200001Fu | enc | ((u32)in->rm << 5));
    int acc = (nx->cc == 2) ? 0 : 1; // JB -> Z==1 (EQ); JAE -> Z==0 (NE)
    u32 *back = internal_target(nx->target, idx);
    int fwd = back ? -1 : forward_target_idx(nx->target, idx + 1);
    u32 *direct = (back || fwd >= 0) ? NULL : try_direct_link_target(cur_key, cur_entry_rip, cur_page, nx->target, cur_single);
    i64 dd = direct ? (direct - tr_cc) : 0;
    if (direct && (dd < -(1 << 18) || dd >= (1 << 18)))
        direct = NULL;
    if (try_add_peel_fix(tr_cc, nx->target, 0)) {
        b_cond(acc, 0);
    } else if (back) {
        b_cond(acc, (int)(back - tr_cc));
    } else if (fwd >= 0) {
        add_fwd(tr_cc, fwd, 0);
        b_cond(acc, 0);
    } else if (direct) {
        b_cond(acc, (int)dd);
    } else {
        add_pending(tr_cc, nx->target, SVC_JCC, 0);
        b_cond(acc, 0);
    }
    insn_arm[idx + 1] = insn_arm[idx];
    return true;
}

bool tr_try_emit_pair64(const Insn *in, const Insn *nx, int live_next, bool pair_page_safe) {
    if (!tr_compat || tr_precise_flags)
        return false;
    if (live_next == 0 && in->op == OP_SHD && in->sz == 4 && in->rm_reg &&
        !in->high_rm && !in->high_reg &&
        nx->op == OP_SHIFT && nx->sz == 4 && nx->rm_reg && !nx->high_rm &&
        in->rm != in->reg && nx->rm == in->reg) {
        bool is_shld = (in->sub == 0 && nx->sub == SH_SHL);
        bool is_shrd = (in->sub == 1 && (nx->sub == SH_SHR || nx->sub == SH_SAR));
        if ((is_shld || is_shrd) &&
            ((in->has_imm && nx->has_imm && ((in->imm & 31) == (nx->imm & 31))) ||
             (in->by_cl && nx->by_cl))) {
            int r_hi = is_shld ? in->rm : in->reg;
            int r_lo = is_shld ? in->reg : in->rm;
            if (in->has_imm) {
                int n = (int)(in->imm & 31);
                if (n != 0) {
                    if (is_shld) {
                        extr(0, r_hi, r_hi, r_lo, 32 - n);
                        lsl_imm(0, r_lo, r_lo, n);
                    } else {
                        extr(0, r_lo, r_hi, r_lo, n);
                        if (nx->sub == SH_SAR)
                            asr_imm(0, r_hi, r_hi, n);
                        else
                            lsr_imm(0, r_hi, r_hi, n);
                    }
                }
                return true;
            }
            // Never use ARM64 x14/x15 here: in 64-bit long-mode compat (WOW64), x14/x15 hold architectural R14/R15.
            ubfx(0, S1, 1, 0, 5);
            logic_sh(1, 1, 0, S0, r_lo, r_hi, 0, 32);
            var_shift(1, is_shld ? 0 : (nx->sub == SH_SAR ? 2 : 1), S0, S0, S1);
            mov_reg(0, r_lo, S0);
            lsr_imm(1, r_hi, S0, 32);
            return true;
        }
    }
    if (in->op != OP_ALU || nx->op != OP_ALU || in->sz != 4 || nx->sz != 4 ||
        in->high_reg || in->high_rm || nx->high_reg || nx->high_rm)
        return false;
    bool is_sub;
    if (in->sub == ALU_ADD && nx->sub == ALU_ADC)
        is_sub = false;
    else if (in->sub == ALU_SUB && nx->sub == ALU_SBB)
        is_sub = true;
    else
        return false;

    if (!in->memop && !nx->memop && (live_next & (F_A | F_P)) == 0) {
        int dst_lo = in->has_imm ? in->rm : (in->to_reg ? in->reg : in->rm);
        int dst_hi = nx->has_imm ? nx->rm : (nx->to_reg ? nx->reg : nx->rm);
        if (dst_lo == dst_hi)
            return false;
        int src_lo_reg = in->has_imm ? -1 : (in->to_reg ? in->rm : in->reg);
        int src_hi_reg = nx->has_imm ? -1 : (nx->to_reg ? nx->rm : nx->reg);
        if (in->has_imm) {
            u32 imm_lo = (u32)in->imm;
            if (imm_lo < 4096U) {
                add_imm(0, is_sub ? 1 : 0, 1, dst_lo, dst_lo, imm_lo);
            } else {
                movimm(S0, imm_lo);
                add_reg(0, is_sub ? 1 : 0, 1, dst_lo, dst_lo, S0, 0);
            }
        } else {
            add_reg(0, is_sub ? 1 : 0, 1, dst_lo, dst_lo, src_lo_reg, 0);
        }
        int sets_hi = (live_next & F_NZCV) ? 1 : 0;
        int rhs_hi;
        if (nx->has_imm) {
            u32 imm_hi = (u32)nx->imm;
            if (imm_hi == 0) {
                rhs_hi = XZR;
            } else {
                movimm(S1, imm_hi);
                rhs_hi = S1;
            }
        } else {
            rhs_hi = src_hi_reg;
        }
        adc(0, is_sub ? 1 : 0, sets_hi, dst_hi, dst_hi, rhs_hi);
        if (sets_hi && !is_sub && (live_next & F_C))
            cfinv();
        return true;
    }

    // One 8-byte read would otherwise hide the completed ADD/SUB if the
    // second access faults. The caller must prove both operands share a page.
    if (live_next == 0 && tr_cpl == 3 && in->memop && nx->memop && pair_page_safe &&
        in->to_reg && nx->to_reg && !in->has_imm && !nx->has_imm &&
        !in->riprel && !in->no_base && in->no_index && !in->seg && !in->addr16 &&
        !nx->riprel && !nx->no_base && nx->no_index && !nx->seg && !nx->addr16 &&
        in->base == nx->base && nx->disp == in->disp + 4 &&
        in->reg != nx->reg && in->base != in->reg && in->base != nx->reg &&
        in->disp >= -256 && (in->disp < 256 || (!(in->disp & 7) && (in->disp >> 3) < 4096))) {
        int dst_lo = in->reg;
        int dst_hi = nx->reg;
        // Never use ARM64 x14/x15 here: in 64-bit long-mode compat (WOW64), x14/x15 hold architectural R14/R15.
        ldst(1, 8, S1, (Addr){.base = in->base, .imm = in->disp});
        logic_sh(1, 1, 0, S0, dst_lo, dst_hi, 0, 32);
        add_reg(1, is_sub ? 1 : 0, 0, S0, S0, S1, 0);
        mov_reg(0, dst_lo, S0);
        lsr_imm(1, dst_hi, S0, 32);
        return true;
    }

    return false;
}

// A fused pair has only the first instruction's PcMap entry. An immediate
// aligned displacement says nothing about the runtime base. Prove the whole
// span fits one page, or let the normal emitters keep both fault boundaries.
static bool t1_pair_in_page(int base, int index, int scale, i64 lo, unsigned span) {
    if (!(tr_const_gpr_mask & (1u << base)))
        return false;
    u64 addr = tr_const_gpr_val[base] + (u64)lo;
    if (index >= 0) {
        if (!(tr_const_gpr_mask & (1u << index))) {
            // A variable index scaled by 8 preserves 8-byte alignment, e.g.
            // two 4-byte members of an aligned array of pairs.
            return (1u << scale) >= span && !(addr & (span - 1u));
        }
        addr += tr_const_gpr_val[index] << scale;
    }
    return (addr & 0xfffu) <= 4096u - span;
}

static bool emit_peep_stack_and_mem_pair(const Insn *in, const Insn *nx) {
    if (tr_precise_flags)
        return false;
    int stk_sz = tr_compat ? 4 : 8;
    // The ordinary path of emit_stack_run is precisely where its page guard
    // failed. Never assume that path inherited a successful check.
    if ((in->op == OP_PUSH || in->op == OP_POP) &&
        !t1_pair_in_page(4, -1, 0, in->op == OP_PUSH ? -2 * stk_sz : 0, 2 * stk_sz))
        return false;
    // 3) PUSH r1; PUSH r2 -> stp r2, r1, [x4, #-(2*stk_sz)]!
    if (in->op == OP_PUSH && in->rm_reg && !in->has_imm && !in->sub && in->sz == stk_sz && in->rm != 4 &&
        nx->op == OP_PUSH && nx->rm_reg && !nx->has_imm && !nx->sub && nx->sz == stk_sz && nx->rm != 4) {
        E((tr_compat ? 0x29800000u : 0xA9800000u) | ((u32)-2 & 0x7fu) << 15 | (u32)in->rm << 10 | 4u << 5 | (u32)nx->rm);
        tr_zext8 &= (u16)~(1u << 4);
        tr_zext16 &= (u16)~(1u << 4);
        tr_const_gpr_mask &= (u16)~(1u << 4);
        return true;
    }
    // 4) POP r1; POP r2 -> ldp r1, r2, [x4], #(2*stk_sz) (r1 != r2 required by ARM64)
    if (in->op == OP_POP && in->rm_reg && !in->sub && in->sz == stk_sz && in->rm != 4 &&
        nx->op == OP_POP && nx->rm_reg && !nx->sub && nx->sz == stk_sz && nx->rm != 4 &&
        in->rm != nx->rm) {
        E((tr_compat ? 0x28C00000u : 0xA8C00000u) | (2u << 15) | (u32)nx->rm << 10 | 4u << 5 | (u32)in->rm);
        u16 clr = (u16)((1u << 4) | (1u << in->rm) | (1u << nx->rm));
        tr_zext8 &= (u16)~clr;
        tr_zext16 &= (u16)~clr;
        tr_const_gpr_mask &= (u16)~clr;
        return true;
    }
    // 5) POP r1; RET (incl. __stdcall ret imm16 in tr_compat) -> ldp r1, w16/x16, [x4], #(2*stk_sz) + RAS return
    if (in->op == OP_POP && in->rm_reg && !in->sub && in->sz == stk_sz && in->rm != 4 &&
        nx->op == OP_RET &&
        (nx->imm == 0 || (tr_compat && nx->imm > 0 && nx->imm < 4096 && (nx->imm & 3) == 0))) {
        bool use_l1_ret = use_native_l1(tr_cpl, tr_compat);
        u64 ret_miss_va = use_l1_ret
                              ? STUB(PRIV_VA + OFF_STUBS + STUB_OFF_RET_MISS_L1)
                              : STUB(tr_stub_ret_miss);
        AotStubId ret_sid = use_l1_ret ? AOT_STUB_RET_MISS_L1 : AOT_STUB_RET_MISS;
        E((tr_compat ? 0x28C00000u : 0xA8C00000u) | (2u << 15) | (u32)S0 << 10 | 4u << 5 | (u32)in->rm);
        if (nx->imm)
            add_imm(!tr_compat, 0, 0, 4, 4, (u32)nx->imm);
        if (cfg.no_return_prediction) {
            tr_aot_note_stub(tr_cc, ret_sid, false);
            b_rel((int)((i64)(ret_miss_va - tr_cc_va(tr_cc)) / 4));
        } else {
            E(0xA8C00000u | 2 << 15 | LR << 10 | RS << 5 | S1); // ldp x17, x30, [x26], #16
            logic_reg(1, 2, 0, S1, S1, S0);
            cbz(1, 1, S1, 2);
            ret_reg(LR);
            tr_aot_note_stub(tr_cc, ret_sid, false);
            b_rel((int)((i64)(ret_miss_va - tr_cc_va(tr_cc)) / 4));
        }
        tr_ad_page = ~0ULL;
        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
        ext_ymm_cache_reset();
        sse_mmx_cache_reset();
        return true;
    }
    // 6) Adjacent MOV [base(+idx*scale)+d], r1; MOV [base(+idx*scale)+d±sz], r2 -> STP/LDP (prologues/epilogues, structs & Bt4 son[cur*2..+1]).
    if (in->op == OP_MOV && nx->op == OP_MOV &&
        !in->has_imm && !nx->has_imm && !in->rm_reg && !nx->rm_reg &&
        in->sz == nx->sz && (in->sz == 4 || in->sz == 8) &&
        in->to_reg == nx->to_reg &&
        !in->riprel && !nx->riprel && !in->no_base && !nx->no_base &&
        in->no_index == nx->no_index &&
        (in->no_index || (in->index == nx->index && in->scale == nx->scale)) &&
        in->seg == 0 && nx->seg == 0 &&
        !(in->addr32 && !tr_compat) && !(nx->addr32 && !tr_compat) && !in->addr16 && !nx->addr16 &&
        in->base == nx->base &&
        (tr_cpl == 3 || in->base == 4 || in->base == 5)) {
        int sz = in->sz;
        bool fwd_pair = (nx->disp == in->disp + sz);
        bool rev_pair = in->no_index && (in->base == 4 || in->base == 5) && (in->disp == nx->disp + sz);
        if (fwd_pair || rev_pair) {
            i64 lo = fwd_pair ? in->disp : nx->disp;
            int rt1 = fwd_pair ? in->reg : nx->reg;
            int rt2 = fwd_pair ? nx->reg : in->reg;
            bool load = in->to_reg;
            bool ldp_ok = !load || (rt1 != rt2 && in->reg != in->base && nx->reg != in->base &&
                                    (in->no_index || (in->reg != in->index && nx->reg != in->index)));
            if (ldp_ok && (lo & (sz - 1)) == 0 && lo >= -64 * sz && lo <= 63 * sz &&
                t1_pair_in_page(in->base, in->no_index ? -1 : in->index, in->scale, lo, 2 * sz)) {
                int ea_reg = in->base;
                if (!in->no_index) {
                    add_reg(!tr_compat, 0, 0, S0, in->base, in->index, in->scale);
                    ea_reg = S0;
                }
                u32 imm7 = (u32)(lo / sz) & 0x7fu;
                u32 base_opc = sz == 8 ? (load ? 0xA9400000u : 0xA9000000u)
                                       : (load ? 0x29400000u : 0x29000000u);
                E(base_opc | imm7 << 15 | (u32)rt2 << 10 | (u32)ea_reg << 5 | (u32)rt1);
                if (load) {
                    u16 clr = (u16)((1u << rt1) | (1u << rt2));
                    tr_zext8 &= (u16)~clr;
                    tr_zext16 &= (u16)~clr;
                    tr_const_gpr_mask &= (u16)~clr;
                }
                return true;
            }
        }
    }
    return false;
}

static bool tr_try_emit_pmovmskb_jcc_t1(const Insn *list, int i, int count, const bool *is_target,
                                        const u8 *live_after, u32 **insn_arm) {
    if (!tr_opt_pmovmskb_shrn || tr_precise_flags || tr_is_fp_trap() || tr_sha1_rev_mask || i + 2 >= count)
        return false;
    const Insn *in0 = &list[i], *in1 = &list[i + 1], *in2 = &list[i + 2];
    if (is_target[i + 1] || is_target[i + 2] || in0->next != in1->rip || in1->next != in2->rip)
        return false;
    if (in2->op != OP_JCC || (in2->cc != 4 && in2->cc != 5) || live_after[i + 2] != 0)
        return false;
    int pm_rd = -1, pm_src = -1;
    bool pm_256 = false;
    if (!ext_is_pmovmskb_insn(in0, &pm_rd, &pm_src, &pm_256))
        return false;
    bool is_ztest = (in1->op == OP_ALU && in1->rm_reg && !in1->high_rm && (in1->sz == 4 || in1->sz == 8) &&
                     in1->rm == (u8)pm_rd &&
                     ((in1->sub == ALU_TEST && !in1->has_imm && !in1->high_reg && in1->reg == (u8)pm_rd) ||
                      (in1->sub == ALU_CMP && in1->has_imm && in1->imm == 0)));
    if (!is_ztest)
        return false;
    const Insn *prev_in = (i > 0 && list[i - 1].next == in0->rip) ? &list[i - 1] : NULL;
    bool known_mask = !is_target[i] && ext_prev_is_byte_mask_for(prev_in, pm_src, pm_256);
    int hi_vr = -1;
    ext_emit_pmovmskb_shrn_zero_test(pm_src, pm_256, known_mask, &hi_vr);
    mov_reg(0, pm_rd, XZR);
    if (ext_ymm_cache_has_dirty())
        ext_ymm_cache_flush_dirty();
    u32 *back = internal_target(in2->target, i + 2);
    int fwd = back ? -1 : forward_target_idx(in2->target, i + 2);
    u32 *direct = (back || fwd >= 0) ? NULL : try_direct_link_target(cur_key, cur_entry_rip, cur_page, in2->target, cur_single);
    if (in2->cc == 4) {
        i64 dd = direct ? (direct - tr_cc) : 0;
        if (direct && (dd < -(1 << 18) || dd >= (1 << 18)))
            direct = NULL;
        if (try_add_peel_fix(tr_cc, in2->target, 0)) {
            cbz(0, 1, S0, 0);
        } else if (back) {
            cbz(0, 1, S0, (int)(back - tr_cc));
        } else if (fwd >= 0) {
            add_fwd(tr_cc, fwd, 0);
            cbz(0, 1, S0, 0);
        } else if (direct) {
            cbz(0, 1, S0, (int)dd);
        } else {
            add_pending(tr_cc, in2->target, SVC_JCC, 0);
            cbz(0, 1, S0, 0);
        }
        ext_emit_pmovmskb_exact(pm_rd, pm_src, pm_256, hi_vr);
    } else {
        u32 *skip_nz = tr_cc;
        cbz(0, 1, S0, 0);
        ext_emit_pmovmskb_exact(pm_rd, pm_src, pm_256, hi_vr);
        if (try_add_peel_fix(tr_cc, in2->target, 1)) {
            b_rel(0);
        } else if (back) {
            b_rel((int)(back - tr_cc));
        } else if (fwd >= 0) {
            add_fwd(tr_cc, fwd, 1);
            b_rel(0);
        } else {
            i64 bd = direct ? (direct - tr_cc) : 0;
            if (direct && bd >= -(1 << 25) && bd < (1 << 25)) {
                b_rel((int)bd);
            } else {
                u32 *svc_site = tr_cc;
                svc(SVC_DIRECT);
                tr_aot_note_cc_branch(svc_site, AOT_CC_DIRECT, tr_cc);
                stub_lit(in2->target);
            }
        }
        *skip_nz |= ((u32)(tr_cc - skip_nz) & 0x7ffffu) << 5;
    }
    tr_zext8 &= (u16)~(1u << pm_rd);
    tr_zext16 &= (u16)~(1u << pm_rd);
    tr_const_gpr_mask &= (u16)~(1u << pm_rd);
    insn_arm[i + 1] = insn_arm[i];
    insn_arm[i + 2] = insn_arm[i];
    return true;
}

static bool emit_peep_add_sub_imm(int sf, int rd, int rs, u64 add_eff) {
    u64 mask = sf ? ~0ULL : 0xffffffffULL;
    u64 pos = add_eff & mask;
    u64 neg = (0ULL - add_eff) & mask;
    if (pos < 4096ULL) {
        add_imm(sf, 0, 0, rd, rs, (u32)pos);
        return true;
    }
    if (pos <= 0xfff000ULL && (pos & 0xfffULL) == 0) {
        add_imm_lsl12(sf, 0, 0, rd, rs, (u32)(pos >> 12));
        return true;
    }
    if (neg < 4096ULL) {
        add_imm(sf, 1, 0, rd, rs, (u32)neg);
        return true;
    }
    if (neg <= 0xfff000ULL && (neg & 0xfffULL) == 0) {
        add_imm_lsl12(sf, 1, 0, rd, rs, (u32)(neg >> 12));
        return true;
    }
    return false;
}

bool tr_try_emit_mov_reg_op(const Insn *in, const Insn *nx, int live_in, int live_nx) {
    if (tr_precise_flags || live_in != 0 || live_nx != 0)
        return false;
    if (in->op != OP_MOV || !in->rm_reg || in->memop || in->has_imm ||
        in->high_rm || in->high_reg || (in->sz != 4 && in->sz != 8))
        return false;
    int rd = in->to_reg ? in->reg : in->rm;
    int rs = in->to_reg ? in->rm : in->reg;
    int sf = (in->sz == 8);
    if (nx->op == OP_SHIFT) {
        if (!nx->rm_reg || nx->high_rm || !nx->has_imm || nx->sz != in->sz || nx->rm != rd)
            return false;
        u32 amt = (u32)nx->imm & (u32)(in->sz * 8 - 1);
        if (amt == 0) {
            if (nx->sub == SH_SHL || nx->sub == SH_SAL || nx->sub == SH_SHR ||
                nx->sub == SH_SAR || nx->sub == SH_ROR || nx->sub == SH_ROL) {
                mov_reg(sf, rd, rs);
                return true;
            }
            return false;
        }
        switch (nx->sub) {
            case SH_SHL:
            case SH_SAL:
                lsl_imm(sf, rd, rs, (int)amt);
                return true;
            case SH_SHR:
                lsr_imm(sf, rd, rs, (int)amt);
                return true;
            case SH_SAR:
                asr_imm(sf, rd, rs, (int)amt);
                return true;
            case SH_ROR:
                extr(sf, rd, rs, rs, (int)amt);
                return true;
            case SH_ROL:
                extr(sf, rd, rs, rs, in->sz * 8 - (int)amt);
                return true;
            default:
                return false;
        }
    }
    if (nx->op == OP_ALU) {
        if (!nx->rm_reg || nx->memop || nx->high_rm || nx->high_reg || nx->sz != in->sz)
            return false;
        int nx_dst = nx->has_imm ? nx->rm : (nx->to_reg ? nx->reg : nx->rm);
        if (nx_dst != rd)
            return false;
        if (nx->sub != ALU_ADD && nx->sub != ALU_SUB &&
            nx->sub != ALU_AND && nx->sub != ALU_OR && nx->sub != ALU_XOR)
            return false;
        if (!nx->has_imm) {
            int nx_src = nx->to_reg ? nx->rm : nx->reg;
            int src = (nx_src == rd) ? rs : nx_src;
            switch (nx->sub) {
                case ALU_ADD: add_reg(sf, 0, 0, rd, rs, src, 0); return true;
                case ALU_SUB: add_reg(sf, 1, 0, rd, rs, src, 0); return true;
                case ALU_AND: logic_reg(sf, 0, 0, rd, rs, src); return true;
                case ALU_OR:  logic_reg(sf, 1, 0, rd, rs, src); return true;
                case ALU_XOR: logic_reg(sf, 2, 0, rd, rs, src); return true;
                default: return false;
            }
        }
        u64 uimm = sf ? (u64)nx->imm : (u64)(u32)nx->imm;
        if (nx->sub == ALU_ADD || nx->sub == ALU_SUB) {
            u64 eff = (nx->sub == ALU_ADD) ? uimm : (0ULL - uimm);
            return emit_peep_add_sub_imm(sf, rd, rs, eff);
        }
        u32 enc = 0;
        if (!logimm(uimm, sf, &enc))
            return false;
        u32 opc = nx->sub == ALU_OR ? 1u : nx->sub == ALU_XOR ? 2u : 0u;
        E((u32)sf << 31 | opc << 29 | 0x12000000u | enc | ((u32)rs << 5) | (u32)rd);
        return true;
    }
    return false;
}

bool tr_try_emit_shift_alu(const Insn *in, const Insn *nx, int live_in, int live_nx) {
    if (tr_precise_flags || live_in != 0 || live_nx != 0)
        return false;
    if (in->op != OP_SHIFT || !in->rm_reg || in->high_rm || !in->has_imm || (in->sz != 4 && in->sz != 8))
        return false;
    int sf = (in->sz == 8);
    u32 amt = (u32)in->imm & (u32)(sf ? 63 : 31);
    if (amt == 0)
        return false;
    int sh;
    switch (in->sub) {
        case SH_SHL:
        case SH_SAL: sh = 0; break;
        case SH_SHR: sh = 1; break;
        case SH_SAR: sh = 2; break;
        case SH_ROR: sh = 3; break;
        default: return false;
    }
    if (nx->op != OP_ALU || !nx->rm_reg || nx->memop || nx->has_imm ||
        nx->high_rm || nx->high_reg || nx->sz != in->sz)
        return false;
    int dst = nx->to_reg ? nx->reg : nx->rm;
    int src = nx->to_reg ? nx->rm : nx->reg;
    if (dst != in->rm || src == dst)
        return false;
    if (nx->sub == ALU_ADD) {
        if (sh == 3)
            return false;
        add_reg_sh(sf, 0, 0, dst, src, dst, sh, (int)amt);
        return true;
    }
    if (nx->sub == ALU_AND || nx->sub == ALU_OR || nx->sub == ALU_XOR) {
        u32 opc = nx->sub == ALU_OR ? 1u : nx->sub == ALU_XOR ? 2u : 0u;
        logic_sh(sf, (int)opc, 0, dst, src, dst, sh, (int)amt);
        return true;
    }
    return false;
}

// ---- Runs of pushes or of pops ----
// Each push and pop moves rsp with write-back, so a prologue or epilogue is one long chain through x4. A run instead goes through
// offsets from rsp as it was, then moves rsp once. It stays exact by taking that path only when the run lies in one page, checked
// when it runs, and by touching first the slot the first instruction touches: if that faults nothing has changed, which is the first
// instruction's own state, and if it doesn't the rest of the page can't fault. Its words come before the run's ordinary code, which
// is the path otherwise, so the PC map puts them all on the first instruction, and the ordinary code keeps every instruction's boundary.
enum { RUN_MAX = 16 };

static bool run_push(const Insn *in) {
    return in->op == OP_PUSH && in->rm_reg && !in->sub && !in->has_imm && in->sz == 8 && in->rm != 4 && !in->seg;
}
static bool run_pop(const Insn *in) {
    return in->op == OP_POP && in->rm_reg && !in->sub && in->sz == 8 && in->rm != 4 && !in->seg;
}
static bool run_rsp_copy(const Insn *in) { // mov %rsp, r64
    return in->op == OP_MOV && in->rm_reg && !in->has_imm && in->sz == 8 &&
           (in->to_reg ? in->rm : in->reg) == 4 && (in->to_reg ? in->reg : in->rm) != 4;
}

// How many instructions from here make a run: two or more pushes, with copies of rsp among them, or two or more pops.
static int stack_run_len(const Insn *list, int idx, int count, const bool *is_target, int t2_head_i) {
    int n = count - idx;
    if (tr_compat || n < 2)
        return 0;
    if (run_pop(&list[idx])) {
        int k = 1;
        while (k < n && k < RUN_MAX && !is_target[idx + k] && idx + k != t2_head_i &&
               list[idx + k].rip == list[idx + k - 1].next && run_pop(&list[idx + k]))
            k++;
        return k >= 2 ? k : 0;
    }
    if (!run_push(&list[idx]))
        return 0;
    u32 written = 0; // registers a copy of rsp has set: a later push of one reads the new value, so the run stops before it
    int k = 0, pushes = 0, last_push = 0;
    for (; k < n && k < RUN_MAX; k++) {
        if (k > 0 && (is_target[idx + k] || idx + k == t2_head_i || list[idx + k].rip != list[idx + k - 1].next))
            break;
        if (run_push(&list[idx + k])) {
            if ((written >> list[idx + k].rm) & 1u)
                break;
            pushes++;
            last_push = k + 1;
        } else if (run_rsp_copy(&list[idx + k])) {
            written |= 1u << (list[idx + k].to_reg ? list[idx + k].reg : list[idx + k].rm);
        } else {
            break;
        }
    }
    return pushes >= 2 ? last_push : 0; // a trailing copy stays out: it can go with the next instruction as usual
}

// The fast path for a run of len instructions, then a branch to the ordinary code. Returns the branch to patch with the run's end.
static u32 *emit_stack_run(const Insn *list, int len) {
    bool pop = list[0].op == OP_POP;
    int total = 0;
    for (int k = 0; k < len; k++)
        total += run_rsp_copy(&list[k]) ? 0 : 8;
    // Same page: the lowest and highest bytes the run touches.
    if (pop) {
        add_imm(1, 0, 0, S0, 4, (u32)total - 1);
        logic_reg(1, 2, 0, S0, S0, 4);
    } else {
        add_imm(1, 1, 0, S0, 4, (u32)total);
        add_imm(1, 1, 0, S1, 4, 1);
        logic_reg(1, 2, 0, S0, S0, S1);
    }
    lsr_imm(1, S0, S0, 12);
    u32 *other_page = tr_cc;
    cbz(1, 1, S0, 0);
    int off = 0;
    for (int k = 0; k < len; k++) { // in order: x86's stores go out in this order, and the first is the slot the first instruction touches
        if (run_rsp_copy(&list[k]))
            continue;
        if (pop) {
            ldst(1, 8, list[k].rm, (Addr){.base = 4, .imm = off});
            off += 8;
        } else {
            off += 8;
            ldst(0, 8, list[k].rm, (Addr){.base = 4, .imm = -off});
        }
    }
    off = 0;
    for (int k = 0; k < len; k++) { // registers last, so a store the monitor restarts from the first instruction reads them as they were
        if (run_rsp_copy(&list[k]))
            add_imm(1, 1, 0, list[k].to_reg ? list[k].reg : list[k].rm, 4, (u32)off);
        else
            off += 8;
    }
    add_imm(1, pop ? 0 : 1, 0, 4, 4, (u32)total);
    u32 *done = tr_cc;
    b_rel(0);
    *other_page |= ((u32)(tr_cc - other_page) & 0x7ffffu) << 5;
    return done;
}

typedef struct {
    int count;
    int t2_head_i;
    u32 t2_patch_off; // relative to block start, or ~0U
    u32 pcm_written;
    u16 aot_t2_patch_off, aot_t2_head_off, aot_t2_min_off, aot_t2_span_bytes;
    u64 t2_head_rip;
    T2RegionPages t2_rp;
    bool t2_rp_ok;
    bool t2_no_aot;
    bool overflow;
} ColdEmitOut;

static bool ymm_op_drops_cache(const Insn *in) {
    u8 op = in->op;
    if (op == OP_EXT)
        return ext_insn_ymm_slot_limit(in) == 0;
    return op == OP_SSE || op == OP_X87 || op == OP_LDMXCSR || op == OP_STMXCSR ||
           op == OP_FXSAVE || op == OP_FXRSTOR || op == OP_STRING ||
           op == OP_JCC || op == OP_JRCXZ || op == OP_JMP ||
           op == OP_JMPI || op == OP_CALL || op == OP_CALLI || op == OP_RET ||
           op == OP_FAR || is_monitor_or_stop_op(op);
}

// O(N) backward pass over [ph_lo..ph_hi] computing per-instruction Belady next-use distances
// and rewrite-before-flush masks for YMM8..15.
static void compute_ymm_hints(const Insn *list, int ph_lo, int ph_hi, const bool *is_target,
                              int loop_L, u8 ph_kind, YmmInsnHint *hints) {
    u16 next_rd[8], next_wr[8];
    for (int r = 0; r < 8; r++) {
        next_rd[r] = 0xFFFFu;
        next_wr[r] = 0xFFFFu;
    }
    for (int i = ph_hi; i >= ph_lo; i--) {
        const Insn *in = &list[i];
        u8 rw_mask = 0;
        for (int r = 0; r < 8; r++) {
            hints[i].next_use[r] = next_rd[r];
            if (next_wr[r] <= 11u)
                rw_mask |= (u8)(1u << r);
        }
        hints[i].rewrite_mask = rw_mask;

        for (int r = 0; r < 8; r++) {
            if (next_rd[r] < 0xFFFEu) next_rd[r]++;
            if (next_wr[r] < 0xFFFEu) next_wr[r]++;
        }

        if (ymm_op_drops_cache(in)) {
            for (int r = 0; r < 8; r++) {
                next_rd[r] = 0xFFFFu;
                next_wr[r] = 0xFFFFu;
            }
        } else if (in->op == OP_EXT) {
            u16 rd16 = 0, wr16 = 0;
            ext_insn_ymm_rw(in, &rd16, &wr16);
            u8 rd = (u8)(rd16 >> 8);
            u8 wr = (u8)(wr16 >> 8);
            for (int r = 0; r < 8; r++) {
                if ((wr >> r) & 1u)
                    next_rd[r] = 0xFFFFu;
                if ((rd >> r) & 1u)
                    next_rd[r] = 1u;
                if ((wr >> r) & 1u)
                    next_wr[r] = 1u;
            }
        }
        if (!ext_insn_is_cache_safe_nonfaulting(in)) {
            for (int r = 0; r < 8; r++)
                next_wr[r] = 0xFFFFu;
        }
        bool cfg_join = (is_target[i] && !(i == loop_L && ph_kind == 2)) ||
                        (i > ph_lo && (is_uncond_term_op(list[i - 1].op) || list[i - 1].next != in->rip));
        if (cfg_join) {
            for (int r = 0; r < 8; r++) {
                next_rd[r] = 0xFFFFu;
                next_wr[r] = 0xFFFFu;
            }
        }
    }
}

static bool find_unique_ymm_loop(const Insn *list, int count, const int *tgt_idx, const int *fall_idx,
                                 int *out_L, int *out_R) {
    int L = -1, R = -1;
    int back_cnt = 0;
    for (int i = 0; i < count; i++) {
        u8 op = list[i].op;
        if (op == OP_JCC || op == OP_JRCXZ || op == OP_JMP) {
            int t = tgt_idx[i];
            if (t >= 0 && t <= i) {
                if (L < 0) L = t;
                else if (t != L) return false;
                if (i > R) R = i;
                back_cnt++;
            }
        }
        if (i + 1 < count && !is_uncond_term_op(op) && list[i].next != list[i + 1].rip) {
            int f = fall_idx[i];
            if (f >= 0 && f <= i) {
                if (L < 0) L = f;
                else if (f != L) return false;
                if (i > R) R = i;
                back_cnt++;
            }
        }
    }
    if (L < 0 || R < L || back_cnt <= 0 || back_cnt > 16)
        return false;
    int body_len = R - L + 1;
    if (body_len < 2 || body_len > 64)
        return false;
    for (int i = 0; i < L; i++) {
        int t = tgt_idx[i], f = fall_idx[i];
        if ((t > L && t <= R) || (f > L && f <= R))
            return false;
    }
    for (int k = L; k <= R; k++) {
        u8 op = list[k].op;
        if (op == OP_CALL || op == OP_CALLI || op == OP_JMPI || op == OP_RET ||
            op == OP_SSE || op == OP_X87 || op == OP_LDMXCSR || op == OP_STMXCSR ||
            op == OP_FXSAVE || op == OP_FXRSTOR || op == OP_STRING ||
            op == OP_PUSH || op == OP_POP || op == OP_PUSHA || op == OP_LEAVE ||
            op == OP_ENTER || op == OP_POPF || op == OP_BAD || op == OP_UD ||
            op == OP_FAR || is_monitor_or_stop_op(op))
            return false;
    }
    *out_L = L;
    *out_R = R;
    return true;
}

// Detect live-in (loop-carried / loop-invariant) YMM8..15 registers inside a unique inner loop
// [loop_L..loop_R] that can be pinned CLEAN (write-through) across Pass 1 iterations.
static int detect_peel_ymm_loop(const Insn *list, int loop_L, int loop_R, const bool *is_target,
                                u8 *out_regs, bool *out_wrote256) {
    *out_wrote256 = false;
    bool prefix_vex = false;
    bool prefix_wrote256 = false;
    for (int k = loop_L; k <= loop_R; k++) {
        if (k > loop_L && is_target[k])
            break;
        const Insn *kin = &list[k];
        if (ext_insn_is_vex_avx(kin)) {
            prefix_vex = true;
            if (ext_insn_writes_256_public(kin))
                prefix_wrote256 = true;
        }
        u8 op = kin->op;
        if (op == OP_JCC || op == OP_JRCXZ || op == OP_JMP || is_uncond_term_op(op))
            break;
    }
    if (!prefix_vex)
        return 0;

    int max_slots = 6;
    u8 uncond_killed = 0;
    u8 live_in = 0;
    u8 any_y8_15 = 0;
    u16 rd_cnt[8] = {0}, wr_cnt[8] = {0};
    bool prefix_open = true;

    for (int k = loop_L; k <= loop_R; k++) {
        const Insn *kin = &list[k];
        if (k > loop_L && is_target[k])
            prefix_open = false;
        if (kin->op == OP_EXT) {
            int keep = ext_insn_ymm_slot_limit(kin);
            if (keep < max_slots)
                max_slots = keep;
            if (max_slots == 0)
                return 0;
            u16 rd16 = 0, wr16 = 0;
            ext_insn_ymm_rw(kin, &rd16, &wr16);
            u8 rd = (u8)(rd16 >> 8), wr = (u8)(wr16 >> 8);
            any_y8_15 |= (u8)(rd | wr);
            for (int r = 0; r < 8; r++) {
                if ((rd >> r) & 1u) {
                    rd_cnt[r]++;
                    if (!((uncond_killed >> r) & 1u))
                        live_in |= (u8)(1u << r);
                }
                if ((wr >> r) & 1u) {
                    wr_cnt[r]++;
                    if (prefix_open)
                        uncond_killed |= (u8)(1u << r);
                }
            }
        }
        u8 op = kin->op;
        if (op == OP_JCC || op == OP_JRCXZ || op == OP_JMP)
            prefix_open = false;
    }

    if (max_slots <= 0)
        return 0;
    if (!live_in) {
        if (prefix_wrote256 && any_y8_15)
            *out_wrote256 = true;
        return 0;
    }

    // Rank live-in registers by read frequency (ties: read-only constants first).
    u8 order[8];
    int ncand = 0;
    for (int r = 0; r < 8; r++) {
        if ((live_in >> r) & 1u)
            order[ncand++] = (u8)r;
    }
    for (int a = 0; a < ncand; a++) {
        for (int b = a + 1; b < ncand; b++) {
            int ra = order[a], rb = order[b];
            bool b_better = (rd_cnt[rb] > rd_cnt[ra]) ||
                            (rd_cnt[rb] == rd_cnt[ra] && wr_cnt[rb] == 0 && wr_cnt[ra] > 0);
            if (b_better) {
                order[a] = (u8)rb;
                order[b] = (u8)ra;
            }
        }
    }

    int cnt = ncand < max_slots ? ncand : max_slots;
    while (cnt > 0) {
        u8 pin_bits = 0;
        for (int s = 0; s < cnt; s++)
            pin_bits |= (u8)(1u << order[s]);
        int dyn_avail = max_slots - cnt;
        bool slack_ok = true;
        for (int k = loop_L; k <= loop_R; k++) {
            if (ext_insn_peel_dyn_need(&list[k], pin_bits) > dyn_avail) {
                slack_ok = false;
                break;
            }
        }
        if (slack_ok)
            break;
        cnt--;
    }

    for (int s = 0; s < cnt; s++)
        out_regs[s] = (u8)(8 + order[s]);
    *out_wrote256 = prefix_wrote256;
    return cnt;
}

static void emit_direct_exit(u64 target_rip, const Insn *from_in) {
    u32 *direct = (!is_monitor_or_stop_op(from_in->op) && from_in->op != OP_POPF)
                      ? try_direct_link_target(cur_key, cur_entry_rip, cur_page, target_rip, cur_single)
                      : NULL;
    i64 dd = direct ? (direct - tr_cc) : 0;
    if (direct && dd >= -(1 << 25) && dd < (1 << 25)) {
        b_rel((int)dd);
    } else {
        u32 *svc_site = tr_cc;
        svc(SVC_DIRECT);
        tr_aot_note_cc_branch(svc_site, AOT_CC_DIRECT, tr_cc);
        stub_lit(target_rip);
    }
}

static _Thread_local YmmInsnHint tr_ymm_hints[MAX_INSNS];

// Shared cold emission engine: writes ARM64 into `start` (either live cc_base or thread-local ParScratch.code)
// and PcMap into `pcm_dst[0..pcm_cap)`. Zero shared mutable global writes when `tr_par_active == true`.
static void emit_cold_block(int view, int key, u64 rip, u64 page, int cpl, bool single, u64 frame0, u64 frame1,
                            Insn *list, int count, u32 *start, u32 code_cap,
                            PcMap *pcm_dst, u32 pcm_cap, BlockStatsDelta *sdelta, ColdEmitOut *out) {
    memset(out, 0, sizeof *out);
    out->t2_head_i = -1;
    out->t2_patch_off = ~0U;
    out->aot_t2_patch_off = AOT_NO_PATCH_WORD;
    block_stats_reset(sdelta);

    tr_cc = start;
    Insn *last = &list[count - 1];
    bool fallthrough_end = !(last->op == OP_JMP || last->op == OP_JMPI || last->op == OP_RET || last->op == OP_BAD ||
                             last->op == OP_UD || last->op == OP_IRET);
    block_insns = list;
    insn_total = count;
    pend_count = 0;
    fwd_count = 0;
    peel_fix_count = 0;
    tr_peel_pass0 = false;
    tr_peel_loop_rip = 0;
    tr_peel_phase_lo = 0;
    tr_ad_page = ~0ULL;
    if (tr_aot_active && !single && frame1 == ~0ULL && !cfg.profile_compile_inputs &&
        !tr_vm3d_vsync_patched && !vm3d_hwvsync_page_has_hook(page) &&
        dse_vm3d_vsync_fix_enabled() == tr_aot_vm3d_vsync_fix &&
        vm3d_hwvsync_enabled() == tr_aot_vm3d_hwvsync) {
        tr_aot_block_start = start;
        aot_capture_begin(&tr_aot_cap);
    } else {
        tr_aot_cap.active = false;
    }
    if (native_dag && !single && count > 0 && count < MAX_INSNS && frame1 == ~0ULL) {
        expand_forward_dag(list, &count, key, rip, page);
        if (tr_vm3d_vsync_patched)
            tr_aot_cap.ineligible = true;
        insn_total = count;
        last = &list[count - 1];
        fallthrough_end = !is_uncond_term_op(last->op);
    }
    out->count = count;
    cur_key = key;
    cur_entry_rip = rip;
    cur_page = page;
    cur_single = single;
    tr_single_step = single;
    l1_miss_count = 0;
    pic_site_count = 0;
    tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
    ext_ymm_cache_reset();
    sse_mmx_cache_reset();
    ext_sha1_reset();

    int tgt_idx[MAX_INSNS], fall_idx[MAX_INSNS];
    u8 ext_tgt_live[MAX_INSNS], ext_fall_live[MAX_INSNS];
    bool is_target[MAX_INSNS];
    memset(is_target, 0, (size_t)count * sizeof(bool));
    for (int i = 0; i < count; i++) {
        const Insn *in = &list[i];
        tgt_idx[i] = -1;
        fall_idx[i] = -1;
        ext_tgt_live[i] = 0;
        ext_fall_live[i] = 0;
        if (in->op == OP_JCC || in->op == OP_JRCXZ || in->op == OP_JMP) {
            int ti = idx_of_rip(list, count, in->target);
            tgt_idx[i] = ti;
            if (ti >= 0)
                is_target[ti] = true;
            else
                ext_tgt_live[i] = (u8)flags_needed_at(in->target, page, in->op == OP_JMP ? 3 : 2, list, count);
        } else if (in->op == OP_CALL) {
            if (!tr_precise_flags && (in->target & ~0xfffULL) == page && ((in->target + 15) & ~0xfffULL) == page)
                ext_tgt_live[i] = (u8)flags_needed_at(in->target, page, 2, list, count);
            else
                ext_tgt_live[i] = F_ARITH;
        }
        if (!is_uncond_term_op(in->op)) {
            if (i + 1 < count && list[i + 1].rip == in->next) {
                fall_idx[i] = i + 1;
            } else {
                int fi = idx_of_rip(list, count, in->next);
                fall_idx[i] = fi;
                if (fi >= 0)
                    is_target[fi] = true;
                else
                    ext_fall_live[i] = (u8)flags_needed_at(in->next, page, 3, list, count);
            }
        }
        if (i > 0 && (is_uncond_term_op(list[i - 1].op) || list[i - 1].next != in->rip))
            is_target[i] = true;
    }

    u8 live_after[MAX_INSNS];
    u8 live_before[MAX_INSNS];
    if (cfg.all_flags_live) {
        memset(live_after, F_ARITH, (size_t)count);
        memset(live_before, F_ARITH, (size_t)count);
    } else {
        memset(live_after, 0, (size_t)count);
        memset(live_before, 0, (size_t)count);
        bool changed = true;
        for (int pass = 0; pass < 8 && changed; pass++) {
            changed = false;
            for (int i = count - 1; i >= 0; i--) {
                const Insn *in = &list[i];
                u8 out_f;
                if (in->op == OP_JMP) {
                    out_f = tgt_idx[i] >= 0 ? live_before[tgt_idx[i]] : ext_tgt_live[i];
                } else if (is_uncond_term_op(in->op) || in->op == OP_CALLI) {
                    out_f = F_ARITH;
                } else if (in->op == OP_CALL) {
                    out_f = ext_tgt_live[i];
                } else if (in->op == OP_JCC || in->op == OP_JRCXZ) {
                    u8 f = fall_idx[i] >= 0 ? live_before[fall_idx[i]] : ext_fall_live[i];
                    u8 t = tgt_idx[i] >= 0 ? live_before[tgt_idx[i]] : ext_tgt_live[i];
                    out_f = f | t;
                } else {
                    out_f = fall_idx[i] >= 0 ? live_before[fall_idx[i]] : ext_fall_live[i];
                }
                u8 lb = (u8)((out_f & ~in->writes) | insn_reads(in));
                if (out_f != live_after[i] || lb != live_before[i]) {
                    live_after[i] = out_f;
                    live_before[i] = lb;
                    changed = true;
                }
            }
        }
        if (changed) {
            memset(live_after, F_ARITH, (size_t)count);
            memset(live_before, F_ARITH, (size_t)count);
        }
    }

    int t2_head_i = -1;
    T2RegionPages t2_rp;
    memset(&t2_rp, 0, sizeof t2_rp);
    bool t2_rp_ok = false;
    cur_t2_ic_cnt = 0;
    if (!single && !tr_vm3d_vsync_patched && !vm3d_hwvsync_page_has_hook(page) && (cpl == 3 || t2_eager_mode()) &&
        frame0 != ~0ULL && frame0 < cfg.ram_size &&
        !tr_precise_flags && !cfg.all_flags_live && !cfg.profile_compile_inputs) {
        if (frame1 == ~0ULL) {
            t2_head_i = t2_find_clean_loop(list, count, tgt_idx, page);
            if (t2_head_i < 0 && t2_probe_multipage_loop(view, key, list, count, page, frame0, frame1, cpl, &t2_rp)) {
                t2_head_i = 0;
                t2_rp_ok = true;
            }
            if (t2_head_i < 0)
                t2_head_i = t2_find_acyclic_candidate(list, count, page);
        } else if (frame1 < cfg.ram_size && !frame_allows_hot_smc(frame1, cpl, tr_compat)) {
            if (t2_multipage_enabled() && count >= 2 && list[count - 1].next > page + 4096ULL)
                t2_head_i = t2_find_clean_loop(list, count, tgt_idx, page);
            if (t2_head_i < 0 && t2_probe_multipage_loop(view, key, list, count, page, frame0, frame1, cpl, &t2_rp)) {
                t2_head_i = 0;
                t2_rp_ok = true;
            }
        }
        if (t2_head_i >= 0 && !t2_rp_ok) {
            t2_rp_ok = t2_build_region_pages(list, count, tgt_idx, t2_head_i, view, page, frame0, frame1, cpl, &t2_rp);
            if (!t2_rp_ok || tr_vm3d_vsync_patched) {
                t2_rp_ok = false;
                t2_head_i = -1;
                if (tr_vm3d_vsync_patched)
                    tr_aot_cap.ineligible = true;
            }
        }
        if (t2_head_i >= 0 && t2_rp_ok) {
            for (u8 k = 0; k < t2_rp.ic_cnt && k < T2_MAX_IC_SITES; k++)
                cur_t2_ic_rips[cur_t2_ic_cnt++] = t2_rp.ic[k].site_rip;
        }
    }
    out->t2_head_i = t2_head_i;
    u32 t2_patch_off = ~0U;
    if (ctx_ptr->vcpu_count > 1 || t2_head_i == 0) // a kill or Tier-2 OSR patches the entry NOP atomically
        E(WORD_NOP);
    if (t2_head_i == 0)
        t2_patch_off = 0U;

    u8 peel_ymm_regs[6] = {0};
    int peel_ymm_cnt = 0;
    bool peel_ymm_wrote256 = false;
    int loop_L = -1, loop_R = -1;
    bool peel_self_loop = false;
    if (tr_opt_ymm_cache && !single && !tr_compat && tr_avx_cap && tr_avx_active && !tr_is_fp_trap() &&
        find_unique_ymm_loop(list, count, tgt_idx, fall_idx, &loop_L, &loop_R) &&
        (!pcm_cap || (u32)(count + (loop_R - loop_L + 1) + 8) <= pcm_cap)) {
        peel_ymm_cnt = detect_peel_ymm_loop(list, loop_L, loop_R, is_target, peel_ymm_regs, &peel_ymm_wrote256);
        if (peel_ymm_cnt > 0 || peel_ymm_wrote256)
            peel_self_loop = true;
    }

    typedef struct {
        int lo, hi;
        u8 kind; // 0 = normal/prologue, 1 = peel_pass0, 2 = peel_pass1, 3 = epilogue
    } TrPhase;
    TrPhase phases[4];
    int nphases = 0;
    if (peel_self_loop) {
        if (loop_L > 0)
            phases[nphases++] = (TrPhase){0, loop_L - 1, 0};
        phases[nphases++] = (TrPhase){loop_L, loop_R, 1};
        phases[nphases++] = (TrPhase){loop_L, loop_R, 2};
        if (loop_R + 1 < count)
            phases[nphases++] = (TrPhase){loop_R + 1, count - 1, 3};
    } else {
        phases[nphases++] = (TrPhase){0, count - 1, 0};
    }

    u32 pcm_n = 0;
    int pcmap_suppress_until = -1;
    tr_alignment_forget();
    u32 *run_done = NULL;
    int run_end = -1;
    u32 *ymm_last_pcmap_cc = NULL;
    for (int ph = 0; ph < nphases; ph++) {
        int ph_lo = phases[ph].lo, ph_hi = phases[ph].hi;
        u8 ph_kind = phases[ph].kind;
        tr_peel_pass0 = (ph_kind == 1);
        tr_peel_loop_rip = (ph_kind == 1) ? list[loop_L].rip : 0;
        tr_peel_phase_lo = ph_lo;

        if (tr_opt_ymm_cache && !single && !tr_compat && tr_avx_cap && tr_avx_active && !tr_is_fp_trap())
            compute_ymm_hints(list, ph_lo, ph_hi, is_target, loop_L, ph_kind, tr_ymm_hints);

        if (ph_kind == 2) {
            u32 *preload_entry = tr_cc;
            for (int pf = 0; pf < peel_fix_count; pf++)
                fix(peel_fix[pf].site, peel_fix[pf].form, preload_entry);
            peel_fix_count = 0;
            if (peel_ymm_cnt > 0 || peel_ymm_wrote256) {
                if (peel_ymm_cnt > 0 || ((((u32)(tr_cc - start)) & 15u) != 0)) {
                    if (pcm_cap && pcm_n >= pcm_cap) {
                        tr_peel_pass0 = false; tr_peel_loop_rip = 0; tr_peel_phase_lo = 0;
                        out->overflow = true;
                        return;
                    }
                    pcm_dst[pcm_n].arm_word = (u16)(preload_entry - start);
                    pcm_dst[pcm_n].rip_off = (u16)(list[loop_L].rip - rip);
                    pcm_n++;
                }
                if (peel_ymm_cnt > 0)
                    ext_ymm_cache_emit_preload(peel_ymm_regs, peel_ymm_cnt);
                while ((((u32)(tr_cc - start)) & 15u) != 0)
                    E(WORD_NOP); // 64B cache-line-align Pass 1 hot loop header (fast_entry) relative to start
            }
            tr_ad_page = ~0ULL;
            tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
            pcmap_suppress_until = -1;
            tr_alignment_forget();
            sse_mmx_cache_reset();
            ext_sha1_reset();
            if (peel_ymm_cnt > 0 || peel_ymm_wrote256)
                ext_ymm_cache_pin_loop(peel_ymm_regs, peel_ymm_cnt, peel_ymm_wrote256);
            else
                ext_ymm_cache_reset();
            run_done = NULL;
            run_end = -1;
            ymm_last_pcmap_cc = NULL;
        } else if (ph_kind == 3 && peel_self_loop) {
            tr_ad_page = ~0ULL;
            tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
            pcmap_suppress_until = -1;
            tr_alignment_forget();
            ext_ymm_cache_reset();
            sse_mmx_cache_reset();
            ext_sha1_reset();
            run_done = NULL;
            run_end = -1;
            ymm_last_pcmap_cc = NULL;
        }

        for (int i = ph_lo; i <= ph_hi; i++) {
            if (code_cap && (u32)(tr_cc - start) + 1024U >= code_cap) {
                tr_peel_pass0 = false; tr_peel_loop_rip = 0; tr_peel_phase_lo = 0;
                out->overflow = true;
                return;
            }
            if (i == run_end) {
                *run_done |= (u32)(tr_cc - run_done) & 0x3ffffffu;
                run_done = NULL;
            }
            const Insn *in = &list[i];
            bool prev_fell_through = i > ph_lo && !is_uncond_term_op(list[i - 1].op) && list[i - 1].next == in->rip;
            if (is_target[i] && !(ph_kind == 2 && i == loop_L)) {
                if (prev_fell_through) {
                    if (tr_sha1_rev_mask)
                        ext_sha1_rev_flush_all();
                    if (ext_ymm_cache_has_dirty())
                        ext_ymm_cache_flush_dirty();
                }
                tr_ad_page = ~0ULL;
                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                pcmap_suppress_until = -1;
                if (ph_kind == 2 && (peel_ymm_cnt > 0 || peel_ymm_wrote256))
                    ext_ymm_cache_pin_loop(peel_ymm_regs, peel_ymm_cnt, peel_ymm_wrote256);
                else
                    ext_ymm_cache_reset();
                sse_mmx_cache_reset();
                ext_sha1_reset();
            }
            if (ext_ymm_cache_has_dirty() &&
                (!ext_insn_is_cache_safe_nonfaulting(in) || single ||
                 ext_ymm_cache_dirty_run() >= 12 ||
                 (ymm_last_pcmap_cc && (tr_cc - ymm_last_pcmap_cc) >= 40))) {
                ext_ymm_cache_flush_dirty();
            }
            if (in->op == OP_SSE || in->op == OP_LDMXCSR || in->op == OP_STMXCSR || in->op == OP_X87 ||
                in->op == OP_FXSAVE || in->op == OP_FXRSTOR || in->op == OP_STRING ||
                in->op == OP_JMPI || in->op == OP_CALL || in->op == OP_CALLI || in->op == OP_RET ||
                in->op == OP_FAR || is_monitor_or_stop_op(in->op)) {
                ext_ymm_cache_flush_and_drop();
            } else if (in->op == OP_JCC || in->op == OP_JRCXZ || in->op == OP_JMP) {
                if (ph_kind == 2 && (peel_ymm_cnt > 0 || peel_ymm_wrote256))
                    ext_ymm_cache_drop_unpinned();
                else
                    ext_ymm_cache_flush_and_drop();
            }
            ext_ymm_cache_set_defer(!single);
            ext_ymm_cache_set_hint((tr_opt_ymm_cache && !single && !tr_compat && tr_avx_cap && tr_avx_active) ? &tr_ymm_hints[i] : NULL);
            if ((!tr_opt_peep && in->op != OP_SSE && in->op != OP_EXT) ||
                (tr_opt_peep && !ad_page_safe_op(in->op))) {
                tr_ad_page = ~0ULL;
            }
            if (!ext_sha1_commutes(in))
                ext_sha1_rev_flush_all();
            tr_sha256_cache_before_insn(in);
            if (is_target[i])
                tr_alignment_forget();
            else if (!tr_alignment_keeps(in))
                tr_alignment_update(in);
            if (ph_kind != 2 && i == 0 && t2_head_i == 0) {
                insn_arm[0] = start;
            } else {
                insn_arm[i] = tr_cc;
            }
            if (i > ph_lo)
                block_stats_add_words(sdelta, list[i - 1].op, (u32)(tr_cc - insn_arm[i - 1]));
            block_stats_add_insn(sdelta, in->op);
            if (!ext_ymm_cache_has_dirty() && !tr_sha1_rev_mask && i > pcmap_suppress_until) {
                if (pcm_cap && pcm_n >= pcm_cap) {
                    tr_peel_pass0 = false; tr_peel_loop_rip = 0; tr_peel_phase_lo = 0;
                    out->overflow = true;
                    return;
                }
                pcm_dst[pcm_n].arm_word = (u16)(tr_cc - start);
                pcm_dst[pcm_n].rip_off = (u16)(in->rip - rip);
                pcm_n++;
                ymm_last_pcmap_cc = tr_cc;
            }
            if (ph_kind != 2 && i > 0 && i == t2_head_i) {
                t2_patch_off = (u32)(tr_cc - start);
                E(WORD_NOP);
            }
            if (!run_done && !single && !ext_ymm_cache_has_dirty() && !tr_sha1_rev_mask && i > pcmap_suppress_until) {
                int len = stack_run_len(list, i, ph_hi + 1, is_target, t2_head_i);
                if (len) {
                    run_done = emit_stack_run(in, len);
                    run_end = i + len;
                }
            }

            // P1-A multi-instruction peephole fusions (adjacent non-target pairs within [ph_lo..ph_hi]).
            bool fused = false;
            if (!run_done && !single && i > pcmap_suppress_until && tr_opt_peep) {
                int n = try_aes_span(list, i, ph_hi, is_target, t2_head_i, &run_done, &run_end);
                for (int k = 1; k < n; k++) {
                    insn_arm[i + k] = insn_arm[i];
                    block_stats_add_insn(sdelta, list[i + k].op);
                }
                if (n > 0) {
                    i += n - 1;
                    fused = true;
                }
            }
            if (!fused && tr_opt_peep && !single && in->op == OP_EXT) {
                int sxt_consumed = 0, sxt_dead_until = -1;
                if (ext_try_emit_sxt_madd_dot(list, i, ph_hi + 1, is_target, &sxt_consumed, &sxt_dead_until)) {
                    for (int k = 1; k < sxt_consumed; k++) {
                        insn_arm[i + k] = insn_arm[i];
                        block_stats_add_insn(sdelta, list[i + k].op);
                    }
                    if (sxt_dead_until > pcmap_suppress_until)
                        pcmap_suppress_until = sxt_dead_until;
                    tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                    i += sxt_consumed - 1;
                    fused = true;
                }
            }
            if (!fused && tr_opt_peep && !single && i + 1 <= ph_hi && !is_target[i + 1] && in->next == list[i + 1].rip) {
                const Insn *nx = &list[i + 1];
                int madd_consumed = 0;
                if (tr_try_emit_pmovmskb_jcc_t1(list, i, ph_hi + 1, is_target, live_after, insn_arm)) {
                    if (ph_kind == 2 && (peel_ymm_cnt > 0 || peel_ymm_wrote256))
                        ext_ymm_cache_drop_unpinned();
                    else
                        ext_ymm_cache_reset();
                    block_stats_add_insn(sdelta, list[i + 1].op);
                    block_stats_add_insn(sdelta, list[i + 2].op);
                    i += 2;
                    fused = true;
                } else if (!tr_sha1_rev_mask &&
                           ext_try_emit_pmovmskb_tzcnt((i > ph_lo && list[i - 1].next == in->rip) ? &list[i - 1] : NULL,
                                                       in, nx, is_target[i], live_after[i + 1])) {
                    update_zext(nx);
                    insn_arm[i + 1] = insn_arm[i];
                    block_stats_add_insn(sdelta, nx->op);
                    i++;
                    fused = true;
                } else if (in->op == OP_EXT && nx->op == OP_EXT &&
                    ext_try_emit_madd_dot(list, i, ph_hi + 1, is_target, &madd_consumed)) {
                    for (int k = 1; k < madd_consumed; k++) {
                        insn_arm[i + k] = insn_arm[i];
                        block_stats_add_insn(sdelta, list[i + k].op);
                    }
                    tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                    i += madd_consumed - 1;
                    fused = true;
                } else if (in->op == OP_SSE && nx->op == OP_SSE &&
                           sse_try_emit_madd_dot(list, i, ph_hi + 1, is_target, &madd_consumed)) {
                    for (int k = 1; k < madd_consumed; k++) {
                        insn_arm[i + k] = insn_arm[i];
                        block_stats_add_insn(sdelta, list[i + k].op);
                    }
                    tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                    i += madd_consumed - 1;
                    fused = true;
                } else if (in->op == OP_ALU && nx->op == OP_JCC && (nx->cc == 4 || nx->cc == 5) && live_after[i + 1] == 0) {
                    int cbz_reg = -1, cbz_sf = 0;
                    if (in->sub == ALU_TEST && !in->has_imm && in->rm_reg && !in->high_reg && !in->high_rm && in->reg == in->rm) {
                        if (in->sz == 4 || in->sz == 8) {
                            cbz_reg = in->rm;
                            cbz_sf = in->sz == 8;
                        } else if (in->sz == 1 && (tr_zext8 & (1u << in->rm))) {
                            cbz_reg = in->rm;
                            cbz_sf = 0;
                        } else if (in->sz == 2 && (tr_zext16 & (1u << in->rm))) {
                            cbz_reg = in->rm;
                            cbz_sf = 0;
                        }
                    } else if (in->sub == ALU_CMP && in->has_imm && in->imm == 0 && in->rm_reg && !in->high_rm) {
                        if (in->sz == 4 || in->sz == 8) {
                            cbz_reg = in->rm;
                            cbz_sf = in->sz == 8;
                        } else if (in->sz == 1 && (tr_zext8 & (1u << in->rm))) {
                            cbz_reg = in->rm;
                            cbz_sf = 0;
                        } else if (in->sz == 2 && (tr_zext16 & (1u << in->rm))) {
                            cbz_reg = in->rm;
                            cbz_sf = 0;
                        }
                    }
                    if (cbz_reg >= 0) {
                        u32 *back = internal_target(nx->target, i);
                        int fwd = back ? -1 : forward_target_idx(nx->target, i + 1);
                        u32 *direct = (back || fwd >= 0) ? NULL : try_direct_link_target(cur_key, cur_entry_rip, cur_page, nx->target, cur_single);
                        i64 dd = direct ? (direct - tr_cc) : 0;
                        if (direct && (dd < -(1 << 18) || dd >= (1 << 18)))
                            direct = NULL;
                        if (try_add_peel_fix(tr_cc, nx->target, 0)) {
                            cbz(nx->cc == 5, cbz_sf, cbz_reg, 0);
                        } else if (back) {
                            cbz(nx->cc == 5, cbz_sf, cbz_reg, (int)(back - tr_cc));
                        } else if (fwd >= 0) {
                            add_fwd(tr_cc, fwd, 0);
                            cbz(nx->cc == 5, cbz_sf, cbz_reg, 0);
                        } else if (direct) {
                            cbz(nx->cc == 5, cbz_sf, cbz_reg, (int)dd);
                        } else {
                            add_pending(tr_cc, nx->target, SVC_JCC, 0);
                            cbz(nx->cc == 5, cbz_sf, cbz_reg, 0);
                        }
                        insn_arm[i + 1] = insn_arm[i];
                        block_stats_add_insn(sdelta, nx->op);
                        i++;
                        fused = true;
                    } else if (!tr_precise_flags && in->rm_reg && !in->high_rm && (in->sz == 4 || in->sz == 8) &&
                               (((nx->cc == 8 || nx->cc == 9) && in->sub == ALU_TEST && !in->has_imm && !in->high_reg && in->reg == in->rm) ||
                                ((nx->cc == 12 || nx->cc == 13) && in->sub == ALU_CMP && in->has_imm && in->imm == 0))) {
                        // 1b) TEST r, r + JS/JNS or CMP r, 0 + JL/JGE -> TBZ/TBNZ #(bits-1) (internal target).
                        int bit = (in->sz == 8) ? 63 : 31;
                        int nz = (nx->cc == 8 || nx->cc == 12) ? 1 : 0;
                        if (emit_peep_tbz_internal(list, i, nx->target, in->rm, bit, nz, insn_arm)) {
                            block_stats_add_insn(sdelta, nx->op);
                            i++;
                            fused = true;
                        }
                    } else if (in->sub == ALU_TEST && in->has_imm && (in->rm_reg || !tr_precise_flags) &&
                               !(tr_peel_pass0 && nx->target == tr_peel_loop_rip)) {
                        // 2) TEST r/m, #(1<<k) + JE/JNE -> TBZ/TBNZ (STRICTLY internal targets only; 14-bit range!).
                        u64 m = in->sz == 1 ? (u8)in->imm : in->sz == 2 ? (u16)in->imm : in->sz == 4 ? (u32)in->imm : (u64)in->imm;
                        if (m != 0 && (m & (m - 1)) == 0) {
                            u32 *back = internal_target(nx->target, i);
                            int fwd = back ? -1 : forward_target_idx(nx->target, i + 1);
                            bool back_ok = back && (back - tr_cc) >= -(1 << 13) + 16 && (back - tr_cc) < (1 << 13) - 16;
                            bool fwd_ok = false;
                            if (fwd >= 0 && (fwd - (i + 1)) <= 48 && fwd_count < MAX_FWD_FIX) {
                                fwd_ok = true;
                                for (int k = i + 2; k < fwd; k++) {
                                    u8 kop = list[k].op;
                                    if (kop == OP_EXT || kop == OP_SSE || kop == OP_X87 || kop == OP_STRING) {
                                        fwd_ok = false;
                                        break;
                                    }
                                }
                            }
                            if (back_ok || fwd_ok) {
                                int bit = __builtin_ctzll(m);
                                int treg;
                                if (in->rm_reg) {
                                    treg = gpr_phys(in->rm, in->high_rm);
                                    if (in->high_rm)
                                        bit += 8;
                                } else {
                                    ldst(1, in->sz, S0, addr_prepare(in, in->sz));
                                    treg = S0;
                                }
                                if (back_ok) {
                                    tbz(nx->cc == 5, treg, bit, (int)(back - tr_cc));
                                } else {
                                    add_fwd(tr_cc, fwd, 2);
                                    tbz(nx->cc == 5, treg, bit, 0);
                                }
                                insn_arm[i + 1] = insn_arm[i];
                                block_stats_add_insn(sdelta, nx->op);
                                i++;
                                fused = true;
                            }
                        }
                    }
                } else if (in->op == OP_SETCC && in->rm_reg && !in->high_rm &&
                           nx->op == OP_MOVZX && nx->rm_reg && !nx->high_rm &&
                           nx->srcsz == 1 && nx->sz >= 4 && nx->rm == in->rm && nx->reg == in->rm) {
                    // 2b) SETcc r8; MOVZX r32/64, r8 (same reg) -> single CSET (1 insn vs 3).
                    int acc = x86_to_arm_cc[in->cc];
                    if (acc < 0) {
                        emit_parity(nx->reg);
                        if (in->cc == 11)
                            E(0x52000000u | (u32)nx->reg << 5 | (u32)nx->reg); // eor wd, wd, #1
                    } else {
                        cset(nx->reg, acc);
                    }
                    u16 bit = (u16)(1u << nx->reg);
                    tr_zext8 |= bit;
                    tr_zext16 |= bit;
                    tr_const_gpr_mask &= (u16)~bit;
                    insn_arm[i + 1] = insn_arm[i];
                    block_stats_add_insn(sdelta, nx->op);
                    i++;
                    fused = true;
                } else if (in->op == OP_BT && in->sub == 0 && in->has_imm && in->rm_reg && in->sz >= 4 &&
                           nx->op == OP_JCC && (nx->cc == 2 || nx->cc == 3) && live_after[i + 1] == 0 &&
                           !(tr_peel_pass0 && nx->target == tr_peel_loop_rip)) {
                    // 2c) BT r32/64, imm; JC/JNC -> TBNZ/TBZ (internal target within 14-bit range).
                    u32 *back = internal_target(nx->target, i);
                    int fwd = back ? -1 : forward_target_idx(nx->target, i + 1);
                    bool back_ok = back && (back - tr_cc) >= -(1 << 13) + 16 && (back - tr_cc) < (1 << 13) - 16;
                    bool fwd_ok = false;
                    if (fwd >= 0 && (fwd - (i + 1)) <= 48 && fwd_count < MAX_FWD_FIX) {
                        fwd_ok = true;
                        for (int k = i + 2; k < fwd; k++) {
                            u8 kop = list[k].op;
                            if (kop == OP_EXT || kop == OP_SSE || kop == OP_X87 || kop == OP_STRING) {
                                fwd_ok = false;
                                break;
                            }
                        }
                    }
                    if (back_ok || fwd_ok) {
                        int bit = (int)((u64)in->imm & (u64)(in->sz * 8 - 1));
                        int nz = nx->cc == 2 ? 1 : 0; // cc==2 is JB/JC (CF==1 -> bit==1 -> TBNZ)
                        if (back_ok) {
                            tbz(nz, in->rm, bit, (int)(back - tr_cc));
                        } else {
                            add_fwd(tr_cc, fwd, 2);
                            tbz(nz, in->rm, bit, 0);
                        }
                        insn_arm[i + 1] = insn_arm[i];
                        block_stats_add_insn(sdelta, nx->op);
                        i++;
                        fused = true;
                    }
                } else if (in->op == OP_ALU && nx->op == OP_JCC && (nx->cc == 2 || nx->cc == 3) &&
                           live_after[i + 1] == 0 && emit_peep_cmp_pow2_jcc(in, nx, i, insn_arm)) {
                    block_stats_add_insn(sdelta, nx->op);
                    i++;
                    fused = true;
                } else if ((!run_done || i + 1 != run_end) &&
                           (emit_peep_stack_and_mem_pair(in, nx) ||
                            tr_try_emit_pair64(in, nx, live_after[i + 1],
                                               tr_compat && in->memop && !in->no_base && in->no_index &&
                                               t1_pair_in_page(in->base, -1, 0, in->disp, 8)) ||
                            tr_try_emit_mov_reg_op(in, nx, live_after[i], live_after[i + 1]) ||
                            tr_try_emit_shift_alu(in, nx, live_after[i], live_after[i + 1]))) {
                    if (in->op == OP_MOV || in->op == OP_SHIFT || in->op == OP_ALU || in->op == OP_SHD) {
                        update_zext(in);
                        update_zext(nx);
                    }
                    insn_arm[i + 1] = insn_arm[i];
                    block_stats_add_insn(sdelta, nx->op);
                    i++;
                    fused = true;
                }
            }

            if (!fused) {
                switch (in->op) {
                    case OP_CALL:
                        if (!single) {
                            if (in->sub == CALL_SUB_FTOL2_SSE) {
                                TrX87PcMapCtx xctx = {
                                    .dst = pcm_dst, .n = &pcm_n, .cap = pcm_cap,
                                    .start = start, .base_rip = rip, .overflow = &out->overflow,
                                };
                                emit_x87_ftol2_sse_call(in, i, (u32)in->imm,
                                                        (i > pcmap_suppress_until) ? tr_x87_pcm_cb : NULL, &xctx,
                                                        tr_x87_call_cb, NULL);
                                ext_ymm_cache_reset();
                                sse_mmx_cache_reset();
                                tr_ad_page = ~0ULL;
                                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                break;
                            }
                        }
                        emit_control(in, i, live_after[i]);
                        ext_ymm_cache_reset();
                        sse_mmx_cache_reset();
                        tr_ad_page = ~0ULL;
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    case OP_CALLI:
                    case OP_JMPI:
                    case OP_RET:
                        emit_control(in, i, live_after[i]);
                        ext_ymm_cache_reset();
                        sse_mmx_cache_reset();
                        tr_ad_page = ~0ULL;
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    case OP_JCC:
                    case OP_JRCXZ:
                    case OP_JMP:
                        emit_control(in, i, live_after[i]);
                        update_zext(in);
                        break;
                    case OP_BAD:
                        emit_stop(in->rip, in->why);
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    case OP_UD:
                        svc(in->sub == 1 ? SVC_UD2 : SVC_UD);
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    case OP_SSE:
                    case OP_LDMXCSR:
                        emit_sse(in, live_after[i]);
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    case OP_STMXCSR: {
                        int dk = (!single && !tr_is_fp_trap()) ? stmxcsr_ctrl_only_until(list, i, ph_hi + 1, is_target) : -1;
                        if (dk > i) {
                            Addr a = addr_prepare(in, 4);
                            emit_stmxcsr_ctrl_only_s0();
                            ldst(0, 4, S0, a);
                            if (dk > pcmap_suppress_until)
                                pcmap_suppress_until = dk;
                        } else {
                            emit_sse(in, live_after[i]);
                        }
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    }
                    case OP_X87: {
                        TrX87PcMapCtx xctx = {
                            .dst = pcm_dst, .n = &pcm_n, .cap = pcm_cap,
                            .start = start, .base_rip = rip, .overflow = &out->overflow,
                        };
                        X87PcMapFn xpcm = (i > pcmap_suppress_until) ? tr_x87_pcm_cb : NULL;
                        if (!single && !tr_is_fp_trap()) {
                            if (i + 3 <= ph_hi && !tr_precise_flags &&
                                emit_x87_fcom_fnstsw_jcc(list, i, ph_hi + 1, is_target, live_after,
                                                         xpcm, &xctx, tr_x87_jcc_cb, NULL)) {
                                for (int k = 1; k < 4; k++) {
                                    insn_arm[i + k] = insn_arm[i];
                                    block_stats_add_insn(sdelta, list[i + k].op);
                                }
                                i += 3;
                                tr_ad_page = ~0ULL;
                                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                break;
                            }
                            if (i + 2 <= ph_hi) {
                                int bconsumed = emit_x87_fldcw_fist_bracket(list, i, ph_hi + 1, is_target, xpcm, &xctx);
                                if (bconsumed > 0) {
                                    for (int k = 1; k < bconsumed; k++) {
                                        insn_arm[i + k] = insn_arm[i];
                                        block_stats_add_insn(sdelta, list[i + k].op);
                                    }
                                    i += bconsumed - 1;
                                    tr_ad_page = ~0ULL;
                                    tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                    break;
                                }
                            }
                            if (i + 1 <= ph_hi && !is_target[i + 1] && (tr_x87_resident || x87_nonres_fast()) &&
                                tr_match_fstp_cvttsd2si(in, &list[i + 1])) {
                                emit_x87_fstp_cvttsd2si(in, list[i + 1].reg);
                                insn_arm[i + 1] = insn_arm[i];
                                block_stats_add_insn(sdelta, list[i + 1].op);
                                i++;
                                tr_ad_page = ~0ULL;
                                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                break;
                            }
                            if (i + 1 <= ph_hi && !is_target[i + 1] &&
                                (pcm_cap == 0 || pcm_n + 4u < pcm_cap) &&
                                tr_try_emit_x87_fld_fstp_m80(in, &list[i + 1], xpcm, &xctx)) {
                                insn_arm[i + 1] = insn_arm[i];
                                block_stats_add_insn(sdelta, list[i + 1].op);
                                i++;
                                tr_ad_page = ~0ULL;
                                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                break;
                            }
                        }
                        if (!single && !tr_no_x87_fold && !tr_is_fp_trap()) {
                            int xconsumed = tr_x87_resident && tr_x87_mode >= X87_MODE_BALANCED
                                ? emit_x87_try_fold_res(list, i, ph_hi + 1, is_target, live_after,
                                                        &tr_zext8, &tr_zext16, xpcm, &xctx, tr_x87_call_cb, NULL)
                                : emit_x87_try_fold(list, i, ph_hi + 1, is_target, live_after,
                                                    &tr_zext8, &tr_zext16, xpcm, &xctx);
                            if (xconsumed > 0) {
                                for (int k = 1; k < xconsumed; k++) {
                                    insn_arm[i + k] = insn_arm[i];
                                    block_stats_add_insn(sdelta, list[i + k].op);
                                }
                                i += xconsumed - 1;
                                tr_ad_page = ~0ULL;
                                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                break;
                            }
                        }
                        emit_x87(in);
                        tr_ad_page = ~0ULL;
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    }
                    case OP_EXT:
                        if (!single && !run_done && i + 2 <= ph_hi) {
                            int sha_n = tr_try_emit_sha256_pair_fusion(list, i, ph_hi + 1, is_target);
                            if (sha_n > 0) {
                                if (i + sha_n - 1 > pcmap_suppress_until)
                                    pcmap_suppress_until = i + sha_n - 1;
                                for (int k = 1; k < sha_n; k++) {
                                    insn_arm[i + k] = insn_arm[i];
                                    block_stats_add_insn(sdelta, list[i + k].op);
                                }
                                i += sha_n - 1;
                                tr_ad_page = ~0ULL;
                                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                break;
                            }
                        }
                        if (!single && !tr_is_fp_trap() && tr_opt_dead_ymm_zero && in->ext.op_cnt >= 2 &&
                            in->ext.op_type[0] == EXT_OP_VEC && in->ext.op_bytes[0] == 16) {
                            int dr = in->ext.op_reg[0];
                            int dk = ext_ymm_hi_dead_until(list, i, ph_hi + 1, is_target, dr);
                            if (dk > i) {
                                tr_dead_ymm_hi_mask = (u16)(1u << dr);
                                if (dk > pcmap_suppress_until)
                                    pcmap_suppress_until = dk;
                            }
                        }
                        emit_ext(in, live_after[i]);
                        tr_dead_ymm_hi_mask = 0;
                        update_zext(in);
                        break;
                    case OP_SYSCALL:
                    case OP_SYSRET:
                    case OP_IRET:
                    case OP_INT:
                    case OP_INT3:
                    case OP_HLT:
                    case OP_CPUID:
                    case OP_RDTSC:
                    case OP_RDTSCP:
                    case OP_RDMSR:
                    case OP_WRMSR:
                    case OP_CLI:
                    case OP_STI:
                    case OP_MOV_CR:
                        if (i > ph_lo && in->reg == 3 && !in->to_reg && in->rm == 0 && !cfg.keep_kernel_tables && tr_cpl == 0 && !tr_compat) {
                            const Insn *p = &list[i - 1];
                            if (p->op == OP_MOV && p->seg == 2 && p->to_reg && p->reg == 0 && !p->rm_reg) {
                                if (p->disp == 0x138) {
                                    tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                    break;
                                }
                                if (p->disp == 0x140) {
                                    Addr a = {.base = CTX, .imm = __builtin_offsetof(EngineCtx, cr3)};
                                    ldst(1, 8, S0, a);
                                    logic_sh(1, 2, 0, S0, S0, 0, 0, 0); // eor with rax
                                    ubfx(1, S0, S0, 12, 40); // the tables, whatever the PCID
                                    u32 *same = tr_cc;
                                    cbz(0, 1, S0, 0);
                                    emit_monitor_op(in);
                                    *same |= ((u32)(tr_cc - same) & 0x7ffff) << 5;
                                    ext_ymm_cache_reset();
                                    sse_mmx_cache_reset();
                                    tr_ad_page = ~0ULL;
                                    tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                    break;
                                }
                            }
                        }
                        emit_monitor_op(in);
                        ext_ymm_cache_reset();
                        sse_mmx_cache_reset();
                        tr_ad_page = ~0ULL;
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    case OP_MOV_DR:
                    case OP_INVLPG:
                    case OP_INVPCID:
                    case OP_WBINVD:
                    case OP_CLTS:
                    case OP_LGDT:
                    case OP_LAR:
                    case OP_XSETBV:
                    case OP_LTR:
                    case OP_MOV_SEG:
                    case OP_IN:
                    case OP_OUT:
                    case OP_SWAPGS:
                    case OP_SYSENTER:
                    case OP_SYSEXIT:
                    case OP_FAR:
                    case OP_FXSAVE:
                    case OP_FXRSTOR:
                        emit_monitor_op(in);
                        ext_ymm_cache_reset();
                        sse_mmx_cache_reset();
                        tr_ad_page = ~0ULL;
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    default:
                        if (single || !forward_stack_load(list, ph_lo, i, is_target))
                            emit_int(in, live_after[i]);
                        update_zext(in);
                        break;
                }
            }

            // Non-adjacent fallthrough inside Forward-DAG: emit exit/branch before next disconnected sub-block.
            const Insn *end_in = &list[i];
            if (i + 1 < count && !is_uncond_term_op(end_in->op) && end_in->next != list[i + 1].rip &&
                !(tr_peel_pass0 && i == ph_hi)) {
                if (tr_sha1_rev_mask)
                    ext_sha1_rev_flush_all();
                else
                    ext_sha1_reset();
                if (ext_ymm_cache_has_dirty())
                    ext_ymm_cache_flush_dirty();
                if (ph_kind == 2 && (peel_ymm_cnt > 0 || peel_ymm_wrote256))
                    ext_ymm_cache_drop_unpinned();
                else
                    ext_ymm_cache_reset();
                u32 *back = internal_target(end_in->next, i);
                int fwd = back ? -1 : forward_target_idx(end_in->next, i);
                if (try_add_peel_fix(tr_cc, end_in->next, 1)) {
                    b_rel(0);
                } else if (back) {
                    b_rel((int)(back - tr_cc));
                } else if (fwd >= 0) {
                    add_fwd(tr_cc, fwd, 1);
                    b_rel(0);
                } else {
                    emit_direct_exit(end_in->next, end_in);
                }
            }
        }
        if (run_done) {
            *run_done |= (u32)(tr_cc - run_done) & 0x3ffffffu;
            run_done = NULL;
        }
        ext_sha1_rev_flush_all();
        if (ext_ymm_cache_has_dirty())
            ext_ymm_cache_flush_dirty();
        ext_ymm_cache_reset();
        block_stats_add_words(sdelta, list[ph_hi].op, (u32)(tr_cc - insn_arm[ph_hi]));
        int keep_fwd = 0;
        for (int f = 0; f < fwd_count; f++) {
            if (fwd_fix[f].target_idx > ph_hi) {
                fwd_fix[keep_fwd++] = fwd_fix[f];
                continue;
            }
            fix(fwd_fix[f].site, fwd_fix[f].form, insn_arm[fwd_fix[f].target_idx]);
        }
        fwd_count = keep_fwd;
        if (ph_kind == 1) {
            const Insn *loop_tail = &list[ph_hi];
            if (!is_uncond_term_op(loop_tail->op)) {
                if (try_add_peel_fix(tr_cc, loop_tail->next, 1)) {
                    b_rel(0);
                } else if (ph_hi + 1 < count) {
                    int ep_idx = (loop_tail->next == list[ph_hi + 1].rip) ? (ph_hi + 1) : fall_idx[ph_hi];
                    if (ep_idx > ph_hi && fwd_count < MAX_FWD_FIX) {
                        add_fwd(tr_cc, ep_idx, 1);
                        b_rel(0);
                    } else {
                        emit_direct_exit(loop_tail->next, loop_tail);
                    }
                } else {
                    emit_direct_exit(last->next, last);
                }
            }
        }
    }
    tr_peel_pass0 = false;
    tr_peel_loop_rip = 0;
    tr_peel_phase_lo = 0;
    peel_fix_count = 0;
    for (int i = 0; i < fwd_count; i++)
        fix(fwd_fix[i].site, fwd_fix[i].form, insn_arm[fwd_fix[i].target_idx]);
    u32 *tail = tr_cc;
    if (fallthrough_end)
        emit_direct_exit(last->next, last);
    for (int i = 0; i < pend_count; i++) {
        if (code_cap && (u32)(tr_cc - start) + 16U >= code_cap) {
            out->overflow = true;
            return;
        }
        u32 *stub = tr_cc;
        svc(pend[i].kind);
        u32 *lit_site = tr_cc;
        stub_lit(pend[i].target);
        if (pend[i].kind == SVC_JCC) {
            E((u32)(stub - pend[i].site));
            tr_aot_note_cc_branch(pend[i].site, AOT_CC_JCC, lit_site);
        } else if (pend[i].kind == SVC_CALL) {
            tr_aot_note_cc_branch(pend[i].site, AOT_CC_CALL, lit_site);
        }
        fix(pend[i].site, pend[i].form, stub);
    }
    for (int i = 0; i < l1_miss_count; i++) {
        if (code_cap && (u32)(tr_cc - start) + 16U >= code_cap) {
            out->overflow = true;
            return;
        }
        u32 *miss = tr_cc;
        tr_aot_note_stub(tr_cc, AOT_STUB_LOOKUP_L1, true);
        bl_rel((int)((i64)(STUB(PRIV_VA + OFF_STUBS + STUB_OFF_LOOKUP_L1) - tr_cc_va(tr_cc)) / 4));
        if (l1_miss[i].is_call)
            b_rel((int)(l1_miss[i].blr_site - tr_cc));
        else
            br(S2);
        fix(l1_miss[i].site1, 0, miss);
        fix(l1_miss[i].site2, 0, miss);
    }
    for (int i = 0; i < pic_site_count; i++) {
        u8 ways = pic_sites[i].ways;
        if (ways != 2U && ways != 4U)
            ways = 1U;
        bool is_call = pic_sites[i].is_call;
        if (code_cap && (u32)(tr_cc - start) + 84U >= code_cap) {
            out->overflow = true;
            return;
        }
        bool l1 = use_native_l1(tr_cpl, tr_compat);
        AotStubId sid = l1 ? AOT_STUB_LOOKUP_L1_FAST : AOT_STUB_LOOKUP;
        u64 stub_va = l1 ? STUB(PRIV_VA + OFF_STUBS + STUB_OFF_LOOKUP_L1_FAST) : STUB(tr_stub_lookup);
        u32 *miss0 = tr_cc;
        u32 *gates[4] = {0, 0, 0, 0};
        u32 *brs[4] = {pic_sites[i].br_site, 0, 0, 0};
        u32 *cold_add = NULL;
        gates[0] = tr_cc;
        b_rel(0); // Lpic_gate0: initially b Lpic_init0; patched ONCE atomically to NOP!
        if (ways > 1U) {
            E(0x926CAE56u); // and x22, x18, #0xfffffffffff00000 (S2 = PRIV_VA + OFF_CTX)
            cold_add = tr_cc;
            add_imm_lsl12(1, 0, 0, S2, S2, 0x100); // add x22, x22, #(0x100+page), lsl #12
            for (u8 w = 1U; w < ways; w++) {
                E(0xF9400000u | (u32)S2 << 5 | (u32)S1); // +0 ldr x17, [x22, #((idx+w)*16)]
                E(0xF9400000u | (u32)S2 << 5 | (u32)S3); // +1 ldr x23, [x22, #((idx+w)*16+8)]
                logic_reg(1, 2, 0, S1, S1, S0);          // +2 eor x17, x17, x16
                logic_reg(1, 2, 0, S3, S3, AD);          // +3 eor x23, x23, x20 (c->pic_epoch)
                logic_reg(1, 1, 0, S1, S1, S3);          // +4 orr x17, x17, x23
                u32 *cbnz_w = tr_cc;
                cbz(1, 1, S1, 0);                        // +5 cbnz x17, Lpic_gate[w]
                if (is_call) {
                    // Pair ARM64 hardware RAS with RS [x26+8] = Lpic_ret[w] (b landing_pad): 0% RAS mispredict!
                    adr_words(S1, 3);                                 // +6 adr x17, +3w (b landing_pad)
                    E(0xF9000400u | (u32)RS << 5 | (u32)S1);          // +7 str x17, [x26, #8]
                }
                brs[w] = tr_cc;
                b_rel(0);                                // +6/+8 Lpic_br[w]: b Lpic_lookup -> patched ONCE to BL/B target[w]
                if (is_call)
                    b_rel((int)(pic_sites[i].landing_pad - tr_cc));   // +9 b landing_pad
                gates[w] = tr_cc;
                b_rel(0);                                // +7/+10 Lpic_gate[w]: b Lpic_init[w] -> patched ONCE to NOP
                fix(cbnz_w, 0, gates[w]);
            }
        }
        u32 *lookup = tr_cc;
        if (ways == 1U && pic_sites[i].record_ic) {
            // Cold-miss IC target recorder + polymorphic marker (11 insns, preserves NZCV).
            E(0x926CAE56u); // and x22, x18, #0xfffffffffff00000
            cold_add = tr_cc;
            add_imm_lsl12(1, 0, 0, S2, S2, 0x100);     // +0 add x22, x22, #(0x100+page), lsl #12
            E(0xF9400000u | (u32)S2 << 5 | (u32)S3);   // +1 ldr x23, [x22, #(idx*16)]
            cbz(1, 1, S3, 3);                          // +2 cbnz x23, +3 (+5)
            E(0xF9000000u | (u32)S2 << 5 | (u32)S0);   // +3 str x16, [x22, #(idx*16)]
            b_rel(7);                                  // +4 b +7 (+11 = fast_lookup)
            add_imm(1, 0, 0, S1, S3, 1);               // +5 add x17, x23, #1 (0 iff ~0ULL)
            cbz(0, 1, S1, 5);                          // +6 cbz x17, +5 (+11)
            logic_reg(1, 2, 0, S3, S3, S0);            // +7 eor x23, x23, x16
            cbz(0, 1, S3, 3);                          // +8 cbz x23, +3 (+11)
            E(0x92800000u | (u32)S3);                     // +9 movn x23, #0 (~0ULL)
            E(0xF9000000u | (u32)S2 << 5 | (u32)S3);   // +10 str x23, [x22, #(idx*16)]
        }
        u32 *fast_lookup = tr_cc;
        tr_aot_note_stub(tr_cc, sid, true);
        bl_rel((int)((i64)(stub_va - tr_cc_va(tr_cc)) / 4));
        if (is_call) {
            blr(S2);
            b_rel((int)(pic_sites[i].landing_pad - tr_cc));
        } else {
            br(S2);
        }
        u32 *meta_slot0 = NULL;
        for (u8 w = 0U; w < ways; w++) {
            u32 *init_w = tr_cc;
            svc(SVC_PIC_FILL);
            E((u32)(init_w - brs[w]));             // meta[0]: off_br
            E((u32)(init_w - gates[w]));           // meta[1]: off_gate
            u32 *ms = tr_cc;
            if (w == 0U)
                meta_slot0 = ms;
            E(0U);                                 // meta[2]: pic_slot + w (bound at commit/materialize)
            u32 fast_off = (ways == 1U) ? (u32)(init_w - fast_lookup) : 0U;
            E((is_call ? 1U : 0U) | (fast_off << 8)); // meta[3]: bit0=is_call, [31:8]=off_fast_lookup (ways==1)
            fix(brs[w], 1, lookup);
            fix(gates[w], 1, init_w);
        }
        pic_sites[i].meta_slot_site = meta_slot0;
        pic_sites[i].cold_add_site = cold_add;
        fix(pic_sites[i].cbnz_site, 0, miss0);
        tr_aot_note_pic(pic_sites[i].add_site, meta_slot0, cold_add,
                        (u8)(ways | (is_call ? 0x80U : 0U)), pic_sites[i].site_rip);
    }
    cur_t2_ic_cnt = 0;
    sdelta->exit_words = (u32)(tr_cc - tail);
    out->pcm_written = pcm_n;
    out->t2_patch_off = t2_patch_off;

    if (t2_head_i >= 0 && t2_patch_off != ~0U && t2_rp_ok) {
        out->t2_head_rip = list[t2_head_i].rip;
        out->t2_rp = t2_rp;
        out->t2_rp_ok = true;
        out->aot_t2_min_off = t2_rp.pages[0].snap_off;
        out->aot_t2_span_bytes = t2_rp.pages[0].snap_len;
        out->t2_no_aot = (frame1 != ~0ULL || t2_rp.n_pages > 1 || t2_rp.ic_cnt > 0);
        if (!out->t2_no_aot && t2_patch_off < AOT_NO_PATCH_WORD) {
            out->aot_t2_patch_off = (u16)t2_patch_off;
            out->aot_t2_head_off = (u16)(list[t2_head_i].rip - rip);
        }
    }
}

// AOT Tier-2 cold-start direct attach (works for BOTH cold and AOT-hit Tier-1, 1-page AND multi-page Tier-2 entries!).
static bool tr_aot_promote_t2_mp(u32 idx, u32 part, u32 slot, u64 t2_ep, u32 key, u8 cpl, bool compat,
                                 u32 entry_word, u32 arm_words, u32 t2_patch_word,
                                 u64 rip, u64 head_rip, const T2RegionPages *rp,
                                 bool already_registered) {
    bool promoted = false;
    if (tr_aot_active && aot_cache && t2_enabled() && t2_aot_direct_enabled() &&
        rp && rp->n_pages >= 1 && rp->n_pages <= T2_MAX_PAGES && rp->ic_cnt == 0) {
        u64 mp_hash = aot_compute_mp_page_hash(rp, NULL);
        if (mp_hash) {
            AotKey t2key = aot_t2_key(rp, mp_hash, head_rip, cpl, compat);
            AotBlockView t2view;
            if (aot_lookup(aot_cache, &t2key, &t2view) &&
                t2view.code_words > 0 && t2view.code_words <= 12288U && t2view.pcm_count <= 1536U) {
                u32 t2_buf[12288];
                PcMap t2_pcm[1536];
                u32 bail_sites[T2_MAX_BAIL];
                u32 bail_cnt = 0;
                T2StubReloc stub_relocs[T2_MAX_STUB_RELOCS];
                u32 stub_cnt = 0;
                bool reloc_ok = true;
                for (u16 ri = 0; ri < t2view.reloc_count; ri++) {
                    const AotReloc *r = &t2view.relocs[ri];
                    if (r->type == AOT_RELOC_T2_BAILOUT) {
                        if (bail_cnt >= T2_MAX_BAIL) { reloc_ok = false; break; }
                        bail_sites[bail_cnt++] = r->word_off;
                    } else if (r->type == AOT_RELOC_STUB_BRANCH) {
                        if (stub_cnt >= T2_MAX_STUB_RELOCS) { reloc_ok = false; break; }
                        stub_relocs[stub_cnt++] = (T2StubReloc){
                            r->word_off, (u8)(r->aux & 0x7FU), (u8)((r->aux & 0x80U) ? 1U : 0U), 0
                        };
                    }
                }
                if (reloc_ok) {
                    u64 t2_base_va = tr_cc_va(cc_base + (part ? CC_T2_WORD1 : CC_T2_WORD0));
                    if (aot_materialize(aot_cache, &t2view, head_rip, t2_buf, 12288U,
                                        t2_pcm, 1536U, t2_base_va, (int)part,
                                        &aot_stubs, NULL, NULL)) {
                        const u8 *snap_ptrs[T2_MAX_PAGES];
                        if (aot_snapshot_t2_hit(rp, mp_hash, snap_ptrs)) {
                            u64 pcm_base_rip = (t2view.t2_head_off <= head_rip) ? (head_rip - t2view.t2_head_off) : head_rip;
                            promoted = tr_t2_publish_mp(idx, part, slot, t2_ep, head_rip, pcm_base_rip,
                                                        key, cpl, compat, t2_patch_word,
                                                        rp->pages, (int)rp->n_pages, snap_ptrs,
                                                        t2_buf, t2view.code_words, t2_pcm, t2view.pcm_count,
                                                        t2view.has_t2_meta ? &t2view.t2_meta : NULL,
                                                        bail_cnt ? bail_sites : NULL, bail_cnt,
                                                        stub_cnt ? stub_relocs : NULL, stub_cnt);
                        }
                    }
                }
            }
        }
    }
    if (promoted) {
        if (already_registered)
            t2_mark_promoted(idx);
        else if (rp && rp->prio_tier >= 1)
            aot_priority_note_page_matched();
        if (rp && rp->prio_tier >= 1)
            aot_priority_note_t2_promoted();
        t2_note_aot_direct(rp && rp->n_pages > 1);
        return true;
    }
    if (!already_registered && t2_enabled() && rp && rp->n_pages >= 1 &&
        !__atomic_load_n(&hblocks[idx].dead, __ATOMIC_ACQUIRE)) {
        t2_register_loop_mp(idx, part, slot, entry_word, arm_words,
                            t2_patch_word, rip, head_rip, rp, key, cpl, compat, t2_ep);
        if (t2_eager_mode())
            t2_eager_promote_now(idx);
        else if (rp->prio_tier >= 1)
            t2_trigger_priority_promote(idx);
    }
    return false;
}

static TrResult do_translate(int key, int view, u64 cr3, int cpl, u64 rip, bool single);

// 1-lock parallel fast entry: runs 100% UNLOCKED before acquiring translatorLock!
// Returns true iff a cold/AOT block was prepared in TLS and is ready for a single-lock tr_translate_commit().
// Returns false if likely a block_map fast-hit, dead-block reuse candidate, unprotected frame, or flush-needed.
bool tr_translate_try_prepare_unlocked(int view, uint64_t cr3, int cpl, bool compat, uint64_t rip) {
    if (!par_translate_enabled || cfg.profile_compile_inputs)
        return false;

    tr_compat = compat;
    tr_cpl = cpl;
    walk_cr3 = cr3;
    walk_cpl = cpl;
    fetch_cache_valid = false;
    __atomic_store_n(&tr_fpcr_merges_scalar, !tr_no_afp && ctx_ptr->fpcr_merges_scalar != 0, __ATOMIC_RELAXED);
    tr_refresh_isa_features();

    int key = block_key(view, cr3, cpl, rip, false);
    if (__builtin_expect(dse_compat_needs_slow_path(cpl, rip) || vm3d_hwvsync_needs_slow_path(cpl, rip), 0))
        return false;
    // Advisory lock-free hit check (78% of Win2022 HC_TRANSLATE): skip prepare and let locked fast path return in ~150 ns.
    if (map_find_hint(key, rip))
        return false;
    // Advisory dead-block reuse hint: if a dead candidate exists at this exact slot, let locked fast path revive it.
    if (!cfg.no_reuse) {
        u32 it = __atomic_load_n(&dead_slots[dead_slot((u32)key, rip)], __ATOMIC_RELAXED);
        if (it && __atomic_load_n(&hblocks[it - 1].rip, __ATOMIC_RELAXED) == rip)
            return false;
    }

    u64 frame;
    if (frame_unprotected(rip, &frame))
        return false;

    ParScratch *ps = par_scratch_get();
    if (!ps)
        return false;

    ps->prep_ticks = 0;
    ps->view = view;
    ps->key = key;
    ps->cpl = cpl;
    ps->cr3 = cr3;
    ps->rip = rip;
    ps->page = rip & ~0xfffULL;
    ps->compat = compat;
    ps->walk_flags = walk_paging_flags;
    ps->fgen_flush = __atomic_load_n(&tr_flush_gen, __ATOMIC_ACQUIRE);
    ps->pt_gen = __atomic_load_n(&tr_pt_inval_gen, __ATOMIC_ACQUIRE);
    u64 gpa0 = 0;
    ps->have_gpa0 = fetch_walk(rip, &gpa0);
    ps->frame0 = ps->have_gpa0 ? (gpa0 & ~0xfffULL) : ~0ULL;
    if (ps->have_gpa0 && frame_allows_hot_smc(ps->frame0, cpl, compat))
        return false; // resolve directly in 1 lock via tr_translate_fast -> do_translate (0 par retries)
    ps->frame1 = ~0ULL;
    ps->fgen0 = (ps->frame0 != ~0ULL)
                    ? __atomic_load_n(&tr_frame_inval_gen[(ps->frame0 >> 12) & (PAR_GEN_BUCKETS - 1U)], __ATOMIC_ACQUIRE)
                    : 0ULL;
    ps->fgen1 = 0ULL;
    ps->res_kind = PAR_RES_NONE;
    ps->need_post = false;
    ps->par_overflow = false;
    ps->t2_rp_ok = false;
    memset(&ps->t2_rp, 0, sizeof ps->t2_rp);
    memset(ps->t2_fgen, 0, sizeof ps->t2_fgen);

    tr_translate_prepare();
    return true;
}

// ---- DSE compatibility engine glue (zero guest RAM writes) ----
static void kill_block(u32 idx);
static uint64_t tr_dse_inval_gen;
static uint64_t tr_dse_inval_seen;

static void tr_dse_on_mode_change(void *opaque, uint64_t gva) {
    (void)opaque;
    (void)gva;
    __atomic_fetch_add(&tr_dse_inval_gen, 1ULL, __ATOMIC_RELEASE);
}

static bool tr_dse_data_walk_ex(u64 va, bool need_write, u64 *gpa) {
    if (need_write && (va < 0xFFFF800000000000ULL || (walk_paging_flags & TR_WALK_LEGACY32)))
        return false;
    if (!(walk_paging_flags & TR_WALK_LEGACY32)) {
        u64 table = walk_cr3 & X_ADDR;
        for (int level = 3; level >= 0; level--) {
            if (!is_ram(table))
                return false;
            u64 e = *(const u64 *)(ram_at(table) + ((va >> (12 + 9 * level)) & 0x1ff) * 8);
            if (!(e & X_P))
                return false;
            if (need_write && !(e & 2ULL)) // X_RW
                return false;
            if (level && level < 3 && (e & X_PS)) {
                u64 size = 1ULL << (12 + 9 * level);
                *gpa = (e & X_ADDR & ~(size - 1)) | (va & (size - 1));
                return is_ram(*gpa);
            }
            if (!level) {
                *gpa = (e & X_ADDR) | (va & 0xfff);
                return is_ram(*gpa);
            }
            table = e & X_ADDR;
        }
        return false;
    }
    return fetch_walk(va, gpa);
}

static bool tr_dse_data_walk(u64 va, u64 *gpa) {
    return tr_dse_data_walk_ex(va, false, gpa);
}

static bool tr_dse_read_va(void *opaque, uint64_t va, void *out, size_t len) {
    (void)opaque;
    uint8_t *dst = (uint8_t *)out;
    size_t done = 0;
    while (done < len) {
        u64 cur = va + done;
        u64 gpa = 0;
        if (!tr_dse_data_walk(cur, &gpa))
            return false;
        size_t page_rem = 4096U - (size_t)(cur & 0xFFFULL);
        size_t chunk = len - done < page_rem ? len - done : page_rem;
        if (!is_ram(gpa + chunk - 1))
            return false;
        const uint8_t *src = (const uint8_t *)ram_at(gpa);
        memcpy(dst + done, src, chunk);
        done += chunk;
    }
    return true;
}

static void tr_vm3d_vsync_check_insn(u64 rip, Insn *in) {
    if (__builtin_expect(!dse_vm3d_vsync_fix_enabled() || tr_cpl != 0 || tr_compat ||
                         (walk_paging_flags & TR_WALK_LEGACY32) || tr_t2_mode, 1))
        return;
    bool is_site1 = (in->op == OP_CMOV && in->cc == 6 && in->sz == 8 &&
                     in->next == rip + 4 && in->reg == 0 && in->rm == 1);
    bool is_site2 = (in->op == OP_JCC && in->cc == 14 && in->next == rip + 2 && in->imm == 0x1f);
    if (__builtin_expect(!is_site1 && !is_site2, 1))
        return;
    uint8_t local[4] = {0};
    size_t len = is_site1 ? 4U : 2U;
    if (!tr_dse_read_va(NULL, rip, local, len))
        return;
    if (!dse_vm3d_vsync_patch_insn(tr_cpl, tr_compat, rip, local, len, tr_dse_read_va, NULL))
        return;
    if (is_site1 && local[2] == 0x47u) {
        in->cc = 7; // cmova rax, rcx (cc_reads[6] == cc_reads[7] == F_C | F_Z)
    } else if (is_site2 && local[0] == 0x7Du) {
        in->cc = 13; // jge +0x1f
        in->reads = F_N | F_V;
    }
    tr_vm3d_vsync_patched = true;
}

static void tr_dse_invalidate_gva_locked(uint64_t gva) {
    if (!hblocks)
        return;
    bool killed = false;
    if (p0_ring_enabled) {
        for (u32 s = 0; s < P0_SLOTS; s++) {
            u32 base = s * P0_BLOCKS_PER_SLOT;
            for (u32 i = 0; i < p0_block_count[s]; i++) {
                HostBlock *hb = &hblocks[base + i];
                if (!hb->dead && hb->rip == gva) {
                    kill_block(base + i);
                    dead_slots[dead_slot(hb->view, hb->rip)] = 0;
                    killed = true;
                }
            }
        }
    } else {
        for (u32 i = 0; i < hblock_count[0]; i++) {
            HostBlock *hb = &hblocks[i];
            if (!hb->dead && hb->rip == gva) {
                kill_block(i);
                dead_slots[dead_slot(hb->view, hb->rip)] = 0;
                killed = true;
            }
        }
    }
    for (u32 i = 0; i < hblock_count[1]; i++) {
        u32 idx = BLOCK_BASE(1) + i;
        HostBlock *hb = &hblocks[idx];
        if (!hb->dead && hb->rip == gva) {
            kill_block(idx);
            dead_slots[dead_slot(hb->view, hb->rip)] = 0;
            killed = true;
        }
    }
    if (killed)
        code_published();
    dse_compat_evict_stubs_for_rip(gva);
    vm3d_hwvsync_evict_stubs_for_rip(gva);
}

static bool tr_hb_touches_page(const HostBlock *hb, u64 target_page) {
    if ((hb->rip & ~0xFFFULL) == target_page)
        return true;
    for (int e = 0; e < HB_MAX_FRAMES - 1; e++) {
        if (hb->extra_page[e] == target_page)
            return true;
    }
    return false;
}

static void tr_vm3d_invalidate_page_locked(uint64_t gva) {
    if (!hblocks)
        return;
    u64 target_page = gva & ~0xFFFULL;
    bool killed = false;
    if (p0_ring_enabled) {
        for (u32 s = 0; s < P0_SLOTS; s++) {
            u32 base = s * P0_BLOCKS_PER_SLOT;
            for (u32 i = 0; i < p0_block_count[s]; i++) {
                HostBlock *hb = &hblocks[base + i];
                if (!hb->dead && tr_hb_touches_page(hb, target_page)) {
                    kill_block(base + i);
                    dead_slots[dead_slot(hb->view, hb->rip)] = 0;
                    killed = true;
                }
            }
        }
    } else {
        for (u32 i = 0; i < hblock_count[0]; i++) {
            HostBlock *hb = &hblocks[i];
            if (!hb->dead && tr_hb_touches_page(hb, target_page)) {
                kill_block(i);
                dead_slots[dead_slot(hb->view, hb->rip)] = 0;
                killed = true;
            }
        }
    }
    for (u32 i = 0; i < hblock_count[1]; i++) {
        u32 idx = BLOCK_BASE(1) + i;
        HostBlock *hb = &hblocks[idx];
        if (!hb->dead && tr_hb_touches_page(hb, target_page)) {
            kill_block(idx);
            dead_slots[dead_slot(hb->view, hb->rip)] = 0;
            killed = true;
        }
    }
    if (killed)
        code_published();
    dse_compat_evict_stubs_for_rip(gva);
    vm3d_hwvsync_evict_stubs_for_rip(gva);
}

static bool tr_dse_stub_arm_live(int part, uint64_t arm) {
    if (!arm || !cc_base || (arm & 3ULL) != 0 || arm < PRIV_VA + OFF_CC || (part != 0 && part != 1))
        return false;
    uint64_t off_words = (arm - (PRIV_VA + OFF_CC)) / 4ULL;
    uint64_t lo = (uint64_t)part * CC_PART2_WORD;
    uint64_t hi = lo + CC_SIZE / 4ULL;
    if (off_words < lo || off_words >= hi)
        return false;
    u32 insn = __atomic_load_n(cc_base + off_words, __ATOMIC_ACQUIRE);
    return insn != WORD_DEAD && insn != 0;
}

static void tr_dse_sync_pending_inval_locked(void) {
    uint64_t g = __atomic_load_n(&tr_dse_inval_gen, __ATOMIC_ACQUIRE);
    if (__builtin_expect(g == tr_dse_inval_seen, 1))
        return;
    tr_dse_inval_seen = g;
    if (!hblocks)
        return;
    bool killed = false;
    if (p0_ring_enabled) {
        for (u32 s = 0; s < P0_SLOTS; s++) {
            u32 base = s * P0_BLOCKS_PER_SLOT;
            for (u32 i = 0; i < p0_block_count[s]; i++) {
                HostBlock *hb = &hblocks[base + i];
                if (!hb->dead && hb->cpl == 0) {
                    kill_block(base + i);
                    dead_slots[dead_slot(hb->view, hb->rip)] = 0;
                    killed = true;
                }
            }
        }
    } else {
        for (u32 i = 0; i < hblock_count[0]; i++) {
            HostBlock *hb = &hblocks[i];
            if (!hb->dead && hb->cpl == 0) {
                kill_block(i);
                dead_slots[dead_slot(hb->view, hb->rip)] = 0;
                killed = true;
            }
        }
    }
    for (u32 i = 0; i < hblock_count[1]; i++) {
        u32 idx = BLOCK_BASE(1) + i;
        HostBlock *hb = &hblocks[idx];
        if (!hb->dead && hb->cpl == 0) {
            kill_block(idx);
            dead_slots[dead_slot(hb->view, hb->rip)] = 0;
            killed = true;
        }
    }
    dse_compat_flush_stubs();
    vm3d_hwvsync_flush_stubs();
    if (killed)
        code_published();
}

static bool tr_dse_write_va(void *opaque, uint64_t va, const void *in, size_t len) {
    (void)opaque;
    if (len == 0)
        return true;
    if (len > UINT64_MAX - va)
        return false;
    const uint8_t *src = (const uint8_t *)in;
    // Pass 1: verify every touched page is canonical kernel, writable (X_RW), and backed by RAM.
    size_t done = 0;
    while (done < len) {
        u64 cur = va + done;
        u64 gpa = 0;
        if (!tr_dse_data_walk_ex(cur, true, &gpa))
            return false;
        size_t page_rem = 4096U - (size_t)(cur & 0xFFFULL);
        size_t chunk = len - done < page_rem ? len - done : page_rem;
        if (!is_ram(gpa + chunk - 1))
            return false;
        done += chunk;
    }
    // Pass 2: perform copy now that all pages are validated writable.
    done = 0;
    while (done < len) {
        u64 cur = va + done;
        u64 gpa = 0;
        if (!tr_dse_data_walk_ex(cur, true, &gpa))
            return false;
        size_t page_rem = 4096U - (size_t)(cur & 0xFFFULL);
        size_t chunk = len - done < page_rem ? len - done : page_rem;
        uint8_t *dst = (uint8_t *)ram_at(gpa);
        memcpy(dst, src + done, chunk);
        done += chunk;
    }
    return true;
}

static bool tr_dse_rmw_u32_va(void *opaque, uint64_t va, uint32_t and_mask, uint32_t or_mask,
                              uint32_t *out_new) {
    (void)opaque;
    if ((va & 3ULL) != 0)
        return false;
    u64 gpa = 0;
    if (!tr_dse_data_walk_ex(va, true, &gpa) || !is_ram(gpa + 3ULL))
        return false;
    uint32_t *ptr = (uint32_t *)ram_at(gpa);
    uint32_t val;
    if (and_mask == 0xFFFFFFFFu) {
        val = __atomic_fetch_or(ptr, or_mask, __ATOMIC_ACQ_REL) | or_mask;
    } else if (or_mask == 0u) {
        val = __atomic_fetch_and(ptr, and_mask, __ATOMIC_ACQ_REL) & and_mask;
    } else {
        uint32_t old = __atomic_load_n(ptr, __ATOMIC_ACQUIRE);
        do {
            val = (old & and_mask) | or_mask;
        } while (!__atomic_compare_exchange_n(ptr, &old, val, true,
                                              __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    }
    if (out_new)
        *out_new = val;
    return true;
}

static bool tr_vm3d_stub_has_capacity(u32 alloc_slot) {
    u32 *start = tr_cc;
    if (cur_part == 0 && p0_ring_enabled) {
        u32 *slot_end = cc_base + engine_p0_slot_word_base(alloc_slot) + P0_SLOT_WORDS;
        return start + 64 <= slot_end &&
               p0_block_count[alloc_slot] < P0_BLOCKS_PER_SLOT &&
               p0_pcmap_used[alloc_slot] < (alloc_slot + 1U) * P0_PCMAP_PER_SLOT;
    }
    u32 first_map = cur_part ? (OFF_PCMAP2 - OFF_PCMAP) / sizeof(PcMap) : 0;
    u64 lim = cur_part == 1 && cc_limit >= CC_SIZE ? CC_SIZE - (4ULL << 20) : cc_limit;
    u32 *part_end = cc_base + cur_part * CC_PART2_WORD + (u32)(lim / 4ULL);
    return start + 64 <= part_end &&
           hblock_count[cur_part] < PART_BLOCKS_MAX(cur_part) &&
           pc_map_used[cur_part] < first_map + PCMAP_ENTRIES;
}

static TrResult tr_vm3d_emit_trap_block(int key, int view, int cpl, u64 rip,
                                        u64 frame0, u32 alloc_slot) {
    TrResult res;
    memset(&res, 0, sizeof res);
    res.frames[0] = frame0;
    res.frames[1] = ~0ULL;
    res.key = (int)DSE_UNCACHED_KEY;

    // Pure 3-word EL0 trap block: zero side effects during HC_TRANSLATE so Monitor
    // retries (newly_code/moved/missed_x_mark/flush) can NEVER double-eval Hook 2/3/5.
    const u64 trap_key = 1ULL;
    uint64_t cached = 0;
    if (vm3d_hwvsync_lookup_stub((u32)cur_part, (u32)key, rip, trap_key, false, &cached)) {
        if (tr_dse_stub_arm_live(cur_part, cached)) {
            res.arm = cached;
            return res;
        }
        vm3d_hwvsync_evict_stubs_for_rip(rip);
    }

    u32 *start = tr_cc;
    if (!tr_vm3d_stub_has_capacity(alloc_slot)) {
        res.key = key;
        res.needs_flush = true;
        return res;
    }
    u64 base_va = tr_cc_va(start);
    size_t nwords = vm3d_hwvsync_emit_trap_stub(start, 64, SVC_VM3D_HWVSYNC, rip);
    if (!nwords)
        return res;
    tr_cc = start + nwords;

    u32 *pcm_cursor_p = (cur_part == 0 && p0_ring_enabled) ? &p0_pcmap_used[alloc_slot] : &pc_map_used[cur_part];
    u32 map0 = *pcm_cursor_p;
    pc_map[map0].arm_word = 0;
    pc_map[map0].rip_off = 0;
    *pcm_cursor_p = map0 + 1U;

    u32 idx = (cur_part == 0 && p0_ring_enabled)
                  ? (alloc_slot * P0_BLOCKS_PER_SLOT + p0_block_count[alloc_slot]++)
                  : (BLOCK_BASE(cur_part) + hblock_count[cur_part]++);
    HostBlock *hb = &hblocks[idx];
    memset(hb, 0, sizeof *hb);
    hb->rip = rip;
    hb->view = (u32)key;
    hb->entry_word = (u32)(start - cc_base);
    for (int f = 0; f < HB_MAX_FRAMES; f++) hb->frame[f] = ~0ULL;
    for (int f = 0; f < HB_MAX_FRAMES - 1; f++) hb->extra_page[f] = ~0ULL;
    hb->frame[0] = frame0;
    hb->cpl = (u8)cpl;
    hb->p0_slot = (u8)alloc_slot;
    hb->compat = tr_compat;
    hb->avx = (walk_paging_flags & TR_WALK_AVX) != 0;
    hb->first_word = start[0];
    hb->t2_patch_word = ~0U;
    hb->read_bytes = 0;
    link_block(idx);
    BlockEntry *be = &block_table[cur_part ? BLOCK_TABLE_PART2 + (idx - BLOCK_BASE(1)) : idx];
    be->rip = rip;
    be->key = DSE_UNCACHED_KEY;
    be->arm_off = hb->entry_word;
    be->arm_words = (u32)nwords;
    be->map_off = map0;
    be->map_count = 1U;
    __sync_synchronize();
    if (cur_part == 0 && p0_ring_enabled) {
        __atomic_store_n(&ctx_ptr->p0_slot_block_count[alloc_slot], (u64)p0_block_count[alloc_slot], __ATOMIC_RELEASE);
        p0_cc_cursor[alloc_slot] = tr_cc;
    } else {
        if (cur_part == 0)
            __atomic_store_n(&ctx_ptr->block_count, (u64)hblock_count[0], __ATOMIC_RELEASE);
        else
            __atomic_store_n(&ctx_ptr->block_count_private, (u64)hblock_count[1], __ATOMIC_RELEASE);
        cc_cursor[cur_part] = tr_cc;
    }
    code_published();
    vm3d_hwvsync_record_stub((u32)cur_part, (u32)key, rip, trap_key, false, base_va);
    res.arm = base_va;
    (void)view;
    return res;
}

void tr_vm3d_hwvsync_eval_host(void *ctx, uint64_t rip, uint64_t cr3) {
    EngineCtx *caller = (EngineCtx *)ctx;
    if (!caller)
        return;
    caller->req_r[0] = 0;
    caller->req_r[1] = 0;
    if (caller->cpl != 0 || caller->compat != 0)
        return;
    Vm3dHookEntry hw_hook;
    if (!vm3d_hwvsync_match_hook(rip, &hw_hook))
        return;
    walk_cr3 = cr3;
    walk_cpl = 0;
    tr_cpl = 0;
    tr_compat = false;
    fetch_cache_valid = false;
    u32 vcpu_idx = 0;
    if (cfg.priv && (uintptr_t)caller >= (uintptr_t)(cfg.priv + OFF_CTX)) {
        uintptr_t delta = (uintptr_t)caller - (uintptr_t)(cfg.priv + OFF_CTX);
        u32 cand = (u32)(delta / CTX_SLOT);
        if (cand < MAX_VCPUS) vcpu_idx = cand;
    }
    Vm3dCpuRegs regs;
    for (int ri = 0; ri < 16; ri++)
        regs.x[ri] = caller->x[ri];
    regs.spsr = caller->spsr;
    regs.pf = caller->x[R_PF];
    regs.af = caller->x[R_AF];
    regs.cr8 = (uint8_t)(caller->apic_tpr >> 4);
    Vm3dEvalResult act = vm3d_hwvsync_eval(&hw_hook, vcpu_idx, &regs,
                                           tr_dse_read_va, tr_dse_write_va,
                                           tr_dse_rmw_u32_va, NULL);
    for (int ri = 0; ri < 16; ri++)
        caller->x[ri] = regs.x[ri];
    caller->spsr = regs.spsr;
    caller->x[R_PF] = regs.pf;
    caller->x[R_AF] = regs.af;
    if (act.kind == VM3D_ACT_JUMP && act.target_rip != 0) {
        caller->req_r[0] = act.target_rip;
        caller->req_r[1] = act.push_rs_zero ? 1ULL : 0ULL;
    }
}

static EngineCtx *tr_dse_find_caller_ctx(int view, uint64_t cr3, uint64_t rip) {
    if (!ctx_ptr || !cfg.priv)
        return ctx_ptr;
    u32 vc = ctx_ptr->vcpu_count ? ctx_ptr->vcpu_count : 1;
    if (vc > MAX_VCPUS) vc = MAX_VCPUS;
    for (u32 i = 0; i < vc; i++) {
        EngineCtx *c = (EngineCtx *)(cfg.priv + OFF_CTX + (u64)i * CTX_SLOT);
        if (c->req_a[1] == rip && (int)c->view == view && c->req_a[5] == cr3)
            return c;
    }
    return ctx_ptr;
}

static TrResult tr_dse_emit_ret_block(int key, int view, int cpl, u64 rip,
                                      u64 frame0, u32 alloc_slot, bool uncached,
                                      u64 ret_val) {
    TrResult res;
    memset(&res, 0, sizeof res);
    res.frames[0] = frame0;
    res.frames[1] = ~0ULL;
    res.key = uncached ? (int)DSE_UNCACHED_KEY : key;

    u32 *start = tr_cc;
    // Defensive capacity check alongside tr_needs_flush() before mutating code cache, pc_map, or hblocks.
    if (cur_part == 0 && p0_ring_enabled) {
        u32 *slot_end = cc_base + engine_p0_slot_word_base(alloc_slot) + P0_SLOT_WORDS;
        if (start + 64 > slot_end ||
            p0_block_count[alloc_slot] >= P0_BLOCKS_PER_SLOT ||
            p0_pcmap_used[alloc_slot] >= (alloc_slot + 1U) * P0_PCMAP_PER_SLOT) {
            res.needs_flush = true;
            return res;
        }
    } else {
        u32 first_map = cur_part ? (OFF_PCMAP2 - OFF_PCMAP) / sizeof(PcMap) : 0;
        u64 lim = cur_part == 1 && cc_limit >= CC_SIZE ? CC_SIZE - (4ULL << 20) : cc_limit;
        u32 *part_end = cc_base + cur_part * CC_PART2_WORD + (u32)(lim / 4ULL);
        if (start + 64 > part_end ||
            hblock_count[cur_part] >= PART_BLOCKS_MAX(cur_part) ||
            pc_map_used[cur_part] >= first_map + PCMAP_ENTRIES) {
            res.needs_flush = true;
            return res;
        }
    }
    u64 base_va = tr_cc_va(start);
    bool use_l1 = use_native_l1(cpl, tr_compat);
    u64 ret_miss_va = use_l1 ? STUB(PRIV_VA + OFF_STUBS + STUB_OFF_RET_MISS_L1) : STUB(tr_stub_ret_miss);
    size_t nwords = dse_emit_return_u64_stub_ex(start, 64, base_va, ret_miss_va, ret_val, tr_compat);
    if (!nwords)
        return res;
    tr_cc = start + nwords;

    u32 *pcm_cursor_p = (cur_part == 0 && p0_ring_enabled) ? &p0_pcmap_used[alloc_slot] : &pc_map_used[cur_part];
    u32 map0 = *pcm_cursor_p;
    pc_map[map0].arm_word = 0;
    pc_map[map0].rip_off = 0;
    *pcm_cursor_p = map0 + 1U;

    u32 idx = (cur_part == 0 && p0_ring_enabled)
                  ? (alloc_slot * P0_BLOCKS_PER_SLOT + p0_block_count[alloc_slot]++)
                  : (BLOCK_BASE(cur_part) + hblock_count[cur_part]++);
    HostBlock *hb = &hblocks[idx];
    memset(hb, 0, sizeof *hb);
    hb->rip = rip;
    hb->view = (u32)key;
    hb->entry_word = (u32)(start - cc_base);
    for (int f = 0; f < HB_MAX_FRAMES; f++) hb->frame[f] = ~0ULL;
    for (int f = 0; f < HB_MAX_FRAMES - 1; f++) hb->extra_page[f] = ~0ULL;
    hb->frame[0] = frame0;
    hb->cpl = (u8)cpl;
    hb->p0_slot = (u8)alloc_slot;
    hb->compat = tr_compat;
    hb->avx = (walk_paging_flags & TR_WALK_AVX) != 0;
    hb->first_word = start[0];
    hb->t2_patch_word = ~0U;
    hb->read_bytes = 0; // never revive via dead_slots
    link_block(idx);
    if (!uncached)
        tr_code_page_note(view, cpl, tr_compat, rip & ~0xfffULL, frame0);
    BlockEntry *be = &block_table[cur_part ? BLOCK_TABLE_PART2 + (idx - BLOCK_BASE(1)) : idx];
    be->rip = rip;
    be->key = uncached ? DSE_UNCACHED_KEY : hb->view;
    be->arm_off = hb->entry_word;
    be->arm_words = (u32)nwords;
    be->map_off = map0;
    be->map_count = 1U;
    if (!uncached) {
        map_insert((int)hb->view, rip, idx + 1);
        hb->registered = true;
    }
    __sync_synchronize();
    if (cur_part == 0 && p0_ring_enabled) {
        __atomic_store_n(&ctx_ptr->p0_slot_block_count[alloc_slot], (u64)p0_block_count[alloc_slot], __ATOMIC_RELEASE);
        p0_cc_cursor[alloc_slot] = tr_cc;
    } else {
        if (cur_part == 0)
            __atomic_store_n(&ctx_ptr->block_count, (u64)hblock_count[0], __ATOMIC_RELEASE);
        else
            __atomic_store_n(&ctx_ptr->block_count_private, (u64)hblock_count[1], __ATOMIC_RELEASE);
        cc_cursor[cur_part] = tr_cc;
    }
    code_published();
    res.arm = base_va;
    return res;
}

bool tr_translate_fast(int view, uint64_t cr3, int cpl, bool compat, uint64_t rip, bool single, TrResult *out) {
    memset(out, 0, sizeof *out);
    out->frames[0] = out->frames[1] = ~0ULL;
    tr_dse_sync_pending_inval_locked();
    tr_compat = compat;
    tr_cpl = cpl;
    walk_cr3 = cr3;
    walk_cpl = cpl;
    fetch_cache_valid = false;
    __atomic_store_n(&tr_fpcr_merges_scalar, !tr_no_afp && ctx_ptr->fpcr_merges_scalar != 0, __ATOMIC_RELAXED);
    tr_refresh_isa_features();
    if (view > view_high)
        view_high = view;
    int key = block_key(view, cr3, cpl, rip, true);
    out->key = key;

    if (!single && !tr_compat) {
        bool dse_slow = dse_compat_needs_slow_path(cpl, rip);
        bool hw_slow = vm3d_hwvsync_needs_slow_path(cpl, rip);
        if (__builtin_expect(dse_slow || hw_slow, 0)) {
            uint64_t dse_new_gvas[16];
            size_t dse_new_cnt = 0;
            if (dse_slow &&
                dse_compat_discover_at_va(cpl, rip, tr_dse_read_va, NULL, dse_new_gvas, 16, &dse_new_cnt)) {
                for (size_t di = 0; di < dse_new_cnt; di++)
                    tr_dse_invalidate_gva_locked(dse_new_gvas[di]);
            }
            if (hw_slow &&
                vm3d_hwvsync_discover_at_va(cpl, rip, tr_dse_read_va, NULL, dse_new_gvas, 16, &dse_new_cnt)) {
                for (size_t di = 0; di < dse_new_cnt; di++)
                    tr_vm3d_invalidate_page_locked(dse_new_gvas[di]);
            }
            if ((dse_slow && dse_compat_match_hook(rip, NULL)) ||
                (hw_slow && vm3d_hwvsync_match_hook(rip, NULL))) {
                *out = do_translate(key, view, cr3, cpl, rip, false);
                if (!out->key)
                    out->key = key;
                return true;
            }
            // Non-hook block: fall through to map_find() so already-translated blocks stay cached.
        }
    }

    if (!single) {
        u32 hit = map_find(key, rip);
        if (hit) {
            if (key_counts_shared(key, cpl))
                stats.shared_found++;
            stats.par_fast_hits++;
            out->arm = tr_cc_va(cc_base + hblocks[hit - 1].entry_word);
            out->frames[0] = hblocks[hit - 1].frame[0];
            result_second_frame(out, &hblocks[hit - 1]);
            tr_code_page_note(view, cpl, compat, rip, hblocks[hit - 1].frame[0]);
            return true;
        }
    }

    if (tr_needs_flush()) {
        if (ctx_ptr->vcpu_count > 1) {
            out->needs_flush = true;
            return true;
        }
        flush_everything();
        out->flushed = true;
    }
    cur_part = KEY_PART(key);
    if (cur_part == 0 && p0_ring_enabled && !p0_try_advance_empty_slot()) {
        if (ctx_ptr->vcpu_count > 1) {
            out->needs_flush = true;
            return true;
        }
        flush_everything();
        out->flushed = true;
    }

    if (!single) {
        u64 frame;
        if (frame_unprotected(rip, &frame)) {
            out->unprotected = frame + 1;
            return true;
        }
        u64 t_reuse = translation_clock();
        if (reuse_dead_block((u32)key, cpl, rip, out)) {
            stats.translate_ns += translation_clock() - t_reuse;
            return true;
        }
    }

    if (!par_translate_enabled || single || cfg.profile_compile_inputs) {
        *out = do_translate(key, view, cr3, cpl, rip, single);
        if (key_counts_shared(out->key, cpl) && !out->unprotected && !out->needs_flush)
            stats.shared_blocks++;
        if (!out->key)
            out->key = key;
        return true;
    }

    ParScratch *ps = par_scratch_get();
    if (!ps) {
        *out = do_translate(key, view, cr3, cpl, rip, single);
        if (key_counts_shared(out->key, cpl) && !out->unprotected && !out->needs_flush)
            stats.shared_blocks++;
        if (!out->key)
            out->key = key;
        return true;
    }

    // Snapshot concurrency tokens & frame0 BEFORE releasing translatorLock.
    ps->prep_ticks = 0;
    ps->view = view;
    ps->key = key;
    ps->cpl = cpl;
    ps->cr3 = cr3;
    ps->rip = rip;
    ps->page = rip & ~0xfffULL;
    ps->compat = compat;
    ps->walk_flags = walk_paging_flags;
    ps->fgen_flush = __atomic_load_n(&tr_flush_gen, __ATOMIC_ACQUIRE);
    ps->pt_gen = __atomic_load_n(&tr_pt_inval_gen, __ATOMIC_ACQUIRE);
    u64 gpa0 = 0;
    ps->have_gpa0 = fetch_walk(rip, &gpa0);
    ps->frame0 = ps->have_gpa0 ? (gpa0 & ~0xfffULL) : ~0ULL;
    if (ps->have_gpa0 && frame_allows_hot_smc(ps->frame0, cpl, compat)) {
        *out = do_translate(key, view, cr3, cpl, rip, single);
        if (key_counts_shared(out->key, cpl) && !out->unprotected && !out->needs_flush)
            stats.shared_blocks++;
        if (!out->key)
            out->key = key;
        return true;
    }
    ps->frame1 = ~0ULL;
    ps->fgen0 = (ps->frame0 != ~0ULL)
                    ? __atomic_load_n(&tr_frame_inval_gen[(ps->frame0 >> 12) & (PAR_GEN_BUCKETS - 1U)], __ATOMIC_ACQUIRE)
                    : 0ULL;
    ps->fgen1 = 0ULL;
    ps->res_kind = PAR_RES_NONE;
    ps->need_post = false;
    ps->par_overflow = false;
    ps->t2_rp_ok = false;
    memset(&ps->t2_rp, 0, sizeof ps->t2_rp);
    memset(ps->t2_fgen, 0, sizeof ps->t2_fgen);
    return false;
}

void tr_translate_prepare(void) {
    ParScratch *ps = tls_par;
    if (!ps)
        return;
    u64 prep_t0 = translation_clock();

    tr_compat = ps->compat;
    tr_cpl = ps->cpl;
    tr_single_step = false;
    walk_cr3 = ps->cr3;
    walk_cpl = ps->cpl;
    walk_paging_flags = ps->walk_flags;
    tr_refresh_isa_features();
    cur_part = KEY_PART(ps->key);
    fetch_cache_valid = false;
    fetch_lo = ~0ULL;
    fetch_hi = 0;
    ps->stub_cnt = 0;
    ps->link_cnt = 0;
    ps->pic_cnt = 0;
    ps->code_words = 0;
    ps->pcm_count = 0;
    ps->snap_off = 0;
    ps->snap_len = 0;
    ps->aot_have_page_hash = false;
    ps->aot_page_hash = 0;
    ps->aot_record_eligible = false;
    ps->t2_has_loop = false;
    ps->t2_rp_ok = false;
    ps->t2_patch_off = ~0U;
    ps->aot_t2_patch_off = AOT_NO_PATCH_WORD;
    ps->aot_t2_head_off = 0;
    ps->aot_t2_min_off = 0;
    ps->aot_t2_span_bytes = 0;
    ps->t2_head_rip = 0;
    ps->par_overflow = false;
    memset(&ps->t2_rp, 0, sizeof ps->t2_rp);
    memset(ps->t2_fgen, 0, sizeof ps->t2_fgen);
    block_stats_reset(&ps->sdelta);

    // Hot-SMC anonymous JIT pages emit inline entry verification in do_translate and never touch AOT cache.
    if (ps->have_gpa0 && frame_allows_hot_smc(ps->frame0, ps->cpl, ps->compat)) {
        ps->res_kind = PAR_RES_FALLBACK_LOCKED;
        ps->prep_ticks = translation_clock() - prep_t0;
        return;
    }

    // ---- Lock-Free Persistent AOT Fast Path (mmap disk + lock-free stage table + seqlock frame hash) ----
    if (tr_aot_active && aot_cache && ps->have_gpa0 && ps->frame0 < cfg.ram_size &&
        !vm3d_hwvsync_page_has_hook(ps->page) &&
        dse_vm3d_vsync_fix_enabled() == tr_aot_vm3d_vsync_fix &&
        vm3d_hwvsync_enabled() == tr_aot_vm3d_hwvsync) {
        ps->aot_page_hash = aot_hash_frame_cached(aot_cache, ps->frame0, ram_at(ps->frame0));
        ps->aot_have_page_hash = true;
        AotKey akey = {
            .page_hash = ps->aot_page_hash,
            .abi_hash = aot_abi_hash,
            .mode_bits = aot_build_mode_bits(ps->cpl, ps->compat, false),
            .page_offset = (u16)(ps->rip & 0xFFFULL),
            .flags = aot_build_flags(),
        };
        AotBlockView aview;
        if (aot_lookup(aot_cache, &akey, &aview) &&
            aview.code_words > 0 && aview.code_words <= PAR_CODE_CAP &&
            aview.pcm_count <= PAR_PCM_CAP) {
            if (aot_materialize(aot_cache, &aview, ps->rip, ps->code, PAR_CODE_CAP,
                                ps->pcm, PAR_PCM_CAP, 0ULL, cur_part,
                                &aot_stubs, NULL, NULL)) {
                bool reloc_ok = true;
                for (u16 ri = 0; ri < aview.reloc_count; ri++) {
                    const AotReloc *r = &aview.relocs[ri];
                    if (r->type == AOT_RELOC_STUB_BRANCH) {
                        if (ps->stub_cnt >= PAR_MAX_STUBS) { reloc_ok = false; break; }
                        ps->stubs[ps->stub_cnt++] = (ParStubSite){
                            r->word_off, (u8)(r->aux & 0x7FU), (u8)((r->aux & 0x80U) ? 1u : 0u)
                        };
                    } else if (r->type == AOT_RELOC_CC_BRANCH) {
                        if (ps->link_cnt >= PAR_MAX_LINKS) { reloc_ok = false; break; }
                        ps->links[ps->link_cnt++] = (ParLinkSite){ r->word_off, r->aux2, r->aux };
                    } else if (r->type == AOT_RELOC_PIC_SLOT) {
                        if (ps->pic_cnt >= MAX_PIC_SITES) { reloc_ok = false; break; }
                        ps->pics[ps->pic_cnt].add_off = r->word_off;
                        ps->pics[ps->pic_cnt].meta_slot_off = r->aux2;
                        ps->pics[ps->pic_cnt].cold_add_off = r->pad;
                        ps->pics[ps->pic_cnt].ways = r->aux ? r->aux : 1U;
                        ps->pics[ps->pic_cnt].site_rip = 0ULL;
                        ps->pic_cnt++;
                    }
                }
                if (reloc_ok) {
                    ps->code_words = aview.code_words;
                    ps->pcm_count = aview.pcm_count;
                    if (aview.read_bytes > 0 && (u32)aview.read_off + aview.read_bytes <= 4096U) {
                        ps->snap_off = aview.read_off;
                        ps->snap_len = aview.read_bytes;
                        memcpy(ps->snap_bytes, ram_at(ps->frame0 + aview.read_off), aview.read_bytes);
                    }
                    ps->t2_has_loop = (aview.t2_patch_word_off != AOT_NO_PATCH_WORD);
                    ps->t2_patch_off = ps->t2_has_loop ? aview.t2_patch_word_off : ~0U;
                    ps->aot_t2_patch_off = aview.t2_patch_word_off;
                    ps->aot_t2_head_off = aview.t2_head_off;
                    ps->aot_t2_min_off = aview.t2_min_off;
                    ps->aot_t2_span_bytes = aview.t2_span_bytes;
                    ps->t2_head_rip = ps->rip + aview.t2_head_off;
                    if (ps->t2_has_loop && aview.t2_span_bytes > 0 &&
                        (u32)aview.t2_min_off + aview.t2_span_bytes <= 4096U) {
                        ps->t2_rp.n_pages = 1;
                        ps->t2_rp.ic_cnt = 0;
                        ps->t2_rp.has_backedge = (aview.t2_head_off > 0) ? 1U : 0U;
                        ps->t2_rp.view = (u16)(ps->view >= 0 && ps->view < MAX_VIEWS ? ps->view : 0);
                        ps->t2_rp.pages[0] = (T2PageSlice){ ps->page, ps->frame0, aview.t2_min_off, aview.t2_span_bytes };
                        ps->t2_rp.prio_tier = tr_t2_detect_priority(&ps->t2_rp, ps->aot_have_page_hash, ps->aot_page_hash);
                        ps->t2_rp_ok = true;
                    }
                    ps->res_kind = PAR_RES_AOT_HIT;
                    ps->prep_ticks = translation_clock() - prep_t0;
                    return;
                }
                ps->stub_cnt = 0;
                ps->link_cnt = 0;
                ps->pic_cnt = 0;
            }
        }
    }

    // ---- Lock-Free Cold Decode + Forward-DAG + Flag Liveness + ARM64 Emit into TLS Scratch ----
    Insn *list = ps->list;
    int count = 0;
    u64 pc = ps->rip, page = ps->page, gpa1 = ~0ULL, frame;
    bool allow_cross_t2 = t2_enabled() && t2_multipage_enabled() && (ps->cpl == 3 || t2_eager_mode()) &&
                          !tr_precise_flags && !cfg.all_flags_live && !cfg.profile_compile_inputs &&
                          ps->frame0 != ~0ULL && ps->frame0 < cfg.ram_size;
    bool allow_lookahead = t2_enabled() && !tr_precise_flags && !cfg.all_flags_live && !cfg.profile_compile_inputs;
    bool crossed_t2_probe = false;
    int page0_cnt = 0;
    u64 page0_pc = 0, page0_f1 = ~0ULL, page0_fgen1 = 0ULL, page0_hi = 0;
    bool inner_lookahead = false;
    int inner_saved_cnt = 0, inner_limit = 0;
    u64 inner_saved_pc = 0, inner_saved_hi = 0, inner_target = 0;
    tr_vm3d_vsync_patched = false;
    do {
        if (crossed_t2_probe && pc >= page + 8192ULL - 15ULL)
            break;
        if (!crossed_t2_probe && (pc & 0xfff) > 4096 - 15) {
            if (!fetch_walk((pc | 0xfff) + 1, &gpa1))
                gpa1 = ~0ULL;
            if (gpa1 != ~0ULL && ps->frame1 == ~0ULL) {
                u64 f1 = gpa1 & ~0xfffULL;
                ps->fgen1 = __atomic_load_n(&tr_frame_inval_gen[(f1 >> 12) & (PAR_GEN_BUCKETS - 1U)], __ATOMIC_ACQUIRE);
            }
            if (!allow_cross_t2 && frame_unprotected((pc | 0xfff) + 1, &frame)) {
                if (inner_lookahead)
                    break;
                ps->res_kind = PAR_RES_UNPROTECTED;
                ps->fault_or_unprot = frame + 1;
                ps->prep_ticks = translation_clock() - prep_t0;
                return;
            }
        }
        if (__builtin_expect(count > 0 && ps->cpl == 0 && !ps->compat &&
                             vm3d_hwvsync_page_has_hook(pc) &&
                             vm3d_hwvsync_match_hook(pc, NULL), 0))
            break;
        u64 prev_fetch_hi = fetch_hi;
        x86_decode(pc, &list[count]);
        tr_vm3d_vsync_check_insn(pc, &list[count]);
        Insn *in = &list[count];
        if (in->op == OP_BAD && in->why && !strcmp(in->why, "FETCH_FAULT")) {
            if (crossed_t2_probe || inner_lookahead)
                break;
            if (count == 0) {
                ps->res_kind = PAR_RES_FETCH_FAULT;
                ps->fault_or_unprot = in->target ? in->target : pc;
                ps->prep_ticks = translation_clock() - prep_t0;
                return;
            }
            break;
        }
        if (inner_lookahead && in->next > page + 4096ULL)
            break;
        if (crossed_t2_probe && in->next > page + 8192ULL)
            break;
        if (!crossed_t2_probe && !inner_lookahead && in->next >= page + 4096ULL) {
            bool ukey_stop = ((ps->key & KEY_USER_FRAME) == KEY_USER_FRAME && in->next > page + 4096ULL && count > 0);
            bool hot1_stop = (count > 0 && in->next > page + 4096ULL && gpa1 != ~0ULL &&
                              frame_allows_hot_smc(gpa1 & ~0xfffULL, ps->cpl, ps->compat));
            if (ukey_stop || hot1_stop) {
                page0_cnt = count;
                page0_pc = pc;
                page0_f1 = ~0ULL;
                page0_fgen1 = 0ULL;
                page0_hi = prev_fetch_hi;
            } else {
                page0_cnt = count + 1;
                page0_pc = in->next;
                page0_f1 = (in->next > page + 4096ULL && gpa1 != ~0ULL) ? (gpa1 & ~0xfffULL) : ~0ULL;
                page0_fgen1 = ps->fgen1;
                page0_hi = fetch_hi;
            }
            if (allow_cross_t2 && !vm3d_hwvsync_page_has_hook(page + 4096ULL) &&
                !insn_is_terminator(in) && count + 2 < MAX_INSNS) {
                if (gpa1 == ~0ULL && !fetch_walk(page + 4096ULL, &gpa1))
                    gpa1 = ~0ULL;
                if (gpa1 != ~0ULL && (gpa1 & ~0xfffULL) < cfg.ram_size &&
                    !frame_allows_hot_smc(gpa1 & ~0xfffULL, ps->cpl, ps->compat)) {
                    pc = in->next;
                    count++;
                    crossed_t2_probe = true;
                }
            }
            if (!crossed_t2_probe) {
                if (ukey_stop || hot1_stop)
                    break;
                pc = in->next;
                count++;
                if (in->next > page + 4096ULL) {
                    if (gpa1 != ~0ULL)
                        ps->frame1 = gpa1 & ~0xfffULL;
                    break;
                }
            }
        } else {
            pc = in->next;
            count++;
        }
        if (inner_lookahead) {
            if ((in->op == OP_JCC || in->op == OP_JRCXZ) &&
                in->target >= ps->rip && in->target < inner_target &&
                t2_backedge_worth_break(list, count, in->target, true)) {
                inner_lookahead = false;
                break;
            }
            if (count >= inner_limit)
                break;
        } else if (t2_enabled() && (in->op == OP_JCC || in->op == OP_JRCXZ) &&
                   in->target >= ps->rip && in->target < in->rip) {
            if (in->target > ps->rip && !crossed_t2_probe && allow_lookahead &&
                count + 4 < MAX_INSNS &&
                t2_inner_lookahead_worth(list, count, in->target)) {
                inner_lookahead = true;
                inner_saved_cnt = count;
                inner_saved_pc = pc;
                inner_saved_hi = fetch_hi;
                inner_target = in->target;
                inner_limit = count + 96;
            } else if (t2_backedge_worth_break(list, count, in->target, !crossed_t2_probe)) {
                break;
            }
        }
    } while (count < MAX_INSNS && !insn_is_terminator(&list[count - 1]) &&
             ((pc & ~0xfffULL) == page || (crossed_t2_probe && (pc & ~0xfffULL) == page + 4096ULL)));

    if (inner_lookahead) {
        const Insn *last_i = &list[count - 1];
        bool closed = (last_i->op == OP_JMP && last_i->target >= ps->rip && last_i->target < inner_target &&
                       t2_backedge_worth_break(list, count, last_i->target, true));
        if (!closed) {
            count = inner_saved_cnt;
            pc = inner_saved_pc;
            fetch_hi = inner_saved_hi;
        }
    }
    if (crossed_t2_probe) {
        u64 f1_cand = (gpa1 != ~0ULL) ? (gpa1 & ~0xfffULL) : ~0ULL;
        if (count > page0_cnt && list[count - 1].next > page + 4096ULL &&
            t2_cross_page_loop_ok(list, count, page, ps->frame0, f1_cand, ps->cpl)) {
            if (frame_unprotected(page + 4096ULL, &frame)) {
                ps->res_kind = PAR_RES_UNPROTECTED;
                ps->fault_or_unprot = frame + 1;
                ps->prep_ticks = translation_clock() - prep_t0;
                return;
            }
            if ((ps->key & KEY_USER_FRAME) == KEY_USER_FRAME && ps->frame0 < cfg.ram_size) {
                uframe_priv_mark(ps->frame0 >> 12, ps->rip);
                ps->res_kind = PAR_RES_FALLBACK_LOCKED;
                ps->prep_ticks = translation_clock() - prep_t0;
                return;
            }
            ps->frame1 = f1_cand;
            ps->fgen1 = __atomic_load_n(&tr_frame_inval_gen[(f1_cand >> 12) & (PAR_GEN_BUCKETS - 1U)], __ATOMIC_ACQUIRE);
        } else {
            count = page0_cnt;
            pc = page0_pc;
            ps->frame1 = page0_f1;
            ps->fgen1 = page0_fgen1;
            fetch_hi = page0_hi;
        }
    }
    if (ps->frame1 != ~0ULL && frame_unprotected(page + 4096ULL, &frame)) {
        ps->res_kind = PAR_RES_UNPROTECTED;
        ps->fault_or_unprot = frame + 1;
        ps->prep_ticks = translation_clock() - prep_t0;
        return;
    }

    if (ps->frame1 != ~0ULL && frame_allows_hot_smc(ps->frame1, ps->cpl, ps->compat)) {
        ps->res_kind = PAR_RES_FALLBACK_LOCKED;
        ps->prep_ticks = translation_clock() - prep_t0;
        return;
    }

    u64 next_page = page + 4096ULL;
    if (!mark_ftol2_calls(list, count, ps->key, ps->rip, ps->frame0,
                          &ps->frame1, &next_page, true, NULL)) {
        ps->res_kind = PAR_RES_FALLBACK_LOCKED;
        ps->prep_ticks = translation_clock() - prep_t0;
        return;
    }
    tr_par_active = true;
    tr_par_block_start = ps->code;
    ColdEmitOut ceo;
    emit_cold_block(ps->view, ps->key, ps->rip, page, ps->cpl, false, ps->frame0, ps->frame1,
                    list, count, ps->code, PAR_CODE_CAP, ps->pcm, PAR_PCM_CAP,
                    &ps->sdelta, &ceo);
    u32 emitted_words = (u32)(tr_cc - ps->code);
    bool aot_ok = tr_aot_active && tr_aot_cap.active && !tr_aot_cap.ineligible && !ceo.t2_no_aot &&
                  !tr_vm3d_vsync_patched && !vm3d_hwvsync_page_has_hook(page) &&
                  ps->frame1 == ~0ULL && ps->frame0 < cfg.ram_size &&
                  ps->aot_have_page_hash && fetch_lo >= page && fetch_hi <= page + 4096;
    if (aot_ok)
        ps->aot_cap = tr_aot_cap;
    tr_aot_cap.active = false;
    tr_par_active = false;

    if (ceo.overflow || ps->par_overflow || emitted_words == 0 || emitted_words > PAR_CODE_CAP) {
        ps->res_kind = PAR_RES_FALLBACK_LOCKED;
        ps->prep_ticks = translation_clock() - prep_t0;
        return;
    }
    if (ceo.t2_rp_ok && (ceo.t2_rp.n_pages > 1 || ceo.t2_rp.ic_cnt > 0)) {
        if ((ps->key & KEY_USER_FRAME) == KEY_USER_FRAME && ps->frame0 < cfg.ram_size) {
            uframe_priv_mark(ps->frame0 >> 12, ps->rip);
            ps->res_kind = PAR_RES_FALLBACK_LOCKED;
            ps->prep_ticks = translation_clock() - prep_t0;
            return;
        }
        for (u8 p = 1; p < ceo.t2_rp.n_pages; p++) {
            u64 cframe;
            if (extra_frame_unprotected(ceo.t2_rp.pages[p].page_va, &cframe)) {
                ps->res_kind = PAR_RES_UNPROTECTED;
                ps->fault_or_unprot = cframe + 1;
                ps->prep_ticks = translation_clock() - prep_t0;
                return;
            }
            ps->t2_fgen[p] = __atomic_load_n(&tr_frame_inval_gen[(ceo.t2_rp.pages[p].frame_gpa >> 12) & (PAR_GEN_BUCKETS - 1U)], __ATOMIC_ACQUIRE);
        }
    }

    ps->code_words = emitted_words;
    ps->pcm_count = ceo.pcm_written;
    ps->aot_record_eligible = aot_ok;
    ps->t2_has_loop = !tr_vm3d_vsync_patched && !vm3d_hwvsync_page_has_hook(page) &&
                      (ceo.t2_head_i >= 0 && ceo.t2_patch_off != ~0U && ceo.t2_rp_ok);
    ps->t2_rp_ok = ceo.t2_rp_ok;
    ps->t2_rp = ceo.t2_rp;
    if (ps->t2_has_loop && ps->t2_rp_ok)
        ps->t2_rp.prio_tier = tr_t2_detect_priority(&ps->t2_rp, ps->aot_have_page_hash, ps->aot_page_hash);
    ps->t2_patch_off = ceo.t2_patch_off;
    ps->aot_t2_patch_off = ceo.aot_t2_patch_off;
    ps->aot_t2_head_off = ceo.aot_t2_head_off;
    ps->aot_t2_min_off = ceo.aot_t2_min_off;
    ps->aot_t2_span_bytes = ceo.aot_t2_span_bytes;
    ps->t2_head_rip = ceo.t2_head_rip;

    if (ps->frame1 == ~0ULL && (!ps->t2_rp_ok || ps->t2_rp.n_pages <= 1) &&
        ps->frame0 < cfg.ram_size && fetch_lo < fetch_hi) {
        u64 page_end = page + 4096;
        u64 lo = fetch_lo < page ? page : fetch_lo;
        u64 hi = fetch_hi < page_end ? fetch_hi : page_end;
        if (hi > lo && hi - lo <= 4096ULL) {
            ps->snap_off = (u16)(lo & 0xfffULL);
            ps->snap_len = (u16)(hi - lo);
            memcpy(ps->snap_bytes, ram_at(ps->frame0 + ps->snap_off), ps->snap_len);
        }
    }
    ps->res_kind = PAR_RES_COLD;
    ps->prep_ticks = translation_clock() - prep_t0;
}

int tr_translate_commit(TrResult *out) {
    u64 com_t0 = translation_clock();
    memset(out, 0, sizeof *out);
    out->frames[0] = out->frames[1] = ~0ULL;
    ParScratch *ps = tls_par;
    if (!ps)
        return 0;

    tr_compat = ps->compat;
    tr_cpl = ps->cpl;
    tr_single_step = false;
    walk_cr3 = ps->cr3;
    walk_cpl = ps->cpl;
    walk_paging_flags = ps->walk_flags;
    fetch_cache_valid = false;
    if (ps->view > view_high)
        view_high = ps->view;
    out->key = ps->key;
    ps->need_post = false;

    if (ps->res_kind == PAR_RES_FALLBACK_LOCKED) {
        stats.par_fallbacks++;
        *out = do_translate(ps->key, ps->view, ps->cr3, ps->cpl, ps->rip, false);
        if (key_counts_shared(out->key, ps->cpl) && !out->unprotected && !out->needs_flush)
            stats.shared_blocks++;
        if (!out->key)
            out->key = ps->key;
        return out->needs_flush ? -1 : 1;
    }

    if (tr_needs_flush()) {
        if (ctx_ptr->vcpu_count > 1) {
            out->needs_flush = true;
            return -1;
        }
        flush_everything();
        out->flushed = true;
    }

    // 1. Re-verify translation domain key & concurrent duplicate publication.
    int key_now = block_key(ps->view, ps->cr3, ps->cpl, ps->rip, true);
    out->key = key_now;
    if (key_now != ps->key || (IS_KEY_PFN_USER(key_now) &&
        (ps->frame0 >> 12) != (u32)(key_now & 0x00ffffffu))) {
        stats.par_retries++;
        return 0;
    }
    u32 dup = map_find(key_now, ps->rip);
    if (dup) {
        stats.par_dups++;
        if (key_counts_shared(key_now, ps->cpl))
            stats.shared_found++;
        out->arm = tr_cc_va(cc_base + hblocks[dup - 1].entry_word);
        out->frames[0] = hblocks[dup - 1].frame[0];
        result_second_frame(out, &hblocks[dup - 1]);
        stats.translate_ns += ps->prep_ticks + (translation_clock() - com_t0);
        return 1;
    }

    // 2. Verify flush / page-table / SMC generations unchanged since before decode!
    if (__atomic_load_n(&tr_flush_gen, __ATOMIC_ACQUIRE) != ps->fgen_flush) {
        stats.par_retries++;
        return 0;
    }
    if (ps->res_kind == PAR_RES_FETCH_FAULT || ps->res_kind == PAR_RES_UNPROTECTED) {
        if (__atomic_load_n(&tr_pt_inval_gen, __ATOMIC_ACQUIRE) != ps->pt_gen) {
            stats.par_retries++;
            return 0;
        }
        if (ps->res_kind == PAR_RES_FETCH_FAULT)
            out->fetch_fault_va = ps->fault_or_unprot;
        else
            out->unprotected = ps->fault_or_unprot;
        return 1;
    }

    u64 frame;
    if (frame_unprotected(ps->rip, &frame)) {
        out->unprotected = frame + 1;
        return 1;
    }
    if (ps->frame1 != ~0ULL && frame_unprotected(ps->page + 4096ULL, &frame)) {
        out->unprotected = frame + 1;
        return 1;
    }
    if (ps->t2_rp_ok && ps->t2_rp.n_pages > 1) {
        for (u8 p = 1; p < ps->t2_rp.n_pages; p++) {
            if (extra_frame_unprotected(ps->t2_rp.pages[p].page_va, &frame)) {
                out->unprotected = frame + 1;
                return 1;
            }
        }
    }
    if (__atomic_load_n(&tr_pt_inval_gen, __ATOMIC_ACQUIRE) != ps->pt_gen) {
        u64 g0 = 0, g1 = 0;
        bool h0 = fetch_walk(ps->rip, &g0);
        u64 f0 = h0 ? (g0 & ~0xfffULL) : ~0ULL;
        if (h0 != ps->have_gpa0 || f0 != ps->frame0) {
            stats.par_retries++;
            return 0;
        }
        if (ps->frame1 != ~0ULL) {
            if (!fetch_walk(ps->page + 4096ULL, &g1) || (g1 & ~0xfffULL) != ps->frame1) {
                stats.par_retries++;
                return 0;
            }
        }
        if (ps->t2_rp_ok && ps->t2_rp.n_pages > 1) {
            for (u8 p = 1; p < ps->t2_rp.n_pages; p++) {
                if (!fetch_walk(ps->t2_rp.pages[p].page_va, &g1) || (g1 & ~0xfffULL) != ps->t2_rp.pages[p].frame_gpa) {
                    stats.par_retries++;
                    return 0;
                }
            }
        }
    }
    if (ps->frame0 != ~0ULL &&
        __atomic_load_n(&tr_frame_inval_gen[(ps->frame0 >> 12) & (PAR_GEN_BUCKETS - 1U)], __ATOMIC_ACQUIRE) != ps->fgen0) {
        stats.par_retries++;
        return 0;
    }
    if (ps->frame1 != ~0ULL &&
        __atomic_load_n(&tr_frame_inval_gen[(ps->frame1 >> 12) & (PAR_GEN_BUCKETS - 1U)], __ATOMIC_ACQUIRE) != ps->fgen1) {
        stats.par_retries++;
        return 0;
    }
    if (ps->t2_rp_ok && ps->t2_rp.n_pages > 1) {
        for (u8 p = 1; p < ps->t2_rp.n_pages; p++) {
            u64 fr = ps->t2_rp.pages[p].frame_gpa;
            if (__atomic_load_n(&tr_frame_inval_gen[(fr >> 12) & (PAR_GEN_BUCKETS - 1U)], __ATOMIC_ACQUIRE) != ps->t2_fgen[p] ||
                frame_allows_hot_smc(fr, ps->cpl, ps->compat)) {
                stats.par_retries++;
                return 0;
            }
        }
    }
    if ((ps->frame0 != ~0ULL && frame_allows_hot_smc(ps->frame0, ps->cpl, ps->compat)) ||
        (ps->frame1 != ~0ULL && frame_allows_hot_smc(ps->frame1, ps->cpl, ps->compat))) {
        stats.par_retries++;
        return 0;
    }

    // 3. Allocate slot in code cache (p0 4-slot ring or linear part 0/1) & PcMap.
    cur_part = KEY_PART(key_now);
    u32 alloc_slot = 0;
    u32 *start;
    u32 *pcm_cursor_p;
    if (cur_part == 0 && p0_ring_enabled) {
        if (!p0_try_advance_empty_slot()) {
            if (ctx_ptr->vcpu_count > 1) {
                out->needs_flush = true;
                return -1;
            }
            flush_everything();
            out->flushed = true;
        }
        alloc_slot = p0_cur_slot;
        start = p0_cc_cursor[alloc_slot];
        u32 align_m = ps->code_words >= 64U ? 15U : 3U;
        start = cc_base + (((u32)(start - cc_base) + align_m) & ~align_m);
        // p0_try_advance_empty_slot() already ensured start <= 59 MiB (2 MiB headroom before true slot end at 61 MiB).
        u32 *slot_end = cc_base + engine_p0_slot_word_base(alloc_slot) + P0_SLOT_WORDS;
        if (start + ps->code_words > slot_end || p0_block_count[alloc_slot] >= P0_BLOCKS_PER_SLOT ||
            p0_pcmap_used[alloc_slot] + ps->pcm_count > (alloc_slot + 1U) * P0_PCMAP_PER_SLOT) {
            out->needs_flush = true;
            return -1;
        }
        pcm_cursor_p = &p0_pcmap_used[alloc_slot];
    } else {
        if (t2_enabled()) {
            u32 t2w = cur_part == 1 ? CC_T2_WORD1 : CC_T2_WORD0;
            if (cc_cursor[cur_part] + ps->code_words + 16U >= cc_base + t2w &&
                cc_cursor[cur_part] < cc_base + t2w + CC_T2_WORDS) {
                cc_cursor[cur_part] = cc_base + t2w + CC_T2_WORDS;
            }
        }
        start = cc_cursor[cur_part];
        u32 align_m = ps->code_words >= 64U ? 15U : 3U;
        start = cc_base + (((u32)(start - cc_base) + align_m) & ~align_m);
        u64 lim = cur_part == 1 && cc_limit >= CC_SIZE ? CC_SIZE - (4ULL << 20) : cc_limit;
        u32 *part_end = cc_base + cur_part * CC_PART2_WORD + (u32)(lim / 4ULL);
        u32 first_map = cur_part ? (OFF_PCMAP2 - OFF_PCMAP) / sizeof(PcMap) : 0;
        if (start + ps->code_words > part_end || hblock_count[cur_part] >= PART_BLOCKS_MAX(cur_part) ||
            pc_map_used[cur_part] + ps->pcm_count > first_map + PCMAP_ENTRIES) {
            out->needs_flush = true;
            return -1;
        }
        pcm_cursor_p = &pc_map_used[cur_part];
    }

    // 4. Copy code + PcMap, patch stub B/BL relocations for final VA, apply live eager direct links.
    u32 map0 = *pcm_cursor_p;
    memcpy(start, ps->code, (size_t)ps->code_words * sizeof(u32));
    if (ps->pcm_count)
        memcpy(&pc_map[map0], ps->pcm, (size_t)ps->pcm_count * sizeof(PcMap));
    *pcm_cursor_p = map0 + ps->pcm_count;

    u64 base_va = tr_cc_va(start);
    for (u32 i = 0; i < ps->stub_cnt; i++) {
        u32 w = ps->stubs[i].word_off;
        if (w >= ps->code_words)
            continue;
        u64 pc_va = base_va + (u64)w * 4ULL;
        u64 stub_va = aot_resolve_stub_va(&aot_stubs, (AotStubId)ps->stubs[i].stub_id, cur_part, pc_va);
        i64 disp = (i64)(stub_va - pc_va) / 4;
        start[w] = (ps->stubs[i].is_bl ? 0x94000000u : 0x14000000u) | ((u32)disp & 0x3FFFFFFu);
    }
    for (u32 i = 0; i < ps->pic_cnt; i++) {
        u32 pslot = pic_bind_site(start, ps->code_words, cur_part, alloc_slot, ps->pics[i].add_off,
                                  ps->pics[i].meta_slot_off, ps->pics[i].cold_add_off, ps->pics[i].ways);
        if (pslot != PIC_SLOT_NONE && ps->pics[i].site_rip != 0ULL) {
            tr_ic_site_note((u32)key_now, ps->pics[i].site_rip, pslot);
            if (ps->t2_rp_ok) {
                for (u8 k = 0; k < ps->t2_rp.ic_cnt; k++) {
                    if (ps->t2_rp.ic[k].site_rip == ps->pics[i].site_rip)
                        ps->t2_rp.ic[k].pic_slot = pslot;
                }
            }
        }
    }
    u32 first_word_after_stubs = *start;

    if (aot_eager_link && ps->link_cnt > 0) {
        AotLinkCtx lc = { .key = key_now, .entry_rip = ps->rip, .page = ps->page };
        u64 linked = 0;
        for (u32 i = 0; i < ps->link_cnt; i++) {
            u32 w = ps->links[i].word_off;
            u32 lit_w = ps->links[i].lit_off;
            if (w >= ps->code_words || lit_w + 1U >= ps->code_words)
                continue;
            u64 target_rip = (u64)start[lit_w] | ((u64)start[lit_w + 1U] << 32);
            u64 target_arm = aot_resolve_live_target(&lc, target_rip);
            if (!target_arm)
                continue;
            i64 d = (i64)(target_arm - (base_va + (u64)w * 4ULL)) / 4;
            if (ps->links[i].kind == AOT_CC_DIRECT && d >= -(1LL << 25) && d < (1LL << 25)) {
                start[w] = 0x14000000u | ((u32)d & 0x3FFFFFFu);
                linked++;
            } else if (ps->links[i].kind == AOT_CC_CALL && d >= -(1LL << 25) && d < (1LL << 25)) {
                start[w] = 0x94000000u | ((u32)d & 0x3FFFFFFu);
                linked++;
            } else if (ps->links[i].kind == AOT_CC_JCC && d >= -(1LL << 18) && d < (1LL << 18)) {
                start[w] = (start[w] & ~(0x7FFFFu << 5)) | (((u32)d & 0x7FFFFu) << 5);
                linked++;
            }
        }
        if (ps->res_kind == PAR_RES_AOT_HIT && linked && aot_cache)
            aot_note_eager_links(aot_cache, linked);
    }

    // 5. Register HostBlock + BlockEntry + block_map + icache invalidate + code_published.
    if (ps->res_kind == PAR_RES_COLD && ps->compat && ps->cpl == 3)
        stats.i386_blocks++;

    u32 idx;
    if (cur_part == 0 && p0_ring_enabled) {
        idx = alloc_slot * P0_BLOCKS_PER_SLOT + p0_block_count[alloc_slot]++;
    } else {
        idx = BLOCK_BASE(cur_part) + hblock_count[cur_part]++;
    }
    HostBlock *hb = &hblocks[idx];
    memset(hb, 0, sizeof *hb);
    hb->rip = ps->rip;
    hb->view = (u32)key_now;
    hb->entry_word = (u32)(start - cc_base);
    for (int f = 0; f < HB_MAX_FRAMES; f++)
        hb->frame[f] = ~0ULL;
    for (int f = 0; f < HB_MAX_FRAMES - 1; f++)
        hb->extra_page[f] = ~0ULL;
    hb->frame[0] = ps->frame0;
    int ef_cnt = 0;
    if (ps->t2_rp_ok && ps->t2_rp.n_pages > 1) {
        for (u8 p = 1; p < ps->t2_rp.n_pages && ef_cnt < HB_MAX_FRAMES - 1; p++) {
            hb->frame[1 + ef_cnt] = ps->t2_rp.pages[p].frame_gpa;
            hb->extra_page[ef_cnt] = ps->t2_rp.pages[p].page_va;
            ef_cnt++;
        }
    }
    if (ps->frame1 != ~0ULL) {
        u64 npg = ps->page + 4096ULL;
        bool already = false;
        for (int e = 0; e < ef_cnt; e++)
            if (hb->extra_page[e] == npg) { already = true; break; }
        if (!already && ef_cnt < HB_MAX_FRAMES - 1) {
            hb->frame[1 + ef_cnt] = ps->frame1;
            hb->extra_page[ef_cnt] = npg;
            ef_cnt++;
        }
    }
    hb->cpl = (u8)ps->cpl;
    hb->p0_slot = (u8)alloc_slot;
    hb->compat = ps->compat;
    hb->avx = (walk_paging_flags & TR_WALK_AVX) != 0;
    hb->first_word = first_word_after_stubs;
    hb->t2_has_loop = ps->t2_has_loop;
    hb->t2_dynamic_ic = hb->t2_has_loop && ps->t2_rp.ic_cnt != 0;
    hb->t2_patch_word = (ps->t2_has_loop && ps->t2_patch_off != ~0U) ? (hb->entry_word + ps->t2_patch_off) : ~0U;
    hb->on_frame = hb->on_page = hb->on_view = true;
    if (!cfg.no_reuse && hb->frame[1] == ~0ULL && hb->frame[2] == ~0ULL && ps->frame0 < cfg.ram_size && ps->snap_len > 0) {
        u32 end = cur_part ? READ_COPY_BYTES : READ_COPY_BYTES / 2;
        if (read_copied[cur_part] + ps->snap_len <= end) {
            memcpy(read_copies + read_copied[cur_part], ps->snap_bytes, ps->snap_len);
            hb->read_copy = read_copied[cur_part];
            hb->read_off = ps->snap_off;
            hb->read_bytes = ps->snap_len;
            read_copied[cur_part] += ps->snap_len;
        }
    }

    link_block(idx);
    tr_code_page_note(ps->view, ps->cpl, ps->compat, ps->page, hb->frame[0]);
    for (int e = 0; e < HB_MAX_FRAMES - 1; e++) {
        if (hb->frame[1 + e] != ~0ULL && hb->extra_page[e] != ~0ULL)
            tr_code_page_note(ps->view, ps->cpl, ps->compat, hb->extra_page[e], hb->frame[1 + e]);
    }
    BlockEntry *be = &block_table[cur_part ? BLOCK_TABLE_PART2 + (idx - BLOCK_BASE(1)) : idx];
    be->rip = ps->rip;
    be->key = hb->view;
    be->arm_off = hb->entry_word;
    be->arm_words = ps->code_words;
    be->map_off = map0;
    be->map_count = ps->pcm_count;
    map_insert((int)hb->view, ps->rip, idx + 1);
    hb->registered = true;

    u32 *end_cc = start + ps->code_words;
    if (cur_part == 0 && p0_ring_enabled) {
        __atomic_store_n(&ctx_ptr->p0_slot_block_count[alloc_slot], (u64)p0_block_count[alloc_slot], __ATOMIC_RELEASE);
        p0_cc_cursor[alloc_slot] = end_cc;
    } else {
        if (cur_part == 0)
            __atomic_store_n(&ctx_ptr->block_count, (u64)hblock_count[0], __ATOMIC_RELEASE);
        else
            __atomic_store_n(&ctx_ptr->block_count_private, (u64)hblock_count[1], __ATOMIC_RELEASE);
        cc_cursor[cur_part] = end_cc;
    }
    sys_icache_invalidate(start, (size_t)ps->code_words * sizeof(u32));
    code_published();

    // Register cold Tier-2 loop under commit lock (~80 ns, prevents kill_block vs register race);
    // heavy AOT record, Tier-2 AOT cold-start direct attach, and eager T2 promotion run unlocked in tr_translate_post()!
    u64 t2_ep = t2_current_epoch((u32)cur_part, alloc_slot);
    if (ps->res_kind == PAR_RES_COLD && hb->t2_has_loop && hb->t2_patch_word != ~0U && ps->t2_rp_ok) {
        t2_register_loop_mp(idx, (u32)cur_part, alloc_slot, hb->entry_word, ps->code_words,
                            hb->t2_patch_word, ps->rip, ps->t2_head_rip, &ps->t2_rp,
                            (u32)key_now, (u8)ps->cpl, ps->compat, t2_ep);
    }

    ps->pub_idx = idx;
    ps->pub_part = (u32)cur_part;
    ps->pub_slot = alloc_slot;
    ps->pub_entry_word = hb->entry_word;
    ps->pub_arm_words = ps->code_words;
    ps->pub_t2_patch_word = hb->t2_patch_word;
    ps->pub_read_off = hb->read_off;
    ps->pub_read_bytes = hb->read_bytes;
    ps->pub_t2_epoch = t2_ep;
    ps->post_is_aot_hit = (ps->res_kind == PAR_RES_AOT_HIT);
    bool t2_cold_post = hb->t2_has_loop && ps->t2_rp_ok &&
                        (t2_eager_mode() || ps->t2_rp.prio_tier >= 1 ||
                         (tr_aot_active && t2_aot_direct_enabled() && ps->t2_rp.ic_cnt == 0));
    ps->need_post = (ps->res_kind == PAR_RES_COLD && (ps->aot_record_eligible || t2_cold_post)) ||
                    (ps->res_kind == PAR_RES_AOT_HIT && hb->t2_has_loop && ps->t2_rp_ok && t2_enabled());

    if (ps->res_kind == PAR_RES_COLD)
        block_stats_merge(&ps->sdelta);
    stats.blocks++;
    stats.words += ps->code_words;
    stats.par_translates++;
    if (key_counts_shared(key_now, ps->cpl))
        stats.shared_blocks++;
    stats.translate_ns += ps->prep_ticks + (translation_clock() - com_t0);

    out->arm = base_va;
    out->frames[0] = hb->frame[0];
    result_second_frame(out, hb);
    return 1;
}

void tr_translate_post(void) {
    ParScratch *ps = tls_par;
    if (!ps || !ps->need_post)
        return;
    ps->need_post = false;

    if (!ps->post_is_aot_hit) {
        // Cold block: record clean unlinked template in AOT cache outside translatorLock.
        if (ps->aot_record_eligible && tr_aot_active && aot_cache) {
            AotBlockView rec;
            memset(&rec, 0, sizeof rec);
            rec.key.page_hash = ps->aot_page_hash;
            rec.key.abi_hash = aot_abi_hash;
            rec.key.mode_bits = aot_build_mode_bits(ps->cpl, ps->compat, false);
            rec.key.page_offset = (u16)(ps->rip & 0xFFFULL);
            rec.key.flags = aot_build_flags();
            rec.orig_rip = ps->rip;
            rec.code = ps->code;
            rec.code_words = ps->code_words;
            rec.pcm = ps->pcm;
            rec.pcm_count = (u16)ps->pcm_count;
            rec.relocs = ps->aot_cap.relocs;
            rec.reloc_count = (u16)ps->aot_cap.count;
            rec.read_off = ps->pub_read_off;
            rec.read_bytes = ps->pub_read_bytes;
            rec.t2_patch_word_off = ps->aot_t2_patch_off;
            rec.t2_head_off = ps->aot_t2_head_off;
            rec.t2_min_off = ps->aot_t2_min_off;
            rec.t2_span_bytes = ps->aot_t2_span_bytes;
            rec.priority = AOT_PRIO_TIER1;
            if (aot_record(aot_cache, &rec))
                aot_maybe_save_async(aot_cache, 65536U);
        }
        if (ps->t2_has_loop && ps->t2_rp_ok && ps->pub_t2_patch_word != ~0U) {
            bool aot_done = false;
            if (tr_aot_active && t2_aot_direct_enabled() && ps->t2_rp.ic_cnt == 0) {
                aot_done = tr_aot_promote_t2_mp(ps->pub_idx, ps->pub_part, ps->pub_slot, ps->pub_t2_epoch,
                                                (u32)ps->key, (u8)ps->cpl, ps->compat,
                                                ps->pub_entry_word, ps->pub_arm_words, ps->pub_t2_patch_word,
                                                ps->rip, ps->t2_head_rip, &ps->t2_rp, true);
            }
            if (!aot_done) {
                if (t2_eager_mode())
                    t2_eager_promote_now(ps->pub_idx);
                else if (ps->t2_rp.prio_tier >= 1)
                    t2_trigger_priority_promote(ps->pub_idx);
            }
        }
        return;
    }

    // Warm AOT hit with Tier-2 loop: instant Tier-2 promotion outside translatorLock!
    if (ps->t2_has_loop && ps->t2_rp_ok && ps->pub_t2_patch_word != ~0U) {
        (void)tr_aot_promote_t2_mp(ps->pub_idx, ps->pub_part, ps->pub_slot, ps->pub_t2_epoch,
                                   (u32)ps->key, (u8)ps->cpl, ps->compat,
                                   ps->pub_entry_word, ps->pub_arm_words, ps->pub_t2_patch_word,
                                   ps->rip, ps->t2_head_rip, &ps->t2_rp, false);
    }
}

// Dual-CRC64 (ARMv8 CRC32X + CRC32CX) over guest x86 bytes for PI_HOT_SMC blocks (0 instructions on static pages).
__attribute__((target("crc")))
static inline u64 hot_smc_crc64(const u8 *p, u32 len) {
    u32 c1 = 0x1234U, c2 = 0x5678U;
    for (u32 off = 0; off + 8U <= len; off += 8U) {
        u64 q;
        memcpy(&q, p + off, 8);
        __asm__("crc32x %w0, %w0, %x1" : "+r"(c1) : "r"(q));
        __asm__("crc32cx %w0, %w0, %x1" : "+r"(c2) : "r"(q));
    }
    if (len & 7U) {
        u64 q;
        memcpy(&q, p + (len - 8U), 8);
        __asm__("crc32x %w0, %w0, %x1" : "+r"(c1) : "r"(q));
        __asm__("crc32cx %w0, %w0, %x1" : "+r"(c2) : "r"(q));
    }
    return (u64)c1 | ((u64)c2 << 32);
}

// Emits inline guest-byte verification at entry of a PI_HOT_SMC block (preserves all guest GPRs and NZCV).
// Returns the cbnz branch site to patch to Lsmc_stale: svc #SVC_SMC_STALE; .quad rip.
static u32 *emit_hot_smc_check(u64 rip, u64 frame0, u32 len) {
    u32 off0 = (u32)(rip & 0xfffULL);
    if (len == 0 || off0 + len > 4096U || len > 255U || frame0 >= cfg.ram_size)
        return NULL;
    const u8 *raw = ram_at(frame0 + off0);
    tr_ad_page = ~0ULL;
    movimm(AD, rip); // x20 = guest VA of block start
    if (len <= 8U && off0 + 8U <= 4096U) {
        u64 exp = 0;
        memcpy(&exp, raw, len);
        E(0xF9400000u | (u32)AD << 5 | (u32)S1); // ldr x17, [x20]
        if (len < 8U)
            E(0xD3400000u | ((len * 8U - 1U) << 10) | (u32)S1 << 5 | (u32)S1); // ubfx x17, x17, #0, #(len*8)
        movimm(S2, exp);
        logic_reg(1, 2, 0, S1, S1, S2); // eor x17, x17, x22
        u32 *cbnz_site = tr_cc;
        cbz(1, 1, S1, 0);
        return cbnz_site;
    }
    if (len <= 8U) {
        // Near page end (off0 > 4088): byte-exact load without touching next page.
        u64 exp = 0;
        memcpy(&exp, raw, len);
        movimm(S1, 0);
        for (u32 i = 0; i < len; i++) {
            E(0x39400000u | (i << 10) | (u32)AD << 5 | (u32)S0); // ldrb w16, [x20, #i]
            logic_sh(1, 1, 0, S1, S1, S0, 0, (int)(i * 8U));     // orr x17, x17, x16, lsl #(i*8)
        }
        movimm(S2, exp);
        logic_reg(1, 2, 0, S1, S1, S2);
        u32 *cbnz_site = tr_cc;
        cbz(1, 1, S1, 0);
        return cbnz_site;
    }
    u64 exp_crc = hot_smc_crc64(raw, len);
    E(0x52800000u | (0x1234U << 5) | (u32)S1); // movz w17, #0x1234
    E(0x52800000u | (0x5678U << 5) | (u32)S2); // movz w22, #0x5678
    for (u32 off = 0; off + 8U <= len; off += 8U) {
        E(0xF9400000u | ((off >> 3) << 10) | (u32)AD << 5 | (u32)S0);   // ldr x16, [x20, #off]
        E(0x9AC04C00u | ((u32)S0 << 16) | ((u32)S1 << 5) | (u32)S1);    // crc32x w17, w17, x16
        E(0x9AC05C00u | ((u32)S0 << 16) | ((u32)S2 << 5) | (u32)S2);    // crc32cx w22, w22, x16
    }
    if (len & 7U) {
        u32 toff = len - 8U; // <= 247, fits in 9-bit signed ldur imm
        E(0xF8400000u | ((toff & 0x1FFU) << 12) | (u32)AD << 5 | (u32)S0); // ldur x16, [x20, #toff]
        E(0x9AC04C00u | ((u32)S0 << 16) | ((u32)S1 << 5) | (u32)S1);       // crc32x w17, w17, x16
        E(0x9AC05C00u | ((u32)S0 << 16) | ((u32)S2 << 5) | (u32)S2);       // crc32cx w22, w22, x16
    }
    logic_sh(1, 1, 0, S1, S1, S2, 0, 32); // orr x17, x17, x22, lsl #32
    movimm(S2, exp_crc);
    logic_reg(1, 2, 0, S1, S1, S2);       // eor x17, x17, x22
    u32 *cbnz_site = tr_cc;
    cbz(1, 1, S1, 0);
    return cbnz_site;
}

static TrResult do_translate(int key, int view, u64 cr3, int cpl, u64 rip, bool single) {
    u64 t0 = translation_clock();
    Insn list[MAX_INSNS];
    bool did_rekey = false;
    TrResult res;
retry_rekey:
    memset(&res, 0, sizeof res);
    res.frames[0] = res.frames[1] = ~0ULL;
    res.key = key;
    walk_cr3 = cr3;
    walk_cpl = cpl;
    tr_cpl = cpl;
    tr_single_step = single;
    fetch_cache_valid = false;
    tr_dse_sync_pending_inval_locked();
    if (tr_needs_flush()) {
        if (ctx_ptr->vcpu_count > 1) {
            res.needs_flush = true;
            return res;
        }
        flush_everything();
        res.flushed = true;
    }
    cur_part = KEY_PART(key);
    u32 alloc_slot = 0;
    if (cur_part == 0 && p0_ring_enabled) {
        if (!p0_try_advance_empty_slot()) {
            if (ctx_ptr->vcpu_count > 1) {
                res.needs_flush = true;
                return res;
            }
            flush_everything();
            res.flushed = true;
        }
        alloc_slot = p0_cur_slot;
        tr_cc = p0_cc_cursor[alloc_slot];
        tr_cc = cc_base + (((u32)(tr_cc - cc_base) + 15U) & ~15U);
    } else {
        // Linear mode: skip over CC_T2 mid-cache island when Tier-2 is enabled so T1 never collides with CC_T2.
        if (t2_enabled()) {
            u32 t2w = cur_part == 1 ? CC_T2_WORD1 : CC_T2_WORD0;
            if (cc_cursor[cur_part] + 4096 >= cc_base + t2w &&
                cc_cursor[cur_part] < cc_base + t2w + CC_T2_WORDS) {
                cc_cursor[cur_part] = cc_base + t2w + CC_T2_WORDS;
            }
        }
        tr_cc = cc_cursor[cur_part];
        tr_cc = cc_base + (((u32)(tr_cc - cc_base) + 15U) & ~15U);
    }
    int count = 0;
    u64 pc = rip, page = rip & ~0xfffULL, frame;
    if (!single && !did_rekey) {
        if (frame_unprotected(rip, &frame)) {
            res.unprotected = frame + 1;
            return res;
        }
        if (reuse_dead_block((u32)key, cpl, rip, &res)) {
            stats.translate_ns += translation_clock() - t0;
            return res;
        }
    }
    fetch_lo = ~0ULL;
    fetch_hi = 0;
    // Before the bytes, as the mapping can move at any time: a frame walked after them could be one the block was never read from, and looking again later would agree with it.
    u64 gpa0 = 0, gpa1 = ~0ULL;
    bool have_gpa0 = fetch_walk(rip, &gpa0);
    res.frames[0] = have_gpa0 ? (gpa0 & ~0xfffULL) : ~0ULL;
    if (IS_KEY_PFN_USER(key) && (!have_gpa0 || (gpa0 >> 12) != (u32)(key & 0x00ffffffu))) {
        key = view;
        did_rekey = true;
        goto retry_rekey;
    }
    bool dse_no_aot = false;
    bool dse_uncached = false;
    bool hw_uncached = false;
    if (__builtin_expect(!single && dse_compat_enabled() && cpl == 0 && !tr_compat && have_gpa0, 0)) {
        uint64_t dse_new_gvas[16];
        size_t dse_new_cnt = 0;
        if (dse_compat_discover_at_va(cpl, rip, tr_dse_read_va, NULL, dse_new_gvas, 16, &dse_new_cnt)) {
            for (size_t di = 0; di < dse_new_cnt; di++)
                tr_dse_invalidate_gva_locked(dse_new_gvas[di]);
        }
        DseHookEntry dse_hook;
        if (dse_compat_match_hook(rip, &dse_hook)) {
            dse_no_aot = true;
            uint32_t dse_mode = dse_compat_get_mode();
            if (dse_mode == DSE_MODE_PERMISSIVE &&
                dse_hook.kind != DSE_HOOK_CI_INITIALIZE &&
                dse_hook.kind != DSE_HOOK_CI_LOOKUP_ROOT &&
                dse_hook.kind != DSE_HOOK_CI_VERIFY_SIG) {
                if (dse_hook.kind == DSE_HOOK_CI_VALIDATE_IMAGE_HEADER &&
                    !dse_compat_ci_ready_for_stub(dse_hook.image_base, dse_hook.rva, tr_dse_read_va, NULL)) {
                    // Win11 CI.dll runs one-time lazy init inside CiValidateImageHeader (e.g. list head
                    // at +0x46828 and ERESOURCE at +0x46840); pass through until initialized.
                    uint64_t cached_allow = 0, cached_pass = 0;
                    dse_compat_lookup_stub((u32)cur_part, (u32)key, rip, &cached_allow, &cached_pass);
                    if (cached_pass && !tr_dse_stub_arm_live(cur_part, cached_pass)) {
                        dse_compat_evict_stubs_for_rip(rip);
                        cached_pass = 0;
                    }
                    if (cached_pass) {
                        res.arm = cached_pass;
                        res.key = (int)DSE_UNCACHED_KEY;
                        return res;
                    }
                    dse_uncached = true;
                } else {
                    if (dse_hook.kind == DSE_HOOK_CI_VALIDATE_IMAGE_HEADER)
                        dse_compat_evict_stubs_for_rip(rip);
                    return tr_dse_emit_ret_block(key, view, cpl, rip, res.frames[0], alloc_slot, false, 0);
                }
            }
            if (dse_mode == DSE_MODE_WHITELIST) {
                EngineCtx *caller = tr_caller_ctx ? tr_caller_ctx : tr_dse_find_caller_ctx(view, cr3, rip);
                if (dse_hook.kind == DSE_HOOK_CI_INITIALIZE) {
                    if (caller && caller->x[9]) {
                        size_t cb_new = 0;
                        dse_compat_note_ci_callbacks(dse_hook.image_base, caller->x[9],
                                                     tr_dse_read_va, NULL, dse_new_gvas, 16, &cb_new);
                        for (size_t di = 0; di < cb_new; di++)
                            tr_dse_invalidate_gva_locked(dse_new_gvas[di]);
                    }
                } else {
                    uint64_t dse_ret = 0;
                    DseDecision dec = dse_compat_eval_call_ret(&dse_hook,
                                                               caller ? caller->x[1] : 0,
                                                               caller ? caller->x[2] : 0,
                                                               caller ? caller->x[8] : 0,
                                                               caller ? caller->x[9] : 0,
                                                               caller ? caller->x[4] : 0,
                                                               tr_dse_read_va, NULL, &dse_ret);
                    uint64_t cached_allow = 0, cached_pass = 0;
                    dse_compat_lookup_stub((u32)cur_part, (u32)key, rip, &cached_allow, &cached_pass);
                    if ((cached_allow && !tr_dse_stub_arm_live(cur_part, cached_allow)) ||
                        (cached_pass && !tr_dse_stub_arm_live(cur_part, cached_pass))) {
                        // Block was killed/poisoned with WORD_DEAD (e.g. SMC/PT zap/invalidation);
                        // evict stale stub entries so SVC_DEAD can never loop back into HC_TRANSLATE.
                        dse_compat_evict_stubs_for_rip(rip);
                        cached_allow = 0;
                        cached_pass = 0;
                    }
                    if (dec == DSE_DECISION_ALLOW) {
                        if (cached_allow) {
                            res.arm = cached_allow;
                            res.key = (int)DSE_UNCACHED_KEY;
                            return res;
                        }
                        TrResult sr = tr_dse_emit_ret_block(key, view, cpl, rip, res.frames[0], alloc_slot, true, dse_ret);
                        if (sr.arm)
                            dse_compat_record_stub((u32)cur_part, (u32)key, rip, sr.arm, cached_pass);
                        return sr;
                    }
                    if (cached_pass) {
                        res.arm = cached_pass;
                        res.key = (int)DSE_UNCACHED_KEY;
                        return res;
                    }
                    dse_uncached = true;
                }
            }
        }
    }
    if (__builtin_expect(!single && (vm3d_hwvsync_enabled() || vm3d_hwvsync_has_active_reentry()) &&
                             cpl == 0 && !tr_compat && have_gpa0, 0)) {
        uint64_t hw_new_gvas[16];
        size_t hw_new_cnt = 0;
        if (vm3d_hwvsync_enabled() &&
            vm3d_hwvsync_discover_at_va(cpl, rip, tr_dse_read_va, NULL, hw_new_gvas, 16, &hw_new_cnt)) {
            for (size_t di = 0; di < hw_new_cnt; di++)
                tr_vm3d_invalidate_page_locked(hw_new_gvas[di]);
        }
        if (vm3d_hwvsync_page_has_hook(page))
            dse_no_aot = true;
        Vm3dHookEntry hw_hook;
        if (vm3d_hwvsync_match_hook(rip, &hw_hook)) {
            dse_no_aot = true;
            return tr_vm3d_emit_trap_block(key, view, cpl, rip, res.frames[0], alloc_slot);
        }
    }
    bool hot_smc = !single && !dse_no_aot && have_gpa0 && frame_allows_hot_smc(res.frames[0], cpl, tr_compat);

    // ---- Persistent AOT Cache Fast Path (single-page content hash lookup + ASLR relocation) ----
    u64 aot_page_hash = 0;
    bool aot_have_page_hash = false;
    if (tr_aot_active && aot_cache && !single && !dse_no_aot && !hot_smc && have_gpa0 && res.frames[0] < cfg.ram_size &&
        !cfg.profile_compile_inputs && !vm3d_hwvsync_page_has_hook(page) &&
        dse_vm3d_vsync_fix_enabled() == tr_aot_vm3d_vsync_fix &&
        vm3d_hwvsync_enabled() == tr_aot_vm3d_hwvsync) {
        aot_page_hash = aot_hash_frame_cached(aot_cache, res.frames[0], ram_at(res.frames[0]));
        aot_have_page_hash = true;
        AotKey akey = {
            .page_hash = aot_page_hash,
            .abi_hash = aot_abi_hash,
            .mode_bits = aot_build_mode_bits(cpl, tr_compat, false),
            .page_offset = (u16)(rip & 0xFFFULL),
            .flags = aot_build_flags(),
        };
        AotBlockView aview;
        if (aot_lookup(aot_cache, &akey, &aview)) {
            u32 *start = tr_cc;
            u32 *pcm_cursor_p = (cur_part == 0 && p0_ring_enabled) ? &p0_pcmap_used[alloc_slot] : &pc_map_used[cur_part];
            u32 map0 = *pcm_cursor_p;
            u32 cc_cap_words = 16384U;
            u32 pcm_cap = MAX_INSNS + 256U;
            AotLinkCtx lc = { .key = key, .entry_rip = rip, .page = page };
            if (aot_materialize(aot_cache, &aview, rip, start, cc_cap_words,
                                &pc_map[map0], pcm_cap, tr_cc_va(start), cur_part,
                                &aot_stubs, aot_resolve_live_target, &lc)) {
                for (u16 ri = 0; ri < aview.reloc_count; ri++) {
                    const AotReloc *r = &aview.relocs[ri];
                    if (r->type == AOT_RELOC_PIC_SLOT)
                        pic_bind_site(start, aview.code_words, cur_part, alloc_slot,
                                      r->word_off, r->aux2, r->pad, r->aux ? r->aux : 1U);
                }
                tr_cc = start + aview.code_words;
                *pcm_cursor_p = map0 + aview.pcm_count;

                u32 idx;
                if (cur_part == 0 && p0_ring_enabled) {
                    idx = alloc_slot * P0_BLOCKS_PER_SLOT + p0_block_count[alloc_slot]++;
                } else {
                    idx = BLOCK_BASE(cur_part) + hblock_count[cur_part]++;
                }
                HostBlock *hb = &hblocks[idx];
                memset(hb, 0, sizeof *hb);
                hb->rip = rip;
                hb->view = (u32)key;
                hb->entry_word = (u32)(start - cc_base);
                for (int f = 0; f < HB_MAX_FRAMES; f++)
                    hb->frame[f] = ~0ULL;
                for (int f = 0; f < HB_MAX_FRAMES - 1; f++)
                    hb->extra_page[f] = ~0ULL;
                hb->frame[0] = res.frames[0];
                hb->cpl = (u8)cpl;
                hb->p0_slot = (u8)alloc_slot;
                hb->compat = tr_compat;
                hb->avx = (walk_paging_flags & TR_WALK_AVX) != 0;
                hb->first_word = *start;
                hb->t2_has_loop = (aview.t2_patch_word_off != AOT_NO_PATCH_WORD);
                hb->t2_patch_word = hb->t2_has_loop ? (hb->entry_word + aview.t2_patch_word_off) : ~0U;
                hb->on_frame = hb->on_page = hb->on_view = true;
                if (aview.read_bytes > 0) {
                    fetch_lo = page + aview.read_off;
                    fetch_hi = fetch_lo + aview.read_bytes;
                    remember_reads(hb, rip);
                }
                link_block(idx);
                tr_code_page_note(view, cpl, tr_compat, page, hb->frame[0]);

                BlockEntry *be = &block_table[cur_part ? BLOCK_TABLE_PART2 + (idx - BLOCK_BASE(1)) : idx];
                be->rip = rip;
                be->key = hb->view;
                be->arm_off = hb->entry_word;
                be->arm_words = aview.code_words;
                be->map_off = map0;
                be->map_count = aview.pcm_count;
                map_insert((int)hb->view, rip, idx + 1);
                hb->registered = true;

                __sync_synchronize();
                if (cur_part == 0 && p0_ring_enabled) {
                    __atomic_store_n(&ctx_ptr->p0_slot_block_count[alloc_slot], (u64)p0_block_count[alloc_slot], __ATOMIC_RELEASE);
                    p0_cc_cursor[alloc_slot] = tr_cc;
                } else {
                    if (cur_part == 0)
                        __atomic_store_n(&ctx_ptr->block_count, (u64)hblock_count[0], __ATOMIC_RELEASE);
                    else
                        __atomic_store_n(&ctx_ptr->block_count_private, (u64)hblock_count[1], __ATOMIC_RELEASE);
                    cc_cursor[cur_part] = tr_cc;
                }
                sys_icache_invalidate(start, (u8 *)tr_cc - (u8 *)start);
                code_published();

                // Warm Tier-2 instant promotion (0 ms warmup, preserving Round 2 T2TrapMeta & bailout sites!).
                if (hb->t2_has_loop && t2_enabled() && aview.t2_span_bytes > 0 &&
                    (u32)aview.t2_min_off + aview.t2_span_bytes <= 4096U) {
                    u64 head_rip = rip + aview.t2_head_off;
                    T2RegionPages aot_rp;
                    memset(&aot_rp, 0, sizeof aot_rp);
                    aot_rp.n_pages = 1;
                    aot_rp.has_backedge = (aview.t2_head_off > 0) ? 1U : 0U;
                    aot_rp.view = (u16)(view >= 0 && view < MAX_VIEWS ? view : 0);
                    aot_rp.pages[0] = (T2PageSlice){ page, res.frames[0], aview.t2_min_off, aview.t2_span_bytes };
                    aot_rp.prio_tier = tr_t2_detect_priority(&aot_rp, true, aot_page_hash);
                    u64 ep = t2_current_epoch((u32)cur_part, alloc_slot);
                    (void)tr_aot_promote_t2_mp(idx, (u32)cur_part, alloc_slot, ep, (u32)key, (u8)cpl, tr_compat,
                                               hb->entry_word, be->arm_words, hb->t2_patch_word,
                                               rip, head_rip, &aot_rp, false);
                }

                stats.blocks++;
                stats.words += aview.code_words;
                res.arm = tr_cc_va(start);
                stats.translate_ns += translation_clock() - t0;
                return res;
            }
        }
    }

    if (!did_rekey)
        compile_inputs_begin(rip, cpl, tr_compat, (u32)key, res.frames[0], single);
    bool allow_cross_t2 = !single && t2_enabled() && t2_multipage_enabled() && (cpl == 3 || t2_eager_mode()) &&
                          !tr_precise_flags && !cfg.all_flags_live && !cfg.profile_compile_inputs &&
                          !hot_smc && have_gpa0 && res.frames[0] != ~0ULL && res.frames[0] < cfg.ram_size;
    bool allow_lookahead = !single && t2_enabled() && !hot_smc &&
                           !tr_precise_flags && !cfg.all_flags_live && !cfg.profile_compile_inputs;
    bool crossed_t2_probe = false;
    int page0_cnt = 0;
    u64 page0_pc = 0, page0_f1 = ~0ULL, page0_hi = 0;
    bool inner_lookahead = false;
    int inner_saved_cnt = 0, inner_limit = 0;
    u64 inner_saved_pc = 0, inner_saved_hi = 0, inner_target = 0;
    tr_vm3d_vsync_patched = false;
    do {
        if (crossed_t2_probe && pc >= page + 8192ULL - 15ULL)
            break;
        if (!crossed_t2_probe && (pc & 0xfff) > 4096 - 15) {
            if (!fetch_walk((pc | 0xfff) + 1, &gpa1))
                gpa1 = ~0ULL;
            if (!single && !allow_cross_t2 && frame_unprotected((pc | 0xfff) + 1, &frame)) {
                if (inner_lookahead)
                    break;
                compile_inputs_reject(TR_CI_UNPROTECTED);
                compile_inputs_finish();
                res.unprotected = frame + 1;
                return res;
            }
        }
        if (__builtin_expect(count > 0 && cpl == 0 && !tr_compat &&
                             vm3d_hwvsync_page_has_hook(pc) &&
                             vm3d_hwvsync_match_hook(pc, NULL), 0))
            break;
        u64 prev_fetch_hi = fetch_hi;
        x86_decode(pc, &list[count]);
        tr_vm3d_vsync_check_insn(pc, &list[count]);
        Insn *in = &list[count];
        if (in->op == OP_BAD && in->why && !strcmp(in->why, "FETCH_FAULT")) {
            if (crossed_t2_probe || inner_lookahead)
                break;
            if (count == 0) {
                compile_inputs_reject(TR_CI_FETCH_FAULT);
                compile_inputs_finish();
                res.fetch_fault_va = in->target ? in->target : pc;
                return res;
            }
            break; // cut the block before it, the fault belongs to the instruction when it runs
        }
        if ((in->op == OP_BAD || in->op == OP_UD) && !crossed_t2_probe && !inner_lookahead)
            compile_inputs_reject(TR_CI_UNSUPPORTED);
        if (inner_lookahead && in->next > page + 4096ULL)
            break;
        if (crossed_t2_probe && in->next > page + 8192ULL)
            break;
        if (!crossed_t2_probe && !inner_lookahead && in->next >= page + 4096ULL) {
            bool ukey_stop = ((key & KEY_USER_FRAME) == KEY_USER_FRAME && in->next > page + 4096ULL && count > 0);
            bool hot1_stop = (count > 0 && in->next > page + 4096ULL &&
                              (hot_smc || (gpa1 != ~0ULL && frame_allows_hot_smc(gpa1 & ~0xfffULL, cpl, tr_compat))));
            if (ukey_stop || hot1_stop) {
                page0_cnt = count;
                page0_pc = pc;
                page0_f1 = ~0ULL;
                page0_hi = prev_fetch_hi;
            } else {
                page0_cnt = count + 1;
                page0_pc = in->next;
                page0_f1 = (in->next > page + 4096ULL && gpa1 != ~0ULL) ? (gpa1 & ~0xfffULL) : ~0ULL;
                page0_hi = fetch_hi;
            }
            if (allow_cross_t2 && !vm3d_hwvsync_page_has_hook(page + 4096ULL) &&
                !insn_is_terminator(in) && count + 2 < MAX_INSNS) {
                if (gpa1 == ~0ULL && !fetch_walk(page + 4096ULL, &gpa1))
                    gpa1 = ~0ULL;
                if (gpa1 != ~0ULL && (gpa1 & ~0xfffULL) < cfg.ram_size &&
                    !frame_allows_hot_smc(gpa1 & ~0xfffULL, cpl, tr_compat)) {
                    pc = in->next;
                    count++;
                    crossed_t2_probe = true;
                }
            }
            if (!crossed_t2_probe) {
                if (ukey_stop || hot1_stop)
                    break;
                pc = in->next;
                count++;
                if (in->next > page + 4096ULL) {
                    // Crossed into the next page: record it, end here.
                    if (gpa1 != ~0ULL)
                        res.frames[1] = gpa1 & ~0xfffULL;
                    break;
                }
            }
        } else {
            pc = in->next;
            count++;
        }
        if (hot_smc) {
            // Keep hot-SMC blocks single-page, <=240B, and ending at calls, backward branches, or any memory-writing
            // instruction so every call return, loop iteration, and same-block self-modifying store re-verifies guest bytes.
            if (pc - rip >= 240ULL)
                break;
            if (in->op == OP_CALL || in->op == OP_CALLI ||
                ((in->op == OP_JCC || in->op == OP_JRCXZ) && in->target < in->next))
                break;
            bool may_store = (in->op == OP_STRING && (in->sub == 0 || in->sub == 2)) ||
                             (in->memop && (!in->to_reg || in->op == OP_XCHG || in->op == OP_CMPXCHG ||
                                            in->op == OP_CMPXCHG8B || in->op == OP_XADD ||
                                            in->op == OP_X87 || in->op == OP_SSE ||
                                            (in->op == OP_EXT && in->ext.op_type[0] == EXT_OP_MEM)));
            if (may_store)
                break;
        }
        if (inner_lookahead) {
            if ((in->op == OP_JCC || in->op == OP_JRCXZ) &&
                in->target >= rip && in->target < inner_target &&
                t2_backedge_worth_break(list, count, in->target, true)) {
                inner_lookahead = false;
                break;
            }
            if (count >= inner_limit)
                break;
        } else if (!single && t2_enabled() && (in->op == OP_JCC || in->op == OP_JRCXZ) &&
                   in->target >= rip && in->target < in->rip) {
            if (in->target > rip && !crossed_t2_probe && allow_lookahead &&
                count + 4 < MAX_INSNS &&
                t2_inner_lookahead_worth(list, count, in->target)) {
                inner_lookahead = true;
                inner_saved_cnt = count;
                inner_saved_pc = pc;
                inner_saved_hi = fetch_hi;
                inner_target = in->target;
                inner_limit = count + 96;
            } else if (t2_backedge_worth_break(list, count, in->target, !crossed_t2_probe)) {
                break;
            }
        }
    } while (!single && count < MAX_INSNS && !insn_is_terminator(&list[count - 1]) &&
             ((pc & ~0xfffULL) == page || (crossed_t2_probe && (pc & ~0xfffULL) == page + 4096ULL)));

    if (inner_lookahead) {
        const Insn *last_i = &list[count - 1];
        bool closed = (last_i->op == OP_JMP && last_i->target >= rip && last_i->target < inner_target &&
                       t2_backedge_worth_break(list, count, last_i->target, true));
        if (!closed) {
            count = inner_saved_cnt;
            pc = inner_saved_pc;
            fetch_hi = inner_saved_hi;
        }
    }
    if (crossed_t2_probe) {
        u64 f1_cand = (gpa1 != ~0ULL) ? (gpa1 & ~0xfffULL) : ~0ULL;
        if (count > page0_cnt && list[count - 1].next > page + 4096ULL &&
            t2_cross_page_loop_ok(list, count, page, res.frames[0], f1_cand, cpl)) {
            if (frame_unprotected(page + 4096ULL, &frame)) {
                compile_inputs_reject(TR_CI_UNPROTECTED);
                compile_inputs_finish();
                res.unprotected = frame + 1;
                return res;
            }
            if ((key & KEY_USER_FRAME) == KEY_USER_FRAME && !did_rekey && res.frames[0] < cfg.ram_size) {
                uframe_priv_mark(res.frames[0] >> 12, rip);
                key = view;
                did_rekey = true;
                goto retry_rekey;
            }
            res.frames[1] = f1_cand;
        } else {
            count = page0_cnt;
            pc = page0_pc;
            res.frames[1] = page0_f1;
            fetch_hi = page0_hi;
        }
    }
    if (!single && res.frames[1] != ~0ULL && frame_unprotected(page + 4096ULL, &frame)) {
        compile_inputs_reject(TR_CI_UNPROTECTED);
        compile_inputs_finish();
        res.unprotected = frame + 1;
        return res;
    }

    u64 page1_va = page + 4096ULL;
    if (!single && !mark_ftol2_calls(list, count, key, rip, res.frames[0],
                                     &res.frames[1], &page1_va, false, &res.unprotected)) {
        compile_inputs_reject(TR_CI_UNPROTECTED);
        compile_inputs_finish();
        return res;
    }
    if (tr_vm3d_vsync_patched || page1_va != page + 4096ULL)
        dse_no_aot = true;
    Insn *last = &list[count - 1];
    bool hot_smc1 = !single && res.frames[1] != ~0ULL && frame_allows_hot_smc(res.frames[1], cpl, tr_compat);
    bool any_hot_smc = hot_smc || hot_smc1;
    bool fallthrough_end = !(last->op == OP_JMP || last->op == OP_JMPI || last->op == OP_RET || last->op == OP_BAD ||
                             last->op == OP_UD || last->op == OP_IRET);
    block_insns = list;
    insn_total = count;
    pend_count = 0;
    fwd_count = 0;
    peel_fix_count = 0;
    tr_peel_pass0 = false;
    tr_peel_loop_rip = 0;
    tr_peel_phase_lo = 0;
    tr_ad_page = ~0ULL;
    u32 *start = tr_cc;
    if (tr_aot_active && !single && !dse_no_aot && !any_hot_smc && res.frames[1] == ~0ULL &&
        !cfg.profile_compile_inputs && !vm3d_hwvsync_page_has_hook(page) &&
        dse_vm3d_vsync_fix_enabled() == tr_aot_vm3d_vsync_fix &&
        vm3d_hwvsync_enabled() == tr_aot_vm3d_hwvsync) {
        tr_aot_block_start = start;
        aot_capture_begin(&tr_aot_cap);
    } else {
        tr_aot_cap.active = false;
    }
    u32 *tail = tr_cc;
    u32 *pcm_cursor_p = (cur_part == 0 && p0_ring_enabled) ? &p0_pcmap_used[alloc_slot] : &pc_map_used[cur_part];
    u32 map0 = *pcm_cursor_p;
    if (native_dag && !single && !any_hot_smc && count > 0 && count < MAX_INSNS && res.frames[1] == ~0ULL &&
        !vm3d_hwvsync_page_has_hook(page)) {
        expand_forward_dag(list, &count, key, rip, page);
        if (tr_vm3d_vsync_patched) {
            dse_no_aot = true;
            tr_aot_cap.ineligible = true;
        }
        insn_total = count;
        last = &list[count - 1];
        fallthrough_end = !is_uncond_term_op(last->op);
    }
    cur_key = key;
    cur_entry_rip = rip;
    cur_page = page;
    cur_single = single;
    tr_single_step = single;
    l1_miss_count = 0;
    pic_site_count = 0;
    tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
    ext_ymm_cache_reset();
    sse_mmx_cache_reset();
    ext_sha1_reset();

    int tgt_idx[MAX_INSNS], fall_idx[MAX_INSNS];
    u8 ext_tgt_live[MAX_INSNS], ext_fall_live[MAX_INSNS];
    bool is_target[MAX_INSNS];
    memset(is_target, 0, (size_t)count * sizeof(bool));
    for (int i = 0; i < count; i++) {
        const Insn *in = &list[i];
        tgt_idx[i] = -1;
        fall_idx[i] = -1;
        ext_tgt_live[i] = 0;
        ext_fall_live[i] = 0;
        if (in->op == OP_JCC || in->op == OP_JRCXZ || in->op == OP_JMP) {
            int ti = idx_of_rip(list, count, in->target);
            tgt_idx[i] = ti;
            if (ti >= 0)
                is_target[ti] = true;
            else
                ext_tgt_live[i] = (u8)flags_needed_at(in->target, page, in->op == OP_JMP ? 3 : 2, list, count);
        } else if (in->op == OP_CALL) {
            if (!tr_precise_flags && (in->target & ~0xfffULL) == page && ((in->target + 15) & ~0xfffULL) == page)
                ext_tgt_live[i] = (u8)flags_needed_at(in->target, page, 2, list, count);
            else
                ext_tgt_live[i] = F_ARITH;
        }
        if (!is_uncond_term_op(in->op)) {
            if (i + 1 < count && list[i + 1].rip == in->next) {
                fall_idx[i] = i + 1;
            } else {
                int fi = idx_of_rip(list, count, in->next);
                fall_idx[i] = fi;
                if (fi >= 0)
                    is_target[fi] = true;
                else
                    ext_fall_live[i] = (u8)flags_needed_at(in->next, page, 3, list, count);
            }
        }
        if (i > 0 && (is_uncond_term_op(list[i - 1].op) || list[i - 1].next != in->rip))
            is_target[i] = true;
    }

    u8 live_after[MAX_INSNS];
    u8 live_before[MAX_INSNS];
    if (cfg.all_flags_live) {
        memset(live_after, F_ARITH, (size_t)count);
        memset(live_before, F_ARITH, (size_t)count);
    } else {
        memset(live_after, 0, (size_t)count);
        memset(live_before, 0, (size_t)count);
        bool changed = true;
        for (int pass = 0; pass < 8 && changed; pass++) {
            changed = false;
            for (int i = count - 1; i >= 0; i--) {
                const Insn *in = &list[i];
                u8 out;
                if (in->op == OP_JMP) {
                    out = tgt_idx[i] >= 0 ? live_before[tgt_idx[i]] : ext_tgt_live[i];
                } else if (is_uncond_term_op(in->op) || in->op == OP_CALLI) {
                    out = F_ARITH;
                } else if (in->op == OP_CALL) {
                    out = ext_tgt_live[i];
                } else if (in->op == OP_JCC || in->op == OP_JRCXZ) {
                    u8 f = fall_idx[i] >= 0 ? live_before[fall_idx[i]] : ext_fall_live[i];
                    u8 t = tgt_idx[i] >= 0 ? live_before[tgt_idx[i]] : ext_tgt_live[i];
                    out = f | t;
                } else {
                    out = fall_idx[i] >= 0 ? live_before[fall_idx[i]] : ext_fall_live[i];
                }
                u8 lb = (u8)((out & ~in->writes) | insn_reads(in));
                if (out != live_after[i] || lb != live_before[i]) {
                    live_after[i] = out;
                    live_before[i] = lb;
                    changed = true;
                }
            }
        }
        if (changed) {
            memset(live_after, F_ARITH, (size_t)count);
            memset(live_before, F_ARITH, (size_t)count);
        }
    }

    int t2_head_i = -1;
    T2RegionPages t2_rp;
    memset(&t2_rp, 0, sizeof t2_rp);
    bool t2_rp_ok = false;
    bool t2_no_aot = (res.frames[1] != ~0ULL);
    cur_t2_ic_cnt = 0;
    if (!single && !any_hot_smc && !dse_no_aot && (cpl == 3 || t2_eager_mode()) &&
        res.frames[0] != ~0ULL && res.frames[0] < cfg.ram_size &&
        !tr_precise_flags && !cfg.all_flags_live && !cfg.profile_compile_inputs) {
        if (res.frames[1] == ~0ULL) {
            t2_head_i = t2_find_clean_loop(list, count, tgt_idx, page);
            if (t2_head_i < 0 && t2_probe_multipage_loop(view, key, list, count, page, res.frames[0], res.frames[1], cpl, &t2_rp)) {
                t2_head_i = 0;
                t2_rp_ok = true;
            }
            if (t2_head_i < 0)
                t2_head_i = t2_find_acyclic_candidate(list, count, page);
        } else if (res.frames[1] < cfg.ram_size && !frame_allows_hot_smc(res.frames[1], cpl, tr_compat)) {
            if (t2_multipage_enabled() && count >= 2 && list[count - 1].next > page + 4096ULL)
                t2_head_i = t2_find_clean_loop(list, count, tgt_idx, page);
            if (t2_head_i < 0 && t2_probe_multipage_loop(view, key, list, count, page, res.frames[0], res.frames[1], cpl, &t2_rp)) {
                t2_head_i = 0;
                t2_rp_ok = true;
            }
        }
        if (t2_head_i >= 0 && !t2_rp_ok) {
            t2_rp_ok = t2_build_region_pages(list, count, tgt_idx, t2_head_i, view, page, res.frames[0], res.frames[1], cpl, &t2_rp);
            if (!t2_rp_ok || tr_vm3d_vsync_patched) {
                t2_rp_ok = false;
                t2_head_i = -1;
                if (tr_vm3d_vsync_patched) {
                    dse_no_aot = true;
                    tr_aot_cap.ineligible = true;
                }
            }
        }
        if (t2_head_i >= 0 && t2_rp_ok) {
            if (t2_rp.n_pages > 1 || t2_rp.ic_cnt > 0) {
                t2_no_aot = true;
                if ((key & KEY_USER_FRAME) == KEY_USER_FRAME && !did_rekey && res.frames[0] < cfg.ram_size) {
                    uframe_priv_mark(res.frames[0] >> 12, rip);
                    tr_aot_cap.active = false;
                    key = view;
                    did_rekey = true;
                    goto retry_rekey;
                }
                for (u8 p = 1; p < t2_rp.n_pages; p++) {
                    if (extra_frame_unprotected(t2_rp.pages[p].page_va, &frame)) {
                        tr_aot_cap.active = false;
                        compile_inputs_reject(TR_CI_UNPROTECTED);
                        compile_inputs_finish();
                        res.unprotected = frame + 1;
                        return res;
                    }
                }
            }
            for (u8 k = 0; k < t2_rp.ic_cnt && k < T2_MAX_IC_SITES; k++)
                cur_t2_ic_rips[cur_t2_ic_cnt++] = t2_rp.ic[k].site_rip;
        }
    }
    u32 t2_patch_word = ~0U;
    if (ctx_ptr->vcpu_count > 1 || t2_head_i == 0) // a kill or Tier-2 OSR patches the entry NOP atomically
        E(WORD_NOP);
    if (t2_head_i == 0)
        t2_patch_word = (u32)(start - cc_base);
    u32 *hot_smc_cbnz = NULL;
    u32 *hot_smc_cbnz2 = NULL;
    if (any_hot_smc && count > 0) {
        // Never mutate `single` here: caller (Engine.swift) inserts into view hash whenever !caller_single,
        // so hb->registered must stay consistent with caller's `single` to prevent stale WORD_DEAD hash entries.
        u32 span = (u32)(list[count - 1].next - rip);
        pc_map[*pcm_cursor_p].arm_word = 0;
        pc_map[*pcm_cursor_p].rip_off = 0;
        (*pcm_cursor_p)++;
        if (res.frames[1] == ~0ULL) {
            if (hot_smc && span > 0 && span <= 255U && ((rip & 0xfffULL) + span <= 4096ULL))
                hot_smc_cbnz = emit_hot_smc_check(rip, res.frames[0], span);
        } else {
            // Single x86 instruction straddling a 4 KiB page boundary (span <= 15B): check each PI_HOT_SMC side.
            u32 span0 = 4096U - (u32)(rip & 0xfffULL);
            u32 span1 = span > span0 ? (span - span0) : 0U;
            if (hot_smc && span0 > 0 && span0 <= 15U)
                hot_smc_cbnz = emit_hot_smc_check(rip, res.frames[0], span0);
            if (hot_smc1 && span1 > 0 && span1 <= 15U)
                hot_smc_cbnz2 = emit_hot_smc_check(page + 4096ULL, res.frames[1], span1);
        }
    }

    u8 peel_ymm_regs[6] = {0};
    int peel_ymm_cnt = 0;
    bool peel_ymm_wrote256 = false;
    int loop_L = -1, loop_R = -1;
    bool peel_self_loop = false;
    u32 pcm_limit = (cur_part == 0 && p0_ring_enabled)
                        ? ((alloc_slot + 1U) * P0_PCMAP_PER_SLOT)
                        : ((cur_part ? (u32)((OFF_PCMAP2 - OFF_PCMAP) / sizeof(PcMap)) : 0U) + (u32)PCMAP_ENTRIES);
    if (tr_opt_ymm_cache && !single && !any_hot_smc && !tr_compat && tr_avx_cap && tr_avx_active && !tr_is_fp_trap() &&
        find_unique_ymm_loop(list, count, tgt_idx, fall_idx, &loop_L, &loop_R) &&
        (*pcm_cursor_p + (u32)(count + (loop_R - loop_L + 1) + 8) <= pcm_limit)) {
        peel_ymm_cnt = detect_peel_ymm_loop(list, loop_L, loop_R, is_target, peel_ymm_regs, &peel_ymm_wrote256);
        if (peel_ymm_cnt > 0 || peel_ymm_wrote256)
            peel_self_loop = true;
    }

    typedef struct {
        int lo, hi;
        u8 kind; // 0 = normal/prologue, 1 = peel_pass0, 2 = peel_pass1, 3 = epilogue
    } TrPhase;
    TrPhase phases[4];
    int nphases = 0;
    if (peel_self_loop) {
        if (loop_L > 0)
            phases[nphases++] = (TrPhase){0, loop_L - 1, 0};
        phases[nphases++] = (TrPhase){loop_L, loop_R, 1};
        phases[nphases++] = (TrPhase){loop_L, loop_R, 2};
        if (loop_R + 1 < count)
            phases[nphases++] = (TrPhase){loop_R + 1, count - 1, 3};
    } else {
        phases[nphases++] = (TrPhase){0, count - 1, 0};
    }

    int pcmap_suppress_until = -1;
    tr_alignment_forget();
    u32 *run_done = NULL;
    int run_end = -1;
    u32 *ymm_last_pcmap_cc = NULL;
    for (int ph = 0; ph < nphases; ph++) {
        int ph_lo = phases[ph].lo, ph_hi = phases[ph].hi;
        u8 ph_kind = phases[ph].kind;
        tr_peel_pass0 = (ph_kind == 1);
        tr_peel_loop_rip = (ph_kind == 1) ? list[loop_L].rip : 0;
        tr_peel_phase_lo = ph_lo;

        if (tr_opt_ymm_cache && !single && !tr_compat && tr_avx_cap && tr_avx_active && !tr_is_fp_trap())
            compute_ymm_hints(list, ph_lo, ph_hi, is_target, loop_L, ph_kind, tr_ymm_hints);

        if (ph_kind == 2) {
            u32 *preload_entry = tr_cc;
            for (int pf = 0; pf < peel_fix_count; pf++)
                fix(peel_fix[pf].site, peel_fix[pf].form, preload_entry);
            peel_fix_count = 0;
            if (peel_ymm_cnt > 0 || peel_ymm_wrote256) {
                if (peel_ymm_cnt > 0 || ((((u32)(tr_cc - start)) & 15u) != 0)) {
                    pc_map[*pcm_cursor_p].arm_word = (u16)(preload_entry - start);
                    pc_map[*pcm_cursor_p].rip_off = (u16)(list[loop_L].rip - rip);
                    (*pcm_cursor_p)++;
                }
                if (peel_ymm_cnt > 0)
                    ext_ymm_cache_emit_preload(peel_ymm_regs, peel_ymm_cnt);
                while ((((u32)(tr_cc - start)) & 15u) != 0)
                    E(WORD_NOP); // 64B cache-line-align Pass 1 hot loop header (fast_entry) relative to start
            }
            tr_ad_page = ~0ULL;
            tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
            pcmap_suppress_until = -1;
            tr_alignment_forget();
            sse_mmx_cache_reset();
            ext_sha1_reset();
            if (peel_ymm_cnt > 0 || peel_ymm_wrote256)
                ext_ymm_cache_pin_loop(peel_ymm_regs, peel_ymm_cnt, peel_ymm_wrote256);
            else
                ext_ymm_cache_reset();
            run_done = NULL;
            run_end = -1;
            ymm_last_pcmap_cc = NULL;
        } else if (ph_kind == 3 && peel_self_loop) {
            tr_ad_page = ~0ULL;
            tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
            pcmap_suppress_until = -1;
            tr_alignment_forget();
            ext_ymm_cache_reset();
            sse_mmx_cache_reset();
            ext_sha1_reset();
            run_done = NULL;
            run_end = -1;
            ymm_last_pcmap_cc = NULL;
        }

        for (int i = ph_lo; i <= ph_hi; i++) {
            if (i == run_end) {
                *run_done |= (u32)(tr_cc - run_done) & 0x3ffffffu;
                run_done = NULL;
            }
            const Insn *in = &list[i];
            bool prev_fell_through = i > ph_lo && !is_uncond_term_op(list[i - 1].op) && list[i - 1].next == in->rip;
            if (is_target[i] && !(ph_kind == 2 && i == loop_L)) {
                if (prev_fell_through) {
                    if (tr_sha1_rev_mask)
                        ext_sha1_rev_flush_all();
                    if (ext_ymm_cache_has_dirty())
                        ext_ymm_cache_flush_dirty();
                }
                tr_ad_page = ~0ULL;
                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                pcmap_suppress_until = -1;
                if (ph_kind == 2 && (peel_ymm_cnt > 0 || peel_ymm_wrote256))
                    ext_ymm_cache_pin_loop(peel_ymm_regs, peel_ymm_cnt, peel_ymm_wrote256);
                else
                    ext_ymm_cache_reset();
                sse_mmx_cache_reset();
                ext_sha1_reset();
            }
            if (ext_ymm_cache_has_dirty() &&
                (!ext_insn_is_cache_safe_nonfaulting(in) || single ||
                 ext_ymm_cache_dirty_run() >= 12 ||
                 (ymm_last_pcmap_cc && (tr_cc - ymm_last_pcmap_cc) >= 40))) {
                ext_ymm_cache_flush_dirty();
            }
            if (in->op == OP_SSE || in->op == OP_LDMXCSR || in->op == OP_STMXCSR || in->op == OP_X87 ||
                in->op == OP_FXSAVE || in->op == OP_FXRSTOR || in->op == OP_STRING ||
                in->op == OP_JMPI || in->op == OP_CALL || in->op == OP_CALLI || in->op == OP_RET ||
                in->op == OP_FAR || is_monitor_or_stop_op(in->op)) {
                ext_ymm_cache_flush_and_drop();
            } else if (in->op == OP_JCC || in->op == OP_JRCXZ || in->op == OP_JMP) {
                if (ph_kind == 2 && (peel_ymm_cnt > 0 || peel_ymm_wrote256))
                    ext_ymm_cache_drop_unpinned();
                else
                    ext_ymm_cache_flush_and_drop();
            }
            ext_ymm_cache_set_defer(!single);
            ext_ymm_cache_set_hint((tr_opt_ymm_cache && !single && !tr_compat && tr_avx_cap && tr_avx_active) ? &tr_ymm_hints[i] : NULL);
            if ((!tr_opt_peep && in->op != OP_SSE && in->op != OP_EXT) ||
                (tr_opt_peep && !ad_page_safe_op(in->op))) {
                tr_ad_page = ~0ULL;
            }
            if (!ext_sha1_commutes(in))
                ext_sha1_rev_flush_all();
            tr_sha256_cache_before_insn(in);
            if (is_target[i])
                tr_alignment_forget();
            else if (!tr_alignment_keeps(in))
                tr_alignment_update(in);
            // Loop header OSR anchor: for head==0, backedges jump to start[0] (WORD_NOP);
            // for head>0, emit WORD_NOP right at insn_arm[head] (canonical flushed state).
            if (ph_kind != 2 && i == 0 && t2_head_i == 0) {
                insn_arm[0] = start;
            } else {
                insn_arm[i] = tr_cc;
            }
            if (i > ph_lo)
                stats.op_words[list[i - 1].op & 127] += (u64)(tr_cc - insn_arm[i - 1]);
            stats.op_insns[in->op & 127]++;
            if (!ext_ymm_cache_has_dirty() && !tr_sha1_rev_mask && i > pcmap_suppress_until) {
                pc_map[*pcm_cursor_p].arm_word = (u16)(tr_cc - start);
                pc_map[*pcm_cursor_p].rip_off = (u16)(in->rip - rip);
                (*pcm_cursor_p)++;
                ymm_last_pcmap_cc = tr_cc;
            }
            if (ph_kind != 2 && i > 0 && i == t2_head_i) {
                t2_patch_word = (u32)(tr_cc - cc_base);
                E(WORD_NOP);
            }
            stats.insns++;
            if (!run_done && !single && !ext_ymm_cache_has_dirty() && !tr_sha1_rev_mask && i > pcmap_suppress_until) {
                int len = stack_run_len(list, i, ph_hi + 1, is_target, t2_head_i);
                if (len) {
                    run_done = emit_stack_run(in, len);
                    run_end = i + len;
                }
            }

            // P1-A multi-instruction peephole fusions (adjacent non-target pairs within [ph_lo..ph_hi]).
            bool fused = false;
            if (!run_done && !single && i > pcmap_suppress_until && tr_opt_peep) {
                int n = try_aes_span(list, i, ph_hi, is_target, t2_head_i, &run_done, &run_end);
                for (int k = 1; k < n; k++) {
                    insn_arm[i + k] = insn_arm[i];
                    stats.op_insns[list[i + k].op & 127]++;
                    stats.insns++;
                }
                if (n > 0) {
                    i += n - 1;
                    fused = true;
                }
            }
            if (!fused && tr_opt_peep && !single && in->op == OP_EXT) {
                int sxt_consumed = 0, sxt_dead_until = -1;
                if (ext_try_emit_sxt_madd_dot(list, i, ph_hi + 1, is_target, &sxt_consumed, &sxt_dead_until)) {
                    for (int k = 1; k < sxt_consumed; k++) {
                        insn_arm[i + k] = insn_arm[i];
                        stats.op_insns[list[i + k].op & 127]++;
                        stats.insns++;
                    }
                    if (sxt_dead_until > pcmap_suppress_until)
                        pcmap_suppress_until = sxt_dead_until;
                    tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                    i += sxt_consumed - 1;
                    fused = true;
                }
            }
            if (!fused && tr_opt_peep && !single && i + 1 <= ph_hi && !is_target[i + 1] && in->next == list[i + 1].rip) {
                const Insn *nx = &list[i + 1];
                int madd_consumed = 0;
                if (tr_try_emit_pmovmskb_jcc_t1(list, i, ph_hi + 1, is_target, live_after, insn_arm)) {
                    if (ph_kind == 2 && (peel_ymm_cnt > 0 || peel_ymm_wrote256))
                        ext_ymm_cache_drop_unpinned();
                    else
                        ext_ymm_cache_reset();
                    stats.op_insns[list[i + 1].op & 127]++;
                    stats.op_insns[list[i + 2].op & 127]++;
                    stats.insns += 2;
                    i += 2;
                    fused = true;
                } else if (!tr_sha1_rev_mask &&
                           ext_try_emit_pmovmskb_tzcnt((i > ph_lo && list[i - 1].next == in->rip) ? &list[i - 1] : NULL,
                                                       in, nx, is_target[i], live_after[i + 1])) {
                    update_zext(nx);
                    insn_arm[i + 1] = insn_arm[i];
                    stats.op_insns[nx->op & 127]++;
                    stats.insns++;
                    i++;
                    fused = true;
                } else if (in->op == OP_EXT && nx->op == OP_EXT &&
                    ext_try_emit_madd_dot(list, i, ph_hi + 1, is_target, &madd_consumed)) {
                    for (int k = 1; k < madd_consumed; k++) {
                        insn_arm[i + k] = insn_arm[i];
                        stats.op_insns[list[i + k].op & 127]++;
                        stats.insns++;
                    }
                    tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                    i += madd_consumed - 1;
                    fused = true;
                } else if (in->op == OP_SSE && nx->op == OP_SSE &&
                           sse_try_emit_madd_dot(list, i, ph_hi + 1, is_target, &madd_consumed)) {
                    for (int k = 1; k < madd_consumed; k++) {
                        insn_arm[i + k] = insn_arm[i];
                        stats.op_insns[list[i + k].op & 127]++;
                        stats.insns++;
                    }
                    tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                    i += madd_consumed - 1;
                    fused = true;
                } else if (in->op == OP_ALU && nx->op == OP_JCC && (nx->cc == 4 || nx->cc == 5) && live_after[i + 1] == 0) {
                    int cbz_reg = -1, cbz_sf = 0;
                    if (in->sub == ALU_TEST && !in->has_imm && in->rm_reg && !in->high_reg && !in->high_rm && in->reg == in->rm) {
                        if (in->sz == 4 || in->sz == 8) {
                            cbz_reg = in->rm;
                            cbz_sf = in->sz == 8;
                        } else if (in->sz == 1 && (tr_zext8 & (1u << in->rm))) {
                            cbz_reg = in->rm;
                            cbz_sf = 0;
                        } else if (in->sz == 2 && (tr_zext16 & (1u << in->rm))) {
                            cbz_reg = in->rm;
                            cbz_sf = 0;
                        }
                    } else if (in->sub == ALU_CMP && in->has_imm && in->imm == 0 && in->rm_reg && !in->high_rm) {
                        if (in->sz == 4 || in->sz == 8) {
                            cbz_reg = in->rm;
                            cbz_sf = in->sz == 8;
                        } else if (in->sz == 1 && (tr_zext8 & (1u << in->rm))) {
                            cbz_reg = in->rm;
                            cbz_sf = 0;
                        } else if (in->sz == 2 && (tr_zext16 & (1u << in->rm))) {
                            cbz_reg = in->rm;
                            cbz_sf = 0;
                        }
                    }
                    if (cbz_reg >= 0) {
                        u32 *back = internal_target(nx->target, i);
                        int fwd = back ? -1 : forward_target_idx(nx->target, i + 1);
                        u32 *direct = (back || fwd >= 0) ? NULL : try_direct_link_target(cur_key, cur_entry_rip, cur_page, nx->target, cur_single);
                        i64 dd = direct ? (direct - tr_cc) : 0;
                        if (direct && (dd < -(1 << 18) || dd >= (1 << 18)))
                            direct = NULL;
                        if (try_add_peel_fix(tr_cc, nx->target, 0)) {
                            cbz(nx->cc == 5, cbz_sf, cbz_reg, 0);
                        } else if (back) {
                            cbz(nx->cc == 5, cbz_sf, cbz_reg, (int)(back - tr_cc));
                        } else if (fwd >= 0) {
                            add_fwd(tr_cc, fwd, 0);
                            cbz(nx->cc == 5, cbz_sf, cbz_reg, 0);
                        } else if (direct) {
                            cbz(nx->cc == 5, cbz_sf, cbz_reg, (int)dd);
                        } else {
                            add_pending(tr_cc, nx->target, SVC_JCC, 0);
                            cbz(nx->cc == 5, cbz_sf, cbz_reg, 0);
                        }
                        insn_arm[i + 1] = insn_arm[i];
                        stats.op_insns[nx->op & 127]++;
                        stats.insns++;
                        i++;
                        fused = true;
                    } else if (!tr_precise_flags && in->rm_reg && !in->high_rm && (in->sz == 4 || in->sz == 8) &&
                               (((nx->cc == 8 || nx->cc == 9) && in->sub == ALU_TEST && !in->has_imm && !in->high_reg && in->reg == in->rm) ||
                                ((nx->cc == 12 || nx->cc == 13) && in->sub == ALU_CMP && in->has_imm && in->imm == 0))) {
                        // 1b) TEST r, r + JS/JNS or CMP r, 0 + JL/JGE -> TBZ/TBNZ #(bits-1) (internal target).
                        int bit = (in->sz == 8) ? 63 : 31;
                        int nz = (nx->cc == 8 || nx->cc == 12) ? 1 : 0;
                        if (emit_peep_tbz_internal(list, i, nx->target, in->rm, bit, nz, insn_arm)) {
                            stats.op_insns[nx->op & 127]++;
                            stats.insns++;
                            i++;
                            fused = true;
                        }
                    } else if (in->sub == ALU_TEST && in->has_imm && (in->rm_reg || !tr_precise_flags) &&
                               !(tr_peel_pass0 && nx->target == tr_peel_loop_rip)) {
                        // 2) TEST r/m, #(1<<k) + JE/JNE -> TBZ/TBNZ (STRICTLY internal targets only; 14-bit range!).
                        u64 m = in->sz == 1 ? (u8)in->imm : in->sz == 2 ? (u16)in->imm : in->sz == 4 ? (u32)in->imm : (u64)in->imm;
                        if (m != 0 && (m & (m - 1)) == 0) {
                            u32 *back = internal_target(nx->target, i);
                            int fwd = back ? -1 : forward_target_idx(nx->target, i + 1);
                            bool back_ok = back && (back - tr_cc) >= -(1 << 13) + 16 && (back - tr_cc) < (1 << 13) - 16;
                            bool fwd_ok = false;
                            if (fwd >= 0 && (fwd - (i + 1)) <= 48 && fwd_count < MAX_FWD_FIX) {
                                fwd_ok = true;
                                for (int k = i + 2; k < fwd; k++) {
                                    u8 kop = list[k].op;
                                    if (kop == OP_EXT || kop == OP_SSE || kop == OP_X87 || kop == OP_STRING) {
                                        fwd_ok = false;
                                        break;
                                    }
                                }
                            }
                            if (back_ok || fwd_ok) {
                                int bit = __builtin_ctzll(m);
                                int treg;
                                if (in->rm_reg) {
                                    treg = gpr_phys(in->rm, in->high_rm);
                                    if (in->high_rm)
                                        bit += 8;
                                } else {
                                    ldst(1, in->sz, S0, addr_prepare(in, in->sz));
                                    treg = S0;
                                }
                                if (back_ok) {
                                    tbz(nx->cc == 5, treg, bit, (int)(back - tr_cc));
                                } else {
                                    add_fwd(tr_cc, fwd, 2);
                                    tbz(nx->cc == 5, treg, bit, 0);
                                }
                                insn_arm[i + 1] = insn_arm[i];
                                stats.op_insns[nx->op & 127]++;
                                stats.insns++;
                                i++;
                                fused = true;
                            }
                        }
                    }
                } else if (in->op == OP_SETCC && in->rm_reg && !in->high_rm &&
                           nx->op == OP_MOVZX && nx->rm_reg && !nx->high_rm &&
                           nx->srcsz == 1 && nx->sz >= 4 && nx->rm == in->rm && nx->reg == in->rm) {
                    // 2b) SETcc r8; MOVZX r32/64, r8 (same reg) -> single CSET (1 insn vs 3).
                    int acc = x86_to_arm_cc[in->cc];
                    if (acc < 0) {
                        emit_parity(nx->reg);
                        if (in->cc == 11)
                            E(0x52000000u | (u32)nx->reg << 5 | (u32)nx->reg); // eor wd, wd, #1
                    } else {
                        cset(nx->reg, acc);
                    }
                    u16 bit = (u16)(1u << nx->reg);
                    tr_zext8 |= bit;
                    tr_zext16 |= bit;
                    tr_const_gpr_mask &= (u16)~bit;
                    insn_arm[i + 1] = insn_arm[i];
                    stats.op_insns[nx->op & 127]++;
                    stats.insns++;
                    i++;
                    fused = true;
                } else if (in->op == OP_BT && in->sub == 0 && in->has_imm && in->rm_reg && in->sz >= 4 &&
                           nx->op == OP_JCC && (nx->cc == 2 || nx->cc == 3) && live_after[i + 1] == 0 &&
                           !(tr_peel_pass0 && nx->target == tr_peel_loop_rip)) {
                    // 2c) BT r32/64, imm; JC/JNC -> TBNZ/TBZ (internal target within 14-bit range).
                    u32 *back = internal_target(nx->target, i);
                    int fwd = back ? -1 : forward_target_idx(nx->target, i + 1);
                    bool back_ok = back && (back - tr_cc) >= -(1 << 13) + 16 && (back - tr_cc) < (1 << 13) - 16;
                    bool fwd_ok = false;
                    if (fwd >= 0 && (fwd - (i + 1)) <= 48 && fwd_count < MAX_FWD_FIX) {
                        fwd_ok = true;
                        for (int k = i + 2; k < fwd; k++) {
                            u8 kop = list[k].op;
                            if (kop == OP_EXT || kop == OP_SSE || kop == OP_X87 || kop == OP_STRING) {
                                fwd_ok = false;
                                break;
                            }
                        }
                    }
                    if (back_ok || fwd_ok) {
                        int bit = (int)((u64)in->imm & (u64)(in->sz * 8 - 1));
                        int nz = nx->cc == 2 ? 1 : 0; // cc==2 is JB/JC (CF==1 -> bit==1 -> TBNZ)
                        if (back_ok) {
                            tbz(nz, in->rm, bit, (int)(back - tr_cc));
                        } else {
                            add_fwd(tr_cc, fwd, 2);
                            tbz(nz, in->rm, bit, 0);
                        }
                        insn_arm[i + 1] = insn_arm[i];
                        stats.op_insns[nx->op & 127]++;
                        stats.insns++;
                        i++;
                        fused = true;
                    }
                } else if (in->op == OP_ALU && nx->op == OP_JCC && (nx->cc == 2 || nx->cc == 3) &&
                           live_after[i + 1] == 0 && emit_peep_cmp_pow2_jcc(in, nx, i, insn_arm)) {
                    stats.op_insns[nx->op & 127]++;
                    stats.insns++;
                    i++;
                    fused = true;
                } else if ((!run_done || i + 1 != run_end) &&
                           (emit_peep_stack_and_mem_pair(in, nx) ||
                            tr_try_emit_pair64(in, nx, live_after[i + 1],
                                               tr_compat && in->memop && !in->no_base && in->no_index &&
                                               t1_pair_in_page(in->base, -1, 0, in->disp, 8)) ||
                            tr_try_emit_mov_reg_op(in, nx, live_after[i], live_after[i + 1]) ||
                            tr_try_emit_shift_alu(in, nx, live_after[i], live_after[i + 1]))) {
                    if (in->op == OP_MOV || in->op == OP_SHIFT || in->op == OP_ALU || in->op == OP_SHD) {
                        update_zext(in);
                        update_zext(nx);
                    }
                    insn_arm[i + 1] = insn_arm[i];
                    stats.op_insns[nx->op & 127]++;
                    stats.insns++;
                    i++;
                    fused = true;
                }
            }

            if (!fused) {
                switch (in->op) {
                    case OP_CALL:
                        if (!single) {
                            if (in->sub == CALL_SUB_FTOL2_SSE) {
                                TrX87PcMapCtx xctx = {
                                    .dst = pc_map, .n = pcm_cursor_p, .cap = 0,
                                    .start = start, .base_rip = rip, .overflow = NULL,
                                };
                                emit_x87_ftol2_sse_call(in, i, (u32)in->imm,
                                                        (i > pcmap_suppress_until) ? tr_x87_pcm_cb : NULL, &xctx,
                                                        tr_x87_call_cb, NULL);
                                ext_ymm_cache_reset();
                                sse_mmx_cache_reset();
                                tr_ad_page = ~0ULL;
                                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                break;
                            }
                        }
                        emit_control(in, i, live_after[i]);
                        ext_ymm_cache_reset();
                        sse_mmx_cache_reset();
                        tr_ad_page = ~0ULL;
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    case OP_CALLI:
                    case OP_JMPI:
                    case OP_RET:
                        emit_control(in, i, live_after[i]);
                        ext_ymm_cache_reset();
                        sse_mmx_cache_reset();
                        tr_ad_page = ~0ULL;
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    case OP_JCC:
                    case OP_JRCXZ:
                    case OP_JMP:
                        emit_control(in, i, live_after[i]);
                        update_zext(in);
                        break;
                    case OP_BAD:
                        emit_stop(in->rip, in->why);
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    case OP_UD:
                        svc(in->sub == 1 ? SVC_UD2 : SVC_UD);
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    case OP_SSE:
                    case OP_LDMXCSR:
                        emit_sse(in, live_after[i]);
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    case OP_STMXCSR: {
                        int dk = (!single && !tr_is_fp_trap()) ? stmxcsr_ctrl_only_until(list, i, ph_hi + 1, is_target) : -1;
                        if (dk > i) {
                            Addr a = addr_prepare(in, 4);
                            emit_stmxcsr_ctrl_only_s0();
                            ldst(0, 4, S0, a);
                            if (dk > pcmap_suppress_until)
                                pcmap_suppress_until = dk;
                        } else {
                            emit_sse(in, live_after[i]);
                        }
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    }
                    case OP_X87: {
                        TrX87PcMapCtx xctx = {
                            .dst = pc_map, .n = pcm_cursor_p, .cap = 0,
                            .start = start, .base_rip = rip, .overflow = NULL,
                        };
                        X87PcMapFn xpcm = (i > pcmap_suppress_until) ? tr_x87_pcm_cb : NULL;
                        if (!single && !tr_is_fp_trap()) {
                            if (i + 3 <= ph_hi && !tr_precise_flags &&
                                emit_x87_fcom_fnstsw_jcc(list, i, ph_hi + 1, is_target, live_after,
                                                         xpcm, &xctx, tr_x87_jcc_cb, NULL)) {
                                for (int k = 1; k < 4; k++) {
                                    insn_arm[i + k] = insn_arm[i];
                                    stats.op_insns[list[i + k].op & 127]++;
                                    stats.insns++;
                                }
                                i += 3;
                                tr_ad_page = ~0ULL;
                                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                break;
                            }
                            if (i + 2 <= ph_hi) {
                                int bconsumed = emit_x87_fldcw_fist_bracket(list, i, ph_hi + 1, is_target, xpcm, &xctx);
                                if (bconsumed > 0) {
                                    for (int k = 1; k < bconsumed; k++) {
                                        insn_arm[i + k] = insn_arm[i];
                                        stats.op_insns[list[i + k].op & 127]++;
                                        stats.insns++;
                                    }
                                    i += bconsumed - 1;
                                    tr_ad_page = ~0ULL;
                                    tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                    break;
                                }
                            }
                            if (i + 1 <= ph_hi && !is_target[i + 1] && (tr_x87_resident || x87_nonres_fast()) &&
                                tr_match_fstp_cvttsd2si(in, &list[i + 1])) {
                                emit_x87_fstp_cvttsd2si(in, list[i + 1].reg);
                                insn_arm[i + 1] = insn_arm[i];
                                stats.op_insns[list[i + 1].op & 127]++;
                                stats.insns++;
                                i++;
                                tr_ad_page = ~0ULL;
                                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                break;
                            }
                            if (i + 1 <= ph_hi && !is_target[i + 1] &&
                                tr_try_emit_x87_fld_fstp_m80(in, &list[i + 1], xpcm, &xctx)) {
                                insn_arm[i + 1] = insn_arm[i];
                                stats.op_insns[list[i + 1].op & 127]++;
                                stats.insns++;
                                i++;
                                tr_ad_page = ~0ULL;
                                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                break;
                            }
                        }
                        if (!single && !tr_no_x87_fold && !tr_is_fp_trap()) {
                            int xconsumed = tr_x87_resident && tr_x87_mode >= X87_MODE_BALANCED
                                ? emit_x87_try_fold_res(list, i, ph_hi + 1, is_target, live_after,
                                                        &tr_zext8, &tr_zext16, xpcm, &xctx, tr_x87_call_cb, NULL)
                                : emit_x87_try_fold(list, i, ph_hi + 1, is_target, live_after,
                                                    &tr_zext8, &tr_zext16, xpcm, &xctx);
                            if (xconsumed > 0) {
                                for (int k = 1; k < xconsumed; k++) {
                                    insn_arm[i + k] = insn_arm[i];
                                    stats.op_insns[list[i + k].op & 127]++;
                                    stats.insns++;
                                }
                                i += xconsumed - 1;
                                tr_ad_page = ~0ULL;
                                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                break;
                            }
                        }
                        emit_x87(in);
                        tr_ad_page = ~0ULL;
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    }
                    case OP_EXT:
                        if (!single && !run_done && i + 2 <= ph_hi) {
                            int sha_n = tr_try_emit_sha256_pair_fusion(list, i, ph_hi + 1, is_target);
                            if (sha_n > 0) {
                                if (i + sha_n - 1 > pcmap_suppress_until)
                                    pcmap_suppress_until = i + sha_n - 1;
                                for (int k = 1; k < sha_n; k++) {
                                    insn_arm[i + k] = insn_arm[i];
                                    stats.op_insns[list[i + k].op & 127]++;
                                    stats.insns++;
                                }
                                i += sha_n - 1;
                                tr_ad_page = ~0ULL;
                                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                break;
                            }
                        }
                        if (!single && !tr_is_fp_trap() && tr_opt_dead_ymm_zero && in->ext.op_cnt >= 2 &&
                            in->ext.op_type[0] == EXT_OP_VEC && in->ext.op_bytes[0] == 16) {
                            int dr = in->ext.op_reg[0];
                            int dk = ext_ymm_hi_dead_until(list, i, ph_hi + 1, is_target, dr);
                            if (dk > i) {
                                tr_dead_ymm_hi_mask = (u16)(1u << dr);
                                if (dk > pcmap_suppress_until)
                                    pcmap_suppress_until = dk;
                            }
                        }
                        emit_ext(in, live_after[i]);
                        tr_dead_ymm_hi_mask = 0;
                        update_zext(in);
                        break;
                    case OP_SYSCALL:
                    case OP_SYSRET:
                    case OP_IRET:
                    case OP_INT:
                    case OP_INT3:
                    case OP_HLT:
                    case OP_CPUID:
                    case OP_RDTSC:
                    case OP_RDTSCP:
                    case OP_RDMSR:
                    case OP_WRMSR:
                    case OP_CLI:
                    case OP_STI:
                    case OP_MOV_CR:
                        if (i > ph_lo && in->reg == 3 && !in->to_reg && in->rm == 0 && !cfg.keep_kernel_tables && tr_cpl == 0 && !tr_compat) {
                            // XNU's Meltdown fix, from 10.13.2: a process runs on tables holding little of the kernel, and every way in and out changes between them and the full ones,
                            // through two fields of its per-CPU data. Those are the same to a process, which can't read the kernel's pages either way, so it stays on the full tables.
                            // Going out, that is nothing to do. Coming in, the tables may be the other ones if TCG took it out, so look.
                            const Insn *p = &list[i - 1];
                            if (p->op == OP_MOV && p->seg == 2 && p->to_reg && p->reg == 0 && !p->rm_reg) {
                                if (p->disp == 0x138) {
                                    tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                    break;
                                }
                                if (p->disp == 0x140) {
                                    Addr a = {.base = CTX, .imm = __builtin_offsetof(EngineCtx, cr3)};
                                    ldst(1, 8, S0, a);
                                    logic_sh(1, 2, 0, S0, S0, 0, 0, 0); // eor with rax
                                    ubfx(1, S0, S0, 12, 40); // the tables, whatever the PCID
                                    u32 *same = tr_cc;
                                    cbz(0, 1, S0, 0);
                                    emit_monitor_op(in);
                                    *same |= ((u32)(tr_cc - same) & 0x7ffff) << 5;
                                    ext_ymm_cache_reset();
                                    sse_mmx_cache_reset();
                                    tr_ad_page = ~0ULL;
                                    tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                                    break;
                                }
                            }
                        }
                        emit_monitor_op(in);
                        ext_ymm_cache_reset();
                        sse_mmx_cache_reset();
                        tr_ad_page = ~0ULL;
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    case OP_MOV_DR:
                    case OP_INVLPG:
                    case OP_INVPCID:
                    case OP_WBINVD:
                    case OP_CLTS:
                    case OP_LGDT:
                    case OP_LAR:
                    case OP_XSETBV:
                    case OP_LTR:
                    case OP_MOV_SEG:
                    case OP_IN:
                    case OP_OUT:
                    case OP_SWAPGS:
                    case OP_SYSENTER:
                    case OP_SYSEXIT:
                    case OP_FAR:
                    case OP_FXSAVE:
                    case OP_FXRSTOR:
                        emit_monitor_op(in);
                        ext_ymm_cache_reset();
                        sse_mmx_cache_reset();
                        tr_ad_page = ~0ULL;
                        tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                        break;
                    default:
                        if (single || !forward_stack_load(list, ph_lo, i, is_target))
                            emit_int(in, live_after[i]);
                        update_zext(in);
                        break;
                }
            }

            // Non-adjacent fallthrough inside Forward-DAG: emit exit/branch before next disconnected sub-block.
            const Insn *end_in = &list[i];
            if (i + 1 < count && !is_uncond_term_op(end_in->op) && end_in->next != list[i + 1].rip &&
                !(tr_peel_pass0 && i == ph_hi)) {
                if (tr_sha1_rev_mask)
                    ext_sha1_rev_flush_all();
                else
                    ext_sha1_reset();
                if (ext_ymm_cache_has_dirty())
                    ext_ymm_cache_flush_dirty();
                if (ph_kind == 2 && (peel_ymm_cnt > 0 || peel_ymm_wrote256))
                    ext_ymm_cache_drop_unpinned();
                else
                    ext_ymm_cache_reset();
                u32 *back = internal_target(end_in->next, i);
                int fwd = back ? -1 : forward_target_idx(end_in->next, i);
                if (try_add_peel_fix(tr_cc, end_in->next, 1)) {
                    b_rel(0);
                } else if (back) {
                    b_rel((int)(back - tr_cc));
                } else if (fwd >= 0) {
                    add_fwd(tr_cc, fwd, 1);
                    b_rel(0);
                } else {
                    emit_direct_exit(end_in->next, end_in);
                }
            }
        }
        if (run_done) {
            *run_done |= (u32)(tr_cc - run_done) & 0x3ffffffu;
            run_done = NULL;
        }
        ext_sha1_rev_flush_all();
        if (ext_ymm_cache_has_dirty())
            ext_ymm_cache_flush_dirty();
        ext_ymm_cache_reset();
        stats.op_words[list[ph_hi].op & 127] += (u64)(tr_cc - insn_arm[ph_hi]);
        int keep_fwd = 0;
        for (int f = 0; f < fwd_count; f++) {
            if (fwd_fix[f].target_idx > ph_hi) {
                fwd_fix[keep_fwd++] = fwd_fix[f];
                continue;
            }
            fix(fwd_fix[f].site, fwd_fix[f].form, insn_arm[fwd_fix[f].target_idx]);
        }
        fwd_count = keep_fwd;
        if (ph_kind == 1) {
            const Insn *loop_tail = &list[ph_hi];
            if (!is_uncond_term_op(loop_tail->op)) {
                if (try_add_peel_fix(tr_cc, loop_tail->next, 1)) {
                    b_rel(0);
                } else if (ph_hi + 1 < count) {
                    int ep_idx = (loop_tail->next == list[ph_hi + 1].rip) ? (ph_hi + 1) : fall_idx[ph_hi];
                    if (ep_idx > ph_hi && fwd_count < MAX_FWD_FIX) {
                        add_fwd(tr_cc, ep_idx, 1);
                        b_rel(0);
                    } else {
                        emit_direct_exit(loop_tail->next, loop_tail);
                    }
                } else {
                    emit_direct_exit(last->next, last);
                }
            }
        }
    }
    tr_peel_pass0 = false;
    tr_peel_loop_rip = 0;
    tr_peel_phase_lo = 0;
    peel_fix_count = 0;
    for (int i = 0; i < fwd_count; i++)
        fix(fwd_fix[i].site, fwd_fix[i].form, insn_arm[fwd_fix[i].target_idx]);
    tail = tr_cc;
    if (fallthrough_end)
        emit_direct_exit(last->next, last);
    for (int i = 0; i < pend_count; i++) {
        u32 *stub = tr_cc;
        svc(pend[i].kind);
        u32 *lit_site = tr_cc;
        stub_lit(pend[i].target);
        if (pend[i].kind == SVC_JCC) {
            E((u32)(stub - pend[i].site));
            tr_aot_note_cc_branch(pend[i].site, AOT_CC_JCC, lit_site);
        } else if (pend[i].kind == SVC_CALL) {
            tr_aot_note_cc_branch(pend[i].site, AOT_CC_CALL, lit_site);
        }
        fix(pend[i].site, pend[i].form, stub);
    }
    for (int i = 0; i < l1_miss_count; i++) {
        u32 *miss = tr_cc;
        tr_aot_note_stub(tr_cc, AOT_STUB_LOOKUP_L1, true);
        bl_rel((int)((i64)(STUB(PRIV_VA + OFF_STUBS + STUB_OFF_LOOKUP_L1) - tr_cc_va(tr_cc)) / 4));
        if (l1_miss[i].is_call)
            b_rel((int)(l1_miss[i].blr_site - tr_cc));
        else
            br(S2);
        fix(l1_miss[i].site1, 0, miss);
        fix(l1_miss[i].site2, 0, miss);
    }
    for (int i = 0; i < pic_site_count; i++) {
        u8 ways = pic_sites[i].ways;
        if (ways != 2U && ways != 4U)
            ways = 1U;
        bool is_call = pic_sites[i].is_call;
        bool l1 = use_native_l1(tr_cpl, tr_compat);
        AotStubId sid = l1 ? AOT_STUB_LOOKUP_L1_FAST : AOT_STUB_LOOKUP;
        u64 stub_va = l1 ? STUB(PRIV_VA + OFF_STUBS + STUB_OFF_LOOKUP_L1_FAST) : STUB(tr_stub_lookup);
        u32 *miss0 = tr_cc;
        u32 *gates[4] = {0, 0, 0, 0};
        u32 *brs[4] = {pic_sites[i].br_site, 0, 0, 0};
        u32 *cold_add = NULL;
        gates[0] = tr_cc;
        b_rel(0); // Lpic_gate0: initially b Lpic_init0; patched ONCE atomically to NOP!
        if (ways > 1U) {
            E(0x926CAE56u); // and x22, x18, #0xfffffffffff00000
            cold_add = tr_cc;
            add_imm_lsl12(1, 0, 0, S2, S2, 0x100);
            for (u8 w = 1U; w < ways; w++) {
                E(0xF9400000u | (u32)S2 << 5 | (u32)S1);
                E(0xF9400000u | (u32)S2 << 5 | (u32)S3);
                logic_reg(1, 2, 0, S1, S1, S0);
                logic_reg(1, 2, 0, S3, S3, AD);
                logic_reg(1, 1, 0, S1, S1, S3);
                u32 *cbnz_w = tr_cc;
                cbz(1, 1, S1, 0);
                if (is_call) {
                    adr_words(S1, 3);
                    E(0xF9000400u | (u32)RS << 5 | (u32)S1);
                }
                brs[w] = tr_cc;
                b_rel(0);
                if (is_call)
                    b_rel((int)(pic_sites[i].landing_pad - tr_cc));
                gates[w] = tr_cc;
                b_rel(0);
                fix(cbnz_w, 0, gates[w]);
            }
        }
        u32 *lookup = tr_cc;
        if (ways == 1U && pic_sites[i].record_ic) {
            E(0x926CAE56u); // and x22, x18, #0xfffffffffff00000
            cold_add = tr_cc;
            add_imm_lsl12(1, 0, 0, S2, S2, 0x100);
            E(0xF9400000u | (u32)S2 << 5 | (u32)S3);
            cbz(1, 1, S3, 3);
            E(0xF9000000u | (u32)S2 << 5 | (u32)S0);
            b_rel(7);
            add_imm(1, 0, 0, S1, S3, 1);
            cbz(0, 1, S1, 5);
            logic_reg(1, 2, 0, S3, S3, S0);
            cbz(0, 1, S3, 3);
            E(0x92800000u | (u32)S3);
            E(0xF9000000u | (u32)S2 << 5 | (u32)S3);
        }
        u32 *fast_lookup = tr_cc;
        tr_aot_note_stub(tr_cc, sid, true);
        bl_rel((int)((i64)(stub_va - tr_cc_va(tr_cc)) / 4));
        if (is_call) {
            blr(S2);
            b_rel((int)(pic_sites[i].landing_pad - tr_cc));
        } else {
            br(S2);
        }
        u32 *meta_slot0 = NULL;
        for (u8 w = 0U; w < ways; w++) {
            u32 *init_w = tr_cc;
            svc(SVC_PIC_FILL);
            E((u32)(init_w - brs[w]));
            E((u32)(init_w - gates[w]));
            u32 *ms = tr_cc;
            if (w == 0U)
                meta_slot0 = ms;
            E(0U);
            u32 fast_off = (ways == 1U) ? (u32)(init_w - fast_lookup) : 0U;
            E((is_call ? 1U : 0U) | (fast_off << 8));
            fix(brs[w], 1, lookup);
            fix(gates[w], 1, init_w);
        }
        pic_sites[i].meta_slot_site = meta_slot0;
        pic_sites[i].cold_add_site = cold_add;
        fix(pic_sites[i].cbnz_site, 0, miss0);
        tr_aot_note_pic(pic_sites[i].add_site, meta_slot0, cold_add,
                        (u8)(ways | (is_call ? 0x80U : 0U)), pic_sites[i].site_rip);
    }
    cur_t2_ic_cnt = 0;
    if (hot_smc_cbnz || hot_smc_cbnz2) {
        if (hot_smc_cbnz)
            fix(hot_smc_cbnz, 0, tr_cc);
        if (hot_smc_cbnz2)
            fix(hot_smc_cbnz2, 0, tr_cc);
        svc(SVC_SMC_STALE);
        E((u32)rip);
        E((u32)(rip >> 32));
    }
    compile_inputs_finish();
    (void)tail;

    // How many blocks a cache keyed by frame would have saved, and of those, 32-bit user code's: i386 libraries aren't in SHARED_USER_BASE.
    bool i386_user = tr_compat && cpl == 3;
    if (i386_user)
        stats.i386_blocks++;
    if (res.frames[0] != ~0ULL && res.frames[0] < cfg.ram_size) {
        u32 it = frame_head[res.frames[0] >> 12];
        for (int look = 0; it && look < 32; look++) {
            HostBlock *other = &hblocks[it - 1];
            if (other->rip == rip) {
                if (other->dead)
                    stats.again_dead++;
                else
                    stats.again_live++;
                if (i386_user)
                    stats.i386_again++;
                break;
            }
            u32 nxt = 0;
            for (int f = 0; f < HB_MAX_FRAMES; f++) {
                if (other->frame[f] == res.frames[0]) { nxt = other->next_on_frame[f]; break; }
            }
            it = nxt;
        }
    }

    // Registers the block.
    u32 idx;
    if (cur_part == 0 && p0_ring_enabled) {
        if (p0_block_count[alloc_slot] >= P0_BLOCKS_PER_SLOT) {
            fprintf(stderr, "engine stop: p0 slot %u block table overflow count=%u max=%u\n",
                    alloc_slot, p0_block_count[alloc_slot], P0_BLOCKS_PER_SLOT);
            abort();
        }
        idx = alloc_slot * P0_BLOCKS_PER_SLOT + p0_block_count[alloc_slot]++;
    } else {
        if (hblock_count[cur_part] >= PART_BLOCKS_MAX(cur_part)) {
            fprintf(stderr, "engine stop: block table overflow part=%d count=%u max=%llu\n",
                    cur_part, hblock_count[cur_part], (unsigned long long)PART_BLOCKS_MAX(cur_part));
            abort();
        }
        idx = BLOCK_BASE(cur_part) + hblock_count[cur_part]++;
    }
    HostBlock *hb = &hblocks[idx];
    memset(hb, 0, sizeof *hb);
    hb->rip = rip;
    hb->view = (u32)key; // one reading: the tables can change under this, and which part of the cache it's in goes by this
    hb->entry_word = (u32)(start - cc_base);
    for (int f = 0; f < HB_MAX_FRAMES; f++)
        hb->frame[f] = ~0ULL;
    for (int f = 0; f < HB_MAX_FRAMES - 1; f++)
        hb->extra_page[f] = ~0ULL;
    hb->frame[0] = res.frames[0];
    int ef_cnt = 0;
    if (t2_rp_ok && t2_rp.n_pages > 1) {
        for (u8 p = 1; p < t2_rp.n_pages && ef_cnt < HB_MAX_FRAMES - 1; p++) {
            hb->frame[1 + ef_cnt] = t2_rp.pages[p].frame_gpa;
            hb->extra_page[ef_cnt] = t2_rp.pages[p].page_va;
            ef_cnt++;
        }
    }
    if (res.frames[1] != ~0ULL) {
        u64 npg = page1_va;
        hb->callee_page = npg != page + 4096ULL;
        bool already = false;
        for (int e = 0; e < ef_cnt; e++)
            if (hb->extra_page[e] == npg) { already = true; break; }
        if (!already && ef_cnt < HB_MAX_FRAMES - 1) {
            hb->frame[1 + ef_cnt] = res.frames[1];
            hb->extra_page[ef_cnt] = npg;
            ef_cnt++;
        }
    }
    hb->cpl = (u8)cpl;
    hb->p0_slot = (u8)alloc_slot;
    hb->compat = tr_compat;
    hb->avx = (walk_paging_flags & TR_WALK_AVX) != 0;
    hb->first_word = *start;
    hb->t2_has_loop = (t2_head_i >= 0 && t2_rp_ok);
    hb->t2_dynamic_ic = hb->t2_has_loop && t2_rp.ic_cnt != 0;
    hb->hot_smc = any_hot_smc;
    hb->t2_patch_word = t2_patch_word;
    hb->on_frame = hb->on_page = hb->on_view = true;
    if (!single && !dse_uncached)
        remember_reads(hb, rip);

    // Record clean unlinked template into persistent AOT cache BEFORE applying any live direct links.
    u16 aot_t2_patch_off = AOT_NO_PATCH_WORD;
    u16 aot_t2_head_off = 0, aot_t2_min_off = 0, aot_t2_span_bytes = 0;
    if (t2_head_i >= 0 && t2_patch_word != ~0U && t2_rp_ok && !dse_no_aot) {
        if (!t2_no_aot && t2_patch_word >= hb->entry_word && (t2_patch_word - hb->entry_word) < AOT_NO_PATCH_WORD) {
            aot_t2_patch_off = (u16)(t2_patch_word - hb->entry_word);
            aot_t2_head_off = (u16)(list[t2_head_i].rip - rip);
            aot_t2_min_off = t2_rp.pages[0].snap_off;
            aot_t2_span_bytes = t2_rp.pages[0].snap_len;
        }
    }
    if (tr_aot_active && aot_cache && tr_aot_cap.active) {
        if (!tr_aot_cap.ineligible && !t2_no_aot && !tr_vm3d_vsync_patched && !single && res.frames[1] == ~0ULL && res.frames[0] < cfg.ram_size &&
            aot_have_page_hash && fetch_lo >= page && fetch_hi <= page + 4096) {
            AotBlockView rec;
            memset(&rec, 0, sizeof rec);
            rec.key.page_hash = aot_page_hash;
            rec.key.abi_hash = aot_abi_hash;
            rec.key.mode_bits = aot_build_mode_bits(cpl, tr_compat, false);
            rec.key.page_offset = (u16)(rip & 0xFFFULL);
            rec.key.flags = aot_build_flags();
            rec.orig_rip = rip;
            rec.code = start;
            rec.code_words = (u32)(tr_cc - start);
            rec.pcm = &pc_map[map0];
            rec.pcm_count = (u16)(*pcm_cursor_p - map0);
            rec.relocs = tr_aot_cap.relocs;
            rec.reloc_count = (u16)tr_aot_cap.count;
            rec.read_off = hb->read_off;
            rec.read_bytes = hb->read_bytes;
            rec.t2_patch_word_off = aot_t2_patch_off;
            rec.t2_head_off = aot_t2_head_off;
            rec.t2_min_off = aot_t2_min_off;
            rec.t2_span_bytes = aot_t2_span_bytes;
            rec.priority = AOT_PRIO_TIER1;
            if (aot_record(aot_cache, &rec))
                aot_maybe_save_async(aot_cache, 65536U);
            AotLinkCtx lc = { .key = key, .entry_rip = rip, .page = page };
            aot_apply_live_eager_links(start, rec.code_words, &tr_aot_cap, &lc);
        }
        tr_aot_cap.active = false;
    }
    for (int i = 0; i < pic_site_count; i++) {
        u32 pslot = pic_bind_site(start, (u32)(tr_cc - start), cur_part, alloc_slot,
                                  (u32)(pic_sites[i].add_site - start),
                                  (u32)(pic_sites[i].meta_slot_site - start),
                                  pic_sites[i].cold_add_site ? (u32)(pic_sites[i].cold_add_site - start) : 0U,
                                  (u8)(pic_sites[i].ways | (pic_sites[i].is_call ? 0x80U : 0U)));
        if (pslot != PIC_SLOT_NONE && pic_sites[i].site_rip != 0ULL) {
            tr_ic_site_note((u32)key, pic_sites[i].site_rip, pslot);
            if (t2_rp_ok) {
                for (u8 k = 0; k < t2_rp.ic_cnt; k++) {
                    if (t2_rp.ic[k].site_rip == pic_sites[i].site_rip)
                        t2_rp.ic[k].pic_slot = pslot;
                }
            }
        }
    }

    link_block(idx);
    if (!dse_uncached) {
        tr_code_page_note(view, cpl, tr_compat, page, hb->frame[0]);
        for (int e = 0; e < HB_MAX_FRAMES - 1; e++) {
            if (hb->frame[1 + e] != ~0ULL && hb->extra_page[e] != ~0ULL)
                tr_code_page_note(view, cpl, tr_compat, hb->extra_page[e], hb->frame[1 + e]);
        }
    }
    BlockEntry *be = &block_table[cur_part ? BLOCK_TABLE_PART2 + (idx - BLOCK_BASE(1)) : idx];
    be->rip = rip;
    be->key = dse_uncached ? DSE_UNCACHED_KEY : hb->view;
    be->arm_off = (u32)(start - cc_base);
    be->arm_words = (u32)(tr_cc - start);
    be->map_off = map0;
    be->map_count = *pcm_cursor_p - map0;
    if (!single && !dse_uncached) {
        map_insert((int)hb->view, rip, idx + 1);
        hb->registered = true;
    }
    if (dse_uncached) {
        if (hw_uncached)
            vm3d_hwvsync_record_stub((u32)cur_part, (u32)key, rip, 0, false, tr_cc_va(start));
        else
            dse_compat_record_stub((u32)cur_part, (u32)key, rip, 0, tr_cc_va(start));
        res.key = (int)DSE_UNCACHED_KEY;
    }
    __sync_synchronize();
    if (cur_part == 0 && p0_ring_enabled) {
        __atomic_store_n(&ctx_ptr->p0_slot_block_count[alloc_slot], (u64)p0_block_count[alloc_slot], __ATOMIC_RELEASE);
        p0_cc_cursor[alloc_slot] = tr_cc;
    } else {
        if (cur_part == 0)
            __atomic_store_n(&ctx_ptr->block_count, (u64)hblock_count[0], __ATOMIC_RELEASE);
        else
            __atomic_store_n(&ctx_ptr->block_count_private, (u64)hblock_count[1], __ATOMIC_RELEASE);
        cc_cursor[cur_part] = tr_cc;
    }
    sys_icache_invalidate(start, (u8 *)tr_cc - (u8 *)start);
    code_published();
    if (t2_head_i >= 0 && t2_patch_word != ~0U && t2_rp_ok && !dse_no_aot) {
        t2_rp.prio_tier = tr_t2_detect_priority(&t2_rp, aot_have_page_hash, aot_page_hash);
        u64 ep = t2_current_epoch((u32)cur_part, alloc_slot);
        t2_register_loop_mp(idx, (u32)cur_part, alloc_slot, hb->entry_word, be->arm_words,
                            t2_patch_word, rip, list[t2_head_i].rip, &t2_rp,
                            (u32)key, (u8)cpl, tr_compat, ep);
        bool aot_done = false;
        if (tr_aot_active && t2_aot_direct_enabled() && t2_rp.ic_cnt == 0) {
            aot_done = tr_aot_promote_t2_mp(idx, (u32)cur_part, alloc_slot, ep,
                                            (u32)key, (u8)cpl, tr_compat,
                                            hb->entry_word, be->arm_words, t2_patch_word,
                                            rip, list[t2_head_i].rip, &t2_rp, true);
        }
        if (!aot_done) {
            if (t2_eager_mode())
                t2_eager_promote_now(idx);
            else if (t2_rp.prio_tier >= 1)
                t2_trigger_priority_promote(idx);
        }
    }
    stats.blocks++;
    stats.words += tr_cc - start;
    stats.exit_words += (u64)(tr_cc - tail);
    res.arm = tr_cc_va(start);
    res.frames[0] = hb->frame[0];
    result_second_frame(&res, hb);
    stats.translate_ns += translation_clock() - t0;
    return res;
}

// Privileged and rare instructions run in the monitor. Views are per CPL, so CPL-3 code simply takes #GP where it must.
static void emit_monitor_op(const Insn *in) {
    if ((in->op == OP_SWAPGS && tr_compat) || (in->op == OP_MOV_DR && (in->reg >= 8 || in->lock))) {
        svc(SVC_UD);
        return;
    }
    bool cpl0_only = false;
    switch (in->op) {
        case OP_HLT:
        case OP_RDMSR:
        case OP_WRMSR:
        case OP_MOV_CR:
        case OP_MOV_DR:
        case OP_INVLPG:
        case OP_INVPCID:
        case OP_WBINVD:
        case OP_CLTS:
        case OP_SYSRET:
        case OP_SYSEXIT:
        case OP_SWAPGS:
            cpl0_only = true;
            break;
        case OP_LGDT:
            cpl0_only = in->sub <= 1; // sgdt and sidt are not privileged without UMIP, which isn't offered: libsystem reads the CPU number with sidt
            break;
        case OP_LTR:
            cpl0_only = in->sub == 0 || in->sub == 2;
            break;
        default:
            break;
    }
    if (cpl0_only && tr_cpl != 0) {
        svc(SVC_GP0);
        return;
    }
    switch (in->op) {
        case OP_SYSCALL:
            svc(tr_compat ? SVC_UD : SVC_SYSCALL); // as Intel's parts, and TCG with Intel's vendor: no CSTAR path. In hybrid mode TCG decides anyway
            break;
        case OP_SYSENTER:
            svc(SVC_SYSENTER);
            break;
        case OP_SYSEXIT:
            movimm(S0, in->sz == 8);
            svc(SVC_SYSEXIT);
            break;
        case OP_FAR:
            if (in->has_imm) {
                movimm(S0, (u64)in->imm);
                movimm(S1, (u64)in->disp);
            } else if (in->sub) { // both words before anything changes
                Addr a = {.base = addr_reg(in)};
                ldst(1, in->sz, S0, a);
                a.imm = in->sz;
                ldst(1, 2, S1, a);
            }
            movimm(S2, (u64)in->sub | (u64)in->sz << 8 | (u64)(in->has_imm ? 0 : in->imm) << 16);
            svc(SVC_FAR);
            break;
        case OP_SYSRET:
            mov_reg(1, S0, XZR);
            movimm(S0, in->sz == 8);
            svc(SVC_SYSRET);
            break;
        case OP_IRET:
            movimm(S0, in->sz);
            svc(SVC_IRET);
            break;
        case OP_INT:
            movimm(S1, (u64)in->imm);
            svc(SVC_INT);
            break;
        case OP_INT3:
            svc(SVC_INT3);
            break;
        case OP_HLT:
            svc(SVC_HLT);
            break;
        case OP_CPUID: {
            u32 *to_slow1 = tr_cc;
            cbz(1, 0, 0, 0); // cbnz w0, slow
            Addr ac = {.base = CTX, .imm = __builtin_offsetof(EngineCtx, cpuid0_cached)};
            ldst(1, 8, S0, ac);
            u32 *to_slow2 = tr_cc;
            cbz(0, 1, S0, 0); // cbz xS0, slow
            Addr a0 = {.base = CTX, .imm = __builtin_offsetof(EngineCtx, cpuid0_eax_ebx)};
            ldst(1, 8, S0, a0);
            mov_reg(0, 0, S0);
            lsr_imm(1, 3, S0, 32);
            Addr a1 = {.base = CTX, .imm = __builtin_offsetof(EngineCtx, cpuid0_ecx_edx)};
            ldst(1, 8, S0, a1);
            mov_reg(0, 1, S0);
            lsr_imm(1, 2, S0, 32);
            u32 *to_done = tr_cc;
            b_rel(0);
            u32 *slow = tr_cc;
            svc(SVC_CPUID);
            *to_slow1 |= ((u32)(slow - to_slow1) & 0x7ffffu) << 5;
            *to_slow2 |= ((u32)(slow - to_slow2) & 0x7ffffu) << 5;
            *to_done |= (u32)(tr_cc - to_done) & 0x3ffffffu;
            break;
        }
        case OP_RDTSC:
        case OP_RDTSCP: {
            // tsc_now(), in place. CNTKCTL lets EL0 read the virtual counter, and nothing else runs ARM at EL0.
            Addr a = {.base = CTX};
            E(0xD53BE040u | S0); // mrs x, cntvct_el0
            a.imm = __builtin_offsetof(EngineCtx, tsc_counter_offset);
            ldst(1, 8, S1, a);
            add_reg(1, 0, 0, S0, S0, S1, 0);
            movimm(S1, 125);
            mul(1, S0, S0, S1);
            movimm(S1, 3);
            udiv(1, S0, S0, S1);
            a.imm = __builtin_offsetof(EngineCtx, tsc_ns_offset);
            ldst(1, 8, S1, a);
            add_reg(1, 0, 0, S0, S0, S1, 0);
            a.imm = __builtin_offsetof(EngineCtx, tsc_num);
            ldst(1, 8, S1, a);
            mul(1, S1, S0, S1);
            a.imm = __builtin_offsetof(EngineCtx, tsc_den);
            ldst(1, 8, S2, a);
            udiv(1, S1, S1, S2);
            add_reg(1, 0, 0, S0, S0, S1, 0);
            a.imm = __builtin_offsetof(EngineCtx, tsc_offset);
            ldst(1, 8, S1, a);
            add_reg(1, 0, 0, S0, S0, S1, 0);
            mov_reg(0, 0, S0);
            lsr_imm(1, 2, S0, 32);
            if (in->op == OP_RDTSCP) {
                if (tr_hybrid) {
                    // Hybrid machines own the MSR. Use the monitor's per-vCPU cache.
                    svc(SVC_RDPID);
                    mov_reg(0, 1, S0);
                } else {
                    a.imm = __builtin_offsetof(EngineCtx, tsc_aux);
                    ldst(1, 8, 1, a);
                    mov_reg(0, 1, 1);
                }
            }
            break;
        }
        case OP_RDMSR:
            svc(SVC_RDMSR);
            break;
        case OP_WRMSR:
            svc(SVC_WRMSR);
            break;
        case OP_CLI: {
            if (tr_cpl != 0) { // IOPL is the monitor's to check
                svc(SVC_CLI);
                break;
            }
            Addr a = {.base = CTX, .imm = __builtin_offsetof(EngineCtx, rflags_sys)};
            ldst(1, 8, S0, a);
            movimm(S1, 0x200);
            logic_sh(1, 0, 1, S0, S0, S1, 0, 0); // bic
            ldst(0, 8, S0, a);
            break;
        }
        case OP_STI: {
            if (tr_cpl != 0 || !tr_hybrid) { // the in-VM APIC's vectors are the monitor's to look at
                svc(SVC_STI);
                break;
            }
            // Opens IF and the one-instruction shadow, as the monitor does. With an interrupt already waiting it goes on through the monitor, whose
            // way out takes it; one that arrives later raises an IRQ here, which goes there too.
            Addr a = {.base = CTX, .imm = __builtin_offsetof(EngineCtx, rflags_sys)};
            ldst(1, 8, S0, a);
            u32 *already = tr_cc;
            E(0x37000000u | 9u << 19 | S0); // tbnz x, #9
            movimm(S1, 0x200);
            logic_sh(1, 1, 0, S0, S0, S1, 0, 0);
            ldst(0, 8, S0, a);
            tr_emit_movimm_gva(S1, in->next, tr_compat);
            a.imm = __builtin_offsetof(EngineCtx, irq_shadow_rip);
            ldst(0, 8, S1, a);
            a.imm = __builtin_offsetof(EngineCtx, irq_pending);
            ldst(1, 4, S0, a);
            a.imm = __builtin_offsetof(EngineCtx, irq_line);
            ldst(1, 4, S1, a);
            logic_sh(0, 1, 0, S0, S0, S1, 0, 0);
            movimm(S2, __builtin_offsetof(EngineCtx, hybrid_fast_irr_prio));
            add_reg(1, 0, 0, S2, CTX, S2, 0);
            E(0x88DFFC00u | (u32)S2 << 5 | (u32)S1); // ldar wS1, [xS2]
            ldst(1, 4, S2, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, apic_tpr)});
            movimm(S3, 0xf0);
            logic_reg(0, 0, 0, S2, S2, S3);
            add_reg(0, 1, 0, S2, S2, S1, 0); // bit 31 set iff hybrid_fast_irr_prio > (apic_tpr & 0xf0)
            lsr_imm(0, S1, S2, 31);
            logic_sh(0, 1, 0, S0, S0, S1, 0, 0);
            u32 *quiet = tr_cc;
            cbz(0, 0, S0, 0);
            svc(SVC_STI);
            *already |= ((u32)(tr_cc - already) & 0x3fff) << 5;
            *quiet |= ((u32)(tr_cc - quiet) & 0x7ffff) << 5;
            break;
        }
        case OP_MOV_CR: {
            int cr = in->reg;
            if (cr != 0 && cr != 2 && cr != 3 && cr != 4 && cr != 8) {
                svc(SVC_UD);
                break;
            }
            if (in->to_reg) { // the context holds them, and only the monitor/fast-path changes them
                Addr a = {.base = CTX};
                if (cr == 8) {
                    if (tr_hybrid && !ctx_ptr->apic_enabled && !ctx_ptr->hybrid_apic_base_msr) {
                        movimm(S0, 8);
                        svc(SVC_MOV_CR_READ);
                        mov_reg(!tr_compat, in->rm, S0);
                        break;
                    }
                    a.imm = __builtin_offsetof(EngineCtx, apic_tpr);
                    ldst(1, 4, in->rm, a);
                    lsr_imm(1, in->rm, in->rm, 4);
                    break;
                }
                a.imm = cr == 0   ? __builtin_offsetof(EngineCtx, cr0)
                        : cr == 2 ? __builtin_offsetof(EngineCtx, cr2)
                        : cr == 3 ? __builtin_offsetof(EngineCtx, cr3)
                                  : __builtin_offsetof(EngineCtx, cr4);
                ldst(1, tr_compat ? 4 : 8, in->rm, a);
                break;
            }
            if (cr == 8 && tr_hybrid && (ctx_ptr->apic_enabled || ctx_ptr->hybrid_apic_base_msr)) {
                // Fast-path CR8/TPR write without EL1 trap; preserves NZCV.
                ubfx(0, S1, in->rm, 0, 4);
                lsl_imm(0, S1, S1, 4);
                movimm(S2, __builtin_offsetof(EngineCtx, apic_tpr));
                add_reg(1, 0, 0, S2, CTX, S2, 0);
                ldst(1, 4, S0, (Addr){.base = S2});
                logic_reg(0, 2, 0, S3, S1, S0); // eor wS3, new_tpr, old_tpr
                u32 *same = tr_cc;
                cbz(0, 0, S3, 0);
                E(0x889FFC00u | (u32)S2 << 5 | (u32)S1); // stlr wS1, [xS2]
                add_reg(0, 1, 0, S3, S1, S0, 0); // sub wS3, new_tpr, old_tpr (bit 31 set iff new < old)
                u32 *raised = tr_cc;
                tbz(0, S3, 31, 0);
                movimm(S2, __builtin_offsetof(EngineCtx, apic_irr_prio));
                add_reg(1, 0, 0, S2, CTX, S2, 0);
                E(0x88DFFC00u | (u32)S2 << 5 | (u32)S0); // ldar wS0, [xS2]
                add_reg(0, 1, 0, S3, S1, S0, 0); // sub wS3, new_tpr, qemu_irr_prio (bit 31 set iff new < qemu)
                movimm(S2, __builtin_offsetof(EngineCtx, hybrid_fast_irr_prio));
                add_reg(1, 0, 0, S2, CTX, S2, 0);
                E(0x88DFFC00u | (u32)S2 << 5 | (u32)S0); // ldar wS0, [xS2]
                add_reg(0, 1, 0, S0, S1, S0, 0); // sub wS0, new_tpr, fast_irr_prio (bit 31 set iff new < fast)
                logic_sh(0, 1, 0, S3, S3, S0, 0, 0); // orr wS3, wS3, wS0 (preserves NZCV)
                u32 *masked = tr_cc;
                tbz(0, S3, 31, 0);
                movimm(S0, 8);
                mov_reg(!tr_compat, S1, in->rm);
                svc(SVC_MOV_CR_WRITE);
                *same |= ((u32)(tr_cc - same) & 0x7ffffu) << 5;
                *raised |= ((u32)(tr_cc - raised) & 0x3fffu) << 5;
                *masked |= ((u32)(tr_cc - masked) & 0x3fffu) << 5;
                break;
            }
            movimm(S0, (u64)cr);
            mov_reg(!tr_compat, S1, in->rm);
            svc(SVC_MOV_CR_WRITE);
            break;
        }
        case OP_MOV_DR: {
            movimm(S0, (u64)in->reg);
            if (in->to_reg) {
                svc(SVC_MOV_DR_READ);
                mov_reg(!tr_compat, in->rm, S0);
            } else {
                mov_reg(!tr_compat, S1, in->rm);
                svc(SVC_MOV_DR_WRITE);
            }
            break;
        }
        case OP_INVLPG:
        case OP_WBINVD:
            // CPL != 0 already trapped #GP(0) above; shadow tables stay coherent via PT write-protection.
            break;
        case OP_INVPCID:
            svc(SVC_INVPCID);
            break;
        case OP_CLTS:
            svc(SVC_CLTS);
            break;
        case OP_LGDT: {
            // Limit word, then base. The load comes before anything changes.
            int r = addr_reg(in);
            if (in->sub <= 1) {
                Addr a = {.base = r};
                ldst(1, 2, S1, a);
                a.imm = 2;
                ldst(1, tr_compat ? 4 : 8, S0, a);
                if (tr_compat && in->sz == 2)
                    ubfx(0, S0, S0, 0, 24);
                svc(in->sub == 0 ? SVC_LGDT : SVC_LIDT);
            } else {
                if (tr_cpl != 0) {
                    Addr cr4a = {.base = CTX, .imm = CTX_CR4_OFFSET};
                    ldst(1, 8, S0, cr4a);
                    tbz(0, S0, 11, 2);
                    svc(SVC_GP0);
                }
                mov_reg(1, S2, r);
                Addr from = {.base = CTX, .imm = in->sub == 2 ? __builtin_offsetof(EngineCtx, gdtr_base) : __builtin_offsetof(EngineCtx, idtr_base)};
                ldst(1, 8, S0, from);
                from.imm = in->sub == 2 ? __builtin_offsetof(EngineCtx, gdtr_limit) : __builtin_offsetof(EngineCtx, idtr_limit);
                ldst(1, 4, S1, from);
                Addr a = {.base = S2};
                ldst(0, 2, S1, a);
                a.imm = 2;
                ldst(0, tr_compat ? 4 : 8, S0, a);
            }
            break;
        }
        case OP_XSETBV:
            svc(SVC_XSETBV);
            break;
        case OP_LAR:
        case OP_LTR: {
            int mode = in->sub; // 0 ltr, 1 str, 2 lldt, 3 sldt, 4 verr, 5 verw, 6 lsl
            if (tr_hybrid && (mode == 4 || mode == 5)) {
                emit_stop(in->rip, "verr, verw");
                break;
            }
            if (in->op == OP_LAR || mode == 6) {
                if (in->rm_reg)
                    mov_reg(0, S0, in->rm);
                else
                    ldst(1, 2, S0, addr_prepare(in, 2));
                svc(in->op == OP_LAR ? SVC_LAR : SVC_LSL);
                u32 *skip = tr_cc;
                b_cond(1, 0); // skip write if ZF == 0 (invalid selector)
                gpr_write(in->reg, in->sz, false, S0);
                *skip |= (u32)(tr_cc - skip) << 5;
                break;
            }
            bool read = mode == 1 || mode == 3;
            int svcn = mode == 0 ? SVC_LTR : mode == 1 ? SVC_STR : mode == 2 ? SVC_LLDT : mode == 3 ? SVC_SLDT : mode == 4 ? SVC_VERR : SVC_VERW;
            if (read) {
                svc(svcn);
                if (in->rm_reg)
                    gpr_write(in->rm, in->sz, false, S0);
                else
                    ldst(0, 2, S0, addr_prepare(in, 2));
            } else {
                if (in->rm_reg)
                    mov_reg(1, S0, in->rm);
                else
                    ldst(1, 2, S0, addr_prepare(in, 2));
                svc(svcn);
            }
            break;
        }
        case OP_MOV_SEG: {
            emit_mov_seg_el0(in);
            break;
        }
        case OP_IN:
        case OP_OUT: {
            if (in->has_imm)
                movimm(S0, (u64)in->imm & 0xff);
            else
                ubfx(0, S0, 2, 0, 16);
            movimm(S1, in->sz);
            if (in->op == OP_IN) {
                svc(SVC_IN);
                gpr_write(0, in->sz, false, S0);
            } else {
                mov_reg(1, S2, 0);
                svc(SVC_OUT);
            }
            break;
        }
        case OP_SWAPGS:
            E(0xF9400000u | (u32)(__builtin_offsetof(EngineCtx, kernel_gs_base) / 8) << 10 | CTX << 5 | S0);
            E(0xF9000000u | (u32)(__builtin_offsetof(EngineCtx, kernel_gs_base) / 8) << 10 | CTX << 5 | R_GS);
            mov_reg(1, R_GS, S0);
            break;
        case OP_FXSAVE:
        case OP_FXRSTOR: {
            if (tr_is_fp_trap()) {
                if (!in->sub) {
                    svc(SVC_NM);
                    break;
                }
                ldst(1, 8, S0, (Addr){.base = CTX, .imm = __builtin_offsetof(EngineCtx, cr4)});
                tbz(1, S0, 18, 2);
                svc(SVC_UD);
                ldst(1, 8, S0, (Addr){.base = CTX, .imm = __builtin_offsetof(EngineCtx, cr0)});
                tbz(0, S0, 3, 2);
                svc(SVC_NM);
            } else if (in->sub) {
                ldst(1, 8, S0, (Addr){.base = CTX, .imm = __builtin_offsetof(EngineCtx, cr4)});
                tbz(1, S0, 18, 2);
                svc(SVC_UD);
            }
            // Probe both ends, so the monitor's access cannot fault for the guest's reasons.
            int r = addr_reg(in);
            if (r != S0)
                mov_reg(1, S0, r);
            movimm(S2, (u64)(in->sz == 8) | ((u64)in->sub << 1));
            ubfx(1, S1, S0, 0, in->sub ? 6 : 4);
            cbz(0, 1, S1, 2);
            svc(SVC_GP0);
            Addr a = {.base = S0};
            ldst(1, 8, XZR, a);
            a.imm = 504;
            ldst(1, 8, XZR, a);
            if (in->sub) {
                a.imm = 568;
                ldst(1, 8, XZR, a);
                u32 *no_ymm_r = tr_cc;
                tbz(0, 0, 2, 0); // skip probing offset 824 if EAX[2] == 0
                a.imm = 824;
                ldst(1, 8, XZR, a);
                *no_ymm_r |= ((u32)(tr_cc - no_ymm_r) & 0x3fff) << 5;
            }
            if (in->op == OP_FXSAVE) {
                if (in->sub) {
                    a.imm = 0;
                    ldst(1, 8, S1, a);
                    ldst(0, 8, S1, a);
                    a.imm = 504;
                    ldst(1, 8, S1, a);
                    ldst(0, 8, S1, a);
                    a.imm = 568;
                    ldst(1, 8, S1, a);
                    ldst(0, 8, S1, a);
                    u32 *no_ymm_w = tr_cc;
                    tbz(0, 0, 2, 0); // skip probing offset 824 if EAX[2] == 0
                    a.imm = 824;
                    ldst(1, 8, S1, a);
                    ldst(0, 8, S1, a);
                    *no_ymm_w |= ((u32)(tr_cc - no_ymm_w) & 0x3fff) << 5;
                } else {
                    // fxsave writes its image from here (see emit_fx_inline), where monitor's own write
                    // went to TCG on a PI_PT frame. sttr tells handle_data_abort whose write probe this is.
                    a.imm = 0;
                    ldst(1, 8, S1, a);
                    E(0xF8000800u | (u32)S0 << 5 | (u32)S1);
                    a.imm = 504;
                    ldst(1, 8, S1, a);
                    add_imm(1, 0, 0, AD, S0, 504);
                    E(0xF8000800u | (u32)AD << 5 | (u32)S1);
                }
            }
            u32 *fast = in->sub ? NULL : emit_fx_inline(in->op == OP_FXSAVE, in->sz == 8);
            svc(in->op == OP_FXSAVE ? SVC_FXSAVE : SVC_FXRSTOR);
            if (fast)
                *fast |= (u32)(tr_cc - fast) & 0x3ffffffu;
            break;
        }
        default:
            emit_stop(in->rip, "no monitor path for this instruction");
    }
}

// Read-only profiler helper: fetch original x86 bytes of a block even after the guest process
// has exited and Windows has torn down its CR3 page tables (uses read_copies or HostBlock.frame[]).
size_t tr_profile_read_block_x86(uint32_t tbl_idx, bool priv_part, bool is_t2,
                                 uint64_t rip, uint8_t *dst, size_t max_len) {
    if (!dst || max_len == 0 || !hblocks)
        return 0;
    u32 hidx = ~0u;
    if (is_t2) {
        int part = priv_part ? 1 : 0;
        if (!t2_meta[part] || tbl_idx >= T2_BLOCKS_MAX)
            return 0;
        hidx = t2_meta[part][tbl_idx].t1_idx;
    } else {
        hidx = (priv_part ? (u32)BLOCKS_MAX : 0u) + tbl_idx;
    }
    if (hidx >= (u32)(BLOCKS_MAX + BLOCKS_MAX_PRIV))
        return 0;
    const HostBlock *hb = &hblocks[hidx];
    if (hb->read_bytes > 0 && read_copies && hb->rip <= rip) {
        u64 delta = rip - hb->rip;
        u32 base_off = (u32)(hb->rip & 0xfffu);
        if (delta < hb->read_bytes && base_off >= hb->read_off) {
            u32 rc_delta = (base_off - hb->read_off) + (u32)delta;
            if (rc_delta < hb->read_bytes) {
                size_t avail = (size_t)(hb->read_bytes - rc_delta);
                if (avail > max_len) avail = max_len;
                memcpy(dst, read_copies + hb->read_copy + rc_delta, avail);
                return avail;
            }
        }
    }
    if (hb->frame[0] != ~0ULL && cfg.ram) {
        size_t done = 0;
        u64 host_ram_bytes = cfg.ram_below_4g ? (cfg.ram_size - ((1ULL << 32) - cfg.ram_below_4g)) : cfg.ram_size;
        u64 off0 = rip & 0xfffULL;
        size_t chunk0 = (size_t)(4096ULL - off0);
        if (chunk0 > max_len) chunk0 = max_len;
        u64 gpa0 = hb->frame[0] + off0;
        bool in_hole0 = cfg.ram_below_4g && gpa0 >= cfg.ram_below_4g && gpa0 < (1ULL << 32);
        if (!in_hole0 && gpa0 + chunk0 <= cfg.ram_size) {
            u64 h0 = (cfg.ram_below_4g && gpa0 >= (1ULL << 32)) ? (gpa0 - (1ULL << 32) + cfg.ram_below_4g) : gpa0;
            if (h0 + chunk0 <= host_ram_bytes) {
                memcpy(dst, cfg.ram + h0, chunk0);
                done = chunk0;
            }
        }
        u64 next_fr = hb_next_page_frame(hb);
        if (done < max_len && next_fr != ~0ULL) {
            size_t chunk1 = max_len - done;
            if (chunk1 > 4096U) chunk1 = 4096U;
            u64 gpa1 = next_fr;
            bool in_hole1 = cfg.ram_below_4g && gpa1 >= cfg.ram_below_4g && gpa1 < (1ULL << 32);
            if (!in_hole1 && gpa1 + chunk1 <= cfg.ram_size) {
                u64 h1 = (cfg.ram_below_4g && gpa1 >= (1ULL << 32)) ? (gpa1 - (1ULL << 32) + cfg.ram_below_4g) : gpa1;
                if (h1 + chunk1 <= host_ram_bytes) {
                    memcpy(dst + done, cfg.ram + h1, chunk1);
                    done += chunk1;
                }
            }
        }
        return done;
    }
    return 0;
}

void tr_init(const TrConfig *config) {
    const char *no_dag = getenv("LC_HVDBT_NO_NATIVE_DAG");
    native_dag = !(no_dag && !strcmp(no_dag, "1"));
    const char *no_l1 = getenv("LC_HVDBT_NO_NATIVE_L1");
    native_l1 = !(no_l1 && !strcmp(no_l1, "1"));
    const char *no_peep = getenv("LC_HVDBT_NO_NATIVE_PEEP");
    tr_opt_peep = !(no_peep && !strcmp(no_peep, "1"));
    const char *no_ymm = getenv("LC_HVDBT_NO_YMM_CACHE");
    tr_opt_ymm_cache = !(no_ymm && !strcmp(no_ymm, "1"));
    const char *no_ring = getenv("LC_HVDBT_NO_P0_RING");
    const char *no_par = getenv("LC_HVDBT_NO_PAR_TRANSLATE");
    par_translate_enabled = !(no_par && !strcmp(no_par, "1"));
    const char *no_isa_dot = getenv("LC_HVDBT_NO_ISA_DOT");
    tr_no_isa_dp = (no_isa_dot && !strcmp(no_isa_dot, "1"));
    const char *no_isa_i8mm = getenv("LC_HVDBT_NO_ISA_I8MM");
    const char *no_i8mm = getenv("LC_HVDBT_NO_I8MM");
    tr_no_isa_i8mm = (no_isa_i8mm && !strcmp(no_isa_i8mm, "1")) ||
                     (no_i8mm && !strcmp(no_i8mm, "1"));
    const char *no_cssc = getenv("LC_HVDBT_NO_CSSC");
    tr_no_isa_cssc = (no_cssc && !strcmp(no_cssc, "1"));
    tr_host_dp = tr_host_probe_u32("hw.optional.arm.FEAT_DotProd");
    tr_host_i8mm = tr_host_probe_u32("hw.optional.arm.FEAT_I8MM");
    tr_host_cssc = tr_host_probe_u32("hw.optional.arm.FEAT_CSSC");
    const char *no_x87_res = getenv("LC_HVDBT_NO_X87_RES");
    tr_no_x87_res = (no_x87_res && !strcmp(no_x87_res, "1")) ||
                    (getenv("VAG_X87_RES") && getenv("VAG_X87_RES")[0] == '0');
    const char *no_x87_fold = getenv("LC_HVDBT_NO_X87_FOLD");
    tr_no_x87_fold = (no_x87_fold && !strcmp(no_x87_fold, "1"));
    const char *no_hw_popcnt = getenv("LC_HVDBT_NO_HW_POPCNT");
    tr_opt_hw_popcnt = !(no_hw_popcnt && !strcmp(no_hw_popcnt, "1"));
    const char *no_inline_pic = getenv("LC_HVDBT_NO_INLINE_PIC");
    tr_opt_inline_pic = !(no_inline_pic && !strcmp(no_inline_pic, "1"));
    const char *poly_pic = getenv("LC_HVDBT_POLY_PIC");
    tr_opt_poly_pic = (poly_pic && !strcmp(poly_pic, "1"));
    const char *no_dead_ymm_z = getenv("LC_HVDBT_NO_DEAD_YMM_ZERO");
    tr_opt_dead_ymm_zero = !(no_dead_ymm_z && !strcmp(no_dead_ymm_z, "1"));
    const char *no_sdot_gemm = getenv("LC_HVDBT_NO_SDOT_GEMM");
    tr_opt_sdot_gemm = !(no_sdot_gemm && !strcmp(no_sdot_gemm, "1"));
    const char *no_sha1 = getenv("LC_HVDBT_NO_SHA1_OPT");
    tr_opt_sha1 = !(no_sha1 && !strcmp(no_sha1, "1"));
    const char *no_mxcsr = getenv("LC_HVDBT_NO_MXCSR_OPT");
    tr_opt_mxcsr = !(no_mxcsr && !strcmp(no_mxcsr, "1"));
    const char *no_afp = getenv("LC_HVDBT_NO_AFP");
    tr_no_afp = (no_afp && !strcmp(no_afp, "1"));
    const char *no_pm_shrn = getenv("LC_HVDBT_NO_PMOVMSKB_SHRN");
    tr_opt_pmovmskb_shrn = !(no_pm_shrn && !strcmp(no_pm_shrn, "1"));
    const char *no_cpext = getenv("LC_HVDBT_NO_CONST_PEXT");
    tr_opt_const_pext = !(no_cpext && !strcmp(no_cpext, "1"));
    const char *no_rmif = getenv("LC_HVDBT_NO_RMIF_ADX");
    tr_opt_rmif_adx = !(no_rmif && !strcmp(no_rmif, "1"));
    no_uframe_share = getenv("LC_HVDBT_NO_USER_FRAME_SHARE") != NULL;
    x86_decode_init();
    memset(tr_frame_inval_gen, 0, sizeof tr_frame_inval_gen);
    tr_pt_inval_gen = 0;
    tr_flush_gen = 0;
    cfg = *config;
    shared_hash_used = 0;
    if (cfg.profile_invalidations && (mach_timebase_info(&invalidation_timebase) != KERN_SUCCESS || !invalidation_timebase.denom))
        cfg.profile_invalidations = false;
    stats.invalidation_profile_enabled = cfg.profile_invalidations;
    cc_base = (u32 *)(cfg.priv + OFF_CC);
    tr_cc = cc_base;
    cc_cursor[0] = cc_base;
    cc_cursor[1] = cc_base + CC_PART2_WORD;
    block_table = (BlockEntry *)(cfg.priv + OFF_BLOCKS);
    pc_map = (PcMap *)(cfg.priv + OFF_PCMAP);
    t2_block_table = (BlockEntry *)(cfg.priv + OFF_BLOCKS_T2);
    t2_pc_map = (PcMap *)(cfg.priv + OFF_PCMAP_T2);
    t2_trap_meta = (T2TrapMeta *)(cfg.priv + OFF_META_T2);
    ctx_ptr = (EngineCtx *)(cfg.priv + OFF_CTX);
    pic_table = cfg.priv ? (u64 *)(cfg.priv + OFF_PIC_TABLE) : NULL;
    pic_reset_all();
    pic_init_epochs();
    tr_code_page_clear_all();
    tr_ic_site_clear_all();
    __atomic_store_n(&t2_extra_watch_cnt, 0U, __ATOMIC_RELEASE);
    tr_refresh_isa_features();
    compile_inputs_init();
    tr_precise_flags = cfg.precise_flags;
    tr_has_tzcnt = cfg.has_tzcnt_lzcnt;
    tr_hybrid = cfg.hybrid;
    tr_recip_tables = cfg.recip_tables;
    x87_set_emitter_mode(cfg.x87_mode);
    tr_x87_stubs_mask = (tr_x87_mode >= X87_MODE_BALANCED) ? 0x7FFFFFu : 0u;
    const char *x87_stubs_env = getenv("ENGINE_X87_STUBS");
    if (x87_stubs_env && x87_stubs_env[0])
        tr_x87_stubs_mask = (x87_stubs_env[0] != '0') ? 0x7FFFFFu : 0u;
    const char *x87_mask_env = getenv("VAG_X87_STUBS_MASK");
    if (x87_mask_env && x87_mask_env[0])
        tr_x87_stubs_mask = (u32)strtoul(x87_mask_env, NULL, 0);
    tr_x87_turbo = (tr_x87_mode >= X87_MODE_BALANCED);
    const char *x87_turbo_env = getenv("VAG_X87_TURBO");
    if (x87_turbo_env && x87_turbo_env[0])
        tr_x87_turbo = x87_turbo_env[0] != '0';
    tr_no_bulk_rep = cfg.no_bulk_rep;
    tr_profile_shift_helpers = cfg.profile_shift_helpers;
    tr_inline_shr8 = cfg.inline_shr8;
    tr_page_rep = cfg.page_rep;
    stats.inline_shr8_enabled = cfg.inline_shr8;
    stats.page_rep_enabled = cfg.page_rep;
    stats.retain_shared_dead_enabled = cfg.retain_shared_dead;
    stats.shared_dead_retained_hints = stats.shared_dead_cleared_hints = 0;
    cc_limit = cfg.code_cache_bytes ? cfg.code_cache_bytes : CC_SIZE;
    p0_ring_enabled = !(no_ring && !strcmp(no_ring, "1")) && cc_limit >= CC_SIZE;
    p0_cur_slot = 0;
    p0_gen_seq = 1;
    p0_ring_need_evict = false;
    p0_ring_evictions = 0;
    for (u32 s = 0; s < P0_SLOTS; s++) {
        p0_cc_cursor[s] = cc_base + engine_p0_slot_word_base(s);
        p0_block_count[s] = 0;
        p0_pcmap_used[s] = s * P0_PCMAP_PER_SLOT;
        p0_slot_gen[s] = s == 0 ? 1ULL : 0ULL;
        ctx_ptr->p0_slot_gen[s] = p0_slot_gen[s];
        ctx_ptr->p0_slot_block_count[s] = 0;
    }
    ctx_ptr->p0_ring_active = p0_ring_enabled ? 1U : 0U;
    cc_t2_cursor[0] = cc_base + CC_T2_WORD0;
    cc_t2_cursor[1] = cc_base + CC_T2_WORD1;
    t2_block_cnt[0] = t2_block_cnt[1] = 0;
    t2_pcmap_used[0] = 0;
    t2_pcmap_used[1] = T2_PCMAP_ENTRIES;
    t2_epoch[0] = t2_epoch[1] = 1;
    ctx_ptr->t2_block_count[0] = ctx_ptr->t2_block_count[1] = 0;
    free(t2_meta[0]);
    free(t2_meta[1]);
    t2_meta[0] = calloc(T2_BLOCKS_MAX, sizeof(T2BlockMeta));
    t2_meta[1] = calloc(T2_BLOCKS_MAX, sizeof(T2BlockMeta));
    tr_stub_lookup = cfg.stub_lookup;
    tr_stub_ret_miss = cfg.stub_ret_miss;
    tr_stub_pushf = cfg.stub_pushf;
    tr_stub_sahf = cfg.stub_sahf;
    // Always populate stub VA table so parallel stub relocation works with or without persistent AOT cache.
    aot_stubs.va[AOT_STUB_X87_FSIN] = PRIV_VA + OFF_STUBS + STUB_OFF_X87_FSIN;
    aot_stubs.va[AOT_STUB_X87_FCOS] = PRIV_VA + OFF_STUBS + STUB_OFF_X87_FCOS;
    aot_stubs.va[AOT_STUB_X87_FSINCOS] = PRIV_VA + OFF_STUBS + STUB_OFF_X87_FSINCOS;
    aot_stubs.va[AOT_STUB_X87_FPTAN] = PRIV_VA + OFF_STUBS + STUB_OFF_X87_FPTAN;
    aot_stubs.va[AOT_STUB_X87_FPATAN] = PRIV_VA + OFF_STUBS + STUB_OFF_X87_FPATAN;
    aot_stubs.va[AOT_STUB_X87_F2XM1] = PRIV_VA + OFF_STUBS + STUB_OFF_X87_F2XM1;
    aot_stubs.va[AOT_STUB_X87_FYL2X] = PRIV_VA + OFF_STUBS + STUB_OFF_X87_FYL2X;
    aot_stubs.va[AOT_STUB_X87_FYL2XP1] = PRIV_VA + OFF_STUBS + STUB_OFF_X87_FYL2XP1;
    aot_stubs.va[AOT_STUB_X87_FSCALE] = PRIV_VA + OFF_STUBS + STUB_OFF_X87_FSCALE;
    aot_stubs.va[AOT_STUB_LOOKUP] = tr_stub_lookup;
    aot_stubs.va[AOT_STUB_RET_MISS] = tr_stub_ret_miss;
    aot_stubs.va[AOT_STUB_PUSHF] = tr_stub_pushf;
    aot_stubs.va[AOT_STUB_SAHF] = tr_stub_sahf;
    aot_stubs.va[AOT_STUB_LOOKUP_L1] = PRIV_VA + OFF_STUBS + STUB_OFF_LOOKUP_L1;
    aot_stubs.va[AOT_STUB_LOOKUP_L1_FAST] = PRIV_VA + OFF_STUBS + STUB_OFF_LOOKUP_L1_FAST;
    aot_stubs.va[AOT_STUB_RET_MISS_L1] = PRIV_VA + OFF_STUBS + STUB_OFF_RET_MISS_L1;
    aot_stubs.va[AOT_STUB_REP_MOVS] = PRIV_VA + OFF_STUBS + STUB_OFF_REP_MOVS;
    aot_stubs.va[AOT_STUB_REP_STOS] = PRIV_VA + OFF_STUBS + STUB_OFF_REP_STOS;
    aot_stubs.va[AOT_STUB_REP_PAGE_MOVS] = PRIV_VA + OFF_STUBS + STUB_OFF_REP_PAGE_MOVS;
    aot_stubs.va[AOT_STUB_REP_PAGE_STOS] = PRIV_VA + OFF_STUBS + STUB_OFF_REP_PAGE_STOS;
    stats.par_enabled = par_translate_enabled ? 1ULL : 0ULL;
    hblocks = calloc(BLOCKS_MAX + BLOCKS_MAX_PRIV, sizeof(HostBlock));
    free(shared_hash_views);
    shared_hash_views = NULL;
    stats.invalidation_membership_enabled = cfg.invalidation_membership;
    stats.invalidation_membership_reliable = 0;
    stats.invalidation_membership_bytes = 0;
    if (cfg.invalidation_membership) {
        shared_hash_views = calloc(BLOCKS_MAX, sizeof(*shared_hash_views));
        stats.invalidation_membership_reliable = shared_hash_views != NULL;
        stats.invalidation_membership_bytes = shared_hash_views ? BLOCKS_MAX * sizeof(*shared_hash_views) : 0;
        if (!shared_hash_views)
            stats.invalidation_membership_tracking_failures++;
    }
    block_map = calloc(MAP_SIZE, sizeof(MapEntry));
    frame_head = calloc(cfg.ram_size >> 12, sizeof(u32));
    free(frame_first_cr3);
    frame_first_cr3 = cfg.share_user_pfn && !no_uframe_share
                          ? calloc(cfg.ram_size >> 12, sizeof(u32)) : NULL;
    free(uframe_priv_rips);
    uframe_priv_rips = calloc(UFRAME_PRIV_CAP, sizeof(u64));
    dead_slots = calloc(DEAD_SLOTS, sizeof(u32));
    read_copies = mmap(NULL, READ_COPY_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    page_head = calloc(PAGE_HEADS, sizeof(u32));
    aot_priority_init_from_env();
    t2_init(&cfg, ctx_ptr, cc_base);
    tr_profile_init_mem(cfg.priv, cfg.ram, cfg.ram_size, cfg.ram_below_4g, ctx_ptr, NULL);
    dse_compat_init(cfg.priv, cfg.ram, cfg.ram_size, cfg.ram_below_4g, ctx_ptr, tr_dse_on_mode_change, NULL);
    vm3d_hwvsync_init(tr_dse_on_mode_change, NULL);
    tr_aot_vm3d_vsync_fix = dse_vm3d_vsync_fix_enabled();
    tr_aot_vm3d_hwvsync = vm3d_hwvsync_enabled();

    // Optional persistent AOT code cache (default OFF unless LC_HVDBT_AOT_CACHE=<path>).
    if (aot_cache) {
        aot_close(aot_cache, true);
        aot_cache = NULL;
        tr_aot_active = false;
    }
    const char *aot_path = getenv("LC_HVDBT_AOT_CACHE");
    if (aot_path && aot_path[0]) {
        const char *max_bytes_s = getenv("LC_HVDBT_AOT_MAX_BYTES");
        const char *max_mb_s = getenv("LC_HVDBT_AOT_MAX_MB");
        const char *stamp_s = getenv("LC_HVDBT_AOT_BUILD_STAMP");
        const char *no_eager = getenv("LC_HVDBT_AOT_NO_EAGER_LINK");
        u64 max_bytes = AOT_DEFAULT_MAX_BYTES;
        if (max_bytes_s && max_bytes_s[0]) {
            unsigned long long b = strtoull(max_bytes_s, NULL, 0);
            if (b >= 4096ULL && b <= (4096ULL << 20))
                max_bytes = (u64)b;
        } else if (max_mb_s && max_mb_s[0]) {
            long mb = atol(max_mb_s);
            if (mb >= 1 && mb <= 4096)
                max_bytes = (u64)mb << 20;
        }
        u64 stamp = (stamp_s && stamp_s[0]) ? strtoull(stamp_s, NULL, 0) : 0ULL;
        aot_eager_link = !(no_eager && !strcmp(no_eager, "1"));
        // Unlike the guest AVX state, these choices are fixed after init.
        // Hash them separately from the caller-provided build stamp so a
        // change to the stamp cannot cancel a change in emitter options.
        u64 modes = t2_process_modes();
        if (!tr_opt_ymm_cache) modes |= AOT_PROCESS_NO_YMM_CACHE;
        int x87m = x87_emitter_mode();
        if (x87m == 1) modes |= AOT_PROCESS_X87_BALANCED;
        else if (x87m >= 2) modes |= AOT_PROCESS_X87_FAST;
        if (tr_recip_tables) modes |= AOT_PROCESS_RECIP_TABLES;
        if (tr_x87_turbo) modes |= AOT_PROCESS_X87_TURBO;
        modes |= (u64)(x87_fold_mask() & 7u) << AOT_PROCESS_X87_FOLD_SHIFT;
        modes |= (u64)tr_x87_stubs_mask << AOT_PROCESS_X87_STUBS_SHIFT;
        if (tr_no_x87_res) modes |= AOT_PROCESS_NO_X87_RES;
        if (tr_no_x87_fold) modes |= AOT_PROCESS_NO_X87_FOLD;
        if (tr_aot_vm3d_vsync_fix) modes |= TR_AOT_PROCESS_VM3D_VSYNC_FIX;
        if (tr_aot_vm3d_hwvsync) modes |= TR_AOT_PROCESS_VM3D_HWVSYNC;
        aot_abi_hash = aot_compute_abi_hash(stamp, modes);
        aot_stubs.va[AOT_STUB_LOOKUP] = tr_stub_lookup;
        aot_stubs.va[AOT_STUB_RET_MISS] = tr_stub_ret_miss;
        aot_stubs.va[AOT_STUB_PUSHF] = tr_stub_pushf;
        aot_stubs.va[AOT_STUB_SAHF] = tr_stub_sahf;
        aot_stubs.va[AOT_STUB_LOOKUP_L1] = PRIV_VA + OFF_STUBS + STUB_OFF_LOOKUP_L1;
        aot_stubs.va[AOT_STUB_LOOKUP_L1_FAST] = PRIV_VA + OFF_STUBS + STUB_OFF_LOOKUP_L1_FAST;
        aot_stubs.va[AOT_STUB_RET_MISS_L1] = PRIV_VA + OFF_STUBS + STUB_OFF_RET_MISS_L1;
        aot_stubs.va[AOT_STUB_REP_MOVS] = PRIV_VA + OFF_STUBS + STUB_OFF_REP_MOVS;
        aot_stubs.va[AOT_STUB_REP_STOS] = PRIV_VA + OFF_STUBS + STUB_OFF_REP_STOS;
        aot_stubs.va[AOT_STUB_REP_PAGE_MOVS] = PRIV_VA + OFF_STUBS + STUB_OFF_REP_PAGE_MOVS;
        aot_stubs.va[AOT_STUB_REP_PAGE_STOS] = PRIV_VA + OFF_STUBS + STUB_OFF_REP_PAGE_STOS;
        aot_cache = aot_open(aot_path, aot_abi_hash, max_bytes);
        tr_aot_active = (aot_cache != NULL);
        if (tr_aot_active && !aot_atexit_registered) {
            atexit(tr_aot_atexit_flush);
            aot_atexit_registered = true;
        }
    }
}

static bool t2_verify_slices(const HostBlock *hb, const T2PageSlice *snaps, int snap_cnt,
                             const u8 *const *snap_bytes, bool *out_need_watch) {
    if (snap_cnt <= 0 || snap_cnt > (int)T2_MAX_PAGES || !snaps || !snap_bytes)
        return false;
    if (snaps[0].frame_gpa != hb->frame[0] || snaps[0].frame_gpa >= cfg.ram_size)
        return false;
    for (int i = 0; i < snap_cnt; i++) {
        out_need_watch[i] = false;
        u64 fr = snaps[i].frame_gpa;
        u16 off = snaps[i].snap_off;
        u16 len = snaps[i].snap_len;
        if ((fr & 0xfffULL) || fr >= cfg.ram_size || cfg.ram_size - fr < 4096U ||
            len == 0 || (u32)off + len > 4096U || !snap_bytes[i])
            return false;
        bool in_hb = false;
        for (int f = 0; f < HB_MAX_FRAMES; f++) {
            // A physical alias is not covered by the original VA's INVLPG chain.
            u64 page = f ? hb->extra_page[f - 1] : (hb->rip & ~0xfffULL);
            if (hb->frame[f] == fr && page == snaps[i].page_va) { in_hb = true; break; }
        }
        if (!in_hb) {
            // Dynamic extra page (e.g. cross-page monomorphic IC callee): MUST be write-protected PI_CODE & !PI_HOT_SMC.
            if (!cfg.priv ||
                (__atomic_load_n(&cfg.priv[OFF_PAGEINFO + (fr >> 12)], __ATOMIC_ACQUIRE) &
                 (PI_CODE | PI_HOT_SMC)) != PI_CODE)
                return false;
            out_need_watch[i] = true;
        } else if (i > 0 && cfg.priv) {
            if ((__atomic_load_n(&cfg.priv[OFF_PAGEINFO + (fr >> 12)], __ATOMIC_ACQUIRE) & PI_HOT_SMC) != 0)
                return false;
        }
        if (memcmp(ram_at(fr + off), snap_bytes[i], len) != 0)
            return false;
    }
    return true;
}

// Under t2_pub_lock, reserve the complete watch set before publishing
// the branch. Invalidators clear the code-page cache before checking the
// watch count. Revalidate the mapping after making the reservation visible.
static bool t2_reserve_watches_locked(const HostBlock *hb, u32 idx, const T2PageSlice *snaps,
                                      int snap_cnt, const u8 *const *bytes, const bool *need_watch,
                                      u32 *old_count) {
    u32 count = __atomic_load_n(&t2_extra_watch_cnt, __ATOMIC_RELAXED);
    *old_count = count;
    for (int i = 0; i < snap_cnt; ++i) {
        if (!need_watch[i])
            continue;
        // IC candidates are rekeyed to a private view. Never guess a
        // domain block's originating view when checking a dynamic target.
        if (hb->view >= MAX_VIEWS || count >= T2_EXTRA_WATCH_MAX)
            return false;
        t2_extra_watch[count++] = (T2ExtraWatch){ snaps[i].frame_gpa, snaps[i].page_va, idx, hb->view };
    }
    if (count == *old_count)
        return true;
    __atomic_store_n(&t2_extra_watch_cnt, count, __ATOMIC_RELEASE);
    // Pair with the invalidators' store/load fences. Either the new watch
    // is visible to the invalidator or the recheck sees the invalidation.
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    for (int i = 0; i < snap_cnt; ++i) {
        if (!need_watch[i])
            continue;
        const T2PageSlice *s = &snaps[i];
        u64 current;
        if (!tr_t2_lookup_code_frame((u16)hb->view, hb->cpl, hb->compat, s->page_va, &current) ||
            current != s->frame_gpa)
            goto reject;
        // A write beyond the original block's read range must reach HC_SMC.
        // Leave this upper bound conservative even on a failed publication.
        __atomic_store_n(&cfg.priv[OFF_SMC_MAX + (current >> 12)], 255U, __ATOMIC_RELEASE);
        if (memcmp(ram_at(current + s->snap_off), bytes[i], s->snap_len) != 0)
            goto reject;
    }
    return true;
reject:
    __atomic_store_n(&t2_extra_watch_cnt, *old_count, __ATOMIC_RELEASE);
    return false;
}

bool tr_t2_publish_mp(u32 t1_idx, u32 part, u32 p0_slot, u64 start_epoch, u64 head_rip, u64 pcm_base_rip,
                      u32 key, u8 cpl, bool compat, u32 patch_word,
                      const T2PageSlice *snaps, int snap_cnt, const u8 *const *snap_bytes,
                      const u32 *code, u32 code_words, const PcMap *pcm, u32 pcm_count,
                      const T2TrapMeta *trap_meta, const u32 *bail_sites, u32 bail_cnt,
                      const T2StubReloc *stub_relocs, u32 stub_reloc_cnt) {
    if (part > 1 || (part == 0 && p0_ring_enabled && p0_slot >= P0_SLOTS) || !code_words || !pcm_count || !t2_meta[part])
        return false;
    pthread_mutex_lock(&t2_pub_lock);
    bool ok = false;
    if (t2_current_epoch(part, p0_slot) != start_epoch)
        goto out;
    if (t1_idx >= BLOCKS_MAX + BLOCKS_MAX_PRIV)
        goto out;
    HostBlock *hb = &hblocks[t1_idx];
    if (hb->dead || hb->t2_entry_word != 0 || hb->t2_patch_word != patch_word)
        goto out;
    bool need_watch[T2_MAX_PAGES];
    if (!t2_verify_slices(hb, snaps, snap_cnt, snap_bytes, need_watch))
        goto out;
    u32 t2_word_base = part ? CC_T2_WORD1 : CC_T2_WORD0;
    u32 *t2_end = cc_base + t2_word_base + CC_T2_WORDS;
    u32 *t2_start = cc_t2_cursor[part];
    u32 pcm_base = part ? T2_PCMAP_ENTRIES : 0;
    if (t2_start + code_words > t2_end ||
        t2_block_cnt[part] >= T2_BLOCKS_MAX ||
        t2_pcmap_used[part] + pcm_count > pcm_base + T2_PCMAP_ENTRIES)
        goto out;
    u32 *t1_patch = cc_base + patch_word;
    i64 dist = t2_start - t1_patch;
    if (dist < -(1 << 25) || dist >= (1 << 25))
        goto out;
    // All head deopts must bypass the OSR branch, including those reloaded from AOT.
    if (bail_cnt > T2_MAX_BAIL)
        goto out;
    u32 *t1_body = t1_patch + 1;
    for (u32 k = 0; k < bail_cnt; k++) {
        if (!bail_sites || bail_sites[k] >= code_words)
            goto out;
        i64 bdist = t1_body - (t2_start + bail_sites[k]);
        if (bdist < -(1 << 25) || bdist >= (1 << 25))
            goto out;
    }
    u64 t2_base_va = tr_cc_va(t2_start);
    for (u32 k = 0; k < stub_reloc_cnt; k++) {
        if (!stub_relocs || stub_relocs[k].word_off >= code_words || stub_relocs[k].stub_id >= AOT_STUB_COUNT)
            goto out;
        u64 pc_va = t2_base_va + (u64)stub_relocs[k].word_off * 4ULL;
        u64 sva = aot_resolve_stub_va(&aot_stubs, (AotStubId)stub_relocs[k].stub_id, (int)part, pc_va);
        i64 sd = (i64)(sva - pc_va) / 4;
        if (sd < -(1LL << 25) || sd >= (1LL << 25))
            goto out;
    }

    u32 old_watch_count;
    if (!t2_reserve_watches_locked(hb, t1_idx, snaps, snap_cnt, snap_bytes, need_watch, &old_watch_count))
        goto out;
    memcpy(t2_start, code, (size_t)code_words * 4);
    for (u32 k = 0; k < bail_cnt; k++) {
        u32 *site = t2_start + bail_sites[k];
        i64 bdist = t1_body - site;
        *site = 0x14000000u | ((u32)bdist & 0x3ffffffu);
    }
    for (u32 k = 0; k < stub_reloc_cnt; k++) {
        u32 w = stub_relocs[k].word_off;
        u64 pc_va = t2_base_va + (u64)w * 4ULL;
        u64 sva = aot_resolve_stub_va(&aot_stubs, (AotStubId)stub_relocs[k].stub_id, (int)part, pc_va);
        i64 sd = (i64)(sva - pc_va) / 4;
        t2_start[w] = (stub_relocs[k].is_bl ? 0x94000000u : 0x14000000u) | ((u32)sd & 0x3ffffffu);
    }
    u32 map0 = t2_pcmap_used[part];
    memcpy(&t2_pc_map[map0], pcm, (size_t)pcm_count * sizeof(PcMap));
    t2_pcmap_used[part] = map0 + pcm_count;

    u32 bi = t2_block_cnt[part];
    BlockEntry *be = &t2_block_table[part * T2_BLOCKS_MAX + bi];
    be->rip = pcm_base_rip ? pcm_base_rip : head_rip;
    be->key = key;
    be->arm_off = (u32)(t2_start - cc_base);
    be->arm_words = code_words;
    be->map_off = map0;
    be->map_count = pcm_count;
    be->pad = p0_slot;
    if (t2_trap_meta) {
        if (trap_meta)
            t2_trap_meta[part * T2_BLOCKS_MAX + bi] = *trap_meta;
        else
            memset(&t2_trap_meta[part * T2_BLOCKS_MAX + bi], 0, sizeof(T2TrapMeta));
    }

    T2BlockMeta *m = &t2_meta[part][bi];
    m->rip = head_rip;
    m->view = key;
    m->entry_word = be->arm_off;
    m->arm_words = code_words;
    m->t1_idx = t1_idx;
    m->cpl = cpl;
    m->p0_slot = (u8)p0_slot;
    m->compat = compat;
    m->dead = false;

    t2_block_cnt[part] = bi + 1U;
    cc_t2_cursor[part] = t2_start + code_words;
    __atomic_store_n(&ctx_ptr->t2_block_count[part], (u64)(bi + 1U), __ATOMIC_RELEASE);
    sys_icache_invalidate(t2_start, (size_t)code_words * 4);
    code_published();

    u32 expected = WORD_NOP;
    u32 branch = 0x14000000u | ((u32)dist & 0x3ffffffu);
    if (__atomic_compare_exchange_n(t1_patch, &expected, branch, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        sys_icache_invalidate(t1_patch, 4);
        hb->t2_entry_word = be->arm_off;
        hb->t2_meta_idx = bi + 1U;
        ok = true;
    } else {
        __atomic_store_n(&t2_extra_watch_cnt, old_watch_count, __ATOMIC_RELEASE);
        // Entry was killed concurrently; poison T2 entry so it stays dead.
        *t2_start = WORD_DEAD;
        sys_icache_invalidate(t2_start, 4);
        m->dead = true;
    }
out:
    pthread_mutex_unlock(&t2_pub_lock);
    return ok;
}

bool tr_t2_publish_ex(u32 t1_idx, u32 part, u32 p0_slot, u64 start_epoch, u64 head_rip, u64 pcm_base_rip,
                      u32 key, u8 cpl, bool compat, u32 patch_word, u64 frame0, u64 frame1, bool frame1_prev,
                      u16 snap_off, u16 snap_len, const u8 *snap_bytes,
                      u64 cal_va, u16 cal_len, const u8 *cal_bytes,
                      const u32 *code, u32 code_words, const PcMap *pcm, u32 pcm_count,
                      const T2TrapMeta *trap_meta, const u32 *bail_sites, u32 bail_cnt) {
    T2PageSlice snaps[T2_MAX_PAGES];
    const u8 *ptrs[T2_MAX_PAGES];
    int scnt = 0;
    u64 page = head_rip & ~0xfffULL;
    u32 avail0 = 4096U - (u32)snap_off;
    u32 len0 = (u32)snap_len <= avail0 ? (u32)snap_len : avail0;
    u32 len1 = (u32)snap_len - len0;
    snaps[scnt] = (T2PageSlice){ page, frame0, snap_off, (u16)len0 };
    ptrs[scnt++] = snap_bytes;
    if (len1 > 0 && scnt < (int)T2_MAX_PAGES) {
        snaps[scnt] = (T2PageSlice){ page + 4096ULL, frame1, 0, (u16)len1 };
        ptrs[scnt++] = snap_bytes + len0;
    }
    if (cal_len > 0 && cal_bytes && scnt < (int)T2_MAX_PAGES) {
        u64 cpg = cal_va & ~0xfffULL;
        u64 cfr = (cpg == page) ? frame0 : (frame1_prev ? frame1 : ~0ULL);
        snaps[scnt] = (T2PageSlice){ cpg, cfr, (u16)(cal_va & 0xfffULL), cal_len };
        ptrs[scnt++] = cal_bytes;
    }
    return tr_t2_publish_mp(t1_idx, part, p0_slot, start_epoch, head_rip, pcm_base_rip,
                            key, cpl, compat, patch_word, snaps, scnt, ptrs,
                            code, code_words, pcm, pcm_count, trap_meta, bail_sites, bail_cnt, NULL, 0);
}

bool tr_t2_publish(u32 t1_idx, u32 part, u32 p0_slot, u64 start_epoch, u64 head_rip,
                   u32 key, u8 cpl, bool compat, u32 patch_word, u64 frame0,
                   u16 snap_off, u16 snap_len, const u8 *snap_bytes,
                   const u32 *code, u32 code_words, const PcMap *pcm, u32 pcm_count,
                   const T2TrapMeta *trap_meta, const u32 *bail_sites, u32 bail_cnt) {
    T2PageSlice s = { head_rip & ~0xfffULL, frame0, snap_off, snap_len };
    const u8 *p = snap_bytes;
    return tr_t2_publish_mp(t1_idx, part, p0_slot, start_epoch, head_rip, head_rip,
                            key, cpl, compat, patch_word, &s, 1, &p,
                            code, code_words, pcm, pcm_count, trap_meta, bail_sites, bail_cnt, NULL, 0);
}

static TrResult translate(int view, uint64_t cr3, int cpl, bool compat, uint64_t rip, bool single) {
    // In single-vCPU / standalone C tests, also exercise the exact parallel prepare/reloc/commit/post pipeline
    // unless disabled (LC_HVDBT_NO_PAR_TRANSLATE=1) or single-stepping / profiling compile inputs.
    if (par_translate_enabled && !single && !cfg.profile_compile_inputs && ctx_ptr->vcpu_count <= 1) {
        TrResult r;
        bool flushed = false;
        for (int attempt = 0; attempt < 3; attempt++) {
            if (tr_translate_fast(view, cr3, cpl, compat, rip, false, &r)) {
                r.flushed = r.flushed || flushed;
                return r;
            }
            tr_translate_prepare();
            int st = tr_translate_commit(&r);
            flushed = flushed || r.flushed;
            if (st > 0) {
                r.flushed = flushed;
                tr_translate_post();
                return r;
            }
            if (st < 0) {
                flush_everything();
                flushed = true;
            }
        }
    }
    tr_compat = compat; // the asking vCPU's: ctx_ptr is the first vCPU's, whatever it is running
    __atomic_store_n(&tr_fpcr_merges_scalar, !tr_no_afp && ctx_ptr->fpcr_merges_scalar != 0, __ATOMIC_RELAXED);
    tr_refresh_isa_features();
    if (view > view_high)
        view_high = view;
    int key = block_key(view, cr3, cpl, rip, true);
    tr_dse_sync_pending_inval_locked();
    if (!single && __builtin_expect(dse_compat_needs_slow_path(cpl, rip) || vm3d_hwvsync_needs_slow_path(cpl, rip), 0)) {
        TrResult r = do_translate(key, view, cr3, cpl, rip, false);
        if (!r.key)
            r.key = key;
        return r;
    }

    if (!single) {
        u32 hit = map_find(key, rip);
        if (hit) {
            if (key_counts_shared(key, cpl))
                stats.shared_found++;
            TrResult r = {0};
            r.arm = tr_cc_va(cc_base + hblocks[hit - 1].entry_word);
            r.frames[0] = hblocks[hit - 1].frame[0];
            result_second_frame(&r, &hblocks[hit - 1]);
            r.key = key;
            tr_code_page_note(view, cpl, compat, rip, hblocks[hit - 1].frame[0]);
            return r;
        }
    }
    TrResult r = do_translate(key, view, cr3, cpl, rip, single);
    if (key_counts_shared(r.key, cpl) && !r.unprotected && !r.needs_flush)
        stats.shared_blocks++;
    if (!r.key)
        r.key = key;
    return r;
}

static bool shared_hash_insert(u32 key, u64 rip, u64 arm);
static TrResult translate_shared(int view, u64 cr3, int cpl, bool compat, u64 rip, bool single) {
    TrResult r = translate(view, cr3, cpl, compat, rip, single);
    if (!single && r.arm && (r.key & KEY_DOMAIN) && rip > 1 && r.frames[1] == ~0ULL &&
        r.frames[0] < cfg.ram_size && !frame_allows_hot_smc(r.frames[0], cpl, compat))
        shared_hash_insert((u32)r.key, rip, r.arm);
    return r;
}

TrResult tr_translate(int view, uint64_t cr3, int cpl, bool compat, uint64_t rip, bool single) {
    return translate_shared(view, cr3, cpl, compat, rip, single);
}

TrResult tr_translate_native(int view, uint64_t cr3, int cpl, bool compat, uint64_t rip, bool single) {
    return translate_shared(view, cr3, cpl, compat, rip, single);
}

// The block holding a code cache word. Blocks only grow upward within each slot/part, so each slice is sorted.
static HostBlock *block_at(u32 word) {
    if (word >= CC_PART2_WORD) {
        u32 first = BLOCK_BASE(1), lo = first, hi = first + hblock_count[1];
        while (lo < hi) {
            u32 mid = (lo + hi) / 2;
            if (hblocks[mid].entry_word <= word)
                lo = mid + 1;
            else
                hi = mid;
        }
        return lo != first ? &hblocks[lo - 1] : 0;
    }
    if (p0_ring_enabled) {
        int slot = engine_p0_slot_of_word(word);
        if (slot < 0)
            return 0;
        u32 first = (u32)slot * P0_BLOCKS_PER_SLOT;
        u32 lo = first, hi = first + p0_block_count[slot];
        while (lo < hi) {
            u32 mid = (lo + hi) / 2;
            if (hblocks[mid].entry_word <= word)
                lo = mid + 1;
            else
                hi = mid;
        }
        return lo != first ? &hblocks[lo - 1] : 0;
    }
    u32 lo = 0, hi = hblock_count[0];
    while (lo < hi) {
        u32 mid = (lo + hi) / 2;
        if (hblocks[mid].entry_word <= word)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo != 0 ? &hblocks[lo - 1] : 0;
}

typedef struct {
    u64 rip;
    u32 view;
    u8 cpl;
    u8 p0_slot;
    u8 part;
    bool compat;
    bool valid;
    u32 entry_word;
} BlockInfo;

static BlockInfo block_info_at(u32 word) {
    BlockInfo bi = {0};
    if ((word >= CC_T2_WORD0 && word < CC_T2_WORD0 + CC_T2_WORDS) ||
        (word >= CC_T2_WORD1 && word < CC_T2_WORD1 + CC_T2_WORDS)) {
        u32 part = word >= CC_PART2_WORD ? 1U : 0U;
        u32 cnt = (u32)__atomic_load_n(&ctx_ptr->t2_block_count[part], __ATOMIC_ACQUIRE);
        T2BlockMeta *arr = t2_meta[part];
        if (arr && cnt > 0) {
            u32 lo = 0, hi = cnt;
            while (lo < hi) {
                u32 mid = (lo + hi) / 2;
                if (arr[mid].entry_word <= word)
                    lo = mid + 1;
                else
                    hi = mid;
            }
            if (lo > 0) {
                T2BlockMeta *m = &arr[lo - 1];
                if (word < m->entry_word + m->arm_words) {
                    bi.rip = m->rip;
                    bi.view = m->view;
                    bi.cpl = m->cpl;
                    bi.p0_slot = m->p0_slot;
                    bi.part = (u8)part;
                    bi.compat = m->compat;
                    bi.valid = true;
                    bi.entry_word = m->entry_word;
                    return bi;
                }
            }
        }
    }
    HostBlock *hb = block_at(word);
    if (!hb)
        return bi;
    bi.rip = hb->rip;
    bi.view = hb->view;
    bi.cpl = hb->cpl;
    bi.p0_slot = hb->p0_slot;
    bi.part = word >= CC_PART2_WORD ? 1U : 0U;
    bi.compat = hb->compat;
    bi.valid = true;
    bi.entry_word = hb->entry_word;
    return bi;
}

// A cross-key or cross-generation transfer cannot bind permanently via direct B/BL.
// Give calls AND jumps an inline L1 / view lookup tail instead of trapping on every visit.
void tr_lookup_tail(uint64_t site, uint64_t target) {
    u32 *s = cc_host(site), was = *s;
    bool call = (was & 0xFC000000u) == 0x94000000u;
    bool jump = was == WORD_DEAD || was == (0xD4000001u | SVC_DIRECT << 5) || was == (0xD4000001u | SVC_JCC << 5);
    if (!call && !jump)
        return;
    u32 s_word = (u32)(s - cc_base);
    BlockInfo from = block_info_at(s_word);
    cur_part = s_word >= CC_PART2_WORD; // in reach of its site
    u32 **cursor_p;
    u32 *limit_end;
    if (cur_part == 0 && p0_ring_enabled) {
        u32 slot = from.valid ? from.p0_slot : p0_cur_slot;
        cursor_p = &p0_cc_cursor[slot];
        limit_end = cc_base + engine_p0_slot_word_base(slot) + P0_SLOT_WORDS;
        // Lifetime-safe overflow fallback: if from's own slot tail headroom filled up,
        // spill into p0_cur_slot whenever p0_cur_slot outlives from and is within ±128 MiB of s.
        if (*cursor_p + 32 > limit_end && p0_cur_slot != slot &&
            p0_slot_gen[p0_cur_slot] >= p0_slot_gen[slot]) {
            u32 *alt_lim = cc_base + engine_p0_slot_word_base(p0_cur_slot) + P0_SLOT_WORDS;
            i64 alt_d = (i64)(p0_cc_cursor[p0_cur_slot] - s);
            if (p0_cc_cursor[p0_cur_slot] + 32 <= alt_lim &&
                alt_d >= -(1 << 25) && alt_d < (1 << 25)) {
                cursor_p = &p0_cc_cursor[p0_cur_slot];
                limit_end = alt_lim;
            }
        }
    } else {
        if (t2_enabled()) {
            u32 t2w = cur_part == 1 ? CC_T2_WORD1 : CC_T2_WORD0;
            if (cc_cursor[cur_part] + 64 >= cc_base + t2w &&
                cc_cursor[cur_part] < cc_base + t2w + CC_T2_WORDS) {
                cc_cursor[cur_part] = cc_base + t2w + CC_T2_WORDS;
            }
        }
        cursor_p = &cc_cursor[cur_part];
        u64 lim = cur_part == 1 && cc_limit >= CC_SIZE ? CC_SIZE - (4ULL << 20) : cc_limit;
        limit_end = cc_base + cur_part * CC_PART2_WORD + (u32)(lim / 4ULL);
    }
    i64 d_chk = (i64)(*cursor_p - s);
    if (d_chk < -(1 << 25) || d_chk >= (1 << 25))
        return;
    if (*cursor_p + 32 > limit_end)
        return;
    tr_cc = *cursor_p;
    u32 *tail = tr_cc;
    movimm(S0, target);
    if (from.valid && use_native_l1(from.cpl, from.compat) && target != 0) {
        // Constant-folded inline per-vCPU L1 probe: preserves NZCV and LR on hit.
        u32 slot = (u32)((target ^ (target >> 4)) & (FEX_L1_ENTRIES - 1));
        u32 byte_off = slot << 4;
        add_imm_lsl12(1, 0, 0, AD, CTX, 0x400u + (byte_off >> 12));
        u32 lo = byte_off & 0xfffu;
        if (lo <= 504) {
            E(0xA9400000u | ((lo / 8) & 0x7fu) << 15 | (u32)S3 << 10 | (u32)AD << 5 | (u32)S2);
        } else {
            add_imm(1, 0, 0, AD, AD, lo);
            E(0xA9400000u | (u32)S3 << 10 | (u32)AD << 5 | (u32)S2);
        }
        logic_reg(1, 2, 0, S3, S3, S0);
        u32 *miss = tr_cc;
        cbz(1, 1, S3, 0);
        br(S2);
        *miss |= ((u32)(tr_cc - miss) & 0x7ffffu) << 5;
        mov_reg(1, S4, LR);
        bl_rel((int)((i64)(STUB(PRIV_VA + OFF_STUBS + STUB_OFF_LOOKUP_L1) - tr_cc_va(tr_cc)) / 4));
        mov_reg(1, LR, S4);
        br(S2);
    } else {
        mov_reg(1, S4, LR);
        bl_rel((int)((i64)(STUB(tr_stub_lookup) - tr_cc_va(tr_cc)) / 4));
        mov_reg(1, LR, S4);
        br(S2);
    }
    *cursor_p = tr_cc;
    sys_icache_invalidate(tail, (u8 *)tr_cc - (u8 *)tail);
    code_published();
    i64 d = tail - s;
    if (__atomic_compare_exchange_n(s, &was, (call ? 0x94000000u : 0x14000000u) | ((u32)d & 0x3ffffff), false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        sys_icache_invalidate(s, 4);
        if (call)
            stats.call_tails++;
        else
            stats.jump_tails++;
    }
}

void tr_link(uint64_t site, int kind, uint64_t arm, int key, uint64_t target) {
    if (__builtin_expect(key == (int)DSE_UNCACHED_KEY ||
                         dse_compat_is_stub_arm(arm) ||
                         vm3d_hwvsync_is_stub_arm(arm), 0))
        return;
    u32 *s = cc_host(site);
    // A link is forever, so it may only join blocks of one domain and safe ring generation order.
    BlockInfo from = block_info_at((u32)(s - cc_base));
    u32 was = *s;
    BlockInfo to = block_info_at((u32)(cc_host(arm) - cc_base));
    bool valid_site = (kind == SVC_CALL)
                          ? ((was & 0xFC000000u) == 0x94000000u)
                          : ((was & 0xFFE0001Fu) == 0xD4000001u);
    bool pfn_cross_page = IS_KEY_PFN_USER(key) && ((from.rip ^ target) & ~0xfffULL);
    if (site == arm || !valid_site || !to.valid || (int)to.view != key || cc_base + to.entry_word != cc_host(arm) || to.rip != target)
        return; // revived/mismatched entry or invalid call/jump site: run on as it is
    bool bad_ring_order = p0_ring_enabled && from.valid && from.part == 0 && to.part == 0 &&
                          p0_slot_gen[from.p0_slot] > p0_slot_gen[to.p0_slot];
    if (from.valid && ((int)from.view != key || bad_ring_order || pfn_cross_page) &&
        (kind == SVC_CALL || kind == SVC_DIRECT || kind == SVC_JCC)) {
        tr_lookup_tail(site, to.rip);
        return;
    }
    if (!from.valid || (int)from.view != key)
        return;
    i64 d = ((i64)arm - (i64)site) >> 2;
    if (d < -(1 << 25) || d >= (1 << 25)) {
        if (to.valid && (kind == SVC_CALL || kind == SVC_DIRECT || kind == SVC_JCC))
            tr_lookup_tail(site, to.rip);
        return;
    }
    if (!__atomic_compare_exchange_n(s, &was, (kind == SVC_CALL ? 0x94000000u : 0x14000000u) | ((u32)d & 0x3ffffff), false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return;
    sys_icache_invalidate(s, 4);
    if (kind == SVC_JCC) { // the stub's fourth word locates the conditional branch: go straight to the block if it reaches
        u32 back = s[3];
        u32 *cond = s - back;
        i64 off = ((i64)arm - (i64)tr_cc_va(cond)) >> 2;
        if (off >= -(1 << 18) && off < (1 << 18)) {
            *cond = (*cond & ~(0x7ffffu << 5)) | ((u32)off & 0x7ffff) << 5;
            sys_icache_invalidate(cond, 4);
        }
    }
}

static u64 *hash_table(int view) { return (u64 *)(cfg.priv + OFF_HASH + (u64)view * HASH_BYTES); }

static inline u32 crc32c64(u64 v) {
    u32 c = 0;
    __asm__("crc32cx %w0, %w0, %x1" : "+r"(c) : "r"(v));
    return c;
}

// A lookup ends at an empty slot, in the stub and in the monitor, so a table must always have some. It is only a cache of the block map: when it fills, start again.
static u32 hash_slots_used[MAX_VIEWS];

static bool shared_hash_insert(u32 key, u64 rip, u64 arm) {
    if (!cfg.priv || !(key & KEY_DOMAIN) || !arm)
        return false;
    SharedHashEntry *t = (SharedHashEntry *)(cfg.priv + OFF_SHARED_HASH);
    u32 h = crc32c64(rip ^ ((u64)key << 40)) & (u32)(SHARED_HASH_ENTRIES - 1);
    u32 tomb = ~0u;
    for (u32 n = 0; n < SHARED_HASH_ENTRIES; n++, h = (h + 1) & (u32)(SHARED_HASH_ENTRIES - 1)) {
        u64 erip = t[h].rip;
        if (erip == rip && t[h].key == key) {
            if (t[h].arm != arm) {
                u64 s = t[h].seq;
                __atomic_store_n(&t[h].seq, s + 1ULL, __ATOMIC_RELAXED);
                __atomic_thread_fence(__ATOMIC_SEQ_CST);
                __atomic_store_n(&t[h].arm, arm, __ATOMIC_RELAXED);
                __atomic_store_n(&t[h].seq, s + 2ULL, __ATOMIC_RELEASE);
            }
            return true;
        }
        if (erip == 1 && tomb == ~0u)
            tomb = h;
        if (erip == 0) {
            if (tomb != ~0u) {
                h = tomb;
            } else {
                // Never rebuild in-place while EL0 readers probe concurrently: cap load factor at 75%
                // until the next parked code-cache reset clears OFF_SHARED_HASH cleanly.
                if (shared_hash_used >= (SHARED_HASH_ENTRIES * 3) / 4)
                    return false;
                shared_hash_used++;
            }
            u64 s = t[h].seq;
            __atomic_store_n(&t[h].seq, s + 1ULL, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            __atomic_store_n(&t[h].arm, arm, __ATOMIC_RELAXED);
            __atomic_store_n(&t[h].key, key, __ATOMIC_RELAXED);
            __atomic_store_n(&t[h].rip, rip, __ATOMIC_RELEASE);
            __atomic_store_n(&t[h].seq, s + 2ULL, __ATOMIC_RELEASE);
            return true;
        }
    }
    return false;
}

// Keys only: another vCPU may be reading a slot, and a key it has seen stays good with the address beside it, if only for a block that may be dead by now, which is safe to enter.
static void hash_empty(int view) {
    u64 *t = hash_table(view);
    for (u32 i = 0; i < HASH_ENTRIES; i++)
        __atomic_store_n(&t[i * 2], 0ULL, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}

// Called under the existing translator lock, before publishing any hash value/key. Unknown targets disable the
// optimization until a global hash flush: a missing membership bit must never silently leave an executable lookup.
static void membership_track(int view, u64 rip, u64 arm) {
    if (!stats.invalidation_membership_reliable)
        return;
    u64 base = PRIV_VA + OFF_CC;
    if (view < 0 || view >= MAX_VIEWS || arm < base || ((arm - base) & 3) != 0 || (arm - base) / 4 > UINT32_MAX)
        goto uncertain;
    u32 word = (u32)((arm - base) / 4);
    HostBlock *hb = block_at(word);
    if (!hb || hb->entry_word != word || hb->rip != rip || hb->dead || !hb->registered)
        goto uncertain;
    if (hb->view & KEY_DOMAIN) {
        u64 idx = (u64)(hb - hblocks);
        if (idx >= BLOCKS_MAX)
            goto uncertain;
        shared_hash_views[idx][view / 64] |= 1ULL << (view % 64);
        stats.invalidation_membership_inserts++;
    }
    return;
uncertain:
    stats.invalidation_membership_tracking_failures++;
    stats.invalidation_membership_reliable = 0;
}

static void membership_clear_all(void) {
    if (shared_hash_views) {
        memset(shared_hash_views, 0, BLOCKS_MAX * sizeof(*shared_hash_views));
        stats.invalidation_membership_reliable = 1; // Every hash is empty; future insertions can be tracked from scratch.
    }
}

void tr_hash_insert(int view, uint64_t rip, uint64_t arm) {
    if (__builtin_expect(dse_compat_is_stub_arm(arm) || vm3d_hwvsync_is_stub_arm(arm), 0))
        return;
    if (rip > 1 && arm >= PRIV_VA + OFF_CC && arm < PRIV_VA + OFF_CC + CC_SIZE) {
        u32 word = (u32)((arm - PRIV_VA - OFF_CC) >> 2);
        HostBlock *hb = block_at(word);
        if (hb && hb->registered && !hb->dead && hb->rip == rip && hb->entry_word == word &&
            !hb->hot_smc && hb->frame[1] == ~0ULL && hb->frame[2] == ~0ULL)
            shared_hash_insert(hb->view, rip, arm);
    }
    if (cfg.invalidation_membership) {
        membership_track(view, rip, arm);
        __atomic_thread_fence(__ATOMIC_RELEASE); // Publish membership before an existing-key value as well as a new key.
    }
    u64 val = arm;
    {
        u64 base = PRIV_VA + OFF_CC;
        if (arm >= base && ((arm - base) & 3) == 0) {
            u32 *entry = cc_base + (u32)((arm - base) / 4);
            if (entry[1] == 0x10000050u)
                val |= 1ULL;
        }
    }
    u64 *t = hash_table(view);
    if (hash_slots_used[view] >= HASH_ENTRIES / 4 * 3) {
        hash_empty(view);
        hash_slots_used[view] = 0;
        stats.hash_refills++;
    }
    u32 h = crc32c64(rip) & (HASH_ENTRIES - 1);
    u32 tombstone = ~0u;
    for (u32 n = 0; n < HASH_ENTRIES; n++, h = (h + 1) & (HASH_ENTRIES - 1)) {
        u64 key = t[h * 2];
        if (key == rip) {
            t[h * 2 + 1] = val;
            return;
        }
        if (key == 1 && tombstone == ~0u)
            tombstone = h; // not yet: rip may be further on, and two entries for it would outlive a kill
        if (key == 0) {
            if (tombstone != ~0u)
                h = tombstone;
            else
                hash_slots_used[view]++;
            t[h * 2 + 1] = val;
            __sync_synchronize();
            t[h * 2] = rip;
            return;
        }
    }
}

static void hash_remove(int view, u64 rip) {
    u64 *t = hash_table(view);
    u32 h = crc32c64(rip) & (HASH_ENTRIES - 1);
    for (u32 n = 0; n < HASH_ENTRIES; n++, h = (h + 1) & (HASH_ENTRIES - 1)) {
        u64 key = t[h * 2];
        if (key == 0)
            return;
        if (key == rip) {
            t[h * 2] = 1; // tombstone: nonzero and never a valid target of a lookup that matters
            return;
        }
    }
}

// The disabled path continues to use hash_remove unchanged, with no per-probe profiling branch.
static void hash_remove_profiled(int view, u64 rip) {
    u64 *t = hash_table(view);
    u32 h = crc32c64(rip) & (HASH_ENTRIES - 1);
    u64 probes = 0, removed = 0;
    for (u32 n = 0; n < HASH_ENTRIES; n++, h = (h + 1) & (HASH_ENTRIES - 1)) {
        u64 key = t[h * 2];
        probes++;
        if (key == 0)
            break;
        if (key == rip) {
            t[h * 2] = 1;
            removed = 1;
            break;
        }
    }
    stats.invalidation_hash_view_visits++;
    stats.invalidation_hash_probes += probes;
    stats.invalidation_hash_removals += removed;
}

// Conservative bits can outlive a hash entry or view. Never remove a different block that now has the same RIP.
static void hash_remove_entry(int view, u64 rip, u64 arm, bool sample) {
    u64 *t = hash_table(view);
    u32 h = crc32c64(rip) & (HASH_ENTRIES - 1);
    u64 probes = 0, removed = 0;
    for (u32 n = 0; n < HASH_ENTRIES; n++, h = (h + 1) & (HASH_ENTRIES - 1)) {
        u64 key = t[h * 2];
        probes++;
        if (!key)
            break;
        if (key == rip) {
            if ((t[h * 2 + 1] & ~1ULL) == arm) {
                t[h * 2] = 1;
                removed = 1;
            }
            break;
        }
    }
    stats.invalidation_membership_view_visits++;
    stats.invalidation_membership_stale_visits += !removed;
    stats.invalidation_membership_removals += removed;
    if (sample) {
        stats.invalidation_hash_view_visits++;
        stats.invalidation_hash_probes += probes;
        stats.invalidation_hash_removals += removed;
    }
}

static void invalidate_shared_hashes(u32 idx, bool sample) {
    HostBlock *hb = &hblocks[idx];
    if (shared_hash_used && cfg.priv && (hb->view & KEY_DOMAIN)) {
        SharedHashEntry *st = (SharedHashEntry *)(cfg.priv + OFF_SHARED_HASH);
        u32 sh = crc32c64(hb->rip ^ ((u64)hb->view << 40)) & (u32)(SHARED_HASH_ENTRIES - 1);
        for (u32 n = 0; n < SHARED_HASH_ENTRIES; n++, sh = (sh + 1) & (u32)(SHARED_HASH_ENTRIES - 1)) {
            u64 erip = st[sh].rip;
            if (!erip)
                break;
            if (erip == hb->rip && st[sh].key == hb->view) {
                u64 s = st[sh].seq;
                __atomic_store_n(&st[sh].seq, s + 1ULL, __ATOMIC_RELAXED);
                __atomic_thread_fence(__ATOMIC_SEQ_CST);
                __atomic_store_n(&st[sh].rip, 1ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&st[sh].seq, s + 2ULL, __ATOMIC_RELEASE);
                break;
            }
        }
    }
    if (cfg.invalidation_membership && stats.invalidation_membership_reliable && idx < BLOCKS_MAX) {
        for (u32 group = 0; group < MAX_VIEWS / 64; group++) {
            u64 bits = shared_hash_views[idx][group];
            while (bits) {
                u32 bit = (u32)__builtin_ctzll(bits);
                bits &= bits - 1;
                hash_remove_entry((int)(group * 64 + bit), hb->rip, tr_cc_va(cc_base + hb->entry_word), sample);
            }
        }
    } else {
        if (cfg.invalidation_membership)
            stats.invalidation_membership_full_scans++;
        for (int view = 0; view <= view_high; view++) {
            if (sample)
                hash_remove_profiled(view, hb->rip);
            else
                hash_remove(view, hb->rip);
        }
    }
}

#define L1_BATCH_CAP 128U
typedef struct {
    u64 rips[L1_BATCH_CAP];
    u32 n;
    bool overflow;
} L1Batch;
static L1Batch *active_l1_batch;
static void fex_l1_remove_rip(u64 rip);
static void fex_l1_batch_flush(const L1Batch *b);

static void kill_block(u32 idx) {
    HostBlock *hb = &hblocks[idx];
    if (hb->dead)
        return;
    bool sample = cfg.profile_invalidations && (++stats.invalidation_profiled_kills & 255) == 0;
    if (sample) {
        stats.invalidation_sampled_kills++;
        stats.invalidation_sampled_shared += (hb->view & KEY_DOMAIN) != 0;
    }
    hb->dead = true;
    if (hb->registered) {
        if (sample) {
            stats.invalidation_sampled_registered++;
            u64 began = mach_absolute_time();
            map_remove_exact((int)hb->view, hb->rip, idx + 1);
            stats.invalidation_map_unlink_ns += invalidation_ns(mach_absolute_time() - began);
            began = mach_absolute_time();
            if (hb->view & KEY_DOMAIN)
                invalidate_shared_hashes(idx, true);
            else
                hash_remove_profiled((int)hb->view, hb->rip);
            stats.invalidation_hash_fanout_ns += invalidation_ns(mach_absolute_time() - began);
        } else {
            map_remove_exact((int)hb->view, hb->rip, idx + 1);
            if (hb->view & KEY_DOMAIN)
                invalidate_shared_hashes(idx, false);
            else
                hash_remove((int)hb->view, hb->rip);
        }
    }
    if (shared_hash_views && idx < BLOCKS_MAX)
        memset(shared_hash_views[idx], 0, sizeof(*shared_hash_views));
    if (use_native_l1(hb->cpl, hb->compat))
        fex_l1_remove_rip(hb->rip);
    // Keep eager removal of every lookup to this entry and entry poisoning: SVC_DEAD starts with view_lookup,
    // and dead-block reuse can revive an entry. Conservative membership never makes lookup entries lazy.
    bool has_t2 = hb->t2_has_loop || hb->t2_entry_word != 0;
    if (has_t2)
        pthread_mutex_lock(&t2_pub_lock);
    u32 *entry = cc_base + hb->entry_word;
    *entry = WORD_DEAD;
    u32 *t1_patch = (hb->t2_has_loop && hb->t2_patch_word != ~0U && hb->t2_patch_word != hb->entry_word)
                        ? (cc_base + hb->t2_patch_word) : NULL;
    if (t1_patch)
        *t1_patch = WORD_DEAD;
    u32 *t2_entry = hb->t2_entry_word ? (cc_base + hb->t2_entry_word) : NULL;
    if (t2_entry) {
        *t2_entry = WORD_DEAD;
        u32 part = idx >= BLOCK_BASE(1) ? 1U : 0U;
        if (hb->t2_meta_idx && t2_meta[part] && hb->t2_meta_idx <= T2_BLOCKS_MAX)
            t2_meta[part][hb->t2_meta_idx - 1].dead = true;
        hb->t2_entry_word = 0;
        hb->t2_meta_idx = 0;
    }
    bool is_fex = entry[1] == 0x10000050u;
    if (is_fex)
        entry[3] = WORD_DEAD;
    if (sample) {
        u64 began = mach_absolute_time();
        sys_icache_invalidate(entry, 4);
        if (t1_patch) sys_icache_invalidate(t1_patch, 4);
        if (t2_entry) sys_icache_invalidate(t2_entry, 4);
        if (is_fex)
            sys_icache_invalidate(entry + 3, 4);
        stats.invalidation_icache_ns += invalidation_ns(mach_absolute_time() - began);
    } else {
        sys_icache_invalidate(entry, 4);
        if (t1_patch) sys_icache_invalidate(t1_patch, 4);
        if (t2_entry) sys_icache_invalidate(t2_entry, 4);
        if (is_fex)
            sys_icache_invalidate(entry + 3, 4);
    }
    if (has_t2) {
        if (t2_entry)
            code_published();
        if (__atomic_load_n(&t2_extra_watch_cnt, __ATOMIC_RELAXED) != 0)
            t2_extra_watch_remove_block_locked(idx);
        pthread_mutex_unlock(&t2_pub_lock);
        t2_on_kill(idx);
    }
    stats.invalidated++;
    if (hb->read_bytes)
        dead_slots[dead_slot(hb->view, hb->rip)] = idx + 1;
}

// After invalidating the code-page mapping, order its removal before the
// lock-free zero-count check. See the matching fence in t2_reserve_watches_locked.
static inline bool t2_watches_after_invalidation(void) {
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return __atomic_load_n(&t2_extra_watch_cnt, __ATOMIC_ACQUIRE) != 0;
}

int tr_invalidate_frame_ex(uint64_t arg0, uint32_t why, uint32_t len, uint32_t arm_word) {
    if (len == 0xFFFFFFFFU) {
        // Single-block invalidation for SVC_SMC_STALE (arg0 = entry_rip, why = block key, arm_word = stale block's entry_word).
        // Look up the exact trapping block by arm_word (block_at) rather than map_find so duplicate/shadowed live blocks
        // at the same (key, rip) are always killed on first stale hit instead of looping SVC_SMC_STALE.
        HostBlock *hb = (arm_word != ~0U) ? block_at(arm_word) : NULL;
        if (hb && !hb->dead && hb->entry_word == arm_word && hb->rip == arg0 && hb->view == why) {
            u32 idx = (u32)(hb - hblocks);
            for (int f = 0; f < HB_MAX_FRAMES; f++) {
                if (hb->frame[f] != ~0ULL && hb->frame[f] < cfg.ram_size)
                    __atomic_fetch_add(&tr_frame_inval_gen[(hb->frame[f] >> 12) & (PAR_GEN_BUCKETS - 1U)], 1ULL, __ATOMIC_RELEASE);
            }
            if (hblocks[idx].cpl == 0) stats.killed_kernel[KILL_STORE]++;
            kill_block(idx);
            stats.kill_calls[KILL_STORE]++;
            stats.killed[KILL_STORE]++;
            return 1;
        }
        u32 hit = map_find((int)why, arg0);
        if (hit && !hblocks[hit - 1].dead && (arm_word == ~0U || hblocks[hit - 1].entry_word == arm_word)) {
            HostBlock *hm = &hblocks[hit - 1];
            for (int f = 0; f < HB_MAX_FRAMES; f++) {
                if (hm->frame[f] != ~0ULL && hm->frame[f] < cfg.ram_size)
                    __atomic_fetch_add(&tr_frame_inval_gen[(hm->frame[f] >> 12) & (PAR_GEN_BUCKETS - 1U)], 1ULL, __ATOMIC_RELEASE);
            }
            if (hblocks[hit - 1].cpl == 0) stats.killed_kernel[KILL_STORE]++;
            kill_block(hit - 1);
            stats.kill_calls[KILL_STORE]++;
            stats.killed[KILL_STORE]++;
            return 1;
        }
        return 0;
    }
    uint64_t gpa = arg0;
    int n = 0;
    stats.kill_calls[why]++;
    __atomic_fetch_add(&tr_frame_inval_gen[(gpa >> 12) & (PAR_GEN_BUCKETS - 1U)], 1ULL, __ATOMIC_RELEASE);
    tr_code_page_inval_frame(gpa);
    if (aot_cache)
        aot_invalidate_frame_hash(aot_cache, gpa);
    if (gpa >= cfg.ram_size)
        return 0;
    u32 fr = (u32)(gpa >> 12);
    fetch_cache_valid = false;
    if (frame_first_cr3) __atomic_store_n(&frame_first_cr3[fr], 0, __ATOMIC_RELAXED);
    u64 frame = gpa & ~0xfffULL;
    L1Batch l1b = {0};
    L1Batch *prev_l1b = active_l1_batch;
    active_l1_batch = &l1b;
    // Kill any Tier-2 block that dynamically inlined an IC callee residing on this modified physical frame.
    if (__builtin_expect(t2_watches_after_invalidation(), 0)) {
        u32 to_kill[T2_EXTRA_WATCH_MAX];
        u32 nk = 0;
        pthread_mutex_lock(&t2_pub_lock);
        u32 wcnt = __atomic_load_n(&t2_extra_watch_cnt, __ATOMIC_RELAXED);
        for (u32 i = 0; i < wcnt; i++) {
            if (t2_extra_watch[i].frame_gpa == frame && nk < T2_EXTRA_WATCH_MAX)
                to_kill[nk++] = t2_extra_watch[i].t1_idx;
        }
        pthread_mutex_unlock(&t2_pub_lock);
        for (u32 i = 0; i < nk; i++) {
            if (!hblocks[to_kill[i]].dead) {
                if (hblocks[to_kill[i]].cpl == 0) stats.killed_kernel[why]++;
                kill_block(to_kill[i]);
                n++;
            }
        }
    }
    if (len > 0U && len < 4096U) {
        // Exact byte-range SMC [off, off + len): kill ONLY overlapping blocks, keep untouched blocks on frame alive!
        u32 s_lo = (u32)(gpa & 0xfffULL);
        u32 s_hi = s_lo + len;
        if (s_hi > 4096U)
            s_hi = 4096U;
        u32 max_end = 0;
        u32 *pp = &frame_head[fr];
        while (*pp) {
            u32 idx = *pp - 1U;
            HostBlock *hb = &hblocks[idx];
            int fi = 0;
            for (int f = 0; f < HB_MAX_FRAMES; f++) {
                if (hb->frame[f] == frame) { fi = f; break; }
            }
            u32 *next_p = &hb->next_on_frame[fi];
            if (hb->dead) {
                hb->on_frame = false;
                *pp = *next_p;
                continue;
            }
            bool single_fr = (hb->frame[0] == frame && smc_has_exact_range(hb));
            u32 b_lo = single_fr ? (u32)hb->read_off : 0U;
            u32 b_hi = single_fr ? ((u32)hb->read_off + (u32)hb->read_bytes) : 4096U;
            if (b_lo < s_hi && b_hi > s_lo) {
                hb->on_frame = false;
                *pp = *next_p;
                if (hblocks[idx].cpl == 0) stats.killed_kernel[why]++;
                kill_block(idx);
                n++;
                continue;
            }
            if (b_hi > max_end)
                max_end = b_hi;
            pp = next_p;
        }
        if (cfg.priv) {
            u8 chunk = max_end >= 4080U ? 255U : (u8)((max_end + 15U) >> 4);
            __atomic_store_n(&cfg.priv[OFF_SMC_MAX + fr], chunk, __ATOMIC_RELEASE);
        }
        active_l1_batch = prev_l1b;
        fex_l1_batch_flush(&l1b);
        stats.killed[why] += (u64)n;
        return n;
    }
    u32 it = frame_head[fr];
    frame_head[fr] = 0;
    while (it) {
        HostBlock *hb = &hblocks[it - 1];
        int fi = 0;
        for (int f = 0; f < HB_MAX_FRAMES; f++) {
            if (hb->frame[f] == frame) { fi = f; break; }
        }
        u32 next = hb->next_on_frame[fi];
        hb->on_frame = false;
        if (!hb->dead) {
            if (hblocks[it - 1].cpl == 0) stats.killed_kernel[why]++;
            kill_block(it - 1);
            n++;
        }
        it = next;
    }
    if (cfg.priv)
        __atomic_store_n(&cfg.priv[OFF_SMC_MAX + fr], 0U, __ATOMIC_RELEASE);
    active_l1_batch = prev_l1b;
    fex_l1_batch_flush(&l1b);
    stats.killed[why] += (u64)n;
    return n;
}

int tr_invalidate_frame(uint64_t gpa, uint32_t why) {
    return tr_invalidate_frame_ex(gpa, why, 4096U, ~0U);
}

static void fex_l1_remove_rip(u64 rip) {
    if (active_l1_batch) {
        if (!active_l1_batch->overflow) {
            if (active_l1_batch->n < L1_BATCH_CAP) {
                active_l1_batch->rips[active_l1_batch->n++] = rip;
                return;
            }
            active_l1_batch->overflow = true;
        }
        return;
    }
    // Pairs with _stub_lookup_l1's stp -> dmb ish -> ldr [hash_slot] (Dekker):
    // ensures prior hash_remove store is visible before loading l1[idx + 1].
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    u32 vc = ctx_ptr->vcpu_count ? ctx_ptr->vcpu_count : 1;
    if (vc > MAX_VCPUS)
        vc = MAX_VCPUS;
    u64 slot = (rip ^ (rip >> 4)) & (FEX_L1_ENTRIES - 1);
    u64 idx = slot * 2;
    for (u32 vi = 0; vi < vc; vi++) {
        u64 *l1 = (u64 *)(cfg.priv + OFF_FEX_L1 + (u64)vi * FEX_L1_BYTES);
        if (__atomic_load_n(&l1[idx + 1], __ATOMIC_RELAXED) == rip)
            __atomic_store_n(&l1[idx + 1], 0ULL, __ATOMIC_RELEASE);
    }
}

static void fex_l1_batch_flush(const L1Batch *b) {
    if (!b->overflow && b->n == 0)
        return;
    u32 vc = ctx_ptr->vcpu_count ? ctx_ptr->vcpu_count : 1;
    if (vc > MAX_VCPUS)
        vc = MAX_VCPUS;
    // One Dekker SEQ_CST fence after all hash_remove stores in the batch, then clear L1 per vCPU.
    // On overflow, clear every vCPU's L1 (tr_invalidate_view_va does not bump fex_view_gen, so
    // skipping vCPUs currently in CPL=0 would leave stale L1 entries on SYSRET back to view).
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (b->overflow) {
        for (u32 vi = 0; vi < vc; vi++) {
            u64 *l1 = (u64 *)(cfg.priv + OFF_FEX_L1 + (u64)vi * FEX_L1_BYTES);
            for (size_t i = 0; i < FEX_L1_ENTRIES; i++)
                __atomic_store_n(&l1[i * 2 + 1], 0ULL, __ATOMIC_RELEASE);
        }
        return;
    }
    for (u32 vi = 0; vi < vc; vi++) {
        u64 *l1 = (u64 *)(cfg.priv + OFF_FEX_L1 + (u64)vi * FEX_L1_BYTES);
        for (u32 k = 0; k < b->n; k++) {
            u64 rip = b->rips[k];
            u64 slot = (rip ^ (rip >> 4)) & (FEX_L1_ENTRIES - 1);
            u64 idx = slot * 2;
            if (__atomic_load_n(&l1[idx + 1], __ATOMIC_RELAXED) == rip)
                __atomic_store_n(&l1[idx + 1], 0ULL, __ATOMIC_RELEASE);
        }
    }
}

static void fex_l1_clear_view(int view) {
    u32 vc = ctx_ptr->vcpu_count ? ctx_ptr->vcpu_count : 1;
    if (vc > MAX_VCPUS)
        vc = MAX_VCPUS;
    // Pairs with monitor.c bumping fex_view_gen[view] (SEQ_CST) before HC_VIEW_FORGET
    // and view_activate_core storing c->view (SEQ_CST) before loading fex_view_gen.
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    for (u32 vi = 0; vi < vc; vi++) {
        const EngineCtx *vc_ctx = (const EngineCtx *)(cfg.priv + OFF_CTX + (u64)vi * CTX_SLOT);
        if (__atomic_load_n(&vc_ctx->view, __ATOMIC_ACQUIRE) != (u32)view)
            continue;
        u64 *l1 = (u64 *)(cfg.priv + OFF_FEX_L1 + (u64)vi * FEX_L1_BYTES);
        for (size_t i = 0; i < FEX_L1_ENTRIES; i++)
            __atomic_store_n(&l1[i * 2 + 1], 0ULL, __ATOMIC_RELEASE);
    }
}

void tr_view_forget(int view) {
    if (hash_slots_used[view] != 0) {
        hash_empty(view);
        hash_slots_used[view] = 0;
        fex_l1_clear_view(view);
    }
    pic_bump_view_epoch(view);
    stats.hash_forgets++;
}

int tr_invalidate_view_va(int view, uint64_t va, uint32_t why, bool unmoved, bool keeper) {
    int n = 0;
    __atomic_fetch_add(&tr_pt_inval_gen, 1ULL, __ATOMIC_RELEASE);
    tr_code_page_inval_view_va(view, va);
    bool unmapped_shared = false;
    u64 page = va & ~0xfffULL;
    L1Batch l1b = {0};
    L1Batch *prev_l1b = active_l1_batch;
    active_l1_batch = &l1b;
    // Kill any Tier-2 block that dynamically inlined an IC callee mapped at this VA in this view.
    if (__builtin_expect(t2_watches_after_invalidation(), 0)) {
        u32 to_kill[T2_EXTRA_WATCH_MAX];
        u32 nk = 0;
        pthread_mutex_lock(&t2_pub_lock);
        u32 wcnt = __atomic_load_n(&t2_extra_watch_cnt, __ATOMIC_RELAXED);
        for (u32 i = 0; i < wcnt; i++) {
            if (t2_extra_watch[i].page_va == page &&
                ((int)t2_extra_watch[i].view == view || (t2_extra_watch[i].view & KEY_DOMAIN)) &&
                nk < T2_EXTRA_WATCH_MAX)
                to_kill[nk++] = t2_extra_watch[i].t1_idx;
        }
        pthread_mutex_unlock(&t2_pub_lock);
        for (u32 i = 0; i < nk; i++) {
            if (!hblocks[to_kill[i]].dead) {
                if (hblocks[to_kill[i]].cpl == 0) stats.killed_kernel[why]++;
                kill_block(to_kill[i]);
                n++;
            }
        }
    }
    u32 slot = page_slot(page);
    u32 *link = &page_head[slot];
    while (*link) {
        HostBlock *hb = &hblocks[*link - 1];
        int pi = 0;
        for (int p = 0; p < HB_MAX_FRAMES; p++) {
            u64 pva = (p == 0) ? (hb->rip & ~0xfffULL) : hb->extra_page[p - 1];
            if (p > 0 && (hb->frame[p] == ~0ULL || pva == ~0ULL))
                continue;
            if (page_slot(pva) == slot) { pi = p; break; }
        }
        u32 *next = &hb->next_on_page[pi];
        if (hb->dead) { // dead blocks leave here, which keeps the chains as short as the live blocks on these pages
            hb->on_page = false;
            *link = *next;
            continue;
        }
        bool here = ((hb->rip & ~0xfffULL) == page);
        for (int p = 1; !here && p < HB_MAX_FRAMES; p++) {
            if (hb->frame[p] != ~0ULL && hb->extra_page[p - 1] == page)
                here = true;
        }
        if (here && (hb->view & KEY_DOMAIN) && ((hb->view & KEY_USER_FRAME) == KEY_USER_FRAME || !keeper)) { // only this view's sight of it changed: the block stands for the others
            hash_remove(view, hb->rip);
            fex_l1_remove_rip(hb->rip);
            unmapped_shared = true;
        } else if (here && ((int)hb->view == view || (hb->view & KEY_DOMAIN))) {
            if (!unmoved && cfg.priv) {
                for (int fi = 0; fi < HB_MAX_FRAMES; fi++) {
                    u64 fr_gpa = hb->frame[fi];
                    if (fr_gpa != ~0ULL && fr_gpa < cfg.ram_size) {
                        u32 fr = (u32)(fr_gpa >> 12);
                        if (__atomic_load_n(&cfg.priv[OFF_PAGEINFO + fr], __ATOMIC_ACQUIRE) & PI_HOT_SMC) {
                            __atomic_fetch_and(&cfg.priv[OFF_PAGEINFO + fr], (u8)~PI_HOT_SMC, __ATOMIC_RELEASE);
                            __atomic_store_n(&cfg.priv[OFF_SMC_HITS + fr], 0U, __ATOMIC_RELEASE);
                        }
                    }
                }
            }
            if (hblocks[*link - 1].cpl == 0) stats.killed_kernel[why]++;
            kill_block(*link - 1);
            n++;
            hb->on_page = false;
            *link = *next;
            continue;
        }
        link = next;
    }
    active_l1_batch = prev_l1b;
    fex_l1_batch_flush(&l1b);
    if (unmapped_shared) {
        if (!unmoved || why != KILL_RECLAIM)
            pic_bump_view_epoch(view);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
    }
    stats.kill_calls[why]++;
    stats.killed[why] += (u64)n;
    if (unmoved)
        stats.killed_unmoved[why] += (u64)n;
    return n;
}

int tr_invalidate_view_va_batch(const uint64_t *vas, const uint64_t *metas, uint32_t count) {
    int killed = 0;
    for (u32 i = 0; i < count; i++) {
        u64 m = metas[i];
        u32 view = m & 0xffffu, why = (m >> 16) & 0xffu;
        if (view < MAX_VIEWS && why < KILL_KINDS)
            killed += tr_invalidate_view_va(view, vas[i], why, (m >> 24) & 1, (m >> 25) & 1);
    }
    return killed;
}

void tr_view_drop(int view) {
    __atomic_fetch_add(&tr_pt_inval_gen, 1ULL, __ATOMIC_RELEASE);
    tr_code_page_inval_view(view);
    stats.kill_calls[KILL_VIEW_DROP]++;
    for (u32 it = view_head[view]; it; it = hblocks[it - 1].next_in_view) {
        HostBlock *hb = &hblocks[it - 1];
        hb->on_view = false;
        if (!hb->dead) {
            if (!(hb->view & KEY_DOMAIN) && cfg.priv) {
                for (int fi = 0; fi < HB_MAX_FRAMES; fi++) {
                    u64 fr_gpa = hb->frame[fi];
                    if (fr_gpa != ~0ULL && fr_gpa < cfg.ram_size) {
                        u32 fr = (u32)(fr_gpa >> 12);
                        if (__atomic_load_n(&cfg.priv[OFF_PAGEINFO + fr], __ATOMIC_ACQUIRE) & PI_HOT_SMC) {
                            __atomic_fetch_and(&cfg.priv[OFF_PAGEINFO + fr], (u8)~PI_HOT_SMC, __ATOMIC_RELEASE);
                            __atomic_store_n(&cfg.priv[OFF_SMC_HITS + fr], 0U, __ATOMIC_RELEASE);
                        }
                    }
                }
            }
            if (hblocks[it - 1].cpl == 0) stats.killed_kernel[KILL_VIEW_DROP]++;
            kill_block(it - 1);
            stats.killed[KILL_VIEW_DROP]++;
        }
    }
    view_head[view] = 0;
    if (hash_slots_used[view] != 0) {
        memset(hash_table(view), 0, HASH_BYTES);
        hash_slots_used[view] = 0;
        fex_l1_clear_view(view);
    }
    pic_bump_view_epoch(view);
    ctx_ptr->tr_flushed = 1;
}

void tr_flush_all(void) {
    if (ctx_ptr->vcpu_count > 1) { // other vCPUs are running in this cache: the host gets them out first, and calls tr_flush_parked
        fprintf(stderr, "engine stop: code cache reset with other vCPUs running\n");
        abort();
    }
    tr_flush_parked(false);
}

// After new code is written and its cache maintenance done, before any lookup or
// link can lead another vCPU there: see EngineCtx.code_gen. Safe from Tier-1 & Tier-2.
static void code_published(void) {
    static u64 generation;
    u64 g = __atomic_add_fetch(&generation, 1, __ATOMIC_RELAXED);
    u32 vc = ctx_ptr->vcpu_count ? ctx_ptr->vcpu_count : 1;
    if (vc > MAX_VCPUS)
        vc = MAX_VCPUS;
    for (u32 i = 0; i < vc; i++)
        __atomic_store_n(&((EngineCtx *)(cfg.priv + OFF_CTX + (u64)i * CTX_SLOT))->code_gen, g, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_SEQ_CST); // before a hash key or an existing key's new value
}

static void clear_code(u32 *from, u32 *to) {
    if (to <= from)
        return;
    memset(from, 0, (size_t)((u8 *)to - (u8 *)from));
    sys_icache_invalidate(from, (size_t)((u8 *)to - (u8 *)from));
}

static void evict_ring_slot(void) {
    // Part 0 4-slot ring wrap: recycle ONLY the oldest 61 MiB slot (25%), keeping 3 newest slots (183 MiB) + live T2 hot loops!
    u32 victim = p0_next_ring_slot(p0_cur_slot);
    bool reset_p1 = part_full(1);
    bool reset_t2_p0 = false;
    if (t2_enabled()) {
        size_t t2_words_used = (size_t)(cc_t2_cursor[0] - (cc_base + CC_T2_WORD0));
        if (t2_words_used > ((size_t)CC_T2_WORDS * 7U) / 10U ||
            t2_block_cnt[0] > (T2_BLOCKS_MAX * 7U) / 10U ||
            t2_pcmap_used[0] > (T2_PCMAP_ENTRIES * 7U) / 10U)
            reset_t2_p0 = true;
    }
    pthread_mutex_lock(&t2_pub_lock);
    if (reset_t2_p0)
        t2_epoch[0]++;
    if (reset_p1)
        t2_epoch[1]++;

    u32 v_word_base = engine_p0_slot_word_base(victim);
    fprintf(stderr, "[hvdbt-ring-evict] victim=%u gen=%llu->%llu evictions=%llu slot_cc=%ld/%llu slot_blk=%u/%u reset_p1=%d reset_t2_p0=%d\n",
            victim, (unsigned long long)p0_slot_gen[victim], (unsigned long long)(p0_gen_seq + 1),
            (unsigned long long)(p0_ring_evictions + 1),
            (long)((u8 *)p0_cc_cursor[victim] - (u8 *)(cc_base + v_word_base)), (unsigned long long)P0_SLOT_BYTES,
            p0_block_count[victim], P0_BLOCKS_PER_SLOT, reset_p1 ? 1 : 0, reset_t2_p0 ? 1 : 0);

    ctx_ptr->tr_flushed = 1;
    memset(frame_head, 0, (cfg.ram_size >> 12) * sizeof(u32));
    memset(page_head, 0, PAGE_HEADS * sizeof(u32));
    memset(view_head, 0, sizeof view_head);
    memset(block_map, 0, MAP_SIZE * sizeof(MapEntry));
    map_live = map_dead = 0;
    memset(dead_slots, 0, DEAD_SLOTS * sizeof(u32));
    for (int v = 0; v <= view_high; v++)
        memset(hash_table(v), 0, HASH_BYTES);
    memset(cfg.priv + OFF_FEX_L1, 0, MAX_VCPUS * FEX_L1_BYTES);
    memset(hash_slots_used, 0, sizeof hash_slots_used);
    membership_clear_all();

    if (reset_t2_p0) {
        // Reclaim CC_T2[0] cleanly while all vCPUs are parked: un-patch surviving T1 headers back to WORD_NOP so hot loops re-promote freshly.
        for (u32 s = 0; s < P0_SLOTS; s++) {
            if (s == victim)
                continue;
            u32 base = s * P0_BLOCKS_PER_SLOT;
            for (u32 i = 0; i < p0_block_count[s]; i++) {
                HostBlock *hb = &hblocks[base + i];
                if (!hb->dead && hb->t2_entry_word != 0 && hb->t2_patch_word != ~0U) {
                    u32 *t1_patch = cc_base + hb->t2_patch_word;
                    *t1_patch = WORD_NOP;
                    sys_icache_invalidate(t1_patch, 4);
                    hb->t2_entry_word = 0;
                    hb->t2_meta_idx = 0;
                }
            }
        }
        clear_code(cc_base + CC_T2_WORD0, cc_t2_cursor[0]);
        cc_t2_cursor[0] = cc_base + CC_T2_WORD0;
        t2_block_cnt[0] = 0;
        t2_pcmap_used[0] = 0;
        __atomic_store_n(&ctx_ptr->t2_block_count[0], 0ULL, __ATOMIC_RELEASE);
    } else if (t2_meta[0]) {
        // Poison only CC_T2 part 0 entries belonging to the evicted victim slot; surviving slots' T2 loops stay hot.
        for (u32 k = 0; k < t2_block_cnt[0]; k++) {
            if (!t2_meta[0][k].dead && t2_meta[0][k].p0_slot == victim) {
                u32 *e = cc_base + t2_meta[0][k].entry_word;
                *e = WORD_DEAD;
                sys_icache_invalidate(e, 4);
                t2_meta[0][k].dead = true;
            }
        }
    }

    clear_code(cc_base + v_word_base, p0_cc_cursor[victim]);
    p0_cc_cursor[victim] = cc_base + v_word_base;
    p0_block_count[victim] = 0;
    p0_pcmap_used[victim] = victim * P0_PCMAP_PER_SLOT;
    __atomic_store_n(&ctx_ptr->p0_slot_block_count[victim], 0ULL, __ATOMIC_RELEASE);
    pic_reset_p0_slot(victim);

    if (reset_p1) {
        if (uframe_priv_rips)
            memset(uframe_priv_rips, 0, UFRAME_PRIV_CAP * sizeof(u64));
        clear_code(cc_base + CC_PART2_WORD, cc_cursor[1]);
        clear_code(cc_base + CC_T2_WORD1, cc_t2_cursor[1]);
        cc_cursor[1] = cc_base + CC_PART2_WORD;
        hblock_count[1] = 0;
        pc_map_used[1] = (OFF_PCMAP2 - OFF_PCMAP) / sizeof(PcMap);
        read_copied[1] = READ_COPY_BYTES / 2;
        __atomic_store_n(&ctx_ptr->block_count_private, 0ULL, __ATOMIC_RELEASE);
        cc_t2_cursor[1] = cc_base + CC_T2_WORD1;
        t2_block_cnt[1] = 0;
        t2_pcmap_used[1] = T2_PCMAP_ENTRIES;
        __atomic_store_n(&ctx_ptr->t2_block_count[1], 0ULL, __ATOMIC_RELEASE);
        pic_reset_part1();
        stats.cache_private_resets++;
    } else {
        for (u32 i = 0; i < hblock_count[1]; i++) {
            u32 idx = BLOCK_BASE(1) + i;
            HostBlock *hb = &hblocks[idx];
            if (hb->dead) {
                hb->on_frame = hb->on_page = hb->on_view = false;
                continue;
            }
            link_block(idx);
            if (hb->registered)
                map_insert((int)hb->view, hb->rip, idx + 1);
        }
    }

    // Re-link all surviving live blocks from the other 3 p0 ring slots.
    for (u32 s = 0; s < P0_SLOTS; s++) {
        if (s == victim)
            continue;
        u32 base = s * P0_BLOCKS_PER_SLOT;
        for (u32 i = 0; i < p0_block_count[s]; i++) {
            u32 idx = base + i;
            HostBlock *hb = &hblocks[idx];
            if (hb->dead) {
                hb->on_frame = hb->on_page = hb->on_view = false;
                continue;
            }
            link_block(idx);
            if (hb->registered)
                map_insert((int)hb->view, hb->rip, idx + 1);
        }
    }

    p0_cur_slot = victim;
    p0_slot_gen[victim] = ++p0_gen_seq;
    __atomic_store_n(&ctx_ptr->p0_slot_gen[victim], p0_slot_gen[victim], __ATOMIC_RELEASE);
    p0_ring_need_evict = false;
    p0_ring_evictions++;
    t2_extra_watch_clear_locked(reset_t2_p0, (int)victim, reset_p1);
    tr_ic_site_clear_all();
    u64 ep0 = t2_epoch[0], ep1 = t2_epoch[1];
    pthread_mutex_unlock(&t2_pub_lock);
    t2_on_flush(false, (int)victim, reset_t2_p0, ep0, ep1);
    if (reset_p1)
        t2_on_flush(false, -1, false, ep0, ep1);
    return;
}

void tr_flush_parked(bool everything) {
    __atomic_fetch_add(&tr_flush_gen, 1ULL, __ATOMIC_RELEASE);
    dse_compat_flush_stubs();
    vm3d_hwvsync_flush_stubs();
    bool ring_evict = p0_ring_enabled && p0_ring_need_evict;
    fetch_cache_valid = false;
    if ((ring_evict || everything || (!p0_ring_enabled && part_full(0))) && shared_hash_used) {
        memset(cfg.priv + OFF_SHARED_HASH, 0, SHARED_HASH_BYTES);
        shared_hash_used = 0;
    }
    if (ring_evict && !everything) {
        evict_ring_slot();
        return;
    }
    everything = everything || (!p0_ring_enabled && part_full(0));
    u64 p0_cc_bytes = 0;
    u32 p0_blks = 0, p0_pcm = 0;
    if (p0_ring_enabled) {
        for (u32 s = 0; s < P0_SLOTS; s++) {
            p0_cc_bytes += (u64)((u8 *)p0_cc_cursor[s] - (u8 *)(cc_base + engine_p0_slot_word_base(s)));
            p0_blks += p0_block_count[s];
            p0_pcm += p0_pcmap_used[s] - s * P0_PCMAP_PER_SLOT;
        }
    } else {
        p0_cc_bytes = (u64)((u8 *)cc_cursor[0] - (u8 *)cc_base);
        p0_blks = hblock_count[0];
        p0_pcm = pc_map_used[0];
    }
    fprintf(stderr, "[hvdbt-flush] all=%d p0(cc=%llu/%llu blk=%u/%llu pcm=%u/%zu) p1(cc=%ld/%llu blk=%u/%llu pcm=%u/%zu)\n",
            everything ? 1 : 0,
            (unsigned long long)p0_cc_bytes, (unsigned long long)cc_limit,
            p0_blks, (unsigned long long)PART_BLOCKS_MAX(0), p0_pcm, (size_t)PCMAP_ENTRIES,
            (long)((u8 *)cc_cursor[1] - (u8 *)(cc_base + CC_PART2_WORD)), (unsigned long long)cc_limit,
            hblock_count[1], (unsigned long long)PART_BLOCKS_MAX(1),
            pc_map_used[1] - (u32)((OFF_PCMAP2 - OFF_PCMAP) / sizeof(PcMap)), (size_t)PCMAP_ENTRIES);

    pthread_mutex_lock(&t2_pub_lock);
    t2_epoch[1]++;
    if (everything)
        t2_epoch[0]++;

    ctx_ptr->tr_flushed = 1;
    memset(frame_head, 0, (cfg.ram_size >> 12) * sizeof(u32));
    memset(page_head, 0, PAGE_HEADS * sizeof(u32));
    memset(view_head, 0, sizeof view_head);
    memset(block_map, 0, MAP_SIZE * sizeof(MapEntry));
    map_live = map_dead = 0;
    flush_dead_slots(everything);
    for (int v = 0; v <= view_high; v++)
        memset(hash_table(v), 0, HASH_BYTES);
    memset(cfg.priv + OFF_FEX_L1, 0, MAX_VCPUS * FEX_L1_BYTES);
    memset(hash_slots_used, 0, sizeof hash_slots_used);
    membership_clear_all(); // Both full and private-part flushes empty ALL view hashes before any block index is reused.
    // Return the reused span to zeros (UDF). A core may prefetch past the
    // cursor before the next translation lands there, and with old code left
    // in place that stale fetch would run silently. A zero traps, and the
    // monitor retries it once after synchronizing.
    if (uframe_priv_rips)
        memset(uframe_priv_rips, 0, UFRAME_PRIV_CAP * sizeof(u64));
    clear_code(cc_base + CC_PART2_WORD, cc_cursor[1]);
    clear_code(cc_base + CC_T2_WORD1, cc_t2_cursor[1]);
    if (everything) {
        if (p0_ring_enabled) {
            for (u32 s = 0; s < P0_SLOTS; s++)
                clear_code(cc_base + engine_p0_slot_word_base(s), p0_cc_cursor[s]);
        } else {
            clear_code(cc_base, cc_cursor[0]);
        }
        clear_code(cc_base + CC_T2_WORD0, cc_t2_cursor[0]);
    }
    cc_cursor[1] = cc_base + CC_PART2_WORD;
    hblock_count[1] = 0;
    pc_map_used[1] = (OFF_PCMAP2 - OFF_PCMAP) / sizeof(PcMap);
    read_copied[1] = READ_COPY_BYTES / 2;
    __atomic_store_n(&ctx_ptr->block_count_private, 0ULL, __ATOMIC_RELEASE);
    cc_t2_cursor[1] = cc_base + CC_T2_WORD1;
    t2_block_cnt[1] = 0;
    t2_pcmap_used[1] = T2_PCMAP_ENTRIES;
    __atomic_store_n(&ctx_ptr->t2_block_count[1], 0ULL, __ATOMIC_RELEASE);
    if (everything) {
        if (frame_first_cr3) memset(frame_first_cr3, 0, (cfg.ram_size >> 12) * sizeof(u32));
        if (aot_cache)
            aot_clear_frame_hashes(aot_cache);
        stats.cache_resets++;
        cc_cursor[0] = cc_base;
        hblock_count[0] = 0;
        pc_map_used[0] = 0;
        read_copied[0] = 1;
        __atomic_store_n(&ctx_ptr->block_count, 0ULL, __ATOMIC_RELEASE);
        p0_cur_slot = 0;
        p0_gen_seq = 1;
        p0_ring_need_evict = false;
        for (u32 s = 0; s < P0_SLOTS; s++) {
            p0_cc_cursor[s] = cc_base + engine_p0_slot_word_base(s);
            p0_block_count[s] = 0;
            p0_pcmap_used[s] = s * P0_PCMAP_PER_SLOT;
            p0_slot_gen[s] = s == 0 ? 1ULL : 0ULL;
            __atomic_store_n(&ctx_ptr->p0_slot_gen[s], p0_slot_gen[s], __ATOMIC_RELEASE);
            __atomic_store_n(&ctx_ptr->p0_slot_block_count[s], 0ULL, __ATOMIC_RELEASE);
        }
        cc_t2_cursor[0] = cc_base + CC_T2_WORD0;
        t2_block_cnt[0] = 0;
        t2_pcmap_used[0] = 0;
        __atomic_store_n(&ctx_ptr->t2_block_count[0], 0ULL, __ATOMIC_RELEASE);
        pic_reset_all();
        t2_extra_watch_clear_locked(true, -1, true);
        tr_ic_site_clear_all();
        tr_code_page_clear_all();
        if (cfg.priv && cfg.ram_size > 0)
            memset(cfg.priv + OFF_SMC_MAX, 0, cfg.ram_size >> 12);
        u64 ep0 = t2_epoch[0], ep1 = t2_epoch[1];
        pthread_mutex_unlock(&t2_pub_lock);
        t2_on_flush(true, -1, true, ep0, ep1);
        return;
    }
    pic_reset_part1();
    t2_extra_watch_clear_locked(false, -1, true);
    tr_ic_site_clear_all();
    stats.cache_private_resets++;
    // The shared part stays, and finds its way back onto what was just emptied. Its dead blocks stay off, as a kill took them.
    if (p0_ring_enabled) {
        for (u32 s = 0; s < P0_SLOTS; s++) {
            u32 base = s * P0_BLOCKS_PER_SLOT;
            for (u32 i = 0; i < p0_block_count[s]; i++) {
                u32 idx = base + i;
                HostBlock *hb = &hblocks[idx];
                if (hb->dead) {
                    hb->on_frame = hb->on_page = hb->on_view = false;
                    continue;
                }
                link_block(idx);
                if (hb->registered)
                    map_insert((int)hb->view, hb->rip, idx + 1);
            }
        }
    } else {
        for (u32 idx = 0; idx < hblock_count[0]; idx++) {
            HostBlock *hb = &hblocks[idx];
            if (hb->dead) {
                hb->on_frame = hb->on_page = hb->on_view = false;
                continue;
            }
            link_block(idx);
            if (hb->registered)
                map_insert((int)hb->view, hb->rip, idx + 1);
        }
    }
    u64 ep0 = t2_epoch[0], ep1 = t2_epoch[1];
    pthread_mutex_unlock(&t2_pub_lock);
    t2_on_flush(false, -1, false, ep0, ep1);
}

TrStats tr_stats(void) {
    TrStats out = stats;
    if (aot_cache) {
        AotStats as = aot_get_stats(aot_cache);
        out.aot_enabled = as.enabled;
        out.aot_loaded = as.loaded_from_disk;
        out.aot_loaded_t2 = as.loaded_t2_from_disk;
        out.aot_lookups = as.lookups;
        out.aot_hits_t1 = as.hits_t1;
        out.aot_hits_t2 = as.hits_t2;
        out.aot_misses = as.misses;
        out.aot_reloc_failures = as.reloc_failures;
        out.aot_eager_cc_links = as.eager_cc_links;
        out.aot_recorded_t1 = as.recorded_t1;
        out.aot_recorded_t2 = as.recorded_t2;
        out.aot_saves_ok = as.saves_ok;
        out.aot_saved_bytes = as.saved_bytes_last;
        out.aot_reloc_ns = as.reloc_ns_total;
    }
    return out;
}

