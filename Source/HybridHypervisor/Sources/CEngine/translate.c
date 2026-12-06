// Block builder: decodes x86 into a superblock, runs flag liveness, emits AArch64 and side exits, and owns block bookkeeping.
#include <libkern/OSCacheControl.h>
#include <mach/mach_time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include "tr_internal.h"

#define MAX_INSNS 96
#define MAX_PENDING (MAX_INSNS * 2)
#define MAP_BITS 22
#define MAP_SIZE (1u << MAP_BITS)

u32 *tr_cc;
bool tr_precise_flags, tr_has_tzcnt, tr_hybrid, tr_no_bulk_rep;
u32 tr_x87_stubs_mask;
bool tr_x87_turbo;
bool tr_fpcr_merges_scalar;
bool tr_profile_shift_helpers;
bool tr_inline_shr8;
bool tr_page_rep;
int tr_cpl;
bool tr_compat;
u64 tr_stub_lookup, tr_stub_ret_miss, tr_stub_pushf, tr_stub_sahf;

static TrConfig cfg;
static u32 *cc_base;
static u64 cc_limit;
static BlockEntry *block_table;
static PcMap *pc_map;
// The code cache has two parts, each with its share of the block table and pc maps. Shared domains go in the first: the kernel and system libraries, which every
// process needs and which live long. Blocks of one view go in the second, and most die with their process. Links join blocks of one key, so none crosses between
// the parts, and the second can reset alone without taking the first with it.
#define PCMAP_ENTRIES (PCMAP_BYTES / sizeof(PcMap))
// Part 1 is a pool of fixed 1 MiB chunks. Each chunk owns its code span, its block table slice (slot 0 is a
// published header, so 4095 blocks) and its pc map slice. A view owns a list of chunks and writes only in
// its own, so dropping the view returns its chunks to the pool for another view, without a global reset.
#define P1_CHUNKS 118
#define CHUNK_WORDS (1u << 18)
#define CHUNK_BYTES (CHUNK_WORDS * 4u)
#define BLOCKS_PER_CHUNK CC_CHUNK_BLOCKS
#define MAPS_PER_CHUNK CC_CHUNK_MAPS
#define P1_HEADROOM_WORDS (0x10000u / 4u) // a block may start only with 64 KiB of chunk left
#define P1_BLOCK_TABLE_BASE ((OFF_BLOCKS2 - OFF_BLOCKS) / sizeof(BlockEntry))
#define P1_MAP_BASE ((u32)((OFF_PCMAP2 - OFF_PCMAP) / sizeof(PcMap)))
#define P1_CHUNK_CC(chunk) (cc_base + CC_PART2_WORD + (u32)(chunk) * CHUNK_WORDS)
#define P1_CHUNK_BLOCKS(chunk) (block_table + P1_BLOCK_TABLE_BASE + (u32)(chunk) * BLOCKS_PER_CHUNK)
#define P1_CHUNK_MAP_INDEX(chunk) (P1_MAP_BASE + (u32)(chunk) * MAPS_PER_CHUNK)
#define P1_TAIL_WORDS 8u // most words tr_lookup_tail emits: movimm 4, preserve LR, bl, restore, br
#define P1_CHUNK_FREE 0xFFFFu // chunk_view: no owner
#define P1_CHUNK_NONE 0xFFFFu // chunk_next and view_first_chunk: no chunk
_Static_assert(P1_CHUNKS == CC_CHUNKS && CHUNK_WORDS == CC_CHUNK_WORDS && BLOCKS_PER_CHUNK == CC_CHUNK_BLOCKS &&
               MAPS_PER_CHUNK == CC_CHUNK_MAPS,
               "the ABI's chunk geometry must match the translator's");
_Static_assert((u64)P1_CHUNKS * BLOCKS_PER_CHUNK <= BLOCKS_MAX, "part 1's chunk tables must fit its block table");
_Static_assert((u64)P1_CHUNKS * MAPS_PER_CHUNK <= PCMAP_ENTRIES, "part 1's chunk pc maps must fit its map region");
static u32 pc_map_used; // part 0 only: part 1 counts per chunk
static u32 *cc_cursor; // part 0 only
static u32 chunk_cursor[P1_CHUNKS]; // words written in each part 1 chunk
static u32 chunk_map_used[P1_CHUNKS]; // pc map entries written in each chunk's slice
static u32 chunk_block_used[P1_CHUNKS]; // block table entries written after each chunk's header
// Part 1 is a per-view arena: each view owns a list of chunks. A chunk starts free; tr_view_drop returns its
// chunks to the pool, so user-code churn reclaims code and metadata without a global reset.
static u16 chunk_view[P1_CHUNKS]; // the owning view, or P1_CHUNK_FREE
static u16 chunk_next[P1_CHUNKS]; // the next chunk of the same view, or P1_CHUNK_NONE
static u16 view_first_chunk[MAX_VIEWS]; // the first chunk of a view, or P1_CHUNK_NONE
static u16 view_chunk_count[MAX_VIEWS]; // chunks linked to a view
static u32 p1_chunk_count; // 118, or fewer when ENGINE_CC_BYTES shrinks the cache for tests
static u16 p1_emergency = P1_CHUNK_NONE; // one free chunk held back for a spill's continuation chunk
static u64 view_p1_bytes[MAX_VIEWS]; static u64 p0_code_bytes;
static u32 view_p1_blocks[MAX_VIEWS];
// Part 0 spill. P1 chunk i is congruent with part 0 words [i*CHUNK_WORDS, +CHUNK_WORDS). Part 0's own code and
// its append-only table/map grow upward, so a spill reserves its whole code slot by moving the part 0 cursor past
// it, and carves variable metadata slices from the top of the part 0 table and pc map. p0_table_limit and
// p0_map_limit stop normal part 0 blocks short of the slices; part_full(0) consults both.
static u32 p0_table_top, p0_table_limit; // low boundary of the spill table slices, then of normal part 0 tables
static u32 p0_map_top, p0_map_limit;
static u32 p0_spill_count; // live SLOT_SPILL slices, for freeing the reserved metadata region
static u16 view_spill_first[MAX_VIEWS]; // chunks of a view copied to part 0, no longer written
static u16 view_spill_count[MAX_VIEWS];
static u16 view_gen[MAX_VIEWS]; // generation of the chunks a view is writing now; a spill makes a new one
static u32 chunk_spill_words[P1_CHUNKS]; // the part 0 copy's length, kept after the part 1 chunk returns to the pool
static u32 chunk_spill_table[P1_CHUNKS]; // its part 0 table slice size
static u32 chunk_spill_maps[P1_CHUNKS]; // its part 0 pc map slice size
static bool chunk_spill_retired[P1_CHUNKS]; // the part 1 chunk still holds a live spill's old code
// Part 0 direct chunks: a view that has no part 1 chunk left, and no continuation to take, writes new blocks
// into a free part 0 1 MiB slot with a metadata slice of its own. The slot stays below the append-only part 0
// cursor, so ordinary part 0 appends (and a later spill's congruent slot) never land inside it. These are not
// spill copies: the code is written there in the first place, with the part 0 stubs in reach.
static u16 view_p0_direct[MAX_VIEWS]; // the view's current writable P0-direct slot, or P1_CHUNK_NONE
static u32 p0d_cursor[CC_CHUNKS]; // words written in the slot's code arena
static u32 p0d_map_used[CC_CHUNKS]; // pc map entries written in its slice
static u32 p0d_block_used[CC_CHUNKS]; // block table entries written after its header
static u32 p0d_table_base[CC_CHUNKS]; // its table slice's first BlockEntry index
static u32 p0d_map_base[CC_CHUNKS]; // its pc map slice's first PcMap index
// One spill is in flight at a time: the ack protocol has one epoch and one pin generation.
// Published under the translator lock; the waits poll it without that lock.
typedef struct {
    bool active, poisoned;
    int view;
    u16 old_gen, new_gen;
    u32 n;
    u32 chunks[P1_CHUNKS];
    EngineCtx *self;
    u64 phase1, phase2;
} P0SpillFlight;
static P0SpillFlight p0_flight;
static u64 p0_spill_epoch_serial;
int cur_part;
static EngineCtx *ctx_ptr;
static void code_published(void);
static void clear_code(u32 *from, u32 *to);
static void hash_empty(int view);
static u32 hash_slots_used[MAX_VIEWS];
static void p0_flight_cancel(void);
static void spill_set_active(u32 active);

typedef struct {
    u64 rip;
    u32 view;
    u32 entry_word; // arm_off: the part 0 copy after a spill, otherwise the only copy
    u32 old_entry_word; // arm_off of the part 1 copy after a spill, ~0u when there is none
    u64 frame[2]; // ~0 when unused
    u32 next_on_frame[2]; // block index + 1
    u32 next_on_page[2]; // block index + 1: the x86 pages it was read from, for a change to their mappings
    u32 next_in_view; // block index + 1: blocks of one view, not of a shared kernel domain
    bool dead, registered;
    // For reuse. Only a block on one frame is ever reused, so the chains here are its first ones.
    bool on_frame, on_page, on_view, compat;
    u8 cpl;
    u16 read_off, read_bytes; // what translating it read of its frame, a copy of which is at read_copy. 0 bytes: never reused
    u32 read_copy;
    u32 first_word; // its entry word, which a kill overwrites
} HostBlock;
static HostBlock *hblocks;
static u32 hblock_count[2];
// Only domain blocks (part 0) need this sidecar: 32 bytes * BLOCKS_MAX = 16 MiB, allocated only for the prototype.
// Bits are a superset: replacement, forgetting and view reuse may leave stale bits, never omit a published target.
static u64 (*shared_hash_views)[MAX_VIEWS / 64];
#define BLOCK_BASE(part) ((part) ? BLOCKS_MAX : 0)
#define KEY_PART(key) (((key) & KEY_DOMAIN) ? 0 : 1)
static u32 *frame_head; // per GPA frame: block index + 1
// Per guest 4 KiB frame: first CR3 PFN seen executing CPL=3 code from this frame, or FRAME_SHARED_BIT
// once >= 2 distinct address spaces have executed it (promotes shared Windows DLL pages to KEY_PFN_USER).
#define FRAME_SHARED_BIT 0x80000000u
static u32 *frame_first_cr3;
static u64 frame_first_cr3_count;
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

static const char *stop_reasons[4096];
static u32 stop_reason_count;

u64 tr_cc_va(const u32 *p) { return PRIV_VA + OFF_CC + (u64)((const u8 *)p - (const u8 *)cc_base); }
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
static void map_insert(int view, u64 rip, u32 block) {
    for (u32 h = map_hash(view, rip);; h = (h + 1) & (MAP_SIZE - 1)) {
        MapEntry *e = &block_map[h];
        if (!e->block || e->block == ~0u) {
            e->rip = rip;
            e->view = (u32)view;
            e->block = block;
            return;
        }
    }
}
static void map_remove(int view, u64 rip) {
    for (u32 h = map_hash(view, rip);; h = (h + 1) & (MAP_SIZE - 1)) {
        MapEntry *e = &block_map[h];
        if (!e->block)
            return;
        if (e->block != ~0u && e->rip == rip && e->view == (u32)view) {
            e->block = ~0u;
            return;
        }
    }
}

static u8 *ram_at(u64 gpa) { return cfg.ram + (cfg.ram_below_4g && gpa >= 1ULL << 32 ? gpa - (1ULL << 32) + cfg.ram_below_4g : gpa); }
static bool is_ram(u64 gpa) { return gpa < cfg.ram_size && (cfg.priv[OFF_PAGEINFO + (gpa >> 12)] & PI_RAM); }

// Ring-0 code in the high half is shared by every address space that reaches it through the same PML4 entry target: an x86 kernel keeps
// those entries identical, and a change to them invalidates through the page-table write path. Everything else belongs to one view.
#define KEY_DOMAIN 0x40000000
static int view_high;
// A rip under a page directory that several address spaces share maps the same bytes in all of them, so one translation serves them all. The last page stays out,
// as a block starting there could run into the next directory.
static int shared_user_key(u64 cr3, int cpl, u64 rip) {
    bool compat = tr_compat && engine_shared_compat_address(rip);
    if ((cpl != 3 && !(compat && cpl == 0)) || !ctx_ptr->shared_dir_count ||
        (!compat && (tr_compat || rip < SHARED_USER_BASE || rip >= SHARED_USER_END - 4096)))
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
    for (u32 i = 0; i < ctx_ptr->shared_dir_count; i++)
        if (ctx_ptr->shared_dirs[i] == directory)
            return compat ? (int)(0xC0000000u | i) : KEY_DOMAIN | (int)((directory >> 12) & 0x3FFFFFFF);
    return 0;
}

static u64 walk_cr3;
static int walk_cpl;
static bool fetch_walk(u64 va, u64 *gpa);

static int pfn_user_key(u64 cr3, int cpl, u64 rip) {
    if (!cfg.share_user_pfn || cpl != 3 || !frame_first_cr3)
        return 0;
    walk_cr3 = cr3;
    walk_cpl = cpl;
    u64 gpa = 0;
    if (!fetch_walk(rip, &gpa) || !is_ram(gpa))
        return 0;
    u64 pfn = gpa >> 12;
    if (pfn >= frame_first_cr3_count || pfn > 0x00FFFFFFULL)
        return 0;
    u32 tag = (u32)((cr3 >> 12) & 0x7FFFFFFFu);
    if (!tag)
        tag = 1;
    u32 seen = frame_first_cr3[pfn];
    if (!seen) {
        frame_first_cr3[pfn] = tag;
        return 0;
    }
    if (seen == tag)
        return 0;
    if (!(seen & FRAME_SHARED_BIT))
        frame_first_cr3[pfn] = FRAME_SHARED_BIT;
    return (int)(KEY_PFN_USER | (tr_compat ? KEY_PFN_COMPAT : 0u) | (u32)pfn);
}

static int block_key(int view, u64 cr3, int cpl, u64 rip, bool single) {
    if (cpl == 0 && (rip >> 47)) {
        u64 table = cr3 & 0x000FFFFFFFFFF000ULL;
        if (is_ram(table)) {
            u64 e = *(u64 *)(ram_at(table) + ((rip >> 39) & 0x1ff) * 8);
            return KEY_DOMAIN | (int)((e >> 12) & 0x3FFFFFFF);
        }
    }
    int shared = shared_user_key(cr3, cpl, rip);
    if (shared)
        return shared;
    if (!single) {
        int pfn_shared = pfn_user_key(cr3, cpl, rip);
        if (pfn_shared)
            return pfn_shared;
    }
    return view;
}

// ---- Guest memory, host's read-only view ----
#define X_P 1ULL
#define X_US 4ULL
#define X_PS 0x80ULL
#define X_NX (1ULL << 63)
#define X_ADDR 0x000FFFFFFFFFF000ULL

// Instruction-fetch walk. Returns false for anything that would be a fetch fault. Permission intersection as the monitor does it.
static bool fetch_walk(u64 va, u64 *gpa) {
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

static u64 fetch_lo, fetch_hi; // all a translation has read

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

// A translation that declines for a controlled reset must not leave an open capture. Count the attempt as
// unavailable, so the opt-in census still pairs every begin with exactly one finish.
static void compile_inputs_abandon(void) {
    compile_inputs_reject(TR_CI_UNAVAILABLE);
    compile_inputs_finish();
}

int tr_fetch(u64 va, u8 *out, int n) {
    int got = 0;
    if (cfg.profile_compile_inputs)
        compile_inputs_request(va, n);
    if (va < fetch_lo)
        fetch_lo = va;
    if (va + (u64)n > fetch_hi)
        fetch_hi = va + (u64)n;
    while (got < n) {
        u64 gpa;
        if (!fetch_walk(va + got, &gpa)) {
            compile_inputs_reject(TR_CI_PARTIAL);
            return got;
        }
        int chunk = 4096 - (int)((va + got) & 0xfff);
        if (chunk > n - got)
            chunk = n - got;
        memcpy(out + got, ram_at(gpa), chunk);
        if (cfg.profile_compile_inputs)
            compile_inputs_read(va + got, out + got, chunk, gpa);
        got += chunk;
    }
    return got;
}

// With several vCPUs a block is found the moment it exists, by vCPUs that may already have seen a later store. So its bytes must be read
// protected. A writer clears the mark before it takes the translator lock to kill, so a mark seen here means any later store kills what this reads.
static bool frame_unprotected(u64 va, u64 *frame) {
    u64 gpa;
    if (ctx_ptr->vcpu_count < 2 || !fetch_walk(va, &gpa))
        return false;
    *frame = gpa & ~0xfffULL;
    return !(__atomic_load_n(&cfg.priv[OFF_PAGEINFO + (gpa >> 12)], __ATOMIC_ACQUIRE) & PI_CODE);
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
    else
        x86_decode(rip, out);
}

static int flags_needed_at(u64 rip, u64 page, int depth, const Insn *block, int count) {
    int need = 0, written = 0;
    for (int i = 0; i < 16; i++) {
        if ((rip & ~0xfffULL) != page || ((rip + 15) & ~0xfffULL) != page)
            return need | (F_ARITH & ~written);
        Insn in;
        flags_decode(rip, &in, block, count);
        need |= insn_reads(&in) & ~written;
        written |= in.writes;
        if ((written & F_ARITH) == F_ARITH)
            return need;
        if (in.op == OP_JCC) {
            if (!depth)
                return need | (F_ARITH & ~written);
            return need | ((flags_needed_at(in.target, page, depth - 1, block, count) | flags_needed_at(in.next, page, depth - 1, block, count)) & ~written);
        }
        if (in.op == OP_JMP) {
            rip = in.target;
            continue;
        }
        if (insn_is_terminator(&in) || in.op == OP_CALL || in.op == OP_CALLI || in.op == OP_JRCXZ)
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
static Pending pend[MAX_PENDING];
static int pend_count;

void emit_stop(u64 rip, const char *why) {
    compile_inputs_reject(TR_CI_UNSUPPORTED);
    (void)rip;
    u32 idx = stop_reason_count;
    for (u32 i = 0; i < stop_reason_count; i++)
        if (stop_reasons[i] == why || !strcmp(stop_reasons[i], why)) {
            idx = i;
            break;
        }
    if (idx == stop_reason_count && stop_reason_count < 4096)
        stop_reasons[stop_reason_count++] = why;
    svc(SVC_STOP);
    E(idx);
}

const char *tr_stop_reason(uint32_t index) { return index < stop_reason_count ? stop_reasons[index] : "?"; }

static void add_pending(u32 *site, u64 target, int kind, int form) {
    pend[pend_count].site = site;
    pend[pend_count].target = target;
    pend[pend_count].kind = kind;
    pend[pend_count].form = form;
    pend_count++;
}

bool tr_can_add_pending(void) { return pend_count < MAX_PENDING - 4; }
void tr_add_pending(u32 *site, u64 target, int kind, int form) { add_pending(site, target, kind, form); }

// Reserves a b.cond/cbz/b word to be resolved to a stub at the block end.
static void stub_lit(u64 target) {
    E((u32)target);
    E((u32)(target >> 32));
}

static void emit_indirect_tail(void) {
    // x16 holds the x86 target. Lookup returns the translation in x22, and the branch stays here so that each site has
    // its own predictor entry.
    bl_rel((int)((i64)(STUB(tr_stub_lookup) - tr_cc_va(tr_cc)) / 4));
    br(S2);
}

static const Insn *block_insns;
static u32 *insn_arm[MAX_INSNS];
static int insn_total;

// If target is an instruction already emitted in this block, returns where.
static u32 *internal_target(u64 target, int upto) {
    for (int i = 0; i <= upto && i < insn_total; i++)
        if (block_insns[i].rip == target)
            return insn_arm[i];
    return NULL;
}

static void emit_monitor_op(const Insn *in);

static void emit_control(const Insn *in, int idx, int live_after) {
    switch (in->op) {
        case OP_JCC: {
            u32 *back = internal_target(in->target, idx);
            int acc = x86_to_arm_cc[in->cc];
            if (acc < 0) {
                emit_parity(S4);
                if (back) {
                    cbz(in->cc == 10, 0, S4, (int)(back - tr_cc));
                } else {
                    add_pending(tr_cc, in->target, SVC_JCC, 0);
                    cbz(in->cc == 10, 0, S4, 0);
                }
            } else if (back) {
                b_cond(acc, (int)(back - tr_cc));
            } else {
                add_pending(tr_cc, in->target, SVC_JCC, 0);
                b_cond(acc, 0);
            }
            break;
        }
        case OP_JRCXZ: {
            u32 *back = internal_target(in->target, idx);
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
                if (!back)
                    add_pending(tr_cc, in->target, SVC_JCC, 0);
                cbz(sub >= 2, 0, S0, back ? (int)(back - tr_cc) : 0);
                if (over)
                    *over |= ((u32)(tr_cc - over) & 0x7ffff) << 5;
                break;
            }
            if (sub >= 2)
                add_imm(sf, 1, 0, 1, 1, 1);
            if (sub == 0 || sub == 1) {
                if (!back)
                    add_pending(tr_cc, in->target, SVC_JCC, 0);
                cbz(0, sub == 1 ? 0 : 1, 1, back ? (int)(back - tr_cc) : 0);
            } else if (sub == 2) {
                if (!back)
                    add_pending(tr_cc, in->target, SVC_JCC, 0);
                cbz(1, sf, 1, back ? (int)(back - tr_cc) : 0);
            } else {
                u32 *over = tr_cc;
                b_cond(sub == 3 ? 1 : 0, 0); // loope leaves when ZF is clear, loopne when it is set
                if (!back)
                    add_pending(tr_cc, in->target, SVC_JCC, 0);
                cbz(1, sf, 1, back ? (int)(back - tr_cc) : 0);
                *over |= ((u32)(tr_cc - over) & 0x7ffff) << 5;
            }
            break;
        }
        case OP_JMP: {
            u32 *back = internal_target(in->target, idx);
            if (back) {
                b_rel((int)(back - tr_cc));
            } else {
                add_pending(tr_cc, in->target, SVC_DIRECT, 1);
                b_rel(0);
            }
            break;
        }
        case OP_CALL: {
            // Guest push first (it can fault), shadow pair next, then a real bl so that the matching ret is predicted.
            movimm(S0, in->next);
            if (tr_compat)
                E(0xB8000C00u | ((u32)-4 & 0x1ff) << 12 | 4 << 5 | S0);
            else
                E(0xF8000C00u | ((u32)-8 & 0x1ff) << 12 | 4 << 5 | S0);
            adr_words(S1, 3);
            E(0xA9800000u | ((u32)-2 & 0x7f) << 15 | S1 << 10 | RS << 5 | S0); // stp x16, x17, [x26, #-16]!
            add_pending(tr_cc, in->target, SVC_CALL, 1);
            bl_rel(0);
            break;
        }
        case OP_CALLI: {
            if (in->rm_reg)
                mov_reg(1, S0, in->rm);
            else
                ldst(1, in->sz, S0, addr_prepare(in, in->sz));
            movimm(S1, in->next);
            if (tr_compat)
                E(0xB8000C00u | ((u32)-4 & 0x1ff) << 12 | 4 << 5 | S1);
            else
                E(0xF8000C00u | ((u32)-8 & 0x1ff) << 12 | 4 << 5 | S1);
            adr_words(AD, 4);
            E(0xA9800000u | ((u32)-2 & 0x7f) << 15 | AD << 10 | RS << 5 | S1);
            bl_rel((int)((i64)(STUB(tr_stub_lookup) - tr_cc_va(tr_cc)) / 4));
            E(0xD63F0000u | S2 << 5); // blr x22
            // landing pad: the next instruction (adr above counts from the adr: push, stp, bl, blr, then here)
            break;
        }
        case OP_JMPI:
            if (in->rm_reg)
                mov_reg(1, S0, in->rm);
            else
                ldst(1, in->sz, S0, addr_prepare(in, in->sz));
            emit_indirect_tail();
            break;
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
            if (cfg.no_return_prediction) { // the guest's value decides, by lookup
                b_rel((int)((i64)(STUB(tr_stub_ret_miss) - tr_cc_va(tr_cc)) / 4));
                break;
            }
            E(0xA8C00000u | 2 << 15 | LR << 10 | RS << 5 | S1); // ldp x17, x30, [x26], #16
            logic_reg(1, 2, 0, S1, S1, S0);
            cbz(1, 1, S1, 2);
            ret_reg(LR);
            b_rel((int)((i64)(STUB(tr_stub_ret_miss) - tr_cc_va(tr_cc)) / 4));
            break;
        }
        default:
            break;
    }
    (void)live_after;
}

// Patch helper: resolves a forward reference.
static void fix(u32 *site, int form, u32 *to) {
    i64 d = to - site;
    if (form == 0)
        *site = (*site & ~(0x7ffffu << 5)) | ((u32)d & 0x7ffff) << 5;
    else
        *site = (*site & 0xFC000000u) | ((u32)d & 0x3ffffff);
}

// The last chunk of the pool is cut where ENGINE_CC_BYTES ends, so a test's byte budget still shrinks the cache
// instead of rounding up to a whole MiB.
static u32 chunk_words(u32 chunk) {
    u64 start = (u64)chunk * CHUNK_WORDS, end = start + CHUNK_WORDS, limit = (cc_limit + 3) / 4;
    if (end > limit)
        end = limit;
    return end > start ? (u32)(end - start) : 0;
}

// Room for one more block in a part 1 chunk, including the 64 KiB the block may grow into.
static bool chunk_has_room(u32 chunk) {
    u32 words = chunk_words(chunk);
    return words >= P1_HEADROOM_WORDS && chunk_cursor[chunk] <= words - P1_HEADROOM_WORDS &&
           chunk_map_used[chunk] + MAX_INSNS <= MAPS_PER_CHUNK && chunk_block_used[chunk] < BLOCKS_PER_CHUNK - 1;
}

// The first chunk of this view that can still take a block. Views keep a list, so a view never writes into
// another view's chunk.
static int p1_owned_chunk_with_room(u32 view) {
    if (view >= MAX_VIEWS)
        return -1;
    for (u32 chunk = view_first_chunk[view]; chunk != P1_CHUNK_NONE; chunk = chunk_next[chunk])
        if (chunk_has_room(chunk))
            return (int)chunk;
    return -1;
}

// A free chunk the pool may hand out. When P0-direct holds the congruent part 0 slot, handing that part 1
// chunk out would make it unspillable, so the slot reservation withholds the chunk too. (A live SLOT_SPILL is
// not excluded: the chunk may be reused, it just cannot be spilled again while the older part 0 copy still
// names it, which is the pre-existing rule.)
static bool p1_chunk_available(u32 chunk) {
    if (chunk >= p1_chunk_count || chunk_view[chunk] != P1_CHUNK_FREE || !chunk_has_room(chunk))
        return false;
    CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
    return SLOT_KIND(&dir[chunk]) != SLOT_P0DIRECT;
}

// A normally allocatable free chunk that can still take a block. The emergency chunk is not one: it is the
// pool's reservation, handed out only by a spill that has nowhere else for the view to continue.
static bool p1_has_free_chunk(void) {
    for (u32 chunk = 0; chunk < p1_chunk_count; chunk++)
        if (chunk != p1_emergency && p1_chunk_available(chunk))
            return true;
    return false;
}

// Publishes part 1's free chunk count and the 256-bit mask of chunk-holding views onto c0 so the monitor
// can proactively evict LRU idle/dead views before the pool fills and forces a global reset.
static void p1_publish_pressure(void) {
    if (!ctx_ptr)
        return;
    u32 free_chunks = 0;
    for (u32 chunk = 0; chunk < p1_chunk_count; chunk++) {
        if (chunk != p1_emergency && p1_chunk_available(chunk))
            free_chunks++;
    }
    u64 mask[4] = {0, 0, 0, 0};
    for (u32 view = 0; view < MAX_VIEWS; view++) {
        if (view_chunk_count[view])
            mask[view >> 6] |= 1ULL << (view & 63);
    }
    for (u32 w = 0; w < 4; w++)
        __atomic_store_n(&ctx_ptr->p1_chunk_views[w], mask[w], __ATOMIC_RELEASE);
    __atomic_store_n(&ctx_ptr->p1_free_chunks, free_chunks, __ATOMIC_RELEASE);
}

// Links a pristine free chunk to the view, at the head of its list.
static int p1_link_chunk(u32 view, u32 chunk, u16 gen) {
    if (view >= MAX_VIEWS || !p1_chunk_available(chunk))
        return -1;
    chunk_view[chunk] = (u16)view;
    chunk_next[chunk] = view_first_chunk[view];
    view_first_chunk[view] = (u16)chunk;
    view_chunk_count[view]++;
    // The generation a vCPU pins while running this chunk. It changes only when a spill moves
    // the view to a new generation, so an old chunk and its part 0 copy stay distinguishable.
    CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
    CodeSlot *s = &dir[CC_CHUNKS + chunk];
    s->addr = SLOT_ADDR(OFF_BLOCKS2 + (u64)chunk * CC_CHUNK_BLOCKS * sizeof(BlockEntry),
                        OFF_PCMAP2 + (u64)chunk * CC_CHUNK_MAPS * sizeof(PcMap));
    __atomic_store_n(&s->meta, SLOT_META(SLOT_P1, view, gen), __ATOMIC_RELEASE);
    p1_publish_pressure();
    return (int)chunk;
}

static int p1_take_free_chunk(u32 view) {
    if (view >= MAX_VIEWS)
        return -1;
    for (u32 chunk = 0; chunk < p1_chunk_count; chunk++) {
        if (chunk == p1_emergency || !p1_chunk_available(chunk))
            continue;
        if (p1_link_chunk(view, chunk, view_gen[view]) >= 0)
            return (int)chunk;
    }
    return -1;
}

// The emergency chunk is the view's post-spill continuation, so it is linked under the generation the view's new
// code will run in, not the generation being retired.
static int p1_take_emergency_chunk(u32 view, u16 gen) {
    if (p1_emergency == P1_CHUNK_NONE)
        return -1;
    u32 chunk = p1_emergency;
    p1_emergency = P1_CHUNK_NONE;
    return p1_link_chunk(view, chunk, gen);
}

// A view can reach the translator with nothing left to spill: every chunk it had was already retired by an
// earlier spill (so it is no longer in the view's write list), or it never got one. There is no copy to make,
// but the view still needs somewhere to continue. A normally free chunk comes first, the reserved emergency is
// the fallback. Nothing is retired here, so the chunk joins the view at its current generation.
static int p1_take_empty_view_continuation(u32 view) {
    if (view >= MAX_VIEWS || view_first_chunk[view] != P1_CHUNK_NONE)
        return -1;
    int chunk = p1_take_free_chunk(view);
    if (chunk < 0)
        chunk = p1_take_emergency_chunk(view, view_gen[view]);
    return chunk;
}

// A chunk already owned by this view comes first; only then does the view take a free one.
static int p1_pick_chunk(u32 view) {
    int owned = p1_owned_chunk_with_room(view);
    return owned >= 0 ? owned : p1_take_free_chunk(view);
}

static bool p1_has_room_for_view(u32 view) {
    return p1_owned_chunk_with_room(view) >= 0 || p1_has_free_chunk();
}

// Keep the highest free chunk out of normal allocation. A one-chunk pool has nothing to hold back: its only
// chunk is the spill's own continuation once the old generation is reclaimed.
static void p1_reserve_emergency(void) {
    if (p1_emergency != P1_CHUNK_NONE || p1_chunk_count < 2)
        return;
    for (u32 chunk = p1_chunk_count; chunk-- > 0; ) {
        if (p1_chunk_available(chunk)) {
            p1_emergency = (u16)chunk;
            return;
        }
    }
}

// After a spill, hold one of the returned chunks back as the next emergency. Do not take the view's last way to
// continue: it must still own a chunk with room or have another free chunk to take.
static void p1_refill_emergency(u32 view) {
    if (p1_emergency != P1_CHUNK_NONE || p1_chunk_count < 2)
        return;
    u32 pick = P1_CHUNK_NONE, free_count = 0;
    for (u32 chunk = 0; chunk < p1_chunk_count; chunk++) {
        if (!p1_chunk_available(chunk))
            continue;
        pick = chunk;
        free_count++;
    }
    if (pick == P1_CHUNK_NONE || (free_count < 2 && p1_owned_chunk_with_room(view) < 0))
        return;
    p1_emergency = (u16)pick;
}

// Picks the view's continuation before a spill commits. A normal free chunk is preferred and left for the
// allocator to hand out. Otherwise the view gets the emergency chunk. With neither, the reclaim of the view's
// own chunks happens before its translation resumes, so one of those chunks is the continuation.
static bool p1_spill_prepare_continuation(u32 view, u16 gen) {
    if (p1_has_free_chunk())
        return true;
    if (p1_emergency != P1_CHUNK_NONE)
        return p1_take_emergency_chunk(view, gen) >= 0;
    return true;
}

// Every chunk has its own cursor, map and block counters; the block table header is the monitor's publication
// point and must be back to zero before a new owner writes there.
static void p1_reset_allocator(void) {
    CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
    for (u32 chunk = 0; chunk < P1_CHUNKS; chunk++) {
        chunk_view[chunk] = P1_CHUNK_FREE;
        chunk_next[chunk] = P1_CHUNK_NONE;
        chunk_cursor[chunk] = 0;
        chunk_map_used[chunk] = 0;
        chunk_block_used[chunk] = 0;
        chunk_spill_words[chunk] = 0;
        chunk_spill_table[chunk] = 0;
        chunk_spill_maps[chunk] = 0;
        chunk_spill_retired[chunk] = false;
        __atomic_store_n(&((BlockChunkHeader *)P1_CHUNK_BLOCKS(chunk))->used, 0, __ATOMIC_RELEASE);
        // A spill retires its part 1 slot; the chunk is free again, so the slot names its own table and map once more.
        CodeSlot *s = &dir[CC_CHUNKS + chunk];
        s->addr = SLOT_ADDR(OFF_BLOCKS2 + (u64)chunk * CC_CHUNK_BLOCKS * sizeof(BlockEntry),
                            OFF_PCMAP2 + (u64)chunk * CC_CHUNK_MAPS * sizeof(PcMap));
        __atomic_store_n(&s->meta, SLOT_META(SLOT_P1, 0, 0), __ATOMIC_RELEASE);
    }
    for (u32 view = 0; view < MAX_VIEWS; view++) {
        view_first_chunk[view] = P1_CHUNK_NONE;
        view_chunk_count[view] = 0;
        view_spill_first[view] = P1_CHUNK_NONE;
        view_spill_count[view] = 0;
        view_gen[view] = 1; // 0 is the ordinary part 0 / unknown generation
    }
    p1_emergency = P1_CHUNK_NONE;
    p1_reserve_emergency();
    if (ctx_ptr) {
        u32 low = (cfg.p1_proactive_evict && p1_chunk_count >= 16) ? 16u : 0u;
        __atomic_store_n(&ctx_ptr->p1_evict_low, low, __ATOMIC_RELEASE);
    }
    p1_publish_pressure();
    p0_flight.active = false;
    p0_flight.poisoned = false;
    p0_flight.n = 0;
    // Every caller releases part 0 spills and P0-direct chunks before this runs (tr_flush_parked does it in
    // that order), so the reserved metadata region is whole again and ordinary part 0 appends may use it all.
    p0_table_top = p0_table_limit = (u32)BLOCKS_MAX;
    p0_map_top = p0_map_limit = (u32)PCMAP_ENTRIES;
    p0_spill_count = 0;
}

// ---- Unified code-slot directory ----
// Every code address selects a slot in this table, whichever part holds it. The
// monitor uses the same table, so metadata need not be found by guessing the part
// from the address. Part 1's slices always name their own chunk tables. Part 0's
// slices start free and become linear once a block is committed there.
static void code_dir_init(void) {
    CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
    memset(dir, 0, CODE_SLOTS * sizeof *dir);
    for (u32 chunk = 0; chunk < CC_CHUNKS; chunk++) {
        CodeSlot *s = &dir[CC_CHUNKS + chunk];
        s->addr = SLOT_ADDR(OFF_BLOCKS2 + (u64)chunk * CC_CHUNK_BLOCKS * sizeof(BlockEntry),
                            OFF_PCMAP2 + (u64)chunk * CC_CHUNK_MAPS * sizeof(PcMap));
        __atomic_store_n(&s->meta, SLOT_META(SLOT_P1, 0, 0), __ATOMIC_RELEASE);
    }
}

// Part 0 is append-only: mark every 1 MiB slice its new code reaches. A block
// may cross a slice boundary, and so may a lookup-tail append.
static void code_dir_mark_linear(u32 from, u32 to) {
    if (to <= from)
        return;
    CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
    u32 last = code_slot_index(to - 1);
    for (u32 i = code_slot_index(from); i <= last; i++) {
        CodeSlot *s = &dir[i];
        s->addr = SLOT_ADDR(OFF_BLOCKS, OFF_PCMAP);
        __atomic_store_n(&s->meta, SLOT_META(SLOT_LINEAR, 0, 0), __ATOMIC_RELEASE);
    }
}

// ---- Part 0 spill: one view's part 1 chunks copied to their congruent part 0 slots ----
// Part 1 chunk i starts at CC_PART2_WORD + i*CHUNK_WORDS; the congruent part 0 slot starts at i*CHUNK_WORDS, so a
// copied entry's arm_off only loses CC_PART2_WORD. The copied PcMaps keep their arm_word (relative to the chunk),
// and each BlockEntry's map_off is rebased onto the slice taken from the top of the part 0 pc map. The part 0 code
// cursor is append-only, so a spill reserves its whole 1 MiB slot by moving the cursor to the slot end. A FREE
// directory slot proves no part 0 block was committed inside it; code_dir_mark_linear would have made it LINEAR.
//
// Metadata is variable sized: table entries are chunk_block_used+1 (the header plus published blocks), map entries
// are chunk_map_used. Slices come off p0_table_top/p0_map_top, and p0_table_limit/p0_map_limit keep ordinary part 0
// blocks below them. A prototype does not rebuild slices around a hole: freeing a non-top slice leaves its space
// reserved until every spill is gone or the cache resets.
#define P0_SPILL_GEN 1u

static bool p0_table_room(u32 entries) {
    return p0_table_top >= entries && p0_table_top - entries >= hblock_count[0];
}

static u32 p0_table_take(u32 entries) {
    p0_table_top -= entries;
    p0_table_limit = p0_table_top;
    return p0_table_top;
}

static void p0_table_give_back(u32 base, u32 entries) {
    if (base == p0_table_top) { // the lowest slice: ordinary part 0 may grow up to it again
        p0_table_top = base + entries;
        p0_table_limit = p0_table_top;
    }
}

static bool p0_map_room(u32 entries) {
    // Leave the same instruction-boundary headroom a normal part 0 block reserves before it emits.
    return p0_map_top >= entries && p0_map_top - entries >= pc_map_used + MAX_INSNS;
}

static u32 p0_map_take(u32 entries) {
    p0_map_top -= entries;
    p0_map_limit = p0_map_top;
    return p0_map_top;
}

static void p0_map_give_back(u32 base, u32 entries) {
    if (base == p0_map_top) {
        p0_map_top = base + entries;
        p0_map_limit = p0_map_top;
    }
}

// bl reaches +/-128 MiB. Part 0's slot range is inside CC_SIZE and OFF_STUBS is at its start, so every slot in
// range passes today; the check keeps a layout change from silently publishing unreachable code.
static bool p0_in_stub_reach(u32 word) {
    i64 code = (i64)(OFF_CC / 4) + (i64)word, stubs = (i64)(OFF_STUBS / 4);
    return (code > stubs ? code - stubs : stubs - code) < (1 << 25);
}

static void p0_limits_restore(void) {
    p0_table_top = p0_table_limit = (u32)BLOCKS_MAX;
    p0_map_top = p0_map_limit = (u32)PCMAP_ENTRIES;
    p0_spill_count = 0;
}

// ---- Part 0 direct chunks: a view with no part 1 room left writes in part 0 ----
// A view that has no writable part 1 chunk and no continuation (nothing to copy, no free chunk, no emergency)
// cannot spill. Instead it gets one free part 0 1 MiB slot and a metadata slice of its own, published as
// SLOT_P0DIRECT with the view as owner. A free slot below the append-only part 0 cursor is preferred; otherwise
// the next pristine slot is reserved whole by moving the cursor past it. Either way no ordinary append can enter
// a live slot, so its blocks are ordinary part 0 code that is also a chunk: the same registration path as a
// part 1 chunk, but with part 0 cursors, pc maps and stubs. `tr_lookup_tail` appends outside it in ordinary part 0.

static u32 p0_direct_words(u32 slot) {
    u64 start = (u64)slot * CHUNK_WORDS, end = start + CHUNK_WORDS, limit = (cc_limit + 3) / 4;
    if (end > limit)
        end = limit;
    return end > start ? (u32)(end - start) : 0;
}

// Room for one more block in a P0-direct slot, including the 64 KiB the block may grow into.
static bool p0_direct_has_room(u32 slot) {
    u32 words = p0_direct_words(slot);
    return words >= P1_HEADROOM_WORDS && p0d_cursor[slot] <= words - P1_HEADROOM_WORDS &&
           p0d_map_used[slot] + MAX_INSNS <= MAPS_PER_CHUNK && p0d_block_used[slot] < BLOCKS_PER_CHUNK - 1 &&
           hblock_count[1] < BLOCKS_MAX - 2; // P0-direct blocks use the private (part 1) HostBlock pool
}

static bool p0_direct_room(u32 view) {
    if (!cfg.p0_spill || view >= MAX_VIEWS)
        return false;
    u16 slot = view_p0_direct[view];
    if (slot == P1_CHUNK_NONE)
        return false;
    CodeSlot *s = (CodeSlot *)(cfg.priv + OFF_CODE_DIR) + slot;
    return SLOT_KIND(s) == SLOT_P0DIRECT && SLOT_OWNER_META(s->meta) == view && p0_direct_has_room(slot);
}

// A P0-direct slot and the part 1 chunk with the same index are one congruent pair. This predicate names a
// slot that reserves nothing: its chunk is free, not the emergency continuation, and not a retired spill copy.
// p0_direct_find_slot tries these first; the reverse rule (p1_chunk_available withholds a chunk whose slot is
// P0DIRECT) then keeps the pair in one piece. A live chunk's slot is the finder's last resort, reported when
// taken: that view's next spill logs the busy slot and continues in direct chunks instead of resetting.
static bool p0_direct_slot_free(u32 slot) {
    if (slot >= CC_CHUNKS)
        return false;
    CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
    if (SLOT_KIND(&dir[slot]) != SLOT_FREE)
        return false;
    if (slot < p1_chunk_count && chunk_view[slot] != P1_CHUNK_FREE)
        return false;
    return slot != p1_emergency && !chunk_spill_retired[slot];
}

// A free 1 MiB slot below the append-only part 0 cursor first (a released direct slot or spill leaves exactly
// that), and only then the next free slot at or above the cursor, which the allocation reserves as a whole. In
// both cases the cursor ends at or beyond the slot's end, so no ordinary part 0 append can enter a live slot.
//
// The middle passes require a free congruent pair, which is the reservation that keeps live part 1 chunks
// spillable. When every free part 0 slot is congruent to a live chunk (a full part 1 pool), the last two passes
// take the least bad one anyway: the requesting view cannot be left without code space, and the displaced view's
// next spill reports the busy slot and falls back to a P0-direct chunk of its own (tr_spill_start/tr_spill_for).
static int p0_direct_find_slot(u32 view) {
    u32 cursor = (u32)(cc_cursor - cc_base);
    static u32 steals;
    // Six passes, cheapest reservation first: a slot outside the part 1 pool reserves nothing; then a free
    // congruent pair (the reservation that keeps a live chunk spillable); then any free slot. Each pair is
    // tried below the part 0 cursor before above it. The out-of-pool slots matter when ENGINE_CC_BYTES makes
    // the pool smaller than the code directory: taking the only chunk's slot would leave part 1 unusable.
    for (u32 pass = 0; pass < 6; pass++) {
        bool below = (pass & 1u) == 0, out = pass < 2, pair = pass < 4;
        for (u32 slot = 0; slot < CC_CHUNKS; slot++) {
            u32 words = p0_direct_words(slot), start = slot * CHUNK_WORDS, end = start + words;
            if (!words || slot == p1_emergency || (below ? end > cursor : start < cursor) ||
                (out && slot < p1_chunk_count) ||
                SLOT_KIND(&((CodeSlot *)(cfg.priv + OFF_CODE_DIR))[slot]) != SLOT_FREE ||
                (pair && !p0_direct_slot_free(slot)) ||
                !p0_in_stub_reach(start) || !p0_in_stub_reach(end - 1))
                continue;
            // A direct slot costs the pool its congruent chunk for the slot's whole life. Never spend the last
            // free usable chunk: with ENGINE_CC_BYTES=300000 the only part 0 slot is the only chunk's, and
            // reserving it would leave part 1 with nowhere to write, turning every translation into a reset.
            if (slot < p1_chunk_count && chunk_view[slot] == P1_CHUNK_FREE) {
                bool last = true, owned_elsewhere = false;
                for (u32 other = 0; other < p1_chunk_count; other++) {
                    if (other == slot)
                        continue;
                    if (other != p1_emergency && p1_chunk_available(other))
                        last = false;
                    if (chunk_view[other] != P1_CHUNK_FREE)
                        owned_elsewhere = true;
                }
                // Spending the only chunk, with no live chunk left to spill and return another, would make
                // part 1 permanently empty. Every other case has a live chunk that can free a continuation.
                if (last && !owned_elsewhere)
                    continue;
            }
            if (!pair && slot < p1_chunk_count && chunk_view[slot] != P1_CHUNK_FREE && steals++ < 5)
                fprintf(stderr,
                        "p0-direct: view %u takes part 0 slot %u from live chunk %u (owner %u); "
                        "that view's next spill will report a busy congruent slot and fall back to direct\n",
                        view, slot, slot, chunk_view[slot]);
            return (int)slot;
        }
    }
    return -1;
}

// Links a free part 0 slot to the view. The metadata slices are taken from the same reserved top region as a
// spill's, so p0_table_limit/p0_map_limit keep ordinary part 0 appends out of them. The directory generation is
// 0: a P0-direct chunk is never retired by a spill, and the monitor's pin must never mistake it for an old
// part 1 generation that is waiting for acknowledgement.
static int p0_direct_alloc(u32 view) {
    static u32 logged[3];
    if (view >= MAX_VIEWS)
        return -1;
    if (view_p0_direct[view] != P1_CHUNK_NONE && p0_direct_room(view))
        return (int)view_p0_direct[view];
    // A P0-direct slot reserves a whole 1 MiB code span and a metadata slice even when only part of it is
    // written. Cap the live slots at 3/5 of the byte budget: the rest is headroom for kernel/shared code and
    // for spills, whose congruent slots and metadata must still fit. Never fewer than one slot, so a small
    // diagnostic cache can still exercise the handoff.
    u64 budget_words = (cc_limit + 3) / 4;
    u64 cap_words = budget_words * P0_DIRECT_CAP_NUM / P0_DIRECT_CAP_DEN;
    u64 cap_slots = cap_words / CHUNK_WORDS;
    if (cap_slots < 1)
        cap_slots = 1;
    if (cap_slots > CC_CHUNKS)
        cap_slots = CC_CHUNKS;
    u64 live = stats.p0_direct_chunks >= stats.p0_direct_released
                   ? stats.p0_direct_chunks - stats.p0_direct_released
                   : 0;
    if (live >= cap_slots) {
        if (logged[1]++ < 5)
            fprintf(stderr, "p0-direct: view %u declined: %llu live slots at the %llu-slot cap "
                            "(%llu of %llu part 0 words)\n",
                    view, (unsigned long long)live, (unsigned long long)cap_slots,
                    (unsigned long long)cap_words, (unsigned long long)budget_words);
        stats.p0_direct_declines++;
        return -1;
    }
    if (!cfg.p0_spill || hblock_count[1] >= BLOCKS_MAX - 2 || !p0_table_room(CC_CHUNK_BLOCKS) ||
        !p0_map_room(CC_CHUNK_MAPS)) {
        stats.p0_direct_declines++;
        return -1;
    }
    int found = p0_direct_find_slot(view);
    if (found < 0) {
        stats.p0_direct_declines++;
        return -1;
    }
    u32 slot = (u32)found, words = p0_direct_words(slot), start = slot * CHUNK_WORDS, end = start + words;
    // Do not advance the linear cc_cursor past a high-numbered slot: linear part 0 code skips over live
    // P0-direct/spill slices via p0_linear_find() instead of leaving empty holes behind the cursor.
    clear_code(cc_base + start, cc_base + end);
    u32 table_base = p0_table_take(CC_CHUNK_BLOCKS), map_base = p0_map_take(CC_CHUNK_MAPS);
    BlockEntry *t = block_table + table_base;
    memset(t, 0, (size_t)CC_CHUNK_BLOCKS * sizeof *t);
    memset(pc_map + map_base, 0, (size_t)CC_CHUNK_MAPS * sizeof *pc_map);
    p0d_table_base[slot] = table_base;
    p0d_map_base[slot] = map_base;
    p0d_cursor[slot] = p0d_map_used[slot] = p0d_block_used[slot] = 0;
    CodeSlot *s = (CodeSlot *)(cfg.priv + OFF_CODE_DIR) + slot;
    s->addr = SLOT_ADDR(OFF_BLOCKS + (u64)table_base * sizeof(BlockEntry), OFF_PCMAP + (u64)map_base * sizeof(PcMap));
    __atomic_store_n(&s->meta, SLOT_META(SLOT_P0DIRECT, view, 0), __ATOMIC_RELEASE);
    view_p0_direct[view] = (u16)slot;
    p0_spill_count++;
    stats.p0_direct_chunks++;
    if (logged[0]++ < 5)
        fprintf(stderr, "p0-direct: view %u writes part 0 slot %u without a part 1 chunk\n", view, slot);
    return (int)slot;
}

// Frees one P0-direct slot: its code, its metadata slices and the directory entry. Called when the view is
// dropped (its blocks are already dead) and by the bulk release before a flush. The spill release paths never
// touch it: they only own SLOT_SPILL.
static void p0_direct_release(u32 view, u32 slot) {
    CodeSlot *s = (CodeSlot *)(cfg.priv + OFF_CODE_DIR) + slot;
    if (SLOT_KIND(s) != SLOT_P0DIRECT || SLOT_OWNER_META(s->meta) != view)
        return;
    u32 table_base = p0d_table_base[slot], map_base = p0d_map_base[slot];
    clear_code(cc_base + (u64)slot * CHUNK_WORDS, cc_base + (u64)slot * CHUNK_WORDS + p0d_cursor[slot]);
    memset(block_table + table_base, 0, (size_t)CC_CHUNK_BLOCKS * sizeof(BlockEntry));
    memset(pc_map + map_base, 0, (size_t)CC_CHUNK_MAPS * sizeof(PcMap));
    p0_table_give_back(table_base, CC_CHUNK_BLOCKS);
    p0_map_give_back(map_base, CC_CHUNK_MAPS);
    p0d_table_base[slot] = p0d_map_base[slot] = 0;
    p0d_cursor[slot] = p0d_map_used[slot] = p0d_block_used[slot] = 0;
    s->addr = 0;
    __atomic_store_n(&s->meta, SLOT_META(SLOT_FREE, 0, 0), __ATOMIC_RELEASE);
    if (view < MAX_VIEWS && view_p0_direct[view] == (u16)slot)
        view_p0_direct[view] = P1_CHUNK_NONE;
    stats.p0_direct_released++;
    if (p0_spill_count)
        p0_spill_count--;
    if (!p0_spill_count)
        p0_limits_restore();
}

static void p0_direct_release_view(u32 view) {
    CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
    if (view < MAX_VIEWS)
        view_p0_direct[view] = P1_CHUNK_NONE;
    for (u32 slot = 0; slot < CC_CHUNKS; slot++)
        if (SLOT_KIND(&dir[slot]) == SLOT_P0DIRECT && SLOT_OWNER_META(dir[slot].meta) == view)
            p0_direct_release(view, slot);
}

// Every flush drops the private generation, and P0-direct blocks live in the private HostBlock pool: release
// their slots before p1_reset_allocator recycles that pool. The blocks are unreachable already (the flush
// emptied every map and hash with the vCPUs out of the cache).
static void p0_direct_release_all(void) {
    CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
    for (u32 slot = 0; slot < CC_CHUNKS; slot++)
        if (SLOT_KIND(&dir[slot]) == SLOT_P0DIRECT)
            p0_direct_release(SLOT_OWNER_META(dir[slot].meta), slot);
    for (u32 view = 0; view < MAX_VIEWS; view++)
        view_p0_direct[view] = P1_CHUNK_NONE;
}

// Full reset (or init): reset the region bookkeeping without per-slot frees. A private reset releases its
// P0-direct slots through p0_direct_release_all, which frees their slices one by one; tr_flush_parked calls
// this bulk form only when the whole directory is about to be reinitialized.
static void p0_meta_reset(void) {
    p0_limits_restore();
    for (u32 view = 0; view < MAX_VIEWS; view++)
        view_p0_direct[view] = P1_CHUNK_NONE;
    memset(p0d_cursor, 0, sizeof p0d_cursor);
    memset(p0d_map_used, 0, sizeof p0d_map_used);
    memset(p0d_block_used, 0, sizeof p0d_block_used);
    memset(p0d_table_base, 0, sizeof p0d_table_base);
    memset(p0d_map_base, 0, sizeof p0d_map_base);
}

// Moves a chunk out of the view's write list, into the list the view must not write again.
static void p1_move_chunk_to_spill(u32 view, u32 chunk) {
    u16 *link = &view_first_chunk[view];
    while (*link != P1_CHUNK_NONE && *link != (u16)chunk)
        link = &chunk_next[*link];
    if (*link == (u16)chunk) {
        *link = chunk_next[chunk];
        if (view_chunk_count[view])
            view_chunk_count[view]--;
    }
    chunk_next[chunk] = view_spill_first[view];
    view_spill_first[view] = (u16)chunk;
    view_spill_count[view]++;
    p1_publish_pressure();
}

// Everything about one chunk's spill that can be decided before any byte moves. --table/--map are the slice sizes.
// why, when given, is the P0_FIT_* reason for a refusal (P0_FIT_OK on success).
static bool p0_spill_fits(u32 view, u32 chunk, u32 *table, u32 *map, int *why) {
#define P0_FIT_FAIL(reason) do { if (why) *why = (reason); return false; } while (0)
    if (chunk >= p1_chunk_count || chunk_view[chunk] != (u16)view)
        P0_FIT_FAIL(P0_FIT_CHUNK_OWNER);
    u32 words = chunk_cursor[chunk], blocks = chunk_block_used[chunk], maps = chunk_map_used[chunk];
    u32 start = chunk * CHUNK_WORDS, end = start + CHUNK_WORDS;
    if (!words || !blocks || !maps || words > chunk_words(chunk))
        P0_FIT_FAIL(P0_FIT_CHUNK_EMPTY);
    if (blocks > BLOCKS_PER_CHUNK - 1 || maps > MAPS_PER_CHUNK)
        P0_FIT_FAIL(P0_FIT_CHUNK_GEOMETRY);
    if (end > (u32)CC_PART2_WORD)
        P0_FIT_FAIL(P0_FIT_SLOT_PAST_PART0);
    if ((u64)end * 4 > cc_limit)
        P0_FIT_FAIL(P0_FIT_OVER_CC_LIMIT);
    CodeSlot *slot = &((CodeSlot *)(cfg.priv + OFF_CODE_DIR))[chunk];
    if (SLOT_KIND(slot) != SLOT_FREE)
        P0_FIT_FAIL(P0_FIT_SLOT_BUSY);
    if (!p0_in_stub_reach(start) || !p0_in_stub_reach(end - 1))
        P0_FIT_FAIL(P0_FIT_STUB_REACH);
    BlockEntry *src = P1_CHUNK_BLOCKS(chunk);
    u32 chunk_base = (u32)CC_PART2_WORD + chunk * CHUNK_WORDS;
    u32 old_map_base = P1_CHUNK_MAP_INDEX(chunk);
    for (u32 i = 0; i < blocks; i++) { // this also keeps a malformed chunk from publishing a partial slice
        if (src[1 + i].arm_off < chunk_base || src[1 + i].arm_off + src[1 + i].arm_words > chunk_base + CHUNK_WORDS ||
            src[1 + i].map_off < old_map_base || src[1 + i].map_off - old_map_base + src[1 + i].map_count > maps)
            P0_FIT_FAIL(P0_FIT_ENTRY_RANGE);
    }
    if (why)
        *why = P0_FIT_OK;
    *table = blocks + 1;
    *map = maps;
    return true;
#undef P0_FIT_FAIL
}

// Copies one published part 1 chunk to its congruent part 0 slot. Nothing is published until the whole copy is
// ready: the slice's used count, then the directory slot, then code_published. The old part 1 entry word is kept
// in HostBlock.old_entry_word so kill and reuse can poison and revive both copies. old_gen is the generation of
// the part 1 chunk being retired; new_gen is the generation of the part 0 copy and of the view's next chunks.
static bool p0_spill_chunk(u32 view, u32 chunk, u16 old_gen, u16 new_gen) {
    u32 table_entries, maps;
    if (!p0_spill_fits(view, chunk, &table_entries, &maps, NULL) || !p0_table_room(table_entries) || !p0_map_room(maps))
        return false;
    u32 words = chunk_cursor[chunk], blocks = chunk_block_used[chunk];
    u32 start = chunk * CHUNK_WORDS;
    CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
    CodeSlot *slot = &dir[chunk];
    // Do not jump cc_cursor to the end of a high-numbered congruent slot: linear part 0 appends skip over
    // SLOT_SPILL slices via p0_linear_find() without stranding empty holes behind cc_cursor.
    u32 table_base = p0_table_take(table_entries), map_base = p0_map_take(maps);
    BlockEntry *dst = block_table + table_base;
    BlockEntry *src = P1_CHUNK_BLOCKS(chunk);
    u32 old_map_base = P1_CHUNK_MAP_INDEX(chunk);
    memset(dst, 0, (size_t)table_entries * sizeof *dst);
    for (u32 i = 0; i < blocks; i++) {
        dst[1 + i] = src[1 + i];
        dst[1 + i].arm_off -= (u32)CC_PART2_WORD;
        dst[1 + i].map_off = map_base + (src[1 + i].map_off - old_map_base);
    }
    memcpy(pc_map + map_base, pc_map + old_map_base, (size_t)maps * sizeof *pc_map);
    const u32 *srcc = P1_CHUNK_CC(chunk);
    u32 *dstc = cc_base + start;
    // Byte-for-byte: the part 0 stubs are congruent with the part 1 stubs (both regions are CC_PART2_WORD apart),
    // so a relative branch keeps its immediate and still lands on its stub or on another chunk of the same view.
    memcpy(dstc, srcc, (size_t)words * 4);
    sys_icache_invalidate(dstc, (size_t)words * 4);
    // Part 1 stays executable until both ack phases pass: a vCPU still inside the old copy, or a lookup that has
    // not yet seen the view's cleared table, may still reach it. Only new entries and the HostBlock's canonical
    // address move to part 0 now.
    for (u32 i = 0; i < blocks; i++) {
        HostBlock *hb = &hblocks[src[1 + i].hb_index];
        hb->old_entry_word = src[1 + i].arm_off;
        // A live entry may have been patched by a lookup tail. The copy holds the current word; a dead block's
        // entry is WORD_DEAD, so first_word keeps the live word that reuse will restore to both copies.
        if (!hb->dead)
            hb->first_word = dstc[dst[1 + i].arm_off - start];
        hb->entry_word = dst[1 + i].arm_off;
    }
    __atomic_store_n(&((BlockChunkHeader *)dst)->used, blocks, __ATOMIC_RELEASE);
    code_published();
    slot->addr = SLOT_ADDR(OFF_BLOCKS + (u64)table_base * sizeof(BlockEntry), OFF_PCMAP + (u64)map_base * sizeof(PcMap));
    __atomic_store_n(&slot->meta, SLOT_META(SLOT_SPILL, view, new_gen), __ATOMIC_RELEASE);
    CodeSlot *p1 = &dir[CC_CHUNKS + chunk];
    __atomic_store_n(&p1->meta, SLOT_META(SLOT_RETIRED, view, old_gen), __ATOMIC_RELEASE);
    p1_move_chunk_to_spill(view, chunk);
    // The part 0 slice outlives the part 1 chunk once the ack protocol lets the chunk be reused. Keep its
    // geometry here; chunk_cursor/chunk_map_used then belong to whichever view writes that chunk next.
    chunk_spill_words[chunk] = words;
    chunk_spill_table[chunk] = table_entries;
    chunk_spill_maps[chunk] = maps;
    chunk_spill_retired[chunk] = true;
    p0_spill_count++;
    stats.spill_chunks++;
    stats.spill_bytes += (u64)words * 4;
    return true;
}

// The part 1 copy is about to become unreachable: a later kill or reuse must no longer poison it.
static void p0_spill_forget_blocks(u32 chunk) {
    BlockEntry *t = P1_CHUNK_BLOCKS(chunk);
    u32 used = block_slice_used(t);
    for (u32 i = 0; i < used; i++) {
        u32 hb = t[1 + i].hb_index;
        if (hb < BLOCKS_MAX * 2 && hblocks[hb].old_entry_word == t[1 + i].arm_off)
            hblocks[hb].old_entry_word = ~0u;
    }
}

// A retired part 1 chunk has served its purpose: once the host has acknowledged the poisoned
// generation, no vCPU may enter its old code again. Clear it, unlink it from the view's spill
// list, and return it to the free pool. The congruent part 0 copy and its metadata stay live.
static void p0_spill_retired_clear(u32 view, u32 chunk) {
    if (!chunk_spill_retired[chunk])
        return;
    p0_spill_forget_blocks(chunk);
    clear_code(P1_CHUNK_CC(chunk), P1_CHUNK_CC(chunk) + chunk_cursor[chunk]);
    u16 *link = &view_spill_first[view];
    while (*link != P1_CHUNK_NONE && *link != (u16)chunk)
        link = &chunk_next[*link];
    if (*link == (u16)chunk) {
        *link = chunk_next[chunk];
        if (view_spill_count[view])
            view_spill_count[view]--;
    }
    chunk_cursor[chunk] = 0;
    chunk_map_used[chunk] = 0;
    chunk_block_used[chunk] = 0;
    __atomic_store_n(&((BlockChunkHeader *)P1_CHUNK_BLOCKS(chunk))->used, 0, __ATOMIC_RELEASE);
    CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
    CodeSlot *p1 = &dir[CC_CHUNKS + chunk];
    p1->addr = SLOT_ADDR(OFF_BLOCKS2 + (u64)chunk * CC_CHUNK_BLOCKS * sizeof(BlockEntry),
                         OFF_PCMAP2 + (u64)chunk * CC_CHUNK_MAPS * sizeof(PcMap));
    __atomic_store_n(&p1->meta, SLOT_META(SLOT_P1, 0, 0), __ATOMIC_RELEASE);
    chunk_view[chunk] = P1_CHUNK_FREE;
    chunk_next[chunk] = P1_CHUNK_NONE;
    chunk_spill_retired[chunk] = false;
    p1_publish_pressure();
}

// Frees one spill: its part 0 code and metadata slice, the directory slot, and a part 1 chunk that is still
// retired. A chunk already reclaimed belongs to whichever view writes it now and is left alone. The view's
// blocks are dead when this runs from tr_view_drop, and gone when it runs from the flush.
static void p0_spill_release(u32 view, u32 chunk) {
    CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
    CodeSlot *slot = &dir[chunk];
    if (SLOT_KIND(slot) != SLOT_SPILL || SLOT_OWNER_META(slot->meta) != view)
        return;
    u32 table_off = SLOT_TABLE_OFF(slot), map_off = SLOT_MAP_OFF(slot);
    BlockEntry *t = (BlockEntry *)(cfg.priv + table_off);
    u32 entries = chunk_spill_table[chunk];
    if (!entries)
        entries = block_slice_used(t) + 1; // a slot published before its geometry was recorded
    u32 table_base = (u32)((table_off - OFF_BLOCKS) / sizeof(BlockEntry));
    u32 map_base = (u32)((map_off - OFF_PCMAP) / sizeof(PcMap));
    u32 maps = chunk_spill_maps[chunk] <= MAPS_PER_CHUNK ? chunk_spill_maps[chunk] : MAPS_PER_CHUNK;
    if (chunk_spill_retired[chunk] && chunk_view[chunk] == (u16)view)
        p0_spill_retired_clear(view, chunk);
    clear_code(cc_base + (u64)chunk * CHUNK_WORDS, cc_base + (u64)chunk * CHUNK_WORDS + chunk_spill_words[chunk]);
    memset(t, 0, (size_t)entries * sizeof *t);
    if (maps)
        memset(pc_map + map_base, 0, (size_t)maps * sizeof *pc_map);
    p0_table_give_back(table_base, entries);
    p0_map_give_back(map_base, maps);
    slot->addr = 0;
    __atomic_store_n(&slot->meta, SLOT_META(SLOT_FREE, 0, 0), __ATOMIC_RELEASE);
    chunk_spill_words[chunk] = 0;
    chunk_spill_table[chunk] = 0;
    chunk_spill_maps[chunk] = 0;
    stats.spill_released++;
    if (p0_spill_count)
        p0_spill_count--;
    if (!p0_spill_count)
        p0_limits_restore();
}

// A private cache reset keeps part 0, so every part 1 spill in it must go too: its owners are about to be gone.
static void p0_spill_release_all(void) {
    p0_flight_cancel();
    CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
    for (u32 chunk = 0; chunk < p1_chunk_count; chunk++) {
        CodeSlot *slot = &dir[chunk];
        if (SLOT_KIND(slot) == SLOT_SPILL)
            p0_spill_release(SLOT_OWNER_META(slot->meta), chunk);
    }
}

// All of the view's chunks, validated before any byte moves. All of them: direct links between blocks of one
// view cross chunks, and moving only some would leave those branches pointing at the part 1 copies while their
// origins moved to part 0. Every chunk moves by the same constant instead. The continuation chunk is decided by
// p1_spill_prepare_continuation, and the aggregate metadata must fit.
static bool p0_spill_collect(u32 view, u32 *chunks, u32 *n_out, u32 *table_total, u32 *map_total) {
    // One line per refusal reason, at most five times each: this runs on every translation while the cache is
    // full, and an unthrottled line would bury the OOBE log it exists to explain.
    static u32 logged[P0_FIT_REASON_COUNT], room_logged, overflow_logged, list_logged;
    static const char *const reasons[P0_FIT_REASON_COUNT] = {
        "ok",
        "chunk is not owned by the view",
        "chunk has no published code, table or pc map",
        "chunk counters are past its own slice",
        "congruent part 0 slot is busy",
        "slot ends past the part 0 code limit",
        "slot ends past the code cache budget",
        "slot is out of part 0 stub reach",
        "published entry points outside its chunk",
    };
    u32 n = 0, tables = 0, maps_total = 0;
    for (u32 chunk = view_first_chunk[view]; chunk != P1_CHUNK_NONE; chunk = chunk_next[chunk]) {
        if (n >= P1_CHUNKS || chunk >= p1_chunk_count) {
            if (list_logged++ < 5)
                fprintf(stderr, "p0-spill: view %u collect failed: chunk list leaves the %u-chunk pool at chunk %u\n",
                        view, p1_chunk_count, chunk);
            stats.spill_failures++;
            return false;
        }
        CodeSlot *slot = &((CodeSlot *)(cfg.priv + OFF_CODE_DIR))[chunk];
        u32 table = 0, map = 0;
        int why = P0_FIT_OK;
        if (!p0_spill_fits(view, chunk, &table, &map, &why)) {
            if (why > P0_FIT_OK && why < P0_FIT_REASON_COUNT && logged[why]++ < 5)
                fprintf(stderr,
                        "p0-spill: view %u collect: chunk %u refused: %s "
                        "(slot %u kind %u owner %u; chunk cursor %u/%u blocks %u/%u maps %u/%u; "
                        "part 0 cursor %u end %u budget words %llu)\n",
                        view, chunk, reasons[why], chunk, SLOT_KIND(slot), SLOT_OWNER_META(slot->meta),
                        chunk_cursor[chunk], chunk_words(chunk), chunk_block_used[chunk], BLOCKS_PER_CHUNK - 1,
                        chunk_map_used[chunk], MAPS_PER_CHUNK, (u32)(cc_cursor - cc_base),
                        chunk * CHUNK_WORDS + CHUNK_WORDS,
                        (unsigned long long)(cc_limit / 4 + (cc_limit & 3 ? 1 : 0)));
            stats.spill_failures++;
            return false; // all or nothing: no chunk has moved yet
        }
        if (tables > (u32)BLOCKS_MAX - table || maps_total > (u32)PCMAP_ENTRIES - map) {
            if (overflow_logged++ < 5)
                fprintf(stderr,
                        "p0-spill: view %u collect: chunk %u metadata overflows the table or pc map "
                        "(have table %u map %u, chunk needs %u + %u)\n",
                        view, chunk, tables, maps_total, table, map);
            stats.spill_failures++;
            return false;
        }
        tables += table;
        maps_total += map;
        chunks[n++] = chunk;
    }
    if (!n)
        return false;
    if (!p0_table_room(tables) || !p0_map_room(maps_total)) {
        if (room_logged++ < 5)
            fprintf(stderr,
                    "p0-spill: view %u collect failed: %u chunks need table %u and map %u, "
                    "room table %u (limit %u, normal %u) map %u (limit %u, normal %u+%u)\n",
                    view, n, tables, maps_total, p0_table_top, p0_table_limit, hblock_count[0], p0_map_top,
                    p0_map_limit, pc_map_used, MAX_INSNS);
        stats.spill_failures++;
        return false;
    }
    *n_out = n;
    *table_total = tables;
    *map_total = maps_total;
    return true;
}

// The single-vCPU path: no other vCPU can still run the old copy, so the spill is reclaimed in the caller's
// thread. Multiple vCPUs go through tr_spill_start, which waits for generations before doing the same.
static bool tr_spill_for(int view) {
    if (!cfg.p0_spill || view < 0 || view >= MAX_VIEWS || !ctx_ptr || ctx_ptr->vcpu_count != 1)
        return false;
    if (p1_owned_chunk_with_room((u32)view) >= 0)
        return false; // this view can still write; a spill now would only copy for no reason
    u32 chunks[P1_CHUNKS], n = 0, table_total = 0, map_total = 0;
    if (!p0_spill_collect((u32)view, chunks, &n, &table_total, &map_total)) {
        // Same empty-view handoff as tr_spill_start: with nothing to copy, a continuation chunk is the spill.
        if (p1_take_empty_view_continuation((u32)view) >= 0)
            return true;
        // The generation cannot move: a congruent part 0 slot is busy, the metadata will not fit, or the pool is
        // out of part 1 chunks. The view's new translations continue in a part 0 direct slot rather than taking
        // the caller's global reset. With no such slot either, decline.
        return p0_direct_alloc((u32)view) >= 0;
    }
    u16 old_gen = view_gen[view], new_gen = (u16)(old_gen + 1);
    if (!new_gen)
        new_gen = 2;
    if (!p1_spill_prepare_continuation((u32)view, new_gen)) {
        stats.spill_failures++;
        return false;
    }
    // p0_spill_fits validated every slot and slice size above, and the aggregate room checks cover the whole
    // view, so no chunk here can fail after the first has moved.
    for (u32 i = 0; i < n; i++) {
        if (!p0_spill_chunk((u32)view, chunks[i], old_gen, new_gen)) {
            stats.spill_failures++;
            return false;
        }
    }
    view_gen[view] = new_gen;
    // No other vCPU can be inside the old copy while this thread holds the translator lock. Clear the view's
    // lookups and return the retired chunks at once; the part 0 copies stay canonical.
    hash_empty(view);
    hash_slots_used[view] = 0;
    stats.hash_forgets++;
    for (u32 i = 0; i < n; i++)
        p0_spill_retired_clear((u32)view, chunks[i]);
    ctx_ptr->tr_flushed = 1;
    stats.spill_reclaimed += n;
    p1_refill_emergency((u32)view);
    return true;
}

// Frees a dropped view's chunks. Its blocks are already dead, so no published lookup can reach this code; it is
// zeroed (UDF) before the chunk returns to the free list, exactly as a reset would.
static void p1_release_view_chunks(u32 view) {
    if (view >= MAX_VIEWS)
        return;
    // A view reused while one of its spills is waiting for acks: the caller is about to clear every chunk,
    // so the waiter must not later reclaim or clear anything again.
    if (__atomic_load_n(&p0_flight.active, __ATOMIC_ACQUIRE) && p0_flight.view == (int)view)
        p0_flight_cancel();
    CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
    // The part 0 copies first: clearing a chunk's part 1 code below does not touch them, but their directory slots
    // and metadata slices belong to this view and must not outlive it. Scan the directory, not just the retired
    // list: a chunk reclaimed by the ack protocol is already free and gone from that list, while its part 0 copy
    // stays live until exactly this point.
    for (u32 chunk = 0; chunk < p1_chunk_count; chunk++) {
        CodeSlot *slot = &dir[chunk];
        if (SLOT_KIND(slot) == SLOT_SPILL && SLOT_OWNER_META(slot->meta) == view)
            p0_spill_release(view, chunk);
    }
    view_spill_first[view] = P1_CHUNK_NONE;
    view_spill_count[view] = 0;
    // A part 0 direct chunk is ordinary part 0 code the view writes in place, not a copy of a part 1 chunk.
    // It has no chunk list of its own, so scan the directory (the slot may no longer be the current one).
    p0_direct_release_view(view);
    for (u32 chunk = view_first_chunk[view]; chunk != P1_CHUNK_NONE; ) {
        u32 next = chunk_next[chunk];
        clear_code(P1_CHUNK_CC(chunk), P1_CHUNK_CC(chunk) + chunk_cursor[chunk]);
        chunk_cursor[chunk] = 0;
        chunk_map_used[chunk] = 0;
        chunk_block_used[chunk] = 0;
        __atomic_store_n(&((BlockChunkHeader *)P1_CHUNK_BLOCKS(chunk))->used, 0, __ATOMIC_RELEASE);
        CodeSlot *s = &dir[CC_CHUNKS + chunk];
        s->addr = SLOT_ADDR(OFF_BLOCKS2 + (u64)chunk * CC_CHUNK_BLOCKS * sizeof(BlockEntry),
                            OFF_PCMAP2 + (u64)chunk * CC_CHUNK_MAPS * sizeof(PcMap));
        __atomic_store_n(&s->meta, SLOT_META(SLOT_P1, 0, 0), __ATOMIC_RELEASE);
        chunk_view[chunk] = P1_CHUNK_FREE;
        chunk_next[chunk] = P1_CHUNK_NONE;
        chunk = next;
    }
    view_first_chunk[view] = P1_CHUNK_NONE;
    view_chunk_count[view] = 0;
    p1_reserve_emergency(); // the drop may have returned the chunk the emergency reservation was using
    p1_publish_pressure();
}

// Finds the earliest monotonic word offset >= `from` in part 0 where `need` contiguous words fit inside
// SLOT_FREE or SLOT_LINEAR slices (skipping any SLOT_SPILL / SLOT_P0DIRECT slices in between). Keeps
// block_table[0..hblock_count[0]-1] strictly sorted by arm_off without letting a high spill slot jump cc_cursor.
static bool p0_linear_find(u32 from, u32 need, u32 *out) {
    u64 budget_words = cc_limit / 4;
    if (need > budget_words)
        return false;
    CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
    u64 w = from;
    while (w + need <= budget_words) {
        u32 s0 = code_slot_index((u32)w);
        u32 s1 = code_slot_index((u32)(w + need - 1));
        bool ok = true;
        for (u32 s = s0; s <= s1; s++) {
            u32 k = SLOT_KIND(&dir[s]);
            if (k != SLOT_FREE && k != SLOT_LINEAR) {
                w = (u64)(s + 1) * CHUNK_WORDS;
                ok = false;
                break;
            }
        }
        if (ok) {
            if (out)
                *out = (u32)w;
            return true;
        }
    }
    return false;
}

// Whether any chunk in the normal pool can still take a block. The reserved emergency chunk does not count:
// only a spill may hand it out, so part 1 stays "full" until the spill path takes it.
static bool p1_any_chunk_has_room(void) {
    for (u32 chunk = 0; chunk < p1_chunk_count; chunk++)
        if (chunk != p1_emergency && p1_chunk_available(chunk))
            return true;
    return false;
}

static bool part_full(int part) {
    if (part)
        return hblock_count[1] >= BLOCKS_MAX - 2 || !p1_any_chunk_has_room();
    // Part 0's ordinary table and map stop below any slices reserved by a spill, and linear appends must
    // still have a contiguous span across FREE/LINEAR slots (256 KiB normally; P1_HEADROOM_WORDS in tiny fixtures).
    u32 need = cc_limit > 0x40000u ? (0x40000u / 4u) : P1_HEADROOM_WORDS;
    return !p0_linear_find((u32)(cc_cursor - cc_base), need, NULL) ||
           hblock_count[0] >= p0_table_limit ||
           hblock_count[0] >= BLOCKS_MAX - 2 || pc_map_used + MAX_INSNS >= p0_map_limit;
}

// The soft part 0 limit: the cache still has room, but not enough for another ordinary block, spill reservation
// or P0-direct slot with the headroom the others need. A host reset here is controlled: every vCPU is out of the
// cache, so a full reset can clear the cursor and the reserved metadata slices before anything runs out.
static bool p0_soft_limit(void) {
    // Only the experimental part 0 spill/P0-direct build changes part 0's consumption shape. Without it,
    // the hard part_full test and the Engine's decline path keep the existing reset cadence.
    if (!cfg.p0_spill)
        return false;
    u64 budget_words = (cc_limit + 3) / 4;
    u64 cursor = (u64)(cc_cursor - cc_base);
    if (cursor * P0_SOFT_DEN >= budget_words * P0_SOFT_NUM)
        return true;
    // Also count actual occupied part 0 slots (linear + spill + P0-direct), since spill/P0-direct no longer
    // push cc_cursor past high-numbered slots.
    u32 total_slots = (u32)((budget_words + CHUNK_WORDS - 1) / CHUNK_WORDS);
    if (total_slots > CC_CHUNKS)
        total_slots = CC_CHUNKS;
    if (total_slots > 1) {
        CodeSlot *dir = (CodeSlot *)(cfg.priv + OFF_CODE_DIR);
        u32 used_slots = 0;
        for (u32 s = 0; s < total_slots; s++) {
            if (SLOT_KIND(&dir[s]) != SLOT_FREE)
                used_slots++;
        }
        if ((u64)used_slots * P0_SOFT_DEN >= (u64)total_slots * P0_SOFT_NUM)
            return true;
    }
    u64 table_free = p0_table_top > hblock_count[0] ? (u64)(p0_table_top - hblock_count[0]) : 0;
    u64 map_used = (u64)pc_map_used + MAX_INSNS;
    u64 map_free = p0_map_top > map_used ? (u64)(p0_map_top - map_used) : 0;
    return table_free * P0_SOFT_META_DEN < (u64)BLOCKS_MAX * P0_SOFT_META_NUM ||
           map_free * P0_SOFT_META_DEN < (u64)PCMAP_ENTRIES * P0_SOFT_META_NUM;
}

bool tr_needs_full_reset(void) { return part_full(0) || p0_soft_limit(); }

// ---- Part 0 spill: generation pin/ack across vCPUs ----
// Publishing a spill retires the view's part 1 chunks in place. Before their code can be cleared, every vCPU
// must have entered the monitor since the publication and pinned a block outside the retired generation, so
// none of them can still hold an entry into the old copy. The host waits between two epochs: E1 proves that no
// vCPU is in the old generation, then the old entry words are poisoned and the view's lookup table is emptied;
// E2 proves that every vCPU has passed that point before the old chunks are cleared and returned to the pool.
// A wait that times out leaves the RETIRED chunks and the part 0 copy alone and lets the caller fall back to the
// existing global reset. The waits never hold the translator lock.

static EngineCtx *spill_ctx(u32 i) { return (EngineCtx *)(cfg.priv + OFF_CTX + (u64)i * CTX_SLOT); }

static u32 spill_vcpus(void) {
    u32 n = ctx_ptr ? ctx_ptr->vcpu_count : 1;
    return n ? (n > MAX_VCPUS ? MAX_VCPUS : n) : 1;
}

// Every context gets a copy so a vCPU starting late sees the gate too; c0's copy is the one the monitor hook reads.
static void spill_set_active(u32 active) {
    for (u32 i = 0; i < MAX_VCPUS; i++)
        __atomic_store_n(&spill_ctx(i)->spill_active, active, __ATOMIC_RELEASE);
}

static void p0_flight_cancel(void) {
    __atomic_store_n(&p0_flight.active, false, __ATOMIC_RELEASE);
    __atomic_store_n(&p0_flight.poisoned, false, __ATOMIC_RELEASE);
    p0_flight.n = 0;
    spill_set_active(0);
}

static u64 spill_epoch_advance(void) {
    u64 e = ++p0_spill_epoch_serial;
    if (!e)
        e = ++p0_spill_epoch_serial;
    __atomic_store_n(&spill_ctx(0)->spill_epoch, e, __ATOMIC_RELEASE);
    return e;
}

// The vCPU calling into the translator is out of the code cache: it records itself as already pinned to the
// generation it will resume in, so a wait for "every vCPU" does not wait for a thread that is in the host.
static void spill_ack_self(EngineCtx *self, u16 gen, u32 view, u64 epoch) {
    if (!self)
        self = spill_ctx(0);
    __atomic_store_n(&self->spill_pin_gen, (u64)gen, __ATOMIC_RELAXED);
    __atomic_store_n(&self->spill_pin_view, view, __ATOMIC_RELAXED);
    __atomic_store_n(&self->spill_ack, epoch, __ATOMIC_RELEASE);
}

// A vCPU outside hv_vcpu_run cannot run the retired generation until the host enters it again, and the
// host has arranged that entry to translate an x86 rip rather than resume a translated address. Two
// parked states qualify:
//   * out of the engine: the host run loop sees spill_gate == ENGINE_SPILL_REDIRECT before its next
//     hv_vcpu_run and enters through mon_redirect_entry, which translates spill_resume_rip;
//   * asleep in the monitor's HLT host wait: spill_parked says its wake path translates the rip after
//     hlt before returning to guest code.
// A vCPU inside hv_vcpu_run, or inside another host call that resumes its own monitor path, must
// acknowledge from that path. Pretending it did would let reclaim clear the generation it may still
// run, so it stays unacknowledged and the caller's timeout falls back to the global reset.
static bool spill_preack(u32 i, u16 new_gen, u32 view, u64 epoch) {
    EngineCtx *ctx = spill_ctx(i);
    u32 gate = __atomic_load_n(&ctx->spill_gate, __ATOMIC_ACQUIRE);
    if (gate == ENGINE_SPILL_IN)
        return false;
    if (gate == ENGINE_SPILL_OUT) {
        if (__atomic_load_n(&ctx->spill_in_engine, __ATOMIC_ACQUIRE)) {
            if (!__atomic_load_n(&ctx->spill_parked, __ATOMIC_ACQUIRE))
                return false; // inside a host call that will resume its own monitor path
        } else if (!__atomic_compare_exchange_n(&ctx->spill_gate, &gate, (u32)ENGINE_SPILL_REDIRECT, false,
                                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            return false; // it entered hv_vcpu_run between the load and the exchange
        }
    }
    u64 was = __atomic_load_n(&ctx->spill_ack, __ATOMIC_ACQUIRE);
    __atomic_store_n(&ctx->spill_pin_gen, (u64)new_gen, __ATOMIC_RELAXED);
    __atomic_store_n(&ctx->spill_pin_view, view, __ATOMIC_RELAXED);
    __atomic_store_n(&ctx->spill_ack, epoch, __ATOMIC_RELEASE);
    if (was < epoch)
        stats.spill_preacked++; // count each vCPU once per phase, not once per wait poll
    return true;
}

// The publisher's own vCPU is in a host call and is handled by spill_ack_self; this fills in the
// parked ones. The pin records the new generation: the entry path this vCPU is guaranteed to take
// translates into it. For a vCPU parked in another address space that value still only says "not
// the retired generation", which is exactly what the wait checks.
static void spill_preack_parked(u16 new_gen, u32 view, u64 epoch) {
    u32 n = spill_vcpus();
    for (u32 i = 0; i < n; i++)
        spill_preack(i, new_gen, view, epoch);
}

// Pins and acknowledgements are stored pin-first, ack-release by the monitor; read ack-acquire here so the
// pin values seen belong to at least that acknowledgement.
static bool spill_all_acked(u64 epoch, u16 old_gen, u32 view) {
    u32 n = spill_vcpus();
    for (u32 i = 0; i < n; i++) {
        EngineCtx *ctx = spill_ctx(i);
        u64 ack = __atomic_load_n(&ctx->spill_ack, __ATOMIC_ACQUIRE);
        if (ack < epoch)
            return false;
        u64 gen = __atomic_load_n(&ctx->spill_pin_gen, __ATOMIC_ACQUIRE);
        u32 pin_view = __atomic_load_n(&ctx->spill_pin_view, __ATOMIC_ACQUIRE);
        if (gen == (u64)old_gen && pin_view == view)
            return false; // still in, or about to enter, the generation being reclaimed
    }
    return true;
}

static u64 spill_ms_ticks(u32 ms) {
    mach_timebase_info_data_t tb;
    if (mach_timebase_info(&tb) != KERN_SUCCESS || !tb.numer)
        return (u64)ms * 1000000;
    return (u64)ms * 1000000 * tb.denom / tb.numer;
}

bool tr_spill_acks_met(uint32_t phase) {
    if (!__atomic_load_n(&p0_flight.active, __ATOMIC_ACQUIRE))
        return false;
    u64 epoch = phase == TR_SPILL_PHASE_POISON ? p0_flight.phase2 : p0_flight.phase1;
    return spill_all_acked(epoch, p0_flight.old_gen, (u32)p0_flight.view);
}

int tr_spill_wait(uint32_t phase, uint32_t timeout_ms) {
    if (!__atomic_load_n(&p0_flight.active, __ATOMIC_ACQUIRE))
        return 0;
    u64 epoch = phase == TR_SPILL_PHASE_POISON ? p0_flight.phase2 : p0_flight.phase1;
    u64 deadline = mach_absolute_time() + spill_ms_ticks(timeout_ms);
    for (;;) {
        if (!__atomic_load_n(&p0_flight.active, __ATOMIC_ACQUIRE))
            return 0;
        // A vCPU that was inside hv_vcpu_run when the epoch was published can park in the HLT host
        // wait before this wait ends. Look again on every poll: its wake path still translates first,
        // so acknowledging it then is as safe as at publication, and the wait no longer depends on
        // where the vCPU happened to be at the instant of publication.
        spill_preack_parked(p0_flight.new_gen, (u32)p0_flight.view, epoch);
        if (tr_spill_acks_met(phase))
            return 1;
        if (mach_absolute_time() >= deadline)
            return 0;
        struct timespec pause = {0, 100000}; // 100 us: the other vCPUs may be spinning on a lock this thread does not hold
        nanosleep(&pause, 0);
    }
}

// The whole retired generation that the flight copied. Caller holds the translator lock; the waits above do not.
int tr_spill_start(int view, void *self_ctx) {
    // One line per decline reason, at most five times each: once the cache is full this runs on every
    // translation, and an unthrottled line would bury the rest of an OOBE log.
    static u32 logged[15];
    enum { LOG_GATE, LOG_RANGE, LOG_ACTIVE, LOG_P0_FULL, LOG_HBLOCK, LOG_VIEW_ROOM, LOG_NO_CHUNKS,
           LOG_COLLECT, LOG_CONTINUATION, LOG_CHUNK, LOG_ACK, LOG_HANDOFF, LOG_DIRECT, LOG_NO_DIRECT,
           LOG_DIRECT_FALLBACK };
    bool gate = cfg.p0_spill;
    bool flight = __atomic_load_n(&p0_flight.active, __ATOMIC_ACQUIRE);
    if (!gate || view < 0 || view >= MAX_VIEWS || flight) {
        if (!gate && logged[LOG_GATE]++ < 5)
            fprintf(stderr, "p0-spill: view %d declined: gate off\n", view);
        if ((view < 0 || view >= MAX_VIEWS) && logged[LOG_RANGE]++ < 5)
            fprintf(stderr, "p0-spill: view %d declined: view out of range\n", view);
        if (flight && logged[LOG_ACTIVE]++ < 5)
            fprintf(stderr, "p0-spill: view %d declined: flight active\n", view);
        return TR_SPILL_DECLINED;
    }
    // An empty view with neither a free part 1 chunk nor the emergency can still continue in part 0 even when
    // ordinary part 0 appends are full: a free slot below the append cursor is room enough. This is a completed
    // handoff with nothing to copy, so it returns DONE before any spill bookkeeping or part 0 append check.
    bool direct_tried = false;
    if (view_first_chunk[(u32)view] == P1_CHUNK_NONE && p1_owned_chunk_with_room((u32)view) < 0 &&
        p1_emergency == P1_CHUNK_NONE && !p1_has_free_chunk()) {
        direct_tried = true;
        int direct = p0_direct_alloc((u32)view);
        if (direct >= 0) {
            if (logged[LOG_DIRECT]++ < 5)
                fprintf(stderr, "p0-spill: view %d continued in part 0 slot %d without a part 1 chunk (nothing to copy)\n",
                        view, direct);
            return TR_SPILL_DONE;
        }
    }
    bool p0_full = part_full(0);
    bool hblock_full = hblock_count[1] >= BLOCKS_MAX - 2;
    if (p0_full || hblock_full) {
        if (p0_full && logged[LOG_P0_FULL]++ < 5)
            fprintf(stderr, "p0-spill: view %d declined: part 0 full\n", view);
        if (hblock_full && logged[LOG_HBLOCK]++ < 5)
            fprintf(stderr, "p0-spill: view %d declined: hblock limit %u\n", view, hblock_count[1]);
        return TR_SPILL_DECLINED;
    }
    int owned = p1_owned_chunk_with_room((u32)view);
    if (owned >= 0) {
        if (logged[LOG_VIEW_ROOM]++ < 5)
            fprintf(stderr, "p0-spill: view %d declined: view still has room in chunk %d\n", view, owned);
        return TR_SPILL_DECLINED; // this view can still write; a spill now would only copy for no reason
    }
    u32 chunks[P1_CHUNKS], n = 0, table_total = 0, map_total = 0;
    if (!p0_spill_collect((u32)view, chunks, &n, &table_total, &map_total)) {
        // Nothing to copy: the view's chunks were all retired by an earlier spill (or it never had one). Give
        // it a continuation chunk and report a completed spill; no bytes move and no acknowledgement is needed.
        // With neither a free normal chunk nor the emergency left, a non-empty view still falls back to a
        // P0-direct chunk below; only when that has no room either does the caller take the reset.
        int continuation = p1_take_empty_view_continuation((u32)view);
        if (continuation >= 0) {
            if (logged[LOG_HANDOFF]++ < 5)
                fprintf(stderr, "p0-spill: view %d continued in chunk %d without a spill (nothing to copy)\n",
                        view, continuation);
            return TR_SPILL_DONE;
        }
        if (view_first_chunk[(u32)view] == P1_CHUNK_NONE) {
            // The part 0 direct attempt above only runs when no continuation was available; this covers the
            // same condition reached with ordinary part 0 room left, and declines only when the slot, metadata
            // or block table has no room, which is the caller's cue to take the global reset.
            if (!direct_tried) {
                int direct = p0_direct_alloc((u32)view);
                if (direct >= 0) {
                    if (logged[LOG_DIRECT]++ < 5)
                        fprintf(stderr, "p0-spill: view %d continued in part 0 slot %d without a part 1 chunk (nothing to copy)\n",
                                view, direct);
                    return TR_SPILL_DONE;
                }
            }
            if (logged[LOG_NO_CHUNKS]++ < 5)
                fprintf(stderr, "p0-spill: view %d declined: no chunks, no continuation, no part 0 direct room\n", view);
        } else {
            // The view still owns live part 1 chunks, but its generation cannot move (a congruent slot is busy,
            // the metadata slices will not fit, or the code budget refuses it). Rather than reset the whole
            // cache, let the view's new translations continue in a part 0 direct slot; the old chunks stay
            // where they are and are reclaimed with the view. A direct slot takes a free congruent pair, so
            // this never makes another view's spill worse.
            int direct = p0_direct_alloc((u32)view);
            if (direct >= 0) {
                if (logged[LOG_DIRECT_FALLBACK]++ < 5)
                    fprintf(stderr, "p0-spill: view %d collect failed (%u chunks), continued in part 0 slot %d\n",
                            view, (unsigned)view_chunk_count[(u32)view], direct);
                return TR_SPILL_DONE;
            }
            if (logged[LOG_COLLECT]++ < 5)
                fprintf(stderr, "p0-spill: view %d declined: collect failed (%u chunks), no part 0 direct room\n",
                        view, (unsigned)view_chunk_count[(u32)view]);
        }
        return TR_SPILL_DECLINED;
    }
    u16 old_gen = view_gen[view], new_gen = (u16)(old_gen + 1);
    if (!new_gen)
        new_gen = 2; // 0 means "no generation" to the monitor's pin
    if (!p1_spill_prepare_continuation((u32)view, new_gen)) {
        stats.spill_failures++;
        if (logged[LOG_CONTINUATION]++ < 5)
            fprintf(stderr, "p0-spill: view %d declined: no continuation chunk\n", view);
        return TR_SPILL_DECLINED;
    }
    EngineCtx *self = self_ctx ? (EngineCtx *)self_ctx : spill_ctx(0);
    p0_flight.view = view;
    p0_flight.old_gen = old_gen;
    p0_flight.new_gen = new_gen;
    p0_flight.n = n;
    p0_flight.self = self;
    p0_flight.phase1 = p0_flight.phase2 = 0;
    memcpy(p0_flight.chunks, chunks, (size_t)n * sizeof *chunks);
    for (u32 i = 0; i < n; i++) {
        if (!p0_spill_chunk((u32)view, chunks[i], old_gen, new_gen)) {
            stats.spill_failures++;
            p0_flight.n = 0;
            if (logged[LOG_CHUNK]++ < 5)
                fprintf(stderr, "p0-spill: view %d declined: chunk %u failed\n", view, chunks[i]);
            return TR_SPILL_DECLINED;
        }
    }
    view_gen[view] = new_gen;
    __atomic_store_n(&p0_flight.poisoned, false, __ATOMIC_RELEASE);
    if (spill_vcpus() == 1) {
        // No other vCPU can run the old copy: publish and complete both phases immediately. This is the same
        // immediate reclaim tr_spill_for performs for the single-vCPU path.
        __atomic_store_n(&p0_flight.active, true, __ATOMIC_RELEASE);
        spill_set_active(1);
        p0_flight.phase1 = spill_epoch_advance();
        if (!tr_spill_poison() || !tr_spill_reclaim()) {
            tr_spill_abandon();
            if (logged[LOG_ACK]++ < 5)
                fprintf(stderr, "p0-spill: view %d declined: poison or reclaim failed\n", view);
            return TR_SPILL_DECLINED;
        }
        return TR_SPILL_DONE;
    }
    p0_flight.phase1 = spill_epoch_advance();
    __atomic_store_n(&p0_flight.active, true, __ATOMIC_RELEASE);
    spill_set_active(1);
    spill_ack_self(self, new_gen, (u32)view, p0_flight.phase1);
    spill_preack_parked(new_gen, (u32)view, p0_flight.phase1);
    return TR_SPILL_NEEDS_ACK;
}

// Phase 2, under the translator lock: poison every old entry word and empty the view's lookup table so no
// indirect branch can still reach the retired copy. Then publish E2 and let the second wait prove every vCPU
// has seen the poison (any stale lookup now traps into the monitor and is re-translated canonically).
bool tr_spill_poison(void) {
    if (!__atomic_load_n(&p0_flight.active, __ATOMIC_ACQUIRE))
        return false;
    if (__atomic_load_n(&p0_flight.poisoned, __ATOMIC_ACQUIRE))
        return true;
    u32 view = (u32)p0_flight.view;
    for (u32 i = 0; i < p0_flight.n; i++) {
        u32 chunk = p0_flight.chunks[i];
        BlockEntry *t = P1_CHUNK_BLOCKS(chunk);
        u32 used = block_slice_used(t);
        for (u32 j = 0; j < used; j++) {
            u32 *entry = cc_base + t[1 + j].arm_off;
            *entry = 0xD4000001u | SVC_DEAD << 5; // WORD_DEAD
        }
        if (chunk_cursor[chunk])
            sys_icache_invalidate(P1_CHUNK_CC(chunk), (size_t)chunk_cursor[chunk] * 4);
    }
    hash_empty((int)view);
    hash_slots_used[view] = 0;
    stats.hash_forgets++;
    // Clear the old acknowledgements before publishing E2: a vCPU that reads the new epoch after this point
    // keeps its ack, while one that still holds E1 cannot satisfy phase 2.
    for (u32 i = 0; i < MAX_VCPUS; i++)
        __atomic_store_n(&spill_ctx(i)->spill_ack, 0, __ATOMIC_RELEASE);
    u64 e2 = spill_epoch_advance();
    p0_flight.phase2 = e2;
    spill_ack_self(p0_flight.self, p0_flight.new_gen, view, e2);
    // A vCPU still parked in the same two states is acknowledged again for E2. Any vCPU that woke
    // between the phases has left the HLT wait or entered the engine, so it is no longer included
    // and must acknowledge the poison from its own monitor entry.
    spill_preack_parked(p0_flight.new_gen, view, e2);
    __atomic_store_n(&p0_flight.poisoned, true, __ATOMIC_RELEASE);
    return true;
}

// Phase 3, under the translator lock: every vCPU has acknowledged E2 pinned outside the old generation.
// Clear the old part 1 code and return its chunks; the part 0 copies remain the view's canonical code.
bool tr_spill_reclaim(void) {
    if (!__atomic_load_n(&p0_flight.active, __ATOMIC_ACQUIRE) ||
        !__atomic_load_n(&p0_flight.poisoned, __ATOMIC_ACQUIRE))
        return false;
    u32 view = (u32)p0_flight.view, n = p0_flight.n;
    for (u32 i = 0; i < n; i++)
        p0_spill_retired_clear(view, p0_flight.chunks[i]);
    // One returned chunk becomes the next emergency, so a later spill still has a continuation even when the
    // ordinary pool fills again. The spilling view's own continuation was taken before the copy.
    p1_refill_emergency(view);
    // Every return stack may still name a part 1 entry that no longer exists: make each vCPU drop it on its
    // next monitor exit. This is also what keeps a lookup-miss caller from returning into a cleared chunk.
    for (u32 i = 0; i < MAX_VCPUS; i++)
        spill_ctx(i)->tr_flushed = 1;
    __atomic_store_n(&p0_flight.active, false, __ATOMIC_RELEASE);
    __atomic_store_n(&p0_flight.poisoned, false, __ATOMIC_RELEASE);
    p0_flight.n = 0;
    spill_set_active(0);
    stats.spill_reclaimed += n;
    return true;
}

// A wait timed out. Leave every RETIRED chunk and part 0 copy in place: they are still consistent, and the
// caller now runs the existing global reset for this translation request.
void tr_spill_abandon(void) {
    if (__atomic_load_n(&p0_flight.active, __ATOMIC_ACQUIRE))
        stats.spill_timeouts++;
    __atomic_store_n(&p0_flight.active, false, __ATOMIC_RELEASE);
    __atomic_store_n(&p0_flight.poisoned, false, __ATOMIC_RELEASE);
    p0_flight.n = 0;
    spill_set_active(0);
}


bool tr_needs_flush(void) { return part_full(0) || part_full(1); }

// The same question for one view. With the spill gate on, a view that has no room of its own first parks its
// chunks in part 0 and continues in the reserved emergency chunk (or in its reclaimed own chunk), so another
// view's spare chunk is not required.
bool tr_needs_flush_view(int view) {
    // The same first-five rule as the decline log: this runs on every translation while the cache is full.
    static u32 logged[16];
    // A P0-direct chunk reserved its code slot and metadata slices when it was handed to the view, so part 0
    // being close to full for ordinary appends says nothing about the view's remaining room. This also keeps
    // the tiny-cache multi-vCPU path usable: a view that just received a direct slot can fill it without a
    // reset per translation. A kernel/shared translation for the same view is handled by do_translate's
    // needs_reset decline (and a single-vCPU tr_flush_all), not by aborting.
    if (view >= 0 && view < MAX_VIEWS && p0_direct_room((u32)view))
        return false;
    // Part 0 is close to its soft limit. Reset through the host now, while a full flush can still clear the
    // cursor and the reserved metadata slices, rather than letting an ordinary append, a spill or a P0-direct
    // reservation run into the hard limit. A view with no direct room is the one that needs ordinary part 0.
    if (p0_soft_limit()) {
        u32 why = 3u; // distinct from the part0/hblock reasons below
        if (logged[why]++ < 5)
            fprintf(stderr, "p0-spill: view %d needs flush: part0 past its soft watermark "
                            "(cursor %u/%llu words, table %u map %u)\n",
                    view, (u32)(cc_cursor - cc_base), (unsigned long long)((cc_limit + 3) / 4), p0_table_top, p0_map_top);
        return true;
    }
    // Single-vCPU parity with the empty branch of tr_spill_start: an empty view with no part 1 chunk and no
    // continuation can still take a free part 0 hole even when ordinary part 0 appends are full. (With several
    // vCPUs the Engine calls tr_spill_start, which does this and returns TR_SPILL_DONE.) It needs no other vCPU
    // to leave the cache, and the hole is already reserved, so it is checked before the hard-full test.
    if (view >= 0 && view < MAX_VIEWS && cfg.p0_spill && ctx_ptr && ctx_ptr->vcpu_count == 1 &&
        view_first_chunk[view] == P1_CHUNK_NONE && p1_owned_chunk_with_room((u32)view) < 0 &&
        p1_emergency == P1_CHUNK_NONE && !p1_has_free_chunk() && p0_direct_alloc((u32)view) >= 0)
        return false;
    bool p0_full = part_full(0);
    bool hblock_full = hblock_count[1] >= BLOCKS_MAX - 2;
    if (p0_full || hblock_full) {
        u32 why = p0_full ? 1u : 2u;
        if (logged[why]++ < 5)
            fprintf(stderr, "p0-spill: view %d needs flush: part0 %d hblock %d view_room %d free_chunk %d\n",
                    view, (int)p0_full, (int)hblock_full, p1_owned_chunk_with_room((u32)view), p1_has_free_chunk());
        return true;
    }
    int owned = p1_owned_chunk_with_room((u32)view);
    if (owned >= 0)
        return false;
    if (cfg.p0_spill && tr_spill_for(view))
        return false;
    if (p1_has_room_for_view((u32)view))
        return false;
    bool free_chunk = p1_has_free_chunk();
    u32 why = 4u | (free_chunk ? 8u : 0u);
    if (logged[why]++ < 5)
        fprintf(stderr, "p0-spill: view %d needs flush: part0 0 hblock 0 view_room %d free_chunk %d\n",
                view, owned, (int)free_chunk);
    return true;
}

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

// A dropped view's chunks go back to the pool, so its dead-block hints must not survive: entry_word would
// point into code another view now owns. A collision that replaced the hint already left nothing to clear.
static void forget_dead_hint(u32 idx) {
    HostBlock *hb = &hblocks[idx];
    if (!hb->read_bytes)
        return;
    u32 slot = dead_slot(hb->view, hb->rip);
    if (dead_slots[slot] == idx + 1)
        dead_slots[slot] = 0;
}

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
    if (cfg.no_reuse || hb->frame[1] != ~0ULL || hb->frame[0] >= cfg.ram_size || read_copied[cur_part] + (hi - lo) > end)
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

static bool reuse_dead_block(u32 key, int cpl, u64 rip, TrResult *res) {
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
    if (hb->compat != tr_compat) return reuse_rejected(TR_REUSE_COMPAT);
    if (!fetch_walk(rip, &gpa)) return reuse_rejected(TR_REUSE_FETCH);
    if ((gpa & ~0xfffULL) != hb->frame[0]) return reuse_rejected(TR_REUSE_FRAME);
    if (ctx_ptr->vcpu_count > 1 && hb->first_word != WORD_NOP) // only a nop can come back under a peer running it
        return reuse_rejected(TR_REUSE_SMP_ENTRY);
    if (memcmp(ram_at(hb->frame[0] + hb->read_off), read_copies + hb->read_copy, hb->read_bytes))
        return reuse_rejected(TR_REUSE_BYTES);
    u32 *entry = cc_base + hb->entry_word, dead = WORD_DEAD;
    if (!__atomic_compare_exchange_n(entry, &dead, hb->first_word, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return reuse_rejected(TR_REUSE_ENTRY_CAS); // something that ran into it has since been sent on to a newer block, for good
    // Revive both copies of a spilled block. They hold the same first word, and leaving one poisoned would let a
    // surviving direct branch into the part 1 copy trap where the map now leads to the part 0 copy.
    if (hb->old_entry_word != ~0u && hb->old_entry_word != hb->entry_word) {
        u32 *old = cc_base + hb->old_entry_word, old_dead = WORD_DEAD;
        if (!__atomic_compare_exchange_n(old, &old_dead, hb->first_word, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            *entry = WORD_DEAD;
            sys_icache_invalidate(entry, 4);
            return reuse_rejected(TR_REUSE_ENTRY_CAS);
        }
        sys_icache_invalidate(old, 4);
    }
    sys_icache_invalidate(entry, 4);
    code_published();
    hb->dead = false;
    u32 idx = it - 1;
    if (!hb->on_frame) {
        u32 *head = &frame_head[hb->frame[0] >> 12];
        hb->next_on_frame[0] = *head;
        *head = idx + 1;
        hb->on_frame = true;
    }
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
    stats.reused++;
    return true;
}

// A block joins the chains that find it to kill it.
static void link_block(u32 idx) {
    HostBlock *hb = &hblocks[idx];
    for (int f = 0; f < 2; f++) {
        if (hb->frame[f] != ~0ULL && hb->frame[f] < cfg.ram_size) {
            u32 *head = &frame_head[hb->frame[f] >> 12];
            hb->next_on_frame[f] = *head;
            *head = idx + 1;
        }
    }
    u32 *head = &page_head[page_slot(hb->rip)];
    hb->next_on_page[0] = *head;
    *head = idx + 1;
    if (hb->frame[1] != ~0ULL) { // it runs on into the next page
        head = &page_head[page_slot(hb->rip + 4096)];
        hb->next_on_page[1] = *head;
        *head = idx + 1;
    }
    if (!(hb->view & KEY_DOMAIN)) {
        hb->next_in_view = view_head[hb->view];
        view_head[hb->view] = idx + 1;
    }
    hb->on_frame = hb->on_page = hb->on_view = true;
}

static TrResult do_translate(int key, int view, u64 cr3, int cpl, u64 rip, bool single) {
    u64 t0 = mach_absolute_time();
    TrResult res = {0};
    res.frames[0] = res.frames[1] = ~0ULL;
    static Insn list[MAX_INSNS];
    walk_cr3 = cr3;
    walk_cpl = cpl;
    tr_cpl = cpl;
    cur_part = KEY_PART(key);
    int p0d = -1;
    // Part 0 has its own byte budget; part 1 asks whether this view can still write somewhere, and falls back
    // to the global reset only when it owns no chunk with room and the pool has no free chunk.
    if (cur_part ? tr_needs_flush_view(view) : tr_needs_full_reset()) {
        // Several vCPUs: this thread holds the translator lock but the others may be running in the cache, so
        // tr_flush_all would have to abort. Return a host-visible decline instead; the Engine takes every vCPU
        // out, flushes, and retries this translation. Nothing has been emitted or published at this point.
        if (ctx_ptr && ctx_ptr->vcpu_count > 1) {
            res.needs_reset = 1;
            return res;
        }
        flush_everything();
        res.flushed = true;
    }
    // A view with no writable part 1 chunk may have been handed a P0-direct chunk by tr_needs_flush_view or
    // tr_spill_start. It then emits in part 0 with the part 0 stubs, cursors and pc maps.
    if (cur_part && p1_owned_chunk_with_room((u32)view) < 0 && p0_direct_room((u32)view)) {
        p0d = view_p0_direct[(u32)view];
        cur_part = 0;
    }
    if (!cur_part) // part 1 picks its chunk just before emitting, once the block's shape is known
        tr_cc = p0d >= 0 ? cc_base + (u64)p0d * CHUNK_WORDS + p0d_cursor[p0d] : cc_cursor;

    int count = 0;
    u64 pc = rip, page = rip & ~0xfffULL, frame;
    if (!single) {
        if (frame_unprotected(rip, &frame)) {
            res.unprotected = frame + 1;
            res.key = key;
            return res;
        }
        if (reuse_dead_block((u32)key, cpl, rip, &res)) {
            res.key = key;
            stats.translate_ns += mach_absolute_time() - t0;
            return res;
        }
    }
    fetch_lo = ~0ULL;
    fetch_hi = 0;
    // Before the bytes, as the mapping can move at any time: a frame walked after them could be one the block was never read from, and looking again later would agree with it.
    u64 gpa0 = 0, gpa1 = ~0ULL;
    fetch_walk(rip, &gpa0);
    res.frames[0] = gpa0 & ~0xfffULL;
    compile_inputs_begin(rip, cpl, tr_compat, (u32)key, res.frames[0], single);
    do {
        if ((pc & 0xfff) > 4096 - 15) {
            if (!fetch_walk((pc | 0xfff) + 1, &gpa1))
                gpa1 = ~0ULL;
            if (!single && frame_unprotected((pc | 0xfff) + 1, &frame)) {
                compile_inputs_reject(TR_CI_UNPROTECTED);
                compile_inputs_finish();
                res.unprotected = frame + 1;
                return res;
            }
        }
        x86_decode(pc, &list[count]);
        Insn *in = &list[count];
        if (in->op == OP_BAD && in->why && !strcmp(in->why, "FETCH_FAULT")) {
            if (count == 0) {
                compile_inputs_reject(TR_CI_FETCH_FAULT);
                compile_inputs_finish();
                res.fetch_fault_va = in->target ? in->target : pc;
                return res;
            }
            break; // cut the block before it, the fault belongs to the instruction when it runs
        }
        if (in->op == OP_BAD || in->op == OP_UD)
            compile_inputs_reject(TR_CI_UNSUPPORTED);
        // PFN-shared user blocks must stay within a single 4 KiB frame so another process mapping a
        // different neighbor page cannot execute stale bytes. Cut before a straddling trailing insn.
        if (IS_KEY_PFN_USER(key) && count > 0 && in->next > page + 4096)
            break;
        pc = in->next;
        count++;
        if (in->next > page + 4096 && count > 0) {
            // Crossed into the next page: record it, end here.
            if (gpa1 != ~0ULL)
                res.frames[1] = gpa1 & ~0xfffULL;
            break;
        }
    } while (!single && count < MAX_INSNS && !insn_is_terminator(&list[count - 1]) && (pc & ~0xfffULL) == page);

    // If the very first instruction of a PFN-shared user block straddles onto a second page, demote it
    // to a per-view part 1 block so neighbor-page differences between processes remain sound.
    if (IS_KEY_PFN_USER(key) && res.frames[1] != ~0ULL) {
        key = view;
        cur_part = 1;
        if (tr_needs_flush_view(view)) {
            compile_inputs_abandon();
            if (ctx_ptr && ctx_ptr->vcpu_count > 1) {
                res.needs_reset = 1;
                res.key = key;
                return res;
            }
            flush_everything();
            res.flushed = true;
        }
        if (p1_owned_chunk_with_room((u32)view) < 0 && p0_direct_room((u32)view)) {
            p0d = view_p0_direct[(u32)view];
            cur_part = 0;
        }
    }

    Insn *last = &list[count - 1];
    bool fallthrough_end = !(last->op == OP_JMP || last->op == OP_JMPI || last->op == OP_RET || last->op == OP_BAD ||
                             last->op == OP_UD || last->op == OP_IRET);
    int live;
    if (last->op == OP_JMP)
        live = flags_needed_at(last->target, page, 2, list, count);
    else if (!fallthrough_end)
        live = F_ARITH;
    else
        live = flags_needed_at(last->next, page, 2, list, count);
    static u8 live_after[MAX_INSNS];
    for (int i = count - 1; i >= 0; i--) {
        Insn *in = &list[i];
        if (in->op == OP_JCC || in->op == OP_JRCXZ)
            live |= flags_needed_at(in->target, page, 1, list, count);
        else if (in->op == OP_CALL || in->op == OP_CALLI)
            live = F_ARITH; // the callee and the landing pad are unknown
        else if (in->op == OP_JMP || in->op == OP_JMPI || in->op == OP_RET)
            live = i == count - 1 ? live : F_ARITH;
        live_after[i] = (u8)(cfg.all_flags_live ? F_ARITH : live);
        live = (live & ~in->writes) | insn_reads(in);
    }

    block_insns = list;
    insn_total = count;
    int chunk = -1;
    u32 map0, map_at;
    u32 *start;
emit_again:
    pend_count = 0;
    if (cur_part) {
        chunk = p1_pick_chunk((u32)view);
        if (chunk < 0) { // the view-aware flush above should have guaranteed one; a race with another view can still lose it
            // Nothing of this block is published. Ask the host for a controlled reset instead of aborting with
            // other vCPUs in the cache; the Engine retries after the flush.
            compile_inputs_abandon();
            fprintf(stderr, "translate: no room in part 1 after the flush; requesting a controlled reset\n");
            res.needs_reset = 1;
            return res;
        }
        start = P1_CHUNK_CC((u32)chunk) + chunk_cursor[chunk];
        map0 = P1_CHUNK_MAP_INDEX((u32)chunk) + chunk_map_used[chunk];
    } else if (p0d >= 0) {
        start = cc_base + (u64)p0d * CHUNK_WORDS + p0d_cursor[p0d];
        map0 = p0d_map_base[p0d] + p0d_map_used[p0d];
    } else {
        u32 next_w = (u32)(cc_cursor - cc_base);
        u32 need = cc_limit > 0x40000u ? (0x40000u / 4u) : P1_HEADROOM_WORDS;
        if (!p0_linear_find(next_w, need, &next_w)) {
            compile_inputs_abandon();
            res.needs_reset = 1;
            res.key = key;
            return res;
        }
        cc_cursor = cc_base + next_w;
        start = cc_cursor;
        map0 = pc_map_used;
    }
    tr_cc = start;
    map_at = map0;
    if (ctx_ptr->vcpu_count > 1) // a kill patches the entry word under peers running it: nop to svc is a change the architecture allows, an arbitrary word isn't
        E(0xD503201Fu);
    u32 *last_arm = NULL;
    int last_op = -1;
    for (int i = 0; i < count; i++) {
        const Insn *in = &list[i];
        insn_arm[i] = tr_cc;
        if (last_arm)
            stats.op_words[last_op & 127] += (u64)(tr_cc - last_arm);
        last_arm = tr_cc;
        last_op = in->op;
        stats.op_insns[in->op & 127]++;
        pc_map[map_at].arm_word = (u16)(tr_cc - start);
        pc_map[map_at].rip_off = (u16)(in->rip - rip);
        map_at++;
        stats.insns++;
        if (tr_x87_turbo && !single && in->op == OP_X87) {
            int n = emit_x87_turbo_region(list, i, count);
            if (n > 0) {
                for (int k = i + 1; k < i + n; k++) {
                    insn_arm[k] = NULL;
                    stats.op_insns[list[k].op & 127]++;
                    stats.insns++;
                }
                i += n - 1;
                continue;
            }
        }
        switch (in->op) {
            case OP_JCC:
            case OP_JRCXZ:
            case OP_JMP:
            case OP_CALL:
            case OP_CALLI:
            case OP_JMPI:
            case OP_RET:
                emit_control(in, i, live_after[i]);
                break;
            case OP_BAD:
                emit_stop(in->rip, in->why);
                break;
            case OP_UD:
                svc(SVC_UD);
                break;
            case OP_SSE:
            case OP_LDMXCSR:
            case OP_STMXCSR:
                emit_sse(in, live_after[i]);
                break;
            case OP_X87:
                emit_x87(in);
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
                if (i && in->reg == 3 && !in->to_reg && in->rm == 0 && !cfg.keep_kernel_tables && tr_cpl == 0) {
                    // XNU's Meltdown fix, from 10.13.2: a process runs on tables holding little of the kernel, and every way in and out changes between them and the full ones,
                    // through two fields of its per-CPU data. Those are the same to a process, which can't read the kernel's pages either way, so it stays on the full tables.
                    // Going out, that is nothing to do. Coming in, the tables may be the other ones if TCG took it out, so look.
                    const Insn *p = &list[i - 1];
                    if (p->op == OP_MOV && p->seg == 2 && p->to_reg && p->reg == 0 && !p->rm_reg) {
                        if (p->disp == 0x138)
                            break;
                        if (p->disp == 0x140) {
                            Addr a = {.base = CTX, .imm = __builtin_offsetof(EngineCtx, cr3)};
                            ldst(1, 8, S0, a);
                            logic_sh(1, 2, 0, S0, S0, 0, 0, 0); // eor with rax
                            ubfx(1, S0, S0, 12, 40); // the tables, whatever the PCID
                            u32 *same = tr_cc;
                            cbz(0, 1, S0, 0);
                            emit_monitor_op(in);
                            *same |= ((u32)(tr_cc - same) & 0x7ffff) << 5;
                            break;
                        }
                    }
                }
                emit_monitor_op(in);
                break;
            case OP_MOV_DR:
            case OP_INVLPG:
            case OP_INVPCID:
            case OP_WBINVD:
            case OP_CLTS:
            case OP_LGDT:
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
                break;
            default:
                emit_int(in, live_after[i]);
                break;
        }
    }
    u32 *tail = tr_cc;
    if (last_arm)
        stats.op_words[last_op & 127] += (u64)(tr_cc - last_arm);
    if (fallthrough_end) {
        svc(SVC_DIRECT);
        stub_lit(last->next);
    }
    for (int i = 0; i < pend_count; i++) {
        u32 *stub = tr_cc;
        svc(pend[i].kind);
        stub_lit(pend[i].target);
        if (pend[i].kind == SVC_JCC)
            E((u32)(stub - pend[i].site));
        fix(pend[i].site, pend[i].form, stub);
    }
    if (cur_part && (u32)(tr_cc - P1_CHUNK_CC((u32)chunk)) > chunk_words((u32)chunk)) {
        // The 64 KiB headroom and MAX_INSNS make this unreachable in practice. If a block ever did outgrow
        // it, nothing of the block is published yet: retire the chunk and emit the block again in the next
        // one, so no block ever spans a chunk boundary.
        chunk_cursor[chunk] = chunk_words((u32)chunk);
        goto emit_again;
    }
    if (p0d >= 0 && (u32)(tr_cc - (cc_base + (u64)p0d * CHUNK_WORDS)) > p0_direct_words((u32)p0d)) {
        // The 64 KiB headroom and MAX_INSNS make this unreachable in practice. If a block ever did outgrow
        // its slot, nothing of the block is published yet: fill the slot, take another one, and emit again.
        p0d_cursor[p0d] = p0_direct_words((u32)p0d);
        p0d = p0_direct_alloc((u32)view);
        if (p0d < 0) {
            // The cap (or a full part 0) refuses another slot. Nothing of this block is published: decline and
            // let the host reset with every other vCPU out, then retry.
            compile_inputs_abandon();
            fprintf(stderr, "translate: P0-direct overflow with no slot left under the cap; requesting a controlled reset\n");
            res.needs_reset = 1;
            return res;
        }
        goto emit_again;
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
            it = other->frame[0] == res.frames[0] ? other->next_on_frame[0] : other->next_on_frame[1];
        }
    }

    // Registers the block. A P0-direct block is part 0 code but a private block: it uses the part 1
    // HostBlock pool, whose count is reset exactly when the view's code is dropped, so the index-parallel
    // part 0 block table used by LINEAR slices is never disturbed.
    u32 idx = p0d >= 0 ? BLOCKS_MAX + hblock_count[1]++ : BLOCK_BASE(cur_part) + hblock_count[cur_part]++;
    HostBlock *hb = &hblocks[idx];
    memset(hb, 0, sizeof *hb);
    hb->rip = rip;
    hb->view = (u32)key; // one reading: the tables can change under this, and which part of the cache it's in goes by this
    hb->entry_word = (u32)(start - cc_base);
    hb->old_entry_word = ~0u;
    hb->frame[0] = res.frames[0];
    hb->frame[1] = res.frames[1];
    hb->cpl = (u8)cpl;
    hb->compat = tr_compat;
    hb->first_word = *start;
    hb->on_frame = hb->on_page = hb->on_view = true;
    if (!single)
        remember_reads(hb, rip);
    link_block(idx);
    BlockEntry *be = cur_part ? P1_CHUNK_BLOCKS((u32)chunk) + 1 + chunk_block_used[chunk]
                     : p0d >= 0 ? block_table + p0d_table_base[p0d] + 1 + p0d_block_used[p0d]
                                 : &block_table[idx];
    be->rip = rip;
    be->key = hb->view;
    be->hb_index = idx;
    be->arm_off = (u32)(start - cc_base);
    be->arm_words = (u32)(tr_cc - start);
    if (cur_part == 1 && (u32)view < MAX_VIEWS) {
        view_p1_bytes[view] += (u64)(tr_cc - start) * 4;
        view_p1_blocks[view]++;
    } else if (cur_part == 0) {
        p0_code_bytes += (u64)(tr_cc - start) * 4;
    }
    be->map_off = map0;
    be->map_count = (u32)(map_at - map0);
    if (!cur_part && p0d < 0)
        code_dir_mark_linear((u32)(start - cc_base), (u32)(tr_cc - cc_base));
    if (cur_part) {
        // The chunk header's used count is the monitor's publication point for this entry: store it last.
        __atomic_store_n(&((BlockChunkHeader *)P1_CHUNK_BLOCKS((u32)chunk))->used, chunk_block_used[chunk] + 1, __ATOMIC_RELEASE);
        chunk_block_used[chunk]++;
    } else if (p0d >= 0) {
        __atomic_store_n(&((BlockChunkHeader *)(block_table + p0d_table_base[p0d]))->used, p0d_block_used[p0d] + 1, __ATOMIC_RELEASE);
        p0d_block_used[p0d]++;
    }
    if (!single) {
        map_insert((int)hb->view, rip, idx + 1);
        hb->registered = true;
    }
    __sync_synchronize();
    ctx_ptr->block_count = hblock_count[0];
    ctx_ptr->block_count_private = hblock_count[1];
    if (cur_part) {
        chunk_cursor[chunk] = (u32)(tr_cc - P1_CHUNK_CC((u32)chunk));
        chunk_map_used[chunk] = map_at - P1_CHUNK_MAP_INDEX((u32)chunk);
    } else if (p0d >= 0) {
        p0d_cursor[p0d] = (u32)(tr_cc - (cc_base + (u64)p0d * CHUNK_WORDS));
        p0d_map_used[p0d] = map_at - p0d_map_base[p0d];
    } else {
        cc_cursor = tr_cc;
        pc_map_used = map_at;
    }
    sys_icache_invalidate(start, (u8 *)tr_cc - (u8 *)start);
    code_published();
    stats.blocks++;
    stats.words += tr_cc - start;
    stats.exit_words += (u64)(tr_cc - tail);
    res.arm = tr_cc_va(start);
    res.key = key;
    stats.translate_ns += mach_absolute_time() - t0;
    return res;
}

// Privileged and rare instructions run in the monitor. Views are per CPL, so CPL-3 code simply takes #GP where it must.
static void emit_monitor_op(const Insn *in) {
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
        case OP_CPUID:
            svc(SVC_CPUID);
            break;
        case OP_RDTSC: {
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
            break;
        }
        case OP_RDTSCP:
            svc(SVC_RDTSCP);
            break;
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
            movimm(S1, in->next);
            a.imm = __builtin_offsetof(EngineCtx, irq_shadow_rip);
            ldst(0, 8, S1, a);
            a.imm = __builtin_offsetof(EngineCtx, irq_pending);
            ldst(1, 4, S0, a);
            a.imm = __builtin_offsetof(EngineCtx, irq_line);
            ldst(1, 4, S1, a);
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
            if (in->to_reg && cr != 8) { // the context holds them, and only the monitor changes them
                Addr a = {.base = CTX};
                a.imm = cr == 0   ? __builtin_offsetof(EngineCtx, cr0)
                        : cr == 2 ? __builtin_offsetof(EngineCtx, cr2)
                        : cr == 3 ? __builtin_offsetof(EngineCtx, cr3)
                                  : __builtin_offsetof(EngineCtx, cr4);
                ldst(1, 8, in->rm, a);
                break;
            }
            movimm(S0, (u64)cr);
            if (in->to_reg) {
                svc(SVC_MOV_CR_READ);
                mov_reg(1, in->rm, S0);
            } else {
                mov_reg(1, S1, in->rm);
                svc(SVC_MOV_CR_WRITE);
            }
            break;
        }
        case OP_MOV_DR:
            emit_stop(in->rip, "debug registers");
            break;
        case OP_INVLPG: {
            Insn t = *in;
            mov_reg(1, S0, addr_reg(&t));
            svc(SVC_INVLPG);
            break;
        }
        case OP_INVPCID:
            svc(SVC_INVPCID);
            break;
        case OP_WBINVD:
            svc(SVC_WBINVD);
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
        case OP_LTR: {
            int mode = in->sub; // 0 ltr, 1 str, 2 lldt, 3 sldt
            bool read = mode == 1 || mode == 3;
            int svcn = mode == 0 ? SVC_LTR : mode == 1 ? SVC_STR : mode == 2 ? SVC_LLDT : SVC_SLDT;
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
            if (in->pop_seg) { // the monitor moves the stack, once the load is accepted
                movimm(S0, (u64)in->sub | (u64)in->sz << 8);
                Addr a = {.base = 4};
                ldst(1, in->sz, S1, a);
                svc(SVC_MOV_SEG_WRITE);
            } else if (in->to_reg) {
                Addr from = {.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, seg_sel) + in->sub * 2};
                ldst(1, 2, S0, from);
                if (in->rm_reg)
                    gpr_write(in->rm, in->sz == 2 ? 2 : in->sz, false, S0);
                else
                    ldst(0, 2, S0, addr_prepare(in, 2));
            } else {
                movimm(S0, in->sub);
                if (in->rm_reg)
                    mov_reg(1, S1, in->rm);
                else
                    ldst(1, 2, S1, addr_prepare(in, 2));
                svc(SVC_MOV_SEG_WRITE);
            }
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
            // Probe both ends, so the monitor's access cannot fault for the guest's reasons. TS comes before any fault, hence the NEON word first.
            E(0x4F00E400u | V_MEM);
            int r = addr_reg(in);
            if (r != S0)
                mov_reg(1, S0, r);
            movimm(S2, in->sz == 8);
            ubfx(1, S1, S0, 0, 4);
            cbz(0, 1, S1, 2);
            svc(SVC_GP0);
            Addr a = {.base = S0};
            ldst(1, 8, XZR, a);
            a.imm = 504;
            ldst(1, 8, XZR, a);
            if (in->op == OP_FXSAVE) {
                a.imm = 0;
                ldst(1, 8, S1, a);
                ldst(0, 8, S1, a);
                a.imm = 504;
                ldst(1, 8, S1, a);
                ldst(0, 8, S1, a);
            }
            svc(in->op == OP_FXSAVE ? SVC_FXSAVE : SVC_FXRSTOR);
            break;
        }
        default:
            emit_stop(in->rip, "no monitor path for this instruction");
    }
}

void tr_init(const TrConfig *config) {
    cfg = *config;
    if (cfg.profile_invalidations && (mach_timebase_info(&invalidation_timebase) != KERN_SUCCESS || !invalidation_timebase.denom))
        cfg.profile_invalidations = false;
    stats.invalidation_profile_enabled = cfg.profile_invalidations;
    cc_base = (u32 *)(cfg.priv + OFF_CC);
    tr_cc = cc_base;
    cc_cursor = cc_base;
    block_table = (BlockEntry *)(cfg.priv + OFF_BLOCKS);
    pc_map = (PcMap *)(cfg.priv + OFF_PCMAP);
    ctx_ptr = (EngineCtx *)(cfg.priv + OFF_CTX);
    compile_inputs_init();
    tr_precise_flags = cfg.precise_flags;
    tr_has_tzcnt = cfg.has_tzcnt_lzcnt;
    tr_hybrid = cfg.hybrid;
    tr_x87_stubs_mask = cfg.hybrid ? 0x3FFFFu : 0u;
    const char *x87_stubs_env = getenv("ENGINE_X87_STUBS");
    if (x87_stubs_env && x87_stubs_env[0] == '1')
        tr_x87_stubs_mask = 0x3FFFFu;
    const char *x87_mask_env = getenv("VAG_X87_STUBS_MASK");
    if (x87_mask_env && x87_mask_env[0])
        tr_x87_stubs_mask = (u32)strtoul(x87_mask_env, NULL, 0);
    tr_x87_turbo = cfg.hybrid;
    const char *x87_turbo_env = getenv("VAG_X87_TURBO");
    if (x87_turbo_env && x87_turbo_env[0])
        tr_x87_turbo = x87_turbo_env[0] != '0';
    tr_no_bulk_rep = cfg.no_bulk_rep;
    tr_profile_shift_helpers = cfg.profile_shift_helpers;
    tr_inline_shr8 = cfg.inline_shr8;
    tr_page_rep = cfg.page_rep;
    stats.inline_shr8_enabled = cfg.inline_shr8;
    stats.page_rep_enabled = cfg.page_rep;
    stats.spill_enabled = cfg.p0_spill;
    stats.spill_chunks = stats.spill_bytes = stats.spill_failures = stats.spill_released = 0;
    stats.spill_reclaimed = stats.spill_timeouts = 0;
    stats.p0_direct_chunks = stats.p0_direct_declines = stats.p0_direct_released = 0;
    stats.spill_preacked = 0;
    p0_spill_epoch_serial = 0;
    stats.retain_shared_dead_enabled = cfg.retain_shared_dead;
    stats.shared_dead_retained_hints = stats.shared_dead_cleared_hints = 0;
    cc_limit = cfg.code_cache_bytes ? cfg.code_cache_bytes : CC_SIZE;
    // Part 0 keeps its byte budget; part 1 spends the same budget in 1 MiB chunks, the last cut at the budget,
    // so a test can shrink the pool while every chunk boundary stays fixed.
    p1_chunk_count = (u32)((cc_limit + CHUNK_BYTES - 1) / CHUNK_BYTES);
    if (p1_chunk_count < 1)
        p1_chunk_count = 1;
    if (p1_chunk_count > P1_CHUNKS)
        p1_chunk_count = P1_CHUNKS;
    p1_reset_allocator();
    p0_meta_reset();
    code_dir_init();
    spill_set_active(0);
    tr_stub_lookup = cfg.stub_lookup;
    tr_stub_ret_miss = cfg.stub_ret_miss;
    tr_stub_pushf = cfg.stub_pushf;
    tr_stub_sahf = cfg.stub_sahf;
    hblocks = calloc(BLOCKS_MAX * 2, sizeof(HostBlock));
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
    frame_first_cr3_count = cfg.ram_size >> 12;
    frame_first_cr3 = cfg.share_user_pfn && frame_first_cr3_count ? calloc(frame_first_cr3_count, sizeof(u32)) : NULL;
    dead_slots = calloc(DEAD_SLOTS, sizeof(u32));
    read_copies = mmap(NULL, READ_COPY_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    page_head = calloc(PAGE_HEADS, sizeof(u32));
}

TrResult tr_translate(int view, uint64_t cr3, int cpl, bool compat, uint64_t rip, bool single) {
    tr_compat = compat; // the asking vCPU's: ctx_ptr is the first vCPU's, whatever it is running
    tr_fpcr_merges_scalar = ctx_ptr->fpcr_merges_scalar != 0;
    if (view > view_high)
        view_high = view;
    int key = block_key(view, cr3, cpl, rip, single);
    if (!single) {
        u32 hit = map_find(key, rip);
        int hit_key = key;
        // A PFN-shared candidate whose first instruction straddled a 4 KiB boundary was demoted to `view`.
        if (!hit && IS_KEY_PFN_USER(key) && (rip & 0xfffULL) > 4096 - 15) {
            hit = map_find(view, rip);
            if (hit)
                hit_key = view;
        }
        if (hit) {
            if ((hit_key & KEY_DOMAIN) && cpl == 3)
                stats.shared_found++;
            TrResult r = {0};
            r.arm = tr_cc_va(cc_base + hblocks[hit - 1].entry_word);
            r.frames[0] = hblocks[hit - 1].frame[0];
            r.frames[1] = hblocks[hit - 1].frame[1];
            r.key = hit_key;
            return r;
        }
    }
    TrResult r = do_translate(key, view, cr3, cpl, rip, single);
    if ((r.key & KEY_DOMAIN) && cpl == 3 && !r.unprotected && !r.needs_reset && !r.fetch_fault_va)
        stats.shared_blocks++;
    return r;
}

// The block holding a code cache word. The directory names the metadata slice
// for the word's 1 MiB: part 0's append-only table, a part 1 chunk, or a spill
// copy. FREE and RETIRED slices hold no block.
static HostBlock *block_at(u32 word) {
    CodeSlot *s = (CodeSlot *)(cfg.priv + OFF_CODE_DIR) + code_slot_index(word);
    u32 kind = SLOT_KIND_META(__atomic_load_n(&s->meta, __ATOMIC_ACQUIRE));
    if (kind != SLOT_LINEAR && kind != SLOT_P1 && kind != SLOT_SPILL && kind != SLOT_P0DIRECT)
        return 0;
    if (kind == SLOT_P1 && code_slot_index(word) - CC_CHUNKS >= p1_chunk_count)
        return 0;
    BlockEntry *t = (BlockEntry *)(cfg.priv + SLOT_TABLE_OFF(s));
    u32 first = kind == SLOT_LINEAR ? 0 : 1;
    u32 used = kind == SLOT_LINEAR ? hblock_count[0] : block_slice_used(t);
    BlockEntry *b = block_in_slice(t, first, used, word);
    return b ? &hblocks[b->hb_index] : 0;
}

// A cross-key transfer cannot bind permanently to one view's ARM target. Give
// calls AND jumps an ordinary view lookup instead of trapping on every visit.
// The lookup preserves NZCV; keep LR too, whether the original site was BL or
// a jump stub. Nothing else enters this tail: interrupted tails are stepped
// through in the same way as the existing call and lookup stubs.
void tr_lookup_tail(uint64_t site, uint64_t target) {
    u32 *s = cc_host(site), was = *s;
    bool call = (was & 0xFC000000u) == 0x94000000u;
    bool jump = was == (0xD4000001u | SVC_DIRECT << 5) || was == (0xD4000001u | SVC_JCC << 5);
    if (!call && !jump)
        return;
    u32 word = (u32)(s - cc_base);
    CodeSlot *slot = (CodeSlot *)(cfg.priv + OFF_CODE_DIR) + code_slot_index(word);
    u32 kind = SLOT_KIND_META(__atomic_load_n(&slot->meta, __ATOMIC_ACQUIRE));
    u32 chunk = 0, *tail;
    if (kind == SLOT_P1) {
        chunk = code_slot_index(word) - CC_CHUNKS;
        if (chunk >= p1_chunk_count || chunk_cursor[chunk] + P1_TAIL_WORDS > chunk_words(chunk))
            return; // the site's chunk is full: leave the stub alone rather than reset the cache
        tail = tr_cc = P1_CHUNK_CC(chunk) + chunk_cursor[chunk];
        cur_part = 1;
    } else if (kind == SLOT_LINEAR || kind == SLOT_SPILL || kind == SLOT_P0DIRECT) {
        // Part 0 code, whether it was emitted there, copied there, or written in place
        // by a P0-direct chunk: a tail is ordinary part 0 append, skipping over non-linear slots.
        u32 next_w = (u32)(cc_cursor - cc_base);
        if (!p0_linear_find(next_w, P1_TAIL_WORDS, &next_w))
            return;
        cc_cursor = cc_base + next_w;
        tail = tr_cc = cc_cursor;
        cur_part = 0;
    } else {
        return; // FREE or RETIRED: no code may be appended here
    }
    movimm(S0, target);
    mov_reg(1, S4, LR);
    bl_rel((int)((i64)(STUB(tr_stub_lookup) - tr_cc_va(tr_cc)) / 4));
    mov_reg(1, LR, S4);
    br(S2);
    if (cur_part) {
        chunk_cursor[chunk] = (u32)(tr_cc - P1_CHUNK_CC(chunk));
    } else {
        cc_cursor = tr_cc;
        code_dir_mark_linear((u32)(tail - cc_base), (u32)(tr_cc - cc_base));
    }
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

void tr_link(uint64_t site, int kind, uint64_t arm, int key) {
    u32 *s = cc_host(site);
    // A link is forever, so it may only join blocks of one domain: a chain from shared code into one view's code would be wrong in the next.
    // PFN-shared user blocks only share guaranteed mappings within a single 4 KiB page; cross-page transfers use tr_lookup_tail.
    HostBlock *from = block_at((u32)(s - cc_base));
    HostBlock *to = block_at((u32)(cc_host(arm) - cc_base));
    bool same_domain = from && (int)from->view == key &&
        (!IS_KEY_PFN_USER(key) || (to && (from->rip & ~0xfffULL) == (to->rip & ~0xfffULL)));
    u32 was = *s;
    if (from && !same_domain && (kind == SVC_CALL || kind == SVC_DIRECT || kind == SVC_JCC)) {
        if (to)
            tr_lookup_tail(site, to->rip);
        return;
    }
    if (!same_domain || site == arm || (kind != SVC_CALL && (was & 0xFFE0001Fu) != 0xD4000001u)) // a dead block's entry may have come back: that site runs on as it is
        return;
    i64 d = ((i64)arm - (i64)site) >> 2;
    if (d < -(1 << 25) || d >= (1 << 25)) // the parts of the cache are out of reach of each other
        return;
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
// hash_slots_used is declared at the top: the spill poison path clears a view's table too.

// Keys only: another vCPU may be reading a slot, and a key it has seen stays good with the address beside it, if only for a block that may be dead by now, which is safe to enter.
static void hash_empty(int view) {
    u64 *t = hash_table(view);
    for (u32 i = 0; i < HASH_ENTRIES; i++)
        t[i * 2] = 0;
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
    if (cfg.invalidation_membership) {
        membership_track(view, rip, arm);
        __atomic_thread_fence(__ATOMIC_RELEASE); // Publish membership before an existing-key value as well as a new key.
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
            t[h * 2 + 1] = arm;
            return;
        }
        if (key == 1 && tombstone == ~0u)
            tombstone = h; // not yet: rip may be further on, and two entries for it would outlive a kill
        if (key == 0) {
            if (tombstone != ~0u)
                h = tombstone;
            else
                hash_slots_used[view]++;
            t[h * 2 + 1] = arm;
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
            if (t[h * 2 + 1] == arm) {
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
            map_remove((int)hb->view, hb->rip);
            stats.invalidation_map_unlink_ns += invalidation_ns(mach_absolute_time() - began);
            began = mach_absolute_time();
            if (hb->view & KEY_DOMAIN)
                invalidate_shared_hashes(idx, true);
            else
                hash_remove_profiled((int)hb->view, hb->rip);
            stats.invalidation_hash_fanout_ns += invalidation_ns(mach_absolute_time() - began);
        } else {
            map_remove((int)hb->view, hb->rip);
            if (hb->view & KEY_DOMAIN)
                invalidate_shared_hashes(idx, false);
            else
                hash_remove((int)hb->view, hb->rip);
        }
    }
    if (shared_hash_views && idx < BLOCKS_MAX)
        memset(shared_hash_views[idx], 0, sizeof(*shared_hash_views));
    // Keep eager removal of every lookup to this entry and entry poisoning: SVC_DEAD starts with view_lookup,
    // and dead-block reuse can revive an entry. Conservative membership never makes lookup entries lazy.
    u32 *entry = cc_base + hb->entry_word;
    *entry = WORD_DEAD;
    // A spilled block's part 1 copy is still executable, and a direct branch may still reach it: poison both.
    if (hb->old_entry_word != ~0u && hb->old_entry_word != hb->entry_word) {
        u32 *old = cc_base + hb->old_entry_word;
        *old = WORD_DEAD;
        sys_icache_invalidate(old, 4);
    }
    if (sample) {
        u64 began = mach_absolute_time();
        sys_icache_invalidate(entry, 4);
        stats.invalidation_icache_ns += invalidation_ns(mach_absolute_time() - began);
    } else
        sys_icache_invalidate(entry, 4);
    stats.invalidated++;
    if (hb->read_bytes)
        dead_slots[dead_slot(hb->view, hb->rip)] = idx + 1;
}

int tr_invalidate_frame(uint64_t gpa, uint32_t why) {
    int n = 0;
    stats.kill_calls[why]++;
    if (gpa >= cfg.ram_size)
        return 0;
    u32 fr = (u32)(gpa >> 12);
    if (frame_first_cr3 && fr < frame_first_cr3_count)
        frame_first_cr3[fr] = 0;
    u32 it = frame_head[fr];
    frame_head[fr] = 0;
    u64 frame = gpa & ~0xfffULL;
    while (it) {
        HostBlock *hb = &hblocks[it - 1];
        u32 next = hb->frame[0] == frame ? hb->next_on_frame[0] : hb->next_on_frame[1];
        hb->on_frame = false;
        if (!hb->dead) {
            kill_block(it - 1);
            n++;
        }
        it = next;
    }
    stats.killed[why] += (u64)n;
    return n;
}

void tr_view_forget(int view) {
    hash_empty(view);
    hash_slots_used[view] = 0;
    stats.hash_forgets++;
}

int tr_invalidate_view_va(int view, uint64_t va, uint32_t why, bool unmoved, bool keeper) {
    int n = 0;
    u64 page = va & ~0xfffULL;
    u32 slot = page_slot(page);
    u32 *link = &page_head[slot];
    while (*link) {
        HostBlock *hb = &hblocks[*link - 1];
        u32 *next = &hb->next_on_page[(hb->rip >> 12 & (PAGE_HEADS - 1)) == slot ? 0 : 1];
        if (hb->dead) { // dead blocks leave here, which keeps the chains as short as the live blocks on these pages
            hb->on_page = false;
            *link = *next;
            continue;
        }
        u64 first = hb->rip & ~0xfffULL;
        bool here = first == page || (hb->frame[1] != ~0ULL && first + 4096 == page);
        if (here && (IS_KEY_PFN_USER(hb->view) || ((hb->view & KEY_DOMAIN) && !keeper))) { // only this view's sight of it changed: the block stands for the others
            hash_remove(view, hb->rip);
        } else if (here && ((int)hb->view == view || (hb->view & KEY_DOMAIN))) {
            kill_block(*link - 1);
            n++;
            hb->on_page = false;
            *link = *next;
            continue;
        }
        link = next;
    }
    stats.kill_calls[why]++;
    stats.killed[why] += (u64)n;
    if (unmoved)
        stats.killed_unmoved[why] += (u64)n;
    return n;
}

void tr_view_drop(int view) {
    stats.kill_calls[KILL_VIEW_DROP]++;
    for (u32 it = view_head[view]; it; it = hblocks[it - 1].next_in_view) {
        HostBlock *hb = &hblocks[it - 1];
        hb->on_view = false;
        if (!hb->dead) {
            kill_block(it - 1);
            stats.killed[KILL_VIEW_DROP]++;
        }
        forget_dead_hint(it - 1);
    }
    view_head[view] = 0;
    // Its blocks are dead and unregistered, so the code and metadata can be reused now. This is what makes
    // process churn reclaim part 1 without a global reset.
    p1_release_view_chunks((u32)view);
    view_p1_bytes[view] = 0;
    view_p1_blocks[view] = 0;
    memset(hash_table(view), 0, HASH_BYTES);
    hash_slots_used[view] = 0;
    ctx_ptr->tr_flushed = 1;
}

void tr_dump_view_usage(void) {
    u32 order[MAX_VIEWS];
    u64 total = 0;
    for (u32 i = 0; i < MAX_VIEWS; i++) { order[i] = i; total += view_p1_bytes[i]; }
    for (u32 i = 1; i < MAX_VIEWS; i++) {
        u32 v = order[i], j = i;
        while (j && view_p1_bytes[order[j - 1]] < view_p1_bytes[v]) { order[j] = order[j - 1]; j--; }
        order[j] = v;
    }
    fprintf(stderr, "view usage: p1 total %llu bytes, p0 %llu bytes, top:", (unsigned long long)total, (unsigned long long)p0_code_bytes);
    u32 shown = 0;
    for (u32 i = 0; i < MAX_VIEWS && shown < 12 && view_p1_bytes[order[i]]; i++, shown++)
        fprintf(stderr, " %u:%llu/%u", order[i], (unsigned long long)view_p1_bytes[order[i]], view_p1_blocks[order[i]]);
    if (shown < MAX_VIEWS && total) {
        u64 rest = 0;
        for (u32 i = shown; i < MAX_VIEWS; i++) rest += view_p1_bytes[order[i]];
        if (rest) fprintf(stderr, " +%llu", (unsigned long long)rest);
    }
    fprintf(stderr, "\n");
}
void tr_flush_all(void) {
    if (ctx_ptr->vcpu_count > 1) { // other vCPUs are running in this cache: the host gets them out first, and calls tr_flush_parked
        fprintf(stderr, "engine stop: code cache reset with other vCPUs running\n");
        abort();
    }
    // Part 0 past its soft watermark needs a full reset: a private reset keeps the cursor and the shared code,
    // so the same watermark would fire again on the next translation. Decide here, while a full reset is cheap.
    tr_flush_parked(tr_needs_full_reset());
}

// After new code is written and its cache maintenance done, before any lookup or
// link can lead another vCPU there: see EngineCtx.code_gen. Under the translator lock.
static void code_published(void) {
    static u64 generation;
    u64 g = ++generation;
    for (u64 i = 0; i < MAX_VCPUS; i++)
        __atomic_store_n(&((EngineCtx *)(cfg.priv + OFF_CTX + i * CTX_SLOT))->code_gen, g, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_SEQ_CST); // before a hash key or an existing key's new value
}

static void clear_code(u32 *from, u32 *to) {
    if (to <= from)
        return;
    memset(from, 0, (size_t)((u8 *)to - (u8 *)from));
    sys_icache_invalidate(from, (size_t)((u8 *)to - (u8 *)from));
}

void tr_flush_parked(bool everything) {
    tr_dump_view_usage();
    memset(view_p1_bytes, 0, sizeof view_p1_bytes);
    memset(view_p1_blocks, 0, sizeof view_p1_blocks);
    p0_code_bytes = 0;
    everything = everything || part_full(0);
    ctx_ptr->tr_flushed = 1;
    memset(frame_head, 0, (cfg.ram_size >> 12) * sizeof(u32));
    memset(page_head, 0, PAGE_HEADS * sizeof(u32));
    memset(view_head, 0, sizeof view_head);
    memset(block_map, 0, MAP_SIZE * sizeof(MapEntry));
    flush_dead_slots(everything);
    for (int v = 0; v <= view_high; v++)
        memset(hash_table(v), 0, HASH_BYTES);
    memset(hash_slots_used, 0, sizeof hash_slots_used);
    membership_clear_all(); // Both full and private-part flushes empty ALL view hashes before any block index is reused.
    // Return the reused span to zeros (UDF). A core may prefetch past the
    // cursor before the next translation lands there, and with old code left
    // in place that stale fetch would run silently. A zero traps, and the
    // monitor retries it once after synchronizing.
    for (u32 chunk = 0; chunk < p1_chunk_count; chunk++)
        clear_code(P1_CHUNK_CC(chunk), P1_CHUNK_CC(chunk) + chunk_cursor[chunk]);
    // Part 1's blocks are gone; any part 0 slice that copies one must go too, even for a private reset that
    // preserves ordinary part 0 code. P0-direct blocks are private too, so their slots go with the same reset.
    // This runs after the part 1 clear because the spill release uses each chunk's cursor.
    p0_direct_release_all();
    p0_spill_release_all();
    // Every chunk is free again, including any view still listed as its owner.
    p1_reset_allocator();
    if (everything)
        clear_code(cc_base, cc_cursor);
    hblock_count[1] = 0;
    read_copied[1] = READ_COPY_BYTES / 2;
    ctx_ptr->block_count_private = 0;
    if (everything) {
        stats.cache_resets++;
        cc_cursor = cc_base;
        hblock_count[0] = 0;
        pc_map_used = 0;
        read_copied[0] = 1;
        ctx_ptr->block_count = 0;
        p0_meta_reset(); // no P0-direct slot survives a full reset; its metadata region is whole
        code_dir_init(); // part 0's slices are free again; part 1 keeps its chunk slices
        return;
    }
    stats.cache_private_resets++;
    // The shared part stays, and finds its way back onto what was just emptied. Its dead blocks stay off, as a kill took them.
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

TrStats tr_stats(void) { return stats; }

