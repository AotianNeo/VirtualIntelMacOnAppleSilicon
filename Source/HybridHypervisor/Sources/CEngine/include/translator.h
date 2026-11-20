// Host-side translator interface. The Swift control plane calls these while the vCPU is stopped in a hypervisor call.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "engine_abi.h"

enum {
    TR_REUSE_DISABLED, TR_REUSE_NO_SLOT, TR_REUSE_NOT_DEAD, TR_REUSE_RIP, TR_REUSE_KEY,
    TR_REUSE_NO_READ_COPY, TR_REUSE_CPL, TR_REUSE_COMPAT, TR_REUSE_FETCH, TR_REUSE_FRAME,
    TR_REUSE_SMP_ENTRY, TR_REUSE_BYTES, TR_REUSE_ENTRY_CAS, TR_REUSE_REJECT_KINDS
};
enum {
    TR_CI_SINGLE, TR_CI_UNAVAILABLE, TR_CI_CROSS_PAGE, TR_CI_PARTIAL, TR_CI_INCONSISTENT,
    TR_CI_MIXED_FRAME, TR_CI_UNPROTECTED, TR_CI_FETCH_FAULT, TR_CI_UNSUPPORTED, TR_CI_EMPTY,
    TR_CI_REJECT_KINDS
};
// Part 0 spill outcomes and the two wait phases. Published (needs ack) and completed (spilled and reclaimed)
// are separate so the Engine can release the translator lock for the acks instead of holding it across them.
enum {
    TR_SPILL_DECLINED = 0, // no spill: not needed, not possible, or disabled
    TR_SPILL_DONE = 1, // copied, poisoned, and reclaimed; the caller may translate immediately
    TR_SPILL_NEEDS_ACK = 2, // copied and published; the host must run both wait phases
    TR_SPILL_PHASE_PIN = 1, // wait for E1 / for E2; both require every vCPU pinned outside the old generation
    TR_SPILL_PHASE_POISON = 2,
};

typedef struct {
    uint8_t *priv; // host mapping of private memory
    uint8_t *ram; // host mapping of x86 RAM
    uint64_t ram_size;
    bool precise_flags; // keep every arithmetic flag exact at every instruction that can fault
    uint64_t stub_lookup, stub_ret_miss, stub_pushf, stub_sahf; // guest VAs
    uint64_t code_cache_bytes; // 0 for all of it; tests shrink it to exercise the flush
    bool has_tzcnt_lzcnt; // CPUID advertises BMI1 and ABM; without them these encodings are bsf and bsr
    bool hybrid; // CR0.TS is live, so integer instructions must not need NEON outside a stub that can back out
    // Comparison switches, each giving up one optimisation to see whether a fault goes with it.
    bool keep_kernel_tables, no_bulk_rep, no_return_prediction, all_flags_live, no_reuse;
    uint64_t ram_below_4g; // 0: RAM is one piece. Otherwise GPA 4 GB and up is host RAM at this offset
    bool profile_invalidations; // opt-in: time and count hash probes for one of every 256 non-dead block kills
    bool invalidation_membership; // opt-in prototype: conservative view-membership bits for shared-block hash invalidation
    bool profile_shift_helpers; // opt-in: descriptor metadata for the per-vCPU monitor helper census
    bool inline_shr8; // experimental/default off: register-immediate byte SHR without the helper
    bool retain_shared_dead; // experimental/default off: preserve existing shared candidate hints across private-only resets
    bool profile_compile_inputs; // opt-in inert full-population analyzed-input recurrence census
    bool page_rep; // experimental/default off: new page-service stubs, otherwise scalar; never old bulk
    // A view that fills part 1 may copy its chunks to the congruent part 0 slots, publish
    // SLOT_SPILL/SLOT_RETIRED, and continue in a fresh part 1 chunk. One vCPU continues at once;
    // several wait for a generation pin/ack in both phases before the old chunks are cleared.
    bool p0_spill;
    // Share single-page CPL=3 user blocks across address spaces by physical frame once seen by >= 2 CR3s
    // (for OSes like Windows that map shared DLLs via per-process page tables).
    bool share_user_pfn;
    // Proactively publish part 1 chunk pressure so the monitor evicts LRU chunk-holding views before full.
    bool p1_proactive_evict;
} TrConfig;

typedef struct {
    uint64_t arm; // guest VA of the translation
    uint64_t fetch_fault_va; // nonzero: the instruction runs onto this unmapped or non-executable page
    uint64_t frames[2]; // GPA frames the block was read from (second is ~0 when unused)
    bool flushed; // the code cache was reset to make room: every pointer into it is stale
    int key; // the translation domain of the target: tr_link needs it
    uint64_t unprotected; // nonzero: nothing translated, as this frame must be write-protected first (gpa + 1)
    uint64_t needs_reset; // nonzero: nothing translated, as part 0 is at its soft limit and several vCPUs run in the cache. Reset with every other vCPU out, then retry.
} TrResult;

void tr_init(const TrConfig *config);

// Translates x86 `rip` in the given view. `cr3` and `cpl` describe the view. With `single` the block is exactly one
// instruction, never registered for lookup: it runs once after a self-modifying write.
TrResult tr_translate(int view, uint64_t cr3, int cpl, bool compat, uint64_t rip, bool single);

// Patches an exit stub: site is the guest VA reported in the request, kind the svc number, arm the linked target.
void tr_link(uint64_t site, int kind, uint64_t arm, int key);

// Installs a lookup entry in the view's indirect-branch table.
void tr_hash_insert(int view, uint64_t rip, uint64_t arm);

// Invalidates every block translated from a guest frame, in all views. Returns the count. why: a KILL_ value.
int tr_invalidate_frame(uint64_t gpa, uint32_t why);
// Invalidates the blocks of one view at one x86 page (its mapping changed). unmoved: the page still maps the same frame.
// keeper: this view holds the marks of a shared domain. Other views forget the domain's blocks here but do not kill them.
int tr_invalidate_view_va(int view, uint64_t va, uint32_t why, bool unmoved, bool keeper);
// Empties a view's lookup table, leaving every block alive.
void tr_view_forget(int view);
// Forgets a view being reused for another address space: its own blocks and its lookup table.
void tr_view_drop(int view);
// Forgets one whole view.
void tr_flush_all(void);
void tr_lookup_tail(uint64_t site, uint64_t target);
// Whether the next translation would need the code cache reset. With several vCPUs that takes them all out of the cache first, and then tr_flush_parked.
bool tr_needs_flush(void);
// Part 0's controlled-reset policy: hard full, past the soft byte watermark, or less than the metadata reserve
// left for ordinary part 0. A reset now can still clear the cursor and the reserved slices; the host forces a
// full flush (tr_flush_parked(true)) when this is true, so the reset it performs actually reclaims part 0.
bool tr_needs_full_reset(void);
// The same for a translation in this view: part 1 is a per-view arena, so another view's spare chunk does not help.
bool tr_needs_flush_view(int view);
void tr_flush_parked(bool everything);
void tr_dump_view_usage(void);

// Part 0 spill with generations. tr_spill_start copies the view's part 1 chunks to part 0 and returns
// TR_SPILL_NEEDS_ACK with a publication epoch; the caller then waits (no translator lock) with tr_spill_wait,
// poisons under the lock with tr_spill_poison, waits again, and reclaims with tr_spill_reclaim. A timeout calls
// tr_spill_abandon and falls back to the global reset. With one vCPU the call completes immediately.
// A vCPU that is outside hv_vcpu_run when a phase is published is acknowledged by the publisher itself, but
// only if its next entry is guaranteed to translate before it can run guest code: out of the engine, where
// Engine.runLoop turns EngineCtx.spill_gate into a mon_redirect_entry resume, or asleep in the monitor's HLT
// host wait, whose wake path translates the rip after hlt first. tr_spill_wait rechecks both states on every
// poll. A vCPU inside hv_vcpu_run, or in another host call that resumes its own monitor path, must acknowledge
// from that path; otherwise the wait times out and the caller takes the reset fallback.
// One part 1 chunk is held out of normal allocation as the emergency continuation chunk: a spill with no
// ordinary free chunk hands it to the view, and reclaim releases one returned chunk as the next emergency.
// A view with nothing left to copy (all its chunks are already RETIRED, or it never had one) gets a normally
// free chunk first, then the emergency. When both are gone, a free part 0 slot and metadata slice become a
// P0-direct chunk (SLOT_P0DIRECT) that the view writes in place: the call returns TR_SPILL_DONE with no copy
// and no acknowledgement. With no part 0 room either it declines and the caller falls back to the reset.
// P0-direct and the part 1 pool reserve the congruent pairs between them: direct prefers a slot whose part 1
// chunk is free (and the pool withholds a chunk whose part 0 slot is P0DIRECT). When part 1 is full direct may
// take a live chunk's slot as a last resort; that view's next spill then logs the busy congruent slot and
// continues its new translations in a P0-direct chunk of its own instead of resetting the cache.
// P0-direct is capped at P0_DIRECT_CAP of part 0's byte budget (never fewer than one slot), so kernel/shared
// code and spill metadata keep the remainder. tr_needs_full_reset reports when part 0 is full, past its soft
// byte watermark, or short of the ordinary table/pc-map reserve: the host resets with the other vCPUs out
// before translating. With one vCPU tr_flush_all forces the same full reset; with several, do_translate returns
// TrResult.needs_reset instead of calling tr_flush_all, and the Engine resets and retries.
int tr_spill_start(int view, void *self_ctx);
int tr_spill_wait(uint32_t phase, uint32_t timeout_ms);
bool tr_spill_acks_met(uint32_t phase);
bool tr_spill_poison(void);
bool tr_spill_reclaim(void);
void tr_spill_abandon(void);

// Text for a stop reason written by the translator.
const char *tr_stop_reason(uint32_t index);

typedef struct {
    uint64_t blocks, insns, words;
    uint64_t invalidated;
    uint64_t translate_ns;
    uint64_t killed[KILL_KINDS], killed_unmoved[KILL_KINDS], kill_calls[KILL_KINDS];
    // Cold blocks at a rip and frame some earlier block already covers, live in another view or dead with the frame unchanged:
    // what translations keyed by frame would have saved. Looks at only the first few blocks on the frame, so these are lower bounds.
    uint64_t again_live, again_dead, reused, call_tails, jump_tails;
    uint64_t hash_refills, hash_forgets, cache_resets, cache_private_resets;
    uint64_t op_insns[128], op_words[128], exit_words; // cold code by x86 operation, the OP_ numbers in tr_internal.h; exit_words is what follows the last instruction
    uint64_t i386_blocks, i386_again; // cold 32-bit user blocks, and those again_live or again_dead counted
    uint64_t shared_blocks, shared_found; // translated into a shared user domain; found there by a view that had not looked before
    // Global translator totals, repeated in each vCPU tally: do not sum across vCPUs. All costs are unscaled sampled nanoseconds.
    uint64_t invalidation_profile_enabled, invalidation_profiled_kills, invalidation_sampled_kills;
    uint64_t invalidation_sampled_registered, invalidation_sampled_shared;
    uint64_t invalidation_hash_view_visits, invalidation_hash_probes, invalidation_hash_removals;
    uint64_t invalidation_map_unlink_ns, invalidation_hash_fanout_ns, invalidation_icache_ns;
    uint64_t invalidation_membership_enabled, invalidation_membership_reliable, invalidation_membership_bytes;
    uint64_t invalidation_membership_inserts, invalidation_membership_view_visits, invalidation_membership_stale_visits;
    uint64_t invalidation_membership_removals, invalidation_membership_tracking_failures, invalidation_membership_full_scans;
    // Opt-in global translator census (profile_invalidations). First rejected condition only, in original check order.
    uint64_t reuse_attempts, reuse_reject[TR_REUSE_REJECT_KINDS];
    uint64_t inline_shr8_enabled; // configuration state, not a counter or per-vCPU value
    // Global, repeated in each vCPU tally. Enabled state is not a delta. Counts are populated only when enabled,
    // since tr_init: nonzero hint-slot actions per flush, not unique bodies, successful reuse, or saved time.
    uint64_t retain_shared_dead_enabled, shared_dead_retained_hints, shared_dead_cleared_hints;
    // Global translator census, repeated per vCPU: never sum. Full population (sampling_shift=0), no cached execution.
    // Empty/evicted means missing bounded history, not first-ever code. Reject is the first encountered reason.
    uint64_t compile_inputs_enabled, compile_inputs_available, compile_inputs_bytes, compile_inputs_allocation_failures;
    uint64_t compile_inputs_sampling_shift, compile_inputs_config_base;
    uint64_t compile_inputs_attempts, compile_inputs_admitted, compile_inputs_reject[TR_CI_REJECT_KINDS];
    uint64_t compile_inputs_empty, compile_inputs_evictions, compile_inputs_prior, compile_inputs_exact;
    uint64_t compile_inputs_coverage_mismatch, compile_inputs_bytes_mismatch;
    uint64_t compile_inputs_exact_same_key, compile_inputs_exact_different_key;
    uint64_t compile_inputs_exact_same_pfn, compile_inputs_exact_different_pfn;
    // Exact matches versus the preceding retained observation: index (different_key * 2 + different_pfn).
    uint64_t compile_inputs_exact_joint[4];
    uint64_t page_rep_enabled; // configuration state, global and repeated; not a counter or per-vCPU value
    // Experimental part 0 spill. Global translator counters, repeated in each vCPU tally: do not sum.
    // spill_enabled is configuration. spill_bytes is copied code bytes, not bytes saved or time.
    uint64_t spill_enabled, spill_chunks, spill_bytes, spill_failures, spill_released;
    uint64_t spill_reclaimed, spill_timeouts; // part 1 chunks returned to the pool by the ack protocol, waits that failed
    // Part 0 direct chunks handed to a view with no part 1 room at all. Appended so earlier values stay put.
    uint64_t p0_direct_chunks, p0_direct_declines, p0_direct_released;
    // vCPUs a spill publisher acknowledged itself because they were parked outside hv_vcpu_run
    // (out of the engine with a redirect entry pending, or asleep in the HLT host wait). Each
    // phase of a flight counts a vCPU at most once, however often a wait rechecks it.
    uint64_t spill_preacked;
} TrStats;
TrStats tr_stats(void);

