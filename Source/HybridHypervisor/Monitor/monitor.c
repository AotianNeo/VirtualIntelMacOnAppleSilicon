// EL1 monitor. Runs inside the VM beside translated x86 code, which stays at EL0 in both x86 rings: guest kernel code never
// holds EL1, so a wild kernel store cannot reach this monitor's tables. Fast x86 paths (syscall, faults, iret, CR3, page-table
// writes) finish here; only translation misses, devices and unknown MSRs reach the host through mon_hvc.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "engine_abi.h"
#include "compat_segments.h"
#include "monitor-code-fault.h"
#include "hlt-poll.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int32_t i32;
typedef uint64_t u64;
typedef int64_t i64;

register EngineCtx *c __asm__("x18");

void mon_hvc(void);
void mon_fp_save(void *);
void mon_fp_restore(void *);
void mon_fp_restore_low8(void *);
void mon_t2_read_pool(void *);
void mon_x87_t2_read_scratch(void *);
void mon_x87_spill(void *);
void mon_x87_reload(void *);
void mon_xmm8_15_save(void *);
void mon_xmm8_15_restore(const void *);
void mon_fp_save_all(void *);
void mon_ymm_zero(void);
void mon_enter_guest(void);
_Noreturn void mon_restart(void);

static inline void sysreg_isb(void) { __asm__ volatile("isb"); }
#define RSR(name) ({ u64 v_; __asm__ volatile("mrs %0, " #name : "=r"(v_)); v_; })
#define WSR(name, v) __asm__ volatile("msr " #name ", %0" : : "r"((u64)(v)))

void *memset(void *d, int v, unsigned long n) {
    u8 *p = d;
    u8 b = (u8)v;
    if (n >= 16 && !((u64)p & 7)) {
        u64 w = (u64)b * 0x0101010101010101ULL;
        u64 *p64 = (u64 *)p;
        while (n >= 32) {
            p64[0] = w;
            p64[1] = w;
            p64[2] = w;
            p64[3] = w;
            p64 += 4;
            n -= 32;
        }
        while (n >= 8) {
            *p64++ = w;
            n -= 8;
        }
        p = (u8 *)p64;
    }
    while (n--)
        *p++ = b;
    return d;
}
void *memcpy(void *d, const void *s, unsigned long n) {
    u8 *p = d;
    const u8 *q = s;
    if (n >= 16 && !(((u64)p | (u64)q) & 7)) {
        u64 *p64 = (u64 *)p;
        const u64 *q64 = (const u64 *)q;
        while (n >= 32) {
            u64 v0 = q64[0], v1 = q64[1], v2 = q64[2], v3 = q64[3];
            p64[0] = v0;
            p64[1] = v1;
            p64[2] = v2;
            p64[3] = v3;
            p64 += 4;
            q64 += 4;
            n -= 32;
        }
        while (n >= 8) {
            *p64++ = *q64++;
            n -= 8;
        }
        p = (u8 *)p64;
        q = (const u8 *)q64;
    }
    while (n--)
        *p++ = *q++;
    return d;
}

#define POOL_SLAB_CAP 32u
#define POOL_SLAB_BATCH 16u
#define RMAP_SLAB_CAP 128u
#define RMAP_SLAB_BATCH 64u
#define MAX_CONC_MIRRORS MAX_VIEWS

// ---- One vCPU's own state ----
// x18 picks the vCPU. EngineCtx is reachable from EL0, so what the monitor keeps for itself sits at a fixed distance from it, in EL1 memory, with the stack at the
// slot's top. The defines keep the old names: this state was statics, and a static in this file is now shared by every vCPU, so it must either move here or be locked.
typedef struct {
    u64 config;
    u64 count;
    u64 exp_ns;
    u64 deadline_cnt;
    u64 saved_exp_ns;
    u64 saved_cfg;
    u64 saved_cnt;
    u64 pending_exp_time;
    bool fast_owned;
    bool checked_host_cfg;
    bool msg_pending;
} HvFastStimer;

typedef struct {
    bool mon_resync, walk_any_tables, evicting, event_delivered, code_cache_reset, t2_synced;
    u64 trap_pc;
    u32 zap_why, deliver_depth, hw_irq_delivering;
    u64 pt_step_slot, *pt_step_pte, pt_step_va;
    u64 note_wait_cr3, note_wait_status;
    u64 rs_saved[MAX_VIEWS]; // where this vCPU's return stack stood when it left each view. 0: not been there yet
    u32 lock_depth, rs_epoch;
    u64 smc_held; // frame + 1: this vCPU's one-off store to a code frame hasn't run yet, so nobody may protect that frame again
    u64 shadow_step_rip;
    bool hw_bp_ok, hw_bp_active;
    bool shadow_stepping; // stepping an x86 instruction in the interrupt shadow, not just its first ARM word
    bool tracked_new; // a fill just started protecting a guest table, so what it read of that table may predate the protection
    u32 pin[3]; // view index + 1 of the current address space, by CPL 0 or 3, then the CPL 0 one before: a kernel with its own page tables crosses between two at every syscall. Eviction leaves these alone, so none of those crossings needs the lock
    u32 xfl;
    u32 lock_site;
    u64 lock_from;
    u64 code_retry_pc;
    u32 code_retry_count;
    u64 fex_l1_gen;
    u64 wrap_single_arm;
    u64 mon_hold_accum[6];
    u64 mon_wait_accum;
    u32 mon_stat_ticks;
    u32 hybrid_apic_id_cached;
    u32 hybrid_apic_id_val;
    u32 hybrid_apic_ver_cached;
    u32 hybrid_apic_ver_val;
    u32 pmtmr_last_tick;
    u32 pmtmr_last_valid;
    u64 hv_hc_va_cached;
    u64 hv_hc_gpa_cached;
    u64 hvc_ticks_local;
    u32 hlt_poll_cur;
    u64 hlt_sleep_enter_cnt;
    u64 hlt_sleep_ticks;
    u64 vp_runtime_last;
    HvFastStimer stimer[4];
    u64 hv_synic_simp;
    u64 hv_synic_sint[16];
    u32 hv_synic_sint_valid_mask;
    bool hv_synic_simp_valid;
    u32 hv_stimer_reset_gen;
    bool stimer_vtimer_armed;
    // Fine-grained concurrent shadow PT state (per-vCPU; read_active isolated on its own cache line).
    u32 read_active __attribute__((aligned(64)));
    u32 read_depth;
    u32 held_mirror_cnt;
    u32 held_mirror_locks[2];
    u32 held_pt_cnt;
    u16 held_pt_locks[MAX_CONC_MIRRORS];
    u32 held_rmap_lock; // bucket + 1, or 0
    u32 held_rmap2m_lock; // bucket + 1, or 0
    u8 held_pool_alloc_lock;
    u8 held_rmap_alloc_lock;
    u8 held_rmap2m_alloc_lock;
    u8 in_zap_table_local;
    u32 pool_slab_cnt;
    u32 pool_slab[POOL_SLAB_CAP];
    u32 rmap_slab_cnt;
    u32 rmap_slab[RMAP_SLAB_CAP];
    u8 fx_area[832] __attribute__((aligned(16))); // the x87 save formats, one at a time
    // Per-vCPU 16-slot CPUID cache, invalidated on any non-HC_CPUID hostcall or CR4/XCR0/LMA change.
    struct {
        u64 stamp;
        u32 leaf, sub, r[4];
    } cpuid_seen[16];
    u64 cpuid_stamp, cpuid_cr4, cpuid_xcr0, cpuid_lma;
    u32 tsc_aux;
    bool tsc_aux_valid, tsc_aux_host;
    u8 xgetbv1_state; // 0=unknown, 1=absent (#GP(0)), 2=supported (CPUID.(0DH,1):EAX[2])
    u64 rng_state;
    // Per-vCPU SYSENTER/SYSEXIT & 64-bit SYSCALL/SYSRET translation micro-caches, invalidated by ring_tx_epoch / rs_epoch / SVC_DEAD.
    u64 ring_tx_epoch;
    u64 sysenter_site_elr, sysenter_site_rip, sysenter_site_tx_epoch;
    u64 sysenter_eip, sysenter_arm, sysenter_tx_epoch;
    u32 sysenter_view, sysenter_pad;
    u64 sysexit_rip, sysexit_arm, sysexit_tx_epoch;
    u32 sysexit_view, sysenter_rgen, sysexit_rgen;
    struct {
        u64 rip, arm, tx_epoch;
        u32 view, lstar_rgen;
    } syscall_cache[4], sysret_cache[8];
    // Backup of 64-bit XMM8..15 while WOW64 compat borrows d8..d15 for resident x87.
    u64 wow64_xmm8_15[8][2] __attribute__((aligned(16)));
    bool wow64_xmm_saved;
    bool deopt_synced;
    u64 deopt_synced_elr;
    // Directory entries this vCPU cleared in its own address space from a 32-bit kernel (6984c9f9).
    u64 retain_cr3, retain_slot[4], retain_val[4];
    u32 retain_n;
} MonCpu;
_Static_assert(sizeof(MonCpu) <= CTX_SLOT / 2, "the rest of the slot is the stack");
_Static_assert(sizeof(EngineCtx) <= CTX_SLOT, "EngineCtx outgrew its slot");
_Static_assert(OFF_MON_CPU + MAX_VCPUS * CTX_SLOT <= OFF_STUBS, "per-vCPU slots run past monitor data");
_Static_assert(OFF_CTX + MAX_VCPUS * CTX_SLOT <= OFF_CTX_END, "contexts run past their region");
_Static_assert(OFF_RSTACKS + MAX_VCPUS * MAX_VIEWS * RSTACK_SLOT <= PRIV_SIZE, "return stacks run past private memory");
#define me ((MonCpu *)((u64)c + (OFF_MON_CPU - OFF_CTX)))
#define c0 ((EngineCtx *)(PRIV_VA + OFF_CTX)) // what the host publishes once for the VM lives in the first context
#define cpu_index() ((u32)(((u64)c - (PRIV_VA + OFF_CTX)) / CTX_SLOT))
#define mon_resync (me->mon_resync)
#define walk_any_tables (me->walk_any_tables)
#define evicting (me->evicting)
#define event_delivered (me->event_delivered)
#define code_cache_reset (me->code_cache_reset)
#define zap_why (me->zap_why)
#define deliver_depth (me->deliver_depth)
#define pt_step_slot (me->pt_step_slot)
#define pt_step_pte (me->pt_step_pte)
#define pt_step_va (me->pt_step_va)
#define note_wait_cr3 (me->note_wait_cr3)
#define note_wait_status (me->note_wait_status)
#define xfl (me->xfl)

// ---- Shared state ----
// Two-tier shadow PT locking:
//   Level 0: Distributed per-vCPU RW-lock (`mon_lock` = exclusive writer, `mon_read_lock` = zero-contention reader).
//   Level 1: Striped guest-PT-frame mirror seqlocks (`mirror_locks[1024]`).
//   Level 2: Striped per-(view, 2 MiB VA) shadow-slot locks (`pt_locks[1024]`), acquired in ascending bucket order.
//   Level 3: Striped reverse-map frame locks (`rmap_locks[1024]`, `rmap2m_locks[256]`).
//   Level 4: Leaf-only global slab-refill locks (`pool_alloc_lock`, `rmap_alloc_lock`, `rmap2m_alloc_lock`).
// Setting LC_HVDBT_GLOBAL_MON_LOCK=1 (c->global_mon_lock) forces every path back to the single global `mon_lock`.
static u32 mon_lock_word __attribute__((aligned(64)));
static u32 mon_lock_owner __attribute__((aligned(64)));
static u32 pool_alloc_lock_word __attribute__((aligned(64)));
static u32 rmap_alloc_lock_word __attribute__((aligned(64)));
static u32 rmap2m_alloc_lock_word __attribute__((aligned(64)));
static u32 split_cas_lock __attribute__((aligned(64)));
static inline void hostcall(u64 code);
_Noreturn static void stop(u64 reason, u64 rip, u64 a, u64 b, u64 d);
#define smp (c0->vcpu_count > 1)

typedef struct {
    u32 word;
    u32 pad[15];
} __attribute__((aligned(64))) PadLock;
_Static_assert(sizeof(PadLock) == 64, "PadLock must be one 64-byte cache line");

#define PT_LOCK_BUCKETS 1024u
#define MIRROR_LOCK_BUCKETS 1024u
#define RMAP_LOCK_BUCKETS 1024u
#define RMAP2M_LOCK_BUCKETS 256u
#define PT_LOCKS_OFF (OFF_SHADOW_META + (150ULL << 20))
#define MIRROR_LOCKS_OFF (PT_LOCKS_OFF + (u64)PT_LOCK_BUCKETS * 64ULL)
#define RMAP_LOCKS_OFF (MIRROR_LOCKS_OFF + (u64)MIRROR_LOCK_BUCKETS * 64ULL)
#define RMAP2M_LOCKS_OFF (RMAP_LOCKS_OFF + (u64)RMAP_LOCK_BUCKETS * 64ULL)
_Static_assert(RMAP2M_LOCKS_OFF + (u64)RMAP2M_LOCK_BUCKETS * 64ULL <= OFF_PAGEINFO, "striped locks overflow OFF_SHADOW_META");

static PadLock *const pt_locks = (PadLock *)(PRIV_VA + PT_LOCKS_OFF);
static PadLock *const mirror_locks = (PadLock *)(PRIV_VA + MIRROR_LOCKS_OFF);
static PadLock *const rmap_locks = (PadLock *)(PRIV_VA + RMAP_LOCKS_OFF);
static PadLock *const rmap2m_locks = (PadLock *)(PRIV_VA + RMAP2M_LOCKS_OFF);

static inline u32 pt_lock_bucket(u32 view, u64 va_2m) {
    return ((u32)(va_2m ^ (va_2m >> 10) ^ (va_2m >> 20)) ^ (view * 131u)) & (PT_LOCK_BUCKETS - 1u);
}
static inline u32 mirror_lock_bucket(u32 fr) {
    return (fr ^ (fr >> 10)) & (MIRROR_LOCK_BUCKETS - 1u);
}
static inline u32 rmap_lock_bucket(u32 fr) {
    return (fr ^ (fr >> 10)) & (RMAP_LOCK_BUCKETS - 1u);
}
static inline u32 rmap2m_lock_bucket(u32 fr2m) {
    return fr2m & (RMAP2M_LOCK_BUCKETS - 1u);
}

static inline void mon_flush_stats(void) {
    if (me->mon_wait_accum) {
        __atomic_fetch_add(&c0->stat_mon_wait, me->mon_wait_accum, __ATOMIC_RELAXED);
        me->mon_wait_accum = 0;
    }
    for (u32 i = 0; i < 6; i++) {
        if (me->mon_hold_accum[i]) {
            __atomic_fetch_add(&c0->stat_mon_hold[i], me->mon_hold_accum[i], __ATOMIC_RELAXED);
            me->mon_hold_accum[i] = 0;
        }
    }
}

static inline void spin_seq_lock(u32 *word, u32 site_tag) {
    u32 s = __atomic_load_n(word, __ATOMIC_RELAXED) & ~1u;
    if (__builtin_expect(__atomic_compare_exchange_n(word, &s, s + 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 1))
        return;
    u64 waiting_from = RSR(cntvct_el0);
    for (u32 spins = 1;; spins++) {
        s = __atomic_load_n(word, __ATOMIC_RELAXED);
        if (!(s & 1u) &&
            __atomic_compare_exchange_n(word, &s, s + 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            me->mon_wait_accum += RSR(cntvct_el0) - waiting_from;
            if (!(++me->mon_stat_ticks & 63))
                mon_flush_stats();
            return;
        }
        __asm__ volatile("yield");
        if (!(spins & 0xFFFF)) {
            u64 sa0 = c->req_a[0], sa1 = c->req_a[1], sa2 = c->req_a[2];
            c->req_a[0] = cpu_index();
            c->req_a[1] = RSR(cntvct_el0) - waiting_from;
            c->req_a[2] = site_tag;
            hostcall(HC_YIELD);
            c->req_a[0] = sa0;
            c->req_a[1] = sa1;
            c->req_a[2] = sa2;
        }
    }
}
static inline void spin_seq_unlock(u32 *word) {
    u32 next_seq = __atomic_load_n(word, __ATOMIC_RELAXED) + 1u;
    __atomic_store_n(word, next_seq, __ATOMIC_RELEASE);
}

static inline void mirror_lock_acquire(u32 b) {
    if (!smp || me->lock_depth)
        return;
    spin_seq_lock(&mirror_locks[b].word, 201u);
    me->held_mirror_locks[0] = b;
    me->held_mirror_cnt = 1u;
}
static inline void mirror_lock_acquire_many(const u32 *buckets, u32 cnt) {
    if (!smp || me->lock_depth)
        return;
    for (u32 i = 0; i < cnt; i++) {
        spin_seq_lock(&mirror_locks[buckets[i]].word, 201u);
        me->held_mirror_locks[me->held_mirror_cnt++] = buckets[i];
    }
}
static inline void mirror_locks_release_all(void) {
    while (me->held_mirror_cnt) {
        u32 b = me->held_mirror_locks[--me->held_mirror_cnt];
        spin_seq_unlock(&mirror_locks[b].word);
    }
}
static inline void mirror_lock_release(void) { mirror_locks_release_all(); }
static inline void pt_lock_acquire_one(u32 b) {
    if (!smp || me->lock_depth)
        return;
    spin_seq_lock(&pt_locks[b].word, 202u);
    me->held_pt_locks[0] = (u16)b;
    me->held_pt_cnt = 1u;
}
static inline void pt_lock_acquire_many(const u32 *buckets, u32 cnt) {
    if (!smp || me->lock_depth)
        return;
    for (u32 i = 0; i < cnt; i++) {
        spin_seq_lock(&pt_locks[buckets[i]].word, 202u);
        me->held_pt_locks[me->held_pt_cnt++] = (u16)buckets[i];
    }
}
static inline void pt_lock_acquire_bitset(const u64 *bmask) {
    if (!smp || me->lock_depth)
        return;
    for (u32 w = 0; w < PT_LOCK_BUCKETS / 64u; w++) {
        u64 m = bmask[w];
        while (m) {
            u32 bit = (u32)__builtin_ctzll(m);
            m &= m - 1ULL;
            u32 b = (w << 6) | bit;
            spin_seq_lock(&pt_locks[b].word, 202u);
            me->held_pt_locks[me->held_pt_cnt++] = (u16)b;
        }
    }
}
static inline void pt_locks_release_all(void) {
    while (me->held_pt_cnt) {
        u32 b = me->held_pt_locks[--me->held_pt_cnt];
        spin_seq_unlock(&pt_locks[b].word);
    }
}
static inline void rmap_lock_acquire(u32 b) {
    if (!smp || me->lock_depth)
        return;
    spin_seq_lock(&rmap_locks[b].word, 203u);
    me->held_rmap_lock = b + 1u;
}
static inline void rmap_lock_release(void) {
    if (me->held_rmap_lock) {
        u32 b = me->held_rmap_lock - 1u;
        me->held_rmap_lock = 0;
        spin_seq_unlock(&rmap_locks[b].word);
    }
}
static inline void rmap2m_lock_acquire(u32 b) {
    if (!smp || me->lock_depth)
        return;
    spin_seq_lock(&rmap2m_locks[b].word, 204u);
    me->held_rmap2m_lock = b + 1u;
}
static inline void rmap2m_lock_release(void) {
    if (me->held_rmap2m_lock) {
        u32 b = me->held_rmap2m_lock - 1u;
        me->held_rmap2m_lock = 0;
        spin_seq_unlock(&rmap2m_locks[b].word);
    }
}
static inline void pool_alloc_lock_acquire(void) {
    if (!smp || me->lock_depth)
        return;
    spin_seq_lock(&pool_alloc_lock_word, 205u);
    me->held_pool_alloc_lock = 1u;
}
static inline void pool_alloc_lock_release(void) {
    if (me->held_pool_alloc_lock) {
        me->held_pool_alloc_lock = 0;
        spin_seq_unlock(&pool_alloc_lock_word);
    }
}
static inline void rmap_alloc_lock_acquire(void) {
    if (!smp || me->lock_depth)
        return;
    spin_seq_lock(&rmap_alloc_lock_word, 206u);
    me->held_rmap_alloc_lock = 1u;
}
static inline void rmap_alloc_lock_release(void) {
    if (me->held_rmap_alloc_lock) {
        me->held_rmap_alloc_lock = 0;
        spin_seq_unlock(&rmap_alloc_lock_word);
    }
}
static inline void rmap2m_alloc_lock_acquire(void) {
    if (!smp || me->lock_depth)
        return;
    spin_seq_lock(&rmap2m_alloc_lock_word, 207u);
    me->held_rmap2m_alloc_lock = 1u;
}
static inline void rmap2m_alloc_lock_release(void) {
    if (me->held_rmap2m_alloc_lock) {
        me->held_rmap2m_alloc_lock = 0;
        spin_seq_unlock(&rmap2m_alloc_lock_word);
    }
}

static inline void mon_read_lock(void) {
    if (!smp || me->lock_depth)
        return;
    if (me->read_depth++)
        return;
    if (__builtin_expect(!(__atomic_load_n(&mon_lock_word, __ATOMIC_RELAXED) & 1u), 1)) {
        // Dekker pair with mon_lock(): SEQ_CST store (STLR) + SEQ_CST load (LDAR) — strictly ordered on ARMv8 without extra DMB ISH.
        __atomic_store_n(&me->read_active, 1u, __ATOMIC_SEQ_CST);
        if (__builtin_expect(!(__atomic_load_n(&mon_lock_word, __ATOMIC_SEQ_CST) & 1u), 1))
            return;
        __atomic_store_n(&me->read_active, 0u, __ATOMIC_RELEASE);
    }
    u64 waiting_from = RSR(cntvct_el0);
    for (u32 spins = 1;; spins++) {
        if (!(__atomic_load_n(&mon_lock_word, __ATOMIC_RELAXED) & 1u)) {
            __atomic_store_n(&me->read_active, 1u, __ATOMIC_SEQ_CST);
            if (!(__atomic_load_n(&mon_lock_word, __ATOMIC_SEQ_CST) & 1u)) {
                me->mon_wait_accum += RSR(cntvct_el0) - waiting_from;
                if (!(++me->mon_stat_ticks & 63))
                    mon_flush_stats();
                return;
            }
            __atomic_store_n(&me->read_active, 0u, __ATOMIC_RELEASE);
        }
        __asm__ volatile("yield");
        if (!(spins & 0xFFFF)) {
            u64 sa0 = c->req_a[0], sa1 = c->req_a[1], sa2 = c->req_a[2];
            u32 owner = __atomic_load_n(&mon_lock_owner, __ATOMIC_RELAXED);
            MonCpu *om = (MonCpu *)(PRIV_VA + OFF_MON_CPU + (u64)owner * CTX_SLOT);
            c->req_a[0] = owner;
            c->req_a[1] = RSR(cntvct_el0) - waiting_from;
            c->req_a[2] = om->lock_site;
            hostcall(HC_YIELD);
            c->req_a[0] = sa0;
            c->req_a[1] = sa1;
            c->req_a[2] = sa2;
        }
    }
}
static inline void mon_read_unlock(void) {
    if (!smp || me->lock_depth)
        return;
    if (me->read_depth && !--me->read_depth)
        __atomic_store_n(&me->read_active, 0u, __ATOMIC_RELEASE);
}

static inline void mon_lock(void) {
    if (!smp || me->lock_depth++)
        return;
    if (me->read_depth)
        stop(STOP_MONITOR_FAULT, 0, 0x10cd, me->read_depth, c->elr);
    u64 waiting_from = 0;
    // mon_lock_word is a TTAS writer seqlock: even = no exclusive writer, odd = writer active.
    u32 s = __atomic_load_n(&mon_lock_word, __ATOMIC_RELAXED) & ~1u;
    if (__builtin_expect(__atomic_compare_exchange_n(&mon_lock_word, &s, s + 1u, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED), 1)) {
        __atomic_store_n(&mon_lock_owner, cpu_index(), __ATOMIC_RELAXED);
    } else {
        waiting_from = RSR(cntvct_el0);
        for (u32 spins = 1;; spins++) {
            // Test-and-Test-and-Set avoids ticket-lock preemption convoys on 16 vCPUs when a waiter yields to macOS.
            s = __atomic_load_n(&mon_lock_word, __ATOMIC_RELAXED);
            if (!(s & 1u) &&
                __atomic_compare_exchange_n(&mon_lock_word, &s, s + 1u, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {
                __atomic_store_n(&mon_lock_owner, cpu_index(), __ATOMIC_RELAXED);
                break;
            }
            __asm__ volatile("yield");
            if (!(spins & 0xFFFF)) {
                u64 sa0 = c->req_a[0], sa1 = c->req_a[1], sa2 = c->req_a[2];
                u32 owner = __atomic_load_n(&mon_lock_owner, __ATOMIC_RELAXED);
                MonCpu *om = (MonCpu *)(PRIV_VA + OFF_MON_CPU + (u64)owner * CTX_SLOT);
                c->req_a[0] = owner;
                c->req_a[1] = RSR(cntvct_el0) - waiting_from;
                c->req_a[2] = om->lock_site;
                hostcall(HC_YIELD);
                c->req_a[0] = sa0;
                c->req_a[1] = sa1;
                c->req_a[2] = sa2;
            }
        }
    }
    if (!c->global_mon_lock) {
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        u32 my_cpu = cpu_index();
        u32 ncpus = c0->vcpu_count;
        for (u32 cpu = 0; cpu < ncpus; cpu++) {
            if (cpu == my_cpu)
                continue;
            MonCpu *om = (MonCpu *)(PRIV_VA + OFF_MON_CPU + (u64)cpu * CTX_SLOT);
            if (__builtin_expect(__atomic_load_n(&om->read_active, __ATOMIC_SEQ_CST) != 0, 0)) {
                if (!waiting_from)
                    waiting_from = RSR(cntvct_el0);
                for (u32 rspins = 1; __atomic_load_n(&om->read_active, __ATOMIC_ACQUIRE) != 0; rspins++) {
                    __asm__ volatile("yield");
                    if (!(rspins & 0xFFFF)) {
                        u64 sa0 = c->req_a[0], sa1 = c->req_a[1], sa2 = c->req_a[2];
                        c->req_a[0] = cpu;
                        c->req_a[1] = RSR(cntvct_el0) - waiting_from;
                        c->req_a[2] = 100u;
                        hostcall(HC_YIELD);
                        c->req_a[0] = sa0;
                        c->req_a[1] = sa1;
                        c->req_a[2] = sa2;
                    }
                }
            }
        }
    }
    u64 now = RSR(cntvct_el0);
    if (waiting_from)
        me->mon_wait_accum += now - waiting_from;
    me->lock_from = now;
    me->lock_site = 0;
}
static void inv_batch_flush(void);
static inline void mon_unlock(void) {
    if (smp && me->lock_depth && !--me->lock_depth) {
        u32 site = me->lock_site;
        u64 held = RSR(cntvct_el0) - me->lock_from;
        u32 next_seq = __atomic_load_n(&mon_lock_word, __ATOMIC_RELAXED) + 1u;
        if (c->inv_count)
            inv_batch_flush();
        __atomic_store_n(&mon_lock_word, next_seq, __ATOMIC_RELEASE);
        me->mon_hold_accum[site] += held;
        if (!(++me->mon_stat_ticks & 63))
            mon_flush_stats();
    }
}
// The shadow pool and its lists go wrong silently without the lock, and show up much later as a loop that nothing can report.
#define LOCK_REQUIRED() \
    do { \
        if (smp && !me->lock_depth) \
            stop(STOP_MONITOR_FAULT, 0, 0x10cc, 0, c->elr); \
    } while (0)
#define LOCK_OR_READ_REQUIRED() \
    do { \
        if (smp && !me->lock_depth && !me->read_depth) \
            stop(STOP_MONITOR_FAULT, 0, 0x10ce, 0, c->elr); \
    } while (0)
static inline void mon_unlock_all(void) {
    if (!smp)
        return;
    // Release any fine-grained locks strictly in reverse lock-hierarchy order (4 -> 3 -> 2 -> 1 -> 0).
    rmap2m_alloc_lock_release();
    rmap_alloc_lock_release();
    pool_alloc_lock_release();
    rmap2m_lock_release();
    rmap_lock_release();
    pt_locks_release_all();
    mirror_lock_release();
    if (me->read_depth) {
        me->read_depth = 0;
        __atomic_store_n(&me->read_active, 0u, __ATOMIC_RELEASE);
    }
    if (me->lock_depth) {
        me->lock_depth = 0;
        u32 next_seq = __atomic_load_n(&mon_lock_word, __ATOMIC_RELAXED) + 1u;
        if (c->inv_count)
            inv_batch_flush();
        __atomic_store_n(&mon_lock_word, next_seq, __ATOMIC_RELEASE);
        mon_flush_stats();
    }
}
// Bumped when blocks die, so that every other vCPU drops its return stacks at its next way out of the monitor, which any x86 serialising event or interrupt passes through.
static u32 rs_epoch_shared __attribute__((aligned(64)));

// ---- Host calls ----

static inline void hostcall(u64 code) {
    if (code != HC_CPUID)
        me->cpuid_stamp++;
    register u64 x0 __asm__("x0") = code;
    u64 h0 = c->profile_el1_ticks ? RSR(cntvct_el0) : 0;
    __asm__ volatile("hvc #1" : : "r"(x0) : "memory");
    if (c->profile_el1_ticks) {
        u64 dt = RSR(cntvct_el0) - h0;
        me->hvc_ticks_local += dt;
        c->stat_el1_hvc_ticks += dt;
    }
}

// ---- Layout ----
#define PRIV(off) ((void *)(PRIV_VA + (off)))
#define RAM(gpa) ((void *)(RAM_ALIAS_VA + (gpa)))
#define IPA_TO_VA(ipa) (PRIV_VA + ((ipa) - PRIV_IPA))
#define VA_TO_IPA(va) (PRIV_IPA + ((va) - PRIV_VA))
#define SPSR_NZCV_C (1ULL << 29)
#define SPSR_I (1ULL << 7)
#define SPSR_SS (1ULL << 21)

#define PTE_BLOCK 1ULL
#define PTE_VALID 3ULL
#define PTE_AF (1ULL << 10)
#define PTE_SH (3ULL << 8)
#define PTE_NG (1ULL << 11)
#define PTE_CONT (1ULL << 52)
#define PTE_UXN (1ULL << 54)
#define PTE_PXN (1ULL << 53)
#define AP_RW (1ULL << 6) // EL0 and EL1 read/write
#define AP_RO (3ULL << 6) // EL0 and EL1 read only
#define PTE_X_MARK (1ULL << 55) // software: code was translated from this page in this view. Valid in invalid entries too.
#define PTE_ADDR 0x0000FFFFFFFFF000ULL
static inline bool is_table_desc(u64 e) { return (e & 3ULL) == PTE_VALID; }
static inline bool is_block_desc(u64 e) { return (e & 3ULL) == PTE_BLOCK; }

#define X_P 1ULL
#define X_RW 2ULL
#define X_US 4ULL
#define X_A 0x20ULL
#define X_D 0x40ULL
#define X_PS 0x80ULL
#define X_NX (1ULL << 63)
#define X_ADDR 0x000FFFFFFFFFF000ULL

#define RFLAGS_FIXED 2ULL
#define RF_CF 1ULL
#define RF_PF 4ULL
#define RF_AF 0x10ULL
#define RF_ZF 0x40ULL
#define RF_SF 0x80ULL
#define RF_TF 0x100ULL
#define RF_IF 0x200ULL
#define RF_DF 0x400ULL
#define RF_OF 0x800ULL
#define RF_IOPL 0x3000ULL
#define RF_NT 0x4000ULL
#define RF_RF 0x10000ULL
#define RF_VM 0x20000ULL
#define RF_AC 0x40000ULL
#define RF_ARITH (RF_CF | RF_PF | RF_AF | RF_ZF | RF_SF | RF_OF)

// ---- Views: an x86 address space seen from one privilege level ----
typedef struct {
    u64 cr3; // masked: table address
    u32 cpl, valid; // cpl: 4 added in compatibility mode, whose code at any rip decodes differently
    u32 sees_shared, rs_gen; // sees_shared: its lookup table may hold blocks of a shared domain
    u64 root0, root1; // VA of shadow roots
    u64 ttbr0, ttbr1;
    u64 hash_va;
    u64 last_used;
    u32 keeper, ring_peer; // ring_peer: 1-based View index for same-CR3 opposite-ring peer (0 = unset)
    u64 asid_id; // 8-bit-ASID hosts: generation | ASID, 0 before the first switch in (asid_switch)
} View;
static u64 leg32_zero_root1[512] __attribute__((aligned(4096))); // shared read-only empty TTBR1 root for legacy32 views
static View views[MAX_VIEWS] __attribute__((aligned(64)));
static u32 view_count __attribute__((aligned(64)));
static u8 view_pin_cnt[MAX_VIEWS] __attribute__((aligned(64)));
// Each view has a return stack per vCPU: two vCPUs can run one address space at once.
static inline u64 view_rs_top(u32 idx) { return PRIV_VA + engine_off_rstacks(cpu_index()) + (u64)(idx + 1) * RSTACK_SLOT - 16; }

// ---- Shadow page pool ----
typedef struct {
    u64 guest_table; // GPA of the guest table this mirrors; ~0 for a fracture of a large page
    u64 va_base;
    u32 view;
    u32 level; // 3 root .. 0 leaf table
    u32 next_mirror; // pool index + 1: next shadow table mirroring the same guest frame
    u32 writes; // guest writes since the last walk through this table
    u32 xmark_count; // number of live PTE_X_MARK entries in this leaf table
    u64 *parent; // the shadow entry pointing here; null for roots
} ShadowDesc;

#define POOL_PAGES (SHADOW_POOL_BYTES / 4096)
#define POOL_VA (PRIV_VA + OFF_PT + PT_STATIC_BYTES)
_Static_assert(OFF_PT + PT_STATIC_BYTES + SHADOW_POOL_BYTES <= OFF_SHADOW_META, "a full pool would write over its own descriptors");
static ShadowDesc *const desc = (ShadowDesc *)PRIV(OFF_SHADOW_META);
#define MIRROR_HEAD_OFF (OFF_SHADOW_META + (16ULL << 20)) // u32 per guest frame
#define RMAP_HEAD_OFF (OFF_SHADOW_META + (48ULL << 20)) // u32 per guest frame
#define RMAP_NODES_OFF (OFF_SHADOW_META + (80ULL << 20))
#define RMAP_NODES ((64ULL << 20) / 8)
#define RMAP2M_HEAD_OFF (OFF_SHADOW_META + (144ULL << 20)) // u32 per 2 MiB chunk (32 GiB / 2 MiB = 16384 = 64 KiB)
#define RMAP2M_NODES_OFF (OFF_SHADOW_META + (145ULL << 20))
#define RMAP2M_NODES ((4ULL << 20) / 8)
_Static_assert(RMAP2M_NODES_OFF + RMAP2M_NODES * 8ULL <= OFF_PAGEINFO, "rmap2m overflows OFF_SHADOW_META");
typedef struct {
    u32 pte; // pool byte offset / 8
    u32 next;
} RmapNode;
static u32 *const mirror_head = (u32 *)PRIV(MIRROR_HEAD_OFF);
static u32 *const rmap_head = (u32 *)PRIV(RMAP_HEAD_OFF);
static RmapNode *const rmap_nodes = (RmapNode *)PRIV(RMAP_NODES_OFF);
static u32 *const rmap2m_head = (u32 *)PRIV(RMAP2M_HEAD_OFF);
static RmapNode *const rmap2m_nodes = (RmapNode *)PRIV(RMAP2M_NODES_OFF);
static u8 *const page_info = (u8 *)PRIV(OFF_PAGEINFO);
static u8 *const smc_max_chunk = (u8 *)PRIV(OFF_SMC_MAX);
static u8 *const smc_hits = (u8 *)PRIV(OFF_SMC_HITS);
static u32 *const note_ring_buf = (u32 *)PRIV(OFF_NOTE_RING);
static u64 *const note_summary_buf = (u64 *)PRIV(OFF_NOTE_SUMMARY);
static u32 pool_next __attribute__((aligned(64))), pool_free_head, pool_free_count, rmap_next = 1, rmap_free, rmap_free_count;
static u32 rmap2m_next = 1, rmap2m_free, rmap2m_free_count;
static u64 hole_entry_priv, hole_entry_ram; // root-level descriptors for the private slots

static inline u64 *pool_page(u32 idx) { return (u64 *)(POOL_VA + (u64)idx * 4096); }
static inline u32 pool_index(const void *p) { return (u32)(((u64)p - POOL_VA) >> 12); }
// ram_size is the top of RAM: below it there can be holes, which belong to devices.
// Direct-mapped PCI BARs (e.g. VRAM/FIFO) may sit above ram_size on <=3 GB VMs or 64-bit BARs, up to PRIV_IPA (60 GB < 64 GB page_info).
static inline bool is_ram(u64 gpa) { return gpa < c->ram_size && (page_info[gpa >> 12] & PI_RAM); }
static inline bool is_direct(u64 gpa) {
    if (gpa < PRIV_IPA)
        return (page_info[gpa >> 12] & PI_DIRECT) != 0;
    for (u32 i = 0; i < 4; i++) {
        u64 end = __atomic_load_n(&c0->high_direct_end[i], __ATOMIC_ACQUIRE);
        if (end && gpa >= c0->high_direct_base[i] && gpa < end)
            return true;
    }
    return false;
}


#define POOL_MARGIN 16u
#define POOL_CONC_RESERVE (POOL_MARGIN + MAX_VCPUS * 4u)

static inline bool pool_slab_enabled(void) {
    u32 limit = c->pool_limit ? c->pool_limit : POOL_PAGES;
    return smp && !c->global_mon_lock && limit >= 1024u;
}

static void pool_drain_all_slabs(void) {
    LOCK_REQUIRED();
    u32 ncpus = smp ? c0->vcpu_count : 1u;
    for (u32 cpu = 0; cpu < ncpus; cpu++) {
        MonCpu *m = (MonCpu *)(PRIV_VA + OFF_MON_CPU + (u64)cpu * CTX_SLOT);
        while (m->pool_slab_cnt) {
            u32 idx = m->pool_slab[--m->pool_slab_cnt];
            *(u32 *)pool_page(idx) = pool_free_head;
            pool_free_head = idx + 1u;
            pool_free_count++;
        }
    }
}

static bool pool_pop_page_concurrent(u32 *idx_out) {
    LOCK_OR_READ_REQUIRED();
    if (me->pool_slab_cnt) {
        *idx_out = me->pool_slab[--me->pool_slab_cnt];
        return true;
    }
    u32 limit = c->pool_limit ? c->pool_limit : POOL_PAGES;
    pool_alloc_lock_acquire();
    u32 avail = pool_free_count + (limit > pool_next ? limit - pool_next : 0u);
    if (avail <= POOL_CONC_RESERVE) {
        pool_alloc_lock_release();
        return false;
    }
    u32 want = pool_slab_enabled() ? POOL_SLAB_BATCH : 1u;
    u32 can = avail - POOL_CONC_RESERVE;
    if (want > can)
        want = can;
    u32 got = 0, first = 0;
    while (got < want) {
        u32 idx;
        if (pool_free_head) {
            idx = pool_free_head - 1u;
            pool_free_head = *(u32 *)pool_page(idx);
            pool_free_count--;
        } else if (pool_next < limit) {
            idx = pool_next++;
        } else {
            break;
        }
        if (got == 0) {
            first = idx;
        } else if (me->pool_slab_cnt < POOL_SLAB_CAP) {
            me->pool_slab[me->pool_slab_cnt++] = idx;
        } else {
            *(u32 *)pool_page(idx) = pool_free_head;
            pool_free_head = idx + 1u;
            pool_free_count++;
            break;
        }
        got++;
    }
    pool_alloc_lock_release();
    if (!got)
        return false;
    *idx_out = first;
    return true;
}

static void pool_push_page_concurrent(u32 idx) {
    LOCK_OR_READ_REQUIRED();
    if (pool_slab_enabled()) {
        if (me->pool_slab_cnt < POOL_SLAB_CAP) {
            me->pool_slab[me->pool_slab_cnt++] = idx;
            return;
        }
        pool_alloc_lock_acquire();
        *(u32 *)pool_page(idx) = pool_free_head;
        pool_free_head = idx + 1u;
        pool_free_count++;
        for (u32 k = 0; k < POOL_SLAB_BATCH && me->pool_slab_cnt; k++) {
            u32 p = me->pool_slab[--me->pool_slab_cnt];
            *(u32 *)pool_page(p) = pool_free_head;
            pool_free_head = p + 1u;
            pool_free_count++;
        }
        pool_alloc_lock_release();
        return;
    }
    pool_alloc_lock_acquire();
    *(u32 *)pool_page(idx) = pool_free_head;
    pool_free_head = idx + 1u;
    pool_free_count++;
    pool_alloc_lock_release();
}

static u32 pool_alloc(u32 view, u32 level, u64 guest_table, u64 va_base) {
    LOCK_REQUIRED();
    u32 limit = c->pool_limit ? c->pool_limit : POOL_PAGES;
    u32 idx;
    if (me->pool_slab_cnt) {
        idx = me->pool_slab[--me->pool_slab_cnt];
    } else if (pool_free_head) {
        idx = pool_free_head - 1;
        pool_free_head = *(u32 *)pool_page(idx);
        pool_free_count--;
    } else if (pool_next < limit) {
        idx = pool_next++;
    } else {
        pool_drain_all_slabs();
        if (pool_free_head) {
            idx = pool_free_head - 1;
            pool_free_head = *(u32 *)pool_page(idx);
            pool_free_count--;
        } else {
            stop(STOP_SHADOW_FULL, 0, 1, pool_next, 0); // pool_reclaim runs first on every path that allocates
        }
    }
    memset(pool_page(idx), 0, 4096);
    ShadowDesc *d = &desc[idx];
    d->guest_table = guest_table;
    d->va_base = va_base;
    d->view = view;
    d->level = level;
    d->next_mirror = 0;
    d->writes = 0;
    d->xmark_count = 0;
    d->parent = 0;
    if (guest_table != ~0ULL && guest_table < c->ram_size) {
        u32 fr = (u32)(guest_table >> 12);
        d->next_mirror = mirror_head[fr];
        mirror_head[fr] = idx + 1;
    }
    return idx;
}

// ---- TLB ----
static inline void tlbi_va(u32 asid, u64 va) {
    u64 op = (u64)asid << 48 | ((va >> 12) & 0xFFFFFFFFFFFULL);
    __asm__ volatile("dsb ishst\n tlbi vae1is, %0\n dsb ish\n isb" : : "r"(op));
}
static inline void tlbi_va_64k(u32 asid, u64 base_va) {
    u64 base = (u64)asid << 48 | ((base_va >> 12) & 0xFFFFFFFFFFFULL);
    __asm__ volatile("dsb ishst" : : : "memory");
    for (u64 k = 0; k < 16; k++) {
        u64 op = base + k;
        __asm__ volatile("tlbi vae1is, %0" : : "r"(op));
    }
    __asm__ volatile("dsb ish\n isb" : : : "memory");
}
static inline void tlbi_all(void) { __asm__ volatile("dsb ishst\n tlbi vmalle1is\n dsb ish\n isb"); }
// ASIDs. With 16-bit ASIDs (M4+) view idx has ASID idx + 1 for good. A host whose ID_AA64MMFR0_EL1.ASIDBits is 0 (M1..M3)
// keeps only ASID[7:0]: fixed per-slot ASIDs would make view 255 wrap to ASID 0 and views 256 apart share TLB entries
// across x86 address spaces. So there a view takes an ASID when switched in, tagged with a generation; when the 255 run
// out the generation moves on, the ASID each vCPU is running keeps its view, and one broadcast flush clears every other.
#define ASID8_MASK 0xFFULL
#define ASID_GEN_ONE 0x100ULL
static bool asid8;
static u64 asid_gen = ASID_GEN_ONE; // written under mon_lock, read without it
static u64 asid_active[MAX_VCPUS]; // per vCPU, the ASID its TTBR0 holds; zeroed by a rollover
static u64 asid_reserved[MAX_VCPUS]; // per vCPU, the ASID it was running at the last rollover
static u64 asid_map[4]; // ASIDs given out this generation; ASID 0 is never one
static u32 asid_next = 1;
static inline u32 view_asid(u32 v) {
    return asid8 ? (u32)(__atomic_load_n(&views[v].asid_id, __ATOMIC_RELAXED) & ASID8_MASK) : v + 1;
}

// ---- x86 mode helpers ----
static inline bool is_legacy32(void) { return !(c->efer & (1ULL << 10)); } // MSR_EFER.LMA == 0
static inline bool is_pae32(void) { return is_legacy32() && (c->cr4 & (1ULL << 5)); }
static inline bool is_nonpae32(void) { return is_legacy32() && !(c->cr4 & (1ULL << 5)); }

// ---- x86 page walk ----
typedef struct {
    bool ok;
    u8 walk_mode; // 0=long64, 1=pae32, 2=nonpae32
    u32 fault_err; // x86 page-fault error code when !ok
    u64 gpa; // of the addressed byte
    u64 *leaf; // alias pointer to the leaf entry
    u64 *chain[4]; // alias pointers to the entries used, chain[3] is the PML4E
    u64 read[4]; // what each held
    int leaf_level;
    bool user, write, nx; // effective permissions
    bool dirty;
    u8 retained; // levels whose entry came from this vCPU's retained entries, not from memory
} Walk;

static inline bool canonical(u64 va) { return (u64)((i64)(va << 16) >> 16) == va; }

// Supervisor writes honor CR0.WP. SMAP is not advertised and stops at CR4 writes.
// access: bit 1 write, bit 2 user, bit 4 fetch.
static void track_root(View *v, u64 va, const Walk *w);
// walk_any_tables: the tables may be a dead process's, freed and poisoned: a slot pointing outside RAM just ends the walk

static Walk x86_walk_mode(u64 cr3, u64 va, u32 access, bool set_ad, u8 mode) {
    Walk w = {0};
    w.walk_mode = mode;
    w.user = true;
    w.write = true;
    w.fault_err = access & (2 | 4 | 16);
    if (mode == 1) {
        // 32-bit PAE paging: 32-byte-aligned 4-entry PDPT (level 2), 512x8B PD (level 1, 2 MiB PS), 512x8B PT (level 0).
        va = (u32)va;
        bool nxe = (c->efer & (1ULL << 11)) != 0;
        if (!nxe && !(c->cr4 & (1ULL << 20)))
            w.fault_err &= ~16u;
        u64 pdpt = cr3 & 0xffffffe0ULL;
        if (!is_ram(pdpt)) {
            if (walk_any_tables)
                return w;
            stop(STOP_UNSUPPORTED, 0, 1, pdpt, va);
        }
        u64 slot2 = pdpt + ((va >> 30) & 3u) * 8u;
        u64 *ep2 = (u64 *)RAM(slot2);
        u64 pdpte = *ep2;
        if (me->retain_n && (cr3 & 0xffffffe0ULL) == me->retain_cr3) {
            for (u32 k = 0; k < me->retain_n; k++)
                if (me->retain_slot[k] == slot2) {
                    pdpte = me->retain_val[k];
                    w.retained |= 1u << 2;
                    break;
                }
        }
        w.chain[3] = NULL;
        w.read[3] = X_P | X_RW | X_US;
        w.chain[2] = ep2;
        w.read[2] = pdpte;
        if (!(pdpte & X_P))
            return w;
        u64 table = pdpte & X_ADDR;
        for (int level = 1; level >= 0; level--) {
            if (!is_ram(table)) {
                if (walk_any_tables)
                    return w;
                stop(STOP_UNSUPPORTED, 0, 1, table, va);
            }
            u64 *ep = (u64 *)RAM(table + ((va >> (12 + 9 * level)) & 0x1ffu) * 8u);
            u64 e = *ep;
            w.chain[level] = ep;
            w.read[level] = e;
            if (!(e & X_P))
                return w;
            w.user = w.user && (e & X_US);
            w.write = w.write && (e & X_RW);
            if (nxe && (e & X_NX))
                w.nx = true;
            if (level == 0 || (e & X_PS)) {
                u64 size = 1ULL << (12 + 9 * level);
                u64 base = level ? (e & X_ADDR & ~(size - 1) & ~(1ULL << 12)) : (e & X_ADDR);
                w.gpa = base | (va & (size - 1));
                w.leaf = ep;
                w.leaf_level = level;
                w.dirty = (e & X_D) != 0;
                w.fault_err |= 1;
                if (!(access & 4) && !(c->cr0 & (1ULL << 16)))
                    w.write = true; // Ring 0 ignores R/W when CR0.WP=0
                if ((access & 4) && !w.user)
                    return w;
                if ((access & 2) && !w.write)
                    return w;
                if ((access & 16) && w.nx)
                    return w;
                if ((access & 16) && !(access & 4) && w.user && (c->cr4 & (1ULL << 20)))
                    return w; // SMEP
                if (set_ad) {
                    for (int l = 1; l >= level; l--) {
                        u64 cur = w.read[l];
                        u64 want = cur | X_A | (l == level && (access & 2) ? X_D : 0);
                        if (want != cur) {
                            if (!__atomic_compare_exchange_n(w.chain[l], &cur, want, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                                return x86_walk_mode(cr3, va, access, set_ad, 1);
                            w.read[l] = want;
                        }
                    }
                    w.dirty = w.dirty || (access & 2);
                }
                w.ok = true;
                return w;
            }
            table = e & X_ADDR;
        }
        return w;
    }
    if (mode == 2) {
        // 32-bit non-PAE paging: 1024x4B PD (level 1, optional 4 MiB PSE/PSE-36), 1024x4B PT (level 0). No NX.
        va = (u32)va;
        if (!(c->cr4 & (1ULL << 20)))
            w.fault_err &= ~16u;
        w.chain[3] = NULL;
        w.read[3] = X_P | X_RW | X_US;
        w.chain[2] = NULL;
        w.read[2] = X_P | X_RW | X_US;
        u64 pd = cr3 & 0xfffff000ULL;
        if (!is_ram(pd)) {
            if (walk_any_tables)
                return w;
            stop(STOP_UNSUPPORTED, 0, 1, pd, va);
        }
        u32 *ep1 = (u32 *)RAM(pd + ((va >> 22) & 0x3ffu) * 4u);
        u32 pde = *ep1;
        w.chain[1] = (u64 *)ep1;
        w.read[1] = (u64)pde;
        if (!(pde & X_P))
            return w;
        w.user = (pde & X_US) != 0;
        w.write = (pde & X_RW) != 0;
        if ((c->cr4 & (1ULL << 4)) && (pde & X_PS)) {
            u64 base = (u64)(pde & 0xffc00000u) | (((u64)(pde >> 13) & 0xffu) << 32);
            w.gpa = base | (va & 0x3fffffu);
            w.leaf = (u64 *)ep1;
            w.leaf_level = 1;
            w.dirty = (pde & X_D) != 0;
            w.fault_err |= 1;
            if (!(access & 4) && !(c->cr0 & (1ULL << 16)))
                w.write = true;
            if ((access & 4) && !w.user)
                return w;
            if ((access & 2) && !w.write)
                return w;
            if ((access & 16) && !(access & 4) && w.user && (c->cr4 & (1ULL << 20)))
                return w; // SMEP
            if (set_ad) {
                u32 cur1 = pde;
                u32 want1 = cur1 | (u32)X_A | ((access & 2) ? (u32)X_D : 0u);
                if (want1 != cur1) {
                    if (!__atomic_compare_exchange_n(ep1, &cur1, want1, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                        return x86_walk_mode(cr3, va, access, set_ad, 2);
                    w.read[1] = (u64)want1;
                }
                w.dirty = w.dirty || (access & 2);
            }
            w.ok = true;
            return w;
        }
        u64 pt = (u64)(pde & 0xfffff000u);
        if (!is_ram(pt)) {
            if (walk_any_tables)
                return w;
            stop(STOP_UNSUPPORTED, 0, 1, pt, va);
        }
        u32 *ep0 = (u32 *)RAM(pt + ((va >> 12) & 0x3ffu) * 4u);
        u32 pte = *ep0;
        w.chain[0] = (u64 *)ep0;
        w.read[0] = (u64)pte;
        if (!(pte & X_P))
            return w;
        w.user = w.user && (pte & X_US);
        w.write = w.write && (pte & X_RW);
        w.gpa = (u64)(pte & 0xfffff000u) | (va & 0xfffu);
        w.leaf = (u64 *)ep0;
        w.leaf_level = 0;
        w.dirty = (pte & X_D) != 0;
        w.fault_err |= 1;
        if (!(access & 4) && !(c->cr0 & (1ULL << 16)))
            w.write = true;
        if ((access & 4) && !w.user)
            return w;
        if ((access & 2) && !w.write)
            return w;
        if ((access & 16) && !(access & 4) && w.user && (c->cr4 & (1ULL << 20)))
            return w; // SMEP
        if (set_ad) {
            u32 cur1 = pde, want1 = cur1 | (u32)X_A;
            if (want1 != cur1) {
                if (!__atomic_compare_exchange_n(ep1, &cur1, want1, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                    return x86_walk_mode(cr3, va, access, set_ad, 2);
                w.read[1] = (u64)want1;
            }
            u32 cur0 = pte, want0 = cur0 | (u32)X_A | ((access & 2) ? (u32)X_D : 0u);
            if (want0 != cur0) {
                if (!__atomic_compare_exchange_n(ep0, &cur0, want0, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                    return x86_walk_mode(cr3, va, access, set_ad, 2);
                w.read[0] = (u64)want0;
            }
            w.dirty = w.dirty || (access & 2);
        }
        w.ok = true;
        return w;
    }
    if (!canonical(va)) {
        w.fault_err = ~0u; // #GP, not #PF
        return w;
    }
    u64 table = cr3 & X_ADDR;
    bool nxe = c->efer & (1ULL << 11);
    for (int level = 3; level >= 0; level--) {
        if (!is_ram(table)) {
            if (walk_any_tables)
                return w;
            stop(STOP_UNSUPPORTED, 0, 1, table, va); // x86 page table outside RAM
        }
        u64 slot = table + ((va >> (12 + 9 * level)) & 0x1ff) * 8;
        u64 *ep = (u64 *)RAM(slot);
        u64 e = *ep;
        if (level == 2 && me->retain_n && (cr3 & X_ADDR) == me->retain_cr3) {
            for (u32 k = 0; k < me->retain_n; k++)
                if (me->retain_slot[k] == slot) {
                    e = me->retain_val[k];
                    w.retained |= 1u << level;
                    break;
                }
        }
        w.chain[level] = ep;
        w.read[level] = e;
        if (!(e & X_P))
            return w;
        w.user = w.user && (e & X_US);
        w.write = w.write && (e & X_RW);
        if (nxe && (e & X_NX))
            w.nx = true;
        if (level == 0 || (level < 3 && (e & X_PS))) {
            u64 size = 1ULL << (12 + 9 * level);
            u64 base = level ? (e & X_ADDR & ~(size - 1) & ~(1ULL << 12)) : (e & X_ADDR);
            w.gpa = base | (va & (size - 1));
            w.leaf = ep;
            w.leaf_level = level;
            w.dirty = e & X_D;
            w.fault_err |= 1; // present from here on
            if (!(access & 4) && !(c->cr0 & (1ULL << 16)))
                w.write = true; // Ring 0 ignores R/W when CR0.WP=0 (UEFI/winload)
            if ((access & 4) && !w.user)
                return w;
            if ((access & 2) && !w.write)
                return w;
            if ((access & 16) && w.nx)
                return w;
            if ((access & 16) && !(access & 4) && w.user && (c->cr4 & (1ULL << 20)))
                return w; // SMEP
            if (set_ad) {
                for (int l = 3; l >= level; l--) {
                    if (w.retained & (1u << l))
                        continue; // memory no longer holds it: a TLB sets no bits in a table it only remembers
                    u64 want = w.read[l] | X_A | (l == level && (access & 2) ? X_D : 0);
                    if (want != w.read[l]) {
                        if (!__atomic_compare_exchange_n(w.chain[l], &w.read[l], want, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                            return x86_walk_mode(cr3, va, access, set_ad, 0);
                        w.read[l] = want;
                    }
                }
                w.dirty = w.dirty || (access & 2);
            }
            w.ok = true;
            return w;
        }
        table = e & X_ADDR;
    }
    return w;
}

static inline Walk x86_walk(u64 cr3, u64 va, u32 access, bool set_ad) {
    u8 mode = is_legacy32() ? (is_pae32() ? 1u : 2u) : 0u;
    return x86_walk_mode(cr3, va, access, set_ad, mode);
}

// Guest memory through the walker, for frames and descriptor tables. Returns false on a fault.
static bool guest_read(u64 va, void *out, u32 n, u32 access) {
    u8 *o = out;
    while (n) {
        Walk w = x86_walk(c->cr3, va, access, true);
        if (!w.ok || !is_ram(w.gpa))
            return false;
        u32 chunk = 4096 - (u32)(va & 0xfff);
        if (chunk > n)
            chunk = n;
        memcpy(o, RAM(w.gpa), chunk);
        o += chunk;
        va += chunk;
        n -= chunk;
    }
    return true;
}
static bool guest_write(u64 va, const void *in, u32 n, u32 access) {
    const u8 *o = in;
    while (n) {
        Walk w = x86_walk(c->cr3, va, access | 2, true);
        if (!w.ok || !is_ram(w.gpa))
            return false;
        u32 chunk = 4096 - (u32)(va & 0xfff);
        if (chunk > n)
            chunk = n;
        memcpy(RAM(w.gpa), o, chunk);
        o += chunk;
        va += chunk;
        n -= chunk;
    }
    return true;
}

// ---- rmap: who maps this frame writable ----
#define RMAP_LOW 4096u // more than one fill takes and all slabs hold
#define RMAP_HIGH 65536u
#define RMAP_FILL_MAX 32u // one demand fill plus its 32-page shadow_prefetch_l0() window
#define RMAP_MIN_LIMIT (2u * RMAP_FILL_MAX) // leaves 63 usable nodes (low=8, high=16) so adjacent 32-page windows make forward progress
_Static_assert(RMAP_LOW > MAX_VCPUS * RMAP_SLAB_CAP + RMAP_FILL_MAX, "the slabs can hide the whole margin");

static inline u32 rmap_node_limit(void) {
    u32 limit = c->rmap_limit;
    if (!limit || limit >= RMAP_NODES)
        return (u32)RMAP_NODES;
    return limit < RMAP_MIN_LIMIT ? RMAP_MIN_LIMIT : limit;
}

static inline bool rmap_slab_enabled(void) {
    return smp && !c->global_mon_lock && rmap_node_limit() >= 8u * RMAP_LOW;
}

static void rmap_drain_all_slabs(void) {
    LOCK_REQUIRED();
    u32 ncpus = smp ? c0->vcpu_count : 1u;
    for (u32 cpu = 0; cpu < ncpus; cpu++) {
        MonCpu *m = (MonCpu *)(PRIV_VA + OFF_MON_CPU + (u64)cpu * CTX_SLOT);
        while (m->rmap_slab_cnt) {
            u32 node = m->rmap_slab[--m->rmap_slab_cnt];
            rmap_nodes[node].next = rmap_free;
            rmap_free = node;
            rmap_free_count++;
        }
    }
}

// Nodes that are free, apart from those in the vCPUs' slabs
static inline u32 rmap_nodes_free(void) {
    u32 limit = rmap_node_limit();
    return rmap_free_count + (limit > rmap_next ? limit - rmap_next : 0u);
}

static u32 rmap_node_alloc_try(void) {
    LOCK_OR_READ_REQUIRED();
    if (me->rmap_slab_cnt)
        return me->rmap_slab[--me->rmap_slab_cnt];
    rmap_alloc_lock_acquire();
    u32 want = rmap_slab_enabled() ? RMAP_SLAB_BATCH : 1u;
    u32 first = 0, got = 0;
    while (got < want) {
        u32 node = 0;
        if (rmap_free) {
            node = rmap_free;
            rmap_free = rmap_nodes[node].next;
            rmap_free_count--;
        } else if (rmap_next < rmap_node_limit()) {
            node = rmap_next++;
        } else {
            break;
        }
        if (got == 0)
            first = node;
        else if (me->rmap_slab_cnt < RMAP_SLAB_CAP)
            me->rmap_slab[me->rmap_slab_cnt++] = node;
        else {
            rmap_nodes[node].next = rmap_free;
            rmap_free = node;
            rmap_free_count++;
            break;
        }
        got++;
    }
    rmap_alloc_lock_release();
    if (!first && (!smp || me->lock_depth)) {
        rmap_drain_all_slabs();
        if (rmap_free) {
            first = rmap_free;
            rmap_free = rmap_nodes[first].next;
            rmap_free_count--;
        }
    }
    return first;
}

static void rmap_node_free(u32 node) {
    if (!node)
        return;
    if (rmap_slab_enabled() && !me->lock_depth) {
        if (me->rmap_slab_cnt < RMAP_SLAB_CAP) {
            me->rmap_slab[me->rmap_slab_cnt++] = node;
            return;
        }
        rmap_alloc_lock_acquire();
        rmap_nodes[node].next = rmap_free;
        rmap_free = node;
        rmap_free_count++;
        for (u32 k = 0; k < RMAP_SLAB_BATCH && me->rmap_slab_cnt; k++) {
            u32 n = me->rmap_slab[--me->rmap_slab_cnt];
            rmap_nodes[n].next = rmap_free;
            rmap_free = n;
            rmap_free_count++;
        }
        rmap_alloc_lock_release();
        return;
    }
    rmap_alloc_lock_acquire();
    rmap_nodes[node].next = rmap_free;
    rmap_free = node;
    rmap_free_count++;
    rmap_alloc_lock_release();
}

static inline void rmap_insert_node(u64 gpa, u64 *pte, u32 node) {
    u32 fr = (u32)(gpa >> 12);
    rmap_nodes[node].pte = (u32)(((u64)pte - POOL_VA) >> 3);
    rmap_lock_acquire(rmap_lock_bucket(fr));
    rmap_nodes[node].next = rmap_head[fr];
    rmap_head[fr] = node;
    rmap_lock_release();
}

static void rmap_add(u64 gpa, u64 *pte) {
    LOCK_OR_READ_REQUIRED();
    u32 node = rmap_node_alloc_try();
    if (!node)
        stop(STOP_SHADOW_FULL, 0, 3, rmap_next, 0); // pool_reclaim makes room first on every path that comes here
    rmap_insert_node(gpa, pte, node);
}

static void rmap_remove(u64 gpa, u64 *pte) {
    LOCK_OR_READ_REQUIRED();
    u32 fr = (u32)(gpa >> 12), want = (u32)(((u64)pte - POOL_VA) >> 3);
    u32 dead = 0;
    rmap_lock_acquire(rmap_lock_bucket(fr));
    u32 *link = &rmap_head[fr];
    while (*link) {
        RmapNode *n = &rmap_nodes[*link];
        if (n->pte == want) {
            dead = *link;
            *link = n->next;
            break;
        }
        link = &n->next;
    }
    rmap_lock_release();
    if (dead)
        rmap_node_free(dead);
}

static u32 rmap2m_node_alloc_try(void) {
    LOCK_OR_READ_REQUIRED();
    rmap2m_alloc_lock_acquire();
    u32 node = 0;
    if (rmap2m_free) {
        node = rmap2m_free;
        rmap2m_free = rmap2m_nodes[node].next;
        rmap2m_free_count--;
    } else if (rmap2m_next < RMAP2M_NODES) {
        node = rmap2m_next++;
    }
    rmap2m_alloc_lock_release();
    return node;
}

static void rmap2m_node_free(u32 node) {
    if (!node)
        return;
    rmap2m_alloc_lock_acquire();
    rmap2m_nodes[node].next = rmap2m_free;
    rmap2m_free = node;
    rmap2m_free_count++;
    rmap2m_alloc_lock_release();
}

static inline void rmap2m_insert_node(u64 base_gpa, u64 *pte, u32 node) {
    u32 fr2m = (u32)(base_gpa >> 21);
    rmap2m_nodes[node].pte = (u32)(((u64)pte - POOL_VA) >> 3);
    rmap2m_lock_acquire(rmap2m_lock_bucket(fr2m));
    rmap2m_nodes[node].next = rmap2m_head[fr2m];
    rmap2m_head[fr2m] = node;
    rmap2m_lock_release();
}

static void rmap2m_add(u64 base_gpa, u64 *pte) {
    LOCK_OR_READ_REQUIRED();
    u32 node = rmap2m_node_alloc_try();
    if (!node)
        stop(STOP_SHADOW_FULL, 0, 4, rmap2m_next, 0);
    rmap2m_insert_node(base_gpa, pte, node);
}

static void rmap2m_remove(u64 base_gpa, u64 *pte) {
    LOCK_OR_READ_REQUIRED();
    u32 fr2m = (u32)(base_gpa >> 21), want = (u32)(((u64)pte - POOL_VA) >> 3);
    u32 dead = 0;
    rmap2m_lock_acquire(rmap2m_lock_bucket(fr2m));
    u32 *link = &rmap2m_head[fr2m];
    while (*link) {
        RmapNode *n = &rmap2m_nodes[*link];
        if (n->pte == want) {
            dead = *link;
            *link = n->next;
            break;
        }
        link = &n->next;
    }
    rmap2m_lock_release();
    if (dead)
        rmap2m_node_free(dead);
}

static inline u64 *rmap_pte(u32 v) { return (u64 *)(POOL_VA + (u64)v * 8); }
static u64 pte_va(const u64 *pte, const ShadowDesc *d) {
    u64 idx = ((u64)pte & 0xfff) >> 3;
    u64 va = d->va_base + (idx << (12 + 9 * d->level));
    return va;
}

// Break-Before-Make teardown of a 16-entry (64 KiB) PTE_CONT group in a level-0 shadow page.
static void break_cont_group(u64 *pte, const ShadowDesc *d, bool remove_self_rmap) {
    u64 *grp = (u64 *)((u64)pte & ~127ULL);
    u64 base_va = pte_va(grp, d);
    for (u32 k = 0; k < 16; k++) {
        u64 ge = grp[k];
        if (ge & 1) {
            if ((&grp[k] != pte || remove_self_rmap) && (ge & AP_RO) == AP_RW && (ge & PTE_ADDR) < c->ram_size)
                rmap_remove(ge & PTE_ADDR, &grp[k]);
            grp[k] = ge & PTE_X_MARK;
        }
    }
    tlbi_va_64k(view_asid(d->view), base_va);
    c->stat_hp_64k_breaks++;
}

// Clears writability of every shadow mapping of this frame (4 KiB, 64 KiB PTE_CONT, and 2 MiB L2 Block).
static void write_protect_frame(u64 gpa) {
    LOCK_REQUIRED();
    u32 fr = (u32)(gpa >> 12);
    u32 it = rmap_head[fr];
    rmap_head[fr] = 0;
    while (it) {
        RmapNode *n = &rmap_nodes[it];
        u64 *pte = rmap_pte(n->pte);
        u32 next = n->next;
        n->next = rmap_free;
        rmap_free = it;
        rmap_free_count++;
        ShadowDesc *d = &desc[pool_index(pte)];
        u64 e = *pte;
        if ((e & 1) && (e & PTE_CONT)) {
            break_cont_group(pte, d, false);
        } else if ((e & 1) && (e & AP_RO) == AP_RW) {
            *pte = (e & ~AP_RW) | AP_RO;
            tlbi_va(view_asid(d->view), pte_va(pte, d));
        }
        it = next;
    }
    // Zap-on-Split any writable 2 MiB L2 Block covering this frame.
    u32 fr2m = (u32)(gpa >> 21);
    u32 it2 = rmap2m_head[fr2m];
    rmap2m_head[fr2m] = 0;
    while (it2) {
        RmapNode *n = &rmap2m_nodes[it2];
        u64 *pte = rmap_pte(n->pte);
        u32 next = n->next;
        n->next = rmap2m_free;
        rmap2m_free = it2;
        rmap2m_free_count++;
        ShadowDesc *d = &desc[pool_index(pte)];
        u64 e = *pte;
        if (is_block_desc(e)) {
            *pte = 0;
            tlbi_va(view_asid(d->view), pte_va(pte, d));
            c->stat_hp_2m_splits++;
        }
        it2 = next;
    }
}

// ---- Boundary lookup: ARM pc to x86 rip ----
static BlockEntry *find_block(u64 pc) {
    u64 cc = PRIV_VA + OFF_CC;
    if ((pc < cc || pc >= cc + CC_SIZE) && (pc < PRIV_VA + OFF_CC2 || pc >= PRIV_VA + OFF_CC2 + CC_SIZE))
        return 0;
    u32 word = (u32)((pc - cc) >> 2);
    // Tier-2 mid-cache islands (part 0: [CC_T2_WORD0..+CC_T2_WORDS), part 1: [CC_T2_WORD1..+CC_T2_WORDS)).
    if ((word >= CC_T2_WORD0 && word < CC_T2_WORD0 + CC_T2_WORDS) ||
        (word >= CC_T2_WORD1 && word < CC_T2_WORD1 + CC_T2_WORDS)) {
        u32 part = word >= CC_PART2_WORD ? 1U : 0U;
        BlockEntry *t2 = (BlockEntry *)PRIV(OFF_BLOCKS_T2);
        u64 first = (u64)part * T2_BLOCKS_MAX;
        u64 lo = first, hi = first + __atomic_load_n(&c0->t2_block_count[part], __ATOMIC_ACQUIRE);
        while (lo < hi) {
            u64 mid = (lo + hi) / 2;
            if (t2[mid].arm_off <= word)
                lo = mid + 1;
            else
                hi = mid;
        }
        if (lo > first) {
            BlockEntry *b = &t2[lo - 1];
            if (word < b->arm_off + b->arm_words)
                return b;
        }
    }
    BlockEntry *t = (BlockEntry *)PRIV(OFF_BLOCKS);
    bool private_part = word >= CC_PART2_WORD; // two tables, each sorted
    u64 first, count;
    if (private_part) {
        first = (OFF_BLOCKS2 - OFF_BLOCKS) / sizeof(BlockEntry);
        count = __atomic_load_n(&c0->block_count_private, __ATOMIC_ACQUIRE);
    } else if (c0->p0_ring_active) {
        int slot = engine_p0_slot_of_word(word);
        if (slot < 0)
            return 0;
        first = (u64)slot * P0_BLOCKS_PER_SLOT;
        count = __atomic_load_n(&c0->p0_slot_block_count[slot], __ATOMIC_ACQUIRE);
    } else {
        first = 0;
        count = __atomic_load_n(&c0->block_count, __ATOMIC_ACQUIRE);
    }
    u64 lo = first, hi = first + count;
    while (lo < hi) {
        u64 mid = (lo + hi) / 2;
        if (t[mid].arm_off <= word)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo == first)
        return 0;
    BlockEntry *b = &t[lo - 1];
    return word < b->arm_off + b->arm_words ? b : 0;
}

// x86 rip of the instruction containing pc. exact is set when pc is its first word.
static inline u64 stubs_of(u64 pc) {
    if (pc >= PRIV_VA + OFF_STUBS2_HI)
        return PRIV_VA + OFF_STUBS2_HI;
    if (pc >= PRIV_VA + OFF_STUBS2)
        return PRIV_VA + OFF_STUBS2;
    if (pc >= PRIV_VA + OFF_STUBS_HI)
        return PRIV_VA + OFF_STUBS_HI;
    return PRIV_VA + OFF_STUBS;
} // of the copy in pc's part/half
static inline bool in_rep_stub(u64 pc) {
    u64 s = stubs_of(pc);
    return pc >= s + STUB_OFF_REP_MOVS && pc < s + STUB_OFF_REP_PAGE_END;
}
static bool rep_page_site(u64 pc, bool *movs) {
    u64 s = stubs_of(pc);
    if (pc == s + STUB_OFF_REP_PAGE_MOVS_HEAD) {
        *movs = true;
        return true;
    }
    if (pc == s + STUB_OFF_REP_PAGE_STOS_HEAD) {
        *movs = false;
        return true;
    }
    return false;
}

static inline bool in_x87_stub(u64 pc) {
    u64 s = stubs_of(pc);
    return pc >= s + STUB_OFF_X87_START && pc < s + STUB_OFF_X87_END;
}

static u64 rip_of_pc(u64 pc, bool *exact, bool *found) {
    if (in_rep_stub(pc)) { // inside a rep instruction, called from its block; the loop heads are boundaries
        bool e;
        u64 s = stubs_of(pc), rip = rip_of_pc(c->x[R_LR] - 4, &e, found);
        *exact = pc == s + STUB_OFF_REP_MOVS_HEAD || pc == s + STUB_OFF_REP_STOS_HEAD ||
                 pc == s + STUB_OFF_REP_PAGE_MOVS_HEAD || pc == s + STUB_OFF_REP_PAGE_STOS_HEAD;
        return rip;
    }
    if (in_x87_stub(pc)) { // inside an EL0 x87 stub called via bl from its block
        bool e;
        u64 rip = rip_of_pc(c->x[R_LR] - 4, &e, found);
        *exact = false;
        return rip;
    }
    BlockEntry *b = find_block(pc);
    *exact = false;
    *found = b != 0;
    if (!b)
        return 0;
    bool is_t2 = (u64)b >= PRIV_VA + OFF_BLOCKS_T2 && (u64)b < PRIV_VA + OFF_PCMAP_T2;
    PcMap *m = (PcMap *)PRIV(is_t2 ? OFF_PCMAP_T2 : OFF_PCMAP) + b->map_off;
    u32 word = (u32)((pc - (PRIV_VA + OFF_CC)) >> 2) - b->arm_off;
    u32 best = 0;
    for (u32 i = 0; i < b->map_count; i++) {
        if (m[i].arm_word <= word)
            best = i;
        else
            break;
    }
    *exact = m[best].arm_word == word;
    return b->rip + (int16_t)m[best].rip_off;
}

static u64 rip_here(u64 pc) {
    bool e, f;
    u64 rip = rip_of_pc(pc, &e, &f);
    if (!f)
        stop(STOP_MONITOR_FAULT, 0, c->esr, c->far, pc);
    return rip;
}

// Reconstruct architectural ymm8..15 and dirty promoted stack slots when leaving a Tier-2 loop body on trap/fault/IRQ/SMC/stop.
// Zero cost on Tier-1 code and retryable shadow-PT fills (returns immediately unless c->elr is inside a T2 loop body).
static inline bool in_t2_code_region(u64 pc) {
    u64 cc = PRIV_VA + OFF_CC;
    if (pc < cc || pc >= PRIV_VA + OFF_CC2 + CC_SIZE)
        return false;
    u32 word = (u32)((pc - cc) >> 2);
    return (word >= CC_T2_WORD0 && word < CC_T2_WORD0 + CC_T2_WORDS) ||
           (word >= CC_T2_WORD1 && word < CC_T2_WORD1 + CC_T2_WORDS);
}

static bool t2_sync_on_trap(void) {
    if (me->t2_synced)
        return false;
    u64 pc = me->trap_pc;
    u64 cc = PRIV_VA + OFF_CC;
    if (pc < cc || pc >= PRIV_VA + OFF_CC2 + CC_SIZE)
        return false;
    u32 word = (u32)((pc - cc) >> 2);
    u32 part;
    if (word >= CC_T2_WORD0 && word < CC_T2_WORD0 + CC_T2_WORDS)
        part = 0U;
    else if (word >= CC_T2_WORD1 && word < CC_T2_WORD1 + CC_T2_WORDS)
        part = 1U;
    else
        return false;
    BlockEntry *t2 = (BlockEntry *)PRIV(OFF_BLOCKS_T2);
    u64 first = (u64)part * T2_BLOCKS_MAX;
    u64 lo = first, hi = first + __atomic_load_n(&c0->t2_block_count[part], __ATOMIC_ACQUIRE);
    while (lo < hi) {
        u64 mid = (lo + hi) / 2;
        if (t2[mid].arm_off <= word)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo <= first)
        return false;
    u64 idx = lo - 1;
    BlockEntry *b = &t2[idx];
    if (word >= b->arm_off + b->arm_words)
        return false;
    const T2TrapMeta *tm = &((const T2TrapMeta *)PRIV(OFF_META_T2))[idx];
    if (!(tm->flags & T2_META_FLAG_ACTIVE))
        return false;
    u32 rel = word - b->arm_off;
    bool in_pre_restore = (tm->pre_restore_word < tm->body_start_word &&
                           rel >= tm->pre_restore_word && rel < tm->body_start_word);
    bool in_body = (rel >= tm->body_start_word && rel < tm->body_end_word);
    if (!in_body && !in_pre_restore)
        return false;
    me->t2_synced = true;
    u64 fp[16][2] __attribute__((aligned(16)));
    bool fp_loaded = false;
    bool x87_synced = false;
    if (in_body && !(tm->flags & T2_META_FLAG_X87_RES) && tm->ymm_wr_mask) {
        u64 pool[6][2] __attribute__((aligned(16)));
        mon_t2_read_pool(pool);
        for (u32 s = 0; s < T2_MAX_YMM_SLOTS; s++) {
            if (!(tm->ymm_wr_mask & (1U << s)))
                continue;
            u32 reg = tm->ymm_reg[s];
            u32 vr = tm->ymm_vreg[s];
            if (reg < 8U || reg >= 16U)
                continue;
            const u64 *src = NULL;
            switch (vr) {
                case 24: src = pool[0]; break;
                case 25: src = pool[1]; break;
                case 26: src = pool[2]; break;
                case 29: src = pool[3]; break;
                case 30: src = pool[4]; break;
                case 31: src = pool[5]; break;
                default:
                    if (vr < 16U) {
                        if (!fp_loaded) {
                            mon_fp_save(fp);
                            fp_loaded = true;
                        }
                        src = fp[vr];
                    }
                    break;
            }
            if (src) {
                c->ymm_hi[reg][0] = src[0];
                c->ymm_hi[reg][1] = src[1];
            }
        }
    }
    if (in_body && (tm->flags & T2_META_FLAG_X87_RES) && tm->x87_map_cnt > 0U) {
        u64 d_scratch[8] __attribute__((aligned(16)));
        mon_x87_t2_read_scratch(d_scratch);
        const u32 *xmap = (const u32 *)(PRIV_VA + OFF_CC + ((u64)b->arm_off + (u64)tm->x87_map_off) * 4ULL);
        u32 mlo = 0U, mhi = tm->x87_map_cnt;
        while (mlo < mhi) {
            u32 mid = mlo + (mhi - mlo) / 2U;
            if ((xmap[mid] & 0xFFFFU) <= rel)
                mlo = mid + 1U;
            else
                mhi = mid;
        }
        u32 entry = mlo > 0U ? xmap[mlo - 1U] : xmap[0];
        u32 rel_top = (entry >> 24) & 7U;
        u32 occ_mask = (entry >> 16) & 0xFFU;
        u32 entry_top = (u32)c->fp_top & 7U;
        if ((c->mon_fp_mode & (MON_FP_RES_X87 | MON_FP_RELOAD_X87)) == MON_FP_RES_X87)
            mon_x87_spill(c->fp_d);
        u32 tags = (u32)c->fp_tags & 0xFFU;
        u32 valid = (u32)c->fp_d_valid & 0xFFU;
        for (u32 r = 0U; r < 8U; r++) {
            if (!(tm->x87_used_mask & (1U << r)))
                continue;
            u32 p = (entry_top + r) & 7U;
            if (occ_mask & (1U << r)) {
                tags |= (1U << p);
                if (tm->x87_wr_mask & (1U << r)) {
                    u32 dr = tm->ymm_vreg[r];
                    u64 bits = 0ULL;
                    if (dr >= 24U && dr < 32U) {
                        bits = d_scratch[dr - 24U];
                    } else if (dr < 16U) {
                        if (!fp_loaded) {
                            mon_fp_save(fp);
                            fp_loaded = true;
                        }
                        bits = fp[dr][0];
                    }
                    c->fp_d[p] = bits;
                    valid |= (1U << p);
                }
            } else {
                tags &= ~(1U << p);
                valid &= ~(1U << p);
            }
        }
        c->fp_top = (u8)((entry_top + rel_top) & 7U);
        c->fp_tags = (u8)tags;
        c->fp_d_valid = (u64)valid;
        WSR(S3_3_C4_C4_1, c->t2_saved_fpsr);
        x87_synced = true;
    }
    if (tm->borrow_cnt) {
        if (!fp_loaded) {
            mon_fp_save(fp);
            fp_loaded = true;
        }
        bool touched_x87_hi = false;
        for (u32 j = 0; j < tm->borrow_cnt && j < T2_MAX_BORROW_XMM; j++) {
            u32 vr = tm->borrow_vreg[j];
            if (vr < 16U) {
                fp[vr][0] = c->t2_saved_xmm[j][0];
                fp[vr][1] = c->t2_saved_xmm[j][1];
                if (vr >= 8U)
                    touched_x87_hi = true;
            }
        }
        mon_fp_restore(fp);
        if (touched_x87_hi && (c->mon_fp_mode & MON_FP_RES_X87)) {
            if (!x87_synced) {
                if (!(c->mon_fp_mode & MON_FP_RELOAD_X87))
                    mon_x87_spill(c->fp_d);
                for (u32 j = 0; j < tm->borrow_cnt && j < T2_MAX_BORROW_XMM; j++) {
                    u32 vr = tm->borrow_vreg[j];
                    if (vr >= 8U && vr < 16U)
                        c->fp_d[vr - 8U] = c->t2_saved_xmm[j][0];
                }
            }
            c->mon_fp_mode |= MON_FP_RELOAD_X87;
        }
    }
    if (x87_synced && (c->mon_fp_mode & MON_FP_RES_X87)) {
        mon_x87_reload(c->fp_d);
        c->mon_fp_mode &= ~MON_FP_RELOAD_X87;
    }
    if (in_body && tm->stk_cnt && tm->stk_dirty_mask && tm->stk_base < 16U) {
        // Flush dirty promoted stack slots FIRST (while c->x[phys] still holds live slot values).
        u32 access = c->cpl == 3 ? 4U : 0U;
        bool compat_meta = (tm->flags & T2_META_FLAG_COMPAT32) != 0U;
        bool wide_stk = compat_meta || ((tm->flags & T2_META_FLAG_BORROW_GPR) != 0U);
        u32 max_slots = wide_stk ? T2_MAX_STK_SLOTS_32 : T2_MAX_STK_SLOTS;
        u64 base_va = c->x[tm->stk_base];
        for (u32 k = 0; k < tm->stk_cnt && k < max_slots; k++) {
            if (!(tm->stk_dirty_mask & (1U << k)))
                continue;
            u32 phys = tm->stk_phys[k];
            u32 sz = (tm->stk_sz_mask & (1U << k)) ? 8U : 4U;
            if (phys < 31U) {
                u64 val = c->x[phys];
                i64 disp = wide_stk ? (i64)tm->stk_disp.d16[k] : tm->stk_disp.d64[k];
                u64 ea = base_va + (u64)disp;
                if (compat_meta)
                    ea = (u32)ea;
                guest_write(ea, &val, sz, access);
            }
        }
    }
    if ((tm->flags & T2_META_FLAG_BORROW_GPR) && tm->stk_cnt) {
        // Restore ALL borrowed architectural GPRs (R8..R15) AFTER dirty stack flush (including read-only slots & preheader traps).
        for (u32 k = 0; k < tm->stk_cnt && k < T2_MAX_BORROW_GPR; k++) {
            u32 phys = tm->stk_phys[k];
            if (phys >= 8U && phys < 16U)
                c->x[phys] = c->t2_saved_gpr[k];
        }
    }
    return true;
}

// ---- Resident 32-bit x87 & Stops ----
// Resident 32-bit mode (legacy32 and WOW64 compat) borrows d8..d15 and w8/w9 at EL0 across blocks
// while keeping WOW64 q8..q15 backed up in me->wow64_xmm8_15 and c->x[8..9] untouched by SAVE_ALL.
static void mon_x87_leave_resident(void) {
    u32 mode = c->mon_fp_mode;
    if (mode & MON_FP_RES_X87) {
        if (!(mode & MON_FP_RELOAD_X87))
            mon_x87_spill(c->fp_d);
        c->mon_fp_mode = mode & ~(MON_FP_RES_X87 | MON_FP_RELOAD_X87);
    }
    if (me->wow64_xmm_saved) {
        mon_xmm8_15_restore(me->wow64_xmm8_15);
        me->wow64_xmm_saved = false;
    }
}

static inline bool mon_want_res_x87(void) {
    return c->compat && !c0->x87_res_disabled;
}

static void mon_x87_prepare_enter(void) {
    u32 avx = ((c->cr4 & (1ULL << 18)) && (c->xcr0 & 4ULL) && c->avx_active) ? MON_FP_AVX_YMM : 0u;
    if (mon_want_res_x87()) {
        if (!(c->mon_fp_mode & MON_FP_RES_X87)) {
            if (!is_legacy32() && !me->wow64_xmm_saved) {
                mon_xmm8_15_save(me->wow64_xmm8_15);
                me->wow64_xmm_saved = true;
            }
            c->mon_fp_mode = avx | MON_FP_RES_X87 | MON_FP_RELOAD_X87;
        } else {
            c->mon_fp_mode = avx | MON_FP_RES_X87 | (c->mon_fp_mode & MON_FP_RELOAD_X87);
        }
    } else {
        mon_x87_leave_resident();
        c->mon_fp_mode = avx;
    }
}

// A stop this instruction can come back from, in hybrid mode. The state is precise at every rip passed to stop: nothing guest-visible changes
// before an instruction's last access. Stops with no rip are about the engine's own limits, and stay final.
// Chimera Tier-2 uses BlockEntry.pad for the source ring slot; deferred
// flag and MMX records apply only to native Tier-1 blocks.
u64 mon_read_d28(void);
static inline u64 deopt_read_reg(u8 r, u64 saved_pf, u64 saved_af) {
    if (r == FDEOPT_REG_PF)
        return saved_pf;
    if (r == FDEOPT_REG_AF)
        return saved_af;
    return c->x[r & 15u];
}

static void rflags_sync_deferred(void) {
    if (me->deopt_synced && me->deopt_synced_elr == c->elr)
        return;
    BlockEntry *b = find_block(c->elr);
    if ((u64)b >= PRIV_VA + OFF_BLOCKS_T2 && (u64)b < PRIV_VA + OFF_META_T2)
        return;
    if (!b || !(b->pad & 0xFFu))
        return;
    u32 word = (u32)((c->elr - (PRIV_VA + OFF_CC)) >> 2) - b->arm_off;
    u32 cnt = b->pad & 0xFFu;
    FlagDeopt *d = (FlagDeopt *)PRIV(OFF_FLAG_DEOPT) + (b->pad >> 8);
    u64 saved_pf = c->x[R_PF], saved_af = c->x[R_AF];
    bool matched = false;
    for (u32 j = 0; j < cnt; j++) {
        if (word >= d[j].arm_lo && word < d[j].arm_hi) {
            matched = true;
            if (d[j].op == FDEOPT_MMX_SPILL) {
                c->fp_d_valid &= ~(1ULL << (d[j].dst & 7u));
                c->mm[d[j].dst & 7u] = mon_read_d28();
                c->fp_exp[d[j].dst & 7u] = 0xFFFFu;
                continue;
            }
            if (d[j].op == FDEOPT_CONST_EQ) {
                c->spsr = (c->spsr & ~(0xFULL << 28)) | (1ULL << 30) | SPSR_NZCV_C;
                c->x[R_PF] = 0;
                c->x[R_AF] = 0;
                continue;
            }
            if (d[j].op == FDEOPT_IMUL_NO_OVF) {
                c->spsr = (c->spsr & ~(SPSR_NZCV_C | (1ULL << 28))) | SPSR_NZCV_C;
                continue;
            }
            if (d[j].op == FDEOPT_IMUL) {
                u64 sv = deopt_read_reg(d[j].src, saved_pf, saved_af);
                bool ovf;
                if (d[j].sz == 8) {
                    __int128 prod = (__int128)(i64)sv * (__int128)(i64)d[j].imm;
                    ovf = (prod != (__int128)(i64)prod);
                } else {
                    i64 prod = (i64)(i32)sv * (i64)d[j].imm;
                    ovf = (prod != (i64)(i32)prod);
                }
                c->spsr = (c->spsr & ~(SPSR_NZCV_C | (1ULL << 28))) | (ovf ? (1ULL << 28) : SPSR_NZCV_C);
                continue;
            }
            if (d[j].op == FDEOPT_ROL || d[j].op == FDEOPT_ROR) {
                bool w64 = (d[j].sz == 8);
                u64 mask = w64 ? ~0ULL : 0xFFFFFFFFULL;
                int sbit = w64 ? 63 : 31;
                u64 nd = deopt_read_reg(d[j].dst, saved_pf, saved_af) & mask;
                int n = (int)((u32)d[j].imm & (u32)sbit);
                if (n == 0)
                    continue;
                u64 cf = (d[j].op == FDEOPT_ROL) ? (nd & 1ULL) : ((nd >> sbit) & 1ULL);
                u64 spsr_clr = SPSR_NZCV_C, spsr_set = !cf ? SPSR_NZCV_C : 0ULL;
                if (n == 1) {
                    u64 of = (d[j].op == FDEOPT_ROL) ? (((nd >> sbit) ^ cf) & 1ULL)
                                                     : (((nd >> sbit) ^ (nd >> (sbit - 1))) & 1ULL);
                    spsr_clr |= (1ULL << 28);
                    spsr_set |= (of << 28);
                }
                c->spsr = (c->spsr & ~spsr_clr) | spsr_set;
                continue;
            }
            bool w64 = (d[j].sz == 8);
            u64 mask = w64 ? ~0ULL : 0xFFFFFFFFULL;
            int sbit = w64 ? 63 : 31;
            u64 nd = ((d[j].flags & FDEOPT_F_MEMVAL) ? saved_pf : deopt_read_reg(d[j].dst, saved_pf, saved_af)) & mask;
            u64 s = (d[j].flags & FDEOPT_F_IMM) ? ((u64)(i64)d[j].imm & mask) : (deopt_read_reg(d[j].src, saved_pf, saved_af) & mask);
            if (d[j].op == FDEOPT_LOGIC && (d[j].flags & FDEOPT_F_CMP))
                nd = (nd & s) & mask;
            u64 cf = 0, of = 0, af = 0;
            if (d[j].op == FDEOPT_ADD) {
                u64 od = (nd - s) & mask;
                cf = (nd < od) ? 1ULL : 0ULL;
                of = ((~(od ^ s) & (od ^ nd)) >> sbit) & 1ULL;
                af = ((od ^ s ^ nd) >> 4) & 1ULL;
            } else if (d[j].op == FDEOPT_SUB) {
                u64 od = (d[j].flags & FDEOPT_F_CMP) ? nd : ((nd + s) & mask);
                if (d[j].flags & FDEOPT_F_CMP)
                    nd = (od - s) & mask;
                cf = (od < s) ? 1ULL : 0ULL;
                of = (((od ^ s) & (od ^ nd)) >> sbit) & 1ULL;
                af = ((od ^ s ^ nd) >> 4) & 1ULL;
            } else if (d[j].op == FDEOPT_INC) {
                u64 od = (nd - 1ULL) & mask;
                cf = (d[j].flags & FDEOPT_F_CF0) ? 0ULL : (!(c->spsr & SPSR_NZCV_C) ? 1ULL : 0ULL);
                of = ((~(od ^ 1ULL) & (od ^ nd)) >> sbit) & 1ULL;
                af = ((od ^ 1ULL ^ nd) >> 4) & 1ULL;
            } else if (d[j].op == FDEOPT_DEC) {
                u64 od = (nd + 1ULL) & mask;
                cf = (d[j].flags & FDEOPT_F_CF0) ? 0ULL : (!(c->spsr & SPSR_NZCV_C) ? 1ULL : 0ULL);
                of = (((od ^ 1ULL) & (od ^ nd)) >> sbit) & 1ULL;
                af = ((od ^ 1ULL ^ nd) >> 4) & 1ULL;
            } else if (d[j].op == FDEOPT_SHL || d[j].op == FDEOPT_SHR || d[j].op == FDEOPT_SAR ||
                       d[j].op == FDEOPT_SHL_CL || d[j].op == FDEOPT_SHR_CL || d[j].op == FDEOPT_SAR_CL) {
                int bits = w64 ? 64 : 32;
                bool is_cl = (d[j].op >= FDEOPT_SHL_CL && d[j].op <= FDEOPT_SAR_CL);
                int n = is_cl ? (int)(deopt_read_reg(d[j].src, saved_pf, saved_af) & (u64)(bits - 1))
                              : (int)((u32)d[j].imm & (u32)(bits - 1));
                if (n == 0)
                    continue;
                u64 ov = ((d[j].flags & FDEOPT_F_OLD_PF) ? saved_pf : deopt_read_reg(d[j].src, saved_pf, saved_af)) & mask;
                if (d[j].op == FDEOPT_SHL || d[j].op == FDEOPT_SHL_CL) {
                    nd = (ov << n) & mask;
                    cf = (ov >> (bits - n)) & 1ULL;
                    of = (is_cl || n == 1) ? (((nd >> sbit) ^ cf) & 1ULL) : 0ULL;
                } else if (d[j].op == FDEOPT_SHR || d[j].op == FDEOPT_SHR_CL) {
                    nd = ov >> n;
                    cf = (ov >> (n - 1)) & 1ULL;
                    of = (is_cl || n == 1) ? ((ov >> sbit) & 1ULL) : 0ULL;
                } else {
                    nd = (w64 ? (u64)((i64)ov >> n) : (u64)(u32)((i32)(u32)ov >> n)) & mask;
                    cf = (ov >> (n - 1)) & 1ULL;
                    of = 0ULL;
                }
            }
            u64 zf = (nd == 0) ? 1ULL : 0ULL;
            u64 sf = (nd >> sbit) & 1ULL;
            c->spsr = (c->spsr & ~(0xFULL << 28)) |
                      (sf << 31) | (zf << 30) | (!cf ? SPSR_NZCV_C : 0ULL) | (of << 28);
            c->x[R_PF] = nd & 0xFFULL;
            c->x[R_AF] = (nd & 0xFFULL) ^ (af ? 0x10ULL : 0ULL);
        }
    }
    if (matched) {
        me->deopt_synced = true;
        me->deopt_synced_elr = c->elr;
    }
}

static void x87_flush_fast_cache(void);
static void x87_fast_sync(void);
static void irq_deliver_now(u64 rip, u32 apic_vector);
static void fex_unspill_state(void);
static void hv_stimer_stage_handoff(void);
static void hv_stimer_adopt_from_host(void);
static void hv_drain_host_sync(void);
static void hv_stimer_check(void);
static void hv_stimer_drain_pending(void);
static void hv_stimer_snapshot_handoff(void);
static void hv_stimer_clear_handoff(void);
static void hv_stimer_commit_staged_after_boundary(void);
_Noreturn static void stop(u64 reason, u64 rip, u64 a, u64 b, u64 d) {
    rflags_sync_deferred();
    t2_sync_on_trap();
    fex_unspill_state();
    if (reason == STOP_MONITOR_FAULT)
        c->req_a[5] = engine_capture_code_fault(d, PRIV_VA + OFF_CC, PRIV_VA + OFF_CC2, CC_SIZE);
    mon_unlock_all();
    bool resumable = c->hybrid && (rip || c->fallback_irq) && (reason == STOP_UNTRANSLATED || reason == STOP_UNSUPPORTED || reason == STOP_FALLBACK);
    // A vector already taken from QEMU's APIC goes first. The instruction restarts on return from the handler, and the host never sits on
    // an interrupt it cannot see through a long stay on TCG.
    if (resumable && c->irq_pending && (c->rflags_sys & RF_IF) && rip != c->irq_shadow_rip) {
        irq_deliver_now(rip, 0);
        mon_restart();
    }
    c->req_a[0] = reason;
    c->req_a[1] = rip;
    c->req_a[2] = a;
    c->req_a[3] = b;
    c->req_a[4] = d;
    if (resumable) {
        // Leaving the engine for TCG already satisfies any pending boundary request.
        c->stop_requested = 0;
        me->hw_irq_delivering = 0;
        c->hlt_boundary_next_rip = 0;
        hv_stimer_stage_handoff();
        c->req_r[0] = rip;
        mon_x87_leave_resident();
        x87_flush_fast_cache();
        hostcall(HC_FALLBACK);
        c->fallback_irq = 0;
        c->fp_d_valid = 0;
        mon_resync = true;
        mon_restart();
    }
    mon_x87_leave_resident();
    x87_flush_fast_cache();
    for (;;)
        hostcall(HC_STOP);
}

void mon_bug(void) {
    stop(STOP_MONITOR_FAULT, 0, RSR(esr_el1), RSR(far_el1), RSR(elr_el1));
}

// ---- RFLAGS ----
static inline u32 parity_even(u64 v) { return !(__builtin_popcountll(v & 0xff) & 1); }

static u64 rflags_get(void) {
    rflags_sync_deferred();
    u64 nz = c->spsr, r = c->rflags_sys;
    if (!(nz & SPSR_NZCV_C))
        r |= RF_CF;
    if (nz & (1ULL << 30))
        r |= RF_ZF;
    if (nz & (1ULL << 31))
        r |= RF_SF;
    if (nz & (1ULL << 28))
        r |= RF_OF;
    if (parity_even(c->x[R_PF]))
        r |= RF_PF;
    if ((c->x[R_AF] ^ c->x[R_PF]) & 0x10)
        r |= RF_AF;
    if (c->df < 0)
        r |= RF_DF;
    return r;
}

static void rflags_set(u64 r) {
    u64 s = c->spsr & ~(0xFULL << 28);
    if (!(r & RF_CF))
        s |= SPSR_NZCV_C;
    if (r & RF_ZF)
        s |= 1ULL << 30;
    if (r & RF_SF)
        s |= 1ULL << 31;
    if (r & RF_OF)
        s |= 1ULL << 28;
    c->spsr = s;
    c->x[R_PF] = (r & RF_PF) ? 0 : 1;
    c->x[R_AF] = c->x[R_PF] ^ (r & RF_AF);
    c->df = (r & RF_DF) ? -1 : 1;
    c->rflags_sys = (r & ~(RF_ARITH | RF_DF)) | RFLAGS_FIXED;
}

// ---- Views ----
static u64 fex_view_gen[MAX_VIEWS] __attribute__((aligned(64)));
static u64 fex_gen_seq __attribute__((aligned(64)));

#define pic_epochs ((PicEpochTable *)(PRIV_VA + OFF_PIC_TABLE))

static inline u64 pic_alloc_epoch_el1(void) {
    u64 ep = __atomic_add_fetch(&pic_epochs->seq, 1ULL, __ATOMIC_SEQ_CST);
    if (ep < 2ULL) {
        ep = __atomic_add_fetch(&pic_epochs->seq, 2ULL, __ATOMIC_SEQ_CST);
    }
    return ep;
}

static inline void pic_bump_view_epoch_el1(u32 vi) {
    if (vi >= MAX_VIEWS)
        return;
    u64 ep = pic_alloc_epoch_el1();
    __atomic_store_n(&pic_epochs->view_epoch[vi], ep, __ATOMIC_SEQ_CST);
    u32 vc = c0->vcpu_count ? c0->vcpu_count : 1U;
    if (vc > MAX_VCPUS)
        vc = MAX_VCPUS;
    for (u32 i = 0; i < vc; i++) {
        EngineCtx *vc_ctx = (EngineCtx *)(PRIV_VA + OFF_CTX + (u64)i * CTX_SLOT);
        if (__atomic_load_n(&vc_ctx->view, __ATOMIC_SEQ_CST) == vi)
            __atomic_store_n(&vc_ctx->pic_epoch, ep, __ATOMIC_RELEASE);
    }
}

static inline void pic_sync_vcpu_epoch(u32 vi) {
    if (vi >= MAX_VIEWS)
        return;
    if (!smp) {
        u64 ep = pic_epochs->view_epoch[vi];
        if (__builtin_expect(ep < 2ULL, 0)) {
            ep = pic_alloc_epoch_el1();
            pic_epochs->view_epoch[vi] = ep;
        }
        c->pic_epoch = ep;
        return;
    }
    for (;;) {
        u64 ep = __atomic_load_n(&pic_epochs->view_epoch[vi], __ATOMIC_SEQ_CST);
        if (ep < 2ULL) {
            ep = pic_alloc_epoch_el1();
            __atomic_store_n(&pic_epochs->view_epoch[vi], ep, __ATOMIC_SEQ_CST);
        }
        __atomic_store_n(&c->pic_epoch, ep, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&pic_epochs->view_epoch[vi], __ATOMIC_SEQ_CST) == ep)
            break;
    }
}

static void view_rs_prepare(u32 idx) {
    me->rs_saved[idx] = view_rs_top(idx);
    u64 *sent = (u64 *)view_rs_top(idx);
    sent[0] = ~0ULL; // never equals a canonical return address, so popping the sentinel misses
    sent[1] = 0;
}


// Each cache belongs to one view. Switches drop the local tags. Invalidated
// ancestors clear all matching vCPUs before the synchronous HC_VIEW_FORGET.
static inline void clear_shared_slots(EngineCtx *ctx) {
    __atomic_store_n(&ctx->shared_slot_active, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->shared_pt_epoch, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->kern_pml4_active, 0, __ATOMIC_RELEASE);
}

static void view_shared_slots_clear(u32 view) {
    for (u32 i = 0; i < c0->vcpu_count; i++) {
        EngineCtx *ctx = (EngineCtx *)PRIV(OFF_CTX + (u64)i * CTX_SLOT);
        if (__atomic_load_n(&ctx->view, __ATOMIC_ACQUIRE) == view)
            clear_shared_slots(ctx);
    }
}

static void view_build(u32 idx, u64 key, u32 cpl) {
    View *v = &views[idx];
    __atomic_store_n(&fex_view_gen[idx], __atomic_add_fetch(&fex_gen_seq, 1, __ATOMIC_ACQ_REL), __ATOMIC_RELEASE);
    pic_bump_view_epoch_el1(idx);
    __atomic_add_fetch(&v->rs_gen, 1u, __ATOMIC_RELEASE);
    v->cr3 = key;
    v->cpl = cpl;
    v->ring_peer = 0;
    v->sees_shared = 0;
    bool leg32 = (cpl & 8u) != 0;
    u64 r0_gt = leg32 ? (key & ~0xfffULL) : (key & X_ADDR);
    u64 r1_gt = leg32 ? ~0ULL : (key & X_ADDR);
    u32 r0 = pool_alloc(idx, 3, r0_gt, 0);
    u32 r1 = pool_alloc(idx, 3, r1_gt, 0xFFFF000000000000ULL); // upper half of the same guest table (unused in legacy32)
    v->root0 = (u64)pool_page(r0);
    v->root1 = (u64)pool_page(r1);
    ((u64 *)v->root0)[(PRIV_VA >> 39) & 0x1ff] = hole_entry_priv;
    ((u64 *)v->root0)[(RAM_ALIAS_VA >> 39) & 0x1ff] = hole_entry_ram;
    v->ttbr0 = VA_TO_IPA(v->root0) | (u64)view_asid(idx) << 48;
    v->ttbr1 = leg32 ? VA_TO_IPA((u64)leg32_zero_root1) : VA_TO_IPA(v->root1);
    v->hash_va = PRIV_VA + OFF_HASH + (u64)idx * HASH_BYTES;
    view_rs_prepare(idx);
    // The monitor is about to fetch through this root. Unlike a guest access, a walk that sees the private slot before these stores reach memory can't refault
    // and retry: it is a fatal instruction abort at EL1.
    __asm__ volatile("dsb ishst");
    v->valid = 1;
}


static void zap_table(u32 idx);
static void reset_all_return_stacks(void);
static inline u32 view_asid(u32 v);

// Takes the least recently used view for reuse, or returns MAX_VIEWS if none may go. A view that keeps a shared kernel domain's marks stays.
static inline bool view_pinned(u32 idx) {
    return view_pin_cnt[idx] != 0;
}

static void view_drop(u32 best);
static bool keepers_release_stale(void);

static u32 view_evict(void) {
    u32 best = MAX_VIEWS;
    for (u32 i = 0; i < view_count; i++)
        if (views[i].valid && !views[i].keeper && i != c->view && !view_pinned(i) && (best == MAX_VIEWS || views[i].last_used < views[best].last_used))
            best = i;
    if (best == MAX_VIEWS)
        return best;
    view_drop(best);
    return best;
}

static void view_drop(u32 best) {
    View *v = &views[best];
    c->stat_view_evictions++;
    view_shared_slots_clear(best);
    // Code marks need no invalidation one by one: the host drops all the view's own blocks together.
    evicting = true;
    zap_table(pool_index((void *)v->root0));
    zap_table(pool_index((void *)v->root1));
    evicting = false;
    __asm__ volatile("dsb ishst\n tlbi aside1is, %0\n dsb ish\n isb" : : "r"((u64)view_asid(best) << 48));
    c->req_a[0] = best;
    hostcall(HC_VIEW_DROP);
    __atomic_store_n(&fex_view_gen[best], __atomic_add_fetch(&fex_gen_seq, 1, __ATOMIC_ACQ_REL), __ATOMIC_RELEASE);
    pic_bump_view_epoch_el1(best);
    __atomic_store_n(&v->ring_peer, 0, __ATOMIC_RELEASE);
    for (u32 i = 0; i < view_count; i++)
        if (__atomic_load_n(&views[i].ring_peer, __ATOMIC_RELAXED) == best + 1u)
            __atomic_store_n(&views[i].ring_peer, 0, __ATOMIC_RELEASE);
    v->valid = 0;
    reset_all_return_stacks();
}

// zap_why, for the tally: what the next zaps are for
static void zap_entry(u64 *e, const ShadowDesc *d);

// Every path that allocates shadow tables comes through here first, while it holds no pointer into them. Old views go first; if the running
// view and the keepers fill the pool alone, their shadows are dropped and refill on demand, and their translations go with their marks.
static void shadow_drop_all(void) {
    for (u32 i = 0; i < view_count; i++) {
        if (!views[i].valid)
            continue;
        ShadowDesc *d0 = &desc[pool_index((void *)views[i].root0)], *d1 = &desc[pool_index((void *)views[i].root1)];
        for (int n = 0; n < 256; n++) {
            u64 *r0 = (u64 *)views[i].root0 + n, *r1 = (u64 *)views[i].root1 + 256 + n;
            if (*r0)
                zap_entry(r0, d0);
            if (*r1)
                zap_entry(r1, d1);
        }
    }
    tlbi_all();
    for (u32 i = 0; i < view_count; i++)
        if (views[i].valid)
            pic_bump_view_epoch_el1(i);
    reset_all_return_stacks();
}

// The reverse map has a node for every writable 4 KiB mapping, and fewer nodes than the pool has room for entries: many views of large processes
// fill it while the pool still has pages. Below the low mark the oldest views go, up to the high one, so that this isn't done again at each fault.
// A fill that finds no node under the read lock comes back with the lock held, and so through here.
static void rmap_reclaim(void) {
    LOCK_REQUIRED();
    u32 limit = rmap_node_limit();
    u32 low = limit / 8 < RMAP_LOW ? limit / 8 : RMAP_LOW, high = limit / 4 < RMAP_HIGH ? limit / 4 : RMAP_HIGH;
    low = low ? low : 1u;
    high = high > low ? high : low;
    if (rmap_nodes_free() >= low)
        return;
    rmap_drain_all_slabs();
    if (rmap_nodes_free() >= low)
        return;
    c->stat_rmap_reclaim++;
    zap_why = KILL_RECLAIM;
    while (rmap_nodes_free() < high) {
        u32 evicted = view_evict();
        if (evicted == MAX_VIEWS && keepers_release_stale())
            evicted = view_evict();
        if (evicted == MAX_VIEWS)
            break;
    }
    if (rmap_nodes_free() < low)
        shadow_drop_all();
    if (rmap_nodes_free() < low)
        stop(STOP_SHADOW_FULL, 0, 3, rmap_nodes_free(), 0);
}

static void pool_reclaim(void) {
    LOCK_REQUIRED();
    rmap_reclaim();
    u32 limit = c->pool_limit ? c->pool_limit : POOL_PAGES;
    if (pool_free_count + (limit > pool_next ? limit - pool_next : 0) < POOL_MARGIN)
        pool_drain_all_slabs();
    while (pool_free_count + (limit > pool_next ? limit - pool_next : 0) < POOL_MARGIN) {
        c->stat_pool_reclaim++;
        zap_why = KILL_RECLAIM;
        if (view_evict() != MAX_VIEWS)
            continue;
        shadow_drop_all();
        if (pool_free_count + (limit > pool_next ? limit - pool_next : 0) < POOL_MARGIN)
            stop(STOP_SHADOW_FULL, 0, 2, pool_free_count, 0);
    }
}

static View *view_find_locked(u64 cr3_key, u32 cpl) {
    static u16 hints[1024]; // the last view found under this hash, so that a guest crossing tables at every syscall doesn't scan them all under the lock
    u16 *hint = &hints[(cr3_key >> 12 ^ cr3_key >> 22 ^ ((cr3_key >> 5) & 0x7f) ^ cpl * 37) & 1023];
    View *hinted = &views[*hint];
    if (hinted->cr3 == cr3_key && hinted->cpl == cpl && hinted->valid)
        return hinted;
    for (u32 i = 0; i < view_count; i++)
        if (views[i].cr3 == cr3_key && views[i].cpl == cpl && views[i].valid) {
            *hint = (u16)i;
            return &views[i];
        }
    pool_reclaim();
    u32 idx = MAX_VIEWS;
    for (u32 i = 0; i < view_count; i++)
        if (!views[i].valid)
            idx = i;
    if (idx == MAX_VIEWS) {
        if (view_count < MAX_VIEWS) {
            idx = view_count++;
        } else {
            idx = view_evict();
            if (idx == MAX_VIEWS && keepers_release_stale())
                idx = view_evict();
            if (idx == MAX_VIEWS)
                stop(STOP_UNSUPPORTED, 0, 2, 0, 0); // every view is a keeper or running
        }
    }
    view_build(idx, cr3_key, cpl);
    return &views[idx];
}

// A pinned view can't go away, so a CPL change in the same address space touches nothing shared: syscalls and iret stay off the lock.
static View *view_find(u64 cr3_key, u32 cpl) {
    u32 *pin = &me->pin[(cpl & 3) == 3]; // cpl here has 4 added in compatibility mode
    if (*pin) {
        View *p = &views[*pin - 1];
        if (p->cr3 == cr3_key && p->cpl == cpl)
            return p;
    }
    bool kernel = (cpl & 3) != 3;
    if (kernel && me->pin[2]) {
        u32 before = me->pin[2];
        View *p = &views[before - 1];
        if (p->cr3 == cr3_key && p->cpl == cpl) {
            me->pin[2] = *pin;
            *pin = before;
            return p;
        }
    }
    mon_lock();
    me->lock_site = 1;
    u32 *leaving = kernel ? &me->pin[2] : pin; // out of this CPL's old address space. The other CPL's pin moves when that CPL next comes through
    if (*leaving) {
        static u64 unpin_stamp;
        views[*leaving - 1].last_used = ++unpin_stamp;
        view_pin_cnt[*leaving - 1]--;
    }
    if (kernel)
        me->pin[2] = *pin;
    View *v = view_find_locked(cr3_key, cpl);
    *pin = (u32)(v - views) + 1;
    view_pin_cnt[v - views]++;
    mon_unlock();
    return v;
}

// The view that keeps code marks for a shared kernel domain: whichever view first translated from it. It is not evicted, so a write to a
// kernel PTE always meets a mark, however many views have come and gone. Shortcut: a fixed table, more slots than kernels use.
#define MAX_DOMAIN_KEEPERS 128u
static struct {
    u64 target;
    u32 view;
} domain_keepers[MAX_DOMAIN_KEEPERS];
static u32 domain_keeper_count;
static View *domain_keeper(u64 pml4e_target, View *requester) {
    for (u32 i = 0; i < domain_keeper_count; i++)
        if (domain_keepers[i].target == pml4e_target)
            return &views[domain_keepers[i].view];
    if (domain_keeper_count == MAX_DOMAIN_KEEPERS)
        stop(STOP_UNSUPPORTED, 0, 16, pml4e_target, 0);
    domain_keepers[domain_keeper_count].target = pml4e_target;
    domain_keepers[domain_keeper_count].view = (u32)(requester - views);
    domain_keeper_count++;
    requester->keeper = 1;
    return requester;
}

static inline u32 view_mode(void) {
    u32 m = c->cpl | (c->compat ? 4u : 0u) | (is_legacy32() ? 8u : 0u) | (is_pae32() ? 16u : 0u);
    if ((c->cr4 & (1ULL << 18)) && (c->xcr0 & 4ULL))
        m |= 32u;
    if (c->cr0 & 0xCULL)
        m |= 64u;
    // Supervisor mappings installed by a WP=0 vCPU must never be reused
    // as writable by a WP=1 peer sharing CR3. This bit is EL1-local.
    if (c->cpl == 0 && !(c->cr0 & (1ULL << 16)))
        m |= 128u;
    return m;
}

static inline bool mon_ymm_hi_nonzero(void) {
    for (int i = 0; i < 16; i++)
        if (c->ymm_hi[i][0] | c->ymm_hi[i][1])
            return true;
    return false;
}

static inline void mon_sync_fp_mode(void) {
    mon_x87_prepare_enter();
}
// The table alone: shadows are always in step, so a PCID separates nothing here, and XNU gives one address space a PCID per CPU, which would be a view per CPU.
// In 32-bit PAE, CR3 is 32-byte aligned and multiple XP processes can share one 4 KiB page for their 32-byte PDPTs.
static inline u64 cr3_key(u64 cr3) {
    return is_pae32() ? (cr3 & 0xffffffe0ULL) : (is_legacy32() ? (cr3 & 0xfffff000ULL) : (cr3 & X_ADDR));
}

static View *view_current(void) { return &views[c->view]; }

static inline void fex_l1_sync_view(u32 view_idx, u32 cpl) {
    if ((cpl & 3) != 3)
        return;
    u64 vg = __atomic_load_n(&fex_view_gen[view_idx], __ATOMIC_ACQUIRE);
    if (vg != me->fex_l1_gen) {
        u64 *l1 = (u64 *)(PRIV_VA + OFF_FEX_L1 + (u64)cpu_index() * FEX_L1_BYTES);
        for (u32 i = 0; i < FEX_L1_ENTRIES; i++)
            l1[i * 2 + 1] = 0;
        me->fex_l1_gen = vg;
    }
}

static u32 asid_find(void) {
    for (u32 n = 0; n < 255; n++) {
        u32 a = (asid_next + n - 1) % 255 + 1;
        if (!(asid_map[a >> 6] >> (a & 63) & 1))
            return a;
    }
    return 0;
}
static void asid_rollover(void) {
    for (u32 i = 0; i < 4; i++)
        asid_map[i] = 0;
    u32 n = smp ? c0->vcpu_count : 1;
    for (u32 i = 0; i < n; i++) {
        u64 a = __atomic_exchange_n(&asid_active[i], 0, __ATOMIC_RELAXED);
        if (!a) // it has not switched since the last rollover: still running what it ran then
            a = asid_reserved[i];
        if (a)
            asid_map[(a & ASID8_MASK) >> 6] |= 1ULL << (a & 63);
        asid_reserved[i] = a;
    }
    tlbi_all();
}
static u64 asid_new(View *v) {
    LOCK_REQUIRED();
    u64 asid = v->asid_id, gen = asid_gen;
    if (asid) {
        u64 fresh = gen | (asid & ASID8_MASK);
        bool reserved = false;
        u32 n = smp ? c0->vcpu_count : 1;
        for (u32 i = 0; i < n; i++)
            if (asid_reserved[i] == asid) { // a vCPU was running it at the rollover: it stays this view's
                asid_reserved[i] = fresh;
                reserved = true;
            }
        if (reserved)
            return fresh;
        u32 a = (u32)(asid & ASID8_MASK);
        if (!(asid_map[a >> 6] >> (a & 63) & 1)) { // nobody took it this generation, and the rollover flushed it
            asid_map[a >> 6] |= 1ULL << (a & 63);
            return fresh;
        }
    }
    u32 a = asid_find();
    if (!a) {
        gen += ASID_GEN_ONE;
        __atomic_store_n(&asid_gen, gen, __ATOMIC_RELAXED);
        asid_rollover();
        a = asid_find();
        if (!a) // more vCPUs than ASIDs
            stop(STOP_UNSUPPORTED, 0, 18, 0, 0);
    }
    asid_map[a >> 6] |= 1ULL << (a & 63);
    asid_next = a + 1;
    return gen | a;
}
// v's ASID for this vCPU's TTBR0, current in this generation. Without mon_lock when v already has one.
static u32 asid_switch(View *v) {
    if (!asid8)
        return (u32)(v - views) + 1;
    u32 cpu = cpu_index();
    u64 a = __atomic_load_n(&v->asid_id, __ATOMIC_ACQUIRE);
    u64 old = __atomic_load_n(&asid_active[cpu], __ATOMIC_RELAXED);
    // The exchange in asid_rollover and this compare-exchange are on the same word: either the rollover sees a and keeps it,
    // or this fails and takes the lock.
    if (old && a && !((a ^ __atomic_load_n(&asid_gen, __ATOMIC_RELAXED)) >> 8) &&
        __atomic_compare_exchange_n(&asid_active[cpu], &old, a, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
        return (u32)(a & ASID8_MASK);
    mon_lock();
    a = v->asid_id;
    if (!a || ((a ^ asid_gen) >> 8)) {
        a = asid_new(v);
        __atomic_store_n(&v->asid_id, a, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&asid_active[cpu], a, __ATOMIC_RELAXED);
    mon_unlock();
    return (u32)(a & ASID8_MASK);
}
static inline u64 view_ttbr0(View *v, u32 asid) { return (v->ttbr0 & ~(0xFFFFULL << 48)) | (u64)asid << 48; }

static void view_activate_core(View *v) {
    View *old = view_current();
    if (old == v)
        return;
    u32 asid = asid_switch(v); // first: it may take mon_lock
    if (((u64 *)v->root0)[(PRIV_VA >> 39) & 0x1ff] != hole_entry_priv) // caught here, a stomped root is a stop with a name and not an abort at EL1
        stop(STOP_UNSUPPORTED, 0, 17, v - views, ((u64 *)v->root0)[(PRIV_VA >> 39) & 0x1ff]);
    bool in_fex = (c->x[R_FS] == (u64)c + 32768ULL);
    u64 *fex_saved = (u64 *)((u8 *)c + 36864);
    me->rs_saved[old - views] = in_fex ? fex_saved[1] : c->x[R_RS];
    if (!me->rs_saved[v - views]) // built by another vCPU
        view_rs_prepare((u32)(v - views));
    c->rs_top = view_rs_top((u32)(v - views));
    if (in_fex) {
        fex_saved[1] = me->rs_saved[v - views];
        fex_saved[0] = v->hash_va;
        c->x[25] = c->rs_top;
        *(u64 *)c->rs_top = ~0ULL;
    } else {
        c->x[R_RS] = me->rs_saved[v - views];
        c->x[R_HASH] = v->hash_va;
    }
    u32 vi = (u32)(v - views);
    clear_shared_slots(c);
    __atomic_store_n(&c->view, vi, __ATOMIC_SEQ_CST);
    pic_sync_vcpu_epoch(vi);
    WSR(ttbr0_el1, view_ttbr0(v, asid));
    if (old->ttbr1 != v->ttbr1)
        WSR(ttbr1_el1, v->ttbr1);
    __asm__ volatile("isb");
}

// Fast ring switch between already-pinned same-CR3 kernel/user views (skipping FEX checks on legacy32 & redundant TTBR1 writes).
static inline void view_activate_ring_fast(u32 old_idx, const View *old, u32 vi, View *v, u32 mode) {
    if (!(mode & 8u) && __builtin_expect(c->x[R_FS] == (u64)c + 32768ULL, 0)) {
        view_activate_core(v);
        fex_l1_sync_view(vi, mode);
        return;
    }
    u32 asid = asid_switch(v);
    if (__builtin_expect(((u64 *)v->root0)[(PRIV_VA >> 39) & 0x1ff] != hole_entry_priv, 0))
        stop(STOP_UNSUPPORTED, 0, 17, vi, ((u64 *)v->root0)[(PRIV_VA >> 39) & 0x1ff]);
    me->rs_saved[old_idx] = c->x[R_RS];
    u64 next_rs = me->rs_saved[vi];
    if (__builtin_expect(!next_rs, 0)) {
        view_rs_prepare(vi);
        next_rs = me->rs_saved[vi];
    }
    c->rs_top = view_rs_top(vi);
    c->x[R_RS] = next_rs;
    c->x[R_HASH] = v->hash_va;
    clear_shared_slots(c);
    __atomic_store_n(&c->view, vi, __ATOMIC_SEQ_CST);
    pic_sync_vcpu_epoch(vi);
    WSR(ttbr0_el1, view_ttbr0(v, asid));
    if (__builtin_expect(old->ttbr1 != v->ttbr1, 0))
        WSR(ttbr1_el1, v->ttbr1);
    __asm__ volatile("isb");
    if (!(mode & 8u))
        fex_l1_sync_view(vi, mode);
}

// A cached CPL change leaves both views pinned and needs no shared lock.
// Replacing/rotating a pin is different: another CPU can retire the old root
// after view_find drops its pin, while this CPU still fetches monitor code
// through it. Keep selection, pin publication and the hardware TTBR switch in
// one retirement-critical section. The recursive inner lock remains balanced.
static void view_switch(u64 key, u32 mode) {
    u32 *pin = &me->pin[(mode & 3) == 3];
    if (*pin) {
        View *v = &views[*pin - 1];
        if (v->cr3 == key && v->cpl == mode) {
            view_activate_core(v);
            fex_l1_sync_view((u32)(v - views), mode);
            return;
        }
    }
    // Both me->pin[0] and me->pin[2] remain pinned in view_pin_cnt[], so rotating between
    // two kernel CR3s (e.g. KVA/KeStackAttachProcess ping-pong) is lock-free and retirement-safe.
    if ((mode & 3) != 3 && me->pin[2]) {
        u32 before = me->pin[2];
        View *v = &views[before - 1];
        if (v->cr3 == key && v->cpl == mode) {
            me->pin[2] = *pin;
            *pin = before;
            view_activate_core(v);
            fex_l1_sync_view((u32)(v - views), mode);
            return;
        }
    }
    mon_lock();
    View *v = view_find(key, mode);
    u32 vi = (u32)(v - views);
    view_activate_core(v);
    // Do not publish retirement eligibility before the MMU uses the new root.
    __asm__ volatile("isb" : : : "memory");
    mon_unlock();
    fex_l1_sync_view(vi, mode);
}

static void reset_my_return_stacks(void) {
    me->ring_tx_epoch++;
    for (u32 i = 0; i < view_count; i++)
        if (me->rs_saved[i]) {
            me->rs_saved[i] = view_rs_top(i);
            *(u64 *)view_rs_top(i) = ~0ULL;
        }
    if (c->rs_top) {
        if (c->x[R_FS] == (u64)c + 32768ULL) {
            *(u64 *)((u8 *)c + 36864 + 8) = c->rs_top;
            c->x[25] = c->rs_top;
        } else {
            c->x[R_RS] = c->rs_top;
        }
        *(u64 *)c->rs_top = ~0ULL;
    }
}
static void reset_all_return_stacks(void) {
    reset_my_return_stacks();
    if (smp)
        me->rs_epoch = __atomic_add_fetch(&rs_epoch_shared, 1, __ATOMIC_RELAXED);
}

// ---- Shadow fill ----
static inline bool chunk_2m_clean_ram(u64 base_gpa) {
    if ((base_gpa & 0x1fffffULL) != 0 || base_gpa + (2ULL << 20) > c->ram_size)
        return false;
    const u64 *p = (const u64 *)&page_info[base_gpa >> 12];
    const u64 mask = 0x0F0F0F0F0F0F0F0FULL;
    const u64 want = 0x0404040404040404ULL; // PI_RAM only (no PI_CODE, PI_PT, PI_DIRECT)
    for (u32 k = 0; k < 64; k++) {
        if ((p[k] & mask) != want)
            return false;
    }
    return true;
}

static inline bool chunk_64k_clean_ram(u64 base_gpa) {
    if ((base_gpa & 0xffffULL) != 0 || base_gpa + 65536ULL > c->ram_size)
        return false;
    const u64 *p = (const u64 *)&page_info[base_gpa >> 12];
    const u64 mask = 0x0F0F0F0F0F0F0F0FULL;
    const u64 want = 0x0404040404040404ULL;
    return (p[0] & mask) == want && (p[1] & mask) == want;
}

static u64 *shadow_slot(View *v, u64 va, const Walk *w, int leaf_level_target, u64 **parent_out) {
    if (w->walk_mode != 0)
        va = (u32)va;
    bool high = va >> 47;
    u64 table_va = high ? v->root1 : v->root0;
    u32 vi = (u32)(v - views);
    (void)parent_out;
    for (int level = 3; level > leaf_level_target; level--) {
        u64 *t = (u64 *)table_va;
        u64 *e = &t[(va >> (12 + 9 * level)) & 0x1ff];
        if (level == 1 && is_block_desc(*e)) {
            // Break-Before-Make Zap-on-Split of an existing 2 MiB L2 Block before allocating L0 child table.
            u64 old_blk = *e;
            if ((old_blk & AP_RO) == AP_RW && (old_blk & PTE_ADDR) < c->ram_size)
                rmap2m_remove(old_blk & PTE_ADDR, e);
            *e = 0;
            tlbi_va(view_asid(vi), va & ~0x1fffffULL);
            c->stat_hp_2m_splits++;
        }
        if (!(*e & 1)) {
            int child = level - 1;
            // The child mirrors the guest table this entry points at. Below a large page there is none: it is a fracture.
            u64 gt;
            if (w->walk_mode == 1) { // pae32
                if (level == 3)
                    gt = ~0ULL;
                else if (level == 2)
                    gt = w->read[2] & X_ADDR;
                else
                    gt = w->leaf_level == 0 ? (w->read[1] & X_ADDR) : ~0ULL;
            } else if (w->walk_mode == 2) { // nonpae32
                if (level == 3)
                    gt = ~0ULL;
                else if (level == 2)
                    gt = v->cr3 & 0xfffff000ULL;
                else
                    gt = w->leaf_level == 0 ? (w->read[1] & 0xfffff000ULL) : ~0ULL;
            } else {
                gt = level > w->leaf_level ? (w->read[level] & X_ADDR) : ~0ULL; // what the walk read: the live entry may be gone already
            }
            u64 mask = ~((1ULL << (12 + 9 * (child + 1))) - 1);
            u64 base = va & mask;
            u32 idx = pool_alloc(vi, (u32)child, gt, base);
            desc[idx].parent = e;
            desc[idx].writes = 0;
            if (gt != ~0ULL && gt < c->ram_size && !(__atomic_load_n(&page_info[gt >> 12], __ATOMIC_ACQUIRE) & PI_PT)) {
                __atomic_fetch_or(&page_info[gt >> 12], PI_PT, __ATOMIC_RELEASE);
                write_protect_frame(gt);
                me->tracked_new = true;
            }
            *e = VA_TO_IPA((u64)pool_page(idx)) | PTE_VALID;
        }
        table_va = IPA_TO_VA(*e & PTE_ADDR);
        ShadowDesc *td = &desc[pool_index((void *)table_va)];
        if (td->writes)
            td->writes = 0;
    }
    return &((u64 *)table_va)[(va >> (12 + 9 * leaf_level_target)) & 0x1ff];
}

static void mark_x_slot(View *v, u64 va, const Walk *w) {
    u64 *slot = shadow_slot(v, va, w, 0, 0);
    if ((*slot & 1) && (*slot & PTE_CONT))
        break_cont_group(slot, &desc[pool_index(slot)], true);
    if (!(*slot & PTE_X_MARK)) {
        *slot |= PTE_X_MARK;
        desc[pool_index(slot)].xmark_count++;
    }
}

static inline bool walk_upper_write(const Walk *w) {
    u64 mask = (w->walk_mode == 0) ? (w->read[3] & w->read[2] & w->read[1]) : w->read[1];
    return ((mask & X_RW) != 0) || (c->cpl != 3 && !(c->cr0 & (1ULL << 16)));
}

static bool try_install_cont_64k(const Walk *w, u64 va, u64 *slot, u64 gpa, bool want_write) {
    if (w->walk_mode == 2)
        return false;
    u64 *grp = (u64 *)((u64)slot & ~127ULL);
    for (u32 k = 0; k < 16; k++)
        if (grp[k])
            return false;
    u32 idx_in_grp = (u32)(slot - grp);
    u64 base64_gpa = gpa - ((u64)idx_in_grp << 12);
    if (!chunk_64k_clean_ram(base64_gpa))
        return false;
    // Cold 64 KiB group: all 16 shadow slots are empty -> direct install with zero BBM/TLBI overhead.
    bool writable;
    if (w->leaf_level >= 1) {
        if (w->write && !w->dirty)
            return false;
        writable = w->write && w->dirty;
    } else {
        if (c->hugepages_disabled & 4u)
            return false;
        u64 *guest_l0 = (u64 *)((u64)w->leaf & ~0xfffULL);
        u32 grp_idx = (u32)(((va >> 12) & 0x1ffu) & ~15u);
        bool upper_write = walk_upper_write(w);
        bool all_rw = upper_write;
        bool all_ro = true;
        for (u32 k = 0; k < 16; k++) {
            u64 ge = __atomic_load_n(&guest_l0[grp_idx + k], __ATOMIC_RELAXED);
            if ((ge & (X_P | X_A)) != (X_P | X_A))
                return false;
            if (c->cpl == 3 && !(ge & X_US))
                return false;
            if ((ge & X_ADDR) != base64_gpa + ((u64)k << 12))
                return false;
            bool page_w = upper_write && (ge & X_RW);
            if (page_w) {
                all_ro = false;
                if (!(ge & X_D))
                    return false;
            } else {
                all_rw = false;
            }
        }
        if (!all_rw && !all_ro)
            return false;
        if (want_write && !all_rw)
            return false;
        writable = all_rw;
    }
    u32 nodes[16];
    if (writable) {
        for (u32 k = 0; k < 16; k++) {
            nodes[k] = rmap_node_alloc_try();
            if (!nodes[k]) {
                for (u32 j = 0; j < k; j++)
                    rmap_node_free(nodes[j]);
                return false;
            }
        }
    }
    u64 attr = PTE_VALID | PTE_CONT | PTE_AF | PTE_SH | PTE_NG | PTE_PXN | PTE_UXN | (writable ? AP_RW : AP_RO);
    for (u32 k = 0; k < 16; k++) {
        u64 kgpa = base64_gpa + ((u64)k << 12);
        grp[k] = kgpa | attr;
        if (writable)
            rmap_insert_node(kgpa, &grp[k], nodes[k]);
    }
    c->stat_hp_64k_fills++;
    return true;
}

static void track_root(View *v, u64 va, const Walk *w);

// Installs a shadow mapping for va: 2 MiB L2 Block (for clean x86 large pages), 64 KiB PTE_CONT (for contiguous 16-page runs), or 4 KiB leaf.
static u64 *shadow_install(View *v, u64 va, const Walk *w, bool want_write) {
    if (w->walk_mode != 0)
        va = (u32)va;
    track_root(v, va, w);
    if (w->leaf_level >= 1 && !(c->hugepages_disabled & 1u)) {
        u64 base_gpa = w->gpa & ~0x1fffffULL;
        if (chunk_2m_clean_ram(base_gpa)) {
            u64 *l1_slot = shadow_slot(v, va, w, 1, 0);
            // Re-verify after shadow_slot in case a newly tracked guest page table frame lies inside base_gpa..+2M.
            if (chunk_2m_clean_ram(base_gpa)) {
                u64 old1 = *l1_slot;
                if (!(old1 & 1) || is_block_desc(old1)) {
                    bool writable = w->write && w->dirty;
                    bool have_rmap2m = !writable || (u64)rmap2m_free_count + (RMAP2M_NODES - rmap2m_next) >= 16;
                    if (have_rmap2m) {
                        if (is_block_desc(old1) && (old1 & PTE_ADDR) == base_gpa &&
                            (!want_write || (old1 & AP_RO) == AP_RW))
                            return l1_slot;
                        if (is_block_desc(old1) && (old1 & PTE_ADDR) != base_gpa) {
                            if ((old1 & AP_RO) == AP_RW && (old1 & PTE_ADDR) < c->ram_size)
                                rmap2m_remove(old1 & PTE_ADDR, l1_slot);
                            *l1_slot = 0;
                            tlbi_va(view_asid((u32)(v - views)), va & ~0x1fffffULL);
                            old1 = 0;
                        }
                        bool was_rw = is_block_desc(old1) && (old1 & AP_RO) == AP_RW && (old1 & PTE_ADDR) == base_gpa;
                        *l1_slot = base_gpa | PTE_BLOCK | PTE_AF | PTE_SH | PTE_NG | PTE_PXN | PTE_UXN | (writable ? AP_RW : AP_RO);
                        if (writable && !was_rw)
                            rmap2m_add(base_gpa, l1_slot);
                        else if (!writable && was_rw)
                            rmap2m_remove(base_gpa, l1_slot);
                        if (!(old1 & 1))
                            c->stat_hp_2m_fills++;
                        return l1_slot;
                    }
                }
            }
        }
    }
    u64 *slot = shadow_slot(v, va, w, 0, 0);
    u64 old = *slot;
    u64 gpa = w->gpa & ~0xfffULL;
    if ((old & 1) && (old & PTE_CONT)) {
        if ((old & PTE_ADDR) == gpa && (!want_write || (old & AP_RO) == AP_RW))
            return slot;
        break_cont_group(slot, &desc[pool_index(slot)], true);
        old = *slot;
    }
    u8 pi = gpa < PRIV_IPA ? page_info[gpa >> 12] : 0;
    if (!old && !is_nonpae32() && !(c->hugepages_disabled & 2u) && !(pi & PI_DIRECT) && !(smp && me->tracked_new) &&
        try_install_cont_64k(w, va, slot, gpa, want_write))
        return slot;
    u64 pte = gpa | PTE_VALID | PTE_AF | PTE_SH | PTE_NG | PTE_PXN | PTE_UXN | (old & PTE_X_MARK);
    bool writable = w->write && w->dirty;
    if (writable && (pi & (PI_CODE | PI_PT)))
        writable = false;
    pte |= writable ? AP_RW : AP_RO;
    if ((old & 1) && (old & AP_RO) == AP_RW && (!writable || (old & PTE_ADDR) != gpa))
        rmap_remove(old & PTE_ADDR, slot);
    if ((old & 1) && (old & PTE_ADDR) != gpa) {
        // ARMv8 Break-Before-Make: changing a valid 4 KiB descriptor's output address
        // must break to invalid and broadcast TLBI before installing the new GPA.
        *slot = old & PTE_X_MARK;
        tlbi_va(view_asid(desc[pool_index(slot)].view), va);
    }
    bool was_rw = (old & 1) && (old & AP_RO) == AP_RW && (old & PTE_ADDR) == gpa;
    *slot = pte;
    if (was_rw && !writable)
        tlbi_va(view_asid(desc[pool_index(slot)].view), va);
    if (writable && !was_rw && gpa < c->ram_size && !(pi & PI_DIRECT)) // nothing write-protects these, and there can be far more than rmap holds
        rmap_add(gpa, slot);
    return slot;
}

static void track_root(View *v, u64 va, const Walk *w) {
    (void)va;
    (void)w;
    u64 gt = v->cr3 & ~0xfffULL;
    if (gt < c->ram_size && !(__atomic_load_n(&page_info[gt >> 12], __ATOMIC_ACQUIRE) & PI_PT)) {
        __atomic_fetch_or(&page_info[gt >> 12], PI_PT, __ATOMIC_RELEASE);
        write_protect_frame(gt);
        me->tracked_new = true;
    }
}

// ---- Delivering x86 events ----
// For the tally: what processes start, how they end, and their faults. Rare, so a host call each. shortcut: one wait4 tracked per address space, and the next
// return in that space counts as its return, which another thread of the same process could get wrong.
static void note_process_syscall(u64 next) {
    u64 n = c->x[0];
    bool console_write = (n == 0x2000004 || n == 0x200018d) && c->x[7] <= 2;
    if (!c->hybrid || (!console_write && n != 0x2000001 && n != 0x2000007 && n != 0x2000190 && n != 0x200003b && n != 0x20000f4 && n != 0x2000037))
        return;
    c->req_a[0] = 1;
    c->req_a[1] = next;
    hostcall(HC_NOTE);
    if (n == 0x2000007 || n == 0x2000190) {
        note_wait_cr3 = c->cr3;
        note_wait_status = c->x[6];
    }
}
static void note_wait_returned(u64 rip, u64 user_flags) {
    if (!note_wait_cr3 || note_wait_cr3 != c->cr3)
        return;
    c->req_a[0] = 2;
    c->req_a[1] = rip;
    c->req_a[2] = note_wait_status;
    c->req_a[3] = user_flags & 1; // CF: Darwin's way of saying rax is an errno
    note_wait_cr3 = 0;
    hostcall(HC_NOTE);
}

static inline void note_event(u32 kind, u64 rip, u64 a, u32 vector) {
    if (!c->hybrid)
        return;
    EngineEvent *e = &c->events[c->event_next++ % EVENT_RING];
    e->kind = kind;
    e->vector = vector;
    e->rip = rip;
    e->a = a;
    e->cr3 = c->cr3;
}

static u64 translate_here(u64 rip, u64 site, u32 kind, bool single);
static void fex_unspill_state(void);
static void reset_all_return_stacks(void);
static void deliver(u32 vector, u32 err, bool has_err, u64 ret_rip, bool sw_int);

static void raise_gp(u32 err, u64 rip) { deliver(13, err, true, rip, false); }

static void shim_fault(u32 vector, u32 err, u64 rip, u64 cr2) {
    c->req_a[5] = cr2;
    stop(STOP_GUEST_FAULT_NO_IDT, rip, vector, err, cr2);
}

static void raise_pf(u64 va, u32 err, u64 rip) {
    if (is_legacy32())
        va = (u32)va;
    if (!c->model_kernel)
        shim_fault(14, err, rip, va);
    c->cr2 = va;
    c->stat_pf_delivered++;
    deliver(14, err, true, rip, false);
}

// ---- Translation requests ----
// The view's indirect-branch table answers for control transfers made here too: a hit was validated at translation time, and any later
// change to that mapping invalidates the entry (PTE_X_MARK). No host exit, no walk.
static u64 view_lookup(u64 rip) {
    const u64 *t = (const u64 *)view_current()->hash_va;
    u32 h;
    __asm__ volatile(".arch_extension crc\n crc32cx %w0, wzr, %x1" : "=r"(h) : "r"(rip));
    h &= HASH_ENTRIES - 1;
    for (u32 n = 0; n < HASH_ENTRIES; n++, h = (h + 1) & (HASH_ENTRIES - 1)) {
        u64 key = __atomic_load_n(&t[h * 2], __ATOMIC_ACQUIRE);
        if (!key)
            return 0;
        if (key == rip) {
            u64 val = __atomic_load_n(&t[h * 2 + 1], __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&t[h * 2], __ATOMIC_RELAXED) != rip)
                return 0;
            return val & ~1ULL;
        }
    }
    return 0;
}

static u64 shared_hash_lookup(u32 key, u64 rip) {
    const SharedHashEntry *t = (const SharedHashEntry *)PRIV(OFF_SHARED_HASH);
    u32 h;
    u64 hk = rip ^ ((u64)key << 40);
    __asm__ volatile(".arch_extension crc\n crc32cx %w0, wzr, %x1" : "=r"(h) : "r"(hk));
    h &= (u32)(SHARED_HASH_ENTRIES - 1);
    for (u32 n = 0; n < SHARED_HASH_ENTRIES; n++, h = (h + 1) & (u32)(SHARED_HASH_ENTRIES - 1)) {
        u64 seq1 = __atomic_load_n(&t[h].seq, __ATOMIC_ACQUIRE);
        u64 erip = __atomic_load_n(&t[h].rip, __ATOMIC_ACQUIRE);
        if (!erip)
            return 0;
        if (erip == rip && __atomic_load_n(&t[h].key, __ATOMIC_RELAXED) == key) {
            if (seq1 & 1ULL)
                return 0;
            u64 arm = __atomic_load_n(&t[h].arm, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&t[h].seq, __ATOMIC_RELAXED) == seq1 &&
                __atomic_load_n(&t[h].rip, __ATOMIC_RELAXED) == rip &&
                __atomic_load_n(&t[h].key, __ATOMIC_RELAXED) == key)
                return arm;
            return 0;
        }
    }
    return 0;
}

static inline void code_changed(u32 *word) {
    __asm__ volatile("dc cvau, %0\n dsb ish\n ic ivau, %0\n dsb ish\n isb" : : "r"(word) : "memory");
}

static inline bool in_code_cache(u64 pc, u64 len) {
    return (pc >= PRIV_VA + OFF_CC && pc + len <= PRIV_VA + OFF_CC + CC_SIZE) ||
           (pc >= PRIV_VA + OFF_CC2 && pc + len <= PRIV_VA + OFF_CC2 + CC_SIZE);
}

// In Part 0 4-slot ring mode, a newer slot must never permanently direct-branch into an older slot
// (otherwise recycling the older slot leaves dangling direct B/BL/B.cond instructions in surviving slots).
static inline bool bad_ring_link(u64 site, u64 arm) {
    if (!c0->p0_ring_active)
        return false;
    u64 cc = PRIV_VA + OFF_CC;
    if (site < cc || site >= cc + CC_SIZE || arm < cc || arm >= cc + CC_SIZE)
        return false;
    u32 sw = (u32)((site - cc) >> 2);
    u32 aw = (u32)((arm - cc) >> 2);
    int fs = engine_p0_slot_of_word(sw);
    int ts = engine_p0_slot_of_word(aw);
    if (fs < 0 && sw >= CC_T2_WORD0 && sw < CC_T2_WORD0 + CC_T2_WORDS) {
        BlockEntry *fb = find_block(site);
        if (fb && fb->pad < P0_SLOTS)
            fs = (int)fb->pad;
    }
    if (fs < 0 || ts < 0)
        return true;
    return __atomic_load_n(&c0->p0_slot_gen[fs], __ATOMIC_ACQUIRE) >
           __atomic_load_n(&c0->p0_slot_gen[ts], __ATOMIC_ACQUIRE);
}

// tr_link, for a target this view already knows, with no way out of the VM. Half of all host calls in a fork loop did only this.
static void link_here(u64 site, u32 kind, u64 arm, u64 target) {
    BlockEntry *from = find_block(site), *to = find_block(arm);
    u32 *s = (u32 *)site, was = *s;
    bool valid_site = (kind == SVC_CALL)
                          ? ((was & 0xFC000000u) == 0x94000000u)
                          : ((was & 0xFFE0001Fu) == 0xD4000001u);
    if (site == arm || !valid_site || !to || to->rip != target || !*(u32 *)arm ||
        *(u32 *)arm == (0xD4000001u | (SVC_DEAD << 5)) ||
        (PRIV_VA + OFF_CC + (u64)to->arm_off * 4ULL) != arm)
        return; // as in tr_link: a dead block's entry may have come back or target changed
    bool bad_ring = bad_ring_link(site, arm);
    if (from && (from->key != to->key || bad_ring) && (kind == SVC_CALL || kind == SVC_DIRECT || kind == SVC_JCC)) {
        c->req_a[0] = site;
        c->req_a[1] = to->rip;
        hostcall(HC_CALL_TAIL);
        return;
    }
    if (!from || from->key != to->key || bad_ring)
        return; // a link is forever, so it may only join blocks of one domain and safe ring generation order
    i64 d = ((i64)arm - (i64)site) >> 2;
    if (d < -(1 << 25) || d >= (1 << 25)) { // out of ±128 MiB reach: install inline lookup tail instead of trapping forever
        if (kind == SVC_CALL || kind == SVC_DIRECT || kind == SVC_JCC) {
            c->req_a[0] = site;
            c->req_a[1] = to->rip;
            hostcall(HC_CALL_TAIL);
        }
        return;
    }
    if (!__atomic_compare_exchange_n(s, &was, (kind == SVC_CALL ? 0x94000000u : 0x14000000u) | ((u32)d & 0x3ffffff), false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return;
    code_changed(s);
    if (kind == SVC_JCC) { // as in tr_link: straight from the conditional branch if it reaches
        u32 *cond = s - s[3];
        i64 off = ((i64)arm - (i64)cond) >> 2;
        if (off >= -(1 << 18) && off < (1 << 18)) {
            *cond = (*cond & ~(0x7ffffu << 5)) | ((u32)off & 0x7ffff) << 5;
            code_changed(cond);
        }
    }
    c->stat_links_here++;
}

// ---- Shared user translation domains ----
// A view may look up a shared block only while its own tables lead to the shared directory: zap_entry has it forget them when that slot changes. The directory's
// contents can change for every view at once, and only the keeper sees that: its shadow carries the code marks, and it stays while it maps the directory.
static struct {
    u64 directory, first_cr3;
    u64 va; // an address inside the domain, where keepers_release_stale walks a keeper's tables
    u32 first_view, keeper; // keeper is valid once shared
} shared_seen[SHARED_USER_DIRS + 256];
#define SHARED_SEEN (SHARED_USER_DIRS + 256)
static u32 shared_seen_next, shared_seen_used;

// Whether the view still mirrors the guest table that maps va. Asking the guest's tables wouldn't do: an OS frees a dead process's tables as they are, still
// pointing where they did. A view stops mirroring a table once the table is written while nobody runs there, as when it goes to a new process.
static bool view_shadows_table(u32 view, u64 table, u32 level, u64 va) {
    u32 span = 12 + 9 * (level + 1);
    for (u32 it = table < c->ram_size ? mirror_head[table >> 12] : 0; it; it = desc[it - 1].next_mirror)
        if (desc[it - 1].view == view && desc[it - 1].level == level && desc[it - 1].va_base >> span == va >> span)
            return true;
    return false;
}

// Whether the rip's directory is shared, deciding it now if a second address space has just reached it. Returns its row, or -1.
static inline bool view_avx_disabled(void) {
    return c->avx_cap != 0 && !((c->cr4 & (1ULL << 18)) != 0 && (c->xcr0 & 6ULL) == 6ULL);
}

static int shared_row_lookup_or_add(u64 directory, const View *v, u64 rip) {
    bool is_pt = (directory & SHARED_COMPAT_TAG) || engine_shared_is_user_pt_domain(directory);
    u64 table = directory & 0xFFFFFFFFFULL; // 36-bit GPA, without the virtual-slot tags
    for (u32 i = 0; i < shared_seen_used; i++) {
        if (shared_seen[i].directory != directory)
            continue;
        for (u32 d = 0; d < c0->shared_dir_count; d++)
            if (c0->shared_dirs[d] == directory)
                return (int)i;
        if (shared_seen[i].first_cr3 == v->cr3 || c0->shared_dir_count == SHARED_USER_DIRS)
            return -1;
        View *first = &views[shared_seen[i].first_view];
        if (!first->valid || first->cr3 != shared_seen[i].first_cr3 || !view_shadows_table(shared_seen[i].first_view, table, is_pt ? 0 : 1, rip)) {
            shared_seen[i].first_cr3 = v->cr3; // the first let the table go and this one took it over: nothing is shared
            shared_seen[i].first_view = (u32)(v - views);
            return -1;
        }
        u32 nd = c0->shared_dir_count;
        c0->shared_dirs[nd] = directory;
        __atomic_store_n(&c0->shared_dir_count, nd + 1, __ATOMIC_RELEASE);
        shared_seen[i].keeper = first->cpl == v->cpl ? shared_seen[i].first_view : (u32)(v - views);
        views[shared_seen[i].keeper].keeper = 1;
        return (int)i;
    }
    for (u32 n = 0; n < SHARED_SEEN; n++, shared_seen_next = (shared_seen_next + 1) % SHARED_SEEN) { // a row in use as shared stays
        bool in_use = false;
        for (u32 d = 0; d < c0->shared_dir_count; d++)
            in_use = in_use || c0->shared_dirs[d] == shared_seen[shared_seen_next].directory;
        if (!in_use)
            break;
    }
    shared_seen[shared_seen_next].directory = directory;
    shared_seen[shared_seen_next].first_cr3 = v->cr3;
    shared_seen[shared_seen_next].va = rip;
    shared_seen[shared_seen_next].first_view = (u32)(v - views);
    if (shared_seen_next + 1 > shared_seen_used)
        shared_seen_used = shared_seen_next + 1;
    shared_seen_next = (shared_seen_next + 1) % SHARED_SEEN;
    return -1;
}

static int shared_row(const Walk *w, const View *v, u64 rip) {
    bool compat = c->compat && engine_shared_compat_address(rip);
    if (is_legacy32() || view_avx_disabled() || (c->cr0 & 0xC) || !c->share_user || (c->cpl != 3 && !(compat && c->cpl == 0)) ||
        (!compat && (c->compat || !engine_shared_user_address(rip))) ||
        w->leaf_level > (compat ? 0 : 1))
        return -1;
    if (compat) {
        u64 directory = engine_shared_compat_domain(rip, w->read[1] & X_ADDR);
        if (c->cpl == 0)
            directory |= SHARED_COMPAT_KERNEL;
        return shared_row_lookup_or_add(directory, v, rip);
    }
    int row = shared_row_lookup_or_add(w->read[2] & X_ADDR, v, rip);
    if (row >= 0)
        return row;
    if (w->leaf_level == 0 && engine_shared_user_pt_address(rip))
        return shared_row_lookup_or_add(engine_shared_user_pt_domain(rip, w->read[1] & X_ADDR), v, rip);
    return -1;
}

static inline u64 shared_domain_of_walk(const Walk *own, u64 va, u64 directory) {
    bool compat = (directory & SHARED_COMPAT_TAG) != 0;
    bool user_pt = engine_shared_is_user_pt_domain(directory);
    bool is_l1 = compat || user_pt;
    if (!own->ok || own->leaf_level > (is_l1 ? 0 : 1))
        return ~0ULL; // matches no domain: a failed walk must never pass for one, or shadow_slot follows its missing entries
    if (compat)
        return engine_shared_compat_domain(va, own->read[1] & X_ADDR) | (directory & SHARED_COMPAT_KERNEL);
    if (user_pt)
        return engine_shared_user_pt_domain(va, own->read[1] & X_ADDR);
    return own->read[2] & X_ADDR;
}

// Puts the code mark for a shared page on the keeper, choosing a new one if this one has stopped mapping the directory. Its zap then killed what it marked.
static void shared_mark(int row, u64 va, View *v) {
    u64 directory = shared_seen[row].directory;
    View *k = &views[shared_seen[row].keeper];
    walk_any_tables = true; // it may be a dead process's, with its tables freed and poisoned
    Walk own = x86_walk(k->cr3, va, 0, false);
    walk_any_tables = false;
    if (!k->valid || shared_domain_of_walk(&own, va, directory) != directory) {
        k->keeper = 0;
        shared_seen[row].keeper = (u32)(v - views);
        k = v;
        k->keeper = 1;
        own = x86_walk(k->cr3, va, 0, false);
        if (shared_domain_of_walk(&own, va, directory) != directory)
            return; // the block's own page is gone from under it: its next use faults
    }
    k->keeper = 1; // keepers_release_stale may have released it, and its slot may hold a new view since
    track_root(k, va, &own);
    mark_x_slot(k, va, &own);
}

// Zaps every entry of view k's shadow while it is still a keeper, so that each code mark it carries takes its translations with it.
static void keeper_drop_shadow(u32 k) {
    zap_why = KILL_RECLAIM;
    View *v = &views[k];
    ShadowDesc *d0 = &desc[pool_index((void *)v->root0)], *d1 = &desc[pool_index((void *)v->root1)];
    for (int n = 0; n < 256; n++) {
        u64 *r0 = (u64 *)v->root0 + n, *r1 = (u64 *)v->root1 + 256 + n;
        if (*r0)
            zap_entry(r0, d0);
        if (*r1)
            zap_entry(r1, d1);
    }
    __asm__ volatile("dsb ishst\n tlbi aside1is, %0\n dsb ish\n isb" : : "r"((u64)view_asid(k) << 48));
    pic_bump_view_epoch_el1(k);
    reset_all_return_stacks();
}

// Every view is a keeper or running: frees one for view_evict. First releases each keeper that maps none of the active
// domains it keeps and is no kernel domain's keeper. If none, drops the shadow of the LRU unpinned user-domain keeper
// (zapping its marks) and clears its keeper flag so view_evict can reclaim it.
static bool keepers_release_stale(void) {
    static u8 needed[MAX_VIEWS];
    for (u32 i = 0; i < view_count; i++)
        needed[i] = 0;
    for (u32 i = 0; i < domain_keeper_count; i++)
        needed[domain_keepers[i].view] = 1;
    for (u32 r = 0; r < shared_seen_used; r++) {
        u64 directory = shared_seen[r].directory;
        u32 k = shared_seen[r].keeper;
        if (k >= view_count || needed[k] || views[k].valid != 1 || !views[k].keeper)
            continue;
        bool active = false;
        for (u32 d = 0; d < c0->shared_dir_count && !active; d++)
            active = c0->shared_dirs[d] == directory;
        if (!active)
            continue;
        u64 va = shared_seen[r].va;
        walk_any_tables = true; // as in shared_mark: it may be a dead process's tables
        Walk own = x86_walk_mode(views[k].cr3, va, 0, false, 0);
        walk_any_tables = false;
        if (shared_domain_of_walk(&own, va, directory) == directory)
            needed[k] = 1;
    }
    bool any = false;
    for (u32 i = 0; i < view_count; i++)
        if (views[i].valid == 1 && views[i].keeper && !needed[i]) {
            views[i].keeper = 0;
            any = true;
        }
    if (any)
        return true;
    for (u32 i = 0; i < domain_keeper_count; i++)
        needed[domain_keepers[i].view] = 2;
    u32 best = MAX_VIEWS;
    for (u32 i = 0; i < view_count; i++) {
        if (views[i].valid != 1 || !views[i].keeper || needed[i] == 2 || view_pinned(i) || i == c->view)
            continue;
        if (best != MAX_VIEWS && views[i].last_used >= views[best].last_used)
            continue;
        best = i;
    }
    if (best == MAX_VIEWS)
        return false;
    keeper_drop_shadow(best);
    views[best].keeper = 0;
    return true;
}

// The stack grows down from the top of this vCPU's slot toward its MonCpu, with nothing between. Going past would write over this vCPU's own state and show up as anything at all.
static inline void stack_check(void) {
    u64 sp;
    __asm__ volatile("mov %0, sp" : "=r"(sp));
    u64 used = (u64)me + CTX_SLOT - sp;
    if (used > c->stat_stack_deepest) {
        c->stat_stack_deepest = used;
        if (used > CTX_SLOT - sizeof(MonCpu) - 4096)
            stop(STOP_MONITOR_FAULT, 0, 0x57ACC, sp, used);
    }
}

static void apic_merge_host(void);
static void apic_timer_check(void);
static void hv_stimer_check(void);
static void sync_host_irq(bool can_acknowledge);
static u32 apic_ready_vector(void);

// Publish only after the final mapping check, with mon_lock held.
static void cache_shared_domain(u64 rip, u64 arm, const Walk *w, int row) {
    if (is_legacy32() || c->compat || !c->share_user || view_avx_disabled() || (c->cr0 & 0xC))
        return;
    BlockEntry *b = find_block(arm);
    if (!b || b->rip != rip || (PRIV_VA + OFF_CC + (u64)b->arm_off * 4ULL) != arm)
        return;
    if (c->cpl == 0 && (rip >> 47)) {
        u32 key = 0x40000000u | (u32)((w->read[3] & X_ADDR) >> 12);
        if (b->key != key)
            return;
        u32 idx = (u32)((rip >> 39) & 0x1ff);
        if (!c->kern_pml4_active) {
            memset(c->kern_pml4_idx, 0, sizeof(c->kern_pml4_idx));
            memset(c->kern_pml4_key, 0, sizeof(c->kern_pml4_key));
        }
        for (u32 i = 0; i < 4; i++) {
            if (c->kern_pml4_idx[i] && c->kern_pml4_idx[i] != idx)
                continue;
            c->kern_pml4_idx[i] = idx;
            c->kern_pml4_key[i] = key;
            __atomic_store_n(&c->kern_pml4_active, 1, __ATOMIC_RELEASE);
            break;
        }
    } else if (row >= 0 && c->cpl == 3 && engine_shared_user_address(rip)) {
        u64 directory = shared_seen[row].directory;
        if (engine_shared_is_user_pt_domain(directory)) {
            u32 n = b->key & 0x3FFFFFFFu;
            if (((u32)b->key >> 30) != 3u || n >= c0->shared_dir_count || c0->shared_dirs[n] != directory)
                return;
            if (!c->shared_pt_epoch)
                memset(c->shared_pt_cache, 0, sizeof(c->shared_pt_cache));
            u32 slot = (u32)((rip - SHARED_USER_BASE) >> 21);
            c->shared_pt_cache[slot & 255u] = ((u64)((1u << 14) | slot) << 32) | (u32)b->key;
            __atomic_store_n(&c->shared_pt_epoch, 1, __ATOMIC_RELEASE);
        } else if (b->key == (0x40000000u | (u32)(directory >> 12))) {
            if (!c->shared_slot_active)
                memset(c->shared_slot_key, 0, sizeof(c->shared_slot_key));
            c->shared_slot_key[(rip - SHARED_USER_BASE) >> 30] = b->key;
            __atomic_store_n(&c->shared_slot_active, 1, __ATOMIC_RELEASE);
        }
    }
}

static u64 translate_here(u64 rip, u64 site, u32 kind, bool single) {
    stack_check();
    if (is_legacy32())
        rip = (u32)rip;
    u32 attempts = 0;
    bool no_busy = false;
again:;
    View *v = view_current();
    if (!single) {
        u64 hit = c->tr_flushed ? 0 : view_lookup(rip);
        if (hit && in_code_cache(hit, 4) && *(const u32 *)hit && *(const u32 *)hit != (0xD4000001u | (SVC_DEAD << 5))) {
            if (site && kind)
                link_here(site, kind, hit, rip);
            return hit;
        }
        // Lock-free fast path targeting an already-validated shared kernel PML4 or shared 1 GB user directory
        // in this view: avoids x86_walk() and mon_lock() for both direct links and indirect/return lookups.
        if (!is_legacy32() && !c->tr_flushed && !view_avx_disabled() && !(c->cr0 & 0xC)) {
            u32 fast_key = 0;
            if (c->cpl == 0 && (rip >> 47) && c->kern_pml4_active) {
                u32 pml4 = (u32)((rip >> 39) & 0x1ff);
                for (u32 s = 0; s < 4; s++) {
                    if (c->kern_pml4_idx[s] == pml4) {
                        fast_key = c->kern_pml4_key[s];
                        break;
                    }
                }
            } else if (c->cpl == 3 && !c->compat && c->shared_slot_active && engine_shared_user_address(rip)) {
                fast_key = c->shared_slot_key[(rip - SHARED_USER_BASE) >> 30];
            }
            if (!fast_key && c->cpl == 3 && !c->compat && c->shared_pt_epoch && engine_shared_user_pt_address(rip)) {
                u32 slot2m = (u32)((rip - SHARED_USER_BASE) >> 21);
                u64 entry = c->shared_pt_cache[slot2m & 255u];
                if ((u32)(entry >> 32) == ((c->shared_pt_epoch << 14) | slot2m))
                    fast_key = (u32)entry;
            }
            if (fast_key) {
                u64 arm = shared_hash_lookup(fast_key, rip);
                if (arm && in_code_cache(arm, 4) && *(u32 *)arm != 0 && *(u32 *)arm != (0xD4000001u | SVC_DEAD << 5)) {
                    if (!site || !kind)
                        return arm;
                    i64 d = ((i64)arm - (i64)site) >> 2;
                    if (d >= -(1 << 25) && d < (1 << 25)) {
                        link_here(site, kind, arm, rip);
                        return arm;
                    }
                }
            }
        }
        if (!site && !kind)
            kind = SVC_LOOKUP_MISS;
    }
    Walk w = x86_walk(c->cr3, rip, 16 | (c->cpl == 3 ? 4 : 0), true);
    if (!w.ok) {
        if (w.fault_err == ~0u) {
            if (!c->model_kernel)
                shim_fault(13, 0, rip, rip);
            raise_gp(0, rip);
        } else
            raise_pf(rip, w.fault_err, rip);
        return c->elr;
    }
    if (c->hybrid && !is_ram(w.gpa))
        stop(STOP_FALLBACK, rip, FB_FETCH_NOT_RAM, w.gpa, 0);
    if (c->hybrid && (c->dr[7] & 0xffULL)) {
        for (u32 i = 0; i < 4; i++) {
            if (!((c->dr[7] >> (i * 2)) & 3ULL))
                continue;
            u64 bp_va = c->compat ? (u32)c->dr[i] : c->dr[i];
            if ((bp_va & ~0xfffULL) == (rip & ~0xfffULL) ||
                ((c->dr[7] >> (16 + i * 4)) & 3ULL) != 0)
                stop(STOP_FALLBACK, rip, FB_DR, i, bp_va);
        }
    }
    // EL1 fast path for same-page direct links inside PFN-shared Windows DLLs:
    // avoids HC_TRANSLATE + global translatorLock when target is already live in OFF_SHARED_HASH.
    if (!single && c->hybrid && !c->tr_flushed &&
        site != 0 && kind != 0 && is_ram(w.gpa)) {
        bool is_leg32_kern = is_legacy32() && c->cpl == 0 && (u32)rip >= 0x80000000u;
        u64 fgpa = w.gpa & ~0xfffULL;
        u64 pfn = fgpa >> 12;
        if ((c->cpl == 3 || is_leg32_kern) && pfn <= 0x00FFFFFFULL &&
            (__atomic_load_n(&page_info[pfn], __ATOMIC_ACQUIRE) & PI_CODE)) {
            u32 pfn_key = KEY_PFN_USER | (c->compat ? KEY_PFN_COMPAT : 0u) |
                          (is_leg32_kern ? KEY_PFN_KERN : 0u) | (is_legacy32() ? KEY_PFN_LEGACY : 0u) |
                          ((c->cr0 & 0xC) ? KEY_PFN_FP_TRAP : 0u) |
                          (view_avx_disabled() ? KEY_PFN_AVX_OFF : 0u) | (u32)pfn;
            u64 arm = shared_hash_lookup(pfn_key, rip);
            if (arm && in_code_cache(arm, 4) && *(u32 *)arm != 0 && *(u32 *)arm != (0xD4000001u | SVC_DEAD << 5)) {
                BlockEntry *from = find_block(site);
                BlockEntry *to = find_block(arm);
                i64 d = ((i64)arm - (i64)site) >> 2;
                if (from && to && from->key == pfn_key && to->key == pfn_key &&
                    to->rip == rip && (PRIV_VA + OFF_CC + (u64)to->arm_off * 4ULL) == arm &&
                    (from->rip & ~0xfffULL) == (rip & ~0xfffULL) &&
                    d >= -(1 << 25) && d < (1 << 25)) {
                    bool tracked = false;
                    {
                        mon_lock();
                        me->lock_site = 3;
                        bool held_by_peer = false;
                        for (u32 cpu = 0; smp && cpu < c0->vcpu_count; cpu++) {
                            MonCpu *m = (MonCpu *)(PRIV_VA + OFF_MON_CPU + cpu * CTX_SLOT);
                            if (m != me && __atomic_load_n(&m->smc_held, __ATOMIC_ACQUIRE) == fgpa + 1) {
                                held_by_peer = true;
                                break;
                            }
                        }
                        if (!held_by_peer && (page_info[pfn] & PI_CODE)) {
                            pool_reclaim();
                            track_root(v, rip, &w);
                            mark_x_slot(v, rip, &w);
                            bool moved = false;
                            if (smp) {
                                Walk now = x86_walk(c->cr3, rip, 16 | (c->cpl == 3 ? 4 : 0), true);
                                moved = !now.ok || (now.gpa & ~0xfffULL) != fgpa;
                            }
                            if (moved) {
                                mon_unlock();
                                goto again;
                            }
                            if (*(u32 *)arm != 0 && *(u32 *)arm != (0xD4000001u | SVC_DEAD << 5)) {
                                tracked = true;
                            }
                        }
                        mon_unlock();
                    }
                    if (tracked) {
                        link_here(site, kind, arm, rip);
                        return arm;
                    }
                }
            }
        }
    }
    int shared = -1;
    if (!single && c->share_user && !is_legacy32()) {
        bool maybe_compat = c->compat && engine_shared_compat_address(rip);
        if ((c->cpl == 3 || (maybe_compat && c->cpl == 0)) &&
            (maybe_compat || (!c->compat && rip >= SHARED_USER_BASE && rip < SHARED_USER_END - 4096)) &&
            w.leaf_level <= (maybe_compat ? 0 : 1)) {
            mon_lock();
            me->lock_site = 2;
            shared = shared_row(&w, v, rip);
            mon_unlock();
        }
    }
    c->req_a[0] = c->view;
    c->req_a[1] = rip;
    c->req_a[2] = site;
    c->req_a[3] = kind;
    // rip is an x86 boundary with all state in place: while another vCPU holds the translator, an interrupt may be
    // taken here instead of waiting for it, and the instruction asks again on return.
    bool may_busy = c->hybrid && smp && !single && !no_busy && (c->rflags_sys & RF_IF) && rip != c->irq_shadow_rip;
    c->req_a[4] = (u64)single | (may_busy ? 2 : 0);
    c->req_a[5] = c->cr3;
    hostcall(HC_TRANSLATE);
    if (may_busy && c->req_r[3] == TR_BUSY && !c->req_r[0] && !c->req_r[1]) {
        apic_merge_host();
        apic_timer_check();
        hv_stimer_check();
        if (__atomic_load_n(&c->irq_line, __ATOMIC_ACQUIRE) && !c->irq_pending)
            sync_host_irq(true);
        u32 vector = apic_ready_vector();
        if (vector || c->irq_pending) {
            irq_deliver_now(rip, c->irq_pending ? 0 : vector);
            mon_restart();
        }
        no_busy = true; // nothing to take after all: wait for the translator this time
        goto again;
    }
    u64 fault = c->req_r[0] ? 0 : c->req_r[1];
    if (fault) {
        if (!c->model_kernel)
            shim_fault(14, 0x10, rip, fault - 1);
        Walk f = x86_walk(c->cr3, fault - 1, 16 | (c->cpl == 3 ? 4 : 0), false);
        if (c->hybrid && f.ok) // mapped, but the rest of the instruction is not in RAM
            stop(STOP_FALLBACK, rip, FB_FETCH_NOT_RAM, f.gpa, 0);
        raise_pf(fault - 1, f.fault_err, rip);
        return c->elr;
    }
    if (c->tr_flushed) {
        c->tr_flushed = 0;
        code_cache_reset = true;
        reset_all_return_stacks();
    }
    // A folded call can depend on a second, non-contiguous code page.
    u64 next_va = c->req_r[1] ? c->req_r[1] : (rip & ~0xfffULL) + 4096ULL;
    if (is_legacy32())
        next_va = (u32)next_va;
    if (single) {
        if (c->req_r[3]) {
            x86_walk(c->cr3, next_va, 16u | (c->cpl == 3 ? 4u : 0u), true);
        }
        return c->req_r[0]; // runs once and stays unregistered: nothing to protect, and its page must stay writable
    }
    u64 tr_arm = c->req_r[0], tr_f0 = c->req_r[2], tr_f1 = c->req_r[3];
    mon_lock();
    me->lock_site = 3;
    // A vCPU writing a code frame gets to finish first. Otherwise another calling into that frame translates and protects it again before the one-off store runs, and the
    // store faults for ever. It lets go at its next monitor entry, one instruction away, so this is short and needs nothing from here.
    for (u32 cpu = 0; smp && cpu < c0->vcpu_count; cpu++) {
        MonCpu *m = (MonCpu *)(PRIV_VA + OFF_MON_CPU + cpu * CTX_SLOT);
        u64 held = __atomic_load_n(&m->smc_held, __ATOMIC_ACQUIRE);
        if (m != me && held && (held == (tr_f0 & ~1ULL) + 1 || held == (tr_f1 & ~1ULL) + 1)) {
            mon_unlock();
            __asm__ volatile("yield");
            if (c->stop_requested) // that vCPU may itself be waiting for this one to leave the code cache, which it can do here
                hostcall(HC_PARK);
            if (c->tr_flushed) { // and what the host translated above went with it
                c->tr_flushed = 0;
                code_cache_reset = true;
                reset_all_return_stacks();
                site = 0;
                kind = 0;
                goto again;
            }
            mon_lock();
            cpu = ~0u; // and look at them all again
        }
    }
    pool_reclaim();
    bool newly_code = false;
    // Every frame code was read from is write-protected, so a later store invalidates it, and every page-table entry on the
    // way is tracked by marking the leaf slot.
    u64 tr_frames[2] = {tr_f0, tr_f1};
    for (int i = 0; i < 2; i++) {
        u64 fr = tr_frames[i];
        if (!(fr & 1))
            continue;
        u64 gpa = fr & ~1ULL;
        u8 cur_pi = __atomic_load_n(&page_info[gpa >> 12], __ATOMIC_ACQUIRE);
        bool allow_hot = (c->cpl == 3 && (!c->compat || is_legacy32()));
        if (!allow_hot && (cur_pi & PI_HOT_SMC)) {
            __atomic_fetch_and(&page_info[gpa >> 12], (u8)~PI_HOT_SMC, __ATOMIC_RELEASE);
            smc_hits[gpa >> 12] = 0;
            cur_pi &= (u8)~PI_HOT_SMC;
        }
        if (!(cur_pi & (PI_CODE | (allow_hot ? PI_HOT_SMC : 0u)))) {
            write_protect_frame(gpa); // then the mark: the translator reads a frame only once it sees that
            __atomic_fetch_or(&page_info[gpa >> 12], PI_CODE, __ATOMIC_RELEASE);
            newly_code = true;
        }
    }
    if (!tr_arm) { // the host refused until the frame was protected, which it is now
        mon_unlock();
        if (++attempts >= 8) { // a writer keeps opening it: one instruction from a one-off block is progress
            single = true;
            site = 0;
            kind = 0;
        }
        goto again;
    }
    track_root(v, rip, &w);
    u32 fetch_access = 16u | (c->cpl == 3 ? 4u : 0u);
    bool missed_x_mark = false;
    if (shared >= 0) { // this view just needs its own path built, so that a change to its slot above the directory reaches zap_entry
        shadow_slot(v, rip, &w, 0, 0);
        v->sees_shared = 1;
        shared_mark(shared, rip, v);
        if (tr_f1) {
            Walk w2 = x86_walk(c->cr3, next_va, fetch_access, true);
            if (w2.ok)
                shared_mark(shared, next_va, v);
            else
                missed_x_mark = true;
        }
    } else if (!is_legacy32() && c->share_user && c->cpl == 0 && (rip >> 47)) {
        // As for a shared user domain: only the keeper's marks kill, as this view may well be a process about to exit, which would take the kernel's translations with it.
        shadow_slot(v, rip, &w, 0, 0);
        v->sees_shared = 1;
        View *keeper = domain_keeper(w.read[3] & X_ADDR, v);
        mark_x_slot(keeper, rip, &w);
        if (tr_f1) {
            Walk w2 = x86_walk(c->cr3, next_va, fetch_access, true);
            if (w2.ok)
                mark_x_slot(keeper, next_va, &w2);
            else
                missed_x_mark = true;
        }
    } else {
        mark_x_slot(v, rip, &w);
        View *keeper = (!is_legacy32() && c->cpl == 0 && (rip >> 47)) ? domain_keeper(w.read[3] & X_ADDR, v) : NULL;
        if (keeper && keeper != v) // shared with other views: the domain's keeper must see writes to this mapping too
            mark_x_slot(keeper, rip, &w);
        if (tr_f1) { // a straddling instruction: a change to the next page's mapping must invalidate this block as well
            Walk w2 = x86_walk(c->cr3, next_va, fetch_access, true);
            if (w2.ok) {
                mark_x_slot(v, next_va, &w2);
                if (keeper && keeper != v)
                    mark_x_slot(keeper, next_va, &w2);
            } else {
                missed_x_mark = true;
            }
        }
    }
    bool retry_translation = missed_x_mark;
    if (smp) {
        // The host read tables with nothing protecting them, and a frame's mark may have gone since. From here a store or remap finds this block, and anything earlier
        // shows now: look again, and if it moved or the frame needed marking again, what was translated may be stale.
        Walk now = x86_walk(c->cr3, rip, fetch_access, true);
        bool moved = !now.ok || (now.gpa & ~0xfffULL) != (tr_f0 & ~1ULL);
        if (tr_f1) { // a block that runs onto the next page
            Walk next = x86_walk(c->cr3, next_va, fetch_access, true);
            moved = moved || !next.ok || (next.gpa & ~0xfffULL) != (tr_f1 & ~1ULL);
        }
        retry_translation = retry_translation || newly_code || moved;
    }
    if (retry_translation) {
        mon_unlock();
        c->req_a[1] = KILL_STORE;
        c->req_a[2] = 4096u;
        c->req_a[3] = ~0u;
        c->req_a[0] = tr_f0 & ~1ULL;
        hostcall(HC_SMC);
        if (tr_f1 & 1) {
            c->req_a[0] = tr_f1 & ~1ULL;
            c->req_a[2] = 4096u;
            c->req_a[3] = ~0u;
            hostcall(HC_SMC);
        }
        reset_all_return_stacks();
        // Over again, unless another vCPU keeps storing to this frame, as with code and busy data on one page. Then one instruction, from a one-off block no store can take
        // away, is progress however often that happens.
        site = 0;
        kind = 0;
        single = ++attempts >= 8;
        goto again;
    }
    if (!tr_f1 && (shared >= 0 || (c->cpl == 0 && (rip >> 47))))
        cache_shared_domain(rip, tr_arm, &w, shared);
    mon_unlock();
    return tr_arm;
}

// ---- Page-table writes ----


static inline void mmu_xmark_zap(u64 old, u32 view) {
    if (c->profile_mmu_observations && zap_why < KILL_KINDS)
        c->stat_mmu_xmark_zaps[zap_why * 4 + (views[view].keeper != 0) * 2 + (old & 1)]++;
}

#define in_zap_table (me->in_zap_table_local)

static void inv_batch_flush(void) {
    if (!c->inv_count)
        return;
    hostcall(HC_VIEW_INVALIDATE_BATCH);
    c->inv_count = 0;
    reset_all_return_stacks();
}

static void inv_batch_queue(u32 view, u64 va, u32 why, bool unmoved, bool keeper) {
    u32 n = c->inv_count;
    if (n >= INV_BATCH_MAX) {
        inv_batch_flush();
        n = 0;
    }
    c->inv_va[n] = va;
    c->inv_meta[n] = (u64)(view & 0xffffu) | ((u64)(why & 0xffu) << 16) | ((u64)(unmoved ? 1u : 0u) << 24) | ((u64)(keeper ? 1u : 0u) << 25);
    c->inv_count = n + 1;
}

static void zap_entry(u64 *e, const ShadowDesc *d) {
    u64 v = *e;
    if (!v)
        return;
    if (d->level == 0 && (v & 1) && (v & PTE_CONT) && !evicting && !in_zap_table) {
        break_cont_group(e, d, true);
        return;
    }
    *e = 0;
    if (d->level == 0) {
        u64 va = pte_va(e, d);
        if (v & 1) {
            if ((v & AP_RO) == AP_RW && (v & PTE_ADDR) < c->ram_size)
                rmap_remove(v & PTE_ADDR, e);
            if (!evicting && !in_zap_table)
                tlbi_va(view_asid(d->view), va);
        }
        if (v & PTE_X_MARK)
            desc[pool_index(e)].xmark_count--;
        if ((v & PTE_X_MARK) && !evicting) {
            mmu_xmark_zap(v, d->view);
            walk_any_tables = true;
            u32 vmode = views[d->view].cpl;
            u8 wmode = !(vmode & 8u) ? 0u : ((vmode & 16u) ? 1u : 2u);
            Walk now = (v & 1) ? x86_walk_mode(views[d->view].cr3, va, 0, false, wmode) : (Walk){0};
            walk_any_tables = false;
            bool unmoved = now.ok && (now.gpa & ~0xfffULL) == (v & PTE_ADDR);
            if (!unmoved && (v & 1) && is_ram(v & PTE_ADDR)) {
                u32 old_fr = (u32)((v & PTE_ADDR) >> 12);
                if (__atomic_load_n(&page_info[old_fr], __ATOMIC_ACQUIRE) & PI_HOT_SMC) {
                    __atomic_fetch_and(&page_info[old_fr], (u8)~PI_HOT_SMC, __ATOMIC_RELEASE);
                    smc_hits[old_fr] = 0;
                }
            }
            inv_batch_queue(d->view, va, zap_why, unmoved, views[d->view].keeper || !c->share_user);
            if (!smp || !me->lock_depth)
                inv_batch_flush();
        }
    } else if (d->level == 1 && is_block_desc(v)) {
        if ((v & AP_RO) == AP_RW && (v & PTE_ADDR) < c->ram_size)
            rmap2m_remove(v & PTE_ADDR, e);
        if (!evicting && !in_zap_table)
            tlbi_va(view_asid(d->view), pte_va(e, d));
    } else if (is_table_desc(v)) {
        View *vv = &views[d->view];
        bool kernel_slot = (vv->cpl & 3) == 0 && d->level == 3 && (((u64)e & 0xfff) >> 3) >= 256;
        bool compat_parent = false;
        // Follow the actual shared-table edge, not every low-address parent
        // mutation. XNU's based copy windows change unrelated kernel mappings
        // constantly; forgetting all translations there defeats kernel sharing.
        // Higher-level removal visits these level-1 edges through zap_table.
        if (d->level == 1 && views[d->view].sees_shared && !evicting &&
            (views[d->view].cpl & 4) && pte_va(e, d) < (1ULL << 32)) {
            const ShadowDesc *child = &desc[pool_index((void *)IPA_TO_VA(v & PTE_ADDR))];
            u64 domain = engine_shared_compat_domain(pte_va(e, d), child->guest_table);
            if (!(views[d->view].cpl & 3))
                domain |= SHARED_COMPAT_KERNEL;
            for (u32 i = 0; i < c0->shared_dir_count; i++) {
                if (c0->shared_dirs[i] == domain) {
                    compat_parent = true;
                    break;
                }
            }
        }
        bool user_parent = (d->level == 1 || d->level == 2) &&
                           pte_va(e, d) >= SHARED_USER_BASE && pte_va(e, d) < SHARED_USER_END;
        if ((kernel_slot || compat_parent || user_parent) && views[d->view].sees_shared && !evicting) { // what its lookups mean may have changed
            view_shared_slots_clear(d->view);
            __atomic_add_fetch(&vv->rs_gen, 1u, __ATOMIC_RELEASE);
            views[d->view].sees_shared = 0;
            // Publish new generation BEFORE HC_VIEW_FORGET so any vCPU switching into d->view concurrently either
            // observes the new fex_view_gen in view_switch or is seen in vc_ctx->view by fex_l1_clear_view.
            __atomic_store_n(&fex_view_gen[d->view], __atomic_add_fetch(&fex_gen_seq, 1, __ATOMIC_ACQ_REL), __ATOMIC_SEQ_CST);
            c->req_a[0] = d->view;
            hostcall(HC_VIEW_FORGET);
            reset_all_return_stacks(); // a return needs no lookup, and it could land on one of those blocks
        }
        zap_table(pool_index((void *)IPA_TO_VA(v & PTE_ADDR)));
    }
}

static void zap_table(u32 idx) {
    LOCK_REQUIRED();
    ShadowDesc *d = &desc[idx];
    u64 *t = pool_page(idx);
    bool prev_in_zap = in_zap_table;
    bool had_leaf = false;
    bool batch_tlbi = !(c->hugepages_disabled & 8u);
    if (batch_tlbi)
        in_zap_table = true;
    for (int i = 0; i < 512; i++) {
        if (d->level == 3 && !d->va_base && (u64)i == ((PRIV_VA >> 39) & 0x1ff))
            continue; // the private slots of root0 are not shadows; root1 slots 480/482 are real kernel mappings
        if (d->level == 3 && !d->va_base && (u64)i == ((RAM_ALIAS_VA >> 39) & 0x1ff))
            continue;
        if (t[i]) {
            if (d->level == 0 || (d->level == 1 && is_block_desc(t[i])))
                had_leaf = true;
            zap_entry(&t[i], d);
        }
    }
    in_zap_table = prev_in_zap;
    // Ensure no core retains a stale TLB/walk entry pointing into this page before reusing slot 0 for pool_free_head.
    if (batch_tlbi && !evicting && had_leaf)
        __asm__ volatile("dsb ishst\n tlbi aside1is, %0\n dsb ish\n isb" : : "r"((u64)view_asid(d->view) << 48));
    if (d->guest_table != ~0ULL && d->guest_table < c->ram_size) {
        u32 *link = &mirror_head[d->guest_table >> 12];
        while (*link) {
            if (*link == idx + 1) {
                *link = d->next_mirror;
                break;
            }
            link = &desc[*link - 1].next_mirror;
        }
        d->guest_table = ~0ULL;
        d->next_mirror = 0;
    }

    *(u32 *)t = pool_free_head;
    pool_free_head = idx + 1;
    pool_free_count++;
    __asm__ volatile("dsb ishst");
}

// A guest wrote a tracked table: drop every shadow entry that mirrors the slot. The next access refaults and refills.
// A frame written many times with no walk through it in between has stopped being a page table (a freed one reused as data, say). Unshadow
// it, or every store to it would trap for as long as the frame lives.
#define PT_FLOOD_WRITES 64u
static inline u32 pt_flood_threshold(const ShadowDesc *d, bool nobody_home, bool is_wide_zero) {
    (void)nobody_home;
    (void)is_wide_zero;
    return c->hybrid && d->level == 0 && d->xmark_count ? 128u : PT_FLOOD_WRITES;
}
static inline bool pt_flood_decision_ex(ShadowDesc *d, bool nobody_home, bool is_wide_zero) {
    if (!(d->level < 3 && d->parent))
        return false;
    u32 limit = pt_flood_threshold(d, nobody_home, is_wide_zero);
    bool threshold = ++d->writes > limit; // Preserves u32 increment and wrap.
    if (c->keeper_inactive_guard && nobody_home && views[d->view].keeper) {
        if (!threshold) {
            c->stat_keeper_inactive_suppressed++;
            return false; // Keep tracking: the caller still zaps the written slot, including all affected execute marks.
        }
        c->stat_keeper_inactive_threshold_fallbacks++;
    }
    u32 nh_limit = c->hybrid && d->level == 0 && d->xmark_count ? 32u : c->nobody_home_flood_writes;
    if (nobody_home && !views[d->view].keeper && nh_limit && d->writes <= nh_limit)
        return false;
    if (!(threshold || nobody_home))
        return false;
    if (c->profile_mmu_observations) {
        u32 cause = threshold ? (nobody_home ? 2 : 0) : 1;
        c->stat_mmu_flood_decisions[cause * 2 + (views[d->view].keeper != 0)]++;
    }
    return true;
}
static inline bool pt_flood_decision(ShadowDesc *d, bool nobody_home) {
    return pt_flood_decision_ex(d, nobody_home, false);
}

#define X_ARCH_UPPER (X_P | X_RW | X_US | X_PS | X_NX | X_ADDR)
#define X_ARCH_LEAF  (X_P | X_RW | X_US | X_D  | X_NX | X_ADDR)
#define X_ARCH_ALL   (X_P | X_RW | X_US | X_D  | X_PS | X_NX | X_ADDR)
static inline bool shadow_desc_nobody_home(const ShadowDesc *d) {
    bool v_leg32 = (views[d->view].cpl & 8u) != 0;
    bool is_user_va = v_leg32 ? (d->va_base < 0x80000000ULL) : ((d->va_base >> 47) == 0);
    return d->view != c->view && is_user_va && !view_pinned(d->view);
}

static void root_untrack(u32 fr) {
    for (u32 it = mirror_head[fr]; it; it = desc[it - 1].next_mirror) {
        const ShadowDesc *md = &desc[it - 1];
        if (md->level != 3 || (views[md->view].cpl & 24u) != 0)
            return;
    }
    zap_why = KILL_PT_FLOOD;
    for (u32 it = mirror_head[fr]; it; it = desc[it - 1].next_mirror) {
        ShadowDesc *md = &desc[it - 1];
        u64 *t = pool_page(it - 1);
        bool zapped = false;
        for (u32 i = 0; i < 512; i++) {
            if (!t[i])
                continue;
            if (!md->va_base && (i == ((PRIV_VA >> 39) & 0x1ff) || i == ((RAM_ALIAS_VA >> 39) & 0x1ff)))
                continue;
            zap_entry(&t[i], md);
            zapped = true;
        }
        md->writes = 0;
        if (zapped)
            __asm__ volatile("dsb ishst\n tlbi aside1is, %0\n dsb ish\n isb" : : "r"((u64)view_asid(md->view) << 48));
    }
    zap_why = KILL_PT_LEAF;
    c->stat_pt_unshadow++;
    __atomic_fetch_and(&page_info[fr], (u8)~PI_PT, __ATOMIC_RELEASE);
}

// The guest clearing Accessed is a change like any other: after its TLB flush the next access must set the bit again, and a shadow
// entry left in place never would. Windows moves a live kernel stack page this way (MiSwapStackPageNoDpc): clear A, flush, copy the
// page, then swap the PTE only if A is still clear. With the bit lost, the thread runs on in the old page and its writes are gone.
static inline bool pte_a_cleared(u64 old, u64 next) { return (old & X_A) && !(next & X_A); }
static inline bool pte_arch_same(u64 old_val, u64 next_val, u32 lvl) {
    if (!(old_val & X_P) && !(next_val & X_P))
        return true;
    u64 mask = lvl == 0u ? (X_P | X_RW | X_US | X_NX | X_ADDR) : (X_P | X_RW | X_US | X_PS | X_NX | X_ADDR);
    if (lvl == 0u || (old_val & X_PS))
        mask |= X_D;
    if (((old_val ^ next_val) & mask) != 0)
        return false;
    // Reject X_A 1->0 (working-set aging) so future accesses fault back to EL1 and re-set X_A.
    return !((old_val & X_A) && !(next_val & X_A));
}

// Downgrades all writable (AP_RW) shadow data mappings under a higher-level entry to AP_RO
// without disturbing PTE_X_MARK or invalidating translated code blocks. Used when a live
// higher-level guest PT entry clears X_RW (1->0) or a 2 MiB/1 GiB PS=1 entry clears X_D (1->0)
// while preserving (X_P | X_US | X_PS | X_NX | X_ADDR) and X_A (never downgrades on X_A 1->0).
static bool downgrade_table_rw(u32 idx) {
    ShadowDesc *d = &desc[idx];
    u64 *t = pool_page(idx);
    bool changed = false;
    if (d->level == 0) {
        for (int i = 0; i < 512; i += 4) {
            if ((t[i] | t[i + 1] | t[i + 2] | t[i + 3]) == 0)
                continue;
            for (int k = 0; k < 4; k++) {
                u64 sv = t[i + k];
                if ((sv & 1) && (sv & AP_RO) == AP_RW) {
                    if (sv & PTE_CONT) {
                        break_cont_group(&t[i + k], d, true);
                        changed = true;
                    } else {
                        if ((sv & PTE_ADDR) < c->ram_size)
                            rmap_remove(sv & PTE_ADDR, &t[i + k]);
                        t[i + k] = sv | AP_RO;
                        changed = true;
                    }
                }
            }
        }
        return changed;
    }
    for (int i = 0; i < 512; i++) {
        u64 sv = t[i];
        if (!sv)
            continue;
        if (d->level == 1 && is_block_desc(sv)) {
            if ((sv & AP_RO) == AP_RW) {
                if ((sv & PTE_ADDR) < c->ram_size)
                    rmap2m_remove(sv & PTE_ADDR, &t[i]);
                t[i] = sv | AP_RO;
                changed = true;
            }
        } else if (is_table_desc(sv)) {
            if (downgrade_table_rw(pool_index((void *)IPA_TO_VA(sv & PTE_ADDR))))
                changed = true;
        }
    }
    return changed;
}

static void downgrade_entry_rw(u64 *e, const ShadowDesc *d) {
    u64 v = *e;
    if (d->level == 1 && is_block_desc(v)) {
        if ((v & AP_RO) == AP_RW) {
            if ((v & PTE_ADDR) < c->ram_size)
                rmap2m_remove(v & PTE_ADDR, e);
            *e = v | AP_RO;
            tlbi_va(view_asid(d->view), pte_va(e, d));
        }
        return;
    }
    if (is_table_desc(v)) {
        if (downgrade_table_rw(pool_index((void *)IPA_TO_VA(v & PTE_ADDR)))) {
            __asm__ volatile("dsb ishst\n tlbi aside1is, %0\n dsb ish\n isb"
                             : : "r"((u64)view_asid(d->view) << 48) : "memory");
        }
    }
}

// Classifies a higher-level (level 1=PD, 2=PDPT, 3=PML4) guest PT slot mutation:
//   0: live-to-live preserved (same64 / sw bits / X_A 0->1 / non-leaf X_D / X_RW 0->1)
//   1: live-to-live RW-clear or 2M/1G PS=1 D-clear (needs AP_RW->AP_RO downgrade only)
//   2: live-to-live PFN/ADDR changed
//   3: live-to-live PS changed (2M/1G split or collapse)
//   4: live-to-live US, NX, or X_A 1->0 (PR #9 working-set aging: MUST full-zap!)
//   5: present -> non-present
//   6: unknown old value
static inline u32 classify_high_pt_write(u32 level, bool has_vals, u64 old_val, u64 next_val) {
    if (!has_vals)
        return 6u;
    if (!(next_val & X_P))
        return 5u;
    if (!(old_val & X_P))
        return 2u;
    u64 diff = old_val ^ next_val;
    if (diff & X_ADDR)
        return 2u;
    if (diff & X_PS)
        return 3u;
    if ((diff & (X_US | X_NX)) || ((old_val & X_A) && !(next_val & X_A)))
        return 4u;
    bool rw_cleared = ((old_val & X_RW) != 0) && ((next_val & X_RW) == 0);
    bool is_leaf_ps = (level == 1u || level == 2u) && ((next_val & X_PS) != 0);
    bool dirty_cleared = is_leaf_ps && ((old_val & X_D) != 0) && ((next_val & X_D) == 0);
    return (rw_cleared || dirty_cleared) ? 1u : 0u;
}

// When a vCPU in a 32-bit kernel (compatibility mode or PAE32, CPL 0) clears a present page-directory-pointer entry
// (1 GB) of its own active address space, keep that entry for its own walks and in its own view until the next CR0,
// CR3, CR4, INVLPG, or INVPCID (emulating TLB persistence while awaiting CR3 swap); see NF/VirtualIntelMacOnAppleSilicon@21f1bf68.
static void pt_retain_forget(u64 gpa_slot) {
    for (u32 k = 0; k < me->retain_n; k++)
        if (me->retain_slot[k] == gpa_slot) {
            me->retain_n--;
            me->retain_slot[k] = me->retain_slot[me->retain_n];
            me->retain_val[k] = me->retain_val[me->retain_n];
            return;
        }
}
static bool pt_retain_begin(u64 gpa_slot, bool has_old_next, u64 old) {
    u64 root = cr3_key(c->cr3);
    // Keep an already-retained non-present PDPTE when the guest writes zero to it again.
    if (me->retain_n) {
        for (u32 k = 0; k < me->retain_n; k++) {
            if (me->retain_slot[k] == gpa_slot) {
                if (!smp && c->hybrid && c->compat && c->cpl == 0 && me->retain_cr3 == root && is_ram(gpa_slot))
                    return true;
                pt_retain_forget(gpa_slot);
                break;
            }
        }
    }
    // Under SMP, views are shared by (CR3, mode); skipping invalidation would expose stale entries to other vCPUs.
    if (!has_old_next || smp || !c->hybrid || !c->compat || c->cpl != 0 || !(old & X_P) || (old & X_PS) || !is_ram(gpa_slot))
        return false;
    if (__atomic_load_n((u64 *)RAM(gpa_slot), __ATOMIC_RELAXED) & X_P)
        return false;
    if (me->retain_n == 4 || (me->retain_n && me->retain_cr3 != root))
        return false;
    u32 fr = (u32)(gpa_slot >> 12), i = (u32)((gpa_slot & 0xfff) >> 3);
    bool mine = false;
    if (is_pae32()) {
        View *cv = &views[c->view];
        if (cv->root0 && ((u64 *)cv->root0)[0] && gpa_slot >= cv->cr3 && gpa_slot < cv->cr3 + 32ULL) {
            for (u32 it = mirror_head[fr]; it && !mine; it = desc[it - 1].next_mirror)
                mine = desc[it - 1].view == c->view && desc[it - 1].level == 3;
        }
    } else {
        for (u32 it = mirror_head[fr]; it && !mine; it = desc[it - 1].next_mirror)
            mine = desc[it - 1].view == c->view && desc[it - 1].level == 2 && (pool_page(it - 1)[i] & 1);
    }
    if (!mine)
        return false;
    me->retain_cr3 = root;
    me->retain_slot[me->retain_n] = gpa_slot;
    me->retain_val[me->retain_n++] = old;
    return true;
}
static void pt_slot_changed(u64 gpa_slot);
// The CR0, CR3 or CR4 write, INVLPG/INVPCID, or host resync that ends what a TLB would have kept.
static void pt_retain_release(void) {
    if (!me->retain_n)
        return;
    u64 slots[4];
    u32 n = me->retain_n;
    for (u32 k = 0; k < n; k++)
        slots[k] = me->retain_slot[k];
    me->retain_n = 0;
    mon_lock();
    for (u32 k = 0; k < n; k++)
        pt_slot_changed(slots[k]);
    mon_unlock();
}

static void pt_slot_changed_impl(u64 gpa_slot, bool same64, bool has_old_next, u64 old_val, u64 next_val) {
    bool retain = (has_old_next || me->retain_n) && pt_retain_begin(gpa_slot, has_old_next, old_val);
    u32 fr = (u32)(gpa_slot >> 12), i = (u32)((gpa_slot & 0xfff) >> 3);
    bool populate_present = has_old_next && !(old_val & X_P) && (next_val & X_P) &&
                            ((next_val & X_ADDR) >= 0x1000ULL) && ((next_val & X_ADDR) < c->ram_size);
    zap_why = KILL_PT_LEAF;
    for (u32 it = mirror_head[fr], next; it; it = next) {
        ShadowDesc *d = &desc[it - 1];
        u64 *t = pool_page(it - 1);
        next = d->next_mirror;
        u32 vmode = views[d->view].cpl;
        bool v_pae32 = (vmode & 24u) == 24u;
        bool v_nonpae32 = (vmode & 24u) == 8u;
        // Retain only the current view's PDPTE mirror layer so recursive mappings never resurrect cleared PDEs/PTEs.
        if (retain && !v_nonpae32 && d->view == c->view && d->level == (v_pae32 ? 3 : 2))
            continue;
        if (v_nonpae32) {
            // An 8-byte gpa_slot covers two adjacent 4-byte guest entries k0 and k0+1 (both share the same half/quad).
            u32 k0 = (u32)(((gpa_slot & 0xfffULL) >> 2) & ~1ULL);
            if (d->level == 0 && (k0 >> 9) != ((d->va_base >> 21) & 1u))
                continue;
            if (d->level == 1 && (k0 >> 8) != ((d->va_base >> 30) & 3u))
                continue;
        }
        if (!v_nonpae32 && !(v_pae32 && d->level == 3) && has_old_next &&
            pte_arch_same(old_val, next_val, d->level)) {
            if (d->level >= 1u && d->level <= 3u)
                c->stat_pt_high_class[d->level - 1u][0]++;
            c->stat_pt_sw_lockfree++;
            continue;
        }
        // Live-to-live non-exec-changing writes on higher-level (L1=PD, L2=PDPT) entries preserve
        // shadow tables and PTE_X_MARK (downgrading AP_RW->AP_RO only when X_RW or PS=1 X_D clears)
        // before pt_flood_decision. X_A 1->0 returns class 4 and falls through to full zap (PR #9).
        if (!v_nonpae32 && (d->level == 1u || d->level == 2u) && t[i] && has_old_next) {
            u32 hcls = classify_high_pt_write(d->level, true, old_val, next_val);
            if (hcls <= 1u) {
                c->stat_pt_high_class[d->level - 1u][hcls]++;
                if (hcls == 1u)
                    downgrade_entry_rw(&t[i], d);
                continue;
            }
        }
        // A user table of an address space no vCPU is in: it is being torn down or its frame reused, and every store would trap. It refills if that address space ever runs.
        bool nobody_home = shadow_desc_nobody_home(d);
        bool skip_flood = !v_nonpae32 && populate_present && !nobody_home;
        if (!skip_flood && pt_flood_decision(d, nobody_home)) {
            u64 *parent = d->parent;
            ShadowDesc pd = desc[pool_index(parent)];
            u32 view = d->view;
            c->stat_pt_unshadow++;
            zap_why = KILL_PT_FLOOD;
            if (is_table_desc(*parent) && (*parent & PTE_ADDR) == VA_TO_IPA((u64)t))
                zap_entry(parent, &pd);
            else
                zap_table(it - 1);
            zap_why = KILL_PT_LEAF;
            __asm__ volatile("dsb ishst\n tlbi aside1is, %0\n dsb ish\n isb" : : "r"((u64)view_asid(view) << 48));
            next = mirror_head[fr]; // the list changed; anything still on it restarts, each has a bounded counter
            if (!next)
                __atomic_fetch_and(&page_info[fr], (u8)~PI_PT, __ATOMIC_RELEASE);
            continue;
        }
        if (d->level == 3) {
            View *v = &views[d->view];
            if (v_pae32) {
                if (d->va_base == 0 && gpa_slot >= v->cr3 && gpa_slot < v->cr3 + 32ULL) {
                    u64 *r = (u64 *)v->root0;
                    if (r[0]) {
                        ShadowDesc rd = *d;
                        rd.level = 3;
                        zap_why = KILL_PT_TABLE;
                        zap_entry(&r[0], &rd);
                        zap_why = KILL_PT_LEAF;
                        __asm__ volatile("dsb ishst\n tlbi aside1is, %0\n dsb ish\n isb" : : "r"((u64)view_asid(d->view) << 48));
                        next = d->next_mirror;
                    }
                }
                continue;
            }
            if (v_nonpae32)
                continue; // PD is mirrored at level == 1 (1 GiB quads)
            // The user half of a root going to zero with nobody in it: the address space is gone and its frame is being cleared, one trap per slot. It rebuilds if it was not gone.
            if (nobody_home && i < 256 && !*(u64 *)RAM((u64)fr << 12 | (u64)i << 3) && !v->keeper) {
                view_drop(d->view);
                zap_why = KILL_PT_LEAF;
                next = mirror_head[fr];
                if (!next)
                    __atomic_fetch_and(&page_info[fr], (u8)~PI_PT, __ATOMIC_RELEASE);
                continue;
            }
            if ((i < 256) != (d->va_base == 0))
                continue;
            u64 *r = (i < 256) ? (u64 *)v->root0 : (u64 *)v->root1;
            if (r[i]) {
                ShadowDesc rd = *d;
                rd.level = 3;
                u32 hcls = classify_high_pt_write(3u, has_old_next, old_val, next_val);
                if (hcls <= 1u) {
                    c->stat_pt_high_class[2][hcls]++;
                    if (hcls == 1u)
                        downgrade_entry_rw(&r[i], &rd);
                    continue;
                }
                if (++d->writes > PT_FLOOD_WRITES) {
                    root_untrack(fr);
                    if (!(__atomic_load_n(&page_info[fr], __ATOMIC_ACQUIRE) & PI_PT))
                        break;
                }
                c->stat_pt_high_class[2][hcls]++;
                zap_why = KILL_PT_TABLE;
                zap_entry(&r[i], &rd);
                zap_why = KILL_PT_LEAF;
                __asm__ volatile("dsb ishst\n tlbi aside1is, %0\n dsb ish\n isb" : : "r"((u64)view_asid(d->view) << 48));
                next = d->next_mirror;
            } else if (++d->writes > PT_FLOOD_WRITES) {
                root_untrack(fr);
                if (!(__atomic_load_n(&page_info[fr], __ATOMIC_ACQUIRE) & PI_PT))
                    break;
            }
            continue;
        }
        if (v_nonpae32) {
            u32 k0 = (u32)(((gpa_slot & 0xfffULL) >> 2) & ~1ULL);
            if (d->level == 0) {
                u32 half = (u32)((d->va_base >> 21) & 1u);
                for (u32 k = k0; k <= k0 + 1u; k++) {
                    if ((k >> 9) == half) {
                        u32 s = k & 511u;
                        if (t[s]) {
                            zap_why = KILL_PT_LEAF;
                            zap_entry(&t[s], d);
                        }
                    }
                }
            } else if (d->level == 1) {
                u32 quad = (u32)((d->va_base >> 30) & 3u);
                bool zapped = false;
                for (u32 k = k0; k <= k0 + 1u; k++) {
                    if ((k >> 8) == quad) {
                        u32 base_s = (k & 255u) * 2u;
                        for (u32 sub = 0; sub < 2u; sub++) {
                            if (t[base_s + sub]) {
                                zap_why = KILL_PT_TABLE;
                                zap_entry(&t[base_s + sub], d);
                                zapped = true;
                            }
                        }
                    }
                }
                if (zapped) {
                    zap_why = KILL_PT_LEAF;
                    __asm__ volatile("dsb ishst\n tlbi aside1is, %0\n dsb ish\n isb" : : "r"((u64)view_asid(d->view) << 48));
                    c->stat_pt_writes_zap++;
                    next = d->next_mirror;
                }
            }
            continue;
        }
        if (t[i]) {
            // Only an exact pre-store value returned by the opt-in aligned64
            // atomic exchange supplies this witness. Still run every flood,
            // root-retirement and higher-level action above/as before: repeated
            // identical stores may be a freed table being overwritten as data.
            if (same64 && d->level == 0) {
                c->stat_pte_same64_leaf_skips++;
                if (t[i] & PTE_X_MARK)
                    c->stat_pte_same64_xmark_skips++;
                continue;
            }
            bool table = d->level > 0;
            if (table && d->level <= 2u) {
                u32 hcls = classify_high_pt_write(d->level, has_old_next, old_val, next_val);
                c->stat_pt_high_class[d->level - 1u][hcls]++;
            }
            zap_why = table ? KILL_PT_TABLE : KILL_PT_LEAF;
            zap_entry(&t[i], d);
            if (table) {
                __asm__ volatile("dsb ishst\n tlbi aside1is, %0\n dsb ish\n isb" : : "r"((u64)view_asid(d->view) << 48));
                c->stat_pt_writes_zap++;
                next = d->next_mirror;
            }
        }
    }
}

// All legacy callers retain their original invalidation and retirement behavior.
static void pt_slot_changed(u64 gpa_slot) { pt_slot_changed_impl(gpa_slot, false, false, 0, 0); }

// ---- ARM load and store decode, for the forms the translator emits ----
typedef struct {
    u8 bytes, rt, rn;
    bool load, sign, sign32, writeback;
    i64 wb_delta;
} ArmAccess;

static bool arm_decode(u32 w, ArmAccess *a) {
    if ((w & 0x3F000000u) != 0x38000000u && (w & 0x3F000000u) != 0x39000000u)
        return false; // bit 26 set is SIMD; pairs and exclusives live elsewhere
    u32 opc = (w >> 22) & 3, size = w >> 30;
    a->bytes = (u8)(1u << size);
    a->rt = w & 31;
    a->rn = (w >> 5) & 31;
    a->load = opc != 0;
    a->sign = opc >= 2;
    a->sign32 = opc == 3;
    a->writeback = false;
    a->wb_delta = 0;
    if (w & (1u << 24))
        return true; // unsigned immediate
    if (w & (1u << 21)) {
        // Atomics share this space with register offset: only option bits 10 = 2 means a register offset.
        return ((w >> 10) & 3) == 2;
    }
    u32 kind = (w >> 10) & 3;
    if (kind == 2)
        return false; // unprivileged forms are never emitted
    if (kind != 0) {
        a->writeback = true;
        a->wb_delta = (i64)(int32_t)(w << 11) >> 23;
    }
    return true;
}

// Finishes an emulated access: load value into the register, writeback, skip the word.
static void arm_finish(const ArmAccess *a, u64 r) {
    if (a->load && a->rt != 31) {
        if (a->sign) {
            u32 bits = a->bytes * 8u;
            r = (u64)((i64)(r << (64 - bits)) >> (64 - bits));
            if (a->sign32)
                r &= 0xffffffffULL;
        }
        c->x[a->rt] = r;
    }
    if (a->writeback)
        c->x[a->rn] += (u64)a->wb_delta;
    c->elr += 4;
}

// When only the second page refuses a split access, FAR is that page's start, so FAR can't say whether an access is split: work out its real address.
static u64 arm_address(u32 w, const ArmAccess *a) {
    u64 ea = c->x[a->rn]; // rn is never sp: the translator reaches guest memory through general registers
    if (w & (1u << 24)) {
        ea += (u64)((w >> 10) & 0xfff) << (w >> 30);
    } else if (w & (1u << 21)) {
        u32 rm = (w >> 16) & 31, option = (w >> 13) & 7;
        u64 off = rm == 31 ? 0 : c->x[rm];
        if (option == 2)
            off = (u32)off;
        else if (option == 6)
            off = (u64)(i64)(int32_t)off;
        ea += (w & (1u << 12)) ? off << (w >> 30) : off;
    } else if (((w >> 10) & 3) != 1) { // post-index accesses the base as it stands
        ea += (u64)((i64)(int32_t)(w << 11) >> 23);
    }
    return ea;
}
static bool arm_splits(u64 ea, const ArmAccess *a) { return (ea & 0xfff) + a->bytes > 4096; }

static bool is_ram(u64 gpa);
static void pt_slot_changed(u64 gpa);

// A store across a page boundary with a tracked frame on either side. Boots do hundreds of these, mostly file data landing on frames once
// used as tables. Both pages are checked first, so a fault leaves memory as it was.
static void pt_split_store(u64 ea, const ArmAccess *a, u64 val) {
    u64 here = rip_here(c->elr), second = (ea | 0xfff) + 1;
    u32 access = 2 | (c->cpl == 3 ? 4 : 0), first = 4096 - (u32)(ea & 0xfff);
    Walk w1 = x86_walk(c->cr3, ea, access, true);
    if (w1.ok) {
        Walk w2 = x86_walk(c->cr3, second, access, true);
        if (w2.ok && is_ram(w1.gpa) && is_ram(w2.gpa) && !((page_info[w1.gpa >> 12] | page_info[w2.gpa >> 12]) & PI_CODE)) {
            memcpy(RAM(w1.gpa), &val, first);
            memcpy(RAM(w2.gpa), (u8 *)&val + first, a->bytes - first);
            if (page_info[w1.gpa >> 12] & PI_PT)
                pt_slot_changed(w1.gpa & ~7ULL);
            if (page_info[w2.gpa >> 12] & PI_PT)
                pt_slot_changed(w2.gpa & ~7ULL);
            arm_finish(a, 0);
            return;
        }
        if (!w2.ok && w2.fault_err != ~0u) {
            raise_pf(second, w2.fault_err, here);
            return;
        }
    } else if (w1.fault_err != ~0u) {
        raise_pf(ea, w1.fault_err, here);
        return;
    }
    stop(STOP_UNSUPPORTED, here, 5, ea, c->esr); // code on one side, a device or a non-canonical address: TCG has the whole of it
}

static void pt_write_range(u64 gpa, const u8 *buf, u32 len) {
    while (len > 0) {
        u32 off = (u32)(gpa & 7ULL);
        u32 chunk = 8u - off;
        if (chunk > len)
            chunk = len;
        if (off == 0 && chunk == 8u) {
            u64 val;
            memcpy(&val, buf, 8);
            u64 old = __atomic_exchange_n((u64 *)RAM(gpa), val, __ATOMIC_SEQ_CST);
            if (__atomic_load_n(&page_info[gpa >> 12], __ATOMIC_ACQUIRE) & PI_PT)
                pt_slot_changed_impl(gpa, false, true, old, val);
        } else {
            memcpy(RAM(gpa), buf, chunk);
            if (__atomic_load_n(&page_info[gpa >> 12], __ATOMIC_ACQUIRE) & PI_PT)
                pt_slot_changed(gpa & ~7ULL);
        }
        gpa += chunk;
        buf += chunk;
        len -= chunk;
    }
}

// Decodes wide/SIMD ARM64 stores (GPR STP 8/16B, SIMD STR B/H/S/D/Q 1..16B, SIMD STP S/D/Q 8/16/32B).
// Shared by concurrent mon_read_lock L0 fast path and exclusive mon_lock fallback.
static bool decode_pt_wide_store(u32 word, u64 far, u8 buf[32], u32 *out_total, u64 *out_ea,
                                 u32 *out_rn, bool *out_wb, i64 *out_wb_delta, bool *out_all_zero) {
    u32 total = 0;
    u32 rn = (word >> 5) & 31u;
    if (rn == 31u)
        return false;
    u64 ea = 0;
    bool writeback = false;
    i64 wb_delta = 0;

    if ((word & 0x7E400000u) == 0x28000000u) {
        // GPR STP / STNP (32-bit W = 8B, 64-bit X = 16B)
        u32 sf = word >> 31;
        u32 elem = sf ? 8u : 4u;
        u32 mode = (word >> 23) & 3u;
        i64 imm = (i64)((int32_t)(word << 10) >> 25) * (i64)elem;
        ea = c->x[rn] + (mode == 1u ? 0 : (u64)imm);
        if (mode == 1u || mode == 3u) {
            writeback = true;
            wb_delta = imm;
        }
        u32 rt1 = word & 31u, rt2 = (word >> 10) & 31u;
        u64 v1 = rt1 == 31u ? 0 : c->x[rt1];
        u64 v2 = rt2 == 31u ? 0 : c->x[rt2];
        if (sf) {
            memcpy(buf, &v1, 8);
            memcpy(buf + 8, &v2, 8);
            total = 16u;
        } else {
            u32 w1 = (u32)v1, w2 = (u32)v2;
            memcpy(buf, &w1, 4);
            memcpy(buf + 4, &w2, 4);
            total = 8u;
        }
    } else if ((word & 0x3E400000u) == 0x2C000000u) {
        // SIMD/FP STP / STNP (S = 8B, D = 16B, Q = 32B VSTP128)
        u32 opc = word >> 30;
        if (opc == 3u)
            return false;
        u32 elem = 4u << opc;
        u32 mode = (word >> 23) & 3u;
        i64 imm = (i64)((int32_t)(word << 10) >> 25) * (i64)elem;
        ea = c->x[rn] + (mode == 1u ? 0 : (u64)imm);
        if (mode == 1u || mode == 3u) {
            writeback = true;
            wb_delta = imm;
        }
        u32 rt1 = word & 31u, rt2 = (word >> 10) & 31u;
        u64 vregs[32][2] __attribute__((aligned(16)));
        mon_fp_save_all(vregs);
        memcpy(buf, vregs[rt1], elem);
        memcpy(buf + elem, vregs[rt2], elem);
        total = elem * 2u;
    } else if ((word & 0x3F000000u) == 0x3C000000u || (word & 0x3F000000u) == 0x3D000000u) {
        // SIMD/FP STR / STUR (B=1B, H=2B, S=4B, D=8B, Q=16B)
        u32 size = word >> 30;
        u32 opc = (word >> 22) & 3u;
        u32 scale;
        if (opc == 0u)
            scale = size;
        else if (opc == 2u && size == 0u)
            scale = 4u;
        else
            return false;
        total = 1u << scale;
        if (word & (1u << 24)) {
            ea = c->x[rn] + ((u64)((word >> 10) & 0xfffu) << scale);
        } else if (word & (1u << 21)) {
            if (((word >> 10) & 3u) != 2u)
                return false;
            u32 rm = (word >> 16) & 31u;
            u32 option = (word >> 13) & 7u;
            u32 sbit = (word >> 12) & 1u;
            u64 off = rm == 31u ? 0 : c->x[rm];
            if (option == 2u)
                off = (u32)off;
            else if (option == 6u)
                off = (u64)(i64)(int32_t)off;
            else if (option != 3u)
                return false;
            ea = c->x[rn] + (off << (sbit ? scale : 0u));
        } else {
            u32 kind = (word >> 10) & 3u;
            if (kind == 2u)
                return false;
            i64 imm9 = (i64)(int32_t)(word << 11) >> 23;
            if (kind == 0u) {
                ea = c->x[rn] + (u64)imm9;
            } else {
                writeback = true;
                wb_delta = imm9;
                ea = c->x[rn] + (kind == 3u ? (u64)imm9 : 0);
            }
        }
        u32 rt = word & 31u;
        u64 vregs[32][2] __attribute__((aligned(16)));
        mon_fp_save_all(vregs);
        memcpy(buf, vregs[rt], total);
    } else {
        return false;
    }

    if (total == 0 || !canonical(ea) || far < ea || far >= ea + total)
        return false;
    if (out_all_zero) {
        u8 or_b = 0;
        for (u32 i = 0; i < total; i++)
            or_b |= buf[i];
        *out_all_zero = (or_b == 0);
    }
    *out_total = total;
    *out_ea = ea;
    *out_rn = rn;
    *out_wb = writeback;
    *out_wb_delta = wb_delta;
    return true;
}

// Emulates wide/SIMD ARM64 stores onto tracked PI_PT frames (GPR STP 8/16B, SIMD STR B/H/S/D/Q 1..16B,
// SIMD STP S/D/Q 8/16/32B) under mon_lock(), avoiding SMP STOP_UNSUPPORTED(5) 65K-insn TCG fallbacks.
static bool try_emulate_pt_wide_store(u64 far) {
    LOCK_REQUIRED();
    u32 word = *(u32 *)c->elr;
    u8 buf[32];
    u32 total = 0, rn = 0;
    u64 ea = 0;
    bool writeback = false;
    i64 wb_delta = 0;
    if (!decode_pt_wide_store(word, far, buf, &total, &ea, &rn, &writeback, &wb_delta, NULL))
        return false;

    u32 access = 2u | (c->cpl == 3 ? 4u : 0u);
    u32 first = 4096u - (u32)(ea & 0xfffULL);
    bool split = total > first;
    u64 second = (ea | 0xfffULL) + 1ULL;
    if (split && !canonical(second))
        return false;

    Walk w1 = x86_walk(c->cr3, ea, access, true);
    if (!w1.ok) {
        if (w1.fault_err != ~0u) {
            raise_pf(ea, w1.fault_err, rip_here(c->elr));
            mon_unlock();
            return true;
        }
        return false;
    }
    Walk w2 = {0};
    if (split) {
        w2 = x86_walk(c->cr3, second, access, true);
        if (!w2.ok) {
            if (w2.fault_err != ~0u) {
                raise_pf(second, w2.fault_err, rip_here(c->elr));
                mon_unlock();
                return true;
            }
            return false;
        }
    }
    if (!is_ram(w1.gpa) || (__atomic_load_n(&page_info[w1.gpa >> 12], __ATOMIC_ACQUIRE) & PI_CODE))
        return false;
    if (split && (!is_ram(w2.gpa) || (__atomic_load_n(&page_info[w2.gpa >> 12], __ATOMIC_ACQUIRE) & PI_CODE)))
        return false;

    if (split) {
        pt_write_range(w1.gpa, buf, first);
        pt_write_range(w2.gpa, buf + first, total - first);
    } else {
        pt_write_range(w1.gpa, buf, total);
    }
    if (writeback)
        c->x[rn] += (u64)wb_delta;
    c->elr += 4;
    mon_unlock();
    return true;
}

// ---- Virtual local APIC ----
// The hot registers answer here without leaving the VM. Registers that need another CPU or a level-triggered EOI go to the host.
static inline bool vapic_owns(u64 gpa) { return c->apic_enabled && !c->apic_x2apic && (gpa & ~0xfffULL) == c->apic_base; }

static inline u32 apic_highest(const u32 *bits) {
    for (int i = 7; i >= 0; i--)
        if (bits[i])
            return (u32)i * 32 + 31 - (u32)__builtin_clz(bits[i]);
    return 0;
}

static u32 apic_ppr(void) {
    u32 isr = apic_highest(c->apic_isr), tpr = c->apic_tpr;
    return (tpr >> 4) >= (isr >> 4) ? tpr : (isr & 0xf0);
}

static inline bool apic_host_irr_any(void) {
    _Static_assert((offsetof(EngineCtx, apic_host_irr) & 7u) == 0 &&
                   (offsetof(EngineCtx, apic_host_auto_eoi) & 7u) == 0,
                   "apic_host_irr/apic_host_auto_eoi must be 8-byte aligned");
    typedef u64 __attribute__((__may_alias__)) u64_ma;
    const u64_ma *irr64 = (const u64_ma *)c->apic_host_irr;
    const u64_ma *aeoi64 = (const u64_ma *)c->apic_host_auto_eoi;
    if ((__atomic_load_n(&irr64[0], __ATOMIC_RELAXED) |
         __atomic_load_n(&irr64[1], __ATOMIC_RELAXED) |
         __atomic_load_n(&irr64[2], __ATOMIC_RELAXED) |
         __atomic_load_n(&irr64[3], __ATOMIC_RELAXED) |
         __atomic_load_n(&aeoi64[0], __ATOMIC_RELAXED) |
         __atomic_load_n(&aeoi64[1], __ATOMIC_RELAXED) |
         __atomic_load_n(&aeoi64[2], __ATOMIC_RELAXED) |
         __atomic_load_n(&aeoi64[3], __ATOMIC_RELAXED)) != 0ULL) {
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        return true;
    }
    return false;
}

static inline void hybrid_fast_irr_prio_raise(EngineCtx *tc, u32 prio) {
    u32 cur = __atomic_load_n(&tc->hybrid_fast_irr_prio, __ATOMIC_RELAXED);
    while (prio > cur) {
        if (__atomic_compare_exchange_n(&tc->hybrid_fast_irr_prio, &cur, prio, true, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED))
            break;
    }
}

static void hybrid_fast_irr_prio_recompute(void) {
    u32 rem = apic_highest(c->apic_irr) & 0xf0u;
    __atomic_store_n(&c->hybrid_fast_irr_prio, rem, __ATOMIC_SEQ_CST);
    // Re-scan apic_host_irr | apic_host_auto_eoi after SEQ_CST store so a concurrent sender's post is never lost (Dekker pair).
    for (int i = 7; i >= 0; i--) {
        u32 bits = __atomic_load_n(&c->apic_host_irr[i], __ATOMIC_SEQ_CST) |
                   __atomic_load_n(&c->apic_host_auto_eoi[i], __ATOMIC_SEQ_CST);
        if (bits) {
            u32 hi = ((u32)i * 32u + 31u - (u32)__builtin_clz(bits)) & 0xf0u;
            if (hi > rem)
                hybrid_fast_irr_prio_raise(c, hi);
            break;
        }
    }
}

static inline void apic_irr_lock_acq(void) {
    while (__atomic_exchange_n(&c->apic_irr_lock, 1u, __ATOMIC_ACQUIRE))
        __asm__ volatile("yield" ::: "memory");
}

static inline void apic_irr_lock_rel(void) {
    __atomic_store_n(&c->apic_irr_lock, 0u, __ATOMIC_RELEASE);
}

static void apic_update_pending_flag(void) {
    u32 local_any = 0;
    for (int i = 0; i < 8; i++)
        local_any |= c->apic_irr[i];
    if (local_any) {
        __atomic_store_n(&c->apic_irr_pending, 1, __ATOMIC_RELEASE);
        return;
    }
    // Dekker store-then-scan paired with engine_ctx_post_vector_ex()'s SEQ_CST
    // fetch_or-then-store so apic_irr_pending can never stay 0 while a host vector
    // sits queued in apic_host_*.
    __atomic_store_n(&c->apic_irr_pending, 0, __ATOMIC_SEQ_CST);
    u32 host_any = 0;
    for (int i = 0; i < 8; i++)
        host_any |= __atomic_load_n(&c->apic_host_irr[i], __ATOMIC_SEQ_CST) |
                    __atomic_load_n(&c->apic_host_auto_eoi[i], __ATOMIC_SEQ_CST);
    if (host_any)
        __atomic_store_n(&c->apic_irr_pending, 1, __ATOMIC_RELEASE);
}

static void apic_merge_host(void) {
    for (int i = 0; i < 8; i++) {
        u32 edge = __atomic_load_n(&c->apic_host_irr[i], __ATOMIC_RELAXED);
        u32 aeoi = __atomic_load_n(&c->apic_host_auto_eoi[i], __ATOMIC_RELAXED);
        if (edge | aeoi) {
            apic_irr_lock_acq();
            edge = __atomic_exchange_n(&c->apic_host_irr[i], 0, __ATOMIC_ACQ_REL);
            aeoi = __atomic_exchange_n(&c->apic_host_auto_eoi[i], 0, __ATOMIC_ACQ_REL);
            if (edge | aeoi) {
                c->apic_irr[i] |= (edge | aeoi);
                __atomic_store_n(&c->apic_irr_pending, 1, __ATOMIC_RELEASE);
                // If an ordinary edge/level IPI and an AutoEOI SINT coalesce on the same vector,
                // keep ordinary non-AutoEOI semantics so the EOI is never swallowed.
                c->apic_auto_eoi[i] = (c->apic_auto_eoi[i] | aeoi) & ~edge;
            }
            apic_irr_lock_rel();
        }
    }
}

// The vector that may be delivered now, or 0.
static u32 apic_ready_vector(void) {
    if (c->hybrid && !c->apic_enabled) {
        if (!c->hybrid_apic_active)
            return 0;
    } else {
        if (!c->apic_enabled || !(c->apic_svr & 0x100))
            return 0;
    }
    u32 v = apic_highest(c->apic_irr);
    if (!v || (v & 0xf0) <= (apic_ppr() & 0xf0))
        return 0;
    return v;
}

static inline void apic_set_irr_ex(u32 vector, bool auto_eoi) {
    u32 word = vector / 32;
    u32 bit = 1u << (vector & 31);
    apic_irr_lock_acq();
    c->apic_irr[word] |= bit;
    __atomic_store_n(&c->apic_irr_pending, 1, __ATOMIC_RELEASE);
    if (auto_eoi)
        c->apic_auto_eoi[word] |= bit;
    else
        c->apic_auto_eoi[word] &= ~bit;
    apic_irr_lock_rel();
}
static inline void apic_set_irr(u32 vector) { apic_set_irr_ex(vector, false); }

// Hybrid lockless Fixed edge-triggered IPI fast path: posts directly into target EngineCtx.apic_host_irr
// without acquiring QEMU BQL. HLT-polling targets wake in EL1 with 0 VM exits; running targets wake via
// one lockless batched HC_IPI_KICK; off-engine TCG targets are drained cleanly via tcg_wake_mask.
static bool hybrid_try_fast_icr(u32 hi, u32 lo) {
    u32 mode = (lo >> 8) & 7u;
    u32 trig = (lo >> 15) & 1u;
    u32 vec = lo & 0xffu;
    if (mode != 0 || trig != 0 || vec < 16u)
        return false;
    u32 ncpus = c0->vcpu_count;
    if (ncpus == 0 || ncpus > MAX_VCPUS)
        return false;
    u32 my_cpu = cpu_index();
    u32 shorthand = (lo >> 18) & 3u;
    u32 dest_mode = (lo >> 11) & 1u;
    u32 dest = hi >> 24;

    // Require every vCPU to have initialized active xAPIC without VAPIC before bypassing QEMU apic.c.
    for (u32 i = 0; i < ncpus; i++) {
        EngineCtx *tc = (EngineCtx *)PRIV(OFF_CTX + (u64)i * CTX_SLOT);
        if (!__atomic_load_n(&tc->hybrid_apic_active, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&tc->hybrid_apic_vapic, __ATOMIC_ACQUIRE) != 0)
            return false;
    }

    u32 target_mask = 0;
    if (shorthand == 1u) {
        target_mask = 1u << my_cpu;
    } else if (shorthand == 2u) {
        target_mask = ncpus == 32u ? ~0u : ((1u << ncpus) - 1u);
    } else if (shorthand == 3u) {
        target_mask = (ncpus == 32u ? ~0u : ((1u << ncpus) - 1u)) & ~(1u << my_cpu);
    } else if (dest_mode == 0u) {
        if (dest == 0xffu) {
            target_mask = ncpus == 32u ? ~0u : ((1u << ncpus) - 1u);
        } else {
            for (u32 i = 0; i < ncpus; i++) {
                EngineCtx *tc = (EngineCtx *)PRIV(OFF_CTX + (u64)i * CTX_SLOT);
                if (__atomic_load_n(&tc->hybrid_apic_id, __ATOMIC_RELAXED) == dest)
                    target_mask |= 1u << i;
            }
        }
    } else {
        for (u32 i = 0; i < ncpus; i++) {
            EngineCtx *tc = (EngineCtx *)PRIV(OFF_CTX + (u64)i * CTX_SLOT);
            u32 dfr = __atomic_load_n(&tc->hybrid_apic_dfr, __ATOMIC_RELAXED);
            u32 ldr = __atomic_load_n(&tc->hybrid_apic_ldr, __ATOMIC_RELAXED);
            if (dfr == 0xfu) {
                if (dest & ldr)
                    target_mask |= 1u << i;
            } else if (dfr == 0x0u) {
                if (((dest & 0xf0u) == 0xf0u || (dest & 0xf0u) == (ldr & 0xf0u)) && (dest & ldr & 0x0fu))
                    target_mask |= 1u << i;
            } else {
                return false;
            }
        }
    }

    u32 word = vec >> 5;
    u32 bit = 1u << (vec & 31u);
    u32 prio = vec & 0xf0u;
    u32 kick_mask = 0;
    u32 tcg_wake_mask = 0;

    if (target_mask & (1u << my_cpu)) {
        apic_set_irr(vec);
        hybrid_fast_irr_prio_raise(c, prio);
        c->stat_ipi_self++;
        target_mask &= ~(1u << my_cpu);
    }

    while (target_mask) {
        u32 i = (u32)__builtin_ctz(target_mask);
        target_mask &= target_mask - 1u;
        EngineCtx *tc = (EngineCtx *)PRIV(OFF_CTX + (u64)i * CTX_SLOT);
        // Dekker pair with:
        //   - hvdbt_run exit (SEQ_CST hybrid_in_engine=0 -> drain)
        //   - hvdbt_wait sleep (SEQ_CST hybrid_in_engine=2 -> check apic_host_irr under hlt_lock)
        //   - SVC_HLT poll (SEQ_CST hybrid_hlt_polling=0 -> merge)
        __atomic_fetch_or(&tc->apic_host_irr[word], bit, __ATOMIC_SEQ_CST);
        hybrid_fast_irr_prio_raise(tc, prio);
        u32 target_state = __atomic_load_n(&tc->hybrid_in_engine, __ATOMIC_SEQ_CST);
        if (target_state != 1u) {
            // 0 = off-engine (TCG drain under BQL), 2 = sleeping in HC_HLT (lockless per-vCPU hlt_cond wake).
            tcg_wake_mask |= 1u << i;
        } else if (!__atomic_load_n(&tc->hybrid_hlt_polling, __ATOMIC_SEQ_CST)) {
            kick_mask |= 1u << i;
        }
    }

    if (kick_mask == 0 && tcg_wake_mask == 0) {
        c->stat_fast_ipi_el1++;
        return true;
    }
    c->stat_fast_ipi_kick++;
    c->req_a[0] = kick_mask;
    c->req_a[1] = tcg_wake_mask;
    hostcall(HC_IPI_KICK);
    return true;
}

static inline u64 apic_cnt(void) { return RSR(cntvct_el0); }
// The APIC timer runs at 1 GHz before its divider, like the TSC here: 125/3 of the 24 MHz counter.
static inline u64 apic_ticks_to_cnt(u64 ticks) { return ticks * 3 / 125; }

static inline u64 min_nonzero_u64(u64 a, u64 b) {
    if (!a)
        return b;
    if (!b)
        return a;
    return a < b ? a : b;
}

static inline u64 hv_stimer_earliest_deadline(void) {
    u64 best = 0;
    for (int i = 0; i < 4; i++) {
        u64 d = me->stimer[i].deadline_cnt;
        if (d != 0 && (best == 0 || d < best))
            best = d;
    }
    return best;
}

static void vtimer_arm_earliest(void) {
    u64 apic_dl = (c->apic_deadline_cnt && !(c->apic_lvt_timer & 0x10000))
        ? c->apic_deadline_cnt : 0ULL;
    u64 st_dl = hv_stimer_earliest_deadline();
    __atomic_store_n(&c->hv_stimer_deadline_cnt, st_dl, __ATOMIC_RELEASE);
    u64 best = min_nonzero_u64(apic_dl, st_dl);
    me->stimer_vtimer_armed = (st_dl != 0);
    if (best != 0) {
        WSR(cntv_cval_el0, best);
        WSR(cntv_ctl_el0, 1);
    } else {
        WSR(cntv_ctl_el0, 2);
    }
}

static void apic_timer_arm(void) {
    vtimer_arm_earliest();
}

static void apic_timer_start(void) {
    u32 div = c->apic_tdcr & 0xb;
    u32 shift = ((div & 3) | ((div >> 1) & 4));
    shift = shift == 7 ? 0 : shift + 1;
    c->apic_timer_shift = shift;
    c->apic_timer_start_cnt = apic_cnt();
    c->apic_deadline_cnt = c->apic_tmict ? c->apic_timer_start_cnt + (apic_ticks_to_cnt((u64)c->apic_tmict << shift) | 1) : 0;
    apic_timer_arm();
}

// Called when the counter passed the deadline. Sets the vector and rearms a periodic timer.
static void apic_timer_check(void) {
    if (!c->apic_deadline_cnt || apic_cnt() < c->apic_deadline_cnt)
        return;
    u32 lvt = c->apic_lvt_timer;
    if (!(lvt & 0x10000))
        apic_set_irr(lvt & 0xff);
    c->stat_apic_timer++;
    if (((lvt >> 17) & 3) == 1 && c->apic_tmict) {
        u64 period = apic_ticks_to_cnt((u64)c->apic_tmict << c->apic_timer_shift) | 1;
        u64 next = c->apic_deadline_cnt + period, now = apic_cnt();
        if (next <= now) // missed ticks do not queue, as on hardware a period only fires once per IRR
            next = now + period;
        c->apic_timer_start_cnt = next - period;
        c->apic_deadline_cnt = next;
    } else
        c->apic_deadline_cnt = 0;
    apic_timer_arm();
}

static bool vapic_read_reg(u32 reg, u64 *out, bool is_msr) {
    if (reg >= 0x100 && reg < 0x180) {
        *out = c->apic_isr[(reg - 0x100) >> 4];
        return true;
    }
    if (reg >= 0x180 && reg < 0x200) {
        *out = c->apic_tmr[(reg - 0x180) >> 4];
        return true;
    }
    if (reg >= 0x200 && reg < 0x280) {
        apic_merge_host();
        *out = c->apic_irr[(reg - 0x200) >> 4];
        return true;
    }
    switch (reg) {
        case 0x20:
            *out = c->apic_x2apic ? c->apic_id_x2 : c->apic_id;
            return true;
        case 0x30:
            *out = 0x00050014;
            return true;
        case 0x80:
            *out = c->apic_tpr;
            return true;
        case 0x90:
            *out = 0;
            return true;
        case 0xA0:
            *out = apic_ppr();
            return true;
        case 0xB0:
            *out = 0;
            return true;
        case 0xD0:
            *out = c->apic_ldr;
            return true;
        case 0xE0:
            if (is_msr)
                return false;
            *out = c->apic_dfr;
            return true;
        case 0xF0:
            *out = c->apic_svr;
            return true;
        case 0x280:
            *out = 0;
            return true;
        case 0x300:
            *out = is_msr ? (((u64)c->apic_icr_hi << 32) | c->apic_icr_lo) : c->apic_icr_lo;
            return true;
        case 0x310:
            if (is_msr)
                return false;
            *out = c->apic_icr_hi;
            return true;
        case 0x320:
            *out = c->apic_lvt_timer;
            return true;
        case 0x330:
        case 0x340:
        case 0x350:
        case 0x360:
        case 0x370:
            *out = c->apic_lvt[(reg - 0x330) >> 4];
            return true;
        case 0x380:
            *out = c->apic_tmict;
            return true;
        case 0x390: {
            if (!c->apic_deadline_cnt) {
                *out = 0;
                return true;
            }
            u64 now = apic_cnt();
            if (now >= c->apic_deadline_cnt) {
                *out = 0;
                return true;
            }
            *out = (u32)((c->apic_deadline_cnt - now) * 125 / 3 >> c->apic_timer_shift);
            return true;
        }
        case 0x3E0:
            *out = c->apic_tdcr;
            return true;
        default:
            *out = 0;
            return !is_msr;
    }
}

static u32 vapic_read(u32 off) {
    u64 out = 0;
    vapic_read_reg(off & 0xff0, &out, false);
    return (u32)out;
}

static bool vapic_write_reg(u32 reg, u64 val, bool is_msr) {
    u32 v = (u32)val;
    switch (reg) {
        case 0x20:
            if (is_msr)
                return false;
            c->apic_id = v;
            return true;
        case 0x30:
        case 0x90:
        case 0xA0:
            return true;
        case 0x80:
            c->apic_tpr = v & 0xff;
            return true;
        case 0xB0: { // EOI
            u32 vec = apic_highest(c->apic_isr);
            if (vec) {
                c->apic_isr[vec / 32] &= ~(1u << (vec & 31));
                // Do not clear apic_tmr on EOI: hardware and QEMU keep TMR until that
                // vector is re-accepted with a different trigger mode, so level-triggered
                // IO-APIC interrupts still broadcast EOI if handed back to TCG mid-flight.
                if ((c->apic_tmr[vec / 32] & (1u << (vec & 31))) && !(c->apic_svr & 0x1000)) {
                    c->req_a[0] = vec;
                    hostcall(HC_APIC_EOI);
                }
            }
            return true;
        }
        case 0xD0:
            if (is_msr)
                return false;
            c->apic_ldr = v;
            return true;
        case 0xE0:
            if (is_msr)
                return false;
            c->apic_dfr = v;
            return true;
        case 0xF0:
            c->apic_svr = v & 0x13ff;
            return true;
        case 0x280:
            return true;
        case 0x300: {
            u32 hi = is_msr ? (u32)(val >> 32) : c->apic_icr_hi;
            c->apic_icr_lo = v & ~0x1000u; // delivery status always idle
            c->apic_icr_hi = hi;
            u32 mode = (v >> 8) & 7, dest_mode = (v >> 11) & 1, shorthand = (v >> 18) & 3, vec = v & 0xff;
            if (mode == 0 && vec >= 16) {
                u32 me_idx = cpu_index(), ncpu = c0->vcpu_count;
                u64 remote_mask = 0;
                bool send_self = false, matched = false;
                if (shorthand == 1) {
                    send_self = true;
                    matched = true;
                } else if (shorthand == 2) {
                    send_self = true;
                    remote_mask = (ncpu < 64 ? ((1ULL << ncpu) - 1) : ~0ULL) & ~(1ULL << me_idx);
                    matched = true;
                } else if (shorthand == 3) {
                    remote_mask = (ncpu < 64 ? ((1ULL << ncpu) - 1) : ~0ULL) & ~(1ULL << me_idx);
                    matched = true;
                } else if (dest_mode == 0) {
                    u32 dest = is_msr ? hi : (hi >> 24);
                    bool bcast = is_msr ? (dest == 0xffffffffu) : (dest == 0xffu);
                    for (u32 i = 0; i < ncpu; i++) {
                        EngineCtx *ec = (EngineCtx *)(PRIV_VA + OFF_CTX + (u64)i * CTX_SLOT);
                        if (!__atomic_load_n(&ec->apic_enabled, __ATOMIC_ACQUIRE)) {
                            if (bcast) {
                                matched = false;
                                break;
                            }
                            continue;
                        }
                        if (bcast || (is_msr ? (ec->apic_id_x2 == dest) : ((ec->apic_id >> 24) == dest))) {
                            matched = true;
                            if (i == me_idx)
                                send_self = true;
                            else
                                remote_mask |= 1ULL << i;
                        }
                    }
                } else {
                    // Logical destination mode (x2APIC cluster, xAPIC flat DFR==0xF, xAPIC cluster DFR==0x0).
                    u32 dest = is_msr ? hi : (hi >> 24);
                    for (u32 i = 0; i < ncpu; i++) {
                        EngineCtx *ec = (EngineCtx *)(PRIV_VA + OFF_CTX + (u64)i * CTX_SLOT);
                        if (!__atomic_load_n(&ec->apic_enabled, __ATOMIC_ACQUIRE)) {
                            matched = false;
                            break;
                        }
                        bool hit = false;
                        if (is_msr) {
                            u32 ldr = ec->apic_ldr;
                            hit = ((ldr >> 16) == (dest >> 16)) && ((ldr & 0xffffu & dest) != 0);
                        } else {
                            u32 dfr = ec->apic_dfr >> 28;
                            u32 ldr = ec->apic_ldr >> 24;
                            if (dfr == 0xfu)
                                hit = (ldr & dest) != 0;
                            else if (dfr == 0x0u)
                                hit = (((dest >> 4) == 0xfu) || ((ldr >> 4) == (dest >> 4))) &&
                                      ((ldr & 0xfu & dest) != 0);
                        }
                        if (hit) {
                            matched = true;
                            if (i == me_idx)
                                send_self = true;
                            else
                                remote_mask |= 1ULL << i;
                        }
                    }
                }
                // Standalone machines sleep on their own semaphore in
                // waitForInterrupt(), which apicICR signals. HC_APIC_KICK
                // wakes the managed hybrid condition variable only.
                if (matched && (c->hybrid || !remote_mask)) {
                    if (remote_mask) {
                        c->req_a[0] = remote_mask;
                        c->req_a[1] = vec;
                        hostcall(HC_APIC_KICK);
                        if (c->req_r[0]) { // one or more targets are on TCG: let QEMU deliver atomically
                            c->req_a[0] = (u64)hi << 32 | v;
                            hostcall(HC_APIC_ICR);
                            return true;
                        }
                    }
                    if (send_self) {
                        apic_set_irr(vec);
                        c->stat_ipi_self++;
                    }
                    return true;
                }
            }
            c->req_a[0] = (u64)hi << 32 | v;
            hostcall(HC_APIC_ICR);
            return true;
        }
        case 0x310:
            if (is_msr)
                return false;
            c->apic_icr_hi = v;
            return true;
        case 0x320:
            c->apic_lvt_timer = v;
            apic_timer_arm();
            return true;
        case 0x330:
        case 0x340:
        case 0x350:
        case 0x360:
        case 0x370:
            c->apic_lvt[(reg - 0x330) >> 4] = v;
            return true;
        case 0x380:
            c->apic_tmict = v;
            apic_timer_start();
            return true;
        case 0x390:
            return true;
        case 0x3E0: {
            c->apic_tdcr = v & 0xb;
            u32 shift = (c->apic_tdcr & 3) | ((c->apic_tdcr >> 1) & 4);
            c->apic_timer_shift = shift == 7 ? 0 : shift + 1;
            return true;
        }
        case 0x3F0:
            if (!is_msr)
                return false;
            apic_set_irr(v & 0xff);
            c->stat_ipi_self++;
            return true;
        default:
            if (reg >= 0x100 && reg < 0x280)
                return true;
            return !is_msr;
    }
}

static void vapic_write(u32 off, u32 v) {
    vapic_write_reg(off & 0xff0, v, false);
}

// ---- Faults ----
static u64 next_boundary_pc(u64 pc) {
    if (in_x87_stub(pc))
        return c->x[R_LR];
    if (in_rep_stub(pc))
        return 0;
    BlockEntry *b = find_block(pc);
    if (!b || !b->map_count)
        return 0;
    PcMap *m = (PcMap *)PRIV(OFF_PCMAP) + b->map_off;
    u32 word = (u32)((pc - (PRIV_VA + OFF_CC)) >> 2) - b->arm_off;
    u32 next_idx;
    if (word < m[0].arm_word) {
        // Block entry SMP nop (word == 0, m[0].arm_word == 1): stop at the first x86 instruction, not the second.
        next_idx = 0;
    } else {
        u32 best = 0;
        for (u32 i = 0; i < b->map_count; i++) {
            if (m[i].arm_word <= word)
                best = i;
            else
                break;
        }
        if (m[best].arm_word == word || best + 1 >= b->map_count)
            return 0;
        next_idx = best + 1;
    }
    u64 target = (PRIV_VA + OFF_CC) + ((u64)b->arm_off + m[next_idx].arm_word) * 4;
    if (target <= pc || target - pc > 256)
        return 0;
    for (u64 a = pc; a < target; a += 4) {
        u32 w = *(u32 *)a;
        if ((w & 0xFFE0001Fu) == 0xD4000001u || (w & 0xFE000000u) == 0xD6000000u || (w & 0xFC000000u) == 0x94000000u)
            return 0;
        u64 dst = 0;
        if ((w & 0xFC000000u) == 0x14000000u)
            dst = (u64)((i64)a + ((i64)((int32_t)(w << 6) >> 6)) * 4);
        else if ((w & 0xFF000010u) == 0x54000000u || (w & 0x7E000000u) == 0x34000000u)
            dst = (u64)((i64)a + ((i64)((int32_t)(w << 8) >> 13)) * 4);
        else if ((w & 0x7E000000u) == 0x36000000u)
            dst = (u64)((i64)a + ((i64)((int32_t)(w << 13) >> 18)) * 4);
        else
            continue;
        if (dst <= a || dst > target)
            return 0;
    }
    return target;
}

static inline void bp_off(void) {
    if (me->hw_bp_active) {
        WSR(dbgbcr0_el1, 0);
        WSR(mdscr_el1, 0);
        me->hw_bp_active = false;
        c->spsr &= ~SPSR_I;
    }
}
static void step_on(void) {
    // A standalone boundary kick also asks mon_irq to acknowledge a
    // machine vector. Keep IRQs unmasked until that kick is observed.
    c->spsr |= SPSR_SS;
    if (c->hybrid || pt_step_slot)
        c->spsr |= SPSR_I;
    if (!c->stepping) { // MDSCR_EL1.SS with SPSR.SS clear would trap at once, so it is only on while stepping
        WSR(mdscr_el1, 1);
        c->stepping = 1;
    }
}
static void step_off(void) {
    bp_off();
    c->spsr &= ~(SPSR_SS | SPSR_I);
    if (c->stepping) {
        WSR(mdscr_el1, 0);
        c->stepping = 0;
    }
}

// pt_step_slot: nonzero while one store runs on a temporarily writable page-table page

static void shadow_write_finish(void);

// Timing wraps the two existing call sites, not x86_walk itself: recursive A/D retries remain inside their caller's sample.
// Counter reads are deliberately not serialized; these are sampled diagnostic ticks, not instruction-cycle measurements.
typedef struct {
    u64 began;
    bool sampled; // CNTVCT zero is a valid sample, not a disabled sentinel.
} MmuWalkSample;

static inline MmuWalkSample mmu_walk_begin(bool locked) {
    if (!c->profile_mmu_observations)
        return (MmuWalkSample){0, false};
    if (!c->stat_mmu_counter_hz)
        c->stat_mmu_counter_hz = RSR(cntfrq_el0);
    u64 count = locked ? ++c->stat_mmu_locked_rewalk_calls : ++c->stat_mmu_first_walk_calls;
    bool sample = (count & 255) == 0;
    return (MmuWalkSample){sample ? RSR(cntvct_el0) : 0, sample};
}

static inline void mmu_walk_end(bool locked, MmuWalkSample sample) {
    if (!sample.sampled)
        return;
    u64 elapsed = RSR(cntvct_el0) - sample.began;
    if (locked) {
        c->stat_mmu_locked_rewalk_samples++;
        c->stat_mmu_locked_rewalk_ticks += elapsed;
    } else {
        c->stat_mmu_first_walk_samples++;
        c->stat_mmu_first_walk_ticks += elapsed;
    }
}

static inline void mmu_observe_store(u32 kind, u64 before, u64 after) {
    if (!c->profile_mmu_observations)
        return;
    if (!(kind & 1)) { // The value actually stored by W-sized LSE/plain stores, including wraparound.
        before = (u32)before;
        after = (u32)after;
    }
    c->stat_mmu_store_observed[kind]++;
    c->stat_mmu_store_unchanged[kind] += before == after;
}

// Every walked paging-structure entry that carries an Accessed bit must still have it set:
// a shadow mapping installed after the guest cleared A would never set it again.
static inline bool walk_still_valid(const Walk *w) {
    // Allow only a concurrent 0->1 X_A set by another walker; reject X_A cleared 1->0
    // (e.g. working-set aging) and any other bit change.
    if (w->walk_mode == 2) {
        for (int l = 1; l >= w->leaf_level; l--) {
            u32 cur = __atomic_load_n((const u32 *)w->chain[l], __ATOMIC_ACQUIRE);
            u32 orig = (u32)w->read[l];
            if (((cur ^ orig) & ~(u32)X_A) != 0 || ((orig & (u32)X_A) && !(cur & (u32)X_A)))
                return false;
        }
        return true;
    }
    if (w->walk_mode == 1) {
        if (!(w->retained & (1u << 2)) && __atomic_load_n(w->chain[2], __ATOMIC_ACQUIRE) != w->read[2])
            return false;
        for (int l = 1; l >= w->leaf_level; l--) {
            u64 cur = __atomic_load_n(w->chain[l], __ATOMIC_ACQUIRE);
            u64 orig = w->read[l];
            if (((cur ^ orig) & ~X_A) != 0 || ((orig & X_A) && !(cur & X_A)))
                return false;
        }
        return true;
    }
    for (int l = 3; l >= w->leaf_level; l--) {
        if (!(w->retained & (1u << l))) {
            u64 cur = __atomic_load_n(w->chain[l], __ATOMIC_ACQUIRE);
            u64 orig = w->read[l];
            if (((cur ^ orig) & ~X_A) != 0 || ((orig & X_A) && !(cur & X_A)))
                return false;
        }
    }
    return true;
}

static inline void hybrid_apic_tpr_write(u32 new_tpr) {
    new_tpr &= 0xffu;
    if (__atomic_load_n(&c->hybrid_apic_vapic, __ATOMIC_ACQUIRE)) {
        c->req_a[0] = new_tpr;
        hostcall(HC_APIC_TPR);
        return;
    }
    u32 old_tpr = __atomic_load_n(&c->apic_tpr, __ATOMIC_RELAXED);
    if (new_tpr != old_tpr)
        __atomic_store_n(&c->apic_tpr, new_tpr, __ATOMIC_SEQ_CST);
    u32 irr_p = __atomic_load_n(&c->apic_irr_prio, __ATOMIC_SEQ_CST);
    bool unmasked = (new_tpr & 0xf0u) <= (old_tpr & 0xf0u) && irr_p > (new_tpr & 0xf0u);
    bool masked_live = (new_tpr & 0xf0u) > (old_tpr & 0xf0u) &&
                       __atomic_load_n(&c->irq_line, __ATOMIC_SEQ_CST) != 0 &&
                       irr_p <= (new_tpr & 0xf0u);
    if (unmasked || masked_live) {
        c->req_a[0] = new_tpr;
        hostcall(HC_APIC_TPR);
    }
}

static void hybrid_apic_eoi_fast(bool *did_fast) {
    u32 isrv = apic_highest(c->apic_isr);
    if (!isrv) {
        if (did_fast)
            *did_fast = true;
        return;
    }
    bool level = (c->apic_tmr[isrv >> 5] >> (isrv & 31)) & 1u;
    bool fast_ok = false;
    if (!level && !c->hybrid_apic_vapic) {
        u32 wi = isrv >> 5, bm = 1u << (isrv & 31);
        c->apic_isr[wi] &= ~bm;
        u32 next_isrv = apic_highest(c->apic_isr);
        u32 tpr_p = c->apic_tpr & 0xf0u;
        u32 isr_p = next_isrv & 0xf0u;
        u32 new_ppr = tpr_p >= isr_p ? tpr_p : isr_p;
        __atomic_store_n(&c->hybrid_eoi_pending, 1u, __ATOMIC_SEQ_CST);
        u32 irr_prio = __atomic_load_n(&c->apic_irr_prio, __ATOMIC_SEQ_CST);
        if (irr_prio == 0 || irr_prio <= new_ppr) {
            fast_ok = true;
        } else {
            c->apic_isr[wi] |= bm;
        }
    }
    if (!fast_ok) {
        c->req_a[0] = isrv;
        hostcall(HC_APIC_EOI);
    }
    hv_stimer_drain_pending();
    if (did_fast)
        *did_fast = fast_ok;
}

static void shadow_prefetch_l0(const Walk *w, u64 far, u64 *installed, u8 pi) {
    if (is_block_desc(*installed) || (pi & PI_DIRECT) || (w->leaf_level != 0 && w->leaf_level != 1))
        return;
    u64 *shadow_l0 = (u64 *)((u64)installed & ~0xfffULL);
    u32 idx = (u32)((far >> 12) & 0x1ffu);
    u32 win_start = idx & ~31u, win_end = win_start + 32u;
    if (w->walk_mode != 2 && !(c->hugepages_disabled & 2u)) {
        // Also try coalescing the sibling 64 KiB half of this 128 KiB window into PTE_CONT before 4 KiB prefetch.
        u32 other = (idx & ~15u) ^ 16u;
        if (!shadow_l0[other]) {
            u64 other_va = (far & ~0x1fffffULL) | ((u64)other << 12);
            if (w->leaf_level == 0) {
                u64 *guest_l0 = (u64 *)((u64)w->leaf & ~0xfffULL);
                u64 ge = __atomic_load_n(&guest_l0[other], __ATOMIC_RELAXED);
                if ((ge & (X_P | X_A)) == (X_P | X_A) && (c->cpl != 3 || (ge & X_US)))
                    try_install_cont_64k(w, other_va, &shadow_l0[other], ge & X_ADDR, false);
            } else {
                u64 other_gpa = (w->gpa & ~0x1fffffULL) + ((u64)other << 12);
                try_install_cont_64k(w, other_va, &shadow_l0[other], other_gpa, false);
            }
        }
    }
    if (w->leaf_level == 0) {
        if (w->walk_mode == 2) {
            const u32 *guest_l0 = (const u32 *)((u64)w->leaf & ~0xfffULL) + (((far >> 21) & 1u) ? 512u : 0u);
            bool upper_write = ((w->read[1] & X_RW) != 0) ||
                               (c->cpl != 3 && !(c->cr0 & (1ULL << 16)));
            for (u32 j = win_start; j < win_end; j++) {
                if (j == idx || shadow_l0[j])
                    continue;
                u32 ge = __atomic_load_n(&guest_l0[j], __ATOMIC_RELAXED);
                if ((ge & (u32)(X_P | X_A)) != (u32)(X_P | X_A))
                    continue;
                if (c->cpl == 3 && !(ge & (u32)X_US))
                    continue;
                u64 ngpa = (u64)(ge & 0xfffff000u);
                if (ngpa >= c->ram_size)
                    continue;
                u8 npi = page_info[ngpa >> 12];
                if (!(npi & PI_RAM))
                    continue;
                bool nwritable = upper_write && (ge & (u32)X_RW) && (ge & (u32)X_D) && !(npi & (PI_CODE | PI_PT));
                u32 pnode = 0;
                if (nwritable && !(npi & PI_DIRECT)) {
                    pnode = rmap_node_alloc_try();
                    if (!pnode)
                        nwritable = false;
                }
                shadow_l0[j] = ngpa | PTE_VALID | PTE_AF | PTE_SH | PTE_NG | PTE_PXN | PTE_UXN | (nwritable ? AP_RW : AP_RO);
                if (pnode)
                    rmap_insert_node(ngpa, &shadow_l0[j], pnode);
            }
            return;
        }
        u64 *guest_l0 = (u64 *)((u64)w->leaf & ~0xfffULL);
        bool upper_write = walk_upper_write(w);
        for (u32 j = win_start; j < win_end; j++) {
            if (j == idx || shadow_l0[j])
                continue;
            u64 ge = __atomic_load_n(&guest_l0[j], __ATOMIC_RELAXED);
            if ((ge & (X_P | X_A)) != (X_P | X_A))
                continue;
            if (c->cpl == 3 && !(ge & X_US))
                continue;
            u64 ngpa = ge & X_ADDR;
            if (ngpa >= c->ram_size)
                continue;
            u8 npi = page_info[ngpa >> 12];
            if (!(npi & PI_RAM))
                continue;
            bool nwritable = upper_write && (ge & X_RW) && (ge & X_D) && !(npi & (PI_CODE | PI_PT));
            u32 pnode = 0;
            if (nwritable && !(npi & PI_DIRECT)) {
                pnode = rmap_node_alloc_try();
                if (!pnode)
                    nwritable = false;
            }
            shadow_l0[j] = ngpa | PTE_VALID | PTE_AF | PTE_SH | PTE_NG | PTE_PXN | PTE_UXN | (nwritable ? AP_RW : AP_RO);
            if (pnode)
                rmap_insert_node(ngpa, &shadow_l0[j], pnode);
        }
    } else {
        u64 base_gpa = w->gpa & ~0x1fffffULL;
        bool lw = w->write && w->dirty;
        for (u32 j = win_start; j < win_end; j++) {
            if (j == idx || shadow_l0[j])
                continue;
            u64 ngpa = base_gpa + ((u64)j << 12);
            if (ngpa >= c->ram_size)
                continue;
            u8 npi = page_info[ngpa >> 12];
            if (!(npi & PI_RAM))
                continue;
            bool nwritable = lw && !(npi & (PI_CODE | PI_PT));
            u32 pnode = 0;
            if (nwritable && !(npi & PI_DIRECT)) {
                pnode = rmap_node_alloc_try();
                if (!pnode)
                    nwritable = false;
            }
            shadow_l0[j] = ngpa | PTE_VALID | PTE_AF | PTE_SH | PTE_NG | PTE_PXN | PTE_UXN | (nwritable ? AP_RW : AP_RO);
            if (pnode)
                rmap_insert_node(ngpa, &shadow_l0[j], pnode);
        }
    }
}

static inline void shadow_init_l0_concurrent(u32 idx, u32 vi, u64 gt, u64 va_base, u64 *l1_slot) {
    memset(pool_page(idx), 0, 4096);
    ShadowDesc *d = &desc[idx];
    d->guest_table = gt;
    d->va_base = va_base;
    d->view = vi;
    d->level = 0;
    d->next_mirror = 0;
    d->writes = 0;
    d->xmark_count = 0;
    d->parent = l1_slot;
    if (gt != ~0ULL && gt < c->ram_size) {
        u32 fr = (u32)(gt >> 12);
        d->next_mirror = mirror_head[fr];
        mirror_head[fr] = idx + 1u;
    }
    __asm__ volatile("dsb ishst" : : : "memory");
    __atomic_store_n(l1_slot, VA_TO_IPA((u64)pool_page(idx)) | PTE_VALID, __ATOMIC_RELEASE);
}

// Concurrent shadow fill under mon_read_lock + per-(view, 2 MiB) pt_lock (+ per-vCPU pool/rmap slabs).
// Returns true if the fault was completely handled (or should retry); returns false to fall back to exclusive mon_lock().
static bool handle_data_abort_fill_concurrent(View *v, u64 far, const Walk *w_in, u32 access, bool write, bool perm) {
    Walk lw = *w_in;
    Walk *wp = &lw;
    if (wp->walk_mode == 2)
        return false;
    if (wp->walk_mode != 0)
        far = (u32)far;
    u32 vi = (u32)(v - views);
    mon_read_lock();
    u64 gt_root = v->cr3 & X_ADDR;
    if (gt_root < c->ram_size && !(__atomic_load_n(&page_info[gt_root >> 12], __ATOMIC_ACQUIRE) & PI_PT)) {
        mon_read_unlock();
        return false;
    }
    // Walk existing upper shadow levels L3 -> L2 -> L1 (immutable while mon_read_lock is held).
    u64 table_va = (far >> 47) ? v->root1 : v->root0;
    u64 v3 = __atomic_load_n(&((u64 *)table_va)[(far >> 39) & 0x1ff], __ATOMIC_ACQUIRE);
    if (!is_table_desc(v3)) {
        mon_read_unlock();
        return false;
    }
    u64 l2_va = IPA_TO_VA(v3 & PTE_ADDR);
    ShadowDesc *d2 = &desc[pool_index((void *)l2_va)];
    if (__atomic_load_n(&d2->writes, __ATOMIC_RELAXED))
        __atomic_store_n(&d2->writes, 0u, __ATOMIC_RELAXED);
    u64 v2 = __atomic_load_n(&((u64 *)l2_va)[(far >> 30) & 0x1ff], __ATOMIC_ACQUIRE);
    if (!is_table_desc(v2)) {
        mon_read_unlock();
        return false;
    }
    u64 l1_va = IPA_TO_VA(v2 & PTE_ADDR);
    ShadowDesc *d1 = &desc[pool_index((void *)l1_va)];
    if (__atomic_load_n(&d1->writes, __ATOMIC_RELAXED))
        __atomic_store_n(&d1->writes, 0u, __ATOMIC_RELAXED);
    u64 *l1_slot = &((u64 *)l1_va)[(far >> 21) & 0x1ff];

    // If L1 slot needs a brand-new L0 table mirroring a guest L0 table frame, acquire mirror_lock BEFORE pt_lock (Level 1 -> Level 2).
    u64 l1_peek = __atomic_load_n(l1_slot, __ATOMIC_ACQUIRE);
    bool want_2m_peek = wp->leaf_level >= 1 && !(c->hugepages_disabled & 1u) && chunk_2m_clean_ram(wp->gpa & ~0x1fffffULL);
    u64 held_gt = ~0ULL;
    if (!want_2m_peek && !is_table_desc(l1_peek)) {
        u64 gt = wp->leaf_level == 0 ? (wp->read[1] & X_ADDR) : ~0ULL;
        if (gt != ~0ULL && gt < c->ram_size) {
            if (!(__atomic_load_n(&page_info[gt >> 12], __ATOMIC_ACQUIRE) & PI_PT)) {
                mon_read_unlock();
                return false; // needs brand-new PI_PT write-protection + tracked_new under exclusive lock
            }
            mirror_lock_acquire(mirror_lock_bucket((u32)(gt >> 12)));
            if (!(__atomic_load_n(&page_info[gt >> 12], __ATOMIC_ACQUIRE) & PI_PT)) {
                mirror_lock_release();
                mon_read_unlock();
                return false; // PI_PT was concurrently cleared; fall back to mon_lock() to re-protect
            }
            held_gt = gt;
        }
    }

    pt_lock_acquire_one(pt_lock_bucket(vi, far >> 21));

    if (!walk_still_valid(wp)) {
        MmuWalkSample ws = mmu_walk_begin(true);
        *wp = x86_walk(c->cr3, far, access, true);
        mmu_walk_end(true, ws);
        if (!wp->ok || (!is_ram(wp->gpa) && !is_direct(wp->gpa))) {
            pt_locks_release_all();
            mirror_lock_release();
            mon_read_unlock();
            return true; // retry guest access
        }
    }

    u64 gpa = wp->gpa & ~0xfffULL;
    u8 pi = gpa < PRIV_IPA ? __atomic_load_n(&page_info[gpa >> 12], __ATOMIC_ACQUIRE) : 0;
    if (write && (pi & (PI_CODE | PI_PT))) {
        pt_locks_release_all();
        mirror_lock_release();
        mon_read_unlock();
        return false;
    }

    // Path A: 2 MiB L2 Block install / upgrade.
    if (wp->leaf_level >= 1 && !(c->hugepages_disabled & 1u)) {
        u64 base_gpa = wp->gpa & ~0x1fffffULL;
        if (chunk_2m_clean_ram(base_gpa)) {
            u64 old1 = *l1_slot;
            if (!(old1 & 1) || is_block_desc(old1)) {
                if (is_block_desc(old1) && (old1 & PTE_ADDR) == base_gpa &&
                    (!write || (old1 & AP_RO) == AP_RW)) {
                    if (perm) {
                        c->stat_dirty++;
                        tlbi_va(view_asid(vi), far & ~0x1fffffULL);
                    } else {
                        c->stat_fills++;
                        __asm__ volatile("dsb ishst");
                    }
                    pt_locks_release_all();
                    mirror_lock_release();
                    mon_read_unlock();
                    return true;
                }
                bool writable = wp->write && wp->dirty;
                bool was_rw = is_block_desc(old1) && (old1 & AP_RO) == AP_RW && (old1 & PTE_ADDR) == base_gpa;
                u32 rnode2m = (writable && !was_rw) ? rmap2m_node_alloc_try() : 0u;
                if (!writable || was_rw || rnode2m != 0u) {
                    if (is_block_desc(old1) && (old1 & PTE_ADDR) != base_gpa) {
                        if ((old1 & AP_RO) == AP_RW && (old1 & PTE_ADDR) < c->ram_size)
                            rmap2m_remove(old1 & PTE_ADDR, l1_slot);
                        *l1_slot = 0;
                        tlbi_va(view_asid(vi), far & ~0x1fffffULL);
                        old1 = 0;
                        was_rw = false;
                    }
                    *l1_slot = base_gpa | PTE_BLOCK | PTE_AF | PTE_SH | PTE_NG | PTE_PXN | PTE_UXN | (writable ? AP_RW : AP_RO);
                    if (writable && !was_rw)
                        rmap2m_insert_node(base_gpa, l1_slot, rnode2m);
                    else if (!writable && was_rw)
                        rmap2m_remove(base_gpa, l1_slot);
                    if (!(old1 & 1))
                        c->stat_hp_2m_fills++;
                    if (perm) {
                        c->stat_dirty++;
                        tlbi_va(view_asid(vi), far & ~0x1fffffULL);
                    } else {
                        c->stat_fills++;
                        __asm__ volatile("dsb ishst");
                    }
                    pt_locks_release_all();
                    mirror_lock_release();
                    mon_read_unlock();
                    return true;
                }
            }
        }
    }

    // Path B: L0 Shadow Table (4 KiB / 64 KiB PTE_CONT + 32-page prefetch).
    u64 l1e = *l1_slot;
    if (!is_table_desc(l1e)) {
        u64 gt = wp->leaf_level == 0 ? (wp->read[1] & X_ADDR) : ~0ULL;
        if (gt != ~0ULL && gt < c->ram_size && gt != held_gt) {
            pt_locks_release_all();
            mirror_lock_release();
            mon_read_unlock();
            return false; // need mirror_lock(gt) before pt_lock
        }
        u32 idx;
        if (!pool_pop_page_concurrent(&idx)) {
            pt_locks_release_all();
            mirror_lock_release();
            mon_read_unlock();
            return false; // pool low: fall back to mon_lock() -> pool_reclaim()
        }
        if (is_block_desc(l1e)) {
            // Break-Before-Make Zap-on-Split of existing 2 MiB L2 Block before publishing L0 child table.
            if ((l1e & AP_RO) == AP_RW && (l1e & PTE_ADDR) < c->ram_size)
                rmap2m_remove(l1e & PTE_ADDR, l1_slot);
            *l1_slot = 0;
            tlbi_va(view_asid(vi), far & ~0x1fffffULL);
            c->stat_hp_2m_splits++;
        }
        shadow_init_l0_concurrent(idx, vi, gt, far & ~0x1fffffULL, l1_slot);
        l1e = *l1_slot;
    }
    mirror_lock_release();

    u64 *shadow_l0 = (u64 *)IPA_TO_VA(l1e & PTE_ADDR);
    ShadowDesc *d0 = &desc[pool_index(shadow_l0)];
    if (__atomic_load_n(&d0->writes, __ATOMIC_RELAXED))
        __atomic_store_n(&d0->writes, 0u, __ATOMIC_RELAXED);
    u64 *slot = &shadow_l0[(far >> 12) & 0x1ffu];
    u64 old = *slot;
    bool writable = wp->write && wp->dirty && !(pi & (PI_CODE | PI_PT));
    bool need_rmap = writable && gpa < c->ram_size && !(pi & PI_DIRECT);
    u32 rnode = 0;

    if ((old & 1) && (old & PTE_CONT)) {
        if ((old & PTE_ADDR) == gpa && (!write || (old & AP_RO) == AP_RW)) {
            if (perm) {
                c->stat_dirty++;
                tlbi_va(view_asid(vi), far);
            } else {
                shadow_prefetch_l0(wp, far, slot, pi);
                c->stat_fills++;
                __asm__ volatile("dsb ishst");
            }
            pt_locks_release_all();
            mon_read_unlock();
            return true;
        }
        if (need_rmap) {
            rnode = rmap_node_alloc_try();
            if (!rnode) {
                pt_locks_release_all();
                mon_read_unlock();
                return false;
            }
        }
        break_cont_group(slot, d0, true);
        old = *slot;
    }

    if (!old && !(c->hugepages_disabled & 2u) && !(pi & PI_DIRECT) &&
        try_install_cont_64k(wp, far, slot, gpa, write)) {
        if (rnode)
            rmap_node_free(rnode);
    } else {
        bool was_rw = (old & 1) && (old & AP_RO) == AP_RW && (old & PTE_ADDR) == gpa;
        if (need_rmap && !was_rw && !rnode) {
            rnode = rmap_node_alloc_try();
            if (!rnode) {
                pt_locks_release_all();
                mon_read_unlock();
                return false;
            }
        }
        u64 pte = gpa | PTE_VALID | PTE_AF | PTE_SH | PTE_NG | PTE_PXN | PTE_UXN | (old & PTE_X_MARK) | (writable ? AP_RW : AP_RO);
        if ((old & 1) && (old & AP_RO) == AP_RW && (!writable || (old & PTE_ADDR) != gpa))
            rmap_remove(old & PTE_ADDR, slot);
        if ((old & 1) && (old & PTE_ADDR) != gpa) {
            *slot = old & PTE_X_MARK;
            tlbi_va(view_asid(vi), far);
        }
        *slot = pte;
        if (was_rw && !writable)
            tlbi_va(view_asid(vi), far);
        if (need_rmap && !was_rw) {
            rmap_insert_node(gpa, slot, rnode);
            rnode = 0;
        }
        if (rnode)
            rmap_node_free(rnode);
    }

    if (perm) {
        c->stat_dirty++;
        tlbi_va(view_asid(vi), far);
    } else {
        shadow_prefetch_l0(wp, far, slot, pi);
        c->stat_fills++;
        __asm__ volatile("dsb ishst");
    }
    pt_locks_release_all();
    mon_read_unlock();
    return true;
}

static inline void mirror_unlink_locked(u32 fr, u32 idx) {
    u32 *link = &mirror_head[fr];
    while (*link) {
        if (*link == idx + 1u) {
            *link = desc[idx].next_mirror;
            desc[idx].next_mirror = 0;
            return;
        }
        link = &desc[*link - 1u].next_mirror;
    }
}

#define MAX_CONC_XINV 64u

typedef struct {
    u32 view;
    u32 why;
    u64 va;
    u64 old_pte;
    u64 cr3;
    u8 is_priv;
    u8 same_gpa;
} ConcXInv;

static inline u32 l0_scan_page_xmarks(const u64 *t, bool *has_rw) {
    u32 xmarks = 0;
    u64 any_rw = 0;
    for (u32 j = 0; j < 512u; j++) {
        u64 e = t[j];
        if (e & PTE_X_MARK)
            xmarks++;
        any_rw |= (u64)((e & (1ULL | AP_RO)) == (1ULL | AP_RW));
    }
    *has_rw = any_rw != 0;
    return xmarks;
}

static inline void l0_collect_xmarks(const u64 *t, const ShadowDesc *d, u32 why, ConcXInv *xinv, u32 *n_xinv) {
    u32 view = d->view;
    u64 cr3 = views[view].cr3;
    u8 is_priv = (u8)(views[view].keeper || !c->share_user);
    for (u32 j = 0; j < 512u; j++) {
        u64 e = t[j];
        if ((e & PTE_X_MARK) && *n_xinv < MAX_CONC_XINV) {
            ConcXInv *xi = &xinv[(*n_xinv)++];
            xi->view = view;
            xi->why = why;
            xi->va = pte_va(&t[j], d);
            xi->old_pte = e;
            xi->cr3 = cr3;
            xi->is_priv = is_priv;
            xi->same_gpa = 0;
        }
    }
}

static void l0_deferred_cleanup(u32 idx, bool has_rw) {
    if (has_rw) {
        u64 *t = pool_page(idx);
        for (u32 j = 0; j < 512u; j++) {
            u64 sv = t[j];
            if ((sv & (1ULL | AP_RO)) == (1ULL | AP_RW) && (sv & PTE_ADDR) < c->ram_size)
                rmap_remove(sv & PTE_ADDR, &t[j]);
        }
    }
    pool_push_page_concurrent(idx);
}

// Concurrent PI_PT 64-bit guest page-table write (plain aligned 8B store / 64-bit CAS / SWP / LSE).
// Supports:
//   - Level-0 (PT) leaf updates + concurrent pt_flood / nobody_home L0 unshadow (when zero PTE_X_MARK),
//   - Level-1 (PD) 2 MiB L2 Block zap + concurrent child L0 table unshadow (when zero PTE_X_MARK).
// Runs under mon_read_lock + ascending mirror_locks + ascending pt_locks, deferring 512-entry rmap_remove
// and pool_slab return until after pt_locks & mirror_locks are released (still under mon_read_lock).
static bool handle_data_abort_pt_write_concurrent(u64 far, const Walk *w_in, u32 access) {
    Walk lw = *w_in;
    Walk *wp = &lw;
    if (!is_ram(wp->gpa) || wp->walk_mode == 2)
        return false;
    u32 word = *(u32 *)c->elr;
    ArmAccess a;
    u8 w_buf[32];
    u32 w_total = 0, w_rn = 0;
    u64 w_ea = 0;
    bool w_wb = false, w_all_zero = false;
    i64 w_wb_delta = 0;
    u32 kind = 0; // 1=plain, 2=cas, 3=swp, 4=lse, 5=wide8/16/32 (L0 only)
    u32 op_bytes = 8u;
    if (arm_decode(word, &a) && !a.load && (a.bytes == 8u || a.bytes == 4u) &&
        !(wp->gpa & (u64)(a.bytes - 1u)) && !arm_splits(arm_address(word, &a), &a)) {
        kind = 1u;
        op_bytes = a.bytes;
    } else if ((word & 0xBFE0FC00u) == 0x88E0FC00u) {
        u32 bytes = (word & 0x40000000u) ? 8u : 4u;
        if (!(wp->gpa & (u64)(bytes - 1u))) {
            kind = 2u;
            op_bytes = bytes;
        }
    } else if ((word & 0xBFE0FC00u) == 0xB8E08000u) {
        u32 bytes = (word & 0x40000000u) ? 8u : 4u;
        if (!(wp->gpa & (u64)(bytes - 1u))) {
            kind = 3u;
            op_bytes = bytes;
        }
    } else if ((word & 0xBF20CC00u) == 0xB8200000u) {
        u32 bytes = (word & 0x40000000u) ? 8u : 4u;
        if (!(wp->gpa & (u64)(bytes - 1u)) && !(far & (u64)(bytes - 1u))) {
            kind = 4u;
            op_bytes = bytes;
        }
    } else if (decode_pt_wide_store(word, far, w_buf, &w_total, &w_ea, &w_rn, &w_wb, &w_wb_delta, &w_all_zero) &&
               (w_total == 8u || w_total == 16u || w_total == 32u) &&
               !(w_ea & 7ULL) && ((w_ea & 0xfffULL) + w_total <= 4096u)) {
        kind = 5u;
    }
    if (!kind)
        return false;

    mon_read_lock();
    if (!walk_still_valid(wp)) {
        MmuWalkSample ws = mmu_walk_begin(true);
        *wp = x86_walk(c->cr3, far, access, true);
        mmu_walk_end(true, ws);
        if (!wp->ok || (!is_ram(wp->gpa) && !is_direct(wp->gpa))) {
            mon_read_unlock();
            return true; // retry guest access
        }
        if (!is_ram(wp->gpa) || (kind != 5u && (wp->gpa & (u64)(op_bytes - 1u)))) {
            mon_read_unlock();
            return false;
        }
    }
    u32 fr = (u32)(wp->gpa >> 12);
    u8 pi = __atomic_load_n(&page_info[fr], __ATOMIC_ACQUIRE);
    if (!(pi & PI_PT) || (pi & PI_CODE)) {
        mon_read_unlock();
        return false;
    }
    u64 base_gpa = kind == 5u ? ((wp->gpa & ~0xfffULL) | (w_ea & 0xfffULL)) : (wp->gpa & ~7ULL);
    u32 slot_i = (u32)((base_gpa & 0xfffULL) >> 3);
    u32 nslots = kind == 5u ? (w_total >> 3) : 1u;
    bool is_wide_zero = (kind == 5u) && (w_total >= 16u) && w_all_zero;
    u64 *slot8 = (u64 *)RAM(base_gpa);

    // Determine Level-1 mirror_locks in strictly ascending order.
    // For a level-1 (PD) write whose guest PDE currently points to a RAM L0 table, acquire both
    // mirror_lock(fr) and mirror_lock(child_gt) up front before any Level-2 pt_lock.
    u32 b_main = mirror_lock_bucket(fr);
    u32 m_buckets[2];
    u32 nm_locks = 1u;
    m_buckets[0] = b_main;
    u32 it_peek = __atomic_load_n(&mirror_head[fr], __ATOMIC_ACQUIRE);
    if (it_peek && __atomic_load_n(&desc[it_peek - 1u].level, __ATOMIC_RELAXED) == 1u) {
        u64 peek_ge = __atomic_load_n(slot8, __ATOMIC_ACQUIRE);
        if ((peek_ge & X_P) && !(peek_ge & X_PS)) {
            u64 cg = peek_ge & X_ADDR;
            if (cg < c->ram_size) {
                u32 b_child = mirror_lock_bucket((u32)(cg >> 12));
                if (b_child < b_main) {
                    m_buckets[0] = b_child;
                    m_buckets[1] = b_main;
                    nm_locks = 2u;
                } else if (b_child > b_main) {
                    m_buckets[1] = b_child;
                    nm_locks = 2u;
                }
            }
        }
    }
    mirror_lock_acquire_many(m_buckets, nm_locks);

    u32 it = mirror_head[fr];
    if (!it) {
        // Stale PI_PT: mirror list is already empty while we hold mirror_lock(fr); clear PI_PT lock-free and retry.
        __atomic_fetch_and(&page_info[fr], (u8)~PI_PT, __ATOMIC_RELEASE);
        c->stat_pt_stale++;
        mirror_locks_release_all();
        mon_read_unlock();
        return true;
    }
    u32 m_idx[MAX_CONC_MIRRORS];
    u64 pt_bmask[PT_LOCK_BUCKETS / 64u];
    memset(pt_bmask, 0, sizeof(pt_bmask));
    u32 nm = 0;
    u32 lvl = desc[it - 1u].level;
    if (lvl > 1u || ((kind == 5u || op_bytes == 4u) && lvl != 0u)) {
        mirror_locks_release_all();
        mon_read_unlock();
        return false;
    }
    for (; it; it = desc[it - 1u].next_mirror) {
        if (nm >= MAX_CONC_MIRRORS) {
            mirror_locks_release_all();
            mon_read_unlock();
            return false;
        }
        ShadowDesc *d = &desc[it - 1u];
        if (d->level != lvl || (views[d->view].cpl & 24u) == 8u) {
            mirror_locks_release_all();
            mon_read_unlock();
            return false;
        }
        u32 pb;
        if (lvl == 1u) {
            bool nobody_home = shadow_desc_nobody_home(d);
            u32 l1_lim = pt_flood_threshold(d, nobody_home, false);
            if (nobody_home || d->writes >= l1_lim) {
                mirror_locks_release_all();
                mon_read_unlock();
                return false; // L1 table flood/teardown stays on exclusive mon_lock
            }
            pb = pt_lock_bucket(d->view, (d->va_base >> 21) + (u64)slot_i);
        } else {
            pb = pt_lock_bucket(d->view, d->va_base >> 21);
        }
        pt_bmask[pb >> 6] |= 1ULL << (pb & 63u);
        m_idx[nm] = it - 1u;
        nm++;
    }

    // Acquire all unique pt_locks in strictly ascending order via 128-byte bitset (O(nm + 16)).
    pt_lock_acquire_bitset(pt_bmask);

    // Pre-mutation safety audit (holding Level 0 + Level 1 + Level 2 locks; guest RAM untouched on bail).
    // Supports concurrent PTE_X_MARK invalidation up to MAX_CONC_XINV entries (deferred lock-free after unlock).
    u8 m_flags[MAX_CONC_MIRRORS]; // bit 0: nobody_home, bit 1: has_rw, bit 2: has_xmark
    u32 m_child_idx[MAX_CONC_MIRRORS];
    u32 xmark_budget = 0;
    if (lvl == 0u) {
        for (u32 k = 0; k < nm; k++) {
            ShadowDesc *d = &desc[m_idx[k]];
            u64 *t = pool_page(m_idx[k]);
            bool nobody_home = shadow_desc_nobody_home(d);
            m_flags[k] = nobody_home ? 1u : 0u;
            m_child_idx[k] = ~0u;
            u32 l0_lim = pt_flood_threshold(d, nobody_home, is_wide_zero);
            bool may_flood = (d->writes >= l0_lim) ||
                             (nobody_home && !(c->keeper_inactive_guard && views[d->view].keeper));
            if (may_flood) {
                if (!d->parent || !is_table_desc(*d->parent) || (*d->parent & PTE_ADDR) != VA_TO_IPA((u64)t)) {
                    pt_locks_release_all();
                    mirror_locks_release_all();
                    mon_read_unlock();
                    return false;
                }
                if (views[d->view].sees_shared && (((views[d->view].cpl & 4) && d->va_base < (1ULL << 32)) ||
                    (d->va_base >= SHARED_USER_BASE && d->va_base < SHARED_USER_END))) {
                    pt_locks_release_all();
                    mirror_locks_release_all();
                    mon_read_unlock();
                    return false;
                }
                bool has_rw = false;
                u32 xm = l0_scan_page_xmarks(t, &has_rw);
                if (xmark_budget + xm > MAX_CONC_XINV) {
                    pt_locks_release_all();
                    mirror_locks_release_all();
                    mon_read_unlock();
                    return false;
                }
                xmark_budget += xm;
                if (has_rw)
                    m_flags[k] |= 2u;
                if (xm)
                    m_flags[k] |= 4u;
            } else {
                for (u32 s = 0; s < nslots; s++) {
                    if (t[slot_i + s] & PTE_X_MARK) {
                        if ((t[slot_i + s] & PTE_CONT) || xmark_budget + 1u > MAX_CONC_XINV) {
                            pt_locks_release_all();
                            mirror_locks_release_all();
                            mon_read_unlock();
                            return false;
                        }
                        xmark_budget++;
                        m_flags[k] |= 4u;
                    }
                }
            }
        }
    } else {
        for (u32 k = 0; k < nm; k++) {
            ShadowDesc *d = &desc[m_idx[k]];
            u64 *t = pool_page(m_idx[k]);
            u64 sv = t[slot_i];
            m_flags[k] = 0u;
            m_child_idx[k] = ~0u;
            if (!sv || is_block_desc(sv))
                continue;
            if (!is_table_desc(sv)) {
                pt_locks_release_all();
                mirror_locks_release_all();
                mon_read_unlock();
                return false;
            }
            if (views[d->view].sees_shared && (((views[d->view].cpl & 4) && pte_va(&t[slot_i], d) < (1ULL << 32)) ||
                (pte_va(&t[slot_i], d) >= SHARED_USER_BASE && pte_va(&t[slot_i], d) < SHARED_USER_END))) {
                pt_locks_release_all();
                mirror_locks_release_all();
                mon_read_unlock();
                return false;
            }
            u32 cidx = pool_index((void *)IPA_TO_VA(sv & PTE_ADDR));
            ShadowDesc *cd = &desc[cidx];
            if (cd->level != 0u) {
                pt_locks_release_all();
                mirror_locks_release_all();
                mon_read_unlock();
                return false;
            }
            if (cd->guest_table != ~0ULL && cd->guest_table < c->ram_size) {
                u32 cb = mirror_lock_bucket((u32)(cd->guest_table >> 12));
                bool held = false;
                for (u32 bi = 0; bi < nm_locks; bi++)
                    if (m_buckets[bi] == cb) { held = true; break; }
                if (!held) {
                    pt_locks_release_all();
                    mirror_locks_release_all();
                    mon_read_unlock();
                    return false;
                }
            }
            bool has_rw = false;
            u32 xm = l0_scan_page_xmarks(pool_page(cidx), &has_rw);
            if (xmark_budget + xm > MAX_CONC_XINV) {
                pt_locks_release_all();
                mirror_locks_release_all();
                mon_read_unlock();
                return false;
            }
            xmark_budget += xm;
            m_child_idx[k] = cidx;
            if (has_rw)
                m_flags[k] |= 2u;
            if (xm)
                m_flags[k] |= 4u;
        }
    }

    // Execute the atomic 64-bit or 32-bit guest RAM update while holding mirror_locks + all mirrors' pt_locks.
    u64 old_val = 0, next_val = 0;
    u64 w_old[4], w_next[4];
    bool run_zap = false;
    u32 rs = (word >> 16) & 31u, rt = word & 31u;
    if (op_bytes == 4u) {
        u32 *slot4 = (u32 *)RAM(wp->gpa);
        if (kind == 1u) {
            u32 val32 = (u32)(a.rt == 31 ? 0 : c->x[a.rt]);
            old_val = __atomic_exchange_n(slot4, val32, __ATOMIC_SEQ_CST);
            next_val = val32;
            run_zap = true;
        } else if (kind == 2u) {
            u32 rs_v = (u32)(rs == 31 ? 0 : c->x[rs]), rt_v = (u32)(rt == 31 ? 0 : c->x[rt]);
            u32 expected = rs_v;
            bool changed = __atomic_compare_exchange_n(slot4, &expected, rt_v, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
            old_val = expected;
            next_val = changed ? rt_v : old_val;
            run_zap = next_val != old_val;
        } else if (kind == 3u) {
            u32 rs_v = (u32)(rs == 31 ? 0 : c->x[rs]);
            old_val = __atomic_exchange_n(slot4, rs_v, __ATOMIC_SEQ_CST);
            next_val = rs_v;
            run_zap = next_val != old_val;
        } else {
            u32 op = (word >> 12) & 3u;
            u32 v = (u32)(rs == 31 ? 0 : c->x[rs]);
            u32 old32 = op == 0 ? __atomic_fetch_add(slot4, v, __ATOMIC_SEQ_CST) :
                        op == 1 ? __atomic_fetch_and(slot4, ~v, __ATOMIC_SEQ_CST) :
                        op == 2 ? __atomic_fetch_xor(slot4, v, __ATOMIC_SEQ_CST) :
                                  __atomic_fetch_or(slot4, v, __ATOMIC_SEQ_CST);
            old_val = old32;
            next_val = op == 0 ? (u32)(old32 + v) : op == 1 ? (u32)(old32 & ~v) : op == 2 ? (u32)(old32 ^ v) : (u32)(old32 | v);
            run_zap = next_val != old_val;
        }
    } else if (kind == 1u) {
        u64 val = a.rt == 31 ? 0 : c->x[a.rt];
        old_val = __atomic_exchange_n(slot8, val, __ATOMIC_SEQ_CST);
        next_val = val;
        run_zap = true;
    } else if (kind == 2u) {
        u64 rs_v = rs == 31 ? 0 : c->x[rs], rt_v = rt == 31 ? 0 : c->x[rt];
        u64 expected = rs_v;
        bool changed = __atomic_compare_exchange_n(slot8, &expected, rt_v, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
        old_val = expected;
        next_val = changed ? rt_v : old_val;
        run_zap = next_val != old_val;
    } else if (kind == 3u) {
        u64 rs_v = rs == 31 ? 0 : c->x[rs];
        old_val = __atomic_exchange_n(slot8, rs_v, __ATOMIC_SEQ_CST);
        next_val = rs_v;
        run_zap = next_val != old_val;
    } else if (kind == 4u) {
        u32 op = (word >> 12) & 3u;
        u64 v = rs == 31 ? 0 : c->x[rs];
        old_val = op == 0 ? __atomic_fetch_add(slot8, v, __ATOMIC_SEQ_CST) :
                  op == 1 ? __atomic_fetch_and(slot8, ~v, __ATOMIC_SEQ_CST) :
                  op == 2 ? __atomic_fetch_xor(slot8, v, __ATOMIC_SEQ_CST) :
                            __atomic_fetch_or(slot8, v, __ATOMIC_SEQ_CST);
        next_val = op == 0 ? old_val + v : op == 1 ? old_val & ~v : op == 2 ? old_val ^ v : old_val | v;
        run_zap = next_val != old_val;
    } else {
        for (u32 s = 0; s < nslots; s++) {
            u64 v;
            memcpy(&v, w_buf + (size_t)s * 8u, 8);
            w_old[s] = __atomic_exchange_n(&slot8[s], v, __ATOMIC_SEQ_CST);
            w_next[s] = v;
        }
        old_val = w_old[0];
        next_val = w_next[0];
        run_zap = true;
    }

    u32 detached_idx[MAX_CONC_MIRRORS];
    u8 detached_rw[MAX_CONC_MIRRORS];
    u32 n_detached = 0;
    u64 tlbi_va_ops[MAX_CONC_MIRRORS];
    u32 n_tlbi_va = 0;
    u64 tlbi_asid_mask[4] = {0, 0, 0, 0}; // bitset over views 0..255 (asid = view + 1)
    bool any_tlbi_asid = false;
    u32 clear_pi_pt_frs[8];
    u32 n_clear_pi_pt = 0;
    ConcXInv xinv[MAX_CONC_XINV];
    u32 n_xinv = 0;

    bool any_arch_diff = false;
    if (op_bytes == 4u) {
        any_arch_diff = true;
    } else if (kind == 5u) {
        for (u32 s = 0; s < nslots && !any_arch_diff; s++)
            if (!pte_arch_same(w_old[s], w_next[s], 0))
                any_arch_diff = true;
    } else {
        any_arch_diff = !pte_arch_same(old_val, next_val, lvl);
    }

    if (run_zap && any_arch_diff) {
        bool populate_present = (kind != 5u && op_bytes == 8u) && !(old_val & X_P) && (next_val & X_P) &&
                                ((next_val & X_ADDR) >= 0x1000ULL) && ((next_val & X_ADDR) < c->ram_size);
        if (lvl == 0u) {
            bool unlinked_any = false;
            for (u32 k = 0; k < nm; k++) {
                ShadowDesc *d = &desc[m_idx[k]];
                bool nobody_home = (m_flags[k] & 1u) != 0;
                if (!(populate_present && !nobody_home) && pt_flood_decision_ex(d, nobody_home, is_wide_zero)) {
                    if (m_flags[k] & 4u)
                        l0_collect_xmarks(pool_page(m_idx[k]), d, KILL_PT_FLOOD, xinv, &n_xinv);
                    *d->parent = 0;
                    mirror_unlink_locked(fr, m_idx[k]);
                    unlinked_any = true;
                    d->parent = 0;
                    d->guest_table = ~0ULL;
                    c->stat_pt_unshadow++;
                    detached_idx[n_detached] = m_idx[k];
                    detached_rw[n_detached] = (m_flags[k] >> 1) & 1u;
                    n_detached++;
                    tlbi_asid_mask[d->view >> 6] |= 1ULL << (d->view & 63u);
                    any_tlbi_asid = true;
                } else {
                    for (u32 s = 0; s < nslots; s++) {
                        if (kind == 5u && pte_arch_same(w_old[s], w_next[s], 0))
                            continue;
                        u64 *pte = &pool_page(m_idx[k])[slot_i + s];
                        u64 sv = *pte;
                        if (!sv)
                            continue;
                        if ((sv & 1) && (sv & PTE_CONT)) {
                            break_cont_group(pte, d, true);
                        } else {
                            u64 va = pte_va(pte, d);
                            *pte = 0;
                            if (sv & 1) {
                                if ((sv & AP_RO) == AP_RW && (sv & PTE_ADDR) < c->ram_size)
                                    rmap_remove(sv & PTE_ADDR, pte);
                                if (n_tlbi_va < MAX_CONC_MIRRORS) {
                                    tlbi_va_ops[n_tlbi_va++] = ((u64)view_asid(d->view) << 48) | ((va >> 12) & 0xFFFFFFFFFFFULL);
                                } else {
                                    tlbi_asid_mask[d->view >> 6] |= 1ULL << (d->view & 63u);
                                    any_tlbi_asid = true;
                                }
                            }
                            if ((sv & PTE_X_MARK) && n_xinv < MAX_CONC_XINV) {
                                d->xmark_count--;
                                ConcXInv *xi = &xinv[n_xinv++];
                                xi->view = d->view;
                                xi->why = KILL_PT_LEAF;
                                xi->va = va;
                                xi->old_pte = sv;
                                xi->cr3 = views[d->view].cr3;
                                xi->is_priv = (u8)(views[d->view].keeper || !c->share_user);
                                xi->same_gpa = 0;
                            }
                        }
                    }
                }
            }
            if (unlinked_any && !mirror_head[fr])
                clear_pi_pt_frs[n_clear_pi_pt++] = fr;
        } else {
            for (u32 k = 0; k < nm; k++) {
                ShadowDesc *d = &desc[m_idx[k]];
                if (!populate_present)
                    d->writes++;
                u64 *pte = &pool_page(m_idx[k])[slot_i];
                u64 sv = *pte;
                if (!sv)
                    continue;
                if (is_block_desc(sv)) {
                    u64 va = pte_va(pte, d);
                    *pte = 0;
                    if ((sv & AP_RO) == AP_RW && (sv & PTE_ADDR) < c->ram_size)
                        rmap2m_remove(sv & PTE_ADDR, pte);
                    tlbi_va_ops[n_tlbi_va++] = ((u64)view_asid(d->view) << 48) | ((va >> 12) & 0xFFFFFFFFFFFULL);
                    c->stat_pt_writes_zap++;
                } else if (is_table_desc(sv)) {
                    u32 cidx = m_child_idx[k];
                    ShadowDesc *cd = &desc[cidx];
                    if (m_flags[k] & 4u)
                        l0_collect_xmarks(pool_page(cidx), cd, KILL_PT_TABLE, xinv, &n_xinv);
                    *pte = 0;
                    if (cd->guest_table != ~0ULL && cd->guest_table < c->ram_size) {
                        u32 cfr = (u32)(cd->guest_table >> 12);
                        mirror_unlink_locked(cfr, cidx);
                        if (!mirror_head[cfr] && n_clear_pi_pt < 8u) {
                            bool dup = false;
                            for (u32 ci = 0; ci < n_clear_pi_pt; ci++)
                                if (clear_pi_pt_frs[ci] == cfr) { dup = true; break; }
                            if (!dup)
                                clear_pi_pt_frs[n_clear_pi_pt++] = cfr;
                        }
                    }
                    cd->parent = 0;
                    cd->guest_table = ~0ULL;
                    c->stat_pt_writes_zap++;
                    detached_idx[n_detached] = cidx;
                    detached_rw[n_detached] = (m_flags[k] >> 1) & 1u;
                    n_detached++;
                    tlbi_asid_mask[d->view >> 6] |= 1ULL << (d->view & 63u);
                    any_tlbi_asid = true;
                }
            }
        }
        // Strict ARMv8 BBM: single batched barrier covering all vae1is & aside1is BEFORE releasing locks.
        if (n_tlbi_va || any_tlbi_asid) {
            __asm__ volatile("dsb ishst" : : : "memory");
            for (u32 ti = 0; ti < n_tlbi_va; ti++)
                __asm__ volatile("tlbi vae1is, %0" : : "r"(tlbi_va_ops[ti]));
            if (any_tlbi_asid) {
                for (u32 w = 0; w < 4u; w++) {
                    u64 m = tlbi_asid_mask[w];
                    while (m) {
                        u32 bit = (u32)__builtin_ctzll(m);
                        m &= m - 1ULL;
                        u32 vi = (w << 6) | bit;
                        __asm__ volatile("tlbi aside1is, %0" : : "r"((u64)view_asid(vi) << 48));
                    }
                }
            }
            __asm__ volatile("dsb ish\n isb" : : : "memory");
        }
        // Clear PI_PT atomically while still holding mirror_lock(cfr) AFTER TLBI completes:
        // eliminates exclusive mon_lock() storms on empty-mirror table teardowns.
        for (u32 ci = 0; ci < n_clear_pi_pt; ci++) {
            u32 cfr = clear_pi_pt_frs[ci];
            if (!mirror_head[cfr])
                __atomic_fetch_and(&page_info[cfr], (u8)~PI_PT, __ATOMIC_RELEASE);
        }
    }

    pt_locks_release_all();
    mirror_locks_release_all();

    // Deferred 512-entry rmap_remove + pool_slab return and x86_walk same_gpa check run in parallel under mon_read_lock().
    for (u32 k = 0; k < n_detached; k++)
        l0_deferred_cleanup(detached_idx[k], detached_rw[k] != 0);

    if (n_xinv) {
        walk_any_tables = true;
        for (u32 xi = 0; xi < n_xinv; xi++) {
            u64 ov = xinv[xi].old_pte;
            if (ov & 1) {
                Walk now = x86_walk(xinv[xi].cr3, xinv[xi].va, 0, false);
                xinv[xi].same_gpa = (u8)(now.ok && (now.gpa & ~0xfffULL) == (ov & PTE_ADDR));
            }
        }
        walk_any_tables = false;
        // Execute HC_VIEW_INVALIDATE_BATCH while holding shared mon_read_lock() (after releasing mirror/pt locks):
        // blocks exclusive view_drop()/mark_x_slot() races, allows concurrent readers, preserves mon_read_lock -> translatorLock order.
        for (u32 xi = 0; xi < n_xinv; xi++) {
            zap_why = xinv[xi].why;
            mmu_xmark_zap(xinv[xi].old_pte, xinv[xi].view);
            if (!xinv[xi].same_gpa && (xinv[xi].old_pte & 1) && is_ram(xinv[xi].old_pte & PTE_ADDR)) {
                u32 old_fr = (u32)((xinv[xi].old_pte & PTE_ADDR) >> 12);
                if (__atomic_load_n(&page_info[old_fr], __ATOMIC_ACQUIRE) & PI_HOT_SMC) {
                    __atomic_fetch_and(&page_info[old_fr], (u8)~PI_HOT_SMC, __ATOMIC_RELEASE);
                    smc_hits[old_fr] = 0;
                }
            }
            inv_batch_queue(xinv[xi].view, xinv[xi].va, xinv[xi].why, xinv[xi].same_gpa, xinv[xi].is_priv);
        }
        zap_why = KILL_PT_LEAF;
        inv_batch_flush();
    }

    mon_read_unlock();

    c->stat_pt_writes++;
    if (kind == 1u) {
        arm_finish(&a, 0);
    } else if (kind == 2u) {
        if (rs != 31)
            c->x[rs] = old_val;
        c->elr += 4;
    } else if (kind == 5u) {
        if (w_wb)
            c->x[w_rn] += (u64)w_wb_delta;
        c->elr += 4;
    } else {
        if (rt != 31)
            c->x[rt] = old_val;
        c->elr += 4;
    }
    return true;
}

static void handle_data_abort(bool lower) {
    (void)lower;
    u64 far = c->far, esr = c->esr;
    u32 dfsc = esr & 0x3f;
    bool write = esr & (1 << 6);
    View *v = view_current();
    if ((dfsc & 0x3c) == 0x20 || dfsc == 0x21) {
        if (dfsc == 0x21 && (far & 0xfffULL) <= 0xff8ULL && (far & 7ULL) != 0) {
            u64 gva = is_legacy32() ? (u32)far : far;
            u32 arm_insn = *(u32 *)c->elr;
            if (canonical(gva) && (arm_insn & 0xFFE0FC00u) == 0xC8E0FC00u) {
                u32 rs = (arm_insn >> 16) & 31u;
                u32 rt = arm_insn & 31u;
                if (rs < 31u && rt < 31u && (!(c->mon_fp_mode & MON_FP_RES_X87) || (rs != 8u && rs != 9u && rt != 8u && rt != 9u))) {
                    u32 access = 2u | (c->cpl == 3 ? 4u : 0u);
                    Walk w = x86_walk(c->cr3, gva, access, true);
                    if (!w.ok) {
                        raise_pf(gva, w.fault_err, rip_here(c->elr));
                        return;
                    }
                    if (is_ram(w.gpa) && !is_direct(w.gpa) &&
                        !(__atomic_load_n(&page_info[w.gpa >> 12], __ATOMIC_ACQUIRE) & (PI_PT | PI_CODE))) {
                        u64 expect = c->x[rs], desired = c->x[rt], cur = 0;
                        u8 *p = (u8 *)RAM(w.gpa);
                        while (__atomic_exchange_n(&split_cas_lock, 1u, __ATOMIC_ACQUIRE))
                            __asm__ volatile("yield");
                        memcpy(&cur, p, 8);
                        if (cur == expect) {
                            memcpy(p, &desired, 8);
                            __asm__ volatile("dmb ish" ::: "memory");
                        }
                        __atomic_store_n(&split_cas_lock, 0u, __ATOMIC_RELEASE);
                        c->x[rs] = cur;
                        c->elr += 4;
                        return;
                    }
                }
            }
        }
        stop(STOP_UNSUPPORTED, rip_here(c->elr), 3, far, esr); // an alignment fault: split locked access
    }
    // The return-stack guard: drop all the entries and retry the one ARM load/store.
    u64 rs_base = PRIV_VA + engine_off_rstacks(cpu_index());
    if (far >= rs_base && far < rs_base + MAX_VIEWS * RSTACK_SLOT + RSTACK_BYTES) {
        if (c->x[R_FS] == (u64)c + 32768ULL)
            c->x[25] = c->rs_top;
        else
            c->x[R_RS] = c->rs_top;
        *(u64 *)c->rs_top = ~0ULL;
        return;
    }
    if (c->compat && (is_legacy32() || c->cpl == 3) && far >= (1ULL << 32) && !in_rep_stub(c->elr)) {
        // Stage-1 leaves >= 4 GiB unmapped in legacy32/compat so folded ARM64 addressing can omit 32-bit masking;
        // any wrap lands here once and retries the instruction single-step with addr_reg 32-bit truncation.
        u64 here = rip_here(c->elr);
        BlockEntry *cur_b = find_block(c->elr);
        u64 cur_start = cur_b ? (PRIV_VA + OFF_CC + (u64)cur_b->arm_off * 4ULL) : 0ULL;
        u64 cur_end = cur_b ? (cur_start + (u64)cur_b->arm_words * 4ULL) : 0ULL;
        if (!me->wrap_single_arm || !cur_b || c->elr < cur_start || c->elr >= cur_end || cur_start != me->wrap_single_arm) {
            rflags_sync_deferred();
            t2_sync_on_trap();
            for (int i = 0; i < 8; i++)
                c->x[i] = (u32)c->x[i];
            event_delivered = false;
            code_cache_reset = false;
            u64 single_arm = translate_here(here, 0, 0, true);
            me->wrap_single_arm = (!event_delivered && !code_cache_reset) ? single_arm : 0ULL;
            c->elr = single_arm;
            return;
        }
        me->wrap_single_arm = 0ULL;
    }
    if (!canonical(far)) {
        if (!c->model_kernel)
            shim_fault(13, 0, rip_here(c->elr), far);
        raise_gp(0, rip_here(c->elr));
        return;
    }
    u32 access = (write ? 2 : 0) | (c->cpl == 3 ? 4 : 0);
    MmuWalkSample walk_sample = mmu_walk_begin(false);
    Walk w = x86_walk(c->cr3, far, access, true);
    mmu_walk_end(false, walk_sample);
    if (!w.ok) {
        if (in_rep_stub(c->elr)) { // fault inside chunk stub -> rewind LR to plain element loop for exact #PF state
            c->elr = c->x[R_LR];
            return;
        }
        raise_pf(far, w.fault_err, rip_here(c->elr));
        return;
    }
    if (!is_ram(w.gpa) && !is_direct(w.gpa)) { // device hole: emulate the ARM access itself, so all x86 forms of a move or RMW work
        if (in_rep_stub(c->elr)) { // string instruction on a device: back to the plain per-element loop
            c->elr = c->x[R_LR];
            return;
        }
        ArmAccess a;
        if (!arm_decode(*(u32 *)c->elr, &a))
            stop(STOP_UNSUPPORTED, rip_here(c->elr), 4, far, esr); // pair, atomic or SIMD access to a device
        if (arm_splits(arm_address(*(u32 *)c->elr, &a), &a))
            stop(STOP_UNSUPPORTED, rip_here(c->elr), 15, far, esr); // part of it is on another page
        u64 val = a.rt == 31 ? 0 : c->x[a.rt];
        u64 r = 0;
        u64 reg = (w.gpa & ~0xfffULL) == c->hybrid_apic_page && a.bytes == 4 ? w.gpa & 0xfff : 0;
        // Hybrid HPET main counter EL1 fast read (0xfed000f0 4B/8B, 0xfed000f4 4B): read-only c0 seqlock,
        // calibrated against QEMU HPET every 1s with monotonic floor, zero VM exit and zero BQL.
        if (c->hybrid && a.load &&
            ((w.gpa == 0xfed000f0ULL && (a.bytes == 4 || a.bytes == 8)) ||
             (w.gpa == 0xfed000f4ULL && a.bytes == 4))) {
            u32 s1 = __atomic_load_n(&c0->hpet_fast_seq, __ATOMIC_ACQUIRE);
            if (!(s1 & 1u) && __atomic_load_n(&c0->hpet_fast_enabled, __ATOMIC_RELAXED)) {
                i64 off_ns = c0->hpet_fast_offset_ns;
                u64 expire_ns = c0->hpet_fast_expire_ns;
                u64 floor_tick = c0->hpet_fast_floor_tick;
                __asm__ volatile("dmb ishld" : : : "memory");
                u32 s2 = __atomic_load_n(&c0->hpet_fast_seq, __ATOMIC_RELAXED);
                if (s1 == s2) {
                    u64 raw_ns = (RSR(cntvct_el0) + c->tsc_counter_offset) * 125 / 3;
                    if (raw_ns < expire_ns) {
                        i64 hns = (i64)raw_ns + off_ns;
                        u64 tick = hns > 0 ? (u64)hns / 10ULL : 0ULL;
                        if (tick < floor_tick)
                            tick = floor_tick;
                        r = w.gpa == 0xfed000f4ULL ? (tick >> 32) : (a.bytes == 4 ? (u32)tick : tick);
                        c->stat_mmio_vm++;
                        arm_finish(&a, r);
                        return;
                    }
                }
            }
        }
        if (vapic_owns(w.gpa)) {
            if (a.load)
                r = vapic_read((u32)(w.gpa & 0xfff));
            else
                vapic_write((u32)(w.gpa & 0xfff), (u32)val);
            c->stat_mmio_vm++;
        } else if (reg == 0x20 && a.load && me->hybrid_apic_id_cached) {
            r = me->hybrid_apic_id_val;
            c->stat_mmio_vm++;
        } else if (reg == 0x30 && a.load && me->hybrid_apic_ver_cached) {
            r = me->hybrid_apic_ver_val;
            c->stat_mmio_vm++;
        } else if (reg == 0x80 && !__atomic_load_n(&c->hybrid_apic_vapic, __ATOMIC_ACQUIRE)) { // hybrid APIC TPR MMIO: keep c->apic_tpr coherent with CR8 fast-path; bypass to QEMU when KVM-VAPIC owns TPR in guest RAM
            if (a.load) {
                r = __atomic_load_n(&c->apic_tpr, __ATOMIC_ACQUIRE);
            } else {
                hybrid_apic_tpr_write((u32)val & 0xffu);
            }
            c->stat_mmio_vm++;
        } else if (reg == 0xb0 && !a.load) { // hybrid LAPIC EOI fast path: defer edge-triggered EOI when no IRR unmasked
            hybrid_apic_eoi_fast(0);
            c->stat_mmio_vm++;
        } else if (c->hybrid && a.load && reg >= 0x100 && reg <= 0x170 && !(reg & 15) &&
                   !__atomic_load_n(&c->hybrid_apic_vapic, __ATOMIC_ACQUIRE)) {
            // Hybrid LAPIC ISR MMIO fast read: c->apic_isr is authoritative across QEMU ack, EL1 fast-IPI accept, and deferred fast EOI.
            r = c->apic_isr[(reg - 0x100) >> 4];
            c->stat_mmio_vm++;
        } else if (reg == 0x300 || reg == 0x310) { // the kernel reads both and writes both for each IPI, and only the last write needs QEMU
            if (a.load)
                r = reg == 0x300 ? c->apic_icr_lo : c->apic_icr_hi;
            else if (reg == 0x310)
                c->apic_icr_hi = (u32)val;
            else {
                c->apic_icr_lo = (u32)val & ~0x1000u; // delivery status always idle
                if (!hybrid_try_fast_icr(c->apic_icr_hi, (u32)val)) {
                    c->req_a[0] = (u64)c->apic_icr_hi << 32 | (u32)val;
                    hostcall(HC_APIC_ICR);
                }
            }
            c->stat_mmio_vm++;
        } else {
            if (reg == 0x20 && !a.load)
                me->hybrid_apic_id_cached = 0;
            c->req_a[0] = w.gpa;
            c->req_a[1] = a.bytes;
            c->req_a[2] = !a.load;
            c->req_a[3] = val;
            c->req_a[4] = (c->stat_mmio & 255) ? 0 : rip_here(c->elr); // a sample for the tally: finding the rip costs a search
            c->stat_mmio++;
            hostcall(HC_MMIO);
            r = c->req_r[0];
            // QEMU's IRR excludes fast IPIs posted to EL1. Observe both
            // pending sets without consuming or moving a posted interrupt.
            if (c->hybrid && a.load && reg >= 0x200 && reg <= 0x270 && !(reg & 15)) {
                u32 word = (reg - 0x200) >> 4;
                r |= c->apic_irr[word] | __atomic_load_n(&c->apic_host_irr[word], __ATOMIC_ACQUIRE);
            }
            if (reg == 0x20 && a.load) {
                me->hybrid_apic_id_val = (u32)r;
                me->hybrid_apic_id_cached = 1;
            } else if (reg == 0x30 && a.load) {
                me->hybrid_apic_ver_val = (u32)r;
                me->hybrid_apic_ver_cached = 1;
            }
        }
        arm_finish(&a, r);
        return;
    }
    // Lock-free fast path for aligned 64-bit guest page-table updates that do not invalidate any shadow mapping:
    // (A) Arch-bit-preserving updates on present PTEs that do not clear Accessed (e.g. software bits)
    // (B) Populating a brand-new present RAM PTE into a previously non-present slot, verified via mon_lock_word + per-frame mirror seqlock.
    if (smp && !me->retain_n && !is_nonpae32() && write && is_ram(w.gpa) && !(w.gpa & 7ULL) && !c->profile_mmu_observations && !c->pte_same64 && !in_rep_stub(c->elr)) {
        u32 fr_fast = (u32)(w.gpa >> 12);
        u8 pi_fast = __atomic_load_n(&page_info[fr_fast], __ATOMIC_ACQUIRE);
        if ((pi_fast & PI_PT) && !(pi_fast & (PI_CODE | PI_NOTE))) {
            u32 mb = mirror_lock_bucket(fr_fast);
            u32 word = *(u32 *)c->elr;
            ArmAccess a;
            if (arm_decode(word, &a) && !a.load && a.bytes == 8 && !arm_splits(arm_address(word, &a), &a)) {
                u64 val = a.rt == 31 ? 0 : c->x[a.rt];
                u64 *slot8 = (u64 *)RAM(w.gpa);
                u32 s1 = __atomic_load_n(&mon_lock_word, __ATOMIC_ACQUIRE);
                u32 ms1 = c->global_mon_lock ? 0u : __atomic_load_n(&mirror_locks[mb].word, __ATOMIC_ACQUIRE);
                u64 peek = __atomic_load_n(slot8, __ATOMIC_ACQUIRE);
                bool arch_same = (peek & X_P) && (((peek ^ val) & X_ARCH_ALL) == 0) &&
                                 !pte_a_cleared(peek, val);
                bool pop_new = !(peek & X_P) && (val & X_P) &&
                               ((val & X_ADDR) >= 0x1000ULL) && ((val & X_ADDR) < c->ram_size) &&
                               !(s1 & 1u) && !(ms1 & 1u) && !__atomic_load_n(&c0->note_overflow, __ATOMIC_ACQUIRE) &&
                               !c->keeper_inactive_guard;
                if (arch_same || pop_new) {
                    u64 expected = peek;
                    if (__atomic_compare_exchange_n(slot8, &expected, val, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {
                        if (pop_new &&
                            (__atomic_load_n(&mon_lock_word, __ATOMIC_SEQ_CST) != s1 ||
                             (!c->global_mon_lock && __atomic_load_n(&mirror_locks[mb].word, __ATOMIC_SEQ_CST) != ms1) ||
                             __atomic_load_n(&c0->note_overflow, __ATOMIC_ACQUIRE) ||
                             (__atomic_load_n(&page_info[fr_fast], __ATOMIC_ACQUIRE) & PI_NOTE))) {
                            mon_lock();
                            me->lock_site = 5;
                            pt_slot_changed_impl(w.gpa & ~7ULL, false, true, peek, val);
                            mon_unlock();
                        }
                        c->stat_pt_writes++;
                        arm_finish(&a, 0);
                        return;
                    }
                }
            } else if ((word & 0xFFE0FC00u) == 0xC8E0FC00u) { // 64-bit CAS
                u32 rs = (word >> 16) & 31, rt = word & 31;
                u64 rs_v = rs == 31 ? 0 : c->x[rs], rt_v = rt == 31 ? 0 : c->x[rt];
                u32 s1 = __atomic_load_n(&mon_lock_word, __ATOMIC_ACQUIRE);
                u32 ms1 = c->global_mon_lock ? 0u : __atomic_load_n(&mirror_locks[mb].word, __ATOMIC_ACQUIRE);
                bool arch_same = (rs_v & X_P) && (((rs_v ^ rt_v) & X_ARCH_ALL) == 0) &&
                                 !pte_a_cleared(rs_v, rt_v);
                bool pop_new = !(rs_v & X_P) && (rt_v & X_P) &&
                               ((rt_v & X_ADDR) >= 0x1000ULL) && ((rt_v & X_ADDR) < c->ram_size) &&
                               !(s1 & 1u) && !(ms1 & 1u) && !__atomic_load_n(&c0->note_overflow, __ATOMIC_ACQUIRE) &&
                               !c->keeper_inactive_guard;
                if (arch_same || pop_new) {
                    u64 expected = rs_v;
                    bool changed = __atomic_compare_exchange_n((u64 *)RAM(w.gpa), &expected, rt_v,
                        false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
                    if (changed && pop_new &&
                        (__atomic_load_n(&mon_lock_word, __ATOMIC_SEQ_CST) != s1 ||
                         (!c->global_mon_lock && __atomic_load_n(&mirror_locks[mb].word, __ATOMIC_SEQ_CST) != ms1) ||
                         __atomic_load_n(&c0->note_overflow, __ATOMIC_ACQUIRE) ||
                         (__atomic_load_n(&page_info[fr_fast], __ATOMIC_ACQUIRE) & PI_NOTE))) {
                        mon_lock();
                        me->lock_site = 5;
                        pt_slot_changed_impl(w.gpa & ~7ULL, false, true, expected, rt_v);
                        mon_unlock();
                    }
                    if (rs != 31)
                        c->x[rs] = expected;
                    c->elr += 4;
                    c->stat_pt_writes++;
                    return;
                }
            } else if ((word & 0xFFE0FC00u) == 0xF8E08000u) { // 64-bit SWP
                u32 rs = (word >> 16) & 31, rt = word & 31;
                u64 rs_v = rs == 31 ? 0 : c->x[rs];
                u64 *slot8 = (u64 *)RAM(w.gpa);
                u64 peek = __atomic_load_n(slot8, __ATOMIC_ACQUIRE);
                if ((peek & X_P) && (((peek ^ rs_v) & X_ARCH_ALL) == 0) && !pte_a_cleared(peek, rs_v)) {
                    u64 expected = peek;
                    if (__atomic_compare_exchange_n(slot8, &expected, rs_v, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {
                        if (rt != 31)
                            c->x[rt] = peek;
                        c->elr += 4;
                        c->stat_pt_writes++;
                        return;
                    }
                }
            } else if ((word & 0xFF20CC00u) == 0xF8200000u) { // 64-bit LSE LDADD/LDCLR/LDEOR/LDSET
                u32 rs = (word >> 16) & 31, rt = word & 31, op = (word >> 12) & 3;
                u64 v = rs == 31 ? 0 : c->x[rs];
                if (op != 0 && !(v & X_ARCH_ALL) && (op == 3 || !(v & X_A))) { // LDCLR and LDEOR can clear Accessed
                    u64 *slot8 = (u64 *)RAM(w.gpa);
                    u64 old = op == 1 ? __atomic_fetch_and(slot8, ~v, __ATOMIC_SEQ_CST) :
                              op == 2 ? __atomic_fetch_xor(slot8, v, __ATOMIC_SEQ_CST) :
                                        __atomic_fetch_or(slot8, v, __ATOMIC_SEQ_CST);
                    if (rt != 31)
                        c->x[rt] = old;
                    c->elr += 4;
                    c->stat_pt_writes++;
                    return;
                }
            }
        }
    }
    bool perm = (dfsc & 0x3c) == 0x0c;
    // Fine-grained concurrent shadow PT paths (disabled when LC_HVDBT_GLOBAL_MON_LOCK=1 or in non-PAE 32-bit paging).
    if (smp && !c->global_mon_lock && !is_nonpae32()) {
        u64 gpa_peek = w.gpa & ~0xfffULL;
        u8 pi_peek = gpa_peek < PRIV_IPA ? __atomic_load_n(&page_info[gpa_peek >> 12], __ATOMIC_ACQUIRE) : 0;
        if (!me->retain_n && !(write && (pi_peek & (PI_CODE | PI_PT)))) {
            if (handle_data_abort_fill_concurrent(v, far, &w, access, write, perm))
                return;
        } else if (!me->retain_n && write && (pi_peek & PI_PT) && !(pi_peek & PI_CODE) &&
                   !c->profile_mmu_observations && !c->pte_same64 && !in_rep_stub(c->elr)) {
            if (handle_data_abort_pt_write_concurrent(far, &w, access))
                return;
        }
    }
    mon_lock();
    me->lock_site = 4;
    pool_reclaim();
    if (smp && (me->retain_n || !walk_still_valid(&w))) { // Fast 4-load validation; rewalk only if a guest table entry changed.
        walk_sample = mmu_walk_begin(true);
        w = x86_walk(c->cr3, far, access, true);
        mmu_walk_end(true, walk_sample);
        if (!w.ok || (!is_ram(w.gpa) && !is_direct(w.gpa))) {
            mon_unlock();
            return; // retry the access, which sorts out which of the above it is now
        }
    }
    u64 gpa = w.gpa & ~0xfffULL;
    u8 pi = gpa < PRIV_IPA ? __atomic_load_n(&page_info[gpa >> 12], __ATOMIC_ACQUIRE) : PI_DIRECT;
    if (write && (pi & PI_CODE)) {
        rflags_sync_deferred();
        // Opt-in JIT-on-JIT SMC fast paths (LC_HVDBT_HOT_SMC=1, STRICTLY CPL=3 64-bit user-mode writers ONLY).
        // Default OFF so V8 W^X / bump-allocated JIT pages take the 1-trap unprotect + dead_slots reuse path
        // without PI_HOT_SMC block fragmentation or private p1 code-cache exhaustion.
        u32 fr = (u32)(gpa >> 12);
        u64 writer_rip = rip_here(c->elr);
        if (c->opt_hot_smc && c->cpl == 3 && (!c->compat || is_legacy32()) && !(pi & PI_PT) && !in_rep_stub(c->elr) && is_ram(w.gpa)) {
            bool simple_store = false, wide_store = false, wb = false, all_zero = false;
            ArmAccess sa;
            u8 sbuf[32];
            u32 slen = 0, srn = 0;
            u64 sea = 0;
            i64 swb_delta = 0;
            u32 word = *(u32 *)c->elr;
            if (arm_decode(word, &sa) && !sa.load) {
                sea = arm_address(word, &sa);
                if (!arm_splits(sea, &sa) && canonical(sea) && far >= sea && far < sea + sa.bytes) {
                    u64 sval = sa.rt == 31 ? 0 : c->x[sa.rt];
                    memcpy(sbuf, &sval, sa.bytes);
                    slen = sa.bytes;
                    simple_store = true;
                }
            } else if (decode_pt_wide_store(word, far, sbuf, &slen, &sea, &srn, &wb, &swb_delta, &all_zero) &&
                       ((sea & 0xfffULL) + slen <= 4096ULL)) {
                wide_store = true;
            }
            bool known_range = (simple_store || wide_store) && !(wide_store && slen >= 16u && all_zero);
            u32 ea_off = known_range ? (u32)(sea & 0xfffULL) : 0u;
            u64 base_gpa = gpa | (u64)ea_off;
            bool cross_page_writer = false;
            if (writer_rip != 0) {
                Walk ww = x86_walk(c->cr3, writer_rip, 4u, false);
                cross_page_writer = ww.ok && is_ram(ww.gpa) && ((ww.gpa & ~0xfffULL) != gpa);
            }
            u32 max_end = (u32)__atomic_load_n(&smc_max_chunk[fr], __ATOMIC_ACQUIRE) << 4;

            // Fast Path 1: End-append beyond max_translated_off (zero overlapping blocks on this page!).
            // Never increment smc_hits or promote bump-allocated JIT pages to PI_HOT_SMC: existing blocks on this
            // page are untouched and must stay at full Tier-1/Tier-2/DAG native speed with zero entry CRC overhead.
            if (cross_page_writer && known_range && max_end < 4080u && ea_off >= max_end && ea_off + slen <= 4096u) {
                if (slen == 8u && !(base_gpa & 7ULL)) {
                    u64 v8;
                    memcpy(&v8, sbuf, 8);
                    __atomic_store_n((u64 *)RAM(base_gpa), v8, __ATOMIC_RELEASE);
                } else {
                    memcpy(RAM(base_gpa), sbuf, slen);
                }
                if (simple_store) {
                    arm_finish(&sa, 0);
                } else {
                    if (wb)
                        c->x[srn] += (u64)swb_delta;
                    c->elr += 4;
                }
                mon_unlock();
                return;
            }

            // Fast Path 2: Cross-page Hot-SMC JIT page promotion (only after >= 24 real in-place code overwrites).
            if (cross_page_writer && smc_hits[fr] >= 24u) {
                __atomic_fetch_or(&page_info[fr], (u8)PI_HOT_SMC, __ATOMIC_RELEASE);
                __atomic_fetch_and(&page_info[fr], (u8)~PI_CODE, __ATOMIC_RELEASE);
                c->req_a[0] = gpa;
                c->req_a[1] = KILL_STORE;
                c->req_a[2] = 4096u;
                c->req_a[3] = ~0u;
                c->stat_smc++;
                bool from_t2 = t2_sync_on_trap();
                hostcall(HC_SMC);
                fex_unspill_state();
                reset_all_return_stacks();
                shadow_install(v, far, &w, true);
                tlbi_va(view_asid(c->view), far);
                mon_unlock();
                if (from_t2)
                    c->elr = translate_here(writer_rip, 0, 0, false);
                return; // retry store natively on now-writable PI_HOT_SMC page (0 future SMC traps)
            }

            // Fast Path 3: Cross-page exact byte-range SMC (keep PI_CODE & untouched blocks on page alive!).
            // Skip when inside a Tier-2 block so t2_sync_on_trap() never leaves restored borrowed regs inside a live T2 body.
            if (cross_page_writer && known_range && slen > 0u && slen < 4096u && !in_t2_code_region(c->elr)) {
                if (smc_hits[fr] < 255u)
                    smc_hits[fr]++;
                if (slen == 8u && !(base_gpa & 7ULL)) {
                    u64 v8;
                    memcpy(&v8, sbuf, 8);
                    __atomic_store_n((u64 *)RAM(base_gpa), v8, __ATOMIC_RELEASE);
                } else {
                    memcpy(RAM(base_gpa), sbuf, slen);
                }
                c->req_a[0] = base_gpa;
                c->req_a[1] = KILL_STORE;
                c->req_a[2] = slen;
                c->req_a[3] = ~0u;
                c->stat_smc++;
                t2_sync_on_trap();
                hostcall(HC_SMC);
                fex_unspill_state();
                reset_all_return_stacks();
                if (simple_store) {
                    arm_finish(&sa, 0);
                } else {
                    if (wb)
                        c->x[srn] += (u64)swb_delta;
                    c->elr += 4;
                }
                mon_unlock();
                return;
            }
        }

        // Kernel CPL=0 / same-page SMC (t_smc.c) / PI_PT / wide-zero: full-page 1-trap kill + unprotect + single-step.
        if (c->cpl == 0 && (pi & PI_HOT_SMC)) {
            __atomic_fetch_and(&page_info[fr], (u8)~PI_HOT_SMC, __ATOMIC_RELEASE);
            smc_hits[fr] = 0;
        }
        c->req_a[0] = gpa;
        c->req_a[1] = KILL_STORE;
        c->req_a[2] = 4096u;
        c->req_a[3] = ~0u;
        c->stat_smc++;
        __atomic_fetch_and(&page_info[gpa >> 12], (u8)~PI_CODE, __ATOMIC_RELEASE); // before the kill: see frame_unprotected
        t2_sync_on_trap();
        hostcall(HC_SMC);
        fex_unspill_state();
        reset_all_return_stacks();
        shadow_install(v, far, &w, true);
        tlbi_va(view_asid(c->view), far);
        if (smp)
            __atomic_store_n(&me->smc_held, gpa + 1, __ATOMIC_RELEASE);
        mon_unlock();
        c->elr = translate_here(writer_rip, 0, 0, true);
        return;
    }
    if (write && (pi & PI_PT) && !mirror_head[gpa >> 12]) { // no shadow mirrors it any more: an old table now holding data, which need not trap
        pi &= ~PI_PT;
        __atomic_fetch_and(&page_info[gpa >> 12], (u8)~PI_PT, __ATOMIC_RELEASE);
        c->stat_pt_stale++;
    }
    if (write && (pi & PI_PT)) {
        me->lock_site = 5;
        if (in_rep_stub(c->elr)) { // 32 bytes at a time is more slots than the one-step path below resyncs: on with the plain loop, one element per store
            c->elr = c->x[R_LR];
            mon_unlock();
            return;
        }
        c->stat_pt_writes++;
        ArmAccess a;
        if (arm_decode(*(u32 *)c->elr, &a) && !a.load) { // a stage-1 fault has no register syndrome here, so decode the word
            u64 val = a.rt == 31 ? 0 : c->x[a.rt];
            u32 n = a.bytes;
            u64 ea = arm_address(*(u32 *)c->elr, &a);
            if (arm_splits(ea, &a)) {
                pt_split_store(ea, &a, val);
                mon_unlock();
                return;
            }
            // Observation only: other walkers can CAS A/D bits outside this lock. Equality does NOT prove a future
            // skipped write/zap would be safe. Restrict the extra read to existing aligned 4/8-byte RAM store forms.
            bool observe_plain = c->profile_mmu_observations && ((n == 8 && !(w.gpa & 7)) || (n == 4 && !(w.gpa & 3)));
            u64 observed_old = 0;
            if (observe_plain)
                observed_old = n == 8 ? *(u64 *)RAM(w.gpa) : *(u32 *)RAM(w.gpa);
            bool same64 = false, has_old_next = false;
            u64 old_val = 0, slot_val = val;
            if (n == 8 && !(w.gpa & 7) && is_ram(w.gpa)) {
                // Preserve the actual guest store. Unlike a separate old-value
                // read, exchange sees an intervening lock-free walker A/D CAS.
                old_val = __atomic_exchange_n((u64 *)RAM(w.gpa), val, __ATOMIC_SEQ_CST);
                has_old_next = true;
                if (c->pte_same64) {
                    c->stat_pte_same64_exchanges++;
                    same64 = old_val == val;
                    if (same64)
                        c->stat_pte_same64_equal++;
                    else
                        c->stat_pte_same64_changed++;
                }
            } else if (n == 8)
                *(u64 *)RAM(w.gpa) = val;
            else if (n == 4 && !(w.gpa & 3)) { // one piece: another vCPU can read the table while this runs
                if (!smp && !is_nonpae32() && c->hybrid && c->compat && c->cpl == 0 && !(w.gpa & 7) && is_ram(w.gpa)) {
                    u64 hi = __atomic_load_n((u64 *)RAM(w.gpa), __ATOMIC_RELAXED) & 0xffffffff00000000ULL;
                    u32 old32 = __atomic_exchange_n((u32 *)RAM(w.gpa), (u32)val, __ATOMIC_SEQ_CST);
                    old_val = hi | (u64)old32;
                    slot_val = hi | (u64)(u32)val;
                    has_old_next = true;
                } else {
                    __atomic_store_n((u32 *)RAM(w.gpa), (u32)val, __ATOMIC_SEQ_CST);
                }
            } else
                memcpy(RAM(w.gpa), &val, n);
            if (observe_plain)
                mmu_observe_store(n == 8 ? 1 : 0, observed_old, val);
            pt_slot_changed_impl(w.gpa & ~7ULL, same64, has_old_next, old_val, slot_val);
            if (((w.gpa & 7) + n) > 8)
                pt_slot_changed((w.gpa & ~7ULL) + 8);
            arm_finish(&a, 0);
            mon_unlock();
            return;
        }
        // Compare-and-swap and swap are how kernels update live PTEs. All
        // B/H/W/X forms can hit a tracked frame (including sub-word PTE updates).
        // Lock-free walkers update A/D outside mon_lock, so the memory operation
        // itself must be atomic; a locked load followed by a store can lose A/D.
        u32 word = *(u32 *)c->elr;
        bool is_cas = (word & 0x3FA07C00u) == 0x08A07C00u;
        bool is_swap = (word & 0x3F20FC00u) == 0x38208000u;
        u32 atomic_bytes = 1u << (word >> 30);
        if (!(w.gpa & (u64)(atomic_bytes - 1u)) && (is_cas || is_swap)) {
            u32 rs = (word >> 16) & 31, rt = word & 31;
            u64 rs_v = rs == 31 ? 0 : c->x[rs], rt_v = rt == 31 ? 0 : c->x[rt];
            u64 old, next;
            if (atomic_bytes == 8u) {
                u64 expected = rs_v;
                bool changed = is_cas && __atomic_compare_exchange_n((u64 *)RAM(w.gpa), &expected, rt_v,
                    false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
                old = is_cas ? expected : __atomic_exchange_n((u64 *)RAM(w.gpa), rs_v, __ATOMIC_SEQ_CST);
                next = is_cas ? (changed ? rt_v : old) : rs_v;
            } else if (atomic_bytes == 4u) {
                u32 expected = (u32)rs_v;
                bool changed = is_cas && __atomic_compare_exchange_n((u32 *)RAM(w.gpa), &expected, (u32)rt_v,
                    false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
                old = is_cas ? expected : __atomic_exchange_n((u32 *)RAM(w.gpa), (u32)rs_v, __ATOMIC_SEQ_CST);
                next = is_cas ? (changed ? (u32)rt_v : old) : (u32)rs_v;
            } else if (atomic_bytes == 2u) {
                u16 expected = (u16)rs_v;
                bool changed = is_cas && __atomic_compare_exchange_n((u16 *)RAM(w.gpa), &expected, (u16)rt_v,
                    false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
                old = is_cas ? expected : __atomic_exchange_n((u16 *)RAM(w.gpa), (u16)rs_v, __ATOMIC_SEQ_CST);
                next = is_cas ? (changed ? (u16)rt_v : old) : (u16)rs_v;
            } else {
                u8 expected = (u8)rs_v;
                bool changed = is_cas && __atomic_compare_exchange_n((u8 *)RAM(w.gpa), &expected, (u8)rt_v,
                    false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
                old = is_cas ? expected : __atomic_exchange_n((u8 *)RAM(w.gpa), (u8)rs_v, __ATOMIC_SEQ_CST);
                next = is_cas ? (changed ? (u8)rt_v : old) : (u8)rs_v;
            }
            if (next != old) {
                bool has_on = atomic_bytes == 8u && !is_nonpae32();
                u64 o64 = old, n64 = next;
                if (!has_on && atomic_bytes == 4u && !smp && !is_nonpae32() && c->hybrid && c->compat && c->cpl == 0 && !(w.gpa & 7) && is_ram(w.gpa)) {
                    u64 hi = __atomic_load_n((u64 *)RAM(w.gpa), __ATOMIC_RELAXED) & 0xffffffff00000000ULL;
                    o64 = hi | (u64)(u32)old;
                    n64 = hi | (u64)(u32)next;
                    has_on = true;
                }
                pt_slot_changed_impl(w.gpa & ~7ULL, false, has_on, o64, n64);
            }
            if (is_cas) {
                if (rs != 31)
                    c->x[rs] = old;
            } else if (rt != 31)
                c->x[rt] = old;
            c->elr += 4;
            mon_unlock();
            return;
        }
        // LOCK AND/OR/XOR/ADD as LSE (B/H/W/X). Guest stores trap, but the independent
        // A/D walkers do not: use the corresponding atomic RMW on the RAM alias.
        if ((word & 0x3F20CC00u) == 0x38200000u && !(far & (u64)(atomic_bytes - 1u)) && !(w.gpa & (u64)(atomic_bytes - 1u))) {
            u32 rs = (word >> 16) & 31, rt = word & 31, op = (word >> 12) & 3;
            u64 v = rs == 31 ? 0 : c->x[rs];
            u64 old, next;
            if (atomic_bytes == 8u) {
                u64 *slot8 = (u64 *)RAM(w.gpa);
                old = op == 0 ? __atomic_fetch_add(slot8, v, __ATOMIC_SEQ_CST) :
                    op == 1 ? __atomic_fetch_and(slot8, ~v, __ATOMIC_SEQ_CST) :
                    op == 2 ? __atomic_fetch_xor(slot8, v, __ATOMIC_SEQ_CST) :
                              __atomic_fetch_or(slot8, v, __ATOMIC_SEQ_CST);
                next = op == 0 ? old + v : op == 1 ? old & ~v : op == 2 ? old ^ v : old | v;
                mmu_observe_store(3, old, next);
            } else if (atomic_bytes == 4u) {
                u32 *slot4 = (u32 *)RAM(w.gpa);
                u32 v32 = (u32)v;
                u32 o32 = op == 0 ? __atomic_fetch_add(slot4, v32, __ATOMIC_SEQ_CST) :
                    op == 1 ? __atomic_fetch_and(slot4, ~v32, __ATOMIC_SEQ_CST) :
                    op == 2 ? __atomic_fetch_xor(slot4, v32, __ATOMIC_SEQ_CST) :
                              __atomic_fetch_or(slot4, v32, __ATOMIC_SEQ_CST);
                old = o32;
                next = (u32)(op == 0 ? o32 + v32 : op == 1 ? o32 & ~v32 : op == 2 ? o32 ^ v32 : o32 | v32);
                mmu_observe_store(2, old, next);
            } else if (atomic_bytes == 2u) {
                u16 *slot2 = (u16 *)RAM(w.gpa);
                u16 v16 = (u16)v;
                u16 o16 = op == 0 ? __atomic_fetch_add(slot2, v16, __ATOMIC_SEQ_CST) :
                    op == 1 ? __atomic_fetch_and(slot2, (u16)~v16, __ATOMIC_SEQ_CST) :
                    op == 2 ? __atomic_fetch_xor(slot2, v16, __ATOMIC_SEQ_CST) :
                              __atomic_fetch_or(slot2, v16, __ATOMIC_SEQ_CST);
                old = o16;
                next = (u16)(op == 0 ? o16 + v16 : op == 1 ? o16 & ~v16 : op == 2 ? o16 ^ v16 : o16 | v16);
            } else {
                u8 *slot1 = (u8 *)RAM(w.gpa);
                u8 v8 = (u8)v;
                u8 o8 = op == 0 ? __atomic_fetch_add(slot1, v8, __ATOMIC_SEQ_CST) :
                    op == 1 ? __atomic_fetch_and(slot1, (u8)~v8, __ATOMIC_SEQ_CST) :
                    op == 2 ? __atomic_fetch_xor(slot1, v8, __ATOMIC_SEQ_CST) :
                              __atomic_fetch_or(slot1, v8, __ATOMIC_SEQ_CST);
                old = o8;
                next = (u8)(op == 0 ? o8 + v8 : op == 1 ? o8 & ~v8 : op == 2 ? o8 ^ v8 : o8 | v8);
            }
            if (next != old) {
                bool has_on = atomic_bytes == 8u && !is_nonpae32();
                u64 o64 = old, n64 = next;
                if (!has_on && atomic_bytes == 4u && !smp && !is_nonpae32() && c->hybrid && c->compat && c->cpl == 0 && !(w.gpa & 7) && is_ram(w.gpa)) {
                    u64 hi = __atomic_load_n((u64 *)RAM(w.gpa), __ATOMIC_RELAXED) & 0xffffffff00000000ULL;
                    o64 = hi | (u64)(u32)old;
                    n64 = hi | (u64)(u32)next;
                    has_on = true;
                }
                pt_slot_changed_impl(w.gpa & ~7ULL, false, has_on, o64, n64);
            }
            if (rt != 31)
                c->x[rt] = old;
            c->elr += 4;
            mon_unlock();
            return;
        }
        // Emulate wide GPR STP (8/16B), SIMD STR (1..16B), and SIMD STP (8/16/32B) onto tracked PI_PT frames.
        if (try_emulate_pt_wide_store(far))
            return;
        if ((*(u32 *)c->elr & 0x3F200C00u) == 0x38000800u) // sttr is fxsave's write probe on EL0 path -> fallback to TCG on tracked frame
            stop(c->hybrid ? STOP_FALLBACK : STOP_UNSUPPORTED, rip_here(c->elr), c->hybrid ? FB_FX : 12, far, 0);
        // Other atomics and pairs: let the instruction itself run on a writable mapping for exactly one step, then resync.
        if (pt_step_slot) { // split across two tracked frames, and one step opens one: close it, or the first stays writable and its later writes go unseen
            shadow_write_finish();
            step_off();
            stop(STOP_UNSUPPORTED, rip_here(c->elr), 5, far, esr);
        }
        if (smp)
            stop(STOP_UNSUPPORTED, rip_here(c->elr), 5, far, esr); // shortcut: one step opens the page to every vCPU in this view; the monitor should emulate these atomics before a guest can reach it
        c->stat_pt_step++;
        Walk w2 = w;
        w2.write = true;
        u64 *slot = shadow_slot(v, far, &w, 0, 0);
        u64 old = *slot;
        if ((old & 1) && (old & PTE_CONT)) {
            break_cont_group(slot, &desc[pool_index(slot)], true);
            old = *slot;
        }
        if ((old & 1) && (old & PTE_ADDR) != (w.gpa & ~0xfffULL)) {
            *slot = old & PTE_X_MARK;
            tlbi_va(view_asid(c->view), far);
        }
        *slot = (w.gpa & ~0xfffULL) | PTE_VALID | PTE_AF | PTE_SH | PTE_NG | PTE_PXN | PTE_UXN | (old & PTE_X_MARK) | AP_RW;
        tlbi_va(view_asid(c->view), far);
        pt_step_slot = w.gpa | 1;
        pt_step_pte = slot;
        pt_step_va = far;
        step_on();
        mon_unlock();
        return;
    }
    me->tracked_new = false;
    u64 *installed = shadow_install(v, far, &w, write);
    if (smp && me->tracked_new) { // Protected now: drop what was read before it and let the access fault again, which reads the table again.
        u64 old = *installed;
        if (is_block_desc(old)) {
            if ((old & AP_RO) == AP_RW && (old & PTE_ADDR) < c->ram_size)
                rmap2m_remove(old & PTE_ADDR, installed);
            *installed = 0;
            tlbi_va(view_asid(c->view), far & ~0x1fffffULL);
        } else if ((old & 1) && (old & PTE_CONT)) {
            break_cont_group(installed, &desc[pool_index(installed)], true);
        } else {
            if ((old & 1) && (old & AP_RO) == AP_RW)
                rmap_remove(old & PTE_ADDR, installed);
            *installed = old & PTE_X_MARK;
            tlbi_va(view_asid(c->view), far);
        }
        mon_unlock();
        return;
    }
    if (perm) {
        c->stat_dirty++;
        tlbi_va(view_asid(c->view), is_block_desc(*installed) ? (far & ~0x1fffffULL) : far);
    } else {
        if (!me->retain_n)
            shadow_prefetch_l0(&w, far, installed, pi);
        c->stat_fills++;
        __asm__ volatile("dsb ishst");
    }
    mon_unlock();
}

static void shadow_write_finish(void) {
    u64 gpa = pt_step_slot & ~1ULL;
    pt_step_slot = 0;
    u64 e = *pt_step_pte;
    *pt_step_pte = (e & ~AP_RW) | AP_RO;
    tlbi_va(view_asid(c->view), pt_step_va);
    for (int i = 0; i < 3; i++) { // the slot, and any further slots a 16-byte store reached
        u64 g = (gpa & ~7ULL) + (u64)i * 8;
        if ((g >> 12) == (gpa >> 12))
            pt_slot_changed(g);
    }
}

// ---- Event delivery ----
typedef struct {
    u32 lo, hi;
} Desc32;

// XNU's 32-bit user selectors are in the LDT.
static bool desc_read(u32 sel, u64 *out) {
    u32 idx = sel & ~7u;
    if ((sel & 4) && !(c->ldtr & ~3u))
        return false;
    if (idx + 7 > ((sel & 4) ? c->ldt_limit : c->gdtr_limit))
        return false;
    return guest_read(((sel & 4) ? c->ldt_base : c->gdtr_base) + idx, out, 8, 0);
}

static inline u64 desc_base(u64 d) { return ((d >> 16) & 0xffffff) | ((d >> 32) & 0xff000000ULL); }
static inline u64 desc_limit(u64 d) {
    u64 limit = (d & 0xffff) | ((d >> 32) & 0xf0000);
    return (d >> 55) & 1 ? limit << 12 | 0xfff : limit;
}
static inline u32 desc_dpl(u64 d) { return (u32)(d >> 45) & 3; }
static inline bool desc_flat(u64 d) { return !desc_base(d) && desc_limit(d) == 0xffffffffULL; }
#define DESC_P (1ULL << 47)
#define DESC_S (1ULL << 44)
#define DESC_CODE (1ULL << 43)
#define DESC_CONFORMING (1ULL << 42) // expand-down in a data segment
#define DESC_RW (1ULL << 41) // readable code, writable data
#define DESC_L (1ULL << 53)
#define DESC_D (1ULL << 54)
#define SEG_ES 0
#define SEG_SS 2
#define SEG_DS 3
#define SEG_FS 4
#define SEG_GS 5

// Translated 32-bit code uses es, ds, cs and ss as flat, and fs and gs by base alone, with no limit check: XNU's cthread segment is 8 KB and its users stay inside.
// A register holding anything else sets its bit in seg_bad, and while one is set compatibility mode runs on TCG, which also does the nulling of ring-0 selectors on
// the way out to ring 3. Noted at the load, as a CPU caches a descriptor, and from CPUX86State at each hand-back: hvdbt_seg_bad in hvdbt.c has to agree.
static void seg_note(u32 sr, u64 d, u16 selector) {
    u32 mask=(1u<<sr)|(1u<<(sr+8));
    c->seg_bad=(c->seg_bad&~mask)|engine_compat_segment_bad(sr,selector,(u32)(d>>32),desc_base(d),desc_limit(d));
}

static void set_mode(u32 cpl, bool compat) {
    if (compat) // what every 32-bit emitter counts on. The SDM leaves these undefined across the switch.
        for (int i = 0; i < 8; i++)
            c->x[i] = (u32)c->x[i];
    if (c->cpl == cpl && c->compat == compat)
        return;
    c->cpl = cpl;
    c->compat = compat;
    mon_x87_prepare_enter();
    view_switch(cr3_key(c->cr3), view_mode());
}

static inline void set_mode_ring_fast(u32 cpl, bool compat) {
    if (compat) // what every 32-bit emitter counts on. The SDM leaves these undefined across the switch.
        for (int i = 0; i < 8; i++)
            c->x[i] = (u32)c->x[i];
    if (c->cpl == cpl && c->compat == compat)
        return;
    c->cpl = cpl;
    c->compat = compat;
    mon_x87_prepare_enter();
    u32 mode = view_mode();
    u32 old_idx = c->view;
    View *old = &views[old_idx];
    u32 peer_1 = __atomic_load_n(&old->ring_peer, __ATOMIC_ACQUIRE);
    u32 is_user = (mode & 3u) == 3u;
    if (__builtin_expect(peer_1 && me->pin[is_user] == peer_1, 1)) {
        u32 vi = peer_1 - 1u;
        View *v = &views[vi];
        if (__builtin_expect(v->valid && v->cr3 == old->cr3 && v->cpl == mode, 1)) {
            view_activate_ring_fast(old_idx, old, vi, v, mode);
            return;
        }
    }
    u64 key = cr3_key(c->cr3);
    view_switch(key, mode);
    u32 new_idx = c->view;
    View *nv = &views[new_idx];
    u32 old_is_user = (old->cpl & 3u) == 3u;
    if (new_idx != old_idx && old_is_user != is_user &&
        nv->cr3 == old->cr3 && (nv->cpl & ~3u) == (old->cpl & ~3u) &&
        me->pin[old_is_user] == old_idx + 1u && me->pin[is_user] == new_idx + 1u) {
        __atomic_store_n(&old->ring_peer, new_idx + 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&nv->ring_peer, old_idx + 1u, __ATOMIC_RELEASE);
    }
}

// Whether entering compatibility mode with this CS and SS can stay here. False: it raised #GP or #SS, or it never returns because TCG takes the instruction at `here`.
static bool compat_entry_ok_with(u64 cd, u32 ss, u32 cpl, u32 seg_bad, u64 here) {
    if ((cpl != 0 && cpl != 3) || !(cd & DESC_D) || !desc_flat(cd) || engine_compat_segments_bad(seg_bad, cpl))
        stop(STOP_UNSUPPORTED, here, 8, ss, cd);
    u64 sd;
    if (!(ss & ~3u)) {
        raise_gp(0, here);
        return false;
    }
    if (!desc_read(ss, &sd) || (ss & 3) != cpl || desc_dpl(sd) != cpl || !(sd & DESC_S) || (sd & DESC_CODE) || !(sd & DESC_RW)) {
        raise_gp(ss & ~3u, here);
        return false;
    }
    if (!(sd & DESC_P)) {
        deliver(12, ss & ~3u, true, here, false);
        return false;
    }
    if (!desc_flat(sd) || !(sd & DESC_D) || (sd & DESC_CONFORMING))
        stop(STOP_UNSUPPORTED, here, 8, ss, sd);
    return true;
}

static bool compat_entry_ok(u64 cd, u32 ss, u32 cpl, u64 here) {
    return compat_entry_ok_with(cd, ss, cpl, c->seg_bad, here);
}

static void fex_unspill_state(void) {
    if (c->x[R_FS] != (u64)c + 32768ULL)
        return;
    static const u8 fex_sra[16] = {4, 7, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 29};
    u64 g[16];
    for (int i = 0; i < 16; i++)
        g[i] = c->x[fex_sra[i]];
    for (int i = 0; i < 16; i++)
        c->x[i] = g[i];
    c->x[R_PF] = c->x[26] & 0xffULL;
    c->x[R_AF] = c->x[27] & 0xffULL;
    c->df = (i64)(*(const signed char *)((const u8 *)c + 32768 + 0x3fa));
    u64 fex_xmm_lo[8][2];
    for (int i = 0; i < 8; i++) {
        fex_xmm_lo[i][0] = c->ymm_hi[i][0];
        fex_xmm_lo[i][1] = c->ymm_hi[i][1];
    }
    const u64 *avx_hi = (const u64 *)((const u8 *)c + 32768 + 0xc0);
    for (int i = 0; i < 16; i++) {
        c->ymm_hi[i][0] = avx_hi[i * 2];
        c->ymm_hi[i][1] = avx_hi[i * 2 + 1];
    }
    __asm__ volatile(
        ".arch armv8-a+fp+simd\n"
        "ldr q0, [%0, #0]\n"
        "ldr q1, [%0, #16]\n"
        "ldr q2, [%0, #32]\n"
        "ldr q3, [%0, #48]\n"
        "ldr q4, [%0, #64]\n"
        "ldr q5, [%0, #80]\n"
        "ldr q6, [%0, #96]\n"
        "ldr q7, [%0, #112]\n"
        "mov v8.16b, v24.16b\n"
        "mov v9.16b, v25.16b\n"
        "mov v10.16b, v26.16b\n"
        "mov v11.16b, v27.16b\n"
        "mov v12.16b, v28.16b\n"
        "mov v13.16b, v29.16b\n"
        "mov v14.16b, v30.16b\n"
        "mov v15.16b, v31.16b\n"
        : : "r"(fex_xmm_lo) : "memory");
    const u64 *saved = (const u64 *)((const u8 *)c + 36864);
    c->x[19] = saved[0];
    c->x[26] = c->rs_top;
    *(u64 *)c->rs_top = ~0ULL;
    c->x[27] = saved[2];
    c->x[28] = saved[3];
    c->x[29] = saved[4];
    c->x[30] = saved[5];
    if ((c->cr4 & (1ULL << 18)) && (c->xcr0 & 4ULL)) {
        if (mon_ymm_hi_nonzero()) {
            c->avx_active = 1;
        } else {
            c->avx_active = 0;
            mon_ymm_zero();
        }
    } else {
        c->avx_active = 0;
    }
    mon_sync_fp_mode();
}

_Noreturn static void deliver_unsupported_legacy32(u64 fault_rip, u64 a, u64 b) {
    // If we were delivering an already-acknowledged hardware IRQ (APIC ISR bit already set),
    // hand the vector back to the host via fallback_irq so TCG delivers it instead of dropping it.
    if (c->hybrid && me->hw_irq_delivering) {
        c->fallback_irq = me->hw_irq_delivering;
        me->hw_irq_delivering = 0;
    }
    deliver_depth--;
    stop(STOP_UNSUPPORTED, fault_rip, 20, a, b);
}

static void deliver(u32 vector, u32 err, bool has_err, u64 ret_rip, bool sw_int) {
    rflags_sync_deferred();
    t2_sync_on_trap();
    bool was_fex = (c->x[R_FS] == (u64)c + 32768ULL);
    fex_unspill_state();
    if (!c->model_kernel) {
        shim_fault(vector, err, ret_rip, c->far);
        return;
    }
    c->irq_shadow_rip = ~0ULL;
    me->shadow_stepping = false;
    me->tsc_aux_valid = false;
    me->xgetbv1_state = 0;
    event_delivered = true;
    c->stat_vector[vector & 255]++;
    c->vector_last_rip[vector & 255] = ret_rip;
    c->vector_last_err[vector & 255] = err;
    c->vector_last_cr3[vector & 255] = c->cr3;
    note_event('E', ret_rip, err, vector);
    if (c->hybrid && c->cpl == 3 && vector < 32 && vector != 7) {
        if (vector == 14) {
            EngineEvent *e = &c->user_pf[c->user_pf_next++ % 32];
            e->rip = ret_rip;
            e->a = c->cr2;
            e->vector = err;
            e->cr3 = c->cr3;
            if (c->cr2 < 0x10000ULL || (c->cr2 >> 47) != 0) {
                c->req_a[0] = 4;
                c->req_a[1] = ret_rip;
                c->req_a[2] = c->cr2;
                c->req_a[3] = err;
                c->req_a[4] = was_fex ? 1 : 0;
                hostcall(HC_NOTE);
            }
        } else if (vector < 20) {
            c->req_a[0] = 3;
            c->req_a[1] = ret_rip;
            c->req_a[2] = vector;
            c->req_a[3] = err;
            c->req_a[4] = was_fex ? 1 : 0;
            hostcall(HC_NOTE);
        }
    }
    if (deliver_depth >= 3)
        stop(STOP_TRIPLE_FAULT, ret_rip, vector, err, c->cr2);
    deliver_depth++;
    if (is_legacy32()) {
        ret_rip = (u32)ret_rip;
        u64 fault_rip = (sw_int && deliver_depth == 1) ? (u32)rip_here(c->elr - 4) : ret_rip;
        u32 ext = sw_int ? 0u : 1u;
        u64 gate;
        if ((vector * 8u + 7u) > c->idtr_limit) {
            if (vector == 8)
                stop(STOP_TRIPLE_FAULT, fault_rip, vector, err, c->cr2);
            deliver(vector == 13 ? 8 : 13, vector == 13 ? 0 : (vector * 8u + 2u + ext), true, fault_rip, false);
            deliver_depth--;
            return;
        }
        if (!guest_read(c->idtr_base + (u64)vector * 8u, &gate, 8, 0)) {
            if (vector == 8)
                stop(STOP_TRIPLE_FAULT, fault_rip, vector, err, c->cr2);
            deliver(8, 0, true, fault_rip, false);
            deliver_depth--;
            return;
        }
        u32 attr = (u32)(gate >> 32);
        u32 type = (attr >> 8) & 15u, sbit = (attr >> 12) & 1u, dpl = (attr >> 13) & 3u;
        bool present = (attr & 0x8000u) != 0;
        if (sbit || (type != 5u && type != 6u && type != 7u && type != 14u && type != 15u)) {
            deliver(13, vector * 8u + 2u + ext, true, fault_rip, false);
            deliver_depth--;
            return;
        }
        if (sw_int && dpl < c->cpl) {
            deliver(13, vector * 8u + 2u, true, fault_rip, false);
            deliver_depth--;
            return;
        }
        if (!present) {
            deliver(11, vector * 8u + 2u + ext, true, fault_rip, false);
            deliver_depth--;
            return;
        }
        if (type == 5u || type == 6u || type == 7u) {
            // Task gates (e.g. XP #DF/NMI/#MC) and 16-bit gates hand cleanly to TCG.
            deliver_unsupported_legacy32(fault_rip, vector, 0);
        }
        u64 target = (gate & 0xffffULL) | ((gate >> 32) & 0xffff0000ULL);
        u32 sel = (u32)((gate >> 16) & 0xffffu);
        u64 cdesc;
        if (!(sel & ~3u) || !desc_read(sel, &cdesc) || !(cdesc & DESC_S) || !(cdesc & DESC_CODE) || desc_dpl(cdesc) > c->cpl) {
            deliver(13, (sel & ~3u) + ext, true, fault_rip, false);
            deliver_depth--;
            return;
        }
        if (!(cdesc & DESC_P)) {
            deliver(11, (sel & ~3u) + ext, true, fault_rip, false);
            deliver_depth--;
            return;
        }
        u32 new_cpl = (cdesc & DESC_CONFORMING) ? c->cpl : desc_dpl(cdesc);
        if ((new_cpl != 0 && new_cpl != 3) || (cdesc & DESC_L) || !(cdesc & DESC_D) || !desc_flat(cdesc)) {
            deliver_unsupported_legacy32(fault_rip, sel, cdesc);
        }
        u32 esp = (u32)c->x[4], old_esp = esp;
        u32 eflags = (u32)rflags_get();
        u32 old_cs = c->seg_sel[1], old_ss = c->seg_sel[2];
        u32 new_ss = old_ss;
        bool switched = new_cpl < c->cpl;
        if (switched) {
            u32 off = 4u + 8u * new_cpl;
            u32 tss_esp = 0;
            u16 tss_ss = 0;
            if (off + 5u > c->tss_limit ||
                !guest_read(c->tss_base + off, &tss_esp, 4, 0) ||
                !guest_read(c->tss_base + off + 4u, &tss_ss, 2, 0)) {
                deliver(10, (c->tr & ~3u) + ext, true, fault_rip, false);
                deliver_depth--;
                return;
            }
            u64 sd;
            if (!(tss_ss & ~3u) || (tss_ss & 3u) != new_cpl || !desc_read(tss_ss, &sd) || desc_dpl(sd) != new_cpl ||
                !(sd & DESC_S) || (sd & DESC_CODE) || !(sd & DESC_RW)) {
                deliver(10, (tss_ss & ~3u) + ext, true, fault_rip, false);
                deliver_depth--;
                return;
            }
            if (!(sd & DESC_P)) {
                deliver(12, (tss_ss & ~3u) + ext, true, fault_rip, false);
                deliver_depth--;
                return;
            }
            if (!desc_flat(sd) || !(sd & DESC_D) || (sd & DESC_CONFORMING)) {
                deliver_unsupported_legacy32(fault_rip, tss_ss, sd);
            }
            esp = tss_esp;
            new_ss = (u32)((tss_ss & ~3u) | new_cpl);
        }
        u32 frame[6];
        int n = 0;
        if (has_err)
            frame[n++] = err;
        frame[n++] = (u32)ret_rip;
        frame[n++] = old_cs & 0xffffu;
        frame[n++] = eflags;
        if (switched) {
            frame[n++] = old_esp;
            frame[n++] = old_ss & 0xffffu;
        }
        esp -= (u32)n * 4u;
        if (!guest_write(esp, frame, (u32)n * 4u, new_cpl == 3 ? 4u : 0u)) {
            if (vector == 8)
                stop(STOP_TRIPLE_FAULT, ret_rip, vector, err, esp);
            c->cr2 = esp;
            deliver(8, 0, true, ret_rip, false);
            deliver_depth--;
            return;
        }
        c->seg_sel[1] = (u16)((sel & ~3u) | new_cpl);
        if (switched)
            c->seg_sel[2] = (u16)new_ss;
        c->x[4] = (u64)esp;
        u64 keep = (u64)eflags & ~(RF_TF | RF_NT | RF_RF | RF_VM);
        if (type == 14u)
            keep &= ~RF_IF;
        rflags_set(keep);
        set_mode(new_cpl, true);
        c->halted = 0;
        deliver_depth--;
        me->hw_irq_delivering = 0;
        c->elr = translate_here(target, 0, 0, false);
        return;
    }
    u64 gate[2];
    if ((vector * 16 + 15) > c->idtr_limit || !guest_read(c->idtr_base + vector * 16, gate, 16, 0)) {
        deliver(vector == 8 ? 8 : 8, 0, true, ret_rip, false); // an unreadable or short IDT goes to #DF, then triple
        deliver_depth--;
        return;
    }
    u32 attr = (u32)(gate[0] >> 32);
    u32 type = (attr >> 8) & 15, dpl = (attr >> 13) & 3, ist = attr & 7;
    if (!(attr & 0x8000) || (type != 14 && type != 15)) {
        deliver(13, vector * 8 + 2, true, ret_rip, false);
        deliver_depth--;
        return;
    }
    if (sw_int && dpl < c->cpl) {
        deliver(13, vector * 8 + 2, true, ret_rip, false);
        deliver_depth--;
        return;
    }
    u64 target = (gate[0] & 0xffff) | ((gate[0] >> 32) & 0xffff0000ULL) | (gate[1] << 32);
    u32 sel = (u32)(gate[0] >> 16) & 0xffff;
    u64 cdesc;
    if (!desc_read(sel, &cdesc) || !(cdesc & (1ULL << 47)) || !(cdesc & (1ULL << 53))) {
        deliver(13, sel & ~3u, true, ret_rip, false);
        deliver_depth--;
        return;
    }
    u32 new_cpl = (u32)(cdesc >> 45) & 3;
    u64 rsp = c->x[4], old_rsp = rsp;
    u64 rflags = rflags_get();
    u32 old_cs = c->seg_sel[1], old_ss = c->seg_sel[2];
    bool switched = new_cpl < c->cpl;
    if (new_cpl > c->cpl) {
        deliver(13, sel & ~3u, true, ret_rip, false);
        deliver_depth--;
        return;
    }
    if (switched || ist) {
        u32 off = ist ? 36 + 8 * (ist - 1) : 4 + 8 * new_cpl;
        if (off + 7 > c->tss_limit || !guest_read(c->tss_base + off, &rsp, 8, 0)) {
            deliver(10, c->tr & ~3u, true, ret_rip, false);
            deliver_depth--;
            return;
        }
    }
    rsp &= ~0xFULL;
    u64 frame[6];
    int n = 0;
    if (has_err)
        frame[n++] = err;
    frame[n++] = ret_rip;
    frame[n++] = old_cs;
    frame[n++] = rflags;
    frame[n++] = old_rsp;
    frame[n++] = old_ss;
    rsp -= (u64)n * 8;
    // Frames are written with supervisor rights on the handler's stack. If that faults, the event becomes a double fault.
    if (!guest_write(rsp, frame, (u32)n * 8, 0)) {
        if (vector == 8)
            stop(STOP_TRIPLE_FAULT, ret_rip, vector, err, rsp);
        c->cr2 = rsp;
        deliver(8, 0, true, ret_rip, false);
        deliver_depth--;
        return;
    }
    c->seg_sel[1] = (u16)((sel & ~3u) | new_cpl);
    if (switched)
        c->seg_sel[2] = (u16)new_cpl;
    c->x[4] = rsp;
    u64 keep = rflags & ~(RF_TF | RF_NT | RF_RF | RF_VM);
    if (type == 14)
        keep &= ~RF_IF;
    rflags_set(keep);
    set_mode(new_cpl, false);
    c->halted = 0;
    deliver_depth--;
    me->hw_irq_delivering = 0;
    c->elr = translate_here(target, 0, 0, false);
}

static void irq_deliver_now(u64 rip, u32 apic_vector) {
    u32 vector;
    if (apic_vector) {
        vector = apic_vector;
        u32 word = vector / 32;
        u32 bit = 1u << (vector & 31);
        apic_irr_lock_acq();
        c->apic_irr[word] &= ~bit;
        bool is_aeoi = (c->apic_auto_eoi[word] & bit) != 0;
        if (is_aeoi)
            c->apic_auto_eoi[word] &= ~bit;
        else
            c->apic_isr[word] |= bit;
        apic_update_pending_flag();
        apic_irr_lock_rel();
        if (c->hybrid && !c->apic_enabled) {
            c->apic_tmr[word] &= ~bit;
            if (!is_aeoi)
                __atomic_store_n(&c->hybrid_eoi_pending, 1u, __ATOMIC_SEQ_CST);
            hybrid_fast_irr_prio_recompute();
        } else if (!is_aeoi && (c->apic_host_level[word] & bit)) {
            c->apic_tmr[word] |= bit;
        } else {
            c->apic_tmr[word] &= ~bit;
        }
    } else {
        vector = c->irq_pending - 1;
        c->irq_pending = 0;
    }
    c->stat_irq++;
    me->hw_irq_delivering = vector + 1;
    deliver(vector, 0, false, rip, false);
    me->hw_irq_delivering = 0;
}

// Frames written behind the monitor's back. Same treatment as a store that traps, except that nothing has to be re-run.
static void note_apply(u32 fr) {
    u8 pi = __atomic_fetch_and(&page_info[fr], (u8)~PI_NOTE, __ATOMIC_SEQ_CST);
    if (!(pi & PI_NOTE))
        return;
    if (pi & PI_CODE) {
        c->req_a[0] = (u64)fr << 12;
        c->req_a[1] = KILL_NOTE;
        c->req_a[2] = 4096u;
        c->req_a[3] = ~0u;
        c->stat_note_code++;
        __atomic_fetch_and(&page_info[fr], (u8)~PI_CODE, __ATOMIC_RELEASE); // before the kill: see frame_unprotected
        hostcall(HC_SMC);
        reset_all_return_stacks();
    }
    if (pi & PI_PT) {
        c->stat_note_pt++;
        for (u32 i = 0; i < 512; i++)
            pt_slot_changed(((u64)fr << 12) + i * 8);
    }
}

// One ring for the VM, in PRIV(OFF_NOTE_RING) with hierarchical summary bitmap in PRIV(OFF_NOTE_SUMMARY), and any vCPU may drain it.
// Never blind-assigns note_tail = note_head; overflow rescans only set summary words in a do-while loop until note_overflow stays 0.
static void notes_drain_ring_locked(void) {
    u32 head = __atomic_load_n(&c0->note_head, __ATOMIC_ACQUIRE);
    u32 tail = __atomic_load_n(&c0->note_tail, __ATOMIC_RELAXED);
    while (tail != head) {
        u32 v = __atomic_load_n(&note_ring_buf[tail & NOTE_RING_MASK], __ATOMIC_ACQUIRE);
        if (!v)
            break; // producer reserved slot, not stored yet: its kick comes after the store
        __atomic_store_n(&note_ring_buf[tail & NOTE_RING_MASK], 0, __ATOMIC_RELEASE);
        tail++;
        __atomic_store_n(&c0->note_tail, tail, __ATOMIC_RELEASE);
        note_apply(v - 1U);
    }
}

static void notes_drain(void) {
    if (__atomic_load_n(&c0->note_head, __ATOMIC_ACQUIRE) == __atomic_load_n(&c0->note_tail, __ATOMIC_ACQUIRE) &&
        !__atomic_load_n(&c0->note_overflow, __ATOMIC_ACQUIRE))
        return;
    u64 observed_at = c->profile_mmu_observations ? RSR(cntvct_el0) : 0;
    mon_lock();
    notes_drain_ring_locked();
    if (__atomic_load_n(&c0->note_overflow, __ATOMIC_ACQUIRE)) {
        u64 before_code = c->stat_note_code, before_tables = c->stat_note_pt;
        if (observed_at) c->note_rescans.active_start_ticks = observed_at + c->tsc_counter_offset;
        u32 max_fr = (u32)(c->ram_size >> 12);
        u32 max_words = (max_fr + (1U << (NOTE_SUMMARY_SHIFT + 6U)) - 1U) >> (NOTE_SUMMARY_SHIFT + 6U);
        if (max_words > NOTE_SUMMARY_WORDS)
            max_words = NOTE_SUMMARY_WORDS;
        do {
            __atomic_store_n(&c0->note_overflow, 0, __ATOMIC_SEQ_CST);
            for (u32 w = 0; w < max_words; w++) {
                u64 bits = __atomic_exchange_n(&note_summary_buf[w], 0ULL, __ATOMIC_SEQ_CST);
                while (bits) {
                    u32 b = (u32)__builtin_ctzll(bits);
                    bits &= bits - 1ULL;
                    u32 base_fr = ((w << 6) | b) << NOTE_SUMMARY_SHIFT;
                    u32 end_fr = base_fr + (1U << NOTE_SUMMARY_SHIFT);
                    if (end_fr > max_fr)
                        end_fr = max_fr;
                    for (u32 fr = base_fr; fr < end_fr; fr++) {
                        if (__atomic_load_n(&page_info[fr], __ATOMIC_ACQUIRE) & PI_NOTE)
                            note_apply(fr);
                    }
                }
            }
            notes_drain_ring_locked();
        } while (__atomic_load_n(&c0->note_overflow, __ATOMIC_ACQUIRE));
        mon_unlock();
        if (observed_at) engine_note_rescan_record(&c->note_rescans,
            observed_at + c->tsc_counter_offset, RSR(cntvct_el0) - observed_at,
            c->stat_note_code - before_code, c->stat_note_pt - before_tables);
        return;
    }
    mon_unlock();
}

static void fp_trap_sync(void);
static void mxcsr_apply(u32 v);
static void hv_stimer_check(void);

// The host may have run instructions: anything the monitor derives from x86 state is stale.
static void host_resync(void) {
    u64 entry = c->req_r[0];
    me->deopt_synced = false;
    c->seg_fast_mask = 0;
    me->cpuid_stamp++;
    pt_retain_release();
    mxcsr_apply(c->resume_mxcsr);
    fp_trap_sync();
    if (c->compat) // TCG leaves the top halves as it found them
        for (int i = 0; i < 8; i++)
            c->x[i] = (u32)c->x[i];
    if ((c->cr4 & (1ULL << 18)) && (c->xcr0 & 4ULL) && mon_ymm_hi_nonzero()) {
        c->avx_active = 1;
    } else {
        c->avx_active = 0;
        // A 32-bit guest can read a zero YMM high half before its first
        // vector write after a TCG handoff. x87 uses d8..d15 independently.
        if ((c->cr4 & (1ULL << 18)) && (c->xcr0 & 4ULL))
            mon_ymm_zero();
    }
    x87_fast_sync();
    mon_x87_prepare_enter();
    view_switch(cr3_key(c->cr3), view_mode());
    if (c->irq_shadow_rip != entry)
        c->irq_shadow_rip = ~0ULL;
    me->shadow_stepping = false;
    me->tsc_aux_valid = false;
    me->xgetbv1_state = 0;
    deliver_depth = 0;
    me->hw_irq_delivering = 0;
    if (c->tr_flushed) { // the code cache was reset while this vCPU was out: its return stacks hold old addresses
        c->tr_flushed = 0;
        code_cache_reset = true;
        reset_all_return_stacks();
    }
    hv_drain_host_sync();
    hv_stimer_adopt_from_host();
    hv_stimer_check();
    c->elr = translate_here(entry, 0, 0, false);
}

static void sync_host_irq(bool can_acknowledge) {
    c->req_a[0] = can_acknowledge;
    hostcall(HC_IRQ);
    if (c->req_r[0] != ~0ULL)
        c->irq_pending = (u32)c->req_r[0] + 1;
}

static inline bool hybrid_fast_beats_host_with_line(u32 apic_vector, bool line) {
    return c->hybrid && apic_vector != 0 && !c->irq_pending &&
        (!line ||
         (apic_vector & 0xf0u) >= __atomic_load_n(&c->apic_irr_prio, __ATOMIC_ACQUIRE));
}

static inline bool hybrid_fast_beats_host(u32 apic_vector) {
    return hybrid_fast_beats_host_with_line(apic_vector, __atomic_load_n(&c->irq_line, __ATOMIC_ACQUIRE));
}

// Arbitrate waking interrupts in hybrid SVC_HLT using the same priority and
// stop_requested rules as exit_check():
//   1. An already-acknowledged host vector (c->irq_pending) always delivers at
//      return RIP `next` before any stop or instruction fetch of `next`.
//   2. Otherwise, if stop_requested is set, do not consume an unacknowledged
//      fast IPI or acknowledge a new host IRQ (caller honours HC_BOUNDARY at hlt_rip).
//   3. Otherwise, snapshot irq_line once and compare ready fast IPI vs pending
//      host IRQ: deliver the winning interrupt (re-checking stop_requested right
//      before consuming/acknowledging), and if a host ack yields no deliverable
//      vector, fall back to delivering any ready fast IPI unless stop_requested.
// Returns true iff an interrupt was delivered (c->elr now points to its handler).
static inline u64 hlt_deadline(void) {
    u64 apic = (c->apic_lvt_timer & 0x10000) ? 0 : c->apic_deadline_cnt;
    return min_nonzero_u64(apic, hv_stimer_earliest_deadline());
}

static bool hlt_try_deliver_hybrid(u64 next) {
    apic_timer_check();
    hv_stimer_check();
    hv_stimer_drain_pending();
    apic_merge_host();
    if (c->irq_pending) {
        irq_deliver_now(next, 0);
        return true;
    }
    if (__atomic_load_n(&c->stop_requested, __ATOMIC_ACQUIRE))
        return false;
    u32 vec = apic_ready_vector();
    bool line = __atomic_load_n(&c->irq_line, __ATOMIC_ACQUIRE);
    if (hybrid_fast_beats_host_with_line(vec, line)) {
        if (__atomic_load_n(&c->stop_requested, __ATOMIC_ACQUIRE))
            return false;
        irq_deliver_now(next, vec);
        return true;
    }
    if (line) {
        if (__atomic_load_n(&c->stop_requested, __ATOMIC_ACQUIRE))
            return false;
        sync_host_irq(true);
        if (c->irq_pending) {
            irq_deliver_now(next, 0);
            return true;
        }
        if (__atomic_load_n(&c->stop_requested, __ATOMIC_ACQUIRE))
            return false;
        // Host line produced no deliverable vector (spurious, masked, or dropped);
        // re-merge and deliver any ready fast IPI so a wakeup is never lost.
        hv_stimer_check();
        hv_stimer_drain_pending();
        apic_merge_host();
        vec = apic_ready_vector();
        if (vec) {
            if (__atomic_load_n(&c->stop_requested, __ATOMIC_ACQUIRE))
                return false;
            irq_deliver_now(next, vec);
            return true;
        }
    }
    return false;
}

static void exit_check(bool after_sync_progress, bool refresh_host_irq);

// Reached through mon_restart with the monitor's stack reset: a stop abandons whatever called it.
void mon_after_stop(void) {
    if (mon_resync) {
        mon_resync = false;
        host_resync();
    }
    deliver_depth = 0;
    me->hw_irq_delivering = 0;
    exit_check(false, false);
    mon_x87_prepare_enter();
}

// Called on every way out of the monitor. If an interrupt is due and the pc is at an x86 boundary, take it. Otherwise step ARM
// instructions until it is: one trap per ARM word, only while an interrupt waits. Costs nothing when none does.
static void exit_check(bool after_sync_progress, bool refresh_host_irq) {
    stack_check();
again:
    if (__atomic_load_n(&rs_epoch_shared, __ATOMIC_RELAXED) != me->rs_epoch) { // shortcut: one load, and at one vCPU it never differs
        me->rs_epoch = __atomic_load_n(&rs_epoch_shared, __ATOMIC_RELAXED);
        reset_my_return_stacks();
    }
    step_off();
    if (pt_step_slot) {
        if (refresh_host_irq)
            sync_host_irq(false);
        step_on();
        return;
    }
    if (c->direct_flush) {
        mon_lock();
        c->direct_flush = 0;
        zap_why = KILL_DEVICE_MOVED;
        shadow_drop_all();
        mon_unlock();
    }
    if (c->hybrid) {
        notes_drain();
        if (apic_host_irr_any())
            apic_merge_host();
    }
    bool stop_now = c->stop_requested;
    u32 apic_vector = 0;
    bool if_open = c->rflags_sys & RF_IF;
    if (if_open)
        apic_vector = apic_ready_vector();
    bool waiting = if_open && (apic_vector || c->irq_pending || (c->hybrid && c->irq_line));
    if (!stop_now && !waiting && !me->shadow_stepping && !(if_open && refresh_host_irq)) {
        if (refresh_host_irq)
            sync_host_irq(false);
        return; // none waiting, or masked: sti, popf and iret come back through here
    }
    bool exact, found;
    u64 rip;
    const bool in_fex = c->x[R_FS] == (u64)c + 32768ULL;
    if (in_fex) {
        // The shared FEX body entry runs before any guest instruction. At
        // other ARM PCs an instruction can still have live JIT temporaries.
        const BlockEntry *block = find_block(c->elr);
        found = block != 0;
        exact = found && c->elr == PRIV_VA + OFF_CC + 4ULL * block->arm_off + 12 &&
                *(const u32 *)(c->elr - 8) == 0x10000050u;
        rip = exact ? block->rip : 0;
    } else {
        rip = rip_of_pc(c->elr, &exact, &found);
    }
    if (me->shadow_stepping) {
        if (me->shadow_step_rip != c->irq_shadow_rip) {
            me->shadow_stepping = false; // the protected instruction established a new shadow
        } else if (after_sync_progress && found && exact) {
            c->irq_shadow_rip = ~0ULL;
            me->shadow_stepping = false;
        }
    }
    // Do not dequeue an interrupt before a complete x86 boundary. In the
    // shadowed fallback case the pending vector must stay visible to TCG.
    bool can_acknowledge = !stop_now && if_open && found && exact && rip != c->irq_shadow_rip;
    bool fast_beats_host = hybrid_fast_beats_host(apic_vector);
    if (fast_beats_host) {
        if (refresh_host_irq) {
            sync_host_irq(false); // drop HVF virtual IRQ line without BQL; fast-IPI delivers in EL1
            refresh_host_irq = false;
            stop_now = c->stop_requested;
        }
    } else if (refresh_host_irq || (c->hybrid && can_acknowledge && !c->irq_pending && c->irq_line)) {
        sync_host_irq(can_acknowledge);
        refresh_host_irq = false;
        stop_now = c->stop_requested;
    }
    waiting = if_open && (apic_vector || c->irq_pending || (c->hybrid && c->irq_line));
    if (!stop_now && !waiting)
        return;
    if (found && exact) {
        // A vector taken from QEMU's APIC goes in before a stop is honoured. It is in service already, so if it left with the vCPU,
        // QEMU could deliver a higher one first and this one would land inside that handler, above its own priority. The handler's
        // EOI then ends the wrong vector and this one stays in service for ever. The stop comes at the handler's first boundary.
        if (c->hybrid && c->irq_pending && if_open && rip != c->irq_shadow_rip) {
            irq_deliver_now(rip, 0);
            after_sync_progress = false;
            goto again;
        }
        if (stop_now && rip != c->irq_shadow_rip) { // the host wants the vCPU at an x86 boundary, with all state in place. Not inside sti's shadow, which resuming would lose: the next boundary will do
            c->stop_requested = 0;
            c->req_a[0] = rip;
            c->req_r[0] = rip;
            rflags_sync_deferred();
            bool from_t2 = t2_sync_on_trap();
            if (in_fex)
                fex_unspill_state();
            mon_x87_leave_resident();
            x87_flush_fast_cache();
            c->hlt_boundary_next_rip = 0;
            if (c->hybrid)
                hv_stimer_stage_handoff();
            hostcall(HC_BOUNDARY);
            c->fp_d_valid = 0;
            if (c->hybrid)
                host_resync();
            else {
                mon_x87_prepare_enter();
                if (in_fex || from_t2 || c->req_r[0] != rip || c->tr_flushed) { // restart through native state after unspilling, leaving T2, moving RIP, or resetting the cache
                    event_delivered = false;
                    c->elr = translate_here(c->req_r[0], 0, 0, false);
                }
            }
            after_sync_progress = false;
            goto again;
        }
        if (rip != c->irq_shadow_rip) {
            if (!waiting || (!apic_vector && !c->irq_pending))
                return;
            irq_deliver_now(rip, (c->hybrid && c->irq_pending) ? 0 : apic_vector);
            after_sync_progress = false;
            goto again;
        }
        me->shadow_stepping = true; // the instruction after sti runs first
        me->shadow_step_rip = rip;
    }
    c->stat_steps++;
    if (me->hw_bp_ok && !in_fex && !in_t2_code_region(c->elr) && !pt_step_slot && !me->shadow_stepping) {
        u64 bp = next_boundary_pc(c->elr);
        if (bp) {
            WSR(dbgbvr0_el1, bp);
            WSR(dbgbcr0_el1, (0xFu << 5) | (2u << 1) | 1u);
            WSR(mdscr_el1, (1u << 15));
            me->hw_bp_active = true;
            c->spsr &= ~(SPSR_SS | (1ULL << 9));
            if (c->hybrid)
                c->spsr |= SPSR_I;
            return;
        }
    }
    step_on();
}

// ---- SVC dispatch ----
static inline u64 *lit(u64 elr) { return (u64 *)elr; }

static inline u64 next_rip_lit(void) { return *lit(c->elr + 4); } // the fall-through stub's literal after the svc

static void x86_ud(void) {
    u64 rip = rip_here(c->elr - 4);
    deliver(6, 0, false, rip, false);
}
static void x86_gp0(void) { raise_gp(0, rip_here(c->elr - 4)); }


static void do_syscall(void) {
    u64 next = next_rip_lit();
    if (!c->model_kernel) {
        // User-mode shim: the host plays the kernel. rcx and r11 are clobbered as the instruction defines.
        c->x[1] = next;
        c->x[11] = rflags_get();
        c->req_a[0] = next;
        hostcall(HC_SYSCALL);
        return;
    }
    if (!(c->efer & 1) || is_legacy32()) {
        x86_ud();
        return;
    }
    c->stat_syscall++;
    note_event('S', next, c->x[0], 0);
    note_process_syscall(next);
    c->x[1] = next;
    u64 fl = rflags_get();
    c->x[11] = fl;
    rflags_set((fl & ~c->sfmask) & ~RF_RF);
    u16 cs = (u16)((c->star >> 32) & 0xfffc);
    c->seg_sel[1] = cs;
    c->seg_sel[2] = (u16)(cs + 8);
    set_mode_ring_fast(0, false);
    u64 lstar = c->lstar;
    u32 sc_slot = c->view & 3u;
    if (__builtin_expect(!c->tr_flushed && !(c->hybrid && (c->dr[7] & 0xffULL)) &&
            me->syscall_cache[sc_slot].arm && me->syscall_cache[sc_slot].view == c->view &&
            me->syscall_cache[sc_slot].rip == lstar &&
            me->syscall_cache[sc_slot].tx_epoch == me->ring_tx_epoch &&
            me->syscall_cache[sc_slot].lstar_rgen == __atomic_load_n(&views[c->view].rs_gen, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&rs_epoch_shared, __ATOMIC_RELAXED) == me->rs_epoch &&
            *(const u32 *)me->syscall_cache[sc_slot].arm != (0xD4000001u | (SVC_DEAD << 5)), 1)) {
        c->elr = me->syscall_cache[sc_slot].arm;
        return;
    }
    event_delivered = false;
    code_cache_reset = false;
    u64 arm = translate_here(lstar, 0, 0, false);
    if (!event_delivered && !code_cache_reset && !c->tr_flushed &&
        in_code_cache(arm, 4) && *(const u32 *)arm != (0xD4000001u | (SVC_DEAD << 5))) {
        me->syscall_cache[sc_slot].view = c->view;
        me->syscall_cache[sc_slot].rip = lstar;
        me->syscall_cache[sc_slot].arm = arm;
        me->syscall_cache[sc_slot].tx_epoch = me->ring_tx_epoch;
        me->syscall_cache[sc_slot].lstar_rgen = __atomic_load_n(&views[c->view].rs_gen, __ATOMIC_ACQUIRE);
    }
    c->elr = arm;
}

// The 32-bit fast path XNU's libsystem and Windows XP take. The hidden parts of CS and SS come from the instruction, not a table: hvdbt.c forces CS's size bits to match.
static void do_sysenter(void) {
    u16 cs = (u16)(c->sysenter_cs & 0xfffc);
    if (__builtin_expect(!cs, 0)) {
        raise_gp(0, rip_here(c->elr - 4));
        return;
    }
    bool leg32 = is_legacy32();
    u64 elr_site = c->elr - 4;
    u64 here;
    if (!c->tr_flushed && elr_site == me->sysenter_site_elr &&
        me->sysenter_site_tx_epoch == me->ring_tx_epoch &&
        __atomic_load_n(&rs_epoch_shared, __ATOMIC_RELAXED) == me->rs_epoch) {
        here = me->sysenter_site_rip;
    } else {
        here = rip_here(elr_site);
        if (!c->tr_flushed) {
            me->sysenter_site_elr = elr_site;
            me->sysenter_site_rip = here;
            me->sysenter_site_tx_epoch = me->ring_tx_epoch;
        }
    }
    note_event('S', here, c->x[0], 1);
    c->rflags_sys &= ~(RF_IF | RF_RF | RF_VM);
    c->seg_sel[1] = cs;
    c->seg_sel[2] = (u16)(cs + 8);
    c->x[4] = leg32 ? (u32)c->sysenter_esp : c->sysenter_esp;
    set_mode_ring_fast(0, leg32);
    u64 eip = leg32 ? (u32)c->sysenter_eip : c->sysenter_eip;
    if (__builtin_expect(!c->tr_flushed && !(c->hybrid && (c->dr[7] & 0xffULL)) &&
            me->sysenter_arm && me->sysenter_view == c->view && me->sysenter_eip == eip &&
            me->sysenter_tx_epoch == me->ring_tx_epoch &&
            me->sysenter_rgen == __atomic_load_n(&views[c->view].rs_gen, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&rs_epoch_shared, __ATOMIC_RELAXED) == me->rs_epoch &&
            *(const u32 *)me->sysenter_arm != (0xD4000001u | (SVC_DEAD << 5)), 1)) {
        c->elr = me->sysenter_arm;
        return;
    }
    event_delivered = false;
    code_cache_reset = false;
    u64 arm = translate_here(eip, 0, 0, false);
    if (!event_delivered && !code_cache_reset && !c->tr_flushed &&
        in_code_cache(arm, 4) && *(const u32 *)arm != (0xD4000001u | (SVC_DEAD << 5))) {
        me->sysenter_view = c->view;
        me->sysenter_eip = eip;
        me->sysenter_arm = arm;
        me->sysenter_tx_epoch = me->ring_tx_epoch;
        me->sysenter_rgen = __atomic_load_n(&views[c->view].rs_gen, __ATOMIC_ACQUIRE);
    }
    c->elr = arm;
}

// From a 64-bit or legacy 32-bit kernel to 32-bit (or 64-bit) user code. The selectors follow from IA32_SYSENTER_CS, and no table is read.
static void do_sysexit(void) {
    bool leg32 = is_legacy32();
    bool op64 = !leg32 && c->x[R_S0];
    u16 cs = (u16)c->sysenter_cs;
    if (__builtin_expect(c->cpl != 0 || !(cs & 0xfffc), 0)) {
        raise_gp(0, rip_here(c->elr - 4));
        return;
    }
    if (__builtin_expect(!op64 && (c->seg_bad & (1u << SEG_ES | 1u << SEG_DS | 1u << SEG_FS | 1u << SEG_GS)), 0))
        stop(STOP_UNSUPPORTED, rip_here(c->elr - 4), 8, cs, 0);
    u64 rip = op64 ? c->x[2] : (u32)c->x[2], rsp = op64 ? c->x[1] : (u32)c->x[1];
    if (__builtin_expect(!canonical(rip), 0)) {
        raise_gp(0, rip_here(c->elr - 4));
        return;
    }
    note_event('R', rip, c->x[0], 1);
    if (__builtin_expect(note_wait_cr3 && note_wait_cr3 == c->cr3, 0))
        note_wait_returned(rip, rflags_get());
    c->seg_sel[1] = (u16)(((cs + (op64 ? 32 : 16)) & 0xfffc) | 3);
    c->seg_sel[2] = (u16)(((cs + (op64 ? 40 : 24)) & 0xfffc) | 3);
    c->x[4] = rsp;
    set_mode_ring_fast(3, !op64);
    if (__builtin_expect(!c->tr_flushed && !(c->hybrid && (c->dr[7] & 0xffULL)) &&
            me->sysexit_arm && me->sysexit_view == c->view && me->sysexit_rip == rip &&
            me->sysexit_tx_epoch == me->ring_tx_epoch &&
            me->sysexit_rgen == __atomic_load_n(&views[c->view].rs_gen, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&rs_epoch_shared, __ATOMIC_RELAXED) == me->rs_epoch &&
            *(const u32 *)me->sysexit_arm != (0xD4000001u | (SVC_DEAD << 5)), 1)) {
        c->elr = me->sysexit_arm;
        return;
    }
    event_delivered = false;
    code_cache_reset = false;
    u64 arm = translate_here(rip, 0, 0, false);
    if (!event_delivered && !code_cache_reset && !c->tr_flushed &&
        in_code_cache(arm, 4) && *(const u32 *)arm != (0xD4000001u | (SVC_DEAD << 5))) {
        me->sysexit_view = c->view;
        me->sysexit_rip = rip;
        me->sysexit_arm = arm;
        me->sysexit_tx_epoch = me->ring_tx_epoch;
        me->sysexit_rgen = __atomic_load_n(&views[c->view].rs_gen, __ATOMIC_ACQUIRE);
    }
    c->elr = arm;
}

static void do_sysret(void) {
    u64 rip = c->x[1];
    u64 op64 = c->x[R_S0];
    if (!(c->efer & 1) || is_legacy32()) {
        x86_ud();
        return;
    }
    if (!op64 && (c->seg_bad & (1u << SEG_ES | 1u << SEG_DS | 1u << SEG_FS | 1u << SEG_GS)))
        stop(STOP_UNSUPPORTED, rip_here(c->elr - 4), 8, 0, 0);
    if (!op64)
        rip = (u32)rip;
    if (!canonical(rip)) {
        x86_gp0();
        return;
    }
    note_event('R', rip, c->x[0], 0);
    if (__builtin_expect(note_wait_cr3 && note_wait_cr3 == c->cr3, 0))
        note_wait_returned(rip, c->x[11]);
    u64 fl = (c->x[11] & 0x3C7FD7ULL) | RFLAGS_FIXED;
    rflags_set(fl);
    u16 base = (u16)((c->star >> 48) & 0xffff);
    c->seg_sel[1] = (u16)((op64 ? base + 16 : base) | 3);
    c->seg_sel[2] = (u16)((base + 8) | 3);
    set_mode_ring_fast(3, !op64);
    u32 sr_slot = (u32)((rip ^ (rip >> 4)) & 7u);
    if (__builtin_expect(!c->tr_flushed && !(c->hybrid && (c->dr[7] & 0xffULL)) &&
            me->sysret_cache[sr_slot].arm && me->sysret_cache[sr_slot].view == c->view &&
            me->sysret_cache[sr_slot].rip == rip &&
            me->sysret_cache[sr_slot].tx_epoch == me->ring_tx_epoch &&
            me->sysret_cache[sr_slot].lstar_rgen == __atomic_load_n(&views[c->view].rs_gen, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&rs_epoch_shared, __ATOMIC_RELAXED) == me->rs_epoch &&
            *(const u32 *)me->sysret_cache[sr_slot].arm != (0xD4000001u | (SVC_DEAD << 5)), 1)) {
        c->elr = me->sysret_cache[sr_slot].arm;
        return;
    }
    event_delivered = false;
    code_cache_reset = false;
    u64 arm = translate_here(rip, 0, 0, false);
    if (!event_delivered && !code_cache_reset && !c->tr_flushed &&
        in_code_cache(arm, 4) && *(const u32 *)arm != (0xD4000001u | (SVC_DEAD << 5))) {
        me->sysret_cache[sr_slot].view = c->view;
        me->sysret_cache[sr_slot].rip = rip;
        me->sysret_cache[sr_slot].arm = arm;
        me->sysret_cache[sr_slot].tx_epoch = me->ring_tx_epoch;
        me->sysret_cache[sr_slot].lstar_rgen = __atomic_load_n(&views[c->view].rs_gen, __ATOMIC_ACQUIRE);
    }
    c->elr = arm;
}

static void raise_range_fault(u64 va, u32 n, u32 access, u64 here);

static void do_iret(void) {
    u64 here = rip_here(c->elr - 4);
    if (is_legacy32() && c->x[R_S0] == 4) {
        u64 cur = rflags_get();
        // Nested-task hardware task switch or non-0/3 rings stay on TCG.
        if ((cur & RF_NT) || (c->cpl != 0 && c->cpl != 3))
            stop(STOP_UNSUPPORTED, here, 7, 4, cur);
        c->stat_iret++;
        u32 access = c->cpl == 3 ? 4u : 0u;
        u32 esp = (u32)c->x[4];
        u32 f[3];
        if (!guest_read(esp, f, 12, access)) {
            raise_range_fault(esp, 12, access, here);
            return;
        }
        u32 eip = f[0], cs = f[1] & 0xffffu, efl = f[2];
        note_event('I', here, eip, cs);
        if (efl & RF_VM)
            stop(STOP_UNSUPPORTED, here, 7, cs, efl);
        if (!(cs & ~3u)) {
            raise_gp(0, here);
            return;
        }
        u32 new_cpl = cs & 3u;
        if (new_cpl < c->cpl) {
            raise_gp(cs & ~3u, here);
            return;
        }
        u64 cd;
        if (!desc_read(cs, &cd) || !(cd & DESC_S) || !(cd & DESC_CODE)) {
            raise_gp(cs & ~3u, here);
            return;
        }
        u32 dpl_cs = desc_dpl(cd);
        bool conforming = (cd & DESC_CONFORMING) != 0;
        if (conforming ? (dpl_cs > new_cpl) : (dpl_cs != new_cpl)) {
            raise_gp(cs & ~3u, here);
            return;
        }
        if (!(cd & DESC_P)) {
            deliver(11, cs & ~3u, true, here, false);
            return;
        }
        if ((new_cpl != 0 && new_cpl != 3) || (cd & DESC_L) || !(cd & DESC_D) || !desc_flat(cd))
            stop(STOP_UNSUPPORTED, here, 7, cs, cd);
        u32 new_esp = esp + 12u;
        u32 new_ss = c->seg_sel[SEG_SS];
        bool outer_return = new_cpl > c->cpl;
        u16 cleared_mask = 0;
        static const u8 dsregs[4] = {SEG_ES, SEG_DS, SEG_FS, SEG_GS};
        if (outer_return) {
            u32 outer[2];
            if (!guest_read(esp + 12u, outer, 8, access)) {
                raise_range_fault(esp + 12u, 8, access, here);
                return;
            }
            new_esp = outer[0];
            new_ss = outer[1] & 0xffffu;
            // Compute post-nulling seg_bad before mutating any state so a nulled DS/ES bails cleanly to TCG,
            // while a nulled Ring-0 FS/GS (e.g. 0x30 -> 0) stays in EL1 cleanly.
            u32 post_seg_bad = c->seg_bad;
            for (int i = 0; i < 4; i++) {
                u32 sr = dsregs[i];
                u16 s = c->seg_sel[sr];
                if (!(s & ~3u))
                    continue;
                u64 d = 0;
                bool ok = desc_read(s, &d);
                bool conf_code = ok && (d & DESC_S) && (d & DESC_CODE) && (d & DESC_CONFORMING);
                if (!ok || !(d & DESC_S) || (!conf_code && desc_dpl(d) < new_cpl)) {
                    cleared_mask |= (u16)(1u << i);
                    u32 m = (1u << sr) | (1u << (sr + 8));
                    post_seg_bad = (post_seg_bad & ~m) | engine_compat_segment_bad(sr, 0, 0, 0, 0);
                }
            }
            if (!compat_entry_ok_with(cd, new_ss, new_cpl, post_seg_bad, here))
                return;
        }
        u32 iopl = (u32)(cur >> 12) & 3u;
        u64 mask = RF_ARITH | RF_DF | RF_TF | RF_NT | RF_RF | RF_AC | (1ULL << 21);
        if (c->cpl == 0)
            mask |= RF_IOPL | RF_IF | RF_VM;
        else if (c->cpl <= iopl)
            mask |= RF_IF;
        u64 fl = (cur & ~mask) | ((u64)efl & mask) | RFLAGS_FIXED;
        if (fl & (RF_TF | RF_VM))
            stop(STOP_UNSUPPORTED, here, 9, fl, 0);
        if (new_cpl == 3 && __builtin_expect(note_wait_cr3 && note_wait_cr3 == c->cr3, 0))
            note_wait_returned(eip, efl);
        rflags_set(fl);
        c->x[4] = (u64)new_esp;
        c->seg_sel[1] = (u16)cs;
        if (outer_return) {
            c->seg_sel[SEG_SS] = (u16)new_ss;
            for (int i = 0; i < 4; i++) {
                if (cleared_mask & (1u << i)) {
                    u32 sr = dsregs[i];
                    c->seg_sel[sr] = 0;
                    c->seg_fast_mask &= ~(1u << sr);
                    seg_note(sr, 0, 0);
                    if (sr == SEG_FS)
                        c->x[R_FS] = 0;
                    else if (sr == SEG_GS)
                        c->x[R_GS] = 0;
                }
            }
        }
        set_mode_ring_fast(new_cpl, true);
        c->elr = translate_here(eip, 0, 0, false);
        return;
    }
    if (c->compat && c->x[R_S0] == 4) { // 32-bit code's own: no change of ring or mode here, or TCG has it
        // XNU normally returns through its 64-bit interrupt trampoline.
        // Leave supervisor IRETD's privilege-changing forms to TCG rather
        // than interpreting their stack as the ring3-only frame below.
        if(c->cpl!=3)stop(STOP_UNSUPPORTED,here,7,4,0);
        u32 f[3];
        if (!guest_read(c->x[4], f, 12, 4)) {
            Walk w = x86_walk(c->cr3, c->x[4], 4, false);
            if (w.ok) // the second page of the frame
                w = x86_walk(c->cr3, (c->x[4] | 0xfff) + 1, 4, false), raise_pf((c->x[4] | 0xfff) + 1, w.fault_err, here);
            else
                raise_pf(c->x[4], w.fault_err, here);
            return;
        }
        u32 cs = f[1] & 0xffff;
        u64 cd;
        if (!(cs & ~3u) || !desc_read(cs, &cd) || !(cd & DESC_S) || !(cd & DESC_CODE) || (cs & 3) != 3 || desc_dpl(cd) != 3 || !(cd & DESC_P)) {
            raise_gp(cs & ~3u, here);
            return;
        }
        if ((cd & DESC_L) || !(cd & DESC_D) || !desc_flat(cd) || (f[2] & RF_VM))
            stop(STOP_UNSUPPORTED, here, 7, cs, cd);
        u64 cur = rflags_get(), mask = RF_ARITH | RF_DF | RF_TF | RF_NT | RF_RF | RF_AC | (1ULL << 21);
        if (((cur >> 12) & 3) == 3)
            mask |= RF_IF;
        u64 fl = (cur & ~mask) | (f[2] & mask) | RFLAGS_FIXED;
        if (fl & RF_TF)
            stop(STOP_UNSUPPORTED, here, 9, fl, 0);
        rflags_set(fl);
        c->x[4] = (u32)(c->x[4] + 12);
        c->seg_sel[1] = (u16)cs;
        c->elr = translate_here(f[0], 0, 0, false);
        return;
    }
    if (c->x[R_S0] != 8)
        stop(STOP_UNSUPPORTED, here, 7, c->x[R_S0], 0); // 16 or 32-bit iret
    c->stat_iret++;
    u64 f[5];
    if (!guest_read(c->x[4], f, 40, c->cpl == 3 ? 4 : 0)) {
        Walk w = x86_walk(c->cr3, c->x[4], c->cpl == 3 ? 4 : 0, false);
        raise_pf(c->x[4], w.fault_err, here);
        return;
    }
    u64 rip = f[0], rfl = f[2], rsp = f[3];
    note_event('I', here, rip, (u32)f[1] & 0xffff);
    u32 cs = (u32)f[1] & 0xffff, ss = (u32)f[4] & 0xffff;
    u32 new_cpl = cs & 3;
    if (new_cpl == 3)
        note_wait_returned(rip, rfl);
    if (new_cpl < c->cpl) {
        raise_gp(cs & ~3u, here);
        return;
    }
    u64 cd;
    if (!desc_read(cs, &cd) || !(cd & (1ULL << 47)) || !(cd & (1ULL << 44)) || !(cd & (1ULL << 43))) {
        raise_gp(cs & ~3u, here);
        return;
    }
    bool to_compat = !(cd & DESC_L);
    if (to_compat) {
        if (!compat_entry_ok(cd, ss, new_cpl, here))
            return;
        rip = (u32)rip;
    }
    if (!canonical(rip)) {
        raise_gp(0, here);
        return;
    }
    u64 mask = RF_ARITH | RF_DF | RF_TF | RF_NT | RF_RF | RF_AC | (1ULL << 21);
    u64 cur = rflags_get();
    u32 iopl = (u32)(cur >> 12) & 3;
    if (c->cpl == 0)
        mask |= RF_IOPL | RF_IF;
    else if (c->cpl <= iopl)
        mask |= RF_IF;
    u64 fl = (cur & ~mask) | (rfl & mask) | RFLAGS_FIXED;
    if (fl & RF_TF)
        stop(STOP_UNSUPPORTED, here, 9, fl, 0); // single-step trap flag
    rflags_set(fl);
    c->x[4] = rsp;
    c->seg_sel[1] = (u16)cs;
    c->seg_sel[2] = (u16)ss;
    if (new_cpl > c->cpl) {
        // Intel SDM IRET / QEMU validate_seg: returning to an outer privilege level clears
        // non-conforming ES/DS/FS/GS selectors with DPL < new_cpl, preserving 64-bit FS/GS bases.
        static const u8 dsregs[4] = {SEG_ES, SEG_DS, SEG_FS, SEG_GS};
        for (int i = 0; i < 4; i++) {
            u32 sr = dsregs[i];
            u16 s = c->seg_sel[sr];
            if (!(s & ~3u))
                continue;
            u64 d = 0;
            bool ok = desc_read(s, &d);
            bool conf_code = ok && (d & DESC_S) && (d & DESC_CODE) && (d & DESC_CONFORMING);
            if (!ok || !(d & DESC_S) || (!conf_code && desc_dpl(d) < new_cpl)) {
                c->seg_sel[sr] = 0;
                c->seg_fast_mask &= ~(1u << sr);
                seg_note(sr, 0, 0);
            }
        }
    }
    set_mode(new_cpl, to_compat);
    c->elr = translate_here(rip, 0, 0, false);
}

// The page of [va, va + n) that refused the access, as the fault it is.
static void raise_range_fault(u64 va, u32 n, u32 access, u64 here) {
    if (is_legacy32())
        va = (u32)va;
    Walk w = x86_walk(c->cr3, va, access, false);
    if (w.ok) {
        va = (va | 0xfff) + 1;
        if (is_legacy32())
            va = (u32)va;
        w = x86_walk(c->cr3, va, access, false);
    }
    if (w.ok)
        stop(STOP_UNSUPPORTED, here, 19, va, n);
    if (w.fault_err == ~0u)
        raise_gp(0, here);
    else
        raise_pf(va, w.fault_err, here);
}

// Same-privilege ring 3 transfers and flat ring 0 jumps into/out of compatibility
// mode. Ring 0 calls/returns, gates, other rings and 16-bit forms remain on TCG.
static bool try_compat_far_landing(u64 cd, u32 cs_sel, u64 off) {
    if (!(cd & DESC_D) || !desc_flat(cd))
        return false;
    u32 target = (u32)off;
    bool ss_ok = false;
    if (c->seg_sel[SEG_SS] & ~3u) {
        u64 sd;
        u32 cur_ss = c->seg_sel[SEG_SS];
        if (!desc_read(cur_ss, &sd) || (cur_ss & 3) != 0 || desc_dpl(sd) != 0 ||
            !(sd & DESC_S) || (sd & DESC_CODE) || !(sd & DESC_RW) || !(sd & DESC_P) ||
            !desc_flat(sd) || !(sd & DESC_D) || (sd & DESC_CONFORMING))
            return false;
        ss_ok = true;
    }
    Walk w = x86_walk(c->cr3, target, 16, false);
    if (!w.ok)
        return false;
    u32 avail = 4096 - (target & 0xfff);
    u32 nbytes = avail < 32 ? avail : 32;
    u8 code[32];
    if (!guest_read(target, code, nbytes, 0))
        return false;

    u32 gpr[8], commit_gpr[8];
    for (int i = 0; i < 8; i++)
        gpr[i] = (u32)c->x[i];
    u16 seg_sel[6], commit_sel[6];
    for (int i = 0; i < 6; i++)
        seg_sel[i] = c->seg_sel[i];
    seg_sel[1] = (u16)(cs_sel & ~3u);
    u32 seg_bad = c->seg_bad, commit_seg_bad = c->seg_bad;
    u64 fs_base = c->x[R_FS], gs_base = c->x[R_GS];
    u64 commit_fs = fs_base, commit_gs = gs_base;
    bool ss_shadow = false, commit_ss_shadow = false;
    bool has_commit = false;
    u32 pos = 0, commit_pos = 0;

    for (int step = 0; step < 12 && pos < nbytes; step++) {
        u8 b0 = code[pos];
        if (b0 >= 0xB8 && b0 <= 0xBF) { // mov r32, imm32
            if (pos + 5 > nbytes)
                break;
            u32 imm;
            memcpy(&imm, code + pos + 1, 4);
            gpr[b0 - 0xB8] = imm;
            pos += 5;
            ss_shadow = false;
        } else if (b0 == 0x66 && pos + 4 <= nbytes && code[pos + 1] >= 0xB8 && code[pos + 1] <= 0xBF) { // mov r16, imm16
            u16 imm;
            memcpy(&imm, code + pos + 2, 2);
            u32 r = code[pos + 1] - 0xB8;
            gpr[r] = (gpr[r] & 0xFFFF0000u) | imm;
            pos += 4;
            ss_shadow = false;
        } else if (b0 == 0x8E && pos + 2 <= nbytes && (code[pos + 1] >> 6) == 3) { // mov sreg, r16/r32
            u8 modrm = code[pos + 1];
            u32 sr = (modrm >> 3) & 7, rm = modrm & 7;
            if (sr == 1 || sr >= 6)
                break;
            u16 sel = (u16)gpr[rm];
            bool null = !(sel & ~3u);
            u64 d = 0;
            if (sr == SEG_SS) {
                if (null || (sel & 3) != 0 || !desc_read(sel, &d) || desc_dpl(d) != 0 ||
                    !(d & DESC_S) || (d & DESC_CODE) || !(d & DESC_RW) || !(d & DESC_P) ||
                    !desc_flat(d) || !(d & DESC_D) || (d & DESC_CONFORMING))
                    break;
                seg_sel[SEG_SS] = sel;
                ss_ok = true;
                ss_shadow = true;
            } else {
                if (!null) {
                    if (!desc_read(sel, &d))
                        break;
                    bool is_code = d & DESC_CODE, conforming = is_code && (d & DESC_CONFORMING);
                    if (!(d & DESC_S) || (is_code && !(d & DESC_RW)) || (!conforming && desc_dpl(d) < (sel & 3)) || !(d & DESC_P))
                        break;
                }
                u32 mask = (1u << sr) | (1u << (sr + 8));
                u32 new_bad = (seg_bad & ~mask) |
                    engine_compat_segment_bad(sr, sel, (u32)(d >> 32), desc_base(d), desc_limit(d));
                if (has_commit && (engine_compat_segments_bad(new_bad, 0) & (1u << sr)))
                    break;
                seg_bad = new_bad;
                seg_sel[sr] = sel;
                if (sr == SEG_FS)
                    fs_base = null ? 0 : desc_base(d);
                else if (sr == SEG_GS)
                    gs_base = null ? 0 : desc_base(d);
                ss_shadow = false;
            }
            pos += 2;
            if (ss_ok && !engine_compat_segments_bad(seg_bad, 0) && pos < avail) {
                has_commit = true;
                commit_pos = pos;
                for (int i = 0; i < 8; i++)
                    commit_gpr[i] = gpr[i];
                for (int i = 0; i < 6; i++)
                    commit_sel[i] = seg_sel[i];
                commit_seg_bad = seg_bad;
                commit_fs = fs_base;
                commit_gs = gs_base;
                commit_ss_shadow = ss_shadow;
            }
        } else {
            break;
        }
    }
    if (!has_commit)
        return false;

    for (int i = 0; i < 8; i++)
        c->x[i] = commit_gpr[i];
    for (int i = 0; i < 6; i++)
        c->seg_sel[i] = commit_sel[i];
    c->seg_fast_mask = 0;
    c->seg_bad = commit_seg_bad;
    c->x[R_FS] = commit_fs;
    c->x[R_GS] = commit_gs;
    u64 next_rip = (u32)(target + commit_pos);
    if (commit_ss_shadow)
        c->irq_shadow_rip = next_rip;
    set_mode(0, true);
    c->elr = translate_here(next_rip, 0, 0, false);
    return true;
}

static void do_far(void) {
    u64 here = rip_here(c->elr - 4), off = c->x[R_S0], arg = c->x[R_S2], sp = c->x[4];
    u32 kind = arg & 3, opsz = (arg >> 8) & 15, imm = (u32)(arg >> 16) & 0xffff, sel = (u32)c->x[R_S1] & 0xffff, access = c->cpl == 3 ? 4 : 0;
    u64 cd;
    u8 mem[16];
    u32 privilege = c->cpl;
    if (opsz == 2 || (privilege != 3 && !(privilege == 0 && kind == 2)))
        stop(STOP_UNSUPPORTED, here, 18, sel, opsz);
    if (kind == 0) { // retf: selector and offset from the stack, which moves last
        if (!guest_read(sp, mem, opsz * 2, access)) {
            raise_range_fault(sp, opsz * 2, access, here);
            return;
        }
        off = 0;
        memcpy(&off, mem, opsz);
        sel = *(u16 *)(mem + opsz);
    }
    if (!(sel & ~3u)) {
        raise_gp(0, here);
        return;
    }
    if (!desc_read(sel, &cd)) {
        raise_gp(sel & ~3u, here);
        return;
    }
    if (!(cd & DESC_S))
        stop(STOP_UNSUPPORTED, here, 18, sel, cd); // a call gate
    u32 rpl = sel & 3, dpl = desc_dpl(cd);
    bool conforming = cd & DESC_CONFORMING;
    if (privilege == 0 && conforming)
        stop(STOP_UNSUPPORTED, here, 18, sel, cd);
    bool allowed = privilege == 0 ? rpl == 0 && dpl == 0 :
        kind == 0 ? rpl == 3 && (conforming ? dpl <= 3 : dpl == 3) : (conforming ? dpl <= 3 : dpl == 3);
    if (!(cd & DESC_CODE) || !allowed) {
        raise_gp(sel & ~3u, here);
        return;
    }
    if (!(cd & DESC_P)) {
        deliver(11, sel & ~3u, true, here, false);
        return;
    }
    bool to_compat = is_legacy32() ? true : !(cd & DESC_L);
    if (is_legacy32() && (cd & DESC_L))
        stop(STOP_UNSUPPORTED, here, 18, sel, cd);
    if (to_compat && !(cd & DESC_D))
        stop(STOP_UNSUPPORTED, here, 18, sel, cd);
    if (to_compat) {
        // A long-mode kernel may jump with a null SS or temporary non-flat data
        // selector and immediately restore flat kernel selectors at the landing
        // pad. Handle that pure-register restore prefix inside EL1 when valid;
        // otherwise fall back to TCG rather than manufacturing #GP in compat_entry_ok.
        if (!is_legacy32() && privilege == 0 && kind == 2 &&
            (!(c->seg_sel[SEG_SS] & ~3u) || engine_compat_segments_bad(c->seg_bad, 0))) {
            if (try_compat_far_landing(cd, sel, off))
                return;
        }
        if (privilege == 0 && !(c->seg_sel[SEG_SS] & ~3u))
            stop(STOP_UNSUPPORTED, here, 18, sel, cd);
        // In 32-bit protected mode a same-privilege far transfer only
        // reloads CS. LGDT may have just replaced the entry for the cached
        // SS (e.g. early i386 Linux). Reading it again can invent a #GP.
        if (is_legacy32()) {
            if (!desc_flat(cd) || engine_compat_segments_bad(c->seg_bad, privilege))
                stop(STOP_UNSUPPORTED, here, 8, sel, cd);
        } else if (!compat_entry_ok(cd, c->seg_sel[SEG_SS], privilege, here)) {
            return;
        }
        off = (u32)off;
    } else if (!canonical(off)) {
        raise_gp(0, here);
        return;
    }
    if (kind == 1) { // call: the old CS above the old rip, at the old width
        u64 at = sp - opsz * 2, ret = next_rip_lit(), old_cs = c->seg_sel[1];
        if (c->compat)
            at = (u32)at;
        memcpy(mem, &ret, opsz);
        memset(mem + opsz, 0, opsz);
        memcpy(mem + opsz, &old_cs, 2);
        if (!guest_write(at, mem, opsz * 2, access)) {
            raise_range_fault(at, opsz * 2, access | 2, here);
            return;
        }
        sp = at;
    } else if (kind == 0)
        sp += opsz * 2 + imm;
    c->x[4] = c->compat ? (u32)sp : sp;
    c->seg_sel[1] = (u16)((sel & ~3u) | privilege);
    set_mode(privilege, to_compat);
    c->elr = translate_here(off, 0, 0, false);
}

// mov to a segment register, or pop. Validates descriptors in both compatibility and 64-bit kernel mode
// per Intel SDM / QEMU seg_helper.c; fs and gs update their hidden base from the GDT/LDT (0 on null).
static bool read_guest_no_ad(u64 va, void *out, u32 n, u32 access) {
    u8 *o = out;
    while (n) {
        Walk w = x86_walk(c->cr3, va, access, false);
        if (!w.ok || !is_ram(w.gpa) || is_direct(w.gpa))
            return false;
        u32 chunk = 4096 - (u32)(va & 0xfff);
        if (chunk > n)
            chunk = n;
        memcpy(o, RAM(w.gpa), chunk);
        o += chunk;
        va += chunk;
        n -= chunk;
    }
    return true;
}

static bool try_compat_copy_window(u32 init_sr, u16 init_sel, u64 init_d, u32 old_seg_bad) {
    if (!(init_d & DESC_S) || (init_d & DESC_CODE) || (init_d & DESC_CONFORMING) || !(init_d & DESC_P))
        return false;
    // All other segments must already be valid flat compat segments (true while running in compat mode).
    if (engine_compat_segments_bad(old_seg_bad, 0))
        return false;

    u32 gpr[8];
    for (int i = 0; i < 8; i++)
        gpr[i] = (u32)c->x[i];
    u16 seg_sel[6];
    u64 seg_base[6];
    u32 seg_limit[6];
    bool seg_wr[6];
    for (int i = 0; i < 6; i++) {
        seg_sel[i] = c->seg_sel[i];
        seg_base[i] = 0;
        seg_limit[i] = 0xffffffffu;
        seg_wr[i] = true;
    }
    seg_sel[init_sr] = init_sel;
    seg_base[init_sr] = desc_base(init_d);
    seg_limit[init_sr] = (u32)desc_limit(init_d);
    seg_wr[init_sr] = (init_d & DESC_RW) != 0;
    u32 seg_bad = c->seg_bad; // already updated by seg_note(init_sr, init_d, init_sel)

    struct { u32 addr, val; } pushes[4];
    u32 npushes = 0;
    struct { u32 src, dst, len; } copies[4];
    u32 ncopies = 0;
    u32 total_copy = 0;
    u32 arg_reads[4];
    u32 narg_reads = 0;

    bool df = c->df < 0;
    bool flags_unknown = false;
    bool flags_xor_zero = false;
    u32 ip = (u32)next_rip_lit();
    bool done = false;

    for (int step = 0; step < 48; step++) {
        u8 ins[8];
        u32 avail = 4096 - (ip & 0xfff);
        u32 nfetch = avail < 8 ? avail : 8;
        if (!read_guest_no_ad(ip, ins, nfetch, 16))
            return false;
        u8 b0 = ins[0];
        if (b0 == 0x90) { // nop
            ip += 1;
        } else if (b0 == 0xEB) { // jmp rel8
            if (nfetch < 2) return false;
            ip = (u32)(ip + 2 + (int32_t)(int8_t)ins[1]);
        } else if (b0 == 0xE9) { // jmp rel32
            if (nfetch < 5) return false;
            int32_t rel;
            memcpy(&rel, ins + 1, 4);
            ip = (u32)(ip + 5 + rel);
        } else if (b0 >= 0x50 && b0 <= 0x57) { // push r32
            if (npushes >= 4 || gpr[4] < 4) return false;
            u32 val = gpr[b0 - 0x50];
            gpr[4] -= 4;
            pushes[npushes].addr = gpr[4];
            pushes[npushes].val = val;
            npushes++;
            ip += 1;
        } else if (b0 == 0x8B && nfetch >= 3 && (ins[1] & 7) == 4 && ins[2] == 0x24) {
            // mov r32, [esp] or mov r32, [esp + disp8]
            u32 mod = ins[1] >> 6, reg = (ins[1] >> 3) & 7;
            u32 ilen;
            int32_t disp = 0;
            if (mod == 0) {
                ilen = 3;
            } else if (mod == 1) {
                if (nfetch < 4) return false;
                disp = (int8_t)ins[3];
                ilen = 4;
            } else {
                return false;
            }
            u64 addr64 = (u64)gpr[4] + (int64_t)disp;
            if (addr64 > 0xfffffffcULL) return false;
            u32 addr = (u32)addr64;
            for (u32 i = 0; i < npushes; i++) {
                if (addr + 4 > pushes[i].addr && pushes[i].addr + 4 > addr)
                    return false;
            }
            u32 val;
            if (!read_guest_no_ad(addr, &val, 4, 0))
                return false;
            if (narg_reads < 4)
                arg_reads[narg_reads++] = addr;
            gpr[reg] = val;
            ip += ilen;
        } else if (b0 == 0xFC) { // cld
            df = false;
            ip += 1;
        } else if (b0 == 0x89 && nfetch >= 2 && (ins[1] >> 6) == 3) { // mov r32, r32
            u32 reg = (ins[1] >> 3) & 7, rm = ins[1] & 7;
            gpr[rm] = gpr[reg];
            ip += 2;
        } else if (b0 == 0xC1 && nfetch >= 3 && (ins[1] & 0xF8) == 0xE8) { // shr r32, imm8
            u32 rm = ins[1] & 7, sh = ins[2] & 31;
            if (sh) {
                gpr[rm] >>= sh;
                flags_unknown = true;
                flags_xor_zero = false;
            }
            ip += 3;
        } else if (b0 == 0x83 && nfetch >= 3 && (ins[1] & 0xF8) == 0xE0) { // and r32, imm8
            u32 rm = ins[1] & 7;
            gpr[rm] &= (u32)(int32_t)(int8_t)ins[2];
            flags_unknown = true;
            flags_xor_zero = false;
            ip += 3;
        } else if (b0 == 0x31 && nfetch >= 2 && (ins[1] >> 6) == 3 && ((ins[1] >> 3) & 7) == (ins[1] & 7)) {
            // xor r32, r32 (zeroing idiom)
            gpr[ins[1] & 7] = 0;
            flags_unknown = false;
            flags_xor_zero = true;
            ip += 2;
        } else if (b0 == 0xF3 && nfetch >= 2 && (ins[1] == 0xA4 || ins[1] == 0xA5)) {
            // rep movsb / rep movsl
            if (df) return false;
            u32 esz = ins[1] == 0xA5 ? 4 : 1;
            u32 cnt = gpr[1];
            if (cnt) {
                u64 bytes = (u64)cnt * esz;
                if (bytes > 65536 || total_copy + bytes > 65536)
                    return false;
                if (!seg_wr[SEG_ES])
                    return false;
                if ((u64)gpr[6] + bytes > 0x100000000ULL || (u64)gpr[6] + bytes - 1 > seg_limit[SEG_DS])
                    return false;
                if ((u64)gpr[7] + bytes > 0x100000000ULL || (u64)gpr[7] + bytes - 1 > seg_limit[SEG_ES])
                    return false;
                u64 src_lin = (u32)(seg_base[SEG_DS] + gpr[6]);
                u64 dst_lin = (u32)(seg_base[SEG_ES] + gpr[7]);
                if (src_lin + bytes > 0x100000000ULL || dst_lin + bytes > 0x100000000ULL)
                    return false;
                if (ncopies > 0 &&
                    copies[ncopies - 1].src + copies[ncopies - 1].len == (u32)src_lin &&
                    copies[ncopies - 1].dst + copies[ncopies - 1].len == (u32)dst_lin) {
                    copies[ncopies - 1].len += (u32)bytes;
                } else {
                    if (ncopies >= 4) return false;
                    copies[ncopies].src = (u32)src_lin;
                    copies[ncopies].dst = (u32)dst_lin;
                    copies[ncopies].len = (u32)bytes;
                    ncopies++;
                }
                total_copy += (u32)bytes;
                gpr[6] += (u32)bytes;
                gpr[7] += (u32)bytes;
                gpr[1] = 0;
            }
            ip += 2;
        } else if ((b0 == 0x66 && nfetch >= 3 && ins[1] == 0x8C && (ins[2] >> 6) == 3) ||
                   (b0 == 0x8C && nfetch >= 2 && (ins[1] >> 6) == 3)) {
            // mov r16/r32, sreg
            bool op16 = b0 == 0x66;
            u8 modrm = op16 ? ins[2] : ins[1];
            u32 sr = (modrm >> 3) & 7, rm = modrm & 7;
            if (sr >= 6) return false;
            gpr[rm] = op16 ? ((gpr[rm] & 0xFFFF0000u) | seg_sel[sr]) : seg_sel[sr];
            ip += op16 ? 3 : 2;
        } else if (b0 == 0x8E && nfetch >= 2 && (ins[1] >> 6) == 3) {
            // mov sreg, r16/r32
            u32 sr = (ins[1] >> 3) & 7, rm = ins[1] & 7;
            if (sr != SEG_DS && sr != SEG_ES)
                return false;
            u16 sel = (u16)gpr[rm];
            if (!(sel & ~3u))
                return false;
            u64 d = 0;
            if (!desc_read(sel, &d))
                return false;
            u32 rpl = sel & 3, dpl = desc_dpl(d);
            bool code = d & DESC_CODE, conforming = code && (d & DESC_CONFORMING);
            if (!(d & DESC_S) || (code && !(d & DESC_RW)) || (!conforming && dpl < rpl) || !(d & DESC_P))
                return false;
            if (code || (d & DESC_CONFORMING))
                return false;
            u32 mask = (1u << sr) | (1u << (sr + 8));
            seg_bad = (seg_bad & ~mask) |
                engine_compat_segment_bad(sr, sel, (u32)(d >> 32), desc_base(d), desc_limit(d));
            seg_sel[sr] = sel;
            seg_base[sr] = desc_base(d);
            seg_limit[sr] = (u32)desc_limit(d);
            seg_wr[sr] = (d & DESC_RW) != 0;
            ip += 2;
            if (!engine_compat_segments_bad(seg_bad, 0)) {
                done = true;
                break;
            }
        } else {
            return false;
        }
    }
    if (!done || flags_unknown)
        return false;

    // Verify no virtual overlap between copies and stack pushes, or between copy src and dst.
    for (u32 i = 0; i < ncopies; i++) {
        u64 s0 = copies[i].src, s1 = s0 + copies[i].len;
        u64 d0 = copies[i].dst, d1 = d0 + copies[i].len;
        if (s1 > d0 && d1 > s0)
            return false;
        for (u32 j = 0; j < ncopies; j++) {
            if (i != j) {
                u64 os0 = copies[j].src, os1 = os0 + copies[j].len;
                u64 od0 = copies[j].dst, od1 = od0 + copies[j].len;
                if ((d1 > os0 && os1 > d0) || (d1 > od0 && od1 > d0))
                    return false;
            }
        }
        for (u32 j = 0; j < npushes; j++) {
            u64 p0 = pushes[j].addr, p1 = p0 + 4;
            if ((s1 > p0 && p1 > s0) || (d1 > p0 && p1 > d0))
                return false;
        }
    }

    mon_lock();
    // Pass 1: read-only pre-flight (no A/D bits touched on failure).
    for (u32 i = 0; i < npushes; i++) {
        u32 a = pushes[i].addr, left = 4;
        while (left) {
            Walk w = x86_walk(c->cr3, a, 2, false);
            if (!w.ok || !is_ram(w.gpa) || is_direct(w.gpa) || (page_info[w.gpa >> 12] & (PI_CODE | PI_PT))) {
                mon_unlock();
                return false;
            }
            u32 chunk = 4096 - (a & 0xfff);
            if (chunk > left) chunk = left;
            a += chunk;
            left -= chunk;
        }
    }
    for (u32 i = 0; i < ncopies; i++) {
        u32 s = copies[i].src, d = copies[i].dst, left = copies[i].len;
        while (left) {
            Walk ws = x86_walk(c->cr3, s, 0, false);
            Walk wd = x86_walk(c->cr3, d, 2, false);
            if (!ws.ok || !is_ram(ws.gpa) || is_direct(ws.gpa) ||
                !wd.ok || !is_ram(wd.gpa) || is_direct(wd.gpa) ||
                (page_info[wd.gpa >> 12] & (PI_CODE | PI_PT)) ||
                (ws.gpa >> 12) == (wd.gpa >> 12)) {
                mon_unlock();
                return false;
            }
            u32 cs = 4096 - (s & 0xfff), cd = 4096 - (d & 0xfff);
            u32 chunk = cs < cd ? cs : cd;
            if (chunk > left) chunk = left;
            s += chunk;
            d += chunk;
            left -= chunk;
        }
    }
    // Verify the final landing IP is also executable before committing.
    Walk wip = x86_walk(c->cr3, ip, 16, false);
    if (!wip.ok || !is_ram(wip.gpa) || is_direct(wip.gpa)) {
        mon_unlock();
        return false;
    }

    // Pass 2: commit A/D bits, stack pushes, and copies.
    for (u32 i = 0; i < narg_reads; i++)
        (void)x86_walk(c->cr3, arg_reads[i], 0, true);
    for (u32 i = 0; i < npushes; i++) {
        u32 a = pushes[i].addr, left = 4;
        const u8 *srcp = (const u8 *)&pushes[i].val;
        while (left) {
            Walk w = x86_walk(c->cr3, a, 2, true);
            u32 chunk = 4096 - (a & 0xfff);
            if (chunk > left) chunk = left;
            memcpy(RAM(w.gpa), srcp, chunk);
            srcp += chunk;
            a += chunk;
            left -= chunk;
        }
    }
    for (u32 i = 0; i < ncopies; i++) {
        u32 s = copies[i].src, d = copies[i].dst, left = copies[i].len;
        while (left) {
            Walk ws = x86_walk(c->cr3, s, 0, true);
            Walk wd = x86_walk(c->cr3, d, 2, true);
            u32 cs = 4096 - (s & 0xfff), cd = 4096 - (d & 0xfff);
            u32 chunk = cs < cd ? cs : cd;
            if (chunk > left) chunk = left;
            memcpy(RAM(wd.gpa), RAM(ws.gpa), chunk);
            s += chunk;
            d += chunk;
            left -= chunk;
        }
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    for (int i = 0; i < 8; i++)
        c->x[i] = gpr[i];
    for (int i = 0; i < 6; i++)
        c->seg_sel[i] = seg_sel[i];
    c->seg_fast_mask = 0;
    c->seg_bad = seg_bad;
    u64 fl = rflags_get();
    if (df) fl |= RF_DF;
    else fl &= ~RF_DF;
    if (flags_xor_zero)
        fl = (fl & ~RF_ARITH) | RF_ZF | RF_PF;
    rflags_set(fl);
    mon_unlock();

    c->elr = translate_here(ip, 0, 0, false);
    return true;
}

static void do_mov_seg(void) {
    u32 sr = (u32)c->x[R_S0] & 7, pop = (u32)(c->x[R_S0] >> 8) & 15, sel = (u32)c->x[R_S1] & 0xffff;
    u64 d = 0;
    bool null = !(sel & ~3u);
    if (sr == 1) {
        x86_ud();
        return;
    }
    bool validate = c->compat || (c->model_kernel && c->gdtr_limit != 0);
    bool got = !null && desc_read(sel, &d);
    if (!null && !got && (validate || sr >= SEG_FS)) {
        raise_gp(sel & ~3u, rip_here(c->elr - 4));
        return;
    }
    if (validate) {
        u32 rpl = sel & 3, dpl = desc_dpl(d), err = sel & ~3u;
        if (sr == SEG_SS) {
            if (null) {
                if (c->compat || c->cpl == 3 || rpl != c->cpl) {
                    raise_gp(0, rip_here(c->elr - 4));
                    return;
                }
            } else {
                if (rpl != c->cpl || dpl != c->cpl || !(d & DESC_S) || (d & DESC_CODE) || !(d & DESC_RW)) {
                    raise_gp(err, rip_here(c->elr - 4));
                    return;
                }
                if (!(d & DESC_P)) {
                    deliver(12, err, true, rip_here(c->elr - 4), false);
                    return;
                }
                if (c->compat && (!desc_flat(d) || !(d & DESC_D) || (d & DESC_CONFORMING)))
                    stop(STOP_UNSUPPORTED, rip_here(c->elr - 4), 13, sel, d);
            }
        } else if (!null) {
            bool code = d & DESC_CODE, conforming = code && (d & DESC_CONFORMING);
            if (!(d & DESC_S) || (code && !(d & DESC_RW)) || (!conforming && (dpl < c->cpl || dpl < rpl))) {
                raise_gp(err, rip_here(c->elr - 4));
                return;
            }
            if (!(d & DESC_P)) {
                deliver(11, err, true, rip_here(c->elr - 4), false);
                return;
            }
        }
        if (sr != SEG_SS) {
            u32 old_seg_bad = c->seg_bad;
            seg_note(sr, null ? 0 : d, (u16)sel);
            if (c->compat && (engine_compat_segments_bad(c->seg_bad, c->cpl) & (1u << sr))) {
                if (c->cpl == 0 && !pop && !null && (sr == SEG_DS || sr == SEG_ES) &&
                    try_compat_copy_window(sr, (u16)sel, d, old_seg_bad))
                    return;
                stop(STOP_UNSUPPORTED, rip_here(c->elr - 4), 13, sel, d); // TCG makes the load, and keeps the vCPU until the register changes
            }
        }
    } else if (sr != SEG_SS) {
        seg_note(sr, got ? d : 0, (u16)sel);
    }
    c->seg_sel[sr] = (u16)sel;
    if (sr == SEG_ES || sr == SEG_DS || sr == SEG_FS || sr == SEG_GS) {
        u32 bit = 1u << sr;
        c->seg_fast_mask &= ~bit;
        if (!null && got && !(sel & 4u) && !(c->gdtr_base & 7ULL) &&
            (d & DESC_S) && (d & DESC_P) && (!(d & DESC_CODE) || (d & DESC_RW)) &&
            desc_dpl(d) == 3 &&
            !(engine_compat_segments_bad(c->seg_bad, 3) & bit) &&
            !(engine_compat_segments_bad(c->seg_bad, 0) & bit) &&
            (sr != SEG_GS || desc_base(d) == 0)) {
            c->seg_fast_desc[sr] = (sr == SEG_FS) ? (d & 0x00FFFF000000FFFFULL) : d;
            c->seg_fast_mask |= bit;
        }
    }
    // The exposed CPU is Intel: a null FS/GS load clears the hidden base
    // even in 64-bit code. Tiger expects this in its return trampoline.
    if (sr >= SEG_FS)
        c->x[sr == SEG_FS ? R_FS : R_GS] = null ? 0 : desc_base(d);
    if (pop)
        c->x[4] = c->compat ? (u32)(c->x[4] + pop) : c->x[4] + pop;
    if (sr == SEG_SS && c->compat)
        c->irq_shadow_rip = next_rip_lit(); // interrupts wait for the instruction after a load of ss
}

static void do_popf(void) {
    u64 here = rip_here(c->elr - 4);
    u64 v = c->x[R_S0], next_rsp = c->x[R_S1];
    u64 sz = c->x[R_S2];
    u64 cur = rflags_get();
    u32 iopl = (u32)(cur >> 12) & 3;
    u64 mask = RF_ARITH | RF_DF | RF_TF | RF_NT | RF_AC | (1ULL << 21);
    if (c->cpl == 0)
        mask |= RF_IOPL | RF_IF;
    else if (c->cpl <= iopl)
        mask |= RF_IF;
    if (sz == 2)
        mask &= 0xffff;
    u64 fl = (cur & ~mask) | (v & mask) | RFLAGS_FIXED;
    if (fl & RF_TF)
        stop(STOP_UNSUPPORTED, here, 9, fl, 0);
    rflags_set(fl);
    c->x[4] = next_rsp;
}

// Unsupported CR4 bits stop rather than half work. VME (bit 0) only affects VM86 mode (which is refused to TCG). MCE, PCE and OSXSAVE ask nothing of this monitor: it raises no machine checks, and rdpmc and the
// xsave family stop anyway, where CR4 is checked by whoever runs them. UMIP (bit 11) and FSGSBASE (bit 16) are enforced natively in EL1/EL0.
#define CR4_OK ((1ULL << 0) | (1ULL << 5) | (1ULL << 7) | (1ULL << 9) | (1ULL << 10) | (1ULL << 11) | (1ULL << 16) | (1ULL << 17) | (1ULL << 20) | (1ULL << 3) | (1ULL << 4) | (1ULL << 2) | (1ULL << 6) | (1ULL << 8) | (1ULL << 18))

#define DR6_BD      (1ULL << 13)
#define DR6_FIXED_1 0xffff0ff0ULL
#define DR7_GD      (1ULL << 13)
#define DR7_FIXED_1 0x00000400ULL

static bool dr_state_needs_tcg(const u64 dr[8]) {
    u64 dr7 = dr[7];
    if (!(dr7 & 0xffULL))
        return false;
    for (u32 i = 0; i < 4; i++) {
        if (!((dr7 >> (i * 2)) & 3ULL))
            continue;
        if (((dr7 >> (16 + i * 4)) & 3ULL) != 0)
            return true; // data watchpoint or I/O breakpoint -> TCG
        u64 addr = c->compat ? (u32)dr[i] : dr[i];
        Walk w = x86_walk(c->cr3, addr, 0, false);
        if (w.ok)
            return true; // execution breakpoint on a mapped page -> TCG
    }
    return false;
}

static void do_mov_dr_read(void) {
    u64 here = rip_here(c->elr - 4);
    if (c->cpl != 0) {
        raise_gp(0, here);
        return;
    }
    u32 reg = (u32)c->x[R_S0];
    if (reg >= 8) {
        deliver(6, 0, false, here, false);
        return;
    }
    if (reg == 4 || reg == 5) {
        if (c->cr4 & (1ULL << 3)) { // CR4.DE
            deliver(6, 0, false, here, false);
            return;
        }
        reg += 2;
    }
    if (c->dr[7] & DR7_GD) {
        c->dr[7] &= ~DR7_GD;
        c->dr[6] |= DR6_BD;
        deliver(1, 0, false, here, false);
        return;
    }
    u64 val = c->dr[reg];
    if (reg == 6)
        val = (u32)val | DR6_FIXED_1;
    else if (reg == 7)
        val = (u32)val | DR7_FIXED_1;
    c->x[R_S0] = c->compat ? (u32)val : val;
}

static void do_mov_dr_write(void) {
    u64 here = rip_here(c->elr - 4);
    if (c->cpl != 0) {
        raise_gp(0, here);
        return;
    }
    u32 reg = (u32)c->x[R_S0];
    u64 val = c->x[R_S1];
    if (reg >= 8) {
        deliver(6, 0, false, here, false);
        return;
    }
    if (reg == 4 || reg == 5) {
        if (c->cr4 & (1ULL << 3)) { // CR4.DE
            deliver(6, 0, false, here, false);
            return;
        }
        reg += 2;
    }
    if (c->dr[7] & DR7_GD) {
        c->dr[7] &= ~DR7_GD;
        c->dr[6] |= DR6_BD;
        deliver(1, 0, false, here, false);
        return;
    }
    if (c->compat)
        val = (u32)val;
    if (reg >= 6 && (val >> 32)) {
        raise_gp(0, here);
        return;
    }
    u64 next_dr = val;
    if (reg == 6)
        next_dr = (u32)val | DR6_FIXED_1;
    else if (reg == 7)
        next_dr = (u32)val | DR7_FIXED_1;
    if (c->hybrid && (reg < 4 || reg == 7)) {
        u64 saved = c->dr[reg];
        c->dr[reg] = next_dr;
        if (dr_state_needs_tcg(c->dr)) {
            c->dr[reg] = saved;
            stop(STOP_FALLBACK, here, FB_DR, reg, next_dr);
        }
        return;
    }
    c->dr[reg] = next_dr;
}

static void do_mov_cr_write(void) {
    u64 cr = c->x[R_S0], v = c->x[R_S1];
    u64 here = rip_here(c->elr - 4);
    bool leg32 = is_legacy32();
    switch (cr) {
        case 0: {
            if (leg32)
                v = (u32)v;
            if ((v & 0x80000001ULL) != 0x80000001ULL)
                stop(STOP_UNSUPPORTED, here, 10, v, 0); // paging or protection off
            pt_retain_release();
            u64 old_cr0 = c->cr0;
            if ((old_cr0 ^ v) & (1ULL << 16)) {
                c->cr0 = v;
                mon_lock();
                shadow_drop_all();
                mon_unlock();
            } else {
                c->cr0 = v;
            }
            fp_trap_sync();
            mon_sync_fp_mode();
            if ((old_cr0 ^ v) & (0xCULL | (1ULL << 16))) {
                view_switch(cr3_key(c->cr3), view_mode());
                u64 next = next_rip_lit();
                if (c->hybrid && dr_state_needs_tcg(c->dr))
                    stop(STOP_FALLBACK, next, FB_DR, 0, c->cr0);
                c->elr = translate_here(next, 0, 0, false);
            }
            break;
        }
        case 2:
            c->cr2 = leg32 ? (u32)v : v;
            break;
        case 3: {
            c->stat_cr3++;
            pt_retain_release();
            note_event('C', here, v, 0);
            c->cr3 = leg32 ? (u32)v : (v & ~(1ULL << 63));
            // The shadow stays in step with x86 tables through write protection, so a flush needs no work: the x86 TLB
            // may always be emptier than software assumed, and here it simply never holds a stale entry.
            view_switch(cr3_key(c->cr3), view_mode());
            u64 next = next_rip_lit();
            if (c->hybrid && dr_state_needs_tcg(c->dr))
                stop(STOP_FALLBACK, next, FB_DR, 3, c->cr3);
            c->elr = translate_here(next, 0, 0, false);
            break;
        }
        case 4: {
            if (leg32)
                v = (u32)v;
            if (v & ~CR4_OK)
                stop(STOP_UNSUPPORTED, here, 11, v, 0);
            pt_retain_release();
            u64 changed = c->cr4 ^ v;
            c->cr4 = v;
            if (changed & ((1ULL << 5) | (1ULL << 4) | (1ULL << 20) | (1ULL << 18))) {
                if (changed & ((1ULL << 5) | (1ULL << 4) | (1ULL << 20))) {
                    mon_lock();
                    shadow_drop_all();
                    mon_unlock();
                }
                if (!(c->cr4 & (1ULL << 18)) || !(c->xcr0 & 4ULL)) {
                    c->avx_active = 0;
                    mon_ymm_zero();
                }
                mon_sync_fp_mode();
                view_switch(cr3_key(c->cr3), view_mode());
                u64 next = next_rip_lit();
                if (c->hybrid && dr_state_needs_tcg(c->dr))
                    stop(STOP_FALLBACK, next, FB_DR, 4, c->cr4);
                c->elr = translate_here(next, 0, 0, false);
            }
            break;
        }
        case 8: {
            if (c->hybrid && !c->apic_enabled && !c->hybrid_apic_base_msr)
                stop(STOP_FALLBACK, rip_here(c->elr - 4), FB_CR8, 0, 0);
            u32 new_tpr = (u32)(v & 15) << 4;
            if (c->hybrid) {
                hybrid_apic_tpr_write(new_tpr);
            } else {
                c->apic_tpr = new_tpr;
            }
            break;
        }
    }
}

#define MSR_EFER 0xC0000080u
#define MSR_STAR 0xC0000081u
#define MSR_LSTAR 0xC0000082u
#define MSR_CSTAR 0xC0000083u
#define MSR_SFMASK 0xC0000084u
#define MSR_FS 0xC0000100u
#define MSR_GS 0xC0000101u
#define MSR_KGS 0xC0000102u
#define MSR_TSC_AUX 0xC0000103u
#define MSR_TSC 0x10u
#define MSR_APIC_BASE 0x1Bu
#define MSR_CORE_THREAD_COUNT 0x35u
#define MSR_TSC_DEADLINE 0x6E0u
#define MSR_SYSENTER_CS 0x174u
#define MSR_SYSENTER_ESP 0x175u
#define MSR_SYSENTER_EIP 0x176u

// ---- Hyper-V Enlightenments (Microsoft TLFS, EL1 zero-VM-exit fast paths) ----
// Shared layout (HvSharedBlock / HvCpuShared / HvStimerHandoff / HV_SHARED_* / HV_FEAT_*) lives in engine_abi.h.

#define HV_STIMER_CFG_ENABLE (1ULL << 0)
#define HV_STIMER_CFG_PERIODIC (1ULL << 1)
#define HV_STIMER_CFG_LAZY (1ULL << 2)
#define HV_STIMER_CFG_AUTOENABLE (1ULL << 3)
#define HV_STIMER_CFG_DIRECT_MODE (1ULL << 12)
#define HV_STIMER_CFG_VALID_MASK 0x000FFFFFULL

#define HV_SIMP_ENABLE (1ULL << 0)
#define HV_SINT_VECTOR_MASK 0xFFULL
#define HV_SINT_MASKED (1ULL << 16)
#define HV_SINT_AUTO_EOI (1ULL << 17)
#define HV_MESSAGE_NONE 0u
#define HV_MESSAGE_TIMER_EXPIRED 0x80000010u
#define HV_MESSAGE_FLAG_PENDING 1u

#define HV_MSR_GUEST_OS_ID 0x40000000u
#define HV_MSR_HYPERCALL 0x40000001u
#define HV_MSR_VP_INDEX 0x40000002u
#define HV_MSR_VP_RUNTIME 0x40000010u
#define HV_MSR_TIME_REF_COUNT 0x40000020u
#define HV_MSR_REFERENCE_TSC 0x40000021u
#define HV_MSR_TSC_FREQUENCY 0x40000022u
#define HV_MSR_APIC_FREQUENCY 0x40000023u
#define HV_MSR_EOI 0x40000070u
#define HV_MSR_ICR 0x40000071u
#define HV_MSR_TPR 0x40000072u
#define HV_MSR_APIC_ASSIST_PAGE 0x40000073u
#define HV_MSR_SCONTROL 0x40000080u
#define HV_MSR_SVERSION 0x40000081u
#define HV_MSR_SIEFP 0x40000082u
#define HV_MSR_SIMP 0x40000083u
#define HV_MSR_EOM 0x40000084u
#define HV_MSR_SINT0 0x40000090u
#define HV_MSR_SINT15 0x4000009Fu
#define HV_MSR_STIMER0_CONFIG 0x400000B0u
#define HV_MSR_STIMER0_COUNT 0x400000B1u
#define HV_MSR_STIMER3_COUNT 0x400000B7u

#define HV_STATUS_SUCCESS 0ULL
#define HV_STATUS_INVALID_HYPERCALL_CODE 2ULL
#define HV_STATUS_INVALID_HYPERCALL_INPUT 3ULL
#define HV_STATUS_INVALID_ALIGNMENT 4ULL
#define HV_STATUS_INVALID_PARAMETER 5ULL

#define HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE 0x0002u
#define HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST 0x0003u
#define HVCALL_NOTIFY_LONG_SPIN_WAIT 0x0008u
#define HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE_EX 0x0013u
#define HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST_EX 0x0014u

typedef struct {
    u32 tsc_sequence;
    u32 reserved1;
    u64 tsc_scale;
    i64 tsc_offset;
} HvReferenceTscPage;

#define hv_blk ((HvSharedBlock *)PRIV(HV_SHARED_OFF))
static inline bool hv_active(void) {
    return __atomic_load_n(&hv_blk->magic, __ATOMIC_ACQUIRE) == HV_SHARED_MAGIC &&
           __atomic_load_n(&hv_blk->enabled, __ATOMIC_RELAXED) != 0;
}

static bool udiv128(u64 hi, u64 lo, u64 d, u64 *q, u64 *r);

// The 24 MHz counter in nanoseconds, then at the guest's TSC rate, in the same steps as QEMU's cpu_get_tsc so TCG and the engine agree.
static inline u64 hv_vm_ns_now(void) {
    return (RSR(cntvct_el0) + c->tsc_counter_offset) * 125 / 3 + c->tsc_ns_offset;
}
static inline u64 tsc_scale_add(u64 ns, u64 num, u64 den) {
    if (num == 0)
        return 0;
    if (den == 0)
        den = 1;
    u64 q = ns / den, r = ns % den;
    return q * num + (r * num) / den;
}
static inline u64 tsc_now(void) {
    u64 ns = hv_vm_ns_now();
    return ns + tsc_scale_add(ns, c->tsc_num, c->tsc_den) + c->tsc_offset;
}
static inline u64 hv_tsc_freq_hz(void) {
    return 1000000000ULL + tsc_scale_add(1000000000ULL, c->tsc_num, c->tsc_den);
}

// ---- EL1 Hyper-V STIMER0..3 (direct mode + classic SynIC message mode; ZERO BQL, ZERO qemu_main wakeup) ----
// Note: hybrid_apic_vapic reflects legacy 32-bit KVM-VAPIC OptionROM (apic->vapic_paddr != 0),
// NOT Hyper-V hv_vapic (HV_FEAT_APIC_ACCESS, which runs coherently alongside EL1 FAST_STIMER
// via NO_EOI_REQUIRED=0 + HV_MSR_EOI/TPR/ICR fast paths). OptionROM VAPIC requires apic_sync_vapic().
static void hv_prepare_guest_page_write(u64 gpa);

static inline bool hv_fast_stimer_base_ready(void) {
    return c->hybrid && hv_active() &&
           (__atomic_load_n(&hv_blk->fast_stimer_ctl, __ATOMIC_ACQUIRE) & 1u) != 0 &&
           (hv_blk->feat_eax & HV_FEAT_SYNTIMERS) != 0 &&
           (__atomic_load_n(&c->apic_enabled, __ATOMIC_ACQUIRE) != 0 ||
            (__atomic_load_n(&c->hybrid_apic_active, __ATOMIC_ACQUIRE) != 0 &&
             __atomic_load_n(&c->hybrid_apic_vapic, __ATOMIC_ACQUIRE) == 0));
}

static inline bool hv_fast_stimer_direct_ready(void) {
    return hv_fast_stimer_base_ready() &&
           (hv_blk->feat_edx & HV_FEAT_STIMER_DIRECT_EDX) != 0;
}

static inline bool hv_fast_stimer_msg_ready(void) {
    return hv_fast_stimer_base_ready() &&
           (hv_blk->feat_eax & HV_FEAT_SYNIC) != 0;
}

static inline bool hv_fast_stimer_cfg_ready(u64 cfg) {
    return (cfg & HV_STIMER_CFG_DIRECT_MODE)
        ? hv_fast_stimer_direct_ready()
        : hv_fast_stimer_msg_ready();
}

static inline void hv_stimer_sync_reset(void) {
    if (!c->hybrid || !hv_active())
        return;
    u32 gen = __atomic_load_n(&hv_blk->fast_stimer_ctl, __ATOMIC_ACQUIRE) >> 1;
    if (__builtin_expect(gen != me->hv_stimer_reset_gen, 0)) {
        me->hv_stimer_reset_gen = gen;
        me->hv_hc_va_cached = 0;
        me->hv_hc_gpa_cached = 0;
        me->hlt_sleep_ticks = 0;
        me->vp_runtime_last = 0;
        me->hv_synic_simp = 0;
        me->hv_synic_simp_valid = false;
        me->hv_synic_sint_valid_mask = 0;
        for (int s = 0; s < 16; s++)
            me->hv_synic_sint[s] = HV_SINT_MASKED;
        for (int i = 0; i < 4; i++) {
            me->stimer[i].config = 0;
            me->stimer[i].count = 0;
            me->stimer[i].exp_ns = 0;
            me->stimer[i].deadline_cnt = 0;
            me->stimer[i].saved_exp_ns = 0;
            me->stimer[i].saved_cfg = 0;
            me->stimer[i].saved_cnt = 0;
            me->stimer[i].pending_exp_time = 0;
            me->stimer[i].fast_owned = false;
            me->stimer[i].checked_host_cfg = false;
            me->stimer[i].msg_pending = false;
        }
        HvStimerHandoff *h = &hv_blk->stimer_handoff[cpu_index()];
        __atomic_store_n(&h->handoff_mask, 0u, __ATOMIC_RELEASE);
        h->handoff_pending_mask = 0u;
        if (me->stimer_vtimer_armed)
            vtimer_arm_earliest();
    }
}

static void hv_synic_ensure_cached(u32 sint) {
    if (!me->hv_synic_simp_valid) {
        c->req_a[0] = HV_MSR_SIMP;
        hostcall(HC_RDMSR);
        me->hv_synic_simp = c->req_r[1] ? 0ULL : c->req_r[0];
        me->hv_synic_simp_valid = true;
    }
    if (sint < 16u && !(me->hv_synic_sint_valid_mask & (1u << sint))) {
        c->req_a[0] = HV_MSR_SINT0 + sint;
        hostcall(HC_RDMSR);
        me->hv_synic_sint[sint] = c->req_r[1] ? HV_SINT_MASKED : c->req_r[0];
        me->hv_synic_sint_valid_mask |= (1u << sint);
    }
}

static bool hv_stimer_try_post_sint(int idx, u64 now_ns, u64 exp_time) {
    HvFastStimer *st = &me->stimer[idx];
    u64 cfg = st->config;
    if (cfg & HV_STIMER_CFG_DIRECT_MODE)
        return false;
    u32 sint = (u32)((cfg >> 16) & 0xFu);
    hv_synic_ensure_cached(sint);
    if (!(me->hv_synic_simp & HV_SIMP_ENABLE))
        return false;
    u64 sint_val = me->hv_synic_sint[sint];
    if (sint_val & HV_SINT_MASKED)
        return false;
    u32 vec = (u32)(sint_val & HV_SINT_VECTOR_MASK);
    bool auto_eoi = (sint_val & HV_SINT_AUTO_EOI) != 0;
    u64 simp_page = me->hv_synic_simp & ~0xFFFULL;
    u64 slot_gpa = simp_page + (u64)sint * 256ULL;
    if (!is_ram(simp_page))
        return false;
    u32 fr = (u32)(simp_page >> 12);
    if (__builtin_expect((__atomic_load_n(&page_info[fr], __ATOMIC_ACQUIRE) & (PI_CODE | PI_PT)) != 0, 0)) {
        mon_lock();
        hv_prepare_guest_page_write(simp_page);
        mon_unlock();
    }
    bool other_pending = false;
    for (int j = 0; j < 4; j++) {
        if (j != idx && me->stimer[j].fast_owned && me->stimer[j].msg_pending &&
            !(me->stimer[j].config & HV_STIMER_CFG_DIRECT_MODE) &&
            ((me->stimer[j].config >> 16) & 0xFu) == sint) {
            other_pending = true;
            break;
        }
    }
    u8 *slot = (u8 *)RAM(slot_gpa);
    u64 *hdr64 = (u64 *)slot;
    const u64 pending_bit = (u64)HV_MESSAGE_FLAG_PENDING << 40;
    bool posted = false;
    for (;;) {
        u64 cur = __atomic_load_n(hdr64, __ATOMIC_SEQ_CST);
        if ((u32)cur != HV_MESSAGE_NONE) {
            if (cur & pending_bit)
                break;
            u64 want = cur | pending_bit;
            if (__atomic_compare_exchange_n(hdr64, &cur, want, false,
                                            __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
                break;
            continue;
        }
        // Write sender + timer payload (bytes 8..39), then publish header via 64-bit SEQ_CST CAS.
        *(u64 *)(slot + 8) = 0ULL;
        *(u32 *)(slot + 16) = (u32)idx;
        *(u32 *)(slot + 20) = 0u;
        *(u64 *)(slot + 24) = exp_time;
        *(u64 *)(slot + 32) = now_ns / 100ULL;
        u64 new_hdr = (u64)HV_MESSAGE_TIMER_EXPIRED |
                      (24ULL << 32) |
                      (other_pending ? pending_bit : 0ULL);
        if (__atomic_compare_exchange_n(hdr64, &cur, new_hdr, false,
                                        __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            posted = true;
            break;
        }
    }
    if (!posted)
        return false;
    if (vec >= 16u) {
        apic_set_irr_ex(vec, auto_eoi);
        hybrid_fast_irr_prio_raise(c, vec & 0xf0u);
    }
    return true;
}

static void hv_stimer_drain_pending(void) {
    if (!c->hybrid || !hv_active())
        return;
    hv_stimer_sync_reset();
    bool any_pending = false;
    for (int i = 0; i < 4; i++) {
        if (me->stimer[i].fast_owned && me->stimer[i].msg_pending) {
            any_pending = true;
            break;
        }
    }
    if (!any_pending)
        return;
    u64 now_ns = hv_vm_ns_now();
    for (int i = 0; i < 4; i++) {
        HvFastStimer *st = &me->stimer[i];
        if (!st->fast_owned || !st->msg_pending)
            continue;
        u64 exp_time = st->pending_exp_time ? st->pending_exp_time : st->count;
        if (hv_stimer_try_post_sint(i, now_ns, exp_time)) {
            st->msg_pending = false;
            st->pending_exp_time = 0;
        }
    }
}

static inline u64 hv_ns_to_deadline_cnt(u64 exp_ns, u64 now_ns, u64 now_cnt) {
    if (exp_ns <= now_ns)
        return now_cnt ? now_cnt : 1ULL;
    u64 delta_ns = exp_ns - now_ns;
    // Cap per-arm hardware timer delta to 1 hour (prevents overflow on UINT64_MAX park values);
    // hv_stimer_check() re-checks exp_ns against hv_vm_ns_now() and never fires early.
    if (delta_ns > 3600ULL * 1000000000ULL)
        delta_ns = 3600ULL * 1000000000ULL;
    // Ceiling conversion + 1 tick guarantees hv_vm_ns_now() >= exp_ns upon wakeup (no premature retry loop).
    u64 delta_ticks = (delta_ns * 3ULL + 124ULL) / 125ULL + 1ULL;
    u64 dl = now_cnt + delta_ticks;
    return dl ? dl : 1ULL;
}



static void hv_stimer_rearm_vtimer(void) {
    vtimer_arm_earliest();
}

static void hv_stimer_deliver_local(int idx, u64 now_ns, u64 now_cnt) {
    HvFastStimer *st = &me->stimer[idx];
    u64 cfg = st->config;
    u64 count_snapshot = st->count;
    if (!(cfg & HV_STIMER_CFG_ENABLE))
        return;
    if (cfg & HV_STIMER_CFG_PERIODIC) {
        u64 period_ticks = count_snapshot > 500ULL ? count_snapshot : 500ULL;
        __uint128_t p128 = (__uint128_t)period_ticks * 100ULL;
        u64 max_p = 0x7FFFFFFFFFFFFFFFULL / 4ULL;
        u64 period_ns = p128 > max_p ? max_p : (u64)p128;
        u64 next_ns = st->exp_ns + period_ns;
        if (next_ns <= now_ns) {
            u64 behind = now_ns - st->exp_ns;
            u64 skips = (behind / period_ns) + 1ULL;
            next_ns = st->exp_ns + skips * period_ns;
        }
        u64 cap = 0x7FFFFFFFFFFFFFFFULL - 1000ULL;
        if (next_ns > cap)
            next_ns = cap;
        st->exp_ns = next_ns;
        st->deadline_cnt = hv_ns_to_deadline_cnt(next_ns, now_ns, now_cnt);
    } else {
        st->config &= ~HV_STIMER_CFG_ENABLE;
        st->exp_ns = 0;
        st->deadline_cnt = 0;
    }
    if (cfg & HV_STIMER_CFG_DIRECT_MODE) {
        u32 vec = (u32)((cfg >> 4) & 0xFFu);
        if (vec >= 16u) {
            apic_set_irr(vec);
            hybrid_fast_irr_prio_raise(c, vec & 0xf0u);
        }
    } else {
        u64 exp_time = (cfg & HV_STIMER_CFG_PERIODIC) ? (now_ns / 100ULL) : count_snapshot;
        if (!hv_stimer_try_post_sint(idx, now_ns, exp_time)) {
            st->msg_pending = true;
            st->pending_exp_time = exp_time;
        } else {
            st->msg_pending = false;
            st->pending_exp_time = 0;
        }
    }
}

static void hv_stimer_arm_local(int idx) {
    HvFastStimer *st = &me->stimer[idx];
    u64 cfg = st->config;
    u64 count = st->count;
    if (!(cfg & HV_STIMER_CFG_ENABLE) || count == 0) {
        if (count == 0)
            st->config &= ~HV_STIMER_CFG_ENABLE;
        st->exp_ns = 0;
        st->deadline_cnt = 0;
        hv_stimer_rearm_vtimer();
        return;
    }
    u64 now_cnt = RSR(cntvct_el0);
    u64 now_ns = (now_cnt + c->tsc_counter_offset) * 125ULL / 3ULL + c->tsc_ns_offset;
    u64 cap = 0x7FFFFFFFFFFFFFFFULL - 1000ULL;
    if (cfg & HV_STIMER_CFG_PERIODIC) {
        u64 period_ticks = count > 500ULL ? count : 500ULL;
        __uint128_t p128 = (__uint128_t)period_ticks * 100ULL;
        u64 max_p = 0x7FFFFFFFFFFFFFFFULL / 4ULL;
        u64 period_ns = p128 > max_p ? max_p : (u64)p128;
        u64 exp_ns = now_ns + period_ns;
        if (exp_ns > cap)
            exp_ns = cap;
        st->exp_ns = exp_ns;
        st->deadline_cnt = hv_ns_to_deadline_cnt(exp_ns, now_ns, now_cnt);
    } else {
        __uint128_t t128 = (__uint128_t)count * 100ULL;
        u64 exp_ns = t128 > cap ? cap : (u64)t128;
        if (exp_ns <= now_ns) {
            hv_stimer_deliver_local(idx, now_ns, now_cnt);
        } else {
            st->exp_ns = exp_ns;
            st->deadline_cnt = hv_ns_to_deadline_cnt(exp_ns, now_ns, now_cnt);
        }
    }
    hv_stimer_rearm_vtimer();
}

static void hv_stimer_check(void) {
    if (!c->hybrid || !hv_active())
        return;
    hv_stimer_sync_reset();
    bool any_active = false;
    for (int i = 0; i < 4; i++) {
        if (me->stimer[i].fast_owned && me->stimer[i].exp_ns != 0) {
            any_active = true;
            break;
        }
    }
    if (!any_active) {
        if (__atomic_load_n(&c->hv_stimer_deadline_cnt, __ATOMIC_RELAXED) != 0)
            vtimer_arm_earliest();
        return;
    }
    u64 now_cnt = RSR(cntvct_el0);
    u64 now_ns = (now_cnt + c->tsc_counter_offset) * 125ULL / 3ULL + c->tsc_ns_offset;
    for (int i = 0; i < 4; i++) {
        HvFastStimer *st = &me->stimer[i];
        if (!st->fast_owned || st->exp_ns == 0)
            continue;
        if (now_ns >= st->exp_ns) {
            hv_stimer_deliver_local(i, now_ns, now_cnt);
        } else {
            st->deadline_cnt = hv_ns_to_deadline_cnt(st->exp_ns, now_ns, now_cnt);
        }
    }
    vtimer_arm_earliest();
}

static void hv_stimer_flush_one_to_host(int idx) {
    HvFastStimer *st = &me->stimer[idx];
    if (!st->fast_owned)
        return;
    if (st->msg_pending)
        hv_stimer_drain_pending();
    u64 cfg = st->config;
    u64 cnt = st->count;
    st->fast_owned = false;
    st->checked_host_cfg = false;
    st->exp_ns = 0;
    st->deadline_cnt = 0;
    st->msg_pending = false;
    st->pending_exp_time = 0;
    hv_stimer_rearm_vtimer();
    c->req_a[0] = HV_MSR_STIMER0_CONFIG + (u32)idx * 2u;
    c->req_a[1] = cfg & ~(HV_STIMER_CFG_ENABLE | HV_STIMER_CFG_AUTOENABLE);
    hostcall(HC_WRMSR);
    c->req_a[0] = HV_MSR_STIMER0_COUNT + (u32)idx * 2u;
    c->req_a[1] = cnt;
    hostcall(HC_WRMSR);
    c->req_a[0] = HV_MSR_STIMER0_CONFIG + (u32)idx * 2u;
    c->req_a[1] = cfg;
    hostcall(HC_WRMSR);
}

static void hv_stimer_snapshot_handoff(void) {
    if (!c->hybrid || !hv_active())
        return;
    hv_stimer_sync_reset();
    HvStimerHandoff *h = &hv_blk->stimer_handoff[cpu_index()];
    bool any = false;
    for (int i = 0; i < 4; i++) {
        if (me->stimer[i].fast_owned || me->stimer[i].msg_pending) {
            any = true;
            break;
        }
    }
    if (!any) {
        h->handoff_pending_mask = 0u;
        h->handoff_next_exp_mask = 0u;
        __atomic_store_n(&h->handoff_mask, 0u, __ATOMIC_RELEASE);
        return;
    }
    hv_stimer_check();
    hv_stimer_drain_pending();
    u32 mask = 0u, pmask = 0u, nmask = 0u;
    for (int i = 0; i < 4; i++) {
        HvFastStimer *st = &me->stimer[i];
        if (st->fast_owned) {
            h->handoff_cfg[i] = st->config;
            h->handoff_cnt[i] = st->count;
            mask |= 1u << i;
            if ((st->config & HV_STIMER_CFG_PERIODIC) && st->exp_ns != 0) {
                h->handoff_next_exp_ns[i] = st->exp_ns;
                nmask |= 1u << i;
            }
        }
        if (st->msg_pending) {
            pmask |= 1u << i;
            h->handoff_pending_exp[i] = st->pending_exp_time;
        }
    }
    h->handoff_pending_mask = pmask;
    h->handoff_next_exp_mask = nmask;
    __atomic_store_n(&h->handoff_mask, mask, __ATOMIC_RELEASE);
}

static void hv_stimer_clear_handoff(void) {
    if (!c->hybrid || !hv_active())
        return;
    HvStimerHandoff *h = &hv_blk->stimer_handoff[cpu_index()];
    h->handoff_pending_mask = 0u;
    h->handoff_next_exp_mask = 0u;
    __atomic_store_n(&h->handoff_mask, 0u, __ATOMIC_RELEASE);
}

static void hv_stimer_commit_staged_after_boundary(void) {
    for (int i = 0; i < 4; i++) {
        HvFastStimer *st = &me->stimer[i];
        st->msg_pending = false;
        st->pending_exp_time = 0;
        if (!st->fast_owned)
            continue;
        st->saved_exp_ns = st->exp_ns;
        st->saved_cfg = st->config;
        st->saved_cnt = st->count;
        st->fast_owned = false;
        st->checked_host_cfg = false;
        st->exp_ns = 0;
        st->deadline_cnt = 0;
    }
    me->hv_synic_simp_valid = false;
    me->hv_synic_sint_valid_mask = 0;
    hv_stimer_rearm_vtimer();
}

static void hv_stimer_stage_handoff(void) {
    if (!c->hybrid || !hv_active()) {
        me->hv_synic_simp_valid = false;
        me->hv_synic_sint_valid_mask = 0;
        return;
    }
    hv_stimer_snapshot_handoff();
    hv_stimer_commit_staged_after_boundary();
}

static void hv_stimer_adopt_from_host(void) {
    if (!c->hybrid || !hv_active())
        return;
    hv_stimer_sync_reset();
    HvStimerHandoff *h = &hv_blk->stimer_handoff[cpu_index()];
    if (__atomic_load_n(&h->synic_valid, __ATOMIC_ACQUIRE)) {
        me->hv_synic_simp = h->synic_simp;
        for (int s = 0; s < 16; s++)
            me->hv_synic_sint[s] = h->synic_sint[s];
        me->hv_synic_simp_valid = true;
        me->hv_synic_sint_valid_mask = 0xFFFFu;
        __atomic_store_n(&h->synic_valid, 0u, __ATOMIC_RELEASE);
    }
    u32 mask = __atomic_load_n(&h->adopt_mask, __ATOMIC_ACQUIRE) & 0xFu;
    if (!mask)
        return;
    u32 pmask = h->adopt_pending_mask & mask;
    u32 nmask = h->adopt_next_exp_mask & mask;
    h->adopt_pending_mask = 0u;
    h->adopt_next_exp_mask = 0u;
    __atomic_store_n(&h->adopt_mask, 0u, __ATOMIC_RELEASE);
    u32 adopted = 0u;
    for (int i = 0; i < 4; i++) {
        if (!(mask & (1u << i)))
            continue;
        u64 cfg = h->adopt_cfg[i] & HV_STIMER_CFG_VALID_MASK;
        u64 cnt = h->adopt_cnt[i];
        if (!hv_fast_stimer_cfg_ready(cfg)) {
            me->stimer[i].saved_exp_ns = 0;
            me->stimer[i].saved_cfg = 0;
            me->stimer[i].saved_cnt = 0;
            if (pmask & (1u << i)) {
                // Preserve rejected pending one-shot/message expiration so snapshot_handoff returns it to QEMU.
                me->stimer[i].msg_pending = true;
                me->stimer[i].pending_exp_time = h->adopt_pending_exp[i];
            }
            c->req_a[0] = HV_MSR_STIMER0_CONFIG + (u32)i * 2u;
            c->req_a[1] = cfg & ~(HV_STIMER_CFG_ENABLE | HV_STIMER_CFG_AUTOENABLE);
            hostcall(HC_WRMSR);
            c->req_a[0] = HV_MSR_STIMER0_COUNT + (u32)i * 2u;
            c->req_a[1] = cnt;
            hostcall(HC_WRMSR);
            c->req_a[0] = HV_MSR_STIMER0_CONFIG + (u32)i * 2u;
            c->req_a[1] = cfg;
            hostcall(HC_WRMSR);
            continue;
        }
        HvFastStimer *st = &me->stimer[i];
        st->config = cfg;
        st->count = cnt;
        st->fast_owned = true;
        st->checked_host_cfg = true;
        if (pmask & (1u << i)) {
            st->msg_pending = true;
            st->pending_exp_time = h->adopt_pending_exp[i];
        } else {
            st->msg_pending = false;
            st->pending_exp_time = 0;
        }
        adopted |= 1u << i;
    }
    if (!adopted)
        return;
    u64 now_cnt = RSR(cntvct_el0);
    u64 now_ns = (now_cnt + c->tsc_counter_offset) * 125ULL / 3ULL + c->tsc_ns_offset;
    for (int i = 0; i < 4; i++) {
        if (!(adopted & (1u << i)))
            continue;
        HvFastStimer *st = &me->stimer[i];
        u64 cfg = st->config;
        u64 cnt = st->count;
        st->saved_exp_ns = 0;
        st->saved_cfg = 0;
        st->saved_cnt = 0;
        if ((cfg & HV_STIMER_CFG_ENABLE) && cnt != 0) {
            u64 host_exp = (nmask & (1u << i)) ? h->adopt_next_exp_ns[i] : 0ULL;
            if ((cfg & HV_STIMER_CFG_PERIODIC) && host_exp != 0) {
                u64 period_ticks = cnt > 500ULL ? cnt : 500ULL;
                __uint128_t p128 = (__uint128_t)period_ticks * 100ULL;
                u64 max_p = 0x7FFFFFFFFFFFFFFFULL / 4ULL;
                u64 period_ns = p128 > max_p ? max_p : (u64)p128;
                if (host_exp <= now_ns) {
                    st->exp_ns = host_exp;
                    hv_stimer_deliver_local(i, now_ns, now_cnt);
                } else if (host_exp - now_ns <= period_ns) {
                    st->exp_ns = host_exp;
                    st->deadline_cnt = hv_ns_to_deadline_cnt(host_exp, now_ns, now_cnt);
                } else {
                    hv_stimer_arm_local(i);
                }
            } else {
                hv_stimer_arm_local(i);
            }
        } else {
            st->exp_ns = 0;
            st->deadline_cnt = 0;
        }
    }
    if (pmask & adopted)
        hv_stimer_drain_pending();
    hv_stimer_rearm_vtimer();
}

static void hv_prepare_guest_page_write(u64 gpa) {
    LOCK_REQUIRED();
    u64 saved_a[5] = { c->req_a[0], c->req_a[1], c->req_a[2], c->req_a[3], c->req_a[4] };
    u64 saved_r0 = c->req_r[0];
    u32 fr = (u32)(gpa >> 12);
    u8 pi = __atomic_load_n(&page_info[fr], __ATOMIC_ACQUIRE);
    if (pi & PI_CODE) {
        c->req_a[0] = gpa;
        c->req_a[1] = KILL_STORE;
        c->req_a[2] = 4096u;
        c->req_a[3] = ~0u;
        __atomic_fetch_and(&page_info[fr], (u8)~PI_CODE, __ATOMIC_RELEASE);
        hostcall(HC_SMC);
        reset_all_return_stacks();
        pi = __atomic_load_n(&page_info[fr], __ATOMIC_ACQUIRE);
    }
    if (pi & PI_PT) {
        if (!mirror_head[fr]) {
            __atomic_fetch_and(&page_info[fr], (u8)~PI_PT, __ATOMIC_RELEASE);
        } else {
            for (u32 i = 0; i < 512; i++)
                pt_slot_changed(gpa + (u64)i * 8);
        }
    }
    c->req_a[0] = saved_a[0];
    c->req_a[1] = saved_a[1];
    c->req_a[2] = saved_a[2];
    c->req_a[3] = saved_a[3];
    c->req_a[4] = saved_a[4];
    c->req_r[0] = saved_r0;
}

static bool hv_setup_hypercall_page_locked(u64 val) {
    LOCK_REQUIRED();
    u64 os_id = __atomic_load_n(&hv_blk->guest_os_id, __ATOMIC_ACQUIRE);
    if (!(val & 1ULL) || !os_id) {
        __atomic_store_n(&hv_blk->hypercall_msr, val & ~1ULL, __ATOMIC_RELEASE);
        return true;
    }
    u64 gpa = val & ~0xFFFULL;
    if (!is_ram(gpa))
        return false;
    hv_prepare_guest_page_write(gpa);
    u8 *pg = (u8 *)RAM(gpa);
    memset(pg, 0, 4096);
    // Standard Intel x86-64 Hyper-V hypercall stub: vmcall; ret
    pg[0] = 0x0F;
    pg[1] = 0x01;
    pg[2] = 0xC1;
    pg[3] = 0xC3;
    __asm__ volatile("dsb ishst" : : : "memory");
    __atomic_store_n(&hv_blk->hypercall_msr, gpa | 1ULL, __ATOMIC_RELEASE);
    return true;
}

static bool hv_setup_hypercall_page(u64 val) {
    mon_lock();
    bool ok = hv_setup_hypercall_page_locked(val);
    mon_unlock();
    return ok;
}

static bool hv_setup_ref_tsc_page_locked(u64 val) {
    LOCK_REQUIRED();
    if (!(val & 1ULL)) {
        u64 old = __atomic_load_n(&hv_blk->ref_tsc_msr, __ATOMIC_ACQUIRE);
        if (old & 1ULL) {
            u64 old_gpa = old & ~0xFFFULL;
            u64 hc_msr = __atomic_load_n(&hv_blk->hypercall_msr, __ATOMIC_ACQUIRE);
            u64 hc_gpa = (hc_msr & 1ULL) ? (hc_msr & ~0xFFFULL) : ~0ULL;
            u32 seq = __atomic_load_n(&hv_blk->tsc_seq, __ATOMIC_RELAXED);
            if (old_gpa != hc_gpa && is_ram(old_gpa) &&
                !(__atomic_load_n(&page_info[old_gpa >> 12], __ATOMIC_ACQUIRE) & (PI_CODE | PI_PT)) &&
                seq != 0) {
                HvReferenceTscPage *opg = (HvReferenceTscPage *)RAM(old_gpa);
                if (__atomic_load_n(&opg->tsc_sequence, __ATOMIC_ACQUIRE) == seq)
                    __atomic_store_n(&opg->tsc_sequence, 0u, __ATOMIC_RELEASE);
            }
        }
        __atomic_store_n(&hv_blk->ref_tsc_msr, val, __ATOMIC_RELEASE);
        return true;
    }
    u64 gpa = val & ~0xFFFULL;
    if (!is_ram(gpa))
        return false;
    u64 tsc_freq = hv_tsc_freq_hz();
    u64 scale = 0, rem = 0;
    if (!udiv128(10000000ULL, 0, tsc_freq, &scale, &rem))
        return false;
    if (rem * 2 >= tsc_freq)
        scale++;
    i64 off = 0;
    if (c->tsc_offset != 0 || c->tsc_num != 0) {
        u64 now_ns = hv_vm_ns_now();
        u64 cur_ref = now_ns / 100ULL;
        u64 cur_tsc = now_ns + tsc_scale_add(now_ns, c->tsc_num, c->tsc_den) + c->tsc_offset;
        u64 scaled = (u64)(((__uint128_t)cur_tsc * scale) >> 64);
        off = (i64)(cur_ref - scaled);
    }
    hv_prepare_guest_page_write(gpa);
    u8 *raw = (u8 *)RAM(gpa);
    HvReferenceTscPage *pg = (HvReferenceTscPage *)raw;
    __atomic_store_n(&pg->tsc_sequence, 0u, __ATOMIC_RELEASE);
    __asm__ volatile("dsb ishst" : : : "memory");
    memset(raw + 4, 0, 4096 - 4);
    pg->tsc_scale = scale;
    pg->tsc_offset = off;
    u32 seq = hv_blk->tsc_seq + 1;
    if (seq == 0 || seq == 0xFFFFFFFFu)
        seq = 1;
    hv_blk->tsc_seq = seq;
    __asm__ volatile("dsb ishst" : : : "memory");
    __atomic_store_n(&pg->tsc_sequence, seq, __ATOMIC_RELEASE);
    __atomic_store_n(&hv_blk->ref_tsc_msr, val, __ATOMIC_RELEASE);
    return true;
}

static bool hv_setup_ref_tsc_page(u64 val) {
    mon_lock();
    bool ok = hv_setup_ref_tsc_page_locked(val);
    mon_unlock();
    return ok;
}

static bool hv_setup_apic_assist_page(u64 val) {
    if (val & 1ULL) {
        u64 gpa = val & ~0xFFFULL;
        if (!is_ram(gpa))
            return false;
        mon_lock();
        hv_prepare_guest_page_write(gpa);
        *(u32 *)RAM(gpa) = 0; // NO_EOI_REQUIRED = 0; EOI takes the EL1 HV_MSR_EOI fast path
        __asm__ volatile("dsb ishst" : : : "memory");
        mon_unlock();
    }
    __atomic_store_n(&hv_blk->cpu[cpu_index()].apic_assist_msr, val, __ATOMIC_RELEASE);
    return true;
}

static void hv_drain_host_sync_slow(void) {
    u64 seq = __atomic_load_n(&hv_blk->part_sync_seq, __ATOMIC_ACQUIRE);
    u64 done = __atomic_load_n(&hv_blk->part_sync_done_gen, __ATOMIC_ACQUIRE);
    if (seq != done) {
        mon_lock();
        for (;;) {
            u64 s1 = __atomic_load_n(&hv_blk->part_sync_seq, __ATOMIC_ACQUIRE);
            u64 cur_done = __atomic_load_n(&hv_blk->part_sync_done_gen, __ATOMIC_RELAXED);
            if (s1 == cur_done)
                break;
            if (s1 & 1ULL) {
                __asm__ volatile("yield");
                continue;
            }
            u64 g_os = hv_blk->part_sync_gen_os_id;
            u64 g_os_zero = hv_blk->part_sync_gen_os_id_zero;
            u64 g_hc = hv_blk->part_sync_gen_hypercall;
            u64 g_hc_nz = hv_blk->part_sync_gen_hc_nonzero_os;
            u64 g_tsc = hv_blk->part_sync_gen_ref_tsc;
            u64 v_os = hv_blk->pending_guest_os_id;
            u64 v_hc = hv_blk->pending_hypercall_msr;
            u64 v_tsc = hv_blk->pending_ref_tsc_msr;
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&hv_blk->part_sync_seq, __ATOMIC_ACQUIRE) != s1)
                continue;
            bool os_zero_pending = g_os_zero > cur_done && g_os_zero <= s1;
            bool hc_nz_after_zero = g_hc_nz > g_os_zero && g_hc_nz <= s1;
            if (g_os > cur_done && g_os <= s1) {
                __atomic_store_n(&hv_blk->guest_os_id, v_os, __ATOMIC_RELEASE);
                if (!v_os || (os_zero_pending && !hc_nz_after_zero)) {
                    __atomic_store_n(&hv_blk->hypercall_msr,
                                     __atomic_load_n(&hv_blk->hypercall_msr, __ATOMIC_RELAXED) & ~1ULL,
                                     __ATOMIC_RELEASE);
                }
            } else if (os_zero_pending && !hc_nz_after_zero) {
                __atomic_store_n(&hv_blk->hypercall_msr,
                                 __atomic_load_n(&hv_blk->hypercall_msr, __ATOMIC_RELAXED) & ~1ULL,
                                 __ATOMIC_RELEASE);
            }
            if (g_hc > cur_done && g_hc <= s1) {
                me->hv_hc_va_cached = 0;
                me->hv_hc_gpa_cached = 0;
                u64 eff_hc = (os_zero_pending && !hc_nz_after_zero) ? (v_hc & ~1ULL) : v_hc;
                (void)hv_setup_hypercall_page_locked(eff_hc);
            }
            if (g_tsc > cur_done && g_tsc <= s1) {
                if (hv_blk->feat_eax & HV_FEAT_REFERENCE_TSC)
                    (void)hv_setup_ref_tsc_page_locked(v_tsc);
            }
            __atomic_store_n(&hv_blk->part_sync_done_gen, s1, __ATOMIC_RELEASE);
        }
        mon_unlock();
    }
    HvCpuShared *hvc = &hv_blk->cpu[cpu_index()];
    if (__atomic_load_n(&hvc->pending_apic_assist, __ATOMIC_ACQUIRE) != 0) {
        u64 v_aa = hvc->pending_apic_assist_val;
        if (hv_blk->feat_eax & HV_FEAT_APIC_ACCESS)
            (void)hv_setup_apic_assist_page(v_aa);
        __atomic_store_n(&hvc->pending_apic_assist, 0u, __ATOMIC_RELEASE);
    }
}

static void hv_drain_host_sync(void) {
    if (!hv_active())
        return;
    u64 seq = __atomic_load_n(&hv_blk->part_sync_seq, __ATOMIC_ACQUIRE);
    u64 done = __atomic_load_n(&hv_blk->part_sync_done_gen, __ATOMIC_ACQUIRE);
    HvCpuShared *hvc = &hv_blk->cpu[cpu_index()];
    if (__builtin_expect(seq == done && !__atomic_load_n(&hvc->pending_apic_assist, __ATOMIC_ACQUIRE), 1))
        return;
    hv_drain_host_sync_slow();
}

static bool hv_rdmsr(u32 m, u64 *v) {
    hv_drain_host_sync();
    u32 feat = hv_blk->feat_eax;
    HvCpuShared *hvc = &hv_blk->cpu[cpu_index()];
    switch (m) {
        case HV_MSR_GUEST_OS_ID:
            *v = __atomic_load_n(&hv_blk->guest_os_id, __ATOMIC_ACQUIRE);
            return true;
        case HV_MSR_HYPERCALL:
            *v = __atomic_load_n(&hv_blk->hypercall_msr, __ATOMIC_ACQUIRE);
            return true;
        case HV_MSR_VP_INDEX:
            if (!(feat & HV_FEAT_VP_INDEX))
                return false;
            hvc->stat_msr_vp_index++;
            *v = cpu_index();
            return true;
        case HV_MSR_VP_RUNTIME: {
            if (!(feat & HV_FEAT_VP_RUNTIME))
                return false;
            u64 now_ns = hv_vm_ns_now();
            u64 sleep_ns = (me->hlt_sleep_ticks * 125ULL) / 3ULL;
            u64 active_100ns = now_ns > sleep_ns ? ((now_ns - sleep_ns) / 100ULL) : 0ULL;
            if (active_100ns < me->vp_runtime_last)
                active_100ns = me->vp_runtime_last;
            else
                me->vp_runtime_last = active_100ns;
            *v = active_100ns;
            return true;
        }
        case HV_MSR_TIME_REF_COUNT:
            if (!(feat & HV_FEAT_TIME_REF_COUNT))
                return false;
            hvc->stat_msr_time_ref++;
            *v = hv_vm_ns_now() / 100ULL;
            return true;
        case HV_MSR_REFERENCE_TSC:
            if (!(feat & HV_FEAT_REFERENCE_TSC))
                return false;
            *v = __atomic_load_n(&hv_blk->ref_tsc_msr, __ATOMIC_ACQUIRE);
            return true;
        case HV_MSR_TSC_FREQUENCY:
            if (!(feat & HV_FEAT_ACCESS_FREQ_MSRS))
                return false;
            *v = hv_tsc_freq_hz();
            return true;
        case HV_MSR_APIC_FREQUENCY:
            if (!(feat & HV_FEAT_ACCESS_FREQ_MSRS))
                return false;
            *v = 1000000000ULL;
            return true;
        case HV_MSR_EOI:
            return false; // Write-only per TLFS
        case HV_MSR_ICR:
            if (!(feat & HV_FEAT_APIC_ACCESS))
                return false;
            hvc->stat_msr_icr_r++;
            *v = ((u64)c->apic_icr_hi << 32) | c->apic_icr_lo;
            return true;
        case HV_MSR_TPR:
            if (!(feat & HV_FEAT_APIC_ACCESS))
                return false;
            hvc->stat_msr_tpr_r++;
            *v = c->apic_tpr;
            return true;
        case HV_MSR_APIC_ASSIST_PAGE:
            if (!(feat & HV_FEAT_APIC_ACCESS))
                return false;
            *v = __atomic_load_n(&hvc->apic_assist_msr, __ATOMIC_ACQUIRE);
            return true;
        default:
            if (c->hybrid) {
                if (((m >= HV_MSR_SCONTROL && m <= HV_MSR_EOM) ||
                     (m >= HV_MSR_SINT0 && m <= HV_MSR_SINT15)) &&
                    (feat & HV_FEAT_SYNIC)) {
                    c->req_a[0] = m;
                    hostcall(HC_RDMSR);
                    *v = c->req_r[0];
                    return !c->req_r[1];
                }
                if (m >= HV_MSR_STIMER0_CONFIG && m <= HV_MSR_STIMER3_COUNT &&
                    (feat & HV_FEAT_SYNTIMERS)) {
                    hv_stimer_sync_reset();
                    int idx = (int)((m - HV_MSR_STIMER0_CONFIG) / 2u);
                    bool is_count = ((m - HV_MSR_STIMER0_CONFIG) & 1u) != 0;
                    if (me->stimer[idx].fast_owned) {
                        hv_stimer_check();
                        *v = is_count ? me->stimer[idx].count : me->stimer[idx].config;
                        return true;
                    }
                    c->req_a[0] = m;
                    hostcall(HC_RDMSR);
                    *v = c->req_r[0];
                    return !c->req_r[1];
                }
            }
            return false;
    }
}

static bool hv_wrmsr(u32 m, u64 v) {
    hv_drain_host_sync();
    u32 feat = hv_blk->feat_eax;
    HvCpuShared *hvc = &hv_blk->cpu[cpu_index()];
    switch (m) {
        case HV_MSR_GUEST_OS_ID:
            hvc->stat_msr_guest_os_id_w++;
            mon_lock();
            __atomic_store_n(&hv_blk->guest_os_id, v, __ATOMIC_RELEASE);
            if (!v)
                __atomic_store_n(&hv_blk->hypercall_msr,
                                 __atomic_load_n(&hv_blk->hypercall_msr, __ATOMIC_RELAXED) & ~1ULL,
                                 __ATOMIC_RELEASE);
            mon_unlock();
            return true;
        case HV_MSR_HYPERCALL:
            hvc->stat_msr_hypercall_w++;
            return hv_setup_hypercall_page(v);
        case HV_MSR_REFERENCE_TSC:
            if (!(feat & HV_FEAT_REFERENCE_TSC))
                return false;
            hvc->stat_msr_ref_tsc_w++;
            return hv_setup_ref_tsc_page(v);
        case HV_MSR_EOI: {
            if (!(feat & HV_FEAT_APIC_ACCESS))
                return false;
            hvc->stat_msr_eoi++;
            if (c->hybrid && !c->apic_enabled) {
                bool fast = false;
                hybrid_apic_eoi_fast(&fast);
                if (fast)
                    hvc->stat_msr_eoi_fast++;
            } else {
                vapic_write(0xB0, (u32)v);
                hvc->stat_msr_eoi_fast++;
            }
            return true;
        }
        case HV_MSR_ICR: {
            if (!(feat & HV_FEAT_APIC_ACCESS))
                return false;
            hvc->stat_msr_icr_w++;
            u32 lo = (u32)v;
            u32 hi = (u32)(v >> 32);
            c->apic_icr_hi = hi;
            c->apic_icr_lo = lo & ~0x1000u; // delivery status always idle
            if (c->hybrid && !c->apic_enabled) {
                if (!hybrid_try_fast_icr(hi, lo)) {
                    c->req_a[0] = ((u64)hi << 32) | lo;
                    hostcall(HC_APIC_ICR);
                }
            } else {
                vapic_write(0x310, hi);
                vapic_write(0x300, lo);
            }
            return true;
        }
        case HV_MSR_TPR:
            if (!(feat & HV_FEAT_APIC_ACCESS))
                return false;
            hvc->stat_msr_tpr_w++;
            if (c->hybrid && !c->apic_enabled) {
                hybrid_apic_tpr_write((u32)v & 0xffu);
            } else {
                c->apic_tpr = (u32)v & 0xffu;
            }
            return true;
        case HV_MSR_APIC_ASSIST_PAGE:
            if (!(feat & HV_FEAT_APIC_ACCESS))
                return false;
            hvc->stat_msr_apic_assist_w++;
            return hv_setup_apic_assist_page(v);
        default:
            if (c->hybrid) {
                if ((m == HV_MSR_SCONTROL || m == HV_MSR_SIEFP ||
                     m == HV_MSR_SIMP || m == HV_MSR_EOM ||
                     (m >= HV_MSR_SINT0 && m <= HV_MSR_SINT15)) &&
                    (feat & HV_FEAT_SYNIC)) {
                    if (m == HV_MSR_EOM)
                        hv_stimer_drain_pending();
                    c->req_a[0] = m;
                    c->req_a[1] = v;
                    hostcall(HC_WRMSR);
                    if (!c->req_r[1]) {
                        if (m == HV_MSR_SIMP) {
                            me->hv_synic_simp = v;
                            me->hv_synic_simp_valid = true;
                            if (v & HV_SIMP_ENABLE)
                                hv_stimer_drain_pending();
                        } else if (m >= HV_MSR_SINT0 && m <= HV_MSR_SINT15) {
                            u32 s = m - HV_MSR_SINT0;
                            me->hv_synic_sint[s] = v;
                            me->hv_synic_sint_valid_mask |= (1u << s);
                            if (!(v & HV_SINT_MASKED))
                                hv_stimer_drain_pending();
                        } else if (m == HV_MSR_SCONTROL && (v & 1ULL)) {
                            hv_stimer_drain_pending();
                        }
                    }
                    return !c->req_r[1];
                }
                if (m >= HV_MSR_STIMER0_CONFIG && m <= HV_MSR_STIMER3_COUNT &&
                    (feat & HV_FEAT_SYNTIMERS)) {
                    hv_stimer_sync_reset();
                    int idx = (int)((m - HV_MSR_STIMER0_CONFIG) / 2u);
                    bool is_count = ((m - HV_MSR_STIMER0_CONFIG) & 1u) != 0;
                    HvFastStimer *st = &me->stimer[idx];
                    if (!is_count) {
                        if ((v & HV_STIMER_CFG_DIRECT_MODE) &&
                            !(hv_blk->feat_edx & HV_FEAT_STIMER_DIRECT_EDX)) {
                            return false;
                        }
                        u64 v_masked = v & HV_STIMER_CFG_VALID_MASK;
                        st->checked_host_cfg = (v_masked == 0 || c->apic_enabled != 0);
                        if (st->fast_owned) {
                            if (v_masked == 0) {
                                st->config = 0;
                                st->exp_ns = 0;
                                st->deadline_cnt = 0;
                                st->msg_pending = false;
                                st->pending_exp_time = 0;
                                hv_stimer_rearm_vtimer();
                                return true;
                            }
                            if (hv_fast_stimer_cfg_ready(v_masked)) {
                                st->msg_pending = false;
                                st->pending_exp_time = 0;
                                st->config = v_masked;
                                if (!(st->config & HV_STIMER_CFG_DIRECT_MODE))
                                    hv_synic_ensure_cached((u32)((st->config >> 16) & 0xFu));
                                if (st->config & HV_STIMER_CFG_ENABLE) {
                                    hv_stimer_arm_local(idx);
                                } else {
                                    st->exp_ns = 0;
                                    st->deadline_cnt = 0;
                                    hv_stimer_rearm_vtimer();
                                }
                                return true;
                            }
                            // Switching to a mode not ready in EL1: hand back to QEMU cleanly.
                            u64 saved_cnt = st->count;
                            st->fast_owned = false;
                            st->exp_ns = 0;
                            st->deadline_cnt = 0;
                            st->msg_pending = false;
                            st->pending_exp_time = 0;
                            hv_stimer_rearm_vtimer();
                            c->req_a[0] = HV_MSR_STIMER0_COUNT + (u32)idx * 2u;
                            c->req_a[1] = saved_cnt;
                            hostcall(HC_WRMSR);
                        } else if (v_masked != 0 && hv_fast_stimer_cfg_ready(v_masked)) {
                            st->checked_host_cfg = true;
                            // One-time handoff from QEMU: read any pre-written COUNT and disarm QEMU QEMUTimer.
                            c->req_a[0] = HV_MSR_STIMER0_COUNT + (u32)idx * 2u;
                            hostcall(HC_RDMSR);
                            st->count = c->req_r[1] ? 0ULL : c->req_r[0];
                            c->req_a[0] = m;
                            c->req_a[1] = 0;
                            hostcall(HC_WRMSR);
                            st->fast_owned = true;
                            st->msg_pending = false;
                            st->pending_exp_time = 0;
                            st->config = v_masked;
                            if (!(st->config & HV_STIMER_CFG_DIRECT_MODE))
                                hv_synic_ensure_cached((u32)((st->config >> 16) & 0xFu));
                            if (st->config & HV_STIMER_CFG_ENABLE) {
                                hv_stimer_arm_local(idx);
                            } else {
                                st->exp_ns = 0;
                                st->deadline_cnt = 0;
                                hv_stimer_rearm_vtimer();
                            }
                            return true;
                        }
                    } else {
                        if (!st->fast_owned && !st->checked_host_cfg && hv_fast_stimer_base_ready()) {
                            u32 cfg_msr = HV_MSR_STIMER0_CONFIG + (u32)idx * 2u;
                            c->req_a[0] = cfg_msr;
                            hostcall(HC_RDMSR);
                            st->checked_host_cfg = true;
                            if (!c->req_r[1]) {
                                u64 hcfg = c->req_r[0] & HV_STIMER_CFG_VALID_MASK;
                                // A legacy QEMU-owned message timer can have an unqueryable
                                // pending expiration. A managed APIC imports those via the handoff.
                                if (hcfg != 0 && (c->apic_enabled || (hcfg & HV_STIMER_CFG_DIRECT_MODE)) &&
                                    hv_fast_stimer_cfg_ready(hcfg)) {
                                    c->req_a[0] = cfg_msr;
                                    c->req_a[1] = 0;
                                    hostcall(HC_WRMSR);
                                    st->config = hcfg;
                                    st->fast_owned = true;
                                    if (!(hcfg & HV_STIMER_CFG_DIRECT_MODE))
                                        hv_synic_ensure_cached((u32)((hcfg >> 16) & 0xFu));
                                }
                            }
                        }
                        if (st->fast_owned) {
                            if (!hv_fast_stimer_cfg_ready(st->config)) {
                                hv_stimer_flush_one_to_host(idx);
                            } else {
                                st->count = v;
                                if (v == 0) {
                                    st->config &= ~HV_STIMER_CFG_ENABLE;
                                    st->exp_ns = 0;
                                    st->deadline_cnt = 0;
                                    st->msg_pending = false;
                                    st->pending_exp_time = 0;
                                    hv_stimer_rearm_vtimer();
                                } else {
                                    if (st->config & HV_STIMER_CFG_AUTOENABLE)
                                        st->config |= HV_STIMER_CFG_ENABLE;
                                    if (st->config & HV_STIMER_CFG_ENABLE) {
                                        st->msg_pending = false;
                                        st->pending_exp_time = 0;
                                        hv_stimer_arm_local(idx);
                                    }
                                }
                                return true;
                            }
                        }
                    }
                    c->req_a[0] = m;
                    c->req_a[1] = v;
                    hostcall(HC_WRMSR);
                    return !c->req_r[1];
                }
            }
            return false; // Read-only or unadvertised Hyper-V MSR -> #GP(0)
    }
}

static bool try_hv_vmcall(u64 rip) {
    if (!hv_active() || c->cpl != 0)
        return false;
    hv_drain_host_sync();
    u64 hc_msr = __atomic_load_n(&hv_blk->hypercall_msr, __ATOMIC_ACQUIRE);
    if (!(hc_msr & 1ULL))
        return false;
    u64 hc_gpa = hc_msr & ~0xFFFULL;
    bool is_vmcall = false;
    if (me->hv_hc_va_cached == rip && me->hv_hc_gpa_cached == hc_gpa && (rip & 0xFFFULL) <= 0xFFCu) {
        u32 insn = *(const u32 *)RAM(hc_gpa + (rip & 0xFFFULL));
        if ((insn & 0x00FFFFFFu) == 0x00C1010Fu)
            is_vmcall = true;
    }
    if (!is_vmcall) {
        Walk w = x86_walk(c->cr3, rip, 16, false);
        if (!w.ok || !is_ram(w.gpa))
            return false;
        u8 b[3];
        if ((w.gpa & 0xFFFULL) <= 0xFFDu) {
            const u8 *p = (const u8 *)RAM(w.gpa);
            b[0] = p[0];
            b[1] = p[1];
            b[2] = p[2];
        } else if (!guest_read(rip, b, 3, 0)) {
            return false;
        }
        if (b[0] != 0x0F || b[1] != 0x01 || b[2] != 0xC1)
            return false;
        if ((w.gpa & ~0xFFFULL) == hc_gpa && (w.gpa & 0xFFFULL) <= 0xFFCu) {
            me->hv_hc_va_cached = rip;
            me->hv_hc_gpa_cached = hc_gpa;
        }
    }

    bool leg32 = is_legacy32();
    // Hyper-V TLFS 3.3: 64-bit uses RCX (ctrl), RDX (input GPA), RAX (result);
    // 32-bit uses EDX:EAX (ctrl), EBX:ECX (input GPA), EDX:EAX (result).
    u64 in_ctrl = leg32 ? (((u64)(u32)c->x[2] << 32) | (u32)c->x[0]) : c->x[1];
    u64 in_param = leg32 ? (((u64)(u32)c->x[3] << 32) | (u32)c->x[1]) : c->x[2];
    u32 code = (u32)(in_ctrl & 0xFFFFu);
    bool fast = ((in_ctrl >> 16) & 1u) != 0;
    u32 var_head = (u32)((in_ctrl >> 17) & 0x3FFu);
    u32 rep_count = (u32)((in_ctrl >> 32) & 0xFFFu);
    u32 rep_start = (u32)((in_ctrl >> 48) & 0xFFFu);
    HvCpuShared *hvc = &hv_blk->cpu[cpu_index()];
    u64 result = HV_STATUS_INVALID_HYPERCALL_CODE;

    if (in_ctrl & 0xF000F000F8000000ULL) {
        result = HV_STATUS_INVALID_HYPERCALL_INPUT;
    } else {
        switch (code) {
            case HVCALL_NOTIFY_LONG_SPIN_WAIT:
                if (rep_count != 0 || rep_start != 0 || var_head != 0) {
                    result = HV_STATUS_INVALID_HYPERCALL_INPUT;
                    break;
                }
                if (!fast) {
                    if (in_param & 7ULL) {
                        result = HV_STATUS_INVALID_ALIGNMENT;
                        break;
                    }
                    if (!is_ram(in_param)) {
                        result = HV_STATUS_INVALID_PARAMETER;
                        break;
                    }
                }
                hvc->stat_hc_spinwait++;
                __asm__ volatile("yield");
                if (smp) {
                    c->req_a[0] = 0;
                    c->req_a[1] = 0;
                    c->req_a[2] = 0;
                    hostcall(HC_YIELD);
                }
                result = HV_STATUS_SUCCESS;
                break;
            case HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE:
            case HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE_EX:
                if (rep_count != 0 || rep_start != 0 ||
                    (code == HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE && var_head != 0)) {
                    result = HV_STATUS_INVALID_HYPERCALL_INPUT;
                    break;
                }
                if (!fast) {
                    if (in_param & 7ULL) {
                        result = HV_STATUS_INVALID_ALIGNMENT;
                        break;
                    }
                    if (!is_ram(in_param)) {
                        result = HV_STATUS_INVALID_PARAMETER;
                        break;
                    }
                }
                // Shadow page tables stay synchronously coherent via PI_PT write-protection + tlbi vae1is/aside1is;
                // drain any pending DMA/TCG page-table notes and ensure inner-shareable TLBI visibility.
                if (c->hybrid)
                    notes_drain();
                pt_retain_release();
                __asm__ volatile("dsb ish" : : : "memory");
                if (code == HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE)
                    hvc->stat_hc_flush_space++;
                else
                    hvc->stat_hc_flush_space_ex++;
                result = HV_STATUS_SUCCESS;
                break;
            case HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST:
            case HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST_EX:
                if (rep_count == 0 || rep_start >= rep_count ||
                    (code == HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST && var_head != 0)) {
                    result = HV_STATUS_INVALID_HYPERCALL_INPUT;
                    break;
                }
                if (!fast) {
                    if (in_param & 7ULL) {
                        result = HV_STATUS_INVALID_ALIGNMENT;
                        break;
                    }
                    if (!is_ram(in_param)) {
                        result = HV_STATUS_INVALID_PARAMETER;
                        break;
                    }
                }
                if (c->hybrid)
                    notes_drain();
                pt_retain_release();
                __asm__ volatile("dsb ish" : : : "memory");
                if (code == HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST)
                    hvc->stat_hc_flush_list++;
                else
                    hvc->stat_hc_flush_list_ex++;
                hvc->stat_hc_flush_gva_reps += (u64)(rep_count - rep_start);
                // TLFS 3.6.2: RepsCompleted (bits 43:32) equals total rep_count on full completion.
                result = ((u64)rep_count << 32) | HV_STATUS_SUCCESS;
                break;
            default:
                hvc->stat_hc_unknown++;
                hvc->last_unknown_code = in_ctrl;
                result = HV_STATUS_INVALID_HYPERCALL_CODE;
                break;
        }
    }
    if (leg32) {
        c->x[0] = (u32)result;
        c->x[2] = (u32)(result >> 32);
    } else {
        c->x[0] = result;
    }
    c->elr = translate_here(rip + 3, 0, 0, false);
    return true;
}

// Intel RAPL / thermal / platform / perf sensor MSRs verified to hit `default: val = 0;`
// in QEMU target/i386/tcg/system/misc_helper.c helper_rdmsr (excluding MCE 0x400+, x2APIC 0x800+,
// PERF_STATUS 0x198, SMI_COUNT 0x34, MTRRs, and MISC_ENABLE 0x1a0).
static bool msr_is_zero_read(u32 m) {
    switch (m) {
        case 0x17u: case 0x31u: case 0x39u:
        case 0xc1u: case 0xc2u: case 0xc3u: case 0xc4u:
        case 0x150u:
        case 0x186u: case 0x187u:
        case 0x194u: case 0x196u: case 0x19au: case 0x19cu:
        case 0x1a2u: case 0x1a4u: case 0x1adu: case 0x1aeu:
        case 0x1b1u: case 0x1b2u: case 0x1fcu:
        case 0x30au: case 0x30bu: case 0x38du: case 0x38fu:
        case 0x601u: case 0x602u: case 0x606u:
        case 0x610u: case 0x611u: case 0x614u: case 0x615u: case 0x619u:
        case 0x638u: case 0x639u: case 0x641u:
        case 0x648u: case 0x649u: case 0x64au: case 0x64bu: case 0x64eu: case 0x650u:
        case 0x770u:
        case 0x199u: // IA32_PERF_CTL
        case 0x1D9u: // IA32_DEBUGCTL
        case 0x3F8u: // PKG_C3_RESIDENCY
        case 0x3F9u: // PKG_C6_RESIDENCY
        case 0x3FAu: // PKG_C7_RESIDENCY
        case 0x3FCu: // CORE_C3_RESIDENCY
        case 0x3FDu: // CORE_C6_RESIDENCY
        case 0x3FEu: // CORE_C7_RESIDENCY
        case 0x60Du: // PKG_C2_RESIDENCY
        case 0x61Du: // MSR_DRAM_POWER_INFO
        case 0x621u: // MSR_PKG_CST_CONFIG_CONTROL
        case 0x630u: // PKG_C8_RESIDENCY
        case 0x631u: // PKG_C9_RESIDENCY
        case 0x632u: // PKG_C10_RESIDENCY
        case 0x690u: // MSR_CORE_PERF_LIMIT_REASONS
        case 0x6B0u: // MSR_RING_PERF_LIMIT_REASONS
            return true;
        default:
            return false;
    }
}

// Sensor/perf MSRs verified to hit `default: break;` (no-op) in QEMU helper_wrmsr.
static bool msr_is_noop_write(u32 m) {
    return m == 0x150u || m == 0x38du || m == 0x38fu;
}

// Older machine integrations own IA32_TSC_AUX and handle writes on
// fallback. For callers without that MSR callback, EngineX86State is
// authoritative, just as it is for a standalone vCPU.
static bool tsc_aux_host_owned(void) {
    if (!c->hybrid)
        return false;
    if (!me->tsc_aux_valid) {
        c->req_a[0] = MSR_TSC_AUX;
        hostcall(HC_RDMSR);
        me->tsc_aux = (u32)c->req_r[0];
        me->tsc_aux_host = !c->req_r[1];
        me->tsc_aux_valid = true;
    }
    return me->tsc_aux_host;
}

static u32 tsc_aux_read(void) {
    return tsc_aux_host_owned() ? me->tsc_aux : (u32)c->tsc_aux;
}

// The MSRs that live here in hybrid mode. Everything else is QEMU's.
static bool msr_is_monitors(u32 m) {
    return m == MSR_EFER || m == MSR_STAR || m == MSR_LSTAR || m == MSR_CSTAR || m == MSR_SFMASK || m == MSR_FS || m == MSR_GS || m == MSR_KGS || m == MSR_SYSENTER_CS || m == MSR_SYSENTER_ESP || m == MSR_SYSENTER_EIP;
}

static bool msr_is_hv_range(u32 m) {
    return hv_active() && m >= 0x40000000u && m <= 0x400001FFu;
}

static bool msr_is_host_freq(u32 m) {
    return m == 0xceu || m == 0xe7u || m == 0xe8u || m == 0x198u;
}

static bool msr_is_monitors_read(u32 m) {
    return msr_is_monitors(m) || m == MSR_TSC || m == MSR_TSC_AUX ||
           (m == MSR_APIC_BASE && c->hybrid_apic_base_msr != 0) ||
           (m == MSR_CORE_THREAD_COUNT && c->msr_core_thread_count != 0) ||
           ((m == 0x10au || m == 0x48u || m == 0x49u) && c->msr_arch_capabilities != 0) ||
           msr_is_hv_range(m) ||
           msr_is_host_freq(m) ||
           msr_is_zero_read(m);
}

static bool msr_is_monitors_write(u32 m) {
    return msr_is_monitors(m) || msr_is_hv_range(m) || (m == MSR_TSC_AUX && !tsc_aux_host_owned()) ||
           ((m == 0x48u || m == 0x49u) && c->msr_arch_capabilities != 0) ||
           m == 0xe7u || m == 0xe8u ||
           msr_is_noop_write(m);
}

static bool rdmsr(u32 m, u64 *v) {
    if (msr_is_hv_range(m))
        return hv_rdmsr(m, v);
    switch (m) {
        case MSR_TSC_AUX:
            *v = tsc_aux_read();
            return true;
        case MSR_EFER:
            *v = c->efer;
            return true;
        case MSR_STAR:
            *v = c->star;
            return true;
        case MSR_LSTAR:
            *v = c->lstar;
            return true;
        case MSR_CSTAR:
            *v = c->cstar;
            return true;
        case MSR_SFMASK:
            *v = c->sfmask;
            return true;
        case MSR_FS:
            *v = c->x[R_FS];
            return true;
        case MSR_GS:
            *v = c->x[R_GS];
            return true;
        case MSR_KGS:
            *v = c->kernel_gs_base;
            return true;
        case MSR_SYSENTER_CS:
            *v = c->sysenter_cs;
            return true;
        case MSR_SYSENTER_ESP:
            *v = c->sysenter_esp;
            return true;
        case MSR_SYSENTER_EIP:
            *v = c->sysenter_eip;
            return true;
        case MSR_TSC:
            *v = tsc_now();
            return true;
        case MSR_APIC_BASE:
            *v = (c->hybrid && c->hybrid_apic_base_msr) ? c->hybrid_apic_base_msr
                                                        : (c->apic_base | (c->apic_enabled ? 1ULL << 11 : 0) | 1ULL << 8);
            return true;
        case MSR_CORE_THREAD_COUNT:
            if (c->hybrid && c->msr_core_thread_count) {
                *v = c->msr_core_thread_count;
                return true;
            }
            break;
        case MSR_TSC_DEADLINE:
            *v = c->apic_tsc_deadline;
            return true;
        case 0x10au: // MSR_IA32_ARCH_CAPABILITIES
            if (c->msr_arch_capabilities != 0) {
                *v = c->msr_arch_capabilities;
                return true;
            }
            break;
        case 0x48u: // MSR_IA32_SPEC_CTRL
            if (c->msr_arch_capabilities != 0) {
                *v = c->msr_spec_ctrl;
                return true;
            }
            break;
        case 0x49u: // MSR_IA32_PRED_CMD: write-only
            if (c->msr_arch_capabilities != 0)
                return false;
            break;
    }
    if (c->hybrid && msr_is_zero_read(m)) {
        *v = 0;
        return true;
    }
    c->req_a[0] = m;
    hostcall(HC_RDMSR);
    *v = c->req_r[0];
    return !c->req_r[1];
}

static bool wrmsr(u32 m, u64 v) {
    if (msr_is_hv_range(m))
        return hv_wrmsr(m, v);
    if (c->hybrid && msr_is_noop_write(m))
        return true;
    switch (m) {
        case MSR_TSC_AUX:
            if (v >> 32)
                return false;
            c->tsc_aux = v;
            return true;
        case MSR_EFER: {
            u64 changed = c->efer ^ v;
            // LMA (bit 10) is hardware-maintained read-only; LME (bit 8) changes while CR0.PG=1 are rejected before wrmsr.
            c->efer = (v & ~(1ULL << 10)) | (c->efer & (1ULL << 10));
            if (changed & (1ULL << 11)) {
                mon_lock();
                shadow_drop_all();
                mon_unlock();
            }
            return true;
        }
        case MSR_STAR:
            c->star = v;
            return true;
        case MSR_LSTAR:
            c->lstar = v;
            return true;
        case MSR_CSTAR:
            c->cstar = v;
            return true;
        case MSR_SFMASK:
            c->sfmask = v;
            return true;
        case MSR_FS:
            c->x[R_FS] = v;
            return true;
        case MSR_GS:
            c->x[R_GS] = v;
            return true;
        case MSR_KGS:
            c->kernel_gs_base = v;
            return true;
        case MSR_SYSENTER_CS:
            c->sysenter_cs = v;
            return true;
        case MSR_SYSENTER_ESP:
            c->sysenter_esp = v;
            return true;
        case MSR_SYSENTER_EIP:
            c->sysenter_eip = v;
            return true;
        case MSR_APIC_BASE:
            c->apic_base = v & 0xFFFFF000ULL;
            c->apic_enabled = (v >> 11) & 1;
            return true;
        case 0x48u: // MSR_IA32_SPEC_CTRL (IBRS | STIBP | SSBD | BHI_DIS_S)
            if (c->msr_arch_capabilities != 0) {
                if (v & ~0x407ULL)
                    return false;
                c->msr_spec_ctrl = v;
                return true;
            }
            break;
        case 0x49u: // MSR_IA32_PRED_CMD (IBPB): write-only fast NOP in EL1
            if (c->msr_arch_capabilities != 0) {
                if (v & ~1ULL)
                    return false;
                return true;
            }
            break;
        case MSR_TSC_DEADLINE: {
            c->apic_tsc_deadline = v;
            if (((c->apic_lvt_timer >> 17) & 3) == 2) {
                u64 now = tsc_now();
                c->apic_deadline_cnt = !v ? 0 : apic_cnt() + (v > now ? (v - now) * 3 / 125 : 0) + 1;
                apic_timer_arm();
            }
            return true;
        }
    }
    c->req_a[0] = m;
    c->req_a[1] = v;
    hostcall(HC_WRMSR);
    return !c->req_r[1];
}

// FPCR: RMode from MXCSR.RC, FZ, FIZ from DAZ, and always AH and NEP.
static void mxcsr_apply(u32 v) {
    static const u8 rc_map[4] = {0, 2, 1, 3};
    u64 fpcr = 2 | 4;
    if (v & 0x40)
        fpcr |= 1;
    if (v & 0x8000)
        fpcr |= 1ULL << 24;
    fpcr |= (u64)rc_map[(v >> 13) & 3] << 22;
    WSR(S3_3_C4_C4_0, fpcr);
    u64 fpsr = 0;
    if (v & 1)
        fpsr |= 1;
    if (v & 4)
        fpsr |= 2;
    if (v & 8)
        fpsr |= 4;
    if (v & 16)
        fpsr |= 8;
    if (v & 32)
        fpsr |= 16;
    if (v & 2)
        fpsr |= 128;
    WSR(S3_3_C4_C4_1, fpsr);
    c->mxcsr = v & 0xFFC0;
    x87_fast_sync();
}

static u32 mxcsr_read(void) {
    u64 s = RSR(S3_3_C4_C4_1);
    u32 v = c->mxcsr;
    if (s & 1)
        v |= 1;
    if (s & 2)
        v |= 4;
    if (s & 4)
        v |= 8;
    if (s & 8)
        v |= 16;
    if (s & 16)
        v |= 32;
    if (s & 128)
        v |= 2;
    return v;
}

// Keep CPACR_EL1.FPEN=3 permanently enabled: CR0.TS / CR0.EM trapping is enforced at zero hotpath overhead
// by dual-view translation (FP_TRAP view bit), allowing pure-integer NEON (v24..v31) to run trap-free under TS=1.
static void fp_trap_sync(void) {
    WSR(cpacr_el1, 3ULL << 20);
    __asm__ volatile("isb");
    x87_fast_sync();
}

// Reads the flags as data for a helper; PF and AF stay in their lazy form.
static inline u64 cur_nzcv(void) { return c->spsr & (0xFULL << 28); }
#define NZCV_N (1ULL << 31)
#define NZCV_Z (1ULL << 30)
#define NZCV_C (1ULL << 29)
#define NZCV_V (1ULL << 28)

// Result flags from a value at a width: N, Z, PF. CF and OF supplied, AF as given.
static void helper_flags(u64 r, u32 size, bool cf, bool of) {
    u64 nz = 0;
    u32 bits = size * 8;
    u64 mask = bits == 64 ? ~0ULL : (1ULL << bits) - 1;
    r &= mask;
    if (r >> (bits - 1))
        nz |= NZCV_N;
    if (!r)
        nz |= NZCV_Z;
    if (!cf)
        nz |= NZCV_C;
    if (of)
        nz |= NZCV_V;
    c->x[R_S2] = nz;
    c->x[R_S3] = r;
    c->x[R_S4] = r; // AF is undefined for these operations; report 0
}

static void helper_keep_flags(void) {
    c->x[R_S2] = cur_nzcv();
    c->x[R_S3] = c->x[R_PF];
    c->x[R_S4] = c->x[R_AF];
}

// pcmpistri, for any imm8. Arguments as an element of a, of b, are bytes or words, signed or not; the strings end at their first zero.
static void h_pcmpistri(void) {
    u64 a[2] = {c->x[R_S0], c->x[R_S1]}, b[2] = {c->x[R_S2], c->x[R_S3]};
    u32 raw = (u32)c->x[R_S4];
    u32 imm = raw & 0xffu;
    bool is_explicit = (raw & 0x100u) != 0;
    bool is_mask = (raw & 0x200u) != 0;
    bool len64 = (raw & 0x400u) != 0;
    u32 words = imm & 1u, n = words ? 8u : 16u, agg = (imm >> 2) & 3u, la = n, lb = n, res = 0;
    u32 bits = words ? 16u : 8u, sign = imm & 2u;
    int ea[16], eb[16];
    for (u32 i = n; i-- > 0;) {
        u32 x = (u32)(a[i * bits / 64] >> (i * bits % 64)) & ((1u << bits) - 1), y = (u32)(b[i * bits / 64] >> (i * bits % 64)) & ((1u << bits) - 1);
        if (!is_explicit) {
            if (!x)
                la = i;
            if (!y)
                lb = i;
        }
        ea[i] = sign ? (int)(x << (32 - bits)) >> (32 - bits) : (int)x;
        eb[i] = sign ? (int)(y << (32 - bits)) >> (32 - bits) : (int)y;
    }
    if (is_explicit) {
        i64 sa = len64 ? (i64)c->x[0] : (i64)(int32_t)c->x[0];
        i64 sb = len64 ? (i64)c->x[2] : (i64)(int32_t)c->x[2];
        u64 ua = sa < 0 ? (u64)(-(u64)sa) : (u64)sa;
        u64 ub = sb < 0 ? (u64)(-(u64)sb) : (u64)sb;
        la = ua > n ? n : (u32)ua;
        lb = ub > n ? n : (u32)ub;
    }
    for (u32 j = 0; j < n; j++) {
        bool hit = false;
        if (agg == 0) {
            for (u32 i = 0; i < la && j < lb; i++)
                hit = hit || ea[i] == eb[j];
        } else if (agg == 1) {
            for (u32 i = 0; i + 1 < la && j < lb; i += 2)
                hit = hit || (ea[i] <= eb[j] && eb[j] <= ea[i + 1]);
        } else if (agg == 2) {
            hit = j >= la || j >= lb ? j >= la && j >= lb : ea[j] == eb[j];
        } else {
            hit = true;
            for (u32 i = 0, k = j; i < n - j && i < la && hit; i++, k++)
                hit = k < lb && ea[i] == eb[k];
        }
        if (hit)
            res |= 1u << j;
    }
    u32 all = (1u << n) - 1, valid = (1u << lb) - 1;
    u32 polarity = (imm >> 4) & 3;
    if (polarity == 1)
        res ^= all;
    else if (polarity == 3)
        res ^= valid;
    if (is_mask) {
        if (imm & 0x40u) {
            u64 lo = 0, hi = 0;
            u64 full = words ? 0xffffULL : 0xffULL;
            for (u32 j = 0; j < n; j++) {
                if (res & (1u << j)) {
                    u32 bitpos = j * bits;
                    if (bitpos < 64u)
                        lo |= full << bitpos;
                    else
                        hi |= full << (bitpos - 64u);
                }
            }
            c->x[R_S0] = lo;
            c->x[R_S1] = hi;
        } else {
            c->x[R_S0] = (u64)res;
            c->x[R_S1] = 0;
        }
    } else {
        c->x[R_S0] = res ? ((imm & 0x40) ? 31 - (u32)__builtin_clz(res) : (u32)__builtin_ctz(res)) : n;
    }
    c->x[R_S2] = (lb < n ? NZCV_Z : 0) | (la < n ? NZCV_N : 0) | (res ? 0 : NZCV_C) | ((res & 1) ? NZCV_V : 0); // C holds CF inverted
    c->x[R_S3] = 1; // PF and AF clear
    c->x[R_S4] = 1;
}

static void count_shift_helper(u64 descriptor, u64 count) {
    if (!c->profile_shift_helpers)
        return;
    u32 size = (u32)(descriptor >> 8) & 0xff, width;
    switch (size) {
        case 1: width = 0; break;
        case 2: width = 1; break;
        case 4: width = 2; break;
        case 8: width = 3; break;
        default: c->stat_shift_helpers_unclassified++; return;
    }
    u64 allowed = 7 | (0xffULL << 8) | SHIFT_HELPER_PROFILE_MARK | SHIFT_HELPER_PROFILE_MEM | SHIFT_HELPER_PROFILE_CL;
    if (!(descriptor & SHIFT_HELPER_PROFILE_MARK) || (descriptor & ~allowed)) {
        c->stat_shift_helpers_unclassified++;
        return;
    }
    u32 memory = (descriptor & SHIFT_HELPER_PROFILE_MEM) != 0;
    u32 by_cl = (descriptor & SHIFT_HELPER_PROFILE_CL) != 0;
    u32 zero = (count & (size == 8 ? 63 : 31)) == 0;
    u32 bucket = (((((u32)descriptor & 7) * 4 + width) * 2 + memory) * 2 + by_cl) * 2 + zero;
    c->stat_shift_helpers[bucket]++;
}

static void h_shift(void) {
    u64 v = c->x[R_S0], cnt = c->x[R_S1], desc_ = c->x[R_S2];
    u32 kind = desc_ & 7, size = (u32)(desc_ >> 8) & 0xff;
    count_shift_helper(desc_, cnt);
    u32 bits = size * 8;
    u64 mask = bits == 64 ? ~0ULL : (1ULL << bits) - 1;
    cnt &= size == 8 ? 63 : 31;
    v &= mask;
    if (!cnt) {
        helper_keep_flags();
        c->x[R_S0] = v;
        return;
    }
    u64 nz = cur_nzcv();
    bool cf = !(nz & NZCV_C), of = nz & NZCV_V;
    u64 r = v;
    bool msb, setall = true;
    switch (kind) {
        case 4: // shl
            r = cnt >= 64 ? 0 : (v << cnt) & mask;
            cf = cnt <= bits ? (v >> (bits - cnt)) & 1 : 0;
            of = ((r >> (bits - 1)) & 1) ^ cf;
            break;
        case 5: // shr
            r = cnt >= bits ? 0 : v >> cnt;
            cf = cnt <= bits ? (v >> (cnt - 1)) & 1 : 0;
            of = (v >> (bits - 1)) & 1;
            break;
        case 7: { // sar
            i64 s = (i64)(v << (64 - bits)) >> (64 - bits);
            r = (u64)(cnt >= 64 ? s >> 63 : s >> cnt) & mask;
            cf = cnt >= bits ? (u64)s >> 63 : (u64)(s >> (cnt - 1)) & 1;
            of = 0;
            break;
        }
        default: {
            setall = false;
            if (kind < 2) { // rol, ror
                u32 k = cnt % bits;
                r = k ? ((kind == 0 ? (v << k) | (v >> (bits - k)) : (v >> k) | (v << (bits - k))) & mask) : v;
                msb = (r >> (bits - 1)) & 1;
                cf = kind == 0 ? r & 1 : msb;
                of = kind == 0 ? msb ^ cf : msb ^ ((r >> (bits - 2)) & 1);
            } else { // rcl, rcr, modulo width + 1
                u32 k = cnt % (bits + 1);
                for (u32 i = 0; i < k; i++) {
                    if (kind == 2) {
                        bool out = (r >> (bits - 1)) & 1;
                        r = ((r << 1) | cf) & mask;
                        cf = out;
                    } else {
                        bool out = r & 1;
                        r = (r >> 1) | ((u64)cf << (bits - 1));
                        cf = out;
                    }
                }
                msb = (r >> (bits - 1)) & 1;
                of = kind == 2 ? msb ^ cf : msb ^ ((r >> (bits - 2)) & 1);
            }
        }
    }
    c->x[R_S0] = r;
    if (setall)
        helper_flags(r, size, cf, of);
    else {
        c->x[R_S2] = (nz & (NZCV_N | NZCV_Z)) | (cf ? 0 : NZCV_C) | (of ? NZCV_V : 0);
        c->x[R_S3] = c->x[R_PF];
        c->x[R_S4] = c->x[R_AF];
    }
}

static void h_shd(void) {
    u64 d = c->x[R_S0], s = c->x[R_S1], cnt = c->x[R_S2];
    u32 size = (u32)c->x[R_S3] & 0xff;
    bool right = c->x[R_S3] >> 8;
    u32 bits = size * 8;
    u64 mask = bits == 64 ? ~0ULL : (1ULL << bits) - 1;
    cnt &= size == 8 ? 63 : 31;
    d &= mask;
    s &= mask;
    if (!cnt) {
        helper_keep_flags();
        c->x[R_S0] = d;
        return;
    }
    u64 r = 0;
    bool cf = false;
    if (size == 2 && cnt > 16) {
        // Undefined in the manual. As hardware does: the rotation goes through a 48-bit composite.
        u64 w = right ? (d | s << 16 | d << 32) : (d << 32 | s << 16 | d);
        r = right ? (w >> cnt) & 0xffff : (w >> (32 - cnt)) & 0xffff;
        cf = right ? (w >> (cnt - 1)) & 1 : (w >> (48 - cnt)) & 1;
    } else if (right) {
        r = ((d >> cnt) | (s << (bits - cnt))) & mask;
        cf = (d >> (cnt - 1)) & 1;
    } else {
        r = ((d << cnt) | (s >> (bits - cnt))) & mask;
        cf = (d >> (bits - cnt)) & 1;
    }
    c->x[R_S0] = r;
    helper_flags(r, size, cf, ((r ^ d) >> (bits - 1)) & 1);
}

// 128 by 64 unsigned division by shift-subtract. False on quotient overflow or zero divisor.
static bool udiv128(u64 hi, u64 lo, u64 d, u64 *q, u64 *r) {
    if (!d || hi >= d)
        return false;
    if (!hi) {
        *q = lo / d;
        *r = lo % d;
        return true;
    }
    u32 s = (u32)__builtin_clzll(d);
    u64 v = d << s;
    u64 vn1 = v >> 32, vn0 = (u32)v;
    u64 un64 = s ? ((hi << s) | (lo >> (64 - s))) : hi;
    u64 un10 = lo << s;
    u64 un1 = un10 >> 32, un0 = (u32)un10;

    u64 q1 = un64 / vn1, rhat = un64 - q1 * vn1;
    while (q1 >= (1ULL << 32) || q1 * vn0 > ((rhat << 32) | un1)) {
        q1--;
        rhat += vn1;
        if (rhat >= (1ULL << 32))
            break;
    }
    u64 un21 = (un64 << 32) + un1 - q1 * v;

    u64 q0 = un21 / vn1;
    rhat = un21 - q0 * vn1;
    while (q0 >= (1ULL << 32) || q0 * vn0 > ((rhat << 32) | un0)) {
        q0--;
        rhat += vn1;
        if (rhat >= (1ULL << 32))
            break;
    }
    *q = (q1 << 32) | q0;
    *r = ((un21 << 32) + un0 - q0 * v) >> s;
    return true;
}

static void h_div(void) {
    u64 lo = c->x[R_S0], hi = c->x[R_S1], d = c->x[R_S2];
    u32 size = (u32)c->x[R_S3] & 0xff;
    bool sign = c->x[R_S3] >> 8;
    u64 here = rip_here(c->elr - 4);
    u64 q = 0, r = 0;
    bool ok;
    if (size == 8) {
        if (!sign)
            ok = udiv128(hi, lo, d, &q, &r);
        else {
            bool nn = hi >> 63, nd = d >> 63;
            u64 alo = lo, ahi = hi;
            if (nn) {
                alo = -lo;
                ahi = ~hi + !lo;
            }
            u64 ad = nd ? -d : d;
            ok = udiv128(ahi, alo, ad, &q, &r);
            if (ok) {
                if (nn != nd) {
                    if (q > (1ULL << 63))
                        ok = false;
                    q = -q;
                } else if (q >> 63)
                    ok = false;
                if (nn)
                    r = -r;
            }
        }
    } else {
        // 8 and 16 bits: x16 holds ax or ax with x17 holding dx.
        u64 n = size == 2 ? ((hi & 0xffff) << 16 | (lo & 0xffff)) : (lo & 0xffff);
        u32 bits = size * 8;
        u64 mask = (1ULL << bits) - 1;
        d &= mask;
        if (!d)
            ok = false;
        else if (!sign) {
            q = n / d;
            r = n % d;
            ok = q <= mask;
        } else {
            i64 sn = size == 2 ? (i64)(int32_t)n : (i64)(int16_t)n;
            i64 sd = (i64)(d << (64 - bits)) >> (64 - bits);
            i64 sq = sn / sd, sr = sn % sd;
            i64 lim = 1LL << (bits - 1);
            ok = sq >= -lim && sq < lim;
            q = (u64)sq & mask;
            r = (u64)sr & mask;
        }
    }
    if (!ok) {
        deliver(0, 0, false, here, false);
        return;
    }
    c->x[R_S0] = q;
    c->x[R_S1] = r;
}

#include "x87.c"

static void do_cli_sti(bool sti) {
    u32 iopl = (u32)(c->rflags_sys >> 12) & 3;
    if (c->cpl > iopl) {
        x86_gp0();
        return;
    }
    if (sti) {
        if (!(c->rflags_sys & RF_IF)) {
            c->rflags_sys |= RF_IF;
            c->irq_shadow_rip = next_rip_lit();
        }
    } else
        c->rflags_sys &= ~RF_IF;
}

// ---- Experimental page REP service ----
// The final walks latch ordinary-RAM GPAs for one bounded prefix, like cached
// translations. They do not freeze page-table RAM: TCG/DMA may change it, and
// ordinary data writes may race. No hostcall, guest callback, IRQ or shootdown/
// HC_BOUNDARY acknowledgement occurs between that latch and the progress commit.
// Guest RAM backing is fixed while vCPUs run; direct/remappable/device mappings
// are excluded. mon_lock serializes PI_CODE/PT transitions and monitored writes.
// Rewalk the next prefix after exit_check has drained notes and handled stops.
// Physical aliases cannot become guest #PFs halfway through the committed copy.
_Static_assert(SVC_REP_PAGE == 71, "vectors.s embeds this internal SVC number");

static u64 rep_page_load(const void *p, u32 size) {
    u64 value;
    switch (size) {
        case 1: __asm__ volatile("ldarb %w0, [%1]" : "=r"(value) : "r"(p) : "memory"); break;
        case 2: __asm__ volatile("ldarh %w0, [%1]" : "=r"(value) : "r"(p) : "memory"); break;
        case 4: __asm__ volatile("ldar %w0, [%1]" : "=r"(value) : "r"(p) : "memory"); break;
        default: __asm__ volatile("ldar %0, [%1]" : "=r"(value) : "r"(p) : "memory"); break;
    }
    return value;
}

static void rep_page_store(void *p, u64 value, u32 size) {
    switch (size) {
        case 1: __asm__ volatile("stlrb %w0, [%1]" : : "r"(value), "r"(p) : "memory"); break;
        case 2: __asm__ volatile("stlrh %w0, [%1]" : : "r"(value), "r"(p) : "memory"); break;
        case 4: __asm__ volatile("stlr %w0, [%1]" : : "r"(value), "r"(p) : "memory"); break;
        default: __asm__ volatile("stlr %0, [%1]" : : "r"(value), "r"(p) : "memory"); break;
    }
}

static void rep_page_copy(u8 *dst, const u8 *src, u32 bytes, u32 size, bool movs, u64 pattern) {
    // Aligned integer units only: no pair-store abort/atomicity or EL1 TSO assumption.
    while (bytes >= 32 && !(((u64)dst | (movs ? (u64)src : 0)) & 7)) {
        for (u32 i = 0; i < 32; i += 8) {
            u64 value = movs ? rep_page_load(src + i, 8) : pattern;
            rep_page_store(dst + i, value, 8);
        }
        dst += 32;
        if (movs) src += 32;
        bytes -= 32;
    }
    while (bytes) {
        u64 value = movs ? rep_page_load(src, size) : pattern;
        rep_page_store(dst, value, size);
        dst += size;
        if (movs) src += size;
        bytes -= size;
    }
}

static bool rep_page_tracked(const Walk *w) {
    LOCK_REQUIRED();
    if (w->walk_mode != 0)
        return false;
    for (int level = 3; level >= w->leaf_level; level--) {
        u64 address = (u64)w->chain[level];
        if (address < RAM_ALIAS_VA)
            return false;
        u64 gpa = address - RAM_ALIAS_VA;
        if (!is_ram(gpa) || !(page_info[gpa >> 12] & PI_PT))
            return false;
        // Other walkers may set A/D without mon_lock; those changes preserve the mapping and permissions.
        if ((*w->chain[level] & ~(X_A | X_D)) != (w->read[level] & ~(X_A | X_D)))
            return false;
    }
    return true;
}

static void rep_page_fault(u64 va, u32 error, u64 rip) {
    // Every caller has released mon_lock, and no copied prefix remains uncommitted.
    if (error == ~0u)
        raise_gp(0, rip);
    else
        raise_pf(va, error, rip);
}

static void rep_page_service(bool movs) {
    bool site_movs;
    u64 head = c->elr - 4, elements = c->x[R_S1];
    if (!rep_page_site(head, &site_movs) || site_movs != movs ||
        (elements != 4 && elements != 8 && elements != 16 && elements != 32))
        stop(STOP_MONITOR_FAULT, 0, SVC_REP_PAGE, head, elements);
    u64 here = rip_here(head);
    c->elr = c->x[R_LR]; // Every zero-progress/completion/decline path runs the existing scalar fallthrough.
    u32 size = 32 / (u32)elements;
    u64 count = c->x[1], src = c->x[6], dst = c->x[7];
    if (!count || !c->model_kernel || (c->cpl != 0 && c->cpl != 3) || c->compat > 1 ||
        c->df != 1 || (c->rflags_sys & RF_TF) || me->smc_held || me->shadow_stepping ||
        c->irq_shadow_rip != ~0ULL || c->stepping || pt_step_slot || c->stop_requested)
        return;
    if (((dst | (movs ? src : 0)) & (size - 1)) ||
        (movs && ((dst - src) < 32 || (src - dst) < 32)))
        return;
    // Preserve the emitter's conservative whole-run compatibility-wrap exclusion.
    if (c->compat && (((count | dst | (movs ? src : 0)) >> 32) ||
        ((dst + count * size) >> 32) || (movs && ((src + count * size) >> 32))))
        return;

    mon_lock();
    Walk source = {0};
    u32 access = c->cpl == 3 ? 4 : 0;
    if (movs) {
        source = x86_walk(c->cr3, src, access, true); // source first, including its architectural A bit
        if (!source.ok) {
            mon_unlock();
            rep_page_fault(src, source.fault_err, here);
            return;
        }
        if (!is_ram(source.gpa) || is_direct(source.gpa) || !rep_page_tracked(&source)) {
            mon_unlock();
            return;
        }
    }
    Walk dest = x86_walk(c->cr3, dst, access | 2, true);
    if (!dest.ok) {
        mon_unlock();
        rep_page_fault(dst, dest.fault_err, here);
        return;
    }
    if (!is_ram(dest.gpa) || is_direct(dest.gpa) || !rep_page_tracked(&dest) ||
        (page_info[dest.gpa >> 12] & (PI_CODE | PI_PT)) ||
        (movs && (source.gpa >> 12) == (dest.gpa >> 12))) {
        mon_unlock();
        return;
    }
    // Complete any path preparation before the final walks/latch. No hostcall or
    // guest-visible acknowledgement is permitted after these and before commit.
    if (movs) {
        source = x86_walk(c->cr3, src, access, true);
        if (!source.ok) {
            mon_unlock();
            rep_page_fault(src, source.fault_err, here);
            return;
        }
        if (!is_ram(source.gpa) || is_direct(source.gpa) || !rep_page_tracked(&source)) {
            mon_unlock();
            return;
        }
    }
    dest = x86_walk(c->cr3, dst, access | 2, true);
    if (!dest.ok) {
        mon_unlock();
        rep_page_fault(dst, dest.fault_err, here);
        return;
    }
    if (!is_ram(dest.gpa) || is_direct(dest.gpa) || !rep_page_tracked(&dest) ||
        (page_info[dest.gpa >> 12] & (PI_CODE | PI_PT)) ||
        (movs && (source.gpa >> 12) == (dest.gpa >> 12))) {
        mon_unlock();
        return;
    }
    u64 prefix = (4096 - (dst & 0xfff)) / size;
    if (movs && prefix > (4096 - (src & 0xfff)) / size)
        prefix = (4096 - (src & 0xfff)) / size;
    if (prefix > count) prefix = count;
    if (!prefix || dest.gpa >= c->ram_size || prefix * size > c->ram_size - dest.gpa ||
        (movs && (source.gpa >= c->ram_size || prefix * size > c->ram_size - source.gpa))) {
        mon_unlock();
        return;
    }
    u32 bytes = (u32)(prefix * size);
    rep_page_copy(RAM(dest.gpa), movs ? RAM(source.gpa) : NULL, bytes, size, movs, c->x[R_S2]);
    __atomic_thread_fence(__ATOMIC_SEQ_CST); // All copy stores precede architectural progress publication, including at one vCPU.
    c->x[7] = c->compat ? (u32)(dst + bytes) : dst + bytes;
    if (movs) c->x[6] = c->compat ? (u32)(src + bytes) : src + bytes;
    c->x[1] = c->compat ? (u32)(count - prefix) : count - prefix;
    c->stat_rep_page_prefixes++;
    c->stat_rep_page_bytes += bytes;
    mon_unlock();
    if (c->x[1])
        c->elr = head; // Positive progress only: exit_check can now stop/deliver IRQ before another bounded prefix.
}
// ---- End experimental page REP service ----

static bool retry_unknown_code_fetch(void) {
    // See engine_code_fetch_can_retry: a stale fetch of translated code that
    // another vCPU has just written. Re-synchronize this executing alias and
    // run the same ARM PC again; repeating at that PC is a real fault.
    u64 pc = c->elr;
    u64 word = engine_capture_code_fault(pc, PRIV_VA + OFF_CC, PRIV_VA + OFF_CC2, CC_SIZE);
    if (!engine_code_fetch_can_retry(c->esr, word, pc, me->code_retry_pc))
        return false;
    me->code_retry_pc = pc;
    if (++me->code_retry_count <= ENGINE_CODE_FETCH_RETRY_LOGGED) {
        BlockEntry *block = find_block(pc);
        c->req_a[0] = pc;
        c->req_a[1] = block ? block->rip : 0;
        c->req_a[2] = me->code_retry_count;
        hostcall(HC_CODE_FETCH_RETRY);
    }
    code_changed((u32 *)pc);
    return true;
}

static void do_lsl_lar(bool is_lsl) {
    c->spsr &= ~NZCV_Z;
    c->x[R_S1] = 0;
    u32 sel = (u32)c->x[R_S0] & 0xffffu;
    if (!(sel & ~3u))
        return;
    u64 d;
    if (!desc_read(sel, &d))
        return;
    u32 rpl = sel & 3u, dpl = desc_dpl(d);
    if (d & DESC_S) {
        bool conforming = (d & DESC_CODE) && (d & DESC_CONFORMING);
        if (!conforming && (dpl < c->cpl || dpl < rpl))
            return;
    } else {
        u32 type = (u32)((d >> 40) & 0xfu);
        bool valid_type = (type == 2u || type == 9u || type == 11u || (!is_lsl && type == 12u));
        u32 lim = (sel & 4u) ? c->ldt_limit : c->gdtr_limit;
        if (is_legacy32() && (type == 1u || type == 3u || (!is_lsl && (type == 4u || type == 5u))))
            valid_type = true;
        if (!valid_type || ((sel & 4u) && type != 12u && !is_legacy32()) ||
            (sel & ~7u) + (is_legacy32() ? 7u : 15u) > lim || dpl < c->cpl || dpl < rpl)
            return;
    }
    c->x[R_S0] = is_lsl ? desc_limit(d) : ((d >> 32) & 0x00F0FF00ULL);
    c->x[R_S1] = 1;
    c->spsr |= NZCV_Z;
}

void mon_sync(void) {
    u64 prof_t0 = (c->profile_el1_ticks || c->profile_el1) ? RSR(cntvct_el0) : 0;
    u64 prof_hvc0 = c->profile_el1_ticks ? me->hvc_ticks_local : 0;
    me->deopt_synced = false;
    me->t2_synced = false;
    u64 prof_pt = 0, prof_fill = 0, prof_dev = 0;
    if (__builtin_expect(c->profile_el1, 0)) {
        prof_pt = c->stat_pt_writes;
        prof_fill = c->stat_fills;
        prof_dev = c->stat_mmio + c->stat_mmio_vm;
    }
    u32 ec = (u32)(c->esr >> 26);
    me->trap_pc = (ec == 0x15U) ? (c->elr - 4ULL) : c->elr;
    u32 n = (u32)c->esr & 0xffff;
    if (ec == 0 && retry_unknown_code_fetch()) {
        if (c->profile_el1_ticks) {
            u64 total = RSR(cntvct_el0) - prof_t0;
            u64 hvc_dt = me->hvc_ticks_local - prof_hvc0;
            c->stat_el1_sync_svc_ticks += total > hvc_dt ? (total - hvc_dt) : 0;
        }
        return;
    }
    me->code_retry_pc = 0; // anything else between two faults at one PC means the first retry got past it
    bool page_movs = false;
    bool page_rep = ec == 0x15 && n == SVC_REP_PAGE;
    if (page_rep && !rep_page_site(c->elr - 4, &page_movs))
        stop(STOP_MONITOR_FAULT, 0, SVC_REP_PAGE, c->elr, 0);
    if (!page_rep && me->smc_held)
        __atomic_store_n(&me->smc_held, 0, __ATOMIC_RELEASE);
    if (ec != 0x24 && me->wrap_single_arm)
        me->wrap_single_arm = 0ULL;
    if (ec == 0x24) {
        u64 fills_before = c->stat_fills;
        u64 dabt_pc = c->elr;
        handle_data_abort(true);
        // Zero-overhead 1-in-64 shadow-fill PC sample (1-in-256 under LC_HVDBT_T2_OLD_PROMO=1)
        // supplements IRQ sampling for streaming hot loops.
        u32 sample_mask = c0->t2_sample_pad ? c0->t2_sample_pad : 63U;
        if (c->stat_fills != fills_before && (c->stat_fills & sample_mask) == 0 &&
            dabt_pc >= PRIV_VA + OFF_CC && dabt_pc < PRIV_VA + OFF_CC2 + CC_SIZE) {
            u32 sh = c->t2_sample_head;
            c->t2_sample_ring[sh & (T2_SAMPLE_RING - 1U)] = dabt_pc;
            __atomic_store_n(&c->t2_sample_head, sh + 1U, __ATOMIC_RELEASE);
        }
    } else if (ec == 0x15) {
        c->stat_svc[n & 127]++;
        switch (n) {
            case SVC_REP_PAGE:
                rep_page_service(page_movs);
                break;
            case SVC_DIRECT:
            case SVC_JCC:
            case SVC_CALL:
            case SVC_SINGLE_DONE: {
                // The literal target sits right after the svc. The stub word (elr-4) is what gets patched.
                u64 stub = c->elr - 4;
                u64 target = *lit(c->elr);
                u64 site = stub;
                if (n == SVC_CALL)
                    site = c->x[R_LR] - 4;
                u64 arm = translate_here(target, site, n, false);
                c->elr = arm;
                break;
            }
            case SVC_LOOKUP_MISS: {
                u64 target = c->x[R_S0];
                event_delivered = false;
                code_cache_reset = false;
                u64 arm = translate_here(target, 0, SVC_LOOKUP_MISS, false);
                // The target did not fetch and a fault handler runs instead; or the cache was reset, and the code at x30 is gone.
                if (event_delivered || code_cache_reset) {
                    c->elr = arm;
                    break;
                }
                c->x[R_S2] = arm;
                c->elr = c->x[R_LR];
                break;
            }
            case SVC_PIC_FILL: {
                // One-time view-epoch-guarded monomorphic inline PIC fill for CPL=3 OP_CALLI / IAT OP_JMPI.
                // Layout at c->elr - 4: svc #SVC_PIC_FILL; .word off_br, off_gate, pic_slot, is_call
                u64 init_va = c->elr - 4;
                u64 target = c->x[R_S0];
                u32 cur_view = c->view;
                u64 ep_before = cur_view < MAX_VIEWS ? __atomic_load_n(&pic_epochs->view_epoch[cur_view], __ATOMIC_ACQUIRE) : 0ULL;
                event_delivered = false;
                code_cache_reset = false;
                u64 arm = translate_here(target, 0, SVC_LOOKUP_MISS, false);
                if (event_delivered || code_cache_reset) {
                    c->elr = arm;
                    break;
                }
                if (in_code_cache(init_va, 20)) {
                    const u32 *meta = (const u32 *)c->elr;
                    u32 off_br = meta[0];
                    u32 off_gate = meta[1];
                    u32 pic_slot = meta[2];
                    u32 flags = meta[3];
                    u32 is_call = flags & 1U;
                    u32 off_fast = flags >> 8;
                    u64 br_va = init_va - (u64)off_br * 4ULL;
                    u64 gate_va = init_va - (u64)off_gate * 4ULL;
                    if (off_br > 0 && off_gate > 0 && in_code_cache(br_va, 4) && in_code_cache(gate_va, 4)) {
                        u32 *pic_br = (u32 *)br_va;
                        u32 *pic_gate = (u32 *)gate_va;
                        u32 expected_gate = 0x14000000u | (off_gate & 0x3ffffffu);
                        // Exclusive one-time ownership via atomic CAS of Lpic_gate: b Lpic_init -> NOP.
                        // Polymorphic misses then fall straight into pure EL0 lookup with zero EL1 traps.
                        if (__atomic_compare_exchange_n(pic_gate, &expected_gate, 0xD503201Fu,
                                                        false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                            bool linked = false;
                            u64 ep_after = (c->view == cur_view && cur_view < MAX_VIEWS)
                                               ? __atomic_load_n(&pic_epochs->view_epoch[cur_view], __ATOMIC_ACQUIRE)
                                               : 0ULL;
                            u64 vcpu_ep = __atomic_load_n(&c->pic_epoch, __ATOMIC_ACQUIRE);
                            if (target && target != ~0ULL && pic_slot >= PIC_FIRST_SLOT && pic_slot < PIC_TABLE_ENTRIES &&
                                ep_before >= 2ULL && ep_before == ep_after && ep_after == vcpu_ep) {
                                BlockEntry *from = find_block(br_va);
                                BlockEntry *to = find_block(arm);
                                bool cpl3_user = ((c->cpl & 3) == 3) && (!c->compat || is_legacy32());
                                bool same_domain = false;
                                if (from && to && from->key == to->key) {
                                    same_domain = ((from->key & 0xE0000000u) != 0x60000000u) ||
                                                  ((from->rip & ~0xfffULL) == (to->rip & ~0xfffULL));
                                }
                                i64 d = ((i64)arm - (i64)br_va) >> 2;
                                // For CPL=3 64-bit, cross-page KEY_USER_FRAME links are 100% safe because:
                                // 1) Every hit verifies (target == pic_ent.rip && c->pic_epoch == pic_ent.epoch);
                                // 2) View unmap/forget/evict bumps view_pic_epoch + vc->pic_epoch;
                                // 3) SMC poisons target entry with WORD_DEAD;
                                // 4) !bad_ring_link + +-128 MiB reach keeps from/to in same partition & safe ring order.
                                if (from && to && (cpl3_user || same_domain) &&
                                    !bad_ring_link(br_va, arm) && br_va != arm &&
                                    d >= -(1 << 25) && d < (1 << 25)) {
                                    u32 new_br = (is_call ? 0x94000000u : 0x14000000u) | ((u32)d & 0x3ffffffu);
                                    __atomic_store_n(pic_br, new_br, __ATOMIC_RELEASE);
                                    code_changed(pic_br);
                                    u64 *pic_ent = (u64 *)(PRIV_VA + OFF_PIC_TABLE + (u64)pic_slot * PIC_ENTRY_BYTES);
                                    __atomic_store_n(&pic_ent[0], target, __ATOMIC_RELEASE);
                                    __atomic_thread_fence(__ATOMIC_RELEASE);
                                    __atomic_store_n(&pic_ent[1], ep_after, __ATOMIC_RELEASE);
                                    c->stat_links_here++;
                                    linked = true;
                                }
                            }
                            if (!linked) {
                                // Cross-partition / out-of-reach target: immediately record observed target RIP in
                                // pic_ent[0] (keeping epoch=0) so Tier-2 IC sees it on iteration 0, and bypass the
                                // dead 1-way inline PIC check + IC recorder directly to Lpic_fast_lookup.
                                if (target && target != ~0ULL && pic_slot >= PIC_FIRST_SLOT && pic_slot < PIC_TABLE_ENTRIES) {
                                    u64 *pic_ent = (u64 *)(PRIV_VA + OFF_PIC_TABLE + (u64)pic_slot * PIC_ENTRY_BYTES);
                                    __atomic_store_n(&pic_ent[0], target, __ATOMIC_RELEASE);
                                }
                                if (off_fast > 0) {
                                    u64 fast_va = init_va - (u64)off_fast * 4ULL;
                                    u64 chk_va = br_va - 9ULL * 4ULL;
                                    i64 df = ((i64)fast_va - (i64)chk_va) >> 2;
                                    if (in_code_cache(chk_va, 4) && in_code_cache(fast_va, 4) &&
                                        df >= -(1 << 25) && df < (1 << 25)) {
                                        u32 *chk_p = (u32 *)chk_va;
                                        u32 exp_and = 0x926CAE54u; // and x20, x18, #0xfffffffffff00000
                                        u32 b_fast = 0x14000000u | ((u32)df & 0x3ffffffu);
                                        if (__atomic_compare_exchange_n(chk_p, &exp_and, b_fast,
                                                                        false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                                            code_changed(chk_p);
                                    }
                                }
                            }
                            code_changed(pic_gate);
                        }
                        if (is_call)
                            c->x[R_LR] = br_va + 4ULL;
                    }
                }
                c->elr = arm;
                break;
            }
            case SVC_SMC_STALE: {
                // PI_HOT_SMC inline entry byte/CRC mismatch: kill ONLY this stale block (not the whole page) and re-translate.
                u64 entry_rip = *lit(c->elr);
                BlockEntry *b = find_block(c->elr - 4);
                if (b) {
                    c->req_a[0] = b->rip;
                    c->req_a[1] = b->key;
                    c->req_a[2] = 0xFFFFFFFFU;
                    c->req_a[3] = b->arm_off;
                    c->stat_smc++;
                    t2_sync_on_trap();
                    hostcall(HC_SMC);
                    fex_unspill_state();
                }
                reset_all_return_stacks();
                c->elr = translate_here(entry_rip, 0, 0, false);
                break;
            }
            case SVC_DEAD: {
                // Entry of an invalidated block: find it and go to a fresh translation.
                bool from_fex = (c->x[R_FS] == (u64)c + 32768ULL);
                fex_unspill_state();
                u64 entry = c->elr - 4;
                u64 rip = rip_here(entry);
                event_delivered = false;
                code_cache_reset = false;
                u64 arm = translate_here(rip, from_fex ? 0 : entry, from_fex ? SVC_LOOKUP_MISS : SVC_DIRECT, false);
                if (from_fex && !event_delivered && !code_cache_reset && arm && arm != entry - 12 &&
                    *(const u32 *)(arm + 4) == 0x10000050u) {
                    BlockEntry *from = find_block(entry), *to = find_block(arm);
                    if (from && to && from->key == to->key && !bad_ring_link(entry, arm)) {
                        i64 d3 = ((i64)(arm + 12) - (i64)entry) >> 2;
                        i64 d0 = ((i64)arm - (i64)(entry - 12)) >> 2;
                        if (d3 >= -(1 << 25) && d3 < (1 << 25) && d0 >= -(1 << 25) && d0 < (1 << 25)) {
                            u32 *s0 = (u32 *)(entry - 12), w0 = *s0;
                            if (w0 == (0xD4000001u | (SVC_DEAD << 5))) {
                                __atomic_compare_exchange_n(s0, &w0, 0x14000000u | ((u32)d0 & 0x3ffffffu), false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
                                code_changed(s0);
                            }
                            u32 *s3 = (u32 *)entry, w3 = *s3;
                            if (w3 == (0xD4000001u | (SVC_DEAD << 5))) {
                                __atomic_compare_exchange_n(s3, &w3, 0x14000000u | ((u32)d3 & 0x3ffffffu), false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
                                code_changed(s3);
                            }
                        }
                    }
                }
                c->elr = arm;
                break;
            }
            case SVC_FEX_LINK: {
                u64 site = c->elr - 4;
                const u32 *ins = (const u32 *)c->elr;
                u64 target = ((u64)((ins[0] >> 5) & 0xffffu)) |
                             ((u64)((ins[1] >> 5) & 0xffffu) << 16) |
                             ((u64)((ins[2] >> 5) & 0xffffu) << 32) |
                             ((u64)((ins[3] >> 5) & 0xffffu) << 48);
                u64 arm = 0;
                {
                    const u64 *t = *(const u64 *const *)((const u8 *)c + 36864);
                    u32 h;
                    __asm__ volatile(".arch_extension crc\n crc32cx %w0, wzr, %x1" : "=r"(h) : "r"(target));
                    h &= HASH_ENTRIES - 1;
                    for (;;) {
                        u64 key = t[h * 2];
                        if (!key)
                            break;
                        if (key == target) {
                            u64 val = __atomic_load_n(&t[h * 2 + 1], __ATOMIC_ACQUIRE);
                            if (__atomic_load_n(&t[h * 2], __ATOMIC_RELAXED) == target)
                                arm = val & ~1ULL;
                            break;
                        }
                        h = (h + 1) & (HASH_ENTRIES - 1);
                    }
                }
                bool unspilled = false;
                if (!arm) {
                    fex_unspill_state();
                    unspilled = true;
                    event_delivered = false;
                    code_cache_reset = false;
                    arm = translate_here(target, 0, SVC_LOOKUP_MISS, false);
                    if (event_delivered || code_cache_reset) {
                        c->elr = arm;
                        break;
                    }
                } else if (c->tr_flushed) {
                    c->tr_flushed = 0;
                    fex_unspill_state();
                    reset_all_return_stacks();
                    c->elr = translate_here(target, 0, 0, false);
                    break;
                }
                BlockEntry *from = find_block(site), *to = find_block(arm);
                if (from && to && from->key == to->key && !bad_ring_link(site, arm) && *(const u32 *)(arm + 4) == 0x10000050u) {
                    i64 d = ((i64)(arm + 12) - (i64)site) >> 2;
                    if (d >= -(1 << 25) && d < (1 << 25)) {
                        u32 *s = (u32 *)site, was = *s;
                        if ((was & 0xFFE0001Fu) == 0xD4000001u) {
                            __atomic_compare_exchange_n(s, &was, 0x14000000u | ((u32)d & 0x3ffffffu), false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
                            code_changed(s);
                        }
                        // Back-patch caller `b`/`b.cond` pointing at this thunk (word ins[6] = back = thunk_idx - caller_idx)
                        // to eliminate double jump `b Thunk -> b Target`.
                        u32 back = ins[6];
                        if (back > 0 && back < 4096 && back != 0xD503201Fu) {
                            u64 caller_va = site - (u64)back * 4;
                            u64 body_min = PRIV_VA + OFF_CC + 4ULL * from->arm_off + 12;
                            if (caller_va >= body_min && caller_va < site) {
                                u32 *caller = (u32 *)caller_va;
                                u32 cw = *caller;
                                if ((cw & 0x7C000000u) == 0x14000000u) {
                                    i64 orig_disp = (i64)((int32_t)(cw << 6) >> 6);
                                    if (caller + orig_disp == s) {
                                        i64 cd = ((i64)(arm + 12) - (i64)caller_va) >> 2;
                                        if (cd >= -(1 << 25) && cd < (1 << 25)) {
                                            __atomic_compare_exchange_n(caller, &cw, (cw & 0xFC000000u) | ((u32)cd & 0x3ffffffu),
                                                                        false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
                                            code_changed(caller);
                                        }
                                    }
                                } else if ((cw & 0xFF000010u) == 0x54000000u) {
                                    i64 orig_disp = (i64)((int32_t)((cw >> 5) << 13) >> 13);
                                    if (caller + orig_disp == s) {
                                        i64 cd = ((i64)(arm + 12) - (i64)caller_va) >> 2;
                                        if (cd >= -(1 << 18) && cd < (1 << 18)) {
                                            __atomic_compare_exchange_n(caller, &cw, (cw & ~(0x7ffffu << 5)) | (((u32)cd & 0x7ffffu) << 5),
                                                                        false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
                                            code_changed(caller);
                                        }
                                    }
                                }
                            }
                        }
                        c->elr = unspilled ? arm : (arm + 12);
                        break;
                    }
                }
                u32 *s = (u32 *)site, was = *s;
                if ((was & 0xFFE0001Fu) == 0xD4000001u) {
                    __atomic_compare_exchange_n(s, &was, 0xD503201Fu, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
                    code_changed(s);
                }
                if (unspilled)
                    c->elr = arm;
                break;
            }
            case SVC_STOP: {
                u64 rip = rip_here(c->elr - 4);
                if (try_hv_vmcall(rip))
                    break;
                stop(STOP_UNTRANSLATED, rip, *(u32 *)c->elr, 0, 0);
            }
            case SVC_SYSCALL:
                do_syscall();
                break;
            case SVC_SYSRET:
                do_sysret();
                break;
            case SVC_SYSENTER:
                do_sysenter();
                break;
            case SVC_SYSEXIT:
                do_sysexit();
                break;
            case SVC_FAR:
                do_far();
                break;
            case SVC_IRET:
                do_iret();
                break;
            case SVC_INT:
                deliver((u32)c->x[R_S1], 0, false, next_rip_lit(), true);
                break;
            case SVC_INT3:
                deliver(3, 0, false, next_rip_lit(), true);
                break;
            case SVC_UD2:
                x86_ud();
                break;
            case SVC_UD:
                if (c->hybrid)
                    stop(STOP_FALLBACK, rip_here(c->elr - 4), FB_UD, 0, 0);
                x86_ud();
                break;
            case SVC_RDRAND: {
                u64 sz = c->x[R_S1];
                c->req_a[0] = (sz == 2 || sz == 4 || sz == 8) ? sz : 8;
                if (c->rdrand_left) {
                    c->req_r[0] = c->rdrand_buf[--c->rdrand_left];
                    c->req_r[1] = 1;
                } else {
                    hostcall(HC_RDRAND);
                }
                bool ok = c->req_r[1] != 0;
                u64 z = ok ? c->req_r[0] : 0ULL;
                c->x[R_S0] = sz == 2 ? (u16)z : sz == 4 ? (u32)z : z;
                // CF=ok (stored inverted in SPSR_NZCV_C: 0 -> CF=1), OF=SF=ZF=AF=PF=0 (Intel SDM Vol. 2B RDRAND/RDSEED).
                u64 s = c->spsr & ~(0xFUL << 28);
                if (!ok)
                    s |= SPSR_NZCV_C;
                c->spsr = s;
                c->x[R_PF] = 1;
                c->x[R_AF] = 1;
                break;
            }
            case SVC_RDPID: {
                c->x[R_S0] = tsc_aux_read();
                break;
            }
            case SVC_XGETBV1: {
                if ((u32)c->x[1] != 1u) {
                    x86_gp0();
                    break;
                }
                if (me->xgetbv1_state == 0) {
                    c->req_a[0] = 0xDu;
                    c->req_a[1] = 1u;
                    c->req_a[2] = 0u;
                    hostcall(HC_CPUID);
                    me->xgetbv1_state = (c->req_r[0] & 4u) ? 2u : 1u;
                }
                if (me->xgetbv1_state != 2u) {
                    x86_gp0();
                    break;
                }
                // Returns XCR0 (architectural upper bound; live XINUSE tracking is not modeled in Monitor,
                // acceptable for non-MPX Windows guests).
                c->x[0] = (u32)c->xcr0;
                c->x[2] = c->xcr0 >> 32;
                break;
            }
            case SVC_DE:
                deliver(0, 0, false, rip_here(c->elr - 4), false);
                break;
            case SVC_GP0:
                x86_gp0();
                break;
            case SVC_HLT: {
                if (!c->model_kernel) {
                    stop(STOP_GUEST_HALT, rip_here(c->elr - 4), c->x[0], 0, 0);
                }
                u64 hlt_rip = rip_here(c->elr - 4);
                u64 next = next_rip_lit();
                if (c->hybrid) {
                    // Poll only after short wakes. Preserve the STIMER deadline and
                    // stop polling on a real sleep, including a spurious long wake.
                    HltPollPolicy poll = hlt_poll_policy(c->hybrid_xp_smp != 0, c0->vcpu_count);
                    if (me->hlt_poll_cur > poll.cap)
                        me->hlt_poll_cur = poll.cap;
                    u64 entry_cnt = RSR(cntvct_el0);
                    if (me->hlt_sleep_enter_cnt != 0) {
                        // Previous HLT took the FB_HLT fallback path.
                        u64 wake_delta = entry_cnt - me->hlt_sleep_enter_cnt;
                        me->hlt_sleep_enter_cnt = 0;
                        me->hlt_poll_cur = hlt_poll_after_wake(poll, me->hlt_poll_cur, wake_delta, true);
                    }
                    // A managed APIC may already be stepping through STI's shadow
                    // to reach this HLT. The SVC is the end of that instruction.
                    // Keep the guest shadow intact until delivery or host resync.
                    bool managed_shadow = c->apic_enabled && !pt_step_slot &&
                                          me->shadow_stepping && c->irq_shadow_rip == hlt_rip;
                    if (managed_shadow)
                        step_off();
                    if (!(c->rflags_sys & RF_IF) || (c->rflags_sys & RF_TF) ||
                        c->stepping || (me->shadow_stepping && !managed_shadow)) {
                        me->hlt_sleep_enter_cnt = RSR(cntvct_el0);
                        stop(STOP_FALLBACK, hlt_rip, FB_HLT, 0, 0);
                    }
                    if (hlt_try_deliver_hybrid(next))
                        break;
                    if (!__atomic_load_n(&c->stop_requested, __ATOMIC_ACQUIRE) && me->hlt_poll_cur > 0) {
                        __atomic_store_n(&c->hybrid_hlt_polling, 1u, __ATOMIC_SEQ_CST);
                        u64 until = entry_cnt + me->hlt_poll_cur;
                        u64 st_dl = hlt_deadline();
                        if (st_dl != 0 && st_dl < until)
                            until = st_dl;
                        while (!apic_host_irr_any() &&
                               !__atomic_load_n(&c->irq_line, __ATOMIC_RELAXED) &&
                               !__atomic_load_n(&c->stop_requested, __ATOMIC_RELAXED) &&
                               RSR(cntvct_el0) < until)
                            __asm__ volatile("yield");
                        __atomic_thread_fence(__ATOMIC_ACQUIRE);
                        __atomic_store_n(&c->hybrid_hlt_polling, 0u, __ATOMIC_SEQ_CST);
                        if (hlt_try_deliver_hybrid(next)) {
                            c->stat_hlt_polled++;
                            me->hlt_poll_cur = hlt_poll_after_wake(poll, me->hlt_poll_cur, 0, true);
                            break;
                        }
                    }
                    rflags_sync_deferred();
                    // Flush lazy T2/FEX/x87 state once before HC_HLT so any boundary return exposes exact state.
                    t2_sync_on_trap();
                    if (c->x[R_FS] == (u64)c + 32768ULL)
                        fex_unspill_state();
                    mon_x87_leave_resident();
                    x87_flush_fast_cache();
                    for (;;) {
                        if (hlt_try_deliver_hybrid(next))
                            break;
                        if (__atomic_load_n(&c->stop_requested, __ATOMIC_ACQUIRE)) {
                            c->stop_requested = 0;
                            c->req_a[0] = hlt_rip;
                            c->req_r[0] = hlt_rip;
                            hv_stimer_stage_handoff();
                            c->hlt_boundary_next_rip = next;
                            hostcall(HC_BOUNDARY);
                            c->fp_d_valid = 0;
                            host_resync();
                            break;
                        }
                        u64 st_dl = hlt_deadline();
                        // Mask hardware vtimer while sleeping in HC_HLT: hvdbt_wait(deadline_ns) owns the sleep wakeup,
                        // preventing a redundant HV_EXIT_REASON_VTIMER_ACTIVATED right after waking at deadline.
                        if (st_dl)
                            WSR(cntv_ctl_el0, 2);
                        // Publish a non-destructive handoff snapshot in case HC_HLT exits as .boundary(hlt_rip).
                        hv_stimer_snapshot_handoff();
                        // snapshot_handoff may just have fired/drained a SynIC STIMER IRQ into APIC IRR; re-check before sleeping.
                        if (apic_ready_vector() || c->irq_pending) {
                            hv_stimer_clear_handoff();
                            continue;
                        }
                        c->hlt_boundary_next_rip = next;
                        c->req_a[0] = next;
                        c->req_a[1] = st_dl;   // Earliest APIC/STIMER deadline in cntvct_el0 ticks (0 = no deadline)
                        c->req_a[2] = hlt_rip; // boundary RIP if HC_HLT yields to QEMU without retiring HLT
                        c->halted = 1;
                        u64 sleep_start = RSR(cntvct_el0);
                        hostcall(HC_HLT);
                        c->halted = 0;
                        if (c->apic_enabled)
                            vtimer_arm_earliest();
                        if (c->req_r[1] == 2ULL) {
                            // Engine.swift returned .boundary(rip: hlt_rip) and QEMU re-entered via setState(req_r[0]).
                            hv_stimer_commit_staged_after_boundary();
                            c->fp_d_valid = 0;
                            host_resync();
                            break;
                        }
                        c->hlt_boundary_next_rip = 0;
                        hv_stimer_clear_handoff();
                        if (c->req_r[1] == 1ULL) {
                            // Host declined HC_HLT (e.g. LC_HVDBT_HC_HLT=0 or HybridHarness): fall back cleanly to FB_HLT.
                            me->hlt_sleep_enter_cnt = RSR(cntvct_el0);
                            stop(STOP_FALLBACK, hlt_rip, FB_HLT, 0, 0);
                        }
                        u64 sleep_ticks = RSR(cntvct_el0) - sleep_start;
                        me->hlt_sleep_ticks += sleep_ticks;
                        if (c->req_r[0] != ~0ULL)
                            c->irq_pending = (u32)c->req_r[0] + 1;
                        hv_stimer_check();
                        // If OS timedwait woke <= 50 us early before an imminent STIMER deadline and no other IRQ arrived,
                        // finish the final microseconds in EL1 without a second HC_HLT roundtrip.
                        if (!apic_ready_vector() && !c->irq_pending &&
                            !__atomic_load_n(&c->irq_line, __ATOMIC_ACQUIRE) &&
                            !__atomic_load_n(&c->stop_requested, __ATOMIC_ACQUIRE)) {
                            u64 rem_dl = hlt_deadline();
                            u64 now_c = RSR(cntvct_el0);
                            if (rem_dl != 0 && rem_dl > now_c && (rem_dl - now_c) <= 1200ULL) {
                                while (RSR(cntvct_el0) < rem_dl &&
                                       !apic_host_irr_any() &&
                                       !__atomic_load_n(&c->irq_line, __ATOMIC_RELAXED) &&
                                       !__atomic_load_n(&c->stop_requested, __ATOMIC_RELAXED))
                                    __asm__ volatile("yield");
                                __atomic_thread_fence(__ATOMIC_ACQUIRE);
                                hv_stimer_check();
                            }
                        }
                        bool woke_irq = hlt_try_deliver_hybrid(next);
                        me->hlt_poll_cur = hlt_poll_after_wake(poll, me->hlt_poll_cur, sleep_ticks, woke_irq);
                        if (woke_irq)
                            break;
                    }
                    break;
                }
                for (;;) {
                    apic_merge_host();
                    apic_timer_check();
                    bool ready = apic_ready_vector() || c->irq_pending;
                    if (ready && (c->rflags_sys & RF_IF))
                        break;
                    c->req_a[0] = next;
                    // How long the host may sleep: until the APIC timer, in counter ticks. 0 means no deadline.
                    c->req_a[1] = c->apic_deadline_cnt;
                    hostcall(HC_HLT); // returns when an interrupt may be pending
                    if (c->req_r[0] != ~0ULL)
                        c->irq_pending = (u32)c->req_r[0] + 1;
                    else if (c->req_r[1])
                        stop(STOP_GUEST_HALT, next, c->x[0], 0, 0);
                }
                if (c->irq_pending)
                    irq_deliver_now(next, 0);
                else {
                    u32 vec = apic_ready_vector();
                    if (vec)
                        irq_deliver_now(next, vec);
                    else
                        c->elr = translate_here(next, 0, 0, false);
                }
                break;
            }
            case SVC_CPUID: {
                u32 leaf = (u32)c->x[0];
                u32 raw_subleaf = (u32)c->x[1];
                // Normalize subleaf=0 for architectural non-subleaf leaves; keep raw ECX for all others.
                bool uses_sub = true;
                switch (leaf) {
                    case 0x00u: case 0x01u: case 0x02u: case 0x03u:
                    case 0x05u: case 0x06u: case 0x08u: case 0x09u:
                    case 0x0Cu: case 0x0Eu: case 0x11u: case 0x13u:
                    case 0x15u: case 0x16u:
                    case 0x80000000u: case 0x80000001u: case 0x80000002u:
                    case 0x80000003u: case 0x80000004u: case 0x80000005u:
                    case 0x80000006u: case 0x80000007u: case 0x80000008u:
                        uses_sub = false;
                        break;
                    default:
                        uses_sub = true;
                        break;
                }
                u32 subleaf = uses_sub ? raw_subleaf : 0u;
                u64 lma = (c->efer >> 10) & 1ULL;
                if (c->cr4 != me->cpuid_cr4 || c->xcr0 != me->cpuid_xcr0 || lma != me->cpuid_lma) {
                    me->cpuid_stamp++;
                    me->cpuid_cr4 = c->cr4;
                    me->cpuid_xcr0 = c->xcr0;
                    me->cpuid_lma = lma;
                    c->cpuid0_cached = 0;
                }
                __typeof__(me->cpuid_seen[0]) *seen =
                    &me->cpuid_seen[(leaf ^ (leaf >> 4) ^ (leaf >> 28) ^ (subleaf * 31u)) & 15u];
                bool keep = (leaf >> 28) != 4;
                if (!keep)
                    me->cpuid_stamp++;
                if (!keep || seen->stamp != me->cpuid_stamp + 1 || seen->leaf != leaf || seen->sub != subleaf) {
                    c->req_a[0] = leaf;
                    c->req_a[1] = raw_subleaf;
                    c->req_a[2] = ((u64)(u32)c->x[2] << 32) | (u32)c->x[3];
                    hostcall(HC_CPUID);
                    if (!smp && leaf == 0 && !c->cpuid0_cached) {
                        c->cpuid0_eax_ebx = ((u64)(u32)c->req_r[1] << 32) | (u32)c->req_r[0];
                        c->cpuid0_ecx_edx = ((u64)(u32)c->req_r[3] << 32) | (u32)c->req_r[2];
                        c->cpuid0_cached = 1;
                    }
                    if (leaf == 1 && (c->cr4 & (1ULL << 18)) && (c->req_r[2] & (1ULL << 26)))
                        c->req_r[2] |= (1ULL << 27); // CPUID.01H:ECX.OSXSAVE reflects live Monitor CR4.OSXSAVE
                    if (leaf == 0xD && subleaf == 0 && (c->xcr0 & 4) && c->req_r[1] < c->req_r[2])
                        c->req_r[1] = c->req_r[2];   // CPUID.0DH.0:EBX reflects live Monitor XCR0 (AVX enabled -> 832 bytes)
                    seen->stamp = keep ? me->cpuid_stamp + 1 : 0;
                    seen->leaf = leaf;
                    seen->sub = subleaf;
                    for (int i = 0; i < 4; i++)
                        seen->r[i] = (u32)c->req_r[i];
                }
                c->x[0] = seen->r[0];
                c->x[3] = seen->r[1];
                c->x[1] = seen->r[2];
                c->x[2] = seen->r[3];
                break;
            }
            case SVC_RDTSC:
            case SVC_RDTSCP: {
                u64 t = tsc_now();
                c->x[0] = (u32)t;
                c->x[2] = t >> 32;
                if (n == SVC_RDTSCP) {
                    c->x[1] = tsc_aux_read();
                }
                break;
            }
            case SVC_RDMSR: {
                if (c->cpl != 0) {
                    x86_gp0();
                    break;
                }
                u64 v;
                u32 msr = (u32)c->x[1];
                if (msr >= 0x800 && msr <= 0x83F && c->apic_enabled && c->apic_x2apic) {
                    if (vapic_read_reg((msr - 0x800) << 4, &v, true)) {
                        c->x[0] = (u32)v;
                        c->x[2] = v >> 32;
                        break;
                    }
                    x86_gp0();
                    break;
                }
                if (c->hybrid && !msr_is_monitors_read(msr))
                    stop(STOP_FALLBACK, rip_here(c->elr - 4), FB_RDMSR, msr, 0);
                if (!rdmsr(msr, &v)) {
                    x86_gp0();
                    break;
                }
                c->x[0] = (u32)v;
                c->x[2] = v >> 32;
                break;
            }
            case SVC_WRMSR: {
                if (c->cpl != 0) {
                    x86_gp0();
                    break;
                }
                u32 msr = (u32)c->x[1];
                u64 val = (u64)(u32)c->x[2] << 32 | (u32)c->x[0];
                if (msr == MSR_EFER && ((c->efer ^ val) & (1ULL << 8))) {
                    // Toggling EFER.LME while CR0.PG=1 raises #GP(0) (let TCG decide in hybrid mode).
                    if (c->hybrid)
                        stop(STOP_FALLBACK, rip_here(c->elr - 4), FB_WRMSR, msr, 0);
                    x86_gp0();
                    break;
                }
                if (msr >= 0x800 && msr <= 0x83F && c->apic_enabled && c->apic_x2apic) {
                    if (!vapic_write_reg((msr - 0x800) << 4, val, true))
                        x86_gp0();
                    break;
                }
                if (c->hybrid && !msr_is_monitors_write(msr)) {
                    if (msr == 0x6E0) { // the TSC deadline, written at every timer change: a call to QEMU's APIC is all that TCG would do for it
                        c->req_a[0] = 0x6E0;
                        c->req_a[1] = val;
                        hostcall(HC_WRMSR);
                        if (!c->req_r[1])
                            break;
                    }
                    stop(STOP_FALLBACK, rip_here(c->elr - 4), FB_WRMSR, msr, 0);
                }
                if (!wrmsr(msr, val))
                    x86_gp0();
                break;
            }
            case SVC_CLI:
                do_cli_sti(false);
                break;
            case SVC_STI:
                do_cli_sti(true);
                break;
            case SVC_POPF:
                do_popf();
                break;
            case SVC_MOV_CR_READ:
                switch (c->x[R_S0]) {
                    case 0:
                        c->x[R_S0] = c->cr0;
                        break;
                    case 2:
                        c->x[R_S0] = c->cr2;
                        break;
                    case 3:
                        c->x[R_S0] = c->cr3;
                        break;
                    case 4:
                        c->x[R_S0] = c->cr4;
                        break;
                    case 8:
                        if (c->hybrid && !c->apic_enabled && !c->hybrid_apic_base_msr)
                            stop(STOP_FALLBACK, rip_here(c->elr - 4), FB_CR8, 0, 0);
                        c->x[R_S0] = c->apic_tpr >> 4;
                        break;
                    default:
                        c->x[R_S0] = 0;
                }
                break;
            case SVC_MOV_CR_WRITE:
                do_mov_cr_write();
                break;
            case SVC_MOV_DR_READ:
                do_mov_dr_read();
                break;
            case SVC_MOV_DR_WRITE:
                do_mov_dr_write();
                break;
            case SVC_INVLPG:
                if (!is_pae32())
                    pt_retain_release(); // PAE32 PDPTE registers survive unrelated INVLPG
                break;
            case SVC_INVPCID:
                pt_retain_release(); // ends what pt_retain_begin kept, as it would end a TLB entry
                break; // otherwise the shadow is always in step: see the CR3 note
            case SVC_WBINVD:
                break;
            case SVC_CLTS: {
                if (c->clts_on_host)
                    stop(STOP_FALLBACK, rip_here(c->elr - 4), FB_CLTS, 0, 0);
                u64 old_cr0 = c->cr0;
                c->cr0 &= ~8ULL;
                fp_trap_sync();
                mon_sync_fp_mode();
                if (old_cr0 & 8ULL) {
                    view_switch(cr3_key(c->cr3), view_mode());
                    c->elr = translate_here(next_rip_lit(), 0, 0, false);
                }
                break;
            }
            case SVC_NM:
                c->stat_nm++;
                deliver(7, 0, false, rip_here(c->elr - 4), false);
                break;
            case SVC_SIMD_TRAP:
                if (c->cr0 & 4ULL) {
                    if (c->hybrid)
                        stop(STOP_FALLBACK, rip_here(c->elr - 4), FB_UD, 0, 0);
                    x86_ud();
                } else {
                    c->stat_nm++;
                    deliver(7, 0, false, rip_here(c->elr - 4), false);
                }
                break;
            case SVC_AVX_TRAP:
                if (c->cr0 & 8ULL) {
                    c->stat_nm++;
                    deliver(7, 0, false, rip_here(c->elr - 4), false);
                } else {
                    if (c->hybrid)
                        stop(STOP_FALLBACK, rip_here(c->elr - 4), FB_UD, 0, 0);
                    x86_ud();
                }
                break;
            case SVC_LGDT:
                c->gdtr_base = is_legacy32() ? (u32)c->x[R_S0] : c->x[R_S0];
                c->gdtr_limit = (u32)c->x[R_S1];
                c->seg_fast_mask = 0;
                break;
            case SVC_LIDT:
                c->idtr_base = is_legacy32() ? (u32)c->x[R_S0] : c->x[R_S0];
                c->idtr_limit = (u32)c->x[R_S1];
                break;
            case SVC_SGDT:
                if (c->cpl > 0 && (c->cr4 & (1ULL << 11))) {
                    x86_gp0();
                    break;
                }
                c->x[R_S0] = c->gdtr_base;
                c->x[R_S1] = c->gdtr_limit;
                break;
            case SVC_SIDT:
                if (c->cpl > 0 && (c->cr4 & (1ULL << 11))) {
                    x86_gp0();
                    break;
                }
                c->x[R_S0] = c->idtr_base;
                c->x[R_S1] = c->idtr_limit;
                break;
            case SVC_LTR: {
                u64 d[2] = {0, 0};
                u32 sel = (u32)c->x[R_S0] & 0xffff;
                u32 idx = sel & ~7u;
                if (is_legacy32()) {
                    if (!(sel & ~3u) || (sel & 4) || idx + 7 > c->gdtr_limit || !guest_read(c->gdtr_base + idx, &d[0], 8, 0)) {
                        raise_gp(sel & ~3u, rip_here(c->elr - 4));
                        break;
                    }
                    u32 type = (u32)((d[0] >> 40) & 0x1fu);
                    if (type != 9u && type != 11u) {
                        raise_gp(sel & ~3u, rip_here(c->elr - 4));
                        break;
                    }
                    if (!(d[0] & DESC_P)) {
                        deliver(11, sel & ~3u, true, rip_here(c->elr - 4), false);
                        break;
                    }
                    c->tr = (u16)sel;
                    c->tss_base = desc_base(d[0]);
                    c->tss_limit = (u32)desc_limit(d[0]);
                    break;
                }
                if (idx + 15 > c->gdtr_limit || !guest_read(c->gdtr_base + idx, d, 16, 0)) {
                    raise_gp(sel & ~3u, rip_here(c->elr - 4));
                    break;
                }
                c->tr = (u16)sel;
                c->tss_base = ((d[0] >> 16) & 0xffffff) | ((d[0] >> 32) & 0xff000000ULL) | (d[1] << 32);
                c->tss_limit = (u32)((d[0] & 0xffff) | ((d[0] >> 32) & 0xf0000));
                break;
            }
            case SVC_STR:
                if (c->cpl > 0 && (c->cr4 & (1ULL << 11))) {
                    x86_gp0();
                    break;
                }
                c->x[R_S0] = c->tr;
                break;
            case SVC_VERR:
            case SVC_VERW: {
                u32 sel = (u32)c->x[R_S0] & 0xffffu;
                u64 d = 0;
                bool ok = false;
                if ((sel & ~3u) && (!(sel & 4) || (c->ldtr & ~3u)) && desc_read(sel, &d) && (d & DESC_S)) {
                    u32 dpl = desc_dpl(d), rpl = sel & 3;
                    if (n == SVC_VERW) {
                        ok = !(d & DESC_CODE) && (d & DESC_RW) && c->cpl <= dpl && rpl <= dpl;
                    } else if (d & DESC_CODE) {
                        ok = (d & DESC_RW) && ((d & DESC_CONFORMING) || (c->cpl <= dpl && rpl <= dpl));
                    } else {
                        ok = c->cpl <= dpl && rpl <= dpl;
                    }
                }
                if (ok)
                    c->spsr |= (1ULL << 30);
                else
                    c->spsr &= ~(1ULL << 30);
                break;
            }
            case SVC_LSL:
                do_lsl_lar(true);
                break;
            case SVC_LAR:
                do_lsl_lar(false);
                break;
            case SVC_LLDT: {
                u64 d[2] = {0, 0};
                u32 sel = (u32)c->x[R_S0] & 0xffff, idx = sel & ~7u;
                if (is_legacy32()) {
                    if (sel & ~3u) {
                        if ((sel & 4) || idx + 7 > c->gdtr_limit || !guest_read(c->gdtr_base + idx, &d[0], 8, 0) || ((d[0] >> 40) & 0x1fu) != 2u) {
                            raise_gp(sel & ~3u, rip_here(c->elr - 4));
                            break;
                        }
                        if (!(d[0] & DESC_P)) {
                            deliver(11, sel & ~3u, true, rip_here(c->elr - 4), false);
                            break;
                        }
                    }
                    c->ldtr = (u16)sel;
                    c->ldt_base = (sel & ~3u) ? desc_base(d[0]) : 0;
                    c->ldt_limit = (sel & ~3u) ? (u32)desc_limit(d[0]) : 0;
                    c->seg_fast_mask = 0;
                    break;
                }
                if ((sel & ~3u) && ((sel & 4) || idx + 15 > c->gdtr_limit || !guest_read(c->gdtr_base + idx, d, 16, 0) || ((d[0] >> 40) & 0x1f) != 2)) {
                    raise_gp(sel & ~3u, rip_here(c->elr - 4));
                    break;
                }
                c->ldtr = (u16)sel;
                c->ldt_base = desc_base(d[0]) | d[1] << 32;
                c->ldt_limit = (u32)desc_limit(d[0]);
                c->seg_fast_mask = 0;
                break;
            }
            case SVC_SLDT:
                if (c->cpl > 0 && (c->cr4 & (1ULL << 11))) {
                    x86_gp0();
                    break;
                }
                c->x[R_S0] = c->ldtr;
                break;
            case SVC_MOV_SEG_READ:
                c->x[R_S0] = c->seg_sel[c->x[R_S0] & 7];
                break;
            case SVC_MOV_SEG_WRITE:
                do_mov_seg();
                break;
            case SVC_IN:
            case SVC_OUT: {
                u16 port = (u16)(c->x[R_S0] & 0xffff);
                if (c->hybrid && port == 0x5658) {
                    // VMware backdoor: permit Ring-3 (vm3dum64.dll / guest agents) when QEMU vmport exists
                    // and sync all 7 backdoor GPRs directly without a TCG fallback or TLB flush.
                    c->req_a[0] = port;
                    c->req_a[1] = c->x[R_S1];
                    c->req_a[2] = n == SVC_OUT;
                    hostcall(HC_VMPORT);
                    if (c->req_r[1]) {
                        if (n == SVC_IN)
                            c->x[R_S0] = c->req_r[0];
                        break;
                    }
                    stop(STOP_FALLBACK, rip_here(c->elr - 4), FB_VMPORT, 0, 0);
                }
                u32 iopl = (u32)(c->rflags_sys >> 12) & 3;
                if (c->cpl > iopl) {
                    x86_gp0();
                    break;
                }
                // Hybrid ACPI PM Timer EL1 fast read (typically port 0x608, 4-byte IN):
                // read-only c0 seqlock calibrated against QEMU_CLOCK_VIRTUAL every 1s with monotonic floor,
                // zero VM exit and zero BQL. Pure 64-bit split arithmetic matches muldiv64(vns, 3579545, 1e9) bit-for-bit.
                // Real x86 LPC/southbridge IN latency is ~800-1500 ns (>=3 PM Timer ticks). Legacy Windows XP/2003
                // halmacpi.dll (HalpWaitForPmTimerTicks) polls IN 0x608 for 125 ms and permanently disqualifies the
                // PM Timer (falling back to 3s/CPU 1 Hz RTC UIP calibration) if cumulative consecutive-equal reads
                // exceed 1000. On Apple Silicon our ~50-80 ns EL1 path hits >1000 duplicate ticks within 0.1 ms,
                // so when the same vCPU reads the identical 24-bit tick back-to-back we wait until the real 3.579545 MHz
                // clock crosses the next tick (<=279 ns, bounded at 64 CNTVCT ticks / ~2.67 us before falling back).
                if (c->hybrid && n == SVC_IN && c->x[R_S1] == 4ULL) {
                    u32 pm_port = __atomic_load_n(&c0->pmtmr_fast_port, __ATOMIC_RELAXED);
                    // Keep XP's per-CPU HAL calibration on a single clock (the ACPI device
                    // via HC_PORT). Even one bad sample across fast/slow handoffs can
                    // disqualify the timer for every remaining AP. pin[1] is zero until
                    // this vCPU first enters a CPL3 view and stays populated thereafter.
                    if (pm_port != 0u && port == (u16)pm_port && (!is_legacy32() || me->pin[1])) {
                        u32 s1 = __atomic_load_n(&c0->pmtmr_fast_seq, __ATOMIC_ACQUIRE);
                        if (!(s1 & 1u) && __atomic_load_n(&c0->pmtmr_fast_port, __ATOMIC_RELAXED) == (u32)port) {
                            i64 off_ns = c0->pmtmr_fast_offset_ns;
                            u64 expire_ns = c0->pmtmr_fast_expire_ns;
                            u64 floor_tick = c0->pmtmr_fast_floor_tick;
                            __asm__ volatile("dmb ishld" : : : "memory");
                            u32 s2 = __atomic_load_n(&c0->pmtmr_fast_seq, __ATOMIC_RELAXED);
                            if (s1 == s2) {
                                u64 start_cnt = RSR(cntvct_el0);
                                u64 cur_cnt = start_cnt;
                                bool fast_ok = false;
                                u32 out_tick = 0;
                                for (;;) {
                                    u64 raw_ns = (cur_cnt + c->tsc_counter_offset) * 125ULL / 3ULL;
                                    if (raw_ns >= expire_ns)
                                        break;
                                    i64 vns = (i64)raw_ns + off_ns;
                                    u64 tick = 0ULL;
                                    if (vns > 0) {
                                        u64 uv = (u64)vns;
                                        u64 sec = uv / 1000000000ULL;
                                        u64 rem = uv - sec * 1000000000ULL;
                                        tick = sec * 3579545ULL + (rem * 3579545ULL) / 1000000000ULL;
                                    }
                                    if (tick < floor_tick)
                                        tick = floor_tick;
                                    u32 t24 = (u32)(tick & 0xffffffu);
                                    if (!me->pmtmr_last_valid || t24 != me->pmtmr_last_tick) {
                                        me->pmtmr_last_tick = t24;
                                        me->pmtmr_last_valid = 1;
                                        out_tick = t24;
                                        fast_ok = true;
                                        break;
                                    }
                                    cur_cnt = RSR(cntvct_el0);
                                    if (cur_cnt - start_cnt >= 64ULL)
                                        break;
                                    __asm__ volatile("yield");
                                }
                                if (fast_ok) {
                                    c->x[R_S0] = out_tick;
                                    break;
                                }
                            }
                        }
                    }
                }
                c->req_a[0] = c->x[R_S0];
                c->req_a[1] = c->x[R_S1];
                c->req_a[2] = n == SVC_OUT;
                c->req_a[3] = c->x[R_S2];
                if (c->hybrid) // who wrote a port, for the host to report
                    c->req_a[4] = rip_here(c->elr - 4);
                hostcall(HC_PORT);
                if (n == SVC_IN) {
                    c->x[R_S0] = c->req_r[0];
                    if (c->hybrid && c->x[R_S1] == 4ULL) {
                        u32 pm_port = __atomic_load_n(&c0->pmtmr_fast_port, __ATOMIC_RELAXED);
                        if (pm_port != 0u && port == (u16)pm_port) {
                            me->pmtmr_last_tick = (u32)(c->req_r[0] & 0xffffffu);
                            me->pmtmr_last_valid = 1;
                        }
                    }
                }
                break;
            }
            case SVC_LDMXCSR: {
                u32 v = (u32)c->x[R_S0];
                if (c->cr0 & 8) {
                    c->stat_nm++;
                    deliver(7, 0, false, rip_here(c->elr - 4), false);
                    break;
                }
                if (v & 0xFFFF0000u) {
                    x86_gp0();
                    break;
                }
                if ((v & 0x1F80) != 0x1F80)
                    stop(STOP_UNSUPPORTED, rip_here(c->elr - 4), 14, v, 0); // unmasked FP exceptions cannot trap here
                mxcsr_apply(v);
                break;
            }
            case SVC_STMXCSR:
                if (c->cr0 & 8) {
                    c->stat_nm++;
                    deliver(7, 0, false, rip_here(c->elr - 4), false);
                    break;
                }
                c->x[R_S0] = mxcsr_read();
                break;
            case SVC_XSAVE:
                c->x[R_S2] |= 2;
                // fall through
            case SVC_FXSAVE:
                do_fx(true);
                break;
            case SVC_XRSTOR:
                c->x[R_S2] |= 2;
                // fall through
            case SVC_FXRSTOR:
                do_fx(false);
                if (!(c->cr4 & (1ULL << 18)) || !(c->xcr0 & 4ULL))
                    c->avx_active = 0;
                if (!c->avx_active)
                    mon_ymm_zero();
                mon_sync_fp_mode();
                view_switch(cr3_key(c->cr3), view_mode());
                break;
            case SVC_XSETBV: {
                u64 val = (u64)(u32)c->x[2] << 32 | (u32)c->x[0];
                if (!(c->cr4 & (1ULL << 18))) {
                    x86_ud();
                    break;
                }
                if (c->cpl != 0 || (u32)c->x[1] != 0 || !(val & 1ULL) || (val & ~7ULL) || ((val & 4ULL) && !(val & 2ULL))) {
                    x86_gp0();
                    break;
                }
                u32 old_mode = view_mode();
                c->xcr0 = val;
                mon_sync_fp_mode();
                if (view_mode() != old_mode) {
                    u64 next = next_rip_lit();
                    view_switch(cr3_key(c->cr3), view_mode());
                    c->elr = translate_here(next, 0, 0, false);
                }
                break;
            }
            case SVC_X87_FLUSH_D:
                x87_flush_fast_cache();
                break;
            case SVC_X87:
                x87_op();
                break;
            case SVC_AVX_MODE: {
                u64 op = c->x[R_S0];
                if (op == 3) {
                    if (c->cr0 & 0xC) {
                        c->stat_nm++;
                        deliver(7, 0, false, rip_here(c->elr - 4), false);
                        break;
                    }
                    x87_flush_fast_cache();
                    break;
                }
                if (op == 1) {
                    if (!(c->cr4 & (1ULL << 18)) || !(c->xcr0 & 4ULL)) {
                        x86_ud();
                        break;
                    }
                    t2_sync_on_trap();
                    memset(c->ymm_hi, 0, 256);
                    mon_ymm_zero();
                    c->avx_active = 1;
                    mon_sync_fp_mode();
                    view_switch(cr3_key(c->cr3), view_mode());
                    c->elr = translate_here(rip_here(c->elr - 4), 0, 0, false);
                    break;
                }
                if (op == 2) {
                    if (!(c->cr4 & (1ULL << 18)) || !(c->xcr0 & 4ULL))
                        c->avx_active = 0;
                    if (!c->avx_active)
                        mon_ymm_zero();
                    mon_sync_fp_mode();
                    view_switch(cr3_key(c->cr3), view_mode());
                    break;
                }
                memset(c->ymm_hi, 0, 256);
                mon_ymm_zero();
                c->avx_active = 0;
                mon_sync_fp_mode();
                view_switch(cr3_key(c->cr3), view_mode());
                break;
            }
            case SVC_H_SHIFT:
                h_shift();
                break;
            case SVC_H_PCMPISTRI:
                h_pcmpistri();
                break;
            case SVC_H_SHD:
                h_shd();
                break;
            case SVC_H_DIV:
                h_div();
                break;
            case SVC_VM3D_HWVSYNC: {
                // Executes only when EL0 reaches the hook RIP (immune to translate_here retries).
                u64 rip = *lit(c->elr);
                c->req_a[0] = c->view;
                c->req_a[1] = rip;
                c->req_a[5] = c->cr3;
                hostcall(HC_VM3D_HWVSYNC);
                u64 target = c->req_r[0];
                u64 push_rs = c->req_r[1];
                event_delivered = false;
                code_cache_reset = false;
                if (!target) {
                    c->elr = translate_here(rip, 0, 0, true);
                    break;
                }
                if (push_rs) {
                    u64 rs_top = c->rs_top;
                    u64 rs = c->x[R_RS];
                    if (rs_top >= RSTACK_BYTES && rs > rs_top - RSTACK_BYTES + 16ULL && rs <= rs_top) {
                        rs -= 16ULL;
                        u64 *slot = (u64 *)rs;
                        slot[0] = 0ULL;
                        slot[1] = 0ULL;
                        c->x[R_RS] = rs;
                    }
                }
                c->elr = translate_here(target, 0, SVC_LOOKUP_MISS, false);
                break;
            }
            default:
                stop(STOP_UNSUPPORTED, 0, 15, n, c->elr);
        }
    } else if (ec == 0x07) { // defensive fallback: CPACR_EL1.FPEN=3 is permanently on
        c->stat_nm++;
        deliver(7, 0, false, rip_here(c->elr), false);
    } else if (ec == 0x30) { // hardware breakpoint at target x86 boundary
        bp_off();
    } else if (ec == 0x32) { // software step
        if (pt_step_slot)
            shadow_write_finish();
    } else if (ec == 0x20 || ec == 0x22 || ec == 0x26) {
        stop(STOP_MONITOR_FAULT, 0, c->esr, c->far, c->elr); // translated code cannot fetch or align wrong: an engine bug
    } else {
        stop(STOP_MONITOR_FAULT, 0, c->esr, c->far, c->elr);
    }
    // An invalidated block's entry trap relinks the same x86 instruction;
    // it has not executed even if the new ARM PC is an exact x86 boundary.
    // A retryable data abort or internal REP service can also make no progress.
    exit_check(ec == 0x30 || ec == 0x32 || (ec == 0x15 && !page_rep && n != SVC_DEAD && n != SVC_X87_FLUSH_D && n != SVC_VM3D_HWVSYNC), false);
    if (__builtin_expect(c->profile_el1, 0)) {
        u64 dt = RSR(cntvct_el0) - prof_t0;
        if (ec == 0x15) {
            c->prof_svc_ticks[n & 127] += dt;
        } else if (ec == 0x24) {
            u32 k = c->stat_pt_writes != prof_pt ? 0 : c->stat_fills != prof_fill ? 1 :
                    c->stat_mmio + c->stat_mmio_vm != prof_dev ? 2 : 3;
            c->prof_abort_ticks[k] += dt;
            c->prof_abort_n[k]++;
            if (k == 1) {
                u64 far = c->far;
                c->prof_fill_kind[(far >> 47) ? 2 : engine_shared_user_address(far) ? 1 : far < (1ULL << 32) ? 3 : 0]++;
            }
        }
    }
    if (c->profile_el1_ticks) {
        u64 total = RSR(cntvct_el0) - prof_t0;
        u64 hvc_dt = me->hvc_ticks_local - prof_hvc0;
        u64 el1_dt = total > hvc_dt ? (total - hvc_dt) : 0;
        if (ec == 0x24)
            c->stat_el1_sync_dabt_ticks += el1_dt;
        else
            c->stat_el1_sync_svc_ticks += el1_dt;
    }
    mon_x87_prepare_enter();
}

void mon_irq(void) {
    c->irq_ack_gen++;
    u64 prof_t0 = (c->profile_el1_ticks || c->profile_el1) ? RSR(cntvct_el0) : 0;
    u64 prof_hvc0 = c->profile_el1_ticks ? me->hvc_ticks_local : 0;
    me->deopt_synced = false;
    me->t2_synced = false;
    me->trap_pc = c->elr;
    if (me->smc_held)
        __atomic_store_n(&me->smc_held, 0, __ATOMIC_RELEASE);
    // Lockless 4-instruction Tier-2 hot-loop PC sample (zero EL0 instrumentation, zero false sharing).
    u64 sample_pc = c->elr;
    if (sample_pc >= PRIV_VA + OFF_CC && sample_pc < PRIV_VA + OFF_CC2 + CC_SIZE) {
        u32 sh = c->t2_sample_head;
        c->t2_sample_ring[sh & (T2_SAMPLE_RING - 1U)] = sample_pc;
        __atomic_store_n(&c->t2_sample_head, sh + 1U, __ATOMIC_RELEASE);
    }
    // The host raised the virtual IRQ line: a timer expiry, new vectors in the host IRR, an ExtINT, or a request to stop.
    // The timer rearms first, because the host unmasks the virtual timer in this call and an expired compare would fire again.
    // Always exit via HC_IRQ in hybrid mode so Hypervisor.framework drops the level-asserted virtual IRQ line before ERET.
    apic_timer_check();
    hv_stimer_check();
    if (!c->hybrid)
        sync_host_irq(true);
    apic_merge_host();
    exit_check(false, c->hybrid);
    if (__builtin_expect(c->profile_el1, 0)) {
        c->prof_irq_ticks += RSR(cntvct_el0) - prof_t0;
        c->prof_irq_n++;
    }
    if (c->profile_el1_ticks) {
        u64 total = RSR(cntvct_el0) - prof_t0;
        u64 hvc_dt = me->hvc_ticks_local - prof_hvc0;
        c->stat_el1_irq_ticks += total > hvc_dt ? (total - hvc_dt) : 0;
    }
    mon_x87_prepare_enter();
}

void mon_fiq(void) {
    me->deopt_synced = false;
    me->t2_synced = false;
    me->trap_pc = c->elr;
    stop(STOP_MONITOR_FAULT, 0, 0, 0, c->elr);
}

// Set by the host once: runs first, on the initial entry.
void mon_init(void) {
    // Capture entry RIP before view_find()/mon_lock() can issue any hostcall (e.g. HC_YIELD / HC_VIEW_DROP).
    u64 entry = c->req_a[0];
    if (c->compat)
        for (int i = 0; i < 8; i++)
            c->x[i] = (u32)c->x[i];
    zap_why = KILL_RECLAIM;
    me->deopt_synced = false;
    if (c->irq_shadow_rip != entry)
        c->irq_shadow_rip = ~0ULL;
    c->seg_fast_mask = 0;
    me->hw_bp_active = false;
    me->hw_bp_ok = false;
    u64 dfr0 = RSR(id_aa64dfr0_el1);
    if (((dfr0 >> 12) & 0xf) >= 1) {
        WSR(dbgbcr0_el1, 0);
        WSR(dbgbvr0_el1, 0);
        (void)RSR(dbgbvr0_el1);
        me->hw_bp_ok = true;
    }
    WSR(cntkctl_el1, 2); // EL0VCTEN: rdtsc in translated code reads the virtual counter
    u64 *desc_hole = (u64 *)PRIV(OFF_MON_DATA + (1ULL << 19));
    hole_entry_priv = desc_hole[0];
    hole_entry_ram = desc_hole[1];
    if (!((RSR(id_aa64mmfr0_el1) >> 4) & 0xf)) // ASIDBits 0: 8-bit ASIDs (M1..M3)
        asid8 = true;
    View *v = view_find(cr3_key(c->cr3), view_mode());
    __atomic_store_n(&c->view, (u32)(v - views), __ATOMIC_SEQ_CST);
    pic_sync_vcpu_epoch(c->view);
    if (!me->rs_saved[c->view]) // built by another vCPU
        view_rs_prepare(c->view);
    c->x[R_RS] = me->rs_saved[c->view];
    c->rs_top = view_rs_top(c->view);
    c->x[R_HASH] = v->hash_va;
    c->x[R_CTX] = (u64)c;
    WSR(ttbr0_el1, view_ttbr0(v, asid_switch(v)));
    WSR(ttbr1_el1, v->ttbr1);
    __asm__ volatile("isb");
    mxcsr_apply(c->hybrid ? c->resume_mxcsr : 0x1F80);
    if (!cpu_index()) {
        // Measure the FPCR and ISA extensions Hypervisor actually exposes, not the host model.
        // All vCPUs in this VM use that feature set, mxcsr_apply's policy, and AOT mode_bits.
        c->fpcr_merges_scalar = (RSR(S3_3_C4_C4_0) & 4) != 0;
        u64 isar0 = RSR(id_aa64isar0_el1);
        u64 isar1 = RSR(id_aa64isar1_el1);
        u32 feats = 0;
        if (((isar0 >> 44) & 0xFu) >= 1U)
            feats |= ISA_FEAT_DP;
        if (((isar1 >> 52) & 0xFu) >= 1U)
            feats |= ISA_FEAT_I8MM;
        __atomic_store_n(&c->isa_features, feats, __ATOMIC_RELEASE);
    }
    if (!c->hybrid && !c->fcw)
        c->fcw = 0x37F;
    if ((c->cr4 & (1ULL << 18)) && (c->xcr0 & 4ULL) && mon_ymm_hi_nonzero()) {
        c->avx_active = 1;
    } else {
        c->avx_active = 0;
        mon_ymm_zero();
    }
    x87_fast_sync();
    mon_x87_prepare_enter();
    fp_trap_sync();
    hv_drain_host_sync();
    hv_stimer_adopt_from_host();
    c->elr = translate_here(entry, 0, 0, false);
    exit_check(false, false);
    mon_x87_prepare_enter();
    mon_enter_guest();
}

