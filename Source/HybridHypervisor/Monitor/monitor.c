// EL1 monitor. Runs inside the VM beside translated x86 code, which stays at EL0 in both x86 rings: guest kernel code never
// holds EL1, so a wild kernel store cannot reach this monitor's tables. Fast x86 paths (syscall, faults, iret, CR3, page-table
// writes) finish here; only translation misses, devices and unknown MSRs reach the host through mon_hvc.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "engine_abi.h"
#include "compat_segments.h"
#include "monitor-code-fault.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t i64;

register EngineCtx *c __asm__("x18");

void mon_hvc(void);
void mon_fp_save(void *);
void mon_fp_restore(void *);
void mon_t2_read_pool(void *);
void mon_fp_save_all(void *);
void mon_ymm_zero(void);
void mon_enter_guest(void);
_Noreturn void mon_restart(void);

static inline void sysreg_isb(void) { __asm__ volatile("isb"); }
#define RSR(name) ({ u64 v_; __asm__ volatile("mrs %0, " #name : "=r"(v_)); v_; })
#define WSR(name, v) __asm__ volatile("msr " #name ", %0" : : "r"((u64)(v)))

void *memset(void *d, int v, unsigned long n) {
    u8 *p = d;
    while (n--)
        *p++ = (u8)v;
    return d;
}
void bzero(void *d, unsigned long n) {
    memset(d, 0, n);
}
void *memcpy(void *d, const void *s, unsigned long n) {
    u8 *p = d;
    const u8 *q = s;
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
    bool fast_owned;
    bool checked_host_cfg;
} HvFastStimer;

typedef struct {
    bool mon_resync, walk_any_tables, evicting, event_delivered, code_cache_reset, t2_synced;
    u64 trap_pc;
    u32 zap_why, deliver_depth;
    u64 pt_step_slot, *pt_step_pte, pt_step_va;
    u64 note_wait_cr3, note_wait_status;
    u64 rs_saved[MAX_VIEWS]; // where this vCPU's return stack stood when it left each view. 0: not been there yet
    u32 lock_depth, rs_epoch;
    u64 smc_held; // frame + 1: this vCPU's one-off store to a code frame hasn't run yet, so nobody may protect that frame again
    u64 shadow_step_rip;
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
    u8 fx_area[512] __attribute__((aligned(16))); // the x87 save formats, one at a time
    // Per-vCPU 8-slot CPUID cache, invalidated on any non-HC_CPUID hostcall or CR4/XCR0 change.
    struct {
        u64 stamp;
        u32 leaf, sub, r[4];
    } cpuid_seen[8];
    u64 cpuid_stamp, cpuid_cr4, cpuid_xcr0;
    // Per-vCPU SYSENTER/SYSEXIT & 64-bit SYSCALL/SYSRET translation micro-caches, invalidated by ring_tx_epoch / rs_epoch / SVC_DEAD.
    u64 ring_tx_epoch;
    u64 sysenter_site_elr, sysenter_site_rip, sysenter_site_tx_epoch;
    u64 sysenter_eip, sysenter_arm, sysenter_tx_epoch;
    u32 sysenter_view, sysenter_pad;
    u64 sysexit_rip, sysexit_arm, sysexit_tx_epoch;
    u32 sysexit_view, sysexit_pad;
    struct {
        u64 rip, arm, tx_epoch;
        u32 view, pad;
    } syscall_cache[4], sysret_cache[8];
    // Pending Nested Page Fault captured inside guest_read()/guest_write().
    bool npf_pending;
    u64 npf_err;
    u64 npf_gpa;
    // Cached x86 segment attributes/limits for lossless SVM VMLOAD/VMSAVE & VMRUN/VMEXIT.
    u16 svm_seg_attr[6]; // es cs ss ds fs gs
    u16 svm_tr_attr;
    u16 svm_ldtr_attr;
    u32 svm_seg_limit[6];
    // Saved L1 64-bit R8..R15 and XMM8..XMM15 across legacy32 L2 (MON_FP_RES_X87 reuses w8/w9/d8..d15).
    u64 svm_host_r8_15[8];
    u64 svm_host_xmm8_15[8][2];
    bool svm_host_hi_saved;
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
static inline void hostcall(u64 code);
_Noreturn static void stop(u64 reason, u64 rip, u64 a, u64 b, u64 d);
_Noreturn static void svm_vmexit(u64 rip, u64 code, u64 info1, u64 info2, u64 next_rip);
static void shadow_drop_svm_views(u64 target_ncr3, u32 target_asid);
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
static inline void mon_unlock(void) {
    if (smp && me->lock_depth && !--me->lock_depth) {
        u32 site = me->lock_site;
        u64 held = RSR(cntvct_el0) - me->lock_from;
        u32 next_seq = __atomic_load_n(&mon_lock_word, __ATOMIC_RELAXED) + 1u;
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

// ---- AMD-V (SVM) constants & helpers (matching QEMU target/i386/svm.h) ----
#define EFER_SCE                (1ULL << 0)
#define EFER_LME                (1ULL << 8)
#define EFER_LMA                (1ULL << 10)
#define EFER_NXE                (1ULL << 11)
#define EFER_SVME               (1ULL << 12)
#define EFER_FFXSR              (1ULL << 14)
#define EFER_AUTOIBRS           (1ULL << 21)

#define CR0_PE                  (1ULL << 0)
#define CR0_MP                  (1ULL << 1)
#define CR0_EM                  (1ULL << 2)
#define CR0_TS                  (1ULL << 3)
#define CR0_WP                  (1ULL << 16)
#define CR0_NW                  (1ULL << 29)
#define CR0_CD                  (1ULL << 30)
#define CR0_PG                  (1ULL << 31)

#define CR4_PAE                 (1ULL << 5)
#define CR4_PCIDE               (1ULL << 17)
#define CR4_OSXSAVE             (1ULL << 18)
// Unsupported CR4 bits stop rather than half work. VME (bit 0) only affects VM86 mode (which is refused to TCG). MCE, PCE and OSXSAVE ask nothing of this monitor: it raises no machine checks, and rdpmc and the
// xsave family stop anyway, where CR4 is checked by whoever runs them. UMIP (bit 11) and FSGSBASE (bit 16) are enforced natively in EL1/EL0.
#define CR4_OK ((1ULL << 0) | (1ULL << 5) | (1ULL << 7) | (1ULL << 9) | (1ULL << 10) | (1ULL << 11) | (1ULL << 16) | (1ULL << 17) | (1ULL << 20) | (1ULL << 3) | (1ULL << 4) | (1ULL << 2) | (1ULL << 6) | (1ULL << 8) | (1ULL << 18))

#define SVM_EXIT_READ_CR0       0x000ULL
#define SVM_EXIT_WRITE_CR0      0x010ULL
#define SVM_EXIT_READ_DR0       0x020ULL
#define SVM_EXIT_WRITE_DR0      0x030ULL
#define SVM_EXIT_EXCP_BASE      0x040ULL
#define SVM_EXIT_INTR           0x060ULL
#define SVM_EXIT_NMI            0x061ULL
#define SVM_EXIT_SMI            0x062ULL
#define SVM_EXIT_INIT           0x063ULL
#define SVM_EXIT_VINTR          0x064ULL
#define SVM_EXIT_CR0_SEL_WRITE  0x065ULL
#define SVM_EXIT_IDTR_READ      0x066ULL
#define SVM_EXIT_GDTR_READ      0x067ULL
#define SVM_EXIT_LDTR_READ      0x068ULL
#define SVM_EXIT_TR_READ        0x069ULL
#define SVM_EXIT_IDTR_WRITE     0x06AULL
#define SVM_EXIT_GDTR_WRITE     0x06BULL
#define SVM_EXIT_LDTR_WRITE     0x06CULL
#define SVM_EXIT_TR_WRITE       0x06DULL
#define SVM_EXIT_RDTSC          0x06EULL
#define SVM_EXIT_PUSHF          0x070ULL
#define SVM_EXIT_POPF           0x071ULL
#define SVM_EXIT_CPUID          0x072ULL
#define SVM_EXIT_IRET           0x074ULL
#define SVM_EXIT_SWINT          0x075ULL
#define SVM_EXIT_INVD           0x076ULL
#define SVM_EXIT_PAUSE          0x077ULL
#define SVM_EXIT_HLT            0x078ULL
#define SVM_EXIT_INVLPG         0x079ULL
#define SVM_EXIT_INVLPGA        0x07AULL
#define SVM_EXIT_IOIO           0x07BULL
#define SVM_EXIT_MSR            0x07CULL
#define SVM_EXIT_SHUTDOWN       0x07FULL
#define SVM_EXIT_VMRUN          0x080ULL
#define SVM_EXIT_VMMCALL        0x081ULL
#define SVM_EXIT_VMLOAD         0x082ULL
#define SVM_EXIT_VMSAVE         0x083ULL
#define SVM_EXIT_STGI           0x084ULL
#define SVM_EXIT_CLGI           0x085ULL
#define SVM_EXIT_SKINIT         0x086ULL
#define SVM_EXIT_RDTSCP         0x087ULL
#define SVM_EXIT_WBINVD         0x089ULL
#define SVM_EXIT_XSETBV         0x08DULL
#define SVM_EXIT_NPF            0x400ULL
#define SVM_EXIT_ERR            (~0ULL)

#define CPUID_SVM_NRIPSAVE      (1u << 3)
#define CPUID_SVM_DECODEASSIST  (1u << 7)
#define CPUID_SVM_VGIF          (1u << 16)
#define SVM_EVTINJ_VALID        (1u << 31)

#define SVM_NPTEXIT_GPA         (1ULL << 32)
#define SVM_NPTEXIT_GPT         (1ULL << 33)

#define SVM_IOIO_TYPE_MASK      1ULL
#define SVM_IOIO_SZ8            (1ULL << 4)
#define SVM_IOIO_SZ16           (1ULL << 5)
#define SVM_IOIO_SZ32           (1ULL << 6)
#define SVM_IOIO_A16            (1ULL << 7)
#define SVM_IOIO_A32            (1ULL << 8)
#define SVM_IOIO_A64            (1ULL << 9)

#define V_TPR_MASK              0x0Fu
#define V_IRQ_MASK              (1u << 8)
#define V_GIF_MASK              (1u << 9)
#define V_INTR_PRIO_SHIFT       16u
#define V_INTR_PRIO_MASK        (0xFu << 16)
#define V_IGN_TPR_MASK          (1u << 20)
#define V_INTR_MASKING_MASK     (1u << 24)
#define V_GIF_ENABLED_MASK      (1u << 25)
#define V_INTR_VECTOR_SHIFT     24u

// Exact packed VMCB / HSAVE layout matching QEMU target/i386/svm.h byte-for-byte.
typedef struct __attribute__((packed)) {
    u16 selector;
    u16 attrib;
    u32 limit;
    u64 base;
} SvmVmcbSeg;

typedef struct __attribute__((packed)) {
    u16 intercept_cr_read;
    u16 intercept_cr_write;
    u16 intercept_dr_read;
    u16 intercept_dr_write;
    u32 intercept_exceptions;
    u64 intercept;
    u8  reserved_1[44];
    u64 iopm_base_pa;
    u64 msrpm_base_pa;
    u64 tsc_offset;
    u32 asid;
    u8  tlb_ctl;
    u8  reserved_2[3];
    u32 int_ctl;
    u32 int_vector;
    u32 int_state;
    u8  reserved_3[4];
    u64 exit_code;
    u64 exit_info_1;
    u64 exit_info_2;
    u32 exit_int_info;
    u32 exit_int_info_err;
    u64 nested_ctl;
    u8  reserved_4[16];
    u32 event_inj;
    u32 event_inj_err;
    u64 nested_cr3;
    u64 lbr_ctl;
    u32 clean;
    u32 reserved_clean;
    u64 next_rip;
    u8  insn_len;
    u8  insn_bytes[15];
    u8  reserved_5[800];
} SvmVmcbControl;

typedef struct __attribute__((packed)) {
    SvmVmcbSeg es;
    SvmVmcbSeg cs;
    SvmVmcbSeg ss;
    SvmVmcbSeg ds;
    SvmVmcbSeg fs;
    SvmVmcbSeg gs;
    SvmVmcbSeg gdtr;
    SvmVmcbSeg ldtr;
    SvmVmcbSeg idtr;
    SvmVmcbSeg tr;
    u8  reserved_1[43];
    u8  cpl;
    u8  reserved_2[4];
    u64 efer;
    u8  reserved_3[112];
    u64 cr4;
    u64 cr3;
    u64 cr0;
    u64 dr7;
    u64 dr6;
    u64 rflags;
    u64 rip;
    u8  reserved_4[88];
    u64 rsp;
    u8  reserved_5[24];
    u64 rax;
    u64 star;
    u64 lstar;
    u64 cstar;
    u64 sfmask;
    u64 kernel_gs_base;
    u64 sysenter_cs;
    u64 sysenter_esp;
    u64 sysenter_eip;
    u64 cr2;
    u8  reserved_6[32];
    u64 g_pat;
    u64 dbgctl;
    u64 br_from;
    u64 br_to;
    u64 last_excp_from;
    u64 last_excp_to;
} SvmVmcbSave;

typedef struct __attribute__((packed)) {
    SvmVmcbControl control;
    SvmVmcbSave    save;
} SvmVmcb;

_Static_assert(sizeof(SvmVmcbSeg) == 0x10, "SvmVmcbSeg size");
_Static_assert(sizeof(SvmVmcbControl) == 0x400, "SvmVmcbControl size");
_Static_assert(offsetof(SvmVmcbControl, iopm_base_pa) == 0x040, "VMCB iopm_base_pa offset");
_Static_assert(offsetof(SvmVmcbControl, int_ctl) == 0x060, "VMCB int_ctl offset");
_Static_assert(offsetof(SvmVmcbControl, exit_code) == 0x070, "VMCB exit_code offset");
_Static_assert(offsetof(SvmVmcbControl, nested_ctl) == 0x090, "VMCB nested_ctl offset");
_Static_assert(offsetof(SvmVmcbControl, event_inj) == 0x0A8, "VMCB event_inj offset");
_Static_assert(offsetof(SvmVmcbControl, nested_cr3) == 0x0B0, "VMCB nested_cr3 offset");
_Static_assert(offsetof(SvmVmcbControl, lbr_ctl) == 0x0B8, "VMCB lbr_ctl offset");
_Static_assert(offsetof(SvmVmcbControl, clean) == 0x0C0, "VMCB clean offset");
_Static_assert(offsetof(SvmVmcbControl, next_rip) == 0x0C8, "VMCB next_rip offset");
_Static_assert(offsetof(SvmVmcbControl, insn_len) == 0x0D0, "VMCB insn_len offset");
_Static_assert(offsetof(SvmVmcbSave, cpl) == 0x0CB, "VMCB save.cpl offset");
_Static_assert(offsetof(SvmVmcbSave, efer) == 0x0D0, "VMCB save.efer offset");
_Static_assert(offsetof(SvmVmcbSave, cr4) == 0x148, "VMCB save.cr4 offset");
_Static_assert(offsetof(SvmVmcbSave, cr3) == 0x150, "VMCB save.cr3 offset");
_Static_assert(offsetof(SvmVmcbSave, cr0) == 0x158, "VMCB save.cr0 offset");
_Static_assert(offsetof(SvmVmcbSave, dr7) == 0x160, "VMCB save.dr7 offset");
_Static_assert(offsetof(SvmVmcbSave, dr6) == 0x168, "VMCB save.dr6 offset");
_Static_assert(offsetof(SvmVmcbSave, rflags) == 0x170, "VMCB save.rflags offset");
_Static_assert(offsetof(SvmVmcbSave, rip) == 0x178, "VMCB save.rip offset");
_Static_assert(offsetof(SvmVmcbSave, rsp) == 0x1D8, "VMCB save.rsp offset");
_Static_assert(offsetof(SvmVmcbSave, rax) == 0x1F8, "VMCB save.rax offset");
_Static_assert(offsetof(SvmVmcbSave, star) == 0x200, "VMCB save.star offset");
_Static_assert(offsetof(SvmVmcbSave, kernel_gs_base) == 0x220, "VMCB save.kernel_gs_base offset");
_Static_assert(offsetof(SvmVmcbSave, cr2) == 0x240, "VMCB save.cr2 offset");
_Static_assert(offsetof(SvmVmcbSave, g_pat) == 0x268, "VMCB save.g_pat offset");
_Static_assert(offsetof(SvmVmcb, save) == 0x400, "VMCB save offset");
_Static_assert(sizeof(SvmVmcb) <= 4096, "SvmVmcb fits in one 4 KiB page");

static inline u16 svm_desc_to_attrib(u64 d) {
    u32 flags = (u32)(d >> 32);
    return (u16)(((flags >> 8) & 0xFFu) | ((flags >> 12) & 0x0F00u));
}
static inline u32 svm_attrib_to_flags(u16 attrib) {
    return (((u32)attrib & 0xFFu) << 8) | (((u32)attrib & 0x0F00u) << 12);
}
static inline u64 svm_canon48(u64 v) {
    return (u64)(((i64)(v << 16)) >> 16);
}
static inline bool svm_exit_has_nrip(u64 exit_code) {
    switch (exit_code) {
        case SVM_EXIT_INTR:
        case SVM_EXIT_NMI:
        case SVM_EXIT_SMI:
        case SVM_EXIT_INIT:
        case SVM_EXIT_VINTR:
        case SVM_EXIT_SHUTDOWN:
        case SVM_EXIT_NPF:
        case SVM_EXIT_ERR:
            return false;
        default:
            if (exit_code >= SVM_EXIT_EXCP_BASE && exit_code <= SVM_EXIT_EXCP_BASE + 31ULL)
                return exit_code == SVM_EXIT_EXCP_BASE + 3ULL ||
                       exit_code == SVM_EXIT_EXCP_BASE + 4ULL;
            return true;
    }
}

static inline bool svm_in_guest(void) { return (c->svm_flags & SVM_F_IN_GUEST) != 0; }
static inline bool svm_npt_on(void) { return (c->svm_flags & (SVM_F_IN_GUEST | SVM_F_NPT_EN)) == (SVM_F_IN_GUEST | SVM_F_NPT_EN); }
static inline bool svm_intercept_bit(u32 exit_code) {
    return exit_code >= 0x60u && exit_code < 0xA0u &&
           ((c->svm_intercept & (1ULL << (exit_code - 0x60u))) != 0);
}
static inline u64 svm_ncr3_key(void) {
    if (!svm_npt_on())
        return 0ULL;
    u64 base = (c->svm_flags & SVM_F_HOST_PAE32) ? (c->svm_nested_cr3 & 0xffffffe0ULL)
                                                 : (c->svm_nested_cr3 & X_ADDR);
    return base | 1ULL; // bit 0 tags active NPT view (non-zero even if base == 0)
}
static inline bool svm_virq_ready(void) {
    if (!svm_in_guest() || !(c->svm_int_ctl & V_IRQ_MASK) || !(c->svm_flags & SVM_F_GIF))
        return false;
    if ((c->svm_int_ctl & V_GIF_ENABLED_MASK) && !(c->svm_flags & SVM_F_VGIF))
        return false;
    if (c->svm_int_ctl & V_IGN_TPR_MASK)
        return true;
    return (((c->svm_int_ctl >> V_INTR_PRIO_SHIFT) & 0xFu) > (c->svm_int_ctl & V_TPR_MASK));
}

// ---- Views: an x86 address space seen from one privilege level ----
typedef struct {
    u64 cr3; // masked: table address (L2 CR3 when ncr3 != 0, or 0 for unpaged NPT)
    u64 ncr3; // 0 for L1 views; svm_ncr3_key() for SVM NPT views
    u32 cpl, valid; // cpl: view_mode() bits (CPL | compat<<2 | leg32<<3 | pae32<<4 | avx<<5 | svm<<6 | unpaged_npt<<7)
    u32 svm_asid, pad_svm;
    u32 sees_shared, pad_shared; // sees_shared: its lookup table may hold blocks of a shared domain
    u64 root0, root1; // VA of shadow roots
    u64 ttbr0, ttbr1;
    u64 hash_va;
    u64 last_used;
    u32 keeper, ring_peer; // ring_peer: 1-based View index for same-CR3 opposite-ring peer (0 = unset)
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
static inline bool is_direct(u64 gpa) { return gpa < PRIV_IPA && (page_info[gpa >> 12] & PI_DIRECT); }
static inline bool svm_page_is_plain_ram(u64 pa) {
    if ((pa & 0xFFFULL) != 0ULL || pa >= c->ram_size || c->ram_size - pa < 4096ULL)
        return false;
    u8 pi = __atomic_load_n(&page_info[pa >> 12], __ATOMIC_ACQUIRE);
    return (pi & PI_RAM) != 0 && (pi & (PI_CODE | PI_PT | PI_NPT)) == 0;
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
static inline u32 view_asid(u32 v) { return v + 1; }

// ---- x86 mode helpers ----
static inline bool is_legacy32(void) { return !(c->efer & (1ULL << 10)); } // MSR_EFER.LMA == 0
static inline bool is_pae32(void) { return is_legacy32() && (c->cr4 & (1ULL << 5)); }
static inline bool is_nonpae32(void) { return is_legacy32() && !(c->cr4 & (1ULL << 5)); }

// ---- x86 page walk ----
typedef struct {
    bool ok;
    u8 walk_mode; // 0=long64, 1=pae32, 2=nonpae32, 3=unpaged_npt
    u32 fault_err; // x86 page-fault error code when !ok
    u64 gpa; // of the addressed byte (always L1 GPA)
    u64 *leaf; // alias pointer to the leaf entry
    u64 *chain[4]; // alias pointers to the entries used, chain[3] is the PML4E
    u64 read[4]; // what each held
    int leaf_level;
    bool user, write, nx; // effective permissions
    bool dirty;
    // Stage 2A SVM / Nested Paging fields:
    bool is_npf; // true when !ok due to NPT fault (must trigger SVM_EXIT_NPF, never L2 #PF)
    bool is_svm_npt; // true when walk traversed 2-stage NPT
    u64 npf_err; // exit_info_1 (PF error bits | SVM_NPTEXIT_GPA or SVM_NPTEXIT_GPT)
    u64 npf_gpa; // exit_info_2 (faulting L2 GPA)
    u64 tables[4]; // L1 GPA (4 KiB aligned, or ~0ULL) of L2 page table frame at each level 0..3
    u32 npt_frame_cnt; // count of L1 NPT table frames traversed (<= 20)
    u64 npt_frames[20]; // L1 frame numbers (>> 12) of all NPT tables walked
} Walk;

typedef struct {
    bool ok;
    u64 l1_gpa;
    bool write;
    bool nx;
    bool dirty;
    u32 leaf_shift;
    u64 npf_err;
    u64 npf_gpa;
    u32 npt_count;
    u64 npt_frames[4];
} NptWalk;

static inline void walk_add_npt_frames(Walk *w, const NptWalk *nw) {
    for (u32 i = 0; i < nw->npt_count; i++) {
        u64 fr = nw->npt_frames[i];
        bool dup = false;
        for (u32 j = 0; j < w->npt_frame_cnt; j++) {
            if (w->npt_frames[j] == fr) {
                dup = true;
                break;
            }
        }
        if (!dup && w->npt_frame_cnt < 20u)
            w->npt_frames[w->npt_frame_cnt++] = fr;
    }
}

// AMD SVM Stage-2 Nested Page Table walk (supports 64-bit 4-level NPT and 32-bit PAE 3-level NPT).
// Matches AMD APM Vol 2 §15.25 & QEMU target/i386/tcg/system/excp_helper.c.
static bool npt_walk(u64 ncr3, u64 l2_gpa, u32 access, bool set_ad, bool is_gpt, NptWalk *out) {
    bool host_pae32 = (c->svm_flags & SVM_F_HOST_PAE32) != 0;
    bool host_nxe = (c->svm_flags & SVM_F_HOST_NXE) != 0;
    u32 eff_access = is_gpt ? (2u | 4u) : ((access & (2u | 16u)) | 4u);
    if (!host_nxe)
        eff_access &= ~16u;
    u64 stage2_tag = is_gpt ? SVM_NPTEXIT_GPT : SVM_NPTEXIT_GPA;
    if (host_pae32)
        l2_gpa = (u32)l2_gpa;

    for (u32 attempt = 0; attempt < 32u; attempt++) {
        *out = (NptWalk){0};
        out->npf_gpa = l2_gpa;

        if (!host_pae32 && l2_gpa >= (1ULL << 48)) {
            out->npf_err = (u64)eff_access | stage2_tag;
            return false;
        }

        u64 table;
        int start_level;
        if (host_pae32) {
            u64 pdpt_base = ncr3 & 0xffffffe0ULL;
            if (!is_ram(pdpt_base)) {
                out->npf_err = (u64)eff_access | stage2_tag;
                return false;
            }
            out->npt_frames[out->npt_count++] = pdpt_base >> 12;
            u64 *ep2 = (u64 *)RAM(pdpt_base + ((l2_gpa >> 30) & 3u) * 8u);
            u64 pdpte = __atomic_load_n(ep2, __ATOMIC_ACQUIRE);
            if (!(pdpte & X_P)) {
                out->npf_err = (u64)eff_access | stage2_tag;
                return false;
            }
            if (pdpte & 0xFFF00000000001E6ULL) {
                out->npf_err = (u64)(eff_access | 1u | 8u) | stage2_tag;
                return false;
            }
            table = pdpte & X_ADDR;
            start_level = 1;
        } else {
            table = ncr3 & X_ADDR;
            start_level = 3;
        }

        u64 *chain[4] = {0, 0, 0, 0};
        u64 read[4] = {0, 0, 0, 0};
        bool user = true, write = true, nx = false;
        bool retry_ad = false;

        for (int level = start_level; level >= 0; level--) {
            if (!is_ram(table)) {
                out->npf_err = (u64)eff_access | stage2_tag;
                return false;
            }
            out->npt_frames[out->npt_count++] = table >> 12;
            u64 *ep = (u64 *)RAM(table + ((l2_gpa >> (12 + 9 * level)) & 0x1ffu) * 8u);
            u64 e = __atomic_load_n(ep, __ATOMIC_ACQUIRE);
            chain[level] = ep;
            read[level] = e;
            if (!(e & X_P)) {
                out->npf_err = (u64)eff_access | stage2_tag;
                return false;
            }
            // Bits 62:52 are software-available/ignored (used by Microsoft hvax64.exe for
            // SLAT/NPT metadata); only bits 51:40 (above 40-bit MAXPHYADDR) are reserved.
            if ((!host_nxe && (e & X_NX)) || (e & 0x000FFF0000000000ULL) || (level == 3 && (e & X_PS))) {
                out->npf_err = (u64)(eff_access | 1u | 8u) | stage2_tag;
                return false;
            }
            user = user && ((e & X_US) != 0);
            write = write && ((e & X_RW) != 0);
            if (host_nxe && (e & X_NX))
                nx = true;

            if (level == 0 || (level < 3 && (e & X_PS))) {
                u32 shift = 12u + 9u * (u32)level;
                u64 size = 1ULL << shift;
                u64 mask = size - 1ULL;
                if (level > 0 && (e & X_ADDR & mask & ~(1ULL << 12))) {
                    out->npf_err = (u64)(eff_access | 1u | 8u) | stage2_tag;
                    return false;
                }
                if (!user || ((eff_access & 2u) && !write) || ((eff_access & 16u) && nx)) {
                    out->npf_err = (u64)(eff_access | 1u) | stage2_tag;
                    return false;
                }
                bool dirty = (e & X_D) != 0;
                if (set_ad) {
                    for (int l = start_level; l >= level; l--) {
                        u64 cur = read[l];
                        u64 want = cur | X_A | ((l == level && (eff_access & 2u)) ? X_D : 0ULL);
                        if (want != cur) {
                            if (!__atomic_compare_exchange_n(chain[l], &cur, want, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
                                retry_ad = true;
                                break;
                            }
                            read[l] = want;
                        }
                    }
                    if (retry_ad)
                        break;
                    dirty = dirty || ((eff_access & 2u) != 0);
                }
                u64 base = level ? (e & X_ADDR & ~mask & ~(1ULL << 12)) : (e & X_ADDR);
                out->ok = true;
                out->l1_gpa = base | (l2_gpa & mask);
                out->write = write;
                out->nx = nx;
                out->dirty = dirty;
                out->leaf_shift = shift;
                return true;
            }
            table = e & X_ADDR;
        }
        if (!retry_ad)
            break;
    }
    out->ok = false;
    out->npf_err = (u64)eff_access | stage2_tag;
    return false;
}

static inline bool canonical(u64 va) { return (u64)((i64)(va << 16) >> 16) == va; }

// Permission logic mirrors the SDM for CR0.WP=1 (enforced at CR0 writes) without SMAP (not advertised, stopped at CR4 writes).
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
        u64 *ep2 = (u64 *)RAM(pdpt + ((va >> 30) & 3u) * 8u);
        u64 pdpte = *ep2;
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
        u64 *ep = (u64 *)RAM(table + ((va >> (12 + 9 * level)) & 0x1ff) * 8);
        u64 e = *ep;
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
                    u64 want = w.read[l] | X_A | (l == level && (access & 2) ? X_D : 0);
                    if (want != w.read[l] && !__atomic_compare_exchange_n(w.chain[l], &w.read[l], want, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                        return x86_walk_mode(cr3, va, access, set_ad, 0);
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

// 2-Stage SVM walker: translates L2 VA -> L2 GPA (with every L2 PT read/update through NPT) -> L1 GPA via NPT.
// mode: 0=long64, 1=pae32, 2=nonpae32, 3=unpaged_npt (CR0.PG=0 with NPT enabled).
static Walk x86_walk_svm(u64 cr3, u64 ncr3, u64 va, u32 access, bool set_ad, u8 mode) {
    Walk w = {0};
    w.walk_mode = mode;
    w.is_svm_npt = true;
    w.tables[0] = w.tables[1] = w.tables[2] = w.tables[3] = ~0ULL;

    if (mode == 3u) {
        u64 l2_gpa = (c->efer & (1ULL << 10)) ? va : (u32)va;
        NptWalk nw;
        if (!npt_walk(ncr3, l2_gpa, access, set_ad, false, &nw)) {
            w.ok = false;
            w.is_npf = true;
            w.npf_err = nw.npf_err;
            w.npf_gpa = nw.npf_gpa;
            return w;
        }
        walk_add_npt_frames(&w, &nw);
        w.ok = true;
        w.gpa = nw.l1_gpa;
        w.write = nw.write;
        w.user = true;
        w.nx = nw.nx;
        w.dirty = nw.dirty;
        w.leaf_level = 0;
        return w;
    }

    for (u32 attempt = 0; attempt < 32u; attempt++) {
        w = (Walk){0};
        w.walk_mode = mode;
        w.is_svm_npt = true;
        w.tables[0] = w.tables[1] = w.tables[2] = w.tables[3] = ~0ULL;
        w.user = true;
        w.write = true;
        w.fault_err = access & (2u | 4u | 16u);
        bool retry_ad = false;

        if (mode == 1u) {
            // 32-bit PAE L2 on NPT
            va = (u32)va;
            bool nxe = (c->efer & (1ULL << 11)) != 0;
            if (!nxe && !(c->cr4 & (1ULL << 20)))
                w.fault_err &= ~16u;
            u64 pdpt_l2 = (cr3 & 0xffffffe0ULL) + ((va >> 30) & 3u) * 8u;
            NptWalk nw;
            if (!npt_walk(ncr3, pdpt_l2, 2u | 4u, set_ad, true, &nw)) {
                w.is_npf = true;
                w.npf_err = nw.npf_err;
                w.npf_gpa = nw.npf_gpa;
                return w;
            }
            walk_add_npt_frames(&w, &nw);
            if (!is_ram(nw.l1_gpa)) {
                if (walk_any_tables)
                    return w;
                stop(STOP_UNSUPPORTED, 0, 1, nw.l1_gpa, va);
            }
            w.tables[2] = nw.l1_gpa & ~0xfffULL;
            u64 *ep2 = (u64 *)RAM(nw.l1_gpa);
            u64 pdpte = __atomic_load_n(ep2, __ATOMIC_ACQUIRE);
            w.chain[3] = NULL;
            w.read[3] = X_P | X_RW | X_US;
            w.chain[2] = ep2;
            w.read[2] = pdpte;
            if (!(pdpte & X_P))
                return w;
            u64 table_l2 = pdpte & X_ADDR;
            for (int level = 1; level >= 0; level--) {
                u64 ent_l2 = table_l2 + ((va >> (12 + 9 * level)) & 0x1ffu) * 8u;
                if (!npt_walk(ncr3, ent_l2, 2u | 4u, set_ad, true, &nw)) {
                    w.is_npf = true;
                    w.npf_err = nw.npf_err;
                    w.npf_gpa = nw.npf_gpa;
                    return w;
                }
                walk_add_npt_frames(&w, &nw);
                if (!is_ram(nw.l1_gpa)) {
                    if (walk_any_tables)
                        return w;
                    stop(STOP_UNSUPPORTED, 0, 1, nw.l1_gpa, va);
                }
                w.tables[level] = nw.l1_gpa & ~0xfffULL;
                u64 *ep = (u64 *)RAM(nw.l1_gpa);
                u64 e = __atomic_load_n(ep, __ATOMIC_ACQUIRE);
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
                    u64 l2_gpa = base | (va & (size - 1));
                    w.leaf = ep;
                    w.leaf_level = level;
                    w.dirty = (e & X_D) != 0;
                    w.fault_err |= 1u;
                    if (!(access & 4u) && !(c->cr0 & (1ULL << 16)))
                        w.write = true;
                    if ((access & 4u) && !w.user)
                        return w;
                    if ((access & 2u) && !w.write)
                        return w;
                    if ((access & 16u) && w.nx)
                        return w;
                    if ((access & 16u) && !(access & 4u) && w.user && (c->cr4 & (1ULL << 20)))
                        return w;
                    if (set_ad) {
                        for (int l = 1; l >= level; l--) {
                            u64 cur = w.read[l];
                            u64 want = cur | X_A | ((l == level && (access & 2u)) ? X_D : 0ULL);
                            if (want != cur) {
                                if (!__atomic_compare_exchange_n(w.chain[l], &cur, want, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
                                    retry_ad = true;
                                    break;
                                }
                                w.read[l] = want;
                            }
                        }
                        if (retry_ad)
                            break;
                        w.dirty = w.dirty || ((access & 2u) != 0);
                    }
                    NptWalk nwf;
                    if (!npt_walk(ncr3, l2_gpa, access, set_ad, false, &nwf)) {
                        w.is_npf = true;
                        w.npf_err = nwf.npf_err;
                        w.npf_gpa = nwf.npf_gpa;
                        return w;
                    }
                    walk_add_npt_frames(&w, &nwf);
                    w.gpa = nwf.l1_gpa;
                    w.write = w.write && nwf.write;
                    w.nx = w.nx || nwf.nx;
                    w.dirty = w.dirty && nwf.dirty;
                    w.ok = true;
                    return w;
                }
                table_l2 = e & X_ADDR;
            }
            if (retry_ad)
                continue;
            return w;
        }

        if (mode == 2u) {
            // 32-bit non-PAE L2 on NPT
            va = (u32)va;
            if (!(c->cr4 & (1ULL << 20)))
                w.fault_err &= ~16u;
            w.chain[3] = NULL;
            w.read[3] = X_P | X_RW | X_US;
            w.chain[2] = NULL;
            w.read[2] = X_P | X_RW | X_US;
            u64 pd_l2 = (cr3 & 0xfffff000ULL) + ((va >> 22) & 0x3ffu) * 4u;
            NptWalk nw;
            if (!npt_walk(ncr3, pd_l2, 2u | 4u, set_ad, true, &nw)) {
                w.is_npf = true;
                w.npf_err = nw.npf_err;
                w.npf_gpa = nw.npf_gpa;
                return w;
            }
            walk_add_npt_frames(&w, &nw);
            if (!is_ram(nw.l1_gpa)) {
                if (walk_any_tables)
                    return w;
                stop(STOP_UNSUPPORTED, 0, 1, nw.l1_gpa, va);
            }
            w.tables[1] = nw.l1_gpa & ~0xfffULL;
            u32 *ep1 = (u32 *)RAM(nw.l1_gpa);
            u32 pde = __atomic_load_n(ep1, __ATOMIC_ACQUIRE);
            w.chain[1] = (u64 *)ep1;
            w.read[1] = (u64)pde;
            if (!(pde & X_P))
                return w;
            w.user = (pde & X_US) != 0;
            w.write = (pde & X_RW) != 0;
            if ((c->cr4 & (1ULL << 4)) && (pde & X_PS)) {
                u64 base = (u64)(pde & 0xffc00000u) | (((u64)(pde >> 13) & 0xffu) << 32);
                u64 l2_gpa = base | (va & 0x3fffffu);
                w.leaf = (u64 *)ep1;
                w.leaf_level = 1;
                w.dirty = (pde & X_D) != 0;
                w.fault_err |= 1u;
                if (!(access & 4u) && !(c->cr0 & (1ULL << 16)))
                    w.write = true;
                if ((access & 4u) && !w.user)
                    return w;
                if ((access & 2u) && !w.write)
                    return w;
                if ((access & 16u) && !(access & 4u) && w.user && (c->cr4 & (1ULL << 20)))
                    return w;
                if (set_ad) {
                    u32 cur1 = pde;
                    u32 want1 = cur1 | (u32)X_A | ((access & 2u) ? (u32)X_D : 0u);
                    if (want1 != cur1) {
                        if (!__atomic_compare_exchange_n(ep1, &cur1, want1, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                            continue;
                        w.read[1] = (u64)want1;
                    }
                    w.dirty = w.dirty || ((access & 2u) != 0);
                }
                NptWalk nwf;
                if (!npt_walk(ncr3, l2_gpa, access, set_ad, false, &nwf)) {
                    w.is_npf = true;
                    w.npf_err = nwf.npf_err;
                    w.npf_gpa = nwf.npf_gpa;
                    return w;
                }
                walk_add_npt_frames(&w, &nwf);
                w.gpa = nwf.l1_gpa;
                w.write = w.write && nwf.write;
                w.nx = nwf.nx;
                w.dirty = w.dirty && nwf.dirty;
                w.ok = true;
                return w;
            }
            u64 pt_l2 = (u64)(pde & 0xfffff000u) + ((va >> 12) & 0x3ffu) * 4u;
            if (!npt_walk(ncr3, pt_l2, 2u | 4u, set_ad, true, &nw)) {
                w.is_npf = true;
                w.npf_err = nw.npf_err;
                w.npf_gpa = nw.npf_gpa;
                return w;
            }
            walk_add_npt_frames(&w, &nw);
            if (!is_ram(nw.l1_gpa)) {
                if (walk_any_tables)
                    return w;
                stop(STOP_UNSUPPORTED, 0, 1, nw.l1_gpa, va);
            }
            w.tables[0] = nw.l1_gpa & ~0xfffULL;
            u32 *ep0 = (u32 *)RAM(nw.l1_gpa);
            u32 pte = __atomic_load_n(ep0, __ATOMIC_ACQUIRE);
            w.chain[0] = (u64 *)ep0;
            w.read[0] = (u64)pte;
            if (!(pte & X_P))
                return w;
            w.user = w.user && (pte & X_US);
            w.write = w.write && (pte & X_RW);
            u64 l2_gpa = (u64)(pte & 0xfffff000u) | (va & 0xfffu);
            w.leaf = (u64 *)ep0;
            w.leaf_level = 0;
            w.dirty = (pte & X_D) != 0;
            w.fault_err |= 1u;
            if (!(access & 4u) && !(c->cr0 & (1ULL << 16)))
                w.write = true;
            if ((access & 4u) && !w.user)
                return w;
            if ((access & 2u) && !w.write)
                return w;
            if ((access & 16u) && !(access & 4u) && w.user && (c->cr4 & (1ULL << 20)))
                return w;
            if (set_ad) {
                u32 cur1 = pde, want1 = cur1 | (u32)X_A;
                if (want1 != cur1) {
                    if (!__atomic_compare_exchange_n(ep1, &cur1, want1, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                        continue;
                    w.read[1] = (u64)want1;
                }
                u32 cur0 = pte, want0 = cur0 | (u32)X_A | ((access & 2u) ? (u32)X_D : 0u);
                if (want0 != cur0) {
                    if (!__atomic_compare_exchange_n(ep0, &cur0, want0, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                        continue;
                    w.read[0] = (u64)want0;
                }
                w.dirty = w.dirty || ((access & 2u) != 0);
            }
            NptWalk nwf;
            if (!npt_walk(ncr3, l2_gpa, access, set_ad, false, &nwf)) {
                w.is_npf = true;
                w.npf_err = nwf.npf_err;
                w.npf_gpa = nwf.npf_gpa;
                return w;
            }
            walk_add_npt_frames(&w, &nwf);
            w.gpa = nwf.l1_gpa;
            w.write = w.write && nwf.write;
            w.nx = nwf.nx;
            w.dirty = w.dirty && nwf.dirty;
            w.ok = true;
            return w;
        }

        // 64-bit 4-level long mode L2 on NPT
        if (!canonical(va)) {
            w.fault_err = ~0u; // #GP, not #PF or NPF
            return w;
        }
        bool nxe = (c->efer & (1ULL << 11)) != 0;
        if (!nxe && !(c->cr4 & (1ULL << 20)))
            w.fault_err &= ~16u;
        u64 table_l2 = cr3 & X_ADDR;
        for (int level = 3; level >= 0; level--) {
            u64 ent_l2 = table_l2 + ((va >> (12 + 9 * level)) & 0x1ffu) * 8u;
            NptWalk nw;
            if (!npt_walk(ncr3, ent_l2, 2u | 4u, set_ad, true, &nw)) {
                w.is_npf = true;
                w.npf_err = nw.npf_err;
                w.npf_gpa = nw.npf_gpa;
                return w;
            }
            walk_add_npt_frames(&w, &nw);
            if (!is_ram(nw.l1_gpa)) {
                if (walk_any_tables)
                    return w;
                stop(STOP_UNSUPPORTED, 0, 1, nw.l1_gpa, va);
            }
            w.tables[level] = nw.l1_gpa & ~0xfffULL;
            u64 *ep = (u64 *)RAM(nw.l1_gpa);
            u64 e = __atomic_load_n(ep, __ATOMIC_ACQUIRE);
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
                u64 l2_gpa = base | (va & (size - 1));
                w.leaf = ep;
                w.leaf_level = level;
                w.dirty = (e & X_D) != 0;
                w.fault_err |= 1u;
                if (!(access & 4u) && !(c->cr0 & (1ULL << 16)))
                    w.write = true;
                if ((access & 4u) && !w.user)
                    return w;
                if ((access & 2u) && !w.write)
                    return w;
                if ((access & 16u) && w.nx)
                    return w;
                if ((access & 16u) && !(access & 4u) && w.user && (c->cr4 & (1ULL << 20)))
                    return w;
                if (set_ad) {
                    for (int l = 3; l >= level; l--) {
                        u64 cur = w.read[l];
                        u64 want = cur | X_A | ((l == level && (access & 2u)) ? X_D : 0ULL);
                        if (want != cur) {
                            if (!__atomic_compare_exchange_n(w.chain[l], &cur, want, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
                                retry_ad = true;
                                break;
                            }
                            w.read[l] = want;
                        }
                    }
                    if (retry_ad)
                        break;
                    w.dirty = w.dirty || ((access & 2u) != 0);
                }
                NptWalk nwf;
                if (!npt_walk(ncr3, l2_gpa, access, set_ad, false, &nwf)) {
                    w.is_npf = true;
                    w.npf_err = nwf.npf_err;
                    w.npf_gpa = nwf.npf_gpa;
                    return w;
                }
                walk_add_npt_frames(&w, &nwf);
                w.gpa = nwf.l1_gpa;
                w.write = w.write && nwf.write;
                w.nx = w.nx || nwf.nx;
                w.dirty = w.dirty && nwf.dirty;
                w.ok = true;
                return w;
            }
            table_l2 = e & X_ADDR;
        }
        if (!retry_ad)
            break;
    }
    return w;
}

static inline Walk x86_walk(u64 cr3, u64 va, u32 access, bool set_ad) {
    if (svm_npt_on()) {
        u8 mode = !(c->cr0 & (1ULL << 31)) ? 3u : (is_legacy32() ? (is_pae32() ? 1u : 2u) : 0u);
        return x86_walk_svm(cr3, c->svm_nested_cr3, va, access, set_ad, mode);
    }
    u8 mode = is_legacy32() ? (is_pae32() ? 1u : 2u) : 0u;
    return x86_walk_mode(cr3, va, access, set_ad, mode);
}

// Guest memory through the walker, for frames and descriptor tables. Returns false on a fault.
// Sets me->npf_pending if the fault was a Stage-2 Nested Page Fault so callers exit with SVM_EXIT_NPF.
static bool guest_read(u64 va, void *out, u32 n, u32 access) {
    u8 *o = out;
    me->npf_pending = false;
    while (n) {
        Walk w = x86_walk(c->cr3, va, access, true);
        if (!w.ok || !is_ram(w.gpa)) {
            if (!w.ok && w.is_npf) {
                me->npf_pending = true;
                me->npf_err = w.npf_err;
                me->npf_gpa = w.npf_gpa;
            }
            return false;
        }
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
    me->npf_pending = false;
    while (n) {
        Walk w = x86_walk(c->cr3, va, access | 2, true);
        if (!w.ok || !is_ram(w.gpa)) {
            if (!w.ok && w.is_npf) {
                me->npf_pending = true;
                me->npf_err = w.npf_err;
                me->npf_gpa = w.npf_gpa;
            }
            return false;
        }
        if (__atomic_load_n(&page_info[w.gpa >> 12], __ATOMIC_ACQUIRE) & PI_NPT) {
            mon_lock();
            shadow_drop_svm_views(0ULL, 0u);
            mon_unlock();
        }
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
static inline bool rmap_slab_enabled(void) {
    return smp && !c->global_mon_lock;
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
        } else if (rmap_next < RMAP_NODES) {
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
    if (rmap_slab_enabled()) {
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
    rmap_nodes[node].next = rmap_free;
    rmap_free = node;
    rmap_free_count++;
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
        stop(STOP_SHADOW_FULL, 0, 2, 0, 0);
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
        stop(STOP_SHADOW_FULL, 0, 2, 0, 0);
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

static u64 rip_of_pc(u64 pc, bool *exact, bool *found) {
    if (in_rep_stub(pc)) { // inside a rep instruction, called from its block; the loop heads are boundaries
        bool e;
        u64 s = stubs_of(pc), rip = rip_of_pc(c->x[R_LR] - 4, &e, found);
        *exact = pc == s + STUB_OFF_REP_MOVS_HEAD || pc == s + STUB_OFF_REP_STOS_HEAD ||
                 pc == s + STUB_OFF_REP_PAGE_MOVS_HEAD || pc == s + STUB_OFF_REP_PAGE_STOS_HEAD;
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
    return b->rip + m[best].rip_off;
}

static u64 rip_here(u64 pc) {
    bool e, f;
    u64 rip = rip_of_pc(pc, &e, &f);
    if (!f)
        stop(STOP_MONITOR_FAULT, 0, c->esr, c->far, pc);
    return rip;
}

// Next x86 RIP after the instruction at ARM pc (for SVM NRIPSAVE / IOIO exit_info_2).
// Relies on PcMap entries (and the {0xFFFF, end_rip - rip} sentinel appended for SVM blocks).
static u64 next_rip_of_pc(u64 pc) {
    if (in_rep_stub(pc))
        pc = c->x[R_LR] - 4;
    BlockEntry *b = find_block(pc);
    if (!b || !b->map_count)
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
    u16 cur_off = m[best].rip_off;
    for (u32 j = best + 1u; j < b->map_count; j++) {
        if (m[j].rip_off != cur_off) {
            u64 nrip = b->rip + m[j].rip_off;
            if (c->compat || is_legacy32())
                nrip = (u32)nrip;
            return nrip;
        }
    }
    return 0;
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
    if (in_body && tm->ymm_wr_mask) {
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
    if (tm->borrow_cnt) {
        if (!fp_loaded) {
            mon_fp_save(fp);
            fp_loaded = true;
        }
        for (u32 j = 0; j < tm->borrow_cnt && j < T2_MAX_BORROW_XMM; j++) {
            u32 vr = tm->borrow_vreg[j];
            if (vr < 16U) {
                fp[vr][0] = c->t2_saved_xmm[j][0];
                fp[vr][1] = c->t2_saved_xmm[j][1];
            }
        }
        mon_fp_restore(fp);
        if (c->mon_fp_mode & MON_FP_RES_X87)
            c->mon_fp_mode |= MON_FP_RELOAD_X87;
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

// ---- Stops ----
// A stop this instruction can come back from, in hybrid mode. The state is precise at every rip passed to stop: nothing guest-visible changes
// before an instruction's last access. Stops with no rip are about the engine's own limits, and stay final.
static void x87_flush_fast_cache(void);
static void irq_deliver_now(u64 rip, u32 apic_vector);
static void fex_unspill_state(void);
static void svm_restore_host_hi_regs(void);
static void svm_init_seg_cache(void);

static inline void svm_check_npf(u64 rip) {
    if (__builtin_expect(me->npf_pending, 0)) {
        u64 err = me->npf_err, gpa = me->npf_gpa;
        me->npf_pending = false;
        svm_vmexit(rip, SVM_EXIT_NPF, err, gpa, 0ULL);
    }
}

_Noreturn static void stop(u64 reason, u64 rip, u64 a, u64 b, u64 d) {
    if (me->npf_pending && svm_in_guest() && (reason == STOP_FALLBACK || reason == STOP_UNSUPPORTED)) {
        u64 err = me->npf_err, gpa = me->npf_gpa;
        me->npf_pending = false;
        svm_vmexit(rip, SVM_EXIT_NPF, err, gpa, 0ULL);
    }
    me->npf_pending = false;
    t2_sync_on_trap();
    fex_unspill_state();
    if (reason == STOP_MONITOR_FAULT)
        c->req_a[5] = engine_capture_code_fault(d, PRIV_VA + OFF_CC, PRIV_VA + OFF_CC2, CC_SIZE);
    mon_unlock_all();
    bool resumable = c->hybrid && rip && (reason == STOP_UNTRANSLATED || reason == STOP_UNSUPPORTED || reason == STOP_FALLBACK);
    // A vector already taken from QEMU's APIC goes first. The instruction restarts on return from the handler, and the host never sits on
    // an interrupt it cannot see through a long stay on TCG. Never deliver L1 host IRQ while GIF=0 or in SVM L2 guest.
    if (resumable && !svm_in_guest() && (c->svm_flags & SVM_F_GIF) &&
        c->irq_pending && (c->rflags_sys & RF_IF) && rip != c->irq_shadow_rip) {
        irq_deliver_now(rip, 0);
        mon_restart();
    }
    c->req_a[0] = reason;
    c->req_a[1] = rip;
    c->req_a[2] = a;
    c->req_a[3] = b;
    c->req_a[4] = d;
    if (resumable) {
        c->req_r[0] = rip;
        x87_flush_fast_cache();
        svm_restore_host_hi_regs();
        hostcall(HC_FALLBACK);
        c->fp_d_valid = 0;
        mon_resync = true;
        mon_restart();
    }
    for (;;)
        hostcall(HC_STOP);
}

void mon_bug(void) {
    stop(STOP_MONITOR_FAULT, 0, RSR(esr_el1), RSR(far_el1), RSR(elr_el1));
}

// ---- RFLAGS ----
static inline u32 parity_even(u64 v) { return !(__builtin_popcountll(v & 0xff) & 1); }

static u64 rflags_get(void) {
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

static void svm_load_rflags(u64 rflags) {
    rflags = (rflags & 0x3F7FD5ULL) | RFLAGS_FIXED;
    rflags_set(rflags);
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

static void view_build(u32 idx, u64 key, u64 ncr3, u32 asid, u32 cpl) {
    View *v = &views[idx];
    __atomic_store_n(&fex_view_gen[idx], __atomic_add_fetch(&fex_gen_seq, 1, __ATOMIC_ACQ_REL), __ATOMIC_RELEASE);
    pic_bump_view_epoch_el1(idx);
    v->cr3 = key;
    v->ncr3 = ncr3;
    v->svm_asid = asid;
    v->cpl = cpl;
    v->sees_shared = 0;
    v->keeper = 0;
    v->ring_peer = 0;
    bool leg32 = (cpl & 8u) != 0;
    bool is_npt = (ncr3 != 0);
    // For SVM NPT views, key is an L2 GPA (or 0 for unpaged NPT), never an L1 RAM frame:
    // root0/root1 mirror links are attached on first track_root() using the translated L1 GPA.
    u64 r0_gt = is_npt ? ~0ULL : (leg32 ? (key & ~0xfffULL) : (key & X_ADDR));
    u64 r1_gt = (is_npt || leg32) ? ~0ULL : (key & X_ADDR);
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
    v->ncr3 = 0;
    v->svm_asid = 0;
    v->valid = 0;
    reset_all_return_stacks();
}

// ---- SVM PI_NPT write-protection tracking and view invalidation ----
#define NPT_WP_MAX 4096u
static u32 npt_wp_frames[NPT_WP_MAX];
static u32 npt_wp_count;
static bool npt_wp_overflow;

static void npt_register_frame(u64 fr) {
    LOCK_REQUIRED();
    u64 gpa = fr << 12;
    if (gpa >= c->ram_size)
        return;
    if (!(__atomic_load_n(&page_info[fr], __ATOMIC_ACQUIRE) & PI_NPT)) {
        __atomic_fetch_or(&page_info[fr], (u8)PI_NPT, __ATOMIC_ACQ_REL);
        write_protect_frame(gpa);
        if (npt_wp_count < NPT_WP_MAX)
            npt_wp_frames[npt_wp_count++] = (u32)fr;
        else
            npt_wp_overflow = true;
        me->tracked_new = true;
    }
}

static void npt_clear_all_wp(void) {
    LOCK_REQUIRED();
    if (npt_wp_overflow) {
        u32 nframes = (u32)(c->ram_size >> 12);
        for (u32 fr = 0; fr < nframes; fr++) {
            if (__atomic_load_n(&page_info[fr], __ATOMIC_RELAXED) & PI_NPT)
                __atomic_fetch_and(&page_info[fr], (u8)~PI_NPT, __ATOMIC_RELEASE);
        }
    } else {
        for (u32 i = 0; i < npt_wp_count; i++) {
            u32 fr = npt_wp_frames[i];
            if (((u64)fr << 12) < c->ram_size)
                __atomic_fetch_and(&page_info[fr], (u8)~PI_NPT, __ATOMIC_RELEASE);
        }
    }
    npt_wp_count = 0;
    npt_wp_overflow = false;
}

static void unlink_root_mirror(u32 idx) {
    LOCK_REQUIRED();
    ShadowDesc *d = &desc[idx];
    if (d->guest_table != ~0ULL && d->guest_table < c->ram_size) {
        u32 fr = (u32)(d->guest_table >> 12);
        u32 *link = &mirror_head[fr];
        while (*link) {
            if (*link == idx + 1u) {
                *link = d->next_mirror;
                break;
            }
            link = &desc[*link - 1u].next_mirror;
        }
        d->guest_table = ~0ULL;
        d->next_mirror = 0;
        if (!mirror_head[fr])
            __atomic_fetch_and(&page_info[fr], (u8)~PI_PT, __ATOMIC_RELEASE);
    }
}

// zap_why, for the tally: what the next zaps are for
static void zap_entry(u64 *e, const ShadowDesc *d);

// Drops/empties all SVM NPT views matching (target_ncr3, target_asid), or ALL SVM NPT views when both are 0.
// Unpinned views are retired via view_drop(); pinned/active views have their shadow roots emptied and forgotten safely.
static void shadow_drop_svm_views(u64 target_ncr3, u32 target_asid) {
    LOCK_REQUIRED();
    bool all = (target_ncr3 == 0ULL && target_asid == 0u);
    bool any_dropped = false;
    bool any_svm_remaining = false;
    u32 saved_why = zap_why;
    zap_why = KILL_PT_TABLE;
    for (u32 i = 0; i < view_count; i++) {
        View *v = &views[i];
        if (!v->valid || !v->ncr3)
            continue;
        bool match = all ||
                     (target_asid != 0u && v->svm_asid == target_asid) ||
                     (target_ncr3 != 0ULL && v->ncr3 == target_ncr3);
        if (!match) {
            any_svm_remaining = true;
            continue;
        }
        any_dropped = true;
        if (i != c->view && !view_pinned(i) && !v->keeper) {
            view_drop(i);
        } else {
            u32 r0_idx = pool_index((void *)v->root0);
            u32 r1_idx = pool_index((void *)v->root1);
            ShadowDesc *d0 = &desc[r0_idx], *d1 = &desc[r1_idx];
            for (int n = 0; n < 256; n++) {
                u64 *r0 = (u64 *)v->root0 + n, *r1 = (u64 *)v->root1 + 256 + n;
                if (*r0)
                    zap_entry(r0, d0);
                if (*r1)
                    zap_entry(r1, d1);
            }
            unlink_root_mirror(r0_idx);
            unlink_root_mirror(r1_idx);
            __atomic_store_n(&fex_view_gen[i], __atomic_add_fetch(&fex_gen_seq, 1, __ATOMIC_ACQ_REL), __ATOMIC_SEQ_CST);
            pic_bump_view_epoch_el1(i);
            c->req_a[0] = i;
            hostcall(HC_VIEW_FORGET);
        }
    }
    zap_why = saved_why;
    if (any_dropped) {
        tlbi_all();
        reset_all_return_stacks();
        c->stat_svm_npt_zaps++;
    }
    if (all || !any_svm_remaining)
        npt_clear_all_wp();
}

static void svm_consume_tlb_ctl(void) {
    if (!svm_in_guest() || !c->svm_tlb_ctl)
        return;
    u32 ctl = c->svm_tlb_ctl;
    c->svm_tlb_ctl = 0;
    mon_lock();
    if (ctl == 1u) { // TLB_CONTROL_FLUSH_ALL_ASID
        shadow_drop_svm_views(0ULL, 0u);
    } else if (ctl == 3u || ctl == 7u) { // TLB_CONTROL_FLUSH_ASID / FLUSH_ASID_LOCAL
        shadow_drop_svm_views(svm_ncr3_key(), c->svm_asid);
    }
    mon_unlock();
}

// Every path that allocates shadow tables comes through here first, while it holds no pointer into them. Old views go first; if the running
// view and the keepers fill the pool alone, their shadows are dropped and refill on demand, and their translations go with their marks.
static void shadow_drop_all(void) {
    for (u32 i = 0; i < view_count; i++) {
        if (!views[i].valid)
            continue;
        u32 r0_idx = pool_index((void *)views[i].root0), r1_idx = pool_index((void *)views[i].root1);
        ShadowDesc *d0 = &desc[r0_idx], *d1 = &desc[r1_idx];
        for (int n = 0; n < 256; n++) {
            u64 *r0 = (u64 *)views[i].root0 + n, *r1 = (u64 *)views[i].root1 + 256 + n;
            if (*r0)
                zap_entry(r0, d0);
            if (*r1)
                zap_entry(r1, d1);
        }
        if (views[i].ncr3) {
            unlink_root_mirror(r0_idx);
            unlink_root_mirror(r1_idx);
        }
    }
    npt_clear_all_wp();
    tlbi_all();
    for (u32 i = 0; i < view_count; i++)
        if (views[i].valid)
            pic_bump_view_epoch_el1(i);
    reset_all_return_stacks();
}

static void pool_reclaim(void) {
    LOCK_REQUIRED();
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

static View *view_find_locked(u64 cr3_key, u64 ncr3_key, u32 cpl) {
    static u16 hints[1024]; // the last view found under this hash, so that a guest crossing tables at every syscall doesn't scan them all under the lock
    u16 *hint = &hints[((cr3_key >> 12) ^ (cr3_key >> 22) ^ ((cr3_key >> 5) & 0x7f) ^
                        (ncr3_key >> 12) ^ (ncr3_key >> 22) ^ (cpl * 37u)) & 1023u];
    View *hinted = &views[*hint];
    if (hinted->cr3 == cr3_key && hinted->ncr3 == ncr3_key && hinted->cpl == cpl && hinted->valid)
        return hinted;
    for (u32 i = 0; i < view_count; i++)
        if (views[i].cr3 == cr3_key && views[i].ncr3 == ncr3_key && views[i].cpl == cpl && views[i].valid) {
            *hint = (u16)i;
            return &views[i];
        }
    pool_reclaim();
    u32 idx = MAX_VIEWS;
    for (u32 i = 0; i < view_count; i++)
        if (!views[i].valid)
            idx = i;
    if (idx == MAX_VIEWS) {
        if (view_count < MAX_VIEWS)
            idx = view_count++;
        else if ((idx = view_evict()) == MAX_VIEWS)
            stop(STOP_UNSUPPORTED, 0, 2, 0, 0); // every view is a keeper or running
    }
    view_build(idx, cr3_key, ncr3_key, svm_in_guest() ? c->svm_asid : 0u, cpl);
    return &views[idx];
}

// A pinned view can't go away, so a CPL change in the same address space touches nothing shared: syscalls and iret stay off the lock.
static View *view_find(u64 cr3_key, u64 ncr3_key, u32 cpl) {
    u32 *pin = &me->pin[(cpl & 3) == 3]; // cpl here has mode bits
    if (*pin) {
        View *p = &views[*pin - 1];
        if (p->valid && p->cr3 == cr3_key && p->ncr3 == ncr3_key && p->cpl == cpl)
            return p;
    }
    bool kernel = (cpl & 3) != 3;
    if (kernel && me->pin[2]) {
        u32 before = me->pin[2];
        View *p = &views[before - 1];
        if (p->valid && p->cr3 == cr3_key && p->ncr3 == ncr3_key && p->cpl == cpl) {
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
    View *v = view_find_locked(cr3_key, ncr3_key, cpl);
    *pin = (u32)(v - views) + 1;
    view_pin_cnt[v - views]++;
    mon_unlock();
    return v;
}

// The view that keeps code marks for a shared kernel domain: whichever view first translated from it. It is not evicted, so a write to a
// kernel PTE always meets a mark, however many views have come and gone. Shortcut: a fixed table, more slots than kernels use.
static View *domain_keeper(u64 pml4e_target, View *requester) {
    static struct {
        u64 target;
        u32 view;
    } keepers[128];
    static u32 count;
    for (u32 i = 0; i < count; i++)
        if (keepers[i].target == pml4e_target)
            return &views[keepers[i].view];
    if (count == 128)
        stop(STOP_UNSUPPORTED, 0, 16, pml4e_target, 0);
    keepers[count].target = pml4e_target;
    keepers[count].view = (u32)(requester - views);
    count++;
    requester->keeper = 1;
    return requester;
}

static inline u32 view_mode(void) {
    u32 m = c->cpl | (c->compat ? 4u : 0u) | (is_legacy32() ? 8u : 0u) | (is_pae32() ? 16u : 0u);
    if ((c->cr4 & (1ULL << 18)) && (c->xcr0 & 4ULL))
        m |= 32u;
    if (svm_in_guest())
        m |= 64u;
    if (svm_npt_on() && !(c->cr0 & (1ULL << 31)))
        m |= 128u;
    return m;
}

static inline bool mon_ymm_hi_nonzero(void) {
    for (int i = 0; i < 16; i++)
        if (c->ymm_hi[i][0] | c->ymm_hi[i][1])
            return true;
    return false;
}

static inline u32 mon_compute_fp_mode(void) {
    u32 m = 0;
    bool avx_cap = (c->cr4 & (1ULL << 18)) && (c->xcr0 & 4ULL);
    if (avx_cap && c->avx_active)
        m |= MON_FP_AVX_YMM;
    if (c->compat && is_legacy32())
        m |= MON_FP_RES_X87;
    return m;
}

static inline void mon_sync_fp_mode(void) {
    u32 reload = c->mon_fp_mode & MON_FP_RELOAD_X87;
    c->mon_fp_mode = mon_compute_fp_mode() | reload;
}
// The table alone: shadows are always in step, so a PCID separates nothing here, and XNU gives one address space a PCID per CPU, which would be a view per CPU.
// In 32-bit PAE, CR3 is 32-byte aligned and multiple XP processes can share one 4 KiB page for their 32-byte PDPTs.
static inline u64 cr3_key(u64 cr3) {
    if (svm_npt_on() && !(c->cr0 & (1ULL << 31)))
        return 0ULL;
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

static void view_activate_core(View *v) {
    View *old = view_current();
    if (old == v)
        return;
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
    __atomic_store_n(&c->view, vi, __ATOMIC_SEQ_CST);
    pic_sync_vcpu_epoch(vi);
    WSR(ttbr0_el1, v->ttbr0);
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
    __atomic_store_n(&c->view, vi, __ATOMIC_SEQ_CST);
    pic_sync_vcpu_epoch(vi);
    WSR(ttbr0_el1, v->ttbr0);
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
    u64 ncr3 = svm_ncr3_key();
    u32 *pin = &me->pin[(mode & 3) == 3];
    if (*pin) {
        View *v = &views[*pin - 1];
        if (v->valid && v->cr3 == key && v->ncr3 == ncr3 && v->cpl == mode) {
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
        if (v->valid && v->cr3 == key && v->ncr3 == ncr3 && v->cpl == mode) {
            me->pin[2] = *pin;
            *pin = before;
            view_activate_core(v);
            fex_l1_sync_view((u32)(v - views), mode);
            return;
        }
    }
    mon_lock();
    View *v = view_find(key, ncr3, mode);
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
    if (c->x[R_FS] == (u64)c + 32768ULL) {
        *(u64 *)((u8 *)c + 36864 + 8) = c->rs_top;
        c->x[25] = c->rs_top;
    } else {
        c->x[R_RS] = c->rs_top;
    }
    *(u64 *)c->rs_top = ~0ULL;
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
    const u64 mask = 0x4F4F4F4F4F4F4F4FULL;
    const u64 want = 0x0404040404040404ULL; // PI_RAM only (no PI_CODE, PI_PT, PI_DIRECT, PI_NPT)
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
    const u64 mask = 0x4F4F4F4F4F4F4F4FULL;
    const u64 want = 0x0404040404040404ULL;
    return (p[0] & mask) == want && (p[1] & mask) == want;
}

static u64 *shadow_slot(View *v, u64 va, const Walk *w, int leaf_level_target, u64 **parent_out) {
    if (w->walk_mode == 1u || w->walk_mode == 2u || (w->walk_mode == 3u && is_legacy32()))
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
            // The child mirrors the guest table this entry points at (always L1 GPA). Below a large page there is none: it is a fracture.
            u64 gt;
            if (w->is_svm_npt) {
                if (w->walk_mode == 3u) {
                    gt = ~0ULL;
                } else if (w->walk_mode == 1u || w->walk_mode == 2u) {
                    if (level == 3)
                        gt = ~0ULL;
                    else if (level == 2)
                        gt = w->tables[1];
                    else
                        gt = w->leaf_level == 0 ? w->tables[0] : ~0ULL;
                } else {
                    gt = level > w->leaf_level ? w->tables[level - 1] : ~0ULL;
                }
            } else if (w->walk_mode == 1) { // pae32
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
                gt = level > w->leaf_level ? (*w->chain[level] & X_ADDR) : ~0ULL;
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
    *slot |= PTE_X_MARK;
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
    if (w->walk_mode == 1u || w->walk_mode == 2u || (w->walk_mode == 3u && is_legacy32()))
        va = (u32)va;
    track_root(v, va, w);
    if (!w->is_svm_npt && w->leaf_level >= 1 && !(c->hugepages_disabled & 1u)) {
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
    if (!old && !w->is_svm_npt && !is_nonpae32() && !(c->hugepages_disabled & 2u) && !(pi & PI_DIRECT) && !(smp && me->tracked_new) &&
        try_install_cont_64k(w, va, slot, gpa, want_write))
        return slot;
    u64 pte = gpa | PTE_VALID | PTE_AF | PTE_SH | PTE_NG | PTE_PXN | PTE_UXN | (old & PTE_X_MARK);
    bool writable = w->write && w->dirty;
    if (writable && (pi & (PI_CODE | PI_PT | PI_NPT)))
        writable = false;
    pte |= writable ? AP_RW : AP_RO;
    if ((old & 1) && (old & AP_RO) == AP_RW && (old & PTE_ADDR) != gpa)
        rmap_remove(old & PTE_ADDR, slot);
    bool was_rw = (old & 1) && (old & AP_RO) == AP_RW && (old & PTE_ADDR) == gpa;
    *slot = pte;
    if (writable && !was_rw && gpa < c->ram_size && !(pi & PI_DIRECT)) // nothing write-protects these, and there can be far more than rmap holds
        rmap_add(gpa, slot);
    return slot;
}

static void track_root(View *v, u64 va, const Walk *w) {
    (void)va;
    if (w->is_svm_npt) {
        for (u32 i = 0; i < w->npt_frame_cnt; i++)
            npt_register_frame(w->npt_frames[i]);
        if (w->walk_mode == 0u || w->walk_mode == 1u) {
            u64 l1_root = (w->walk_mode == 0u) ? w->tables[3] : w->tables[2];
            if (l1_root != ~0ULL && l1_root < c->ram_size) {
                u32 fr = (u32)(l1_root >> 12);
                u32 r0_idx = pool_index((void *)v->root0);
                if (desc[r0_idx].guest_table == ~0ULL) {
                    desc[r0_idx].guest_table = l1_root;
                    desc[r0_idx].next_mirror = mirror_head[fr];
                    mirror_head[fr] = r0_idx + 1u;
                }
                if (w->walk_mode == 0u) {
                    u32 r1_idx = pool_index((void *)v->root1);
                    if (desc[r1_idx].guest_table == ~0ULL) {
                        desc[r1_idx].guest_table = l1_root;
                        desc[r1_idx].next_mirror = mirror_head[fr];
                        mirror_head[fr] = r1_idx + 1u;
                    }
                }
                if (!(__atomic_load_n(&page_info[fr], __ATOMIC_ACQUIRE) & PI_PT)) {
                    __atomic_fetch_or(&page_info[fr], PI_PT, __ATOMIC_RELEASE);
                    write_protect_frame(l1_root);
                    me->tracked_new = true;
                }
            }
        }
        return;
    }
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
    if (svm_in_guest() && (c->svm_intercept_excp & (1u << 14))) {
        // Intercepted #PF in SVM guest MUST NOT modify guest CR2.
        svm_vmexit(rip, SVM_EXIT_EXCP_BASE + 14u, (u64)err, va, 0ULL);
    }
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
    u64 *t = (u64 *)view_current()->hash_va;
    u32 h;
    __asm__ volatile(".arch_extension crc\n crc32cx %w0, wzr, %x1" : "=r"(h) : "r"(rip));
    h &= HASH_ENTRIES - 1;
    for (;;) {
        u64 key = t[h * 2];
        if (!key)
            return 0;
        if (key == rip) {
            u64 val = __atomic_load_n(&t[h * 2 + 1], __ATOMIC_ACQUIRE);
            if (__atomic_load_n(&t[h * 2], __ATOMIC_RELAXED) != rip)
                return 0;
            return val & ~1ULL;
        }
        h = (h + 1) & (HASH_ENTRIES - 1);
    }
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
static void link_here(u64 site, u32 kind, u64 arm) {
    BlockEntry *from = find_block(site), *to = find_block(arm);
    bool bad_ring = bad_ring_link(site, arm);
    if (from && to && (from->key != to->key || bad_ring) && (kind == SVC_CALL || kind == SVC_DIRECT || kind == SVC_JCC)) {
        c->req_a[0] = site;
        c->req_a[1] = to->rip;
        hostcall(HC_CALL_TAIL);
        return;
    }
    if (!from || !to || from->key != to->key || bad_ring)
        return; // a link is forever, so it may only join blocks of one domain and safe ring generation order
    u32 *s = (u32 *)site, was = *s;
    if (site == arm || (kind != SVC_CALL && (was & 0xFFE0001Fu) != 0xD4000001u)) // as in tr_link: a dead block's entry may have come back
        return;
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
    u32 first_view, keeper; // keeper is valid once shared
} shared_seen[SHARED_USER_DIRS + 8];
#define SHARED_SEEN (SHARED_USER_DIRS + 8)
static u32 shared_seen_next;

// Whether the rip's directory is shared, deciding it now if a second address space has just reached it. Returns its row, or -1.
static int shared_row(const Walk *w, const View *v, u64 rip) {
    bool compat = c->compat && engine_shared_compat_address(rip);
    if (!c->share_user || (c->cpl != 3 && !(compat && c->cpl == 0)) ||
        (!compat && (c->compat || rip < SHARED_USER_BASE || rip >= SHARED_USER_END - 4096)) ||
        w->leaf_level > (compat ? 0 : 1))
        return -1;
    u64 directory = compat ? engine_shared_compat_domain(rip, *w->chain[1] & X_ADDR) : *w->chain[2] & X_ADDR;
    if (compat && c->cpl == 0)
        directory |= SHARED_COMPAT_KERNEL;
    for (u32 i = 0; i < SHARED_SEEN; i++) {
        if (shared_seen[i].directory != directory)
            continue;
        for (u32 d = 0; d < c0->shared_dir_count; d++)
            if (c0->shared_dirs[d] == directory)
                return (int)i;
        if (shared_seen[i].first_cr3 == v->cr3 || c0->shared_dir_count == SHARED_USER_DIRS)
            return -1;
        c0->shared_dirs[c0->shared_dir_count++] = directory;
        View *first = &views[shared_seen[i].first_view];
        shared_seen[i].keeper = first->valid && first->cr3 == shared_seen[i].first_cr3 && first->cpl == v->cpl ? shared_seen[i].first_view : (u32)(v - views);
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
    shared_seen[shared_seen_next].first_view = (u32)(v - views);
    shared_seen_next = (shared_seen_next + 1) % SHARED_SEEN;
    return -1;
}

// Puts the code mark for a shared page on the keeper, choosing a new one if this one has stopped mapping the directory. Its zap then killed what it marked.
static void shared_mark(int row, u64 va, View *v) {
    u64 directory = shared_seen[row].directory;
    View *k = &views[shared_seen[row].keeper];
    walk_any_tables = true; // it may be a dead process's, with its tables freed and poisoned
    Walk own = x86_walk(k->cr3, va, 0, false);
    walk_any_tables = false;
    bool compat = directory & SHARED_COMPAT_TAG;
    u64 identity = !own.ok || own.leaf_level > (compat ? 0 : 1) ? 0 :
        (compat ? engine_shared_compat_domain(va, *own.chain[1] & X_ADDR) : *own.chain[2] & X_ADDR);
    if (identity && compat)
        identity |= directory & SHARED_COMPAT_KERNEL;
    if (!k->valid || identity != directory) {
        k->keeper = 0;
        shared_seen[row].keeper = (u32)(v - views);
        k = v;
        k->keeper = 1;
        own = x86_walk(k->cr3, va, 0, false);
        if (!own.ok || own.leaf_level > (compat ? 0 : 1) ||
            (compat ? engine_shared_compat_domain(va, *own.chain[1] & X_ADDR) | (directory & SHARED_COMPAT_KERNEL) : *own.chain[2] & X_ADDR) != directory)
            return; // the block's own page is gone from under it: its next use faults
    }
    track_root(k, va, &own);
    mark_x_slot(k, va, &own);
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

static u64 translate_here(u64 rip, u64 site, u32 kind, bool single) {
    stack_check();
    if (is_legacy32())
        rip = (u32)rip;
    u32 attempts = 0;
again:;
    View *v = view_current();
    if (!single) {
        u64 hit = view_lookup(rip);
        if (hit && in_code_cache(hit, 4) && *(const u32 *)hit != (0xD4000001u | (SVC_DEAD << 5))) {
            if (site && kind)
                link_here(site, kind, hit);
            return hit;
        }
        if (!site && !kind)
            kind = SVC_LOOKUP_MISS;
    }
    Walk w = x86_walk(c->cr3, rip, 16 | (c->cpl == 3 ? 4 : 0), true);
    if (!w.ok) {
        if (w.is_npf)
            svm_vmexit(rip, SVM_EXIT_NPF, w.npf_err, w.npf_gpa, 0ULL);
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
    int shared = -1;
    if (!single && c->share_user && !is_legacy32() && !svm_in_guest()) {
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
    c->req_a[4] = single;
    c->req_a[5] = c->cr3;
    hostcall(HC_TRANSLATE);
    u64 fault = c->req_r[1];
    if (fault) {
        if (!c->model_kernel)
            shim_fault(14, 0x10, rip, fault - 1);
        Walk f = x86_walk(c->cr3, fault - 1, 16 | (c->cpl == 3 ? 4 : 0), false);
        if (!f.ok && f.is_npf)
            svm_vmexit(rip, SVM_EXIT_NPF, f.npf_err, f.npf_gpa, 0ULL);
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
    if (single)
        return c->req_r[0]; // runs once and stays unregistered: nothing to protect, and its page must stay writable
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
        bool allow_hot = !svm_in_guest() && (c->cpl == 3 && (!c->compat || is_legacy32()));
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
    if (shared >= 0) { // this view just needs its own path built, so that a change to its slot above the directory reaches zap_entry
        shadow_slot(v, rip, &w, 0, 0);
        v->sees_shared = 1;
        shared_mark(shared, rip, v);
        if (tr_f1)
            shared_mark(shared, (rip & ~0xfffULL) + 4096, v);
    } else if (!svm_in_guest() && !is_legacy32() && c->share_user && c->cpl == 0 && (rip >> 47)) {
        // As for a shared user domain: only the keeper's marks kill, as this view may well be a process about to exit, which would take the kernel's translations with it.
        shadow_slot(v, rip, &w, 0, 0);
        v->sees_shared = 1;
        View *keeper = domain_keeper(*w.chain[3] & X_ADDR, v);
        mark_x_slot(keeper, rip, &w);
        if (tr_f1) {
            u64 next = (rip & ~0xfffULL) + 4096;
            Walk w2 = x86_walk(c->cr3, next, 0, false);
            if (w2.ok)
                mark_x_slot(keeper, next, &w2);
        }
    } else {
        mark_x_slot(v, rip, &w);
        if (!svm_in_guest() && !is_legacy32() && c->cpl == 0 && (rip >> 47)) { // shared with other views: the domain's keeper must see writes to this mapping too
            View *keeper = domain_keeper(*w.chain[3] & X_ADDR, v);
            if (keeper != v)
                mark_x_slot(keeper, rip, &w);
        }
        if (tr_f1) { // a straddling instruction: a change to the next page's mapping must invalidate this block as well
            u64 next = (rip & ~0xfffULL) + 4096;
            if (is_legacy32())
                next = (u32)next;
            Walk w2 = x86_walk(c->cr3, next, 0, false);
            if (w2.ok) {
                track_root(v, next, &w2);
                mark_x_slot(v, next, &w2);
            }
        }
    }
    if (smp) {
        // The host read tables with nothing protecting them, and a frame's mark may have gone since. From here a store or remap finds this block, and anything earlier
        // shows now: look again, and if it moved or the frame needed marking again, what was translated may be stale.
        Walk now = x86_walk(c->cr3, rip, 16 | (c->cpl == 3 ? 4 : 0), true);
        bool moved = !now.ok || (now.gpa & ~0xfffULL) != (tr_f0 & ~1ULL);
        if (tr_f1) { // a block that runs onto the next page
            u64 next_va = (rip & ~0xfffULL) + 4096;
            if (is_legacy32())
                next_va = (u32)next_va;
            Walk next = x86_walk(c->cr3, next_va, 16 | (c->cpl == 3 ? 4 : 0), false);
            moved = moved || !next.ok || (next.gpa & ~0xfffULL) != (tr_f1 & ~1ULL);
        }
        if (newly_code || moved) {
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
    }
    mon_unlock();
    return tr_arm;
}

// ---- Page-table writes ----


static inline void mmu_xmark_zap(u64 old, u32 view) {
    if (c->profile_mmu_observations && zap_why < KILL_KINDS)
        c->stat_mmu_xmark_zaps[zap_why * 4 + (views[view].keeper != 0) * 2 + (old & 1)]++;
}

#define in_zap_table (me->in_zap_table_local)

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
        if ((v & PTE_X_MARK) && !evicting) {
            mmu_xmark_zap(v, d->view);
            bool unmoved = false;
            if (!views[d->view].ncr3) {
                walk_any_tables = true;
                u32 vmode = views[d->view].cpl;
                u8 wmode = !(vmode & 8u) ? 0u : ((vmode & 16u) ? 1u : 2u);
                Walk now = (v & 1) ? x86_walk_mode(views[d->view].cr3, va, 0, false, wmode) : (Walk){0};
                walk_any_tables = false;
                unmoved = now.ok && (now.gpa & ~0xfffULL) == (v & PTE_ADDR);
            }
            if (!unmoved && (v & 1) && is_ram(v & PTE_ADDR)) {
                u32 old_fr = (u32)((v & PTE_ADDR) >> 12);
                if (__atomic_load_n(&page_info[old_fr], __ATOMIC_ACQUIRE) & PI_HOT_SMC) {
                    __atomic_fetch_and(&page_info[old_fr], (u8)~PI_HOT_SMC, __ATOMIC_RELEASE);
                    smc_hits[old_fr] = 0;
                }
            }
            c->req_a[0] = d->view;
            c->req_a[1] = va;
            c->req_a[2] = zap_why;
            c->req_a[3] = unmoved; // the guest's mapping of this page has not moved
            c->req_a[4] = views[d->view].keeper || !c->share_user;
            hostcall(HC_VIEW_INVALIDATE_VA);
            reset_all_return_stacks();
        }
    } else if (d->level == 1 && is_block_desc(v)) {
        if ((v & AP_RO) == AP_RW && (v & PTE_ADDR) < c->ram_size)
            rmap2m_remove(v & PTE_ADDR, e);
        if (!evicting && !in_zap_table)
            tlbi_va(view_asid(d->view), pte_va(e, d));
    } else if (is_table_desc(v)) {
        bool kernel_slot = d->level == 3 && (((u64)e & 0xfff) >> 3) >= 256;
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
        if ((kernel_slot || compat_parent || (d->level == 2 && pte_va(e, d) >= SHARED_USER_BASE && pte_va(e, d) < SHARED_USER_END)) && views[d->view].sees_shared && !evicting) { // what its lookups mean may have changed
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
    (void)d;
    (void)nobody_home;
    (void)is_wide_zero;
    return PT_FLOOD_WRITES;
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

static inline bool pte_arch_same(u64 old, u64 next, u32 level) {
    if (!(old & X_P))
        return false;
    if (level == 0)
        return (old & X_ARCH_LEAF) == (next & X_ARCH_LEAF);
    if (old & X_PS)
        return (old & (X_ARCH_UPPER | X_D)) == (next & (X_ARCH_UPPER | X_D));
    return (old & X_ARCH_UPPER) == (next & X_ARCH_UPPER);
}

static void pt_slot_changed_impl(u64 gpa_slot, bool same64, bool has_old_next, u64 old_val, u64 next_val) {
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
        if (v_nonpae32) {
            // An 8-byte gpa_slot covers two adjacent 4-byte guest entries k0 and k0+1 (both share the same half/quad).
            u32 k0 = (u32)(((gpa_slot & 0xfffULL) >> 2) & ~1ULL);
            if (d->level == 0 && (k0 >> 9) != ((d->va_base >> 21) & 1u))
                continue;
            if (d->level == 1 && (k0 >> 8) != ((d->va_base >> 30) & 3u))
                continue;
        }
        if (!v_nonpae32 && !(v_pae32 && d->level == 3) && has_old_next && pte_arch_same(old_val, next_val, d->level))
            continue;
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
                u64 off_slot = gpa_slot & 0xfffULL;
                u64 off_cr3 = v->cr3 & 0xfffULL;
                if (d->va_base == 0 && off_slot >= off_cr3 && off_slot < off_cr3 + 32ULL) {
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
                zap_why = KILL_PT_TABLE;
                zap_entry(&r[i], &rd);
                zap_why = KILL_PT_LEAF;
                __asm__ volatile("dsb ishst\n tlbi aside1is, %0\n dsb ish\n isb" : : "r"((u64)view_asid(d->view) << 48));
                next = d->next_mirror;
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
            if ((page_info[w1.gpa >> 12] | page_info[w2.gpa >> 12]) & PI_NPT)
                shadow_drop_svm_views(0ULL, 0u);
            memcpy(RAM(w1.gpa), &val, first);
            memcpy(RAM(w2.gpa), (u8 *)&val + first, a->bytes - first);
            if (page_info[w1.gpa >> 12] & PI_PT)
                pt_slot_changed(w1.gpa & ~7ULL);
            if (page_info[w2.gpa >> 12] & PI_PT)
                pt_slot_changed(w2.gpa & ~7ULL);
            arm_finish(a, 0);
            return;
        }
        if (!w2.ok) {
            if (w2.is_npf)
                svm_vmexit(here, SVM_EXIT_NPF, w2.npf_err, w2.npf_gpa, 0ULL);
            if (w2.fault_err != ~0u) {
                raise_pf(second, w2.fault_err, here);
                return;
            }
        }
    } else {
        if (w1.is_npf)
            svm_vmexit(here, SVM_EXIT_NPF, w1.npf_err, w1.npf_gpa, 0ULL);
        if (w1.fault_err != ~0u) {
            raise_pf(ea, w1.fault_err, here);
            return;
        }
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
        if (w1.is_npf)
            svm_vmexit(rip_here(c->elr), SVM_EXIT_NPF, w1.npf_err, w1.npf_gpa, 0ULL);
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
            if (w2.is_npf)
                svm_vmexit(rip_here(c->elr), SVM_EXIT_NPF, w2.npf_err, w2.npf_gpa, 0ULL);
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
    if ((__atomic_load_n(&page_info[w1.gpa >> 12], __ATOMIC_ACQUIRE) & PI_NPT) ||
        (split && (__atomic_load_n(&page_info[w2.gpa >> 12], __ATOMIC_ACQUIRE) & PI_NPT)))
        shadow_drop_svm_views(0ULL, 0u);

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
static inline bool vapic_owns(u64 gpa) { return c->apic_enabled && (gpa & ~0xfffULL) == c->apic_base; }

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
    for (int i = 0; i < 8; i++)
        if (__atomic_load_n(&c->apic_host_irr[i], __ATOMIC_ACQUIRE))
            return true;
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
    // Re-scan apic_host_irr after SEQ_CST store so a concurrent sender's post is never lost (Dekker pair).
    for (int i = 7; i >= 0; i--) {
        u32 bits = __atomic_load_n(&c->apic_host_irr[i], __ATOMIC_SEQ_CST);
        if (bits) {
            u32 hi = ((u32)i * 32u + 31u - (u32)__builtin_clz(bits)) & 0xf0u;
            if (hi > rem)
                hybrid_fast_irr_prio_raise(c, hi);
            break;
        }
    }
}

static void apic_merge_host(void) {
    for (int i = 0; i < 8; i++) {
        if (__atomic_load_n(&c->apic_host_irr[i], __ATOMIC_RELAXED)) {
            u32 bits = __atomic_exchange_n(&c->apic_host_irr[i], 0, __ATOMIC_ACQ_REL);
            c->apic_irr[i] |= bits;
        }
    }
}

// The vector that may be delivered now, or 0.
static u32 apic_ready_vector(void) {
    if (c->hybrid) {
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

static inline void apic_set_irr(u32 vector) { c->apic_irr[vector / 32] |= 1u << (vector & 31); }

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

static void apic_timer_arm(void) {
    if (c->apic_deadline_cnt) {
        WSR(cntv_cval_el0, c->apic_deadline_cnt);
        WSR(cntv_ctl_el0, 1);
    } else
        WSR(cntv_ctl_el0, 2);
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

static u32 vapic_read(u32 off) {
    u32 reg = off & 0xff0;
    if (reg >= 0x100 && reg < 0x180)
        return c->apic_isr[(reg - 0x100) >> 4];
    if (reg >= 0x180 && reg < 0x200)
        return c->apic_tmr[(reg - 0x180) >> 4];
    if (reg >= 0x200 && reg < 0x280) {
        apic_merge_host();
        return c->apic_irr[(reg - 0x200) >> 4];
    }
    switch (reg) {
        case 0x20:
            return c->apic_id;
        case 0x30:
            return 0x00050014;
        case 0x80:
            return c->apic_tpr;
        case 0xA0:
            return apic_ppr();
        case 0xD0:
            return c->apic_ldr;
        case 0xE0:
            return c->apic_dfr;
        case 0xF0:
            return c->apic_svr;
        case 0x280:
            return 0;
        case 0x300:
            return c->apic_icr_lo;
        case 0x310:
            return c->apic_icr_hi;
        case 0x320:
            return c->apic_lvt_timer;
        case 0x330:
        case 0x340:
        case 0x350:
        case 0x360:
        case 0x370:
            return c->apic_lvt[(reg - 0x330) >> 4];
        case 0x380:
            return c->apic_tmict;
        case 0x390: {
            if (!c->apic_deadline_cnt)
                return 0;
            u64 now = apic_cnt();
            if (now >= c->apic_deadline_cnt)
                return 0;
            return (u32)((c->apic_deadline_cnt - now) * 125 / 3 >> c->apic_timer_shift);
        }
        case 0x3E0:
            return c->apic_tdcr;
        default:
            return 0;
    }
}

static void vapic_write(u32 off, u32 v) {
    u32 reg = off & 0xff0;
    switch (reg) {
        case 0x20:
            c->apic_id = v;
            break;
        case 0x80:
            c->apic_tpr = v & 0xff;
            break;
        case 0xB0: { // EOI
            u32 vec = apic_highest(c->apic_isr);
            if (vec) {
                c->apic_isr[vec / 32] &= ~(1u << (vec & 31));
                if (c->apic_tmr[vec / 32] & (1u << (vec & 31))) { // a level-triggered source lives in the host's IO-APIC
                    c->apic_tmr[vec / 32] &= ~(1u << (vec & 31));
                    c->req_a[0] = vec;
                    hostcall(HC_APIC_EOI);
                }
            }
            break;
        }
        case 0xD0:
            c->apic_ldr = v;
            break;
        case 0xE0:
            c->apic_dfr = v;
            break;
        case 0xF0:
            c->apic_svr = v;
            break;
        case 0x300: {
            c->apic_icr_lo = v & ~0x1000u; // delivery status always idle
            u32 mode = (v >> 8) & 7, shorthand = (v >> 18) & 3, vec = v & 0xff;
            bool self = shorthand == 1 || (shorthand == 0 && (c->apic_icr_hi >> 24) == (c->apic_id >> 24));
            if (mode == 0 && self) {
                apic_set_irr(vec);
                c->stat_ipi_self++;
            } else {
                c->req_a[0] = (u64)c->apic_icr_hi << 32 | v;
                hostcall(HC_APIC_ICR);
            }
            break;
        }
        case 0x310:
            c->apic_icr_hi = v;
            break;
        case 0x320:
            c->apic_lvt_timer = v;
            break;
        case 0x330:
        case 0x340:
        case 0x350:
        case 0x360:
        case 0x370:
            c->apic_lvt[(reg - 0x330) >> 4] = v;
            break;
        case 0x380:
            c->apic_tmict = v;
            apic_timer_start();
            break;
        case 0x3E0:
            c->apic_tdcr = v;
            break;
        default:
            break;
    }
}

// ---- Faults ----
static void step_on(void) {
    c->spsr |= SPSR_SS;
    if (!c->stepping) { // MDSCR_EL1.SS with SPSR.SS clear would trap at once, so it is only on while stepping
        WSR(mdscr_el1, 1);
        c->stepping = 1;
    }
}
static void step_off(void) {
    c->spsr &= ~SPSR_SS;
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

static inline bool walk_still_valid(const Walk *w) {
    if (w->is_svm_npt)
        return false; // always rewalk 2-stage NPT under mon_lock()
    if (w->walk_mode == 2) {
        for (int l = 1; l >= w->leaf_level; l--) {
            u32 cur = __atomic_load_n((const u32 *)w->chain[l], __ATOMIC_ACQUIRE);
            if ((cur & ~(u32)X_A) != ((u32)w->read[l] & ~(u32)X_A))
                return false;
        }
        return true;
    }
    if (w->walk_mode == 1) {
        if (__atomic_load_n(w->chain[2], __ATOMIC_ACQUIRE) != w->read[2])
            return false;
        for (int l = 1; l >= w->leaf_level; l--) {
            if ((__atomic_load_n(w->chain[l], __ATOMIC_ACQUIRE) & ~X_A) != (w->read[l] & ~X_A))
                return false;
        }
        return true;
    }
    for (int l = 3; l >= w->leaf_level; l--) {
        if ((__atomic_load_n(w->chain[l], __ATOMIC_ACQUIRE) & ~X_A) != (w->read[l] & ~X_A))
            return false;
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
    if (did_fast)
        *did_fast = fast_ok;
}

static void shadow_prefetch_l0(const Walk *w, u64 far, u64 *installed, u8 pi) {
    if (w->is_svm_npt || is_block_desc(*installed) || (pi & PI_DIRECT) || (w->leaf_level != 0 && w->leaf_level != 1))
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
                bool nwritable = upper_write && (ge & (u32)X_RW) && (ge & (u32)X_D) && !(npi & (PI_CODE | PI_PT | PI_NPT));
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
            bool nwritable = upper_write && (ge & X_RW) && (ge & X_D) && !(npi & (PI_CODE | PI_PT | PI_NPT));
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
            bool nwritable = lw && !(npi & (PI_CODE | PI_PT | PI_NPT));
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
    if (wp->walk_mode == 2 || wp->is_svm_npt || v->ncr3 != 0)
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
    if (write && (pi & (PI_CODE | PI_PT | PI_NPT))) {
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
    bool writable = wp->write && wp->dirty && !(pi & (PI_CODE | PI_PT | PI_NPT));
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
        if ((old & 1) && (old & AP_RO) == AP_RW && (old & PTE_ADDR) != gpa)
            rmap_remove(old & PTE_ADDR, slot);
        *slot = pte;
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
    if (!(pi & PI_PT) || (pi & (PI_CODE | PI_NPT))) {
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
        if (d->level != lvl || (views[d->view].cpl & 24u) == 8u || views[d->view].ncr3 != 0) {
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
                if (views[d->view].sees_shared && (views[d->view].cpl & 4) && d->va_base < (1ULL << 32)) {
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
            if (views[d->view].sees_shared && (views[d->view].cpl & 4) && pte_va(&t[slot_i], d) < (1ULL << 32)) {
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
        // Execute HC_VIEW_INVALIDATE_VA while holding shared mon_read_lock() (after releasing mirror/pt locks):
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
            c->req_a[0] = xinv[xi].view;
            c->req_a[1] = xinv[xi].va;
            c->req_a[2] = xinv[xi].why;
            c->req_a[3] = xinv[xi].same_gpa;
            c->req_a[4] = xinv[xi].is_priv;
            hostcall(HC_VIEW_INVALIDATE_VA);
        }
        zap_why = KILL_PT_LEAF;
        reset_all_return_stacks();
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
    if ((dfsc & 0x3c) == 0x20 || dfsc == 0x21)
        stop(STOP_UNSUPPORTED, rip_here(c->elr), 3, far, esr); // an alignment fault: split locked access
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
            t2_sync_on_trap();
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
        if (in_rep_stub(c->elr)) { // fault inside chunk stub -> rewind LR to plain element loop for exact #PF/NPF state
            c->elr = c->x[R_LR];
            return;
        }
        if (w.is_npf)
            svm_vmexit(rip_here(c->elr), SVM_EXIT_NPF, w.npf_err, w.npf_gpa, 0ULL);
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
        u64 reg = (!svm_in_guest() && (w.gpa & ~0xfffULL) == c->hybrid_apic_page && a.bytes == 4) ? (w.gpa & 0xfff) : 0;
        // Hybrid HPET main counter EL1 fast read (0xfed000f0 4B/8B, 0xfed000f4 4B): read-only c0 seqlock,
        // calibrated against QEMU HPET every 1s with monotonic floor, zero VM exit and zero BQL.
        if (!svm_in_guest() && c->hybrid && a.load &&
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
        if (reg == 0x20 && a.load && me->hybrid_apic_id_cached) {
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
        } else if (!svm_in_guest() && vapic_owns(w.gpa)) {
            if (a.load)
                r = vapic_read((u32)(w.gpa & 0xfff));
            else
                vapic_write((u32)(w.gpa & 0xfff), (u32)val);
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
            if (reg >= 0x200 && reg <= 0x270 && (reg & 0xf) == 0 && a.load) {
                u32 idx = (u32)((reg - 0x200) >> 4);
                r |= (u64)(__atomic_load_n(&c->apic_host_irr[idx], __ATOMIC_ACQUIRE) |
                           __atomic_load_n(&c->apic_irr[idx], __ATOMIC_ACQUIRE));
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
    // (A) Arch-bit-preserving updates on present PTEs (e.g. Windows clearing X_A or updating software bits)
    // (B) Populating a brand-new present RAM PTE into a previously non-present slot, verified via mon_lock_word + per-frame mirror seqlock.
    if (smp && !svm_in_guest() && !is_nonpae32() && write && is_ram(w.gpa) && !(w.gpa & 7ULL) && !c->profile_mmu_observations && !c->pte_same64 && !in_rep_stub(c->elr)) {
        u32 fr_fast = (u32)(w.gpa >> 12);
        u8 pi_fast = __atomic_load_n(&page_info[fr_fast], __ATOMIC_ACQUIRE);
        if ((pi_fast & PI_PT) && !(pi_fast & (PI_CODE | PI_NOTE | PI_NPT))) {
            u32 mb = mirror_lock_bucket(fr_fast);
            u32 word = *(u32 *)c->elr;
            ArmAccess a;
            if (arm_decode(word, &a) && !a.load && a.bytes == 8 && !arm_splits(arm_address(word, &a), &a)) {
                u64 val = a.rt == 31 ? 0 : c->x[a.rt];
                u64 *slot8 = (u64 *)RAM(w.gpa);
                u32 s1 = __atomic_load_n(&mon_lock_word, __ATOMIC_ACQUIRE);
                u32 ms1 = c->global_mon_lock ? 0u : __atomic_load_n(&mirror_locks[mb].word, __ATOMIC_ACQUIRE);
                u64 peek = __atomic_load_n(slot8, __ATOMIC_ACQUIRE);
                bool arch_same = (peek & X_P) && (((peek ^ val) & X_ARCH_ALL) == 0);
                bool pop_new = !(peek & X_P) && (val & X_P) &&
                               ((val & X_ADDR) >= 0x1000ULL) && ((val & X_ADDR) < c->ram_size) &&
                               !(s1 & 1u) && !(ms1 & 1u) && !__atomic_load_n(&c0->note_overflow, __ATOMIC_ACQUIRE);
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
                bool arch_same = (rs_v & X_P) && (((rs_v ^ rt_v) & X_ARCH_ALL) == 0);
                bool pop_new = !(rs_v & X_P) && (rt_v & X_P) &&
                               ((rt_v & X_ADDR) >= 0x1000ULL) && ((rt_v & X_ADDR) < c->ram_size) &&
                               !(s1 & 1u) && !(ms1 & 1u) && !__atomic_load_n(&c0->note_overflow, __ATOMIC_ACQUIRE);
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
                if ((peek & X_P) && (((peek ^ rs_v) & X_ARCH_ALL) == 0)) {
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
                if (op != 0 && !(v & X_ARCH_ALL)) {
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
    // Fine-grained concurrent shadow PT paths (disabled when LC_HVDBT_GLOBAL_MON_LOCK=1, in non-PAE 32-bit paging, or in SVM guest).
    if (smp && !c->global_mon_lock && !is_nonpae32() && !svm_in_guest()) {
        u64 gpa_peek = w.gpa & ~0xfffULL;
        u8 pi_peek = gpa_peek < PRIV_IPA ? __atomic_load_n(&page_info[gpa_peek >> 12], __ATOMIC_ACQUIRE) : 0;
        if (!(write && (pi_peek & (PI_CODE | PI_PT | PI_NPT)))) {
            if (handle_data_abort_fill_concurrent(v, far, &w, access, write, perm))
                return;
        } else if (write && (pi_peek & PI_PT) && !(pi_peek & (PI_CODE | PI_NPT)) &&
                   !c->profile_mmu_observations && !c->pte_same64 && !in_rep_stub(c->elr)) {
            if (handle_data_abort_pt_write_concurrent(far, &w, access))
                return;
        }
    }
    mon_lock();
    me->lock_site = 4;
    pool_reclaim();
    if (smp && !walk_still_valid(&w)) { // Fast 4-load validation; rewalk only if a guest table entry changed.
        walk_sample = mmu_walk_begin(true);
        w = x86_walk(c->cr3, far, access, true);
        mmu_walk_end(true, walk_sample);
        if (!w.ok || (!is_ram(w.gpa) && !is_direct(w.gpa))) {
            mon_unlock();
            return; // retry the access, which sorts out which of the above it is now
        }
    }
    u64 gpa = w.gpa & ~0xfffULL;
    u8 pi = __atomic_load_n(&page_info[gpa >> 12], __ATOMIC_ACQUIRE);
    if (write && (pi & PI_NPT)) {
        // L1 (or guest) wrote to a write-protected L1 Nested Page Table frame: zap all SVM NPT views & clear PI_NPT.
        shadow_drop_svm_views(0ULL, 0u);
        if (svm_in_guest() && w.is_svm_npt) {
            u64 target_fr = gpa >> 12;
            for (u32 i = 0; i < w.npt_frame_cnt; i++) {
                if (w.npt_frames[i] == target_fr) {
                    // Self-referential NPT (L2 writing to an active L1 NPT frame backing this very translation):
                    // avoid AP_RO retry livelock after track_root() re-arms PI_NPT by delegating this store to TCG.
                    mon_unlock();
                    stop(STOP_UNSUPPORTED, rip_here(c->elr), 25, far, gpa);
                }
            }
        }
        pi = __atomic_load_n(&page_info[gpa >> 12], __ATOMIC_ACQUIRE);
    }
    if (write && (pi & PI_CODE)) {
        // Opt-in JIT-on-JIT SMC fast paths (LC_HVDBT_HOT_SMC=1, STRICTLY CPL=3 64-bit user-mode writers ONLY).
        // Default OFF so V8 W^X / bump-allocated JIT pages take the 1-trap unprotect + dead_slots reuse path
        // without PI_HOT_SMC block fragmentation or private p1 code-cache exhaustion.
        u32 fr = (u32)(gpa >> 12);
        u64 writer_rip = rip_here(c->elr);
        if (!svm_in_guest() && c->opt_hot_smc && c->cpl == 3 && (!c->compat || is_legacy32()) && !(pi & PI_PT) && !in_rep_stub(c->elr) && is_ram(w.gpa)) {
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
            u64 old_val = 0;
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
            else if (n == 4 && !(w.gpa & 3)) // one piece: another vCPU can read the table while this runs
                __atomic_store_n((u32 *)RAM(w.gpa), (u32)val, __ATOMIC_SEQ_CST);
            else
                memcpy(RAM(w.gpa), &val, n);
            if (observe_plain)
                mmu_observe_store(n == 8 ? 1 : 0, observed_old, val);
            pt_slot_changed_impl(w.gpa & ~7ULL, same64, has_old_next, old_val, val);
            if (((w.gpa & 7) + n) > 8)
                pt_slot_changed((w.gpa & ~7ULL) + 8);
            arm_finish(&a, 0);
            mon_unlock();
            return;
        }
        // Compare-and-swap and swap are how kernels update live PTEs. Both
        // W and X forms can hit a tracked frame (including either PTE half).
        // Lock-free walkers update A/D outside mon_lock, so the memory operation
        // itself must be atomic; a locked load followed by a store can lose A/D.
        u32 word = *(u32 *)c->elr;
        bool is_cas = (word & 0xBFE0FC00u) == 0x88E0FC00u;
        bool is_swap = (word & 0xBFE0FC00u) == 0xB8E08000u;
        bool wide_atomic = (word >> 30) & 1;
        if (!(w.gpa & (wide_atomic ? 7 : 3)) && (is_cas || is_swap)) {
            u32 rs = (word >> 16) & 31, rt = word & 31;
            u64 rs_v = rs == 31 ? 0 : c->x[rs], rt_v = rt == 31 ? 0 : c->x[rt];
            u64 old, next;
            if (wide_atomic) {
                u64 expected = rs_v;
                bool changed = is_cas && __atomic_compare_exchange_n((u64 *)RAM(w.gpa), &expected, rt_v,
                    false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
                old = is_cas ? expected : __atomic_exchange_n((u64 *)RAM(w.gpa), rs_v, __ATOMIC_SEQ_CST);
                next = is_cas ? (changed ? rt_v : old) : rs_v;
            } else {
                u32 expected = (u32)rs_v;
                bool changed = is_cas && __atomic_compare_exchange_n((u32 *)RAM(w.gpa), &expected, (u32)rt_v,
                    false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
                old = is_cas ? expected : __atomic_exchange_n((u32 *)RAM(w.gpa), (u32)rs_v, __ATOMIC_SEQ_CST);
                next = is_cas ? (changed ? (u32)rt_v : old) : (u32)rs_v;
            }
            if (next != old)
                pt_slot_changed_impl(w.gpa & ~7ULL, false, wide_atomic, old, next);
            if (is_cas) {
                if (rs != 31)
                    c->x[rs] = old;
            } else if (rt != 31)
                c->x[rt] = old;
            c->elr += 4;
            mon_unlock();
            return;
        }
        // LOCK AND/OR/XOR/ADD as LSE. Guest stores trap, but the independent
        // A/D walkers do not: use the corresponding atomic RMW on the RAM alias.
        if ((word & 0xBF20CC00u) == 0xB8200000u && !(far & ((word >> 30) & 1 ? 7 : 3))) {
            bool wide = (word >> 30) & 1;
            u32 rs = (word >> 16) & 31, rt = word & 31, op = (word >> 12) & 3;
            u64 *slot8 = (u64 *)RAM(w.gpa);
            u32 *slot4 = (u32 *)RAM(w.gpa);
            u64 v = rs == 31 ? 0 : c->x[rs];
            if (!wide) v = (u32)v;
            u64 old;
            if (wide)
                old = op == 0 ? __atomic_fetch_add(slot8, v, __ATOMIC_SEQ_CST) :
                    op == 1 ? __atomic_fetch_and(slot8, ~v, __ATOMIC_SEQ_CST) :
                    op == 2 ? __atomic_fetch_xor(slot8, v, __ATOMIC_SEQ_CST) :
                              __atomic_fetch_or(slot8, v, __ATOMIC_SEQ_CST);
            else
                old = op == 0 ? __atomic_fetch_add(slot4, (u32)v, __ATOMIC_SEQ_CST) :
                    op == 1 ? __atomic_fetch_and(slot4, ~(u32)v, __ATOMIC_SEQ_CST) :
                    op == 2 ? __atomic_fetch_xor(slot4, (u32)v, __ATOMIC_SEQ_CST) :
                              __atomic_fetch_or(slot4, (u32)v, __ATOMIC_SEQ_CST);
            u64 next = op == 0 ? old + v : op == 1 ? old & ~v : op == 2 ? old ^ v : old | v;
            if (!wide) next = (u32)next;
            mmu_observe_store(wide ? 3 : 2, old, next);
            if (next != old)
                pt_slot_changed_impl(w.gpa & ~7ULL, false, wide, old, next);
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
    bool enter_res_x87 = !c->compat && compat && is_legacy32();
    c->cpl = cpl;
    c->compat = compat;
    mon_sync_fp_mode();
    if (enter_res_x87)
        c->mon_fp_mode |= MON_FP_RELOAD_X87;
    view_switch(cr3_key(c->cr3), view_mode());
}

static inline void set_mode_ring_fast(u32 cpl, bool compat) {
    if (svm_in_guest()) {
        set_mode(cpl, compat);
        return;
    }
    if (compat) // what every 32-bit emitter counts on. The SDM leaves these undefined across the switch.
        for (int i = 0; i < 8; i++)
            c->x[i] = (u32)c->x[i];
    if (c->cpl == cpl && c->compat == compat)
        return;
    bool enter_res_x87 = !c->compat && compat && is_legacy32();
    c->cpl = cpl;
    c->compat = compat;
    mon_sync_fp_mode();
    if (enter_res_x87)
        c->mon_fp_mode |= MON_FP_RELOAD_X87;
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
    if (!desc_read(ss, &sd)) {
        svm_check_npf(here);
        raise_gp(ss & ~3u, here);
        return false;
    }
    if ((ss & 3) != cpl || desc_dpl(sd) != cpl || !(sd & DESC_S) || (sd & DESC_CODE) || !(sd & DESC_RW)) {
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

static void deliver(u32 vector, u32 err, bool has_err, u64 ret_rip, bool sw_int) {
    // SVM exception intercept check MUST run before writing CR2 or pushing any L2 IDT frame.
    if (svm_in_guest() && !sw_int && vector < 32u && (c->svm_intercept_excp & (1u << vector))) {
        svm_vmexit(ret_rip, SVM_EXIT_EXCP_BASE + (u64)vector, has_err ? (u64)err : 0ULL,
                   (vector == 14u) ? c->cr2 : 0ULL, 0ULL);
    }
    t2_sync_on_trap();
    bool was_fex = (c->x[R_FS] == (u64)c + 32768ULL);
    fex_unspill_state();
    if (!c->model_kernel) {
        shim_fault(vector, err, ret_rip, c->far);
        return;
    }
    c->irq_shadow_rip = ~0ULL;
    me->shadow_stepping = false;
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
    if (deliver_depth >= 3) {
        if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_SHUTDOWN))
            svm_vmexit(ret_rip, SVM_EXIT_SHUTDOWN, 0ULL, 0ULL, 0ULL);
        stop(STOP_TRIPLE_FAULT, ret_rip, vector, err, c->cr2);
    }
    deliver_depth++;
    if (is_legacy32()) {
        ret_rip = (u32)ret_rip;
        u64 fault_rip = (sw_int && deliver_depth == 1) ? (u32)rip_here(c->elr - 4) : ret_rip;
        u32 ext = sw_int ? 0u : 1u;
        u64 gate;
        if ((vector * 8u + 7u) > c->idtr_limit) {
            if (vector == 8) {
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_SHUTDOWN))
                    svm_vmexit(fault_rip, SVM_EXIT_SHUTDOWN, 0ULL, 0ULL, 0ULL);
                stop(STOP_TRIPLE_FAULT, fault_rip, vector, err, c->cr2);
            }
            deliver(vector == 13 ? 8 : 13, vector == 13 ? 0 : (vector * 8u + 2u + ext), true, fault_rip, false);
            deliver_depth--;
            return;
        }
        if (!guest_read(c->idtr_base + (u64)vector * 8u, &gate, 8, 0)) {
            svm_check_npf(fault_rip);
            if (vector == 8) {
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_SHUTDOWN))
                    svm_vmexit(fault_rip, SVM_EXIT_SHUTDOWN, 0ULL, 0ULL, 0ULL);
                stop(STOP_TRIPLE_FAULT, fault_rip, vector, err, c->cr2);
            }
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
            deliver_depth--;
            stop(STOP_UNSUPPORTED, fault_rip, 20, vector, 0);
        }
        u64 target = (gate & 0xffffULL) | ((gate >> 32) & 0xffff0000ULL);
        u32 sel = (u32)((gate >> 16) & 0xffffu);
        u64 cdesc;
        if (!(sel & ~3u) || !desc_read(sel, &cdesc)) {
            svm_check_npf(fault_rip);
            deliver(13, (sel & ~3u) + ext, true, fault_rip, false);
            deliver_depth--;
            return;
        }
        if (!(cdesc & DESC_S) || !(cdesc & DESC_CODE) || desc_dpl(cdesc) > c->cpl) {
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
            deliver_depth--;
            stop(STOP_UNSUPPORTED, fault_rip, 20, sel, cdesc);
        }
        u32 esp = (u32)c->x[4], old_esp = esp;
        u32 eflags = (u32)rflags_get();
        u32 old_cs = c->seg_sel[1], old_ss = c->seg_sel[2];
        u32 new_ss = old_ss;
        u64 sd = 0;
        bool switched = new_cpl < c->cpl;
        if (switched) {
            u32 off = 4u + 8u * new_cpl;
            u32 tss_esp = 0;
            u16 tss_ss = 0;
            if (off + 5u > c->tss_limit ||
                !guest_read(c->tss_base + off, &tss_esp, 4, 0) ||
                !guest_read(c->tss_base + off + 4u, &tss_ss, 2, 0)) {
                svm_check_npf(fault_rip);
                deliver(10, (c->tr & ~3u) + ext, true, fault_rip, false);
                deliver_depth--;
                return;
            }
            if (!(tss_ss & ~3u) || (tss_ss & 3u) != new_cpl || !desc_read(tss_ss, &sd)) {
                svm_check_npf(fault_rip);
                deliver(10, (tss_ss & ~3u) + ext, true, fault_rip, false);
                deliver_depth--;
                return;
            }
            if (desc_dpl(sd) != new_cpl || !(sd & DESC_S) || (sd & DESC_CODE) || !(sd & DESC_RW)) {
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
                deliver_depth--;
                stop(STOP_UNSUPPORTED, fault_rip, 20, tss_ss, sd);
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
            svm_check_npf(ret_rip);
            if (vector == 8) {
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_SHUTDOWN))
                    svm_vmexit(ret_rip, SVM_EXIT_SHUTDOWN, 0ULL, 0ULL, 0ULL);
                stop(STOP_TRIPLE_FAULT, ret_rip, vector, err, esp);
            }
            c->cr2 = esp;
            deliver(8, 0, true, ret_rip, false);
            deliver_depth--;
            return;
        }
        c->seg_sel[1] = (u16)((sel & ~3u) | new_cpl);
        me->svm_seg_attr[1] = svm_desc_to_attrib(cdesc);
        me->svm_seg_limit[1] = (u32)desc_limit(cdesc);
        if (switched) {
            c->seg_sel[2] = (u16)new_ss;
            me->svm_seg_attr[2] = svm_desc_to_attrib(sd);
            me->svm_seg_limit[2] = (u32)desc_limit(sd);
        }
        c->x[4] = (u64)esp;
        u64 keep = (u64)eflags & ~(RF_TF | RF_NT | RF_RF | RF_VM);
        if (type == 14u)
            keep &= ~RF_IF;
        rflags_set(keep);
        set_mode(new_cpl, true);
        c->halted = 0;
        deliver_depth--;
        c->elr = translate_here(target, 0, 0, false);
        return;
    }
    u64 gate[2];
    if ((vector * 16 + 15) > c->idtr_limit || !guest_read(c->idtr_base + vector * 16, gate, 16, 0)) {
        svm_check_npf(ret_rip);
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
    if (!desc_read(sel, &cdesc)) {
        svm_check_npf(ret_rip);
        deliver(13, sel & ~3u, true, ret_rip, false);
        deliver_depth--;
        return;
    }
    if (!(cdesc & (1ULL << 47)) || !(cdesc & (1ULL << 53))) {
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
            svm_check_npf(ret_rip);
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
        svm_check_npf(ret_rip);
        if (vector == 8) {
            if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_SHUTDOWN))
                svm_vmexit(ret_rip, SVM_EXIT_SHUTDOWN, 0ULL, 0ULL, 0ULL);
            stop(STOP_TRIPLE_FAULT, ret_rip, vector, err, rsp);
        }
        c->cr2 = rsp;
        deliver(8, 0, true, ret_rip, false);
        deliver_depth--;
        return;
    }
    c->seg_sel[1] = (u16)((sel & ~3u) | new_cpl);
    me->svm_seg_attr[1] = svm_desc_to_attrib(cdesc);
    me->svm_seg_limit[1] = (u32)desc_limit(cdesc);
    if (switched) {
        c->seg_sel[2] = (u16)new_cpl;
        me->svm_seg_attr[2] = (u16)(0x0C93u | ((new_cpl & 3u) << 5));
        me->svm_seg_limit[2] = 0xFFFFFFFFu;
    }
    c->x[4] = rsp;
    u64 keep = rflags & ~(RF_TF | RF_NT | RF_RF | RF_VM);
    if (type == 14)
        keep &= ~RF_IF;
    rflags_set(keep);
    set_mode(new_cpl, false);
    c->halted = 0;
    deliver_depth--;
    c->elr = translate_here(target, 0, 0, false);
}

static void irq_deliver_now(u64 rip, u32 apic_vector) {
    u32 vector;
    if (apic_vector) {
        vector = apic_vector;
        c->apic_irr[vector / 32] &= ~(1u << (vector & 31));
        c->apic_isr[vector / 32] |= 1u << (vector & 31);
        if (c->hybrid) {
            c->apic_tmr[vector / 32] &= ~(1u << (vector & 31));
            __atomic_store_n(&c->hybrid_eoi_pending, 1u, __ATOMIC_SEQ_CST);
            hybrid_fast_irr_prio_recompute();
        } else if (c->apic_host_level[vector / 32] & (1u << (vector & 31))) {
            c->apic_tmr[vector / 32] |= 1u << (vector & 31);
        }
    } else {
        vector = c->irq_pending - 1;
        c->irq_pending = 0;
    }
    c->stat_irq++;
    deliver(vector, 0, false, rip, false);
}

// Frames written behind the monitor's back. Same treatment as a store that traps, except that nothing has to be re-run.
static void note_apply(u32 fr) {
    u8 pi = __atomic_fetch_and(&page_info[fr], (u8)~PI_NOTE, __ATOMIC_SEQ_CST);
    if (!(pi & PI_NOTE))
        return;
    if (pi & PI_NPT) {
        shadow_drop_svm_views(0ULL, 0u);
    }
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
    mxcsr_apply(c->resume_mxcsr);
    fp_trap_sync();
    if (c->compat) // TCG leaves the top halves as it found them
        for (int i = 0; i < 8; i++)
            c->x[i] = (u32)c->x[i];
    if ((c->cr4 & (1ULL << 18)) && (c->xcr0 & 4ULL) && mon_ymm_hi_nonzero()) {
        c->avx_active = 1;
    } else {
        c->avx_active = 0;
        if (c->compat || !(c->cr4 & (1ULL << 18)) || !(c->xcr0 & 4ULL)) {
            // Keep v16..v23 untouched in legacy32 (AVX off) unless zeroing 64-bit idle AVX.
        } else {
            mon_ymm_zero();
        }
    }
    mon_sync_fp_mode();
    if (c->mon_fp_mode & MON_FP_RES_X87)
        c->mon_fp_mode |= MON_FP_RELOAD_X87;
    svm_init_seg_cache();
    svm_consume_tlb_ctl();
    view_switch(cr3_key(c->cr3), view_mode());
    c->irq_shadow_rip = ~0ULL;
    if (svm_in_guest() && (c->svm_int_state & 1u)) {
        c->irq_shadow_rip = entry;
        c->svm_int_state &= ~1u;
    }
    me->shadow_stepping = false;
    deliver_depth = 0;
    if (c->tr_flushed) { // the code cache was reset while this vCPU was out: its return stacks hold old addresses
        c->tr_flushed = 0;
        code_cache_reset = true;
        reset_all_return_stacks();
    }
    hv_stimer_check();
    c->elr = translate_here(entry, 0, 0, false);
}

static void sync_host_irq(bool can_acknowledge) {
    c->req_a[0] = can_acknowledge;
    hostcall(HC_IRQ);
    if (c->req_r[0] != ~0ULL)
        c->irq_pending = (u32)c->req_r[0] + 1;
}

static void exit_check(bool after_sync_progress, bool refresh_host_irq);

// Reached through mon_restart with the monitor's stack reset: a stop abandons whatever called it.
void mon_after_stop(void) {
    if (mon_resync) {
        mon_resync = false;
        host_resync();
    }
    deliver_depth = 0;
    exit_check(false, false);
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
    bool gif_open = (c->svm_flags & SVM_F_GIF) != 0;
    bool in_svm = svm_in_guest();
    bool svm_intr_intercept = in_svm && svm_intercept_bit(SVM_EXIT_INTR);
    bool svm_vintr = in_svm && ((c->svm_flags & SVM_F_VINTR) != 0);
    bool svm_hif = in_svm && ((c->svm_flags & SVM_F_HIF) != 0);
    bool if_open = gif_open && ((c->rflags_sys & RF_IF) != 0);
    bool host_irq_can_fire = !in_svm ? if_open
        : (gif_open && (svm_hif || (!svm_vintr && ((c->rflags_sys & RF_IF) != 0))));
    bool may_ack_host_irq = !in_svm ? if_open : (host_irq_can_fire && !svm_intr_intercept && !svm_vintr);
    if (host_irq_can_fire && (!in_svm || !svm_vintr || svm_intr_intercept))
        apic_vector = apic_ready_vector();
    bool host_irq_waiting = host_irq_can_fire &&
        (apic_vector || c->irq_pending || (c->hybrid && __atomic_load_n(&c->irq_line, __ATOMIC_ACQUIRE)));
    bool host_irq_vmexit = in_svm && svm_intr_intercept && host_irq_waiting;
    bool host_irq_deliver = host_irq_waiting && !svm_intr_intercept && !svm_vintr;
    bool virq_waiting = in_svm && if_open && svm_virq_ready() && !(c->svm_int_state & 1u);
    bool waiting = host_irq_vmexit || host_irq_deliver || virq_waiting;
    if (!stop_now && !waiting && !me->shadow_stepping && !(may_ack_host_irq && refresh_host_irq)) {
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
    // Never acknowledge a physical host IRQ into L2 when SVM INTR intercept or V_INTR_MASKING is active.
    bool can_acknowledge = !stop_now && may_ack_host_irq && found && exact && rip != c->irq_shadow_rip;
    bool fast_beats_host = c->hybrid && !in_svm && apic_vector != 0 && !c->irq_pending &&
        (!c->irq_line || (apic_vector & 0xf0u) >= __atomic_load_n(&c->apic_irr_prio, __ATOMIC_ACQUIRE));
    if (in_svm && (svm_intr_intercept || svm_vintr)) {
        if (refresh_host_irq) {
            sync_host_irq(false); // drop HVF virtual IRQ line without acknowledging host vector
            refresh_host_irq = false;
            stop_now = c->stop_requested;
        }
    } else if (fast_beats_host) {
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
    host_irq_waiting = host_irq_can_fire &&
        (apic_vector || c->irq_pending || (c->hybrid && __atomic_load_n(&c->irq_line, __ATOMIC_ACQUIRE)));
    host_irq_vmexit = in_svm && svm_intr_intercept && host_irq_waiting;
    host_irq_deliver = host_irq_waiting && !svm_intr_intercept && !svm_vintr;
    virq_waiting = in_svm && if_open && svm_virq_ready() && !(c->svm_int_state & 1u);
    waiting = host_irq_vmexit || host_irq_deliver || virq_waiting;
    if (!stop_now && !waiting)
        return;
    if (found && exact) {
        if (stop_now && rip != c->irq_shadow_rip) { // the host wants the vCPU at an x86 boundary, with all state in place. Not inside sti's shadow, which resuming would lose: the next boundary will do
            c->stop_requested = 0;
            c->req_a[0] = rip;
            c->req_r[0] = rip;
            bool from_t2 = t2_sync_on_trap();
            if (in_fex)
                fex_unspill_state();
            x87_flush_fast_cache();
            svm_restore_host_hi_regs();
            hostcall(HC_BOUNDARY);
            c->fp_d_valid = 0;
            if (c->hybrid)
                host_resync();
            else if (in_fex || from_t2 || c->req_r[0] != rip || c->tr_flushed) { // restart through native state after unspilling, leaving T2, moving RIP, or resetting the cache
                event_delivered = false;
                c->elr = translate_here(c->req_r[0], 0, 0, false);
            }
            after_sync_progress = false;
            goto again;
        }
        if (host_irq_vmexit && (svm_hif || rip != c->irq_shadow_rip)) {
            svm_vmexit(rip, SVM_EXIT_INTR, 0ULL, 0ULL, 0ULL);
        }
        if (rip != c->irq_shadow_rip) {
            if (host_irq_deliver && (apic_vector || c->irq_pending)) {
                irq_deliver_now(rip, (c->hybrid && c->irq_pending) ? 0 : apic_vector);
                after_sync_progress = false;
                goto again;
            }
            if (virq_waiting) {
                if (svm_intercept_bit(SVM_EXIT_VINTR)) {
                    // Leave V_IRQ set in c->svm_int_ctl for L1 VMCB.
                    svm_vmexit(rip, SVM_EXIT_VINTR, 0ULL, 0ULL, 0ULL);
                }
                u32 vec = (c->svm_vmcb_pa != 0ULL && is_ram(c->svm_vmcb_pa + 0x64ULL))
                    ? ((*(const u32 *)RAM(c->svm_vmcb_pa + 0x64ULL)) & 0xFFu)
                    : ((c->svm_int_ctl >> V_INTR_VECTOR_SHIFT) & 0xFFu);
                c->svm_int_ctl &= ~V_IRQ_MASK;
                c->stat_irq++;
                deliver(vec, 0, false, rip, false);
                after_sync_progress = false;
                goto again;
            }
            return;
        }
        me->shadow_stepping = true; // the instruction after sti runs first
        me->shadow_step_rip = rip;
    }
    c->stat_steps++;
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
    me->svm_seg_attr[1] = 0x0A9Bu;
    me->svm_seg_limit[1] = 0xFFFFFFFFu;
    me->svm_seg_attr[2] = 0x0C93u;
    me->svm_seg_limit[2] = 0xFFFFFFFFu;
    set_mode_ring_fast(0, false);
    u64 lstar = c->lstar;
    u32 sc_slot = c->view & 3u;
    if (__builtin_expect(!c->tr_flushed && !(c->hybrid && (c->dr[7] & 0xffULL)) &&
            me->syscall_cache[sc_slot].arm && me->syscall_cache[sc_slot].view == c->view &&
            me->syscall_cache[sc_slot].rip == lstar &&
            me->syscall_cache[sc_slot].tx_epoch == me->ring_tx_epoch &&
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
    me->svm_seg_attr[1] = leg32 ? 0x0C9Bu : 0x0A9Bu;
    me->svm_seg_limit[1] = 0xFFFFFFFFu;
    me->svm_seg_attr[2] = 0x0C93u;
    me->svm_seg_limit[2] = 0xFFFFFFFFu;
    c->x[4] = leg32 ? (u32)c->sysenter_esp : c->sysenter_esp;
    set_mode_ring_fast(0, leg32);
    u64 eip = leg32 ? (u32)c->sysenter_eip : c->sysenter_eip;
    if (__builtin_expect(!c->tr_flushed && !(c->hybrid && (c->dr[7] & 0xffULL)) &&
            me->sysenter_arm && me->sysenter_view == c->view && me->sysenter_eip == eip &&
            me->sysenter_tx_epoch == me->ring_tx_epoch &&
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
    me->svm_seg_attr[1] = op64 ? 0x0AFBu : 0x0CFBu;
    me->svm_seg_limit[1] = 0xFFFFFFFFu;
    me->svm_seg_attr[2] = 0x0CF3u;
    me->svm_seg_limit[2] = 0xFFFFFFFFu;
    c->x[4] = rsp;
    set_mode_ring_fast(3, !op64);
    if (__builtin_expect(!c->tr_flushed && !(c->hybrid && (c->dr[7] & 0xffULL)) &&
            me->sysexit_arm && me->sysexit_view == c->view && me->sysexit_rip == rip &&
            me->sysexit_tx_epoch == me->ring_tx_epoch &&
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
    me->svm_seg_attr[1] = op64 ? 0x0AFBu : 0x0CFBu;
    me->svm_seg_limit[1] = 0xFFFFFFFFu;
    me->svm_seg_attr[2] = 0x0CF3u;
    me->svm_seg_limit[2] = 0xFFFFFFFFu;
    set_mode_ring_fast(3, !op64);
    u32 sr_slot = (u32)((rip ^ (rip >> 4)) & 7u);
    if (__builtin_expect(!c->tr_flushed && !(c->hybrid && (c->dr[7] & 0xffULL)) &&
            me->sysret_cache[sr_slot].arm && me->sysret_cache[sr_slot].view == c->view &&
            me->sysret_cache[sr_slot].rip == rip &&
            me->sysret_cache[sr_slot].tx_epoch == me->ring_tx_epoch &&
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
    }
    c->elr = arm;
}

static void raise_range_fault(u64 va, u32 n, u32 access, u64 here);

static void do_iret(void) {
    u64 here = rip_here(c->elr - 4);
    if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_IRET))
        svm_vmexit(here, SVM_EXIT_IRET, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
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
            svm_check_npf(here);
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
        if (!desc_read(cs, &cd)) {
            svm_check_npf(here);
            raise_gp(cs & ~3u, here);
            return;
        }
        if (!(cd & DESC_S) || !(cd & DESC_CODE)) {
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
                svm_check_npf(here);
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
                if (!ok)
                    svm_check_npf(here);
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
        me->svm_seg_attr[1] = svm_desc_to_attrib(cd);
        me->svm_seg_limit[1] = (u32)desc_limit(cd);
        if (outer_return) {
            c->seg_sel[SEG_SS] = (u16)new_ss;
            me->svm_seg_attr[SEG_SS] = (u16)(0x0C93u | ((new_cpl & 3u) << 5));
            me->svm_seg_limit[SEG_SS] = 0xFFFFFFFFu;
            for (int i = 0; i < 4; i++) {
                if (cleared_mask & (1u << i)) {
                    u32 sr = dsregs[i];
                    c->seg_sel[sr] = 0;
                    me->svm_seg_attr[sr] = 0;
                    me->svm_seg_limit[sr] = 0;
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
            svm_check_npf(here);
            Walk w = x86_walk(c->cr3, c->x[4], 4, false);
            if (!w.ok && w.is_npf)
                svm_vmexit(here, SVM_EXIT_NPF, w.npf_err, w.npf_gpa, 0ULL);
            if (w.ok) { // the second page of the frame
                w = x86_walk(c->cr3, (c->x[4] | 0xfff) + 1, 4, false);
                if (!w.ok && w.is_npf)
                    svm_vmexit(here, SVM_EXIT_NPF, w.npf_err, w.npf_gpa, 0ULL);
                raise_pf((c->x[4] | 0xfff) + 1, w.fault_err, here);
            } else {
                raise_pf(c->x[4], w.fault_err, here);
            }
            return;
        }
        u32 cs = f[1] & 0xffff;
        u64 cd;
        if (!(cs & ~3u) || !desc_read(cs, &cd)) {
            svm_check_npf(here);
            raise_gp(cs & ~3u, here);
            return;
        }
        if (!(cd & DESC_S) || !(cd & DESC_CODE) || (cs & 3) != 3 || desc_dpl(cd) != 3 || !(cd & DESC_P)) {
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
        me->svm_seg_attr[1] = svm_desc_to_attrib(cd);
        me->svm_seg_limit[1] = (u32)desc_limit(cd);
        c->elr = translate_here(f[0], 0, 0, false);
        return;
    }
    if (c->x[R_S0] != 8)
        stop(STOP_UNSUPPORTED, here, 7, c->x[R_S0], 0); // 16 or 32-bit iret
    c->stat_iret++;
    u64 f[5];
    if (!guest_read(c->x[4], f, 40, c->cpl == 3 ? 4 : 0)) {
        svm_check_npf(here);
        raise_range_fault(c->x[4], 40, c->cpl == 3 ? 4 : 0, here);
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
    if (!desc_read(cs, &cd)) {
        svm_check_npf(here);
        raise_gp(cs & ~3u, here);
        return;
    }
    if (!(cd & (1ULL << 47)) || !(cd & (1ULL << 44)) || !(cd & (1ULL << 43))) {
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
    me->svm_seg_attr[1] = svm_desc_to_attrib(cd);
    me->svm_seg_limit[1] = (u32)desc_limit(cd);
    me->svm_seg_attr[2] = (ss & ~3u) ? (u16)(0x0C93u | ((new_cpl & 3u) << 5)) : 0u;
    me->svm_seg_limit[2] = (ss & ~3u) ? 0xFFFFFFFFu : 0u;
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
                me->svm_seg_attr[sr] = 0;
                me->svm_seg_limit[sr] = 0;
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
    if (w.is_npf)
        svm_vmexit(here, SVM_EXIT_NPF, w.npf_err, w.npf_gpa, 0ULL);
    if (w.fault_err == ~0u)
        raise_gp(0, here);
    else
        raise_pf(va, w.fault_err, here);
}

// Same-privilege ring 3 transfers and flat ring 0 jumps into/out of compatibility
// mode. Ring 0 calls/returns, gates, other rings and 16-bit forms remain on TCG.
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
            svm_check_npf(here);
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
        svm_check_npf(here);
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
        // A long-mode kernel may jump with a null SS and restore it in the
        // first compatibility instructions. This is legal, but not an Engine
        // stack model: let TCG execute that short selector-transition window,
        // rather than manufacture #GP in compat_entry_ok. Ordinary flat-stack
        // kernel jumps stay entirely within the Engine.
        if (privilege == 0 && !(c->seg_sel[SEG_SS] & ~3u))
            stop(STOP_UNSUPPORTED, here, 18, sel, cd);
        if (!compat_entry_ok(cd, c->seg_sel[SEG_SS], privilege, here))
            return;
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
            svm_check_npf(here);
            raise_range_fault(at, opsz * 2, access | 2, here);
            return;
        }
        sp = at;
    } else if (kind == 0)
        sp += opsz * 2 + imm;
    c->x[4] = c->compat ? (u32)sp : sp;
    c->seg_sel[1] = (u16)((sel & ~3u) | privilege);
    me->svm_seg_attr[1] = svm_desc_to_attrib(cd);
    me->svm_seg_limit[1] = (u32)desc_limit(cd);
    set_mode(privilege, to_compat);
    c->elr = translate_here(off, 0, 0, false);
}

// mov to a segment register, or pop. Validates descriptors in both compatibility and 64-bit kernel mode
// per Intel SDM / QEMU seg_helper.c; fs and gs update their hidden base from the GDT/LDT (0 on null).
static void do_mov_seg(void) {
    u32 sr = (u32)c->x[R_S0] & 7, pop = (u32)(c->x[R_S0] >> 8) & 15, sel = (u32)c->x[R_S1] & 0xffff;
    u64 here = rip_here(c->elr - 4), d = 0;
    bool null = !(sel & ~3u);
    if (sr == 1) {
        x86_ud();
        return;
    }
    bool validate = c->compat || c->model_kernel;
    bool got = !null && desc_read(sel, &d);
    if (!null && !got)
        svm_check_npf(here);
    if (!null && !got && (validate || sr >= SEG_FS)) {
        raise_gp(sel & ~3u, here);
        return;
    }
    if (validate) {
        u32 rpl = sel & 3, dpl = desc_dpl(d), err = sel & ~3u;
        if (sr == SEG_SS) {
            if (null) {
                if (c->compat || c->cpl == 3 || rpl != c->cpl) {
                    raise_gp(0, here);
                    return;
                }
            } else {
                if (rpl != c->cpl || dpl != c->cpl || !(d & DESC_S) || (d & DESC_CODE) || !(d & DESC_RW)) {
                    raise_gp(err, here);
                    return;
                }
                if (!(d & DESC_P)) {
                    deliver(12, err, true, here, false);
                    return;
                }
                if (c->compat && (!desc_flat(d) || !(d & DESC_D) || (d & DESC_CONFORMING)))
                    stop(STOP_UNSUPPORTED, here, 13, sel, d);
            }
        } else if (!null) {
            bool code = d & DESC_CODE, conforming = code && (d & DESC_CONFORMING);
            if (!(d & DESC_S) || (code && !(d & DESC_RW)) || (!conforming && (dpl < c->cpl || dpl < rpl))) {
                raise_gp(err, here);
                return;
            }
            if (!(d & DESC_P)) {
                deliver(11, err, true, here, false);
                return;
            }
        }
        if (sr != SEG_SS) {
            seg_note(sr, null ? 0 : d, (u16)sel);
            if (c->compat && (engine_compat_segments_bad(c->seg_bad, c->cpl) & (1u << sr))) // TCG makes the load, and keeps the vCPU until the register changes
                stop(STOP_UNSUPPORTED, here, 13, sel, d);
        }
    } else if (sr != SEG_SS) {
        seg_note(sr, got ? d : 0, (u16)sel);
    }
    c->seg_sel[sr] = (u16)sel;
    if (sr < 6u) {
        me->svm_seg_attr[sr] = null ? 0u : (got ? svm_desc_to_attrib(d) : 0x0C93u);
        me->svm_seg_limit[sr] = null ? 0u : (got ? (u32)desc_limit(d) : 0xFFFFFFFFu);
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
    if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_POPF))
        svm_vmexit(here, SVM_EXIT_POPF, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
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

// CR4_OK is defined above alongside SVM/CR4 architectural constants.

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
    if ((reg == 4 || reg == 5) && (c->cr4 & (1ULL << 3))) { // CR4.DE
        deliver(6, 0, false, here, false);
        return;
    }
    if (svm_in_guest() && (c->svm_intercept_dr_rw & (1u << reg)))
        svm_vmexit(here, SVM_EXIT_READ_DR0 + (u64)reg, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
    if (reg == 4 || reg == 5)
        reg += 2;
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
    if ((reg == 4 || reg == 5) && (c->cr4 & (1ULL << 3))) { // CR4.DE
        deliver(6, 0, false, here, false);
        return;
    }
    if (svm_in_guest() && (c->svm_intercept_dr_rw & (1u << (16u + reg))))
        svm_vmexit(here, SVM_EXIT_WRITE_DR0 + (u64)reg, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
    if (reg == 4 || reg == 5)
        reg += 2;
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
    if (c->cpl != 0) {
        raise_gp(0, here);
        return;
    }
    if (svm_in_guest() && cr < 16ULL && (c->svm_intercept_cr_rw & (1u << (16u + (u32)cr)))) {
        u64 nrip = next_rip_of_pc(c->elr - 4);
        if (!nrip && (cr == 3 || cr == 4))
            nrip = next_rip_lit();
        svm_vmexit(here, SVM_EXIT_WRITE_CR0 + cr, 0ULL, 0ULL, nrip);
    }
    bool leg32 = is_legacy32();
    switch (cr) {
        case 0:
            if (leg32)
                v = (u32)v;
            if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_CR0_SEL_WRITE) &&
                (((c->cr0 ^ v) & ~((1ULL << 3) | (1ULL << 1))) != 0))
                svm_vmexit(here, SVM_EXIT_CR0_SEL_WRITE, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
            if (svm_npt_on()) {
                if (!(v & 1ULL) || ((c->cr0 ^ v) & (1ULL << 31)))
                    stop(STOP_UNSUPPORTED, here, 10, v, 0); // CR0.PE off or CR0.PG toggle -> QEMU updates LMA/mode
            } else if ((v & 0x80000001ULL) != 0x80000001ULL) {
                stop(STOP_UNSUPPORTED, here, 10, v, 0); // paging or protection off
            }
            if ((c->cr0 ^ v) & (1ULL << 16)) {
                c->cr0 = v;
                mon_lock();
                shadow_drop_all();
                mon_unlock();
            } else {
                c->cr0 = v;
            }
            fp_trap_sync();
            mon_sync_fp_mode();
            break;
        case 2:
            c->cr2 = leg32 ? (u32)v : v;
            break;
        case 3: {
            c->stat_cr3++;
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
                    if (!is_legacy32())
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
            if (svm_in_guest() && (c->svm_flags & SVM_F_VINTR)) {
                c->svm_int_ctl = (c->svm_int_ctl & ~V_TPR_MASK) | ((u32)v & V_TPR_MASK);
                break; // mon_sync() invokes exit_check() right after, evaluating V_IRQ immediately
            }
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
#define MSR_TSC 0x10u
#define MSR_APIC_BASE 0x1Bu
#define MSR_CORE_THREAD_COUNT 0x35u
#define MSR_TSC_DEADLINE 0x6E0u
#define MSR_SYSENTER_CS 0x174u
#define MSR_SYSENTER_ESP 0x175u
#define MSR_SYSENTER_EIP 0x176u
#define MSR_TSC_AUX 0xC0000103u
#define MSR_IA32_DEBUGCTLMSR 0x1D9u

// ---- Hyper-V Enlightenments (Microsoft TLFS, EL1 zero-VM-exit fast paths) ----
// Shared with Swift (Engine.swift / Tally.swift) at a dedicated 4 KiB page inside OFF_MON_DATA
// (after the 512 KiB handoff slot, well below OFF_MON_CPU at +1 MiB) so engine_abi.h stays untouched.
#define HV_SHARED_OFF (OFF_MON_DATA + 0x81000ULL)
#define HV_SHARED_MAGIC 0x4856454E4C494748ULL // "HVENLIGH"
#define HV_SHARED_VERSION 1u

#define HV_FEAT_VP_RUNTIME (1u << 0)
#define HV_FEAT_TIME_REF_COUNT (1u << 1)
#define HV_FEAT_SYNIC (1u << 2)
#define HV_FEAT_SYNTIMERS (1u << 3)
#define HV_FEAT_APIC_ACCESS (1u << 4)
#define HV_FEAT_HYPERCALL (1u << 5)
#define HV_FEAT_VP_INDEX (1u << 6)
#define HV_FEAT_REFERENCE_TSC (1u << 9)
#define HV_FEAT_ACCESS_FREQ_MSRS (1u << 11)
#define HV_FEAT_STIMER_DIRECT_EDX (1u << 19)

#define HV_STIMER_CFG_ENABLE (1ULL << 0)
#define HV_STIMER_CFG_PERIODIC (1ULL << 1)
#define HV_STIMER_CFG_LAZY (1ULL << 2)
#define HV_STIMER_CFG_AUTOENABLE (1ULL << 3)
#define HV_STIMER_CFG_DIRECT_MODE (1ULL << 12)
#define HV_STIMER_CFG_VALID_MASK 0x000FFFFFULL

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
    u64 apic_assist_msr;
    u64 stat_msr_time_ref;
    u64 stat_msr_ref_tsc_w;
    u64 stat_msr_eoi;
    u64 stat_msr_eoi_fast;
    u64 stat_msr_tpr_r;
    u64 stat_msr_tpr_w;
    u64 stat_msr_icr_r;
    u64 stat_msr_icr_w;
    u64 stat_msr_apic_assist_w;
    u64 stat_msr_vp_index;
    u64 stat_msr_guest_os_id_w;
    u64 stat_msr_hypercall_w;
    u64 stat_hc_spinwait;
    u64 stat_hc_flush_space;
    u64 stat_hc_flush_list;
    u64 stat_hc_flush_space_ex;
    u64 stat_hc_flush_list_ex;
    u64 stat_hc_flush_gva_reps;
    u64 stat_hc_unknown;
    u64 last_unknown_code;
    u64 pad[3];
} HvCpuShared __attribute__((aligned(64)));

typedef struct {
    u64 magic;
    u32 version;
    u32 enabled;
    u32 feat_eax;
    u32 feat_edx;
    u32 enlighten_eax;
    u32 spinlock_attempts;
    u64 guest_os_id;
    u64 hypercall_msr;
    u64 ref_tsc_msr;
    u32 tsc_seq;
    u32 fast_stimer_ctl; // bit 0: EL1 direct-mode STIMER enabled; bits 31:1: VM reset generation
    HvCpuShared cpu[MAX_VCPUS];
} HvSharedBlock;

typedef struct {
    u32 tsc_sequence;
    u32 reserved1;
    u64 tsc_scale;
    i64 tsc_offset;
} HvReferenceTscPage;

_Static_assert(sizeof(HvCpuShared) == 192, "HvCpuShared must be 192 bytes (3 cache lines) to match Swift");
_Static_assert(__builtin_offsetof(HvSharedBlock, cpu) == 64, "HvSharedBlock.cpu offset must be 64 to match Swift");
_Static_assert(sizeof(HvSharedBlock) <= 4096, "HvSharedBlock must fit within one 4 KiB page");

#define hv_blk ((HvSharedBlock *)PRIV(HV_SHARED_OFF))
static inline bool hv_active(void) {
    return hv_blk->magic == HV_SHARED_MAGIC && hv_blk->enabled != 0;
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

// ---- EL1 direct-mode Hyper-V STIMER0..3 (ZERO BQL, ZERO qemu_main wakeup) ----
// Note: hybrid_apic_vapic reflects legacy 32-bit KVM-VAPIC OptionROM (apic->vapic_paddr != 0),
// NOT Hyper-V hv_vapic (HV_FEAT_APIC_ACCESS, which runs coherently alongside EL1 FAST_STIMER
// via NO_EOI_REQUIRED=0 + HV_MSR_EOI/TPR/ICR fast paths). OptionROM VAPIC requires apic_sync_vapic().
static inline bool hv_fast_stimer_ready(void) {
    return c->hybrid && hv_active() &&
           (__atomic_load_n(&hv_blk->fast_stimer_ctl, __ATOMIC_ACQUIRE) & 1u) != 0 &&
           (hv_blk->feat_eax & HV_FEAT_SYNTIMERS) != 0 &&
           (hv_blk->feat_edx & HV_FEAT_STIMER_DIRECT_EDX) != 0 &&
           __atomic_load_n(&c->hybrid_apic_active, __ATOMIC_ACQUIRE) != 0 &&
           __atomic_load_n(&c->hybrid_apic_vapic, __ATOMIC_ACQUIRE) == 0;
}

static inline void hv_stimer_sync_reset(void) {
    if (!c->hybrid || !hv_active())
        return;
    u32 gen = __atomic_load_n(&hv_blk->fast_stimer_ctl, __ATOMIC_ACQUIRE) >> 1;
    if (__builtin_expect(gen != me->hv_stimer_reset_gen, 0)) {
        me->hv_stimer_reset_gen = gen;
        for (int i = 0; i < 4; i++) {
            me->stimer[i].config = 0;
            me->stimer[i].count = 0;
            me->stimer[i].exp_ns = 0;
            me->stimer[i].deadline_cnt = 0;
            me->stimer[i].fast_owned = false;
            me->stimer[i].checked_host_cfg = false;
        }
        if (me->stimer_vtimer_armed) {
            WSR(cntv_ctl_el0, 2);
            me->stimer_vtimer_armed = false;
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

static inline u64 hv_stimer_earliest_deadline(void) {
    u64 best = 0;
    for (int i = 0; i < 4; i++) {
        u64 d = me->stimer[i].deadline_cnt;
        if (d != 0 && (best == 0 || d < best))
            best = d;
    }
    return best;
}

static void hv_stimer_rearm_vtimer(void) {
    u64 best = hv_stimer_earliest_deadline();
    if (best != 0) {
        WSR(cntv_cval_el0, best);
        WSR(cntv_ctl_el0, 1);
        me->stimer_vtimer_armed = true;
    } else if (me->stimer_vtimer_armed) {
        WSR(cntv_ctl_el0, 2);
        me->stimer_vtimer_armed = false;
    }
}

static void hv_stimer_deliver_local(HvFastStimer *st, u64 now_ns, u64 now_cnt) {
    u64 cfg = st->config;
    if (!(cfg & HV_STIMER_CFG_ENABLE))
        return;
    if (cfg & HV_STIMER_CFG_PERIODIC) {
        u64 period_ticks = st->count > 500ULL ? st->count : 500ULL;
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
    u32 vec = (u32)((cfg >> 4) & 0xFFu);
    if (vec >= 16u) {
        apic_set_irr(vec);
        hybrid_fast_irr_prio_raise(c, vec & 0xf0u);
    }
}

static void hv_stimer_arm_local(HvFastStimer *st) {
    u64 cfg = st->config;
    u64 count = st->count;
    if (!(cfg & HV_STIMER_CFG_ENABLE) || count == 0) {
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
            hv_stimer_deliver_local(st, now_ns, now_cnt);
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
        if (me->stimer_vtimer_armed) {
            WSR(cntv_ctl_el0, 2);
            me->stimer_vtimer_armed = false;
        }
        return;
    }
    u64 now_cnt = RSR(cntvct_el0);
    u64 now_ns = (now_cnt + c->tsc_counter_offset) * 125ULL / 3ULL + c->tsc_ns_offset;
    for (int i = 0; i < 4; i++) {
        HvFastStimer *st = &me->stimer[i];
        if (!st->fast_owned || st->exp_ns == 0)
            continue;
        if (now_ns >= st->exp_ns) {
            hv_stimer_deliver_local(st, now_ns, now_cnt);
        } else {
            st->deadline_cnt = hv_ns_to_deadline_cnt(st->exp_ns, now_ns, now_cnt);
        }
    }
    hv_stimer_rearm_vtimer();
}

static void hv_stimer_flush_one_to_host(int idx) {
    HvFastStimer *st = &me->stimer[idx];
    if (!st->fast_owned)
        return;
    u64 cfg = st->config;
    u64 cnt = st->count;
    st->fast_owned = false;
    st->checked_host_cfg = false;
    st->exp_ns = 0;
    st->deadline_cnt = 0;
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

static void hv_stimer_flush_to_host(void) {
    if (!c->hybrid || !hv_active())
        return;
    hv_stimer_sync_reset();
    for (int i = 0; i < 4; i++) {
        if (me->stimer[i].fast_owned)
            hv_stimer_flush_one_to_host(i);
    }
}

static void hv_prepare_guest_page_write(u64 gpa) {
    LOCK_REQUIRED();
    u32 fr = (u32)(gpa >> 12);
    u8 pi = __atomic_load_n(&page_info[fr], __ATOMIC_ACQUIRE);
    if (pi & PI_NPT) {
        shadow_drop_svm_views(0ULL, 0u);
        pi = __atomic_load_n(&page_info[fr], __ATOMIC_ACQUIRE);
    }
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
}

static bool hv_setup_hypercall_page(u64 val) {
    mon_lock();
    u64 os_id = __atomic_load_n(&hv_blk->guest_os_id, __ATOMIC_ACQUIRE);
    if (!(val & 1ULL) || !os_id) {
        __atomic_store_n(&hv_blk->hypercall_msr, val & ~1ULL, __ATOMIC_RELEASE);
        mon_unlock();
        return true;
    }
    u64 gpa = val & ~0xFFFULL;
    if (!is_ram(gpa)) {
        mon_unlock();
        return false;
    }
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
    mon_unlock();
    return true;
}

static bool hv_setup_ref_tsc_page(u64 val) {
    mon_lock();
    if (!(val & 1ULL)) {
        u64 old = __atomic_load_n(&hv_blk->ref_tsc_msr, __ATOMIC_ACQUIRE);
        if (old & 1ULL) {
            u64 old_gpa = old & ~0xFFFULL;
            if (is_ram(old_gpa)) {
                HvReferenceTscPage *opg = (HvReferenceTscPage *)RAM(old_gpa);
                __atomic_store_n(&opg->tsc_sequence, 0u, __ATOMIC_RELEASE);
            }
        }
        __atomic_store_n(&hv_blk->ref_tsc_msr, val, __ATOMIC_RELEASE);
        mon_unlock();
        return true;
    }
    u64 gpa = val & ~0xFFFULL;
    if (!is_ram(gpa)) {
        mon_unlock();
        return false;
    }
    u64 tsc_freq = hv_tsc_freq_hz();
    u64 scale = 0, rem = 0;
    if (!udiv128(10000000ULL, 0, tsc_freq, &scale, &rem)) {
        mon_unlock();
        return false;
    }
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
    mon_unlock();
    return true;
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
    hv_blk->cpu[cpu_index()].apic_assist_msr = val;
    return true;
}

static bool hv_rdmsr(u32 m, u64 *v) {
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
            *v = hvc->apic_assist_msr;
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
    u32 feat = hv_blk->feat_eax;
    HvCpuShared *hvc = &hv_blk->cpu[cpu_index()];
    switch (m) {
        case HV_MSR_GUEST_OS_ID:
            hvc->stat_msr_guest_os_id_w++;
            __atomic_store_n(&hv_blk->guest_os_id, v, __ATOMIC_RELEASE);
            if (!v)
                __atomic_store_n(&hv_blk->hypercall_msr,
                                 __atomic_load_n(&hv_blk->hypercall_msr, __ATOMIC_RELAXED) & ~1ULL,
                                 __ATOMIC_RELEASE);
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
            if (c->hybrid) {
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
            if (c->hybrid) {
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
            if (c->hybrid) {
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
                    c->req_a[0] = m;
                    c->req_a[1] = v;
                    hostcall(HC_WRMSR);
                    return !c->req_r[1];
                }
                if (m >= HV_MSR_STIMER0_CONFIG && m <= HV_MSR_STIMER3_COUNT &&
                    (feat & HV_FEAT_SYNTIMERS)) {
                    hv_stimer_sync_reset();
                    int idx = (int)((m - HV_MSR_STIMER0_CONFIG) / 2u);
                    bool is_count = ((m - HV_MSR_STIMER0_CONFIG) & 1u) != 0;
                    HvFastStimer *st = &me->stimer[idx];
                    if (!is_count) {
                        st->checked_host_cfg = false;
                        if ((v & HV_STIMER_CFG_DIRECT_MODE) && hv_fast_stimer_ready()) {
                            if (!st->fast_owned) {
                                // One-time handoff from QEMU: read any pre-written COUNT and disarm QEMU QEMUTimer.
                                c->req_a[0] = HV_MSR_STIMER0_COUNT + (u32)idx * 2u;
                                hostcall(HC_RDMSR);
                                st->count = c->req_r[1] ? 0ULL : c->req_r[0];
                                c->req_a[0] = m;
                                c->req_a[1] = 0;
                                hostcall(HC_WRMSR);
                                st->fast_owned = true;
                            }
                            st->config = v & HV_STIMER_CFG_VALID_MASK;
                            if (st->config & HV_STIMER_CFG_ENABLE) {
                                hv_stimer_arm_local(st);
                            } else {
                                st->exp_ns = 0;
                                st->deadline_cnt = 0;
                                hv_stimer_rearm_vtimer();
                            }
                            return true;
                        }
                        if (st->fast_owned) {
                            if (v == 0) {
                                st->config = 0;
                                st->exp_ns = 0;
                                st->deadline_cnt = 0;
                                hv_stimer_rearm_vtimer();
                                return true;
                            }
                            // Switching to non-direct (SynIC message) mode: hand back to QEMU cleanly.
                            u64 saved_cnt = st->count;
                            st->fast_owned = false;
                            st->exp_ns = 0;
                            st->deadline_cnt = 0;
                            hv_stimer_rearm_vtimer();
                            c->req_a[0] = HV_MSR_STIMER0_COUNT + (u32)idx * 2u;
                            c->req_a[1] = saved_cnt;
                            hostcall(HC_WRMSR);
                        }
                    } else {
                        if (!st->fast_owned && !st->checked_host_cfg && hv_fast_stimer_ready()) {
                            // Reclaim direct-mode STIMER initialized in TCG/early boot or after an FB_HLT flush.
                            u32 cfg_msr = HV_MSR_STIMER0_CONFIG + (u32)idx * 2u;
                            c->req_a[0] = cfg_msr;
                            hostcall(HC_RDMSR);
                            st->checked_host_cfg = true;
                            if (!c->req_r[1] && (c->req_r[0] & HV_STIMER_CFG_DIRECT_MODE)) {
                                u64 hcfg = c->req_r[0] & HV_STIMER_CFG_VALID_MASK;
                                c->req_a[0] = cfg_msr;
                                c->req_a[1] = 0;
                                hostcall(HC_WRMSR);
                                st->config = hcfg;
                                st->fast_owned = true;
                            }
                        }
                        if (st->fast_owned) {
                            if (!hv_fast_stimer_ready()) {
                                hv_stimer_flush_one_to_host(idx);
                            } else {
                                st->count = v;
                                if (v == 0) {
                                    st->config &= ~HV_STIMER_CFG_ENABLE;
                                    st->exp_ns = 0;
                                    st->deadline_cnt = 0;
                                    hv_stimer_rearm_vtimer();
                                } else {
                                    if (st->config & HV_STIMER_CFG_AUTOENABLE)
                                        st->config |= HV_STIMER_CFG_ENABLE;
                                    if (st->config & HV_STIMER_CFG_ENABLE)
                                        hv_stimer_arm_local(st);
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
    if (!hv_active() || c->cpl != 0 || svm_in_guest())
        return false;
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

    u64 in_ctrl = c->x[1]; // RCX
    u64 in_param = c->x[2]; // RDX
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
    c->x[0] = result;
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
            return true;
        default:
            return false;
    }
}

// Sensor/perf MSRs verified to hit `default: break;` (no-op) in QEMU helper_wrmsr.
static bool msr_is_noop_write(u32 m) {
    return m == 0x150u || m == 0x38du || m == 0x38fu;
}

// The MSRs that live here in hybrid mode. Everything else is QEMU's.
static bool msr_is_monitors(u32 m) {
    return m == MSR_EFER || m == MSR_STAR || m == MSR_LSTAR || m == MSR_CSTAR || m == MSR_SFMASK || m == MSR_FS || m == MSR_GS || m == MSR_KGS || m == MSR_SYSENTER_CS || m == MSR_SYSENTER_ESP || m == MSR_SYSENTER_EIP;
}

static bool msr_is_hv_range(u32 m) {
    return !svm_in_guest() && hv_active() && m >= 0x40000000u && m <= 0x400001FFu;
}

static bool msr_is_host_freq(u32 m) {
    return m == 0xceu || m == 0xe7u || m == 0xe8u || m == 0x198u;
}

static bool msr_is_monitors_read(u32 m) {
    return msr_is_monitors(m) || m == MSR_TSC ||
           m == MSR_TSC_AUX || m == MSR_IA32_DEBUGCTLMSR ||
           (m == MSR_APIC_BASE && c->hybrid_apic_base_msr != 0) ||
           (m == MSR_CORE_THREAD_COUNT && c->msr_core_thread_count != 0) ||
           ((m == 0x10au || m == 0x48u) && c->msr_arch_capabilities != 0) ||
           msr_is_hv_range(m) ||
           msr_is_host_freq(m) ||
           msr_is_zero_read(m);
}

static bool msr_is_monitors_write(u32 m) {
    return msr_is_monitors(m) || msr_is_hv_range(m) ||
           m == MSR_TSC_AUX || m == MSR_IA32_DEBUGCTLMSR ||
           ((m == 0x48u || m == 0x49u) && c->msr_arch_capabilities != 0) ||
           m == 0xe7u || m == 0xe8u ||
           msr_is_noop_write(m);
}

static bool rdmsr(u32 m, u64 *v) {
    if (msr_is_hv_range(m))
        return hv_rdmsr(m, v);
    switch (m) {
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
        case MSR_TSC_AUX:
            *v = c->msr_tsc_aux;
            return true;
        case MSR_IA32_DEBUGCTLMSR:
            *v = c->msr_debugctl;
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
        case MSR_TSC_AUX:
            c->msr_tsc_aux = v;
            return true;
        case MSR_IA32_DEBUGCTLMSR:
            if (v == 0ULL) {
                c->msr_debugctl = 0ULL;
                return true;
            }
            break;
        case MSR_APIC_BASE:
            c->apic_base = v & 0xFFFFF000ULL;
            c->apic_enabled = (v >> 11) & 1;
            return true;
        case 0x48u: // MSR_IA32_SPEC_CTRL (IBRS | STIBP | SSBD | PSFD | BHI_DIS_S)
            if (c->msr_arch_capabilities != 0) {
                if (v & ~0x487ULL)
                    return false;
                c->msr_spec_ctrl = v;
                return true;
            }
            break;
        case 0x49u: // MSR_IA32_PRED_CMD (IBPB | SBPB): write-only fast NOP in EL1
            if (c->msr_arch_capabilities != 0) {
                if (v & ~0x81ULL)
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

// CR0.TS: lazy FP switching in a real kernel relies on #NM. FPEN traps EL0's SIMD to EL1, whichever x86 instruction it belongs to.
static void fp_trap_sync(void) {
    WSR(cpacr_el1, (c->cr0 & 8) ? 1ULL << 20 : 3ULL << 20);
    __asm__ volatile("isb");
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
    u64 rem = hi, quo = 0;
    for (int i = 63; i >= 0; i--) {
        bool top = rem >> 63;
        rem = rem << 1 | ((lo >> i) & 1);
        if (top || rem >= d) {
            rem -= d;
            quo |= 1ULL << i;
        }
    }
    *q = quo;
    *r = rem;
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
    if (!count || !c->model_kernel || svm_in_guest() || (c->cpl != 0 && c->cpl != 3) || c->compat > 1 ||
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
        (page_info[dest.gpa >> 12] & (PI_CODE | PI_PT | PI_NPT)) ||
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
        (page_info[dest.gpa >> 12] & (PI_CODE | PI_PT | PI_NPT)) ||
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

#define HLT_POLL_STEP_TICKS 360u  // 15 us initial step on rapid (<100 us) wakeups
#define HLT_POLL_MAX_TICKS  1920u // 80 us max adaptive poll window
#define HLT_FAST_WAKE_TICKS 2400u // < 100 us sleep+ISR grows poll; >= 100 us resets to 0 for zero idle burn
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

static void svm_check_msr_intercept(bool is_write) {
    if (!svm_in_guest() || !svm_intercept_bit(SVM_EXIT_MSR))
        return;
    u64 rip = rip_here(c->elr - 4);
    u64 nrip = next_rip_of_pc(c->elr - 4);
    u64 msrpm = c->svm_msrpm_base_pa & ~0xfffULL;
    if (!is_ram(msrpm) || !is_ram(msrpm + 4096ULL))
        stop(STOP_UNSUPPORTED, rip, 23, msrpm, (u32)c->x[1]);
    u32 msr = (u32)c->x[1];
    u32 off, bit;
    if (msr <= 0x00001FFFu) {
        off = 0x0000u + (msr >> 2);
        bit = (msr & 3u) * 2u + (is_write ? 1u : 0u);
    } else if (msr >= 0xC0000000u && msr <= 0xC0001FFFu) {
        off = 0x0800u + ((msr - 0xC0000000u) >> 2);
        bit = (msr & 3u) * 2u + (is_write ? 1u : 0u);
    } else if (msr >= 0xC0010000u && msr <= 0xC0011FFFu) {
        off = 0x1000u + ((msr - 0xC0010000u) >> 2);
        bit = (msr & 3u) * 2u + (is_write ? 1u : 0u);
    } else {
        // AMD APM Vol 2 §15.11: any MSR outside the three 8K-MSR bitmap ranges is always intercepted.
        svm_vmexit(rip, SVM_EXIT_MSR, is_write ? 1ULL : 0ULL, 0ULL, nrip);
    }
    u8 byte = *(const u8 *)RAM(msrpm + off);
    if (byte & (1u << bit))
        svm_vmexit(rip, SVM_EXIT_MSR, is_write ? 1ULL : 0ULL, 0ULL, nrip);
}

// ---- Stage 2B: EL1 Fast VMRUN / #VMEXIT / CLGI / STGI / VMLOAD / VMSAVE / VMMCALL / INVLPGA ----
static u32 svm_compute_seg_bad(u16 es_sel, u16 es_attr, u32 es_lim, u64 es_base,
                               u16 ds_sel, u16 ds_attr, u32 ds_lim, u64 ds_base) {
    u32 bad = 0;
    bad |= engine_compat_segment_bad(0, es_sel, svm_attrib_to_flags(es_attr), es_base, es_lim);
    bad |= engine_compat_segment_bad(3, ds_sel, svm_attrib_to_flags(ds_attr), ds_base, ds_lim);
    u16 fs_attr = me->svm_seg_attr[4];
    u32 fs_lim = me->svm_seg_limit[4];
    if (!fs_attr && (c->seg_sel[4] & ~3u)) {
        fs_attr = (u16)(0x0C93u | ((c->seg_sel[4] & 3u) << 5));
        fs_lim = 0xFFFFFFFFu;
    }
    u16 gs_attr = me->svm_seg_attr[5];
    u32 gs_lim = me->svm_seg_limit[5];
    if (!gs_attr && (c->seg_sel[5] & ~3u)) {
        gs_attr = (u16)(0x0C93u | ((c->seg_sel[5] & 3u) << 5));
        gs_lim = 0xFFFFFFFFu;
    }
    bad |= engine_compat_segment_bad(4, c->seg_sel[4], svm_attrib_to_flags(fs_attr), c->x[R_FS], fs_lim);
    bad |= engine_compat_segment_bad(5, c->seg_sel[5], svm_attrib_to_flags(gs_attr), c->x[R_GS], gs_lim);
    return bad;
}

static void svm_init_seg_cache(void) {
    bool cs64 = !c->compat && ((c->efer & EFER_LMA) != 0);
    me->svm_seg_attr[1] = (u16)((cs64 ? 0x029Bu : 0x0C9Bu) | ((c->cpl & 3u) << 5));
    me->svm_seg_limit[1] = 0xFFFFFFFFu;
    for (u32 i = 0; i < 6u; i++) {
        if (i == 1u)
            continue;
        if (c->seg_sel[i] & ~3u) {
            u32 dpl = (i == 2u) ? (c->cpl & 3u) : (c->seg_sel[i] & 3u);
            me->svm_seg_attr[i] = (u16)(0x0C93u | (dpl << 5));
            me->svm_seg_limit[i] = 0xFFFFFFFFu;
        } else {
            me->svm_seg_attr[i] = 0u;
            me->svm_seg_limit[i] = 0u;
        }
    }
    if (svm_in_guest() && svm_page_is_plain_ram(c->svm_vmcb_pa)) {
        const SvmVmcb *vmcb = (const SvmVmcb *)RAM(c->svm_vmcb_pa);
        const SvmVmcbSeg *segs[4] = {&vmcb->save.es, &vmcb->save.cs, &vmcb->save.ss, &vmcb->save.ds};
        for (u32 i = 0; i < 4u; i++) {
            if (segs[i]->selector == c->seg_sel[i]) {
                if (i == 1u) {
                    bool attr64 = (segs[i]->attrib & 0x200u) && !(segs[i]->attrib & 0x400u);
                    if (attr64 != cs64)
                        continue;
                }
                me->svm_seg_attr[i] = segs[i]->attrib;
                me->svm_seg_limit[i] = segs[i]->limit;
            }
        }
    }
    me->svm_tr_attr = (c->tr & ~3u) ? 0x008Bu : 0u;
    me->svm_ldtr_attr = (c->ldtr & ~3u) ? 0x0082u : 0u;
    me->svm_host_hi_saved = false;
}

static void svm_restore_host_hi_regs(void) {
    if (!me->svm_host_hi_saved)
        return;
    for (u32 i = 0; i < 8u; i++)
        c->x[8u + i] = me->svm_host_r8_15[i];
    u64 fp[16][2] __attribute__((aligned(16)));
    mon_fp_save(fp);
    for (u32 i = 0; i < 8u; i++) {
        fp[8u + i][0] = me->svm_host_xmm8_15[i][0];
        fp[8u + i][1] = me->svm_host_xmm8_15[i][1];
    }
    mon_fp_restore(fp);
    me->svm_host_hi_saved = false;
}

static void svm_fp_sync_after_switch(bool entering_legacy32) {
    fp_trap_sync();
    if ((c->cr4 & CR4_OSXSAVE) && (c->xcr0 & 4ULL) && mon_ymm_hi_nonzero()) {
        c->avx_active = 1;
    } else {
        c->avx_active = 0;
        if (!c->compat && (c->cr4 & CR4_OSXSAVE) && (c->xcr0 & 4ULL))
            mon_ymm_zero();
    }
    u32 m = mon_compute_fp_mode();
    if (entering_legacy32 && (m & MON_FP_RES_X87))
        m |= MON_FP_RELOAD_X87;
    c->mon_fp_mode = m;
}

static void svm_decode_assist_fetch(SvmVmcb *vmcb, u64 rip) {
    u8 buf[15];
    memset(buf, 0, sizeof(buf));
    u8 len = 0;
    u32 access = 16u | (c->cpl == 3 ? 4u : 0u);
    bool is32 = c->compat || is_legacy32();
    bool saved_any = walk_any_tables;
    walk_any_tables = true;
    u64 cached_page = ~0ULL;
    u64 cached_gpa = 0ULL;
    for (u8 i = 0; i < 15u; i++) {
        u64 cur = is32 ? (u32)(rip + i) : (rip + i);
        u64 page = cur & ~0xFFFULL;
        if (page != cached_page) {
            Walk w = x86_walk(c->cr3, cur, access, false);
            if (!w.ok || !is_ram(w.gpa))
                break;
            cached_page = page;
            cached_gpa = w.gpa & ~0xFFFULL;
        }
        buf[i] = *(const u8 *)RAM(cached_gpa | (cur & 0xFFFULL));
        len = (u8)(i + 1u);
    }
    walk_any_tables = saved_any;
    vmcb->control.insn_len = len;
    memcpy(vmcb->control.insn_bytes, buf, 15);
}

_Noreturn static void svm_vmexit(u64 rip, u64 code, u64 info1, u64 info2, u64 next_rip) {
    mon_unlock_all();
    t2_sync_on_trap();
    fex_unspill_state();
    x87_flush_fast_cache();
    me->trap_pc = 0ULL;
    me->t2_synced = false;
    me->npf_pending = false;

    bool fast_ok = c->svm_el1_fast_enable != 0u &&
                   svm_in_guest() &&
                   code != SVM_EXIT_SHUTDOWN &&
                   svm_page_is_plain_ram(c->svm_vmcb_pa) &&
                   svm_page_is_plain_ram(c->svm_hsave_pa);
    const SvmVmcb *hsave = NULL;
    if (fast_ok) {
        hsave = (const SvmVmcb *)RAM(c->svm_hsave_pa);
        u64 h_efer = hsave->save.efer;
        u64 h_cr0 = hsave->save.cr0;
        u64 h_cr4 = hsave->save.cr4;
        u64 h_rflags = hsave->save.rflags;
        u16 h_cs_attr = hsave->save.cs.attrib;
        u64 h_rip = hsave->save.rip;
        if (!((h_efer & EFER_LMA) &&
              (h_cs_attr & 0x200u) &&
              !(h_cs_attr & 0x400u) &&
              (h_cr0 & CR0_PG) &&
              !(h_cr4 & ~CR4_OK) &&
              !(h_rflags & (RF_TF | RF_VM)) &&
              canonical(h_rip))) {
            fast_ok = false;
        }
    }

    if (fast_ok) {
        SvmVmcb *vmcb = (SvmVmcb *)RAM(c->svm_vmcb_pa);
        bool l2_is32 = c->compat || is_legacy32();
        u64 l2_rip = l2_is32 ? (u32)rip : rip;
        u64 l2_rflags = rflags_get();

        // Populate VMCB control exit fields (matching QEMU svm_do_vmexit() & do_vmexit()).
        vmcb->control.exit_code = code;
        vmcb->control.exit_info_1 = info1;
        vmcb->control.exit_info_2 = info2;
        if (c->svm_features & CPUID_SVM_NRIPSAVE) {
            u64 nrip_val = 0ULL;
            if (svm_exit_has_nrip(code)) {
                nrip_val = (code == SVM_EXIT_IOIO) ? info2 : next_rip;
                if (l2_is32)
                    nrip_val = (u32)nrip_val;
            }
            vmcb->control.next_rip = nrip_val;
        }
        if (c->svm_features & CPUID_SVM_DECODEASSIST) {
            if (code == SVM_EXIT_NPF || code == SVM_EXIT_EXCP_BASE + 14ULL) {
                svm_decode_assist_fetch(vmcb, l2_rip);
            } else {
                vmcb->control.insn_len = 0u;
            }
        }
        vmcb->control.int_state = (c->irq_shadow_rip == rip || c->irq_shadow_rip == l2_rip) ? 1u : 0u;
        vmcb->control.int_ctl = c->svm_int_ctl;
        vmcb->control.exit_int_info = vmcb->control.event_inj;
        vmcb->control.exit_int_info_err = vmcb->control.event_inj_err;
        vmcb->control.event_inj = 0u;

        // Save L2 state into VMCB (matching QEMU do_vmexit() lines 998-1057).
        if (c->svm_flags & SVM_F_NPT_EN)
            vmcb->save.g_pat = c->msr_pat;

        vmcb->save.es.selector = c->seg_sel[0];
        vmcb->save.es.attrib = me->svm_seg_attr[0];
        vmcb->save.es.limit = me->svm_seg_limit[0];
        vmcb->save.es.base = 0ULL;

        vmcb->save.cs.selector = c->seg_sel[1];
        vmcb->save.cs.attrib = me->svm_seg_attr[1];
        vmcb->save.cs.limit = me->svm_seg_limit[1];
        vmcb->save.cs.base = 0ULL;

        vmcb->save.ss.selector = c->seg_sel[2];
        vmcb->save.ss.attrib = me->svm_seg_attr[2];
        vmcb->save.ss.limit = me->svm_seg_limit[2];
        vmcb->save.ss.base = 0ULL;

        vmcb->save.ds.selector = c->seg_sel[3];
        vmcb->save.ds.attrib = me->svm_seg_attr[3];
        vmcb->save.ds.limit = me->svm_seg_limit[3];
        vmcb->save.ds.base = 0ULL;

        vmcb->save.gdtr.base = c->gdtr_base;
        vmcb->save.gdtr.limit = c->gdtr_limit;
        vmcb->save.idtr.base = c->idtr_base;
        vmcb->save.idtr.limit = c->idtr_limit;

        vmcb->save.efer = c->efer;
        vmcb->save.cr0 = c->cr0;
        vmcb->save.cr2 = c->cr2;
        vmcb->save.cr3 = c->cr3;
        vmcb->save.cr4 = c->cr4;
        vmcb->save.rflags = l2_rflags;
        vmcb->save.rip = l2_rip;
        vmcb->save.rsp = l2_is32 ? (u32)c->x[4] : c->x[4];
        vmcb->save.rax = l2_is32 ? (u32)c->x[0] : c->x[0];
        vmcb->save.dr7 = c->dr[7];
        vmcb->save.dr6 = c->dr[6];
        vmcb->save.cpl = (u8)(c->cpl & 3u);

        // Restore L1 R8..R15 and XMM8..XMM15 if we switched from 64-bit L1 into legacy32 L2.
        svm_restore_host_hi_regs();

        // Clear SVM guest state & restore L1 host state from HSAVE.
        c->svm_flags &= ~(SVM_F_IN_GUEST | SVM_F_NPT_EN | SVM_F_GIF | SVM_F_HIF |
                          SVM_F_VINTR | SVM_F_VGIF | SVM_F_HOST_PAE32 | SVM_F_HOST_NXE);
        c->svm_intercept = 0ULL;
        c->svm_intercept_cr_rw = 0u;
        c->svm_intercept_dr_rw = 0u;
        c->svm_intercept_excp = 0u;
        c->svm_int_ctl = 0u;
        c->svm_int_state = 0u;
        c->svm_tlb_ctl = 0u;
        c->tsc_offset = c->svm_host_tsc_offset;
        c->svm_tsc_offset = 0ULL;
        c->msr_pat = c->svm_host_pat;
        c->irq_shadow_rip = ~0ULL;

        c->gdtr_base = hsave->save.gdtr.base;
        c->gdtr_limit = hsave->save.gdtr.limit;
        c->idtr_base = hsave->save.idtr.base;
        c->idtr_limit = hsave->save.idtr.limit;
        c->cr0 = hsave->save.cr0 | CR0_PE;
        c->cr4 = hsave->save.cr4;
        c->cr3 = hsave->save.cr3;
        c->efer = hsave->save.efer;
        svm_load_rflags(hsave->save.rflags & ~(RF_RF | RF_VM));

        c->seg_sel[0] = hsave->save.es.selector; me->svm_seg_attr[0] = hsave->save.es.attrib; me->svm_seg_limit[0] = hsave->save.es.limit;
        c->seg_sel[1] = hsave->save.cs.selector; me->svm_seg_attr[1] = hsave->save.cs.attrib; me->svm_seg_limit[1] = hsave->save.cs.limit;
        c->seg_sel[2] = hsave->save.ss.selector; me->svm_seg_attr[2] = hsave->save.ss.attrib; me->svm_seg_limit[2] = hsave->save.ss.limit;
        c->seg_sel[3] = hsave->save.ds.selector; me->svm_seg_attr[3] = hsave->save.ds.attrib; me->svm_seg_limit[3] = hsave->save.ds.limit;
        c->cpl = 0u;
        c->compat = 0u;
        c->seg_bad = svm_compute_seg_bad(hsave->save.es.selector, hsave->save.es.attrib, hsave->save.es.limit, hsave->save.es.base,
                                         hsave->save.ds.selector, hsave->save.ds.attrib, hsave->save.ds.limit, hsave->save.ds.base);

        u64 host_rip = hsave->save.rip;
        c->x[4] = hsave->save.rsp;
        c->x[0] = hsave->save.rax;
        c->dr[6] = hsave->save.dr6;
        c->dr[7] = hsave->save.dr7 & ~0xFFULL;
        c->svm_exit_valid = 0u;
        c->stat_svm_fast_vmexit++;
        if (code == SVM_EXIT_NPF)
            c->stat_svm_npf++;

        svm_fp_sync_after_switch(false);
        view_switch(cr3_key(c->cr3), view_mode());
        mon_resync = false;
        me->npf_pending = false;
        me->shadow_stepping = false;
        deliver_depth = 0;
        c->elr = translate_here(host_rip, 0, 0, false);
        mon_restart();
    }

    // Slow path: Stage 2A STOP_SVM_VMEXIT -> HC_FALLBACK -> QEMU svm_do_vmexit().
    svm_restore_host_hi_regs();
    if (c->irq_shadow_rip == rip)
        c->svm_int_state |= 1u;
    else
        c->svm_int_state &= ~1u;
    c->svm_exit_code = code;
    c->svm_exit_info1 = info1;
    c->svm_exit_info2 = info2;
    c->svm_exit_next_rip = next_rip;
    c->svm_exit_valid = 1u;
    c->stat_svm_exits++;
    if (code == SVM_EXIT_NPF)
        c->stat_svm_npf++;
    c->req_a[0] = STOP_SVM_VMEXIT;
    c->req_a[1] = rip;
    c->req_a[2] = code;
    c->req_a[3] = info1;
    c->req_a[4] = info2;
    if (c->hybrid) {
        c->req_r[0] = rip;
        hostcall(HC_FALLBACK);
        c->fp_d_valid = 0;
        c->svm_exit_valid = 0;
        mon_resync = true;
        mon_restart();
    }
    for (;;)
        hostcall(HC_STOP);
}

_Noreturn static void do_svm_fast_vmrun(u64 rip, u64 next_rip, bool addr32) {
    if (!c->svm_el1_fast_enable)
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
    if (c->compat || !(c->efer & EFER_LMA) || !(c->cr0 & CR0_PG) || !(c->cr0 & CR0_PE) ||
        !next_rip || !canonical(next_rip))
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);

    u64 raw_vmcb = addr32 ? (u32)c->x[0] : c->x[0];
    if ((raw_vmcb & 0xFFFULL) != 0ULL)
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
    u64 vmcb_pa = raw_vmcb;
    u64 hsave_pa = c->svm_hsave_pa;
    if (hsave_pa == 0ULL || (hsave_pa & 0xFFFULL) != 0ULL || vmcb_pa == hsave_pa ||
        !svm_page_is_plain_ram(vmcb_pa) || !svm_page_is_plain_ram(hsave_pa))
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);

    u64 host_rflags = rflags_get();
    if (host_rflags & RF_TF)
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);

    const SvmVmcb *vmcb = (const SvmVmcb *)RAM(vmcb_pa);
    u64 intercept = vmcb->control.intercept;
    if (!(intercept & (1ULL << (SVM_EXIT_VMRUN - 0x60ULL))))
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
    if (!(vmcb->control.nested_ctl & 1ULL))
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
    if (vmcb->control.lbr_ctl & 1ULL)
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
    u32 asid = vmcb->control.asid;
    if (asid == 0u || asid >= 0x40u)
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
    if (vmcb->control.event_inj & SVM_EVTINJ_VALID)
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);

    u64 iopm_pa = vmcb->control.iopm_base_pa & ~0xFFFULL;
    u64 msrpm_pa = vmcb->control.msrpm_base_pa & ~0xFFFULL;
    if (msrpm_pa >= (1ULL << 40) - 0x2000ULL || iopm_pa >= (1ULL << 40) - 0x2001ULL)
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);

    u64 g_ncr3 = vmcb->control.nested_cr3;
    if (!is_ram(g_ncr3 & ~0xFFFULL))
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);

    u64 g_efer = vmcb->save.efer;
    u64 g_cr0 = vmcb->save.cr0;
    u64 g_cr3 = vmcb->save.cr3;
    u64 g_cr4 = vmcb->save.cr4;
    u64 g_dr6 = vmcb->save.dr6;
    u64 g_dr7 = vmcb->save.dr7;
    u64 g_rflags = vmcb->save.rflags;
    u32 g_cpl = vmcb->save.cpl & 3u;

    if (!(g_efer & EFER_SVME))
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
    if (g_efer & ~(EFER_SCE | EFER_LME | EFER_LMA | EFER_NXE | EFER_SVME | EFER_FFXSR | EFER_AUTOIBRS))
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
    if (!(g_cr0 & CR0_PE) || (g_cr0 & 0xFFFFFFFF00000000ULL) || ((g_cr0 & CR0_NW) && !(g_cr0 & CR0_CD)))
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
    if (g_cr4 & ~CR4_OK)
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
    if ((g_dr7 & 0xFFFFFFFF000000FFULL) || (g_dr6 & 0xFFFFFFFF00000000ULL))
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
    if (g_rflags & (RF_VM | RF_TF))
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
    if (g_cpl != 0u && g_cpl != 3u)
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);

    SvmVmcbSeg g_es = vmcb->save.es;
    SvmVmcbSeg g_cs = vmcb->save.cs;
    SvmVmcbSeg g_ss = vmcb->save.ss;
    SvmVmcbSeg g_ds = vmcb->save.ds;
    u32 g_seg_bad = svm_compute_seg_bad(g_es.selector, g_es.attrib, g_es.limit, g_es.base,
                                        g_ds.selector, g_ds.attrib, g_ds.limit, g_ds.base);

    bool g_compat = false;
    if ((g_efer & EFER_LME) && (g_cr0 & CR0_PG)) {
        if (!(g_cr4 & CR4_PAE) || !(g_efer & EFER_LMA))
            stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
        if (g_cr3 & (~0ULL << 40))
            stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
        if (g_cs.attrib & 0x200u) {
            if (g_cs.attrib & 0x400u)
                stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
            g_compat = false;
        } else if (g_cs.attrib & 0x400u) {
            if (g_cs.base != 0ULL || g_cs.limit != 0xFFFFFFFFu ||
                g_ss.base != 0ULL || g_ss.limit != 0xFFFFFFFFu ||
                !(g_ss.attrib & 0x400u) || (g_ss.attrib & 0x04u) ||
                engine_compat_segments_bad(g_seg_bad, g_cpl))
                stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
            g_compat = true;
        } else {
            stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
        }
    } else {
        if ((g_efer & EFER_LMA) || (g_cr4 & CR4_PCIDE))
            stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
        if (!(g_cs.attrib & 0x400u) || (g_cs.attrib & 0x200u))
            stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
        if (g_cs.base != 0ULL || g_cs.limit != 0xFFFFFFFFu ||
            g_ss.base != 0ULL || g_ss.limit != 0xFFFFFFFFu ||
            !(g_ss.attrib & 0x400u) || (g_ss.attrib & 0x04u) ||
            engine_compat_segments_bad(g_seg_bad, g_cpl))
            stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);
        g_compat = true;
    }

    u64 g_rip = g_compat ? (u32)vmcb->save.rip : vmcb->save.rip;
    if (!g_compat && !canonical(g_rip))
        stop(STOP_FALLBACK, rip, FB_SVM, 0, 0);

    // ---- Pre-flight passed: flush lazy state & commit L1 -> L2 switch ----
    t2_sync_on_trap();
    fex_unspill_state();
    x87_flush_fast_cache();
    me->trap_pc = 0ULL;
    me->t2_synced = false;

    bool g_leg32 = !(g_efer & EFER_LMA);
    if (g_leg32) {
        for (u32 i = 0; i < 8u; i++)
            me->svm_host_r8_15[i] = c->x[8u + i];
        u64 fp[16][2] __attribute__((aligned(16)));
        mon_fp_save(fp);
        for (u32 i = 0; i < 8u; i++) {
            me->svm_host_xmm8_15[i][0] = fp[8u + i][0];
            me->svm_host_xmm8_15[i][1] = fp[8u + i][1];
        }
        me->svm_host_hi_saved = true;
    } else {
        me->svm_host_hi_saved = false;
    }

    // Save L1 host state to HSAVE (matching QEMU svm_helper.c:289-338 byte-for-byte).
    SvmVmcb *hsave = (SvmVmcb *)RAM(hsave_pa);
    u16 h_cs_attr = me->svm_seg_attr[1];
    if (!(h_cs_attr & 0x200u) || (h_cs_attr & 0x400u))
        h_cs_attr = 0x029Bu;
    u16 h_es_attr = (c->seg_sel[0] & ~3u) ? (me->svm_seg_attr[0] ? me->svm_seg_attr[0] : 0x0C93u) : 0u;
    u16 h_ss_attr = (c->seg_sel[2] & ~3u) ? (me->svm_seg_attr[2] ? me->svm_seg_attr[2] : 0x0C93u) : 0u;
    u16 h_ds_attr = (c->seg_sel[3] & ~3u) ? (me->svm_seg_attr[3] ? me->svm_seg_attr[3] : 0x0C93u) : 0u;

    hsave->save.es.selector = c->seg_sel[0];
    hsave->save.es.attrib = h_es_attr;
    hsave->save.es.limit = (c->seg_sel[0] & ~3u) ? (me->svm_seg_limit[0] ? me->svm_seg_limit[0] : 0xFFFFFFFFu) : 0u;
    hsave->save.es.base = 0ULL;

    hsave->save.cs.selector = c->seg_sel[1];
    hsave->save.cs.attrib = h_cs_attr;
    hsave->save.cs.limit = me->svm_seg_limit[1] ? me->svm_seg_limit[1] : 0xFFFFFFFFu;
    hsave->save.cs.base = 0ULL;

    hsave->save.ss.selector = c->seg_sel[2];
    hsave->save.ss.attrib = h_ss_attr;
    hsave->save.ss.limit = (c->seg_sel[2] & ~3u) ? (me->svm_seg_limit[2] ? me->svm_seg_limit[2] : 0xFFFFFFFFu) : 0u;
    hsave->save.ss.base = 0ULL;

    hsave->save.ds.selector = c->seg_sel[3];
    hsave->save.ds.attrib = h_ds_attr;
    hsave->save.ds.limit = (c->seg_sel[3] & ~3u) ? (me->svm_seg_limit[3] ? me->svm_seg_limit[3] : 0xFFFFFFFFu) : 0u;
    hsave->save.ds.base = 0ULL;

    hsave->save.gdtr.base = c->gdtr_base;
    hsave->save.gdtr.limit = c->gdtr_limit;
    hsave->save.idtr.base = c->idtr_base;
    hsave->save.idtr.limit = c->idtr_limit;

    hsave->save.efer = c->efer;
    hsave->save.cr0 = c->cr0;
    hsave->save.cr2 = c->cr2;
    hsave->save.cr3 = c->cr3;
    hsave->save.cr4 = c->cr4;
    hsave->save.dr6 = c->dr[6];
    hsave->save.dr7 = c->dr[7];
    hsave->save.rflags = host_rflags;
    hsave->save.rip = next_rip;
    hsave->save.rsp = c->x[4];
    hsave->save.rax = c->x[0];

    bool host_nxe = (c->efer & EFER_NXE) != 0;
    c->svm_host_pat = c->msr_pat;
    c->svm_host_tsc_offset = c->tsc_offset;

    // Clear exit_info_2 in VMCB as real hardware & QEMU do.
    ((SvmVmcb *)RAM(vmcb_pa))->control.exit_info_2 = 0ULL;

    // Load VMCB control fields.
    c->svm_vmcb_pa = vmcb_pa;
    c->svm_nested_cr3 = g_ncr3;
    c->svm_intercept = intercept;
    c->svm_intercept_cr_rw = ((u32)vmcb->control.intercept_cr_write << 16) | (u32)vmcb->control.intercept_cr_read;
    c->svm_intercept_dr_rw = ((u32)vmcb->control.intercept_dr_write << 16) | (u32)vmcb->control.intercept_dr_read;
    c->svm_intercept_excp = vmcb->control.intercept_exceptions;
    c->svm_iopm_base_pa = iopm_pa;
    c->svm_msrpm_base_pa = msrpm_pa;
    c->svm_tsc_offset = vmcb->control.tsc_offset;
    c->tsc_offset = c->svm_host_tsc_offset + c->svm_tsc_offset;
    c->svm_asid = asid;
    c->svm_tlb_ctl = vmcb->control.tlb_ctl;
    c->svm_int_ctl = vmcb->control.int_ctl;
    u32 g_int_state = vmcb->control.int_state;
    c->svm_int_state = g_int_state & ~1u;

    u32 new_flags = SVM_F_IN_GUEST | SVM_F_NPT_EN | SVM_F_GIF;
    if (c->svm_int_ctl & V_INTR_MASKING_MASK) {
        new_flags |= SVM_F_VINTR;
        if (host_rflags & RF_IF)
            new_flags |= SVM_F_HIF;
    }
    bool vgif_en = (c->svm_features & CPUID_SVM_VGIF) && (c->svm_int_ctl & V_GIF_ENABLED_MASK);
    if (!vgif_en || (c->svm_int_ctl & V_GIF_MASK))
        new_flags |= SVM_F_VGIF;
    if (host_nxe)
        new_flags |= SVM_F_HOST_NXE;
    c->svm_flags = new_flags;

    // Load L2 save fields into EngineCtx.
    c->seg_sel[0] = g_es.selector; me->svm_seg_attr[0] = g_es.attrib; me->svm_seg_limit[0] = g_es.limit;
    c->seg_sel[1] = g_cs.selector; me->svm_seg_attr[1] = g_cs.attrib; me->svm_seg_limit[1] = g_cs.limit;
    c->seg_sel[2] = g_ss.selector; me->svm_seg_attr[2] = g_ss.attrib; me->svm_seg_limit[2] = g_ss.limit;
    c->seg_sel[3] = g_ds.selector; me->svm_seg_attr[3] = g_ds.attrib; me->svm_seg_limit[3] = g_ds.limit;

    c->gdtr_base = g_leg32 ? (u32)vmcb->save.gdtr.base : svm_canon48(vmcb->save.gdtr.base);
    c->gdtr_limit = vmcb->save.gdtr.limit;
    c->idtr_base = g_leg32 ? (u32)vmcb->save.idtr.base : svm_canon48(vmcb->save.idtr.base);
    c->idtr_limit = vmcb->save.idtr.limit;

    c->efer = g_efer;
    c->cr0 = g_leg32 ? (u32)g_cr0 : g_cr0;
    c->cr2 = g_leg32 ? (u32)vmcb->save.cr2 : vmcb->save.cr2;
    c->cr3 = g_leg32 ? (u32)g_cr3 : g_cr3;
    c->cr4 = g_leg32 ? (u32)g_cr4 : g_cr4;
    c->dr[6] = g_dr6;
    c->dr[7] = g_dr7;
    c->cpl = g_cpl;
    c->compat = g_compat ? 1u : 0u;
    c->seg_bad = g_seg_bad;
    c->msr_pat = vmcb->save.g_pat;
    svm_load_rflags(g_rflags);

    if (g_compat) {
        for (u32 i = 0; i < 8u; i++)
            c->x[i] = (u32)c->x[i];
    }
    c->x[4] = g_compat ? (u32)vmcb->save.rsp : vmcb->save.rsp;
    c->x[0] = g_compat ? (u32)vmcb->save.rax : vmcb->save.rax;
    c->irq_shadow_rip = (g_int_state & 1u) ? g_rip : ~0ULL;
    c->svm_exit_valid = 0u;
    c->stat_svm_fast_vmrun++;

    svm_consume_tlb_ctl();
    svm_fp_sync_after_switch(g_leg32);
    view_switch(cr3_key(c->cr3), view_mode());
    mon_resync = false;
    me->npf_pending = false;
    me->shadow_stepping = false;
    deliver_depth = 0;
    c->elr = translate_here(g_rip, 0, 0, false);
    mon_restart();
}

static void do_svc_svm(void) {
    u32 sub = (u32)c->x[R_S0];
    bool addr32 = c->x[R_S1] != 0ULL;
    u64 next_rip = c->x[R_S2];
    u64 rip = rip_here(c->elr - 4);
    if (!next_rip)
        next_rip = next_rip_of_pc(c->elr - 4);
    if (c->compat || is_legacy32())
        next_rip = (u32)next_rip;

    // VMMCALL (sub == 1): valid in L2 even with EFER.SVME == 0 and at CPL == 3.
    if (sub == 1u) {
        if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_VMMCALL))
            svm_vmexit(rip, SVM_EXIT_VMMCALL, 0ULL, 0ULL, next_rip);
        deliver(6, 0, false, rip, false);
        return;
    }

    if (sub > 7u)
        stop(STOP_FALLBACK, rip, FB_SVM, sub, 0);

    if (!(c->efer & EFER_SVME) || !(c->cr0 & CR0_PE)) {
        deliver(6, 0, false, rip, false);
        return;
    }
    if (c->cpl != 0u) {
        raise_gp(0, rip);
        return;
    }

    if (svm_in_guest()) {
        if (sub == 0u || sub == 2u || sub == 3u) {
            u64 raw_addr = addr32 ? (u32)c->x[0] : c->x[0];
            if ((raw_addr & 0xFFFULL) != 0ULL || (raw_addr >> 40) != 0ULL)
                stop(STOP_FALLBACK, rip, FB_SVM, sub, 0);
        }
        u64 exit_code = (sub == 7u) ? SVM_EXIT_INVLPGA : (SVM_EXIT_VMRUN + (u64)sub);
        if (svm_intercept_bit((u32)exit_code)) {
            u64 info1 = (sub == 7u) ? (addr32 ? (u32)c->x[0] : c->x[0]) : 0ULL;
            svm_vmexit(rip, exit_code, info1, 0ULL, next_rip);
        }
        stop(STOP_FALLBACK, rip, FB_SVM, sub, 0);
    }

    // L1 host, CPL == 0, EFER.SVME == 1.
    switch (sub) {
        case 5u: // CLGI
            if (!c->svm_el1_fast_enable)
                stop(STOP_FALLBACK, rip, FB_SVM, sub, 0);
            c->svm_flags &= ~SVM_F_GIF;
            c->stat_svm_fast_misc++;
            break;
        case 4u: // STGI
            if (!c->svm_el1_fast_enable)
                stop(STOP_FALLBACK, rip, FB_SVM, sub, 0);
            c->svm_flags |= SVM_F_GIF;
            c->stat_svm_fast_misc++;
            break;
        case 7u: { // INVLPGA
            if (!c->svm_el1_fast_enable)
                stop(STOP_FALLBACK, rip, FB_SVM, sub, 0);
            u32 asid = (u32)c->x[1];
            mon_lock();
            shadow_drop_svm_views(0ULL, asid);
            mon_unlock();
            c->stat_svm_fast_misc++;
            break;
        }
        case 2u: { // VMLOAD
            if (!c->svm_el1_fast_enable || c->compat)
                stop(STOP_FALLBACK, rip, FB_SVM, sub, 0);
            u64 vmcb_pa = addr32 ? (u32)c->x[0] : c->x[0];
            if ((vmcb_pa & 0xFFFULL) != 0ULL || !svm_page_is_plain_ram(vmcb_pa))
                stop(STOP_FALLBACK, rip, FB_SVM, sub, 0);
            const SvmVmcb *vmcb = (const SvmVmcb *)RAM(vmcb_pa);
            c->seg_sel[4] = vmcb->save.fs.selector;
            c->x[R_FS] = svm_canon48(vmcb->save.fs.base);
            me->svm_seg_attr[4] = vmcb->save.fs.attrib;
            me->svm_seg_limit[4] = vmcb->save.fs.limit;

            c->seg_sel[5] = vmcb->save.gs.selector;
            c->x[R_GS] = svm_canon48(vmcb->save.gs.base);
            me->svm_seg_attr[5] = vmcb->save.gs.attrib;
            me->svm_seg_limit[5] = vmcb->save.gs.limit;

            u32 m4 = (1u << 4) | (1u << 12);
            c->seg_bad = (c->seg_bad & ~m4) |
                         engine_compat_segment_bad(4, c->seg_sel[4], svm_attrib_to_flags(me->svm_seg_attr[4]),
                                                   c->x[R_FS], me->svm_seg_limit[4]);
            u32 m5 = (1u << 5) | (1u << 13);
            c->seg_bad = (c->seg_bad & ~m5) |
                         engine_compat_segment_bad(5, c->seg_sel[5], svm_attrib_to_flags(me->svm_seg_attr[5]),
                                                   c->x[R_GS], me->svm_seg_limit[5]);

            c->tr = vmcb->save.tr.selector;
            c->tss_base = svm_canon48(vmcb->save.tr.base);
            c->tss_limit = vmcb->save.tr.limit;
            me->svm_tr_attr = vmcb->save.tr.attrib;

            c->ldtr = vmcb->save.ldtr.selector;
            c->ldt_base = svm_canon48(vmcb->save.ldtr.base);
            c->ldt_limit = vmcb->save.ldtr.limit;
            me->svm_ldtr_attr = vmcb->save.ldtr.attrib;

            c->kernel_gs_base = svm_canon48(vmcb->save.kernel_gs_base);
            c->star = vmcb->save.star;
            c->lstar = vmcb->save.lstar;
            c->cstar = vmcb->save.cstar;
            c->sfmask = vmcb->save.sfmask;
            c->sysenter_cs = vmcb->save.sysenter_cs;
            c->sysenter_esp = vmcb->save.sysenter_esp;
            c->sysenter_eip = vmcb->save.sysenter_eip;
            c->stat_svm_fast_misc++;
            break;
        }
        case 3u: { // VMSAVE
            if (!c->svm_el1_fast_enable || c->compat)
                stop(STOP_FALLBACK, rip, FB_SVM, sub, 0);
            u64 vmcb_pa = addr32 ? (u32)c->x[0] : c->x[0];
            if ((vmcb_pa & 0xFFFULL) != 0ULL || !svm_page_is_plain_ram(vmcb_pa))
                stop(STOP_FALLBACK, rip, FB_SVM, sub, 0);
            SvmVmcb *vmcb = (SvmVmcb *)RAM(vmcb_pa);
            vmcb->save.fs.selector = c->seg_sel[4];
            vmcb->save.fs.attrib = me->svm_seg_attr[4] ? me->svm_seg_attr[4] : ((c->seg_sel[4] & ~3u) ? 0x0C93u : 0u);
            vmcb->save.fs.limit = me->svm_seg_limit[4] ? me->svm_seg_limit[4] : ((c->seg_sel[4] & ~3u) ? 0xFFFFFFFFu : 0u);
            vmcb->save.fs.base = c->x[R_FS];

            vmcb->save.gs.selector = c->seg_sel[5];
            vmcb->save.gs.attrib = me->svm_seg_attr[5] ? me->svm_seg_attr[5] : ((c->seg_sel[5] & ~3u) ? 0x0C93u : 0u);
            vmcb->save.gs.limit = me->svm_seg_limit[5] ? me->svm_seg_limit[5] : ((c->seg_sel[5] & ~3u) ? 0xFFFFFFFFu : 0u);
            vmcb->save.gs.base = c->x[R_GS];

            vmcb->save.tr.selector = c->tr;
            vmcb->save.tr.attrib = me->svm_tr_attr ? me->svm_tr_attr : ((c->tr & ~3u) ? 0x008Bu : 0u);
            vmcb->save.tr.limit = c->tss_limit;
            vmcb->save.tr.base = c->tss_base;

            vmcb->save.ldtr.selector = c->ldtr;
            vmcb->save.ldtr.attrib = me->svm_ldtr_attr ? me->svm_ldtr_attr : ((c->ldtr & ~3u) ? 0x0082u : 0u);
            vmcb->save.ldtr.limit = c->ldt_limit;
            vmcb->save.ldtr.base = c->ldt_base;

            vmcb->save.kernel_gs_base = c->kernel_gs_base;
            vmcb->save.star = c->star;
            vmcb->save.lstar = c->lstar;
            vmcb->save.cstar = c->cstar;
            vmcb->save.sfmask = c->sfmask;
            vmcb->save.sysenter_cs = c->sysenter_cs;
            vmcb->save.sysenter_esp = c->sysenter_esp;
            vmcb->save.sysenter_eip = c->sysenter_eip;
            c->stat_svm_fast_misc++;
            break;
        }
        case 6u: // SKINIT
            stop(STOP_FALLBACK, rip, FB_SVM, sub, 0);
        case 0u: // VMRUN
            do_svm_fast_vmrun(rip, next_rip, addr32);
        default:
            stop(STOP_FALLBACK, rip, FB_SVM, sub, 0);
    }
}

void mon_sync(void) {
    u64 prof_t0 = c->profile_el1_ticks ? RSR(cntvct_el0) : 0;
    u64 prof_hvc0 = c->profile_el1_ticks ? me->hvc_ticks_local : 0;
    me->t2_synced = false;
    me->npf_pending = false;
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
        // Zero-overhead 1-in-256 shadow-fill PC sample supplements IRQ sampling for streaming hot loops.
        if (c->stat_fills != fills_before && (c->stat_fills & 255U) == 0 &&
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
                    u32 is_call = meta[3];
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
            case SVC_INT: {
                u32 vec = (u32)c->x[R_S1] & 0xFFu;
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_SWINT)) {
                    u64 rip = rip_here(c->elr - 4);
                    u64 nrip = next_rip_of_pc(c->elr - 4);
                    if (!nrip)
                        nrip = next_rip_lit();
                    svm_vmexit(rip, SVM_EXIT_SWINT, (u64)vec, 0ULL, nrip);
                }
                deliver(vec, 0, false, next_rip_lit(), true);
                break;
            }
            case SVC_INT3: {
                if (svm_in_guest() && (c->svm_intercept_excp & (1u << 3))) {
                    u64 rip = rip_here(c->elr - 4);
                    u64 nrip = next_rip_of_pc(c->elr - 4);
                    if (!nrip)
                        nrip = next_rip_lit();
                    svm_vmexit(rip, SVM_EXIT_EXCP_BASE + 3u, 0ULL, 0ULL, nrip);
                }
                deliver(3, 0, false, next_rip_lit(), true);
                break;
            }
            case SVC_UD:
                if (c->hybrid)
                    stop(STOP_FALLBACK, rip_here(c->elr - 4), FB_UD, 0, 0);
                x86_ud();
                break;
            case SVC_DE:
                deliver(0, 0, false, rip_here(c->elr - 4), false);
                break;
            case SVC_GP0:
                x86_gp0();
                break;
            case SVC_HLT: {
                if (c->model_kernel && c->cpl != 0) {
                    x86_gp0();
                    break;
                }
                if (!c->model_kernel) {
                    stop(STOP_GUEST_HALT, rip_here(c->elr - 4), c->x[0], 0, 0);
                }
                u64 hlt_rip = rip_here(c->elr - 4);
                u64 next = next_rip_lit();
                if (svm_in_guest()) {
                    if (svm_intercept_bit(SVM_EXIT_HLT)) {
                        u64 nrip = next_rip_of_pc(c->elr - 4);
                        if (!nrip)
                            nrip = next;
                        svm_vmexit(hlt_rip, SVM_EXIT_HLT, 0ULL, 0ULL, nrip);
                    }
                    if (c->hybrid)
                        stop(STOP_FALLBACK, hlt_rip, FB_HLT, 0, 0);
                }
                if (c->hybrid) {
                    // Adaptive KVM-style halt polling: grow up to 80 us only during rapid (<100 us) IPI/IO ping-pong;
                    // drop immediately to 0 ticks on genuine idle/timer/VSync sleeps (>=100 us) to save watts.
                    u64 entry_cnt = RSR(cntvct_el0);
                    if (me->hlt_sleep_enter_cnt != 0) {
                        // Previous HLT took the FB_HLT fallback path.
                        u64 wake_delta = entry_cnt - me->hlt_sleep_enter_cnt;
                        me->hlt_sleep_enter_cnt = 0;
                        if (wake_delta < HLT_FAST_WAKE_TICKS) {
                            u32 grown = me->hlt_poll_cur ? me->hlt_poll_cur * 2u : HLT_POLL_STEP_TICKS;
                            me->hlt_poll_cur = grown <= HLT_POLL_MAX_TICKS ? grown : HLT_POLL_MAX_TICKS;
                        } else {
                            me->hlt_poll_cur = 0;
                        }
                    }
                    // Fall back to TCG FB_HLT when IF=0 or GIF=0 (e.g. cli;hlt or clgi;hlt)
                    // or while single-stepping.
                    if (!(c->rflags_sys & RF_IF) || !(c->svm_flags & SVM_F_GIF) || (c->rflags_sys & RF_TF) || c->stepping || me->shadow_stepping) {
                        hv_stimer_flush_to_host();
                        me->hlt_sleep_enter_cnt = RSR(cntvct_el0);
                        stop(STOP_FALLBACK, hlt_rip, FB_HLT, 0, 0);
                    }
                    hv_stimer_check();
                    if (!c->irq_pending) {
                        apic_merge_host();
                        bool did_poll = false;
                        if (!apic_ready_vector() &&
                            !__atomic_load_n(&c->irq_line, __ATOMIC_ACQUIRE) &&
                            !__atomic_load_n(&c->stop_requested, __ATOMIC_ACQUIRE) &&
                            me->hlt_poll_cur > 0) {
                            did_poll = true;
                            __atomic_store_n(&c->hybrid_hlt_polling, 1u, __ATOMIC_SEQ_CST);
                            u64 until = entry_cnt + me->hlt_poll_cur;
                            u64 st_dl = hv_stimer_earliest_deadline();
                            if (st_dl != 0 && st_dl < until)
                                until = st_dl;
                            while (!apic_host_irr_any() &&
                                   !__atomic_load_n(&c->irq_line, __ATOMIC_ACQUIRE) &&
                                   !__atomic_load_n(&c->stop_requested, __ATOMIC_ACQUIRE) &&
                                   RSR(cntvct_el0) < until)
                                __asm__ volatile("yield");
                            __atomic_store_n(&c->hybrid_hlt_polling, 0u, __ATOMIC_SEQ_CST);
                            hv_stimer_check();
                            apic_merge_host();
                        }
                        if (apic_ready_vector()) {
                            if (did_poll) {
                                c->stat_hlt_polled++;
                                u32 grown = me->hlt_poll_cur ? me->hlt_poll_cur * 2u : HLT_POLL_STEP_TICKS;
                                me->hlt_poll_cur = grown <= HLT_POLL_MAX_TICKS ? grown : HLT_POLL_MAX_TICKS;
                            }
                            c->elr = translate_here(next, 0, 0, false);
                            break;
                        }
                        if (__atomic_load_n(&c->irq_line, __ATOMIC_ACQUIRE)) {
                            sync_host_irq(true); // HLT retires before accepting the wake interrupt
                            if (c->irq_pending && did_poll) {
                                c->stat_hlt_polled++;
                                u32 grown = me->hlt_poll_cur ? me->hlt_poll_cur * 2u : HLT_POLL_STEP_TICKS;
                                me->hlt_poll_cur = grown <= HLT_POLL_MAX_TICKS ? grown : HLT_POLL_MAX_TICKS;
                            }
                        }
                    }
                    if (c->irq_pending) { // sti; hlt with a vector already in hand: the hlt is over before it starts
                        c->elr = translate_here(next, 0, 0, false);
                        break;
                    }
                    // Flush lazy T2/FEX/x87 state once before HC_HLT so any boundary return exposes exact state.
                    t2_sync_on_trap();
                    if (c->x[R_FS] == (u64)c + 32768ULL)
                        fex_unspill_state();
                    x87_flush_fast_cache();
                    bool hlt_boundary = false;
                    for (;;) {
                        hv_stimer_check();
                        apic_merge_host();
                        if (apic_ready_vector() || c->irq_pending)
                            break;
                        if (__atomic_load_n(&c->irq_line, __ATOMIC_ACQUIRE)) {
                            sync_host_irq(true);
                            if (c->irq_pending)
                                break;
                        }
                        if (__atomic_load_n(&c->stop_requested, __ATOMIC_ACQUIRE)) {
                            c->stop_requested = 0;
                            c->req_a[0] = hlt_rip;
                            c->req_r[0] = hlt_rip;
                            hostcall(HC_BOUNDARY);
                            c->fp_d_valid = 0;
                            host_resync();
                            hlt_boundary = true;
                            break;
                        }
                        u64 st_dl = hv_stimer_earliest_deadline();
                        // Mask hardware vtimer while sleeping in HC_HLT: hvdbt_wait(deadline_ns) owns the sleep wakeup,
                        // preventing a redundant HV_EXIT_REASON_VTIMER_ACTIVATED right after waking at deadline.
                        if (me->stimer_vtimer_armed)
                            WSR(cntv_ctl_el0, 2);
                        c->req_a[0] = next;
                        c->req_a[1] = st_dl;   // EL1 direct-mode STIMER deadline in cntvct_el0 ticks (0 = no deadline)
                        c->req_a[2] = hlt_rip; // boundary RIP if HC_HLT yields to QEMU without retiring HLT
                        c->halted = 1;
                        u64 sleep_start = RSR(cntvct_el0);
                        hostcall(HC_HLT);
                        c->halted = 0;
                        if (c->req_r[1] == 2ULL) {
                            // Engine.swift returned .boundary(rip: hlt_rip) and QEMU re-entered via setState(req_r[0]).
                            c->fp_d_valid = 0;
                            host_resync();
                            hlt_boundary = true;
                            break;
                        }
                        if (c->req_r[1] == 1ULL) {
                            // Host declined HC_HLT (e.g. LC_HVDBT_HC_HLT=0 or HybridHarness): fall back cleanly to FB_HLT.
                            hv_stimer_flush_to_host();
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
                            u64 rem_dl = hv_stimer_earliest_deadline();
                            u64 now_c = RSR(cntvct_el0);
                            if (rem_dl != 0 && rem_dl > now_c && (rem_dl - now_c) <= 1200ULL) {
                                while (RSR(cntvct_el0) < rem_dl &&
                                       !apic_host_irr_any() &&
                                       !__atomic_load_n(&c->irq_line, __ATOMIC_ACQUIRE) &&
                                       !__atomic_load_n(&c->stop_requested, __ATOMIC_ACQUIRE))
                                    __asm__ volatile("yield");
                                hv_stimer_check();
                            }
                        }
                        apic_merge_host();
                        bool woke_irq = apic_ready_vector() != 0 || c->irq_pending != 0;
                        if (sleep_ticks >= HLT_FAST_WAKE_TICKS) {
                            me->hlt_poll_cur = 0;
                        } else if (woke_irq) {
                            u32 grown = me->hlt_poll_cur ? me->hlt_poll_cur * 2u : HLT_POLL_STEP_TICKS;
                            me->hlt_poll_cur = grown <= HLT_POLL_MAX_TICKS ? grown : HLT_POLL_MAX_TICKS;
                        }
                        if (woke_irq)
                            break;
                    }
                    if (!hlt_boundary)
                        c->elr = translate_here(next, 0, 0, false);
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
                c->elr = translate_here(next, 0, 0, false);
                break;
            }
            case SVC_CPUID: {
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_CPUID))
                    svm_vmexit(rip_here(c->elr - 4), SVM_EXIT_CPUID, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                u32 leaf = (u32)c->x[0];
                u32 subleaf = (u32)c->x[1];
                if (c->cr4 != me->cpuid_cr4 || c->xcr0 != me->cpuid_xcr0) {
                    me->cpuid_stamp++;
                    me->cpuid_cr4 = c->cr4;
                    me->cpuid_xcr0 = c->xcr0;
                }
                __typeof__(me->cpuid_seen[0]) *seen = &me->cpuid_seen[(leaf ^ (leaf >> 29) ^ subleaf) & 7];
                bool keep = (leaf >> 28) != 4;
                if (!keep)
                    me->cpuid_stamp++;
                if (!keep || seen->stamp != me->cpuid_stamp + 1 || seen->leaf != leaf || seen->sub != subleaf) {
                    c->req_a[0] = leaf;
                    c->req_a[1] = subleaf;
                    c->req_a[2] = ((u64)(u32)c->x[2] << 32) | (u32)c->x[3];
                    hostcall(HC_CPUID);
                    if (leaf == 0 && !c->cpuid0_cached) {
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
                if (svm_in_guest()) {
                    u32 code = (n == SVC_RDTSCP) ? (u32)SVM_EXIT_RDTSCP : (u32)SVM_EXIT_RDTSC;
                    if (svm_intercept_bit(code))
                        svm_vmexit(rip_here(c->elr - 4), code, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                }
                u64 t = tsc_now();
                c->x[0] = (u32)t;
                c->x[2] = t >> 32;
                if (n == SVC_RDTSCP)
                    c->x[1] = (u32)c->msr_tsc_aux;
                break;
            }
            case SVC_RDMSR: {
                if (c->cpl != 0) {
                    x86_gp0();
                    break;
                }
                svm_check_msr_intercept(false);
                u64 v;
                u32 msr = (u32)c->x[1];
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
                svm_check_msr_intercept(true);
                u32 msr = (u32)c->x[1];
                u64 val = (u64)(u32)c->x[2] << 32 | (u32)c->x[0];
                if (msr == MSR_IA32_DEBUGCTLMSR && val != 0ULL && c->hybrid) {
                    stop(STOP_FALLBACK, rip_here(c->elr - 4), FB_WRMSR, msr, 0);
                }
                if (msr == MSR_EFER) {
                    if (c->hybrid &&
                        (((c->efer ^ val) & ((1ULL << 8) | (1ULL << 12) | (1ULL << 21))) ||
                         (val & ~0x205D01ULL))) {
                        // Let QEMU authoritatively validate LME/SVME/AUTOIBRS/reserved bits,
                        // check CPUID_EXT3_SVM / AUTO_IBRS / MSR_VM_CR.SVMDIS, update
                        // HF_SVME_MASK, and raise #GP(0) if disallowed.
                        stop(STOP_FALLBACK, rip_here(c->elr - 4), FB_WRMSR, msr, 0);
                    }
                    if ((c->cr0 & (1ULL << 31)) && ((c->efer ^ val) & (1ULL << 8))) {
                        // Toggling EFER.LME while CR0.PG=1 raises #GP(0).
                        x86_gp0();
                        break;
                    }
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
            case SVC_MOV_CR_READ: {
                if (c->cpl != 0) {
                    x86_gp0();
                    break;
                }
                u32 cr = (u32)c->x[R_S0];
                if (svm_in_guest() && cr < 16u && (c->svm_intercept_cr_rw & (1u << cr)))
                    svm_vmexit(rip_here(c->elr - 4), SVM_EXIT_READ_CR0 + (u64)cr, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                switch (cr) {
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
                        if (svm_in_guest() && (c->svm_flags & SVM_F_VINTR))
                            c->x[R_S0] = c->svm_int_ctl & V_TPR_MASK;
                        else
                            c->x[R_S0] = c->apic_tpr >> 4;
                        break;
                    default:
                        c->x[R_S0] = 0;
                }
                break;
            }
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
                if (c->cpl != 0) {
                    x86_gp0();
                    break;
                }
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_INVLPG))
                    svm_vmexit(rip_here(c->elr - 4), SVM_EXIT_INVLPG, c->x[R_S0], 0ULL, next_rip_of_pc(c->elr - 4));
                break; // the shadow is always in step: see the CR3 note
            case SVC_INVPCID:
                break;
            case SVC_WBINVD: {
                if (c->cpl != 0) {
                    x86_gp0();
                    break;
                }
                if (svm_in_guest()) {
                    bool is_invd = (c->x[R_S0] != 0);
                    u32 code = is_invd ? (u32)SVM_EXIT_INVD : (u32)SVM_EXIT_WBINVD;
                    if (svm_intercept_bit(code))
                        svm_vmexit(rip_here(c->elr - 4), code, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                }
                break;
            }
            case SVC_CLTS:
                if (c->cpl != 0) {
                    x86_gp0();
                    break;
                }
                if (svm_in_guest() && (c->svm_intercept_cr_rw & (1u << 16)))
                    svm_vmexit(rip_here(c->elr - 4), SVM_EXIT_WRITE_CR0, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                if (c->clts_on_host)
                    stop(STOP_FALLBACK, rip_here(c->elr - 4), FB_CLTS, 0, 0);
                c->cr0 &= ~8ULL;
                fp_trap_sync();
                break;
            case SVC_LGDT:
                if (c->cpl != 0) {
                    x86_gp0();
                    break;
                }
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_GDTR_WRITE))
                    svm_vmexit(rip_here(c->elr - 4), SVM_EXIT_GDTR_WRITE, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                c->gdtr_base = is_legacy32() ? (u32)c->x[R_S0] : c->x[R_S0];
                c->gdtr_limit = (u32)c->x[R_S1];
                break;
            case SVC_LIDT:
                if (c->cpl != 0) {
                    x86_gp0();
                    break;
                }
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_IDTR_WRITE))
                    svm_vmexit(rip_here(c->elr - 4), SVM_EXIT_IDTR_WRITE, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                c->idtr_base = is_legacy32() ? (u32)c->x[R_S0] : c->x[R_S0];
                c->idtr_limit = (u32)c->x[R_S1];
                break;
            case SVC_SGDT:
                if (c->cpl > 0 && (c->cr4 & (1ULL << 11))) {
                    x86_gp0();
                    break;
                }
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_GDTR_READ))
                    svm_vmexit(rip_here(c->elr - 4), SVM_EXIT_GDTR_READ, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                c->x[R_S0] = c->gdtr_base;
                c->x[R_S1] = c->gdtr_limit;
                break;
            case SVC_SIDT:
                if (c->cpl > 0 && (c->cr4 & (1ULL << 11))) {
                    x86_gp0();
                    break;
                }
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_IDTR_READ))
                    svm_vmexit(rip_here(c->elr - 4), SVM_EXIT_IDTR_READ, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                c->x[R_S0] = c->idtr_base;
                c->x[R_S1] = c->idtr_limit;
                break;
            case SVC_LTR: {
                u64 here = rip_here(c->elr - 4);
                if (c->cpl != 0) {
                    raise_gp(0, here);
                    break;
                }
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_TR_WRITE))
                    svm_vmexit(here, SVM_EXIT_TR_WRITE, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                u64 d[2] = {0, 0};
                u32 sel = (u32)c->x[R_S0] & 0xffff;
                u32 idx = sel & ~7u;
                if (is_legacy32()) {
                    if (!(sel & ~3u) || (sel & 4) || idx + 7 > c->gdtr_limit || !guest_read(c->gdtr_base + idx, &d[0], 8, 0)) {
                        svm_check_npf(here);
                        raise_gp(sel & ~3u, here);
                        break;
                    }
                    u32 type = (u32)((d[0] >> 40) & 0x1fu);
                    if (type != 9u && type != 11u) {
                        raise_gp(sel & ~3u, here);
                        break;
                    }
                    if (!(d[0] & DESC_P)) {
                        deliver(11, sel & ~3u, true, here, false);
                        break;
                    }
                    c->tr = (u16)sel;
                    c->tss_base = desc_base(d[0]);
                    c->tss_limit = (u32)desc_limit(d[0]);
                    me->svm_tr_attr = (u16)(svm_desc_to_attrib(d[0]) | 2u);
                    break;
                }
                if (idx + 15 > c->gdtr_limit || !guest_read(c->gdtr_base + idx, d, 16, 0)) {
                    svm_check_npf(here);
                    raise_gp(sel & ~3u, here);
                    break;
                }
                c->tr = (u16)sel;
                c->tss_base = ((d[0] >> 16) & 0xffffff) | ((d[0] >> 32) & 0xff000000ULL) | (d[1] << 32);
                c->tss_limit = (u32)((d[0] & 0xffff) | ((d[0] >> 32) & 0xf0000));
                me->svm_tr_attr = (u16)(svm_desc_to_attrib(d[0]) | 2u);
                break;
            }
            case SVC_STR:
                if (c->cpl > 0 && (c->cr4 & (1ULL << 11))) {
                    x86_gp0();
                    break;
                }
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_TR_READ))
                    svm_vmexit(rip_here(c->elr - 4), SVM_EXIT_TR_READ, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                c->x[R_S0] = c->tr;
                break;
            case SVC_VERR:
            case SVC_VERW: {
                u32 sel = (u32)c->x[R_S0] & 0xffffu;
                u64 d = 0;
                bool ok = false;
                if ((sel & ~3u) && (!(sel & 4) || (c->ldtr & ~3u))) {
                    bool got = desc_read(sel, &d);
                    if (!got)
                        svm_check_npf(rip_here(c->elr - 4));
                    if (got && (d & DESC_S)) {
                        u32 dpl = desc_dpl(d), rpl = sel & 3;
                        if (n == SVC_VERW) {
                            ok = !(d & DESC_CODE) && (d & DESC_RW) && c->cpl <= dpl && rpl <= dpl;
                        } else if (d & DESC_CODE) {
                            ok = (d & DESC_RW) && ((d & DESC_CONFORMING) || (c->cpl <= dpl && rpl <= dpl));
                        } else {
                            ok = c->cpl <= dpl && rpl <= dpl;
                        }
                    }
                }
                if (ok)
                    c->spsr |= (1ULL << 30);
                else
                    c->spsr &= ~(1ULL << 30);
                break;
            }
            case SVC_LSL: {
                u32 sel = (u32)c->x[R_S0] & 0xffffu;
                u64 d = 0;
                bool ok = false;
                if ((sel & ~3u) && (!(sel & 4) || (c->ldtr & ~3u))) {
                    bool got = desc_read(sel, &d);
                    if (!got)
                        svm_check_npf(rip_here(c->elr - 4));
                    if (got) {
                        u32 dpl = desc_dpl(d), rpl = sel & 3;
                        if (d & DESC_S) {
                            ok = ((d & DESC_CODE) && (d & DESC_CONFORMING)) || (c->cpl <= dpl && rpl <= dpl);
                        } else {
                            u32 type = (u32)(d >> 40) & 0xfu;
                            ok = (type == 1 || type == 2 || type == 3 || type == 9 || type == 11) &&
                                 c->cpl <= dpl && rpl <= dpl;
                        }
                    }
                }
                if (ok) {
                    u32 lim = (u32)((d & 0xffffULL) | ((d >> 32) & 0xf0000ULL));
                    if (d & (1ULL << 55))
                        lim = (lim << 12) | 0xfffu;
                    c->x[R_S0] = lim;
                    c->spsr |= (1ULL << 30);
                } else {
                    c->spsr &= ~(1ULL << 30);
                }
                break;
            }
            case SVC_LLDT: {
                u64 here = rip_here(c->elr - 4);
                if (c->cpl != 0) {
                    raise_gp(0, here);
                    break;
                }
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_LDTR_WRITE))
                    svm_vmexit(here, SVM_EXIT_LDTR_WRITE, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                u64 d[2] = {0, 0};
                u32 sel = (u32)c->x[R_S0] & 0xffff, idx = sel & ~7u;
                if (is_legacy32()) {
                    if (sel & ~3u) {
                        if ((sel & 4) || idx + 7 > c->gdtr_limit || !guest_read(c->gdtr_base + idx, &d[0], 8, 0)) {
                            svm_check_npf(here);
                            raise_gp(sel & ~3u, here);
                            break;
                        }
                        if (((d[0] >> 40) & 0x1fu) != 2u) {
                            raise_gp(sel & ~3u, here);
                            break;
                        }
                        if (!(d[0] & DESC_P)) {
                            deliver(11, sel & ~3u, true, here, false);
                            break;
                        }
                    }
                    c->ldtr = (u16)sel;
                    c->ldt_base = (sel & ~3u) ? desc_base(d[0]) : 0;
                    c->ldt_limit = (sel & ~3u) ? (u32)desc_limit(d[0]) : 0;
                    me->svm_ldtr_attr = (sel & ~3u) ? svm_desc_to_attrib(d[0]) : 0u;
                    break;
                }
                if (sel & ~3u) {
                    if ((sel & 4) || idx + 15 > c->gdtr_limit || !guest_read(c->gdtr_base + idx, d, 16, 0)) {
                        svm_check_npf(here);
                        raise_gp(sel & ~3u, here);
                        break;
                    }
                    if (((d[0] >> 40) & 0x1f) != 2) {
                        raise_gp(sel & ~3u, here);
                        break;
                    }
                }
                c->ldtr = (u16)sel;
                c->ldt_base = desc_base(d[0]) | d[1] << 32;
                c->ldt_limit = (u32)desc_limit(d[0]);
                me->svm_ldtr_attr = (sel & ~3u) ? svm_desc_to_attrib(d[0]) : 0u;
                break;
            }
            case SVC_SLDT:
                if (c->cpl > 0 && (c->cr4 & (1ULL << 11))) {
                    x86_gp0();
                    break;
                }
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_LDTR_READ))
                    svm_vmexit(rip_here(c->elr - 4), SVM_EXIT_LDTR_READ, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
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
                if (svm_in_guest()) {
                    u32 iopl = (u32)(c->rflags_sys >> 12) & 3u;
                    if (c->cpl > iopl) {
                        if (c->hybrid)
                            stop(STOP_UNSUPPORTED, rip_here(c->elr - 4), 21, port, c->x[R_S1]);
                        x86_gp0();
                        break;
                    }
                    if (svm_intercept_bit(SVM_EXIT_IOIO)) {
                        u64 iopm = c->svm_iopm_base_pa & ~0xfffULL;
                        if (!is_ram(iopm) || !is_ram(iopm + 4096ULL) || !is_ram(iopm + 8192ULL))
                            stop(STOP_UNSUPPORTED, rip_here(c->elr - 4), 22, iopm, port);
                        u32 size = (u32)c->x[R_S1];
                        if (size != 1u && size != 2u && size != 4u)
                            stop(STOP_UNSUPPORTED, rip_here(c->elr - 4), 22, port, size);
                        u32 byte_off = (u32)port >> 3;
                        u32 bit_off = (u32)port & 7u;
                        u16 mask = (u16)(((1u << size) - 1u) << bit_off);
                        u16 bits = (u16)(*(const u8 *)RAM(iopm + byte_off)) |
                                   ((u16)(*(const u8 *)RAM(iopm + byte_off + 1u)) << 8);
                        if (bits & mask) {
                            u64 rip = rip_here(c->elr - 4);
                            u64 nrip = next_rip_of_pc(c->elr - 4);
                            u64 info1 = ((u64)port << 16);
                            if (n == SVC_IN)
                                info1 |= SVM_IOIO_TYPE_MASK;
                            info1 |= (size == 1u ? SVM_IOIO_SZ8 : size == 2u ? SVM_IOIO_SZ16 : SVM_IOIO_SZ32);
                            info1 |= (!c->compat && !is_legacy32()) ? SVM_IOIO_A64 : SVM_IOIO_A32;
                            svm_vmexit(rip, SVM_EXIT_IOIO, info1, nrip, nrip);
                        }
                    }
                }
                if (!svm_in_guest() && c->hybrid && port == 0x5658) {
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
                if (!svm_in_guest() && c->hybrid && n == SVC_IN && c->x[R_S1] == 4ULL) {
                    u32 pm_port = __atomic_load_n(&c0->pmtmr_fast_port, __ATOMIC_RELAXED);
                    if (pm_port != 0u && port == (u16)pm_port) {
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
            case SVC_FXSAVE:
                do_fx(true);
                break;
            case SVC_FXRSTOR:
                do_fx(false);
                if (!(c->cr4 & (1ULL << 18)) || !(c->xcr0 & 4ULL))
                    c->avx_active = 0;
                if (!c->avx_active && !is_legacy32())
                    mon_ymm_zero();
                mon_sync_fp_mode();
                view_switch(cr3_key(c->cr3), view_mode());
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
                    if (!c->avx_active && !is_legacy32())
                        mon_ymm_zero();
                    mon_sync_fp_mode();
                    view_switch(cr3_key(c->cr3), view_mode());
                    break;
                }
                memset(c->ymm_hi, 0, 256);
                if (!is_legacy32())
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
            case SVC_PAUSE:
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_PAUSE))
                    svm_vmexit(rip_here(c->elr - 4), SVM_EXIT_PAUSE, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                __asm__ volatile("yield");
                break;
            case SVC_PUSHF: {
                u64 here = rip_here(c->elr - 4);
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_PUSHF))
                    svm_vmexit(here, SVM_EXIT_PUSHF, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                u32 sz = (u32)c->x[R_S0];
                if (sz != 2u && sz != 4u && sz != 8u)
                    stop(STOP_UNSUPPORTED, here, 15, SVC_PUSHF, sz);
                u64 fl = (rflags_get() & ~(RF_RF | RF_VM)) | 2ULL;
                bool is32 = c->compat || is_legacy32();
                u64 next_rsp = c->x[4] - (u64)sz;
                if (is32) {
                    next_rsp = (u32)next_rsp;
                    if ((u32)next_rsp + sz < (u32)next_rsp)
                        stop(STOP_UNSUPPORTED, here, 24, next_rsp, sz);
                }
                u32 access = c->cpl == 3 ? 4u : 0u;
                // Pre-check start & end bytes so PI_CODE/PI_PT/MMIO never bypass write-protection, and NPF/#PF fires before RSP changes.
                for (int end = 0; end < 2; end++) {
                    u64 probe = end ? (next_rsp + (u64)sz - 1ULL) : next_rsp;
                    if (is32)
                        probe = (u32)probe;
                    Walk pw = x86_walk(c->cr3, probe, access | 2u, false);
                    if (!pw.ok) {
                        if (pw.is_npf)
                            svm_vmexit(here, SVM_EXIT_NPF, pw.npf_err, pw.npf_gpa, 0ULL);
                        if (pw.fault_err == ~0u)
                            raise_gp(0, here);
                        else
                            raise_pf(probe, pw.fault_err, here);
                        goto pushf_done;
                    }
                    if (!is_ram(pw.gpa) || (__atomic_load_n(&page_info[pw.gpa >> 12], __ATOMIC_ACQUIRE) & (PI_CODE | PI_PT)))
                        stop(STOP_UNSUPPORTED, here, 24, next_rsp, sz);
                }
                if (!guest_write(next_rsp, &fl, sz, access)) {
                    svm_check_npf(here);
                    raise_range_fault(next_rsp, sz, access | 2u, here);
                    break;
                }
                c->x[4] = next_rsp;
            pushf_done:
                break;
            }
            case SVC_XSETBV: {
                u64 here = rip_here(c->elr - 4);
                if (svm_in_guest() && svm_intercept_bit(SVM_EXIT_XSETBV))
                    svm_vmexit(here, SVM_EXIT_XSETBV, 0ULL, 0ULL, next_rip_of_pc(c->elr - 4));
                if (!(c->cr4 & (1ULL << 18))) {
                    x86_ud();
                    break;
                }
                if (c->cpl != 0 || (u32)c->x[1] != 0u) {
                    x86_gp0();
                    break;
                }
                u64 val = ((u64)(u32)c->x[2] << 32) | (u32)c->x[0];
                if (!(val & 1ULL) || ((val & 4ULL) && !(val & 2ULL)) || (val & ~7ULL)) {
                    if (c->hybrid && (val & ~7ULL))
                        stop(STOP_FALLBACK, here, FB_UD, 0, 0);
                    x86_gp0();
                    break;
                }
                c->xcr0 = val;
                if (!(c->xcr0 & 4ULL)) {
                    c->avx_active = 0;
                    if (!is_legacy32())
                        mon_ymm_zero();
                }
                mon_sync_fp_mode();
                view_switch(cr3_key(c->cr3), view_mode());
                break;
            }
            case SVC_SVM:
                do_svc_svm();
                break;
            default:
                stop(STOP_UNSUPPORTED, 0, 15, n, c->elr);
        }
    } else if (ec == 0x07) { // SIMD with CR0.TS set
        if (in_rep_stub(c->elr)) { // no x86 FP here, only rep stos's stub, which hybrid mode does not use: on with the plain loop at the call site
            c->elr = c->x[R_LR];
        } else if (in_code_cache(c->elr, 16) &&
                   *(const u32 *)c->elr == 0x9E67023Bu &&
                   *(const u32 *)(c->elr + 4) == 0x0E205B7Bu &&
                   *(const u32 *)(c->elr + 8) == 0x0E31BB7Bu &&
                   *(const u32 *)(c->elr + 12) == 0x1E260376u) {
            // Ring-3 hardware POPCNT trapped because CR0.TS=1; x86 POPCNT never raises #NM.
            // Compute exact 64-bit integer popcount in EL1 without touching NEON and advance past the 4-word sequence.
            u64 v = c->x[R_S1];
            v = v - ((v >> 1) & 0x5555555555555555ULL);
            v = (v & 0x3333333333333333ULL) + ((v >> 2) & 0x3333333333333333ULL);
            v = (v + (v >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
            c->x[R_S2] = (v * 0x0101010101010101ULL) >> 56;
            c->elr += 16;
        } else {
            c->stat_nm++;
            deliver(7, 0, false, rip_here(c->elr), false);
        }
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
    exit_check(ec == 0x32 || (ec == 0x15 && !page_rep && n != SVC_DEAD), false);
    if (c->profile_el1_ticks) {
        u64 total = RSR(cntvct_el0) - prof_t0;
        u64 hvc_dt = me->hvc_ticks_local - prof_hvc0;
        u64 el1_dt = total > hvc_dt ? (total - hvc_dt) : 0;
        if (ec == 0x24)
            c->stat_el1_sync_dabt_ticks += el1_dt;
        else
            c->stat_el1_sync_svc_ticks += el1_dt;
    }
}

void mon_irq(void) {
    u64 prof_t0 = c->profile_el1_ticks ? RSR(cntvct_el0) : 0;
    u64 prof_hvc0 = c->profile_el1_ticks ? me->hvc_ticks_local : 0;
    me->t2_synced = false;
    me->npf_pending = false;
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
    if (!c->hybrid) {
        bool allow_ack = !(svm_in_guest() && (svm_intercept_bit(SVM_EXIT_INTR) || (c->svm_flags & SVM_F_VINTR))) &&
                         ((c->svm_flags & SVM_F_GIF) != 0);
        sync_host_irq(allow_ack);
    }
    apic_merge_host();
    exit_check(false, c->hybrid);
    if (c->profile_el1_ticks) {
        u64 total = RSR(cntvct_el0) - prof_t0;
        u64 hvc_dt = me->hvc_ticks_local - prof_hvc0;
        c->stat_el1_irq_ticks += total > hvc_dt ? (total - hvc_dt) : 0;
    }
}

void mon_fiq(void) {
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
    if (!c->hybrid && !c->svm_flags)
        c->svm_flags = SVM_F_GIF;
    c->irq_shadow_rip = ~0ULL;
    if (svm_in_guest() && (c->svm_int_state & 1u)) {
        c->irq_shadow_rip = entry;
        c->svm_int_state &= ~1u;
    }
    WSR(cntkctl_el1, 2); // EL0VCTEN: rdtsc in translated code reads the virtual counter
    u64 *desc_hole = (u64 *)PRIV(OFF_MON_DATA + (1ULL << 19));
    hole_entry_priv = desc_hole[0];
    hole_entry_ram = desc_hole[1];
    svm_init_seg_cache();
    svm_consume_tlb_ctl();
    View *v = view_find(cr3_key(c->cr3), svm_ncr3_key(), view_mode());
    __atomic_store_n(&c->view, (u32)(v - views), __ATOMIC_SEQ_CST);
    pic_sync_vcpu_epoch(c->view);
    if (!me->rs_saved[c->view]) // built by another vCPU
        view_rs_prepare(c->view);
    c->x[R_RS] = me->rs_saved[c->view];
    c->rs_top = view_rs_top(c->view);
    c->x[R_HASH] = v->hash_va;
    c->x[R_CTX] = (u64)c;
    WSR(ttbr0_el1, v->ttbr0);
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
        if (!is_legacy32())
            mon_ymm_zero();
    }
    mon_sync_fp_mode();
    if (c->mon_fp_mode & MON_FP_RES_X87)
        c->mon_fp_mode |= MON_FP_RELOAD_X87;
    fp_trap_sync();
    c->elr = translate_here(entry, 0, 0, false);
    exit_check(false, false);
    mon_enter_guest();
}

