/*
 * hvdbt: run a guest's 64-bit code, and its flat 32-bit user code, in Source/Engine, the x86 translator inside a Hypervisor.framework VM, with TCG as its other half.
 *
 * Off unless LC_HVDBT=1, on a build configured with -Dhvdbt_engine. TCG runs the firmware and the boot loaders. On the first TB miss in the high half in
 * 64-bit mode, which is XNU's vstart, this file loads the engine's state from CPUX86State and runs it on the vCPU thread. Whatever the engine can't do
 * comes back as ENGINE_RUN_FALLBACK: TCG runs that one instruction and, through the same TB miss, control returns. An instruction that leaves what the
 * engine takes (to 16-bit code, say, or a segment with a base) just means TCG goes on running until a TB miss finds the state acceptable again. Since a
 * normal TB is never generated for an acceptable state, there is always a miss to catch.
 *
 * The APIC stays QEMU's, for both halves: the engine's in-VM one is off. So APIC accesses go through the host here, which DESIGN.md's rates don't assume.
 * Device models, timers and vCPU stop and start remain QEMU's. SMP uses the engine's bounded vCPU set.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/* The standalone macOS regression test includes just the RAM allocator. */
#ifndef HVDBT_RAM_ALLOC_TEST
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/main-loop.h"
#include "qemu/cutils.h"
#include "qemu/rcu.h"
#include "qemu/thread.h"
#include "qemu/timer.h"
#include "cpu.h"
#include "host_freq.h"
#include "accel/tcg/handoff.h"
#include "exec/cputlb.h"
#include "exec/target_page.h"
#include "exec/tb-flush.h"
#include "exec/translation-block.h"
#include "hw/core/boards.h"
#include "hw/core/cpu.h"
#include "system/reset.h"
#include "hw/i386/apic.h"
#include "hw/i386/apic_internal.h"
#include "hw/i386/vmport.h"
#include "hw/i386/x86.h"
#include "system/address-spaces.h"
#include "system/cpu-timers.h"
#include "system/cpus.h"
#include "system/memory.h"
#include "system/physmem.h"
#include "system/ramblock.h"
#include "system/runstate.h"
#include "system/tcg.h"
#include "tcg/helper-tcg.h"
#include "ui/console.h"
#include "ui/vim-host-bridge.h"
#include "ui/qemu-pixman.h"
#include "engine_api.h"
#include "compat_segments.h"
#include "hvdbt-write-span.h"
#ifdef __APPLE__
#include <pthread/qos.h>
#include <Hypervisor/Hypervisor.h>
#endif

#define HIGH_RAM (1ULL << 32)
/* What the monitor's CR4_OK allows. */
#define ENGINE_CR4 (CR4_VME_MASK | CR4_TSD_MASK | CR4_DE_MASK | CR4_PSE_MASK | CR4_PAE_MASK | CR4_MCE_MASK | CR4_PGE_MASK | CR4_PCE_MASK | CR4_OSFXSR_MASK | \
                    CR4_OSXMMEXCPT_MASK | CR4_UMIP_MASK | CR4_FSGSBASE_MASK | CR4_PCIDE_MASK | CR4_OSXSAVE_MASK | CR4_SMEP_MASK)
#define OTHER_INTERRUPTS (CPU_INTERRUPT_NMI | CPU_INTERRUPT_SMI | CPU_INTERRUPT_INIT | CPU_INTERRUPT_SIPI | CPU_INTERRUPT_MCE)

/* As the engine's MAX_VCPUS. */
#define HVDBT_MAX_CPUS 16

static struct {
    EngineHandle *engine; /* the first vCPU's, which makes the VM and owns what is one for all: RAM notes, device memory */
    bool dead;
    bool ap_tcg;
    bool hpet_fast, pmtmr_fast;
    ram_addr_t ram_base;
    uint64_t ram_bytes, below_4g;
    uint64_t kernel_base, kernel_slide, kernel_data, kernel_data_bytes;
    bool shutdown_dumped;
    bool vga_bar_ready;
    int64_t boot_t0_ns;
    bool logged_kernel;
    bool logged_user;
    FILE *bootprof;
    FILE *no_tcg_log;
    /* Shared pointers into VM-wide EngineCtx c0 for EL1 HPET main counter fast read. */
    uint32_t *hpet_seq, *hpet_enabled;
    int64_t *hpet_offset_ns;
    uint64_t *hpet_expire_ns, *hpet_floor_tick;
    int hpet_cal_lock;
    bool hpet_was_enabled;
    int64_t hpet_last_off;
    /* Shared pointers into VM-wide EngineCtx c0 for EL1 ACPI PM Timer fast read (typically port 0x608). */
    uint32_t *pmtmr_seq, *pmtmr_port;
    int64_t *pmtmr_offset_ns;
    uint64_t *pmtmr_expire_ns, *pmtmr_floor_tick;
    int pmtmr_cal_lock;
    bool pmtmr_was_enabled;
    uint16_t pmtmr_last_port;
    int64_t pmtmr_last_off;
    bool vmport_present; /* true when QEMU's VMware backdoor device ("vmport") is realized */
    /* Atomic busy-vCPU bitmask bridging guest compute bursts to host power policy. */
    uint32_t qos_busy_mask;
    uint64_t qos_compute_until_ns[HVDBT_MAX_CPUS];
    uint32_t qos_compute_active;
} hv;

/* Adaptive TCG fallback lookahead & quota progression (P2 #13). */
#define HVDBT_FALLBACK_LOOKAHEAD_INSNS   8
#define HVDBT_FALLBACK_STEP_0            1u
#define HVDBT_FALLBACK_STEP_1            32u
#define HVDBT_FALLBACK_STEP_2            256u
#define HVDBT_FALLBACK_STEP_3            2048u
#define HVDBT_FALLBACK_DEFAULT_MAX       2048u
#define HVDBT_FALLBACK_HARD_MAX          4096u
#define HVDBT_FALLBACK_LEGACY_QUOTA      65536u
#define HVDBT_FALLBACK_REPEAT_WINDOW_NS  (20LL * 1000 * 1000) /* 20 ms */
#define HVDBT_FALLBACK_REPEAT_SLOTS      4
#define HVDBT_FALLBACK_MODE_MASK \
    (HF_LMA_MASK | HF_CS64_MASK | HF_CS32_MASK | HF_SS32_MASK)

typedef struct {
    uint64_t rip;
    uint64_t cr3;
    int64_t last_ns;
    uint8_t streak;
} HvFallbackHistEntry;

typedef struct {
    EngineHandle *engine;
    CPUState *cs;
    bool in_engine;
    bool until_kernel; /* after a reset: firmware and boot loaders stay on TCG, as on a first boot */
    bool tcg_ran; /* normal TBs have been generated: engine writes may have made them stale, and nothing tells TCG */
    bool tlb_stale; /* engine ran since last TCG soft-TLB flush; flush lazily before TCG runs */
    bool boundary_return; /* retry the engine before looking up an old TCG block */
    bool qos_need_reset;
    bool fallback_quantum;
    bool fallback_isolated;
    bool fallback_hard_tripped;
    unsigned fallback_left;
    uint8_t fallback_step; /* 0 -> 1, 1 -> 32, 2 -> 256, 3 -> 2048, 4 -> max(4096) */
    uint8_t fallback_entry_cpl;
    uint64_t fallback_entry_cr3;
    uint64_t fallback_entry_efer;
    uint32_t fallback_entry_mode;
    int64_t fallback_last_ext_ns;
    HvFallbackHistEntry fallback_hist[HVDBT_FALLBACK_REPEAT_SLOTS];
    uint8_t fallback_hist_next;
    /* Per-vCPU TCG fallback & privilege circuit-breaker telemetry (vCPU thread local). */
    uint64_t stat_fallbacks;
    uint64_t stat_lookahead_single;
    uint64_t stat_lookahead_dense;
    uint64_t stat_lookahead_tight_loop;
    uint64_t stat_adaptive_stepups;
    uint64_t stat_priv_circuit_breaks;
    uint64_t stat_tcg_tb_execs;
    uint64_t stat_tcg_insns_exec;
    uint64_t stat_tcg_insns_saved_est;
    bool transition_guard; /* temporary selector/interrupt state, checked at every TB */
    uint32_t pending_irq; /* vector + 1: acknowledged hardware IRQ handed back by EL1 on fallback */
    bool pending_ud; /* LC_HVDBT_NO_TCG=ud: inject #UD in cpu_handle_interrupt instead of running TCG */
    bool no_tcg_tripped; /* LC_HVDBT_NO_TCG tripped in hvdbt_want_engine; handled under BQL in hvdbt_run */
    bool no_tcg_skip_dup_refused; /* suppress double-count when select_cflags re-calls want_engine on same miss */
    char no_tcg_reason[96];
    /* Pages TCG wrote since DIRTY_MEMORY_CODE was last cleared for them. Only the vCPU thread touches this. */
    HvdbtWriteSpan written;
    bool protect_all;
    char refused[64]; /* why the vCPU is on TCG, while it is */
    bool dump_done;
    /* Per-vCPU shared pointers into EngineCtx for EL1 deferred edge-EOI sync. */
    uint32_t *eoi_isr, *eoi_tmr, *eoi_vapic, *eoi_pending;
    /* Per-vCPU shared pointers into EngineCtx for lockless Fast-IPI delivery. */
    uint32_t *fast_host_irr, *fast_irr, *fast_irr_prio, *fast_in_engine;
    uint32_t *fast_apic_active, *fast_apic_id, *fast_apic_ldr, *fast_apic_dfr;
    /* Per-vCPU shared pointers into EngineCtx for SynIC SINT AutoEOI sync. */
    uint32_t *host_auto_eoi, *auto_eoi;
    /* Last Hyper-V MSR values mirrored between CPUX86State and EL1 shared block. */
    EngineHyperVState last_hv;
    /* Per-vCPU lockless HC_HLT wait state (ZERO BQL; strict leaf lock). */
    QemuMutex hlt_lock;
    QemuCond hlt_cond;
    bool hlt_init;
    bool hlt_sleeping;
    bool hlt_woken;
    /* Dynamic 3-tier thread-CPU-time QoS governor state (vCPU thread local). */
    uint64_t qos_win_start_ns;
    uint64_t qos_win_cpu_ns;
    uint64_t qos_last_wall_ns;
    uint64_t qos_last_cpu_ns;
    uint64_t qos_burst_cpu_ns;
    uint64_t qos_burst_start_ns;
    uint64_t qos_hold_until_ns;
    uint64_t qos_compute_burst_cpu_ns;
    uint64_t qos_compute_burst_start_ns;
    uint64_t qos_compute_hold_until_ns;
    uint8_t qos_tier; /* Logical tier: 0=unset, 1=UTILITY, 2=DEFAULT, 3=USER_INITIATED, 4=USER_INTERACTIVE */
    uint8_t qos_os_tier; /* Last OS thread QoS tier applied via pthread_set_qos_class_self_np */
} HvCpu;

static HvCpu hv_cpus[HVDBT_MAX_CPUS];
#define HV(cs) (&hv_cpus[(cs)->cpu_index])

static bool hvdbt_legacy_tcg_quantum(void)
{
    static int cached = -1;
    int v = qatomic_read(&cached);
    if (unlikely(v < 0)) {
        const char *s = getenv("LC_HVDBT_LEGACY_TCG_QUANTUM");
        v = (s && strcmp(s, "1") == 0) ? 1 : 0;
        qatomic_set(&cached, v);
    }
    return v != 0;
}

static unsigned hvdbt_max_tcg_quantum(void)
{
    static unsigned cached;
    unsigned v = qatomic_read(&cached);
    if (unlikely(v == 0)) {
        v = HVDBT_FALLBACK_DEFAULT_MAX;
        const char *s = getenv("LC_HVDBT_MAX_TCG_QUANTUM");
        if (s && s[0]) {
            char *end = NULL;
            unsigned long parsed = strtoul(s, &end, 0);
            if (end != s && parsed > 0) {
                if (parsed > HVDBT_FALLBACK_HARD_MAX) {
                    parsed = HVDBT_FALLBACK_HARD_MAX;
                }
                v = (unsigned)parsed;
            }
        }
        qatomic_set(&cached, v);
    }
    return v;
}

static bool hvdbt_tcg_stats_enabled(void)
{
    static int cached = -1;
    int v = qatomic_read(&cached);
    if (unlikely(v < 0)) {
        const char *s = getenv("LC_HVDBT_TCG_STATS");
        v = (s && strcmp(s, "1") == 0) ? 1 : 0;
        qatomic_set(&cached, v);
    }
    return v != 0;
}

static void hvdbt_dump_kernel(CPUState *cs, const char *path);
static inline void hvdbt_qos_sample_throttled(HvCpu *cpu);

/* Flush any EL1-deferred edge-triggered LAPIC ISR changes (fast-IPI accept or fast-EOI clear) into QEMU's APIC. */
static inline void hvdbt_sync_eoi_to_apic(CPUState *cs)
{
    HvCpu *cpu = HV(cs);
    if (likely(!cpu->eoi_pending || !qatomic_read(cpu->eoi_pending))) {
        return;
    }
    APICCommonState *apic = X86_CPU(cs)->apic_state;
    if (apic) {
        for (int i = 0; i < 8; i++) {
            apic->isr[i] = cpu->eoi_isr[i];
        }
    }
    qatomic_set(cpu->eoi_pending, 0);
}

static inline void hvdbt_mirror_apic_to_ctx(CPUState *cs)
{
    HvCpu *cpu = HV(cs);
    APICCommonState *apic = X86_CPU(cs)->apic_state;
    if (!apic || !cpu->eoi_isr) {
        return;
    }
    for (int i = 0; i < 8; i++) {
        cpu->eoi_isr[i] = apic->isr[i];
        cpu->eoi_tmr[i] = apic->tmr[i];
    }
    qatomic_set(cpu->eoi_vapic, apic->vapic_paddr != 0 ? 1u : 0u);
    qatomic_set(cpu->eoi_pending, 0);
    if (cpu->fast_apic_active) {
        bool active = (apic->apicbase & MSR_IA32_APICBASE_ENABLE) &&
                      !(apic->apicbase & MSR_IA32_APICBASE_EXTD) &&
                      (apic->spurious_vec & APIC_SV_ENABLE);
        qatomic_set(cpu->fast_apic_id, apic->id);
        qatomic_set(cpu->fast_apic_ldr, apic->log_dest);
        qatomic_set(cpu->fast_apic_dfr, apic->dest_mode);
        __atomic_store_n(cpu->fast_apic_active, active ? 1u : 0u, __ATOMIC_RELEASE);
    }
}

/* Paired with the monitor's store-then-rescan of the pending bitmaps. */
static void hvdbt_raise_fast_irr_prio(HvCpu *cpu, uint32_t prio)
{
    uint32_t cur = __atomic_load_n(cpu->fast_irr_prio, __ATOMIC_RELAXED);

    while (prio > cur &&
           !__atomic_compare_exchange_n(cpu->fast_irr_prio, &cur, prio, true,
                                        __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {
        /* Retry with the priority observed by the failed exchange. */
    }
}

/* The host posts conventional and AutoEOI vectors into disjoint bitmaps.
 * EL1 merges both into its local IRR, with a separate AutoEOI attribute. */
static inline uint32_t hvdbt_host_irr_word(HvCpu *cpu, int i)
{
    uint32_t bits = __atomic_load_n(&cpu->fast_host_irr[i], __ATOMIC_SEQ_CST);
    if (cpu->host_auto_eoi) {
        bits |= __atomic_load_n(&cpu->host_auto_eoi[i], __ATOMIC_SEQ_CST);
    }
    return bits;
}

/* Recompute fast_irr_prio after draining apic_host_irr/apic_irr (Dekker-safe with concurrent EL1 senders). */
static void hvdbt_fast_irr_prio_recompute_host(HvCpu *cpu)
{
    if (!cpu->fast_irr_prio || !cpu->fast_host_irr) {
        return;
    }
    __atomic_store_n(cpu->fast_irr_prio, 0u, __ATOMIC_SEQ_CST);
    for (int i = 7; i >= 0; i--) {
        uint32_t bits = hvdbt_host_irr_word(cpu, i);
        if (bits) {
            uint32_t prio = ((uint32_t)i * 32u + 31u - (uint32_t)clz32(bits)) & 0xf0u;
            hvdbt_raise_fast_irr_prio(cpu, prio);
            break;
        }
    }
}

/* Under BQL with target vCPU off-engine (in_engine == false): drain unconsumed fast-IPI IRR into QEMU APIC. */
static void hvdbt_drain_fast_ipi_to_apic(CPUState *cs, bool include_local_irr)
{
    HvCpu *cpu = HV(cs);
    APICCommonState *apic = X86_CPU(cs)->apic_state;
    if (!apic || !cpu->fast_host_irr || !cpu->fast_irr) {
        return;
    }
    bool drained = false;
    for (int i = 0; i < 8; i++) {
        uint32_t host_bits = __atomic_exchange_n(&cpu->fast_host_irr[i], 0u, __ATOMIC_SEQ_CST);
        uint32_t host_ae = cpu->host_auto_eoi
            ? __atomic_exchange_n(&cpu->host_auto_eoi[i], 0u, __ATOMIC_SEQ_CST)
            : 0u;
        uint32_t local_bits = 0u;
        uint32_t local_ae = 0u;
        if (include_local_irr) {
            local_bits = __atomic_exchange_n(&cpu->fast_irr[i], 0u, __ATOMIC_SEQ_CST);
            local_ae = (local_bits && cpu->auto_eoi)
                ? __atomic_fetch_and(&cpu->auto_eoi[i], ~local_bits, __ATOMIC_SEQ_CST)
                : 0u;
        }
        uint32_t bits = host_bits | host_ae | local_bits;
        /* An ordinary vector always wins when posts coalesce. */
        uint32_t ordinary = host_bits | (local_bits & ~local_ae);
        while (bits) {
            int b = ctz32(bits);
            uint32_t mask = 1u << b;
            bits &= bits - 1u;
            int vec = i * 32 + b;
            if (vec >= 16) {
                drained = true;
                /* Preserve any pending ordinary vector's trigger mode. */
                if (!apic_get_bit(apic->irr, vec) ||
                    apic_get_bit(apic->auto_eoi, vec)) {
                    apic_deliver_sint_irq(apic, vec, !(ordinary & mask));
                }
            }
        }
    }
    if (drained || include_local_irr) {
        hvdbt_fast_irr_prio_recompute_host(cpu);
    }
}

static void hvdbt_hpet_invalidate(void)
{
    if (!__atomic_load_n(&hv.hpet_seq, __ATOMIC_ACQUIRE)) {
        return;
    }
    while (__atomic_test_and_set(&hv.hpet_cal_lock, __ATOMIC_ACQUIRE)) {
    }
    uint32_t seq = *hv.hpet_seq;
    __atomic_store_n(hv.hpet_seq, seq + 1, __ATOMIC_RELEASE);
    smp_wmb();
    __atomic_store_n(hv.hpet_enabled, 0, __ATOMIC_RELAXED);
    *hv.hpet_floor_tick = 0;
    hv.hpet_was_enabled = false;
    smp_wmb();
    __atomic_store_n(hv.hpet_seq, seq + 2, __ATOMIC_RELEASE);
    __atomic_clear(&hv.hpet_cal_lock, __ATOMIC_RELEASE);
}

static void hvdbt_hpet_maybe_calibrate(void)
{
#ifdef __APPLE__
    if (!hv.hpet_fast || !__atomic_load_n(&hv.hpet_seq, __ATOMIC_ACQUIRE) ||
        !runstate_is_running()) {
        return;
    }
    while (__atomic_test_and_set(&hv.hpet_cal_lock, __ATOMIC_ACQUIRE)) {
    }
    uint64_t now_check = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    if (__atomic_load_n(hv.hpet_enabled, __ATOMIC_RELAXED) && now_check < *hv.hpet_expire_ns) {
        __atomic_clear(&hv.hpet_cal_lock, __ATOMIC_RELEASE);
        return;
    }
    /* Never calibrate from RAM or another device mapped over a missing HPET. */
    {
        RCU_READ_LOCK_GUARD();
        hwaddr off, len = 8;
        MemoryRegion *mr = address_space_translate(&address_space_memory,
            0xfed00000ULL, &off, &len, false, MEMTXATTRS_UNSPECIFIED);
        const char *name = mr ? memory_region_name(mr) : NULL;
        if (!name || off || len != 8 || strcmp(name, "hpet") != 0) {
            __atomic_clear(&hv.hpet_cal_lock, __ATOMIC_RELEASE);
            return;
        }
    }
    uint64_t cap = 0, cfg = 0, tick = 0;
    address_space_read(&address_space_memory, 0xfed00000ULL, MEMTXATTRS_UNSPECIFIED, &cap, 8);
    address_space_read(&address_space_memory, 0xfed00010ULL, MEMTXATTRS_UNSPECIFIED, &cfg, 8);
    if ((cap >> 32) == 10000000ULL && (cfg & 1ULL) && runstate_is_running()) {
        uint64_t t1 = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        address_space_read(&address_space_memory, 0xfed000f0ULL, MEMTXATTRS_UNSPECIFIED, &tick, 8);
        uint64_t t2 = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        uint64_t t_mid = t1 + ((t2 - t1) >> 1);
        int64_t new_off = (int64_t)(tick * 10ULL) - (int64_t)t_mid;
        uint64_t floor_tick = tick;
        if (*hv.hpet_floor_tick > floor_tick) {
            floor_tick = *hv.hpet_floor_tick;
        }
        if (hv.hpet_was_enabled) {
            int64_t prev_ns = (int64_t)t2 + hv.hpet_last_off;
            uint64_t prev_tick = prev_ns > 0 ? (uint64_t)prev_ns / 10ULL : 0ULL;
            if (prev_tick > floor_tick) {
                floor_tick = prev_tick;
            }
        }
        uint32_t seq = *hv.hpet_seq;
        __atomic_store_n(hv.hpet_seq, seq + 1, __ATOMIC_RELEASE);
        smp_wmb();
        *hv.hpet_offset_ns = new_off;
        *hv.hpet_expire_ns = t2 + 1000000000ULL;
        *hv.hpet_floor_tick = floor_tick;
        __atomic_store_n(hv.hpet_enabled, 1, __ATOMIC_RELAXED);
        hv.hpet_was_enabled = true;
        hv.hpet_last_off = new_off;
        smp_wmb();
        __atomic_store_n(hv.hpet_seq, seq + 2, __ATOMIC_RELEASE);
    }
    __atomic_clear(&hv.hpet_cal_lock, __ATOMIC_RELEASE);
#endif
}

#define HVDBT_PM_TIMER_FREQ 3579545ULL

/* Stop extrapolating the old calibration on pause or PCI remap. Preserve
 * the last tick visible to EL1 until a real reset starts a new timeline. */
static void hvdbt_pmtmr_invalidate(bool reset)
{
    if (!__atomic_load_n(&hv.pmtmr_seq, __ATOMIC_ACQUIRE)) {
        return;
    }
    while (__atomic_test_and_set(&hv.pmtmr_cal_lock, __ATOMIC_ACQUIRE)) {
    }
    uint32_t seq = *hv.pmtmr_seq;
    __atomic_store_n(hv.pmtmr_seq, seq + 1, __ATOMIC_RELEASE);
    smp_wmb();
    __atomic_store_n(hv.pmtmr_port, 0, __ATOMIC_RELAXED);
    if (reset) {
        qatomic_set(hv.pmtmr_floor_tick, 0);
    }
#ifdef __APPLE__
    else if (hv.pmtmr_was_enabled) {
        uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        int64_t ns = (int64_t)MIN(now, *hv.pmtmr_expire_ns) + hv.pmtmr_last_off;
        if (ns > 0) {
            uint64_t tick = muldiv64(ns, HVDBT_PM_TIMER_FREQ,
                                     NANOSECONDS_PER_SECOND);
            qatomic_set(hv.pmtmr_floor_tick, MAX(tick, *hv.pmtmr_floor_tick));
        }
    }
#endif
    hv.pmtmr_was_enabled = false;
    qatomic_set(&hv.pmtmr_last_port, 0);
    smp_wmb();
    __atomic_store_n(hv.pmtmr_seq, seq + 2, __ATOMIC_RELEASE);
    __atomic_clear(&hv.pmtmr_cal_lock, __ATOMIC_RELEASE);
}

static bool hvdbt_port_is_acpi_tmr(uint16_t port)
{
    RCU_READ_LOCK_GUARD();
    hwaddr off = 0, len = 4;
    MemoryRegion *mr = address_space_translate(&address_space_io, port, &off, &len, false,
                                               MEMTXATTRS_UNSPECIFIED);
    const char *name = mr ? memory_region_name(mr) : NULL;
    return name && off == 0 && len >= 4 && strcmp(name, "acpi-tmr") == 0;
}

static void hvdbt_pmtmr_maybe_calibrate(uint16_t port)
{
#ifdef __APPLE__
    if (!hv.pmtmr_fast || !__atomic_load_n(&hv.pmtmr_seq, __ATOMIC_ACQUIRE) ||
        !runstate_is_running()) {
        return;
    }
    while (__atomic_test_and_set(&hv.pmtmr_cal_lock, __ATOMIC_ACQUIRE)) {
    }
    uint64_t now_check = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    if (__atomic_load_n(hv.pmtmr_port, __ATOMIC_RELAXED) == (uint32_t)port &&
        now_check < *hv.pmtmr_expire_ns) {
        __atomic_clear(&hv.pmtmr_cal_lock, __ATOMIC_RELEASE);
        return;
    }
    if (runstate_is_running() && hvdbt_port_is_acpi_tmr(port)) {
        uint64_t t1 = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        int64_t vns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        uint64_t t2 = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        uint64_t t_mid = t1 + ((t2 - t1) >> 1);
        int64_t new_off = vns - (int64_t)t_mid;
        uint64_t floor_tick = vns > 0 ? muldiv64((uint64_t)vns, HVDBT_PM_TIMER_FREQ, NANOSECONDS_PER_SECOND) : 0ULL;
        if (*hv.pmtmr_floor_tick > floor_tick) {
            floor_tick = *hv.pmtmr_floor_tick;
        }
        if (hv.pmtmr_was_enabled && hv.pmtmr_last_port == port) {
            int64_t prev_ns = (int64_t)t2 + hv.pmtmr_last_off;
            uint64_t prev_tick = prev_ns > 0
                                     ? muldiv64((uint64_t)prev_ns, HVDBT_PM_TIMER_FREQ, NANOSECONDS_PER_SECOND)
                                     : 0ULL;
            if (prev_tick > floor_tick) {
                floor_tick = prev_tick;
            }
        }
        uint32_t seq = *hv.pmtmr_seq;
        __atomic_store_n(hv.pmtmr_seq, seq + 1, __ATOMIC_RELEASE);
        smp_wmb();
        *hv.pmtmr_offset_ns = new_off;
        *hv.pmtmr_expire_ns = t2 + 1000000000ULL;
        qatomic_set(hv.pmtmr_floor_tick, floor_tick);
        __atomic_store_n(hv.pmtmr_port, (uint32_t)port, __ATOMIC_RELAXED);
        hv.pmtmr_was_enabled = true;
        qatomic_set(&hv.pmtmr_last_port, port);
        hv.pmtmr_last_off = new_off;
        smp_wmb();
        __atomic_store_n(hv.pmtmr_seq, seq + 2, __ATOMIC_RELEASE);
    }
    __atomic_clear(&hv.pmtmr_cal_lock, __ATOMIC_RELEASE);
#endif
}

static void hvdbt_vm_state_change(void *opaque, bool running, RunState state)
{
    (void)opaque;
    (void)state;
    if (!running) {
        hvdbt_hpet_invalidate();
        hvdbt_pmtmr_invalidate(false);
    }
}

/* ---- Devices: the vCPU thread, BQL taken here, as TCG's slow path would. ---- */

/* A device model running here can raise an interrupt or stop this vCPU, with no kick since it is on the vCPU's own thread. */
static void hvdbt_after_device(CPUState *cs)
{
    if (cpu_test_interrupt(cs, CPU_INTERRUPT_HARD | CPU_INTERRUPT_POLL)) {
        engine_set_irq_line(HV(cs)->engine, true);
    }
    if (cpu_test_interrupt(cs, OTHER_INTERRUPTS) || !cpu_can_run(cs) || !cpu_work_list_empty(cs)) {
        engine_request_boundary_local(HV(cs)->engine);
    }
}

/*
 * Device memory that is plain RAM to QEMU goes straight into the VM. By name, as each must be known to stay coherent this way. vmsvga reads its FIFO and scanout
 * from these pointers, and only legacy VGA mode watches a dirty log, which log_sync feeds. A PVG guest has neither region, and nothing here touches it.
 */
static bool hvdbt_direct_section(MemoryRegionSection *section)
{
    const char *name = memory_region_name(section->mr);

    if (!name || (strcmp(name, "vga.vram") && strcmp(name, "vmvga.vram") &&
                  strcmp(name, "vmsvga.fifo") && strcmp(name, "vmvga.fifo") &&
                  strcmp(name, "vim-gl-headless-mailbox") &&
                  strcmp(name, "hostmem-background")) || !memory_region_is_ram(section->mr)) {
        return false;
    }
    /* Whole, aligned and at its BAR: the low VGA window is an alias of the same RAM, and it keeps its device path. */
    return section->offset_within_region == 0 && section->offset_within_address_space >= (1ULL << 20) &&
           int128_get64(section->size) == memory_region_size(section->mr) &&
           QEMU_IS_ALIGNED(section->offset_within_address_space | int128_get64(section->size), qemu_real_host_page_size());
}

typedef struct {
    uint64_t gpa;
    void *host;
    uint64_t size;
    char name[48];
} HvDirectSlot;

static HvDirectSlot hv_direct_add_q[16];
static HvDirectSlot hv_direct_del_q[16];
static int hv_direct_add_n, hv_direct_del_n;
static uint64_t hv_hostmem_gpa;

void hvdbt_remap_hostmem_blob(uint64_t offset, void *host_ptr, uint64_t size);
void hvdbt_remap_hostmem_blob(uint64_t offset, void *host_ptr, uint64_t size)
{
    EngineHandle *engine = __atomic_load_n(&hv.engine, __ATOMIC_ACQUIRE);
    uint64_t base_gpa = qatomic_read(&hv_hostmem_gpa);
    if (!engine || !base_gpa || !host_ptr || !size) {
        return;
    }
    uint64_t page = qemu_real_host_page_size();
    uint64_t aligned = (size + page - 1) & ~(page - 1);
    /* Drop BQL while engine_remap_direct() parks active vCPUs so a vCPU
     * blocked waiting on BQL in MMIO cannot deadlock the remap barrier. */
    bool had_bql = bql_locked();
    if (had_bql) {
        bql_unlock();
    }
    bool ok = engine_remap_direct(engine, base_gpa + offset, host_ptr, aligned);
    if (had_bql) {
        bql_lock();
    }
    if (!ok) {
        fprintf(stderr, "hvdbt: remap hostmem blob gpa=0x%llx size=0x%llx failed\n",
                (unsigned long long)(base_gpa + offset), (unsigned long long)aligned);
    }
}

static void hvdbt_direct_begin(MemoryListener *listener)
{
    hv_direct_add_n = 0;
    hv_direct_del_n = 0;
}

static void hvdbt_direct_add(MemoryListener *listener, MemoryRegionSection *section)
{
    if (hvdbt_direct_section(section) && hv_direct_add_n < 16) {
        HvDirectSlot *s = &hv_direct_add_q[hv_direct_add_n++];
        s->gpa = section->offset_within_address_space;
        s->host = memory_region_get_ram_ptr(section->mr);
        s->size = int128_get64(section->size);
        snprintf(s->name, sizeof(s->name), "%s", memory_region_name(section->mr));
    }
}

static void hvdbt_direct_del(MemoryListener *listener, MemoryRegionSection *section)
{
    if (hvdbt_direct_section(section) && hv_direct_del_n < 16) {
        HvDirectSlot *s = &hv_direct_del_q[hv_direct_del_n++];
        s->gpa = section->offset_within_address_space;
        s->host = memory_region_get_ram_ptr(section->mr);
        s->size = int128_get64(section->size);
        snprintf(s->name, sizeof(s->name), "%s", memory_region_name(section->mr));
    }
}

static void hvdbt_direct_commit(MemoryListener *listener)
{
    /* Cancel identical del+add pairs in the same memory transaction (e.g., VGA dirty-log / bank updates)
     * so we don't spuriously unmap vga.vram and drop all shadow page tables across every vCPU. */
    for (int d = 0; d < hv_direct_del_n; d++) {
        bool matched = false;
        for (int a = 0; a < hv_direct_add_n; a++) {
            if (hv_direct_add_q[a].size &&
                hv_direct_add_q[a].gpa == hv_direct_del_q[d].gpa &&
                hv_direct_add_q[a].host == hv_direct_del_q[d].host &&
                hv_direct_add_q[a].size == hv_direct_del_q[d].size) {
                hv_direct_add_q[a].size = 0;
                hv_direct_del_q[d].size = 0;
                matched = true;
                break;
            }
        }
        if (!matched && hv_direct_del_q[d].size) {
            if (strcmp(hv_direct_del_q[d].name, "hostmem-background") == 0 &&
                qatomic_read(&hv_hostmem_gpa) == hv_direct_del_q[d].gpa) {
                qatomic_set(&hv_hostmem_gpa, 0);
            }
            engine_unmap_direct(hv.engine, hv_direct_del_q[d].gpa, hv_direct_del_q[d].size);
        }
    }
    for (int a = 0; a < hv_direct_add_n; a++) {
        if (!hv_direct_add_q[a].size) {
            continue;
        }
        bool done = engine_map_direct(hv.engine, hv_direct_add_q[a].gpa,
                                      hv_direct_add_q[a].host, hv_direct_add_q[a].size);
        if (done && strcmp(hv_direct_add_q[a].name, "hostmem-background") == 0) {
            qatomic_set(&hv_hostmem_gpa, hv_direct_add_q[a].gpa);
        }
        char line[120];
        snprintf(line, sizeof(line), "direct map of '%s' at 0x%llx: %s", hv_direct_add_q[a].name,
                 (unsigned long long)hv_direct_add_q[a].gpa, done ? "done" : "refused");
        engine_tally_note(hv.engine, line);
    }
    hv_direct_add_n = 0;
    hv_direct_del_n = 0;
}

/* shortcut: everything counts as written at each sync, so legacy VGA / SVGA 2D redraws whole frames. FIFO RAM does not need VGA dirty marks. */
static void hvdbt_direct_sync(MemoryListener *listener, MemoryRegionSection *section)
{
    if (hvdbt_direct_section(section)) {
        const char *name = memory_region_name(section->mr);
        if (name && (!strcmp(name, "vga.vram") || !strcmp(name, "vmvga.vram"))) {
            physical_memory_set_dirty_range(memory_region_get_ram_addr(section->mr), int128_get64(section->size),
                                            1 << DIRTY_MEMORY_VGA);
        }
    }
}

static MemoryListener hvdbt_direct_listener = {
    .name = "hvdbt-direct",
    .begin = hvdbt_direct_begin,
    .region_add = hvdbt_direct_add,
    .region_del = hvdbt_direct_del,
    .commit = hvdbt_direct_commit,
    .log_sync = hvdbt_direct_sync,
    .priority = MEMORY_LISTENER_PRIORITY_ACCEL,
};

/* For the tally: what each device megabyte is, the first time it is touched. Up to 16 GB; the rest are not looked at. */
static void hvdbt_name_device(uint64_t gpa)
{
    static uint64_t seen[256];
    uint64_t mb = gpa >> 20;

    if (mb >= 16384 || (seen[mb / 64] & (1ULL << (mb % 64)))) {
        return;
    }
    seen[mb / 64] |= 1ULL << (mb % 64);
    RCU_READ_LOCK_GUARD();
    hwaddr offset, length = 1;
    MemoryRegion *mr = address_space_translate(&address_space_memory, gpa, &offset, &length, true,
                                               MEMTXATTRS_UNSPECIFIED);
    char line[160];
    snprintf(line, sizeof(line), "device memory at 0x%llx: region '%s', %llu MB, ram %d, ram_device %d, offset 0x%llx",
             (unsigned long long)gpa, memory_region_name(mr) ? memory_region_name(mr) : "?",
             (unsigned long long)(memory_region_size(mr) >> 20), memory_region_is_ram(mr),
             memory_region_is_ram_device(mr), (unsigned long long)offset);
    engine_tally_note(hv.engine, line);
}

static uint64_t hvdbt_mmio_read(void *opaque, uint64_t gpa, unsigned size)
{
    uint64_t v = 0;
    /* HPET main counter is lockless_io (seqlock in hw/timer/hpet.c): skip BQL and calibrate EL1 fast read. */
    if (((gpa == 0xfed000f0ULL && (size == 4 || size == 8)) || (gpa == 0xfed000f4ULL && size == 4))) {
        hvdbt_hpet_maybe_calibrate();
#ifdef __APPLE__
        if (__atomic_load_n(&hv.hpet_seq, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(hv.hpet_enabled, __ATOMIC_RELAXED)) {
            uint64_t tick64 = 0;
            address_space_read(&address_space_memory, 0xfed000f0ULL, MEMTXATTRS_UNSPECIFIED, &tick64, 8);
            uint64_t floor_tick = __atomic_load_n(hv.hpet_floor_tick, __ATOMIC_ACQUIRE);
            if (tick64 < floor_tick) {
                tick64 = floor_tick;
            }
            return gpa == 0xfed000f4ULL ? (tick64 >> 32) : (size == 4 ? (uint32_t)tick64 : tick64);
        }
#endif
        address_space_read(&address_space_memory, gpa, MEMTXATTRS_UNSPECIFIED, &v, size);
        return v;
    }
    bql_lock();
    hvdbt_sync_eoi_to_apic(opaque);
    hvdbt_name_device(gpa);
    address_space_read(&address_space_memory, gpa, MEMTXATTRS_UNSPECIFIED, &v, size);
    hvdbt_after_device(opaque);
    bql_unlock();
    hvdbt_qos_sample_throttled(HV((CPUState *)opaque));
    return v;
}

static void hvdbt_mmio_write(void *opaque, uint64_t gpa, unsigned size, uint64_t value)
{
    CPUState *cs = opaque;
    bool hpet_global = gpa >= 0xfed00000ULL && gpa < 0xfed00100ULL;
    bool pcie_cfg = gpa >= 0xb0000000ULL && gpa < 0xc0000000ULL;
    if (hpet_global) {
        hvdbt_hpet_invalidate();
    }
    if (pcie_cfg) {
        hvdbt_pmtmr_invalidate(false);
    }
    bql_lock();
    hvdbt_sync_eoi_to_apic(cs);
    hvdbt_name_device(gpa);
    address_space_write(&address_space_memory, gpa, MEMTXATTRS_UNSPECIFIED, &value, size);
    APICCommonState *apic = X86_CPU(cs)->apic_state;
    if (apic && (gpa & ~0xfffULL) == (apic->apicbase & MSR_IA32_APICBASE_BASE)) {
        hvdbt_mirror_apic_to_ctx(cs);
    }
    hvdbt_after_device(cs);
    bql_unlock();
    if (hpet_global) {
        hvdbt_hpet_invalidate();
    }
    if (pcie_cfg) {
        hvdbt_pmtmr_invalidate(false);
    }
    hvdbt_qos_sample_throttled(HV(cs));
}

static uint32_t hvdbt_port_read(void *opaque, uint16_t port, unsigned size)
{
    uint32_t v = 0;
    /* ACPI PM Timer ("acpi-tmr", typically 0x608 on Q35 or 0xb008 on PIIX4) is lockless_io: skip BQL and calibrate EL1 fast read. */
    if (size == 4 && (port == 0x608 || port == 0xb008 ||
                      (port && port == qatomic_read(&hv.pmtmr_last_port))) &&
        hvdbt_port_is_acpi_tmr(port)) {
        hvdbt_pmtmr_maybe_calibrate(port);
        address_space_read(&address_space_io, port, MEMTXATTRS_UNSPECIFIED, &v, 4);
#ifdef __APPLE__
        if (__atomic_load_n(&hv.pmtmr_seq, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(hv.pmtmr_port, __ATOMIC_RELAXED) == (uint32_t)port) {
            uint64_t floor_tick = __atomic_load_n(hv.pmtmr_floor_tick, __ATOMIC_ACQUIRE);
            uint32_t floor24 = (uint32_t)(floor_tick & 0xffffffu);
            /* Never return a backwards 24-bit tick relative to the EL1 monotonic floor at the 1s
             * recalibration edge (e.g., NTP slew between CLOCK_MONOTONIC and CLOCK_UPTIME_RAW). */
            if (((v - floor24) & 0xffffffu) >= 0x800000u) {
                v = floor24;
            }
        }
#endif
        return v;
    }
    bql_lock();
    hvdbt_sync_eoi_to_apic(opaque);
    address_space_read(&address_space_io, port, MEMTXATTRS_UNSPECIFIED, &v, size);
    hvdbt_after_device(opaque);
    bql_unlock();
    hvdbt_qos_sample_throttled(HV((CPUState *)opaque));
    return v;
}

/*
 * Who powers off or resets. shortcut: PMBASE as OVMF sets it on q35, 0x600, seen in every run so far. Writes run by TCG don't pass here, so a shutdown
 * with no row means TCG made it.
 */
static void hvdbt_watch_power_ports(CPUState *cs, uint16_t port, unsigned size, uint32_t value)
{
    const char *kernel = getenv("LC_HVDBT_KERNEL");
    bool off = (port == 0x604 && size >= 2 && (value & 0x2000)) || (port == 0x605 && (value & 0x20));
    bool reset = port == 0xcf9 && (value & 4);

    if (port != 0x604 && port != 0x605 && port != 0xcf9) {
        return;
    }
    engine_tally_port_write(HV(cs)->engine, port, size, value, hv.kernel_slide);
    if ((off || reset) && getenv("LC_HVDBT_RAM") && !hv.shutdown_dumped && !fork()) { /* in an orphan, as whoever is watching may end this process and its children as soon as the guest goes quiet */
        setsid();
        if (fork()) {
            _exit(0);
        }
        /* Sparse: zero pages are holes. The offset is into pc.ram, which is the GPA below 4 GB and GPA - 4 GB + below_4g above it. */
        FILE *ram = fopen(getenv("LC_HVDBT_RAM"), "wb");
        uint8_t *host = memory_region_get_ram_ptr(current_machine->ram);
        for (uint64_t at = 0; ram && at < hv.ram_bytes; at += TARGET_PAGE_SIZE) {
            if (!buffer_is_zero(host + at, TARGET_PAGE_SIZE)) {
                fseeko(ram, at, SEEK_SET);
                fwrite(host + at, 1, TARGET_PAGE_SIZE, ram);
            }
        }
        if (ram) {
            ftruncate(fileno(ram), hv.ram_bytes);
            fclose(ram);
        }
        _exit(0);
    }
    if ((off || reset) && kernel && !hv.shutdown_dumped) { /* the kernel's data as it stands now: its message buffer, and any panic string */
        g_autofree char *path = g_strdup_printf("%s.shutdown", kernel);
        g_autofree char *data_path = g_strdup_printf("%s.shutdown.data", kernel);
        FILE *data = fopen(data_path, "wb");
        uint8_t page[4096];

        hv.shutdown_dumped = true;
        hvdbt_dump_kernel(cs, path);
        /* All of __DATA from its load address, its zero-fill too, which a Mach-O doesn't hold: that is where the message buffer and panic string live. */
        for (uint64_t done = 0; data && done < hv.kernel_data_bytes; done += sizeof page) {
            if (cpu_memory_rw_debug(cs, hv.kernel_data + done, page, sizeof page, false)) {
                memset(page, 0, sizeof page);
            }
            fwrite(page, 1, sizeof page, data);
        }
        if (data) {
            fclose(data);
        }
    }
}

static void hvdbt_port_write(void *opaque, uint16_t port, unsigned size, uint32_t value)
{
    CPUState *cs = opaque;
    bool pci_cfg = (port >= 0xcf8 && port <= 0xcff);
    if (pci_cfg) {
        hvdbt_pmtmr_invalidate(false);
    }
    hvdbt_watch_power_ports(cs, port, size, value);
    bql_lock();
    hvdbt_sync_eoi_to_apic(cs);
    address_space_write(&address_space_io, port, MEMTXATTRS_UNSPECIFIED, &value, size);
    APICCommonState *apic = X86_CPU(cs)->apic_state;
    if (apic && HV(cs)->eoi_vapic) {
        qatomic_set(HV(cs)->eoi_vapic, apic->vapic_paddr != 0 ? 1u : 0u);
    }
    hvdbt_after_device(cs);
    bql_unlock();
    if (pci_cfg) {
        hvdbt_pmtmr_invalidate(false);
    }
    hvdbt_qos_sample_throttled(HV(cs));
}

/* The monitor may either forward these MSRs or fall back to TCG. Both
 * paths must see the same per-vCPU state (see helper_{rd,wr}msr). */
static uint64_t *hvdbt_msr_slot(CPUX86State *env, uint32_t msr)
{
    switch (msr) {
    case MSR_TSC_AUX:
        return &env->tsc_aux;
    case MSR_PAT:
        return &env->pat;
    case MSR_MTRRphysBase(0) ... MSR_MTRRphysMask((MSR_MTRRcap_VCNT - 1)):
        return (msr & 1) ? &env->mtrr_var[MSR_MTRRphysIndex(msr)].mask
                         : &env->mtrr_var[MSR_MTRRphysIndex(msr)].base;
    case MSR_MTRRfix64K_00000:
        return &env->mtrr_fixed[0];
    case MSR_MTRRfix16K_80000 ... MSR_MTRRfix16K_A0000:
        return &env->mtrr_fixed[msr - MSR_MTRRfix16K_80000 + 1];
    case MSR_MTRRfix4K_C0000 ... MSR_MTRRfix4K_F8000:
        return &env->mtrr_fixed[msr - MSR_MTRRfix4K_C0000 + 3];
    case MSR_MTRRdefType:
        return &env->mtrr_deftype;
    case MSR_MCG_STATUS:
        return &env->mcg_status;
    case MSR_IA32_MISC_ENABLE:
        return &env->msr_ia32_misc_enable;
    default:
        return NULL;
    }
}

static bool hvdbt_mce_bank(CPUX86State *env, uint32_t msr)
{
    uint32_t offset = msr - MSR_MC0_CTL;
    return offset < ARRAY_SIZE(env->mce_banks) &&
           offset < 4 * (env->mcg_cap & 0xff);
}

static bool hvdbt_read_msr(void *opaque, uint32_t msr, uint64_t *value)
{
    CPUState *cs = opaque;
    CPUX86State *env = cpu_env(cs);
    uint64_t *slot = hvdbt_msr_slot(env, msr);
    if (slot) {
        *value = *slot;
        return true;
    }
    switch (msr) {
    case MSR_APIC_START ... MSR_APIC_END: {
        bql_lock();
        hvdbt_sync_eoi_to_apic(cs);
        int ret = apic_msr_read(X86_CPU(cs)->apic_state,
                                msr - MSR_APIC_START, value);
        bql_unlock();
        return ret >= 0;
    }
    case MSR_IA32_APICBASE:
        bql_lock();
        *value = cpu_get_apic_base(X86_CPU(cs)->apic_state);
        bql_unlock();
        return true;
    case MSR_SMI_COUNT:
        *value = env->msr_smi_count;
        return true;
    case MSR_MTRRcap:
        *value = (env->features[FEAT_1_EDX] & CPUID_MTRR)
            ? (MSR_MTRRcap_VCNT | MSR_MTRRcap_FIXRANGE_SUPPORT |
               MSR_MTRRcap_WC_SUPPORTED) : 0;
        return true;
    case MSR_MCG_CAP:
        *value = env->mcg_cap;
        return true;
    case MSR_MCG_CTL:
        *value = (env->mcg_cap & MCG_CTL_P) ? env->mcg_ctl : 0;
        return true;
    case MSR_IA32_UCODE_REV:
        *value = X86_CPU(cs)->ucode_rev;
        return true;
    case MSR_CORE_THREAD_COUNT:
        *value = cpu_x86_get_msr_core_thread_count(X86_CPU(cs));
        return true;
    case 0x17:  /* IA32_PLATFORM_ID */
    case 0x199: /* IA32_PERF_CTL */
    case 0x1D9: /* IA32_DEBUGCTL */
    case 0x3F8: /* PKG_C3_RESIDENCY */
    case 0x3F9: /* PKG_C6_RESIDENCY */
    case 0x3FA: /* PKG_C7_RESIDENCY */
    case 0x3FC: /* CORE_C3_RESIDENCY */
    case 0x3FD: /* CORE_C6_RESIDENCY */
    case 0x3FE: /* CORE_C7_RESIDENCY */
    case 0x606: /* MSR_RAPL_POWER_UNIT */
    case 0x60D: /* PKG_C2_RESIDENCY */
    case 0x611: /* MSR_PKG_ENERGY_STATUS */
    case 0x619: /* MSR_DRAM_ENERGY_STATUS */
    case 0x61D: /* MSR_DRAM_POWER_INFO */
    case 0x621: /* MSR_PKG_CST_CONFIG_CONTROL / RAPL */
    case 0x630: /* PKG_C8_RESIDENCY */
    case 0x631: /* PKG_C9_RESIDENCY */
    case 0x632: /* PKG_C10_RESIDENCY */
    case 0x639: /* MSR_PP0_ENERGY_STATUS */
    case 0x641: /* MSR_PP1_ENERGY_STATUS */
    case 0x690: /* MSR_CORE_PERF_LIMIT_REASONS */
    case 0x6B0: /* MSR_RING_PERF_LIMIT_REASONS */
        *value = 0;
        return true;
    case MSR_IA32_MPERF:
        *value = x86_host_freq_read_mperf(cs->cpu_index);
        return true;
    case MSR_IA32_APERF:
        *value = x86_host_freq_read_aperf(cs->cpu_index);
        return true;
    case 0xce: /* MSR_PLATFORM_INFO */
        *value = (env->user_tsc_khz == 0) ? x86_host_freq_read_platform_info() : 0;
        return true;
    case MSR_IA32_PERF_STATUS:
        if (env->user_tsc_khz == 0 && x86_host_freq_max_mhz() > 0) {
            *value = x86_host_freq_read_perf_status(cs->cpu_index);
        } else {
            *value = 1000ULL | (((uint64_t)4ULL) << 40);
        }
        return true;
    }
    if (msr >= 0x40000080u && msr <= 0x400000B7u) {
        bql_lock();
        bool ok = x86_hv_synic_msr_read_bql(X86_CPU(cs), msr, value);
        bql_unlock();
        hvdbt_qos_sample_throttled(HV(cs));
        return ok;
    }
    if (hvdbt_mce_bank(env, msr)) {
        *value = env->mce_banks[msr - MSR_MC0_CTL];
        return true;
    }
    return false;
}

static bool hvdbt_write_msr(void *opaque, uint32_t msr, uint64_t value)
{
    CPUState *cs = opaque;
    CPUX86State *env = cpu_env(cs);
    uint64_t *slot = hvdbt_msr_slot(env, msr);
    if (slot) {
        *slot = value;
        return true;
    }
    switch (msr) {
    case MSR_APIC_START ... MSR_APIC_END: {
        bql_lock();
        hvdbt_sync_eoi_to_apic(cs);
        int ret = apic_msr_write(X86_CPU(cs)->apic_state,
                                 msr - MSR_APIC_START, value);
        if (ret >= 0) {
            hvdbt_mirror_apic_to_ctx(cs);
            hvdbt_after_device(cs);
        }
        bql_unlock();
        return ret >= 0;
    }
    case MSR_MCG_CTL:
        if ((env->mcg_cap & MCG_CTL_P) && (!value || value == UINT64_MAX)) {
            env->mcg_ctl = value;
        }
        return true;
    case MSR_IA32_UCODE_REV:
    case 0x1d9: /* IA32_DEBUGCTL, ignored by TCG */
        return true;
    case MSR_IA32_MPERF:
        x86_host_freq_write_mperf(cs->cpu_index, value);
        return true;
    case MSR_IA32_APERF:
        x86_host_freq_write_aperf(cs->cpu_index, value);
        return true;
    }
    if (msr >= 0x40000080u && msr <= 0x400000B7u) {
        bql_lock();
        hvdbt_sync_eoi_to_apic(cs);
        bool ok = x86_hv_synic_msr_write_bql(X86_CPU(cs), msr, value);
        hvdbt_after_device(cs);
        bql_unlock();
        hvdbt_qos_sample_throttled(HV(cs));
        return ok;
    }
    if (hvdbt_mce_bank(env, msr)) {
        uint32_t offset = msr - MSR_MC0_CTL;
        if ((offset & 3) || !value || value == UINT64_MAX) {
            env->mce_banks[offset] = value;
        }
        return true;
    }
    return false;
}

/* Alder Lake-S, family 6 model 0x97 stepping 2: CPUID.1 EAX = 0x00090672. */
#define HVDBT_ALDER_VERSION 0x00090672u

static int hvdbt_qos_policy(void)
{
    static int mode = -1; /* 0=steady(USER_INITIATED, default/off), 1=perf, 2=eco, 3=adaptive */
    if (unlikely(mode < 0)) {
        const char *s = getenv("LC_HVDBT_QOS");
        if (s && strcmp(s, "perf") == 0) {
            mode = 1;
        } else if (s && strcmp(s, "eco") == 0) {
            mode = 2;
        } else if (s && strcmp(s, "adaptive") == 0) {
            mode = 3;
        } else {
            mode = 0;
        }
    }
    return mode;
}

static inline uint64_t hvdbt_monotonic_ns(void)
{
#ifdef __APPLE__
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#else
    int64_t t = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    return t > 0 ? (uint64_t)t : 0ULL;
#endif
}

static inline uint64_t hvdbt_thread_cpu_ns(void)
{
#ifdef __APPLE__
    return clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID);
#else
    return hvdbt_monotonic_ns();
#endif
}

static void hvdbt_qos_update_compute_state(HvCpu *cpu, bool busy, uint64_t wall_now)
{
    int idx = cpu->cs ? cpu->cs->cpu_index : -1;
    if (idx < 0 || idx >= HVDBT_MAX_CPUS) {
        return;
    }
    uint32_t bit = 1u << idx;
    /* Only real compute bursts (>= 2 ms dense CPU or >= 25% 50 ms duty, 1000 ms hold)
     * exit App Nap; idle timer blips leave occluded VMs in App Nap even when thread
     * QoS stays steadily at QOS_CLASS_USER_INITIATED. */
    if (busy) {
        __atomic_store_n(&hv.qos_compute_until_ns[idx],
                         wall_now + 1000000000ULL, __ATOMIC_RELEASE);
        uint32_t old = __atomic_fetch_or(&hv.qos_busy_mask, bit, __ATOMIC_SEQ_CST);
        if (old == 0 || !__atomic_load_n(&hv.qos_compute_active, __ATOMIC_ACQUIRE)) {
            if (__atomic_exchange_n(&hv.qos_compute_active, 1u, __ATOMIC_SEQ_CST) == 0u) {
                qemu_guest_compute_set_active(true);
            }
        }
    } else if (__atomic_load_n(&hv.qos_busy_mask, __ATOMIC_RELAXED) & bit) {
        __atomic_store_n(&hv.qos_compute_until_ns[idx], 0ULL, __ATOMIC_RELEASE);
        __atomic_and_fetch(&hv.qos_busy_mask, ~bit, __ATOMIC_SEQ_CST);
    }
}

static inline void hvdbt_qos_maybe_release_compute(uint64_t wall_now)
{
    if (!__atomic_load_n(&hv.qos_compute_active, __ATOMIC_RELAXED)) {
        return;
    }
    /* Expire any vCPU sitting idle in HC_HLT whose 1000 ms compute hold elapsed. */
    uint32_t mask = __atomic_load_n(&hv.qos_busy_mask, __ATOMIC_ACQUIRE);
    while (mask != 0) {
        int idx = __builtin_ctz(mask);
        mask &= ~(1u << idx);
        if (idx < HVDBT_MAX_CPUS &&
            __atomic_load_n(&hv_cpus[idx].hlt_sleeping, __ATOMIC_ACQUIRE)) {
            uint64_t until = __atomic_load_n(&hv.qos_compute_until_ns[idx], __ATOMIC_ACQUIRE);
            if (until != 0 && wall_now >= until &&
                __atomic_load_n(&hv_cpus[idx].hlt_sleeping, __ATOMIC_SEQ_CST) &&
                wall_now >= __atomic_load_n(&hv.qos_compute_until_ns[idx], __ATOMIC_SEQ_CST)) {
                __atomic_and_fetch(&hv.qos_busy_mask, ~(1u << idx), __ATOMIC_SEQ_CST);
            }
        }
    }
    if (__atomic_load_n(&hv.qos_busy_mask, __ATOMIC_SEQ_CST) == 0 &&
        __atomic_exchange_n(&hv.qos_compute_active, 0u, __ATOMIC_SEQ_CST) == 1u) {
        /* Dekker re-check against concurrent 0 -> non-zero busy transition. */
        if (__atomic_load_n(&hv.qos_busy_mask, __ATOMIC_SEQ_CST) != 0) {
            if (__atomic_exchange_n(&hv.qos_compute_active, 1u, __ATOMIC_SEQ_CST) == 0u) {
                qemu_guest_compute_set_active(true);
            }
        } else {
            qemu_guest_compute_set_active(false);
        }
    }
}

/* QoS tiers (NEVER QOS_CLASS_BACKGROUND to avoid Darwin BG throttling):
 *   tier 1: QOS_CLASS_UTILITY          (0x11, E-core placement for eco / adaptive <=12% duty)
 *   tier 2: QOS_CLASS_DEFAULT          (0x15, adaptive medium load 13%..24% duty)
 *   tier 3: QOS_CLASS_USER_INITIATED   (0x19, steady default or >=0.5 ms / >=25% adaptive burst)
 *   tier 4: QOS_CLASS_USER_INTERACTIVE (0x21, explicit LC_HVDBT_QOS=perf only) */
static void hvdbt_apply_qos_tier(HvCpu *cpu, uint8_t tier)
{
    cpu->qos_tier = tier;
#ifdef __APPLE__
    uint8_t os_tier = tier;
    int policy = hvdbt_qos_policy();
    if (policy == 0) {
        os_tier = 3;
    } else if (policy == 1) {
        os_tier = 4;
    } else if (policy == 2) {
        os_tier = 1;
    }
    if (cpu->qos_os_tier == os_tier) {
        return;
    }
    cpu->qos_os_tier = os_tier;
    qos_class_t cls = QOS_CLASS_UTILITY;
    if (os_tier == 4) {
        cls = QOS_CLASS_USER_INTERACTIVE;
    } else if (os_tier == 3) {
        cls = QOS_CLASS_USER_INITIATED;
    } else if (os_tier == 2) {
        cls = QOS_CLASS_DEFAULT;
    }
    pthread_set_qos_class_self_np(cls, 0);
#else
    (void)cpu;
#endif
}

static void hvdbt_set_qos(CPUState *cs)
{
    HvCpu *cpu = HV(cs);
    int policy = hvdbt_qos_policy();
    uint64_t wall_now = hvdbt_monotonic_ns();
    uint64_t cpu_now = hvdbt_thread_cpu_ns();
    cpu->qos_win_start_ns = wall_now;
    cpu->qos_win_cpu_ns = 0;
    cpu->qos_last_wall_ns = wall_now;
    cpu->qos_last_cpu_ns = cpu_now;
    cpu->qos_burst_cpu_ns = 0;
    cpu->qos_burst_start_ns = wall_now;
    cpu->qos_compute_burst_cpu_ns = 0;
    cpu->qos_compute_burst_start_ns = wall_now;
    cpu->qos_compute_hold_until_ns = 0;
    /* Never pin GuestComputeActive at thread init; compute activity tracks real CPU duty. */
    hvdbt_qos_update_compute_state(cpu, false, wall_now);
    if (policy == 1) {
        cpu->qos_hold_until_ns = 0;
        hvdbt_apply_qos_tier(cpu, 4);
    } else if (policy == 2) {
        cpu->qos_hold_until_ns = 0;
        hvdbt_apply_qos_tier(cpu, 1);
    } else if (policy == 3) {
        /* Opt-in adaptive starts all vCPUs at USER_INITIATED with a 2s hold. */
        cpu->qos_hold_until_ns = wall_now + 2000000000ULL;
        hvdbt_apply_qos_tier(cpu, 3);
    } else {
        cpu->qos_hold_until_ns = 0;
        hvdbt_apply_qos_tier(cpu, 3);
    }
}

/* Measure real thread CPU time (CLOCK_THREAD_CPUTIME_ID) so BQL waits or host preemptions
 * never falsely promote an idle vCPU or exit App Nap. Burst accumulation requires >= 50%
 * CPU density so sparse idle timer ticks cannot accumulate into false promotions. */
static void hvdbt_qos_sample(HvCpu *cpu, bool from_hlt_enter, bool from_hlt_exit)
{
    int policy = hvdbt_qos_policy();
    (void)from_hlt_exit;
    uint64_t wall_now = hvdbt_monotonic_ns();
    uint64_t cpu_now = hvdbt_thread_cpu_ns();
    if (unlikely(cpu->qos_win_start_ns == 0)) {
        cpu->qos_win_start_ns = wall_now;
        cpu->qos_last_wall_ns = wall_now;
        cpu->qos_last_cpu_ns = cpu_now;
        cpu->qos_win_cpu_ns = 0;
        cpu->qos_burst_cpu_ns = 0;
        cpu->qos_burst_start_ns = wall_now;
        cpu->qos_compute_burst_cpu_ns = 0;
        cpu->qos_compute_burst_start_ns = wall_now;
        return;
    }

    uint64_t cpu_dt = cpu_now > cpu->qos_last_cpu_ns ? (cpu_now - cpu->qos_last_cpu_ns) : 0ULL;
    cpu->qos_last_wall_ns = wall_now;
    cpu->qos_last_cpu_ns = cpu_now;
    cpu->qos_win_cpu_ns += cpu_dt;

    /* Compute activity tracking across all modes: assert busy on >= 2 ms dense burst
     * or >= 25% 50 ms duty (1000 ms hold); clear when idle (< 12% duty or HC_HLT past hold). */
    if (cpu->qos_compute_burst_cpu_ns == 0) {
        cpu->qos_compute_burst_start_ns = wall_now > cpu_dt ? (wall_now - cpu_dt) : wall_now;
    }
    cpu->qos_compute_burst_cpu_ns += cpu_dt;
    uint64_t cburst_wall = wall_now > cpu->qos_compute_burst_start_ns
                           ? (wall_now - cpu->qos_compute_burst_start_ns) : 0ULL;
    if (cburst_wall > 4000000ULL && cpu->qos_compute_burst_cpu_ns * 2ULL < cburst_wall) {
        cpu->qos_compute_burst_cpu_ns = cpu_dt;
        cpu->qos_compute_burst_start_ns = wall_now > cpu_dt ? (wall_now - cpu_dt) : wall_now;
        cburst_wall = cpu_dt;
    }
    if (cpu->qos_compute_burst_cpu_ns >= 2000000ULL &&
        (cburst_wall <= 4000000ULL || cpu->qos_compute_burst_cpu_ns * 2ULL >= cburst_wall)) {
        cpu->qos_compute_hold_until_ns = wall_now + 1000000000ULL;
        hvdbt_qos_update_compute_state(cpu, true, wall_now);
    } else if (from_hlt_enter && wall_now >= cpu->qos_compute_hold_until_ns) {
        hvdbt_qos_update_compute_state(cpu, false, wall_now);
    }

    /* Fixed 0.5 ms dense CPU burst promotion in opt-in adaptive mode only. */
    if (policy == 3) {
        if (cpu->qos_burst_cpu_ns == 0) {
            cpu->qos_burst_start_ns = wall_now > cpu_dt ? (wall_now - cpu_dt) : wall_now;
        }
        cpu->qos_burst_cpu_ns += cpu_dt;
        uint64_t burst_wall = wall_now > cpu->qos_burst_start_ns ? (wall_now - cpu->qos_burst_start_ns) : 0ULL;
        if (burst_wall > 2000000ULL && cpu->qos_burst_cpu_ns * 2ULL < burst_wall) {
            cpu->qos_burst_cpu_ns = cpu_dt;
            cpu->qos_burst_start_ns = wall_now > cpu_dt ? (wall_now - cpu_dt) : wall_now;
            burst_wall = cpu_dt;
        }
        if (cpu->qos_burst_cpu_ns >= 500000ULL &&
            (burst_wall <= 1000000ULL || cpu->qos_burst_cpu_ns * 2ULL >= burst_wall)) {
            cpu->qos_hold_until_ns = wall_now + 300000000ULL;
            if (cpu->qos_tier < 3) {
                hvdbt_apply_qos_tier(cpu, 3);
            }
        }
    }

    uint64_t win_ns = wall_now > cpu->qos_win_start_ns ? (wall_now - cpu->qos_win_start_ns) : 0ULL;
    if (win_ns >= 50000000ULL) {
        uint64_t pct = (cpu->qos_win_cpu_ns * 100ULL) / win_ns;
        if (pct > 100ULL) {
            pct = 100ULL;
        }
        cpu->qos_win_start_ns = wall_now;
        cpu->qos_win_cpu_ns = 0;
        if (pct >= 25ULL) {
            cpu->qos_compute_hold_until_ns = wall_now + 1000000000ULL;
            hvdbt_qos_update_compute_state(cpu, true, wall_now);
            if (policy == 3) {
                cpu->qos_hold_until_ns = wall_now + 300000000ULL;
                hvdbt_apply_qos_tier(cpu, 3);
            }
        } else {
            if (pct < 12ULL && wall_now >= cpu->qos_compute_hold_until_ns) {
                cpu->qos_compute_burst_cpu_ns = 0;
                cpu->qos_compute_burst_start_ns = wall_now;
                hvdbt_qos_update_compute_state(cpu, false, wall_now);
            }
            if (policy == 3) {
                cpu->qos_burst_cpu_ns = 0;
                cpu->qos_burst_start_ns = wall_now;
                if (pct > 12ULL) {
                    if (cpu->qos_tier < 2 || wall_now >= cpu->qos_hold_until_ns) {
                        hvdbt_apply_qos_tier(cpu, 2);
                    }
                } else if (wall_now >= cpu->qos_hold_until_ns) {
                    hvdbt_apply_qos_tier(cpu, 1);
                }
            }
        }
    }
    hvdbt_qos_maybe_release_compute(wall_now);
}

static inline void hvdbt_qos_sample_throttled(HvCpu *cpu)
{
    uint64_t wall_now = hvdbt_monotonic_ns();
    if (wall_now > cpu->qos_last_wall_ns && (wall_now - cpu->qos_last_wall_ns) >= 500000ULL) {
        hvdbt_qos_sample(cpu, false, false);
    }
}

static void hvdbt_fill_cpuid16(uint32_t out[4])
{
    uint32_t base_mhz = 0;
    uint32_t max_mhz = 0;
    x86_host_freq_get_cpuid16(&base_mhz, &max_mhz);
    out[0] = base_mhz & 0xffffu;
    out[1] = max_mhz & 0xffffu;
    out[2] = max_mhz > 0 ? 100u : 0u;
    out[3] = 0;
}

static void hvdbt_cpuid(void *opaque, uint32_t leaf, uint32_t subleaf, uint32_t out[4])
{
    CPUState *cs = opaque;
    CPUX86State *env = cpu_env(cs);
    bool custom_tsc = env->user_tsc_khz > 0;
    bool lma = !!(env->hflags & HF_LMA_MASK);
    bool pg32 = env->cr[0] & CR0_PG_MASK;
    uint32_t min_level = custom_tsc ? 0x15u : 0x16u;
    bool raised_basic = (lma || pg32) && env->cpuid_level < min_level;
    bool clamped_basic = raised_basic &&
                         ((leaf > min_level && leaf < 0x40000000u) ||
                          (leaf >= 0x80000000u && leaf < 0xC0000000u &&
                           leaf > env->cpuid_xlevel) ||
                          (leaf >= 0xC0000000u && leaf > env->cpuid_xlevel2));

    /* Intel SDM Vol. 2A: out-of-range basic/extended leaves clamp to the
     * highest advertised basic leaf (min_level when HVDBT raises CPUID(0).EAX),
     * while unimplemented leaves within the advertised range read as zero. */
    if (clamped_basic) {
        memset(out, 0, 4 * sizeof(*out));
        if (min_level == 0x16u) {
            hvdbt_fill_cpuid16(out);
        } else {
            x86_host_freq_get_cpuid15(env->user_tsc_khz,
                                      &out[0], &out[1], &out[2], &out[3]);
        }
        return;
    }

    if (raised_basic && leaf > env->cpuid_level && leaf <= min_level) {
        memset(out, 0, 4 * sizeof(*out));
    } else {
        cpu_x86_cpuid(env, leaf, subleaf, &out[0], &out[1], &out[2], &out[3]);
    }
    if (lma || pg32) {
        if (leaf == 0) {
            if (out[0] < min_level) {
                out[0] = min_level;
            }
        } else if (lma && leaf == 1) {
            out[0] = HVDBT_ALDER_VERSION;
        } else if (leaf == 6 && !custom_tsc && x86_host_freq_max_mhz() > 0) {
            out[2] |= CPUID_6_ECX_APERF_MPERF;
        } else if (lma && leaf == 7 && subleaf == 0) {
            out[3] &= ~(1u << 15); /* Symmetric multi-core: never advertise Hybrid */
        } else if (leaf == 0x15 &&
                   (env->cpuid_level < 0x15 || out[0] == 0 || out[1] == 0)) {
            x86_host_freq_get_cpuid15(env->user_tsc_khz,
                                      &out[0], &out[1], &out[2], &out[3]);
        } else if (leaf == 0x16 && !custom_tsc) {
            hvdbt_fill_cpuid16(out);
        } else if (lma && leaf >= 0x80000002 && leaf <= 0x80000004) {
            static const char brand[48] = "12th Gen Intel(R) Core(TM) i9-12900K";
            memcpy(out, brand + (leaf - 0x80000002) * 16, 16);
        }
    }
    if (leaf == 0x80000007) {
        out[3] |= (1u << 8); /* Invariant TSC: Apple Silicon cntvct_el0 is constant-rate */
    }
}

/* A stop or an exclusive section may be waiting for cpu_exec_end while
 * holding the BQL. Leave the interrupt latched in QEMU until re-entry. */
static bool hvdbt_bql_waits(CPUState *cs)
{
    return qatomic_read(&cs->stop) || cpu_exclusive_pending();
}

static void hvdbt_poll_apic(CPUState *cs)
{
    if (cpu_test_interrupt(cs, CPU_INTERRUPT_POLL)) {
        APICCommonState *apic = X86_CPU(cs)->apic_state;
        cpu_reset_interrupt(cs, CPU_INTERRUPT_POLL);
        if (apic) {
            apic_poll_irq(apic);
        }
    }
}

static bool hvdbt_has_interrupt(void *opaque)
{
    CPUState *cs = opaque;
    bool hard;

    if (hvdbt_bql_waits(cs)) {
        return false;
    }
    if (!cpu_test_interrupt(cs, CPU_INTERRUPT_POLL | OTHER_INTERRUPTS)) {
        /* Most interrupts are already latched in CPU_INTERRUPT_HARD; avoid taking BQL just to read it. */
        hvdbt_qos_sample_throttled(HV(cs));
        return cpu_test_interrupt(cs, CPU_INTERRUPT_HARD);
    }
    bql_lock();
    hvdbt_sync_eoi_to_apic(cs);
    if (cpu_test_interrupt(cs, OTHER_INTERRUPTS)) {
        /* TCG delivers these. Don't acknowledge a lower-priority IRQ first. */
        engine_request_boundary_local(HV(cs)->engine);
        bql_unlock();
        return false;
    }
    hvdbt_poll_apic(cs);
    hard = cpu_test_interrupt(cs, CPU_INTERRUPT_HARD);
    bql_unlock();
    hvdbt_qos_sample_throttled(HV(cs));
    return hard;
}

static int hvdbt_acknowledge_interrupt(void *opaque)
{
    CPUState *cs = opaque;
    int vector;

    if (hvdbt_bql_waits(cs)) {
        return -1;
    }
    bql_lock();
    hvdbt_sync_eoi_to_apic(cs);
    /* Poll and recheck under the BQL. The line may have changed since the
     * earlier unlocked has_interrupt_waiting() decision. */
    hvdbt_poll_apic(cs);
    if (cpu_test_interrupt(cs, OTHER_INTERRUPTS)) {
        engine_request_boundary_local(HV(cs)->engine);
        bql_unlock();
        return -1;
    }
    if (!cpu_test_interrupt(cs, CPU_INTERRUPT_HARD)) {
        bql_unlock();
        return -1;
    }
    cpu_reset_interrupt(cs, CPU_INTERRUPT_HARD);
    vector = cpu_get_pic_interrupt(cpu_env(cs));
    if (vector >= 0) {
        hvdbt_mirror_apic_to_ctx(cs);
    }
    bql_unlock();
    hvdbt_qos_sample_throttled(HV(cs));
    return vector;
}

static bool hvdbt_hc_hlt_enabled(void)
{
    static int enabled = -1;
    if (unlikely(enabled < 0)) {
        const char *s = getenv("LC_HVDBT_HC_HLT");
        enabled = (!s || strcmp(s, "0") != 0) ? 1 : 0;
    }
    return enabled != 0;
}

static bool hvdbt_legacy32_enabled(void)
{
    static int enabled = -1;
    if (unlikely(enabled < 0)) {
        const char *s = getenv("LC_HVDBT_32BIT");
        enabled = (!s || strcmp(s, "0") != 0) ? 1 : 0;
    }
    return enabled != 0;
}

static void hvdbt_hlt_init_cpu(HvCpu *cpu)
{
    if (!qatomic_load_acquire(&cpu->hlt_init)) {
        qemu_mutex_init(&cpu->hlt_lock);
        qemu_cond_init(&cpu->hlt_cond);
        cpu->hlt_sleeping = false;
        cpu->hlt_woken = false;
        qatomic_store_release(&cpu->hlt_init, true);
    }
}

static inline bool hvdbt_has_fast_host_irr(HvCpu *cpu)
{
    if (!cpu->fast_host_irr) {
        return false;
    }
    for (int i = 0; i < 8; i++) {
        if (hvdbt_host_irr_word(cpu, i)) {
            return true;
        }
    }
    return false;
}

static inline bool hvdbt_need_boundary_exit(CPUState *cs)
{
    return hvdbt_bql_waits(cs) ||
           qatomic_read(&cs->unplug) ||
           !cpu_can_run(cs) ||
           !cpu_work_list_empty(cs) ||
           cpu_test_interrupt(cs, OTHER_INTERRUPTS | CPU_INTERRUPT_HALT | CPU_INTERRUPT_DEBUG);
}

/* Dekker-safe lockless-fast-path wake of a vCPU sleeping in hvdbt_wait() (ZERO BQL; strict leaf lock).
 * Returns true iff the target was still sleeping under hlt_lock when signaled (so HVF kick can be skipped). */
static bool hvdbt_try_wake_hlt(HvCpu *cpu)
{
    smp_mb();
    if (!qatomic_load_acquire(&cpu->hlt_init) ||
        !__atomic_load_n(&cpu->hlt_sleeping, __ATOMIC_SEQ_CST)) {
        return false;
    }
    bool was_sleeping = false;
    qemu_mutex_lock(&cpu->hlt_lock);
    cpu->hlt_woken = true;
    if (cpu->hlt_sleeping) {
        qemu_cond_signal(&cpu->hlt_cond);
        was_sleeping = true;
    }
    qemu_mutex_unlock(&cpu->hlt_lock);
    return was_sleeping;
}

/* Lockless per-vCPU HC_HLT sleep (ZERO BQL, ZERO TLB flush, ZERO SIMD save/restore).
 * Bracketed by cpu_exec_end/cpu_exec_start so QEMU exclusive sections proceed without
 * waking sleeping vCPUs, and never holds hlt_lock across cpu_exec_{end,start}. */
static bool hvdbt_wait(void *opaque, uint64_t deadline_ns)
{
    CPUState *cs = opaque;
    HvCpu *cpu = HV(cs);

    if (!hvdbt_hc_hlt_enabled()) {
        return false;
    }

    if (hvdbt_need_boundary_exit(cs)) {
        engine_request_boundary_local(cpu->engine);
        return true;
    }
    if (cpu_test_interrupt(cs, CPU_INTERRUPT_HARD | CPU_INTERRUPT_POLL) ||
        hvdbt_has_fast_host_irr(cpu)) {
        if (cpu_test_interrupt(cs, CPU_INTERRUPT_HARD | CPU_INTERRUPT_POLL)) {
            engine_set_irq_line(cpu->engine, true);
        }
        return true;
    }

    cpu_exec_end(cs);

    qemu_mutex_lock(&cpu->hlt_lock);
    if (cpu->fast_in_engine) {
        __atomic_store_n(cpu->fast_in_engine, 2u, __ATOMIC_SEQ_CST);
    }
    __atomic_store_n(&cpu->hlt_sleeping, true, __ATOMIC_SEQ_CST);

    bool need_boundary = hvdbt_need_boundary_exit(cs);
    bool should_wake = need_boundary ||
                       cpu->hlt_woken ||
                       cpu_test_interrupt(cs, CPU_INTERRUPT_HARD | CPU_INTERRUPT_POLL) ||
                       hvdbt_has_fast_host_irr(cpu);

    if (!should_wake) {
        if (deadline_ns != 0) {
            if (deadline_ns > 1000ULL) {
#ifdef __APPLE__
                uint64_t clamped_ns = MIN(deadline_ns, 3600ULL * 1000000000ULL);
                struct timespec rel_ts = {
                    .tv_sec = (time_t)(clamped_ns / 1000000000ULL),
                    .tv_nsec = (long)(clamped_ns % 1000000000ULL),
                };
                pthread_cond_timedwait_relative_np(&cpu->hlt_cond.cond,
                                                   &cpu->hlt_lock.lock, &rel_ts);
#else
                int ms = (int)MIN(MAX((deadline_ns + 999999ULL) / 1000000ULL, 1ULL),
                                  (uint64_t)INT_MAX);
                qemu_cond_timedwait(&cpu->hlt_cond, &cpu->hlt_lock, ms);
#endif
            }
        } else {
            qemu_cond_wait(&cpu->hlt_cond, &cpu->hlt_lock);
        }
    }

    __atomic_store_n(&cpu->hlt_sleeping, false, __ATOMIC_SEQ_CST);
    if (cpu->fast_in_engine) {
        __atomic_store_n(cpu->fast_in_engine, 1u, __ATOMIC_SEQ_CST);
    }
    cpu->hlt_woken = false;
    qemu_mutex_unlock(&cpu->hlt_lock);

    cpu_exec_start(cs);

    if (need_boundary || hvdbt_need_boundary_exit(cs)) {
        engine_request_boundary_local(cpu->engine);
    }
    if (cpu_test_interrupt(cs, CPU_INTERRUPT_HARD | CPU_INTERRUPT_POLL)) {
        engine_set_irq_line(cpu->engine, true);
    }
    return true;
}

static void hvdbt_apic_eoi(void *opaque, uint8_t vector)
{
    CPUState *cs = opaque;
    APICCommonState *apic = X86_CPU(cs)->apic_state;
    (void)vector;
    if (!apic) {
        return;
    }
    bql_lock();
    hvdbt_sync_eoi_to_apic(cs);
    if (is_x2apic_mode(apic)) {
        apic_msr_write(apic, 0x0b, 0);
    } else {
        uint32_t zero = 0;
        address_space_write(&address_space_memory,
                            (apic->apicbase & MSR_IA32_APICBASE_BASE) + 0xb0,
                            MEMTXATTRS_UNSPECIFIED, &zero, 4);
    }
    hvdbt_mirror_apic_to_ctx(cs);
    hvdbt_after_device(cs);
    bql_unlock();
    hvdbt_qos_sample_throttled(HV(cs));
}

/* The write to the low word, with the high word from the monitor's copy: see hybrid_icr_hi. */
static void hvdbt_apic_icr(void *opaque, uint64_t icr)
{
    CPUState *cs = opaque;
    APICCommonState *apic = X86_CPU(cs)->apic_state;

    if (!apic) {
        return;
    }
    bql_lock();
    hvdbt_sync_eoi_to_apic(cs);
    if (is_x2apic_mode(apic)) {
        apic_msr_write(apic, 0x30, icr);
    } else {
        uint32_t low = icr;
        apic->icr[1] = icr >> 32;
        hvdbt_name_device(apic->apicbase & MSR_IA32_APICBASE_BASE);
        address_space_write(&address_space_memory,
                            (apic->apicbase & MSR_IA32_APICBASE_BASE) + 0x300,
                            MEMTXATTRS_UNSPECIFIED, &low, 4);
    }
    hvdbt_after_device(opaque);
    bql_unlock();
    hvdbt_qos_sample_throttled(HV(cs));
}

static void hvdbt_apic_tpr(void *opaque, uint8_t tpr)
{
    CPUState *cs = opaque;
    APICCommonState *apic = X86_CPU(cs)->apic_state;

    if (!apic) {
        return;
    }
    /* Only called by monitor.c when lowering TPR unmasks a pending IRR. */
    bql_lock();
    hvdbt_sync_eoi_to_apic(cs);
    if (is_x2apic_mode(apic)) {
        apic_msr_write(apic, 0x08, tpr);
    } else if (apic->apicbase & MSR_IA32_APICBASE_ENABLE) {
        /* Preserve full 8-bit LAPIC TPR (bits 3:0 sub-class used by 32-bit XP halmacpi). */
        uint32_t val = tpr;
        address_space_write(&address_space_memory,
                            (apic->apicbase & MSR_IA32_APICBASE_BASE) + 0x80,
                            MEMTXATTRS_UNSPECIFIED, &val, 4);
    } else {
        cpu_set_apic_tpr(apic, (tpr & 0xf0) >> 4);
    }
    if (!cpu_test_interrupt(cs, CPU_INTERRUPT_HARD | CPU_INTERRUPT_POLL)) {
        engine_set_irq_line(HV(cs)->engine, false);
    }
    hvdbt_after_device(opaque);
    bql_unlock();
    hvdbt_qos_sample_throttled(HV(cs));
}

static void hvdbt_apic_fast_ipi_wake(void *opaque, uint32_t tcg_wake_mask)
{
    if (opaque) {
        hvdbt_qos_sample_throttled(HV((CPUState *)opaque));
    }
    if (!tcg_wake_mask) {
        return;
    }
    /* First pass (ZERO BQL!): wake any target sleeping in HC_HLT (or back running in engine).
     * Only acquire global BQL for targets genuinely off-engine in TCG (in_engine == false). */
    uint32_t bql_mask = 0;
    uint32_t m = tcg_wake_mask;
    while (m) {
        int idx = ctz32(m);
        m &= m - 1u;
        if (idx >= HVDBT_MAX_CPUS) {
            break;
        }
        HvCpu *t = &hv_cpus[idx];
        if (!t->cs || !t->engine) {
            continue;
        }
        if (qatomic_load_acquire(&t->in_engine)) {
            if (!hvdbt_try_wake_hlt(t)) {
                /* Target exited HC_HLT back to running; kick HVF to merge apic_host_irr. */
                engine_kick(t->engine);
            }
        } else {
            bql_mask |= 1u << idx;
        }
    }
    if (!bql_mask) {
        return;
    }
    bool had_bql = bql_locked();
    if (!had_bql) {
        bql_lock();
    }
    m = bql_mask;
    while (m) {
        int idx = ctz32(m);
        m &= m - 1u;
        HvCpu *t = &hv_cpus[idx];
        if (!t->cs || !t->engine) {
            continue;
        }
        if (!qatomic_read(&t->in_engine)) {
            hvdbt_drain_fast_ipi_to_apic(t->cs, false);
        } else if (!hvdbt_try_wake_hlt(t)) {
            /* Target re-entered HVDBT before we took BQL; wake it in EL1 to merge apic_host_irr. */
            engine_kick(t->engine);
        }
    }
    if (!had_bql) {
        bql_unlock();
    }
}

/* VMware backdoor (0x5658) fast path: syncs [RAX, RCX, RDX, RBX, RBP, RSI, RDI] directly with QEMU vmport
 * without leaving HVDBT for a TCG fallback or TLB flush. Permits Ring-3 calls (vm3dum64.dll / guest agents)
 * whenever the QEMU vmport device is realized, matching aero-on-apple-silicon's helper_check_io() semantics. */
static bool hvdbt_vmport(void *opaque, uint64_t regs[7], uint16_t port, unsigned size, bool is_write)
{
    CPUState *cs = opaque;
    if (!hv.vmport_present || port != 0x5658) {
        return false;
    }
    CPUX86State *env = cpu_env(cs);
    bql_lock();
    hvdbt_sync_eoi_to_apic(cs);
    env->regs[R_EAX] = regs[0];
    env->regs[R_ECX] = regs[1];
    env->regs[R_EDX] = regs[2];
    env->regs[R_EBX] = regs[3];
    env->regs[R_EBP] = regs[4];
    env->regs[R_ESI] = regs[5];
    env->regs[R_EDI] = regs[6];
    if (is_write) {
        uint32_t val = (uint32_t)regs[0];
        address_space_write(&address_space_io, port, MEMTXATTRS_UNSPECIFIED, &val, size);
    } else {
        uint32_t val = 0;
        address_space_read(&address_space_io, port, MEMTXATTRS_UNSPECIFIED, &val, size);
        if (size == 4) {
            env->regs[R_EAX] = val;
        } else if (size == 2) {
            env->regs[R_EAX] = (env->regs[R_EAX] & ~0xffffULL) | (val & 0xffffu);
        } else {
            env->regs[R_EAX] = (env->regs[R_EAX] & ~0xffULL) | (val & 0xffu);
        }
    }
    regs[0] = env->regs[R_EAX];
    regs[1] = env->regs[R_ECX];
    regs[2] = env->regs[R_EDX];
    regs[3] = env->regs[R_EBX];
    regs[4] = env->regs[R_EBP];
    regs[5] = env->regs[R_ESI];
    regs[6] = env->regs[R_EDI];
    hvdbt_after_device(cs);
    bql_unlock();
    return true;
}

/* ---- State ---- */

static bool hvdbt_read_descriptor(CPUState *cs, uint16_t sel, uint32_t *e, unsigned words)
{
    CPUX86State *env = cpu_env(cs);
    uint64_t table = sel & 4 ? env->ldt.base : env->gdt.base;
    uint64_t addr = table + (sel & ~7);
    uint8_t bytes[16];

    if (!(env->hflags & HF_LMA_MASK)) {
        addr = (uint32_t)addr;
    }
    if (cpu_memory_rw_debug(cs, addr, bytes, words * 4, false)) {
        return false;
    }
    for (unsigned i = 0; i < words; i++) {
        e[i] = ldl_le_p(bytes + i * 4);
    }
    return true;
}

static uint64_t hvdbt_desc_base(const uint32_t *e)
{
    return (e[0] >> 16) | ((e[1] & 0xff) << 16) | (e[1] & 0xff000000);
}

static uint32_t hvdbt_desc_limit(const uint32_t *e)
{
    uint32_t limit = (e[0] & 0xffff) | (e[1] & 0x000f0000);
    return e[1] & DESC_G_MASK ? (limit << 12) | 0xfff : limit;
}

/* Only descriptors for a changed selector are read. A change of GDT contents under the same selector is not noticed. */
static void hvdbt_load_segment(CPUState *cs, X86Seg seg, uint16_t sel, uint32_t cpl)
{
    CPUX86State *env = cpu_env(cs);
    uint32_t e[2] = { 0, 0 };

    if (env->segs[seg].selector == sel && (seg != R_SS || ((env->segs[R_SS].flags >> DESC_DPL_SHIFT) & 3) == cpl)) {
        return;
    }
    if (sel & ~3) {
        hvdbt_read_descriptor(cs, sel, e, 2);
    }
    if (seg == R_SS) { /* CPL is what TCG reads from here, and the engine keeps SS null in ring 0 */
        e[1] = (e[1] & ~DESC_DPL_MASK) | (cpl << DESC_DPL_SHIFT);
    }
    cpu_x86_load_seg_cache(env, seg, sel, hvdbt_desc_base(e), hvdbt_desc_limit(e), e[1]);
}

/* Both target-CPL policies must match seg_note in the monitor, including
 * when a 64-bit XNU trampoline preloads the next mode's selectors. */
static uint32_t hvdbt_seg_bad(CPUX86State *env)
{
    static const int regs[] = { R_ES, R_DS, R_FS, R_GS };
    uint32_t bad = 0;

    for (int i = 0; i < ARRAY_SIZE(regs); i++) {
        const SegmentCache *s = &env->segs[regs[i]];
        bad |= engine_compat_segment_bad(regs[i],s->selector,s->flags,s->base,s->limit);
    }
    return bad;
}

static void hvdbt_put_state(CPUState *cs)
{
    CPUX86State *env = cpu_env(cs);
    bool lma = !!(env->hflags & HF_LMA_MASK);
    /* TCG owns the architectural state here. Every input to engine_set_state
     * is populated below; the engine's internal APIC state stays in place.
     * Don't read the old FPSR and 16 SIMD registers just to overwrite them. */
    EngineX86State s = { 0 };

    if (lma) {
        memcpy(s.gpr, env->regs, sizeof s.gpr);
    } else {
        for (int i = 0; i < 8; i++) {
            s.gpr[i] = (uint32_t)env->regs[i];
        }
    }
    {
        APICCommonState *apic = X86_CPU(cs)->apic_state;
        bool mapped = apic && (apic->apicbase & MSR_IA32_APICBASE_ENABLE) && !(apic->apicbase & MSR_IA32_APICBASE_EXTD);
        s.hybrid_apic_page = mapped ? apic->apicbase & MSR_IA32_APICBASE_BASE : 0;
        s.hybrid_icr_lo = apic ? apic->icr[0] : 0;
        s.hybrid_icr_hi = apic ? apic->icr[1] : 0;
        s.hybrid_tpr = apic ? apic->tpr : 0;
    }
    s.rip = lma ? env->eip : (uint32_t)env->eip;
    s.rflags = lma ? env->eflags : (uint32_t)env->eflags; /* cpu_exec_exit made it whole */
    s.cr0 = lma ? env->cr[0] : (uint32_t)env->cr[0];
    s.cr2 = lma ? env->cr[2] : (uint32_t)env->cr[2];
    s.cr3 = lma ? env->cr[3] : (uint32_t)env->cr[3];
    s.cr4 = lma ? env->cr[4] : (uint32_t)env->cr[4];
    s.efer = env->efer;
    s.star = env->star;
    s.lstar = env->lstar;
    s.cstar = env->cstar;
    s.sfmask = env->fmask;
    s.fs_base = lma ? env->segs[R_FS].base : (uint32_t)env->segs[R_FS].base;
    s.gs_base = lma ? env->segs[R_GS].base : (uint32_t)env->segs[R_GS].base;
    s.kernel_gs_base = env->kernelgsbase;
    s.tsc_aux = env->tsc_aux;
    s.gdt_base = lma ? env->gdt.base : (uint32_t)env->gdt.base;
    s.gdt_limit = env->gdt.limit;
    s.idt_base = lma ? env->idt.base : (uint32_t)env->idt.base;
    s.idt_limit = env->idt.limit;
    s.tss_base = lma ? env->tr.base : (uint32_t)env->tr.base;
    s.tss_limit = env->tr.limit;
    for (int i = 0; i < 6; i++) {
        s.sel[i] = env->segs[i].selector; /* the same order: es cs ss ds fs gs */
    }
    s.tr = env->tr.selector;
    s.ldtr = env->ldt.selector;
    s.ldt_base = lma ? env->ldt.base : (uint32_t)env->ldt.base;
    s.ldt_limit = env->ldt.limit;
    s.compat = !(env->hflags & HF_CS64_MASK);
    s.seg_bad = hvdbt_seg_bad(env);
    s.sysenter_cs = env->sysenter_cs;
    s.sysenter_esp = lma ? env->sysenter_esp : (uint32_t)env->sysenter_esp;
    s.sysenter_eip = lma ? env->sysenter_eip : (uint32_t)env->sysenter_eip;
    s.cpl = env->hflags & HF_CPL_MASK;
    s.irq_shadow = !!(env->hflags & HF_INHIBIT_IRQ_MASK);
    update_mxcsr_from_sse_status(env);
    s.mxcsr = env->mxcsr;
    s.xcr0 = env->xcr0;
    for (int i = 0; i < 16; i++) {
        s.xmm[i][0] = env->xmm_regs[i].ZMM_Q(0);
        s.xmm[i][1] = env->xmm_regs[i].ZMM_Q(1);
        s.ymm_hi[i][0] = env->xmm_regs[i].ZMM_Q(2);
        s.ymm_hi[i][1] = env->xmm_regs[i].ZMM_Q(3);
    }
    s.fp_tags = 0;
    for (int i = 0; i < 8; i++) {
        s.mm[i] = env->fpregs[i].mmx.MMX_Q(0);
        s.fp_exp[i] = env->fpregs[i].d.high;
        s.fp_tags |= !env->fptags[i] << i;
    }
    s.fp_top = env->fpstt;
    s.fcw = env->fpuc;
    s.fsw = env->fpus & ~0x3800;
    s.fop = env->fpop;
    s.fcs = env->fpcs;
    s.fds = env->fpds;
    s.fip = env->fpip;
    s.fdp = env->fpdp;
    for (int i = 0; i < 8; i++) {
        s.dr[i] = lma ? env->dr[i] : (uint32_t)env->dr[i];
    }
    engine_set_state(HV(cs)->engine, &s);
    X86_CPU(cs)->hv_hlt_rip = 0;
    X86_CPU(cs)->hv_hlt_next_rip = 0;
    hvdbt_mirror_apic_to_ctx(cs);
    {
        APICCommonState *apic = X86_CPU(cs)->apic_state;
        engine_set_platform_msrs(HV(cs)->engine,
                                 apic ? cpu_get_apic_base(apic) : 0,
                                 cpu_x86_get_msr_core_thread_count(X86_CPU(cs)));
        uint64_t arch_cap = (env->features[FEAT_7_0_EDX] & CPUID_7_0_EDX_ARCH_CAPABILITIES)
                            ? env->features[FEAT_ARCH_CAPABILITIES] : 0;
        engine_set_spec_msrs(HV(cs)->engine, arch_cap, env->spec_ctrl);
    }

    /* Push only Hyper-V MSRs modified in QEMU TCG since the last handoff so an
     * AP joining with zeroed TCG MSRs never clobbers live partition-wide state. */
    {
        HvCpu *cpu = HV(cs);
        EngineHyperVState cur = {
            .guest_os_id = env->msr_hv_guest_os_id,
            .hypercall_msr = env->msr_hv_hypercall,
            .ref_tsc_msr = env->msr_hv_tsc,
            .apic_assist_msr = env->msr_hv_vapic,
        };
        EngineHyperVState live;
        engine_get_hv_state(cpu->engine, &live);
        uint32_t mask = 0;
        if (cur.guest_os_id != cpu->last_hv.guest_os_id &&
            cur.guest_os_id != live.guest_os_id) {
            mask |= ENGINE_HV_SYNC_GUEST_OS_ID;
        }
        if (cur.hypercall_msr != cpu->last_hv.hypercall_msr &&
            cur.hypercall_msr != live.hypercall_msr) {
            mask |= ENGINE_HV_SYNC_HYPERCALL;
        }
        if (cur.ref_tsc_msr != cpu->last_hv.ref_tsc_msr &&
            cur.ref_tsc_msr != live.ref_tsc_msr) {
            mask |= ENGINE_HV_SYNC_REF_TSC;
        }
        if (cur.apic_assist_msr != cpu->last_hv.apic_assist_msr &&
            cur.apic_assist_msr != live.apic_assist_msr) {
            mask |= ENGINE_HV_SYNC_APIC_ASSIST;
        }
        if (mask != 0) {
            engine_sync_hv_from_host(cpu->engine, &cur, mask);
            engine_get_hv_state(cpu->engine, &live);
        }
        cpu->last_hv = live;
        env->msr_hv_guest_os_id = live.guest_os_id;
        env->msr_hv_hypercall = live.hypercall_msr;
        env->msr_hv_tsc = live.ref_tsc_msr;
        env->msr_hv_vapic = live.apic_assist_msr;
    }

    /* Sync SynIC SIMP/SINT snapshots and adopt eligible direct-mode and classic
     * SynIC message-mode Hyper-V synthetic timers into EL1. */
    {
        X86CPU *x86_cpu = X86_CPU(cs);
        APICCommonState *apic = x86_cpu->apic_state;
        bool apic_ready = apic && (apic->apicbase & MSR_IA32_APICBASE_ENABLE) &&
                          !(apic->apicbase & MSR_IA32_APICBASE_EXTD) &&
                          (apic->spurious_vec & APIC_SV_ENABLE) &&
                          !apic->vapic_paddr;
        bool has_synic = hyperv_feat_enabled(x86_cpu, HYPERV_FEAT_SYNIC);
        bool has_stimer = hyperv_feat_enabled(x86_cpu, HYPERV_FEAT_STIMER);
        if (has_synic || has_stimer) {
            EngineHvStimerState st = { 0 };
            QEMU_BUILD_BUG_ON(sizeof(st.synic_sint) !=
                              sizeof(env->msr_hv_synic_sint));
            st.synic_valid = 1;
            st.synic_simp = env->msr_hv_synic_msg_page;
            memcpy(st.synic_sint, env->msr_hv_synic_sint,
                   sizeof(st.synic_sint));
            if (has_stimer && apic_ready &&
                engine_hv_fast_stimer_enabled(HV(cs)->engine) &&
                !x86_cpu->hv_stimer_due_mask &&
                !x86_cpu->hv_stimer_work_queued) {
                const uint64_t direct_mode = 1ULL << 12; /* HV_STIMER_CFG_DIRECT_MODE */
                bool can_direct = hyperv_feat_enabled(x86_cpu, HYPERV_FEAT_STIMER_DIRECT);
                bool can_msg = has_synic;
                for (int i = 0; i < HV_STIMER_COUNT; i++) {
                    uint64_t scfg = env->msr_hv_stimer_config[i];
                    bool pending = x86_cpu->hv_stimers[i].msg_pending;
                    if (!(scfg || pending)) {
                        continue;
                    }
                    if (!((scfg & direct_mode) ? can_direct : can_msg)) {
                        continue;
                    }
                    st.cfg[i] = scfg;
                    st.cnt[i] = env->msr_hv_stimer_count[i];
                    st.mask |= (1u << i);
                    if ((scfg & (1ULL << 1)) && x86_cpu->hv_stimers[i].next_exp_ns != 0) {
                        /* Convert QEMU_CLOCK_VIRTUAL deadline to EL1 ref-clock (cpu_get_ticks) ns. */
                        int64_t vclk_now = MAX(0LL, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
                        int64_t ref_now = MAX(0LL, cpu_get_ticks());
                        int64_t rem = (int64_t)x86_cpu->hv_stimers[i].next_exp_ns - vclk_now;
                        st.next_exp_ns[i] = (uint64_t)MAX(1LL, ref_now + MAX(0LL, rem));
                        st.next_exp_mask |= (1u << i);
                    }
                    if (pending) {
                        st.pending_mask |= (1u << i);
                        st.pending_exp[i] =
                            x86_cpu->hv_stimers[i].pending_exp_time;
                        x86_cpu->hv_stimers[i].msg_pending = false;
                        x86_cpu->hv_stimers[i].pending_exp_time = 0;
                    }
                    x86_hv_synic_msr_write_bql(
                        x86_cpu,
                        HV_X64_MSR_STIMER0_CONFIG + (uint32_t)i * 2u,
                        0);
                }
            }
            engine_set_hv_stimer_adopt(HV(cs)->engine, &st);
        }
    }

    /* The TSC is the same clock on both sides, cpu_get_tsc's steps with cpu_get_tsc's offsets. */
    uint32_t khz = x86_host_freq_tsc_khz(env->user_tsc_khz);
    uint64_t num = khz > 1000000 ? khz - 1000000 : 0, den = 1000000, g = den;
    for (uint64_t r = num; r; ) { /* gcd: keeps ns * num in range, and 1.2 GHz is exactly floor(ns / 5), as cpu_get_tsc has it */
        uint64_t next = g % r;
        g = r;
        r = next;
    }
    /* Do not estimate this offset by subtracting separate clock reads.
     * Preemption/lock contention between those reads creates a different
     * negative bias on every CPU and hand-off, allowing time to run backwards
     * in XNU's scheduler. Use the VM clock's actual shared offset. */
    engine_set_tsc(HV(cs)->engine, cpu_get_ticks_offset(), env->tsc_offset, num / g, den / g);
}

static void hvdbt_get_state(CPUState *cs)
{
    CPUX86State *env = cpu_env(cs);
    EngineX86State s;

    hvdbt_sync_eoi_to_apic(cs);
    hvdbt_drain_fast_ipi_to_apic(cs, true);
    engine_get_state(HV(cs)->engine, &s);
    HV(cs)->pending_irq = s.pending_irq;
    bool lma = !!(s.efer & MSR_EFER_LMA);
    if (lma) {
        memcpy(env->regs, s.gpr, sizeof s.gpr);
    } else {
        for (int i = 0; i < 8; i++) {
            env->regs[i] = (uint32_t)s.gpr[i];
        }
    }
    if (X86_CPU(cs)->apic_state) { /* TCG may be the one to read them next, or to finish an IPI begun here */
        X86_CPU(cs)->apic_state->icr[0] = s.hybrid_icr_lo;
        X86_CPU(cs)->apic_state->icr[1] = s.hybrid_icr_hi;
        X86_CPU(cs)->apic_state->tpr = s.hybrid_tpr;
    }
    env->eip = lma ? s.rip : (uint32_t)s.rip;
    env->eflags = lma ? s.rflags : (uint32_t)s.rflags; /* cpu_exec_enter splits it again */
    env->cr[0] = lma ? s.cr0 : (uint32_t)s.cr0;
    env->cr[2] = lma ? s.cr2 : (uint32_t)s.cr2;
    env->cr[3] = lma ? s.cr3 : (uint32_t)s.cr3;
    /* cpu_x86_update_cr4 derives AVX eligibility from the new XCR0. */
    env->xcr0 = s.xcr0;
    cpu_x86_update_cr4(env, s.cr4);
    env->efer = s.efer;
    env->star = s.star;
    env->lstar = s.lstar;
    env->cstar = s.cstar;
    env->fmask = s.sfmask;
    env->sysenter_cs = s.sysenter_cs;
    env->sysenter_esp = lma ? s.sysenter_esp : (uint32_t)s.sysenter_esp;
    env->sysenter_eip = lma ? s.sysenter_eip : (uint32_t)s.sysenter_eip;
    env->kernelgsbase = s.kernel_gs_base;
    env->tsc_aux = s.tsc_aux;
    if (env->features[FEAT_7_0_EDX] & CPUID_7_0_EDX_ARCH_CAPABILITIES) {
        env->spec_ctrl = engine_get_spec_ctrl(HV(cs)->engine);
    }
    {
        EngineHyperVState live;
        engine_get_hv_state(HV(cs)->engine, &live);
        env->msr_hv_guest_os_id = live.guest_os_id;
        env->msr_hv_hypercall = live.hypercall_msr;
        env->msr_hv_tsc = live.ref_tsc_msr;
        env->msr_hv_vapic = live.apic_assist_msr;
        HV(cs)->last_hv = live;
    }
    {
        EngineHvStimerState st;
        engine_get_hv_stimer_handoff(HV(cs)->engine, &st);
        if (st.mask || st.pending_mask) {
            X86CPU *x86_cpu = X86_CPU(cs);
            for (int i = 0; i < HV_STIMER_COUNT; i++) {
                if (st.mask & (1u << i)) {
                    x86_hv_stimer_restore_bql(x86_cpu, i,
                                              st.cfg[i],
                                              st.cnt[i]);
                    if ((st.next_exp_mask & (1u << i)) &&
                        st.next_exp_ns[i] != 0 &&
                        (st.cfg[i] & (1ULL << 0)) && /* HV_STIMER_CFG_ENABLE */
                        (st.cfg[i] & (1ULL << 1)) && /* HV_STIMER_CFG_PERIODIC */
                        st.cnt[i] != 0 &&
                        x86_cpu->hv_stimers[i].qtimer) {
                        /* Convert EL1 ref-clock (cpu_get_ticks) deadline back to QEMU_CLOCK_VIRTUAL ns. */
                        int64_t vclk_now = MAX(0LL, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
                        int64_t ref_now = MAX(0LL, cpu_get_ticks());
                        uint64_t period_ticks = MAX(st.cnt[i], 500ULL);
                        __uint128_t p128 = (__uint128_t)period_ticks * 100ULL;
                        uint64_t period_ns = p128 > (uint64_t)(INT64_MAX / 4)
                            ? (uint64_t)(INT64_MAX / 4) : (uint64_t)p128;
                        uint64_t rem = (st.next_exp_ns[i] <= (uint64_t)ref_now)
                            ? 0ULL
                            : MIN(st.next_exp_ns[i] - (uint64_t)ref_now, period_ns);
                        uint64_t deadline = (uint64_t)vclk_now + rem;
                        x86_cpu->hv_stimers[i].next_exp_ns = deadline;
                        timer_mod_ns(x86_cpu->hv_stimers[i].qtimer, (int64_t)deadline);
                    }
                }
                if (st.pending_mask & (1u << i)) {
                    x86_cpu->hv_stimers[i].msg_pending = true;
                    x86_cpu->hv_stimers[i].pending_exp_time =
                        st.pending_exp[i];
                }
            }
        }
    }
    {
        uint64_t next_rip = engine_get_hlt_boundary_next_rip(HV(cs)->engine);
        X86_CPU(cs)->hv_hlt_next_rip = next_rip;
        X86_CPU(cs)->hv_hlt_rip = next_rip ? (lma ? s.rip : (uint32_t)s.rip) : 0;
    }
    env->gdt.base = lma ? s.gdt_base : (uint32_t)s.gdt_base;
    env->gdt.limit = s.gdt_limit;
    env->idt.base = lma ? s.idt_base : (uint32_t)s.idt_base;
    env->idt.limit = s.idt_limit;
    if (lma) {
        env->hflags |= HF_LMA_MASK; /* for the page walks below */
    } else {
        env->hflags &= ~HF_LMA_MASK;
    }

    if (env->tr.selector != s.tr) {
        env->tr.selector = s.tr;
        /* Match helper_ltr: the GDT has the busy bit, but the TCG TR
         * cache holds the available TSS type for protected-mode IRQs. */
        env->tr.flags = (s.tr & 0xfffc) ? (DESC_P_MASK | (9 << DESC_TYPE_SHIFT)) : 0;
    } else if ((s.tr & 0xfffc) && (((env->tr.flags >> DESC_TYPE_SHIFT) & 0xf) == 11)) {
        env->tr.flags = DESC_P_MASK | (9 << DESC_TYPE_SHIFT);
    }
    env->tr.base = lma ? s.tss_base : (uint32_t)s.tss_base;
    env->tr.limit = s.tss_limit;
    if (env->ldt.selector != s.ldtr) { /* the monitor's lldt keeps only the selector */
        uint32_t e[4] = { 0, 0, 0, 0 };
        if (s.ldtr & ~3) {
            hvdbt_read_descriptor(cs, s.ldtr & ~4, e, lma ? 4 : 2);
        }
        uint64_t ldt_base = hvdbt_desc_base(e) | (lma ? ((uint64_t)e[2] << 32) : 0);
        cpu_x86_load_seg_cache(env, R_LDTR, s.ldtr, ldt_base, hvdbt_desc_limit(e), e[1]);
    }
    env->ldt.base = lma ? s.ldt_base : (uint32_t)s.ldt_base;
    env->ldt.limit = s.ldt_limit;
    for (int i = 0; i < 6; i++) {
        hvdbt_load_segment(cs, i, s.sel[i], s.cpl);
    }
    /* sysenter and sysexit take these from the instruction, whatever the table says of the selector. */
    bool cs32 = s.compat || !lma;
    env->segs[R_CS].flags = (env->segs[R_CS].flags & ~(DESC_L_MASK | DESC_B_MASK)) | (cs32 ? DESC_B_MASK : DESC_L_MASK);
    if (cs32) {
        env->segs[R_SS].flags |= DESC_B_MASK;
    }
    env->segs[R_FS].base = lma ? s.fs_base : (uint32_t)s.fs_base;
    env->segs[R_GS].base = lma ? s.gs_base : (uint32_t)s.gs_base;
    x86_update_hflags(env);
    cpu_sync_bndcs_hflags(env); /* CPL changed while reloading the segments. */
    env->hflags = (env->hflags & ~HF_INHIBIT_IRQ_MASK) |
        (s.irq_shadow ? HF_INHIBIT_IRQ_MASK : 0);

    cpu_set_mxcsr(env, s.mxcsr);
    for (int i = 0; i < 16; i++) {
        env->xmm_regs[i].ZMM_Q(0) = s.xmm[i][0];
        env->xmm_regs[i].ZMM_Q(1) = s.xmm[i][1];
        env->xmm_regs[i].ZMM_Q(2) = s.ymm_hi[i][0];
        env->xmm_regs[i].ZMM_Q(3) = s.ymm_hi[i][1];
    }
    for (int i = 0; i < 8; i++) {
        env->fpregs[i].mmx.MMX_Q(0) = s.mm[i];
        env->fpregs[i].d.high = s.fp_exp[i];
        env->fptags[i] = !(s.fp_tags >> i & 1);
    }
    env->fpstt = s.fp_top;
    cpu_set_fpuc(env, s.fcw);
    env->fpus = s.fsw;
    env->fpop = s.fop;
    env->fpcs = s.fcs;
    env->fpds = s.fds;
    env->fpip = s.fip;
    env->fpdp = s.fdp;
    {
        bool dr_addr_changed = false;
        for (int i = 0; i < 4; i++) {
            target_ulong nv = lma ? s.dr[i] : (uint32_t)s.dr[i];
            if (env->dr[i] != nv) {
                env->dr[i] = nv;
                dr_addr_changed = true;
            }
        }
        env->dr[4] = lma ? s.dr[4] : (uint32_t)s.dr[4];
        env->dr[5] = lma ? s.dr[5] : (uint32_t)s.dr[5];
        env->dr[6] = (uint32_t)s.dr[6] | DR6_FIXED_1;
        uint32_t new_dr7 = (uint32_t)s.dr[7] | DR7_FIXED_1;
        if ((uint32_t)env->dr[7] != new_dr7) {
            if (dr_addr_changed && (env->dr[7] & 0xff)) {
                cpu_x86_update_dr7(env, (uint32_t)(env->dr[7] & ~0xffu));
            }
            cpu_x86_update_dr7(env, new_dr7);
        } else if (dr_addr_changed && (new_dr7 & 0xff)) {
            cpu_x86_update_dr7(env, new_dr7 & ~0xffu);
            cpu_x86_update_dr7(env, new_dr7);
        }
    }
    /* Defer the soft-TLB flush until TCG actually runs (hvdbt_prepare_tcg). */
    HV(cs)->tlb_stale = true;
}

static void hvdbt_flush_stale_tlb(CPUState *cs)
{
    HvCpu *cpu = HV(cs);
    if (cpu->tlb_stale) {
        cpu->tlb_stale = false;
        tlb_flush(cs);
    }
}

static void hvdbt_prepare_tcg(CPUState *cs)
{
    if (cs->cpu_index >= HVDBT_MAX_CPUS) {
        return;
    }
    hvdbt_flush_stale_tlb(cs);
    X86_CPU(cs)->hv_hlt_rip = 0;
    X86_CPU(cs)->hv_hlt_next_rip = 0;
}

/* ---- The other direction: TCG and DMA writing what the engine translated or shadows ---- */

/* The ChimeraVM engine reports writes without returning page ownership.
 * Only an engine that explicitly returns a tracking result can let TCG
 * stop reporting stores to ordinary guest RAM. Never reinterpret void. */
static inline bool hvdbt_note_write_conservative(EngineHandle *engine,
                                                uint64_t gpa, uint64_t len)
{
    engine_note_write(engine, gpa, len);
    return true;
}

static inline bool hvdbt_note_gpa(EngineHandle *engine, uint64_t gpa,
                                  uint64_t len)
{
    return _Generic(&engine_note_write,
                    bool (*)(EngineHandle *, uint64_t, uint64_t): engine_note_write,
                    default: hvdbt_note_write_conservative)(engine, gpa, len);
}

static bool hvdbt_note_write_tracked(uint64_t addr, uint64_t len, bool by_tcg)
{
    EngineHandle *engine = __atomic_load_n(&hv.engine, __ATOMIC_ACQUIRE);
    bool tracked = false;

    if (!engine || !len) {
        return true;
    }
    if (addr < hv.ram_base || addr - hv.ram_base >= hv.ram_bytes) {
        return false; /* Device RAM is outside the engine's tracked RAM. */
    }
    len = MIN(len, hv.ram_bytes - (addr - hv.ram_base));
    if (by_tcg) {
        HvCpu *cpu = HV(current_cpu);
        if (!cpu->protect_all) {
            hvdbt_write_span_note(&cpu->written, addr, len, TARGET_PAGE_SIZE);
        }
    }
    uint64_t off = addr - hv.ram_base;
    if (off < hv.below_4g) {
        uint64_t n = MIN(len, hv.below_4g - off);
        tracked |= hvdbt_note_gpa(engine, off, n);
        off += n;
        len -= n;
    }
    if (len) {
        tracked |= hvdbt_note_gpa(engine, HIGH_RAM + off - hv.below_4g, len);
    }
    return tracked;
}

static void hvdbt_note_write(uint64_t addr, uint64_t len, bool by_tcg)
{
    hvdbt_note_write_tracked(addr, len, by_tcg);
}

static void hvdbt_sync_tlb_flush(CPUState *cs)
{
    if (cs->cpu_index >= HVDBT_MAX_CPUS) {
        return;
    }
    EngineHandle *engine = __atomic_load_n(&hv.engine, __ATOMIC_ACQUIRE);
    HvCpu *cpu = HV(cs);

    if (engine) {
        if (cpu->protect_all) {
            hvdbt_note_write(hv.ram_base, hv.ram_bytes, false);
        } else if (cpu->written.pending) {
            for (unsigned i = 0; i < cpu->written.count; i++) {
                uint64_t start = cpu->written.ranges[i].first;
                uint64_t len = cpu->written.ranges[i].last - start + TARGET_PAGE_SIZE;
                hvdbt_note_write(start, len, false);
            }
        }
    }
    if (cpu->fallback_quantum) {
        if (!hvdbt_legacy_tcg_quantum() && cpu->fallback_left > 0) {
            cpu->stat_priv_circuit_breaks++;
            if (cpu->fallback_left > 1) {
                cpu->stat_tcg_insns_saved_est += cpu->fallback_left;
            }
        }
        cpu->fallback_left = 0;
        cpu->fallback_step = 0;
        cpu->fallback_last_ext_ns = 0;
        cpu->fallback_hard_tripped = true;
    }
}

/* Every TCG write to RAM must hit notdirty_write, or the engine won't hear of it. That is what a clean page does; it stays dirty once written. */
static void hvdbt_protect_written(HvCpu *cpu)
{
    if (cpu->protect_all) {
        physical_memory_test_and_clear_dirty(hv.ram_base, hv.ram_bytes, DIRTY_MEMORY_CODE, NULL);
    } else if (cpu->written.pending) {
        RAMDirtyRange ranges[4];
        for (unsigned i = 0; i < cpu->written.count; i++) {
            ranges[i].start = cpu->written.ranges[i].first;
            ranges[i].length = cpu->written.ranges[i].last - ranges[i].start + TARGET_PAGE_SIZE;
        }
        physical_memory_test_and_clear_dirty_ranges(ranges, cpu->written.count,
                                                    DIRTY_MEMORY_CODE);
    }
    cpu->protect_all = false;
    cpu->written.pending = false;
}

/* ---- Hand-off ---- */

static bool hvdbt_mark_device(Int128 start, Int128 len, const MemoryRegion *mr, hwaddr offset, void *opaque)
{
    EngineHandle *engine = opaque;
    uint64_t gpa = int128_get64(start), bytes = int128_get64(len);
    uint64_t expect = gpa >= HIGH_RAM ? gpa - HIGH_RAM + hv.below_4g : gpa;

    if (mr != current_machine->ram || offset != expect) {
        engine_mark_device(engine, gpa, bytes);
    }
    return false;
}

static const char *hvdbt_tally_path(void)
{
    const char *path = getenv("LC_HVDBT_TALLY");
    return path ? path : getenv("VAG_HVDBT_TALLY");
}

static void hvdbt_log_tcg_stats(void)
{
    static int dumped;
    if (__atomic_exchange_n(&dumped, 1, __ATOMIC_ACQ_REL)) {
        return;
    }
    const char *tally = hvdbt_tally_path();
    bool log_stderr = hvdbt_tcg_stats_enabled();
    if (!tally && !log_stderr) {
        return;
    }
    uint64_t fallbacks = 0, single = 0, dense = 0, tight = 0;
    uint64_t stepups = 0, breaks = 0, tbs = 0, insns = 0, saved = 0;
    for (int i = 0; i < HVDBT_MAX_CPUS; i++) {
        fallbacks += hv_cpus[i].stat_fallbacks;
        single += hv_cpus[i].stat_lookahead_single;
        dense += hv_cpus[i].stat_lookahead_dense;
        tight += hv_cpus[i].stat_lookahead_tight_loop;
        stepups += hv_cpus[i].stat_adaptive_stepups;
        breaks += hv_cpus[i].stat_priv_circuit_breaks;
        tbs += hv_cpus[i].stat_tcg_tb_execs;
        insns += hv_cpus[i].stat_tcg_insns_exec;
        saved += hv_cpus[i].stat_tcg_insns_saved_est;
    }
    char line[384];
    snprintf(line, sizeof(line),
             "tcg_fallback_stats legacy=%d max_quantum=%u fallbacks=%" PRIu64
             " lookahead_single=%" PRIu64 " lookahead_dense=%" PRIu64
             " lookahead_tight_loop=%" PRIu64 " adaptive_stepups=%" PRIu64
             " priv_circuit_breaks=%" PRIu64 " tcg_tb_execs=%" PRIu64
             " tcg_insns_exec=%" PRIu64 " tcg_insns_saved_est=%" PRIu64,
             hvdbt_legacy_tcg_quantum() ? 1 : 0,
             hvdbt_max_tcg_quantum(),
             fallbacks, single, dense, tight, stepups, breaks, tbs, insns, saved);
    if (tally && hv.engine) {
        engine_tally_note(hv.engine, line);
    }
    if (log_stderr) {
        fprintf(stderr, "hvdbt: %s\n", line);
        fflush(stderr);
    }
}

static void hvdbt_no_tcg_dump_summary(bool is_exit);

static void hvdbt_write_tally_at_exit(void)
{
    hvdbt_log_tcg_stats();
    hvdbt_no_tcg_dump_summary(true);
    for (int i = 0; i < HVDBT_MAX_CPUS; i++) {
        if (hv_cpus[i].engine) {
            engine_tally_write(hv_cpus[i].engine);
        }
    }
}

static uint64_t hvdbt_qos_sample_op(void *opaque, bool hlt_enter, bool hlt_exit)
{
    HvCpu *cpu = HV((CPUState *)opaque);
    if (!hlt_enter && !hlt_exit) {
        hvdbt_qos_sample_throttled(cpu);
        return 0;
    }
    hvdbt_qos_sample(cpu, hlt_enter, hlt_exit);
    if (!hlt_enter) {
        return 0;
    }
    /* Even fixed-QoS vCPUs must relinquish the compute activity when
     * the last busy guest thread goes to sleep with no pending timer. */
    uint64_t wall_now = cpu->qos_last_wall_ns;
    uint64_t until = cpu->qos_compute_hold_until_ns;
    if (hvdbt_qos_policy() == 3 && cpu->qos_hold_until_ns > wall_now &&
        (until <= wall_now || cpu->qos_hold_until_ns < until)) {
        until = cpu->qos_hold_until_ns;
    }
    return until > wall_now ? until - wall_now : 0;
}

static void hvdbt_set_ops(EngineMachineOps *ops, CPUState *cs)
{
    *ops = (EngineMachineOps) {
        .opaque = cs,
        .mmio_read = hvdbt_mmio_read,
        .mmio_write = hvdbt_mmio_write,
        .port_read = hvdbt_port_read,
        .port_write = hvdbt_port_write,
        .read_msr = hvdbt_read_msr,
        .write_msr = hvdbt_write_msr,
        .cpuid = hvdbt_cpuid,
        .acknowledge_interrupt = hvdbt_acknowledge_interrupt,
        .has_interrupt_waiting = hvdbt_has_interrupt,
        .wait_for_interrupt = hvdbt_wait,
        .apic_eoi = hvdbt_apic_eoi,
        .apic_icr = hvdbt_apic_icr,
        .apic_tpr = hvdbt_apic_tpr,
        .vmport = hvdbt_vmport,
        .apic_fast_ipi_wake = hvdbt_apic_fast_ipi_wake,
        .qos_sample = hvdbt_qos_sample_op,
    };
}

static void *hvdbt_watchdog(void *arg);
static void *hvdbt_bootprof_thread(void *arg);
static void hvdbt_find_kernel(CPUState *cs);
static void hvdbt_resolve_pe(CPUState *cs, uint64_t rip, char *out, size_t out_sz);
static size_t hvdbt_read_guest_code(CPUState *cs, vaddr pc, uint8_t *out, size_t max_len);
static void hvdbt_finish(CPUState *cs);

/*
 * LC_HVDBT_NO_TCG: strict no-TCG mode and slow-instruction fallback profiler.
 * After the initial firmware/bootloader handoff into HVDBT:
 *   off / 0              : disabled (default)
 *   1 / strict / stop    : forbid ALL post-handoff TCG execution; dump diagnostics and freeze VM
 *   abort                : forbid ALL post-handoff TCG execution; dump diagnostics and abort()
 *   user / ring3         : forbid CPL=3 TCG execution; dump diagnostics and freeze VM
 *   user-abort           : forbid CPL=3 TCG execution; dump diagnostics and abort()
 *   ud / user-ud         : forbid CPL=3 TCG execution; dump diagnostics and inject #UD (EXCP06_ILLOP)
 *   trace / log          : allow TCG execution, log deduplicated fallback/refused sites + ranked Top-20
 *   trace-user / log-user: allow TCG execution, log/rank CPL=3 fallback/refused sites only
 * Optional LC_HVDBT_NO_TCG_LOG=<path> tees all [hvdbt-no-tcg] output to a file.
 */
typedef enum {
    HVDBT_NO_TCG_OFF = 0,
    HVDBT_NO_TCG_STOP,
    HVDBT_NO_TCG_ABORT,
    HVDBT_NO_TCG_USER_STOP,
    HVDBT_NO_TCG_USER_ABORT,
    HVDBT_NO_TCG_USER_UD,
    HVDBT_NO_TCG_TRACE,
    HVDBT_NO_TCG_TRACE_USER,
} HvdbtNoTcgMode;

#define HVDBT_NO_TCG_TABLE_SIZE 512

typedef struct {
    uint64_t rip;
    uint64_t cr3;
    uint64_t count;
    int64_t first_ns;
    int64_t last_ns;
    uint8_t cpl;
    uint8_t is_refused;
    char mode_str[12];
    char mod[64];
    char reason[96];
    char hex[48];
} HvdbtNoTcgEntry;

static pthread_mutex_t hv_no_tcg_lock = PTHREAD_MUTEX_INITIALIZER;
static bool hv_no_tcg_halting;
static bool hv_no_tcg_final_dumped;
static HvdbtNoTcgEntry hv_no_tcg_tab[HVDBT_NO_TCG_TABLE_SIZE];
static int hv_no_tcg_tab_n;
static uint64_t hv_no_tcg_total_events;
static uint64_t hv_no_tcg_overflow_events;
static int64_t hv_no_tcg_last_summary_ns;

static const char *hvdbt_no_tcg_mode_name(HvdbtNoTcgMode m)
{
    switch (m) {
    case HVDBT_NO_TCG_OFF:        return "off";
    case HVDBT_NO_TCG_STOP:       return "strict";
    case HVDBT_NO_TCG_ABORT:      return "abort";
    case HVDBT_NO_TCG_USER_STOP:  return "user";
    case HVDBT_NO_TCG_USER_ABORT: return "user-abort";
    case HVDBT_NO_TCG_USER_UD:    return "user-ud";
    case HVDBT_NO_TCG_TRACE:      return "trace";
    case HVDBT_NO_TCG_TRACE_USER: return "trace-user";
    default:                      return "unknown";
    }
}

static HvdbtNoTcgMode hvdbt_no_tcg_mode(void)
{
    static int cached = -1;
    int v = qatomic_read(&cached);
    if (likely(v >= 0)) {
        return (HvdbtNoTcgMode)v;
    }
    const char *env = getenv("LC_HVDBT_NO_TCG");
    HvdbtNoTcgMode m = HVDBT_NO_TCG_OFF;
    if (env && env[0]) {
        if (!strcmp(env, "0") || !strcasecmp(env, "off") || !strcasecmp(env, "false")) {
            m = HVDBT_NO_TCG_OFF;
        } else if (!strcmp(env, "1") || !strcasecmp(env, "strict") || !strcasecmp(env, "stop") || !strcasecmp(env, "true")) {
            m = HVDBT_NO_TCG_STOP;
        } else if (!strcasecmp(env, "abort") || !strcasecmp(env, "crash")) {
            m = HVDBT_NO_TCG_ABORT;
        } else if (!strcasecmp(env, "user") || !strcasecmp(env, "ring3") || !strcasecmp(env, "user-stop")) {
            m = HVDBT_NO_TCG_USER_STOP;
        } else if (!strcasecmp(env, "user-abort") || !strcasecmp(env, "ring3-abort")) {
            m = HVDBT_NO_TCG_USER_ABORT;
        } else if (!strcasecmp(env, "ud") || !strcasecmp(env, "user-ud") || !strcasecmp(env, "ring3-ud")) {
            m = HVDBT_NO_TCG_USER_UD;
        } else if (!strcasecmp(env, "trace") || !strcasecmp(env, "log")) {
            m = HVDBT_NO_TCG_TRACE;
        } else if (!strcasecmp(env, "trace-user") || !strcasecmp(env, "log-user") || !strcasecmp(env, "user-trace")) {
            m = HVDBT_NO_TCG_TRACE_USER;
        } else {
            warn_report("hvdbt: unknown LC_HVDBT_NO_TCG='%s', defaulting to strict", env);
            m = HVDBT_NO_TCG_STOP;
        }
    }
    qatomic_set(&cached, (int)m);
    return m;
}

static inline bool hvdbt_no_tcg_is_blocking(HvdbtNoTcgMode m)
{
    return m == HVDBT_NO_TCG_STOP || m == HVDBT_NO_TCG_ABORT ||
           m == HVDBT_NO_TCG_USER_STOP || m == HVDBT_NO_TCG_USER_ABORT ||
           m == HVDBT_NO_TCG_USER_UD;
}

static inline bool hvdbt_no_tcg_matches_cpl(HvdbtNoTcgMode m, int cpl)
{
    switch (m) {
    case HVDBT_NO_TCG_OFF:
        return false;
    case HVDBT_NO_TCG_USER_STOP:
    case HVDBT_NO_TCG_USER_ABORT:
    case HVDBT_NO_TCG_USER_UD:
    case HVDBT_NO_TCG_TRACE_USER:
        return cpl == 3;
    default:
        return true;
    }
}

static const char *hvdbt_guest_mode_str(uint32_t hflags)
{
    if (hflags & HF_CS64_MASK) {
        return "long64";
    }
    if (hflags & HF_LMA_MASK) {
        return (hflags & HF_CS32_MASK) ? "compat32" : "compat16";
    }
    return (hflags & HF_CS32_MASK) ? "legacy32" : "16bit";
}

static void hvdbt_no_tcg_write_locked(const char *msg)
{
    fputs(msg, stderr);
    fflush(stderr);
    if (hv.no_tcg_log) {
        fputs(msg, hv.no_tcg_log);
        fflush(hv.no_tcg_log);
    }
}

static void hvdbt_no_tcg_dump_summary_locked(bool is_exit)
{
    if (hv_no_tcg_total_events == 0) {
        if (is_exit && hvdbt_no_tcg_mode() != HVDBT_NO_TCG_OFF) {
            hvdbt_no_tcg_write_locked("[hvdbt-no-tcg] summary: 0 post-handoff TCG events recorded.\n");
        }
        return;
    }
    int order[HVDBT_NO_TCG_TABLE_SIZE];
    int n = hv_no_tcg_tab_n;
    for (int i = 0; i < n; i++) {
        order[i] = i;
    }
    int top = MIN(n, 20);
    for (int i = 0; i < top; i++) {
        int best = i;
        for (int j = i + 1; j < n; j++) {
            if (hv_no_tcg_tab[order[j]].count > hv_no_tcg_tab[order[best]].count) {
                best = j;
            }
        }
        if (best != i) {
            int tmp = order[i];
            order[i] = order[best];
            order[best] = tmp;
        }
    }
    char line[512];
    snprintf(line, sizeof(line),
             "\n[hvdbt-no-tcg] %s top-%d hot TCG sites (total=%" PRIu64 " unique=%d overflow=%" PRIu64 "):\n",
             is_exit ? "FINAL" : "periodic", top,
             hv_no_tcg_total_events, n, hv_no_tcg_overflow_events);
    hvdbt_no_tcg_write_locked(line);
    for (int i = 0; i < top; i++) {
        const HvdbtNoTcgEntry *e = &hv_no_tcg_tab[order[i]];
        double pct = 100.0 * (double)e->count / (double)hv_no_tcg_total_events;
        snprintf(line, sizeof(line),
                 "  #%02d %9" PRIu64 " (%5.1f%%) cpl=%u %-8s %-8s rip=0x%016" PRIx64 " cr3=0x%" PRIx64
                 " [%s] bytes=[%s] reason=\"%s\"\n",
                 i + 1, e->count, pct, e->cpl, e->mode_str,
                 e->is_refused ? "refused" : "fallback",
                 e->rip, e->cr3, e->mod, e->hex, e->reason);
        hvdbt_no_tcg_write_locked(line);
    }
}

static void hvdbt_no_tcg_dump_summary(bool is_exit)
{
    if (hvdbt_no_tcg_mode() == HVDBT_NO_TCG_OFF) {
        return;
    }
    pthread_mutex_lock(&hv_no_tcg_lock);
    if (!is_exit || !hv_no_tcg_final_dumped) {
        hvdbt_no_tcg_dump_summary_locked(is_exit);
        if (is_exit) {
            hv_no_tcg_final_dumped = true;
        }
    }
    if (is_exit && hv.no_tcg_log) {
        fclose(hv.no_tcg_log);
        hv.no_tcg_log = NULL;
    }
    pthread_mutex_unlock(&hv_no_tcg_lock);
}

static void hvdbt_no_tcg_record_and_log(CPUState *cs, const char *kind, const char *reason,
                                        uint64_t stop_code, uint64_t subcode, uint64_t detail,
                                        bool detailed)
{
    CPUX86State *env = cpu_env(cs);
    bool lma = !!(env->hflags & HF_LMA_MASK);
    bool cs64 = !!(env->hflags & HF_CS64_MASK);
    uint64_t rip = lma ? (uint64_t)env->eip : (uint32_t)env->eip;
    uint64_t code_va = cs64 ? (uint64_t)env->eip
                            : (uint32_t)(env->segs[R_CS].base + (uint32_t)env->eip);
    uint64_t cr3 = lma ? (uint64_t)env->cr[3] : (uint32_t)env->cr[3];
    int cpl = (int)(env->hflags & HF_CPL_MASK);
    bool compat = !cs64;
    const char *mstr = hvdbt_guest_mode_str(env->hflags);
    uint8_t is_refused = (!strcmp(kind, "refused")) ? 1 : 0;
    const char *rtext = (reason && reason[0]) ? reason : "(none)";
    int64_t now_ns = g_get_monotonic_time() * 1000LL;

    /* Fast path for repeat trace hits: avoid RAM-page walking, probing, and PE scan
     * on hot sites that are already recorded unless this is a detailed/milestone log. */
    if (!detailed) {
        pthread_mutex_lock(&hv_no_tcg_lock);
        int found = -1;
        for (int i = 0; i < hv_no_tcg_tab_n; i++) {
            HvdbtNoTcgEntry *e = &hv_no_tcg_tab[i];
            if (e->rip == rip && e->cr3 == cr3 && e->cpl == (uint8_t)cpl &&
                e->is_refused == is_refused && !strcmp(e->reason, rtext)) {
                found = i;
                break;
            }
        }
        if (found >= 0) {
            hv_no_tcg_total_events++;
            HvdbtNoTcgEntry *e = &hv_no_tcg_tab[found];
            e->count++;
            e->last_ns = now_ns;
            uint64_t hit_count = e->count;
            if (hit_count == 100 || hit_count == 1000 || hit_count == 10000 ||
                (hit_count >= 100000 && hit_count % 100000 == 0)) {
                char buf[1024];
                snprintf(buf, sizeof(buf),
                         "[hvdbt-no-tcg] mode=%s kind=%s hits=%" PRIu64 " vcpu=%d cpl=%d %s "
                         "cs:rip=%04x:0x%016" PRIx64 " cr3=0x%" PRIx64 " [%s] "
                         "reason=\"%s\" (stop=%" PRIu64 " sub=%" PRIu64 " detail=0x%" PRIx64 ") "
                         "bytes=[%s]\n",
                         hvdbt_no_tcg_mode_name(hvdbt_no_tcg_mode()), kind, hit_count,
                         cs->cpu_index, cpl, mstr,
                         env->segs[R_CS].selector, rip, cr3, e->mod,
                         rtext, stop_code, subcode, detail, e->hex);
                hvdbt_no_tcg_write_locked(buf);
            }
            if (hv_no_tcg_last_summary_ns == 0) {
                hv_no_tcg_last_summary_ns = now_ns;
            } else if (now_ns - hv_no_tcg_last_summary_ns >= 5LL * 1000 * 1000 * 1000) {
                hv_no_tcg_last_summary_ns = now_ns;
                hvdbt_no_tcg_dump_summary_locked(false);
            }
            pthread_mutex_unlock(&hv_no_tcg_lock);
            return;
        }
        pthread_mutex_unlock(&hv_no_tcg_lock);
    }

    /* Side-effect-free RAM-only read (never call cpu_memory_rw_debug to avoid MMIO side effects). */
    uint8_t code[64];
    memset(code, 0, sizeof(code));
    size_t got = hvdbt_read_guest_code(cs, code_va, code, sizeof(code));
    char hex[48];
    size_t hpos = 0;
    size_t show = MIN(got, (size_t)16);
    if (show == 0) {
        snprintf(hex, sizeof(hex), "unmapped");
    } else {
        for (size_t i = 0; i < show && hpos + 4 < sizeof(hex); i++) {
            hpos += (size_t)snprintf(hex + hpos, sizeof(hex) - hpos, "%s%02x", i ? " " : "", code[i]);
        }
    }

    EngineFallbackProbe probe;
    memset(&probe, 0, sizeof(probe));
    if (got > 0) {
        engine_probe_fallback_lookahead(code_va, code, got, cpl, compat,
                                        HVDBT_FALLBACK_LOOKAHEAD_INSNS, &probe);
    }

    char mod[64];
    hvdbt_resolve_pe(cs, code_va, mod, sizeof(mod));

    bool is_new = false;
    uint64_t hit_count = 1;

    pthread_mutex_lock(&hv_no_tcg_lock);
    hv_no_tcg_total_events++;
    int found = -1;
    for (int i = 0; i < hv_no_tcg_tab_n; i++) {
        HvdbtNoTcgEntry *e = &hv_no_tcg_tab[i];
        if (e->rip == rip && e->cr3 == cr3 && e->cpl == (uint8_t)cpl &&
            e->is_refused == is_refused && !strcmp(e->reason, rtext)) {
            found = i;
            break;
        }
    }
    if (found >= 0) {
        hv_no_tcg_tab[found].count++;
        hv_no_tcg_tab[found].last_ns = now_ns;
        hit_count = hv_no_tcg_tab[found].count;
    } else if (hv_no_tcg_tab_n < HVDBT_NO_TCG_TABLE_SIZE) {
        HvdbtNoTcgEntry *e = &hv_no_tcg_tab[hv_no_tcg_tab_n++];
        e->rip = rip;
        e->cr3 = cr3;
        e->count = 1;
        e->first_ns = now_ns;
        e->last_ns = now_ns;
        e->cpl = (uint8_t)cpl;
        e->is_refused = is_refused;
        snprintf(e->mode_str, sizeof(e->mode_str), "%s", mstr);
        snprintf(e->mod, sizeof(e->mod), "%s", mod);
        snprintf(e->reason, sizeof(e->reason), "%s", rtext);
        snprintf(e->hex, sizeof(e->hex), "%s", hex);
        is_new = true;
    } else {
        hv_no_tcg_overflow_events++;
    }

    if (detailed || is_new || (hit_count == 100 || hit_count == 1000 || hit_count == 10000 ||
                               (hit_count >= 100000 && hit_count % 100000 == 0))) {
        char buf[1024];
        snprintf(buf, sizeof(buf),
                 "[hvdbt-no-tcg] mode=%s kind=%s hits=%" PRIu64 " vcpu=%d cpl=%d %s "
                 "cs:rip=%04x:0x%016" PRIx64 " cr3=0x%" PRIx64 " [%s] "
                 "reason=\"%s\" (stop=%" PRIu64 " sub=%" PRIu64 " detail=0x%" PRIx64 ") "
                 "bytes=[%s] probe(dec=%d len=%u sup=%d priv=%d la=%u unsup=%u loop=%d)\n",
                 hvdbt_no_tcg_mode_name(hvdbt_no_tcg_mode()), kind, hit_count,
                 cs->cpu_index, cpl, mstr,
                 env->segs[R_CS].selector, rip, cr3, mod,
                 rtext, stop_code, subcode, detail, hex,
                 probe.current_decoded ? 1 : 0, probe.current_len,
                 probe.current_supported ? 1 : 0, probe.current_is_priv_or_io ? 1 : 0,
                 probe.lookahead_scanned, probe.lookahead_unsupported,
                 probe.tight_loop_backedge ? 1 : 0);
        hvdbt_no_tcg_write_locked(buf);
    }

    if (detailed) {
        uint16_t fsw = (uint16_t)((env->fpus & ~0x3800u) | ((env->fpstt & 7u) << 11));
        uint64_t rflags = (env->cc_op == CC_OP_EFLAGS || env->cc_op == CC_OP_DYNAMIC)
            ? (uint64_t)env->eflags
            : (uint64_t)cpu_compute_eflags(env);
        char regs[768];
        snprintf(regs, sizeof(regs),
                 "[hvdbt-no-tcg]   RAX=%016" PRIx64 " RBX=%016" PRIx64 " RCX=%016" PRIx64 " RDX=%016" PRIx64 "\n"
                 "[hvdbt-no-tcg]   RSI=%016" PRIx64 " RDI=%016" PRIx64 " RBP=%016" PRIx64 " RSP=%016" PRIx64 "\n"
                 "[hvdbt-no-tcg]   R8 =%016" PRIx64 " R9 =%016" PRIx64 " R10=%016" PRIx64 " R11=%016" PRIx64 "\n"
                 "[hvdbt-no-tcg]   RFLAGS=%016" PRIx64 " CR0=%016" PRIx64 " CR4=%016" PRIx64 " EFER=%016" PRIx64 "\n"
                 "[hvdbt-no-tcg]   FCW=%04x FSW=%04x FPTOP=%u MXCSR=%08x\n",
                 (uint64_t)env->regs[R_EAX], (uint64_t)env->regs[R_EBX],
                 (uint64_t)env->regs[R_ECX], (uint64_t)env->regs[R_EDX],
                 (uint64_t)env->regs[R_ESI], (uint64_t)env->regs[R_EDI],
                 (uint64_t)env->regs[R_EBP], (uint64_t)env->regs[R_ESP],
                 (uint64_t)env->regs[8], (uint64_t)env->regs[9],
                 (uint64_t)env->regs[10], (uint64_t)env->regs[11],
                 rflags, (uint64_t)env->cr[0],
                 (uint64_t)env->cr[4], (uint64_t)env->efer,
                 (unsigned)env->fpuc, (unsigned)fsw, (unsigned)(env->fpstt & 7u),
                 (unsigned)env->mxcsr);
        hvdbt_no_tcg_write_locked(regs);
    } else if (hv_no_tcg_last_summary_ns == 0) {
        hv_no_tcg_last_summary_ns = now_ns;
    } else if (now_ns - hv_no_tcg_last_summary_ns >= 5LL * 1000 * 1000 * 1000) {
        hv_no_tcg_last_summary_ns = now_ns;
        hvdbt_no_tcg_dump_summary_locked(false);
    }
    pthread_mutex_unlock(&hv_no_tcg_lock);
}

/* Must be called with BQL held (from hvdbt_run). */
static void hvdbt_no_tcg_handle_block(CPUState *cs, HvdbtNoTcgMode mode,
                                      const char *kind, const char *reason,
                                      uint64_t stop_code, uint64_t subcode, uint64_t detail)
{
    HvCpu *cpu = HV(cs);
    hvdbt_no_tcg_record_and_log(cs, kind, reason, stop_code, subcode, detail, true);
    switch (mode) {
    case HVDBT_NO_TCG_STOP:
    case HVDBT_NO_TCG_USER_STOP:
        /* Latch hv_no_tcg_halting instead of setting hv.dead so peer vCPUs cannot
         * slip into TCG while vm_stop() pauses the VM, and system_reset can recover. */
        qatomic_set(&hv_no_tcg_halting, true);
        qatomic_set(&cs->hvdbt_active, false);
        hvdbt_flush_stale_tlb(cs);
        error_report("hvdbt: LC_HVDBT_NO_TCG=%s blocked TCG execution (%s: %s); freezing VM",
                     hvdbt_no_tcg_mode_name(mode), kind, reason ? reason : "unknown");
        cpu_dump_state(cs, stderr, CPU_DUMP_CODE | CPU_DUMP_CCOP);
        hvdbt_no_tcg_dump_summary(true);
        vm_stop(RUN_STATE_INTERNAL_ERROR);
        break;
    case HVDBT_NO_TCG_ABORT:
    case HVDBT_NO_TCG_USER_ABORT:
        hvdbt_no_tcg_dump_summary(true);
        error_report("hvdbt: LC_HVDBT_NO_TCG=%s blocked TCG execution (%s: %s); aborting",
                     hvdbt_no_tcg_mode_name(mode), kind, reason ? reason : "unknown");
        abort();
    case HVDBT_NO_TCG_USER_UD:
        cpu->pending_ud = true;
        cpu->transition_guard = true;
        break;
    default:
        break;
    }
}

static bool hvdbt_check_vga_bar(Int128 start, Int128 len, const MemoryRegion *mr, hwaddr offset, void *opaque)
{
    bool *found = opaque;
    const char *name = memory_region_name(mr);
    if (name && (!strcmp(name, "vga.vram") || !strcmp(name, "vmvga.vram")) &&
        memory_region_is_ram(mr) && int128_get64(start) >= (1ULL << 20)) {
        *found = true;
        return true;
    }
    return false;
}

static bool hvdbt_vga_bar_ready(void)
{
    if (hv.vga_bar_ready) {
        return true;
    }
    bool found = false;
    WITH_RCU_READ_LOCK_GUARD() {
        flatview_for_each_range(address_space_to_flatview(&address_space_memory), hvdbt_check_vga_bar, &found);
    }
    if (found) {
        hv.vga_bar_ready = true;
    }
    return found;
}

/* A reset, which a snapshot load also starts with: RAM is about to change with nothing telling the engine. vCPUs are paused. */
static void hvdbt_reset(void *opaque)
{
    hvdbt_hpet_invalidate();
    hvdbt_pmtmr_invalidate(true);
    engine_forget_all(hv.engine);
    hv.vga_bar_ready = false;
    __atomic_store_n(&hv.qos_busy_mask, 0u, __ATOMIC_SEQ_CST);
    if (__atomic_exchange_n(&hv.qos_compute_active, 0u, __ATOMIC_SEQ_CST) == 1u) {
        qemu_guest_compute_set_active(false);
    }
    for (int i = 0; i < HVDBT_MAX_CPUS; i++) {
        __atomic_store_n(&hv.qos_compute_until_ns[i], 0ULL, __ATOMIC_RELEASE);
        hv_cpus[i].qos_compute_burst_cpu_ns = 0;
        hv_cpus[i].qos_compute_burst_start_ns = 0;
        hv_cpus[i].qos_compute_hold_until_ns = 0;
        hv_cpus[i].until_kernel = true;
        hv_cpus[i].boundary_return = false;
        hv_cpus[i].qos_need_reset = true;
        hv_cpus[i].refused[0] = 0;
        hv_cpus[i].protect_all = true;
        hv_cpus[i].fallback_quantum = false;
        hv_cpus[i].fallback_isolated = false;
        hv_cpus[i].fallback_hard_tripped = false;
        hv_cpus[i].fallback_left = 0;
        hv_cpus[i].fallback_step = 0;
        hv_cpus[i].fallback_entry_cpl = 0;
        hv_cpus[i].fallback_entry_cr3 = 0;
        hv_cpus[i].fallback_entry_efer = 0;
        hv_cpus[i].fallback_entry_mode = 0;
        hv_cpus[i].fallback_last_ext_ns = 0;
        memset(hv_cpus[i].fallback_hist, 0, sizeof(hv_cpus[i].fallback_hist));
        hv_cpus[i].fallback_hist_next = 0;
        hv_cpus[i].transition_guard = false;
        hv_cpus[i].tlb_stale = false;
        hv_cpus[i].pending_irq = 0;
        hv_cpus[i].pending_ud = false;
        hv_cpus[i].no_tcg_tripped = false;
        hv_cpus[i].no_tcg_skip_dup_refused = false;
        hv_cpus[i].no_tcg_reason[0] = 0;
        memset(&hv_cpus[i].last_hv, 0, sizeof(hv_cpus[i].last_hv));
        hv_cpus[i].hlt_sleeping = false;
        hv_cpus[i].hlt_woken = false;
        if (hv_cpus[i].fast_in_engine) {
            __atomic_store_n(hv_cpus[i].fast_in_engine, 0u, __ATOMIC_SEQ_CST);
        }
        if (hv_cpus[i].fast_apic_active) {
            __atomic_store_n(hv_cpus[i].fast_apic_active, 0u, __ATOMIC_SEQ_CST);
        }
        if (hv_cpus[i].fast_irr_prio) {
            __atomic_store_n(hv_cpus[i].fast_irr_prio, 0u, __ATOMIC_SEQ_CST);
        }
        if (hv_cpus[i].fast_host_irr) {
            memset(hv_cpus[i].fast_host_irr, 0, 8 * sizeof(uint32_t));
        }
        if (hv_cpus[i].fast_irr) {
            memset(hv_cpus[i].fast_irr, 0, 8 * sizeof(uint32_t));
        }
        if (hv_cpus[i].host_auto_eoi) {
            memset(hv_cpus[i].host_auto_eoi, 0, 8 * sizeof(uint32_t));
        }
        if (hv_cpus[i].auto_eoi) {
            memset(hv_cpus[i].auto_eoi, 0, 8 * sizeof(uint32_t));
        }
        if (hv_cpus[i].cs) {
            APICCommonState *apic = X86_CPU(hv_cpus[i].cs)->apic_state;
            if (apic && apic->hvdbt_tpr) {
                qatomic_set(apic->hvdbt_tpr, 0);
            }
            if (apic && apic->hvdbt_irr_prio) {
                qatomic_set(apic->hvdbt_irr_prio, 0);
            }
        }
    }
    qatomic_set(&hv_no_tcg_halting, false);
}

static bool hvdbt_create(CPUState *cs)
{
    HV(cs)->cs = cs;
    hvdbt_hlt_init_cpu(HV(cs));
    hvdbt_set_qos(cs);
    MachineState *ms = current_machine;
    X86MachineState *x86ms = X86_MACHINE(ms);
    CPUX86State *env = cpu_env(cs);
    const char *tally = hvdbt_tally_path();

    if (x86ms->above_4g_mem_size && x86ms->above_4g_mem_start != HIGH_RAM) {
        error_report("hvdbt: RAM above 4 GB starts at 0x%" PRIx64 ": staying on TCG", x86ms->above_4g_mem_start);
        return false;
    }
    const char *precise_env = getenv("LC_HVDBT_PRECISE_FLAGS");
    const char *fast_env = getenv("LC_HVDBT_FAST_FLAGS");
    bool precise_flags = (precise_env && precise_env[0] && strcmp(precise_env, "0") != 0) ||
                         (fast_env && strcmp(fast_env, "0") == 0);
    uint32_t x87_mode = ENGINE_X87_MODE_DEFAULT;
    const char *x87_env = getenv("VAG_X87_MODE");
    if (x87_env && x87_env[0]) {
        if (strcmp(x87_env, "accurate") == 0) {
            x87_mode = ENGINE_X87_MODE_ACCURATE;
        } else if (strcmp(x87_env, "balanced") == 0) {
            x87_mode = ENGINE_X87_MODE_BALANCED;
        } else if (strcmp(x87_env, "fast") == 0) {
            x87_mode = ENGINE_X87_MODE_FAST;
        }
    }
    EngineConfig config = {
        .ram_bytes = ms->ram_size,
        .ram_host = memory_region_get_ram_ptr(ms->ram),
        .ram_below_4g = x86ms->above_4g_mem_size ? x86ms->below_4g_mem_size : 0,
        .kernel_model = true,
        .precise_flags = precise_flags,
        .tso = !getenv("LC_HVDBT_NO_TSO"),
        .tzcnt_lzcnt = (env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_BMI1) && (env->features[FEAT_8000_0001_ECX] & CPUID_EXT3_ABM),
        .hybrid = true,
        .x87_mode = x87_mode,
    };
    EngineMachineOps ops;
    hvdbt_set_ops(&ops, cs);
    EngineHandle *engine = engine_create(&config, &ops);
    if (!engine) {
        error_report("hvdbt: the engine would not start: staying on TCG");
        return false;
    }
    engine_prepare_count(engine, ms->smp.max_cpus); /* before it runs: the monitor's lock turns on from this */
    hv.ram_base = memory_region_get_ram_addr(ms->ram);
    hv.ram_bytes = ms->ram_size;
    hv.below_4g = x86ms->above_4g_mem_size ? x86ms->below_4g_mem_size : ms->ram_size;
    hv.vmport_present = object_resolve_path_type("", "vmport", NULL) != NULL;
    HV(cs)->protect_all = true;
    HV(cs)->engine = engine;

    /* shortcut: the memory map as it stands at hand-off. A BAR or PAM change after this isn't seen; a low-RAM remap would need a MemoryListener. */
    WITH_RCU_READ_LOCK_GUARD() {
        flatview_for_each_range(address_space_to_flatview(&address_space_memory), hvdbt_mark_device, engine);
    }
    qemu_register_reset(hvdbt_reset, NULL);
    qemu_add_vm_change_state_handler(hvdbt_vm_state_change, NULL);
    {
        uint32_t *seq = NULL;
        engine_hpet_fast_ptrs(engine, &seq, &hv.hpet_enabled, &hv.hpet_offset_ns,
                              &hv.hpet_expire_ns, &hv.hpet_floor_tick);
        __atomic_store_n(&hv.hpet_seq, seq, __ATOMIC_RELEASE);
    }
    {
        uint32_t *seq = NULL;
        engine_pmtmr_fast_ptrs(engine, &seq, &hv.pmtmr_port, &hv.pmtmr_offset_ns,
                               &hv.pmtmr_expire_ns, &hv.pmtmr_floor_tick);
        __atomic_store_n(&hv.pmtmr_seq, seq, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&hv.engine, engine, __ATOMIC_RELEASE);
    if (!getenv("LC_HVDBT_NO_DIRECT")) {
        BQL_LOCK_GUARD();
        memory_listener_register(&hvdbt_direct_listener, &address_space_memory);
    }
    if (tally) {
        engine_tally_start(engine, tally);
    }
    if (tally || hvdbt_tcg_stats_enabled() || hvdbt_no_tcg_mode() != HVDBT_NO_TCG_OFF) {
        atexit(hvdbt_write_tally_at_exit);
    }
    if (hvdbt_no_tcg_mode() != HVDBT_NO_TCG_OFF) {
        const char *log_path = getenv("LC_HVDBT_NO_TCG_LOG");
        if (log_path && log_path[0] && !hv.no_tcg_log) {
            hv.no_tcg_log = fopen(log_path, "w");
            if (!hv.no_tcg_log) {
                warn_report("hvdbt: failed to open LC_HVDBT_NO_TCG_LOG='%s': %s",
                            log_path, strerror(errno));
            }
        }
        info_report("hvdbt: LC_HVDBT_NO_TCG=%s active%s%s",
                    hvdbt_no_tcg_mode_name(hvdbt_no_tcg_mode()),
                    hv.no_tcg_log ? " log=" : "",
                    hv.no_tcg_log ? log_path : "");
    }
    hvdbt_find_kernel(cs);
    if (getenv("LC_HVDBT_KERNEL")) {
        hvdbt_dump_kernel(cs, getenv("LC_HVDBT_KERNEL"));
    }
    if (getenv("VIM_HYBRID_WATCHDOG")) {
        QemuThread watchdog;
        qemu_thread_create(&watchdog, "hvdbt-watchdog", hvdbt_watchdog, cs, QEMU_THREAD_DETACHED);
    }
    if (!cs->cpu_index && !hv.bootprof && getenv("LC_HVDBT_BOOTPROF")) {
        hv.bootprof = fopen(getenv("LC_HVDBT_BOOTPROF"), "w");
        if (hv.bootprof) {
            fprintf(hv.bootprof, "sec,cpu,cpl,hlt,cr3,module\n");
            fflush(hv.bootprof);
            QemuThread bp;
            qemu_thread_create(&bp, "hvdbt-bootprof", hvdbt_bootprof_thread, cs, QEMU_THREAD_DETACHED);
        }
    }
    info_report("hvdbt: the engine takes over at rip 0x%" PRIx64
                ", cr3 0x%" PRIx64 ", x87=%s", (uint64_t)env->eip,
                (uint64_t)env->cr[3], x87_mode == ENGINE_X87_MODE_FAST ? "fast" :
                x87_mode == ENGINE_X87_MODE_ACCURATE ? "accurate" : "balanced");
    return true;
}

/* Another vCPU joins the VM on its own thread, as HVF requires. The first made it and said how many there would be. */
static bool hvdbt_create_secondary(CPUState *cs)
{
    HV(cs)->cs = cs;
    hvdbt_hlt_init_cpu(HV(cs));
    hvdbt_set_qos(cs);
    const char *tally = hvdbt_tally_path();
    EngineMachineOps ops;

    hvdbt_set_ops(&ops, cs);
    HvCpu *cpu = HV(cs);
    cpu->engine = engine_create_secondary(hv.engine, cs->cpu_index, &ops);
    if (!cpu->engine) {
        error_report("hvdbt: vCPU %d would not join the engine", cs->cpu_index);
        return false;
    }
    cpu->protect_all = true;
    if (tally) {
        g_autofree char *path = g_strdup_printf("%s.cpu%d", tally, cs->cpu_index);
        engine_tally_start(cpu->engine, path);
    }
    if (getenv("VIM_HYBRID_WATCHDOG")) {
        QemuThread watchdog;
        qemu_thread_create(&watchdog, "hvdbt-watchdog", hvdbt_watchdog, cs, QEMU_THREAD_DETACHED);
    }
    if (!cs->cpu_index && !hv.bootprof && getenv("LC_HVDBT_BOOTPROF")) {
        hv.bootprof = fopen(getenv("LC_HVDBT_BOOTPROF"), "w");
        if (hv.bootprof) {
            fprintf(hv.bootprof, "sec,cpu,cpl,hlt,cr3,module\n");
            fflush(hv.bootprof);
            QemuThread bp;
            qemu_thread_create(&bp, "hvdbt-bootprof", hvdbt_bootprof_thread, cs, QEMU_THREAD_DETACHED);
        }
    }
    info_report("hvdbt: vCPU %d joins at rip 0x%" PRIx64, cs->cpu_index, (uint64_t)cpu_env(cs)->eip);
    return true;
}

/* A secondary processor can still have the firmware's stack and descriptor
 * tables even after enabling paging. Wait for the kernel to install the AP's
 * own state. Vista may set OSFXSR before MCE during this transition. */
static bool hvdbt_ap_state_live(CPUX86State *env)
{
    if (!(env->hflags & HF_LMA_MASK)) {
        return (uint32_t)env->regs[R_ESP] >= 0x80000000u &&
               (uint32_t)env->idt.base >= 0x80000000u &&
               (uint32_t)env->gdt.base >= 0x80000000u;
    }
    const uint64_t kernel_min = 0xffff800000000000ULL;
    return env->regs[R_ESP] >= kernel_min &&
           env->idt.base >= kernel_min && env->gdt.base >= kernel_min &&
           (env->cr[4] & (CR4_MCE_MASK | CR4_OSFXSR_MASK));
}

static bool hvdbt_has_active_debugger(CPUState *cs)
{
    CPUX86State *env = cpu_env(cs);
    if (cpu_single_stepping(cs) || !QTAILQ_EMPTY(&cs->watchpoints) ||
        (env->hflags & HF_IOBPT_MASK)) {
        return true;
    }
    if (QTAILQ_EMPTY(&cs->breakpoints)) {
        return false;
    }
    bool lma = !!(env->hflags & HF_LMA_MASK);
    CPUBreakpoint *bp;
    QTAILQ_FOREACH(bp, &cs->breakpoints, entry) {
        if (!(bp->flags & BP_CPU)) {
            return true; /* GDB or non-CPU breakpoint always stays on TCG */
        }
        /* Guest DR0..3 execution breakpoint: only refuse HVDBT if the target page
         * is mapped in the current page tables (Windows XP WPA sets DR7=0x555 with
         * unmapped null-page values in DR0..3). */
        vaddr va = lma ? bp->pc : (uint32_t)bp->pc;
        TranslateForDebugResult page;
        if (cpu_translate_for_debug(cs, va & TARGET_PAGE_MASK, &page)) {
            return true;
        }
    }
    return false;
}

static bool hvdbt_want_engine(CPUState *cs, vaddr pc, uint32_t flags)
{
    /* Do not mix extra untracked TCG CPUs with the bounded engine arrays. */
    if (cs->cpu_index >= HVDBT_MAX_CPUS || current_machine->smp.max_cpus > HVDBT_MAX_CPUS) {
        return false;
    }
    CPUX86State *env = cpu_env(cs);
    HvCpu *cpu = HV(cs);
    bool ok;

    if (cpu->pending_ud) {
        /* Wait for hvdbt_deliver_pending_irq() to inject #UD inside cpu_handle_interrupt(). */
        return false;
    }
    if (unlikely(qatomic_read(&hv_no_tcg_halting))) {
        /* Peer vCPU froze the VM under LC_HVDBT_NO_TCG; bounce to hvdbt_run() without executing TCG. */
        return true;
    }
    if (hv.dead) {
        return false;
    }
    /*
     * Firmware early PCI enumeration runs on TCG. Once vga.vram is mapped at its PCI BAR (TianoCore ready),
     * allow early 64-bit handoff (bootmgfw.efi / winload.efi). For legacy 32-bit protected mode (Windows XP),
     * wait for high-half kernel entry (>= 0x80000000) so NTLDR/SETUPLDR's BIOS INT 13h real-mode switching
     * stays in TCG instead of thrashing HVDBT<->TCG; once handed off, 32-bit user space runs in HVDBT too.
     */
    bool legacy32_enabled = hvdbt_legacy32_enabled();
    bool legacy32_paged = !(flags & HF_LMA_MASK) &&
                          (env->cr[0] & CR0_PE_MASK) &&
                          (env->cr[0] & CR0_PG_MASK);
    bool early_ready = (int64_t)pc < 0 ||
                       ((flags & HF_CS64_MASK) && hvdbt_vga_bar_ready()) ||
                       (legacy32_enabled && legacy32_paged && (uint32_t)pc >= 0x80000000u);
    if (!cpu->engine && (!early_ready || (cs->cpu_index && !__atomic_load_n(&hv.engine, __ATOMIC_ACQUIRE)))) {
        cpu->tcg_ran = true;
        return false;
    }
    if (cs->cpu_index && (hv.ap_tcg ||
            ((!cpu->engine || cpu->until_kernel) && !hvdbt_ap_state_live(env)))) {
        const char *why = hv.ap_tcg ? "ENGINE_AP_TCG" : "AP state not live";
        if (strcmp(cpu->refused, why)) {
            pstrcpy(cpu->refused, sizeof(cpu->refused), why);
            info_report("hvdbt: vCPU %d stays on TCG (%s), rsp 0x%" PRIx64
                        ", cr3 0x%" PRIx64 ", cr4 0x%" PRIx64, cs->cpu_index,
                        why, (uint64_t)env->regs[R_ESP], (uint64_t)env->cr[3],
                        (uint64_t)env->cr[4]);
        }
        cpu->tcg_ran = true;
        return false;
    }
    if (cpu->until_kernel) {
        if (!early_ready) {
            cpu->tcg_ran = true;
            return false;
        }
        cpu->until_kernel = false;
    }
    if (current_machine->smp.max_cpus > HVDBT_MAX_CPUS || !qemu_tcg_mttcg_enabled()) {
        error_report("hvdbt: needs at most %d vCPUs and -accel tcg,thread=multi", HVDBT_MAX_CPUS);
        exit(EXIT_FAILURE);
    }
    char why[sizeof cpu->refused];
    bool guarded_transition = false;
    why[0] = 0;
    if (flags & HF_INHIBIT_IRQ_MASK) {
        /* The input ABI contains RFLAGS but not TCG's one-instruction
         * interrupt shadow. Finish the protected instruction in TCG
         * rather than admitting IRQs early on return to the engine. */
        snprintf(why, sizeof why, "refused: interrupt shadow");
        guarded_transition = true;
    } else if (!(flags & HF_CS64_MASK)) {
        const SegmentCache *cseg = &env->segs[R_CS], *sseg = &env->segs[R_SS];
        if (!(flags & HF_LMA_MASK) && !legacy32_enabled) {
            snprintf(why, sizeof why, "refused: not in long mode");
        } else if (!(flags & HF_LMA_MASK) &&
                   (!(env->cr[0] & CR0_PE_MASK) || !(env->cr[0] & CR0_PG_MASK))) {
            snprintf(why, sizeof why, "refused: unpaged or real mode");
        } else if ((flags & VM_MASK) || (env->eflags & VM_MASK)) {
            snprintf(why, sizeof why, "refused: VM86 mode");
        } else if (!(flags & HF_CS32_MASK) || !(flags & HF_SS32_MASK)) {
            snprintf(why, sizeof why, "refused: 16-bit code or stack");
            guarded_transition = (flags & HF_CS32_MASK) && !(flags & HF_CPL_MASK);
        } else if ((flags & HF_CPL_MASK) != 0 && (flags & HF_CPL_MASK) != 3) {
            snprintf(why, sizeof why, "refused: compatibility mode in ring 1 or 2");
        } else if (cseg->base || cseg->limit != 0xffffffff || sseg->base || sseg->limit != 0xffffffff || (sseg->flags & DESC_E_MASK) ||
                   engine_compat_segments_bad(hvdbt_seg_bad(env), flags & HF_CPL_MASK)) {
            snprintf(why, sizeof why, "refused: compatibility mode, non-flat segments");
            guarded_transition = true;
        }
    }
    if (why[0]) {
        /* said above */
    } else if (flags & HF_SMM_MASK) {
        snprintf(why, sizeof why, "refused: SMM");
    } else if (flags & TF_MASK) {
        snprintf(why, sizeof why, "refused: TF set");
    } else if (env->cr[4] & ~ENGINE_CR4) {
        snprintf(why, sizeof why, "refused: CR4 bits 0x%" PRIx64, (uint64_t)env->cr[4] & ~ENGINE_CR4);
    } else if ((env->mxcsr & 0x1F80) != 0x1F80) {
        snprintf(why, sizeof why, "refused: unmasked SSE exceptions");
    } else if (hvdbt_has_active_debugger(cs)) {
        snprintf(why, sizeof why, "refused: debugger attached");
    }
    ok = !why[0];
    bool skip_dup_refused = cpu->no_tcg_skip_dup_refused;
    cpu->no_tcg_skip_dup_refused = false;
    if (!ok && cpu->engine && !cpu->until_kernel) {
        HvdbtNoTcgMode ntm = hvdbt_no_tcg_mode();
        int cpl = (int)(flags & HF_CPL_MASK);
        if (hvdbt_no_tcg_matches_cpl(ntm, cpl)) {
            if (hvdbt_no_tcg_is_blocking(ntm)) {
                /* Do NOT acquire BQL or call vm_stop() inside tcg_cpu_exec().
                 * Bounce straight to hvdbt_run() (0 TCG instructions executed)
                 * where BQL is held and cpu_exec_end() has run. */
                cpu->no_tcg_tripped = true;
                snprintf(cpu->no_tcg_reason, sizeof(cpu->no_tcg_reason), "%s", why);
                return true;
            }
            if (!skip_dup_refused) {
                hvdbt_no_tcg_record_and_log(cs, "refused", why, 0, 0, 0, false);
            }
        }
    }
    if (!ok) {
        /* i386 XNU's copyin/out and user-space selector changes can both
         * leave the engine's flat segment model. TCG must implement those
         * semantics, but it need not leave ordinary unguarded blocks behind.
         * The existing hand-off guard
         * validates actual decoded bytes before every unchained execution.
         * Keep this ownership through the temporary state, then return to
         * the engine without a global TB flush/exclusive stop on every copy. */
        if (cpu->engine && guarded_transition) {
            if (!cpu->transition_guard) {
                cpu->no_tcg_skip_dup_refused = true;
            }
            cpu->transition_guard = true;
        }
        if (!cpu->transition_guard) {
            cpu->tcg_ran = true;
        }
    }
    if (strcmp(why, cpu->refused)) { /* on a change only: this runs at each TB miss while on TCG */
        strcpy(cpu->refused, why);
        if (!ok && cpu->engine) {
            engine_tally_refused(cpu->engine, why);
        }
    }
    return ok;
}

static void hvdbt_finish(CPUState *cs)
{
    qatomic_set(&cs->hvdbt_active, false);
    hv.dead = true;
    cpu_dump_state(cs, stderr, CPU_DUMP_CODE | CPU_DUMP_CCOP);
    hvdbt_write_tally_at_exit();
    vm_stop(RUN_STATE_INTERNAL_ERROR);
}

static unsigned hvdbt_adaptive_quota(uint8_t step)
{
    static const unsigned quotas[5] = {
        HVDBT_FALLBACK_STEP_0,
        HVDBT_FALLBACK_STEP_1,
        HVDBT_FALLBACK_STEP_2,
        HVDBT_FALLBACK_STEP_3,
        HVDBT_FALLBACK_HARD_MAX,
    };
    unsigned max_q = hvdbt_max_tcg_quantum();
    unsigned q = quotas[step < 5 ? step : 4];
    return MIN(q, max_q);
}

/* Side-effect-free read of guest instruction bytes across up to two RAM pages. */
static size_t hvdbt_read_guest_code(CPUState *cs, vaddr pc, uint8_t *out, size_t max_len)
{
    if (!current_machine || !current_machine->ram || hv.ram_bytes == 0) {
        return 0;
    }
    CPUX86State *env = cpu_env(cs);
    bool lma = !!(env->hflags & HF_LMA_MASK);
    uint8_t *ram = memory_region_get_ram_ptr(current_machine->ram);
    size_t got = 0;

    while (got < max_len) {
        vaddr va = lma ? (pc + got) : (uint32_t)(pc + got);
        TranslateForDebugResult page;
        if (!cpu_translate_for_debug(cs, va & TARGET_PAGE_MASK, &page)) {
            break;
        }
        if (page.physaddr < HIGH_RAM && page.physaddr >= hv.below_4g) {
            break;
        }
        uint64_t off = page.physaddr >= HIGH_RAM
            ? page.physaddr - HIGH_RAM + hv.below_4g
            : page.physaddr;
        if (off >= hv.ram_bytes) {
            break;
        }
        size_t page_off = (size_t)(va & ~TARGET_PAGE_MASK);
        if (off + page_off >= hv.ram_bytes) {
            break;
        }
        size_t chunk = MIN(max_len - got, (size_t)TARGET_PAGE_SIZE - page_off);
        if (off + page_off + chunk > hv.ram_bytes) {
            chunk = (size_t)(hv.ram_bytes - (off + page_off));
        }
        memcpy(out + got, ram + off + page_off, chunk);
        got += chunk;
    }
    return got;
}

/* Hard privilege/address-space circuit breaker invoked from TCG helpers
 * (syscall/sysenter/sysret/sysexit/int/iret/CR3 switch). */
static void hvdbt_trip_fallback(CPUState *cs)
{
    if (cs->cpu_index >= HVDBT_MAX_CPUS || hvdbt_legacy_tcg_quantum()) {
        return;
    }
    HvCpu *cpu = HV(cs);
    if (cpu->fallback_quantum) {
        if (cpu->fallback_left > 0) {
            cpu->stat_priv_circuit_breaks++;
            if (cpu->fallback_left > 1) {
                cpu->stat_tcg_insns_saved_est += cpu->fallback_left;
            }
        }
        cpu->fallback_left = 0;
        cpu->fallback_step = 0;
        cpu->fallback_last_ext_ns = 0;
        cpu->fallback_hard_tripped = true;
    }
}

/* Keep the soft TLB and compiled blocks while TCG owns dense unimplemented work.
 * Every block remains guarded and unchained, even across exceptions or a
 * temporary state the engine cannot accept. Privilege/CR3/EFER/mode boundaries
 * hard-trip any extended quota immediately back to HVDBT. */
static uint32_t hvdbt_select_cflags(CPUState *cs, vaddr pc, uint32_t flags,
                                   uint32_t cflags, bool exact, bool *handoff)
{
    if (cs->cpu_index >= HVDBT_MAX_CPUS) {
        return cflags;
    }
    HvCpu *cpu = HV(cs);
    if (unlikely(qatomic_read(&hv_no_tcg_halting))) {
        cpu->fallback_left = 0;
        *handoff = true;
        return cflags;
    }
    HvdbtNoTcgMode ntm = hvdbt_no_tcg_mode();
    if (unlikely(hvdbt_no_tcg_is_blocking(ntm) && cpu->engine &&
                 !cpu->until_kernel && !cpu->pending_ud)) {
        int cur_cpl = (int)(flags & HF_CPL_MASK);
        if (hvdbt_no_tcg_matches_cpl(ntm, cur_cpl)) {
            /* Enforce blocking no-TCG before ANY cached TB, exact cflags, or
             * legacy fallback quota can execute a TCG instruction. */
            cpu->fallback_left = 0;
            cpu->fallback_quantum = false;
            if (hvdbt_want_engine(cs, pc, flags)) {
                *handoff = true;
                return cflags;
            }
        } else {
            /* Running in an allowed ring (e.g. CPL=0 under user mode):
             * disable TB chaining so ring transitions re-enter select_cflags. */
            cflags |= CF_NO_GOTO_TB | CF_NO_GOTO_PTR;
        }
    }
    if (unlikely(hv.ap_tcg && cs->cpu_index &&
                 __atomic_load_n(&hv.engine, __ATOMIC_ACQUIRE))) {
        /* The bootstrap CPU's engine stores bypass TCG invalidation.
         * Validate the AP's cached bytes on every normal TB entry. */
        hvdbt_prepare_tcg(cs);
        if (exact) {
            return cflags;
        }
        unsigned count = cflags & CF_COUNT_MASK;
        return (cflags & ~CF_COUNT_MASK) | CF_HANDOFF_GUARD |
               CF_NO_GOTO_TB | CF_NO_GOTO_PTR | (count ? count : 256);
    }
    bool boundary_refused = false;
    if (cpu->boundary_return && !exact) {
        /* A normal interrupt or VM stop need not send us through TB lookup.
         * Keep this armed if queued work aborts hvdbt_run before entry. */
        if (hvdbt_want_engine(cs, pc, flags)) {
            *handoff = true;
            return cflags;
        }
        cpu->boundary_return = false;
        boundary_refused = true;
    }
    if (!cpu->fallback_quantum && !cpu->transition_guard) {
        hvdbt_prepare_tcg(cs);
        return cflags;
    }
    bool legacy = hvdbt_legacy_tcg_quantum();
    bool tripped_now = false;
    if (!legacy && cpu->fallback_quantum && cpu->fallback_left > 0 && !exact) {
        CPUX86State *env = cpu_env(cs);
        uint64_t cur_cr3 = (flags & HF_LMA_MASK) ? env->cr[3] : (uint32_t)env->cr[3];
        uint8_t cur_cpl = (uint8_t)(flags & HF_CPL_MASK);
        uint32_t cur_mode = flags & HVDBT_FALLBACK_MODE_MASK;
        bool trip = cpu->fallback_hard_tripped ||
            cur_cr3 != cpu->fallback_entry_cr3 ||
            cur_cpl != cpu->fallback_entry_cpl ||
            env->efer != cpu->fallback_entry_efer ||
            cur_mode != cpu->fallback_entry_mode;
        if (!trip) {
            uint8_t peek[16];
            size_t got = hvdbt_read_guest_code(cs, pc, peek, sizeof(peek));
            if (got > 0 &&
                engine_is_priv_boundary_insn(pc, peek, got,
                                             (int)cur_cpl,
                                             !(flags & HF_CS64_MASK))) {
                trip = true;
            }
        }
        if (trip) {
            if (!cpu->fallback_hard_tripped) {
                cpu->stat_priv_circuit_breaks++;
                cpu->stat_tcg_insns_saved_est += cpu->fallback_left;
            }
            cpu->fallback_left = 0;
            cpu->fallback_step = 0;
            cpu->fallback_last_ext_ns = 0;
            cpu->fallback_hard_tripped = false;
            tripped_now = true;
        }
    }
    if (!boundary_refused && (cpu->transition_guard || !cpu->fallback_left) &&
        !exact) {
        if (hvdbt_want_engine(cs, pc, flags)) {
            /* Keep the request armed until hvdbt_run actually enters the
             * engine; pending work can make it return without running. */
            *handoff = true;
            return cflags;
        }
        if (!cpu->transition_guard) {
            if (legacy) {
                cpu->fallback_left = HVDBT_FALLBACK_LEGACY_QUOTA;
            } else if (cpu->fallback_isolated) {
                cpu->fallback_quantum = false;
                cpu->fallback_isolated = false;
                cpu->fallback_left = 0;
                cpu->fallback_hard_tripped = false;
                hvdbt_prepare_tcg(cs);
                return cflags;
            } else {
                bool was_tripped = tripped_now || cpu->fallback_hard_tripped;
                if (!was_tripped && cpu->fallback_step < 4) {
                    cpu->fallback_step++;
                } else if (was_tripped) {
                    cpu->fallback_step = 1;
                }
                cpu->fallback_left = hvdbt_adaptive_quota(cpu->fallback_step);
                CPUX86State *env = cpu_env(cs);
                cpu->fallback_entry_cr3 = (flags & HF_LMA_MASK) ? env->cr[3] : (uint32_t)env->cr[3];
                cpu->fallback_entry_cpl = (uint8_t)(flags & HF_CPL_MASK);
                cpu->fallback_entry_efer = env->efer;
                cpu->fallback_entry_mode = flags & HVDBT_FALLBACK_MODE_MASK;
                cpu->fallback_hard_tripped = false;
            }
        }
    }
    unsigned count = cflags & CF_COUNT_MASK;
    if (!count) {
        count = (cpu->fallback_quantum && cpu->fallback_left > 0)
            ? MIN(cpu->fallback_left, 256u) : 256u;
    }
    hvdbt_prepare_tcg(cs);
    return (cflags & ~CF_COUNT_MASK) | CF_HANDOFF_GUARD |
        CF_NO_GOTO_TB | CF_NO_GOTO_PTR | count;
}

static void hvdbt_completed_tb(CPUState *cs, unsigned instructions)
{
    if (cs->cpu_index < HVDBT_MAX_CPUS) {
        HvCpu *cpu = HV(cs);
        cpu->stat_tcg_tb_execs++;
        cpu->stat_tcg_insns_exec += instructions;
        if (cpu->fallback_quantum) {
            cpu->fallback_left -= MIN(cpu->fallback_left, instructions);
        }
    }
}

/* Run the unsupported instruction without an interrupt ahead of it.
 * Use CEngine's x86 decoder to look ahead up to 8 instructions (stopping at
 * branches/ret/syscall/priv boundaries): isolated unsupported instructions
 * (even inside large hot loops!) get fallback_left = 1 for immediate HVDBT
 * re-entry, while confirmed dense unsupported clusters or tight loops
 * (backedge within lookahead) escalate progressively 1 -> 32 -> 256 -> 2048
 * (capped by LC_HVDBT_MAX_TCG_QUANTUM; legacy 65536 via LC_HVDBT_LEGACY_TCG_QUANTUM=1). */
static void hvdbt_prepare_step(CPUState *cs)
{
    CPUX86State *env = cpu_env(cs);
    HvCpu *cpu = HV(cs);
    unsigned instructions = 1;
    bool lma = !!(env->hflags & HF_LMA_MASK);
    bool allow_extend = !(env->hflags & HF_INHIBIT_IRQ_MASK) &&
        (env->cr[0] & CR0_PG_MASK) &&
        (lma || (env->cr[0] & CR0_PE_MASK)) &&
        ((env->hflags & HF_CS64_MASK) || (env->hflags & HF_CS32_MASK));

    hvdbt_flush_stale_tlb(cs);
    cpu->stat_fallbacks++;
    cpu->fallback_quantum = false;
    cpu->fallback_isolated = false;
    cpu->fallback_left = 0;
    cpu->fallback_hard_tripped = false;

    if (allow_extend) {
        uint8_t buf[144];
        vaddr pc = lma ? env->eip : (uint32_t)env->eip;
        size_t got = hvdbt_read_guest_code(cs, pc, buf, sizeof(buf));
        int cpl = (int)(env->hflags & HF_CPL_MASK);
        bool compat = !(env->hflags & HF_CS64_MASK);
        EngineFallbackProbe probe = { 0 };

        if (got) {
            engine_probe_fallback_lookahead(pc, buf, got, cpl, compat,
                                            HVDBT_FALLBACK_LOOKAHEAD_INSNS, &probe);
        }

        if (probe.current_decoded && !probe.current_is_priv_or_io) {
            uint64_t rip = pc;
            uint64_t cr3 = lma ? env->cr[3] : (uint32_t)env->cr[3];

            if (hvdbt_legacy_tcg_quantum()) {
                cpu->fallback_quantum = true;
                cpu->fallback_isolated = false;
                cpu->fallback_left = HVDBT_FALLBACK_LEGACY_QUOTA;
                instructions = 256u;
            } else {
                int64_t now_ns = g_get_monotonic_time() * 1000LL;
                bool consecutive_unimpl = probe.lookahead_unsupported > 0;
                bool tight_loop = probe.tight_loop_backedge;

                if (consecutive_unimpl) {
                    cpu->stat_lookahead_dense++;
                }
                if (tight_loop) {
                    cpu->stat_lookahead_tight_loop++;
                }

                if (!consecutive_unimpl && !tight_loop) {
                    /* Isolated unsupported op followed by natively supported HVDBT
                     * instructions: run ONLY this 1 op in TCG and return immediately. */
                    cpu->fallback_quantum = true;
                    cpu->fallback_isolated = true;
                    cpu->fallback_left = 1;
                    cpu->fallback_step = 0;
                    cpu->fallback_last_ext_ns = 0;
                    instructions = 1;
                    cpu->stat_lookahead_single++;
                    cpu->stat_tcg_insns_saved_est += hvdbt_max_tcg_quantum() - 1;
                } else {
                    bool same_rip_repeat = false;
                    uint8_t repeat_streak = 0;
                    int match = -1;

                    for (int i = 0; i < HVDBT_FALLBACK_REPEAT_SLOTS; i++) {
                        if (cpu->fallback_hist[i].rip == rip &&
                            cpu->fallback_hist[i].cr3 == cr3 &&
                            cpu->fallback_hist[i].last_ns != 0) {
                            match = i;
                            break;
                        }
                    }
                    if (match >= 0) {
                        if (now_ns - cpu->fallback_hist[match].last_ns <=
                            HVDBT_FALLBACK_REPEAT_WINDOW_NS) {
                            same_rip_repeat = true;
                            if (cpu->fallback_hist[match].streak < 4) {
                                cpu->fallback_hist[match].streak++;
                            }
                            repeat_streak = cpu->fallback_hist[match].streak;
                        } else {
                            cpu->fallback_hist[match].streak = 0;
                        }
                        cpu->fallback_hist[match].last_ns = now_ns;
                    } else {
                        int slot = cpu->fallback_hist_next++ & (HVDBT_FALLBACK_REPEAT_SLOTS - 1);
                        cpu->fallback_hist[slot].rip = rip;
                        cpu->fallback_hist[slot].cr3 = cr3;
                        cpu->fallback_hist[slot].last_ns = now_ns;
                        cpu->fallback_hist[slot].streak = 0;
                    }

                    uint8_t step = 0;
                    if (consecutive_unimpl) {
                        if (cpu->fallback_last_ext_ns != 0 &&
                            now_ns - cpu->fallback_last_ext_ns <=
                                HVDBT_FALLBACK_REPEAT_WINDOW_NS) {
                            step = cpu->fallback_step < 4 ? (uint8_t)(cpu->fallback_step + 1) : 4;
                        } else {
                            step = 1;
                        }
                    }
                    if (same_rip_repeat && repeat_streak > 0) {
                        uint8_t rep_step = (uint8_t)MIN(repeat_streak, 4);
                        if (!consecutive_unimpl || rep_step > step) {
                            step = rep_step;
                        }
                    }

                    unsigned quota = hvdbt_adaptive_quota(step);
                    cpu->fallback_quantum = true;
                    cpu->fallback_isolated = (quota <= 1);
                    cpu->fallback_step = step;
                    cpu->fallback_left = quota;
                    cpu->fallback_last_ext_ns = quota > 1 ? now_ns : 0;
                    instructions = MIN(quota, 256u);
                    if (quota <= 1) {
                        cpu->stat_lookahead_single++;
                    } else {
                        cpu->stat_adaptive_stepups++;
                    }
                }
            }
            cpu->fallback_entry_cr3 = cr3;
            cpu->fallback_entry_cpl = (uint8_t)cpl;
            cpu->fallback_entry_efer = env->efer;
            cpu->fallback_entry_mode = env->hflags & HVDBT_FALLBACK_MODE_MASK;
        }
    }
    /* A cached fallback is checked against the bytes actually decoded for
     * that TB before every execution. It is never chained or entered as a
     * normal TCG block, even if another CPU compiles the same address. */
    cs->cflags_next_tb = (cs->tcg_cflags & ~CF_COUNT_MASK) | CF_NOIRQ |
        CF_NO_GOTO_TB | CF_NO_GOTO_PTR | CF_HANDOFF_GUARD | instructions;
}

static void hvdbt_vmport_hb_note_gpa(void *opaque, hwaddr gpa, uint64_t len)
{
    (void)opaque;
    EngineHandle *engine = __atomic_load_n(&hv.engine, __ATOMIC_ACQUIRE);
    if (engine && len > 0) {
        engine_note_write(engine, gpa, len);
    }
}

/* Accelerate VMware GuestRPC high-bandwidth backdoor REP INSB (F3 6C) / REP OUTSB (F3 6E) on port 0x5659
 * with page-granularity direct host-RAM memcpy instead of falling back to TCG 1-byte-per-BQL-lock loops. */
static bool hvdbt_try_vmport_hb_bulk(CPUState *cs)
{
    if (!hv.vmport_present) {
        return false;
    }
    CPUX86State *env = cpu_env(cs);
    if ((env->regs[R_EDX] & 0xffffu) != 0x5659u ||
        (uint32_t)env->regs[R_EAX] != 0x564D5868u ||
        (env->regs[R_EBX] & 0xffffu) != 0u ||
        (env->eflags & DF_MASK) != 0u) {
        return false;
    }
    uint8_t code[2] = { 0, 0 };
    if (cpu_memory_rw_debug(cs, env->eip, code, 2, false) != 0 ||
        code[0] != 0xf3u || (code[1] != 0x6cu && code[1] != 0x6eu)) {
        return false;
    }
    bool is_write = (code[1] == 0x6eu);
    if (env->segs[is_write ? R_DS : R_ES].base != 0) {
        return false;
    }
    bool is_64 = (env->hflags & HF_CS64_MASK) != 0;
    uint64_t cnt = is_64 ? env->regs[R_ECX] : (uint32_t)env->regs[R_ECX];
    if (cnt == 0) {
        env->eip += 2;
        return true;
    }
    int ptr_reg = is_write ? R_ESI : R_EDI;
    uint64_t addr = is_64 ? env->regs[ptr_reg] : (uint32_t)env->regs[ptr_reg];
    uint64_t copied = 0;
    if (!vmport_hb_bulk_transfer(cs, is_write, addr, cnt, &copied,
                                 hvdbt_vmport_hb_note_gpa, NULL)) {
        return false;
    }
    uint64_t new_ptr = addr + copied;
    uint64_t new_cnt = cnt - copied;
    env->regs[ptr_reg] = is_64 ? new_ptr : (uint32_t)new_ptr;
    env->regs[R_ECX] = is_64 ? new_cnt : (uint32_t)new_cnt;
    if (new_cnt == 0) {
        env->eip += 2;
        return true;
    }
    /* Partial transfer stopped at an unmapped/RO page boundary: leave EIP on F3 6C/6E
     * so TCG executes the faulting byte and delivers the architectural #PF. */
    return false;
}

static void hvdbt_run(CPUState *cs)
{
    HvCpu *cpu = HV(cs);
    EngineRunResult result;

    if (!cpu->engine && !(hv.engine ? hvdbt_create_secondary(cs) : hvdbt_create(cs))) {
        hv.dead = true;
        return;
    }
    if (unlikely(cpu->no_tcg_tripped)) {
        char tripped_reason[sizeof(cpu->no_tcg_reason)];
        snprintf(tripped_reason, sizeof(tripped_reason), "%s", cpu->no_tcg_reason);
        cpu->no_tcg_tripped = false;
        cpu->no_tcg_reason[0] = 0;
        hvdbt_no_tcg_handle_block(cs, hvdbt_no_tcg_mode(), "refused", tripped_reason, 0, 0, 0);
        return;
    }
    if (unlikely(qatomic_read(&hv_no_tcg_halting))) {
        qatomic_set(&cs->hvdbt_active, false);
        return;
    }
    APICCommonState *apic = X86_CPU(cs)->apic_state;
    if (apic && !apic->hvdbt_tpr) {
        engine_apic_shared_ptrs(cpu->engine, &apic->hvdbt_tpr, &apic->hvdbt_irr_prio);
        int irrv = apic_get_highest_priority_irr(apic);
        qatomic_set(apic->hvdbt_irr_prio, irrv >= 0 ? (uint32_t)(irrv & 0xf0) : 0);
        qatomic_set(apic->hvdbt_tpr, apic->tpr & 0xff);
    }
    cpu->cs = cs;
    if (!cpu->eoi_isr) {
        engine_apic_eoi_ptrs(cpu->engine, &cpu->eoi_isr, &cpu->eoi_tmr,
                             &cpu->eoi_vapic, &cpu->eoi_pending);
    }
    if (!cpu->fast_host_irr) {
        engine_apic_fast_ipi_ptrs(cpu->engine,
                                  &cpu->fast_host_irr, &cpu->fast_irr,
                                  &cpu->fast_irr_prio, &cpu->fast_in_engine,
                                  &cpu->fast_apic_active, &cpu->fast_apic_id,
                                  &cpu->fast_apic_ldr, &cpu->fast_apic_dfr);
    }
    if (!cpu->auto_eoi) {
        engine_apic_auto_eoi_ptrs(cpu->engine, &cpu->host_auto_eoi, &cpu->auto_eoi);
    }
    if (unlikely(cpu->qos_need_reset)) {
        cpu->qos_need_reset = false;
        hvdbt_set_qos(cs);
    }
    if (cpu->tcg_ran) { /* the flush runs from the work queue, then the TB miss brings control back. It is exclusive: with several vCPUs, it stops the others at a boundary */
        cpu->tcg_ran = false;
        queue_tb_flush(cs);
    }
    hvdbt_protect_written(cpu);
    qatomic_set_mb(&cpu->in_engine, true);
    /* A kick may have raced the in_engine publication. Recheck before
     * entering HVF so an exclusive operation or a stop can make progress. */
    if (hvdbt_bql_waits(cs) || !cpu_can_run(cs) || !cpu_work_list_empty(cs)) {
        qatomic_set(&cpu->in_engine, false);
        return;
    }
    qatomic_set(&cs->hvdbt_active, true);
    cpu->boundary_return = false;
    cpu->fallback_quantum = false;
    cpu->fallback_isolated = false;
    cpu->fallback_hard_tripped = false;
    cpu->fallback_left = 0;
    cpu->transition_guard = false;
    hvdbt_put_state(cs);
    engine_set_irq_line(cpu->engine, cpu_test_interrupt(cs, CPU_INTERRUPT_HARD | CPU_INTERRUPT_POLL));
    __atomic_store_n(cpu->fast_in_engine, 1u, __ATOMIC_SEQ_CST);

    /*
     * Between these, start_exclusive waits for this vCPU as for one running TBs: an atomic step or a TB flush elsewhere finds it stopped at a boundary. It kicks it, and the kick
     * below turns that into a stop. cpu_exec_start itself waits while an exclusive section is on.
     */
    bql_unlock();
    cpu_exec_start(cs);
    hvdbt_qos_sample(cpu, false, false);
    result = engine_run(cpu->engine);
    hvdbt_qos_sample(cpu, false, false);
    cpu_exec_end(cs);
    bql_lock();
    __atomic_store_n(cpu->fast_in_engine, 0u, __ATOMIC_SEQ_CST);
    qatomic_set(&cs->hvdbt_active, false);
    qatomic_set_mb(&cpu->in_engine, false);
    hvdbt_get_state(cs);

    switch (result) {
    case ENGINE_RUN_FALLBACK:
        if (cpu->pending_irq) {
            /* EL1 could not deliver this legacy32 gate/segment form for a vector already
             * acknowledged into APIC ISR. hvdbt_deliver_pending_irq() delivers it via
             * do_interrupt_x86_hardirq(env, vec, 1) inside cpu_handle_interrupt() with
             * jmp_env armed, before any TB or other IRQ runs. */
            cpu->transition_guard = true;
            break;
        }
        if (!hvdbt_try_vmport_hb_bulk(cs)) {
            HvdbtNoTcgMode ntm = hvdbt_no_tcg_mode();
            int cpl = (int)(cpu_env(cs)->hflags & HF_CPL_MASK);
            if (hvdbt_no_tcg_matches_cpl(ntm, cpl)) {
                uint64_t sc = 0, fb_rip = 0, sub = 0, det = 0;
                char reason[128] = { 0 };
                engine_last_fallback_info(cpu->engine, &sc, &fb_rip, &sub, &det,
                                          reason, sizeof(reason));
                if (hvdbt_no_tcg_is_blocking(ntm)) {
                    hvdbt_no_tcg_handle_block(cs, ntm, "fallback", reason, sc, sub, det);
                    break;
                }
                hvdbt_no_tcg_record_and_log(cs, "fallback", reason, sc, sub, det, false);
            }
            hvdbt_prepare_step(cs);
        }
        break;
    case ENGINE_RUN_BOUNDARY: /* whatever asked for the stop is in TCG's loop now */
        cpu->boundary_return = true;
        break;
    case ENGINE_RUN_ERROR:
        hvdbt_flush_stale_tlb(cs);
        error_report("hvdbt: %s", engine_error_text(cpu->engine));
        hvdbt_finish(cs);
        break;
    default:
        hvdbt_flush_stale_tlb(cs);
        error_report("hvdbt: engine_run returned %d", result);
        hvdbt_finish(cs);
        break;
    }
}

/* Interrupts wake the monitor. A stop, queued work or another vCPU's exclusive section need the state in QEMU's hands. */
static void hvdbt_kick(CPUState *cs)
{
    if (cs->cpu_index >= HVDBT_MAX_CPUS) {
        return;
    }
    HvCpu *cpu = HV(cs);

    if (!qatomic_read(&cpu->in_engine) || !cpu->engine) {
        return;
    }
    if (cpu_exclusive_pending()) {
        engine_count_exclusive_stop(cpu->engine);
        engine_request_boundary_local(cpu->engine);
        if (!hvdbt_try_wake_hlt(cpu)) {
            engine_kick(cpu->engine);
        }
    } else if (qatomic_read(&cs->stop) || qatomic_read(&cs->unplug) ||
               !cpu_work_list_empty(cs) ||
               cpu_test_interrupt(cs, OTHER_INTERRUPTS | CPU_INTERRUPT_HALT | CPU_INTERRUPT_DEBUG)) {
        engine_request_boundary_local(cpu->engine);
        if (!hvdbt_try_wake_hlt(cpu)) {
            engine_kick(cpu->engine);
        }
    } else {
        engine_set_irq_line(cpu->engine, true);
        if (!hvdbt_try_wake_hlt(cpu)) {
            engine_kick(cpu->engine);
        }
    }
}

/* ---- Stall report ---- */

static void hvdbt_dump_bytes(CPUState *cs, const char *name, uint64_t at, int before, int after)
{
    uint64_t start = (at - before) & ~15ULL;

    fprintf(stderr, "%s, around 0x%" PRIx64 ":\n", name, at);
    for (uint64_t line = start; line < at + after; line += 16) {
        uint8_t b[16];
        fprintf(stderr, "%016" PRIx64 ":", line);
        if (cpu_memory_rw_debug(cs, line, b, 16, false)) {
            fprintf(stderr, " unmapped\n");
            continue;
        }
        for (int i = 0; i < 16; i++) {
            fprintf(stderr, " %02x", b[i]);
        }
        fprintf(stderr, "\n");
    }
}

/* Runs from the work queue, so on the vCPU thread with the state in CPUX86State: a kick brought it off the engine, or out of TCG. */
static void hvdbt_stall_report(CPUState *cs, run_on_cpu_data unused)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    APICCommonState *apic = cpu->apic_state;
    char text[2048];

    qatomic_set(&HV(cs)->dump_done, true);
    engine_debug_text(HV(cs)->engine, text, sizeof text);
    fprintf(stderr, "\nhvdbt: no progress for 5 s. Last off the engine because: %s\n%s", HV(cs)->refused[0] ? HV(cs)->refused : "a stop to take this report", text);
    cpu_dump_state(cs, stderr, CPU_DUMP_CODE | CPU_DUMP_CCOP);
    hvdbt_dump_bytes(cs, "code", env->eip, 64, 64);
    hvdbt_dump_bytes(cs, "stack", env->regs[R_ESP], 0, 64);
    fprintf(stderr, "cpu: halted %d, interrupt_request 0x%x, IF %d, CR4 bits the engine won't take 0x%" PRIx64 "\n", cs->halted,
            qatomic_read(&cs->interrupt_request), !!(env->eflags & IF_MASK), (uint64_t)env->cr[4] & ~ENGINE_CR4);
    fprintf(stderr, "TSC by QEMU 0x%" PRIx64 ", tsc_deadline 0x%" PRIx64 "\n", cpu_get_tsc(env) + env->tsc_offset, (uint64_t)env->tsc_deadline);
    if (apic) {
        fprintf(stderr, "apic: base 0x%x tpr 0x%x svr 0x%x lvt-timer 0x%x initial-count 0x%x timer %s next %" PRId64 " now %" PRId64 "\n", apic->apicbase,
                apic->tpr, apic->spurious_vec, apic->lvt[APIC_LVT_TIMER], apic->initial_count, timer_pending(apic->timer) ? "pending" : "idle",
                apic->next_time, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
        fprintf(stderr, "apic irr/isr, high word first:");
        for (int i = 7; i >= 0; i--) {
            fprintf(stderr, " %08x/%08x", apic->irr[i], apic->isr[i]);
        }
        fprintf(stderr, "\n");
    }
    fflush(stderr);
}

/* ---- For looking at a guest that has no other way out: LC_HVDBT_SCREEN and LC_HVDBT_KERNEL ---- */

/* On the main loop, BQL held. A numbered PPM, so a series shows whether the screen moves. */
static void hvdbt_screen_bh(void *opaque)
{
    static int number;
    const char *path = opaque;
    QemuConsole *con = qemu_console_lookup_by_index(0);
    DisplaySurface *surface;

    if (!con) {
        return;
    }
    qemu_console_hw_update(con);
    surface = qemu_console_surface(con);
    if (!surface) {
        return;
    }
    g_autofree char *name = g_strdup_printf("%s.%03d.ppm", path, number++);
    FILE *f = fopen(name, "wb");
    if (!f) {
        return;
    }
    int width = surface_width(surface), height = surface_height(surface);
    pixman_image_t *line = qemu_pixman_linebuf_create(PIXMAN_BE_r8g8b8, width);
    fprintf(f, "P6\n%d %d\n255\n", width, height);
    for (int y = 0; y < height; y++) {
        qemu_pixman_linebuf_fill(line, surface->image, width, 0, y);
        fwrite(pixman_image_get_data(line), 3, width, f);
    }
    pixman_image_unref(line);
    fclose(f);
}

/* The header sits below the hand-off rip. The slide is measured from the unslid base of a 64-bit XNU, from memory; symbolising a rip by it checks that. */
static void hvdbt_find_kernel(CPUState *cs)
{
    const uint64_t unslid_base = 0xffffff8000200000ULL;
    CPUX86State *env = cpu_env(cs);
    uint32_t head[8];

    if (!(env->hflags & HF_LMA_MASK)) {
        return;
    }
    uint64_t start = env->eip & ~0xfffULL;
    uint64_t limit = start > (64ULL << 20) ? start - (64ULL << 20) : 0;
    for (uint64_t at = start; at > limit; at -= 4096) {
        if (!cpu_memory_rw_debug(cs, at, head, sizeof head, false) && head[0] == 0xfeedfacf && head[3] == 2 /* MH_EXECUTE */) {
            g_autofree char *line = g_strdup_printf("kernel header at 0x%" PRIx64 ", slide 0x%" PRIx64, at, at - unslid_base);
            hv.kernel_base = at;
            hv.kernel_slide = at - unslid_base;
            engine_tally_note(hv.engine, line);
            return;
        }
    }
    engine_tally_note(hv.engine, "no kernel Mach-O header below the hand-off rip");
}

/*
 * Rebuilds the running kernel's Mach-O from guest memory while its symbols are still loaded: at hand-off, __LINKEDIT hasn't been dropped. nm and otool
 * work on it directly, and a guest rip minus the slide printed here is an unslid address. For reading stalls only: it stays on this machine.
 */
static void hvdbt_dump_kernel(CPUState *cs, const char *path)
{
    uint64_t base = hv.kernel_base;
    uint32_t head[8];

    if (!base || cpu_memory_rw_debug(cs, base, head, sizeof head, false)) {
        fprintf(stderr, "hvdbt: no kernel Mach-O header to dump\n");
        return;
    }
    FILE *f = fopen(path, "wb");
    if (!f) {
        return;
    }
    g_autofree uint8_t *commands = g_malloc(head[5]);
    if (cpu_memory_rw_debug(cs, base + 32, commands, head[5], false)) {
        fclose(f);
        return;
    }
    /* Whether the header's addresses are slid yet depends on who has run. __TEXT starts at the header, whichever it is. */
    uint64_t delta = 0;
    for (uint32_t i = 0, at = 0; i < head[4] && at + 72 <= head[5]; i++, at += ldl_le_p(commands + at + 4)) {
        if (ldl_le_p(commands + at) == 0x19 && !strncmp((char *)commands + at + 8, "__TEXT", 16)) {
            delta = base - ldq_le_p(commands + at + 24);
        }
    }
    fprintf(stderr, "hvdbt: load addresses in the header + 0x%" PRIx64 " are where the segments sit\n", delta);
    uint8_t page[4096];
    uint32_t offset = 0;
    for (uint32_t i = 0; i < head[4] && offset + 8 <= head[5]; i++) {
        uint32_t cmd = ldl_le_p(commands + offset), size = ldl_le_p(commands + offset + 4);
        if (cmd == 0x19 /* LC_SEGMENT_64 */ && size >= 72) {
            if (!strncmp((char *)commands + offset + 8, "__DATA", 16)) {
                hv.kernel_data = ldq_le_p(commands + offset + 24) + delta;
                hv.kernel_data_bytes = ldq_le_p(commands + offset + 32);
            }
            uint64_t vmaddr = ldq_le_p(commands + offset + 24), fileoff = ldq_le_p(commands + offset + 40), filesize = ldq_le_p(commands + offset + 48);
            fprintf(stderr, "hvdbt: segment %.16s at 0x%" PRIx64 " file 0x%" PRIx64 " size 0x%" PRIx64 "\n", (char *)commands + offset + 8, vmaddr, fileoff, filesize);
            for (uint64_t done = 0; done < filesize; done += sizeof page) {
                uint64_t n = MIN(filesize - done, sizeof page);
                if (!cpu_memory_rw_debug(cs, vmaddr + delta + done, page, n, false)) {
                    fseeko(f, fileoff + done, SEEK_SET);
                    fwrite(page, 1, n, f);
                }
            }
        }
        offset += size;
    }
    fclose(f);
    fprintf(stderr, "hvdbt: kernel written to %s\n", path);
    fflush(stderr);
}

static void hvdbt_resolve_pe(CPUState *cs, uint64_t rip, char *out, size_t out_sz)
{
    static pthread_mutex_t pe_lock = PTHREAD_MUTEX_INITIALIZER;
    static struct { uint64_t base, end, cr3; char name[40]; } cache[64];
    static int cache_n;
    CPUX86State *env = cpu_env(cs);
    bool lma = !!(env->hflags & HF_LMA_MASK);
    uint64_t cr3_key = (lma && (int64_t)rip < 0) ? 0 : (lma ? (uint64_t)env->cr[3] : (uint32_t)env->cr[3]);

    pthread_mutex_lock(&pe_lock);
    for (int i = 0; i < cache_n; i++) {
        if (cache[i].cr3 == cr3_key && rip >= cache[i].base && rip < cache[i].end) {
            snprintf(out, out_sz, "%s+0x%" PRIx64, cache[i].name, rip - cache[i].base);
            pthread_mutex_unlock(&pe_lock);
            return;
        }
    }
    pthread_mutex_unlock(&pe_lock);
    uint64_t start = rip & ~0xfffULL;
    uint64_t limit = start > (32ULL << 20) ? start - (32ULL << 20) : 0;
    for (uint64_t at = start; at > limit; at -= 4096) {
        uint8_t mz[64];
        if (cpu_memory_rw_debug(cs, at, mz, sizeof mz, false)) {
            break;
        }
        if (mz[0] == 'M' && mz[1] == 'Z') {
            uint32_t e_lfanew = ldl_le_p(mz + 0x3c);
            if (e_lfanew < 0x40 || e_lfanew > 0x1000) {
                continue;
            }
            uint8_t pe[0x98];
            if (cpu_memory_rw_debug(cs, at + e_lfanew, pe, sizeof pe, false)) {
                continue;
            }
            if (pe[0] != 'P' || pe[1] != 'E' || pe[2] != 0 || pe[3] != 0) {
                continue;
            }
            uint32_t img_size = ldl_le_p(pe + 0x50);
            if (img_size < 0x1000 || img_size > (256ULL << 20) || rip >= at + img_size) {
                continue;
            }
            char name[40] = "pe_img";
            uint16_t magic = lduw_le_p(pe + 0x18);
            uint32_t exp_rva = (magic == 0x20b) ? ldl_le_p(pe + 0x88) : ldl_le_p(pe + 0x78);
            if (exp_rva && exp_rva < img_size) {
                uint8_t expdir[40];
                if (!cpu_memory_rw_debug(cs, at + exp_rva, expdir, sizeof expdir, false)) {
                    uint32_t name_rva = ldl_le_p(expdir + 12);
                    if (name_rva && name_rva < img_size) {
                        if (!cpu_memory_rw_debug(cs, at + name_rva, (uint8_t *)name, sizeof name - 1, false)) {
                            name[sizeof name - 1] = 0;
                        }
                    }
                }
            }
            pthread_mutex_lock(&pe_lock);
            if (cache_n < 64) {
                cache[cache_n].base = at;
                cache[cache_n].end = at + img_size;
                cache[cache_n].cr3 = cr3_key;
                snprintf(cache[cache_n].name, sizeof cache[cache_n].name, "%s", name);
                cache_n++;
            }
            pthread_mutex_unlock(&pe_lock);
            snprintf(out, out_sz, "%s+0x%" PRIx64, name, rip - at);
            return;
        }
    }
    snprintf(out, out_sz, "0x%" PRIx64, rip);
}

static void hvdbt_bootprof_sample(CPUState *cs, run_on_cpu_data unused)
{
    if (!hv.bootprof) {
        return;
    }
    CPUX86State *env = cpu_env(cs);
    double sec = (g_get_monotonic_time() * 1000LL - hv.boot_t0_ns) / 1e9;
    char mod[64];
    hvdbt_resolve_pe(cs, env->eip, mod, sizeof mod);
    fprintf(hv.bootprof, "%.2f,cpu%d,cpl%d,hlt%d,cr3=0x%" PRIx64 ",%s\n",
            sec, cs->cpu_index, env->hflags & HF_CPL_MASK, cs->halted, (uint64_t)env->cr[3], mod);
    fflush(hv.bootprof);
}

static void *hvdbt_bootprof_thread(void *arg)
{
    CPUState *cs = arg;
    while (!qatomic_read(&hv.dead) && hv.bootprof) {
        g_usleep(500000); /* 2 Hz lightweight sample on vCPU 0 */
        if (runstate_is_running()) {
            async_run_on_cpu(cs, hvdbt_bootprof_sample, RUN_ON_CPU_NULL);
        }
    }
    return NULL;
}

/* A separate thread, so none of this costs the vCPU anything until something is wrong. */
static void *hvdbt_watchdog(void *arg)
{
    CPUState *cs = arg;
    HvCpu *cpu = HV(cs);
    CPUX86State *env = cpu_env(cs);
    uint64_t last = ~0ULL;
    int idle = 0, reports = 0, seconds = 0;
    const char *screen = getenv("LC_HVDBT_SCREEN");

    while (!qatomic_read(&hv.dead)) {
        g_usleep(G_USEC_PER_SEC);
        if (screen && !cs->cpu_index && ++seconds % 30 == 0) {
            aio_bh_schedule_oneshot(qemu_get_aio_context(), hvdbt_screen_bh, (void *)screen);
        }
        if (!runstate_is_running()) {
            idle = 0;
            continue;
        }
        /*
         * shortcut: a store by a vCPU on the engine doesn't reach TBs a vCPU staying on TCG already has, so such a stay could run stale code past another's store. Flushing once a
         * second bounds that, and costs an exclusive stop a second, only during a stay. Exact would be TCG hearing of engine stores; if stale code ever shows, start there.
         */
        if (cpu->refused[0] && current_machine->smp.max_cpus > 1) {
            queue_tb_flush(cs);
        }
        if (!qatomic_read(&cpu->in_engine)) { /* racy reads, and only for a human: does TCG's rip move? */
            engine_tally_sample(cpu->engine, env->eip, env->hflags & HF_CPL_MASK, env->cr[3]);
        }
        uint64_t now = engine_progress(cpu->engine);
        if (now != last) {
            last = now;
            idle = 0;
            continue;
        }
        idle++;
        if (idle == 5 && reports < 4) {
            reports++;
            qatomic_set(&cpu->dump_done, false);
            async_run_on_cpu(cs, hvdbt_stall_report, RUN_ON_CPU_NULL);
        } else if (idle == 8 && reports && !qatomic_read(&cpu->dump_done)) {
            /* No stop in 3 s: no x86 boundary reached, or stuck in a host call or on the BQL. All that can be seen from here. */
            char text[2048];
            engine_debug_text(cpu->engine, text, sizeof text);
            fprintf(stderr, "\nhvdbt: vCPU %d: no progress, and it did not stop for a report in 3 s. in_engine %d\n%s", cs->cpu_index, qatomic_read(&cpu->in_engine), text);
            fflush(stderr);
        }
    }
    return NULL;
}

static bool hvdbt_deliver_pending_irq(CPUState *cs)
{
    if (cs->cpu_index >= HVDBT_MAX_CPUS) {
        return false;
    }
    HvCpu *cpu = HV(cs);
    if (unlikely(cpu->pending_ud)) {
        CPUX86State *env = cpu_env(cs);
        cpu->pending_ud = false;
        env->hflags &= ~HF_INHIBIT_IRQ_MASK;
        hvdbt_flush_stale_tlb(cs);
        raise_exception(env, EXCP06_ILLOP);
    }
    if (likely(!cpu->pending_irq)) {
        return false;
    }
    int vec = (int)(cpu->pending_irq - 1);
    cpu->pending_irq = 0;
    hvdbt_flush_stale_tlb(cs);
    bql_lock();
    do_interrupt_x86_hardirq(cpu_env(cs), vec, 1);
    bql_unlock();
    return true;
}

/*
 * The ChimeraVM monitor can accept edge interrupts in its fast IPI bitmap.
 * It leaves level acknowledgement and EOI broadcasts to QEMU. Never spin
 * on the monitor's IRR lock under the BQL: a stopped vCPU may hold it.
 * Post only during HC_HLT. The sleep lock keeps EL1 from moving a vector
 * between IRRs while we check for coalescing. The BQL excludes TCG drain.
 */
static bool hvdbt_apic_try_inject(CPUState *cs, int vector, int trigger_mode,
                                   bool *delivered)
{
    APICCommonState *apic = X86_CPU(cs)->apic_state;
    unsigned word = vector >> 5;
    uint32_t bit = 1u << (vector & 31);

    if (trigger_mode != APIC_TRIGGER_EDGE || vector < 16 || vector > 255 ||
        (unsigned)cs->cpu_index >= HVDBT_MAX_CPUS || !bql_locked() ||
        !apic || apic->vapic_paddr ||
        !(apic->apicbase & MSR_IA32_APICBASE_ENABLE) ||
        (apic->apicbase & MSR_IA32_APICBASE_EXTD) ||
        !(apic->spurious_vec & APIC_SV_ENABLE) || apic_get_bit(apic->irr, vector) ||
        apic_get_bit(apic->tmr, vector) || apic_get_bit(apic->auto_eoi, vector)) {
        return false;
    }
    HvCpu *cpu = HV(cs);
    if (!qatomic_load_acquire(&cpu->in_engine) ||
        !qatomic_load_acquire(&cpu->hlt_init) ||
        !qatomic_load_acquire(&cpu->hlt_sleeping) || !cpu->fast_apic_active ||
        !qatomic_load_acquire(cpu->fast_apic_active)) {
        return false;
    }

    qemu_mutex_lock(&cpu->hlt_lock);
    if (!cpu->hlt_sleeping ||
        (cpu->host_auto_eoi && (qatomic_read(&cpu->host_auto_eoi[word]) & bit)) ||
        (cpu->auto_eoi && (qatomic_read(&cpu->auto_eoi[word]) & bit))) {
        qemu_mutex_unlock(&cpu->hlt_lock);
        return false;
    }
    if (qatomic_read(&cpu->fast_irr[word]) & bit) {
        *delivered = false;
    } else {
        uint32_t prev = __atomic_fetch_or(&cpu->fast_host_irr[word], bit,
                                          __ATOMIC_SEQ_CST);
        *delivered = !(prev & bit);
        hvdbt_raise_fast_irr_prio(cpu, vector & 0xf0);
    }
    cpu->hlt_woken = true;
    qemu_cond_signal(&cpu->hlt_cond);
    qemu_mutex_unlock(&cpu->hlt_lock);
    return true;
}

static const TcgHandoffOps hvdbt_ops = {
    .want_engine = hvdbt_want_engine,
    .select_cflags = hvdbt_select_cflags,
    .completed_tb = hvdbt_completed_tb,
    .run = hvdbt_run,
    .kick = hvdbt_kick,
    .note_write = hvdbt_note_write,
    .note_write_tracked = hvdbt_note_write_tracked,
    .apic_set_irq = hvdbt_apic_try_inject,
    .sync_tlb_flush = hvdbt_sync_tlb_flush,
    .trip_fallback = hvdbt_trip_fallback,
    .deliver_pending_irq = hvdbt_deliver_pending_irq,
    .prepare_tcg = hvdbt_prepare_tcg,
};
#endif /* !HVDBT_RAM_ALLOC_TEST */

#ifdef __APPLE__
/* The engine maps guest RAM into a VM of its own: see RAMBlockAllocator. */
static void *hvdbt_ram_alloc(size_t size, uint64_t *alignment,
                             void **raw_base, size_t *raw_size)
{
    const size_t guard = qemu_real_host_page_size();
    const size_t huge_align = 2ULL << 20;
    bool want_2m = false;

    if (!guard || !size || !alignment || !raw_base || !raw_size ||
        !QEMU_IS_ALIGNED(size, guard)) {
        return NULL;
    }

    /* Match qemu_anon_ram_alloc()'s large-block alignment policy. */
    if (size >= huge_align && huge_align > guard) {
        const char *no_hp = getenv("LC_HVDBT_NO_HUGEPAGES");

        want_2m = !(no_hp && no_hp[0] == '1' && no_hp[1] == '\0');
    }

    size_t align_pad = want_2m ? huge_align : 0;

    if (align_pad > SIZE_MAX - guard || size > SIZE_MAX - align_pad - guard) {
        return NULL;
    }
    size_t total = size + align_pad + guard;

    if (__builtin_available(macOS 12.1, *)) {
        void *raw = NULL;

        if (hv_vm_allocate(&raw, total, HV_ALLOCATE_DEFAULT) != HV_SUCCESS ||
            !raw) {
            return NULL;
        }
        void *aligned = want_2m ?
            (void *)QEMU_ALIGN_UP((uintptr_t)raw, huge_align) : raw;

        if (mprotect((uint8_t *)aligned + size, guard, PROT_NONE) != 0) {
            hv_return_t rc = hv_vm_deallocate(raw, total);

            if (rc != HV_SUCCESS) {
                error_report("hvdbt: hv_vm_deallocate(%p, %zu) failed "
                             "after guard mprotect failure: 0x%x",
                             raw, total, (unsigned)rc);
            }
            return NULL;
        }
        *alignment = want_2m ? huge_align : guard;
        *raw_base = raw;
        *raw_size = total;
        return aligned;
    }
    return NULL;
}

static void hvdbt_ram_free(void *ptr, size_t size, void *raw_base,
                           size_t raw_size)
{
    /* The aligned usable range may start inside the original allocation. */
    (void)ptr;
    (void)size;

    if (!raw_base || !raw_size) {
        return;
    }
    if (__builtin_available(macOS 12.1, *)) {
        hv_return_t rc = hv_vm_deallocate(raw_base, raw_size);

        if (rc != HV_SUCCESS) {
            error_report("hvdbt: hv_vm_deallocate(%p, %zu) failed: 0x%x",
                         raw_base, raw_size, (unsigned)rc);
        }
    }
}

static const RAMBlockAllocator hvdbt_ram_allocator = {
    .alloc = hvdbt_ram_alloc,
    .free = hvdbt_ram_free,
};
#endif /* __APPLE__ */

#ifndef HVDBT_RAM_ALLOC_TEST
static void __attribute__((constructor)) hvdbt_init(void)
{
    const char *on = getenv("LC_HVDBT");
    const char *ap_tcg = getenv("ENGINE_AP_TCG");
    const char *hpet_fast = getenv("ENGINE_HPET_FAST");
    const char *pmtmr_fast = getenv("ENGINE_PM_TMR_FAST");

    hv.ap_tcg = ap_tcg && !strcmp(ap_tcg, "1");
    hv.hpet_fast = !hpet_fast || strcmp(hpet_fast, "0") != 0;
    hv.pmtmr_fast = (!pmtmr_fast || strcmp(pmtmr_fast, "0") != 0) &&
                    !getenv("LC_HVDBT_NO_FAST_PMTMR");

    if (on && !strcmp(on, "1")) {
        hv.boot_t0_ns = g_get_monotonic_time() * 1000LL;
        tcg_handoff = &hvdbt_ops;
#ifdef __APPLE__
        ram_block_allocator = &hvdbt_ram_allocator;
#endif
    }
}
#endif /* !HVDBT_RAM_ALLOC_TEST */
