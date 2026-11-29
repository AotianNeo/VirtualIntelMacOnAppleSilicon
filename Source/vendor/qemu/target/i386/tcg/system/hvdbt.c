/*
 * hvdbt: run a guest's 64-bit code, and its flat 32-bit user code, in Source/Engine, the x86 translator inside a Hypervisor.framework VM, with TCG as its other half.
 *
 * Off unless LC_HVDBT=1, on a build configured with -Dhvdbt_engine. TCG runs the firmware and the boot loaders. On the first TB miss in the high half in
 * 64-bit mode, which is XNU's vstart, this file loads the engine's state from CPUX86State and runs it on the vCPU thread. Whatever the engine can't do
 * comes back as ENGINE_RUN_FALLBACK: TCG runs that one instruction and, through the same TB miss, control returns. An instruction that leaves what the
 * engine takes (to 16-bit code, say, or a segment with a base) just means TCG goes on running until a TB miss finds the state acceptable again. Since a
 * normal TB is never generated for an acceptable state, there is always a miss to catch.
 *
 * One stop is not single-instruction: when the engine's part 0 cache fills and cannot be reset with the
 * other vCPUs running, it returns ENGINE_RUN_TCG. That vCPU then stays on TCG until a VM reset, while its
 * peers keep every translated block they already have.
 *
 * The APIC stays QEMU's, for both halves: the engine's in-VM one is off. So APIC accesses go through the host here, which DESIGN.md's rates don't assume.
 * Device models, timers and vCPU stop and start remain QEMU's. SMP uses the engine's bounded vCPU set.
 *
 * SPDX-License-Identifier: MIT
 */
#include "qemu/osdep.h"
#include <mach/mach_time.h>
#ifdef __APPLE__
#include <mach/mach_init.h>
#include <mach/task.h>
#include <mach/task_policy.h>
#include <pthread/qos.h>
#endif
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
#include "hw/intc/ioapic.h"
#include "hw/intc/kvm_irqcount.h"
#include "hw/i386/x86.h"
#include "system/address-spaces.h"
#include "system/cpu-timers.h"
#include "system/cpus.h"
#include "system/memory.h"
#include "system/physmem.h"
#include "system/runstate.h"
#include "system/tcg.h"
#include "ui/console.h"
#include "ui/qemu-pixman.h"
#include "engine_api.h"
#include "compat_segments.h"
#include "hvdbt-write-span.h"

#define HIGH_RAM (1ULL << 32)
/* The lowest address in x86-64's kernel half. */
#define HVDBT_KERNEL_ADDR_MIN 0xffff800000000000ULL
/* What the monitor's CR4_OK allows. */
#define ENGINE_CR4 (CR4_TSD_MASK | CR4_DE_MASK | CR4_PSE_MASK | CR4_PAE_MASK | CR4_MCE_MASK | CR4_PGE_MASK | CR4_PCE_MASK | CR4_OSFXSR_MASK | \
                    CR4_OSXMMEXCPT_MASK | CR4_PCIDE_MASK | CR4_OSXSAVE_MASK | CR4_SMEP_MASK | CR4_FSGSBASE_MASK)
#define OTHER_INTERRUPTS (CPU_INTERRUPT_NMI | CPU_INTERRUPT_SMI | CPU_INTERRUPT_INIT | CPU_INTERRUPT_SIPI | CPU_INTERRUPT_MCE)

static struct {
    EngineHandle *engine; /* the first vCPU's, which makes the VM and owns what is one for all: RAM notes, device memory */
    bool dead;
    ram_addr_t ram_base;
    uint64_t ram_bytes, below_4g;
    uint64_t kernel_base, kernel_slide, kernel_data, kernel_data_bytes;
    bool shutdown_dumped;
    bool hpet_synced;
    bool hpet_fast;
    bool pm_tmr_synced;
    bool pm_tmr_fast;
    uint64_t qos_busy_mask;
    uint32_t qos_compute_active;
    uint64_t qos_idle_since_ns;
} hv;

#ifdef __APPLE__
static pthread_mutex_t hv_qos_policy_lock = PTHREAD_MUTEX_INITIALIZER;
static int hv_qos_task_fg_cur = -1;
#endif

/* As the engine's MAX_VCPUS. */
#define HVDBT_MAX_CPUS 64

/* Adaptive TCG fallback lookahead & quota progression (P2 #13). */
#define HVDBT_FALLBACK_LOOKAHEAD_INSNS   8
#define HVDBT_FALLBACK_STEP_0            64u
#define HVDBT_FALLBACK_STEP_1            512u
#define HVDBT_FALLBACK_STEP_2            4096u
#define HVDBT_FALLBACK_REPEAT_WINDOW_NS  (20LL * 1000 * 1000) /* 20 ms */
#define HVDBT_FALLBACK_REPEAT_SLOTS      4

typedef struct {
    uint64_t rip;
    uint64_t cr3;
    int64_t last_ns;
    uint8_t streak;
} HvFallbackHistEntry;

typedef struct {
    CPUState *cs;
    EngineHandle *engine;
    bool in_engine;
    bool in_engine_apic;
    bool until_kernel; /* after a reset: firmware and boot loaders stay on TCG, as on a first boot */
    bool tcg_ran; /* normal TBs have been generated: engine writes may have made them stale, and nothing tells TCG */
    bool tcg_only; /* part 0 cannot continue: this vCPU stays on TCG until a VM reset */
    bool tlb_stale; /* engine ran since last TCG soft-TLB flush; flush lazily before TCG runs */
    bool fallback_quantum;
    bool fallback_isolated;
    bool fallback_hard_tripped;
    unsigned fallback_left;
    uint8_t fallback_step; /* 0 -> 64, 1 -> 512, 2 -> 4096 */
    uint8_t fallback_entry_cpl;
    uint64_t fallback_entry_cr3;
    int64_t fallback_last_ext_ns;
    HvFallbackHistEntry fallback_hist[HVDBT_FALLBACK_REPEAT_SLOTS];
    uint8_t fallback_hist_next;
    bool transition_guard; /* temporary selector/interrupt state, checked at every TB */
    /* Pages TCG wrote since DIRTY_MEMORY_CODE was last cleared for them. Only the vCPU thread touches this. */
    HvdbtWriteSpan written;
    bool protect_all;
    char refused[64]; /* why the vCPU is on TCG, while it is */
    bool dump_done;
    uint8_t qos_tier;
    bool qos_need_reset;
    uint64_t qos_win_start_ns;
    uint64_t qos_win_cpu_ns;
    uint64_t qos_last_wall_ns;
    uint64_t qos_last_cpu_ns;
    uint64_t qos_burst_cpu_ns;
    uint64_t qos_burst_start_ns;
    uint64_t qos_hold_until_ns;
    /* Per-vCPU shared pointers into EngineCtx for EL1 deferred edge-EOI sync. */
    uint32_t *eoi_isr, *eoi_tmr, *eoi_vapic, *eoi_pending;
    /* Per-vCPU lockless HLT sleep state (avoids BQL + TCG fallback on every idle HLT). */
    pthread_mutex_t hlt_lock;
    pthread_cond_t hlt_cond;
    bool hlt_init;
    bool hlt_kicked;
} HvCpu;

static HvCpu hv_cpus[HVDBT_MAX_CPUS];
#define HV(cs) (&hv_cpus[(cs)->cpu_index])

static uint64_t hvdbt_qos_sample(HvCpu *cpu, bool from_hlt_enter, bool from_hlt_exit);
static void hvdbt_qos_sample_throttled(HvCpu *cpu);

/* ENGINE_AP_TCG=1: keep every AP on TCG, even when its state is live. For validating a fresh
 * multi-vCPU Windows installation while the AP hand-off bugchecks (0xFC/0x0A). The BSP is unchanged. */
static bool hvdbt_ap_tcg;

static void hvdbt_dump_kernel(CPUState *cs, const char *path);

/* Flush any EL1-deferred edge-triggered LAPIC EOIs into QEMU's APICCommonState->isr before QEMU reads/mutates APIC. */
static inline void hvdbt_sync_eoi_to_apic(CPUState *cs)
{
    HvCpu *cpu = HV(cs);
    if (likely(!cpu->eoi_pending || !qatomic_read(cpu->eoi_pending))) {
        return;
    }
    APICCommonState *apic = X86_CPU(cs)->apic_state;
    if (apic) {
        for (int i = 0; i < 8; i++) {
            apic->isr[i] &= cpu->eoi_isr[i];
        }
        qatomic_set(cpu->eoi_pending, 0);
        apic_poll_irq(apic);
        return;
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
}

/* ---- Devices: the vCPU thread, BQL taken here, as TCG's slow path would. ---- */

/* Publish the highest pending QEMU APIC IRR priority class (vector & 0xf0) so the monitor's lazy
 * TPR write path knows whether lowering TPR can unmask a waiting interrupt. */
static void hvdbt_publish_irr_prio(CPUState *cs)
{
    APICCommonState *apic = X86_CPU(cs)->apic_state;
    int irrv = apic ? apic_get_highest_priority_irr(apic) : -1;
    engine_set_irr_prio(HV(cs)->engine, irrv > 0 ? (uint32_t)(irrv & 0xf0) : 0);
}

/* Pull the monitor's lazily-held TPR shadow into QEMU's APIC before QEMU reads or updates IRQs. */
static void hvdbt_sync_tpr(CPUState *cs, bool update_irq)
{
    APICCommonState *apic = X86_CPU(cs)->apic_state;
    if (!apic) {
        return;
    }
    uint32_t tpr = engine_get_tpr(HV(cs)->engine) & 0xffu;
    if (apic->tpr != tpr) {
        apic->tpr = tpr;
        if (update_irq) {
            apic_poll_irq(apic);
        }
    }
}

/* A device model running here can raise an interrupt or stop this vCPU, with no kick since it is on the vCPU's own thread. */
static void hvdbt_after_device(CPUState *cs)
{
    if (!HV(cs)->in_engine_apic) {
        hvdbt_publish_irr_prio(cs);
    }
    if (cpu_test_interrupt(cs, CPU_INTERRUPT_HARD | CPU_INTERRUPT_POLL)) {
        engine_set_irq_line(HV(cs)->engine, true);
    }
    if (cpu_test_interrupt(cs, OTHER_INTERRUPTS) || !cpu_can_run(cs) || !cpu_work_list_empty(cs)) {
        /* Same vCPU thread inside a host call: mark stop_requested without hv_vcpus_exit so we
         * do not latch a self-cancel for the next hv_vcpu_run; exit_check sees it on return. */
        engine_set_stop(HV(cs)->engine);
    }
}

/*
 * Device memory that is plain RAM to QEMU goes straight into the VM. By name, as each must be known to stay coherent this way. vmsvga reads its FIFO and scanout
 * from these pointers, and only legacy VGA mode watches a dirty log, which log_sync feeds. A PVG guest has neither region, and nothing here touches it.
 */
static bool hvdbt_direct_section(MemoryRegionSection *section)
{
    const char *name = memory_region_name(section->mr);

    if (!name || (strcmp(name, "vga.vram") && strcmp(name, "vmsvga.fifo") &&
                  strcmp(name, "vim-gl-headless-mailbox") &&
                  strcmp(name, "hostmem-background")) || !memory_region_is_ram(section->mr)) {
        return false;
    }
    /* Whole, aligned and at its BAR: the low VGA window is an alias of the same RAM, and it keeps its device path. */
    return section->offset_within_region == 0 && section->offset_within_address_space >= (1ULL << 20) &&
           int128_get64(section->size) == memory_region_size(section->mr) &&
           QEMU_IS_ALIGNED(section->offset_within_address_space | int128_get64(section->size), qemu_real_host_page_size());
}

static uint64_t hv_hostmem_gpa;

void hvdbt_remap_hostmem_blob(uint64_t offset, void *host_ptr, uint64_t size);
void hvdbt_remap_hostmem_blob(uint64_t offset, void *host_ptr, uint64_t size)
{
    if (!hv.engine || !hv_hostmem_gpa || !host_ptr || !size) {
        return;
    }
    uint64_t page = qemu_real_host_page_size();
    uint64_t aligned = (size + page - 1) & ~(page - 1);
    bool ok = engine_remap_direct(hv.engine, hv_hostmem_gpa + offset, host_ptr, aligned);
    if (!ok) {
        fprintf(stderr, "hvdbt: remap hostmem blob gpa=0x%llx size=0x%llx failed\n",
                (unsigned long long)(hv_hostmem_gpa + offset), (unsigned long long)aligned);
    }
}

static void hvdbt_direct_add(MemoryListener *listener, MemoryRegionSection *section)
{
    if (hvdbt_direct_section(section)) {
        bool done = engine_map_direct(hv.engine, section->offset_within_address_space,
                                      memory_region_get_ram_ptr(section->mr), int128_get64(section->size));
        if (done && strcmp(memory_region_name(section->mr), "hostmem-background") == 0) {
            hv_hostmem_gpa = section->offset_within_address_space;
        }
        char line[120];
        snprintf(line, sizeof(line), "direct map of '%s' at 0x%llx: %s", memory_region_name(section->mr),
                 (unsigned long long)section->offset_within_address_space, done ? "done" : "refused");
        engine_tally_note(hv.engine, line);
    }
}

static void hvdbt_direct_del(MemoryListener *listener, MemoryRegionSection *section)
{
    if (hvdbt_direct_section(section)) {
        engine_unmap_direct(hv.engine, section->offset_within_address_space, int128_get64(section->size));
    }
}

/* shortcut: everything counts as written at each sync, so legacy VGA redraws whole frames. It is only the boot screens; narrow it with write protection if they ever matter. */
static void hvdbt_direct_sync(MemoryListener *listener, MemoryRegionSection *section)
{
    if (hvdbt_direct_section(section) &&
        strcmp(memory_region_name(section->mr), "hostmem-background") != 0) {
        physical_memory_set_dirty_range(memory_region_get_ram_addr(section->mr), int128_get64(section->size),
                                        1 << DIRTY_MEMORY_VGA);
    }
}

static MemoryListener hvdbt_direct_listener = {
    .name = "hvdbt-direct",
    .region_add = hvdbt_direct_add,
    .region_del = hvdbt_direct_del,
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
    bql_lock();
    if (!HV((CPUState *)opaque)->in_engine_apic) {
        hvdbt_sync_eoi_to_apic(opaque);
        hvdbt_sync_tpr(opaque, false);
    }
    hvdbt_name_device(gpa);
    address_space_read(&address_space_memory, gpa, MEMTXATTRS_UNSPECIFIED, &v, size);
    hvdbt_after_device(opaque);
    bql_unlock();
    hvdbt_qos_sample_throttled(HV((CPUState *)opaque));
    return v;
}

/* Calibrate the monitor's HPET main counter fast path against QEMU's HPET (0xfed000f0, 10 ns/tick).
 * Caller holds BQL and hv.engine is valid. Disabled cleanly if -no-hpet, HPET_CFG_ENABLE==0, or ENGINE_HPET_FAST=0. */
static void hvdbt_sync_hpet(void)
{
    if (!hv.engine || !hv.hpet_fast) {
        if (hv.engine) {
            engine_set_hpet(hv.engine, false, 0);
        }
        return;
    }
    bool is_hpet = false;
    {
        RCU_READ_LOCK_GUARD();
        hwaddr offset, length = 1;
        MemoryRegion *mr = address_space_translate(&address_space_memory, 0xfed00000ULL, &offset, &length, false,
                                                   MEMTXATTRS_UNSPECIFIED);
        const char *name = mr ? memory_region_name(mr) : NULL;
        is_hpet = name && !strcmp(name, "hpet");
    }
    if (!is_hpet) {
        engine_set_hpet(hv.engine, false, 0);
        return;
    }
    uint32_t cfg = 0;
    address_space_read(&address_space_memory, 0xfed00010ULL, MEMTXATTRS_UNSPECIFIED, &cfg, 4);
    if (!(cfg & 1u)) {
        engine_set_hpet(hv.engine, false, 0);
        return;
    }
    uint64_t t0 = mach_absolute_time();
    uint64_t ticks = 0;
    address_space_read(&address_space_memory, 0xfed000f0ULL, MEMTXATTRS_UNSPECIFIED, &ticks, 8);
    uint64_t t1 = mach_absolute_time();
    uint64_t host_ns = (t0 + (t1 - t0) / 2) * 125 / 3;
    uint64_t base_ns = ticks * 10ULL - host_ns;
    engine_set_hpet(hv.engine, true, base_ns);
}

/* Calibrate the monitor's ACPI PM1a timer fast path (port 0x608, 3579545 Hz) against QEMU's acpi-tmr. */
static void hvdbt_sync_pm_tmr(void)
{
    if (!hv.engine || !hv.pm_tmr_fast) {
        if (hv.engine) {
            engine_set_pm_tmr(hv.engine, false, 0);
        }
        return;
    }
    bool is_pm_tmr = false;
    {
        RCU_READ_LOCK_GUARD();
        hwaddr offset, length = 4;
        MemoryRegion *mr = address_space_translate(&address_space_io, 0x608ULL, &offset, &length, false,
                                                   MEMTXATTRS_UNSPECIFIED);
        const char *name = mr ? memory_region_name(mr) : NULL;
        is_pm_tmr = name && !strcmp(name, "acpi-tmr");
    }
    if (!is_pm_tmr) {
        engine_set_pm_tmr(hv.engine, false, 0);
        return;
    }
    uint64_t t0 = mach_absolute_time();
    int64_t virt_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint64_t t1 = mach_absolute_time();
    uint64_t host_ns = (t0 + (t1 - t0) / 2) * 125 / 3;
    uint64_t base_ns = (uint64_t)virt_ns - host_ns;
    engine_set_pm_tmr(hv.engine, true, base_ns);
}

static void hvdbt_mmio_write(void *opaque, uint64_t gpa, unsigned size, uint64_t value)
{
    CPUState *cs = opaque;
    bql_lock();
    if (!HV(cs)->in_engine_apic) {
        hvdbt_sync_eoi_to_apic(cs);
        hvdbt_sync_tpr(cs, false);
    }
    hvdbt_name_device(gpa);
    address_space_write(&address_space_memory, gpa, MEMTXATTRS_UNSPECIFIED, &value, size);
    if ((gpa & ~0xfffULL) == 0xfed00000ULL) {
        hvdbt_sync_hpet();
    }
    if (!HV(cs)->in_engine_apic) {
        APICCommonState *apic = X86_CPU(cs)->apic_state;
        if (apic && (gpa & ~0xfffULL) == (apic->apicbase & MSR_IA32_APICBASE_BASE)) {
            hvdbt_mirror_apic_to_ctx(cs);
        }
    }
    hvdbt_after_device(cs);
    bql_unlock();
    hvdbt_qos_sample_throttled(HV(cs));
}

static uint32_t hvdbt_port_read(void *opaque, uint16_t port, unsigned size)
{
    uint32_t v = 0;
    bql_lock();
    if (!HV((CPUState *)opaque)->in_engine_apic) {
        hvdbt_sync_eoi_to_apic(opaque);
        hvdbt_sync_tpr(opaque, false);
    }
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
    hvdbt_watch_power_ports(opaque, port, size, value);
    bql_lock();
    if (!HV((CPUState *)opaque)->in_engine_apic) {
        hvdbt_sync_eoi_to_apic(opaque);
        hvdbt_sync_tpr(opaque, false);
    }
    address_space_write(&address_space_io, port, MEMTXATTRS_UNSPECIFIED, &value, size);
    hvdbt_after_device(opaque);
    bql_unlock();
    hvdbt_qos_sample_throttled(HV((CPUState *)opaque));
}

static bool hvdbt_read_msr(void *opaque, uint32_t msr, uint64_t *value)
{
    CPUState *cs = opaque;
    X86CPU *x86_cpu = X86_CPU(cs);
    CPUX86State *env = cpu_env(cs);
    if (msr >= MSR_APIC_START && msr <= MSR_APIC_END) {
        int ret;
        bql_lock();
        ret = apic_msr_read(x86_cpu->apic_state, msr - MSR_APIC_START, value);
        bql_unlock();
        return ret >= 0;
    }
    if (msr >= 0x40000080u && msr <= 0x400000B7u) {
        bql_lock();
        bool ok = x86_hv_synic_msr_read_bql(x86_cpu, msr, value);
        bql_unlock();
        return ok;
    }
    switch (msr) {
    case MSR_IA32_APICBASE:
        bql_lock();
        *value = cpu_get_apic_base(x86_cpu->apic_state);
        bql_unlock();
        return true;
    case MSR_PAT:
        *value = env->pat;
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
    case MSR_SMI_COUNT:
        *value = env->msr_smi_count;
        return true;
    case MSR_MTRRphysBase(0):
    case MSR_MTRRphysBase(1):
    case MSR_MTRRphysBase(2):
    case MSR_MTRRphysBase(3):
    case MSR_MTRRphysBase(4):
    case MSR_MTRRphysBase(5):
    case MSR_MTRRphysBase(6):
    case MSR_MTRRphysBase(7):
        *value = env->mtrr_var[(msr - MSR_MTRRphysBase(0)) / 2].base;
        return true;
    case MSR_MTRRphysMask(0):
    case MSR_MTRRphysMask(1):
    case MSR_MTRRphysMask(2):
    case MSR_MTRRphysMask(3):
    case MSR_MTRRphysMask(4):
    case MSR_MTRRphysMask(5):
    case MSR_MTRRphysMask(6):
    case MSR_MTRRphysMask(7):
        *value = env->mtrr_var[(msr - MSR_MTRRphysMask(0)) / 2].mask;
        return true;
    case MSR_MTRRfix64K_00000:
        *value = env->mtrr_fixed[0];
        return true;
    case MSR_MTRRfix16K_80000:
    case MSR_MTRRfix16K_A0000:
        *value = env->mtrr_fixed[msr - MSR_MTRRfix16K_80000 + 1];
        return true;
    case MSR_MTRRfix4K_C0000:
    case MSR_MTRRfix4K_C8000:
    case MSR_MTRRfix4K_D0000:
    case MSR_MTRRfix4K_D8000:
    case MSR_MTRRfix4K_E0000:
    case MSR_MTRRfix4K_E8000:
    case MSR_MTRRfix4K_F0000:
    case MSR_MTRRfix4K_F8000:
        *value = env->mtrr_fixed[msr - MSR_MTRRfix4K_C0000 + 3];
        return true;
    case MSR_MTRRdefType:
        *value = env->mtrr_deftype;
        return true;
    case MSR_MTRRcap:
        *value = (env->features[FEAT_1_EDX] & CPUID_MTRR)
            ? (MSR_MTRRcap_VCNT | MSR_MTRRcap_FIXRANGE_SUPPORT | MSR_MTRRcap_WC_SUPPORTED)
            : 0;
        return true;
    case MSR_MCG_CAP:
        *value = env->mcg_cap;
        return true;
    case MSR_MCG_CTL:
        *value = (env->mcg_cap & MCG_CTL_P) ? env->mcg_ctl : 0;
        return true;
    case MSR_MCG_STATUS:
        *value = env->mcg_status;
        return true;
    case MSR_IA32_MISC_ENABLE:
        *value = env->msr_ia32_misc_enable;
        return true;
    case MSR_IA32_UCODE_REV:
        *value = x86_cpu->ucode_rev;
        return true;
    case MSR_CORE_THREAD_COUNT:
        *value = cpu_x86_get_msr_core_thread_count(x86_cpu);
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
    default:
        if (msr >= MSR_MC0_CTL && msr < MSR_MC0_CTL + (4 * env->mcg_cap & 0xff)) {
            *value = env->mce_banks[msr - MSR_MC0_CTL];
            return true;
        }
        return false;
    }
}

static bool hvdbt_write_msr(void *opaque, uint32_t msr, uint64_t value)
{
    CPUState *cs = opaque;
    X86CPU *x86_cpu = X86_CPU(cs);
    CPUX86State *env = cpu_env(cs);
    if (msr >= MSR_APIC_START && msr <= MSR_APIC_END) {
        int ret;
        bql_lock();
        if (!HV(cs)->in_engine_apic) {
            hvdbt_sync_eoi_to_apic(cs);
            hvdbt_sync_tpr(cs, false);
        }
        ret = apic_msr_write(x86_cpu->apic_state, msr - MSR_APIC_START, value);
        if (ret >= 0) {
            hvdbt_after_device(opaque);
        }
        bql_unlock();
        return ret >= 0;
    }
    if (msr >= 0x40000080u && msr <= 0x400000B7u) {
        bql_lock();
        if (!HV(cs)->in_engine_apic) {
            hvdbt_sync_eoi_to_apic(cs);
            hvdbt_sync_tpr(cs, false);
        }
        bool ok = x86_hv_synic_msr_write_bql(x86_cpu, msr, value);
        hvdbt_after_device(cs);
        bql_unlock();
        return ok;
    }
    switch (msr) {
    case MSR_IA32_MPERF:
        x86_host_freq_write_mperf(cs->cpu_index, value);
        return true;
    case MSR_IA32_APERF:
        x86_host_freq_write_aperf(cs->cpu_index, value);
        return true;
    case MSR_PAT:
        env->pat = value;
        return true;
    case MSR_MTRRphysBase(0):
    case MSR_MTRRphysBase(1):
    case MSR_MTRRphysBase(2):
    case MSR_MTRRphysBase(3):
    case MSR_MTRRphysBase(4):
    case MSR_MTRRphysBase(5):
    case MSR_MTRRphysBase(6):
    case MSR_MTRRphysBase(7):
        env->mtrr_var[(msr - MSR_MTRRphysBase(0)) / 2].base = value;
        return true;
    case MSR_MTRRphysMask(0):
    case MSR_MTRRphysMask(1):
    case MSR_MTRRphysMask(2):
    case MSR_MTRRphysMask(3):
    case MSR_MTRRphysMask(4):
    case MSR_MTRRphysMask(5):
    case MSR_MTRRphysMask(6):
    case MSR_MTRRphysMask(7):
        env->mtrr_var[(msr - MSR_MTRRphysMask(0)) / 2].mask = value;
        return true;
    case MSR_MTRRfix64K_00000:
        env->mtrr_fixed[0] = value;
        return true;
    case MSR_MTRRfix16K_80000:
    case MSR_MTRRfix16K_A0000:
        env->mtrr_fixed[msr - MSR_MTRRfix16K_80000 + 1] = value;
        return true;
    case MSR_MTRRfix4K_C0000:
    case MSR_MTRRfix4K_C8000:
    case MSR_MTRRfix4K_D0000:
    case MSR_MTRRfix4K_D8000:
    case MSR_MTRRfix4K_E0000:
    case MSR_MTRRfix4K_E8000:
    case MSR_MTRRfix4K_F0000:
    case MSR_MTRRfix4K_F8000:
        env->mtrr_fixed[msr - MSR_MTRRfix4K_C0000 + 3] = value;
        return true;
    case MSR_MTRRdefType:
        env->mtrr_deftype = value;
        return true;
    case MSR_MCG_STATUS:
        env->mcg_status = value;
        return true;
    case MSR_MCG_CTL:
        if ((env->mcg_cap & MCG_CTL_P) && (value == 0 || value == ~(uint64_t)0)) {
            env->mcg_ctl = value;
        }
        return true;
    case MSR_IA32_MISC_ENABLE:
        env->msr_ia32_misc_enable = value;
        return true;
    case MSR_IA32_UCODE_REV: /* 0x8b: ignored by QEMU TCG */
    case 0x1D9:              /* IA32_DEBUGCTL: ignored by QEMU TCG */
        return true;
    default:
        if (msr >= MSR_MC0_CTL && msr < MSR_MC0_CTL + (4 * env->mcg_cap & 0xff)) {
            uint32_t offset = msr - MSR_MC0_CTL;
            if ((offset & 0x3) != 0 || value == 0 || value == ~(uint64_t)0) {
                env->mce_banks[offset] = value;
            }
            return true;
        }
        return false;
    }
}

static inline void hvdbt_apply_cpuid_overrides(CPUX86State *env, uint32_t leaf,
                                               uint32_t out[4])
{
    bool custom_tsc = env->user_tsc_khz > 0;
    if (leaf == 0) {
        uint32_t min_level = custom_tsc ? 0x15u : 0x16u;
        if (out[0] < min_level) {
            out[0] = min_level;
        }
    } else if (leaf == 6 && !custom_tsc && x86_host_freq_max_mhz() > 0) {
        out[2] |= CPUID_6_ECX_APERF_MPERF;
    } else if (leaf == 0x15 &&
               (env->cpuid_level < 0x15 || out[0] == 0 || out[1] == 0)) {
        x86_host_freq_get_cpuid15(env->user_tsc_khz,
                                  &out[0], &out[1], &out[2], &out[3]);
    } else if (leaf == 0x16 && !custom_tsc) {
        uint32_t base_mhz = 0;
        uint32_t max_mhz = 0;
        x86_host_freq_get_cpuid16(&base_mhz, &max_mhz);
        out[0] = base_mhz & 0xffffu;
        out[1] = max_mhz & 0xffffu;
        out[2] = max_mhz > 0 ? 100u : 0u;
        out[3] = 0;
    } else if (leaf == 0x80000007) {
        out[3] |= (1u << 8); /* Invariant TSC: Apple Silicon cntvct_el0 is constant-rate */
    }
}

static void hvdbt_cpuid(void *opaque, uint32_t leaf, uint32_t subleaf, uint32_t out[4])
{
    CPUState *cs = opaque;
    CPUX86State *env = cpu_env(cs);
    cpu_x86_cpuid(env, leaf, subleaf, &out[0], &out[1], &out[2], &out[3]);
    hvdbt_apply_cpuid_overrides(env, leaf, out);
}

static void hvdbt_cpuid_ex(void *opaque, uint32_t leaf, uint32_t subleaf, uint64_t args_va,
                           uint64_t cr3, uint64_t cr0, uint64_t cr4, uint64_t efer,
                           uint64_t xcr0, uint32_t cpl, uint32_t out[4])
{
    CPUState *cs = opaque;
    CPUX86State *env = cpu_env(cs);
    (void)args_va;
    (void)cr3;
    (void)cr0;
    (void)efer;
    (void)cpl;
    env->cr[4] = cr4;
    env->xcr0 = xcr0;
    cpu_x86_cpuid(env, leaf, subleaf, &out[0], &out[1], &out[2], &out[3]);
    hvdbt_apply_cpuid_overrides(env, leaf, out);
}

static int hvdbt_qos_policy(void)
{
    static int mode = -1; /* 0=adaptive (opt-in), 1=perf, 2=eco, 3=off (default: steady user_initiated) */
    if (unlikely(mode < 0)) {
        const char *s = getenv("LC_HVDBT_QOS");
        if (s && strcmp(s, "perf") == 0) {
            mode = 1;
        } else if (s && strcmp(s, "eco") == 0) {
            mode = 2;
        } else if (s && strcmp(s, "adaptive") == 0) {
            mode = 0;
        } else {
            mode = 3;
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

/* Switch QEMU's Mach task category between TASK_FOREGROUND_APPLICATION during
 * active tier >= 3 guest compute bursts and TASK_DEFAULT_APPLICATION when all
 * vCPUs are idle so macOS timer coalescing and energy-efficient placement
 * apply without throttling background compute bursts. */
static void hvdbt_set_task_compute_active(bool active)
{
#ifdef __APPLE__
    int want = active ? 1 : 0;
    pthread_mutex_lock(&hv_qos_policy_lock);
    if (hv_qos_task_fg_cur != want) {
        hv_qos_task_fg_cur = want;
        task_category_policy_data_t cat = {
            .role = active ? TASK_FOREGROUND_APPLICATION
                           : TASK_DEFAULT_APPLICATION
        };
        (void)task_policy_set(mach_task_self(), TASK_CATEGORY_POLICY,
                              (task_policy_t)&cat, TASK_CATEGORY_POLICY_COUNT);
    }
    pthread_mutex_unlock(&hv_qos_policy_lock);
#else
    (void)active;
#endif
}

static void hvdbt_qos_update_compute_state(HvCpu *cpu, uint8_t new_tier, uint64_t wall_now)
{
    int idx = cpu->cs ? cpu->cs->cpu_index : -1;
    if (idx < 0 || idx >= HVDBT_MAX_CPUS) {
        return;
    }
    uint64_t bit = 1ULL << idx;
    /* Only P-core compute bursts (tier >= 3: >= 4 ms dense burst or >= 25% duty)
     * raise TASK_FOREGROUND_APPLICATION; tier-2 (13%..24%) blips stay default. */
    if (new_tier >= 3) {
        uint64_t old = __atomic_fetch_or(&hv.qos_busy_mask, bit, __ATOMIC_SEQ_CST);
        __atomic_store_n(&hv.qos_idle_since_ns, 0ULL, __ATOMIC_RELEASE);
        if (old == 0 || !__atomic_load_n(&hv.qos_compute_active, __ATOMIC_ACQUIRE)) {
            if (__atomic_exchange_n(&hv.qos_compute_active, 1u, __ATOMIC_SEQ_CST) == 0u) {
                hvdbt_set_task_compute_active(true);
            }
        }
    } else {
        uint64_t after = __atomic_and_fetch(&hv.qos_busy_mask, ~bit, __ATOMIC_SEQ_CST);
        if (after == 0) {
            uint64_t expected = 0ULL;
            __atomic_compare_exchange_n(&hv.qos_idle_since_ns, &expected, wall_now,
                                        false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED);
        }
    }
}

static void hvdbt_qos_maybe_release_compute(uint64_t wall_now)
{
    if (!__atomic_load_n(&hv.qos_compute_active, __ATOMIC_RELAXED)) {
        return;
    }
    if (__atomic_load_n(&hv.qos_busy_mask, __ATOMIC_ACQUIRE) != 0) {
        return;
    }
    uint64_t since = __atomic_load_n(&hv.qos_idle_since_ns, __ATOMIC_ACQUIRE);
    if (since != 0 && wall_now > since && (wall_now - since) >= 1000000000ULL) {
        if (__atomic_load_n(&hv.qos_busy_mask, __ATOMIC_SEQ_CST) == 0 &&
            __atomic_exchange_n(&hv.qos_compute_active, 0u, __ATOMIC_SEQ_CST) == 1u) {
            /* Dekker re-check against concurrent 0 -> non-zero busy transition. */
            if (__atomic_load_n(&hv.qos_busy_mask, __ATOMIC_SEQ_CST) != 0) {
                if (__atomic_exchange_n(&hv.qos_compute_active, 1u, __ATOMIC_SEQ_CST) == 0u) {
                    hvdbt_set_task_compute_active(true);
                }
            } else {
                hvdbt_set_task_compute_active(false);
            }
        }
    }
}

/* Steady QOS_CLASS_USER_INITIATED (tier 3) by default; opt-in 3-tier adaptive QoS
 * via LC_HVDBT_QOS=adaptive (never QOS_CLASS_BACKGROUND to avoid Darwin BG throttling):
 *   tier 1: QOS_CLASS_UTILITY          (0x11, E-core placement for idle / <=12% duty)
 *   tier 2: QOS_CLASS_DEFAULT          (0x15, medium load 13%..24% duty)
 *   tier 3: QOS_CLASS_USER_INITIATED   (0x19, default steady / P-core >=0.5 ms burst or >=25% duty)
 *   tier 4: QOS_CLASS_USER_INTERACTIVE (0x21, explicit LC_HVDBT_QOS=perf only) */
static void hvdbt_apply_qos_tier(HvCpu *cpu, uint8_t tier, uint64_t wall_now)
{
    hvdbt_qos_update_compute_state(cpu, tier, wall_now);
#ifdef __APPLE__
    if (cpu->qos_tier == tier) {
        return;
    }
    cpu->qos_tier = tier;
    qos_class_t cls = QOS_CLASS_UTILITY;
    if (tier == 4) {
        cls = QOS_CLASS_USER_INTERACTIVE;
    } else if (tier == 3) {
        cls = QOS_CLASS_USER_INITIATED;
    } else if (tier == 2) {
        cls = QOS_CLASS_DEFAULT;
    }
    pthread_set_qos_class_self_np(cls, 0);
#else
    (void)cpu;
    (void)tier;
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
    if (policy == 1) {
        cpu->qos_hold_until_ns = 0;
        hvdbt_apply_qos_tier(cpu, 4, wall_now);
    } else if (policy == 2) {
        cpu->qos_hold_until_ns = 0;
        hvdbt_apply_qos_tier(cpu, 1, wall_now);
        if (cs->cpu_index == 0) {
            hvdbt_set_task_compute_active(false);
        }
    } else if (policy == 3) {
        cpu->qos_hold_until_ns = 0;
        hvdbt_apply_qos_tier(cpu, 3, wall_now);
    } else {
        cpu->qos_hold_until_ns = wall_now + 2000000000ULL;
        hvdbt_apply_qos_tier(cpu, 3, wall_now);
    }
}

static uint64_t hvdbt_qos_sleep_cap_ns(HvCpu *cpu, uint64_t wall_now)
{
    (void)cpu;
    uint64_t cap = 0;
    if (__atomic_load_n(&hv.qos_compute_active, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&hv.qos_busy_mask, __ATOMIC_ACQUIRE) == 0) {
        uint64_t since = __atomic_load_n(&hv.qos_idle_since_ns, __ATOMIC_ACQUIRE);
        if (since != 0) {
            uint64_t rel_at = since + 1000000000ULL;
            uint64_t wait_rel = rel_at > wall_now
                ? (rel_at - wall_now + 2000000ULL) : 50000000ULL;
            if (cap == 0 || wait_rel < cap) {
                cap = wait_rel;
            }
        }
    }
    return cap;
}

/* Measure real thread CPU time (CLOCK_THREAD_CPUTIME_ID) so BQL waits, HLT sleep,
 * or host preemptions never falsely promote an idle vCPU to P/Super cores. Burst
 * accumulation requires >= 50% CPU density so sparse idle timer ticks cannot
 * accumulate into false promotions. */
static uint64_t hvdbt_qos_sample(HvCpu *cpu, bool from_hlt_enter, bool from_hlt_exit)
{
    if (hvdbt_qos_policy() != 0) {
        return 0;
    }
    uint64_t wall_now = hvdbt_monotonic_ns();
    uint64_t cpu_now = hvdbt_thread_cpu_ns();
    if (unlikely(cpu->qos_win_start_ns == 0)) {
        cpu->qos_win_start_ns = wall_now;
        cpu->qos_last_wall_ns = wall_now;
        cpu->qos_last_cpu_ns = cpu_now;
        cpu->qos_win_cpu_ns = 0;
        cpu->qos_burst_cpu_ns = 0;
        cpu->qos_burst_start_ns = wall_now;
        return from_hlt_enter ? hvdbt_qos_sleep_cap_ns(cpu, wall_now) : 0;
    }

    uint64_t cpu_dt = cpu_now > cpu->qos_last_cpu_ns ? (cpu_now - cpu->qos_last_cpu_ns) : 0ULL;
    cpu->qos_last_wall_ns = wall_now;
    cpu->qos_last_cpu_ns = cpu_now;
    cpu->qos_win_cpu_ns += cpu_dt;

    if (cpu->qos_burst_cpu_ns == 0) {
        cpu->qos_burst_start_ns = wall_now > cpu_dt ? (wall_now - cpu_dt) : wall_now;
    }
    cpu->qos_burst_cpu_ns += cpu_dt;
    uint64_t burst_wall = wall_now > cpu->qos_burst_start_ns ? (wall_now - cpu->qos_burst_start_ns) : 0ULL;
    /* Discard sparse idle accumulation (< 50% CPU density across > 12 ms wall time). */
    if (burst_wall > 12000000ULL && cpu->qos_burst_cpu_ns * 2ULL < burst_wall) {
        cpu->qos_burst_cpu_ns = cpu_dt;
        cpu->qos_burst_start_ns = wall_now > cpu_dt ? (wall_now - cpu_dt) : wall_now;
        burst_wall = cpu_dt;
    }
    /* Instant promotion to P/Super cores on >= 0.5 ms dense thread CPU burst. */
    if (cpu->qos_burst_cpu_ns >= 500000ULL &&
        (burst_wall <= 1000000ULL || cpu->qos_burst_cpu_ns * 2ULL >= burst_wall)) {
        cpu->qos_hold_until_ns = wall_now + 300000000ULL;
        if (cpu->qos_tier < 3) {
            hvdbt_apply_qos_tier(cpu, 3, wall_now);
        }
    }
    (void)from_hlt_exit;

    uint64_t win_ns = wall_now > cpu->qos_win_start_ns ? (wall_now - cpu->qos_win_start_ns) : 0ULL;
    if (win_ns >= 50000000ULL) {
        uint64_t pct = (cpu->qos_win_cpu_ns * 100ULL) / win_ns;
        if (pct > 100ULL) {
            pct = 100ULL;
        }
        cpu->qos_win_start_ns = wall_now;
        cpu->qos_win_cpu_ns = 0;
        if (pct >= 25ULL) {
            cpu->qos_hold_until_ns = wall_now + 300000000ULL;
            hvdbt_apply_qos_tier(cpu, 3, wall_now);
        } else if (pct > 12ULL) {
            cpu->qos_burst_cpu_ns = 0;
            cpu->qos_burst_start_ns = wall_now;
            if (cpu->qos_tier < 2 || wall_now >= cpu->qos_hold_until_ns) {
                hvdbt_apply_qos_tier(cpu, 2, wall_now);
            }
        } else {
            cpu->qos_burst_cpu_ns = 0;
            cpu->qos_burst_start_ns = wall_now;
            if (wall_now >= cpu->qos_hold_until_ns) {
                hvdbt_apply_qos_tier(cpu, 1, wall_now);
            }
        }
    }
    hvdbt_qos_maybe_release_compute(wall_now);
    return from_hlt_enter ? hvdbt_qos_sleep_cap_ns(cpu, wall_now) : 0;
}

static void hvdbt_qos_sample_throttled(HvCpu *cpu)
{
    if (hvdbt_qos_policy() != 0) {
        return;
    }
    uint64_t wall_now = hvdbt_monotonic_ns();
    if (wall_now > cpu->qos_last_wall_ns && (wall_now - cpu->qos_last_wall_ns) >= 2000000ULL) {
        (void)hvdbt_qos_sample(cpu, false, false);
    }
}

static uint64_t hvdbt_qos_callback(void *opaque, bool hlt_enter, bool hlt_exit)
{
    CPUState *cs = opaque;
    HvCpu *cpu = HV(cs);
    if (hlt_enter || hlt_exit) {
        return hvdbt_qos_sample(cpu, hlt_enter, hlt_exit);
    }
    hvdbt_qos_sample_throttled(cpu);
    return 0;
}

/*
 * True when QEMU holds the BQL while it waits for this vCPU to reach
 * cpu_exec_end: another vCPU is in an exclusive section (start_exclusive
 * waits for it), or a stop is waiting (pause_all_vcpus waits for it with the
 * BQL). The boundary callback must answer without the BQL then, or it waits
 * behind the very thread that waits for the boundary. The interrupt stays
 * pending; TCG or the next engine entry re-arms the line.
 */
static bool hvdbt_bql_waits(CPUState *cs)
{
    return qatomic_read(&cs->stop) || cpu_exclusive_pending();
}

/*
 * True when QEMU is taking this vCPU out of execution, so hvdbt_run must not
 * enter the engine: hvdbt_bql_waits(), the VM is stopping, or work is queued
 * for this vCPU's TCG loop. Queued work and a VM stop do not block the
 * boundary callbacks the same way: their waiters release the BQL while they
 * wait, and answering "no interrupt" there hides a pending SIPI that an AP is
 * waiting for. The callbacks ask hvdbt_bql_waits() instead; the kick's
 * boundary still gets the vCPU back to TCG to process the work.
 */
static bool hvdbt_must_leave(CPUState *cs)
{
    return hvdbt_bql_waits(cs) || !cpu_can_run(cs) ||
           !cpu_work_list_empty(cs);
}

static bool hvdbt_has_interrupt(void *opaque)
{
    CPUState *cs = opaque;
    bool hard;

    if (!cpu_test_interrupt(cs, CPU_INTERRUPT_POLL | CPU_INTERRUPT_HARD | OTHER_INTERRUPTS)) { /* most kicks: not worth waiting for the BQL to learn it */
        return false;
    }
    if (hvdbt_bql_waits(cs)) { /* only a stop or an exclusive section waits on this vCPU: see hvdbt_bql_waits */
        return false;
    }
    APICCommonState *apic = X86_CPU(cs)->apic_state;
    HvCpu *cpu = HV(cs);
    if (!cpu->in_engine_apic) {
        bool eoi_pending = cpu->eoi_pending && qatomic_read(cpu->eoi_pending);
        if (!eoi_pending && !cpu_test_interrupt(cs, CPU_INTERRUPT_POLL | OTHER_INTERRUPTS)) {
            uint8_t cur_tpr = engine_get_tpr(cpu->engine) & 0xffu;
            if (!apic || apic->tpr == cur_tpr) {
                return cpu_test_interrupt(cs, CPU_INTERRUPT_HARD);
            }
            if (cur_tpr > apic->tpr && !cpu_test_interrupt(cs, CPU_INTERRUPT_HARD)) {
                return false;
            }
        }
    }
    bql_lock();
    if (!cpu->in_engine_apic) {
        hvdbt_sync_eoi_to_apic(cs);
    }
    if (cpu_test_interrupt(cs, OTHER_INTERRUPTS)) { /* TCG delivers these, when the boundary stop gets back to its loop */
        /* Same-thread callback inside HC_IRQ: do not call hv_vcpus_exit(self) or return true here;
         * exit_check re-reads stop_requested right after HC_IRQ and steps cleanly to a boundary. */
        engine_set_stop(HV(cs)->engine);
        bql_unlock();
        return false;
    }
    if (!cpu->in_engine_apic) {
        hvdbt_sync_tpr(cs, true);
    }
    if (cpu_test_interrupt(cs, CPU_INTERRUPT_POLL)) { /* what the IO-APIC raises from another thread, as x86_cpu_exec_interrupt handles it */
        cpu_reset_interrupt(cs, CPU_INTERRUPT_POLL);
        apic_poll_irq(X86_CPU(cs)->apic_state);
    }
    if (!cpu->in_engine_apic) {
        hvdbt_publish_irr_prio(cs);
    }
    hard = cpu_test_interrupt(cs, CPU_INTERRUPT_HARD);
    bql_unlock();
    hvdbt_qos_sample_throttled(cpu);
    return hard;
}

static int hvdbt_acknowledge_interrupt(void *opaque)
{
    CPUState *cs = opaque;
    HvCpu *cpu = HV(cs);
    int vector;

    if (hvdbt_bql_waits(cs)) { /* the boundary must not wait for the BQL: see hvdbt_bql_waits */
        return -1;
    }
    bql_lock();
    if (!cpu->in_engine_apic) {
        hvdbt_sync_eoi_to_apic(cs);
        hvdbt_sync_tpr(cs, true);
    }
    if (cpu_test_interrupt(cs, CPU_INTERRUPT_POLL)) {
        cpu_reset_interrupt(cs, CPU_INTERRUPT_POLL);
        if (X86_CPU(cs)->apic_state) {
            apic_poll_irq(X86_CPU(cs)->apic_state);
        }
    }
    if (!cpu_test_interrupt(cs, CPU_INTERRUPT_HARD)) {
        if (!cpu->in_engine_apic) {
            hvdbt_publish_irr_prio(cs);
        }
        bql_unlock();
        return -1;
    }
    cpu_reset_interrupt(cs, CPU_INTERRUPT_HARD);
    vector = cpu_get_pic_interrupt(cpu_env(cs));
    if (!cpu->in_engine_apic) {
        if (vector >= 0) {
            hvdbt_mirror_apic_to_ctx(cs);
        }
        hvdbt_publish_irr_prio(cs);
    }
    bql_unlock();
    hvdbt_qos_sample_throttled(cpu);
    return vector;
}

static int hvdbt_poll_and_ack_interrupt(void *opaque, bool can_ack, bool *still_waiting)
{
    CPUState *cs = opaque;
    HvCpu *cpu = HV(cs);
    int vector = -1;
    *still_waiting = false;

    if (!cpu_test_interrupt(cs, CPU_INTERRUPT_POLL | CPU_INTERRUPT_HARD | OTHER_INTERRUPTS)) {
        return -1;
    }
    if (hvdbt_bql_waits(cs)) {
        return -1;
    }
    bql_lock();
    if (!cpu->in_engine_apic) {
        hvdbt_sync_eoi_to_apic(cs);
    }
    if (cpu_test_interrupt(cs, CPU_INTERRUPT_POLL)) {
        cpu_reset_interrupt(cs, CPU_INTERRUPT_POLL);
        if (X86_CPU(cs)->apic_state) {
            apic_poll_irq(X86_CPU(cs)->apic_state);
        }
    }
    if (cpu_test_interrupt(cs, OTHER_INTERRUPTS)) {
        engine_set_stop(HV(cs)->engine);
    }
    if (!cpu->in_engine_apic) {
        hvdbt_sync_tpr(cs, true);
    }
    bool hard = cpu_test_interrupt(cs, CPU_INTERRUPT_HARD);
    if (hard && can_ack) {
        cpu_reset_interrupt(cs, CPU_INTERRUPT_HARD);
        vector = cpu_get_pic_interrupt(cpu_env(cs));
        if (cpu_test_interrupt(cs, CPU_INTERRUPT_POLL)) {
            cpu_reset_interrupt(cs, CPU_INTERRUPT_POLL);
            if (X86_CPU(cs)->apic_state) {
                apic_poll_irq(X86_CPU(cs)->apic_state);
            }
        }
        if (!cpu->in_engine_apic && vector >= 0) {
            hvdbt_mirror_apic_to_ctx(cs);
        }
        *still_waiting = cpu_test_interrupt(cs, CPU_INTERRUPT_HARD);
    } else {
        *still_waiting = hard;
    }
    if (!cpu->in_engine_apic) {
        hvdbt_publish_irr_prio(cs);
    }
    bql_unlock();
    hvdbt_qos_sample_throttled(cpu);
    return vector;
}

/* Sleep in-engine on HLT using a per-vCPU condvar (zero BQL contention, no TCG
 * fallback or soft-TLB flush).  Releases cpu_exec while asleep so exclusive
 * sections never wait for or kick an idle vCPU. */
static bool hvdbt_wait(void *opaque, uint64_t deadline_ns)
{
    CPUState *cs = opaque;
    HvCpu *cpu = HV(cs);

    if (!qatomic_load_acquire(&cpu->hlt_init) || hvdbt_must_leave(cs)) {
        return false;
    }

    uint64_t qos_cap_ns = hvdbt_qos_sample(cpu, true, false);

    /* Flush any EL1-deferred EOIs or lazy TPR drops into QEMU's APIC before
     * sleeping, otherwise QEMU's apic_update_irq() can see a stale ISR/TPR
     * and permanently mask incoming IPIs while this vCPU sleeps in HLT. */
    APICCommonState *apic = X86_CPU(cs)->apic_state;
    bool need_sync = !cpu->in_engine_apic &&
                     ((cpu->eoi_pending && qatomic_read(cpu->eoi_pending)) ||
                      (apic && apic->tpr != (engine_get_tpr(cpu->engine) & 0xffu)));
    if (need_sync) {
        if (hvdbt_bql_waits(cs)) {
            return false;
        }
        bql_lock();
        hvdbt_sync_eoi_to_apic(cs);
        hvdbt_sync_tpr(cs, true);
        if (apic) {
            apic_poll_irq(apic);
        }
        hvdbt_publish_irr_prio(cs);
        bql_unlock();
    }

    if (cpu_test_interrupt(cs, CPU_INTERRUPT_POLL | CPU_INTERRUPT_HARD | OTHER_INTERRUPTS)) {
        return !cpu_test_interrupt(cs, OTHER_INTERRUPTS);
    }

    uint64_t deadline_abs_ns = 0;
    if (deadline_ns != 0) {
        uint64_t clamped = MIN(deadline_ns, 3600ULL * 1000000000ULL);
        deadline_abs_ns = hvdbt_monotonic_ns() + clamped;
    }

    cpu_exec_end(cs);
    pthread_mutex_lock(&cpu->hlt_lock);
    while (!cpu->hlt_kicked && !hvdbt_must_leave(cs) &&
           !cpu_test_interrupt(cs, CPU_INTERRUPT_POLL | CPU_INTERRUPT_HARD | OTHER_INTERRUPTS)) {
        uint64_t wait_ns = 0;
        bool is_qos_cap = false;
        if (deadline_abs_ns != 0) {
            uint64_t now_ns = hvdbt_monotonic_ns();
            if (now_ns >= deadline_abs_ns) {
                break;
            }
            wait_ns = deadline_abs_ns - now_ns;
        }
        if (qos_cap_ns != 0 && (wait_ns == 0 || qos_cap_ns < wait_ns)) {
            wait_ns = qos_cap_ns;
            is_qos_cap = true;
        }
        if (wait_ns != 0) {
            if (wait_ns <= 1000ULL) {
                if (is_qos_cap) {
                    pthread_mutex_unlock(&cpu->hlt_lock);
                    qos_cap_ns = hvdbt_qos_sample(cpu, true, false);
                    pthread_mutex_lock(&cpu->hlt_lock);
                    continue;
                }
                break;
            }
            int rc;
#ifdef __APPLE__
            struct timespec rel_ts = {
                .tv_sec = (time_t)(wait_ns / 1000000000ULL),
                .tv_nsec = (long)(wait_ns % 1000000000ULL),
            };
            rc = pthread_cond_timedwait_relative_np(&cpu->hlt_cond, &cpu->hlt_lock, &rel_ts);
#else
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += (time_t)(wait_ns / 1000000000ULL);
            ts.tv_nsec += (long)(wait_ns % 1000000000ULL);
            if (ts.tv_nsec >= 1000000000L) {
                ts.tv_sec += 1;
                ts.tv_nsec -= 1000000000L;
            }
            rc = pthread_cond_timedwait(&cpu->hlt_cond, &cpu->hlt_lock, &ts);
#endif
            if (rc == ETIMEDOUT) {
                if (is_qos_cap) {
                    pthread_mutex_unlock(&cpu->hlt_lock);
                    qos_cap_ns = hvdbt_qos_sample(cpu, true, false);
                    pthread_mutex_lock(&cpu->hlt_lock);
                    continue;
                }
                break;
            }
        } else {
            pthread_cond_wait(&cpu->hlt_cond, &cpu->hlt_lock);
        }
    }
    cpu->hlt_kicked = false;
    pthread_mutex_unlock(&cpu->hlt_lock);
    cpu_exec_start(cs);

    (void)hvdbt_qos_sample(cpu, false, true);

    if (hvdbt_must_leave(cs) || cpu_test_interrupt(cs, OTHER_INTERRUPTS)) {
        return false;
    }
    return true;
}

static bool hvdbt_apic_try_inject(CPUState *cs, int vector, int trigger_mode)
{
    if (cs->cpu_index >= HVDBT_MAX_CPUS) {
        return false;
    }
    HvCpu *cpu = HV(cs);
    EngineHandle *engine = cpu->engine;
    if (!engine) {
        return false;
    }
    bool delivered = false;
    if (!engine_try_post_vector(engine, (uint8_t)vector, trigger_mode != 0, &delivered)) {
        return false;
    }
    kvm_report_irq_delivered(delivered ? 1 : 0);
    return true;
}

static void hvdbt_apic_eoi(void *opaque, uint8_t vector)
{
    CPUState *cs = opaque;
    if (HV(cs)->in_engine_apic) {
        bql_lock();
        ioapic_eoi_broadcast(vector);
        hvdbt_after_device(opaque);
        bql_unlock();
        hvdbt_qos_sample_throttled(HV(cs));
        return;
    }
    APICCommonState *apic = X86_CPU(cs)->apic_state;
    if (!apic) {
        return;
    }
    bql_lock();
    hvdbt_sync_eoi_to_apic(cs);
    hvdbt_sync_tpr(cs, false);
    uint32_t zero = 0;
    address_space_write(&address_space_memory,
                        (apic->apicbase & MSR_IA32_APICBASE_BASE) + 0xb0,
                        MEMTXATTRS_UNSPECIFIED, &zero, 4);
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

    bql_lock();
    if (!HV(cs)->in_engine_apic) {
        hvdbt_sync_eoi_to_apic(cs);
        hvdbt_sync_tpr(cs, false);
    }
    if (apic->apicbase & MSR_IA32_APICBASE_EXTD) {
        apic_msr_write(apic, 0x30, icr);
    } else {
        apic->icr[1] = icr >> 32;
        hvdbt_name_device(apic->apicbase & MSR_IA32_APICBASE_BASE);
        uint32_t low = icr;
        address_space_write(&address_space_memory, (apic->apicbase & MSR_IA32_APICBASE_BASE) + 0x300, MEMTXATTRS_UNSPECIFIED, &low, 4);
    }
    hvdbt_after_device(opaque);
    bql_unlock();
    hvdbt_qos_sample_throttled(HV(cs));
}

/* ---- State ---- */

static bool hvdbt_read_descriptor(CPUState *cs, uint16_t sel, uint32_t *e, unsigned words)
{
    CPUX86State *env = cpu_env(cs);
    uint64_t table = sel & 4 ? env->ldt.base : env->gdt.base;
    uint8_t bytes[16];

    if (cpu_memory_rw_debug(cs, table + (sel & ~7), bytes, words * 4, false)) {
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
    /* TCG owns the architectural state here. Every input to engine_set_state
     * is populated below; the engine's internal APIC state stays in place.
     * Don't read the old FPSR and 16 SIMD registers just to overwrite them. */
    EngineX86State s = { 0 };

    memcpy(s.gpr, env->regs, sizeof s.gpr);
    {
        APICCommonState *apic = X86_CPU(cs)->apic_state;
        bool mapped = apic && (apic->apicbase & MSR_IA32_APICBASE_ENABLE) && !(apic->apicbase & MSR_IA32_APICBASE_EXTD);
        s.hybrid_apic_page = mapped ? apic->apicbase & MSR_IA32_APICBASE_BASE : 0;
        s.hybrid_icr_lo = apic ? apic->icr[0] : 0;
        s.hybrid_icr_hi = apic ? apic->icr[1] : 0;
        s.apic_tpr = apic ? apic->tpr : 0;
    }
    s.rip = env->eip;
    s.rflags = env->eflags; /* cpu_exec_exit made it whole */
    s.cr0 = env->cr[0];
    s.cr2 = env->cr[2];
    s.cr3 = env->cr[3];
    s.cr4 = env->cr[4];
    s.efer = env->efer;
    s.star = env->star;
    s.lstar = env->lstar;
    s.cstar = env->cstar;
    s.sfmask = env->fmask;
    s.fs_base = env->segs[R_FS].base;
    s.gs_base = env->segs[R_GS].base;
    s.kernel_gs_base = env->kernelgsbase;
    s.tsc_aux = env->tsc_aux;
    s.gdt_base = env->gdt.base;
    s.gdt_limit = env->gdt.limit;
    s.idt_base = env->idt.base;
    s.idt_limit = env->idt.limit;
    s.tss_base = env->tr.base;
    s.tss_limit = env->tr.limit;
    for (int i = 0; i < 6; i++) {
        s.sel[i] = env->segs[i].selector; /* the same order: es cs ss ds fs gs */
    }
    s.tr = env->tr.selector;
    s.ldtr = env->ldt.selector;
    s.ldt_base = env->ldt.base;
    s.ldt_limit = env->ldt.limit;
    s.compat = !(env->hflags & HF_CS64_MASK);
    s.seg_bad = hvdbt_seg_bad(env);
    s.sysenter_cs = env->sysenter_cs;
    s.sysenter_esp = env->sysenter_esp;
    s.sysenter_eip = env->sysenter_eip;
    s.cpl = env->hflags & HF_CPL_MASK;
    update_mxcsr_from_sse_status(env);
    s.mxcsr = env->mxcsr;
    for (int i = 0; i < 16; i++) {
        s.xmm[i][0] = env->xmm_regs[i].ZMM_Q(0);
        s.xmm[i][1] = env->xmm_regs[i].ZMM_Q(1);
        s.ymm_hi[i][0] = env->xmm_regs[i].ZMM_Q(2);
        s.ymm_hi[i][1] = env->xmm_regs[i].ZMM_Q(3);
    }
    s.xcr0 = env->xcr0;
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
    s.irq_shadow = (env->hflags & HF_INHIBIT_IRQ_MASK) ? 1 : 0;
    engine_set_state(HV(cs)->engine, &s);

    /* Sync QEMU's local APIC into the engine's in-VM APIC so x2APIC/xAPIC
     * timer, EOI, TPR, Fixed IPI, and HLT run without BQL contention. */
    {
        APICCommonState *apic = X86_CPU(cs)->apic_state;
        EngineApicState as = { 0 };
        if (apic && (apic->apicbase & MSR_IA32_APICBASE_ENABLE) && !apic->vapic_paddr) {
            if (cpu_test_interrupt(cs, CPU_INTERRUPT_POLL)) {
                cpu_reset_interrupt(cs, CPU_INTERRUPT_POLL);
                apic_poll_irq(apic);
            }
            bool x2 = (apic->apicbase & MSR_IA32_APICBASE_EXTD) != 0;
            as.apic_base = apic->apicbase & MSR_IA32_APICBASE_BASE;
            as.enabled = 1;
            as.x2apic = x2 ? 1 : 0;
            as.id = (uint32_t)apic->id << 24;
            as.id_x2 = apic->initial_apic_id;
            as.tpr = apic->tpr;
            as.ldr = x2 ? apic->extended_log_dest : ((uint32_t)apic->log_dest << 24);
            as.dfr = ((uint32_t)apic->dest_mode << 28) | 0xfffffffu;
            as.svr = apic->spurious_vec;
            as.icr_lo = apic->icr[0];
            as.icr_hi = apic->icr[1];
            as.lvt_timer = apic->lvt[APIC_LVT_TIMER];
            as.tmict = apic->initial_count;
            as.tdcr = apic->divide_conf;
            for (int i = 0; i < 5; i++) {
                as.lvt[i] = apic->lvt[i + 1];
            }
            for (int i = 0; i < 8; i++) {
                as.isr[i] = apic->isr[i];
                as.tmr[i] = apic->tmr[i];
                as.irr[i] = apic->irr[i];
                apic->irr[i] = 0;
            }
            if (timer_pending(apic->timer)) {
                int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
                int64_t rem = apic->next_time - now;
                as.remaining_ns = rem > 0 ? (uint64_t)rem : 1;
                timer_del(apic->timer);
                apic->timer_expiry = -1;
            } else if (apic->initial_count && (apic->lvt[APIC_LVT_TIMER] & APIC_LVT_MASKED)) {
                uint32_t cur = apic_get_current_count(apic);
                as.remaining_ns = cur ? ((uint64_t)cur << apic->count_shift) : 0;
            }
            /* Clear CPU_INTERRUPT_HARD if no legacy 8259 PIC ExtINT is pending. */
            apic_poll_irq(apic);
            HV(cs)->in_engine_apic = true;
        } else {
            HV(cs)->in_engine_apic = false;
        }
        engine_apic_sync_from_host(HV(cs)->engine, &as);
    }
    if (!HV(cs)->in_engine_apic) {
        hvdbt_mirror_apic_to_ctx(cs);
        hvdbt_publish_irr_prio(cs);
    }
    if (!hv.hpet_synced) {
        hv.hpet_synced = true;
        hvdbt_sync_hpet();
    }
    if (!hv.pm_tmr_synced) {
        hv.pm_tmr_synced = true;
        hvdbt_sync_pm_tmr();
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

/*
 * Copy the engine's complete architectural state back into CPUX86State. This is
 * everything TCG needs to resume at the returned RIP: all GPRs (so RSP too) and
 * RIP/RFLAGS; CR0/CR2/CR3/CR4 and EFER; STAR/LSTAR/CSTAR/SFMASK, SYSENTER and
 * KERNELGSBASE; GDTR and IDTR; the six segment caches plus TR and LDTR; the
 * interrupt shadow; and the x87/MMX/SSE state (MXCSR, XMM0-15, the eight x87
 * registers with TOP and tags, FCW/FSW/FOP and the last instruction pointers).
 * The TLB is flushed last, so the walks that follow use the CR3 copied above.
 */
static void hvdbt_get_state(CPUState *cs)
{
    CPUX86State *env = cpu_env(cs);
    EngineX86State s;

    if (!HV(cs)->in_engine_apic) {
        hvdbt_sync_eoi_to_apic(cs);
    }
    engine_get_state(HV(cs)->engine, &s);
    if (HV(cs)->in_engine_apic) {
        APICCommonState *apic = X86_CPU(cs)->apic_state;
        EngineApicState as;
        HV(cs)->in_engine_apic = false;
        engine_apic_sync_to_host(HV(cs)->engine, &as);
        if (apic) {
            bool x2 = (apic->apicbase & MSR_IA32_APICBASE_EXTD) != 0;
            if (!x2) {
                apic->id = (uint8_t)(as.id >> 24);
                apic->log_dest = (uint8_t)(as.ldr >> 24);
                apic->dest_mode = (uint8_t)(as.dfr >> 28);
            }
            apic->tpr = (uint8_t)as.tpr;
            apic->spurious_vec = as.svr;
            apic->icr[0] = as.icr_lo;
            apic->icr[1] = as.icr_hi;
            apic->lvt[APIC_LVT_TIMER] = as.lvt_timer;
            apic->initial_count = as.tmict;
            apic->divide_conf = as.tdcr & 0xb;
            int div_v = (apic->divide_conf & 3) | ((apic->divide_conf >> 1) & 4);
            apic->count_shift = (div_v + 1) & 7;
            for (int i = 0; i < 5; i++) {
                apic->lvt[i + 1] = as.lvt[i];
            }
            for (int i = 0; i < 8; i++) {
                apic->isr[i] = as.isr[i];
                apic->tmr[i] = as.tmr[i];
                apic->irr[i] |= as.irr[i];
            }
            if (as.remaining_ns > 0 && apic->initial_count) {
                int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
                uint64_t total_ns = ((uint64_t)apic->initial_count + 1) << apic->count_shift;
                int64_t elapsed_ns = as.remaining_ns < total_ns ? (int64_t)(total_ns - as.remaining_ns) : 0;
                apic->initial_count_load_time = now - elapsed_ns;
                apic->next_time = now + (int64_t)as.remaining_ns;
                if (!(apic->lvt[APIC_LVT_TIMER] & APIC_LVT_MASKED)) {
                    apic->timer_expiry = apic->next_time;
                    timer_mod(apic->timer, apic->next_time);
                } else {
                    apic->timer_expiry = -1;
                    timer_del(apic->timer);
                }
            } else {
                apic->timer_expiry = -1;
                timer_del(apic->timer);
            }
            apic_poll_irq(apic);
        }
    } else if (X86_CPU(cs)->apic_state) { /* TCG may be the one to read them next, or to finish an IPI begun here */
        APICCommonState *apic = X86_CPU(cs)->apic_state;
        apic->icr[0] = s.hybrid_icr_lo;
        apic->icr[1] = s.hybrid_icr_hi;
        if (apic->tpr != s.apic_tpr) {
            apic->tpr = s.apic_tpr;
            apic_poll_irq(apic);
        }
    }
    memcpy(env->regs, s.gpr, sizeof s.gpr);
    env->eip = s.rip;
    env->eflags = s.rflags; /* cpu_exec_enter splits it again */
    env->cr[0] = s.cr0;
    env->cr[2] = s.cr2;
    env->cr[3] = s.cr3;
    env->cr[4] = s.cr4;
    env->efer = s.efer | MSR_EFER_LMA;
    env->star = s.star;
    env->lstar = s.lstar;
    env->cstar = s.cstar;
    env->fmask = s.sfmask;
    env->sysenter_cs = s.sysenter_cs;
    env->sysenter_esp = s.sysenter_esp;
    env->sysenter_eip = s.sysenter_eip;
    env->kernelgsbase = s.kernel_gs_base;
    env->tsc_aux = s.tsc_aux;
    env->gdt.base = s.gdt_base;
    env->gdt.limit = s.gdt_limit;
    env->idt.base = s.idt_base;
    env->idt.limit = s.idt_limit;
    env->hflags |= HF_LMA_MASK; /* for the page walks below */

    if (env->tr.selector != s.tr) {
        env->tr.selector = s.tr;
        env->tr.flags = DESC_P_MASK | (11 << DESC_TYPE_SHIFT);
    }
    env->tr.base = s.tss_base;
    env->tr.limit = s.tss_limit;
    if (env->ldt.selector != s.ldtr) { /* the monitor's lldt keeps only the selector */
        uint32_t e[4] = { 0, 0, 0, 0 };
        if (s.ldtr & ~3) {
            hvdbt_read_descriptor(cs, s.ldtr & ~4, e, 4);
        }
        cpu_x86_load_seg_cache(env, R_LDTR, s.ldtr, hvdbt_desc_base(e) | ((uint64_t)e[2] << 32), hvdbt_desc_limit(e), e[1]);
    }
    env->ldt.base = s.ldt_base;
    env->ldt.limit = s.ldt_limit;
    for (int i = 0; i < 6; i++) {
        hvdbt_load_segment(cs, i, s.sel[i], s.cpl);
    }
    /* sysenter and sysexit take these from the instruction, whatever the table says of the selector. */
    env->segs[R_CS].flags = (env->segs[R_CS].flags & ~(DESC_L_MASK | DESC_B_MASK)) | (s.compat ? DESC_B_MASK : DESC_L_MASK);
    if (s.compat) {
        env->segs[R_SS].flags |= DESC_B_MASK;
    }
    env->segs[R_FS].base = s.fs_base;
    env->segs[R_GS].base = s.gs_base;
    env->xcr0 = s.xcr0;
    x86_update_hflags(env);
    env->hflags = (env->hflags & ~(HF_INHIBIT_IRQ_MASK | HF_SMAP_MASK | HF_UMIP_MASK)) |
        (s.irq_shadow ? HF_INHIBIT_IRQ_MASK : 0) |
        (((s.cr4 & CR4_SMAP_MASK) && (env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_SMAP)) ? HF_SMAP_MASK : 0) |
        (((s.cr4 & CR4_UMIP_MASK) && (env->features[FEAT_7_0_ECX] & CPUID_7_0_ECX_UMIP)) ? HF_UMIP_MASK : 0);
    cpu_sync_bndcs_hflags(env);
    cpu_sync_avx_hflag(env);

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
    /* Defer the TCG soft-TLB / tb_jmp_cache flush until TCG actually executes:
     * ENGINE_RUN_BOUNDARY exits that re-enter hvdbt_run without running TCG
     * never touch TCG's soft TLB or jump cache. */
    HV(cs)->tlb_stale = true;
}

static inline void hvdbt_flush_stale_tlb(CPUState *cs)
{
    HvCpu *cpu = HV(cs);
    if (cpu->tlb_stale) {
        cpu->tlb_stale = false;
        tlb_flush(cs);
    }
}

/* ---- The other direction: TCG and DMA writing what the engine translated or shadows ---- */

/* Returns whether the engine tracks any page in the range (code it translated,
 * a page table it shadows). Before the engine exists, and outside RAM, it does not. */
static bool hvdbt_note_write(uint64_t addr, uint64_t len, bool by_tcg)
{
    EngineHandle *engine = __atomic_load_n(&hv.engine, __ATOMIC_ACQUIRE);
    bool tracked = false;

    if (!engine || !len || addr < hv.ram_base || addr >= hv.ram_base + hv.ram_bytes) {
        return false;
    }
    if (by_tcg) {
        HvCpu *cpu = HV(current_cpu);
        if (!cpu->protect_all) {
            hvdbt_write_span_note(&cpu->written, addr,
                MIN(len, hv.ram_bytes - (addr - hv.ram_base)), TARGET_PAGE_SIZE);
        }
    }
    uint64_t off = addr - hv.ram_base;
    if (off < hv.below_4g) {
        uint64_t n = MIN(len, hv.below_4g - off);
        tracked |= engine_note_write(engine, off, n);
        off += n;
        len -= n;
    }
    if (len) {
        tracked |= engine_note_write(engine, HIGH_RAM + off - hv.below_4g, len);
    }
    return tracked;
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
    MachineState *ms = opaque;
    uint64_t gpa = int128_get64(start), bytes = int128_get64(len);
    uint64_t expect = gpa >= HIGH_RAM ? gpa - HIGH_RAM + hv.below_4g : gpa;

    if (mr != ms->ram || offset != expect) {
        engine_mark_device(hv.engine, gpa, bytes);
    }
    return false;
}

static void hvdbt_write_tally_at_exit(void)
{
    for (int i = 0; i < HVDBT_MAX_CPUS; i++) {
        if (hv_cpus[i].engine) {
            engine_tally_write(hv_cpus[i].engine);
        }
    }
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
        .cpuid_ex = hvdbt_cpuid_ex,
        .acknowledge_interrupt = hvdbt_acknowledge_interrupt,
        .has_interrupt_waiting = hvdbt_has_interrupt,
        .wait_for_interrupt = hvdbt_wait,
        .apic_eoi = hvdbt_apic_eoi,
        .apic_icr = hvdbt_apic_icr,
        .poll_and_ack_interrupt = hvdbt_poll_and_ack_interrupt,
        .qos_sample = hvdbt_qos_callback,
    };
}

static void *hvdbt_watchdog(void *arg);
static void hvdbt_find_kernel(CPUState *cs);

/* A reset, which a snapshot load also starts with: RAM is about to change with nothing telling the engine. vCPUs are paused. */
static void hvdbt_reset(void *opaque)
{
    engine_forget_all(hv.engine);
    hv.hpet_synced = false;
    hv.pm_tmr_synced = false;
    if (hv.engine) {
        engine_set_hpet(hv.engine, false, 0);
        engine_set_pm_tmr(hv.engine, false, 0);
    }
    if (hvdbt_qos_policy() == 0) {
        __atomic_store_n(&hv.qos_busy_mask, 0ULL, __ATOMIC_SEQ_CST);
        __atomic_store_n(&hv.qos_idle_since_ns, 0ULL, __ATOMIC_RELEASE);
        if (__atomic_exchange_n(&hv.qos_compute_active, 0u, __ATOMIC_SEQ_CST) != 0u) {
            hvdbt_set_task_compute_active(false);
        }
    }
    for (int i = 0; i < HVDBT_MAX_CPUS; i++) {
        hv_cpus[i].in_engine_apic = false;
        hv_cpus[i].until_kernel = true;
        hv_cpus[i].protect_all = true;
        hv_cpus[i].tcg_only = false; /* a VM reset puts such a vCPU back on the engine */
        hv_cpus[i].tlb_stale = false;
        hv_cpus[i].refused[0] = 0;
        hv_cpus[i].fallback_quantum = false;
        hv_cpus[i].fallback_isolated = false;
        hv_cpus[i].fallback_hard_tripped = false;
        hv_cpus[i].fallback_left = 0;
        hv_cpus[i].fallback_step = 0;
        hv_cpus[i].fallback_entry_cpl = 0;
        hv_cpus[i].fallback_entry_cr3 = 0;
        hv_cpus[i].fallback_last_ext_ns = 0;
        memset(hv_cpus[i].fallback_hist, 0, sizeof(hv_cpus[i].fallback_hist));
        hv_cpus[i].fallback_hist_next = 0;
        hv_cpus[i].transition_guard = false;
        hv_cpus[i].qos_need_reset = true;
    }
}

static bool hvdbt_create(CPUState *cs)
{
    MachineState *ms = current_machine;
    X86MachineState *x86ms = X86_MACHINE(ms);
    CPUX86State *env = cpu_env(cs);
    const char *tally = getenv("LC_HVDBT_TALLY");
    if (!tally) {
        tally = getenv("VAG_HVDBT_TALLY");
    }

    if (x86ms->above_4g_mem_size && x86ms->above_4g_mem_start != HIGH_RAM) {
        error_report("hvdbt: RAM above 4 GB starts at 0x%" PRIx64 ": staying on TCG", x86ms->above_4g_mem_start);
        return false;
    }
    const char *x87_mode_env = getenv("VAG_X87_MODE");
    uint32_t x87_mode = ENGINE_X87_MODE_BALANCED;
    const char *x87_mode_name = "balanced";
    if (x87_mode_env) {
        if (strcmp(x87_mode_env, "accurate") == 0) {
            x87_mode = ENGINE_X87_MODE_ACCURATE;
            x87_mode_name = "accurate";
        } else if (strcmp(x87_mode_env, "fast") == 0) {
            x87_mode = ENGINE_X87_MODE_FAST;
            x87_mode_name = "fast";
        }
    }
    const char *fast_flags_env = getenv("LC_HVDBT_FAST_FLAGS");
    const char *precise_flags_env = getenv("LC_HVDBT_PRECISE_FLAGS");
    bool precise_flags = true;
    if (fast_flags_env && fast_flags_env[0]) {
        precise_flags = (strcmp(fast_flags_env, "0") == 0);
    }
    if (precise_flags_env && precise_flags_env[0]) {
        precise_flags = (strcmp(precise_flags_env, "0") != 0);
    }
    EngineConfig config = {
        .ram_bytes = ms->ram_size,
        .ram_host = memory_region_get_ram_ptr(ms->ram),
        .ram_below_4g = x86ms->above_4g_mem_size ? x86ms->below_4g_mem_size : 0,
        .kernel_model = true,
        .precise_flags = precise_flags,
        .tso = true,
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
    HV(cs)->cs = cs;
    HV(cs)->protect_all = true;
    HV(cs)->engine = engine;
    HV(cs)->qos_need_reset = false;
    hvdbt_set_qos(cs);
    hv.engine = engine; /* hvdbt_mark_device reads it, and nothing else can until the release below */

    /* shortcut: the memory map as it stands at hand-off. A BAR or PAM change after this isn't seen; a low-RAM remap would need a MemoryListener. */
    WITH_RCU_READ_LOCK_GUARD() {
        flatview_for_each_range(address_space_to_flatview(&address_space_memory), hvdbt_mark_device, ms);
    }
    qemu_register_reset(hvdbt_reset, NULL);
    __atomic_store_n(&hv.engine, engine, __ATOMIC_RELEASE);
    if (!getenv("LC_HVDBT_NO_DIRECT")) {
        BQL_LOCK_GUARD();
        memory_listener_register(&hvdbt_direct_listener, &address_space_memory);
    }
    if (tally) {
        engine_tally_start(engine, tally);
        atexit(hvdbt_write_tally_at_exit);
    }
    hvdbt_find_kernel(cs);
    if (getenv("LC_HVDBT_KERNEL")) {
        hvdbt_dump_kernel(cs, getenv("LC_HVDBT_KERNEL"));
    }
    if (getenv("VIM_HYBRID_WATCHDOG")) {
        QemuThread watchdog;
        qemu_thread_create(&watchdog, "hvdbt-watchdog", hvdbt_watchdog, cs, QEMU_THREAD_DETACHED);
    }
    info_report("hvdbt: the engine takes over at rip 0x%" PRIx64 ", cr3 0x%" PRIx64 ", x87=%s",
                (uint64_t)env->eip, (uint64_t)env->cr[3], x87_mode_name);
    return true;
}

/* Another vCPU joins the VM on its own thread, as HVF requires. The first made it and said how many there would be. */
static bool hvdbt_create_secondary(CPUState *cs)
{
    const char *tally = getenv("LC_HVDBT_TALLY");
    if (!tally) {
        tally = getenv("VAG_HVDBT_TALLY");
    }
    EngineMachineOps ops;

    hvdbt_set_ops(&ops, cs);
    HvCpu *cpu = HV(cs);
    cpu->engine = engine_create_secondary(hv.engine, cs->cpu_index, &ops);
    if (!cpu->engine) {
        error_report("hvdbt: vCPU %d would not join the engine", cs->cpu_index);
        return false;
    }
    cpu->cs = cs;
    cpu->protect_all = true;
    cpu->qos_need_reset = false;
    hvdbt_set_qos(cs);
    if (tally) {
        g_autofree char *path = g_strdup_printf("%s.cpu%d", tally, cs->cpu_index);
        engine_tally_start(cpu->engine, path);
    }
    if (getenv("VIM_HYBRID_WATCHDOG")) {
        QemuThread watchdog;
        qemu_thread_create(&watchdog, "hvdbt-watchdog", hvdbt_watchdog, cs, QEMU_THREAD_DETACHED);
    }
    info_report("hvdbt: vCPU %d joins at rip 0x%" PRIx64, cs->cpu_index, (uint64_t)cpu_env(cs)->eip);
    return true;
}

/*
 * An application processor's state is live once the kernel has switched it to its own stack and installed its own IDT:
 * only then do rsp, CR3, GDTR and IDTR describe the AP, rather than the snapshot the firmware left behind. Handing the
 * engine that snapshot made it reset the VM at the AP's first kernel access (rsp 0, the boot CR3, stale GDT/IDT).
 * CR4.PAE is not a liveness signal: firmware sets it before the kernel reaches the AP, and the stale snapshot had it
 * set. CR4.MCE is what XNU and Windows enable on every CPU before they take kernel interrupts, so the gate requires
 * that bit; long mode already implies PAE.
 */
static bool hvdbt_ap_state_live(CPUX86State *env)
{
    /* Vista (NT 6.0) brings APs into the 64-bit kernel with CR4=0x6b8
     * (and transiently 0x638 during global TLB flushes) before enabling
     * CR4.MCE, whereas boot snapshots have rsp=0 and low/stale GDT/IDT.
     * Require a kernel-high stack, kernel GDT/IDT, and either MCE or OSFXSR. */
    return env->regs[R_ESP] >= HVDBT_KERNEL_ADDR_MIN &&
           env->idt.base >= HVDBT_KERNEL_ADDR_MIN &&
           env->gdt.base >= HVDBT_KERNEL_ADDR_MIN &&
           (env->cr[4] & (CR4_MCE_MASK | CR4_OSFXSR_MASK));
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

    if (hv.dead) {
        return false;
    }
    /*
     * ENGINE_RUN_TCG: part 0 reached the point where the engine would need a stop-the-world reset. This
     * vCPU stays in TCG for the rest of the VM's life; hvdbt_reset clears the flag on a reset or reboot.
     * Its peers keep their translated blocks, and the APIC stays QEMU's, so interrupts arrive normally.
     */
    if (cpu->tcg_only) {
        return false;
    }
    /*
     * Firmware and boot loaders run identity-mapped, and XNU's vstart is the first thing in the high half. An application processor gets there through TCG's real mode, and
     * waits on TCG until the first vCPU has made the VM.
     */
    if (!cpu->engine && ((int64_t)pc >= 0 || (cs->cpu_index && !__atomic_load_n(&hv.engine, __ATOMIC_ACQUIRE)))) {
        cpu->tcg_ran = true;
        return false;
    }
    if (cpu->until_kernel) {
        if ((int64_t)pc >= 0) {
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
    if (cs->cpu_index > 0 && hvdbt_ap_tcg) {
        /* ENGINE_AP_TCG=1: never hand an AP to the engine, even once its state is live. */
        snprintf(why, sizeof why, "refused: ENGINE_AP_TCG");
        cpu->tcg_ran = true;
        if (strcmp(why, cpu->refused)) { /* on a change only: this runs at each TB miss while on TCG */
            info_report("hvdbt: vCPU %d AP hand-off stays on TCG: ENGINE_AP_TCG=1", cs->cpu_index);
        }
    } else if (cs->cpu_index > 0 && !cpu->engine && !hvdbt_ap_state_live(env)) {
        /* Taking the boot snapshot over here hands the engine a zero rsp and
         * the boot CR3, and it resets the VM. Once cpu->engine exists the AP
         * has already joined the live kernel and may legitimately fall back to
         * TCG in Ring 3 with a user-mode rsp (< HVDBT_KERNEL_ADDR_MIN). */
        snprintf(why, sizeof why, "refused: AP state not live");
        if (strcmp(why, cpu->refused)) { /* on a change only: this runs at each TB miss while on TCG */
            /* A diagnostic, not a rule: a boot CR3 is a symptom of the stale
             * snapshot, so report the state instead of matching that value. */
            info_report("hvdbt: vCPU %d AP hand-off stays on TCG: rsp 0x%" PRIx64
                        ", cr3 0x%" PRIx64 ", cr4 0x%" PRIx64,
                        cs->cpu_index, (uint64_t)env->regs[R_ESP],
                        (uint64_t)env->cr[3], (uint64_t)env->cr[4]);
        }
    } else if (!(flags & HF_CS64_MASK)) {
        const SegmentCache *cseg = &env->segs[R_CS], *sseg = &env->segs[R_SS];
        if (!(flags & HF_LMA_MASK)) {
            snprintf(why, sizeof why, "refused: not in long mode");
        } else if (!(flags & HF_CS32_MASK) || !(flags & HF_SS32_MASK)) {
            snprintf(why, sizeof why, "refused: 16-bit code or stack");
            guarded_transition = (flags & HF_CS32_MASK) && !(flags & HF_CPL_MASK);
        } else if ((flags & HF_CPL_MASK) != 0 && (flags & HF_CPL_MASK) != 3) {
            snprintf(why, sizeof why, "refused: compatibility mode in ring 1 or 2");
        } else if (cseg->base || cseg->limit != 0xffffffff || sseg->base || sseg->limit != 0xffffffff || (sseg->flags & DESC_E_MASK) ||
                   engine_compat_segments_bad(hvdbt_seg_bad(env),flags & HF_CPL_MASK)) {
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
    } else if (!QTAILQ_EMPTY(&cs->breakpoints) || cpu_single_stepping(cs)) {
        snprintf(why, sizeof why, "refused: debugger attached");
    }
    ok = !why[0];
    if (!ok) {
        hvdbt_flush_stale_tlb(cs);
        /* i386 XNU's copyin/out and user-space selector changes can both
         * leave the engine's flat segment model. TCG must implement those
         * semantics, but it need not leave ordinary unguarded blocks behind.
         * The existing hand-off guard
         * validates actual decoded bytes before every unchained execution.
         * Keep this ownership through the temporary state, then return to
         * the engine without a global TB flush/exclusive stop on every copy. */
        if (cpu->engine && guarded_transition) {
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
    hv.dead = true;
    cpu_dump_state(cs, stderr, CPU_DUMP_CODE | CPU_DUMP_CCOP);
    hvdbt_write_tally_at_exit();
    vm_stop(RUN_STATE_INTERNAL_ERROR);
}

static unsigned hvdbt_adaptive_quota(uint8_t step)
{
    static const unsigned quotas[3] = {
        HVDBT_FALLBACK_STEP_0,
        HVDBT_FALLBACK_STEP_1,
        HVDBT_FALLBACK_STEP_2,
    };
    return quotas[step < 3 ? step : 2];
}

/* Side-effect-free read of guest instruction bytes across up to two RAM pages. */
static size_t hvdbt_read_guest_code(CPUState *cs, vaddr pc, uint8_t *out, size_t max_len)
{
    uint8_t *ram = memory_region_get_ram_ptr(current_machine->ram);
    size_t got = 0;

    while (got < max_len) {
        vaddr va = pc + got;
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
    if (cs->cpu_index >= HVDBT_MAX_CPUS) {
        return;
    }
    HvCpu *cpu = HV(cs);
    if (cpu->fallback_quantum) {
        cpu->fallback_left = 0;
        cpu->fallback_step = 0;
        cpu->fallback_last_ext_ns = 0;
        cpu->fallback_hard_tripped = true;
    }
}

/* Keep the soft TLB and compiled blocks while TCG owns dense unimplemented work.
 * Every block remains guarded and unchained, even across exceptions or a
 * temporary state the engine cannot accept. Privilege/CR3 boundaries hard-trip
 * any extended quota immediately back to HVDBT. */
static uint32_t hvdbt_select_cflags(CPUState *cs, vaddr pc, uint32_t flags,
                                    uint32_t cflags, bool exact, bool *handoff)
{
    if (cs->cpu_index >= HVDBT_MAX_CPUS) {
        return cflags;
    }
    HvCpu *cpu = HV(cs);
    if (cpu->tcg_only) {
        /* This vCPU is out of the engine for good. The engine's stores bypass TCG's notdirty path,
         * so keep its blocks small, guarded and unchained: every entry rechecks the decoded bytes. */
        if (exact) {
            return cflags;
        }
        unsigned count = cflags & CF_COUNT_MASK;
        return (cflags & ~CF_COUNT_MASK) | CF_HANDOFF_GUARD |
            CF_NO_GOTO_TB | CF_NO_GOTO_PTR | (count ? count : 256);
    }
    if (!cpu->fallback_quantum && !cpu->transition_guard) {
        return cflags;
    }
    if (cpu->fallback_quantum && cpu->fallback_left > 0 && !exact) {
        CPUX86State *env = cpu_env(cs);
        bool trip = cpu->fallback_hard_tripped ||
            env->cr[3] != cpu->fallback_entry_cr3 ||
            (uint8_t)(flags & HF_CPL_MASK) != cpu->fallback_entry_cpl;
        if (!trip) {
            uint8_t peek[16];
            size_t got = hvdbt_read_guest_code(cs, pc, peek, sizeof(peek));
            if (got > 0 &&
                engine_is_priv_boundary_insn(pc, peek, got,
                                             (int)(flags & HF_CPL_MASK),
                                             !(flags & HF_CS64_MASK))) {
                trip = true;
            }
        }
        if (trip) {
            cpu->fallback_left = 0;
            cpu->fallback_step = 0;
            cpu->fallback_last_ext_ns = 0;
            cpu->fallback_hard_tripped = false;
        }
    }
    if ((cpu->transition_guard || !cpu->fallback_left) && !exact) {
        if (hvdbt_want_engine(cs, pc, flags)) {
            /* Keep the request armed until hvdbt_run actually enters the
             * engine; pending work can make it return without running. */
            *handoff = true;
            return cflags;
        }
        if (!cpu->transition_guard) {
            if (cpu->fallback_isolated) {
                cpu->fallback_quantum = false;
                cpu->fallback_isolated = false;
                cpu->fallback_left = 0;
                cpu->fallback_hard_tripped = false;
                return cflags;
            }
            if (!cpu->fallback_hard_tripped && cpu->fallback_step < 2) {
                cpu->fallback_step++;
            }
            cpu->fallback_left = hvdbt_adaptive_quota(cpu->fallback_step);
            CPUX86State *env = cpu_env(cs);
            cpu->fallback_entry_cr3 = env->cr[3];
            cpu->fallback_entry_cpl = (uint8_t)(flags & HF_CPL_MASK);
            cpu->fallback_hard_tripped = false;
        }
    }
    unsigned count = cflags & CF_COUNT_MASK;
    if (!count) {
        count = (cpu->fallback_quantum && cpu->fallback_left > 0)
            ? MIN(cpu->fallback_left, 256u) : 256u;
    }
    return (cflags & ~CF_COUNT_MASK) | CF_HANDOFF_GUARD |
        CF_NO_GOTO_TB | CF_NO_GOTO_PTR | count;
}

static void hvdbt_completed_tb(CPUState *cs, unsigned instructions)
{
    if (cs->cpu_index < HVDBT_MAX_CPUS) {
        HvCpu *cpu = HV(cs);
        if (cpu->fallback_quantum) {
            cpu->fallback_left -= MIN(cpu->fallback_left, instructions);
        }
    }
}

/* Run the unsupported instruction without an interrupt ahead of it.
 * Use CEngine's x86 decoder to look ahead up to 8 instructions (stopping at
 * branches/ret/syscall): isolated rare instructions (e.g. x87 fyl2x) get
 * fallback_left = 1 for immediate HVDBT re-entry, while confirmed consecutive
 * unimplemented sequences or rapid same-RIP repeats escalate 64 -> 512 -> 4096. */
static void hvdbt_prepare_step(CPUState *cs)
{
    CPUX86State *env = cpu_env(cs);
    HvCpu *cpu = HV(cs);
    unsigned instructions = 1;
    bool allow_extend = !(env->hflags & HF_INHIBIT_IRQ_MASK) &&
        (env->hflags & HF_LMA_MASK) &&
        ((env->hflags & HF_CS64_MASK) || (env->hflags & HF_CS32_MASK));

    hvdbt_flush_stale_tlb(cs);

    cpu->fallback_quantum = false;
    cpu->fallback_isolated = false;
    cpu->fallback_left = 0;
    cpu->fallback_hard_tripped = false;

    if (allow_extend) {
        uint8_t buf[144];
        size_t got = hvdbt_read_guest_code(cs, env->eip, buf, sizeof(buf));
        if (got > 0) {
            int cpl = (int)(env->hflags & HF_CPL_MASK);
            bool compat = !(env->hflags & HF_CS64_MASK);
            EngineFallbackProbe probe;

            engine_probe_fallback_lookahead(env->eip, buf, got, cpl, compat,
                                            HVDBT_FALLBACK_LOOKAHEAD_INSNS, &probe);

            if (!probe.current_is_priv_or_io) {
                int64_t now_ns = g_get_monotonic_time() * 1000LL;
                uint64_t rip = env->eip;
                uint64_t cr3 = env->cr[3];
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
                        if (cpu->fallback_hist[match].streak < 3) {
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

                bool consecutive_unimpl = probe.current_decoded && probe.lookahead_unsupported > 0;
                if (!consecutive_unimpl && !same_rip_repeat) {
                    cpu->fallback_quantum = true;
                    cpu->fallback_isolated = true;
                    cpu->fallback_left = 1;
                    cpu->fallback_step = 0;
                    cpu->fallback_last_ext_ns = 0;
                    instructions = 1;
                } else {
                    uint8_t step = 0;
                    if (consecutive_unimpl) {
                        if (cpu->fallback_last_ext_ns != 0 &&
                            now_ns - cpu->fallback_last_ext_ns <=
                                HVDBT_FALLBACK_REPEAT_WINDOW_NS) {
                            step = cpu->fallback_step < 2 ? (uint8_t)(cpu->fallback_step + 1) : 2;
                        } else {
                            step = 0;
                        }
                    }
                    if (same_rip_repeat && repeat_streak > 0) {
                        uint8_t rep_step = (uint8_t)MIN(repeat_streak - 1, 2);
                        if (!consecutive_unimpl || rep_step > step) {
                            step = rep_step;
                        }
                    }
                    unsigned quota = hvdbt_adaptive_quota(step);
                    cpu->fallback_quantum = true;
                    cpu->fallback_isolated = false;
                    cpu->fallback_step = step;
                    cpu->fallback_left = quota;
                    cpu->fallback_last_ext_ns = now_ns;
                    instructions = MIN(quota, 256u);
                }
                cpu->fallback_entry_cr3 = cr3;
                cpu->fallback_entry_cpl = (uint8_t)cpl;
            }
        }
    }
    /* A cached fallback is checked against the bytes actually decoded for
     * that TB before every execution. It is never chained or entered as a
     * normal TCG block, even if another CPU compiles the same address. */
    /* Run the one-instruction fallback serially: a parallel locked access that
     * spans pages would otherwise enter cpu_exec_step_atomic, whose
     * start_exclusive waits for the engine vCPUs to call cpu_exec_end.  Keeping
     * the step out of the parallel path avoids that deadlock while the engine
     * still owns the other vCPUs. */
    cs->cflags_next_tb = (cs->tcg_cflags & ~(CF_COUNT_MASK | CF_PARALLEL)) | CF_NOIRQ |
        CF_NO_GOTO_TB | CF_NO_GOTO_PTR | CF_HANDOFF_GUARD | instructions;
}

static void hvdbt_run(CPUState *cs)
{
    CPUX86State *env = cpu_env(cs);
    HvCpu *cpu = HV(cs);
    EngineRunResult result;

    if (cpu->tcg_only) { /* should be unreachable: want_engine refuses these */
        return;
    }
    if (!cpu->engine && !(hv.engine ? hvdbt_create_secondary(cs) : hvdbt_create(cs))) {
        hv.dead = true;
        return;
    }
    if (!cpu->eoi_isr) {
        engine_apic_eoi_ptrs(cpu->engine, &cpu->eoi_isr, &cpu->eoi_tmr,
                             &cpu->eoi_vapic, &cpu->eoi_pending);
    }
    if (!qatomic_load_acquire(&cpu->hlt_init)) {
        pthread_mutex_init(&cpu->hlt_lock, NULL);
        pthread_cond_init(&cpu->hlt_cond, NULL);
        cpu->hlt_kicked = false;
        qatomic_store_release(&cpu->hlt_init, true);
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
    /* Re-check after publishing in_engine: a stop, an exclusive section, a
     * VM stop or queued work that raced with entry would otherwise leave
     * pause_all_vcpus or the work queue waiting for a vCPU that never stops.
     * The callbacks ask the narrower hvdbt_bql_waits() question. */
    if (hvdbt_must_leave(cs)) {
        qatomic_set(&cpu->in_engine, false);
        return;
    }
    cpu->fallback_quantum = false;
    cpu->fallback_isolated = false;
    cpu->fallback_hard_tripped = false;
    cpu->fallback_left = 0;
    cpu->transition_guard = false;
    hvdbt_put_state(cs);
    engine_set_irq_line(cpu->engine, cpu_test_interrupt(cs, CPU_INTERRUPT_HARD | CPU_INTERRUPT_POLL));

    /*
     * Between these, start_exclusive waits for this vCPU as for one running TBs: an atomic step or a TB flush elsewhere finds it stopped at a boundary. It kicks it, and the kick
     * below turns that into a stop. cpu_exec_start itself waits while an exclusive section is on.
     */
    bql_unlock();
    cpu_exec_start(cs);
    result = engine_run(cpu->engine);
    (void)hvdbt_qos_sample(cpu, false, false);
    cpu_exec_end(cs);
    bql_lock();
    qatomic_set(&cpu->in_engine, false);

    switch (result) {
    case ENGINE_RUN_FALLBACK:
        hvdbt_get_state(cs);
        hvdbt_prepare_step(cs);
        break;
    case ENGINE_RUN_BOUNDARY: /* whatever asked for the stop is in TCG's loop now */
        hvdbt_get_state(cs);
        break;
    case ENGINE_RUN_ERROR:
        hvdbt_get_state(cs);
        hvdbt_flush_stale_tlb(cs);
        error_report("hvdbt: %s", engine_error_text(cpu->engine));
        hvdbt_finish(cs);
        break;
    default:
        hvdbt_get_state(cs);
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
        engine_request_boundary(cpu->engine);
    } else if (qatomic_read(&cs->stop) || !cpu_work_list_empty(cs)) {
        engine_request_boundary(cpu->engine);
    } else {
        engine_set_irq_line(cpu->engine, true);
        engine_kick(cpu->engine);
    }
    if (qatomic_load_acquire(&cpu->hlt_init)) {
        pthread_mutex_lock(&cpu->hlt_lock);
        cpu->hlt_kicked = true;
        pthread_cond_signal(&cpu->hlt_cond);
        pthread_mutex_unlock(&cpu->hlt_lock);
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

    for (uint64_t at = env->eip & ~0xfffULL; at > env->eip - (64ULL << 20); at -= 4096) {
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
        if (cpu->refused[0] && !cpu->tcg_only && current_machine->smp.max_cpus > 1) {
            /* A vCPU kept on TCG by ENGINE_RUN_TCG stays guarded and unchained instead: a periodic
             * global flush would stop the engine vCPUs whose blocks must keep running. */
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

static const TcgHandoffOps hvdbt_ops = {
    .want_engine = hvdbt_want_engine,
    .select_cflags = hvdbt_select_cflags,
    .completed_tb = hvdbt_completed_tb,
    .run = hvdbt_run,
    .kick = hvdbt_kick,
    .note_write = hvdbt_note_write,
    .apic_set_irq = hvdbt_apic_try_inject,
    .sync_tlb_flush = hvdbt_sync_tlb_flush,
    .trip_fallback = hvdbt_trip_fallback,
};

static void __attribute__((constructor)) hvdbt_init(void)
{
    const char *on = getenv("LC_HVDBT");
    const char *ap_tcg = getenv("ENGINE_AP_TCG");
    const char *hpet_fast = getenv("ENGINE_HPET_FAST");
    const char *pm_tmr_fast = getenv("ENGINE_PM_TMR_FAST");

    hvdbt_ap_tcg = ap_tcg && !strcmp(ap_tcg, "1");
    hv.hpet_fast = !hpet_fast || strcmp(hpet_fast, "0") != 0;
    hv.pm_tmr_fast = !pm_tmr_fast || strcmp(pm_tmr_fast, "0") != 0;
    if (on && !strcmp(on, "1")) {
        tcg_handoff = &hvdbt_ops;
    }
}
