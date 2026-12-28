// The C interface a QEMU AccelOps accelerator drives. Devices, memory topology and the machine stay in QEMU; the engine owns the x86 CPU,
// its translation, its shadow page tables and the local APIC's hot paths. QEMU's side is vendor/qemu/target/i386/tcg/system/hvdbt.c.
// Threading: everything below runs on the thread that created the engine, unless marked "any thread".
#pragma once
#include "latency.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct EngineHandle EngineHandle;

// Device and platform callbacks. Each runs on the vCPU thread with the guest stopped. For mmio and ports, the access itself has not
// completed: returning completes it. opaque is what engine_create received.
typedef struct {
    void *opaque;
    uint64_t (*mmio_read)(void *opaque, uint64_t gpa, unsigned size);
    void (*mmio_write)(void *opaque, uint64_t gpa, unsigned size, uint64_t value);
    uint32_t (*port_read)(void *opaque, uint16_t port, unsigned size);
    void (*port_write)(void *opaque, uint16_t port, unsigned size, uint32_t value);
    bool (*read_msr)(void *opaque, uint32_t msr, uint64_t *value);
    bool (*write_msr)(void *opaque, uint32_t msr, uint64_t value);
    void (*cpuid)(void *opaque, uint32_t leaf, uint32_t subleaf, uint32_t out[4]);
    // Legacy external interrupt (PIC, ExtINT): the vector, or -1. The APIC path uses engine_post_vector instead.
    int (*acknowledge_interrupt)(void *opaque);
    bool (*has_interrupt_waiting)(void *opaque);
    // The guest halted. Sleep until something might interrupt it, no later than deadline_ns if nonzero. False: nothing ever will.
    bool (*wait_for_interrupt)(void *opaque, uint64_t deadline_ns);
    // EOI of a level-triggered vector, for the IO-APIC model.
    void (*apic_eoi)(void *opaque, uint8_t vector);
    // An IPI the local APIC cannot finish alone: other CPUs, INIT, SIPI. Raw ICR value, high word in bits 63:32.
    void (*apic_icr)(void *opaque, uint64_t icr);
    // Hybrid: CR8/TPR update forwarded directly to QEMU's APIC without a TCG fallback.
    void (*apic_tpr)(void *opaque, uint8_t tpr);
    // Hybrid: VMware backdoor (0x5658) fast-path syncing [RAX,RCX,RDX,RBX,RBP,RSI,RDI] directly with QEMU vmport.
    // Returns false if no vmport device is present so the monitor can fall back to TCG IOPB/#GP checks.
    bool (*vmport)(void *opaque, uint64_t regs[7], uint16_t port, unsigned size, bool is_write);
    // Hybrid: wake off-engine (TCG HLT) targets whose fast-IPI IRR bits were posted locklessly by EL1.
    void (*apic_fast_ipi_wake)(void *opaque, uint32_t tcg_wake_mask);
    // Optional QoS/activity hook for hybrid hosts (HC_HLT enter/exit, vtimer, translation).
    // Returns max sleep cap in nanoseconds (0 = no cap) when called with hlt_enter=true.
    uint64_t (*qos_sample)(void *opaque, bool hlt_enter, bool hlt_exit);
    // Optional single-lock poll+ack for Hybrid HC_IRQ: returns vector or -1 and sets *still_waiting.
    int (*poll_and_ack_interrupt)(void *opaque, bool can_ack, bool *still_waiting);
    // Optional extended CPUID callback with guest pointer (EDX:EBX) and live MMU/XCR0 state (used for paravirt hypercalls and CR4/XCR0-dependent leaves).
    void (*cpuid_ex)(void *opaque, uint32_t leaf, uint32_t subleaf, uint64_t args_va,
                     uint64_t cr3, uint64_t cr0, uint64_t cr4, uint64_t efer, uint64_t xcr0, uint32_t cpl,
                     uint32_t out[4]);
} EngineMachineOps;

enum {
    ENGINE_X87_MODE_DEFAULT  = 0, // hybrid ? balanced : accurate
    ENGINE_X87_MODE_ACCURATE = 1, // strict 80-bit precision
    ENGINE_X87_MODE_STRICT   = ENGINE_X87_MODE_ACCURATE,
    ENGINE_X87_MODE_BALANCED = 2, // 53-bit hybrid + Stage A lossless optimizations
    ENGINE_X87_MODE_FAST     = 3, // balanced + Stage B (double-only and relaxed intra-block traps)
};

typedef struct {
    uint64_t ram_bytes;
    void *ram_host; // RAM the host already mapped, or NULL for the engine to allocate
    bool kernel_model; // full x86 kernel model; false is the user-mode syscall shim
    bool precise_flags;
    bool tso;
    bool tzcnt_lzcnt;
    // Nonzero: ram_host holds this many bytes at GPA 0 and the rest (ram_bytes minus this) at GPA 4 GB. Zero: all of it at GPA 0.
    uint64_t ram_below_4g;
    // Another CPU emulator owns the machine, and takes single instructions back on ENGINE_RUN_FALLBACK: hlt, rare x87, unknown opcodes, far control
    // flow, any MSR outside the syscall family, the APIC. By default in-VM APIC is off, interrupts come through has_interrupt_waiting and acknowledge_interrupt.
    bool hybrid;
    uint32_t x87_mode; // ENGINE_X87_MODE_*
} EngineConfig;

typedef enum {
    ENGINE_RUN_EXIT, // a device asked to stop the machine (engine_request_exit)
    ENGINE_RUN_BOUNDARY, // stopped at an instruction boundary after engine_request_boundary
    ENGINE_RUN_HALTED, // hlt with nothing able to wake it
    ENGINE_RUN_ERROR, // a clear stop: engine_error_text says why
    ENGINE_RUN_FALLBACK, // hybrid only: run the instruction at state.rip elsewhere, engine_set_state, engine_run
} EngineRunResult;

// CPU state in QEMU's terms, to fill CPUX86State at a boundary. Segment bases beyond fs and gs are always zero in long mode.
typedef struct {
    uint64_t gpr[16], rip, rflags;
    uint64_t cr0, cr2, cr3, cr4, cr8, efer;
    uint64_t star, lstar, cstar, sfmask, fs_base, gs_base, kernel_gs_base;
    uint64_t gdt_base, idt_base, tss_base;
    uint32_t gdt_limit, idt_limit, tss_limit;
    uint16_t sel[6], tr, ldtr;
    uint32_t cpl, mxcsr;
    uint64_t xmm[16][2];
    uint64_t mm[8]; // the low 64 bits of the x87 registers, by physical number
    uint16_t fp_exp[8]; // their sign and exponent
    uint8_t fp_top, fp_tags; // fp_tags: bit set means in use, QEMU's fptags inverted
    uint16_t fcw, fsw, fop, fcs, fds; // fsw with the TOP bits clear
    uint64_t fip, fdp;
    uint64_t apic_base;
    uint32_t apic_tpr, apic_svr, apic_id, apic_ldr, apic_dfr, apic_lvt_timer, apic_lvt[5], apic_tmict, apic_tdcr;
    uint32_t apic_irr[8], apic_isr[8], apic_tmr[8];
    // Flat IA-32e compatibility mode at ring0 or3. seg_bad keeps independent
    // user/supervisor data-selector policies; see compat_segments.h.
    uint32_t compat, seg_bad;
    uint64_t ldt_base;
    uint32_t ldt_limit;
    uint64_t sysenter_cs, sysenter_esp, sysenter_eip;
    // Hybrid: the APIC is QEMU's, but the monitor answers for ICR, so that an IPI takes one exit. hybrid_apic_page: 0 if the APIC is off.
    uint64_t hybrid_apic_page;
    uint32_t hybrid_icr_lo, hybrid_icr_hi;
    uint32_t hybrid_tpr;
    uint32_t irq_shadow; // the returned RIP is still protected by STI or MOV SS
    uint64_t xcr0;
    uint64_t ymm_hi[16][2];
    uint64_t dr[8];
    // Hybrid fallback only: 0 = none; vector + 1 = an already-acknowledged APIC ISR vector that EL1
    // could not deliver (e.g. legacy32 task/16-bit gate or non-flat CS/SS) and must be delivered
    // by the host/TCG before executing `rip`.
    uint32_t pending_irq;
    uint64_t tsc_aux; // IA32_TSC_AUX used by RDTSCP/RDPID
} EngineX86State;

EngineHandle *engine_create(const EngineConfig *config, const EngineMachineOps *ops);
// On the first vCPU, before it runs: how many this VM will have, however many are made by then.
void engine_prepare_count(EngineHandle *first, uint32_t count);
// Another vCPU of first's VM, created and run on the calling thread, from then on used as any handle. Index: from 1, less than the prepared count.
EngineHandle *engine_create_secondary(EngineHandle *first, uint32_t index, const EngineMachineOps *ops);
// For the tally: a kick that will stop this vCPU for another's exclusive section.
void engine_count_exclusive_stop(EngineHandle *engine);
void engine_destroy(EngineHandle *engine);
// Host pointer to RAM, for loaders and DMA.
void *engine_ram(EngineHandle *engine);
// Before the first run: this guest-physical range belongs to a device, though RAM lies behind it. Accesses reach mmio_read and mmio_write.
// Maps device memory that is plain host RAM into the VM, so that guest access needs no exit. The caller keeps it coherent with anything that watches
// it, such as a display's dirty log. Page-aligned to the host's page. False if it cannot be done, and the device path goes on serving it.
bool engine_map_direct(EngineHandle *engine, uint64_t gpa, void *host, uint64_t bytes);
bool engine_remap_direct(EngineHandle *engine, uint64_t gpa, void *host, uint64_t bytes);
// Takes it out again, while no guest code is running on the vCPU.
void engine_unmap_direct(EngineHandle *engine, uint64_t gpa, uint64_t bytes);
void engine_mark_device(EngineHandle *engine, uint64_t gpa, uint64_t bytes);
// Runs until something needs the host's attention. The first call starts at state.rip after engine_set_state.
EngineRunResult engine_run(EngineHandle *engine);
const char *engine_error_text(EngineHandle *engine);
// Only valid while stopped after ENGINE_RUN_BOUNDARY or before the first run.
// With every vCPU off the engine: RAM may have changed behind it, on a machine reset or a snapshot load. Drops all that derives from it.
void engine_forget_all(EngineHandle *engine);
void engine_get_state(EngineHandle *engine, EngineX86State *out);
void engine_set_state(EngineHandle *engine, const EngineX86State *in);

// From a device callback: engine_run returns ENGINE_RUN_EXIT once the access completes.
void engine_request_exit(EngineHandle *engine);

// Any thread.
void engine_request_boundary(EngineHandle *engine); // kick: engine_run returns ENGINE_RUN_BOUNDARY at the next x86 boundary
void engine_request_boundary_local(EngineHandle *engine); // same-thread hostcall: set stop_requested without self-canceling hv_vcpu_run
void engine_kick(EngineHandle *engine); // look at has_interrupt_waiting and pending vectors
void engine_post_vector(EngineHandle *engine, uint8_t vector, bool level);
void engine_post_vector_ex(EngineHandle *engine, uint8_t vector, bool level, bool auto_eoi);
// Posts a vector atomically and optionally reports via *delivered_out whether the vector was newly latched
// (not already pending in apic_host_irr/apic_irr), allowing QEMU to call kvm_report_irq_delivered() accurately.
bool engine_try_post_vector(EngineHandle *engine, uint8_t vector, bool level, bool *delivered_out);
bool engine_try_post_vector_ex(EngineHandle *engine, uint8_t vector, bool level, bool auto_eoi, bool *delivered_out);
// Guest RAM was written other than by this engine (DMA, TCG): drop what depends on it. Translations and shadow tables are gone before the next
// monitor exit after a kick; a guest polling the written memory could see the old state for that long.
void engine_note_write(EngineHandle *engine, uint64_t gpa, uint64_t bytes);
// As engine_note_write, with a result indicating whether any page in the range is tracked.
bool engine_note_write_tracked(EngineHandle *engine, uint64_t gpa, uint64_t bytes);
void engine_set_stop(EngineHandle *engine);
// Hybrid: an interrupt may be waiting. The monitor asks acknowledge_interrupt once IF allows.
void engine_set_irq_line(EngineHandle *engine, bool level);
uint32_t engine_get_tpr(EngineHandle *engine);
void engine_set_irr_prio(EngineHandle *engine, uint32_t prio);
// Hybrid HPET main counter fast path: publish (enabled, base_ns) onto c0 under a seqlock.
void engine_set_hpet(EngineHandle *engine, bool enabled, uint64_t base_ns);
// Hybrid ACPI PM timer fast path (port 0x608): publish (enabled, base_ns, floor_tick) onto c0 under a seqlock.
void engine_set_pm_tmr(EngineHandle *engine, bool enabled, uint64_t base_ns, uint64_t floor_tick);
// Hybrid: shared pointers to ctx->apic_tpr and ctx->apic_irr_prio for zero-exit CR8/TPR sync.
void engine_apic_shared_ptrs(EngineHandle *engine, uint32_t **tpr_out, uint32_t **irr_prio_out);
// Hybrid: shared pointers to ctx->apic_isr[8], ctx->apic_tmr[8], ctx->hybrid_apic_vapic, and ctx->hybrid_eoi_pending
// for EL1 deferred edge-EOI synced on host/QEMU APIC access.
void engine_apic_eoi_ptrs(EngineHandle *engine, uint32_t **isr_out, uint32_t **tmr_out,
                          uint32_t **vapic_out, uint32_t **eoi_pending_out);
// Hybrid: shared pointers for lockless Fixed edge-triggered Fast-IPI delivery and TCG handoff drain.
void engine_apic_fast_ipi_ptrs(EngineHandle *engine,
                               uint32_t **host_irr_out, uint32_t **irr_out,
                               uint32_t **fast_irr_prio_out, uint32_t **in_engine_out,
                               uint32_t **apic_active_out, uint32_t **apic_id_out,
                               uint32_t **apic_ldr_out, uint32_t **apic_dfr_out);
// Hybrid: shared pointers to ctx->apic_host_auto_eoi[8] and ctx->apic_auto_eoi[8] for Hyper-V SynIC AUTO_EOI.
void engine_apic_auto_eoi_ptrs(EngineHandle *engine, uint32_t **host_auto_eoi_out, uint32_t **auto_eoi_out);
// Non-zero when HC_BOUNDARY exited from SVC_HLT: holds the post-HLT RIP so QEMU can retire HLT cleanly.
uint64_t engine_get_hlt_boundary_next_rip(EngineHandle *engine);
// Hyper-V enlightenment MSR synchronization & STIMER0..3 / SynIC handoff ABI.
#define ENGINE_HV_SYNC_GUEST_OS_ID  (1u << 0)
#define ENGINE_HV_SYNC_HYPERCALL    (1u << 1)
#define ENGINE_HV_SYNC_REF_TSC      (1u << 2)
#define ENGINE_HV_SYNC_APIC_ASSIST  (1u << 3)
typedef struct {
    uint64_t guest_os_id;
    uint64_t hypercall_msr;
    uint64_t ref_tsc_msr;
    uint64_t apic_assist_msr;
} EngineHyperVState;
void engine_get_hv_state(EngineHandle *engine, EngineHyperVState *out);
void engine_sync_hv_from_host(EngineHandle *engine, const EngineHyperVState *state, uint32_t mask);
bool engine_hv_fast_stimer_enabled(EngineHandle *engine);
typedef struct {
    uint64_t cfg[4];
    uint64_t cnt[4];
    uint64_t pending_exp[4];
    uint32_t mask;
    uint32_t pending_mask;
    uint64_t synic_simp;
    uint64_t synic_sint[16];
    uint32_t synic_valid;
    uint32_t next_exp_mask;
    uint64_t next_exp_ns[4];
} EngineHvStimerState;
void engine_get_hv_stimer_handoff(EngineHandle *engine, EngineHvStimerState *out);
void engine_set_hv_stimer_adopt(EngineHandle *engine, const EngineHvStimerState *state);
// Hybrid: publish constant/rarely-changing platform MSR values for EL1 RDMSR fast path.
void engine_set_platform_msrs(EngineHandle *engine, uint64_t apic_base_msr, uint64_t core_thread_count);
// Hybrid: mirror IA32_ARCH_CAPABILITIES (0x10A) and IA32_SPEC_CTRL (0x48) into EL1 fast path.
void engine_set_spec_msrs(EngineHandle *engine, uint64_t arch_capabilities, uint64_t spec_ctrl);
uint64_t engine_get_spec_ctrl(EngineHandle *engine);
// Translation-layer Split-R/X DSE compatibility mode (zero guest RAM writes).
typedef enum {
    ENGINE_DSE_COMPAT_OFF = 0,
    ENGINE_DSE_COMPAT_WHITELIST = 1,
    ENGINE_DSE_COMPAT_PERMISSIVE = 2,
} EngineDseCompatMode;
void engine_set_dse_compat_mode(EngineHandle *engine, uint32_t mode);
uint32_t engine_get_dse_compat_mode(EngineHandle *engine);
bool engine_dse_compat_add_cert_sha256(EngineHandle *engine, const uint8_t sha256[32]);
bool engine_dse_compat_add_image_sha256(EngineHandle *engine, const uint8_t sha256[32]);
// Hybrid: shared pointers into VM-wide c0 HPET fast-read seqlock fields (read-only from EL1).
void engine_hpet_fast_ptrs(EngineHandle *engine, uint32_t **seq_out, uint32_t **enabled_out,
                           int64_t **offset_ns_out, uint64_t **expire_ns_out, uint64_t **floor_tick_out);
// Hybrid: shared pointers into VM-wide c0 ACPI PM Timer fast-read seqlock fields (read-only from EL1).
void engine_pmtmr_fast_ptrs(EngineHandle *engine, uint32_t **seq_out, uint32_t **port_out,
                            int64_t **offset_ns_out, uint64_t **expire_ns_out, uint64_t **floor_tick_out);

// While stopped. The guest's TSC in QEMU's terms: ns is the host's uptime clock plus ns_offset, TSC = ns + ns * num / den + tsc_offset.
void engine_set_tsc(EngineHandle *engine, uint64_t ns_offset, uint64_t tsc_offset, uint64_t num, uint64_t den);

// Writes the ranked tally of stops and the unknown rates to path now, every 2 seconds, and on engine_tally_write. Samples the rip each second by a
// boundary stop. Any thread.
void engine_tally_start(EngineHandle *engine, const char *path);
void engine_tally_write(EngineHandle *engine);
// The vCPU stays off the engine for this reason, until the next engine_run. Timed and ranked with the fallbacks. Any thread.
void engine_tally_refused(EngineHandle *engine, const char *reason);
// A line for the top of the tally. Any thread.
void engine_tally_note(EngineHandle *engine, const char *text);
// From port_write: records the access in progress with its rip, CR3, the bytes there, a frame-pointer walk and the stack. slide is subtracted for the unslid column.
void engine_tally_port_write(EngineHandle *engine, uint16_t port, unsigned size, uint32_t value, uint64_t slide);
// A rip seen while the vCPU is off the engine. Any thread.
void engine_tally_sample(EngineHandle *engine, uint64_t rip, uint32_t cpl, uint64_t cr3);
// Any thread. Grows when the guest does anything the monitor or translator sees; unchanged means spinning in translated code, or off the engine.
uint64_t engine_progress(EngineHandle *engine);
// Any thread, for a stall report: whether the vCPU is in hv_vcpu_run, the last host call, the monitor's interrupt state and its last-saved registers.
void engine_debug_text(EngineHandle *engine, char *out, unsigned long size);
// Returns the last fallback/stop reason recorded in EngineCtx (req_a.0..3 + human-readable text).
void engine_last_fallback_info(EngineHandle *engine,
                               uint64_t *stop_code_out,
                               uint64_t *rip_out,
                               uint64_t *subcode_out,
                               uint64_t *detail_out,
                               char *reason_out,
                               unsigned long reason_size);

// Static lookahead probe at a TCG fallback site (thread-safe, zero translator state mutation).
// Scans the faulting instruction at `rip` plus up to `max_lookahead` subsequent instructions
// in `code[0..code_len)` (skipping instruction 0 when counting lookahead_scanned/unsupported).
typedef struct {
    bool current_decoded;          // true if instruction at rip had a valid x86 length (1..15)
    bool current_supported;        // true if CEngine natively translates instruction at rip
    bool current_is_priv_or_io;    // true if instruction at rip is hlt/priv/system/IO (always single-step)
    uint8_t current_len;           // byte length of instruction at rip (0 if undecodable/truncated)
    uint8_t lookahead_scanned;     // number of subsequent instructions decoded (0..max_lookahead)
    uint8_t lookahead_unsupported; // number of subsequent instructions not natively translatable by CEngine
    bool stopped_at_branch;        // stopped early on branch/call/ret/syscall/sysenter/int/iret/boundary
    bool tight_loop_backedge;      // stopped on a short backward branch jumping back to <= rip
    bool truncated;                // ran out of readable bytes before scanning max_lookahead or branch
} EngineFallbackProbe;

void engine_probe_fallback_lookahead(uint64_t rip, const uint8_t *code, size_t code_len,
                                     int cpl, bool compat, int max_lookahead,
                                     EngineFallbackProbe *out);

// Pure, thread-safe static lookahead helper starting directly at `code[0..len)` (guest `rip`).
// Callers pass bytes starting right after the faulting instruction (or any linear code slice).
// Decodes up to `max_insns` (1..16) without clobbering thread-local translator state
// (`tr_compat`, `tr_cpl`, `tr_x87_resident`), stopping at control-flow / privilege boundaries
// (jmp/jcc/jrcxz/call/ret/far/syscall/sysret/sysenter/sysexit/int/int3/iret/mov cr0|cr3|cr4/
// hlt/ud2/vmfunc).
// Returns:
//    0  : all scanned instructions up to boundary or `max_insns` are natively supported by HVDBT.
//   >0  : number of unsupported instructions found in the lookahead window (dense cluster).
//   -1  : decode error / insufficient bytes (0 instructions decoded or invalid arguments).
int engine_lookahead_supported(const uint8_t *code, size_t len, uint64_t rip,
                               int cpl, bool compat, int max_insns);

// True if the instruction at rip is a privilege, mode, or CR0/CR3/CR4 boundary
// (syscall, sysenter, sysret, sysexit, int, int3, iret, far call/jmp/ret, or mov cr0/3/4, reg).
bool engine_is_priv_boundary_insn(uint64_t rip, const uint8_t *code, size_t code_len,
                                   int cpl, bool compat);

// Hybrid in-VM Local APIC (xAPIC + x2APIC) state snapshot for lossless handoff with QEMU's APICCommonState.
typedef struct {
    uint64_t apic_base;
    uint32_t enabled, x2apic;
    uint32_t id, id_x2, tpr, ldr, dfr, svr;
    uint32_t icr_lo, icr_hi, lvt_timer, tmict, tdcr;
    uint32_t lvt[5];
    uint32_t isr[8], tmr[8], irr[8];
    uint64_t remaining_ns;
    uint32_t auto_eoi[8];
    uint64_t hv_stimer_cfg[4];
    uint64_t hv_stimer_cnt[4];
    uint32_t hv_stimer_mask;
    uint64_t hlt_boundary_next_rip;
    uint64_t hv_synic_simp;
    uint64_t hv_synic_sint[16];
    uint32_t hv_synic_valid;
    uint32_t hv_stimer_pending_mask;
    uint64_t hv_stimer_pending_exp[4];
} EngineApicState;

void engine_apic_sync_from_host(EngineHandle *engine, const EngineApicState *state);
void engine_apic_sync_to_host(EngineHandle *engine, EngineApicState *state);

// Atomic helpers the Swift side needs, implemented in C.
void engine_ctx_post_vector(void *ctx, uint8_t vector, bool level);
void engine_ctx_post_vector_ex(void *ctx, uint8_t vector, bool level, bool auto_eoi);
bool engine_ctx_try_post_vector_ex(void *ctx, uint8_t vector, bool level, bool auto_eoi);
void engine_ctx_apic_sync_from_host(void *ctx, const EngineApicState *state, uint64_t guest_cnt);
void engine_ctx_apic_sync_to_host(void *ctx, EngineApicState *state, uint64_t guest_cnt);
void engine_ctx_set_stop(void *ctx);
bool engine_ctx_stop_requested(void *ctx);
void engine_ctx_set_irq_line(void *ctx, bool level);
uint32_t engine_ctx_get_tpr(void *ctx);
void engine_ctx_set_irr_prio(void *ctx, uint32_t prio);
void engine_ctx_set_hpet(void *ctx, bool enabled, uint64_t base_ns);
void engine_ctx_set_pm_tmr(void *ctx, bool enabled, uint64_t base_ns, uint64_t floor_tick);
void engine_ctx_apic_eoi_ptrs(void *ctx, uint32_t **isr, uint32_t **tmr, uint32_t **vapic, uint32_t **pending);
void engine_ctx_apic_auto_eoi_ptrs(void *ctx, uint32_t **host_auto_eoi_out, uint32_t **auto_eoi_out);
void engine_hv_init_block(void *priv, bool enabled, uint32_t feat_eax, uint32_t feat_edx,
                          uint32_t enlighten_eax, uint32_t spinlock_attempts, bool fast_stimer);
void engine_hv_reset_state(void *priv);
void engine_hv_get_state(void *priv, uint32_t cpu_index, EngineHyperVState *out);
void engine_hv_sync_from_host(void *priv, uint32_t cpu_index, const EngineHyperVState *state, uint32_t mask);
bool engine_hv_fast_stimer_enabled_priv(void *priv);
void engine_hv_get_stimer_handoff_priv(void *priv, uint32_t cpu_index, EngineHvStimerState *out);
void engine_hv_set_stimer_adopt_priv(void *priv, uint32_t cpu_index, const EngineHvStimerState *state);
bool engine_ctx_has_fast_ipi(void *ctx);
bool engine_ctx_wake_due(void *ctx, uint64_t guest_cnt);
void engine_spin_hint(void);
bool engine_csprng_fill(void *out, size_t bytes);
bool engine_ctx_note_write(void *ctx, unsigned char *page_info, uint32_t *note_ring, uint64_t *note_summary, uint64_t gpa, uint64_t bytes);
// True if this vCPU has an interrupt due: QEMU's line, a posted APIC vector, or an expired APIC timer deadline.
bool engine_ctx_irq_due(void *ctx, uint64_t guest_cnt);
// True if the host posted a vector into apic_host_irr/apic_host_level.
bool engine_ctx_has_host_kick(void *ctx);
// Edge-latched kick flag so apicWake()/requestBoundary() arriving while outside hv_vcpu_run is never dropped and never loops during step_on().
void engine_ctx_set_host_kick(void *ctx);
bool engine_ctx_take_host_kick(void *ctx);
void *engine_test_shared_ram(uint64_t bytes);

#ifdef __cplusplus
}
#endif
