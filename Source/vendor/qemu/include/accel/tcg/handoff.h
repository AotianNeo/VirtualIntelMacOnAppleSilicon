/*
 * Lets another x86 engine take a TCG vCPU's instructions, and give single ones
 * back. See target/i386/tcg/system/hvdbt.c. NULL unless that is built and asked
 * for. Guarded fallback quanta also visit the block-selection/completion hooks.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef ACCEL_TCG_HANDOFF_H
#define ACCEL_TCG_HANDOFF_H

#include "exec/cpu-common.h"
#include "exec/vaddr.h"
#include "hw/core/cpu.h"

typedef struct TcgHandoffOps {
    /* A normal TB is missing for this state: should it run elsewhere instead? */
    bool (*want_engine)(CPUState *cpu, vaddr pc, uint32_t flags);
    /* Preserve exact requested steps; otherwise select a guarded TCG block
     * or request the normal EXCP_HANDOFF path before looking up a TB. */
    uint32_t (*select_cflags)(CPUState *cpu, vaddr pc, uint32_t flags,
                              uint32_t cflags, bool exact, bool *handoff);
    /* A guarded, unchained TB completed (also in serial atomic execution). */
    void (*completed_tb)(CPUState *cpu, unsigned instructions);
    /* cpu_exec returned EXCP_HANDOFF. On the vCPU thread with the BQL held. */
    void (*run)(CPUState *cpu);
    void (*kick)(CPUState *cpu);
    /* RAM was written from outside the engine: by TCG's softmmu, or by DMA. */
    void (*note_write)(uint64_t ram_addr, uint64_t len, bool by_tcg);
    /* TCG executed a cross-vCPU TLB flush (e.g. Hyper-V PV flush hypercall):
     * re-notify pending dirty writes and conclude any fallback quantum. */
    void (*sync_tlb_flush)(CPUState *cpu);
    /* TCG crossed a privilege/address-space boundary (syscall/sysenter/sysret/
     * sysexit/int/iret/CR3 switch) during a fallback quantum: immediately zero
     * remaining TCG quota and return to the engine on the next boundary. */
    void (*trip_fallback)(CPUState *cpu);
    /* Deliver an already-acknowledged hardware IRQ that the engine could not
     * deliver in EL1 (e.g. legacy32 task/16-bit gate or non-flat CS/SS). Runs
     * inside cpu_handle_interrupt() with cpu->jmp_env armed, before polling
     * QEMU's APIC or executing a TB. Returns true iff a vector was delivered. */
    bool (*deliver_pending_irq)(CPUState *cpu);
    /* Flush any deferred soft-TLB invalidation recorded when HVDBT returned
     * before TCG reads guest IDT/GDT/TSS/stack or translates/executes a TB. */
    void (*prepare_tcg)(CPUState *cpu);
    /* Optional tracking variant of note_write: returns whether the engine
     * tracks any page in [ram_addr, ram_addr + len) (translated code or a
     * shadowed page table). When non-NULL, cputlb calls this instead of
     * note_write and may let untracked, TB-less pages go DIRTY_MEMORY_CODE. */
    bool (*note_write_tracked)(uint64_t ram_addr, uint64_t len, bool by_tcg);
    /* Under the BQL, let a running engine accept a local APIC vector.
     * True means handled. Report coalesced vectors as !delivered. */
    bool (*apic_set_irq)(CPUState *cpu, int vector, int trigger_mode,
                         bool *delivered);
} TcgHandoffOps;

extern const TcgHandoffOps *tcg_handoff;

static inline void tcg_handoff_trip_fallback(CPUState *cpu)
{
    if (unlikely(tcg_handoff && tcg_handoff->trip_fallback)) {
        tcg_handoff->trip_fallback(cpu);
    }
}

static inline void tcg_handoff_prepare_tcg(CPUState *cpu)
{
    if (unlikely(tcg_handoff && tcg_handoff->prepare_tcg)) {
        tcg_handoff->prepare_tcg(cpu);
    }
}

#endif
