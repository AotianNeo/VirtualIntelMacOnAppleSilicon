// EL1 exception vectors and entry and exit paths for the monitor, then the stubs translated code calls at EL0.
// Every entry comes from EL0, where x18 always holds EngineCtx. An exception taken at EL1 is a monitor bug.
.set CTX_ELR, 248
.set CTX_SPSR, 256
.set CTX_ESR, 264
.set CTX_FAR, 272
.set CTX_DF, 280
.set CTX_RS_TOP, 296
.set CTX_RFLAGS_SYS, 304
.set CTX_X87_FAST, 312 // mode-dependent guards only; fp_d_valid stays authoritative
.set CTX_X87_MODE, 32384
.set CTX_MM, 4704
.set CTX_FP_EXP, 4768
.set CTX_FP_TOP, 4784
.set CTX_MXCSR, 544
.set CTX_CR0, 416
.set CTX_CR4, 440
.set CTX_FP_TOP_WORD, 4784
.set CTX_FCW, 4788
.set CTX_MON_FP_MODE, 4836
.set CTX_CODE_GEN, 30680 // engine_abi.h asserts all
.set CTX_CODE_SYNCED, 30688
.set CTX_FP_D_VALID, 30696
.set CTX_FP_D, 30704
.set CTX_XCR0, 30768
.set CTX_AVX_ACTIVE, 30776
.set CTX_YMM_HI, 30784 // ymm0-7 high halves live in v16-v23 when MON_FP_AVX_YMM is set
.set MON_FP_AVX_YMM_BIT, 0
.set MON_FP_RES_X87_BIT, 1
.set MON_FP_RELOAD_X87_BIT, 3
.set SVC_LOOKUP_MISS, 4
.set SVC_REP_PAGE, 71
.set CTX_SHARED_SLOT_ACTIVE, 32528
.set CTX_SHARED_SLOT_KEY, 32532
.set CTX_KERN_PML4_ACTIVE, 32660
.set CTX_KERN_PML4_IDX, 32664
.set CTX_KERN_PML4_KEY, 32680
.set CTX_SHARED_PT_EPOCH, 49296
.set CTX_SHARED_PT_CACHE, 49304
.set SHARED_HASH_MASK, 0x3FFFFF
.set HASH_MASK, 0x1FFFF

.macro SAVE_ALL
    stp x0, x1, [x18, #0]
    stp x2, x3, [x18, #16]
    stp x4, x5, [x18, #32]
    stp x6, x7, [x18, #48]
    ldr w0, [x18, #CTX_MON_FP_MODE]
    tbz w0, #MON_FP_RES_X87_BIT, 2f
    // Resident 32-bit x87: sync w8={fsw,fp_tags,fp_top} and w9[7:0]=fp_d_valid.
    // Do NOT overwrite c->x[8..9] so WOW64 64-bit R8/R9 stay preserved across traps.
    // d8..d15 stay live in EL1 across -mgeneral-regs-only C monitor unless spilled via _mon_x87_spill.
    str w8, [x18, #CTX_FP_TOP_WORD]
    and w1, w9, #0xff
    str x1, [x18, #CTX_FP_D_VALID]
    b 3f
2:
    stp x8, x9, [x18, #64]
3:
    stp x10, x11, [x18, #80]
    stp x12, x13, [x18, #96]
    stp x14, x15, [x18, #112]
    stp x16, x17, [x18, #128]
    str x19, [x18, #152]
    stp x20, x21, [x18, #160]
    stp x22, x23, [x18, #176]
    stp x24, x25, [x18, #192]
    stp x26, x27, [x18, #208]
    stp x28, x29, [x18, #224]
    str x30, [x18, #240]
    mrs x0, elr_el1
    mrs x1, spsr_el1
    stp x0, x1, [x18, #CTX_ELR]
    mrs x0, esr_el1
    mrs x1, far_el1
    stp x0, x1, [x18, #CTX_ESR]
    // Spill ymm0-7 highs only when AVX is live (L1 OSXSAVE+XCR0.AVX && L2 avx_active).
    ldr w0, [x18, #CTX_MON_FP_MODE]
    tbz w0, #MON_FP_AVX_YMM_BIT, 1f
    movz x1, #CTX_YMM_HI
    add x1, x18, x1
    stp q16, q17, [x1, #0]
    stp q18, q19, [x1, #32]
    stp q20, q21, [x1, #64]
    stp q22, q23, [x1, #96]
1:
.endm

.macro ENT target
    .p2align 7
    b \target
.endm

    .section __TEXT,__text,regular,pure_instructions
    .globl _mon_vectors
    .p2align 11
_mon_vectors:
    // Current EL with SP0: never used.
    ENT Lbug
    ENT Lbug
    ENT Lbug
    ENT Lbug
    // Current EL with SPx: a monitor fault.
    ENT Lbug
    ENT Lbug
    ENT Lbug
    ENT Lbug
    // Lower EL, AArch64.
    ENT Lsync
    ENT Lirq
    ENT Lfiq
    ENT Lserror
    // Lower EL, AArch32: not reachable.
    ENT Lbug
    ENT Lbug
    ENT Lbug
    ENT Lbug

Lbug:
    SAVE_ALL
    mrs x0, elr_el1
    bl _mon_bug
1:  b 1b

Lsync:
    SAVE_ALL
    bl _mon_sync
    b _mon_enter_guest

Lirq:
    SAVE_ALL
    bl _mon_irq
    b _mon_enter_guest

Lfiq:
    SAVE_ALL
    bl _mon_fiq
    b _mon_enter_guest

Lserror:
    SAVE_ALL
    bl _mon_bug
1:  b 1b

// The host starts every vCPU here, and every monitor path leaves here.
    .globl _mon_enter_guest
_mon_enter_guest:
    // Reload ymm0-7 highs only when AVX is live, and d8..d15 only when EL1 modified/overwrote them.
    ldr w0, [x18, #CTX_MON_FP_MODE]
    tbz w0, #MON_FP_AVX_YMM_BIT, 1f
    movz x1, #CTX_YMM_HI
    add x1, x18, x1
    ldp q16, q17, [x1, #0]
    ldp q18, q19, [x1, #32]
    ldp q20, q21, [x1, #64]
    ldp q22, q23, [x1, #96]
1:
    tbz w0, #MON_FP_RELOAD_X87_BIT, 2f
    bic w1, w0, #(1 << MON_FP_RELOAD_X87_BIT)
    str w1, [x18, #CTX_MON_FP_MODE]
    movz x1, #CTX_FP_D
    add x1, x18, x1
    ldp d8, d9, [x1, #0]
    ldp d10, d11, [x1, #16]
    ldp d12, d13, [x1, #32]
    ldp d14, d15, [x1, #48]
2:
    ldp x0, x1, [x18, #CTX_ELR]
    msr elr_el1, x0
    msr spsr_el1, x1
    ldp x2, x3, [x18, #16]
    ldp x4, x5, [x18, #32]
    ldp x6, x7, [x18, #48]
    ldp x8, x9, [x18, #64]
    ldp x10, x11, [x18, #80]
    ldp x12, x13, [x18, #96]
    ldp x14, x15, [x18, #112]
    ldp x16, x17, [x18, #128]
    ldr x19, [x18, #152]
    ldp x20, x21, [x18, #160]
    ldp x22, x23, [x18, #176]
    ldp x24, x25, [x18, #192]
    ldp x26, x27, [x18, #208]
    ldp x28, x29, [x18, #224]
    ldr x30, [x18, #240]
    ldr w0, [x18, #CTX_MON_FP_MODE]
    tbz w0, #MON_FP_RES_X87_BIT, 3f
    ldr w8, [x18, #CTX_FP_TOP_WORD]
    ldr x1, [x18, #CTX_FP_D_VALID]
    ldrh w9, [x18, #CTX_FCW]
    lsl w9, w9, #16
    and w1, w1, #0xff
    orr w9, w9, w1
    ldr w1, [x18, #CTX_CR0]
    tst w1, #0xc
    cset w1, eq
    bfi w9, w1, #8, #1
    // w9[9]: strict (fcw & 0x0F3F) == 0x023F (masked, RC=0 RNE, PC=2 53-bit).
    lsr w0, w9, #16
    movz w1, #0x0f3f
    and w1, w1, w0
    cmp w1, #0x023f
    cset w1, eq
    bfi w9, w1, #9, #1
    // w9[13]: masked (fcw & 0x003F) == 0x003F; w9[10]: masked & RC in {0,3}; w9[12]: w9[10] & PC in {0,2,3}.
    // Guard bits 10,12,13 retain the Chimera Tier-2 register ABI.
    and w1, w0, #0x3f
    cmp w1, #0x3f
    cset w1, eq
    bfi w9, w1, #13, #1
    cbz w1, 3f
    eor w1, w0, w0, lsr #1
    tbnz w1, #10, 3f
    orr w9, w9, #(1 << 10)
    ubfx w1, w0, #8, #2
    cmp w1, #1
    beq 3f
    orr w9, w9, #(1 << 12)
    // FAST: w9[15] is set only when every live x87 value has a double shadow.
    ldr x0, [x18, #CTX_X87_MODE]
    cmp w0, #2
    bne 3f
    ubfx w1, w8, #8, #8
    bic w1, w1, w9
    cbnz w1, 3f
    orr w9, w9, #(1 << 15)
3:
    ldp x0, x1, [x18, #0]
    // ERET alone does not discard instructions an H15 core fetched before
    // another vCPU's write: relinks, lookups and stale-fetch retries return here.
    isb
    eret

// A stop that came back: start over on an empty stack, whatever depth the monitor stopped at.
    .globl _mon_restart
_mon_restart:
    mrs x0, tpidr_el1 // the host keeps this vCPU's stack top here
    mov sp, x0
    bl _mon_after_stop
    b _mon_enter_guest

// Host call: hvc #code. The host runs with the vCPU stopped here and resumes at the next instruction.
    .globl _mon_hvc
_mon_hvc:
    hvc #0
    ret

    .globl _mon_fp_save // x0: 256 bytes
_mon_fp_save:
    stp q0, q1, [x0, #0]
    stp q2, q3, [x0, #32]
    stp q4, q5, [x0, #64]
    stp q6, q7, [x0, #96]
    stp q8, q9, [x0, #128]
    stp q10, q11, [x0, #160]
    stp q12, q13, [x0, #192]
    stp q14, q15, [x0, #224]
    ret
    .globl _mon_fp_restore
_mon_fp_restore:
    ldp q0, q1, [x0, #0]
    ldp q2, q3, [x0, #32]
    ldp q4, q5, [x0, #64]
    ldp q6, q7, [x0, #96]
    ldp q8, q9, [x0, #128]
    ldp q10, q11, [x0, #160]
    ldp q12, q13, [x0, #192]
    ldp q14, q15, [x0, #224]
    ret

    .globl _mon_fp_restore_low8
_mon_fp_restore_low8:
    ldp q0, q1, [x0, #0]
    ldp q2, q3, [x0, #32]
    ldp q4, q5, [x0, #64]
    ldp q6, q7, [x0, #96]
    ret

    .globl _mon_x87_spill // x0: EngineCtx.fp_d (64 bytes)
_mon_x87_spill:
    stp d8, d9, [x0, #0]
    stp d10, d11, [x0, #16]
    stp d12, d13, [x0, #32]
    stp d14, d15, [x0, #48]
    ret

    .globl _mon_x87_reload // x0: EngineCtx.fp_d (64 bytes)
_mon_x87_reload:
    ldp d8, d9, [x0, #0]
    ldp d10, d11, [x0, #16]
    ldp d12, d13, [x0, #32]
    ldp d14, d15, [x0, #48]
    ret

    .globl _mon_xmm8_15_save // x0: 128 bytes (WOW64 64-bit XMM8..15 backup)
_mon_xmm8_15_save:
    stp q8, q9, [x0, #0]
    stp q10, q11, [x0, #32]
    stp q12, q13, [x0, #64]
    stp q14, q15, [x0, #96]
    ret

    .globl _mon_xmm8_15_restore // x0: 128 bytes (WOW64 64-bit XMM8..15 restore)
_mon_xmm8_15_restore:
    ldp q8, q9, [x0, #0]
    ldp q10, q11, [x0, #32]
    ldp q12, q13, [x0, #64]
    ldp q14, q15, [x0, #96]
    ret

    .globl _mon_ymm_zero
_mon_ymm_zero:
    movi v16.2d, #0
    movi v17.2d, #0
    movi v18.2d, #0
    movi v19.2d, #0
    movi v20.2d, #0
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    ret

// Tier-2 resident YMM8..15 pool reader ({q24, q25, q26, q29, q30, q31} -> 96B buffer in x0).
// Index: 0=q24, 1=q25, 2=q26, 3=q29, 4=q30, 5=q31.
// Monitor C code is built with -mgeneral-regs-only and SAVE_ALL/mon_fp_save never touch q24..q31,
// so zero instructions are added to the normal trap path; called lazily only on Tier-2 body trap exit.
    .globl _mon_t2_read_pool
_mon_t2_read_pool:
    stp q24, q25, [x0, #0]
    stp q26, q29, [x0, #32]
    stp q30, q31, [x0, #64]
    ret

// Tier-2 resident x87 scratch pool reader (d24..d31 -> 64B buffer in x0).
// Called lazily only on Tier-2 x87-resident body trap exit.
    .globl _mon_x87_t2_read_scratch
_mon_x87_t2_read_scratch:
    stp d24, d25, [x0, #0]
    stp d26, d27, [x0, #16]
    stp d28, d29, [x0, #32]
    stp d30, d31, [x0, #48]
    ret

// Save all 32 live guest NEON registers q0..q31 into a 512-byte buffer in x0.
// Called lazily only when a SIMD STR/STP faults on a tracked PI_PT page in EL1.
    .globl _mon_fp_save_all
_mon_fp_save_all:
    stp q0, q1, [x0, #0]
    stp q2, q3, [x0, #32]
    stp q4, q5, [x0, #64]
    stp q6, q7, [x0, #96]
    stp q8, q9, [x0, #128]
    stp q10, q11, [x0, #160]
    stp q12, q13, [x0, #192]
    stp q14, q15, [x0, #224]
    stp q16, q17, [x0, #256]
    stp q18, q19, [x0, #288]
    stp q20, q21, [x0, #320]
    stp q22, q23, [x0, #352]
    stp q24, q25, [x0, #384]
    stp q26, q27, [x0, #416]
    stp q28, q29, [x0, #448]
    stp q30, q31, [x0, #480]
    ret

    .globl _mon_read_d28
_mon_read_d28:
    fmov x0, d28
    ret

// ---- EL0 stubs. Fixed offsets, the translator calls them by address; see EngineLayout. ----
    .section __EL0,__stubs,regular,pure_instructions
    .p2align 12
    .globl _stub_base
_stub_base:
// x16: x86 target. Returns the translation in x22. Keeps NZCV. Clobbers x17, x20, x23.
    .globl _stub_lookup
_stub_lookup:
    crc32cx w17, wzr, x16
    and w17, w17, #HASH_MASK
1:  add x23, x19, x17, lsl #4
    ldr x20, [x23]
    cbz x20, 2f
    eor x20, x20, x16
    cbnz x20, 3f
    add x23, x23, x20 // addr dep: order arm load after key load
    ldr x22, [x23, #8]
    cbz x22, 2f // a matching key whose value isn't there: let the monitor resolve it, never branch to 0
    eor x20, x22, x22
    ldr x20, [x23, x20]
    eor x20, x20, x16
    cbnz x20, 2f
    bic x22, x22, #1 // strip bit-0 FEX tag for native HVDBT callers
    // A hit may be code another vCPU or the host published after this vCPU last
    // synchronized. Only its own ISB makes its fetch of that code current: Apple M3
    // (H15) cores otherwise run instructions fetched before the write. The host
    // bumps code_gen before publishing; reading it with an address dependency on
    // the value keeps it from being read before the entry. No NZCV change.
    eor x23, x22, x22
    add x23, x18, x23
    ldr x17, [x23, #CTX_CODE_GEN]
    ldr x23, [x18, #CTX_CODE_SYNCED]
    eor x23, x23, x17
    cbnz x23, 4f
    ret
4:  str x17, [x18, #CTX_CODE_SYNCED]
    isb
    ret
3:  add w17, w17, #1
    and w17, w17, #HASH_MASK
    b 1b
2:  b _stub_lookup_shared
    // The monitor resumes at x30 with x22 set, so nothing follows.
    brk #0

    .org _stub_base + 0x80
// A return whose shadow entry did not match: drop the shadow stack, the guest stack stays authoritative.
    .globl _stub_ret_miss
_stub_ret_miss:
    ldr x26, [x18, #CTX_RS_TOP]
    bl _stub_lookup
    br x22

    .org _stub_base + 0x100
// x16 = RFLAGS. Keeps NZCV. Clobbers x17, x20.
    .globl _stub_pushf
_stub_pushf:
    mrs x17, nzcv
    ldr x16, [x18, #CTX_RFLAGS_SYS]
    ubfx x20, x17, #29, #1
    eor x20, x20, #1
    orr x16, x16, x20
    ubfx x20, x17, #30, #1
    orr x16, x16, x20, lsl #6
    ubfx x20, x17, #31, #1
    orr x16, x16, x20, lsl #7
    ubfx x20, x17, #28, #1
    orr x16, x16, x20, lsl #11
    eor w20, w21, w21, lsr #4
    and w20, w20, #0xf
    mov w17, #0x9669
    lsr w17, w17, w20
    and w17, w17, #1
    orr x16, x16, x17, lsl #2
    eor x20, x25, x21
    and x20, x20, #0x10
    orr x16, x16, x20
    ldr x20, [x18, #CTX_DF]
    tbz x20, #63, 1f
    orr x16, x16, #0x400
1:  ret

    .org _stub_base + 0x180
// x16: the byte for sahf. Keeps V. Clobbers x17, x20.
    .globl _stub_sahf
_stub_sahf:
    mrs x17, nzcv
    and x17, x17, #(1 << 28)
    ubfx x20, x16, #7, #1
    orr x17, x17, x20, lsl #31
    ubfx x20, x16, #6, #1
    orr x17, x17, x20, lsl #30
    ubfx x20, x16, #0, #1
    eor x20, x20, #1
    orr x17, x17, x20, lsl #29
    msr nzcv, x17
    ubfx x20, x16, #2, #1
    eor x21, x20, #1
    and x20, x16, #0x10
    eor x25, x21, x20
    ret
    .org _stub_base + 0x200
// rep movs, 32 bytes at a time while the copy runs forward and cannot see its own output inside a chunk. x17: elements per chunk.
// Registers move only after a chunk is stored, so a fault restarts the x86 instruction with exact state, and redoing a chunk is harmless
// because source and destination are at least a chunk apart both ways. Leaves the tail, and anything else, to the plain loop at the call
// site. No NEON: under CR0.TS it would trap for every element, and nothing in a plain copy would clear TS. Keeps NZCV. Clobbers x16, x20, x22, x23.
    .globl _stub_rep_movs
_stub_rep_movs:
    ldr x16, [x18, #CTX_DF]
    tbnz x16, #63, 2f
    sub x16, x7, x6
    lsr x20, x16, #5
    cbz x20, 2f
    sub x16, x6, x7
    lsr x20, x16, #5
    cbz x20, 2f
    b 1f
    .org _stub_base + 0x240 // the loop head is an x86 boundary: the monitor delivers interrupts here
1:  sub x20, x1, x17
    tbnz x20, #63, 2f
    ldp x22, x23, [x6]
    stp x22, x23, [x7]
    ldp x22, x23, [x6, #16]
    stp x22, x23, [x7, #16]
    add x6, x6, #32
    add x7, x7, #32
    mov x1, x20
    b 1b
2:  ret


    .org _stub_base + 0x280
// rep stos with the pattern already in x22. No NEON, as for movs: a kernel zeroes pages with CR0.TS set.
    .globl _stub_rep_stos
_stub_rep_stos:
    ldr x16, [x18, #CTX_DF]
    tbnz x16, #63, 2f
    b 1f
    .org _stub_base + 0x2C0 // boundary, as above
1:  sub x20, x1, x17
    tbnz x20, #63, 2f
    stp x22, x22, [x7]
    stp x22, x22, [x7, #16]
    add x7, x7, #32
    mov x1, x20
    b 1b
2:  ret

    .org _stub_base + 0x300
// Experimental page REP: the service either commits a page prefix or returns to
// the emitter's scalar loop. It never enters the original bulk stubs above.
    .globl _stub_rep_page_movs
_stub_rep_page_movs:
    ldr x16, [x18, #CTX_DF]
    tbnz x16, #63, 2f
    sub x16, x7, x6
    lsr x20, x16, #5
    cbz x20, 2f
    sub x16, x6, x7
    lsr x20, x16, #5
    cbz x20, 2f
    sub x20, x1, x17
    tbnz x20, #63, 2f
    b 1f
2:  ret
    .org _stub_base + 0x340
1:  svc #SVC_REP_PAGE
    ret

    .org _stub_base + 0x380
    .globl _stub_rep_page_stos
_stub_rep_page_stos:
    ldr x16, [x18, #CTX_DF]
    tbnz x16, #63, 2f
    sub x20, x1, x17
    tbnz x20, #63, 2f
    b 1f
2:  ret
    .org _stub_base + 0x3C0
1:  svc #SVC_REP_PAGE
    ret
    .org _stub_base + 0x400
// Shared FEX entry trampoline: x16 = entry_fex_body. Preserves NZCV.
    .globl _stub_fex_enter
_stub_fex_enter:
    add x17, x18, #36864
    stp x19, x26, [x17, #0]
    stp x27, x28, [x17, #16]
    stp x29, x30, [x17, #32]
    mov x20, x16
    mov x17, x28
    add x28, x18, #32768
    str x27, [x28, #0x3e0]
    str x17, [x28, #0x3e8]
    ldr x17, [x18, #312]
    add x17, x17, #1
    str x17, [x18, #312]
    add sp, x18, #16, lsl #12
    ldr x17, [x18, #CTX_DF]
    strb w17, [x28, #0x3fa]
    stp q16, q17, [x28, #0xc0]
    stp q18, q19, [x28, #0xe0]
    stp q20, q21, [x28, #0x100]
    stp q22, q23, [x28, #0x120]
    mov w17, #30912
    add x17, x18, x17
    ldp q24, q25, [x17, #0]
    stp q24, q25, [x28, #0x140]
    ldp q24, q25, [x17, #32]
    stp q24, q25, [x28, #0x160]
    ldp q24, q25, [x17, #64]
    stp q24, q25, [x28, #0x180]
    ldp q24, q25, [x17, #96]
    stp q24, q25, [x28, #0x1a0]
    mov v16.16b, v0.16b
    mov v17.16b, v1.16b
    mov v18.16b, v2.16b
    mov v19.16b, v3.16b
    mov v20.16b, v4.16b
    mov v21.16b, v5.16b
    mov v22.16b, v6.16b
    mov v23.16b, v7.16b
    mov v24.16b, v8.16b
    mov v25.16b, v9.16b
    mov v26.16b, v10.16b
    mov v27.16b, v11.16b
    mov v28.16b, v12.16b
    mov v29.16b, v13.16b
    mov v30.16b, v14.16b
    mov v31.16b, v15.16b
    mov w26, w21
    mov w27, w25
    ldr x25, [x18, #296]
    mvn x17, xzr
    str x17, [x25]
    mov x29, x15
    mov x19, x14
    mov x17, x13
    mov x16, x12
    mov x15, x11
    mov x14, x10
    mov x13, x9
    mov x12, x8
    mov x11, x7
    mov x10, x6
    mov x9, x5
    mov x8, x4
    mov x7, x1
    mov x6, x3
    mov x5, x2
    mov x4, x0
    br x20

    .org _stub_base + 0x5F8
    .globl _stub_fex_exit_linker
_stub_fex_exit_linker:
    ldr x0, [x30, #8]
    str x0, [x28, #0x18]

    .org _stub_base + 0x600
// Shared FEX exit trampoline with Stay-in-FEX + tear-free FEX_L1 fill. Preserves NZCV.
    .globl _stub_fex_exit
_stub_fex_exit:
    ldr x0, [x28, #0x18]
    ldr x1, [x28, #4096]
    crc32cx w2, wzr, x0
    and w2, w2, #HASH_MASK
Lfex_hash_loop:
    add x3, x1, x2, lsl #4
    ldp x20, x22, [x3]
    cbz x20, Lfex_exit_native
    eor x20, x20, x0
    cbnz x20, Lfex_hash_probe
    cbz x22, Lfex_exit_native
    eor x20, x22, x22
    ldr x20, [x3, x20]
    eor x20, x20, x0
    cbnz x20, Lfex_exit_native
    tbz x22, #0, Lfex_exit_native
    bic x22, x22, #1
    eor x23, x22, x22
    add x23, x18, x23
    ldr x20, [x23, #CTX_CODE_GEN]
    ldr x23, [x18, #CTX_CODE_SYNCED]
    eor x23, x23, x20
    cbnz x23, Lfex_code_sync
Lfex_stay_fill:
    add x22, x22, #12
    add x20, x18, #0x400, lsl #12
    ubfiz x21, x0, #4, #12
    add x20, x20, x21
    stp x22, x0, [x20]
    dmb ish
    ldr x21, [x3]
    eor x21, x21, x0
    cbnz x21, Lfex_l1_undo
    ldr x20, [x18, #320]
    add x20, x20, #1
    str x20, [x18, #320]
    add sp, x18, #16, lsl #12
    br x22

    .org _stub_base + 0x690 // STUB_OFF_FEX_EXIT_NATIVE
Lfex_exit_native:
    ldr x20, [x18, #328]
    add x20, x20, #1
    str x20, [x18, #328]
    mov v0.16b, v16.16b
    mov v1.16b, v17.16b
    mov v2.16b, v18.16b
    mov v3.16b, v19.16b
    mov v4.16b, v20.16b
    mov v5.16b, v21.16b
    mov v6.16b, v22.16b
    mov v7.16b, v23.16b
    mov v8.16b, v24.16b
    mov v9.16b, v25.16b
    mov v10.16b, v26.16b
    mov v11.16b, v27.16b
    mov v12.16b, v28.16b
    mov v13.16b, v29.16b
    mov v14.16b, v30.16b
    mov v15.16b, v31.16b
    ldp q16, q17, [x28, #0xc0]
    ldp q18, q19, [x28, #0xe0]
    ldp q20, q21, [x28, #0x100]
    ldp q22, q23, [x28, #0x120]
    bl Lfex_fex_avx_check
    mov w20, #30912
    add x20, x18, x20
    ldp q24, q25, [x28, #0x140]
    stp q24, q25, [x20, #0]
    ldp q24, q25, [x28, #0x160]
    stp q24, q25, [x20, #32]
    ldp q24, q25, [x28, #0x180]
    stp q24, q25, [x20, #64]
    ldp q24, q25, [x28, #0x1a0]
    stp q24, q25, [x20, #96]
    mov w21, w26
    mov w25, w27
    ldrsb x20, [x28, #0x3fa]
    str x20, [x18, #CTX_DF]
    ldr x22, [x28, #0x18]
    mov x0, x4
    mov x1, x7
    mov x2, x5
    mov x3, x6
    mov x4, x8
    mov x5, x9
    mov x6, x10
    mov x7, x11
    mov x8, x12
    mov x9, x13
    mov x10, x14
    mov x11, x15
    mov x12, x16
    mov x13, x17
    mov x14, x19
    mov x15, x29
    mov x16, x22
    add x17, x18, #36864
    ldp x19, x26, [x17, #0]
    ldr x26, [x18, #296]
    mvn x24, xzr
    str x24, [x26]
    ldp x29, x30, [x17, #32]
    ldp x27, x28, [x17, #16]
    mov x24, x30
    bl _stub_lookup
    mov x30, x24
    br x22

    .org _stub_base + 0x800
Lfex_hash_probe:
    add w2, w2, #1
    and w2, w2, #HASH_MASK
    b Lfex_hash_loop
Lfex_code_sync:
    str x20, [x18, #CTX_CODE_SYNCED]
    isb
    ldr x25, [x18, #296]
    mvn x20, xzr
    str x20, [x25]
    b Lfex_stay_fill
Lfex_l1_undo:
    str xzr, [x20, #8]
    b Lfex_exit_native

    .org _stub_base + 0x830
// Fast FEX_L1 lookup for unlinked/cross-page direct thunks (1 load, 0 stores on hit, 0 dmb).
// Entry: x0 = target_rip. Preserves NZCV, x25, x30.
    .globl _stub_fex_direct_exit
_stub_fex_direct_exit:
    cbz x0, Lfex_direct_miss
    add x20, x18, #0x400, lsl #12
    ubfiz x21, x0, #4, #12
    add x20, x20, x21
    ldp x22, x21, [x20]
    eor x21, x21, x0
    cbnz x21, Lfex_direct_miss
    br x22
Lfex_direct_miss:
    str x0, [x28, #0x18]
    b _stub_fex_exit

    .org _stub_base + 0x860
// Pure-native CPL=3 lookup with tear-free fill into per-vCPU OFF_FEX_L1 (x18 + 4 MiB).
// Entry: x16 = x86 target (0 -> SVC_LOOKUP_MISS). Returns translation in x22.
// Keeps NZCV, x16, x18, x19, x24, x26, x30. Clobbers x17, x20, x23.
    .globl _stub_lookup_l1
_stub_lookup_l1:
    cbz x16, 2f
    crc32cx w17, wzr, x16
    and w17, w17, #HASH_MASK
1:  add x23, x19, x17, lsl #4
    ldp x20, x22, [x23]
    cbz x20, 2f
    eor x20, x20, x16
    cbnz x20, 3f
    cbz x22, 2f
    eor x20, x22, x22
    ldr x20, [x23, x20]
    eor x20, x20, x16
    cbnz x20, 2f
    bic x22, x22, #1
    // Code publication ISB check (keeps x23 = hash slot ptr for tear-free L1 fill).
    eor x20, x22, x22
    add x20, x18, x20
    ldr x17, [x20, #CTX_CODE_GEN]
    ldr x20, [x18, #CTX_CODE_SYNCED]
    eor x20, x20, x17
    cbnz x20, 4f
5:  // Tear-free fill into per-vCPU OFF_FEX_L1 using (rip ^ (rip >> 4)) & 0xFFF.
    add x20, x18, #0x400, lsl #12
    eor x17, x16, x16, lsr #4
    ubfiz x17, x17, #4, #12
    add x20, x20, x17
    stp x22, x16, [x20]
    dmb ish
    ldr x17, [x23]
    eor x17, x17, x16
    cbnz x17, 6f
    ret
6:  str xzr, [x20, #8]
    b 2f
4:  str x17, [x18, #CTX_CODE_SYNCED]
    isb
    b 5b
3:  add w17, w17, #1
    and w17, w17, #HASH_MASK
    b 1b
2:  b _stub_lookup_shared
    brk #0

    .org _stub_base + 0x900
// Fast per-vCPU L1 probe stub for OP_CALLI (saves 10 ARM64 words / 40 B per indirect call site).
// Entry: x16 = x86 target. Returns translation in x22. Preserves NZCV, x16, x18, x19, x24, x26, x30.
    .globl _stub_lookup_l1_fast
_stub_lookup_l1_fast:
    cbz x16, _stub_lookup_l1
    add x20, x18, #0x400, lsl #12
    eor x17, x16, x16, lsr #4
    ubfiz x17, x17, #4, #12
    add x20, x20, x17
    ldp x22, x23, [x20]
    eor x23, x23, x16
    cbnz x23, _stub_lookup_l1
    ret

    .org _stub_base + 0x930
// CPL=3 64-bit return-stack miss: probe per-vCPU L1 before falling back to L2 hash.
    .globl _stub_ret_miss_l1
_stub_ret_miss_l1:
    ldr x26, [x18, #CTX_RS_TOP]
    bl _stub_lookup_l1_fast
    br x22

// Out-of-line FEX exit AVX high-half coherency sync (preserves x28, x18; clobbers x20, x21, x22).
Lfex_fex_avx_check:
    ldr w20, [x18, #CTX_MON_FP_MODE]
    tbnz w20, #MON_FP_AVX_YMM_BIT, 7f
    ldp x20, x21, [x28, #0xc0]
    orr x20, x20, x21
    ldp x21, x22, [x28, #0xd0]
    orr x20, x20, x21
    orr x20, x20, x22
    ldp x21, x22, [x28, #0xe0]
    orr x20, x20, x21
    orr x20, x20, x22
    ldp x21, x22, [x28, #0xf0]
    orr x20, x20, x21
    orr x20, x20, x22
    ldp x21, x22, [x28, #0x100]
    orr x20, x20, x21
    orr x20, x20, x22
    ldp x21, x22, [x28, #0x110]
    orr x20, x20, x21
    orr x20, x20, x22
    ldp x21, x22, [x28, #0x120]
    orr x20, x20, x21
    orr x20, x20, x22
    ldp x21, x22, [x28, #0x130]
    orr x20, x20, x21
    orr x20, x20, x22
    cbz x20, 7f
    ldr x20, [x18, #CTX_CR4]
    tbz x20, #18, 7f
    movz x20, #CTX_XCR0
    add x20, x18, x20
    ldr x20, [x20]
    tbz x20, #2, 7f
    mov w21, #1
    movz x20, #CTX_AVX_ACTIVE
    add x20, x18, x20
    str w21, [x20]
    ldr w20, [x18, #CTX_MON_FP_MODE]
    orr w20, w20, #1
    str w20, [x18, #CTX_MON_FP_MODE]
7:
    ret

    .org _stub_base + 0xB00
// Fast EL0 probe of OFF_SHARED_HASH (PRIV_VA + 2080 MB = 0xF00082000000) for shared 1 GB user directories and CPL0 kernel PML4s.
// Preserves NZCV and x16; returns translation in x22; clobbers x17, x20, x23.
    .globl _stub_lookup_shared
_stub_lookup_shared:
    tbnz x16, #63, Lshared_kern
    // Check x16 in [SHARED_USER_BASE (0x7FF800000000), SHARED_USER_END (0x7FFFFF000000)).
    movz x20, #0x7FF8, lsl #32
    sub x20, x16, x20
    lsr x23, x20, #30
    lsr x17, x23, #5
    cbnz x17, 9f
    lsr x17, x20, #24
    eor x17, x17, #0x7FF
    cbz x17, 9f
    movz x17, #CTX_SHARED_SLOT_ACTIVE
    ldr w17, [x18, x17]
    cbz w17, Lshared_user_pt
    ubfx x17, x16, #12, #18
    add w17, w17, #1
    tbnz w17, #18, 9f
    movz x17, #CTX_SHARED_SLOT_KEY
    add x17, x18, x17
    ldr w20, [x17, x23, lsl #2]
    cbnz w20, Lshared_probe
    // 1 GB slot miss: fall through to 2 MB L1 shared PT cache (classic macOS 10.6-10.12).
    movz x20, #0x7FF8, lsl #32
    sub x20, x16, x20
Lshared_user_pt:
    movz x17, #CTX_SHARED_PT_EPOCH
    ldr w17, [x18, x17]
    cbz w17, 9f
    // Exclude last 4 KB of each 2 MB PT (matches engine_shared_user_pt_address).
    ubfx x23, x16, #12, #9
    add w23, w23, #1
    tbnz w23, #9, 9f
    // x20 = x16 - SHARED_USER_BASE -> x23 = slot_2mb (0..16351).
    lsr x23, x20, #21
    orr w17, w23, w17, lsl #14
    and w23, w23, #255
    movz x20, #CTX_SHARED_PT_CACHE
    add x20, x18, x20
    ldr x22, [x20, x23, lsl #3]
    mov w20, w22
    lsr x22, x22, #32
    eor w22, w22, w17
    cbnz w22, 9f
    cbz w20, 9f
    b Lshared_probe
Lshared_kern:
    movz x17, #CTX_KERN_PML4_ACTIVE
    ldr w17, [x18, x17]
    cbz w17, 9f
    ubfx x23, x16, #39, #9
    movz x17, #CTX_KERN_PML4_IDX
    add x17, x18, x17
    ldr w20, [x17, #0]
    eor w20, w20, w23
    cbz w20, 10f
    ldr w20, [x17, #4]
    eor w20, w20, w23
    cbz w20, 11f
    ldr w20, [x17, #8]
    eor w20, w20, w23
    cbz w20, 12f
    ldr w20, [x17, #12]
    eor w20, w20, w23
    cbnz w20, 9f
    ldr w20, [x17, #28]
    b 13f
10: ldr w20, [x17, #16]
    b 13f
11: ldr w20, [x17, #20]
    b 13f
12: ldr w20, [x17, #24]
13: cbz w20, 9f
Lshared_probe:
    eor x17, x16, x20, lsl #40
    crc32cx w17, wzr, x17
    and w17, w17, #SHARED_HASH_MASK
    movz x23, #0xF000, lsl #32
    movk x23, #0x8200, lsl #16
6:  add x22, x23, x17, lsl #5
    ldr x22, [x22]
    cbz x22, 9f
    eor x22, x22, x16
    cbnz x22, 7f
    add x22, x23, x22
    add x22, x22, x17, lsl #5
    ldr w22, [x22, #16]
    eor w22, w22, w20
    cbnz w22, 7f
    // Candidate match: take a 64-bit seqlock snapshot (seq1 -> rip -> key -> arm -> seq2)
    // via address dependencies so concurrent tombstone/reuse never returns a torn or ABA arm.
    add x23, x23, x17, lsl #5
    ldr x17, [x23, #24]
    tbnz x17, #0, 9f
    eor x22, x17, x17
    add x23, x23, x22
    ldr x22, [x23]
    eor x22, x22, x16
    cbnz x22, 9f
    add x23, x23, x22
    ldr w22, [x23, #16]
    eor w22, w22, w20
    cbnz w22, 9f
    add x23, x23, x22
    ldr x22, [x23, #8]
    cbz x22, 9f
    eor x20, x22, x22
    add x23, x23, x20
    ldr x20, [x23, #24]
    eor x20, x20, x17
    cbnz x20, 9f
    bic x22, x22, #1 // strip bit-0 FEX tag for native callers
    // Synchronize instruction fetch on H15/M3 cores via address dependency on x22.
    eor x23, x22, x22
    add x23, x18, x23
    ldr x17, [x23, #CTX_CODE_GEN]
    ldr x23, [x18, #CTX_CODE_SYNCED]
    eor x23, x23, x17
    cbnz x23, 8f
    ret
8:  str x17, [x18, #CTX_CODE_SYNCED]
    isb
    ret
7:  add w17, w17, #1
    and w17, w17, #SHARED_HASH_MASK
    b 6b
9:  svc #SVC_LOOKUP_MISS
    brk #0

// ---- Hybrid EL0 x87 stubs ----
// Strict invariants:
//   - Never modify NZCV (no adds/subs/cmp/tst/ands/fcmp).
//   - Never execute bl inside a stub (x30 must stay pointing at the call site).
//   - Guard via CTX_X87_FAST bits (#8 masked_ok, #9 f64_ok, #10 store32_ok, #11 cr0_ok) before any FP/NEON instruction.
//   - Preserve x20 (AD) in all memory stubs (including LDMXCSR/STMXCSR); preserve x16 (S0) on slow exit (w24 = 1) for memory-read stubs.
//   - Return w24 = 0 on fast-path completion, w24 = 1 when the caller must invoke call_monitor.

.macro X87_CHECK_TAG slot_w, want_empty, tag_w, slow
    mov \tag_w, #1
    lsl \tag_w, \tag_w, \slot_w
    lsl \tag_w, \tag_w, #8
    and w29, w23, \tag_w
.if \want_empty
    cbnz w29, \slow
.else
    cbz w29, \slow
.endif
.endm

// Convert 80-bit (mm_x, exp_w/exp_x != x24,x29) to IEEE double in vd; slow on Inf/NaN/denormal/low-bits (accurate).
.macro X87_F80_TO_D vd, mm_x, exp_w, exp_x, slow
    and w24, \exp_w, #0x7FFF
    cbz w24, L_f80_zero_\@
    tbz \mm_x, #63, \slow
    mov w29, #15360
    sub w24, w24, w29
    cbz w24, \slow
    lsr w29, w24, #11
    cbnz w29, \slow
    eor w29, w24, #2047
    cbz w29, \slow
    and x29, \mm_x, #0x7FF
    cbz x29, L_f80_exact_\@
    // Never round away significant integer bits before FIST(P)/FISTTP.
    // Tests without NZCV writes preserve the EL0 stub calling convention.
    sub w29, w24, #1076
    tbz w29, #31, \slow
    ldr x29, [x18, #CTX_X87_MODE]
    cbz w29, \slow
    and x29, \mm_x, #0x7FF
    add x29, x29, #0x3FF
    tbz \mm_x, #11, L_f80_notie_\@
    add x29, x29, #1
L_f80_notie_\@:
    lsr \mm_x, \mm_x, #11
    add \mm_x, \mm_x, x29, lsr #11
    tbz \mm_x, #53, L_f80_pack_\@
    lsr \mm_x, \mm_x, #1
    add w24, w24, #1
    eor w29, w24, #2047
    cbz w29, \slow
    b L_f80_pack_\@
L_f80_exact_\@:
    lsr \mm_x, \mm_x, #11
L_f80_pack_\@:
    bfi \mm_x, x24, #52, #11
    lsr x29, \exp_x, #15
    bfi \mm_x, x29, #63, #1
    b L_f80_done_\@
L_f80_zero_\@:
    cbnz \mm_x, \slow
    lsr x29, \exp_x, #15
    lsl \mm_x, x29, #63
L_f80_done_\@:
    fmov \vd, \mm_x
.endm

// Verify vd is normal finite or +/-0.0; leaves 64-bit bits in x16. Slow on subnormal/Inf/NaN. Clobbers x16, x24, x29.
.macro X87_CHECK_D_NORMAL vd, slow
    fmov x16, \vd
    ubfx x24, x16, #52, #11
    cbz x24, L_dn_z_\@
    eor w29, w24, #2047
    cbz w29, \slow
    b L_dn_ok_\@
L_dn_z_\@:
    lsl x29, x16, #1
    cbnz x29, \slow
L_dn_ok_\@:
.endm

.macro X87_UNPACK_M32 slow
    ubfx w24, w16, #23, #8
    cbz w24, L_um32_z_\@
    eor w29, w24, #255
    cbz w29, \slow
    b L_um32_ok_\@
L_um32_z_\@:
    lsl w29, w16, #1
    cbnz w29, \slow
L_um32_ok_\@:
    fmov s25, w16
    fcvt d25, s25
.endm

.macro X87_UNPACK_M64 slow
    ubfx x24, x16, #52, #11
    cbz x24, L_um64_z_\@
    eor w29, w24, #2047
    cbz w29, \slow
    b L_um64_ok_\@
L_um64_z_\@:
    lsl x29, x16, #1
    cbnz x29, \slow
L_um64_ok_\@:
    fmov d25, x16
.endm

// 1. FLD m32 (D9 /0): x16 = m32 bits, preserves x20 (AD) and x16 on slow exit.
    .org _stub_base + 0x1000
    .globl _stub_x87_load_m32
_stub_x87_load_m32:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    ldr x24, [x18, #CTX_FP_D_VALID]
    bfi w29, w24, #0, #8
    bfi x23, x29, #32, #16
    sub w22, w23, #1
    and w22, w22, #7
    X87_CHECK_TAG w22, 1, w17, 9f
    tbnz x23, #46, 2f
    ubfx w24, w16, #23, #8
    cbz w24, 1f
    eor w29, w24, #255
    cbz w29, 9f
    b 2f
1:  lsl w29, w16, #1
    cbnz w29, 9f
2:  fmov s24, w16
    fcvt d24, s24
    add x29, x18, x22, lsl #3
    str d24, [x29, #CTX_FP_D]
    lsr w16, w17, #8
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
    movz w16, #0x0200, lsl #16
    orr w16, w16, #7
    bic w23, w23, w16
    orr w23, w23, w22
    orr w23, w23, w17
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 2. FLD m64 (DD /0): x16 = m64 bits, preserves x20 (AD) and x16 on slow exit.
    .org _stub_base + 0x1100
    .globl _stub_x87_load_m64
_stub_x87_load_m64:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    ldr x24, [x18, #CTX_FP_D_VALID]
    bfi w29, w24, #0, #8
    bfi x23, x29, #32, #16
    sub w22, w23, #1
    and w22, w22, #7
    X87_CHECK_TAG w22, 1, w17, 9f
    tbnz x23, #46, 2f
    ubfx x24, x16, #52, #11
    cbz x24, 1f
    eor w29, w24, #2047
    cbz w29, 9f
    b 2f
1:  lsl x29, x16, #1
    cbnz x29, 9f
2:  add x29, x18, x22, lsl #3
    str x16, [x29, #CTX_FP_D]
    lsr w16, w17, #8
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
    movz w16, #0x0200, lsl #16
    orr w16, w16, #7
    bic w23, w23, w16
    orr w23, w23, w22
    orr w23, w23, w17
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 3. FST/FSTP m32/m64: w17 = (is64 ? 1 : 0) | (pop ? 2 : 0), preserves x20 (AD).
// Returns w24 = 0 with x16 = store value and w23 = new fp_top (not yet written to CTX_FP_TOP or CTX_X87_FAST).
    .org _stub_base + 0x1200
    .globl _stub_x87_store
_stub_x87_store:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    bfi x23, x17, #32, #2
    tbnz x23, #32, 0f
    tbz w29, #10, 9f
0:  ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    lsr w24, w17, #8
    ldr x29, [x18, #CTX_FP_D_VALID]
    and w24, w29, w24
    cbz w24, 5f
    add x24, x18, x22, lsl #3
    tbnz x23, #32, 6f
    ldr d24, [x24, #CTX_FP_D]
    b 7f
6:  ldr x16, [x24, #CTX_FP_D]
    b 1f
5:  add x24, x18, x22, lsl #3
    ldr x16, [x24, #CTX_MM]
    add x24, x18, x22, lsl #1
    ldrh w17, [x24, #CTX_FP_EXP]
    X87_F80_TO_D d24, x16, w17, x17, 9f
    tbnz x23, #32, 1f
    fmov x16, d24
7:  fcvt s24, d24
    fmov w16, s24
    ldr w29, [x18, #CTX_X87_FAST]
    tbnz w29, #13, 1f
    ubfx w24, w16, #23, #8
    cbnz w24, 2f
    lsl w29, w16, #1
    cbnz w29, 9f
    b 1f
2:  eor w29, w24, #255
    cbz w29, 9f
1:  tbz x23, #33, 3f
    mov w17, #1
    lsl w17, w17, w22
    lsl w17, w17, #8
    bic w23, w23, w17
    add w22, w22, #1
    and w22, w22, #7
    movz w29, #0x0200, lsl #16
    orr w29, w29, #7
    bic w23, w23, w29
    orr w23, w23, w22
    b 4f
3:  bic w23, w23, #(1 << 25)
4:  mov w24, #0
    ret
9:  mov w24, #1
    ret

// 4. Dedicated FADD/FMUL/FSUB/FSUBR/FDIV/FDIVR m32/m64 stubs (x16 = mem bits, preserves x20 and restores x16 on slow exit).
.macro X87_ARITH_M32_STUB name, insn, rev
    .globl \name
\name:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #9, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    ldr x24, [x18, #CTX_FP_D_VALID]
    bfi w29, w24, #0, #8
    bfi x23, x29, #32, #16
    tbnz w29, #13, 2f
    ubfx w24, w16, #23, #8
    cbz w24, 1f
    eor w17, w24, #255
    cbz w17, 9f
    b 2f
1:  lsl w17, w16, #1
    cbnz w17, 9f
2:  fmov s26, w16
    fcvt d25, s26
    ubfx w22, w23, #0, #3
    mov w17, #1
    lsl w17, w17, w22
    lsl w24, w17, #8
    and w24, w23, w24
    cbz w24, 8f
    and w29, w29, w17
    cbz w29, 3f
    add x24, x18, x22, lsl #3
    ldr d24, [x24, #CTX_FP_D]
.if \rev
    \insn d24, d25, d24
.else
    \insn d24, d24, d25
.endif
    tbnz x23, #45, 4f
    X87_CHECK_D_NORMAL d24, 8f
4:  add x24, x18, x22, lsl #3
    str d24, [x24, #CTX_FP_D]
    bic w23, w23, #(1 << 25)
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
3:  add x24, x18, x22, lsl #3
    ldr x16, [x24, #CTX_MM]
    add x24, x18, x22, lsl #1
    ldrh w17, [x24, #CTX_FP_EXP]
    X87_F80_TO_D d24, x16, w17, x17, 8f
.if \rev
    \insn d24, d25, d24
.else
    \insn d24, d24, d25
.endif
    tbnz x23, #45, 5f
    X87_CHECK_D_NORMAL d24, 8f
5:  mov w17, #1
    lsl w17, w17, w22
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w17
    str x29, [x18, #CTX_FP_D_VALID]
    add x24, x18, x22, lsl #3
    str d24, [x24, #CTX_FP_D]
    bic w23, w23, #(1 << 25)
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
8:  fmov w16, s26
9:  mov w24, #1
    ret
.endm

.macro X87_ARITH_M64_STUB name, insn, rev
    .globl \name
\name:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #9, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    ldr x24, [x18, #CTX_FP_D_VALID]
    bfi w29, w24, #0, #8
    bfi x23, x29, #32, #16
    tbnz w29, #13, 2f
    ubfx x24, x16, #52, #11
    cbz x24, 1f
    eor w17, w24, #2047
    cbz w17, 9f
    b 2f
1:  lsl x17, x16, #1
    cbnz x17, 9f
2:  fmov d25, x16
    ubfx w22, w23, #0, #3
    mov w17, #1
    lsl w17, w17, w22
    lsl w24, w17, #8
    and w24, w23, w24
    cbz w24, 8f
    and w29, w29, w17
    cbz w29, 3f
    add x24, x18, x22, lsl #3
    ldr d24, [x24, #CTX_FP_D]
.if \rev
    \insn d24, d25, d24
.else
    \insn d24, d24, d25
.endif
    tbnz x23, #45, 4f
    X87_CHECK_D_NORMAL d24, 8f
4:  add x24, x18, x22, lsl #3
    str d24, [x24, #CTX_FP_D]
    bic w23, w23, #(1 << 25)
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
3:  add x24, x18, x22, lsl #3
    ldr x16, [x24, #CTX_MM]
    add x24, x18, x22, lsl #1
    ldrh w17, [x24, #CTX_FP_EXP]
    X87_F80_TO_D d24, x16, w17, x17, 8f
.if \rev
    \insn d24, d25, d24
.else
    \insn d24, d24, d25
.endif
    tbnz x23, #45, 5f
    X87_CHECK_D_NORMAL d24, 8f
5:  mov w17, #1
    lsl w17, w17, w22
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w17
    str x29, [x18, #CTX_FP_D_VALID]
    add x24, x18, x22, lsl #3
    str d24, [x24, #CTX_FP_D]
    bic w23, w23, #(1 << 25)
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
8:  fmov x16, d25
9:  mov w24, #1
    ret
.endm

    .org _stub_base + 0x1400
    X87_ARITH_M32_STUB _stub_x87_fadd_m32,  fadd, 0
    .org _stub_base + 0x15C0
    X87_ARITH_M32_STUB _stub_x87_fmul_m32,  fmul, 0
    .org _stub_base + 0x1780
    X87_ARITH_M32_STUB _stub_x87_fsub_m32,  fsub, 0
    .org _stub_base + 0x1940
    X87_ARITH_M32_STUB _stub_x87_fsubr_m32, fsub, 1
    .org _stub_base + 0x1B00
    X87_ARITH_M32_STUB _stub_x87_fdiv_m32,  fdiv, 0
    .org _stub_base + 0x1CC0
    X87_ARITH_M32_STUB _stub_x87_fdivr_m32, fdiv, 1
    .org _stub_base + 0x1E80
    X87_ARITH_M64_STUB _stub_x87_fadd_m64,  fadd, 0
    .org _stub_base + 0x2040
    X87_ARITH_M64_STUB _stub_x87_fmul_m64,  fmul, 0
    .org _stub_base + 0x2200
    X87_ARITH_M64_STUB _stub_x87_fsub_m64,  fsub, 0
    .org _stub_base + 0x23C0
    X87_ARITH_M64_STUB _stub_x87_fsubr_m64, fsub, 1
    .org _stub_base + 0x2580
    X87_ARITH_M64_STUB _stub_x87_fdiv_m64,  fdiv, 0
    .org _stub_base + 0x2740
    X87_ARITH_M64_STUB _stub_x87_fdivr_m64, fdiv, 1

// 5. Dedicated FADD/FMUL/FSUB/FSUBR/FDIV/FDIVR reg stubs: w17 = rm | (dst_is_rm << 3) | (pop << 4).
.macro X87_ARITH_REG_STUB name, insn, rev
    .globl \name
\name:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #9, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    bfi x23, x17, #32, #5
    ldr x24, [x18, #CTX_FP_D_VALID]
    bfi w29, w24, #0, #8
    bfi x23, x29, #48, #16
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    ubfx x20, x23, #32, #3
    add w20, w23, w20
    and w20, w20, #7
    X87_CHECK_TAG w20, 0, w17, 9f
    ubfx x24, x23, #48, #8
    lsr w29, w24, w22
    tbz w29, #0, 10f
    add x24, x18, x22, lsl #3
    ldr d24, [x24, #CTX_FP_D]
    b 11f
10: add x24, x18, x22, lsl #3
    ldr x16, [x24, #CTX_MM]
    add x24, x18, x22, lsl #1
    ldrh w17, [x24, #CTX_FP_EXP]
    X87_F80_TO_D d24, x16, w17, x17, 9f
11: ubfx x24, x23, #48, #8
    lsr w29, w24, w20
    tbz w29, #0, 12f
    add x24, x18, x20, lsl #3
    ldr d25, [x24, #CTX_FP_D]
    b 13f
12: add x24, x18, x20, lsl #3
    ldr x16, [x24, #CTX_MM]
    add x24, x18, x20, lsl #1
    ldrh w17, [x24, #CTX_FP_EXP]
    X87_F80_TO_D d25, x16, w17, x17, 9f
13: tbz x23, #35, 14f
    fmov d26, d24
    fmov d24, d25
    fmov d25, d26
    mov w29, w22
    mov w22, w20
    mov w20, w29
14:
.if \rev
    \insn d24, d25, d24
.else
    \insn d24, d24, d25
.endif
    tbnz x23, #61, 141f
    X87_CHECK_D_NORMAL d24, 9f
141: add x24, x18, x22, lsl #3
    str d24, [x24, #CTX_FP_D]
    mov w17, #1
    lsl w17, w17, w22
    ubfx x24, x23, #48, #8
    and w29, w24, w17
    cbnz w29, 140f
    orr w24, w24, w17
    str x24, [x18, #CTX_FP_D_VALID]
140:
    tbz x23, #36, 15f
    ubfx w20, w23, #0, #3
    mov w17, #1
    lsl w17, w17, w20
    lsl w17, w17, #8
    bic x23, x23, x17
    add w22, w20, #1
    and w22, w22, #7
    movz w16, #0x0200, lsl #16
    orr w16, w16, #7
    bic x23, x23, x16
    orr x23, x23, x22
    b 16f
15: bic w23, w23, #(1 << 25)
16: str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
9:  mov w24, #1
    ret
.endm

    .org _stub_base + 0x2900
    X87_ARITH_REG_STUB _stub_x87_fadd_reg,  fadd, 0
    .org _stub_base + 0x2B80
    X87_ARITH_REG_STUB _stub_x87_fmul_reg,  fmul, 0
    .org _stub_base + 0x2E00
    X87_ARITH_REG_STUB _stub_x87_fsub_reg,  fsub, 0
    .org _stub_base + 0x3080
    X87_ARITH_REG_STUB _stub_x87_fsubr_reg, fsub, 1
    .org _stub_base + 0x3300
    X87_ARITH_REG_STUB _stub_x87_fdiv_reg,  fdiv, 0
    .org _stub_base + 0x3580
    X87_ARITH_REG_STUB _stub_x87_fdivr_reg, fdiv, 1

// 6. FCOM/FCOMP mem32/mem64: x16 = mem bits, w17 = pop_count | (mem64 << 2).
// Preserves x20 (AD) and restores x16 on slow exit.
    .org _stub_base + 0x3800
    .globl _stub_x87_cmp_mem
_stub_x87_cmp_mem:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    bfi x23, x17, #32, #3
    ldr x29, [x18, #CTX_FP_D_VALID]
    bfi x23, x29, #48, #8
    tbz x23, #34, 1f
    fmov d26, x16
    X87_UNPACK_M64 8f
    b 2f
1:  fmov s26, w16
    X87_UNPACK_M32 8f
2:  ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 8f
    ubfx x24, x23, #48, #8
    lsr w29, w24, w22
    tbz w29, #0, 20f
    add x24, x18, x22, lsl #3
    ldr d24, [x24, #CTX_FP_D]
    b 21f
20: add x24, x18, x22, lsl #3
    ldr x16, [x24, #CTX_MM]
    add x24, x18, x22, lsl #1
    ldrh w17, [x24, #CTX_FP_EXP]
    X87_F80_TO_D d24, x16, w17, x17, 8f
21: movz w16, #0x4700, lsl #16
    bic x23, x23, x16
    fcmeq d27, d24, d25
    fmov x24, d27
    cbz w24, 3f
    orr x23, x23, #(1 << 30)
    b 4f
3:  fcmgt d27, d25, d24
    fmov x24, d27
    cbnz w24, 30f
    fcmgt d27, d24, d25
    fmov x24, d27
    cbz w24, 8f
    b 4f
30: orr x23, x23, #(1 << 24)
4:  tbz x23, #32, 5f
    mov w17, #1
    lsl w17, w17, w22
    lsl w17, w17, #8
    bic w23, w23, w17
    add w22, w22, #1
    and w22, w22, #7
    bic w23, w23, #7
    orr w23, w23, w22
5:  str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
8:  tbz x23, #34, 11f
    fmov x16, d26
    mov w24, #1
    ret
11: fmov w16, s26
9:  mov w24, #1
    ret

// 7. FCOM/FCOMP/FUCOM/FUCOMP/FCOMPP reg: w17 = pop_count (0..2) | (rm << 2).
    .org _stub_base + 0x3A00
    .globl _stub_x87_cmp_reg
_stub_x87_cmp_reg:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    bfi x23, x17, #32, #5
    ldr x29, [x18, #CTX_FP_D_VALID]
    bfi x23, x29, #48, #8
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    ubfx x20, x23, #34, #3
    add w20, w23, w20
    and w20, w20, #7
    X87_CHECK_TAG w20, 0, w17, 9f
    ubfx x24, x23, #48, #8
    lsr w29, w24, w22
    tbz w29, #0, 10f
    add x24, x18, x22, lsl #3
    ldr d24, [x24, #CTX_FP_D]
    b 11f
10: add x24, x18, x22, lsl #3
    ldr x16, [x24, #CTX_MM]
    add x24, x18, x22, lsl #1
    ldrh w17, [x24, #CTX_FP_EXP]
    X87_F80_TO_D d24, x16, w17, x17, 9f
11: ubfx x24, x23, #48, #8
    lsr w29, w24, w20
    tbz w29, #0, 12f
    add x24, x18, x20, lsl #3
    ldr d25, [x24, #CTX_FP_D]
    b 13f
12: add x24, x18, x20, lsl #3
    ldr x16, [x24, #CTX_MM]
    add x24, x18, x20, lsl #1
    ldrh w17, [x24, #CTX_FP_EXP]
    X87_F80_TO_D d25, x16, w17, x17, 9f
13: movz w16, #0x4700, lsl #16
    bic x23, x23, x16
    fcmeq d26, d24, d25
    fmov x24, d26
    cbz w24, 1f
    orr x23, x23, #(1 << 30)
    b 2f
1:  fcmgt d26, d25, d24
    fmov x24, d26
    cbnz w24, 15f
    fcmgt d26, d24, d25
    fmov x24, d26
    cbz w24, 9f
    b 2f
15: orr x23, x23, #(1 << 24)
2:  ubfx x24, x23, #32, #2
    cbz w24, 4f
    mov w17, #1
    lsl w17, w17, w22
    lsl w17, w17, #8
    bic x23, x23, x17
    tbz w24, #1, 3f
    mov w17, #1
    lsl w17, w17, w20
    lsl w17, w17, #8
    bic x23, x23, x17
3:  add w22, w22, w24
    and w22, w22, #7
    bic x23, x23, #7
    orr x23, x23, x22
4:  str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 8. Register-simple ops: w17 = kind (0:fldz, 1:fld1, 2:fld st, 3:fxch, 4:fchs, 5:fabs, 6:fst st, 7:fstp st) | (rm << 3).
    .org _stub_base + 0x3C80
    .globl _stub_x87_reg_simple
_stub_x87_reg_simple:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    and w24, w17, #7
    ubfx w20, w17, #3, #3
    eor w29, w24, #1
    cbz w29, 1f
    cbnz w24, 2f
    // kind 0 (FLDZ) / kind 1 (FLD1)
1:  sub w22, w23, #1
    and w22, w22, #7
    X87_CHECK_TAG w22, 1, w17, 9f
    cbnz w24, 10f
    mov x16, #0
    b 11f
10: movz x16, #0x3FF0, lsl #48
11: add x29, x18, x22, lsl #3
    str x16, [x29, #CTX_FP_D]
    lsr w16, w17, #8
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
    movz w16, #0x0200, lsl #16
    orr w16, w16, #7
    bic w23, w23, w16
    orr w23, w23, w22
    orr w23, w23, w17
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
2:  eor w29, w24, #2
    cbnz w29, 3f
    // kind 2: FLD ST(rm)
    add w24, w23, w20
    and w24, w24, #7
    X87_CHECK_TAG w24, 0, w17, 9f
    sub w22, w23, #1
    and w22, w22, #7
    X87_CHECK_TAG w22, 1, w17, 9f
    ldr x29, [x18, #CTX_FP_D_VALID]
    lsr w16, w29, w24
    tbz w16, #0, 20f
    add x20, x18, x24, lsl #3
    ldr x16, [x20, #CTX_FP_D]
    add x20, x18, x22, lsl #3
    str x16, [x20, #CTX_FP_D]
    lsr w16, w17, #8
    orr w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
    b 21f
20: add x20, x18, x24, lsl #3
    ldr x16, [x20, #CTX_MM]
    add x20, x18, x22, lsl #3
    str x16, [x20, #CTX_MM]
    add x20, x18, x24, lsl #1
    ldrh w16, [x20, #CTX_FP_EXP]
    add x20, x18, x22, lsl #1
    strh w16, [x20, #CTX_FP_EXP]
    lsr w16, w17, #8
    bic w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
21: movz w16, #0x0200, lsl #16
    orr w16, w16, #7
    bic w23, w23, w16
    orr w23, w23, w22
    orr w23, w23, w17
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
3:  eor w29, w24, #3
    cbnz w29, 4f
    // kind 3: FXCH ST(rm)
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    add w24, w23, w20
    and w24, w24, #7
    X87_CHECK_TAG w24, 0, w17, 9f
    add x29, x18, x22, lsl #3
    ldr x16, [x29, #CTX_FP_D]
    add x20, x18, x24, lsl #3
    ldr x17, [x20, #CTX_FP_D]
    str x17, [x29, #CTX_FP_D]
    str x16, [x20, #CTX_FP_D]
    ldr x29, [x18, #CTX_FP_D_VALID]
    lsr w16, w29, w22
    lsr w17, w29, w24
    and w16, w16, #1
    and w17, w17, #1
    and w20, w16, w17
    cbnz w20, 31f
    add x20, x18, x22, lsl #3
    ldr x16, [x20, #CTX_MM]
    add x29, x18, x24, lsl #3
    ldr x17, [x29, #CTX_MM]
    str x17, [x20, #CTX_MM]
    str x16, [x29, #CTX_MM]
    add x20, x18, x22, lsl #1
    ldrh w16, [x20, #CTX_FP_EXP]
    add x29, x18, x24, lsl #1
    ldrh w17, [x29, #CTX_FP_EXP]
    strh w17, [x20, #CTX_FP_EXP]
    strh w16, [x29, #CTX_FP_EXP]
    ldr x29, [x18, #CTX_FP_D_VALID]
    lsr w16, w29, w22
    lsr w17, w29, w24
    eor w16, w16, w17
    tbz w16, #0, 31f
    mov w16, #1
    lsl w16, w16, w22
    mov w17, #1
    lsl w17, w17, w24
    orr w16, w16, w17
    eor w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
31: bic w23, w23, #(1 << 25)
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
4:  eor w29, w24, #4
    cbz w29, 40f
    sub w29, w24, #5
    cbnz w29, 6f
    // kind 4 (FCHS) / kind 5 (FABS)
40: ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    ldr x29, [x18, #CTX_FP_D_VALID]
    lsr w29, w29, w22
    tbz w29, #0, 43f
    add x29, x18, x22, lsl #3
    ldr x16, [x29, #CTX_FP_D]
    tbz w24, #0, 41f
    and x16, x16, #0x7FFFFFFFFFFFFFFF
    b 42f
41: eor x16, x16, #0x8000000000000000
42: str x16, [x29, #CTX_FP_D]
    b 45f
43: add x29, x18, x22, lsl #1
    ldrh w16, [x29, #CTX_FP_EXP]
    tbz w24, #0, 44f
    and w16, w16, #0x7FFF
    b 440f
44: eor w16, w16, #0x8000
440: strh w16, [x29, #CTX_FP_EXP]
45: bic w23, w23, #(1 << 25)
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
6:  // kind 6 (FST ST(rm)) / kind 7 (FSTP ST(rm))
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    add w20, w23, w20
    and w20, w20, #7
    ldr x29, [x18, #CTX_FP_D_VALID]
    lsr w16, w29, w22
    tbz w16, #0, 60f
    add x16, x18, x22, lsl #3
    ldr x16, [x16, #CTX_FP_D]
    add x29, x18, x20, lsl #3
    str x16, [x29, #CTX_FP_D]
    ldr x29, [x18, #CTX_FP_D_VALID]
    mov w16, #1
    lsl w16, w16, w20
    orr w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
    b 600f
60: add x16, x18, x22, lsl #3
    ldr x16, [x16, #CTX_MM]
    add x29, x18, x20, lsl #3
    str x16, [x29, #CTX_MM]
    add x16, x18, x22, lsl #1
    ldrh w16, [x16, #CTX_FP_EXP]
    add x29, x18, x20, lsl #1
    strh w16, [x29, #CTX_FP_EXP]
    ldr x29, [x18, #CTX_FP_D_VALID]
    mov w16, #1
    lsl w16, w16, w20
    bic w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
600:
    mov w16, #1
    lsl w16, w16, w20
    lsl w16, w16, #8
    orr w23, w23, w16
    tbz w24, #0, 61f
    bic w23, w23, w17
    add w22, w22, #1
    and w22, w22, #7
    movz w16, #0x0200, lsl #16
    orr w16, w16, #7
    bic w23, w23, w16
    orr w23, w23, w22
    b 62f
61: bic w23, w23, #(1 << 25)
62: str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 9. FSQRT (D9 FA)
    .org _stub_base + 0x4000
    .globl _stub_x87_fsqrt
_stub_x87_fsqrt:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #9, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    ldr x24, [x18, #CTX_FP_D_VALID]
    bfi w29, w24, #0, #8
    bfi x23, x29, #32, #16
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    lsr w24, w17, #8
    ldr x29, [x18, #CTX_FP_D_VALID]
    and w29, w29, w24
    cbz w29, 1f
    add x29, x18, x22, lsl #3
    ldr x16, [x29, #CTX_FP_D]
    tbnz x16, #63, 9f
    fmov d24, x16
    b 2f
1:  add x29, x18, x22, lsl #3
    ldr x16, [x29, #CTX_MM]
    add x29, x18, x22, lsl #1
    ldrh w17, [x29, #CTX_FP_EXP]
    tbnz w17, #15, 9f
    X87_F80_TO_D d24, x16, w17, x17, 9f
2:  fsqrt d24, d24
    tbnz x23, #45, 3f
    X87_CHECK_D_NORMAL d24, 9f
3:  add x29, x18, x22, lsl #3
    str d24, [x29, #CTX_FP_D]
    mov w17, #1
    lsl w17, w17, w22
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w17
    str x29, [x18, #CTX_FP_D_VALID]
    bic w23, w23, #(1 << 25)
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 10. FILD m32 (DB /0): w16 = int32, preserves x20 (AD) and x16 on slow exit.
    .org _stub_base + 0x41C0
    .globl _stub_x87_fild32
_stub_x87_fild32:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    sub w22, w23, #1
    and w22, w22, #7
    X87_CHECK_TAG w22, 1, w17, 9f
    scvtf d24, w16
    add x29, x18, x22, lsl #3
    str d24, [x29, #CTX_FP_D]
    lsr w16, w17, #8
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
    movz w16, #0x0200, lsl #16
    orr w16, w16, #7
    bic w23, w23, w16
    orr w23, w23, w22
    orr w23, w23, w17
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 11. FNSTSW AX (DF E0): returns w16 = FSW on w24 = 0.
    .org _stub_base + 0x4240
    .globl _stub_x87_fnstsw
_stub_x87_fnstsw:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #11, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    lsr w16, w23, #16
    ubfx w17, w23, #0, #3
    bfi w16, w17, #11, #3
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 12. FIST/FISTP/FISTTP m32/m16int (DB /1,/2,/3 and DF /1,/2,/3):
// w17 = (pop ? 1 : 0) | (trunc ? 2 : 0) | (is16 ? 4 : 0), preserves x20 (AD).
// Returns w24 = 0 with w16 = int result and w23 = new fp_top (not yet written to CTX_FP_TOP).
    .org _stub_base + 0x4280
    .globl _stub_x87_fist32
_stub_x87_fist32:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    bfi x23, x17, #32, #3
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    lsr w24, w17, #8
    ldr x29, [x18, #CTX_FP_D_VALID]
    and w29, w29, w24
    cbz w29, 0f
    add x29, x18, x22, lsl #3
    ldr d24, [x29, #CTX_FP_D]
    b 10f
0:  add x29, x18, x22, lsl #3
    ldr x16, [x29, #CTX_MM]
    add x29, x18, x22, lsl #1
    ldrh w17, [x29, #CTX_FP_EXP]
    X87_F80_TO_D d24, x16, w17, x17, 9f
10: fmov d25, d24
    tbnz x23, #33, 3f
    ldrh w24, [x18, #CTX_FCW]
    ubfx w24, w24, #10, #2
    cbnz w24, 1f
    fcvtns x16, d24
    b 4f
1:  eor w29, w24, #1
    cbnz w29, 2f
    fcvtms x16, d24
    b 4f
2:  eor w29, w24, #2
    cbnz w29, 3f
    fcvtps x16, d24
    b 4f
3:  fcvtzs x16, d24
4:  tbnz x23, #34, 41f
    sxtw x29, w16
    eor x29, x29, x16
    cbnz x29, 9f
    b 42f
41: sxth x29, w16
    eor x29, x29, x16
    cbnz x29, 9f
42: scvtf d24, w16
    fcmeq d26, d24, d25
    fmov x24, d26
    fabs d26, d24
    fabs d27, d25
    fcmgt d26, d26, d27
    fmov x29, d26
    bic x23, x23, #(1 << 25)
    cbnz x24, 5f
    orr x23, x23, #(1 << 21)
    cbz x29, 5f
    orr x23, x23, #(1 << 25)
5:  tbz x23, #32, 6f
    mov w17, #1
    lsl w17, w17, w22
    lsl w17, w17, #8
    bic w23, w23, w17
    add w22, w22, #1
    and w22, w22, #7
    bic w23, w23, #7
    orr w23, w23, w22
6:  mov w24, #0
    ret
9:  mov w24, #1
    ret

// 13. FRNDINT (D9 FC).
    .org _stub_base + 0x4480
    .globl _stub_x87_frndint
_stub_x87_frndint:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    lsr w24, w17, #8
    ldr x29, [x18, #CTX_FP_D_VALID]
    and w29, w29, w24
    cbz w29, 0f
    add x29, x18, x22, lsl #3
    ldr d24, [x29, #CTX_FP_D]
    b 10f
0:  add x29, x18, x22, lsl #3
    ldr x16, [x29, #CTX_MM]
    add x29, x18, x22, lsl #1
    ldrh w17, [x29, #CTX_FP_EXP]
    X87_F80_TO_D d24, x16, w17, x17, 9f
10: fmov d25, d24
    ldrh w24, [x18, #CTX_FCW]
    ubfx w24, w24, #10, #2
    cbnz w24, 1f
    frintn d24, d24
    b 4f
1:  eor w29, w24, #1
    cbnz w29, 2f
    frintm d24, d24
    b 4f
2:  eor w29, w24, #2
    cbnz w29, 3f
    frintp d24, d24
    b 4f
3:  frintz d24, d24
4:  fcmeq d26, d24, d25
    fmov x24, d26
    fabs d26, d24
    fabs d27, d25
    fcmgt d26, d26, d27
    fmov x29, d26
    bic w23, w23, #(1 << 25)
    cbnz x24, 5f
    orr w23, w23, #(1 << 21)
    cbz x29, 5f
    orr w23, w23, #(1 << 25)
5:  add x29, x18, x22, lsl #3
    str d24, [x29, #CTX_FP_D]
    mov w17, #1
    lsl w17, w17, w22
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w17
    str x29, [x18, #CTX_FP_D_VALID]
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 14. FLDCW m16 (D9 /5): w16 = new cw. Preserves x20 (AD) and x16 on slow exit.
    .org _stub_base + 0x4640
    .globl _stub_x87_fldcw
_stub_x87_fldcw:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #11, 9f
    and w24, w16, #0x3F
    eor w24, w24, #0x3F
    cbnz w24, 9f
    strh w16, [x18, #CTX_FCW]
    ldr w23, [x18, #CTX_FP_TOP]
    movz w29, #0x8080, lsl #16
    bic w23, w23, w29
    str w23, [x18, #CTX_FP_TOP]
    mov w22, #0x0900
    mrs x24, fpcr
    ubfx x24, x24, #22, #2
    cbnz x24, 1f
    ldr x29, [x18, #CTX_X87_MODE]
    cbz w29, 3f
    eor w24, w16, w16, lsr #1
    tbnz w24, #10, 1f
    orr w22, w22, #(1 << 10)
    ubfx w24, w16, #8, #2
    eor w24, w24, #1
    cbz w24, 1f
    b 2f
3:  and w29, w16, #0x0C00
    cbnz w29, 1f
    orr w22, w22, #(1 << 10)
    ubfx w24, w16, #8, #2
    eor w24, w24, #2
    cbnz w24, 1f
2:  orr w22, w22, #(1 << 9)
    orr w22, w22, #(1 << 12)
1:  ldr x29, [x18, #CTX_X87_MODE]
    cbz w29, 4f
    tbz w22, #8, 4f
    orr w22, w22, #(1 << 14)
    tbz w22, #9, 4f
    orr w22, w22, #(1 << 13)
    eor w29, w29, #2
    cbnz w29, 4f
    ldr x29, [x18, #CTX_FP_D_VALID]
    ubfx w24, w23, #8, #8
    bic w24, w24, w29
    cbnz w24, 4f
    orr w22, w22, #(1 << 15)
4:  str w22, [x18, #CTX_X87_FAST]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 15. FNSTCW m16 (D9 /7): returns w16 = FCW on w24 = 0, preserves x20 (AD).
    .org _stub_base + 0x4740
    .globl _stub_x87_fnstcw
_stub_x87_fnstcw:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #11, 9f
    ldrh w16, [x18, #CTX_FCW]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 16. FWAIT (9B): checks (CR0 & 0xA) != 0xA and FSW.ES == 0.
    .org _stub_base + 0x4780
    .globl _stub_x87_fwait
_stub_x87_fwait:
    ldr x24, [x18, #CTX_CR0]
    mov w29, #0xA
    and x24, x24, x29
    eor x24, x24, x29
    cbz x24, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    tbnz w23, #23, 9f
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 17. LDMXCSR m32 (0F AE /2): w16 = mxcsr, preserves x20 (AD) and x16 on slow exit.
    .org _stub_base + 0x47C0
    .globl _stub_x87_ldmxcsr
_stub_x87_ldmxcsr:
    ldr x24, [x18, #CTX_CR0]
    tbnz x24, #3, 9f
    lsr w24, w16, #16
    cbnz w24, 9f
    mov w29, #0x1F80
    and w24, w16, w29
    eor w24, w24, w29
    cbnz w24, 9f
    mov x24, #6
    ubfx w29, w16, #6, #1
    bfi x24, x29, #0, #1
    ubfx w29, w16, #15, #1
    bfi x24, x29, #24, #1
    ubfx w29, w16, #13, #2
    rbit w29, w29
    lsr w29, w29, #30
    bfi x24, x29, #22, #2
    msr fpcr, x24
    and w24, w16, #1
    ubfx w29, w16, #2, #4
    bfi w24, w29, #1, #4
    ubfx w29, w16, #1, #1
    bfi w24, w29, #7, #1
    msr fpsr, x24
    bic w29, w16, #0x3F
    str w29, [x18, #CTX_MXCSR]
    // Refresh x87_fast[11:8] (bits [23:22] of x24 are FPCR.RMode, wait: re-extract RMode from w16[14:13] since x24 was overwritten for fpsr!)
    mov w22, #0
    ldr x29, [x18, #CTX_CR0]
    and x29, x29, #0xC
    cbnz x29, 2f
    orr w22, w22, #(1 << 11)
    ldrh w23, [x18, #CTX_FCW]
    and w29, w23, #0x3F
    eor w29, w29, #0x3F
    cbnz w29, 2f
    ldr w17, [x18, #CTX_FP_TOP]
    tbnz w17, #23, 2f
    orr w22, w22, #(1 << 8)
    ubfx w24, w16, #13, #2
    cbnz w24, 2f
    ldr x29, [x18, #CTX_X87_MODE]
    cbz w29, 3f
    eor w24, w23, w23, lsr #1
    tbnz w24, #10, 2f
    orr w22, w22, #(1 << 10)
    ubfx w24, w23, #8, #2
    eor w24, w24, #1
    cbz w24, 2f
    b 1f
3:  and w29, w23, #0x0C00
    cbnz w29, 2f
    orr w22, w22, #(1 << 10)
    ubfx w24, w23, #8, #2
    eor w24, w24, #2
    cbnz w24, 2f
1:  orr w22, w22, #(1 << 9)
    orr w22, w22, #(1 << 12)
2:  ldr x29, [x18, #CTX_X87_MODE]
    cbz w29, 4f
    tbz w22, #8, 4f
    orr w22, w22, #(1 << 14)
    tbz w22, #9, 4f
    orr w22, w22, #(1 << 13)
    eor w29, w29, #2
    cbnz w29, 4f
    ldr x29, [x18, #CTX_FP_D_VALID]
    ubfx w24, w17, #8, #8
    bic w24, w24, w29
    cbnz w24, 4f
    orr w22, w22, #(1 << 15)
4:  str w22, [x18, #CTX_X87_FAST]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 18. STMXCSR m32 (0F AE /3): returns w16 = mxcsr on w24 = 0, preserves x20 (AD).
    .org _stub_base + 0x4900
    .globl _stub_x87_stmxcsr
_stub_x87_stmxcsr:
    ldr x24, [x18, #CTX_CR0]
    tbnz x24, #3, 9f
    mrs x24, fpsr
    ldr w16, [x18, #CTX_MXCSR]
    ubfx w29, w24, #0, #1
    bfi w16, w29, #0, #1
    ubfx w29, w24, #7, #1
    bfi w16, w29, #1, #1
    ubfx w29, w24, #1, #4
    bfi w16, w29, #2, #4
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 19. FISTP/FISTTP m64 (DF /7, DD /1): w17 = (pop ? 1 : 0) | (trunc ? 2 : 0), preserves x20 (AD).
// Returns w24 = 0 with x16 = int64 result and w23 = new fp_top (not yet written to CTX_FP_TOP).
    .org _stub_base + 0x4940
    .globl _stub_x87_fist64
_stub_x87_fist64:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    bfi x23, x17, #32, #2
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    lsr w24, w17, #8
    ldr x29, [x18, #CTX_FP_D_VALID]
    and w29, w29, w24
    cbz w29, 0f
    add x29, x18, x22, lsl #3
    ldr x16, [x29, #CTX_FP_D]
    ubfx x29, x16, #52, #11
    sub w24, w29, #0x43E
    tbz w24, #31, 9f
    fmov d24, x16
    b 10f
0:  add x29, x18, x22, lsl #3
    ldr x16, [x29, #CTX_MM]
    add x29, x18, x22, lsl #1
    ldrh w17, [x29, #CTX_FP_EXP]
    X87_F80_TO_D d24, x16, w17, x17, 9f
    fmov x16, d24
    ubfx x29, x16, #52, #11
    sub w24, w29, #0x43E
    tbz w24, #31, 9f
10: fmov d25, d24
    tbnz x23, #33, 3f
    ldrh w24, [x18, #CTX_FCW]
    ubfx w24, w24, #10, #2
    cbnz w24, 1f
    fcvtns x16, d24
    b 4f
1:  eor w29, w24, #1
    cbnz w29, 2f
    fcvtms x16, d24
    b 4f
2:  eor w29, w24, #2
    cbnz w29, 3f
    fcvtps x16, d24
    b 4f
3:  fcvtzs x16, d24
4:  bic x23, x23, #(1 << 25)
    fmov x29, d25
    ubfx x29, x29, #52, #11
    sub w24, w29, #0x433
    tbnz w24, #31, 45f
    b 5f
45: scvtf d24, x16
    fcmeq d26, d24, d25
    fmov x24, d26
    fabs d26, d24
    fabs d27, d25
    fcmgt d26, d26, d27
    fmov x29, d26
    cbnz x24, 5f
    orr x23, x23, #(1 << 21)
    cbz x29, 5f
    orr x23, x23, #(1 << 25)
5:  tbz x23, #32, 6f
    mov w17, #1
    lsl w17, w17, w22
    lsl w17, w17, #8
    bic w23, w23, w17
    add w22, w22, #1
    and w22, w22, #7
    bic w23, w23, #7
    orr w23, w23, w22
6:  mov w24, #0
    ret
9:  mov w24, #1
    ret

// 20. FCOMI/FUCOMI/FCOMIP/FUCOMIP (DB E8..F7, DF E8..F7): w17 = (pop ? 1 : 0) | (rm << 2).
    .org _stub_base + 0x4B40
    .globl _stub_x87_fcomi
_stub_x87_fcomi:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    bfi x23, x17, #32, #8
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    ubfx x20, x23, #34, #3
    add w20, w22, w20
    and w20, w20, #7
    X87_CHECK_TAG w20, 0, w17, 9f
    bfi x23, x20, #40, #3
    ldr x29, [x18, #CTX_FP_D_VALID]
    lsr w29, w29, w22
    tbz w29, #0, 0f
    add x29, x18, x22, lsl #3
    ldr d24, [x29, #CTX_FP_D]
    b 1f
0:  add x29, x18, x22, lsl #3
    ldr x16, [x29, #CTX_MM]
    add x29, x18, x22, lsl #1
    ldrh w17, [x29, #CTX_FP_EXP]
    X87_F80_TO_D d24, x16, w17, x17, 9f
1:  ubfx x20, x23, #40, #3
    ldr x29, [x18, #CTX_FP_D_VALID]
    lsr w29, w29, w20
    tbz w29, #0, 2f
    add x29, x18, x20, lsl #3
    ldr d25, [x29, #CTX_FP_D]
    b 3f
2:  add x29, x18, x20, lsl #3
    ldr x16, [x29, #CTX_MM]
    add x29, x18, x20, lsl #1
    ldrh w17, [x29, #CTX_FP_EXP]
    X87_F80_TO_D d25, x16, w17, x17, 9f
3:  fcmp d24, d25
    b.vs 9f
    cset x21, vc
    .inst 0xD500405F
    mov x25, x21
    bic x23, x23, #(1 << 25)
    tbz x23, #32, 4f
    mov w17, #1
    lsl w17, w17, w22
    lsl w17, w17, #8
    bic w23, w23, w17
    add w22, w22, #1
    and w22, w22, #7
    bic w23, w23, #7
    orr w23, w23, w22
4:  str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 21. FILD m16/m64 (DF /0, DF /5): w17 = is64 (0 or 1), x16 = operand. Preserves x20 (AD) and x16 on slow exit.
    .org _stub_base + 0x4DC0
    .globl _stub_x87_fild_ex
_stub_x87_fild_ex:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    sub w22, w23, #1
    and w22, w22, #7
    X87_CHECK_TAG w22, 1, w24, 9f
    cbnz w17, 1f
    sxth w24, w16
    scvtf d24, w24
    b 2f
1:  asr x29, x16, #52
    add x29, x29, #1
    lsr x29, x29, #1
    cbnz x29, 9f
    scvtf d24, x16
2:  add x29, x18, x22, lsl #3
    str d24, [x29, #CTX_FP_D]
    mov w24, #1
    lsl w24, w24, w22
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w24
    str x29, [x18, #CTX_FP_D_VALID]
    lsl w24, w24, #8
    movz w16, #0x0200, lsl #16
    orr w16, w16, #7
    bic w23, w23, w16
    orr w23, w23, w22
    orr w23, w23, w24
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 22. MISC x87 (w17[2:0]: 0=FFREE rm=w17[5:3], 1=FTST, 2..6=FLDL2T/L2E/PI/LG2/LN2).
    .org _stub_base + 0x4E80
    .globl _stub_x87_misc
_stub_x87_misc:
    and w29, w17, #7
    cbnz w29, 1f
    // kind 0: FFREE ST(rm)
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    ubfx w17, w17, #3, #3
    add w22, w23, w17
    and w22, w22, #7
    mov w16, #1
    lsl w16, w16, w22
    lsl w16, w16, #8
    bic w23, w23, w16
    bic w23, w23, #(1 << 25)
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
1:  sub w24, w29, #1
    cbnz w24, 2f
    // kind 1: FTST
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    ldr x29, [x18, #CTX_FP_D_VALID]
    lsr w29, w29, w22
    tbz w29, #0, 10f
    add x29, x18, x22, lsl #3
    ldr d24, [x29, #CTX_FP_D]
    b 11f
10: add x29, x18, x22, lsl #3
    ldr x16, [x29, #CTX_MM]
    add x29, x18, x22, lsl #1
    ldrh w17, [x29, #CTX_FP_EXP]
    X87_F80_TO_D d24, x16, w17, x17, 9f
11: movz w16, #0x4700, lsl #16
    bic w23, w23, w16
    fmov d25, xzr
    fcmeq d26, d24, d25
    fmov x16, d26
    cbz x16, 12f
    orr w23, w23, #(1 << 30)
    b 15f
12: fcmgt d26, d25, d24
    fmov x16, d26
    cbz x16, 13f
    orr w23, w23, #(1 << 24)
    b 15f
13: fcmgt d26, d24, d25
    fmov x16, d26
    cbnz x16, 15f
    movz w16, #0x4500, lsl #16
    orr w23, w23, w16
15: str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
2:  // kind 2..6: FLDL2T, FLDL2E, FLDPI, FLDLG2, FLDLN2 (hybrid_f64_ok bit 13)
    ldr w24, [x18, #CTX_X87_FAST]
    tbz w24, #13, 9f
    sub w24, w29, #2
    ldr w23, [x18, #CTX_FP_TOP]
    sub w22, w23, #1
    and w22, w22, #7
    X87_CHECK_TAG w22, 1, w17, 9f
    adr x16, L_x87_cst_tbl
    ldr x16, [x16, x24, lsl #3]
    add x29, x18, x22, lsl #3
    str x16, [x29, #CTX_FP_D]
    lsr w16, w17, #8
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
    movz w16, #0x0200, lsl #16
    orr w16, w16, #7
    bic w23, w23, w16
    orr w23, w23, w22
    orr w23, w23, w17
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
9:  mov w24, #1
    ret
    .balign 8
L_x87_cst_tbl:
    .quad 0x400A934F0979A371 // log2(10)
    .quad 0x3FF71547652B82FE // log2(e)
    .quad 0x400921FB54442D18 // pi
    .quad 0x3FD34413509F79FF // log10(2)
    .quad 0x3FE62E42FEFA39EF // ln(2)

// ---- Stage A3: EL0 double-precision FMA transcendental stubs (< 1.0 ULP) ----
// Entry ABI:
//   - w17 == 0x00: wrapper mode from emit_x87() via CTX (x18); reads/commits fp_d/fp_top/x87_fast.
//   - w17 == 0x80: Turbo core mode from emit_x87_turbo_region(); input(s) in d24 (and d25),
//     output(s) in d24 (and d25 for fsincos), w24 = 0 ok / 1 fallback.
//     MUST preserve d16..d23 (resident ymm0-7 upper halves), x22, x23, x29, NZCV, and execute no bl.
    .org _stub_base + 0x5100
    .balign 8
L_x87_trans_consts:
    // #0..#24: trig reduction
    .quad 0x3FE45F306DC9C883 // #0:   2 / pi
    .quad 0x3FF921FB54400000 // #8:   pio2_0
    .quad 0x3DD0B4611A600000 // #16:  pio2_1
    .quad 0x3BA3198A2E037073 // #24:  pio2_2
    // #32..#88: sin c3..c17
    .quad 0xBFC5555555555555 // #32:  sin_c3
    .quad 0x3F81111111111111 // #40:  sin_c5
    .quad 0xBF2A01A01A01A01A // #48:  sin_c7
    .quad 0x3EC71DE3A556C734 // #56:  sin_c9
    .quad 0xBE5AE64567F544E4 // #64:  sin_c11
    .quad 0x3DE6124613A86D09 // #72:  sin_c13
    .quad 0xBD6AE7F3E733B81F // #80:  sin_c15
    .quad 0x3CE952C77030AD4A // #88:  sin_c17
    // #96..#144: cos c4..c16
    .quad 0x3FA5555555555555 // #96:  cos_c4
    .quad 0xBF56C16C16C16C17 // #104: cos_c6
    .quad 0x3EFA01A01A01A01A // #112: cos_c8
    .quad 0xBE927E4FB7789F5C // #120: cos_c10
    .quad 0x3E21EED8EFF8D898 // #128: cos_c12
    .quad 0xBDA93974A8C07C9D // #136: cos_c14
    .quad 0x3D2AE7F3E733B81F // #144: cos_c16
    // #152..#280: f2xm1 c1_hi, c1_lo, c2..c16
    .quad 0x3FE62E42FEFA39EF // #152: ln2_hi
    .quad 0x3C7ABC9E3B39803F // #160: ln2_lo
    .quad 0x3FCEBFBDFF82C58F // #168: c2
    .quad 0x3FAC6B08D704A0C0 // #176: c3
    .quad 0x3F83B2AB6FBA4E77 // #184: c4
    .quad 0x3F55D87FE78A6731 // #192: c5
    .quad 0x3F2430912F86C787 // #200: c6
    .quad 0x3EEFFCBFC588B0C7 // #208: c7
    .quad 0x3EB62C0223A5C824 // #216: c8
    .quad 0x3E7B5253D395E7C4 // #224: c9
    .quad 0x3E3E4CF5158B8ECA // #232: c10
    .quad 0x3DFE8CAC7351BB25 // #240: c11
    .quad 0x3DBC3BD650FC2986 // #248: c12
    .quad 0x3D7816193166D0F9 // #256: c13
    .quad 0x3D3314964D5878A9 // #264: c14
    .quad 0x3CEC36E843B04022 // #272: c15
    .quad 0x3CA38E89AE79F8B4 // #280: c16
    // #288..#368: log2 L0_hi, L0_lo, L1..L9
    .quad 0x40071547652B82FE // #288: L0_hi = 2/ln2 hi
    .quad 0x3C8777D0FFDA0D24 // #296: L0_lo = 2/ln2 lo
    .quad 0x3FEEC709DC3A03FD // #304: L1
    .quad 0x3FE2776C50EF9BFE // #312: L2
    .quad 0x3FDA61762A7ADED9 // #320: L3
    .quad 0x3FD484B13D7C02A9 // #328: L4
    .quad 0x3FD0C9A84994022D // #336: L5
    .quad 0x3FCC68F568D31760 // #344: L6
    .quad 0x3FC89F3B1694CFFE // #352: L7
    .quad 0x3FC5B9AC9B743F0D // #360: L8
    .quad 0x3FC3703C1F4D0FFE // #368: L9
    // #376..#536: atan sqrt(2)-1, c1..c12, bases
    .quad 0x3FDA827999FCEF32 // #376: sqrt(2) - 1
    .quad 0xBFD5555555555555 // #384: atan_c1
    .quad 0x3FC9999999999953 // #392: atan_c2
    .quad 0xBFC249249248D7EE // #400: atan_c3
    .quad 0x3FBC71C71C304B68 // #408: atan_c4
    .quad 0xBFB745D165DF3F95 // #416: atan_c5
    .quad 0x3FB3B1392D9E785C // #424: atan_c6
    .quad 0xBFB110E880A7A521 // #432: atan_c7
    .quad 0x3FAE19A13B9FC6DF // #440: atan_c8
    .quad 0xBFAAC7A938B69C93 // #448: atan_c9
    .quad 0x3FA74DDD408BB4C1 // #456: atan_c10
    .quad 0xBFA1B33B923AA954 // #464: atan_c11
    .quad 0x3F90AD36A455CAFB // #472: atan_c12
    .quad 0x3FE921FB54442D18 // #480: pio4_hi
    .quad 0x3C81A62633145C07 // #488: pio4_lo
    .quad 0x3FF921FB54442D18 // #496: pio2_hi
    .quad 0x3C91A62633145C07 // #504: pio2_lo
    .quad 0x4002D97C7F3321D2 // #512: pi3o4_hi
    .quad 0x3C9A79394C9E8A0A // #520: pi3o4_lo
    .quad 0x400921FB54442D18 // #528: pi_hi
    .quad 0x3CA1A62633145C07 // #536: pi_lo

// Helper macro: wrapper prologue for unary in-place op (ST(0) -> d24).
// Preserves w17 == 0; sets w23 = CTX_FP_TOP, w22 = top. Clobbers x16, x20, x24, x29.
.macro X87_TRANS_WRAP_LOAD1 slow
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #13, \slow
    ldr w23, [x18, #CTX_FP_TOP]
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w24, \slow
    ldr x29, [x18, #CTX_FP_D_VALID]
    lsr w29, w29, w22
    tbz w29, #0, L_tw1_f80_\@
    add x29, x18, x22, lsl #3
    ldr d24, [x29, #CTX_FP_D]
    b L_tw1_done_\@
L_tw1_f80_\@:
    add x29, x18, x22, lsl #3
    ldr x16, [x29, #CTX_MM]
    add x29, x18, x22, lsl #1
    ldrh w20, [x29, #CTX_FP_EXP]
    X87_F80_TO_D d24, x16, w20, x20, \slow
L_tw1_done_\@:
.endm

// Helper macro: wrapper prologue for unary pushing op (ST(0) -> d24, checks new_top empty).
.macro X87_TRANS_WRAP_LOAD1_PUSH slow
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #13, \slow
    ldr w23, [x18, #CTX_FP_TOP]
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w24, \slow
    sub w20, w22, #1
    and w20, w20, #7
    X87_CHECK_TAG w20, 1, w24, \slow
    ldr x29, [x18, #CTX_FP_D_VALID]
    lsr w29, w29, w22
    tbz w29, #0, L_twp_f80_\@
    add x29, x18, x22, lsl #3
    ldr d24, [x29, #CTX_FP_D]
    b L_twp_done_\@
L_twp_f80_\@:
    add x29, x18, x22, lsl #3
    ldr x16, [x29, #CTX_MM]
    add x29, x18, x22, lsl #1
    ldrh w20, [x29, #CTX_FP_EXP]
    X87_F80_TO_D d24, x16, w20, x20, \slow
L_twp_done_\@:
.endm

// Helper macro: wrapper prologue for binary popping op (ST(0) -> d24, ST(1) -> d25).
.macro X87_TRANS_WRAP_LOAD2 slow
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #13, \slow
    ldr w23, [x18, #CTX_FP_TOP]
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w24, \slow
    ldr x29, [x18, #CTX_FP_D_VALID]
    lsr w29, w29, w22
    tbz w29, #0, L_tw2_a_f80_\@
    add x29, x18, x22, lsl #3
    ldr d24, [x29, #CTX_FP_D]
    b L_tw2_b_\@
L_tw2_a_f80_\@:
    add x29, x18, x22, lsl #3
    ldr x16, [x29, #CTX_MM]
    add x29, x18, x22, lsl #1
    ldrh w20, [x29, #CTX_FP_EXP]
    X87_F80_TO_D d24, x16, w20, x20, \slow
L_tw2_b_\@:
    add w20, w22, #1
    and w20, w20, #7
    X87_CHECK_TAG w20, 0, w24, \slow
    ldr x29, [x18, #CTX_FP_D_VALID]
    lsr w29, w29, w20
    tbz w29, #0, L_tw2_b_f80_\@
    add x29, x18, x20, lsl #3
    ldr d25, [x29, #CTX_FP_D]
    b L_tw2_done_\@
L_tw2_b_f80_\@:
    add x29, x18, x20, lsl #3
    ldr x16, [x29, #CTX_MM]
    add x29, x18, x20, lsl #1
    ldrh w20, [x29, #CTX_FP_EXP]
    X87_F80_TO_D d25, x16, w20, x20, \slow
L_tw2_done_\@:
.endm

// Helper macro: Cody-Waite reduction on d24 -> r (d24), r_lo (d25), k (x20), branches to slow if out-of-range.
// Uses x16, x20, x24 and d24..d31. Assumes x != +/-0.0 has been handled prior if desired.
.macro X87_TRIG_REDUCE zero_lbl, slow
    fmov x16, d24
    and x24, x16, #0x7FFFFFFFFFFFFFFF
    cbz x24, \zero_lbl
    ubfx x16, x24, #52, #11
    cbz x16, \slow
    mov w24, #0x413
    sub w16, w16, w24
    tbz w16, #31, \slow
    adr x16, L_x87_trans_consts
    ldr d25, [x16, #0]
    fmul d26, d24, d25
    fcvtas x20, d26
    scvtf d26, x20
    ldr d27, [x16, #8]
    fmsub d27, d26, d27, d24        // d27 = t1 = x - k * pio2_0
    ldr d28, [x16, #16]
    fmul d29, d26, d28              // d29 = u1 = k * pio2_1
    fsub d28, d27, d29              // d28 = t2 = t1 - u1
    fsub d30, d28, d27              // TwoDiff: v = t2 - t1
    fsub d31, d28, d30              // t2 - v
    fsub d27, d27, d31              // t1 - (t2 - v)
    fadd d29, d29, d30              // u1 + v
    fsub d27, d27, d29              // d27 = e1
    ldr d29, [x16, #24]
    fmsub d30, d26, d29, d28        // d30 = t3 = t2 - k * pio2_2
    fsub d31, d28, d30              // t2 - t3
    fmsub d26, d26, d29, d31        // d26 = e2 = (t2 - t3) - k * pio2_2
    fadd d27, d27, d26              // d27 = corr = e1 + e2
    fadd d24, d30, d27              // d24 = r = t3 + corr
    fsub d25, d30, d24              // t3 - r
    fadd d25, d25, d27              // d25 = r_lo = (t3 - r) + corr
    cbz x20, L_tr_ok_\@
    fmov x24, d24
    ubfx x24, x24, #52, #11
    sub w24, w24, #0x3D7
    tbnz w24, #31, \slow
L_tr_ok_\@:
.endm

// Helper macro: evaluate sin(r, r_lo) from d24=r, d25=r_lo, d26=r2 (x16 = L_x87_trans_consts)
// Preserves d24=r, d25=r_lo, d26=r2; outputs s_val in d27, s_rem in d28. Clobbers d29..d31.
.macro X87_TRIG_SIN_VAL
    ldr d27, [x16, #88]             // sin_c17
    ldr d28, [x16, #80]
    fmadd d27, d26, d27, d28        // c15
    ldr d28, [x16, #72]
    fmadd d27, d26, d27, d28        // c13
    ldr d28, [x16, #64]
    fmadd d27, d26, d27, d28        // c11
    ldr d28, [x16, #56]
    fmadd d27, d26, d27, d28        // c9
    ldr d28, [x16, #48]
    fmadd d27, d26, d27, d28        // c7
    ldr d28, [x16, #40]
    fmadd d27, d26, d27, d28        // d27 = ps = Horner(c17..c5)
    fmul d28, d24, d26              // d28 = r3
    fnmsub d29, d24, d26, d28       // d29 = r3_lo = r*r2 - r3
    ldr d30, [x16, #32]             // sin_c3
    fmul d31, d30, d28              // d31 = s_t = c3 * r3
    fnmsub d28, d30, d28, d31       // s_t_lo = c3*r3 - s_t
    fmadd d28, d30, d29, d28        // + c3 * r3_lo
    fmul d29, d24, d26              // r3
    fmul d29, d29, d26              // r5
    fmadd d28, d29, d27, d28        // d28 = s_t_lo = fma(r5, ps, s_t_lo)
    fadd d27, d25, d28              // r_lo + s_t_lo
    fmov d28, #-0.5
    fmul d28, d28, d26              // -0.5 * r2
    fmadd d27, d28, d25, d27        // d27 = sr_tail
    fadd d28, d24, d31              // d28 = s_hi = r + s_t
    fsub d29, d24, d28
    fadd d29, d29, d31
    fadd d29, d29, d27              // d29 = s_lo_tot
    fadd d27, d28, d29              // d27 = s_val
    fsub d30, d27, d28              // d30 = s_v = s_val - s_hi
    fsub d31, d27, d30              // s_val - s_v
    fsub d28, d28, d31              // s_hi - (s_val - s_v)
    fsub d29, d29, d30              // s_lo_tot - s_v
    fadd d28, d28, d29              // d28 = s_rem
.endm

// Helper macro: evaluate cos(r, r_lo) from d24=r, d25=r_lo, d26=r2 (x16 = L_x87_trans_consts)
// Preserves d27, d28 (s_val, s_rem); consumes d24..d26; outputs c_val in d29, c_rem in d30. Clobbers d24..d26, d31.
.macro X87_TRIG_COS_VAL
    fnmsub d29, d24, d24, d26       // r*r - r2
    fadd d30, d24, d24              // 2*r
    fmadd d29, d30, d25, d29        // d29 = r2_lo
    fmul d25, d24, d25
    fneg d25, d25                   // d25 = -r * r_lo
    ldr d30, [x16, #144]            // cos_c16
    ldr d31, [x16, #136]
    fmadd d30, d26, d30, d31        // c14
    ldr d31, [x16, #128]
    fmadd d30, d26, d30, d31        // c12
    ldr d31, [x16, #120]
    fmadd d30, d26, d30, d31        // c10
    ldr d31, [x16, #112]
    fmadd d30, d26, d30, d31        // c8
    ldr d31, [x16, #104]
    fmadd d30, d26, d30, d31        // c6
    ldr d31, [x16, #96]
    fmadd d30, d26, d30, d31        // d30 = pc
    fmul d24, d26, d26              // r4
    fmadd d25, d24, d30, d25        // d25 = fma(r4, pc, -r*r_lo)
    fmov d24, #-0.5
    fmul d30, d24, d26              // d30 = h = -0.5 * r2
    fmadd d25, d24, d29, d25        // d25 = h_lo + fma(...)
    fmov d24, #1.0
    fadd d26, d24, d30              // d26 = c_hi = 1.0 + h
    fsub d24, d24, d26
    fadd d24, d24, d30
    fadd d25, d24, d25              // d25 = c_lo_tot
    fadd d29, d26, d25              // d29 = c_val
    fsub d30, d29, d26              // d30 = c_v
    fsub d24, d29, d30              // c_val - c_v
    fsub d26, d26, d24              // c_hi - (c_val - c_v)
    fsub d25, d25, d30              // c_lo_tot - c_v
    fadd d30, d26, d25              // d30 = c_rem
.endm

// 23. FSIN (D9 FE)
    .org _stub_base + 0x5400
    .globl _stub_x87_fsin
_stub_x87_fsin:
    tbnz w17, #7, L_fsin_core
    X87_TRANS_WRAP_LOAD1 9f
L_fsin_core:
    X87_TRIG_REDUCE 5f, 9f
    fmul d26, d24, d24
    tbnz w20, #0, 1f
    X87_TRIG_SIN_VAL
    fmov d24, d27
    b 2f
1:  X87_TRIG_COS_VAL
    fmov d24, d29
2:  tbz w20, #1, 5f
    fneg d24, d24
5:  tbnz w17, #7, 8f
    add x29, x18, x22, lsl #3
    str d24, [x29, #CTX_FP_D]
    mov w16, #1
    lsl w16, w16, w22
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
    bic w23, w23, #(3 << 25)
    str w23, [x18, #CTX_FP_TOP]
8:  mov w24, #0
    ret
9:  mov w24, #1
    ret

// 24. FCOS (D9 FF)
    .org _stub_base + 0x5780
    .globl _stub_x87_fcos
_stub_x87_fcos:
    tbnz w17, #7, L_fcos_core
    X87_TRANS_WRAP_LOAD1 9f
L_fcos_core:
    X87_TRIG_REDUCE 0f, 9f
    fmul d26, d24, d24
    tbnz w20, #0, 1f
    X87_TRIG_COS_VAL
    fmov d24, d29
    b 2f
1:  X87_TRIG_SIN_VAL
    fmov d24, d27
    fneg d24, d24
2:  tbz w20, #1, 5f
    fneg d24, d24
    b 5f
0:  fmov d24, #1.0
5:  tbnz w17, #7, 8f
    add x29, x18, x22, lsl #3
    str d24, [x29, #CTX_FP_D]
    mov w16, #1
    lsl w16, w16, w22
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
    bic w23, w23, #(3 << 25)
    str w23, [x18, #CTX_FP_TOP]
8:  mov w24, #0
    ret
9:  mov w24, #1
    ret

// 25. FSINCOS (D9 FB): returns d24 = sin(x), d25 = cos(x).
    .org _stub_base + 0x5B00
    .globl _stub_x87_fsincos
_stub_x87_fsincos:
    tbnz w17, #7, L_fsincos_core
    X87_TRANS_WRAP_LOAD1_PUSH 9f
L_fsincos_core:
    X87_TRIG_REDUCE 0f, 9f
    fmul d26, d24, d24
    X87_TRIG_SIN_VAL
    X87_TRIG_COS_VAL
    // d27 = s_val, d29 = c_val
    tbnz w20, #0, 1f
    fmov d24, d27
    fmov d25, d29
    b 2f
1:  fmov d24, d29
    fneg d25, d27
2:  tbz w20, #1, 5f
    fneg d24, d24
    fneg d25, d25
    b 5f
0:  fmov d25, #1.0
5:  tbnz w17, #7, 8f
    sub w20, w22, #1
    and w20, w20, #7
    add x29, x18, x22, lsl #3
    str d24, [x29, #CTX_FP_D]
    add x29, x18, x20, lsl #3
    str d25, [x29, #CTX_FP_D]
    mov w16, #1
    lsl w24, w16, w22
    lsl w16, w16, w20
    orr w16, w16, w24
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
    lsl w16, w16, #8
    orr w23, w23, w16
    bic w23, w23, #7
    bic w23, w23, #(3 << 25)
    orr w23, w23, w20
    str w23, [x18, #CTX_FP_TOP]
8:  mov w24, #0
    ret
9:  mov w24, #1
    ret

// 26. FPTAN (D9 F2): returns d24 = tan(x); wrapper also pushes 1.0.
    .org _stub_base + 0x5E80
    .globl _stub_x87_fptan
_stub_x87_fptan:
    tbnz w17, #7, L_fptan_core
    X87_TRANS_WRAP_LOAD1_PUSH 9f
L_fptan_core:
    X87_TRIG_REDUCE 5f, 9f
    fmul d26, d24, d24
    X87_TRIG_SIN_VAL
    X87_TRIG_COS_VAL
    // d27=s_val, d28=s_rem, d29=c_val, d30=c_rem
    tbnz w20, #0, 1f
    // q even: num = (s_val, s_rem), den = (c_val, c_rem)
    fmov d24, d27
    fmov d25, d28
    b 2f
1:  // q odd: num = (-c_val, -c_rem), den = (s_val, s_rem)
    fneg d24, d29
    fneg d25, d30
    fmov d29, d27
    fmov d30, d28
2:  fmov x16, d29
    and x16, x16, #0x7FFFFFFFFFFFFFFF
    cbz x16, 9f
    fdiv d26, d24, d29              // d26 = tq = num_hi / den_hi
    fmsub d24, d26, d29, d24        // fma(-tq, den_hi, num_hi)
    fmsub d24, d26, d30, d24        // fma(-tq, den_lo, rem)
    fadd d24, d24, d25              // + num_lo
    fdiv d24, d24, d29
    fadd d24, d26, d24              // d24 = tan(x)
    fmov x16, d24
    ubfx x24, x16, #52, #11
    cbz x24, 9f
    eor w24, w24, #2047
    cbz w24, 9f
5:  tbnz w17, #7, 8f
    sub w20, w22, #1
    and w20, w20, #7
    add x29, x18, x22, lsl #3
    str d24, [x29, #CTX_FP_D]
    movz x16, #0x3FF0, lsl #48
    add x29, x18, x20, lsl #3
    str x16, [x29, #CTX_FP_D]
    mov w16, #1
    lsl w24, w16, w22
    lsl w16, w16, w20
    orr w16, w16, w24
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
    lsl w16, w16, #8
    orr w23, w23, w16
    bic w23, w23, #7
    bic w23, w23, #(3 << 25)
    orr w23, w23, w20
    str w23, [x18, #CTX_FP_TOP]
8:  mov w24, #0
    ret
9:  mov w24, #1
    ret

// 27. FPATAN (D9 F3): x = d24 (ST0), y = d25 (ST1) -> d24 = atan2(y, x).
    .org _stub_base + 0x6280
    .globl _stub_x87_fpatan
_stub_x87_fpatan:
    tbnz w17, #7, L_fpatan_core
    X87_TRANS_WRAP_LOAD2 9f
L_fpatan_core:
    fmov x16, d24                   // xb
    ubfx x24, x16, #52, #11
    cbz x24, 9f
    eor w24, w24, #2047
    cbz w24, 9f
    lsr x20, x16, #63               // x20[0] = xneg
    fmov x16, d25                   // yb
    ubfx x24, x16, #52, #11
    cbz x24, 9f
    eor w24, w24, #2047
    cbz w24, 9f
    lsr x24, x16, #63
    orr x20, x20, x24, lsl #1       // x20[1] = yneg
    fabs d24, d24                   // ax
    fabs d25, d25                   // ay
    fcmgt d26, d25, d24             // ay > ax?
    fmov x16, d26
    cbz x16, 1f
    orr x20, x20, #4                // x20[2] = swapped
    fmov d26, d24
    fmov d24, d25
    fmov d25, d26                   // d24 = hi, d25 = lo
1:  adr x16, L_x87_trans_consts
    ldr d26, [x16, #376]            // sqrt(2) - 1
    fmul d26, d26, d24
    fcmgt d27, d25, d26             // lo > thresh * hi?
    fmov x24, d27
    cbnz x24, 2f
    // mid == 0
    fdiv d26, d25, d24              // u = lo / hi
    fmov x24, d26
    ubfx x24, x24, #52, #11
    cbz x24, 9f
    fmsub d27, d26, d24, d25        // lo - u * hi
    fdiv d27, d27, d24              // d27 = du
    b 3f
2:  // mid == 1
    orr x20, x20, #8                // x20[3] = mid
    fsub d26, d25, d24              // d26 = num = lo - hi
    fadd d27, d24, d26
    fsub d27, d25, d27              // d27 = num_lo = lo - (hi + num)
    fadd d28, d24, d25              // d28 = den_hi = hi + lo
    fsub d29, d28, d24
    fsub d29, d25, d29              // d29 = den_lo = lo - (den_hi - hi)
    fdiv d30, d26, d28              // d30 = u = num / den_hi
    fmov x24, d30
    and x24, x24, #0x7FFFFFFFFFFFFFFF
    cbz x24, 21f
    lsr x24, x24, #52
    cbz x24, 9f                     // subnormal u -> slow
21: fmsub d26, d30, d28, d26        // fma(-u, den_hi, num)
    fmsub d26, d30, d29, d26        // fma(-u, den_lo, ...)
    fadd d26, d26, d27              // + num_lo
    fdiv d27, d26, d28              // d27 = du
    fmov d26, d30                   // d26 = u
3:  // polynomial on d26 = u, d27 = du
    fmul d24, d26, d26              // d24 = u2
    ldr d28, [x16, #472]            // atan_c12
    ldr d29, [x16, #464]
    fmadd d28, d24, d28, d29
    ldr d29, [x16, #456]
    fmadd d28, d24, d28, d29
    ldr d29, [x16, #448]
    fmadd d28, d24, d28, d29
    ldr d29, [x16, #440]
    fmadd d28, d24, d28, d29
    ldr d29, [x16, #432]
    fmadd d28, d24, d28, d29
    ldr d29, [x16, #424]
    fmadd d28, d24, d28, d29
    ldr d29, [x16, #416]
    fmadd d28, d24, d28, d29
    ldr d29, [x16, #408]
    fmadd d28, d24, d28, d29
    ldr d29, [x16, #400]
    fmadd d28, d24, d28, d29
    ldr d29, [x16, #392]
    fmadd d28, d24, d28, d29
    ldr d29, [x16, #384]
    fmadd d28, d24, d28, d29        // d28 = p
    fmul d29, d26, d24              // d29 = u3
    fmov d30, #1.0
    fadd d30, d30, d24              // 1 + u2
    fdiv d27, d27, d30              // du / (1 + u2)
    fmadd d27, d29, d28, d27        // at_tail
    fadd d24, d26, d27              // d24 = at_hi
    fsub d25, d26, d24
    fadd d25, d25, d27              // d25 = at_lo
    mov w24, #0xD
    and w24, w20, w24               // mid | swapped | xneg
    cbz x24, 6f
    tbnz x20, #3, 4f
    // mid == 0
    tbz x20, #2, 41f
    ldr d26, [x16, #496]            // pio2_hi
    ldr d27, [x16, #504]            // pio2_lo
    tbnz x20, #0, 5f                // swapped && xneg -> pi/2 + at
    b 43f                           // swapped && !xneg -> pi/2 - at
41: ldr d26, [x16, #528]            // pi_hi
    ldr d27, [x16, #536]            // pi_lo
    b 43f                           // !swapped && xneg -> pi - at
4:  // mid == 1
    tbz x20, #0, 42f
    ldr d26, [x16, #512]            // pi3o4_hi
    ldr d27, [x16, #520]            // pi3o4_lo
    tbnz x20, #2, 5f                // swapped && xneg -> 3pi/4 + at
    b 43f                           // !swapped && xneg -> 3pi/4 - at
42: ldr d26, [x16, #480]            // pio4_hi
    ldr d27, [x16, #488]            // pio4_lo
    tbz x20, #2, 5f                 // !swapped && !xneg -> pi/4 + at
43: fneg d24, d24
    fneg d25, d25
5:  // TwoSum (d26, d27) + (d24, d25)
    fadd d28, d26, d24              // shi = bhi + sat
    fsub d29, d28, d26              // sv = shi - bhi
    fsub d30, d28, d29              // shi - sv
    fsub d30, d26, d30              // bhi - (shi - sv)
    fsub d24, d24, d29              // sat - sv
    fadd d30, d30, d24              // slo
    fadd d30, d30, d27              // + blo
    fadd d30, d30, d25              // + sat_lo
    fadd d24, d28, d30              // res
6:  tbz x20, #1, 7f
    fneg d24, d24
7:  fmov x16, d24
    ubfx x24, x16, #52, #11
    cbz x24, 9f
    eor w24, w24, #2047
    cbz w24, 9f
    tbnz w17, #7, 8f
    add w20, w22, #1
    and w20, w20, #7
    add x29, x18, x20, lsl #3
    str d24, [x29, #CTX_FP_D]
    mov w16, #1
    lsl w24, w16, w20
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w24
    str x29, [x18, #CTX_FP_D_VALID]
    lsl w16, w16, w22
    lsl w16, w16, #8
    bic w23, w23, w16
    bic w23, w23, #7
    bic w23, w23, #(1 << 25)
    orr w23, w23, w20
    str w23, [x18, #CTX_FP_TOP]
8:  mov w24, #0
    ret
9:  mov w24, #1
    ret

// 28. F2XM1 (D9 F0): x = d24 -> d24 = 2^x - 1.
    .org _stub_base + 0x6700
    .globl _stub_x87_f2xm1
_stub_x87_f2xm1:
    tbnz w17, #7, L_f2xm1_core
    X87_TRANS_WRAP_LOAD1 9f
L_f2xm1_core:
    fmov x16, d24
    and x24, x16, #0x7FFFFFFFFFFFFFFF
    cbz x24, 5f                     // +/-0.0 -> +/-0.0
    mov x20, #0x3FF0000000000000
    sub x20, x20, x24
    tbnz x20, #63, 9f               // |x| > 1.0, Inf, NaN
    cbnz x20, 1f
    // |x| == 1.0: exact 1.0 (+1.0) or -0.5 (-1.0)
    fmov d24, #1.0
    tbz x16, #63, 5f
    fmov d24, #-0.5
    b 5f
1:  ubfx x16, x24, #52, #11
    mov w20, #0x07B
    sub w16, w16, w20
    tbnz w16, #31, 9f               // |x| < 2^-900 or subnormal
    adr x16, L_x87_trans_consts
    ldr d25, [x16, #280]            // c16
    ldr d26, [x16, #272]
    fmadd d25, d24, d25, d26
    ldr d26, [x16, #264]
    fmadd d25, d24, d25, d26
    ldr d26, [x16, #256]
    fmadd d25, d24, d25, d26
    ldr d26, [x16, #248]
    fmadd d25, d24, d25, d26
    ldr d26, [x16, #240]
    fmadd d25, d24, d25, d26
    ldr d26, [x16, #232]
    fmadd d25, d24, d25, d26
    ldr d26, [x16, #224]
    fmadd d25, d24, d25, d26
    ldr d26, [x16, #216]
    fmadd d25, d24, d25, d26
    ldr d26, [x16, #208]
    fmadd d25, d24, d25, d26
    ldr d26, [x16, #200]
    fmadd d25, d24, d25, d26
    ldr d26, [x16, #192]
    fmadd d25, d24, d25, d26
    ldr d26, [x16, #184]
    fmadd d25, d24, d25, d26
    ldr d26, [x16, #176]
    fmadd d25, d24, d25, d26
    ldr d26, [x16, #168]
    fmadd d25, d24, d25, d26        // p
    ldr d27, [x16, #160]            // c1_lo
    fmadd d25, d24, d25, d27        // rem = fma(x, p, c1_lo)
    fmul d25, d24, d25              // x * rem
    ldr d26, [x16, #152]            // c1_hi
    fmadd d24, d24, d26, d25        // d24 = fma(x, c1_hi, x * rem)
5:  tbnz w17, #7, 8f
    add x29, x18, x22, lsl #3
    str d24, [x29, #CTX_FP_D]
    mov w16, #1
    lsl w16, w16, w22
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w16
    str x29, [x18, #CTX_FP_D_VALID]
    bic w23, w23, #(1 << 25)
    str w23, [x18, #CTX_FP_TOP]
8:  mov w24, #0
    ret
9:  mov w24, #1
    ret

// Shared helper macro: evaluate log2 poly (L9..L1, L0_hi, L0_lo) on d29=u, d30=du, preserving d25=y, d26=kd
// Outputs t_hi in d28, t_lo in d31. Clobbers d24, d27.
.macro X87_LOG2_POLY
    fmul d24, d29, d29              // d24 = u2
    adr x16, L_x87_trans_consts
    ldr d27, [x16, #368]            // L9
    ldr d28, [x16, #360]
    fmadd d27, d24, d27, d28
    ldr d28, [x16, #352]
    fmadd d27, d24, d27, d28
    ldr d28, [x16, #344]
    fmadd d27, d24, d27, d28
    ldr d28, [x16, #336]
    fmadd d27, d24, d27, d28
    ldr d28, [x16, #328]
    fmadd d27, d24, d27, d28
    ldr d28, [x16, #320]
    fmadd d27, d24, d27, d28
    ldr d28, [x16, #312]
    fmadd d27, d24, d27, d28
    ldr d28, [x16, #304]
    fmadd d27, d24, d27, d28        // d27 = p
    fmul d24, d24, d29              // d24 = u3
    fmul d27, d24, d27              // d27 = u3 * p
    ldr d24, [x16, #288]            // d24 = L0_hi
    fmul d28, d29, d24              // d28 = t_hi = u * L0_hi
    fnmsub d31, d29, d24, d28       // d31 = u * L0_hi - t_hi
    fmadd d31, d30, d24, d31        // + du * L0_hi
    ldr d24, [x16, #296]            // d24 = L0_lo
    fmadd d31, d29, d24, d31        // + u * L0_lo
    fadd d31, d31, d27              // d31 = t_lo = t_lo + u3 * p
.endm

// 29. FYL2X (D9 F1): x = d24 (ST0), y = d25 (ST1) -> d24 = y * log2(x).
    .org _stub_base + 0x6980
    .globl _stub_x87_fyl2x
_stub_x87_fyl2x:
    tbnz w17, #7, L_fyl2x_core
    X87_TRANS_WRAP_LOAD2 9f
L_fyl2x_core:
    fmov x16, d24                   // xb
    tbnz x16, #63, 9f               // x <= -0.0 or negative NaN
    ubfx x20, x16, #52, #11
    cbz x20, 9f                     // +0.0 or subnormal
    eor w24, w20, #2047
    cbz w24, 9f                     // +Inf or NaN
    fmov x24, d25                   // yb
    ubfx x20, x24, #52, #11
    cbz x20, 9f                     // y == +/-0.0 or subnormal
    eor w20, w20, #2047
    cbz w20, 9f                     // y Inf or NaN
    mov x20, #0x3FF0000000000000
    eor x20, x16, x20
    cbnz x20, 1f
    // x == 1.0: signed zero matching sign(y)
    and x24, x24, #0x8000000000000000
    fmov d24, x24
    b 5f
1:  ubfx x20, x16, #52, #11
    sub w20, w20, #1023
    and x16, x16, #0x000FFFFFFFFFFFFF
    orr x16, x16, #0x3FF0000000000000
    movz x24, #0x3FF6, lsl #48
    movk x24, #0xA09E, lsl #32
    movk x24, #0x667F, lsl #16
    movk x24, #0x3BCD
    sub x24, x16, x24
    tbnz x24, #63, 2f
    mov x24, #0x0010000000000000
    sub x16, x16, x24
    add w20, w20, #1
2:  sxtw x20, w20
    fmov d24, x16                   // m
    scvtf d26, x20                  // kd
    fmov d27, #1.0
    fsub d24, d24, d27              // f = m - 1.0
    fmov d27, #2.0
    fadd d28, d27, d24              // den = 2.0 + f
    fdiv d29, d24, d28              // d29 = u = f / den
    fmsub d30, d29, d27, d24        // fma(-u, 2.0, f)
    fmsub d30, d29, d24, d30        // fma(-u, f, r)
    fdiv d30, d30, d28              // d30 = du = r / den
    X87_LOG2_POLY                   // d28 = t_hi, d31 = t_lo
    // TwoSum(kd=d26, t_hi=d28) + d31
    fadd d24, d26, d28              // hi = kd + t_hi
    fsub d27, d24, d26              // v = hi - kd
    fsub d29, d24, d27              // hi - v
    fsub d26, d26, d29              // kd - (hi - v)
    fsub d28, d28, d27              // t_hi - v
    fadd d26, d26, d28
    fadd d26, d26, d31              // lo
    fmul d26, d25, d26              // y * lo
    fmadd d24, d25, d24, d26        // res = fma(y, hi, y * lo)
    fmov x16, d24
    ubfx x24, x16, #52, #11
    cbz x24, 9f
    eor w24, w24, #2047
    cbz w24, 9f
5:  tbnz w17, #7, 8f
    add w20, w22, #1
    and w20, w20, #7
    add x29, x18, x20, lsl #3
    str d24, [x29, #CTX_FP_D]
    mov w16, #1
    lsl w24, w16, w20
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w24
    str x29, [x18, #CTX_FP_D_VALID]
    lsl w16, w16, w22
    lsl w16, w16, #8
    bic w23, w23, w16
    bic w23, w23, #7
    bic w23, w23, #(1 << 25)
    orr w23, w23, w20
    str w23, [x18, #CTX_FP_TOP]
8:  mov w24, #0
    ret
9:  mov w24, #1
    ret

// 30. FYL2XP1 (D9 F9): x = d24 (ST0), y = d25 (ST1) -> d24 = y * log2(1 + x).
    .org _stub_base + 0x6D80
    .globl _stub_x87_fyl2xp1
_stub_x87_fyl2xp1:
    tbnz w17, #7, L_fyl2xp1_core
    X87_TRANS_WRAP_LOAD2 9f
L_fyl2xp1_core:
    fmov x16, d24                   // xb
    and x20, x16, #0x7FFFFFFFFFFFFFFF
    ubfx x24, x20, #52, #11
    cbz x24, 9f                     // zero or subnormal
    movz x24, #0x3FD2, lsl #48
    movk x24, #0xBEC3, lsl #32
    movk x24, #0x3301, lsl #16
    movk x24, #0x8866
    sub x24, x24, x20
    tbnz x24, #63, 9f               // |x| > 1 - sqrt(2)/2 or Inf/NaN
    fmov x16, d25                   // yb
    ubfx x24, x16, #52, #11
    cbz x24, 9f                     // y == +/-0.0 or subnormal
    eor w24, w24, #2047
    cbz w24, 9f
    fmov d27, #2.0
    fadd d28, d27, d24              // den = 2.0 + x
    fdiv d29, d24, d28              // d29 = u = x / den
    fmsub d30, d29, d27, d24        // fma(-u, 2.0, x)
    fmsub d30, d29, d24, d30        // fma(-u, x, r)
    fdiv d30, d30, d28              // d30 = du = r / den
    X87_LOG2_POLY                   // d28 = hi, d31 = lo
    fmul d26, d25, d31              // y * lo
    fmadd d24, d25, d28, d26        // res = fma(y, hi, y * lo)
    fmov x16, d24
    ubfx x24, x16, #52, #11
    cbz x24, 9f
    eor w24, w24, #2047
    cbz w24, 9f
    tbnz w17, #7, 8f
    add w20, w22, #1
    and w20, w20, #7
    add x29, x18, x20, lsl #3
    str d24, [x29, #CTX_FP_D]
    mov w16, #1
    lsl w24, w16, w20
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w24
    str x29, [x18, #CTX_FP_D_VALID]
    lsl w16, w16, w22
    lsl w16, w16, #8
    bic w23, w23, w16
    bic w23, w23, #7
    bic w23, w23, #(1 << 25)
    orr w23, w23, w20
    str w23, [x18, #CTX_FP_TOP]
8:  mov w24, #0
    ret
9:  mov w24, #1
    ret

// 31. FSCALE (D9 FD): d24 (ST0) = ST0 * 2^trunc(ST1 (d25)). Never modifies NZCV.
// L_fscale_core uses ONLY x16, x20, x24, d24, d26 (never x29/x22/x23/d16..d23/d25; caller saves d26 if live in Turbo).
    .org _stub_base + 0x7100
    .globl _stub_x87_fscale
_stub_x87_fscale:
    tbnz w17, #7, L_fscale_core
    X87_TRANS_WRAP_LOAD2 9f
L_fscale_core:
    fmov x16, d24
    ubfx x20, x16, #52, #11
    cbz x20, 1f
    eor w24, w20, #2047
    cbz w24, 9f
    b 2f
1:  lsl x20, x16, #1
    cbnz x20, 9f                    // ST0 subnormal -> slow
    fmov x16, d25
    ubfx x20, x16, #52, #11
    cbz x20, 10f
    eor w24, w20, #2047
    cbz w24, 9f                     // ST1 Inf/NaN -> slow
    b 5f
10: lsl x20, x16, #1
    cbnz x20, 9f                    // ST1 subnormal -> slow
    b 5f
2:  fmov x16, d25
    ubfx x24, x16, #52, #11
    cbz x24, 20f
    eor w20, w24, #2047
    cbz w20, 9f                     // ST1 Inf/NaN -> slow
    sub w20, w24, #1033
    tbz w20, #31, 9f                // |ST1| >= 1024 -> slow
    fcvtzs x24, d25                 // n = trunc(ST1) in [-1023..1023]
    add x20, x24, #1022
    tbnz x20, #63, 9f               // n < -1022 -> slow
    lsr x16, x20, #11
    cbnz x16, 9f                    // n > 1025 -> slow
    add x24, x24, #1023
    lsl x24, x24, #52
    fmov d26, x24                   // d26 = 2.0^n
    fmul d24, d24, d26
    fmov x16, d24
    ubfx x24, x16, #52, #11
    cbz x24, 9f                     // subnormal or underflow to +-0.0 -> slow
    eor w20, w24, #2047
    cbz w20, 9f                     // Inf/NaN -> slow
    b 5f
20: lsl x20, x16, #1
    cbnz x20, 9f                    // ST1 subnormal -> slow
5:  tbnz w17, #7, 8f
    add x29, x18, x22, lsl #3
    str d24, [x29, #CTX_FP_D]
    mov w16, #1
    lsl w24, w16, w22
    ldr x29, [x18, #CTX_FP_D_VALID]
    orr w29, w29, w24
    str x29, [x18, #CTX_FP_D_VALID]
    bic w23, w23, #(1 << 25)        // clear C1
    str w23, [x18, #CTX_FP_TOP]
8:  mov w24, #0
    ret
9:  mov w24, #1
    ret

    .org _stub_base + 0x7a00
