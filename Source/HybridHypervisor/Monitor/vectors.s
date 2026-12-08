// EL1 exception vectors and entry and exit paths for the monitor, then the stubs translated code calls at EL0.
// Every entry comes from EL0, where x18 always holds EngineCtx. An exception taken at EL1 is a monitor bug.
.set CTX_ELR, 248
.set CTX_SPSR, 256
.set CTX_ESR, 264
.set CTX_FAR, 272
.set CTX_DF, 280
.set CTX_RS_TOP, 296
.set CTX_RFLAGS_SYS, 304
.set CTX_CODE_GEN, 30680 // engine_abi.h asserts all offsets
.set CTX_CODE_SYNCED, 30688
.set CTX_SHARED_SLOT_ACTIVE, 31484
.set CTX_SHARED_SLOT_KEY, 31488
.set CTX_KERN_PML4_ACTIVE, 31616
.set CTX_KERN_PML4_IDX, 31624
.set CTX_X87_FAST, 312
.set CTX_CR0, 416
.set CTX_MM, 4704
.set CTX_FP_EXP, 4768
.set CTX_FP_TOP, 4784
.set CTX_FCW, 4788
.set CTX_MXCSR, 544
.set CTX_HYBRID, 6416
.set CTX_FP_D, 31656
.set CTX_SHARED_PT_EPOCH, 49160
.set CTX_SHARED_PT_CACHE, 49168
.set SVC_LOOKUP_MISS, 4
.set SVC_REP_PAGE, 71
.set HASH_MASK, 0x7FFF
.set SHARED_HASH_MASK, 0x3FFFFF

.macro SAVE_ALL
    stp x0, x1, [x18, #0]
    stp x2, x3, [x18, #16]
    stp x4, x5, [x18, #32]
    stp x6, x7, [x18, #48]
    stp x8, x9, [x18, #64]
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
    ldp x0, x1, [x18, #CTX_ELR]
    msr elr_el1, x0
    msr spsr_el1, x1
    ldp x0, x1, [x18, #0]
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
    ldp x20, x22, [x23]
    cbz x20, 2f
    eor x20, x20, x16
    cbnz x20, 3f
    cbz x22, 2f // a matching key whose value isn't there: let the monitor resolve it, never branch to 0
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
// Fast EL0 probe of OFF_SHARED_HASH (PRIV_VA + 2432 MB = 0xF00098000000) for shared 1 GB user directories and CPL0 kernel PML4s.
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
    movk x23, #0x9800, lsl #16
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
    add x22, x23, x22
    add x22, x22, x17, lsl #5
    ldr x22, [x22, #8]
    cbz x22, 9f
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

// Convert 80-bit (mm_x, exp_w/exp_x != x24,x29) to IEEE double in vd; slow on Inf/NaN/denormal/low-bits.
.macro X87_F80_TO_D vd, mm_x, exp_w, exp_x, slow
    and w24, \exp_w, #0x7FFF
    cbz w24, L_f80_zero_\@
    tbz \mm_x, #63, \slow
    and x29, \mm_x, #0x7FF
    cbnz x29, \slow
    mov w29, #15360
    sub w24, w24, w29
    cbz w24, \slow
    lsr w29, w24, #11
    cbnz w29, \slow
    eor w29, w24, #2047
    cbz w29, \slow
    lsr \mm_x, \mm_x, #11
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
    ldrb w29, [x18, #CTX_X87_FAST]
    orr w29, w29, w16
    strb w29, [x18, #CTX_X87_FAST]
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
    ldrb w29, [x18, #CTX_X87_FAST]
    orr w29, w29, w16
    strb w29, [x18, #CTX_X87_FAST]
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
    ldrb w29, [x18, #CTX_X87_FAST]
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
    ldrb w29, [x18, #CTX_X87_FAST]
    orr w29, w29, w17
    strb w29, [x18, #CTX_X87_FAST]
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
    ldrb w29, [x18, #CTX_X87_FAST]
    orr w29, w29, w17
    strb w29, [x18, #CTX_X87_FAST]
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
    .org _stub_base + 0x1580
    X87_ARITH_M32_STUB _stub_x87_fmul_m32,  fmul, 0
    .org _stub_base + 0x1700
    X87_ARITH_M32_STUB _stub_x87_fsub_m32,  fsub, 0
    .org _stub_base + 0x1880
    X87_ARITH_M32_STUB _stub_x87_fsubr_m32, fsub, 1
    .org _stub_base + 0x1A00
    X87_ARITH_M32_STUB _stub_x87_fdiv_m32,  fdiv, 0
    .org _stub_base + 0x1B80
    X87_ARITH_M32_STUB _stub_x87_fdivr_m32, fdiv, 1
    .org _stub_base + 0x1D00
    X87_ARITH_M64_STUB _stub_x87_fadd_m64,  fadd, 0
    .org _stub_base + 0x1E80
    X87_ARITH_M64_STUB _stub_x87_fmul_m64,  fmul, 0
    .org _stub_base + 0x2000
    X87_ARITH_M64_STUB _stub_x87_fsub_m64,  fsub, 0
    .org _stub_base + 0x2180
    X87_ARITH_M64_STUB _stub_x87_fsubr_m64, fsub, 1
    .org _stub_base + 0x2300
    X87_ARITH_M64_STUB _stub_x87_fdiv_m64,  fdiv, 0
    .org _stub_base + 0x2480
    X87_ARITH_M64_STUB _stub_x87_fdivr_m64, fdiv, 1

// 5. Dedicated FADD/FMUL/FSUB/FSUBR/FDIV/FDIVR reg stubs: w17 = rm | (dst_is_rm << 3) | (pop << 4).
.macro X87_ARITH_REG_STUB name, insn, rev
    .globl \name
\name:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #9, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    bfi x23, x17, #32, #5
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
    strb w24, [x18, #CTX_X87_FAST]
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

    .org _stub_base + 0x2600
    X87_ARITH_REG_STUB _stub_x87_fadd_reg,  fadd, 0
    .org _stub_base + 0x2800
    X87_ARITH_REG_STUB _stub_x87_fmul_reg,  fmul, 0
    .org _stub_base + 0x2A00
    X87_ARITH_REG_STUB _stub_x87_fsub_reg,  fsub, 0
    .org _stub_base + 0x2C00
    X87_ARITH_REG_STUB _stub_x87_fsubr_reg, fsub, 1
    .org _stub_base + 0x2E00
    X87_ARITH_REG_STUB _stub_x87_fdiv_reg,  fdiv, 0
    .org _stub_base + 0x3000
    X87_ARITH_REG_STUB _stub_x87_fdivr_reg, fdiv, 1

// 6. FCOM/FCOMP mem32/mem64: x16 = mem bits, w17 = pop_count | (mem64 << 2).
// Preserves x20 (AD) and restores x16 on slow exit.
    .org _stub_base + 0x3200
    .globl _stub_x87_cmp_mem
_stub_x87_cmp_mem:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    bfi x23, x17, #32, #3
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
    cbz w24, 4f
    orr x23, x23, #(1 << 24)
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
    .org _stub_base + 0x3400
    .globl _stub_x87_cmp_reg
_stub_x87_cmp_reg:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    bfi x23, x17, #32, #5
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
    cbz w24, 2f
    orr x23, x23, #(1 << 24)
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
    .org _stub_base + 0x3600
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
    ldrb w29, [x18, #CTX_X87_FAST]
    orr w29, w29, w16
    strb w29, [x18, #CTX_X87_FAST]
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
    ldrb w29, [x18, #CTX_X87_FAST]
    lsr w16, w29, w24
    tbz w16, #0, 20f
    add x20, x18, x24, lsl #3
    ldr x16, [x20, #CTX_FP_D]
    add x20, x18, x22, lsl #3
    str x16, [x20, #CTX_FP_D]
    lsr w16, w17, #8
    orr w29, w29, w16
    strb w29, [x18, #CTX_X87_FAST]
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
    strb w29, [x18, #CTX_X87_FAST]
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
    ldrb w29, [x18, #CTX_X87_FAST]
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
    ldrb w29, [x18, #CTX_X87_FAST]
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
    strb w29, [x18, #CTX_X87_FAST]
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
    ldrb w29, [x18, #CTX_X87_FAST]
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
    ldrb w29, [x18, #CTX_X87_FAST]
    lsr w16, w29, w22
    tbz w16, #0, 60f
    add x16, x18, x22, lsl #3
    ldr x16, [x16, #CTX_FP_D]
    add x29, x18, x20, lsl #3
    str x16, [x29, #CTX_FP_D]
    ldrb w29, [x18, #CTX_X87_FAST]
    mov w16, #1
    lsl w16, w16, w20
    orr w29, w29, w16
    strb w29, [x18, #CTX_X87_FAST]
    b 600f
60: add x16, x18, x22, lsl #3
    ldr x16, [x16, #CTX_MM]
    add x29, x18, x20, lsl #3
    str x16, [x29, #CTX_MM]
    add x16, x18, x22, lsl #1
    ldrh w16, [x16, #CTX_FP_EXP]
    add x29, x18, x20, lsl #1
    strh w16, [x29, #CTX_FP_EXP]
    ldrb w29, [x18, #CTX_X87_FAST]
    mov w16, #1
    lsl w16, w16, w20
    bic w29, w29, w16
    strb w29, [x18, #CTX_X87_FAST]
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
    .org _stub_base + 0x3A00
    .globl _stub_x87_fsqrt
_stub_x87_fsqrt:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #9, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    bfi x23, x29, #32, #16
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    lsr w24, w17, #8
    ldrb w29, [x18, #CTX_X87_FAST]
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
    ldrb w29, [x18, #CTX_X87_FAST]
    orr w29, w29, w17
    strb w29, [x18, #CTX_X87_FAST]
    bic w23, w23, #(1 << 25)
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 10. FILD m32 (DB /0): w16 = int32, preserves x20 (AD) and x16 on slow exit.
    .org _stub_base + 0x3B80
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
    ldrb w29, [x18, #CTX_X87_FAST]
    orr w29, w29, w16
    strb w29, [x18, #CTX_X87_FAST]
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
    .org _stub_base + 0x3C00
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

// 12. FIST/FISTP/FISTTP m32int (DB /1,/2,/3): w17 = (pop ? 1 : 0) | (trunc ? 2 : 0), preserves x20 (AD).
// Returns w24 = 0 with w16 = int32 result and w23 = new fp_top (not yet written to CTX_FP_TOP).
    .org _stub_base + 0x3C80
    .globl _stub_x87_fist32
_stub_x87_fist32:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    bfi x23, x17, #32, #2
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    lsr w24, w17, #8
    ldrb w29, [x18, #CTX_X87_FAST]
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
4:  sxtw x29, w16
    eor x29, x29, x16
    cbnz x29, 9f
    scvtf d24, w16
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
    .org _stub_base + 0x3F00
    .globl _stub_x87_frndint
_stub_x87_frndint:
    ldr w29, [x18, #CTX_X87_FAST]
    tbz w29, #8, 9f
    ldr w23, [x18, #CTX_FP_TOP]
    ubfx w22, w23, #0, #3
    X87_CHECK_TAG w22, 0, w17, 9f
    lsr w24, w17, #8
    ldrb w29, [x18, #CTX_X87_FAST]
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
    ldrb w29, [x18, #CTX_X87_FAST]
    orr w29, w29, w17
    strb w29, [x18, #CTX_X87_FAST]
    str w23, [x18, #CTX_FP_TOP]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 14. FLDCW m16 (D9 /5): w16 = new cw. Preserves x20 (AD) and x16 on slow exit.
    .org _stub_base + 0x4180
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
    and w29, w16, #0x0C00
    cbnz w29, 2f
    orr w22, w22, #(1 << 10)
2:  mov w24, #0x0F3F
    ldr w29, [x18, #CTX_HYBRID]
    cbz w29, 3f
    bic w24, w24, #0x0100
3:  and w24, w16, w24
    mov w29, #0x023F
    eor w24, w24, w29
    cbnz w24, 1f
    orr w22, w22, #(1 << 9)
    tbz w22, #10, 1f
    orr w22, w22, #(1 << 12)
1:  ldr w29, [x18, #CTX_HYBRID]
    cbz w29, 4f
    tbz w22, #8, 4f
    orr w22, w22, #(1 << 14)
    tbz w22, #9, 4f
    orr w22, w22, #(1 << 13)
4:  ldrb w29, [x18, #CTX_X87_FAST]
    orr w29, w29, w22
    str w29, [x18, #CTX_X87_FAST]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 15. FNSTCW m16 (D9 /7): returns w16 = FCW on w24 = 0, preserves x20 (AD).
    .org _stub_base + 0x4280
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
    .org _stub_base + 0x4300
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
    .org _stub_base + 0x4380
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
    and w29, w23, #0x0C00
    cbnz w29, 1f
    orr w22, w22, #(1 << 10)
1:  mov w24, #0x0F3F
    ldr w29, [x18, #CTX_HYBRID]
    cbz w29, 3f
    bic w24, w24, #0x0100
3:  and w24, w23, w24
    mov w29, #0x023F
    eor w24, w24, w29
    cbnz w24, 2f
    orr w22, w22, #(1 << 9)
    tbz w22, #10, 2f
    orr w22, w22, #(1 << 12)
2:  ldr w29, [x18, #CTX_HYBRID]
    cbz w29, 4f
    tbz w22, #8, 4f
    orr w22, w22, #(1 << 14)
    tbz w22, #9, 4f
    orr w22, w22, #(1 << 13)
4:  ldrb w29, [x18, #CTX_X87_FAST]
    orr w29, w29, w22
    str w29, [x18, #CTX_X87_FAST]
    mov w24, #0
    ret
9:  mov w24, #1
    ret

// 18. STMXCSR m32 (0F AE /3): returns w16 = mxcsr on w24 = 0, preserves x20 (AD).
    .org _stub_base + 0x4500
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
    .org _stub_base + 0x5000
