#!/usr/bin/env python3
"""Verification suite for CrossArchitecture- & AotianNeo-inspired HVDBT passes:
- MulDivAnalysis (dead RDX/AH elimination vs live remainder/high-product)
- FlagM2 RMIF ADCX/ADOX (32/64-bit isolated & interleaved carry chains, preserving all other flags)
- NEON SHRN PMOVMSKB + TEST + JZ and PMOVMSKB + TZCNT/BSF fusion (and non-mask fallback)
- Shift + ALU peephole (shl/shr/sar/ror + add/and/or/xor, dead & live flags)
- movaps/movdqa + shufps fusion
- Frame stack-slot forwarding & pointer-store aliasing invalidation
Runs every kernel under both engine-run and Rosetta (flatrun) and requires bit-for-bit identical output.
"""
import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
images = os.path.join(here, "..", ".build", "images")
out = os.path.join(here, "..", ".build", "opt-crossarch")
engine = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "..", ".build", "release", "engine-run")
flatrun = os.path.join(images, "flatrun")

os.makedirs(out, exist_ok=True)

ASM = r"""
.text

// 1. MulDivAnalysis: RDX dead vs RDX live, AH dead vs AH live
.globl _test_muldiv
_test_muldiv:
    // u32 div with EDX overwritten immediately (dead remainder)
    movl $1000003, %eax
    xorl %edx, %edx
    movl $97, %ecx
    divl %ecx
    xorl %edx, %edx
    movq %rax, %r8

    // u32 div with EDX read by add (live remainder)
    movl $1000003, %eax
    xorl %edx, %edx
    divl %ecx
    addl %edx, %r8d

    // s32 idiv with EDX dead (mov)
    movl $-1000003, %eax
    cdq
    idivl %ecx
    movl $0x1234, %edx
    xorl %edx, %eax
    addq %rax, %r8

    // u64 div with RDX dead
    movabsq $0x123456789ABCDEF0, %rax
    xorl %edx, %edx
    movq $1000003, %rcx
    divq %rcx
    movq $7, %rdx
    addq %rax, %r8
    addq %rdx, %r8

    // u64 div with RDX live
    movabsq $0x123456789ABCDEF0, %rax
    xorl %edx, %edx
    divq %rcx
    xorq %rdx, %r8
    addq %rax, %r8

    // u8 div with AH dead (movzx eax, al) vs AH live
    movw $1000, %ax
    movb $13, %cl
    divb %cl
    movzbl %al, %eax
    addq %rax, %r8

    movw $1000, %ax
    divb %cl
    movzbl %ah, %edx
    addq %rdx, %r8

    // u64 mul with RDX dead and flags dead
    movabsq $0x1122334455667788, %rax
    movq $0x99887766, %rcx
    mulq %rcx
    xorl %edx, %edx
    addq %rax, %r8

    movq %r8, %rax
    ret

// 2. FlagM2 RMIF ADCX / ADOX (32-bit and 64-bit, interleaved chains, flag preservation)
.globl _test_adx
_test_adx:
    // rdi = a, rsi = b, rdx = flags_in
    pushq %rdx
    popfq
    movq %rdi, %rax
    movq %rsi, %rcx
    adcxq %rcx, %rax
    adoxq %rsi, %rdi
    adcxq %rax, %rdi
    adoxq %rdi, %rax
    pushfq
    popq %r8
    // 32-bit adcx/adox
    pushq %rdx
    popfq
    movl %edi, %r9d
    movl %esi, %r10d
    adcxl %r10d, %r9d
    adoxl %esi, %r9d
    adcxl %r9d, %r10d
    pushfq
    popq %r11
    xorq %r9, %rax
    xorq %r10, %rax
    xorq %r8, %rax
    xorq %r11, %rax
    ret

// 3. SHRN PMOVMSKB + TEST + JZ / TZCNT / BSF
.globl _test_shrn
_test_shrn:
    // rdi -> 16-byte buffer, rsi -> target byte dup
    movdqu (%rdi), %xmm0
    movdqu (%rsi), %xmm1
    pcmpeqb %xmm1, %xmm0
    pmovmskb %xmm0, %eax
    testl %eax, %eax
    jz 1f
    // match path: eax must still have exact mask!
    movl %eax, %r8d
    pcmpeqb %xmm1, %xmm0
    pmovmskb %xmm0, %ecx
    tzcntl %ecx, %ecx
    shll $16, %ecx
    orl %ecx, %r8d
    movdqu (%rdi), %xmm2
    pcmpgtb %xmm1, %xmm2
    pmovmskb %xmm2, %edx
    movl $-1, %r9d
    bsfl %edx, %r9d
    xorl %r9d, %r8d
    movl %r8d, %eax
    ret
1:
    // no-match path: eax MUST be 0!
    addl $0x55AA0000, %eax
    ret

// 4. Shift + ALU peephole (32/64-bit, dead and live flags)
.globl _test_shift_alu
_test_shift_alu:
    movq %rdi, %rax
    movq %rsi, %rcx
    shlq $3, %rax
    addq %rcx, %rax

    shrl $2, %ecx
    orq %rax, %rcx

    movl %edi, %r8d
    sarl $5, %r8d
    andl %esi, %r8d
    setc %r9b
    setz %r10b

    movq %rdi, %r11
    rorq $7, %r11
    xorq %rsi, %r11

    shlq $4, %rax
    addq %r11, %rax
    setc %dl

    xorq %rcx, %rax
    xorq %r8, %rax
    movzbl %r9b, %r9d
    movzbl %r10b, %r10d
    movzbl %dl, %edx
    addq %r9, %rax
    addq %r10, %rax
    addq %rdx, %rax
    ret

// 5. movaps + shufps fusion & stack-slot forwarding + alias invalidation
.globl _test_stack_fwd
_test_stack_fwd:
    pushq %rbp
    movq %rsp, %rbp
    subq $32, %rsp
    movq %rdi, -8(%rbp)
    movq %rsi, -16(%rbp)
    // Reload both via MOV and ALU
    movq -8(%rbp), %rax
    addq -16(%rbp), %rax
    cmpq -8(%rbp), %rsi
    setg %cl
    movzbl %cl, %ecx
    addq %rcx, %rax
    // Aliasing pointer write into -8(%rbp) via %rdx! Must invalidate cached -8(%rbp)!
    leaq -8(%rbp), %rdx
    movq $0x12345678, (%rdx)
    addq -8(%rbp), %rax
    // Also test SSE movaps + shufps
    movaps (%r8), %xmm0
    movaps %xmm0, %xmm2
    shufps $0xC9, %xmm0, %xmm2
    movaps %xmm0, %xmm3
    shufps $0xD2, %xmm0, %xmm3
    addps %xmm2, %xmm3
    movq %xmm3, %r9
    xorq %r9, %rax
    leave
    ret
// 6. Microbenchmark loops (returns checksum, timed externally via flat_main)
.globl _bench_shrn_scan
_bench_shrn_scan:
    // rdi = 4096-byte buffer (nonzero until end), rsi = needle
    xorl %eax, %eax
    movdqu (%rsi), %xmm1
1:
    movdqu (%rdi,%rax,1), %xmm0
    pcmpeqb %xmm1, %xmm0
    pmovmskb %xmm0, %ecx
    testl %ecx, %ecx
    jnz 2f
    addq $16, %rax
    cmpq $4096, %rax
    jb 1b
    ret
2:
    tzcntl %ecx, %ecx
    addq %rcx, %rax
    ret

.globl _bench_div_dead
_bench_div_dead:
    // rdi = iters
    xorl %r8d, %r8d
    movl $97, %ecx
1:
    movl %edi, %eax
    addl $1234567, %eax
    xorl %edx, %edx
    divl %ecx
    xorl %edx, %edx
    addq %rax, %r8
    decq %rdi
    jnz 1b
    movq %r8, %rax
    ret

.globl _bench_adx_chain
_bench_adx_chain:
    // rdi = iters
    movq $0x123456789ABCDEF0, %rax
    movq $0x0FEDCBA987654321, %rdx
    movq $0x1111222233334444, %rcx
    movq $0x5555666677778888, %rsi
    xorl %r8d, %r8d
1:
    adcxq %rcx, %rax
    adoxq %rsi, %rdx
    adcxq %rcx, %rax
    adoxq %rsi, %rdx
    decq %rdi
    jnz 1b
    xorq %rdx, %rax
    ret

// 7. Wave 2 SIMD/AVX2/MMX verification: pclmulqdq, insertps, dpps/dppd, ptest/vptest, pmovsx/zx, vpermd/vpermilps, MMX
.globl _test_wave2_simd
_test_wave2_simd:
    // rdi -> 32-byte A, rsi -> 32-byte B, rdx -> 32-byte out
    // pclmulqdq all 4 imm8 + d==s
    movdqu (%rdi), %xmm0
    movdqu (%rsi), %xmm1
    pclmulqdq $0x00, %xmm1, %xmm0
    movdqu (%rdi), %xmm2
    pclmulqdq $0x01, %xmm1, %xmm2
    pxor %xmm2, %xmm0
    movdqu (%rdi), %xmm2
    pclmulqdq $0x10, %xmm1, %xmm2
    pxor %xmm2, %xmm0
    movdqu (%rdi), %xmm2
    pclmulqdq $0x11, %xmm1, %xmm2
    pxor %xmm2, %xmm0
    pclmulqdq $0x10, %xmm2, %xmm2
    pxor %xmm2, %xmm0

    // insertps variants + d==s
    movdqu (%rdi), %xmm3
    insertps $0x10, %xmm1, %xmm3
    insertps $0xE5, %xmm1, %xmm3
    insertps $0xCF, %xmm3, %xmm3
    paddd %xmm3, %xmm0

    // dpps / dppd variants
    movaps (%rdi), %xmm4
    movaps (%rsi), %xmm5
    movaps %xmm4, %xmm6
    dpps $0xF1, %xmm5, %xmm6
    pxor %xmm6, %xmm0
    movaps %xmm4, %xmm6
    dpps $0xFF, %xmm5, %xmm6
    pxor %xmm6, %xmm0
    movaps %xmm4, %xmm6
    dpps $0x77, %xmm5, %xmm6
    pxor %xmm6, %xmm0
    movaps %xmm4, %xmm6
    dppd $0x31, %xmm5, %xmm6
    pxor %xmm6, %xmm0
    movaps %xmm4, %xmm6
    dppd $0x33, %xmm5, %xmm6
    pxor %xmm6, %xmm0

    // ptest / vptest (ZF and CF live across all combos)
    xorq %r8, %r8
    movdqu (%rdi), %xmm6
    movdqu (%rsi), %xmm7
    ptest %xmm7, %xmm6
    setz %al
    setc %cl
    shll $1, %ecx
    orl %ecx, %eax
    orq %rax, %r8

    pxor %xmm7, %xmm7
    ptest %xmm7, %xmm6 // and=0 (ZF=1), ~d & 0 = 0 (CF=0)
    setz %al
    setc %cl
    shll $1, %ecx
    orl %ecx, %eax
    shlq $4, %r8
    orq %rax, %r8

    vmovdqu (%rdi), %ymm4
    vmovdqu (%rsi), %ymm5
    vptest %ymm5, %ymm4
    setz %al
    setc %cl
    shll $1, %ecx
    orl %ecx, %eax
    shlq $4, %r8
    orq %rax, %r8

    // SSE4.1 & AVX2 pmovzx / pmovsx + d==s
    pmovzxbw (%rdi), %xmm2
    pxor %xmm2, %xmm0
    pmovsxbw %xmm1, %xmm2
    paddw %xmm2, %xmm0
    pmovzxdq %xmm1, %xmm3
    paddq %xmm3, %xmm0
    pmovsxdq %xmm3, %xmm3
    paddq %xmm3, %xmm0

    vpmovzxbw (%rdi), %ymm2
    vpaddw %ymm2, %ymm4, %ymm4
    vpmovsxwd %xmm1, %ymm3
    vpaddd %ymm3, %ymm4, %ymm4
    vpmovzxdq %xmm5, %ymm5
    vpaddq %ymm5, %ymm4, %ymm4

    // vpermd & vpermilps (with distinct & aliased regs)
    vmovdqu (%rdi), %ymm6
    vmovdqu (%rsi), %ymm7
    vpermd %ymm6, %ymm7, %ymm6
    vpermilps %ymm7, %ymm6, %ymm6
    vpxor %ymm6, %ymm4, %ymm4

    // MMX chain
    movq (%rdi), %mm0
    movq (%rsi), %mm1
    paddw %mm1, %mm0
    pxor %mm1, %mm0
    paddd %mm0, %mm0
    movq %mm0, (%rdx)
    emms

    vmovdqu %ymm4, 16(%rdx)
    vzeroupper
    movq %xmm0, %rax
    pextrq $1, %xmm0, %rcx
    xorq %rcx, %rax
    xorq %r8, %rax
    xorq (%rdx), %rax
    xorq 16(%rdx), %rax
    xorq 24(%rdx), %rax
    xorq 32(%rdx), %rax
    xorq 40(%rdx), %rax
    ret

// 8. Wave 2 integer cliffs: shldw/shrdw, bt [mem], adc $0, sbb r/r, mul64, tzcnt/lzcnt/popcnt
.globl _test_wave2_int
_test_wave2_int:
    // rdi = a, rsi = b, rdx = ptr to 32 bytes
    movq %rdi, %r8
    movq %rsi, %r9

    // shldw / shrdw with counts 0, 1, 3, 15, 16, 17 and live CF/ZF/SF/OF/PF
    movw %di, %ax
    movw %si, %bx
    shldw $1, %bx, %ax
    pushfq
    popq %r10
    xorq %r10, %r8
    movzwl %ax, %ecx
    addq %rcx, %r8

    shldw $3, %bx, %ax
    setc %cl
    setz %r11b
    movzbl %cl, %ecx
    shlq $1, %r8
    xorq %rcx, %r8
    movzbl %r11b, %ecx
    xorq %rcx, %r8

    shrdw $1, %bx, %ax
    pushfq
    popq %r10
    xorq %r10, %r8
    shrdw $16, %bx, %ax
    setc %cl
    shrdw $17, %bx, %ax
    adcq $0, %r8
    movzwl %ax, %eax
    xorq %rax, %r8

    // btq [mem], reg (negative & positive offsets) + adc $0 + sbb r, r
    movq $0, %rcx
    btq %rcx, 16(%rdx)
    sbbq %r10, %r10
    movq $-65, %rcx
    btq %rcx, 16(%rdx)
    adcq $0, %r10
    movq $129, %rcx
    btq %rcx, (%rdx)
    sbbq $0, %r10
    xorq %r10, %r8

    // mul64 (both live and dead rdx; mulq %rdx)
    movq %rdi, %rax
    movq %rsi, %rcx
    mulq %rcx
    xorq %rax, %r8
    xorq %rdx, %r8
    movq %rdi, %rax
    movq %rsi, %rdx
    mulq %rdx
    xorq %rax, %r8
    xorq %rdx, %r8

    // tzcnt / lzcnt / popcnt (zero, nonzero, same-reg, diff-reg, flags)
    xorl %eax, %eax
    tzcntl %eax, %ecx
    setc %r10b
    setz %r11b
    addq %rcx, %r8
    tzcntq %rdi, %rdi
    setc %cl
    movzbl %r10b, %r10d
    movzbl %r11b, %r11d
    xorq %r10, %r8
    xorq %r11, %r8
    xorq %rcx, %r8
    addq %rdi, %r8

    lzcntq %rsi, %rcx
    setc %al
    lzcntl %r9d, %r9d
    popcntq %r9, %r10
    setz %cl
    popcntl %r9d, %r9d
    xorq %rax, %r8
    xorq %rcx, %r8
    addq %r9, %r8
    addq %r10, %r8

    movq %r8, %rax
    ret

// 9. Peeled aligned self-loop test (returns checksum of outputs)
.globl _test_wave2_peel
_test_wave2_peel:
    // rdi = dst (16-aligned), rsi = srcA (16-aligned), rdx = srcB (16-aligned), rcx = count*16
    xorl %eax, %eax
1:
    movaps (%rsi,%rax), %xmm0
    movaps (%rdx,%rax), %xmm1
    addps %xmm1, %xmm0
    mulps %xmm1, %xmm0
    movaps %xmm0, (%rdi,%rax)
    addq $16, %rax
    cmpq %rcx, %rax
    jb 1b
    movq (%rdi), %rax
    xorq 8(%rdi), %rax
    xorq -16(%rdi,%rcx), %rax
    ret

// 10. Wave 3: inner-loop peel (prologue before loop_L > 0, epilogue after loop_R)
// uint64_t test_wave3_inner_peel(float *dst, const float *a, const float *b, uint64_t bytes)
.globl _test_wave3_inner_peel
_test_wave3_inner_peel:
    xorq %rax, %rax
    testq %rcx, %rcx
    jz 2f
1:
    movaps (%rsi,%rax), %xmm0
    addps (%rdx,%rax), %xmm0
    movaps %xmm0, (%rdi,%rax)
    addq $16, %rax
    cmpq %rcx, %rax
    jb 1b
2:
    movq (%rdi), %rax
    xorq 8(%rdi), %rax
    xorq -16(%rdi,%rcx), %rax
    ret

// 11. Wave 3: MMX inner-loop peel + dead-store deferral + emms
// uint64_t test_wave3_mmx_loop(uint8_t *out, const uint8_t *a, const uint8_t *b, uint64_t bytes)
.globl _test_wave3_mmx_loop
_test_wave3_mmx_loop:
    xorq %rax, %rax
    testq %rcx, %rcx
    jz 2f
1:
    movq (%rsi,%rax), %mm0
    movq %mm0, (%rdi,%rax)
    paddw (%rdx,%rax), %mm0
    movq %mm0, (%rdi,%rax)
    addq $8, %rax
    cmpq %rcx, %rax
    jb 1b
2:
    movq (%rdi), %rax
    xorq 8(%rdi), %rax
    xorq -8(%rdi,%rcx), %rax
    emms
    ret

// 12. Wave 3: consecutive same-address RMW run (dead flags + live flags + CF-preserving inc)
// uint64_t test_wave3_rmw_run(uint64_t a, uint64_t b, uint8_t *mem)
.globl _test_wave3_rmw_run
_test_wave3_rmw_run:
    movq %rdi, (%rdx)
    movq %rsi, 8(%rdx)
    addq $17, (%rdx)
    xorq $0x55, (%rdx)
    subq $3, (%rdx)
    addq %rdi, (%rdx)
    lahf
    seto %cl
    movzbl %cl, %ecx
    shlq $16, %rcx
    movq %rax, %r8
    andq $0xff00, %r8
    orq %r8, %rcx
    stc
    addl $9, 8(%rdx)
    subl $5, 8(%rdx)
    incl 8(%rdx)
    setc %al
    setz %r9b
    movzbl %al, %eax
    movzbl %r9b, %r9d
    shlq $1, %r9
    orq %r9, %rax
    shlq $24, %rax
    orq %rcx, %rax
    xorq (%rdx), %rax
    xorq 8(%rdx), %rax
    ret

// 13. Wave 3: rep stos / rep movs (0, 1, 2, 4, 8, 17 counts; DF=0 and DF=1)
// uint64_t test_wave3_rep_stos_fwd(void *dst, uint64_t val, uint64_t cnt, uint64_t sz)
.globl _test_wave3_rep_stos_fwd
_test_wave3_rep_stos_fwd:
    // rdi=dst, rsi=val, rdx=cnt, rcx=sz
    movq %rdi, %r9
    movq %rsi, %rax
    movq %rcx, %r8
    movq %rdx, %rcx
    cld
    cmpq $1, %r8
    je 1f
    cmpq $2, %r8
    je 2f
    cmpq $4, %r8
    je 4f
    rep stosq
    jmp 9f
1:
    rep stosb
    jmp 9f
2:
    rep stosw
    jmp 9f
4:
    rep stosl
9:
    movq %rdi, %rax
    subq %r9, %rax
    shlq $32, %rcx
    xorq %rcx, %rax
    ret

// uint64_t test_wave3_rep_stos_bwd(void *dst_end, uint64_t val, uint64_t cnt, uint64_t sz)
.globl _test_wave3_rep_stos_bwd
_test_wave3_rep_stos_bwd:
    movq %rdi, %r9
    movq %rsi, %rax
    movq %rcx, %r8
    movq %rdx, %rcx
    std
    cmpq $1, %r8
    je 1f
    cmpq $2, %r8
    je 2f
    cmpq $4, %r8
    je 4f
    rep stosq
    jmp 9f
1:
    rep stosb
    jmp 9f
2:
    rep stosw
    jmp 9f
4:
    rep stosl
9:
    cld
    movq %rdi, %rax
    subq %r9, %rax
    shlq $32, %rcx
    xorq %rcx, %rax
    ret

// uint64_t test_wave3_rep_movs_fwd(void *dst, const void *src, uint64_t cnt, uint64_t sz)
.globl _test_wave3_rep_movs_fwd
_test_wave3_rep_movs_fwd:
    // rdi=dst, rsi=src, rdx=cnt, rcx=sz
    movq %rdi, %r9
    movq %rsi, %r10
    movq %rcx, %r8
    movq %rdx, %rcx
    cld
    cmpq $1, %r8
    je 1f
    cmpq $2, %r8
    je 2f
    cmpq $4, %r8
    je 4f
    rep movsq
    jmp 9f
1:
    rep movsb
    jmp 9f
2:
    rep movsw
    jmp 9f
4:
    rep movsl
9:
    movq %rdi, %rax
    subq %r9, %rax
    subq %r10, %rsi
    shlq $16, %rsi
    xorq %rsi, %rax
    shlq $48, %rcx
    xorq %rcx, %rax
    ret

// uint64_t test_wave3_rep_movs_bwd(void *dst_end, const void *src_end, uint64_t cnt, uint64_t sz)
.globl _test_wave3_rep_movs_bwd
_test_wave3_rep_movs_bwd:
    movq %rdi, %r9
    movq %rsi, %r10
    movq %rcx, %r8
    movq %rdx, %rcx
    std
    cmpq $1, %r8
    je 1f
    cmpq $2, %r8
    je 2f
    cmpq $4, %r8
    je 4f
    rep movsq
    jmp 9f
1:
    rep movsb
    jmp 9f
2:
    rep movsw
    jmp 9f
4:
    rep movsl
9:
    cld
    movq %rdi, %rax
    subq %r9, %rax
    subq %r10, %rsi
    shlq $16, %rsi
    xorq %rsi, %rax
    shlq $48, %rcx
    xorq %rcx, %rax
    ret

// uint64_t test_iter9_ad_cse(const double *arr, uint64_t idx)
.globl _test_iter9_ad_cse
_test_iter9_ad_cse:
    // rdi = base, rsi = idx
    cvtsd2si 0x08(%rdi,%rsi,8), %rax
    addq $3, %rax
    cvtsd2si 0x10(%rdi,%rsi,8), %r8
    addq %r8, %rax
    cvtsd2si 0x18(%rdi,%rsi,8), %r9
    addq %r9, %rax
    // Modify index mid-span -> must kill cached AD and recompute
    addq $1, %rsi
    cvtsd2si 0x08(%rdi,%rsi,8), %r10
    addq %r10, %rax
    cvtsd2si 0x10(%rdi,%rsi,8), %r11
    addq %r11, %rax
    ret

// uint64_t test_iter9_const_rep_stos(void *dst, uint64_t val, uint64_t back)
.globl _test_iter9_const_rep_stos
_test_iter9_const_rep_stos:
    // rdi = dst, rsi = val, rdx = back (0=cld, 1=std)
    movq %rsi, %rax
    testq %rdx, %rdx
    jnz 1f
    cld
    movl $3, %ecx
    rep stosb
    movl $3, %ecx
    rep stosw
    movl $3, %ecx
    rep stosl
    movl $3, %ecx
    rep stosq
    movl $4, %ecx
    rep stosl
    jmp 2f
1:
    std
    movl $3, %ecx
    rep stosb
    movl $4, %ecx
    rep stosq
    cld
2:
    movq %rdi, %rax
    xorq %rcx, %rax
    ret

// uint64_t test_iter9_const_rep_movs(void *dst, const void *src, uint64_t back)
.globl _test_iter9_const_rep_movs
_test_iter9_const_rep_movs:
    testq %rdx, %rdx
    jnz 1f
    cld
    movl $3, %ecx
    rep movsb
    movl $2, %ecx
    rep movsw
    movl $3, %ecx
    rep movsl
    movl $4, %ecx
    rep movsq
    jmp 2f
1:
    std
    movl $3, %ecx
    rep movsb
    movl $4, %ecx
    rep movsl
    cld
2:
    movq %rdi, %rax
    xorq %rsi, %rax
    xorq %rcx, %rax
    ret

// uint64_t test_iter9_const_rep_movsb3_overlap(void *buf)
.globl _test_iter9_const_rep_movsb3_overlap
_test_iter9_const_rep_movsb3_overlap:
    movq %rdi, %rsi
    addq $1, %rdi
    cld
    movl $3, %ecx
    rep movsb
    movq %rdi, %rax
    xorq %rsi, %rax
    ret

// uint64_t test_iter9_bswap_pushf_loop_pop(uint64_t *arr, uint64_t a, uint64_t b)
.globl _test_iter9_bswap_pushf_loop_pop
_test_iter9_bswap_pushf_loop_pop:
    // 1) bswap on index register must invalidate AD cache and clear zext32 tracking on rrm (eax/rsi)
    movq $-1, %rax
    movq $0x11223344, %rsi
    bswap %eax
    movl %eax, %eax
    movq $0, %rcx
    movq 8(%rdi, %rcx, 8), %r8
    bswap %ecx
    movq 8(%rdi, %rcx, 8), %r9
    xorq %r9, %r8
    addq %rax, %r8

    // 2) pushf calls tr_stub_pushf which clobbers AD (x20); subsequent indexed load must recompute AD
    movq $1, %rcx
    movq 8(%rdi, %rcx, 8), %r9
    cmpq %rsi, %rdx
    pushf
    popq %r10
    movq 16(%rdi, %rcx, 8), %r11
    xorq %r10, %r8
    xorq %r9, %r8
    xorq %r11, %r8

    // 3) loop decrements rcx before indexed load and before rep stosb
    movq $2, %rcx
    movq 8(%rdi, %rcx, 8), %r9
    loop 1f
1:
    movq 8(%rdi, %rcx, 8), %r10
    xorq %r9, %r8
    xorq %r10, %r8

    subq $64, %rsp
    movq %rsp, %r11
    xorl %eax, %eax
    movl $8, %ecx
    movq %r11, %rdi
    rep stosq
    // 4) pop [rsp + rcx*4] twice in a row with different rcx values (S3 scratch must not be cached in AD cache)
    movq $2, %rcx
    movl $1, (%rsp, %rcx, 4)
    addq $4, %rsp
    movl $-1, (%rsp)
    subq $4, %rsp
    movq $0x12345678, %rax
    movq $0x19abcdef, %rdx
    pushq %rax
    pushq %rdx
    popq 8(%rsp, %rcx, 8)
    popq 8(%rsp, %rcx, 8)
    xorq 16(%rsp), %r8
    addq $64, %rsp
    movq %r8, %rax
    ret

// uint64_t test_iter10_ad_x87_enter_rcr_round_mmx(double *arr, uint64_t idx, uint64_t cl_val, uint64_t init_cf)
.globl _test_iter10_ad_x87_enter_rcr_round_mmx
_test_iter10_ad_x87_enter_rcr_round_mmx:
    pushq %rbx
    pushq %rbp
    movq %rsp, %rbx
    xorq %r10, %r10

    // 1) enter / leave (level 0, size 32 & size 0)
    enter $32, $0
    movabsq $0x1122334455667788, %r11
    movq %r11, -16(%rbp)
    movq %rsp, %r11
    subq %rbp, %r11
    xorq %r11, %r10
    xorq -16(%rbp), %r10
    leave
    cmpq %rbx, %rsp
    je 1f
    orq $0x1, %r10
1:
    enter $0, $0
    leave
    cmpq %rbx, %rsp
    je 2f
    orq $0x2, %r10
2:

    // 2) roundsd/roundss: s != d, s == d, verify upper 64 bits preserved + MXCSR PE (bit 5)
    subq $64, %rsp
    // Clear MXCSR status bits first
    stmxcsr 0(%rsp)
    andl $~0x3f, 0(%rsp)
    ldmxcsr 0(%rsp)
    movq $0xdeadbeefcafebabe, %rax
    movq %rax, %xmm2
    pshufd $0x44, %xmm2, %xmm2
    movsd (%rdi, %rsi, 8), %xmm1
    roundsd $1, %xmm1, %xmm2
    movdqu %xmm2, 16(%rsp)
    xorq 16(%rsp), %r10
    xorq 24(%rsp), %r10
    roundsd $2, %xmm2, %xmm2
    movdqu %xmm2, 16(%rsp)
    xorq 16(%rsp), %r10
    xorq 24(%rsp), %r10
    movss 8(%rdi, %rsi, 8), %xmm3
    movq %rax, %xmm4
    pshufd $0x44, %xmm4, %xmm4
    roundss $0, %xmm3, %xmm4
    movdqu %xmm4, 16(%rsp)
    xorq 16(%rsp), %r10
    xorq 24(%rsp), %r10
    stmxcsr 0(%rsp)
    movl 0(%rsp), %eax
    andl $0x20, %eax
    xorq %rax, %r10

    // 3) rcl / rcr by cl and immediate (32-bit w/ dirty upper 32 on cl=0, and 64-bit) + rolw/rorb/shlw/shrw
    movq %rdx, %rcx
    movq $0x123456789abcdef0, %rax
    testq $1, %r8
    jz 3f
    stc
    jmp 4f
3:
    clc
4:
    rcrl %cl, %eax
    setc %r9b
    movzbl %r9b, %r9d
    xorq %rax, %r10
    xorq %r9, %r10

    // Upper-32 dirtied before cl=0 rcll (or any cl)
    movq $0xffffffff80000001, %rax
    shrq $1, %r8
    rcll %cl, %eax
    setc %r9b
    seto %r11b
    movzbl %r9b, %r9d
    movzbl %r11b, %r11d
    shlq $8, %r11
    orq %r11, %r9
    xorq %rax, %r10
    xorq %r9, %r10

    movq $0x9abcdef012345678, %rax
    rcrq %cl, %rax
    setc %r9b
    xorq %rax, %r10
    xorq %r9, %r10

    movq $0xfedcba9876543210, %rax
    rclq $7, %rax
    setc %r9b
    seto %r11b
    movzbl %r9b, %r9d
    movzbl %r11b, %r11d
    xorq %rax, %r10
    xorq %r9, %r10
    xorq %r11, %r10

    movl $0x1234a55a, %eax
    rolw %cl, %ax
    setc %r9b
    movzwl %ax, %r11d
    xorq %r11, %r10
    shlb $1, %r9b
    movzbl %r9b, %r9d
    xorq %r9, %r10
    rorb %cl, %al
    setc %r9b
    movzbl %al, %r11d
    xorq %r11, %r10
    movzbl %r9b, %r9d
    xorq %r9, %r10
    shlw %cl, %ax
    setc %r9b
    movzbl %r9b, %r9d
    xorq %rax, %r10
    xorq %r9, %r10

    // Memory rcl/rcr with cl (including cl == 0!)
    movl $0x87654321, 52(%rsp)
    stc
    rcrl %cl, 52(%rsp)
    setc %r9b
    rcll %cl, 52(%rsp)
    seto %r11b
    movzbl %r9b, %r9d
    movzbl %r11b, %r11d
    xorl 52(%rsp), %r10d
    xorq %r9, %r10
    xorq %r11, %r10

    // 4) x87 interleaved with indexed [rdi + rsi*8 + disp] loads/stores (tests AD cache suspension around x87)
    movq (%rdi, %rsi, 8), %rax
    fldl 8(%rdi, %rsi, 8)
    faddl 16(%rdi, %rsi, 8)
    fstpl 32(%rsp)
    movq 24(%rdi, %rsi, 8), %r9
    xorq 32(%rsp), %r10
    xorq %rax, %r10
    xorq %r9, %r10

    // 5) MMX movq -> paddw -> movq [mem] + repeated emms
    movq 8(%rdi, %rsi, 8), %mm0
    paddw %mm0, %mm0
    movq %mm0, 40(%rsp)
    movq 16(%rdi, %rsi, 8), %mm0
    paddw %mm0, %mm0
    movq %mm0, 48(%rsp)
    emms
    emms
    xorq 40(%rsp), %r10
    xorq 48(%rsp), %r10

    // 6) 64-bit cached [rsp+disp] RMW + non-cached memory ALU with live flags
    movq $0x1111222233334444, %rax
    movq %rax, 56(%rsp)
    addq %rdx, 56(%rsp)
    incq 56(%rsp)
    setc %r9b
    xorq 56(%rsp), %r10
    movzbl %r9b, %r9d
    xorq %r9, %r10
    subq $5, 56(%rsp)
    setb %r9b
    movzbl %r9b, %r9d
    xorq %r9, %r10
    andq $0x0f0f0f0f, 56(%rsp)
    setz %r9b
    movzbl %r9b, %r9d
    xorq 56(%rsp), %r10
    xorq %r9, %r10

    addq $64, %rsp
    movq %r10, %rax
    popq %rbp
    popq %rbx
    ret

/* ---- Iteration 11: L1 indirect calls, 8/16/32-bit rotates/shifts, rcr32/rcl32, movbe, parity, AVX2 vpsllv/srlv/srav ---- */
.globl _test_iter11_l1_rot_rcr_parity_vpsllv
.p2align 4
_test_iter11_l1_rot_rcr_parity_vpsllv:
    /* rdi=val64, rsi=cl_val, rdx=init_flags, rcx=vps_ptr (2x32B vecs: [0..31]=data, [32..63]=cnts) */
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $128, %rsp
    movq %rdi, %r12
    movq %rsi, %r13
    movq %rdx, %r14
    movq %rcx, %r15
    xorq %r10, %r10

    /* 1. 32-bit rcr/rcl by cl (reg, self-cl %ecx, mem; OF-dead & OF-live; dirty upper 32 bits) */
    movq %r12, %rbx
    movq %r13, %rcx
    movq %r14, %rax
    sahf
    rcrl %cl, %ebx
    setc %r9b
    movzbl %r9b, %r9d
    xorq %rbx, %r10
    xorq %r9, %r10

    /* self-cl rcr %cl, %ecx with dirty upper 32 */
    movq %r13, %rcx
    movq $0xDEADBEEF00000000, %rax
    orq %rax, %rcx
    movq %r14, %rax
    sahf
    rcrl %cl, %ecx
    pushfq
    popq %r9
    andq $0x8d5, %r9
    xorq %rcx, %r10
    xorq %r9, %r10

    /* mem rcr & reg/mem rcl with all arithmetic flags checked */
    movq %r12, 16(%rsp)
    movq %r13, %rcx
    movq %r14, %rax
    sahf
    rcrl %cl, 16(%rsp)
    pushfq
    popq %r9
    andq $0x8d5, %r9
    xorq 16(%rsp), %r10
    xorq %r9, %r10

    movq %r12, %rbx
    movq %r13, %rcx
    movq %r14, %rax
    sahf
    rcll %cl, %ebx
    pushfq
    popq %r9
    andq $0x8d5, %r9
    xorq %rbx, %r10
    xorq %r9, %r10

    movq %r12, 24(%rsp)
    movq %r13, %rcx
    movq %r14, %rax
    sahf
    rcll %cl, 24(%rsp)
    setc %r9b
    movzbl %r9b, %r9d
    xorq 24(%rsp), %r10
    xorq %r9, %r10

    /* 2. 8/16-bit shifts & rotates by imm + rol16/ror16 by cl */
    movq %r12, %rbx
    movq %r14, %rax; sahf; rolw $1, %bx; pushfq; popq %r9; andq $0x801, %r9; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; rorw $7, %bx; pushfq; popq %r9; andq $0x801, %r9; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; rolw $16, %bx; pushfq; popq %r9; andq $0x801, %r9; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; rorw $17, %bx; pushfq; popq %r9; andq $0x801, %r9; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; shlw $9, %bx; pushfq; popq %r9; andq $0x8c5, %r9; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; sarw $5, %bx; pushfq; popq %r9; andq $0x8c5, %r9; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; rolb $3, %bl; pushfq; popq %r9; andq $0x801, %r9; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; rorb $9, %bl; pushfq; popq %r9; andq $0x801, %r9; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; shlb $7, %bl; pushfq; popq %r9; andq $0x8c5, %r9; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; sarb $9, %bl; pushfq; popq %r9; andq $0x8c5, %r9; xorq %rbx, %r10; xorq %r9, %r10

    movq %r13, %rcx
    movq %r14, %rax; sahf; rolw %cl, %bx; setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; rorw %cl, %bx; pushfq; popq %r9; andq $0x801, %r9; xorq %rbx, %r10; xorq %r9, %r10

    /* 3. MOVBE 16/32/64 loads & stores + dirty upper 32 zeroing */
    movq %r12, 32(%rsp)
    movq $0xDEADBEEF12345678, %rbx
    movbel 32(%rsp), %ebx
    xorq %rbx, %r10
    movbew 32(%rsp), %bx
    xorq %rbx, %r10
    movbeq %r12, 40(%rsp)
    movbeq 40(%rsp), %rax
    xorq %rax, %r10

    /* 4. test/cmp PF-only fast paths + setp/setnp + cmovp/cmovnp + jp/jnp across byte parity space */
    movl $0x00, %r8d
1:
    movq $0xA55A1200, %rax
    orq %r8, %rax
    testl %eax, %eax
    setp %r9b
    movzbl %r9b, %r9d
    testl $0xff, %eax
    setnp %r11b
    movzbl %r11b, %r11d
    shlq $1, %r11
    orq %r11, %r9
    movl $0x11111111, %ebx
    movl $0x22222222, %ecx
    testl %eax, %eax
    cmovpl %ecx, %ebx
    movl $0x33333333, %ecx
    testl $0x55, %eax
    cmovnpl %ecx, %ebx
    testl %eax, %eax
    jp 2f
    addq $7, %rbx
2:
    jnp 3f
    addq $13, %rbx
3:
    xorq %rbx, %r10
    xorq %r9, %r10
    incl %r8d
    cmpl $32, %r8d
    jb 1b

    /* 5. AVX2 vpsllvd/vpsrlvd/vpsravd/vpsllvq/vpsrlvq (128 & 256, aliasing d==vvvv, d==rm, mem) */
    vmovdqu (%r15), %ymm0
    vmovdqu 32(%r15), %ymm1
    vmovdqu 64(%r15), %ymm5
    vmovdqu %ymm0, %ymm8
    vmovdqu %ymm1, %ymm9
    vmovdqu %ymm5, %ymm11
    vpsllvd %ymm1, %ymm0, %ymm2
    vpsrlvd 32(%r15), %ymm0, %ymm3
    vpsravd %ymm9, %ymm8, %ymm8         /* unpinned d==vvvv >= 8 */
    vpsllvq %ymm11, %ymm8, %ymm10       /* unpinned all >= 8 */
    vpsrlvq %ymm5, %ymm2, %ymm2         /* pinned d==vvvv < 8 */
    vpsllvd %xmm1, %xmm0, %xmm4         /* 128-bit zeros ymm4 upper */
    vpsrlvq %xmm5, %xmm4, %xmm4
    vpxor %ymm3, %ymm2, %ymm2
    vpxor %ymm10, %ymm2, %ymm2
    vpxor %ymm4, %ymm2, %ymm2
    vmovdqu %ymm2, 64(%rsp)
    vzeroupper
    xorq 64(%rsp), %r10
    xorq 72(%rsp), %r10
    xorq 80(%rsp), %r10
    xorq 88(%rsp), %r10

    /* 6. Indirect call loop across 8 targets exercising L1 cache */
    leaq _iter11_ind_tbl(%rip), %r8
    xorl %r9d, %r9d
4:
    movl %r9d, %eax
    andl $7, %eax
    movq (%r8,%rax,8), %rax
    movq %r10, %rdi
    callq *%rax
    movq %rax, %r10
    incl %r9d
    cmpl $64, %r9d
    jb 4b

    movq %r10, %rax
    addq $128, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

.p2align 4
_iter11_t0: leaq 0x11(%rdi), %rax; ret
_iter11_t1: leaq 0x23(%rdi), %rax; ret
_iter11_t2: xorq $0x5a, %rdi; movq %rdi, %rax; ret
_iter11_t3: imulq $3, %rdi, %rax; ret
_iter11_t4: addq $0x101, %rdi; movq %rdi, %rax; ret
_iter11_t5: rolq $5, %rdi; movq %rdi, %rax; ret
_iter11_t6: subq $0x37, %rdi; movq %rdi, %rax; ret
_iter11_t7: xorq $0xa55a, %rdi; movq %rdi, %rax; ret
.p2align 3
_iter11_ind_tbl:
    .quad _iter11_t0, _iter11_t1, _iter11_t2, _iter11_t3
    .quad _iter11_t4, _iter11_t5, _iter11_t6, _iter11_t7

/* Iteration 12 tests:
 * rdi = val64, rsi = cl_val, rdx = init_flags, rcx = buf (256 bytes scratch)
 */
.globl _test_iter12_deopt_rcr_shifts_scasb
_test_iter12_deopt_rcr_shifts_scasb:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $64, %rsp
    movq %rdi, %r12
    movq %rsi, %r13
    movq %rdx, %r14
    movq %rcx, %r15
    xorq %r10, %r10

    /* 1. FlagDeopt ALU/INC/DEC before memop followed by flag killer (CF-preserving INC/DEC included) */
    movq %r12, (%rsp)
    movq %r12, 8(%rsp)
    movq %r12, %rbx
    movq $0x12345679, %rbp
    addl %ebp, %ebx             /* deopt candidate: ADD before memop, killed by cmp */
    movq 8(%rsp), %r8           /* memop in middle */
    cmpl $0, %r8d               /* killer */
    pushfq; popq %r9; andq $0x8d5, %r9; xorq %rbx, %r10; xorq %r9, %r10

    movq %r12, %rbx
    movq %r14, %rax; sahf
    incl %ebx                   /* deopt candidate: INC preserves CF! */
    movl %ebx, 16(%rsp)         /* memop in middle */
    addq $3, %rbp               /* killer (overwrites all F_ARITH) */
    pushfq; popq %r9; andq $0x8d5, %r9; xorq %rbx, %r10; xorq %r9, %r10

    movq %r12, %rbx
    movq %r14, %rax; sahf
    decl %ebx                   /* deopt candidate: DEC preserves CF */
    movq (%rsp), %r8            /* memop in middle */
    xorq $0x55, %r8             /* killer */
    pushfq; popq %r9; andq $0x8d5, %r9; xorq %r8, %r10; xorq %r9, %r10

    movq %r12, %rbx
    andq $0x00ff00ff, %rbx      /* deopt candidate: AND imm32 */
    movl %ebx, (%rsp)           /* memop in middle */
    xorq $0x77, %r8             /* killer */
    pushfq; popq %r9; andq $0x8d5, %r9; xorq %r8, %r10; xorq (%rsp), %r10; xorq %r9, %r10

    /* 2. rcr32 %cl (3-cycle parallel path: reg, %ecx self-alias, mem; OF-dead & OF-live) */
    movq %r12, %rbx
    movq %r13, %rcx
    movq %r14, %rax; sahf
    rcrl %cl, %ebx
    setc %r9b; movzbl %r9b, %r9d
    xorq %rbx, %r10; xorq %r9, %r10

    movq %r13, %rcx
    movq $0xCAFEBABE00000000, %rax
    orq %rax, %rcx
    movq %r14, %rax; sahf
    rcrl %cl, %ecx
    pushfq; popq %r9; andq $0x801, %r9; xorq %rcx, %r10; xorq %r9, %r10

    movq %r12, 24(%rsp)
    movq %r13, %rcx
    movq %r14, %rax; sahf
    rcrl %cl, 24(%rsp)
    setc %r9b; movzbl %r9b, %r9d
    xorq 24(%rsp), %r10; xorq %r9, %r10

    /* 3. Zero-rmif CF-only 8/16/32/64 shifts & rotates (imm & cl) */
    movq %r12, %rbx
    movq %r13, %rcx
    movq %r14, %rax; sahf; shlb $3, %bl;  setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; shrb $5, %bl;  setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; sarb $4, %bl;  setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; rolb $5, %bl;  setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; rorb $3, %bl;  setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; shlw $11, %bx; setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; shrw $13, %bx; setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; rolw $9, %bx;  setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; rorw $7, %bx;  setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; shlw %cl, %bx; setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; shrw %cl, %bx; setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; rolw %cl, %bx; setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; rorw %cl, %bx; setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; rorl %cl, %ebx; setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10
    movq %r14, %rax; sahf; shrq %cl, %rbx; setc %r9b; movzbl %r9b, %r9d; xorq %rbx, %r10; xorq %r9, %r10

    /* 4. REPNE SCASB SWAR across match positions, non-match, false-borrow edge bytes (0x80/0x81), DF=-1 */
    movq %r15, %rdi
    movl $137, %ecx
    movzbl %r13b, %eax
    cld
    repne scasb
    pushfq; popq %r9; andq $0x8d5, %r9
    subq %r15, %rdi
    xorq %rdi, %r10; xorq %rcx, %r10; xorq %r9, %r10

    /* reverse DF = -1 */
    leaq 120(%r15), %rdi
    movl $40, %ecx
    movzbl %r13b, %eax
    std
    repne scasb
    cld
    pushfq; popq %r9; andq $0x8d5, %r9
    subq %r15, %rdi
    xorq %rdi, %r10; xorq %rcx, %r10; xorq %r9, %r10

    movq %r10, %rax
    addq $64, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

/* Iteration 13: chained FDEOPT_CONST_EQ, MEMVAL INC+SSE, RMW run, emit_incdec CF passthrough, parallel rcr32 %cl */
.globl _test_iter13_deopt_v2_rmw_rcr
_test_iter13_deopt_v2_rmw_rcr:
    /* rdi=val64, rsi=cl_val, rdx=init_flags, rcx=buf (64B) */
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    subq $32, %rsp
    movq %rdi, %r12
    movq %rsi, %r13
    movq %rcx, %rbx
    xorq %r10, %r10

    /* 1. Chained cmpb+jne -> CONST_EQ -> testb+jne -> addq */
    movq %r12, (%rsp)
    movb (%rsp), %al
    cmpb %al, (%rsp)
    jne 1f
    movl $10, %r8d
    testb $0, (%rsp)
    jne 1f
    addl %r8d, %r8d
1:  pushfq; popq %r9; andq $0x8d5, %r9; xorq %r8, %r10; xorq %r9, %r10

    /* 2. MEMVAL incl [mem] + SSE cvttss2si + incl + same_addr RMW run */
    movl $0x40a00000, 8(%rsp)
    movq %rdx, %rax; sahf
    incl 8(%rsp)
    movss 8(%rsp), %xmm0
    cvttss2si %xmm0, %r8d
    incl 8(%rsp)
    addl $3, 8(%rsp)
    subl $1, 8(%rsp)
    xorl $0x5a, 8(%rsp)
    pushfq; popq %r9; andq $0x8d5, %r9
    xorq 8(%rsp), %r10; xorq %r8, %r10; xorq %r9, %r10

    /* 3. emit_incdec CF passthrough */
    movq %rdx, %rax; sahf
    movl %r12d, %r8d
    decl %r8d
    incl %r8d
    setc %r9b; movzbl %r9b, %r9d
    xorq %r8, %r10; xorq %r9, %r10

    /* 4. rcr32 %cl: CF-only loop + OF-live + reg=%ecx + mem (zero-written at cnt=0) */
    movq %r12, %r8
    movq %r13, %rcx
    movq %rdx, %rax; sahf
    rcrl %cl, %r8d
    rcrl %cl, %r8d
    setc %r9b; movzbl %r9b, %r9d
    xorq %r8, %r10; xorq %r9, %r10

    movq %r12, 16(%rsp)
    movq %r13, %rcx
    movq %rdx, %rax; sahf
    rcrl %cl, 16(%rsp)
    pushfq; popq %r9; andq $0x801, %r9
    xorq 16(%rsp), %r10; xorq %r9, %r10

    movq %r13, %rcx
    movq %rdx, %rax; sahf
    rcrl %cl, %ecx
    pushfq; popq %r9; andq $0x801, %r9
    xorq %rcx, %r10; xorq %r9, %r10

    /* 5. by_cl shifts/rotates/shd with cl==0 preserving all flags (OF,SF,ZF,AF,PF,CF) & cl!=0 rcl/rcr CF chain */
    xorl %ecx, %ecx
    movl $0x7fffffff, %r8d
    addl $1, %r8d /* OF=1 SF=1 AF=1 ZF=0 PF=1 CF=0 */
    shll %cl, %r8d
    shrl %cl, %r8d
    sarl %cl, %r8d
    roll %cl, %r8d
    rorl %cl, %r8d
    rcll %cl, %r8d
    rcrl %cl, %r8d
    shldl %cl, %r12d, %r8d
    shrdl %cl, %r12d, %r8d
    pushfq; popq %r9; andq $0x8d5, %r9
    xorq %r8, %r10; xorq %r9, %r10

    /* Nonzero/param cl: rcl/rcr carry chaining with dead OF, plus shld/shrd */
    movq %r12, %r8
    movq %r13, %rcx
    movq %rdx, %rax; sahf
    rcll %cl, %r8d
    rcrl %cl, %r8d
    rclq %cl, %r8
    rcrq %cl, %r8
    setc %r9b; movzbl %r9b, %r9d
    xorq %r8, %r10; xorq %r9, %r10

    movq %r12, %r8
    movq %r13, %rcx
    movq %rdx, %rax; sahf
    shldl %cl, %r12d, %r8d
    shrdl %cl, %r12d, %r8d
    setc %r9b; movzbl %r9b, %r9d
    xorq %r8, %r10; xorq %r9, %r10

    movq %r10, %rax
    addq $32, %rsp
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

/* Iteration 15: narrow 8/16 OR/XOR/AND imm, narrow 8/16 SHL/SHR imm, shld16 imm, shld32/shrd32 [mem],%cl, rcr32 %cl, pshufhw/pshuflw odd masks, add -imm; jb/jae */
.globl _test_iter15_narrow_shd_shuf_addjcc
_test_iter15_narrow_shd_shuf_addjcc:
    /* rdi=val64, rsi=cl_val, rdx=init_flags, rcx=buf (64B aligned) */
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    subq $24, %rsp
    movq %rdi, %r12
    movq %rdi, %rbp
    rorq $19, %rbp
    movq %rsi, %r13
    movq %rcx, %rbx
    xorq %r10, %r10

    /* 1. Narrow 8/16-bit OR/XOR/AND imm: full-flags, dead-flags, and partial-flags */
    movq %r12, %rax
    orb $0x81, %al
    pushfq; popq %r9; andq $0x8d5, %r9; xorq %rax, %r10; xorq %r9, %r10

    movq %r12, %rax
    xorb $0xa5, %al
    pushfq; popq %r9; andq $0x8d5, %r9; xorq %rax, %r10; xorq %r9, %r10

    movq %r12, %rax
    andb $0x7e, %al
    setz %r9b; setp %r14b; movzbl %r9b, %r9d; movzbl %r14b, %r14d
    xorq %rax, %r10; xorq %r9, %r10; xorq %r14, %r10

    movq %rbp, %rax
    orw $0x8003, %ax
    pushfq; popq %r9; andq $0x8d5, %r9; xorq %rax, %r10; xorq %r9, %r10

    movq %rbp, %rax
    xorw $0x5a5a, %ax
    sets %r9b; setc %r14b; movzbl %r9b, %r9d; movzbl %r14b, %r14d
    xorq %rax, %r10; xorq %r9, %r10; xorq %r14, %r10

    movq %rbp, %rax
    andw $0x0ff0, %ax
    xorq %rax, %r10

    /* 1b. Narrow 8/16-bit dead-flags OR/XOR/AND imm (verifies EOR/ORR/AND bitmask encodings and upper-bit preservation) */
    movq %r12, %rax
    xorb $0x01, %al
    xorq %rax, %r10
    movq %rbp, %rax
    xorb $0x80, %al
    xorq %rax, %r10
    movq %r12, %rax
    xorw $0x00ff, %ax
    xorq %rax, %r10
    movq %rbp, %rax
    orb $0x80, %al
    xorq %rax, %r10
    movq %r12, %rax
    orw $0x00ff, %ax
    xorq %rax, %r10
    movq %rbp, %rax
    andb $0x7f, %al
    xorq %rax, %r10
    movq %r12, %rax
    andb $0x00, %al
    xorq %rax, %r10

    /* 2. Narrow 8/16-bit SHL/SHR imm (cnt=1 OF+CF and cnt>1 CF/ZF/SF/PF + CF-only) */
    movq %r12, %r8
    shlb $1, %r8b
    pushfq; popq %r9; andq $0x8c5, %r9; xorq %r8, %r10; xorq %r9, %r10

    movq %r12, %r8
    shrb $1, %r8b
    pushfq; popq %r9; andq $0x8c5, %r9; xorq %r8, %r10; xorq %r9, %r10

    movq %r12, %r8
    shlb $3, %r8b
    setc %r9b; movzbl %r9b, %r9d; xorq %r8, %r10; xorq %r9, %r10

    movq %rbp, %r8
    shlw $1, %r8w
    pushfq; popq %r9; andq $0x8c5, %r9; xorq %r8, %r10; xorq %r9, %r10

    movq %rbp, %r8
    shrw $5, %r8w
    pushfq; popq %r9; andq $0x8c5, %r9; xorq %r8, %r10; xorq %r9, %r10

    movq %rbp, %r8
    shrw $7, %r8w
    setc %r9b; movzbl %r9b, %r9d; xorq %r8, %r10; xorq %r9, %r10

    /* 3. shld16 imm flags (CF-only and full flags) */
    movl %r12d, %r8d
    shldw $1, %bp, %r8w
    setc %r9b; movzbl %r9b, %r9d; xorq %r8, %r10; xorq %r9, %r10

    movl %r12d, %r8d
    shldw $5, %bp, %r8w
    setc %r9b; movzbl %r9b, %r9d; xorq %r8, %r10; xorq %r9, %r10

    movl %r12d, %r8d
    shldw $15, %bp, %r8w
    pushfq; popq %r9; andq $0xc5, %r9; xorq %r8, %r10; xorq %r9, %r10

    /* 4. shld32/shrd32 mem,%cl (full flags and CF-only) + rcr32 %cl */
    movl %r12d, (%rbx)
    movq %r13, %rcx
    movq %rdx, %rax; sahf
    shldl %cl, %ebp, (%rbx)
    pushfq; popq %r9; andq $0xc5, %r9
    movl (%rbx), %r8d; xorq %r8, %r10; xorq %r9, %r10

    movl %ebp, 4(%rbx)
    movq %r13, %rcx
    movq %rdx, %rax; sahf
    shrdl %cl, %r12d, 4(%rbx)
    pushfq; popq %r9; andq $0xc5, %r9
    movl 4(%rbx), %r8d; xorq %r8, %r10; xorq %r9, %r10

    movl %r12d, 8(%rbx)
    movq %r13, %rcx
    movq %rdx, %rax; sahf
    shldl %cl, %ebp, 8(%rbx)
    setc %r9b; movzbl %r9b, %r9d
    movl 8(%rbx), %r8d; xorq %r8, %r10; xorq %r9, %r10

    movl %ebp, %r8d
    movq %r13, %rcx
    movq %rdx, %rax; sahf
    rcrl %cl, %r8d
    pushfq; popq %r9; andq $0x801, %r9
    xorq %r8, %r10; xorq %r9, %r10

    /* 5. pshufhw / pshuflw odd masks (cross-reg and in-place) */
    movq %r12, (%rbx)
    movq %rbp, 8(%rbx)
    movdqu (%rbx), %xmm0
    pshufhw $0x27, %xmm0, %xmm1
    pshufhw $0x1b, %xmm1, %xmm1
    pshuflw $0xb1, %xmm1, %xmm2
    pshuflw $0x27, %xmm2, %xmm2
    pshufhw $0xe4, %xmm2, %xmm3
    pshufhw $0xb1, %xmm3, %xmm3
    paddq %xmm1, %xmm2
    pxor %xmm3, %xmm2
    movq %xmm2, %r9; xorq %r9, %r10
    pextrq $1, %xmm2, %r9; xorq %r9, %r10

    /* 6. add reg, -imm; jb/jae (32-bit and 64-bit fused carry branches) */
    movl %r12d, %r8d
    addl $-1, %r8d
    jb 1f
    xorq $0x1111, %r10
    jmp 2f
1:  xorq %r8, %r10
2:
    movq %rbp, %r8
    addq $-4096, %r8
    jae 3f
    xorq $0x2222, %r10
    jmp 4f
3:  xorq %r8, %r10
4:
    movl %r12d, %r8d
    addl $-8192, %r8d
    jae 5f
    xorq $0x3333, %r10
    jmp 6f
5:  xorq %r8, %r10
6:
    movq %r10, %rax
    addq $24, %rsp
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

/* Iteration 16: xor edx+div32/64, cdq/cqo+idiv32/64, const 64B rep movs/stos + overlaps, CSSC test+setp/cmovp */
.globl _test_iter16_div_rep_rcr_shd_parity
_test_iter16_div_rep_rcr_shd_parity:
    /* rdi=val64, rsi=div_or_cl, rdx=init_flags, rcx=buf (256B, 32B-aligned) */
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $40, %rsp
    movq %rdi, %r12
    movq %rsi, %r13
    movq %rdx, %r14
    movq %rcx, %r15
    xorq %r10, %r10

    /* 1. xor edx, edx; div32 & cltd; idiv32 (incl INT32_MIN / 1 & / -2 & live/dead edx) */
    movl %r13d, %ebx
    orl $3, %ebx
    movl %r12d, %eax
    xorl %edx, %edx
    divl %ebx
    xorq %rax, %r10; xorq %rdx, %r10

    movl $0x80000000, %eax
    movl $-2, %ebx
    cltd
    idivl %ebx
    xorq %rax, %r10; xorq %rdx, %r10

    movl %r12d, %eax
    cltd
    idivl %ebx
    movl $0x12345678, %edx
    xorq %rax, %r10; xorq %rdx, %r10

    /* xorq %rdx, %rdx; divq & cqto; idivq */
    movq %r13, %rbx
    orq $7, %rbx
    movq %r12, %rax
    xorq %rdx, %rdx
    divq %rbx
    xorq %rax, %r10; xorq %rdx, %r10

    movq $0x8000000000000000, %rax
    movq $-2, %rbx
    cqto
    idivq %rbx
    xorq %rax, %r10; xorq %rdx, %r10

    /* 2. Constant-count 64B / 40B / 20B REP STOS & REP MOVS + forward overlaps */
    leaq (%r15), %rdi
    xorl %eax, %eax
    movl $8, %ecx
    cld
    rep stosq
    movq (%r15), %rax; xorq %rax, %r10; xorq 56(%r15), %r10

    leaq 64(%r15), %rdi
    movq %r12, %rax
    movl $5, %ecx
    rep stosq
    xorq 64(%r15), %r10; xorq 96(%r15), %r10

    leaq 128(%r15), %rdi
    leaq 64(%r15), %rsi
    movl $10, %ecx
    rep movsl
    xorq 128(%r15), %r10; xorq 160(%r15), %r10

    /* overlap rdi = rsi + 4 and rdi = rsi + 16 with const rcx=8 movsl */
    leaq 132(%r15), %rdi
    leaq 128(%r15), %rsi
    movl $8, %ecx
    rep movsl
    xorq 132(%r15), %r10; xorq 160(%r15), %r10

    leaq 144(%r15), %rdi
    leaq 128(%r15), %rsi
    movl $8, %ecx
    rep movsl
    xorq 144(%r15), %r10; xorq 172(%r15), %r10

    /* 3. test+setp / setnp / cmovp / cmovnp (live & dead + dst==src alias + 8-bit) */
    movl %r12d, %eax
    testl %eax, %eax
    setp %r8b
    testl %eax, %eax
    setnp %r9b
    movzbl %r8b, %r8d
    movzbl %r9b, %r9d
    xorq %r8, %r10; xorq %r9, %r10

    movl %r12d, %eax
    testl %eax, %eax
    setp %al
    movzbl %al, %eax
    xorq %rax, %r10

    movl %r12d, %eax
    testb %al, %al
    setp %dl
    movzbl %dl, %edx
    xorq %rdx, %r10

    movl %r12d, %eax
    xorl $1, %eax
    movl $0x11111111, %r8d
    movl $0x22222222, %r9d
    cmovpl %r8d, %r9d
    cmovnpl %r9d, %r8d
    xorq %r8, %r10; xorq %r9, %r10

    /* 4. rcr32 %cl & shld32/shrd32 %cl extra cases with rm==ecx / dst==src */
    movq %r13, %rcx
    movq %r14, %rax; sahf
    movl %r12d, %r8d
    shldl %cl, %r8d, %r8d
    pushfq; popq %r9; andq $0x8d5, %r9; xorq %r8, %r10; xorq %r9, %r10

    movq %r13, %rcx
    movq %r14, %rax; sahf
    movl %r12d, %r8d
    shrdl %cl, %r12d, %ecx
    pushfq; popq %r9; andq $0x8d5, %r9; xorq %rcx, %r10; xorq %r9, %r10

    movq %r10, %rax
    addq $40, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

/* Iteration 16 regression: const-count REP STOS/MOVS >= 17 elems crossing 4K page boundary & std */
.globl _test_iter16_const_rep_page_cross
_test_iter16_const_rep_page_cross:
    /* rdi=dst, rsi=src, rdx=val, rcx=mode_and_back (bit 0: back, bits 1..3: op 0..6) */
    movq %rdx, %rax
    testq $1, %rcx
    jz 1f
    std
    jmp 2f
1:
    cld
2:
    shrq $1, %rcx
    cmpq $0, %rcx
    je 10f
    cmpq $1, %rcx
    je 11f
    cmpq $2, %rcx
    je 12f
    cmpq $3, %rcx
    je 13f
    cmpq $4, %rcx
    je 14f
    cmpq $5, %rcx
    je 15f
    movl $20, %ecx
    rep movsw
    jmp 99f
10:
    movl $32, %ecx
    rep stosb
    jmp 99f
11:
    movl $64, %ecx
    rep stosb
    jmp 99f
12:
    movl $20, %ecx
    rep stosw
    jmp 99f
13:
    movl $32, %ecx
    rep stosw
    jmp 99f
14:
    movl $32, %ecx
    rep movsb
    jmp 99f
15:
    movl $48, %ecx
    rep movsb
99:
    cld
    movq %rdi, %rax
    xorq %rsi, %rax
    xorq %rcx, %rax
    ret

/* Iteration 17: REPE CMPSB SWAR, backward const REP MOVS/STOS, BT+ADC $0, ENTER/LEAVE, CALLI/JMPI */
.globl _test_iter17_cmps_swar
_test_iter17_cmps_swar:
    /* rdi=dst, rsi=src, rdx=rcx_in, rcx=live_and_df (bit 0: std, bit 1: dead flags) */
    movq %rcx, %r8
    testq $1, %r8
    jz 1f
    std
    jmp 2f
1:
    cld
2:
    movq %rdx, %rcx
    movq $0x12345678, %rax
    addq $0, %rax /* set canonical initial flags before rcx==0 check */
    testq $2, %r8
    jnz 3f
    repe cmpsb
    pushfq
    popq %r9
    andq $0x8d5, %r9
    jmp 4f
3:
    repe cmpsb
    xorl %r9d, %r9d
4:
    cld
    movq %rdi, %rax
    xorq %rsi, %rax
    shlq $12, %rax
    xorq %rcx, %rax
    xorq %r9, %rax
    ret

.globl _test_iter17_bwd_const_rep
_test_iter17_bwd_const_rep:
    /* rdi=dst_end, rsi=src_end, rdx=val, rcx=op (0..13) */
    movq %rdx, %rax
    movq %rcx, %r8
    movq $0x55555555, %r9
    cmpq $1, %r9 /* seed CF=1, OF=0, ZF=0, etc. to ensure const REP preserves flags */
    std
    cmpq $0, %r8; je 10f
    cmpq $1, %r8; je 11f
    cmpq $2, %r8; je 12f
    cmpq $3, %r8; je 13f
    cmpq $4, %r8; je 14f
    cmpq $5, %r8; je 15f
    cmpq $6, %r8; je 16f
    cmpq $7, %r8; je 17f
    cmpq $8, %r8; je 18f
    cmpq $9, %r8; je 19f
    cmpq $10, %r8; je 20f
    cmpq $11, %r8; je 21f
    cmpq $12, %r8; je 22f
    movl $8, %ecx; rep stosq; jmp 99f
10: movl $2, %ecx; rep movsb; jmp 99f
11: movl $7, %ecx; rep movsb; jmp 99f
12: movl $16, %ecx; rep movsb; jmp 99f
13: movl $23, %ecx; rep movsb; jmp 99f
14: movl $48, %ecx; rep movsb; jmp 99f
15: movl $64, %ecx; rep movsb; jmp 99f
16: movl $7, %ecx; rep movsw; jmp 99f
17: movl $20, %ecx; rep movsw; jmp 99f
18: movl $8, %ecx; rep movsl; jmp 99f
19: movl $16, %ecx; rep movsl; jmp 99f
20: movl $8, %ecx; rep movsq; jmp 99f
21: movl $16, %ecx; rep stosb; jmp 99f
22: movl $23, %ecx; rep stosb; jmp 99f
99:
    pushfq
    popq %r9
    andq $0x8d5, %r9
    cld
    movq %rdi, %rax
    xorq %rsi, %rax
    shlq $8, %rax
    xorq %rcx, %rax
    xorq %r9, %rax
    ret

.p2align 4
_i17_ind_t0:
    leaq 3(%rax,%rax,2), %rax
    ret
.p2align 4
_i17_ind_t1:
    xorq $0x5a5a5a5a, %rax
    ret
.p2align 4
_i17_ind_t2:
    addq $0x1234567, %rax
    ret

.globl _test_iter17_bt_adc_enter_ind
_test_iter17_bt_adc_enter_ind:
    /* rdi=val64, rsi=bit_idx_signed, rdx=acc0, rcx=mem8_arr (16x8B, base=buf+64) */
    pushq %rbx
    pushq %rbp
    enter $32, $0
    movq %rdi, -16(%rbp)
    movq %rdi, %r8
    movq %rsi, %r9
    movq %rdx, %r10
    movq %rcx, %r11

    /* BT reg, imm + ADC $0 (32b & 64b) */
    btl $0, %r8d; adcl $0, %r10d
    btl $31, %r8d; adcl $0, %r10d
    btq $63, %r8; adcq $0, %r10
    /* BT reg, reg + ADC $0 (32b & 64b, dst aliases src!) */
    movq %r10, %rax
    btl %r9d, %r8d; adcl $0, %r8d
    btq %r9, %rax; adcq $0, %rax
    xorq %r8, %r10; xorq %rax, %r10
    /* BT mem, imm + ADC $0 (32b & 64b) */
    btl $17, (%r11); adcl $0, %r10d
    btq $45, 8(%r11); adcq $0, %r10
    /* BT mem, reg (signed negative & positive bit offsets!) + ADC $0 */
    btl %r9d, (%r11); adcl $0, %r10d
    btq %r9, (%r11); adcq $0, %r10

    /* Indirect CALL & JMP chain across multiple targets (with arithmetic flags preserved) */
    leaq _i17_ind_t0(%rip), %rax
    movq %rax, -32(%rbp)
    leaq _i17_ind_t1(%rip), %rax
    movq %rax, -24(%rbp)
    leaq _i17_ind_t2(%rip), %rax
    movq %rax, -8(%rbp)
    movq %r10, %rax
    movl $4, %ebx
1:
    movq -32(%rbp), %rcx
    call *%rcx
    call *-24(%rbp)
    call *-8(%rbp)
    decl %ebx
    jnz 1b
    /* JMP *[mem] returning via target's ret */
    movq %rax, %rdi
    leaq 2f(%rip), %r8
    pushq %r8
    jmp *-24(%rbp)
2:
    xorq %rdi, %rax
    leave
    popq %rbp
    popq %rbx
    ret

/* Iteration 18: LAHF/SAHF, RCL32/RCR32 %cl, SHLD32/SHRD32 %cl & 64b CF-only, SHL8/16 $1,
 * forward REP MOVSB RLE (const>=16 & dyn 8..63), parity JCC/SETCC/CMOVcc (w/ NZCV preserve), CDQ, XGETBV, LEAVE */
.globl _test_iter18_codegen
_test_iter18_codegen:
    /* rdi=val64, rsi=cl_val, rdx=ah_bits, rcx=page_buf (8192B), r8=double_a, r9=double_b */
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rdi, %r12
    movq %rsi, %r13
    movq %rdx, %r14
    movq %rcx, %r15
    xorq %r10, %r10

    /* 1. LAHF / SAHF: preserve OF, load SF/ZF/AF/PF/CF from AH, preserve rest of RAX */
    /* Test both initial OF=0 and OF=1 */
    movl $0x7fffffff, %eax
    addl $0, %eax              /* OF=0 */
    movabsq $0x1122334455660077, %rax
    movl %r14d, %ecx
    movb %cl, %ah              /* target AH bits into bits 15:8, preserve other bytes */
    sahf
    pushfq
    popq %r8
    andq $0x8d5, %r8
    xorq %r8, %r10
    xorq %rax, %r10            /* verify non-AH bytes of RAX intact */
    lahf
    xorq %rax, %r10            /* verify bit1=1, bit3=0, bit5=0, flags match */

    movl $0x7fffffff, %eax
    addl $1, %eax              /* OF=1 */
    movabsq $0x99887766554400aa, %rax
    movl %r14d, %ecx
    movb %cl, %ah
    sahf
    pushfq
    popq %r8
    andq $0x8d5, %r8
    xorq %r8, %r10
    lahf
    xorq %rax, %r10

    /* 2. RCR32 / RCL32 by CL (branchless CF-only & live-OF paths, reg & mem) */
    leaq 256(%r15), %r11       /* scratch aligned stack/mem slot */
    movq %r13, %rcx
    movq %r14, %rax; sahf
    movl %r12d, %eax
    rcrl %cl, %eax
    movq $0, %r8
    adcq $0, %r8               /* CF-only path: !left && !(live & F_V) */
    xorq %rax, %r10
    shlq $1, %r8
    xorq %r8, %r10

    movq %r13, %rcx
    movq %r14, %rax; sahf
    movl %r12d, %eax
    rcll %cl, %eax
    movq $0, %r8
    adcq $0, %r8
    xorq %rax, %r10
    xorq %r8, %r10

    /* RCR32 / RCL32 mem with full defined flags (mask OF if (cl & 31) > 1) */
    movl %r12d, (%r11)
    movq %r13, %rcx
    movq %r14, %rax; sahf
    rcrl %cl, (%r11)
    pushfq; popq %r9
    movl %r13d, %edx
    andl $31, %edx
    movq $0x8d5, %r8
    cmpl $1, %edx
    jbe 1f
    movq $0x0d5, %r8
1:
    andq %r8, %r9
    xorq %r9, %r10
    movl (%r11), %eax
    xorq %rax, %r10

    movl %r12d, 4(%r11)
    movq %r13, %rcx
    movq %r14, %rax; sahf
    rcll %cl, 4(%r11)
    pushfq; popq %r9
    andq %r8, %r9
    xorq %r9, %r10
    movl 4(%r11), %eax
    xorq %rax, %r10

    /* 3. SHLD32 / SHRD32 by CL (reg & mem) + SHLD64/SHRD64 imm CF-only */
    movl %r12d, %eax
    movl $0xA55A1234, %edx
    movq %r13, %rcx
    shldl %cl, %edx, %eax
    pushfq; popq %r9
    movq $0x0d5, %r8
    andl $31, %ecx
    cmpl $1, %ecx
    ja 2f
    movq $0x8d5, %r8
    testl %ecx, %ecx
    jz 2f                      /* cnt==0 leaves all flags as caller had, test only when nonzero */
    andq %r8, %r9
    xorq %r9, %r10
    jmp 3f
2:
    andq $0x0d5, %r9
    testl %ecx, %ecx
    jz 3f
    xorq %r9, %r10
3:
    xorq %rax, %r10

    movl %r12d, 8(%r11)
    movl $0x3C69F00D, %edx
    movq %r13, %rcx
    shrdl %cl, %edx, 8(%r11)
    pushfq; popq %r9
    andl $31, %ecx
    testl %ecx, %ecx
    jz 4f
    movq $0x0d5, %r8
    cmpl $1, %ecx
    jne 5f
    movq $0x8d5, %r8
5:
    andq %r8, %r9
    xorq %r9, %r10
4:
    movl 8(%r11), %eax
    xorq %rax, %r10

    /* SHLD64 / SHRD64 imm CF-only */
    movq %r12, %rax
    movabsq $0x55AA33CC11224488, %rdx
    shldq $17, %rdx, %rax
    movq $7, %r8
    adcq $0, %r8
    xorq %rax, %r10
    xorq %r8, %r10

    movq %r12, %rax
    shrdq $1, %rdx, %rax
    movq $3, %r8
    adcq $0, %r8
    xorq %rax, %r10
    xorq %r8, %r10

    /* 4. Narrow SHL8 $1 / SHL16 $1 (reg & mem) */
    movl %r12d, %eax
    shlb $1, %al
    pushfq; popq %r9; andq $0x8c5, %r9
    movzbl %al, %edx
    xorq %rdx, %r10; xorq %r9, %r10

    movb %r12b, 16(%r11)
    shlb $1, 16(%r11)
    pushfq; popq %r9; andq $0x8c5, %r9
    movzbl 16(%r11), %edx
    xorq %rdx, %r10; xorq %r9, %r10

    movl %r12d, %eax
    shlw $1, %ax
    pushfq; popq %r9; andq $0x8c5, %r9
    movzwl %ax, %edx
    xorq %rdx, %r10; xorq %r9, %r10

    movw %r12w, 18(%r11)
    shlw $1, 18(%r11)
    pushfq; popq %r9; andq $0x8c5, %r9
    movzwl 18(%r11), %edx
    xorq %rdx, %r10; xorq %r9, %r10

    /* 5. CDQ, XGETBV (const ecx=0 & non-const), ENTER/LEAVE */
    movl %r12d, %eax
    cdq
    xorq %rax, %r10
    xorq %rdx, %r10

    xorl %ecx, %ecx
    xgetbv
    andl $7, %eax
    xorq %rax, %r10
    xorq %rdx, %r10

    movl $1, %ecx
    decl %ecx                  /* non-const zero at decode */
    xgetbv
    andl $7, %eax
    xorq %rax, %r10
    xorq %rdx, %r10

    enter $32, $0
    movq %r12, -8(%rbp)
    xorq -8(%rbp), %r10
    leave

    movq %r10, %rax
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

/* Parity JCC / SETCC / CMOVcc with NZCV preservation across JP/JNP */
.globl _test_iter18_parity
_test_iter18_parity:
    /* rdi=val, xmm0=a, xmm1=b */
    xorq %rax, %rax
    movl %edi, %ecx
    testb %cl, %cl
    setp %r8b
    movl %edi, %ecx
    testb %cl, %cl
    setnp %r9b
    movl %edi, %ecx
    testl %ecx, %ecx
    setp %r10b
    movzbl %r8b, %eax
    shlq $1, %rax
    movzbl %r9b, %edx
    orq %rdx, %rax
    shlq $1, %rax
    movzbl %r10b, %edx
    orq %rdx, %rax

    /* Test CMOVP/CMOVNP 32-bit zero-ext (even when false) & 64-bit reg+mem */
    subq $16, %rsp
    movabsq $0xDEAD000012345678, %rdx
    movq %rdx, (%rsp)
    movl %edi, %ecx
    testl %ecx, %ecx
    movabsq $0x1111111122222222, %r8
    cmovpl %edx, %r8d          /* if false, upper 32 bits of r8 MUST still be zeroed! */
    shlq $32, %rax
    xorq %r8, %rax
    movl %edi, %ecx
    testl %ecx, %ecx
    movabsq $0x3333333344444444, %r8
    cmovnpl (%rsp), %r8d
    xorq %r8, %rax

    /* Critical: ucomisd + jp/jnp + je preserving NZCV across JP/JNP! */
    xorq %r9, %r9
    ucomisd %xmm1, %xmm0
    jp 10f
    je 11f
    ja 12f
    movq $1, %r9
    jmp 19f
10: movq $2, %r9
    jmp 19f
11: movq $3, %r9
    jmp 19f
12: movq $4, %r9
19:
    /* Also test JNP with NZCV preserved (ZF/CF) */
    movl $0x50, %ecx
    cmpb %dil, %cl
    jnp 20f
    je 21f
    jb 22f
    orq $0x100, %r9
    jmp 29f
20: je 23f
    orq $0x200, %r9
    jmp 29f
21: orq $0x300, %r9
    jmp 29f
22: orq $0x400, %r9
    jmp 29f
23: orq $0x500, %r9
29:
    addq $16, %rsp
    xorq %r9, %rax
    ret

/* Forward REP MOVSB RLE: const >= 16 and dynamic 0..64, plus rdi-rsi == 0, 2, and DF=1 */
.globl _test_iter18_rep_rle
_test_iter18_rep_rle:
    /* rdi=base_ptr, rsi=fill_byte, rdx=count, rcx=mode (0=dyn +1, 1=const16, 2=const31, 3=const48, 4=const64, 5=diff+2, 6=diff0, 7=std+1) */
    movb %sil, (%rdi)
    cmpq $7, %rcx
    je 70f
    cld
    cmpq $0, %rcx; je 10f
    cmpq $1, %rcx; je 20f
    cmpq $2, %rcx; je 30f
    cmpq $3, %rcx; je 40f
    cmpq $4, %rcx; je 50f
    cmpq $5, %rcx; je 60f
    /* mode 6: rdi == rsi */
    movq %rdi, %rsi
    movq %rdx, %rcx
    rep movsb
    jmp 99f
10: /* mode 0: dyn rdi = rsi + 1 */
    movq %rdi, %rsi
    incq %rdi
    movq %rdx, %rcx
    rep movsb
    jmp 99f
20: /* mode 1: const 16, rdi = rsi + 1 */
    movq %rdi, %rsi
    incq %rdi
    movl $16, %ecx
    rep movsb
    jmp 99f
30: /* mode 2: const 31, rdi = rsi + 1 */
    movq %rdi, %rsi
    incq %rdi
    movl $31, %ecx
    rep movsb
    jmp 99f
40: /* mode 3: const 48, rdi = rsi + 1 */
    movq %rdi, %rsi
    incq %rdi
    movl $48, %ecx
    rep movsb
    jmp 99f
50: /* mode 4: const 64, rdi = rsi + 1 */
    movq %rdi, %rsi
    incq %rdi
    movl $64, %ecx
    rep movsb
    jmp 99f
60: /* mode 5: rdi = rsi + 2 (must NOT fill with 1-byte repeat!) */
    movq %rdi, %rsi
    addq $2, %rdi
    movq %rdx, %rcx
    rep movsb
    jmp 99f
70: /* mode 7: DF=1 std with dyn count */
    std
    movq %rdi, %rsi
    decq %rdi
    movq %rdx, %rcx
    rep movsb
    cld
99:
    movq %rdi, %rax
    xorq %rsi, %rax
    shlq $16, %rax
    xorq %rcx, %rax
    ret

/* Iteration 19:
 * 19A: peeled-loop backedge cmp+jcc cold-exit flive materialization (1-iter & multi-iter)
 * 19B: fldt+fstpt m80 (normal, +-0, denormal, +-Inf, QNaN/SNaN, cross-4K store, full-stack fallback)
 * 19C: rcr32/rcr64 %cl (reg, self-cl, mem; cl in 0..65; OF-dead & OF-live)
 * 19D: same-addr RMW (shlw+setc/setnc+orw/addw, shldl/shldq %cl + or/add, negative cl==0 case)
 * 19E: OP_SHD+setc/setnc fusion, cmp/test+jp/jnp, idiv32/64 (-1 & non--1), div8/16, lock cmpxchg16b, enter+leave, pshufd/shufps 0xD8
 * rdi=val64, rsi=cl_or_div, rdx=init_flags, rcx=buf (8192B aligned scratch page pair)
 */
.globl _test_iter19_all
_test_iter19_all:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $96, %rsp
    movq %rdi, %r12
    movq %rsi, %r13
    movq %rdx, %r14
    movq %rcx, %r15
    xorq %r10, %r10

    /* 19A: peeled loop backedge cmp+jcc with flive needed after exit */
    movl %r13d, %ecx
    andl $3, %ecx
    incl %ecx
    xorl %ebx, %ebx
    .p2align 4
1:
    addq $17, %rbx
    decl %ecx
    cmpl $0, %ecx
    jne 1b
    pushfq; popq %r9; andq $0x8d5, %r9
    xorq %rbx, %r10; xorq %r9, %r10

    /* 19B: fldt+fstpt m80 from [r15+0].. to [r15+4086..4095] & normal/zero/edge, plus 8-deep stack */
    movq %r15, %rax
    movq %r12, (%rax)
    movw $0x3FFF, 8(%rax)
    fldt (%rax)
    fstpt 4086(%rax)
    fldt (%rax)
    fstpt 4087(%rax)
    fldt (%rax)
    fstpt 4095(%rax)
    xorq 4086(%rax), %r10; xorq 4087(%rax), %r10; xorq 4095(%rax), %r10
    movzwq 4103(%rax), %r8; xorq %r8, %r10

    /* +-0.0 */
    movq $0, 16(%rax)
    movw $0x8000, 24(%rax)
    fldt 16(%rax)
    fstpt 32(%rax)
    xorq 32(%rax), %r10
    movzwq 40(%rax), %r8; xorq %r8, %r10

    /* full stack (#IS fallback check: push 7 valid items, leaving 1 slot, then fldt+fstpt works, then 8 items -> #IS) */
    fld1; fld1; fld1; fld1; fld1; fld1; fld1
    fldt (%rax)
    fstpt 48(%rax)
    fld1
    fldt (%rax)
    fstpt 64(%rax)
    fninit
    xorq 48(%rax), %r10; xorq 64(%rax), %r10

    /* 19C: rcr32 / rcr64 by %cl (reg, self-cl, mem; OF dead & live) */
    movq %r12, %rbx
    movq %r13, %rcx
    movq %r14, %rax; sahf
    rcrl %cl, %ebx
    rcrq %cl, %rbx
    setc %r9b; movzbl %r9b, %r9d
    xorq %rbx, %r10; xorq %r9, %r10

    movq %r12, 80(%r15)
    movq %r13, %rcx
    movq %r14, %rax; sahf
    rcrq %cl, 80(%r15)
    pushfq; popq %r9; andq $0x801, %r9
    xorq 80(%r15), %r10; xorq %r9, %r10

    movq %r13, %rcx
    movq %r14, %rax; sahf
    rcrq %cl, %rcx
    pushfq; popq %r9; andq $0x801, %r9
    xorq %rcx, %r10; xorq %r9, %r10

    /* 19D: same-addr sz=2 shl/shr+setc/setnc+or/add & sz=4/8 shld %cl + or/add */
    movw %r12w, 96(%r15)
    movq %r14, %rax; sahf
    shlw $1, 96(%r15)
    setc %r8b
    orw $0x4001, 96(%r15)
    movzwl 96(%r15), %r9d
    movzbl %r8b, %r8d
    xorq %r9, %r10; xorq %r8, %r10

    shrw $3, 96(%r15)
    setnc %r8b
    addw $0x123, 96(%r15)
    pushfq; popq %r9; andq $0x8d5, %r9
    movzwl 96(%r15), %eax; xorq %rax, %r10
    movzbl %r8b, %r8d; xorq %r8, %r10; xorq %r9, %r10

    movl %r12d, 100(%r15)
    movq %r12, %rbx
    movq %r13, %rcx
    shldl %cl, %ebx, 100(%r15)
    orl $1, 100(%r15)
    movl 100(%r15), %eax; xorq %rax, %r10

    /* shldl %cl then incl: cl==0 must preserve prior CF! */
    movq %r12, 104(%r15)
    movq %r13, %rcx
    movq %r14, %rax; sahf
    shldl %cl, %ebx, 104(%r15)
    incl 104(%r15)
    setc %r8b; movzbl %r8b, %r8d
    xorq 104(%r15), %r10; xorq %r8, %r10

    /* 19E.1: OP_SHD $imm + setc/setnc (in-place, alias dst, mem) */
    movq %r12, %rax
    movq %r12, %rbx; rorq $13, %rbx
    shldq $7, %rbx, %rax
    setc %r8b
    orq $1, %rax
    movzbl %r8b, %r8d; xorq %rax, %r10; xorq %r8, %r10

    movq %r12, %rax
    shrdq $1, %rbx, %rax
    setnc %al
    orl $0, %r8d
    movzbl %al, %eax; xorq %rax, %r10

    movl %r12d, 112(%r15)
    shldl $9, %ebx, 112(%r15)
    setc %r8b; movzbl %r8b, %r8d
    xorl 112(%r15), %r8d
    xorq %r8, %r10

    /* 19E.2: cmp/test + jp/jnp & cmp F_P-only */
    cmpl %ebx, %r12d
    jp 2f
    addq $0x101, %r10
2:
    cmpl $-17, %r12d
    jnp 3f
    addq $0x203, %r10
3:
    testl %r12d, %r12d
    jp 4f
    xorq $0x333, %r10
4:
    cmpl $0x1234, %r12d
    setp %r8b; movzbl %r8b, %r8d
    xorq %r8, %r10

    /* 19E.3: idiv32/64 (divisor=-1 non-INT_MIN, INT_MIN/-2, div8, idiv8, div16, idiv16) */
    movl %r12d, %eax
    orl $1, %eax
    andl $0x0fffffff, %eax
    movl $-1, %ebx
    cltd
    idivl %ebx
    xorq %rax, %r10; xorq %rdx, %r10

    movq %r12, %rax
    movabsq $0x7fffffffffffffff, %rbx
    andq %rbx, %rax
    movq $-1, %rbx
    cqto
    idivq %rbx
    xorq %rax, %r10; xorq %rdx, %r10

    movw $1000, %ax
    movb %r13b, %bl
    orb $0x11, %bl
    divb %bl
    xorq %rax, %r10

    movw $-500, %ax
    movb $7, %bl
    idivb %bl
    xorq %rax, %r10

    movl $50000, %eax
    xorl %edx, %edx
    movw $97, %bx
    divw %bx
    xorq %rax, %r10; xorq %rdx, %r10

    movw $-5000, %ax
    cwd
    movw $-97, %bx
    idivw %bx
    xorq %rax, %r10; xorq %rdx, %r10

    /* 19E.4: aligned lock cmpxchg16b in peeled loop (ZF-only & mismatch writeback) */
    movq %r12, 128(%r15)
    movq %rbx, 136(%r15)
    movq $0x1111222233334444, %rbx
    movq $0x5555666677778888, %rcx
    movl $2, %ebp
    .p2align 4
5:
    movq 128(%r15), %rax
    movq 136(%r15), %rdx
    lock cmpxchg16b 128(%r15)
    jne 6f
    decq %rbx
    decl %ebp
    jnz 5b
6:
    xorq 128(%r15), %r10; xorq 136(%r15), %r10

    /* 19E.5: enter + leave */
    movq $0x778899aabbccddee, %rax
    enter $32, $0
    movq %rax, (%rsp)
    xorq (%rsp), %r10
    leave
    xorq %rbp, %r10

    /* 19E.6: pshufd $0xD8 & shufps $0xD8 */
    movdqu (%r15), %xmm0
    pshufd $0xD8, %xmm0, %xmm1
    shufps $0xD8, %xmm1, %xmm1
    paddq %xmm1, %xmm0
    movq %xmm0, %rax; xorq %rax, %r10
    pextrq $1, %xmm0, %rax; xorq %rax, %r10

    movq %r10, %rax
    addq $96, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

/* ---- Iteration 20: shuffle32 0xC9/0xE8, reg-only AES chain (enc+dec, 1 & 2 lanes), branchless lock cmpxchg/16b, stack-run OOL + page-cross, repeated xgetbv ---- */
.globl _test_iter20_all
.p2align 4
_test_iter20_all:
    /* rdi=val64, rsi=buf (aligned 32, >=256B), rdx=page_stack_mid (page boundary) */
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $64, %rsp
    movq %rdi, %r12
    movq %rsi, %r15
    movq %rdx, %r14
    xorq %r10, %r10

    /* 20E.1: shuffle32 0xC9 & 0xE8 (in-place and separate dst) */
    movdqu (%r15), %xmm0
    pshufd $0xC9, %xmm0, %xmm1
    shufps $0xC9, %xmm1, %xmm1
    pshufd $0xE8, %xmm0, %xmm2
    shufps $0xE8, %xmm2, %xmm2
    paddd %xmm1, %xmm2
    paddq %xmm2, %xmm0
    movq %xmm0, %rax; xorq %rax, %r10
    pextrq $1, %xmm0, %rax; xorq %rax, %r10

    /* 20E.2: back-to-back reg-only AES chains without leading pxor (1-lane & 2-lane, enc & dec) */
    movdqu (%r15), %xmm0
    movdqu 16(%r15), %xmm1
    movdqu 32(%r15), %xmm4
    movdqu 48(%r15), %xmm5
    movdqu 64(%r15), %xmm6
    movdqu 80(%r15), %xmm7
    aesenc %xmm4, %xmm0
    aesenc %xmm5, %xmm0
    aesenclast %xmm6, %xmm0
    aesdec %xmm5, %xmm0
    aesdeclast %xmm7, %xmm0
    /* 2-lane interleaved */
    aesenc %xmm4, %xmm0
    aesenc %xmm5, %xmm1
    aesenclast %xmm6, %xmm0
    aesenclast %xmm7, %xmm1
    paddq %xmm1, %xmm0
    movq %xmm0, %rax; xorq %rax, %r10
    pextrq $1, %xmm0, %rax; xorq %rax, %r10

    /* 20D.1: lock cmpxchg 64-bit & 32-bit (hit & miss, live & dead flags, dirty upper 32 of RAX on 32-bit hit vs miss) */
    movq %r12, 96(%r15)
    movq %r12, %rax
    leaq 0x12345(%r12), %rbx
    lock cmpxchgq %rbx, 96(%r15) /* hit, dead flags */
    xorq %rax, %r10
    xorq 96(%r15), %r10

    movq %r12, %rax
    lock cmpxchgq %r12, 96(%r15) /* miss, live ZF (Rosetta only computes ZF on cmpxchg) */
    setz %r8b
    movzbl %r8b, %r8d
    xorq %rax, %r10; xorq %r8, %r10

    movl $0x11223344, 104(%r15)
    movl $0x11223344, %eax
    movl $0x55667788, %ebx
    lock cmpxchgl %ebx, 104(%r15) /* 32-bit hit, dead flags (clean upper32 for Rosetta comparison) */
    xorq %rax, %r10
    xorl 104(%r15), %r10d

    movabsq $0xCAFEBABE00000001, %rax
    lock cmpxchgl %r12d, 104(%r15) /* 32-bit miss, dead flags: rax MUST be zero-extended to 0x55667788 */
    xorq %rax, %r10

    movl $0x55667788, %eax
    movl $0x99aabbcc, %ebx
    lock cmpxchgl %ebx, 104(%r15) /* 32-bit hit, live ZF (clean upper32 for Rosetta comparison) */
    setz %r8b
    movzbl %r8b, %r8d
    xorq %rax, %r10; xorq %r8, %r10

    /* 20D.2: lock cmpxchg16b hit & miss with dead ZF and live ZF */
    movq %r12, 128(%r15)
    movabsq $0x0102030405060708, %rdx
    movq %rdx, 136(%r15)
    movq %r12, %rax
    movq $0x1111222233334444, %rbx
    movq $0x5555666677778888, %rcx
    lock cmpxchg16b 128(%r15) /* hit, dead ZF */
    xorq 128(%r15), %r10; xorq 136(%r15), %r10

    movq $0xdead, %rax
    movq $0xbeef, %rdx
    lock cmpxchg16b 128(%r15) /* miss, live ZF */
    setz %r8b; movzbl %r8b, %r8d
    xorq %rax, %r10; xorq %rdx, %r10; xorq %r8, %r10

    /* 20C: push/mov rbp,rsp/push*4 + pop*4 same-page AND page-boundary-crossing slow path */
    movq %rsp, %r13
    movabsq $0x2222333344445555, %rcx
    /* Same-page stack run */
    pushq %rbx
    movq %rsp, %r8
    pushq %rcx
    pushq %r12
    pushq %r15
    subq %rsp, %r8
    xorq %r8, %r10
    popq %r9
    popq %rcx
    popq %rbx
    popq %r8
    xorq %r9, %r10; xorq %r8, %r10

    /* Exact page-boundary crossing push (rsp = page_mid + 16, pushes 32 bytes across boundary) and pop (rsp = page_mid - 16, pops 32 bytes) */
    leaq 16(%r14), %rsp
    pushq %r12
    movq %rsp, %r8
    pushq %rbx
    pushq %rcx
    pushq %r15
    xorq -24(%r8), %r10
    leaq -16(%r14), %rsp
    popq %r8
    popq %r9
    popq %rcx
    popq %rbx
    xorq %r8, %r10; xorq %r9, %r10; xorq %rcx, %r10; xorq %rbx, %r10
    movq %r13, %rsp

    /* 20F: repeated xgetbv in same straight-line block */
    xorl %ecx, %ecx
    xgetbv
    xorq %rax, %r10; xorq %rdx, %r10
    xorl %ecx, %ecx
    xgetbv
    xorq %rax, %r10; xorq %rdx, %r10

    movq %r10, %rax
    addq $64, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

/* Separate entry exercising fldt+fstpt m80 on edge encodings (normals, +-0, denorm, Inf, SNaN, QNaN) */
.globl _test_iter19_fld_fstp_m80
_test_iter19_fld_fstp_m80:
    /* rdi=src10, rsi=dst10 */
    fldt (%rdi)
    fstpt (%rsi)
    fnstsw %ax
    movzwl %ax, %eax
    fninit
    ret

/* Verify Intel SDM upper-32 RAX preservation on 32-bit lock cmpxchgl HIT and full NZCV on cmpxchgq MISS (engine-only oracle check) */
.globl _test_iter20_cmpxchg32_hi32
_test_iter20_cmpxchg32_hi32:
    /* rdi=mem4, rsi=out_quad[3] */
    movl $0x11223344, (%rdi)
    movabsq $0xDEADBEEF11223344, %rax
    movl $0x55667788, %ecx
    lock cmpxchgl %ecx, (%rdi) /* dead flags */
    movq %rax, (%rsi)

    movabsq $0xFEEDFACE55667788, %rax
    movl $0x99AABBCC, %ecx
    lock cmpxchgl %ecx, (%rdi) /* live flags */
    setz %r8b
    setc %r9b
    movzbl %r8b, %r8d
    movzbl %r9b, %r9d
    movq %rax, 8(%rsi)
    shlq $1, %r9
    orq %r9, %r8

    /* 64-bit miss NZCV: mem=0x123456789abe0235, rax=0x123456789abcdef0 -> rax < mem -> ZF=0, CF=1, SF=1, OF=0 */
    movabsq $0x123456789abe0235, %rcx
    movq %rcx, 16(%rsi)
    movabsq $0x123456789abcdef0, %rax
    lock cmpxchgq %rax, 16(%rsi)
    setz %al; setc %cl; sets %dl; seto %sil
    movzbl %al, %eax; shlq $4, %rax; orq %rax, %r8
    movzbl %cl, %ecx; shlq $5, %rcx; orq %rcx, %r8
    movzbl %dl, %edx; shlq $6, %rdx; orq %rdx, %r8
    movzbl %sil, %esi; shlq $7, %rsi; orq %rsi, %r8
    movq %r8, %rax
    ret

/* ---- Iteration 21: odd-len STL stack-run + tbnz OOL (live flags), movss/movsd hi-zero CVTT*2SI, cmpxchg hit/miss ---- */
.globl _test_iter21_all
.p2align 4
_test_iter21_all:
    /* rdi=f32ptr, rsi=f64ptr, rdx=mem64_ptr, rcx=page_stack_mid */
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $16, %rsp

    /* Test 1: odd-length push/pop (nregs=5 & 7) with mov rbp,rsp and live CF across tbnz OOL */
    movq %rsp, 32(%rcx)
    movq %rcx, %rsp
    movabsq $0x1111222233334444, %rbx
    movabsq $0x2222333344445555, %rbp
    movabsq $0x3333444455556666, %r12
    movabsq $0x4444555566667777, %r13
    movabsq $0x5555666677778888, %r14
    movabsq $0x6666777788889999, %r15
    movq %rdi, %rax
    stc
    /* 7-reg prologue with live CF -> exercises 21B + 21C OOL tbnz */
    pushq %rbp
    movq %rsp, %rbp
    pushq %r15
    pushq %r14
    pushq %r13
    pushq %r12
    pushq %rbx
    pushq %rax
    setc %r8b
    movq %rbp, %r9
    movzbl %r8b, %r8d
    xorq %r8, %r9
    /* 7-reg epilogue with live CF=0 -> exercises 21C pop OOL tbnz */
    clc
    popq %rax
    popq %rbx
    popq %r12
    popq %r13
    popq %r14
    popq %r15
    popq %rbp
    setc %r8b
    movzbl %r8b, %r8d
    xorq %r8, %r9
    xorq %rbp, %r9
    xorq %rbx, %r9
    xorq %r12, %r9
    xorq %r13, %r9
    xorq %r14, %r9
    xorq %r15, %r9
    xorq %rax, %r9
    movq 32(%rcx), %rsp

    /* Test 2: CVTTSS2SI / CVTTSD2SI after movss/movsd/pxor (hi_zero=1) vs after addps (hi_zero=0) */
    movss (%rdi), %xmm0
    movss 4(%rdi), %xmm1
    mulss %xmm1, %xmm0
    cvttss2si %xmm0, %r10d
    cvttss2si %xmm0, %r11
    xorq %r10, %r9
    xorq %r11, %r9

    /* Break hi_zero via addps, then cvttss2si must still produce identical scalar result */
    movups (%rdi), %xmm2
    addps %xmm2, %xmm2
    movss (%rdi), %xmm2
    mulss %xmm1, %xmm2
    cvttss2si %xmm2, %r10d
    cvttss2si %xmm2, %r11
    xorq %r10, %r9
    xorq %r11, %r9

    /* movsd (hi64=1) -> addsd -> cvttsd2si (32 & 64) */
    movsd (%rsi), %xmm3
    addsd 8(%rsi), %xmm3
    cvttsd2si %xmm3, %r10d
    cvttsd2si %xmm3, %r11
    xorq %r10, %r9
    xorq %r11, %r9

    /* movd zero-extends upper 96 -> cvttss2si; pxor -> addsd -> cvttsd2si */
    movl (%rdi), %eax
    movd %eax, %xmm4
    cvttss2si %xmm4, %r10d
    xorq %r10, %r9
    pxor %xmm5, %xmm5
    addsd (%rsi), %xmm5
    cvttsd2si %xmm5, %r11
    xorq %r11, %r9

    /* Test 3: lock cmpxchgq hit & miss with dead/live flags (21A predicted-hit RAX skip) */
    movq (%rdx), %rax
    movq %rax, %r10
    addq $7, %r10
    lock cmpxchgq %r10, (%rdx) /* hit, dead flags */
    xorq %rax, %r9
    lock cmpxchgq %r10, (%rdx) /* hit since mem==r10? miss since rax holds old */
    setz %al
    movzbl %al, %eax
    xorq %rax, %r9
    xorq (%rdx), %r9

    movq %r9, %rax
    addq $16, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
"""

C_SRC = r"""
#include "flatlibc.h"

uint64_t test_muldiv(void);
uint64_t test_adx(uint64_t a, uint64_t b, uint64_t flags);
uint32_t test_shrn(const uint8_t *buf, const uint8_t *needle);
uint64_t test_shift_alu(uint64_t a, uint64_t b);
uint64_t test_stack_fwd(uint64_t a, uint64_t b, uint64_t unused1, uint64_t unused2, const float *vec);
uint64_t bench_shrn_scan(const uint8_t *buf, const uint8_t *needle);
uint64_t bench_div_dead(uint64_t iters);
uint64_t bench_adx_chain(uint64_t iters);
uint64_t test_wave2_simd(const uint8_t *a, const uint8_t *b, uint8_t *out);
uint64_t test_wave2_int(uint64_t a, uint64_t b, const uint8_t *mem);
uint64_t test_wave2_peel(float *dst, const float *a, const float *b, uint64_t bytes);
uint64_t test_wave3_inner_peel(float *dst, const float *a, const float *b, uint64_t bytes);
uint64_t test_wave3_mmx_loop(uint8_t *out, const uint8_t *a, const uint8_t *b, uint64_t bytes);
uint64_t test_wave3_rmw_run(uint64_t a, uint64_t b, uint8_t *mem);
uint64_t test_wave3_rep_stos_fwd(void *dst, uint64_t val, uint64_t cnt, uint64_t sz);
uint64_t test_wave3_rep_stos_bwd(void *dst_end, uint64_t val, uint64_t cnt, uint64_t sz);
uint64_t test_wave3_rep_movs_fwd(void *dst, const void *src, uint64_t cnt, uint64_t sz);
uint64_t test_wave3_rep_movs_bwd(void *dst_end, const void *src_end, uint64_t cnt, uint64_t sz);
uint64_t test_iter9_ad_cse(const double *arr, uint64_t idx);
uint64_t test_iter9_const_rep_stos(void *dst, uint64_t val, uint64_t back);
uint64_t test_iter9_const_rep_movs(void *dst, const void *src, uint64_t back);
uint64_t test_iter9_const_rep_movsb3_overlap(void *buf);
uint64_t test_iter9_bswap_pushf_loop_pop(uint64_t *arr, uint64_t a, uint64_t b);
uint64_t test_iter10_ad_x87_enter_rcr_round_mmx(double *arr, uint64_t idx, uint64_t cl_val, uint64_t init_cf);
uint64_t test_iter11_l1_rot_rcr_parity_vpsllv(uint64_t val64, uint64_t cl_val, uint64_t init_flags, const uint32_t *vps);
uint64_t test_iter12_deopt_rcr_shifts_scasb(uint64_t val64, uint64_t cl_val, uint64_t init_flags, const uint8_t *scas_buf);
uint64_t test_iter13_deopt_v2_rmw_rcr(uint64_t val64, uint64_t cl_val, uint64_t init_flags, uint8_t *buf);
uint64_t test_iter15_narrow_shd_shuf_addjcc(uint64_t val64, uint64_t cl_val, uint64_t init_flags, uint8_t *buf);
uint64_t test_iter16_div_rep_rcr_shd_parity(uint64_t val64, uint64_t div_or_cl, uint64_t init_flags, uint8_t *buf);
uint64_t test_iter16_const_rep_page_cross(void *dst, const void *src, uint64_t val, uint64_t mode_and_back);
uint64_t test_iter17_cmps_swar(const void *dst, const void *src, uint64_t rcx_in, uint64_t flags_mode);
uint64_t test_iter17_bwd_const_rep(void *dst_end, const void *src_end, uint64_t val, uint64_t op);
uint64_t test_iter17_bt_adc_enter_ind(uint64_t val64, int64_t bit_idx, uint64_t acc0, uint64_t *mem8_mid);
uint64_t test_iter18_codegen(uint64_t val64, uint64_t cl_val, uint64_t ah_bits, uint8_t *page_buf);
uint64_t test_iter18_parity(uint64_t val, double a, double b);
uint64_t test_iter18_rep_rle(void *base_ptr, uint64_t fill_byte, uint64_t count, uint64_t mode);
uint64_t test_iter19_all(uint64_t val64, uint64_t cl_or_div, uint64_t init_flags, uint8_t *buf);
uint64_t test_iter19_fld_fstp_m80(const void *src10, void *dst10);
uint64_t test_iter20_all(uint64_t val64, uint8_t *buf, uint8_t *page_stack_mid);
uint64_t test_iter20_cmpxchg32_hi32(uint32_t *mem4, uint64_t *out_pair);
uint64_t test_iter21_all(const float *f32, const double *f64, uint64_t *mem64, uint8_t *page_stack_mid);

static uint64_t usec_now(void) {
    struct timeval tv;
    gettimeofday(&tv, 0);
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
}

int flat_main(uint64_t a0, uint64_t a1) {
    (void)a1;
    uint64_t h = 0xcbf29ce484222325ULL;
    #define MIX(v) do { h ^= (uint64_t)(v); h *= 0x100000001b3ULL; h ^= h >> 29; } while (0)

    MIX(test_muldiv());

    if (a0 & 1ULL) {
        static const uint64_t adx_vals[] = {0ULL, 1ULL, 0xFFFFFFFFULL, 0x100000000ULL, 0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFFULL, 0x123456789ABCDEF0ULL};
        static const uint64_t adx_flags[] = {0x202ULL, 0x203ULL, 0xA02ULL, 0xA03ULL, 0xAD7ULL, 0x246ULL};
        for (unsigned i = 0; i < 7; i++)
            for (unsigned j = 0; j < 7; j++)
                for (unsigned f = 0; f < 6; f++)
                    MIX(test_adx(adx_vals[i], adx_vals[j], adx_flags[f]));
        uint32_t cx32_mem = 0;
        uint64_t cx32_pair[3] = {0, 0, 0};
        uint64_t cx32_fl = test_iter20_cmpxchg32_hi32(&cx32_mem, cx32_pair);
        if (cx32_pair[0] != 0xDEADBEEF11223344ULL || cx32_pair[1] != 0xFEEDFACE55667788ULL || cx32_fl != 0x61ULL) {
            printf("FAIL cmpxchg32 hi32 preservation: p0=%llx p1=%llx fl=%llx\n",
                   (unsigned long long)cx32_pair[0], (unsigned long long)cx32_pair[1], (unsigned long long)cx32_fl);
            return 2;
        }
        MIX(cx32_pair[0]); MIX(cx32_pair[1]); MIX(cx32_fl);
        printf("adx_hash=%llx\n", (unsigned long long)h);
        uint64_t t0 = usec_now();
        uint64_t acc = bench_adx_chain(50000000ULL);
        uint64_t dt_adx = usec_now() - t0;
        printf("time adx_chain=%.3fms acc=%llx\n", dt_adx / 1000.0, (unsigned long long)acc);
        return 0;
    }

    static const uint64_t adx_vals[] = {0ULL, 1ULL, 0xFFFFFFFFULL, 0x100000000ULL, 0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFFULL, 0x123456789ABCDEF0ULL};

    uint8_t needle[16] __attribute__((aligned(16)));
    uint8_t buf[16] __attribute__((aligned(16)));
    for (int k = 0; k < 16; k++) needle[k] = 0x41;
    // All-zero match
    for (int k = 0; k < 16; k++) buf[k] = 0x30 + k;
    MIX(test_shrn(buf, needle));
    // Single match at each byte position 0..15
    for (int pos = 0; pos < 16; pos++) {
        for (int k = 0; k < 16; k++) buf[k] = 0x30 + k;
        buf[pos] = 0x41;
        MIX(test_shrn(buf, needle));
    }
    // Multi-match
    buf[2] = 0x41; buf[9] = 0x41; buf[15] = 0x41;
    MIX(test_shrn(buf, needle));

    for (unsigned i = 0; i < 7; i++)
        for (unsigned j = 0; j < 7; j++)
            MIX(test_shift_alu(adx_vals[i], adx_vals[j]));

    float vec[4] __attribute__((aligned(16))) = {1.5f, -2.25f, 3.75f, 4.125f};
    for (unsigned i = 0; i < 7; i++)
        MIX(test_stack_fwd(adx_vals[i], adx_vals[(i + 3) % 7], 0, 0, vec));

    static float va[16] __attribute__((aligned(32)));
    static float vb[16] __attribute__((aligned(32)));
    static float vc[16] __attribute__((aligned(32)));
    static uint8_t w2out[64] __attribute__((aligned(32)));
    static uint8_t w2mem[48] __attribute__((aligned(16)));
    for (int k = 0; k < 16; k++) {
        va[k] = (float)(k - 5) * 0.75f + 1.0f;
        vb[k] = (float)(k % 4) * 1.25f - 0.5f;
    }
    for (int k = 0; k < 48; k++) w2mem[k] = (uint8_t)(k * 37 + 13);
    MIX(test_wave2_simd((const uint8_t *)va, (const uint8_t *)vb, w2out));
    for (unsigned i = 0; i < 7; i++)
        MIX(test_wave2_int(adx_vals[i], adx_vals[(i + 2) % 7], w2mem));
    MIX(test_wave2_peel(vc, va, vb, sizeof(vc)));

    // Wave 3 tests
    MIX(test_wave3_inner_peel(vc, va, vb, sizeof(vc)));
    MIX(test_wave3_mmx_loop(w2out, (const uint8_t *)va, (const uint8_t *)vb, sizeof(w2out)));
    for (int i = 0; i < 64; i++) MIX(w2out[i]);
    uint8_t w3rmw[16] __attribute__((aligned(16)));
    MIX(test_wave3_rmw_run(0x1122334455667788ULL, 0xfedcba9876543210ULL, w3rmw));
    MIX(test_wave3_rmw_run(0xfffffffffffffff0ULL, 1ULL, w3rmw));

    static uint8_t w3dst[256] __attribute__((aligned(32)));
    static uint8_t w3src[256] __attribute__((aligned(32)));
    static const uint64_t rep_cnts[] = {0, 1, 2, 4, 8, 17};
    static const uint64_t rep_szs[]  = {1, 2, 4, 8};
    for (int si = 0; si < 4; si++) {
        uint64_t sz = rep_szs[si];
        for (int ci = 0; ci < 6; ci++) {
            uint64_t cnt = rep_cnts[ci];
            for (int i = 0; i < 256; i++) {
                w3dst[i] = (uint8_t)(i ^ 0xa5 ^ si ^ ci);
                w3src[i] = (uint8_t)(i * 3 + 7 + si);
            }
            MIX(test_wave3_rep_stos_fwd(w3dst + 16, 0x0123456789abcdefULL, cnt, sz));
            for (int i = 0; i < 256; i++) MIX(w3dst[i]);

            for (int i = 0; i < 256; i++) w3dst[i] = (uint8_t)(i ^ 0x5a ^ si ^ ci);
            MIX(test_wave3_rep_stos_bwd(w3dst + 200, 0xfedcba9876543210ULL, cnt, sz));
            for (int i = 0; i < 256; i++) MIX(w3dst[i]);

            for (int i = 0; i < 256; i++) w3dst[i] = (uint8_t)(i ^ 0x33 ^ ci);
            MIX(test_wave3_rep_movs_fwd(w3dst + 16, w3src + 8, cnt, sz));
            for (int i = 0; i < 256; i++) MIX(w3dst[i]);

            for (int i = 0; i < 256; i++) w3dst[i] = (uint8_t)(i ^ 0x77 ^ ci);
            MIX(test_wave3_rep_movs_bwd(w3dst + 200, w3src + 208, cnt, sz));
            for (int i = 0; i < 256; i++) MIX(w3dst[i]);
        }
    }

    // Iteration 9 tests: AD indexed-address CSE + small constant REP fast paths (incl page-straddle & overlap)
    static double ad_arr[16] __attribute__((aligned(16)));
    for (int i = 0; i < 16; i++) ad_arr[i] = (double)(i * 7 - 20) * 1.25;
    MIX(test_iter9_ad_cse(ad_arr, 2));
    MIX(test_iter9_ad_cse(ad_arr, 5));

    static uint8_t page2[8192] __attribute__((aligned(4096)));
    static uint8_t page2_src[8192] __attribute__((aligned(4096)));
    for (int i = 0; i < 8192; i++) page2_src[i] = (uint8_t)(i * 5 + 3);
    // In-page fwd, page-straddling fwd (offset 4094), and bwd (offset 4120)
    static const int rep_offs[] = {32, 4094, 4120};
    for (int oi = 0; oi < 3; oi++) {
        for (int i = 0; i < 8192; i++) page2[i] = (uint8_t)(i ^ 0x55 ^ oi);
        MIX(test_iter9_const_rep_stos(page2 + rep_offs[oi], 0x1122334455667788ULL, oi == 2 ? 1 : 0));
        for (int i = 0; i < 8192; i++) MIX(page2[i]);

        for (int i = 0; i < 8192; i++) page2[i] = (uint8_t)(i ^ 0x99 ^ oi);
        MIX(test_iter9_const_rep_movs(page2 + rep_offs[oi], page2_src + rep_offs[oi], oi == 2 ? 1 : 0));
        for (int i = 0; i < 8192; i++) MIX(page2[i]);
    }
    uint8_t ov[8] = {0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48};
    MIX(test_iter9_const_rep_movsb3_overlap(ov));
    for (int i = 0; i < 8; i++) MIX(ov[i]);

    static uint64_t bug_arr[64];
    for (int i = 0; i < 64; i++) bug_arr[i] = 0x100000000ULL + (uint64_t)i * 0x1111ULL;
    MIX(test_iter9_bswap_pushf_loop_pop(bug_arr, 1, 2));
    MIX(test_iter9_bswap_pushf_loop_pop(bug_arr, 5, 5));
    for (int i = 0; i < 16; i++) MIX(bug_arr[i]);

    // Iteration 10 tests: AD cache + x87 interleave, enter/leave, roundsd/ss, rcl/rcr/rol/ror, MMX+emms, 64-bit rsp RMW
    static const uint64_t i10_cls[] = {0, 1, 7, 31, 32, 33, 63};
    for (int ci = 0; ci < 7; ci++) {
        for (int cf = 0; cf < 4; cf++) {
            MIX(test_iter10_ad_x87_enter_rcr_round_mmx(ad_arr, 1, i10_cls[ci], (uint64_t)cf));
            MIX(test_iter10_ad_x87_enter_rcr_round_mmx(ad_arr, 4, i10_cls[ci], (uint64_t)cf));
        }
    }

    // Iteration 11 tests: L1 indirect calls, 8/16/32-bit rotates/shifts, rcr32/rcl32, movbe, parity, AVX2 vpsllv/srlv/srav
    static const uint32_t i11_vps[24] __attribute__((aligned(32))) = {
        0x12345678u, 0x80000001u, 0xfedcba98u, 0x0f0f0f0fu,
        0xffffffffu, 0x7fffffffu, 0x00000001u, 0x89abcdefu,
        0u, 1u, 15u, 31u, 32u, 33u, 64u, 0xffffffffu,
        0u, 0u, 15u, 0u, 63u, 0u, 64u, 0u
    };
    static const uint64_t i11_flags[] = {0x202ULL, 0x203ULL, 0x246ULL, 0x283ULL};
    for (int vi = 0; vi < 4; vi++) {
        uint64_t v = (vi == 0) ? 0x8000000176543210ULL : (vi == 1) ? 0xffffffffffffffffULL :
                     (vi == 2) ? 0ULL : 0x5555aaaa12348765ULL;
        for (int ci = 0; ci < 7; ci++) {
            MIX(test_iter11_l1_rot_rcr_parity_vpsllv(v, i10_cls[ci], i11_flags[ci & 3], i11_vps));
        }
    }

    // Iteration 12 tests: FlagDeopt, 3-cycle rcr32_cl, zero-rmif CF shifts, REPNE SCASB SWAR (including page-end)
    static uint8_t i12_page_buf[8192] __attribute__((aligned(4096)));
    for (int i = 0; i < 8192; i++) i12_page_buf[i] = (uint8_t)(0x21 + (i % 97));
    i12_page_buf[4090] = 0x80; i12_page_buf[4091] = 0x81; i12_page_buf[4092] = 0x01; i12_page_buf[4095] = 0x00;
    i12_page_buf[4105] = 0x41; i12_page_buf[4200] = 0xFF;
    static const uint8_t i12_needles[] = {0x00, 0x41, 0x80, 0x81, 0xFF, 0x7F};
    for (int ni = 0; ni < 6; ni++) {
        for (int off = 0; off < 3; off++) {
            int start_off = (off == 0) ? 4070 : (off == 1) ? 4088 : 4080;
            MIX(test_iter12_deopt_rcr_shifts_scasb(0x8000000176543210ULL ^ (uint64_t)ni * 0x1111111111111111ULL,
                (uint64_t)i12_needles[ni] | ((uint64_t)i10_cls[(ni + off) % 7] << 0),
                i11_flags[(ni + off) & 3], i12_page_buf + start_off));
        }
    }

    // Iteration 13 tests: FlagDeopt v2 (CONST_EQ, MEMVAL INC+SSE, RMW run), incdec CF passthrough, parallel rcr32_cl
    for (int ci = 0; ci < 7; ci++) {
        for (int cf = 0; cf < 4; cf++) {
            MIX(test_iter13_deopt_v2_rmw_rcr(0x8000000176543210ULL ^ (uint64_t)ci * 0x0102030405060708ULL,
                i10_cls[ci], i11_flags[cf], i12_page_buf));
        }
    }

    // Iteration 15 tests: narrow OR/XOR/AND/SHL/SHR imm, shld16 imm, shld32/shrd32 mem,%cl, rcr32 %cl, pshufhw/lw odd, add -imm; jb/jae
    static const uint64_t i15_vals[] = {
        0ULL, 1ULL, 2ULL, 4095ULL, 4096ULL, 4097ULL, 8191ULL, 8192ULL,
        0xffffffffULL, 0x8000100080000000ULL, 0x00ff010055aa8001ULL, 0x123456789abcdef0ULL
    };
    static const uint64_t i15_cls[] = {0, 1, 7, 15, 31, 32, 33};
    for (int vi = 0; vi < 12; vi++) {
        for (int ci = 0; ci < 7; ci++) {
            for (int cf = 0; cf < 2; cf++) {
                MIX(test_iter15_narrow_shd_shuf_addjcc(i15_vals[vi], i15_cls[ci], i11_flags[cf], i12_page_buf));
            }
        }
    }

    // Iteration 16 tests: div/idiv fast paths, const 64B REP, CSSC test+setp/cmovp, shld32/shrd32 reg aliasing
    static uint8_t i16_buf[256] __attribute__((aligned(32)));
    for (int vi = 0; vi < 12; vi++) {
        for (int ci = 0; ci < 7; ci++) {
            for (int i = 0; i < 256; i++) i16_buf[i] = (uint8_t)(i * 7 + vi + ci);
            MIX(test_iter16_div_rep_rcr_shd_parity(i15_vals[vi], i15_cls[ci], i11_flags[(vi + ci) & 3], i16_buf));
            for (int i = 0; i < 256; i += 8) MIX(*(uint64_t *)(i16_buf + i));
        }
    }

    // Iteration 16 regression: const-count >=17 REP STOS/MOVS crossing 4 KB page boundary and std
    static const int i16_page_offs[] = {4080, 4088, 4095, 4120};
    for (int oi = 0; oi < 4; oi++) {
        for (int back = 0; back < 2; back++) {
            for (int op = 0; op < 7; op++) {
                for (int i = 0; i < 8192; i++) page2[i] = (uint8_t)(i ^ 0x6b ^ oi ^ back ^ op);
                MIX(test_iter16_const_rep_page_cross(page2 + i16_page_offs[oi],
                                                     page2_src + i16_page_offs[oi],
                                                     0x1122334455667788ULL ^ (uint64_t)op,
                                                     (uint64_t)((op << 1) | back)));
                for (int i = 0; i < 8192; i += 8) MIX(*(uint64_t *)(page2 + i));
            }
        }
    }

    // Iteration 17 tests: REPE CMPSB SWAR, backward const REP MOVS/STOS + overlap + page-cross, BT+ADC $0, CALLI/JMPI
    for (int i = 0; i < 8192; i++) page2[i] = page2_src[i];
    static const uint64_t cmps_cnts[] = {0, 1, 7, 8, 9, 15, 16, 17, 64, 128, 136};
    for (int ci = 0; ci < 11; ci++) {
        for (int live_m = 0; live_m < 4; live_m++) {
            MIX(test_iter17_cmps_swar(page2 + 4000, page2_src + 4000, cmps_cnts[ci], (uint64_t)live_m));
        }
    }
    for (int mis = 0; mis < 16; mis++) {
        page2[32 + mis] ^= 0x3cu;
        MIX(test_iter17_cmps_swar(page2 + 32, page2_src + 32, 32, 0));
        MIX(test_iter17_cmps_swar(page2 + 32, page2_src + 32, 32, 2));
        page2[4088 + (mis & 7)] ^= 0x5au;
        MIX(test_iter17_cmps_swar(page2 + 4088, page2_src + 4088, 20, 0));
        MIX(test_iter17_cmps_swar(page2 + 4088, page2_src + 4080, 20, 0));
        page2[32 + mis] = page2_src[32 + mis];
        page2[4088 + (mis & 7)] = page2_src[4088 + (mis & 7)];
    }

    // Backward const REP MOVS/STOS (in-page, overlapping both directions, page-boundary)
    static const int bwd_dst_offs[] = {200, 199, 196, 184, 204, 4115, 4096};
    for (int oi = 0; oi < 7; oi++) {
        for (int op = 0; op < 14; op++) {
            for (int i = 0; i < 8192; i++) page2[i] = (uint8_t)(i ^ 0x3a ^ oi ^ op);
            const void *srcp = (oi >= 1 && oi <= 4) ? (const void *)(page2 + 200) : (const void *)(page2_src + bwd_dst_offs[oi]);
            MIX(test_iter17_bwd_const_rep(page2 + bwd_dst_offs[oi], srcp,
                                          0x8877665544332211ULL ^ (uint64_t)op, (uint64_t)op));
            for (int i = 0; i < 8192; i += 8) MIX(*(uint64_t *)(page2 + i));
        }
    }

    // BT reg/mem + ADC $0, ENTER/LEAVE, indirect CALL/JMP chain
    static uint64_t i17_bt_arr[32] __attribute__((aligned(32)));
    for (int i = 0; i < 32; i++) i17_bt_arr[i] = 0x8000000112345678ULL ^ ((uint64_t)i * 0x0f0f0f0f0f0f0f0fULL);
    static const int64_t i17_bits[] = {-129, -33, -1, 0, 1, 17, 31, 32, 63, 129};
    for (int bi = 0; bi < 10; bi++) {
        for (int vi = 0; vi < 6; vi++) {
            MIX(test_iter17_bt_adc_enter_ind(i15_vals[vi], i17_bits[bi], (uint64_t)(vi * 7 + bi), i17_bt_arr + 16));
        }
    }

    // Iteration 18 tests: LAHF/SAHF (all 32 flag combos), RCL32/RCR32 %cl, SHLD32/SHRD32 %cl, SHL8/16 $1,
    // parity (SETcc/CMOVcc/JP+JE NZCV-preserving), REP MOVSB RLE (+1 const/dyn + page cross + diff!=1 + std), CDQ/XGETBV/ENTER+LEAVE
    static const uint64_t i18_cls[] = {0, 1, 2, 7, 15, 16, 31, 32, 33, 63, 64, 65};
    static const uint64_t i18_vals[] = {0ULL, 1ULL, 0x40ULL, 0x7fULL, 0x80ULL, 0xc0ULL, 0xffULL, 0x4000ULL, 0x7fffULL, 0x8000ULL, 0xc000ULL, 0xffffULL, 0x8000000112345678ULL};
    for (int m = 0; m < 32; m++) {
        uint8_t ah = (uint8_t)(((m & 16) << 3) | ((m & 8) << 3) | ((m & 4) << 2) | ((m & 2) << 1) | (m & 1));
        MIX(test_iter18_codegen(i18_vals[m % 13], i18_cls[m % 12], ah, i12_page_buf));
    }
    for (int ci = 0; ci < 12; ci++) {
        MIX(test_iter18_codegen(0x8000c0018000c001ULL, i18_cls[ci], 0x55u, i12_page_buf));
        MIX(test_iter18_codegen(0x7fff40007fff4000ULL, i18_cls[ci], 0x15u, i12_page_buf));
    }
    static const double i18_doubles[] = {0.0, 1.0, -1.0, 3.5, __builtin_nan("")};
    for (int b = 0; b < 256; b += 17) {
        for (int ai = 0; ai < 5; ai++) {
            for (int bi = 0; bi < 5; bi++) {
                MIX(test_iter18_parity((uint64_t)b, i18_doubles[ai], i18_doubles[bi]));
            }
        }
    }
    static const uint64_t i18_rep_cnts[] = {0, 1, 7, 8, 17, 33, 63, 64, 100};
    static const int i18_rep_offs[] = {32, 4088};
    for (int oi = 0; oi < 2; oi++) {
        for (int mode = 0; mode < 8; mode++) {
            for (int ci = 0; ci < 9; ci++) {
                if (mode >= 1 && mode <= 4 && ci > 0) continue;
                for (int i = 0; i < 8192; i++) page2[i] = (uint8_t)(0xA0 + (i & 31));
                MIX(test_iter18_rep_rle(page2 + i18_rep_offs[oi], 0x5Au ^ (uint64_t)ci, i18_rep_cnts[ci], (uint64_t)mode));
                for (int i = 0; i < 8192; i += 8) MIX(*(uint64_t *)(page2 + i));
            }
        }
    }

    // Iteration 19 tests: peeled backedge flive, fldt+fstpt m80 (all edge encodings & page cross), rcr32/64 %cl,
    // RMW shl16+setc+or16 & shld %cl, shld+setc fusion, cmp/test+jp/jnp, idiv/div, cmpxchg16b, enter+leave, pshufd/shufps 0xD8
    static const uint64_t i19_vals[] = {
        0ULL, 1ULL, 0x8000000000000000ULL, 0x8000c0018000c001ULL,
        0x7fff40007fff4000ULL, 0x123456789abcdef0ULL, 0xfedcba9876543210ULL
    };
    static const uint64_t i19_cls[] = {0, 1, 2, 7, 15, 31, 32, 33, 63, 64, 65};
    for (int vi = 0; vi < 7; vi++) {
        for (int ci = 0; ci < 11; ci++) {
            uint64_t f = (ci & 1) ? 0x01u : 0x45u;
            MIX(test_iter19_all(i19_vals[vi], i19_cls[ci], f, page2));
        }
    }
    static const struct { uint64_t lo; uint16_t hi; } m80_cases[] = {
        {0x8000000000000000ULL, 0x3FFF}, // +1.0
        {0xC90FDAA22168C235ULL, 0x4000}, // +pi
        {0x0000000000000000ULL, 0x0000}, // +0.0
        {0x0000000000000000ULL, 0x8000}, // -0.0
        {0x0000000000000001ULL, 0x0000}, // subnormal min
        {0x4000000000000000ULL, 0x3FFF}, // unnormal
        {0x8000000000000000ULL, 0x7FFF}, // +Inf
        {0x8000000000000000ULL, 0xFFFF}, // -Inf
        {0xC000000000000001ULL, 0x7FFF}, // QNaN
        {0x8000000000000001ULL, 0x7FFF}, // SNaN
    };
    for (int mi = 0; mi < 10; mi++) {
        uint8_t src10[16] = {0}, dst10[16] = {0};
        *(uint64_t *)src10 = m80_cases[mi].lo;
        *(uint16_t *)(src10 + 8) = m80_cases[mi].hi;
        uint64_t sw = test_iter19_fld_fstp_m80(src10, dst10);
        MIX(sw);
        MIX(*(uint64_t *)dst10);
        MIX(*(uint16_t *)(dst10 + 8));
    }

    // Iteration 20 tests: shuffle32 0xC9/0xE8, reg-only AES chain, branchless lock cmpxchg/16b, stack-run OOL + page-cross, repeated xgetbv
    for (int vi = 0; vi < 7; vi++) {
        for (int i = 0; i < 8192; i++) page2[i] = (uint8_t)(i * 13 + vi);
        MIX(test_iter20_all(i19_vals[vi], i16_buf, page2 + 4096));
        for (int i = 4064; i < 4128; i += 8) MIX(*(uint64_t *)(page2 + i));
    }

    // Iteration 21 tests: odd-length STL stack-run + tbnz OOL, movss/movsd hi-zero CVTT*2SI, predicted-hit cmpxchg
    static const float f32_cases[] = {0.0f, -0.0f, 1.5f, 23.0f, -42.75f, 1e12f, -1e12f, 1.0f / 0.0f, -1.0f / 0.0f, 0.0f / 0.0f};
    static const double f64_cases[] = {0.0, -0.0, 3.25, -99.875, 1e20, -1e20, 1.0 / 0.0, -1.0 / 0.0, 0.0 / 0.0, 2.5};
    for (int fi = 0; fi + 3 < 10; fi++) {
        uint64_t m64 = 0x0102030405060708ULL ^ (uint64_t)fi;
        for (int i = 0; i < 8192; i++) page2[i] = (uint8_t)(i * 17 + fi);
        MIX(test_iter21_all(f32_cases + fi, f64_cases + fi, &m64, page2 + 4096));
        MIX(m64);
        for (int i = 4032; i < 4128; i += 8) MIX(*(uint64_t *)(page2 + i));
    }

    printf("opt_crossarch_hash=%llx\n", (unsigned long long)h);

    if (a0 & 2ULL) {
        static uint8_t scan_buf[4096] __attribute__((aligned(16)));
        for (int k = 0; k < 4096; k++) scan_buf[k] = 0x20 + (k & 31);
        scan_buf[4090] = 0x41;
        uint64_t acc = 0;
        uint64_t t0 = usec_now();
        for (int r = 0; r < 50000; r++) acc += bench_shrn_scan(scan_buf, needle);
        uint64_t dt_shrn = usec_now() - t0;

        t0 = usec_now();
        acc += bench_div_dead(20000000ULL);
        uint64_t dt_div = usec_now() - t0;

        printf("time shrn_scan=%.3fms div_dead=%.3fms acc=%llx\n",
               dt_shrn / 1000.0, dt_div / 1000.0, (unsigned long long)acc);
    }
    return 0;
}
"""

asm_p = os.path.join(out, "tests.s")
c_p = os.path.join(out, "main.c")
bin_p = os.path.join(out, "t_opt_crossarch")
with open(asm_p, "w") as f:
    f.write(ASM)
with open(c_p, "w") as f:
    f.write(C_SRC)

flags = ["-target", "x86_64-apple-macos10.9", "-march=haswell", "-madx", "-maes", "-O2",
         "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
         "-fno-asynchronous-unwind-tables", "-fno-exceptions", "-mno-red-zone", f"-I{os.path.join(here, 'x86')}"]
subprocess.run(["clang", *flags, "-c", asm_p, "-o", os.path.join(out, "tests.o")], check=True)
subprocess.run(["clang", *flags, "-c", c_p, "-o", os.path.join(out, "main.o")], check=True)
subprocess.run(["ld", "-arch", "x86_64", "-preload", "-e", "_flat_start", "-no_uuid", "-pagezero_size", "0",
                "-segaddr", "__TEXT", "0x100000000000", "-segaddr", "__DATA", "0x100010000000",
                "-o", bin_p, os.path.join(out, "main.o"), os.path.join(out, "tests.o"),
                os.path.join(images, "flatlibc.o")], check=True)

r_out = subprocess.check_output(["arch", "-x86_64", flatrun, bin_p, "2"], text=True).strip()
e_out = subprocess.check_output([engine, bin_p, "2"], text=True).strip()
e_bal = subprocess.check_output([engine, bin_p, "2"], env={**os.environ, "VAG_X87_MODE": "balanced"}, text=True).strip()
e_adx = subprocess.check_output([engine, bin_p, "1"], text=True).strip()
print("rosetta:\n" + r_out)
print("engine :\n" + e_out)
print("engine (X87=balanced):\n" + e_bal)
print("engine (ADX):\n" + e_adx)
r_hash = [l for l in r_out.splitlines() if l.startswith("opt_crossarch_hash=")]
e_hash = [l for l in e_out.splitlines() if l.startswith("opt_crossarch_hash=")]
b_hash = [l for l in e_bal.splitlines() if l.startswith("opt_crossarch_hash=")]
if not r_hash or r_hash != e_hash or r_hash != b_hash:
    print("FAIL: hash mismatch between Rosetta and engine (accurate/balanced)!")
    sys.exit(1)
# Also verify ADX against engine-all-flags-live oracle
e_adx_strict = subprocess.check_output([engine, bin_p, "1"], env={**os.environ, "ENGINE_ALL_FLAGS_LIVE": "1"}, text=True).strip()
if e_adx.splitlines()[0] != e_adx_strict.splitlines()[0]:
    print("FAIL: ADX hash mismatch with ENGINE_ALL_FLAGS_LIVE=1!")
    sys.exit(1)
print("PASS test-opt-crossarch")
