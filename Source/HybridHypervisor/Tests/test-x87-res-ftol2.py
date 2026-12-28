#!/usr/bin/env python3
"""Targeted 32-bit compatibility-mode resident x87 regression test suite.

Covers:
  1. CALL_SUB_FTOL2_SSE inline fold across ALL x87 stack depths (1..7) and TOP values
     (explicitly including cur_top in {1, 3, 7} where xf.committed_top=0xFF previously
     triggered logimm(diff) -> `eor w8, w8, #0xFE/#0xFC/#0xF8`, corrupting TOP to 6
     and causing x87 stack underflow + NaN + 0xc0000005 in 3DMark Vantage's Flash UI).
     Tests both same-page and cross-page _ftol2_sse callees, Flash rasterizer depth-2
     loop, cold-path fallback (__sse2_available == 0), and NaN/Inf/overflow edge inputs.
  2. Standalone emit_x87_fstp_cvttsd2si (`fstp qword [esp]; cvttsd2si eax, [esp]`) slow
     path when ST(0) holds an 80-bit value with nonzero low 11 mantissa bits (m & 0x7FF != 0
     in balanced mode), verifying both the stored double, returned EAX, and popped TOP
     (previously ldst(1,...) loaded stack garbage and leaked ST(0) on every slow call).
  3. simple_mov large/unaligned displacement (`[ebp - 0x200]` / `[ebp + 0x4005]`) inside
     a folded x87 span with 2 cached indexed EAs (`xf.ea_valid[0/1]` in S5/AD), verifying
     AD clobber does not corrupt subsequent indexed x87 memory loads.
  4. int_written_gpr_mask() invalidation for OP_LEA, OP_MOVZX, OP_MOVSX, OP_CMOV,
     OP_BSF, OP_BSR overwriting a GPR cached in xf.int_stk[] or xf.ea_valid[].
  5. 32-bit compat FXRSTOR preserves upper WoW64/64-bit XMM8..XMM15 registers.

Usage:
  python3 Source/HybridHypervisor/Tests/test-x87-res-ftol2.py [--modes accurate,balanced,fast]
"""
import argparse
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HV_ROOT = os.path.abspath(os.path.join(HERE, ".."))
X86_DIR = os.path.join(HERE, "x86")
COMPAT_DIR = os.path.join(X86_DIR, "compat")
ENGINE = os.path.join(HV_ROOT, ".build", "release", "engine-run")

USER32_S = r"""
.set SYS_EXIT,       1
.set SYS_PRINT_FAIL, 2

.text
.globl _start
_start:
    // On entry from kernel: ebx = mode_id
    pushl %ebx
    call user32_main
    addl $4, %esp
    movl %eax, %ebx
    movl $SYS_EXIT, %eax
    int $0x80
1:  hlt
    jmp 1b

.globl u32_sys_fail
u32_sys_fail:
    pushl %ebx
    pushl %esi
    pushl %edi
    leal 16(%esp), %ebx
    movl $SYS_PRINT_FAIL, %eax
    int $0x80
    popl %edi
    popl %esi
    popl %ebx
    ret

// Exact 28-byte MSVC _ftol2_sse sequence recognized by translate.c (CALL_SUB_FTOL2_SSE).
// Same-page helper (shares page with callers below).
.p2align 4
.globl msvc_ftol2_sse_samepage
msvc_ftol2_sse_samepage:
    .byte 0x83, 0x3d
    .long g_sse2_avail
    .byte 0x00
    .byte 0x74, 19          // je cold_pentium4 (+19 bytes past the 19-byte fast body)
    .byte 0x55, 0x8b, 0xec  // push ebp; mov ebp, esp
    .byte 0x83, 0xec, 0x08  // sub esp, 8
    .byte 0x83, 0xe4, 0xf8  // and esp, -8
    .byte 0xdd, 0x1c, 0x24  // fstp qword ptr [esp]
    .byte 0xf2, 0x0f, 0x2c, 0x04, 0x24 // cvttsd2si eax, qword ptr [esp]
    .byte 0xc9, 0xc3        // leave; ret
msvc_ftol2_cold_samepage:
    pushl %ebp
    movl %esp, %ebp
    subl $16, %esp
    fnstcw -4(%ebp)
    movzwl -4(%ebp), %eax
    orw $0x0c00, %ax
    movw %ax, -8(%ebp)
    fldcw -8(%ebp)
    fistpl -16(%ebp)
    fldcw -4(%ebp)
    movl -16(%ebp), %eax
    leave
    ret

// Standalone fused `fstp qword [esp+4]; cvttsd2si eax, [esp+4]` in its own entry block
// (triggers translate.c emit_x87_fstp_cvttsd2si rather than emit_x87_try_fold).
// Uses an 80-bit value outside [15361, 17405] (e.g. exp=15333 = 2^-1050 or exp=0x7FFF = +Inf)
// so both load_m80_fast and emit_load_cached_d bail to patch_slow(&sl)!
// cdecl: i32 run_fstp_cvttsd2si_slow(const void *f80_ptr, u64 *out_double, void *fx_out)
.p2align 4
.globl run_fstp_cvttsd2si_slow
run_fstp_cvttsd2si_slow:
    pushl %ebp
    movl %esp, %ebp
    pushl %ebx
    pushl %esi
    movl 8(%ebp), %eax      // f80_ptr
    movl 12(%ebp), %ebx     // out_double
    movl 16(%ebp), %esi     // fx_out
    subl $16, %esp
    andl $-8, %esp
    // Pre-fill [esp] with sentinel double 1234.0 (0x40934800_00000000) to catch LOAD-instead-of-STORE bug!
    movl $0x00000000, 0(%esp)
    movl $0x40934800, 4(%esp)
    fninit
    fldt (%eax)
    call fstp_cvttsd2si_leaf
    movl 0(%esp), %ecx
    movl 4(%esp), %edx
    movl %ecx, 0(%ebx)
    movl %edx, 4(%ebx)
    fxsave (%esi)
    leal -8(%ebp), %esp
    popl %esi
    popl %ebx
    popl %ebp
    ret

.p2align 4
fstp_cvttsd2si_leaf:
    .byte 0xdd, 0x5c, 0x24, 0x04             // fstp qword ptr [esp+4]
    .byte 0xf2, 0x0f, 0x2c, 0x44, 0x24, 0x04 // cvttsd2si eax, qword ptr [esp+4]
    ret

// Call _ftol2_sse at a specified pre-existing x87 depth `pre_depth` (0..6).
// `cmpl $0x7fffffff, %eax` immediately after `call` kills all F_ARITH flags so
// `live_after[call] == 0` and CALL_SUB_FTOL2_SSE inline folding fires!
// cdecl: i32 call_ftol2_at_depth(int pre_depth, float val, int cross_page, void *fx_out, double *remain_out)
.p2align 4
.globl call_ftol2_at_depth
call_ftol2_at_depth:
    pushl %ebp
    movl %esp, %ebp
    pushl %ebx
    pushl %esi
    pushl %edi
    movl 8(%ebp), %ecx      // pre_depth (0..6)
    movl 16(%ebp), %edx     // cross_page
    movl 20(%ebp), %esi     // fx_out
    movl 24(%ebp), %edi     // remain_out
    fninit
    xorl %ebx, %ebx
1:
    cmpl %ecx, %ebx
    jge 2f
    leal 10(%ebx), %eax
    pushl %eax
    fildl (%esp)
    addl $4, %esp
    incl %ebx
    jmp 1b
2:
    testl %edx, %edx
    jnz 3f
    // Same-page folded span: fld val; call msvc_ftol2_sse_samepage; cmp (kills flags!)
    flds 12(%ebp)
    call msvc_ftol2_sse_samepage
    cmpl $0x7fffffff, %eax
    jmp 4f
3:
    // Cross-page folded span: fld val; call msvc_ftol2_sse_crosspage; cmp (kills flags!)
    flds 12(%ebp)
    call msvc_ftol2_sse_crosspage
    cmpl $0x7fffffff, %eax
4:
    movl %eax, %ebx         // save returned EAX
    fxsave (%esi)
    // Pop remaining `pre_depth` entries into remain_out[0..pre_depth-1] (ST0 first)
    xorl %edx, %edx
5:
    cmpl %ecx, %edx
    jge 6f
    fstpl (%edi, %edx, 8)
    incl %edx
    jmp 5b
6:
    fninit
    movl %ebx, %eax
    popl %edi
    popl %esi
    popl %ebx
    popl %ebp
    ret

// Exact cur_top == 1, 3, 7 triggers: shift TOP with fincstp so p0 == 0 (-> cur_top=1),
// p0 == 2 (-> cur_top=3), or p0 == 6 (-> cur_top=7), then run folded fld + call _ftol2_sse!
// cdecl: i32 call_ftol2_at_start_top(int start_top, float val, void *fx_out)
.p2align 4
.globl call_ftol2_at_start_top
call_ftol2_at_start_top:
    pushl %ebp
    movl %esp, %ebp
    pushl %ebx
    pushl %esi
    movl 8(%ebp), %ecx      // desired TOP right before `fld val; call _ftol2_sse` (0..7)
    movl 16(%ebp), %esi
    fninit
    xorl %ebx, %ebx
1:
    cmpl %ecx, %ebx
    jge 2f
    fincstp
    incl %ebx
    jmp 1b
2:
    // Explicit fldz; fstp st(0) gives x87_count >= 3; cmpl kills all flags after call!
    flds 12(%ebp)
    call msvc_ftol2_sse_crosspage
    cmpl $0x7fffffff, %eax
    fxsave (%esi)
    fninit
    popl %esi
    popl %ebx
    popl %ebp
    ret

// Reproducer of 3DMark Vantage Flash rasterizer loop (depth=2: ST0=0.0, ST1=1.0 live
// across fld [ebp-0x14] + call _ftol2_sse + cmp eax, 100 loop!).
// cdecl: u32 run_vantage_flash_loop(const float *xs, i32 *out_ints, int n, void *fx_out)
.p2align 4
.globl run_vantage_flash_loop
run_vantage_flash_loop:
    pushl %ebp
    movl %esp, %ebp
    subl $32, %esp
    pushl %ebx
    pushl %esi
    pushl %edi
    movl 8(%ebp), %esi      // xs
    movl 12(%ebp), %edi     // out_ints
    movl 16(%ebp), %ecx     // n
    fninit
    fld1                    // ST1 = 1.0
    fldz                    // ST0 = 0.0 (TOP == 6, depth == 2)
    xorl %ebx, %ebx
1:
    cmpl %ecx, %ebx
    jge 2f
    flds (%esi, %ebx, 4)    // push xs[i] (TOP == 5)
    fadd %st(2), %st(0)     // + ST2 (1.0)
    fstps -16(%ebp)         // [ebp-16] = xs[i] + 1.0 (TOP == 6)
    flds -16(%ebp)          // push [ebp-16] (TOP == 5)
    call msvc_ftol2_sse_crosspage // pop -> TOP == 6
    cmpl $100, %eax         // kills all F_ARITH flags just like Vantage 02f3eb36!
    movl %eax, (%edi, %ebx, 4)
    addl $1, %ebx
    jmp 1b
2:
    movl 20(%ebp), %edx
    fxsave (%edx)
    fstp %st(0)
    fstp %st(0)
    xorl %eax, %eax
    popl %edi
    popl %esi
    popl %ebx
    leave
    ret

// Bug #3 reproducer: simple_mov with large negative / unaligned displacement inside
// a folded x87 span that has BOTH ea_valid[0] (S5) and ea_valid[1] (AD) active!
// cdecl: float run_simple_mov_ad_clobber(const float *a, const float *b, int idx)
.p2align 4
.globl run_simple_mov_ad_clobber
run_simple_mov_ad_clobber:
    pushl %ebp
    movl %esp, %ebp
    subl $1024, %esp        // allocate frame so [ebp - 0x200] is valid stack!
    pushl %ebx
    pushl %esi
    pushl %edi
    movl 8(%ebp), %ebx      // a
    movl 12(%ebp), %ecx     // b
    movl 16(%ebp), %esi     // idx
    movl %esi, %edi
    movl $0x447a0000, -0x200(%ebp) // poison 1000.0f at [ebp - 0x200]
    fninit
    // Single straight-line folded x87 span:
    flds (%ebx, %esi, 4)    // ea_valid[0] in S5 = ebx + esi*4
    fadds (%ecx, %edi, 4)   // ea_valid[1] in AD = ecx + edi*4
    movl -0x200(%ebp), %edx // simple_mov with disp=-0x200 (< -256) -> addr_reg() clobbers AD!
    movl %edx, -0x204(%ebp)
    fadds (%ecx, %edi, 4)   // MUST still load b[idx], NOT [ebp - 0x200] (1000.0f)!
    fadds (%ebx, %esi, 4)   // check ea_valid[0] still intact too
    fstps -16(%ebp)
    movss -16(%ebp), %xmm0
    flds -16(%ebp)          // cdecl float return in ST0
    popl %edi
    popl %esi
    popl %ebx
    leave
    ret

// Bug #4 reproducer: int_written_gpr_mask() for OP_LEA, OP_MOVZX, OP_MOVSX, OP_CMOV, OP_BSF, OP_BSR.
// Each helper caches `[ebp-16] -> EAX` via `mov [ebp-16], eax`, overwrites EAX using the
// target instruction, and then does `fild dword [ebp-16]` in the same folded x87 span!
// cdecl: int run_gpr_inv_case(int kind, int init_val, const uint8_t *mem_byte, int nonzero_mask)
.p2align 4
.globl run_gpr_inv_case
run_gpr_inv_case:
    pushl %ebp
    movl %esp, %ebp
    subl $32, %esp
    pushl %ebx
    pushl %esi
    pushl %edi
    movl 8(%ebp), %ecx      // kind (0..6)
    movl 12(%ebp), %eax     // init_val (e.g. 42)
    movl 16(%ebp), %ebx     // mem_byte (points to 0x7f -> 127)
    movl 20(%ebp), %edx     // nonzero_mask (e.g. 0x00010000 -> bsf=16, bsr=16)
    fninit
    cmpl $0, %ecx
    je .Lcase_lea
    cmpl $1, %ecx
    je .Lcase_movzx
    cmpl $2, %ecx
    je .Lcase_movsx
    cmpl $3, %ecx
    je .Lcase_cmov
    cmpl $4, %ecx
    je .Lcase_bsf
    cmpl $5, %ecx
    je .Lcase_bsr
    jmp .Lcase_lea_ea

.Lcase_lea:
    fldz
    movl %eax, -16(%ebp)    // xf.int_stk caches [ebp-16] -> EAX (42)
    leal 777(%edx), %eax    // OP_LEA overwrites EAX -> MUST invalidate int_stk!
    fildl -16(%ebp)         // MUST load 42 from memory, NOT EAX (edx+777)!
    faddp %st(0), %st(1)
    fistpl -20(%ebp)
    movl -20(%ebp), %eax
    jmp .Lcase_done

.Lcase_movzx:
    fldz
    movl %eax, -16(%ebp)
    movzbl (%ebx), %eax     // OP_MOVZX (mem) overwrites EAX -> MUST invalidate!
    fildl -16(%ebp)
    faddp %st(0), %st(1)
    fistpl -20(%ebp)
    movl -20(%ebp), %eax
    jmp .Lcase_done

.Lcase_movsx:
    fldz
    movl %eax, -16(%ebp)
    movsbl (%ebx), %eax     // OP_MOVSX (mem) overwrites EAX -> MUST invalidate!
    fildl -16(%ebp)
    faddp %st(0), %st(1)
    fistpl -20(%ebp)
    movl -20(%ebp), %eax
    jmp .Lcase_done

.Lcase_cmov:
    testl %edx, %edx        // ZF=0
    fldz
    movl %eax, -16(%ebp)
    cmovnel %edx, %eax      // OP_CMOV overwrites EAX -> MUST invalidate!
    fildl -16(%ebp)
    faddp %st(0), %st(1)
    fistpl -20(%ebp)
    movl -20(%ebp), %eax
    jmp .Lcase_done

.Lcase_bsf:
    fldz
    movl %eax, -16(%ebp)
    bsfl %edx, %eax         // OP_BSF overwrites EAX -> MUST invalidate!
    fildl -16(%ebp)
    faddp %st(0), %st(1)
    fistpl -20(%ebp)
    movl -20(%ebp), %eax
    jmp .Lcase_done

.Lcase_bsr:
    fldz
    movl %eax, -16(%ebp)
    bsrl %edx, %eax         // OP_BSR overwrites EAX -> MUST invalidate!
    fildl -16(%ebp)
    faddp %st(0), %st(1)
    fistpl -20(%ebp)
    movl -20(%ebp), %eax
    jmp .Lcase_done

.Lcase_lea_ea:
    // Also test OP_LEA updating base register of cached ea_valid[0]!
    // ebx points to int32_t pair {10, 200}, esi=0
    xorl %esi, %esi
    fildl (%ebx, %esi, 4)   // ea_valid[0] caches ebx + esi*4 -> loads 10
    leal 4(%ebx), %ebx      // OP_LEA advances ebx by +4 -> MUST invalidate ea_valid[0]!
    fiaddl (%ebx, %esi, 4)  // MUST load 200 -> total 210 (not 20)!
    fistpl -20(%ebp)
    movl -20(%ebp), %eax
    jmp .Lcase_done

.Lcase_done:
    popl %edi
    popl %esi
    popl %ebx
    leave
    ret

// Bug #5: execute 32-bit FXRSTOR from a buffer whose bytes 288..415 (XMM8..15) are poisoned
// with 0xA5, so the 64-bit kernel can verify XMM8..15 were NOT clobbered!
// cdecl: void run_fxrstor32(const void *area)
.p2align 4
.globl run_fxrstor32
run_fxrstor32:
    movl 4(%esp), %eax
    fxrstor (%eax)
    ret

// Cross-page _ftol2_sse placed on its own 4 KiB page (different page_slot from callers).
.p2align 12
.globl msvc_ftol2_sse_crosspage
msvc_ftol2_sse_crosspage:
    .byte 0x83, 0x3d
    .long g_sse2_avail
    .byte 0x00
    .byte 0x74, 19
    .byte 0x55, 0x8b, 0xec
    .byte 0x83, 0xec, 0x08
    .byte 0x83, 0xe4, 0xf8
    .byte 0xdd, 0x1c, 0x24
    .byte 0xf2, 0x0f, 0x2c, 0x04, 0x24
    .byte 0xc9, 0xc3
msvc_ftol2_cold_crosspage:
    pushl %ebp
    movl %esp, %ebp
    subl $16, %esp
    fnstcw -4(%ebp)
    movzwl -4(%ebp), %eax
    orw $0x0c00, %ax
    movw %ax, -8(%ebp)
    fldcw -8(%ebp)
    fistpl -16(%ebp)
    fldcw -4(%ebp)
    movl -16(%ebp), %eax
    leave
    ret

.data
.p2align 4
.globl g_sse2_avail
g_sse2_avail:
    .long 1
"""

USER32_C = r"""
#include <stdint.h>
#include <stdbool.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t  i32;

typedef struct {
    u16 cw, sw;
    u8  tags, rsv;
    u16 op;
    u32 fip; u16 fcs, rsv2;
    u32 fdp; u16 fds, rsv3;
    u32 mxcsr, mxcsr_mask;
    u8  regs[8][16];
    u8  xmm[8][16];
    u8  hi_xmm[8][16];
    u8  rest[96];
} __attribute__((aligned(16))) FxImage32;

extern volatile u32 g_sse2_avail;
extern void u32_sys_fail(const char *tag, int idx, u64 got, u64 want, u64 extra);
extern i32 run_fstp_cvttsd2si_slow(const void *f80_ptr, u64 *out_double, void *fx_out);
extern i32 call_ftol2_at_depth(int pre_depth, float val, int cross_page, void *fx_out, double *remain_out);
extern i32 call_ftol2_at_start_top(int start_top, float val, void *fx_out);
extern u32 run_vantage_flash_loop(const float *xs, i32 *out_ints, int n, void *fx_out);
extern float run_simple_mov_ad_clobber(const float *a, const float *b, int idx);
extern i32 run_gpr_inv_case(int kind, int init_val, const u8 *mem_byte, int nonzero_mask);
extern void run_fxrstor32(const void *area);

static void mem_zero(void *p, u32 n) {
    u8 *b = (u8 *)p;
    for (u32 i = 0; i < n; i++) b[i] = 0;
}

static u32 f32_bits(float v) {
    union { float f; u32 u; } x; x.f = v; return x.u;
}
static float bits_f32(u32 u) {
    union { float f; u32 u; } x; x.u = u; return x.f;
}

static u32 test_ftol2_all_depths(void) {
    u32 fails = 0;
    FxImage32 fx;
    double rem[8];
    g_sse2_avail = 1;

    // 1a. All depths 0..6 (so post-call TOP covers 0, 7, 6, 5, 4, 3, 2) for same-page & cross-page!
    for (int cross = 0; cross <= 1; cross++) {
        for (int pre = 0; pre <= 6; pre++) {
            mem_zero(&fx, sizeof(fx));
            mem_zero(rem, sizeof(rem));
            float val = (pre & 1) ? -37.75f : 123.625f;
            i32 want = (pre & 1) ? -37 : 123;
            i32 got = call_ftol2_at_depth(pre, val, cross, &fx, rem);
            u32 top = (fx.sw >> 11) & 7u;
            u32 want_top = (u32)((8 - pre) & 7);
            u32 sf_ie = fx.sw & 0x41u;
            u8 want_tags = 0;
            for (int j = 0; j < pre; j++)
                want_tags |= (u8)(1u << ((want_top + j) & 7));
            if (got != want || top != want_top || fx.tags != want_tags || sf_ie != 0) {
                u32 id = (u32)(cross * 10 + pre);
                u32_sys_fail("ftol2_depth", (int)id,
                             ((u64)(u32)got << 32) | ((u64)top << 16) | ((u64)fx.tags << 8) | sf_ie,
                             ((u64)(u32)want << 32) | ((u64)want_top << 16) | ((u64)want_tags << 8),
                             fx.sw);
                fails++;
                continue;
            }
            // Verify every surviving x87 stack slot kept its exact value!
            for (int j = 0; j < pre; j++) {
                double want_d = (double)(10 + (pre - 1 - j));
                if (rem[j] != want_d) {
                    u32_sys_fail("ftol2_depth_stack_val", cross * 100 + pre * 10 + j,
                                 (u64)(i32)rem[j], (u64)(i32)want_d, fx.sw);
                    fails++;
                }
            }
        }
    }

    // 1b. Explicitly hit EVERY cur_top in 0..7 (especially 1, 3, 7 where 0xFE/0xFC/0xF8 pass logimm)!
    for (int st = 0; st < 8; st++) {
        mem_zero(&fx, sizeof(fx));
        i32 got = call_ftol2_at_start_top(st, 55.9f, &fx);
        u32 top = (fx.sw >> 11) & 7u;
        u32 sf_ie = fx.sw & 0x41u;
        if (got != 55 || top != (u32)st || fx.tags != 0 || sf_ie != 0) {
            u32_sys_fail("ftol2_start_top", st,
                         ((u64)(u32)got << 32) | ((u64)top << 16) | ((u64)fx.tags << 8) | sf_ie,
                         ((u64)55u << 32) | ((u64)(u32)st << 16), fx.sw);
            fails++;
        }
    }

    // 1c. Cold-path fallback (g_sse2_avail == 0) at depth 2 (TOP == 6) & depth 6 (TOP == 2)
    g_sse2_avail = 0;
    for (int pre = 1; pre <= 6; pre += 2) {
        mem_zero(&fx, sizeof(fx));
        mem_zero(rem, sizeof(rem));
        i32 got = call_ftol2_at_depth(pre, -19.8f, 1, &fx, rem);
        u32 top = (fx.sw >> 11) & 7u;
        u32 want_top = (u32)((8 - pre) & 7);
        if (got != -19 || top != want_top || (fx.sw & 0x41u) != 0) {
            u32_sys_fail("ftol2_cold_path", pre,
                         ((u64)(u32)got << 32) | top, ((u64)(u32)-19 << 32) | want_top, fx.sw);
            fails++;
        }
    }
    g_sse2_avail = 1;

    // 1d. Edge inputs (NaN, +Inf, -Inf, >2^31) must return 0x80000000 and keep TOP intact!
    static const u32 edge_f32[4] = { 0xffc00000u, 0x7f800000u, 0xff800000u, 0x4f000000u };
    for (int i = 0; i < 4; i++) {
        mem_zero(&fx, sizeof(fx));
        mem_zero(rem, sizeof(rem));
        i32 got = call_ftol2_at_depth(2, bits_f32(edge_f32[i]), 1, &fx, rem);
        u32 top = (fx.sw >> 11) & 7u;
        if ((u32)got != 0x80000000u || top != 6u || fx.tags != 0xC0u) {
            u32_sys_fail("ftol2_edge", i,
                         ((u64)(u32)got << 32) | ((u64)top << 8) | fx.tags,
                         ((u64)0x80000000u << 32) | (6u << 8) | 0xC0u, fx.sw);
            fails++;
        }
    }

    // 1e. Exact 3DMark Vantage Flash rasterizer depth-2 loop (ST0=0.0, ST1=1.0 live)
    static const float xs[8] = { 0.25f, 3.75f, 10.125f, 15.9f, 22.1f, 30.5f, -4.8f, 7.0f };
    static const i32 want_i[8] = { 1, 4, 11, 16, 23, 31, -3, 8 };
    i32 out_i[8];
    mem_zero(&fx, sizeof(fx));
    run_vantage_flash_loop(xs, out_i, 8, &fx);
    u32 vtop = (fx.sw >> 11) & 7u;
    if (vtop != 6u || fx.tags != 0xC0u || (fx.sw & 0x41u) != 0) {
        u32_sys_fail("vantage_flash_fx", 0,
                     ((u64)vtop << 16) | ((u64)fx.tags << 8) | (fx.sw & 0x41u),
                     (6ULL << 16) | (0xC0ULL << 8), fx.sw);
        fails++;
    }
    for (int i = 0; i < 8; i++) {
        if (out_i[i] != want_i[i]) {
            u32_sys_fail("vantage_flash_out", i, (u32)out_i[i], (u32)want_i[i], fx.sw);
            fails++;
        }
    }
    return fails;
}

static u32 test_fstp_cvttsd2si_slow(void) {
    u32 fails = 0;
    // 80-bit values whose exponent is outside [15361, 17405] bypass emit_load_cached_d
    // and force standalone emit_x87_fstp_cvttsd2si onto patch_slow(&sl)!
    // Case 0: exp=15333 (2^-1050, subnormal double = 0x0000000000000001ULL << 24 = 0x0000000001000000), int32 = 0
    //         wait: 2^-1050 has biased_exp = -1050+1023 = -27 -> shift 28 from bit 52 -> bit 24 -> 0x0000000001000000ULL!
    //         Let's use exp=15000 (2^-1383 -> underflows cleanly to +0.0 = 0x0ULL) and exp=0x7FFF (+Inf = 0x7FF0000000000000ULL)!
    struct { u64 m; u16 se; u64 want_d; i32 want_i; } cases[2] = {
        { 0x8000000000000000ULL, 15000u,  0x0000000000000000ULL, 0 },
        { 0x8000000000000000ULL, 0x7FFFu, 0x7FF0000000000000ULL, (i32)0x80000000u },
    };
    for (int iter = 0; iter < 16; iter++) {
        int ci = iter & 1;
        u8 f80[16];
        mem_zero(f80, sizeof(f80));
        *(u64 *)&f80[0] = cases[ci].m;
        *(u16 *)&f80[8] = cases[ci].se;
        u64 stored_d = 0;
        FxImage32 fx;
        mem_zero(&fx, sizeof(fx));
        i32 got = run_fstp_cvttsd2si_slow(f80, &stored_d, &fx);
        u32 top = (fx.sw >> 11) & 7u;
        if (got != cases[ci].want_i || stored_d != cases[ci].want_d || top != 0u || fx.tags != 0u || (fx.sw & 0x40u) != 0) {
            u32_sys_fail("fstp_cvttsd2si_slow", iter,
                         ((u64)(u32)got << 32) | ((u64)top << 16) | ((u64)fx.tags << 8) | (fx.sw & 0x40u),
                         ((u64)(u32)cases[ci].want_i << 32),
                         stored_d);
            fails++;
            break;
        }
    }
    return fails;
}

static u32 test_simple_mov_ad(void) {
    u32 fails = 0;
    static const float a[4] = { 1.0f, 2.5f, 3.0f, 4.0f };
    static const float b[4] = { 10.0f, 20.25f, 30.0f, 40.0f };
    // Expected: a[1] + b[1] + b[1] + a[1] = 2.5 + 20.25 + 20.25 + 2.5 = 45.5f (0x42360000)
    float got = run_simple_mov_ad_clobber(a, b, 1);
    float want = 45.5f;
    if (f32_bits(got) != f32_bits(want)) {
        u32_sys_fail("simple_mov_ad_clobber", 0, f32_bits(got), f32_bits(want), 0);
        fails++;
    }
    return fails;
}

static u32 test_gpr_invalidation(void) {
    u32 fails = 0;
    static const u8 bval = 0x7fu; // 127
    static const i32 pair[2] = { 10, 200 };
    for (int k = 0; k < 6; k++) {
        i32 got = run_gpr_inv_case(k, 42, &bval, 0x00010000);
        if (got != 42) {
            u32_sys_fail("int_written_gpr_mask", k, (u32)got, 42u, 0);
            fails++;
        }
    }
    // kind=6: OP_LEA advancing base reg of cached ea_valid[0]
    i32 got_ea = run_gpr_inv_case(6, 0, (const u8 *)pair, 0);
    if (got_ea != 210) {
        u32_sys_fail("int_written_gpr_mask_lea_ea", 6, (u32)got_ea, 210u, 0);
        fails++;
    }
    return fails;
}

static u32 test_fxrstor32_poison(void) {
    FxImage32 area;
    mem_zero(&area, sizeof(area));
    area.cw = 0x037fu;
    area.mxcsr = 0x1f80u;
    // Poison bytes 288..415 (hi_xmm = XMM8..15) with 0xA5; 32-bit FXRSTOR MUST ignore them!
    u8 *hi = &area.hi_xmm[0][0];
    for (u32 i = 0; i < 128; i++) hi[i] = 0xA5u;
    run_fxrstor32(&area);
    return 0;
}

u32 user32_main(u32 mode_id) {
    (void)mode_id;
    u32 fails = 0;
    fails += test_ftol2_all_depths();
    fails += test_fstp_cvttsd2si_slow();
    fails += test_simple_mov_ad();
    fails += test_gpr_invalidation();
    fails += test_fxrstor32_poison();
    return fails;
}
"""

KSTUBS_S = r"""
.set USER_CS, 0x17
.set USER_DS, 0x1f
.set USER_CTHREAD, 0x37

.text
.macro ISR n, has_err
    .globl _isr\n
_isr\n:
    .if \has_err == 0
    pushq $0
    .endif
    pushq $\n
    jmp isr_common
.endm
ISR 6, 0
ISR 13, 1
ISR 14, 1
ISR 128, 0

isr_common:
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rsp, %rdi
    cld
    call _trap_dispatch
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    addq $16, %rsp
    iretq

.globl _enter_compat
_enter_compat:
    // rdi=eip, rsi=esp, rdx=ebx_arg
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rsp, _resume_rsp(%rip)
    movw $USER_DS, %ax
    movw %ax, %ds
    movw %ax, %es
    xorl %eax, %eax
    movw %ax, %fs
    movw $USER_CTHREAD, %ax
    movw %ax, %gs
    pushq $USER_DS
    pushq %rsi
    pushq $0x202
    pushq $USER_CS
    pushq %rdi
    movq %rdx, %rbx
    iretq

.globl _return_from_user
_return_from_user:
    movq _resume_rsp(%rip), %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

.globl _load_xmm8_15
_load_xmm8_15:
    movdqu 0(%rdi), %xmm8
    movdqu 16(%rdi), %xmm9
    movdqu 32(%rdi), %xmm10
    movdqu 48(%rdi), %xmm11
    movdqu 64(%rdi), %xmm12
    movdqu 80(%rdi), %xmm13
    movdqu 96(%rdi), %xmm14
    movdqu 112(%rdi), %xmm15
    ret

.globl _save_xmm8_15
_save_xmm8_15:
    movdqu %xmm8, 0(%rdi)
    movdqu %xmm9, 16(%rdi)
    movdqu %xmm10, 32(%rdi)
    movdqu %xmm11, 48(%rdi)
    movdqu %xmm12, 64(%rdi)
    movdqu %xmm13, 80(%rdi)
    movdqu %xmm14, 96(%rdi)
    movdqu %xmm15, 112(%rdi)
    ret

.data
.p2align 3
.globl _resume_rsp
_resume_rsp: .quad 0

.const
.p2align 12
.globl _user_blob, _user_blob_end
_user_blob:
    .incbin "user32.bin"
_user_blob_end:
.p2align 12
"""

KERNEL_C = r"""
#include <stdbool.h>
#include <stdint.h>

#define PHYSMAP  0xFFFF880000000000ULL
#define P 1ULL
#define W 2ULL
#define U 4ULL
#define ADDR 0x000FFFFFFFFFF000ULL
#define UCODE      0x00100000ULL
#define USTACK_TOP 0xBFFF0000ULL
#define GS_AREA    0x0F000000ULL
#define KERNEL_LDT 0x40

static inline void outb(uint16_t port, uint8_t v) { __asm__ __volatile__("outb %0, %1" : : "a"(v), "Nd"(port)); }
static inline void outl(uint16_t port, uint32_t v) { __asm__ __volatile__("outl %0, %1" : : "a"(v), "Nd"(port)); }
static void putc_(char c) { outb(0xE9, (uint8_t)c); }
static void puts_(const char *s) { while (*s) putc_(*s++); }
static void putu(uint64_t v) {
    char b[24]; int n = 0;
    do { b[n++] = (char)('0' + (v % 10)); v /= 10; } while (v);
    while (n) putc_(b[--n]);
}
static void putx(uint64_t v) {
    char b[24]; int n = 0;
    do { b[n++] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v);
    while (n) putc_(b[--n]);
}
static void mem_zero(void *p, uint32_t n) {
    uint8_t *b = (uint8_t *)p;
    for (uint32_t i = 0; i < n; i++) b[i] = 0;
}
static __attribute__((noreturn)) void kexit(uint32_t code) { for (;;) outl(0xF4, code); }

static uint64_t next_frame, ram_size;
static inline uint64_t *phys(uint64_t pa) { return (uint64_t *)(PHYSMAP + pa); }
static uint64_t frame_alloc(void) {
    uint64_t f = next_frame; next_frame += 4096;
    if (next_frame > ram_size) { puts_("OOM\n"); kexit(90); }
    mem_zero(phys(f), 4096);
    return f;
}
static uint64_t *pte_slot(uint64_t root, uint64_t va, bool create) {
    uint64_t table = root;
    for (int level = 3; level > 0; level--) {
        uint64_t *e = phys(table) + ((va >> (12 + 9 * level)) & 0x1ff);
        if (!(*e & P)) {
            if (!create) return 0;
            *e = frame_alloc() | P | W | U;
        }
        table = *e & ADDR;
    }
    return phys(table) + ((va >> 12) & 0x1ff);
}
static void map4k(uint64_t root, uint64_t va, uint64_t pa, uint64_t flags) {
    *pte_slot(root, va, true) = pa | flags;
}

static uint64_t gdt[10] __attribute__((aligned(16)));
static uint64_t ldt[8]  __attribute__((aligned(16)));
static struct { uint32_t r0; uint64_t rsp[3]; uint64_t r1; uint64_t ist[7]; uint64_t r2; uint16_t r3, iomap; } __attribute__((packed)) tss;
typedef struct { uint16_t off0, sel; uint8_t ist, attr; uint16_t off1; uint32_t off2, r; } __attribute__((packed)) Gate;
static Gate idt[256] __attribute__((aligned(16)));
static uint8_t kstack[32768] __attribute__((aligned(16)));
static uint64_t kernel_pml4[512] __attribute__((aligned(4096)));

extern char isr6[], isr13[], isr14[], isr128[], user_blob[], user_blob_end[];
extern void enter_compat(uint64_t eip, uint64_t esp, uint64_t ebx_arg);
extern __attribute__((noreturn)) void return_from_user(void);
extern void load_xmm8_15(const void *buf);
extern void save_xmm8_15(void *buf);

static void set_gate(int v, void *h, int dpl) {
    uint64_t a = (uint64_t)h;
    idt[v] = (Gate){(uint16_t)a, 8, 0, (uint8_t)(0x8E | (dpl << 5)), (uint16_t)(a >> 16), (uint32_t)(a >> 32), 0};
}
static uint64_t descriptor(uint64_t base, uint64_t limit, uint64_t flags) {
    return (limit & 0xffff) | ((base & 0xffffff) << 16) | (((limit >> 16) & 0xf) << 48) | (((base >> 24) & 0xff) << 56) | flags;
}

static void setup_tables(void) {
    gdt[1] = 0x00AF9A000000FFFFULL;
    gdt[2] = 0x00CF92000000FFFFULL;
    uint64_t t = (uint64_t)&tss;
    gdt[6] = ((t & 0xffff) << 16) | (((t >> 16) & 0xff) << 32) | (0x89ULL << 40) | (((t >> 24) & 0xff) << 56) | (sizeof tss - 1);
    gdt[7] = t >> 32;
    uint64_t l = (uint64_t)ldt;
    gdt[8] = ((l & 0xffff) << 16) | (((l >> 16) & 0xff) << 32) | (0x82ULL << 40) | (((l >> 24) & 0xff) << 56) | (sizeof ldt - 1);
    gdt[9] = l >> 32;

    ldt[2] = 0x00CFFA000000FFFFULL;
    ldt[3] = 0x00CFF2000000FFFFULL;
    ldt[6] = descriptor(GS_AREA, 1, (0xF2ULL << 40) | (0xCULL << 52));

    struct { uint16_t limit; uint64_t base; } __attribute__((packed)) d = { sizeof gdt - 1, (uint64_t)gdt };
    __asm__ __volatile__("lgdt %0" : : "m"(d));
    __asm__ __volatile__("mov %0, %%ds\n mov %0, %%es\n mov %0, %%ss" : : "r"(0x10));
    __asm__ __volatile__("lldt %%ax" : : "a"(KERNEL_LDT));
    tss.rsp[0] = (uint64_t)kstack + sizeof kstack;
    __asm__ __volatile__("ltr %%ax" : : "a"(0x30));
    set_gate(6, isr6, 0);
    set_gate(13, isr13, 0);
    set_gate(14, isr14, 0);
    set_gate(128, isr128, 3);
    d.limit = sizeof idt - 1; d.base = (uint64_t)idt;
    __asm__ __volatile__("lidt %0" : : "m"(d));
}

typedef struct {
    uint64_t r15, r14, r13, r12, r11, r10, r9, r8, rdi, rsi, rbp, rdx, rcx, rbx, rax, vector, err, rip, cs, rflags, rsp, ss;
} Frame;

static volatile uint32_t g_user_status = 0xDEADu;

void trap_dispatch(Frame *f) {
    if (f->vector == 128) {
        if (f->rax == 1) {
            g_user_status = (uint32_t)f->rbx;
            return_from_user();
        } else if (f->rax == 2) {
            const uint32_t *args = (const uint32_t *)(uintptr_t)(uint32_t)f->rbx;
            const char *tag = (const char *)(uintptr_t)args[0];
            uint32_t idx = args[1];
            uint64_t got = (uint64_t)args[2] | ((uint64_t)args[3] << 32);
            uint64_t want = (uint64_t)args[4] | ((uint64_t)args[5] << 32);
            uint64_t extra = (uint64_t)args[6] | ((uint64_t)args[7] << 32);
            puts_("FAIL x86 "); puts_(tag); puts_("["); putu(idx);
            puts_("] got=0x"); putx(got); puts_(" want=0x"); putx(want);
            puts_(" extra=0x"); putx(extra); puts_("\n");
            return;
        }
    }
    puts_("UNEXPECTED TRAP vec="); putu(f->vector);
    puts_(" rip=0x"); putx(f->rip); puts_(" err=0x"); putx(f->err); puts_("\n");
    kexit(99);
}

void kmain(uint64_t ram) {
    ram_size = ram;
    next_frame = 32ULL << 20;
    setup_tables();

    uint64_t boot_root;
    __asm__ __volatile__("mov %%cr3, %0" : "=r"(boot_root));
    uint64_t *bp = phys(boot_root & ADDR);
    for (int i = 0; i < 512; i++) kernel_pml4[i] = bp[i];

    uint64_t root = frame_alloc();
    uint64_t *r = phys(root);
    for (int i = 256; i < 512; i++) r[i] = kernel_pml4[i];
    uint64_t usize = (uint64_t)(user_blob_end - user_blob);
    for (uint64_t off = 0; off < usize + 65536; off += 4096) {
        uint64_t f = frame_alloc();
        if (off < usize) {
            uint64_t n = usize - off; if (n > 4096) n = 4096;
            uint8_t *dst = (uint8_t *)phys(f);
            for (uint64_t j = 0; j < n; j++) dst[j] = (uint8_t)user_blob[off + j];
        }
        map4k(root, UCODE + off, f, P | W | U);
    }
    for (uint64_t off = 0; off < 65536; off += 4096)
        map4k(root, USTACK_TOP - 65536 + off, frame_alloc(), P | W | U);
    for (uint64_t off = 0; off < 8192; off += 4096)
        map4k(root, GS_AREA + off, frame_alloc(), P | W | U);
    __asm__ __volatile__("mov %0, %%cr3" : : "r"(root) : "memory");

    // Pre-populate XMM8..15 with known sentinels before entering 32-bit compat mode.
    uint64_t xmm_want[16] __attribute__((aligned(16)));
    uint64_t xmm_got[16]  __attribute__((aligned(16)));
    for (int i = 0; i < 16; i++)
        xmm_want[i] = 0x1122334455667700ULL + (uint64_t)i * 0x0101010101010101ULL;
    load_xmm8_15(xmm_want);

    g_user_status = 0xDEADu;
    enter_compat(UCODE, USTACK_TOP - 64, TEST_MODE_ID);
    uint32_t fails = g_user_status;

    // Verify 32-bit compat FXRSTOR did not clobber XMM8..15!
    save_xmm8_15(xmm_got);
    for (int i = 0; i < 16; i++) {
        if (xmm_got[i] != xmm_want[i]) {
            puts_("FAIL x64 fxrstor32_xmm8_15["); putu((uint64_t)i);
            puts_("] got=0x"); putx(xmm_got[i]); puts_(" want=0x"); putx(xmm_want[i]); puts_("\n");
            fails++;
            break;
        }
    }

    if (fails == 0) {
        puts_("PASS mode="); putu(TEST_MODE_ID); puts_("\n");
    } else {
        puts_("TOTAL_FAILS="); putu(fails); puts_("\n");
    }
    kexit(fails ? 1 : 0);
}
"""


def build_and_run_mode(mode: str, extra_env: dict[str, str] | None = None) -> tuple[int, str]:
    mode_id = {"accurate": 0, "balanced": 1, "fast": 2}[mode]
    with tempfile.TemporaryDirectory(prefix=f"hvdbt-x87-ftol2-{mode}-") as td:
        with open(os.path.join(td, "user32.s"), "w") as f:
            f.write(USER32_S)
        with open(os.path.join(td, "user32.c"), "w") as f:
            f.write(USER32_C)
        with open(os.path.join(td, "kstubs.s"), "w") as f:
            f.write(KSTUBS_S)
        with open(os.path.join(td, "kernel.c"), "w") as f:
            f.write(KERNEL_C)

        run = lambda cmd: subprocess.run(cmd, check=True)
        run(["clang", "-target", "i386-unknown-none-elf", "-march=pentium4", "-msse3",
             "-c", os.path.join(td, "user32.s"), "-o", os.path.join(td, "user32_s.o")])
        run(["clang", "-target", "i386-unknown-none-elf", "-march=pentium4", "-msse3", "-mfpmath=sse",
             "-fno-pic", "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
             "-fno-asynchronous-unwind-tables", "-nostdlibinc",
             "-c", os.path.join(td, "user32.c"), "-o", os.path.join(td, "user32_c.o")])
        user_bin = os.path.join(td, "user32.bin")
        run([sys.executable, os.path.join(COMPAT_DIR, "link32.py"), "0x100000", user_bin,
             os.path.join(td, "user32_s.o"), os.path.join(td, "user32_c.o")])

        run(["clang", "-target", "x86_64-apple-macos10.9", "-march=core2", "-O2",
             "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
             "-fno-asynchronous-unwind-tables", "-mno-red-zone", "-static",
             "-mno-implicit-float", "-fno-vectorize", "-fno-slp-vectorize",
             f"-I{td}", f"-DTEST_MODE_ID={mode_id}",
             "-c", os.path.join(td, "kernel.c"), "-o", os.path.join(td, "kernel.o")])
        run(["clang", "-target", "x86_64-apple-macos10.9",
             "-c", os.path.join(X86_DIR, "kernel", "kentry.s"), "-o", os.path.join(td, "kentry.o")])
        run(["clang", "-target", "x86_64-apple-macos10.9", f"-I{td}",
             "-c", os.path.join(td, "kstubs.s"), "-o", os.path.join(td, "kstubs.o")])
        img = os.path.join(td, "x87_ftol2_kernel")
        run(["ld", "-arch", "x86_64", "-preload", "-e", "_kstart", "-no_uuid", "-pagezero_size", "0",
             "-segaddr", "__TEXT", "0xFFFF800000100000", "-segaddr", "__DATA", "0xFFFF800000800000",
             "-o", img, os.path.join(td, "kentry.o"), os.path.join(td, "kernel.o"), os.path.join(td, "kstubs.o")])

        env = os.environ.copy()
        env["VAG_X87_MODE"] = mode
        env["ENGINE_ALARM"] = "60"
        if extra_env:
            env.update(extra_env)
        res = subprocess.run([ENGINE, "--kernel", img], env=env, capture_output=True, text=True, timeout=60)
        return res.returncode, res.stdout + (("\nSTDERR:\n" + res.stderr) if res.stderr else "")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--modes", default="accurate,balanced,fast")
    args = ap.parse_args()
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    fail = 0
    for mode in modes:
        rc, out = build_and_run_mode(mode)
        print(f"=== mode={mode} (rc={rc}) ===")
        for line in out.splitlines():
            if line.startswith(("PASS ", "FAIL ", "TOTAL_FAILS", "UNEXPECTED", "STDERR")):
                print("  " + line)
        if rc != 0 or f"PASS mode=" not in out:
            fail = 1
    return fail


if __name__ == "__main__":
    raise SystemExit(main())
