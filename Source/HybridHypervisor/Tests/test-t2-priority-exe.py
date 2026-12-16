#!/usr/bin/env python3
"""Phase 1 End-to-End Per-Process Priority Optimization Test & Benchmark Suite.

Verifies LC_HVDBT_PRIORITY_PAGES (HVPRIO01), LC_HVDBT_PRIORITY_HASHES, AOT_PRIO_PINNED,
0-ms immediate Tier-2 promotion, and Max-Aggression Tier-2 budgets bit-for-bit against Rosetta:
  1. 0-ms / 1-hit immediate promotion WITHOUT LC_HVDBT_T2_EAGER=1 on priority page
     (while identical non-priority control page does NOT promote).
  2. LC_HVDBT_PRIORITY_HASHES env-var hash specification path.
  3. Max-tier (tier=2) Max-Aggression mode:
     - 4x unrolling for a 24-insn loop (normal Tier-2 uses 2x, Max uses 4x).
     - Deep inlining of a 70-insn leaf callee + 6 total call sites (normal caps 64 insns / 4 calls;
       Max unlocks 96 insns / 6 calls) with measurable speedup.
  4. AOT_PRIO_PINNED eviction survival under a tiny LC_HVDBT_AOT_MAX_BYTES cap:
     - Populate 12 noise T2 loops + 1 pinned priority loop (arriving LAST) under a tight 4 KiB cap.
     - Verify on-disk HVDBTAOT header (file_bytes <= cap, pinned_entry_count == 1, heavy eviction).
     - Warm reload (0 samples, NO EAGER): prove pinned priority block survives & direct-attaches
       while non-pinned T2/T1 noise blocks were evicted.
"""
import argparse
import os
import re
import statistics
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


# Exact port of Source/HybridHypervisor/Sources/CEngine/aot_cache.c aot_xxh64() & aot_hash_page().
AOT_XXH_PAGE_SEED = 0x4856444254504147  # "HVDBTPAG"
XXH_P1 = 0x9E3779B185EBCA87
XXH_P2 = 0xC2B2AE3D27D4EB4F
XXH_P3 = 0x165667B19E3779F9
XXH_P4 = 0x85EBCA77C2B2AE63
XXH_P5 = 0x27D4EB2F165667C5
M64 = 0xFFFFFFFFFFFFFFFF


def _rotl64(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & M64


def _xxh_round(acc: int, inp: int) -> int:
    acc = (acc + ((inp * XXH_P2) & M64)) & M64
    acc = _rotl64(acc, 31)
    return (acc * XXH_P1) & M64


def _xxh_merge_round(acc: int, val: int) -> int:
    val = _xxh_round(0, val)
    acc ^= val
    return ((acc * XXH_P1) + XXH_P4) & M64


def aot_xxh64(data: bytes, seed: int) -> int:
    n = len(data)
    p = 0
    if n >= 32:
        v1 = (seed + XXH_P1 + XXH_P2) & M64
        v2 = (seed + XXH_P2) & M64
        v3 = seed & M64
        v4 = (seed - XXH_P1) & M64
        limit = n - 32
        while p <= limit:
            k1, k2, k3, k4 = struct.unpack_from('<QQQQ', data, p)
            v1 = _xxh_round(v1, k1)
            v2 = _xxh_round(v2, k2)
            v3 = _xxh_round(v3, k3)
            v4 = _xxh_round(v4, k4)
            p += 32
        h64 = (_rotl64(v1, 1) + _rotl64(v2, 7) + _rotl64(v3, 12) + _rotl64(v4, 18)) & M64
        h64 = _xxh_merge_round(h64, v1)
        h64 = _xxh_merge_round(h64, v2)
        h64 = _xxh_merge_round(h64, v3)
        h64 = _xxh_merge_round(h64, v4)
    else:
        h64 = (seed + XXH_P5) & M64

    h64 = (h64 + n) & M64
    while p + 8 <= n:
        k1 = _xxh_round(0, struct.unpack_from('<Q', data, p)[0])
        h64 ^= k1
        h64 = ((_rotl64(h64, 27) * XXH_P1) + XXH_P4) & M64
        p += 8
    if p + 4 <= n:
        h64 ^= (struct.unpack_from('<I', data, p)[0] * XXH_P1) & M64
        h64 = ((_rotl64(h64, 23) * XXH_P2) + XXH_P3) & M64
        p += 4
    while p < n:
        h64 ^= (data[p] * XXH_P5) & M64
        h64 = (_rotl64(h64, 11) * XXH_P1) & M64
        p += 1

    h64 ^= h64 >> 33
    h64 = (h64 * XXH_P2) & M64
    h64 ^= h64 >> 29
    h64 = (h64 * XXH_P3) & M64
    h64 ^= h64 >> 32
    return h64


def aot_hash_page(page4096: bytes) -> int:
    assert len(page4096) == 4096
    return aot_xxh64(page4096, AOT_XXH_PAGE_SEED)


def write_hvprio_file(path: Path, entries: list[tuple[int, int]]) -> None:
    buf = bytearray()
    buf += struct.pack('<8sII', b'HVPRIO01', 1, len(entries))
    for h, tier in entries:
        buf += struct.pack('<QB7x', h, tier)
    path.write_bytes(buf)


def build_noise_loops_asm() -> str:
    parts = []
    for k in range(12):
        c1 = 0x10203041 + k * 0x10101
        c2 = 0x2468ACE1 + k * 0x20203
        parts.append(f"""
.balign 4096
.globl _asm_noise_loop_{k}
_asm_noise_loop_{k}:
    pushq %rbp
    movq %rsp, %rbp
    subq $32, %rsp
    movq %rsi, -8(%rbp)
    movq %rsi, %rax
    xorq ${c1}, %rax
    movq %rax, -16(%rbp)
    movq %rdi, %rcx
    movq %rsi, %rdx
    movq ${c2}, %r8
.Lnoise_head_{k}:
    addq -8(%rbp), %rax
    xorq %rcx, %rax
    rolq $3, %rax
    addq ${c1}, %rdx
    xorq %rax, %rdx
    rorq $5, %rdx
    movq %rdx, -8(%rbp)
    addq -16(%rbp), %r8
    xorq %rdx, %r8
    rolq $7, %r8
    movq %r8, -16(%rbp)
    addq %r8, %rax
    xorq ${c2}, %rax
    addq %rdx, %rax
    rolq $1, %rax
    xorq %r8, %rdx
    addq %rcx, %r8
    decq %rcx
    jnz .Lnoise_head_{k}
    xorq %rdx, %rax
    xorq %r8, %rax
    xorq -8(%rbp), %rax
    xorq -16(%rbp), %rax
    movq %rbp, %rsp
    popq %rbp
    ret
""")
    return "\n".join(parts)


GUEST_ASM = r"""
.text

/* ============================================================================
 * PAGE A: Priority immediate-promotion test loop (uses stack slots -> huge T2 speedup)
 * uint64_t asm_prio_loop(uint64_t iters, uint64_t seed)
 * ============================================================================ */
.balign 4096
.globl _asm_prio_loop
_asm_prio_loop:
    pushq %rbp
    movq %rsp, %rbp
    subq $32, %rsp
    movq %rsi, -8(%rbp)
    movq %rsi, %rax
    xorq $0x13579BDF, %rax
    movq %rax, -16(%rbp)
    movq %rdi, %rcx
    movq %rsi, %rdx
.Lprio_head:
    addq -8(%rbp), %rax
    xorq %rcx, %rax
    rolq $5, %rax
    addq $0x10203041, %rdx
    xorq %rax, %rdx
    rorq $7, %rdx
    movq %rdx, -8(%rbp)
    addq -16(%rbp), %rax
    xorq %rdx, -16(%rbp)
    decq %rcx
    jnz .Lprio_head
    xorq %rdx, %rax
    xorq -8(%rbp), %rax
    xorq -16(%rbp), %rax
    movq %rbp, %rsp
    popq %rbp
    ret

/* ============================================================================
 * PAGE B: Identical control loop on a separate 4KB page (distinct XXH64)
 * uint64_t asm_ctrl_loop(uint64_t iters, uint64_t seed)
 * ============================================================================ */
.balign 4096
.globl _asm_ctrl_loop
_asm_ctrl_loop:
    pushq %rbp
    movq %rsp, %rbp
    subq $32, %rsp
    movq %rsi, -8(%rbp)
    movq %rsi, %rax
    xorq $0x2468ACE1, %rax
    movq %rax, -16(%rbp)
    movq %rdi, %rcx
    movq %rsi, %rdx
.Lctrl_head:
    addq -8(%rbp), %rax
    xorq %rcx, %rax
    rolq $5, %rax
    addq $0x55667789, %rdx
    xorq %rax, %rdx
    rorq $7, %rdx
    movq %rdx, -8(%rbp)
    addq -16(%rbp), %rax
    xorq %rdx, -16(%rbp)
    decq %rcx
    jnz .Lctrl_head
    xorq %rdx, %rax
    xorq -8(%rbp), %rax
    xorq -16(%rbp), %rax
    movq %rbp, %rsp
    popq %rbp
    ret

/* ============================================================================
 * PAGE C: 19-instruction array IV-fold + LDP + 4-way independent accumulator loop
 * (normal Tier-2: bcnt=19 > 10 -> 2x unroll; Max tier=2: bcnt=19 <= 40 -> 4x unroll!)
 * uint64_t asm_max_unroll_24(const uint64_t *arr, uint64_t n_blocks, uint64_t seed)
 * ============================================================================ */
.balign 4096
.globl _asm_max_unroll_24
_asm_max_unroll_24:
    movq %rsi, %rcx
    movq %rdx, %r8
    movq %rdx, %r9
    movq %rdx, %r10
    movq %rdx, %r11
    xorq $0x31415927, %r9
    addq $0x27182819, %r10
    xorq $0x16180339, %r11
.Lu24_head:
    movq 0(%rdi), %rsi
    movq 8(%rdi), %rdx
    addq %rsi, %r8
    xorq %rdx, %r9
    movq 16(%rdi), %rsi
    movq 24(%rdi), %rdx
    addq %rsi, %r10
    xorq %rdx, %r11
    rolq $3, %r8
    rorq $5, %r9
    rolq $7, %r10
    rorq $11, %r11
    addq %r9, %r8
    xorq %r10, %r9
    addq %r11, %r10
    xorq %r8, %r11
    addq $32, %rdi
    decq %rcx
    jnz .Lu24_head
    movq %r8, %rax
    xorq %r9, %rax
    addq %r10, %rax
    xorq %r11, %rax
    ret

/* ============================================================================
 * PAGE D: Deep inlining test — 6 call sites including a 70-insn parallel leaf callee!
 * Normal Tier-2 caps max_inline_insns=64 & max_inline_calls=4 (cannot inline 70-insn callee);
 * Max tier=2 unlocks max_inline_insns=96 & max_inline_calls=6 (inlines ALL 6 calls!)
 * uint64_t asm_max_deep_inline(uint64_t iters, uint64_t seed)
 * ============================================================================ */
.balign 4096
.globl _asm_max_deep_inline
_asm_max_deep_inline:
    pushq %rbp
    movq %rsp, %rbp
    subq $32, %rsp
    pushq %rbx
    movq %rsi, -8(%rbp)
    movq %rsi, -16(%rbp)
    movq %rdi, %rcx
    movq %rsi, %rax
    movq $0x123456789ABCDEF1, %rbx
.Ldi_head:
    movq -8(%rbp), %rdi
    movq %rcx, %rsi
    call _leaf_mix_70
    xorq %rax, -16(%rbp)
    movq -16(%rbp), %rdi
    movq %rcx, %rsi
    call _leaf_mix_8
    addq %rax, -8(%rbp)
    movq -8(%rbp), %rdi
    movq %rbx, %rsi
    call _leaf_mix_8
    xorq %rax, %rbx
    movq %rbx, %rdi
    movq %rcx, %rsi
    call _leaf_mix_8
    addq %rax, -16(%rbp)
    movq -16(%rbp), %rdi
    movq %rbx, %rsi
    call _leaf_mix_8
    xorq %rax, -8(%rbp)
    movq -8(%rbp), %rdi
    movq %rcx, %rsi
    call _leaf_mix_8
    addq %rax, %rbx
    decq %rcx
    jnz .Ldi_head
    movq %rbx, %rax
    xorq -8(%rbp), %rax
    xorq -16(%rbp), %rax
    popq %rbx
    movq %rbp, %rsp
    popq %rbp
    ret

/* 70-instruction 4-way parallel pure leaf callee (>64, <=96, no mem stores, no rsp writes) */
.balign 16
_leaf_mix_70:
    movq %rdi, %r8
    movq %rsi, %r9
    movq %rdi, %r10
    movq %rsi, %r11
    xorq $0x10101011, %r8
    addq $0x20202023, %r9
    xorq $0x30303037, %r10
    addq $0x40404041, %r11
    rolq $3, %r8
    rorq $5, %r9
    rolq $7, %r10
    rorq $9, %r11
    addq %rsi, %r8
    xorq %rdi, %r9
    addq %rdi, %r10
    xorq %rsi, %r11
    rolq $11, %r8
    rorq $13, %r9
    rolq $15, %r10
    rorq $17, %r11
    testb $1, %dil
    jz .Lm70_b1
    addq $0x11111111, %r8
    xorq $0x22222223, %r9
    addq $0x33333335, %r10
    xorq $0x44444447, %r11
    jmp .Lm70_j1
.Lm70_b1:
    subq $0x07070707, %r8
    addq $0x0909090B, %r9
    subq $0x0B0B0B0D, %r10
    addq $0x0D0D0D0F, %r11
.Lm70_j1:
    rolq $5, %r8
    rorq $7, %r9
    rolq $9, %r10
    rorq $11, %r11
    addq %r9, %r8
    xorq %r10, %r9
    addq %r11, %r10
    xorq %r8, %r11
    rolq $3, %r8
    rorq $5, %r9
    rolq $7, %r10
    rorq $9, %r11
    testb $2, %sil
    jz .Lm70_b2
    xorq $0x55555555, %r8
    addq $0x66666667, %r9
    xorq $0x77777779, %r10
    addq $0x13371337, %r11
    jmp .Lm70_j2
.Lm70_b2:
    addq $0x33333333, %r8
    xorq $0x44444445, %r9
    addq $0x55555557, %r10
    xorq $0x66666669, %r11
.Lm70_j2:
    rolq $13, %r8
    rorq $15, %r9
    rolq $17, %r10
    rorq $19, %r11
    addq %r10, %r8
    xorq %r11, %r9
    addq %r8, %r10
    xorq %r9, %r11
    xorq $0x13579BDF, %r8
    addq $0x2468ACE1, %r9
    xorq $0x3579BDF1, %r10
    addq $0x468ACE13, %r11
    movq %r8, %rax
    xorq %r9, %rax
    addq %r10, %rax
    xorq %r11, %rax
    ret

/* 8-instruction pure leaf callee */
.balign 16
_leaf_mix_8:
    movq %rdi, %rax
    xorq %rsi, %rax
    rolq $7, %rax
    addq $0x13579BDF, %rax
    xorq %rsi, %rax
    rorq $5, %rax
    addq $0x99, %rax
    ret

/* ============================================================================
 * PAGE E: Priority AOT-Pinned loop (must survive eviction under tiny 4 KiB cap!)
 * uint64_t asm_pinned_loop(uint64_t iters, uint64_t seed)
 * ============================================================================ */
.balign 4096
.globl _asm_pinned_loop
_asm_pinned_loop:
    pushq %rbp
    movq %rsp, %rbp
    subq $32, %rsp
    movq %rsi, -8(%rbp)
    movq %rsi, %rax
    xorq $0x77778889, %rax
    movq %rax, -16(%rbp)
    movq %rdi, %rcx
    movq %rsi, %rdx
    movq $0x19283746, %r8
.Lpin_head:
    addq -8(%rbp), %rax
    xorq %rcx, %rax
    rolq $5, %rax
    addq $0x31415927, %rdx
    xorq %rax, %rdx
    rorq $3, %rdx
    movq %rdx, -8(%rbp)
    addq -16(%rbp), %r8
    xorq %rdx, %r8
    rolq $9, %r8
    movq %r8, -16(%rbp)
    addq %r8, %rax
    xorq %rdx, %rax
    decq %rcx
    jnz .Lpin_head
    xorq %rdx, %rax
    xorq %r8, %rax
    xorq -8(%rbp), %rax
    xorq -16(%rbp), %rax
    movq %rbp, %rsp
    popq %rbp
    ret
""" + build_noise_loops_asm()


GUEST_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>

extern uint64_t asm_prio_loop(uint64_t iters, uint64_t seed);
extern uint64_t asm_ctrl_loop(uint64_t iters, uint64_t seed);
extern uint64_t asm_max_unroll_24(const uint64_t *arr, uint64_t n_blocks, uint64_t seed);
extern uint64_t asm_max_deep_inline(uint64_t iters, uint64_t seed);
extern uint64_t asm_pinned_loop(uint64_t iters, uint64_t seed);
extern uint64_t asm_noise_loop_0(uint64_t iters, uint64_t seed);
extern uint64_t asm_noise_loop_1(uint64_t iters, uint64_t seed);
extern uint64_t asm_noise_loop_2(uint64_t iters, uint64_t seed);
extern uint64_t asm_noise_loop_3(uint64_t iters, uint64_t seed);
extern uint64_t asm_noise_loop_4(uint64_t iters, uint64_t seed);
extern uint64_t asm_noise_loop_5(uint64_t iters, uint64_t seed);
extern uint64_t asm_noise_loop_6(uint64_t iters, uint64_t seed);
extern uint64_t asm_noise_loop_7(uint64_t iters, uint64_t seed);
extern uint64_t asm_noise_loop_8(uint64_t iters, uint64_t seed);
extern uint64_t asm_noise_loop_9(uint64_t iters, uint64_t seed);
extern uint64_t asm_noise_loop_10(uint64_t iters, uint64_t seed);
extern uint64_t asm_noise_loop_11(uint64_t iters, uint64_t seed);

static double now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, 0);
    return (double)tv.tv_sec * 1e3 + (double)tv.tv_usec * 1e-3;
}

static uint64_t run_all_noise(uint64_t iters) {
    typedef uint64_t (*fn_t)(uint64_t, uint64_t);
    fn_t fns[12] = {
        asm_noise_loop_0, asm_noise_loop_1, asm_noise_loop_2, asm_noise_loop_3,
        asm_noise_loop_4, asm_noise_loop_5, asm_noise_loop_6, asm_noise_loop_7,
        asm_noise_loop_8, asm_noise_loop_9, asm_noise_loop_10, asm_noise_loop_11,
    };
    uint64_t acc = 0;
    for (int i = 0; i < 12; i++) {
        acc ^= fns[i](iters, 0x10001ULL * (uint64_t)(i + 1));
    }
    return acc;
}

int flat_main(unsigned long a0, unsigned long a1) {
    uint64_t iters = a1 ? (uint64_t)a1 : 20000000ULL;
    double t0 = now_ms();
    uint64_t h = 0;
    const char *name = "unknown";
    switch (a0) {
        case 1:
            name = "prio_loop";
            h = asm_prio_loop(iters, 0x1122334455667788ULL);
            break;
        case 2:
            name = "ctrl_loop";
            h = asm_ctrl_loop(iters, 0x1122334455667788ULL);
            break;
        case 3: {
            name = "max_unroll_24";
            static uint64_t arr[4096];
            for (int i = 0; i < 4096; i++) arr[i] = 0x9E3779B97F4A7C15ULL * (uint64_t)(i + 1) ^ 0xA5A55A5AULL;
            t0 = now_ms();
            uint64_t passes = iters / 1024ULL;
            if (!passes) passes = 1;
            uint64_t acc = 0xA1B2C3D4E5F60718ULL;
            for (uint64_t p = 0; p < passes; p++) {
                acc = asm_max_unroll_24(arr, 1024ULL, acc ^ p);
            }
            h = acc;
            break;
        }
        case 4:
            name = "max_deep_inline";
            h = asm_max_deep_inline(iters, 0x0F1E2D3C4B5A6978ULL);
            break;
        case 5: {
            // Fill AOT with 12 noise hot loops FIRST, then 1 pinned priority loop LAST!
            name = "aot_evict_fill";
            uint64_t hn = run_all_noise(iters);
            uint64_t hp = asm_pinned_loop(iters, 0xCAFEBABE12345678ULL);
            h = hn ^ hp;
            break;
        }
        case 6:
            name = "aot_pinned_only";
            h = asm_pinned_loop(iters, 0xCAFEBABE12345678ULL);
            break;
        case 7:
            name = "aot_noise_only";
            h = run_all_noise(iters);
            break;
        default:
            return 2;
    }
    double t1 = now_ms();
    printf("CASE %s hash=%016llx\n", name, (unsigned long long)h);
    printf("TIME %s %.3f ms\n", name, t1 - t0);
    return 0;
}
"""


def build_image(hv: Path, work: Path) -> Path:
    x86_dir = hv / 'Tests' / 'x86'
    images = hv / '.build' / 'images'
    flatlibc_o = images / 'flatlibc.o'
    if not flatlibc_o.is_file():
        sys.exit(f'flatlibc.o not found at {flatlibc_o}; run build.sh release first')

    asm_s = work / 't2_prio.s'
    main_c = work / 't2_prio.c'
    asm_o = work / 't2_prio_s.o'
    main_o = work / 't2_prio_c.o'
    img = work / 't_t2_priority_exe'

    asm_s.write_text(GUEST_ASM)
    main_c.write_text(GUEST_C)

    cflags = [
        'xcrun', 'clang', '-target', 'x86_64-apple-macos10.9', '-march=x86-64',
        '-O2', '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
        '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fno-exceptions',
        '-mno-red-zone', '-I', str(x86_dir), '-Wno-incompatible-library-redeclaration',
        '-Wno-format',
    ]
    subprocess.run(cflags + ['-c', str(asm_s), '-o', str(asm_o)], check=True)
    subprocess.run(cflags + ['-c', str(main_c), '-o', str(main_o)], check=True)
    subprocess.run([
        'xcrun', 'ld', '-arch', 'x86_64', '-preload', '-e', '_flat_start', '-no_uuid',
        '-pagezero_size', '0', '-segaddr', '__TEXT', '0x100000000000',
        '-segaddr', '__DATA', '0x100010000000',
        '-o', str(img), str(main_o), str(asm_o), str(flatlibc_o),
    ], check=True)
    return img


def extract_symbol_page_hashes(img: Path, symbols: list[str]) -> dict[str, int]:
    """Read exact 4096-byte guest RAM pages for symbols from Mach-O __TEXT and compute aot_hash_page()."""
    raw = img.read_bytes()
    magic, _, _, _, ncmds, _, _, _ = struct.unpack_from('<IIIIIIII', raw, 0)
    assert magic == 0xFEEDFACF, f'unexpected Mach-O magic {magic:#x}'
    text_vmaddr = text_vmsize = text_fileoff = text_filesize = None
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', raw, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname, vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<16sQQQQ', raw, off + 8)
            if segname.rstrip(b'\0') == b'__TEXT':
                text_vmaddr, text_vmsize, text_fileoff, text_filesize = vmaddr, vmsize, fileoff, filesize
                break
        off += cmdsize
    assert text_vmaddr is not None, '__TEXT segment not found'

    nm_out = subprocess.check_output(['xcrun', 'nm', '-n', str(img)], text=True)
    sym_addr: dict[str, int] = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] in symbols:
            sym_addr[parts[2]] = int(parts[0], 16)

    out: dict[str, int] = {}
    for sym in symbols:
        assert sym in sym_addr, f'symbol {sym} not found in {img}'
        va = sym_addr[sym]
        page_va = va & ~0xFFF
        rel = page_va - text_vmaddr
        assert 0 <= rel < text_vmsize
        page = bytearray(4096)
        if rel < text_filesize:
            avail = min(4096, text_filesize - rel)
            page[:avail] = raw[text_fileoff + rel : text_fileoff + rel + avail]
        out[sym] = aot_hash_page(bytes(page))
    return out


def parse_output(stdout: str, stderr: str) -> tuple[dict[str, str], dict[str, float], dict[str, int]]:
    hashes: dict[str, str] = {}
    times: dict[str, float] = {}
    stats: dict[str, int] = {}
    for line in stdout.splitlines():
        m = re.match(r'^CASE (\S+) hash=(\S+)$', line.strip())
        if m:
            hashes[m.group(1)] = m.group(2)
        m = re.match(r'^TIME (\S+) ([0-9.]+) ms$', line.strip())
        if m:
            times[m.group(1)] = float(m.group(2))
    for line in reversed(stderr.splitlines()):
        if line.startswith('[hvdbt-t2-summary]'):
            for km in re.finditer(r'(\w+)=(\d+)', line):
                stats[km.group(1)] = int(km.group(2))
            break
    return hashes, times, stats


def run_cmd(cmd: list[str], extra_env: dict[str, str], label: str) -> tuple[dict[str, str], dict[str, float], dict[str, int], str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith('LC_HVDBT') and k != 'ENGINE_FAST_FLAGS'}
    env.update(extra_env)
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)
    if res.returncode != 0:
        sys.stderr.write(f'FAIL [{label}] rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}\n')
        raise SystemExit(1)
    hashes, times, stats = parse_output(res.stdout, res.stderr)
    return hashes, times, stats, res.stderr


def run_median(cmd: list[str], extra_env: dict[str, str], label: str, runs: int = 3):
    all_times: dict[str, list[float]] = {}
    last_h, last_s, last_e = {}, {}, ''
    for r in range(runs):
        h, t, s, e = run_cmd(cmd, extra_env, f'{label}#{r}')
        if last_h and h != last_h:
            sys.stderr.write(f'FAIL [{label}] nondeterministic hash!\nprev={last_h}\ncur={h}\n')
            raise SystemExit(1)
        last_h, last_s, last_e = h, s, e
        for k, v in t.items():
            all_times.setdefault(k, []).append(v)
    med = {k: statistics.median(vs) for k, vs in all_times.items()}
    return last_h, med, last_s, last_e


def verify_hashes(label: str, got: dict[str, str], ref: dict[str, str]) -> None:
    if got != ref:
        sys.stderr.write(f'FAIL [{label}] bit-for-bit mismatch vs Rosetta!\nRosetta: {ref}\nEngine:  {got}\n')
        raise SystemExit(1)


def read_aot_header(path: Path) -> dict[str, int]:
    raw = path.read_bytes()
    assert len(raw) >= 72
    magic, ver, hbytes, abi, buckets, entries, t2_entries, pinned_entries, idx_off, pay_off, file_bytes, crc = (
        struct.unpack_from('<8sIIQIIIIQQQQ', raw, 0)
    )
    assert magic == b'HVDBTAOT', f'bad AOT magic {magic!r}'
    assert ver == 2 and hbytes == 72
    return {
        'entry_count': entries,
        't2_entry_count': t2_entries,
        'pinned_entry_count': pinned_entries,
        'file_bytes': file_bytes,
        'disk_len': len(raw),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--runs', type=int, default=3, help='Benchmark repetitions (median)')
    args = ap.parse_args()

    here = Path(__file__).resolve().parent
    hv = here.parent
    engine = hv / '.build/release/engine-run'
    flatrun = hv / '.build/images/flatrun'
    if not engine.is_file() or not flatrun.is_file():
        sys.exit('engine-run or flatrun not found; run build.sh release first')

    with tempfile.TemporaryDirectory(prefix='hvdbt-t2-priority-') as td:
        work = Path(td)
        img = build_image(hv, work)

        syms = [
            '_asm_prio_loop',
            '_asm_ctrl_loop',
            '_asm_max_unroll_24',
            '_asm_max_deep_inline',
            '_asm_pinned_loop',
        ]
        page_hashes = extract_symbol_page_hashes(img, syms)
        assert len(set(page_hashes.values())) == len(syms), f'unexpected hash collision: {page_hashes}'

        base_env = {'ENGINE_FAST_FLAGS': '1', 'LC_HVDBT_T2_STATS': '1'}
        eager_env = {**base_env, 'LC_HVDBT_T2_EAGER': '1'}
        no_sample_env = {**base_env, 'LC_HVDBT_T2_THRESH': '100', 'LC_HVDBT_T2_WINDOW_MS': '2000'}

        errs: list[str] = []

        # ====================================================================
        # TEST A: 0-ms Immediate Promotion WITHOUT LC_HVDBT_T2_EAGER=1
        # (Priority page promotes immediately; non-priority control page does NOT!)
        # ====================================================================
        prio_a_file = work / 'prio_a.bin'
        write_hvprio_file(prio_a_file, [(page_hashes['_asm_prio_loop'], 1)])
        strict_no_eager = {**no_sample_env, 'LC_HVDBT_PRIORITY_PAGES': str(prio_a_file)}

        ros_a1_h, ros_a1_t, _, _ = run_median(['arch', '-x86_64', str(flatrun), str(img), '1', '15000000'], {}, 'ros-a1', args.runs)
        ros_a2_h, ros_a2_t, _, _ = run_median(['arch', '-x86_64', str(flatrun), str(img), '2', '15000000'], {}, 'ros-a2', args.runs)

        eng_a1_h, eng_a1_t, eng_a1_s, _ = run_median([str(engine), str(img), '1', '15000000'], strict_no_eager, 'eng-a1-prio', args.runs)
        verify_hashes('testA-prio-file', eng_a1_h, ros_a1_h)

        eng_a2_h, eng_a2_t, eng_a2_s, _ = run_median([str(engine), str(img), '2', '15000000'], strict_no_eager, 'eng-a2-ctrl', args.runs)
        verify_hashes('testA-ctrl-page', eng_a2_h, ros_a2_h)

        # Also test LC_HVDBT_PRIORITY_HASHES env var without a sidecar file!
        env_spec_cfg = {**no_sample_env, 'LC_HVDBT_PRIORITY_HASHES': f"{page_hashes['_asm_prio_loop']:016x}:1"}
        eng_a3_h, eng_a3_t, eng_a3_s, _ = run_cmd([str(engine), str(img), '1', '15000000'], env_spec_cfg, 'eng-a3-envspec')
        verify_hashes('testA-prio-envspec', eng_a3_h, ros_a1_h)

        if eng_a1_s.get('priority_pages_loaded', 0) != 1 or eng_a1_s.get('priority_pages_matched', 0) < 1 or eng_a1_s.get('priority_t2_promoted', 0) < 1:
            errs.append(f'Test A1 (prio file, no EAGER) failed to immediately promote: {eng_a1_s}')
        if eng_a2_s.get('priority_pages_matched', 0) != 0 or eng_a2_s.get('priority_t2_promoted', 0) != 0 or eng_a2_s.get('promoted', 0) != 0:
            errs.append(f'Test A2 (non-priority control page) unexpectedly promoted: {eng_a2_s}')
        if eng_a3_s.get('priority_pages_loaded', 0) != 1 or eng_a3_s.get('priority_t2_promoted', 0) < 1:
            errs.append(f'Test A3 (LC_HVDBT_PRIORITY_HASHES) failed to immediately promote: {eng_a3_s}')

        # ====================================================================
        # TEST B: Max-Aggression Mode (tier=2) WITHOUT EAGER (pure priority promotion!)
        #   B1: 24-insn stack-heavy loop (tier=1 -> 2x unroll; tier=2 -> 4x unroll!)
        #   B2: 6 call sites incl. 70-insn leaf callee (tier=1 -> 0 inline; tier=2 -> 6 inline!)
        # ====================================================================
        prio_b1_hi = work / 'prio_b1_hi.bin'
        prio_b1_max = work / 'prio_b1_max.bin'
        write_hvprio_file(prio_b1_hi, [(page_hashes['_asm_max_unroll_24'], 1)])
        write_hvprio_file(prio_b1_max, [(page_hashes['_asm_max_unroll_24'], 2)])

        ros_b1_h, ros_b1_t, _, _ = run_median(['arch', '-x86_64', str(flatrun), str(img), '3', '30000000'], {}, 'ros-b1', args.runs)
        hi_b1_h, hi_b1_t, hi_b1_s, _ = run_median([str(engine), str(img), '3', '30000000'],
                                                  {**no_sample_env, 'LC_HVDBT_PRIORITY_PAGES': str(prio_b1_hi)}, 'eng-b1-hi', args.runs)
        max_b1_h, max_b1_t, max_b1_s, _ = run_median([str(engine), str(img), '3', '30000000'],
                                                     {**no_sample_env, 'LC_HVDBT_PRIORITY_PAGES': str(prio_b1_max)}, 'eng-b1-max', args.runs)
        t1_b1_h, t1_b1_t, _, _ = run_median([str(engine), str(img), '3', '30000000'],
                                            {**base_env, 'LC_HVDBT_NO_T2': '1'}, 'eng-b1-t1', args.runs)
        verify_hashes('testB1-hi', hi_b1_h, ros_b1_h)
        verify_hashes('testB1-max', max_b1_h, ros_b1_h)
        verify_hashes('testB1-t1', t1_b1_h, ros_b1_h)

        if hi_b1_s.get('promoted', 0) != 1 or hi_b1_s.get('unroll2', 0) != 1 or hi_b1_s.get('unroll4', 0) != 0:
            errs.append(f'Test B1 (tier=1 High) expected promoted=1, unroll2=1, unroll4=0, got: {hi_b1_s}')
        if max_b1_s.get('promoted', 0) != 1 or max_b1_s.get('unroll4', 0) != 1 or max_b1_s.get('priority_t2_promoted', 0) != 1:
            errs.append(f'Test B1 (tier=2 Max) expected promoted=1, unroll4=1, priority_t2_promoted=1, got: {max_b1_s}')

        prio_b2_hi = work / 'prio_b2_hi.bin'
        prio_b2_max = work / 'prio_b2_max.bin'
        write_hvprio_file(prio_b2_hi, [(page_hashes['_asm_max_deep_inline'], 1)])
        write_hvprio_file(prio_b2_max, [(page_hashes['_asm_max_deep_inline'], 2)])

        ros_b2_h, ros_b2_t, _, _ = run_median(['arch', '-x86_64', str(flatrun), str(img), '4', '8000000'], {}, 'ros-b2', args.runs)
        hi_b2_h, hi_b2_t, hi_b2_s, _ = run_median([str(engine), str(img), '4', '8000000'],
                                                  {**no_sample_env, 'LC_HVDBT_PRIORITY_PAGES': str(prio_b2_hi)}, 'eng-b2-hi', args.runs)
        max_b2_h, max_b2_t, max_b2_s, _ = run_median([str(engine), str(img), '4', '8000000'],
                                                     {**no_sample_env, 'LC_HVDBT_PRIORITY_PAGES': str(prio_b2_max)}, 'eng-b2-max', args.runs)
        verify_hashes('testB2-hi', hi_b2_h, ros_b2_h)
        verify_hashes('testB2-max', max_b2_h, ros_b2_h)

        if hi_b2_s.get('inline', 0) != 0:
            errs.append(f'Test B2 (tier=1 High) expected inline==0 (70-insn callee > 64), got: {hi_b2_s}')
        if max_b2_s.get('inline', 0) < 6 or max_b2_s.get('priority_t2_promoted', 0) != 1:
            errs.append(f'Test B2 (tier=2 Max) expected inline>=6 & priority_t2_promoted==1, got: {max_b2_s}')

        # ====================================================================
        # TEST C: AOT_PRIO_PINNED Eviction Survival under tiny 4 KiB LC_HVDBT_AOT_MAX_BYTES
        # ====================================================================
        aot_file = work / 'pinned_evict.aot'
        prio_c_file = work / 'prio_c.bin'
        write_hvprio_file(prio_c_file, [(page_hashes['_asm_pinned_loop'], 2)])

        ros_c5, _, _, _ = run_cmd(['arch', '-x86_64', str(flatrun), str(img), '5', '3000'], {}, 'ros-c5')
        ros_c6, _, _, _ = run_cmd(['arch', '-x86_64', str(flatrun), str(img), '6', '3000'], {}, 'ros-c6')
        ros_c7, _, _, _ = run_cmd(['arch', '-x86_64', str(flatrun), str(img), '7', '3000'], {}, 'ros-c7')

        # Session 1: Populate 12 noise T2 loops FIRST + 1 pinned T2 loop LAST under a tiny 4 KiB cap!
        tiny_cap = 4096
        fill_env = {
            **eager_env,
            'LC_HVDBT_AOT_CACHE': str(aot_file),
            'LC_HVDBT_AOT_MAX_BYTES': str(tiny_cap),
            'LC_HVDBT_PRIORITY_PAGES': str(prio_c_file),
        }
        c5_h, _, c5_s, _ = run_cmd([str(engine), str(img), '5', '3000'], fill_env, 'eng-c5-fill')
        verify_hashes('testC-fill', c5_h, ros_c5)

        if not aot_file.is_file():
            errs.append('Test C: AOT cache file was not created on exit')
            hdr = {}
        else:
            hdr = read_aot_header(aot_file)
            if hdr['file_bytes'] > tiny_cap or hdr['disk_len'] > tiny_cap:
                errs.append(f'Test C: AOT file exceeded max_bytes cap ({tiny_cap}): {hdr}')
            if hdr['pinned_entry_count'] != 1:
                errs.append(f'Test C: expected pinned_entry_count == 1 in AOT header: {hdr}')
            if hdr['entry_count'] >= 10:
                errs.append(f'Test C: expected heavy eviction (entry_count < 10) under {tiny_cap}B cap, got: {hdr}')

        # Session 2A: Warm reload ONLY pinned loop (NO EAGER, 3000 iters = 0 samples!)
        reload_env = {
            **no_sample_env,
            'LC_HVDBT_AOT_CACHE': str(aot_file),
            'LC_HVDBT_AOT_MAX_BYTES': str(tiny_cap),
            'LC_HVDBT_PRIORITY_PAGES': str(prio_c_file),
        }
        c6_h, _, c6_s, _ = run_cmd([str(engine), str(img), '6', '3000'], reload_env, 'eng-c6-reload-pin')
        verify_hashes('testC-reload-pin', c6_h, ros_c6)

        # Session 2B: Warm reload ONLY the 12 noise loops (NO EAGER, 3000 iters = 0 samples!)
        c7_h, _, c7_s, _ = run_cmd([str(engine), str(img), '7', '3000'], reload_env, 'eng-c7-reload-noise')
        verify_hashes('testC-reload-noise', c7_h, ros_c7)

        if c5_s.get('priority_aot_pinned', 0) != 1:
            errs.append(f'Test C fill expected priority_aot_pinned == 1, got: {c5_s}')
        if c6_s.get('samples', 0) != 0 or c6_s.get('aot_direct', 0) < 1 or c6_s.get('priority_t2_promoted', 0) != 1:
            errs.append(f'Test C pinned reload expected 0 samples & aot_direct>=1 & prio_promoted==1, got: {c6_s}')
        if c7_s.get('aot_direct', 0) >= 6:
            errs.append(f'Test C noise reload expected heavy eviction (aot_direct < 6), got: {c7_s}')

        # The same tier-2 priority entry gets a different codegen budget
        # when the registry grows past 4096 pages. Test both directions
        # against a populated cache, with a positive control for each.
        large = work / 'prio_large.bin'
        write_hvprio_file(large, [(0xABCDEF0000000000 + i, 2) for i in range(4096)] +
                          [(page_hashes['_asm_pinned_loop'], 2)])

        def check_pinned(label, cfg, warm):
            got, _, stats, _ = run_cmd([str(engine), str(img), '6', '3000'], cfg, label)
            verify_hashes(label, got, ros_c6)
            # Eager mode also compiles runtime loops and can attach one of
            # them again in-process even on a cold start. Only the test loop
            # is pinned. A miss must record it, a warm run must attach it.
            valid = (stats.get('priority_t2_promoted') == 1 and
                     stats.get('priority_aot_pinned') == int(not warm))
            if warm:
                valid &= stats.get('compiled') == 0 and stats.get('aot_direct', 0) > 0
            else:
                valid &= stats.get('compiled', 0) > 0
            if not valid:
                errs.append(f'{label}: unexpected reuse of pinned T2 code: {stats}')

        for first, second in [(prio_c_file, large), (large, prio_c_file)]:
            seed = work / (first.stem + '.aot')
            for step, table in [('cold', first), ('warm', first), ('switch', second)]:
                cfg = {**eager_env, 'LC_HVDBT_PRIORITY_PAGES': str(table),
                       'LC_HVDBT_AOT_CACHE': str(seed)}
                label = f'budget-{first.stem}-{step}'
                check_pinned(label, cfg, step == 'warm')

        # Other T2 switches live in the per-block key, so a compatible
        # disk file may load but the old loop must not attach directly.
        baseline = (work / (prio_c_file.stem + '.aot')).read_bytes()
        for option in ('NO_MEM_YMM', 'NO_STK_PROMO', 'NO_UNROLL4', 'MAX96', 'NO_WIDE_POOL',
                       'NO_ACYCLIC', 'NO_INLINE', 'NO_COLD_EXIT', 'NO_PAIR64',
                       'NO_X87_RES', 'NO_MULTIPAGE', 'NO_IC'):
            trial = work / 'option.aot'
            trial.write_bytes(baseline)
            cfg = {**eager_env, 'LC_HVDBT_PRIORITY_PAGES': str(prio_c_file),
                   'LC_HVDBT_AOT_CACHE': str(trial), 'LC_HVDBT_T2_' + option: '1'}
            for step in ('switch', 'warm'):
                label = f'{option}-{step}'
                check_pinned(label, cfg, step == 'warm')

        # ====================================================================
        # TEST D: Bloated >4096-page HVPRIO01 Boot-Storm / Prio-Max Throttle
        # ====================================================================
        bloated_entries = [(0xABCDEF0000000000 + i, 2) for i in range(4500)]
        bloated_entries.append((page_hashes['_asm_max_unroll_24'], 2))
        prio_d_file = work / 'prio_d_bloated.bin'
        write_hvprio_file(prio_d_file, bloated_entries)
        d_env = {**no_sample_env, 'LC_HVDBT_PRIORITY_PAGES': str(prio_d_file)}
        d_h, _, d_s, _ = run_cmd([str(engine), str(img), '3', '30000000'], d_env, 'eng-d-bloated')
        verify_hashes('testD-bloated-hvprio', d_h, ros_b1_h)
        if d_s.get('priority_pages_loaded', 0) != 4501 or d_s.get('priority_t2_promoted', 0) != 0 or d_s.get('unroll4', 0) != 0:
            errs.append(f'Test D expected bloated (>4096) HVPRIO01 to throttle tier=2 prio_eager & unroll4, got: {d_s}')

        # ---- Print Report Table ----
        a1_ms = eng_a1_t['prio_loop']
        a2_ms = eng_a2_t['ctrl_loop']
        a3_ms = eng_a3_t['prio_loop']
        b1_max = max_b1_t['max_unroll_24']
        b1_hi = hi_b1_t['max_unroll_24']
        b1_t1 = t1_b1_t['max_unroll_24']
        b1_ros = ros_b1_t['max_unroll_24']
        b2_max = max_b2_t['max_deep_inline']
        b2_hi = hi_b2_t['max_deep_inline']
        b2_ros = ros_b2_t['max_deep_inline']

        print(f'\n=== Phase 1 Per-Process Priority Optimization Report (median of {args.runs} runs, guest ms) ===')
        print(f'Test A1 (prio file, NO EAGER):   {a1_ms:6.2f} ms (Rosetta {ros_a1_t["prio_loop"]:6.2f} ms, {a2_ms/a1_ms:.2f}x vs ctrl) | loaded={eng_a1_s.get("priority_pages_loaded",0)} matched={eng_a1_s.get("priority_pages_matched",0)} prio_t2={eng_a1_s.get("priority_t2_promoted",0)} prom={eng_a1_s.get("promoted",0)}')
        print(f'Test A2 (ctrl page, NO EAGER):   {a2_ms:6.2f} ms (Rosetta {ros_a2_t["ctrl_loop"]:6.2f} ms) | loaded={eng_a2_s.get("priority_pages_loaded",0)} matched={eng_a2_s.get("priority_pages_matched",0)} prio_t2={eng_a2_s.get("priority_t2_promoted",0)} prom={eng_a2_s.get("promoted",0)}')
        print(f'Test A3 (env hashes, NO EAGER):  {a3_ms:6.2f} ms | loaded={eng_a3_s.get("priority_pages_loaded",0)} matched={eng_a3_s.get("priority_pages_matched",0)} prio_t2={eng_a3_s.get("priority_t2_promoted",0)} prom={eng_a3_s.get("promoted",0)}')
        print(f'Test B1 (24-insn loop 4x unroll): Max(tier=2)={b1_max:6.2f} ms (unroll4={max_b1_s.get("unroll4",0)}) | High(tier=1)={b1_hi:6.2f} ms (unroll2={hi_b1_s.get("unroll2",0)},u4={hi_b1_s.get("unroll4",0)}) | T1={b1_t1:6.2f} ms | Rosetta={b1_ros:6.2f} ms | Max vs T1={b1_t1/b1_max:.2f}x | Max vs High={b1_hi/b1_max:.2f}x')
        print(f'Test B2 (70-insn/6-call inline):  Max(tier=2)={b2_max:6.2f} ms (inline={max_b2_s.get("inline",0)}) | High(tier=1)={b2_hi:6.2f} ms (inline={hi_b2_s.get("inline",0)}) | Rosetta={b2_ros:6.2f} ms | Max vs High={b2_hi/b2_max:.2f}x')
        print(f'Test C  (AOT_PRIO_PINNED {tiny_cap}B): header={hdr} | pin_reload_aot_direct={c6_s.get("aot_direct",0)} (smp={c6_s.get("samples",0)}, prio_t2={c6_s.get("priority_t2_promoted",0)}) | noise_reload_aot_direct={c7_s.get("aot_direct",0)}/12')

        if errs:
            for e in errs:
                sys.stderr.write(f'FAIL: {e}\n')
            return 1

        print('PASS [test-t2-priority-exe]: ALL priority promotion, Max-Aggression (4x unroll + 70-insn/6-call inline), and AOT_PRIO_PINNED survival gates passed with 0-bit diff vs Rosetta!')
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
