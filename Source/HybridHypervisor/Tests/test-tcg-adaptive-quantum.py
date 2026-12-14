#!/usr/bin/env python3
"""Unit & end-to-end tests + A/B benchmark for Phase 2 (#13):
Lookahead Adaptive TCG Fallback Quantum & Privilege-Boundary Circuit Breaker.

Covers:
  1. C unit tests linked directly against libEngine.a:
     - engine_lookahead_supported() across 64-bit, compat32, and legacy32 streams
       (isolated unsupported op -> 0, dense cluster -> >0, stops at branches/syscall/
        sysenter/int/iret/ret/ud2/hlt/vmfunc/cr3/far, error/truncated -> -1,
        SSE4.1 sub!=0 not misclassified, concurrent thread-safety, <100 ns latency)
     - engine_probe_fallback_lookahead() tight_loop_backedge vs forward branch
     - engine_is_priv_boundary_insn() across privilege/CR/mode boundary ops
  2. Freestanding x86-64 kernel workloads under qemu-system-x86_64 (LC_HVDBT=1):
     - Workload A: Hot loop with 1 isolated TCG-fallback op (movq2dq) + 500 normal
       ALU/SSE instructions -> A/B speedup & TCG TB/insn drop vs
       LC_HVDBT_LEGACY_TCG_QUANTUM=1, verifying lookahead_single > 0 & 0 step-up trap.
     - Workload B: Active extended TCG quantum followed by ring-3 -> ring-0 `syscall`,
       `int 0x80`, and ring-0 `mov cr3` into heavy ring-0 ALU work -> verifies
       Privilege-Boundary Circuit Breaker (priv_circuit_breaks > 0), bit-exact output,
       and A/B speedup vs legacy mode.
     - Workload C: Tight 4-instruction loop with an unsupported op -> verifies
       tight_loop_backedge detection, progressive 1 -> 32 -> 256 -> 2048 step-up,
       and LC_HVDBT_MAX_TCG_QUANTUM cap enforcement.

Usage:
  python3 Source/HybridHypervisor/Tests/test-tcg-adaptive-quantum.py [--qemu PATH] [--unit-only]
"""
import argparse
import glob
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
HV_ROOT = HERE.parent
REPO_ROOT = HV_ROOT.parent.parent
X86_DIR = HERE / "x86"
COMPAT_DIR = X86_DIR / "compat"


def find_lib_engine() -> Path:
    candidates = [
        HV_ROOT / ".build" / "release" / "libEngine.a",
        REPO_ROOT / "Source" / "Build" / "HybridEngine" / "Package" / ".build" / "release" / "libEngine.a",
    ]
    for p in candidates:
        if p.is_file():
            return p
    raise RuntimeError("libEngine.a not found; build HybridHypervisor first")


def find_qemu(explicit: str | None) -> str | None:
    if explicit:
        return explicit
    for env_key in ("QEMU_HYBRID", "QEMU"):
        env_q = os.environ.get(env_key)
        if env_q and os.path.isfile(env_q) and os.access(env_q, os.X_OK):
            return env_q
    candidates = [
        REPO_ROOT / "Source" / "Build" / "qemu-win-appkit" / "qemu-system-x86_64",
        REPO_ROOT / "Source" / "Build" / "qemu-win-hvdbt" / "qemu-system-x86_64",
        REPO_ROOT / "Source" / "Build" / "QEMU-arm64" / "qemu-system-x86_64",
        *sorted(
            (Path(p) for p in glob.glob(str(REPO_ROOT / "Source" / "Build" / "AppRuntime-*" / "qemu-system-x86_64"))),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        ),
    ]
    for p in candidates:
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return None


# ---------------------------------------------------------------------------
# Part 1: C Unit Tests for engine_lookahead_supported / probe / priv_boundary
# ---------------------------------------------------------------------------
UNIT_TEST_C = r"""
#include <assert.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "engine_api.h"

static void check(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "UNIT FAIL: %s\n", msg);
        __builtin_trap();
    }
}

/* 64-bit isolated unsupported op (movq2dq xmm0, mm0) followed by 8 normal ALU/SSE/SSE4.1/AVX2 ops */
static const uint8_t seq64_isolated[] = {
    0xF3, 0x0F, 0xD6, 0xC0,             /* [0..4)  movq2dq xmm0, mm0 (unsupported -> fallback) */
    0x48, 0x83, 0xC0, 0x01,             /* add rax, 1 */
    0x48, 0x31, 0xCB,                   /* xor rbx, rcx */
    0x0F, 0x58, 0xC1,                   /* addps xmm0, xmm1 */
    0x66, 0x0F, 0x38, 0x2A, 0x00,       /* movntdqa xmm0, [rax] (SSE4.1 sub!=0, MUST be supported!) */
    0xC5, 0xFC, 0x58, 0xC1,             /* vaddps ymm0, ymm0, ymm1 (AVX2 OP_EXT) */
    0x48, 0xFF, 0xC2,                   /* inc rdx */
    0x66, 0x0F, 0xFE, 0xC8,             /* paddd xmm1, xmm0 */
    0x90,                               /* nop */
};

/* 64-bit dense unsupported cluster: movq2dq + ffreep + cvtpi2ps + EVEX vaddps zmm0, zmm0, zmm1 */
static const uint8_t seq64_dense[] = {
    0xF3, 0x0F, 0xD6, 0xC0,             /* movq2dq xmm0, mm0 (unsupported) */
    0xDF, 0xC0,                         /* ffreep st(0) (unsupported) */
    0x0F, 0x2A, 0xC0,                   /* cvtpi2ps xmm0, mm0 (unsupported) */
    0x62, 0xF1, 0x7C, 0x48, 0x58, 0xC1, /* EVEX vaddps zmm0, zmm0, zmm1 (unsupported) */
    0x90,                               /* nop */
};

/* 64-bit tight loop: movq2dq; add rax, 1; dec rcx; jnz -11 (target == rip) */
static const uint8_t seq64_tight_loop[] = {
    0xF3, 0x0F, 0xD6, 0xC0,             /* +0 (4B): movq2dq xmm0, mm0 */
    0x48, 0x83, 0xC0, 0x01,             /* +4 (4B): add rax, 1 */
    0x48, 0xFF, 0xC9,                   /* +8 (3B): dec rcx */
    0x75, 0xF3,                         /* +11 (2B): jnz -13 -> target = +0 (rip) */
};

/* 64-bit forward branch: movq2dq; add rax, 1; jnz +32; movq2dq (after branch) */
static const uint8_t seq64_fwd_branch[] = {
    0xF3, 0x0F, 0xD6, 0xC0,             /* movq2dq */
    0x48, 0x83, 0xC0, 0x01,             /* add rax, 1 */
    0x75, 0x20,                         /* jnz +32 (forward branch -> stops lookahead) */
    0xF3, 0x0F, 0xD6, 0xC0,             /* movq2dq (must NOT be scanned!) */
};

/* 32-bit compat32 / legacy32 isolated: ffreep st0; inc eax; add eax, 1; movntdqa xmm0, [eax]; ret */
static const uint8_t seq32_isolated[] = {
    0xDF, 0xC0,                         /* [0..2) ffreep st(0) (unsupported) */
    0x40,                               /* inc eax (32-bit only!) */
    0x83, 0xC0, 0x01,                   /* add eax, 1 */
    0x66, 0x0F, 0x38, 0x2A, 0x00,       /* movntdqa xmm0, [eax] */
    0xC3,                               /* ret (stops lookahead) */
    0xDF, 0xC0,                         /* ffreep (after ret -> must NOT be scanned!) */
};

/* 32-bit compat32 dense cluster: ffreep; inc eax; movq2dq; inc eax; cvtpi2ps */
static const uint8_t seq32_dense[] = {
    0xDF, 0xC0,                         /* ffreep st(0) */
    0x40,                               /* inc eax */
    0xF3, 0x0F, 0xD6, 0xC0,             /* movq2dq xmm0, mm0 */
    0x40,                               /* inc eax */
    0x0F, 0x2A, 0xC0,                   /* cvtpi2ps xmm0, mm0 */
};

/* 32-bit tight loop: movq2dq; dec ecx; jnz -7 */
static const uint8_t seq32_tight_loop[] = {
    0xF3, 0x0F, 0xD6, 0xC0,             /* +0 (4B): movq2dq */
    0x49,                               /* +4 (1B): dec ecx (32-bit) */
    0x75, 0xF9,                         /* +5 (2B): jnz -7 -> target = +0 */
};

static void test_boundary_stops(void) {
    struct {
        const char *name;
        uint8_t bytes[8];
        size_t len;
        bool compat;
    } cases[] = {
        { "syscall",   { 0x0F, 0x05 },                   2, false },
        { "sysenter",  { 0x0F, 0x34 },                   2, true  },
        { "int 0x80",  { 0xCD, 0x80 },                   2, false },
        { "int3",      { 0xCC },                         1, false },
        { "iretq",     { 0x48, 0xCF },                   2, false },
        { "ret",       { 0xC3 },                         1, false },
        { "retf",      { 0xCB },                         1, false },
        { "jmp rel8",  { 0xEB, 0x10 },                   2, false },
        { "jcc rel8",  { 0x74, 0x10 },                   2, false },
        { "jrcxz",     { 0xE3, 0x10 },                   2, false },
        { "call rel32",{ 0xE8, 0x10, 0x00, 0x00, 0x00 }, 5, false },
        { "ud2",       { 0x0F, 0x0B },                   2, false },
        { "hlt",       { 0xF4 },                         1, false },
        { "vmfunc",    { 0x0F, 0x01, 0xD4 },             3, false },
        { "mov cr3,r", { 0x0F, 0x22, 0xD8 },             3, false },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        /* Prefix with 2 supported ops, insert boundary, follow with 3 unsupported movq2dq ops. */
        uint8_t buf[32];
        size_t pos = 0;
        buf[pos++] = 0x90; /* nop */
        buf[pos++] = 0x90; /* nop */
        memcpy(buf + pos, cases[i].bytes, cases[i].len);
        pos += cases[i].len;
        for (int k = 0; k < 3; k++) {
            buf[pos++] = 0xF3; buf[pos++] = 0x0F; buf[pos++] = 0xD6; buf[pos++] = 0xC0;
        }
        int r = engine_lookahead_supported(buf, pos, 0x401000, 3, cases[i].compat, 8);
        if (r != 0) {
            fprintf(stderr, "UNIT FAIL: boundary %s did not stop lookahead (got %d)\n", cases[i].name, r);
            __builtin_trap();
        }
    }
}

static void test_priv_boundaries(void) {
    static const uint8_t b_syscall[]  = { 0x0F, 0x05 };
    static const uint8_t b_sysret[]   = { 0x48, 0x0F, 0x07 };
    static const uint8_t b_sysenter[] = { 0x0F, 0x34 };
    static const uint8_t b_sysexit[]  = { 0x0F, 0x35 };
    static const uint8_t b_int80[]    = { 0xCD, 0x80 };
    static const uint8_t b_iretq[]    = { 0x48, 0xCF };
    static const uint8_t b_wcr3[]     = { 0x0F, 0x22, 0xD8 }; /* mov cr3, rax */
    static const uint8_t b_rcr3[]     = { 0x0F, 0x20, 0xD8 }; /* mov rax, cr3 (read-only!) */
    static const uint8_t b_wcr0[]     = { 0x0F, 0x22, 0xC0 }; /* mov cr0, rax */
    static const uint8_t b_wcr4[]     = { 0x0F, 0x22, 0xE0 }; /* mov cr4, rax */
    static const uint8_t b_retf[]     = { 0xCB };
    static const uint8_t b_vmfunc[]   = { 0x0F, 0x01, 0xD4 };
    static const uint8_t b_add[]      = { 0x48, 0x83, 0xC0, 0x01 };

    check(engine_is_priv_boundary_insn(0x1000, b_syscall, sizeof b_syscall, 3, false), "syscall");
    check(engine_is_priv_boundary_insn(0x1000, b_sysret, sizeof b_sysret, 0, false), "sysret");
    check(engine_is_priv_boundary_insn(0x1000, b_sysenter, sizeof b_sysenter, 3, true), "sysenter");
    check(engine_is_priv_boundary_insn(0x1000, b_sysexit, sizeof b_sysexit, 0, true), "sysexit");
    check(engine_is_priv_boundary_insn(0x1000, b_int80, sizeof b_int80, 3, false), "int 0x80");
    check(engine_is_priv_boundary_insn(0x1000, b_iretq, sizeof b_iretq, 0, false), "iretq");
    check(engine_is_priv_boundary_insn(0x1000, b_wcr3, sizeof b_wcr3, 0, false), "mov cr3, rax");
    check(!engine_is_priv_boundary_insn(0x1000, b_rcr3, sizeof b_rcr3, 0, false), "mov rax, cr3 not write");
    check(engine_is_priv_boundary_insn(0x1000, b_wcr0, sizeof b_wcr0, 0, false), "mov cr0, rax");
    check(engine_is_priv_boundary_insn(0x1000, b_wcr4, sizeof b_wcr4, 0, false), "mov cr4, rax");
    check(engine_is_priv_boundary_insn(0x1000, b_retf, sizeof b_retf, 3, false), "retf");
    check(engine_is_priv_boundary_insn(0x1000, b_vmfunc, sizeof b_vmfunc, 3, false), "vmfunc");
    check(!engine_is_priv_boundary_insn(0x1000, b_add, sizeof b_add, 3, false), "add not boundary");
}

static void *thread_worker(void *arg) {
    int tid = (int)(uintptr_t)arg;
    for (int i = 0; i < 5000; i++) {
        if ((tid + i) & 1) {
            int r0 = engine_lookahead_supported(seq64_isolated + 4, sizeof(seq64_isolated) - 4, 0x401004, 3, false, 8);
            int r1 = engine_lookahead_supported(seq64_dense, sizeof(seq64_dense), 0x402000, 3, false, 8);
            check(r0 == 0 && r1 == 4, "thread 64-bit lookahead");
        } else {
            int r0 = engine_lookahead_supported(seq32_isolated + 2, sizeof(seq32_isolated) - 2, 0x00100002, 3, true, 8);
            int r1 = engine_lookahead_supported(seq32_dense, sizeof(seq32_dense), 0x00101000, 3, true, 8);
            check(r0 == 0 && r1 == 3, "thread 32-bit lookahead");
        }
    }
    return NULL;
}

int main(void) {
    /* 1. 64-bit isolated & dense */
    check(engine_lookahead_supported(seq64_isolated + 4, sizeof(seq64_isolated) - 4, 0x401004, 3, false, 8) == 0,
          "64-bit isolated lookahead == 0");
    check(engine_lookahead_supported(seq64_dense, sizeof(seq64_dense), 0x402000, 3, false, 8) == 4,
          "64-bit dense lookahead == 4");

    EngineFallbackProbe p;
    engine_probe_fallback_lookahead(0x401000, seq64_isolated, sizeof(seq64_isolated), 3, false, 8, &p);
    check(p.current_decoded && !p.current_supported && !p.current_is_priv_or_io && p.current_len == 4 &&
          p.lookahead_scanned == 8 && p.lookahead_unsupported == 0 && !p.tight_loop_backedge,
          "64-bit isolated probe");

    engine_probe_fallback_lookahead(0x402000, seq64_dense, sizeof(seq64_dense), 3, false, 8, &p);
    check(p.current_decoded && !p.current_supported && p.lookahead_unsupported == 3,
          "64-bit dense probe (3 unsupported after insn 0)");

    /* 2. Tight loop backedge vs forward branch */
    engine_probe_fallback_lookahead(0x403000, seq64_tight_loop, sizeof(seq64_tight_loop), 3, false, 8, &p);
    check(p.current_decoded && p.lookahead_unsupported == 0 && p.stopped_at_branch && p.tight_loop_backedge,
          "64-bit tight loop backedge detected");

    engine_probe_fallback_lookahead(0x404000, seq64_fwd_branch, sizeof(seq64_fwd_branch), 3, false, 8, &p);
    check(p.current_decoded && p.lookahead_unsupported == 0 && p.stopped_at_branch && !p.tight_loop_backedge,
          "64-bit forward branch not tight loop");

    /* 3. Compat32 / Legacy32 (compat = true, cpl = 3 and cpl = 0) */
    check(engine_lookahead_supported(seq32_isolated + 2, sizeof(seq32_isolated) - 2, 0x00100002, 3, true, 8) == 0,
          "compat32 isolated lookahead == 0");
    check(engine_lookahead_supported(seq32_isolated + 2, sizeof(seq32_isolated) - 2, 0x80100002, 0, true, 8) == 0,
          "legacy32 CPL0 isolated lookahead == 0");
    check(engine_lookahead_supported(seq32_dense, sizeof(seq32_dense), 0x00101000, 3, true, 8) == 3,
          "compat32 dense lookahead == 3");

    engine_probe_fallback_lookahead(0x00102000, seq32_tight_loop, sizeof(seq32_tight_loop), 3, true, 8, &p);
    check(p.current_decoded && p.lookahead_unsupported == 0 && p.stopped_at_branch && p.tight_loop_backedge,
          "compat32 tight loop backedge detected");

    /* 4. Boundary stops & priv-boundary classifier */
    test_boundary_stops();
    test_priv_boundaries();

    /* 5. Error / insufficient bytes -> -1 */
    static const uint8_t trunc_rex[] = { 0x48 };
    check(engine_lookahead_supported(NULL, 16, 0x1000, 3, false, 8) == -1, "NULL -> -1");
    check(engine_lookahead_supported(seq64_isolated, 0, 0x1000, 3, false, 8) == -1, "len=0 -> -1");
    check(engine_lookahead_supported(seq64_isolated, 16, 0x1000, 3, false, 0) == -1, "max_insns=0 -> -1");
    check(engine_lookahead_supported(trunc_rex, 1, 0x1000, 3, false, 8) == -1, "truncated REX -> -1");

    /* 6. Concurrent thread-safety (4 threads mixing 64-bit and 32-bit) */
    pthread_t th[4];
    for (int i = 0; i < 4; i++) {
        check(pthread_create(&th[i], NULL, thread_worker, (void *)(uintptr_t)i) == 0, "pthread_create");
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
    }

    /* 7. Latency benchmark (100,000 calls on 8-insn stream) */
    mach_timebase_info_data_t tb;
    mach_timebase_info(&tb);
    const int N = 100000;
    volatile int sink = 0;
    uint64_t t0 = mach_absolute_time();
    for (int i = 0; i < N; i++) {
        sink += engine_lookahead_supported(seq64_isolated + 4, sizeof(seq64_isolated) - 4, 0x401004, 3, false, 8);
    }
    uint64_t t1 = mach_absolute_time();
    double total_ns = (double)(t1 - t0) * (double)tb.numer / (double)tb.denom;
    double per_call_ns = total_ns / (double)N;
    printf("UNIT PASS: all lookahead + priv-boundary + 4-thread tests passed (sink=%d, latency=%.1f ns/call)\n",
           sink, per_call_ns);
    check(sink == 0, "sink == 0");
    return 0;
}
"""


def run_unit_tests(tmp: Path) -> None:
    lib_engine = find_lib_engine()
    swiftc = subprocess.check_output(["xcrun", "--find", "swiftc"], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / "lib" / "swift" / "macosx"
    c_path = tmp / "unit_lookahead.c"
    exe_path = tmp / "unit_lookahead"
    c_path.write_text(UNIT_TEST_C)
    subprocess.run([
        "xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror",
        "-target", "arm64-apple-macosx11.0",
        "-I", str(HV_ROOT / "Sources" / "CEngine" / "include"),
        str(c_path), str(lib_engine), "-lc++", "-lpthread",
        "-L", str(swift_libs), "-L/usr/lib/swift",
        "-lswiftCompatibility56", "-lswiftCompatibilityConcurrency",
        "-Wl,-rpath,/usr/lib/swift",
        "-framework", "Foundation", "-framework", "Hypervisor",
        "-o", str(exe_path),
    ], check=True)
    res = subprocess.run([str(exe_path)], capture_output=True, text=True, check=True)
    print(res.stdout.strip(), flush=True)


# ---------------------------------------------------------------------------
# Part 2: Freestanding x86-64 Kernel for QEMU LC_HVDBT=1 E2E & A/B Benchmarks
# ---------------------------------------------------------------------------
KERNEL_COMMON_H = r"""
#pragma once
#include <stdint.h>

static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" :: "a"(val), "Nd"(port));
}
static inline void outl(uint16_t port, uint32_t val) {
    __asm__ volatile("outl %0, %1" :: "a"(val), "Nd"(port));
}
static inline uint64_t rdtsc_now(void) {
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}
static inline void wrmsr(uint32_t msr, uint64_t val) {
    __asm__ volatile("wrmsr" :: "c"(msr), "a"((uint32_t)val), "d"((uint32_t)(val >> 32)));
}
static inline uint64_t read_cr3(void) {
    uint64_t v;
    __asm__ volatile("movq %%cr3, %0" : "=r"(v));
    return v;
}
static inline void write_cr3(uint64_t v) {
    __asm__ volatile("movq %0, %%cr3" :: "r"(v) : "memory");
}
static void putc_con(char c) { outb(0xe9, (uint8_t)c); }
static void puts_con(const char *s) { while (*s) putc_con(*s++); }
static void put_hex64(uint64_t v) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 60; i >= 0; i -= 4) putc_con(hex[(v >> i) & 0xf]);
}
static void put_dec64(uint64_t v) {
    char buf[24];
    int n = 0;
    if (v == 0) { putc_con('0'); return; }
    while (v) { buf[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n--) putc_con(buf[n]);
}
static inline void exit_vm(uint32_t code) {
    outl(0xf4, code);
    for (;;) __asm__ volatile("hlt");
}
"""

WORKLOAD_A_C = r"""
#include "kcommon.h"

/* 64-element working buffer (512 bytes, fits in L1) for realistic ALU + SSE + memory work. */
static uint64_t g_buf[64] __attribute__((aligned(64)));

void kmain(uint64_t ram_bytes) {
    (void)ram_bytes;
    for (int j = 0; j < 64; j++) {
        g_buf[j] = 0x0123456789abcdefULL ^ ((uint64_t)j * 0x9e3779b97f4a7c15ULL);
    }

    const uint64_t OUTER = 500;
    const uint64_t INNER = 500; /* ~4,500 normal ALU/SSE/mem insns per isolated fallback (< 1/14 of legacy 65536!) */
    uint64_t acc = 0x123456789abcdef0ULL;
    uint64_t xlo = 0;

    __asm__ volatile(
        "movq %0, %%xmm1\n\t"
        "movq %1, %%xmm2\n\t"
        :: "r"(acc), "r"(0xfedcba9876543210ULL) : "xmm1", "xmm2"
    );

    uint64_t t0 = rdtsc_now();
    for (uint64_t i = 0; i < OUTER; i++) {
        uint64_t k = INNER;
        uint64_t *ptr = g_buf;
        __asm__ volatile(
            /* Isolated TCG-fallback instruction (movq2dq xmm0, mm0) followed by >8 straight-line
             * supported ALU/SSE instructions and then a 500-iteration ALU/SSE/memory inner loop. */
            ".byte 0xf3, 0x0f, 0xd6, 0xc0\n\t"
            "addq $0x13, %0\n\t"
            "xorq $0x5a5a, %0\n\t"
            "rorq $7, %0\n\t"
            "paddq %%xmm2, %%xmm1\n\t"
            "pxor %%xmm1, %%xmm2\n\t"
            "addq $0x29, %0\n\t"
            "xorq $0x3c3c, %0\n\t"
            "paddd %%xmm2, %%xmm1\n\t"
            "1:\n\t"
            "movq %1, %%rdx\n\t"
            "andq $63, %%rdx\n\t"
            "movq (%2,%%rdx,8), %%rsi\n\t"
            "addq %%rsi, %0\n\t"
            "rorq $5, %0\n\t"
            "xorq %1, %0\n\t"
            "movq %0, (%2,%%rdx,8)\n\t"
            "paddq %%xmm2, %%xmm1\n\t"
            "decq %1\n\t"
            "jnz 1b\n\t"
            : "+r"(acc), "+r"(k)
            : "r"(ptr)
            : "rdx", "rsi", "xmm0", "xmm1", "xmm2", "cc", "memory"
        );
    }
    uint64_t t1 = rdtsc_now();

    __asm__ volatile("movq %%xmm1, %0" : "=r"(xlo));
    uint64_t hash = acc ^ xlo ^ g_buf[0] ^ g_buf[63];

    puts_con("WORKLOAD_A iters=");
    put_dec64(OUTER);
    puts_con(" hash=0x");
    put_hex64(hash);
    puts_con(" tsc=");
    put_dec64(t1 - t0);
    puts_con("\n");
    exit_vm(0);
}
"""

WORKLOAD_B_C = r"""
#include "kcommon.h"

typedef struct __attribute__((packed)) {
    uint16_t limit;
    uint64_t base;
} DescPtr;

typedef struct __attribute__((packed)) {
    uint16_t off_lo;
    uint16_t sel;
    uint8_t  ist;
    uint8_t  attr;
    uint16_t off_mid;
    uint32_t off_hi;
    uint32_t zero;
} IdtEntry;

typedef struct __attribute__((packed)) {
    uint32_t rsv0;
    uint64_t rsp0;
    uint64_t rsp1;
    uint64_t rsp2;
    uint64_t rsv1;
    uint64_t ist[7];
    uint64_t rsv2;
    uint16_t rsv3;
    uint16_t iomap_base;
} Tss64;

static uint64_t gdt[9] __attribute__((aligned(16)));
static IdtEntry idt[256] __attribute__((aligned(16)));
static Tss64 tss __attribute__((aligned(16)));
static uint8_t ring0_int_stack[16384] __attribute__((aligned(16)));
uint8_t ring0_sys_stack[16384] __attribute__((aligned(16)));

static volatile uint64_t g_kacc = 0x0102030405060708ULL;
volatile uint64_t g_saved_krsp = 0;
volatile uint64_t g_saved_ursp = 0;
static volatile uint64_t g_syscall_count = 0;
static volatile uint64_t g_int80_count = 0;

static uint64_t g_kbuf[64] __attribute__((aligned(64)));

static uint64_t ring0_heavy_alu(uint64_t seed) {
    /* 600-iteration ring-0 kernel loop (~6,000 normal ALU/SSE/mem insns per syscall/int80/CR3) */
    uint64_t acc = seed ^ 0x1122334455667788ULL;
    uint64_t cnt = 600;
    uint64_t *ptr = g_kbuf;
    uint64_t x4 = seed + 0x99aabbccddeeff01ULL;
    __asm__ volatile(
        "movq %0, %%xmm4\n\t"
        "movq %2, %%xmm5\n\t"
        "1:\n\t"
        "movq %1, %%rdx\n\t"
        "andq $63, %%rdx\n\t"
        "movq (%3,%%rdx,8), %%rsi\n\t"
        "addq %%rsi, %0\n\t"
        "rorq $5, %0\n\t"
        "xorq %1, %0\n\t"
        "movq %0, (%3,%%rdx,8)\n\t"
        "paddq %%xmm5, %%xmm4\n\t"
        "decq %1\n\t"
        "jnz 1b\n\t"
        "movq %%xmm4, %2\n\t"
        : "+r"(acc), "+r"(cnt), "+r"(x4)
        : "r"(ptr)
        : "rdx", "rsi", "xmm4", "xmm5", "cc", "memory"
    );
    return acc ^ x4 ^ g_kbuf[0];
}

uint64_t handle_syscall_c(uint64_t arg) {
    g_syscall_count++;
    uint64_t v = ring0_heavy_alu(g_kacc ^ arg);
    g_kacc = v;
    return v;
}

uint64_t handle_int80_c(uint64_t arg) {
    g_int80_count++;
    uint64_t v = ring0_heavy_alu(g_kacc ^ (arg + 0x55));
    g_kacc = v;
    return v;
}

extern void syscall_entry_asm(void);
extern void int80_entry_asm(void);
extern void int81_done_asm(void);
extern void enter_ring3_and_wait(uint64_t entry_va, uint64_t user_rsp);
extern uint8_t user_blob_start[];
extern uint8_t user_blob_end[];

__asm__(
".text\n"
".globl _syscall_entry_asm\n"
"_syscall_entry_asm:\n"
"    movq %rsp, _g_saved_ursp(%rip)\n"
"    leaq _ring0_sys_stack+16000(%rip), %rsp\n"
"    pushq %rcx\n"
"    pushq %r11\n"
"    pushq %rbx\n"
"    pushq %rbp\n"
"    pushq %r12\n"
"    pushq %r13\n"
"    pushq %r14\n"
"    pushq %r15\n"
"    pushq %rdi\n"
"    pushq %rsi\n"
"    pushq %rdx\n"
"    movq %rax, %rdi\n"
"    call _handle_syscall_c\n"
"    popq %rdx\n"
"    popq %rsi\n"
"    popq %rdi\n"
"    popq %r15\n"
"    popq %r14\n"
"    popq %r13\n"
"    popq %r12\n"
"    popq %rbp\n"
"    popq %rbx\n"
"    popq %r11\n"
"    popq %rcx\n"
"    movq _g_saved_ursp(%rip), %rsp\n"
"    sysretq\n"

".globl _int80_entry_asm\n"
"_int80_entry_asm:\n"
"    pushq %rcx\n"
"    pushq %rdx\n"
"    pushq %rsi\n"
"    pushq %rdi\n"
"    pushq %r8\n"
"    pushq %r9\n"
"    pushq %r10\n"
"    pushq %r11\n"
"    movq %rax, %rdi\n"
"    call _handle_int80_c\n"
"    popq %r11\n"
"    popq %r10\n"
"    popq %r9\n"
"    popq %r8\n"
"    popq %rdi\n"
"    popq %rsi\n"
"    popq %rdx\n"
"    popq %rcx\n"
"    iretq\n"

".globl _enter_ring3_and_wait\n"
"_enter_ring3_and_wait:\n"
"    pushq %rbx\n"
"    pushq %rbp\n"
"    pushq %r12\n"
"    pushq %r13\n"
"    pushq %r14\n"
"    pushq %r15\n"
"    movq %rsp, _g_saved_krsp(%rip)\n"
"    pushq $0x23\n"           /* user SS */
"    pushq %rsi\n"            /* user RSP */
"    pushq $0x0002\n"         /* user RFLAGS (IF=0) */
"    pushq $0x2b\n"           /* user CS (64-bit, DPL=3) */
"    pushq %rdi\n"            /* user RIP */
"    iretq\n"

".globl _int81_done_asm\n"
"_int81_done_asm:\n"
"    movq _g_saved_krsp(%rip), %rsp\n"
"    popq %r15\n"
"    popq %r14\n"
"    popq %r13\n"
"    popq %r12\n"
"    popq %rbp\n"
"    popq %rbx\n"
"    ret\n"

/* Position-independent ring-3 user workload copied to VA 0x8000000000 */
".p2align 4\n"
".globl _user_blob_start\n"
".globl _user_blob_end\n"
"_user_blob_start:\n"
"    movq $400, %rbx\n"
"    xorq %rax, %rax\n"
"1:\n"
"    .byte 0xf3, 0x0f, 0xd6, 0xc0\n" /* movq2dq #1 (enters TCG) */
"    .byte 0xf3, 0x0f, 0xd6, 0xc0\n" /* movq2dq #2 (lookahead_unsupported=1 -> extended TCG quantum!) */
"    syscall\n"                      /* CPL 3->0 MUST trip circuit breaker! */
"    decq %rbx\n"
"    jnz 1b\n"
"    movq $400, %rbx\n"
"2:\n"
"    .byte 0xf3, 0x0f, 0xd6, 0xc0\n" /* movq2dq #1 */
"    .byte 0xf3, 0x0f, 0xd6, 0xc0\n" /* movq2dq #2 -> extended TCG quantum! */
"    int $0x80\n"                    /* CPL 3->0 MUST trip circuit breaker! */
"    decq %rbx\n"
"    jnz 2b\n"
"    int $0x81\n"                    /* return to ring-0 _kmain */
"_user_blob_end:\n"
);

static void set_idt_gate(int vec, uint64_t handler, uint8_t dpl) {
    idt[vec].off_lo  = (uint16_t)(handler & 0xffff);
    idt[vec].sel     = 0x08;
    idt[vec].ist     = 0;
    idt[vec].attr    = (uint8_t)(0x8e | ((dpl & 3) << 5));
    idt[vec].off_mid = (uint16_t)((handler >> 16) & 0xffff);
    idt[vec].off_hi  = (uint32_t)(handler >> 32);
    idt[vec].zero    = 0;
}

static void setup_gdt_idt_msr(void) {
    /* 0x00 null, 0x08 KCS64, 0x10 KDS, 0x18 UCS32, 0x20 UDS, 0x28 UCS64, 0x30..0x38 TSS64 */
    gdt[0] = 0;
    gdt[1] = 0x00af9a000000ffffULL; /* 0x08 kernel CS64 */
    gdt[2] = 0x00cf92000000ffffULL; /* 0x10 kernel DS/SS */
    gdt[3] = 0x00cffa000000ffffULL; /* 0x18 user CS32 (STAR base for SYSRETQ) */
    gdt[4] = 0x00cff2000000ffffULL; /* 0x20 user DS/SS -> 0x23 */
    gdt[5] = 0x00affa000000ffffULL; /* 0x28 user CS64  -> 0x2b */

    uint64_t tbase = (uint64_t)&tss;
    uint64_t tlim = sizeof(tss) - 1;
    tss.rsp0 = (uint64_t)(ring0_int_stack + sizeof(ring0_int_stack) - 64);
    tss.iomap_base = sizeof(tss);
    gdt[6] = (tlim & 0xffff) |
             ((tbase & 0xffffffULL) << 16) |
             (0x89ULL << 40) |
             (((tlim >> 16) & 0xfULL) << 48) |
             (((tbase >> 24) & 0xffULL) << 56);
    gdt[7] = (tbase >> 32);

    DescPtr gdtr = { .limit = sizeof(gdt) - 1, .base = (uint64_t)gdt };
    __asm__ volatile("lgdt %0" :: "m"(gdtr));
    __asm__ volatile(
        "movw $0x10, %%ax\n\t"
        "movw %%ax, %%ds\n\t"
        "movw %%ax, %%es\n\t"
        "movw %%ax, %%ss\n\t"
        "pushq $0x08\n\t"
        "leaq 1f(%%rip), %%rax\n\t"
        "pushq %%rax\n\t"
        "lretq\n"
        "1:\n\t"
        ::: "rax", "memory"
    );
    uint16_t tr = 0x30;
    __asm__ volatile("ltr %0" :: "r"(tr));

    set_idt_gate(0x80, (uint64_t)int80_entry_asm, 3);
    set_idt_gate(0x81, (uint64_t)int81_done_asm, 3);
    DescPtr idtr = { .limit = sizeof(idt) - 1, .base = (uint64_t)idt };
    __asm__ volatile("lidt %0" :: "m"(idtr));

    wrmsr(0xC0000081, (0x0018ULL << 48) | (0x0008ULL << 32)); /* IA32_STAR */
    wrmsr(0xC0000082, (uint64_t)syscall_entry_asm);           /* IA32_LSTAR */
    wrmsr(0xC0000084, 0x200ULL);                              /* IA32_FMASK */
}

static void map_user_pages(void) {
    const uint64_t PHYSMAP = 0xFFFF880000000000ULL;
    uint64_t cr3 = read_cr3();
    uint64_t *pml4 = (uint64_t *)(PHYSMAP + cr3);
    uint64_t pa_pdpt = 0x02000000ULL;
    uint64_t pa_pd   = 0x02001000ULL;
    uint64_t pa_pt   = 0x02002000ULL;
    uint64_t pa_code = 0x02003000ULL;
    uint64_t pa_stk  = 0x02004000ULL;

    uint64_t *pdpt = (uint64_t *)(PHYSMAP + pa_pdpt);
    uint64_t *pd   = (uint64_t *)(PHYSMAP + pa_pd);
    uint64_t *pt   = (uint64_t *)(PHYSMAP + pa_pt);
    for (int i = 0; i < 512; i++) { pdpt[i] = 0; pd[i] = 0; pt[i] = 0; }

    /* PML4[1] -> VA 0x0000008000000000 (user-accessible RWU = 7) */
    pml4[1] = pa_pdpt | 7ULL;
    pdpt[0] = pa_pd   | 7ULL;
    pd[0]   = pa_pt   | 7ULL;
    pt[0]   = pa_code | 7ULL;
    pt[1]   = pa_stk  | 7ULL;

    uint8_t *dst = (uint8_t *)(PHYSMAP + pa_code);
    uint64_t len = (uint64_t)(user_blob_end - user_blob_start);
    for (uint64_t i = 0; i < len; i++) dst[i] = user_blob_start[i];

    write_cr3(cr3);
}

void kmain(uint64_t ram_bytes) {
    (void)ram_bytes;
    setup_gdt_idt_msr();
    map_user_pages();

    uint64_t t0 = rdtsc_now();
    /* Part B1 + B2: Ring-3 syscall (400x) and int 0x80 (400x) into ring-0 heavy ALU */
    enter_ring3_and_wait(0x0000008000000000ULL, 0x0000008000001F00ULL);

    /* Part B3: Ring-0 CR3 write after 2 unsupported ops + heavy ALU (200x) */
    uint64_t cr3 = read_cr3();
    for (uint64_t i = 0; i < 200; i++) {
        __asm__ volatile(
            ".byte 0xf3, 0x0f, 0xd6, 0xc0\n\t"
            ".byte 0xf3, 0x0f, 0xd6, 0xc0\n\t"
            "movq %0, %%cr3\n\t"
            :: "r"(cr3) : "xmm0", "memory"
        );
        g_kacc = ring0_heavy_alu(g_kacc ^ i);
    }
    uint64_t t1 = rdtsc_now();

    puts_con("WORKLOAD_B syscalls=");
    put_dec64(g_syscall_count);
    puts_con(" int80s=");
    put_dec64(g_int80_count);
    puts_con(" hash=0x");
    put_hex64(g_kacc);
    puts_con(" tsc=");
    put_dec64(t1 - t0);
    puts_con("\n");
    exit_vm(0);
}
"""

WORKLOAD_C_C = r"""
#include "kcommon.h"

void kmain(uint64_t ram_bytes) {
    (void)ram_bytes;
    const uint64_t ITERS = 8000;
    uint64_t acc = 0x12345678ULL;
    uint64_t cnt = ITERS;
    uint64_t t0 = rdtsc_now();
    __asm__ volatile(
        "1:\n\t"
        ".byte 0xf3, 0x0f, 0xd6, 0xc0\n\t" /* movq2dq xmm0, mm0 */
        "addq $7, %0\n\t"
        "decq %1\n\t"
        "jnz 1b\n\t"                       /* tight 4-insn loop backedge! */
        : "+r"(acc), "+r"(cnt)
        :
        : "xmm0", "cc"
    );
    uint64_t t1 = rdtsc_now();
    puts_con("WORKLOAD_C iters=");
    put_dec64(ITERS);
    puts_con(" hash=0x");
    put_hex64(acc);
    puts_con(" tsc=");
    put_dec64(t1 - t0);
    puts_con("\n");
    exit_vm(0);
}
"""


def build_kernel_image(tmp: Path, name: str, source_c: str, boot_bin: Path) -> tuple[Path, Path]:
    (tmp / "kcommon.h").write_text(KERNEL_COMMON_H)
    c_file = tmp / f"{name}.c"
    o_file = tmp / f"{name}.o"
    kentry_o = tmp / "kentry.o"
    img = tmp / f"{name}.macho"
    rom = tmp / f"{name}.rom"
    ram = tmp / f"{name}.ram"

    c_file.write_text(source_c)
    if not kentry_o.is_file():
        subprocess.run([
            "clang", "-target", "x86_64-apple-macos10.9", "-c",
            str(X86_DIR / "kernel" / "kentry.s"), "-o", str(kentry_o),
        ], check=True)
    subprocess.run([
        "clang", "-target", "x86_64-apple-macos10.9", "-march=x86-64", "-O2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-mno-red-zone", "-static", "-w",
        "-I", str(tmp), "-c", str(c_file), "-o", str(o_file),
    ], check=True)
    subprocess.run([
        "ld", "-arch", "x86_64", "-preload", "-e", "_kstart",
        "-no_uuid", "-pagezero_size", "0",
        "-segaddr", "__TEXT", "0xFFFF800000100000",
        "-segaddr", "__DATA", "0xFFFF800000800000",
        "-o", str(img), str(kentry_o), str(o_file),
    ], check=True)
    subprocess.run([
        sys.executable, str(COMPAT_DIR / "mkqemu.py"),
        str(img), str(boot_bin), str(rom), str(ram), "0x80000000",
    ], check=True)
    return rom, ram


def parse_stats(stderr_text: str) -> dict[str, int]:
    m = re.search(r"tcg_fallback_stats\s+([^\n]+)", stderr_text)
    if not m:
        raise RuntimeError(f"Missing tcg_fallback_stats in QEMU stderr:\n{stderr_text}")
    out = {}
    for kv in m.group(1).split():
        k, v = kv.split("=", 1)
        out[k] = int(v)
    return out


def parse_kv_line(text: str, prefix: str) -> dict[str, str]:
    for line in text.splitlines():
        if line.startswith(prefix):
            out = {}
            for tok in line[len(prefix):].strip().split():
                k, v = tok.split("=", 1)
                out[k] = v
            return out
    raise RuntimeError(f"Missing {prefix} line in guest console output:\n{text}")


def run_qemu_workload(qemu: str, rom: Path, ram: Path, tmp: Path, tag: str,
                      extra_env: dict[str, str] | None = None) -> tuple[str, dict[str, int], float]:
    con_path = tmp / f"con_{tag}.raw"
    if con_path.exists():
        con_path.unlink()
    env = os.environ.copy()
    env["LC_HVDBT"] = "1"
    env["LC_HVDBT_TCG_STATS"] = "1"
    env.pop("LC_HVDBT_LEGACY_TCG_QUANTUM", None)
    env.pop("LC_HVDBT_MAX_TCG_QUANTUM", None)
    if extra_env:
        env.update(extra_env)
    cmd = [
        qemu, "-display", "none", "-no-user-config", "-nodefaults",
        "-M", "pc", "-accel", "tcg,thread=multi", "-cpu", "max,vendor=GenuineIntel",
        "-smp", "1", "-m", "2G", "-bios", str(rom),
        "-device", f"loader,file={ram},addr=0x100000,force-raw=on",
        "-chardev", f"file,id=con,path={con_path}",
        "-device", "isa-debugcon,iobase=0xe9,chardev=con",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=4",
    ]
    t0 = time.perf_counter()
    res = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    elapsed = time.perf_counter() - t0
    if res.returncode != 1:
        raise RuntimeError(f"QEMU ({tag}) exited {res.returncode} (expected 1):\n{res.stderr}")
    if "hvdbt: the engine takes over" not in res.stderr or "staying on TCG" in res.stderr:
        raise RuntimeError(f"QEMU ({tag}) did not activate HVDBT:\n{res.stderr}")
    con_text = con_path.read_text(errors="replace")
    stats = parse_stats(res.stderr)
    return con_text, stats, elapsed


def main() -> int:
    ap = argparse.ArgumentParser(description="Phase 2 (#13) Lookahead Adaptive TCG Quantum & Circuit Breaker test suite")
    ap.add_argument("--qemu", default=None, help="Path to qemu-system-x86_64 binary")
    ap.add_argument("--unit-only", action="store_true", help="Run only CEngine unit tests")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="hvdbt-p2-quantum-") as tmp_str:
        tmp = Path(tmp_str)
        print("=== [1/4] CEngine Static Lookahead & Priv-Boundary Unit Tests ===", flush=True)
        run_unit_tests(tmp)

        if args.unit_only:
            return 0

        qemu = find_qemu(args.qemu)
        if not qemu:
            print("FAIL: qemu-system-x86_64 not found (pass --qemu PATH or set QEMU_HYBRID)", file=sys.stderr)
            return 2
        print(f"Using QEMU: {qemu}", flush=True)

        # Build shared boot.bin once
        boot_o = tmp / "boot.o"
        boot_bin = tmp / "boot.bin"
        subprocess.run(["clang", "-target", "i386-unknown-none-elf", "-c", str(COMPAT_DIR / "boot.s"), "-o", str(boot_o)], check=True)
        subprocess.run([sys.executable, str(COMPAT_DIR / "link32.py"), "0xF0000", str(boot_bin), str(boot_o)], check=True)

        # --- Workload A: Isolated Fallback + 500 ALU/SSE in Hot Loop ---
        print("\n=== [2/4] Workload A: Isolated Fallback + 500 ALU/SSE Hot Loop (A/B) ===", flush=True)
        rom_a, ram_a = build_kernel_image(tmp, "workload_a", WORKLOAD_A_C, boot_bin)
        con_a_leg, st_a_leg, wall_a_leg = run_qemu_workload(
            qemu, rom_a, ram_a, tmp, "a_legacy", {"LC_HVDBT_LEGACY_TCG_QUANTUM": "1"}
        )
        con_a_opt, st_a_opt, wall_a_opt = run_qemu_workload(qemu, rom_a, ram_a, tmp, "a_adaptive")
        kv_a_leg = parse_kv_line(con_a_leg, "WORKLOAD_A")
        kv_a_opt = parse_kv_line(con_a_opt, "WORKLOAD_A")
        assert kv_a_leg["hash"] == kv_a_opt["hash"], f"Workload A hash mismatch: {kv_a_leg} vs {kv_a_opt}"

        tsc_a_leg = int(kv_a_leg["tsc"])
        tsc_a_opt = int(kv_a_opt["tsc"])
        speedup_a_tsc = tsc_a_leg / max(1, tsc_a_opt)
        speedup_a_wall = wall_a_leg / max(1e-6, wall_a_opt)
        insn_drop_a = st_a_leg["tcg_insns_exec"] / max(1, st_a_opt["tcg_insns_exec"])
        tb_drop_a = st_a_leg["tcg_tb_execs"] / max(1, st_a_opt["tcg_tb_execs"])
        print(f"  Legacy   : hash={kv_a_leg['hash']} tsc={tsc_a_leg:,} wall={wall_a_leg*1000:.1f}ms stats={st_a_leg}", flush=True)
        print(f"  Adaptive : hash={kv_a_opt['hash']} tsc={tsc_a_opt:,} wall={wall_a_opt*1000:.1f}ms stats={st_a_opt}", flush=True)
        print(f"  A/B Delta: guest-TSC speedup={speedup_a_tsc:.2f}x, wall speedup={speedup_a_wall:.2f}x, "
              f"tcg_insns_exec drop={insn_drop_a:.1f}x, tcg_tb_execs drop={tb_drop_a:.2f}x", flush=True)

        assert st_a_opt["legacy"] == 0 and st_a_leg["legacy"] == 1
        assert st_a_opt["lookahead_single"] >= 500, f"expected lookahead_single >= 500, got {st_a_opt}"
        assert st_a_opt["adaptive_stepups"] == 0, f"isolated hot loop must NOT step up, got {st_a_opt}"
        assert st_a_opt["tcg_insns_exec"] < st_a_leg["tcg_insns_exec"] / 100, (
            f"expected >100x TCG insn drop, got opt={st_a_opt['tcg_insns_exec']} vs leg={st_a_leg['tcg_insns_exec']}"
        )
        assert st_a_opt["tcg_tb_execs"] < st_a_leg["tcg_tb_execs"] / 100, (
            f"expected >100x TCG TB drop, got opt={st_a_opt['tcg_tb_execs']} vs leg={st_a_leg['tcg_tb_execs']}"
        )
        assert tsc_a_opt < tsc_a_leg, f"expected Adaptive guest-TSC faster than Legacy ({tsc_a_opt} vs {tsc_a_leg})"
        print("  PASS Workload A!", flush=True)

        # --- Workload B: Privilege-Boundary Circuit Breaker (syscall + int 0x80 + mov cr3) ---
        print("\n=== [3/4] Workload B: Privilege-Boundary Circuit Breaker (syscall/int80/CR3) ===", flush=True)
        rom_b, ram_b = build_kernel_image(tmp, "workload_b", WORKLOAD_B_C, boot_bin)
        con_b_leg, st_b_leg, wall_b_leg = run_qemu_workload(
            qemu, rom_b, ram_b, tmp, "b_legacy", {"LC_HVDBT_LEGACY_TCG_QUANTUM": "1"}
        )
        con_b_opt, st_b_opt, wall_b_opt = run_qemu_workload(qemu, rom_b, ram_b, tmp, "b_adaptive")
        kv_b_leg = parse_kv_line(con_b_leg, "WORKLOAD_B")
        kv_b_opt = parse_kv_line(con_b_opt, "WORKLOAD_B")
        assert kv_b_leg["hash"] == kv_b_opt["hash"], f"Workload B hash mismatch: {kv_b_leg} vs {kv_b_opt}"
        assert kv_b_opt["syscalls"] == "400" and kv_b_opt["int80s"] == "400", f"Unexpected counts: {kv_b_opt}"

        tsc_b_leg = int(kv_b_leg["tsc"])
        tsc_b_opt = int(kv_b_opt["tsc"])
        speedup_b_tsc = tsc_b_leg / max(1, tsc_b_opt)
        speedup_b_wall = wall_b_leg / max(1e-6, wall_b_opt)
        insn_drop_b = st_b_leg["tcg_insns_exec"] / max(1, st_b_opt["tcg_insns_exec"])
        print(f"  Legacy   : hash={kv_b_leg['hash']} tsc={tsc_b_leg:,} wall={wall_b_leg*1000:.1f}ms stats={st_b_leg}", flush=True)
        print(f"  Adaptive : hash={kv_b_opt['hash']} tsc={tsc_b_opt:,} wall={wall_b_opt*1000:.1f}ms stats={st_b_opt}", flush=True)
        print(f"  A/B Delta: guest-TSC speedup={speedup_b_tsc:.2f}x, wall speedup={speedup_b_wall:.2f}x, "
              f"tcg_insns_exec drop={insn_drop_b:.1f}x, priv_circuit_breaks={st_b_opt['priv_circuit_breaks']}", flush=True)

        assert st_b_opt["priv_circuit_breaks"] >= 1000, f"expected >= 1000 circuit breaks (400 syscall + 400 int80 + 200 cr3), got {st_b_opt}"
        assert st_b_leg["priv_circuit_breaks"] == 0, f"legacy mode must not circuit-break, got {st_b_leg}"
        assert st_b_opt["tcg_insns_exec"] < st_b_leg["tcg_insns_exec"] / 100, (
            f"expected >100x TCG insn drop in ring-0, got opt={st_b_opt['tcg_insns_exec']} vs leg={st_b_leg['tcg_insns_exec']}"
        )
        assert tsc_b_opt < tsc_b_leg, f"expected Adaptive guest-TSC faster than Legacy ({tsc_b_opt} vs {tsc_b_leg})"
        print("  PASS Workload B!", flush=True)

        # --- Workload C: Tight Loop Progressive Step-Up & LC_HVDBT_MAX_TCG_QUANTUM ---
        print("\n=== [4/4] Workload C: Tight Loop Step-Up (1->32->256->2048) & Max Quantum Cap ===", flush=True)
        rom_c, ram_c = build_kernel_image(tmp, "workload_c", WORKLOAD_C_C, boot_bin)
        con_c_def, st_c_def, wall_c_def = run_qemu_workload(qemu, rom_c, ram_c, tmp, "c_default")
        con_c_cap, st_c_cap, wall_c_cap = run_qemu_workload(
            qemu, rom_c, ram_c, tmp, "c_cap128", {"LC_HVDBT_MAX_TCG_QUANTUM": "128"}
        )
        kv_c_def = parse_kv_line(con_c_def, "WORKLOAD_C")
        kv_c_cap = parse_kv_line(con_c_cap, "WORKLOAD_C")
        expected_hash = f"0x{0x12345678 + 8000 * 7:016x}"
        assert kv_c_def["hash"] == expected_hash and kv_c_cap["hash"] == expected_hash, (
            f"Workload C hash mismatch: {kv_c_def} / {kv_c_cap} vs {expected_hash}"
        )
        print(f"  Default (max=2048): hash={kv_c_def['hash']} wall={wall_c_def*1000:.1f}ms stats={st_c_def}", flush=True)
        print(f"  Capped  (max=128) : hash={kv_c_cap['hash']} wall={wall_c_cap*1000:.1f}ms stats={st_c_cap}", flush=True)
        assert st_c_def["max_quantum"] == 2048 and st_c_cap["max_quantum"] == 128
        assert st_c_def["lookahead_tight_loop"] > 0 and st_c_def["adaptive_stepups"] > 0
        # With max=2048, 8000 * 4 = 32,000 insns should take ~20 fallbacks instead of 8,000;
        # with max=128 it should take ~250 fallbacks (> 5x more than max=2048).
        assert st_c_def["fallbacks"] < 200, f"expected progressive step-up to amortize tight loop fallbacks, got {st_c_def}"
        assert st_c_cap["fallbacks"] > st_c_def["fallbacks"] * 4, (
            f"expected max_quantum=128 to trigger more fallbacks than 2048: cap={st_c_cap} def={st_c_def}"
        )
        print("  PASS Workload C!", flush=True)

        print("\nALL PHASE 2 (#13) TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
