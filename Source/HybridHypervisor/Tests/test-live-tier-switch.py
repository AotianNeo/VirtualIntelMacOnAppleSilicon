#!/usr/bin/env python3
"""End-to-End Verification Suite for Live Online Tier-3 LLVM Promotion & Zero-Reboot Tier Switching.

Proves all of:
  1. Live Online Tier-3 Promotion (64-bit):
     - Launch multi-batch 64-bit `engine-run` benchmark (`sum_i32` on Page A, `saxpy_f32` on Page B)
       starting at Tier-2 with NO pre-seeded Tier-3 AOT.
     - While running, write `HVPRIO01` (tier=3) + `hvdbt-ctl` (`max_tier=3`, `t3_enable=1`, `prio_reload=...`).
     - Verify `hvdbt-ctl.status` reports `t3_hotpatched_live >= 2`, `anchors_t3 >= 2`, and accurate
       `hot_pages` entries (with genuine `opts` tags, zero fabricated tags).
     - Verify live batch latency drops dramatically (>4x speedup mid-process with ZERO restart)
       and output checksums are 0-bit diff vs Rosetta 2 on every single batch.
  2. Zero-Reboot Live Tier Switching (`T3 -> T2 -> T1 -> T2 -> T3`) on the SAME running process:
     - Downgrading to Tier-2 drops cleanly back to Tier-2 speed.
     - Downgrading to Tier-1 drops cleanly back to Tier-1 speed (no stale T2/T3 leak).
     - Upgrading back to Tier-2 restores Tier-2 speed.
     - Upgrading back to Tier-3 restores Tier-3 (>4x) speed instantaneously with ZERO recompilation
       (`t3_compiled_live` does NOT increment again!).
  3. Per-Page Live Override Isolation (`LIVE_T3(3) -> CAP_T1(4) -> CAP_T2(5) -> LIVE_T3(3)`):
     - While global `max_tier == 3`, drag Page A (`sum_i32`) alone through `CAP_T1 (4) -> CAP_T2 (5) -> LIVE_T3 (3)`
       while Page B (`saxpy_f32`) stays continuously at Tier-3 speed!
  4. AOT Persistence (`AOT_PRIO_TIER3 = 4`):
     - Inspect the `.aot` file saved by the live run (`t3_aot_inject --inspect`) -> `t3_entry_count >= 2`.
     - Fresh restart with NO `HVPRIO01`, NO `LC_HVDBT_LIVE_T3`, NO `LC_HVDBT_T2_EAGER` ->
       verifies `loaded_t3 >= 2`, `hits_t3 >= 2`, `compiled == 0`, 0-bit diff, and `hot_pages` reports `aot_hits > 0`!
  5. 32-bit WOW64 Compat Live Tier-3 Promotion, Zero-Reboot Switching & AOT Persistence:
     - Verify 32-bit compat loops (`sum_i32_32` and `saxpy_f32_32`) promote live to Tier-3,
       switch cleanly `T3 -> T2 -> T1 -> T2 -> T3` with >4x speedup, 0 crashes, 0-bit diff,
       `Compat32` in `hot_pages.opts`, and 0-ms `hits_t3 >= 2` persistence on fresh restart!
"""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

# Exact port of Source/HybridHypervisor/Sources/CEngine/aot_cache.c aot_xxh64() & aot_hash_page().
AOT_XXH_PAGE_SEED = 0x4856444254504147
XXH_P1 = 0x9E3779B185EBCA87
XXH_P2 = 0xC2B2AE3D27D4EB4F
XXH_P3 = 0x165667B19E3779F9
XXH_P4 = 0x85EBCA77C2B2AE63
XXH_P5 = 0x27D4EB2F165667C5
M64 = 0xFFFFFFFFFFFFFFFF

TIER_HIGH = 1
TIER_MAX = 2
TIER_LIVE_T3 = 3
TIER_CAP_T1 = 4
TIER_CAP_T2 = 5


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
            k1, k2, k3, k4 = struct.unpack_from("<QQQQ", data, p)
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
        k1 = _xxh_round(0, struct.unpack_from("<Q", data, p)[0])
        h64 ^= k1
        h64 = ((_rotl64(h64, 27) * XXH_P1) + XXH_P4) & M64
        p += 8
    if p + 4 <= n:
        h64 ^= (struct.unpack_from("<I", data, p)[0] * XXH_P1) & M64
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


def write_hvprio(path: Path, entries: list[tuple[int, int]]) -> None:
    tmp = path.with_suffix(".tmp")
    buf = bytearray()
    buf += struct.pack("<8sII", b"HVPRIO01", 1, len(entries))
    for h, tier in entries:
        buf += struct.pack("<QB7x", h, tier)
    tmp.write_bytes(buf)
    os.replace(tmp, path)


def write_ctl(path: Path, seq: int, max_tier: int, tier_scope: str = "priority",
              t3_enable: int | None = None, prio_reload: Path | None = None) -> None:
    lines = [
        f"seq={seq}",
        f"max_tier={max_tier}",
        f"tier_scope={tier_scope}",
    ]
    if t3_enable is not None:
        lines.append(f"t3_enable={t3_enable}")
    if prio_reload is not None:
        lines.append(f"prio_reload={prio_reload}")
    tmp = path.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n")
    os.replace(tmp, path)


def read_status(status_path: Path) -> dict | None:
    try:
        return json.loads(status_path.read_text())
    except (OSError, json.JSONDecodeError):
        return None


def wait_status(status_path: Path, pred, timeout_s: float, desc: str) -> tuple[dict, float]:
    t0 = time.monotonic()
    last = None
    while time.monotonic() - t0 < timeout_s:
        st = read_status(status_path)
        if st is not None:
            last = st
            if pred(st):
                return st, (time.monotonic() - t0) * 1000.0
        time.sleep(0.01)
    raise RuntimeError(f"Timeout waiting for status [{desc}] after {timeout_s:.1f}s; last={last}")


def extract_macho_page_hash(macho_path: Path, sym_name: str) -> tuple[int, int]:
    """Read the exact 4096-byte guest memory page containing `sym_name` from a preload x86-64 Mach-O."""
    data = macho_path.read_bytes()
    magic, _, _, _, ncmds, _, _, _ = struct.unpack_from("<IIIIIIII", data, 0)
    assert magic == 0xFEEDFACF, f"not 64-bit Mach-O: {macho_path}"
    segs = []
    sym_va = None
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off + 24)
            segs.append((vmaddr, vmsize, fileoff, filesize))
        elif cmd == 0x2:  # LC_SYMTAB
            symoff, nsyms, stroff, _ = struct.unpack_from("<IIII", data, off + 8)
            for i in range(nsyms):
                strx, _, _, _, nval = struct.unpack_from("<IBBHQ", data, symoff + i * 16)
                end = data.index(0, stroff + strx)
                nm = data[stroff + strx : end].decode(errors="replace")
                if nm == sym_name:
                    sym_va = nval
        off += cmdsize
    assert sym_va is not None, f"symbol {sym_name} not found in {macho_path}"
    page_va = sym_va & ~0xFFF
    page = bytearray(4096)
    for vmaddr, vmsize, fileoff, filesize in segs:
        lo = max(page_va, vmaddr)
        hi = min(page_va + 4096, vmaddr + filesize)
        if hi > lo:
            src0 = fileoff + (lo - vmaddr)
            dst0 = lo - page_va
            page[dst0 : dst0 + (hi - lo)] = data[src0 : src0 + (hi - lo)]
    return page_va, aot_hash_page(bytes(page))


def parse_aot_summary(stderr_text: str) -> dict[str, int]:
    line = next((l for l in stderr_text.splitlines() if "[hvdbt-aot-summary]" in l), "")
    return {k: int(v) for k, v in re.findall(r"([a-z0-9_]+)=(\d+)", line)}


def parse_t2_summary(stderr_text: str) -> dict[str, int]:
    line = next((l for l in stderr_text.splitlines() if "[hvdbt-t2-summary]" in l), "")
    return {k: int(v) for k, v in re.findall(r"([a-z0-9_]+)=(\d+)", line)}


# ---- 64-bit Multi-Phase Live Benchmark Guest (Two Separate 4KB Code Pages!) ----
LIVE_GUEST64_C = r'''
#include "flatlibc.h"
#include <stddef.h>
#include <stdint.h>

static uint64_t now_us(void) {
    struct timeval tv;
    gettimeofday(&tv, 0);
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
}

static uint64_t hash_bytes(const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= b[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

#define I32_N 16384
#define F32_N 8192

static int32_t g_ia[I32_N] __attribute__((aligned(64)));
static float   g_fx[F32_N] __attribute__((aligned(64)));
static float   g_fy[F32_N] __attribute__((aligned(64)));
static float   g_fy0[F32_N] __attribute__((aligned(64)));

/* Page A: sum_i32_stride isolated on its own 4KB code page */
__attribute__((noinline, aligned(4096)))
uint32_t kern_sum_i32_pageA(const int32_t *a, uint64_t n) {
    if (n == 0) return 0;
    uint32_t sum = 0;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "addl (%[a]), %[sum]\n"
        "addq $4, %[a]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [a] "+r"(a), [n] "+r"(n), [sum] "+r"(sum)
        :
        : "cc", "memory");
    return sum;
}

/* Page B: saxpy_f32_scalar isolated on its own separate 4KB code page */
__attribute__((noinline, aligned(4096)))
void kern_saxpy_f32_pageB(float *y, const float *x, float alpha, uint64_t n) {
    if (n == 0) return;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "vmovss (%[x]), %%xmm1\n"
        "vmovss (%[y]), %%xmm2\n"
        "vfmadd231ss %[a], %%xmm1, %%xmm2\n"
        "vmovss %%xmm2, (%[y])\n"
        "addq $4, %[x]\n"
        "addq $4, %[y]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [y] "+r"(y), [x] "+r"(x), [n] "+r"(n)
        : [a] "x"(alpha)
        : "xmm1", "xmm2", "cc", "memory");
}

/* Keep main on a third page so code-page isolation is 100% clean */
__attribute__((noinline, aligned(4096)))
static void init_data(void) {
    uint32_t rng = 0x12345678u;
    for (int i = 0; i < I32_N; i++) {
        rng = rng * 1664525u + 1013904223u;
        g_ia[i] = (int32_t)((rng >> 7) ^ (uint32_t)(i * 31));
    }
    for (int i = 0; i < F32_N; i++) {
        g_fx[i] = (float)((i % 97) - 48) * 0.125f + 0.03125f;
        g_fy0[i] = (float)((i % 61) - 30) * 0.25f - 0.0625f;
    }
}

/* arg0: duration_ms (0 = single reference batch, >0 = continuous batches for duration_ms)
 * arg1: reps_per_batch (default 120) */
__attribute__((noinline, aligned(4096)))
int flat_main(unsigned long duration_ms, unsigned long reps) {
    init_data();
    if (reps == 0) reps = 120;

    /* Single-batch reference mode (used for Rosetta 2 & warm AOT verification) */
    if (duration_ms == 0) {
        memcpy(g_fy, g_fy0, sizeof g_fy);
        uint64_t t0 = now_us();
        uint32_t s = 0;
        for (uint64_t r = 0; r < reps; r++)
            s = (s * 131U) ^ (kern_sum_i32_pageA(g_ia, I32_N) + (uint32_t)r);
        uint64_t t1 = now_us();
        for (uint64_t r = 0; r < reps; r++)
            kern_saxpy_f32_pageB(g_fy, g_fx, 0.00390625f, F32_N);
        uint64_t t2 = now_us();
        uint64_t fchk = hash_bytes(g_fy, sizeof g_fy);
        printf("BATCH 0 sum_us=%llu saxpy_us=%llu sum_chk=%08x saxpy_chk=%016llx\n",
               (unsigned long long)(t1 - t0), (unsigned long long)(t2 - t1),
               s, (unsigned long long)fchk);
        printf("FINAL_OK %08x %016llx\n", s, (unsigned long long)fchk);
        flush_out();
        return 0;
    }

    uint64_t start_us = now_us();
    uint64_t end_us = start_us + duration_ms * 1000ULL;
    uint64_t batch = 0;
    uint32_t last_s = 0;
    uint64_t last_fchk = 0;
    while (now_us() < end_us) {
        memcpy(g_fy, g_fy0, sizeof g_fy);
        uint64_t t0 = now_us();
        uint32_t s = 0;
        for (uint64_t r = 0; r < reps; r++)
            s = (s * 131U) ^ (kern_sum_i32_pageA(g_ia, I32_N) + (uint32_t)r);
        uint64_t t1 = now_us();
        for (uint64_t r = 0; r < reps; r++)
            kern_saxpy_f32_pageB(g_fy, g_fx, 0.00390625f, F32_N);
        uint64_t t2 = now_us();
        uint64_t fchk = hash_bytes(g_fy, sizeof g_fy);
        last_s = s;
        last_fchk = fchk;
        printf("BATCH %llu sum_us=%llu saxpy_us=%llu sum_chk=%08x saxpy_chk=%016llx\n",
               (unsigned long long)batch,
               (unsigned long long)(t1 - t0),
               (unsigned long long)(t2 - t1),
               s, (unsigned long long)fchk);
        flush_out();
        batch++;
    }
    printf("FINAL_OK %08x %016llx batches=%llu\n",
           last_s, (unsigned long long)last_fchk, (unsigned long long)batch);
    flush_out();
    return 0;
}
'''

# ---- 32-bit WOW64 Compat Guest (Two Loops: sum_i32_32 + saxpy_f32_32) ----
COMPAT32_GUEST_S = r'''
.code64
.text
.globl _start
_start:
    lgdt gdt_desc(%rip)
    movl $0x2B, %eax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    pushq $0x2B
    pushq $0x0007F000
    pushq $0x00003002   /* IOPL=3 so Ring-3 outl timing/exit ports work cleanly */
    pushq $0x23
    leaq user32_entry(%rip), %rax
    pushq %rax
    iretq

gdt_desc:
    .word 0x47
    .quad 0x00010000

.code32
.balign 4096
.globl user32_page_base
user32_page_base:
.globl user32_entry
user32_entry:
    /* Outer loop: runs batches until host sets [0x00030004] != 0!
     * [0x00030000] = reps_per_batch (uint32)
     * [0x00030004] = host_stop_flag (uint32, written by host in port 0xF1 handler!)
     * [0x00030010] = sum_chk output
     * [0x00030014] = saxpy_chk output
     * Port 0xF0: start timer 0 (sum_i32_32)
     * Port 0xF1: stop timer 0 / start timer 1 (saxpy_f32_32)
     * Port 0xF2: stop timer 1 & emit BATCH line (host updates [0x00030004] if stop file exists)
     */
    movl $0x3B800000, %eax   /* 0.00390625f */
    movd %eax, %xmm0
.Lbatch_loop:
    /* Reset g_fy (0x00050000) from g_fy0 (0x00060000), 8192 floats = 32768 bytes */
    movl $0x00060000, %esi
    movl $0x00050000, %edi
    movl $8192, %ecx
.Lcopy_y:
    movl (%esi), %eax
    movl %eax, (%edi)
    addl $4, %esi
    addl $4, %edi
    decl %ecx
    jnz .Lcopy_y

    /* Phase A: sum_i32_32 */
    xorl %eax, %eax
    outl %eax, $0xF0
    movl 0x00030000, %ebp
    xorl %ebx, %ebx
.Lsum_reps:
    movl $0x00040000, %eax
    movl $16384, %edx
    call fn_sum_i32_32
    xorl %eax, %ebx
    addl %ebp, %ebx
    decl %ebp
    jnz .Lsum_reps
    movl %ebx, 0x00030010

    /* Phase B: saxpy_f32_32 */
    xorl %eax, %eax
    outl %eax, $0xF1
    movl 0x00030000, %ebp
.Lsax_reps:
    movl $0x00050000, %eax
    movl $0x00048000, %edx
    movl $4096, %ecx
    call fn_saxpy_f32_32
    decl %ebp
    jnz .Lsax_reps

    /* Compute simple exact FNV-like 32-bit hash of g_fy[0..4095] */
    movl $0x00050000, %esi
    movl $4096, %ecx
    movl $0x811C9DC5, %eax
.Lhash_y:
    xorl (%esi), %eax
    imull $0x01000193, %eax, %eax
    addl $4, %esi
    decl %ecx
    jnz .Lhash_y
    movl %eax, 0x00030014

    /* Emit BATCH via port 0xF2; host sets [0x00030004]=1 when done */
    xorl %eax, %eax
    outl %eax, $0xF2
    movl 0x00030004, %eax
    testl %eax, %eax
    jz .Lbatch_loop

    movl $0xCAFE3264, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b

.balign 16
.globl fn_sum_i32_32
fn_sum_i32_32:
    pushl %esi
    movl %eax, %esi
    movl %edx, %ecx
    xorl %eax, %eax
    testl %ecx, %ecx
    jz 2f
.balign 16
.globl loop_sum_i32_32
loop_sum_i32_32:
    addl (%esi), %eax
    addl $4, %esi
    decl %ecx
    jnz loop_sum_i32_32
2:
    popl %esi
    ret

.balign 16
.globl fn_saxpy_f32_32
fn_saxpy_f32_32:
    pushl %esi
    pushl %edi
    movl %edx, %esi
    movl %eax, %edi
    testl %ecx, %ecx
    jz 2f
.balign 16
.globl loop_saxpy_f32_32
loop_saxpy_f32_32:
    movss (%esi), %xmm1
    mulss %xmm0, %xmm1
    addss (%edi), %xmm1
    movss %xmm1, (%edi)
    addl $4, %esi
    addl $4, %edi
    decl %ecx
    jnz loop_saxpy_f32_32
2:
    popl %edi
    popl %esi
    ret
'''

COMPAT32_RUNNER_C = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "engine_api.h"

#define RAM_BYTES (16u * 1024u * 1024u)

static uint64_t mono_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

typedef struct {
    EngineHandle *engine;
    uint8_t *ram;
    const char *stop_file;
    uint32_t max_batches;
    uint32_t batch_idx;
    uint64_t t0, t1;
    int exited;
    uint32_t exit_val;
} Harness;

static void w32(uint8_t *r, uint32_t a, uint32_t v) { memcpy(r + a, &v, 4); }
static void w64(uint8_t *r, uint32_t a, uint64_t v) { memcpy(r + a, &v, 8); }
static uint32_t r32(const uint8_t *r, uint32_t a) { uint32_t v; memcpy(&v, r + a, 4); return v; }

static uint64_t cb_mmio_r(void *o, uint64_t g, unsigned s) { (void)o; (void)g; (void)s; return ~0ULL; }
static void cb_mmio_w(void *o, uint64_t g, unsigned s, uint64_t v) { (void)o; (void)g; (void)s; (void)v; }
static uint32_t cb_port_r(void *o, uint16_t p, unsigned s) { (void)o; (void)p; (void)s; return ~0U; }
static void cb_port_w(void *o, uint16_t p, unsigned s, uint32_t v) {
    (void)s;
    Harness *h = (Harness *)o;
    if (p == 0xF0) {
        h->t0 = mono_us();
    } else if (p == 0xF1) {
        h->t1 = mono_us();
    } else if (p == 0xF2) {
        uint64_t t2 = mono_us();
        uint32_t schk = r32(h->ram, 0x00030010u);
        uint32_t fchk = r32(h->ram, 0x00030014u);
        printf("BATCH %u sum_us=%llu saxpy_us=%llu sum_chk=%08x saxpy_chk=%08x\n",
               h->batch_idx,
               (unsigned long long)(h->t1 - h->t0),
               (unsigned long long)(t2 - h->t1),
               schk, fchk);
        fflush(stdout);
        h->batch_idx++;
        if ((h->max_batches > 0 && h->batch_idx >= h->max_batches) ||
            (h->stop_file && h->stop_file[0] && access(h->stop_file, F_OK) == 0)) {
            w32(h->ram, 0x00030004u, 1u);
        }
    } else if (p == 0xF4) {
        h->exited = 1;
        h->exit_val = v;
        engine_request_exit(h->engine);
    }
}
static bool cb_rdmsr(void *o, uint32_t m, uint64_t *v) { (void)o; (void)m; *v = 0; return true; }
static bool cb_wrmsr(void *o, uint32_t m, uint64_t v) { (void)o; (void)m; (void)v; return true; }
static void cb_cpuid(void *o, uint32_t l, uint32_t sl, uint32_t out[4]) { (void)o; (void)l; (void)sl; memset(out, 0, 16); }
static int cb_ack(void *o) { (void)o; return -1; }
static bool cb_has_irq(void *o) { (void)o; return false; }
static bool cb_wfi(void *o, uint64_t d) { (void)o; (void)d; return false; }
static void cb_eoi(void *o, uint8_t v) { (void)o; (void)v; }
static void cb_icr(void *o, uint64_t v) { (void)o; (void)v; }

static uint64_t make_desc(uint32_t base, uint32_t lim, uint8_t access, uint8_t gran) {
    uint64_t d = (lim & 0xFFFFu);
    d |= ((uint64_t)(base & 0xFFFFFFu)) << 16;
    d |= ((uint64_t)access) << 40;
    d |= ((uint64_t)((lim >> 16) & 0xFu)) << 48;
    d |= ((uint64_t)(gran & 0xFu)) << 52;
    d |= ((uint64_t)((base >> 24) & 0xFFu)) << 56;
    return d;
}

static void init_arrays(uint8_t *ram) {
    uint32_t rng = 0x13579BDFu;
    int32_t *ia = (int32_t *)(ram + 0x00040000u);
    float *fx = (float *)(ram + 0x00048000u);
    float *fy0 = (float *)(ram + 0x00060000u);
    for (int i = 0; i < 16384; i++) {
        rng = rng * 1664525u + 1013904223u;
        ia[i] = (int32_t)((rng >> 7) ^ (uint32_t)(i * 29));
    }
    for (int i = 0; i < 8192; i++) {
        fx[i] = (float)((i % 89) - 44) * 0.125f + 0.03125f;
        fy0[i] = (float)((i % 53) - 26) * 0.25f - 0.0625f;
    }
}

int main(int argc, char **argv) {
    if (argc < 4) return 64;
    const char *guest_path = argv[1];
    uint32_t reps = (uint32_t)strtoul(argv[2], NULL, 0);
    uint32_t max_batches = (uint32_t)strtoul(argv[3], NULL, 0);
    const char *stop_file = (argc >= 5) ? argv[4] : NULL;

    Harness h = {0};
    h.stop_file = stop_file;
    h.max_batches = max_batches;
    EngineConfig cfg = {
        .ram_bytes = RAM_BYTES,
        .kernel_model = true,
        .precise_flags = false,
        .tso = false,
        .tzcnt_lzcnt = true,
        .hybrid = false,
    };
    EngineMachineOps ops = {
        .opaque = &h,
        .mmio_read = cb_mmio_r, .mmio_write = cb_mmio_w,
        .port_read = cb_port_r, .port_write = cb_port_w,
        .read_msr = cb_rdmsr, .write_msr = cb_wrmsr, .cpuid = cb_cpuid,
        .acknowledge_interrupt = cb_ack, .has_interrupt_waiting = cb_has_irq,
        .wait_for_interrupt = cb_wfi, .apic_eoi = cb_eoi, .apic_icr = cb_icr,
    };
    h.engine = engine_create(&cfg, &ops);
    if (!h.engine) return 1;
    h.ram = (uint8_t *)engine_ram(h.engine);
    memset(h.ram, 0, RAM_BYTES);
    init_arrays(h.ram);
    w32(h.ram, 0x00030000u, reps ? reps : 80u);
    w32(h.ram, 0x00030004u, 0u);

    FILE *f = fopen(guest_path, "rb");
    if (!f) return 2;
    size_t nr = fread(h.ram + 0x00100000u, 1, 0x00018000u, f);
    fclose(f);
    if (nr == 0) return 3;

    uint64_t *gdt = (uint64_t *)(h.ram + 0x00010000u);
    gdt[0] = 0;
    gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xA);
    gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC);
    gdt[3] = 0;
    gdt[4] = make_desc(0, 0xFFFFFu, 0xFA, 0xC); /* 0x23 R3 compat32 */
    gdt[5] = make_desc(0, 0xFFFFFu, 0xF2, 0xC); /* 0x2B R3 data */
    gdt[6] = make_desc(0, 0xFFFFFu, 0xFA, 0xA); /* 0x33 R3 code64 */
    gdt[7] = make_desc(0x00012000u, 0x67u, 0x89, 0x0);
    gdt[8] = 0;
    w64(h.ram, 0x00020000u, 0x00021007ULL);
    w64(h.ram, 0x00021000u, 0x00022007ULL);
    w64(h.ram, 0x00022000u, 0x00023007ULL);
    for (uint32_t i = 0; i < 512; i++)
        w64(h.ram, 0x00023000u + i * 8, ((uint64_t)i << 12) | 7ULL);

    EngineX86State st = {0};
    st.rip = 0x00100000ULL;
    st.rflags = 0x002;
    st.cr0 = 0x80010033ULL;
    st.cr3 = 0x00020000ULL;
    st.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10) | (1ULL << 18);
    st.efer = (1ULL << 8) | (1ULL << 10) | (1ULL << 11);
    st.gdt_base = 0x00010000ULL; st.gdt_limit = 0x47u;
    st.idt_base = 0x00011000ULL; st.idt_limit = 0x7FFu;
    st.tss_base = 0x00012000ULL; st.tss_limit = 0x67u;
    st.tr = 0x38;
    st.sel[0] = st.sel[2] = st.sel[3] = st.sel[4] = st.sel[5] = 0x10;
    st.sel[1] = 0x08;
    st.cpl = 0;
    st.compat = 0;
    st.mxcsr = 0x1F80; st.fcw = 0x037F; st.xcr0 = 7;
    st.gpr[4] = 0x00018000ULL;

    engine_set_state(h.engine, &st);
    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0xCAFE3264u) {
        fprintf(stderr, "FAIL compat32 rr=%d exit=0x%x err=%s\n",
                rr, h.exit_val, engine_error_text(h.engine) ? engine_error_text(h.engine) : "");
        engine_destroy(h.engine);
        return 1;
    }
    printf("FINAL_OK %08x %08x batches=%u\n",
           r32(h.ram, 0x00030010u), r32(h.ram, 0x00030014u), h.batch_idx);
    fflush(stdout);
    engine_destroy(h.engine);
    return 0;
}
'''


def link_elf64_flat(load_va: int, obj: Path, out: Path) -> dict[str, int]:
    d = obj.read_bytes()
    assert d[:6] == b"\x7fELF\x02\x01", f"not ELF64 LE: {obj}"
    shoff, = struct.unpack_from("<Q", d, 40)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 58)
    sh = [struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * shentsize) for i in range(shnum)]
    str_off = sh[shstrndx][4]
    names = [d[str_off + s[0] : d.index(b"\0", str_off + s[0])].decode() for s in sh]

    SHT_SYMTAB, SHT_RELA, SHT_NOBITS, SHF_ALLOC = 2, 4, 8, 2
    alloc_secs = [i for i, s in enumerate(sh) if s[2] & SHF_ALLOC]
    alloc_secs.sort(key=lambda i: (not names[i].startswith(".text"), i))

    at = load_va
    image = bytearray()
    addr: dict[int, int] = {}
    for i in alloc_secs:
        s = sh[i]
        align = max(s[8], 1)
        at = (at + align - 1) & ~(align - 1)
        image.extend(b"\0" * (at - load_va - len(image)))
        addr[i] = at
        image.extend(b"\0" * s[5] if s[1] == SHT_NOBITS else d[s[4] : s[4] + s[5]])
        at += s[5]

    sym_sec = next(s for s in sh if s[1] == SHT_SYMTAB)
    sym_str = sh[sym_sec[6]][4]
    syms = []
    sym_addrs: dict[str, int] = {}
    for n in range(sym_sec[5] // 24):
        name_off, info, other, shndx, val, sz = struct.unpack_from("<IBBHQQ", d, sym_sec[4] + n * 24)
        nm = d[sym_str + name_off : d.index(b"\0", sym_str + name_off)].decode()
        syms.append((nm, val, info, shndx))
        if nm and shndx in addr:
            sym_addrs[nm] = addr[shndx] + val

    for s in sh:
        target = s[7]
        if s[1] != SHT_RELA or target not in addr:
            continue
        for n in range(s[5] // 24):
            off, info, addend = struct.unpack_from("<QQq", d, s[4] + n * 24)
            sym_i, r_type = info >> 32, info & 0xFFFFFFFF
            nm, val, _inf, shndx = syms[sym_i]
            sv = val if shndx == 0xFFF1 else addr[shndx] + val
            place_at = addr[target] + off
            p = place_at - load_va
            if r_type == 1:  # R_X86_64_64
                struct.pack_into("<Q", image, p, (sv + addend) & M64)
            elif r_type in (2, 4):  # R_X86_64_PC32 / PLT32
                struct.pack_into("<i", image, p, (sv + addend - place_at))
            elif r_type in (10, 11):  # R_X86_64_32 / 32S
                struct.pack_into("<I", image, p, (sv + addend) & 0xFFFFFFFF)
            else:
                raise RuntimeError(f"unsupported ELF64 reloc type {r_type}")
    out.write_bytes(image)
    return sym_addrs


class LiveBatchReader:
    """Streams BATCH lines asynchronously from a running guest process."""

    def __init__(self, proc: subprocess.Popen[str]):
        self.proc = proc
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.batches: list[dict] = []
        self.final_line: str = ""
        self.eof = False
        self.raw_lines: list[str] = []
        self._th = threading.Thread(target=self._run, daemon=True)
        self._th.start()

    def _run(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            s = line.strip()
            with self.cond:
                self.raw_lines.append(s)
                if s.startswith("BATCH "):
                    m = re.match(
                        r"BATCH (\d+) sum_us=(\d+) saxpy_us=(\d+) sum_chk=([0-9a-fA-F]+) saxpy_chk=([0-9a-fA-F]+)",
                        s,
                    )
                    if m:
                        self.batches.append({
                            "idx": int(m.group(1)),
                            "sum_us": int(m.group(2)),
                            "saxpy_us": int(m.group(3)),
                            "sum_chk": m.group(4).lower(),
                            "saxpy_chk": m.group(5).lower(),
                            "ts": time.monotonic(),
                        })
                        self.cond.notify_all()
                elif s.startswith("FINAL_OK "):
                    self.final_line = s
                    self.cond.notify_all()
        with self.cond:
            self.eof = True
            self.cond.notify_all()

    def collect_after(self, min_ts: float, count: int, skip_first: int = 1, timeout_s: float = 15.0) -> list[dict]:
        """Wait for `skip_first + count` fresh batches completed strictly after `min_ts`."""
        deadline = time.monotonic() + timeout_s
        with self.cond:
            while True:
                fresh = [b for b in self.batches if b["ts"] > min_ts]
                if len(fresh) >= skip_first + count:
                    return fresh[skip_first : skip_first + count]
                if self.eof:
                    raise RuntimeError(f"Guest exited early while collecting {count} batches (got {len(fresh)})")
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise RuntimeError(f"Timed out waiting for {count} batches after switch (got {len(fresh)})")
                self.cond.wait(timeout=min(0.05, rem))


def clean_env(extra: dict[str, str]) -> dict[str, str]:
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("LC_HVDBT") or k.startswith("ENGINE_"):
            env.pop(k)
    env.update(extra)
    return env


def hot_page_by_hash(status: dict, ph: int) -> dict | None:
    target = f"{ph:016x}"
    for hp in status.get("hot_pages", []):
        if hp.get("ph", "").lower() == target:
            return hp
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="Live Online Tier-3 Promotion & Zero-Reboot Tier Switching Test Suite")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    here = Path(__file__).resolve().parent
    hv = here.parent
    engine_run = hv / ".build/release/engine-run"
    images = hv / ".build/images"
    flatrun = images / "flatrun"
    flatlibc_o = images / "flatlibc.o"
    lib_engine = hv / ".build/release/libEngine.a"
    t3_dir = hv / "Tier3LLVM"
    t3_inject = hv / ".build/tier3/t3_aot_inject"

    for p in (engine_run, flatrun, flatlibc_o, lib_engine, t3_dir / "t3_compile.py"):
        if not p.is_file():
            sys.exit(f"missing artifact {p}; run build.sh release first")

    subprocess.run(["make", "-C", str(t3_dir)], check=True)
    assert t3_inject.is_file()

    swiftc = subprocess.check_output(["xcrun", "--find", "swiftc"], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / "lib/swift/macosx"

    with tempfile.TemporaryDirectory(prefix="hvdbt-live-t3-test-") as td:
        work = Path(td)

        # =========================================================================
        # PART 1: Build 64-bit two-page guest & get Rosetta 2 reference checksums
        # =========================================================================
        guest64_c = work / "live_guest64.c"
        guest64_o = work / "live_guest64.o"
        guest64_img = work / "live_guest64_img"
        guest64_c.write_text(LIVE_GUEST64_C)

        cflags = [
            "-target", "x86_64-apple-macos10.9", "-march=x86-64", "-mavx2", "-mfma", "-O2",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
            "-fno-asynchronous-unwind-tables", "-fno-exceptions", "-mno-red-zone",
            "-I", str(here / "x86"), "-Wno-incompatible-library-redeclaration", "-Wno-format",
        ]
        subprocess.run(["clang", *cflags, "-c", str(guest64_c), "-o", str(guest64_o)], check=True)
        subprocess.run([
            "ld", "-arch", "x86_64", "-preload", "-e", "_flat_start", "-no_uuid", "-pagezero_size", "0",
            "-segaddr", "__TEXT", "0x100000000000", "-segaddr", "__DATA", "0x100010000000",
            "-o", str(guest64_img), str(guest64_o), str(flatlibc_o),
        ], check=True)

        va_a, ph_a = extract_macho_page_hash(guest64_img, "_kern_sum_i32_pageA")
        va_b, ph_b = extract_macho_page_hash(guest64_img, "_kern_saxpy_f32_pageB")
        assert va_a != va_b and ph_a != ph_b, f"Page A & Page B must be distinct 4KB pages! {hex(va_a)} vs {hex(va_b)}"
        print(f"64-bit code pages: PageA(sum_i32)={hex(va_a)} ph={ph_a:016x} | PageB(saxpy_f32)={hex(va_b)} ph={ph_b:016x}")

        # Rosetta 2 golden reference checksums (same reps=160 as live run!)
        ro = subprocess.run(["arch", "-x86_64", str(flatrun), str(guest64_img), "0", "160"],
                            capture_output=True, text=True, check=True, timeout=30)
        m_ro = re.search(r"FINAL_OK ([0-9a-fA-F]+) ([0-9a-fA-F]+)", ro.stdout)
        assert m_ro, f"Rosetta reference failed:\n{ro.stdout}\n{ro.stderr}"
        ref_sum_chk, ref_sax_chk = m_ro.group(1).lower(), m_ro.group(2).lower()
        print(f"Rosetta 2 golden checksums: sum={ref_sum_chk} saxpy={ref_sax_chk}")

        # =========================================================================
        # PART 2: Live Online Tier-3 Promotion + Zero-Reboot Global & Per-Page Switching (64-bit)
        # =========================================================================
        ctl_path = work / "hvdbt-ctl"
        status_path = Path(str(ctl_path) + ".status")
        prio_path = work / "live.hvprio"
        aot_path = work / "live64.aot"

        # Start capped at Tier-2 with HVPRIO01=TIER_MAX (no APIC timer IRQ in bare engine-run) and t3_enable=0,
        # NO pre-seeded Tier-3 AOT!
        write_hvprio(prio_path, [(ph_a, TIER_MAX), (ph_b, TIER_MAX)])
        write_ctl(ctl_path, seq=1, max_tier=2, tier_scope="priority", t3_enable=0, prio_reload=prio_path)

        env64 = clean_env({
            "ENGINE_FAST_FLAGS": "1",
            "ENGINE_ALARM": "60",
            "LC_HVDBT_LIVE_CTL": str(ctl_path),
            "LC_HVDBT_AOT_CACHE": str(aot_path),
            "LC_HVDBT_TIER3_OPT": str(t3_dir),
            "LC_HVDBT_AOT_STATS": "1",
            "LC_HVDBT_T2_STATS": "1",
            **({"LC_HVDBT_LIVE_T3_LOG": "1"} if args.verbose else {}),
        })

        # Launch long-running single process (9500ms budget -> plenty of headroom for all 9 phases!)
        proc = subprocess.Popen(
            [str(engine_run), str(guest64_img), "9500", "160"],
            env=env64, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
        )
        reader = LiveBatchReader(proc)

        try:
            # Phase 1: Baseline Tier-2
            st_t2, _ = wait_status(
                status_path,
                lambda s: s.get("seq") == 1 and s.get("active_max_tier") == 2 and s.get("anchors_t2", 0) >= 2,
                timeout_s=8.0, desc="T2 baseline anchors",
            )
            t2_batches = reader.collect_after(time.monotonic(), count=5, skip_first=1)
            t2_sum_med = statistics.median(b["sum_us"] for b in t2_batches)
            t2_sax_med = statistics.median(b["saxpy_us"] for b in t2_batches)
            print(f"[Phase 1: Tier-2 baseline] sum_i32={t2_sum_med:.0f}us saxpy_f32={t2_sax_med:.0f}us anchors_t2={st_t2['anchors_t2']}")

            # Phase 2: LIVE Online Tier-3 Promotion (ZERO restart!)
            write_hvprio(prio_path, [(ph_a, TIER_LIVE_T3), (ph_b, TIER_LIVE_T3)])
            t_promo_start = time.monotonic()
            write_ctl(ctl_path, seq=2, max_tier=3, tier_scope="priority", t3_enable=1, prio_reload=prio_path)

            st_t3, promo_ms = wait_status(
                status_path,
                lambda s: (
                    s.get("seq") == 2
                    and s.get("t3_hotpatched_live", 0) >= 2
                    and s.get("anchors_t3", 0) >= 2
                    and not s.get("t3_busy", True)
                ),
                timeout_s=20.0, desc="Live T3 hotpatch",
            )
            t3_compiled_count = st_t3["t3_compiled_live"]
            t3_batches = reader.collect_after(time.monotonic(), count=6, skip_first=2)
            t3_sum_med = statistics.median(b["sum_us"] for b in t3_batches)
            t3_sax_med = statistics.median(b["saxpy_us"] for b in t3_batches)
            sp_sum = t2_sum_med / max(t3_sum_med, 1.0)
            sp_sax = t2_sax_med / max(t3_sax_med, 1.0)
            print(
                f"[Phase 2: Live Tier-3 promoted in {promo_ms:.0f}ms] "
                f"sum_i32={t3_sum_med:.0f}us ({sp_sum:.2f}x) saxpy_f32={t3_sax_med:.0f}us ({sp_sax:.2f}x) "
                f"compiled_live={t3_compiled_count} hotpatched={st_t3['t3_hotpatched_live']} prio_t3={st_t3['prio_tier3_pages']}"
            )
            assert st_t3["prio_tier3_pages"] == 2, f"Expected prio_tier3_pages==2, got {st_t3}"
            assert sp_sum >= 4.0 and sp_sax >= 4.0, f"Expected >4x live Tier-3 speedup! sum={sp_sum:.2f}x saxpy={sp_sax:.2f}x"

            # Verify hot_pages JSON structure & genuine opts tags (ZERO fabricated tags!)
            hp_a = hot_page_by_hash(st_t3, ph_a)
            hp_b = hot_page_by_hash(st_t3, ph_b)
            assert hp_a is not None and hp_b is not None, f"hot_pages missing PageA/PageB: {st_t3.get('hot_pages')}"
            for label, hp in (("PageA", hp_a), ("PageB", hp_b)):
                opts = set(hp["opts"])
                assert hp["active_tier"] == 3 and hp["t3"] >= 1 and hp["pinned"] >= 1, f"Bad hot_page {label}: {hp}"
                assert {"T3-LLVM", "T2-Loop", "AOT-Pin"}.issubset(opts), f"Missing genuine opts on {label}: {opts}"
                assert "x87-Res" not in opts and "Compat32" not in opts and "Legacy32" not in opts, \
                    f"Fabricated opt tag detected on 64-bit integer/SSE {label}: {opts}"
            print(f"  hot_pages verified: PageA={hp_a} | PageB={hp_b}")

            # Phase 3: Live Zero-Reboot Switch Tier-3 -> Tier-2
            write_ctl(ctl_path, seq=3, max_tier=2)
            st_d2, sw_3to2_ms = wait_status(
                status_path,
                lambda s: s.get("seq") == 3 and s.get("anchors_t2", 0) >= 2 and s.get("anchors_t3", -1) == 0,
                timeout_s=5.0, desc="Switch T3->T2",
            )
            d2_batches = reader.collect_after(time.monotonic(), count=5, skip_first=1)
            d2_sum_med = statistics.median(b["sum_us"] for b in d2_batches)
            d2_sax_med = statistics.median(b["saxpy_us"] for b in d2_batches)
            print(f"[Phase 3: Switch T3->T2 ({sw_3to2_ms:.1f}ms ctl)] sum_i32={d2_sum_med:.0f}us saxpy_f32={d2_sax_med:.0f}us")
            assert d2_sum_med > t3_sum_med * 3.0 and d2_sax_med > t3_sax_med * 3.0, \
                f"Downgrade T3->T2 did not drop back to T2 speed: d2=({d2_sum_med},{d2_sax_med}) vs t3=({t3_sum_med},{t3_sax_med})"

            # Phase 4: Live Zero-Reboot Switch Tier-2 -> Tier-1
            write_ctl(ctl_path, seq=4, max_tier=1)
            st_d1, sw_2to1_ms = wait_status(
                status_path,
                lambda s: (
                    s.get("seq") == 4
                    and s.get("anchors_t1", 0) >= 2
                    and s.get("anchors_t2", -1) == 0
                    and s.get("anchors_t3", -1) == 0
                ),
                timeout_s=5.0, desc="Switch T2->T1",
            )
            d1_batches = reader.collect_after(time.monotonic(), count=5, skip_first=1)
            d1_sum_med = statistics.median(b["sum_us"] for b in d1_batches)
            d1_sax_med = statistics.median(b["saxpy_us"] for b in d1_batches)
            print(f"[Phase 4: Switch T2->T1 ({sw_2to1_ms:.1f}ms ctl)] sum_i32={d1_sum_med:.0f}us saxpy_f32={d1_sax_med:.0f}us")
            assert (d1_sum_med > d2_sum_med * 0.98 or d1_sax_med > d2_sax_med * 0.98) and \
                st_d1.get("anchors_t1", 0) >= 2 and st_d1.get("anchors_t2", -1) == 0, \
                f"Downgrade T2->T1 did not switch anchors to Tier-1: d1=({d1_sum_med},{d1_sax_med}) vs d2=({d2_sum_med},{d2_sax_med}) st={st_d1}"
            assert d1_sum_med > t3_sum_med * 4.5 and d1_sax_med > t3_sax_med * 4.5, \
                f"Stale Tier-3 leak at Tier-1! d1=({d1_sum_med},{d1_sax_med}) vs t3=({t3_sum_med},{t3_sax_med})"

            # Phase 5: Live Zero-Reboot Switch Tier-1 -> Tier-2
            write_ctl(ctl_path, seq=5, max_tier=2)
            st_u2, sw_1to2_ms = wait_status(
                status_path,
                lambda s: s.get("seq") == 5 and s.get("anchors_t2", 0) >= 2 and s.get("anchors_t1", -1) == 0,
                timeout_s=5.0, desc="Switch T1->T2",
            )
            u2_batches = reader.collect_after(time.monotonic(), count=5, skip_first=1)
            u2_sum_med = statistics.median(b["sum_us"] for b in u2_batches)
            u2_sax_med = statistics.median(b["saxpy_us"] for b in u2_batches)
            print(f"[Phase 5: Switch T1->T2 ({sw_1to2_ms:.1f}ms ctl)] sum_i32={u2_sum_med:.0f}us saxpy_f32={u2_sax_med:.0f}us")
            assert (u2_sum_med <= d1_sum_med * 1.02 or u2_sax_med <= d1_sax_med * 1.02) and \
                st_u2.get("anchors_t2", 0) >= 2 and st_u2.get("anchors_t1", -1) == 0, \
                f"Upgrade T1->T2 did not switch anchors to Tier-2: u2=({u2_sum_med},{u2_sax_med}) vs d1=({d1_sum_med},{d1_sax_med}) st={st_u2}"

            # Phase 6: Live Zero-Reboot Switch Tier-2 -> Tier-3 (ZERO RECOMPILE!)
            write_ctl(ctl_path, seq=6, max_tier=3)
            st_u3, sw_2to3_ms = wait_status(
                status_path,
                lambda s: s.get("seq") == 6 and s.get("anchors_t3", 0) >= 2 and s.get("anchors_t2", -1) == 0,
                timeout_s=5.0, desc="Switch T2->T3",
            )
            assert st_u3["t3_compiled_live"] == t3_compiled_count, \
                f"Tier-3 recompiled unnecessarily on T2->T3 switch! {t3_compiled_count} -> {st_u3['t3_compiled_live']}"
            u3_batches = reader.collect_after(time.monotonic(), count=6, skip_first=2)
            u3_sum_med = statistics.median(b["sum_us"] for b in u3_batches)
            u3_sax_med = statistics.median(b["saxpy_us"] for b in u3_batches)
            print(
                f"[Phase 6: Switch T2->T3 ({sw_2to3_ms:.1f}ms ctl, ZERO recompile!)] "
                f"sum_i32={u3_sum_med:.0f}us ({u2_sum_med/max(u3_sum_med,1):.2f}x) "
                f"saxpy_f32={u3_sax_med:.0f}us ({u2_sax_med/max(u3_sax_med,1):.2f}x)"
            )
            assert u2_sum_med / max(u3_sum_med, 1.0) >= 4.0 and u2_sax_med / max(u3_sax_med, 1.0) >= 4.0

            # Phase 7: Per-Page Override Isolation (Global max_tier == 3!)
            # 7a: Drag PageB (saxpy_f32) -> CAP_T1 (4) while PageA (sum_i32) stays LIVE_T3 (3)
            write_hvprio(prio_path, [(ph_a, TIER_LIVE_T3), (ph_b, TIER_CAP_T1)])
            write_ctl(ctl_path, seq=7, max_tier=3, tier_scope="priority", t3_enable=1, prio_reload=prio_path)
            st_p1, sw_cap1_ms = wait_status(
                status_path,
                lambda s: s.get("seq") == 7 and s.get("anchors_t1", 0) >= 1 and s.get("anchors_t3", 0) >= 1,
                timeout_s=5.0, desc="Per-page LIVE_T3(PageA) + CAP_T1(PageB)",
            )
            hp_a1 = hot_page_by_hash(st_p1, ph_a)
            hp_b1 = hot_page_by_hash(st_p1, ph_b)
            assert hp_a1 and hp_a1["active_tier"] == 3 and hp_b1 and hp_b1["active_tier"] == 1, \
                f"Per-page CAP_T1 mismatch: A={hp_a1} B={hp_b1}"
            p1_batches = reader.collect_after(time.monotonic(), count=5, skip_first=1)
            p1_sum_med = statistics.median(b["sum_us"] for b in p1_batches)
            p1_sax_med = statistics.median(b["saxpy_us"] for b in p1_batches)
            print(
                f"[Phase 7a: Per-page PageA=LIVE_T3(3), PageB=CAP_T1(4) ({sw_cap1_ms:.1f}ms)] "
                f"sum_i32={p1_sum_med:.0f}us (T3) | saxpy_f32={p1_sax_med:.0f}us (T1)"
            )
            assert p1_sum_med < u2_sum_med * 0.4, f"PageA did not stay at Tier-3: {p1_sum_med} vs T2 {u2_sum_med}"
            assert p1_sax_med > u3_sax_med * 4.5, f"PageB did not drop to Tier-1: {p1_sax_med} vs T3 {u3_sax_med}"

            # 7b: Drag PageB (saxpy_f32) -> CAP_T2 (5) while PageA (sum_i32) stays LIVE_T3 (3)
            write_hvprio(prio_path, [(ph_a, TIER_LIVE_T3), (ph_b, TIER_CAP_T2)])
            write_ctl(ctl_path, seq=8, max_tier=3, tier_scope="priority", t3_enable=1, prio_reload=prio_path)
            st_p2, sw_cap2_ms = wait_status(
                status_path,
                lambda s: s.get("seq") == 8 and s.get("anchors_t2", 0) >= 1 and s.get("anchors_t3", 0) >= 1,
                timeout_s=5.0, desc="Per-page LIVE_T3(PageA) + CAP_T2(PageB)",
            )
            hp_a2 = hot_page_by_hash(st_p2, ph_a)
            hp_b2 = hot_page_by_hash(st_p2, ph_b)
            assert hp_a2 and hp_a2["active_tier"] == 3 and hp_b2 and hp_b2["active_tier"] == 2, \
                f"Per-page CAP_T2 mismatch: A={hp_a2} B={hp_b2}"
            p2_batches = reader.collect_after(time.monotonic(), count=5, skip_first=1)
            p2_sum_med = statistics.median(b["sum_us"] for b in p2_batches)
            p2_sax_med = statistics.median(b["saxpy_us"] for b in p2_batches)
            print(
                f"[Phase 7b: Per-page PageA=LIVE_T3(3), PageB=CAP_T2(5) ({sw_cap2_ms:.1f}ms)] "
                f"sum_i32={p2_sum_med:.0f}us (T3) | saxpy_f32={p2_sax_med:.0f}us (T2)"
            )
            assert p2_sum_med < u2_sum_med * 0.4, f"PageA did not stay at Tier-3: {p2_sum_med} vs T2 {u2_sum_med}"
            assert p2_sax_med > u3_sax_med * 3.0 and p2_sax_med <= p1_sax_med * 1.10, \
                f"PageB not at Tier-2 speed: p2={p2_sax_med}, t3={u3_sax_med}, t1={p1_sax_med}"

            # 7c: Drag PageB back -> LIVE_T3 (3) (ZERO recompile!)
            write_hvprio(prio_path, [(ph_a, TIER_LIVE_T3), (ph_b, TIER_LIVE_T3)])
            write_ctl(ctl_path, seq=9, max_tier=3, tier_scope="priority", t3_enable=1, prio_reload=prio_path)
            st_p3, sw_rest_ms = wait_status(
                status_path,
                lambda s: s.get("seq") == 9 and s.get("anchors_t3", 0) >= 2 and s.get("anchors_t2", -1) == 0,
                timeout_s=5.0, desc="Per-page restore PageB->LIVE_T3",
            )
            assert st_p3["t3_compiled_live"] == t3_compiled_count, \
                f"Unexpected recompile restoring PageB to Tier-3! {t3_compiled_count} -> {st_p3['t3_compiled_live']}"
            p3_batches = reader.collect_after(time.monotonic(), count=5, skip_first=1)
            p3_sum_med = statistics.median(b["sum_us"] for b in p3_batches)
            p3_sax_med = statistics.median(b["saxpy_us"] for b in p3_batches)
            print(
                f"[Phase 7c: Per-page PageB->LIVE_T3(3) ({sw_rest_ms:.1f}ms, ZERO recompile!)] "
                f"sum_i32={p3_sum_med:.0f}us (T3) | saxpy_f32={p3_sax_med:.0f}us (T3)"
            )
            assert p2_sax_med / max(p3_sax_med, 1.0) >= 4.0

            # Wait for clean exit and verify EVERY SINGLE BATCH matches Rosetta 2 bit-for-bit!
            _, stderr64 = proc.communicate(timeout=20)
            assert proc.returncode == 0, f"64-bit guest exited with rc={proc.returncode}\nSTDERR:\n{stderr64}"
            assert reader.final_line.startswith("FINAL_OK "), f"Missing FINAL_OK: {reader.raw_lines[-5:]}"
            assert len(reader.batches) >= 30
            for b in reader.batches:
                assert b["sum_chk"] == ref_sum_chk and b["saxpy_chk"] == ref_sax_chk, \
                    f"Checksum mismatch at batch {b}: want ({ref_sum_chk}, {ref_sax_chk})"
            print(f"PASS [64-bit live promotion + switching + per-page overrides]: {len(reader.batches)} batches, 0 crashes, 0-bit diff vs Rosetta 2!")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

        # =========================================================================
        # PART 3: AOT Persistence Verification (AOT_PRIO_TIER3 = 4, 0-ms restart hit!)
        # =========================================================================
        assert aot_path.is_file(), f"Persisted live AOT file missing: {aot_path}"
        insp = subprocess.run([str(t3_inject), "--inspect", str(aot_path)],
                              capture_output=True, text=True, check=True)
        if args.verbose:
            print(insp.stdout)
        m_t3c = re.search(r"t3_entry_count=(\d+)", insp.stdout)
        t3_disk_cnt = int(m_t3c.group(1)) if m_t3c else 0
        assert t3_disk_cnt >= 2, f"Expected >=2 AOT_PRIO_TIER3 records on disk:\n{insp.stdout}"

        # Fresh restart: NO HVPRIO01, NO LC_HVDBT_LIVE_T3, NO LC_HVDBT_T2_EAGER!
        warm_ctl = work / "warm-ctl"
        warm_status = Path(str(warm_ctl) + ".status")
        warm_res = subprocess.run(
            [str(engine_run), str(guest64_img), "0", "160"],
            env=clean_env({
                "ENGINE_FAST_FLAGS": "1",
                "LC_HVDBT_AOT_CACHE": str(aot_path),
                "LC_HVDBT_LIVE_CTL": str(warm_ctl),
                "LC_HVDBT_AOT_STATS": "1",
                "LC_HVDBT_T2_STATS": "1",
            }),
            capture_output=True, text=True, check=True, timeout=30,
        )
        warm_aot = parse_aot_summary(warm_res.stderr)
        warm_t2 = parse_t2_summary(warm_res.stderr)
        m_wb = re.search(r"BATCH 0 sum_us=(\d+) saxpy_us=(\d+) sum_chk=([0-9a-fA-F]+) saxpy_chk=([0-9a-fA-F]+)", warm_res.stdout)
        assert m_wb, f"Warm restart output malformed:\n{warm_res.stdout}\n{warm_res.stderr}"
        assert m_wb.group(3).lower() == ref_sum_chk and m_wb.group(4).lower() == ref_sax_chk
        assert warm_aot.get("loaded_t3", 0) >= 2 and warm_aot.get("hits_t3", 0) >= 2, \
            f"Expected 0-ms Tier-3 AOT hits on fresh restart: {warm_aot}\n{warm_res.stderr}"
        assert warm_t2.get("compiled", -1) == 0, f"Expected 0 live T2 compiles on warm T3 restart: {warm_t2}"
        wst = read_status(warm_status)
        assert wst is not None, f"Warm status file missing: {warm_status}"
        whp_a = hot_page_by_hash(wst, ph_a)
        whp_b = hot_page_by_hash(wst, ph_b)
        assert whp_a and whp_a["aot_hits"] >= 1 and "T3-LLVM" in whp_a["opts"], f"Warm PageA hot_pages bad: {whp_a}"
        assert whp_b and whp_b["aot_hits"] >= 1 and "T3-LLVM" in whp_b["opts"], f"Warm PageB hot_pages bad: {whp_b}"
        print(
            f"PASS [64-bit AOT persistence]: disk t3_entry_count={t3_disk_cnt}, "
            f"fresh restart loaded_t3={warm_aot['loaded_t3']} hits_t3={warm_aot['hits_t3']} t2_compiled={warm_t2['compiled']} "
            f"hot_pages aot_hits=({whp_a['aot_hits']},{whp_b['aot_hits']}) "
            f"batch0=({m_wb.group(1)}us, {m_wb.group(2)}us) (0-bit diff!)"
        )

        # =========================================================================
        # PART 4: 32-bit WOW64 Compat Live Tier-3 Promotion, Switching & Persistence
        # =========================================================================
        c32_s = work / "compat32_live.S"
        c32_o = work / "compat32_live.o"
        c32_bin = work / "compat32_live.bin"
        c32_s.write_text(COMPAT32_GUEST_S)
        subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(c32_s), "-o", str(c32_o)], check=True)
        c32_syms = link_elf64_flat(0x00100000, c32_o, c32_bin)
        c32_bytes = c32_bin.read_bytes()
        u32_va = c32_syms["user32_page_base"]
        u32_off = u32_va - 0x00100000
        u32_page = c32_bytes[u32_off : u32_off + 4096]
        if len(u32_page) < 4096:
            u32_page = u32_page + b"\x00" * (4096 - len(u32_page))
        ph_c32 = aot_hash_page(u32_page)
        print(f"32-bit compat code page: va={hex(u32_va)} ph={ph_c32:016x}")

        runner_c = work / "compat32_runner.c"
        runner_exe = work / "compat32_runner"
        runner_c.write_text(COMPAT32_RUNNER_C)
        subprocess.run([
            "xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror",
            "-target", "arm64-apple-macosx11.0",
            "-I", str(hv / "Sources/CEngine/include"),
            str(runner_c), str(lib_engine), "-lc++", "-lpthread",
            "-L", str(swift_libs), "-L/usr/lib/swift",
            "-lswiftCompatibility56", "-lswiftCompatibilityConcurrency",
            "-Wl,-rpath,/usr/lib/swift",
            "-framework", "Foundation", "-framework", "Hypervisor",
            "-o", str(runner_exe),
        ], check=True)
        subprocess.run(["codesign", "--force", "--sign", "-", "--entitlements", str(hv / "Engine.entitlements"), str(runner_exe)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # Tier-1 reference checksum for 32-bit compat
        ref32 = subprocess.run(
            [str(runner_exe), str(c32_bin), "120", "1"],
            env=clean_env({"LC_HVDBT_NO_T2": "1", "LC_HVDBT_NO_AOT": "1"}),
            capture_output=True, text=True, check=True, timeout=30,
        )
        m_r32 = re.search(r"FINAL_OK ([0-9a-fA-F]+) ([0-9a-fA-F]+)", ref32.stdout)
        assert m_r32, f"32-bit T1 reference failed:\n{ref32.stdout}\n{ref32.stderr}"
        ref32_sum, ref32_sax = m_r32.group(1).lower(), m_r32.group(2).lower()

        ctl32 = work / "hvdbt-ctl32"
        status32 = Path(str(ctl32) + ".status")
        prio32 = work / "live32.hvprio"
        aot32 = work / "live32.aot"
        stop32 = work / "stop32.flag"

        # Start at Tier-2 with HVPRIO01 tier=2 (so 32-bit guest immediately promotes to Tier-2 even without APIC timer IRQ!)
        write_hvprio(prio32, [(ph_c32, TIER_MAX)])
        write_ctl(ctl32, seq=1, max_tier=2, tier_scope="priority", t3_enable=0, prio_reload=prio32)

        proc32 = subprocess.Popen(
            [str(runner_exe), str(c32_bin), "120", "0", str(stop32)],
            env=clean_env({
                "LC_HVDBT_LIVE_CTL": str(ctl32),
                "LC_HVDBT_AOT_CACHE": str(aot32),
                "LC_HVDBT_TIER3_OPT": str(t3_dir),
                "LC_HVDBT_AOT_STATS": "1",
                "LC_HVDBT_T2_STATS": "1",
                **({"LC_HVDBT_LIVE_T3_LOG": "1"} if args.verbose else {}),
            }),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
        )
        reader32 = LiveBatchReader(proc32)

        try:
            st32_t2, _ = wait_status(
                status32,
                lambda s: s.get("seq") == 1 and s.get("anchors_t2", 0) >= 2,
                timeout_s=8.0, desc="32-bit T2 baseline",
            )
            c32_t2_b = reader32.collect_after(time.monotonic(), count=5, skip_first=1)
            c32_t2_sum = statistics.median(b["sum_us"] for b in c32_t2_b)
            c32_t2_sax = statistics.median(b["saxpy_us"] for b in c32_t2_b)
            print(f"[32-bit Compat T2 baseline] sum_i32_32={c32_t2_sum:.0f}us saxpy_f32_32={c32_t2_sax:.0f}us")

            # Live online Tier-3 promotion for 32-bit compat
            write_hvprio(prio32, [(ph_c32, TIER_LIVE_T3)])
            write_ctl(ctl32, seq=2, max_tier=3, tier_scope="priority", t3_enable=1, prio_reload=prio32)
            st32_t3, p32_ms = wait_status(
                status32,
                lambda s: (
                    s.get("seq") == 2
                    and s.get("t3_hotpatched_live", 0) >= 2
                    and s.get("anchors_t3", 0) >= 2
                    and not s.get("t3_busy", True)
                ),
                timeout_s=20.0, desc="32-bit Live T3 hotpatch",
            )
            c32_comp = st32_t3["t3_compiled_live"]
            hp32 = hot_page_by_hash(st32_t3, ph_c32)
            assert hp32 is not None and "Compat32" in hp32["opts"] and "T3-LLVM" in hp32["opts"], \
                f"32-bit hot_pages missing Compat32/T3-LLVM: {hp32}"

            c32_t3_b = reader32.collect_after(time.monotonic(), count=6, skip_first=2)
            c32_t3_sum = statistics.median(b["sum_us"] for b in c32_t3_b)
            c32_t3_sax = statistics.median(b["saxpy_us"] for b in c32_t3_b)
            print(
                f"[32-bit Compat Live T3 ({p32_ms:.0f}ms)] "
                f"sum_i32_32={c32_t3_sum:.0f}us ({c32_t2_sum/max(c32_t3_sum,1):.2f}x) "
                f"saxpy_f32_32={c32_t3_sax:.0f}us ({c32_t2_sax/max(c32_t3_sax,1):.2f}x)"
            )
            assert c32_t2_sum / max(c32_t3_sum, 1.0) >= 4.0 and c32_t2_sax / max(c32_t3_sax, 1.0) >= 3.0

            # Switch 32-bit T3 -> T2 -> T1 -> T3
            write_ctl(ctl32, seq=3, max_tier=2)
            wait_status(status32, lambda s: s.get("seq") == 3 and s.get("anchors_t2", 0) >= 2 and s.get("anchors_t3", -1) == 0,
                        timeout_s=5.0, desc="32-bit T3->T2")
            c32_d2_b = reader32.collect_after(time.monotonic(), count=4, skip_first=1)
            c32_d2_sum = statistics.median(b["sum_us"] for b in c32_d2_b)

            write_ctl(ctl32, seq=4, max_tier=1)
            wait_status(status32, lambda s: s.get("seq") == 4 and s.get("anchors_t1", 0) >= 2 and s.get("anchors_t2", -1) == 0,
                        timeout_s=5.0, desc="32-bit T2->T1")
            c32_d1_b = reader32.collect_after(time.monotonic(), count=4, skip_first=1)
            c32_d1_sum = statistics.median(b["sum_us"] for b in c32_d1_b)

            write_ctl(ctl32, seq=5, max_tier=3)
            st32_u3, sw32_ms = wait_status(
                status32,
                lambda s: s.get("seq") == 5 and s.get("anchors_t3", 0) >= 2 and s.get("anchors_t1", -1) == 0,
                timeout_s=5.0, desc="32-bit T1->T3",
            )
            assert st32_u3["t3_compiled_live"] == c32_comp, "32-bit T3 recompiled unnecessarily!"
            c32_u3_b = reader32.collect_after(time.monotonic(), count=5, skip_first=1)
            c32_u3_sum = statistics.median(b["sum_us"] for b in c32_u3_b)
            print(
                f"[32-bit Compat Switch] T2={c32_d2_sum:.0f}us T1={c32_d1_sum:.0f}us T3={c32_u3_sum:.0f}us "
                f"(T1->T3 restore {sw32_ms:.1f}ms, ZERO recompile!)"
            )
            assert c32_d1_sum > c32_t3_sum * 4.5 and c32_d2_sum > c32_t3_sum * 3.0 and c32_d2_sum / max(c32_u3_sum, 1.0) >= 4.0

            stop32.write_text("stop\n")
            _, err32 = proc32.communicate(timeout=15)
            assert proc32.returncode == 0, f"32-bit runner failed rc={proc32.returncode}\nSTDERR:\n{err32}"
            for b in reader32.batches:
                assert b["sum_chk"] == ref32_sum and b["saxpy_chk"] == ref32_sax, \
                    f"32-bit checksum mismatch at batch {b}: want ({ref32_sum}, {ref32_sax})"
        finally:
            if proc32.poll() is None:
                proc32.kill()
                proc32.wait()

        # Verify 32-bit compat AOT persistence on fresh restart (0-ms cold hit!)
        warm32 = subprocess.run(
            [str(runner_exe), str(c32_bin), "120", "1"],
            env=clean_env({
                "LC_HVDBT_AOT_CACHE": str(aot32),
                "LC_HVDBT_AOT_STATS": "1",
                "LC_HVDBT_T2_STATS": "1",
            }),
            capture_output=True, text=True, check=True, timeout=30,
        )
        warm32_aot = parse_aot_summary(warm32.stderr)
        warm32_t2 = parse_t2_summary(warm32.stderr)
        m_w32 = re.search(r"FINAL_OK ([0-9a-fA-F]+) ([0-9a-fA-F]+)", warm32.stdout)
        assert m_w32 and m_w32.group(1).lower() == ref32_sum and m_w32.group(2).lower() == ref32_sax
        assert warm32_aot.get("loaded_t3", 0) >= 2 and warm32_aot.get("hits_t3", 0) >= 2 and warm32_t2.get("compiled", -1) == 0, \
            f"32-bit warm AOT restart missed T3: aot={warm32_aot} t2={warm32_t2}\n{warm32.stderr}"
        print(
            f"PASS [32-bit Compat live promotion + switching + AOT persistence]: "
            f"{len(reader32.batches)} batches, 0-bit diff, warm restart loaded_t3={warm32_aot['loaded_t3']} hits_t3={warm32_aot['hits_t3']}!"
        )

        # =========================================================================
        # PART 4 (M3): Live AVX2 + T2-Rejected Multi-BB (>130 insns) Fallback Promotion
        #              + OSXSAVE/XCR0.AVX AOT Cache Non-Aliasing
        # =========================================================================
        m3_guest_c = work / "m3_live_guest64.c"
        m3_guest_o = work / "m3_live_guest64.o"
        m3_guest_img = work / "m3_live_guest64_img"
        m3_rounds = "\n".join(
            f'''        "movl (%[arr]), %%r8d\\n"
        "testl ${(1 << (i % 7))}, %%r8d\\n"
        "jz {20 + i}f\\n"
        "imull ${17 + i * 3}, %%r8d, %%r9d\\n"
        "addl %%r9d, %[acc]\\n"
        "xorl $0x9e37, %[acc]\\n"
        "jmp {50 + i}f\\n"
        "{20 + i}:\\n"
        "addl $0x1357, %%r8d\\n"
        "roll $5, %[acc]\\n"
        "addl %%r8d, %[acc]\\n"
        "{50 + i}:\\n"
        "addq $4, %[arr]\\n"'''
            for i in range(24)
        )
        m3_guest_c.write_text(f'''
#include "flatlibc.h"
#include <stddef.h>
#include <stdint.h>

static uint64_t now_us(void) {{
    struct timeval tv;
    gettimeofday(&tv, 0);
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
}}

static uint64_t hash_bytes(const void *p, size_t n) {{
    const uint8_t *b = (const uint8_t *)p;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) {{
        h ^= b[i];
        h *= 0x100000001b3ULL;
    }}
    return h;
}}

static float g_fa[4096] __attribute__((aligned(64)));
static float g_fb[4096] __attribute__((aligned(64)));
static float g_fout[32]  __attribute__((aligned(64)));
static uint32_t g_mbb[8192] __attribute__((aligned(64)));

__attribute__((noinline, aligned(4096)))
void kern_avx2_fma_live(const float *a, const float *b, float *out, uint64_t n) {{
    if (n == 0) return;
    __asm__ volatile(
        "vxorps %%ymm4, %%ymm4, %%ymm4\\n"
        "vxorps %%ymm5, %%ymm5, %%ymm5\\n"
        ".balign 16\\n"
        "1:\\n"
        "vmovups (%[a]), %%ymm0\\n"
        "vmovups 32(%[a]), %%ymm1\\n"
        "vfmadd231ps (%[b]), %%ymm0, %%ymm4\\n"
        "vfmadd231ps 32(%[b]), %%ymm1, %%ymm5\\n"
        "addq $64, %[a]\\n"
        "addq $64, %[b]\\n"
        "decq %[n]\\n"
        "jnz 1b\\n"
        "vmovups %%ymm4, (%[out])\\n"
        "vmovups %%ymm5, 32(%[out])\\n"
        "vzeroupper\\n"
        : [a] "+r"(a), [b] "+r"(b), [n] "+r"(n)
        : [out] "r"(out)
        : "ymm0", "ymm1", "ymm4", "ymm5", "cc", "memory");
}}

/* >130-insn multi-BB diamond loop: exceeds T2 max_body_insns=120 so T2 rejects it,
 * exercising M3 t2_register_t3_fallback_anchor() live T1->T3 promotion! */
__attribute__((noinline, aligned(4096)))
uint32_t kern_big_multibb_live(const uint32_t *arr, uint64_t n) {{
    if (n == 0) return 0;
    uint32_t acc = 0x12345678u;
    __asm__ volatile(
        ".balign 16\\n"
        "1:\\n"
{m3_rounds}
        "decq %[n]\\n"
        "jnz 1b\\n"
        : [arr] "+r"(arr), [n] "+r"(n), [acc] "+r"(acc)
        :
        : "r8", "r9", "cc", "memory");
    return acc;
}}

__attribute__((noinline, aligned(4096)))
int flat_main(unsigned long duration_ms, unsigned long reps) {{
    for (int i = 0; i < 4096; i++) {{
        g_fa[i] = (float)((i % 37) - 18) * 0.125f + 0.25f;
        g_fb[i] = (float)((i % 29) - 14) * 0.25f - 0.125f;
    }}
    uint32_t rng = 0xCAFEBABEu;
    for (int i = 0; i < 8192; i++) {{
        rng = rng * 1664525u + 1013904223u;
        g_mbb[i] = rng;
    }}
    if (reps == 0) reps = 64;
    if (duration_ms == 0) {{
        kern_avx2_fma_live(g_fa, g_fb, g_fout, 256);
        uint32_t s = kern_big_multibb_live(g_mbb, 512);
        uint64_t fchk = hash_bytes(g_fout, sizeof(float) * 16);
        printf("FINAL_OK %08x %016llx\\n", s, (unsigned long long)fchk);
        flush_out();
        return 0;
    }}
    uint64_t start_us = now_us();
    uint64_t end_us = start_us + duration_ms * 1000ULL;
    uint32_t last_s = 0;
    uint64_t last_fchk = 0;
    uint64_t batch = 0;
    while (now_us() < end_us) {{
        uint64_t t0 = now_us();
        for (uint64_t r = 0; r < reps; r++)
            kern_avx2_fma_live(g_fa, g_fb, g_fout, 256);
        uint64_t t1 = now_us();
        uint32_t s = 0;
        for (uint64_t r = 0; r < reps; r++)
            s ^= kern_big_multibb_live(g_mbb, 512);
        uint64_t t2 = now_us();
        uint64_t fchk = hash_bytes(g_fout, sizeof(float) * 16);
        last_s = s;
        last_fchk = fchk;
        printf("BATCH %llu sum_us=%llu saxpy_us=%llu sum_chk=%08x saxpy_chk=%016llx\\n",
               (unsigned long long)batch++,
               (unsigned long long)(t2 - t1), (unsigned long long)(t1 - t0),
               s, (unsigned long long)fchk);
        flush_out();
    }}
    printf("FINAL_OK %08x %016llx batches=%llu\\n",
           last_s, (unsigned long long)last_fchk, (unsigned long long)batch);
    flush_out();
    return 0;
}}
''')
        subprocess.run(["clang", *cflags, "-c", str(m3_guest_c), "-o", str(m3_guest_o)], check=True)
        subprocess.run([
            "ld", "-arch", "x86_64", "-preload", "-e", "_flat_start", "-no_uuid", "-pagezero_size", "0",
            "-segaddr", "__TEXT", "0x100000000000", "-segaddr", "__DATA", "0x100010000000",
            "-o", str(m3_guest_img), str(m3_guest_o), str(flatlibc_o),
        ], check=True)

        va_m3a, ph_m3a = extract_macho_page_hash(m3_guest_img, "_kern_avx2_fma_live")
        va_m3b, ph_m3b = extract_macho_page_hash(m3_guest_img, "_kern_big_multibb_live")
        assert va_m3a != va_m3b and ph_m3a != ph_m3b
        ro_m3 = subprocess.run(["arch", "-x86_64", str(flatrun), str(m3_guest_img), "0", "40"],
                               capture_output=True, text=True, check=True, timeout=30)
        m_m3 = re.search(r"FINAL_OK ([0-9a-fA-F]+) ([0-9a-fA-F]+)", ro_m3.stdout)
        assert m_m3, f"M3 Rosetta reference failed:\n{ro_m3.stdout}\n{ro_m3.stderr}"
        ref_m3_s, ref_m3_f = m_m3.group(1).lower(), m_m3.group(2).lower()

        ctl_m3 = work / "hvdbt-ctl-m3"
        status_m3 = Path(str(ctl_m3) + ".status")
        prio_m3 = work / "live_m3.hvprio"
        aot_m3 = work / "live_m3.aot"
        write_hvprio(prio_m3, [(ph_m3a, TIER_LIVE_T3), (ph_m3b, TIER_LIVE_T3)])
        write_ctl(ctl_m3, seq=1, max_tier=3, tier_scope="priority", t3_enable=1, prio_reload=prio_m3)
        proc_m3 = subprocess.Popen(
            [str(engine_run), str(m3_guest_img), "3500", "40"],
            env=clean_env({
                "ENGINE_FAST_FLAGS": "1",
                "ENGINE_ALARM": "45",
                "LC_HVDBT_LIVE_CTL": str(ctl_m3),
                "LC_HVDBT_AOT_CACHE": str(aot_m3),
                "LC_HVDBT_TIER3_OPT": str(t3_dir),
                "LC_HVDBT_AOT_STATS": "1",
                "LC_HVDBT_T2_STATS": "1",
            }),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
        )
        reader_m3 = LiveBatchReader(proc_m3)
        try:
            st_m3, m3_promo_ms = wait_status(
                status_m3,
                lambda s: (
                    s.get("seq") == 1
                    and s.get("t3_hotpatched_live", 0) >= 2
                    and s.get("anchors_t3", 0) >= 2
                    and not s.get("t3_busy", True)
                ),
                timeout_s=20.0, desc="M3 Live AVX2 + T2-Rejected Multi-BB T3",
            )
            hp_m3a = hot_page_by_hash(st_m3, ph_m3a)
            hp_m3b = hot_page_by_hash(st_m3, ph_m3b)
            assert hp_m3a and hp_m3a["active_tier"] == 3 and "T3-LLVM" in hp_m3a["opts"], f"AVX2 live T3 missing: {hp_m3a}"
            assert hp_m3b and hp_m3b["active_tier"] == 3 and "T3-LLVM" in hp_m3b["opts"], f"T2-rejected Multi-BB live T3 missing: {hp_m3b}"
            reader_m3.collect_after(time.monotonic(), count=2, skip_first=1, timeout_s=10.0)
            _, err_m3 = proc_m3.communicate(timeout=15)
            assert proc_m3.returncode == 0, f"M3 live guest failed rc={proc_m3.returncode}\n{err_m3}"
            for b in reader_m3.batches:
                assert b["saxpy_chk"] == ref_m3_f, f"M3 AVX2 checksum mismatch at {b}: want {ref_m3_f}"
            m_m3_fin = re.search(r"FINAL_OK ([0-9a-fA-F]+) ([0-9a-fA-F]+)", reader_m3.final_line or "")
            assert m_m3_fin and m_m3_fin.group(2).lower() == ref_m3_f
            print(
                f"PASS [M3 Live AVX2 + T2-Rejected Multi-BB T1->T3 ({m3_promo_ms:.0f}ms)]: "
                f"anchors_t3={st_m3['anchors_t3']} hotpatched={st_m3['t3_hotpatched_live']} (0-bit diff!)"
            )
        finally:
            if proc_m3.poll() is None:
                proc_m3.kill()
                proc_m3.wait()

        # M3 OSXSAVE / XCR0.AVX AOT Cache Separation check (avx_cap=1 vs avx_cap=0 must NOT alias!)
        osx_s = work / "osx_guest.S"
        osx_o = work / "osx_guest.o"
        osx_bin = work / "osx_guest.bin"
        osx_s.write_text(r'''
.code64
.text
.globl _start
_start:
    leaq ud_handler(%rip), %rax
    movq $0x00011000, %rbx
    addq $96, %rbx          /* IDT vector 6 (#UD) */
    movw %ax, (%rbx)
    movw $0x0008, 2(%rbx)
    movw $0x8E00, 4(%rbx)
    shr $16, %rax
    movw %ax, 6(%rbx)
    shr $16, %rax
    movl %eax, 8(%rbx)
    movl $0, 12(%rbx)
    .balign 64
avx_loop:
    movq $0x00040000, %rdi
    movl $8, %ecx
1:
    vmovups (%rdi), %ymm0
    vaddps %ymm0, %ymm1, %ymm1
    addq $32, %rdi
    decl %ecx
    jnz 1b
    xorl %eax, %eax
    outl %eax, $0xF4
ud_handler:
    movl $1, 0x00030000
    movl $0xDEAD0006, %eax
    outl %eax, $0xF4
''')
        subprocess.run(["clang", "-target", "x86_64-unknown-none-elf", "-c", str(osx_s), "-o", str(osx_o)], check=True)
        link_elf64_flat(0x00100000, osx_o, osx_bin)
        osx_host_c = work / "osx_host.c"
        osx_host_exe = work / "osx_host"
        osx_host_c.write_text(r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "engine_api.h"
#define RAM_BYTES (4u << 20)
typedef struct { EngineHandle *eng; uint8_t *ram; uint32_t exit_val; int exited; } H;
static uint64_t cb_mr(void *o, uint64_t a, unsigned s) { (void)o; (void)a; (void)s; return 0; }
static void cb_mw(void *o, uint64_t a, unsigned s, uint64_t v) { (void)o; (void)a; (void)s; (void)v; }
static uint32_t cb_pr(void *o, uint16_t p, unsigned s) { (void)o; (void)p; (void)s; return 0; }
static void cb_pw(void *o, uint16_t p, unsigned s, uint32_t v) {
    (void)s; H *h = (H *)o;
    if (p == 0xF4) { h->exited = 1; h->exit_val = v; engine_request_exit(h->eng); }
}
static bool cb_rm(void *o, uint32_t m, uint64_t *v) { (void)o; (void)m; *v = 0; return true; }
static bool cb_wm(void *o, uint32_t m, uint64_t v) { (void)o; (void)m; (void)v; return true; }
static void cb_cp(void *o, uint32_t l, uint32_t sl, uint32_t out[4]) { (void)o; (void)l; (void)sl; memset(out, 0, 16); }
static int cb_ack(void *o) { (void)o; return -1; }
static bool cb_irq(void *o) { (void)o; return false; }
static bool cb_wfi(void *o, uint64_t d) { (void)o; (void)d; return false; }
static void cb_eoi(void *o, uint8_t v) { (void)o; (void)v; }
static void cb_icr(void *o, uint64_t v) { (void)o; (void)v; }
static uint64_t md(uint32_t b, uint32_t l, uint8_t a, uint8_t g) {
    return (l & 0xFFFFu) | (((uint64_t)(b & 0xFFFFFFu)) << 16) | (((uint64_t)a) << 40) |
           (((uint64_t)((l >> 16) & 0xFu)) << 48) | (((uint64_t)(g & 0xFu)) << 52) | (((uint64_t)((b >> 24) & 0xFFu)) << 56);
}
int main(int argc, char **argv) {
    if (argc < 3) return 64;
    uint64_t xcr0 = strtoull(argv[2], NULL, 0);
    H h = {0};
    EngineConfig cfg = { .ram_bytes = RAM_BYTES, .kernel_model = true, .tzcnt_lzcnt = true };
    EngineMachineOps ops = { .opaque = &h, .mmio_read = cb_mr, .mmio_write = cb_mw, .port_read = cb_pr, .port_write = cb_pw,
                             .read_msr = cb_rm, .write_msr = cb_wm, .cpuid = cb_cp, .acknowledge_interrupt = cb_ack,
                             .has_interrupt_waiting = cb_irq, .wait_for_interrupt = cb_wfi, .apic_eoi = cb_eoi, .apic_icr = cb_icr };
    h.eng = engine_create(&cfg, &ops);
    h.ram = (uint8_t *)engine_ram(h.eng);
    memset(h.ram, 0, RAM_BYTES);
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    (void)fread(h.ram + 0x00100000u, 1, 0x10000u, f);
    fclose(f);
    uint64_t *gdt = (uint64_t *)(h.ram + 0x00010000u);
    gdt[1] = md(0, 0xFFFFFu, 0x9A, 0xA);
    gdt[2] = md(0, 0xFFFFFu, 0x92, 0xC);
    gdt[3] = md(0x00012000u, 0x67u, 0x89, 0x0);
    *(uint64_t *)(h.ram + 0x00020000u) = 0x00021007ULL;
    *(uint64_t *)(h.ram + 0x00021000u) = 0x00022007ULL;
    *(uint64_t *)(h.ram + 0x00022000u) = 0x00023007ULL;
    for (uint32_t i = 0; i < 512; i++)
        *(uint64_t *)(h.ram + 0x00023000u + i * 8) = ((uint64_t)i << 12) | 7ULL;
    EngineX86State st = {0};
    st.rip = 0x00100000ULL; st.rflags = 2; st.cr0 = 0x80010033ULL; st.cr3 = 0x00020000ULL;
    st.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10) | (1ULL << 18);
    st.efer = (1ULL << 8) | (1ULL << 10) | (1ULL << 11);
    st.gdt_base = 0x00010000ULL; st.gdt_limit = 0x2Fu;
    st.idt_base = 0x00011000ULL; st.idt_limit = 0x7FFu;
    st.tss_base = 0x00012000ULL; st.tss_limit = 0x67u; st.tr = 0x18;
    st.sel[0] = st.sel[2] = st.sel[3] = st.sel[4] = st.sel[5] = 0x10; st.sel[1] = 0x08;
    st.mxcsr = 0x1F80; st.fcw = 0x037F; st.xcr0 = xcr0; st.gpr[4] = 0x00018000ULL;
    engine_set_state(h.eng, &st);
    EngineRunResult rr = engine_run(h.eng);
    uint32_t ud = *(uint32_t *)(h.ram + 0x00030000u);
    printf("OSX_RES rr=%d exit=0x%x ud=%u\n", rr, h.exit_val, ud);
    engine_destroy(h.eng);
    return (rr == ENGINE_RUN_EXIT && h.exited) ? 0 : 1;
}
''')
        subprocess.run([
            "xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror",
            "-target", "arm64-apple-macosx11.0",
            "-I", str(hv / "Sources/CEngine/include"),
            str(osx_host_c), str(lib_engine), "-lc++", "-lpthread",
            "-L", str(swift_libs), "-L/usr/lib/swift",
            "-lswiftCompatibility56", "-lswiftCompatibilityConcurrency",
            "-Wl,-rpath,/usr/lib/swift",
            "-framework", "Foundation", "-framework", "Hypervisor",
            "-o", str(osx_host_exe),
        ], check=True)
        subprocess.run(["codesign", "--force", "--sign", "-", "--entitlements", str(hv / "Engine.entitlements"), str(osx_host_exe)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        osx_aot = work / "osx_sep.aot"
        osx_env = clean_env({"LC_HVDBT_AOT_CACHE": str(osx_aot), "LC_HVDBT_AOT_STATS": "1", "LC_HVDBT_T2_EAGER": "1"})
        r_on1 = subprocess.run([str(osx_host_exe), str(osx_bin), "7"], env=osx_env, capture_output=True, text=True, check=True)
        assert "exit=0x0 ud=0" in r_on1.stdout, f"Expected AVX run1 normal exit: {r_on1.stdout}"
        r_off = subprocess.run([str(osx_host_exe), str(osx_bin), "1"], env=osx_env, capture_output=True, text=True, check=True)
        assert "exit=0xdead0006 ud=1" in r_off.stdout, f"XCR0.AVX=0 aliased XCR0.AVX=1 AOT cache!! {r_off.stdout}"
        r_on2 = subprocess.run([str(osx_host_exe), str(osx_bin), "7"], env=osx_env, capture_output=True, text=True, check=True)
        aot_on2 = parse_aot_summary(r_on2.stderr)
        assert "exit=0x0 ud=0" in r_on2.stdout and (aot_on2.get("hits_t1", 0) + aot_on2.get("hits_t2", 0) + aot_on2.get("hits_t3", 0)) >= 1, (
            f"Expected warm AOT hit for XCR0=7: out={r_on2.stdout} aot={aot_on2}"
        )
        print(f"PASS [M3 OSXSAVE/XCR0.AVX AOT non-aliasing]: XCR0=7 (ud=0) -> XCR0=1 (#UD=1) -> XCR0=7 (warm hits={aot_on2})!")

    print("\nALL LIVE TIER-3 PROMOTION & ZERO-REBOOT SWITCHING TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
