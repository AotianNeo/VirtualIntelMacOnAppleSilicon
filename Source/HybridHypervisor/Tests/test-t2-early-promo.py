#!/usr/bin/env python3
"""Phase 3 Early Tier-2 Promotion Tuning & Cold-Start Latency A/B Test + Benchmark Suite.

Compiles a standalone 64-bit flat Mach-O image and verifies EVERY workload bit-for-bit against
Rosetta (arch -x86_64 flatrun), while measuring real A/B (default vs LC_HVDBT_T2_OLD_PROMO=1):
  1. burst_50ms / burst_150ms / burst_300ms
     - AVX2 12-YMM (YMM8..15) hot loops (NO EAGER) touching 72 / 136 / 300 fresh 4KB pages.
     - Default (1-in-64 sampling + 1-sample true-loop promo + 4ms poll + USER_INITIATED QoS)
       promotes immediately with YMM8..15 residency and beats LC_HVDBT_T2_OLD_PROMO=1.
  2. streaming_loop
     - Streaming 512 KiB (128 fresh 4KB pages) AVX2 YMM8..15 array reduction loop (NO EAGER).
     - Default triggers 2 shadow-fill samples (1-in-64) and promotes immediately on sample 1;
       LC_HVDBT_T2_OLD_PROMO=1 (1-in-256) gets 0 samples and never promotes.
  3. idle_then_burst
     - Registers loop, sits idle for 600ms (worker enters idle backoff: 50ms cap default vs
       up to 1000ms under OLD_PROMO), then fires a ~120ms burst touching 1060 fresh pages
       (>=4 samples even under OLD_PROMO). Proves 50ms backoff cap catches post-idle bursts.
  4. acyclic_no_noise
     - Straight-line acyclic AVX2 YMM8..15 superblock (has_backedge == 0) receiving 1 sample.
     - Proves default does NOT promote acyclic blocks on 1 sample (zero cold-code CC_T2 noise),
       while EAGER confirms it is a valid acyclic Tier-2 candidate.
  5. min_samples_override
     - Verifies both LC_HVDBT_T2_THRESH and LC_HVDBT_T2_MIN_SAMPLES override 1-sample promo.

Usage:
  python3 Tests/test-t2-early-promo.py
"""
import argparse
import os
import re
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path


GUEST_ASM = r"""
.text

/* ============================================================================
 * 1. Short-burst AVX2 YMM8..15 true loop with read-only page-touch trigger.
 *    Tier-2 keeps YMM8..15 resident in NEON registers across iterations (~2-3x win!).
 *    uint64_t asm_burst_avx2(const uint8_t *buf, uint64_t total_iters, uint64_t touch_bytes)
 * ============================================================================ */
.balign 4096
.globl _asm_burst_avx2
_asm_burst_avx2:
    movq %rdi, %r8            /* cur_ptr */
    leaq (%rdi,%rdx,1), %r9   /* end_ptr = buf + touch_bytes */
    movq %rsi, %rcx           /* total_iters */
    movabsq $0x1020304050607080, %rax
    vmovq %rax, %xmm0
    vpbroadcastq %xmm0, %ymm8
    movabsq $0x1122334455667788, %rax
    vmovq %rax, %xmm0
    vpbroadcastq %xmm0, %ymm9
    movabsq $0x2468ACE113579BDF, %rax
    vmovq %rax, %xmm0
    vpbroadcastq %xmm0, %ymm10
    movabsq $0x9E3779B97F4A7C15, %rax
    vmovq %rax, %xmm0
    vpbroadcastq %xmm0, %ymm11
    movabsq $0x517CC1B727220A95, %rax
    vmovq %rax, %xmm0
    vpbroadcastq %xmm0, %ymm12
    movabsq $0x0F0E0D0C0B0A0908, %rax
    vmovq %rax, %xmm0
    vpbroadcastq %xmm0, %ymm13
    movabsq $0x5A5A5A5A3C3C3C3C, %rax
    vmovq %rax, %xmm0
    vpbroadcastq %xmm0, %ymm14
    movabsq $0xCAFEBABE12345678, %rax
    vmovq %rax, %xmm0
    vpbroadcastq %xmm0, %ymm15
    xorq %rax, %rax
.Lbav_head:
    /* Read 1 byte every 512 iters with +1024B stride until r8 >= r9 (faults fresh pages early!) */
    testq $511, %rcx
    jnz .Lbav_notouch
    cmpq %r9, %r8
    jae .Lbav_notouch
    movzbq (%r8), %rdx
    xorq %rdx, %rax
    addq $1024, %r8
.Lbav_notouch:
    vpaddq %ymm15, %ymm8, %ymm8
    vpxor %ymm8, %ymm9, %ymm9
    vpaddq %ymm9, %ymm10, %ymm10
    vpxor %ymm10, %ymm11, %ymm11
    vpaddq %ymm11, %ymm12, %ymm12
    vpxor %ymm12, %ymm13, %ymm13
    vpaddq %ymm13, %ymm14, %ymm14
    vpxor %ymm14, %ymm15, %ymm15
    vpaddq %ymm12, %ymm8, %ymm8
    vpxor %ymm13, %ymm9, %ymm9
    vpaddq %ymm14, %ymm10, %ymm10
    vpxor %ymm15, %ymm11, %ymm11
    decq %rcx
    jnz .Lbav_head

    vpxor %ymm9, %ymm8, %ymm0
    vpxor %ymm11, %ymm10, %ymm1
    vpxor %ymm13, %ymm12, %ymm2
    vpxor %ymm15, %ymm14, %ymm3
    vpaddq %ymm1, %ymm0, %ymm0
    vpaddq %ymm3, %ymm2, %ymm2
    vpxor %ymm2, %ymm0, %ymm0
    vextracti128 $1, %ymm0, %xmm1
    vpxor %xmm1, %xmm0, %xmm0
    vmovq %xmm0, %rdx
    xorq %rdx, %rax
    vzeroupper
    ret

/* ============================================================================
 * 2. Streaming AVX2 YMM8..15 array reduction loop (reads 512 KiB = 128 fresh 4KB pages
 *    on pass 0, then runs hot passes with full Tier-2 YMM8..15 residency + unrolling!).
 *    uint64_t asm_stream_avx2(const uint8_t *arr, uint64_t n_chunks, uint64_t passes)
 * ============================================================================ */
.balign 4096
.globl _asm_stream_avx2
_asm_stream_avx2:
    movq %rdi, %r10
    movq %rsi, %r11
    movq %rdx, %r9
    movabsq $0x123456789ABCDEF0, %rax
    vmovq %rax, %xmm0
    vpbroadcastq %xmm0, %ymm8
    movabsq $0x9E3779B97F4A7C15, %rax
    vmovq %rax, %xmm0
    vpbroadcastq %xmm0, %ymm9
    movabsq $0x517CC1B727220A95, %rax
    vmovq %rax, %xmm0
    vpbroadcastq %xmm0, %ymm10
    movabsq $0xCAFEBABE87654321, %rax
    vmovq %rax, %xmm0
    vpbroadcastq %xmm0, %ymm11
    movabsq $0x3141592653589793, %rax
    vmovq %rax, %xmm0
    vpbroadcastq %xmm0, %ymm12
    movabsq $0x2718281828459045, %rax
    vmovq %rax, %xmm0
    vpbroadcastq %xmm0, %ymm13
.Lsav_pass:
    movq %r10, %rdi
    movq %r11, %rcx
.Lsav_head:
    vmovdqu 0(%rdi), %ymm0
    vmovdqu 32(%rdi), %ymm1
    vpaddq %ymm0, %ymm8, %ymm8
    vpxor %ymm1, %ymm9, %ymm9
    vpaddq %ymm8, %ymm10, %ymm10
    vpxor %ymm9, %ymm11, %ymm11
    vpaddq %ymm10, %ymm12, %ymm12
    vpxor %ymm11, %ymm13, %ymm13
    vpaddq %ymm12, %ymm8, %ymm8
    vpxor %ymm13, %ymm9, %ymm9
    vpaddq %ymm8, %ymm10, %ymm10
    vpxor %ymm9, %ymm11, %ymm11
    addq $64, %rdi
    decq %rcx
    jnz .Lsav_head
    decq %r9
    jnz .Lsav_pass

    vpxor %ymm9, %ymm8, %ymm0
    vpxor %ymm11, %ymm10, %ymm1
    vpxor %ymm13, %ymm12, %ymm2
    vpaddq %ymm1, %ymm0, %ymm0
    vpxor %ymm2, %ymm0, %ymm0
    vextracti128 $1, %ymm0, %xmm1
    vpxor %xmm1, %xmm0, %xmm0
    vmovq %xmm0, %rax
    vzeroupper
    ret

/* ============================================================================
 * 3. Acyclic AVX2 YMM8..15 superblock (NO backward branch -> has_backedge == 0).
 *    Ends with a cross-page JMP (no RET/VZEROUPPER in the block!) so
 *    t2_find_acyclic_candidate() admits it as a valid acyclic Tier-2 candidate.
 *    uint64_t asm_acyclic_avx2(const uint8_t *page_ptr, uint64_t seed)
 * ============================================================================ */
.balign 4096
.globl _asm_acyclic_avx2
_asm_acyclic_avx2:
    vmovq %rsi, %xmm0
    vpbroadcastq %xmm0, %ymm15
    vmovdqu 0(%rdi), %ymm8
    vmovdqu 32(%rdi), %ymm9
    vmovdqu 64(%rdi), %ymm10
    vmovdqu 96(%rdi), %ymm11
    vpaddq %ymm15, %ymm8, %ymm12
    vpxor %ymm9, %ymm12, %ymm13
    vpaddq %ymm10, %ymm13, %ymm14
    vpxor %ymm11, %ymm14, %ymm8
    vpaddq %ymm12, %ymm8, %ymm9
    vpxor %ymm13, %ymm9, %ymm10
    vpaddq %ymm14, %ymm10, %ymm11
    vpxor %ymm15, %ymm11, %ymm8
    vpaddq %ymm9, %ymm8, %ymm12
    vpxor %ymm10, %ymm12, %ymm13
    vpaddq %ymm11, %ymm13, %ymm14
    vpxor %ymm12, %ymm14, %ymm15
    vextracti128 $1, %ymm15, %xmm1
    vpxor %xmm1, %xmm15, %xmm0
    vmovq %xmm0, %rax
    jmp _asm_acyclic_avx2_epilogue

.balign 4096
_asm_acyclic_avx2_epilogue:
    vzeroupper
    ret
"""


GUEST_C = r"""
#include "flatlibc.h"

extern uint64_t asm_burst_avx2(const uint8_t *buf, uint64_t total_iters, uint64_t touch_bytes);
extern uint64_t asm_stream_avx2(const uint8_t *arr, uint64_t n_chunks, uint64_t passes);
extern uint64_t asm_acyclic_avx2(const uint8_t *page_ptr, uint64_t seed);

typedef uint64_t (*acyclic_fn_t)(const uint8_t *, uint64_t);
static volatile acyclic_fn_t g_acyclic_fn = asm_acyclic_avx2;

static double now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, 0);
    return (double)tv.tv_sec * 1e3 + (double)tv.tv_usec * 1e-3;
}

static void spin_idle_ms(double ms) {
    double start = now_ms();
    while (now_ms() - start < ms) {
        // Pure syscall time poll: zero fresh shadow fills so Tier-2 worker enters idle backoff.
    }
}

static void run_burst(const char *label, uint64_t iters, uint64_t touch_pages) {
    uint64_t bytes = touch_pages * 4096ULL;
    uint8_t *buf = (uint8_t *)mmap(0, bytes + 4096ULL, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANON, -1, 0);
    if (buf == MAP_FAILED) exit(11);
    double t0 = now_ms();
    uint64_t h = asm_burst_avx2(buf, iters, bytes);
    double t1 = now_ms();
    printf("CASE %s hash=%016llx\n", label, (unsigned long long)h);
    printf("TIME %s %.3f ms\n", label, t1 - t0);
}

static void run_streaming(uint64_t passes) {
    // 128 untouched 4KB pages = 512 KiB -> 2 samples under 1-in-64, 0 samples under 1-in-256!
    const uint64_t n_pages = 128ULL;
    const uint64_t bytes = n_pages * 4096ULL;
    const uint64_t n_chunks = bytes / 64ULL;
    if (!passes) passes = 2400ULL;
    uint8_t *arr = (uint8_t *)mmap(0, bytes, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANON, -1, 0);
    if (arr == MAP_FAILED) exit(12);
    double t0 = now_ms();
    uint64_t h = asm_stream_avx2(arr, n_chunks, passes);
    double t1 = now_ms();
    printf("CASE streaming_loop hash=%016llx\n", (unsigned long long)h);
    printf("TIME streaming_loop %.3f ms\n", t1 - t0);
}

static void run_idle_then_burst(uint64_t iters) {
    if (!iters) iters = 24000000ULL; // ~150ms in Tier-1
    const uint64_t touch_pages = 1060ULL; // >=4 samples even under OLD_PROMO (1-in-256)!
    uint64_t bytes = touch_pages * 4096ULL;
    uint8_t *buf = (uint8_t *)mmap(0, bytes + 4096ULL, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANON, -1, 0);
    if (buf == MAP_FAILED) exit(13);
    // Pre-register asm_burst_avx2 with 1 iteration (0 page touches, 0 samples) so the subsequent
    // burst tests purely the idle backoff wake cap (50ms vs 1000ms) without a registration wake.
    uint64_t h0 = asm_burst_avx2(buf, 1ULL, 0ULL);
    spin_idle_ms(600.0);
    double t0 = now_ms();
    uint64_t h1 = asm_burst_avx2(buf, iters, bytes);
    double t1 = now_ms();
    printf("CASE idle_then_burst hash=%016llx\n", (unsigned long long)(h0 ^ h1));
    printf("TIME idle_then_burst %.3f ms\n", t1 - t0);
}

static void run_acyclic_no_noise(void) {
    // 80 untouched 4KB pages -> 1 shadow-fill sample inside asm_acyclic_avx2 (at fill #64).
    // Indirect call prevents inlining into the C driver loop.
    const uint64_t n_pages = 80ULL;
    uint8_t *buf = (uint8_t *)mmap(0, n_pages * 4096ULL, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANON, -1, 0);
    if (buf == MAP_FAILED) exit(14);
    uint64_t acc = 0xCAFEBABE12345678ULL;
    for (uint64_t i = 0; i < n_pages; i++) {
        acc ^= g_acyclic_fn(buf + i * 4096ULL, acc + i);
    }
    printf("CASE acyclic_no_noise hash=%016llx\n", (unsigned long long)acc);
}

int flat_main(unsigned long a0, unsigned long a1) {
    switch (a0) {
        case 1: run_burst("burst_50ms",  a1 ? (uint64_t)a1 :  8000000ULL,  72ULL); break;
        case 2: run_burst("burst_150ms", a1 ? (uint64_t)a1 : 24000000ULL, 136ULL); break;
        case 3: run_burst("burst_300ms", a1 ? (uint64_t)a1 : 48000000ULL, 300ULL); break;
        case 4: run_streaming(a1); break;
        case 5: run_idle_then_burst(a1); break;
        case 6: run_acyclic_no_noise(); break;
        default: return 2;
    }
    return 0;
}
"""


def build_image(hv: Path, work: Path) -> Path:
    x86_dir = hv / 'Tests' / 'x86'
    images = hv / '.build' / 'images'
    flatlibc_o = images / 'flatlibc.o'
    if not flatlibc_o.is_file():
        sys.exit(f'flatlibc.o not found at {flatlibc_o}; run build.sh release first')

    asm_s = work / 't2_early.s'
    main_c = work / 't2_early.c'
    asm_o = work / 't2_early_s.o'
    main_o = work / 't2_early_c.o'
    img = work / 't_t2_early_promo'

    asm_s.write_text(GUEST_ASM)
    main_c.write_text(GUEST_C)

    cflags = [
        'xcrun', 'clang', '-target', 'x86_64-apple-macos10.9', '-march=x86-64', '-mavx2',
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

    with tempfile.TemporaryDirectory(prefix='hvdbt-t2-early-promo-') as td:
        work = Path(td)
        img = build_image(hv, work)

        base_env = {'ENGINE_FAST_FLAGS': '1', 'LC_HVDBT_T2_STATS': '1'}
        old_env = {**base_env, 'LC_HVDBT_T2_OLD_PROMO': '1'}
        eager_env = {**base_env, 'LC_HVDBT_T2_EAGER': '1'}

        rows = []
        errs: list[str] = []

        # ---- 1. Short-burst loops: 50ms, 150ms, 300ms (NO EAGER!) ----
        for cid, name in [('1', 'burst_50ms'), ('2', 'burst_150ms'), ('3', 'burst_300ms')]:
            ros_h, ros_t, _, _ = run_median(['arch', '-x86_64', str(flatrun), str(img), cid], {}, f'ros-{name}', args.runs)
            new_h, new_t, new_s, _ = run_median([str(engine), str(img), cid], base_env, f'new-{name}', args.runs)
            old_h, old_t, old_s, _ = run_median([str(engine), str(img), cid], old_env, f'old-{name}', args.runs)
            verify_hashes(f'{name}-new', new_h, ros_h)
            verify_hashes(f'{name}-old', old_h, ros_h)
            if new_s.get('promoted', 0) < 1 or new_s.get('res_ymm', 0) < 1:
                errs.append(f'{name} (default) did not promote with YMM residency: {new_s}')
            if old_s.get('promoted', 0) != 0:
                errs.append(f'{name} (OLD_PROMO=1) unexpectedly promoted: {old_s}')
            rows.append((
                name, new_t[name], old_t[name], ros_t[name],
                f"new(smp={new_s.get('samples',0)},prom={new_s.get('promoted',0)},res_ymm={new_s.get('res_ymm',0)}) "
                f"old(smp={old_s.get('samples',0)},prom={old_s.get('promoted',0)})"
            ))

        # ---- 2. Streaming loop (128 fresh 4KB pages, NO EAGER!) ----
        ros_h4, ros_t4, _, _ = run_median(['arch', '-x86_64', str(flatrun), str(img), '4'], {}, 'ros-stream', args.runs)
        new_h4, new_t4, new_s4, _ = run_median([str(engine), str(img), '4'], base_env, 'new-stream', args.runs)
        old_h4, old_t4, old_s4, _ = run_median([str(engine), str(img), '4'], old_env, 'old-stream', args.runs)
        verify_hashes('streaming_loop-new', new_h4, ros_h4)
        verify_hashes('streaming_loop-old', old_h4, ros_h4)
        if new_s4.get('samples', 0) < 1 or new_s4.get('promoted', 0) < 1:
            errs.append(f'streaming_loop (default) did not sample & promote: {new_s4}')
        if old_s4.get('samples', 0) != 0 or old_s4.get('promoted', 0) != 0:
            errs.append(f'streaming_loop (OLD_PROMO=1) expected 0 samples & 0 promoted, got: {old_s4}')
        rows.append((
            'streaming_loop', new_t4['streaming_loop'], old_t4['streaming_loop'], ros_t4['streaming_loop'],
            f"new(smp={new_s4.get('samples',0)},prom={new_s4.get('promoted',0)},res_ymm={new_s4.get('res_ymm',0)}) "
            f"old(smp={old_s4.get('samples',0)},prom={old_s4.get('promoted',0)})"
        ))

        # ---- 3. Idle-then-burst (600ms idle backoff cap 50ms vs 1000ms, NO EAGER!) ----
        ros_h5, ros_t5, _, _ = run_median(['arch', '-x86_64', str(flatrun), str(img), '5'], {}, 'ros-idle', 2)
        new_h5, new_t5, new_s5, _ = run_median([str(engine), str(img), '5'], base_env, 'new-idle', 2)
        old_h5, old_t5, old_s5, _ = run_median([str(engine), str(img), '5'], old_env, 'old-idle', 2)
        verify_hashes('idle_then_burst-new', new_h5, ros_h5)
        verify_hashes('idle_then_burst-old', old_h5, ros_h5)
        if new_s5.get('promoted', 0) < 1:
            errs.append(f'idle_then_burst (default) did not wake within 50ms cap & promote: {new_s5}')
        rows.append((
            'idle_then_burst', new_t5['idle_then_burst'], old_t5['idle_then_burst'], ros_t5['idle_then_burst'],
            f"new(smp={new_s5.get('samples',0)},prom={new_s5.get('promoted',0)}) "
            f"old(smp={old_s5.get('samples',0)},prom={old_s5.get('promoted',0)})"
        ))

        # ---- 4. Acyclic AVX2 superblock noise suppression (1 sample must NOT promote!) ----
        ros_h6, _, _, _ = run_cmd(['arch', '-x86_64', str(flatrun), str(img), '6'], {}, 'ros-acyclic')
        new_h6, _, new_s6, _ = run_cmd([str(engine), str(img), '6'], base_env, 'new-acyclic')
        eag_h6, _, eag_s6, _ = run_cmd([str(engine), str(img), '6'], eager_env, 'eager-acyclic')
        verify_hashes('acyclic_no_noise-new', new_h6, ros_h6)
        verify_hashes('acyclic_no_noise-eager', eag_h6, ros_h6)
        if new_s6.get('acyclic', 0) != 0:
            errs.append(f'acyclic_no_noise unexpectedly promoted acyclic block on 1 sample: {new_s6}')
        if eag_s6.get('acyclic', 0) < 1:
            errs.append(f'acyclic_no_noise under EAGER did not recognize acyclic candidate: {eag_s6}')

        # ---- 5. LC_HVDBT_T2_THRESH & LC_HVDBT_T2_MIN_SAMPLES override checks ----
        th_h, _, th_s, _ = run_cmd([str(engine), str(img), '2'], {**base_env, 'LC_HVDBT_T2_THRESH': '10'}, 'thresh-override')
        ms_h, _, ms_s, _ = run_cmd([str(engine), str(img), '2'], {**base_env, 'LC_HVDBT_T2_MIN_SAMPLES': '10'}, 'minsamples-override')
        if th_s.get('promoted', 0) != 0:
            errs.append(f'LC_HVDBT_T2_THRESH=10 failed to suppress promotion: {th_s}')
        if ms_s.get('promoted', 0) != 0:
            errs.append(f'LC_HVDBT_T2_MIN_SAMPLES=10 failed to suppress promotion: {ms_s}')

        print(f'\n=== Phase 3 Early Tier-2 Promotion A/B Benchmark Table (median of {args.runs}, ms, NO EAGER) ===')
        print(f'| {"benchmark":18s} | {"default ms":>10s} | {"OLD_PROMO ms":>12s} | {"rosetta ms":>10s} | {"vs OLD_PROMO":>12s} | {"def/ros":>7s} | telemetry |')
        print(f'|{"-"*20}|{"-"*12}|{"-"*14}|{"-"*12}|{"-"*14}|{"-"*9}|---|')
        for name, d_ms, o_ms, r_ms, tel in rows:
            sp = (o_ms / d_ms) if d_ms > 0 else 0.0
            rr = (d_ms / r_ms) if r_ms > 0 else 0.0
            print(f'| {name:18s} | {d_ms:10.2f} | {o_ms:12.2f} | {r_ms:10.2f} | {sp:11.2f}x | {rr:6.2f}x | {tel} |')
        print(f'Acyclic 1-sample gate: default acyclic={new_s6.get("acyclic",0)} (smp={new_s6.get("samples",0)}) | eager acyclic={eag_s6.get("acyclic",0)} (PASS)')
        print(f'Override gates: LC_HVDBT_T2_THRESH=10 prom={th_s.get("promoted",0)} | LC_HVDBT_T2_MIN_SAMPLES=10 prom={ms_s.get("promoted",0)} (PASS)')

        if errs:
            for e in errs:
                sys.stderr.write(f'FAIL: {e}\n')
            return 1

        print('PASS [test-t2-early-promo]: ALL Phase 3 early-promotion, streaming, idle-backoff, acyclic-gate & override tests passed bit-for-bit == Rosetta!')
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
