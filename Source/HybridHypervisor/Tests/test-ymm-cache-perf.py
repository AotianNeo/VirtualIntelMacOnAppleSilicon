#!/usr/bin/env python3
"""Host engine-run A/B benchmark reproducing live Win7 AVX2/FMA3 workloads for Tier-1 YMM8..15 cache:
  1. avx2_12ymm_fma_win7  : exact MinGW GCC kernel from vag_win7_bench.c (vfmadd132ps x12, ymm8..13, mid-loop addl)
  2. avx2_12ymm_fma_231   : vfmadd231ps x12 across ymm0..13 (register-only FMA3 accumulator loop)
  3. avx2_12ymm_alu_win7  : exact MinGW GCC avx2_12ymm_alu_kernel (vpaddd/vpxor + 4 stack spills across ymm8..15)
  4. avx2_ymm8_15_reg     : pure reg-only 12-YMM AVX2 ALU loop heavily reusing ymm8..15
  5. ycruncher_fft_16ymm  : exact y-cruncher 13-HSW 16-YMM radix-4 FFT butterfly (vmovapd + vaddpd/vsubpd/vmulpd + FMA3 + stores)
  6. ycruncher_ntt_mul    : exact y-cruncher 13-HSW NTT/basecase loop (vpshufd + vpmuludq + vpaddq + vpsrlq/vpsllq + vpand + memop)
  7. stockfish_nnue       : exact Stockfish 17.1 AVX2 NNUE inner loop (vpbroadcastd + vpmaddubsw mem + vpmaddwd ymm10 + vpaddd)
  8. stockfish_accum      : Stockfish 17.1 AVX2 NNUE accumulator update (vpaddw/vpsubw memop + vmovdqu)
  9. vpmovmskb_memchr     : 256-bit VPMOVMSKB + TEST + JNE SHRN fusion verification

Verifies bit-for-bit checksum agreement across Rosetta, cache ON, and LC_HVDBT_NO_YMM_CACHE=1.
"""
import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
images = os.path.join(here, "..", ".build", "images")
out = os.path.join(here, "..", ".build", "ymm-cache-perf")
engine = os.path.join(here, "..", ".build", "release", "engine-run")
flatrun = os.path.join(images, "flatrun")

C_SRC = r"""
#include "flatlibc.h"
#include <stddef.h>
#include <immintrin.h>

extern float k_avx2_12ymm_fma_win7(uint32_t iters, const float *init_vals);
extern float k_avx2_12ymm_fma_231(uint32_t iters, const float *init_vals);
extern uint64_t k_avx2_12ymm_alu_win7(uint32_t iters, const uint32_t *init_vals);
extern uint64_t k_avx2_ymm8_15_reg(uint32_t iters, const uint32_t *init_vals);
extern void k_ycruncher_fft_16ymm(double *data, const double *twid, uint64_t n_iters);
extern uint64_t k_ycruncher_ntt_mul(const uint64_t *a, const uint64_t *b, uint64_t n_iters);
extern uint64_t k_stockfish_nnue(const uint16_t *idx, const uint32_t *in_act, const int8_t *weights, uint64_t n_quads);
extern void k_stockfish_accum(int16_t *acc, const int16_t *addw, const int16_t *subw, uint64_t n_chunks);

static float f_init[16] __attribute__((aligned(64)));
static uint32_t u_init[16] __attribute__((aligned(64)));
static double fft_data[16 * 128] __attribute__((aligned(64)));
static double fft_twid[16 * 128] __attribute__((aligned(64)));
static uint64_t ntt_a[4096] __attribute__((aligned(64)));
static uint64_t ntt_b[4096] __attribute__((aligned(64)));
static uint16_t sf_idx[1024] __attribute__((aligned(64)));
static uint32_t sf_act[256] __attribute__((aligned(64)));
static int8_t sf_weights[256 * 64 + 128] __attribute__((aligned(64)));
static int16_t sf_acc[2048] __attribute__((aligned(64)));
static int16_t sf_addw[2048] __attribute__((aligned(64)));
static int16_t sf_subw[2048] __attribute__((aligned(64)));
static uint8_t scan_buf[32768] __attribute__((aligned(64)));

__attribute__((noinline, target("avx2,bmi")))
static uint64_t k_vpmovmskb_memchr(const uint8_t *buf, size_t len, uint8_t needle, uint32_t reps) {
    __m256i vn = _mm256_set1_epi8((char)needle);
    uint64_t total = 0;
    for (uint32_t r = 0; r < reps; r++) {
        for (size_t off = 0; off < len; off += 32) {
            __m256i v = _mm256_loadu_si256((const __m256i *)(buf + off));
            uint32_t m = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, vn));
            if (m != 0) {
                total += off + (size_t)__builtin_ctz(m);
                break;
            }
        }
    }
    return total;
}

static long now_us(void) {
    struct timeval t;
    gettimeofday(&t, 0);
    return t.tv_sec * 1000000L + t.tv_usec;
}

static uint64_t hash_bytes(const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 1099511628211ULL;
    return h;
}

static uint64_t f32_bits(float f) {
    union { float f; uint32_t u; } u = {f};
    return (uint64_t)u.u;
}

int flat_main(unsigned long a0, unsigned long a1) {
    (void)a0; (void)a1;
    uint32_t rng = 0x12345678u;
    f_init[0] = 0.0000013f; // exact vag_win7_bench.c add constant
    f_init[1] = 0.9999991f; // exact vag_win7_bench.c mul constant (stays finite, no +inf)
    for (int i = 2; i < 16; i++)
        f_init[i] = 1.01f + (float)(i - 2) * 0.01f;
    for (int i = 0; i < 16; i++)
        u_init[i] = 0x9E3779B9u + (uint32_t)i * 0x10001u;
    for (int i = 0; i < 16 * 128; i++) {
        rng = rng * 1664525u + 1013904223u;
        fft_twid[i] = ((double)(int32_t)(rng >> 8) / 16777216.0) * 0.5 + 0.25;
    }
    for (int i = 0; i < 4096; i++) {
        rng = rng * 1664525u + 1013904223u;
        ntt_a[i] = ((uint64_t)rng << 17) ^ (uint64_t)(i * 2654435761u);
        rng = rng * 1664525u + 1013904223u;
        ntt_b[i] = ((uint64_t)rng << 13) ^ (uint64_t)(i * 2246822519u);
    }
    for (int i = 0; i < 1024; i++) {
        rng = rng * 1664525u + 1013904223u;
        sf_idx[i] = (uint16_t)((rng >> 16) & 127u);
    }
    for (int i = 0; i < 256; i++) {
        rng = rng * 1664525u + 1013904223u;
        sf_act[i] = rng & 0x7F7F7F7Fu;
    }
    for (int i = 0; i < 256 * 64 + 128; i++) {
        rng = rng * 1664525u + 1013904223u;
        sf_weights[i] = (int8_t)((int)(rng >> 24) - 128);
    }
    for (int i = 0; i < 2048; i++) {
        sf_addw[i] = (int16_t)((i * 37) & 0xFF);
        sf_subw[i] = (int16_t)((i * 19) & 0xFF);
    }
    for (int i = 0; i < 32768; i++) scan_buf[i] = (uint8_t)(i & 0x7F);
    scan_buf[32700] = 0xFF;

    // 1. avx2_12ymm_fma_win7 (exact Win7 vag_win7_bench kernel)
    {
        uint64_t chk = 0;
        long best = 1L << 60;
        const uint32_t ITERS = 2000000;
        (void)k_avx2_12ymm_fma_win7(50000, f_init);
        for (int r = 0; r < 5; r++) {
            long t0 = now_us();
            float s = k_avx2_12ymm_fma_win7(ITERS, f_init);
            long dt = now_us() - t0;
            chk = f32_bits(s);
            if (dt < best) best = dt;
        }
        printf("avx2_12ymm_fma_win7 %lu %016lx\n", (unsigned long)best * 1000000UL / ITERS, chk);
    }

    // 2. avx2_12ymm_fma_231 (vfmadd231ps across ymm0..13)
    {
        uint64_t chk = 0;
        long best = 1L << 60;
        const uint32_t ITERS = 2000000;
        (void)k_avx2_12ymm_fma_231(50000, f_init);
        for (int r = 0; r < 5; r++) {
            long t0 = now_us();
            float s = k_avx2_12ymm_fma_231(ITERS, f_init);
            long dt = now_us() - t0;
            chk = f32_bits(s);
            if (dt < best) best = dt;
        }
        printf("avx2_12ymm_fma_231 %lu %016lx\n", (unsigned long)best * 1000000UL / ITERS, chk);
    }

    // 3. avx2_12ymm_alu_win7 (exact Win7 vag_win7_bench kernel)
    {
        uint64_t chk = 0;
        long best = 1L << 60;
        const uint32_t ITERS = 1500000;
        (void)k_avx2_12ymm_alu_win7(50000, u_init);
        for (int r = 0; r < 5; r++) {
            long t0 = now_us();
            chk = k_avx2_12ymm_alu_win7(ITERS, u_init);
            long dt = now_us() - t0;
            if (dt < best) best = dt;
        }
        printf("avx2_12ymm_alu_win7 %lu %016lx\n", (unsigned long)best * 1000000UL / ITERS, chk);
    }

    // 4. avx2_ymm8_15_reg (reg-only 12-YMM loop heavily reusing ymm8..15 inside each iter)
    {
        uint64_t chk = 0;
        long best = 1L << 60;
        const uint32_t ITERS = 1000000;
        (void)k_avx2_ymm8_15_reg(50000, u_init);
        for (int r = 0; r < 5; r++) {
            long t0 = now_us();
            chk = k_avx2_ymm8_15_reg(ITERS, u_init);
            long dt = now_us() - t0;
            if (dt < best) best = dt;
        }
        printf("avx2_ymm8_15_reg %lu %016lx\n", (unsigned long)best * 1000000UL / ITERS, chk);
    }

    // 5. ycruncher_fft_16ymm (exact y-cruncher 13-HSW 16-YMM FFT butterfly)
    {
        uint64_t chk = 0;
        long best = 1L << 60;
        const uint64_t REPS = 25000;
        const uint64_t BFLYS = 64;
        for (int r = 0; r < 5; r++) {
            for (int i = 0; i < 16 * 128; i++) fft_data[i] = 1.0 + (double)(i & 63) * 0.001;
            long t0 = now_us();
            for (uint64_t rep = 0; rep < REPS; rep++)
                k_ycruncher_fft_16ymm(fft_data, fft_twid, BFLYS);
            long dt = now_us() - t0;
            chk = hash_bytes(fft_data, 16 * 64 * sizeof(double));
            if (dt < best) best = dt;
        }
        printf("ycruncher_fft_16ymm %lu %016lx\n", (unsigned long)best * 1000000UL / (REPS * BFLYS), chk);
    }

    // 6. ycruncher_ntt_mul (exact y-cruncher 13-HSW NTT/basecase vpmuludq/vpaddq/vpsrlq loop)
    {
        uint64_t chk = 0;
        long best = 1L << 60;
        const uint64_t REPS = 2000;
        const uint64_t N = 512;
        (void)k_ycruncher_ntt_mul(ntt_a, ntt_b, N);
        for (int r = 0; r < 5; r++) {
            long t0 = now_us();
            uint64_t s = 1469598103934665603ULL;
            for (uint64_t rep = 0; rep < REPS; rep++)
                s = (s ^ k_ycruncher_ntt_mul(ntt_a, ntt_b, N)) * 1099511628211ULL;
            long dt = now_us() - t0;
            chk = s;
            if (dt < best) best = dt;
        }
        printf("ycruncher_ntt_mul %lu %016lx\n", (unsigned long)best * 1000000UL / (REPS * N), chk);
    }

    // 7. stockfish_nnue (exact Stockfish 17.1 AVX2 NNUE 4x-unrolled inner loop)
    {
        uint64_t chk = 0;
        long best = 1L << 60;
        const uint64_t REPS = 2500;
        const uint64_t QUADS = 256;
        (void)k_stockfish_nnue(sf_idx, sf_act, sf_weights, QUADS);
        for (int r = 0; r < 5; r++) {
            long t0 = now_us();
            uint64_t s = 1469598103934665603ULL;
            for (uint64_t rep = 0; rep < REPS; rep++)
                s = (s ^ k_stockfish_nnue(sf_idx, sf_act, sf_weights, QUADS)) * 1099511628211ULL;
            long dt = now_us() - t0;
            chk = s;
            if (dt < best) best = dt;
        }
        printf("stockfish_nnue %lu %016lx\n", (unsigned long)best * 1000000UL / (REPS * QUADS), chk);
    }

    // 8. stockfish_accum (Stockfish 17.1 AVX2 NNUE accumulator update)
    {
        uint64_t chk = 0;
        long best = 1L << 60;
        const uint64_t REPS = 20000;
        const uint64_t CHUNKS = 16; // 16 * 128B = 2048B = 1024 int16
        for (int r = 0; r < 5; r++) {
            for (int i = 0; i < 2048; i++) sf_acc[i] = (int16_t)i;
            long t0 = now_us();
            for (uint64_t rep = 0; rep < REPS; rep++)
                k_stockfish_accum(sf_acc, sf_addw, sf_subw, CHUNKS);
            long dt = now_us() - t0;
            chk = hash_bytes(sf_acc, 1024 * sizeof(int16_t));
            if (dt < best) best = dt;
        }
        printf("stockfish_accum %lu %016lx\n", (unsigned long)best * 1000000UL / (REPS * CHUNKS), chk);
    }

    // 9. vpmovmskb_memchr (ensure SHRN fusion stays fast)
    {
        uint64_t chk = 0;
        long best = 1L << 60;
        const uint32_t REPS = 4000;
        (void)k_vpmovmskb_memchr(scan_buf, 32768, 0xFF, 200);
        for (int r = 0; r < 5; r++) {
            long t0 = now_us();
            chk = k_vpmovmskb_memchr(scan_buf, 32768, 0xFF, REPS);
            long dt = now_us() - t0;
            if (dt < best) best = dt;
        }
        printf("vpmovmskb_memchr %lu %016lx\n", (unsigned long)best * 1000000UL / ((unsigned long)REPS * 1024UL), chk);
    }

    return 0;
}
"""

ASM_SRC = r"""
.text

// 1. Exact avx2_12ymm_fma_kernel from vag_win7_bench_x64.exe (0x1400018f0)
// float k_avx2_12ymm_fma_win7(uint32_t iters=%edi, const float *init=%rsi)
.globl _k_avx2_12ymm_fma_win7
.p2align 4
_k_avx2_12ymm_fma_win7:
    vbroadcastss (%rsi), %ymm0        // add
    vbroadcastss 4(%rsi), %ymm2       // mul
    vbroadcastss 8(%rsi), %ymm6
    vbroadcastss 12(%rsi), %ymm9
    vbroadcastss 16(%rsi), %ymm4
    vbroadcastss 20(%rsi), %ymm10
    vbroadcastss 24(%rsi), %ymm7
    vbroadcastss 28(%rsi), %ymm11
    vbroadcastss 32(%rsi), %ymm5
    vbroadcastss 36(%rsi), %ymm12
    vbroadcastss 40(%rsi), %ymm8
    vbroadcastss 44(%rsi), %ymm13
    vbroadcastss 48(%rsi), %ymm3
    vbroadcastss 52(%rsi), %ymm1
    xorl %eax, %eax
    movl %edi, %edx
.p2align 4
1:
    vfmadd132ps %ymm2, %ymm0, %ymm6
    vfmadd132ps %ymm2, %ymm0, %ymm9
    addl $1, %eax
    vfmadd132ps %ymm2, %ymm0, %ymm4
    vfmadd132ps %ymm2, %ymm0, %ymm10
    vfmadd132ps %ymm2, %ymm0, %ymm7
    vfmadd132ps %ymm2, %ymm0, %ymm11
    vfmadd132ps %ymm2, %ymm0, %ymm5
    vfmadd132ps %ymm2, %ymm0, %ymm12
    vfmadd132ps %ymm2, %ymm0, %ymm8
    vfmadd132ps %ymm2, %ymm0, %ymm13
    vfmadd132ps %ymm2, %ymm0, %ymm3
    vfmadd132ps %ymm2, %ymm0, %ymm1
    cmpl %eax, %edx
    jne 1b
    vaddps %ymm13, %ymm8, %ymm8
    vaddps %ymm11, %ymm7, %ymm7
    vaddps %ymm12, %ymm5, %ymm5
    vaddps %ymm1, %ymm3, %ymm1
    vaddps %ymm9, %ymm6, %ymm6
    vaddps %ymm10, %ymm4, %ymm4
    vaddps %ymm7, %ymm5, %ymm5
    vaddps %ymm8, %ymm1, %ymm1
    vaddps %ymm6, %ymm4, %ymm4
    vaddps %ymm5, %ymm1, %ymm1
    vaddps %ymm4, %ymm1, %ymm0
    vextractf128 $1, %ymm0, %xmm1
    vaddps %xmm1, %xmm0, %xmm0
    vmovhlps %xmm0, %xmm0, %xmm1
    vaddps %xmm1, %xmm0, %xmm0
    vshufps $0x55, %xmm0, %xmm0, %xmm1
    vaddss %xmm1, %xmm0, %xmm0
    vzeroupper
    ret

// 2. 12-YMM vfmadd231ps accumulator loop (reg-only, vfmadd231ps where dst == addend)
.globl _k_avx2_12ymm_fma_231
.p2align 4
_k_avx2_12ymm_fma_231:
    vbroadcastss (%rsi), %ymm0        // a
    vbroadcastss 4(%rsi), %ymm2       // b
    vbroadcastss 8(%rsi), %ymm6
    vbroadcastss 12(%rsi), %ymm9
    vbroadcastss 16(%rsi), %ymm4
    vbroadcastss 20(%rsi), %ymm10
    vbroadcastss 24(%rsi), %ymm7
    vbroadcastss 28(%rsi), %ymm11
    vbroadcastss 32(%rsi), %ymm5
    vbroadcastss 36(%rsi), %ymm12
    vbroadcastss 40(%rsi), %ymm8
    vbroadcastss 44(%rsi), %ymm13
    vbroadcastss 48(%rsi), %ymm3
    vbroadcastss 52(%rsi), %ymm1
    xorl %eax, %eax
    movl %edi, %edx
.p2align 4
1:
    vfmadd231ps %ymm2, %ymm0, %ymm6
    vfmadd231ps %ymm2, %ymm0, %ymm9
    vfmadd231ps %ymm2, %ymm0, %ymm4
    vfmadd231ps %ymm2, %ymm0, %ymm10
    vfmadd231ps %ymm2, %ymm0, %ymm7
    vfmadd231ps %ymm2, %ymm0, %ymm11
    vfmadd231ps %ymm2, %ymm0, %ymm5
    vfmadd231ps %ymm2, %ymm0, %ymm12
    vfmadd231ps %ymm2, %ymm0, %ymm8
    vfmadd231ps %ymm2, %ymm0, %ymm13
    vfmadd231ps %ymm2, %ymm0, %ymm3
    vfmadd231ps %ymm2, %ymm0, %ymm1
    addl $1, %eax
    cmpl %eax, %edx
    jne 1b
    vaddps %ymm13, %ymm8, %ymm8
    vaddps %ymm11, %ymm7, %ymm7
    vaddps %ymm12, %ymm5, %ymm5
    vaddps %ymm1, %ymm3, %ymm1
    vaddps %ymm9, %ymm6, %ymm6
    vaddps %ymm10, %ymm4, %ymm4
    vaddps %ymm7, %ymm5, %ymm5
    vaddps %ymm8, %ymm1, %ymm1
    vaddps %ymm6, %ymm4, %ymm4
    vaddps %ymm5, %ymm1, %ymm1
    vaddps %ymm4, %ymm1, %ymm0
    vextractf128 $1, %ymm0, %xmm1
    vaddps %xmm1, %xmm0, %xmm0
    vmovhlps %xmm0, %xmm0, %xmm1
    vaddps %xmm1, %xmm0, %xmm0
    vshufps $0x55, %xmm0, %xmm0, %xmm1
    vaddss %xmm1, %xmm0, %xmm0
    vzeroupper
    ret

// 3. Exact avx2_12ymm_alu_kernel from vag_win7_bench_x64.exe (0x140001620)
.globl _k_avx2_12ymm_alu_win7
.p2align 4
_k_avx2_12ymm_alu_win7:
    subq $0x98, %rsp
    vpbroadcastd (%rsi), %ymm0
    vpbroadcastd 4(%rsi), %ymm1
    vpbroadcastd 8(%rsi), %ymm2
    vpbroadcastd 12(%rsi), %ymm3
    vpbroadcastd 16(%rsi), %ymm4
    vpbroadcastd 20(%rsi), %ymm5
    vpbroadcastd 24(%rsi), %ymm6
    vpbroadcastd 28(%rsi), %ymm7
    vpbroadcastd 32(%rsi), %ymm8
    vpbroadcastd 36(%rsi), %ymm9
    vpbroadcastd 40(%rsi), %ymm10
    vpbroadcastd 44(%rsi), %ymm11
    vpbroadcastd 48(%rsi), %ymm12
    vpbroadcastd 52(%rsi), %ymm13
    xorl %eax, %eax
    movl %edi, %ecx
.p2align 4
1:
    vpaddd %ymm13, %ymm1, %ymm13
    vpaddd %ymm12, %ymm1, %ymm12
    addl $1, %eax
    vpaddd %ymm8, %ymm1, %ymm8
    vpaddd %ymm9, %ymm1, %ymm9
    vmovdqu %ymm13, (%rsp)
    vpxor %ymm13, %ymm0, %ymm13
    vpaddd %ymm11, %ymm1, %ymm14
    vpaddd %ymm7, %ymm1, %ymm7
    vmovdqu %ymm12, 0x20(%rsp)
    vpxor %ymm12, %ymm0, %ymm12
    vpaddd %ymm5, %ymm1, %ymm5
    vpaddd %ymm3, %ymm1, %ymm3
    vmovdqu %ymm8, 0x40(%rsp)
    vpxor %ymm14, %ymm0, %ymm11
    vpaddd %ymm6, %ymm1, %ymm6
    vpaddd %ymm4, %ymm1, %ymm4
    vmovdqu %ymm9, 0x60(%rsp)
    vpxor %ymm8, %ymm0, %ymm8
    vpaddd %ymm2, %ymm1, %ymm2
    vpaddd %ymm10, %ymm1, %ymm15
    vpxor %ymm7, %ymm0, %ymm7
    vpxor %ymm5, %ymm0, %ymm5
    vpxor %ymm3, %ymm0, %ymm3
    vpxor %ymm6, %ymm0, %ymm6
    vpxor %ymm4, %ymm0, %ymm4
    vpxor %ymm2, %ymm0, %ymm2
    vpxor %ymm15, %ymm0, %ymm10
    vpxor %ymm9, %ymm0, %ymm9
    cmpl %eax, %ecx
    jne 1b
    vpxor 0x60(%rsp), %ymm15, %ymm0
    vpxor %ymm7, %ymm0, %ymm0
    vpxor %ymm6, %ymm0, %ymm0
    vmovdqu (%rsp), %ymm6
    vpxor 0x20(%rsp), %ymm6, %ymm1
    vpxor %ymm5, %ymm1, %ymm1
    vpxor %ymm4, %ymm1, %ymm1
    vpxor %ymm1, %ymm0, %ymm0
    vpxor 0x40(%rsp), %ymm14, %ymm1
    vpxor %ymm3, %ymm1, %ymm1
    vpxor %ymm2, %ymm1, %ymm1
    vpxor %ymm1, %ymm0, %ymm0
    vextracti128 $1, %ymm0, %xmm1
    vpxor %xmm1, %xmm0, %xmm0
    vmovq %xmm0, %rax
    vzeroupper
    addq $0x98, %rsp
    ret

// 4. Pure reg-only 12-YMM ALU loop heavily reusing ymm8..13 multiple times per iter
.globl _k_avx2_ymm8_15_reg
.p2align 4
_k_avx2_ymm8_15_reg:
    vpbroadcastd (%rsi), %ymm0
    vpbroadcastd 4(%rsi), %ymm1
    vpbroadcastd 8(%rsi), %ymm8
    vpbroadcastd 12(%rsi), %ymm9
    vpbroadcastd 16(%rsi), %ymm10
    vpbroadcastd 20(%rsi), %ymm11
    vpbroadcastd 24(%rsi), %ymm12
    vpbroadcastd 28(%rsi), %ymm13
    xorl %eax, %eax
    movl %edi, %ecx
.p2align 4
1:
    vpaddd %ymm8, %ymm0, %ymm8
    vpxor  %ymm8, %ymm1, %ymm8
    vpaddd %ymm9, %ymm8, %ymm9
    vpxor  %ymm9, %ymm0, %ymm9
    vpaddd %ymm10, %ymm9, %ymm10
    vpxor  %ymm10, %ymm1, %ymm10
    vpaddd %ymm11, %ymm10, %ymm11
    vpxor  %ymm11, %ymm0, %ymm11
    vpaddd %ymm12, %ymm11, %ymm12
    vpxor  %ymm12, %ymm1, %ymm12
    vpaddd %ymm13, %ymm12, %ymm13
    vpxor  %ymm13, %ymm0, %ymm13
    vpaddd %ymm8, %ymm13, %ymm8
    vpaddd %ymm9, %ymm12, %ymm9
    vpaddd %ymm10, %ymm11, %ymm10
    vpxor  %ymm11, %ymm8, %ymm11
    vpxor  %ymm12, %ymm9, %ymm12
    vpxor  %ymm13, %ymm10, %ymm13
    addl $1, %eax
    cmpl %eax, %ecx
    jne 1b
    vpxor %ymm8, %ymm9, %ymm0
    vpxor %ymm10, %ymm11, %ymm1
    vpxor %ymm12, %ymm13, %ymm2
    vpxor %ymm1, %ymm0, %ymm0
    vpxor %ymm2, %ymm0, %ymm0
    vextracti128 $1, %ymm0, %xmm1
    vpxor %xmm1, %xmm0, %xmm0
    vmovq %xmm0, %rax
    vzeroupper
    ret

// 5. Exact y-cruncher 13-HSW 16-YMM FFT butterfly (0x14015f0c0)
// void k_ycruncher_fft_16ymm(double *data=%rdi, const double *twid=%rsi, uint64_t n_iters=%rdx)
.globl _k_ycruncher_fft_16ymm
.p2align 4
_k_ycruncher_fft_16ymm:
    pushq %rbx
    movq %rdi, %rbx
    movq %rsi, %rax
    shlq $7, %rdx          // stride 128 bytes per iter in twid/data index
    xorl %esi, %esi
    vmovapd (%rax), %ymm5  // constant multiplier
.p2align 4
1:
    movq %rbx, %rdi
    vmovapd (%rbx), %ymm6
    vmovapd 0x20(%rbx), %ymm7
    vmovapd 0x100(%rbx), %ymm8
    vmovapd 0x120(%rbx), %ymm9
    vmovapd 0x200(%rbx), %ymm10
    vmovapd 0x220(%rbx), %ymm11
    vmovapd 0x300(%rbx), %ymm13
    vmovapd 0x320(%rbx), %ymm12
    vaddpd %ymm6, %ymm11, %ymm14
    vsubpd %ymm11, %ymm6, %ymm11
    vsubpd %ymm10, %ymm7, %ymm15
    vaddpd %ymm7, %ymm10, %ymm10
    vaddpd %ymm12, %ymm8, %ymm6
    vsubpd %ymm12, %ymm8, %ymm7
    vsubpd %ymm13, %ymm9, %ymm12
    vaddpd %ymm13, %ymm9, %ymm13
    vmovapd (%rax,%rsi), %ymm0
    vmovapd 0x20(%rax,%rsi), %ymm2
    vmulpd %ymm0, %ymm11, %ymm8
    vmulpd %ymm2, %ymm11, %ymm9
    vfnmadd231pd %ymm2, %ymm10, %ymm8
    vfmadd231pd %ymm10, %ymm0, %ymm9
    vmulpd %ymm0, %ymm14, %ymm10
    vfmadd231pd %ymm2, %ymm15, %ymm10
    vmulpd %ymm2, %ymm14, %ymm11
    vfmsub231pd %ymm0, %ymm15, %ymm11
    vmovapd 0x40(%rax,%rsi), %ymm0
    vmovapd %ymm0, %ymm2
    vfmadd213pd %ymm8, %ymm7, %ymm2
    vmovapd 0x60(%rax,%rsi), %ymm14
    vfmadd213pd %ymm9, %ymm14, %ymm7
    vfnmadd231pd %ymm14, %ymm13, %ymm2
    vfmadd231pd %ymm13, %ymm0, %ymm7
    vfmsub213pd %ymm2, %ymm5, %ymm8
    vfmsub213pd %ymm7, %ymm5, %ymm9
    vmovapd %ymm0, %ymm13
    vfmadd213pd %ymm10, %ymm6, %ymm13
    vfnmadd213pd %ymm11, %ymm14, %ymm6
    vfmadd231pd %ymm14, %ymm12, %ymm13
    vfmadd231pd %ymm0, %ymm12, %ymm6
    vfmsub213pd %ymm13, %ymm5, %ymm10
    vfmsub213pd %ymm6, %ymm5, %ymm11
    vmovapd %ymm2, (%rdi)
    vmovapd %ymm7, 0x20(%rdi)
    vmovapd %ymm8, 0x100(%rdi)
    vmovapd %ymm9, 0x120(%rdi)
    vmovapd %ymm13, 0x200(%rdi)
    vmovapd %ymm6, 0x220(%rdi)
    vmovapd %ymm10, 0x300(%rdi)
    vmovapd %ymm11, 0x320(%rdi)
    addq $0x80, %rsi
    cmpq %rdx, %rsi
    jne 1b
    vzeroupper
    popq %rbx
    ret

// 6. Exact y-cruncher 13-HSW NTT/basecase loop (0x140066590)
// uint64_t k_ycruncher_ntt_mul(const uint64_t *a=%rdi, const uint64_t *b=%rsi, uint64_t n=%rdx)
.globl _k_ycruncher_ntt_mul
.p2align 4
_k_ycruncher_ntt_mul:
    vmovdqa (%rdi), %ymm0
    vmovdqa 0x20(%rdi), %ymm7
    vmovdqa 0x40(%rdi), %ymm11
    vmovdqa 0x60(%rdi), %ymm12
    vmovdqa 0x80(%rdi), %ymm13
    vmovdqa 0xa0(%rdi), %ymm14
    vmovdqa 0xc0(%rdi), %ymm15
    xorl %eax, %eax
    movq %rdx, %r11
.p2align 4
1:
    vpshufd $0xf5, %ymm0, %ymm4
    vpmuludq %ymm7, %ymm0, %ymm5
    vpmuludq %ymm0, %ymm13, %ymm0
    vpmuludq %ymm7, %ymm4, %ymm8
    vpaddq %ymm0, %ymm8, %ymm0
    vpmuludq %ymm4, %ymm14, %ymm4
    vpsrlq $0x3d, %ymm5, %ymm8
    vpand %ymm5, %ymm15, %ymm5
    vpaddq %ymm5, %ymm8, %ymm5
    vpaddq %ymm4, %ymm5, %ymm4
    vpsrlq $0x1d, %ymm0, %ymm5
    vpaddq %ymm5, %ymm4, %ymm4
    vpsllq $0x20, %ymm0, %ymm0
    vpand %ymm0, %ymm11, %ymm0
    vpaddq %ymm0, %ymm4, %ymm0
    vpaddq (%rdi,%rax), %ymm0, %ymm0
    vpaddq (%rsi,%rax), %ymm0, %ymm0
    vpsrlq $0x3d, %ymm0, %ymm4
    vpand %ymm0, %ymm12, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    addq $0x20, %rax
    decq %r11
    jne 1b
    vextracti128 $1, %ymm0, %xmm1
    vpxor %xmm1, %xmm0, %xmm0
    vmovq %xmm0, %rax
    vzeroupper
    ret

// 7. Exact Stockfish 17.1 AVX2 NNUE 4x-unrolled inner loop (0x140108330)
// uint64_t k_stockfish_nnue(const uint16_t *idx=%rdi, const uint32_t *act=%rsi, const int8_t *w=%rdx, uint64_t n_quads=%rcx)
.globl _k_stockfish_nnue
.p2align 4
_k_stockfish_nnue:
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r15
    movq %rcx, %r13
    leaq (%rdi,%r13,8), %r13   // end ptr
    movq %rdi, %rcx            // idx ptr
    movq %rsi, %rbx            // act ptr
    movq %rdx, %rsi            // weights ptr
    movl $0x00010001, %eax
    vmovd %eax, %xmm10
    vpbroadcastd %xmm10, %ymm10
    vpxor %xmm6, %xmm6, %xmm6
    vpxor %xmm15, %xmm15, %xmm15
.p2align 4
1:
    movzwl (%rcx), %r15d
    movzwl 2(%rcx), %r9d
    addq $8, %rcx
    movzwl -4(%rcx), %r10d
    movzwl -2(%rcx), %r12d
    movq %r15, %r8
    movq %r9, %rdi
    vpbroadcastd (%rbx,%r15,4), %ymm5
    vpbroadcastd (%rbx,%r9,4), %ymm14
    addl $1, %r8d
    addl $1, %edi
    movq %r10, %rax
    movq %r12, %r15
    shll $6, %r8d
    shll $6, %edi
    addl $1, %eax
    addl $1, %r15d
    vpmaddubsw (%rsi,%r8), %ymm5, %ymm7
    vpmaddubsw (%rsi,%rdi), %ymm14, %ymm0
    shll $6, %eax
    shll $6, %r15d
    vpmaddubsw 0x20(%rsi,%r8), %ymm5, %ymm11
    vpmaddubsw 0x20(%rsi,%rdi), %ymm14, %ymm4
    vpmaddwd %ymm10, %ymm7, %ymm2
    vpbroadcastd (%rbx,%r10,4), %ymm5
    vpmaddubsw (%rsi,%rax), %ymm5, %ymm3
    vpaddd %ymm15, %ymm2, %ymm8
    vpmaddwd %ymm10, %ymm11, %ymm12
    vpmaddwd %ymm10, %ymm0, %ymm15
    vpaddd %ymm6, %ymm12, %ymm13
    vpaddd %ymm8, %ymm15, %ymm9
    vpmaddwd %ymm10, %ymm4, %ymm6
    vpmaddubsw 0x20(%rsi,%rax), %ymm5, %ymm8
    vpmaddwd %ymm10, %ymm3, %ymm7
    vpaddd %ymm13, %ymm6, %ymm1
    vpaddd %ymm9, %ymm7, %ymm2
    vpbroadcastd (%rbx,%r12,4), %ymm13
    vpmaddubsw (%rsi,%r15), %ymm13, %ymm14
    vpmaddubsw 0x20(%rsi,%r15), %ymm13, %ymm9
    vpmaddwd %ymm10, %ymm8, %ymm11
    vpaddd %ymm1, %ymm11, %ymm12
    vpmaddwd %ymm10, %ymm14, %ymm0
    vpmaddwd %ymm10, %ymm9, %ymm4
    vpaddd %ymm2, %ymm0, %ymm15
    vpaddd %ymm12, %ymm4, %ymm6
    cmpq %rcx, %r13
    jne 1b
    vpxor %ymm6, %ymm15, %ymm0
    vextracti128 $1, %ymm0, %xmm1
    vpxor %xmm1, %xmm0, %xmm0
    vmovq %xmm0, %rax
    vzeroupper
    popq %r15
    popq %r13
    popq %r12
    popq %rbx
    ret

// 8. Stockfish 17.1 AVX2 NNUE accumulator update (16-YMM unrolled vpaddw/vpsubw + vmovdqu)
// void k_stockfish_accum(int16_t *acc=%rdi, const int16_t *addw=%rsi, const int16_t *subw=%rdx, uint64_t chunks=%rcx)
.globl _k_stockfish_accum
.p2align 4
_k_stockfish_accum:
    xorl %eax, %eax
    shlq $7, %rcx
.p2align 4
1:
    vmovdqu (%rdi,%rax), %ymm8
    vmovdqu 0x20(%rdi,%rax), %ymm9
    vmovdqu 0x40(%rdi,%rax), %ymm10
    vmovdqu 0x60(%rdi,%rax), %ymm11
    vpaddw (%rsi,%rax), %ymm8, %ymm8
    vpaddw 0x20(%rsi,%rax), %ymm9, %ymm9
    vpaddw 0x40(%rsi,%rax), %ymm10, %ymm10
    vpaddw 0x60(%rsi,%rax), %ymm11, %ymm11
    vpsubw (%rdx,%rax), %ymm8, %ymm8
    vpsubw 0x20(%rdx,%rax), %ymm9, %ymm9
    vpsubw 0x40(%rdx,%rax), %ymm10, %ymm10
    vpsubw 0x60(%rdx,%rax), %ymm11, %ymm11
    vmovdqu %ymm8, (%rdi,%rax)
    vmovdqu %ymm9, 0x20(%rdi,%rax)
    vmovdqu %ymm10, 0x40(%rdi,%rax)
    vmovdqu %ymm11, 0x60(%rdi,%rax)
    addq $0x80, %rax
    cmpq %rcx, %rax
    jne 1b
    vzeroupper
    ret
"""

os.makedirs(out, exist_ok=True)
c_path = os.path.join(out, "bench.c")
s_path = os.path.join(out, "kernels.S")
c_obj = os.path.join(out, "bench.o")
s_obj = os.path.join(out, "kernels.o")
img = os.path.join(out, "bench")
open(c_path, "w").write(C_SRC)
open(s_path, "w").write(ASM_SRC)

cflags = "-target x86_64-apple-macos10.9 -march=haswell -O2 -ffreestanding -fno-builtin -fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-exceptions -mno-red-zone -Wno-incompatible-library-redeclaration -Wno-format".split()
subprocess.run(["clang", *cflags, "-I" + os.path.join(here, "x86"), "-c", c_path, "-o", c_obj], check=True)
subprocess.run(["clang", "-target", "x86_64-apple-macos10.9", "-c", s_path, "-o", s_obj], check=True)
subprocess.run([
    "ld", "-arch", "x86_64", "-preload", "-e", "_flat_start", "-no_uuid", "-pagezero_size", "0",
    "-segaddr", "__TEXT", "0x100000000000", "-segaddr", "__DATA", "0x100010000000",
    "-o", img, c_obj, s_obj, os.path.join(images, "flatlibc.o")
], check=True)

def run_mode(label, cmd, extra_env=None):
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=180)
    if r.returncode != 0:
        print(f"ERROR [{label}]: rc={r.returncode}\n{r.stderr}", file=sys.stderr)
        sys.exit(1)
    res = {}
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) == 3:
            res[parts[0]] = (int(parts[1]) / 1000.0, parts[2])
    return res

rosetta = run_mode("rosetta", ["arch", "-x86_64", flatrun, img])
cache_on = run_mode("cache_on", [engine, img], {"LC_HVDBT_NO_YMM_CACHE": "0"})
cache_off = run_mode("cache_off", [engine, img], {"LC_HVDBT_NO_YMM_CACHE": "1"})

print(f"{'kernel':<22} | {'cache=ON (ns)':>13} | {'cache=OFF (ns)':>14} | {'ON/OFF':>8} | {'rosetta (ns)':>12} | {'chk'}")
print("-" * 86)
mismatch = False
for k in rosetta:
    t_on, h_on = cache_on[k]
    t_off, h_off = cache_off[k]
    t_ros, h_ros = rosetta[k]
    ok = (h_on == h_off == h_ros)
    if not ok:
        mismatch = True
    ratio = t_off / t_on  # >1.0 means ON is faster (speedup)
    pct = (ratio - 1.0) * 100.0
    print(f"{k:<22} | {t_on:>13.3f} | {t_off:>14.3f} | {pct:>+7.1f}% | {t_ros:>12.3f} | {'OK' if ok else f'DIFF({h_on},{h_off},{h_ros})'}")
if mismatch:
    sys.exit(2)
