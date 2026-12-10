// ADX (adcx/adox), SHA-NI (sha1/sha256), RDSEED, and pmaddubsw/vpmaddubsw (USDOT + widening) verification.
#include "flatlibc.h"

static int fails = 0;

static void check64(const char *name, uint64_t got, uint64_t exp) {
    if (got != exp) {
        printf("FAIL %s: got 0x%llx exp 0x%llx\n", name, (unsigned long long)got, (unsigned long long)exp);
        fails++;
    }
}

#define MASK_CF    0x001ULL
#define MASK_PF    0x004ULL
#define MASK_AF    0x010ULL
#define MASK_ZF    0x040ULL
#define MASK_SF    0x080ULL
#define MASK_OF    0x800ULL
#define MASK_ARITH (MASK_CF | MASK_PF | MASK_AF | MASK_ZF | MASK_SF | MASK_OF)

static void test_adx(void) {
    static const uint64_t vals[] = {
        0ULL, 1ULL, 0x7FFFFFFFULL, 0x80000000ULL, 0xFFFFFFFFULL,
        0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFEULL, ~0ULL,
        0x123456789ABCDEF0ULL, 0xFEDCBA9876543210ULL
    };
    static const uint64_t seed_flags[] = {
        0ULL,
        MASK_CF | MASK_PF | MASK_AF | MASK_ZF | MASK_SF | MASK_OF,
        MASK_CF | MASK_ZF | MASK_AF,
        MASK_OF | MASK_SF | MASK_PF,
        MASK_PF | MASK_SF | MASK_ZF
    };
    int nv = (int)(sizeof(vals) / sizeof(vals[0]));
    int nf = (int)(sizeof(seed_flags) / sizeof(seed_flags[0]));

    for (int f = 0; f < nf; f++) {
        uint64_t init_fl = seed_flags[f];
        for (int i = 0; i < nv; i++) {
            for (int j = 0; j < nv; j++) {
                uint64_t a = vals[i], b = vals[j];

                // 64-bit adcx reg-reg
                uint64_t r = a, out_fl = 0;
                uint64_t cin = (init_fl & MASK_CF) ? 1ULL : 0ULL;
                __uint128_t sum64 = (__uint128_t)a + (__uint128_t)b + cin;
                uint64_t exp_fl = (init_fl & ~MASK_CF) | ((sum64 >> 64) ? MASK_CF : 0ULL);
                asm volatile(
                    "pushfq; popq %%rcx; andq %3, %%rcx; orq %2, %%rcx; pushq %%rcx; popfq;"
                    "adcxq %4, %0;"
                    "pushfq; popq %1"
                    : "+r"(r), "=&r"(out_fl)
                    : "r"(init_fl), "i"(~MASK_ARITH), "r"(b)
                    : "rcx", "cc");
                check64("adcx64.r", r, (uint64_t)sum64);
                check64("adcx64.fl", out_fl & MASK_ARITH, exp_fl);

                // 64-bit adcx reg-mem
                uint64_t mem_b = b;
                r = a;
                asm volatile(
                    "pushfq; popq %%rcx; andq %3, %%rcx; orq %2, %%rcx; pushq %%rcx; popfq;"
                    "adcxq %4, %0;"
                    "pushfq; popq %1"
                    : "+r"(r), "=&r"(out_fl)
                    : "r"(init_fl), "i"(~MASK_ARITH), "m"(mem_b)
                    : "rcx", "cc");
                check64("adcx64.m", r, (uint64_t)sum64);
                check64("adcx64.m.fl", out_fl & MASK_ARITH, exp_fl);

                // 64-bit adox reg-reg
                r = a;
                uint64_t oin = (init_fl & MASK_OF) ? 1ULL : 0ULL;
                __uint128_t osum64 = (__uint128_t)a + (__uint128_t)b + oin;
                uint64_t oexp_fl = (init_fl & ~MASK_OF) | ((osum64 >> 64) ? MASK_OF : 0ULL);
                asm volatile(
                    "pushfq; popq %%rcx; andq %3, %%rcx; orq %2, %%rcx; pushq %%rcx; popfq;"
                    "adoxq %4, %0;"
                    "pushfq; popq %1"
                    : "+r"(r), "=&r"(out_fl)
                    : "r"(init_fl), "i"(~MASK_ARITH), "r"(b)
                    : "rcx", "cc");
                check64("adox64.r", r, (uint64_t)osum64);
                check64("adox64.fl", out_fl & MASK_ARITH, oexp_fl);

                // 32-bit adcx + zero-extension check (pre-fill upper 32 bits with 0xFFFFFFFF)
                uint64_t r32 = a | 0xFFFFFFFF00000000ULL;
                uint64_t sum32 = (uint64_t)(uint32_t)a + (uint64_t)(uint32_t)b + cin;
                uint64_t exp32_fl = (init_fl & ~MASK_CF) | ((sum32 >> 32) ? MASK_CF : 0ULL);
                uint32_t b32 = (uint32_t)b;
                asm volatile(
                    "pushfq; popq %%rcx; andq %3, %%rcx; orq %2, %%rcx; pushq %%rcx; popfq;"
                    "adcxl %4, %k0;"
                    "pushfq; popq %1"
                    : "+r"(r32), "=&r"(out_fl)
                    : "r"(init_fl), "i"(~MASK_ARITH), "r"(b32)
                    : "rcx", "cc");
                check64("adcx32.r", r32, (uint64_t)(uint32_t)sum32);
                check64("adcx32.fl", out_fl & MASK_ARITH, exp32_fl);

                // 32-bit adox + zero-extension check
                r32 = a | 0xFFFFFFFF00000000ULL;
                uint64_t osum32 = (uint64_t)(uint32_t)a + (uint64_t)(uint32_t)b + oin;
                uint64_t oexp32_fl = (init_fl & ~MASK_OF) | ((osum32 >> 32) ? MASK_OF : 0ULL);
                asm volatile(
                    "pushfq; popq %%rcx; andq %3, %%rcx; orq %2, %%rcx; pushq %%rcx; popfq;"
                    "adoxl %4, %k0;"
                    "pushfq; popq %1"
                    : "+r"(r32), "=&r"(out_fl)
                    : "r"(init_fl), "i"(~MASK_ARITH), "m"(b32)
                    : "rcx", "cc");
                check64("adox32.m", r32, (uint64_t)(uint32_t)osum32);
                check64("adox32.fl", out_fl & MASK_ARITH, oexp32_fl);
            }
        }
    }

    // Aliasing (dst == src) + interleaved dual carry chains (CF and OF simultaneously live)
    uint64_t c0 = 0xFFFFFFFFFFFFFFFFULL, c1 = 0xFFFFFFFFFFFFFFFFULL;
    uint64_t o0 = 0xFFFFFFFFFFFFFFFFULL, o1 = 0x0000000000000001ULL;
    uint64_t x0 = 0x0000000000000001ULL, x1 = 0x0000000000000000ULL;
    uint64_t y0 = 0x0000000000000002ULL, y1 = 0xFFFFFFFFFFFFFFFFULL;
    uint64_t fl = 0;
    asm volatile(
        "xorl %%eax, %%eax;" // clears CF and OF, sets ZF=1 PF=1
        "adcxq %4, %0;"      // c0 = 0, CF=1, OF=0
        "adoxq %6, %2;"      // o0 = 1, OF=1, CF=1
        "adcxq %5, %1;"      // c1 = 0, CF=1, OF=1
        "adoxq %7, %3;"      // o1 = 1, OF=1, CF=1
        "adcxq %0, %0;"      // alias dst==src: c0 = 0+0+1 = 1, CF=0, OF=1
        "adoxq %2, %2;"      // alias dst==src: o0 = 1+1+1 = 3, OF=0, CF=0
        "pushfq; popq %8"
        : "+r"(c0), "+r"(c1), "+r"(o0), "+r"(o1), "+r"(x0), "+r"(x1), "+r"(y0), "+r"(y1), "=&r"(fl)
        :
        : "rax", "cc");
    check64("adx.interleave.c0", c0, 1ULL);
    check64("adx.interleave.c1", c1, 0ULL);
    check64("adx.interleave.o0", o0, 3ULL);
    check64("adx.interleave.o1", o1, 1ULL);
    check64("adx.interleave.fl", fl & MASK_ARITH, MASK_ZF | MASK_PF);
}

static uint32_t bswap32(uint32_t x) {
    return ((x & 0xFFu) << 24) | ((x & 0xFF00u) << 8) | ((x >> 8) & 0xFF00u) | ((x >> 24) & 0xFFu);
}

// Compute SHA-1 over a single padded 64-byte block using SHA-NI instructions exclusively.
static void sha1_ni_block(uint32_t state[5], const uint8_t block[64]) {
    static const uint8_t shuf_mask[16] __attribute__((aligned(16))) = {
        15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
    };
    uint32_t abcd_init[4] __attribute__((aligned(16))) = { state[3], state[2], state[1], state[0] };
    uint32_t e0_init[4] __attribute__((aligned(16))) = { 0, 0, 0, state[4] };
    uint32_t abcd_out[4] __attribute__((aligned(16)));
    uint32_t e0_out[4] __attribute__((aligned(16)));

    asm volatile(
        "movdqa (%[abcd]), %%xmm0\n\t"
        "movdqa (%[e0]),   %%xmm1\n\t"
        "movdqa (%[shuf]), %%xmm9\n\t"
        "movdqu 0(%[blk]),  %%xmm4\n\t"
        "movdqu 16(%[blk]), %%xmm5\n\t"
        "movdqu 32(%[blk]), %%xmm6\n\t"
        "movdqu 48(%[blk]), %%xmm7\n\t"
        "pshufb %%xmm9, %%xmm4\n\t"
        "pshufb %%xmm9, %%xmm5\n\t"
        "pshufb %%xmm9, %%xmm6\n\t"
        "pshufb %%xmm9, %%xmm7\n\t"
        "movdqa %%xmm0, %%xmm10\n\t"
        "movdqa %%xmm1, %%xmm11\n\t"
        // Rounds 0..3
        "paddd %%xmm4, %%xmm1\n\t"
        "movdqa %%xmm0, %%xmm2\n\t"
        "sha1rnds4 $0, %%xmm1, %%xmm0\n\t"
        // Rounds 4..7
        "sha1nexte %%xmm5, %%xmm2\n\t"
        "movdqa %%xmm0, %%xmm1\n\t"
        "sha1rnds4 $0, %%xmm2, %%xmm0\n\t"
        "sha1msg1 %%xmm5, %%xmm4\n\t"
        // Rounds 8..11
        "sha1nexte %%xmm6, %%xmm1\n\t"
        "movdqa %%xmm0, %%xmm2\n\t"
        "sha1rnds4 $0, %%xmm1, %%xmm0\n\t"
        "sha1msg1 %%xmm6, %%xmm5\n\t"
        "pxor %%xmm6, %%xmm4\n\t"
        // Rounds 12..15
        "sha1nexte %%xmm7, %%xmm2\n\t"
        "movdqa %%xmm0, %%xmm1\n\t"
        "sha1rnds4 $0, %%xmm2, %%xmm0\n\t"
        "sha1msg2 %%xmm7, %%xmm4\n\t"
        "sha1msg1 %%xmm7, %%xmm6\n\t"
        "pxor %%xmm7, %%xmm5\n\t"
        // Rounds 16..19
        "sha1nexte %%xmm4, %%xmm1\n\t"
        "movdqa %%xmm0, %%xmm2\n\t"
        "sha1rnds4 $0, %%xmm1, %%xmm0\n\t"
        "sha1msg2 %%xmm4, %%xmm5\n\t"
        "sha1msg1 %%xmm4, %%xmm7\n\t"
        "pxor %%xmm4, %%xmm6\n\t"
        // Rounds 20..23
        "sha1nexte %%xmm5, %%xmm2\n\t"
        "movdqa %%xmm0, %%xmm1\n\t"
        "sha1rnds4 $1, %%xmm2, %%xmm0\n\t"
        "sha1msg2 %%xmm5, %%xmm6\n\t"
        "sha1msg1 %%xmm5, %%xmm4\n\t"
        "pxor %%xmm5, %%xmm7\n\t"
        // Rounds 24..27
        "sha1nexte %%xmm6, %%xmm1\n\t"
        "movdqa %%xmm0, %%xmm2\n\t"
        "sha1rnds4 $1, %%xmm1, %%xmm0\n\t"
        "sha1msg2 %%xmm6, %%xmm7\n\t"
        "sha1msg1 %%xmm6, %%xmm5\n\t"
        "pxor %%xmm6, %%xmm4\n\t"
        // Rounds 28..31
        "sha1nexte %%xmm7, %%xmm2\n\t"
        "movdqa %%xmm0, %%xmm1\n\t"
        "sha1rnds4 $1, %%xmm2, %%xmm0\n\t"
        "sha1msg2 %%xmm7, %%xmm4\n\t"
        "sha1msg1 %%xmm7, %%xmm6\n\t"
        "pxor %%xmm7, %%xmm5\n\t"
        // Rounds 32..35
        "sha1nexte %%xmm4, %%xmm1\n\t"
        "movdqa %%xmm0, %%xmm2\n\t"
        "sha1rnds4 $1, %%xmm1, %%xmm0\n\t"
        "sha1msg2 %%xmm4, %%xmm5\n\t"
        "sha1msg1 %%xmm4, %%xmm7\n\t"
        "pxor %%xmm4, %%xmm6\n\t"
        // Rounds 36..39
        "sha1nexte %%xmm5, %%xmm2\n\t"
        "movdqa %%xmm0, %%xmm1\n\t"
        "sha1rnds4 $1, %%xmm2, %%xmm0\n\t"
        "sha1msg2 %%xmm5, %%xmm6\n\t"
        "sha1msg1 %%xmm5, %%xmm4\n\t"
        "pxor %%xmm5, %%xmm7\n\t"
        // Rounds 40..43
        "sha1nexte %%xmm6, %%xmm1\n\t"
        "movdqa %%xmm0, %%xmm2\n\t"
        "sha1rnds4 $2, %%xmm1, %%xmm0\n\t"
        "sha1msg2 %%xmm6, %%xmm7\n\t"
        "sha1msg1 %%xmm6, %%xmm5\n\t"
        "pxor %%xmm6, %%xmm4\n\t"
        // Rounds 44..47
        "sha1nexte %%xmm7, %%xmm2\n\t"
        "movdqa %%xmm0, %%xmm1\n\t"
        "sha1rnds4 $2, %%xmm2, %%xmm0\n\t"
        "sha1msg2 %%xmm7, %%xmm4\n\t"
        "sha1msg1 %%xmm7, %%xmm6\n\t"
        "pxor %%xmm7, %%xmm5\n\t"
        // Rounds 48..51
        "sha1nexte %%xmm4, %%xmm1\n\t"
        "movdqa %%xmm0, %%xmm2\n\t"
        "sha1rnds4 $2, %%xmm1, %%xmm0\n\t"
        "sha1msg2 %%xmm4, %%xmm5\n\t"
        "sha1msg1 %%xmm4, %%xmm7\n\t"
        "pxor %%xmm4, %%xmm6\n\t"
        // Rounds 52..55
        "sha1nexte %%xmm5, %%xmm2\n\t"
        "movdqa %%xmm0, %%xmm1\n\t"
        "sha1rnds4 $2, %%xmm2, %%xmm0\n\t"
        "sha1msg2 %%xmm5, %%xmm6\n\t"
        "sha1msg1 %%xmm5, %%xmm4\n\t"
        "pxor %%xmm5, %%xmm7\n\t"
        // Rounds 56..59
        "sha1nexte %%xmm6, %%xmm1\n\t"
        "movdqa %%xmm0, %%xmm2\n\t"
        "sha1rnds4 $2, %%xmm1, %%xmm0\n\t"
        "sha1msg2 %%xmm6, %%xmm7\n\t"
        "sha1msg1 %%xmm6, %%xmm5\n\t"
        "pxor %%xmm6, %%xmm4\n\t"
        // Rounds 60..63
        "sha1nexte %%xmm7, %%xmm2\n\t"
        "movdqa %%xmm0, %%xmm1\n\t"
        "sha1rnds4 $3, %%xmm2, %%xmm0\n\t"
        "sha1msg2 %%xmm7, %%xmm4\n\t"
        "sha1msg1 %%xmm7, %%xmm6\n\t"
        "pxor %%xmm7, %%xmm5\n\t"
        // Rounds 64..67
        "sha1nexte %%xmm4, %%xmm1\n\t"
        "movdqa %%xmm0, %%xmm2\n\t"
        "sha1rnds4 $3, %%xmm1, %%xmm0\n\t"
        "sha1msg2 %%xmm4, %%xmm5\n\t"
        "sha1msg1 %%xmm4, %%xmm7\n\t"
        "pxor %%xmm4, %%xmm6\n\t"
        // Rounds 68..71
        "sha1nexte %%xmm5, %%xmm2\n\t"
        "movdqa %%xmm0, %%xmm1\n\t"
        "sha1rnds4 $3, %%xmm2, %%xmm0\n\t"
        "sha1msg2 %%xmm5, %%xmm6\n\t"
        "pxor %%xmm5, %%xmm7\n\t"
        // Rounds 72..75
        "sha1nexte %%xmm6, %%xmm1\n\t"
        "movdqa %%xmm0, %%xmm2\n\t"
        "sha1rnds4 $3, %%xmm1, %%xmm0\n\t"
        "sha1msg2 %%xmm6, %%xmm7\n\t"
        // Rounds 76..79
        "sha1nexte %%xmm7, %%xmm2\n\t"
        "movdqa %%xmm0, %%xmm1\n\t"
        "sha1rnds4 $3, %%xmm2, %%xmm0\n\t"
        // Finalize
        "sha1nexte %%xmm11, %%xmm1\n\t"
        "paddd %%xmm10, %%xmm0\n\t"
        "movdqa %%xmm0, (%[out_abcd])\n\t"
        "movdqa %%xmm1, (%[out_e0])\n\t"
        :
        : [abcd]"r"(abcd_init), [e0]"r"(e0_init), [shuf]"r"(shuf_mask),
          [blk]"r"(block), [out_abcd]"r"(abcd_out), [out_e0]"r"(e0_out)
        : "xmm0", "xmm1", "xmm2", "xmm4", "xmm5", "xmm6", "xmm7", "xmm9", "xmm10", "xmm11", "memory");

    state[0] = abcd_out[3];
    state[1] = abcd_out[2];
    state[2] = abcd_out[1];
    state[3] = abcd_out[0];
    state[4] = e0_out[3];
}

// Compute SHA-256 over a single padded 64-byte block using SHA-NI instructions exclusively.
static void sha256_ni_block(uint32_t state[8], const uint8_t block[64]) {
    static const uint32_t K[64] __attribute__((aligned(16))) = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau,
        0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t s0[4] __attribute__((aligned(16))) = { state[5], state[4], state[1], state[0] }; // [F, E, B, A]
    uint32_t s1[4] __attribute__((aligned(16))) = { state[7], state[6], state[3], state[2] }; // [H, G, D, C]
    uint32_t w[16] __attribute__((aligned(16)));
    for (int i = 0; i < 16; i++) {
        uint32_t v;
        memcpy(&v, block + i * 4, 4);
        w[i] = bswap32(v);
    }

    // Standard 16-iteration SHA-NI compression (4 rounds per iteration = 64 rounds).
    uint32_t abef[4] __attribute__((aligned(16)));
    uint32_t cdgh[4] __attribute__((aligned(16)));
    asm volatile(
        "movdqa (%[s0]), %%xmm1\n\t" // state0 = [A,B,E,F]
        "movdqa (%[s1]), %%xmm2\n\t" // state1 = [C,D,G,H]
        "movdqa %%xmm1, %%xmm8\n\t"
        "movdqa %%xmm2, %%xmm9\n\t"
        "movdqa 0(%[w]),  %%xmm3\n\t"
        "movdqa 16(%[w]), %%xmm4\n\t"
        "movdqa 32(%[w]), %%xmm5\n\t"
        "movdqa 48(%[w]), %%xmm6\n\t"
        // Rounds 0..3
        "movdqa %%xmm3, %%xmm0\n\t" "paddd 0(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "pshufd $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        // Rounds 4..7
        "movdqa %%xmm4, %%xmm0\n\t" "paddd 16(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "pshufd $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm4, %%xmm3\n\t"
        // Rounds 8..11
        "movdqa %%xmm5, %%xmm0\n\t" "paddd 32(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "pshufd $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm5, %%xmm4\n\t"
        // Rounds 12..15
        "movdqa %%xmm6, %%xmm0\n\t" "paddd 48(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "movdqa %%xmm6, %%xmm7\n\t"
        "palignr $4, %%xmm5, %%xmm7\n\t" "paddd %%xmm7, %%xmm3\n\t" "sha256msg2 %%xmm6, %%xmm3\n\t"
        "pshufd $0x0E, %%xmm0, %%xmm0\n\t" "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm6, %%xmm5\n\t"
        // Rounds 16..19
        "movdqa %%xmm3, %%xmm0\n\t" "paddd 64(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "movdqa %%xmm3, %%xmm7\n\t"
        "palignr $4, %%xmm6, %%xmm7\n\t" "paddd %%xmm7, %%xmm4\n\t" "sha256msg2 %%xmm3, %%xmm4\n\t"
        "pshufd $0x0E, %%xmm0, %%xmm0\n\t" "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm3, %%xmm6\n\t"
        // Rounds 20..23
        "movdqa %%xmm4, %%xmm0\n\t" "paddd 80(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "movdqa %%xmm4, %%xmm7\n\t"
        "palignr $4, %%xmm3, %%xmm7\n\t" "paddd %%xmm7, %%xmm5\n\t" "sha256msg2 %%xmm4, %%xmm5\n\t"
        "pshufd $0x0E, %%xmm0, %%xmm0\n\t" "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm4, %%xmm3\n\t"
        // Rounds 24..27
        "movdqa %%xmm5, %%xmm0\n\t" "paddd 96(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "movdqa %%xmm5, %%xmm7\n\t"
        "palignr $4, %%xmm4, %%xmm7\n\t" "paddd %%xmm7, %%xmm6\n\t" "sha256msg2 %%xmm5, %%xmm6\n\t"
        "pshufd $0x0E, %%xmm0, %%xmm0\n\t" "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm5, %%xmm4\n\t"
        // Rounds 28..31
        "movdqa %%xmm6, %%xmm0\n\t" "paddd 112(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "movdqa %%xmm6, %%xmm7\n\t"
        "palignr $4, %%xmm5, %%xmm7\n\t" "paddd %%xmm7, %%xmm3\n\t" "sha256msg2 %%xmm6, %%xmm3\n\t"
        "pshufd $0x0E, %%xmm0, %%xmm0\n\t" "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm6, %%xmm5\n\t"
        // Rounds 32..35
        "movdqa %%xmm3, %%xmm0\n\t" "paddd 128(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "movdqa %%xmm3, %%xmm7\n\t"
        "palignr $4, %%xmm6, %%xmm7\n\t" "paddd %%xmm7, %%xmm4\n\t" "sha256msg2 %%xmm3, %%xmm4\n\t"
        "pshufd $0x0E, %%xmm0, %%xmm0\n\t" "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm3, %%xmm6\n\t"
        // Rounds 36..39
        "movdqa %%xmm4, %%xmm0\n\t" "paddd 144(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "movdqa %%xmm4, %%xmm7\n\t"
        "palignr $4, %%xmm3, %%xmm7\n\t" "paddd %%xmm7, %%xmm5\n\t" "sha256msg2 %%xmm4, %%xmm5\n\t"
        "pshufd $0x0E, %%xmm0, %%xmm0\n\t" "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm4, %%xmm3\n\t"
        // Rounds 40..43
        "movdqa %%xmm5, %%xmm0\n\t" "paddd 160(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "movdqa %%xmm5, %%xmm7\n\t"
        "palignr $4, %%xmm4, %%xmm7\n\t" "paddd %%xmm7, %%xmm6\n\t" "sha256msg2 %%xmm5, %%xmm6\n\t"
        "pshufd $0x0E, %%xmm0, %%xmm0\n\t" "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm5, %%xmm4\n\t"
        // Rounds 44..47
        "movdqa %%xmm6, %%xmm0\n\t" "paddd 176(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "movdqa %%xmm6, %%xmm7\n\t"
        "palignr $4, %%xmm5, %%xmm7\n\t" "paddd %%xmm7, %%xmm3\n\t" "sha256msg2 %%xmm6, %%xmm3\n\t"
        "pshufd $0x0E, %%xmm0, %%xmm0\n\t" "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm6, %%xmm5\n\t"
        // Rounds 48..51
        "movdqa %%xmm3, %%xmm0\n\t" "paddd 192(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "movdqa %%xmm3, %%xmm7\n\t"
        "palignr $4, %%xmm6, %%xmm7\n\t" "paddd %%xmm7, %%xmm4\n\t" "sha256msg2 %%xmm3, %%xmm4\n\t"
        "pshufd $0x0E, %%xmm0, %%xmm0\n\t" "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm3, %%xmm6\n\t"
        // Rounds 52..55
        "movdqa %%xmm4, %%xmm0\n\t" "paddd 208(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "movdqa %%xmm4, %%xmm7\n\t"
        "palignr $4, %%xmm3, %%xmm7\n\t" "paddd %%xmm7, %%xmm5\n\t" "sha256msg2 %%xmm4, %%xmm5\n\t"
        "pshufd $0x0E, %%xmm0, %%xmm0\n\t" "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        // Rounds 56..59
        "movdqa %%xmm5, %%xmm0\n\t" "paddd 224(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "movdqa %%xmm5, %%xmm7\n\t"
        "palignr $4, %%xmm4, %%xmm7\n\t" "paddd %%xmm7, %%xmm6\n\t" "sha256msg2 %%xmm5, %%xmm6\n\t"
        "pshufd $0x0E, %%xmm0, %%xmm0\n\t" "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        // Rounds 60..63
        "movdqa %%xmm6, %%xmm0\n\t" "paddd 240(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t" "pshufd $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm2, %%xmm1\n\t"
        // Add initial state
        "paddd %%xmm8, %%xmm1\n\t"
        "paddd %%xmm9, %%xmm2\n\t"
        "movdqa %%xmm1, (%[abef])\n\t"
        "movdqa %%xmm2, (%[cdgh])\n\t"
        :
        : [s0]"r"(s0), [s1]"r"(s1), [w]"r"(w), [k]"r"(K), [abef]"r"(abef), [cdgh]"r"(cdgh)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "memory");

    state[0] = abef[3]; state[1] = abef[2]; state[2] = cdgh[3]; state[3] = cdgh[2];
    state[4] = abef[1]; state[5] = abef[0]; state[6] = cdgh[1]; state[7] = cdgh[0];
}

static void test_shani(void) {
    // FIPS 180-4 SHA-1("abc") = a9993e36 4706816a ba3e2571 7850c26c 9cd0d89d
    uint8_t blk[64];
    memset(blk, 0, sizeof(blk));
    blk[0] = 'a'; blk[1] = 'b'; blk[2] = 'c'; blk[3] = 0x80;
    blk[63] = 24;
    uint32_t s1[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    sha1_ni_block(s1, blk);
    check64("sha1.abc.h0", s1[0], 0xa9993e36u);
    check64("sha1.abc.h1", s1[1], 0x4706816au);
    check64("sha1.abc.h2", s1[2], 0xba3e2571u);
    check64("sha1.abc.h3", s1[3], 0x7850c26cu);
    check64("sha1.abc.h4", s1[4], 0x9cd0d89du);

    // FIPS 180-4 SHA-1("") = da39a3ee 5e6b4b0d 3255bfef 95601890 afd80709
    memset(blk, 0, sizeof(blk));
    blk[0] = 0x80;
    uint32_t s1e[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    sha1_ni_block(s1e, blk);
    check64("sha1.empty.h0", s1e[0], 0xda39a3eeu);
    check64("sha1.empty.h1", s1e[1], 0x5e6b4b0du);
    check64("sha1.empty.h2", s1e[2], 0x3255bfefu);
    check64("sha1.empty.h3", s1e[3], 0x95601890u);
    check64("sha1.empty.h4", s1e[4], 0xafd80709u);

    // FIPS 180-4 SHA-256("abc") = ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad
    memset(blk, 0, sizeof(blk));
    blk[0] = 'a'; blk[1] = 'b'; blk[2] = 'c'; blk[3] = 0x80;
    blk[63] = 24;
    uint32_t s256[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    sha256_ni_block(s256, blk);
    check64("sha256.abc.h0", s256[0], 0xba7816bfu);
    check64("sha256.abc.h1", s256[1], 0x8f01cfeau);
    check64("sha256.abc.h2", s256[2], 0x414140deu);
    check64("sha256.abc.h3", s256[3], 0x5dae2223u);
    check64("sha256.abc.h4", s256[4], 0xb00361a3u);
    check64("sha256.abc.h5", s256[5], 0x96177a9cu);
    check64("sha256.abc.h6", s256[6], 0xb410ff61u);
    check64("sha256.abc.h7", s256[7], 0xf20015adu);

    // FIPS 180-4 SHA-256("") = e3b0c442 98fc1c14 9afbf4c8 996fb924 27ae41e4 649b934c a495991b 7852b855
    memset(blk, 0, sizeof(blk));
    blk[0] = 0x80;
    uint32_t s256e[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    sha256_ni_block(s256e, blk);
    check64("sha256.empty.h0", s256e[0], 0xe3b0c442u);
    check64("sha256.empty.h1", s256e[1], 0x98fc1c14u);
    check64("sha256.empty.h2", s256e[2], 0x9afbf4c8u);
    check64("sha256.empty.h3", s256e[3], 0x996fb924u);
    check64("sha256.empty.h4", s256e[4], 0x27ae41e4u);
    check64("sha256.empty.h5", s256e[5], 0x649b934cu);
    check64("sha256.empty.h6", s256e[6], 0xa495991bu);
    check64("sha256.empty.h7", s256e[7], 0x7852b855u);

    // Aliasing edge case: sha256rnds2 %xmm0, %xmm0, %xmm0 (dst == src == implicit xmm0)
    uint32_t alias_in[4] __attribute__((aligned(16))) = { 0x11223344u, 0x55667788u, 0x99aabbccu, 0xddeeff00u };
    uint32_t alias_out_same[4] __attribute__((aligned(16)));
    uint32_t alias_out_sep[4] __attribute__((aligned(16)));
    asm volatile(
        "movdqa (%[in]), %%xmm0\n\t"
        "sha256rnds2 %%xmm0, %%xmm0, %%xmm0\n\t"
        "movdqa %%xmm0, (%[out])\n\t"
        : : [in]"r"(alias_in), [out]"r"(alias_out_same) : "xmm0", "memory");
    asm volatile(
        "movdqa (%[in]), %%xmm0\n\t"
        "movdqa (%[in]), %%xmm1\n\t"
        "movdqa (%[in]), %%xmm2\n\t"
        "sha256rnds2 %%xmm0, %%xmm1, %%xmm2\n\t"
        "movdqa %%xmm2, (%[out])\n\t"
        : : [in]"r"(alias_in), [out]"r"(alias_out_sep) : "xmm0", "xmm1", "xmm2", "memory");
    for (int i = 0; i < 4; i++)
        check64("sha256rnds2.alias", alias_out_same[i], alias_out_sep[i]);
}

static void test_rdseed(void) {
    uint64_t seen_or = 0, seen_and = ~0ULL;
    for (int i = 0; i < 80; i++) {
        uint64_t r64 = 0, fl = 0;
        asm volatile(
            "pushfq; popq %%rcx; orq %2, %%rcx; pushq %%rcx; popfq;"
            "rdseedq %0; pushfq; popq %1"
            : "=&r"(r64), "=&r"(fl)
            : "i"(MASK_ARITH)
            : "rcx", "cc");
        check64("rdseed64.fl", fl & MASK_ARITH, MASK_CF);
        seen_or |= r64;
        seen_and &= r64;
    }
    check64("rdseed64.nonconst", (seen_or != seen_and) ? 1ULL : 0ULL, 1ULL);

    // 32-bit rdseed must zero upper 32 bits; 16-bit rdseed must preserve upper 48 bits.
    uint64_t r32 = 0xDEADBEEF12345678ULL, fl32 = 0;
    asm volatile("rdseedl %k0; pushfq; popq %1" : "+r"(r32), "=&r"(fl32) : : "cc");
    check64("rdseed32.hi", r32 >> 32, 0ULL);
    check64("rdseed32.fl", fl32 & MASK_ARITH, MASK_CF);

    uint64_t r16 = 0xCAFEBABE12340000ULL, fl16 = 0;
    asm volatile("rdseedw %w0; pushfq; popq %1" : "+r"(r16), "=&r"(fl16) : : "cc");
    check64("rdseed16.hi", r16 >> 16, 0xCAFEBABE1234ULL);
    check64("rdseed16.fl", fl16 & MASK_ARITH, MASK_CF);
}

static void ref_pmaddubsw(int16_t *out, const uint8_t *u, const int8_t *s, int nwords) {
    for (int i = 0; i < nwords; i++) {
        int32_t v = (int32_t)u[2 * i] * (int32_t)s[2 * i] + (int32_t)u[2 * i + 1] * (int32_t)s[2 * i + 1];
        if (v > 32767) v = 32767;
        if (v < -32768) v = -32768;
        out[i] = (int16_t)v;
    }
}

static void test_pmaddubsw(void) {
    // Extreme saturation boundaries + mixed signs + 256-bit VEX + SSE + MMX + aliasing.
    uint8_t u_ext[32] __attribute__((aligned(32))) = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0xFF, 0x00,
        0xFF, 0xFF, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00,
        0xFF, 0x01, 0xFE, 0xFE, 0x7F, 0x81, 0xFF, 0xFF,
        0x01, 0xFF, 0xAA, 0x55, 0xFF, 0xFE, 0x00, 0xFF
    };
    int8_t s_ext[32] __attribute__((aligned(32))) = {
        -128, -128,  127,  127, -128,    0,  127,    0,
        -128,  127, -128, -128,  127,  127, -128,  127,
        -128, -128,  127,  127, -128,  127, -127, -128,
         127, -128, -128,  127,  127,  127,  127, -128
    };
    int16_t exp16[16], got16[16] __attribute__((aligned(32)));
    ref_pmaddubsw(exp16, u_ext, s_ext, 16);

    // 1. SSE pmaddubsw (128-bit reg & mem)
    asm volatile(
        "movdqa (%[u]), %%xmm0\n\t"
        "movdqa (%[s]), %%xmm1\n\t"
        "pmaddubsw %%xmm1, %%xmm0\n\t"
        "movdqa %%xmm0, (%[out])\n\t"
        : : [u]"r"(u_ext), [s]"r"(s_ext), [out]"r"(got16) : "xmm0", "xmm1", "memory");
    for (int i = 0; i < 8; i++)
        check64("pmaddubsw.sse.r", (uint16_t)got16[i], (uint16_t)exp16[i]);

    asm volatile(
        "movdqa (%[u]), %%xmm0\n\t"
        "pmaddubsw (%[s]), %%xmm0\n\t"
        "movdqa %%xmm0, (%[out])\n\t"
        : : [u]"r"(u_ext), [s]"r"(s_ext), [out]"r"(got16) : "xmm0", "memory");
    for (int i = 0; i < 8; i++)
        check64("pmaddubsw.sse.m", (uint16_t)got16[i], (uint16_t)exp16[i]);

    // 2. SSE pmaddubsw dst == src aliasing
    int16_t exp_alias[8];
    ref_pmaddubsw(exp_alias, u_ext, (const int8_t *)u_ext, 8);
    asm volatile(
        "movdqa (%[u]), %%xmm0\n\t"
        "pmaddubsw %%xmm0, %%xmm0\n\t"
        "movdqa %%xmm0, (%[out])\n\t"
        : : [u]"r"(u_ext), [out]"r"(got16) : "xmm0", "memory");
    for (int i = 0; i < 8; i++)
        check64("pmaddubsw.sse.alias", (uint16_t)got16[i], (uint16_t)exp_alias[i]);

    // 3. MMX pmaddubsw (64-bit)
    asm volatile(
        "movq (%[u]), %%mm0\n\t"
        "movq (%[s]), %%mm1\n\t"
        "pmaddubsw %%mm1, %%mm0\n\t"
        "movq %%mm0, (%[out])\n\t"
        "emms\n\t"
        : : [u]"r"(u_ext), [s]"r"(s_ext), [out]"r"(got16) : "mm0", "mm1", "memory");
    for (int i = 0; i < 4; i++)
        check64("pmaddubsw.mmx", (uint16_t)got16[i], (uint16_t)exp16[i]);

    // 4. VEX 128-bit & 256-bit vpmaddubsw
    asm volatile(
        "vmovdqa (%[u]), %%ymm0\n\t"
        "vmovdqa (%[s]), %%ymm1\n\t"
        "vpmaddubsw %%ymm1, %%ymm0, %%ymm2\n\t"
        "vmovdqa %%ymm2, (%[out])\n\t"
        "vzeroupper\n\t"
        : : [u]"r"(u_ext), [s]"r"(s_ext), [out]"r"(got16) : "ymm0", "ymm1", "ymm2", "memory");
    for (int i = 0; i < 16; i++)
        check64("vpmaddubsw.256", (uint16_t)got16[i], (uint16_t)exp16[i]);

    // 5. 64 PRNG 256-bit vectors
    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    uint8_t ru[32] __attribute__((aligned(32)));
    int8_t rs[32] __attribute__((aligned(32)));
    for (int iter = 0; iter < 64; iter++) {
        for (int k = 0; k < 32; k++) {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            ru[k] = (uint8_t)rng;
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            rs[k] = (int8_t)rng;
        }
        ref_pmaddubsw(exp16, ru, rs, 16);
        asm volatile(
            "vmovdqa (%[u]), %%ymm0\n\t"
            "vpmaddubsw (%[s]), %%ymm0, %%ymm0\n\t"
            "vmovdqa %%ymm0, (%[out])\n\t"
            "vzeroupper\n\t"
            : : [u]"r"(ru), [s]"r"(rs), [out]"r"(got16) : "ymm0", "memory");
        for (int i = 0; i < 16; i++)
            check64("vpmaddubsw.prng", (uint16_t)got16[i], (uint16_t)exp16[i]);
    }
}

int flat_main(int argc, char **argv) {
    (void)argc; (void)argv;
    test_adx();
    test_shani();
    test_rdseed();
    test_pmaddubsw();
    if (fails) {
        printf("FAIL t_adx_shani (%d failures)\n", fails);
        return 1;
    }
    printf("PASS t_adx_shani (ADX + SHA-NI + RDSEED + pmaddubsw/vpmaddubsw)\n");
    return 0;
}
