// AES-NI parity test: NIST FIPS-197 AES-128 & AES-256 (1-way reg, 1-way mem, 4-way interleaved mem,
// self-operand aesenc xmm0,xmm0, and mid-chain internal branch target safety).
#include "flatlibc.h"

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

static void expand_aes128(const u8 key[16], u8 rk[11][16], u8 dk[11][16]) {
    __asm__ volatile(
        "movdqu (%[k]), %%xmm0\n"
        "movdqu %%xmm0, 0(%[rk])\n"
        "movdqu %%xmm0, 160(%[dk])\n"
        ".macro STEP128 rcon, off, doff\n"
        "aeskeygenassist $\\rcon, %%xmm0, %%xmm1\n"
        "pshufd $0xff, %%xmm1, %%xmm1\n"
        "movdqa %%xmm0, %%xmm2\n"
        "pslldq $4, %%xmm2\n"
        "pxor %%xmm2, %%xmm0\n"
        "pslldq $4, %%xmm2\n"
        "pxor %%xmm2, %%xmm0\n"
        "pslldq $4, %%xmm2\n"
        "pxor %%xmm2, %%xmm0\n"
        "pxor %%xmm1, %%xmm0\n"
        "movdqu %%xmm0, \\off(%[rk])\n"
        ".if \\doff > 0\n"
        "aesimc %%xmm0, %%xmm3\n"
        "movdqu %%xmm3, \\doff(%[dk])\n"
        ".else\n"
        "movdqu %%xmm0, \\doff(%[dk])\n"
        ".endif\n"
        ".endm\n"
        "STEP128 0x01, 16, 144\n"
        "STEP128 0x02, 32, 128\n"
        "STEP128 0x04, 48, 112\n"
        "STEP128 0x08, 64, 96\n"
        "STEP128 0x10, 80, 80\n"
        "STEP128 0x20, 96, 64\n"
        "STEP128 0x40, 112, 48\n"
        "STEP128 0x80, 128, 32\n"
        "STEP128 0x1b, 144, 16\n"
        "STEP128 0x36, 160, 0\n"
        ".purgem STEP128\n"
        :
        : [k] "r"(key), [rk] "r"(rk), [dk] "r"(dk)
        : "xmm0", "xmm1", "xmm2", "xmm3", "memory");
}

static void expand_aes256(const u8 key[32], u8 rk[15][16], u8 dk[15][16]) {
    __asm__ volatile(
        "movdqu 0(%[k]), %%xmm0\n"
        "movdqu 16(%[k]), %%xmm4\n"
        "movdqu %%xmm0, 0(%[rk])\n"
        "movdqu %%xmm4, 16(%[rk])\n"
        "movdqu %%xmm0, 224(%[dk])\n"
        "aesimc %%xmm4, %%xmm3\n"
        "movdqu %%xmm3, 208(%[dk])\n"
        ".macro STEP256_HI rcon, off, doff\n"
        "aeskeygenassist $\\rcon, %%xmm4, %%xmm1\n"
        "pshufd $0xff, %%xmm1, %%xmm1\n"
        "movdqa %%xmm0, %%xmm2\n"
        "pslldq $4, %%xmm2\n"
        "pxor %%xmm2, %%xmm0\n"
        "pslldq $4, %%xmm2\n"
        "pxor %%xmm2, %%xmm0\n"
        "pslldq $4, %%xmm2\n"
        "pxor %%xmm2, %%xmm0\n"
        "pxor %%xmm1, %%xmm0\n"
        "movdqu %%xmm0, \\off(%[rk])\n"
        ".if \\doff > 0\n"
        "aesimc %%xmm0, %%xmm3\n"
        "movdqu %%xmm3, \\doff(%[dk])\n"
        ".else\n"
        "movdqu %%xmm0, \\doff(%[dk])\n"
        ".endif\n"
        ".endm\n"
        ".macro STEP256_LO off, doff\n"
        "aeskeygenassist $0x00, %%xmm0, %%xmm1\n"
        "pshufd $0xaa, %%xmm1, %%xmm1\n"
        "movdqa %%xmm4, %%xmm2\n"
        "pslldq $4, %%xmm2\n"
        "pxor %%xmm2, %%xmm4\n"
        "pslldq $4, %%xmm2\n"
        "pxor %%xmm2, %%xmm4\n"
        "pslldq $4, %%xmm2\n"
        "pxor %%xmm2, %%xmm4\n"
        "pxor %%xmm1, %%xmm4\n"
        "movdqu %%xmm4, \\off(%[rk])\n"
        "aesimc %%xmm4, %%xmm3\n"
        "movdqu %%xmm3, \\doff(%[dk])\n"
        ".endm\n"
        "STEP256_HI 0x01, 32, 192\n"
        "STEP256_LO 48, 176\n"
        "STEP256_HI 0x02, 64, 160\n"
        "STEP256_LO 80, 144\n"
        "STEP256_HI 0x04, 96, 128\n"
        "STEP256_LO 112, 112\n"
        "STEP256_HI 0x08, 128, 96\n"
        "STEP256_LO 144, 80\n"
        "STEP256_HI 0x10, 160, 64\n"
        "STEP256_LO 176, 48\n"
        "STEP256_HI 0x20, 192, 32\n"
        "STEP256_LO 208, 16\n"
        "STEP256_HI 0x40, 224, 0\n"
        ".purgem STEP256_HI\n"
        ".purgem STEP256_LO\n"
        :
        : [k] "r"(key), [rk] "r"(rk), [dk] "r"(dk)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "memory");
}

__attribute__((noinline))
static void aes128_enc_1way_reg(const u8 rk[11][16], u8 blk[16]) {
    __asm__ volatile(
        "movdqu (%[blk]), %%xmm0\n"
        "movdqa 0(%[rk]), %%xmm1\n"
        "movdqa 16(%[rk]), %%xmm2\n"
        "movdqa 32(%[rk]), %%xmm3\n"
        "movdqa 48(%[rk]), %%xmm4\n"
        "movdqa 64(%[rk]), %%xmm5\n"
        "movdqa 80(%[rk]), %%xmm6\n"
        "movdqa 96(%[rk]), %%xmm7\n"
        "movdqa 112(%[rk]), %%xmm8\n"
        "movdqa 128(%[rk]), %%xmm9\n"
        "movdqa 144(%[rk]), %%xmm10\n"
        "movdqa 160(%[rk]), %%xmm11\n"
        "pxor %%xmm1, %%xmm0\n"
        "aesenc %%xmm2, %%xmm0\n"
        "aesenc %%xmm3, %%xmm0\n"
        "aesenc %%xmm4, %%xmm0\n"
        "aesenc %%xmm5, %%xmm0\n"
        "aesenc %%xmm6, %%xmm0\n"
        "aesenc %%xmm7, %%xmm0\n"
        "aesenc %%xmm8, %%xmm0\n"
        "aesenc %%xmm9, %%xmm0\n"
        "aesenc %%xmm10, %%xmm0\n"
        "aesenclast %%xmm11, %%xmm0\n"
        "movdqu %%xmm0, (%[blk])\n"
        :
        : [rk] "r"(rk), [blk] "r"(blk)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
          "xmm8", "xmm9", "xmm10", "xmm11", "memory");
}

__attribute__((noinline))
static void aes128_dec_1way_reg(const u8 dk[11][16], u8 blk[16]) {
    __asm__ volatile(
        "movdqu (%[blk]), %%xmm0\n"
        "movdqa 0(%[dk]), %%xmm1\n"
        "movdqa 16(%[dk]), %%xmm2\n"
        "movdqa 32(%[dk]), %%xmm3\n"
        "movdqa 48(%[dk]), %%xmm4\n"
        "movdqa 64(%[dk]), %%xmm5\n"
        "movdqa 80(%[dk]), %%xmm6\n"
        "movdqa 96(%[dk]), %%xmm7\n"
        "movdqa 112(%[dk]), %%xmm8\n"
        "movdqa 128(%[dk]), %%xmm9\n"
        "movdqa 144(%[dk]), %%xmm10\n"
        "movdqa 160(%[dk]), %%xmm11\n"
        "pxor %%xmm1, %%xmm0\n"
        "aesdec %%xmm2, %%xmm0\n"
        "aesdec %%xmm3, %%xmm0\n"
        "aesdec %%xmm4, %%xmm0\n"
        "aesdec %%xmm5, %%xmm0\n"
        "aesdec %%xmm6, %%xmm0\n"
        "aesdec %%xmm7, %%xmm0\n"
        "aesdec %%xmm8, %%xmm0\n"
        "aesdec %%xmm9, %%xmm0\n"
        "aesdec %%xmm10, %%xmm0\n"
        "aesdeclast %%xmm11, %%xmm0\n"
        "movdqu %%xmm0, (%[blk])\n"
        :
        : [dk] "r"(dk), [blk] "r"(blk)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
          "xmm8", "xmm9", "xmm10", "xmm11", "memory");
}

__attribute__((noinline))
static void aes256_enc_1way_mem(const u8 rk[15][16], u8 blk[16]) {
    __asm__ volatile(
        "movdqu (%[blk]), %%xmm0\n"
        "pxor 0(%[rk]), %%xmm0\n"
        "aesenc 16(%[rk]), %%xmm0\n"
        "aesenc 32(%[rk]), %%xmm0\n"
        "aesenc 48(%[rk]), %%xmm0\n"
        "aesenc 64(%[rk]), %%xmm0\n"
        "aesenc 80(%[rk]), %%xmm0\n"
        "aesenc 96(%[rk]), %%xmm0\n"
        "aesenc 112(%[rk]), %%xmm0\n"
        "aesenc 128(%[rk]), %%xmm0\n"
        "aesenc 144(%[rk]), %%xmm0\n"
        "aesenc 160(%[rk]), %%xmm0\n"
        "aesenc 176(%[rk]), %%xmm0\n"
        "aesenc 192(%[rk]), %%xmm0\n"
        "aesenc 208(%[rk]), %%xmm0\n"
        "aesenclast 224(%[rk]), %%xmm0\n"
        "movdqu %%xmm0, (%[blk])\n"
        :
        : [rk] "r"(rk), [blk] "r"(blk)
        : "xmm0", "memory");
}

__attribute__((noinline))
static void aes256_dec_1way_mem(const u8 dk[15][16], u8 blk[16]) {
    __asm__ volatile(
        "movdqu (%[blk]), %%xmm0\n"
        "pxor 0(%[dk]), %%xmm0\n"
        "aesdec 16(%[dk]), %%xmm0\n"
        "aesdec 32(%[dk]), %%xmm0\n"
        "aesdec 48(%[dk]), %%xmm0\n"
        "aesdec 64(%[dk]), %%xmm0\n"
        "aesdec 80(%[dk]), %%xmm0\n"
        "aesdec 96(%[dk]), %%xmm0\n"
        "aesdec 112(%[dk]), %%xmm0\n"
        "aesdec 128(%[dk]), %%xmm0\n"
        "aesdec 144(%[dk]), %%xmm0\n"
        "aesdec 160(%[dk]), %%xmm0\n"
        "aesdec 176(%[dk]), %%xmm0\n"
        "aesdec 192(%[dk]), %%xmm0\n"
        "aesdec 208(%[dk]), %%xmm0\n"
        "aesdeclast 224(%[dk]), %%xmm0\n"
        "movdqu %%xmm0, (%[blk])\n"
        :
        : [dk] "r"(dk), [blk] "r"(blk)
        : "xmm0", "memory");
}

__attribute__((noinline))
static void aes256_enc_4way_mem(const u8 rk[15][16], u8 blks[4][16]) {
    __asm__ volatile(
        "movdqu 0(%[b]), %%xmm0\n"
        "movdqu 16(%[b]), %%xmm1\n"
        "movdqu 32(%[b]), %%xmm2\n"
        "movdqu 48(%[b]), %%xmm3\n"
        ".macro R4 op, off\n"
        "\\op \\off(%[rk]), %%xmm0\n"
        "\\op \\off(%[rk]), %%xmm1\n"
        "\\op \\off(%[rk]), %%xmm2\n"
        "\\op \\off(%[rk]), %%xmm3\n"
        ".endm\n"
        "R4 pxor, 0\n"
        "R4 aesenc, 16\n"
        "R4 aesenc, 32\n"
        "R4 aesenc, 48\n"
        "R4 aesenc, 64\n"
        "R4 aesenc, 80\n"
        "R4 aesenc, 96\n"
        "R4 aesenc, 112\n"
        "R4 aesenc, 128\n"
        "R4 aesenc, 144\n"
        "R4 aesenc, 160\n"
        "R4 aesenc, 176\n"
        "R4 aesenc, 192\n"
        "R4 aesenc, 208\n"
        "R4 aesenclast, 224\n"
        ".purgem R4\n"
        "movdqu %%xmm0, 0(%[b])\n"
        "movdqu %%xmm1, 16(%[b])\n"
        "movdqu %%xmm2, 32(%[b])\n"
        "movdqu %%xmm3, 48(%[b])\n"
        :
        : [rk] "r"(rk), [b] "r"(blks)
        : "xmm0", "xmm1", "xmm2", "xmm3", "memory");
}

__attribute__((noinline))
static void aes256_dec_4way_mem(const u8 dk[15][16], u8 blks[4][16]) {
    __asm__ volatile(
        "movdqu 0(%[b]), %%xmm0\n"
        "movdqu 16(%[b]), %%xmm1\n"
        "movdqu 32(%[b]), %%xmm2\n"
        "movdqu 48(%[b]), %%xmm3\n"
        ".macro R4 op, off\n"
        "\\op \\off(%[rk]), %%xmm0\n"
        "\\op \\off(%[rk]), %%xmm1\n"
        "\\op \\off(%[rk]), %%xmm2\n"
        "\\op \\off(%[rk]), %%xmm3\n"
        ".endm\n"
        "R4 pxor, 0\n"
        "R4 aesdec, 16\n"
        "R4 aesdec, 32\n"
        "R4 aesdec, 48\n"
        "R4 aesdec, 64\n"
        "R4 aesdec, 80\n"
        "R4 aesdec, 96\n"
        "R4 aesdec, 112\n"
        "R4 aesdec, 128\n"
        "R4 aesdec, 144\n"
        "R4 aesdec, 160\n"
        "R4 aesdec, 176\n"
        "R4 aesdec, 192\n"
        "R4 aesdec, 208\n"
        "R4 aesdeclast, 224\n"
        ".purgem R4\n"
        "movdqu %%xmm0, 0(%[b])\n"
        "movdqu %%xmm1, 16(%[b])\n"
        "movdqu %%xmm2, 32(%[b])\n"
        "movdqu %%xmm3, 48(%[b])\n"
        :
        : [rk] "r"(dk), [b] "r"(blks)
        : "xmm0", "xmm1", "xmm2", "xmm3", "memory");
}

__attribute__((noinline))
static void aes_self_and_branch_test(u8 out_self[16], u8 out_mid[16], const u8 in[16], int skip_pxor) {
    __asm__ volatile(
        "movdqu (%[in]), %%xmm0\n"
        "aesenc %%xmm0, %%xmm0\n"
        "aesdec %%xmm0, %%xmm0\n"
        "movdqu %%xmm0, (%[s])\n"
        "movdqu (%[in]), %%xmm0\n"
        "movdqa %%xmm0, %%xmm1\n"
        "testl %[skip], %[skip]\n"
        "jnz 1f\n"
        "pxor %%xmm1, %%xmm0\n"
        "1:\n"
        "aesenclast %%xmm1, %%xmm0\n"
        "movdqu %%xmm0, (%[m])\n"
        :
        : [in] "r"(in), [s] "r"(out_self), [m] "r"(out_mid), [skip] "r"(skip_pxor)
        : "xmm0", "xmm1", "cc", "memory");
}

static int check_bytes(const char *name, const u8 *got, const u8 *exp) {
    if (memcmp(got, exp, 16) == 0)
        return 0;
    printf("FAIL %s:\n  got: ", name);
    for (int i = 0; i < 16; i++) printf("%02x", got[i]);
    printf("\n  exp: ");
    for (int i = 0; i < 16; i++) printf("%02x", exp[i]);
    printf("\n");
    return 1;
}

int flat_main(unsigned long a0, unsigned long a1) {
    (void)a0;
    (void)a1;
    static const u8 pt[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
    };
    static const u8 k128[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    static const u8 exp128[16] = {
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
        0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a
    };
    static const u8 k256[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static const u8 exp256[16] = {
        0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
        0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89
    };

    __attribute__((aligned(16))) u8 rk128[11][16], dk128[11][16];
    __attribute__((aligned(16))) u8 rk256[15][16], dk256[15][16];
    expand_aes128(k128, rk128, dk128);
    expand_aes256(k256, rk256, dk256);

    u8 b[16];
    memcpy(b, pt, 16);
    aes128_enc_1way_reg(rk128, b);
    if (check_bytes("aes128_enc_1way_reg", b, exp128)) return 1;
    aes128_dec_1way_reg(dk128, b);
    if (check_bytes("aes128_dec_1way_reg", b, pt)) return 1;

    memcpy(b, pt, 16);
    aes256_enc_1way_mem(rk256, b);
    if (check_bytes("aes256_enc_1way_mem", b, exp256)) return 1;
    aes256_dec_1way_mem(dk256, b);
    if (check_bytes("aes256_dec_1way_mem", b, pt)) return 1;

    __attribute__((aligned(16))) u8 b4[4][16];
    for (int i = 0; i < 4; i++) memcpy(b4[i], pt, 16);
    aes256_enc_4way_mem(rk256, b4);
    for (int i = 0; i < 4; i++)
        if (check_bytes("aes256_enc_4way_mem", b4[i], exp256)) return 1;
    aes256_dec_4way_mem(dk256, b4);
    for (int i = 0; i < 4; i++)
        if (check_bytes("aes256_dec_4way_mem", b4[i], pt)) return 1;

    u8 self0[16], mid0[16], self1[16], mid1[16];
    aes_self_and_branch_test(self0, mid0, pt, 0);
    aes_self_and_branch_test(self1, mid1, pt, 1);
    if (memcmp(self0, self1, 16) != 0) {
        printf("FAIL self0 != self1\n");
        return 1;
    }
    if (memcmp(mid0, mid1, 16) == 0) {
        printf("FAIL branch into aes chain fused unsafely\n");
        return 1;
    }
    printf("PASS t_aesni\n");
    return 0;
}
