// Exercise the real x86 buffer decoder and translator. No VM or guest is started.
#include "x86_decode.c"
#include <assert.h>
static unsigned errors, checks;
static bool armed, branch_target;
static void check(const char *name, int expected, const u8 *bytes, int len, bool avx) {
    Insn list[8] = {0};
    int count = 0;
    for (int i = 0; i < len;) {
        int n = 0;
        assert(count < 8 && x86_decode_one_buf(0x1000 + i, bytes+i, len-i, tr_compat, &list[count], &n) && n > 0);
        assert(list[count].op != OP_UD && list[count].op != OP_BAD);
        i += n;
        count++;
    }
    u32 output[4096];
    tr_cc = output;
    ext_ymm_cache_reset();
    ext_set_avx_mode(avx, avx);
    if (armed)
        ext_ymm_cache_pin_loop(NULL, 0, true);
    bool targets[8] = {0};
    targets[3] = branch_target;
    int used = 0;
    checks++;
    bool fused = list[0].op == OP_SSE
        ? sse_try_emit_madd_dot(list, 0, count, targets, &used)
        : ext_try_emit_madd_dot(list, 0, count, targets, &used);
    if (used == 4) {
        bool cleared = false;
        for (u32 *p = output; p < tr_cc; ++p)
            if (*p == 0x6F00E400u || *p == 0x6E201C00u) cleared = true;
        if (!cleared) {
            printf("FAIL %s missing XMM0 clear\n", name);
            errors++;
        }
    }
    if (used != expected || fused != (expected != 0) || (expected == 0 && tr_cc != output)) {
        printf("FAIL %s mode=%u used=%d expected=%d ARM_words=%td\n", name, tr_compat ? 32 : 64, used, expected, tr_cc-output);
        errors++;
    }
}
#define SSE "\x66\x0f\x38\x04\xc1\x66\x0f\xf5\xc2\x66\x0f\xfe\xd8"
#define AVX "\xc4\xe2\x79\x04\xc1\xc5\xf9\xf5\xc2\xc5\xe1\xfe\xd8"
#define AVX2 "\xc4\xe2\x7d\x04\xc1\xc5\xfd\xf5\xc2\xc5\xe5\xfe\xd8"
#define TEST(n, e, b, avx) check(n,e,(const u8 *)(b), sizeof(b)-1,avx)
int main(void) {
    tr_precise_flags = false;
    tr_has_isa_dp = true;
    tr_has_isa_i8mm = true;
    x86_decode_init();
    for (int mode = 0; mode < 2; ++mode) {
        armed = branch_target = false;
        tr_compat = mode;
        TEST("mmx pxor leaves xmm0 live", 2, SSE "\x0f\xef\xc0", true);
        TEST("SSE load can fault", 2, SSE "\xf3\x0f\x6f\x00", true);
        TEST("intervening load can fault", 2, SSE "\x8b\x01\x66\x0f\xef\xc0", true);
        TEST("AVX load can fault", 2, AVX "\xc5\xfa\x6f\x00", true);
        TEST("AVX disabled", 0, AVX, false);
        TEST("YMM disabled", 0, AVX2, false);
        TEST("YMM must arm before fusion", 0, AVX2, true);
        TEST("SSE no throwaway value", 2, SSE, true);
        TEST("AVX no throwaway value", 2, AVX, true);
        TEST("SSE XOR included", 4, SSE "\x66\x0f\xef\xc0", true);
        TEST("SSE XORPS included", 4, SSE "\x0f\x57\xc0", true);
        TEST("AVX XOR included", 4, AVX "\xc5\xf9\xef\xc0", true);
        TEST("AVX XOR reads product", 2, AVX "\xc5\xf9\xef\xc1", true);
        branch_target = true;
        TEST("XOR is branch target", 2, SSE "\x66\x0f\xef\xc0", true);
        TEST("AVX XOR is branch target", 2, AVX "\xc5\xf9\xef\xc0", true);
        branch_target = false;
        armed = true;
        TEST("YMM armed", 2, AVX2, true);
        TEST("YMM load can fault", 2, AVX2 "\xc5\xfe\x6f\x00", true);
        TEST("YMM XOR included", 4, AVX2 "\xc5\xfd\xef\xc0", true);
    }
    printf("dot fusion legality: %u checks, %u errors\n", checks, errors);
    return errors != 0;
}
