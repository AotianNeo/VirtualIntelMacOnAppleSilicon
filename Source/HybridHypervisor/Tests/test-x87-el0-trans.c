#include <inttypes.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../Sources/CEngine/include/engine_abi.h"

extern void stub_x87_fsin(void);
extern void stub_x87_fcos(void);
extern void stub_x87_fsincos(void);
extern void stub_x87_fptan(void);
extern void stub_x87_fpatan(void);
extern void stub_x87_f2xm1(void);
extern void stub_x87_fyl2x(void);
extern void stub_x87_fyl2xp1(void);
extern void stub_x87_fscale(void);

// Use assembly symbols linked from vectors.s (_stub_x87_*) via asm aliases.
__asm__(
    ".globl _stub_x87_fsin\n"
    ".globl _stub_x87_fcos\n"
    ".globl _stub_x87_fsincos\n"
    ".globl _stub_x87_fptan\n"
    ".globl _stub_x87_fpatan\n"
    ".globl _stub_x87_f2xm1\n"
    ".globl _stub_x87_fyl2x\n"
    ".globl _stub_x87_fyl2xp1\n"
    ".globl _stub_x87_fscale\n"
);

typedef struct {
    void *fn;
    EngineCtx *ctx;
    uint32_t w17;
    uint32_t w24_out;
    uint64_t d24_io;
    uint64_t d25_io;
    uint64_t nzcv_in;
    uint64_t nzcv_out;
    uint64_t turbo_ok;
} CallArgs;

extern void call_stub_asm(CallArgs *args);
__asm__(
    ".p2align 2\n"
    "_call_stub_asm:\n"
    "    sub sp, sp, #192\n"
    "    stp x19, x20, [sp, #0]\n"
    "    stp x21, x22, [sp, #16]\n"
    "    stp x23, x24, [sp, #32]\n"
    "    stp x25, x26, [sp, #48]\n"
    "    stp x27, x28, [sp, #64]\n"
    "    stp x29, x30, [sp, #80]\n"
    "    str x18, [sp, #96]\n"
    "    str x0,  [sp, #104]\n"
    "    stp d8,  d9,  [sp, #112]\n"
    "    stp d10, d11, [sp, #128]\n"
    "    stp d12, d13, [sp, #144]\n"
    "    stp d14, d15, [sp, #160]\n"
    // Setup inputs
    "    ldr x9,  [x0, #0]\n"   // fn
    "    ldr x19, [x0, #8]\n"   // ctx (uses x19 instead of reserved XNU x18; stubs substituted accordingly)
    "    ldr w17, [x0, #16]\n"  // w17
    "    ldr d24, [x0, #24]\n"  // d24
    "    ldr d25, [x0, #32]\n"  // d25
    "    ldr x10, [x0, #40]\n"  // nzcv_in
    // Sentinels in Turbo callee-saved scratch (d16..d23, x22, x23, x29)
    "    movz x22, #0x1122, lsl #48\n"
    "    movk x22, #0x3344, lsl #32\n"
    "    movk x22, #0x5566, lsl #16\n"
    "    movk x22, #0x7788\n"
    "    movz x23, #0x2233, lsl #48\n"
    "    movk x23, #0x4455, lsl #32\n"
    "    movk x23, #0x6677, lsl #16\n"
    "    movk x23, #0x8899\n"
    "    movz x29, #0x3344, lsl #48\n"
    "    movk x29, #0x5566, lsl #32\n"
    "    movk x29, #0x7788, lsl #16\n"
    "    movk x29, #0x99AA\n"
    "    movz x11, #0x4001, lsl #48\n"
    "    fmov d16, x11\n"
    "    add x11, x11, #1\n"
    "    fmov d17, x11\n"
    "    add x11, x11, #1\n"
    "    fmov d18, x11\n"
    "    add x11, x11, #1\n"
    "    fmov d19, x11\n"
    "    add x11, x11, #1\n"
    "    fmov d20, x11\n"
    "    add x11, x11, #1\n"
    "    fmov d21, x11\n"
    "    add x11, x11, #1\n"
    "    fmov d22, x11\n"
    "    add x11, x11, #1\n"
    "    fmov d23, x11\n"
    "    msr nzcv, x10\n"
    "    blr x9\n"
    "    mrs x10, nzcv\n"
    "    ldr x0, [sp, #104]\n"
    "    str w24, [x0, #20]\n"
    "    str d24, [x0, #24]\n"
    "    str d25, [x0, #32]\n"
    "    str x10, [x0, #48]\n"
    // Check sentinels
    "    mov x12, #1\n"
    "    movz x13, #0x1122, lsl #48\n"
    "    movk x13, #0x3344, lsl #32\n"
    "    movk x13, #0x5566, lsl #16\n"
    "    movk x13, #0x7788\n"
    "    cmp x22, x13\n"
    "    csel x12, x12, xzr, eq\n"
    "    movz x13, #0x2233, lsl #48\n"
    "    movk x13, #0x4455, lsl #32\n"
    "    movk x13, #0x6677, lsl #16\n"
    "    movk x13, #0x8899\n"
    "    cmp x23, x13\n"
    "    csel x12, x12, xzr, eq\n"
    "    movz x13, #0x3344, lsl #48\n"
    "    movk x13, #0x5566, lsl #32\n"
    "    movk x13, #0x7788, lsl #16\n"
    "    movk x13, #0x99AA\n"
    "    cmp x29, x13\n"
    "    csel x12, x12, xzr, eq\n"
    "    movz x11, #0x4001, lsl #48\n"
    "    fmov x14, d16\n"
    "    cmp x14, x11\n"
    "    csel x12, x12, xzr, eq\n"
    "    add x11, x11, #1\n"
    "    fmov x14, d17\n"
    "    cmp x14, x11\n"
    "    csel x12, x12, xzr, eq\n"
    "    add x11, x11, #1\n"
    "    fmov x14, d18\n"
    "    cmp x14, x11\n"
    "    csel x12, x12, xzr, eq\n"
    "    add x11, x11, #1\n"
    "    fmov x14, d19\n"
    "    cmp x14, x11\n"
    "    csel x12, x12, xzr, eq\n"
    "    add x11, x11, #1\n"
    "    fmov x14, d20\n"
    "    cmp x14, x11\n"
    "    csel x12, x12, xzr, eq\n"
    "    add x11, x11, #1\n"
    "    fmov x14, d21\n"
    "    cmp x14, x11\n"
    "    csel x12, x12, xzr, eq\n"
    "    add x11, x11, #1\n"
    "    fmov x14, d22\n"
    "    cmp x14, x11\n"
    "    csel x12, x12, xzr, eq\n"
    "    add x11, x11, #1\n"
    "    fmov x14, d23\n"
    "    cmp x14, x11\n"
    "    csel x12, x12, xzr, eq\n"
    "    str x12, [x0, #56]\n"
    // Restore callee-saved
    "    ldp d14, d15, [sp, #160]\n"
    "    ldp d12, d13, [sp, #144]\n"
    "    ldp d10, d11, [sp, #128]\n"
    "    ldp d8,  d9,  [sp, #112]\n"
    "    ldp x29, x30, [sp, #80]\n"
    "    ldp x27, x28, [sp, #64]\n"
    "    ldp x25, x26, [sp, #48]\n"
    "    ldp x23, x24, [sp, #32]\n"
    "    ldp x21, x22, [sp, #16]\n"
    "    ldp x19, x20, [sp, #0]\n"
    "    add sp, sp, #192\n"
    "    ret\n"
);

extern void stub_x87_fsin(void) __asm__("_stub_x87_fsin");
extern void stub_x87_fcos(void) __asm__("_stub_x87_fcos");
extern void stub_x87_fsincos(void) __asm__("_stub_x87_fsincos");
extern void stub_x87_fptan(void) __asm__("_stub_x87_fptan");
extern void stub_x87_fpatan(void) __asm__("_stub_x87_fpatan");
extern void stub_x87_f2xm1(void) __asm__("_stub_x87_f2xm1");
extern void stub_x87_fyl2x(void) __asm__("_stub_x87_fyl2x");
extern void stub_x87_fyl2xp1(void) __asm__("_stub_x87_fyl2xp1");
extern void stub_x87_fscale(void) __asm__("_stub_x87_fscale");

static void *lookup_fn(const char *op) {
    if (!strcmp(op, "fsin")) return (void *)stub_x87_fsin;
    if (!strcmp(op, "fcos")) return (void *)stub_x87_fcos;
    if (!strcmp(op, "fsincos")) return (void *)stub_x87_fsincos;
    if (!strcmp(op, "fptan")) return (void *)stub_x87_fptan;
    if (!strcmp(op, "fpatan")) return (void *)stub_x87_fpatan;
    if (!strcmp(op, "f2xm1")) return (void *)stub_x87_f2xm1;
    if (!strcmp(op, "fyl2x")) return (void *)stub_x87_fyl2x;
    if (!strcmp(op, "fyl2xp1")) return (void *)stub_x87_fyl2xp1;
    if (!strcmp(op, "fscale")) return (void *)stub_x87_fscale;
    return NULL;
}

static int d_to_f80(double d, uint64_t *mm_out, uint16_t *exp_out) {
    uint64_t b;
    memcpy(&b, &d, 8);
    uint64_t exp = (b >> 52) & 0x7FF;
    uint16_t sign = (uint16_t)((b >> 63) << 15);
    if (exp == 0) {
        if ((b << 1) != 0) return -1;
        *mm_out = 0;
        *exp_out = sign;
        return 0;
    }
    if (exp == 2047) return -1;
    *mm_out = (1ULL << 63) | ((b & 0x000FFFFFFFFFFFFFULL) << 11);
    *exp_out = sign | (uint16_t)(exp + 15360);
    return 0;
}

static void set_fp_word(EngineCtx *c, uint8_t top, uint8_t tags, uint16_t fsw) {
    c->fp_top = top;
    c->fp_tags = tags;
    c->fsw = fsw;
}

static int run_wrapper_tests(void) {
    static EngineCtx ctx;
    static EngineCtx snapshot;
    memset(&ctx, 0, sizeof(ctx));

    // Test 1: fsin via fp_d with TOP=3, C1=1, C2=1 set initially -> both cleared, NZCV preserved
    ctx.x87_fast = (1u << 13);
    ctx.fp_d_valid = (1u << 3);
    set_fp_word(&ctx, 3u, (uint8_t)(1u << 3), 0x0600u);
    double x = 0.5;
    memcpy(&ctx.fp_d[3], &x, 8);
    CallArgs a = {.fn = (void *)stub_x87_fsin, .ctx = &ctx, .w17 = 0, .nzcv_in = 0xF0000000ULL};
    call_stub_asm(&a);
    if (a.w24_out != 0 || a.nzcv_out != 0xF0000000ULL ||
        ctx.fp_top != 3u || (ctx.fsw & 0x0600u) != 0) {
        fprintf(stderr, "FAIL wrapper fsin fsw/nzcv w24=%u fp_top=%u fsw=%x nzcv=%llx\n",
                a.w24_out, ctx.fp_top, ctx.fsw, (unsigned long long)a.nzcv_out);
        return 1;
    }

    // Test 2: fcos via 80-bit fallback (fp_d_valid[k] == 0) with TOP=5 -> populates fp_d[5] & fp_d_valid[5]
    memset(&ctx, 0, sizeof(ctx));
    ctx.x87_fast = (1u << 13);
    ctx.fp_d_valid = 0;
    set_fp_word(&ctx, 5u, (uint8_t)(1u << 5), 0x0600u);
    if (d_to_f80(0.75, &ctx.mm[5], &ctx.fp_exp[5]) != 0) return 1;
    a = (CallArgs){.fn = (void *)stub_x87_fcos, .ctx = &ctx, .w17 = 0, .nzcv_in = 0x50000000ULL};
    call_stub_asm(&a);
    double got_cos = 0;
    memcpy(&got_cos, &ctx.fp_d[5], 8);
    if (a.w24_out != 0 || a.nzcv_out != 0x50000000ULL ||
        !(ctx.fp_d_valid & (1u << 5)) || fabs(got_cos - cos(0.75)) > 1e-15 ||
        ctx.fp_top != 5u || (ctx.fsw & 0x0600u) != 0) {
        fprintf(stderr, "FAIL wrapper fcos f80 load\n");
        return 1;
    }

    // Test 3: fsincos push wrapping TOP=0 -> new TOP=7; sin at slot 0, cos at slot 7
    memset(&ctx, 0, sizeof(ctx));
    ctx.x87_fast = (1u << 13);
    ctx.fp_d_valid = (1u << 0);
    set_fp_word(&ctx, 0u, (uint8_t)(1u << 0), 0x0600u);
    x = 1.25;
    memcpy(&ctx.fp_d[0], &x, 8);
    a = (CallArgs){.fn = (void *)stub_x87_fsincos, .ctx = &ctx, .w17 = 0, .nzcv_in = 0};
    call_stub_asm(&a);
    double gs, gc;
    memcpy(&gs, &ctx.fp_d[0], 8);
    memcpy(&gc, &ctx.fp_d[7], 8);
    if (a.w24_out != 0 || ctx.fp_top != 7u || !(ctx.fp_tags & (1u << 7)) ||
        !(ctx.fp_d_valid & (1u << 7)) || (ctx.fsw & 0x0600u) != 0 ||
        fabs(gs - sin(1.25)) > 1e-15 || fabs(gc - cos(1.25)) > 1e-15) {
        fprintf(stderr, "FAIL wrapper fsincos\n");
        return 1;
    }

    // Test 4: fptan push TOP=0 -> new TOP=7; tan at slot 0, 1.0 at slot 7
    memset(&ctx, 0, sizeof(ctx));
    ctx.x87_fast = (1u << 13);
    ctx.fp_d_valid = (1u << 0);
    set_fp_word(&ctx, 0u, (uint8_t)(1u << 0), 0x0600u);
    x = 0.6;
    memcpy(&ctx.fp_d[0], &x, 8);
    a = (CallArgs){.fn = (void *)stub_x87_fptan, .ctx = &ctx, .w17 = 0, .nzcv_in = 0};
    call_stub_asm(&a);
    double gt, gone;
    memcpy(&gt, &ctx.fp_d[0], 8);
    memcpy(&gone, &ctx.fp_d[7], 8);
    if (a.w24_out != 0 || ctx.fp_top != 7u || gone != 1.0 || fabs(gt - tan(0.6)) > 1e-15) {
        fprintf(stderr, "FAIL wrapper fptan\n");
        return 1;
    }

    // Test 5: fpatan binary pop TOP=7 -> new TOP=0; x=ST(0)=slot 7, y=ST(1)=slot 0
    memset(&ctx, 0, sizeof(ctx));
    ctx.x87_fast = (1u << 13);
    ctx.fp_d_valid = (1u << 7) | (1u << 0);
    set_fp_word(&ctx, 7u, (uint8_t)((1u << 7) | (1u << 0)), 0x0200u);
    double vx = -1.5, vy = 2.25;
    memcpy(&ctx.fp_d[7], &vx, 8);
    memcpy(&ctx.fp_d[0], &vy, 8);
    a = (CallArgs){.fn = (void *)stub_x87_fpatan, .ctx = &ctx, .w17 = 0, .nzcv_in = 0xA0000000ULL};
    call_stub_asm(&a);
    double ga;
    memcpy(&ga, &ctx.fp_d[0], 8);
    if (a.w24_out != 0 || a.nzcv_out != 0xA0000000ULL || ctx.fp_top != 0u ||
        (ctx.fp_tags & (1u << 7)) != 0 || !(ctx.fp_tags & (1u << 0)) ||
        (ctx.fsw & 0x0200u) != 0 || fabs(ga - atan2(vy, vx)) > 1e-15) {
        fprintf(stderr, "FAIL wrapper fpatan\n");
        return 1;
    }

    // Test 5b: fscale does not pop; d24=ST0=slot 7, d25=ST1=slot 0 -> updates slot 7, clears C1
    memset(&ctx, 0, sizeof(ctx));
    ctx.x87_fast = (1u << 13);
    ctx.fp_d_valid = (1u << 7) | (1u << 0);
    set_fp_word(&ctx, 7u, (uint8_t)((1u << 7) | (1u << 0)), 0x0200u);
    double fs0 = 1.75, fs1 = -3.9;
    memcpy(&ctx.fp_d[7], &fs0, 8);
    memcpy(&ctx.fp_d[0], &fs1, 8);
    a = (CallArgs){.fn = (void *)stub_x87_fscale, .ctx = &ctx, .w17 = 0, .nzcv_in = 0x50000000ULL};
    call_stub_asm(&a);
    double gfs;
    memcpy(&gfs, &ctx.fp_d[7], 8);
    if (a.w24_out != 0 || a.nzcv_out != 0x50000000ULL || ctx.fp_top != 7u ||
        (ctx.fp_tags & ((1u << 7) | (1u << 0))) != ((1u << 7) | (1u << 0)) ||
        (ctx.fsw & 0x0200u) != 0 || gfs != ldexp(1.75, -3)) {
        fprintf(stderr, "FAIL wrapper fscale\n");
        return 1;
    }

    // Test 6: fallback preserves EngineCtx byte-for-byte
    // 6a: x87_fast[13] == 0
    memset(&ctx, 0x5A, sizeof(ctx));
    ctx.x87_fast = 0;
    ctx.fp_d_valid = 0;
    set_fp_word(&ctx, 0u, 1u, 0u);
    x = 0.5;
    memcpy(&ctx.fp_d[0], &x, 8);
    memcpy(&snapshot, &ctx, sizeof(ctx));
    a = (CallArgs){.fn = (void *)stub_x87_fsin, .ctx = &ctx, .w17 = 0, .nzcv_in = 0xF0000000ULL};
    call_stub_asm(&a);
    if (a.w24_out != 1 || a.nzcv_out != 0xF0000000ULL || memcmp(&ctx, &snapshot, sizeof(ctx)) != 0) {
        fprintf(stderr, "FAIL fallback x87_fast[13]==0 mutated ctx\n");
        return 1;
    }

    // 6b: full stack for fsincos
    memset(&ctx, 0, sizeof(ctx));
    ctx.x87_fast = (1u << 13);
    ctx.fp_d_valid = 0xFFu;
    set_fp_word(&ctx, 0u, 0xFFu, 0u);
    memcpy(&ctx.fp_d[0], &x, 8);
    memcpy(&snapshot, &ctx, sizeof(ctx));
    a = (CallArgs){.fn = (void *)stub_x87_fsincos, .ctx = &ctx, .w17 = 0, .nzcv_in = 0};
    call_stub_asm(&a);
    if (a.w24_out != 1 || memcmp(&ctx, &snapshot, sizeof(ctx)) != 0) {
        fprintf(stderr, "FAIL fallback full stack mutated ctx\n");
        return 1;
    }

    // 6c: NaN input in wrapper leaves EngineCtx untouched
    memset(&ctx, 0, sizeof(ctx));
    ctx.x87_fast = (1u << 13);
    ctx.fp_d_valid = 1u;
    set_fp_word(&ctx, 0u, 1u, 0u);
    ctx.fp_d[0] = 0x7FF8000000000001ULL;
    memcpy(&snapshot, &ctx, sizeof(ctx));
    a = (CallArgs){.fn = (void *)stub_x87_f2xm1, .ctx = &ctx, .w17 = 0, .nzcv_in = 0};
    call_stub_asm(&a);
    if (a.w24_out != 1 || memcmp(&ctx, &snapshot, sizeof(ctx)) != 0) {
        fprintf(stderr, "FAIL fallback NaN mutated ctx\n");
        return 1;
    }

    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--wrapper"))
        return run_wrapper_tests();

    static EngineCtx ctx;
    memset(&ctx, 0xA5, sizeof(ctx));
    EngineCtx snapshot;
    memcpy(&snapshot, &ctx, sizeof(ctx));

    char op[32];
    unsigned long long d24h, d25h, nzcvh;
    while (scanf("%31s %llx %llx %llx", op, &d24h, &d25h, &nzcvh) == 4) {
        void *fn = lookup_fn(op);
        if (!fn) return 2;
        CallArgs a = {
            .fn = fn,
            .ctx = &ctx,
            .w17 = 0x80u,
            .d24_io = (uint64_t)d24h,
            .d25_io = (uint64_t)d25h,
            .nzcv_in = (uint64_t)nzcvh,
        };
        call_stub_asm(&a);
        int ctx_ok = memcmp(&ctx, &snapshot, sizeof(ctx)) == 0;
        printf("%u %016llx %016llx %d %llu %d\n",
               a.w24_out, (unsigned long long)a.d24_io, (unsigned long long)a.d25_io,
               a.nzcv_out == a.nzcv_in, (unsigned long long)a.turbo_ok, ctx_ok);
    }
    return 0;
}
