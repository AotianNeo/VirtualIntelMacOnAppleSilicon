// x87 in the monitor: 80-bit arithmetic on integers. With CR0.NE set,
// waiting x87 ops deliver pending #MF here. Explicit hybrid FWAIT stays
// with TCG, which checks it correctly. Replaying other instructions
// in TCG can lose the trap for register forms such as FLD ST(i).
#include "x87_helper_profile.h"
#include "x87_trans.h"
typedef unsigned __int128 u128;
typedef int32_t i32;

typedef struct {
    u64 m;
    u32 se; // sign and exponent, 16 bits
} F;

enum {
    FE_I = 1,
    FE_D = 2,
    FE_Z = 4,
    FE_O = 8,
    FE_U = 0x10,
    FE_P = 0x20,
    FE_SF = 0x40,
    FE_ES = 0x80,
    FC0 = 0x100,
    FC1 = 0x200,
    FC2 = 0x400,
    FC3 = 0x4000,
    FB = 0x8000
};
#define BIT63 (1ULL << 63)
#define BIT62 (1ULL << 62)
#define EXPMAX 0x7FFF
#define BIAS 16383

// xfl: exception flags and rounded-up (FC1) raised by the operation in progress

static inline u32 f_exp(F a) { return a.se & EXPMAX; }
static inline u32 f_sign(F a) { return a.se >> 15 & 1; }
static inline bool f_unsupported(F a) {
    return f_exp(a) && !(a.m & BIT63);
} // unnormals, pseudo-NaNs, pseudo-infinities
static inline bool f_isnan(F a) { return f_exp(a) == EXPMAX && (a.m << 1); }
static inline bool f_issnan(F a) { return f_isnan(a) && !(a.m & BIT62); }
static inline bool f_isinf(F a) { return f_exp(a) == EXPMAX && !(a.m << 1); }
static inline bool f_iszero(F a) { return !f_exp(a) && !a.m; }
static inline bool f_isdenorm(F a) { return !f_exp(a) && a.m; }
static inline F f_make(u32 sign, u32 exp, u64 m) { return (F){m, sign << 15 | exp}; }
static inline F f_indef(void) { return f_make(1, EXPMAX, BIT63 | BIT62); }
static inline F f_zero(u32 sign) { return f_make(sign, 0, 0); }
static inline F f_inf(u32 sign) { return f_make(sign, EXPMAX, BIT63); }
static inline F f_invalid(void) {
    xfl |= FE_I;
    return f_indef();
}

// Value is m / 2^63 * 2^(e - BIAS) with the top bit of m set. Not for zero.
static inline i32 f_unpack(F a, u64 *m) {
    i32 e = f_exp(a);
    *m = a.m;
    if (!e) {
        int s = __builtin_clzll(a.m);
        *m = a.m << s;
        e = 1 - s;
    }
    return e;
}

// Rounds at 24, 53 or 64 bits by RC and packs: the masked responses for overflow and underflow included. Tiny is judged
// after rounding, as x87 does.
static F round_pack(u32 sign, i32 e, u64 s0, u64 s1, int prec) {
    u32 rc = c->fcw >> 10 & 3;
    u64 orig;
    if (prec != 64) {
        u64 mask = prec == 53 ? 0x7FF : 0xFFFFFFFFFFULL;
        u64 half = prec == 53 ? 0x400 : 0x8000000000ULL;
        s0 |= s1 != 0;
        u64 inc = rc == 0 ? half : rc == 3 ? 0 : (rc == 2) != sign ? mask : 0;
        if ((u32)(e - 1) >= 0x7FFD) {
            if (e > 0x7FFE || (e == 0x7FFE && s0 + inc < s0)) {
                xfl |= FE_O | FE_P;
                if (rc == 3 || (rc == 2 && sign) || (rc == 1 && !sign))
                    return f_make(sign, 0x7FFE, ~mask);
                xfl |= FC1;
                return f_inf(sign);
            }
            if (e <= 0) {
                bool tiny = e < 0 || s0 + inc >= s0;
                int n = 1 - e;
                s0 = n > 63 ? s0 != 0 : s0 >> n | (s0 << (64 - n) != 0);
                u64 bits = s0 & mask;
                if (bits) {
                    xfl |= FE_P;
                    if (tiny)
                        xfl |= FE_U;
                }
                orig = s0 & ~mask;
                s0 += inc;
                e = s0 >> 63;
                if (rc == 0 && bits == half)
                    s0 &= ~(mask + 1);
                s0 &= ~mask;
                if (s0 != orig)
                    xfl |= FC1;
                return f_make(sign, e, s0);
            }
        }
        u64 bits = s0 & mask;
        if (bits)
            xfl |= FE_P;
        orig = s0 & ~mask;
        s0 += inc;
        if (s0 < inc) {
            e++;
            s0 = BIT63;
            xfl |= FC1;
            return f_make(sign, e, s0);
        }
        if (rc == 0 && bits == half)
            s0 &= ~(mask + 1);
        s0 &= ~mask;
        if (s0 != orig)
            xfl |= FC1;
        return f_make(sign, s0 ? e : 0, s0);
    }
    bool inc = rc == 0 ? (i64)s1 < 0 : rc == 3 ? false : (rc == 2) != sign && s1;
    if ((u32)(e - 1) >= 0x7FFD) {
        if (e > 0x7FFE || (e == 0x7FFE && s0 == ~0ULL && inc)) {
            xfl |= FE_O | FE_P;
            if (rc == 3 || (rc == 2 && sign) || (rc == 1 && !sign))
                return f_make(sign, 0x7FFE, ~0ULL);
            xfl |= FC1;
            return f_inf(sign);
        }
        if (e <= 0) {
            bool tiny = e < 0 || !inc || s0 != ~0ULL;
            int n = 1 - e;
            if (n < 64) {
                s1 = s0 << (64 - n) | (s1 != 0);
                s0 >>= n;
            } else {
                s1 = n == 64 ? s0 | (s1 != 0) : (s0 | s1) != 0;
                s0 = 0;
            }
            if (s1) {
                xfl |= FE_P;
                if (tiny)
                    xfl |= FE_U;
            }
            inc = rc == 0 ? (i64)s1 < 0 : rc == 3 ? false : (rc == 2) != sign && s1;
            e = 0;
            if (inc) {
                orig = s0;
                s0++;
                if (!(s1 << 1) && rc == 0)
                    s0 &= ~1ULL;
                if (s0 != orig)
                    xfl |= FC1;
                e = s0 >> 63;
            }
            return f_make(sign, e, s0);
        }
    }
    if (s1)
        xfl |= FE_P;
    if (inc) {
        orig = s0;
        s0++;
        if (!s0) {
            e++;
            s0 = BIT63;
            xfl |= FC1;
        } else {
            if (!(s1 << 1) && rc == 0)
                s0 &= ~1ULL;
            if (s0 != orig)
                xfl |= FC1;
        }
    } else if (!s0)
        e = 0;
    return f_make(sign, e, s0);
}

static inline int fcw_prec(void) {
    u32 pc = c->fcw >> 8 & 3;
    return pc == 0 ? 24 : pc == 2 ? 53 : 64;
}

// Normalizes a 128-bit significand, top bit anywhere, and rounds. Zero is the caller's business.
static F norm_round(u32 sign, i32 e, u128 s, int prec) {
    u64 hi = (u64)(s >> 64);
    int n = hi ? __builtin_clzll(hi) : 64 + __builtin_clzll((u64)s);
    s <<= n;
    return round_pack(sign, e - n, (u64)(s >> 64), (u64)s, prec);
}

static F quiet(F a) {
    if (f_issnan(a))
        xfl |= FE_I;
    a.m |= BIT62;
    return a;
}

// The rules of SDM table 4-7: a QNaN beats an SNaN, the larger significand beats the smaller, and on a tie the positive
// sign wins.
static F pick_nan(F a, F b) {
    if (!f_isnan(a))
        return quiet(b);
    if (!f_isnan(b))
        return quiet(a);
    bool sa = f_issnan(a), sb = f_issnan(b);
    xfl |= sa || sb ? FE_I : 0;
    F r;
    if (sa != sb)
        r = sa ? b : a;
    else if (a.m != b.m)
        r = a.m > b.m ? a : b;
    else
        r = f_sign(a) ? b : a;
    r.m |= BIT62;
    return r;
}

static inline void note_denormal(F a) {
    if (f_isdenorm(a))
        xfl |= FE_D;
}

static F f_add(F a, F b, bool subtract) {
    if (f_unsupported(a) || f_unsupported(b))
        return f_invalid();
    if (f_isnan(a) || f_isnan(b))
        return pick_nan(a, b);
    note_denormal(a);
    note_denormal(b);
    u32 sb = f_sign(b) ^ subtract, sa = f_sign(a);
    if (f_isinf(a)) {
        if (f_isinf(b) && sa != sb)
            return f_invalid();
        return a;
    }
    if (f_isinf(b))
        return f_inf(sb);
    bool za = f_iszero(a), zb = f_iszero(b);
    if (za && zb)
        return f_zero(sa == sb ? sa : (c->fcw >> 10 & 3) == 1);
    u64 ma = 0, mb = 0;
    i32 ea = za ? 0 : f_unpack(a, &ma), eb = zb ? 0 : f_unpack(b, &mb);
    int prec = fcw_prec();
    if (za)
        return round_pack(sb, eb, mb, 0, prec);
    if (zb)
        return round_pack(sa, ea, ma, 0, prec);
    // A bit free on top for the carry, and 63 below the operands for guard and sticky.
    u128 x = (u128)ma << 63, y = (u128)mb << 63;
    i32 e = ea, d = ea - eb;
    if (d < 0) {
        u128 t = x;
        x = y;
        y = t;
        u32 ts = sa;
        sa = sb;
        sb = ts;
        e = eb;
        d = -d;
    }
    if (d >= 127)
        y = y != 0;
    else if (d)
        y = y >> d | ((y << (128 - d)) != 0);
    u128 s;
    u32 sign = sa;
    if (sa == sb)
        s = x + y;
    else if (x >= y)
        s = x - y;
    else {
        s = y - x;
        sign = sb;
    }
    if (!s)
        return f_zero((c->fcw >> 10 & 3) == 1);
    return norm_round(sign, e + 1, s, prec);
}

static F f_mul(F a, F b) {
    if (f_unsupported(a) || f_unsupported(b))
        return f_invalid();
    if (f_isnan(a) || f_isnan(b))
        return pick_nan(a, b);
    note_denormal(a);
    note_denormal(b);
    u32 sign = f_sign(a) ^ f_sign(b);
    if (f_isinf(a) || f_isinf(b)) {
        if (f_iszero(a) || f_iszero(b))
            return f_invalid();
        return f_inf(sign);
    }
    if (f_iszero(a) || f_iszero(b))
        return f_zero(sign);
    u64 ma, mb;
    i32 ea = f_unpack(a, &ma), eb = f_unpack(b, &mb);
    return norm_round(sign, ea + eb - BIAS + 1, (u128)ma * mb, fcw_prec());
}

static F f_div(F a, F b) {
    if (f_unsupported(a) || f_unsupported(b))
        return f_invalid();
    if (f_isnan(a) || f_isnan(b))
        return pick_nan(a, b);
    u32 sign = f_sign(a) ^ f_sign(b);
    if (f_iszero(b)) { // Rosetta shows no #D for a denormal over zero
        if (f_iszero(a) || f_isinf(a))
            return f_iszero(a) ? f_invalid() : f_inf(sign);
        xfl |= FE_Z;
        return f_inf(sign);
    }
    note_denormal(a);
    note_denormal(b);
    if (f_isinf(a)) {
        if (f_isinf(b))
            return f_invalid();
        return f_inf(sign);
    }
    if (f_isinf(b))
        return f_zero(sign);
    if (f_iszero(a))
        return f_zero(sign);
    u64 ma, mb;
    i32 e = f_unpack(a, &ma) + BIAS;
    e -= f_unpack(b, &mb);
    u128 rem = ma;
    if (rem < mb) {
        rem <<= 1;
        e--;
    }
    // One bit a turn: the top bit, 63 more, and a guard. Sticky from what's left.
    u64 q0 = 0, q1 = 0;
    for (int i = 0; i < 65; i++) {
        q0 = q0 << 1 | q1 >> 63;
        q1 <<= 1;
        if (rem >= mb) {
            rem -= mb;
            q1 |= 1;
        }
        rem <<= 1;
    }
    u64 s1 = q1 << 63 | (rem != 0);
    u64 s0 = q0 << 63 | q1 >> 1;
    return round_pack(sign, e, s0, s1, fcw_prec());
}

static F f_sqrt(F a) {
    if (f_unsupported(a))
        return f_invalid();
    if (f_isnan(a))
        return quiet(a);
    if (f_iszero(a))
        return a;
    if (f_sign(a))
        return f_invalid();
    if (f_isinf(a))
        return a;
    note_denormal(a);
    u64 m;
    i32 e = f_unpack(a, &m) - BIAS;
    // Two integer bits and 64 of fraction: an even exponent, and the first root bit is always one.
    u128 n = (u128)m << 1;
    if (e & 1) {
        n <<= 1;
        e--;
    }
    u128 rem = 0, root = 0;
    for (int i = 0; i < 65; i++) {
        int shift = 64 - 2 * i;
        u32 two = shift >= 0 ? (u32)(n >> shift) & 3 : 0;
        rem = rem << 2 | two;
        u128 trial = root << 2 | 1;
        root <<= 1;
        if (rem >= trial) {
            rem -= trial;
            root |= 1;
        }
    }
    u64 s0 = (u64)(root >> 1);
    u64 s1 = (u64)root << 63 | (rem != 0);
    return round_pack(0, e / 2 + BIAS, s0, s1, fcw_prec());
}

// fprem and fprem1. *cc: the condition codes, from the low quotient bits or C2 for a partial remainder. How far a
// partial one goes is what QEMU does, and it says Intel does too.
static F f_rem(F a, F b, bool nearest, u32 *cc) {
    *cc = 0;
    if (f_unsupported(a) || f_unsupported(b))
        return f_invalid();
    if (f_isnan(a) || f_isnan(b))
        return pick_nan(a, b);
    if (f_isinf(a) || f_iszero(b))
        return f_invalid();
    note_denormal(a);
    note_denormal(b);
    if (f_iszero(a))
        return a;
    u64 ma, mb;
    u32 sign = f_sign(a);
    i32 ea = f_unpack(a, &ma);
    if (f_isinf(b))
        return round_pack(sign, ea, ma, 0, 64);
    i32 eb = f_unpack(b, &mb), diff = ea - eb;
    if (diff < 0 && (!nearest || diff < -1))
        return round_pack(sign, ea, ma, 0, 64);
    bool partial = diff >= 64;
    int steps = partial ? 32 + diff % 32 : diff;
    i32 eres = ea - steps; // the remainder's scale, the divisor's at the last step
    u128 r = ma;
    u64 q = 0;
    if (diff >= 0) {
        for (int i = 0; i <= steps; i++) {
            q <<= 1;
            if (r >= mb) {
                r -= mb;
                q |= 1;
            }
            if (i < steps)
                r <<= 1;
        }
    } else {
        r = ma;
        eres = ea;
    }
    if (nearest && !partial) {
        u128 d = diff < 0 ? (u128)mb << 1 : mb;
        u128 twice = r << 1;
        if (twice > d || (twice == d && (q & 1))) {
            r = d - r;
            sign ^= 1;
            q++;
        }
    }
    if (partial)
        *cc = FC2;
    else
        *cc = (q & 4 ? FC0 : 0) | (q & 2 ? FC3 : 0) | (q & 1 ? FC1 : 0);
    if (!r)
        return f_zero(f_sign(a));
    return norm_round(sign, eres + 64, r, 64);
}

// Rounds to an integer value by rc, for frndint and the integer stores. Returns the magnitude; sets *inexact and *up.
static u64 to_integer(F a, u32 rc, bool *inexact, bool *up, bool *too_big) {
    *inexact = *up = *too_big = false;
    u32 sign = f_sign(a);
    if (f_iszero(a))
        return 0;
    i32 e = (i32)f_exp(a) - BIAS;
    if (e >= 64) {
        *too_big = true;
        return 0;
    }
    u64 v, rest;
    int shift = 63 - e;
    if (shift == 0) {
        v = a.m;
        rest = 0;
    } else if (shift >= 64) {
        v = 0;
        rest = shift == 64 ? a.m : 1; // sticky alone, below one half
    } else {
        v = a.m >> shift;
        rest = a.m << (64 - shift);
    }
    if (!rest)
        return v;
    *inexact = true;
    bool inc = rc == 0 ? rest > BIT63 || (rest == BIT63 && (v & 1)) : rc == 3 ? false : (rc == 2) != sign;
    if (inc) {
        v++;
        *up = true;
        if (!v)
            *too_big = true;
    }
    return v;
}

static F f_rndint(F a) {
    if (f_unsupported(a))
        return f_invalid();
    if (f_isnan(a))
        return quiet(a);
    if (f_isinf(a) || f_iszero(a))
        return a;
    note_denormal(a);
    if (f_exp(a) >= BIAS + 63)
        return a;
    bool inexact, up, big;
    u64 v = to_integer(a, c->fcw >> 10 & 3, &inexact, &up, &big);
    if (inexact)
        xfl |= FE_P | (up ? FC1 : 0);
    if (!v)
        return f_zero(f_sign(a));
    int n = __builtin_clzll(v);
    return f_make(f_sign(a), BIAS + 63 - n, v << n);
}

static F f_scale(F a, F b) {
    if (f_unsupported(a) || f_unsupported(b))
        return f_invalid();
    if (f_isnan(a) || f_isnan(b))
        return pick_nan(a, b);
    note_denormal(a);
    note_denormal(b);
    if (f_isinf(b)) {
        if (f_sign(b)) {
            if (f_isinf(a))
                return f_invalid();
            return f_zero(f_sign(a));
        }
        if (f_iszero(a))
            return f_invalid();
        return f_inf(f_sign(a));
    }
    if (f_isinf(a) || f_iszero(a))
        return a;
    i32 n = 0;
    if (f_exp(b) >= BIAS + 16)
        n = f_sign(b) ? -0x10000 : 0x10000;
    else if (f_exp(b) >= BIAS) {
        n = (i32)(b.m >> (BIAS + 63 - f_exp(b)));
        if (f_sign(b))
            n = -n;
    }
    u64 m;
    i32 e = f_unpack(a, &m);
    return round_pack(f_sign(a), e + n, m, 0, 64);
}

// 128-bit normalized internal float (bit 127 set when nonzero) for freestanding 80-bit transcendentals.
// Avoids u128 division (no compiler-rt __udivti3) and ignores FCW.PC per Intel SDM.
typedef struct {
    u128 m;
    i32 exp;
    u32 sign;
} EF;

static inline u128 ef_u128(u64 hi, u64 lo) { return ((u128)hi << 64) | lo; }
static inline EF ef_zero(u32 sign) { return (EF){0, 0, sign}; }
static inline EF ef_one(u32 sign) { return (EF){(u128)1 << 127, 0, sign}; }
static inline EF ef_pi(u32 sign) { return (EF){ef_u128(0xC90FDAA22168C234ULL, 0xC4C6628B80DC1CD1ULL), 1, sign}; }
static inline EF ef_log2e(void) { return (EF){ef_u128(0xB8AA3B295C17F0BBULL, 0xBE87FED0691D3E89ULL), 0, 0}; }
static inline EF ef_ln2(void) { return (EF){ef_u128(0xB17217F7D1CF79ABULL, 0xC9E3B39803F2F6AFULL), -1, 0}; }
static inline EF ef_inv_pi2(void) { return (EF){ef_u128(0xA2F9836E4E441529ULL, 0xFC2757D1F534DDC1ULL), -1, 0}; }

static EF ef_norm(u32 sign, i32 exp, u128 m) {
    if (!m)
        return ef_zero(sign);
    u64 hi = (u64)(m >> 64);
    int s = hi ? __builtin_clzll(hi) : 64 + __builtin_clzll((u64)m);
    return (EF){m << s, exp - s, sign};
}

static EF ef_from_f(F a) {
    if (f_iszero(a))
        return ef_zero(f_sign(a));
    u64 sig;
    i32 e = f_unpack(a, &sig);
    return (EF){(u128)sig << 64, e - BIAS, f_sign(a)};
}

static EF ef_from_i64(i64 v) {
    if (!v)
        return ef_zero(0);
    u32 sign = v < 0;
    u64 mag = sign ? (u64)0 - (u64)v : (u64)v;
    int s = __builtin_clzll(mag);
    return (EF){(u128)(mag << s) << 64, 63 - s, sign};
}

static F ef_to_f(EF a, bool force_inexact) {
    if (!a.m)
        return f_zero(a.sign);
    u64 hi = (u64)(a.m >> 64);
    u64 lo = (u64)a.m;
    if (force_inexact)
        lo |= 1ULL;
    return round_pack(a.sign, a.exp + BIAS, hi, lo, 64);
}

static EF ef_add(EF a, EF b) {
    if (!a.m)
        return b;
    if (!b.m)
        return a;
    if (a.exp < b.exp || (a.exp == b.exp && a.m < b.m)) {
        EF t = a;
        a = b;
        b = t;
    }
    i32 d = a.exp - b.exp;
    if (d >= 128)
        return a;
    u128 bm = b.m >> d;
    if (a.sign == b.sign) {
        u128 sum = a.m + bm;
        if (sum < a.m) {
            sum = (sum >> 1) | ((u128)1 << 127);
            return (EF){sum, a.exp + 1, a.sign};
        }
        return (EF){sum, a.exp, a.sign};
    }
    return ef_norm(a.sign, a.exp, a.m - bm);
}

static EF ef_mul(EF a, EF b) {
    if (!a.m || !b.m)
        return ef_zero(a.sign ^ b.sign);
    u64 a1 = (u64)(a.m >> 64), a0 = (u64)a.m;
    u64 b1 = (u64)(b.m >> 64), b0 = (u64)b.m;
    u128 p11 = (u128)a1 * b1;
    u128 p10 = (u128)a1 * b0;
    u128 p01 = (u128)a0 * b1;
    u128 p00 = (u128)a0 * b0;
    u128 mid = (u128)(u64)p10 + (u64)p01 + (p00 >> 64);
    u128 hi = p11 + (p10 >> 64) + (p01 >> 64) + (mid >> 64);
    if (hi >> 127)
        return (EF){hi, a.exp + b.exp + 1, a.sign ^ b.sign};
    return (EF){(hi << 1) | ((mid >> 63) & 1), a.exp + b.exp, a.sign ^ b.sign};
}

static EF ef_div_u32(EF a, u32 d) {
    if (!a.m || d <= 1)
        return a;
    u64 rem = 0;
    u32 w[5] = {(u32)(a.m >> 96), (u32)(a.m >> 64), (u32)(a.m >> 32), (u32)a.m, 0};
    u32 q[5];
    for (int i = 0; i < 5; i++) {
        rem = (rem << 32) | w[i];
        q[i] = (u32)(rem / d);
        rem %= d;
    }
    if (q[0]) {
        int s = __builtin_clz(q[0]);
        u128 m = ((u128)q[0] << (96 + s)) | ((u128)q[1] << (64 + s)) | ((u128)q[2] << (32 + s)) | ((u128)q[3] << s) |
                 (u128)(q[4] >> (32 - s));
        return (EF){m, a.exp - s, a.sign};
    }
    u128 m = ((u128)q[1] << 96) | ((u128)q[2] << 64) | ((u128)q[3] << 32) | q[4];
    return ef_norm(a.sign, a.exp - 32, m);
}

static EF ef_div(EF a, EF b) {
    if (!a.m)
        return ef_zero(a.sign ^ b.sign);
    u64 top32 = (u64)(b.m >> 96);
    u64 r0_q = (1ULL << 62) / top32;
    EF r = ef_norm(0, 0, (u128)r0_q << 96);
    EF bm = {b.m, 0, 0};
    EF two = {(u128)1 << 127, 1, 0};
    for (int i = 0; i < 3; i++) {
        EF prod = ef_mul(bm, r);
        prod.sign = 1;
        r = ef_mul(r, ef_add(two, prod));
    }
    r.exp -= b.exp;
    r.sign = b.sign;
    return ef_mul(a, r);
}

static EF ef_sqrt(EF a) {
    if (!a.m)
        return a;
    i32 e = a.exp;
    u128 n = (u128)(u64)(a.m >> 64) << 1;
    if (e & 1) {
        n <<= 1;
        e--;
    }
    u128 rem = 0, root = 0;
    for (int i = 0; i < 64; i++) {
        int shift = 64 - 2 * i;
        u32 two = shift >= 0 ? (u32)(n >> shift) & 3 : 0;
        rem = (rem << 2) | two;
        u128 trial = (root << 2) | 1;
        root <<= 1;
        if (rem >= trial) {
            rem -= trial;
            root |= 1;
        }
    }
    EF x = ef_norm(0, e / 2, (u128)(u64)root << 64);
    x = ef_add(x, ef_div(a, x));
    x.exp -= 1;
    return x;
}

// 2 * atanh(u) * log2(e) for |u| <= 1/3
static EF ef_log2_from_u(EF u) {
    if (!u.m)
        return ef_zero(u.sign);
    EF u2 = ef_mul(u, u);
    EF sum = u, p = u;
    for (u32 k = 3; k <= 63; k += 2) {
        p = ef_mul(p, u2);
        if (!p.m || sum.exp - p.exp > 120)
            break;
        sum = ef_add(sum, ef_div_u32(p, k));
    }
    sum.exp += 1;
    return ef_mul(sum, ef_log2e());
}

static EF ef_expm1_small(EF v) {
    if (!v.m)
        return ef_zero(v.sign);
    EF sum = v, term = v;
    for (u32 k = 2; k <= 28; k++) {
        term = ef_div_u32(ef_mul(term, v), k);
        if (!term.m || sum.exp - term.exp > 122)
            break;
        sum = ef_add(sum, term);
    }
    return sum;
}

static EF ef_exp2m1_unit(EF x) {
    if (!x.m)
        return ef_zero(x.sign);
    EF u = ef_mul(x, ef_ln2());
    u.exp -= 4;
    EF r = ef_expm1_small(u);
    for (int i = 0; i < 4; i++) {
        EF r2 = r;
        r2.exp += 1;
        r = ef_add(r2, ef_mul(r, r));
    }
    return r;
}

static F f_2xm1(F a) {
    if (f_unsupported(a))
        return f_invalid();
    if (f_isnan(a))
        return quiet(a);
    note_denormal(a);
    if (f_iszero(a))
        return a;
    if (f_isinf(a))
        return f_sign(a) ? f_make(1, BIAS, BIT63) : a;
    if (f_exp(a) == BIAS && a.m == BIT63)
        return f_sign(a) ? f_make(1, BIAS - 1, BIT63) : f_make(0, BIAS, BIT63);
    if (f_exp(a) < BIAS)
        return ef_to_f(ef_exp2m1_unit(ef_from_f(a)), true);
    // Out-of-SDM range |a| > 1: evaluate 2^a - 1 cleanly without TCG fallback.
    if (f_sign(a) && f_exp(a) >= BIAS + 7)
        return ef_to_f(ef_one(1), true);
    if (!f_sign(a) && f_exp(a) >= BIAS + 14)
        return round_pack(0, BIAS + 16384, BIT63, 1, 64);
    EF ax = ef_from_f(a);
    EF half = {(u128)1 << 127, -1, ax.sign};
    EF qh = ef_add(ax, half);
    i64 k = 0;
    if (qh.exp >= 0 && qh.exp < 63) {
        u64 mag = (u64)(qh.m >> (127 - qh.exp));
        k = qh.sign ? -(i64)mag : (i64)mag;
    }
    EF f = ef_add(ax, ef_from_i64(-k));
    EF r = ef_exp2m1_unit(f);
    EF p = ef_add(ef_one(0), r);
    p.exp += (i32)k;
    return ef_to_f(ef_add(p, ef_one(1)), true);
}

// Range-reduce finite |a| < 2^63 modulo pi/2 using 192-bit pi/2, returning r in [-pi/4, pi/4]
// and quadrant q = k & 3. Returns false if |a| >= 2^63 (caller sets FSW.C2).
static bool ef_trig_eval(F a, EF *sin_out, EF *cos_out) {
    if (f_exp(a) >= BIAS + 63)
        return false;
    u32 orig_sign = f_sign(a);
    EF abs_a = ef_from_f(a);
    abs_a.sign = 0;
    u32 q = 0;
    EF r;
    if (f_exp(a) < BIAS - 1 || (f_exp(a) == BIAS - 1 && a.m < 0xC90FDAA22168C235ULL)) {
        r = abs_a;
    } else {
        EF qf = ef_mul(abs_a, ef_inv_pi2());
        EF half = {(u128)1 << 127, -1, 0};
        EF qh = ef_add(qf, half);
        u64 k = (qh.exp < 0) ? 0ULL : (u64)(qh.m >> (127 - qh.exp));
        q = (u32)(k & 3u);
        // 192-bit pi/2: p0*2^-63 + p1*2^-127 + p2*2^-191 (err < 3e-60)
        static const u64 P0 = 0xC90FDAA22168C234ULL;
        static const u64 P1 = 0xC4C6628B80DC1CD1ULL;
        static const u64 P2 = 0x29024E088A67CC74ULL;
        EF t0 = ef_norm(1, 64, (u128)k * P0);
        EF t1 = ef_norm(1, 0, (u128)k * P1);
        EF t2 = ef_norm(1, -64, (u128)k * P2);
        r = ef_add(ef_add(ef_add(abs_a, t0), t1), t2);
    }
    EF t = r;
    t.exp -= 2; // |t| <= pi/16 < 0.1964
    EF t2 = ef_mul(t, t);
    EF s = t, sterm = t;
    for (u32 k = 2; k <= 26; k += 2) {
        sterm = ef_div_u32(ef_mul(sterm, t2), k * (k + 1));
        sterm.sign ^= 1;
        if (!sterm.m || s.exp - sterm.exp > 122)
            break;
        s = ef_add(s, sterm);
    }
    EF c = ef_one(0), cterm = ef_one(0);
    for (u32 k = 1; k <= 25; k += 2) {
        cterm = ef_div_u32(ef_mul(cterm, t2), k * (k + 1));
        cterm.sign ^= 1;
        if (!cterm.m || c.exp - cterm.exp > 122)
            break;
        c = ef_add(c, cterm);
    }
    for (int i = 0; i < 2; i++) {
        EF ns = ef_mul(s, c);
        ns.exp += 1;
        EF s2 = ef_mul(s, s);
        s2.exp += 1;
        s2.sign = 1;
        EF nc = ef_add(ef_one(0), s2);
        s = ns;
        c = nc;
    }
    EF sv, cv;
    switch (q) {
        case 0: sv = s; cv = c; break;
        case 1: sv = c; cv = s; cv.sign ^= 1; break;
        case 2: sv = s; sv.sign ^= 1; cv = c; cv.sign ^= 1; break;
        default: sv = c; sv.sign ^= 1; cv = s; break;
    }
    if (orig_sign)
        sv.sign ^= 1;
    // For nonzero finite a, |cos(a)| < 1 and |sin(a)| < 1 (no rational multiple of pi/2).
    // If 128-bit evaluation rounded to exact ±1.0, nudge down by 1 ULP (1 - 2^-128) so
    // ef_to_f(..., inexact=true) under round-up never rounds above 1.0 (e.g. FCOS(2^-100)).
    if (cv.exp == 0 && cv.m == ((u128)1 << 127))
        cv = (EF){~(u128)0, -1, cv.sign};
    if (sv.exp == 0 && sv.m == ((u128)1 << 127))
        sv = (EF){~(u128)0, -1, sv.sign};
    *sin_out = sv;
    *cos_out = cv;
    return true;
}

static F f_yl2x(F y, F x) {
    if (f_unsupported(x) || f_unsupported(y))
        return f_invalid();
    if (f_isnan(x) || f_isnan(y))
        return pick_nan(x, y);
    note_denormal(x);
    note_denormal(y);
    if (f_iszero(x)) {
        if (f_iszero(y))
            return f_invalid();
        if (!f_isinf(y))
            xfl |= FE_Z;
        return f_inf(f_sign(y) ^ 1);
    }
    if (f_sign(x))
        return f_invalid();
    if (f_isinf(x)) {
        if (f_iszero(y))
            return f_invalid();
        return f_inf(f_sign(y));
    }
    if (f_exp(x) == BIAS && x.m == BIT63) {
        if (f_isinf(y))
            return f_invalid();
        return f_zero(f_sign(y));
    }
    u32 log_sign = f_exp(x) < BIAS ? 1u : 0u;
    if (f_iszero(y))
        return f_zero(f_sign(y) ^ log_sign);
    if (f_isinf(y))
        return f_inf(f_sign(y) ^ log_sign);
    u64 sig;
    i32 e = f_unpack(x, &sig) - BIAS;
    if (sig == BIT63) {
        u64 my;
        i32 ey = f_unpack(y, &my);
        u32 esign = e < 0 ? 1u : 0u;
        u64 emag = esign ? (u64)0 - (u64)(i64)e : (u64)(i64)e;
        int ns = __builtin_clzll(emag);
        return norm_round(f_sign(y) ^ esign, ey + (63 - ns) + 1, (u128)my * (emag << ns), 64);
    }
    EF m;
    if (sig >= 0xB504F333F9DE6484ULL) {
        e++;
        m = (EF){(u128)sig << 64, -1, 0};
    } else {
        m = (EF){(u128)sig << 64, 0, 0};
    }
    EF u = ef_div(ef_add(m, ef_one(1)), ef_add(m, ef_one(0)));
    EF log2m = ef_log2_from_u(u);
    EF log2x = e ? ef_add(ef_from_i64(e), log2m) : log2m;
    return ef_to_f(ef_mul(ef_from_f(y), log2x), true);
}

static F f_yl2xp1(F y, F x) {
    if (f_unsupported(x) || f_unsupported(y))
        return f_invalid();
    if (f_isnan(x) || f_isnan(y))
        return pick_nan(x, y);
    note_denormal(x);
    note_denormal(y);
    if (f_iszero(x)) {
        if (f_isinf(y))
            return f_invalid();
        return f_zero(f_sign(x) ^ f_sign(y));
    }
    if (f_isinf(x)) {
        if (f_sign(x) || f_iszero(y))
            return f_invalid();
        return f_inf(f_sign(y));
    }
    if (f_sign(x)) {
        if (f_exp(x) > BIAS || (f_exp(x) == BIAS && x.m > BIT63))
            return f_invalid();
        if (f_exp(x) == BIAS && x.m == BIT63) {
            if (f_iszero(y))
                return f_invalid();
            if (!f_isinf(y))
                xfl |= FE_Z;
            return f_inf(f_sign(y) ^ 1);
        }
    }
    if (f_iszero(y))
        return f_zero(f_sign(y) ^ f_sign(x));
    if (f_isinf(y))
        return f_inf(f_sign(y) ^ f_sign(x));
    EF ex = ef_from_f(x);
    EF log2v;
    bool exact_pow2 = false;
    if (ex.exp < -1 || (ex.exp == -1 && ex.m == ((u128)1 << 127))) {
        EF two = {(u128)1 << 127, 1, 0};
        log2v = ef_log2_from_u(ef_div(ex, ef_add(two, ex)));
    } else {
        EF v = ef_add(ef_one(0), ex);
        i32 e = v.exp;
        u64 top = (u64)(v.m >> 64);
        EF m;
        if (top >= 0xB504F333F9DE6484ULL) {
            e++;
            m = (EF){v.m, -1, 0};
        } else {
            m = (EF){v.m, 0, 0};
        }
        EF u = ef_div(ef_add(m, ef_one(1)), ef_add(m, ef_one(0)));
        EF log2m = ef_log2_from_u(u);
        exact_pow2 = (log2m.m == 0);
        log2v = e ? ef_add(ef_from_i64(e), log2m) : log2m;
    }
    return ef_to_f(ef_mul(ef_from_f(y), log2v), !exact_pow2);
}

static F f_patan(F y, F x) {
    if (f_unsupported(x) || f_unsupported(y))
        return f_invalid();
    if (f_isnan(x) || f_isnan(y))
        return pick_nan(x, y);
    note_denormal(x);
    note_denormal(y);
    u32 sy = f_sign(y), sx = f_sign(x);
    if (f_iszero(y)) {
        if (!sx)
            return f_zero(sy);
        return ef_to_f(ef_pi(sy), true);
    }
    if (f_iszero(x)) {
        EF p = ef_pi(sy);
        p.exp -= 1;
        return ef_to_f(p, true);
    }
    if (f_isinf(y)) {
        EF p = ef_pi(sy);
        if (f_isinf(x)) {
            if (!sx) {
                p.exp -= 2;
                return ef_to_f(p, true);
            }
            EF q = p;
            q.exp -= 2;
            q.sign ^= 1;
            return ef_to_f(ef_add(p, q), true);
        }
        p.exp -= 1;
        return ef_to_f(p, true);
    }
    if (f_isinf(x)) {
        if (!sx)
            return f_zero(sy);
        return ef_to_f(ef_pi(sy), true);
    }
    EF ax = ef_from_f(x), ay = ef_from_f(y);
    ax.sign = 0;
    ay.sign = 0;
    bool swap = false;
    EF t;
    if (ay.exp > ax.exp || (ay.exp == ax.exp && ay.m > ax.m)) {
        swap = true;
        t = ef_div(ax, ay);
    } else if (ay.exp == ax.exp && ay.m == ax.m) {
        EF theta = ef_pi(0);
        theta.exp -= 2;
        if (sx) {
            theta.sign = 1;
            theta = ef_add(ef_pi(0), theta);
        }
        theta.sign = sy;
        return ef_to_f(theta, true);
    } else {
        t = ef_div(ay, ax);
    }
    EF theta;
    if (t.exp < -35) {
        theta = t;
        if (theta.m > ((u128)1 << 127))
            theta.m--;
        else {
            theta.m = ~(u128)0;
            theta.exp--;
        }
    } else {
        EF one = ef_one(0);
        for (int r = 0; r < 2; r++) {
            EF sq = ef_sqrt(ef_add(one, ef_mul(t, t)));
            t = ef_div(t, ef_add(one, sq));
        }
        EF t2 = ef_mul(t, t);
        EF sum = t, p = t;
        for (u32 k = 3; k <= 55; k += 2) {
            p = ef_mul(p, t2);
            p.sign ^= 1;
            if (!p.m || sum.exp - p.exp > 120)
                break;
            sum = ef_add(sum, ef_div_u32(p, k));
        }
        sum.exp += 2;
        theta = sum;
    }
    if (swap) {
        EF p2 = ef_pi(0);
        p2.exp -= 1;
        theta.sign = 1;
        theta = ef_add(p2, theta);
    }
    if (sx) {
        theta.sign = 1;
        theta = ef_add(ef_pi(0), theta);
    }
    theta.sign = sy;
    return ef_to_f(theta, true);
}

// A float or double to ext, exact, an SNaN staying signalling for whoever uses it. A denormal reports #D.
static F from_fp(u64 v, int fraction, int exp_bits) {
    u32 sign = v >> (fraction + exp_bits) & 1;
    u32 exp = v >> fraction & ((1u << exp_bits) - 1);
    u64 frac = v & ((1ULL << fraction) - 1);
    u32 emax = (1u << exp_bits) - 1;
    if (exp == emax) {
        if (!frac)
            return f_inf(sign);
        return f_make(sign, EXPMAX, BIT63 | frac << (63 - fraction));
    }
    i32 bias = (1 << (exp_bits - 1)) - 1;
    if (!exp) {
        if (!frac)
            return f_zero(sign);
        xfl |= FE_D;
        int n = __builtin_clzll(frac);
        return f_make(sign, (u32)(BIAS - bias + 1 + (64 - n - 1) - fraction), frac << n);
    }
    return f_make(sign, (u32)((i32)exp - bias + BIAS), BIT63 | frac << (63 - fraction));
}

// Ext to a float or double, with the responses for overflow and underflow. Rounds by RC; PC doesn't apply.
static u64 to_fp(F a, int fraction, int exp_bits) {
    u32 sign = f_sign(a);
    u64 sbit = (u64)sign << (fraction + exp_bits);
    u32 emax = (1u << exp_bits) - 1;
    u64 quiet_nan = (u64)emax << fraction | 1ULL << (fraction - 1);
    if (f_unsupported(a)) {
        xfl |= FE_I;
        return 1ULL << (fraction + exp_bits) | quiet_nan;
    }
    if (f_isnan(a)) {
        if (f_issnan(a))
            xfl |= FE_I;
        return sbit | quiet_nan | (a.m << 1 >> (64 - fraction));
    }
    if (f_isinf(a))
        return sbit | (u64)emax << fraction;
    if (f_iszero(a))
        return sbit;
    u64 s;
    i32 e = f_unpack(a, &s) - BIAS + (1 << (exp_bits - 1)) - 1;
    u32 rc = c->fcw >> 10 & 3;
    int shift = 63 - fraction;
    u64 mask = (1ULL << shift) - 1, half = 1ULL << (shift - 1);
    u64 inc = rc == 0 ? half : rc == 3 ? 0 : (rc == 2) != sign ? mask : 0;
    if (e >= (i32)emax - 1 && (e > (i32)emax - 1 || s + inc < s)) {
        xfl |= FE_O | FE_P;
        if (rc == 3 || (rc == 2 && sign) || (rc == 1 && !sign))
            return sbit | ((u64)(emax - 1) << fraction | ((1ULL << fraction) - 1));
        xfl |= FC1;
        return sbit | (u64)emax << fraction;
    }
    u64 orig;
    if (e <= 0) {
        bool tiny = e < 0 || s + inc >= s;
        int n = 1 - e;
        s = n > 63 ? 1 : s >> n | (s << (64 - n) != 0);
        u64 bits = s & mask;
        if (bits) {
            xfl |= FE_P;
            if (tiny)
                xfl |= FE_U;
        }
        orig = s & ~mask;
        s += inc;
        if (rc == 0 && bits == half)
            s &= ~(mask + 1);
        s &= ~mask;
        if (s != orig)
            xfl |= FC1;
        return sbit | s >> shift; // a carry into the hidden bit lands in the exponent, as it should
    }
    u64 bits = s & mask;
    if (bits)
        xfl |= FE_P;
    orig = s & ~mask;
    s += inc;
    if (s < inc) { // carried out of the top
        xfl |= FC1;
        return sbit | (u64)(e + 1) << fraction;
    }
    if (rc == 0 && bits == half)
        s &= ~(mask + 1);
    s &= ~mask;
    if (s != orig)
        xfl |= FC1;
    return sbit | (((u64)(e - 1) << fraction) + (s >> shift));
}

static inline F f_load(F a) { return f_isnan(a) ? quiet(a) : a; }

static F from_int(i64 v) {
    if (!v)
        return f_zero(0);
    u32 sign = v < 0;
    u64 m = sign ? 0 - (u64)v : (u64)v;
    int n = __builtin_clzll(m);
    return f_make(sign, BIAS + 63 - n, m << n);
}

// Stores as a signed integer of this many bits, or its indefinite on #IA.
static u64 to_int(F a, int bits, u32 rc) {
    u64 indefinite = 1ULL << (bits - 1);
    if (f_unsupported(a) || f_isnan(a) || f_isinf(a)) {
        xfl |= FE_I;
        return indefinite;
    }
    bool inexact, up, big;
    u64 v = to_integer(a, rc, &inexact, &up, &big);
    if (big || v > (f_sign(a) ? indefinite : indefinite - 1)) {
        xfl |= FE_I;
        return indefinite;
    }
    if (inexact)
        xfl |= FE_P | (up ? FC1 : 0);
    v = f_sign(a) ? 0 - v : v;
    return bits == 64 ? v : v & ((1ULL << bits) - 1);
}

// 0 greater, 1 less, 2 equal, 3 unordered, as ST0 against the other.
static u32 f_cmp(F a, F b, bool quiet_only) {
    if (f_unsupported(a) || f_unsupported(b)) {
        xfl |= FE_I;
        return 3;
    }
    if (f_isnan(a) || f_isnan(b)) {
        if (!quiet_only || f_issnan(a) || f_issnan(b))
            xfl |= FE_I;
        return 3;
    }
    note_denormal(a);
    note_denormal(b);
    bool za = f_iszero(a), zb = f_iszero(b);
    if (za && zb)
        return 2;
    u32 sa = f_sign(a), sb = f_sign(b);
    if (za)
        return sb ? 0 : 1;
    if (zb)
        return sa ? 1 : 0;
    if (sa != sb)
        return sa ? 1 : 0;
    u64 ma, mb;
    i32 ea = f_isinf(a) ? 0x10000 : f_unpack(a, &ma), eb = f_isinf(b) ? 0x10000 : f_unpack(b, &mb);
    if (ea == 0x10000)
        ma = BIT63;
    if (eb == 0x10000)
        mb = BIT63;
    if (ea == eb && ma == mb)
        return 2;
    bool less = ea < eb || (ea == eb && ma < mb);
    return less != (bool)sa ? 1 : 0;
}

// ---- The stack ----
static inline F reg_get(u32 phys) { return (F){c->mm[phys], c->fp_exp[phys]}; }
static inline void reg_set(u32 phys, F v) {
    c->mm[phys] = v.m;
    c->fp_exp[phys] = (u16)v.se;
}

typedef struct {
    u32 top, tags, fsw; // working copies: a store commits them after its memory access
} X87;

static inline u32 st_phys(const X87 *s, u32 i) { return (s->top + i) & 7; }
static inline bool st_empty(const X87 *s, u32 i) { return !(s->tags >> st_phys(s, i) & 1); }
static inline F st_get(const X87 *s, u32 i) { return reg_get(st_phys(s, i)); }
static inline void st_set(X87 *s, u32 i, F v) {
    u32 p = st_phys(s, i);
    reg_set(p, v);
    s->tags |= 1u << p;
}
static inline void st_pop(X87 *s) {
    s->tags &= ~(1u << s->top);
    s->top = (s->top + 1) & 7;
}
static inline void underflow(void) { xfl |= FE_I | FE_SF; }

// Stack overflow: register 7 from TOP is in use. The masked response loads the indefinite instead of the value, in
// place.
static inline bool st_push(X87 *s, F v) {
    s->top = (s->top - 1) & 7;
    bool over = s->tags >> s->top & 1;
    if (over) {
        xfl |= FE_I | FE_SF | FC1;
        v = f_indef();
    }
    st_set(s, 0, v);
    return !over;
}

static inline bool st_full(const X87 *s) { return s->tags >> ((s->top - 1) & 7) & 1; }

static F arith(u32 kind, F a, F b) { // kind as modrm reg: 0 add, 1 mul, 4 sub, 5 subr, 6 div, 7 divr
    switch (kind) {
        case 0:
            return f_add(a, b, false);
        case 1:
            return f_mul(a, b);
        case 4:
            return f_add(a, b, true);
        case 5:
            return f_add(b, a, true);
        case 6:
            return f_div(a, b);
        default:
            return f_div(b, a);
    }
}

static inline void set_cc(X87 *s, u32 result) {
    static const u16 codes[4] = {0, FC0, FC3, FC3 | FC2 | FC0};
    s->fsw = (s->fsw & ~(FC0 | FC2 | FC3)) | codes[result];
}

// CF, ZF, PF in the lazy forms; OF, SF and AF clear.
static void set_rflags_cmp(u32 result) {
    static const u8 zpc[4] = {0, 1, 4, 7}; // bits: CF 1, PF 2, ZF 4
    u32 f = zpc[result];
    u64 nzcv = 0;
    if (!(f & 1))
        nzcv |= 1ULL << 29;
    if (f & 4)
        nzcv |= 1ULL << 30;
    c->spsr = (c->spsr & ~(0xFULL << 28)) | nzcv;
    c->x[R_PF] = f & 2 ? 0 : 1;
    c->x[R_AF] = c->x[R_PF];
}

static bool rflags_cond(u32 which) { // 0 CF, 1 ZF, 2 CF or ZF, 3 PF
    bool cf = !(c->spsr & (1ULL << 29)), zf = c->spsr & (1ULL << 30);
    switch (which) {
        case 0:
            return cf;
        case 1:
            return zf;
        case 2:
            return cf || zf;
        default: {
            u32 p = (u32)c->x[R_PF] & 0xFF;
            p ^= p >> 4;
            p ^= p >> 2;
            p ^= p >> 1;
            return !(p & 1);
        }
    }
}

// To the nearest. round 2: RC up takes the next value. round 1: RC down and chop take the one before.
static const struct {
    u64 m;
    u32 se, round;
} fp_consts[7] = {
    {BIT63, 0x3FFF, 0},
    {0xD49A784BCD1B8AFEULL, 0x4000, 2}, // log2(10)
    {0xB8AA3B295C17F0BCULL, 0x3FFF, 1}, // log2(e)
    {0xC90FDAA22168C235ULL, 0x4000, 1}, // pi
    {0x9A209A84FBCFF799ULL, 0x3FFD, 1}, // log10(2)
    {0xB17217F7D1CF79ACULL, 0x3FFE, 1}, // ln(2)
    {0, 0, 0},
};

static u32 full_tag(const X87 *s) {
    u32 tag = 0;
    for (int i = 7; i >= 0; i--) {
        tag <<= 2;
        if (!(s->tags >> i & 1)) {
            tag |= 3;
            continue;
        }
        F r = reg_get((u32)i);
        if (f_iszero(r))
            tag |= 1;
        else if (!f_exp(r) || f_exp(r) == EXPMAX || !(r.m & BIT63))
            tag |= 2;
    }
    return tag;
}

static void x87_fninit(X87 *s) {
    c->fcw = 0x37F;
    s->fsw = 0;
    s->top = 0;
    s->tags = 0;
    c->fop = 0;
    c->fip = 0;
    c->fdp = 0;
    c->fcs = 0;
    c->fds = 0;
}

// The images of fnstenv and fldenv. fnsave and frstor add the registers after them.
static inline void put16(u8 *p, u32 v) {
    p[0] = (u8)v;
    p[1] = (u8)(v >> 8);
}
static inline void put32(u8 *p, u32 v) {
    put16(p, v);
    put16(p + 2, v >> 16);
}
static inline u32 get16(const u8 *p) { return p[0] | (u32)p[1] << 8; }
static inline u32 get32(const u8 *p) { return get16(p) | get16(p + 2) << 16; }

static void env_put(u8 *p, const X87 *s, bool data16) {
    u32 sw = s->fsw | s->top << 11;
    if (data16) {
        put16(p, c->fcw);
        put16(p + 2, sw);
        put16(p + 4, full_tag(s));
        put16(p + 6, (u32)c->fip);
        put16(p + 8, c->fcs);
        put16(p + 10, (u32)c->fdp);
        put16(p + 12, c->fds);
        return;
    }
    put32(p, c->fcw | 0xFFFF0000u);
    put32(p + 4, sw | 0xFFFF0000u);
    put32(p + 8, full_tag(s) | 0xFFFF0000u);
    put32(p + 12, (u32)c->fip);
    put32(p + 16, c->fcs | (u32)c->fop << 16);
    put32(p + 20, (u32)c->fdp);
    put32(p + 24, c->fds | 0xFFFF0000u);
}

static void env_get(const u8 *p, X87 *s, bool data16) {
    u32 sw, tag;
    if (data16) {
        c->fcw = (u16)get16(p);
        sw = get16(p + 2);
        tag = get16(p + 4);
        c->fip = get16(p + 6);
        c->fcs = (u16)get16(p + 8);
        c->fdp = get16(p + 10);
        c->fds = (u16)get16(p + 12);
    } else {
        c->fcw = (u16)get16(p);
        sw = get16(p + 4);
        tag = get16(p + 8);
        c->fip = get32(p + 12);
        c->fcs = (u16)get16(p + 16);
        c->fop = get16(p + 18) & 0x7FF;
        c->fdp = get32(p + 20);
        c->fds = (u16)get16(p + 24);
    }
    s->fsw = sw & ~0x3800u;
    s->top = sw >> 11 & 7;
    s->tags = 0;
    for (int i = 0; i < 8; i++)
        if ((tag >> (2 * i) & 3) != 3)
            s->tags |= 1u << i;
}

// Writing guest memory from here sees past the store traps that keep translations and shadow tables honest, so a frame
// holding either goes to TCG, which notes its writes.
static bool fp_area_write(u64 va, const void *in, u32 n) {
    u32 access = (c->cpl == 3 ? 4 : 0) | 2;
    for (int end = 0; c->hybrid && end < 2; end++) {
        Walk w = x86_walk(c->cr3, end ? va + n - 1 : va, access, false);
        if (!w.ok || !is_ram(w.gpa) || (page_info[w.gpa >> 12] & (PI_CODE | PI_PT)))
            return false;
    }
    return guest_write(va, in, n, access);
}

_Noreturn static void fp_cannot(u64 rip, u32 op, u32 why, u32 code) {
    if (c->hybrid)
        stop(STOP_FALLBACK, rip, why, op, 0);
    stop(STOP_UNSUPPORTED, rip, code, op, 0);
}

static void x87_area(u32 op, bool data16, u64 va, X87 *s, u64 rip) {
    u8 *area = me->fx_area;
    u32 reg = op >> 3 & 7;
    bool full = (op >> 8 & 7) == 5; // fnsave and frstor; D9 is the environment alone
    u32 env = data16 ? 14 : 28, n = env + (full ? 80 : 0);
    if (reg == 6) {
        env_put(area, s, data16);
        for (u32 i = 0; full && i < 8; i++) {
            F r = st_get(s, i);
            for (int b = 0; b < 8; b++)
                area[env + i * 10 + (u32)b] = (u8)(r.m >> (8 * b));
            put16(area + env + i * 10 + 8, r.se);
        }
        if (!fp_area_write(va, area, n))
            fp_cannot(rip, op, FB_X87, 17);
        if (full)
            x87_fninit(s);
        else
            c->fcw |= 0x3F; // fnstenv masks everything
    } else {
        if (!guest_read(va, area, n, c->cpl == 3 ? 4 : 0))
            fp_cannot(rip, op, FB_X87, 17);
        env_get(area, s, data16);
        for (u32 i = 0; full && i < 8; i++) {
            u64 m = 0;
            for (int b = 7; b >= 0; b--)
                m = m << 8 | area[env + i * 10 + (u32)b];
            reg_set(st_phys(s, i), (F){m, get16(area + env + i * 10 + 8)});
        }
    }
}

static F bcd_load(u64 lo, u64 hi) {
    u64 v = 0;
    for (int i = 8; i >= 0; i--) {
        u32 b = (u32)((i == 8 ? hi : lo >> (8 * i)) & 0xFF);
        v = v * 100 + (b >> 4) * 10 + (b & 15);
    }
    F r = from_int((i64)v);
    if (hi & 0x8000)
        r.se |= 0x8000;
    return r;
}

static void bcd_store(F a, u64 *lo, u64 *hi) {
    u64 v = 0;
    if (!f_unsupported(a) && !f_isnan(a) && !f_isinf(a)) {
        bool inexact, up, big;
        v = to_integer(a, c->fcw >> 10 & 3, &inexact, &up, &big);
        if (!big && v < 1000000000000000000ULL) {
            if (inexact)
                xfl |= FE_P | (up ? FC1 : 0);
            u64 packed = 0;
            for (int i = 0; i < 9; i++) {
                u32 d = (u32)(v % 100);
                v /= 100;
                d = (d / 10) << 4 | (d % 10);
                if (i == 8)
                    *hi = d;
                else
                    packed |= (u64)d << (8 * i);
            }
            *lo = packed;
            *hi |= f_sign(a) ? 0x8000 : 0;
            return;
        }
    }
    xfl |= FE_I;
    *lo = 0xC000000000000000ULL;
    *hi = 0xFFFF;
}

extern void mon_x87_spill(void *);

// Convert an 80-bit extended register to IEEE-754 double bits without touching xfl.
// When allow_round is false (accurate/balanced), only lossless exact values convert.
static bool f80_to_f64_bits(u64 m, u16 se, u64 *out, bool allow_round) {
    if (se == 0xFFFFu)
        return false;
    u32 sign = (u32)(se >> 15) & 1u;
    u32 exp = (u32)(se & EXPMAX);
    if (exp && !(m & BIT63))
        return false; // unnormal / pseudo-NaN / pseudo-Inf
    if (!exp) {
        if (m)
            return false; // keep 80-bit denormals on exact path
        *out = (u64)sign << 63;
        return true;
    }
    if (exp == EXPMAX) {
        if ((m << 1) && !(m & BIT62))
            return false; // keep SNaN signalling
        if (!allow_round && ((m & 0x7FFULL) != 0))
            return false; // preserve NaN payload bits outside fast mode
        u64 frac = (m >> 11) & 0xFFFFFFFFFFFFFULL;
        if (m << 1)
            frac |= 1ULL << 51;
        *out = ((u64)sign << 63) | (0x7FFULL << 52) | frac;
        return true;
    }
    int32_t de = (int32_t)exp - 15360;
    // Keep exact wide integers in extended format, including the result
    // of integer arithmetic before a later FIST(P)/FISTTP m64.
    if (!allow_round || (de >= 1023 + 53 && de <= 1023 + 63)) {
        if (de < 1 || de > 2046 || (m & 0x7FFULL) != 0)
            return false;
        *out = ((u64)sign << 63) | ((u64)de << 52) | ((m >> 11) & 0xFFFFFFFFFFFFFULL);
        return true;
    }
    if (de >= 2047) {
        *out = ((u64)sign << 63) | (0x7FFULL << 52);
        return true;
    }
    if (de <= -53) {
        *out = (u64)sign << 63;
        return true;
    }
    if (de >= 1) {
        u64 q = m >> 11;
        u64 rem = m & 0x7FFULL;
        if (rem > 0x400ULL || (rem == 0x400ULL && (q & 1ULL))) {
            q++;
            if (q == (1ULL << 53)) {
                q >>= 1;
                de++;
                if (de >= 2047) {
                    *out = ((u64)sign << 63) | (0x7FFULL << 52);
                    return true;
                }
            }
        }
        *out = ((u64)sign << 63) | ((u64)de << 52) | (q & 0xFFFFFFFFFFFFFULL);
        return true;
    }
    int sh = 12 - de; // 12..64
    u64 q = (sh >= 64) ? 0ULL : (m >> sh);
    u64 rem = (sh >= 64) ? m : (m & ((1ULL << sh) - 1ULL));
    u64 half = 1ULL << (sh - 1);
    if (rem > half || (rem == half && (q & 1ULL)))
        q++;
    *out = ((u64)sign << 63) | q;
    return true;
}

// A double shadow is authoritative while its fp_d_valid bit is live. Strict and
// balanced warm only losslessly convertible slots. FAST may demote finite values
// and skips extended writeback until the next architectural consumer.
static void x87_fast_sync(void) {
    if ((c->mon_fp_mode & (MON_FP_RES_X87 | MON_FP_RELOAD_X87)) == MON_FP_RES_X87)
        mon_x87_spill(c->fp_d);
    u64 d_mask = c->fp_d_valid & 0xFFULL;
    u32 tags = c->fp_tags;
    bool changed = false;
    for (u32 i = 0; i < 8; i++) {
        if (!(tags & (1u << i)) || (d_mask & (1ULL << i)))
            continue;
        u64 d;
        if (f80_to_f64_bits(c->mm[i], c->fp_exp[i], &d, c->x87_mode == X87_MODE_FAST)) {
            c->fp_d[i] = d;
            d_mask |= 1ULL << i;
            changed = true;
        }
    }
    if (changed) {
        c->fp_d_valid = d_mask;
        if (c->mon_fp_mode & MON_FP_RES_X87)
            c->mon_fp_mode |= MON_FP_RELOAD_X87;
    }
    bool relaxed = (c->x87_mode >= X87_MODE_BALANCED);
    u32 flags = 0;
    bool cr0_ok = (c->cr0 & 0xCu) == 0;
    if (cr0_ok)
        flags |= 1u << 11;
    if (cr0_ok && (c->fcw & 0x3Fu) == 0x3Fu && !(c->fsw & FE_ES)) {
        flags |= 1u << 8;
        if (relaxed)
            flags |= 1u << 14;
        u64 fpcr = RSR(S3_3_C4_C4_0);
        if (((fpcr >> 22) & 3u) == 0) {
            bool rc_ok = relaxed
                ? ((((c->fcw >> 10) ^ (c->fcw >> 11)) & 1u) == 0u) // RN (0) or RZ/chop (3)
                : ((c->fcw & 0x0C00u) == 0u);                      // RN (0) only
            bool s32_ok = rc_ok;
            bool f64_ok = rc_ok && (relaxed
                ? (((c->fcw >> 8) & 3u) != 1u)                     // PC in {0, 2, 3}
                : (((c->fcw >> 8) & 3u) == 2u));                   // PC == 2 only
            if (s32_ok)
                flags |= 1u << 10;
            if (f64_ok) {
                flags |= 1u << 9;
                if (s32_ok)
                    flags |= 1u << 12;
                if (relaxed)
                    flags |= 1u << 13;
                if (c->x87_mode == X87_MODE_FAST && (tags & ~d_mask) == 0)
                    flags |= X87_FAST_ALL_D;
            }
        }
    }
    c->x87_fast = flags;
}

// One operation. The literal after the svc gives the opcode and rip; EL0 has moved any memory operand.
static void x87_flush_fast_cache(void) {
    if ((c->mon_fp_mode & (MON_FP_RES_X87 | MON_FP_RELOAD_X87)) == MON_FP_RES_X87)
        mon_x87_spill(c->fp_d);
    u64 mask = c->fp_d_valid & 0xffu;
    if (!mask)
        return;
    c->fp_d_valid = 0;
    c->x87_fast &= ~X87_FAST_ALL_D;
    for (u32 p = 0; p < 8; p++) {
        if (!(mask & (1ULL << p)))
            continue;
        F f = from_fp(c->fp_d[p], 52, 11);
        c->mm[p] = f.m;
        c->fp_exp[p] = (u16)f.se;
    }
}

static inline int x87_trans_prec(void) {
    // 32-bit Windows runs with FCW PC=53 (0x023f). In Balanced/Fast modes, rounding Monitor transcendentals
    // to 53 bits lets x87_fast_sync() warm fp_d[slot] immediately so subsequent ops stay in EL0.
    return (c->x87_mode >= X87_MODE_BALANCED && ((c->fcw >> 8) & 3u) <= 2u) ? 53 : 64;
}
// Q127 kernels cover ordinary, masked inputs. Preserve the extended path below
// for strict mode, special values, stack faults and out-of-range arguments.
static bool x87_trans_fast(X87 *s, u32 m, F a, bool *pop) {
    if (c->x87_mode == X87_MODE_ACCURATE || (c->fcw & 0x3f) != 0x3f ||
        f_iszero(a) || f_isdenorm(a) || f_unsupported(a) || f_exp(a) == EXPMAX)
        return false;
    int prec = x87_trans_prec(), e = (i32)f_exp(a) - BIAS, eo;
    trig_u128 mag;
    bool neg;
    switch (m) {
        case 0xFE: case 0xFF:
            if (!x87_trig_q127(a.m, e, m == 0xFF, &mag, &neg))
                return false;
            s->fsw &= ~(u32)FC2;
            st_set(s, 0, norm_round(neg ^ (m == 0xFE && f_sign(a)), BIAS, mag, prec));
            return true;
        case 0xFB: {
            trig_u128 cm;
            bool cn;
            if (st_full(s) || !x87_sincos_q127(a.m, e, &mag, &neg, &cm, &cn))
                return false;
            s->fsw &= ~(u32)FC2;
            st_set(s, 0, norm_round(neg ^ f_sign(a), BIAS, mag, prec));
            xfl &= ~(u32)FC1;
            st_push(s, norm_round(cn, BIAS, cm, prec));
            return true;
        }
        case 0xF2:
            if (st_full(s) || !x87_fptan_q127(a.m, e, &mag, &eo, &neg))
                return false;
            s->fsw &= ~(u32)FC2;
            st_set(s, 0, norm_round(neg ^ f_sign(a), BIAS + eo, mag, prec));
            st_push(s, f_make(0, BIAS, BIT63));
            return true;
        case 0xF0:
            if (e >= 0 || !x87_f2xm1_q127(a.m, e, f_sign(a), &mag, &eo))
                return false;
            st_set(s, 0, norm_round(f_sign(a), BIAS + eo, mag, prec));
            return true;
        case 0xF1: case 0xF3: case 0xF9: {
            if (st_empty(s, 1))
                return false;
            F y = st_get(s, 1);
            if (f_iszero(y) || f_isdenorm(y) || f_unsupported(y) || f_exp(y) == EXPMAX)
                return false;
            int ey = (i32)f_exp(y) - BIAS;
            if (m == 0xF3) {
                if (!x87_fpatan_q126(y.m, ey, a.m, e, f_sign(a), &mag, &eo))
                    return false;
                neg = f_sign(y);
            } else {
                if (m == 0xF1) {
                    if (f_sign(a) || a.m == BIT63 || !x87_log2_q127(a.m, e, &mag, &eo, &neg))
                        return false;
                } else if (!x87_log2p1_q127(a.m, e, f_sign(a), &mag, &eo, &neg)) {
                    return false;
                }
                int adj = 0;
                mag = trans_mul_norm((trig_u128)y.m << 64, mag, &adj);
                eo += ey + adj;
                neg ^= f_sign(y);
            }
            st_set(s, 1, norm_round(neg, BIAS + eo, mag, prec));
            *pop = true;
            return true;
        }
        default:
            return false;
    }
}

static bool x87_one(void) {
    u32 lit0 = *(u32 *)c->elr, op = lit0 & 0xFFFF;
    u64 rip = *(u64 *)(c->elr + 4);
    engine_profile_x87_helper(c,op);
    if (op == 0xFFFF) { // fwait
        if ((c->cr0 & 0xA) == 0xA) {
            c->stat_nm++;
            deliver(7, 0, false, rip, false);
            return false;
        }
        if (c->fsw & FE_ES) {
            if (!c->hybrid && (c->cr0 & 0x20)) { // explicit FWAIT is supported by TCG
                deliver(16, 0, false, rip, false);
                return false;
            }
            fp_cannot(rip, op, FB_X87, 16);
        }
        c->elr += 12;
        return false;
    }
    if (c->cr0 & 0xC) { // TS or EM
        c->stat_nm++;
        deliver(7, 0, false, rip, false);
        return false;
    }
    u32 esc = op >> 8 & 7, m = op & 0xFF, reg = m >> 3 & 7, rm = m & 7;
    bool mem = m < 0xC0;
    bool control = mem ? (esc == 1 && reg >= 4) || (esc == 5 && reg >= 4)
                       : (esc == 3 && (m == 0xE2 || m == 0xE3)) || (esc == 7 && m == 0xE0);
    if (!control) {
        if (c->fsw & FE_ES) {
            // QEMU TCG does not check ES in every waiting opcode (e.g., register FLD).
            if (c->cr0 & 0x20) {
                deliver(16, 0, false, rip, false);
                return false;
            }
            fp_cannot(rip, op, FB_X87, 16);
        }
        if (!(lit0 & X87_DEFER_MEM_ENV)) {
            c->fop = (u16)op;
            c->fip = rip;
            c->fcs = c->seg_sel[1];
            if (mem) {
                c->fdp = c->x[R_AD]; // shortcut: holds an fs or gs base too, which a CPU's offset wouldn't. Nothing reads
                                     // it for meaning; upgrade if something does.
                u32 seg = lit0 >> 16 & 3;
                c->fds = c->seg_sel[seg == 1 ? 4 : seg == 2 ? 5 : 3];
            }
        }
    }
    c->elr += 12;
    X87 st = {c->fp_top & 7u, c->fp_tags, c->fsw}, *s = &st;
    u64 v = c->x[R_S0], hi = c->x[R_S1];
    bool store = false, pop = false, c1_kept = control;
    u64 out = 0, out_hi = 0;
    xfl = 0;
    if (mem) {
        switch (esc << 3 | reg) {
            case 0x08: // fld m32
                st_push(s, f_load(from_fp(v, 23, 8)));
                break;
            case 0x28: // fld m64
                st_push(s, f_load(from_fp(v, 52, 11)));
                break;
            case 0x18: // fild m32
                st_push(s, from_int((int32_t)v));
                break;
            case 0x38: // fild m16
                st_push(s, from_int((int16_t)v));
                break;
            case 0x3D: // fild m64
                st_push(s, from_int((i64)v));
                break;
            case 0x1D: // fld m80
                st_push(s, (F){v, (u32)hi & 0xFFFF});
                break;
            case 0x3C: // fbld
                st_push(s, bcd_load(v, hi));
                break;
            case 0x0D: // fldcw
                c->fcw = (u16)v;
                // Flags now unmasked are pending, as the SDM has it, for the next waiting operation.
                if (st.fsw & ~v & 0x3F)
                    st.fsw |= FE_ES | FB;
                else
                    st.fsw &= ~(FE_ES | FB);
                break;
            case 0x0F: // fnstcw
                store = true;
                out = c->fcw;
                break;
            case 0x2F: // fnstsw
                store = true;
                out = st.fsw | st.top << 11;
                break;
            case 0x0C:
            case 0x0E:
            case 0x2C:
            case 0x2E:
                x87_area(op, lit0 >> 18 & 1, c->x[R_AD], s, rip);
                break;
            case 0x0A:
            case 0x0B: // fst, fstp m32
            case 0x2A:
            case 0x2B: // m64
            case 0x19:
            case 0x1A:
            case 0x1B: // fisttp, fist, fistp m32
            case 0x29: // fisttp m64
            case 0x39:
            case 0x3A:
            case 0x3B: // fisttp, fist, fistp m16
            case 0x3F: // fistp m64
            case 0x1F: // fstp m80
            case 0x3E: { // fbstp
                u32 form = esc << 3 | reg;
                store = true;
                pop = !(form == 0x0A || form == 0x2A || form == 0x1A || form == 0x3A);
                bool empty = st_empty(s, 0);
                F a = empty ? f_indef() : st_get(s, 0);
                if (empty)
                    underflow();
                u32 rc = c->fcw >> 10 & 3;
                switch (form) {
                    case 0x0A:
                    case 0x0B:
                        out = to_fp(a, 23, 8);
                        break;
                    case 0x2A:
                    case 0x2B:
                        out = to_fp(a, 52, 11);
                        break;
                    case 0x19:
                        out = to_int(a, 32, 3);
                        break;
                    case 0x1A:
                    case 0x1B:
                        out = to_int(a, 32, rc);
                        break;
                    case 0x29:
                        out = to_int(a, 64, 3);
                        break;
                    case 0x39:
                        out = to_int(a, 16, 3);
                        break;
                    case 0x3A:
                    case 0x3B:
                        out = to_int(a, 16, rc);
                        break;
                    case 0x3F:
                        out = to_int(a, 64, rc);
                        break;
                    case 0x1F:
                        out = a.m;
                        out_hi = a.se;
                        break;
                    default:
                        bcd_store(a, &out, &out_hi);
                        break;
                }
                break;
            }
            default: { // the arithmetic group, D8, DA, DC, DE
                F b = esc == 0   ? from_fp(v, 23, 8)
                      : esc == 4 ? from_fp(v, 52, 11)
                      : esc == 2 ? from_int((int32_t)v)
                                 : from_int((int16_t)v);
                bool empty = st_empty(s, 0);
                if (!empty && (f_isnan(st_get(s, 0)) || f_unsupported(st_get(s, 0))))
                    xfl &= ~(u32)FE_D; // these come ahead of a denormal operand
                if (reg == 2 || reg == 3) {
                    if (empty) {
                        xfl = FE_I | FE_SF;
                        set_cc(s, 3);
                    } else
                        set_cc(s, f_cmp(st_get(s, 0), b, false));
                    pop = reg == 3;
                } else if (empty) {
                    xfl = FE_I | FE_SF;
                    st_set(s, 0, f_indef());
                } else
                    st_set(s, 0, arith(reg, st_get(s, 0), b));
                break;
            }
        }
    } else {
        bool e0 = st_empty(s, 0), ei = st_empty(s, rm);
        F a = st_get(s, 0), b = st_get(s, rm);
        switch (esc) {
            case 0: // D8
                if (reg == 2 || reg == 3) {
                    if (e0 || ei) {
                        underflow();
                        set_cc(s, 3);
                    } else
                        set_cc(s, f_cmp(a, b, false));
                    pop = reg == 3;
                } else if (e0 || ei) {
                    underflow();
                    st_set(s, 0, f_indef());
                } else
                    st_set(s, 0, arith(reg, a, b));
                break;
            case 1: // D9
                if (reg == 0) { // fld st(i)
                    if (ei) {
                        underflow();
                        b = f_indef();
                    }
                    st_push(s, b);
                } else if (reg == 1) { // fxch
                    if (e0 || ei) {
                        underflow();
                        if (e0)
                            a = f_indef();
                        if (ei)
                            b = f_indef();
                    }
                    st_set(s, 0, b);
                    st_set(s, rm, a);
                } else if (m == 0xD0) {
                } else if (m == 0xE0 || m == 0xE1) { // fchs, fabs
                    if (e0) {
                        underflow();
                        st_set(s, 0, f_indef());
                    } else {
                        a.se = m == 0xE0 ? a.se ^ 0x8000 : a.se & 0x7FFF;
                        st_set(s, 0, a);
                    }
                } else if (m == 0xE4) { // ftst
                    if (e0) {
                        underflow();
                        set_cc(s, 3);
                    } else
                        set_cc(s, f_cmp(a, f_zero(0), false));
                } else if (m == 0xE5) { // fxam
                    u32 cc = FC1 * f_sign(a);
                    if (e0)
                        cc |= FC3 | FC0;
                    else if (f_iszero(a))
                        cc |= FC3;
                    else if (f_unsupported(a))
                        cc |= 0;
                    else if (f_isnan(a))
                        cc |= FC0;
                    else if (f_isinf(a))
                        cc |= FC2 | FC0;
                    else if (!f_exp(a))
                        cc |= FC3 | FC2;
                    else
                        cc |= FC2;
                    st.fsw = (st.fsw & ~(FC0 | FC1 | FC2 | FC3)) | cc;
                    c1_kept = true;
                } else if (m >= 0xE8 && m <= 0xEE) { // fld1, fldl2t, fldl2e, fldpi, fldlg2, fldln2, fldz
                    F k = {fp_consts[m - 0xE8].m, fp_consts[m - 0xE8].se};
                    u32 rc = c->fcw >> 10 & 3, adjust = fp_consts[m - 0xE8].round;
                    if (adjust == 2 && rc == 2)
                        k.m++;
                    else if (adjust == 1 && (rc == 1 || rc == 3))
                        k.m--;
                    st_push(s, k);
                } else if (m >= 0xF0 && !e0 && x87_trans_fast(s, m, a, &pop)) {
                    // Common commit below handles exception flags and any pop.
                } else if (m == 0xF0) { // f2xm1
                    if (e0) {
                        underflow();
                        if (c->fcw & FE_I)
                            st_set(s, 0, f_indef());
                    } else if (f_isdenorm(a) && !(c->fcw & FE_D)) {
                        xfl |= FE_D;
                    } else {
                        F r = f_2xm1(a);
                        if (!(xfl & FE_I) || (c->fcw & FE_I))
                            st_set(s, 0, r);
                    }
                } else if (m == 0xFE || m == 0xFF) { // fsin, fcos
                    st.fsw &= ~FC2;
                    if (e0) {
                        underflow();
                        if (c->fcw & FE_I)
                            st_set(s, 0, f_indef());
                    } else if (f_unsupported(a) || f_isinf(a)) {
                        F inv = f_invalid();
                        if (c->fcw & FE_I)
                            st_set(s, 0, inv);
                    } else if (f_isnan(a)) {
                        F qn = quiet(a);
                        if (!(xfl & FE_I) || (c->fcw & FE_I))
                            st_set(s, 0, qn);
                    } else if (f_iszero(a)) {
                        st_set(s, 0, m == 0xFE ? a : f_make(0, BIAS, BIT63));
                    } else if (f_isdenorm(a) && !(c->fcw & FE_D)) {
                        xfl |= FE_D;
                    } else {
                        note_denormal(a);
                        EF sv, cv;
                        if (!ef_trig_eval(a, &sv, &cv)) {
                            st.fsw |= FC2;
                            c1_kept = true;
                        } else {
                            st_set(s, 0, ef_to_f(m == 0xFE ? sv : cv, true));
                        }
                    }
                } else if (m == 0xFB || m == 0xF2) { // fsincos, fptan
                    st.fsw &= ~FC2;
                    if (e0) {
                        underflow();
                        if (c->fcw & FE_I) {
                            st_set(s, 0, f_indef());
                            st_push(s, f_indef());
                        }
                    } else if (st_full(s)) {
                        xfl |= FE_I | FE_SF | FC1;
                        note_denormal(a);
                        if (c->fcw & FE_I) {
                            st_set(s, 0, f_indef());
                            st_push(s, f_indef());
                        }
                    } else if (f_unsupported(a) || f_isinf(a)) {
                        F inv = f_invalid();
                        if (c->fcw & FE_I) {
                            st_set(s, 0, inv);
                            st_push(s, m == 0xFB ? inv : f_indef());
                        }
                    } else if (f_isnan(a)) {
                        F qn = quiet(a);
                        if (!(xfl & FE_I) || (c->fcw & FE_I)) {
                            st_set(s, 0, qn);
                            st_push(s, qn);
                        }
                    } else if (f_iszero(a)) {
                        st_set(s, 0, a);
                        st_push(s, f_make(0, BIAS, BIT63));
                    } else if (f_isdenorm(a) && !(c->fcw & FE_D)) {
                        xfl |= FE_D;
                    } else {
                        note_denormal(a);
                        EF sv, cv;
                        if (!ef_trig_eval(a, &sv, &cv)) {
                            st.fsw |= FC2;
                            c1_kept = true;
                        } else if (m == 0xFB) {
                            st_set(s, 0, ef_to_f(sv, true));
                            st_push(s, ef_to_f(cv, true));
                        } else {
                            st_set(s, 0, ef_to_f(ef_div(sv, cv), true));
                            st_push(s, f_make(0, BIAS, BIT63));
                        }
                    }
                } else if (m == 0xF1 || m == 0xF3 || m == 0xF9) { // fyl2x, fpatan, fyl2xp1
                    if (e0 || st_empty(s, 1)) {
                        underflow();
                        st_set(s, 1, f_indef());
                    } else {
                        F y = st_get(s, 1);
                        F r = m == 0xF1 ? f_yl2x(y, a) : m == 0xF3 ? f_patan(y, a) : f_yl2xp1(y, a);
                        st_set(s, 1, r);
                    }
                    pop = true;
                } else if (m == 0xF4) { // fxtract
                    if (e0) {
                        underflow();
                        st_set(s, 0, f_indef());
                        st_push(s, f_indef());
                    } else if (st_full(s)) { // ST7 in use, so the result has nowhere to go
                        xfl |= FE_I | FE_SF | FC1 | (f_iszero(a) ? FE_Z : 0);
                        note_denormal(a);
                        st_set(s, 0, f_indef());
                        st_push(s, f_indef());
                    } else if (f_unsupported(a)) {
                        xfl |= FE_I;
                        st_set(s, 0, f_indef());
                        st_push(s, f_indef());
                    } else if (f_isnan(a)) {
                        a = quiet(a);
                        st_set(s, 0, a);
                        st_push(s, a);
                    } else if (f_iszero(a)) {
                        xfl |= FE_Z;
                        st_set(s, 0, f_inf(1));
                        st_push(s, a);
                    } else if (f_isinf(a)) {
                        st_set(s, 0, f_inf(0));
                        st_push(s, a);
                    } else {
                        note_denormal(a);
                        u64 sig;
                        i32 e = f_unpack(a, &sig);
                        st_set(s, 0, from_int(e - BIAS));
                        st_push(s, f_make(f_sign(a), BIAS, sig));
                    }
                } else if (m == 0xF5 || m == 0xF8) { // fprem1, fprem
                    u32 cc = 0;
                    F b1 = st_get(s, 1);
                    st.fsw &= ~(FC0 | FC1 | FC2 | FC3);
                    if (e0 || st_empty(s, 1)) {
                        underflow();
                        st_set(s, 0, f_indef());
                    } else {
                        st_set(s, 0, f_rem(a, b1, m == 0xF5, &cc));
                        st.fsw |= cc;
                    }
                    c1_kept = true;
                } else if (m == 0xF6 || m == 0xF7) { // fdecstp, fincstp
                    st.top = (st.top + (m == 0xF7 ? 1 : 7)) & 7;
                } else if (m == 0xFA || m == 0xFC) { // fsqrt, frndint
                    if (e0) {
                        underflow();
                        st_set(s, 0, f_indef());
                    } else
                        st_set(s, 0, m == 0xFA ? f_sqrt(a) : f_rndint(a));
                } else if (m == 0xFD) { // fscale
                    if (e0 || st_empty(s, 1)) {
                        underflow();
                        st_set(s, 0, f_indef());
                    } else
                        st_set(s, 0, f_scale(a, st_get(s, 1)));
                }
                break;
            case 2:
            case 3:
                if (reg <= 3) { // fcmov
                    bool hit = rflags_cond(reg) == (esc == 2);
                    if (e0 || ei) {
                        underflow();
                        st_set(s, 0, f_indef());
                    } else if (hit)
                        st_set(s, 0, b);
                } else if (esc == 2) { // fucompp
                    F b1 = st_get(s, 1);
                    if (e0 || st_empty(s, 1)) {
                        underflow();
                        set_cc(s, 3);
                    } else
                        set_cc(s, f_cmp(a, b1, true));
                    st_pop(s);
                    pop = true;
                } else if (m == 0xE2) { // fnclex
                    st.fsw &= ~(0x7F | FE_ES | FB);
                } else if (m == 0xE3) { // fninit
                    x87_fninit(s);
                } else { // fucomi, fcomi
                    u32 r = 3;
                    if (e0 || ei)
                        underflow();
                    else
                        r = f_cmp(a, b, reg == 5);
                    set_rflags_cmp(r);
                }
                break;
            case 4: // DC
            case 6: // DE
                if (esc == 6 && m == 0xD9) { // fcompp
                    F b1 = st_get(s, 1);
                    if (e0 || st_empty(s, 1)) {
                        underflow();
                        set_cc(s, 3);
                    } else
                        set_cc(s, f_cmp(a, b1, false));
                    st_pop(s);
                    pop = true;
                    break;
                }
                if (e0 || ei) {
                    underflow();
                    st_set(s, rm, f_indef());
                } else
                    st_set(s, rm, arith(reg >= 4 ? reg ^ 1 : reg, b, a));
                pop = esc == 6;
                break;
            case 5: // DD
                if (reg == 0) { // ffree
                    st.tags &= ~(1u << st_phys(s, rm));
                } else if (reg == 2 || reg == 3) { // fst, fstp st(i)
                    if (e0) {
                        underflow();
                        a = f_indef();
                    }
                    st_set(s, rm, a);
                    pop = reg == 3;
                } else { // fucom, fucomp
                    if (e0 || ei) {
                        underflow();
                        set_cc(s, 3);
                    } else
                        set_cc(s, f_cmp(a, b, true));
                    pop = reg == 5;
                }
                break;
            default: // DF
                if (m == 0xE0) { // fnstsw ax
                    c->x[R_S0] = st.fsw | st.top << 11;
                } else { // fucomip, fcomip
                    u32 r = 3;
                    if (e0 || ei)
                        underflow();
                    else
                        r = f_cmp(a, b, reg == 5);
                    set_rflags_cmp(r);
                    pop = true;
                }
                break;
        }
    }
    if (pop)
        st_pop(s);
    if (!control) {
        st.fsw = (st.fsw & (c1_kept ? ~0u : ~(u32)FC1)) | xfl;
        if (st.fsw & ~c->fcw & 0x3F)
            st.fsw |= FE_ES | FB;
    }
    if (store) {
        c->x[R_S0] = out;
        c->x[R_S1] = out_hi;
        c->x[R_S3] = st.top | st.tags << 8 | (u64)st.fsw << 16;
    } else {
        c->fp_top = (u8)st.top;
        c->fp_tags = (u8)st.tags;
        c->fsw = (u16)st.fsw;
    }
    return !mem && op != 0xDFE0 && !(st.fsw & FE_ES);
}

static void x87_op(void) {
    x87_flush_fast_cache();
    while (x87_one()) {
        if (c->stop_requested || c->stepping || c->irq_shadow_rip != ~0ULL || !in_code_cache(c->elr, 16))
            break;
        const u32 *next = (const u32 *)c->elr;
        if (next[0] != (0xD4000001u | (u32)SVC_X87 << 5) || (next[1] & 0xFF) < 0xC0 || (next[1] & 0xFFFF) == 0xFFFF)
            break;
        c->elr += 4;
    }
    x87_fast_sync();
}

// XSAVE/XRSTOR frequently target the same page on context switches. Cache
// the translation per CPU. Checking the walk also covers updates by the
// host and Chimera's lock-free PT writers, including clearing A or D.
typedef struct {
    Walk walk;
    u64 va_page, cr3;
    u32 flags;
} XsaveTranslation;
static XsaveTranslation xsave_translation[MAX_VCPUS];

static u8 *xsave_direct(u64 va, bool save) {
    if (me->retain_n || (va & 0xfff) + 832 > 4096)
        return 0;
    XsaveTranslation *t = &xsave_translation[cpu_index()];
    u64 page = va & ~0xfffULL;
    u32 user = c->cpl == 3 ? 4u : 0u;
    u32 flags = user | ((c->cr0 & (1u << 16)) ? 8u : 0u) | (is_legacy32() ? (is_pae32() ? 1u : 2u) : 0u);
    if (!t->walk.ok || t->va_page != page || t->cr3 != c->cr3 || t->flags != flags ||
        (save && !(t->walk.write && t->walk.dirty)) || !walk_still_valid(&t->walk)) {
        t->walk = x86_walk(c->cr3, page, user | (save ? 2u : 0u), true);
        if (!t->walk.ok)
            return 0;
        t->va_page = page;
        t->cr3 = c->cr3;
        t->flags = flags;
    }
    u64 gpa = t->walk.gpa;
    if (!is_ram(gpa) || is_direct(gpa) ||
        (save && (__atomic_load_n(&page_info[gpa >> 12], __ATOMIC_ACQUIRE) & (PI_CODE | PI_PT))))
        return 0;
    return (u8 *)RAM(gpa + (va & 0xfff));
}

static inline bool fx_read(const u8 *direct, u64 va, u32 off, void *dst, u32 len) {
    if (!direct)
        return guest_read(va + off, dst, len, c->cpl == 3 ? 4 : 0);
    memcpy(dst, direct + off, len);
    return true;
}

static inline bool fx_write(u8 *direct, u64 va, u32 off, const void *src, u32 len) {
    if (!direct)
        return fp_area_write(va + off, src, len);
    memcpy(direct + off, src, len);
    return true;
}

// fxsave and fxrstor, in 64-bit (REX.W, x22 set) or 32-bit format. Leaves bytes 416 up alone, as the CPU does: software
// may keep its own there.
static void do_fx(bool save) {
    u8 *area = me->fx_area;
    u64 va = c->x[R_S0], here = rip_here(c->elr - 4);
    bool wide = (c->x[R_S2] & 1) != 0;
    bool is_xsave = (c->x[R_S2] & 2) != 0;
    if (is_xsave && !(c->cr4 & (1ULL << 18))) { // CR4.OSXSAVE required (#UD has priority over #NM)
        deliver(6, 0, false, here, false);
        return;
    }
    if (c->cr0 & (is_xsave ? 8ULL : 0xCULL)) { // XSAVE/XRSTOR trap #NM on CR0.TS only (CR0.EM does not fault)
        c->stat_nm++;
        deliver(7, 0, false, here, false);
        return;
    }
    if (save && (!is_xsave || (c->x[0] & 1)))
        x87_flush_fast_cache();
    if ((c->hybrid && !is_xsave && !(c->cr4 & 0x200)) || (c->efer & (1ULL << 14)))
        stop(STOP_FALLBACK, here, FB_FX, 0, 0); // what these leave out then is QEMU's to decide
    u64 rfbm = is_xsave ? (((c->x[2] << 32) | (u32)c->x[0]) & c->xcr0) : 3ULL;
    if (rfbm & ~7ULL)
        stop(c->hybrid ? STOP_FALLBACK : STOP_UNSUPPORTED, here, c->hybrid ? FB_FX : 12, va, 0);
    u32 vec_len = c->compat ? 128u : 256u;
    u8 *direct = is_xsave ? xsave_direct(va, save) : 0;
    if (save) {
        u8 hdr[64];
        u64 xstate_bv = 0;
        if (is_xsave) {
            if (!fx_read(direct, va, 512, hdr, 8))
                stop(c->hybrid ? STOP_FALLBACK : STOP_UNSUPPORTED, here, c->hybrid ? FB_FX : 12, va, 0);
            xstate_bv = get32(hdr) | ((u64)get32(hdr + 4) << 32);
        }
        if (rfbm & 7) {
            memset(area, 0, 416);
            put16(area, c->fcw);
            put16(area + 2, c->fsw | (u32)(c->fp_top & 7) << 11);
            area[4] = c->fp_tags;
            put16(area + 6, c->fop);
            put32(area + 8, (u32)c->fip);
            put32(area + 16, (u32)c->fdp);
            if (wide) {
                put32(area + 12, (u32)(c->fip >> 32));
                put32(area + 20, (u32)(c->fdp >> 32));
            } else {
                put16(area + 12, c->fcs);
                put16(area + 20, c->fds);
            }
            put32(area + 24, mxcsr_read());
            put32(area + 28, 0xFFFF);
            for (u32 i = 0; i < 8; i++) {
                u32 p = (c->fp_top + i) & 7;
                u8 *r = area + 32 + i * 16;
                put32(r, (u32)c->mm[p]);
                put32(r + 4, (u32)(c->mm[p] >> 32));
                put16(r + 8, c->fp_exp[p]);
            }
            if (rfbm & 2)
                mon_fp_save(area + 160);
            if ((rfbm & 3) == 3) {
                if (!fx_write(direct, va, 0, area, 160 + vec_len))
                    stop(c->hybrid ? STOP_FALLBACK : STOP_UNSUPPORTED, here, c->hybrid ? FB_FX : 12, va, 0);
            } else {
                if (rfbm & 1) {
                    if (!fx_write(direct, va, 0, area, 24) || !fx_write(direct, va, 32, area + 32, 128))
                        stop(c->hybrid ? STOP_FALLBACK : STOP_UNSUPPORTED, here, c->hybrid ? FB_FX : 12, va, 0);
                }
                if (((rfbm & 6) && !fx_write(direct, va, 24, area + 24, 8)) ||
                    ((rfbm & 2) && !fx_write(direct, va, 160, area + 160, vec_len)))
                    stop(c->hybrid ? STOP_FALLBACK : STOP_UNSUPPORTED, here, c->hybrid ? FB_FX : 12, va, 0);
            }
        }
        if (is_xsave) {
            if ((rfbm & 4) && !fx_write(direct, va, 576, c->ymm_hi, vec_len))
                stop(c->hybrid ? STOP_FALLBACK : STOP_UNSUPPORTED, here, c->hybrid ? FB_FX : 12, va, 0);
            xstate_bv = (xstate_bv & ~rfbm) | (rfbm & 7);
            put32(hdr, (u32)xstate_bv);
            put32(hdr + 4, (u32)(xstate_bv >> 32));
            if (!fx_write(direct, va, 512, hdr, 8))
                stop(c->hybrid ? STOP_FALLBACK : STOP_UNSUPPORTED, here, c->hybrid ? FB_FX : 12, va, 0);
        }
        return;
    }
    u64 xstate_bv = 3ULL;
    if (is_xsave) {
        u8 hdr[64];
        if (!fx_read(direct, va, 512, hdr, sizeof(hdr)))
            stop(c->hybrid ? STOP_FALLBACK : STOP_UNSUPPORTED, here, c->hybrid ? FB_FX : 12, va, 0);
        u64 raw_bv = get32(hdr) | ((u64)get32(hdr + 4) << 32);
        u32 reserved = 0;
        for (u32 i = 8; i < sizeof(hdr); i += 4)
            reserved |= get32(hdr + i);
        if (reserved || (raw_bv & ~c->xcr0)) {
            x86_gp0();
            return;
        }
        xstate_bv = raw_bv & c->xcr0;
    }
    // No register state is committed until all component reads succeed.
    if ((((rfbm & xstate_bv & 3) || (rfbm & 6)) && !fx_read(direct, va, 0, area, 160 + vec_len)) ||
        ((rfbm & xstate_bv & 4) && !fx_read(direct, va, 576, area + 576, vec_len)))
        stop(c->hybrid ? STOP_FALLBACK : STOP_UNSUPPORTED, here, c->hybrid ? FB_FX : 12, va, 0);
    u32 mx = mxcsr_read();
    if (rfbm & 6) {
        mx = get32(area + 24);
        if (mx & 0xFFFF0000u) {
            x86_gp0();
            return;
        }
        if ((mx & 0x1F80) != 0x1F80) // unmasked SSE exceptions cannot trap here
            stop(c->hybrid ? STOP_FALLBACK : STOP_UNSUPPORTED, here, c->hybrid ? FB_FX : 14, mx, 0);
    }
    if (rfbm & 1) {
        c->fp_d_valid = 0;
        if (xstate_bv & 1) {
            u32 sw = get16(area + 2);
            c->fcw = (u16)get16(area);
            c->fsw = (u16)(sw & ~0x3800u);
            c->fp_top = sw >> 11 & 7;
            c->fp_tags = area[4];
            c->fop = get16(area + 6) & 0x7FF;
            c->fip = get32(area + 8);
            c->fdp = get32(area + 16);
            if (wide) {
                c->fip |= (u64)get32(area + 12) << 32;
                c->fdp |= (u64)get32(area + 20) << 32;
            } else {
                c->fcs = (u16)get16(area + 12);
                c->fds = (u16)get16(area + 20);
            }
            for (u32 i = 0; i < 8; i++) {
                u32 p = (c->fp_top + i) & 7;
                const u8 *r = area + 32 + i * 16;
                c->mm[p] = get32(r) | (u64)get32(r + 4) << 32;
                c->fp_exp[p] = (u16)get16(r + 8);
            }
        } else {
            c->fcw = 0x37F;
            c->fsw = 0;
            c->fp_top = 0;
            c->fp_tags = 0;
            c->fop = 0;
            c->fip = 0;
            c->fdp = 0;
            c->fcs = 0;
            c->fds = 0;
            memset(c->mm, 0, sizeof(c->mm));
            memset(c->fp_exp, 0, sizeof(c->fp_exp));
        }
        if (c->mon_fp_mode & MON_FP_RES_X87)
            c->mon_fp_mode |= MON_FP_RELOAD_X87;
    }
    if (rfbm & 2) {
        if (!(xstate_bv & 2))
            memset(area + 160, 0, 256);
        if (me->wow64_xmm_saved && (wide || !c->compat))
            mon_x87_leave_resident();
        if (c->compat)
            mon_fp_restore_low8(area + 160);
        else
            mon_fp_restore(area + 160);
    }
    if (is_xsave && (rfbm & 4)) {
        if (xstate_bv & 4)
            memcpy(c->ymm_hi, area + 576, vec_len);
        else
            memset(c->ymm_hi, 0, vec_len);
        c->avx_active = (xstate_bv & 4) || (c->compat && mon_ymm_hi_nonzero());
    }
    if (rfbm & 6)
        mxcsr_apply(mx);
    x87_fast_sync();
}
