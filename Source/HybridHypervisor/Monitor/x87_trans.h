// 128-bit fixed-point transcendentals for the monitor (fptan, fpatan, fyl2x, fyl2xp1, f2xm1):
// integer-only (-mgeneral-regs-only, no __udivti3), accurate well below 2^-108 before rounding to 64 bits.
// Shared between Monitor/x87.c and Tests/test-x87-trans.c.
#ifndef X87_TRANS_H
#define X87_TRANS_H
#include "x87_trig.h"

#define TRANS_ONE   ((trig_u128)1 << 127)
#define TRANS_PIO2_Q126 (((trig_u128)0x6487ed5110b4611aULL << 64) | 0x62633145c06e0e69ULL)
#define TRANS_PI_Q126   (((trig_u128)0xc90fdaa22168c234ULL << 64) | 0xc4c6628b80dc1cd1ULL)
#define TRANS_LN2   (((trig_u128)0x58b90bfbe8e7bcd5ULL << 64) | 0xe4f1d9cc01f97b58ULL)
#define TRANS_LOG2E (((trig_u128)0xb8aa3b295c17f0bbULL << 64) | 0xbe87fed0691d3e89ULL)

static const trig_u128 trans_atan_anchor[9] = {
    [0] = ((trig_u128)0x0000000000000000ULL << 64) | 0x0000000000000000ULL,
    [1] = ((trig_u128)0x0feadd4d5617b6e3ULL << 64) | 0x2c897989f3e888efULL,
    [2] = ((trig_u128)0x1f5b75f92c80dd62ULL << 64) | 0xadb8f3debef442fdULL,
    [3] = ((trig_u128)0x2dec3283c9bde11cULL << 64) | 0xe2a8c848b73f9121ULL,
    [4] = ((trig_u128)0x3b58ce0ac3769ed1ULL << 64) | 0x5bf9117b2f0ea341ULL,
    [5] = ((trig_u128)0x47802eaf7bfacfcdULL << 64) | 0xae41af0b32e21ba4ULL,
    [6] = ((trig_u128)0x525e3e8c9a7b8492ULL << 64) | 0x0cd43f9522bed64fULL,
    [7] = ((trig_u128)0x5c029f15e118cf39ULL << 64) | 0xe596d2a90852221fULL,
    [8] = ((trig_u128)0x6487ed5110b4611aULL << 64) | 0x62633145c06e0e69ULL,
};

static const trig_u128 trans_inv_odd[15] = {
    [0] = ((trig_u128)0x8000000000000000ULL << 64) | 0x0000000000000000ULL,
    [1] = ((trig_u128)0x2aaaaaaaaaaaaaaaULL << 64) | 0xaaaaaaaaaaaaaaabULL,
    [2] = ((trig_u128)0x1999999999999999ULL << 64) | 0x999999999999999aULL,
    [3] = ((trig_u128)0x1249249249249249ULL << 64) | 0x2492492492492492ULL,
    [4] = ((trig_u128)0x0e38e38e38e38e38ULL << 64) | 0xe38e38e38e38e38eULL,
    [5] = ((trig_u128)0x0ba2e8ba2e8ba2e8ULL << 64) | 0xba2e8ba2e8ba2e8cULL,
    [6] = ((trig_u128)0x09d89d89d89d89d8ULL << 64) | 0x9d89d89d89d89d8aULL,
    [7] = ((trig_u128)0x0888888888888888ULL << 64) | 0x8888888888888889ULL,
    [8] = ((trig_u128)0x0787878787878787ULL << 64) | 0x8787878787878788ULL,
    [9] = ((trig_u128)0x06bca1af286bca1aULL << 64) | 0xf286bca1af286bcaULL,
    [10] = ((trig_u128)0x0618618618618618ULL << 64) | 0x6186186186186186ULL,
    [11] = ((trig_u128)0x0590b21642c8590bULL << 64) | 0x21642c8590b21643ULL,
    [12] = ((trig_u128)0x051eb851eb851eb8ULL << 64) | 0x51eb851eb851eb85ULL,
    [13] = ((trig_u128)0x04bda12f684bda12ULL << 64) | 0xf684bda12f684bdaULL,
    [14] = ((trig_u128)0x0469ee58469ee584ULL << 64) | 0x69ee58469ee5846aULL,
};

static const trig_u128 trans_log2_anchor[17] = {
    [0] = ((trig_u128)0x0000000000000000ULL << 64) | 0x0000000000000000ULL,
    [1] = ((trig_u128)0x0b31fb7d64898b3eULL << 64) | 0x6629c130a22bad62ULL,
    [2] = ((trig_u128)0x15c01a39fbd6879fULL << 64) | 0xa00b120a068badd1ULL,
    [3] = ((trig_u128)0x1fbc16b902680a23ULL << 64) | 0xa8d998a784ef35f2ULL,
    [4] = ((trig_u128)0x2934f0979a3715fcULL << 64) | 0x9257edfe9b5fb69aULL,
    [5] = ((trig_u128)0x323775123e2e1169ULL << 64) | 0x656a0ad70d38ab0cULL,
    [6] = ((trig_u128)0x3acea7c065d41dfcULL << 64) | 0x7d7c3320aaaa6b60ULL,
    [7] = ((trig_u128)0x4304140358ea9962ULL << 64) | 0x095d4a6d89778554ULL,
    [8] = ((trig_u128)0x4ae00d1cfdeb43cfULL << 64) | 0xd00589050345d6e9ULL,
    [9] = ((trig_u128)0x5269e12f346e2bf9ULL << 64) | 0x24afdbfd36bf6d33ULL,
    [10] = ((trig_u128)0x59a802391e232f34ULL << 64) | 0xbb6d0e4394c1a88fULL,
    [11] = ((trig_u128)0x60a02756f9c1cb6fULL << 64) | 0x70109b0f09d184baULL,
    [12] = ((trig_u128)0x675767f54042cd99ULL << 64) | 0x956481d209f2d424ULL,
    [13] = ((trig_u128)0x6dd2523d54cb692dULL << 64) | 0x2dc50cd8e31bb390ULL,
    [14] = ((trig_u128)0x7414fdb4982259ccULL << 64) | 0x625d77039ea58d82ULL,
    [15] = ((trig_u128)0x7a231acd89a9caa8ULL << 64) | 0x868f1fc07de38a2aULL,
    [16] = ((trig_u128)0x8000000000000000ULL << 64) | 0x0000000000000000ULL,
};

static inline int trans_clz128(trig_u128 x) {
    uint64_t hi = (uint64_t)(x >> 64);
    return hi ? __builtin_clzll(hi) : 64 + __builtin_clzll((uint64_t)x);
}

static inline void trans_norm128(trig_u128 *m, int *e) {
    int s = trans_clz128(*m);
    *m <<= s;
    *e -= s;
}

// Normalized product of two already-top-bit-set Q1.127 mantissas.
static inline trig_u128 trans_mul_norm(trig_u128 a, trig_u128 b, int *exp_adj) {
    uint64_t a1 = (uint64_t)(a >> 64), a0 = (uint64_t)a;
    uint64_t b1 = (uint64_t)(b >> 64), b0 = (uint64_t)b;
    trig_u128 lo = (trig_u128)a0 * b0;
    trig_u128 m1 = (trig_u128)a1 * b0, m2 = (trig_u128)a0 * b1;
    trig_u128 hi = (trig_u128)a1 * b1;
    trig_u128 mid = (lo >> 64) + (uint64_t)m1 + (uint64_t)m2;
    trig_u128 p = hi + (m1 >> 64) + (m2 >> 64) + (mid >> 64); // [2^126, 2^128)
    int adj = 1;
    if (!(p >> 127)) {
        p = (p << 1) | ((uint64_t)mid >> 63);
        adj = 0;
    }
    *exp_adj = adj;
    return p;
}

// 1 / d in Q1.127 for normalized d in [2^127, 2^128) (value in [1, 2)). Uses 64-bit divide + 3 Newton steps;
// never emits __udivti3.
static inline trig_u128 trans_recip_q127(trig_u128 d) {
    if (d == TRANS_ONE)
        return TRANS_ONE;
    uint64_t d32 = (uint64_t)(d >> 96) + 1; // in [2^31+1, 2^32], strictly >= d/2^96
    uint64_t r31 = ((1ULL << 62) - 1) / d32; // strictly <= 1/d in Q1.31
    trig_u128 r = (trig_u128)r31 << 96;
    for (int i = 0; i < 3; i++) {
        trig_u128 dr = trig_mul(d, r);
        trig_u128 two_minus_dr = (trig_u128)0 - dr; // 2.0 - D*r in Q1.127 mod 2^128
        r = trig_mul(r, two_minus_dr);
    }
    return r;
}

// Normalized division: num / den; returns normalized Q1.127 mag and unbiased exponent delta relative to clz-shifted inputs.
static inline trig_u128 trans_div_norm(trig_u128 num, trig_u128 den, int *exp_adj) {
    int sn = trans_clz128(num), sd = trans_clz128(den);
    num <<= sn;
    den <<= sd;
    int e = sd - sn;
    if (den == TRANS_ONE) {
        *exp_adj = e;
        return num;
    }
    trig_u128 r = trans_recip_q127(den);
    int sr = trans_clz128(r);
    int madj = 0;
    trig_u128 q = trans_mul_norm(num, r << sr, &madj);
    *exp_adj = e - sr + madj;
    return q;
}

static inline trig_u128 trans_atan_poly_q127(trig_u128 u) {
    trig_u128 u2 = trig_mul(u, u);
    // Reverse Horner in pairs so all intermediates remain small positive:
    // sum_{k=0..7} (-1)^k * u^(2k) / (2k+1) in Q1.127 (<= 1.0)
    trig_u128 acc = trans_inv_odd[14];
    for (int k = 12; k >= 0; k -= 2)
        acc = trans_inv_odd[k] - trig_mul(u2, trans_inv_odd[k + 1] - trig_mul(u2, acc));
    return acc;
}

static inline trig_u128 trans_atan_small(trig_u128 u) {
    return trig_mul(u, trans_atan_poly_q127(u));
}

// Series for 2 * atanh(w) / ln(2) in Q1.127, where w = mag_w * 2^ew in [0, 1/32], mag_w normalized in bit 127.
// Returns magnitude normalized in bit 127 and unbiased exponent *exp_out.
static inline void trans_log2_tanh_series(trig_u128 mag_w, int ew, trig_u128 *out_mag, int *out_exp) {
    // Since w <= 2^-5, let w_q127 = mag_w >> (-ew); then w^2 <= 2^-10 -> 10 odd terms reach 2^-130+.
    trig_u128 w = (-ew < 128) ? (mag_w >> (-ew)) : 0;
    trig_u128 w2 = trig_mul(w, w);
    trig_u128 s = trans_inv_odd[9];
    for (int k = 8; k >= 0; k--)
        s = trans_inv_odd[k] + trig_mul(w2, s);
    // Total factor = 2 * w * s * LOG2E. Compute mag = mag_w * s * LOG2E normalized!
    int adj1 = 0, adj2 = 0;
    trig_u128 p = trans_mul_norm(mag_w, s, &adj1); // mag_w * s
    p = trans_mul_norm(p, TRANS_LOG2E, &adj2);     // * LOG2E
    *out_mag = p;
    *out_exp = ew + 1 + adj1 + adj2;               // * 2
}

// fptan: x = m * 2^(e - 63), normal m >= 2^63, 2^-32 <= x < 2^30. Returns normalized *mag, unbiased *exp_out, *neg.
static inline bool x87_fptan_q127(uint64_t m, int e, trig_u128 *mag, int *exp_out, bool *neg) {
    trig_u128 sm, cm;
    bool sn, cn;
    if (!x87_sincos_q127(m, e, &sm, &sn, &cm, &cn))
        return false;
    // If |cos(x)| < 2^-50 (near odd multiple of pi/2), hand to TCG.
    if (!(cm >> 78))
        return false;
    int adj = 0;
    *mag = trans_div_norm(sm, cm, &adj);
    *exp_out = adj;
    *neg = sn ^ cn;
    return true;
}

// fpatan: returns |atan2(y, x)| normalized in bit 127 + unbiased *exp_out (sign is yneg).
// Both inputs finite, normal, nonzero (m >= 2^63).
static inline bool x87_fpatan_q126(uint64_t my, int ey, uint64_t mx, int ex, bool xneg,
                            trig_u128 *mag, int *exp_out) {
    bool swapped = (ey > ex) || (ey == ex && my > mx);
    uint64_t m_lo = swapped ? mx : my, m_hi = swapped ? my : mx;
    int ed = swapped ? (ex - ey) : (ey - ex); // <= 0
    if (ed < -66) {
        // t = min/max < 2^-66, so atan(t) agrees with t to > 132 bits.
        int adj = 0;
        trig_u128 t_norm = trans_div_norm((trig_u128)m_lo << 64, (trig_u128)m_hi << 64, &adj);
        if (!swapped && !xneg) {
            // Subtlety: atan(t) is strictly less than t, so round-to-nearest / toward zero differs by tiny -t^3/3.
            *mag = t_norm - 1;
            *exp_out = ed + adj;
            return true;
        }
        int sh = -(ed + adj) + 1; // Q2.126 shift relative to normalized Q1.127 (127 -> 126 = +1)
        trig_u128 t_q126 = (sh < 128) ? (t_norm >> sh) : 0;
        trig_u128 ang = swapped ? (TRANS_PIO2_Q126 - t_q126 - (t_q126 == 0)) : t_q126;
        if (xneg)
            ang = TRANS_PI_Q126 - ang;
        int e = 1; // bit 127 in Q2.126 corresponds to 2^1
        trans_norm128(&ang, &e);
        *mag = ang;
        *exp_out = e;
        return true;
    }
    int adj = 0;
    trig_u128 t_norm = trans_div_norm((trig_u128)m_lo << 64, (trig_u128)m_hi << 64, &adj);
    int et = ed + adj; // <= 0, and 0 < t <= 1
    trig_u128 t_q127 = (-et < 128) ? (t_norm >> (-et)) : 0; // in (0, 2^127]
    // Nearest anchor i/8 for i = 0..8
    unsigned idx = (unsigned)(((t_q127 >> 123) + 1) >> 1);
    if (idx > 8)
        idx = 8;
    if (idx == 0) {
        trig_u128 poly = trans_atan_poly_q127(t_q127); // <= 1.0
        int sp = trans_clz128(poly), madj = 0;
        trig_u128 atan_norm = trans_mul_norm(t_norm, poly << sp, &madj);
        int e_ang = et - sp + madj;
        if (!swapped && !xneg) {
            *mag = atan_norm;
            *exp_out = e_ang;
            return true;
        }
        int sh = 1 - e_ang;
        trig_u128 ang = (sh < 128) ? (atan_norm >> sh) : 0;
        if (swapped)
            ang = TRANS_PIO2_Q126 - ang;
        if (xneg)
            ang = TRANS_PI_Q126 - ang;
        int e = 1;
        trans_norm128(&ang, &e);
        *mag = ang;
        *exp_out = e;
        return true;
    }
    trig_u128 ci = (trig_u128)idx << 124; // i/8 in Q1.127 (idx=8 -> 2^127)
    bool uneg = t_q127 < ci;
    trig_u128 num = uneg ? (ci - t_q127) : (t_q127 - ci); // in [0, 1/16] in Q1.127
    // den = 1 + t * (idx/8) in Q1.127: note idx <= 8 and t <= 1, so t*ci <= 1, den in [1, 2], fits in Q2.126!
    trig_u128 den_q126 = ((trig_u128)1 << 126) + (t_q127 >> 4) * idx; // 1 + t*(i/8) in Q2.126, <= 2^127
    trig_u128 atan_q127;
    if (num == 0) {
        atan_q127 = trans_atan_anchor[idx];
    } else {
        int qadj = 0;
        trig_u128 q_norm = trans_div_norm(num, den_q126, &qadj);
        int eq = qadj - 1; // num in Q1.127, den in Q2.126 -> B - A = -1
        trig_u128 u = (-eq < 128) ? (q_norm >> (-eq)) : 0; // Q1.127
        trig_u128 du = trans_atan_small(u);
        atan_q127 = uneg ? (trans_atan_anchor[idx] - du) : (trans_atan_anchor[idx] + du);
    }
    trig_u128 ang = atan_q127 >> 1; // Q2.126
    if (swapped)
        ang = TRANS_PIO2_Q126 - ang;
    if (xneg)
        ang = TRANS_PI_Q126 - ang;
    int e = 1;
    trans_norm128(&ang, &e);
    *mag = ang;
    *exp_out = e;
    return true;
}

// Common core for log2(m * 2^(e - 127)) where m_q127 is normalized in [2^127, 2^128) (value in [1, 2)) and e_in is unbiased.
static inline bool x87_log2_u128(trig_u128 m_q127, int e_in, trig_u128 *mag, int *exp_out, bool *neg) {
    if (m_q127 == TRANS_ONE && e_in == 0)
        return false; // x == 1 -> caller handles exact +0
    // Nearest anchor k = 0..16 for c_k = 1 + k/16 in [1, 2]. Note k = 16 implies 1 + m_frac rounded to 2.
    uint64_t frac = (uint64_t)((m_q127 >> 64) - (1ULL << 63));
    unsigned k = (unsigned)((frac + (1ULL << 58)) >> 59); // 0..16
    // Represent c_k and m_q127 in Q2.126 so c_16 = 2.0 fits without overflow.
    trig_u128 m_q126 = m_q127 >> 1;
    trig_u128 c_q126 = (trig_u128)(16 + k) << 122; // (1 + k/16) * 2^126; k=16 -> 2^127
    bool dneg = m_q126 < c_q126;
    trig_u128 diff = dneg ? (c_q126 - m_q126) : (m_q126 - c_q126);
    trig_u128 sum = m_q126 + c_q126; // in [2, 4), bit 127 is 1 iff sum >= 2 (always true since m>=1, c>=1!)
    trig_u128 eps_mag = 0;
    int eps_exp = -200;
    if (diff != 0) {
        int dadj = 0;
        trig_u128 w_norm = trans_div_norm(diff, sum, &dadj);
        trans_log2_tanh_series(w_norm, dadj, &eps_mag, &eps_exp); // diff, sum both Q2.126
    }
    // Total log2 = e_in + trans_log2_anchor[k] + (dneg ? -eps : +eps)
    // Special near-zero cancellation cases: (e_in == 0 && k == 0) or (e_in == -1 && k == 16).
    if ((e_in == 0 && k == 0) || (e_in == -1 && k == 16)) {
        *mag = eps_mag;
        *exp_out = eps_exp;
        *neg = dneg;
        return true;
    }
    // Otherwise |e_in + log2(c_k)| >= 2^-5. Work in Q16.112 signed/unsigned magnitude!
    // Wait: |e_in| <= 16384 (< 2^14), so Q16.112 holds up to +/- 32768 with 112 fractional bits (>> 64 bits needed).
    // Even better: work in Q15.112 magnitude, since diff != 0 eps only needs alignment against |e_in + anchor|.
    int64_t base_q = (int64_t)e_in;
    // base = e_in + anchor[k] (0 <= anchor <= 1). Write base as signed mag in Q16.112:
    trig_u128 base_val;
    bool base_neg = base_q < 0;
    trig_u128 anch_112 = trans_log2_anchor[k] >> 15; // Q1.127 -> Q16.112
    if (!base_neg) {
        base_val = ((trig_u128)(uint64_t)base_q << 112) + anch_112;
    } else {
        base_val = ((trig_u128)(uint64_t)(-base_q) << 112) - anch_112;
    }
    int sh = 15 - eps_exp; // shift eps_mag (bit 127 -> bit 127 - sh; in Q16.112 bit 112 is 2^0, bit 127 is 2^15)
    trig_u128 eps_112 = (sh >= 0 && sh < 128) ? (eps_mag >> sh) : 0;
    bool res_neg;
    trig_u128 total;
    if (diff == 0) {
        total = base_val;
        res_neg = base_neg;
    } else if (base_neg == dneg) {
        total = base_val + eps_112;
        res_neg = base_neg;
    } else if (base_val >= eps_112) {
        total = base_val - eps_112;
        res_neg = base_neg;
    } else {
        total = eps_112 - base_val;
        res_neg = dneg;
    }
    int e = 15;
    trans_norm128(&total, &e);
    *mag = total;
    *exp_out = e;
    *neg = res_neg;
    return true;
}

static inline bool x87_log2_q127(uint64_t m, int e, trig_u128 *mag, int *exp_out, bool *neg) {
    if (!(m >> 63))
        return false;
    return x87_log2_u128((trig_u128)m << 64, e, mag, exp_out, neg);
}

// fyl2xp1 core: computes log2(1 + x) for finite normal 0 < |x| <= 1 - sqrt(2)/2 (< 0.29289, so e <= -2).
static inline bool x87_log2p1_q127(uint64_t m, int e, bool xneg, trig_u128 *mag, int *exp_out, bool *neg) {
    if (!(m >> 63) || e > -2)
        return false;
    if (e == -2 && m > 0x95f619980c4336f7ULL)
        return false; // exact 1 - sqrt(2)/2 = 0.2928932188134524... * 4 = 1.17157... -> 0x95f6...
    if (e < -5) {
        // |x| < 1/32 -> |w| = |x / (2 + x)| < 1/63, zero cancellation!
        // Represent |x| in bit 127 (m128) scaled to Q2.126 relative to 2.0: 2 in Q2.126 = 2^127.
        trig_u128 x_abs_q126 = ((trig_u128)m << 64) >> (1 - e); // |x| * 2^126
        trig_u128 two_plus_x = ((trig_u128)1 << 127) + (xneg ? -x_abs_q126 : x_abs_q126); // in (1.96, 2.04) * 2^126
        int dadj = 0;
        trig_u128 w_norm = trans_div_norm((trig_u128)m << 64, two_plus_x, &dadj);
        trans_log2_tanh_series(w_norm, e - 1 + dadj, mag, exp_out);
        *neg = xneg;
        return true;
    }
    // -5 <= e <= -2 (1/32 <= |x| <= 0.2929): 1 + x has at most 5 shifted bits of x, exact to 123+ bits!
    trig_u128 x_q126 = ((trig_u128)m << 64) >> (1 - e);
    trig_u128 one_p_x = ((trig_u128)1 << 126) + (xneg ? -x_q126 : x_q126); // in [0.707, 1.293] * 2^126
    int e1 = 1;
    trans_norm128(&one_p_x, &e1);
    return x87_log2_u128(one_p_x, e1, mag, exp_out, neg);
}

// f2xm1 core: computes |2^x - 1| for 0 < |x| < 1 (e <= -1). Sign of result equals xneg.
static inline bool x87_f2xm1_q127(uint64_t m, int e, bool xneg, trig_u128 *mag, int *exp_out) {
    if (!(m >> 63) || e >= 0)
        return false;
    // Factor out leading t = |x| * ln(2) so tiny |x| preserves all 127 mantissa bits.
    int t_adj = 0;
    trig_u128 t_norm = trans_mul_norm((trig_u128)m << 64, TRANS_LN2, &t_adj);
    int et = e + t_adj; // t = t_norm * 2^(et - 127), et <= -1, |t| < ln(2)
    trig_u128 t_q127 = (-et < 128) ? (t_norm >> (-et)) : 0; // < 0.69315 * 2^127
    trig_u128 h = trig_inv_fact[30];
    for (int n = 29; n >= 2; n--)
        h = trig_inv_fact[n] + trig_mul(t_q127, h);
    trig_u128 poly = TRANS_ONE + trig_mul(t_q127, h); // in [1.0, (e^ln2 - 1)/ln2 = 1.4427], Q1.127
    int p_adj = 0;
    trig_u128 E_norm = trans_mul_norm(t_norm, poly, &p_adj);
    int eE = et + p_adj; // e^|t| - 1 = 2^|x| - 1 > 0
    if (!xneg) {
        *mag = E_norm;
        *exp_out = eE;
        return true;
    }
    // 1 - 2^(-|x|) = E / (1 + E), where E <= 1 so 1 + E in (1, 2], fits cleanly in Q2.126!
    trig_u128 E_q126 = (-eE + 1 < 128) ? (E_norm >> (1 - eE)) : 0;
    trig_u128 den_q126 = ((trig_u128)1 << 126) + E_q126; // in [1, 2) * 2^126 -> bit 126 or 127 set
    int dadj = 0;
    *mag = trans_div_norm(E_norm, den_q126, &dadj);
    *exp_out = eE - 1 + dadj;
    return true;
}
#endif
