#!/usr/bin/env python3
"""Verify Monitor/x87_trans.h and x87_sincos_q127 against a 150-digit Decimal reference."""
from decimal import Decimal, getcontext
from pathlib import Path
import random
import subprocess
import sys
import tempfile

getcontext().prec = 150
HERE = Path(__file__).resolve().parent


def arctan_inv(n):
    x = Decimal(1) / n
    x2, term, total, k = x * x, x, Decimal(0), 0
    while abs(term) > Decimal(10) ** -148:
        total += term / (2 * k + 1) if k % 2 == 0 else -term / (2 * k + 1)
        term *= x2
        k += 1
    return total


PI = 16 * arctan_inv(5) - 4 * arctan_inv(239)
LN2 = Decimal(2).ln()


def sin_cos(x):
    k = int((x / (PI / 2)).to_integral_value())
    r = x - k * (PI / 2)
    s, c, term, n = Decimal(0), Decimal(0), Decimal(1), 0
    while abs(term) > Decimal(10) ** -148 or n < 4:
        if n % 4 == 0:
            c += term
        elif n % 4 == 1:
            s += term
        elif n % 4 == 2:
            c -= term
        else:
            s -= term
        n += 1
        term = term * r / n
    return [(s, c), (c, -s), (-s, -c), (-c, s)][k % 4]


def atan_ref(y, x):
    swapped = y > x
    t = (x / y) if swapped else (y / x)
    k = 0
    while t > Decimal("0.125"):
        t = t / (Decimal(1) + (Decimal(1) + t * t).sqrt())
        k += 1
    t2, term, tot, n = t * t, t, Decimal(0), 0
    while abs(term) > Decimal(10) ** -148:
        tot += term / (2 * n + 1) if n % 2 == 0 else -term / (2 * n + 1)
        term *= t2
        n += 1
    ang = tot * (Decimal(2) ** k)
    if swapped:
        ang = PI / 2 - ang
    return ang


def dec_val(m, e):
    return Decimal(m) * (Decimal(2) ** (e - 63))


def dec_from_q127_exp(neg, e, hi, lo):
    mag = (Decimal(int(hi + lo, 16)) / (Decimal(2) ** 127)) * (Decimal(2) ** e)
    return -mag if neg else mag


def main():
    rng = random.Random(20261208)
    lines_in = []
    meta = []

    # 1. fsincos & fptan
    for _ in range(1500):
        e = rng.randint(-32, 29)
        m = rng.getrandbits(63) | (1 << 63)
        lines_in.append(f"sincos {m:x} {e}\n")
        meta.append(("sincos", m, e))
        lines_in.append(f"tan {m:x} {e}\n")
        meta.append(("tan", m, e))

    # 2. fpatan (spanning swapped, xneg, tiny ratios, equal exponents, 1.0)
    atan_cases = [
        (1 << 63, 0, 1 << 63, 0, 0),
        (1 << 63, 0, 1 << 63, 0, 1),
        (1 << 63, -80, 1 << 63, 0, 0),
        (1 << 63, 0, 1 << 63, -80, 0),
        (1 << 63, -40, (1 << 63) + 123, 0, 1),
    ]
    for _ in range(1500):
        ey = rng.randint(-100, 100)
        ex = ey + rng.randint(-75, 75)
        my = rng.getrandbits(63) | (1 << 63)
        mx = rng.getrandbits(63) | (1 << 63)
        xneg = rng.randint(0, 1)
        atan_cases.append((my, ey, mx, ex, xneg))
    for my, ey, mx, ex, xneg in atan_cases:
        lines_in.append(f"atan2 {my:x} {ey} {mx:x} {ex} {xneg}\n")
        meta.append(("atan2", my, ey, mx, ex, xneg))

    # 3. fyl2x (log2 core)
    log2_cases = [
        ((1 << 63) + 1, 0),
        ((1 << 64) - 1, -1),
        (1 << 63, 5),
        (1 << 63, -12),
        ((1 << 63) + (1 << 62), 0),
        ((1 << 63) + (1 << 59), -1),
    ]
    for _ in range(1500):
        e = rng.randint(-1000, 1000)
        m = rng.getrandbits(63) | (1 << 63)
        if e == 0 and m == (1 << 63):
            m |= 1
        log2_cases.append((m, e))
    for m, e in log2_cases:
        lines_in.append(f"log2 {m:x} {e}\n")
        meta.append(("log2", m, e))

    # 4. fyl2xp1
    lp1_cases = [
        (1 << 63, -63, 0),
        (1 << 63, -63, 1),
        (1 << 63, -5, 0),
        (1 << 63, -5, 1),
        (0x95f619980c4336f7, -2, 0),
        (0x95f619980c4336f7, -2, 1),
    ]
    for _ in range(1500):
        e = rng.randint(-100, -2)
        m = rng.getrandbits(63) | (1 << 63)
        if e == -2 and m > 0x95f619980c4336f7:
            m = rng.randrange(1 << 63, 0x95f619980c4336f8)
        xneg = rng.randint(0, 1)
        lp1_cases.append((m, e, xneg))
    for m, e, xneg in lp1_cases:
        lines_in.append(f"log2p1 {m:x} {e} {xneg}\n")
        meta.append(("log2p1", m, e, xneg))

    # 5. f2xm1
    f2_cases = [
        (1 << 63, -63, 0),
        (1 << 63, -63, 1),
        (1 << 63, -1, 0),
        (1 << 63, -1, 1),
        ((1 << 64) - 1, -1, 0),
        ((1 << 64) - 1, -1, 1),
    ]
    for _ in range(1500):
        e = rng.randint(-100, -1)
        m = rng.getrandbits(63) | (1 << 63)
        xneg = rng.randint(0, 1)
        f2_cases.append((m, e, xneg))
    for m, e, xneg in f2_cases:
        lines_in.append(f"f2xm1 {m:x} {e} {xneg}\n")
        meta.append(("f2xm1", m, e, xneg))

    with tempfile.TemporaryDirectory() as scratch:
        exe = Path(scratch) / "trans"
        subprocess.run(
            ["xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror", str(HERE / "test-x87-trans.c"), "-o", str(exe)],
            check=True,
        )
        out = subprocess.run([str(exe)], input="".join(lines_in), capture_output=True, text=True, check=True).stdout.splitlines()
    assert len(out) == len(meta), (len(out), len(meta))

    limit = Decimal(2) ** -108
    worst_rel = {}
    checked = {}
    declined = 0
    for item, line in zip(meta, out):
        op = item[0]
        if line == "fallback":
            declined += 1
            continue
        if op == "sincos":
            _, m, e = item
            _, sn, shi, slo, cn, chi, clo = line.split()
            gs = Decimal(int(shi + slo, 16)) / (Decimal(2) ** 127)
            if sn == "1": gs = -gs
            gc = Decimal(int(chi + clo, 16)) / (Decimal(2) ** 127)
            if cn == "1": gc = -gc
            ws, wc = sin_cos(dec_val(m, e))
            err = max(abs(gs - ws), abs(gc - wc))
            assert err < limit, (op, hex(m), e, float(err))
            worst_rel[op] = max(worst_rel.get(op, Decimal(0)), err)
            checked[op] = checked.get(op, 0) + 1
            continue
        _, neg_s, eo_s, hi, lo = line.split()
        got = dec_from_q127_exp(neg_s == "1", int(eo_s), hi, lo)
        if op == "tan":
            _, m, e = item
            s, c = sin_cos(dec_val(m, e))
            want = s / c
        elif op == "atan2":
            _, my, ey, mx, ex, xneg = item
            want = atan_ref(dec_val(my, ey), dec_val(mx, ex))
            if xneg:
                want = PI - want
        elif op == "log2":
            _, m, e = item
            want = dec_val(m, e).ln() / LN2
        elif op == "log2p1":
            _, m, e, xneg = item
            x = dec_val(m, e)
            if xneg: x = -x
            want = (Decimal(1) + x).ln() / LN2
        elif op == "f2xm1":
            _, m, e, xneg = item
            x = dec_val(m, e)
            if xneg: x = -x
            want = (x * LN2).exp() - Decimal(1)
        rel = abs(got - want) / abs(want)
        # fptan comes from fixed-point Q1.127 sin/cos, so near k*pi (|sin|>=2^-50) or small x (2^-32),
        # its angle-equivalent error |got - want| / (1 + want^2) is < 2^-108 and rel error < 2^-74.
        eff = (abs(got - want) / (Decimal(1) + want * want)) if op == "tan" else rel
        assert eff < limit and rel < Decimal(2) ** -74, (op, item[1:], float(rel), str(got)[:40], str(want)[:40])
        worst_rel[op] = max(worst_rel.get(op, Decimal(0)), rel)
        checked[op] = checked.get(op, 0) + 1

    import math
    for op in sorted(checked):
        w = worst_rel[op]
        bits = math.log2(float(w)) if w > 0 else -999.0
        print(f"x87 {op:7s}: {checked[op]:4d} checked, worst rel error 2^{bits:.1f}")
    print(f"fallback cases: {declined}")


if __name__ == "__main__":
    sys.exit(main())
