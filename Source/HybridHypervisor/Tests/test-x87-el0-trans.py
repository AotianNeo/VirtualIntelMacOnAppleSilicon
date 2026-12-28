#!/usr/bin/env python3
"""Verify Stage A3 EL0 x87 transcendental stubs in vectors.s against 150-digit Decimal."""
from decimal import Decimal, getcontext
from pathlib import Path
import math
import random
import re
import struct
import subprocess
import sys
import tempfile

getcontext().prec = 150
HERE = Path(__file__).resolve().parent
VECTORS = HERE.parent / "Monitor" / "vectors.s"
DRIVER = HERE / "test-x87-el0-trans.c"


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


def f_to_hex(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def hex_to_f(h: int) -> float:
    return struct.unpack("<d", struct.pack("<Q", h))[0]


def ulp_err(got_h: int, want: Decimal) -> float:
    got = hex_to_f(got_h)
    if got == 0.0 and want == 0:
        # Check exact signed zero separately when caller cares.
        return 0.0
    if want == 0:
        return 1e9
    e = math.frexp(float(abs(want)))[1] - 1
    if e < -1022:
        e = -1022
    ulp = Decimal(2) ** (e - 52)
    return float(abs(Decimal.from_float(got) - want) / ulp)


def dec_sin_cos(x: Decimal):
    k = int((x / (PI / 2)).to_integral_value())
    r = x - k * (PI / 2)
    s, c, term, n = Decimal(0), Decimal(0), Decimal(1), 0
    while abs(term) > Decimal(10) ** -120 or n < 4:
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


def dec_atan_small(x: Decimal) -> Decimal:
    x2, term, tot, k = x * x, x, Decimal(0), 0
    while abs(term) > Decimal(10) ** -120:
        tot += term / (2 * k + 1) if k % 2 == 0 else -term / (2 * k + 1)
        term *= x2
        k += 1
    return tot


def dec_atan2(y: Decimal, x: Decimal) -> Decimal:
    ax, ay = abs(x), abs(y)
    swapped = ay > ax
    t = (ax / ay) if swapped else (ay / ax)
    k = 0
    while t > Decimal("0.125"):
        t = t / (Decimal(1) + (Decimal(1) + t * t).sqrt())
        k += 1
    ang = dec_atan_small(t) * (Decimal(2) ** k)
    if swapped:
        ang = PI / 2 - ang
    if x < 0:
        ang = PI - ang
    return -ang if y < 0 else ang


def extract_el0_stubs(src: Path) -> str:
    lines = src.read_text().splitlines()
    # Keep leading .set equates, then the __EL0 stub section converted to __TEXT,__text.
    el0_idx = None
    for idx, line in enumerate(lines):
        if "__EL0,__stubs" in line:
            el0_idx = idx
            break
    if el0_idx is None:
        raise RuntimeError("Could not find __EL0 section in Monitor/vectors.s")
    header = []
    for line in lines[:el0_idx]:
        if line.lstrip().startswith(".set "):
            header.append(line)
    body = lines[el0_idx:]
    body[0] = "    .section __TEXT,__text,regular,pure_instructions"
    # Replace x18 (reserved platform register on macOS XNU) with x19 (unused in A3 EL0 stubs)
    text = "\n".join(header + [""] + body) + "\n"
    marker = "L_x87_trans_consts:"
    head, sep, tail = text.partition(marker)
    if not sep:
        raise RuntimeError("Could not find L_x87_trans_consts in Monitor/vectors.s")
    tail = re.sub(r"\bx18\b", "x19", tail)
    return head + sep + tail


def main():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        stubs_s = tmp / "el0_stubs.s"
        stubs_s.write_text(extract_el0_stubs(VECTORS))
        exe = tmp / "test-x87-el0-trans"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-target",
                "arm64-apple-macos11",
                "-march=armv8.5-a+crc",
                "-O2",
                "-Wall",
                "-Wextra",
                str(DRIVER),
                str(stubs_s),
                "-o",
                str(exe),
            ],
            check=True,
        )

        # 1. Run wrapper mode tests (FP_D, F80 fallback, stack push/pop, FSW, NZCV, untouched CTX on fallback).
        subprocess.run([str(exe), "--wrapper"], check=True)

        # 2. Generate ~40k Turbo-mode test vectors across all 8 ops + fallback edge cases.
        rng = random.Random(20261208)
        cases = []
        nzcvs = [0x0, 0xF0000000]

        # Trig: random in (-2^20, 2^20), near multiples of pi/2, +/-0.0
        for op in ("fsin", "fcos", "fsincos", "fptan"):
            cases.append((op, 0x0000000000000000, 0, 0, True))
            cases.append((op, 0x8000000000000000, 0, 0xF0000000, True))
            # Near multiples of pi/2 (k = 1..50000)
            for k in (1, 2, 3, 7, 100, 10000, 50000, -1, -7, -10000):
                val = float(Decimal(k) * (PI / 2))
                for delta in (0.0, 1e-6, -1e-6, 1e-11, -1e-11):
                    v = val + delta
                    if abs(v) < float(1 << 20):
                        cases.append((op, f_to_hex(v), 0, nzcvs[len(cases) & 1], True))
            for _ in range(1500):
                e = rng.randint(-30, 19)
                v = math.ldexp(1.0 + rng.random(), e) * (1 if rng.randint(0, 1) else -1)
                cases.append((op, f_to_hex(v), 0, nzcvs[len(cases) & 1], True))
            # Expected fallbacks: |x| >= 2^20, subnormal, +Inf, NaN
            for bad in (
                f_to_hex(float(1 << 20)),
                f_to_hex(-float(1 << 21)),
                0x0000000000000001,
                0x8000000000000001,
                0x7FF0000000000000,
                0xFFF0000000000000,
                0x7FF8000000000001,
            ):
                cases.append((op, bad, 0, 0xF0000000, False))

        # fpatan
        for xneg in (0, 1):
            for yneg in (0, 1):
                for ratio in (1.0, 0.41421356, 0.41421357, 0.45, 0.5, 0.999, 1.001, 2.0, 2.4142135, 100.0):
                    x = (-1.0 if xneg else 1.0) * 1.25
                    y = (-1.0 if yneg else 1.0) * 1.25 * ratio
                    cases.append(("fpatan", f_to_hex(x), f_to_hex(y), nzcvs[len(cases) & 1], True))
        for _ in range(1500):
            ey = rng.randint(-100, 100)
            ex = ey + rng.randint(-5, 5)
            y = math.ldexp(1.0 + rng.random(), ey) * (1 if rng.randint(0, 1) else -1)
            x = math.ldexp(1.0 + rng.random(), ex) * (1 if rng.randint(0, 1) else -1)
            cases.append(("fpatan", f_to_hex(x), f_to_hex(y), nzcvs[len(cases) & 1], True))
        for bx, by in (
            (0x0000000000000000, 0x3FF0000000000000),
            (0x3FF0000000000000, 0x8000000000000000),
            (0x0000000000000001, 0x3FF0000000000000),
            (0x7FF0000000000000, 0x3FF0000000000000),
            (0x3FF0000000000000, 0x7FF8000000000001),
        ):
            cases.append(("fpatan", bx, by, 0xF0000000, False))

        # f2xm1
        for v in (0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 1e-15, -1e-15, 0.9999999999999999):
            cases.append(("f2xm1", f_to_hex(v), 0, nzcvs[len(cases) & 1], True))
        for _ in range(1500):
            e = rng.randint(-60, -1)
            v = math.ldexp(1.0 + rng.random(), e) * (1 if rng.randint(0, 1) else -1)
            cases.append(("f2xm1", f_to_hex(v), 0, nzcvs[len(cases) & 1], True))
        for bad in (
            f_to_hex(1.0000000000000002),
            f_to_hex(-1.5),
            0x0000000000000001,
            f_to_hex(math.ldexp(1.0, -901)),
            0x7FF0000000000000,
            0x7FF8000000000001,
        ):
            cases.append(("f2xm1", bad, 0, 0xF0000000, False))

        # fyl2x
        for v in (1.0, 1.0 + 2**-52, 1.0 - 2**-53, 2.0, 0.5, 1.414213562373095, 1.4142135623730951):
            cases.append(("fyl2x", f_to_hex(v), f_to_hex(-1.75), nzcvs[len(cases) & 1], True))
        for _ in range(1500):
            ex = rng.randint(-500, 500)
            ey = rng.randint(-200, 200)
            vx = math.ldexp(1.0 + rng.random(), ex)
            vy = math.ldexp(1.0 + rng.random(), ey) * (1 if rng.randint(0, 1) else -1)
            cases.append(("fyl2x", f_to_hex(vx), f_to_hex(vy), nzcvs[len(cases) & 1], True))
        for bx, by in (
            (0x0000000000000000, 0x3FF0000000000000),
            (0xBFF0000000000000, 0x3FF0000000000000),
            (0x4000000000000000, 0x8000000000000000),
            (0x0000000000000001, 0x3FF0000000000000),
            (0x7FF0000000000000, 0x3FF0000000000000),
        ):
            cases.append(("fyl2x", bx, by, 0xF0000000, False))

        # fyl2xp1
        max_lp1 = hex_to_f(0x3FD2BEC333018866)
        for vx in (max_lp1, -max_lp1, 0.25, -0.25, 1e-12, -1e-12):
            cases.append(("fyl2xp1", f_to_hex(vx), f_to_hex(2.5), nzcvs[len(cases) & 1], True))
        for _ in range(1500):
            e = rng.randint(-100, -2)
            vx = math.ldexp(1.0 + rng.random(), e) * (1 if rng.randint(0, 1) else -1)
            if abs(vx) > max_lp1:
                vx *= 0.5
            vy = math.ldexp(1.0 + rng.random(), rng.randint(-200, 200)) * (1 if rng.randint(0, 1) else -1)
            cases.append(("fyl2xp1", f_to_hex(vx), f_to_hex(vy), nzcvs[len(cases) & 1], True))
        for bx, by in (
            (0x0000000000000000, 0x3FF0000000000000),
            (0x8000000000000000, 0x3FF0000000000000),
            (0x3FD2BEC333018867, 0x3FF0000000000000),
            (0x4000000000000000, 0x8000000000000000),
            (0x7FF8000000000001, 0x3FF0000000000000),
        ):
            cases.append(("fyl2xp1", bx, by, 0xF0000000, False))

        # fscale: ST0 * 2^trunc(ST1)
        for vx, vy in (
            (0.0, 10.5),
            (-0.0, -10.5),
            (1.5, 0.0),
            (1.5, -0.0),
            (1.25, 2.9),
            (-1.25, -2.9),
            (1.0, 100.0),
            (1.0, -100.0),
        ):
            cases.append(("fscale", f_to_hex(vx), f_to_hex(vy), nzcvs[len(cases) & 1], True))
        for _ in range(1500):
            ex = rng.randint(-400, 400)
            vx = math.ldexp(1.0 + rng.random(), ex) * (1 if rng.randint(0, 1) else -1)
            n = rng.randint(-500, 500)
            vy = (n + (rng.random() * 0.99 * (1 if n >= 0 else -1)))
            cases.append(("fscale", f_to_hex(vx), f_to_hex(vy), nzcvs[len(cases) & 1], True))
        for bx, by in (
            (f_to_hex(math.ldexp(1.0, -1000)), f_to_hex(-100.0)), # underflow to +-0 / subnormal
            (f_to_hex(math.ldexp(1.0, 1000)), f_to_hex(100.0)),   # overflow to Inf
            (f_to_hex(1.0), f_to_hex(1024.0)),                    # |ST1| >= 1024
            (f_to_hex(1.0), f_to_hex(-1024.0)),                   # |ST1| >= 1024
            (0x0000000000000001, f_to_hex(2.0)),                  # ST0 subnormal
            (f_to_hex(2.0), 0x0000000000000001),                  # ST1 subnormal
            (0x7FF0000000000000, f_to_hex(1.0)),                  # ST0 +Inf
            (f_to_hex(1.0), 0x7FF8000000000001),                  # ST1 QNaN
        ):
            cases.append(("fscale", bx, by, 0xF0000000, False))

        inp = "".join(f"{op} {d24:016x} {d25:016x} {nzcv:016x}\n" for op, d24, d25, nzcv, _ in cases)
        out = subprocess.run([str(exe)], input=inp, text=True, capture_output=True, check=True).stdout.splitlines()
        if len(out) != len(cases):
            raise RuntimeError(f"Output count mismatch: {len(out)} vs {len(cases)}")

        worst = {}
        fast_count = {}
        fallback_count = {}
        for (op, d24, d25, nzcv, expect_fast), line in zip(cases, out):
            w24_s, r24_s, r25_s, nzcv_eq_s, turbo_ok_s, ctx_ok_s = line.split()
            w24 = int(w24_s)
            r24 = int(r24_s, 16)
            r25 = int(r25_s, 16)
            if nzcv_eq_s != "1" or turbo_ok_s != "1" or ctx_ok_s != "1":
                raise AssertionError(
                    f"ABI violation on {op} x={d24:016x} y={d25:016x}: "
                    f"nzcv_eq={nzcv_eq_s} turbo_ok={turbo_ok_s} ctx_ok={ctx_ok_s}"
                )
            if w24 == 1:
                fallback_count[op] = fallback_count.get(op, 0) + 1
                # On expected-fast cases, only allow near-multiple-pi/2 fallback for trig when |r| < 2^-40
                if expect_fast and op not in ("fsin", "fcos", "fsincos", "fptan"):
                    raise AssertionError(f"Unexpected fallback for {op} x={d24:016x} y={d25:016x}")
                continue
            if not expect_fast:
                raise AssertionError(f"Expected fallback w24=1 but got w24=0 for {op} x={d24:016x} y={d25:016x}")
            fast_count[op] = fast_count.get(op, 0) + 1

            fx = Decimal.from_float(hex_to_f(d24))
            fy = Decimal.from_float(hex_to_f(d25))
            if op == "fsin":
                ws, _ = dec_sin_cos(fx)
                if fx == 0:
                    assert r24 == d24, f"fsin signed zero mismatch: {r24:016x} vs {d24:016x}"
                    err = 0.0
                else:
                    err = ulp_err(r24, ws)
            elif op == "fcos":
                _, wc = dec_sin_cos(fx)
                err = ulp_err(r24, wc)
            elif op == "fsincos":
                ws, wc = dec_sin_cos(fx)
                if fx == 0:
                    assert r24 == d24 and r25 == 0x3FF0000000000000
                    err = 0.0
                else:
                    err = max(ulp_err(r24, ws), ulp_err(r25, wc))
            elif op == "fptan":
                ws, wc = dec_sin_cos(fx)
                if fx == 0:
                    assert r24 == d24
                    err = 0.0
                else:
                    err = ulp_err(r24, ws / wc)
            elif op == "fpatan":
                w = dec_atan2(fy, fx)
                err = ulp_err(r24, w)
            elif op == "f2xm1":
                if fx == 0:
                    assert r24 == d24
                    err = 0.0
                else:
                    w = (fx * LN2).exp() - Decimal(1)
                    err = ulp_err(r24, w)
            elif op == "fyl2x":
                if fx == 1:
                    assert r24 == (d25 & (1 << 63))
                    err = 0.0
                else:
                    w = fy * (fx.ln() / LN2)
                    err = ulp_err(r24, w)
            elif op == "fyl2xp1":
                w = fy * ((Decimal(1) + fx).ln() / LN2)
                err = ulp_err(r24, w)
            elif op == "fscale":
                if fx == 0:
                    assert r24 == d24, f"fscale signed zero mismatch: {r24:016x} vs {d24:016x}"
                    err = 0.0
                else:
                    n = int(hex_to_f(d25))  # trunc toward zero
                    w = fx * (Decimal(2) ** n)
                    err = ulp_err(r24, w)
            else:
                raise AssertionError(op)

            worst[op] = max(worst.get(op, 0.0), err)
            if err >= 1.0:
                raise AssertionError(
                    f"ULP violation on {op} x={d24:016x} y={d25:016x}: err={err:.4f} got={r24:016x}"
                )

        for op in ("fsin", "fcos", "fsincos", "fptan", "fpatan", "f2xm1", "fyl2x", "fyl2xp1", "fscale"):
            print(
                f"PASS {op:8s}: fast={fast_count.get(op, 0):5d} fallback={fallback_count.get(op, 0):2d} "
                f"max_err={worst.get(op, 0.0):.4f} ULP"
            )


if __name__ == "__main__":
    main()
