#!/usr/bin/env python3
"""Exercise the production CPUID.15h helper with a mocked host clock."""
import os
from pathlib import Path
import subprocess
import tempfile

source = Path(__file__).resolve().parents[2] / "vendor/qemu/target/i386/host_freq.c"
code = source.read_text()
start = code.index("static uint32_t hf_gcd_u32(")
end = code.index("uint64_t x86_host_freq_read_platform_info(", start)
test = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

static uint32_t host_mhz;
static uint32_t x86_host_freq_max_mhz(void) { return host_mhz; }
""" + code[start:end] + r"""
static void check(uint32_t mhz, int64_t override_khz, uint32_t expected_khz) {
    host_mhz = mhz;
    uint32_t a, b, c, d;
    x86_host_freq_get_cpuid15(override_khz, &a, &b, &c, &d);
    assert(c == 1000000000u && a && b && !d);
    assert((uint64_t)expected_khz * a == (uint64_t)(c / 1000u) * b);
    assert(hf_gcd_u32(a, b) == 1);
    // A Linux 1 kHz tick at divide-by-16 must take one virtual millisecond.
    assert((c / 1000u / 16u) * 16u == 1000000u);
}
int main(void) {
    check(4608, 0, 4608000);
    check(3200, 0, 3200000);
    check(0, 0, 1000000);
    check(4608, 2500000, 2500000);
    check(3200, 5000000, 5000000);
    check(0, 3333333, 3333333);
    puts("PASS CPUID.15h TSC ratio and LAPIC crystal");
}
"""
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "test"
    subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Werror", "-Wall",
                    "-Wextra", "-x", "c", "-", "-o", exe], input=test, text=True, check=True)
    subprocess.run([exe], check=True)
