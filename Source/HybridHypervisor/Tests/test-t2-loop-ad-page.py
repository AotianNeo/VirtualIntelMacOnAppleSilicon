#!/usr/bin/env python3
"""Check RIP-relative page reuse across unrolled Tier-2 backedges.

Run after build.sh release. Use --evidence-dir NEW_DIR to retain the inputs,
process logs and cold caches. Wrong guest values are failures even on epoch 35.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile


# Offsets into a 64 KiB identity-mapped fixture. Keep stores far from the
# invariant loads so the runtime alias guards allow the optimized path.
HEAD = 0x100000
A, B = 0x1000, 0x2000
SRC, DECOY, DST = 0x8100, 0x9100, 0xa100
SLOT = 0x100
PF_HANDLER = 0x800
PF_FRAME = 0xff00 - 6 * 8
REGS = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15 rip rflags".split()
STATE = struct.Struct("<18Q")
UNROLL = {"W10": 2, "W7": 2, "SAFE": 4, "FAULT": 2, "BOTH": 4, "BRANCH": 2, "FORK": 1,
          "LATCH": 2}
PAGE_HOIST = {"SAFE", "LEA32", "LEA64"}
LOOPS = {
    # The exit after the count check keeps the pointer load conditional.
    # A nonzero field displacement makes the indexed access compute x20.
    "W10": """
        cmpl count(%rip), %edx
        jae done
        movq slot(%rip), %rax
        movl 4(%rax,%rdx,8), %ebx
        movl %edx, (%rdi)
        movl %ebx, 4(%rdi)
        addq $8, %rdi
        cmpl %esi, %ebx
        cmovel %edx, %ecx
        addq $1, %rdx
        jmp head
    """,
    # The first mask is unconditional. Only the second one can end up
    # reading the zero at B+SLOT instead of the all-ones mask at A+SLOT.
    "W7": """
        movq slot(%rip), %rdx
        testq %rdx, %rdx
        jz done
        movq (%rsi), %rax
        andq slot(%rip), %rax
        movq %rax, (%rdi)
        movq $0, (%rsi)
        addq $8, %rsi
        addq $8, %rdi
        movl flag(%rip), %edx
        addl %edx, %ebx
        subl $1, %ecx
        jnz head
    """,
    # A taken branch skips the reload of page A and lands on a JMP that
    # vanishes between unrolled copies. The next copy must reload A.
    "LATCH": """
        movzbl slot(%rip), %edx
        addl %edx, %eax
        subl $1, %ecx
        jz done
        movzbl flag(%rip), %ebx
        testl $1, %ecx
        jnz latch
        movzbl slot(%rip), %edx
    latch:
        jmp head
    """,
    # Narrow loads keep both data reads in the loop while permitting
    # independent hoisting of their common page. For positive counts JA
    # after SUB 1 is equivalent to JNZ, without the folded Tier-1 tail.
    "SAFE": """
        movzbl count(%rip), %edx
        movzwl slot(%rip), %ebx
        addl %edx, %eax
        addl %ebx, %eax
        subl $1, %ecx
        ja head
    """,
}

# Reuse SAFE's scalar sum around AVX helpers. The zero mask in XMM1/YMM1
# leaves the fixture unchanged, even for stores. The helper still computes
# the full address, so a stale base changes the next trip's scalar loads.
AVX_HELPERS = {
    "MASKD": "vpmaskmovd slot(%rip), %xmm1, %xmm0",
    # Folding the update into copies 2–4 changes [RSI] into [RSI+disp].
    "MASKIV": "vpmaskmovd (%rsi), %xmm1, %xmm0\n        addq $16, %rsi",
    "MASKQ": "vpmaskmovq slot(%rip), %ymm1, %ymm0",
    "MASKPS": "vmaskmovps slot(%rip), %ymm1, %ymm0",
    "MASKPD": "vmaskmovpd %xmm0, %xmm1, slot(%rip)",
    "ZEROUPPER": "vzeroupper",
    "ZEROALL": "vzeroall",
}
for case, instruction in AVX_HELPERS.items():
    UNROLL[case] = 4
    LOOPS[case] = LOOPS["SAFE"].replace("subl $1", f"{instruction}\n        subl $1")

# The SSE read can use a page even when scalar peepholes are disabled.
# In that mode the scalar load leaves the full address of count in AD.
for case in ("MIX", "MIXOFF"):
    UNROLL[case] = 4
    LOOPS[case] = """
        pxor %xmm0, %xmm0
        paddd slot(%rip), %xmm0
        movd %xmm0, %ebx
        movzbl count(%rip), %edx
        addl %edx, %eax
        addl %ebx, %eax
        subl $1, %ecx
        ja head
    """
PAGE_HOIST.add("MIX")

# Record the byte loaded and the entire destination register every trip.
# LEA16 writes only the low word. LEA32 zero-extends and LEA64 replaces R8.
LEAS = {"LEA16": "r8w", "LEA32": "r8d", "LEA64": "r8"}
for case, dest in LEAS.items():
    UNROLL[case] = 4
    LOOPS[case] = f"""
        movzbl count(%rip), %edx
        lea slot(%rip), %{dest}
        movq %rdx, (%rdi)
        movq %r8, (%rsi)
        addq $8, %rdi
        addq $8, %rsi
        subl $1, %ecx
        ja head
    """

# Each body loads A first. Only the fallthrough path switches x20 to B.
# Bit 1 alternates on consecutive 2× backedges. Three internal branches
# keep FORK at 1×, where the two repeated stack reads ensure that the
# diagnostic still qualifies for Tier-2 via stack slot promotion.
PATHS = {
    "BOTH": "",
    "BRANCH": """
        testl $2, %ecx
        jz skip
    """,
    "FORK": """
        testl $2, %ecx
        jz skip
        cmpl $3, %ecx
        je skip
        cmpl $6, %ecx
        je skip
    """,
}
for case, branch in PATHS.items():
    stack = "addl (%rsp), %eax; addl 4(%rsp), %eax\n" * 2 if case == "FORK" else ""
    LOOPS[case] = f"""
        {stack}
        cmpl count(%rip), %ecx
        je done
        movzwl slot(%rip), %edx
        addl %edx, %eax
        {branch}
        movzbl flag(%rip), %ebx
        addl %ebx, %eax
    skip:
        subl $1, %ecx
        ja head
    """

# As in test-t2-head-bail, stop on OUT with a precise boundary. Transfer the
# whole fixture so the Python oracle can also check guards and untouched data.
RUNNER = r"""
#include <stdio.h>
#include <string.h>
#include "engine_api.h"
#include "translator.h"

enum { HEAD = 0x100000, SIZE = 0x10000 };

static bool no_irq(void *o) { (void)o; return false; }

static void stop(void *opaque, uint16_t port, unsigned size, uint32_t value) {
    (void)value;
    if (port == 0xf4 && size == 4)
        engine_request_boundary_local(*(EngineHandle **)opaque);
}

static void cpuid(void *o, uint32_t l, uint32_t s, uint32_t out[4]) {
    (void)o; (void)l; (void)s;
    memset(out, 0, 16);
}

int main(int argc, char **argv) {
    EngineHandle *engine;
    EngineMachineOps ops = { .opaque = &engine, .port_write = stop,
        .cpuid = cpuid, .has_interrupt_waiting = no_irq };
    EngineConfig cfg = { .ram_bytes = 4 << 20, .kernel_model = true,
        .hybrid = true, .precise_flags = false };
    engine = engine_create(&cfg, &ops);
    if (!engine) return 1;
    engine_prepare_count(engine, 2);
    uint8_t *ram = engine_ram(engine);
    memset(ram, 0, cfg.ram_bytes);
    *(uint64_t *)(ram + 0x20000) = 0x21007;
    *(uint64_t *)(ram + 0x21000) = 0x22007;
    *(uint64_t *)(ram + 0x22000) = 0x23007;
    for (unsigned va = HEAD; va < HEAD + SIZE; va += 4096)
        ((uint64_t *)(ram + 0x23000))[va >> 12] = va | 7;

    EngineX86State st = {
        .rip = HEAD, .rflags = 0x3002, .cpl = 3,
        .gdt_base = HEAD + 0x3000, .gdt_limit = 0x27,
        .idt_base = HEAD + 0x4000, .idt_limit = 0xff,
        .cr0 = 0x80010033, .cr3 = 0x20000, .cr4 = 0x620,
        .efer = 0xd00, .mxcsr = 0x1f80, .fcw = 0x37f, .xcr0 = 1,
        .sel = {0x23, 0x1b, 0x23, 0x23, 0x23, 0x23},
    };
    if (argc == 2 && !strcmp(argv[1], "--avx")) {
        st.cr4 |= 1u << 18;
        st.xcr0 = 7;
    }
    if (!fread(st.gpr, sizeof st.gpr, 1, stdin) || !fread(ram + HEAD, SIZE, 1, stdin))
        return 2;
    engine_set_state(engine, &st);
    EngineRunResult rr = engine_run(engine);
    if (rr != ENGINE_RUN_BOUNDARY) {
        const char *err = engine_error_text(engine);
        fprintf(stderr, "run=%d error=%s\n", rr, err ? err : "");
        return 3;
    }
    engine_get_state(engine, &st);
    fprintf(stderr, "cr2=%#llx\n", st.cr2);
    fwrite(st.gpr, sizeof st.gpr, 1, stdout);
    fwrite(&st.rip, sizeof st.rip, 1, stdout);
    fwrite(&st.rflags, sizeof st.rflags, 1, stdout);
    fwrite(ram + HEAD, SIZE, 1, stdout);
    tr_aot_flush();
    TrStats s = tr_stats();
    fprintf(stderr, "boundary=%d t2_base=%#llx enabled=%llu loaded=%llu hits=%llu recorded=%llu saves=%llu reloc_fail=%llu\n",
            rr, PRIV_VA + OFF_CC2 + CC_T2_OFF, s.aot_enabled, s.aot_loaded_t2, s.aot_hits_t2,
            s.aot_recorded_t2, s.aot_saves_ok, s.aot_reloc_failures);
    engine_destroy(engine);
    return 0;
}
"""


def assemble(helpers, work, case):
    source = work / f"{case}.s"
    obj = source.with_suffix(".o")
    binary = source.with_suffix(".bin")
    source.write_text(f"""
        .text
        .set count, head + {A + 0x80}
        .set slot, head + {A + SLOT}
        .set flag, head + {B + 0x180}
    head:
        {LOOPS[case]}
    done:
        outl %eax, $0xf4
        hlt
    """)
    subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf",
                    "-c", source, "-o", obj], check=True)
    helpers["link_elf64_flat"](HEAD, obj, binary)
    return binary.read_bytes()


def fixture(case, code, n):
    image = bytearray(b"\xa5" * 0x10000)
    image[:len(code)] = code
    regs = [0, n, 0, 0, HEAD + 0xff00, 0, HEAD + SRC, HEAD + DST]
    regs += [0x1122334455667700 + i for i in range(8, 16)]
    if case == "FAULT":
        # W10, but only two records fit before the first unmapped page.
        # Entry 2 must fault on the indexed field after one 2x backedge.
        assert n == 3
        table = len(image) - 16
        regs[1], regs[6] = 0xffffffff, 0x1102
        struct.pack_into("<I", image, A + 0x80, n)
        struct.pack_into("<Q", image, A + SLOT, HEAD + table)
        struct.pack_into("<I4xI", image, table + 4, 0x1100, 0x1101)

        # Same-privilege #PF gate to OUT/HLT. The handler leaves all GPRs
        # untouched and the exception frame captures the pre-fault state.
        handler = HEAD + PF_HANDLER
        image[PF_HANDLER:PF_HANDLER + 3] = code[-3:]
        struct.pack_into("<Q", image, 0x3000 + 0x18, 0x00affa000000ffff)
        struct.pack_into("<HHBBHQ", image, 0x4000 + 14 * 16,
                         handler & 0xffff, 0x1b, 0, 0x8e, handler >> 16, 0)
        want = image.copy()
        struct.pack_into("<4I", want, DST, 0, 0x1100, 1, 0x1101)
        fault_rip = HEAD + code.index(bytes.fromhex("8b5cd004"))
        flags = 0x3097  # CMP 2 - 3 sets SF, AF, PF and CF.
        struct.pack_into("<6Q", want, PF_FRAME, 4, fault_rip, 0x1b, flags, regs[4], 0x23)
        final = regs.copy()
        final[0], final[2], final[3] = HEAD + table, 2, 0x1101
        final[4], final[7] = HEAD + PF_FRAME, regs[7] + 16
        return (struct.pack("<16Q", *regs) + image,
                STATE.pack(*final, handler + 2, flags) + want)
    if case == "W10":
        fields = [0x1100 + i for i in range(n)]
        regs[1] = 0xffffffff  # no match yet
        regs[6] = fields[min(2, n - 1)]
        struct.pack_into("<I", image, A + 0x80, n)
        struct.pack_into("<Q", image, A + SLOT, HEAD + SRC)
        for i, field in enumerate(fields):
            for base, value in ((SRC, field), (DECOY, 0x7700 + i)):
                record = base + 8 * i
                struct.pack_into("<I", image, record + 4, value)
                # Even if x20 still holds a record address, the pointer
                # read at x20+SLOT leads to a fully mapped second table.
                struct.pack_into("<Q", image, record + SLOT, HEAD + DECOY)
        want = image.copy()
        for i, field in enumerate(fields):
            struct.pack_into("<II", want, DST + 8 * i, i, field)
        final = regs.copy()
        final[:4] = [HEAD + SRC, fields.index(regs[6]), n, fields[-1]]
        final[7] += 8 * n
    elif case == "W7":
        entries = [0x12340000 + 0x18 * i for i in range(n)]
        struct.pack_into("<Q", image, A + SLOT, 0xffffffffffffffff)
        struct.pack_into("<Q", image, B + SLOT, 0)
        struct.pack_into("<I", image, B + 0x180, 3)
        struct.pack_into(f"<{n}Q", image, SRC, *entries)
        want = image.copy()
        want[DST:DST + 8 * n] = image[SRC:SRC + 8 * n]
        want[SRC:SRC + 8 * n] = bytes(8 * n)
        final = regs.copy()
        final[:4] = [entries[-1], 0, 3, 3 * n]
        final[6] += 8 * n
        final[7] += 8 * n
    elif case == "LATCH":
        image[A + SLOT] = 0x11
        image[B + SLOT] = 0x77
        image[B + 0x180] = 7
        want = image
        final = regs.copy()
        final[:4] = [n * 0x11, 0, 0x11, 7 if n > 1 else 0]
    elif case in LEAS:
        image[A + 0x80] = 7
        image[A + SLOT + 0x80] = 0x55  # decoy if AD retained the full LEA target
        address = HEAD + A + SLOT
        if case == "LEA16":
            address = (regs[8] & ~0xffff) | (address & 0xffff)
        want = image.copy()
        for i in range(n):
            struct.pack_into("<Q", want, DST + 8 * i, 7)
            struct.pack_into("<Q", want, SRC + 8 * i, address)
        final = regs.copy()
        final[1], final[2], final[8] = 0, 7, address
        final[6] += 8 * n
        final[7] += 8 * n
    elif case in PATHS:
        # Nine starts a seven-trip run ending at the head check, after
        # at least one backedge even at 4×. Other runs exit at the latch.
        stop = 2 if n == 9 else 0
        struct.pack_into("<I", image, A + 0x80, stop)
        struct.pack_into("<H", image, A + SLOT, 0x123)
        struct.pack_into("<H", image, B + SLOT, 0x777)
        image[B + 0x180] = 7
        hits = sum(1 for i in range(n, stop, -1) if case == "BOTH" or
                   (i & 2 and (case != "FORK" or i not in (3, 6))))
        final = regs.copy()
        final[:4] = [(n - stop) * 0x123 + hits * 7, stop, 0x123, 7 if hits else 0]
        if case == "FORK":
            struct.pack_into("<II", image, regs[4] - HEAD, 1, 2)
            final[0] += (n - stop + int(stop != 0)) * 6  # before the exit check
        want = image
    else:
        image[A + 0x80] = 7
        struct.pack_into("<H", image, A + SLOT, 0x123)
        if case in ("MIX", "MIXOFF"):
            struct.pack_into("<I", image, A + SLOT, 0x123)
            struct.pack_into("<I", image, A + 0x80 + SLOT, 0x55)
        want = image
        final = regs.copy()
        final[:4] = [n * (7 + 0x123), 0, 7, 0x123]
        if case == "MASKIV":
            final[6] += 16 * n
    # OUT stops just before HLT. Equality / subtracting one from one sets ZF and PF.
    return (struct.pack("<16Q", *regs) + image,
            STATE.pack(*final, HEAD + len(code) - 1, 0x3046) + want)


def values(case, n, result):
    regs = STATE.unpack_from(result)
    if case == "FAULT":
        err, rip, _, flags, _, _ = struct.unpack_from("<6Q", result, STATE.size + PF_FRAME)
        return f"index={regs[2]} #PF={err} fault_rip={rip:#x} flags={flags:#x}"
    if case in PATHS:
        return f"sum={regs[0]} stop={regs[1]} slot={regs[2]:#x} flag={regs[3]}"
    if case in ("SAFE", "MIX", "MIXOFF", "LATCH") or case in AVX_HELPERS:
        return f"sum={regs[0]}"
    if case == "W10":
        pairs = [struct.unpack_from("<II", result, STATE.size + DST + i * 8) for i in range(n)]
        return f"visits={[(i, hex(v)) for i, v in pairs]} match={regs[1]:#x}"
    src = struct.unpack_from(f"<{n}Q", result, STATE.size + SRC)
    dst = struct.unpack_from(f"<{n}Q", result, STATE.size + DST)
    if case in LEAS:
        return f"loads={list(dst)} r8={[hex(v) for v in src]}"
    return f"dst={[hex(v) for v in dst]} src={list(src)}"


def differences(want, got, n):
    for name, a, b in zip(REGS, STATE.unpack_from(want), STATE.unpack_from(got)):
        if a != b:
            yield f"{name} expected={a:#x} actual={b:#x}"
    # Report the first difference in each array and check the surrounding
    # memory independently, even when a destination value is already wrong.
    expected, actual = want[STATE.size:], got[STATE.size:]
    for name, base in (("src", SRC), ("dst", DST)):
        for i in range(n):
            pos = base + 8 * i
            if expected[pos:pos + 8] != actual[pos:pos + 8]:
                yield f"first {name}[{i}] differs"
                break
    for start, end in ((0, SRC), (SRC + 8 * n, DST), (DST + 8 * n, len(expected))):
        if expected[start:end] != actual[start:end]:
            off = next(i for i in range(start, end) if expected[i] != actual[i])
            yield f"guest {HEAD + off:#x} expected={expected[off]:#x} actual={actual[off]:#x}"


def environment(mode, cache):
    # Engine.swift enables all_flags_live only with LC_HVDBT_ALL_FLAGS=1.
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("LC_HVDBT", "ENGINE_", "VIM_HYBRID_")) and k != "VAG_X87_MODE"}
    env["LC_HVDBT_T2_STATS"] = "1"
    if mode == "tier1":
        env["LC_HVDBT_NO_T2"] = "1"
    else:
        env.update(LC_HVDBT_T2_EAGER="1", LC_HVDBT_T2_LOG="1", ENGINE_TRACE="32")
        if mode == "no-licm":
            env["LC_HVDBT_T2_NO_LICM"] = "1"
        if mode in ("cold", "warm"):
            env["LC_HVDBT_AOT_CACHE"] = str(cache)
    return env


def counters(log, prefix):
    line = next((s for s in log.splitlines() if s.startswith(prefix)), "")
    return {k: int(v, 0) for k, v in re.findall(r"(\w+)=(0x[\da-f]+|\d+)\b", line)}


def coverage(case, mode, log, out_rip, cold_words):
    stats = counters(log, "boundary=")
    summary = counters(log, "[hvdbt-t2-summary]")
    loop = counters(log, f"[hvdbt-t2] promoted rip={HEAD:x} ")
    errors = []

    def check(actual, **expected):
        for key, value in expected.items():
            if actual.get(key) != value:
                errors.append(f"{key} expected={value} actual={actual.get(key)}")

    check(stats, enabled=int(mode in ("cold", "warm")), reloc_fail=0)
    if case == "FAULT":
        check(counters(log, "cr2="), cr2=HEAD + 0x10000 + 4)
    if mode == "tier1":
        check(summary, compiled=0, promoted=0)
        return errors, None
    warm = mode == "warm"
    check(summary, promoted=1, compiled=int(not warm), aot_direct=int(warm))
    if warm:
        check(stats, loaded=1, hits=1, recorded=0)
    else:
        check(loop, part=1, unroll=UNROLL[case], licm_ad=int(case in PAGE_HOIST))
        if case == "MASKIV":
            check(summary, iv_fold=1)
        ptr = case in PATHS or case in ("W10", "W7", "FAULT")
        check(summary, licm_ptr=int(ptr and mode != "no-licm"))
        if mode == "cold":
            check(stats, loaded=0, hits=0, recorded=1)
            if not stats.get("saves"):
                errors.append("no AOT save")

    # HC_TRANSLATE for OUT reports the executed branch site in a2. The
    # only Tier-2 block in this fresh process starts at the private T2 base.
    # Warm hits publish that same block without a new compiler log line.
    words = cold_words if warm else loop.get("words")
    if case == "FAULT":
        # Translation of the handler reports the faulting ARM64 PC in ELR.
        exit_site = re.search(rf"^hc 1 a0 \S+ a1 {HEAD + PF_HANDLER:#x} a2 \S+ elr (0x[\da-f]+) ", log, re.M)
    else:
        exit_site = re.search(rf"^hc 1 a0 \S+ a1 {out_rip:#x} a2 (0x[\da-f]+) ", log, re.M)
    base = stats.get("t2_base")
    if not (exit_site and base and words and 0 <= int(exit_site[1], 16) - base < 4 * words):
        errors.append("missing exit from target Tier-2 block")
    return errors, words


def run_fixture(work, exe, case, code, n):
    data, want = fixture(case, code, n)
    prefix = work / f"{case}-{n}"
    cache = prefix.with_suffix(".aot")
    prefix.with_suffix(".input").write_bytes(data)
    prefix.with_suffix(".expected").write_bytes(want)
    print(f"{prefix.name} expected {values(case, n, want)}")
    failures = 0
    cold_words = None
    command = [exe, "--avx"] if case in AVX_HELPERS else [exe]
    for mode in ("tier1", "jit", "no-licm", "cold", "warm"):
        label = f"{prefix.name}.{mode}"
        env = environment(mode, cache)
        if case == "MIXOFF":
            env["LC_HVDBT_NO_NATIVE_PEEP"] = "1"
        try:
            p = subprocess.run(command, input=data, capture_output=True, timeout=10,
                               env=env)
        except subprocess.TimeoutExpired as exc:
            (work / f"{label}.log").write_bytes(exc.stderr or b"")
            print(f"ERROR {label} timeout")
            failures += 1
            continue
        log = p.stderr.decode(errors="replace")
        (work / f"{label}.log").write_text(f"rc={p.returncode}\n" + log)
        (work / f"{label}.actual").write_bytes(p.stdout)
        if p.returncode or len(p.stdout) != len(want):
            print(f"ERROR {label} rc={p.returncode} bytes={len(p.stdout)}\n{log}")
            failures += 1
            continue
        out_rip = HEAD + len(code) - 3  # OUT imm8 (two bytes), HLT
        errors, words = coverage(case, mode, log, out_rip, cold_words)
        if mode == "cold":
            cold_words = words
            if cache.is_file():
                # A warm process can rewrite the file when flushing at exit.
                prefix.with_suffix(".cold.aot").write_bytes(cache.read_bytes())
            else:
                errors.append("missing cold cache")
        diff = list(differences(want, p.stdout, n))
        status = "ERROR" if errors else "FAIL" if diff else "PASS"
        print(status, label, values(case, n, p.stdout), *diff, *errors)
        if errors:
            print(log)
        if errors or diff:
            failures += 1
    return failures


def run_matrix(work):
    helpers = runpy.run_path(str(Path(__file__).with_name("test-hvdbt-tdd-fixes.py")))
    lib = helpers["find_lib_engine"]()
    print(f"{lib.resolve()} sha256={hashlib.sha256(lib.read_bytes()).hexdigest()}")
    exe = helpers["build_engine_runner"](work, RUNNER)
    failures = 0
    for case in LOOPS:
        code = assemble(helpers, work, case)
        print(f"{case} head={HEAD:#x} code={code.hex()}")
        # One guest trip, one full unroll group, repeated groups, odd tail.
        counts = {1, UNROLL[case], 8, 9}
        if case in ("MASKIV", "MIX", "MIXOFF"):
            counts.add(5)  # first trip after a 4x backedge
        for n in sorted(counts):
            failures += run_fixture(work, exe, case, code, n)
        if case == "W10":
            failures += run_fixture(work, exe, "FAULT", code, 3)
    print(f"{failures} failed runs")
    return int(failures != 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path, help="new directory for fixture data and logs")
    args = parser.parse_args()
    if args.evidence_dir:
        args.evidence_dir.mkdir(parents=True)
        return run_matrix(args.evidence_dir.resolve())
    with tempfile.TemporaryDirectory(prefix="t2-loop-ad-page-") as tmp:
        return run_matrix(Path(tmp))


if __name__ == "__main__":
    raise SystemExit(main())
