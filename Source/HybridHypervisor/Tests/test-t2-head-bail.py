#!/usr/bin/env python3
"""Tier-2 head deopts must execute the guarded instruction once in Tier-1."""
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile


RUNNER = r"""
#include <stdio.h>
#include <string.h>
#include "engine_api.h"
#include "translator.h"

enum { HEAD = 0x77f95cd7, BP = 0x0716e32c, CODE = 0x100000, STACK = 0x101000 };

/* RtlGetFullPathName_U. The same bytes work in long mode with low addresses. */
static const uint8_t path_loop[] = {
    0x66,0x89,0x11,         // mov [ecx],dx
    0x03,0xcb,              // add ecx,ebx
    0x89,0x4d,0xcc,         // mov [ebp-0x34],ecx
    0x01,0x5d,0xa0,         // add [ebp-0x60],ebx
    0x8b,0x55,0xa0,         // mov edx,[ebp-0x60]
    0x66,0x8b,0x12,         // mov dx,[edx]
    0x66,0x85,0xd2, 0x74,0xc5,
    0x66,0x3b,0xd0, 0x74,0xc0,
    0x66,0x83,0xfa,0x2f, 0x74,0xba,
    0x66,0x83,0xfa,0x2e, 0x75,0xd9,
};

/* Legacy32. [ecx+esi] needs an inline guard. Copy 0 writes just below
 * the window, copy 1 bails with dirty slots and deferred ECX/EDI updates. */
static const uint8_t folded_loop[] = {
    0x66,0x89,0x14,0x31,    // mov [ecx+esi],dx
    0x01,0x5d,0xcc,         // add [ebp-0x34],ebx
    0x01,0x5d,0xa0,         // add [ebp-0x60],ebx
    0x83,0xc1,0x02,         // add ecx,2
    0x83,0xef,0x01,         // sub edi,1
    0x75,0xee,              // jnz head
};

static bool no_irq(void *o) { (void)o; return false; }

static void stop(void *opaque, uint16_t port, unsigned size, uint32_t value) {
    (void)size; (void)value;
    if (port == 0xf4)
        engine_request_boundary_local(*(EngineHandle **)opaque);
}

static void cpuid(void *o, uint32_t l, uint32_t s, uint32_t out[4]) {
    (void)o; (void)l; (void)s;
    memset(out, 0, 16);
}

static void map_page(uint8_t *ram, bool legacy, uint32_t va, uint32_t pa, uint32_t pt) {
    if (legacy) { // Non-PAE
        ((uint32_t *)(ram + 0x20000))[va >> 22] = pt | 7;
        ((uint32_t *)(ram + pt))[(va >> 12) & 1023] = pa | 7;
    } else {
        *(uint64_t *)(ram + 0x20000) = 0x21007;
        ((uint64_t *)(ram + 0x21000))[va >> 30] = (pt + 4096) | 7;
        ((uint64_t *)(ram + pt + 4096))[(va >> 21) & 511] = pt | 7;
        ((uint64_t *)(ram + pt))[(va >> 12) & 511] = pa | 7;
    }
}

int main(int argc, char **argv) {
    if (argc != 2) return 64;
    bool legacy = strcmp(argv[1], "x64") != 0, folded = !strcmp(argv[1], "folded");
    EngineHandle *engine;
    EngineMachineOps ops = { .opaque = &engine, .port_write = stop, .cpuid = cpuid, .has_interrupt_waiting = no_irq };
    EngineConfig cfg = { .ram_bytes = 4 << 20, .kernel_model = true, .hybrid = true };
    engine = engine_create(&cfg, &ops);
    if (!engine) return 1;
    engine_prepare_count(engine, 2); // SMP translation policy, only the boot CPU runs.
    uint8_t *ram = engine_ram(engine);
    memset(ram, 0, cfg.ram_bytes);
    map_page(ram, legacy, HEAD, CODE, 0x22000);
    map_page(ram, legacy, BP, STACK, 0x24000);
    uint8_t *code = ram + CODE + (HEAD & 4095);
    size_t len = folded ? sizeof folded_loop : sizeof path_loop;
    memcpy(code, folded ? folded_loop : path_loop, len);
    code[len] = 0xe7; code[len + 1] = 0xf4; // outl %eax,$0xf4
    code[len + 2] = 0xeb; code[len + 3] = 0xfe;

    const uint16_t path[] = {'D', 'O', 'C', 'U', 0x03bb, 'E', 'N', 'T', '.'};
    const uint32_t n = sizeof path - 2, src = BP + 0x300, dst = folded ? BP - 0x82 : BP + 0x40;
    uint8_t *stack = ram + STACK, want[4096];
    memset(stack, 0xa5, sizeof want);
    memcpy(stack + (src & 4095), path, sizeof path);
    memcpy(stack + ((BP - 0x60) & 4095), &src, 4);
    memcpy(stack + ((BP - 0x34) & 4095), &dst, 4);
    memcpy(want, stack, sizeof want);
    uint32_t end = dst + n, next = src + n;
    memcpy(want + ((BP - 0x60) & 4095), &next, 4);
    memcpy(want + ((BP - 0x34) & 4095), &end, 4);
    for (unsigned i = 0; i < n; i += 2)
        memcpy(want + (dst & 4095) + i, &path[folded ? 0 : i / 2], 2);

    EngineX86State st = {
        .rip = HEAD, .rflags = 0x3002, .cpl = 3, .compat = legacy,
        .cr0 = 0x80010033, .cr3 = 0x20000, .cr4 = legacy ? 0x610 : 0x620,
        .efer = legacy ? 0 : 0xd00, .mxcsr = 0x1f80, .fcw = 0x37f, .xcr0 = 1,
        .sel = {0x23, 0x1b, 0x23, 0x23, 0x23, 0x23},
        .gpr = {'\\', dst, path[0], 2, BP - 0x100, BP, 0, n / 2},
    };
    for (int i = 8; i < 16; i++)
        st.gpr[i] = 0x1122334455667700ULL + i;
    engine_set_state(engine, &st);
    EngineRunResult rr = engine_run(engine);
    if (rr != ENGINE_RUN_BOUNDARY) {
        const char *err = engine_error_text(engine);
        fprintf(stderr, "run=%d error=%s\n", rr, err ? err : "");
        return 2;
    }
    EngineX86State got;
    engine_get_state(engine, &got);
    st.gpr[1] = end;
    if (folded) st.gpr[7] = 0;
    else st.gpr[2] = (next & 0xffff0000) | '.';
    for (int i = 0; i < (legacy ? 8 : 16); i++) {
        if (got.gpr[i] != st.gpr[i]) {
            fprintf(stderr, "gpr[%d]=%llx expected=%llx\n", i, got.gpr[i], st.gpr[i]);
            return 3;
        }
    }
    // Both loops exit with ZF and PF set, all other arithmetic flags clear.
    if (got.rip != HEAD + len + 2 || (got.rflags & 0x8d5) != 0x44 || memcmp(stack, want, sizeof want)) {
        fprintf(stderr, "rip=%llx flags=%llx stack mismatch=%d\n",
                got.rip, got.rflags, memcmp(stack, want, sizeof want));
        return 3;
    }
    tr_aot_flush();
    TrStats stats = tr_stats();
    printf("hits=%llu reloc_fail=%llu\n", stats.aot_hits_t2, stats.aot_reloc_failures);
    engine_destroy(engine);
    return 0;
}
"""


def main():
    helpers = runpy.run_path(str(Path(__file__).with_name("test-hvdbt-tdd-fixes.py")))
    with tempfile.TemporaryDirectory(prefix="t2-head-bail-") as tmp:
        work = Path(tmp)
        exe = helpers["build_engine_runner"](work, RUNNER)
        for case in ("legacy32", "x64", "folded"):
            cache = str(work / (case + ".aot"))
            for mode in ("tier1", "jit", "cold", "warm"):
                env = {k: v for k, v in os.environ.items() if not k.startswith("LC_HVDBT")}
                if mode == "tier1":
                    env.update(LC_HVDBT_NO_T2="1", LC_HVDBT_NO_AOT="1")
                else:
                    env.update(LC_HVDBT_T2_EAGER="1", LC_HVDBT_T2_LOG="1")
                    if mode == "jit":
                        env["LC_HVDBT_NO_AOT"] = "1"
                    else:
                        env["LC_HVDBT_AOT_CACHE"] = cache
                try:
                    p = subprocess.run([exe, case], env=env, capture_output=True, text=True, timeout=5)
                except subprocess.TimeoutExpired as exc:
                    raise SystemExit(f"FAIL {case} {mode} timed out at loop head\n{exc.stderr}") from exc
                ok = p.returncode == 0
                if mode in ("jit", "cold"):
                    ok &= bool(re.search(r"promoted rip=77f95cd7 .* stk=2\(wr=3,pg=0,ig=0\)", p.stderr))
                    if case == "folded":
                        ok &= "unroll=4 " in p.stderr and "iv_fold=1 " in p.stderr
                if mode == "warm":
                    ok &= "hits=1 reloc_fail=0" in p.stdout and "aot_direct=1 " in p.stderr
                if not ok:
                    raise SystemExit(f"FAIL {case} {mode} rc={p.returncode}\n{p.stdout}{p.stderr}")
                print(f"PASS {case} {mode}")


if __name__ == "__main__":
    main()
