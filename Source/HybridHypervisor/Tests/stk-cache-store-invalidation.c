// Regression test for stk_cache store-invalidation correctness across production tr_translate().
// Verifies that OP_STMXCSR (incl. VEX VSTMXCSR), SSE/VEX memory stores (MASKMOVDQU, VMASKMOVPS/PD,
// VEXTRACTF128/VEXTRACTI128, VCVTPS2PH), and register-indexed BTS/BTR/BTC memory forms invalidate
// cached stack-frame slots rather than forwarding stale GPR aliases or x10..x15 mirrors, while
// pure loads (LDMXCSR) and disjoint immediate BTS preserve fast stk_cache hits.
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "engine_abi.h"
#include "translator.h"

#define RAM_BYTES (16ULL << 20)
#define CODE_GPA  0x00100000ULL
#define CODE_VA64 0x0000000010001000ULL
#define CODE_VA32 0x10001000ULL

static uint8_t *g_ram;
static uint8_t *g_priv;

static void setup_tables_64(uint64_t cr3, uint64_t va, uint64_t gpa) {
    uint64_t pml4 = cr3;
    uint64_t pdpt = cr3 + 0x1000;
    uint64_t pd   = cr3 + 0x2000;
    uint64_t pt   = cr3 + 0x3000;
    memset(g_ram + cr3, 0, 0x4000);
    *(uint64_t *)(g_ram + pml4 + ((va >> 39) & 0x1ff) * 8) = pdpt | 7ULL;
    *(uint64_t *)(g_ram + pdpt + ((va >> 30) & 0x1ff) * 8) = pd   | 7ULL;
    *(uint64_t *)(g_ram + pd   + ((va >> 21) & 0x1ff) * 8) = pt   | 7ULL;
    *(uint64_t *)(g_ram + pt   + ((va >> 12) & 0x1ff) * 8) = gpa  | 7ULL;
}

static void setup_tables_pae32(uint64_t cr3, uint32_t va, uint64_t gpa) {
    uint64_t pdpt = cr3;
    uint64_t pd   = cr3 + 0x1000;
    uint64_t pt   = cr3 + 0x2000;
    memset(g_ram + cr3, 0, 0x3000);
    *(uint64_t *)(g_ram + pdpt + ((va >> 30) & 3u) * 8)    = pd  | 1ULL;
    *(uint64_t *)(g_ram + pd   + ((va >> 21) & 0x1ffu) * 8) = pt  | 7ULL;
    *(uint64_t *)(g_ram + pt   + ((va >> 12) & 0x1ffu) * 8) = gpa | 7ULL;
}

// LDUR w0, [x5, #-20] (0xB85EC0A0)
static bool is_load_w0_from_x5_m20(uint32_t w) {
    return w == 0xB85EC0A0u;
}

// MOV w0, wN (ORR w0, wzr, wN): 0x2A0003E0 | (N << 16).
static bool is_mov_w0_from_gpr(uint32_t w, int *src_out) {
    if ((w & 0xFFE0FFFFu) == 0x2A0003E0u) {
        if (src_out)
            *src_out = (int)((w >> 16) & 31u);
        return true;
    }
    return false;
}

typedef struct {
    const char *name;
    const uint8_t *code;
    size_t len;
    size_t reload_rip_off; // byte offset of `mov eax, [ebp/rbp-20]`
    bool compat;
    bool legacy32;
    bool has_avx;
    bool expect_reload;    // true = MUST reload from memory; false = MUST hit stk_cache (mov w0, w7)
} Case;

static void run_case(const Case *tc) {
    uint64_t cr3 = 0x10000ULL;
    uint64_t va = tc->compat ? CODE_VA32 : CODE_VA64;
    if (tc->legacy32)
        setup_tables_pae32(cr3, (uint32_t)va, CODE_GPA);
    else
        setup_tables_64(cr3, va, CODE_GPA);

    memset(g_ram + CODE_GPA, 0xCC, 4096);
    memcpy(g_ram + CODE_GPA, tc->code, tc->len);
    g_priv[OFF_PAGEINFO + (CODE_GPA >> 12)] = 0x05; // PI_RAM | PI_CODE

    tr_flush_all();
    tr_set_walk_mode((tc->has_avx ? TR_WALK_AVX : 0) | (tc->legacy32 ? (TR_WALK_LEGACY32 | TR_WALK_PAE | TR_WALK_NXE) : TR_WALK_NXE));
    TrResult r = tr_translate(0, cr3, 3, tc->compat, va, false);
    if (!r.arm || r.fetch_fault_va || r.unprotected) {
        fprintf(stderr, "FAIL [%s]: tr_translate failed arm=0x%llx fault=0x%llx unprot=0x%llx\n",
                tc->name, (unsigned long long)r.arm, (unsigned long long)r.fetch_fault_va,
                (unsigned long long)r.unprotected);
        exit(1);
    }

    bool part1 = r.arm >= PRIV_VA + OFF_CC2;
    BlockEntry *blocks = (BlockEntry *)(g_priv + (part1 ? OFF_BLOCKS2 : OFF_BLOCKS));
    PcMap *maps = (PcMap *)(g_priv + OFF_PCMAP);
    uint32_t *cc = (uint32_t *)(g_priv + OFF_CC);
    uint32_t max_blocks = (uint32_t)(part1 ? BLOCKS_MAX_PRIV : BLOCKS_MAX);

    BlockEntry *b = NULL;
    uint32_t want_arm_off = (uint32_t)((r.arm - (PRIV_VA + OFF_CC)) >> 2);
    for (uint32_t i = 0; i < max_blocks; i++) {
        if (blocks[i].arm_words && blocks[i].arm_off == want_arm_off) {
            b = &blocks[i];
            break;
        }
    }
    if (!b) {
        fprintf(stderr, "FAIL [%s]: BlockEntry not found\n", tc->name);
        exit(1);
    }

    int map_idx = -1;
    for (uint32_t i = 0; i < b->map_count; i++) {
        if (maps[b->map_off + i].rip_off == tc->reload_rip_off) {
            map_idx = (int)i;
            break;
        }
    }
    if (map_idx < 0) {
        fprintf(stderr, "FAIL [%s]: PcMap entry for reload_rip_off=0x%zx not found\n",
                tc->name, tc->reload_rip_off);
        exit(1);
    }

    uint32_t start_w = maps[b->map_off + map_idx].arm_word;
    uint32_t end_w = (map_idx + 1 < (int)b->map_count) ? maps[b->map_off + map_idx + 1].arm_word : b->arm_words;
    bool saw_reload = false;
    bool saw_stale_mov = false;
    int stale_src = -1;
    for (uint32_t w = start_w; w < end_w; w++) {
        uint32_t insn = cc[b->arm_off + w];
        if (is_load_w0_from_x5_m20(insn))
            saw_reload = true;
        int src = -1;
        if (is_mov_w0_from_gpr(insn, &src)) {
            saw_stale_mov = true;
            stale_src = src;
        }
    }

    if (tc->expect_reload) {
        if (!saw_reload || saw_stale_mov) {
            fprintf(stderr, "FAIL [%s]: expected reload ldur w0,[x5,#-20], got reload=%d mov_w0=%d(src=w%d) words=[",
                    tc->name, saw_reload, saw_stale_mov, stale_src);
            for (uint32_t w = start_w; w < end_w; w++)
                fprintf(stderr, "%s0x%08x", w == start_w ? "" : ",", cc[b->arm_off + w]);
            fprintf(stderr, "]\n");
            exit(1);
        }
    } else {
        if (saw_reload || !saw_stale_mov || stale_src != 7) {
            fprintf(stderr, "FAIL [%s]: expected stk_cache hit mov w0,w7, got reload=%d mov_w0=%d(src=w%d)\n",
                    tc->name, saw_reload, saw_stale_mov, stale_src);
            exit(1);
        }
    }
    printf("PASS [%s]\n", tc->name);
}

int main(void) {
    g_ram = calloc(1, RAM_BYTES);
    g_priv = calloc(1, PRIV_SIZE);
    assert(g_ram && g_priv);
    memset(g_priv + OFF_PAGEINFO, 0x04, RAM_BYTES >> 12); // PI_RAM for all guest RAM frames

    x86_zydis_register();
    TrConfig cfg = {
        .priv = g_priv,
        .ram = g_ram,
        .ram_size = RAM_BYTES,
        .precise_flags = true,
        .stub_lookup = PRIV_VA + 0x400000,
        .stub_ret_miss = PRIV_VA + 0x400100,
        .stub_pushf = PRIV_VA + 0x400200,
        .stub_sahf = PRIV_VA + 0x400300,
        .has_tzcnt_lzcnt = true,
        .hybrid = true,
    };
    tr_init(&cfg);

    // 1. Exact Win8.0 SysWOW64 d3d10warp.dll+0x1e6f sequence (32-bit compat)
    static const uint8_t c_stmxcsr_compat[] = {
        0x89, 0x7d, 0xec,       // mov [ebp-20], edi
        0x0f, 0xae, 0x5d, 0xec, // stmxcsr [ebp-20]
        0x8b, 0x45, 0xec,       // mov eax, [ebp-20]
        0xc3,                   // ret
    };
    // 2. Legacy 32-bit PAE with x10..x15 mirror borrow active (`xor edi, edi` kills gpr_alias)
    static const uint8_t c_stmxcsr_leg32_mirror[] = {
        0x89, 0x7d, 0xec,       // mov [ebp-20], edi
        0x31, 0xff,             // xor edi, edi
        0x0f, 0xae, 0x5d, 0xec, // stmxcsr [ebp-20]
        0x8b, 0x45, 0xec,       // mov eax, [ebp-20]
        0xc3,                   // ret
    };
    // 3. 64-bit STMXCSR
    static const uint8_t c_stmxcsr_64[] = {
        0x89, 0x7d, 0xec,       // mov [rbp-20], edi
        0x0f, 0xae, 0x5d, 0xec, // stmxcsr [rbp-20]
        0x8b, 0x45, 0xec,       // mov eax, [rbp-20]
        0xc3,                   // ret
    };
    // 4. VEX VSTMXCSR (64-bit AVX)
    static const uint8_t c_vstmxcsr_64[] = {
        0x89, 0x7d, 0xec,             // mov [rbp-20], edi
        0xc5, 0xf8, 0xae, 0x5d, 0xec, // vstmxcsr [rbp-20]
        0x8b, 0x45, 0xec,             // mov eax, [rbp-20]
        0xc3,                         // ret
    };
    // 5. SSE MASKMOVDQU (66 0F F7, implicit [rdi] store with memop==false)
    static const uint8_t c_maskmovdqu[] = {
        0x89, 0x7d, 0xec,       // mov [rbp-20], edi
        0x66, 0x0f, 0xf7, 0xc1, // maskmovdqu xmm0, xmm1
        0x8b, 0x45, 0xec,       // mov eax, [rbp-20]
        0xc3,                   // ret
    };
    // 6. VEX map 2 VMASKMOVPS store (VEX.128.66.0F38.W0 2E)
    static const uint8_t c_vmaskmovps[] = {
        0x89, 0x7d, 0xec,                   // mov [rbp-20], edi
        0xc4, 0xe2, 0x71, 0x2e, 0x45, 0xe0, // vmaskmovps [rbp-32], xmm1, xmm0
        0x8b, 0x45, 0xec,                   // mov eax, [rbp-20]
        0xc3,                               // ret
    };
    // 7. VEX map 2 VMASKMOVPD store (VEX.128.66.0F38.W0 2F)
    static const uint8_t c_vmaskmovpd[] = {
        0x89, 0x7d, 0xec,                   // mov [rbp-20], edi
        0xc4, 0xe2, 0x71, 0x2f, 0x45, 0xe0, // vmaskmovpd [rbp-32], xmm1, xmm0
        0x8b, 0x45, 0xec,                   // mov eax, [rbp-20]
        0xc3,                               // ret
    };
    // 8. VEX map 3 VEXTRACTF128 store (VEX.256.66.0F3A.W0 19)
    static const uint8_t c_vextractf128[] = {
        0x89, 0x7d, 0xec,                         // mov [rbp-20], edi
        0xc4, 0xe3, 0x7d, 0x19, 0x45, 0xe0, 0x01, // vextractf128 [rbp-32], ymm0, 1
        0x8b, 0x45, 0xec,                         // mov eax, [rbp-20]
        0xc3,                                     // ret
    };
    // 9. VEX map 3 VEXTRACTI128 store (VEX.256.66.0F3A.W0 39)
    static const uint8_t c_vextracti128[] = {
        0x89, 0x7d, 0xec,                         // mov [rbp-20], edi
        0xc4, 0xe3, 0x7d, 0x39, 0x45, 0xe0, 0x01, // vextracti128 [rbp-32], ymm0, 1
        0x8b, 0x45, 0xec,                         // mov eax, [rbp-20]
        0xc3,                                     // ret
    };
    // 10. VEX map 3 VCVTPS2PH store (VEX.128.66.0F3A.W0 1D)
    static const uint8_t c_vcvtps2ph[] = {
        0x89, 0x7d, 0xec,                         // mov [rbp-20], edi
        0xc4, 0xe3, 0x79, 0x1d, 0x45, 0xec, 0x00, // vcvtps2ph [rbp-20], xmm0, 0
        0x8b, 0x45, 0xec,                         // mov eax, [rbp-20]
        0xc3,                                     // ret
    };
    // 11. Register-indexed BTS [rbp-24], ecx (ecx=32 writes [rbp-20]!)
    static const uint8_t c_bts_reg[] = {
        0x89, 0x7d, 0xec,       // mov [rbp-20], edi
        0x0f, 0xab, 0x4d, 0xe8, // bts [rbp-24], ecx
        0x8b, 0x45, 0xec,       // mov eax, [rbp-20]
        0xc3,                   // ret
    };
    // 12. Loop-hoisting guard: legacy32 loop with stmxcsr inside loop must NOT hoist [ebp-20]
    static const uint8_t c_stmxcsr_loop[] = {
        0x89, 0x7d, 0xec,       // 0x00: mov [ebp-20], edi
        0x0f, 0xae, 0x5d, 0xec, // 0x03: stmxcsr [ebp-20]
        0x8b, 0x45, 0xec,       // 0x07: mov eax, [ebp-20]
        0x49,                   // 0x0a: dec ecx
        0x75, 0xf6,             // 0x0b: jnz 0x03
        0xc3,                   // 0x0d: ret
    };
    // 13. Positive control: SSE load (MOVUPS xmm0, [ebp-32]) preserves stk_cache hit
    static const uint8_t c_sse_load_ctrl[] = {
        0x89, 0x7d, 0xec,       // mov [ebp-20], edi
        0x0f, 0x10, 0x45, 0xe0, // movups xmm0, [ebp-32]
        0x8b, 0x45, 0xec,       // mov eax, [ebp-20]
        0xc3,                   // ret
    };
    // 14. Positive control: VEX load (VMOVUPS ymm0, [rbp-32]) preserves stk_cache hit
    static const uint8_t c_vex_load_ctrl[] = {
        0x89, 0x7d, 0xec,             // mov [rbp-20], edi
        0xc5, 0xfc, 0x10, 0x45, 0xe0, // vmovups ymm0, [rbp-32]
        0x8b, 0x45, 0xec,             // mov eax, [rbp-20]
        0xc3,                         // ret
    };
    // 15. Positive control: disjoint immediate BTS [rbp-24], 3 preserves [rbp-20]
    static const uint8_t c_bts_imm_ctrl[] = {
        0x89, 0x7d, 0xec,             // mov [rbp-20], edi
        0x0f, 0xba, 0x6d, 0xe8, 0x03, // bts dword ptr [rbp-24], 3
        0x8b, 0x45, 0xec,             // mov eax, [rbp-20]
        0xc3,                         // ret
    };

    const Case cases[] = {
        { "stmxcsr-compat",       c_stmxcsr_compat,       sizeof(c_stmxcsr_compat),       7,  true,  false, false, true  },
        { "stmxcsr-leg32-mirror", c_stmxcsr_leg32_mirror, sizeof(c_stmxcsr_leg32_mirror), 9,  true,  true,  false, true  },
        { "stmxcsr-64",           c_stmxcsr_64,           sizeof(c_stmxcsr_64),           7,  false, false, false, true  },
        { "vstmxcsr-64",          c_vstmxcsr_64,          sizeof(c_vstmxcsr_64),          8,  false, false, true,  true  },
        { "maskmovdqu-64",        c_maskmovdqu,           sizeof(c_maskmovdqu),           7,  false, false, false, true  },
        { "vmaskmovps-64",        c_vmaskmovps,           sizeof(c_vmaskmovps),           9,  false, false, true,  true  },
        { "vmaskmovpd-64",        c_vmaskmovpd,           sizeof(c_vmaskmovpd),           9,  false, false, true,  true  },
        { "vextractf128-64",      c_vextractf128,         sizeof(c_vextractf128),         10, false, false, true,  true  },
        { "vextracti128-64",      c_vextracti128,         sizeof(c_vextracti128),         10, false, false, true,  true  },
        { "vcvtps2ph-64",         c_vcvtps2ph,            sizeof(c_vcvtps2ph),            10, false, false, true,  true  },
        { "bts-reg-64",           c_bts_reg,              sizeof(c_bts_reg),              7,  false, false, false, true  },
        { "bts-reg-compat",       c_bts_reg,              sizeof(c_bts_reg),              7,  true,  false, false, true  },
        { "stmxcsr-leg32-loop",   c_stmxcsr_loop,         sizeof(c_stmxcsr_loop),         7,  true,  true,  false, true  },
        { "sse-load-ctrl-compat", c_sse_load_ctrl,        sizeof(c_sse_load_ctrl),        7,  true,  false, false, false },
        { "vex-load-ctrl-64",     c_vex_load_ctrl,        sizeof(c_vex_load_ctrl),        8,  false, false, true,  false },
        { "bts-imm-ctrl-64",      c_bts_imm_ctrl,         sizeof(c_bts_imm_ctrl),         8,  false, false, false, false },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        run_case(&cases[i]);

    printf("ALL %zu/%zu stk_cache store-invalidation tests PASS\n",
           sizeof(cases) / sizeof(cases[0]), sizeof(cases) / sizeof(cases[0]));
    free(g_ram);
    free(g_priv);
    return 0;
}
