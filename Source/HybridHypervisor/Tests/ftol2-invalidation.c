// A folded call depends on the helper bytes, including those before the
// caller's RIP or on a non-adjacent guest page. Exercise production lookup,
// invalidation and dead-block resurrection without executing generated code.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "translator.h"

enum { RAM_SIZE = 4 << 20, CR3 = 0x1000, CALLER = 0x104200 };
static uint8_t *ram, *priv;

static TrResult translate(void) {
    TrResult r = tr_translate(1, CR3, 3, true, CALLER, false);
    assert(r.arm && !r.unprotected && !r.fetch_fault_va);
    return r;
}

static bool maps_helper(TrResult r, uint32_t target) {
    const BlockEntry *blocks = (const BlockEntry *)(priv + OFF_BLOCKS2);
    const PcMap *maps = (const PcMap *)(priv + OFF_PCMAP);
    for (unsigned i = 0; i < BLOCKS_MAX_PRIV; ++i) {
        const BlockEntry *b = &blocks[i];
        if (b->rip != CALLER || PRIV_VA + OFF_CC + 4ULL * b->arm_off != r.arm)
            continue;
        for (unsigned j = 0; j < b->map_count; ++j)
            if (CALLER + (int16_t)maps[b->map_off + j].rip_off == target)
                return true;
        return false;
    }
    assert(0 && "missing caller");
    return false;
}

static void check(uint32_t target) {
    static const uint8_t helper[] = {
        0x83,0x3d,0x00,0x90,0x01,0x00,0x00,0x74,0x13,0x55,0x8b,0xec,
        0x83,0xec,0x08,0x83,0xe4,0xf8,0xdd,0x1c,0x24,0xf2,0x0f,0x2c,
        0x04,0x24,0xc9,0xc3
    };
    tr_flush_all();
    memcpy(ram + target, helper, sizeof helper);
    ram[CALLER] = 0xe8;
    uint32_t delta = target - (CALLER + 5);
    memcpy(ram + CALLER + 1, &delta, sizeof delta);
    ram[CALLER + 5] = 0xc3;
    TrResult folded = translate();
    assert(maps_helper(folded, target));
    TrResult hit = translate();
    assert(hit.arm == folded.arm);
    if ((target >> 12) != (CALLER >> 12)) {
        assert(hit.frames[1] == (target & ~4095u));
        assert(hit.page1 == (target & ~4095u));
    }
    assert(tr_invalidate_frame(target & ~4095u, KILL_DEVICE_MOVED) > 0);
    ram[target + 18] = 0x90;
    TrResult changed = translate();
    assert(changed.arm != folded.arm && !maps_helper(changed, target));
    assert(changed.frames[1] == ~0ULL);
}

int main(void) {
    ram = calloc(1, RAM_SIZE);
    priv = calloc(1, PRIV_SIZE);
    assert(ram && priv);
    memset(priv + OFF_PAGEINFO, PI_RAM | PI_CODE, RAM_SIZE >> 12);
    *(uint64_t *)(ram + CR3) = 0x2007;
    *(uint64_t *)(ram + 0x2000) = 0x3007;
    *(uint64_t *)(ram + 0x3000) = 0x87;
    TrConfig cfg = { .ram = ram, .priv = priv, .ram_size = RAM_SIZE,
        .x87_mode = X87_MODE_BALANCED, .has_tzcnt_lzcnt = true,
        .stub_lookup = PRIV_VA + OFF_STUBS, .stub_ret_miss = PRIV_VA + OFF_STUBS + 128 };
    x86_zydis_register();
    tr_init(&cfg);
    tr_set_walk_mode(TR_WALK_NXE | TR_WALK_AVX);
    check(0x104100);
    check(0x107080);
    free(ram);
    free(priv);
    puts("PASS _ftol2_sse backward and non-adjacent helper invalidation");
}
