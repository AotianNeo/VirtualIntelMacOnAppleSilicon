// Check decoded integer forms and emitted AArch64 words without running a guest.
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tr_internal.h"

bool tr_opt_hw_popcnt = true, tr_opt_peep = true, tr_has_isa_cssc = true;
bool tr_hybrid, tr_inline_shr8, tr_no_bulk_rep, tr_page_rep, tr_profile_shift_helpers, tr_aot_active, tr_has_tzcnt;
_Thread_local bool tr_compat, tr_single_step, tr_par_active, tr_x87_resident;
_Thread_local int tr_cpl = 3, cur_part;
_Thread_local u16 tr_zext8, tr_zext16;
_Thread_local u32 *tr_cc, *tr_par_block_start, *tr_aot_block_start;
_Thread_local u64 tr_ad_page;
_Thread_local AotCapture tr_aot_cap;
u64 tr_stub_pushf, tr_stub_sahf;

u64 tr_cc_va(const u32 *p) { abort(); }
void emit_stop(u64 rip, const char *why) { abort(); }
void tr_par_record_stub(u32 off, AotStubId id, bool bl) { abort(); }
u32 aot_emit_movimm_gva(u32 **cc, u32 *base, AotCapture *cap, int rd, u64 va, bool force32) { abort(); }
int x86_decode_ext(u64 rip, Insn *in, const u8 *b, int avail) { abort(); }
int x86_ext_insn_len(const u8 *b, int avail, bool compat, bool *ud) { abort(); }
static u8 bytes[32];
const u8 *tr_fetch_fast(u64 va, int *avail) { *avail = 15; return bytes; }
int tr_fetch(u64 va, u8 *out, int n) { memcpy(out, bytes, n); return n; }

static u32 code[96];
static int generate(int n, int live, int op) {
    Insn in;
    x86_decode(0x1000, &in);
    assert(in.op == op && in.next == 0x1000u + n);
    tr_cc = code;
    emit_int(&in, live);
    return (int)(tr_cc - code);
}

static void shift(int width, bool double_shift, int kind, bool memory, int count) {
    int n = 0;
    if (width == 2) bytes[n++] = 0x66;
    if (width == 8) bytes[n++] = 0x48;
    if (double_shift) {
        bytes[n++] = 0x0f;
        bytes[n++] = kind ? 0xac : 0xa4;
    } else {
        bytes[n++] = width == 1 ? 0xc0 : 0xc1;
    }
    bytes[n++] = (memory ? 0x03 : 0xc3) | ((double_shift ? 2 : kind) << 3);
    bytes[n++] = count;
    int words = generate(n, F_ARITH, double_shift ? OP_SHD : OP_SHIFT);
    if (memory) {
        // A fault on either access must precede every change to guest state.
        u32 store = (u32)log2sz(width) << 30 | 0x39000000u | (3 << 5) | S0;
        assert(words == 2 && code[0] == (store | (1 << 22)) && code[1] == store);
    } else {
        assert(words == (width == 4));
        if (words) assert(code[0] == 0x2a0303e3u); // mov w3, w3
    }
}

static void popcnt(int width, int src, int dst, bool memory, int live) {
    int n = 0;
    bytes[n++] = 0xf3;
    if (width == 8) bytes[n++] = 0x48;
    bytes[n++] = 0x0f;
    bytes[n++] = 0xb8;
    bytes[n++] = (memory ? 0 : 0xc0) | (dst << 3) | src;
    int words = generate(n, live, OP_POPCNT);
    int i = 0;
    if (memory) {
        assert(code[i++] == ((width == 8 ? 0xf9400000u : 0xb9400000u) | src << 5 | S0));
        src = S0;
    }
    assert(code[i++] == ((width == 8 ? 0xdac01c00u : 0x5ac01c00u) | src << 5 | dst));
    if (live & F_NZCV) {
        assert(code[i++] == (0x6a00001fu | dst << 16 | dst << 5)); // tst wd, wd
        if (live & F_C) assert(code[i++] == 0xd500401fu);
    }
    if (live & (F_P | F_A)) assert(code[i++] == (0xd2800020u | R_PF));
    if (live & F_A) assert(code[i++] == (0xaa0003e0u | R_PF << 16 | R_AF));
    assert(i == words);
}

int main(void) {
    unsigned shifts = 0, popcounts = 0;
    for (int mode = 0; mode <= 1; ++mode) {
        tr_compat = mode;
        for (int width = 1; width <= (mode ? 4 : 8); width *= 2) {
            for (int mem = 0; mem < 2; mem++) {
                for (int count = 0; count < 256; count += width == 8 ? 64 : 32) {
                    for (int kind = 0; kind < (width == 1 ? 8 : 10); ++kind) {
                        shift(width, kind >= 8, kind & 7, mem, count);
                        shifts++;
                    }
                }
                if (width >= 4)
                    for (int live = 0; live <= F_ARITH; ++live)
                        for (int dst = 0; dst < 8; ++dst) {
                            popcnt(width, 3, dst, mem, live);
                            popcounts++;
                        }
            }
        }
    }
    printf("PASS %u masked-zero shifts, %u CSSC POPCNT forms and live-flag masks\n", shifts, popcounts);
    return 0;
}
