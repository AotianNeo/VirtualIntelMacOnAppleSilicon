// Build with -O2 -Wl,-dead_strip -I ../Sources/CEngine -I ../Sources/CEngine/include
// from Tests. No guest, AOT file or hypervisor entitlement required.
#include "../Sources/CEngine/tier2.c"

_Thread_local bool tr_compat;
u16 ext_insn_written_gprs(const Insn *in) { abort(); }
bool tr_x87_insn_info(const Insn *in, int *d, int *req, bool *st, int *b, bool *eax) { abort(); }

static int failures;
#define CHECK(e) do { if (!(e)) { fprintf(stderr, "FAIL %d: %s\n", __LINE__, #e); ++failures; } } while (0)
static bool plan(Insn store, u64 address, u8 bytes, T2GuardExpr *guards, int *count) {
    int iter_count = 0;
    const u8 kind = T2_K_NORMAL;
    T2GuardExpr iter[T2_MAX_ITER_GUARDS];
    *count = 0;
    return t2_collect_licm_alias_guards(&store, &kind, 1, 1, 0, 0xff, 0, address, bytes,
                                        guards, count, T2_MAX_PRE_GUARDS, iter, &iter_count, T2_MAX_ITER_GUARDS);
}

int main(void) {
    Insn store = {.op=OP_MOV, .memop=true, .no_index=true, .riprel=true, .sz=4, .next=0x3000};
    T2GuardExpr guards[T2_MAX_PRE_GUARDS];
    int n;
    // A write to 0x3000 can change a loop-invariant load starting on 0x2000.
    for (u8 width = 4; width <= 32; width *= 2) {
        CHECK(!plan(store, 0x3001 - width, width, guards, &n));
        CHECK(plan(store, 0x3000 - width, width, guards, &n) && n == 0);
    }
    store.next = 0x2fff;
    CHECK(!plan(store, 0x3000, 8, guards, &n));
    store.next = 0x9000;
    store.seg = 1;
    CHECK(!plan(store, 0x3000, 8, guards, &n));
    store.seg = 0;
    store.riprel = false;
    store.no_base = true;
    store.disp = 0x2fff;
    CHECK(plan(store, 0x3000, 8, guards, &n) && n == 1 && guards[0].abs_page == 0x2000 &&
          guards[0].ref_abs_page == 0x3000 && guards[0].scale == 0);
    // Fixed-address stores also require a guard before an AOT rebase.
    store.disp = 0x20000;
    CHECK(plan(store, 0x3000, 8, guards, &n) && n == 1 && guards[0].abs_page == 0x20000);
    Insn a = {.memop=true, .base=1, .no_index=true, .disp=INT32_MIN};
    Insn b = a;
    b.disp = INT32_MAX;
    CHECK(t2_mem_provably_disjoint(&a, 4, &b, 4));
    tr_compat = true;
    CHECK(!t2_mem_provably_disjoint(&a, 4, &b, 4));
    CHECK(!t2_mem_provably_disjoint(&b, 4, &a, 4));
    CHECK(t2_mem_provably_disjoint(&a, 4, &b, 1));
    b.disp -= 3;
    CHECK(t2_mem_provably_disjoint(&a, 4, &b, 4));
    Insn bit = {.op=OP_BT, .memop=true, .base=5, .sz=4, .disp=32};
    // A register index of -256 accesses [rbp], even with ModR/M disp=32.
    CHECK(t2_dynamic_bit_address(&bit));
    bit.has_imm = true;
    CHECK(!t2_dynamic_bit_address(&bit));
    bit.has_imm = false;
    bit.rm_reg = true;
    CHECK(!t2_dynamic_bit_address(&bit));
    if (failures) return 1;
    puts("PASS Tier-2 LICM page boundaries, relocation guards and disp32 wrap");
    return 0;
}
