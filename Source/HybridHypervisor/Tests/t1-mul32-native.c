// Run the exact Tier-1 words from t1-int-edges.c on Apple Silicon, with no JIT or VM.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

// x0-x3 hold guest registers, x21/x25 hold lazy PF/AF. Preserve the host ABI.
#define STUB(name, words)                                                                 \
    extern void name(uint64_t *);                                                         \
    __asm__(".text\n.p2align 2\n.globl _" #name "\n_" #name ":\n"                           \
            "stp x21,x22,[sp,#-48]!\nstp x23,x24,[sp,#16]\nstr x25,[sp,#32]\n"             \
            "mov x9,x0\nldp x0,x1,[x9]\nldp x2,x3,[x9,#16]\n"                              \
            "ldr x10,[x9,#32]\nmsr nzcv,x10\nldp x21,x25,[x9,#40]\n"                       \
            words                                                                          \
            "mrs x10,nzcv\nstr x10,[x9,#32]\nstp x21,x25,[x9,#40]\n"                       \
            "stp x0,x1,[x9]\nstp x2,x3,[x9,#16]\n"                                        \
            "ldr x25,[sp,#32]\nldp x23,x24,[sp,#16]\nldp x21,x22,[sp],#48\nret\n");
#define MUL32(id, op, dst, src, imm, flags, before, after) STUB(slow##id, before) STUB(fast##id, after)
#include "mul32.inc"
#undef MUL32

static const struct {
    int op, dst, src;
    uint32_t imm;
    int flags;
    void (*run[2])(uint64_t *);
} cases[] = {
#define MUL32(id, op, dst, src, imm, flags, before, after) {op, dst, src, imm, flags, {slow##id, fast##id}},
#include "mul32.inc"
#undef MUL32
};

int main(void) {
    size_t page = (size_t)getpagesize();
    char *p = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (p == MAP_FAILED || mprotect(p + page, page, PROT_NONE)) {
        perror("MUL32 guard page");
        return 1;
    }
    uint32_t *mem = (uint32_t *)(p + page - 4); // any widening would touch the guard page
    const uint32_t terms[] = {0, 1, 2, 0xffff, 0x10000, INT32_MAX, 0x80000000, 0xfffffffe, UINT32_MAX, 0x9e3779b9};
    const unsigned count = sizeof(terms) / sizeof(*terms);
    unsigned pairs = 0;
    for (unsigned i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        int op = cases[i].op, dst = cases[i].dst, src = cases[i].src;
        for (unsigned j = 0; j < count * count; ++j) {
            uint32_t a = terms[j / count], b = terms[j % count];
            *mem = b;
            uint64_t input[] = {0x1111111111111111ULL, 0x2222222222222222ULL, 0x3333333333333333ULL,
                                (uintptr_t)mem, 0xb0000000, 0xabcd, 0x4321};
            if (src != 3) input[src] = 0xaaaaaaaa00000000ULL | b;
            input[dst] = 0x5555555500000000ULL | a;
            if (src != 3) b = (uint32_t)input[src]; // includes src == dst
            if (op == 0x6b || op == 0x69) a = cases[i].imm;
            uint64_t full = op == 4 ? (uint64_t)a * b : (uint64_t)((int64_t)(int32_t)a * (int32_t)b);
            uint64_t low = op == 4 ? (uint32_t)full : (uint64_t)(int64_t)(int32_t)full;
            uint64_t want[7], got[7];
            memcpy(want, input, sizeof(want));
            want[dst] = (uint32_t)full;
            if (op == 4 || op == 5) want[2] = full >> 32;
            if (cases[i].flags) {
                // N/Z follow the old comparison, ARM C = !x86_CF, V = x86_OF.
                want[4] = (((full - low) >> 63) << 31) | (full == low ? 0x60000000 : 0x10000000);
            }
            for (int peep = 0; peep <= 1; ++peep) {
                memcpy(got, input, sizeof(got));
                cases[i].run[peep](got);
                if (memcmp(want, got, sizeof(want)) || *mem != terms[j % count]) {
                    fprintf(stderr, "FAIL MUL32 case %u operands %08x %08x peep=%d\n", i, a, b, peep);
                    return 1;
                }
            }
            ++pairs;
        }
    }
    munmap(p, 2 * page);
    printf("PASS %u native MUL/IMUL peep pairs against C reference (GPR, NZCV, lazy flags)\n", pairs);
    return 0;
}
