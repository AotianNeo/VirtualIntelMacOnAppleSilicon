/*
 * Deterministic regression suite for PR #10 ("deliver an acknowledged interrupt
 * before honouring a stop") and its companion interrupt/stop invariants:
 *   1: exit_check ack + synchronous stop_requested delivers vector before boundary stop
 *   2: HC_IRQ has_interrupt_waiting() setting stop_requested skips acknowledge_interrupt(),
 *      and resuming after clearing stop delivers the vector exactly once
 *   3: SVC_HLT with unmapped next page + ack + stop delivers waking IRQ at next before #PF
 *   4: SVC_HLT waking only on stop_requested (no IRQ) stops at hlt_rip without false delivery
 *   5: deliver() target FB_FETCH_NOT_RAM clears stop_requested on HC_FALLBACK
 *   6: legacy32 unsupported task gate (with valid TSS descriptor) surfaces vector via state.pending_irq
 *   7: engine_forget_all() clears nonzero irq_pending (non-hybrid) and irq_line
 *   8: engine_forget_all() clears nonzero fallback_irq (pending_irq) and irq_line
 *   9: SVC_HLT hybrid wakeup lets higher-priority host IRQ (0xD0) beat lower fast IPI (0x40)
 *  10: SVC_HLT hybrid wakeup lets stop_requested beat an unacknowledged fast IPI (0x40)
 *      and engine_forget_all() clears verified nonzero irq_shadow (1 -> 0)
 *  11: legacy32 unsupported task gate at valid return eip == 0 still hands off via HC_FALLBACK
 *  12: SVC_HLT hybrid fast-IPI positive control (0x40 with no host IRQ or stop delivers cleanly)
 */
#include "engine_api.h"
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RAM_BYTES   (64ULL << 20)
#define PML4_GPA    0x10000ULL
#define PDPT_GPA    0x11000ULL
#define PD_GPA      0x12000ULL
#define PT_BASE_GPA 0x13000ULL

#define GDT_GPA     0x20000ULL
#define IDT_GPA     0x21000ULL
#define TSS32_GPA   0x22000ULL

#define CODE_MAIN   0x30000ULL
#define CODE_ISR40  0x31000ULL
#define CODE_ISRD0  0x32000ULL
#define CODE_ISRPF  0x33000ULL
#define CODE_ISRDF  0x34000ULL
#define CODE_HLT_PG 0x35000ULL
#define UNMAPPED_PG 0x36000ULL
#define DEV_ISR40   0x37000ULL

#define STACK_PG    0x40000ULL
#define STACK_TOP   0x40F00ULL
#define SHARED_PG   0x50000ULL

#define PTE_P  (1ULL << 0)
#define PTE_RW (1ULL << 1)
#define PTE_A  (1ULL << 5)
#define PTE_D  (1ULL << 6)

#define CHECK(cond, fmt, ...)                                                                  \
    do {                                                                                       \
        if (!(cond)) {                                                                         \
            fprintf(stderr, "FAIL %s:%d: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__);       \
            exit(1);                                                                           \
        }                                                                                      \
    } while (0)

typedef struct {
    uint16_t off0;
    uint16_t sel;
    uint8_t ist;
    uint8_t attr;
    uint16_t off1;
    uint32_t off2;
    uint32_t reserved;
} __attribute__((packed)) IdtGate;

typedef struct {
    EngineHandle *h;
    uint8_t *ram;
    int pending_vec;
    uint32_t apic_isr[8];
    int ack_calls;
    int has_irq_calls;
    int eoi_calls;
    int wait_calls;
    bool stop_in_ack;
    bool stop_in_has_irq;
    bool stop_set_in_has_irq;
    bool allow_hc_hlt;
    bool wait_sets_irq;
    int wait_irq_vec;
    bool wait_sets_stop;
    bool wait_sets_fast_ipi;
    uint8_t wait_fast_ipi_vec;
    bool normal_exit;
    uint32_t fault_exit;
    bool nonhybrid_arm_boundary;
    /* Shared APIC pointers for hybrid fast-IPI / priority arbitration tests */
    uint32_t *sh_tpr;
    uint32_t *sh_irr_prio;
    uint32_t *fast_host_irr;
    uint32_t *fast_irr;
    uint32_t *fast_irr_prio;
    uint32_t *fast_in_engine;
    uint32_t *fast_apic_active;
    uint32_t *fast_apic_id;
    uint32_t *fast_apic_ldr;
    uint32_t *fast_apic_dfr;
} Harness;

static void isr_set(Harness *ctx, int vec) {
    if (vec >= 0 && vec < 256) ctx->apic_isr[vec >> 5] |= (1u << (vec & 31));
}
static bool isr_test(const Harness *ctx, int vec) {
    if (vec >= 0 && vec < 256) return (ctx->apic_isr[vec >> 5] & (1u << (vec & 31))) != 0;
    return false;
}
static void isr_eoi(Harness *ctx) {
    for (int v = 255; v >= 0; v--) {
        if (isr_test(ctx, v)) {
            ctx->apic_isr[v >> 5] &= ~(1u << (v & 31));
            return;
        }
    }
}

static int parse_debug_int(const char *dbg, const char *key) {
    const char *p = strstr(dbg, key);
    CHECK(p != NULL, "missing key '%s' in debug text: %s", key, dbg);
    const char *start = p + strlen(key);
    char *end = NULL;
    errno = 0;
    long v = strtol(start, &end, 0);
    CHECK(errno == 0 && end != start, "invalid integer for '%s' in debug text: %s", key, dbg);
    CHECK(*end == ' ' || *end == '\n' || *end == '\0',
          "unexpected terminator '%c' after '%s' in debug text", *end, key);
    CHECK(v >= INT_MIN && v <= INT_MAX, "out-of-range integer %ld for '%s'", v, key);
    return (int)v;
}

static uint64_t cb_mmio_read(void *op, uint64_t gpa, unsigned sz) { (void)op; (void)gpa; (void)sz; return 0; }
static void cb_mmio_write(void *op, uint64_t gpa, unsigned sz, uint64_t val) { (void)op; (void)gpa; (void)sz; (void)val; }
static uint32_t cb_port_read(void *op, uint16_t port, unsigned sz) { (void)op; (void)port; (void)sz; return 0; }

static void cb_port_write(void *op, uint16_t port, unsigned sz, uint32_t val) {
    Harness *ctx = (Harness *)op;
    (void)sz;
    if (port == 0x80) {
        ctx->pending_vec = (int)(val & 0xffu);
        if (ctx->nonhybrid_arm_boundary) {
            engine_request_boundary(ctx->h);
        } else {
            engine_set_irq_line(ctx->h, true);
        }
    } else if (port == 0x81) {
        ctx->eoi_calls++;
        isr_eoi(ctx);
    } else if (port == 0xF4) {
        ctx->normal_exit = true;
        engine_request_exit(ctx->h);
    } else if (port == 0xF5) {
        ctx->fault_exit = val & 0xffu;
        engine_request_exit(ctx->h);
    }
}

static bool cb_read_msr(void *op, uint32_t msr, uint64_t *val) { (void)op; (void)msr; *val = 0; return false; }
static bool cb_write_msr(void *op, uint32_t msr, uint64_t val) { (void)op; (void)msr; (void)val; return false; }
static void cb_cpuid(void *op, uint32_t l, uint32_t sl, uint32_t out[4]) { (void)op; (void)l; (void)sl; memset(out, 0, 16); }

static bool cb_has_irq(void *op) {
    Harness *ctx = (Harness *)op;
    ctx->has_irq_calls++;
    if (ctx->stop_in_has_irq && ctx->pending_vec >= 0) {
        ctx->stop_set_in_has_irq = true;
        engine_request_boundary_local(ctx->h);
    }
    return ctx->pending_vec >= 0;
}

static int cb_ack_irq(void *op) {
    Harness *ctx = (Harness *)op;
    ctx->ack_calls++;
    if (ctx->pending_vec < 0) return -1;
    int v = ctx->pending_vec;
    ctx->pending_vec = -1;
    if (ctx->sh_irr_prio) {
        __atomic_store_n(ctx->sh_irr_prio, 0u, __ATOMIC_SEQ_CST);
    }
    isr_set(ctx, v);
    if (ctx->stop_in_ack) {
        engine_request_boundary_local(ctx->h);
    }
    return v;
}

static bool cb_wait_irq(void *op, uint64_t deadline_ns) {
    Harness *ctx = (Harness *)op;
    (void)deadline_ns;
    ctx->wait_calls++;
    if (!ctx->allow_hc_hlt) return false;
    if (ctx->wait_sets_fast_ipi && ctx->fast_host_irr && ctx->fast_irr_prio) {
        ctx->wait_sets_fast_ipi = false;
        uint8_t fv = ctx->wait_fast_ipi_vec;
        __atomic_fetch_or(&ctx->fast_host_irr[fv >> 5], 1u << (fv & 31), __ATOMIC_SEQ_CST);
        __atomic_store_n(ctx->fast_irr_prio, (uint32_t)(fv & 0xf0u), __ATOMIC_SEQ_CST);
    }
    if (ctx->wait_sets_irq) {
        ctx->wait_sets_irq = false;
        int v = ctx->wait_irq_vec ? ctx->wait_irq_vec : 0x40;
        ctx->pending_vec = v;
        if (ctx->sh_irr_prio) {
            __atomic_store_n(ctx->sh_irr_prio, (uint32_t)(v & 0xf0), __ATOMIC_SEQ_CST);
        }
        engine_set_irq_line(ctx->h, true);
    }
    if (ctx->wait_sets_stop) {
        ctx->wait_sets_stop = false;
        engine_request_boundary_local(ctx->h);
    }
    return true;
}

static void cb_apic_eoi(void *op, uint8_t vec) { (void)op; (void)vec; }
static void cb_apic_icr(void *op, uint64_t icr) { (void)op; (void)icr; }

static uint64_t *pte_ptr(uint8_t *ram, uint64_t va) {
    uint64_t pd_idx = (va >> 21) & 0x1ff;
    uint64_t pt_idx = (va >> 12) & 0x1ff;
    return (uint64_t *)(ram + PT_BASE_GPA + pd_idx * 4096 + pt_idx * 8);
}

static void set_idt_gate(uint8_t *ram, uint8_t vec, uint64_t handler) {
    IdtGate *idt = (IdtGate *)(ram + IDT_GPA);
    idt[vec].off0 = (uint16_t)(handler & 0xffff);
    idt[vec].sel = 0x08;
    idt[vec].ist = 0;
    idt[vec].attr = 0x8E;
    idt[vec].off1 = (uint16_t)((handler >> 16) & 0xffff);
    idt[vec].off2 = (uint32_t)((handler >> 32) & 0xffffffff);
    idt[vec].reserved = 0;
}

static void setup_tables_and_stubs(uint8_t *ram) {
    memset(ram, 0, 0x60000);
    uint64_t *pml4 = (uint64_t *)(ram + PML4_GPA);
    uint64_t *pdpt = (uint64_t *)(ram + PDPT_GPA);
    uint64_t *pd = (uint64_t *)(ram + PD_GPA);
    pml4[0] = PDPT_GPA | PTE_P | PTE_RW | PTE_A;
    pdpt[0] = PD_GPA | PTE_P | PTE_RW | PTE_A;
    for (int i = 0; i < 8; i++) {
        uint64_t pt_gpa = PT_BASE_GPA + (uint64_t)i * 4096;
        pd[i] = pt_gpa | PTE_P | PTE_RW | PTE_A;
        uint64_t *pt = (uint64_t *)(ram + pt_gpa);
        for (int j = 0; j < 512; j++) {
            uint64_t gpa = ((uint64_t)i << 21) | ((uint64_t)j << 12);
            pt[j] = gpa | PTE_P | PTE_RW | PTE_A | PTE_D;
        }
    }
    uint64_t *gdt = (uint64_t *)(ram + GDT_GPA);
    gdt[0] = 0;
    gdt[1] = 0x00AF9A000000FFFFULL;
    gdt[2] = 0x00CF92000000FFFFULL;

    set_idt_gate(ram, 0x40, CODE_ISR40);
    set_idt_gate(ram, 0xD0, CODE_ISRD0);
    set_idt_gate(ram, 0x0E, CODE_ISRPF);
    set_idt_gate(ram, 0x08, CODE_ISRDF);

    /* CODE_ISR40: inc [0x50000]; out 0x81, al (EOI); iretq */
    static const uint8_t isr40[] = {
        0x50,
        0x48, 0xFF, 0x04, 0x25, 0x00, 0x00, 0x05, 0x00,
        0xE6, 0x81,
        0x58,
        0x48, 0xCF
    };
    memcpy(ram + CODE_ISR40, isr40, sizeof(isr40));

    /* CODE_ISRD0: inc [0x50008]; out 0x81, al (EOI); iretq */
    static const uint8_t isrD0[] = {
        0x50,
        0x48, 0xFF, 0x04, 0x25, 0x08, 0x00, 0x05, 0x00,
        0xE6, 0x81,
        0x58,
        0x48, 0xCF
    };
    memcpy(ram + CODE_ISRD0, isrD0, sizeof(isrD0));

    /* CODE_ISRPF: inc [0x50010]; mov al, 0xEE; out 0xF5, al (distinct fault port!) */
    static const uint8_t isrPF[] = {
        0x48, 0xFF, 0x04, 0x25, 0x10, 0x00, 0x05, 0x00,
        0xB0, 0xEE,
        0xE6, 0xF5,
        0xEB, 0xFE
    };
    memcpy(ram + CODE_ISRPF, isrPF, sizeof(isrPF));

    /* CODE_ISRDF: mov al, 0xDF; out 0xF5, al (distinct fault port!) */
    static const uint8_t isrDF[] = { 0xB0, 0xDF, 0xE6, 0xF5, 0xEB, 0xFE };
    memcpy(ram + CODE_ISRDF, isrDF, sizeof(isrDF));
}

static EngineHandle *make_engine_ex(Harness *ctx, bool hybrid, bool mark_dev_isr40) {
    EngineConfig cfg = {
        .ram_bytes = RAM_BYTES,
        .ram_host = NULL,
        .kernel_model = true,
        .precise_flags = true,
        .tso = true,
        .tzcnt_lzcnt = false,
        .ram_below_4g = 0,
        .hybrid = hybrid,
    };
    EngineMachineOps ops = {
        .opaque = ctx,
        .mmio_read = cb_mmio_read,
        .mmio_write = cb_mmio_write,
        .port_read = cb_port_read,
        .port_write = cb_port_write,
        .read_msr = cb_read_msr,
        .write_msr = cb_write_msr,
        .cpuid = cb_cpuid,
        .acknowledge_interrupt = cb_ack_irq,
        .has_interrupt_waiting = cb_has_irq,
        .wait_for_interrupt = cb_wait_irq,
        .apic_eoi = cb_apic_eoi,
        .apic_icr = cb_apic_icr,
        .apic_tpr = NULL,
        .vmport = NULL,
        .apic_fast_ipi_wake = NULL,
    };
    EngineHandle *h = engine_create(&cfg, &ops);
    CHECK(h != NULL, "engine_create failed");
    ctx->h = h;
    ctx->ram = (uint8_t *)engine_ram(h);
    if (mark_dev_isr40) {
        engine_mark_device(h, DEV_ISR40, 0x1000);
    }
    setup_tables_and_stubs(ctx->ram);
    return h;
}

static EngineHandle *make_engine(Harness *ctx, bool mark_dev_isr40) {
    return make_engine_ex(ctx, true, mark_dev_isr40);
}

static void init_state64(EngineHandle *h, uint64_t rip, uint64_t rflags) {
    EngineX86State s;
    memset(&s, 0, sizeof(s));
    engine_get_state(h, &s);
    s.rip = rip;
    s.gpr[4] = STACK_TOP;
    s.rflags = rflags;
    s.cr0 = 0x80010033ULL;
    s.cr3 = PML4_GPA;
    s.cr4 = 0x620ULL;
    s.efer = 0xD01ULL;
    s.gdt_base = GDT_GPA;
    s.gdt_limit = 0x17;
    s.idt_base = IDT_GPA;
    s.idt_limit = 256 * 16 - 1;
    s.sel[1] = 0x08;
    s.sel[2] = 0x10;
    s.cpl = 0;
    s.mxcsr = 0x1F80;
    s.fcw = 0x37F;
    engine_set_state(h, &s);
}

static uint64_t make_tss32_desc(uint32_t base, uint32_t limit) {
    /* Present, DPL=0, S=0, type=9 (available 32-bit TSS) */
    uint64_t lo = (limit & 0xffffu) | (((uint64_t)(base & 0xffffffu)) << 16);
    uint64_t hi = (0x89ULL << 40) | (((uint64_t)((limit >> 16) & 0xfu)) << 48) |
                  (((uint64_t)(base >> 24)) << 56);
    return lo | hi;
}

static void setup_legacy32_task_gate_env(Harness *ctx, uint64_t entry_rip) {
    uint32_t *pd32 = (uint32_t *)(ctx->ram + 0x15000);
    uint32_t *pt32 = (uint32_t *)(ctx->ram + 0x16000);
    memset(pd32, 0, 4096);
    memset(pt32, 0, 4096);
    pd32[0] = 0x16000u | 0x23u;
    for (uint32_t j = 0; j < 1024; j++) {
        pt32[j] = (j << 12) | 0x63u;
    }
    uint64_t *gdt = (uint64_t *)(ctx->ram + GDT_GPA);
    gdt[0] = 0;
    gdt[1] = 0x00CF9A000000FFFFULL; /* 0x08: flat 32-bit code */
    gdt[2] = 0x00CF92000000FFFFULL; /* 0x10: flat 32-bit data */
    gdt[3] = make_tss32_desc((uint32_t)TSS32_GPA, 0x67u); /* 0x18: valid available 32-bit TSS */

    /* Minimal valid 32-bit TSS at TSS32_GPA */
    memset(ctx->ram + TSS32_GPA, 0, 0x68);
    *(uint32_t *)(ctx->ram + TSS32_GPA + 0x1C) = 0x15000u;     /* CR3 */
    *(uint32_t *)(ctx->ram + TSS32_GPA + 0x20) = (uint32_t)CODE_ISR40; /* EIP */
    *(uint32_t *)(ctx->ram + TSS32_GPA + 0x24) = 0x002u;       /* EFLAGS */
    *(uint32_t *)(ctx->ram + TSS32_GPA + 0x38) = (uint32_t)STACK_TOP;  /* ESP */
    *(uint16_t *)(ctx->ram + TSS32_GPA + 0x4C) = 0x08u;        /* CS */
    *(uint16_t *)(ctx->ram + TSS32_GPA + 0x50) = 0x10u;        /* SS */

    uint64_t *idt32 = (uint64_t *)(ctx->ram + IDT_GPA);
    memset(idt32, 0, 256 * 8);
    idt32[0x40] = (0x8500ULL << 32) | (0x18ULL << 16); /* Present 32-bit Task Gate -> TSS sel 0x18 */

    EngineX86State s;
    memset(&s, 0, sizeof(s));
    engine_get_state(ctx->h, &s);
    s.rip = entry_rip;
    s.gpr[4] = STACK_TOP;
    s.rflags = 0x202ULL;
    s.cr0 = 0x80010033ULL;
    s.cr3 = 0x15000ULL;
    s.cr4 = 0x00000600ULL;
    s.efer = 0x0ULL;
    s.compat = 1;
    s.gdt_base = GDT_GPA;
    s.gdt_limit = 0x1F; /* covers descriptors 0..3 including TSS selector 0x18 */
    s.idt_base = IDT_GPA;
    s.idt_limit = 256 * 8 - 1;
    s.sel[1] = 0x08;
    s.sel[2] = 0x10;
    s.cpl = 0;
    s.mxcsr = 0x1F80;
    s.fcw = 0x37F;
    engine_set_state(ctx->h, &s);
}

/* Case 1: exit_check ack + synchronous stop_requested delivers vector before boundary stop */
static void test_ack_stop_race(void) {
    Harness ctx = {0};
    ctx.pending_vec = -1;
    ctx.stop_in_ack = true;
    EngineHandle *h = make_engine(&ctx, false);

    static const uint8_t code[] = {
        0xB0, 0x40, /* mov al, 0x40 */
        0xE6, 0x80, /* out 0x80, al */
        0x90, 0x90, /* nop; nop */
        0xE6, 0xF4, /* out 0xF4, al */
        0xEB, 0xFE
    };
    memcpy(ctx.ram + CODE_MAIN, code, sizeof(code));
    init_state64(h, CODE_MAIN, 0x202ULL);

    EngineRunResult r1 = engine_run(h);
    EngineX86State s;
    engine_get_state(h, &s);
    char dbg[2048] = {0};
    engine_debug_text(h, dbg, sizeof(dbg));
    CHECK(r1 == ENGINE_RUN_BOUNDARY, "expected BOUNDARY, got %d", (int)r1);
    CHECK(s.rip == CODE_ISR40, "expected handler entry 0x%" PRIx64 ", got 0x%" PRIx64, CODE_ISR40, s.rip);
    CHECK((s.rflags & 0x200) == 0, "expected IF=0 after interrupt gate");
    CHECK(parse_debug_int(dbg, "irq_pending ") == 0, "expected irq_pending=0, dbg=%s", dbg);
    CHECK(s.pending_irq == 0, "expected pending_irq=0, got %u", s.pending_irq);
    CHECK(ctx.ack_calls == 1 && isr_test(&ctx, 0x40), "expected vector 0x40 acknowledged in ISR");

    engine_set_state(h, &s);
    EngineRunResult r2 = engine_run(h);
    uint64_t *cnt = (uint64_t *)(ctx.ram + SHARED_PG);
    CHECK(r2 == ENGINE_RUN_EXIT && ctx.normal_exit && ctx.fault_exit == 0,
          "expected clean normal EXIT, got r2=%d normal=%d fault=0x%x",
          (int)r2, ctx.normal_exit, ctx.fault_exit);
    CHECK(cnt[0] == 1, "expected irq40_cnt=1, got %" PRIu64, cnt[0]);
    CHECK(!isr_test(&ctx, 0x40) && ctx.eoi_calls == 1, "expected clean EOI of 0x40");
    engine_destroy(h);
}

/* Case 2: HC_IRQ has_interrupt_waiting setting stop_requested skips ack; resume delivers once */
static void test_hc_irq_stop_skips_ack(void) {
    Harness ctx = {0};
    ctx.pending_vec = -1;
    ctx.stop_in_has_irq = true;
    EngineHandle *h = make_engine(&ctx, false);

    static const uint8_t code[] = {
        0xB0, 0x40, /* mov al, 0x40 */
        0xE6, 0x80, /* out 0x80, al */
        0x90, 0x90, /* nop; nop */
        0xE6, 0xF4, /* out 0xF4, al */
        0xEB, 0xFE
    };
    memcpy(ctx.ram + CODE_MAIN, code, sizeof(code));
    init_state64(h, CODE_MAIN, 0x202ULL);

    EngineRunResult r1 = engine_run(h);
    EngineX86State s;
    engine_get_state(h, &s);
    char dbg[2048] = {0};
    engine_debug_text(h, dbg, sizeof(dbg));
    CHECK(r1 == ENGINE_RUN_BOUNDARY, "expected BOUNDARY, got %d", (int)r1);
    CHECK(ctx.has_irq_calls > 0 && ctx.stop_set_in_has_irq,
          "expected has_interrupt_waiting to fire and set stop_requested");
    CHECK(ctx.pending_vec == 0x40, "expected vector 0x40 still pending, got %d", ctx.pending_vec);
    CHECK(ctx.ack_calls == 0, "expected 0 ack calls when stop_requested set by has_irq, got %d", ctx.ack_calls);
    CHECK(!isr_test(&ctx, 0x40), "vector 0x40 must stay in IRR, not ISR");
    CHECK(s.rip != CODE_ISR40, "must stop at pre-IRQ RIP, not inside handler (rip=0x%" PRIx64 ")", s.rip);
    CHECK((s.rflags & 0x200) != 0, "expected IF=1 at pre-IRQ boundary");
    CHECK(parse_debug_int(dbg, "irq_pending ") == 0, "expected irq_pending=0");

    /* Clear the stop trigger and resume: vector 0x40 must now be delivered exactly once */
    ctx.stop_in_has_irq = false;
    engine_set_state(h, &s);
    EngineRunResult r2 = engine_run(h);
    uint64_t *cnt = (uint64_t *)(ctx.ram + SHARED_PG);
    CHECK(r2 == ENGINE_RUN_EXIT && ctx.normal_exit && ctx.fault_exit == 0,
          "expected clean normal EXIT on resume, got r2=%d normal=%d fault=0x%x",
          (int)r2, ctx.normal_exit, ctx.fault_exit);
    CHECK(ctx.ack_calls == 1 && cnt[0] == 1 && !isr_test(&ctx, 0x40),
          "expected exact single delivery after resume: acks=%d cnt=%" PRIu64, ctx.ack_calls, cnt[0]);
    engine_destroy(h);
}

/* Case 3: SVC_HLT with unmapped next page + ack + stop delivers waking IRQ before any #PF */
static void test_hlt_unmapped_next_delivers_irq_first(void) {
    Harness ctx = {0};
    ctx.pending_vec = -1;
    ctx.allow_hc_hlt = true;
    ctx.wait_sets_irq = true;
    ctx.wait_irq_vec = 0x40;
    ctx.stop_in_ack = true;
    EngineHandle *h = make_engine(&ctx, false);

    *pte_ptr(ctx.ram, UNMAPPED_PG) = 0;
    ctx.ram[0x35FFE] = 0xFB; /* sti */
    ctx.ram[0x35FFF] = 0xF4; /* hlt; next RIP = 0x36000 (unmapped) */
    init_state64(h, 0x35FFEULL, 0x002ULL);

    EngineRunResult r1 = engine_run(h);
    EngineX86State s;
    engine_get_state(h, &s);
    char dbg[2048] = {0};
    engine_debug_text(h, dbg, sizeof(dbg));
    CHECK(r1 == ENGINE_RUN_BOUNDARY, "expected BOUNDARY, got %d", (int)r1);
    CHECK(s.rip == CODE_ISR40, "expected waking IRQ handler 0x%" PRIx64 ", got 0x%" PRIx64, CODE_ISR40, s.rip);
    CHECK((s.rflags & 0x200) == 0, "expected IF=0 after interrupt gate");
    CHECK(parse_debug_int(dbg, "irq_pending ") == 0, "expected irq_pending=0, dbg=%s", dbg);
    CHECK(ctx.ack_calls == 1 && ctx.wait_calls == 1, "expected 1 ack & 1 wait");
    CHECK(s.gpr[4] >= STACK_PG && s.gpr[4] <= STACK_PG + 4096 - 40,
          "unexpected stack pointer 0x%" PRIx64 " outside stack page", s.gpr[4]);
    uint64_t saved_rip = 0;
    memcpy(&saved_rip, ctx.ram + s.gpr[4], sizeof(saved_rip));
    CHECK(saved_rip == UNMAPPED_PG, "expected saved return RIP 0x%" PRIx64 ", got 0x%" PRIx64, UNMAPPED_PG, saved_rip);
    uint64_t *cnt = (uint64_t *)(ctx.ram + SHARED_PG);
    CHECK(cnt[2] == 0 && ctx.fault_exit == 0, "expected no #PF before waking IRQ delivery");
    engine_destroy(h);
}

/* Case 4: SVC_HLT waking only on stop_requested stops cleanly at hlt_rip without delivering IRQ */
static void test_hlt_stop_only_no_false_irq(void) {
    Harness ctx = {0};
    ctx.pending_vec = -1;
    ctx.allow_hc_hlt = true;
    ctx.wait_sets_stop = true;
    EngineHandle *h = make_engine(&ctx, false);

    ctx.ram[CODE_MAIN] = 0xF4;     /* hlt */
    ctx.ram[CODE_MAIN + 1] = 0xE6; /* out 0xF4, al */
    ctx.ram[CODE_MAIN + 2] = 0xF4;
    init_state64(h, CODE_MAIN, 0x202ULL);

    EngineRunResult r1 = engine_run(h);
    EngineX86State s;
    engine_get_state(h, &s);
    char dbg[2048] = {0};
    engine_debug_text(h, dbg, sizeof(dbg));
    CHECK(ctx.wait_calls == 1 && !ctx.wait_sets_stop,
          "expected HC_HLT wait callback to execute and trigger stop");
    CHECK(r1 == ENGINE_RUN_BOUNDARY, "expected BOUNDARY, got %d", (int)r1);
    CHECK(s.rip == CODE_MAIN, "expected boundary at hlt_rip 0x%" PRIx64 ", got 0x%" PRIx64, CODE_MAIN, s.rip);
    CHECK(ctx.ack_calls == 0, "expected no ack on stop-only HLT wake, got %d", ctx.ack_calls);
    CHECK(parse_debug_int(dbg, "irq_pending ") == 0, "expected irq_pending=0");
    CHECK(parse_debug_int(dbg, "stop_requested ") == 0, "expected stop_requested=0");
    engine_destroy(h);
}

/* Case 5: deliver() target FB_FETCH_NOT_RAM clears stop_requested on HC_FALLBACK */
static void test_deliver_fallback_clears_stop_requested(void) {
    Harness ctx = {0};
    ctx.pending_vec = -1;
    ctx.stop_in_ack = true;
    EngineHandle *h = make_engine(&ctx, true);

    set_idt_gate(ctx.ram, 0x40, DEV_ISR40);
    static const uint8_t code[] = {
        0xB0, 0x40, /* mov al, 0x40 */
        0xE6, 0x80, /* out 0x80, al */
        0x90, 0x90, /* nop; nop */
        0xE6, 0xF4, /* out 0xF4, al */
        0xEB, 0xFE
    };
    memcpy(ctx.ram + CODE_MAIN, code, sizeof(code));
    init_state64(h, CODE_MAIN, 0x202ULL);

    EngineRunResult r1 = engine_run(h);
    EngineX86State s1;
    engine_get_state(h, &s1);
    char dbg1[2048] = {0};
    engine_debug_text(h, dbg1, sizeof(dbg1));
    CHECK(r1 == ENGINE_RUN_FALLBACK, "expected FALLBACK, got %d", (int)r1);
    CHECK(s1.rip == DEV_ISR40, "expected rip=DEV_ISR40 0x%" PRIx64 ", got 0x%" PRIx64, DEV_ISR40, s1.rip);
    CHECK(parse_debug_int(dbg1, "irq_pending ") == 0, "expected irq_pending=0");
    CHECK(parse_debug_int(dbg1, "stop_requested ") == 0, "expected stop_requested=0 after HC_FALLBACK");
    CHECK(s1.pending_irq == 0, "expected pending_irq=0 after delivered frame");

    s1.rip = CODE_ISR40;
    engine_set_state(h, &s1);
    EngineRunResult r2 = engine_run(h);
    uint64_t *cnt = (uint64_t *)(ctx.ram + SHARED_PG);
    CHECK(r2 == ENGINE_RUN_EXIT && ctx.normal_exit && ctx.fault_exit == 0,
          "expected clean normal EXIT without redundant BOUNDARY, got r2=%d normal=%d fault=0x%x",
          (int)r2, ctx.normal_exit, ctx.fault_exit);
    CHECK(cnt[0] == 1, "expected irq40_cnt=1, got %" PRIu64, cnt[0]);
    engine_destroy(h);
}

/* Case 6: legacy32 unsupported task gate (with valid TSS descriptor) surfaces vector via state.pending_irq */
static void test_legacy32_task_gate_preserves_vector(void) {
    Harness ctx = {0};
    ctx.pending_vec = -1;
    ctx.stop_in_ack = true;
    EngineHandle *h = make_engine(&ctx, false);

    static const uint8_t code32[] = {
        0xB0, 0x40, /* mov al, 0x40 */
        0xE6, 0x80, /* out 0x80, al */
        0x90, 0x90, /* nop; nop */
        0xE6, 0xF4, /* out 0xF4, al */
        0xEB, 0xFE
    };
    memcpy(ctx.ram + CODE_MAIN, code32, sizeof(code32));
    setup_legacy32_task_gate_env(&ctx, CODE_MAIN);

    EngineRunResult r1 = engine_run(h);
    EngineX86State s1;
    engine_get_state(h, &s1);
    char dbg[2048] = {0};
    engine_debug_text(h, dbg, sizeof(dbg));
    CHECK(r1 == ENGINE_RUN_FALLBACK, "expected FALLBACK, got %d", (int)r1);
    CHECK(s1.gpr[4] == STACK_TOP, "expected untouched RSP before TCG task gate delivery");
    CHECK(parse_debug_int(dbg, "irq_pending ") == 0, "expected irq_pending=0");
    CHECK(parse_debug_int(dbg, "stop_requested ") == 0, "expected stop_requested=0");
    CHECK(s1.pending_irq == 0x41u, "expected state.pending_irq=0x41 (0x40+1), got 0x%x", s1.pending_irq);
    CHECK(ctx.ack_calls == 1 && isr_test(&ctx, 0x40), "expected 0x40 acknowledged in ISR");

    /* Host emulates delivery & clears pending_irq, then resumes: must finish cleanly */
    s1.pending_irq = 0;
    isr_eoi(&ctx);
    engine_set_state(h, &s1);
    EngineRunResult r2 = engine_run(h);
    CHECK(r2 == ENGINE_RUN_EXIT && ctx.normal_exit && ctx.fault_exit == 0,
          "expected clean EXIT after host handled pending_irq, got r2=%d", (int)r2);
    EngineX86State s2;
    engine_get_state(h, &s2);
    CHECK(s2.pending_irq == 0, "expected pending_irq=0 after resume");
    engine_destroy(h);
}

/* Case 7: engine_forget_all() clears verified nonzero irq_pending (non-hybrid) and irq_line */
static void test_forget_all_clears_irq_pending_and_line(void) {
    /* Part A: non-hybrid IF=0 + ack + boundary leaves genuine nonzero irq_pending == 0x41 */
    Harness ctx = {0};
    ctx.pending_vec = -1;
    ctx.nonhybrid_arm_boundary = true;
    EngineHandle *h = make_engine_ex(&ctx, false, false);

    static const uint8_t code[] = {
        0xB0, 0x40, /* mov al, 0x40 */
        0xE6, 0x80, /* out 0x80, al -> sets pending_vec=0x40 & engine_request_boundary() */
        0x90, 0x90, /* nop; nop */
        0xFB,       /* sti (after reset, must NOT inject stale 0x40) */
        0x90, 0x90,
        0xE6, 0xF4, /* out 0xF4, al */
        0xEB, 0xFE
    };
    memcpy(ctx.ram + CODE_MAIN, code, sizeof(code));
    init_state64(h, CODE_MAIN, 0x002ULL); /* IF=0 so non-hybrid mon_irq acks into irq_pending */

    EngineRunResult r1 = engine_run(h);
    CHECK(r1 == ENGINE_RUN_BOUNDARY, "expected BOUNDARY, got %d", (int)r1);
    char dbg1[2048] = {0};
    engine_debug_text(h, dbg1, sizeof(dbg1));
    CHECK(parse_debug_int(dbg1, "irq_pending ") == 0x41,
          "expected verified nonzero irq_pending=0x41 before forgetAll, dbg=%s", dbg1);

    engine_set_irq_line(h, true);
    char dbg_line[2048] = {0};
    engine_debug_text(h, dbg_line, sizeof(dbg_line));
    CHECK(parse_debug_int(dbg_line, "irq_line ") == 1,
          "expected verified nonzero irq_line=1 before forgetAll, dbg=%s", dbg_line);
    engine_forget_all(h);

    char dbg2[2048] = {0};
    engine_debug_text(h, dbg2, sizeof(dbg2));
    CHECK(parse_debug_int(dbg2, "irq_pending ") == 0, "expected irq_pending=0 after forgetAll");
    CHECK(parse_debug_int(dbg2, "irq_line ") == 0, "expected irq_line=0 after forgetAll");
    CHECK(parse_debug_int(dbg2, "fallback_irq ") == 0, "expected fallback_irq=0 after forgetAll");

    /* Resume and enable IF: stale 0x40 must NOT be delivered */
    EngineX86State s;
    engine_get_state(h, &s);
    engine_set_state(h, &s);
    EngineRunResult r2 = engine_run(h);
    uint64_t *cnt = (uint64_t *)(ctx.ram + SHARED_PG);
    CHECK(r2 == ENGINE_RUN_EXIT && ctx.normal_exit && ctx.fault_exit == 0,
          "expected clean EXIT after forgetAll, got r2=%d", (int)r2);
    CHECK(cnt[0] == 0, "stale irq_pending must not fire after forgetAll (cnt=%" PRIu64 ")", cnt[0]);
    engine_destroy(h);
}

/* Case 8: engine_forget_all() clears verified nonzero fallback_irq (pending_irq) and irq_line */
static void test_forget_all_clears_fallback_irq_and_line(void) {
    Harness ctx = {0};
    ctx.pending_vec = -1;
    ctx.stop_in_ack = true;
    EngineHandle *h = make_engine(&ctx, false);

    static const uint8_t code32[] = {
        0xB0, 0x40, /* mov al, 0x40 */
        0xE6, 0x80, /* out 0x80, al */
        0x90, 0x90,
        0xE6, 0xF4,
        0xEB, 0xFE
    };
    memcpy(ctx.ram + CODE_MAIN, code32, sizeof(code32));
    setup_legacy32_task_gate_env(&ctx, CODE_MAIN);

    EngineRunResult r1 = engine_run(h);
    EngineX86State s1;
    engine_get_state(h, &s1);
    char dbg1[2048] = {0};
    engine_debug_text(h, dbg1, sizeof(dbg1));
    CHECK(r1 == ENGINE_RUN_FALLBACK, "expected FALLBACK, got %d", (int)r1);
    CHECK(s1.pending_irq == 0x41u && parse_debug_int(dbg1, "fallback_irq ") == 0x41,
          "expected verified nonzero fallback_irq=0x41 before forgetAll");

    /* Also arm irq_line and verify both are nonzero before forgetAll clears them */
    engine_set_irq_line(h, true);
    char dbg_line[2048] = {0};
    engine_debug_text(h, dbg_line, sizeof(dbg_line));
    CHECK(parse_debug_int(dbg_line, "irq_line ") == 1,
          "expected verified nonzero irq_line=1 before forgetAll, dbg=%s", dbg_line);
    engine_forget_all(h);

    EngineX86State s2;
    engine_get_state(h, &s2);
    char dbg2[2048] = {0};
    engine_debug_text(h, dbg2, sizeof(dbg2));
    CHECK(s2.pending_irq == 0, "expected pending_irq=0 after forgetAll");
    CHECK(parse_debug_int(dbg2, "fallback_irq ") == 0, "expected fallback_irq=0 after forgetAll");
    CHECK(parse_debug_int(dbg2, "irq_line ") == 0, "expected irq_line=0 after forgetAll");
    CHECK(parse_debug_int(dbg2, "irq_pending ") == 0, "expected irq_pending=0 after forgetAll");
    engine_destroy(h);
}

/* Case 9: SVC_HLT hybrid wakeup lets higher-priority host IRQ (0xD0) beat lower fast IPI (0x40) */
static void test_hlt_host_irq_beats_lower_fast_ipi(void) {
    Harness ctx = {0};
    ctx.pending_vec = -1;
    ctx.allow_hc_hlt = true;
    ctx.wait_sets_fast_ipi = true;
    ctx.wait_fast_ipi_vec = 0x40;
    ctx.wait_sets_irq = true;
    ctx.wait_irq_vec = 0xD0;
    ctx.stop_in_ack = true;
    EngineHandle *h = make_engine(&ctx, false);

    engine_apic_shared_ptrs(h, &ctx.sh_tpr, &ctx.sh_irr_prio);
    engine_apic_fast_ipi_ptrs(h, &ctx.fast_host_irr, &ctx.fast_irr, &ctx.fast_irr_prio,
                              &ctx.fast_in_engine, &ctx.fast_apic_active,
                              &ctx.fast_apic_id, &ctx.fast_apic_ldr, &ctx.fast_apic_dfr);
    __atomic_store_n(ctx.sh_tpr, 0u, __ATOMIC_SEQ_CST);
    __atomic_store_n(ctx.sh_irr_prio, 0u, __ATOMIC_SEQ_CST);
    __atomic_store_n(ctx.fast_apic_active, 1u, __ATOMIC_SEQ_CST);

    *pte_ptr(ctx.ram, UNMAPPED_PG) = 0;
    ctx.ram[0x35FFE] = 0xFB; /* sti */
    ctx.ram[0x35FFF] = 0xF4; /* hlt; next = 0x36000 (unmapped) */
    init_state64(h, 0x35FFEULL, 0x002ULL);

    EngineRunResult r1 = engine_run(h);
    EngineX86State s1;
    engine_get_state(h, &s1);
    char dbg[2048] = {0};
    engine_debug_text(h, dbg, sizeof(dbg));
    CHECK(ctx.wait_calls == 1 && !ctx.wait_sets_irq && !ctx.wait_sets_fast_ipi,
          "expected HC_HLT wait to post both fast IPI 0x40 and host IRQ 0xD0");
    CHECK(r1 == ENGINE_RUN_BOUNDARY, "expected BOUNDARY at handler entry, got %d", (int)r1);
    CHECK(s1.rip == CODE_ISRD0,
          "expected higher-priority host IRQ 0xD0 handler 0x%" PRIx64 ", got 0x%" PRIx64,
          CODE_ISRD0, s1.rip);
    CHECK((s1.rflags & 0x200) == 0, "expected IF=0 inside 0xD0 interrupt gate");
    CHECK(parse_debug_int(dbg, "irq_pending ") == 0, "expected irq_pending=0");
    CHECK(ctx.ack_calls == 1 && isr_test(&ctx, 0xD0), "expected host IRQ 0xD0 acknowledged");
    /* Lower-priority fast IPI 0x40 must still be preserved in apic_irr, not dropped */
    CHECK((ctx.fast_irr[0x40 >> 5] & (1u << (0x40 & 31))) != 0,
          "expected lower-priority fast IPI 0x40 preserved in fast_irr");
    engine_destroy(h);
}

/* Case 10: SVC_HLT hybrid wakeup lets stop_requested beat an unacknowledged fast IPI (0x40) */
static void test_hlt_stop_beats_unacked_fast_ipi(void) {
    Harness ctx = {0};
    ctx.pending_vec = -1;
    ctx.allow_hc_hlt = true;
    ctx.wait_sets_fast_ipi = true;
    ctx.wait_fast_ipi_vec = 0x40;
    ctx.wait_sets_stop = true;
    EngineHandle *h = make_engine(&ctx, false);

    engine_apic_shared_ptrs(h, &ctx.sh_tpr, &ctx.sh_irr_prio);
    engine_apic_fast_ipi_ptrs(h, &ctx.fast_host_irr, &ctx.fast_irr, &ctx.fast_irr_prio,
                              &ctx.fast_in_engine, &ctx.fast_apic_active,
                              &ctx.fast_apic_id, &ctx.fast_apic_ldr, &ctx.fast_apic_dfr);
    __atomic_store_n(ctx.sh_tpr, 0u, __ATOMIC_SEQ_CST);
    __atomic_store_n(ctx.sh_irr_prio, 0u, __ATOMIC_SEQ_CST);
    __atomic_store_n(ctx.fast_apic_active, 1u, __ATOMIC_SEQ_CST);

    ctx.ram[CODE_MAIN] = 0xFB;     /* sti */
    ctx.ram[CODE_MAIN + 1] = 0xF4; /* hlt */
    ctx.ram[CODE_MAIN + 2] = 0xE6; /* out 0xF4, al */
    ctx.ram[CODE_MAIN + 3] = 0xF4;
    init_state64(h, CODE_MAIN, 0x002ULL);

    EngineRunResult r1 = engine_run(h);
    EngineX86State s1;
    engine_get_state(h, &s1);
    CHECK(ctx.wait_calls == 1 && !ctx.wait_sets_stop && !ctx.wait_sets_fast_ipi,
          "expected HC_HLT wait to set both fast IPI and stop_requested");
    CHECK(r1 == ENGINE_RUN_BOUNDARY, "expected BOUNDARY, got %d", (int)r1);
    CHECK(s1.rip == CODE_MAIN + 1, "expected stop at hlt_rip 0x%" PRIx64 ", got 0x%" PRIx64,
          CODE_MAIN + 1, s1.rip);
    CHECK((s1.rflags & 0x200) != 0, "expected IF=1 (unacked fast IPI must not be delivered over stop)");
    CHECK(s1.irq_shadow == 1, "expected irq_shadow preserved at sti;hlt boundary");
    bool fast_still_queued =
        ((ctx.fast_host_irr[0x40 >> 5] | ctx.fast_irr[0x40 >> 5]) & (1u << (0x40 & 31))) != 0;
    CHECK(fast_still_queued, "expected unacknowledged fast IPI 0x40 preserved for host drain");
    /* Also verify engine_forget_all() clears the verified nonzero irq_shadow == 1 */
    engine_forget_all(h);
    EngineX86State s2;
    engine_get_state(h, &s2);
    CHECK(s2.irq_shadow == 0, "expected irq_shadow=0 after forgetAll, got %u", s2.irq_shadow);
    engine_destroy(h);
}

/* Case 11: legacy32 unsupported task gate at valid return eip == 0 still hands off via HC_FALLBACK */
static void test_legacy32_task_gate_eip_zero(void) {
    Harness ctx = {0};
    ctx.pending_vec = -1;
    ctx.stop_in_ack = true;
    EngineHandle *h = make_engine(&ctx, false);

    /* Put a self-loop (`jmp 0x0`) at EIP == 0x0 so the backward-edge exit_check fires at rip == 0x0 */
    static const uint8_t code_at_zero[] = {
        0xEB, 0xFE  /* 0x0: jmp 0x0 */
    };
    memcpy(ctx.ram + 0x0, code_at_zero, sizeof(code_at_zero));

    /* At CODE_MAIN: cli; mov al, 0x40; out 0x80, al; sti; jmp 0x0 (so jmp executes in sti's shadow,
     * and the first interruptible boundary is at EIP == 0x0!) */
    static const uint8_t code_main[] = {
        0xFA,                         /* cli */
        0xB0, 0x40,                   /* mov al, 0x40 */
        0xE6, 0x80,                   /* out 0x80, al */
        0xFB,                         /* sti (shadow covers the following jmp) */
        0xE9, 0xF5, 0xFF, 0xFC, 0xFF  /* jmp rel32 to 0x0: next=0x3000B, disp=-0x3000B=0xFFFCFFF5 */
    };
    memcpy(ctx.ram + CODE_MAIN, code_main, sizeof(code_main));
    setup_legacy32_task_gate_env(&ctx, CODE_MAIN);

    EngineRunResult r1 = engine_run(h);
    EngineX86State s1;
    engine_get_state(h, &s1);
    CHECK(r1 == ENGINE_RUN_FALLBACK,
          "expected FALLBACK (not ERROR/HC_STOP) at eip==0, got %d (err=%s)",
          (int)r1, engine_error_text(h) ? engine_error_text(h) : "none");
    CHECK(s1.rip == 0, "expected return eip==0, got 0x%" PRIx64, s1.rip);
    CHECK(s1.pending_irq == 0x41u, "expected state.pending_irq=0x41 at eip==0, got 0x%x", s1.pending_irq);
    engine_destroy(h);
}

/* Case 12: SVC_HLT hybrid fast-IPI positive control (ensures Cases 9-10 cannot pass vacuously) */
static void test_hlt_fast_ipi_delivers_control(void) {
    Harness ctx = {0};
    ctx.pending_vec = -1;
    ctx.allow_hc_hlt = true;
    ctx.wait_sets_fast_ipi = true;
    ctx.wait_fast_ipi_vec = 0x40;
    EngineHandle *h = make_engine(&ctx, false);

    engine_apic_shared_ptrs(h, &ctx.sh_tpr, &ctx.sh_irr_prio);
    engine_apic_fast_ipi_ptrs(h, &ctx.fast_host_irr, &ctx.fast_irr, &ctx.fast_irr_prio,
                              &ctx.fast_in_engine, &ctx.fast_apic_active,
                              &ctx.fast_apic_id, &ctx.fast_apic_ldr, &ctx.fast_apic_dfr);
    __atomic_store_n(ctx.sh_tpr, 0u, __ATOMIC_SEQ_CST);
    __atomic_store_n(ctx.sh_irr_prio, 0u, __ATOMIC_SEQ_CST);
    __atomic_store_n(ctx.fast_apic_active, 1u, __ATOMIC_SEQ_CST);

    ctx.ram[CODE_MAIN] = 0xFB;     /* sti */
    ctx.ram[CODE_MAIN + 1] = 0xF4; /* hlt */
    ctx.ram[CODE_MAIN + 2] = 0xE6; /* out 0xF4, al */
    ctx.ram[CODE_MAIN + 3] = 0xF4;
    ctx.ram[CODE_MAIN + 4] = 0xEB; /* jmp $ */
    ctx.ram[CODE_MAIN + 5] = 0xFE;
    init_state64(h, CODE_MAIN, 0x002ULL);

    EngineRunResult r1 = engine_run(h);
    uint64_t *cnt = (uint64_t *)(ctx.ram + SHARED_PG);
    CHECK(ctx.wait_calls == 1 && !ctx.wait_sets_fast_ipi,
          "expected HC_HLT wait to post fast IPI 0x40");
    CHECK(r1 == ENGINE_RUN_EXIT && ctx.normal_exit && ctx.fault_exit == 0,
          "expected clean normal EXIT after fast IPI delivery, got r1=%d normal=%d fault=0x%x",
          (int)r1, ctx.normal_exit, ctx.fault_exit);
    CHECK(ctx.ack_calls == 0, "expected no host IRQ ack for fast IPI, got %d", ctx.ack_calls);
    CHECK(cnt[0] == 1, "expected irq40_cnt=1, got %" PRIu64, cnt[0]);
    CHECK(ctx.eoi_calls == 1, "expected eois=1, got %d", ctx.eoi_calls);
    bool fast_still_queued =
        ((ctx.fast_host_irr[0x40 >> 5] | ctx.fast_irr[0x40 >> 5]) & (1u << (0x40 & 31))) != 0;
    CHECK(!fast_still_queued, "expected fast IPI 0x40 to be consumed after delivery");
    engine_destroy(h);
}

int main(int argc, char **argv) {
    int which = argc > 1 ? atoi(argv[1]) : 1;
    switch (which) {
        case 1: test_ack_stop_race(); break;
        case 2: test_hc_irq_stop_skips_ack(); break;
        case 3: test_hlt_unmapped_next_delivers_irq_first(); break;
        case 4: test_hlt_stop_only_no_false_irq(); break;
        case 5: test_deliver_fallback_clears_stop_requested(); break;
        case 6: test_legacy32_task_gate_preserves_vector(); break;
        case 7: test_forget_all_clears_irq_pending_and_line(); break;
        case 8: test_forget_all_clears_fallback_irq_and_line(); break;
        case 9: test_hlt_host_irq_beats_lower_fast_ipi(); break;
        case 10: test_hlt_stop_beats_unacked_fast_ipi(); break;
        case 11: test_legacy32_task_gate_eip_zero(); break;
        case 12: test_hlt_fast_ipi_delivers_control(); break;
        default:
            fprintf(stderr, "unknown test case %d\n", which);
            return 2;
    }
    return 0;
}
