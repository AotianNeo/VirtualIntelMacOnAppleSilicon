/*
 * Live HVDBT execution test for the stock VMware vm3dmp.sys VSyncThreadProc
 * Split-R/X compatibility fix (zero guest RAM writes, default ON even when
 * LC_HVDBT_DSE_COMPAT=0, opt-out via LC_HVDBT_VM3D_VSYNC_FIX=0).
 *
 * Case IDs (each runs in a fresh process for clean env & AOT isolation):
 *   1: DSE_COMPAT=0, default ON, next > now -> takes wait branch (rbx=1, rax=-50)
 *   2: DSE_COMPAT=0, default ON, paused (hz==0, -600000000) -> takes wait branch (rbx=1, rax=-600000000)
 *   3: DSE_COMPAT=0, default ON, next <= now (overdue) -> skips wait (rbx=2, rax=0)
 *   4: DSE_COMPAT=0, default ON, next == now -> skips wait (rbx=2, rax=0)
 *   5: DSE_COMPAT=0, default ON, cross-page sig (0xFF0, Site 1 pg0 / Site 2 pg1), next > now -> waits
 *   6: DSE_COMPAT=0, default ON, cross-page sig (0xFF0, Site 1 pg0 / Site 2 pg1), paused -> waits
 *   7: DSE_COMPAT=0, default ON, cross-page sig (0xFF0, Site 1 pg0 / Site 2 pg1), next < now -> skips
 *   8: DSE_COMPAT=0, default ON, cross-page sig (0xFF8, bytes 0..7 pg0 / Site 1 pg1), next > now -> waits
 *   9: DSE_COMPAT=0, LC_HVDBT_VM3D_VSYNC_FIX=0, next > now -> stock buggy skip (rbx=2, rax=0)
 *  10: DSE_COMPAT=0, LC_HVDBT_VM3D_VSYNC_FIX=0, paused -> stock buggy skip (rbx=2, rax=-600000000)
 *  11: AOT isolation writer (LC_HVDBT_VM3D_VSYNC_FIX=0 + LC_HVDBT_AOT_CACHE) -> stock skip, saves AOT
 *  12: AOT isolation reader (default ON + same LC_HVDBT_AOT_CACHE) -> MUST still take wait branch!
 */
#include "engine_api.h"
#include <inttypes.h>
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
#define CODE_PG0    0x30000ULL
#define CODE_PG1    0x31000ULL
#define STACK_PG    0x40000ULL
#define STACK_TOP   0x40F00ULL

#define PTE_P  (1ULL << 0)
#define PTE_RW (1ULL << 1)
#define PTE_A  (1ULL << 5)
#define PTE_D  (1ULL << 6)

#define EXIT_PORT 0xE9u

static const uint8_t VSYNC_BUG_SIG[32] = {
    0x4D, 0x03, 0xE6,                         // +00: add r12, r14
    0x49, 0x2B, 0xCC,                         // +03: sub rcx, r12
    0x4D, 0x3B, 0xE0,                         // +06: cmp r12, r8
    0x48, 0x0F, 0x46, 0xC1,                   // +09: cmovbe rax, rcx  -> cmova
    0xEB, 0x07,                               // +13: jmp +7 (-> +22)
    0x48, 0xC7, 0xC0, 0x00, 0xBA, 0x3C, 0xDC, // +15: mov rax, -600000000
    0x48, 0x89, 0x44, 0x24, 0x30,             // +22: mov [rsp+0x30], rax
    0x48, 0x85, 0xC0,                         // +27: test rax, rax
    0x7E, 0x1F,                               // +30: jle +0x1f        -> jge
};

// +32: DO_WAIT: mov ebx, 1; mov dx, 0xE9; out dx, al; hlt
static const uint8_t DO_WAIT_STUB[] = {
    0xBB, 0x01, 0x00, 0x00, 0x00, // mov ebx, 1
    0xBA, 0xE9, 0x00, 0x00, 0x00, // mov edx, 0xE9
    0xEE,                         // out dx, al
    0xF4,                         // hlt
};

// +63: SKIP_WAIT: mov ebx, 2; mov dx, 0xE9; out dx, al; hlt
static const uint8_t SKIP_WAIT_STUB[] = {
    0xBB, 0x02, 0x00, 0x00, 0x00, // mov ebx, 2
    0xBA, 0xE9, 0x00, 0x00, 0x00, // mov edx, 0xE9
    0xEE,                         // out dx, al
    0xF4,                         // hlt
};

#define CHECK(cond, fmt, ...)                                                        \
    do {                                                                             \
        if (!(cond)) {                                                               \
            fprintf(stderr, "FAIL %s:%d: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
            exit(1);                                                                 \
        }                                                                            \
    } while (0)

typedef struct {
    EngineHandle *h;
    bool exited;
    uint32_t exit_val;
} TestEnv;

static uint64_t mmio_read(void *o, uint64_t gpa, unsigned sz) { (void)o; (void)gpa; (void)sz; return 0; }
static void mmio_write(void *o, uint64_t gpa, unsigned sz, uint64_t v) { (void)o; (void)gpa; (void)sz; (void)v; }
static uint32_t port_read(void *o, uint16_t port, unsigned sz) { (void)o; (void)port; (void)sz; return 0; }
static void port_write(void *o, uint16_t port, unsigned sz, uint32_t v) {
    (void)sz;
    TestEnv *e = (TestEnv *)o;
    if (port == EXIT_PORT) {
        e->exited = true;
        e->exit_val = v;
        engine_request_exit(e->h);
    }
}
static bool read_msr(void *o, uint32_t msr, uint64_t *v) { (void)o; (void)msr; *v = 0; return true; }
static bool write_msr(void *o, uint32_t msr, uint64_t v) { (void)o; (void)msr; (void)v; return true; }
static void cpuid_op(void *o, uint32_t leaf, uint32_t sub, uint32_t out[4]) {
    (void)o; (void)leaf; (void)sub;
    out[0] = out[1] = out[2] = out[3] = 0;
}
static int ack_irq(void *o) { (void)o; return -1; }
static bool has_irq(void *o) { (void)o; return false; }
static bool wait_irq(void *o, uint64_t dl) { (void)o; (void)dl; return false; }
static void apic_eoi(void *o, uint8_t v) { (void)o; (void)v; }
static void apic_icr(void *o, uint64_t icr) { (void)o; (void)icr; }

static void map_identity_64m(uint8_t *ram) {
    uint64_t *pml4 = (uint64_t *)(ram + PML4_GPA);
    uint64_t *pdpt = (uint64_t *)(ram + PDPT_GPA);
    uint64_t *pd = (uint64_t *)(ram + PD_GPA);
    pml4[0] = PDPT_GPA | PTE_P | PTE_RW | PTE_A;
    pdpt[0] = PD_GPA | PTE_P | PTE_RW | PTE_A;
    for (uint64_t mb = 0; mb < 32; mb++) {
        uint64_t pt_gpa = PT_BASE_GPA + mb * 0x1000ULL;
        pd[mb] = pt_gpa | PTE_P | PTE_RW | PTE_A;
        uint64_t *pt = (uint64_t *)(ram + pt_gpa);
        for (uint64_t pg = 0; pg < 512; pg++) {
            uint64_t gpa = (mb << 21) | (pg << 12);
            pt[pg] = gpa | PTE_P | PTE_RW | PTE_A | PTE_D;
        }
    }
}

static void setup_gdt(uint8_t *ram) {
    uint64_t *gdt = (uint64_t *)(ram + GDT_GPA);
    gdt[0] = 0;
    gdt[1] = 0x00AF9A000000FFFFULL; // 0x08: 64-bit code CPL0
    gdt[2] = 0x00CF92000000FFFFULL; // 0x10: data CPL0
}

static void init_long64_state(EngineX86State *s, uint64_t rip) {
    memset(s, 0, sizeof *s);
    s->cr0 = 0x80050033ULL;
    s->cr3 = PML4_GPA;
    s->cr4 = 0x00000620ULL;
    s->efer = 0x00000500ULL; // LME | LMA
    s->rflags = 0x2ULL;
    s->gdt_base = GDT_GPA;
    s->gdt_limit = 0x27;
    s->idt_base = IDT_GPA;
    s->idt_limit = 0xFFF;
    s->sel[1] = 0x08; // CS
    s->sel[0] = s->sel[2] = s->sel[3] = 0x10; // ES/SS/DS
    s->cpl = 0;
    s->rip = rip;
    s->gpr[4] = STACK_TOP;
}

static uint64_t run_case(EngineHandle *h, TestEnv *env, uint64_t sig_gpa,
                         bool paused, uint64_t r12, uint64_t r14, uint64_t now,
                         uint64_t expect_rbx, uint64_t expect_rax, bool expect_slot_check) {
    uint8_t *ram = (uint8_t *)engine_ram(h);
    uint8_t before[8192];
    memcpy(before, ram + CODE_PG0, sizeof before);

    EngineX86State s;
    init_long64_state(&s, paused ? (sig_gpa + 15) : sig_gpa);
    s.gpr[0] = 0;   // rax initial = 0 (stock vm3dmp timeout before cmov)
    s.gpr[1] = now; // rcx = now
    s.gpr[8] = now; // r8  = now
    s.gpr[12] = r12;
    s.gpr[14] = r14;
    *(uint64_t *)(ram + STACK_TOP + 0x30) = 0xDEADBEEFDEADBEEFULL;
    env->exited = false;
    engine_set_state(h, &s);

    EngineRunResult rr = engine_run(h);
    CHECK(rr == ENGINE_RUN_EXIT && env->exited, "expected ENGINE_RUN_EXIT, got rr=%d err=%s",
          (int)rr, engine_error_text(h) ? engine_error_text(h) : "(null)");

    EngineX86State out;
    engine_get_state(h, &out);
    uint64_t slot = *(uint64_t *)(ram + STACK_TOP + 0x30);
    // Byte-for-byte guest code immutability check (ZERO guest RAM writes).
    CHECK(memcmp(before, ram + CODE_PG0, sizeof before) == 0,
          "guest code pages were modified!");
    CHECK(out.gpr[3] == expect_rbx, "rbx mismatch: got %" PRIu64 " expect %" PRIu64 " (rax=0x%" PRIx64 ")",
          out.gpr[3], expect_rbx, out.gpr[0]);
    CHECK(out.gpr[0] == expect_rax, "rax mismatch: got 0x%" PRIx64 " expect 0x%" PRIx64,
          out.gpr[0], expect_rax);
    if (expect_slot_check) {
        CHECK(slot == expect_rax, "[rsp+0x30] mismatch: got 0x%" PRIx64 " expect 0x%" PRIx64,
              slot, expect_rax);
    }
    return out.gpr[3];
}

static void place_sig_layout(uint8_t *ram, uint64_t sig_gpa) {
    memset(ram + CODE_PG0, 0x90, 0x2000);
    memcpy(ram + sig_gpa, VSYNC_BUG_SIG, sizeof VSYNC_BUG_SIG);
    memcpy(ram + sig_gpa + 32, DO_WAIT_STUB, sizeof DO_WAIT_STUB);
    memcpy(ram + sig_gpa + 63, SKIP_WAIT_STUB, sizeof SKIP_WAIT_STUB);
}

int main(int argc, char **argv) {
    CHECK(argc == 2, "usage: test-vm3d-vsync-quirk <case_id>");
    int case_id = atoi(argv[1]);

    TestEnv env;
    memset(&env, 0, sizeof env);
    EngineMachineOps ops = {
        .opaque = &env,
        .mmio_read = mmio_read,
        .mmio_write = mmio_write,
        .port_read = port_read,
        .port_write = port_write,
        .read_msr = read_msr,
        .write_msr = write_msr,
        .cpuid = cpuid_op,
        .acknowledge_interrupt = ack_irq,
        .has_interrupt_waiting = has_irq,
        .wait_for_interrupt = wait_irq,
        .apic_eoi = apic_eoi,
        .apic_icr = apic_icr,
    };
    EngineConfig cfg = {
        .ram_bytes = RAM_BYTES,
        .kernel_model = true,
    };
    EngineHandle *h = engine_create(&cfg, &ops);
    CHECK(h != NULL, "engine_create failed");
    env.h = h;

    uint8_t *ram = (uint8_t *)engine_ram(h);
    memset(ram, 0, 0x60000);
    map_identity_64m(ram);
    setup_gdt(ram);

    const uint64_t neg60s = (uint64_t)(int64_t)(-600000000LL);
    const uint64_t neg50  = (uint64_t)(int64_t)(-50LL);

    switch (case_id) {
        case 1: // default ON, next > now -> wait
            place_sig_layout(ram, CODE_PG0 + 0x100);
            run_case(h, &env, CODE_PG0 + 0x100, false, 100, 100, 150, 1, neg50, true);
            break;
        case 2: // default ON, paused (-600000000) -> wait
            place_sig_layout(ram, CODE_PG0 + 0x100);
            run_case(h, &env, CODE_PG0 + 0x100, true, 0, 0, 0, 1, neg60s, true);
            break;
        case 3: // default ON, next < now (overdue) -> skip
            place_sig_layout(ram, CODE_PG0 + 0x100);
            run_case(h, &env, CODE_PG0 + 0x100, false, 100, 50, 200, 2, 0, true);
            break;
        case 4: // default ON, next == now -> skip
            place_sig_layout(ram, CODE_PG0 + 0x100);
            run_case(h, &env, CODE_PG0 + 0x100, false, 100, 50, 150, 2, 0, true);
            break;
        case 5: // default ON, cross-page 0xFF0 (Site 1 pg0 / Site 2 pg1), next > now -> wait
            place_sig_layout(ram, CODE_PG0 + 0xFF0);
            run_case(h, &env, CODE_PG0 + 0xFF0, false, 100, 100, 150, 1, neg50, true);
            break;
        case 6: // default ON, cross-page 0xFF0 (Site 1 pg0 / Site 2 pg1), paused -> wait
            place_sig_layout(ram, CODE_PG0 + 0xFF0);
            run_case(h, &env, CODE_PG0 + 0xFF0, true, 0, 0, 0, 1, neg60s, true);
            break;
        case 7: // default ON, cross-page 0xFF0 (Site 1 pg0 / Site 2 pg1), next < now -> skip
            place_sig_layout(ram, CODE_PG0 + 0xFF0);
            run_case(h, &env, CODE_PG0 + 0xFF0, false, 100, 50, 200, 2, 0, true);
            break;
        case 8: // default ON, cross-page 0xFF8 (bytes 0..7 pg0 / Site 1 pg1), next > now -> wait
            place_sig_layout(ram, CODE_PG0 + 0xFF8);
            run_case(h, &env, CODE_PG0 + 0xFF8, false, 100, 100, 150, 1, neg50, true);
            break;
        case 9: // LC_HVDBT_VM3D_VSYNC_FIX=0, next > now -> stock buggy skip
            place_sig_layout(ram, CODE_PG0 + 0x100);
            run_case(h, &env, CODE_PG0 + 0x100, false, 100, 100, 150, 2, 0, true);
            break;
        case 10: // LC_HVDBT_VM3D_VSYNC_FIX=0, paused -> stock buggy skip
            place_sig_layout(ram, CODE_PG0 + 0x100);
            run_case(h, &env, CODE_PG0 + 0x100, true, 0, 0, 0, 2, neg60s, true);
            break;
        case 11: // AOT writer with FIX=0 -> stock skip (writes unpatched block to AOT cache)
            place_sig_layout(ram, CODE_PG0 + 0x100);
            run_case(h, &env, CODE_PG0 + 0x100, false, 100, 100, 150, 2, 0, true);
            break;
        case 12: // AOT reader with default FIX=1 -> MUST ignore FIX=0 cache and take wait branch!
            place_sig_layout(ram, CODE_PG0 + 0x100);
            run_case(h, &env, CODE_PG0 + 0x100, false, 100, 100, 150, 1, neg50, true);
            break;
        default:
            fprintf(stderr, "unknown case_id=%d\n", case_id);
            engine_destroy(h);
            return 2;
    }

    printf("PASS case %d\n", case_id);
    engine_destroy(h);
    return 0;
}
