/* Standalone 32-bit Legacy Protected Mode (EFER.LMA == 0) unit test against libEngine.a.
 * Runs each VM mode in its own fresh process (macOS Hypervisor.framework allows 1 VM/process):
 *   --nonpae : 2-level 4-byte PDE/PTE + 4 MiB PSE + live PTE remap + CR0.WP=0 + 32-bit IDT/IRETD/SYSENTER/SYSEXIT
 *   --pae    : 3-level PAE (dual 32B PDPTs in 1 page + 2 MiB PS + NX #PF) + full 32-bit IDT/IRETD/SYSENTER/SYSEXIT
 *   --long64 : 64-bit long mode regression sanity check (EFER=0xD01)
 */
#include <assert.h>
#include <pthread.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include "engine_api.h"

extern char **environ;

#define GUEST_RAM_BYTES (64ULL << 20)

#define GPA_GDT         0x00010000ULL
#define GPA_IDT         0x00011000ULL
#define GPA_TSS         0x00012000ULL
#define GPA_KPCR        0x00013000ULL
#define GPA_LDT         0x00014000ULL
#define GPA_STATE       0x00015000ULL
#define GPA_PT_BASE     0x00020000ULL
#define GPA_TEB         0x00030000ULL
#define GPA_TEB2        0x00031000ULL
#define GPA_USTACK      0x00040000ULL
#define GPA_ALIAS_A     0x00050000ULL
#define GPA_ALIAS_B     0x00051000ULL
#define GPA_REMAP_A     0x00060000ULL
#define GPA_REMAP_B     0x00061000ULL
#define GPA_RO          0x00070000ULL
#define GPA_NX          0x00080000ULL
#define GPA_USHARE_A    0x00090000ULL
#define GPA_USHARE_B    0x00091000ULL
#define GPA_WRAP_HIGH   0x00092000ULL
#define GPA_WRAP_LOW    0x00093000ULL
#define GPA_USER_CODE   0x00100000ULL
#define GPA_KERN_CODE   0x00110000ULL
#define GPA_LARGE       0x00400000ULL

#define VA_KERN_CODE    0x80100000ULL

typedef struct {
    EngineHandle *engine;
    bool exited;
    uint32_t exit_val;
} Harness;

static uint64_t cb_mmio_read(void *op, uint64_t gpa, unsigned sz) { (void)op; (void)gpa; (void)sz; return 0; }
static void cb_mmio_write(void *op, uint64_t gpa, unsigned sz, uint64_t v) { (void)op; (void)gpa; (void)sz; (void)v; }
static uint32_t cb_port_read(void *op, uint16_t port, unsigned sz) { (void)op; (void)port; (void)sz; return 0; }
static void cb_port_write(void *op, uint16_t port, unsigned sz, uint32_t val) {
    Harness *h = (Harness *)op;
    (void)sz;
    if (port == 0xF4) {
        h->exited = true;
        h->exit_val = val;
        engine_request_exit(h->engine);
    }
}
static bool cb_read_msr(void *op, uint32_t msr, uint64_t *v) { (void)op; (void)msr; *v = 0; return false; }
static bool cb_write_msr(void *op, uint32_t msr, uint64_t v) { (void)op; (void)msr; (void)v; return false; }
static void cb_cpuid(void *op, uint32_t leaf, uint32_t sub, uint32_t out[4]) {
    (void)op; (void)leaf; (void)sub;
    out[0] = out[1] = out[2] = out[3] = 0;
}
static int cb_ack_irq(void *op) { (void)op; return -1; }
static bool cb_has_irq(void *op) { (void)op; return false; }
static bool cb_wait_irq(void *op, uint64_t dl) { (void)op; (void)dl; return false; }
static void cb_apic_eoi(void *op, uint8_t v) { (void)op; (void)v; }
static void cb_apic_icr(void *op, uint64_t icr) { (void)op; (void)icr; }

static uint64_t make_desc(uint32_t base, uint32_t limit, uint8_t access, uint8_t flags) {
    uint64_t d = 0;
    d |= (uint64_t)(limit & 0xFFFFu);
    d |= (uint64_t)(base & 0xFFFFFFu) << 16;
    d |= (uint64_t)access << 40;
    d |= (uint64_t)((limit >> 16) & 0xFu) << 48;
    d |= (uint64_t)(flags & 0xFu) << 52;
    d |= (uint64_t)((base >> 24) & 0xFFu) << 56;
    return d;
}

static void load_bin(const char *path, uint8_t *dst, size_t max_len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "FAIL: cannot open %s\n", path);
        exit(2);
    }
    size_t n = fread(dst, 1, max_len, f);
    fclose(f);
    if (n == 0) {
        fprintf(stderr, "FAIL: empty payload %s\n", path);
        exit(2);
    }
}

static void write_u32(uint8_t *ram, uint64_t gpa, uint32_t v) {
    memcpy(ram + gpa, &v, sizeof v);
}
static uint32_t read_u32(const uint8_t *ram, uint64_t gpa) {
    uint32_t v;
    memcpy(&v, ram + gpa, sizeof v);
    return v;
}
static void write_u64(uint8_t *ram, uint64_t gpa, uint64_t v) {
    memcpy(ram + gpa, &v, sizeof v);
}

static int run_legacy32(bool pae, bool avx, const char *kbin, const char *ubin) {
    Harness h = {0};
    EngineConfig cfg = {
        .ram_bytes = GUEST_RAM_BYTES,
        .kernel_model = true,
        .precise_flags = true,
        .tso = false,
        .tzcnt_lzcnt = false,
        .hybrid = false,
    };
    EngineMachineOps ops = {
        .opaque = &h,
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
    };
    h.engine = engine_create(&cfg, &ops);
    if (!h.engine) {
        fprintf(stderr, "FAIL: engine_create returned NULL\n");
        return 1;
    }
    uint8_t *ram = (uint8_t *)engine_ram(h.engine);
    memset(ram, 0, GUEST_RAM_BYTES);

    /* GDT (9 entries = 72 bytes, limit = 0x47) */
    uint64_t *gdt = (uint64_t *)(ram + GPA_GDT);
    gdt[0] = 0;
    gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xC);          /* 0x08: R0 32-bit flat code */
    gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC);          /* 0x10: R0 32-bit flat data */
    gdt[3] = make_desc(0, 0xFFFFFu, 0xFA, 0xC);          /* 0x18: R3 32-bit flat code */
    gdt[4] = make_desc(0, 0xFFFFFu, 0xF2, 0xC);          /* 0x20: R3 32-bit flat data */
    gdt[5] = make_desc(0x80012000u, 0x67u, 0x89, 0x0);   /* 0x28: 32-bit available TSS */
    gdt[6] = make_desc(0x80013000u, 0xFFFu, 0x92, 0x4);  /* 0x30: R0 KPCR FS */
    gdt[7] = make_desc(0x00030000u, 0xFFFu, 0xF2, 0x4);  /* 0x38 (0x3B): R3 TEB FS */
    gdt[8] = make_desc(0x80014000u, 0x1Fu, 0x82, 0x0);   /* 0x40: 32-bit LDT */

    /* 32-bit TSS: esp0 = 0x80018000, ss0 = 0x10 */
    write_u32(ram, GPA_TSS + 4, 0x80018000u);
    write_u32(ram, GPA_TSS + 8, 0x0010u);

    /* KPCR and TEB values */
    write_u32(ram, GPA_KPCR + 0x18, 0x11223344u);
    write_u32(ram, GPA_KPCR + 0x124, 0xCAFEBABEu);
    write_u32(ram, GPA_TEB + 0x18, 0x55667788u);
    write_u32(ram, GPA_TEB2 + 0x18, 0x88776655u);

    /* Phase 1 shared user RO frames (VA 0x00200000): mov eax, [esp+4]; add eax, 0x11110000/0x22220000; ret $4 */
    const uint8_t fn_ushare_a[] = { 0x8B, 0x44, 0x24, 0x04, 0x05, 0x00, 0x00, 0x11, 0x11, 0xC2, 0x04, 0x00 };
    const uint8_t fn_ushare_b[] = { 0x8B, 0x44, 0x24, 0x04, 0x05, 0x00, 0x00, 0x22, 0x22, 0xC2, 0x04, 0x00 };
    memcpy(ram + GPA_USHARE_A, fn_ushare_a, sizeof fn_ushare_a);
    memcpy(ram + GPA_USHARE_B, fn_ushare_b, sizeof fn_ushare_b);
    write_u32(ram, GPA_WRAP_HIGH + 0xFFCu, 0xCAFE0042u); /* VA 0xFFFFFFFC */
    write_u32(ram, GPA_WRAP_LOW  + 0x004u, 0xCAFE0004u); /* VA 0x00000004 */

    /* Alias, Remap, RO, NX, Large-page payloads */
    write_u32(ram, GPA_ALIAS_A, 0xAAAA1111u);
    write_u32(ram, GPA_ALIAS_B, 0xBBBB2222u);

    /* REMAP_A code: mov eax, 0x1111AAAA; ret */
    const uint8_t fn_remap_a[] = { 0xB8, 0xAA, 0xAA, 0x11, 0x11, 0xC3 };
    memcpy(ram + GPA_REMAP_A, fn_remap_a, sizeof fn_remap_a);
    write_u32(ram, GPA_REMAP_A + 0x100, 0x12340001u);

    /* REMAP_B code: mov eax, 0x2222BBBB; ret */
    const uint8_t fn_remap_b[] = { 0xB8, 0xBB, 0xBB, 0x22, 0x22, 0xC3 };
    memcpy(ram + GPA_REMAP_B, fn_remap_b, sizeof fn_remap_b);
    write_u32(ram, GPA_REMAP_B + 0x100, 0x56780002u);

    /* RO page initial value */
    write_u32(ram, GPA_RO, 0x10203040u);

    /* NX page code (must NEVER execute under PAE+NXE) */
    const uint8_t fn_nx[] = { 0xB8, 0xAD, 0xDE, 0x00, 0x00, 0xC3 };
    memcpy(ram + GPA_NX, fn_nx, sizeof fn_nx);

    /* Large page +0x0000: add dword ptr [0x80401000], 1; mov eax, 0x44445555; ret */
    const uint8_t fn_large0[] = {
        0x83, 0x05, 0x00, 0x10, 0x40, 0x80, 0x01,
        0xB8, 0x55, 0x55, 0x44, 0x44,
        0xC3
    };
    memcpy(ram + GPA_LARGE, fn_large0, sizeof fn_large0);

    /* Large page +0x200000 (second 2 MiB half of 4 MiB PSE): add dword ptr [0x80601000], 1; mov eax, 0x66667777; ret */
    const uint8_t fn_large1[] = {
        0x83, 0x05, 0x00, 0x10, 0x60, 0x80, 0x01,
        0xB8, 0x77, 0x77, 0x66, 0x66,
        0xC3
    };
    memcpy(ram + GPA_LARGE + 0x200000ULL, fn_large1, sizeof fn_large1);

    /* Load kernel & user flat 32-bit binaries */
    load_bin(kbin, ram + GPA_KERN_CODE, 0x10000);
    load_bin(ubin, ram + GPA_USER_CODE, 0x10000);

    /* Build guest page tables */
    uint32_t cr3 = (uint32_t)GPA_PT_BASE;
    uint32_t pte_va = 0;
    uint32_t alt_cr3 = 0;
    uint32_t ushare_cr3 = 0;
    uint32_t ushare_pte_va = 0;

    if (!pae) {
        /* Non-PAE 2-level paging (4-byte PDE / PTE) */
        uint64_t pd_gpa      = GPA_PT_BASE + 0x0000;
        uint64_t upt_gpa     = GPA_PT_BASE + 0x1000;
        uint64_t kpt_gpa     = GPA_PT_BASE + 0x2000;
        uint64_t upt_hi_gpa  = GPA_PT_BASE + 0x3000;
        uint64_t pd2_gpa     = GPA_PT_BASE + 0x4000;
        uint64_t upt2_gpa    = GPA_PT_BASE + 0x5000;

        write_u32(ram, pd_gpa + 0 * 4, (uint32_t)(upt_gpa | 7u));           /* 0x00000000..0x003FFFFF */
        write_u32(ram, pd_gpa + 512 * 4, (uint32_t)(kpt_gpa | 3u));         /* 0x80000000..0x803FFFFF */
        write_u32(ram, pd_gpa + 513 * 4, (uint32_t)(GPA_LARGE | 0x83u));    /* 0x80400000..0x807FFFFF 4 MiB PSE */
        write_u32(ram, pd_gpa + 1023 * 4, (uint32_t)(upt_hi_gpa | 7u));     /* 0xFFC00000..0xFFFFFFFF */

        /* User PT mappings */
        write_u32(ram, upt_gpa + (0x000u) * 4, (uint32_t)(GPA_WRAP_LOW | 7u));
        write_u32(ram, upt_gpa + (0x030u) * 4, (uint32_t)(GPA_TEB | 7u));
        write_u32(ram, upt_gpa + (0x031u) * 4, (uint32_t)(GPA_TEB2 | 7u));
        write_u32(ram, upt_gpa + (0x040u) * 4, (uint32_t)(GPA_USTACK | 7u));
        write_u32(ram, upt_gpa + (0x050u) * 4, (uint32_t)(GPA_ALIAS_A | 7u));
        write_u32(ram, upt_gpa + (0x060u) * 4, (uint32_t)(GPA_REMAP_A | 7u));
        for (uint32_t p = 0; p < 16; p++)
            write_u32(ram, upt_gpa + (0x100u + p) * 4, (uint32_t)((GPA_USER_CODE + p * 0x1000ULL) | 7u));
        write_u32(ram, upt_gpa + (0x200u) * 4, (uint32_t)(GPA_USHARE_A | 5u)); /* Read-only shared user code */
        write_u32(ram, upt_hi_gpa + (1023u) * 4, (uint32_t)(GPA_WRAP_HIGH | 7u));

        /* Second Non-PAE CR3 sharing VA 0x00200000 initially on GPA_USHARE_A (RO) */
        memcpy(ram + pd2_gpa, ram + pd_gpa, 4096);
        memcpy(ram + upt2_gpa, ram + upt_gpa, 4096);
        write_u32(ram, pd2_gpa + 0 * 4, (uint32_t)(upt2_gpa | 7u));

        /* Kernel PT mappings (VA 0x80000000 + page*0x1000) */
        for (uint32_t p = 0x10; p < 0x30; p++)
            write_u32(ram, kpt_gpa + p * 4, (uint32_t)((p * 0x1000ULL) | 3u));
        write_u32(ram, kpt_gpa + 0x70u * 4, (uint32_t)(GPA_RO | 1u));       /* Read-only (no RW!) */
        for (uint32_t p = 0; p < 16; p++)
            write_u32(ram, kpt_gpa + (0x100u + p) * 4, (uint32_t)((GPA_KERN_CODE + p * 0x1000ULL) | 3u));

        pte_va = 0x80021000u + 0x60u * 4u;
        ushare_cr3 = (uint32_t)pd2_gpa;
        ushare_pte_va = 0x80025000u + 0x200u * 4u;
    } else {
        /* PAE 3-level paging (8-byte PDPTE / PDE / PTE) + THREE 32B PDPTs in GPA_PT_BASE! */
        uint64_t pdpt0 = GPA_PT_BASE + 0x0000;
        uint64_t pdpt1 = GPA_PT_BASE + 0x0020; /* SAME 4 KiB page! */
        uint64_t pdpt2 = GPA_PT_BASE + 0x0040; /* SAME 4 KiB page! */
        uint64_t upd0  = GPA_PT_BASE + 0x1000;
        uint64_t upd1  = GPA_PT_BASE + 0x2000;
        uint64_t kpd   = GPA_PT_BASE + 0x3000;
        uint64_t upt0  = GPA_PT_BASE + 0x4000;
        uint64_t upt1  = GPA_PT_BASE + 0x5000;
        uint64_t kpt   = GPA_PT_BASE + 0x6000;
        uint64_t ush0  = GPA_PT_BASE + 0x7000; /* VA 0x00200000..0x003FFFFF in upd0 */
        uint64_t upd2  = GPA_PT_BASE + 0x8000;
        uint64_t ush2  = GPA_PT_BASE + 0x9000; /* VA 0x00200000..0x003FFFFF in upd2 */
        uint64_t kpd_h = GPA_PT_BASE + 0xA000; /* VA 0xC0000000..0xFFFFFFFF */
        uint64_t kpt_h = GPA_PT_BASE + 0xB000; /* VA 0xFFE00000..0xFFFFFFFF */

        /* PDPT #0 (CR3 = 0x20000) */
        write_u64(ram, pdpt0 + 0 * 8, upd0  | 1ULL);
        write_u64(ram, pdpt0 + 2 * 8, kpd   | 1ULL);
        write_u64(ram, pdpt0 + 3 * 8, kpd_h | 1ULL);

        /* PDPT #1 (CR3 = 0x20020, in same 4 KiB page!) */
        write_u64(ram, pdpt1 + 0 * 8, upd1  | 1ULL);
        write_u64(ram, pdpt1 + 2 * 8, kpd   | 1ULL);
        write_u64(ram, pdpt1 + 3 * 8, kpd_h | 1ULL);

        /* PDPT #2 (CR3 = 0x20040, shares upt0 + GPA_USHARE_A RO initially) */
        write_u64(ram, pdpt2 + 0 * 8, upd2  | 1ULL);
        write_u64(ram, pdpt2 + 2 * 8, kpd   | 1ULL);
        write_u64(ram, pdpt2 + 3 * 8, kpd_h | 1ULL);

        /* User PDs */
        write_u64(ram, upd0 + 0 * 8, upt0 | 7ULL);
        write_u64(ram, upd0 + 1 * 8, ush0 | 7ULL);
        write_u64(ram, upd1 + 0 * 8, upt1 | 7ULL);
        write_u64(ram, upd1 + 1 * 8, ush0 | 7ULL);
        write_u64(ram, upd2 + 0 * 8, upt0 | 7ULL);
        write_u64(ram, upd2 + 1 * 8, ush2 | 7ULL);

        /* Kernel PD (VA 0x80000000..0xBFFFFFFF) + high PD (0xFFE00000..0xFFFFFFFF) */
        write_u64(ram, kpd + 0 * 8, kpt | 3ULL);
        write_u64(ram, kpd + 2 * 8, GPA_LARGE | 0x83ULL); /* VA 0x80400000..0x805FFFFF 2 MiB PS */
        write_u64(ram, kpd_h + 511 * 8, kpt_h | 7ULL);

        /* User PT #0 */
        write_u64(ram, upt0 + 0x00u * 8, GPA_WRAP_LOW | 7ULL);
        write_u64(ram, upt0 + 0x30u * 8, GPA_TEB | 7ULL);
        write_u64(ram, upt0 + 0x31u * 8, GPA_TEB2 | 7ULL);
        write_u64(ram, upt0 + 0x40u * 8, GPA_USTACK | 7ULL);
        write_u64(ram, upt0 + 0x50u * 8, GPA_ALIAS_A | 7ULL);
        write_u64(ram, upt0 + 0x60u * 8, GPA_REMAP_A | 7ULL);
        write_u64(ram, upt0 + 0x80u * 8, GPA_NX | 7ULL | (1ULL << 63)); /* NX bit 63 set! */
        for (uint32_t p = 0; p < 16; p++)
            write_u64(ram, upt0 + (0x100u + p) * 8, (GPA_USER_CODE + p * 0x1000ULL) | 7ULL);

        write_u64(ram, ush0 + 0 * 8, GPA_USHARE_A | 5ULL); /* Read-only shared user code at 0x00200000 */
        write_u64(ram, ush2 + 0 * 8, GPA_USHARE_A | 5ULL);
        write_u64(ram, kpt_h + 511 * 8, GPA_WRAP_HIGH | 7ULL);

        /* User PT #1: identical except ALIAS_VA -> GPA_ALIAS_B */
        memcpy(ram + upt1, ram + upt0, 4096);
        write_u64(ram, upt1 + 0x50u * 8, GPA_ALIAS_B | 7ULL);

        /* Kernel PT */
        for (uint32_t p = 0x10; p < 0x30; p++)
            write_u64(ram, kpt + p * 8, (p * 0x1000ULL) | 3ULL);
        write_u64(ram, kpt + 0x70u * 8, GPA_RO | 1ULL); /* Read-only */
        for (uint32_t p = 0; p < 16; p++)
            write_u64(ram, kpt + (0x100u + p) * 8, (GPA_KERN_CODE + p * 0x1000ULL) | 3ULL);

        pte_va = 0x80024000u + 0x60u * 8u;
        alt_cr3 = (uint32_t)pdpt1;
        ushare_cr3 = (uint32_t)pdpt2;
        ushare_pte_va = 0x80029000u;
    }

    /* Populate guest shared state page at GPA_STATE (VA 0x80015000) */
    write_u32(ram, GPA_STATE + 0x00, pae ? 1u : 0u);
    write_u32(ram, GPA_STATE + 0x20, pte_va);
    write_u32(ram, GPA_STATE + 0x24, alt_cr3);
    write_u32(ram, GPA_STATE + 0x28, cr3);
    write_u32(ram, GPA_STATE + 0x70, ushare_cr3);
    write_u32(ram, GPA_STATE + 0x74, ushare_pte_va);

    /* Initial CPU state: 32-bit Legacy Protected Mode (EFER.LMA == 0, compat == 1) */
    EngineX86State st;
    memset(&st, 0, sizeof st);
    st.rip = VA_KERN_CODE;
    st.rflags = 0x002;
    st.cr0 = 0x80010033ULL; /* PG | WP | NE | ET | MP | PE */
    st.cr3 = cr3;
    st.cr4 = pae ? ((1ULL << 5) | (1ULL << 4) | (1ULL << 9) | (1ULL << 10))
                 : ((1ULL << 4) | (1ULL << 9) | (1ULL << 10));
    st.efer = pae ? (1ULL << 11) : 0ULL; /* PAE: NXE=1, LMA=0; Non-PAE: EFER=0 */
    st.gdt_base = 0x80010000ULL;
    st.gdt_limit = 0x47u;
    st.idt_base = 0x80011000ULL;
    st.idt_limit = 0x7FFu;
    st.tss_base = 0x80012000ULL;
    st.tss_limit = 0x67u;
    st.tr = 0x28;
    st.sel[0] = 0x10; /* ES */
    st.sel[1] = 0x08; /* CS */
    st.sel[2] = 0x10; /* SS */
    st.sel[3] = 0x10; /* DS */
    st.sel[4] = 0x10; /* FS */
    st.sel[5] = 0x10; /* GS */
    st.cpl = 0;
    st.compat = 1;
    st.mxcsr = 0x1F80;
    st.fcw = 0x037F;
    st.xcr0 = avx ? 7 : 1;
    if (avx) {
        st.cr4 |= 1ULL << 18; /* OSXSAVE */
        write_u32(ram, GPA_USTACK + 0x300, 1);
        for (unsigned i = 0; i < 8; i++)
            write_u32(ram, GPA_USTACK + 0x320 + 4 * i, i + 1);
    }
    st.dr[6] = 0xFFFF0FF0ULL;
    st.dr[7] = 0x00000400ULL;

    engine_set_state(h.engine, &st);
    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT) {
        const char *err = engine_error_text(h.engine);
        char dbg[2048] = {0};
        engine_debug_text(h.engine, dbg, sizeof dbg);
        fprintf(stderr, "FAIL [%s]: engine_run returned %d (err=%s)\nchecks=0x%x fail_code=0x%x\n%s\n",
                pae ? "PAE32" : "NONPAE32", rr, err ? err : "(none)",
                read_u32(ram, GPA_STATE + 0x1C), read_u32(ram, GPA_STATE + 0x40), dbg);
        return 1;
    }

    EngineX86State out;
    memset(&out, 0, sizeof out);
    engine_get_state(h.engine, &out);

    uint32_t checks = read_u32(ram, GPA_STATE + 0x1C);
    uint32_t fail_code = read_u32(ram, GPA_STATE + 0x40);
    if (!h.exited || h.exit_val != 0x1FFFFu || checks != 0x1FFFFu || fail_code != 0) {
        fprintf(stderr, "FAIL [%s]: exit_val=0x%x checks=0x%x fail_code=0x%x (int80=%u int2e=%u sys=%u pf=%u cr2=0x%x err=0x%x db=%u ud=%u gp=%u fp_tmp=0x%08x_%08x)\n",
                pae ? "PAE32" : "NONPAE32", h.exit_val, checks, fail_code,
                read_u32(ram, GPA_STATE + 0x04), read_u32(ram, GPA_STATE + 0x08),
                read_u32(ram, GPA_STATE + 0x0C), read_u32(ram, GPA_STATE + 0x10),
                read_u32(ram, GPA_STATE + 0x14), read_u32(ram, GPA_STATE + 0x18),
                read_u32(ram, GPA_STATE + 0x44), read_u32(ram, GPA_STATE + 0x48),
                read_u32(ram, GPA_STATE + 0x4C),
                read_u32(ram, GPA_STATE + 0x5C), read_u32(ram, GPA_STATE + 0x58));
        return 1;
    }

    if (avx) {
        for (unsigned i = 0; i < 8; i++) {
            uint32_t lane = read_u32(ram, GPA_USTACK + 0x340 + 4 * i);
            uint32_t upper = read_u32(ram, GPA_USTACK + 0x360 + 4 * i);
            uint32_t clear = read_u32(ram, GPA_USTACK + 0x380 + 4 * i);
            if (lane != (8 - i) * 4 || upper != (i < 4 ? i + 1 : 0) || clear != 0) {
                fprintf(stderr, "FAIL [AVX32] lane %u: got %u, %u, %u\n", i, lane, upper, clear);
                return 1;
            }
        }
        if (read_u32(ram, GPA_USTACK + 0x3a0) != 2 || out.xcr0 != 7 || out.ymm_hi[0][0] || out.ymm_hi[0][1]) {
            fprintf(stderr, "FAIL [AVX32] after VZEROALL: x87=%u xcr0=%llx ymm_hi=%llx:%llx\n",
                    read_u32(ram, GPA_USTACK + 0x3a0), (unsigned long long)out.xcr0,
                    (unsigned long long)out.ymm_hi[0][1], (unsigned long long)out.ymm_hi[0][0]);
            return 1;
        }
        printf("PASS [AVX32 %s] x87 + YMM, ring transitions, AVX2, VZEROUPPER and VZEROALL\n", pae ? "PAE" : "non-PAE");
    }

    /* Verify engine_get_state preserved EFER.LMA == 0, exact paging mode, and DR0..DR7 */
    uint64_t expected_efer = pae ? (1ULL << 11) : 0ULL;
    if (out.efer != expected_efer || out.compat != 1u || (out.cr3 & 0xFFFFFFFF00000000ULL) != 0 ||
        out.dr[0] != 0x11223344ULL || out.dr[1] != 0x55667788ULL ||
        out.dr[2] != 0x99AABBCCULL || out.dr[3] != 0xDDEEFF00ULL ||
        out.dr[6] != 0xFFFF0FF0ULL || out.dr[7] != 0x00000400ULL) {
        fprintf(stderr, "FAIL [%s]: state preservation mismatch efer=0x%llx (want 0x%llx) compat=%u cr3=0x%llx dr=[0x%llx,0x%llx,0x%llx,0x%llx,6:0x%llx,7:0x%llx]\n",
                pae ? "PAE32" : "NONPAE32",
                (unsigned long long)out.efer, (unsigned long long)expected_efer,
                out.compat, (unsigned long long)out.cr3,
                (unsigned long long)out.dr[0], (unsigned long long)out.dr[1],
                (unsigned long long)out.dr[2], (unsigned long long)out.dr[3],
                (unsigned long long)out.dr[6], (unsigned long long)out.dr[7]);
        return 1;
    }

    printf("PASS [%s]: checks=0x%04x efer=0x%llx cr3=0x%llx int80=%u int2e=%u sysenter=%u pf=%u db=%u ud=%u gp=%u dr0=0x%llx\n",
           pae ? "PAE32" : "NONPAE32", checks, (unsigned long long)out.efer, (unsigned long long)out.cr3,
           read_u32(ram, GPA_STATE + 0x04), read_u32(ram, GPA_STATE + 0x08),
           read_u32(ram, GPA_STATE + 0x0C), read_u32(ram, GPA_STATE + 0x10),
           read_u32(ram, GPA_STATE + 0x44), read_u32(ram, GPA_STATE + 0x48),
           read_u32(ram, GPA_STATE + 0x4C), (unsigned long long)out.dr[0]);
    return 0;
}

static int run_long64_regression(void) {
    Harness h = {0};
    EngineConfig cfg = {
        .ram_bytes = GUEST_RAM_BYTES,
        .kernel_model = true,
        .precise_flags = true,
        .tso = false,
        .tzcnt_lzcnt = false,
        .hybrid = false,
    };
    EngineMachineOps ops = {
        .opaque = &h,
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
    };
    h.engine = engine_create(&cfg, &ops);
    if (!h.engine) return 1;
    uint8_t *ram = (uint8_t *)engine_ram(h.engine);
    memset(ram, 0, GUEST_RAM_BYTES);

    /* Minimal 4-level identity + high-half mapping for 0x00100000 */
    uint64_t pml4 = 0x20000, pdpt = 0x21000, pd = 0x22000;
    write_u64(ram, pml4 + 0 * 8, pdpt | 3ULL);
    write_u64(ram, pdpt + 0 * 8, pd | 3ULL);
    write_u64(ram, pd + 0 * 8, 0x000000ULL | 0x83ULL); /* 2 MiB identity [0..2 MiB) */

    /* x86-64: test 64-bit MOV DR0 write/read + exit code 0x6464BEEF */
    const uint8_t code64[] = {
        0x48, 0xB8, 0x78, 0x56, 0x34, 0x12, 0xEF, 0xCD, 0xAB, 0x89, /* movabs rax, 0x89abcdef12345678 */
        0x0F, 0x23, 0xC0,                                           /* mov dr0, rax */
        0x31, 0xC0,                                                 /* xor eax, eax */
        0x0F, 0x21, 0xC1,                                           /* mov rcx, dr0 */
        0xB8, 0xEF, 0xBE, 0x64, 0x64,                               /* mov eax, 0x6464BEEF */
        0x66, 0xBA, 0xF4, 0x00,                                     /* mov dx, 0xF4 */
        0xEF,                                                       /* out dx, eax */
        0xF4                                                        /* hlt */
    };
    memcpy(ram + 0x100000ULL, code64, sizeof code64);

    EngineX86State st;
    memset(&st, 0, sizeof st);
    st.rip = 0x100000ULL;
    st.rflags = 0x002;
    st.cr0 = 0x80010033ULL;
    st.cr3 = pml4;
    st.cr4 = 0x620ULL;
    st.efer = 0xD01ULL;
    st.sel[1] = 0x08;
    st.sel[2] = 0x10;
    st.cpl = 0;
    st.compat = 0;
    st.mxcsr = 0x1F80;
    st.fcw = 0x037F;
    st.xcr0 = 1;
    st.dr[6] = 0xFFFF0FF0ULL;
    st.dr[7] = 0x00000400ULL;

    engine_set_state(h.engine, &st);
    EngineRunResult rr = engine_run(h.engine);
    EngineX86State out;
    engine_get_state(h.engine, &out);
    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0x6464BEEFu || out.efer != 0xD01ULL ||
        out.dr[0] != 0x89ABCDEF12345678ULL || out.gpr[1] != 0x89ABCDEF12345678ULL) {
        fprintf(stderr, "FAIL [LONG64]: rr=%d exit_val=0x%x efer=0x%llx dr0=0x%llx rcx=0x%llx err=%s\n",
                rr, h.exit_val, (unsigned long long)out.efer,
                (unsigned long long)out.dr[0], (unsigned long long)out.gpr[1],
                engine_error_text(h.engine) ? engine_error_text(h.engine) : "");
        return 1;
    }
    printf("PASS [LONG64]: exit_val=0x%x efer=0x%llx dr0=0x%llx\n",
           h.exit_val, (unsigned long long)out.efer, (unsigned long long)out.dr[0]);
    return 0;
}

typedef struct {
    EngineHandle *first;
    uint32_t index;
    EngineX86State init_state;
    Harness h;
    int rc;
} SmpWorker;

static void *smp_worker_main(void *arg) {
    SmpWorker *w = (SmpWorker *)arg;
    EngineMachineOps ops = {
        .opaque = &w->h,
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
    };
    w->h.engine = engine_create_secondary(w->first, w->index, &ops);
    if (!w->h.engine) {
        w->rc = 1;
        return NULL;
    }
    engine_set_state(w->h.engine, &w->init_state);
    EngineRunResult rr = engine_run(w->h.engine);
    if (rr != ENGINE_RUN_EXIT || !w->h.exited || w->h.exit_val != 0x5A5A0001u) {
        fprintf(stderr, "FAIL [SMP-MIXED vCPU1]: rr=%d exit_val=0x%x err=%s\n",
                rr, w->h.exit_val, engine_error_text(w->h.engine) ? engine_error_text(w->h.engine) : "");
        w->rc = 1;
        return NULL;
    }
    w->rc = 0;
    return NULL;
}

static void emit_smp_loop32(uint8_t *dst, uint32_t expect_val, uint32_t my_cnt_va,
                            uint32_t peer_cnt_va, uint32_t ok_code, uint32_t bad_code) {
    uint8_t *p = dst;
    /* mov ecx, 1000 */
    *p++ = 0xB9; memcpy(p, &(uint32_t){1000u}, 4); p += 4;
    uint8_t *loop = p;
    /* mov eax, [0x00050000] */
    *p++ = 0xA1; memcpy(p, &(uint32_t){0x00050000u}, 4); p += 4;
    /* cmp eax, expect_val */
    *p++ = 0x3D; memcpy(p, &expect_val, 4); p += 4;
    /* jne bad */
    *p++ = 0x75; uint8_t *jne_rel = p++;
    /* lock add dword ptr [my_cnt_va], 1 */
    *p++ = 0xF0; *p++ = 0x83; *p++ = 0x05; memcpy(p, &my_cnt_va, 4); p += 4; *p++ = 0x01;
    /* dec ecx; jnz loop */
    *p++ = 0x49;
    *p++ = 0x75;
    { uint8_t rel = (uint8_t)(loop - (p + 1)); *p++ = rel; }
    uint8_t *wait_lbl = p;
    /* pause; cmp dword ptr [peer_cnt_va], 1000; jb wait_lbl */
    *p++ = 0xF3; *p++ = 0x90;
    *p++ = 0x81; *p++ = 0x3D; memcpy(p, &peer_cnt_va, 4); p += 4; memcpy(p, &(uint32_t){1000u}, 4); p += 4;
    *p++ = 0x72;
    { uint8_t rel = (uint8_t)(wait_lbl - (p + 1)); *p++ = rel; }
    /* mov eax, ok_code; mov dx, 0xF4; out dx, eax; hlt */
    *p++ = 0xB8; memcpy(p, &ok_code, 4); p += 4;
    *p++ = 0x66; *p++ = 0xBA; *p++ = 0xF4; *p++ = 0x00;
    *p++ = 0xEF; *p++ = 0xF4;
    /* bad: mov eax, bad_code; mov dx, 0xF4; out dx, eax; hlt */
    *jne_rel = (uint8_t)(p - (jne_rel + 1));
    *p++ = 0xB8; memcpy(p, &bad_code, 4); p += 4;
    *p++ = 0x66; *p++ = 0xBA; *p++ = 0xF4; *p++ = 0x00;
    *p++ = 0xEF; *p++ = 0xF4;
}

/* Exercises 2-vCPU SMP parallel translation (parFastTranslate) with vCPU 0 in PAE 32-bit
 * and vCPU 1 in Non-PAE 32-bit simultaneously — proves per-vCPU walk_paging_flags isolation! */
static int run_smp_mixed(void) {
    Harness h0 = {0};
    EngineConfig cfg = {
        .ram_bytes = GUEST_RAM_BYTES,
        .kernel_model = true,
        .precise_flags = true,
        .tso = false,
        .tzcnt_lzcnt = false,
        .hybrid = false,
    };
    EngineMachineOps ops0 = {
        .opaque = &h0,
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
    };
    h0.engine = engine_create(&cfg, &ops0);
    if (!h0.engine) return 1;
    engine_prepare_count(h0.engine, 2);

    uint8_t *ram = (uint8_t *)engine_ram(h0.engine);
    memset(ram, 0, GUEST_RAM_BYTES);

    write_u32(ram, GPA_ALIAS_A, 0xAAAA1111u);
    write_u32(ram, GPA_ALIAS_B, 0xBBBB2222u);

    /* vCPU 0 (PAE 32-bit) page tables at 0x20000..0x24000 */
    uint64_t pdpt0 = 0x20000, upd0 = 0x21000, kpd0 = 0x22000, upt0 = 0x23000, kpt0 = 0x24000;
    write_u64(ram, pdpt0 + 0 * 8, upd0 | 1ULL);
    write_u64(ram, pdpt0 + 2 * 8, kpd0 | 1ULL);
    write_u64(ram, upd0 + 0 * 8, upt0 | 7ULL);
    write_u64(ram, kpd0 + 0 * 8, kpt0 | 3ULL);
    write_u64(ram, upt0 + 0x50u * 8, GPA_ALIAS_A | 7ULL);
    write_u64(ram, kpt0 + 0x15u * 8, GPA_STATE | 3ULL);
    write_u64(ram, kpt0 + 0x100u * 8, 0x110000ULL | 3ULL);

    /* vCPU 1 (Non-PAE 32-bit) page tables at 0x28000..0x2A000 */
    uint64_t pd1 = 0x28000, upt1 = 0x29000, kpt1 = 0x2A000;
    write_u32(ram, pd1 + 0 * 4, (uint32_t)(upt1 | 7u));
    write_u32(ram, pd1 + 512 * 4, (uint32_t)(kpt1 | 3u));
    write_u32(ram, upt1 + 0x50u * 4, (uint32_t)(GPA_ALIAS_B | 7u));
    write_u32(ram, kpt1 + 0x15u * 4, (uint32_t)(GPA_STATE | 3u));
    write_u32(ram, kpt1 + 0x100u * 4, (uint32_t)(0x112000ULL | 3u));

    emit_smp_loop32(ram + 0x110000ULL, 0xAAAA1111u, 0x80015100u, 0x80015104u, 0x5A5A0000u, 0xBAD00000u);
    /* Only the secondary vCPU can execute VEX. Consulting CPU0 here raises #UD. */
    const uint8_t vpxor_ymm0[] = {0xc5, 0xfd, 0xef, 0xc0};
    memcpy(ram + 0x112000ULL, vpxor_ymm0, sizeof vpxor_ymm0);
    emit_smp_loop32(ram + 0x112000ULL + sizeof vpxor_ymm0, 0xBBBB2222u, 0x80015104u, 0x80015100u, 0x5A5A0001u, 0xBAD00001u);

    EngineX86State s0 = {0};
    s0.rip = VA_KERN_CODE;
    s0.rflags = 0x002;
    s0.cr0 = 0x80010033ULL;
    s0.cr3 = pdpt0;
    s0.cr4 = (1ULL << 5) | (1ULL << 4) | (1ULL << 9) | (1ULL << 10); /* PAE=1 */
    s0.efer = (1ULL << 11); /* NXE=1, LMA=0 */
    s0.sel[0] = s0.sel[2] = s0.sel[3] = s0.sel[4] = s0.sel[5] = 0x10;
    s0.sel[1] = 0x08;
    s0.cpl = 0;
    s0.compat = 1;
    s0.mxcsr = 0x1F80;
    s0.fcw = 0x037F;
    s0.xcr0 = 1;

    SmpWorker w1 = { .first = h0.engine, .index = 1, .init_state = s0 };
    w1.init_state.cr3 = pd1;
    w1.init_state.cr4 = (1ULL << 4) | (1ULL << 9) | (1ULL << 10); /* PAE=0 (Non-PAE!) */
    w1.init_state.cr4 |= 1ULL << 18;
    w1.init_state.xcr0 = 7;
    w1.init_state.efer = 0ULL; /* LMA=0 */

    pthread_t thr;
    if (pthread_create(&thr, NULL, smp_worker_main, &w1) != 0) return 1;

    engine_set_state(h0.engine, &s0);
    EngineRunResult rr0 = engine_run(h0.engine);
    pthread_join(thr, NULL);

    uint32_t c0 = read_u32(ram, GPA_STATE + 0x100);
    uint32_t c1 = read_u32(ram, GPA_STATE + 0x104);
    if (rr0 != ENGINE_RUN_EXIT || !h0.exited || h0.exit_val != 0x5A5A0000u || w1.rc != 0 || c0 != 1000u || c1 != 1000u) {
        fprintf(stderr, "FAIL [SMP-MIXED]: rr0=%d exit0=0x%x rc1=%d c0=%u c1=%u err0=%s\n",
                rr0, h0.exit_val, w1.rc, c0, c1, engine_error_text(h0.engine) ? engine_error_text(h0.engine) : "");
        return 1;
    }
    printf("PASS [SMP-MIXED]: vCPU0(PAE32) c0=%u vCPU1(NONPAE32) c1=%u\n", c0, c1);
    return 0;
}

static int spawn_mode(const char *self, const char *mode, const char *kbin, const char *ubin) {
    char *argv[] = { (char *)self, (char *)mode, (char *)kbin, (char *)ubin, NULL };
    pid_t pid = 0;
    if (posix_spawn(&pid, self, NULL, NULL, argv, environ) != 0) {
        perror("posix_spawn");
        return 1;
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc == 4) {
        if (!strcmp(argv[1], "--nonpae"))    return run_legacy32(false, false, argv[2], argv[3]);
        if (!strcmp(argv[1], "--pae"))       return run_legacy32(true, false, argv[2], argv[3]);
        if (!strcmp(argv[1], "--nonpae-avx")) return run_legacy32(false, true, argv[2], argv[3]);
        if (!strcmp(argv[1], "--pae-avx"))    return run_legacy32(true, true, argv[2], argv[3]);
        if (!strcmp(argv[1], "--smp-mixed")) return run_smp_mixed();
        if (!strcmp(argv[1], "--long64"))    return run_long64_regression();
    }
    if (argc == 3) {
        int fail = 0;
        fail |= spawn_mode(argv[0], "--nonpae",    argv[1], argv[2]);
        fail |= spawn_mode(argv[0], "--pae",       argv[1], argv[2]);
        fail |= spawn_mode(argv[0], "--nonpae-avx", argv[1], argv[2]);
        fail |= spawn_mode(argv[0], "--pae-avx", argv[1], argv[2]);
        fail |= spawn_mode(argv[0], "--smp-mixed", argv[1], argv[2]);
        fail |= spawn_mode(argv[0], "--long64",    argv[1], argv[2]);
        return fail;
    }
    fprintf(stderr, "usage: %s [--nonpae|--pae|--nonpae-avx|--pae-avx|--smp-mixed|--long64] <kernel.bin> <user.bin>\n", argv[0]);
    return 64;
}
