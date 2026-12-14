#!/usr/bin/env python3
"""
Red -> Green TDD test for commit 9aa13838:
TCG TB decoded-bytes validation against racing SMP stores & tlb_set_dirty lock-scope fix.

Boots a 2-vCPU bare-metal x86 SMP ROM under `qemu-system-x86_64 -accel tcg,thread=multi -smp 2`.
For 512 fresh 4KB code pages (each initially clean/writable with zero TBs):
  1. AP (vCPU 1) writes a large single-TB function into page[k]:
       mov $1, %eax ; 500x (shld $3, %edx, %ecx) ; ret
     Because page[k] has no TBs yet, AP's TLB entry has no TLB_NOTDIRTY.
  2. AP publishes round_ready = k + 1.
  3. BSP (vCPU 0) immediately calls page[k], entering tb_gen_code() -> translator_loop(),
     decoding `mov $1, %eax` at offset 0 and spending ~100-400us translating the rest of the TB
     before reaching tb_link_page() -> tb_record().
  4. Concurrently, after a swept delay, AP overwrites byte 1 of page[k] from 0x01 -> 0x02
     (`mov $2, %eax`), executes mfence, and publishes round_patched = k + 1.
  5. Once round_patched == k + 1, BSP executes mfence + cpuid, confirms RAM byte == 2,
     and calls page[k] a SECOND time (and AP also calls page[k] via global tb_ctx.htable).
     Both post-barrier calls MUST return 2!

Before 9aa13838: BSP publishes the stale TB (returning 1) into tb_ctx.htable/jmp_cache
after AP's direct store already happened -> post-barrier calls return 1 (STALE_HITS > 0 -> FAIL).
After 9aa13838: translator_code_changed(tb) in tb_link_page() detects the byte mismatch,
marks CF_INVALID, skips publication -> post-barrier calls always re-translate and return 2 (PASS).
"""
import os
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
QEMU_BIN = os.environ.get(
    "QEMU_BIN",
    os.path.join(REPO_ROOT, "Source", "Build", "qemu-win-appkit", "qemu-system-x86_64"),
)

NUM_ROUNDS = 512

ROM_ASM = f"""
.equ SHM_AP_ONLINE,     0x00100000
.equ SHM_ROUND_READY,   0x00100004
.equ SHM_ROUND_PATCHED, 0x00100008
.equ SHM_ROUND_BSP_OK,  0x0010000C
.equ SHM_ROUND_DONE,    0x00100010
.equ SHM_AP_STALE,      0x00100014
.equ CODE_ARENA_BASE,   0x00200000
.equ NUM_ROUNDS,        {NUM_ROUNDS}

.code16
.section .text
.globl _start
_start:
    cli
    xor %ax, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    mov $0x7000, %sp
    lgdtl %cs:gdt_desc
    mov %cr0, %eax
    or $1, %eax
    mov %eax, %cr0
    ljmpl $0x08, $(0xF0000 + bsp_pm32)

.align 8
gdt:
    .quad 0x0000000000000000
    .quad 0x00CF9A000000FFFF   /* 0x08: 32-bit flat code */
    .quad 0x00CF92000000FFFF   /* 0x10: 32-bit flat data */
gdt_desc:
    .word (3 * 8 - 1)
    .long (0xF0000 + gdt)

/* AP 16-bit trampoline copied to 0x00008000; GDT desc placed at 0x00008040 */
.align 16
ap_trampoline:
.code16
    cli
    xor %ax, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    mov $0x7800, %sp
    lgdtl 0x8040
    mov %cr0, %eax
    or $1, %eax
    mov %eax, %cr0
    ljmpl $0x08, $(0xF0000 + ap_pm32)
ap_trampoline_end:

.code32
bsp_pm32:
    mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    mov $0x00020000, %esp

    /* COM1 init */
    mov $0x3F9, %dx; mov $0x00, %al; out %al, %dx
    mov $0x3FB, %dx; mov $0x80, %al; out %al, %dx
    mov $0x3F8, %dx; mov $0x01, %al; out %al, %dx
    mov $0x3F9, %dx; mov $0x00, %al; out %al, %dx
    mov $0x3FB, %dx; mov $0x03, %al; out %al, %dx

    /* Zero shared memory */
    mov $0x00100000, %edi
    xor %eax, %eax
    mov $16, %ecx
    rep stosl

    /* Copy AP trampoline to 0x8000 */
    mov $(0xF0000 + ap_trampoline), %esi
    mov $0x00008000, %edi
    mov $(ap_trampoline_end - ap_trampoline), %ecx
    rep movsb

    /* Write GDT descriptor for AP at 0x8040 */
    movw $(3 * 8 - 1), 0x8040
    movl $(0xF0000 + gdt), 0x8042

    /* Enable BSP LAPIC SVR */
    movl $0x000001FF, 0xFEE000F0

    /* Send INIT IPI (all excluding self) */
    movl $0x000C4500, 0xFEE00300
    mov $20000, %ecx
1:  dec %ecx
    jnz 1b

    /* Send SIPI vector 0x08 (0x8000) */
    movl $0x000C4608, 0xFEE00300

    /* Wait for AP online */
wait_ap:
    movl SHM_AP_ONLINE, %eax
    test %eax, %eax
    jz wait_ap

    /* BSP main loop across NUM_ROUNDS fresh code pages */
    xor %ebx, %ebx             /* k = 0 */
    xor %ebp, %ebp             /* bsp_stale_hits = 0 */
    xor %esi, %esi             /* first_call_saw_1 = 0 */

bsp_round:
    mov %ebx, %ecx
    inc %ecx                   /* target = k + 1 */

    /* Spin until AP populated page[k] */
1:  movl SHM_ROUND_READY, %eax
    cmp %ecx, %eax
    jne 1b
    mfence

    /* Compute page[k] = CODE_ARENA_BASE + (k << 12) */
    mov %ebx, %edi
    shl $12, %edi
    add $CODE_ARENA_BASE, %edi

    /* FIRST call: races with AP's overwrite of byte 1 from 0x01 -> 0x02 */
    push %ebx
    push %ecx
    push %edx
    push %edi
    mov $0x12345678, %edx
    mov $0x9ABCDEF0, %ecx
    call *%edi
    pop %edi
    pop %edx
    pop %ecx
    pop %ebx
    cmp $1, %eax
    jne 2f
    inc %esi
2:
    /* Wait until AP has finished patching byte 1 -> 0x02 and executed mfence */
3:  movl SHM_ROUND_PATCHED, %eax
    cmp %ecx, %eax
    jne 3b
    mfence

    /* Full serializing barrier via CPUID */
    push %ebx
    push %ecx
    push %edx
    xor %eax, %eax
    cpuid
    pop %edx
    pop %ecx
    pop %ebx

    /* Sanity check: guest memory at page[k]+1 MUST be 0x02 */
    movzbl 1(%edi), %eax
    cmp $2, %eax
    je 4f
    /* Unexpected memory value */
    mov $'M', %al; call putc
    mov $'E', %al; call putc
    mov $'M', %al; call putc
    mov $'\n', %al; call putc
    mov $0xF4, %dx; mov $2, %al; out %al, %dx
    hlt
4:
    /* SECOND call (strictly after AP patch + mfence + cpuid): MUST return 2! */
    push %ebx
    push %ecx
    push %edx
    push %edi
    mov $0x12345678, %edx
    mov $0x9ABCDEF0, %ecx
    call *%edi
    pop %edi
    pop %edx
    pop %ecx
    pop %ebx
    cmp $2, %eax
    je 5f
    inc %ebp                   /* STALE TB EXECUTED ON BSP! */
5:
    /* Signal AP to also execute page[k] (checks global tb_ctx.htable with cold jmp_cache) */
    mfence
    movl %ecx, SHM_ROUND_BSP_OK

    /* Wait for AP to finish round */
6:  movl SHM_ROUND_DONE, %eax
    cmp %ecx, %eax
    jne 6b

    inc %ebx
    cmp $NUM_ROUNDS, %ebx
    jb bsp_round

    /* Print summary: "ROUNDS=XXXX RACE1=XXXX BSP_STALE=XXXX AP_STALE=XXXX\n" */
    mov $'R', %al; call putc
    mov $'=', %al; call putc
    mov $NUM_ROUNDS, %eax; call puthex32
    mov $' ', %al; call putc
    mov $'F', %al; call putc
    mov $'1', %al; call putc
    mov $'=', %al; call putc
    mov %esi, %eax; call puthex32
    mov $' ', %al; call putc
    mov $'B', %al; call putc
    mov $'=', %al; call putc
    mov %ebp, %eax; call puthex32
    mov $' ', %al; call putc
    mov $'A', %al; call putc
    mov $'=', %al; call putc
    movl SHM_AP_STALE, %eax; call puthex32
    mov $'\n', %al; call putc

    mov $0xF4, %dx
    xor %al, %al
    out %al, %dx
9:  hlt
    jmp 9b

/* ======================== AP (vCPU 1) ======================== */
ap_pm32:
    mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    mov $0x00030000, %esp

    /* Enable AP LAPIC SVR */
    movl $0x000001FF, 0xFEE000F0
    mfence
    movl $1, SHM_AP_ONLINE

    xor %ebx, %ebx             /* k = 0 */

ap_round:
    mov %ebx, %edi
    shl $12, %edi
    add $CODE_ARENA_BASE, %edi /* edi = page[k] */

    /* Write initial TB body:
     *   offset 0: B8 01 00 00 00   (mov $1, %eax)
     *   offset 5..2004: 500 x (0F A4 D1 03 = shld $3, %edx, %ecx)
     *   offset 2005: C3            (ret)
     */
    movb $0xB8, 0(%edi)
    movl $0x00000001, 1(%edi)

    push %edi
    add $5, %edi
    mov $500, %ecx
    mov $0x03D1A40F, %eax      /* little-endian: 0F A4 D1 03 */
    rep stosl
    movb $0xC3, (%edi)         /* ret */
    pop %edi

    /* Publish page[k] ready */
    mfence
    mov %ebx, %ecx
    inc %ecx                   /* target = k + 1 */
    movl %ecx, SHM_ROUND_READY

    /* Swept delay so our store lands across the entire translator_loop/tcg_gen_code window:
     * delay = ((k & 63) * (k & 63)) * 12 */
    mov %ebx, %eax
    and $63, %eax
    imul %eax, %eax
    imul $12, %eax, %eax
    test %eax, %eax
    jz do_patch
delay_loop:
    dec %eax
    jnz delay_loop

do_patch:
    /* Direct store modifying byte 1 from 0x01 -> 0x02 (`mov $2, %eax`) */
    movb $0x02, 1(%edi)
    mfence
    movl %ecx, SHM_ROUND_PATCHED

    /* Wait for BSP to finish its second call */
1:  movl SHM_ROUND_BSP_OK, %eax
    cmp %ecx, %eax
    jne 1b
    mfence

    /* AP also executes page[k] (cold tb_jmp_cache -> hits global tb_ctx.htable) */
    push %ebx
    push %ecx
    push %edx
    push %edi
    mov $0x12345678, %edx
    mov $0x9ABCDEF0, %ecx
    call *%edi
    pop %edi
    pop %edx
    pop %ecx
    pop %ebx
    cmp $2, %eax
    je 2f
    incl SHM_AP_STALE
2:
    mfence
    movl %ecx, SHM_ROUND_DONE

    inc %ebx
    cmp $NUM_ROUNDS, %ebx
    jb ap_round

ap_halt:
    hlt
    jmp ap_halt

putc:
    push %edx
    push %eax
1:  mov $0x3FD, %dx
    in %dx, %al
    test $0x20, %al
    jz 1b
    pop %eax
    mov $0x3F8, %dx
    out %al, %dx
    pop %edx
    ret

puthex32:
    push %ecx
    push %ebx
    mov %eax, %ebx
    mov $8, %ecx
1:  rol $4, %ebx
    mov %bl, %al
    and $0x0F, %al
    cmp $10, %al
    jb 2f
    add $('a' - 10), %al
    jmp 3f
2:  add $'0', %al
3:  call putc
    dec %ecx
    jnz 1b
    pop %ebx
    pop %ecx
    ret

.section .reset, "ax"
.code16
    ljmp $0xF000, $0x0000
"""

LINKER_SCRIPT = """
SECTIONS {
    . = 0x0000;
    .text : { *(.text) }
    . = 0xFFF0;
    .reset : { *(.reset) }
    . = 0x10000;
    .end : { BYTE(0x90); }
}
"""


def build_rom(tmpdir: str) -> str:
    asm_path = os.path.join(tmpdir, "smp_rom.S")
    obj_path = os.path.join(tmpdir, "smp_rom.o")
    ld_path = os.path.join(tmpdir, "smp_rom.ld")
    rom_path = os.path.join(tmpdir, "smp_rom.bin")
    with open(asm_path, "w") as f:
        f.write(ROM_ASM)
    with open(ld_path, "w") as f:
        f.write(LINKER_SCRIPT)
    subprocess.run(
        ["clang", "-target", "i386-none-elf", "-c", asm_path, "-o", obj_path],
        check=True,
    )
    subprocess.run(
        ["/opt/homebrew/bin/ld.lld", "--oformat=binary", "-T", ld_path, obj_path, "-o", rom_path],
        check=True,
    )
    with open(rom_path, "rb") as f:
        data = f.read()
    data = data[:65536].ljust(65536, b"\x00")
    with open(rom_path, "wb") as f:
        f.write(data)
    return rom_path


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="tdd_tcg_smp_") as tmpdir:
        rom_path = build_rom(tmpdir)
        cmd = [
            QEMU_BIN,
            "-M", "pc",
            "-m", "64",
            "-accel", "tcg,thread=multi",
            "-smp", "2",
            "-nodefaults",
            "-nographic",
            "-bios", rom_path,
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-chardev", "stdio,id=ser0",
            "-device", "isa-serial,chardev=ser0",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

    out_line = ""
    for line in res.stdout.splitlines():
        if line.strip().startswith("R="):
            out_line = line.strip()
            break

    if not out_line:
        print(f"FAIL: missing test summary line; rc={res.returncode} stdout={res.stdout!r} stderr={res.stderr!r}")
        return 1

    vals = {}
    for tok in out_line.split():
        k, v = tok.split("=")
        vals[k] = int(v, 16)

    rounds = vals["R"]
    first_saw_1 = vals["F1"]
    bsp_stale = vals["B"]
    ap_stale = vals["A"]
    total_stale = bsp_stale + ap_stale

    print(
        f"[MTTCG SMP TB race] rounds={rounds} first_call_raced_v1={first_saw_1} "
        f"bsp_post_barrier_stale={bsp_stale} ap_post_barrier_stale={ap_stale}"
    )

    if total_stale > 0:
        print(
            f"FAIL: {total_stale} stale TB executions persisted after SMP store+mfence+cpuid "
            f"(BSP={bsp_stale}, AP={ap_stale})!"
        )
        return 1

    print(f"PASS: 0 stale TB executions across {rounds} SMP concurrent-store/translate rounds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
