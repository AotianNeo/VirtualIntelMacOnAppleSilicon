#!/usr/bin/env python3
"""
Red -> Green TDD test for commit a8185fe6:
e1000 Marvell 88E1000 PHY Specific Status Register (0x11) link bits (0x0408).

Boots a minimal 64KB bare-metal x86 ROM in headless QEMU with an e1000 NIC,
reads MDIC PHY register 0x11 (M88E1000_PHY_SPEC_STATUS) across:
  1. Initial link-up state   -> expects (PSSR & 0x0408) == 0x0408 (0xac08)
  2. QMP set_link(up=False)  -> expects (PSSR & 0x0408) == 0x0000 (0xa800)
  3. QMP set_link(up=True)   -> expects (PSSR & 0x0408) == 0x0408 (0xac08)
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
QEMU_BIN = os.environ.get(
    "QEMU_BIN",
    os.path.join(REPO_ROOT, "Source", "Build", "qemu-win-appkit", "qemu-system-x86_64"),
)

ROM_ASM = r"""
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

    /* Load GDT from 0xF0000 + gdt_desc */
    lgdtl %cs:gdt_desc

    /* Enter 32-bit protected mode */
    mov %cr0, %eax
    or $1, %eax
    mov %eax, %cr0
    ljmpl $0x08, $(0xF0000 + pm32_entry)

.align 8
gdt:
    .quad 0x0000000000000000
    .quad 0x00CF9A000000FFFF   /* 0x08: 32-bit flat code */
    .quad 0x00CF92000000FFFF   /* 0x10: 32-bit flat data */
gdt_desc:
    .word (3 * 8 - 1)
    .long (0xF0000 + gdt)

.code32
pm32_entry:
    mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    mov $0x00010000, %esp

    /* Initialize COM1 (0x3F8) 115200 8N1 */
    mov $0x3F9, %dx; mov $0x00, %al; out %al, %dx
    mov $0x3FB, %dx; mov $0x80, %al; out %al, %dx
    mov $0x3F8, %dx; mov $0x01, %al; out %al, %dx
    mov $0x3F9, %dx; mov $0x00, %al; out %al, %dx
    mov $0x3FB, %dx; mov $0x03, %al; out %al, %dx

    /* Find e1000 (vendor=0x8086, dev=0x100E) on PCI bus 0 */
    xor %ebx, %ebx             /* dev = 0..31 */
scan_pci:
    mov %ebx, %eax
    shl $11, %eax
    or $0x80000000, %eax
    mov $0xCF8, %dx
    out %eax, %dx
    mov $0xCFC, %dx
    in %dx, %eax
    cmp $0x100E8086, %eax
    je found_e1000
    inc %ebx
    cmp $32, %ebx
    jb scan_pci

    /* Not found: print ERR and exit */
    mov $'E', %al; call putc
    mov $'R', %al; call putc
    mov $'R', %al; call putc
    mov $'\n', %al; call putc
    mov $0xF4, %dx; mov $1, %al; out %al, %dx
    hlt

found_e1000:
    /* Program BAR0 (offset 0x10) = 0xFEBC0000 */
    mov %ebx, %eax
    shl $11, %eax
    or $0x80000010, %eax
    mov $0xCF8, %dx
    out %eax, %dx
    mov $0xCFC, %dx
    mov $0xFEBC0000, %eax
    out %eax, %dx

    /* Enable PCI Memory Space + Bus Master (offset 0x04 |= 0x06) */
    mov %ebx, %eax
    shl $11, %eax
    or $0x80000004, %eax
    mov $0xCF8, %dx
    out %eax, %dx
    mov $0xCFC, %dx
    in %dx, %eax
    or $0x0006, %eax
    out %eax, %dx

    /* Loop: read trigger byte from COM1:
     * 'r' -> read MDIC PHY 1 reg 0x11 (M88E1000_PHY_SPEC_STATUS), print "PSSR=XXXX\n"
     * 'q' -> exit cleanly via isa-debug-exit (0xF4)
     */
    mov $'R', %al; call putc
    mov $'D', %al; call putc
    mov $'Y', %al; call putc
    mov $'\n', %al; call putc

cmd_loop:
    call getc
    cmp $'q', %al
    je do_quit
    cmp $'r', %al
    jne cmd_loop

    /* MDIC at BAR0 + 0x20: OP_READ(0x08000000) | PHY=1(0x00200000) | REG=0x11(0x00110000) */
    mov $0xFEBC0020, %edi
    movl $0x08310000, (%edi)
    movl (%edi), %esi          /* result in ESI; low 16 bits = PSSR */

    mov $'P', %al; call putc
    mov $'S', %al; call putc
    mov $'S', %al; call putc
    mov $'R', %al; call putc
    mov $'=', %al; call putc
    mov %esi, %eax
    call puthex16
    mov $'\n', %al; call putc
    jmp cmd_loop

do_quit:
    mov $0xF4, %dx
    xor %al, %al
    out %al, %dx
1:  hlt
    jmp 1b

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

getc:
    push %edx
1:  mov $0x3FD, %dx
    in %dx, %al
    test $0x01, %al
    jz 1b
    mov $0x3F8, %dx
    in %dx, %al
    pop %edx
    ret

puthex16:
    push %ecx
    push %ebx
    mov %eax, %ebx
    mov $4, %ecx
1:  rol $4, %bx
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
    asm_path = os.path.join(tmpdir, "rom.S")
    obj_path = os.path.join(tmpdir, "rom.o")
    ld_path = os.path.join(tmpdir, "rom.ld")
    rom_path = os.path.join(tmpdir, "rom.bin")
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
    # Pad/trim to exact 65536 bytes
    data = data[:65536].ljust(65536, b"\x00")
    with open(rom_path, "wb") as f:
        f.write(data)
    return rom_path


def qmp_connect(sock_path: str, timeout: float = 5.0) -> socket.socket:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(sock_path):
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(5.0)
                s.connect(sock_path)
                # Read greeting
                buf = b""
                while b"\n" not in buf:
                    buf += s.recv(4096)
                s.sendall(b'{"execute":"qmp_capabilities"}\n')
                buf = b""
                while b"\n" not in buf:
                    buf += s.recv(4096)
                return s
            except OSError:
                pass
        time.sleep(0.05)
    raise RuntimeError(f"QMP socket {sock_path} not ready")


def qmp_cmd(sock: socket.socket, execute: str, arguments: dict | None = None) -> dict:
    msg = {"execute": execute}
    if arguments is not None:
        msg["arguments"] = arguments
    sock.sendall((json.dumps(msg) + "\n").encode())
    buf = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("QMP closed")
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            obj = json.loads(line.decode())
            if "return" in obj or "error" in obj:
                return obj


def read_line(proc: subprocess.Popen, timeout: float = 5.0) -> str:
    import select
    deadline = time.time() + timeout
    out = bytearray()
    fd = proc.stdout.fileno()
    while time.time() < deadline:
        r, _, _ = select.select([fd], [], [], max(0.05, deadline - time.time()))
        if r:
            ch = os.read(fd, 1)
            if not ch:
                break
            out.extend(ch)
            if ch == b"\n":
                return out.decode(errors="replace").strip()
    raise TimeoutError(f"Timed out waiting for serial line; got partial={out!r}")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="tdd_e1000_") as tmpdir:
        rom_path = build_rom(tmpdir)
        qmp_sock = os.path.join(tmpdir, "qmp.sock")
        cmd = [
            QEMU_BIN,
            "-M", "pc",
            "-m", "16",
            "-accel", "tcg",
            "-nodefaults",
            "-nographic",
            "-bios", rom_path,
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-chardev", "stdio,id=ser0",
            "-device", "isa-serial,chardev=ser0",
            "-netdev", "user,id=n0",
            "-device", "e1000,netdev=n0,id=nic0",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
        ]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        qmp = None
        try:
            qmp = qmp_connect(qmp_sock)
            rdy = read_line(proc)
            assert rdy == "RDY", f"Expected RDY, got {rdy!r}"

            def read_pssr() -> int:
                proc.stdin.write(b"r")
                proc.stdin.flush()
                line = read_line(proc)
                assert line.startswith("PSSR="), f"Unexpected line: {line!r}"
                return int(line.split("=")[1], 16)

            pssr_up = read_pssr()

            res_down = qmp_cmd(qmp, "set_link", {"name": "nic0", "up": False})
            assert "error" not in res_down, f"set_link down failed: {res_down}"
            pssr_down = read_pssr()

            res_up = qmp_cmd(qmp, "set_link", {"name": "nic0", "up": True})
            assert "error" not in res_up, f"set_link up failed: {res_up}"
            # Autoneg timer in e1000 is 500ms; wait 700ms so autoneg completes
            time.sleep(0.7)
            pssr_reup = read_pssr()

            proc.stdin.write(b"q")
            proc.stdin.flush()
            proc.wait(timeout=5)
        finally:
            if qmp is not None:
                qmp.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    print(
        f"e1000 M88E1000_PHY_SPEC_STATUS: "
        f"init_up=0x{pssr_up:04x} (link_bits=0x{pssr_up & 0x0408:04x}), "
        f"link_down=0x{pssr_down:04x} (link_bits=0x{pssr_down & 0x0408:04x}), "
        f"link_reup=0x{pssr_reup:04x} (link_bits=0x{pssr_reup & 0x0408:04x})"
    )

    failures = []
    if (pssr_up & 0x0408) != 0x0408:
        failures.append(f"init link-up PSSR=0x{pssr_up:04x} missing 0x0408 link bits")
    if (pssr_down & 0x0408) != 0x0000:
        failures.append(f"link-down PSSR=0x{pssr_down:04x} did not clear 0x0408 link bits")
    if (pssr_reup & 0x0408) != 0x0408:
        failures.append(f"link-reup PSSR=0x{pssr_reup:04x} missing 0x0408 link bits")

    if failures:
        for f in failures:
            print(f"FAIL: {f}")
        return 1

    print("PASS: e1000 M88E1000_PHY_SPEC_STATUS 0x0408 bits maintained on init/down/up")
    return 0


if __name__ == "__main__":
    sys.exit(main())
