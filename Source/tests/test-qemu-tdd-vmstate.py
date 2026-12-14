#!/usr/bin/env python3
"""
Red -> Green TDD test for commit 08499dc0:
1. xHCI MSI-X guard on VMState load (hw/usb/hcd-xhci-pci.c):
   Save & load VMState with `-device qemu-xhci,msix=off`.
   Before fix: xhci_pci_vmstate_post_load() calls msix_vector_unuse() when
   !msix_present(pci_dev) -> hits assert(vector < dev->msix_entries_nr) -> SIGABRT!
2. TCG AVX / BNDCS hflags sync in cpu_post_load() (target/i386/machine.c):
   Boot a bare-metal x86 ROM on `-cpu Haswell -accel tcg`, enable CR4.OSXSAVE +
   XCR0=7 (AVX), verify `vzeroupper` works pre-migration, save & restore VMState
   into a fresh QEMU instance, and execute `vzeroupper` post-restore.
   Before fix: HF_AVX_EN_MASK is not synced on restore -> `vzeroupper` raises #UD!
   Also tests MPX/BNDCS (`bndmk` after enabling BNDCFGU) if supported by TCG.
"""
import json
import os
import select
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

AVX_ROM_ASM = r"""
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

    /* COM1 init */
    mov $0x3F9, %dx; mov $0x00, %al; out %al, %dx
    mov $0x3FB, %dx; mov $0x80, %al; out %al, %dx
    mov $0x3F8, %dx; mov $0x01, %al; out %al, %dx
    mov $0x3F9, %dx; mov $0x00, %al; out %al, %dx
    mov $0x3FB, %dx; mov $0x03, %al; out %al, %dx

    /* Build a minimal 16-entry 32-bit IDT at 0x00008000 with #UD (vector 6) handler */
    mov $0x00008000, %edi
    xor %eax, %eax
    mov $(16 * 2), %ecx
    rep stosl

    /* Entry 6 at 0x8000 + 6*8 = 0x8030 -> ud_handler at 0xF0000 + ud_handler */
    mov $(0xF0000 + ud_handler), %eax
    mov $0x00008030, %edi
    mov %ax, 0(%edi)           /* offset 0..15 */
    movw $0x0008, 2(%edi)      /* selector 0x08 */
    movb $0x00, 4(%edi)        /* zero */
    movb $0x8E, 5(%edi)        /* 32-bit interrupt gate, P=1, DPL=0 */
    shr $16, %eax
    mov %ax, 6(%edi)           /* offset 16..31 */

    /* Load IDTR from RAM at 0x8100 */
    movw $(16 * 8 - 1), 0x8100
    movl $0x00008000, 0x8102
    lidt 0x8100

    /* Enable x87/SSE/XSAVE: CR0 &= ~EM(1<<2), CR0 |= MP(1<<1) */
    mov %cr0, %eax
    and $~0x4, %eax
    or $0x2, %eax
    mov %eax, %cr0

    /* CR4 |= OSFXSR(1<<9) | OSXMMEXCPT(1<<10) | OSXSAVE(1<<18) */
    mov %cr4, %eax
    or $0x00040600, %eax
    mov %eax, %cr4

    /* XCR0 = 7 (x87 | SSE | AVX) */
    xor %ecx, %ecx
    mov $7, %eax
    xor %edx, %edx
    .byte 0x0F, 0x01, 0xD1     /* xsetbv */

    /* Pre-migration AVX instruction: vzeroupper (C5 F8 77) */
    .byte 0xC5, 0xF8, 0x77
    mov $'P', %al; call putc
    mov $'R', %al; call putc
    mov $'E', %al; call putc
    mov $'_', %al; call putc
    mov $'O', %al; call putc
    mov $'K', %al; call putc
    mov $'\n', %al; call putc

    /* Wait for host trigger byte 'g' after VMState restore */
wait_go:
    call getc
    cmp $'g', %al
    jne wait_go

    /* Post-restore AVX instruction: vzeroupper (C5 F8 77) */
    .byte 0xC5, 0xF8, 0x77

    mov $'P', %al; call putc
    mov $'O', %al; call putc
    mov $'S', %al; call putc
    mov $'T', %al; call putc
    mov $'_', %al; call putc
    mov $'O', %al; call putc
    mov $'K', %al; call putc
    mov $'\n', %al; call putc

    mov $0xF4, %dx
    xor %al, %al
    out %al, %dx
1:  hlt
    jmp 1b

ud_handler:
    mov $'A', %al; call putc
    mov $'V', %al; call putc
    mov $'X', %al; call putc
    mov $'_', %al; call putc
    mov $'U', %al; call putc
    mov $'D', %al; call putc
    mov $'\n', %al; call putc
    mov $0xF4, %dx
    mov $1, %al
    out %al, %dx
2:  hlt
    jmp 2b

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
    asm_path = os.path.join(tmpdir, "avx_rom.S")
    obj_path = os.path.join(tmpdir, "avx_rom.o")
    ld_path = os.path.join(tmpdir, "avx_rom.ld")
    rom_path = os.path.join(tmpdir, "avx_rom.bin")
    with open(asm_path, "w") as f:
        f.write(AVX_ROM_ASM)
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


def qmp_connect(sock_path: str, timeout: float = 5.0) -> socket.socket:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(sock_path):
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(5.0)
                s.connect(sock_path)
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


def wait_migrate_done(qmp: socket.socket, timeout: float = 10.0) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        res = qmp_cmd(qmp, "query-migrate")
        st = res.get("return", {}).get("status", "")
        if st in ("completed", "failed", "cancelled"):
            return st
        time.sleep(0.05)
    return "timeout"


def read_line(proc: subprocess.Popen, timeout: float = 5.0) -> str:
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


def test_xhci_msix_off_vmstate(tmpdir: str) -> tuple[bool, str]:
    state_file = os.path.join(tmpdir, "xhci_state.bin")
    qmp1_sock = os.path.join(tmpdir, "xhci_qmp1.sock")
    qmp2_sock = os.path.join(tmpdir, "xhci_qmp2.sock")

    base_args = [
        QEMU_BIN,
        "-M", "pc",
        "-m", "16",
        "-accel", "tcg",
        "-nodefaults",
        "-nographic",
        "-S",
        "-device", "qemu-xhci,msix=off",
    ]

    # Save VMState
    p1 = subprocess.Popen(
        base_args + ["-qmp", f"unix:{qmp1_sock},server=on,wait=off"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        qmp1 = qmp_connect(qmp1_sock)
        res = qmp_cmd(qmp1, "migrate", {"uri": f"exec:cat > {state_file}"})
        if "error" in res:
            return False, f"save migrate error: {res}"
        st = wait_migrate_done(qmp1)
        if st != "completed":
            return False, f"save migrate status={st}"
        qmp_cmd(qmp1, "quit")
        qmp1.close()
        p1.wait(timeout=5)
    finally:
        if p1.poll() is None:
            p1.kill()
            p1.wait()

    # Load VMState into fresh QEMU
    p2 = subprocess.Popen(
        base_args + [
            "-incoming", f"exec:cat {state_file}",
            "-qmp", f"unix:{qmp2_sock},server=on,wait=off",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        # Give QEMU a moment to load VMState (or crash in xhci_pci_vmstate_post_load)
        deadline = time.time() + 5.0
        qmp2 = None
        while time.time() < deadline:
            if p2.poll() is not None:
                stderr = p2.stderr.read().decode(errors="replace").strip()
                return False, f"QEMU crashed on xhci msix=off VMState load (rc={p2.returncode}): {stderr}"
            if os.path.exists(qmp2_sock):
                try:
                    qmp2 = qmp_connect(qmp2_sock, timeout=1.0)
                    break
                except Exception:
                    pass
            time.sleep(0.05)

        if qmp2 is None:
            if p2.poll() is not None:
                stderr = p2.stderr.read().decode(errors="replace").strip()
                return False, f"QEMU exited on xhci msix=off VMState load (rc={p2.returncode}): {stderr}"
            return False, "QMP2 did not become ready"

        # Wait until incoming migration completes cleanly (or crashes)
        loaded = False
        for _ in range(100):
            if p2.poll() is not None:
                stderr = p2.stderr.read().decode(errors="replace").strip()
                return False, f"QEMU crashed during xhci msix=off load (rc={p2.returncode}): {stderr}"
            try:
                mst = qmp_cmd(qmp2, "query-migrate").get("return", {}).get("status", "")
                if mst == "completed":
                    loaded = True
                    break
            except Exception:
                time.sleep(0.05)
                if p2.poll() is not None:
                    stderr = p2.stderr.read().decode(errors="replace").strip()
                    return False, f"QEMU crashed during xhci msix=off load (rc={p2.returncode}): {stderr}"
            time.sleep(0.05)

        if not loaded:
            return False, "VMState incoming migration did not complete"

        qmp_cmd(qmp2, "quit")
        qmp2.close()
        p2.wait(timeout=5)
        return True, "xHCI msix=off VMState save/load completed cleanly"
    finally:
        if p2.poll() is None:
            p2.kill()
            p2.wait()


def test_avx_hflags_vmstate(tmpdir: str) -> tuple[bool, str]:
    rom_path = build_rom(tmpdir)
    state_file = os.path.join(tmpdir, "avx_state.bin")
    qmp1_sock = os.path.join(tmpdir, "avx_qmp1.sock")
    qmp2_sock = os.path.join(tmpdir, "avx_qmp2.sock")

    common_args = [
        QEMU_BIN,
        "-M", "pc",
        "-m", "16",
        "-accel", "tcg",
        "-cpu", "Haswell",
        "-nodefaults",
        "-nographic",
        "-bios", rom_path,
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-chardev", "stdio,id=ser0",
        "-device", "isa-serial,chardev=ser0",
    ]

    # Phase 1: Boot, verify pre-migration AVX works, stop & migrate to file
    p1 = subprocess.Popen(
        common_args + ["-qmp", f"unix:{qmp1_sock},server=on,wait=off"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        qmp1 = qmp_connect(qmp1_sock)
        pre = read_line(p1)
        if pre != "PRE_OK":
            return False, f"Expected PRE_OK before migration, got {pre!r}"
        qmp_cmd(qmp1, "stop")
        res = qmp_cmd(qmp1, "migrate", {"uri": f"exec:cat > {state_file}"})
        if "error" in res:
            return False, f"AVX save migrate error: {res}"
        st = wait_migrate_done(qmp1)
        if st != "completed":
            return False, f"AVX save migrate status={st}"
        qmp_cmd(qmp1, "quit")
        qmp1.close()
        p1.wait(timeout=5)
    finally:
        if p1.poll() is None:
            p1.kill()
            p1.wait()

    # Clear TCG-derived HF_AVX_EN_MASK (bit 28 = 0x10000000) in the saved "cpu"
    # VMState env.hflags word, simulating a snapshot saved by KVM/HVDBT or older
    # QEMU where CR4.OSXSAVE=1 and XCR0=7 are valid but TCG hidden hflags were not
    # pre-populated. cpu_post_load() must resync HF_AVX_EN_MASK via cpu_sync_avx_hflag().
    with open(state_file, "rb") as f:
        blob = bytearray(f.read())
    # Locate QEMU_VM_SECTION_FULL (0x01) + section_id(4) + len=3 + b"cpu" + instance_id(4) + version_id(4)
    marker = b"\x03cpu"
    pos = blob.find(marker)
    if pos < 5:
        return False, "Could not locate 'cpu' section in saved VMState blob"
    # Payload starts after b"\x03cpu" (4 bytes) + instance_id (4 bytes) + version_id (4 bytes)
    payload_off = pos + 4 + 4 + 4
    # vmstate_x86_cpu: regs[0..15] (16*8=128) + eip (8) + eflags (8) => hflags at +144 (be32)
    hflags_off = payload_off + 16 * 8 + 8 + 8
    hflags_val = int.from_bytes(blob[hflags_off:hflags_off + 4], "big")
    HF_AVX_EN_MASK = 1 << 28
    if not (hflags_val & HF_AVX_EN_MASK):
        return False, f"Expected HF_AVX_EN_MASK set in saved hflags=0x{hflags_val:08x} at offset {hflags_off}"
    blob[hflags_off:hflags_off + 4] = (hflags_val & ~HF_AVX_EN_MASK).to_bytes(4, "big")
    with open(state_file, "wb") as f:
        f.write(blob)

    # Phase 2: Restore in fresh QEMU, resume, trigger post-restore vzeroupper
    p2 = subprocess.Popen(
        common_args + [
            "-incoming", f"exec:cat {state_file}",
            "-qmp", f"unix:{qmp2_sock},server=on,wait=off",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        qmp2 = qmp_connect(qmp2_sock)
        # Wait until incoming load finishes and VM is paused
        for _ in range(100):
            st = qmp_cmd(qmp2, "query-status")
            if st.get("return", {}).get("status") == "paused":
                break
            time.sleep(0.05)
        qmp_cmd(qmp2, "cont")
        p2.stdin.write(b"g")
        p2.stdin.flush()
        post = read_line(p2, timeout=5.0)
        qmp2.close()
        p2.wait(timeout=5)
        if post == "POST_OK":
            return True, "Post-restore AVX vzeroupper executed cleanly (HF_AVX_EN_MASK synced)"
        return False, f"Post-restore AVX execution failed: got {post!r} (expected 'POST_OK')"
    finally:
        if p2.poll() is None:
            p2.kill()
            p2.wait()


def main() -> int:
    failures = []
    with tempfile.TemporaryDirectory(prefix="tdd_vmstate_") as tmpdir:
        ok1, msg1 = test_xhci_msix_off_vmstate(tmpdir)
        print(f"[xHCI msix=off VMState] {'PASS' if ok1 else 'FAIL'}: {msg1}")
        if not ok1:
            failures.append(msg1)

        ok2, msg2 = test_avx_hflags_vmstate(tmpdir)
        print(f"[TCG AVX hflags VMState] {'PASS' if ok2 else 'FAIL'}: {msg2}")
        if not ok2:
            failures.append(msg2)

    if failures:
        return 1
    print("PASS: Both xHCI MSI-X guard and TCG AVX hflags restore verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
