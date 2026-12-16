#!/usr/bin/env python3
"""Exercise the AppKit display wire and SVGA IRQs in a paused, diskless QEMU."""
from contextlib import ExitStack
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time

SOURCE = Path(__file__).resolve().parents[1]
QEMU = Path(os.environ.get("QEMU_BIN", SOURCE / "Build/qemu-win-appkit/qemu-system-x86_64"))
MESSAGE = struct.Struct("<IIQIIII")  # hw/display/apple-gfx-app-wire.h
MAGIC = 0x56494D31
HELLO, FRAME, ACK, GLYPH, VISIBILITY, ARM, TICK = 1, 2, 3, 5, 11, 14, 17
VSYNC = 0x100


def exercise(display, qtest):
    def send(op, width=0, height=0, stride=0, pulse=0, sequence=0):
        display.sendall(MESSAGE.pack(MAGIC, op, sequence, width, height, stride, pulse))

    def expect_arm(hz):
        while True:
            header = display.recv(MESSAGE.size, socket.MSG_WAITALL)
            magic, op, seq, w, h, _, _ = MESSAGE.unpack(header)
            assert magic == MAGIC
            if op == ARM:
                assert (w, h) == (bool(hz), hz), (w, h, hz)
                return
            if op == FRAME:
                send(ACK, sequence=seq)
            elif op == GLYPH and w and h:
                display.recv(w * h * 4, socket.MSG_WAITALL)

    with qtest.makefile("rb") as replies:
        def io(cmd):
            qtest.sendall((cmd + "\n").encode())
            reply = replies.readline().split()
            assert reply and reply[0] == b"OK", reply
            if len(reply) > 1:
                return int(reply[1], 0)

        def mask(bits):
            io("outl 0xc000 33")
            io(f"outl 0xc001 {bits:#x}")

        def irq():
            return bool(io("inl 0xc008") & VSYNC)

        def wait_irq(timeout=0.25):
            deadline = time.monotonic() + timeout
            while not irq():
                assert time.monotonic() < deadline, "missing HOST_VSYNC"
                time.sleep(0.001)
            io("outl 0xc008 0x100")

        # BAR0 and I/O enable for 00:04.0, then synchronize via register 85.
        for offset, value in [(0x10, 0xc001), (4, 1)]:
            io(f"outl 0xcf8 {0x80002000 + offset:#x}")
            io(f"outl 0xcfc {value:#x}")
        assert MESSAGE.unpack(display.recv(MESSAGE.size, socket.MSG_WAITALL))[:2] == (MAGIC, HELLO)
        send(VISIBILITY, 1, 1, 75)
        io("outl 0xc000 85")
        deadline = time.monotonic() + 1
        while io("inl 0xc001") != 75:
            assert time.monotonic() < deadline
            time.sleep(0.001)
        expect_arm(0)  # Initial refresh change while masked.
        mask(0x119)
        expect_arm(75)

        # No input or guest frames for longer than both the old hold and
        # the watchdog. Each simulated host VBlank must reach the IRQ port.
        for _ in range(45):
            time.sleep(1 / 75)
            send(TICK, 75, sequence=time.monotonic_ns())
            wait_irq()
        send(VISIBILITY, 1, 1, 120)
        expect_arm(120)
        for visible, focused, wake_input in [(1, 0, 0), (0, 1, 1), (0, 0, 0)]:
            send(VISIBILITY, visible, focused, 120, pulse=1)
            expect_arm(0)
            send(TICK, 120, sequence=time.monotonic_ns())
            time.sleep(0.04)
            assert not irq(), "background tick leaked through"
            if visible:
                time.sleep(1.1)
                assert not irq(), "unfocused watchdog or fast idle timer still running"
                wait_irq(1.5)  # 2 s DWM safety pulse
            send(VISIBILITY, 1, 1, 120, pulse=wake_input)
            expect_arm(120)
            if wake_input:
                wait_irq()  # Input arriving with the visibility change
            send(TICK, 120, sequence=time.monotonic_ns())
            wait_irq()

        # A stopped display source must hand off to the watchdog, even
        # without input. Masking must then stop both sources.
        wait_irq(1)
        mask(0x19)
        expect_arm(0)
        send(TICK, 120, sequence=time.monotonic_ns())
        time.sleep(0.04)
        assert not irq(), "masked VSync IRQ"
        mask(0x119)
        expect_arm(120)


def main():
    with tempfile.TemporaryDirectory(dir="/tmp") as directory, \
            socket.socket(socket.AF_UNIX) as app, socket.socket(socket.AF_UNIX) as test:
        for listener, name in [(app, "display"), (test, "qtest")]:
            listener.bind(f"{directory}/{name}")
            listener.listen(1)
            listener.settimeout(5)
        env = dict(os.environ, VIM_INSTALLER_DISPLAY_SOCKET=app.getsockname(),
                   VMVGA_HOST_VSYNC_IRQ="1", VIM_DISPLAY_EVENT_DRIVEN="1")
        env.pop("VMVGA_VSYNC_HZ", None)
        env.pop("VIM_SURFACE_SERVICE", None)
        args = [QEMU.resolve(), "-L", SOURCE / "vendor/qemu/pc-bios", "-machine", "q35",
                "-S", "-accel", "tcg", "-nodefaults", "-display", "none", "-monitor", "stdio",
                "-device", "vmware-svga,bus=pcie.0,addr=4,3d=off",
                "-qtest", f"unix:{test.getsockname()}", "-qtest-log", "/dev/null"]
        with ExitStack() as peers, subprocess.Popen(
                args, env=env, cwd=directory, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as child:
            try:
                qtest = peers.enter_context(test.accept()[0])
                display = peers.enter_context(app.accept()[0])
                qtest.settimeout(2)
                display.settimeout(2)
                exercise(display, qtest)
            finally:
                try:
                    child.communicate(b"quit\n", timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    raise
            assert child.returncode == 0
        print("PASS focused idle, refresh change, focus/visibility, watchdog and IRQ mask")


if __name__ == "__main__":
    main()
