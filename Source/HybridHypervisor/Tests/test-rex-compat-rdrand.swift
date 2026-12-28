// Real Apple Silicon HVF regression test for multiple/redundant REX prefixes,
// legacy-prefix-after-REX cancellation, REX-before-VEX #UD, and 32-bit compatibility RDRAND.
import CEngine
import Engine
import Foundation

final class HvfRexCompatRdrandTest {
    nonisolated(unsafe) static var current: HvfRexCompatRdrandTest?
    let ramBytes: UInt64 = 16 << 20
    var ram: UnsafeMutableRawPointer!
    var engineHandle: OpaquePointer?
    var exitCode: UInt32 = 255

    let pml4GPA: UInt64      = 0x1000
    let pdptGPA: UInt64      = 0x2000
    let pdGPA: UInt64        = 0x3000
    let gdtGPA: UInt64       = 0x4000
    let idtGPA: UInt64       = 0x5000
    let dataGPA: UInt64      = 0x6000
    let code64GPA: UInt64    = 0x7000
    let compat32GPA: UInt64  = 0x8000
    let udHandlerGPA: UInt64 = 0x9000
    let resume64GPA: UInt64  = 0xA000
    let stackTop: UInt64     = 0xD000

    func ptr(_ gpa: UInt64) -> UnsafeMutableRawPointer { ram + Int(gpa) }
    func loadU32(_ gpa: UInt64) -> UInt32 { ptr(gpa).load(as: UInt32.self) }
    func loadU64(_ gpa: UInt64) -> UInt64 { ptr(gpa).load(as: UInt64.self) }
    func storeU64(_ gpa: UInt64, _ v: UInt64) { ptr(gpa).storeBytes(of: v, as: UInt64.self) }

    func u16LE(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF)] }
    func u32LE(_ v: UInt32) -> [UInt8] {
        [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 24) & 0xFF)]
    }
    func u64LE(_ v: UInt64) -> [UInt8] { (0..<8).map { UInt8((v >> ($0 * 8)) & 0xFF) } }

    func writeBytes(_ gpa: UInt64, _ bytes: [UInt8]) {
        bytes.withUnsafeBytes { buf in _ = memcpy(ptr(gpa), buf.baseAddress!, buf.count) }
    }

    func installIdtGate(vector: Int, handler: UInt64) {
        let off = idtGPA + UInt64(vector * 16)
        let lo = (handler & 0xFFFF)
               | (UInt64(0x08) << 16)
               | (UInt64(0x8E) << 40)
               | (((handler >> 16) & 0xFFFF) << 48)
        storeU64(off, lo)
        storeU64(off + 8, handler >> 32)
    }

    func setupMemory() {
        var mem: UnsafeMutableRawPointer?
        precondition(posix_memalign(&mem, 16384, Int(ramBytes)) == 0 && mem != nil)
        ram = mem!
        memset(ram, 0, Int(ramBytes))

        storeU64(pml4GPA, pdptGPA | 0x3)
        storeU64(pdptGPA, pdGPA | 0x3)
        for i in 0..<8 {
            storeU64(pdGPA + UInt64(i * 8), UInt64(i << 21) | 0x83)
        }

        storeU64(gdtGPA + 0x00, 0)
        storeU64(gdtGPA + 0x08, 0x00AF_9A00_0000_FFFF)
        storeU64(gdtGPA + 0x10, 0x00CF_9200_0000_FFFF)
        storeU64(gdtGPA + 0x18, 0x00CF_9A00_0000_FFFF)

        installIdtGate(vector: 6, handler: udHandlerGPA)
        var udh: [UInt8] = []
        udh += [0x50]
        udh += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xF0))
        udh += [0x48, 0x8B, 0x44, 0x24, 0x08]
        udh += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xF8))
        udh += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xE8))
        udh += [0x48, 0x89, 0x44, 0x24, 0x08]
        udh += [0x58, 0x48, 0xCF]
        writeBytes(udHandlerGPA, udh)

        var c: [UInt8] = []

        // T1: 48 41 FF E2 (jmp r10)
        let t1Ph = c.count
        c += [0x4C, 0x8D, 0x15, 0, 0, 0, 0]
        c += [0x48, 0x41, 0xFF, 0xE2]
        c += [0xFA, 0xF4]
        let t1Disp = Int32(c.count - (t1Ph + 7))
        for i in 0..<4 { c[t1Ph + 3 + i] = u32LE(UInt32(bitPattern: t1Disp))[i] }
        c += [0x48, 0xB8] + u64LE(0x1111_2222_3333_4444)
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x00))

        // T2: 48 41 FF E1 (jmp r9)
        let t2Ph = c.count
        c += [0x4C, 0x8D, 0x0D, 0, 0, 0, 0]
        c += [0x48, 0x41, 0xFF, 0xE1]
        c += [0xFA, 0xF4]
        let t2Disp = Int32(c.count - (t2Ph + 7))
        for i in 0..<4 { c[t2Ph + 3 + i] = u32LE(UInt32(bitPattern: t2Disp))[i] }
        c += [0x48, 0xB8] + u64LE(0x5555_6666_7777_8888)
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x08))

        // T3: 48 41 89 C0 -> mov r8d, eax
        c += [0x49, 0xB8] + u64LE(0xAAAA_BBBB_CCCC_DDDD)
        c += [0x48, 0xB8] + u64LE(0x1234_5678_9ABC_DEF0)
        c += [0x48, 0x41, 0x89, 0xC0]
        c += [0x4C, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x10))

        // T4: 41 48 89 D8 -> mov rax, rbx
        c += [0x48, 0xB8] + u64LE(0xFFFF_FFFF_0000_0000)
        c += [0x48, 0xBB] + u64LE(0xDEAD_BEEF_CAFE_BABE)
        c += [0x41, 0x48, 0x89, 0xD8]
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x18))

        // T5: 48 40 88 E0 -> mov al, spl
        c += [0x48, 0xB8] + u64LE(0x1122_3344_5566_7788)
        c += [0x48, 0x40, 0x88, 0xE0]
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x20))

        // T6: 48 2E 89 D8 -> legacy 2E cancels REX.W
        c += [0x48, 0xB8] + u64LE(0xFFFF_FFFF_1111_1111)
        c += [0x48, 0xBB] + u64LE(0xAAAA_BBBB_1234_5678)
        c += [0x48, 0x2E, 0x89, 0xD8]
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x28))

        // T7: 41 2E 89 D8 -> legacy 2E cancels REX.B
        c += [0x49, 0xB8] + u64LE(0x9999_8888_7777_6666)
        c += [0x41, 0x2E, 0x89, 0xD8]
        c += [0x4C, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x30))

        // T8: 40 66 89 D8 -> legacy 66 cancels REX
        c += [0x48, 0xB8] + u64LE(0xFEDC_BA98_7654_0000)
        c += [0x48, 0xBB] + u64LE(0x1111_2222_3333_4321)
        c += [0x40, 0x66, 0x89, 0xD8]
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x38))

        // T9: 40 2E 88 E0 -> legacy 2E cancels has_rex -> mov al, ah
        c += [0x48, 0xB8] + u64LE(0x1122_3344_5566_7788)
        c += [0x40, 0x2E, 0x88, 0xE0]
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x40))

        // T10: 5x REX + call r10
        let t10Lea = c.count
        c += [0x4C, 0x8D, 0x15, 0, 0, 0, 0]
        c += [0x48, 0x48, 0x48, 0x48, 0x49, 0xFF, 0xD2]
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x48))
        let t10Skip = c.count
        c += [0xEB, 0]
        let t10Disp = Int32(c.count - (t10Lea + 7))
        for i in 0..<4 { c[t10Lea + 3 + i] = u32LE(UInt32(bitPattern: t10Disp))[i] }
        c += [0x48, 0xB8] + u64LE(0xCAFE_0001_BEEF_0002)
        c += [0xC3]
        c[t10Skip + 1] = UInt8(c.count - (t10Skip + 2))

        // T11..T14: REX before VEX MUST raise #UD
        let udProbes: [([UInt8], UInt64)] = [
            ([0x40, 0xC5, 0xF8, 0x77],             dataGPA + 0x50),
            ([0x48, 0x41, 0xC5, 0xF8, 0x77],       dataGPA + 0x58),
            ([0x40, 0x2E, 0xC5, 0xF8, 0x77],       dataGPA + 0x60),
            ([0x40, 0xC4, 0xE2, 0x7D, 0x58, 0xC0], dataGPA + 0x68),
        ]
        for (probe, dst) in udProbes {
            let leaPos = c.count
            c += [0x48, 0x8D, 0x05, 0, 0, 0, 0]
            c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xE8))
            c += probe
            let d = Int32(c.count - (leaPos + 7))
            for i in 0..<4 { c[leaPos + 3 + i] = u32LE(UInt32(bitPattern: d))[i] }
            c += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xF0))
            c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dst))
        }

        c += [0x6A, 0x10, 0x68] + u32LE(UInt32(stackTop - 0x100))
        c += [0x6A, 0x02, 0x6A, 0x18, 0x68] + u32LE(UInt32(compat32GPA))
        c += [0x48, 0xCF]
        writeBytes(code64GPA, c)

        // T15: 32-bit compatibility mode RDRAND
        var c32: [UInt8] = []
        let badFlags: UInt32 = 0x08D4
        let arithMask: UInt32 = 0x08D5

        c32 += [0x68] + u32LE(badFlags | 2) + [0x9D]
        c32 += [0xBE] + u32LE(0xDEAD_BEEF) + [0x0F, 0xC7, 0xF6]
        c32 += [0x9C, 0x58, 0x25] + u32LE(arithMask)
        c32 += [0x89, 0x35] + u32LE(UInt32(dataGPA + 0x70))
        c32 += [0xA3] + u32LE(UInt32(dataGPA + 0x74))

        c32 += [0x68] + u32LE(badFlags | 2) + [0x9D]
        c32 += [0xBA] + u32LE(0xCAFE_BABE) + [0x0F, 0xC7, 0xF2]
        c32 += [0x9C, 0x58, 0x25] + u32LE(arithMask)
        c32 += [0x89, 0x15] + u32LE(UInt32(dataGPA + 0x78))
        c32 += [0xA3] + u32LE(UInt32(dataGPA + 0x7C))

        c32 += [0x68] + u32LE(badFlags | 2) + [0x9D]
        c32 += [0xBE] + u32LE(0xA55A_0000) + [0x66, 0x0F, 0xC7, 0xF6]
        c32 += [0x9C, 0x58, 0x25] + u32LE(arithMask)
        c32 += [0x89, 0x35] + u32LE(UInt32(dataGPA + 0x80))
        c32 += [0xA3] + u32LE(UInt32(dataGPA + 0x84))

        c32 += [0x31, 0xDB, 0xBF] + u32LE(0xFFFF_FFFF) + [0x31, 0xED, 0xB9] + u32LE(80)
        let loopTop = c32.count
        c32 += [0x0F, 0xC7, 0xF6, 0x9C, 0x58, 0x25] + u32LE(arithMask)
        c32 += [0x83, 0xF8, 0x01, 0x74, 0x01, 0x45]
        c32 += [0x09, 0xF3, 0x21, 0xF7, 0x49]
        c32 += [0x75, UInt8(bitPattern: Int8(loopTop - (c32.count + 2)))]
        c32 += [0x89, 0x1D] + u32LE(UInt32(dataGPA + 0x88))
        c32 += [0x89, 0x3D] + u32LE(UInt32(dataGPA + 0x8C))
        c32 += [0x89, 0x2D] + u32LE(UInt32(dataGPA + 0x90))

        c32 += [0xEA] + u32LE(UInt32(resume64GPA)) + u16LE(0x0008)
        writeBytes(compat32GPA, c32)

        var r64: [UInt8] = []
        r64 += [0x48, 0xB8] + u64LE(0x00C0_FFEE_2026_1222)
        r64 += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x98))
        r64 += [0xB0, 0x00, 0xE6, 0xF4]
        writeBytes(resume64GPA, r64)
    }

    func run() -> Int32 {
        HvfRexCompatRdrandTest.current = self
        setupMemory()
        var cfg = EngineConfig(
            ram_bytes: ramBytes,
            ram_host: ram,
            kernel_model: true,
            precise_flags: true,
            tso: true,
            tzcnt_lzcnt: true,
            ram_below_4g: 0,
            hybrid: false,
            x87_mode: 0)
        var ops = EngineMachineOps(
            opaque: nil,
            mmio_read: { _, _, _ in 0 },
            mmio_write: { _, _, _, _ in },
            port_read: { _, _, _ in 0 },
            port_write: { _, port, size, val in
                guard let t = HvfRexCompatRdrandTest.current else { return }
                if port == 0xF4 {
                    t.exitCode = size == 1 ? (val & 0xFF) : val
                    if let h = t.engineHandle { engine_request_exit(h) }
                }
            },
            read_msr: { _, _, _ in false },
            write_msr: { _, _, _ in false },
            cpuid: { _, _, _, out in
                guard let out else { return }
                out[0] = 0; out[1] = 0; out[2] = 0; out[3] = 0
            },
            acknowledge_interrupt: { _ in -1 },
            has_interrupt_waiting: { _ in false },
            wait_for_interrupt: { _, _ in false },
            apic_eoi: { _, _ in },
            apic_icr: { _, _ in },
            apic_tpr: nil,
            vmport: nil,
            apic_fast_ipi_wake: nil,
            qos_sample: nil,
            poll_and_ack_interrupt: nil,
            cpuid_ex: nil)

        guard let h = engine_create(&cfg, &ops) else {
            fputs("FAIL: engine_create returned nil\n", stderr)
            return 1
        }
        engineHandle = h
        defer {
            engine_destroy(h)
            free(ram)
        }

        var st = EngineX86State()
        st.rip = code64GPA
        st.gpr.4 = stackTop
        st.cr0 = 0x8001_0033
        st.cr3 = pml4GPA
        st.cr4 = 0x40620
        st.xcr0 = 7
        st.efer = 0xD01
        st.rflags = 2
        st.gdt_base = gdtGPA
        st.gdt_limit = 0x1F
        st.idt_base = idtGPA
        st.idt_limit = 0xFF
        st.sel.1 = 0x08
        st.sel.2 = 0x10
        st.mxcsr = 0x1F80
        st.fcw = 0x37F
        engine_set_state(h, &st)

        let res = CEngine.engine_run(h)
        var after = EngineX86State()
        engine_get_state(h, &after)

        guard res == ENGINE_RUN_EXIT && exitCode == 0 else {
            let errTxt = engine_error_text(h).map { String(cString: $0) } ?? "<none>"
            fputs(String(format: "FAIL: stop res=%u exit=%u err=%@ rip=0x%llx ud=%llu last_ud=0x%llx\n",
                         res.rawValue, exitCode, errTxt, after.rip, loadU64(dataGPA + 0xF0), loadU64(dataGPA + 0xF8)), stderr)
            return 2
        }

        func checkU64(_ name: String, _ off: UInt64, _ want: UInt64) -> Bool {
            let got = loadU64(dataGPA + off)
            if got != want {
                fputs(String(format: "FAIL %@: got=0x%016llx want=0x%016llx\n", name, got, want), stderr)
                return false
            }
            return true
        }
        func checkU32(_ name: String, _ off: UInt64, _ want: UInt32) -> Bool {
            let got = loadU32(dataGPA + off)
            if got != want {
                fputs(String(format: "FAIL %@: got=0x%08x want=0x%08x\n", name, got, want), stderr)
                return false
            }
            return true
        }

        var ok = true
        ok = checkU64("T1 48 41 FF E2", 0x00, 0x1111_2222_3333_4444) && ok
        ok = checkU64("T2 48 41 FF E1", 0x08, 0x5555_6666_7777_8888) && ok
        ok = checkU64("T3 48 41 89 C0", 0x10, 0x0000_0000_9ABC_DEF0) && ok
        ok = checkU64("T4 41 48 89 D8", 0x18, 0xDEAD_BEEF_CAFE_BABE) && ok
        ok = checkU64("T5 48 40 88 E0", 0x20, 0x1122_3344_5566_7700) && ok
        ok = checkU64("T6 48 2E 89 D8", 0x28, 0x0000_0000_1234_5678) && ok
        ok = checkU64("T7 41 2E 89 D8", 0x30, 0x9999_8888_7777_6666) && ok
        ok = checkU64("T8 40 66 89 D8", 0x38, 0xFEDC_BA98_7654_4321) && ok
        ok = checkU64("T9 40 2E 88 E0", 0x40, 0x1122_3344_5566_7777) && ok
        ok = checkU64("T10 5x REX call r10", 0x48, 0xCAFE_0001_BEEF_0002) && ok
        ok = checkU64("T11 REX+VEX #UD", 0x50, 1) && ok
        ok = checkU64("T12 2xREX+VEX #UD", 0x58, 2) && ok
        ok = checkU64("T13 REX+2E+VEX #UD", 0x60, 3) && ok
        ok = checkU64("T14 REX+VEX3 #UD", 0x68, 4) && ok
        ok = checkU32("T15a compat32 rdrand esi flags", 0x74, 1) && ok
        ok = checkU32("T15b compat32 rdrand edx flags", 0x7C, 1) && ok
        ok = checkU32("T15c compat32 rdrand si flags",  0x84, 1) && ok
        let siVal = loadU32(dataGPA + 0x80)
        if (siVal >> 16) != 0xA55A {
            fputs(String(format: "FAIL T15c si high16 clobbered: got=0x%08x\n", siVal), stderr)
            ok = false
        }
        let orAcc = loadU32(dataGPA + 0x88)
        let andAcc = loadU32(dataGPA + 0x8C)
        let flagErrs = loadU32(dataGPA + 0x90)
        if flagErrs != 0 || orAcc == 0 || orAcc == andAcc {
            fputs(String(format: "FAIL T15d 80x rdrand: or=0x%08x and=0x%08x flagErrs=%u\n", orAcc, andAcc, flagErrs), stderr)
            ok = false
        }
        ok = checkU64("T15e return to 64-bit", 0x98, 0x00C0_FFEE_2026_1222) && ok
        guard ok else { return 3 }

        print(String(format: "PASS test-rex-compat-rdrand (15/15 checks, ud=%llu, or=0x%08x and=0x%08x)",
                     loadU64(dataGPA + 0xF0), orAcc, andAcc))
        return 0
    }
}

exit(HvfRexCompatRdrandTest().run())
