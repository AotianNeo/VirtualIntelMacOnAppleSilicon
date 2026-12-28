// Real Apple Silicon HVF regression test for direct EL1 delivery of architectural UD2 (0F 0B)
// in hybrid mode, while preserving ENGINE_RUN_FALLBACK (FB_UD) for non-UD2 BADUD / >15B / LOCK forms.
import CEngine
import Engine
import Foundation

final class HvfUd2El1DeliveryTest {
    nonisolated(unsafe) static var current: HvfUd2El1DeliveryTest?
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
    let probesGPA: UInt64    = 0xB000
    let stackTop: UInt64     = 0xD000

    var expectedRips: [String: UInt64] = [:]
    var probeRips: [(String, UInt64)] = []

    func ptr(_ gpa: UInt64) -> UnsafeMutableRawPointer { ram + Int(gpa) }
    func loadU64(_ gpa: UInt64) -> UInt64 { ptr(gpa).load(as: UInt64.self) }
    func storeU64(_ gpa: UInt64, _ v: UInt64) { ptr(gpa).storeBytes(of: v, as: UInt64.self) }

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
        udh += [0x48, 0x8B, 0x44, 0x24, 0x10]
        udh += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xE0))
        udh += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xE8))
        udh += [0x48, 0x89, 0x44, 0x24, 0x08]
        udh += [0x58, 0x48, 0xCF]
        writeBytes(udHandlerGPA, udh)

        var c: [UInt8] = []
        func emitUd2Case(_ name: String, bytes: [UInt8], outBase: UInt64) {
            let resumePlaceholder = c.count + 2
            c += [0x48, 0xB8] + u64LE(0)
            c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xE8))
            expectedRips[name] = code64GPA + UInt64(c.count)
            c += bytes
            let resumeRip = code64GPA + UInt64(c.count)
            for k in 0..<8 { c[resumePlaceholder + k] = UInt8((resumeRip >> (k * 8)) & 0xFF) }
            c += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xF0))
            c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + outBase))
            c += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xF8))
            c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + outBase + 8))
            c += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xE0))
            c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + outBase + 16))
        }

        emitUd2Case("T1_bare", bytes: [0x0F, 0x0B], outBase: 0x00)

        c += [0x48, 0xC7, 0xC1] + u32LE(200)
        let loopTop = c.count
        let loopResumePh = c.count + 2
        c += [0x48, 0xB8] + u64LE(0)
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xE8))
        expectedRips["T2_loop"] = code64GPA + UInt64(c.count)
        c += [0x0F, 0x0B]
        let loopResumeRip = code64GPA + UInt64(c.count)
        for k in 0..<8 { c[loopResumePh + k] = UInt8((loopResumeRip >> (k * 8)) & 0xFF) }
        c += [0x48, 0xFF, 0xC9]
        c += [0x75, UInt8(bitPattern: Int8(loopTop - (c.count + 2)))]
        c += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xF0))
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x18))
        c += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xF8))
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x20))

        emitUd2Case("T3a_66", bytes: [0x66, 0x0F, 0x0B], outBase: 0x30)
        emitUd2Case("T3b_48", bytes: [0x48, 0x0F, 0x0B], outBase: 0x48)
        emitUd2Case("T3c_F3", bytes: [0xF3, 0x0F, 0x0B], outBase: 0x60)
        c += [0xB0, 0x00, 0xE6, 0xF4]
        writeBytes(code64GPA, c)

        var c32: [UInt8] = []
        let c32ResPh = c32.count + 1
        c32 += [0xB8] + u32LE(0)
        c32 += [0x89, 0x05] + u32LE(UInt32(dataGPA + 0xE8))
        c32 += [0x31, 0xC0]
        c32 += [0x89, 0x05] + u32LE(UInt32(dataGPA + 0xEC))
        expectedRips["T4_compat32"] = compat32GPA + UInt64(c32.count)
        c32 += [0x0F, 0x0B]
        let c32ResumeRip = compat32GPA + UInt64(c32.count)
        for k in 0..<4 { c32[c32ResPh + k] = UInt8((c32ResumeRip >> (k * 8)) & 0xFF) }
        c32 += [0xB0, 0x00, 0xE6, 0xF4]
        writeBytes(compat32GPA, c32)

        let probes: [(String, [UInt8])] = [
            ("T5a_rex_before_vex", [0x40, 0xC5, 0xF8, 0x77]),
            ("T5b_prefetch_reg",   [0x0F, 0x0D, 0xC0]),
            ("T6a_overlong_16b",   Array(repeating: 0x66, count: 14) + [0x0F, 0x0B]),
            ("T6b_lock_ud2",       [0xF0, 0x0F, 0x0B]),
        ]
        for (idx, (name, bytes)) in probes.enumerated() {
            let addr = probesGPA + UInt64(idx * 64)
            writeBytes(addr, bytes)
            probeRips.append((name, addr))
        }
    }

    func baseState(rip: UInt64) -> EngineX86State {
        var st = EngineX86State()
        st.rip = rip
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
        return st
    }

    func run() -> Int32 {
        HvfUd2El1DeliveryTest.current = self
        setupMemory()
        var cfg = EngineConfig(
            ram_bytes: ramBytes,
            ram_host: ram,
            kernel_model: true,
            precise_flags: true,
            tso: true,
            tzcnt_lzcnt: true,
            ram_below_4g: 0,
            hybrid: true,
            x87_mode: 0)
        var ops = EngineMachineOps(
            opaque: nil,
            mmio_read: { _, _, _ in 0 },
            mmio_write: { _, _, _, _ in },
            port_read: { _, _, _ in 0 },
            port_write: { _, port, size, val in
                guard let t = HvfUd2El1DeliveryTest.current else { return }
                if port == 0xF4 {
                    t.exitCode = size == 1 ? (val & 0xFF) : val
                    if let h = t.engineHandle { engine_request_boundary(h) }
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
            engineHandle = nil
            engine_destroy(h)
            free(ram)
        }

        func runCase(_ stIn: EngineX86State) -> (EngineRunResult, EngineX86State, String) {
            exitCode = 255
            var st = stIn
            engine_set_state(h, &st)
            let res = CEngine.engine_run(h)
            var after = EngineX86State()
            engine_get_state(h, &after)
            let errTxt = engine_error_text(h).map { String(cString: $0) } ?? "<none>"
            return (res, after, errTxt)
        }

        let (res, after, errTxt) = runCase(baseState(rip: code64GPA))
        guard res == ENGINE_RUN_BOUNDARY && exitCode == 0 else {
            fputs(String(format: "FAIL Phase 1a: res=%u exit=%u err=%@ rip=0x%llx ud_count=%llu\n",
                         res.rawValue, exitCode, errTxt, after.rip, loadU64(dataGPA + 0xF0)), stderr)
            return 2
        }

        func checkU64(_ name: String, _ off: UInt64, _ want: UInt64) -> Bool {
            let got = loadU64(dataGPA + off)
            if got != want {
                fputs(String(format: "FAIL %@: got=0x%llx want=0x%llx\n", name, got, want), stderr)
                return false
            }
            return true
        }

        var ok = true
        ok = checkU64("T1 count", 0x00, 1) && ok
        ok = checkU64("T1 rip",   0x08, expectedRips["T1_bare"]!) && ok
        ok = checkU64("T1 cs",    0x10, 0x08) && ok
        ok = checkU64("T2 loop count", 0x18, 201) && ok
        ok = checkU64("T2 loop rip",   0x20, expectedRips["T2_loop"]!) && ok
        ok = checkU64("T3a 66 0F 0B count", 0x30, 202) && ok
        ok = checkU64("T3a 66 0F 0B rip",   0x38, expectedRips["T3a_66"]!) && ok
        ok = checkU64("T3b 48 0F 0B count", 0x48, 203) && ok
        ok = checkU64("T3b 48 0F 0B rip",   0x50, expectedRips["T3b_48"]!) && ok
        ok = checkU64("T3c F3 0F 0B count", 0x60, 204) && ok
        ok = checkU64("T3c F3 0F 0B rip",   0x68, expectedRips["T3c_F3"]!) && ok
        guard ok else { return 3 }

        var st32 = baseState(rip: compat32GPA)
        st32.sel.0 = 0x10
        st32.sel.1 = 0x18
        st32.sel.2 = 0x10
        st32.sel.3 = 0x10
        st32.compat = 1
        let (res32, after32, errTxt32) = runCase(st32)
        guard res32 == ENGINE_RUN_BOUNDARY && exitCode == 0 else {
            fputs(String(format: "FAIL Phase 1b (compat32): res=%u exit=%u err=%@ rip=0x%llx ud_count=%llu\n",
                         res32.rawValue, exitCode, errTxt32, after32.rip, loadU64(dataGPA + 0xF0)), stderr)
            return 3
        }
        ok = checkU64("T4 compat32 count", 0xF0, 205) && ok
        ok = checkU64("T4 compat32 rip",   0xF8, expectedRips["T4_compat32"]!) && ok
        ok = checkU64("T4 compat32 cs",    0xE0, 0x18) && ok
        guard ok else { return 3 }

        for (name, addr) in probeRips {
            let (pres, pafter, _) = runCase(baseState(rip: addr))
            if pres != ENGINE_RUN_FALLBACK || pafter.rip != addr || loadU64(dataGPA + 0xF0) != 205 {
                fputs(String(format: "FAIL %@: expected ENGINE_RUN_FALLBACK at 0x%llx, got res=%u rip=0x%llx ud_count=%llu\n",
                             name, addr, pres.rawValue, pafter.rip, loadU64(dataGPA + 0xF0)), stderr)
                return 4
            }
        }

        print("PASS test-ud2-el1-delivery (205/205 EL1 UD2 traps + 4/4 oracle FB_UD preserved)")
        return 0
    }
}

exit(HvfUd2El1DeliveryTest().run())
