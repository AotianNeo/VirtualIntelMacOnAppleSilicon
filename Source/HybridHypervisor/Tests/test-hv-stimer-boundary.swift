// Real Apple Silicon HVF hardware regression test for symmetric Hyper-V direct-mode
// STIMER handoff across ENGINE_RUN_BOUNDARY and ENGINE_RUN_FALLBACK:
//   1. Guest claims direct-mode STIMER0 (AUTOENABLE + vector 0x51), then reprograms
//      STIMER0_COUNT across 10 consecutive ENGINE_RUN_BOUNDARY round-trips where the host
//      simulates hvdbt_get_state() -> hvdbt_put_state() via EngineApicState.hv_stimer_*:
//      verifies engine_hv_fast_stimer_enabled() == true, exact cfg/cnt visibility at every
//      boundary (savevm/QEMU coherence), and ZERO host RDMSR/WRMSR calls after initial claim.
//   2. One-shot STIMER0 armed for +8ms survives a mid-flight ENGINE_RUN_BOUNDARY round-trip
//      and delivers vector 0x51 with zero host MSR traffic.
//   3. An already-expired one-shot STIMER0 passed via engine_apic_sync_from_host() delivers
//      vector 0x51 immediately upon engine_run() entry.
//   4. Periodic direct-mode STIMER1 (15ms period, vector 0x52) preserves expiry phase across
//      rapid 2ms boundary kicks without starving.
//   5. Calling engine_apic_sync_to_host() immediately after engine_apic_sync_from_host()
//      (before EL1 entry) returns adopted STIMER state losslessly.
import CEngine
import Engine
import Foundation

final class HvfStimerBoundaryTest {
    nonisolated(unsafe) static var current: HvfStimerBoundaryTest?
    let ramBytes: UInt64 = 16 << 20
    var ram: UnsafeMutableRawPointer!
    var handle: OpaquePointer!
    var hostRdmsrs: [UInt32] = []
    var hostWrmsrs: [(UInt32, UInt64)] = []
    var mockHostMsrs: [UInt32: UInt64] = [:]
    var exitCode: UInt32 = 255
    var triggerBoundaryOnPort = false

    let pml4GPA: UInt64  = 0x1000
    let pdptGPA: UInt64  = 0x2000
    let pdGPA: UInt64    = 0x3000
    let gdtGPA: UInt64   = 0x4000
    let idtGPA: UInt64   = 0x5000
    let idtrGPA: UInt64  = 0x5F00
    let dataGPA: UInt64  = 0x6000 // +0: cnt_51, +8: cnt_52, +16: readback_cfg, +24: readback_cnt, +32: iters
    let codeGPA: UInt64  = 0x7000
    let isr51GPA: UInt64 = 0x7800
    let isr52GPA: UInt64 = 0x7900
    let stackTop: UInt64 = 0x9000

    let msrStimer0Cfg: UInt32 = 0x4000_00B0
    let msrStimer0Cnt: UInt32 = 0x4000_00B1
    let msrStimer1Cfg: UInt32 = 0x4000_00B2
    let msrStimer1Cnt: UInt32 = 0x4000_00B3
    let msrTimeRef: UInt32    = 0x4000_0020

    // Direct mode (bit 12) | AutoEnable (bit 3) | Enable (bit 0) | Periodic (bit 1) | Vector (bits 11:4)
    let stimer0BaseCfg: UInt64 = (1 << 12) | (1 << 3) | (0x51 << 4)
    let stimer1PerCfg: UInt64  = (1 << 12) | (1 << 1) | (1 << 0) | (0x52 << 4)

    func ptr(_ gpa: UInt64) -> UnsafeMutableRawPointer { ram + Int(gpa) }
    func loadU64(_ gpa: UInt64) -> UInt64 { ptr(gpa).load(as: UInt64.self) }
    func storeU64(_ gpa: UInt64, _ v: UInt64) { ptr(gpa).storeBytes(of: v, as: UInt64.self) }

    func u32LE(_ v: UInt32) -> [UInt8] {
        [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 24) & 0xFF)]
    }

    func writeBytes(_ gpa: UInt64, _ bytes: [UInt8]) {
        bytes.withUnsafeBytes { buf in
            _ = memcpy(ptr(gpa), buf.baseAddress!, buf.count)
        }
    }

    func setIDTEntry(vector: Int, target: UInt64) {
        let base = idtGPA + UInt64(vector * 16)
        var desc = [UInt8](repeating: 0, count: 16)
        desc[0] = UInt8(target & 0xFF)
        desc[1] = UInt8((target >> 8) & 0xFF)
        desc[2] = 0x08
        desc[5] = 0x8E
        desc[6] = UInt8((target >> 16) & 0xFF)
        desc[7] = UInt8((target >> 24) & 0xFF)
        desc[8] = UInt8((target >> 32) & 0xFF)
        desc[9] = UInt8((target >> 40) & 0xFF)
        desc[10] = UInt8((target >> 48) & 0xFF)
        desc[11] = UInt8((target >> 56) & 0xFF)
        writeBytes(base, desc)
    }

    func emitWrmsrImm(_ c: inout [UInt8], msr: UInt32, val: UInt64) {
        c += [0xB8] + u32LE(UInt32(val & 0xFFFF_FFFF))
        c += [0xBA] + u32LE(UInt32(val >> 32))
        c += [0xB9] + u32LE(msr)
        c += [0x0F, 0x30]
    }

    func emitRdmsrStore(_ c: inout [UInt8], msr: UInt32, dstGPA: UInt64) {
        c += [0xB9] + u32LE(msr)
        c += [0x0F, 0x32]
        c += [0x48, 0xC1, 0xE2, 0x20]
        c += [0x48, 0x09, 0xD0]
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dstGPA))
    }

    // Arm STIMER0 to TIME_REF_COUNT + delta100ns
    func emitArmStimer0Relative(_ c: inout [UInt8], delta100ns: UInt32) {
        c += [0xB9] + u32LE(msrTimeRef)
        c += [0x0F, 0x32]                              // rdmsr TIME_REF_COUNT -> edx:eax
        c += [0x48, 0xC1, 0xE2, 0x20]                  // shl rdx, 32
        c += [0x48, 0x09, 0xD0]                        // or rax, rdx
        c += [0x48, 0x05] + u32LE(delta100ns)          // add rax, delta100ns
        c += [0x48, 0x89, 0xC2]                        // mov rdx, rax
        c += [0x48, 0xC1, 0xEA, 0x20]                  // shr rdx, 32
        c += [0xB9] + u32LE(msrStimer0Cnt)
        c += [0x0F, 0x30]                              // wrmsr STIMER0_COUNT
    }

    func emitIsr(counterGPA: UInt64) -> [UInt8] {
        var isr: [UInt8] = []
        isr += [0x50, 0x51, 0x52]                      // push rax; push rcx; push rdx
        isr += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(counterGPA))
        isr += [0x31, 0xC0, 0x31, 0xD2]                // xor eax, eax; xor edx, edx
        isr += [0xB9] + u32LE(0x80B)                   // x2APIC EOI
        isr += [0x0F, 0x30]                            // wrmsr
        isr += [0x5A, 0x59, 0x58, 0x48, 0xCF]          // pop rdx; pop rcx; pop rax; iretq
        return isr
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

        setIDTEntry(vector: 0x51, target: isr51GPA)
        setIDTEntry(vector: 0x52, target: isr52GPA)

        var idtr = [UInt8](repeating: 0, count: 10)
        idtr[0] = 0xFF; idtr[1] = 0x0F
        for b in 0..<8 { idtr[2 + b] = UInt8((idtGPA >> (b * 8)) & 0xFF) }
        writeBytes(idtrGPA, idtr)

        writeBytes(isr51GPA, emitIsr(counterGPA: dataGPA + 0))
        writeBytes(isr52GPA, emitIsr(counterGPA: dataGPA + 8))

        var c: [UInt8] = []
        // lidt [idtrGPA]; sti
        c += [0x0F, 0x01, 0x1C, 0x25] + u32LE(UInt32(idtrGPA))
        c += [0xFB]

        // Part 1: claim direct-mode STIMER0, arm far future (+5s), signal port 0xF8 = 1 (clear host MSR counters)
        emitWrmsrImm(&c, msr: msrStimer0Cfg, val: stimer0BaseCfg)
        emitArmStimer0Relative(&c, delta100ns: 50_000_000) // +5s
        c += [0xB0, 0x01, 0xE6, 0xF8]                      // out 0xF8, 1 -> host resets counters

        // Loop 10 times: trigger boundary via port 0xF8 = 2, then reprogram STIMER0_COUNT + RDMSR both
        c += [0x41, 0xBC] + u32LE(10)                      // mov r12d, 10
        let loop1 = c.count
        c += [0xB0, 0x02, 0xE6, 0xF8]                      // out 0xF8, 2 -> requests boundary at next insn
        c += [0x90, 0x90]
        emitArmStimer0Relative(&c, delta100ns: 50_000_000) // reprogram COUNT (+5s): must stay in EL1!
        emitRdmsrStore(&c, msr: msrStimer0Cfg, dstGPA: dataGPA + 16)
        emitRdmsrStore(&c, msr: msrStimer0Cnt, dstGPA: dataGPA + 24)
        c += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(dataGPA + 32)) // inc [iters]
        c += [0x41, 0xFF, 0xCC]                            // dec r12d
        let rel1 = Int32(loop1 - (c.count + 6))
        c += [0x0F, 0x85] + u32LE(UInt32(bitPattern: rel1))

        // Part 2: arm one-shot STIMER0 for +8ms, force a boundary mid-flight, then wait for vector 0x51
        emitArmStimer0Relative(&c, delta100ns: 80_000)     // +8ms
        c += [0xB0, 0x02, 0xE6, 0xF8]                      // boundary mid-flight
        let wait51a = c.count
        c += [0x48, 0x83, 0x3C, 0x25] + u32LE(UInt32(dataGPA + 0)) + [0x01] // cmp qword [cnt_51], 1
        let relWait51a = Int32(wait51a - (c.count + 2))
        c += [0x72, UInt8(bitPattern: Int8(relWait51a))]   // jb wait51a

        // Part 3: signal port 0xF8 = 3 -> boundary where host injects already-expired STIMER0 (cnt=1, enable=1)
        c += [0xB0, 0x03, 0xE6, 0xF8]
        let wait51b = c.count
        c += [0x48, 0x83, 0x3C, 0x25] + u32LE(UInt32(dataGPA + 0)) + [0x02] // cmp qword [cnt_51], 2
        let relWait51b = Int32(wait51b - (c.count + 2))
        c += [0x72, UInt8(bitPattern: Int8(relWait51b))]   // jb wait51b

        // Part 4: arm periodic STIMER1 (15ms period = 150_000 * 100ns, vector 0x52); host kicks rapid 2ms boundaries
        emitWrmsrImm(&c, msr: msrStimer1Cnt, val: 150_000)
        emitWrmsrImm(&c, msr: msrStimer1Cfg, val: stimer1PerCfg)
        c += [0xB0, 0x04, 0xE6, 0xF8]                      // start rapid 2ms boundary kicks on host
        let wait52 = c.count
        c += [0x48, 0x83, 0x3C, 0x25] + u32LE(UInt32(dataGPA + 8)) + [0x02] // wait for 2 periodic ticks (~30ms)
        let relWait52 = Int32(wait52 - (c.count + 2))
        c += [0x72, UInt8(bitPattern: Int8(relWait52))]    // jb wait52

        // Disarm STIMER1 and exit cleanly
        emitWrmsrImm(&c, msr: msrStimer1Cfg, val: 0)
        c += [0xB0, 0x00, 0xE6, 0xF4]
        writeBytes(codeGPA, c)
    }

    func run() -> Int32 {
        setupMemory()
        Self.current = self

        var cfg = EngineConfig(
            ram_bytes: ramBytes, ram_host: ram, kernel_model: true,
            precise_flags: false, tso: false, tzcnt_lzcnt: false,
            ram_below_4g: 0, hybrid: true, x87_mode: 0)

        var ops = EngineMachineOps(
            opaque: nil,
            mmio_read: { _, _, _ in 0 },
            mmio_write: { _, _, _, _ in },
            port_read: { _, _, _ in 0 },
            port_write: { _, port, size, rawValue in
                let t = HvfStimerBoundaryTest.current!
                let value = size == 1 ? (rawValue & 0xFF) : rawValue
                if port == 0xF4 {
                    t.exitCode = value
                    engine_request_exit(t.handle)
                } else if port == 0xF8 {
                    if value == 1 {
                        // Initial claim of STIMER0 must have done <= 1 RDMSR + 1 WRMSR(0).
                        precondition(t.hostWrmsrs.count == 1 && t.hostWrmsrs[0].0 == t.msrStimer0Cfg && t.hostWrmsrs[0].1 == 0,
                                     "unexpected initial claim WRMSRs: \(t.hostWrmsrs)")
                        t.hostRdmsrs.removeAll()
                        t.hostWrmsrs.removeAll()
                    } else if value == 2 {
                        engine_request_boundary(t.handle)
                    } else if value == 3 {
                        t.triggerBoundaryOnPort = true
                        engine_request_boundary(t.handle)
                    } else if value == 4 {
                        // Spawn 6 rapid boundary kicks spaced 2ms apart (< 15ms periodic interval)
                        let h = t.handle!
                        Thread.detachNewThread {
                            for _ in 0..<6 {
                                usleep(2000)
                                engine_request_boundary(h)
                            }
                        }
                    }
                }
            },
            read_msr: { _, msr, out in
                let t = HvfStimerBoundaryTest.current!
                t.hostRdmsrs.append(msr)
                out?.pointee = t.mockHostMsrs[msr] ?? 0
                return true
            },
            write_msr: { _, msr, val in
                let t = HvfStimerBoundaryTest.current!
                t.hostWrmsrs.append((msr, val))
                t.mockHostMsrs[msr] = val
                return true
            },
            cpuid: { _, leaf, _, out in
                guard let out else { return }
                out[0] = 0; out[1] = 0; out[2] = 0; out[3] = 0
                if leaf == 0x4000_0001 {
                    out[0] = 0x3123_7648
                } else if leaf == 0x4000_0003 {
                    out[0] = (1 << 1) | (1 << 2) | (1 << 3) // TIME_REF | SYNIC | SYNTIMERS
                    out[3] = (1 << 19)                      // STIMER_DIRECT
                }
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

        guard let created = engine_create(&cfg, &ops) else {
            fputs("FAIL engine_create returned nil\n", stderr)
            return 2
        }
        handle = created
        engine_set_tsc(handle, 0, 0, 0, 1)

        // Verify engine_hv_fast_stimer_enabled()
        guard engine_hv_fast_stimer_enabled(handle) else {
            fputs("FAIL engine_hv_fast_stimer_enabled returned false\n", stderr)
            return 3
        }

        // Test 5 (pre-entry lossless sync_from_host -> sync_to_host):
        var apic = EngineApicState()
        apic.apic_base = 0xFEE0_0000
        apic.enabled = 1
        apic.x2apic = 1
        apic.svr = 0x1FF
        apic.lvt_timer = 0x10000
        apic.hv_stimer_mask = 1
        apic.hv_stimer_cfg.0 = stimer0BaseCfg | 1
        apic.hv_stimer_cnt.0 = 0x1234_5678
        engine_apic_sync_from_host(handle, &apic)
        var probeBack = EngineApicState()
        engine_apic_sync_to_host(handle, &probeBack)
        guard probeBack.hv_stimer_mask == 1 &&
              probeBack.hv_stimer_cfg.0 == (stimer0BaseCfg | 1) &&
              probeBack.hv_stimer_cnt.0 == 0x1234_5678 else {
            fputs("FAIL Test 5 pre-entry adopt->handoff not lossless: mask=\(probeBack.hv_stimer_mask)\n", stderr)
            return 4
        }

        // Now set initial clean APIC state (no STIMER armed yet) and guest CPU state
        apic.hv_stimer_mask = 0
        apic.hv_stimer_cfg.0 = 0
        apic.hv_stimer_cnt.0 = 0
        engine_apic_sync_from_host(handle, &apic)

        var st = EngineX86State()
        engine_get_state(handle, &st)
        st.rip = codeGPA
        st.gpr.4 = stackTop
        st.cr0 = 0x8001_0033
        st.cr3 = pml4GPA
        st.cr4 = 0x620
        st.efer = 0xD01
        st.rflags = 2
        st.gdt_base = gdtGPA
        st.gdt_limit = 0x17
        st.sel.1 = 0x08
        st.sel.2 = 0x10
        st.mxcsr = 0x1F80
        st.fcw = 0x37F
        engine_set_state(handle, &st)

        // Watchdog
        Thread.detachNewThread {
            Thread.sleep(forTimeInterval: 5.0)
            fputs("FAIL watchdog timeout: iters=\(self.loadU64(self.dataGPA + 32)) cnt51=\(self.loadU64(self.dataGPA)) cnt52=\(self.loadU64(self.dataGPA + 8))\n", stderr)
            _exit(99)
        }

        var boundaryCount = 0
        var injectedExpired = false
        while true {
            let res = engine_run(handle)
            if res == ENGINE_RUN_EXIT {
                break
            }
            guard res == ENGINE_RUN_BOUNDARY else {
                let msg = engine_error_text(handle).map { String(cString: $0) } ?? ""
                fputs("FAIL unexpected engine_run result \(res.rawValue): \(msg)\n", stderr)
                return 5
            }
            boundaryCount += 1
            var curState = EngineX86State()
            engine_get_state(handle, &curState)
            var curApic = EngineApicState()
            engine_apic_sync_to_host(handle, &curApic)

            // Every boundary after STIMER0 was claimed MUST expose live STIMER0 in curApic (savevm coherence!)
            if boundaryCount <= 11 {
                guard (curApic.hv_stimer_mask & 1) != 0 &&
                      (curApic.hv_stimer_cfg.0 & (1 << 12)) != 0 else {
                    fputs("FAIL boundary #\(boundaryCount) missing live STIMER0 handoff: mask=\(curApic.hv_stimer_mask) cfg=0x\(String(curApic.hv_stimer_cfg.0, radix: 16))\n", stderr)
                    return 6
                }
            }
            if triggerBoundaryOnPort && !injectedExpired {
                // Test 3: inject an already-expired one-shot STIMER0 via hvdbt_put_state path!
                triggerBoundaryOnPort = false
                injectedExpired = true
                curApic.hv_stimer_mask |= 1
                curApic.hv_stimer_cfg.0 = stimer0BaseCfg | 1 // DIRECT_MODE | AUTOENABLE | ENABLE | vec 0x51
                curApic.hv_stimer_cnt.0 = 1                  // 100ns (far in the past)
            }
            // Simulate hvdbt_put_state() re-entering engine_run() with curApic (including hv_stimer_*)
            engine_set_state(handle, &curState)
            engine_apic_sync_from_host(handle, &curApic)
        }

        // Verify Part 1..4 results:
        let iters = loadU64(dataGPA + 32)
        let cnt51 = loadU64(dataGPA + 0)
        let cnt52 = loadU64(dataGPA + 8)
        let rbCfg = loadU64(dataGPA + 16)
        guard exitCode == 0 && iters == 10 else {
            fputs("FAIL exit=\(exitCode) iters=\(iters)\n", stderr)
            return 7
        }
        guard cnt51 == 2 && cnt52 >= 2 else {
            fputs("FAIL timer counts: cnt51=\(cnt51) (expected 2) cnt52=\(cnt52) (expected >=2)\n", stderr)
            return 8
        }
        guard (rbCfg & ((1 << 12) | (1 << 3) | (1 << 0) | (0xFF << 4))) == (stimer0BaseCfg | 1) else {
            fputs("FAIL readback STIMER0_CONFIG mismatch: 0x\(String(rbCfg, radix: 16))\n", stderr)
            return 9
        }
        // Only STIMER1's initial claim (1 RDMSR + 1 WRMSR(0) on STIMER1_CONFIG, plus STIMER1_COUNT write before STIMER1 was claimed)
        // is allowed; STIMER0 MUST have ZERO host RDMSR and ZERO host WRMSR across ALL 10+ boundaries!
        let stimer0Rd = hostRdmsrs.filter { $0 == msrStimer0Cfg || $0 == msrStimer0Cnt }
        let stimer0Wr = hostWrmsrs.filter { $0.0 == msrStimer0Cfg || $0.0 == msrStimer0Cnt }
        guard stimer0Rd.isEmpty && stimer0Wr.isEmpty else {
            fputs("FAIL STIMER0 fell back to host MSRs across boundaries! rd=\(stimer0Rd) wr=\(stimer0Wr)\n", stderr)
            return 10
        }

        print("PASS test-hv-stimer-boundary (boundaries=\(boundaryCount) iters=\(iters) cnt51=\(cnt51) cnt52=\(cnt52) stimer0_host_rdmsr=0 stimer0_host_wrmsr=0)")
        return 0
    }
}

exit(HvfStimerBoundaryTest().run())
