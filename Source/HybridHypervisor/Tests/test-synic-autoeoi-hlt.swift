// Real Apple Silicon HVF hardware regression test for #429:
// Exercises the compiled monitor.macho + libEngine.a + Engine.swift + api_atomics.c
// on a live hybrid ring-0 x86-64 guest with in-VM x2APIC and Hyper-V STIMER_DIRECT:
//   H1: HC_HLT wakeup via engine_try_post_vector_ex(..., autoEOI: true) on vector 0x62
//       (ISR executes IRETQ without APIC EOI), followed by lower-priority vector 0x50
//       (edge, ISR writes x2APIC EOI) across 200 cycles — proves AutoEOI never sets
//       apic_isr and never masks lower-priority interrupts.
//   H2: MOV CR8 (TPR raise to 0x60 masking 0x50, then lower to 0x00) + OP_STI (dmb ish)
//       delivers masked 0x50 immediately on unmask without HC_MMIO.
//   H3: Lockless hv_stimer_stage_handoff() across BOTH HC_BOUNDARY (from HC_HLT) and
//       HC_FALLBACK (from CLI; HLT) — verifies zero write_msr hostcalls during arming
//       and exit, and exact hv_stimer_mask/cfg/cnt transfer via engine_apic_sync_to_host().
import CEngine
import Engine
import Foundation

final class HvfSynicTest {
    nonisolated(unsafe) static var current: HvfSynicTest?
    let ramBytes: UInt64 = 16 << 20
    var ram: UnsafeMutableRawPointer!
    var handle: OpaquePointer!
    var hostMsrWrites: [(UInt32, UInt64)] = []
    var guestPhase: UInt32 = 0
    var exitCode: UInt32 = 255

    // Fixed low-RAM layout (identity-mapped 0..16 MiB)
    let pml4GPA: UInt64 = 0x1000
    let pdptGPA: UInt64 = 0x2000
    let pdGPA:   UInt64 = 0x3000
    let gdtGPA:  UInt64 = 0x4000
    let idtGPA:  UInt64 = 0x5000
    let idtrGPA: UInt64 = 0x5F00
    let dataGPA: UInt64 = 0x6000  // +0: cnt_62, +8: cnt_50, +16: phase_ack
    let codeGPA: UInt64 = 0x7000
    let isr62GPA: UInt64 = 0x7400
    let isr50GPA: UInt64 = 0x7500
    let stackTop: UInt64 = 0x9000

    func ptr(_ gpa: UInt64) -> UnsafeMutableRawPointer { ram + Int(gpa) }
    func loadU64(_ gpa: UInt64) -> UInt64 { ptr(gpa).load(as: UInt64.self) }
    func storeU64(_ gpa: UInt64, _ v: UInt64) { ptr(gpa).storeBytes(of: v, as: UInt64.self) }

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
        desc[2] = 0x08 // CS selector
        desc[3] = 0x00
        desc[4] = 0x00 // IST=0
        desc[5] = 0x8E // Present, DPL=0, 64-bit interrupt gate
        desc[6] = UInt8((target >> 16) & 0xFF)
        desc[7] = UInt8((target >> 24) & 0xFF)
        desc[8] = UInt8((target >> 32) & 0xFF)
        desc[9] = UInt8((target >> 40) & 0xFF)
        desc[10] = UInt8((target >> 48) & 0xFF)
        desc[11] = UInt8((target >> 56) & 0xFF)
        writeBytes(base, desc)
    }

    func u32LE(_ v: UInt32) -> [UInt8] {
        [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 24) & 0xFF)]
    }

    func setupMemory() {
        var mem: UnsafeMutableRawPointer?
        precondition(posix_memalign(&mem, 16384, Int(ramBytes)) == 0 && mem != nil)
        ram = mem!
        memset(ram, 0, Int(ramBytes))

        // Identity map 0..16 MiB with 2 MiB pages
        storeU64(pml4GPA, pdptGPA | 0x3)
        storeU64(pdptGPA, pdGPA | 0x3)
        for i in 0..<8 {
            storeU64(pdGPA + UInt64(i * 8), UInt64(i << 21) | 0x83)
        }

        // GDT: 0x00 null, 0x08 64-bit code, 0x10 data
        storeU64(gdtGPA + 0x00, 0)
        storeU64(gdtGPA + 0x08, 0x00AF_9A00_0000_FFFF)
        storeU64(gdtGPA + 0x10, 0x00CF_9200_0000_FFFF)

        // IDT entries for 0x62 (AutoEOI, NO APIC EOI!) and 0x50 (edge, writes x2APIC EOI)
        setIDTEntry(vector: 0x62, target: isr62GPA)
        setIDTEntry(vector: 0x50, target: isr50GPA)

        // IDTR descriptor: limit 4095, base idtGPA
        var idtr = [UInt8](repeating: 0, count: 10)
        idtr[0] = 0xFF; idtr[1] = 0x0F
        for b in 0..<8 { idtr[2 + b] = UInt8((idtGPA >> (b * 8)) & 0xFF) }
        writeBytes(idtrGPA, idtr)

        // ISR 0x62 (AutoEOI): inc qword [0x6000]; iretq  (NO APIC EOI!)
        var isr62: [UInt8] = []
        isr62 += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(dataGPA))
        isr62 += [0x48, 0xCF]
        writeBytes(isr62GPA, isr62)

        // ISR 0x50 (edge): push rax; push rcx; push rdx; inc qword [0x6008];
        //                  xor eax, eax; xor edx, edx; mov ecx, 0x80B; wrmsr;
        //                  pop rdx; pop rcx; pop rax; iretq
        var isr50: [UInt8] = []
        isr50 += [0x50, 0x51, 0x52]
        isr50 += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(dataGPA + 8))
        isr50 += [0x31, 0xC0, 0x31, 0xD2]
        isr50 += [0xB9] + u32LE(0x80B)
        isr50 += [0x0F, 0x30]
        isr50 += [0x5A, 0x59, 0x58, 0x48, 0xCF]
        writeBytes(isr50GPA, isr50)

        // Main guest code at codeGPA:
        var code: [UInt8] = []
        // lidt [idtrGPA]
        code += [0x0F, 0x01, 0x1C, 0x25] + u32LE(UInt32(idtrGPA))

        // Phase 1: signal port 0xF8 (al=1), then while ([0x6008] < 200) { cli; check; sti; hlt; }
        code += [0xB0, 0x01, 0xE6, 0xF8] // mov al, 1; out 0xF8, al
        let loop1Start = code.count
        code += [0xFA] // cli (prevents wakeup between cmp and hlt)
        code += [0xB8] + u32LE(200) // mov eax, 200
        code += [0x48, 0x39, 0x04, 0x25] + u32LE(UInt32(dataGPA + 8)) // cmp [0x6008], rax
        code += [0x73, 0x04] // jae +4 (skip sti; hlt; jmp)
        code += [0xFB, 0xF4] // sti; hlt
        let rel1 = loop1Start - (code.count + 2)
        code += [0xEB, UInt8(bitPattern: Int8(rel1))] // jmp loop1Start

        // Phase 2 (CR8 + OP_STI): raise CR8=6 (masks 0x50), signal port 0xF8 (al=2),
        // wait until host posts 0x50 (spin until [0x6010] == 1), verify [0x6008] still == 200,
        // lower CR8=0, sti; hlt until [0x6008] == 201!
        code += [0xFA] // cli
        code += [0xB8] + u32LE(6)
        code += [0x44, 0x0F, 0x22, 0xC0] // mov cr8, rax (TPR=0x60)
        code += [0xFB] // sti
        code += [0xB0, 0x02, 0xE6, 0xF8] // out 0xF8, 2 (host posts 0x50 then sets [0x6010]=1)
        let waitPost = code.count
        code += [0xB8] + u32LE(1)
        code += [0x48, 0x39, 0x04, 0x25] + u32LE(UInt32(dataGPA + 16))
        let relWait = waitPost - (code.count + 2)
        code += [0x72, UInt8(bitPattern: Int8(relWait))] // jb waitPost
        // Snapshot [0x6008] into [0x6018] while CR8==6 (MUST STILL BE 200!)
        code += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 8)) // mov rax, [0x6008]
        code += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 24)) // mov [0x6018], rax
        // Lower CR8=0 -> immediately unmasks pending 0x50!
        code += [0x31, 0xC0] // xor eax, eax
        code += [0x44, 0x0F, 0x22, 0xC0] // mov cr8, rax
        let loop2Start = code.count
        code += [0xFA] // cli
        code += [0xB8] + u32LE(201)
        code += [0x48, 0x39, 0x04, 0x25] + u32LE(UInt32(dataGPA + 8))
        code += [0x73, 0x04] // jae +4 (skip sti; hlt; jmp)
        code += [0xFB, 0xF4] // sti; hlt
        let rel2 = loop2Start - (code.count + 2)
        code += [0xEB, UInt8(bitPattern: Int8(rel2))]

        // Phase 3a (EL1 direct-mode STIMER0 + HC_BOUNDARY from HC_HLT):
        // WRMSR 0x400000B0 = 0x1558 (direct + autoenable + vec 0x55)
        // WRMSR 0x400000B1 = 0x0001_0000_0000_0000 (~8.9 years out, won't fire early)
        code += [0xB9] + u32LE(0x4000_00B0)
        code += [0xB8] + u32LE(0x0000_1558)
        code += [0x31, 0xD2, 0x0F, 0x30]
        code += [0xB9] + u32LE(0x4000_00B1)
        code += [0x31, 0xC0]
        code += [0xBA] + u32LE(0x0001_0000)
        code += [0x0F, 0x30]
        code += [0xB0, 0x03, 0xE6, 0xF8] // out 0xF8, 3 (host schedules engine_request_boundary)
        code += [0xFB, 0xF4] // sti; hlt -> HC_BOUNDARY must stage hv_stimer_handoff locklessly!

        // Phase 3b (EL1 direct-mode STIMER0 + HC_FALLBACK via CLI; HLT):
        // After boundary resume, re-arm STIMER0 with count = 0x0002_0000_0000_0000 and execute CLI; HLT.
        code += [0xB9] + u32LE(0x4000_00B0)
        code += [0xB8] + u32LE(0x0000_1558)
        code += [0x31, 0xD2, 0x0F, 0x30]
        code += [0xB9] + u32LE(0x4000_00B1)
        code += [0x31, 0xC0]
        code += [0xBA] + u32LE(0x0002_0000)
        code += [0x0F, 0x30]
        code += [0xFA, 0xF4] // cli; hlt -> STOP_FALLBACK (FB_HLT) must stage hv_stimer_handoff!

        // Done: exit via port 0xF4 (al=0)
        code += [0xB0, 0x00, 0xE6, 0xF4]
        writeBytes(codeGPA, code)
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
            port_write: { _, port, _, value in
                let t = HvfSynicTest.current!
                if port == 0xF4 {
                    t.exitCode = value
                    engine_request_exit(t.handle)
                } else if port == 0xF8 {
                    t.guestPhase = value
                    let h = t.handle!
                    if value == 1 {
                        // Phase 1 worker: 200 cycles of AutoEOI 0x62 followed by lower-priority edge 0x50
                        Thread.detachNewThread {
                            for cycle in 1...200 {
                                var delivered = false
                                let ok1 = engine_try_post_vector_ex(h, 0x62, false, true, &delivered)
                                precondition(ok1, "tryPostVector 0x62 failed")
                                let dl1 = Date(timeIntervalSinceNow: 3.0)
                                while t.loadU64(t.dataGPA) < UInt64(cycle) {
                                    if Date() > dl1 {
                                        fputs("FAIL H1: timed out waiting for AutoEOI 0x62 cycle \(cycle)\n", stderr)
                                        _exit(11)
                                    }
                                    usleep(50)
                                }
                                let ok2 = engine_try_post_vector_ex(h, 0x50, false, false, &delivered)
                                precondition(ok2, "tryPostVector 0x50 failed")
                                let dl2 = Date(timeIntervalSinceNow: 3.0)
                                while t.loadU64(t.dataGPA + 8) < UInt64(cycle) {
                                    if Date() > dl2 {
                                        fputs("FAIL H1: lower-priority 0x50 MASKED after AutoEOI 0x62 on cycle \(cycle)!\n", stderr)
                                        _exit(12)
                                    }
                                    usleep(50)
                                }
                            }
                        }
                    } else if value == 2 {
                        // Phase 2 worker: post 0x50 while guest has CR8==6, then signal [0x6010]=1
                        Thread.detachNewThread {
                            var delivered = false
                            let ok = engine_try_post_vector_ex(h, 0x50, false, false, &delivered)
                            precondition(ok && delivered, "H2 tryPostVector 0x50 failed")
                            usleep(2000) // give guest time if TPR masking were broken
                            t.storeU64(t.dataGPA + 16, 1)
                        }
                    } else if value == 3 {
                        // One-time disarm of QEMU STIMER0 on EL1 claim is expected; COUNT write must stay in EL1.
                        precondition(t.hostMsrWrites.count == 1 &&
                                     t.hostMsrWrites[0].0 == 0x4000_00B0 &&
                                     t.hostMsrWrites[0].1 == 0,
                                     "unexpected host WRMSRs while claiming STIMER0: \(t.hostMsrWrites)")
                        t.hostMsrWrites.removeAll()
                        // Phase 3a worker: wait briefly for guest to enter HC_HLT, then force HC_BOUNDARY
                        Thread.detachNewThread {
                            usleep(5000)
                            engine_request_boundary(h)
                        }
                    }
                }
            },
            read_msr: { _, _, _ in false },
            write_msr: { _, msr, val in
                HvfSynicTest.current!.hostMsrWrites.append((msr, val))
                return true
            },
            cpuid: { _, leaf, _, out in
                guard let out else { return }
                out[0] = 0; out[1] = 0; out[2] = 0; out[3] = 0
                if leaf == 0x4000_0001 {
                    out[0] = 0x3123_7648 // "Hv#1"
                } else if leaf == 0x4000_0003 {
                    out[0] = (1 << 2) | (1 << 3) // SYNIC | SYNTIMERS
                    out[3] = (1 << 19)           // STIMER_DIRECT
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
            cpuid_ex: { _, leaf, _, _, _, _, _, _, _, _, out in
                guard let out else { return }
                out[0] = 0; out[1] = 0; out[2] = 0; out[3] = 0
                if leaf == 0x4000_0001 {
                    out[0] = 0x3123_7648 // "Hv#1"
                } else if leaf == 0x4000_0003 {
                    out[0] = (1 << 2) | (1 << 3) // SYNIC | SYNTIMERS
                    out[3] = (1 << 19)           // STIMER_DIRECT
                }
            })

        guard let created = engine_create(&cfg, &ops) else {
            fputs("FAIL engine_create returned nil\n", stderr)
            return 2
        }
        handle = created
        engine_set_tsc(handle, 0, 0, 0, 1)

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

        var apic = EngineApicState()
        apic.apic_base = 0xFEE0_0000
        apic.enabled = 1
        apic.x2apic = 1
        apic.svr = 0x1FF
        apic.lvt_timer = 0x10000 // masked
        engine_apic_sync_from_host(handle, &apic)

        // Watchdog
        let watchHandle = handle!
        Thread.detachNewThread {
            Thread.sleep(forTimeInterval: 8.0)
            var buf = [CChar](repeating: 0, count: 4096)
            engine_debug_text(watchHandle, &buf, 4096)
            fputs("FAIL watchdog timeout: phase=\(self.guestPhase) cnt62=\(self.loadU64(self.dataGPA)) cnt50=\(self.loadU64(self.dataGPA + 8)) snap=\(self.loadU64(self.dataGPA + 24))\n\(String(cString: buf))\n", stderr)
            _exit(99)
        }

        // Run 1: Phases 1, 2, 3a -> stops with ENGINE_RUN_BOUNDARY from HC_HLT
        let r1 = engine_run(handle)
        guard r1 == ENGINE_RUN_BOUNDARY else {
            engine_get_state(handle, &st)
            let msg = engine_error_text(handle).map { String(cString: $0) } ?? ""
            fputs("FAIL expected ENGINE_RUN_BOUNDARY in Phase 3a, got \(r1.rawValue) at rip=0x\(String(st.rip, radix: 16)) phase=\(guestPhase) cnt62=\(loadU64(dataGPA)) cnt50=\(loadU64(dataGPA + 8)) \(msg)\n", stderr)
            return 3
        }
        var as1 = EngineApicState()
        engine_apic_sync_to_host(handle, &as1)
        let cnt62 = loadU64(dataGPA)
        let cnt50 = loadU64(dataGPA + 8)
        let snap50DuringCR8 = loadU64(dataGPA + 24)
        guard cnt62 == 200 && cnt50 == 201 else {
            fputs("FAIL H1/H2 counts mismatch: cnt62=\(cnt62) cnt50=\(cnt50)\n", stderr)
            return 4
        }
        guard snap50DuringCR8 == 200 else {
            fputs("FAIL H2 CR8=6 did not mask 0x50: snap=\(snap50DuringCR8)\n", stderr)
            return 5
        }
        guard hostMsrWrites.isEmpty else {
            fputs("FAIL H3a unexpected write_msr hostcall during EL1 STIMER0/HC_BOUNDARY: \(hostMsrWrites)\n", stderr)
            return 6
        }
        guard as1.hv_stimer_mask == 1 && as1.hv_stimer_cfg.0 == 0x1559 && as1.hv_stimer_cnt.0 == 0x0001_0000_0000_0000 else {
            fputs(String(format: "FAIL H3a bad HC_BOUNDARY stimer handoff: mask=0x%x cfg=0x%llx cnt=0x%llx\n",
                         as1.hv_stimer_mask, as1.hv_stimer_cfg.0, as1.hv_stimer_cnt.0), stderr)
            return 7
        }
        print("PASS H1 real HVF AutoEOI 0x62 + lower-priority 0x50 HC_HLT wakeup (200/200 cycles)")
        print("PASS H2 real HVF CR8 TPR mask/unmask + OP_STI delivery (snap=\(snap50DuringCR8) -> \(cnt50))")
        print("PASS H3a real HVF lockless HC_BOUNDARY hv_stimer_handoff (0 hostcall WRMSRs)")

        // Advance RIP past HLT (1 byte) so guest enters Phase 3b, sync APIC back
        engine_get_state(handle, &st)
        precondition(ptr(st.rip).load(as: UInt8.self) == 0xF4, "expected HLT at boundary RIP")
        guard as1.hlt_boundary_next_rip == st.rip &+ 1 else {
            fputs(String(format: "FAIL H3a bad hlt_boundary_next_rip: got 0x%llx want 0x%llx\n",
                         as1.hlt_boundary_next_rip, st.rip &+ 1), stderr)
            return 14
        }
        st.rip = as1.hlt_boundary_next_rip
        engine_set_state(handle, &st)
        engine_apic_sync_from_host(handle, &as1)

        // Run 2: Phase 3b -> CLI; HLT -> stops with ENGINE_RUN_FALLBACK (FB_HLT)
        // Because as1 carried hv_stimer_mask=1 into engine_apic_sync_from_host(), EL1 adopts
        // STIMER0 symmetrically on re-entry: STIMER0 CONFIG/COUNT writes AND HC_FALLBACK staging
        // must all trigger ZERO hostcall WRMSRs.
        let r2 = engine_run(handle)
        guard r2 == ENGINE_RUN_FALLBACK else {
            fputs("FAIL expected ENGINE_RUN_FALLBACK in Phase 3b, got \(r2)\n", stderr)
            return 8
        }
        var as2 = EngineApicState()
        engine_apic_sync_to_host(handle, &as2)
        guard hostMsrWrites.isEmpty else {
            fputs("FAIL H3b unexpected write_msr hostcall during HC_FALLBACK: \(hostMsrWrites)\n", stderr)
            return 9
        }
        guard as2.hv_stimer_mask == 1 && as2.hv_stimer_cfg.0 == 0x1559 && as2.hv_stimer_cnt.0 == 0x0002_0000_0000_0000 && as2.hlt_boundary_next_rip == 0 else {
            fputs(String(format: "FAIL H3b bad HC_FALLBACK stimer handoff: mask=0x%x cfg=0x%llx cnt=0x%llx hlt_next=0x%llx\n",
                         as2.hv_stimer_mask, as2.hv_stimer_cfg.0, as2.hv_stimer_cnt.0, as2.hlt_boundary_next_rip), stderr)
            return 10
        }
        print("PASS H3b real HVF lockless HC_FALLBACK hv_stimer_handoff (0 hostcall WRMSRs)")

        // Advance past HLT and finish cleanly via port 0xF4
        engine_get_state(handle, &st)
        precondition(ptr(st.rip).load(as: UInt8.self) == 0xF4, "expected HLT at fallback RIP")
        st.rip &+= 1
        engine_set_state(handle, &st)
        engine_apic_sync_from_host(handle, &as2)
        let r3 = engine_run(handle)
        guard r3 == ENGINE_RUN_EXIT && exitCode == 0 else {
            fputs("FAIL expected clean exit, got r3=\(r3) code=\(exitCode)\n", stderr)
            return 13
        }
        engine_destroy(handle)
        free(ram)
        return 0
    }
}

exit(HvfSynicTest().run())
