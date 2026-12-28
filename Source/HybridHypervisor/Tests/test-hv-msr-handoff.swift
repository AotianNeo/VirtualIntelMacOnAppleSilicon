// Real Apple Silicon HVF regression test for bidirectional Hyper-V MSR handoff:
// Exercises compiled monitor.macho + libEngine.a + Engine.swift + api_atomics.c
// across primary + secondary vCPUs (SMP) and engine_forget_all() reset:
//   1. Pre-entry engine_sync_hv_from_host() for GUEST_OS_ID + HYPERCALL + REF_TSC + APIC_ASSIST:
//      - engine_get_hv_state() immediately reflects pending synced state before first engine_run();
//      - EL1 drains on mon_init() under mon_lock(), materializing vmcall;ret stub, RefTSC page
//        (tsc_sequence == 1, tsc_scale != 0), and zeroing APIC assist NO_EOI_REQUIRED dword;
//      - VMCALL (NotifyLongSpinWait, FlushVirtualAddressSpace, FlushVirtualAddressList) runs
//        100% in EL1 with ZERO ENGINE_RUN_FALLBACK;
//      - EL1 WRMSR to HV_MSR_HYPERCALL is readable back via engine_get_hv_state().
//   2. Secondary vCPU (AP) entry with mask == 0 and per-VP APIC_ASSIST sync:
//      - NEVER clobbers partition-wide MSRs or CPU 0's per-VP apic_assist_msr;
//      - AP executes VMCALL on CPU 0's updated hypercall page with ZERO ENGINE_RUN_FALLBACK.
//   3. engine_forget_all() VM reset clears Hyper-V state + pending mailbox cleanly, and
//      post-reset engine_sync_hv_from_host() re-enables VMCALL + RefTSC via host_resync().
//   4. Syncing GUEST_OS_ID = 0 clears hypercall_msr bit 0 per TLFS and disables try_hv_vmcall().
import CEngine
import Engine
import Foundation

final class HvfHyperVHandoffTest {
    nonisolated(unsafe) static var current: HvfHyperVHandoffTest?

    let ramBytes: UInt64 = 16 << 20
    var ram: UnsafeMutableRawPointer!
    var h0: OpaquePointer!
    var h1: OpaquePointer?
    var exitCode: UInt32 = 255

    // Fixed identity-mapped guest physical layout (0..16 MiB, 2 MiB pages)
    let pml4GPA: UInt64       = 0x1000
    let pdptGPA: UInt64       = 0x2000
    let pdGPA: UInt64         = 0x3000
    let gdtGPA: UInt64        = 0x4000
    let dataGPA: UInt64       = 0x6000  // +0..+64 results written by guest
    let code0GPA: UInt64      = 0x7000  // Test 1 guest code (vCPU 0)
    let code1GPA: UInt64      = 0x8000  // Test 2 guest code (vCPU 1)
    let codeRebootGPA: UInt64 = 0x9000  // Test 3 guest code (vCPU 0 post-reset)
    let codeDisableGPA: UInt64 = 0xA000 // Test 4 guest code (vCPU 0 after GUEST_OS_ID=0)
    let stack0Top: UInt64     = 0xD000
    let stack1Top: UInt64     = 0xE000

    let hcGPA1: UInt64        = 0x10000
    let refTscGPA: UInt64     = 0x11000
    let apicAssist0GPA: UInt64 = 0x12000
    let hcGPA2: UInt64        = 0x13000
    let apicAssist1GPA: UInt64 = 0x14000
    let refTscGPA2: UInt64    = 0x15000

    let osId1: UInt64 = 0x0001_0A00_0000_66BC
    let osId2: UInt64 = 0x0002_0B00_0000_7777

    func ptr(_ gpa: UInt64) -> UnsafeMutableRawPointer { ram + Int(gpa) }
    func loadU32(_ gpa: UInt64) -> UInt32 { ptr(gpa).load(as: UInt32.self) }
    func loadU64(_ gpa: UInt64) -> UInt64 { ptr(gpa).load(as: UInt64.self) }
    func storeU32(_ gpa: UInt64, _ v: UInt32) { ptr(gpa).storeBytes(of: v, as: UInt32.self) }
    func storeU64(_ gpa: UInt64, _ v: UInt64) { ptr(gpa).storeBytes(of: v, as: UInt64.self) }

    func u32LE(_ v: UInt32) -> [UInt8] {
        [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 24) & 0xFF)]
    }

    func u64LE(_ v: UInt64) -> [UInt8] {
        (0..<8).map { UInt8((v >> ($0 * 8)) & 0xFF) }
    }

    func writeBytes(_ gpa: UInt64, _ bytes: [UInt8]) {
        bytes.withUnsafeBytes { buf in
            _ = memcpy(ptr(gpa), buf.baseAddress!, buf.count)
        }
    }

    // Emit: mov ecx, msr; rdmsr; shl rdx, 32; or rax, rdx; mov [dstGPA], rax
    func emitRdmsrStore(_ code: inout [UInt8], msr: UInt32, dstGPA: UInt64) {
        code += [0xB9] + u32LE(msr)                // mov ecx, imm32
        code += [0x0F, 0x32]                       // rdmsr
        code += [0x48, 0xC1, 0xE2, 0x20]           // shl rdx, 32
        code += [0x48, 0x09, 0xD0]                 // or rax, rdx
        code += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dstGPA)) // mov [disp32], rax
    }

    // Emit: mov rcx, ctrl; mov rdx, param; mov r8, targetGPA; call r8; mov [dstGPA], rax
    func emitHypercall(_ code: inout [UInt8], ctrl: UInt64, param: UInt64, targetGPA: UInt64, dstGPA: UInt64) {
        code += [0x48, 0xB9] + u64LE(ctrl)         // movabs rcx, ctrl
        code += [0x48, 0xBA] + u64LE(param)        // movabs rdx, param
        code += [0x49, 0xB8] + u64LE(targetGPA)    // movabs r8, targetGPA
        code += [0x41, 0xFF, 0xD0]                 // call r8
        code += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dstGPA)) // mov [disp32], rax
    }

    // Emit: mov eax, lo; mov edx, hi; mov ecx, msr; wrmsr
    func emitWrmsr(_ code: inout [UInt8], msr: UInt32, val: UInt64) {
        code += [0xB8] + u32LE(UInt32(val & 0xFFFF_FFFF))
        code += [0xBA] + u32LE(UInt32(val >> 32))
        code += [0xB9] + u32LE(msr)
        code += [0x0F, 0x30]
    }

    func emitExit(_ code: inout [UInt8], status: UInt8) {
        code += [0xB0, status, 0xE6, 0xF4]         // mov al, status; out 0xF4, al
    }

    func emitStopHlt(_ code: inout [UInt8]) {
        code += [0xFA, 0xF4]                       // cli; hlt -> ENGINE_RUN_FALLBACK (FB_HLT)
    }

    func setupMemory() {
        var mem: UnsafeMutableRawPointer?
        precondition(posix_memalign(&mem, 16384, Int(ramBytes)) == 0 && mem != nil)
        ram = mem!
        memset(ram, 0, Int(ramBytes))

        // Identity-map 0..16 MiB via 2 MiB pages
        storeU64(pml4GPA, pdptGPA | 0x3)
        storeU64(pdptGPA, pdGPA | 0x3)
        for i in 0..<8 {
            storeU64(pdGPA + UInt64(i * 8), UInt64(i << 21) | 0x83)
        }

        // GDT: null, 64-bit code (0x08), data (0x10)
        storeU64(gdtGPA + 0x00, 0)
        storeU64(gdtGPA + 0x08, 0x00AF_9A00_0000_FFFF)
        storeU64(gdtGPA + 0x10, 0x00CF_9200_0000_FFFF)

        // Sentinels for APIC assist pages (EL1 must zero these on drain!)
        storeU32(apicAssist0GPA, 0xDEAD_BEEF)
        storeU32(apicAssist1GPA, 0xCAFE_BABE)

        // Code 0 (vCPU 0, Test 1):
        //   +0x00: result of HVCALL_NOTIFY_LONG_SPIN_WAIT | FAST on hcGPA1
        //   +0x08: result of HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE | FAST on hcGPA1
        //   +0x10: result of HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST | FAST (rep_count=3) on hcGPA1
        //   +0x18: RDMSR GUEST_OS_ID
        //   +0x20: RDMSR HYPERCALL (before EL1 WRMSR)
        //   +0x28: RDMSR REFERENCE_TSC
        //   +0x30: RDMSR APIC_ASSIST_PAGE
        //   Then WRMSR HYPERCALL = hcGPA2 | 1, call hcGPA2 -> store result at +0x38, cli; hlt.
        var c0: [UInt8] = []
        emitHypercall(&c0, ctrl: 0x1_0008, param: 0, targetGPA: hcGPA1, dstGPA: dataGPA + 0x00)
        emitHypercall(&c0, ctrl: 0x1_0002, param: 0, targetGPA: hcGPA1, dstGPA: dataGPA + 0x08)
        emitHypercall(&c0, ctrl: (3 << 32) | 0x1_0003, param: 0, targetGPA: hcGPA1, dstGPA: dataGPA + 0x10)
        emitRdmsrStore(&c0, msr: 0x4000_0000, dstGPA: dataGPA + 0x18)
        emitRdmsrStore(&c0, msr: 0x4000_0001, dstGPA: dataGPA + 0x20)
        emitRdmsrStore(&c0, msr: 0x4000_0021, dstGPA: dataGPA + 0x28)
        emitRdmsrStore(&c0, msr: 0x4000_0073, dstGPA: dataGPA + 0x30)
        emitWrmsr(&c0, msr: 0x4000_0001, val: hcGPA2 | 1)
        emitHypercall(&c0, ctrl: 0x1_0008, param: 0, targetGPA: hcGPA2, dstGPA: dataGPA + 0x38)
        emitStopHlt(&c0)
        writeBytes(code0GPA, c0)

        // Code 1 (vCPU 1, Test 2):
        //   +0x40: result of HVCALL_NOTIFY_LONG_SPIN_WAIT | FAST on hcGPA2
        //   +0x48: RDMSR HYPERCALL
        //   +0x50: RDMSR APIC_ASSIST_PAGE
        var c1: [UInt8] = []
        emitHypercall(&c1, ctrl: 0x1_0008, param: 0, targetGPA: hcGPA2, dstGPA: dataGPA + 0x40)
        emitRdmsrStore(&c1, msr: 0x4000_0001, dstGPA: dataGPA + 0x48)
        emitRdmsrStore(&c1, msr: 0x4000_0073, dstGPA: dataGPA + 0x50)
        emitExit(&c1, status: 0)
        writeBytes(code1GPA, c1)

        // Code Reboot (vCPU 0, Test 3, post engine_forget_all()):
        //   +0x60: result of HVCALL_NOTIFY_LONG_SPIN_WAIT | FAST on hcGPA1
        //   +0x68: RDMSR GUEST_OS_ID
        //   +0x70: RDMSR HYPERCALL
        var cr: [UInt8] = []
        emitHypercall(&cr, ctrl: 0x1_0008, param: 0, targetGPA: hcGPA1, dstGPA: dataGPA + 0x60)
        emitRdmsrStore(&cr, msr: 0x4000_0000, dstGPA: dataGPA + 0x68)
        emitRdmsrStore(&cr, msr: 0x4000_0001, dstGPA: dataGPA + 0x70)
        emitStopHlt(&cr)
        writeBytes(codeRebootGPA, cr)

        // Code Disable (vCPU 0, Test 4, after GUEST_OS_ID=0):
        //   Calls hcGPA1 (still holds vmcall; ret bytes in RAM) -> MUST hit ENGINE_RUN_FALLBACK at hcGPA1!
        var cd: [UInt8] = []
        emitHypercall(&cd, ctrl: 0x1_0008, param: 0, targetGPA: hcGPA1, dstGPA: dataGPA + 0x78)
        emitExit(&cd, status: 0)
        writeBytes(codeDisableGPA, cd)
    }

    func makeOps(hvEnabled: Bool) -> EngineMachineOps {
        let hvOn = hvEnabled
        return EngineMachineOps(
            opaque: UnsafeMutableRawPointer(bitPattern: hvOn ? 1 : 0),
            mmio_read: { _, _, _ in 0 },
            mmio_write: { _, _, _, _ in },
            port_read: { _, _, _ in 0 },
            port_write: { _, port, size, val in
                guard let t = HvfHyperVHandoffTest.current else { return }
                if port == 0xF4 {
                    t.exitCode = size == 1 ? (val & 0xFF) : val
                    if let h = t.h1 { engine_request_exit(h) }
                }
            },
            read_msr: { _, _, _ in false },
            write_msr: { _, _, _ in false },
            cpuid: { opaque, leaf, _, out in
                guard let out else { return }
                out[0] = 0; out[1] = 0; out[2] = 0; out[3] = 0
                guard opaque != nil else { return }
                if leaf == 0x4000_0001 {
                    out[0] = 0x3123_7648 // "Hv#1"
                } else if leaf == 0x4000_0003 {
                    out[0] = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 9) // TIME_REF | APIC_ACCESS | HYPERCALL | VP_INDEX | REF_TSC
                    out[3] = 0
                } else if leaf == 0x4000_0004 {
                    out[0] = (1 << 2) | (1 << 3) | (1 << 5) // TLBFLUSH | APIC_ACCESS | RELAXED
                    out[1] = 0x1FFF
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
    }

    func initState(rip: UInt64, rsp: UInt64) -> EngineX86State {
        var st = EngineX86State()
        st.rip = rip
        st.gpr.4 = rsp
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
        return st
    }

    func runInactiveTest() -> Int32 {
        HvfHyperVHandoffTest.current = self
        setupMemory()
        var cfg = EngineConfig(
            ram_bytes: ramBytes,
            ram_host: ram,
            kernel_model: true,
            precise_flags: true,
            tso: true,
            tzcnt_lzcnt: false,
            ram_below_4g: 0,
            hybrid: true,
            x87_mode: UInt32(ENGINE_X87_MODE_BALANCED))
        var ops = makeOps(hvEnabled: false)
        guard let h = engine_create(&cfg, &ops) else {
            fputs("FAIL T5 engine_create(hvEnabled: false) returned nil\n", stderr)
            return 50
        }
        var want = EngineHyperVState(guest_os_id: osId1, hypercall_msr: hcGPA1 | 1, ref_tsc_msr: refTscGPA | 1, apic_assist_msr: apicAssist0GPA | 1)
        let allMask = UInt32(ENGINE_HV_SYNC_GUEST_OS_ID) | UInt32(ENGINE_HV_SYNC_HYPERCALL) |
                      UInt32(ENGINE_HV_SYNC_REF_TSC) | UInt32(ENGINE_HV_SYNC_APIC_ASSIST)
        engine_sync_hv_from_host(h, &want, allMask)
        var got = EngineHyperVState(guest_os_id: 1, hypercall_msr: 1, ref_tsc_msr: 1, apic_assist_msr: 1)
        engine_get_hv_state(h, &got)
        guard got.guest_os_id == 0 && got.hypercall_msr == 0 && got.ref_tsc_msr == 0 && got.apic_assist_msr == 0 else {
            fputs("FAIL T5 inactive Hyper-V returned non-zero state: \(got)\n", stderr)
            return 51
        }
        engine_destroy(h)
        free(ram)
        print("PASS T5 inactive Hyper-V guest returns zeros and ignores sync safely")
        return 0
    }

    func runMain() -> Int32 {
        HvfHyperVHandoffTest.current = self
        setupMemory()

        var cfg = EngineConfig(
            ram_bytes: ramBytes,
            ram_host: ram,
            kernel_model: true,
            precise_flags: true,
            tso: true,
            tzcnt_lzcnt: false,
            ram_below_4g: 0,
            hybrid: true,
            x87_mode: UInt32(ENGINE_X87_MODE_BALANCED))
        var ops0 = makeOps(hvEnabled: true)
        guard let created = engine_create(&cfg, &ops0) else {
            fputs("FAIL engine_create returned nil\n", stderr)
            return 1
        }
        h0 = created
        engine_prepare_count(h0, 2)
        engine_set_tsc(h0, 0, 0, 0, 1)

        var st0 = initState(rip: code0GPA, rsp: stack0Top)
        engine_set_state(h0, &st0)

        // Test 1: Pre-entry sync of all 4 Hyper-V MSRs BEFORE first engine_run()!
        var sync1 = EngineHyperVState(
            guest_os_id: osId1,
            hypercall_msr: hcGPA1 | 1,
            ref_tsc_msr: refTscGPA | 1,
            apic_assist_msr: apicAssist0GPA | 1)
        let allMask = UInt32(ENGINE_HV_SYNC_GUEST_OS_ID) | UInt32(ENGINE_HV_SYNC_HYPERCALL) |
                      UInt32(ENGINE_HV_SYNC_REF_TSC) | UInt32(ENGINE_HV_SYNC_APIC_ASSIST)
        engine_sync_hv_from_host(h0, &sync1, allMask)

        var pre = EngineHyperVState()
        engine_get_hv_state(h0, &pre)
        guard pre.guest_os_id == osId1 && pre.hypercall_msr == (hcGPA1 | 1) &&
              pre.ref_tsc_msr == (refTscGPA | 1) && pre.apic_assist_msr == (apicAssist0GPA | 1) else {
            fputs("FAIL T1 pre-entry engine_get_hv_state mismatch: \(pre)\n", stderr)
            return 2
        }

        let r1: EngineRunResult = CEngine.engine_run(h0)
        var after1 = EngineX86State()
        engine_get_state(h0, &after1)
        guard r1 == ENGINE_RUN_FALLBACK && ptr(after1.rip).load(as: UInt8.self) == 0xF4 else {
            let err = engine_error_text(h0).map { String(cString: $0) } ?? "(none)"
            fputs(String(format: "FAIL T1 expected stop at HLT (0xF4), got r1=%u rip=0x%llx byte=0x%02x err=%@\n",
                         r1.rawValue, after1.rip, ptr(after1.rip).load(as: UInt8.self), err), stderr)
            return 3
        }
        guard loadU64(dataGPA + 0x00) == 0 &&
              loadU64(dataGPA + 0x08) == 0 &&
              loadU64(dataGPA + 0x10) == (3 << 32) &&
              loadU64(dataGPA + 0x18) == osId1 &&
              loadU64(dataGPA + 0x20) == (hcGPA1 | 1) &&
              loadU64(dataGPA + 0x28) == (refTscGPA | 1) &&
              loadU64(dataGPA + 0x30) == (apicAssist0GPA | 1) &&
              loadU64(dataGPA + 0x38) == 0 else {
            fputs(String(format: "FAIL T1 guest results mismatch: spin=0x%llx flSp=0x%llx flLs=0x%llx os=0x%llx hc=0x%llx tsc=0x%llx aa=0x%llx hc2=0x%llx\n",
                         loadU64(dataGPA + 0x00), loadU64(dataGPA + 0x08), loadU64(dataGPA + 0x10),
                         loadU64(dataGPA + 0x18), loadU64(dataGPA + 0x20), loadU64(dataGPA + 0x28),
                         loadU64(dataGPA + 0x30), loadU64(dataGPA + 0x38)), stderr)
            return 4
        }
        // Verify RefTSC page materialized by EL1 + APIC assist dword zeroed by EL1
        let tscSeq = loadU32(refTscGPA)
        let tscScale = loadU64(refTscGPA + 8)
        let apicAssist0Dword = loadU32(apicAssist0GPA)
        guard tscSeq == 1 && tscScale != 0 && apicAssist0Dword == 0 else {
            fputs(String(format: "FAIL T1 page materialization failed: tscSeq=%u tscScale=0x%llx aa0=0x%x\n",
                         tscSeq, tscScale, apicAssist0Dword), stderr)
            return 5
        }
        // Verify EL1 WRMSR to HV_MSR_HYPERCALL (hcGPA2 | 1) is visible via engine_get_hv_state()
        var post1 = EngineHyperVState()
        engine_get_hv_state(h0, &post1)
        guard post1.guest_os_id == osId1 && post1.hypercall_msr == (hcGPA2 | 1) &&
              post1.ref_tsc_msr == (refTscGPA | 1) && post1.apic_assist_msr == (apicAssist0GPA | 1) else {
            fputs("FAIL T1 post-run engine_get_hv_state mismatch: \(post1)\n", stderr)
            return 6
        }
        print("PASS T1 pre-takeover sync + EL1 VMCALL (0 fallbacks) + RefTSC/APIC-assist init + EL1->host readback")

        // Test 2: Secondary vCPU (AP) on its own thread with mask == 0 + per-VP APIC assist sync
        let sem = DispatchSemaphore(value: 0)
        var apStatus: Int32 = 0
        Thread.detachNewThread {
            var ops1 = self.makeOps(hvEnabled: true)
            guard let sec = engine_create_secondary(self.h0, 1, &ops1) else {
                fputs("FAIL T2 engine_create_secondary returned nil\n", stderr)
                apStatus = 10
                sem.signal()
                return
            }
            self.h1 = sec
            engine_set_tsc(sec, 0, 0, 0, 1)
            var st1 = self.initState(rip: self.code1GPA, rsp: self.stack1Top)
            engine_set_state(sec, &st1)

            // Zero-mask call (simulating AP with untouched env->msr_hv_* == 0) must be a no-op
            var zeroSt = EngineHyperVState()
            engine_sync_hv_from_host(sec, &zeroSt, 0)

            // Sync ONLY AP's per-VP APIC assist page
            var apSync = EngineHyperVState(guest_os_id: 0, hypercall_msr: 0, ref_tsc_msr: 0, apic_assist_msr: self.apicAssist1GPA | 1)
            engine_sync_hv_from_host(sec, &apSync, UInt32(ENGINE_HV_SYNC_APIC_ASSIST))

            var apPre = EngineHyperVState()
            engine_get_hv_state(sec, &apPre)
            guard apPre.guest_os_id == self.osId1 &&
                  apPre.hypercall_msr == (self.hcGPA2 | 1) &&
                  apPre.ref_tsc_msr == (self.refTscGPA | 1) &&
                  apPre.apic_assist_msr == (self.apicAssist1GPA | 1) else {
                fputs("FAIL T2 AP pre-run state clobbered or missing: \(apPre)\n", stderr)
                apStatus = 11
                sem.signal()
                return
            }

            self.exitCode = 255
            let r2: EngineRunResult = CEngine.engine_run(sec)
            guard r2 == ENGINE_RUN_EXIT && self.exitCode == 0 else {
                let err = engine_error_text(sec).map { String(cString: $0) } ?? "(none)"
                fputs("FAIL T2 AP expected ENGINE_RUN_EXIT, got \(r2.rawValue) exitCode=\(self.exitCode) err=\(err)\n", stderr)
                apStatus = 12
                sem.signal()
                return
            }
            guard self.loadU64(self.dataGPA + 0x40) == 0 &&
                  self.loadU64(self.dataGPA + 0x48) == (self.hcGPA2 | 1) &&
                  self.loadU64(self.dataGPA + 0x50) == (self.apicAssist1GPA | 1) &&
                  self.loadU32(self.apicAssist1GPA) == 0 else {
                fputs("FAIL T2 AP guest results or APIC assist zeroing mismatch\n", stderr)
                apStatus = 13
                sem.signal()
                return
            }
            sem.signal()
        }
        sem.wait()
        if apStatus != 0 { return apStatus }

        // Confirm CPU 0's per-VP apic_assist_msr was NOT clobbered by AP sync
        var bspAfterAp = EngineHyperVState()
        engine_get_hv_state(h0, &bspAfterAp)
        guard bspAfterAp.guest_os_id == osId1 &&
              bspAfterAp.hypercall_msr == (hcGPA2 | 1) &&
              bspAfterAp.apic_assist_msr == (apicAssist0GPA | 1) else {
            fputs("FAIL T2 BSP state clobbered by AP: \(bspAfterAp)\n", stderr)
            return 14
        }
        print("PASS T2 AP mask==0 + per-VP APIC_ASSIST preserves partition MSRs & executes VMCALL (0 fallbacks)")

        // Test 2b: Partial partition-wide sync (REF_TSC only) must NOT clobber EL1-updated HYPERCALL (hcGPA2 | 1)
        var partialRefTsc = EngineHyperVState(guest_os_id: 0, hypercall_msr: 0, ref_tsc_msr: refTscGPA2 | 1, apic_assist_msr: 0)
        engine_sync_hv_from_host(h0, &partialRefTsc, UInt32(ENGINE_HV_SYNC_REF_TSC))
        var prePartial = EngineHyperVState()
        engine_get_hv_state(h0, &prePartial)
        guard prePartial.guest_os_id == osId1 &&
              prePartial.hypercall_msr == (hcGPA2 | 1) &&
              prePartial.ref_tsc_msr == (refTscGPA2 | 1) &&
              prePartial.apic_assist_msr == (apicAssist0GPA | 1) else {
            fputs("FAIL T2b partial REF_TSC sync clobbered sibling MSRs pre-drain: \(prePartial)\n", stderr)
            return 15
        }
        // Resume h0 at code1GPA (calls hcGPA2 + reads HYPERCALL/APIC_ASSIST, then HLT? reuse codeRebootGPA style or verify drain via h0)
        // Drive EL1 drain on h0 via code0's hcGPA2 call + RDMSR by pointing RIP at a minimal block at 0xB000
        let codePartialGPA: UInt64 = 0xB000
        var cp: [UInt8] = []
        emitHypercall(&cp, ctrl: 0x1_0008, param: 0, targetGPA: hcGPA2, dstGPA: dataGPA + 0x80)
        emitRdmsrStore(&cp, msr: 0x4000_0001, dstGPA: dataGPA + 0x88)
        emitRdmsrStore(&cp, msr: 0x4000_0021, dstGPA: dataGPA + 0x90)
        emitStopHlt(&cp)
        writeBytes(codePartialGPA, cp)
        var stPartial = initState(rip: codePartialGPA, rsp: stack0Top)
        engine_set_state(h0, &stPartial)
        let r2b: EngineRunResult = CEngine.engine_run(h0)
        var after2b = EngineX86State()
        engine_get_state(h0, &after2b)
        guard r2b == ENGINE_RUN_FALLBACK && ptr(after2b.rip).load(as: UInt8.self) == 0xF4 &&
              loadU64(dataGPA + 0x80) == 0 &&
              loadU64(dataGPA + 0x88) == (hcGPA2 | 1) &&
              loadU64(dataGPA + 0x90) == (refTscGPA2 | 1) &&
              loadU32(refTscGPA2) == 2 &&
              loadU64(refTscGPA2 + 8) != 0 else {
            fputs(String(format: "FAIL T2b partial REF_TSC drain failed: r2b=%u rip=0x%llx hc=0x%llx hcMsr=0x%llx tscMsr=0x%llx seq=%u\n",
                         r2b.rawValue, after2b.rip, loadU64(dataGPA + 0x80), loadU64(dataGPA + 0x88),
                         loadU64(dataGPA + 0x90), loadU32(refTscGPA2)), stderr)
            return 16
        }
        print("PASS T2b partial REF_TSC sync preserves EL1-updated HYPERCALL (hcGPA2) and bumps RefTSC seq=2")

        // Test 3: VM reset via engine_forget_all() clears state, and post-reset sync works via host_resync()
        engine_forget_all(h0)
        var afterReset0 = EngineHyperVState()
        var afterReset1 = EngineHyperVState()
        engine_get_hv_state(h0, &afterReset0)
        if let h1 { engine_get_hv_state(h1, &afterReset1) }
        guard afterReset0.guest_os_id == 0 && afterReset0.hypercall_msr == 0 &&
              afterReset0.ref_tsc_msr == 0 && afterReset0.apic_assist_msr == 0 &&
              afterReset1.apic_assist_msr == 0 else {
            fputs("FAIL T3 engine_forget_all did not zero Hyper-V state: cpu0=\(afterReset0) cpu1=\(afterReset1)\n", stderr)
            return 20
        }

        // Wipe guest hypercall & RefTSC pages to prove post-reset host_resync() re-materializes them
        memset(ptr(hcGPA1), 0, 4096)
        memset(ptr(refTscGPA), 0, 4096)

        var syncReboot = EngineHyperVState(
            guest_os_id: osId2,
            hypercall_msr: hcGPA1 | 1,
            ref_tsc_msr: refTscGPA | 1,
            apic_assist_msr: 0)
        let partMask = UInt32(ENGINE_HV_SYNC_GUEST_OS_ID) | UInt32(ENGINE_HV_SYNC_HYPERCALL) | UInt32(ENGINE_HV_SYNC_REF_TSC)
        engine_sync_hv_from_host(h0, &syncReboot, partMask)

        var stReboot = initState(rip: codeRebootGPA, rsp: stack0Top)
        engine_set_state(h0, &stReboot)
        let r3: EngineRunResult = CEngine.engine_run(h0)
        var after3 = EngineX86State()
        engine_get_state(h0, &after3)
        guard r3 == ENGINE_RUN_FALLBACK && ptr(after3.rip).load(as: UInt8.self) == 0xF4 else {
            fputs(String(format: "FAIL T3 expected post-reset stop at HLT (0xF4), got r3=%u rip=0x%llx byte=0x%02x\n",
                         r3.rawValue, after3.rip, ptr(after3.rip).load(as: UInt8.self)), stderr)
            return 21
        }
        guard loadU64(dataGPA + 0x60) == 0 &&
              loadU64(dataGPA + 0x68) == osId2 &&
              loadU64(dataGPA + 0x70) == (hcGPA1 | 1) &&
              loadU32(refTscGPA) == 1 &&
              loadU64(refTscGPA + 8) != 0 else {
            fputs(String(format: "FAIL T3 post-reset results mismatch: hc=0x%llx os=0x%llx hcMsr=0x%llx tscSeq=%u\n",
                         loadU64(dataGPA + 0x60), loadU64(dataGPA + 0x68), loadU64(dataGPA + 0x70), loadU32(refTscGPA)), stderr)
            return 22
        }
        var post3 = EngineHyperVState()
        engine_get_hv_state(h0, &post3)
        guard post3.guest_os_id == osId2 && post3.hypercall_msr == (hcGPA1 | 1) && post3.ref_tsc_msr == (refTscGPA | 1) else {
            fputs("FAIL T3 post-reset engine_get_hv_state mismatch: \(post3)\n", stderr)
            return 23
        }
        print("PASS T3 engine_forget_all() reset + post-reset host_resync() re-materializes VMCALL & RefTSC (0 VMCALL fallbacks)")

        // Test 4: Syncing GUEST_OS_ID = 0 disables hypercall_msr bit 0 per TLFS and causes VMCALL to fall back
        var syncOff = EngineHyperVState(guest_os_id: 0, hypercall_msr: hcGPA1 | 1, ref_tsc_msr: 0, apic_assist_msr: 0)
        engine_sync_hv_from_host(h0, &syncOff, UInt32(ENGINE_HV_SYNC_GUEST_OS_ID))
        var preOff = EngineHyperVState()
        engine_get_hv_state(h0, &preOff)
        guard preOff.guest_os_id == 0 && (preOff.hypercall_msr & 1) == 0 else {
            fputs("FAIL T4 GUEST_OS_ID=0 did not clear hypercall enable bit in engine_get_hv_state: \(preOff)\n", stderr)
            return 30
        }
        var stDis = initState(rip: codeDisableGPA, rsp: stack0Top)
        engine_set_state(h0, &stDis)
        let r4: EngineRunResult = CEngine.engine_run(h0)
        var after4 = EngineX86State()
        engine_get_state(h0, &after4)
        guard r4 == ENGINE_RUN_FALLBACK && after4.rip == hcGPA1 else {
            fputs(String(format: "FAIL T4 expected ENGINE_RUN_FALLBACK at VMCALL (0x%llx) after GUEST_OS_ID=0, got r4=%u rip=0x%llx\n",
                         hcGPA1, r4.rawValue, after4.rip), stderr)
            return 31
        }
        var post4 = EngineHyperVState()
        engine_get_hv_state(h0, &post4)
        guard post4.guest_os_id == 0 && (post4.hypercall_msr & 1) == 0 else {
            fputs("FAIL T4 post-drain state mismatch: \(post4)\n", stderr)
            return 32
        }
        print("PASS T4 GUEST_OS_ID=0 clears hypercall enable bit per TLFS & rejects VMCALL cleanly")

        if let h1 { engine_destroy(h1) }
        engine_destroy(h0)
        free(ram)
        return 0
    }
}

if CommandLine.arguments.contains("--no-hv") {
    exit(HvfHyperVHandoffTest().runInactiveTest())
} else {
    exit(HvfHyperVHandoffTest().runMain())
}
