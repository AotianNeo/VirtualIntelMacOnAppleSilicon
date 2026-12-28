// Real Apple Silicon HVF hardware regression test for EL1 classic SynIC message-mode
// Hyper-V synthetic timers (DirectMode = 0, SINT0..15, SIMP 0x40000083):
//   1. Works with HV_MSR_SCONTROL == 0 and WITHOUT HV_FEAT_STIMER_DIRECT_EDX (matching
//      Windows 8/8.1/10/11 hal.dll); verifies engine_hv_fast_stimer_enabled() == true,
//      exact 40-byte HV_MESSAGE_TIMER_EXPIRED layout, SINT3 vector delivery, and ZERO
//      host RDMSR/WRMSR on STIMER0 across 8 ENGINE_RUN_BOUNDARY round-trips.
//   2. Honors HV_SINT_AUTO_EOI (bit 17): higher-priority SINT4 (vector 0x62, AutoEOI=1)
//      fires without guest EOI and never blocks lower-priority SINT3 (vector 0x51).
//   3. Busy-slot handling + lossless boundary pending handoff: when SIMP[3].message_type != 0,
//      EL1 sets HV_MESSAGE_FLAG_PENDING (bit 40) without overwriting payload, preserves
//      hv_stimer_pending_mask + hv_stimer_pending_exp across ENGINE_RUN_BOUNDARY, and drains
//      immediately once the guest clears message_type=0 and writes HV_MSR_EOM (0x40000084).
//   4. Periodic classic message-mode STIMER2 (15ms period, SINT3) preserves phase across
//      rapid 2ms boundary kicks with zero host STIMER2 MSR calls.
//   5. Pre-entry engine_apic_sync_from_host -> engine_apic_sync_to_host preserves
//      hv_stimer_pending_mask and hv_stimer_pending_exp losslessly.
//   6. Non-fast-owned STIMER3_CONFIG=0 followed by STIMER3_COUNT=0 writes performs zero
//      spurious host HC_RDMSR(STIMER3_CONFIG) probes; enabling STIMER3 with COUNT=0 clears ENABLE.
//   7. Multi-timer same-SINT pending chain: STIMER0 + STIMER1 both expire while SIMP[3] is busy;
//      draining STIMER0 sets HV_MESSAGE_FLAG_PENDING so ISR auto-issues EOM and drains STIMER1.
//   8. Masking SINT3 buffers expiry in msg_pending; unmasking SINT3 drains immediately on WRMSR.
//   9. Clearing/disarming/re-arming STIMER0 via CONFIG=0, non-zero CONFIG (ENABLE=0), COUNT=0,
//      or future COUNT clears stale msg_pending so subsequent EOM writes neither corrupt SIMP[0]
//      nor inject spurious SINT0/SINT3 interrupts.
import CEngine
import Engine
import Foundation

final class HvfStimerSynicMsgTest {
    nonisolated(unsafe) static var current: HvfStimerSynicMsgTest?
    let ramBytes: UInt64 = 16 << 20
    var ram: UnsafeMutableRawPointer!
    var handle: OpaquePointer!
    var hostRdmsrs: [UInt32] = []
    var hostWrmsrs: [(UInt32, UInt64)] = []
    var mockHostMsrs: [UInt32: UInt64] = [:]
    var exitCode: UInt32 = 255

    let pml4GPA: UInt64   = 0x1000
    let pdptGPA: UInt64   = 0x2000
    let pdGPA: UInt64     = 0x3000
    let gdtGPA: UInt64    = 0x4000
    let idtGPA: UInt64    = 0x5000
    let idtrGPA: UInt64   = 0x5F00
    // Data layout at dataGPA (0x6000):
    //   +0x00: cnt_51 (SINT3 hits)
    //   +0x08: cnt_62 (SINT4 AutoEOI hits)
    //   +0x10: last_programmed_cnt0
    //   +0x18: iters (boundary loop count)
    //   +0x20: busy_check_hdr (64-bit header snapshot while SIMP[3] was busy)
    //   +0x28: busy_check_cnt51 (cnt_51 snapshot while SIMP[3] was busy)
    //   +0x30: periodic_t2_hits (number of SINT3 messages with timer_index == 2)
    //   +0x38: rdmsr_st3_cfg (readback after enabling STIMER3 with COUNT==0)
    //   +0x40..+0x67: captured 40-byte HV_MESSAGE_TIMER_EXPIRED from SINT3
    //   +0x70: t1_sint3_hits (number of SINT3 messages with timer_index == 1)
    //   +0x78: pending_flag_seen (number of SINT3 messages delivered with HV_MESSAGE_FLAG_PENDING == 1)
    //   +0x80: masked_cnt51_snap (cnt_51 snapshot while SINT3 was masked)
    //   +0x88: cnt_50 (SINT0 hits — must remain 0 in Scenario 9!)
    //   +0x90: clear_pending_delta51 (cnt_51 delta across Scenario 9a..9d EOMs — must be 0!)
    let dataGPA: UInt64   = 0x6000
    let codeGPA: UInt64   = 0x7000
    let isr50GPA: UInt64  = 0x7700
    let isr51GPA: UInt64  = 0x7800
    let isr62GPA: UInt64  = 0x7A00
    let stackTop: UInt64  = 0x9000
    let simpGPA: UInt64   = 0xA000 // 4 KiB SynIC Message Page (slot s = simpGPA + s * 256)

    let msrTimeRef: UInt32    = 0x4000_0020
    let msrSimp: UInt32       = 0x4000_0083
    let msrEom: UInt32        = 0x4000_0084
    let msrSint0: UInt32      = 0x4000_0090
    let msrSint3: UInt32      = 0x4000_0093
    let msrSint4: UInt32      = 0x4000_0094
    let msrStimer0Cfg: UInt32 = 0x4000_00B0
    let msrStimer0Cnt: UInt32 = 0x4000_00B1
    let msrStimer1Cfg: UInt32 = 0x4000_00B2
    let msrStimer1Cnt: UInt32 = 0x4000_00B3
    let msrStimer2Cfg: UInt32 = 0x4000_00B4
    let msrStimer2Cnt: UInt32 = 0x4000_00B5
    let msrStimer3Cfg: UInt32 = 0x4000_00B6
    let msrStimer3Cnt: UInt32 = 0x4000_00B7

    // Classic message-mode configs (DirectMode = 0, SINTx in bits 19:16):
    let stimer0Sint3AutoCfg: UInt64 = (3 << 16) | (1 << 3)              // SINT3 | AutoEnable
    let stimer1Sint4AutoCfg: UInt64 = (4 << 16) | (1 << 3)              // SINT4 | AutoEnable
    let stimer2Sint3PerCfg: UInt64  = (3 << 16) | (1 << 1) | (1 << 0)   // SINT3 | Periodic | Enable

    var capturedFirstMsg = [UInt64](repeating: 0, count: 5)
    var capturedFirstExp: UInt64 = 0
    var capturedDrainedMsg = [UInt64](repeating: 0, count: 5)
    var sawPendingBoundary = false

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

    // Arm STIMER[idx] to TIME_REF_COUNT + delta100ns and optionally record programmed value.
    func emitArmRelative(_ c: inout [UInt8], countMsr: UInt32, delta100ns: UInt32, recordGPA: UInt64? = nil) {
        c += [0xB9] + u32LE(msrTimeRef)
        c += [0x0F, 0x32]                              // rdmsr TIME_REF_COUNT -> edx:eax
        c += [0x48, 0xC1, 0xE2, 0x20]                  // shl rdx, 32
        c += [0x48, 0x09, 0xD0]                        // or rax, rdx
        c += [0x48, 0x05] + u32LE(delta100ns)          // add rax, delta100ns
        if let rec = recordGPA {
            c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(rec))
        }
        c += [0x48, 0x89, 0xC2]                        // mov rdx, rax
        c += [0x48, 0xC1, 0xEA, 0x20]                  // shr rdx, 32
        c += [0xB9] + u32LE(countMsr)
        c += [0x0F, 0x30]                              // wrmsr STIMERx_COUNT
    }

    // SINT3 ISR (vector 0x51, normal EOI):
    //   1. Copy 40-byte SIMP[3] message to dataGPA + 0x40
    //   2. If timer_index (dword at SIMP[3]+16) == 2, inc [dataGPA + 0x30]
    //   3. HalpHvTimerAcknowledgeInterrupt sequence: clear message_type=0, test message_flags & 1 -> EOM if set
    //   4. Increment [dataGPA + 0], write x2APIC EOI, iretq
    func emitIsrSint3() -> [UInt8] {
        let slot3 = UInt32(simpGPA + 3 * 256)
        let cap = UInt32(dataGPA + 0x40)
        var isr: [UInt8] = []
        isr += [0x50, 0x51, 0x52, 0x53]                // push rax; push rcx; push rdx; push rbx
        // Copy 5 qwords (40 bytes) from SIMP[3] to dataGPA + 0x40
        for q in 0..<5 {
            let off = UInt32(q * 8)
            isr += [0x48, 0x8B, 0x04, 0x25] + u32LE(slot3 + off)
            isr += [0x48, 0x89, 0x04, 0x25] + u32LE(cap + off)
        }
        // Check timer_index == 2 (dword at slot3 + 16)
        isr += [0x8B, 0x04, 0x25] + u32LE(slot3 + 16)
        isr += [0x83, 0xF8, 0x02]                      // cmp eax, 2
        isr += [0x75, 0x08]                            // jne +8 (skip inc qword [dataGPA+0x30])
        isr += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x30)) // 8 bytes
        // Check timer_index == 1 (for Scenario 7 same-SINT multi-timer chain)
        isr += [0x83, 0xF8, 0x01]                      // cmp eax, 1
        isr += [0x75, 0x08]                            // jne +8
        isr += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x70)) // 8 bytes
        // Clear message_type = 0 (32-bit store, exact Windows hal.dll pattern)
        isr += [0xC7, 0x04, 0x25] + u32LE(slot3) + u32LE(0)
        // Check message_flags (byte at slot3 + 5) & 1 -> count pending_flag_seen & issue EOM
        isr += [0xF6, 0x04, 0x25] + u32LE(slot3 + 5) + [0x01]
        isr += [0x74, 0x13]                            // jz +19 (skip inc + EOM)
        isr += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x78)) // 8 bytes
        isr += [0x31, 0xC0, 0x31, 0xD2]                // 4 bytes
        isr += [0xB9] + u32LE(msrEom)                  // 5 bytes
        isr += [0x0F, 0x30]                            // 2 bytes -> total 19 bytes
        // Increment [dataGPA + 0]
        isr += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0))
        // Write x2APIC EOI
        isr += [0x31, 0xC0, 0x31, 0xD2]
        isr += [0xB9] + u32LE(0x80B)
        isr += [0x0F, 0x30]
        isr += [0x5B, 0x5A, 0x59, 0x58, 0x48, 0xCF]    // pop rbx; pop rdx; pop rcx; pop rax; iretq
        return isr
    }

    // SINT0 ISR (vector 0x50, edge EOI — canary for stale msg_pending leaking to SINT0):
    func emitIsrSint0() -> [UInt8] {
        var isr: [UInt8] = []
        isr += [0x50, 0x51, 0x52]
        isr += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x88))
        isr += [0x31, 0xC0, 0x31, 0xD2]
        isr += [0xB9] + u32LE(0x80B)
        isr += [0x0F, 0x30]
        isr += [0x5A, 0x59, 0x58, 0x48, 0xCF]
        return isr
    }

    // SINT4 ISR (vector 0x62, HV_SINT_AUTO_EOI=1 -> MUST NOT write x2APIC EOI):
    func emitIsrSint4AutoEoi() -> [UInt8] {
        let slot4 = UInt32(simpGPA + 4 * 256)
        var isr: [UInt8] = []
        isr += [0x50, 0x51, 0x52]                      // push rax; push rcx; push rdx
        // Clear SIMP[4].message_type = 0
        isr += [0xC7, 0x04, 0x25] + u32LE(slot4) + u32LE(0)
        // Increment [dataGPA + 8]
        isr += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(dataGPA + 8))
        // Intentionally NO x2APIC EOI!
        isr += [0x5A, 0x59, 0x58, 0x48, 0xCF]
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

        setIDTEntry(vector: 0x50, target: isr50GPA)
        setIDTEntry(vector: 0x51, target: isr51GPA)
        setIDTEntry(vector: 0x62, target: isr62GPA)

        var idtr = [UInt8](repeating: 0, count: 10)
        idtr[0] = 0xFF; idtr[1] = 0x0F
        for b in 0..<8 { idtr[2 + b] = UInt8((idtGPA >> (b * 8)) & 0xFF) }
        writeBytes(idtrGPA, idtr)

        writeBytes(isr50GPA, emitIsrSint0())
        writeBytes(isr51GPA, emitIsrSint3())
        writeBytes(isr62GPA, emitIsrSint4AutoEoi())

        let slot3 = UInt32(simpGPA + 3 * 256)
        var c: [UInt8] = []
        // lidt [idtrGPA]; sti
        c += [0x0F, 0x01, 0x1C, 0x25] + u32LE(UInt32(idtrGPA))
        c += [0xFB]

        // Intentionally leave HV_MSR_SCONTROL == 0! Only enable SIMP and unmask SINT3/SINT4.
        emitWrmsrImm(&c, msr: msrSimp, val: simpGPA | 1)
        emitWrmsrImm(&c, msr: msrSint3, val: 0x51)                     // unmasked, edge EOI
        emitWrmsrImm(&c, msr: msrSint4, val: (1 << 17) | 0x62)         // unmasked, HV_SINT_AUTO_EOI

        // Scenario 6 check: disabled STIMER3_CONFIG=0 followed by 5 STIMER3_COUNT=0 writes
        // must NOT trigger host HC_RDMSR(STIMER3_CONFIG) probes.
        emitWrmsrImm(&c, msr: msrStimer3Cfg, val: 0)
        for _ in 0..<5 {
            emitWrmsrImm(&c, msr: msrStimer3Cnt, val: 0)
        }

        // Scenario 1: claim classic message-mode STIMER0 on SINT3, signal port 0xF8 = 1 to reset counters.
        emitWrmsrImm(&c, msr: msrStimer0Cfg, val: stimer0Sint3AutoCfg)
        c += [0xB0, 0x01, 0xE6, 0xF8]                                  // host checks & resets counters

        // Fire STIMER0 (+4ms) and verify full 40-byte HV_MESSAGE_TIMER_EXPIRED payload!
        emitArmRelative(&c, countMsr: msrStimer0Cnt, delta100ns: 40_000, recordGPA: dataGPA + 0x10)
        let wait1 = c.count
        c += [0x48, 0x83, 0x3C, 0x25] + u32LE(UInt32(dataGPA + 0)) + [0x01]
        c += [0x72, UInt8(bitPattern: Int8(wait1 - (c.count + 2)))]
        c += [0xB0, 0x02, 0xE6, 0xF8]                                  // host snapshots first message

        // Reprogram STIMER0 across 8 consecutive ENGINE_RUN_BOUNDARY round-trips: 0 host MSRs!
        c += [0x41, 0xBC] + u32LE(8)                                   // mov r12d, 8
        let loop1 = c.count
        c += [0xB0, 0x03, 0xE6, 0xF8]                                  // request boundary
        c += [0x90, 0x90]
        emitArmRelative(&c, countMsr: msrStimer0Cnt, delta100ns: 50_000_000) // +5s
        c += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x18))  // inc [iters]
        c += [0x41, 0xFF, 0xCC]                                        // dec r12d
        let rel1 = Int32(loop1 - (c.count + 6))
        c += [0x0F, 0x85] + u32LE(UInt32(bitPattern: rel1))

        // Scenario 2: SINT4 AutoEOI (vector 0x62 > 0x51), then lower-priority SINT3 (vector 0x51).
        emitWrmsrImm(&c, msr: msrStimer1Cfg, val: stimer1Sint4AutoCfg)
        emitWrmsrImm(&c, msr: msrStimer1Cnt, val: 1)                   // immediate past expiry -> vector 0x62
        let wait62 = c.count
        c += [0x48, 0x83, 0x3C, 0x25] + u32LE(UInt32(dataGPA + 8)) + [0x01]
        c += [0x72, UInt8(bitPattern: Int8(wait62 - (c.count + 2)))]
        // Now fire lower-priority SINT3 (0x51): only succeeds if 0x62 honored AutoEOI!
        emitWrmsrImm(&c, msr: msrStimer0Cnt, val: 1)
        let wait51_2 = c.count
        c += [0x48, 0x83, 0x3C, 0x25] + u32LE(UInt32(dataGPA + 0)) + [0x02]
        c += [0x72, UInt8(bitPattern: Int8(wait51_2 - (c.count + 2)))]

        // Scenario 3: Busy SIMP[3] slot -> PENDING flag (bit 40) + boundary handoff + EOM drain.
        // Write message_type = 0x12345678, payload_size=0, message_flags=0 into SIMP[3].
        c += [0x48, 0xB8] + u32LE(0x1234_5678) + u32LE(0)              // mov rax, 0x12345678
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(slot3)
        // Arm STIMER0 to past count = 12345 -> must NOT fire ISR 0x51, must set bit 40!
        emitWrmsrImm(&c, msr: msrStimer0Cnt, val: 12345)
        // Snapshot SIMP[3] header and cnt_51 while busy
        c += [0x48, 0x8B, 0x04, 0x25] + u32LE(slot3)
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x20))
        c += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0))
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x28))
        // Force a boundary WHILE msg_pending is true -> host verifies hv_stimer_pending_mask & exp!
        c += [0xB0, 0x04, 0xE6, 0xF8]
        c += [0x90, 0x90]
        // Clear SIMP[3].message_type = 0 and write HV_MSR_EOM -> EL1 drains STIMER0 immediately!
        c += [0xC7, 0x04, 0x25] + u32LE(slot3) + u32LE(0)
        emitWrmsrImm(&c, msr: msrEom, val: 0)
        let wait51_3 = c.count
        c += [0x48, 0x83, 0x3C, 0x25] + u32LE(UInt32(dataGPA + 0)) + [0x03]
        c += [0x72, UInt8(bitPattern: Int8(wait51_3 - (c.count + 2)))]
        c += [0xB0, 0x06, 0xE6, 0xF8]                                  // host snapshots drained message

        // Scenario 4: Periodic classic message-mode STIMER2 (15ms period, SINT3) across rapid 2ms kicks.
        emitWrmsrImm(&c, msr: msrStimer2Cnt, val: 150_000)
        emitWrmsrImm(&c, msr: msrStimer2Cfg, val: stimer2Sint3PerCfg)
        c += [0xB0, 0x05, 0xE6, 0xF8]                                  // host resets STIMER2 counters & kicks 2ms boundaries
        let waitPer = c.count
        c += [0x48, 0x83, 0x3C, 0x25] + u32LE(UInt32(dataGPA + 0x30)) + [0x02]
        c += [0x72, UInt8(bitPattern: Int8(waitPer - (c.count + 2)))]

        // Disarm STIMER2 before Scenarios 6b/7/8
        emitWrmsrImm(&c, msr: msrStimer2Cfg, val: 0)

        // Scenario 6b: Enabling STIMER3 with COUNT == 0 must clear ENABLE bit per TLFS 12.6
        emitWrmsrImm(&c, msr: msrStimer3Cfg, val: (3 << 16) | 1)
        emitRdmsrStore(&c, msr: msrStimer3Cfg, dstGPA: dataGPA + 0x38)
        emitWrmsrImm(&c, msr: msrStimer3Cfg, val: 0)

        // Scenario 7: Multi-timer same-SINT pending chain (STIMER0 + STIMER1 both on SINT3).
        // Occupy SIMP[3], expire both STIMER0 (11111) and STIMER1 (22222), then clear message_type=0
        // and write ONE EOM: STIMER0 must deliver with HV_MESSAGE_FLAG_PENDING=1 so ISR auto-drains STIMER1!
        emitWrmsrImm(&c, msr: msrStimer1Cfg, val: stimer0Sint3AutoCfg) // switch STIMER1 to SINT3 | AutoEnable
        c += [0x48, 0xB8] + u32LE(0xCAFE_0001) + u32LE(0)
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(slot3)
        emitWrmsrImm(&c, msr: msrStimer0Cnt, val: 11111)
        emitWrmsrImm(&c, msr: msrStimer1Cnt, val: 22222)
        c += [0xC7, 0x04, 0x25] + u32LE(slot3) + u32LE(0)
        emitWrmsrImm(&c, msr: msrEom, val: 0)
        let waitT1 = c.count
        c += [0x48, 0x83, 0x3C, 0x25] + u32LE(UInt32(dataGPA + 0x70)) + [0x01]
        c += [0x72, UInt8(bitPattern: Int8(waitT1 - (c.count + 2)))]

        // Scenario 8: Mask SINT3, expire STIMER0 -> must buffer in msg_pending; unmask SINT3 -> drains on WRMSR!
        emitWrmsrImm(&c, msr: msrSint3, val: (1 << 16) | 0x51)         // mask SINT3
        c += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0))     // mov rax, [cnt_51]
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x80))  // save baseline before masked expiry
        emitWrmsrImm(&c, msr: msrStimer0Cnt, val: 33333)               // expires while SINT3 masked
        c += [0x90, 0x90, 0x90, 0x90]
        // Compare [cnt_51] against baseline (still equal while masked) -> store delta into [dataGPA+0x80]
        c += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0))
        c += [0x48, 0x2B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x80))
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x80))  // must be 0!
        // Record target = [cnt_51] + 1 in r13, then unmask SINT3 and wait for drain!
        c += [0x4C, 0x8B, 0x2C, 0x25] + u32LE(UInt32(dataGPA + 0))     // mov r13, [cnt_51]
        c += [0x49, 0xFF, 0xC5]                                        // inc r13
        emitWrmsrImm(&c, msr: msrSint3, val: 0x51)                     // unmask SINT3 -> drains STIMER0 immediately!
        let waitUnmask = c.count
        c += [0x4C, 0x39, 0x2C, 0x25] + u32LE(UInt32(dataGPA + 0))     // cmp [cnt_51], r13
        c += [0x72, UInt8(bitPattern: Int8(waitUnmask - (c.count + 2)))]

        // Scenario 9: Unmask SINT0 (0x50) as canary and verify STIMER0_CONFIG=0, non-zero
        // STIMER0_CONFIG (ENABLE=0), STIMER0_COUNT=0, and future STIMER0_COUNT re-arm ALL clear
        // stale msg_pending so EOM neither corrupts SIMP[0] nor fires spurious SINT0/SINT3 IRQs.
        emitWrmsrImm(&c, msr: msrSint0, val: 0x50)
        c += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0))
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x90))  // baseline cnt_51

        // 9a: busy SIMP[3] + expired STIMER0 -> STIMER0_CONFIG = 0 -> clear SIMP[3] + EOM
        c += [0x48, 0xB8] + u32LE(0xBEEF_0001) + u32LE(0)
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(slot3)
        emitWrmsrImm(&c, msr: msrStimer0Cnt, val: 12345)
        emitWrmsrImm(&c, msr: msrStimer0Cfg, val: 0)
        c += [0xC7, 0x04, 0x25] + u32LE(slot3) + u32LE(0)
        emitWrmsrImm(&c, msr: msrEom, val: 0)

        // 9b: busy SIMP[3] + expired STIMER0 -> non-zero CONFIG (ENABLE=0) -> clear SIMP[3] + EOM
        emitWrmsrImm(&c, msr: msrStimer0Cfg, val: stimer0Sint3AutoCfg)
        c += [0x48, 0xB8] + u32LE(0xBEEF_0002) + u32LE(0)
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(slot3)
        emitWrmsrImm(&c, msr: msrStimer0Cnt, val: 12345)
        emitWrmsrImm(&c, msr: msrStimer0Cfg, val: stimer0Sint3AutoCfg) // non-direct, ENABLE=0
        c += [0xC7, 0x04, 0x25] + u32LE(slot3) + u32LE(0)
        emitWrmsrImm(&c, msr: msrEom, val: 0)

        // 9c: busy SIMP[3] + expired STIMER0 -> STIMER0_COUNT = 0 -> clear SIMP[3] + EOM
        c += [0x48, 0xB8] + u32LE(0xBEEF_0003) + u32LE(0)
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(slot3)
        emitWrmsrImm(&c, msr: msrStimer0Cnt, val: 12345)
        emitWrmsrImm(&c, msr: msrStimer0Cnt, val: 0)
        c += [0xC7, 0x04, 0x25] + u32LE(slot3) + u32LE(0)
        emitWrmsrImm(&c, msr: msrEom, val: 0)

        // 9d: busy SIMP[3] + expired STIMER0 -> re-arm STIMER0_COUNT (+5s) -> clear SIMP[3] + EOM
        c += [0x48, 0xB8] + u32LE(0xBEEF_0004) + u32LE(0)
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(slot3)
        emitWrmsrImm(&c, msr: msrStimer0Cnt, val: 12345)
        emitArmRelative(&c, countMsr: msrStimer0Cnt, delta100ns: 50_000_000)
        c += [0xC7, 0x04, 0x25] + u32LE(slot3) + u32LE(0)
        emitWrmsrImm(&c, msr: msrEom, val: 0)
        emitWrmsrImm(&c, msr: msrStimer0Cfg, val: 0)
        c += [0x90, 0x90, 0x90, 0x90]

        // Record cnt_51 delta across Scenario 9a..9d (must be 0!)
        c += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0))
        c += [0x48, 0x2B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x90))
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x90))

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
                let t = HvfStimerSynicMsgTest.current!
                let value = size == 1 ? (rawValue & 0xFF) : rawValue
                if port == 0xF4 {
                    t.exitCode = value
                    engine_request_exit(t.handle)
                } else if port == 0xF8 {
                    if value == 1 {
                        // Scenario 6 verification: STIMER3_CONFIG=0 + 5x STIMER3_COUNT=0 must do 0 RDMSR(STIMER3_CONFIG).
                        let st3Rd = t.hostRdmsrs.filter { $0 == t.msrStimer3Cfg }
                        precondition(st3Rd.isEmpty, "spurious STIMER3_CONFIG RDMSRs: \(st3Rd)")
                        t.hostRdmsrs.removeAll()
                        t.hostWrmsrs.removeAll()
                    } else if value == 2 {
                        for q in 0..<5 {
                            t.capturedFirstMsg[q] = t.loadU64(t.dataGPA + 0x40 + UInt64(q * 8))
                        }
                        t.capturedFirstExp = t.loadU64(t.dataGPA + 0x10)
                    } else if value == 3 || value == 4 {
                        engine_request_boundary(t.handle)
                    } else if value == 6 {
                        for q in 0..<5 {
                            t.capturedDrainedMsg[q] = t.loadU64(t.dataGPA + 0x40 + UInt64(q * 8))
                        }
                    } else if value == 5 {
                        // Clear STIMER2 host counters before periodic boundary kicks
                        t.hostRdmsrs.removeAll { $0 == t.msrStimer2Cfg || $0 == t.msrStimer2Cnt }
                        t.hostWrmsrs.removeAll { $0.0 == t.msrStimer2Cfg || $0.0 == t.msrStimer2Cnt }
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
                let t = HvfStimerSynicMsgTest.current!
                t.hostRdmsrs.append(msr)
                out?.pointee = t.mockHostMsrs[msr] ?? 0
                return true
            },
            write_msr: { _, msr, val in
                let t = HvfStimerSynicMsgTest.current!
                t.hostWrmsrs.append((msr, val))
                t.mockHostMsrs[msr] = val
                return true
            },
            cpuid: { _, leaf, _, out in
                guard let out else { return }
                out[0] = 0; out[1] = 0; out[2] = 0; out[3] = 0
                if leaf == 0x4000_0001 {
                    out[0] = 0x3123_7648 // "Hv#1"
                } else if leaf == 0x4000_0003 {
                    // Advertise TIME_REF | SYNIC | SYNTIMERS ONLY (NO STIMER_DIRECT_EDX!)
                    out[0] = (1 << 1) | (1 << 2) | (1 << 3)
                    out[3] = 0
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

        // Scenario 1a: engine_hv_fast_stimer_enabled() must be true for classic SynIC even with EDX == 0!
        guard engine_hv_fast_stimer_enabled(handle) else {
            fputs("FAIL engine_hv_fast_stimer_enabled returned false without STIMER_DIRECT_EDX\n", stderr)
            return 3
        }

        // Scenario 5: pre-entry lossless sync_from_host -> sync_to_host for pending_mask/exp
        var apic = EngineApicState()
        apic.apic_base = 0xFEE0_0000
        apic.enabled = 1
        apic.x2apic = 1
        apic.svr = 0x1FF
        apic.lvt_timer = 0x10000
        apic.hv_stimer_mask = 1
        apic.hv_stimer_cfg.0 = stimer0Sint3AutoCfg
        apic.hv_stimer_cnt.0 = 0x1111_2222
        apic.hv_stimer_pending_mask = 1
        apic.hv_stimer_pending_exp.0 = 0xCAFE_BABE
        engine_apic_sync_from_host(handle, &apic)
        var probeBack = EngineApicState()
        engine_apic_sync_to_host(handle, &probeBack)
        guard probeBack.hv_stimer_mask == 1 &&
              probeBack.hv_stimer_pending_mask == 1 &&
              probeBack.hv_stimer_pending_exp.0 == 0xCAFE_BABE else {
            fputs("FAIL Scenario 5 pre-entry pending handoff not lossless: mask=\(probeBack.hv_stimer_mask) pmask=\(probeBack.hv_stimer_pending_mask) exp=0x\(String(probeBack.hv_stimer_pending_exp.0, radix: 16))\n", stderr)
            return 4
        }

        // Initial clean APIC state
        apic.hv_stimer_mask = 0
        apic.hv_stimer_cfg.0 = 0
        apic.hv_stimer_cnt.0 = 0
        apic.hv_stimer_pending_mask = 0
        apic.hv_stimer_pending_exp.0 = 0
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
            fputs("FAIL watchdog timeout: cnt51=\(self.loadU64(self.dataGPA)) cnt62=\(self.loadU64(self.dataGPA + 8)) iters=\(self.loadU64(self.dataGPA + 0x18)) per=\(self.loadU64(self.dataGPA + 0x30))\n", stderr)
            _exit(99)
        }

        var boundaryCount = 0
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

            // Verify Scenario 3 boundary exported msg_pending losslessly!
            if (curApic.hv_stimer_pending_mask & 1) != 0 && curApic.hv_stimer_pending_exp.0 == 12345 {
                sawPendingBoundary = true
            }

            // Simulate QEMU hvdbt_put_state() providing live SynIC SIMP + SINT[0..15] and re-adopting STIMERs
            curApic.hv_synic_valid = 1
            curApic.hv_synic_simp = mockHostMsrs[msrSimp] ?? 0
            curApic.hv_synic_sint.3 = mockHostMsrs[msrSint3] ?? (1 << 16)
            curApic.hv_synic_sint.4 = mockHostMsrs[msrSint4] ?? (1 << 16)
            engine_set_state(handle, &curState)
            engine_apic_sync_from_host(handle, &curApic)
        }

        // Verify Scenario 1: exact 40-byte HV_MESSAGE_TIMER_EXPIRED
        let hdr = capturedFirstMsg[0]
        let sender = capturedFirstMsg[1]
        let idxRes = capturedFirstMsg[2]
        let expTime = capturedFirstMsg[3]
        let delTime = capturedFirstMsg[4]
        // QEMU hyperv-proto.h defines HV_MESSAGE_TIMER_EXPIRED as 0x80000010.
        let expectedHdr: UInt64 = 0x8000_0010 | (24 << 32)
        guard hdr == expectedHdr && sender == 0 && idxRes == 0 &&
              expTime == capturedFirstExp && delTime >= expTime else {
            fputs("FAIL Scenario 1 HvMessage mismatch: hdr=0x\(String(hdr, radix: 16)) sender=\(sender) idxRes=\(idxRes) exp=\(expTime) expectedExp=\(capturedFirstExp) del=\(delTime)\n", stderr)
            return 6
        }

        // Verify Scenario 1..4 counts
        let cnt51 = loadU64(dataGPA + 0)
        let cnt62 = loadU64(dataGPA + 8)
        let iters = loadU64(dataGPA + 0x18)
        let busyHdr = loadU64(dataGPA + 0x20)
        let busyCnt51 = loadU64(dataGPA + 0x28)
        let perHits = loadU64(dataGPA + 0x30)
        let st3CfgRb = loadU64(dataGPA + 0x38)
        let t1Hits = loadU64(dataGPA + 0x70)
        let pendingSeen = loadU64(dataGPA + 0x78)
        let maskedDelta = loadU64(dataGPA + 0x80)
        let cnt50 = loadU64(dataGPA + 0x88)
        let clearPendingDelta51 = loadU64(dataGPA + 0x90)
        let simp0Hdr = loadU64(simpGPA)
        let simp3Hdr = loadU64(simpGPA + 3 * 256)

        guard exitCode == 0 && iters == 8 else {
            fputs("FAIL exit=\(exitCode) iters=\(iters)\n", stderr)
            return 7
        }
        guard cnt62 == 1 && cnt51 >= 8 && perHits >= 2 else {
            fputs("FAIL counts: cnt51=\(cnt51) cnt62=\(cnt62) perHits=\(perHits)\n", stderr)
            return 8
        }
        guard st3CfgRb == (3 << 16) else {
            fputs("FAIL Scenario 6b STIMER3 enable with count==0 did not clear ENABLE: 0x\(String(st3CfgRb, radix: 16))\n", stderr)
            return 11
        }
        guard t1Hits == 1 && pendingSeen >= 1 else {
            fputs("FAIL Scenario 7 same-SINT multi-timer pending chain: t1Hits=\(t1Hits) pendingSeen=\(pendingSeen)\n", stderr)
            return 12
        }
        guard maskedDelta == 0 else {
            fputs("FAIL Scenario 8 masked SINT3 fired prematurely: maskedDelta=\(maskedDelta)\n", stderr)
            return 13
        }
        guard cnt50 == 0 && clearPendingDelta51 == 0 && simp0Hdr == 0 && (simp3Hdr & 0xFFFF_FFFF) == 0 else {
            fputs("FAIL Scenario 9 stale msg_pending leaked: cnt50=\(cnt50) delta51=\(clearPendingDelta51) simp0=0x\(String(simp0Hdr, radix: 16)) simp3=0x\(String(simp3Hdr, radix: 16))\n", stderr)
            return 14
        }

        // Verify Scenario 3: busy slot preserved payload, set PENDING (bit 40), preserved across boundary, then drained on EOM!
        let expectedBusyHdr: UInt64 = 0x1234_5678 | (1 << 40)
        guard busyHdr == expectedBusyHdr && busyCnt51 == 2 && sawPendingBoundary &&
              capturedDrainedMsg[0] == expectedHdr && capturedDrainedMsg[2] == 0 &&
              capturedDrainedMsg[3] == 12345 else {
            fputs("FAIL Scenario 3 busy-slot/pending: busyHdr=0x\(String(busyHdr, radix: 16)) busyCnt51=\(busyCnt51) sawPendingBoundary=\(sawPendingBoundary) drainedHdr=0x\(String(capturedDrainedMsg[0], radix: 16)) drainedExp=\(capturedDrainedMsg[3])\n", stderr)
            return 9
        }

        // Verify ZERO host STIMER0 RDMSR/WRMSR after initial claim, and ZERO host STIMER2 RDMSR/WRMSR across periodic boundaries!
        let st0Rd = hostRdmsrs.filter { $0 == msrStimer0Cfg || $0 == msrStimer0Cnt }
        let st0Wr = hostWrmsrs.filter { $0.0 == msrStimer0Cfg || $0.0 == msrStimer0Cnt }
        let st2Rd = hostRdmsrs.filter { $0 == msrStimer2Cfg || $0 == msrStimer2Cnt }
        let st2Wr = hostWrmsrs.filter { $0.0 == msrStimer2Cfg || $0.0 == msrStimer2Cnt }
        guard st0Rd.isEmpty && st0Wr.isEmpty && st2Rd.isEmpty && st2Wr.isEmpty else {
            fputs("FAIL host STIMER MSR leakage: st0Rd=\(st0Rd) st0Wr=\(st0Wr) st2Rd=\(st2Rd) st2Wr=\(st2Wr)\n", stderr)
            return 10
        }

        print("PASS test-hv-stimer-synic-msg (boundaries=\(boundaryCount) cnt51=\(cnt51) cnt62=\(cnt62) cnt50=\(cnt50) perHits=\(perHits) t1Chain=\(t1Hits) pendSeen=\(pendingSeen) pendingBoundary=1 clearPendingDelta=\(clearPendingDelta51) st0_host=0 st2_host=0)")
        return 0
    }
}

exit(HvfStimerSynicMsgTest().run())
