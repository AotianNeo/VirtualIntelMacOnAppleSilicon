// Real Apple Silicon HVF end-to-end test for:
//   1. Monitor EL1 lock-free KEY_PFN_USER same-page direct link (Monitor/monitor.c)
//      with zero HC_TRANSLATE for an already-live target in OFF_SHARED_HASH (verifies
//      stat_links_here increments across distinct CR3s sharing a 64-bit DLL PFN).
//   2. Cross-page isolation for KEY_PFN_USER blocks (neighbor page mapped to different
//      physical frames in Process 1 vs Process 2 must not cross-link).
//   3. 128K view hash (_stub_lookup HASH_MASK=0x1FFFF) and L1 indirect cache tag
//      isolation across two views (also run with LC_HVDBT_NO_NATIVE_L1=1)
//      calling the same virtual address mapped to different physical frames.
//   4. Sequential standby-cache relaunch: Proc 1 executes soloDllVA -> soloDllVA+0x1000,
//      zeroes its leaf PTEs (real Monitor PI_PT -> HC_VIEW_INVALIDATE_VA -> tr_invalidate_view_va),
//      then Proc 2 executes the exact same physical frames -> MUST stay in private Part 1
//      (exact shared_blocks == 5, zero false promotion of soloDllVA / soloDllVA+0x1000).
import CEngine
import Engine
import Foundation

final class FastlinkMachine: EngineMachine {
    unowned let engine: Engine
    var exitCode: UInt32 = 0xFFFF_FFFF

    init(engine: Engine) { self.engine = engine }
    func mmioRead(address: UInt64, size: Int) -> UInt64 { 0 }
    func mmioWrite(address: UInt64, size: Int, value: UInt64) {}
    func portRead(port: UInt16, size: Int) -> UInt32 { 0 }
    func portWrite(port: UInt16, size: Int, value: UInt32) {
        if port == 0xF4 {
            exitCode = value & 0xFF
            engine.requestStop = true
        }
    }
    func readMSR(_ msr: UInt32) -> UInt64? { nil }
    func writeMSR(_ msr: UInt32, value: UInt64) -> Bool { false }
    func cpuid(leaf: UInt32, subleaf: UInt32) -> (eax: UInt32, ebx: UInt32, ecx: UInt32, edx: UInt32) { (0, 0, 0, 0) }
    func acknowledgeInterrupt() -> UInt8? { nil }
    func waitForInterrupt(deadlineNanos: UInt64) -> Bool { false }
    func apicEOI(vector: UInt8) {}
    func apicICR(_ icr: UInt64) {}
    func hasInterruptWaiting() -> Bool { false }
    func syscall(_ state: UnsafeMutablePointer<EngineCtx>, engine: Engine) throws {}
}

func u32LE(_ v: UInt32) -> [UInt8] {
    [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 24) & 0xFF)]
}

func u64LE(_ v: UInt64) -> [UInt8] {
    (0..<8).map { UInt8((v >> ($0 * 8)) & 0xFF) }
}

func runTest() -> Int32 {
    let ramBytes: UInt64 = 16 << 20
    var opts = EngineOptions()
    opts.ramBytes = ramBytes
    opts.kernelModel = true
    opts.preciseFlags = true
    opts.useTSO = true
    opts.tzcntLzcnt = true
    opts.hybrid = true
    opts.x87Mode = UInt32(ENGINE_X87_MODE_BALANCED)

    let engine: Engine
    do {
        engine = try Engine(options: opts)
    } catch {
        fputs("FAIL Engine.init: \(error)\n", stderr)
        return 1
    }
    let machine = FastlinkMachine(engine: engine)
    engine.machine = machine
    let ram = engine.ram

    func writeBytes(_ gpa: UInt64, _ bytes: [UInt8]) {
        bytes.withUnsafeBytes { src in
            ram.advanced(by: Int(gpa)).copyMemory(from: src.baseAddress!, byteCount: bytes.count)
        }
    }
    func storeU64(_ gpa: UInt64, _ v: UInt64) {
        ram.advanced(by: Int(gpa)).assumingMemoryBound(to: UInt64.self).pointee = v
    }
    func loadU64(_ gpa: UInt64) -> UInt64 {
        ram.advanced(by: Int(gpa)).assumingMemoryBound(to: UInt64.self).pointee
    }

    // Physical layout
    let gdtGPA: UInt64        = 0x004000
    let kernelCodeGPA: UInt64 = 0x008000
    let lstarGPA: UInt64      = 0x009000
    let resultsGPA: UInt64    = 0x00A000
    let kStackTop: UInt64     = 0x00C000
    let uStackGPA: UInt64     = 0x00D000
    let uStackTopVA: UInt64   = 0x0040_1FF0

    let cr3Proc1: UInt64      = 0x010000
    let cr3Proc2: UInt64      = 0x020000
    let cr3Proc3: UInt64      = 0x030000
    let pfnDllGPA: UInt64     = 0x040000 // shared across Proc 1..3 at 0x7FFA_0001_0000 (promotes on 2nd CR3)
    let pfnNeigh1GPA: UInt64  = 0x041000 // Proc 1/2 neighbor at 0x7FFA_0001_1000
    let pfnNeigh2GPA: UInt64  = 0x042000 // Proc 3 neighbor at 0x7FFA_0001_1000
    let pfnPriv1GPA: UInt64   = 0x043000 // Proc 1/2 private at 0x0000_0000_0040_0000
    let pfnPriv2GPA: UInt64   = 0x044000 // Proc 3 private at 0x0000_0000_0040_0000
    let pfnSoloDllGPA: UInt64  = 0x045000 // sequential standby DLL page A at 0x7FFA_0002_0000 (must stay Part 1)
    let pfnSoloDll2GPA: UInt64 = 0x046000 // sequential standby DLL page B at 0x7FFA_0002_1000 (cross-page callee)

    let dllVA: UInt64         = 0x7FFA_0001_0000
    let neighVA: UInt64       = 0x7FFA_0001_1000
    let soloDllVA: UInt64     = 0x7FFA_0002_0000
    let soloDll2VA: UInt64    = 0x7FFA_0002_1000
    let privVA: UInt64        = 0x0000_0000_0040_0000
    let uStackVA: UInt64      = 0x0000_0000_0040_1000

    // Bump allocator for distinct per-process page tables (so shared_user_key does not match;
    // ONLY KEY_PFN_USER shares pfnDllGPA!).
    var ptAlloc: UInt64 = 0x080000
    func allocPT() -> UInt64 {
        let p = ptAlloc
        ptAlloc += 0x1000
        memset(ram.advanced(by: Int(p)), 0, 0x1000)
        return p
    }
    @discardableResult
    func mapPage(cr3: UInt64, va: UInt64, gpa: UInt64, user: Bool) -> UInt64 {
        let flags: UInt64 = user ? 7 : 3 // P | RW | (US if user)
        let i4 = (va >> 39) & 0x1FF
        let i3 = (va >> 30) & 0x1FF
        let i2 = (va >> 21) & 0x1FF
        let i1 = (va >> 12) & 0x1FF
        var e4 = loadU64(cr3 + i4 * 8)
        if (e4 & 1) == 0 {
            e4 = allocPT() | 7
            storeU64(cr3 + i4 * 8, e4)
        }
        let pdpt = e4 & 0x000F_FFFF_FFFF_F000
        var e3 = loadU64(pdpt + i3 * 8)
        if (e3 & 1) == 0 {
            e3 = allocPT() | 7
            storeU64(pdpt + i3 * 8, e3)
        }
        let pd = e3 & 0x000F_FFFF_FFFF_F000
        var e2 = loadU64(pd + i2 * 8)
        if (e2 & 1) == 0 {
            e2 = allocPT() | 7
            storeU64(pd + i2 * 8, e2)
        }
        let pt = e2 & 0x000F_FFFF_FFFF_F000
        let pteAddr = pt + i1 * 8
        storeU64(pteAddr, gpa | flags)
        return pteAddr
    }

    // Map kernel identity pages (0x004000..0x00F000 + PT pool 0x080000..0x0C0000) into CR3_1..CR3_3.
    for cr3 in [cr3Proc1, cr3Proc2, cr3Proc3] {
        memset(ram.advanced(by: Int(cr3)), 0, 0x1000)
        for p in stride(from: UInt64(0x4000), to: UInt64(0xF000), by: 0x1000) {
            mapPage(cr3: cr3, va: p, gpa: p, user: false)
        }
        for p in stride(from: UInt64(0x80000), to: UInt64(0xC0000), by: 0x1000) {
            mapPage(cr3: cr3, va: p, gpa: p, user: false)
        }
        mapPage(cr3: cr3, va: uStackVA, gpa: uStackGPA, user: true)
        mapPage(cr3: cr3, va: dllVA, gpa: pfnDllGPA, user: true)
    }
    let solo1PteA = mapPage(cr3: cr3Proc1, va: soloDllVA, gpa: pfnSoloDllGPA, user: true)
    let solo1PteB = mapPage(cr3: cr3Proc1, va: soloDll2VA, gpa: pfnSoloDll2GPA, user: true)
    // Proc 2 maps the exact same standby PFNs after Proc 1 tears down solo1PteA/solo1PteB!
    mapPage(cr3: cr3Proc2, va: soloDllVA, gpa: pfnSoloDllGPA, user: true)
    mapPage(cr3: cr3Proc2, va: soloDll2VA, gpa: pfnSoloDll2GPA, user: true)
    mapPage(cr3: cr3Proc1, va: neighVA, gpa: pfnNeigh1GPA, user: true)
    mapPage(cr3: cr3Proc2, va: neighVA, gpa: pfnNeigh1GPA, user: true)
    mapPage(cr3: cr3Proc3, va: neighVA, gpa: pfnNeigh2GPA, user: true)
    mapPage(cr3: cr3Proc1, va: privVA, gpa: pfnPriv1GPA, user: true)
    mapPage(cr3: cr3Proc2, va: privVA, gpa: pfnPriv1GPA, user: true)
    mapPage(cr3: cr3Proc3, va: privVA, gpa: pfnPriv2GPA, user: true)

    // GDT: 0x08=kCS64, 0x10=kDS64, 0x18=uCS32(unused), 0x20=uDS64(SS=0x23), 0x28=uCS64(CS=0x2B)
    storeU64(gdtGPA + 0x00, 0)
    storeU64(gdtGPA + 0x08, 0x00AF_9A00_0000_FFFF)
    storeU64(gdtGPA + 0x10, 0x00CF_9200_0000_FFFF)
    storeU64(gdtGPA + 0x18, 0x00CF_FA00_0000_FFFF)
    storeU64(gdtGPA + 0x20, 0x00CF_F200_0000_FFFF)
    storeU64(gdtGPA + 0x28, 0x00AF_FA00_0000_FFFF)

    // Populate shared DLL page (pfnDllGPA, VA = dllVA):
    //   +0x000 (fnA1): call +0x100 (fnB); add eax, 0x10; syscall
    //   +0x040 (fnA2): test eax, eax; jz +5 (skip call); call +0x100 (fnB); add eax, 0x20; syscall
    //   +0x080 (fnCross): call neighVA (+0x1000); syscall
    //   +0x100 (fnB): mov eax, 0x1000; ret
    //   +0x140 (fnInd): call rax; syscall
    //   +0x180 (fnPrime): mov eax, 0x0077; syscall (first-touch prime in Proc 1 -> stays Part 1)
    memset(ram.advanced(by: Int(pfnDllGPA)), 0x90, 0x1000)
    let fnA1: [UInt8] = [0xE8] + u32LE(UInt32(bitPattern: Int32(0x100 - 5))) + [0x83, 0xC0, 0x10, 0x0F, 0x05]
    // At +0x040: 85 C0 (2B), 74 05 (2B), E8 rel32 (5B, next=+0x049 -> target +0x100 = +0xB7), 83 C0 20 (3B), 0F 05 (2B)
    let fnA2: [UInt8] = [0x85, 0xC0, 0x74, 0x05, 0xE8] + u32LE(UInt32(bitPattern: Int32(0x100 - 0x49))) + [0x83, 0xC0, 0x20, 0x0F, 0x05]
    let fnCross: [UInt8] = [0xE8] + u32LE(UInt32(bitPattern: Int32(0x1000 - 0x85))) + [0x0F, 0x05]
    let fnB: [UInt8] = [0xB8] + u32LE(0x1000) + [0xC3]
    let fnInd: [UInt8] = [0xFF, 0xD0, 0x0F, 0x05]
    let fnPrime: [UInt8] = [0xB8] + u32LE(0x0077) + [0x0F, 0x05]
    writeBytes(pfnDllGPA + 0x000, fnA1)
    writeBytes(pfnDllGPA + 0x040, fnA2)
    writeBytes(pfnDllGPA + 0x080, fnCross)
    writeBytes(pfnDllGPA + 0x100, fnB)
    writeBytes(pfnDllGPA + 0x140, fnInd)
    writeBytes(pfnDllGPA + 0x180, fnPrime)

    // Sequential standby-cache DLL at soloDllVA (0x7FFA_0002_0000 -> calls soloDll2VA +0x1000):
    //   soloDllVA:  call +0x1000 (soloDll2VA); add eax, 0x0010; syscall
    //   soloDll2VA: mov eax, 0x5000; ret
    writeBytes(pfnSoloDllGPA, [0xE8] + u32LE(UInt32(bitPattern: Int32(0x1000 - 5))) + [0x83, 0xC0, 0x10, 0x0F, 0x05])
    writeBytes(pfnSoloDll2GPA, [0xB8] + u32LE(0x5000) + [0xC3])

    // Neighbor pages (distinct per process at neighVA)
    writeBytes(pfnNeigh1GPA, [0xB8] + u32LE(0x1111) + [0xC3])
    writeBytes(pfnNeigh2GPA, [0xB8] + u32LE(0x2222) + [0xC3])

    // Private pages (distinct per process at privVA for indirect call + 128K hash / L1 tag test)
    writeBytes(pfnPriv1GPA, [0xB8] + u32LE(0xAAAA) + [0xC3])
    writeBytes(pfnPriv2GPA, [0xB8] + u32LE(0xBBBB) + [0xC3])

    // LSTAR handler (at lstarGPA):
    // Kernel caller passes return address in r15 and results slot address in r14.
    // On syscall entry: mov [r14], rax; mov rsp, r13; jmp r15
    var ls: [UInt8] = []
    ls += [0x49, 0x89, 0x06] // mov [r14], rax
    ls += [0x4C, 0x89, 0xEC] // mov rsp, r13
    ls += [0x41, 0xFF, 0xE7] // jmp r15
    writeBytes(lstarGPA, ls)

    // Kernel driver at kernelCodeGPA: helper to invoke a CPL=3 entry via sysretq
    var k: [UInt8] = []
    func emitUserCall(entryVA: UInt64, raxArg: UInt64, slotIdx: Int) {
        let slotAddr = resultsGPA + UInt64(slotIdx * 8)
        k += [0x49, 0xBE] + u64LE(slotAddr)     // mov r14, slotAddr
        k += [0x49, 0x89, 0xE5]                 // mov r13, rsp
        k += [0x48, 0xB9] + u64LE(entryVA)      // mov rcx, entryVA (SYSRET RIP)
        k += [0x49, 0xBB] + u64LE(0x0002)       // mov r11, 2 (SYSRET RFLAGS, IF=0)
        k += [0x48, 0xB8] + u64LE(raxArg)       // mov rax, raxArg
        // lea r15, [rip + disp] -> after sysretq
        let leaPos = k.count
        k += [0x4C, 0x8D, 0x3D, 0, 0, 0, 0]     // lea r15, [rip + disp32]
        k += [0x48, 0xBC] + u64LE(uStackTopVA)  // mov rsp, uStackTopVA
        k += [0x48, 0x0F, 0x07]                 // sysretq
        let afterPos = k.count
        let disp = Int32(afterPos - (leaPos + 7))
        for i in 0..<4 { k[leaPos + 3 + i] = u32LE(UInt32(bitPattern: disp))[i] }
    }
    func emitSwitchCR3(_ cr3: UInt64) {
        k += [0x48, 0xB8] + u64LE(cr3)          // mov rax, cr3
        k += [0x0F, 0x22, 0xD8]                 // mov cr3, rax
    }

    // Phase 0 (Proc 1 / CR3_1):
    //   slot 0: soloDllVA -> soloDll2VA -> 0x5010 (1-CR3 0x7FFA DLL: stays private Part 1)
    //   slot 1: fnPrime -> 0x0077 (first CR3 records frame_first_cr3[PFN_DLL] = tag1 in Part 1)
    // Then tear down Proc 1's leaf PTEs for soloDllVA & soloDll2VA (simulating Windows
    // MmCleanProcessAddressSpace putting both PFNs into the Standby Page Cache!).
    emitUserCall(entryVA: soloDllVA, raxArg: 0, slotIdx: 0)
    emitUserCall(entryVA: dllVA + 0x180, raxArg: 0, slotIdx: 1)
    k += [0x48, 0xB8] + u64LE(solo1PteA)        // mov rax, solo1PteA
    k += [0x48, 0xC7, 0x00, 0x00, 0x00, 0x00, 0x00] // mov qword [rax], 0
    k += [0x48, 0xB8] + u64LE(solo1PteB)        // mov rax, solo1PteB
    k += [0x48, 0xC7, 0x00, 0x00, 0x00, 0x00, 0x00] // mov qword [rax], 0

    // Phase 1 (Proc 2 / CR3_2): 2nd CR3 promotes concurrently-live PFN_DLL to KEY_PFN_USER (Part 0),
    // while sequential standby relaunch of soloDllVA/soloDll2VA MUST stay in private Part 1!
    //   slot 2: fnA2(eax=0) -> 0x0020 (compiles fnA2 BEFORE fnB exists, leaving call fnB unlinked!)
    //   slot 3: fnA1 -> 0x1010 (compiles fnB into KEY_PFN_USER | PFN_DLL in OFF_SHARED_HASH)
    //   slot 4: fnCross -> 0x1111
    //   slot 5: fnInd(privVA) -> 0xAAAA (cold -> populates 128K hash)
    //   slot 6: fnInd(privVA) -> 0xAAAA (warm -> populates & hits per-vCPU L1 cache)
    //   slot 14: soloDllVA -> soloDll2VA -> 0x5010 (sequential relaunch on standby PFNs -> stays Part 1!)
    emitSwitchCR3(cr3Proc2)
    emitUserCall(entryVA: dllVA + 0x040, raxArg: 0, slotIdx: 2)
    emitUserCall(entryVA: dllVA + 0x000, raxArg: 0, slotIdx: 3)
    emitUserCall(entryVA: dllVA + 0x080, raxArg: 0, slotIdx: 4)
    emitUserCall(entryVA: dllVA + 0x140, raxArg: privVA, slotIdx: 5)
    emitUserCall(entryVA: dllVA + 0x140, raxArg: privVA, slotIdx: 6)
    emitUserCall(entryVA: soloDllVA, raxArg: 0, slotIdx: 14)

    // Phase 2 (Proc 3 / CR3_3): brand-new view
    //   slot 7: fnA2(eax=1) -> 0x1020 (takes unlinked call fnB in brand-new view -> MUST hit EL1 KEY_PFN_USER fast path -> link_here!)
    //   slot 8: fnA2(eax=1) again -> 0x1020 (runs already-patched direct BL!)
    //   slot 9: fnCross -> 0x2222 (proves cross-page isolation!)
    //   slot 10: fnInd(privVA) -> 0xBBBB (proves 128K hash + per-vCPU L1 view isolation!)
    //   slot 11: fnInd(privVA) -> 0xBBBB (warm L1 hit in Proc 3!)
    emitSwitchCR3(cr3Proc3)
    emitUserCall(entryVA: dllVA + 0x040, raxArg: 1, slotIdx: 7)
    emitUserCall(entryVA: dllVA + 0x040, raxArg: 1, slotIdx: 8)
    emitUserCall(entryVA: dllVA + 0x080, raxArg: 0, slotIdx: 9)
    emitUserCall(entryVA: dllVA + 0x140, raxArg: privVA, slotIdx: 10)
    emitUserCall(entryVA: dllVA + 0x140, raxArg: privVA, slotIdx: 11)

    // Phase 3 (Back to Proc 2 / CR3_2):
    //   slot 12: fnInd(privVA) -> 0xAAAA (proves Proc 3's L1 fill did not poison Proc 2!)
    //   slot 13: fnCross -> 0x1111
    emitSwitchCR3(cr3Proc2)
    emitUserCall(entryVA: dllVA + 0x140, raxArg: privVA, slotIdx: 12)
    emitUserCall(entryVA: dllVA + 0x080, raxArg: 0, slotIdx: 13)

    // Exit cleanly via port 0xF4
    k += [0xB0, 0x00, 0xE6, 0xF4]
    writeBytes(kernelCodeGPA, k)

    var st = EngineX86State()
    st.rip = kernelCodeGPA
    st.gpr.4 = kStackTop
    st.cr0 = 0x8001_0033 // PE|MP|ET|NE|WP|PG
    st.cr3 = cr3Proc1
    st.cr4 = 0x40620     // OSFXSR|OSXMMEXCPT|OSXSAVE
    st.xcr0 = 7          // x87|SSE|AVX
    st.efer = 0xD01      // SCE|LME|LMA|NXE
    st.rflags = 2
    st.gdt_base = gdtGPA
    st.gdt_limit = 0x2F
    st.sel.1 = 0x08
    st.sel.2 = 0x10
    st.star = (UInt64(0x18) << 48) | (UInt64(0x08) << 32)
    st.lstar = lstarGPA
    st.sfmask = 0x200
    st.mxcsr = 0x1F80
    st.fcw = 0x37F
    engine.setState(st)

    do {
        let outcome = try engine.run(entry: kernelCodeGPA)
        guard case .exited(let code) = outcome, code == 0, machine.exitCode == 0 else {
            fputs("FAIL outcome=\(outcome) exitCode=\(machine.exitCode)\n", stderr)
            return 2
        }
    } catch {
        fputs("FAIL engine.run error: \(error)\n", stderr)
        return 3
    }

    let expected: [(Int, String, UInt64)] = [
        (0,  "Proc1 soloDll Part1",   0x5010),
        (1,  "Proc1 fnPrime Part1",   0x0077),
        (2,  "Proc2 fnA2(skip)",      0x0020),
        (3,  "Proc2 fnA1->fnB",       0x1010),
        (4,  "Proc2 fnCross",         0x1111),
        (5,  "Proc2 fnInd cold",      0xAAAA),
        (6,  "Proc2 fnInd warm",      0xAAAA),
        (7,  "Proc3 fnA2->fnB (EL1)", 0x1020),
        (8,  "Proc3 fnA2 linked",     0x1020),
        (9,  "Proc3 fnCross",         0x2222),
        (10, "Proc3 fnInd cold",      0xBBBB),
        (11, "Proc3 fnInd warm",      0xBBBB),
        (12, "Proc2 fnInd isolated",   0xAAAA),
        (13, "Proc2 fnCross recheck",  0x1111),
        (14, "Proc2 soloDll standby",  0x5010),
    ]
    var ok = true
    for (idx, name, want) in expected {
        let got = loadU64(resultsGPA + UInt64(idx * 8))
        if got != want {
            fputs("FAIL slot \(idx) (\(name)): got=0x\(String(got, radix: 16)) want=0x\(String(want, radix: 16))\n", stderr)
            ok = false
        }
    }
    let linksHere = engine.ctx.pointee.stat_links_here
    let tstats = tr_stats()
    if linksHere == 0 {
        fputs("FAIL expected EL1 KEY_PFN_USER fast path to perform link_here (stat_links_here == 0)\n", stderr)
        ok = false
    }
    if tstats.shared_blocks != 5 {
        fputs("FAIL expected exact shared_blocks == 5 (only PFN_DLL blocks, NOT sequential standby soloDll): got \(tstats.shared_blocks)\n", stderr)
        ok = false
    }
    guard ok else { return 4 }

    let l1Env = ProcessInfo.processInfo.environment["LC_HVDBT_NO_NATIVE_L1"] ?? "0"
    print("PASS test-pfn-el1-fastlink (LC_HVDBT_NO_NATIVE_L1=\(l1Env): all 15 cross-CR3 + standby checks PASS, stat_links_here=\(linksHere), shared_blocks=\(tstats.shared_blocks))")
    return 0
}

exit(runTest())
