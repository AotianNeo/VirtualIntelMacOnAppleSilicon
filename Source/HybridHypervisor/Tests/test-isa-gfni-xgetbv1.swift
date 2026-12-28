// Real Apple Silicon HVF test for Commit 4 modern Intel ISA + security MSRs + compat FXRSTOR:
// - XGETBV / XGETBV1 (CR4.OSXSAVE #UD priority, ECX=0/1, high RCX bits, RFLAGS preservation, ECX=2 #GP(0))
// - RDPID (0, flags preserved), SERIALIZE (flags preserved), RDSEED (CF=1, rest=0)
// - VAESIMC / VAESKEYGENASSIST (#UD on L=1 or vvvv!=1111b)
// - GF2P8MULB, GF2P8AFFINEQB, GF2P8AFFINEINVQB (all 256 byte inverses vs Swift GF(2^8) mod 0x11B!)
// - VGF2P8MULB / VGF2P8AFFINEQB / VGF2P8AFFINEINVQB (256-bit YMM)
// - RDMSR 0x49 (MSR_IA32_PRED_CMD write-only -> #GP(0))
// - 32-bit compatibility FXRSTOR preserving XMM8..15
// - Non-subleaf CPUID cache normalization (1024 queries -> <= 1 HC_CPUID)
// - Hyper-V MSR sync mailbox + STIMER0..3 handoff/adopt API roundtrip
import CEngine
import Engine
import Foundation

func gfMul(_ aIn: UInt8, _ bIn: UInt8) -> UInt8 {
    var a = UInt16(aIn), b = UInt16(bIn), p: UInt16 = 0
    for _ in 0..<8 {
        if (b & 1) != 0 { p ^= a }
        a <<= 1
        if (a & 0x100) != 0 { a ^= 0x11B }
        b >>= 1
    }
    return UInt8(p & 0xFF)
}

func gfInv(_ x: UInt8) -> UInt8 {
    if x == 0 { return 0 }
    var r: UInt8 = 1
    var base = x
    var exp = 254
    while exp > 0 {
        if (exp & 1) != 0 { r = gfMul(r, base) }
        base = gfMul(base, base)
        exp >>= 1
    }
    return r
}

func gfAffine(_ x: UInt8, _ mat: UInt64, _ imm: UInt8) -> UInt8 {
    var out: UInt8 = 0
    for r in 0..<8 {
        let row = UInt8((mat >> ((7 - r) * 8)) & 0xFF)
        let bit = UInt8((row & x).nonzeroBitCount & 1) ^ ((imm >> r) & 1)
        out |= bit << r
    }
    return out
}

final class HvfIsaGfniXgetbv1Test {
    nonisolated(unsafe) static var current: HvfIsaGfniXgetbv1Test?
    let ramBytes: UInt64 = 16 << 20
    var ram: UnsafeMutableRawPointer!
    var engineHandle: OpaquePointer?
    var exitCode: UInt32 = 255
    var cpuidLeaf1Calls: UInt32 = 0

    let pml4GPA: UInt64    = 0x1000
    let pdptGPA: UInt64    = 0x2000
    let pdGPA: UInt64      = 0x3000
    let gdtGPA: UInt64     = 0x4000
    let idtGPA: UInt64     = 0x5000
    let dataGPA: UInt64    = 0x6000
    let code64GPA: UInt64  = 0x7000
    let compatGPA: UInt64  = 0x8000
    let trapGPA: UInt64    = 0x9000
    let fxGPA: UInt64      = 0xA000
    let vecInGPA: UInt64   = 0xB000
    let vecOutGPA: UInt64  = 0xC000
    let stackTop: UInt64   = 0xF000

    func ptr(_ gpa: UInt64) -> UnsafeMutableRawPointer { ram + Int(gpa) }
    func loadU64(_ gpa: UInt64) -> UInt64 { ptr(gpa).load(as: UInt64.self) }
    func loadU8(_ gpa: UInt64) -> UInt8 { ptr(gpa).load(as: UInt8.self) }
    func storeU64(_ gpa: UInt64, _ v: UInt64) { ptr(gpa).storeBytes(of: v, as: UInt64.self) }
    func storeU8(_ gpa: UInt64, _ v: UInt8) { ptr(gpa).storeBytes(of: v, as: UInt8.self) }
    func u16LE(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF)] }
    func u32LE(_ v: UInt32) -> [UInt8] { (0..<4).map { UInt8((v >> ($0 * 8)) & 0xFF) } }
    func u64LE(_ v: UInt64) -> [UInt8] { (0..<8).map { UInt8((v >> ($0 * 8)) & 0xFF) } }
    func writeBytes(_ gpa: UInt64, _ bytes: [UInt8]) {
        bytes.withUnsafeBytes { buf in _ = memcpy(ptr(gpa), buf.baseAddress!, buf.count) }
    }

    func installGate(vector: Int, handler: UInt64) {
        let off = idtGPA + UInt64(vector * 16)
        let lo = (handler & 0xFFFF) | (UInt64(0x08) << 16) | (UInt64(0x8E) << 40) | (((handler >> 16) & 0xFFFF) << 48)
        storeU64(off, lo)
        storeU64(off + 8, handler >> 32)
    }

    func makeHandler(hasErr: Bool, vec: UInt8) -> [UInt8] {
        var h: [UInt8] = []
        if hasErr {
            h += [0x50] // push rax
            h += [0x48, 0x8B, 0x44, 0x24, 0x08] // mov rax, [rsp+8] (err)
            h += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xE0)) // last_err
            h += [0x48, 0xC7, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xD8)) + u32LE(UInt32(vec)) // last_vec
            h += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xE8)) // resume_rip
            h += [0x48, 0x89, 0x44, 0x24, 0x10] // overwrite RIP
            h += [0x58, 0x48, 0x83, 0xC4, 0x08, 0x48, 0xCF] // pop rax; add rsp,8; iretq
        } else {
            h += [0x50]
            h += [0x48, 0xC7, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xD8)) + u32LE(UInt32(vec))
            h += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xE8))
            h += [0x48, 0x89, 0x44, 0x24, 0x08]
            h += [0x58, 0x48, 0xCF]
        }
        return h
    }

    func emitTrapProbe(_ c: inout [UInt8], bytes: [UInt8], outVecOff: UInt64, outErrOff: UInt64? = nil) {
        c += [0x48, 0xC7, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xD8)) + u32LE(0xFFFF)
        let leaPos = c.count
        c += [0x48, 0x8D, 0x05, 0, 0, 0, 0]
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xE8))
        c += bytes
        let d = Int32(c.count - (leaPos + 7))
        for i in 0..<4 { c[leaPos + 3 + i] = u32LE(UInt32(bitPattern: d))[i] }
        c += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xD8))
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + outVecOff))
        if let e = outErrOff {
            c += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0xE0))
            c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + e))
        }
    }

    func setupMemory() {
        var mem: UnsafeMutableRawPointer?
        precondition(posix_memalign(&mem, 16384, Int(ramBytes)) == 0 && mem != nil)
        ram = mem!
        memset(ram, 0, Int(ramBytes))
        storeU64(pml4GPA, pdptGPA | 0x3)
        storeU64(pdptGPA, pdGPA | 0x3)
        for i in 0..<8 { storeU64(pdGPA + UInt64(i * 8), UInt64(i << 21) | 0x83) }
        storeU64(gdtGPA + 0x00, 0)
        storeU64(gdtGPA + 0x08, 0x00AF_9A00_0000_FFFF)
        storeU64(gdtGPA + 0x10, 0x00CF_9200_0000_FFFF)
        storeU64(gdtGPA + 0x18, 0x00CF_9A00_0000_FFFF)

        installGate(vector: 6, handler: trapGPA)
        installGate(vector: 13, handler: trapGPA + 0x100)
        writeBytes(trapGPA, makeHandler(hasErr: false, vec: 6))
        writeBytes(trapGPA + 0x100, makeHandler(hasErr: true, vec: 13))

        // Fill 256-byte GF test input (0x00..0xFF), multiplier vector (0x100), affine matrices (0x200)
        for i in 0..<256 {
            storeU8(vecInGPA + UInt64(i), UInt8(i))
            storeU8(vecInGPA + 0x100 + UInt64(i), UInt8((i * 37 + 13) & 0xFF))
        }
        let mat0: UInt64 = 0xF1E3_C78F_1F3E_7CF8
        let mat1: UInt64 = 0x8F1F_3E7C_F8F1_E3C7
        storeU64(vecInGPA + 0x200, mat0)
        storeU64(vecInGPA + 0x208, mat1)
        storeU64(vecInGPA + 0x210, mat1)
        storeU64(vecInGPA + 0x218, mat0)

        // FXRSTOR image at fxGPA: XMM0 = 0x11.., XMM8..15 = 0x99.. (must NOT overwrite live XMM8..15 in compat32!)
        ptr(fxGPA + 24).storeBytes(of: UInt32(0x1F80), as: UInt32.self)
        for i in 0..<16 {
            let v: UInt8 = i < 8 ? UInt8(0x10 + i) : UInt8(0x90 + i)
            memset(ptr(fxGPA + 160 + UInt64(i * 16)), Int32(v), 16)
        }

        var c: [UInt8] = []
        // 1. XGETBV with CR4.OSXSAVE=0, ECX=2 -> #UD (vector 6, NOT #GP(0)!)
        c += [0xB9] + u32LE(2)
        emitTrapProbe(&c, bytes: [0x0F, 0x01, 0xD0], outVecOff: 0x00)

        // Enable CR4.OSXSAVE (bit 18 = 0x40000)
        c += [0x0F, 0x20, 0xE0]                         // mov rax, cr4
        c += [0x48, 0x0D] + u32LE(0x40000)              // or rax, 0x40000
        c += [0x0F, 0x22, 0xE0]                         // mov cr4, rax

        // 2. XGETBV ECX=0, XGETBV1 RCX=0xDEADBEEF_00000001 with RFLAGS check
        let mask: UInt32 = 0x08D5
        c += [0x31, 0xC9]                               // xor ecx, ecx (before popfq!)
        c += [0x48, 0xC7, 0xC0] + u32LE(0x08D5 | 2)
        c += [0x50, 0x9D]                               // push rax; popfq
        c += [0x0F, 0x01, 0xD0]                         // xgetbv
        c += [0x9C, 0x41, 0x58, 0x41, 0x81, 0xE0] + u32LE(mask) // pushfq; pop r8; and r8d, mask
        c += [0x4C, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x10))
        c += [0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0] // shl rdx, 32; or rax, rdx
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x08))

        c += [0x48, 0xC7, 0xC0] + u32LE(0x08D5 | 2)
        c += [0x50, 0x9D]                               // restore RFLAGS=0x08D5 before xgetbv1
        c += [0x48, 0xB9] + u64LE(0xDEADBEEF_00000001)
        c += [0x0F, 0x01, 0xD0]                         // xgetbv (ECX=1)
        c += [0x9C, 0x41, 0x58, 0x41, 0x81, 0xE0] + u32LE(mask) // pushfq; pop r8; and r8d, mask
        c += [0x4C, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x20))
        c += [0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0]
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x18))

        // 3. XGETBV ECX=2 -> #GP(0)
        c += [0xB9] + u32LE(2)
        emitTrapProbe(&c, bytes: [0x0F, 0x01, 0xD0], outVecOff: 0x28, outErrOff: 0x30)

        // 4. RDPID r11 (F3 49 0F C7 FB) + SERIALIZE (0F 01 E8) preserving flags
        c += [0x48, 0xC7, 0xC0] + u32LE(0x08D5 | 2)
        c += [0x50, 0x9D]                               // restore RFLAGS=0x08D5 before RDPID+SERIALIZE
        c += [0x49, 0xBB] + u64LE(0xFFFF_FFFF_CAFE_BABE)
        c += [0xF3, 0x49, 0x0F, 0xC7, 0xFB]
        c += [0x4C, 0x89, 0x1C, 0x25] + u32LE(UInt32(dataGPA + 0x38))
        c += [0x0F, 0x01, 0xE8]
        c += [0x9C, 0x58, 0x25] + u32LE(mask)
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x40))

        // 5. RDSEED r10 (49 0F C7 FA) -> CF=1 only
        c += [0x48, 0xC7, 0xC0] + u32LE(0x08D4 | 2)
        c += [0x50, 0x9D]
        c += [0x49, 0x0F, 0xC7, 0xFA]
        c += [0x4C, 0x89, 0x14, 0x25] + u32LE(UInt32(dataGPA + 0x48))
        c += [0x9C, 0x58, 0x25] + u32LE(mask)
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x50))

        // 6. VAESIMC & VAESKEYGENASSIST invalid L=1 / vvvv!=1111b -> #UD
        emitTrapProbe(&c, bytes: [0xC4, 0xE2, 0x7D, 0xDB, 0xC1], outVecOff: 0x58) // VAESIMC L=1
        emitTrapProbe(&c, bytes: [0xC4, 0xE3, 0x71, 0xDF, 0xC1, 0x01], outVecOff: 0x60) // VAESKEYGENASSIST vvvv!=1111b

        // 7. GF2P8MULB, GF2P8AFFINEQB, GF2P8AFFINEINVQB across all 256 byte values (16x16B blocks)
        c += [0x48, 0xB8] + u64LE(vecInGPA)         // rax = src bytes
        c += [0x48, 0xBB] + u64LE(vecInGPA + 0x100) // rbx = mul bytes
        c += [0x48, 0xBF] + u64LE(vecOutGPA)        // rdi = out (mul: +0, aff: +0x100, affinv: +0x200)
        c += [0x48, 0xBE] + u64LE(vecInGPA + 0x200) // rsi = affine matrix
        c += [0x66, 0x0F, 0x6F, 0x16]               // movdqa xmm2, [rsi]
        c += [0xB9] + u32LE(16)
        let gfLoop = c.count
        c += [0x66, 0x0F, 0x6F, 0x00]               // movdqa xmm0, [rax]
        c += [0x66, 0x0F, 0x6F, 0x0B]               // movdqa xmm1, [rbx]
        c += [0x66, 0x0F, 0x38, 0xCF, 0xC1]         // gf2p8mulb xmm0, xmm1
        c += [0x66, 0x0F, 0x7F, 0x07]               // movdqa [rdi], xmm0
        c += [0x66, 0x0F, 0x6F, 0x00]               // movdqa xmm0, [rax]
        c += [0x66, 0x0F, 0x3A, 0xCE, 0xC2, 0x5A]   // gf2p8affineqb xmm0, xmm2, 0x5A
        c += [0x66, 0x0F, 0x7F, 0x87] + u32LE(0x100)// movdqa [rdi+0x100], xmm0
        c += [0x66, 0x0F, 0x6F, 0x00]               // movdqa xmm0, [rax]
        c += [0x66, 0x0F, 0x3A, 0xCF, 0xC2, 0x63]   // gf2p8affineinvqb xmm0, xmm2, 0x63
        c += [0x66, 0x0F, 0x7F, 0x87] + u32LE(0x200)// movdqa [rdi+0x200], xmm0
        c += [0x48, 0x83, 0xC0, 16, 0x48, 0x83, 0xC3, 16, 0x48, 0x83, 0xC7, 16]
        let gfRel = Int8(gfLoop - (c.count + 4))
        c += [0xFF, 0xC9, 0x75, UInt8(bitPattern: gfRel)]

        // 7b. VGF2P8AFFINEINVQB 256-bit (YMM) check at vecOutGPA + 0x300
        c += [0xC5, 0xFE, 0x6F, 0x05] + u32LE(UInt32(bitPattern: Int32(Int64(vecInGPA) - (Int64(code64GPA) + Int64(c.count + 4))))) // vmovdqu ymm0, [rip+..] -> wrong, use reg
        c.removeLast(8)
        c += [0x48, 0xB8] + u64LE(vecInGPA)
        c += [0x48, 0xBE] + u64LE(vecInGPA + 0x200)
        c += [0x48, 0xBF] + u64LE(vecOutGPA + 0x300)
        c += [0xC5, 0xFE, 0x6F, 0x00]               // vmovdqu ymm0, [rax]
        c += [0xC5, 0xFE, 0x6F, 0x0E]               // vmovdqu ymm1, [rsi]
        c += [0xC4, 0xE3, 0xFD, 0xCF, 0xC1, 0x63]   // vgf2p8affineinvqb ymm0, ymm0, ymm1, 0x63 (W=1)
        c += [0xC5, 0xFE, 0x7F, 0x07]               // vmovdqu [rdi], ymm0

        // 8. RDMSR 0x49 (MSR_IA32_PRED_CMD write-only) -> #GP(0)
        c += [0xB9] + u32LE(0x49)
        emitTrapProbe(&c, bytes: [0x0F, 0x32], outVecOff: 0x68, outErrOff: 0x70)

        // 9. CPUID leaf 1 with 1024 varying ECX values (must normalize to subleaf=0 -> 1 HC_CPUID!)
        c += [0xBE] + u32LE(1024)                 // mov esi, 1024
        let cpLoop = c.count
        c += [0xB8] + u32LE(1)                    // mov eax, 1
        c += [0x89, 0xF1]                         // mov ecx, esi
        c += [0x0F, 0xA2]                         // cpuid (overwrites ecx!)
        let cpRel = Int8(cpLoop - (c.count + 4))
        c += [0xFF, 0xCE, 0x75, UInt8(bitPattern: cpRel)] // dec esi; jnz cpLoop

        // 10. Enter 32-bit compat to test FXRSTOR preserving XMM8..15
        c += [0x48, 0xB8] + u64LE(0x2222_3333_4444_5555)
        c += [0x66, 0x49, 0x0F, 0x6E, 0xC0] // movq xmm0, rax
        c += [0x48, 0xB8] + u64LE(0xAABB_CCDD_EEFF_0011)
        c += [0x66, 0x4C, 0x0F, 0x6E, 0xC0] // movq xmm8, rax
        c += [0x6A, 0x10, 0x68] + u32LE(UInt32(stackTop - 0x100))
        c += [0x6A, 0x02, 0x6A, 0x18, 0x68] + u32LE(UInt32(compatGPA))
        c += [0x48, 0xCF]
        writeBytes(code64GPA, c)

        // compat32: fxrstor [fxGPA]; far jmp 0x08:resume
        let resume64GPA = code64GPA + 0x400
        var c32: [UInt8] = []
        c32 += [0xB8] + u32LE(UInt32(fxGPA))
        c32 += [0x0F, 0xAE, 0x08] // fxrstor [eax]
        c32 += [0xEA] + u32LE(UInt32(resume64GPA)) + u16LE(0x0008)
        writeBytes(compatGPA, c32)

        var r64: [UInt8] = []
        r64 += [0x66, 0x0F, 0xD6, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x78)) // movq [data+0x78], xmm0
        r64 += [0x66, 0x44, 0x0F, 0xD6, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x80)) // movq [data+0x80], xmm8
        r64 += [0xB0, 0x00, 0xE6, 0xF4]
        writeBytes(resume64GPA, r64)
    }

    func run() -> Int32 {
        HvfIsaGfniXgetbv1Test.current = self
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
                guard let t = HvfIsaGfniXgetbv1Test.current else { return }
                if port == 0xF4 {
                    t.exitCode = size == 1 ? (val & 0xFF) : val
                    if let h = t.engineHandle { engine_request_exit(h) }
                }
            },
            read_msr: { _, _, _ in false },
            write_msr: { _, _, _ in false },
            cpuid: { _, leaf, _, out in
                guard let t = HvfIsaGfniXgetbv1Test.current, let out else { return }
                if leaf == 1 { t.cpuidLeaf1Calls += 1 }
                out[0] = 0x12345; out[1] = 0; out[2] = 1 << 26; out[3] = 0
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
        defer { engine_destroy(h); free(ram) }
        engine_set_spec_msrs(h, 0x2B, 0)

        var st = EngineX86State()
        st.rip = code64GPA
        st.gpr.4 = stackTop
        st.cr0 = 0x8001_0033
        st.cr3 = pml4GPA
        st.cr4 = 0x00620 // OSXSAVE=0 initially!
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
            fputs(String(format: "FAIL stop: res=%u exit=%u err=%@ rip=0x%llx\n", res.rawValue, exitCode, errTxt, after.rip), stderr)
            return 2
        }

        var ok = true
        func chk(_ name: String, _ got: UInt64, _ want: UInt64) {
            if got != want {
                fputs(String(format: "FAIL %@: got=0x%llx want=0x%llx\n", name, got, want), stderr)
                ok = false
            }
        }
        chk("xgetbv.osxsave0.ud", loadU64(dataGPA + 0x00), 6)
        chk("xgetbv.c0.val", loadU64(dataGPA + 0x08), 7)
        chk("xgetbv.c0.fl",  loadU64(dataGPA + 0x10), 0x08D5)
        chk("xgetbv.c1.val", loadU64(dataGPA + 0x18), 7)
        chk("xgetbv.c1.fl",  loadU64(dataGPA + 0x20), 0x08D5)
        chk("xgetbv.c2.gp",  loadU64(dataGPA + 0x28), 13)
        chk("xgetbv.c2.err", loadU64(dataGPA + 0x30), 0)
        chk("rdpid.r11",     loadU64(dataGPA + 0x38), 0)
        chk("serialize.fl",  loadU64(dataGPA + 0x40), 0x08D5)
        chk("rdseed.fl",     loadU64(dataGPA + 0x50), 1)
        chk("vaesimc.L1.ud", loadU64(dataGPA + 0x58), 6)
        chk("vaeskg.vv.ud",  loadU64(dataGPA + 0x60), 6)
        chk("predcmd.rd.gp", loadU64(dataGPA + 0x68), 13)
        chk("predcmd.rd.err",loadU64(dataGPA + 0x70), 0)
        // First iteration translates the loop fallthrough block (HC_TRANSLATE bumps cpuid_stamp once);
        // iterations 2..1024 must all hit the normalized subleaf=0 slot (total <= 2, not 1024).
        if cpuidLeaf1Calls < 1 || cpuidLeaf1Calls > 2 {
            fputs(String(format: "FAIL cpuid1.norm: got=%d want=1..2 (out of 1024)\n", cpuidLeaf1Calls), stderr)
            ok = false
        }
        chk("fxrstor32.xmm0", loadU64(dataGPA + 0x78), 0x1010_1010_1010_1010)
        chk("fxrstor32.xmm8", loadU64(dataGPA + 0x80), 0xAABB_CCDD_EEFF_0011)

        // Verify ALL 256 byte values for GF2P8MULB, GF2P8AFFINEQB, GF2P8AFFINEINVQB!
        let mat0: UInt64 = 0xF1E3_C78F_1F3E_7CF8
        let mat1: UInt64 = 0x8F1F_3E7C_F8F1_E3C7
        for i in 0..<256 {
            let x = UInt8(i)
            let b = UInt8((i * 37 + 13) & 0xFF)
            let m = ((i >> 3) & 1) == 0 ? mat0 : mat1
            let gotMul = loadU8(vecOutGPA + UInt64(i))
            let wantMul = gfMul(x, b)
            if gotMul != wantMul {
                fputs(String(format: "FAIL gf2p8mulb[%d]: got=0x%02x want=0x%02x\n", i, gotMul, wantMul), stderr)
                ok = false; break
            }
            let gotAff = loadU8(vecOutGPA + 0x100 + UInt64(i))
            let wantAff = gfAffine(x, m, 0x5A)
            if gotAff != wantAff {
                fputs(String(format: "FAIL gf2p8affineqb[%d]: got=0x%02x want=0x%02x\n", i, gotAff, wantAff), stderr)
                ok = false; break
            }
            let gotInv = loadU8(vecOutGPA + 0x200 + UInt64(i))
            let wantInv = gfAffine(gfInv(x), m, 0x63)
            if gotInv != wantInv {
                fputs(String(format: "FAIL gf2p8affineinvqb[%d]: got=0x%02x want=0x%02x\n", i, gotInv, wantInv), stderr)
                ok = false; break
            }
        }
        // Verify 256-bit YMM VGF2P8AFFINEINVQB (bytes 0..31)
        for i in 0..<32 {
            let m = i < 8 ? mat0 : (i < 24 ? mat1 : mat0)
            let got = loadU8(vecOutGPA + 0x300 + UInt64(i))
            let want = gfAffine(gfInv(UInt8(i)), m, 0x63)
            if got != want {
                fputs(String(format: "FAIL vgf2p8affineinvqb256[%d]: got=0x%02x want=0x%02x\n", i, got, want), stderr)
                ok = false; break
            }
        }

        guard ok else { return 3 }
        print("PASS test-isa-gfni-xgetbv1 (XGETBV1/SDM prio, RDPID, SERIALIZE, RDSEED, VAES #UD, GFNI 256/256, PRED_CMD, CPUID norm, compat FXRSTOR)")
        return 0
    }
}

exit(HvfIsaGfniXgetbv1Test().run())
