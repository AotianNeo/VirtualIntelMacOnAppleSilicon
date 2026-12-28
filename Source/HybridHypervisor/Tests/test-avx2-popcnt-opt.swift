// Real Apple Silicon HVF regression test for AVX2 vpmaddubsw / vpack* YMM8..15 cache
// optimizations, intra-block dead-register kill, and hybrid CR0.TS-guarded NEON POPCNT.
// Run under default (CSSC+I8MM), LC_HVDBT_NO_CSSC=1 (M2/M3), and LC_HVDBT_NO_I8MM=1 LC_HVDBT_NO_CSSC=1 (M1).
//
// Coverage:
//   T1: vpmaddubsw (128/256-bit, reg/mem, saturation corners, d==rm, d==vvvv, vvvv==rm,
//       d==vvvv==rm, YMM8..15 heavy live pressure, exact #PF leaving d untouched across page boundary)
//   T2: vpacksswb, vpackuswb, vpackssdw, vpackusdw (128/256-bit, reg/mem, aliasing, saturation
//       corners, interleaved Stockfish-style NNUE loop using all YMM8..15 with pinned ones)
//   T3: Intra-block dead-register kill across 8 rotating dirty YMM8..15 registers
//   T4: POPCNT (16/32/64-bit, flags ZF/CF/OF/SF/AF/PF):
//       - CR0.TS=0 without prior NEON (inline CR0.TS check -> NEON fast path when !CSSC)
//       - CR0.TS=0 after SSE op (unguarded 4-insn NEON fast path when !CSSC)
//       - CR0.TS=1 (must NEVER trap #NM -> nm_count == 0; subsequent movaps proves #NM active!)
import CEngine
import Engine
import Foundation

final class HvfAvx2PopcntTest {
    nonisolated(unsafe) static var current: HvfAvx2PopcntTest?
    let ramBytes: UInt64 = 16 << 20
    var ram: UnsafeMutableRawPointer!
    var handle: OpaquePointer!
    var exitCode: UInt32 = 255

    let pml4GPA: UInt64  = 0x1000
    let pdptGPA: UInt64  = 0x2000
    let pdGPA: UInt64    = 0x3000
    let pt0GPA: UInt64   = 0x18000 // 4 KiB-aligned page table for 0..2 MiB so 0x11000 can be unmapped for #PF test!
    let gdtGPA: UInt64   = 0x4000
    let idtGPA: UInt64   = 0x5000
    let idtrGPA: UInt64  = 0x5F00
    let dataGPA: UInt64  = 0x6000
    let outGPA: UInt64   = 0x7000
    let codeGPA: UInt64  = 0x8000
    let nmHdlGPA: UInt64 = 0xB000
    let pfHdlGPA: UInt64 = 0xB200
    let stackTop: UInt64 = 0xF000
    let mappedPageGPA: UInt64   = 0x10000
    let unmappedPageGPA: UInt64 = 0x11000

    func ptr(_ gpa: UInt64) -> UnsafeMutableRawPointer { ram + Int(gpa) }
    func loadU64(_ gpa: UInt64) -> UInt64 { ptr(gpa).load(as: UInt64.self) }
    func storeU64(_ gpa: UInt64, _ v: UInt64) { ptr(gpa).storeBytes(of: v, as: UInt64.self) }
    func writeBytes(_ gpa: UInt64, _ b: [UInt8]) {
        b.withUnsafeBytes { _ = memcpy(ptr(gpa), $0.baseAddress!, $0.count) }
    }
    func readBytes(_ gpa: UInt64, count: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: count)
        out.withUnsafeMutableBytes { _ = memcpy($0.baseAddress!, ptr(gpa), count) }
        return out
    }
    func u32LE(_ v: UInt32) -> [UInt8] {
        [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 24) & 0xFF)]
    }
    func u64LE(_ v: UInt64) -> [UInt8] {
        (0..<8).map { UInt8((v >> ($0 * 8)) & 0xFF) }
    }

    func setIDTEntry(vector: Int, target: UInt64) {
        let base = idtGPA + UInt64(vector * 16)
        var d = [UInt8](repeating: 0, count: 16)
        d[0] = UInt8(target & 0xFF); d[1] = UInt8((target >> 8) & 0xFF)
        d[2] = 0x08; d[5] = 0x8E
        d[6] = UInt8((target >> 16) & 0xFF); d[7] = UInt8((target >> 24) & 0xFF)
        d[8] = UInt8((target >> 32) & 0xFF); d[9] = UInt8((target >> 40) & 0xFF)
        d[10] = UInt8((target >> 48) & 0xFF); d[11] = UInt8((target >> 56) & 0xFF)
        writeBytes(base, d)
    }

    // 3-byte VEX encoder: C4 [R X B mmmmm] [W vvvv L pp] opc modrm ...
    func vex3(map: Int, pp: Int, L: Int, W: Int = 0, dst: Int, vvvv: Int, rm: Int,
              memDisp32: UInt32? = nil, memBase: Int? = nil, memDisp8: Int8? = nil) -> [UInt8] {
        let rBit: UInt8 = (dst & 8) != 0 ? 0 : 0x80
        let xBit: UInt8 = 0x40
        let bReg = memBase ?? (memDisp32 != nil ? 0 : rm)
        let bBit: UInt8 = (bReg & 8) != 0 ? 0 : 0x20
        let b1: UInt8 = rBit | xBit | bBit | UInt8(map & 0x1F)
        let b2: UInt8 = UInt8((W & 1) << 7) | UInt8(((~vvvv) & 0xF) << 3) | UInt8((L & 1) << 2) | UInt8(pp & 3)
        let out: [UInt8] = [0xC4, b1, b2]
        // caller appends opcode + modrm
        _ = (memDisp32, memBase, memDisp8)
        return out
    }

    func emitVexRR(_ c: inout [UInt8], map: Int, pp: Int, L: Int, opc: UInt8, dst: Int, vvvv: Int, rm: Int) {
        c += vex3(map: map, pp: pp, L: L, dst: dst, vvvv: vvvv, rm: rm)
        c += [opc, UInt8(0xC0 | ((dst & 7) << 3) | (rm & 7))]
    }

    func emitVexMemAbs(_ c: inout [UInt8], map: Int, pp: Int, L: Int, opc: UInt8, dst: Int, vvvv: Int, addr: UInt32) {
        c += vex3(map: map, pp: pp, L: L, dst: dst, vvvv: vvvv, rm: 0, memDisp32: addr)
        // mod=00, rm=100 (SIB), SIB=0x25 (disp32)
        c += [opc, UInt8(((dst & 7) << 3) | 4), 0x25] + u32LE(addr)
    }

    func vmovdquLoad(_ c: inout [UInt8], L: Int, dst: Int, addr: UInt32) {
        emitVexMemAbs(&c, map: 1, pp: 2, L: L, opc: 0x6F, dst: dst, vvvv: 0, addr: addr)
    }
    func vmovdquStore(_ c: inout [UInt8], L: Int, src: Int, addr: UInt32) {
        emitVexMemAbs(&c, map: 1, pp: 2, L: L, opc: 0x7F, dst: src, vvvv: 0, addr: addr)
    }
    func vpmaddubswRR(_ c: inout [UInt8], L: Int, dst: Int, vvvv: Int, rm: Int) {
        emitVexRR(&c, map: 2, pp: 1, L: L, opc: 0x04, dst: dst, vvvv: vvvv, rm: rm)
    }
    func vpmaddubswMem(_ c: inout [UInt8], L: Int, dst: Int, vvvv: Int, addr: UInt32) {
        emitVexMemAbs(&c, map: 2, pp: 1, L: L, opc: 0x04, dst: dst, vvvv: vvvv, addr: addr)
    }
    func vpmaddwdRR(_ c: inout [UInt8], L: Int, dst: Int, vvvv: Int, rm: Int) {
        emitVexRR(&c, map: 1, pp: 1, L: L, opc: 0xF5, dst: dst, vvvv: vvvv, rm: rm)
    }
    func vpadddRR(_ c: inout [UInt8], L: Int, dst: Int, vvvv: Int, rm: Int) {
        emitVexRR(&c, map: 1, pp: 1, L: L, opc: 0xFE, dst: dst, vvvv: vvvv, rm: rm)
    }
    func vpacksswbRR(_ c: inout [UInt8], L: Int, dst: Int, vvvv: Int, rm: Int) {
        emitVexRR(&c, map: 1, pp: 1, L: L, opc: 0x63, dst: dst, vvvv: vvvv, rm: rm)
    }
    func vpackuswbRR(_ c: inout [UInt8], L: Int, dst: Int, vvvv: Int, rm: Int) {
        emitVexRR(&c, map: 1, pp: 1, L: L, opc: 0x67, dst: dst, vvvv: vvvv, rm: rm)
    }
    func vpackuswbMem(_ c: inout [UInt8], L: Int, dst: Int, vvvv: Int, addr: UInt32) {
        emitVexMemAbs(&c, map: 1, pp: 1, L: L, opc: 0x67, dst: dst, vvvv: vvvv, addr: addr)
    }
    func vpackssdwRR(_ c: inout [UInt8], L: Int, dst: Int, vvvv: Int, rm: Int) {
        emitVexRR(&c, map: 1, pp: 1, L: L, opc: 0x6B, dst: dst, vvvv: vvvv, rm: rm)
    }
    func vpackusdwRR(_ c: inout [UInt8], L: Int, dst: Int, vvvv: Int, rm: Int) {
        emitVexRR(&c, map: 2, pp: 1, L: L, opc: 0x2B, dst: dst, vvvv: vvvv, rm: rm)
    }
    func vpackusdwMem(_ c: inout [UInt8], L: Int, dst: Int, vvvv: Int, addr: UInt32) {
        emitVexMemAbs(&c, map: 2, pp: 1, L: L, opc: 0x2B, dst: dst, vvvv: vvvv, addr: addr)
    }

    // ---- Reference implementations ----
    static func clampI16(_ v: Int32) -> Int16 { Int16(max(-32768, min(32767, v))) }
    static func clampI8(_ v: Int32) -> Int8 { Int8(max(-128, min(127, v))) }
    static func clampU8(_ v: Int32) -> UInt8 { UInt8(max(0, min(255, v))) }
    static func clampU16(_ v: Int32) -> UInt16 { UInt16(max(0, min(65535, v))) }

    static func refPmaddubsw(_ a: [UInt8], _ b: [UInt8], lanes256: Bool) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 32)
        let n = lanes256 ? 32 : 16
        for i in stride(from: 0, to: n, by: 2) {
            let s0 = Int32(a[i]) * Int32(Int8(bitPattern: b[i]))
            let s1 = Int32(a[i + 1]) * Int32(Int8(bitPattern: b[i + 1]))
            let r = UInt16(bitPattern: clampI16(s0 + s1))
            out[i] = UInt8(r & 0xFF); out[i + 1] = UInt8(r >> 8)
        }
        return out
    }

    static func refPmaddwd(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 32)
        func i16(_ x: [UInt8], _ off: Int) -> Int32 {
            Int32(Int16(bitPattern: UInt16(x[off]) | (UInt16(x[off + 1]) << 8)))
        }
        for i in stride(from: 0, to: 32, by: 4) {
            let sum = i16(a, i) &* i16(b, i) &+ i16(a, i + 2) &* i16(b, i + 2)
            let u = UInt32(bitPattern: sum)
            out[i] = UInt8(u & 0xFF); out[i + 1] = UInt8((u >> 8) & 0xFF)
            out[i + 2] = UInt8((u >> 16) & 0xFF); out[i + 3] = UInt8((u >> 24) & 0xFF)
        }
        return out
    }

    static func refPaddd(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 32)
        for i in stride(from: 0, to: 32, by: 4) {
            let va = UInt32(a[i]) | (UInt32(a[i+1]) << 8) | (UInt32(a[i+2]) << 16) | (UInt32(a[i+3]) << 24)
            let vb = UInt32(b[i]) | (UInt32(b[i+1]) << 8) | (UInt32(b[i+2]) << 16) | (UInt32(b[i+3]) << 24)
            let s = va &+ vb
            out[i] = UInt8(s & 0xFF); out[i+1] = UInt8((s >> 8) & 0xFF)
            out[i+2] = UInt8((s >> 16) & 0xFF); out[i+3] = UInt8((s >> 24) & 0xFF)
        }
        return out
    }

    static func refPack(_ a: [UInt8], _ b: [UInt8], kind: Int, lanes256: Bool) -> [UInt8] {
        // kind: 0=sswb, 1=uswb, 2=ssdw, 3=usdw
        var out = [UInt8](repeating: 0, count: 32)
        let lanes = lanes256 ? 2 : 1
        for l in 0..<lanes {
            let base = l * 16
            if kind == 0 || kind == 1 {
                for j in 0..<8 {
                    let v0 = Int32(Int16(bitPattern: UInt16(a[base + j*2]) | (UInt16(a[base + j*2 + 1]) << 8)))
                    let v1 = Int32(Int16(bitPattern: UInt16(b[base + j*2]) | (UInt16(b[base + j*2 + 1]) << 8)))
                    out[base + j]     = kind == 0 ? UInt8(bitPattern: clampI8(v0)) : clampU8(v0)
                    out[base + 8 + j] = kind == 0 ? UInt8(bitPattern: clampI8(v1)) : clampU8(v1)
                }
            } else {
                for j in 0..<4 {
                    func i32(_ x: [UInt8], _ o: Int) -> Int32 {
                        Int32(bitPattern: UInt32(x[o]) | (UInt32(x[o+1]) << 8) | (UInt32(x[o+2]) << 16) | (UInt32(x[o+3]) << 24))
                    }
                    let v0 = i32(a, base + j*4)
                    let v1 = i32(b, base + j*4)
                    let r0: UInt16 = kind == 2 ? UInt16(bitPattern: clampI16(v0)) : clampU16(v0)
                    let r1: UInt16 = kind == 2 ? UInt16(bitPattern: clampI16(v1)) : clampU16(v1)
                    out[base + j*2]     = UInt8(r0 & 0xFF); out[base + j*2 + 1]     = UInt8(r0 >> 8)
                    out[base + 8 + j*2] = UInt8(r1 & 0xFF); out[base + 8 + j*2 + 1] = UInt8(r1 >> 8)
                }
            }
        }
        return out
    }

    // Input test vectors (placed at dataGPA + 0x000 .. 0x3FF)
    var vecA: [UInt8] = []
    var vecB: [UInt8] = []
    var vecPack16A: [UInt8] = []
    var vecPack16B: [UInt8] = []
    var vecPack32A: [UInt8] = []
    var vecPack32B: [UInt8] = []
    var vecOnes: [UInt8] = []
    var vecSentinel: [UInt8] = []

    let pfResumeRIPSlot: UInt64 = 0x6F00
    let pfCountSlot: UInt64     = 0x6F08
    let pfCr2Slot: UInt64       = 0x6F10
    let nmCountSlot: UInt64     = 0x6F18
    let nmResumeRIPSlot: UInt64 = 0x6F20

    func setupMemory() {
        var mem: UnsafeMutableRawPointer?
        precondition(posix_memalign(&mem, 16384, Int(ramBytes)) == 0 && mem != nil)
        ram = mem!
        memset(ram, 0, Int(ramBytes))

        // Map 0..2 MiB with 4 KiB pages (leaving unmappedPageGPA = 0x11000 NOT PRESENT!), 2..16 MiB with 2 MiB pages
        storeU64(pml4GPA, pdptGPA | 0x3)
        storeU64(pdptGPA, pdGPA | 0x3)
        storeU64(pdGPA, pt0GPA | 0x3)
        for p in 0..<512 {
            let gpa = UInt64(p * 4096)
            if gpa == unmappedPageGPA {
                storeU64(pt0GPA + UInt64(p * 8), 0) // unmapped guard page for #PF test
            } else {
                storeU64(pt0GPA + UInt64(p * 8), gpa | 0x3)
            }
        }
        for i in 1..<8 {
            storeU64(pdGPA + UInt64(i * 8), UInt64(i << 21) | 0x83)
        }

        storeU64(gdtGPA + 0x00, 0)
        storeU64(gdtGPA + 0x08, 0x00AF_9A00_0000_FFFF)
        storeU64(gdtGPA + 0x10, 0x00CF_9200_0000_FFFF)

        setIDTEntry(vector: 7, target: nmHdlGPA)
        setIDTEntry(vector: 14, target: pfHdlGPA)
        var idtr = [UInt8](repeating: 0, count: 10)
        idtr[0] = 0xFF; idtr[1] = 0x0F
        for b in 0..<8 { idtr[2 + b] = UInt8((idtGPA >> (b * 8)) & 0xFF) }
        writeBytes(idtrGPA, idtr)

        // #NM handler (vector 7, no error code): inc [nmCountSlot]; clear CR0.TS (clts); advance RIP to [nmResumeRIPSlot]; iretq
        var nmh: [UInt8] = []
        nmh += [0x50] // push rax
        nmh += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(nmCountSlot))
        nmh += [0x0F, 0x06] // clts
        nmh += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(nmResumeRIPSlot))
        nmh += [0x48, 0x89, 0x44, 0x24, 0x08] // mov [rsp+8], rax (overwrite saved RIP)
        nmh += [0x58, 0x48, 0xCF] // pop rax; iretq
        writeBytes(nmHdlGPA, nmh)

        // #PF handler (vector 14, has error code): inc [pfCountSlot]; mov rax, cr2; mov [pfCr2Slot], rax; overwrite RIP; pop err; iretq
        var pfh: [UInt8] = []
        pfh += [0x50] // push rax
        pfh += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(pfCountSlot))
        pfh += [0x0F, 0x20, 0xD0] // mov rax, cr2
        pfh += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(pfCr2Slot))
        pfh += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(pfResumeRIPSlot))
        pfh += [0x48, 0x89, 0x44, 0x24, 0x10] // mov [rsp+16], rax (skip rax + errcode)
        pfh += [0x58] // pop rax
        pfh += [0x48, 0x83, 0xC4, 0x08] // add rsp, 8
        pfh += [0x48, 0xCF] // iretq
        writeBytes(pfHdlGPA, pfh)

        // Build corner-case vectors
        // vecA / vecB: extreme saturation corners + mixed values across all 32 bytes
        vecA = [
            0xFF, 0xFF, 0xFF, 0xFF, 0x80, 0x80, 0x00, 0x01, 0x7F, 0xFE, 0x01, 0xFF, 0xAA, 0x55, 0xC3, 0x3C,
            0xFF, 0xFF, 0xFF, 0xFF, 0x90, 0xA0, 0x10, 0xF0, 0x00, 0x00, 0xFE, 0xFD, 0x77, 0x88, 0x12, 0x34,
        ]
        vecB = [
            0x80, 0x80, 0x7F, 0x7F, 0x80, 0x80, 0x80, 0x7F, 0x7F, 0x81, 0x7F, 0x80, 0x03, 0xFD, 0x40, 0xC0,
            0x7F, 0x7F, 0x80, 0x80, 0x7E, 0x82, 0x55, 0xAB, 0x7F, 0x80, 0x01, 0xFF, 0x22, 0xEE, 0x99, 0x11,
        ]
        let p16A: [Int16] = [-32768, -129, -128, -1, 0, 127, 128, 255, 256, 32767, -200, 200, 42, -42, 1000, -1000]
        let p16B: [Int16] = [32767, 256, 255, 128, 127, 0, -1, -128, -129, -32768, 500, -500, 15, -15, 0, 255]
        for v in p16A { let u = UInt16(bitPattern: v); vecPack16A += [UInt8(u & 0xFF), UInt8(u >> 8)] }
        for v in p16B { let u = UInt16(bitPattern: v); vecPack16B += [UInt8(u & 0xFF), UInt8(u >> 8)] }
        let p32A: [Int32] = [-2147483648, -32769, -32768, -1, 0, 32767, 32768, 65536]
        let p32B: [Int32] = [2147483647, 65536, 65535, 32768, 32767, 0, -1, -32769]
        for v in p32A { vecPack32A += u32LE(UInt32(bitPattern: v)) }
        for v in p32B { vecPack32B += u32LE(UInt32(bitPattern: v)) }
        vecOnes = (0..<16).flatMap { _ in [UInt8(1), UInt8(0)] }
        vecSentinel = (0..<32).map { UInt8(($0 &* 13 &+ 0xA5) & 0xFF) }

        writeBytes(dataGPA + 0x000, vecA)
        writeBytes(dataGPA + 0x020, vecB)
        writeBytes(dataGPA + 0x040, vecPack16A)
        writeBytes(dataGPA + 0x060, vecPack16B)
        writeBytes(dataGPA + 0x080, vecPack32A)
        writeBytes(dataGPA + 0x0A0, vecPack32B)
        writeBytes(dataGPA + 0x0C0, vecOnes)
        writeBytes(dataGPA + 0x0E0, vecSentinel)
        writeBytes(mappedPageGPA + 0xFF0, Array(vecB[0..<16]))

        // Build guest test code at codeGPA
        var c: [UInt8] = []
        // lidt [idtrGPA]
        c += [0x0F, 0x01, 0x1C, 0x25] + u32LE(UInt32(idtrGPA))

        // ---- T1: vpmaddubsw forms under full YMM8..15 pressure ----
        // Preload ymm8..15 with distinct vectors (A, B, P16A, P16B, P32A, P32B, Ones, Sentinel)
        for r in 0..<8 { vmovdquLoad(&c, L: 1, dst: 8 + r, addr: UInt32(dataGPA + UInt64(r * 0x20))) }
        // T1.0: 128-bit reg d!=rm (d=0, vvvv=8, rm=9) -> outGPA + 0x000
        vmovdquLoad(&c, L: 1, dst: 0, addr: UInt32(dataGPA + 0x0E0)) // fill upper 128b so we verify zeroing!
        vpmaddubswRR(&c, L: 0, dst: 0, vvvv: 8, rm: 9)
        vmovdquStore(&c, L: 1, src: 0, addr: UInt32(outGPA + 0x000))
        // T1.1: 128-bit mem (d=1, vvvv=8, [vecB]) -> outGPA + 0x020
        vmovdquLoad(&c, L: 1, dst: 1, addr: UInt32(dataGPA + 0x0E0))
        vpmaddubswMem(&c, L: 0, dst: 1, vvvv: 8, addr: UInt32(dataGPA + 0x020))
        vmovdquStore(&c, L: 1, src: 1, addr: UInt32(outGPA + 0x020))
        // T1.2: 256-bit reg d<8, vvvv>=8, rm>=8 (d=2, vvvv=8, rm=9) -> outGPA + 0x040
        vpmaddubswRR(&c, L: 1, dst: 2, vvvv: 8, rm: 9)
        vmovdquStore(&c, L: 1, src: 2, addr: UInt32(outGPA + 0x040))
        // T1.3: 256-bit reg d>=8, rm>=8, d!=rm (d=11, vvvv=8, rm=9) -> outGPA + 0x060
        vpmaddubswRR(&c, L: 1, dst: 11, vvvv: 8, rm: 9)
        vmovdquStore(&c, L: 1, src: 11, addr: UInt32(outGPA + 0x060))
        // T1.4: 256-bit reg d==rm>=8 (d=12, vvvv=8, rm=12 where ymm12=vecB) -> outGPA + 0x080
        vmovdquLoad(&c, L: 1, dst: 12, addr: UInt32(dataGPA + 0x020))
        vpmaddubswRR(&c, L: 1, dst: 12, vvvv: 8, rm: 12)
        vmovdquStore(&c, L: 1, src: 12, addr: UInt32(outGPA + 0x080))
        // T1.5: 256-bit reg d==vvvv==rm>=8 (d=13, vvvv=13, rm=13 where ymm13=vecA) -> outGPA + 0x0A0
        vmovdquLoad(&c, L: 1, dst: 13, addr: UInt32(dataGPA + 0x000))
        vpmaddubswRR(&c, L: 1, dst: 13, vvvv: 13, rm: 13)
        vmovdquStore(&c, L: 1, src: 13, addr: UInt32(outGPA + 0x0A0))
        // T1.6: 256-bit mem d<8 (d=3, vvvv=8, [vecB]) -> outGPA + 0x0C0
        vpmaddubswMem(&c, L: 1, dst: 3, vvvv: 8, addr: UInt32(dataGPA + 0x020))
        vmovdquStore(&c, L: 1, src: 3, addr: UInt32(outGPA + 0x0C0))
        // T1.7: 256-bit mem d>=8 (d=15, vvvv=8, [vecB]) -> outGPA + 0x0E0
        vpmaddubswMem(&c, L: 1, dst: 15, vvvv: 8, addr: UInt32(dataGPA + 0x020))
        vmovdquStore(&c, L: 1, src: 15, addr: UInt32(outGPA + 0x0E0))

        // T1.8: Exact #PF on page-crossing 256-bit memory vpmaddubsw ymm0, ymm8, [0x10FF0]:
        // ymm0 holds vecSentinel before the faulting instruction and MUST remain untouched after #PF!
        vmovdquLoad(&c, L: 1, dst: 0, addr: UInt32(dataGPA + 0x0E0))
        let pfResumePatchPos = c.count + 2
        c += [0x48, 0xB8] + u64LE(0) // movabs rax, resume_rip (patched below)
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(pfResumeRIPSlot))
        vpmaddubswMem(&c, L: 1, dst: 0, vvvv: 8, addr: UInt32(mappedPageGPA + 0xFF0))
        let pfResumeRIP = codeGPA + UInt64(c.count)
        let pfResumeBytes = u64LE(pfResumeRIP)
        for k in 0..<8 { c[pfResumePatchPos + k] = pfResumeBytes[k] }
        vmovdquStore(&c, L: 1, src: 0, addr: UInt32(outGPA + 0x100))

        // ---- T2: vpacksswb / vpackuswb / vpackssdw / vpackusdw + NNUE loop ----
        vmovdquLoad(&c, L: 1, dst: 8, addr: UInt32(dataGPA + 0x040)) // vecPack16A
        vmovdquLoad(&c, L: 1, dst: 9, addr: UInt32(dataGPA + 0x060)) // vecPack16B
        vmovdquLoad(&c, L: 1, dst: 10, addr: UInt32(dataGPA + 0x080)) // vecPack32A
        vmovdquLoad(&c, L: 1, dst: 11, addr: UInt32(dataGPA + 0x0A0)) // vecPack32B
        // T2.0: 256-bit vpacksswb ymm12, ymm8, ymm9 -> outGPA + 0x120
        vpacksswbRR(&c, L: 1, dst: 12, vvvv: 8, rm: 9)
        vmovdquStore(&c, L: 1, src: 12, addr: UInt32(outGPA + 0x120))
        // T2.1: 256-bit vpackuswb ymm9, ymm8, ymm9 (d==rm>=8!) -> outGPA + 0x140
        vpackuswbRR(&c, L: 1, dst: 9, vvvv: 8, rm: 9)
        vmovdquStore(&c, L: 1, src: 9, addr: UInt32(outGPA + 0x140))
        // T2.2: 256-bit vpackuswb mem ymm13, ymm8, [vecPack16B] -> outGPA + 0x160
        vpackuswbMem(&c, L: 1, dst: 13, vvvv: 8, addr: UInt32(dataGPA + 0x060))
        vmovdquStore(&c, L: 1, src: 13, addr: UInt32(outGPA + 0x160))
        // T2.3: 128-bit vpackssdw xmm14, xmm10, xmm11 (verifies upper-128b zeroing!) -> outGPA + 0x180
        vmovdquLoad(&c, L: 1, dst: 14, addr: UInt32(dataGPA + 0x0E0))
        vpackssdwRR(&c, L: 0, dst: 14, vvvv: 10, rm: 11)
        vmovdquStore(&c, L: 1, src: 14, addr: UInt32(outGPA + 0x180))
        // T2.4: 256-bit vpackssdw ymm14, ymm10, ymm11 -> outGPA + 0x1A0
        vpackssdwRR(&c, L: 1, dst: 14, vvvv: 10, rm: 11)
        vmovdquStore(&c, L: 1, src: 14, addr: UInt32(outGPA + 0x1A0))
        // T2.5: 256-bit vpackusdw ymm15, ymm10, ymm11 -> outGPA + 0x1C0
        vpackusdwRR(&c, L: 1, dst: 15, vvvv: 10, rm: 11)
        vmovdquStore(&c, L: 1, src: 15, addr: UInt32(outGPA + 0x1C0))
        // T2.6: 256-bit vpackusdw mem ymm4, ymm10, [vecPack32B] -> outGPA + 0x1E0
        vpackusdwMem(&c, L: 1, dst: 4, vvvv: 10, addr: UInt32(dataGPA + 0x0A0))
        vmovdquStore(&c, L: 1, src: 4, addr: UInt32(outGPA + 0x1E0))

        // T2.7: Stockfish-style NNUE loop (8 iterations) using all YMM8..15 + pinned ymm10=ones:
        //   ymm8,9 = accumulators; ymm10 = ones; ymm11 = inputA; ymm12..15 = temps
        vmovdquLoad(&c, L: 1, dst: 8, addr: UInt32(dataGPA + 0x080))
        vmovdquLoad(&c, L: 1, dst: 9, addr: UInt32(dataGPA + 0x0A0))
        vmovdquLoad(&c, L: 1, dst: 10, addr: UInt32(dataGPA + 0x0C0)) // ones
        vmovdquLoad(&c, L: 1, dst: 11, addr: UInt32(dataGPA + 0x000)) // vecA
        c += [0xB9] + u32LE(8) // mov ecx, 8
        let nnueLoop = c.count
        vpmaddubswMem(&c, L: 1, dst: 0, vvvv: 11, addr: UInt32(dataGPA + 0x020))
        vpmaddwdRR(&c, L: 1, dst: 0, vvvv: 0, rm: 10)
        vpadddRR(&c, L: 1, dst: 8, vvvv: 8, rm: 0)
        vpmaddubswMem(&c, L: 1, dst: 1, vvvv: 11, addr: UInt32(dataGPA + 0x020))
        vpmaddwdRR(&c, L: 1, dst: 1, vvvv: 1, rm: 10)
        vpadddRR(&c, L: 1, dst: 9, vvvv: 9, rm: 1)
        vpackssdwRR(&c, L: 1, dst: 12, vvvv: 8, rm: 9)
        vpackuswbRR(&c, L: 1, dst: 11, vvvv: 12, rm: 12)
        c += [0xFF, 0xC9] // dec ecx
        let relNnue = Int32(nnueLoop - (c.count + 6))
        c += [0x0F, 0x85] + u32LE(UInt32(bitPattern: relNnue))
        vmovdquStore(&c, L: 1, src: 8, addr: UInt32(outGPA + 0x200))
        vmovdquStore(&c, L: 1, src: 9, addr: UInt32(outGPA + 0x220))
        vmovdquStore(&c, L: 1, src: 11, addr: UInt32(outGPA + 0x240))

        // ---- T3: Dead-register kill stress (all 8 YMM8..15 dirty & rotating in straight-line cache-safe run) ----
        for r in 0..<8 { vmovdquLoad(&c, L: 1, dst: 8 + r, addr: UInt32(dataGPA + UInt64(r * 0x20))) }
        // Make ymm8..15 dirty, then kill dead dirty slots while forcing evictions across 6 cache slots!
        vpadddRR(&c, L: 1, dst: 8, vvvv: 8, rm: 9)   // ymm8 dirty
        vpadddRR(&c, L: 1, dst: 9, vvvv: 9, rm: 10)  // ymm9 dirty
        vpadddRR(&c, L: 1, dst: 10, vvvv: 10, rm: 11)// ymm10 dirty
        vpadddRR(&c, L: 1, dst: 11, vvvv: 11, rm: 12)// ymm11 dirty
        vpadddRR(&c, L: 1, dst: 12, vvvv: 12, rm: 13)// ymm12 dirty
        vpadddRR(&c, L: 1, dst: 13, vvvv: 13, rm: 14)// ymm13 dirty (6 slots full & dirty!)
        // Now ymm8 is dead after this read, and overwritten 2 insns later (dead_kill_mask triggers on eviction!):
        vpadddRR(&c, L: 1, dst: 14, vvvv: 14, rm: 8) // reads ymm8 (last use!), writes ymm14 (forces eviction!)
        vpadddRR(&c, L: 1, dst: 15, vvvv: 15, rm: 9) // reads ymm9 (last use!), writes ymm15 (forces eviction!)
        vpadddRR(&c, L: 1, dst: 8, vvvv: 14, rm: 15) // overwrites ymm8!
        vpadddRR(&c, L: 1, dst: 9, vvvv: 10, rm: 11) // overwrites ymm9!
        for r in 0..<8 { vmovdquStore(&c, L: 1, src: 8 + r, addr: UInt32(outGPA + 0x260 + UInt64(r * 0x20))) }

        // ---- T4: POPCNT (16/32/64-bit, flags, CR0.TS=0 no-NEON, CR0.TS=0 post-NEON, CR0.TS=1 ZERO #NM!) ----
        // Use a jump target so tr_sse_get_neon_touched() resets to false before T4.0!
        c += [0xEB, 0x00] // jmp +0 (forces new target -> neon_touched = false!)
        func emitPopcntCase(_ c: inout [UInt8], val: UInt64, bits: Int, outOff: UInt64) {
            c += [0x48, 0xBE] + u64LE(val)         // movabs rsi, val
            c += [0x48, 0xB8] + u64LE(0xDEAD_BEEF_CAFE_BABE) // pre-fill rax (check 16b preserve / 32b zero-ext)
            c += [0xF9]                             // stc (verify popcnt clears CF!)
            if bits == 64 {
                c += [0xF3, 0x48, 0x0F, 0xB8, 0xC6] // popcnt rax, rsi
            } else if bits == 32 {
                c += [0xF3, 0x0F, 0xB8, 0xC6]       // popcnt eax, esi
            } else {
                c += [0x66, 0xF3, 0x0F, 0xB8, 0xC6] // popcnt ax, si
            }
            c += [0x9C, 0x5A]                       // pushfq; pop rdx (capture RFLAGS)
            c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(outGPA + outOff))
            c += [0x48, 0x89, 0x14, 0x25] + u32LE(UInt32(outGPA + outOff + 8))
        }
        // T4.0: CR0.TS=0, neon_touched=false (hits inline CR0.TS check -> NEON path on !CSSC)
        emitPopcntCase(&c, val: 0x0123_4567_89AB_CDEF, bits: 64, outOff: 0x380) // expect 32
        emitPopcntCase(&c, val: 0,                     bits: 64, outOff: 0x390) // expect 0, ZF=1
        emitPopcntCase(&c, val: 0x8000_0001_FFFF_0003, bits: 32, outOff: 0x3A0) // low32=0xFFFF0003 -> 18, upper32=0
        emitPopcntCase(&c, val: 0xFFFF_FFFF_FFFF_A55A, bits: 16, outOff: 0x3B0) // low16=0xA55A -> 8, upper48=DEAD_BEEF_CAFE_0008

        // T4.1: CR0.TS=0, neon_touched=true (preceded by SSE movaps xmm0, xmm1 -> unguarded 4-insn NEON path)
        c += [0x0F, 0x28, 0xC1] // movaps xmm0, xmm1
        emitPopcntCase(&c, val: 0xFFFF_FFFF_FFFF_FFFF, bits: 64, outOff: 0x3C0) // expect 64
        emitPopcntCase(&c, val: 0x8000_0000_0000_0000, bits: 64, outOff: 0x3D0) // expect 1, SF=0

        // T4.2: Set CR0.TS=1 -> POPCNT MUST NOT TRAP #NM (nm_count stays 0!)
        c += [0x0F, 0x20, 0xC0]       // mov rax, cr0
        c += [0x48, 0x83, 0xC8, 0x08] // or rax, 8 (CR0.TS)
        c += [0x0F, 0x22, 0xC0]       // mov cr0, rax
        emitPopcntCase(&c, val: 0x0123_4567_89AB_CDEF, bits: 64, outOff: 0x3E0) // expect 32, nm_count == 0
        emitPopcntCase(&c, val: 0,                     bits: 32, outOff: 0x3F0) // expect 0, ZF=1, nm_count == 0
        // Snapshot nm_count BEFORE the intentional SSE #NM probe into outGPA + 0x400:
        c += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(nmCountSlot))
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(outGPA + 0x400))

        // T4.3: Verify CR0.TS=1 really was enforced: movaps xmm0, xmm1 MUST trigger #NM (nm_count -> 1)
        let nmPatchPos = c.count + 2
        c += [0x48, 0xB8] + u64LE(0)
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(nmResumeRIPSlot))
        c += [0x0F, 0x28, 0xC1] // movaps xmm0, xmm1 -> traps #NM!
        let nmResumeRIP = codeGPA + UInt64(c.count)
        let nmResumeBytes = u64LE(nmResumeRIP)
        for k in 0..<8 { c[nmPatchPos + k] = nmResumeBytes[k] }

        // Exit cleanly via port 0xF4
        c += [0xB0, 0x00, 0xE6, 0xF4]
        writeBytes(codeGPA, c)
    }

    func assertVec(_ name: String, off: UInt64, expected: [UInt8]) -> Bool {
        let got = readBytes(outGPA + off, count: 32)
        if got != expected {
            fputs("FAIL \(name):\n  got: \(got.map { String(format: "%02x", $0) }.joined())\n  exp: \(expected.map { String(format: "%02x", $0) }.joined())\n", stderr)
            return false
        }
        return true
    }

    func run() -> Int32 {
        setupMemory()
        Self.current = self

        var cfg = EngineConfig(
            ram_bytes: ramBytes, ram_host: ram, kernel_model: true,
            precise_flags: true, tso: false, tzcnt_lzcnt: true,
            ram_below_4g: 0, hybrid: true, x87_mode: 0)

        var ops = EngineMachineOps(
            opaque: nil,
            mmio_read: { _, _, _ in 0 },
            mmio_write: { _, _, _, _ in },
            port_read: { _, _, _ in 0 },
            port_write: { _, port, size, raw in
                let t = HvfAvx2PopcntTest.current!
                let v = size == 1 ? (raw & 0xFF) : raw
                if port == 0xF4 {
                    t.exitCode = v
                    engine_request_exit(t.handle)
                }
            },
            read_msr: { _, _, _ in false },
            write_msr: { _, _, _ in false },
            cpuid: { _, _, _, out in
                if let out { out[0] = 0; out[1] = 0; out[2] = 0; out[3] = 0 }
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

        var st = EngineX86State()
        engine_get_state(handle, &st)
        st.rip = codeGPA
        st.gpr.4 = stackTop
        st.cr0 = 0x8001_0033 // PE|MP|ET|NE|WP|PG (TS=0)
        st.cr3 = pml4GPA
        st.cr4 = 0x40620     // OSFXSR|OSXMMEXCPT|OSXSAVE
        st.xcr0 = 0x7        // x87|SSE|AVX
        st.efer = 0xD01
        st.rflags = 2
        st.gdt_base = gdtGPA
        st.gdt_limit = 0x17
        st.sel.1 = 0x08
        st.sel.2 = 0x10
        st.mxcsr = 0x1F80
        st.fcw = 0x37F
        engine_set_state(handle, &st)

        let res = engine_run(handle)
        guard res == ENGINE_RUN_EXIT && exitCode == 0 else {
            let msg = engine_error_text(handle).map { String(cString: $0) } ?? ""
            fputs("FAIL engine_run res=\(res.rawValue) exit=\(exitCode) err=\(msg)\n", stderr)
            return 3
        }

        // Verify T1
        let ab128 = Self.refPmaddubsw(vecA, vecB, lanes256: false)
        let ab256 = Self.refPmaddubsw(vecA, vecB, lanes256: true)
        let aa256 = Self.refPmaddubsw(vecA, vecA, lanes256: true)
        guard assertVec("T1.0 128b reg", off: 0x000, expected: ab128),
              assertVec("T1.1 128b mem", off: 0x020, expected: ab128),
              assertVec("T1.2 256b reg d<8", off: 0x040, expected: ab256),
              assertVec("T1.3 256b reg d>=8", off: 0x060, expected: ab256),
              assertVec("T1.4 256b reg d==rm>=8", off: 0x080, expected: ab256),
              assertVec("T1.5 256b reg d==vvvv==rm>=8", off: 0x0A0, expected: aa256),
              assertVec("T1.6 256b mem d<8", off: 0x0C0, expected: ab256),
              assertVec("T1.7 256b mem d>=8", off: 0x0E0, expected: ab256) else { return 4 }

        // Verify T1.8 (#PF exactness)
        let pfCnt = loadU64(pfCountSlot)
        let pfCr2 = loadU64(pfCr2Slot)
        guard pfCnt == 1 && pfCr2 == unmappedPageGPA else {
            fputs("FAIL T1.8 #PF count=\(pfCnt) cr2=0x\(String(pfCr2, radix: 16)) (want 1, 0x11000)\n", stderr)
            return 5
        }
        guard assertVec("T1.8 #PF preserves d", off: 0x100, expected: vecSentinel) else { return 5 }

        // Verify T2
        guard assertVec("T2.0 vpacksswb 256b", off: 0x120, expected: Self.refPack(vecPack16A, vecPack16B, kind: 0, lanes256: true)),
              assertVec("T2.1 vpackuswb d==rm>=8", off: 0x140, expected: Self.refPack(vecPack16A, vecPack16B, kind: 1, lanes256: true)),
              assertVec("T2.2 vpackuswb 256b mem", off: 0x160, expected: Self.refPack(vecPack16A, vecPack16B, kind: 1, lanes256: true)),
              assertVec("T2.3 vpackssdw 128b zero-hi", off: 0x180, expected: Self.refPack(vecPack32A, vecPack32B, kind: 2, lanes256: false)),
              assertVec("T2.4 vpackssdw 256b", off: 0x1A0, expected: Self.refPack(vecPack32A, vecPack32B, kind: 2, lanes256: true)),
              assertVec("T2.5 vpackusdw 256b", off: 0x1C0, expected: Self.refPack(vecPack32A, vecPack32B, kind: 3, lanes256: true)),
              assertVec("T2.6 vpackusdw 256b mem", off: 0x1E0, expected: Self.refPack(vecPack32A, vecPack32B, kind: 3, lanes256: true)) else { return 6 }

        // Verify T2.7 NNUE loop reference
        var acc8 = vecPack32A, acc9 = vecPack32B, inp11 = vecA
        for _ in 0..<8 {
            let p0 = Self.refPmaddwd(Self.refPmaddubsw(inp11, vecB, lanes256: true), vecOnes)
            acc8 = Self.refPaddd(acc8, p0)
            let p1 = Self.refPmaddwd(Self.refPmaddubsw(inp11, vecB, lanes256: true), vecOnes)
            acc9 = Self.refPaddd(acc9, p1)
            let pk = Self.refPack(acc8, acc9, kind: 2, lanes256: true)
            inp11 = Self.refPack(pk, pk, kind: 1, lanes256: true)
        }
        guard assertVec("T2.7 NNUE acc8", off: 0x200, expected: acc8),
              assertVec("T2.7 NNUE acc9", off: 0x220, expected: acc9),
              assertVec("T2.7 NNUE inp11", off: 0x240, expected: inp11) else { return 7 }

        // Verify T3 dead-kill rotation reference
        var r = [vecA, vecB, vecPack16A, vecPack16B, vecPack32A, vecPack32B, vecOnes, vecSentinel]
        r[0] = Self.refPaddd(r[0], r[1])
        r[1] = Self.refPaddd(r[1], r[2])
        r[2] = Self.refPaddd(r[2], r[3])
        r[3] = Self.refPaddd(r[3], r[4])
        r[4] = Self.refPaddd(r[4], r[5])
        r[5] = Self.refPaddd(r[5], r[6])
        r[6] = Self.refPaddd(r[6], r[0])
        r[7] = Self.refPaddd(r[7], r[1])
        r[0] = Self.refPaddd(r[6], r[7])
        r[1] = Self.refPaddd(r[2], r[3])
        for idx in 0..<8 {
            guard assertVec("T3 ymm\(8 + idx)", off: 0x260 + UInt64(idx * 0x20), expected: r[idx]) else { return 8 }
        }

        // Verify T4 POPCNT + flags + CR0.TS=1 zero-#NM
        let arithMask: UInt64 = 0x8D5 // OF|SF|ZF|AF|PF|CF
        let popChecks: [(String, UInt64, UInt64, UInt64)] = [
            ("T4.0a 64b",      0x380, 32, 0),
            ("T4.0b 64b zero", 0x390, 0, 0x40), // ZF=1, all other arith flags=0
            ("T4.0c 32b",      0x3A0, 18, 0),
            ("T4.0d 16b",      0x3B0, 0xDEAD_BEEF_CAFE_0008, 0),
            ("T4.1a 64b all1", 0x3C0, 64, 0),
            ("T4.1b 64b msb",  0x3D0, 1, 0),
            ("T4.2a TS=1 64b", 0x3E0, 32, 0),
            ("T4.2b TS=1 32z", 0x3F0, 0, 0x40),
        ]
        for (name, off, expVal, expFlags) in popChecks {
            let gotVal = loadU64(outGPA + off)
            let gotFlags = loadU64(outGPA + off + 8) & arithMask
            guard gotVal == expVal && gotFlags == expFlags else {
                fputs("FAIL \(name): got val=0x\(String(gotVal, radix: 16)) flags=0x\(String(gotFlags, radix: 16)) (want val=0x\(String(expVal, radix: 16)) flags=0x\(String(expFlags, radix: 16)))\n", stderr)
                return 9
            }
        }
        let nmBeforeProbe = loadU64(outGPA + 0x400)
        let nmAfterProbe = loadU64(nmCountSlot)
        guard nmBeforeProbe == 0 && nmAfterProbe == 1 else {
            fputs("FAIL T4.2/4.3 CR0.TS #NM check: before_probe=\(nmBeforeProbe) (want 0) after_probe=\(nmAfterProbe) (want 1)\n", stderr)
            return 10
        }

        let noI8mm = ProcessInfo.processInfo.environment["LC_HVDBT_NO_I8MM"] ?? "0"
        let noCssc = ProcessInfo.processInfo.environment["LC_HVDBT_NO_CSSC"] ?? "0"
        print("PASS test-avx2-popcnt-opt (NO_I8MM=\(noI8mm) NO_CSSC=\(noCssc): vpmaddubsw/vpack*/NNUE/dead-kill/POPCNT+CR0.TS=1 0-#NM all PASS)")
        engine_destroy(handle)
        free(ram)
        return 0
    }
}

exit(HvfAvx2PopcntTest().run())
