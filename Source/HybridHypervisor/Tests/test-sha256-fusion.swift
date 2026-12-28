// Real Apple Silicon HVF correctness and throughput test for SHA-NI 4-round fusion
// and intra-block (ABCD, EFGH) state caching in emit_sse.c / translate.c.
// Verifies FIPS 180-4 SHA-256 vectors across:
//   T1: 7-Zip style (sha256rnds2; pshufd $0x0E; [sha256msg1]; sha256rnds2) on "", "abc", 2-block
//   T2: Interleaved schedule style (sha256rnds2; movdqa; palignr; paddd; sha256msg2; pshufd $0x0E; sha256rnds2)
//   T3: psrldq $8 and punpckhqdq xmm0 shift variants + exact post-fusion xmm0 architectural value
//   T4: Standalone (unpaired) sha256rnds2 chain with memory loads of xmm0 (exercises ext #8 read-cache)
//   T5: Mid-chain cache invalidation (paddd to cached reg), aliasing (vd==vs, vd==0, vs==0, mem),
//       and exact architectural state on unaligned movdqa #GP(0) immediately after a fused pair
//   T6: 64 MiB throughput measurement of the 7-Zip SHA-NI loop on real Apple Silicon HVF
import CEngine
import Engine
import Foundation

final class HvfSha256FusionTest {
    nonisolated(unsafe) static var current: HvfSha256FusionTest?
    let ramBytes: UInt64 = 16 << 20
    var ram: UnsafeMutableRawPointer!
    var engineHandle: OpaquePointer?
    var exitCode: UInt32 = 255

    let pml4GPA: UInt64      = 0x1000
    let pdptGPA: UInt64      = 0x2000
    let pdGPA: UInt64        = 0x3000
    let gdtGPA: UInt64       = 0x4000
    let idtGPA: UInt64       = 0x5000
    let constGPA: UInt64     = 0x6000  // +0x000: K[64] (256B), +0x100: bswap mask (16B), +0x110: IV (32B)
    let dataGPA: UInt64      = 0x7000  // test inputs & outputs
    let gpHandlerGPA: UInt64 = 0x8000
    let codeGPA: UInt64      = 0x9000
    let benchBufGPA: UInt64  = 0x100000 // 64 KiB aligned buffer hashed 1024x = 64 MiB
    let stackTop: UInt64     = 0xF000

    static let sha256K: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]
    static let sha256IV: [UInt32] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]

    func ptr(_ gpa: UInt64) -> UnsafeMutableRawPointer { ram + Int(gpa) }
    func loadU32(_ gpa: UInt64) -> UInt32 { ptr(gpa).load(as: UInt32.self) }
    func loadU64(_ gpa: UInt64) -> UInt64 { ptr(gpa).load(as: UInt64.self) }
    func storeU32(_ gpa: UInt64, _ v: UInt32) { ptr(gpa).storeBytes(of: v, as: UInt32.self) }
    func storeU64(_ gpa: UInt64, _ v: UInt64) { ptr(gpa).storeBytes(of: v, as: UInt64.self) }
    func u32LE(_ v: UInt32) -> [UInt8] {
        [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 24) & 0xFF)]
    }
    func writeBytes(_ gpa: UInt64, _ bytes: [UInt8]) {
        bytes.withUnsafeBytes { buf in _ = memcpy(ptr(gpa), buf.baseAddress!, buf.count) }
    }

    // Pure Swift reference for a single x86 SHA256RNDS2(vd=[H,G,D,C], vs=[F,E,B,A], wk=[wk0,wk1])
    static func ror32(_ x: UInt32, _ n: UInt32) -> UInt32 { (x >> n) | (x << (32 - n)) }
    static func refSha256Rnds2(vd: [UInt32], vs: [UInt32], wk0: UInt32, wk1: UInt32) -> [UInt32] {
        var a = vs[3], b = vs[2], c = vd[3], d = vd[2]
        var e = vs[1], f = vs[0], g = vd[1], h = vd[0]
        for wk in [wk0, wk1] {
            let s1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25)
            let ch = (e & f) ^ ((~e) & g)
            let t1 = h &+ s1 &+ ch &+ wk
            let s0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22)
            let maj = (a & b) ^ (a & c) ^ (b & c)
            let t2 = s0 &+ maj
            h = g; g = f; f = e; e = d &+ t1
            d = c; c = b; b = a; a = t1 &+ t2
        }
        return [f, e, b, a]
    }

    // Helper: emit SSE2/SSSE3/SHA-NI encodings cleanly (for xmm0..xmm9)
    func rex(_ r: Int, _ rm: Int) -> [UInt8] {
        let bits = (r >= 8 ? 4 : 0) | (rm >= 8 ? 1 : 0)
        return bits != 0 ? [UInt8(0x40 | bits)] : []
    }
    func modrmRR(_ r: Int, _ rm: Int) -> UInt8 { UInt8(0xC0 | ((r & 7) << 3) | (rm & 7)) }
    func movdqaRR(_ dst: Int, _ src: Int) -> [UInt8] { [0x66] + rex(dst, src) + [0x0F, 0x6F, modrmRR(dst, src)] }
    func padddRR(_ dst: Int, _ src: Int) -> [UInt8] { [0x66] + rex(dst, src) + [0x0F, 0xFE, modrmRR(dst, src)] }
    func pshufdRR(_ dst: Int, _ src: Int, _ imm: UInt8) -> [UInt8] { [0x66] + rex(dst, src) + [0x0F, 0x70, modrmRR(dst, src), imm] }
    func psrldqImm(_ dst: Int, _ imm: UInt8) -> [UInt8] { [0x66] + rex(0, dst) + [0x0F, 0x73, modrmRR(3, dst), imm] }
    func punpckhqdqRR(_ dst: Int, _ src: Int) -> [UInt8] { [0x66] + rex(dst, src) + [0x0F, 0x6D, modrmRR(dst, src)] }
    func punpcklqdqRR(_ dst: Int, _ src: Int) -> [UInt8] { [0x66] + rex(dst, src) + [0x0F, 0x6C, modrmRR(dst, src)] }
    func pshufbRR(_ dst: Int, _ src: Int) -> [UInt8] { [0x66] + rex(dst, src) + [0x0F, 0x38, 0x00, modrmRR(dst, src)] }
    func palignrRR(_ dst: Int, _ src: Int, _ imm: UInt8) -> [UInt8] { [0x66] + rex(dst, src) + [0x0F, 0x3A, 0x0F, modrmRR(dst, src), imm] }
    func sha256rnds2RR(_ dst: Int, _ src: Int) -> [UInt8] { rex(dst, src) + [0x0F, 0x38, 0xCB, modrmRR(dst, src)] }
    func sha256msg1RR(_ dst: Int, _ src: Int) -> [UInt8] { rex(dst, src) + [0x0F, 0x38, 0xCC, modrmRR(dst, src)] }
    func sha256msg2RR(_ dst: Int, _ src: Int) -> [UInt8] { rex(dst, src) + [0x0F, 0x38, 0xCD, modrmRR(dst, src)] }
    // movdqa xmm, [rax + disp32] (disp32 always safe)
    func movdqaLoadRax(_ dst: Int, _ disp: Int32) -> [UInt8] {
        [0x66] + rex(dst, 0) + [0x0F, 0x6F, UInt8(0x80 | ((dst & 7) << 3) | 0)] + u32LE(UInt32(bitPattern: disp))
    }
    func movdquLoadRdx(_ dst: Int, _ disp: Int32) -> [UInt8] {
        [0xF3] + rex(dst, 2) + [0x0F, 0x6F, UInt8(0x80 | ((dst & 7) << 3) | 2)] + u32LE(UInt32(bitPattern: disp))
    }
    func movdqaLoadRcx(_ dst: Int, _ disp: Int32) -> [UInt8] {
        [0x66] + rex(dst, 1) + [0x0F, 0x6F, UInt8(0x80 | ((dst & 7) << 3) | 1)] + u32LE(UInt32(bitPattern: disp))
    }
    func movdqaStoreRcx(_ src: Int, _ disp: Int32) -> [UInt8] {
        [0x66] + rex(src, 1) + [0x0F, 0x7F, UInt8(0x80 | ((src & 7) << 3) | 1)] + u32LE(UInt32(bitPattern: disp))
    }
    func movdqaLoadAbs(_ dst: Int, _ gpa: UInt64) -> [UInt8] {
        [0x66] + rex(dst, 0) + [0x0F, 0x6F, UInt8(0x04 | ((dst & 7) << 3)), 0x25] + u32LE(UInt32(gpa))
    }
    func movdqaStoreAbs(_ src: Int, _ gpa: UInt64) -> [UInt8] {
        [0x66] + rex(src, 0) + [0x0F, 0x7F, UInt8(0x04 | ((src & 7) << 3)), 0x25] + u32LE(UInt32(gpa))
    }

    // Emit a complete SHA-256 multi-block function (rcx=state[8], rdx=buf, r8=nblocks, rax=K[64], r9=bswapMask):
    // mode 0 = 7-Zip pattern (pshufd $0x0E + sha256msg1 inside pair)
    // mode 1 = Intel intrinsic pattern (movdqa+palignr+paddd+sha256msg2+pshufd inside pair)
    // mode 2 = OpenSSL psrldq $8 / punpckhqdq alternating pattern
    // mode 3 = Standalone unpaired sha256rnds2 (loads wk0..1 then wk2..3 via movq from stack without pshufd)
    func emitSha256Func(mode: Int) -> [UInt8] {
        var c: [UInt8] = []
        // Load state [A..H] from [rcx] into xmm2=[H,G,D,C] and xmm3=[F,E,B,A] (exact 7z.dll prologue!)
        c += movdqaLoadRcx(2, 0)                  // xmm2 = [A,B,C,D]
        c += movdqaLoadRcx(3, 16)                 // xmm3 = [E,F,G,H]
        c += pshufdRR(0, 2, 0x1B)                 // xmm0 = [D,C,B,A]
        c += pshufdRR(2, 3, 0x1B)                 // xmm2 = [H,G,F,E]
        c += movdqaRR(3, 2)                       // xmm3 = [H,G,F,E]
        c += punpcklqdqRR(2, 0)                   // xmm2 = [H,G,D,C]
        c += punpckhqdqRR(3, 0)                   // xmm3 = [F,E,B,A]
        c += movdqaLoadAbs(9, constGPA + 0x100)   // xmm9 = bswap32 mask

        let loopTop = c.count
        c += movdqaRR(8, 2)                       // save cdgh in xmm8
        c += movdqaRR(1, 3)                       // save abef in xmm1
        for k in 0..<4 {
            c += movdquLoadRdx(4 + k, Int32(k * 16))
            c += pshufbRR(4 + k, 9)
        }

        // 16 groups of 4 rounds (w regs rotate: 4, 5, 6, 7)
        let wReg = [4, 5, 6, 7]
        for g in 0..<16 {
            let cur = wReg[g & 3]
            let prev = wReg[(g + 3) & 3]
            let next = wReg[(g + 1) & 3]
            let kOff = Int32(g * 16)

            if mode == 0 {
                // Exact 7z.dll pattern
                c += movdqaLoadRax(0, kOff)
                c += padddRR(0, cur)
                c += sha256rnds2RR(2, 3)
                c += pshufdRR(0, 0, 0x0E)
                if g >= 2 && g <= 13 {
                    c += sha256msg1RR(wReg[(g + 2) & 3], wReg[(g + 3) & 3])
                }
                c += sha256rnds2RR(3, 2)
                if g >= 3 && g <= 14 {
                    let msg2Dst = wReg[(g + 1) & 3]
                    let msg2Prev = wReg[(g + 3) & 3]
                    c += movdqaRR(0, cur)
                    c += palignrRR(0, msg2Prev, 4)
                    c += padddRR(msg2Dst, 0)
                    c += sha256msg2RR(msg2Dst, cur)
                }
            } else if mode == 1 {
                // Intel intrinsic pattern: msg2 sequence runs BETWEEN sha256rnds2 #1 and pshufd $0x0E!
                // Uses xmm10 as scratch so xmm0 stays untouched until pshufd!
                c += movdqaLoadRax(0, kOff)
                c += padddRR(0, cur)
                c += sha256rnds2RR(2, 3)
                if g >= 3 && g <= 14 {
                    let msg2Dst = wReg[(g + 1) & 3]
                    let msg2Prev = wReg[(g + 3) & 3]
                    c += movdqaRR(10, cur)
                    c += palignrRR(10, msg2Prev, 4)
                    c += padddRR(msg2Dst, 10)
                    c += sha256msg2RR(msg2Dst, cur)
                }
                c += pshufdRR(0, 0, 0x0E)
                c += sha256rnds2RR(3, 2)
                if g >= 1 && g <= 12 {
                    c += sha256msg1RR(prev, cur)
                }
            } else if mode == 2 {
                // Alternate psrldq $8 and punpckhqdq xmm0, xmm0
                c += movdqaLoadRax(0, kOff)
                c += padddRR(0, cur)
                c += sha256rnds2RR(2, 3)
                if (g & 1) == 0 {
                    c += psrldqImm(0, 8)
                } else {
                    c += punpckhqdqRR(0, 0)
                }
                if g >= 2 && g <= 13 {
                    c += sha256msg1RR(wReg[(g + 2) & 3], wReg[(g + 3) & 3])
                }
                c += sha256rnds2RR(3, 2)
                if g >= 3 && g <= 14 {
                    let msg2Dst = wReg[(g + 1) & 3]
                    let msg2Prev = wReg[(g + 3) & 3]
                    c += movdqaRR(0, cur)
                    c += palignrRR(0, msg2Prev, 4)
                    c += padddRR(msg2Dst, 0)
                    c += sha256msg2RR(msg2Dst, cur)
                }
            } else {
                // Standalone unpaired sha256rnds2: spill xmm0 to [dataGPA + 0x400], reload high 64b via movq
                c += movdqaLoadRax(0, kOff)
                c += padddRR(0, cur)
                c += movdqaStoreAbs(0, dataGPA + 0x400)
                c += sha256rnds2RR(2, 3)
                // movq xmm0, [dataGPA + 0x408] (F3 0F 7E 04 25 <disp32>) — breaks pair fusion, tests standalone cache!
                c += [0xF3, 0x0F, 0x7E, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x408))
                if g >= 2 && g <= 13 {
                    c += sha256msg1RR(wReg[(g + 2) & 3], wReg[(g + 3) & 3])
                }
                c += sha256rnds2RR(3, 2)
                if g >= 3 && g <= 14 {
                    let msg2Dst = wReg[(g + 1) & 3]
                    let msg2Prev = wReg[(g + 3) & 3]
                    c += movdqaRR(0, cur)
                    c += palignrRR(0, msg2Prev, 4)
                    c += padddRR(msg2Dst, 0)
                    c += sha256msg2RR(msg2Dst, cur)
                }
            }
            _ = next
        }

        c += padddRR(2, 8)
        c += padddRR(3, 1)
        c += [0x48, 0x83, 0xC2, 0x40]             // add rdx, 64
        c += [0x49, 0x83, 0xE8, 0x01]             // sub r8, 1
        let disp = Int32(loopTop - (c.count + 6))
        c += [0x0F, 0x85] + u32LE(UInt32(bitPattern: disp)) // jne loopTop

        // Unpack back to [A,B,C,D] / [E,F,G,H] at [rcx]
        c += pshufdRR(0, 2, 0x1B)
        c += pshufdRR(2, 3, 0x1B)
        c += movdqaRR(3, 2)
        c += punpcklqdqRR(2, 0)
        c += punpckhqdqRR(3, 0)
        c += movdqaStoreRcx(2, 0)
        c += movdqaStoreRcx(3, 16)
        c += [0xC3] // ret
        return c
    }

    func installIdtGate(vector: Int, handler: UInt64) {
        let off = idtGPA + UInt64(vector * 16)
        let lo = (handler & 0xFFFF) | (UInt64(0x08) << 16) | (UInt64(0x8E) << 40) | (((handler >> 16) & 0xFFFF) << 48)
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
        for i in 0..<8 { storeU64(pdGPA + UInt64(i * 8), UInt64(i << 21) | 0x83) }

        storeU64(gdtGPA + 0x00, 0)
        storeU64(gdtGPA + 0x08, 0x00AF_9A00_0000_FFFF)
        storeU64(gdtGPA + 0x10, 0x00CF_9200_0000_FFFF)

        // IDT vector 13 (#GP): dump xmm0, xmm2, xmm3 to dataGPA + 0x500..0x530, bump count, advance RIP
        installIdtGate(vector: 13, handler: gpHandlerGPA)
        var gph: [UInt8] = []
        gph += [0x50]                                                   // push rax
        gph += [0x48, 0xFF, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x540)) // inc qword [gp_count]
        gph += movdqaStoreAbs(0, dataGPA + 0x500)
        gph += movdqaStoreAbs(2, dataGPA + 0x510)
        gph += movdqaStoreAbs(3, dataGPA + 0x520)
        gph += [0x48, 0x8B, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x548)) // mov rax, [resume_rip]
        gph += [0x48, 0x89, 0x44, 0x24, 0x10]                           // mov [rsp+16], rax (skip rax + errcode)
        gph += [0x58]                                                   // pop rax
        gph += [0x48, 0x83, 0xC4, 0x08]                                 // add rsp, 8 (pop error code)
        gph += [0x48, 0xCF]                                             // iretq
        writeBytes(gpHandlerGPA, gph)

        // Constants at constGPA
        for i in 0..<64 { storeU32(constGPA + UInt64(i * 4), Self.sha256K[i]) }
        let bswapMask: [UInt8] = [3,2,1,0, 7,6,5,4, 11,10,9,8, 15,14,13,12]
        writeBytes(constGPA + 0x100, bswapMask)
        for i in 0..<8 { storeU32(constGPA + 0x110 + UInt64(i * 4), Self.sha256IV[i]) }

        // Test inputs:
        //   dataGPA + 0x000: padded "abc" (1 block, 64B)
        var blkAbc = [UInt8](repeating: 0, count: 64)
        blkAbc[0] = 0x61; blkAbc[1] = 0x62; blkAbc[2] = 0x63; blkAbc[3] = 0x80; blkAbc[63] = 24
        writeBytes(dataGPA + 0x000, blkAbc)

        //   dataGPA + 0x040: padded 2-block "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" (128B)
        let msg2 = Array("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".utf8)
        var blk2 = [UInt8](repeating: 0, count: 128)
        for i in 0..<msg2.count { blk2[i] = msg2[i] }
        blk2[msg2.count] = 0x80
        let bits2 = UInt64(msg2.count * 8)
        blk2[126] = UInt8((bits2 >> 8) & 0xFF); blk2[127] = UInt8(bits2 & 0xFF)
        writeBytes(dataGPA + 0x040, blk2)

        //   dataGPA + 0x0C0: padded "" empty string (1 block, 64B)
        var blkEmpty = [UInt8](repeating: 0, count: 64)
        blkEmpty[0] = 0x80
        writeBytes(dataGPA + 0x0C0, blkEmpty)

        // Bench buffer (64 KiB deterministic data)
        for i in 0..<(65536 / 4) { storeU32(benchBufGPA + UInt64(i * 4), UInt32(i) &* 0x9E37_79B1) }

        // Write 4 SHA-256 functions at 0xA000, 0xB000, 0xC000, 0xD000
        for m in 0..<4 {
            writeBytes(0xA000 + UInt64(m * 0x1000), emitSha256Func(mode: m))
        }

        // Write driver at codeGPA (0x9000):
        //   Outputs (32 bytes each) at dataGPA + 0x100 + idx*32:
        //     idx 0..3: mode 0..3 on "abc"
        //     idx 4..7: mode 0..3 on 2-block NIST vector
        //     idx 8:    mode 0 on "" empty
        //   Edge-case outputs at dataGPA + 0x600:
        //     +0x600 (16B): xmm0 after fused pshufd $0x0E pair
        //     +0x610 (16B): xmm0 after fused psrldq $8 pair
        //     +0x620 (16B): xmm2 after mid-chain invalidation (paddd to xmm2) + sha256rnds2
        //     +0x630 (16B): vd==vs aliasing result
        //     +0x640 (16B): vd==0 aliasing result
        //     +0x650 (16B): vs==0 aliasing result
        //     +0x660 (16B): memory operand result
        var c: [UInt8] = []
        func emitCallSha(funcGPA: UInt64, outGPA: UInt64, bufGPA: UInt64, nblocks: UInt32) {
            // Copy IV -> outGPA
            c += movdqaLoadAbs(0, constGPA + 0x110)
            c += movdqaStoreAbs(0, outGPA)
            c += movdqaLoadAbs(0, constGPA + 0x120)
            c += movdqaStoreAbs(0, outGPA + 16)
            c += [0xB8] + u32LE(UInt32(constGPA))        // mov eax, constGPA
            c += [0xB9] + u32LE(UInt32(outGPA))          // mov ecx, outGPA
            c += [0xBA] + u32LE(UInt32(bufGPA))          // mov edx, bufGPA
            c += [0x41, 0xB8] + u32LE(nblocks)           // mov r8d, nblocks
            c += [0xBB] + u32LE(UInt32(funcGPA))         // mov ebx, funcGPA
            c += [0xFF, 0xD3]                            // call rbx
        }

        for m in 0..<4 {
            emitCallSha(funcGPA: 0xA000 + UInt64(m * 0x1000), outGPA: dataGPA + 0x100 + UInt64(m * 32), bufGPA: dataGPA + 0x000, nblocks: 1)
        }
        for m in 0..<4 {
            emitCallSha(funcGPA: 0xA000 + UInt64(m * 0x1000), outGPA: dataGPA + 0x180 + UInt64(m * 32), bufGPA: dataGPA + 0x040, nblocks: 2)
        }
        emitCallSha(funcGPA: 0xA000, outGPA: dataGPA + 0x200, bufGPA: dataGPA + 0x0C0, nblocks: 1)

        // Seed deterministic test vectors at dataGPA + 0x580..0x5B0:
        //   +0x580: v_wk  = [0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00]
        //   +0x590: v_cd  = [0x10203040, 0x50607080, 0x90A0B0C0, 0xD0E0F011]
        //   +0x5A0: v_ab  = [0x21324354, 0x65768798, 0xA9BACBDC, 0xEDFE0F12]
        //   +0x5B0: v_add = [0x01020304, 0x05060708, 0x090A0B0C, 0x0D0E0F10]
        let vWk:  [UInt32] = [0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00]
        let vCd:  [UInt32] = [0x10203040, 0x50607080, 0x90A0B0C0, 0xD0E0F011]
        let vAb:  [UInt32] = [0x21324354, 0x65768798, 0xA9BACBDC, 0xEDFE0F12]
        let vAdd: [UInt32] = [0x01020304, 0x05060708, 0x090A0B0C, 0x0D0E0F10]
        for i in 0..<4 {
            storeU32(dataGPA + 0x580 + UInt64(i * 4), vWk[i])
            storeU32(dataGPA + 0x590 + UInt64(i * 4), vCd[i])
            storeU32(dataGPA + 0x5A0 + UInt64(i * 4), vAb[i])
            storeU32(dataGPA + 0x5B0 + UInt64(i * 4), vAdd[i])
        }

        // Edge 1: Fused pshufd $0x0E pair -> verify xmm0 architectural value + mid-chain #GP(0) on unaligned movdqa!
        c += movdqaLoadAbs(0, dataGPA + 0x580)
        c += movdqaLoadAbs(2, dataGPA + 0x590)
        c += movdqaLoadAbs(3, dataGPA + 0x5A0)
        c += sha256rnds2RR(2, 3)
        c += pshufdRR(0, 0, 0x0E)
        c += sha256rnds2RR(3, 2)
        c += movdqaStoreAbs(0, dataGPA + 0x600)
        // Trigger #GP(0) on unaligned movdqa xmm4, [dataGPA + 0x581] immediately after fused pair!
        let leaPos = c.count
        c += [0x48, 0x8D, 0x05, 0, 0, 0, 0] // lea rax, [rip + disp] -> afterGp
        c += [0x48, 0x89, 0x04, 0x25] + u32LE(UInt32(dataGPA + 0x548))
        c += movdqaLoadAbs(4, dataGPA + 0x581) // unaligned -> #GP(0)! Handler dumps xmm0, xmm2, xmm3!
        let afterGp = c.count
        let gpDisp = Int32(afterGp - (leaPos + 7))
        for i in 0..<4 { c[leaPos + 3 + i] = u32LE(UInt32(bitPattern: gpDisp))[i] }

        // Edge 2: Fused psrldq $8 pair -> verify xmm0 architectural value (high 64b zeroed!)
        c += movdqaLoadAbs(0, dataGPA + 0x580)
        c += movdqaLoadAbs(2, dataGPA + 0x590)
        c += movdqaLoadAbs(3, dataGPA + 0x5A0)
        c += sha256rnds2RR(2, 3)
        c += psrldqImm(0, 8)
        c += sha256rnds2RR(3, 2)
        c += movdqaStoreAbs(0, dataGPA + 0x610)

        // Edge 3: Mid-chain cache invalidation (paddd modifies cached xmm2 between fused pair and next sha256rnds2!)
        c += movdqaLoadAbs(0, dataGPA + 0x580)
        c += movdqaLoadAbs(2, dataGPA + 0x590)
        c += movdqaLoadAbs(3, dataGPA + 0x5A0)
        c += movdqaLoadAbs(5, dataGPA + 0x5B0)
        c += sha256rnds2RR(2, 3)
        c += pshufdRR(0, 0, 0x0E)
        c += sha256rnds2RR(3, 2)
        c += padddRR(2, 5) // MUST invalidate (v28, v29) cache!
        c += movdqaLoadAbs(0, dataGPA + 0x580)
        c += sha256rnds2RR(2, 3)
        c += movdqaStoreAbs(2, dataGPA + 0x620)

        // Edge 4: vd == vs aliasing (sha256rnds2 xmm2, xmm2)
        c += movdqaLoadAbs(0, dataGPA + 0x580)
        c += movdqaLoadAbs(2, dataGPA + 0x590)
        c += sha256rnds2RR(2, 2)
        c += movdqaStoreAbs(2, dataGPA + 0x630)

        // Edge 5: vd == 0 aliasing (sha256rnds2 xmm0, xmm3)
        c += movdqaLoadAbs(0, dataGPA + 0x580)
        c += movdqaLoadAbs(3, dataGPA + 0x5A0)
        c += sha256rnds2RR(0, 3)
        c += movdqaStoreAbs(0, dataGPA + 0x640)

        // Edge 6: vs == 0 aliasing (sha256rnds2 xmm2, xmm0)
        c += movdqaLoadAbs(0, dataGPA + 0x580)
        c += movdqaLoadAbs(2, dataGPA + 0x590)
        c += sha256rnds2RR(2, 0)
        c += movdqaStoreAbs(2, dataGPA + 0x650)

        // Edge 7: Memory operand (sha256rnds2 xmm2, [dataGPA + 0x5A0])
        c += movdqaLoadAbs(0, dataGPA + 0x580)
        c += movdqaLoadAbs(2, dataGPA + 0x590)
        c += [0x0F, 0x38, 0xCB, 0x14, 0x25] + u32LE(UInt32(dataGPA + 0x5A0))
        c += movdqaStoreAbs(2, dataGPA + 0x660)

        // Edge 8: gf2p8affineinvqb between sha256rnds2 ops must invalidate v28/v29 cache
        c += movdqaLoadAbs(0, dataGPA + 0x580)
        c += movdqaLoadAbs(2, dataGPA + 0x590)
        c += movdqaLoadAbs(3, dataGPA + 0x5A0)
        c += movdqaLoadAbs(5, dataGPA + 0x5B0)
        c += movdqaLoadAbs(6, dataGPA + 0x590)
        c += sha256rnds2RR(2, 3)
        c += [0x66, 0x0F, 0x3A, 0xCF, 0xEE, 0x00] // gf2p8affineinvqb xmm5, xmm6, 0x00
        c += sha256rnds2RR(3, 2)
        c += movdqaStoreAbs(3, dataGPA + 0x670)

        // Edge 9: pcmpistrm writes implicit xmm0 and must invalidate cached state when abef/cdgh == 0
        c += movdqaLoadAbs(0, dataGPA + 0x580)
        c += movdqaLoadAbs(3, dataGPA + 0x5A0)
        c += movdqaLoadAbs(5, dataGPA + 0x5B0)
        c += movdqaLoadAbs(6, dataGPA + 0x5B0)
        c += sha256rnds2RR(0, 3)
        c += [0x66, 0x0F, 0x3A, 0x62, 0xEE, 0x00] // pcmpistrm xmm5, xmm6, 0x00 (writes xmm0)
        c += sha256rnds2RR(3, 0)
        c += movdqaStoreAbs(3, dataGPA + 0x680)

        // Exit Phase 1 (correctness); on resume, jump cleanly to Phase 2 at 0x9800.
        c += [0xB0, 0x00, 0xE6, 0xF4]
        let jmpBenchDisp = Int32(0x9800 - (Int(codeGPA) + c.count + 5))
        c += [0xE9] + u32LE(UInt32(bitPattern: jmpBenchDisp))
        precondition(c.count <= 0x800, "Phase 1 code overflowed into 0x9800 (\(c.count) bytes)")
        writeBytes(codeGPA, c)

        // Phase 2 (throughput bench at 0x9800): hash 64 KiB buffer 1024 times = 64 MiB via mode 0 (7z.dll pattern)
        var b: [UInt8] = []
        b += movdqaLoadAbs(0, constGPA + 0x110)
        b += movdqaStoreAbs(0, dataGPA + 0x700)
        b += movdqaLoadAbs(0, constGPA + 0x120)
        b += movdqaStoreAbs(0, dataGPA + 0x710)
        b += [0x41, 0xB9] + u32LE(1024) // mov r9d, 1024 outer iterations (64 MiB total)
        let benchLoop = b.count
        b += [0xB8] + u32LE(UInt32(constGPA))
        b += [0xB9] + u32LE(UInt32(dataGPA + 0x700))
        b += [0xBA] + u32LE(UInt32(benchBufGPA))
        b += [0x41, 0xB8] + u32LE(1024) // 1024 blocks * 64B = 64 KiB
        b += [0xBB] + u32LE(0xA000)
        b += [0xFF, 0xD3]
        b += [0x41, 0xFF, 0xC9]         // dec r9d
        let bDisp = Int32(benchLoop - (b.count + 6))
        b += [0x0F, 0x85] + u32LE(UInt32(bitPattern: bDisp))
        b += [0xB0, 0x00, 0xE6, 0xF4]
        writeBytes(0x9800, b)
    }

    func makeInitState(rip: UInt64) -> EngineX86State {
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
        st.gdt_limit = 0x17
        st.idt_base = idtGPA
        st.idt_limit = 0xFF
        st.sel.1 = 0x08
        st.sel.2 = 0x10
        st.mxcsr = 0x1F80
        st.fcw = 0x37F
        return st
    }

    func loadVec4(_ gpa: UInt64) -> [UInt32] {
        (0..<4).map { loadU32(gpa + UInt64($0 * 4)) }
    }

    func loadSha256Hex(_ gpa: UInt64) -> String {
        (0..<8).map { String(format: "%08x", loadU32(gpa + UInt64($0 * 4))) }.joined()
    }

    func run() -> Int32 {
        HvfSha256FusionTest.current = self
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
            x87_mode: UInt32(ENGINE_X87_MODE_BALANCED))
        var ops = EngineMachineOps(
            opaque: nil,
            mmio_read: { _, _, _ in 0 },
            mmio_write: { _, _, _, _ in },
            port_read: { _, _, _ in 0 },
            port_write: { _, port, size, val in
                guard let t = HvfSha256FusionTest.current else { return }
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

        // Phase 1: Correctness
        var st = makeInitState(rip: codeGPA)
        engine_set_state(h, &st)
        let res: EngineRunResult = CEngine.engine_run(h)
        guard res == ENGINE_RUN_EXIT && exitCode == 0 else {
            let errTxt = engine_error_text(h).map { String(cString: $0) } ?? "<none>"
            fputs("FAIL Phase 1 stop res=\(res.rawValue) exit=\(exitCode) err=\(errTxt)\n", stderr)
            return 2
        }

        let wantAbc   = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        let want2Blk  = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        let wantEmpty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

        var ok = true
        let modeNames = ["7z-pshufd", "intel-interleaved", "openssl-psrldq-punpck", "standalone-unpaired"]
        for m in 0..<4 {
            let gotAbc = loadSha256Hex(dataGPA + 0x100 + UInt64(m * 32))
            if gotAbc != wantAbc {
                fputs("FAIL \(modeNames[m]) 'abc': got=\(gotAbc) want=\(wantAbc)\n", stderr); ok = false
            }
            let got2 = loadSha256Hex(dataGPA + 0x180 + UInt64(m * 32))
            if got2 != want2Blk {
                fputs("FAIL \(modeNames[m]) 2-block: got=\(got2) want=\(want2Blk)\n", stderr); ok = false
            }
        }
        let gotEmpty = loadSha256Hex(dataGPA + 0x200)
        if gotEmpty != wantEmpty {
            fputs("FAIL empty: got=\(gotEmpty) want=\(wantEmpty)\n", stderr); ok = false
        }

        // Verify Edge 1..7 against pure Swift FIPS reference
        let vWk:  [UInt32] = [0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00]
        let vCd:  [UInt32] = [0x10203040, 0x50607080, 0x90A0B0C0, 0xD0E0F011]
        let vAb:  [UInt32] = [0x21324354, 0x65768798, 0xA9BACBDC, 0xEDFE0F12]
        let vAdd: [UInt32] = [0x01020304, 0x05060708, 0x090A0B0C, 0x0D0E0F10]
        let r1 = Self.refSha256Rnds2(vd: vCd, vs: vAb, wk0: vWk[0], wk1: vWk[1])
        let r2 = Self.refSha256Rnds2(vd: vAb, vs: r1, wk0: vWk[2], wk1: vWk[3])
        let wantShuf0: [UInt32] = [vWk[2], vWk[3], vWk[0], vWk[0]]
        let wantSrl0:  [UInt32] = [vWk[2], vWk[3], 0, 0]
        let r1Mod = (0..<4).map { r1[$0] &+ vAdd[$0] }
        let r3AfterInv = Self.refSha256Rnds2(vd: r1Mod, vs: r2, wk0: vWk[0], wk1: vWk[1])
        let wantAliasSelf = Self.refSha256Rnds2(vd: vCd, vs: vCd, wk0: vWk[0], wk1: vWk[1])
        let wantAliasVd0  = Self.refSha256Rnds2(vd: vWk, vs: vAb, wk0: vWk[0], wk1: vWk[1])
        let wantAliasVs0  = Self.refSha256Rnds2(vd: vCd, vs: vWk, wk0: vWk[0], wk1: vWk[1])
        let wantEdge8     = Self.refSha256Rnds2(vd: vAb, vs: r1, wk0: vWk[0], wk1: vWk[1])
        // pcmpistrm xmm5, xmm6, 0x00 with equal non-zero bytes in xmm5==xmm6==vAdd sets low 16 bits = 0xFFFF in xmm0
        let pcmpMaskXmm0: [UInt32] = [0x0000FFFF, 0, 0, 0]
        let wantEdge9     = Self.refSha256Rnds2(vd: vAb, vs: pcmpMaskXmm0, wk0: pcmpMaskXmm0[0], wk1: pcmpMaskXmm0[1])

        func checkVec(_ name: String, _ gpa: UInt64, _ want: [UInt32]) {
            let got = loadVec4(gpa)
            if got != want {
                fputs("FAIL \(name): got=\(got.map { String(format: "%08x", $0) }) want=\(want.map { String(format: "%08x", $0) })\n", stderr)
                ok = false
            }
        }
        checkVec("Edge1 post-fusion xmm0 (pshufd 0x0E)", dataGPA + 0x600, wantShuf0)
        if loadU64(dataGPA + 0x540) != 1 {
            fputs("FAIL Edge1 expected gp_count=1, got \(loadU64(dataGPA + 0x540))\n", stderr); ok = false
        }
        checkVec("Edge1 #GP(0) saved xmm0", dataGPA + 0x500, wantShuf0)
        checkVec("Edge1 #GP(0) saved xmm2", dataGPA + 0x510, r1)
        checkVec("Edge1 #GP(0) saved xmm3", dataGPA + 0x520, r2)
        checkVec("Edge2 post-fusion xmm0 (psrldq 8)", dataGPA + 0x610, wantSrl0)
        checkVec("Edge3 mid-chain invalidation", dataGPA + 0x620, r3AfterInv)
        checkVec("Edge4 vd==vs aliasing", dataGPA + 0x630, wantAliasSelf)
        checkVec("Edge5 vd==0 aliasing", dataGPA + 0x640, wantAliasVd0)
        checkVec("Edge6 vs==0 aliasing", dataGPA + 0x650, wantAliasVs0)
        checkVec("Edge7 memory operand", dataGPA + 0x660, r1)
        checkVec("Edge8 gf2p8affineinvqb invalidation", dataGPA + 0x670, wantEdge8)
        checkVec("Edge9 pcmpistrm xmm0 invalidation", dataGPA + 0x680, wantEdge9)
        guard ok else { return 3 }

        // Phase 2: 64 MiB SHA-NI throughput measurement (resumes into jmp 0x9800 after Phase 1's out 0xF4)
        exitCode = 255
        let t0 = DispatchTime.now().uptimeNanoseconds
        let rBench: EngineRunResult = CEngine.engine_run(h)
        let t1 = DispatchTime.now().uptimeNanoseconds
        guard rBench == ENGINE_RUN_EXIT && exitCode == 0 else {
            let errTxt = engine_error_text(h).map { String(cString: $0) } ?? "<none>"
            fputs("FAIL Phase 2 bench stop res=\(rBench.rawValue) exit=\(exitCode) err=\(errTxt)\n", stderr)
            return 4
        }
        let secs = Double(t1 - t0) / 1e9
        let mbps = 64.0 / secs
        print(String(format: "PASS test-sha256-fusion (all 4 FIPS patterns + 9 edge/#GP checks PASS; 64 MiB 7z-loop = %.1f MiB/s in %.3fs, digest=%@)",
                     mbps, secs, loadSha256Hex(dataGPA + 0x700)))
        return 0
    }
}

exit(HvfSha256FusionTest().run())
