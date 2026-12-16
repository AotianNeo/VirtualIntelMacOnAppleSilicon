#!/usr/bin/env python3
"""
Differential ISA Test Harness: QEMU TCG Oracle (LC_HVDBT=0) vs hvdbt CEngine (LC_HVDBT=1).
Assembles a bare-metal Multiboot1 -> 64-bit high-half test kernel with NASM + ld.lld,
executes each instruction test case with deterministic initial state, dumps GPRs + RFLAGS + XMM/YMM
over port 0xE9 debugcon, exits via port 0xF4, and verifies 0 bit diffs and 0 unexpected fallbacks.
"""
import argparse
import glob
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.environ.get(
    "VIM_ROOT",
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")),
)


def find_qemu(explicit=None):
    if explicit:
        return explicit
    env_q = os.environ.get("QEMU")
    if env_q and os.path.isfile(env_q) and os.access(env_q, os.X_OK):
        return env_q
    candidates = [
        os.path.join(ROOT, "Source", "Build", "qemu-win-appkit", "qemu-system-x86_64"),
        os.path.join(ROOT, "Source", "Build", "QEMU-arm64", "qemu-system-x86_64"),
        *sorted(
            glob.glob(os.path.join(ROOT, "Source", "Build", "AppRuntime-*", "qemu-system-x86_64")),
            key=os.path.getmtime,
            reverse=True,
        ),
        os.path.join(ROOT, "Source", "Build", "qemu-win-hvdbt", "qemu-system-x86_64"),
    ]
    for p in candidates:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return candidates[0]


def find_bios(explicit=None):
    if explicit:
        return explicit
    env_b = os.environ.get("QEMU_BIOS") or os.environ.get("BIOS")
    if env_b and os.path.isdir(env_b):
        return env_b
    candidates = [
        os.path.join(ROOT, "Source", "Build", "Products", "Virtual Aero Glass.app", "Contents", "Resources", "Runtime", "pc-bios"),
        os.path.join(ROOT, "Source", "Build", "QEMU-arm64", "pc-bios"),
        os.path.join(ROOT, "Source", "vendor", "qemu", "pc-bios"),
    ]
    for p in candidates:
        if os.path.isdir(p):
            return p
    return None


QEMU = find_qemu()
BIOS = find_bios()
NASM = os.environ.get("NASM") or shutil.which("nasm")
LLD = os.environ.get("LLD") or shutil.which("ld.lld") or "/opt/homebrew/bin/ld.lld"


def nasm_to_gas(asm: str) -> str:
    """Translate the script's NASM Intel-syntax kernel into GNU/LLVM .intel_syntax noprefix."""
    out = [".intel_syntax noprefix"]
    cur_global = "top"
    for raw in asm.splitlines():
        in_sq = False
        chars = []
        for ch in raw:
            if ch == "'":
                in_sq = not in_sq
            if ch == ";" and not in_sq:
                break
            chars.append(ch)
        st = "".join(chars).strip()
        if not st:
            continue
        if st == "bits 32":
            out.append(".code32")
            continue
        if st == "bits 64":
            out.append(".code64")
            continue
        if st.startswith("section "):
            out.append("." + st)
            continue
        if st.startswith("global "):
            out.append(".globl " + st[7:].strip())
            continue
        if st.startswith("align "):
            out.append(".balign " + st[6:].strip())
            continue
        m_times = re.match(r"^times\s+(.+?)\s+db\s+(.+)$", st)
        if m_times:
            out.append(f"    .fill ({m_times.group(1)}), 1, {m_times.group(2)}")
            continue
        m_lbl = re.match(r"^([A-Za-z0-9_.]+):(.*)$", st)
        if m_lbl:
            lbl, rest = m_lbl.group(1), m_lbl.group(2).strip()
            if lbl.startswith("."):
                lbl = f".L_{cur_global}_{lbl[1:]}"
            else:
                cur_global = lbl
            if not rest:
                out.append(f"{lbl}:")
                continue
            m_res = re.match(r"^res([bwqd])\s+(.+)$", rest)
            if m_res:
                mult = {"b": 1, "w": 2, "d": 4, "q": 8}[m_res.group(1)]
                out.append(f"{lbl}: .space ({m_res.group(2)}) * {mult}")
                continue
            out.append(f"{lbl}:")
            st = rest
        m_data = re.match(r"^(db|dw|dd|dq)\s+(.+)$", st)
        if m_data:
            dmap = {"db": ".byte", "dw": ".word", "dd": ".long", "dq": ".quad"}
            out.append(f"    {dmap[m_data.group(1)]} {m_data.group(2)}")
            continue
        m_fj = re.match(r"^jmp\s+(0x[0-9a-fA-F]+|\d+):([A-Za-z0-9_]+)$", st)
        if m_fj:
            out.append("    .byte 0xea")
            out.append(f"    .long {m_fj.group(2)}")
            out.append(f"    .word {m_fj.group(1)}")
            continue
        st = re.sub(r"(?<![A-Za-z0-9_])\.([A-Za-z_][A-Za-z0-9_]*)", lambda m: f".L_{cur_global}_{m.group(1)}", st)
        st = re.sub(r"\[\s*rel\s+([^\]]+)\]", r"[rip + \1]", st)
        st = re.sub(r"^push\s+qword\s+", "push ", st)
        st = re.sub(r"\btword\s*\[", "tbyte ptr [", st)
        st = re.sub(r"\b(byte|word|dword|qword)\s*\[", r"\1 ptr [", st)
        st = re.sub(r"\bst([0-7])\b", r"st(\1)", st)
        # x86-64 has no mov m64, imm64; split out-of-range 64-bit memory immediates into two dword stores.
        m_mq = re.match(r"^mov\s+qword\s+ptr\s+\[([^\]]+)\]\s*,\s*(0x[0-9a-fA-F]+)$", st)
        if m_mq:
            val = int(m_mq.group(2), 16)
            if val >= 0x80000000 and val < 0xFFFFFFFF80000000:
                expr = m_mq.group(1).strip()
                out.append(f"    mov dword ptr [{expr}], {val & 0xFFFFFFFF:#x}")
                out.append(f"    mov dword ptr [{expr} + 4], {(val >> 32) & 0xFFFFFFFF:#x}")
                continue
        out.append("    " + st)
    return "\n".join(out) + "\n"

BASELINE_TESTS = [
    ("nested_direct_and_indirect_calls", """
        xor eax, eax
        mov ecx, 24
        call .descend
        jmp .done
    .descend:
        test ecx, ecx
        jz .done_descending
        dec ecx
        lea r11, [rel .descend]
        test ecx, 1
        jz .direct
        call r11
        jmp .unwind
    .direct:
        call .descend
    .unwind:
        inc eax
    .done_descending:
        ret
    .done:
    """),
    ("smoke_add_adc", """
        add rax, rbx
        adc rcx, rdx
    """),
    ("smoke_aesenc", """
        aesenc xmm0, xmm1
        aesenc xmm0, xmm2
        aesenclast xmm0, xmm3
    """),
    ("stage3_xgetbv", """
        xor ecx, ecx
        xgetbv
    """),
    ("bmi1_andn_64_32", """
        andn r8, rax, rdx
        andn r9d, ebx, ecx
        andn r10, rbp, [rel scratch_buf + 16]
    """),
    ("bmi1_bextr_64_32_edge", """
        mov rcx, 0x1808
        bextr r8, rax, rcx
        mov ecx, 0x0c04
        bextr r9d, edx, ecx
        mov ecx, 0x0848 ; start > 64 -> 0
        bextr r10, [rel scratch_buf + 24], rcx
    """),
    ("bmi1_blsi_blsmsk_blsr_nonzero", """
        blsi r8, rax
        blsmsk r9, rdx
        blsr r10, rbx
        blsi r11d, [rel scratch_buf + 8]
    """),
    ("bmi1_blsi_zerosrc_cf", """
        xor eax, eax
        blsi r8, rax
    """),
    ("bmi1_blsr_zerosrc_cf", """
        xor eax, eax
        blsr r8, rax
    """),
    ("bmi2_bzhi_64_32_edge", """
        mov ecx, 29
        bzhi r8, rax, rcx
        mov ecx, 19
        bzhi r9d, edx, ecx
        mov ecx, 70 ; idx >= 64 -> CF=1
        bzhi r10, [rel scratch_buf + 32], rcx
    """),
    ("bmi2_mulx_rorx_shifts", """
        mulx r8, r9, rax
        mulx r10d, r11d, [rel scratch_buf + 16]
        rorx r12, rax, 19
        rorx r13d, ebx, 11
        mov ecx, 17
        shlx r14, rax, rcx
        shrx r15, rdx, rcx
        sarx rbx, rbx, rcx
    """),
    ("bmi2_pdep_pext_64_32", """
        pdep r8, rax, rbp
        pext r9, rdx, rbp
        pdep r10d, eax, esi
        pext r11d, edx, [rel scratch_buf + 40]
        xor ecx, ecx
        pdep r12, rax, rcx
        pext r13, rdx, rcx
    """),
    ("adx_adcx_adox_dual_chain", """
        ; Dual carry chains: CF via ADCX, OF via ADOX, preserving ZF/SF/PF/AF
        mov rax, -1
        add rax, 1      ; sets CF=1, ZF=1, OF=0
        mov r8, 0xffffffffffffffff
        mov r9, 0xffffffffffffffff
        adcx r8, rbx    ; uses CF=1 -> r8 wraps, CF=1
        adox r9, rbx    ; uses OF=0 -> r9 wraps, OF=1
        adcx r10, rdx
        adox r11, [rel scratch_buf + 48]
        adcx r12d, eax
        adox r13d, ecx
    """),
    ("narrow_sbb_self_flags", """
        ; Test narrow 8/16-bit sbb r, r (CF=0 and CF=1) preserving upper GPR bits & exact flags (AF/PF/ZF/SF/CF/OF)
        mov rax, 0x1122334455667788
        mov rbx, 0xaabbccddeeff0011
        clc
        sbb al, al
        pushfq
        pop r8
        clc
        sbb bx, bx
        pushfq
        pop r9
        stc
        sbb al, al
        pushfq
        pop r10
        stc
        sbb bx, bx
        pushfq
        pop r11
        stc
        sbb cx, cx
        adc r12, 0
    """),
    ("sha_ni_sha1_all", """
        sha1nexte xmm0, xmm1
        sha1msg1 xmm2, xmm3
        sha1msg2 xmm4, [rel scratch_buf + 64]
        sha1rnds4 xmm5, xmm6, 0
        sha1rnds4 xmm7, xmm8, 1
        sha1rnds4 xmm9, xmm10, 2
        sha1rnds4 xmm11, [rel scratch_buf + 80], 3
    """),
    ("sha_ni_sha256_all", """
        sha256msg1 xmm1, xmm2
        sha256msg2 xmm3, [rel scratch_buf + 96]
        sha256rnds2 xmm4, xmm5, xmm0
        sha256rnds2 xmm6, [rel scratch_buf + 112], xmm0
    """),
    ("vex128_zeroes_ymm_hi", """
        vpaddd xmm0, xmm1, xmm2
        vpxor xmm3, xmm4, [rel scratch_buf + 32]
        vmovdqa xmm5, xmm6
        vmovd eax, xmm0
        vmovq xmm7, rax
        vpinsrd xmm8, xmm9, ecx, 2
        vpextrd r8d, xmm8, 2
    """),
    ("avx2_256_moves_broadcast_insert_extract", """
        vmovdqu ymm0, [rel scratch_buf + 64]
        vmovdqa ymm1, ymm2
        vpbroadcastb ymm3, xmm4
        vpbroadcastw ymm4, [rel scratch_buf + 16]
        vpbroadcastd ymm5, xmm6
        vpbroadcastq ymm6, [rel scratch_buf + 24]
        vbroadcasti128 ymm7, [rel scratch_buf + 32]
        vinserti128 ymm8, ymm0, xmm1, 1
        vinserti128 ymm9, ymm0, [rel scratch_buf + 48], 0
        vextracti128 xmm10, ymm8, 1
        vextracti128 xmm11, ymm8, 0
    """),
    ("avx2_256_int_arith_bitwise_cmp", """
        vpaddb ymm0, ymm1, ymm2
        vpaddw ymm3, ymm4, ymm5
        vpaddd ymm6, ymm7, [rel scratch_buf + 32]
        vpaddq ymm8, ymm9, ymm10
        vpsubb ymm11, ymm12, ymm13
        vpsubd ymm14, ymm15, ymm0
        vpand ymm1, ymm2, ymm3
        vpor ymm4, ymm5, ymm6
        vpxor ymm7, ymm8, ymm9
        vpandn ymm10, ymm11, ymm12
        vpcmpeqb ymm13, ymm1, ymm2
        vpcmpgtd ymm14, ymm6, ymm7
        vpminsd ymm15, ymm3, ymm4
        vpmaxud ymm0, ymm5, ymm8
        vpabsd ymm1, ymm14
        vpsignb ymm2, ymm3, ymm4
    """),
    ("avx2_256_int_mul_madd", """
        vpmullw ymm0, ymm1, ymm2
        vpmulld ymm3, ymm4, [rel scratch_buf + 64]
        vpmulhw ymm5, ymm6, ymm7
        vpmulhuw ymm8, ymm9, ymm10
        vpmulhrsw ymm11, ymm12, ymm13
        vpmuludq ymm14, ymm15, ymm0
        vpmuldq ymm1, ymm2, ymm3
        vpmaddwd ymm4, ymm5, ymm6
        vpmaddubsw ymm7, ymm8, ymm9
    """),
    ("avx2_256_shifts_imm_reg_var", """
        vpsllw ymm0, ymm1, 5
        vpsrld ymm2, ymm3, 7
        vpsrad ymm4, ymm5, 11
        vpsllq ymm6, ymm7, 19
        vpslldq ymm8, ymm9, 3
        vpsrldq ymm10, ymm11, 5
        vmovq xmm12, rcx ; rcx = 19
        vpsllq ymm13, ymm1, xmm12
        ; Variable shifts with small and >=32/64 lane counts
        vpand ymm14, ymm2, ymm3
        vpsllvd ymm15, ymm4, ymm14
        vpsrlvd ymm0, ymm5, ymm14
        vpsravd ymm1, ymm6, ymm14
        vpsllvq ymm2, ymm7, ymm14
        vpsrlvq ymm3, ymm8, ymm14
    """),
    ("avx2_256_shuffles_permutes_packs", """
        vpshufb ymm0, ymm1, ymm2
        vpshufd ymm3, ymm4, 0x1b
        vpshufhw ymm5, ymm6, 0x93
        vpshuflw ymm7, ymm8, 0x4e
        vpunpcklbw ymm9, ymm1, ymm2
        vpunpckhwd ymm10, ymm3, ymm4
        vpunpckldq ymm11, ymm5, ymm6
        vpunpckhqdq ymm12, ymm7, ymm8
        vpacksswb ymm13, ymm1, ymm2
        vpackusdw ymm14, ymm3, ymm4
        vpackssdw xmm0, xmm1, xmm2
        vpackssdw ymm5, ymm6, ymm7
        vpackssdw ymm8, ymm9, [rel scratch_buf]
        vpalignr ymm15, ymm5, ymm6, 7
        vperm2i128 ymm0, ymm1, ymm2, 0x21
        vperm2i128 ymm3, ymm4, ymm5, 0x83
        vpermq ymm6, ymm7, 0x1b
        vpermd ymm8, ymm9, ymm10
    """),
    ("avx2_256_blends_pmovsx_zx_mskb_ptest", """
        vpblendd ymm0, ymm1, ymm2, 0xa5
        vpblendw ymm3, ymm4, ymm5, 0x5a
        vpblendvb ymm6, ymm7, ymm8, ymm9
        vpmovsxbw ymm10, xmm1
        vpmovzxbd ymm11, xmm2
        vpmovsxwd ymm12, xmm3
        vpmovzxdq ymm13, xmm4
        vpmovmskb r8d, ymm0
        vpmovmskb r9d, xmm10
        vptest ymm0, ymm1
    """),
    ("avx_256_fp_and_fma3", """
        ; Prepare finite normalized FP32 / FP64 vectors by masking exponent bits
        mov rax, 0x3ff000003ff00000
        vmovq xmm0, rax
        vpbroadcastq ymm0, xmm0
        mov rax, 0x4000000040000000
        vmovq xmm1, rax
        vpbroadcastq ymm1, xmm1
        mov rax, 0x3f8000003f800000
        vmovq xmm2, rax
        vpbroadcastq ymm2, xmm2
        vaddps ymm3, ymm0, ymm1
        vmulpd ymm4, ymm0, ymm1
        vfmadd132ps ymm3, ymm1, ymm2
        vfmadd213pd ymm4, ymm0, ymm1
        vfmsub231ps ymm5, ymm3, ymm2
        vfnmadd132pd ymm6, ymm4, ymm0
        vfnmsub213ps ymm7, ymm2, ymm1
        vfmadd132ss xmm8, xmm1, xmm2
        vfmsub213sd xmm9, xmm0, xmm1
        vmovmskps r10d, ymm3
        vmovmskpd r11d, ymm4
        vzeroupper
    """),
    ("xsave_xrstor_256_ymm_roundtrip", """
        lea rdi, [rel xsave_buf]
        xor eax, eax
        mov ecx, 128
        rep stosq
        mov eax, 7
        xor edx, edx
        xsave64 [rel xsave_buf]
        vzeroall
        mov eax, 7
        xor edx, edx
        xrstor64 [rel xsave_buf]
        ; Also test Windows SwapContext rfbm=4 (YMM_Hi128 only) xsave/xrstor
        mov eax, 4
        xor edx, edx
        xsave [rel xsave_buf]
        vzeroupper
        mov eax, 4
        xor edx, edx
        xrstor [rel xsave_buf]
    """),
    ("vzeroupper_rearm_ymm_after_branch", """
        ; VZEROUPPER clears MON_FP_AVX_YMM; subsequent branched 256-bit write must cleanly zero v16..v23 and re-arm
        vmovdqu ymm0, [rel scratch_buf]
        vmovdqu ymm1, [rel scratch_buf + 32]
        vzeroupper
        xor eax, eax
        test eax, eax
        jnz .Lskip_branch
        vmovdqu ymm2, [rel scratch_buf]
        jmp .Lrearm_next
    .Lskip_branch:
        vpaddd ymm3, ymm3, ymm4
    .Lrearm_next:
        vpaddd ymm3, ymm2, ymm0
        vmovdqu ymm4, [rel scratch_buf + 64]
        vpaddd ymm5, ymm4, ymm1
    """),
    ("avx2_cvt_vec", """
        mov rax, 0x00000007fffffffd
        vmovq xmm0, rax
        vpbroadcastq ymm0, xmm0
        vcvtdq2pd xmm1, xmm0
        vcvtdq2pd ymm2, xmm0
        vcvtpd2dq xmm3, xmm1
        vcvtpd2dq xmm4, ymm2
        vcvttpd2dq xmm5, xmm1
        vcvttpd2dq xmm6, ymm2
        vcvtdq2ps xmm7, xmm0
        vcvtdq2ps ymm8, ymm0
        vcvtps2dq xmm9, xmm7
        vcvtps2dq ymm10, ymm8
        vcvttps2dq xmm11, xmm7
        vcvttps2dq ymm12, ymm8
        vcvtps2pd xmm13, xmm7
        vcvtps2pd ymm14, xmm7
        vcvtpd2ps xmm15, ymm14
    """),
    ("avx_permil_round_insert_cmp_mask", """
        vpermilps xmm0, xmm1, 0x1b
        vpermilps ymm2, ymm3, 0x4e
        vpermilpd xmm4, xmm5, 0x2
        vpermilpd ymm6, ymm7, 0x9
        vpermilps xmm8, xmm9, xmm10
        vpermilps ymm11, ymm12, ymm13
        vpermilpd xmm14, xmm15, xmm1
        vpermilpd ymm0, ymm2, ymm4
        vroundss xmm1, xmm2, xmm3, 0
        vroundss xmm4, xmm5, dword [rel scratch_buf + 8], 1
        vroundsd xmm6, xmm7, xmm8, 3
        vroundsd xmm9, xmm10, qword [rel scratch_buf + 16], 4
        vinsertps xmm11, xmm12, xmm13, 0x1b
        vinsertps xmm14, xmm15, dword [rel scratch_buf + 4], 0x0d
        vextractps r8d, xmm1, 2
        vcmpss xmm0, xmm1, xmm2, 0
        vcmpss xmm3, xmm4, dword [rel scratch_buf], 1
        vcmpsd xmm5, xmm6, xmm7, 2
        vcmpps ymm8, ymm9, ymm10, 13
        vcmppd xmm11, xmm12, xmm13, 3
        vpsadbw xmm12, xmm13, xmm14
        vpsadbw ymm13, ymm14, ymm15
        vphminposuw xmm14, xmm15
        vpmaskmovd xmm15, xmm0, [rel scratch_buf]
        vpmaskmovq ymm1, ymm2, [rel scratch_buf + 32]
        vpmaskmovd [rel scratch_buf + 192], xmm3, xmm4
        vmovdqu xmm2, [rel scratch_buf + 192]
        mov dword [rel scratch_buf + 224], 0x1F80
        vldmxcsr [rel scratch_buf + 224]
        vstmxcsr [rel scratch_buf + 228]
        mov eax, [rel scratch_buf + 228]
    """),
    ("avx_f16c", """
        mov rax, 0xbc00380040003c00
        vmovq xmm1, rax
        mov rax, 0x000042003e004500
        vpinsrq xmm1, xmm1, rax, 1
        vcvtph2ps xmm0, xmm1
        vcvtph2ps ymm2, xmm1
        vcvtps2ph xmm3, xmm0, 0
        vcvtps2ph xmm4, ymm2, 4
        vcvtps2ph qword [rel scratch_buf + 256], xmm0, 0
        vmovq xmm5, qword [rel scratch_buf + 256]
    """),
    ("avx_scalar_fp", """
        mov eax, 0x3f800000
        vmovd xmm1, eax
        mov eax, 0x40000000
        vmovd xmm2, eax
        mov eax, 0x3f000000
        vmovd xmm3, eax
        mov eax, 0xc0400000
        vmovd xmm4, eax
        mov eax, 0x447a0000
        vmovd xmm5, eax
        mov rax, 0x3ff0000000000000
        vmovq xmm6, rax
        mov rax, 0x4000000000000000
        vmovq xmm7, rax
        mov rax, 0xc008000000000000
        vmovq xmm8, rax
        vaddss xmm9, xmm1, xmm2
        vsubss xmm10, xmm2, xmm3
        vmulss xmm11, xmm5, xmm2
        vdivss xmm12, xmm5, xmm3
        vminss xmm13, xmm4, xmm1
        vmaxss xmm14, xmm4, xmm1
        vaddss xmm15, xmm1, dword [rel scratch_buf]
        vaddsd xmm0, xmm6, xmm7
        vsubsd xmm1, xmm7, xmm8
        vmulsd xmm2, xmm6, xmm7
        vdivsd xmm3, xmm7, xmm6
        vminsd xmm4, xmm8, xmm6
        vmaxsd xmm5, xmm8, xmm6
        vaddsd xmm6, xmm6, qword [rel scratch_buf + 16]
        vsqrtss xmm7, xmm5, xmm2
        vsqrtsd xmm8, xmm0, xmm3
    """),
    ("avx2_gather_qword_indices_dword_data", """
        ; XMM and YMM indices both use an XMM destination and mask.
        lea rbx, [rel scratch_buf]
        mov qword [rbx + 128], 1
        mov qword [rbx + 136], 3
        mov qword [rbx + 144], 5
        mov qword [rbx + 152], 7
        vmovdqu ymm1, [rbx + 128]
        vpcmpeqd ymm2, ymm2, ymm2
        vmovdqa ymm9, ymm2
        ; XMM indices: read only two dwords, clear all bits above bit 63.
        vpgatherqd xmm0, [rbx + xmm1*4], xmm2
        ; A disabled mask retains just the low 64 destination bits.
        vpxor xmm4, xmm4, xmm4
        vgatherqps xmm3, [rbx + xmm1*4], xmm4
        ; YMM indices: four dwords, including both upper indices.
        vpgatherqd xmm8, [rbx + ymm1*4], xmm9
    """),
    ("avx2_gather", """
        mov dword [rel scratch_buf + 0], 0x11111111
        mov dword [rel scratch_buf + 4], 0x22222222
        mov dword [rel scratch_buf + 8], 0x33333333
        mov dword [rel scratch_buf + 12], 0x44444444
        mov dword [rel scratch_buf + 16], 0x55555555
        mov dword [rel scratch_buf + 20], 0x66666666
        mov dword [rel scratch_buf + 24], 0x77777777
        mov dword [rel scratch_buf + 28], 0x88888888
        mov eax, 0
        vmovd xmm1, eax
        mov eax, 1
        vpinsrd xmm1, xmm1, eax, 1
        mov eax, 2
        vpinsrd xmm1, xmm1, eax, 2
        mov eax, 0xffffffff
        vpinsrd xmm1, xmm1, eax, 3
        mov rax, 0x8000000000000000
        vmovq xmm2, rax
        mov rax, 0x0000000080000000
        vpinsrq xmm2, xmm2, rax, 1
        vgatherdps xmm0, [rel scratch_buf + xmm1*4], xmm2
        mov eax, 0
        vmovd xmm4, eax
        mov eax, 2
        vpinsrd xmm4, xmm4, eax, 1
        mov eax, 4
        vpinsrd xmm4, xmm4, eax, 2
        mov eax, 6
        vpinsrd xmm4, xmm4, eax, 3
        vpcmpeqd xmm5, xmm5, xmm5
        lea rax, [rel scratch_buf]
        vpgatherdd xmm3, [rax + xmm4*4 + 4], xmm5
        vpcmpeqd ymm6, ymm6, ymm6
        mov eax, 0
        vmovd xmm7, eax
        mov eax, 1
        vpinsrd xmm7, xmm7, eax, 1
        mov eax, 2
        vpinsrd xmm7, xmm7, eax, 2
        mov eax, 3
        vpinsrd xmm7, xmm7, eax, 3
        mov eax, 4
        vpinsrd xmm8, xmm7, eax, 0
        vinserti128 ymm7, ymm7, xmm8, 1
        vgatherdps ymm9, [rel scratch_buf + ymm7*4], ymm6
        mov eax, 0
        vmovd xmm10, eax
        mov eax, 1
        vpinsrd xmm10, xmm10, eax, 1
        vpcmpeqq xmm11, xmm11, xmm11
        vgatherdpd xmm12, [rel scratch_buf + xmm10*8], xmm11
    """),
    ("fma_addsub_dpps_maskmov", """
        ; lanes 1, 2, 4, 8 and 2, 2, 2, 2 and 3, 3, 3, 3
        mov eax, 0x3f800000
        vmovd xmm0, eax
        mov eax, 0x40000000
        vpinsrd xmm0, xmm0, eax, 1
        mov eax, 0x40800000
        vpinsrd xmm0, xmm0, eax, 2
        mov eax, 0x41000000
        vpinsrd xmm0, xmm0, eax, 3
        mov eax, 0x40000000
        vmovd xmm1, eax
        vpinsrd xmm1, xmm1, eax, 1
        vpinsrd xmm1, xmm1, eax, 2
        vpinsrd xmm1, xmm1, eax, 3
        mov eax, 0x40400000
        vmovd xmm2, eax
        vpinsrd xmm2, xmm2, eax, 1
        vpinsrd xmm2, xmm2, eax, 2
        vpinsrd xmm2, xmm2, eax, 3
        vmovaps xmm3, xmm0
        vfmaddsub231ps xmm3, xmm1, xmm2
        vmovaps xmm4, xmm0
        vfmsubadd231ps xmm4, xmm1, xmm2
        vmovaps xmm5, xmm0
        vfmaddsub213ps xmm5, xmm1, xmm2
        vmovaps xmm6, xmm1
        vfmaddsub132ps xmm6, xmm0, xmm2
        ; pd: 1.0, 2.0 and 3.0, 4.0
        mov rax, 0x3ff0000000000000
        vmovq xmm7, rax
        mov rax, 0x4000000000000000
        vpinsrq xmm7, xmm7, rax, 1
        mov rax, 0x4008000000000000
        vmovq xmm8, rax
        mov rax, 0x4010000000000000
        vpinsrq xmm8, xmm8, rax, 1
        vmovaps xmm9, xmm7
        vfmaddsub231pd xmm9, xmm8, xmm8
        vinsertf128 ymm0, ymm0, xmm0, 1
        vinsertf128 ymm1, ymm1, xmm1, 1
        vinsertf128 ymm2, ymm2, xmm2, 1
        vfmaddsub231ps ymm10, ymm1, ymm2
        vdpps xmm11, xmm0, xmm1, 0xFF
        vdpps xmm12, xmm0, xmm1, 0xF1
        vdpps ymm13, ymm0, ymm1, 0xFF
        vdppd xmm14, xmm7, xmm8, 0x31
        dpps xmm15, xmm0, 0xFF
        dppd xmm7, xmm8, 0x31
        mov dword [rel scratch_buf + 64], 0xffffffff
        mov dword [rel scratch_buf + 68], 0xffffffff
        mov dword [rel scratch_buf + 72], 0xffffffff
        mov dword [rel scratch_buf + 76], 0xffffffff
        mov eax, 0x80000000
        vmovd xmm8, eax
        mov eax, 0
        vpinsrd xmm8, xmm8, eax, 1
        mov eax, 0x80000000
        vpinsrd xmm8, xmm8, eax, 2
        mov eax, 0
        vpinsrd xmm8, xmm8, eax, 3
        lea rax, [rel scratch_buf + 64]
        vmaskmovps [rax], xmm8, xmm0
        vmaskmovps xmm2, xmm8, [rax]
    """),
    ("avx_vmovddup_m64_page_end", """
        ; Last mapped qword. VEX.128 reads exactly 8 bytes and clears YMM.high.
        mov ebx, 0x400000
        vmovdqu ymm8, [rel scratch_buf]
        vmovdqu [rbx - 32], ymm8
        vmovddup xmm8, [rbx - 8]
        vextracti128 xmm1, ymm8, 1
        ; VEX.256 still takes one qword from each of two separate 128-bit lanes.
        vmovddup ymm9, [rbx - 32]
        vextracti128 xmm2, ymm9, 1
    """),
    ("page_edge_vex", """
        ; Each target starts at page offset 0xffe, so the opcode crosses into the next page.
        align 4096
        jmp .edge_fmadd
        times 0xffe - 5 db 0x90
    .edge_fmadd:
        vfmadd231ss xmm3, xmm0, xmm1
        align 4096
        jmp .edge_movss
        times 0xffe - 5 db 0x90
    .edge_movss:
        vmovss xmm5, dword [rel scratch_buf]
        align 4096
        jmp .edge_movd
        times 0xffe - 5 db 0x90
    .edge_movd:
        vmovd xmm2, r9d
        align 4096
        jmp .edge_pack
        times 0xffe - 5 db 0x90
    .edge_pack:
        vpackssdw ymm1, ymm6, ymm7
        align 4096
        jmp .edge_shlx
        times 0xffe - 5 db 0x90
    .edge_shlx:
        shlx ebp, ebx, edi
    """),
    ("div_8_16", """
        mov eax, 0x1234
        xor edx, edx
        mov r8w, 0x10
        pushfq
        div r8w
        popfq
        mov r9d, eax
        mov r10d, edx
        mov eax, 0x00ff
        mov r8b, 7
        pushfq
        div r8b
        popfq
        mov r11d, eax
        mov eax, 0xffec
        mov edx, 0xffff
        mov r8w, 0xfffd
        pushfq
        idiv r8w
        popfq
        mov r12d, eax
        mov r13d, edx
        mov eax, 0xff9c
        mov r8b, 7
        pushfq
        idiv r8b
        popfq
        mov r14d, eax
    """),
    ("ymm_resident_chain", """
        vpcmpeqd ymm0, ymm0, ymm0
        vpand ymm1, ymm0, [rel scratch_buf]
        vperm2i128 ymm2, ymm0, ymm1, 0x20
        vpunpcklbw ymm3, ymm2, ymm1
        vpmullw ymm4, ymm3, ymm1
        vpaddw ymm5, ymm4, ymm2
        vextracti128 xmm6, ymm5, 1
    """),
    ("fma231_resident", """
        mov dword [rel scratch_buf], 0x3f800000
        vbroadcastss ymm0, [rel scratch_buf]
        vxorps ymm1, ymm1, ymm1
        vfmadd231ps ymm1, ymm0, ymm0
        vxorps ymm2, ymm2, ymm2
        vfmadd231ps ymm2, ymm2, ymm0
        vfmadd231ps ymm2, ymm0, ymm2
        vxorps ymm8, ymm8, ymm8
        vfmadd231ps ymm8, ymm0, ymm0
        vextractf128 xmm3, ymm1, 1
        vextractf128 xmm4, ymm2, 1
        vextractf128 xmm5, ymm8, 1
    """),
    ("mxcsr_round_up", """
        mov dword [rel scratch_buf], 0x5F80
        vldmxcsr [rel scratch_buf]
        mov eax, 0x3f800000
        vmovd xmm0, eax
        mov eax, 0x33800000
        vmovd xmm1, eax
        vxorps xmm2, xmm2, xmm2
        vaddss xmm2, xmm0, xmm1
        vstmxcsr [rel scratch_buf + 4]
        mov r10d, [rel scratch_buf + 4]
        mov dword [rel scratch_buf], 0x9FC0
        vldmxcsr [rel scratch_buf]
        vstmxcsr [rel scratch_buf + 4]
        mov r11d, [rel scratch_buf + 4]
        mov dword [rel scratch_buf], 0x1F80
        vldmxcsr [rel scratch_buf]
    """),
    ("fex_permq_blend_shuf_permd_mskb", """
        lea rsi, [rel scratch_buf]
        vmovdqu ymm0, [rsi]
        vmovdqu ymm8, [rsi + 32]
        vpermq ymm1, ymm0, 0x1e
        vpermq ymm2, ymm0, 0x39
        vpermq ymm3, ymm0, 0x93
        vpermq ymm9, ymm8, 0x4e
        vpblendd ymm4, ymm1, ymm2, 0xc0
        vpblendd ymm5, ymm2, ymm3, 0x0c
        vpblendd ymm6, ymm3, ymm0, 0x5a
        vpshufd ymm7, ymm4, 0x1b
        vpshufd ymm10, ymm9, 0x4e
        vpermd ymm11, ymm0, ymm5
        vpmovmskb r9d, ymm6
        vpmovmskb r10d, ymm10
        vextracti128 xmm12, ymm1, 1
        vextracti128 xmm13, ymm11, 1
    """),
    ("fex_fma3_all_orders", """
        lea rsi, [rel scratch_buf]
        vmovapd ymm0, [rsi]
        vmovapd ymm1, [rsi + 32]
        vmovapd ymm2, ymm0
        vmovapd ymm3, ymm1
        vfmsub231pd ymm2, ymm1, ymm0
        vfnmadd231pd ymm2, ymm0, ymm1
        vfmadd213pd ymm0, ymm1, ymm2
        vfnmsub213pd ymm1, ymm0, ymm2
        vfmadd132ps ymm3, ymm1, ymm2
        vextractf128 xmm4, ymm2, 1
        vextractf128 xmm5, ymm0, 1
        vextractf128 xmm6, ymm1, 1
        vextractf128 xmm7, ymm3, 1
    """),
    ("fex_vaes256_and_ldp256", """
        lea rbx, [rel scratch_buf]
        vmovdqa ymm0, [rbx]
        vmovdqa ymm1, [rbx + 32]
        vmovdqa ymm8, [rbx + 64]
        vaesenc ymm0, ymm0, ymm1
        vaesenclast ymm0, ymm0, ymm8
        vaesdec ymm1, ymm1, ymm0
        vaesdeclast ymm8, ymm8, ymm1
        vmovdqa [rbx + 96], ymm0
        vmovdqa [rbx + 128], ymm8
        vmovdqa ymm2, [rbx + 96]
        vmovdqa ymm9, [rbx + 128]
        vextracti128 xmm3, ymm2, 1
        vextracti128 xmm10, ymm9, 1
    """),
    ("blendv_bsl_alias", """
        mov dword [rel scratch_buf], 0x80000000
        mov dword [rel scratch_buf + 4], 0x3f800000
        mov dword [rel scratch_buf + 8], 0x40000000
        vbroadcastss ymm3, [rel scratch_buf]
        vbroadcastss ymm4, [rel scratch_buf + 4]
        vbroadcastss ymm14, [rel scratch_buf + 8]
        vpcmpeqd ymm5, ymm5, ymm5
        vpxor ymm6, ymm6, ymm6
        vblendvps ymm7, ymm4, ymm3, ymm5
        vblendvps ymm0, ymm4, ymm3, ymm6
        vmovaps ymm1, ymm4
        vblendvps ymm1, ymm1, ymm3, ymm5
        vmovaps ymm2, ymm3
        vblendvps ymm2, ymm4, ymm2, ymm5
        vmovaps ymm8, ymm5
        vblendvps ymm8, ymm4, ymm3, ymm8
        vblendvpd ymm9, ymm4, ymm14, ymm5
        vpblendvb ymm10, ymm4, ymm3, ymm6
        vblendvps ymm11, ymm8, ymm9, ymm10
        vextractf128 xmm12, ymm7, 1
        vextractf128 xmm13, ymm8, 1
        vextractf128 xmm15, ymm1, 1
    """),
    ("maskmov_fast_paths", """
        lea rbx, [rel scratch_buf]
        vmovdqu ymm0, [rbx]
        vmovdqu ymm1, [rbx + 32]
        vpxor ymm2, ymm2, ymm2
        vpcmpeqd ymm3, ymm3, ymm3
        ; mixed sign-bit mask: [-1, 0, -1, 0, 0, -1, 0, -1]
        mov dword [rbx + 64], 0x80000000
        mov dword [rbx + 68], 0x7fffffff
        mov dword [rbx + 72], 0x80000001
        mov dword [rbx + 76], 0x00000000
        mov dword [rbx + 80], 0x12345678
        mov dword [rbx + 84], 0xdeadbeef
        mov dword [rbx + 88], 0x00000001
        mov dword [rbx + 92], 0xffffffff
        vmovdqu ymm4, [rbx + 64]

        ; Preserve flags across fast paths
        mov eax, 5
        cmp eax, 10
        vmaskmovps ymm5, ymm2, [rbx]       ; all-zero load -> 0
        vmaskmovps ymm6, ymm3, [rbx]       ; all-ones load -> LDP
        vmaskmovps ymm7, ymm4, [rbx + 32]  ; partial load
        vmaskmovpd ymm8, ymm3, [rbx + 32]  ; all-ones 256b PD load
        vmaskmovps xmm9, xmm3, [rbx]       ; 128b all-ones load (zeros hi)
        vmaskmovps ymm10, ymm2, [0]        ; all-zero mask on unmapped addr must NOT fault!
        vmaskmovps [rbx + 128], ymm2, ymm0 ; all-zero store -> no-op
        vmaskmovps [rbx + 128], ymm3, ymm0 ; all-ones store -> STP
        vmaskmovpd [rbx + 160], ymm4, ymm1 ; partial store
        pushfq
        pop rcx
        vmovdqu ymm11, [rbx + 128]
        vmovdqu ymm12, [rbx + 160]
        vextractf128 xmm13, ymm6, 1
        vextractf128 xmm14, ymm7, 1
        vextractf128 xmm15, ymm12, 1
    """),
    ("avx2_vmpsadbw_high_src1", """
        ; src1.low = zeros, src1.high = 0xff bytes. The upper sums must all
        ; be 4 * 255, even when src1.high has no dedicated host register.
        vpxor ymm2, ymm2, ymm2
        vpcmpeqd xmm3, xmm3, xmm3
        vinserti128 ymm9, ymm2, xmm3, 1
        vmpsadbw ymm4, ymm9, ymm2, 0
        vextracti128 xmm5, ymm4, 1
        ; Nonuniform bytes, distinct lane controls and dst == src1.
        vmovdqu ymm10, [rel scratch_buf]
        vmpsadbw ymm10, ymm10, [rel scratch_buf + 64], 0x2b
        vextracti128 xmm6, ymm10, 1
    """),
    ("vpcmpistri_mpsadbw_maskmovdqu", """
        lea rbx, [rel scratch_buf]
        ; Set up ASCII strings for VPCMPISTRI
        mov qword [rbx + 0],  0x6f6c6c6548007a61 ; "az\\0Hello"
        mov qword [rbx + 8],  0x0000000000000000
        mov qword [rbx + 16], 0x6f77206f6c6c6548 ; "Hello wo"
        mov qword [rbx + 24], 0x0000000000646c72 ; "rld\\0"
        vmovdqu xmm0, [rbx]
        vmovdqu xmm1, [rbx + 16]
        vpcmpistri xmm0, xmm1, 0x00
        mov r8d, ecx
        pushfq
        pop r9
        vpcmpistri xmm0, [rbx + 16], 0x0c ; equal ordered (substring)
        mov r10d, ecx
        pushfq
        pop r11
        vpcmpistri xmm1, xmm1, 0x18       ; equal each + negative polarity
        mov r13d, ecx
        pushfq
        pop r14

        ; MPSADBW (128b) & VMPSADBW (128b + 256b)
        vmovdqu ymm2, [rbx + 64]
        vmovdqu ymm3, [rbx + 96]
        vmovdqu ymm4, ymm2
        mpsadbw xmm4, xmm3, 0x05
        vmpsadbw xmm5, xmm2, xmm3, 0x02
        vmpsadbw ymm6, ymm2, ymm3, 0x2d
        vmpsadbw ymm7, ymm2, [rbx + 96], 0x1a

        ; VMASKMOVDQU / MASKMOVDQU
        lea rdi, [rbx + 192]
        vmovdqu xmm10, [rbx + 128]
        mov qword [rbx + 144], 0x8000808000800080
        mov qword [rbx + 152], 0x0080000080008000
        vmovdqu xmm11, [rbx + 144]
        mov qword [rdi],     0x1122334455667788
        mov qword [rdi + 8], 0x99aabbccddeeff00
        vmaskmovdqu xmm10, xmm11
        vmovdqu xmm12, [rdi]
        maskmovdqu xmm10, xmm11
        vmovdqu xmm13, [rdi]
        ; Restore rdi before exiting
        mov rdi, rbx
    """),
    ("avx2_pmovsx_zx_mem_128_256", """
        ; Regression test for GB7 workload 202 (Text Processing): 256-bit VPMOVSX/ZX{BW,WD,DQ}
        ; load 16 bytes from memory (m128); log2sz(16) must return 4 (LDR Q), not 0 (LDR B).
        lea rbx, [rel scratch_buf]
        vpmovzxbw ymm0, [rbx]
        vpmovsxbw ymm1, [rbx + 16]
        vpmovzxwd ymm2, [rbx + 32]
        vpmovsxwd ymm3, [rbx + 48]
        vpmovzxdq ymm4, [rbx + 64]
        vpmovsxdq ymm5, [rbx + 80]
        vpmovzxbd ymm6, [rbx + 96]
        vpmovsxbd ymm7, [rbx + 104]
        vpmovzxbq ymm8, [rbx + 112]
        vpmovsxbq ymm9, [rbx + 116]
        vpmovzxwq ymm10, [rbx + 120]
        vpmovsxwq ymm11, [rbx + 128]
        ; Also verify 128-bit memory operand forms (m64/m32/m16) zero upper 128 bits
        vpmovzxbw xmm12, [rbx + 8]
        vpmovzxbd xmm13, [rbx + 12]
        vpmovzxbq xmm14, [rbx + 14]
        vpmovsxdq xmm15, [rbx + 24]
    """),
    ("avx2_pmovsx_zx_widen_alias_256", """
        ; Different low/high halves, including signed byte and word boundaries.
        mov rax, 0x80017ffe00ff807f
        vmovq xmm0, rax
        vmovdqa xmm1, xmm0
        vmovdqa xmm2, xmm0
        vmovdqa xmm3, xmm0
        vmovdqa xmm8, xmm0
        vmovdqa xmm9, xmm0
        vmovdqa xmm10, xmm0
        vpmovsxbd ymm1, xmm1
        vpmovzxbq ymm2, xmm2
        vpmovsxwq ymm3, xmm3
        vpmovzxbd ymm8, xmm8
        vpmovsxbq ymm9, xmm9
        vpmovzxwq ymm10, xmm10
        ; Consume cached upper halves even when the harness dumps only XMM.
        vextracti128 xmm4, ymm8, 1
        vextracti128 xmm5, ymm9, 1
        vextracti128 xmm6, ymm10, 1
    """),
    ("avx2_pmovsx_zx_widen_alias_128", """
        ; Legacy PMOV preserves the old YMM high half. VEX.128 must zero it.
        mov rax, 0x80017ffe00ff807f
        vmovq xmm0, rax
        vpbroadcastq ymm1, xmm0
        vmovdqa ymm2, ymm1
        vmovdqa ymm3, ymm1
        vmovdqa ymm8, ymm1
        vmovdqa ymm9, ymm1
        vmovdqa ymm10, ymm1
        pmovsxbd xmm1, xmm1
        pmovzxbq xmm2, xmm2
        pmovsxwq xmm3, xmm3
        vpmovzxbd xmm8, xmm8
        vpmovsxbq xmm9, xmm9
        vpmovzxwq xmm10, xmm10
        vextracti128 xmm4, ymm1, 1
        vextracti128 xmm5, ymm8, 1
    """),
    ("avx2_pmovsx_zx_widen_page_end", """
        ; The harness maps [0, 4 MiB). Any over-read touches the unmapped page.
        mov ebx, 0x400000
        mov rax, 0x807f00ff80017ffe
        mov [rbx - 8], rax
        pmovzxbd xmm0, [rbx - 4]
        pmovsxbq xmm1, [rbx - 2]
        pmovzxwq xmm2, [rbx - 4]
        vpmovsxbd xmm3, [rbx - 4]
        vpmovzxbq xmm4, [rbx - 2]
        vpmovsxwq xmm5, [rbx - 4]
        vpmovzxbd ymm8, [rbx - 8]
        vpmovsxbq ymm9, [rbx - 4]
        vpmovzxwq ymm10, [rbx - 8]
    """),
    ("shift_inline_8_16_rot_cl", """
        lea rbx, [rel scratch_buf]
        ; 8-bit/16-bit shifts by CL with live flags (cnt=0, 1, 7, 8, 15, 16)
        mov rax, 0x123456789abcdef5
        mov rdx, 0xfedcba9876543281
        mov ecx, 0
        shl al, cl
        pushfq
        pop r8
        mov ecx, 1
        shl al, cl
        pushfq
        pop r9                          ; cnt=1: OF/CF/SF/ZF/PF all defined
        and r9, ~0x10                   ; AF is undefined on shifts
        mov ecx, 1
        shr dl, cl
        pushfq
        pop r10                         ; cnt=1: OF=MSB(src)=1, CF=LSB(src)=1 all defined
        and r10, ~0x10
        mov ecx, 7
        shr dl, cl
        pushfq
        pop r11
        and r11, ~0x810                 ; cnt>1: OF & AF undefined on x86 shifts
        shl r10, 16
        or r10, r11
        mov ecx, 8
        sar ah, cl
        pushfq
        pop r11
        and r11, ~0x810
        mov ecx, 16
        shl dx, cl
        pushfq
        pop r12
        and r12, ~0x810
        mov ecx, 5
        sar word [rbx + 128], cl
        movzx r13d, word [rbx + 128]
        ; 8/16-bit and 32/64-bit rotates by 1 (OF defined!) and by CL > 1 (CF defined, OF undefined)
        mov ecx, 1
        rol al, cl
        pushfq
        pop r14                         ; cnt=1: OF & CF defined
        mov ecx, 3
        rol al, cl
        pushfq
        pop r15
        and r15, ~0x800                 ; cnt>1: OF undefined on rotates
        shl r14, 16
        or r14, r15
        ror dx, 1
        rcl al, 1
        rcr dx, 1
        mov ecx, 1
        rol esi, cl
        pushfq
        pop r15                         ; cnt=1: OF & CF defined
        mov ecx, 11
        ror rdi, cl
        pushfq
        pop rcx
        and rcx, ~0x800                 ; cnt>1: OF undefined
        shl r15, 16
        or r15, rcx
        ; CL aliasing destination (shl cl, cl / ror ecx, cl)
        mov rcx, 0x0000000000000005
        shl cl, cl
        mov rcx, 0x123456789abcdef3
        ror ecx, cl
        ; Immediate >= width on 8-bit (clear undefined OF/AF before final dump)
        mov byte [rbx + 130], 0x85
        sar byte [rbx + 130], 9
        shl byte [rbx + 131], 8
        movzx ebp, word [rbx + 130]
        cmp ebp, ebp
    """),
    ("pcmpistri_el0_all_modes", """
        lea rbx, [rel scratch_buf]
        ; S0: "Hello, world!\\0\\0\\0"
        mov qword [rbx + 0],  0x77202c6f6c6c6548
        mov qword [rbx + 8],  0x00000021646c726f
        ; S1: "Hello, World!\\0\\0\\0" (differs at index 7)
        mov qword [rbx + 16], 0x57202c6f6c6c6548
        mov qword [rbx + 24], 0x00000021646c726f
        ; S2: 16 non-zero bytes "0123456789abcdef"
        mov qword [rbx + 32], 0x3736353433323130
        mov qword [rbx + 40], 0x6665646362613938
        ; S3: ranges "azAZ09\\0..."
        mov qword [rbx + 48], 0x000039305a417a61
        mov qword [rbx + 56], 0x0000000000000000
        ; S4: 16-bit words u"abcd\\0" vs u"abXd\\0"
        mov qword [rbx + 64], 0x0064006300620061
        mov qword [rbx + 72], 0x0000000000000000
        mov qword [rbx + 80], 0x0064005800620061
        mov qword [rbx + 88], 0x0000000000000000
        vmovdqu xmm0, [rbx + 0]
        vmovdqu xmm1, [rbx + 16]
        vmovdqu xmm2, [rbx + 32]
        vmovdqu xmm3, [rbx + 48]
        vmovdqu xmm4, [rbx + 64]
        vmovdqu xmm5, [rbx + 80]
        vpxor xmm6, xmm6, xmm6

        ; Equal Each (strlen / strcmp / wcscmp)
        pcmpistri xmm6, xmm0, 0x08      ; strlen(S0) -> 13
        mov r8d, ecx
        vpcmpistri xmm0, xmm1, 0x18     ; strcmp diff -> 7
        shl r8, 8
        or r8, rcx
        pcmpistri xmm0, xmm0, 0x38      ; equal strings masked-neg -> 16
        shl r8, 8
        or r8, rcx
        vpcmpistri xmm4, xmm5, 0x19     ; 16-bit word equal-each neg -> 2
        shl r8, 8
        or r8, rcx
        pcmpistri xmm2, xmm2, 0x48      ; MSB equal-each full 16 bytes -> 15
        shl r8, 8
        or r8, rcx
        pushfq
        pop r9

        ; Equal Any (strchr / strcspn / strspn)
        vpcmpistri xmm3, xmm0, 0x00     ; any of "azAZ09" in S0
        mov r10d, ecx
        pcmpistri xmm3, xmm2, 0x10      ; neg polarity
        shl r10, 8
        or r10, rcx
        vpcmpistri xmm6, xmm0, 0x30     ; empty needle, masked-neg -> 0
        shl r10, 8
        or r10, rcx
        pcmpistri xmm3, xmm0, 0x40      ; MSB equal-any
        shl r10, 8
        or r10, rcx
        pushfq
        pop r11

        ; Ranges (unsigned bytes: "a-z", "A-Z", "0-9")
        vpcmpistri xmm3, xmm0, 0x04     ; first alnum in S0 -> 0
        mov r12d, ecx
        pcmpistri xmm3, xmm0, 0x14      ; first non-alnum in S0 -> 5 (',')
        shl r12, 8
        or r12, rcx
        vpcmpistri xmm3, xmm0, 0x34     ; masked-neg ranges
        shl r12, 8
        or r12, rcx
        pcmpistri xmm3, xmm0, 0x44      ; MSB ranges
        shl r12, 8
        or r12, rcx
        pushfq
        pop r13
    """),
    ("avx2_ymm_cache_crosslane_and_shuf", """
        lea rbx, [rel scratch_buf]
        ; Exercise YMM8..15 cache coherence across cross-lane, widen, mask, cvt, and fast shuffles
        vmovdqu ymm8, [rbx]
        vmovdqu ymm9, [rbx + 32]
        vmovdqu ymm10, [rbx + 64]
        vmovdqu ymm11, [rbx + 96]
        vpaddd ymm12, ymm8, ymm9
        vpmovzxbw ymm13, xmm12
        vpmovzxbw ymm13, xmm13          ; self-alias d == s on ymm13
        vpmovsxdq ymm14, [rbx + 16]
        vinserti128 ymm15, ymm12, xmm13, 1
        vinserti128 ymm8, ymm15, xmm8, 0
        vextracti128 xmm0, ymm15, 1
        vperm2i128 ymm9, ymm12, ymm14, 0x21
        vpermq ymm10, ymm9, 0x4e
        vpermq ymm10, ymm10, 0x93       ; self-alias
        vpmovmskb r8d, ymm10
        vpmovmskb r9d, ymm13
        vcvtdq2ps ymm11, ymm12
        vcvtps2dq ymm12, ymm11
        ; Fast VPSHUFLW / VPSHUFHW / VSHUFPD / VPERMILPD patterns
        vpshuflw ymm1, ymm8, 0x00
        vpshufhw ymm2, ymm9, 0x1b
        vpshuflw ymm3, ymm10, 0xb1
        vpshufhw ymm4, ymm11, 0x4e
        vshufpd ymm5, ymm8, ymm9, 0x5
        vshufpd ymm6, ymm10, ymm12, 0x9
        vpermilpd ymm7, ymm13, 0x6
        pshuflw xmm0, xmm1, 0x1b
        pshufhw xmm0, xmm0, 0xaa
    """),
    ("box64_int_shd_cl_bt_peep", """
        lea rbx, [rel scratch_buf]
        mov qword [rbx + 0], 0x1122334455667788
        mov qword [rbx + 8], 0x99aabbccddeeff00
        mov qword [rbx + 16], 0xfedcba9876543210
        mov qword [rbx + 24], 0x0123456789abcdef
        ; Inline EL0 SHLD/SHRD by CL (64-bit & 32-bit, reg & mem, cl=0/1/17/31/33/63/64, live & dead flags)
        mov r8, 0x0123456789abcdef
        mov r9, 0xfedcba9876543210
        xor ecx, ecx
        shld r8, r9, cl                 ; cl=0 -> untouched, flags untouched
        pushfq
        pop r10
        mov ecx, 1
        shld r8, r9, cl                 ; cl=1 (OF defined!)
        pushfq
        pop r11
        mov ecx, 17
        shrd r8, r9, cl                 ; cl=17 live flags (OF/AF undefined for cnt>1)
        pushfq
        pop r12
        and r12, 0x0c5
        mov ecx, 63
        shld r9, r8, cl                 ; dead flags
        mov ecx, 33
        shrd r9d, r8d, cl               ; 32-bit cl&31 == 1 (OF defined!)
        pushfq
        pop r13
        and r13, 0x8c5
        mov ecx, 19
        shld dword [rbx + 0], r8d, cl   ; mem32 live flags (OF/AF undefined for cnt>1)
        pushfq
        pop r14
        and r14, 0x0c5
        mov ecx, 29
        shrd qword [rbx + 8], r9, cl    ; mem64 dead flags
        ; Aliasing: rcx as dest and as src
        mov rcx, 0x1234567800000007
        shld rcx, r8, cl
        mov r15, rcx
        mov rcx, 0x876543210000000d
        shrd r8, rcx, cl

        ; Fast BT/BTS/BTR/BTC imm + BT+JC/JNC TBZ/TBNZ fusion
        mov rax, 0x8000000100010005
        bt rax, 63
        jc .bt_hi_set
        xor eax, eax
    .bt_hi_set:
        bt eax, 31
        jnc .bt_31_clr
        or r15, 0x100
    .bt_31_clr:
        bts rax, 5
        btr rax, 0
        btc rax, 32
        bts dword [rbx + 16], 3
        btr qword [rbx + 24], 40
        btc qword [rbx + 24], 63

        ; SETcc + MOVZX fusion + XOR r,r live flags
        cmp r8, r9
        setb dl
        movzx edx, dl
        shl r15, 1
        or r15, rdx
        cmp r8, r8
        sete sil
        movzx rsi, sil
        shl r15, 1
        or r15, rsi
        xor rdi, rdi
        pushfq
        pop rdx
        xor r10, rdx

        ; Adjacent MOV LDP/STP pairing (forward, reverse, 32/64, base-overwrite guard)
        mov [rbx + 32], r8
        mov [rbx + 40], r9
        mov [rbx + 56], r11
        mov [rbx + 48], r10
        mov r8, [rbx + 32]
        mov r9, [rbx + 40]
        mov r11, [rbx + 56]
        mov r10, [rbx + 48]
        mov eax, [rbx + 32]
        mov edx, [rbx + 36]
        ; Base overwrite safety: dst1 == base must NOT fuse erroneously
        mov rcx, rbx
        mov rcx, [rcx + 32]
        mov rdi, [rbx + 40]
        xor rax, rcx
        xor rax, rdi
        xor rax, [rbx + 0]
        xor rax, [rbx + 8]
        xor rax, [rbx + 16]
        xor rax, [rbx + 24]
    """),
    ("box64_sse_shuf_mskb_addsub_blend_dp_ptest", """
        lea rbx, [rel scratch_buf]
        ; Prepare finite FP32/FP64 test vectors
        mov rax, 0x402000003fc00000     ; 1.5f, 2.5f
        movq xmm0, rax
        mov rax, 0xc060000040600000     ; 3.5f, -3.5f
        movq xmm1, rax
        punpcklqdq xmm0, xmm1
        mov rax, 0x3f000000bf800000     ; -1.0f, 0.5f
        movq xmm1, rax
        mov rax, 0x40800000c0000000     ; -2.0f, 4.0f
        movq xmm2, rax
        punpcklqdq xmm1, xmm2
        mov rax, 0x3ff8000000000000     ; 1.5
        movq xmm2, rax
        mov rax, 0xc004000000000000     ; -2.5
        movq xmm3, rax
        punpcklqdq xmm2, xmm3
        mov rax, 0x400c000000000000     ; 3.5
        movq xmm3, rax
        mov rax, 0x3fe0000000000000     ; 0.5
        movq xmm4, rax
        punpcklqdq xmm3, xmm4
        movdqu [rbx + 0], xmm0
        movdqu [rbx + 16], xmm1
        movdqu [rbx + 32], xmm2
        movdqu [rbx + 48], xmm3

        ; Fast PMOVMSKB, MOVMSKPS, MOVMSKPD
        pmovmskb r8d, xmm0
        movmskps r9d, xmm1
        movmskpd r10d, xmm2
        movdqa xmm5, xmm0
        movdqa xmm6, xmm1
        movdqa xmm7, xmm2
        movdqa xmm8, xmm3

        ; Fast ADDSUBPS / ADDSUBPD (reg, self-alias, mem)
        addsubps xmm5, xmm1
        addsubps xmm6, xmm6
        addsubpd xmm7, xmm3
        addsubpd xmm8, [rbx + 48]

        ; Exhaustive SHUFPS fast-table coverage
        movdqa xmm9, xmm0
        shufps xmm9, xmm1, 0x88
        shufps xmm9, xmm1, 0xdd
        shufps xmm9, xmm0, 0x44
        shufps xmm9, xmm1, 0xee
        shufps xmm9, xmm9, 0xb1
        shufps xmm9, xmm9, 0x4e
        shufps xmm9, xmm9, 0x39
        shufps xmm9, xmm9, 0x93
        shufps xmm9, xmm0, 0x22
        shufps xmm9, xmm1, 0x77
        shufps xmm9, xmm0, 0x99
        shufps xmm9, xmm9, 0x1b
        shufps xmm9, xmm1, 0x33
        shufps xmm9, xmm0, 0x14
        shufps xmm9, xmm1, 0xe2

        ; Fast PBLENDW / BLENDPS / BLENDPD
        movdqa xmm10, xmm0
        pblendw xmm10, xmm1, 0x0f
        pblendw xmm10, xmm5, 0xf0
        pblendw xmm10, xmm6, 0x55
        pblendw xmm10, xmm7, 0xaa
        pblendw xmm10, xmm8, 0x33
        pblendw xmm10, xmm9, 0xcc
        pblendw xmm10, xmm2, 0x03
        blendps xmm10, xmm0, 0x05
        blendps xmm10, xmm1, 0x0a
        blendpd xmm10, xmm3, 0x01

        ; Fast DPPS / DPPD
        movdqa xmm11, xmm0
        dpps xmm11, xmm1, 0x71
        movdqa xmm12, xmm0
        dpps xmm12, xmm1, 0x7f
        movdqa xmm13, xmm0
        dpps xmm13, xmm1, 0xcf
        movdqa xmm14, xmm2
        dppd xmm14, xmm3, 0x31
        movdqa xmm15, xmm2
        dppd xmm15, xmm3, 0x33

        ; Fast PTEST (d==s zero/nonzero, d!=s, JZ/JC fast path & full flags)
        xor r11, r11
        pxor xmm4, xmm4
        ptest xmm4, xmm4
        jz .pt_z1
        or r11, 1
    .pt_z1:
        ptest xmm0, xmm0
        jnz .pt_nz1
        or r11, 2
    .pt_nz1:
        ptest xmm0, xmm1
        jc .pt_c1
        or r11, 4
    .pt_c1:
        ptest xmm0, xmm0
        pushfq
        pop r12
        ptest xmm0, xmm1
        pushfq
        pop r13
    """),
    ("box64_avx2_fast_vex_scalar_ymm_cache", """
        lea rbx, [rel scratch_buf]
        ; Load clean finite FP32/FP64 into ymm0..ymm15 (exercising ymm8..15 cache!)
        mov rax, 0x3ff4000000000000     ; 1.25
        vmovq xmm0, rax
        vpbroadcastq ymm8, xmm0
        mov rax, 0x4004000000000000     ; 2.5
        vmovq xmm1, rax
        vpbroadcastq ymm9, xmm1
        mov rax, 0xbfd0000000000000     ; -0.25
        vmovq xmm2, rax
        vpbroadcastq ymm10, xmm2
        mov rax, 0x4010000000000000     ; 4.0
        vmovq xmm3, rax
        vpbroadcastq ymm11, xmm3

        ; Keep ymm8..11 dirty in cache while running scalar VEX instructions!
        vaddpd ymm12, ymm8, ymm9
        vmulpd ymm13, ymm10, ymm11
        vaddsd xmm0, xmm0, xmm1         ; d == n scalar merge
        vmulsd xmm0, xmm0, xmm2
        vsubsd xmm1, xmm0, xmm3
        vdivsd xmm2, xmm1, xmm3
        vminsd xmm3, xmm2, xmm0
        vmaxsd xmm4, xmm3, xmm1
        vsqrtsd xmm4, xmm4, xmm3
        mov eax, 42
        vcvtsi2sd xmm5, xmm4, eax
        vcvtsd2si r8, xmm5
        vcvtss2sd xmm5, xmm5, xmm0
        vcvtsd2ss xmm5, xmm5, xmm5
        vroundsd xmm6, xmm5, xmm1, 0x01
        vcmpsd xmm6, xmm6, xmm0, 0x01
        vucomisd xmm0, xmm1
        pushfq
        pop r9
        vpinsrd xmm7, xmm6, eax, 2
        vpextrd r10d, xmm7, 2
        vinsertps xmm7, xmm7, xmm0, 0x10
        vmovd r11d, xmm7
        vmovq r12, xmm6
        ; Now use dirty ymm12/ymm13 + ymm8..11 to verify scalar VEX preserved cache!
        vaddsubpd ymm14, ymm12, ymm13
        vaddsubps ymm15, ymm12, ymm12
        vfmaddsub132pd ymm12, ymm8, ymm9
        vfmsubadd213pd ymm13, ymm10, ymm11
        vfmaddsub231ps ymm14, ymm8, ymm9
        vfmsubadd132ps ymm15, ymm10, ymm11

        ; Fast VSHUFPS / VPBLENDW / VDPPS / VPMOVMSKB / VMOVMSKPS / VMOVMSKPD / VPTEST
        vshufps ymm0, ymm12, ymm13, 0x88
        vshufps ymm1, ymm14, ymm15, 0xdd
        vshufps ymm2, ymm0, ymm1, 0x22
        vshufps ymm3, ymm1, ymm2, 0x77
        vshufps ymm4, ymm2, ymm3, 0x99
        vpblendw ymm5, ymm12, ymm13, 0xaa
        vpblendw ymm6, ymm14, ymm15, 0x33
        vdpps ymm7, ymm8, ymm9, 0x71
        vpmovmskb r13d, ymm12
        vmovmskps r14d, ymm14
        vmovmskpd r15d, ymm13
        vptest ymm12, ymm12
        pushfq
        pop rcx
        vptest ymm12, ymm13
        pushfq
        pop rdx
        xor r15, rcx
        xor r15, rdx
        vmovdqu [rbx + 0], ymm12
        vmovdqu [rbx + 32], ymm13
        vmovdqu [rbx + 64], ymm14
        vmovdqu [rbx + 96], ymm15
    """),
    ("tier2_hot_loop_unroll_ymm_licm_flags", """
        ; 1) Odd-iter (7) AVX2 FMA3 + integer YMM8..11 loop (RO ymm8/ymm9, RW ymm10/ymm11)
        lea rbx, [rel scratch_buf]
        vmovdqu ymm8,  [rbx + 0]
        vmovdqu ymm9,  [rbx + 32]
        vmovdqu ymm10, [rbx + 64]
        vmovdqu ymm11, [rbx + 96]
        mov ecx, 7
    .t2_fma_odd:
        vfmadd231ps ymm10, ymm9, ymm8
        vpaddd ymm11, ymm11, ymm8
        dec ecx
        jnz .t2_fma_odd

        ; 2) Even-iter (8) with mid-body early exit & live dirty ymm10/ymm11
        mov ecx, 8
    .t2_early_loop:
        vpaddq ymm10, ymm10, ymm9
        cmp ecx, 5
        je .t2_early_done
        vpxor ymm11, ymm11, ymm10
        dec ecx
        jnz .t2_early_loop
    .t2_early_done:

        ; 3) Live-out CF preservation across dec rcx; jnz backedge (t2_peek_exit_flags)
        xor eax, eax
        stc
        mov ecx, 9
    .t2_cf_live:
        add rdx, 3
        dec ecx
        jnz .t2_cf_live
        ; CF MUST still be 0 (Wait: add rdx,3 overwrote CF; test stc before a pure dec loop!)
        mov r8, 0x1234
        stc
        mov ecx, 5
    .t2_pure_dec:
        lea r8, [r8 + rcx*2 + 1]
        dec ecx
        jnz .t2_pure_dec
        adc rax, 0x100

        ; 4) RIP-relative LICM + head_i > 0 OSR loop
        mov r9, 0x55
        mov ecx, 6
    .t2_riprel_loop:
        add r9, [rel scratch_buf + 8]
        xor r9, [rel scratch_buf + 16]
        dec ecx
        jnz .t2_riprel_loop

        ; 5) Multi-branch inner loop (forward branch inside loop + backedge)
        mov r10, 0
        mov ecx, 11
    .t2_branch_loop:
        test ecx, 1
        jz .t2_even
        add r10, rcx
        jmp .t2_next
    .t2_even:
        sub r10, 3
    .t2_next:
        dec ecx
        jnz .t2_branch_loop

        ; Verify final ymm10/ymm11 spilled accurately to memory too
        vmovdqu [rbx + 128], ymm10
        vmovdqu [rbx + 160], ymm11
        add rax, [rbx + 128]
        xor rax, [rbx + 160]
    """),
    ("tier2_r2_memop_dirty_ymm_residency", """
        ; Exercises memop-safe full dirty YMM8..11 residency across loads, stores, FMA3, and VEX-128 zeroing.
        lea rsi, [rel scratch_buf]
        lea rdi, [rel scratch_buf + 32]
        lea rdx, [rel scratch_buf + 256]
        mov rax, 0x3fc000003f800000 ; 1.0f, 1.5f
        vmovq xmm0, rax
        vpbroadcastq ymm8, xmm0
        mov rax, 0x400000003f000000 ; 0.5f, 2.0f
        vmovq xmm1, rax
        vpbroadcastq ymm9, xmm1
        mov rax, 0xbf8000003e800000 ; 0.25f, -1.0f
        vmovq xmm2, rax
        vpbroadcastq ymm10, xmm2
        vpxor ymm11, ymm11, ymm11
        mov rcx, 8
        mov r8, rsi
    .r2_seed:
        vmovdqu [r8], ymm8
        vaddps ymm8, ymm8, ymm10
        add r8, 32
        dec rcx
        jnz .r2_seed

        ; Hot memop AVX2+FMA3 loop (odd trip count 7 -> 4x unroll backedge + 3rd inverted exit + dirty resident flush)
        mov rcx, 7
    .r2_hot_fma:
        vmovups ymm8, [rsi]
        vfmadd231ps ymm10, ymm9, [rdi]
        vaddps ymm11, ymm10, ymm8
        vmovups [rdx], ymm11
        add rsi, 32
        add rdi, 32
        add rdx, 32
        dec rcx
        jnz .r2_hot_fma

        ; VEX-128 zeroing of resident ymm10 inside memop loop (must emit VEORQ, 0 EngineCtx STR XZR)
        lea rsi, [rel scratch_buf]
        lea rdx, [rel scratch_buf + 256]
        mov rcx, 7
    .r2_hot_vex128:
        vmovaps xmm10, [rsi]
        vaddps ymm10, ymm10, ymm8
        vmovups [rdx], ymm10
        add rsi, 16
        add rdx, 32
        dec rcx
        jnz .r2_hot_vex128

        ; Fold output buffer into ymm12..15 so diff harness checks every stored lane
        vmovups ymm12, [rel scratch_buf + 256]
        vmovups ymm13, [rel scratch_buf + 288]
        vmovups ymm14, [rel scratch_buf + 320]
        vmovups ymm15, [rel scratch_buf + 448]
    """),
    ("tier2_r2_stk_promo_fast_and_alias_fallback", """
        ; Exercises Guarded Stack-Slot Register Promotion on BOTH:
        ;   (A) Non-aliasing fast path (2 promoted slots {x29, x24} + per-iter guard on rdx)
        ;   (B) Deliberate aliasing path (rdx sweeps across [rsp+0x18] -> alias guard bails to Tier-1!)
        sub rsp, 64
        mov qword [rsp + 0x10], 0x1122334455667788
        mov qword [rsp + 0x18], 0x0000000000000005
        mov dword [rsp + 0x20], 0x00000007
        lea rsi, [rel scratch_buf]
        lea rdx, [rel scratch_buf + 256]

        ; (A) Non-aliasing fast path (15 iterations -> odd count exercises intermediate exit writeback)
        mov rcx, 15
    .r2_stk_fast:
        mov rax, [rsi]
        add [rsp + 0x18], rax
        xor rax, [rsp + 0x10]
        mov [rdx], rax
        add rsi, 8
        add rdx, 8
        dec rcx
        jnz .r2_stk_fast

        mov r8, [rsp + 0x18]
        mov r9, [rel scratch_buf + 256]
        mov r10, [rel scratch_buf + 256 + 14*8]

        ; (B) Deliberate aliasing path: rdx starts at rsp+0x08 and sweeps directly across [rsp+0x18]
        mov qword [rsp + 0x18], 0x1234
        lea rdx, [rsp + 0x08]
        lea rsi, [rel scratch_buf]
        mov rcx, 5
    .r2_stk_alias:
        mov rax, [rsi]
        add [rsp + 0x18], rax
        mov [rdx], rax
        add rsi, 8
        add rdx, 8
        dec rcx
        jnz .r2_stk_alias

        mov r11, [rsp + 0x18]
        mov r12, [rsp + 0x10]
        mov r13, [rsp + 0x20]
        add rsp, 64
    """),
    ("tier2_r2_unroll4_edge_trip_counts", """
        ; Verifies 4x unrolling across every trip count 1..17 (all 3 inverted intermediate exits + backedge).
        lea rbx, [rel scratch_buf]
        xor r8, r8
        xor r9, r9
        mov r10, 1
    .r2_u4_outer:
        mov rcx, r10
        mov rsi, rbx
        xor rax, rax
    .r2_u4_inner:
        add rax, [rsi]
        add rsi, 8
        dec rcx
        jnz .r2_u4_inner
        xor r8, rax
        rol r8, 5
        add r9, rax
        inc r10
        cmp r10, 18
        jne .r2_u4_outer
    """),
    ("tier2_r2_diamond_and_licm_avx2", """
        ; Verifies diamond if/else loop with post-dominating stack slot + AVX2 RIP-rel LICM AD.
        sub rsp, 32
        mov qword [rsp + 0x10], 0
        lea rsi, [rel scratch_buf]
        lea rdx, [rel scratch_buf + 192]
        vpxor ymm9, ymm9, ymm9
        mov rcx, 7
    .r2_dia_loop:
        mov rax, [rsi]
        test rcx, 1
        jz .r2_even_arm
        add rax, 0x12345
        jmp .r2_merge_arm
    .r2_even_arm:
        xor rax, 0x55aa
    .r2_merge_arm:
        add [rsp + 0x10], rax
        vbroadcastss ymm8, [rel scratch_buf + 16]
        vaddps ymm9, ymm9, ymm8
        vmovups [rdx + 64], ymm9
        add rsi, 8
        add rdx, 32
        dec rcx
        jnz .r2_dia_loop

        mov r8, [rsp + 0x10]
        vmovups ymm10, [rel scratch_buf + 256]
        vmovups ymm11, [rel scratch_buf + 448]
        add rsp, 32
    """),
    ("cssc_popcnt_16_32_64_zero_mem_flags", """
        xor eax, eax
        mov dword [rel scratch_buf], 0x80000001
        mov qword [rel scratch_buf + 8], 0
        popcnt r8, rbx                  ; 64-bit nonzero (0x8000000000000001 -> 2)
        pushfq
        pop r9
        popcnt r10d, eax                ; 32-bit zero -> 0, ZF=1, others=0
        pushfq
        pop r11
        mov r12, 0xdeadbeef0000ffff
        popcnt r12w, [rel scratch_buf]  ; 16-bit mem preserves high 48 bits of r12!
        pushfq
        pop r13
        mov r14, 0x123456789abcdef0
        popcnt r14, [rel scratch_buf + 8] ; 64-bit [mem]==0 -> ZF=1
    """),
    ("cssc_tzcnt_bsf_16_32_64_live_and_dead_flags", """
        ; Dead flags tzcnt (takes !(live & (F_C|F_Z)) path)
        mov rcx, 0x0000000000800000
        tzcnt r8, rcx                   ; 64-bit dead flags -> 23
        xor eax, eax
        tzcnt r9d, eax                  ; 32-bit zero dead flags -> 32
        ; Live flags tzcnt (16/32/64-bit nonzero & zero)
        mov rdx, 0x8000000000000000
        tzcnt r10, rdx                  ; 64-bit bit63 -> 63, CF=0, ZF=0
        pushfq
        pop r11
        and r11, 0x41
        xor edx, edx
        tzcnt r12d, edx                 ; 32-bit zero -> 32, CF=1, ZF=0
        pushfq
        pop r13
        and r13, 0x41
        mov r14, 0xdeadbeef00001111
        tzcnt r14w, dx                  ; 16-bit zero preserves high 48 bits!
        pushfq
        pop r15
        and r15, 0x41
        ; BSF 16/32/64-bit nonzero & zero (zero preserves dst!)
        mov dword [rel scratch_buf], 0x00000100
        bsf rax, [rel scratch_buf]      ; 64-bit mem -> 8, ZF=0
        pushfq
        pop rcx
        and rcx, 0x40
        mov rbx, 0x1122334455667788
        xor esi, esi
        bsf rbx, rsi                    ; 64-bit zero leaves rbx unchanged
        pushfq
        pop rdi
        and rdi, 0x40
        mov r10d, 0x00010000
        mov r14, 0x1122334455667788
        bsf r14d, r10d                  ; 32-bit nonzero writes 16 and zeroes top 32 bits
        mov rbp, 0xaaaabbbbccccdddd
        bsf bp, si                      ; 16-bit zero leaves bp untouched!
        popcnt rsi, r10                 ; defined flags at exit (ZF=0, rest=0)
    """),
]


def build_asm(tests, use_ymm=False, xsave_bytes=1024):
    lines = [
        "bits 32",
        "section .text",
        "align 4",
        "dd 0x1BADB002",
        "dd 0x00000000",
        "dd -(0x1BADB002 + 0x00000000)",
        "",
        "global _start",
        "_start:",
        "    cli",
        "    mov esp, 0x180000",
        "    ; Build 64-bit page tables at 0x190000 (PML4), 0x191000 (PDPT), 0x192000 (PD)",
        "    mov edi, 0x190000",
        "    xor eax, eax",
        "    mov ecx, 3072",
        "    rep stosd",
        "    mov dword [0x190000], 0x191003         ; PML4[0] -> PDPT",
        "    mov dword [0x190000 + 256*8], 0x191003 ; PML4[256] (0xffff800000000000) -> PDPT",
        "    mov dword [0x191000], 0x192003         ; PDPT[0] -> PD",
        "    mov dword [0x192000], 0x000083         ; PD[0] -> 0..2MB (2MB page)",
        "    mov dword [0x192008], 0x200083         ; PD[1] -> 2..4MB (2MB page)",
        "",
        "    lgdt [gdt_desc]",
        "    mov eax, cr4",
        "    or eax, (1 << 5) | (1 << 9) | (1 << 10) | (1 << 18) ; PAE | OSFXSR | OSXMMEXCPT | OSXSAVE",
        "    mov cr4, eax",
        "    mov eax, 0x190000",
        "    mov cr3, eax",
        "    mov ecx, 0xC0000080 ; EFER",
        "    rdmsr",
        "    or eax, (1 << 8)    ; LME",
        "    wrmsr",
        "    mov eax, cr0",
        "    and eax, ~(1 << 2)  ; clear EM",
        "    or eax, (1 << 31) | (1 << 1) | (1 << 0) ; PG | MP | PE",
        "    mov cr0, eax",
        "    jmp 0x08:long_entry",
        "",
        "bits 64",
        "long_entry:",
        "    mov ax, 0x10",
        "    mov ds, ax",
        "    mov es, ax",
        "    mov ss, ax",
        "    xor ax, ax",
        "    mov fs, ax",
        "    mov gs, ax",
        "    ; Enable x87 + SSE + AVX in XCR0 (7)",
        "    xor ecx, ecx",
        "    mov eax, 7",
        "    xor edx, edx",
        "    xsetbv",
        "    ; Mask all SSE exceptions in MXCSR (0x1F80)",
        "    mov dword [0x180000], 0x1F80",
        "    ldmxcsr [0x180000]",
        "    ; Jump to canonical negative high-half VA so hvdbt takes over immediately!",
        "    mov rax, 0xffff800000000000",
        "    lea rdx, [rel high_start]",
        "    or rax, rdx",
        "    mov rsp, 0xffff800000180000",
        "    jmp rax",
        "",
        "global high_start",
        "high_start:",
    ]

    for idx, (name, body) in enumerate(tests):
        lines += [
            f"test_case_{idx}:",
            "    call init_test_state",
            "    push qword 0x2",
            "    popfq",
            body,
            "    pushfq",
            "    pop qword [rel saved_rflags]",
            "    mov [rel saved_gprs + 0*8], rax",
            "    mov [rel saved_gprs + 1*8], rcx",
            "    mov [rel saved_gprs + 2*8], rdx",
            "    mov [rel saved_gprs + 3*8], rbx",
            "    mov [rel saved_gprs + 4*8], rsp",
            "    mov [rel saved_gprs + 5*8], rbp",
            "    mov [rel saved_gprs + 6*8], rsi",
            "    mov [rel saved_gprs + 7*8], rdi",
            "    mov [rel saved_gprs + 8*8], r8",
            "    mov [rel saved_gprs + 9*8], r9",
            "    mov [rel saved_gprs + 10*8], r10",
            "    mov [rel saved_gprs + 11*8], r11",
            "    mov [rel saved_gprs + 12*8], r12",
            "    mov [rel saved_gprs + 13*8], r13",
            "    mov [rel saved_gprs + 14*8], r14",
            "    mov [rel saved_gprs + 15*8], r15",
            f"    mov rdi, {idx}",
            "    call dump_state",
        ]

    lines += [
        "    xor eax, eax",
        "    out 0xf4, eax",
        "    hlt",
        "",
        "init_test_state:",
        "    lea rdi, [rel scratch_buf]",
        "    mov rcx, 64",
        "    mov rax, 0x0123456789abcdef",
        "    mov rdx, 0x1111111122222222",
        ".fill_loop:",
        "    mov [rdi], rax",
        "    add rax, rdx",
        "    ror rax, 13",
        "    add rdi, 8",
        "    dec rcx",
        "    jnz .fill_loop",
        "    lea rdi, [rel scratch_buf]",
    ]
    for r in range(16):
        if use_ymm:
            lines.append(f"    vmovdqu ymm{r}, [rdi + {(r * 16) % 256}]")
        else:
            lines.append(f"    movdqu xmm{r}, [rdi + {(r * 16) % 256}]")
    lines += [
        "    mov rax, 0x13579bdf2468ace0",
        "    mov rcx, 0x0000000000000013",
        "    mov rdx, 0xfedcba9876543210",
        "    mov rbx, 0x8000000000000001",
        "    mov rbp, 0x5555aaaa5555aaaa",
        "    mov rsi, 0x0f0f0f0f0f0f0f0f",
        "    mov rdi, 0xf0f0f0f0f0f0f0f0",
        "    mov r8,  0x123456789abcdef0",
        "    mov r9,  0x0fedcba987654321",
        "    mov r10, 0xdeadbeefcafebabe",
        "    mov r11, 0x00001f0800000703",
        "    lea r12, [rel scratch_buf]",
        "    mov r13, 0x7fffffffffffffff",
        "    mov r14, 0x8000000000000000",
        "    mov r15, 0xffffffffffffffff",
        "    ret",
        "",
        "dump_state:",
        "    lea rbx, [rel saved_vecs]",
    ]
    for r in range(16):
        if use_ymm:
            lines.append(f"    vmovdqu [rbx + {r * 32}], ymm{r}")
        else:
            lines.append(f"    movdqu [rbx + {r * 32}], xmm{r}")

    lines += [
        "    mov al, 'T'",
        "    out 0xe9, al",
        "    mov rax, rdi",
        "    call print_hex16",
        "    mov al, ':'",
        "    out 0xe9, al",
        "    mov rax, [rel saved_rflags]",
        "    and rax, 0x8D5",
        "    call print_hex16",
        "    xor rsi, rsi",
        ".gpr_loop:",
        "    cmp rsi, 4",
        "    je .gpr_next",
        "    mov al, ' '",
        "    out 0xe9, al",
        "    lea rbx, [rel saved_gprs]",
        "    mov rax, [rbx + rsi*8]",
        "    call print_hex64",
        ".gpr_next:",
        "    inc rsi",
        "    cmp rsi, 16",
        "    jb .gpr_loop",
        "    xor rsi, rsi",
        ".vec_loop:",
        "    mov al, ' '",
        "    out 0xe9, al",
        "    lea rbx, [rel saved_vecs]",
        "    mov rax, rsi",
        "    shl rax, 5",
    ]
    if use_ymm:
        lines += [
            "    push rax",
            "    mov rax, [rbx + rax + 24]",
            "    call print_hex64",
            "    mov rax, [rsp]",
            "    mov rax, [rbx + rax + 16]",
            "    call print_hex64",
            "    pop rax",
        ]
    lines += [
        "    push rax",
        "    mov rax, [rbx + rax + 8]",
        "    call print_hex64",
        "    pop rax",
        "    mov rax, [rbx + rax + 0]",
        "    call print_hex64",
        "    inc rsi",
        "    cmp rsi, 16",
        "    jb .vec_loop",
        "    mov al, 10",
        "    out 0xe9, al",
        "    ret",
        "",
        "print_hex16:",
        "    mov ecx, 4",
        "    shl rax, 48",
        "    jmp print_hex_n",
        "print_hex64:",
        "    mov ecx, 16",
        "print_hex_n:",
        "    rol rax, 4",
        "    mov edx, eax",
        "    and edx, 0xf",
        "    cmp dl, 10",
        "    jb .d",
        "    add dl, 'a' - 10",
        "    jmp .o",
        ".d:",
        "    add dl, '0'",
        ".o:",
        "    push rax",
        "    mov al, dl",
        "    out 0xe9, al",
        "    pop rax",
        "    dec ecx",
        "    jnz print_hex_n",
        "    ret",
        "",
        "align 16",
        "global gdt_start",
        "gdt_start:",
        "    dq 0x0000000000000000",
        "    dq 0x00af9a000000ffff ; 0x08: 64-bit code",
        "    dq 0x00cf92000000ffff ; 0x10: data",
        "gdt_desc:",
        "    dw gdt_desc - gdt_start - 1",
        "    dd gdt_start",
        "",
        "section .bss",
        "align 64",
        "scratch_buf: resb 512",
        f"xsave_buf: resb {xsave_bytes}",
        "saved_rflags: resq 1",
        "saved_gprs: resq 16",
        "saved_vecs: resb 512",
    ]
    return "\n".join(lines) + "\n"


def run_qemu(elf_path, hvdbt, tally_path=None, mode=None, qemu_bin=None, bios_dir=None, use_x87=False):
    env = os.environ.copy()
    if hvdbt:
        if use_x87:
            env["VIM_HYBRID_HELPER_CENSUS"] = "1"
        env["LC_HVDBT"] = "1"
        env["LC_HVDBT_FAST_FLAGS"] = "1"
        if mode:
            env["VAG_X87_MODE"] = mode
        if tally_path:
            env["LC_HVDBT_TALLY"] = tally_path
    else:
        env.pop("LC_HVDBT", None)
        env.pop("LC_HVDBT_TALLY", None)
        env.pop("VAG_X87_MODE", None)

    cmd = [qemu_bin or QEMU]
    bios = bios_dir or BIOS
    if bios:
        cmd.extend(["-L", bios])
    cmd.extend([
        "-M", "q35,accel=tcg",
        "-cpu", "Skylake-Client-v3,+avx,+avx2,+fma,+bmi1,+bmi2,+adx,+sha-ni,+aes,+vaes,+pclmulqdq,+vpclmulqdq,+movbe,+x2apic",
        "-smp", "2",
        "-m", "256M",
        "-display", "none",
        "-no-reboot",
        "-chardev", "stdio,id=dbg",
        "-device", "isa-debugcon,iobase=0xe9,chardev=dbg",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=4",
        "-kernel", elf_path,
    ])
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)
    out_lines = [l.strip() for l in res.stdout.splitlines() if re.match(r"^T[0-9a-f]{4}:", l.strip())]
    return out_lines, res.stderr


def x87_case(body, values, *, top=0, tags=None, cw=0x037f, status=0, capture_c1=False):
    # FXRSTOR supplies canonical FP80 values, including payload bits below
    # double precision. Compare TOP, abridged tags, status and four FP80 slots.
    if tags is None:
        tags = sum(1 << ((top + i) & 7) for i in range(len(values)))
    lines = [
        "    fninit",
        "    fxsave64 [rel scratch_buf]",
        f"    mov word [rel scratch_buf], {cw:#x}",
        f"    mov word [rel scratch_buf + 2], {(top << 11) | status:#x}",
        f"    mov byte [rel scratch_buf + 4], {tags:#x}",
        "    mov dword [rel scratch_buf + 24], 0x1f80",
    ]
    for i, (mantissa, sign_exponent) in enumerate([*values, *([(0, 0)] * (8 - len(values)))]):
        lines.extend([
            f"    mov rax, {mantissa:#x}",
            f"    mov [rel scratch_buf + {32 + 16 * i}], rax",
            f"    mov word [rel scratch_buf + {40 + 16 * i}], {sign_exponent:#x}",
        ])
    lines.extend([
        "    fxrstor64 [rel scratch_buf]",
        body,
        "    fxsave64 [rel scratch_buf]",
        "    movzx eax, word [rel scratch_buf]",
        "    movzx ebx, word [rel scratch_buf + 2]",
        "    and ebx, 0xf8ff",  # C0/C1/C2 are undefined for some register forms.
        "    movzx ecx, byte [rel scratch_buf + 4]",
    ])
    for i in range(4):
        lines.extend([
            f"    mov r{8 + 2 * i}, [rel scratch_buf + {32 + i * 16}]",
            f"    movzx r{9 + 2 * i}d, word [rel scratch_buf + {40 + i * 16}]",
        ])
    if capture_c1:
        lines.append("    movzx r15d, word [rel scratch_buf + 2]")
    return "\n".join(lines)


def x87_interrupt(vector, handler_body, trigger):
    return f"""
        lea rax, [rel .interrupt]
        lea rdx, [rel xsave_buf + {vector * 16}]
        mov word [rdx], ax
        mov dword [rdx + 2], 0x8e000008
        shr rax, 16
        mov word [rdx + 6], ax
        shr rax, 16
        mov qword [rdx + 8], rax
        mov word [rel xsave_buf], {vector * 16 + 15}
        lea rax, [rel xsave_buf]
        mov qword [rel xsave_buf + 2], rax
        lidt [rel xsave_buf]
        xor edx, edx
        {trigger}
        jmp .resume
    .interrupt:
        {handler_body}
        inc edx
        iretq
    .resume:
    """


def x87_fp80_mul_tests():
    top_bit = 1 << 63
    one = (top_bit, 0x3fff)
    trials = [
        ("ties_up", [(top_bit + 1, 0x3fff), (3 << 62, 0x3fff)], "fmulp st1, st0", False),
        ("ties_even", [(top_bit + 3, 0xbfff), (3 << 62, 0x3fff)], "fmul st1, st0", False),
        ("sticky_and_clear_c1", [(top_bit + 1, 0x3fff), one], "fmul st0, st1", False),
        ("wide_exponents", [(top_bit, 0x4257), (top_bit, 0x4257)], "fmul st0, st1", False),
        ("shadow", [one, one], "fmul st0, st1", True),
    ]
    rng = random.Random(0x87)
    for i in range(24):
        values = [(top_bit | rng.getrandbits(63), 0x3fff + rng.randint(-1024, 1024) + rng.randrange(2) * 0x8000)
                  for _ in range(2)]
        trials.append((f"normal_{i}", values, "fmulp st1, st0", False))

    tests = []
    for label, values, op, shadow in trials:
        a, b = (value[0] for value in values)
        product = a * b
        if product.bit_length() == 127:
            product <<= 1
        hi, lo = divmod(product, 1 << 64)
        rounded_up = lo > top_bit or (lo == top_bit and hi & 1)
        if shadow:
            op = """
                mov rax, 0x3ff0000000000000
                mov [rel scratch_buf + 496], rax
                fld qword [rel scratch_buf + 496]
                fld qword [rel scratch_buf + 496]
                fmulp st1, st0
            """
        tests.append((f"x87_fp80_mul_c1_{int(bool(rounded_up))}_{label}",
                      x87_case(op, [] if shadow else values, status=0x220 if label == "sticky_and_clear_c1" else 0,
                               capture_c1=True)))

    tests.append(("x87_fp80_mul_c1_0_mixed", x87_case("""
        mov rax, 0xbffc000000000000
        mov [rel scratch_buf + 496], rax
        fld qword [rel scratch_buf + 496]
        fmulp st1, st0
    """, [(top_bit + 3, 0x3fff)], capture_c1=True)))

    for label, values, cw in (
        ("overflow", [(top_bit, 0x7ffe), (top_bit, 0x4000)], 0x037f),
        ("underflow", [(top_bit, 1), (top_bit, 0x3ffd)], 0x037f),
        ("infinity_times_zero", [(top_bit, 0x7fff), (0, 0)], 0x037f),
        ("directed", [(top_bit + 1, 0x3fff), (3 << 62, 0x3fff)], 0x0b7f),
    ):
        tests.append((f"x87_fp80_mul_slow_{label}", x87_case("fmulp st1, st0", values, cw=cw)))
    return tests


def x87_pc53_integer_mul_tests():
    top_bit = 1 << 63
    rng = random.Random(0x53)
    cases = []
    for i in range(16):
        values = [(top_bit | (rng.getrandbits(52) << 11),
                   0x3fff + rng.randint(-400, 400) + rng.randrange(2) * 0x8000)
                  for _ in range(2)]
        product = values[0][0] * values[1][0]
        if product.bit_length() == 127:
            product <<= 1
        hi, lo = divmod(product, 1 << 75)
        up = lo > (1 << 74) or (lo == (1 << 74) and hi & 1)
        cases.append((f"x87_pc53_mul_c1_{int(bool(up))}_{i}",
                      x87_case("fmulp st1, st0", values, cw=0x027f, capture_c1=True)))
    cases.append(("x87_pc53_mul_c1_0_signed_zero", x87_case(
        "fmulp st1, st0", [(top_bit, 0x3fff), (0, 0x8000)], cw=0x027f, status=0x220, capture_c1=True)))
    cases.append(("x87_pc53_mul_c1_0_different_sse_round", x87_case("""
        mov dword [rel scratch_buf + 496], 0x3f81
        ldmxcsr [rel scratch_buf + 496]
        fmul st0, st1
        stmxcsr [rel scratch_buf + 496]
        mov edi, [rel scratch_buf + 496]
    """, [(top_bit + 0x800, 0x3fff)] * 2, cw=0x027f, capture_c1=True)))
    cases.append(("x87_pc53_mul_c1_0_preexisting_sse_ixc", x87_case("""
        mov dword [rel scratch_buf + 496], 0x1fa1
        ldmxcsr [rel scratch_buf + 496]
        fmul st0, st1
        stmxcsr [rel scratch_buf + 496]
        mov edi, [rel scratch_buf + 496]
    """, [(top_bit + 0x800, 0x3fff)] * 2, cw=0x027f, capture_c1=True)))
    return cases


def x87_tests():
    one = (0x8000000000000000, 0x3fff)
    precise = (0x8000000000000002, 0x3fff)
    snan = (0x8000000000123456, 0xffff)
    inf = (0x8000000000000000, 0x7fff)
    neg_zero = (0, 0x8000)
    denormal = (1, 0)
    tests = [
        ("x87_fp80_stack_alias_top_wrap", x87_case("""
            fld st1
            fxch st2
            fst st3
            fstp st1
            fxch st2
        """, [one, precise, denormal], top=3)),
        ("x87_preserve_snan_infinity_signed_zero_denormal", x87_case("""
            fld st3
            fxch st1
            fstp st4
            fxch st2
        """, [snan, inf, neg_zero, denormal], top=7)),
        ("x87_exact_add_pop_chain", x87_case("""
            fld st0
            faddp st1, st0
            fld st0
            faddp st1, st0
            fxch st1
        """, [precise, one], top=6)),
        ("x87_add_preserve_bit_63", x87_case("""
            fld st0
            faddp st1, st0
            fxch st1
            fstp st1
        """, [precise, one])),
        ("x87_masked_stack_underflow", x87_case("""
            fxch st2
            fstp st1
        """, [one], top=2)),
        ("x87_masked_stack_overflow", x87_case("""
            fld st0
            fxch st1
            fstp st2
        """, [one] * 8, top=5)),
        ("x87_invalid_snan_arithmetic", x87_case("""
            fld st0
            faddp st1, st0
            fxch st1
        """, [snan, inf])),
        ("x87_across_tb_control_word_and_restore", x87_case("""
            fld st1
            fxch st2
            jmp .next
            align 4096
        .next:
            fnstcw [rel scratch_buf + 496]
            or word [rel scratch_buf + 496], 0x0c00
            fldcw [rel scratch_buf + 496]
            fstp st2
            fxch st1
        """, [one, precise], top=2)),
    ]
    tests.append(("x87_interrupt_saves_and_restores_state", x87_case(
        x87_interrupt(0x40, """
            fxsave64 [rel xsave_buf + 1536]
            fninit
            fxrstor64 [rel xsave_buf + 1536]
        """, """
            fld st0
            faddp st1, st0
            int 0x40
            fstp st1
            fld st0
        """), [precise, one], top=7)))
    tests.append(("x87_pending_mf_before_register_region", x87_case(
        x87_interrupt(0x10, "fnclex", """
            mov rax, cr0
            or eax, 0x20
            mov cr0, rax
            fwait
            fld st0
            faddp st1, st0
        """), [one, precise], cw=0x037e, status=0x8081)))
    tests.append(("x87_pending_mf_at_waiting_register_instruction", x87_case(
        x87_interrupt(0x10, "fnclex", """
            mov rax, cr0
            or eax, 0x20
            mov cr0, rax
            fld st0
            faddp st1, st0
            fnclex
        """), [one, precise], cw=0x037e, status=0x8081)))
    tests.extend([
        ("x87_fld_m32_region_normal", x87_case("""
            mov dword [rel scratch_buf + 496], 0x3f800001
            fld dword [rel scratch_buf + 496]
            fxch st1
            fld st0
            fstp st2
        """, [precise], top=1)),
        ("x87_fld_m64_region_negative_zero", x87_case("""
            mov rax, 0x8000000000000000
            mov [rel scratch_buf + 496], rax
            fld qword [rel scratch_buf + 496]
            fxch st1
            fstp st1
        """, [precise], top=3)),
        ("x87_fld_m32_region_denormal_slow_path", x87_case("""
            mov dword [rel scratch_buf + 496], 1
            fld dword [rel scratch_buf + 496]
            fxch st1
            fstp st1
        """, [precise], top=4)),
        ("x87_fld_page_fault_before_region_commit", x87_case(
            x87_interrupt(14, """
                fxsave64 [rel xsave_buf + 1536]
                movzx edi, byte [rel xsave_buf + 1540]
                mov rax, 0xffff800000192010
                mov qword [rax], 0x200083
                add rsp, 8
            """, """
                mov rax, 0xffff800000200000
                mov dword [rax], 0x3f800001
                mov esi, 0x400000
                fld dword [rsi]
                fld st0
                fstp st2
            """), [precise], top=2)),
        ("x87_external_timer_interrupt_with_live_regions", x87_case(
            x87_interrupt(0x20, """
                fxsave64 [rel xsave_buf + 1536]
                fninit
                fxrstor64 [rel xsave_buf + 1536]
                mov al, 0x20
                out 0x20, al
            """, """
                mov al, 0x11
                out 0x20, al
                out 0xa0, al
                mov al, 0x20
                out 0x21, al
                mov al, 0x28
                out 0xa1, al
                mov al, 4
                out 0x21, al
                mov al, 2
                out 0xa1, al
                mov al, 1
                out 0x21, al
                out 0xa1, al
                mov al, 0xfe
                out 0x21, al
                mov al, 0xff
                out 0xa1, al
                mov al, 0x30
                out 0x43, al
                xor eax, eax
                out 0x40, al
                mov al, 0x08
                out 0x40, al
                mov ecx, 2000000
                sti
            .keep_running:
                fld st0
                fxch st1
                fstp st1
                test edx, edx
                jnz .interrupted
                dec ecx
                jnz .keep_running
            .interrupted:
                cli
            """), [precise, one], top=7)),
    ])
    tests.append(("x87_pc64_fldt_add_cancel_fstpt", x87_case("""
        mov rax, 0x8000000000000000
        mov [rel scratch_buf + 416], rax
        mov word [rel scratch_buf + 424], 0x403b ; 2^60
        mov [rel scratch_buf + 432], rax
        mov word [rel scratch_buf + 440], 0x3fff ; 1.0
        fld tword [rel scratch_buf + 416]
        fld tword [rel scratch_buf + 432]
        faddp st1, st0
        fld tword [rel scratch_buf + 416]
        fsubp st1, st0
        fstp tword [rel scratch_buf + 448]
        mov rsi, [rel scratch_buf + 448]
        movzx edi, word [rel scratch_buf + 456]
    """, [])))
    tests.append(("x87_fldt_fxch_fstpt_preserves_low_bits", x87_case("""
        mov rax, 0x8000000000000008 ; 2^60 + 1
        mov [rel scratch_buf + 416], rax
        mov word [rel scratch_buf + 424], 0x403b
        fld tword [rel scratch_buf + 416]
        fxch st1
        fxch st1
        fstp tword [rel scratch_buf + 448]
        mov rsi, [rel scratch_buf + 448]
        movzx edi, word [rel scratch_buf + 456]
    """, [one])))
    tests.append(("x87_pc64_fadd_m64_fsub_m64", x87_case("""
        mov rax, 0x3ff0000000000000 ; 1.0
        mov [rel scratch_buf + 416], rax
        mov rax, 0x43b0000000000000 ; 2^60
        mov [rel scratch_buf + 432], rax
        fadd qword [rel scratch_buf + 416]
        fsub qword [rel scratch_buf + 432]
    """, [(0x8000000000000000, 0x403b)])))
    for pc in (0, 2, 3):
        for rc in range(4):
            tests.append((f"x87_pc{pc}_rc{rc}_halfway", x87_case("""
                fld st0
                faddp st1, st0
                fxch st1
            """, [(0x8000000000000000 | (1 << {0: 39, 2: 10, 3: 0}[pc]), 0x3fff), one],
                cw=0x007f | pc << 8 | rc << 10)))
    half = (0x8000000000000000, 0x3fca)
    three_halves = (0xc000000000000000, 0x3fcb)
    for label, values, op, status in (
        ("ties_even_down", [one, half], "fadd st0, st1", 0),
        ("ties_even_up", [one, three_halves], "faddp st1, st0", 0),
        ("negative_up", [(one[0], 0xbfff), (three_halves[0], 0xbfcb)], "faddp st1, st0", 0),
        ("exact_clears_c1", [one, one], "fadd st1, st0", 0x220),
        ("cancels_to_zero", [one, (one[0], 0xbfff)], "fadd st0, st1", 0),
        ("negative_zero", [neg_zero, neg_zero], "faddp st1, st0", 0),
    ):
        tests.append((f"x87_pc53_add_{label}", x87_case(op, values, cw=0x023f, status=status,
                                                       capture_c1=True)))
    for label, values, cw in (
        ("wide_exponent", [(one[0], 0x444b), (one[0], 0x444b)], 0x023f),
        ("extra_significand_bits", [precise, half], 0x023f),
        ("directed_rounding", [one, half], 0x0a3f),
        ("infinity", [one, inf], 0x023f),
    ):
        tests.append((f"x87_pc53_slow_{label}", x87_case("faddp st1, st0", values, cw=cw)))
    tests.append(("x87_pc53_add_preserves_sse_status", x87_case("""
        mov dword [rel scratch_buf + 496], 0x1f81
        ldmxcsr [rel scratch_buf + 496]
        faddp st1, st0
        stmxcsr [rel scratch_buf + 496]
        mov edi, [rel scratch_buf + 496]
    """, [one, three_halves], cw=0x023f, capture_c1=True)))
    tests.append(("x87_pc53_add_cached", x87_case("""
        mov rax, 0x3ff0000000000000
        mov [rel scratch_buf + 480], rax
        mov rax, 0x3cb8000000000000
        mov [rel scratch_buf + 488], rax
        fld qword [rel scratch_buf + 480]
        fld qword [rel scratch_buf + 488]
        faddp st1, st0
    """, [], cw=0x023f, capture_c1=True)))
    adjacent = (0x8000000000000800, 0x3fff)
    for label, op, values in (
        ("multiply_rounds_down", "fmulp st1, st0", [adjacent, adjacent]),
        ("multiply_rounds_up", "fmul st0, st1", [adjacent, (0xe000000000000000, 0x3fff)]),
        ("subtract", "fsub st0, st1", [one, half]),
        ("reverse_subtract_pop", "fsubrp st1, st0", [one, half]),
    ):
        tests.append((f"x87_pc53_add_{label}", x87_case(op, values, cw=0x023f, capture_c1=True)))
    for label, data, op in (
        ("memory_m32", "mov dword [rel scratch_buf + 496], 0x3fc00000", "fmul dword [rel scratch_buf + 496]"),
        ("memory_m64", "mov rax, 0x3cb8000000000000\nmov [rel scratch_buf + 496], rax",
         "fadd qword [rel scratch_buf + 496]"),
        ("memory_int16", "mov word [rel scratch_buf + 496], -7", "fisub word [rel scratch_buf + 496]"),
        ("memory_int32", "mov dword [rel scratch_buf + 496], -123456789", "fimul dword [rel scratch_buf + 496]"),
    ):
        tests.append((f"x87_pc53_add_{label}", x87_case(f"{data}\n{op}", [one], cw=0x023f, capture_c1=True)))
    tests.append(("x87_pc53_add_preserves_set_sse_ixc", x87_case("""
        mov dword [rel scratch_buf + 496], 0x1fa1
        ldmxcsr [rel scratch_buf + 496]
        faddp st1, st0
        stmxcsr [rel scratch_buf + 496]
        mov edi, [rel scratch_buf + 496]
    """, [one, three_halves], cw=0x023f, capture_c1=True)))
    tests.append(("x87_pc53_slow_respects_different_sse_rc", x87_case("""
        mov dword [rel scratch_buf + 496], 0x3f80
        ldmxcsr [rel scratch_buf + 496]
        faddp st1, st0
        stmxcsr [rel scratch_buf + 496]
        mov edi, [rel scratch_buf + 496]
    """, [one, three_halves], cw=0x023f)))
    tests.append(("x87_pc53_slow_multiply_wide_exponent", x87_case(
        "fmulp st1, st0", [(one[0], 0x4257), (one[0], 0x4257)], cw=0x023f)))
    tests.append(("x87_pc53_memory_page_fault", x87_case(
        x87_interrupt(14, """
            fxsave64 [rel xsave_buf + 1536]
            movzx edi, byte [rel xsave_buf + 1540]
            mov rax, 0xffff800000192018
            mov qword [rax], 0x200083
            add rsp, 8
        """, """
            mov rax, 0xffff800000200000
            mov dword [rax], 0x3f800000
            mov esi, 0x600000
            fadd dword [rsi]
        """), [one], top=2, cw=0x023f)))
    return tests + x87_fp80_mul_tests() + x87_pc53_integer_mul_tests()


ENGINE_RUNNER_C = r"""
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "engine_api.h"

#define RAM_BYTES (16ULL << 20)

typedef struct {
    EngineHandle *engine;
    int exited;
    uint32_t exit_val;
    int irq_pending;
    int irq_vec;
    int pit_writes;
} Harness;

static void *pit_thread(void *arg) {
    Harness *h = (Harness *)arg;
    usleep(5000);
    __atomic_store_n(&h->irq_vec, 0x20, __ATOMIC_RELAXED);
    __atomic_store_n(&h->irq_pending, 1, __ATOMIC_RELEASE);
    engine_set_irq_line(h->engine, true);
    engine_kick(h->engine);
    return NULL;
}

static uint64_t cb_mmio_r(void *o, uint64_t g, unsigned s) { (void)o; (void)g; (void)s; return ~0ULL; }
static void cb_mmio_w(void *o, uint64_t g, unsigned s, uint64_t v) { (void)o; (void)g; (void)s; (void)v; }
static uint32_t cb_port_r(void *o, uint16_t p, unsigned s) { (void)o; (void)p; (void)s; return 0; }
static void cb_port_w(void *o, uint16_t p, unsigned s, uint32_t v) {
    (void)s;
    Harness *h = (Harness *)o;
    if (p == 0xE9) {
        fputc((int)(v & 0xFFu), stdout);
        fflush(stdout);
    } else if (p == 0xF4) {
        h->exited = 1;
        h->exit_val = v;
        engine_request_exit(h->engine);
    } else if (p == 0x40) {
        if (++h->pit_writes == 2) {
            pthread_t th;
            if (pthread_create(&th, NULL, pit_thread, h) == 0)
                pthread_detach(th);
        }
    }
}
static bool cb_rdmsr(void *o, uint32_t m, uint64_t *v) { (void)o; (void)m; *v = 0; return true; }
static bool cb_wrmsr(void *o, uint32_t m, uint64_t v) { (void)o; (void)m; (void)v; return true; }
static void cb_cpuid(void *o, uint32_t l, uint32_t sl, uint32_t out[4]) { (void)o; (void)l; (void)sl; memset(out, 0, 16); }
static int cb_ack(void *o) {
    Harness *h = (Harness *)o;
    if (__atomic_exchange_n(&h->irq_pending, 0, __ATOMIC_ACQ_REL)) {
        engine_set_irq_line(h->engine, false);
        return __atomic_load_n(&h->irq_vec, __ATOMIC_RELAXED);
    }
    return -1;
}
static bool cb_has_irq(void *o) {
    Harness *h = (Harness *)o;
    return __atomic_load_n(&h->irq_pending, __ATOMIC_ACQUIRE) != 0;
}
static bool cb_wfi(void *o, uint64_t d) { (void)o; (void)d; return false; }
static void cb_eoi(void *o, uint8_t v) { (void)o; (void)v; }
static void cb_icr(void *o, uint64_t v) { (void)o; (void)v; }

static void w64(uint8_t *r, uint32_t a, uint64_t v) { memcpy(r + a, &v, 8); }

int main(int argc, char **argv) {
    if (argc != 4) return 64;
    uint64_t high_start_pa = strtoull(argv[2], NULL, 0);
    uint64_t gdt_start_pa = strtoull(argv[3], NULL, 0);
    Harness h = {0};
    EngineConfig cfg = {
        .ram_bytes = RAM_BYTES,
        .kernel_model = true,
        .precise_flags = false,
        .tso = false,
        .tzcnt_lzcnt = true,
        .hybrid = false,
    };
    EngineMachineOps ops = {
        .opaque = &h,
        .mmio_read = cb_mmio_r, .mmio_write = cb_mmio_w,
        .port_read = cb_port_r, .port_write = cb_port_w,
        .read_msr = cb_rdmsr,   .write_msr = cb_wrmsr,
        .cpuid = cb_cpuid,
        .acknowledge_interrupt = cb_ack,
        .has_interrupt_waiting = cb_has_irq,
        .wait_for_interrupt = cb_wfi,
        .apic_eoi = cb_eoi,     .apic_icr = cb_icr,
    };
    h.engine = engine_create(&cfg, &ops);
    if (!h.engine) return 1;
    uint8_t *ram = (uint8_t *)engine_ram(h.engine);
    memset(ram, 0, RAM_BYTES);

    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    size_t nr = fread(ram + 0x100000u, 1, 0x080000u, f);
    fclose(f);
    if (nr == 0) return 3;

    /* Match Multiboot1 _start page tables at 0x190000 */
    w64(ram, 0x190000u, 0x191003ULL);
    w64(ram, 0x190000u + 256u * 8u, 0x191003ULL);
    w64(ram, 0x191000u, 0x192003ULL);
    w64(ram, 0x192000u, 0x000083ULL);
    w64(ram, 0x192008u, 0x200083ULL);

    EngineX86State st = {0};
    st.rip = 0xffff800000000000ULL | high_start_pa;
    st.gpr[4] = 0xffff800000180000ULL;
    st.rflags = 0x002;
    st.cr0 = 0x80010033ULL;
    st.cr3 = 0x190000ULL;
    st.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10) | (1ULL << 18);
    st.efer = (1ULL << 8) | (1ULL << 10) | (1ULL << 11);
    st.xcr0 = 7ULL;
    st.gdt_base = gdt_start_pa;
    st.gdt_limit = 0x17;
    st.sel[0] = 0x10; st.sel[1] = 0x08; st.sel[2] = 0x10;
    st.sel[3] = 0x10; st.sel[4] = 0x00; st.sel[5] = 0x00;
    st.fcw = 0x037F;
    st.mxcsr = 0x1F80;
    engine_set_state(h.engine, &st);

    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT || !h.exited) {
        fprintf(stderr, "ENGINE_STOP rr=%d exited=%d err=%s\n",
                (int)rr, h.exited, engine_error_text(h.engine));
        engine_destroy(h.engine);
        return 4;
    }
    engine_destroy(h.engine);
    return 0;
}
"""


def run_engine_direct(elf_path, tmp):
    """Load the ELF32 Multiboot image directly into freshly built libEngine.a."""
    hv_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    lib_engine = os.path.join(hv_root, ".build", "release", "libEngine.a")
    if not os.path.isfile(lib_engine):
        raise RuntimeError(f"libEngine.a not found at {lib_engine}")

    data = open(elf_path, "rb").read()
    e_phoff, e_shoff = struct.unpack_from("<II", data, 28)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 42)
    flat = bytearray(0x080000)
    for i in range(e_phnum):
        p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _f, _a = struct.unpack_from(
            "<IIIIIIII", data, e_phoff + i * e_phentsize
        )
        if p_type == 1 and p_vaddr >= 0x100000 and p_vaddr + p_filesz <= 0x180000:
            off = p_vaddr - 0x100000
            flat[off:off + p_filesz] = data[p_offset:p_offset + p_filesz]

    # Locate high_start and gdt_start from ELF32 symtab
    shdrs = [struct.unpack_from("<IIIIIIIIII", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    syms = {}
    for sh in shdrs:
        if sh[1] == 2:  # SHT_SYMTAB
            str_sh = shdrs[sh[6]]
            strtab = data[str_sh[4]:str_sh[4] + str_sh[5]]
            for o in range(0, sh[5], 16):
                st_name, st_value, _sz, _info, _oth, _shndx = struct.unpack_from("<IIIBBH", data, sh[4] + o)
                end = strtab.index(0, st_name)
                name = strtab[st_name:end].decode("ascii", "replace")
                if name in ("high_start", "gdt_start"):
                    syms[name] = st_value
    if "high_start" not in syms or "gdt_start" not in syms:
        raise RuntimeError(f"missing ELF symbols high_start/gdt_start: {syms}")

    flat_path = os.path.join(tmp, "image.bin")
    open(flat_path, "wb").write(flat)
    runner_c = os.path.join(tmp, "eng_runner.c")
    runner_exe = os.path.join(tmp, "eng_runner")
    open(runner_c, "w").write(ENGINE_RUNNER_C)
    swiftc = subprocess.check_output(["xcrun", "--find", "swiftc"], text=True).strip()
    swift_libs = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(swiftc))), "lib", "swift", "macosx")
    subprocess.run([
        "xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror",
        "-target", "arm64-apple-macosx11.0",
        "-I", os.path.join(hv_root, "Sources", "CEngine", "include"),
        runner_c, lib_engine, "-lc++", "-lpthread",
        "-L", swift_libs, "-L/usr/lib/swift",
        "-lswiftCompatibility56", "-lswiftCompatibilityConcurrency",
        "-Wl,-rpath,/usr/lib/swift",
        "-framework", "Foundation", "-framework", "Hypervisor",
        "-o", runner_exe,
    ], check=True)
    subprocess.run([
        "codesign", "--force", "--sign", "-",
        "--entitlements", os.path.join(hv_root, "Engine.entitlements"),
        runner_exe,
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    res = subprocess.run(
        [runner_exe, flat_path, hex(syms["high_start"]), hex(syms["gdt_start"])],
        capture_output=True, text=True, timeout=30,
    )
    out_lines = [l.strip() for l in res.stdout.splitlines() if re.match(r"^T[0-9a-f]{4}:", l.strip())]
    return out_lines, res.stderr, res.returncode


def main():
    ap = argparse.ArgumentParser(description="Differential ISA harness: QEMU TCG vs HVDBT")
    ap.add_argument("--ymm", action="store_true", help="Include YMM upper-half verification in baseline suite")
    ap.add_argument("--x87", action="store_true", help="Run the 108-case x87 SDM differential suite")
    ap.add_argument("--engine", action="store_true", help="Run DUT directly against freshly built libEngine.a instead of QEMU LC_HVDBT=1")
    ap.add_argument("--filter", default=None, help="Regex filter on test names")
    ap.add_argument("--mode", choices=("accurate", "balanced", "fast"), default=None, help="Set VAG_X87_MODE for HVDBT")
    ap.add_argument("--qemu", default=None, help="Path to qemu-system-x86_64")
    ap.add_argument("--bios", default=None, help="Path to pc-bios directory")
    ap.add_argument("--nasm", action="store_true", help="Assemble with NASM instead of clang + nasm_to_gas")
    ap.add_argument("--check-netsflex-tally", action="store_true", help="Assert netsflex-specific x87 tally counters")
    args = ap.parse_args()

    use_ymm = args.ymm
    use_x87 = args.x87
    qemu_bin = find_qemu(args.qemu)
    bios_dir = find_bios(args.bios)
    tests = x87_tests() if use_x87 else list(BASELINE_TESTS)
    if args.filter:
        rx = re.compile(args.filter)
        tests = [(n, b) for n, b in tests if rx.search(n)]
        if not tests:
            print(f"FAIL: --filter {args.filter!r} matched 0 tests")
            sys.exit(2)
    with tempfile.TemporaryDirectory(prefix="ext-diff-") as tmp:
        asm_path = os.path.join(tmp, "test.asm")
        gas_path = os.path.join(tmp, "test.s")
        obj_path = os.path.join(tmp, "test.o")
        ld_path = os.path.join(tmp, "test.ld")
        elf_path = os.path.join(tmp, "test.elf")
        tally_path = os.path.join(tmp, "dut.tally")

        nasm_src = build_asm(tests, use_ymm=use_ymm, xsave_bytes=2048 if use_x87 else 1024)
        with open(asm_path, "w") as f:
            f.write(nasm_src)

        with open(ld_path, "w") as f:
            f.write(
                "ENTRY(_start)\n"
                "SECTIONS {\n"
                "  . = 0x100000;\n"
                "  .text : { *(.text*) *(.rodata*) *(.data*) }\n"
                "  .bss : { *(.bss*) *(COMMON) }\n"
                "}\n"
            )

        if args.nasm:
            if not NASM:
                print("FAIL: --nasm requested but nasm was not found")
                sys.exit(2)
            subprocess.run([NASM, "-f", "elf32", asm_path, "-o", obj_path], check=True)
        else:
            with open(gas_path, "w") as f:
                f.write(nasm_to_gas(nasm_src))
            subprocess.run(["clang", "-target", "i386-unknown-none-elf", "-c", gas_path, "-o", obj_path], check=True)
        subprocess.run([LLD, "-m", "elf_i386", "-N", "-T", ld_path, obj_path, "-o", elf_path], check=True)

        tcg_out, tcg_err = run_qemu(elf_path, hvdbt=False, qemu_bin=qemu_bin, bios_dir=bios_dir, use_x87=use_x87)
        if args.engine:
            dut_out, dut_err, dut_rc = run_engine_direct(elf_path, tmp)
            if dut_rc != 0:
                print(f"FAIL: direct libEngine.a run exited rc={dut_rc}; completed {len(dut_out)}/{len(tests)} cases")
                print("DUT stderr:", dut_err)
                sys.exit(1)
        else:
            dut_out, dut_err = run_qemu(
                elf_path, hvdbt=True, tally_path=tally_path, mode=args.mode,
                qemu_bin=qemu_bin, bios_dir=bios_dir, use_x87=use_x87,
            )

            if "the engine takes over" not in dut_err:
                print("FAIL: hvdbt did not take over! stderr:\n" + dut_err)
                sys.exit(1)

        if len(tcg_out) != len(tests) or len(dut_out) != len(tests):
            print(f"FAIL: expected {len(tests)} lines, got TCG={len(tcg_out)} DUT={len(dut_out)}")
            print("TCG err:", tcg_err)
            print("DUT err:", dut_err)
            sys.exit(1)

        diffs = 0
        for i, (name, _) in enumerate(tests):
            # TCG's register FLD/FXCH helpers do not check stack overflow/
            # underflow. Assert the SDM's masked response on the DUT, and
            # compare the rest of the output as usual.
            if name in ("x87_masked_stack_underflow", "x87_masked_stack_overflow"):
                tcg_fields = tcg_out[i].split()
                dut_fields = dut_out[i].split()
                expected_masked = (int(dut_fields[4], 16) & 0x41) == 0x41 and (
                    int(dut_fields[8], 16), int(dut_fields[9], 16)
                ) == (0xc000000000000000, 0xffff)
                if expected_masked:
                    for k in (4, 8, 9):
                        tcg_fields[k] = dut_fields[k]
                    tcg_out[i] = " ".join(tcg_fields)
            if name in ("x87_pending_mf_before_register_region",
                        "x87_interrupt_saves_and_restores_state",
                        "x87_fld_page_fault_before_region_commit", "x87_pc53_memory_page_fault",
                        "x87_external_timer_interrupt_with_live_regions"):
                for label, row in (("TCG", tcg_out[i]), ("HVDBT", dut_out[i])):
                    if int(row.split()[3], 16) != 1:
                        print(f"FAIL [{i:02d}] {name}: {label} handler did not run exactly once")
                        diffs += 1
            if name in ("x87_fld_page_fault_before_region_commit", "x87_pc53_memory_page_fault") and int(dut_out[i].split()[7], 16) != 4:
                print(f"FAIL [{i:02d}] {name}: page fault saw modified x87 tags")
                diffs += 1
            if name == "x87_pending_mf_at_waiting_register_instruction":
                tcg_fields, dut_fields = tcg_out[i].split(), dut_out[i].split()
                if int(dut_fields[3], 16) != 1:
                    print(f"FAIL [{i:02d}] {name}: HVDBT did not deliver #MF")
                    diffs += 1
                # TCG lacks the pending-exception check in register FLD. Its
                # explicit FWAIT behavior is independently checked above.
                tcg_fields[3] = dut_fields[3]
                tcg_out[i] = " ".join(tcg_fields)
            if name.startswith(("x87_pc53_add_", "x87_fp80_mul_c1_", "x87_pc53_mul_c1_")):
                expected_c1 = 0x200 if name in ("x87_pc53_add_ties_even_up",
                                                "x87_pc53_add_negative_up",
                                                "x87_pc53_add_preserves_sse_status",
                                                "x87_pc53_add_preserves_set_sse_ixc",
                                                "x87_pc53_add_cached",
                                                "x87_pc53_add_multiply_rounds_up",
                                                "x87_pc53_add_memory_m64") else 0
                if name.startswith(("x87_fp80_mul_c1_", "x87_pc53_mul_c1_")):
                    expected_c1 = 0x200 if name.split("_")[4] == "1" else 0
                tcg_fields, dut_fields = tcg_out[i].split(), dut_out[i].split()
                if int(dut_fields[15], 16) & 0x200 != expected_c1:
                    print(f"FAIL [{i:02d}] {name}: unexpected x87 C1")
                    diffs += 1
                # TCG does not derive C1 from the direction of the rounding.
                tcg_fields[15] = dut_fields[15] = "0000000000000000"
                tcg_out[i], dut_out[i] = " ".join(tcg_fields), " ".join(dut_fields)
            if tcg_out[i] != dut_out[i]:
                print(f"MISMATCH in [{i}] {name}:")
                print(f"  TCG: {tcg_out[i]}")
                print(f"  DUT: {dut_out[i]}")
                diffs += 1
            else:
                print(f"PASS [{i:02d}] {name}")

        if use_x87 and args.check_netsflex_tally and not os.path.exists(tally_path):
            print("FAIL: no HVDBT tally to verify the fast and slow x87 paths")
            diffs += 1
        if os.path.exists(tally_path):
            tally_txt = open(tally_path).read()
            m = re.search(r"== stops and fallbacks.*?\n(.*?)\n\n", tally_txt, re.S)
            if m:
                print("Tally stops/fallbacks:\n" + m.group(1))
            if use_x87 and args.check_netsflex_tally:
                for counter in ("x87_region_commits", "x87_region_slow_entries", "x87_pc53_add", "x87_pc53_mul", "x87_pc53_mul_hw", "x87_fp80_mul"):
                    count = sum(int(value) for value in re.findall(rf"^{counter} (\d+)$", tally_txt, re.M))
                    minimum = {"x87_pc53_add": 14, "x87_pc53_mul": 23, "x87_fp80_mul": 30}.get(counter, 1)
                    print(f"{counter}: {count}")
                    if count < minimum:
                        print(f"FAIL: expected at least {minimum} for {counter}")
                        diffs += 1
            # A page-edge VEX that is already implemented must stay in the engine.
            # Falling back matches TCG bit-for-bit, so the line compare above cannot see it.
            edge_fb = []
            for line in tally_txt.splitlines():
                if "unknown opcode" not in line and "fetch from a page outside RAM" not in line:
                    continue
                rip_m = re.search(r"@([0-9a-fA-F]+)", line)
                if rip_m and (int(rip_m.group(1), 16) & 0xFFF) >= 0xFF2:
                    edge_fb.append(line.strip())
            if edge_fb:
                print("FAIL: page-edge instruction left the engine")
                for line in edge_fb:
                    print("  " + line)
                diffs += len(edge_fb)

        if os.environ.get("LC_HVDBT_T2_LOG"):
            t2_lines = [l for l in dut_err.splitlines() if "[hvdbt-t2]" in l]
            print(f"Tier-2 promoted logs ({len(t2_lines)}):")
            for l in t2_lines[:20]:
                print("  " + l)

        if diffs:
            sys.exit(1)
        if use_x87:
            print(f"ALL {len(tests)} X87 CASES PASSED (TCG comparisons and explicit SDM checks)!")
        else:
            print(f"ALL {len(tests)} DIFFERENTIAL TESTS PASSED (0 bit differences)!")


if __name__ == "__main__":
    main()
