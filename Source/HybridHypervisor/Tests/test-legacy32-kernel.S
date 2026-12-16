/* 32-bit Legacy Protected Mode (EFER.LMA == 0) kernel test payload linked at 0x80100000.
 * Exercises non-PAE 2-level paging (+4 MiB PSE), PAE 3-level paging (dual 32B PDPTs in one 4 KiB
 * page + 2 MiB PS + NX #PF), live PTE remap, CR0.WP=0, 6B LGDT/SGDT/LIDT/SIDT, 8B LTR/LLDT,
 * CR4.VME toggle, FS KPCR/TEB switching, 32-bit IDT, IRETD (0->0 and 0->3), and SYSENTER/SYSEXIT.
 */
.code32
.text

.set STATE_MODE,         0x80015000
.set STATE_INT80_HITS,   0x80015004
.set STATE_INT2E_HITS,   0x80015008
.set STATE_SYS_HITS,     0x8001500C
.set STATE_PF_HITS,      0x80015010
.set STATE_PF_CR2,       0x80015014
.set STATE_PF_ERR,       0x80015018
.set STATE_CHECKS,       0x8001501C
.set STATE_PTE_VA,       0x80015020
.set STATE_ALT_CR3,      0x80015024
.set STATE_ORIG_CR3,     0x80015028
.set STATE_NX_RECOVER,   0x8001502C
.set STATE_GDTR_TMP,     0x80015030
.set STATE_IDTR_TMP,     0x80015038
.set STATE_FAIL_CODE,    0x80015040
.set STATE_DB_HITS,      0x80015044
.set STATE_UD_HITS,      0x80015048
.set STATE_GP_HITS,      0x8001504C
.set STATE_GP_ERR,       0x80015050
.set STATE_FP_TMP,       0x80015058
.set STATE_USHARE_CR3,   0x80015070
.set STATE_USHARE_PTE,   0x80015074
.set STATE_FNSAVE_BUF,   0x80015080
.set STATE_P1_SCRATCH,   0x80015200

.set IDT_BASE,           0x80011000
.set GDT_BASE,           0x80010000
.set USHARE_VA,          0x00200000
.set KSTACK_TOP,         0x80018000
.set USTACK_TOP,         0x00040F00
.set USER_ENTRY,         0x00100000
.set ALIAS_VA,           0x00050000
.set REMAP_VA,           0x00060000
.set RO_VA,              0x80070000
.set NX_VA,              0x00080000
.set LARGE_VA0,          0x80400000
.set LARGE_DATA0,        0x80401000
.set LARGE_VA1,          0x80600000
.set LARGE_DATA1,        0x80601000

.globl _start
_start:
    /* Set up flat Ring-0 stack and segments */
    mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    mov $KSTACK_TOP, %esp

    /* Install 32-bit IDT gates for #PF (0x0E), INT 0x2E (DPL3 trap), INT 0x80 (DPL0 int) */
    /* Helper macro inline: 8-byte 32-bit gate:
     *   lo32 = (sel << 16) | (off & 0xFFFF)
     *   hi32 = (off & 0xFFFF0000) | (type_attr << 8)
     */
    mov $pf_handler, %eax
    mov $0x8E00, %edx          /* P=1, DPL=0, 32-bit interrupt gate (type 14) */
    mov $(IDT_BASE + 0x0E * 8), %edi
    call write_idt_gate

    mov $int2e_handler, %eax
    mov $0xEF00, %edx          /* P=1, DPL=3, 32-bit trap gate (type 15) */
    mov $(IDT_BASE + 0x2E * 8), %edi
    call write_idt_gate

    mov $int80_handler, %eax
    mov $0x8E00, %edx          /* P=1, DPL=0, 32-bit interrupt gate (type 14) */
    mov $(IDT_BASE + 0x80 * 8), %edi
    call write_idt_gate

    mov $db_handler, %eax
    mov $0x8E00, %edx          /* #DB (vector 1) */
    mov $(IDT_BASE + 0x01 * 8), %edi
    call write_idt_gate

    mov $ud_handler, %eax
    mov $0x8E00, %edx          /* #UD (vector 6) */
    mov $(IDT_BASE + 0x06 * 8), %edi
    call write_idt_gate

    mov $gp_handler, %eax
    mov $0x8E00, %edx          /* #GP (vector 13) */
    mov $(IDT_BASE + 0x0D * 8), %edi
    call write_idt_gate

    /* Configure IA32_SYSENTER MSRs (0x174 CS, 0x175 ESP, 0x176 EIP) */
    mov $0x174, %ecx
    mov $0x08, %eax
    xor %edx, %edx
    wrmsr

    mov $0x175, %ecx
    mov $KSTACK_TOP, %eax
    xor %edx, %edx
    wrmsr

    mov $0x176, %ecx
    mov $sysenter_handler, %eax
    xor %edx, %edx
    wrmsr

    /* === Check 0 (0x001): 6-byte LGDT/SGDT/LIDT/SIDT + 8-byte LTR/STR/LLDT/SLDT === */
    movw $0x47, STATE_GDTR_TMP
    movl $GDT_BASE, STATE_GDTR_TMP + 2
    /* As in early i386 Linux, shrink the GDT so the current SS selector
     * no longer indexes a descriptor. A same-ring far jump reloads only CS.
     * The cached 0x10 stack must stay usable until a new SS is loaded. */
    movw $0x0f, STATE_GDTR_TMP
    lgdt STATE_GDTR_TMP
    ljmp $0x08, $after_cached_ss_jump
after_cached_ss_jump:
    pushl %eax
    popl %eax
    movw $0x47, STATE_GDTR_TMP
    lgdt STATE_GDTR_TMP
    movl $0, STATE_GDTR_TMP
    movl $0, STATE_GDTR_TMP + 4
    sgdt STATE_GDTR_TMP
    cmpw $0x47, STATE_GDTR_TMP
    jne fail_c0
    cmpl $GDT_BASE, STATE_GDTR_TMP + 2
    jne fail_c0

    movw $0x7FF, STATE_IDTR_TMP
    movl $IDT_BASE, STATE_IDTR_TMP + 2
    lidt STATE_IDTR_TMP
    movl $0, STATE_IDTR_TMP
    movl $0, STATE_IDTR_TMP + 4
    sidt STATE_IDTR_TMP
    cmpw $0x7FF, STATE_IDTR_TMP
    jne fail_c0
    cmpl $IDT_BASE, STATE_IDTR_TMP + 2
    jne fail_c0

    mov $0x28, %ax
    ltr %ax
    xor %eax, %eax
    str %ax
    cmp $0x28, %ax
    jne fail_c0

    mov $0x40, %ax
    lldt %ax
    xor %eax, %eax
    sldt %ax
    cmp $0x40, %ax
    jne fail_c0

    orl $0x001, STATE_CHECKS

    /* === Check 1 (0x002): MOV CR0/CR3/CR4 reads + live CR4.VME toggle === */
    mov %cr0, %eax
    test $0x80000001, %eax
    jz fail_c1
    mov %cr3, %eax
    cmp STATE_ORIG_CR3, %eax
    jne fail_c1
    mov %cr4, %eax
    mov %eax, %ebx
    or $1, %eax                /* set CR4.VME (bit 0) */
    mov %eax, %cr4
    mov %cr4, %ecx
    test $1, %ecx
    jz fail_c1
    and $~1, %eax              /* clear CR4.VME */
    mov %eax, %cr4
    mov %cr4, %ecx
    test $1, %ecx
    jnz fail_c1
    mov %ebx, %cr4             /* restore CR4 */
    orl $0x002, STATE_CHECKS

    /* === Check 2 (0x004): FS=0x30 KPCR + PUSH FS / POP FS === */
    mov $0x30, %ax
    mov %ax, %fs
    mov %fs:0x124, %eax
    cmp $0xCAFEBABE, %eax
    jne fail_c2
    push %fs
    mov $0x10, %ax
    mov %ax, %fs
    pop %fs
    xor %eax, %eax
    mov %fs, %ax
    cmp $0x30, %ax
    jne fail_c2
    mov %fs:0x18, %eax
    cmp $0x11223344, %eax
    jne fail_c2
    orl $0x004, STATE_CHECKS

    /* === Check 3 (0x008): Large pages (4 MiB PSE both halves in Non-PAE, 2 MiB PS in PAE) === */
    mov $LARGE_VA0, %eax
    call *%eax
    cmp $0x44445555, %eax
    jne fail_c3
    cmpl $1, LARGE_DATA0
    jne fail_c3
    cmpl $0, STATE_MODE
    jne large_pae_done
    /* Non-PAE 4 MiB PSE second 2 MiB half (+0x200000) */
    mov $LARGE_VA1, %eax
    call *%eax
    cmp $0x66667777, %eax
    jne fail_c3
    cmpl $1, LARGE_DATA1
    jne fail_c3
large_pae_done:
    orl $0x008, STATE_CHECKS

    /* === Check 4 (0x010): Live guest PTE rewrite & remap (both code and data at REMAP_VA) === */
    cmpl $0x12340001, REMAP_VA + 0x100
    jne fail_c4
    mov $REMAP_VA, %eax
    call *%eax
    cmp $0x1111AAAA, %eax
    jne fail_c4
    /* Overwrite PTE for REMAP_VA from GPA 0x00060000 -> GPA 0x00061000 */
    mov STATE_PTE_VA, %edi
    cmpl $0, STATE_MODE
    jne remap_pae
    movl $(0x00061000 | 7), (%edi)
    jmp remap_check
remap_pae:
    movl $(0x00061000 | 7), (%edi)
    movl $0, 4(%edi)
remap_check:
    invlpg REMAP_VA
    cmpl $0x56780002, REMAP_VA + 0x100
    jne fail_c4
    mov $REMAP_VA, %eax
    call *%eax
    cmp $0x2222BBBB, %eax
    jne fail_c4
    orl $0x010, STATE_CHECKS

    /* === Check 5 (0x020): CR0.WP=0 ring-0 write to read-only page RO_VA === */
    cmpl $0x10203040, RO_VA
    jne fail_c5
    mov %cr0, %eax
    mov %eax, %ebx
    and $~(1 << 16), %eax      /* clear WP */
    mov %eax, %cr0
    movl $0x55AA66BB, RO_VA
    mov %ebx, %cr0             /* restore WP=1 */
    cmpl $0x55AA66BB, RO_VA
    jne fail_c5
    orl $0x020, STATE_CHECKS

    /* === Check 6 (0x040): Ring-0 -> Ring-0 INT 0x80 + IRETD === */
    mov $0x80001111, %eax
    int $0x80
    cmp $0x80002222, %eax
    jne fail_c6
    cmpl $1, STATE_INT80_HITS
    jne fail_c6
    orl $0x040, STATE_CHECKS

    /* === Check 7 (0x080): Dual 32B PAE PDPTs in the same 4 KiB page === */
    cmpl $0, STATE_MODE
    je skip_pae_only
    cmpl $0xAAAA1111, ALIAS_VA
    jne fail_c7
    mov STATE_ALT_CR3, %eax
    mov %eax, %cr3
    cmpl $0xBBBB2222, ALIAS_VA
    jne fail_c7
    mov STATE_ORIG_CR3, %eax
    mov %eax, %cr3
    cmpl $0xAAAA1111, ALIAS_VA
    jne fail_c7
    orl $0x080, STATE_CHECKS

    /* === Check 8 (0x100): PAE EFER.NXE=1 instruction-fetch #PF at NX_VA === */
    movl $nx_recovered, STATE_NX_RECOVER
    mov $NX_VA, %eax
    jmp *%eax
nx_recovered:
    cmpl $1, STATE_PF_HITS
    jne fail_c8
    cmpl $NX_VA, STATE_PF_CR2
    jne fail_c8
    mov STATE_PF_ERR, %eax
    test $0x10, %eax           /* I/D bit (instruction fetch) must be set */
    jz fail_c8
    orl $0x100, STATE_CHECKS
    jmp enter_ring3

skip_pae_only:
    orl $0x180, STATE_CHECKS

enter_ring3:
    /* === Check 12 (0x1000): MOV DR0..DR7, CR4.DE aliasing/#UD, DR7.GD #DB === */
    mov $0x11223344, %eax
    mov %eax, %dr0
    mov $0x55667788, %eax
    mov %eax, %dr1
    mov $0x99AABBCC, %eax
    mov %eax, %dr2
    mov $0xDDEEFF00, %eax
    mov %eax, %dr3
    mov $0x00000005, %eax
    mov %eax, %dr6
    mov $0x00000155, %eax
    mov %eax, %dr7

    xor %eax, %eax
    mov %dr0, %eax
    cmp $0x11223344, %eax
    jne fail_c12
    mov %dr1, %eax
    cmp $0x55667788, %eax
    jne fail_c12
    mov %dr2, %eax
    cmp $0x99AABBCC, %eax
    jne fail_c12
    mov %dr3, %eax
    cmp $0xDDEEFF00, %eax
    jne fail_c12
    mov %dr6, %eax
    cmp $0xFFFF0FF5, %eax
    jne fail_c12
    mov %dr7, %eax
    cmp $0x00000555, %eax
    jne fail_c12

    /* CR4.DE = 0: DR4 aliases DR6, DR5 aliases DR7 */
    mov %cr4, %ebx
    mov %ebx, %eax
    and $~(1 << 3), %eax
    mov %eax, %cr4
    mov %dr4, %eax
    cmp $0xFFFF0FF5, %eax
    jne fail_c12
    mov %dr5, %eax
    cmp $0x00000555, %eax
    jne fail_c12
    mov $0x0000000A, %eax
    mov %eax, %dr4
    mov %dr6, %eax
    cmp $0xFFFF0FFA, %eax
    jne fail_c12

    /* CR4.DE = 1: DR4/DR5 must raise #UD */
    mov %ebx, %eax
    or $(1 << 3), %eax
    mov %eax, %cr4
    movl $0, STATE_UD_HITS
    .byte 0x0F, 0x21, 0xE0     /* mov %dr4, %eax (3 bytes, skipped by ud_handler) */
    cmpl $1, STATE_UD_HITS
    jne fail_c12
    .byte 0x0F, 0x23, 0xE8     /* mov %eax, %dr5 (3 bytes, skipped by ud_handler) */
    cmpl $2, STATE_UD_HITS
    jne fail_c12
    mov %ebx, %cr4             /* restore CR4 */

    /* VZEROUPPER is three bytes. The #UD handler must skip it only
     * when the guest has not enabled AVX. */
    call avx_probe
    test $(1 << 18), %ebx
    jz 1f
    cmpl $2, STATE_UD_HITS
    jne fail_c12
    /* Reuse the same guest PC with OSXSAVE off and on. A shared code
     * frame must not carry a cached AVX capability across the transition. */
    mov %ebx, %eax
    and $~(1 << 18), %eax
    mov %eax, %cr4
    call avx_probe
    mov %ebx, %cr4
    call avx_probe
1:  cmpl $3, STATE_UD_HITS
    jne fail_c12
    /* DR7.GD = 1: next MOV DR raises #DB, clears DR7.GD, sets DR6.BD, retry succeeds */
    movl $0, STATE_DB_HITS
    mov $0x00002400, %eax      /* DR7.GD=1 | FIXED_1 */
    mov %eax, %dr7
    mov %dr0, %eax             /* 1st attempt faults #DB; handler returns here -> 2nd succeeds */
    cmp $0x11223344, %eax
    jne fail_c12
    cmpl $1, STATE_DB_HITS
    jne fail_c12
    mov %dr6, %eax
    test $0x2000, %eax         /* DR6.BD must be set */
    jz fail_c12
    mov %dr7, %eax
    test $0x2000, %eax         /* DR7.GD must be cleared */
    jnz fail_c12

    /* Leave known DR0..DR7 values for host engine_get_state verification */
    mov $0x00000400, %eax
    mov %eax, %dr7
    mov $0xFFFF0FF0, %eax
    mov %eax, %dr6
    orl $0x1000, STATE_CHECKS

    /* === Check 13 (0x2000): x87 FYL2X, FYL2XP1, FPATAN (80-bit precision + stack pop) === */
    fninit
    /* Sentinel 42.0 stays below operands to verify exact single-pop stack depth */
    fldl fp_42
    /* 1) FYL2X: 3.0 * log2(8.0) == 9.0 (0x4022000000000000) */
    fldl fp_3
    fldl fp_8
    fyl2x
    fstpl STATE_FP_TMP
    cmpl $0x00000000, STATE_FP_TMP
    jne fail_c13
    cmpl $0x40220000, STATE_FP_TMP + 4
    jne fail_c13

    /* 2) FYL2X: 1.0 * log2(10.0) == 0x400A934F0979A371 (within 1 ULP of double) */
    fld1
    fldl fp_10
    fyl2x
    fstpl STATE_FP_TMP
    cmpl $0x400A934F, STATE_FP_TMP + 4
    jne fail_c13
    mov STATE_FP_TMP, %eax
    sub $0x0979A370, %eax
    cmp $2, %eax
    ja fail_c13

    /* 3) FYL2X: -2.0 * log2(0.5) == 2.0 (0x4000000000000000, exact) */
    fldl fp_m2
    fldl fp_half
    fyl2x
    fstpl STATE_FP_TMP
    cmpl $0x00000000, STATE_FP_TMP
    jne fail_c13
    cmpl $0x40000000, STATE_FP_TMP + 4
    jne fail_c13

    /* 4) FYL2XP1: 1.0 * log2(1 + 0.25) == 0x3FD49A784BCD1B8B (within 1 ULP of double) */
    fld1
    fldl fp_quarter
    fyl2xp1
    fstpl STATE_FP_TMP
    cmpl $0x3FD49A78, STATE_FP_TMP + 4
    jne fail_c13
    mov STATE_FP_TMP, %eax
    sub $0x4BCD1B8A, %eax
    cmp $2, %eax
    ja fail_c13

    /* 5) FYL2XP1: 2.0 * log2(1 + 1e-9) == 0x3E28C90A3619874E (no 1+x cancellation) */
    fldl fp_2
    fldl fp_1em9
    fyl2xp1
    fstpl STATE_FP_TMP
    cmpl $0x3E28C90A, STATE_FP_TMP + 4
    jne fail_c13
    mov STATE_FP_TMP, %eax
    sub $0x3619874D, %eax
    cmp $2, %eax
    ja fail_c13

    /* 6) FPATAN: atan2(1.0, 1.0) == pi/4 (0x3FE921FB54442D18) */
    fld1
    fld1
    fpatan
    fstpl STATE_FP_TMP
    cmpl $0x3FE921FB, STATE_FP_TMP + 4
    jne fail_c13
    mov STATE_FP_TMP, %eax
    sub $0x54442D17, %eax
    cmp $2, %eax
    ja fail_c13

    /* 7) FPATAN: atan2(1.0, -1.0) == 3*pi/4 (0x4002D97C7F3321D2) */
    fld1
    fldl fp_m1
    fpatan
    fstpl STATE_FP_TMP
    cmpl $0x4002D97C, STATE_FP_TMP + 4
    jne fail_c13
    mov STATE_FP_TMP, %eax
    sub $0x7F3321D1, %eax
    cmp $2, %eax
    ja fail_c13

    /* 8) FPATAN: atan2(-1.0, -1.0) == -3*pi/4 (0xC002D97C7F3321D2) */
    fldl fp_m1
    fldl fp_m1
    fpatan
    fstpl STATE_FP_TMP
    cmpl $0xC002D97C, STATE_FP_TMP + 4
    jne fail_c13
    mov STATE_FP_TMP, %eax
    sub $0x7F3321D1, %eax
    cmp $2, %eax
    ja fail_c13

    /* 9) FPATAN: atan2(3.0, 4.0) == 0x3FE4978FA3269EE1 */
    fldl fp_3
    fldl fp_4
    fpatan
    fstpl STATE_FP_TMP
    cmpl $0x3FE4978F, STATE_FP_TMP + 4
    jne fail_c13
    mov STATE_FP_TMP, %eax
    sub $0xA3269EE0, %eax
    cmp $2, %eax
    ja fail_c13

    /* Pop sentinel 42.0 (0x4045000000000000) -> proves every op popped exactly once */
    fstpl STATE_FP_TMP
    cmpl $0x00000000, STATE_FP_TMP
    jne fail_c13
    cmpl $0x40450000, STATE_FP_TMP + 4
    jne fail_c13

    /* 10) Full 80-bit extended-precision bit-exact check via FNSAVE (32-bit env=28B + 8x10B regs) */
    fninit
    fld1
    fldl fp_10
    fyl2x                      /* ST(2) after next 2 pushes: log2(10) */
    fld1
    fldl fp_quarter
    fyl2xp1                    /* ST(1) after next push: log2(1.25) */
    fldl fp_3
    fldl fp_4
    fpatan                     /* ST(0): atan2(3, 4) */
    fnsave STATE_FNSAVE_BUF
    /* ST(0) at +28: atan2(3,4) = 0xA4BC7D19_34F70924, se=0x3FFE */
    cmpl $0x34F70924, STATE_FNSAVE_BUF + 28
    jne fail_c13
    cmpl $0xA4BC7D19, STATE_FNSAVE_BUF + 32
    jne fail_c13
    cmpw $0x3FFE, STATE_FNSAVE_BUF + 36
    jne fail_c13
    /* ST(1) at +38: log2(1.25) = 0xA4D3C25E_68DC57F2, se=0x3FFD */
    cmpl $0x68DC57F2, STATE_FNSAVE_BUF + 38
    jne fail_c13
    cmpl $0xA4D3C25E, STATE_FNSAVE_BUF + 42
    jne fail_c13
    cmpw $0x3FFD, STATE_FNSAVE_BUF + 46
    jne fail_c13
    /* ST(2) at +48: log2(10) = 0xD49A784B_CD1B8AFE, se=0x4000 */
    cmpl $0xCD1B8AFE, STATE_FNSAVE_BUF + 48
    jne fail_c13
    cmpl $0xD49A784B, STATE_FNSAVE_BUF + 52
    jne fail_c13
    cmpw $0x4000, STATE_FNSAVE_BUF + 56
    jne fail_c13
    orl $0x2000, STATE_CHECKS

    /* === Check 14 (0x4000): 32-bit AAD (0xD5 imm8) === */
    mov $0x12340509, %eax
    .byte 0xD5, 0x0A           /* aad $10 -> AL = 5*10+9 = 59 (0x3B), AH = 0 */
    cmp $0x1234003B, %eax
    jne fail_c14
    mov $0x00000205, %eax
    .byte 0xD5, 0x10           /* aad $16 -> AL = 2*16+5 = 37 (0x25), AH = 0 */
    cmp $0x00000025, %eax
    jne fail_c14
    xor %eax, %eax
    .byte 0xD5, 0x0A           /* AL = 0 -> ZF=1, SF=0, PF=1 */
    jnz fail_c14
    js fail_c14
    jnp fail_c14
    orl $0x4000, STATE_CHECKS

    /* === Check 15 (0x8000): Phase 1+1B CPL=0 addressing/wrap/LEA/POPFD/MOV_SEG/STI === */
    /* 1. [base+disp], [base+index*4] negative index, [base+index] wrap, [disp32] tr_ad_page */
    mov $STATE_P1_SCRATCH, %edi
    movl $0x11223344, (%edi)
    movl $0xAABBCCDD, 4(%edi)
    movl $0x55667788, 276(%edi)
    mov $(STATE_P1_SCRATCH + 16), %ebx
    cmpl $0x11223344, -16(%ebx)
    jne fail_c15
    cmpl $0x55667788, 260(%ebx)
    jne fail_c15
    mov $-4, %esi
    cmpl $0x11223344, (%ebx,%esi,4)
    jne fail_c15
    mov $-0x100, %ecx
    mov $(STATE_P1_SCRATCH + 0x100), %eax
    cmpl $0x11223344, (%ecx,%eax)
    jne fail_c15
    cmpl $0x11223344, (%eax,%ecx)
    jne fail_c15
    mov $STATE_P1_SCRATCH, %ecx
    mov $0x40000001, %edx
    cmpl $0xAABBCCDD, (%ecx,%edx,4)
    jne fail_c15
    /* Consecutive [disp32] across same page then different page then back */
    movl $0x13572468, STATE_P1_SCRATCH + 8
    cmpl $0x13572468, STATE_P1_SCRATCH + 8
    jne fail_c15
    cmpl $0x11223344, STATE_P1_SCRATCH
    jne fail_c15
    cmpl $0x10203040, %fs:0x18       /* ignore fs value; force page reload after RO check */
    mov RO_VA, %eax
    cmp $0x55AA66BB, %eax
    jne fail_c15
    cmpl $0xAABBCCDD, STATE_P1_SCRATCH + 4
    jne fail_c15
    /* 2. 32-bit emit_lea */
    mov $0x12345678, %ecx
    mov $-2, %eax
    lea 0x100(%ecx,%eax,4), %edx
    cmp $0x12345770, %edx
    jne fail_c15
    lea 0x10000000(,%eax,2), %edx
    cmp $0x0FFFFFFC, %edx
    jne fail_c15
    /* 3. 4 GiB wrap fallback ([ebx-4] at ebx=0 -> 0xFFFFFFFC; [ebx+8] at ebx=0xFFFFFFFC -> 4) */
    xor %ebx, %ebx
    mov -4(%ebx), %eax
    cmp $0xCAFE0042, %eax
    jne fail_c15
    mov $0xFFFFFFFC, %ebx
    mov 8(%ebx), %eax
    cmp $0xCAFE0004, %eax
    jne fail_c15
    /* 4. EL0 POPFD (CPL=0 arithmetic flags + DF + IF) and STI */
    pushl $0xCD7                /* OF|DF|SF|ZF|AF|PF|CF|bit1 = 0x800|0x400|0x80|0x40|0x10|0x04|0x01|0x02 */
    popfl
    jnc fail_c15
    jnz fail_c15
    jns fail_c15
    jnp fail_c15
    jno fail_c15
    pushfl
    pop %eax
    and $0xED7, %eax            /* OF|DF|IF|SF|ZF|AF|PF|CF = 0xCD7, IF=0 */
    cmp $0xCD7, %eax
    jne fail_c15
    lea STATE_P1_SCRATCH + 8, %esi
    lodsl
    cmp $(STATE_P1_SCRATCH + 4), %esi /* DF=1 decrements ESI by 4 */
    jne fail_c15
    pushl $0x246                /* IF=1, ZF=1, PF=1, DF=0 */
    popfl
    jc fail_c15
    jnz fail_c15
    js fail_c15
    jnp fail_c15
    jo fail_c15
    lea STATE_P1_SCRATCH, %esi
    lodsl
    cmp $(STATE_P1_SCRATCH + 4), %esi /* DF=0 increments ESI by 4 */
    jne fail_c15
    cli
    sti                         /* OP_STI fast path with IF=0 -> IF=1 */
    pushfl
    pop %eax
    test $0x200, %eax
    jz fail_c15
    cli
    /* 5. EL0 MOV/POP DS/ES/FS + live GDT reload + NZCV preservation */
    mov $5, %eax
    cmp $5, %eax                /* ZF=1 */
    stc                         /* CF=1 */
    mov $0x23, %ax
    mov %ax, %ds
    mov %ax, %es
    jnz fail_c15
    jnc fail_c15
    pushl $0x10
    pop %ds
    pushl $0x10
    pop %es
    jnz fail_c15
    jnc fail_c15
    mov $0x3B, %ax
    mov %ax, %fs
    cmpl $0x55667788, %fs:0x18
    jne fail_c15
    push %fs
    mov $0x30, %ax
    mov %ax, %fs
    cmpl $0xCAFEBABE, %fs:0x124
    jne fail_c15
    /* Dynamically retarget GDT[7] base 0x00030000 -> 0x00031000 and reload via POP FS */
    movw $0x1000, GDT_BASE + 0x38 + 2
    mov $5, %eax
    cmp $5, %eax                /* ZF=1 */
    stc                         /* CF=1 */
    pop %fs                     /* restores 0x3B using live mutated GDT[7]! */
    jnz fail_c15
    jnc fail_c15
    cmpl $0x88776655, %fs:0x18
    jne fail_c15
    /* Restore GDT[7] base to 0x00030000 */
    movw $0x0000, GDT_BASE + 0x38 + 2
    mov $0x3B, %ax
    mov %ax, %fs
    cmpl $0x55667788, %fs:0x18
    jne fail_c15
    orl $0x8000, STATE_CHECKS

    /* === Checks 9, 10, 11 (0xE00): Ring-0 -> Ring-3 IRETD, INT 2E, SYSENTER/SYSEXIT, FS DPL null, Ring-3 MOV DR #GP(0) === */
    mov $0x23, %ax
    mov %ax, %ds
    mov %ax, %es
    mov $0x3B, %ax
    mov %ax, %fs
    xor %ax, %ax
    mov %ax, %gs

    pushl $0x23                /* SS */
    pushl $USTACK_TOP          /* ESP */
    pushl $0x202               /* EFLAGS (IF=1) */
    pushl $0x1B                /* CS */
    pushl $USER_ENTRY          /* EIP */
    iretl

/* ---- Helpers & Handlers ---- */
write_idt_gate:
    /* eax = handler, dx = type_attr (bits 15:8), edi = gate addr */
    mov %eax, %ecx
    and $0xFFFF, %ecx
    or $(0x08 << 16), %ecx
    mov %ecx, (%edi)
    mov %eax, %ecx
    and $0xFFFF0000, %ecx
    or %edx, %ecx
    mov %ecx, 4(%edi)
    ret

int80_handler:
    incl STATE_INT80_HITS
    add $0x1111, %eax
    iretl

pf_handler:
    incl STATE_PF_HITS
    pop %eax                   /* error code */
    mov %eax, STATE_PF_ERR
    mov %cr2, %eax
    mov %eax, STATE_PF_CR2
    mov STATE_NX_RECOVER, %eax
    mov %eax, (%esp)           /* redirect saved EIP */
    iretl

db_handler:
    incl STATE_DB_HITS
    iretl

avx_probe:
    vzeroupper
    ret

ud_handler:
    incl STATE_UD_HITS
    addl $3, (%esp)            /* skip 3-byte MOV DR4/DR5 or VZEROUPPER */
    iretl

gp_handler:
    incl STATE_GP_HITS
    pop %eax                   /* error code */
    mov %eax, STATE_GP_ERR
    addl $3, (%esp)            /* skip 3-byte Ring-3 MOV DR0 instruction */
    iretl

int2e_handler:
    /* EAX == 1: syscall check; EAX == 2: leave FS=0x30 (DPL0) across IRETD to test nulling;
     * EAX == 0xDEAD0001: user done (EBX == 0x1337BEEF -> pass!) */
    cmp $1, %eax
    je int2e_cmd1
    cmp $2, %eax
    je int2e_cmd2
    cmp $3, %eax
    je int2e_cmd3
    cmp $4, %eax
    je int2e_cmd4
    cmp $5, %eax
    je int2e_cmd5
    cmp $0xDEAD0001, %eax
    je int2e_done
    mov $0xE001, %eax
    jmp fail_out

int2e_cmd1:
    push %fs
    mov $0x30, %ax
    mov %ax, %fs
    mov %fs:0x124, %eax
    cmp $0xCAFEBABE, %eax
    jne fail_int2e
    incl STATE_INT2E_HITS
    mov $0x2E001234, %eax
    pop %fs
    iretl

int2e_cmd2:
    mov $0x30, %ax
    mov %ax, %fs               /* DPL 0 selector: Ring 0->3 IRETD MUST null FS & FS_BASE */
    mov $0x2E005678, %eax
    iretl

int2e_cmd3:
    /* Switch to second CR3 view sharing RO code page USHARE_VA */
    mov STATE_USHARE_CR3, %eax
    mov %eax, %cr3
    mov $0x2E000003, %eax
    iretl

int2e_cmd4:
    /* Remap USHARE_VA ONLY in STATE_USHARE_CR3 view from GPA_USHARE_A -> GPA_USHARE_B */
    mov STATE_USHARE_PTE, %edi
    cmpl $0, STATE_MODE
    jne int2e_cmd4_pae
    movl $(0x00091000 | 5), (%edi)
    jmp int2e_cmd4_inv
int2e_cmd4_pae:
    movl $(0x00091000 | 5), (%edi)
    movl $0, 4(%edi)
int2e_cmd4_inv:
    invlpg USHARE_VA
    mov $0x2E000004, %eax
    iretl

int2e_cmd5:
    /* Switch back to primary CR3 view (must retain untouched GPA_USHARE_A) */
    mov STATE_ORIG_CR3, %eax
    mov %eax, %cr3
    mov $0x2E000005, %eax
    iretl

int2e_done:
    cmp $0x1337BEEF, %ebx
    jne fail_user
    cmpl $1, STATE_INT2E_HITS
    jne fail_user
    cmpl $1, STATE_SYS_HITS
    jne fail_user
    cmpl $1, STATE_GP_HITS
    jne fail_user
    cmpl $0, STATE_GP_ERR
    jne fail_user
    orl $0x10E00, STATE_CHECKS
    mov STATE_CHECKS, %eax
    mov $0xF4, %dx
    out %eax, %dx
    hlt
    jmp .

sysenter_handler:
    /* ECX = user ESP, EDX = user resume EIP, EAX = arg */
    mov %cs, %bx
    cmp $0x08, %bx
    jne fail_sys
    mov %ss, %bx
    cmp $0x10, %bx
    jne fail_sys
    push %fs
    mov $0x30, %bx
    mov %bx, %fs
    cmpl $0xCAFEBABE, %fs:0x124
    jne fail_sys
    incl STATE_SYS_HITS
    add $0x5555, %eax
    pop %fs
    sysexit

fail_c0:    mov $0xF000, %eax; jmp fail_out
fail_c1:    mov $0xF001, %eax; jmp fail_out
fail_c2:    mov $0xF002, %eax; jmp fail_out
fail_c3:    mov $0xF003, %eax; jmp fail_out
fail_c4:    mov $0xF004, %eax; jmp fail_out
fail_c5:    mov $0xF005, %eax; jmp fail_out
fail_c6:    mov $0xF006, %eax; jmp fail_out
fail_c7:    mov $0xF007, %eax; jmp fail_out
fail_c8:    mov $0xF008, %eax; jmp fail_out
fail_int2e: mov $0xF009, %eax; jmp fail_out
fail_sys:   mov $0xF00A, %eax; jmp fail_out
fail_user:  mov %ecx, STATE_PF_CR2; mov %edx, STATE_PF_ERR; mov $0xF00B, %eax; jmp fail_out
fail_c12:   mov $0xF00C, %eax; jmp fail_out
fail_c13:   mov $0xF00D, %eax; jmp fail_out
fail_c14:   mov $0xF00E, %eax; jmp fail_out
fail_c15:   mov $0xF00F, %eax; jmp fail_out

fail_out:
    mov %eax, STATE_FAIL_CODE
    mov $0xF4, %dx
    out %eax, %dx
    hlt
    jmp .

.align 8
fp_42:      .quad 0x4045000000000000
fp_3:       .quad 0x4008000000000000
fp_4:       .quad 0x4010000000000000
fp_8:       .quad 0x4020000000000000
fp_10:      .quad 0x4024000000000000
fp_2:       .quad 0x4000000000000000
fp_m2:      .quad 0xC000000000000000
fp_m1:      .quad 0xBFF0000000000000
fp_half:    .quad 0x3FE0000000000000
fp_quarter: .quad 0x3FD0000000000000
fp_1em9:    .quad 0x3E112E0BE826D695
