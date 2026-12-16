/* 32-bit Legacy Protected Mode Ring-3 user test payload linked at 0x00100000. */
.code32
.text

.globl _start
_start:
    /* Verify Ring-3 CS/SS/FS TEB access */
    mov %cs, %ax
    cmp $0x1B, %ax
    jne user_fail
    mov %fs:0x18, %eax
    cmp $0x55667788, %eax
    jne user_fail

    /* Keep both x87 and YMM state live across a real privilege change. */
    cmpl $0, 0x40300
    je 1f
    fninit
    fld1
    fld1
    vmovdqu 0x40320, %ymm0
1:
    /* Test Ring-3 -> Ring-0 INT 0x2E -> Ring-3 IRETD */
    mov $1, %eax
    int $0x2E
    cmp $0x2E001234, %eax
    jne user_fail
    cmpl $0, 0x40300
    je 1f
    /* Hot loop with upper lanes live and a pre-existing x87 stack. */
    mov $20000, %ecx
avx_loop:
    vperm2f128 $1, %ymm0, %ymm0, %ymm1
    vpshufd $0x1b, %ymm1, %ymm2
    vpslld $3, %ymm2, %ymm3
    vpsrld $1, %ymm3, %ymm4
    dec %ecx
    jnz avx_loop
    vmovdqu %ymm4, 0x40340
    vzeroupper
    vmovdqu %ymm0, 0x40360
    vmovdqu 0x40320, %ymm0
    vzeroall
    vmovdqu %ymm0, 0x40380
    faddp
    fistpl 0x403a0
1:
    /* Verify FS TEB survived intact */
    mov %fs:0x18, %eax
    cmp $0x55667788, %eax
    jne user_fail

    /* Test Ring-3 -> Ring-0 SYSENTER -> Ring-3 SYSEXIT */
    mov $0x1000, %eax
    mov %esp, %ecx
    mov $after_sysenter, %edx
    sysenter
after_sysenter:
    cmp $0x6555, %eax
    jne user_fail
    mov %cs, %ax
    cmp $0x1B, %ax
    jne user_fail
    mov %ss, %ax
    cmp $0x23, %ax
    jne user_fail
    mov %fs:0x18, %eax
    cmp $0x55667788, %eax
    jne user_fail

    /* Test Ring-0 -> Ring-3 IRETD clearing DPL-0 FS=0x30 selector */
    mov $2, %eax
    int $0x2E
    cmp $0x2E005678, %eax
    jne user_fail
    xor %eax, %eax
    mov %fs, %ax
    test %ax, %ax              /* FS must have been nulled by IRETD! */
    jnz user_fail
    mov $0x3B, %ax
    mov %ax, %fs               /* reload valid user TEB selector */
    mov %fs:0x18, %eax
    cmp $0x55667788, %eax
    jne user_fail

    /* Ring-3 MOV DR0 must fault #GP(0); kernel gp_handler skips these 3 bytes */
    .byte 0x0F, 0x21, 0xC0

    /* === Check 16 (0x10000): Phase 1+1B CPL=3 addressing/wrap/LEA/PIC/RAS/uframe_share/POPFD === */
    /* Scratch data in user stack page below stack pointer: 0x00040100..0x000402FF */
    movl $0x1601, 0x000401F0
    movl $0x24681357, 0x00040200
    movl $0x99887766, 0x000402FC
    mov $0x00040210, %ebx
    cmpl $0x24681357, -16(%ebx)
    jne user_fail
    cmpl $0x99887766, 236(%ebx)
    jne user_fail
    mov $-4, %esi
    cmpl $0x24681357, (%ebx,%esi,4)
    jne user_fail
    mov $-0x100, %ecx
    mov $0x00040300, %eax
    cmpl $0x24681357, (%ecx,%eax)
    jne user_fail
    mov $0x00040200, %ecx
    mov $0x4000003F, %edx
    cmpl $0x99887766, (%ecx,%edx,4)
    jne user_fail
    /* Consecutive [disp32] tr_ad_page */
    cmpl $0x24681357, 0x00040200
    jne user_fail
    cmpl $0x99887766, 0x000402FC
    jne user_fail
    movl $0x1602, 0x000401F0
    /* 32-bit emit_lea + 4 GiB wrap fallback ([ebx-4] at ebx=0, [ebx+8] at ebx=0xFFFFFFFC) */
    mov $0x00040100, %ecx
    mov $-3, %eax
    lea 0x10C(%ecx,%eax,4), %edx
    cmpl $0x00040200, %edx
    jne user_fail
    xor %ebx, %ebx
    mov -4(%ebx), %eax
    cmp $0xCAFE0042, %eax
    jne user_fail
    mov $0xFFFFFFFC, %ebx
    mov 8(%ebx), %eax
    cmp $0xCAFE0004, %eax
    jne user_fail
    movl $0x1603, 0x000401F0
    /* EL0 POPFD in Ring 3 (post-SYSEXIT IF=0): CPL=3 POPFD preserves IF=0 even when bit 9 set on stack */
    pushl $0xCD7                /* IF=0 matches current rflags_sys -> EL0 fast path */
    popfl
    jnc user_fail
    jnz user_fail
    jns user_fail
    jnp user_fail
    jno user_fail
    pushfl
    pop %eax
    and $0xED7, %eax
    mov %eax, 0x000401F4
    cmp $0xCD7, %eax
    jne user_fail
    pushl $0xED7                /* bit 9 (IF=1) on stack while CPL=3 -> SVC_POPF must NOT raise IF! */
    popfl
    pushfl
    pop %eax
    and $0xED7, %eax
    mov %eax, 0x000401F4
    cmp $0xCD7, %eax
    jne user_fail
    pushl $0x046                /* IF=0 matches rflags_sys -> EL0 fast path clearing DF/CF/SF/OF/AF */
    popfl
    jc user_fail
    jnz user_fail
    js user_fail
    jo user_fail
    movl $0x1604, 0x000401F0
    /* 1-way IAT PIC (call *mem) + ret $4 loop + 2-way polymorphic PIC + RAS */
    movl $0x00200000, 0x00040100
    movl $user_callee_a, 0x00040110
    movl $user_callee_b, 0x00040114
    mov $0, %edi
    mov %esp, %ebp
    mov $8, %ebx
user_iat_loop:
    pushl %ebx
    call *0x00040100
    add %eax, %edi
    dec %ebx
    jnz user_iat_loop
    cmp %ebp, %esp              /* ret $4 must keep ESP balanced */
    jne user_fail
    cmp $(8 * 0x11110000 + 36), %edi
    jne user_fail
    movl $0x1605, 0x000401F0
    xor %edi, %edi
    mov $16, %ebx
user_2way_loop:
    mov %ebx, %ecx
    and $1, %ecx
    mov 0x00040110(,%ecx,4), %esi
    mov %ebx, %eax
    call *%esi
    add %eax, %edi
    dec %ebx
    jnz user_2way_loop
    cmp $(8 * 0x100 + 8 * 0x200 + 136), %edi
    jne user_fail
    movl $0x1606, 0x000401F0
    /* Dual-CR3 uframe_share RO page (0x00200000) + single-view INVLPG isolation */
    pushl $1
    mov $0x00200000, %eax
    call *%eax
    cmp $0x11110001, %eax
    jne user_fail
    movl $0x1607, 0x000401F0
    mov $3, %eax                /* switch to ALT2 CR3 */
    int $0x2E
    cmp $0x2E000003, %eax
    jne user_fail
    pushl $2
    mov $0x00200000, %eax
    call *%eax
    cmp $0x11110002, %eax       /* shared user frame reused in ALT2 CR3 */
    jne user_fail
    movl $0x1608, 0x000401F0
    mov $4, %eax                /* remap 0x00200000 in ALT2 CR3 only + INVLPG */
    int $0x2E
    cmp $0x2E000004, %eax
    jne user_fail
    pushl $3
    mov $0x00200000, %eax
    call *%eax
    cmp $0x22220003, %eax       /* ALT2 CR3 executes new RO page */
    jne user_fail
    movl $0x1609, 0x000401F0
    mov $5, %eax                /* switch back to ORIG CR3 */
    int $0x2E
    cmp $0x2E000005, %eax
    jne user_fail
    pushl $4
    mov $0x00200000, %eax
    call *%eax
    cmp $0x11110004, %eax       /* ORIG CR3 still executes original RO page! */
    jne user_fail

    /* Notify kernel of full Ring-3 pass */
    mov $0xDEAD0001, %eax
    mov $0x1337BEEF, %ebx
    int $0x2E
    jmp .

user_callee_a:
    add $0x100, %eax
    ret

user_callee_b:
    add $0x200, %eax
    ret

user_fail:
    mov $0xDEAD0001, %eax
    mov $0xBAD0BAD0, %ebx
    mov 0x000401F0, %ecx
    mov 0x000401F4, %edx
    int $0x2E
    jmp .
