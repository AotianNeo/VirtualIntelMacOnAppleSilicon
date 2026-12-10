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

    /* Test Ring-3 -> Ring-0 INT 0x2E -> Ring-3 IRETD */
    mov $1, %eax
    int $0x2E
    cmp $0x2E001234, %eax
    jne user_fail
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

    /* Notify kernel of full Ring-3 pass */
    mov $0xDEAD0001, %eax
    mov $0x1337BEEF, %ebx
    int $0x2E
    jmp .

user_fail:
    mov $0xDEAD0001, %eax
    mov $0xBAD0BAD0, %ebx
    int $0x2E
    jmp .
