/*
 * Freestanding setjmp / longjmp for Cairn OS (aarch64, x86_64, riscv64).
 *
 * jmp_buf layout: uint64_t[32] (256 bytes), sufficient for all callee-saved
 * GPRs, SP, return address, and callee-saved floating-point registers.
 */

    .text

#if defined(__aarch64__)

    .balign 16
    .global setjmp
    .type setjmp, @function
setjmp:
    stp x19, x20, [x0, #0]
    stp x21, x22, [x0, #16]
    stp x23, x24, [x0, #32]
    stp x25, x26, [x0, #48]
    stp x27, x28, [x0, #64]
    stp x29, x30, [x0, #80]
    mov x1, sp
    str x1, [x0, #96]
    stp d8,  d9,  [x0, #104]
    stp d10, d11, [x0, #120]
    stp d12, d13, [x0, #136]
    stp d14, d15, [x0, #152]
    mov w0, #0
    ret
    .size setjmp, .-setjmp

    .balign 16
    .global longjmp
    .type longjmp, @function
longjmp:
    ldp x19, x20, [x0, #0]
    ldp x21, x22, [x0, #16]
    ldp x23, x24, [x0, #32]
    ldp x25, x26, [x0, #48]
    ldp x27, x28, [x0, #64]
    ldp x29, x30, [x0, #80]
    ldr x2, [x0, #96]
    mov sp, x2
    ldp d8,  d9,  [x0, #104]
    ldp d10, d11, [x0, #120]
    ldp d12, d13, [x0, #136]
    ldp d14, d15, [x0, #152]
    cmp w1, #0
    csinc w0, w1, wzr, ne
    ret
    .size longjmp, .-longjmp

#elif defined(__x86_64__)

    .balign 16
    .global setjmp
    .type setjmp, @function
setjmp:
    movq %rbx, 0(%rdi)
    movq %rbp, 8(%rdi)
    movq %r12, 16(%rdi)
    movq %r13, 24(%rdi)
    movq %r14, 32(%rdi)
    movq %r15, 40(%rdi)
    leaq 8(%rsp), %rax
    movq %rax, 48(%rdi)
    movq (%rsp), %rax
    movq %rax, 56(%rdi)
    xorl %eax, %eax
    ret
    .size setjmp, .-setjmp

    .balign 16
    .global longjmp
    .type longjmp, @function
longjmp:
    movq 0(%rdi), %rbx
    movq 8(%rdi), %rbp
    movq 16(%rdi), %r12
    movq 24(%rdi), %r13
    movq 32(%rdi), %r14
    movq 40(%rdi), %r15
    movq 48(%rdi), %rsp
    movl %esi, %eax
    testl %eax, %eax
    jnz 1f
    movl $1, %eax
1:
    jmp *56(%rdi)
    .size longjmp, .-longjmp

#elif defined(__riscv) && (__riscv_xlen == 64)

    .balign 16
    .global setjmp
    .type setjmp, @function
setjmp:
    sd ra,  0(a0)
    sd sp,  8(a0)
    sd s0,  16(a0)
    sd s1,  24(a0)
    sd s2,  32(a0)
    sd s3,  40(a0)
    sd s4,  48(a0)
    sd s5,  56(a0)
    sd s6,  64(a0)
    sd s7,  72(a0)
    sd s8,  80(a0)
    sd s9,  88(a0)
    sd s10, 96(a0)
    sd s11, 104(a0)
    fsd fs0,  112(a0)
    fsd fs1,  120(a0)
    fsd fs2,  128(a0)
    fsd fs3,  136(a0)
    fsd fs4,  144(a0)
    fsd fs5,  152(a0)
    fsd fs6,  160(a0)
    fsd fs7,  168(a0)
    fsd fs8,  176(a0)
    fsd fs9,  184(a0)
    fsd fs10, 192(a0)
    fsd fs11, 200(a0)
    li a0, 0
    ret
    .size setjmp, .-setjmp

    .balign 16
    .global longjmp
    .type longjmp, @function
longjmp:
    ld ra,  0(a0)
    ld sp,  8(a0)
    ld s0,  16(a0)
    ld s1,  24(a0)
    ld s2,  32(a0)
    ld s3,  40(a0)
    ld s4,  48(a0)
    ld s5,  56(a0)
    ld s6,  64(a0)
    ld s7,  72(a0)
    ld s8,  80(a0)
    ld s9,  88(a0)
    ld s10, 96(a0)
    ld s11, 104(a0)
    fld fs0,  112(a0)
    fld fs1,  120(a0)
    fld fs2,  128(a0)
    fld fs3,  136(a0)
    fld fs4,  144(a0)
    fld fs5,  152(a0)
    fld fs6,  160(a0)
    fld fs7,  168(a0)
    fld fs8,  176(a0)
    fld fs9,  184(a0)
    fld fs10, 192(a0)
    fld fs11, 200(a0)
    seqz t0, a1
    add a0, a1, t0
    ret
    .size longjmp, .-longjmp

#else
#error "Unsupported architecture for Cairn TCC setjmp.S"
#endif
