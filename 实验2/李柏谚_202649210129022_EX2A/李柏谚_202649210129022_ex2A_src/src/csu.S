/*
 * Classic __libc_csu_init gadget layout for the ret2csu target.
 *
 * GCC 13 / glibc 2.39 no longer emits __libc_csu_init into normal
 * executables, so this target provides the same two-gadget sequence
 * explicitly.  It is ordinary .text code and is not called by main().
 */
.text

.global csu_pop
.type csu_pop, @function
csu_pop:
    pop %rbx
    pop %rbp
    pop %r12
    pop %r13
    pop %r14
    pop %r15
    ret
.size csu_pop, .-csu_pop

.global csu_call
.type csu_call, @function
csu_call:
    mov %r14, %rdx
    mov %r13, %rsi
    mov %r12d, %edi
    call *(%r15,%rbx,8)
    add $1, %rbx
    cmp %rbp, %rbx
    jne csu_call
    add $8, %rsp
    pop %rbx
    pop %rbp
    pop %r12
    pop %r13
    pop %r14
    pop %r15
    ret
.size csu_call, .-csu_call

.global pop_rdi_ret
.type pop_rdi_ret, @function
pop_rdi_ret:
    pop %rdi
    ret
.size pop_rdi_ret, .-pop_rdi_ret

.global ret_gadget
.type ret_gadget, @function
ret_gadget:
    ret
.size ret_gadget, .-ret_gadget
