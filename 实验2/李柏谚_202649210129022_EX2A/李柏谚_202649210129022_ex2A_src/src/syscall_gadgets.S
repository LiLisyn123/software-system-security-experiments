/*
 * Minimal syscall gadget block for the ret2syscall target.
 *
 * Ubuntu 24.04's gcc/glibc build of a small 32-bit program does not
 * necessarily retain all of the pop-register gadgets used by the classic
 * CTF-wiki example.  These are ordinary .text instructions, placed here so
 * the target exposes a complete and reproducible ret2syscall chain.
 */
.text

.global gadget_pop_eax
.type gadget_pop_eax, @function
gadget_pop_eax:
    pop %eax
    ret
.size gadget_pop_eax, .-gadget_pop_eax

.global gadget_pop_ebx
.type gadget_pop_ebx, @function
gadget_pop_ebx:
    pop %ebx
    ret
.size gadget_pop_ebx, .-gadget_pop_ebx

.global gadget_pop_ecx
.type gadget_pop_ecx, @function
gadget_pop_ecx:
    pop %ecx
    ret
.size gadget_pop_ecx, .-gadget_pop_ecx

.global gadget_pop_edx
.type gadget_pop_edx, @function
gadget_pop_edx:
    pop %edx
    ret
.size gadget_pop_edx, .-gadget_pop_edx

.global gadget_int80
.type gadget_int80, @function
gadget_int80:
    int $0x80
    ret
.size gadget_int80, .-gadget_int80
