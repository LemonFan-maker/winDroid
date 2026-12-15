    .text
    .align 4
    .global windroid_enter_guest
    .type windroid_enter_guest, %function
windroid_enter_guest:
    stp x29, x30, [sp, #-112]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    str x18, [sp, #96]

    mov x19, sp
    cbz x5, 1f
    str x19, [x5]
1:
    mov x9, x0
    mov x10, x1
    and x10, x10, #~0xF
    mov x18, x2 // teb, do not touch
    mov x0, x3
    mov x1, x4

    mov sp, x10
    blr x9

    mov sp, x19
    ldr x18, [sp, #96]
    ldp x27, x28, [sp, #80]
    ldp x25, x26, [sp, #64]
    ldp x23, x24, [sp, #48]
    ldp x21, x22, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #112
    ret
    .size windroid_enter_guest, .-windroid_enter_guest

    .align 4
    .global windroid_guest_exit_from_saved_sp
    .type windroid_guest_exit_from_saved_sp, %function
windroid_guest_exit_from_saved_sp:
    mov sp, x0
    mov x0, x1
    ldr x18, [sp, #96]
    ldp x27, x28, [sp, #80]
    ldp x25, x26, [sp, #64]
    ldp x23, x24, [sp, #48]
    ldp x21, x22, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #112
    ret
    .size windroid_guest_exit_from_saved_sp, .-windroid_guest_exit_from_saved_sp

    .align 4
    .global windroid_call_guest4
    .type windroid_call_guest4, %function
windroid_call_guest4:
    stp x29, x30, [sp, #-112]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    str x18, [sp, #96]

    mov x19, sp
    mov x9, x0
    mov x10, x1
    and x10, x10, #~0xF
    mov x18, x2 // teb, do not touch
    mov x0, x3
    mov x1, x4
    mov x2, x5
    mov x3, x6

    mov sp, x10
    blr x9

    mov sp, x19
    ldr x18, [sp, #96]
    ldp x27, x28, [sp, #80]
    ldp x25, x26, [sp, #64]
    ldp x23, x24, [sp, #48]
    ldp x21, x22, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #112
    ret
    .size windroid_call_guest4, .-windroid_call_guest4
