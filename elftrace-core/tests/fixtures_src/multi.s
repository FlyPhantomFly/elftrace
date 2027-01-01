        .text
        .globl  multi_entry
        .type   multi_entry, %function
        .p2align 2
multi_entry:
        stp     x20, x19, [sp, #-16]!
        mov     w20, w0
        mov     w10, #0x1111
        movk    w10, #0x5a2d, lsl #16   // A
        mov     w11, #0x2222
        movk    w11, #0x6b3e, lsl #16   // B
        mov     w12, #0x3333
        movk    w12, #0x7c4f, lsl #16   // C
        mov     w13, #0x4444
        movk    w13, #0x1d5a, lsl #16   // D
        mov     w7, w11                 // initial state B
        b       dispatch_b              // enter the compare tree in the middle
dispatch_root:
        cmp     w7, w10
        b.eq    case_a
dispatch_b:
        cmp     w7, w11
        b.eq    case_b
dispatch_c:
        cmp     w7, w12
        b.eq    case_c
        cmp     w7, w13
        b.eq    case_d
        b       dispatch_root
case_a:
        add     w20, w20, #1
        mov     w7, w12
        b       dispatch_c
case_b:
        add     w20, w20, #10
        mov     w7, w10
        b       dispatch_root
case_c:
        add     w20, w20, #100
        mov     w7, w13
        b       dispatch_b
case_d:
        mov     w0, w20
        ldp     x20, x19, [sp], #16
        ret
        .size   multi_entry, . - multi_entry
