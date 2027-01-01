        .syntax unified
        .thumb
        .text
        .globl  table_choice
        .type   table_choice, %function
        .thumb_func
table_choice:
        push    {r4, lr}
        mov     r4, r0
        movs    r1, #0
        b       dispatch
        .thumb_func
dispatch:
        adr     r2, table
        ldr     r3, [r2, r1, lsl #2]
        adds    r3, r2, r3
        bx      r3
        .thumb_func
case_a:
        adds    r4, #1
        movs    r1, #1
        b       dispatch
        .thumb_func
case_b:
        adds    r4, #10
        movs    r1, #2
        b       dispatch
        .thumb_func
case_c:
        mov     r0, r4
        pop     {r4, pc}
        .size   table_choice, . - table_choice
        .p2align 2
table:
        .word   case_a - table
        .word   case_b - table
        .word   case_c - table
