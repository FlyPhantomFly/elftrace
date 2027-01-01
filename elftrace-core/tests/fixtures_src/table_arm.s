        .syntax unified
        .arm
        .text
        .globl  table_choice
        .type   table_choice, %function
table_choice:
        push    {r4, lr}
        mov     r4, r0
        mov     r1, #0
        b       dispatch
dispatch:
        adr     r2, table
        ldr     r3, [r2, r1, lsl #2]
        adds    r3, r2, r3
        bx      r3
case_a:
        add     r4, r4, #1
        mov     r1, #1
        b       dispatch
case_b:
        add     r4, r4, #10
        mov     r1, #2
        b       dispatch
case_c:
        mov     r0, r4
        pop     {r4, pc}
        .size   table_choice, . - table_choice
        .p2align 2
table:
        .word   case_a - table
        .word   case_b - table
        .word   case_c - table
