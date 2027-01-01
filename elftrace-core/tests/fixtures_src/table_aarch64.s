        .text
        .globl  table_choice
        .type   table_choice, %function
        .p2align 2
table_choice:
        stp     x20, x19, [sp, #-16]!
        mov     w20, w0
        mov     w7, #0
        b       dispatch
dispatch:
        adr     x9, table
        ldr     x10, [x9, x7, lsl #3]
        br      x10
case_a:
        add     w20, w20, #1
        mov     w7, #1
        b       dispatch
case_b:
        add     w20, w20, #10
        mov     w7, #2
        b       dispatch
case_c:
        mov     w0, w20
        ldp     x20, x19, [sp], #16
        ret
        .size   table_choice, . - table_choice
        .section .data.rel.ro,"aw"
        .p2align 3
        .globl table
        .hidden table
table:
        .xword  case_a
        .xword  case_b
        .xword  case_c
