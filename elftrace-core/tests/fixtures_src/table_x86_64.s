        .text
        .globl  table_choice
        .type   table_choice, @function
table_choice:
        push    %rbx
        mov     %edi, %ebx
        xor     %edi, %edi
        jmp     dispatch
dispatch:
        lea     table(%rip), %rax
        movslq  (%rax,%rdi,4), %rcx
        add     %rax, %rcx
        jmp     *%rcx
case_a:
        add     $1, %ebx
        mov     $1, %edi
        jmp     dispatch
case_b:
        add     $10, %ebx
        mov     $2, %edi
        jmp     dispatch
case_c:
        mov     %ebx, %eax
        pop     %rbx
        ret
        .size   table_choice, . - table_choice
        .section .data.rel.ro,"aw",@progbits
        .p2align 2
table:
        .long   case_a - table
        .long   case_b - table
        .long   case_c - table
