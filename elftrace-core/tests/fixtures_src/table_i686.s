        .text
        .globl  table_choice
        .type   table_choice, @function
table_choice:
        push    %esi
        push    %ebx
        mov     12(%esp), %ebx
        xor     %ecx, %ecx
        jmp     dispatch
dispatch:
        call    1f
1:      pop     %esi
        add     $(table - 1b), %esi
        mov     (%esi,%ecx,4), %eax
        add     %esi, %eax
        jmp     *%eax
case_a:
        add     $1, %ebx
        mov     $1, %ecx
        jmp     dispatch
case_b:
        add     $10, %ebx
        mov     $2, %ecx
        jmp     dispatch
case_c:
        mov     %ebx, %eax
        pop     %ebx
        pop     %esi
        ret
        .size   table_choice, . - table_choice
        .p2align 2
table:
        .long   case_a - table
        .long   case_b - table
        .long   case_c - table
