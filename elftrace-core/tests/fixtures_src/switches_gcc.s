@ Dispatches older GCC versions write for A32, for tests/switch_tests.rs.
    .syntax unified
    .arch armv7-a
    .text
    .arm

@ switch (a) { case 0..3 } through a table of addresses. Linked at a fixed
@ address, so the entries are what the loader sees.
    .globl gcc_addresses
    .type gcc_addresses, %function
gcc_addresses:
    cmp r0, #3
    ldrls pc, [pc, r0, lsl #2]
    b .Ldefault
    .word .Lcase0
    .word .Lcase1
    .word .Lcase2
    .word .Lcase1
.Lcase0:
    add r0, r1, #10
    bx lr
.Lcase1:
    eor r0, r1, #3
    bx lr
.Lcase2:
    rsb r0, r1, #0
    bx lr
.Ldefault:
    mov r0, #99
    bx lr
    .size gcc_addresses, .-gcc_addresses

@ The same through a row of branches: no table at all.
    .globl gcc_branches
    .type gcc_branches, %function
gcc_branches:
    sub r0, r0, #20
    cmp r0, #2
    addls pc, pc, r0, lsl #2
    b .Lbdefault
    b .Lbcase0
    b .Lbcase1
    b .Lbcase2
.Lbcase0:
    add r0, r1, #5
    bx lr
.Lbcase1:
    lsl r0, r1, #2
    bx lr
.Lbcase2:
    mvn r0, r1
    bx lr
.Lbdefault:
    mov r0, #98
    bx lr
    .size gcc_branches, .-gcc_branches

@ Compared with the wrong register: nothing bounds the jump.
    .globl unbounded
    .type unbounded, %function
unbounded:
    cmp r1, #3
    bhi .Lnothing
    add r2, pc, #4
    ldr r0, [r2, r0, lsl #2]
    add pc, r2, r0
    .word .Lnothing - .Ltable
    .word .Lnothing - .Ltable
    .set .Ltable, . - 8
.Lnothing:
    bx lr
    .size unbounded, .-unbounded
