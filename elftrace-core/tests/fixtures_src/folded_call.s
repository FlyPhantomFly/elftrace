// A flattened function whose dispatcher also puts a value in x8 on the way,
// and whose case calls a known function. AArch64 passes no argument in x8, so
// looking into the callee shows that the value is dead there.
//
//   static int helper(int x) { return x + 1; }
//   int folded_call(int x) {
//       if (x & 1) return helper(x);
//       return x + 10;
//   }
        .text
        .globl  helper
        .type   helper, %function
        .p2align 2
helper:
        add     w0, w0, #1
        ret
        .size   helper, . - helper

        .globl  folded_call
        .type   folded_call, %function
        .p2align 2
folded_call:
        stp     x20, x19, [sp, #-16]!
        mov     w20, w0
        mov     w21, #0x1111
        movk    w21, #0x5a2d, lsl #16   // case a
        mov     w22, #0x2222
        movk    w22, #0x6b3e, lsl #16   // case b
        mov     w24, #0x4444
        movk    w24, #0x1d5a, lsl #16   // the end
        tst     w0, #1
        csel    w7, w21, w22, ne
        b       dispatch
dispatch:
        mov     x8, x20                 // a value the dispatcher moves
        cmp     w7, w21
        b.eq    case_a
        cmp     w7, w22
        b.eq    case_b
        cmp     w7, w24
        b.eq    case_end
        b       dispatch
case_a:
        mov     w0, w20
        bl      helper
        mov     w7, w24
        b       dispatch
case_b:
        add     w0, w20, #10
        mov     w7, w24
        b       dispatch
case_end:
        ldp     x20, x19, [sp], #16
        ret
        .size   folded_call, . - folded_call
