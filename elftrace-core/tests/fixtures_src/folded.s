// A flattened function, written by hand, with one of its steps folded into the
// dispatcher, as optimizing compilers do with very small steps. A jump that goes
// past the dispatcher on the way through that step loses its work.
//
//   int folded_step(int x) {
//       int v;
//       if (x & 1) v = x ^ 6;              // case b, then the end
//       else { v = x + 1; v = x + 100; }   // case a, the folded step, the end
//       return v;
//   }
        .text
        .globl  folded_step
        .type   folded_step, %function
        .p2align 2
folded_step:
        stp     x20, x19, [sp, #-16]!
        add     w6, w0, #100            // what the folded step makes of x
        mov     w20, w0
        mov     w10, #0x1111
        movk    w10, #0x5a2d, lsl #16   // a
        mov     w11, #0x2222
        movk    w11, #0x6b3e, lsl #16   // b
        mov     w12, #0x3333
        movk    w12, #0x7c4f, lsl #16   // the folded step
        mov     w13, #0x4444
        movk    w13, #0x1d5a, lsl #16   // the end
        tst     w0, #1
        csel    w7, w10, w11, eq
        b       dispatch
dispatch:
        mov     w0, w20
        mov     w19, w7
        cmp     w19, w10
        b.eq    case_a
        cmp     w19, w11
        b.eq    case_b
        cmp     w19, w12
        mov     w7, w13
        mov     w20, w6
        b.eq    dispatch
        cmp     w19, w13
        mov     w7, w19
        mov     w20, w0
        b.ne    dispatch
        b       case_end
case_a:
        add     w0, w0, #1
        mov     w7, w12
        mov     w20, w0
        b       dispatch
case_b:
        eor     w0, w0, #6
        mov     w7, w13
        mov     w20, w0
        b       dispatch
case_end:
        ldp     x20, x19, [sp], #16
        ret
        .size   folded_step, . - folded_step

// The same shape, with `total = v` sunk into the loop header, as compilers do
// with a store that every step makes. The dispatcher is the only writer.
//
//   static int total;
//   int folded_store(int x) {
//       int v = x;          total = v;
//       if (x & 1) v ^= 6;  else v += 100;
//       total = v;
//       return v;
//   }
        .globl  folded_store
        .type   folded_store, %function
        .p2align 2
folded_store:
        stp     x20, x19, [sp, #-16]!
        adrp    x19, total
        add     x19, x19, :lo12:total
        mov     w20, w0
        mov     w10, #0x1111
        movk    w10, #0x5a2d, lsl #16   // a
        mov     w11, #0x2222
        movk    w11, #0x6b3e, lsl #16   // b
        mov     w13, #0x4444
        movk    w13, #0x1d5a, lsl #16   // the end
        tst     w0, #1
        csel    w7, w10, w11, eq
        b       store_dispatch
store_dispatch:
        str     w20, [x19]
        cmp     w7, w10
        b.eq    store_a
        cmp     w7, w11
        b.eq    store_b
        cmp     w7, w13
        b.eq    store_end
        b       store_dispatch
store_a:
        add     w20, w20, #100
        mov     w7, w13
        b       store_dispatch
store_b:
        eor     w20, w20, #6
        mov     w7, w13
        b       store_dispatch
store_end:
        mov     w0, w20
        ldp     x20, x19, [sp], #16
        ret
        .size   folded_store, . - folded_store

        .text
// The state one block goes on to is chosen at the start, by whether x is zero,
// and only read back two blocks later. Walked one way, that block looks as if
// it had a single way on.
//
//   int saved_choice(int x) {
//       int v = x + 1;
//       if (x == 0) v += 10;
//       return v + 100;
//   }
        .globl  saved_choice
        .type   saved_choice, %function
        .p2align 2
saved_choice:
        sub     sp, sp, #32
        stp     x20, x19, [sp, #16]
        mov     w9, #0x5555
        movk    w9, #0x2b81, lsl #16    // on the way
        mov     w10, #0x1111
        movk    w10, #0x5a2d, lsl #16   // add one, then the saved choice
        mov     w11, #0x2222
        movk    w11, #0x6b3e, lsl #16   // add ten
        mov     w12, #0x3333
        movk    w12, #0x7c4f, lsl #16   // add a hundred
        mov     w13, #0x4444
        movk    w13, #0x1d5a, lsl #16   // the end
        cmp     w0, #0
        csel    w8, w11, w12, eq
        str     w8, [sp, #8]
        mov     w20, w0
        mov     w7, w9
        b       saved_dispatch
saved_dispatch:
        cmp     w7, w9
        b.eq    saved_way
        cmp     w7, w10
        b.eq    saved_one
        cmp     w7, w11
        b.eq    saved_ten
        cmp     w7, w12
        b.eq    saved_hundred
        cmp     w7, w13
        b.eq    saved_end
        b       saved_dispatch
saved_way:
        mov     w7, w10
        b       saved_dispatch
saved_one:
        add     w20, w20, #1
        ldr     w7, [sp, #8]
        b       saved_dispatch
saved_ten:
        add     w20, w20, #10
        mov     w7, w12
        b       saved_dispatch
saved_hundred:
        add     w20, w20, #100
        mov     w7, w13
        b       saved_dispatch
saved_end:
        mov     w0, w20
        ldp     x20, x19, [sp, #16]
        add     sp, sp, #32
        ret
        .size   saved_choice, . - saved_choice

// The dispatcher swaps one state for a value chosen at the start, by whether x
// is zero. The block that sets that state leaves with one state only, and the
// second time round the dispatcher it is one of two.
//
//   int picked_step(int x) {
//       int v = x + 1;
//       if (x == 0) v += 10;
//       return v + 100;
//   }
        .globl  picked_step
        .type   picked_step, %function
        .p2align 2
picked_step:
        stp     x20, x19, [sp, #-16]!
        mov     w9, #0x5555
        movk    w9, #0x2b81, lsl #16    // on the way
        mov     w10, #0x1111
        movk    w10, #0x5a2d, lsl #16   // add one
        mov     w11, #0x2222
        movk    w11, #0x6b3e, lsl #16   // add ten
        mov     w12, #0x3333
        movk    w12, #0x7c4f, lsl #16   // add a hundred
        mov     w13, #0x4444
        movk    w13, #0x1d5a, lsl #16   // the end
        mov     w14, #0x6666
        movk    w14, #0x3e92, lsl #16   // whichever was picked
        cmp     w0, #0
        csel    w6, w11, w12, eq
        mov     w20, w0
        mov     w7, w9
        b       picked_dispatch
picked_dispatch:
        mov     w19, w7
        cmp     w19, w9
        b.eq    picked_way
        cmp     w19, w10
        b.eq    picked_one
        cmp     w19, w14
        mov     w7, w6
        b.eq    picked_dispatch
        cmp     w19, w11
        mov     w7, w19
        b.eq    picked_ten
        cmp     w19, w12
        b.eq    picked_hundred
        cmp     w19, w13
        b.eq    picked_end
        b       picked_dispatch
picked_way:
        mov     w7, w10
        b       picked_dispatch
picked_one:
        add     w20, w20, #1
        mov     w7, w14
        b       picked_dispatch
picked_ten:
        add     w20, w20, #10
        mov     w7, w12
        b       picked_dispatch
picked_hundred:
        add     w20, w20, #100
        mov     w7, w13
        b       picked_dispatch
picked_end:
        mov     w0, w20
        ldp     x20, x19, [sp], #16
        ret
        .size   picked_step, . - picked_step

// A block with two ways of its own, and a dispatcher that swaps one of the
// states it sets for a value chosen at the start. Neither choice says anything
// about the other.
//
//   int crossed_choice(int x) {
//       if (!(x & 1)) return x + 1000 + 10;
//       return x + (x == 77 ? 10 : 100);
//   }
        .globl  crossed_choice
        .type   crossed_choice, %function
        .p2align 2
crossed_choice:
        sub     sp, sp, #32
        stp     x20, x19, [sp, #16]
        mov     w9, #0x5555
        movk    w9, #0x2b81, lsl #16    // on the way
        mov     w10, #0x1111
        movk    w10, #0x5a2d, lsl #16   // add ten
        mov     w11, #0x2222
        movk    w11, #0x6b3e, lsl #16   // add a thousand
        mov     w12, #0x3333
        movk    w12, #0x7c4f, lsl #16   // add a hundred
        mov     w13, #0x4444
        movk    w13, #0x1d5a, lsl #16   // the end
        mov     w14, #0x6666
        movk    w14, #0x3e92, lsl #16   // whichever was saved
        mov     w15, #0x7777
        movk    w15, #0x4fa1, lsl #16   // odd or even
        cmp     w0, #77
        csel    w8, w10, w12, eq
        str     w8, [sp, #8]
        mov     w20, w0
        mov     w7, w9
        b       crossed_dispatch
crossed_dispatch:
        mov     w19, w7
        cmp     w19, w9
        b.eq    crossed_way
        cmp     w19, w15
        b.eq    crossed_parity
        cmp     w19, w10
        b.eq    crossed_ten
        cmp     w19, w11
        b.eq    crossed_thousand
        cmp     w19, w12
        b.eq    crossed_hundred
        cmp     w19, w13
        b.eq    crossed_end
        cmp     w19, w14
        ldr     w7, [sp, #8]
        b.eq    crossed_dispatch
        b       crossed_dispatch
crossed_way:
        mov     w7, w15
        b       crossed_dispatch
crossed_parity:
        tst     w20, #1
        csel    w7, w14, w11, ne
        b       crossed_dispatch
crossed_ten:
        add     w20, w20, #10
        mov     w7, w13
        b       crossed_dispatch
crossed_hundred:
        add     w20, w20, #100
        mov     w7, w13
        b       crossed_dispatch
crossed_thousand:
        add     w20, w20, #1000
        mov     w7, w10
        b       crossed_dispatch
crossed_end:
        mov     w0, w20
        ldp     x20, x19, [sp, #16]
        add     sp, sp, #32
        ret
        .size   crossed_choice, . - crossed_choice

        .data
        .p2align 2
        .type   total, %object
total:
        .word   0
        .size   total, 4

// A step that moves a pointer on as it reads through it, and a dispatcher that
// takes the moved pointer over, as in a `strlen` loop. The write to x26 shows
// only in the addressing mode.
//
//   int folded_length(int x) {
//       const char *p = "ELFTrace";
//       while (*p++) ;
//       return x + (p - "ELFTrace") + 1000;
//   }
        .text
        .globl  folded_length
        .type   folded_length, %function
        .p2align 2
folded_length:
        sub     sp, sp, #16
        stp     x20, x19, [sp]
        adr     x8, word
        mov     w20, w0
        mov     w10, #0x1111
        movk    w10, #0x5a2d, lsl #16   // look at a byte
        mov     w11, #0x2222
        movk    w11, #0x6b3e, lsl #16   // add
        mov     w12, #0x3333
        movk    w12, #0x7c4f, lsl #16   // go on: the folded step
        mov     w13, #0x4444
        movk    w13, #0x1d5a, lsl #16   // the end
        mov     w7, w10
        b       length_dispatch
length_dispatch:
        mov     x25, x8
        cmp     w7, w10
        b.eq    length_look
        cmp     w7, w11
        b.eq    length_add
        cmp     w7, w13
        b.eq    length_end
        cmp     w7, w12
        mov     x8, x26
        mov     w7, w10
        b.eq    length_dispatch
        b       length_dispatch
length_look:
        mov     x26, x25
        ldrb    w9, [x26], #1
        cmp     w9, #0
        mov     x8, x25
        csel    w7, w11, w12, eq
        b       length_dispatch
length_add:
        adr     x9, word
        sub     w9, w26, w9             // how far the pointer got
        add     w20, w20, w9
        add     w20, w20, #1000
        mov     x8, x25
        mov     w7, w13
        b       length_dispatch
length_end:
        mov     w0, w20
        ldp     x20, x19, [sp]
        add     sp, sp, #16
        ret
        .size   folded_length, . - folded_length

        .type   word, %object
word:
        .asciz  "ELFTrace"
        .size   word, . - word
