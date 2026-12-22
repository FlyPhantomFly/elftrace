/* Fixture for tests/switch_tests.rs and roundtrip_tests.rs: the ways the compiler
 * dispatches a dense switch. */
#include <stdint.h>
typedef int32_t i32;
#define F __attribute__((visibility("default"), noinline))

/* A dense range from 0. */
F int sw_dense(int a, int b) {
    switch (a) {
    case 0: return b + 11;
    case 1: return b * 3;
    case 2: return b - 7;
    case 3: return b ^ 0x55;
    case 4: return b << 2;
    case 5: return b | 0x70;
    case 6: return 77 - b;
    default: return -b;
    }
}

/* A range that starts high, with holes. */
F int sw_offset(int a, int b) {
    switch (a) {
    case 100: return b + 1;
    case 101: return b * 5;
    case 103: return b - 9;
    case 104: return b ^ 0x33;
    case 105: return b << 3;
    case 108: return b & 0x7f;
    case 109: return 1000 - b;
    default: return 5;
    }
}

/* Negative cases. */
F int sw_negative(int a, int b) {
    switch (a) {
    case -4: return b + 2;
    case -3: return b * 7;
    case -2: return b - 1;
    case -1: return b ^ 0x11;
    case 0: return b << 1;
    case 1: return b | 6;
    default: return b;
    }
}

/* Cases that share code and fall through. */
F int sw_shared(int a, int b) {
    int r = b;
    switch (a) {
    case 0:
    case 3: r += 10; break;
    case 1: r *= 2; /* fall through */
    case 2: r -= 3; break;
    case 4:
    case 6: r ^= 0x0f; break;
    case 5: r = r * r; break;
    case 7: r = ~r; break;
    default: r = 9; break;
    }
    return r + 1;
}

/* Inside a loop: a small interpreter, which finds the table once. */
F int sw_loop(int code, int n) {
    int acc = 1, i;
    for (i = 0; i < (n & 31); i++) {
        switch ((code >> i) & 15) {
        case 0: acc += 3; break;
        case 1: acc *= 5; break;
        case 2: acc -= 11; break;
        case 3: acc ^= 0x2a; break;
        case 4: acc <<= 1; break;
        case 5: acc = -acc; break;
        case 6: return acc;
        case 7: acc ^= acc >> 3; break;
        case 8: acc = acc * 7 - i; break;
        case 9: acc |= 0x100; break;
        default: acc++; break;
        }
    }
    return acc;
}

/* Every value has a case, so there is no bounds check. */
F int sw_masked(int a, int b) {
    switch (a & 7) {
    case 0: return b + 21;
    case 1: return b * 9;
    case 2: return b - 17;
    case 3: return b ^ 0x5a;
    case 4: return b << 4;
    case 5: return b >> 2;
    case 6: return 7 - b;
    default: return b & 0xf0f;
    }
}

/* One switch after another, and one inside another. */
F int sw_two(int a, int b) {
    int r = 3;
    switch (a) {
    case 0: r = b * 3; break;
    case 1: r = b + 40; break;
    case 2: r = b ^ 9; break;
    case 3: r = 60 - b; break;
    case 4:
        switch (b) {
        case 0: r = 4; break;
        case 1: r = a * 77; break;
        case 2: r = 19; break;
        case 3: r = -6; break;
        case 5: r = 1234; break;
        case 7: r = a ^ 0x77; break;
        default: r = b - a; break;
        }
        break;
    case 5: r = b & 0x3c; break;
    }
    switch (b) {
    case 0: return r + 1;
    case 1: return r * 13;
    case 2: return r - 5;
    case 3: return r ^ 0x66;
    case 4: return r | 0x81;
    case 5: return r << 2;
    default: return r;
    }
}

/* Far-apart targets, so byte offsets cannot reach. */
#define BIG(n) case n: { volatile int v[8]; v[0] = b; v[1] = v[0] * (n + 3); v[2] = v[1] ^ n; \
    v[3] = v[2] + v[0]; v[4] = v[3] * 3; v[5] = v[4] - n; v[6] = v[5] ^ v[1]; v[7] = v[6] + v[2]; \
    return v[7] + v[3]; }
F int sw_wide(int a, int b) {
    switch (a) {
        BIG(0) BIG(1) BIG(2) BIG(3) BIG(4) BIG(5) BIG(6) BIG(7) BIG(8) BIG(9)
        BIG(10) BIG(11) BIG(12) BIG(13) BIG(14) BIG(15) BIG(16) BIG(17) BIG(18) BIG(19)
        BIG(20) BIG(21) BIG(22) BIG(23) BIG(24) BIG(25) BIG(26) BIG(27) BIG(28) BIG(29)
    default: return b;
    }
}

/* The two top bits of a byte: at most four values, so nothing to check. */
F int sw_top(int a, int b) {
    unsigned char op = (unsigned char)a;
    int low = op & 0x3f;
    switch (op >> 6) {
    case 0: return b * 3 + low;
    case 1: return (b ^ 0x5a) - low;
    case 2: return (b << 2) | low;
    default: return low * 17 - b;
    }
}

/* Tables in cases of a table: on ARM they lie between the instructions. */
#define INNER(n, k) case n: \
    switch (b & 7) { \
    case 0: return x * k + 1; \
    case 1: return x ^ (k * 3); \
    case 2: return y - k * 7; \
    case 3: return (x | k) * 5; \
    case 4: return k - y; \
    case 6: return x & (y + k); \
    default: return y * k; \
    }
F int sw_nested(int a, int b) {
    int x = b ^ (a >> 3), y = a * 3 - (b >> 2);
    switch (a & 15) {
        INNER(0, 3) INNER(1, 1021) INNER(2, 77) INNER(3, 70001) INNER(4, 19) INNER(6, 333)
    default: return a - b;
    }
}

/* Pairs of values: the check is on half of the number. */
F int sw_half(int a, int b) {
    switch (a) {
    case 0: case 1: return b + 21;
    case 2: case 3: return b * 9;
    case 4: case 5: return b - 17;
    case 6: case 7: return b ^ 0x5a;
    case 8: case 9: return b << 4;
    case 10: return b >> 2;
    case 11: return 7 - b;
    default: return b & 0xf0f;
    }
}

/* The functions below are only read, not run: they use data and other functions. */
struct op {
    char name[2];
    unsigned char kind;
    const char *text;
};
static const struct op ops[] = {{"aa", 3, "x"}, {"bb", 0, "y"}, {"cc", 9, "z"}, {"dd", 1, "w"}};

/* The selector comes from a table of structures. */
F int read_kind(unsigned a, int b) {
    switch (ops[a].kind) {
    case 0: return b + 11;
    case 1: return b * 3;
    case 2: return b - 7;
    case 3: return b ^ 0x55;
    case 4: return b << 2;
    case 5: return b | 0x70;
    case 6: return 77 - b;
    case 7: return b * b;
    case 8: return b / 3;
    case 9: return b & 0x1234;
    case 10: return ~b;
    default: return -b;
    }
}

F int other(int a, int b) { return a * b + 1; }

/* Leaves with a jump in the middle; the code after it still has the frame. */
F int tail_frame(int a, int b) {
    volatile int kept = b * 5;
    if (__builtin_expect(a < 0, 1)) {
        return other(a, b);
    }
    kept = other(kept, a);
    return other(b, kept) + kept;
}
