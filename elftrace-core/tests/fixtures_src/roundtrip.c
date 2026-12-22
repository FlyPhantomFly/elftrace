/* Leaf functions of two int64_t arguments; see tests/roundtrip_tests.rs. */
#include <stdint.h>
typedef int64_t i64; typedef uint64_t u64; typedef int32_t i32; typedef uint32_t u32;
#define F __attribute__((noinline, visibility("default")))
F i64 rt_add_shift(i64 a, i64 b) { return a + (b << 3); }
F i64 rt_sub_shift(i64 a, i64 b) { return a - (b >> 2); }
F i64 rt_and_shift(i64 a, i64 b) { return a & (b << 5); }
F i64 rt_add_big(i64 a, i64 b) { return a + 0x5000 + b; }
F i64 rt_index32(i64 a, i64 b) { return a + (i64)(i32)b * 4; }
F i64 rt_lt_s32(i64 a, i64 b) { return (i32)a < (i32)b; }
F i64 rt_lt_zero32(i64 a, i64 b) { return (i32)a < 0 ? b : 1; }
F i64 rt_lt_u32(i64 a, i64 b) { return (u32)a < (u32)b; }
F i64 rt_lt_s64(i64 a, i64 b) { return a < b; }
F i64 rt_ge_u64(i64 a, i64 b) { return (u64)a >= (u64)b; }
F i64 rt_max(i64 a, i64 b) { return a > b ? a : b; }
F i64 rt_min32(i64 a, i64 b) { i32 x = (i32)a, y = (i32)b; return x < y ? x : y; }
F i64 rt_abs(i64 a, i64 b) { return (a < 0 ? -a : a) + b; }
F i64 rt_sign_diff(i64 a, i64 b) { return a - b < 0 ? 7 : 9; }
F i64 rt_mask_zero(i64 a, i64 b) { i64 m = a & b; return m ? m : 5; }
F i64 rt_and_flags(i64 a, i64 b) { i64 m = a & 0xff; if (m == 0) return b; return m + b; }
F i64 rt_count_down(i64 a, i64 b) { i64 n = (a & 15) + 1, s = b; do { s = s * 3 + n; __asm__("" : "+r"(s)); } while (--n); return s; }
F i64 rt_count_up(i64 a, i64 b) { i64 s = b; for (i64 i = 0; i < (a & 15); i++) { s ^= i + s * 5; __asm__("" : "+r"(s)); } return s; }
F i64 rt_const64(i64 a, i64 b) { return (a ^ 0x123456789abcdef0LL) + b; }
F i64 rt_const_neg(i64 a, i64 b) { return (a ^ (i64)0xffffffff1234ffffULL) - b; }
F i64 rt_sext8(i64 a, i64 b) { return (i64)(int8_t)a + b; }
F i64 rt_sext16(i64 a, i64 b) { return (i64)(int16_t)a - b; }
F i64 rt_zext8(i64 a, i64 b) { return (i64)(uint8_t)a * b; }
F i64 rt_field(i64 a, i64 b) { return ((a >> 7) & 0x1f) + b; }
F i64 rt_sfield(i64 a, i64 b) { return ((i64)((u64)a << 40) >> 52) + b; }
F i64 rt_rot(i64 a, i64 b) { return (i64)(((u64)a >> 13) | ((u64)a << 51)) + b; }
F i64 rt_not(i64 a, i64 b) { return ~a | b; }
F i64 rt_bic(i64 a, i64 b) { return a & ~b; }
F i64 rt_shr_s32(i64 a, i64 b) { return ((i32)a >> 3) + (i32)b; }
F i64 rt_shr_u32(i64 a, i64 b) { return ((u32)a >> 3) + (u32)b; }
F i64 rt_mul_sub(i64 a, i64 b) { return a - b * 7; }
F i64 rt_mod(i64 a, i64 b) { i64 d = (b & 0xff) + 1; return a % d; }
F i64 rt_udiv(i64 a, i64 b) { u64 d = (b & 0xff) + 1; return (u64)a / d; }
F i64 rt_and_or(i64 a, i64 b) { return (a > 3 && b < 9) ? 11 : 22; }
F i64 rt_range(i64 a, i64 b) { return (a >= 10 && a <= 20) ? b : 0; }
F i64 rt_nested(i64 a, i64 b) { if (a > b) { if (a > 100) return 1; return 2; } if (b == 5) return 3; return a - b; }
F i64 rt_switch(i64 a, i64 b) { switch (a & 7) { case 0: return b + 1; case 1: return b * 3; case 2: return b - 7; case 3: return b ^ 0x55; case 4: return b << 2; case 5: return 77; default: return -b; } }
F i64 rt_neg32(i64 a, i64 b) { return -(i32)a + b; }
F i64 rt_tern_chain(i64 a, i64 b) { return a < 0 ? -1 : a == 0 ? 0 : b; }
F i64 rt_bit_test(i64 a, i64 b) { if (a & 0x400) return b; return a; }
F i64 rt_mulhi32(i64 a, i64 b) { return (i64)(i32)a * (i32)b; }
F i64 rt_high_bit(i64 a, i64 b) { return a < 0 ? b : a; }
F i64 rt_mem(i64 a, i64 b) { volatile i64 v[9]; v[5] = a; v[1] = b; return v[5] - v[1]; }
F i64 rt_bytes(i64 a, i64 b) { volatile uint8_t v[8]; v[3] = (uint8_t)a; v[4] = (uint8_t)b; return (int8_t)v[3] + v[4]; }
struct S { i64 f[8]; };
F i64 rt_field28(const struct S *s, i64 b) { return s->f[5] + b; }
F i64 rt_field28_branch(const struct S *s, i64 b) { if (b < 0) return 1; return s->f[5] ^ b; }
F i64 rt_two_fields(struct S *s, i64 b) { s->f[2] = b; s->f[3] = b + 1; return s->f[2] + s->f[3] + s->f[5]; }
F i64 rt_div32(i64 a, i64 b) { i32 d = (i32)b; if (d == 0 || d == -1) return 0; return (i32)a / d; }
F i64 rt_mod32(i64 a, i64 b) { i32 d = (i32)b; if (d == 0 || d == -1) return 0; return (i32)a % d; }
F i64 rt_udiv32(i64 a, i64 b) { u32 d = (u32)b | 1; return (u32)a / d; }
F i64 rt_load_s8(const struct S *s, i64 b) { return ((const int8_t *)s)[b & 63]; }
F i64 rt_load_s16(const struct S *s, i64 b) { return ((const int16_t *)s)[b & 31]; }
F i64 rt_load_s32(const struct S *s, i64 b) { return ((const i32 *)s)[b & 15]; }
F i64 rt_load_u32(const struct S *s, i64 b) { return ((const u32 *)s)[b & 15] >> 3; }
F i64 rt_load_cmp32(const struct S *s, i64 b) { return ((const i32 *)s)[3] < (i32)b; }
F i64 rt_load_byte_zero(const struct S *s, i64 b) { return ((const uint8_t *)s)[9] == 0 ? b : 4; }
F i64 rt_load_index(const struct S *s, i64 b) { return s->f[b & 7]; }
F i64 rt_load_walk(const struct S *s, i64 b) { const i64 *p = s->f; i64 t = b; for (int i = 0; i < 8; i++) { t = t * 3 ^ *p++; __asm__("" : "+r"(p)); } return t; }
F i64 rt_load_walk_back(const struct S *s, i64 b) { const i64 *p = s->f + 7; i64 t = b; for (int i = 0; i < 8; i++) { t = t * 3 + *p--; __asm__("" : "+r"(p)); } return t; }
F i64 rt_load_store8(struct S *s, i64 b) { uint8_t *p = (uint8_t *)s; p[5] = (uint8_t)b; p[b & 31] ^= 0x5a; return p[0] + p[5]; }
F i64 rt_load_store_rmw(struct S *s, i64 b) { s->f[1] += b; s->f[2] &= b; s->f[3]--; ((i32 *)s)[9] <<= 3; return s->f[1]; }
F i64 rt_load_pair(const struct S *s, i64 b) { return s->f[0] - s->f[1] * 5 + b; }
F i64 rt_and_or3(i64 a, i64 b) { return (a > 3 && b < 9 && a + b != 12) || b == 77 ? a : b; }
F i64 rt_or_chain(i64 a, i64 b) { return a == 1 || a == 7 || b == 20 ? 5 : 6; }
F i64 rt_unsigned_range(i64 a, i64 b) { return (u64)(a - 5) < 16 ? b : ~b; }
F i64 rt_char_class(i64 a, i64 b) { u32 c = (u32)a & 0xff; return (c - '0' < 10u || (c | 32) - 'a' < 26u) ? b : -1; }
F i64 rt_saturate(i64 a, i64 b) { i32 v = (i32)a + ((i32)b >> 4); if (v < 0) v = 0; if (v > 255) v = 255; return v; }
F i64 rt_hash(i64 a, i64 b) { u32 h = 2166136261u; for (int i = 0; i < 4; i++) { h = (h ^ ((u32)a & 0xff)) * 16777619u; a >>= 8; __asm__("" : "+r"(h)); } return h + (u32)b; }
F i64 rt_gcd(i64 a, i64 b) { u32 x = (u32)a & 0xffff, y = (u32)b & 0xffff; while (y) { u32 t = x % y; x = y; y = t; } return x; }
F i64 rt_popcount(i64 a, i64 b) { u64 x = (u64)a; int n = 0; while (x) { x &= x - 1; n++; __asm__("" : "+r"(n)); } return n + b; }
F i64 rt_clobber_cmp(i64 a, i64 b) { i64 r = a > b ? 3 : 4; a = b * 2; return a + r * (b < 0 ? 5 : 1); }
F i64 rt_reverse_sub(i64 a, i64 b) { return 100 - a - b; }
F i64 rt_not32(i64 a, i64 b) { return (u32)~(u32)a + (u32)b; }
F i64 rt_field_insert(i64 a, i64 b) { return (a & ~0xff00LL) | ((b & 0xff) << 8); }
F i64 rt_min_u(i64 a, i64 b) { return (u64)a < (u64)b ? a : b; }
F i64 rt_clamp_abs32(i64 a, i64 b) { i32 v = (i32)a; if (v < 0) v = -v; return v > (i32)b ? (i32)b : v; }
/* Too many live values for the registers: saved registers and a stack frame. */
F i64 rt_pressure(i64 a, i64 b) {
    i64 v[14];
    for (int i = 0; i < 14; i++) v[i] = (a ^ i) * (b + i);
    __asm__("" : : "r"(v) : "memory");
    i64 c = v[0] + v[7], d = v[1] ^ v[8], e = v[2] - v[9], f = v[3] | v[10], g = v[4] & v[11],
        h = v[5] + b, k = v[6] * 3, m = a - v[12], n = v[13];
    for (int i = 0; i < 3; i++) {
        c += d; d ^= e; e -= f; f += g; g ^= h; h += k; k -= m; m ^= n; n += c;
        __asm__("" : "+r"(c));
    }
    return c ^ (d + e) ^ (f - g) ^ (h + k * 5) ^ (m - n) ^ a ^ b;
}
F i64 rt_array(i64 a, i64 b) {
    volatile i64 v[4] = {a, b, a + b, a - b};
    return v[b & 3] * 2 + v[a & 3];
}
