#include <stdint.h>
volatile uint32_t sink;
__attribute__((noinline)) void observe(uint32_t v) { sink += v; }

int flat_nested(int x) {
    volatile uint32_t o = 0x8a1f3c21u;
    volatile uint32_t i = 0x13d7a9e4u;
    int a = x;
    for (;;) {
        switch (o) {
        case 0x8a1f3c21u:
            for (;;) {
                switch (i) {
                case 0x13d7a9e4u: a += 1; i = 0x71b2c8d3u; break;
                case 0x71b2c8d3u: a += 2; i = 0xb86d04f5u; break;
                case 0xb86d04f5u: a ^= 5; i = 0x46fa7e08u; break;
                case 0x46fa7e08u: a -= 1; i = 0x2c9e51b6u; break;
                case 0x2c9e51b6u: observe((uint32_t)a); a += 7; i = 0x165667b1u; break;
                case 0x165667b1u:
                    if (a > 20) { i = 0x13d7a9e4u; }
                    else { o = 0xe4409a17u; goto inner_out; }
                    break;
                }
            }
        inner_out:
            break;
        case 0xe4409a17u:
            observe((uint32_t)a); a += 3; o = 0xc2b2ae35u; break;
        case 0xc2b2ae35u:
            a += 4; o = 0x9e3779b9u; break;
        case 0x9e3779b9u:
            return a;
        }
    }
}
