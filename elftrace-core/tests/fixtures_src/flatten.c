/* Functions flattened by hand, the way control flow flattening leaves them: a
 * loop around a compare tree on a state value made of unrelated constants. The
 * state is volatile so that the compiler cannot see through it. Each has a
 * plain twin that says what it computes.
 *
 * flatten_<arch>_<level>.so, for tests/cff_tests.rs. */
#include <stdint.h>

extern void abort(void);

volatile uint32_t sink;

__attribute__((noinline)) void observe(uint32_t value) { sink += value; }

/* A loop with an if inside it. */
int flat_sum(int n) {
    volatile uint32_t state = 0x8a1f3c21u;
    int i = 0, total = 0;
    for (;;) {
        switch (state) {
        case 0x8a1f3c21u:
            i = 0;
            total = 1;
            state = 0x13d7a9e4u;
            break;
        case 0x13d7a9e4u:
            state = i < n ? 0x71b2c8d3u : 0xe4409a17u;
            break;
        case 0x71b2c8d3u:
            if (i & 1) {
                observe((uint32_t)i);
                state = 0x2c9e51b6u;
            } else {
                state = 0xb86d04f5u;
            }
            break;
        case 0x2c9e51b6u:
            total += i * 3;
            sink = (uint32_t)total;
            state = 0x46fa7e08u;
            break;
        case 0xb86d04f5u:
            total -= i;
            state = 0x46fa7e08u;
            break;
        case 0x46fa7e08u:
            i++;
            state = 0x13d7a9e4u;
            break;
        case 0xe4409a17u:
            observe((uint32_t)total);
            return total;
        }
    }
}

/* Branches only, one of them ending the process. */
int flat_grade(int score, int bonus) {
    volatile uint32_t state = 0x1b873593u;
    int grade = 0;
    for (;;) {
        switch (state) {
        case 0x1b873593u:
            state = score < 0 ? 0xcc9e2d51u : 0x85ebca6bu;
            break;
        case 0xcc9e2d51u:
            abort();
        case 0x85ebca6bu:
            score += bonus;
            state = score > 90 ? 0xc2b2ae35u : 0x27d4eb2fu;
            break;
        case 0xc2b2ae35u:
            grade = 1;
            observe(1u);
            state = 0x165667b1u;
            break;
        case 0x27d4eb2fu:
            state = score > 50 ? 0x9e3779b9u : 0x7f4a7c15u;
            break;
        case 0x9e3779b9u:
            grade = 2;
            observe(2u);
            state = 0x165667b1u;
            break;
        case 0x7f4a7c15u:
            grade = 3;
            observe(3u);
            state = 0x165667b1u;
            break;
        case 0x165667b1u:
            observe((uint32_t)score);
            return grade;
        }
    }
}

/* Not flattened: an interpreter, whose next case comes from its input. */
int interpret(const uint8_t *code, int length) {
    int acc = 0;
    for (int pc = 0; pc < length; pc++) {
        switch (code[pc]) {
        case 17:
            acc += 1;
            break;
        case 40:
            acc *= 3;
            break;
        case 91:
            acc -= 7;
            break;
        case 133:
            observe((uint32_t)acc);
            break;
        case 200:
            return acc;
        default:
            acc ^= 0x55;
            break;
        }
    }
    return acc;
}

/* Not flattened: an ordinary loop. */
int plain_sum(int n) {
    int total = 1;
    for (int i = 0; i < n; i++) {
        if (i & 1) {
            observe((uint32_t)i);
            total += i * 3;
        } else {
            total -= i;
        }
    }
    return total;
}
