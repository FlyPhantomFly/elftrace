/* Fixture for tests/emulator_tests.rs, built by build-natives.sh: a pointer
 * into the middle of an exported table (a symbol relocation with an addend) and
 * a function that never returns. */
int table[4] = {11, 22, 33, 44};
int *third = &table[2];

int read_third(void) { return *third; }

void spin(void) {
    for (;;)
        __asm__ volatile("");
}
