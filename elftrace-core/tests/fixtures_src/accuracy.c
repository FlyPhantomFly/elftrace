/* Small functions for the decompiler tests, built for every architecture at
 * -O0 and -O2 (accuracy_<arch>_<level>.so). Each one is there for the shape
 * named beside it. */
struct node {
    int id;
    int flags;
    double weight;
    struct node *next;
};

extern int external(int);
extern int other(int);

/* Loads below the pointer: a negative offset must stay negative. */
int negative_offsets(const int *p) { return p[-1] * 3 + p[-3]; }

/* An unsigned compare needs unsigned operands in C. */
int unsigned_compare(unsigned a, unsigned b) { return a < b ? 7 : 9; }

/* A call without arguments must not invent any. */
__attribute__((noinline)) int no_arguments(void) { return external(3) + 1; }
int calls_no_arguments(void) { return no_arguments() + 2; }

/* Quotient and remainder from one division. */
int divide(int a, int b, int *remainder) {
    *remainder = a % b;
    return a / b;
}

/* A parameter that is called. */
int apply_callback(int (*callback)(int, int), int a, int b) { return callback(a, b) + 1; }

/* Floating point, a loop and a pointer chase together. */
double traverse_linked_list(const struct node *at, int limit) {
    double sum = 0;
    while (at && limit-- > 0) {
        if (at->flags & 1) sum += at->weight;
        at = at->next;
    }
    return sum;
}

/* A switch that becomes a jump table at -O2. */
int dispatch(int which, int *out) {
    switch (which) {
    case 0: *out = external(which); return 10;
    case 1: *out = other(which) + external(3); return 20;
    case 2: *out ^= external(7); return 30;
    case 3: *out = other(9) * 5; return 40;
    case 4: *out += external(other(1)); return 50;
    default: return -1;
    }
}

int sum_bytes(const unsigned char *data, int length) {
    int sum = 0;
    for (int i = 0; i < length; i++) sum = (sum << 1) ^ data[i];
    return sum;
}

long long wide(long long a, int shift) { return (a << (shift & 31)) - a; }

/* A trap ends the function: nothing may follow it. */
int checked(int a) {
    if (a < 0) __builtin_trap();
    return a * 5;
}
