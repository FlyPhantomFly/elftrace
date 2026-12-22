/* A RegisterNatives table as real libraries carry it: position-independent,
   so the 64-bit slots are zero in the file and only the relocations say what
   they hold, and not at the start of its section. */

typedef struct {
    const char *name;
    const char *signature;
    void *function;
} native_method;

static int decode_key(void *env, void *self, int index) { return index * 3 + 1; }
static long open_store(void *env, void *self) { return 0x1234; }
__attribute__((visibility("default"))) int
Java_com_example_my_1app_Native_check(void *env, void *self) { return 7; }

/* Not a method: the signature is not one. */
static int decoy(void) { return 9; }

__attribute__((visibility("default"))) const char *const before_table = "one pointer";
__attribute__((visibility("default"))) const native_method methods[] = {
    {"decodeKey", "(I)I", (void *)decode_key},
    {"openStore", "()J", (void *)open_store},
    {"check", "()I", (void *)Java_com_example_my_1app_Native_check},
    {"decoy", "(not a signature)", (void *)decoy},
};
