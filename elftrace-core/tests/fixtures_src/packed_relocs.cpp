// The same library linked with each form of the loader's pointer list, for
// tests/packed_relocation_tests.rs (built by build-packed-relocs.sh): vtables
// with RTTI, a RegisterNatives table, a string table, and a function whose
// result depends on all of them being filled in.

#define EXPORT extern "C" __attribute__((visibility("default")))

struct Shape {
    constexpr Shape(int n) : n(n) {}
    virtual int area(int k) { return n + k; }
    int n;
};
struct Square : Shape {
    constexpr Square(int n) : Shape(n) {}
    int area(int k) override { return n * n * k; }
};

static Shape plain(5);
static Square square(6);
static Shape *volatile shapes[] = {&plain, &square};

static int decode_key(void *, void *, int index) { return index * 3 + 1; }
static int open_store(void *, void *) { return 0x1234; }

struct NativeMethod {
    const char *name;
    const char *signature;
    void *function;
};
EXPORT const NativeMethod methods[] = {
    {"decodeKey", "(I)I", (void *)decode_key},
    {"openStore", "()I", (void *)open_store},
};
EXPORT const char *const words[] = {"alpha one", "bravo two", "charlie three"};

EXPORT int measure(int k) {
    int index = k & 1;
    return shapes[0]->area(k) + shapes[1]->area(k) + words[index + 1][0];
}
