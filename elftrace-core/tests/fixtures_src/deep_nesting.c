/* One function with 256 nested ifs, for tests/deadline_tests.rs: what the
 * in-house decompiler does with it must not grow faster than the code. */
extern int g(int);

#define OPEN(i) if (a[i] > b + (i)) { s += g(i);
#define CLOSE(i) s ^= a[(i) + 256]; } else s -= (i);
#define X4(M, i) M(i) M((i) + 1) M((i) + 2) M((i) + 3)
#define X16(M, i) X4(M, i) X4(M, (i) + 4) X4(M, (i) + 8) X4(M, (i) + 12)
#define X64(M, i) X16(M, i) X16(M, (i) + 16) X16(M, (i) + 32) X16(M, (i) + 48)
#define X256(M) X64(M, 0) X64(M, 64) X64(M, 128) X64(M, 192)

int nested(int *a, int b) {
    int s = 0;
    X256(OPEN)
    X256(CLOSE)
    return s;
}
