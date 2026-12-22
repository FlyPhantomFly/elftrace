/* One control-flow shape per function, AArch64 at -O2, for the structurer. */
extern int step(int);
extern void note(int);

int f_if(int a) {
    int r = a;
    if (a > 3) r = step(a);
    return r + 1;
}

int f_ifelse(int a) {
    int r;
    if (a > 3) r = step(a) + 2;
    else r = step(a + 9) * 3;
    note(r);
    return r;
}

int f_while(int a) {
    while (a > 0) a = step(a);
    return a;
}

int f_dowhile(int a) {
    do a = step(a); while (a > 10);
    return a;
}

int f_for(const int *p, int n) {
    int sum = 0;
    for (int i = 0; i < n; i++) sum += step(p[i]);
    return sum;
}

int f_break(int a) {
    while (a > 0) {
        a = step(a);
        if (a == 42) break;
        note(a);
    }
    return a;
}

int f_continue(int a) {
    while (a > 0) {
        a = step(a);
        if (a & 1) continue;
        note(a);
    }
    return a;
}

/* Two ways into one loop, which no while can express. */
int f_irreducible(int a, int b) {
    if (b) goto middle;
top:
    a = step(a);
middle:
    note(a);
    if (a > 5) goto top;
    return a;
}

/* A computed goto: the targets are not a table the decompiler knows. */
int f_indirect(int a, void *const *targets) {
    static void *const labels[] = {&&one, &&two, &&three};
    if (!targets) targets = labels;
    goto *targets[a];
one:
    return step(1);
two:
    return step(2) + 4;
three:
    return step(3) * 5;
}
