/* Imported data versus imported code: `__progname` is an object the guest loads
 * through the GOT and dereferences, while `missing_import` is a function the
 * emulator cannot model and answers with 0. A `ret` stub in the object's slot
 * would hand the guest the opcode as a pointer. */
extern char *__progname;
extern int missing_import(void);
extern void *dlsym(void *, const char *);

int progname_first(void) {
    return __progname[0];
}

int progname_has_colon(void) {
    char *p = __progname;
    while (*p) {
        if (*p == ':') {
            return 1;
        }
        p++;
    }
    return 0;
}

int unmodelled_call(void) {
    return missing_import();
}

/* `ptrace` is never imported by this image, so `dlsym` has no symbol to hand
 * back: the null it used to return turns the first call through the pointer
 * into a jump to 0. */
int dlsym_unimported(void) {
    int (*fn)(void) = (int (*)(void))dlsym((void *)0, "ptrace");
    int (*again)(void) = (int (*)(void))dlsym((void *)0, "ptrace");
    if (!fn || fn != again) {
        return -1;
    }
    return fn();
}
