/* A JNI_OnLoad as large apps have it: a long row of checks that all leave
 * through one tail (log, return -1), behind a stack canary. */
typedef struct vm vm;
extern int get_env(vm *, void **, int);
extern void *find_class(void *, const char *);
extern void *new_ref(void *, void *);
extern int get_id(void *, void *, const char *, const char *);
extern int start(void *, char *);
extern void log_error(int, const char *, const char *);

static void *classes[14];
static int ids[14];

#define CLASS(i)                                                        \
    if (!(local = find_class(env, "com/example/Class" #i))) goto fail;  \
    if (!(classes[i] = new_ref(env, local))) goto fail;                 \
    if (!(ids[i] = get_id(env, local, "field" #i, "J"))) goto fail;

int JNI_OnLoad(vm *machine, void *reserved) {
    char buffer[64];
    void *env = 0, *local;
    (void)reserved;
    if (get_env(machine, &env, 0x10006)) goto fail;
    CLASS(0) CLASS(1) CLASS(2) CLASS(3) CLASS(4) CLASS(5) CLASS(6)
    CLASS(7) CLASS(8) CLASS(9) CLASS(10) CLASS(11) CLASS(12) CLASS(13)
    if (start(env, buffer)) goto fail;
    return 0x10006;
fail:
    log_error(6, "example", "JNI_OnLoad failed");
    return -1;
}

/* The same checks after a loop that may start in the middle. */
int register_all(vm *machine, int ready) {
    void *env = 0, *local;
    int tries = 0;
    if (ready) goto check;
retry:
    tries = get_env(machine, &env, tries);
check:
    log_error(4, "example", "checking");
    if (tries > 5) goto retry;
    CLASS(0) CLASS(1) CLASS(2) CLASS(3) CLASS(4) CLASS(5) CLASS(6)
    return 0x10006;
fail:
    log_error(6, "example", "register_all failed");
    return -1;
}
