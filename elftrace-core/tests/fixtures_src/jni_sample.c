/* Guest-side JNI entry points for the emulator's dispatch tables, written the
   way real code is: a `JavaVM*`/`JNIEnv*` points at a handle whose first word
   points at the interface table, and the table holds function pointers. No libc
   and no includes, so the fixture builds for every guest with plain gcc. */

typedef int jint;
typedef void *jptr;

/* JNIInvokeInterface_ GetEnv is slot 6; JNINativeInterface_ GetVersion is slot
   4, FindClass slot 6, GetJavaVM slot 219. */
static jptr entry(jptr handle, int index) {
    return ((jptr *) *(jptr **) handle)[index];
}

/* Returns the JNI version both ways round: GetEnv(vm) -> env, GetVersion(env),
   and GetJavaVM(env) must give back the same vm. */
jint JNI_OnLoad(jptr vm, jptr reserved) {
    jint (*get_env)(jptr, jptr *, jint);
    jint (*get_version)(jptr);
    jint (*get_vm)(jptr, jptr *);
    jptr env = 0;
    jptr back = 0;

    (void)reserved;
    get_env = (jint (*)(jptr, jptr *, jint))entry(vm, 6);
    if (get_env(vm, &env, 0x00010006) != 0 || env == 0) return -1;
    get_version = (jint (*)(jptr))entry(env, 4);
    get_vm = (jint (*)(jptr, jptr *))entry(env, 219);
    if (get_vm(env, &back) != 0) return -2;
    if (back != vm) return -3;
    return get_version(env);
}

/* A Java_* native, so the emulator hands it the JNIEnv in the first argument.
   FindClass now succeeds: the host hands out a class handle. */
jint Java_elftrace_probe_findClass(jptr env, jptr self) {
    jptr (*find_class)(jptr, const char *);
    jptr cls;

    (void)self;
    find_class = (jptr (*)(jptr, const char *))entry(env, 6);
    cls = find_class(env, "java/lang/Object");
    return cls ? 1 : 0;
}

/* Method and field lookups plus RegisterNatives: handles, not objects, so
   none of this needs a live JVM. */
jint Java_elftrace_probe_members(jptr env, jptr self) {
    jptr (*find_class)(jptr, const char *);
    jptr (*get_method)(jptr, jptr, const char *, const char *);
    jptr (*get_field)(jptr, jptr, const char *, const char *);
    jint (*register_natives)(jptr, jptr, const void *, jint);
    static const struct {
        const char *name;
        const char *sig;
        void *fn;
    } natives[1] __asm__("natives.0") = {{"probe", "()V", 0}};
    jptr cls;
    jptr method;
    jptr field;

    (void)self;
    find_class = (jptr (*)(jptr, const char *))entry(env, 6);
    get_method = (jptr (*)(jptr, jptr, const char *, const char *))entry(env, 33);
    get_field = (jptr (*)(jptr, jptr, const char *, const char *))entry(env, 94);
    register_natives = (jint (*)(jptr, jptr, const void *, jint))entry(env, 215);
    cls = find_class(env, "java/lang/String");
    method = get_method(env, cls, "length", "()I");
    field = get_field(env, cls, "value", "[B");
    if (!cls || !method || !field || method == field) return -1;
    if (register_natives(env, cls, natives, 1) != 0) return -2;
    return 1;
}

/* Same entry, but only the calls the host serves: version, no exception. */
jint Java_elftrace_probe_version(jptr env, jptr self) {
    jint (*get_version)(jptr);
    jint (*exception_check)(jptr);

    (void)self;
    get_version = (jint (*)(jptr))entry(env, 4);
    exception_check = (jint (*)(jptr))entry(env, 228);
    if (exception_check(env)) return -1;
    return get_version(env);
}

/* String slots, the way a native passes a string to Java and reads one back:
   NewStringUTF (167), GetStringUTFLength (168), GetStringUTFChars (169),
   ReleaseStringUTFChars (170), GetStringLength (164). The host hands back the
   guest's own bytes, so the round trip must preserve them exactly. */
jint Java_elftrace_probe_string(jptr env, jptr self) {
    jptr (*new_string_utf)(jptr, const char *);
    jint (*utf_length)(jptr, jptr);
    const char *(*utf_chars)(jptr, jptr, unsigned char *);
    void (*release_utf)(jptr, jptr, const char *);
    jint (*length)(jptr, jptr);
    jptr str;
    unsigned char is_copy = 1;
    const char *back;
    jint n;

    (void)self;
    new_string_utf = (jptr (*)(jptr, const char *))entry(env, 167);
    utf_length = (jint (*)(jptr, jptr))entry(env, 168);
    utf_chars = (const char *(*)(jptr, jptr, unsigned char *))entry(env, 169);
    release_utf = (void (*)(jptr, jptr, const char *))entry(env, 170);
    length = (jint (*)(jptr, jptr))entry(env, 164);

    str = new_string_utf(env, "héllo");
    if (!str) return -1;
    n = utf_length(env, str);
    if (n != 6) return -2;
    if (length(env, str) != 5) return -3;
    back = utf_chars(env, str, &is_copy);
    if (!back || is_copy) return -4;
    /* Same bytes, and still readable after the release. */
    if (back[1] != (char)0xC3 || back[2] != (char)0xA9) return -5;
    release_utf(env, str, back);
    if (back[0] != 'h' || back[5] != 'o') return -6;
    return n;
}

/* A String the caller supplies as an argument: the host puts an opaque handle
   in that slot, so reading it back must give the caller's text. Returns
   `len * 1000 + (sum of the bytes % 1000)` so a single changed byte shows. */
jint Java_elftrace_probe_arg_string(jptr env, jptr self, jptr text) {
    const char *(*utf_chars)(jptr, jptr, unsigned char *);
    jint (*utf_length)(jptr, jptr);
    unsigned char is_copy = 1;
    const char *back;
    jint n;
    jint i;
    jint sum = 0;

    (void)self;
    if (!text) return -1;
    utf_chars = (const char *(*)(jptr, jptr, unsigned char *))entry(env, 169);
    utf_length = (jint (*)(jptr, jptr))entry(env, 168);
    back = utf_chars(env, text, &is_copy);
    if (!back) return -2;
    n = utf_length(env, text);
    for (i = 0; i < n; i++) sum += (unsigned char)back[i];
    return n * 1000 + sum % 1000;
}

/* A static String field read the way code reads `Build.MODEL`: GetStaticFieldID
   (144) then GetStaticObjectField (145). The host answers from the Android
   build profile it assumes, so the length and first byte must match that
   value's text. Returns `len * 1000 + first byte`. */
jint Java_elftrace_probe_static_string(jptr env, jptr self) {
    jptr (*find_class)(jptr, const char *);
    jptr (*get_static_field)(jptr, jptr, const char *, const char *);
    jptr (*get_static_object)(jptr, jptr, jptr);
    jint (*utf_length)(jptr, jptr);
    const char *(*utf_chars)(jptr, jptr, unsigned char *);
    unsigned char is_copy = 1;
    const char *back;
    jptr cls;
    jptr field;
    jptr str;
    jint n;

    (void)self;
    find_class = (jptr (*)(jptr, const char *))entry(env, 6);
    get_static_field = (jptr (*)(jptr, jptr, const char *, const char *))entry(env, 144);
    get_static_object = (jptr (*)(jptr, jptr, jptr))entry(env, 145);
    utf_length = (jint (*)(jptr, jptr))entry(env, 168);
    utf_chars = (const char *(*)(jptr, jptr, unsigned char *))entry(env, 169);
    cls = find_class(env, "android/os/Build");
    if (!cls) return -1;
    field = get_static_field(env, cls, "MODEL", "Ljava/lang/String;");
    if (!field) return -2;
    str = get_static_object(env, cls, field);
    if (!str) return -3;
    n = utf_length(env, str);
    back = utf_chars(env, str, &is_copy);
    if (!back) return -4;
    return n * 1000 + (unsigned char)back[0];
}

/* A field the emulator has no value for: the read must come back null instead
   of a made-up string. Returns 1 when it is null. */
jint Java_elftrace_probe_static_string_missing(jptr env, jptr self) {
    jptr (*find_class)(jptr, const char *);
    jptr (*get_static_field)(jptr, jptr, const char *, const char *);
    jptr (*get_static_object)(jptr, jptr, jptr);
    jptr cls;
    jptr field;

    (void)self;
    find_class = (jptr (*)(jptr, const char *))entry(env, 6);
    get_static_field = (jptr (*)(jptr, jptr, const char *, const char *))entry(env, 144);
    get_static_object = (jptr (*)(jptr, jptr, jptr))entry(env, 145);
    cls = find_class(env, "android/os/Build");
    if (!cls) return -1;
    field = get_static_field(env, cls, "NOT_A_FIELD", "Ljava/lang/String;");
    if (!field) return -2;
    return get_static_object(env, cls, field) ? 0 : 1;
}

/* A handle this run never created: the host must refuse and name the call
   instead of dereferencing it as if it owned a string. */
jint Java_elftrace_probe_bad_string(jptr env, jptr self) {
    const char *(*utf_chars)(jptr, jptr, unsigned char *);
    unsigned char is_copy = 1;
    const char *back;

    (void)self;
    utf_chars = (const char *(*)(jptr, jptr, unsigned char *))entry(env, 169);
    back = utf_chars(env, (jptr) 0x1234, &is_copy);
    return back ? 1 : 0;
}

/* Array slots and references. An int array is written through the pointer
   GetIntArrayElements hands back (the array's own memory, isCopy=false); a byte
   array round-trips through the region calls; a global ref is the same handle
   and IsSameObject says so. The arena starts zeroed, so untouched elements are
   0. Returns p[3] after writing 1..4. */
jint Java_elftrace_probe_arrays(jptr env, jptr self) {
    jptr (*new_int)(jptr, jint);
    jint (*array_len)(jptr, jptr);
    jint *(*int_elems)(jptr, jptr, unsigned char *);
    void (*release_int)(jptr, jptr, jint *, jint);
    jptr (*new_byte)(jptr, jint);
    void (*set_byte_region)(jptr, jptr, jint, jint, const unsigned char *);
    void (*get_byte_region)(jptr, jptr, jint, jint, unsigned char *);
    jptr (*global_ref)(jptr, jptr);
    void (*delete_global)(jptr, jptr);
    jptr (*local_ref)(jptr, jptr);
    jint (*same_object)(jptr, jptr, jptr);
    unsigned char src[3];
    unsigned char back[3];
    unsigned char is_copy = 1;
    jptr ints;
    jptr bytes;
    jptr ref;
    jint *p;

    (void)self;
    new_int = (jptr (*)(jptr, jint))entry(env, 179);
    array_len = (jint (*)(jptr, jptr))entry(env, 171);
    int_elems = (jint * (*)(jptr, jptr, unsigned char *)) entry(env, 187);
    release_int = (void (*)(jptr, jptr, jint *, jint))entry(env, 195);
    new_byte = (jptr (*)(jptr, jint))entry(env, 176);
    set_byte_region = (void (*)(jptr, jptr, jint, jint, const unsigned char *))entry(env, 208);
    get_byte_region = (void (*)(jptr, jptr, jint, jint, unsigned char *))entry(env, 200);
    global_ref = (jptr (*)(jptr, jptr))entry(env, 21);
    delete_global = (void (*)(jptr, jptr))entry(env, 22);
    local_ref = (jptr (*)(jptr, jptr))entry(env, 25);
    same_object = (jint (*)(jptr, jptr, jptr))entry(env, 24);

    ints = new_int(env, 4);
    if (!ints || array_len(env, ints) != 4) return -1;
    p = int_elems(env, ints, &is_copy);
    if (!p || is_copy) return -2;
    if (p[0] != 0 || p[3] != 0) return -3;
    p[0] = 1;
    p[1] = 2;
    p[2] = 3;
    p[3] = 4;
    release_int(env, ints, p, 0);

    bytes = new_byte(env, 8);
    if (!bytes || array_len(env, bytes) != 8) return -4;
    src[0] = 7;
    src[1] = 8;
    src[2] = 9;
    set_byte_region(env, bytes, 1, 3, src);
    get_byte_region(env, bytes, 1, 3, back);
    if (back[0] != 7 || back[1] != 8 || back[2] != 9) return -5;
    get_byte_region(env, bytes, 0, 1, back);
    if (back[0] != 0) return -6;

    ref = global_ref(env, ints);
    if (ref != ints || local_ref(env, ints) != ints) return -7;
    if (!same_object(env, ints, ref) || same_object(env, ints, bytes)) return -8;
    delete_global(env, ref);
    return p[3];
}

/* A region past the end of the array: the host must refuse and name the call,
   not copy out of the arena. */
jint Java_elftrace_probe_bad_region(jptr env, jptr self) {
    jptr (*new_byte)(jptr, jint);
    void (*get_byte_region)(jptr, jptr, jint, jint, unsigned char *);
    unsigned char back[4];
    jptr bytes;

    (void)self;
    new_byte = (jptr (*)(jptr, jint))entry(env, 176);
    get_byte_region = (void (*)(jptr, jptr, jint, jint, unsigned char *))entry(env, 200);
    bytes = new_byte(env, 2);
    get_byte_region(env, bytes, 1, 4, back);
    return 1;
}

/* Object-array elements: the host stores the caller's own handles and hands
   them back; a fresh element reads as 0 (null). Returns 7. */
jint Java_elftrace_probe_object_array(jptr env, jptr self) {
    jptr (*new_array)(jptr, jint, jptr, jptr);
    jptr (*get)(jptr, jptr, jint);
    void (*set)(jptr, jptr, jint, jptr);
    jptr array;

    (void)self;
    new_array = (jptr (*)(jptr, jint, jptr, jptr))entry(env, 172);
    get = (jptr (*)(jptr, jptr, jint))entry(env, 173);
    set = (void (*)(jptr, jptr, jint, jptr))entry(env, 174);

    array = new_array(env, 3, 0, 0);
    if (!array) return -1;
    if (get(env, array, 0) != 0) return -2;
    set(env, array, 1, (jptr)0x1234);
    if (get(env, array, 1) != (jptr)0x1234) return -3;
    set(env, array, 1, 0);
    if (get(env, array, 1) != 0) return -4;
    return 7;
}

/* A call that ends the process on a device: the emulator must stop there and
   say so, not run the code the compiler put after it. */
extern void abort(void);

jint Java_elftrace_probe_abort(jptr env, jptr self) {
    (void)env;
    (void)self;
    abort();
    return 1;
}

/* An object parameter (a Context or Application): GetObjectClass (31) names
   the class it was handed out as, and IsInstanceOf (32) answers from that class
   plus the real inheritance edges. Bit 1 is "is its own class", bit 0 is "is a
   Context", so an Application gives 3 and a plain String gives 1. */
jint Java_elftrace_probe_object_class(jptr env, jptr self, jptr object) {
    jptr (*find_class)(jptr, const char *);
    jptr (*object_class)(jptr, jptr);
    jint (*is_instance)(jptr, jptr, jptr);
    jptr cls;
    jptr context;
    jint own;
    jint as_context;

    (void)self;
    if (!object) return -1;
    find_class = (jptr (*)(jptr, const char *))entry(env, 6);
    object_class = (jptr (*)(jptr, jptr))entry(env, 31);
    is_instance = (jint (*)(jptr, jptr, jptr))entry(env, 32);
    cls = object_class(env, object);
    if (!cls) return -2;
    own = is_instance(env, object, cls) ? 1 : 0;
    context = find_class(env, "android/content/Context");
    if (!context) return -3;
    as_context = is_instance(env, object, context) ? 1 : 0;
    return (own << 1) | as_context;
}

/* A String argument is a java.lang.String and an Object, and never a Context.
   Returns 3 when both hold, and 0/1/2 otherwise so the failure is diagnosable. */
jint Java_elftrace_probe_string_class(jptr env, jptr self, jptr text) {
    jptr (*find_class)(jptr, const char *);
    jint (*is_instance)(jptr, jptr, jptr);
    jptr object;
    jptr context;
    jint as_object;
    jint as_context;

    (void)self;
    if (!text) return -1;
    find_class = (jptr (*)(jptr, const char *))entry(env, 6);
    is_instance = (jint (*)(jptr, jptr, jptr))entry(env, 32);
    object = find_class(env, "java/lang/Object");
    context = find_class(env, "android/content/Context");
    if (!object || !context) return -2;
    as_object = is_instance(env, text, object) ? 1 : 0;
    as_context = is_instance(env, text, context) ? 1 : 0;
    return (as_object << 1) | as_context;
}

/* IsInstanceOf on a handle the run never made: the host must refuse instead of
   answering for an object it knows nothing about. */
jint Java_elftrace_probe_object_unknown(jptr env, jptr self) {
    jptr (*find_class)(jptr, const char *);
    jint (*is_instance)(jptr, jptr, jptr);
    jptr object;

    (void)self;
    find_class = (jptr (*)(jptr, const char *))entry(env, 6);
    is_instance = (jint (*)(jptr, jptr, jptr))entry(env, 32);
    object = find_class(env, "java/lang/Object");
    if (!object) return -1;
    return is_instance(env, (jptr)0x1234, object);
}

/* The Context methods a packer asks. The answers come from the caller's
   java_env, so these hand back the APK's package name and code path as real
   jstrings; the report resolves the returned handle to its text. */
jptr Java_elftrace_probe_context_package(jptr env, jptr self, jptr context) {
    jptr (*object_class)(jptr, jptr);
    jptr (*get_method)(jptr, jptr, const char *, const char *);
    jptr (*call_object)(jptr, jptr, jptr);
    jptr cls;
    jptr method;

    (void)self;
    object_class = (jptr (*)(jptr, jptr))entry(env, 31);
    get_method = (jptr (*)(jptr, jptr, const char *, const char *))entry(env, 33);
    call_object = (jptr (*)(jptr, jptr, jptr))entry(env, 34);
    cls = object_class(env, context);
    method = get_method(env, cls, "getPackageName", "()Ljava/lang/String;");
    if (!method) return 0;
    return call_object(env, context, method);
}

jptr Java_elftrace_probe_context_code_path(jptr env, jptr self, jptr context) {
    jptr (*object_class)(jptr, jptr);
    jptr (*get_method)(jptr, jptr, const char *, const char *);
    jptr (*call_object)(jptr, jptr, jptr);
    jptr cls;
    jptr method;

    (void)self;
    object_class = (jptr (*)(jptr, jptr))entry(env, 31);
    get_method = (jptr (*)(jptr, jptr, const char *, const char *))entry(env, 33);
    call_object = (jptr (*)(jptr, jptr, jptr))entry(env, 34);
    cls = object_class(env, context);
    method = get_method(env, cls, "getPackageCodePath", "()Ljava/lang/String;");
    if (!method) return 0;
    return call_object(env, context, method);
}

/* getClass().getName(): a jclass receiver answers about the class it stands
   for, so an Application object names android.app.Application. */
jptr Java_elftrace_probe_class_name(jptr env, jptr self, jptr object) {
    jptr (*object_class)(jptr, jptr);
    jptr (*get_method)(jptr, jptr, const char *, const char *);
    jptr (*call_object)(jptr, jptr, jptr);
    jptr cls;
    jptr method;
    jptr own;
    jptr name_method;

    (void)self;
    object_class = (jptr (*)(jptr, jptr))entry(env, 31);
    get_method = (jptr (*)(jptr, jptr, const char *, const char *))entry(env, 33);
    call_object = (jptr (*)(jptr, jptr, jptr))entry(env, 34);
    cls = object_class(env, object);
    method = get_method(env, cls, "getClass", "()Ljava/lang/Class;");
    if (!method) return 0;
    own = call_object(env, object, method);
    if (!own) return 0;
    name_method = get_method(env, own, "getName", "()Ljava/lang/String;");
    if (!name_method) return 0;
    return call_object(env, own, name_method);
}

/* A Context method this run does not answer: it must be refused by name. */
jptr Java_elftrace_probe_context_files_dir(jptr env, jptr self, jptr context) {
    jptr (*object_class)(jptr, jptr);
    jptr (*get_method)(jptr, jptr, const char *, const char *);
    jptr (*call_object)(jptr, jptr, jptr);
    jptr cls;
    jptr method;

    (void)self;
    object_class = (jptr (*)(jptr, jptr))entry(env, 31);
    get_method = (jptr (*)(jptr, jptr, const char *, const char *))entry(env, 33);
    call_object = (jptr (*)(jptr, jptr, jptr))entry(env, 34);
    cls = object_class(env, context);
    method = get_method(env, cls, "getFilesDir", "()Ljava/io/File;");
    if (!method) return 0;
    return call_object(env, context, method);
}
