/* A Java native that hands a string back to Java, the way a packer's getter
   does: it builds the `jstring` with `NewStringUTF` and returns the handle
   itself, so the report has to resolve that handle to the text. A `JNIEnv*`
   points at a word holding the function table, as the real JNI does. */
typedef unsigned long jptr;

jptr Java_elftrace_string_return(jptr env, jptr self) {
    jptr (*new_string_utf)(jptr, const char *);
    jptr *table;

    (void)self;
    table = *(jptr **)env;
    new_string_utf = (jptr (*)(jptr, const char *))table[167];
    return new_string_utf(env, "decrypted");
}
