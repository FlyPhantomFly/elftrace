package elftrace;

/** Declares what jni_sample.c implements, and one method it does not. */
class probe {
    static native void abort();
    native int missing(String name);
}
