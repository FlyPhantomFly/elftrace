/*
 * Practice library for the ELFTrace advanced walkthrough
 * (docs/ADVANCED_WALKTHROUGH.md). It is written to be taken apart.
 *
 * Build, with $NDK set to an Android NDK:
 *
 *   $NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang \
 *       -shared -fPIC -O1 -s -fvisibility=hidden -o libvault.so vault.c
 */
#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HIDDEN __attribute__((noinline)) static

/* "https://vault.example/api/unlock", stored so that a text search misses it. */
static const uint8_t SEALED[] = {
    0x32, 0x2f, 0x28, 0x2d, 0x2d, 0x65, 0x4f, 0x4e, 0x14, 0x02, 0x11,
    0x09, 0x12, 0x49, 0x0d, 0x11, 0x0b, 0x06, 0x1c, 0x01, 0x0b, 0x40,
    0x11, 0x01, 0x1b, 0x5c, 0x01, 0x1b, 0x1a, 0x18, 0x1b, 0x12,
};

static char endpoint[sizeof(SEALED) + 1];

HIDDEN const char *open_endpoint(void) {
    for (size_t i = 0; i < sizeof(SEALED); i++)
        endpoint[i] = (char)(SEALED[i] ^ (0x5a + i));
    endpoint[sizeof(SEALED)] = 0;
    return endpoint;
}

/* Is a debugger attached? Linux writes the answer in /proc/self/status. */
HIDDEN int being_traced(void) {
    char line[128];
    int pid = 0;
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return 0;
    while (fgets(line, sizeof(line), f))
        if (strncmp(line, "TracerPid:", 10) == 0) pid = atoi(line + 10);
    fclose(f);
    return pid != 0;
}

/* 32-bit FNV-1a, a common non-cryptographic hash. */
HIDDEN uint32_t hash_name(const char *s) {
    uint32_t h = 0x811c9dc5;
    for (; *s; s++) h = (h ^ (uint8_t)*s) * 0x01000193;
    return h;
}

HIDDEN int code_matches(const char *name, const char *code) {
    if (strlen(code) != 8) return 0;
    return strtoul(code, NULL, 16) == (hash_name(name) ^ 0x2026c0de);
}

static jstring unlock(JNIEnv *env, jobject self, jstring name, jstring code) {
    const char *n = (*env)->GetStringUTFChars(env, name, NULL);
    const char *c = (*env)->GetStringUTFChars(env, code, NULL);
    const char *answer = "denied";
    if (!being_traced() && code_matches(n, c)) answer = open_endpoint();
    (*env)->ReleaseStringUTFChars(env, name, n);
    (*env)->ReleaseStringUTFChars(env, code, c);
    return (*env)->NewStringUTF(env, answer);
}

static const JNINativeMethod METHODS[] = {
    {"unlock", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
     (void *)unlock},
};

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    jclass vault = (*env)->FindClass(env, "com/example/vault/Vault");
    if (!vault) return JNI_ERR;
    if ((*env)->RegisterNatives(env, vault, METHODS, 1) != 0) return JNI_ERR;
    return JNI_VERSION_1_6;
}
