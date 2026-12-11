#include <jni.h>
#include <stdlib.h>
#include <string.h>

JNIEXPORT void JNICALL
Java_com_bai_fixtures_jnioverflow_MainActivity_parseNative(
        JNIEnv *env, jobject thiz, jstring data) {
    (void)thiz;
    if (data == NULL) {
        return;
    }
    const char *utf = (*env)->GetStringUTFChars(env, data, NULL);
    if (utf == NULL) {
        return;
    }
    /* Definite CWE-787 heap buffer overflow: writes 32 bytes into 16-byte buffer */
    char *buf = (char *)malloc(16);
    if (buf != NULL) {
        memcpy(buf, utf, 32);
        free(buf);
    }
    (*env)->ReleaseStringUTFChars(env, data, utf);
}

JNIEXPORT void JNICALL
Java_com_bai_fixtures_jnioverflow_MainActivity_parseSafe(
        JNIEnv *env, jobject thiz, jstring data) {
    (void)thiz;
    if (data == NULL) {
        return;
    }
    const char *utf = (*env)->GetStringUTFChars(env, data, NULL);
    if (utf == NULL) {
        return;
    }
    /* Benign counterpart: writes 16 bytes into 64-byte buffer */
    char *buf = (char *)malloc(64);
    if (buf != NULL) {
        memcpy(buf, utf, 16);
        free(buf);
    }
    (*env)->ReleaseStringUTFChars(env, data, utf);
}
