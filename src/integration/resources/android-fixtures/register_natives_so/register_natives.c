#include <android/log.h>
#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline))
static void helper_copy_bounded(char *dst, size_t dst_sz, const jbyte *src, size_t len) {
    if (len <= dst_sz) {
        memcpy(dst, src, len);
    }
}

__attribute__((noinline))
static void reg_target_rodata(JNIEnv *env, jobject thiz, jbyteArray arr, jstring fmt) {
    (void)thiz;
    if (arr != NULL) {
        jsize n = (*env)->GetArrayLength(env, arr);
        jbyte *elems = (*env)->GetByteArrayElements(env, arr, NULL);
        if (elems != NULL) {
            char local_buf[64];
            if (n > 0 && n <= 32) {
                helper_copy_bounded(local_buf, sizeof(local_buf), elems, (size_t)n);
            }
            /* JNI_COMMIT (1) does not free elems; JNI_ABORT (2) frees once (zero CWE-416) */
            (*env)->ReleaseByteArrayElements(env, arr, elems, JNI_COMMIT);
            (*env)->ReleaseByteArrayElements(env, arr, elems, JNI_ABORT);
        }
    }
    if (fmt != NULL) {
        const char *fmt_str = (*env)->GetStringUTFChars(env, fmt, NULL);
        if (fmt_str != NULL) {
            char msg[128];
            /* Positive CWE-134 via shifted FORTIFY __snprintf_chk */
            snprintf(msg, sizeof(msg), fmt_str);
            /* Benign constant-format counterpart */
            snprintf(msg, sizeof(msg), "safe=%s", fmt_str);
            __android_log_print(ANDROID_LOG_INFO, "RegFixture", "%s", msg);
            (*env)->ReleaseStringUTFChars(env, fmt, fmt_str);
        }
    }
}

__attribute__((noinline))
static jint reg_target_stack(JNIEnv *env, jobject thiz, jint a, jint b) {
    (void)env;
    (void)thiz;
    return a + b;
}

static const JNINativeMethod kRodataMethods[] = {
    { "nativeRodata", "([BLjava/lang/String;)V", (void *)reg_target_rodata }
};

JNIEXPORT void JNICALL
Java_com_bai_fixtures_reg_NativeReg_exportedSafe(JNIEnv *env, jobject thiz, jbyteArray arr) {
    (void)thiz;
    if (arr == NULL) {
        return;
    }
    jbyte *elems = (*env)->GetByteArrayElements(env, arr, NULL);
    if (elems != NULL) {
        char buf[32];
        memcpy(buf, elems, 16);
        __android_log_print(ANDROID_LOG_DEBUG, "RegFixture", "first=%d", (int)buf[0]);
        (*env)->ReleaseByteArrayElements(env, arr, elems, 0);
    }
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK || env == NULL) {
        return JNI_ERR;
    }
    jclass clazz = (*env)->FindClass(env, "com/bai/fixtures/reg/NativeReg");
    if (clazz == NULL) {
        return JNI_ERR;
    }
    if ((*env)->RegisterNatives(env, clazz, kRodataMethods, 1) != JNI_OK) {
        return JNI_ERR;
    }
    JNINativeMethod stack_methods[1];
    stack_methods[0].name = "nativeStack";
    stack_methods[0].signature = "(II)I";
    stack_methods[0].fnPtr = (void *)reg_target_stack;
    if ((*env)->RegisterNatives(env, clazz, stack_methods, 1) != JNI_OK) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}
