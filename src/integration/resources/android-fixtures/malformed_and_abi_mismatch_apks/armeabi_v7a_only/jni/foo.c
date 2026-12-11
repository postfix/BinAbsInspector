#include <jni.h>

JNIEXPORT jint JNICALL
Java_com_bai_fixtures_abi_AbiActivity_fooValue(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return 7;
}
