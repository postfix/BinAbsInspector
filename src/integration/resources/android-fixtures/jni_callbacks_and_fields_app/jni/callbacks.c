#include <jni.h>
#include <stddef.h>

JNIEXPORT void JNICALL
Java_com_bai_fixtures_callbacks_CallbackActivity_triggerCallbacks(
        JNIEnv *env, jobject thiz, jstring input) {
    jclass cls = (*env)->GetObjectClass(env, thiz);
    if (cls == NULL) {
        return;
    }
    jmethodID mid = (*env)->GetMethodID(env, cls, "onJavaCallback", "(Ljava/lang/String;)V");
    if (mid != NULL) {
        (*env)->CallVoidMethod(env, thiz, mid, input);
    }
}

JNIEXPORT jint JNICALL
Java_com_bai_fixtures_callbacks_CallbackActivity_readAndMutateFields(
        JNIEnv *env, jobject thiz) {
    jclass cls = (*env)->GetObjectClass(env, thiz);
    if (cls == NULL) {
        return -1;
    }
    jfieldID fid = (*env)->GetFieldID(env, cls, "countField", "I");
    if (fid == NULL) {
        return -1;
    }
    jint cur = (*env)->GetIntField(env, thiz, fid);
    (*env)->SetIntField(env, thiz, fid, cur + 1);
    return cur;
}
