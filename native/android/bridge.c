#include "zcash_wallet.h"
#include <jni.h>
#include <limits.h>

typedef struct {
    JNIEnv *env;
    jobject callback;
    jmethodID persist;
} CheckpointContext;

static jbyteArray copy_bytes(JNIEnv *env, const uint8_t *bytes, size_t len) {
    if (len > INT32_MAX) {
        jclass error = (*env)->FindClass(env, "java/lang/IllegalArgumentException");
        if (error != NULL) {
            (*env)->ThrowNew(env, error, "Wallet response exceeds Java array size");
        }
        return NULL;
    }
    jbyteArray result = (*env)->NewByteArray(env, (jsize)len);
    if (result != NULL) {
        (*env)->SetByteArrayRegion(env, result, 0, (jsize)len, (const jbyte *)bytes);
    }
    return result;
}

static int32_t save_checkpoint(const uint8_t *bytes, size_t len, uint64_t revision, void *context) {
    CheckpointContext *checkpoint = context;
    JNIEnv *env = checkpoint->env;
    if ((*env)->ExceptionCheck(env)) {
        return 1;
    }
    jbyteArray snapshot = copy_bytes(env, bytes, len);
    if (snapshot == NULL || (*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return 1;
    }
    jboolean stored = (*env)->CallBooleanMethod(env, checkpoint->callback, checkpoint->persist,
                                               snapshot, (jlong)revision);
    (*env)->DeleteLocalRef(env, snapshot);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return 1;
    }
    return !stored;
}

JNIEXPORT jint JNICALL Java_org_noirwallet_zcash_WalletSdk_abiVersion(JNIEnv *env, jclass type) {
    (void)env;
    (void)type;
    return (jint)zcash_wallet_abi_version();
}

JNIEXPORT jbyteArray JNICALL Java_org_noirwallet_zcash_WalletSdk_call(
    JNIEnv *env, jclass type, jlong wallet, jbyteArray json, jobject callback) {
    (void)type;
    if (json == NULL) {
        return NULL;
    }
    CheckpointContext checkpoint = {env, callback, NULL};
    if (callback != NULL) {
        jclass cls = (*env)->GetObjectClass(env, callback);
        if (cls == NULL) {
            return NULL;
        }
        checkpoint.persist = (*env)->GetMethodID(env, cls, "persist", "([BJ)Z");
        (*env)->DeleteLocalRef(env, cls);
        if (checkpoint.persist == NULL) {
            return NULL;
        }
    }
    jsize len = (*env)->GetArrayLength(env, json);
    jbyte *bytes = (*env)->GetByteArrayElements(env, json, NULL);
    if (bytes == NULL) {
        return NULL;
    }
    ZcashWalletBuffer result = zcash_wallet_call(
        (uint64_t)wallet, (const uint8_t *)bytes, (size_t)len,
        callback != NULL ? save_checkpoint : NULL, &checkpoint);
    (*env)->ReleaseByteArrayElements(env, json, bytes, JNI_ABORT);
    jbyteArray response = NULL;
    if (!(*env)->ExceptionCheck(env)) {
        response = copy_bytes(env, result.ptr, result.len);
    }
    zcash_wallet_buffer_free(result);
    return response;
}
