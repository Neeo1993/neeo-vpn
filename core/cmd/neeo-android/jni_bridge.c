//go:build android

#include <jni.h>
#include <stdlib.h>
#include <string.h>
#include "jni_bridge.h"

extern char* goStartCore(char* data_dir, int tv);
extern char* goStartVpn(void);
extern char* goStopVpn(void);
extern void  goUpdateDefaultInterface(char* if_name, int if_index, int is_expensive, int is_constrained, char* link);
extern int   goIsRunning(void);
extern void  goShutdown(void);

static JavaVM* g_jvm = NULL;
static jobject g_callback = NULL;

static jmethodID m_protectFd = NULL;
static jmethodID m_openTun = NULL;
static jmethodID m_closeTun = NULL;
static jmethodID m_beforeStart = NULL;
static jmethodID m_getSystemDns = NULL;
static jmethodID m_getInterfacesJson = NULL;
static jmethodID m_findConnectionOwner = NULL;
static jmethodID m_startDefaultInterfaceMonitor = NULL;
static jmethodID m_stopDefaultInterfaceMonitor = NULL;
static jmethodID m_onStatusChanged = NULL;
static jmethodID m_openExternalUrl = NULL;
static jmethodID m_listAppsJson = NULL;
static jmethodID m_isIgnoringBattery = NULL;
static jmethodID m_requestIgnoreBattery = NULL;
static jmethodID m_installApk = NULL;

static JNIEnv* attach_env(int* did_attach) {
    *did_attach = 0;
    if (g_jvm == NULL) return NULL;
    JNIEnv* env = NULL;
    jint res = (*g_jvm)->GetEnv(g_jvm, (void**)&env, JNI_VERSION_1_6);
    if (res == JNI_EDETACHED) {
        if ((*g_jvm)->AttachCurrentThread(g_jvm, &env, NULL) != JNI_OK) {
            return NULL;
        }
        *did_attach = 1;
    } else if (res != JNI_OK) {
        return NULL;
    }
    return env;
}

static void detach_env(int did_attach) {
    if (did_attach && g_jvm != NULL) {
        (*g_jvm)->DetachCurrentThread(g_jvm);
    }
}

static char* jstring_to_cstr(JNIEnv* env, jstring jstr) {
    if (jstr == NULL) return NULL;
    const char* utf = (*env)->GetStringUTFChars(env, jstr, NULL);
    if (utf == NULL) return NULL;
    char* copy = strdup(utf);
    (*env)->ReleaseStringUTFChars(env, jstr, utf);
    return copy;
}

static void clear_exception(JNIEnv* env) {
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
    }
}

/* Convert standard UTF-8 (including 4-byte supplementary codepoints such as
 * emoji flags in VPN node names) into UTF-16 for JNI NewString, avoiding
 * Modified UTF-8 / CheckJNI crashes on NewStringUTF. */
static jstring utf8_to_jstring(JNIEnv* env, const char* s) {
    if (s == NULL) s = "";
    const unsigned char* p = (const unsigned char*)s;
    size_t cap = strlen(s);
    jchar* buf = (jchar*)malloc((cap + 1) * sizeof(jchar));
    if (buf == NULL) {
        return (*env)->NewString(env, NULL, 0);
    }
    jsize len = 0;
    while (*p != 0) {
        unsigned int cp;
        unsigned char c = *p;
        if (c < 0x80) {
            cp = c;
            p += 1;
        } else if ((c & 0xE0) == 0xC0 && (p[1] & 0xC0) == 0x80) {
            cp = ((unsigned int)(c & 0x1F) << 6) | (unsigned int)(p[1] & 0x3F);
            if (cp < 0x80) cp = 0xFFFD;
            p += 2;
        } else if ((c & 0xF0) == 0xE0 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80) {
            cp = ((unsigned int)(c & 0x0F) << 12) | ((unsigned int)(p[1] & 0x3F) << 6) | (unsigned int)(p[2] & 0x3F);
            if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF)) cp = 0xFFFD;
            p += 3;
        } else if ((c & 0xF8) == 0xF0 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80) {
            cp = ((unsigned int)(c & 0x07) << 18) | ((unsigned int)(p[1] & 0x3F) << 12) | ((unsigned int)(p[2] & 0x3F) << 6) | (unsigned int)(p[3] & 0x3F);
            if (cp < 0x10000 || cp > 0x10FFFF) cp = 0xFFFD;
            p += 4;
        } else {
            cp = 0xFFFD;
            p += 1;
        }
        if (cp <= 0xFFFF) {
            buf[len++] = (jchar)cp;
        } else {
            cp -= 0x10000;
            buf[len++] = (jchar)(0xD800 + (cp >> 10));
            buf[len++] = (jchar)(0xDC00 + (cp & 0x3FF));
        }
    }
    jstring jstr = (*env)->NewString(env, buf, len);
    free(buf);
    return jstr;
}

JNIEXPORT jstring JNICALL
Java_com_neeovpn_android_core_NeeoCoreBridge_nativeStartCore(JNIEnv* env, jclass cls, jstring dataDir, jobject callback, jboolean tv) {
    (void)cls;
    if (g_jvm == NULL) {
        (*env)->GetJavaVM(env, &g_jvm);
    }
    if (g_callback != NULL) {
        (*env)->DeleteGlobalRef(env, g_callback);
        g_callback = NULL;
    }
    if (callback != NULL) {
        g_callback = (*env)->NewGlobalRef(env, callback);
        jclass cbCls = (*env)->GetObjectClass(env, callback);
        if (cbCls != NULL) {
            m_protectFd = (*env)->GetMethodID(env, cbCls, "protectFd", "(I)Z");
            m_openTun = (*env)->GetMethodID(env, cbCls, "openTun", "(Ljava/lang/String;)I");
            m_closeTun = (*env)->GetMethodID(env, cbCls, "closeTun", "()V");
            m_beforeStart = (*env)->GetMethodID(env, cbCls, "beforeStart", "()Ljava/lang/String;");
            m_getSystemDns = (*env)->GetMethodID(env, cbCls, "getSystemDns", "()Ljava/lang/String;");
            m_getInterfacesJson = (*env)->GetMethodID(env, cbCls, "getInterfacesJson", "()Ljava/lang/String;");
            m_findConnectionOwner = (*env)->GetMethodID(env, cbCls, "findConnectionOwner", "(ILjava/lang/String;ILjava/lang/String;I)Ljava/lang/String;");
            m_startDefaultInterfaceMonitor = (*env)->GetMethodID(env, cbCls, "startDefaultInterfaceMonitor", "()V");
            m_stopDefaultInterfaceMonitor = (*env)->GetMethodID(env, cbCls, "stopDefaultInterfaceMonitor", "()V");
            m_onStatusChanged = (*env)->GetMethodID(env, cbCls, "onStatusChanged", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V");
            m_openExternalUrl = (*env)->GetMethodID(env, cbCls, "openExternalUrl", "(Ljava/lang/String;)V");
            m_listAppsJson = (*env)->GetMethodID(env, cbCls, "listAppsJson", "()Ljava/lang/String;");
            m_isIgnoringBattery = (*env)->GetMethodID(env, cbCls, "isIgnoringBatteryOptimizations", "()Z");
            m_requestIgnoreBattery = (*env)->GetMethodID(env, cbCls, "requestIgnoreBatteryOptimizations", "()V");
            m_installApk = (*env)->GetMethodID(env, cbCls, "installApk", "(Ljava/lang/String;)Ljava/lang/String;");
            (*env)->DeleteLocalRef(env, cbCls);
        }
        clear_exception(env);
    }

    char* cdir = jstring_to_cstr(env, dataDir);
    char* res = goStartCore(cdir ? cdir : "", tv == JNI_TRUE);
    if (cdir) free(cdir);
    jstring jres = utf8_to_jstring(env, res ? res : "");
    if (res) free(res);
    return jres;
}

JNIEXPORT jstring JNICALL
Java_com_neeovpn_android_core_NeeoCoreBridge_nativeStartVpn(JNIEnv* env, jclass cls) {
    (void)cls;
    char* res = goStartVpn();
    jstring jres = utf8_to_jstring(env, res ? res : "");
    if (res) free(res);
    return jres;
}

JNIEXPORT jstring JNICALL
Java_com_neeovpn_android_core_NeeoCoreBridge_nativeStopVpn(JNIEnv* env, jclass cls) {
    (void)cls;
    char* res = goStopVpn();
    jstring jres = utf8_to_jstring(env, res ? res : "");
    if (res) free(res);
    return jres;
}

JNIEXPORT void JNICALL
Java_com_neeovpn_android_core_NeeoCoreBridge_nativeUpdateDefaultInterface(JNIEnv* env, jclass cls, jstring ifName, jint ifIndex, jboolean isExpensive, jboolean isConstrained, jstring physicalLink) {
    (void)cls;
    char* cname = jstring_to_cstr(env, ifName);
    char* link = jstring_to_cstr(env, physicalLink);
    goUpdateDefaultInterface(cname ? cname : "", (int)ifIndex, isExpensive ? 1 : 0, isConstrained ? 1 : 0, link ? link : "");
    if (link) free(link);
    if (cname) free(cname);
}

JNIEXPORT jboolean JNICALL
Java_com_neeovpn_android_core_NeeoCoreBridge_nativeIsRunning(JNIEnv* env, jclass cls) {
    (void)env;
    (void)cls;
    return goIsRunning() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_com_neeovpn_android_core_NeeoCoreBridge_nativeShutdown(JNIEnv* env, jclass cls) {
    (void)env;
    (void)cls;
    goShutdown();
}

/* ---------- Go -> Kotlin JNI Callbacks ---------- */

int android_protect_fd(int fd) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (!env || !g_callback || !m_protectFd) {
        detach_env(attached);
        return 0;
    }
    jboolean ok = (*env)->CallBooleanMethod(env, g_callback, m_protectFd, (jint)fd);
    clear_exception(env);
    detach_env(attached);
    return ok ? 1 : 0;
}

int android_open_tun(const char* tun_json) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (!env || !g_callback || !m_openTun) {
        detach_env(attached);
        return -1;
    }
    jstring jjson = utf8_to_jstring(env, tun_json ? tun_json : "{}");
    jint fd = -1;
    if (jjson != NULL && !(*env)->ExceptionCheck(env)) {
        fd = (*env)->CallIntMethod(env, g_callback, m_openTun, jjson);
    }
    if (jjson != NULL) (*env)->DeleteLocalRef(env, jjson);
    clear_exception(env);
    detach_env(attached);
    return (int)fd;
}

void android_close_tun(void) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (env && g_callback && m_closeTun) {
        (*env)->CallVoidMethod(env, g_callback, m_closeTun);
        clear_exception(env);
    }
    detach_env(attached);
}

char* android_before_start(void) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (!env || !g_callback || !m_beforeStart) {
        detach_env(attached);
        return NULL;
    }
    jstring jres = (jstring)(*env)->CallObjectMethod(env, g_callback, m_beforeStart);
    clear_exception(env);
    char* out = jstring_to_cstr(env, jres);
    if (jres) (*env)->DeleteLocalRef(env, jres);
    detach_env(attached);
    return out;
}

char* android_get_system_dns(void) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (!env || !g_callback || !m_getSystemDns) {
        detach_env(attached);
        return NULL;
    }
    jstring jres = (jstring)(*env)->CallObjectMethod(env, g_callback, m_getSystemDns);
    clear_exception(env);
    char* out = jstring_to_cstr(env, jres);
    if (jres) (*env)->DeleteLocalRef(env, jres);
    detach_env(attached);
    return out;
}

char* android_get_interfaces_json(void) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (!env || !g_callback || !m_getInterfacesJson) {
        detach_env(attached);
        return NULL;
    }
    jstring jres = (jstring)(*env)->CallObjectMethod(env, g_callback, m_getInterfacesJson);
    clear_exception(env);
    char* out = jstring_to_cstr(env, jres);
    if (jres) (*env)->DeleteLocalRef(env, jres);
    detach_env(attached);
    return out;
}

char* android_find_connection_owner(int proto, const char* src_ip, int src_port, const char* dst_ip, int dst_port) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (!env || !g_callback || !m_findConnectionOwner) {
        detach_env(attached);
        return NULL;
    }
    jstring jsrc = utf8_to_jstring(env, src_ip ? src_ip : "");
    jstring jdst = utf8_to_jstring(env, dst_ip ? dst_ip : "");
    jstring jres = NULL;
    if (jsrc != NULL && jdst != NULL && !(*env)->ExceptionCheck(env)) {
        jres = (jstring)(*env)->CallObjectMethod(env, g_callback, m_findConnectionOwner, (jint)proto, jsrc, (jint)src_port, jdst, (jint)dst_port);
    }
    if (jsrc != NULL) (*env)->DeleteLocalRef(env, jsrc);
    if (jdst != NULL) (*env)->DeleteLocalRef(env, jdst);
    clear_exception(env);
    char* out = jstring_to_cstr(env, jres);
    if (jres) (*env)->DeleteLocalRef(env, jres);
    detach_env(attached);
    return out;
}

void android_start_default_interface_monitor(void) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (env && g_callback && m_startDefaultInterfaceMonitor) {
        (*env)->CallVoidMethod(env, g_callback, m_startDefaultInterfaceMonitor);
        clear_exception(env);
    }
    detach_env(attached);
}

void android_stop_default_interface_monitor(void) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (env && g_callback && m_stopDefaultInterfaceMonitor) {
        (*env)->CallVoidMethod(env, g_callback, m_stopDefaultInterfaceMonitor);
        clear_exception(env);
    }
    detach_env(attached);
}

void android_on_status_changed(const char* state, const char* node, const char* mode, const char* route) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (env && g_callback && m_onStatusChanged) {
        jstring jst = utf8_to_jstring(env, state ? state : "");
        jstring jnd = utf8_to_jstring(env, node ? node : "");
        jstring jmd = utf8_to_jstring(env, mode ? mode : "");
        jstring jroute = utf8_to_jstring(env, route ? route : "");
        if (jst != NULL && jnd != NULL && jmd != NULL && jroute != NULL && !(*env)->ExceptionCheck(env)) {
            (*env)->CallVoidMethod(env, g_callback, m_onStatusChanged, jst, jnd, jmd, jroute);
        }
        if (jroute != NULL) (*env)->DeleteLocalRef(env, jroute);
        if (jst != NULL) (*env)->DeleteLocalRef(env, jst);
        if (jnd != NULL) (*env)->DeleteLocalRef(env, jnd);
        if (jmd != NULL) (*env)->DeleteLocalRef(env, jmd);
        clear_exception(env);
    }
    detach_env(attached);
}

void android_open_external_url(const char* url) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (env && g_callback && m_openExternalUrl) {
        jstring jurl = utf8_to_jstring(env, url ? url : "");
        if (jurl != NULL && !(*env)->ExceptionCheck(env)) {
            (*env)->CallVoidMethod(env, g_callback, m_openExternalUrl, jurl);
        }
        if (jurl != NULL) (*env)->DeleteLocalRef(env, jurl);
        clear_exception(env);
    }
    detach_env(attached);
}

char* android_list_apps_json(void) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (!env || !g_callback || !m_listAppsJson) {
        detach_env(attached);
        return NULL;
    }
    jstring jres = (jstring)(*env)->CallObjectMethod(env, g_callback, m_listAppsJson);
    clear_exception(env);
    char* out = jstring_to_cstr(env, jres);
    if (jres) (*env)->DeleteLocalRef(env, jres);
    detach_env(attached);
    return out;
}

int android_is_ignoring_battery_optimizations(void) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (!env || !g_callback || !m_isIgnoringBattery) {
        detach_env(attached);
        return 0;
    }
    jboolean ok = (*env)->CallBooleanMethod(env, g_callback, m_isIgnoringBattery);
    clear_exception(env);
    detach_env(attached);
    return ok ? 1 : 0;
}

void android_request_ignore_battery_optimizations(void) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (env && g_callback && m_requestIgnoreBattery) {
        (*env)->CallVoidMethod(env, g_callback, m_requestIgnoreBattery);
        clear_exception(env);
    }
    detach_env(attached);
}

char* android_install_apk(const char* apk_path) {
    int attached = 0;
    JNIEnv* env = attach_env(&attached);
    if (!env || !g_callback || !m_installApk) {
        detach_env(attached);
        return NULL;
    }
    jstring jpath = utf8_to_jstring(env, apk_path ? apk_path : "");
    jstring jres = NULL;
    if (jpath != NULL && !(*env)->ExceptionCheck(env)) {
        jres = (jstring)(*env)->CallObjectMethod(env, g_callback, m_installApk, jpath);
    }
    if (jpath != NULL) (*env)->DeleteLocalRef(env, jpath);
    clear_exception(env);
    char* out = jstring_to_cstr(env, jres);
    if (jres) (*env)->DeleteLocalRef(env, jres);
    detach_env(attached);
    return out;
}
