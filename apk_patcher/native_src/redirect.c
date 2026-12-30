/* PrivWa in-process socket redirect — patches bionic __netdClientDispatch slots
 * for connect, sendto and sendmsg. No Frida, no iptables, no DNAT, no proxies.
 */
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <jni.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>
#include <android/log.h>

#ifndef PW_DEFAULT_IP_BE
#define PW_DEFAULT_IP_BE 0u
#endif
#ifndef PW_DEFAULT_PORT
#define PW_DEFAULT_PORT 0
#endif
static volatile uint32_t g_target_ip_be = (uint32_t)PW_DEFAULT_IP_BE;
static volatile int g_target_port = (int)PW_DEFAULT_PORT;
static volatile int g_hooks_ready = 0;

static int (*real_connect)(int, const struct sockaddr *, socklen_t) = NULL;
static ssize_t (*real_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t) = NULL;
static ssize_t (*real_sendmsg)(int, const struct msghdr *, int) = NULL;

#define IP4(a,b,c,d) (((uint32_t)(a)<<24)|((uint32_t)(b)<<16)|((uint32_t)(c)<<8)|(uint32_t)(d))
typedef struct { uint32_t base; uint32_t mask; } cidr_t;
static const cidr_t META_V4[] = {
    {IP4(57,144,0,0), 0xfff00000u}, {IP4(185,60,216,0), 0xfffffc00u}, {IP4(179,60,192,0), 0xfffffc00u},
    {IP4(168,234,0,0), 0xffff0000u}, {IP4(163,70,128,0), 0xffff8000u}, {IP4(129,134,0,0), 0xffff0000u},
    {IP4(102,132,0,0), 0xffff0000u}, {IP4(31,13,64,0), 0xffffc000u}, {IP4(157,240,0,0), 0xffff0000u},
};

static int is_meta_v4_be(uint32_t ip_be) {
    uint32_t h = ntohl(ip_be);
    for (size_t i = 0; i < sizeof(META_V4)/sizeof(META_V4[0]); i++)
        if ((h & META_V4[i].mask) == META_V4[i].base) return 1;
    return 0;
}

/* Public IPv4 that is not local/private and not our target endpoint itself. */
static int is_public_non_target_v4(uint32_t ip_be, uint32_t target_be) {
    if (target_be && ip_be == target_be) return 0;
    uint32_t h = ntohl(ip_be);
    if ((h >> 24) == 0 || (h >> 24) == 10 || (h >> 24) == 127) return 0;
    if ((h & 0xfff00000u) == 0xac100000u) return 0; /* 172.16/12 */
    if ((h & 0xffff0000u) == 0xc0a80000u) return 0; /* 192.168/16 */
    if ((h & 0xffff0000u) == 0xa9fe0000u) return 0; /* 169.254/16 */
    if ((h & 0xffc00000u) == 0x64400000u) return 0; /* 100.64/10 */
    if ((h & 0xf0000000u) == 0xe0000000u) return 0; /* multicast+ */
    return 1;
}

/* Returns redirected sockaddr to use (or orig unchanged) */
static const struct sockaddr *redirect_sa(const struct sockaddr *sa, socklen_t len, struct sockaddr_storage *buf) {
    if (!sa || len < sizeof(struct sockaddr_in) || !g_target_ip_be || !g_target_port) return sa;
    struct sockaddr_in *o4 = (struct sockaddr_in *)buf;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s = (const struct sockaddr_in *)sa;
        int p = ntohs(s->sin_port);
        if (p != 80 && p != 443 && p != 5222) return sa;
        if (!is_meta_v4_be(s->sin_addr.s_addr) && !is_public_non_target_v4(s->sin_addr.s_addr, g_target_ip_be)) return sa;
        memset(buf, 0, sizeof(*buf));
        o4->sin_family = AF_INET;
        o4->sin_port = htons((uint16_t)g_target_port);
        o4->sin_addr.s_addr = g_target_ip_be;
        static volatile unsigned long log_cnt = 0;
        if (__atomic_add_fetch(&log_cnt, 1, __ATOMIC_RELAXED) % 50 == 1)
            __android_log_print(ANDROID_LOG_ERROR, "PrivWaNet", "v4 REDIRECTED (sample #%lu)", log_cnt);
        return (const struct sockaddr *)o4;
    }
    if (sa->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)sa;
        int p = ntohs(s->sin6_port);
        if (p != 80 && p != 443 && p != 5222) return sa;
        const uint8_t *a6 = s->sin6_addr.s6_addr;
        int mapped = 1;
        for (int i = 0; i < 10; i++) if (a6[i]) mapped = 0;
        int ism = 0;
        if (mapped && a6[10] == 0xff && a6[11] == 0xff) {
            uint32_t ip4; memcpy(&ip4, a6 + 12, 4);
            ism = is_meta_v4_be(ip4);
        } else if ((a6[0]==0x2a && a6[1]==0x03 && a6[2]==0x28 && a6[3]==0x80) || (a6[0]==0x26 && a6[1]==0x20 && a6[2]==0x00 && a6[3]==0x1c)) {
            ism = 1;
        }
        if (!ism) return sa;
        memset(buf, 0, sizeof(*buf));
        struct sockaddr_in6 *o6 = (struct sockaddr_in6 *)buf;
        o6->sin6_family = AF_INET6;
        o6->sin6_port = htons((uint16_t)g_target_port);
        uint8_t *o = o6->sin6_addr.s6_addr;
        o[10] = 0xff; o[11] = 0xff;
        uint32_t t = g_target_ip_be; memcpy(o + 12, &t, 4);
        __android_log_print(ANDROID_LOG_ERROR, "PrivWaNet", "v6 port %d REDIRECTED", p);
        return (const struct sockaddr *)o6;
    }
    return sa;
}

/* True for UDP (SOCK_DGRAM) sockets — Pinggy raw TCP tunnel cannot carry UDP/QUIC.
 * Failing UDP immediately forces Tigon off MNSQUIC onto TCP (instead of a 30s timeout loop). */
static int is_udp_socket(int fd) {
    int type = 0;
    socklen_t len = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) != 0) return 0;
    return type == SOCK_DGRAM;
}

static int hook_connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    if (is_udp_socket(fd)) { errno = ECONNREFUSED; return -1; }
    struct sockaddr_storage st;
    const struct sockaddr *use = redirect_sa(addr, addrlen, &st);
    return real_connect(fd, use, use == addr ? addrlen : sizeof(struct sockaddr_in6));
}

static ssize_t hook_sendto(int fd, const void *b, size_t l, int flags, const struct sockaddr *dest, socklen_t alen) {
    if (is_udp_socket(fd)) { errno = ECONNREFUSED; return -1; }
    struct sockaddr_storage st;
    const struct sockaddr *use = redirect_sa(dest, alen, &st);
    return real_sendto(fd, b, l, flags, use, use == dest ? alen : sizeof(struct sockaddr_in6));
}

static ssize_t hook_sendmsg(int fd, const struct msghdr *msg, int flags) {
    if (is_udp_socket(fd)) { errno = ECONNREFUSED; return -1; }
    struct sockaddr_storage st;
    if (msg && msg->msg_name) {
        const struct sockaddr *use = redirect_sa((const struct sockaddr *)msg->msg_name, msg->msg_namelen, &st);
        if (use != msg->msg_name) {
            struct msghdr copy = *msg;
            copy.msg_name = (void *)use;
            copy.msg_namelen = sizeof(struct sockaddr_in6);
            return real_sendmsg(fd, &copy, flags);
        }
    }
    return real_sendmsg(fd, msg, flags);
}

static void **find_slot(void *fn) {
    uint32_t *p = (uint32_t *)fn;
    for (int i = 0; i < 6; i++) {
        uint32_t a = p[i], l = p[i+1];
        if ((a & 0x9f000000) == 0x90000000 && (l & 0xffc00000) == 0xf9400000) {
            uint32_t r = a & 31;
            if (((l >> 5) & 31) != r) continue;
            uint32_t immhi = (a >> 5) & 0x7ffff, immlo = (a >> 29) & 3;
            int32_t imm = (int32_t)((immhi << 2) | immlo);
            if (imm & (1 << 20)) imm -= (1 << 21);
            uintptr_t page = ((uintptr_t)fn & ~0xfffUL) + ((int64_t)imm << 12);
            uintptr_t off = ((l >> 10) & 0xfff) * 8;
            return (void **)(page + off);
        }
    }
    return NULL;
}

static void patch_slot(void **slot, void *hook, void *orig_save) {
    if (!slot) return;
    mprotect((void *)((uintptr_t)slot & ~0xfffUL), 0x2000, PROT_READ | PROT_WRITE);
    void *cur = *slot;
    if (cur == hook) return;
    memcpy(orig_save, &cur, sizeof(void *));
    __atomic_store_n(slot, hook, __ATOMIC_SEQ_CST);
}

static void install_hooks(void) {
    if (g_hooks_ready) return;
    patch_slot(find_slot(dlsym(RTLD_DEFAULT, "connect")), hook_connect, &real_connect);
    patch_slot(find_slot(dlsym(RTLD_DEFAULT, "sendto")), hook_sendto, &real_sendto);
    patch_slot(find_slot(dlsym(RTLD_DEFAULT, "sendmsg")), hook_sendmsg, &real_sendmsg);
    g_hooks_ready = 1;
    __android_log_print(ANDROID_LOG_ERROR, "PrivWaNet", "slots installed c=%p st=%p sm=%p", real_connect, real_sendto, real_sendmsg);
}

/* PrivWa native TLS & registration-key bootstrap (applied to decompressed libs
 * inside the app's own private sandbox — no root, no Frida). Patches client-side
 * cert verification to accept PrivWa TLS and replaces the stock registration
 * public key with PrivWa's. */

static volatile unsigned char g_reg_pub[32] = {
    0x50,0x57,0x52,0x45,0x47,0x50,0x55,0x42,0x5f,0x53,0x45,0x4e,0x54,0x49,0x4e,0x45,
    0x4c,0x5f,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e
};

static const unsigned char STOCK_REG_PUB[32] = {
    0x8e,0x8c,0x0f,0x74,0xc3,0xeb,0xc5,0xd7,0xa6,0x86,0x5c,0x6c,0x3c,0x84,0x38,0x56,
    0xb0,0x61,0x21,0xcc,0xe8,0xea,0x77,0x4d,0x22,0xfb,0x6f,0x12,0x25,0x12,0x30,0x2d
};

typedef struct { size_t off; const unsigned char *bytes; size_t len; } tls_patch_t;

static const unsigned char P1[12]  = {0x5f,0x24,0x03,0xd5,0x1f,0x28,0x00,0x39,0xc0,0x03,0x5f,0xd6};
static const unsigned char P2[12]  = {0x5f,0x24,0x03,0xd5,0x1f,0x34,0x00,0xf9,0xc0,0x03,0x5f,0xd6};
static const unsigned char P3[16]  = {0x45,0x00,0x00,0xb4,0xbf,0x00,0x00,0xb9,0x00,0x00,0x80,0x52,0xc0,0x03,0x5f,0xd6};
/* Branch from ClientBoundVerifier+0x30 to clean success block (NOT error return). */
static const unsigned char P4[4]   = {0x2b,0x00,0x00,0x14};

static const tls_patch_t TLS_PATCHES[] = {
    {0x53b9bc, P1, 12},
    {0x53b9c8, P2, 12},
    {0x55ee58, P3, 16},
    {0x543c54, P4, 4},
};
#define N_TLS_PATCHES (sizeof(TLS_PATCHES) / sizeof(TLS_PATCHES[0]))

static void *find_lib_merged_base(void) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return NULL;
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long s = 0, e = 0, off = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s %lx", &s, &e, perms, &off) == 4) {
            if (off == 0 && strstr(line, "libwhatsappmerged.so")) { base = s; break; }
        }
    }
    fclose(f);
    return (void *)base;
}

/* Offsets target WhatsApp 2.27.2.2 — refuse to write into a different build. */
static int is_expected_merged_layout(const unsigned char *p) {
    uint32_t w_br = 0;
    memcpy(&w_br, p + 0x543c54, 4);
    int btic = (p[0x53b9bc] == 0x5f && p[0x53b9bc + 1] == 0x24 &&
                p[0x53b9bc + 2] == 0x03 && p[0x53b9bc + 3] == 0xd5);
    return btic && (w_br == 0xf944a008u || w_br == 0x1400002bu);
}

static int patch_merged_in_memory(void) {
    unsigned char *base = (unsigned char *)find_lib_merged_base();
    if (!base) return 0;
    if (!is_expected_merged_layout(base)) {
        __android_log_print(ANDROID_LOG_ERROR, "PrivWaNet", "unknown libwhatsappmerged build; skipping fixed-offset TLS patch");
        return 1;
    }
    int ok = 1;
    for (size_t i = 0; i < N_TLS_PATCHES; i++) {
        unsigned char *dst = base + TLS_PATCHES[i].off;
        const unsigned char *src = TLS_PATCHES[i].bytes;
        if (memcmp(dst, src, TLS_PATCHES[i].len) == 0) continue;
        uintptr_t ps = (uintptr_t)dst & ~(uintptr_t)0xfff;
        size_t span = ((uintptr_t)dst - ps) + TLS_PATCHES[i].len;
        if (mprotect((void *)ps, span, PROT_READ | PROT_WRITE) != 0) { ok = 0; continue; }
        memcpy(dst, src, TLS_PATCHES[i].len);
        mprotect((void *)ps, span, PROT_READ | PROT_EXEC);
        __builtin___clear_cache((char *)dst, (char *)(dst + TLS_PATCHES[i].len));
    }
    if (ok) __android_log_print(ANDROID_LOG_ERROR, "PrivWaNet", "native TLS patches applied in memory");
    return ok;
}

static void *tls_bg_thread(void *arg) {
    (void)arg;
    for (int i = 0; i < 200; i++) {
        if (patch_merged_in_memory()) return NULL;
        usleep(100 * 1000);
    }
    return NULL;
}

static long replace_all(unsigned char *buf, size_t n, const unsigned char *find, size_t flen, const unsigned char *rep) {
    long hits = 0;
    for (size_t i = 0; i + flen <= n; i++) {
        if (memcmp(buf + i, find, flen) == 0) {
            memcpy(buf + i, rep, flen);
            hits++;
            i += flen - 1;
        }
    }
    return hits;
}

static int write_file_atomic(const char *path, const unsigned char *data, size_t n) {
    char tmp[1200];
    snprintf(tmp, sizeof(tmp), "%s.pwtmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0) return 0;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, data + off, n - off);
        if (w <= 0) { close(fd); unlink(tmp); return 0; }
        off += (size_t)w;
    }
    close(fd);
    chmod(tmp, 0755);
    if (rename(tmp, path) != 0) { unlink(tmp); return 0; }
    return 1;
}

static unsigned char *read_whole_file(const char *path, size_t *out_n) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz <= 0) { fclose(f); return NULL; }
    rewind(f);
    unsigned char *b = (unsigned char *)malloc((size_t)sz);
    if (!b) { fclose(f); return NULL; }
    size_t got = fread(b, 1, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) { free(b); return NULL; }
    *out_n = got;
    return b;
}

static int patch_lib_file(const char *path, int is_merged) {
    size_t n = 0;
    unsigned char *b = read_whole_file(path, &n);
    if (!b) return -1;  /* not decompressed yet */
    int changed = 0;
    if (is_merged) {
        if (n < 0x560000 || !is_expected_merged_layout(b)) {
            __android_log_print(ANDROID_LOG_ERROR, "PrivWaNet", "unknown libwhatsappmerged build on disk; skipping TLS byte patch");
            free(b);
            return 0;
        }
        for (size_t i = 0; i < N_TLS_PATCHES; i++) {
            if (TLS_PATCHES[i].off + TLS_PATCHES[i].len <= n) {
                if (memcmp(b + TLS_PATCHES[i].off, TLS_PATCHES[i].bytes, TLS_PATCHES[i].len) != 0) {
                    memcpy(b + TLS_PATCHES[i].off, TLS_PATCHES[i].bytes, TLS_PATCHES[i].len);
                    changed = 1;
                }
            }
        }
    } else {
        if (replace_all(b, n, STOCK_REG_PUB, 32, (const unsigned char *)g_reg_pub) > 0) changed = 1;
    }
    int ok = 1;
    if (changed) ok = write_file_atomic(path, b, n);
    free(b);
    return ok ? changed : -2;
}

jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)vm; (void)reserved;
    install_hooks();
    if (g_target_ip_be && g_target_port) {
        struct in_addr a; a.s_addr = g_target_ip_be;
        __android_log_print(ANDROID_LOG_ERROR, "PrivWaNet", "JNI_OnLoad default target %s:%d", inet_ntoa(a), g_target_port);
    }
    pthread_t tid;
    pthread_create(&tid, NULL, tls_bg_thread, NULL);
    pthread_detach(tid);
    return JNI_VERSION_1_6;
}

JNIEXPORT jint JNICALL Java_com_privwa_Overlay_nativePatchDecompressedLibs(JNIEnv *env, jclass clazz, jstring libs_dir) {
    (void)clazz;
    const char *dir = (*env)->GetStringUTFChars(env, libs_dir, NULL);
    if (!dir) return 0;
    char p1[1200], p2[1200], p3[1200];
    snprintf(p1, sizeof(p1), "%s/libwhatsapp.so", dir);
    snprintf(p2, sizeof(p2), "%s/libwasafe.so", dir);
    snprintf(p3, sizeof(p3), "%s/libwhatsappmerged.so", dir);
    int r1 = patch_lib_file(p1, 0);
    int r2 = patch_lib_file(p2, 0);
    int r3 = patch_lib_file(p3, 1);
    (*env)->ReleaseStringUTFChars(env, libs_dir, dir);
    if (r1 < 0 || r2 < 0 || r3 < 0) return -1; /* files not yet decompressed or write failed; retry */
    if (r1 == 1 || r2 == 1 || r3 == 1) {
        __android_log_print(ANDROID_LOG_ERROR, "PrivWaNet", "decompressed libs patched on disk; app self-restart needed");
        return 1;
    }
    return 0;
}

JNIEXPORT void JNICALL Java_com_privwa_Overlay_nativeSetTarget(JNIEnv *env, jclass clazz, jstring ip, jint port) {
    (void)clazz;
    install_hooks();
    const char *cip = (*env)->GetStringUTFChars(env, ip, NULL);
    if (cip) {
        struct in_addr a;
        if (inet_pton(AF_INET, cip, &a) == 1) {
            __atomic_store_n(&g_target_ip_be, a.s_addr, __ATOMIC_SEQ_CST);
            __atomic_store_n(&g_target_port, (int)port, __ATOMIC_SEQ_CST);
            __android_log_print(ANDROID_LOG_ERROR, "PrivWaNet", "target set %s:%d", cip, port);
        }
        (*env)->ReleaseStringUTFChars(env, ip, cip);
    }
}
