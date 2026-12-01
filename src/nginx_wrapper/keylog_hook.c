#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/ssl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_SOCK_PATH "/var/lib/quic-keys/dpdk.sock"

static int sock_fd = -1;
static struct sockaddr_un sock_addr;
static SSL_CTX_keylog_cb_func orig_keylog_cb = NULL;

static char cached_debug_path[PATH_MAX] = {0};
static char cached_sock_path[sizeof(sock_addr.sun_path)] = {0};
static int config_initialized = 0;

static void init_config_once(void) {
    if (config_initialized) {
        return;
    }
    config_initialized = 1;

    const char *dbg = getenv("DEBUG_SSL_NGINX");
    if (dbg && dbg[0] != '\0') {
        size_t dbg_len = strlen(dbg);
        if (dbg_len < sizeof(cached_debug_path)) {
            memcpy(cached_debug_path, dbg, dbg_len + 1);
        }
    }

    const char *sock = getenv("NGINX_KEYS_SOCK_PATH");
    if (sock && sock[0] != '\0') {
        size_t sock_len = strlen(sock);
        if (sock_len < sizeof(cached_sock_path)) {
            memcpy(cached_sock_path, sock, sock_len + 1);
            return;
        }
    }
    memcpy(cached_sock_path, DEFAULT_SOCK_PATH, sizeof(DEFAULT_SOCK_PATH));
}

static int is_debug_enabled(void) {
    init_config_once();
    return cached_debug_path[0] != '\0';
}

static void append_log(const char *format, ...) {
    if (!is_debug_enabled()) {
        return;
    }

    time_t now = time(NULL);
    struct tm tm_info;
    char ts[32];
    if (localtime_r(&now, &tm_info)) {
        strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_info);
    } else {
        snprintf(ts, sizeof(ts), "0000-00-00 00:00:00");
    }

    char body[448];
    va_list args;
    va_start(args, format);
    int body_len = vsnprintf(body, sizeof(body), format, args);
    va_end(args);

    if (body_len <= 0) {
        return;
    }

    char line[512];
    int len = snprintf(line, sizeof(line), "%s %d %s", ts, getpid(), body);
    if (len <= 0) {
        return;
    }

    int fd = open(cached_debug_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t to_write = ((size_t)len < sizeof(line)) ? (size_t)len : (sizeof(line) - 1);
        ssize_t written = write(fd, line, to_write);
        (void)written;
        close(fd);
    }
}

static void init_ipc(void) {
    if (sock_fd >= 0) {
        return;
    }

    init_config_once();

    sock_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sock_fd < 0) {
        append_log("socket(AF_UNIX) failed: %s\n", strerror(errno));
        return;
    }

    memset(&sock_addr, 0, sizeof(sock_addr));
    sock_addr.sun_family = AF_UNIX;
    memcpy(sock_addr.sun_path, cached_sock_path, sizeof(sock_addr.sun_path));
}

static void keylog_cb(const SSL *ssl, const char *line) {
    if (is_debug_enabled()) {
        char label[64] = {0};
        char client_random[128] = {0};
        if (sscanf(line, "%63s %127s", label, client_random) == 2) {
            append_log("keylog_cb: %s client_random=%s\n", label, client_random);
        } else {
            append_log("function keylog_cb called\n");
        }
    }

    /* Transmit 1-RTT application traffic secrets to DPDK via AF_UNIX datagram */
    if (strncmp(line, "CLIENT_TRAFFIC_SECRET_0", 23) == 0 ||
        strncmp(line, "SERVER_TRAFFIC_SECRET_0", 23) == 0) {
        init_ipc();
        if (sock_fd >= 0) {
            ssize_t sent = sendto(sock_fd, line, strlen(line), MSG_DONTWAIT,
                                  (struct sockaddr *)&sock_addr, sizeof(sock_addr));
            if (sent < 0) {
                append_log("sendto(%s) failed: %s\n", cached_sock_path, strerror(errno));
            } else {
                append_log("sent %zd bytes to %s\n", sent, cached_sock_path);
            }
        }
    }

    /* Chain to NGINX's internal QUIC compat callback so HTTP/3 continues working */
    if (orig_keylog_cb) {
        orig_keylog_cb(ssl, line);
    }
}

void SSL_CTX_set_keylog_callback(SSL_CTX *ctx, SSL_CTX_keylog_cb_func cb) {
    append_log("function SSL_CTX_set_keylog_callback called\n");

    void (*real_set_cb)(SSL_CTX *, SSL_CTX_keylog_cb_func) =
        dlsym(RTLD_NEXT, "SSL_CTX_set_keylog_callback");

    if (cb && cb != keylog_cb) {
        orig_keylog_cb = cb;
    }
    if (real_set_cb) {
        real_set_cb(ctx, keylog_cb);
    }
}

SSL_CTX *SSL_CTX_new(const SSL_METHOD *meth) {
    SSL_CTX *(*orig_SSL_CTX_new)(const SSL_METHOD *) =
        dlsym(RTLD_NEXT, "SSL_CTX_new");
    void (*real_set_cb)(SSL_CTX *, SSL_CTX_keylog_cb_func) =
        dlsym(RTLD_NEXT, "SSL_CTX_set_keylog_callback");

    SSL_CTX *ctx = orig_SSL_CTX_new(meth);
    append_log("SSL_CTX_new: ctx=%p real_set_cb=%p\n", (void *)ctx, (void *)real_set_cb);
    if (ctx && real_set_cb) {
        real_set_cb(ctx, keylog_cb);
    }
    return ctx;
}

SSL *SSL_new(SSL_CTX *ctx) {
    SSL *(*orig_SSL_new)(SSL_CTX *) = dlsym(RTLD_NEXT, "SSL_new");
    SSL *ssl = orig_SSL_new(ctx);

    if (is_debug_enabled()) {
        SSL_CTX_keylog_cb_func cur = ctx ? SSL_CTX_get_keylog_callback(ctx) : NULL;
        append_log("SSL_new: ssl=%p ctx=%p cur_cb=%p expected_cb=%p\n",
                   (void *)ssl, (void *)ctx, (void *)cur, (void *)keylog_cb);
    }
    return ssl;
}

__attribute__((constructor))
static void library_loaded(void) {
    init_config_once();
    append_log("library imported (sock=%s)\n", cached_sock_path);
}