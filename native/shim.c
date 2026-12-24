// Narrow native shim: sockets with fd passing, OpenSSL, libavcodec, shared framebuffer maps.
// Every function returns >= 0 on success and -errno (or a documented negative code) on failure.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <libavcodec/avcodec.h>
#include <libavutil/hwcontext.h>
#include <libavutil/imgutils.h>
#include <libavutil/opt.h>

// ---------------------------------------------------------------- basics

int64_t np_now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}
int64_t np_unix_time(void) { return (int64_t)time(NULL); }
void np_sleep_us(uint32_t us) { usleep(us); }
int32_t np_random(uint8_t *p, size_t n) { return getrandom(p, n, 0) == (ssize_t)n ? 0 : -EIO; }
void np_log(const uint8_t *p, size_t n) { if (write(2, p, n) < 0) {} }
int32_t np_getpid(void) { return getpid(); }
int32_t np_getuid(void) { return getuid(); }

static volatile sig_atomic_t g_stop;
static void on_term(int s) { (void)s; g_stop = 1; }
void np_init(void) {
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa = {.sa_handler = on_term};
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
}
int32_t np_stopped(void) { return g_stop; }

static int nonblock(int fd) {
    int f = fcntl(fd, F_GETFL);
    return f < 0 || fcntl(fd, F_SETFL, f | O_NONBLOCK) < 0 ? -errno : 0;
}
int32_t np_nonblock(int32_t fd) { return nonblock(fd); }
int32_t np_close(int32_t fd) { return close(fd) < 0 ? -errno : 0; }
/* An anonymous file of a fixed size, for images handed to QEMU as a descriptor. */
int32_t np_memfd(uint64_t size) {
    int fd = memfd_create("vmrdpd", MFD_CLOEXEC);
    if (fd < 0) return -errno;
    if (ftruncate(fd, (off_t)size) < 0) { int e = errno; close(fd); return -e; }
    return fd;
}
/* A second, read-only descriptor for the same file; its holder cannot write through it. */
int32_t np_reopen_ro(int32_t fd) {
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    int r = open(path, O_RDONLY | O_CLOEXEC);
    return r < 0 ? -errno : r;
}
int64_t np_pwrite(int32_t fd, const uint8_t *p, size_t n, uint64_t off) {
    ssize_t r = pwrite(fd, p, n, (off_t)off);
    return r < 0 ? -errno : r;
}
int32_t np_dup(int32_t fd) { int r = fcntl(fd, F_DUPFD_CLOEXEC, 3); return r < 0 ? -errno : r; }

// ---------------------------------------------------------------- sockets

int32_t np_unix_connect(const char *path) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    size_t n = strlen(path);
    if (n >= sizeof a.sun_path) return -ENAMETOOLONG;
    memcpy(a.sun_path, path, n);
    socklen_t len = offsetof(struct sockaddr_un, sun_path) + n + (path[0] != '@');
    if (path[0] == '@') a.sun_path[0] = 0;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    if (connect(fd, (struct sockaddr *)&a, len) < 0) { int e = errno; close(fd); return -e; }
    return fd;
}
int32_t np_unix_listen(const char *path) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    size_t n = strlen(path);
    if (n >= sizeof a.sun_path) return -ENAMETOOLONG;
    memcpy(a.sun_path, path, n);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct stat st;
    if (lstat(path, &st) == 0 && S_ISSOCK(st.st_mode)) unlink(path);
    mode_t m = umask(0177);
    int r = bind(fd, (struct sockaddr *)&a, sizeof a);
    umask(m);
    if (r < 0 || listen(fd, 64) < 0) { int e = errno; close(fd); return -e; }
    nonblock(fd);
    return fd;
}
// Both ends of a stream pair: low 32 bits first, high 32 bits second.
int64_t np_socketpair(void) {
    int s[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, s) < 0) return -errno;
    return (int64_t)s[0] | ((int64_t)s[1] << 32);
}
static void tune_tcp(int fd) {
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
}
int32_t np_tcp_listen(const char *host, const char *port) {
    struct addrinfo h = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM, .ai_flags = AI_PASSIVE}, *r, *p;
    if (getaddrinfo(host[0] ? host : NULL, port, &h, &r)) return -EADDRNOTAVAIL;
    int err = EADDRNOTAVAIL;
    for (p = r; p; p = p->ai_next) {
        int fd = socket(p->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
        if (fd < 0) { err = errno; continue; }
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (bind(fd, p->ai_addr, p->ai_addrlen) == 0 && listen(fd, 64) == 0) {
            nonblock(fd);
            freeaddrinfo(r);
            return fd;
        }
        err = errno;
        close(fd);
    }
    freeaddrinfo(r);
    return -err;
}
int32_t np_accept(int32_t fd, uint8_t *peer, size_t cap) {
    struct sockaddr_storage a;
    socklen_t n = sizeof a;
    int c = accept4(fd, (struct sockaddr *)&a, &n, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (c < 0) return -errno;
    if (a.ss_family == AF_INET || a.ss_family == AF_INET6) tune_tcp(c);
    memset(peer, 0, cap);
    if (a.ss_family == AF_UNIX) snprintf((char *)peer, cap, "unix");
    else getnameinfo((struct sockaddr *)&a, n, (char *)peer, cap, NULL, 0, NI_NUMERICHOST);
    return c;
}
// Resolves (blocking) and connects within timeout_ms. The socket comes back non-blocking.
int32_t np_tcp_connect(const char *host, const char *port, int32_t timeout_ms) {
    struct addrinfo h = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM}, *r, *p;
    if (getaddrinfo(host, port, &h, &r)) return -EHOSTUNREACH;
    int err = EHOSTUNREACH;
    for (p = r; p; p = p->ai_next) {
        int fd = socket(p->ai_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0) { err = errno; continue; }
        int rc = connect(fd, p->ai_addr, p->ai_addrlen);
        if (rc < 0 && errno == EINPROGRESS) {
            struct pollfd pf = {fd, POLLOUT, 0};
            int n = poll(&pf, 1, timeout_ms);
            socklen_t l = sizeof err;
            if (n == 0) err = ETIMEDOUT;
            else if (n < 0) err = errno;
            else { getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l); if (!err) rc = 0; }
        } else if (rc < 0) err = errno;
        if (rc == 0) { tune_tcp(fd); freeaddrinfo(r); return fd; }
        close(fd);
    }
    freeaddrinfo(r);
    return -err;
}
int64_t np_recv(int32_t fd, uint8_t *p, size_t n) {
    ssize_t r;
    do r = recv(fd, p, n, 0); while (r < 0 && errno == EINTR);
    return r < 0 ? -errno : r;
}
int64_t np_send(int32_t fd, const uint8_t *p, size_t n) {
    ssize_t r;
    do r = send(fd, p, n, MSG_NOSIGNAL); while (r < 0 && errno == EINTR);
    return r < 0 ? -errno : r;
}
// events in/out: 1 = readable, 2 = writable, 4 = hangup or error. A negative fd is skipped.
int32_t np_poll(const int32_t *fds, size_t nf, uint8_t *ev, size_t ne, int32_t timeout_ms) {
    struct pollfd p[64];
    if (nf > 64 || ne < nf) return -EINVAL;
    for (size_t i = 0; i < nf; i++) {
        p[i] = (struct pollfd){fds[i], (ev[i] & 1 ? POLLIN : 0) | (ev[i] & 2 ? POLLOUT : 0), 0};
        ev[i] = 0;
    }
    int r = poll(p, nf, timeout_ms);
    if (r < 0) return errno == EINTR ? 0 : -errno;
    for (size_t i = 0; i < nf; i++)
        ev[i] = (p[i].revents & POLLIN ? 1 : 0) | (p[i].revents & POLLOUT ? 2 : 0) |
                (p[i].revents & (POLLHUP | POLLERR | POLLNVAL) ? 4 : 0);
    return r;
}
// Sends bytes with one attached descriptor.
int64_t np_send_fd(int32_t fd, const uint8_t *p, size_t n, int32_t pass) {
    char c[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec io = {(void *)p, n};
    struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &pass, sizeof(int));
    ssize_t r;
    do r = sendmsg(fd, &m, MSG_NOSIGNAL); while (r < 0 && errno == EINTR);
    return r < 0 ? -errno : r;
}
// Receives bytes and up to nf descriptors; *got is the number stored.
int64_t np_recv_fds(int32_t fd, uint8_t *p, size_t n, int32_t *fds, size_t nf, uint32_t *got) {
    char c[CMSG_SPACE(sizeof(int) * 16)];
    struct iovec io = {p, n};
    struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
    ssize_t r;
    *got = 0;
    do r = recvmsg(fd, &m, MSG_CMSG_CLOEXEC); while (r < 0 && errno == EINTR);
    if (r < 0) return -errno;
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
        if (h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS) continue;
        size_t k = (h->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < k; i++) {
            int f;
            memcpy(&f, CMSG_DATA(h) + i * sizeof(int), sizeof f);
            if (*got < nf) fds[(*got)++] = f;
            else close(f);
        }
    }
    return r;
}

// ---------------------------------------------------------------- shared framebuffer

struct map { uint8_t *p; size_t n; };
uint64_t np_map_open(int32_t fd, uint64_t size) {
    struct stat st;
    // A map past the end of the file would fault on read, so check the size first.
    if (size == 0 || fstat(fd, &st) < 0 || (st.st_size > 0 && (uint64_t)st.st_size < size)) return 0;
    void *p = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) return 0;
    struct map *m = malloc(sizeof *m);
    if (!m) { munmap(p, size); return 0; }
    *m = (struct map){p, size};
    return (uint64_t)(uintptr_t)m;
}
void np_map_close(uint64_t h) {
    struct map *m = (void *)(uintptr_t)h;
    if (m) { munmap(m->p, m->n); free(m); }
}
int32_t np_map_rect(uint64_t h, uint64_t off, uint32_t stride, uint32_t row, uint32_t rows,
                    uint8_t *d, size_t dn, uint64_t doff, uint32_t dstride) {
    struct map *m = (void *)(uintptr_t)h;
    if (!m || !rows) return -EINVAL;
    if (off + (uint64_t)stride * (rows - 1) + row > m->n) return -ERANGE;
    if (doff + (uint64_t)dstride * (rows - 1) + row > dn) return -ERANGE;
    for (uint32_t i = 0; i < rows; i++)
        memcpy(d + doff + (size_t)i * dstride, m->p + off + (size_t)i * stride, row);
    return 0;
}

// ---------------------------------------------------------------- TLS

uint64_t np_tls_server_ctx(const char *cert, const char *key) {
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    if (!c) return 0;
    SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
    SSL_CTX_set_mode(c, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_options(c, SSL_OP_NO_RENEGOTIATION | SSL_OP_IGNORE_UNEXPECTED_EOF);
    if (SSL_CTX_use_certificate_chain_file(c, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(c, key, SSL_FILETYPE_PEM) != 1 || SSL_CTX_check_private_key(c) != 1) {
        SSL_CTX_free(c);
        return 0;
    }
    return (uint64_t)(uintptr_t)c;
}
// verify: 0 = accept any certificate, 1 = system trust store.
uint64_t np_tls_client_ctx(int32_t verify) {
    SSL_CTX *c = SSL_CTX_new(TLS_client_method());
    if (!c) return 0;
    SSL_CTX_set_mode(c, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_options(c, SSL_OP_IGNORE_UNEXPECTED_EOF);
    if (verify) {
        SSL_CTX_set_default_verify_paths(c);
        SSL_CTX_set_verify(c, SSL_VERIFY_PEER, NULL);
    } else {
        // Inspecting old servers needs old protocol versions and small keys.
        SSL_CTX_set_min_proto_version(c, TLS1_VERSION);
        SSL_CTX_set_security_level(c, 0);
        SSL_CTX_set_cipher_list(c, "ALL:@SECLEVEL=0");
    }
    return (uint64_t)(uintptr_t)c;
}
void np_tls_ctx_free(uint64_t c) { SSL_CTX_free((SSL_CTX *)(uintptr_t)c); }
uint64_t np_tls_new(uint64_t ctx, int32_t fd, int32_t server, const char *host) {
    SSL *s = SSL_new((SSL_CTX *)(uintptr_t)ctx);
    if (!s) return 0;
    SSL_set_fd(s, fd);
    if (server) SSL_set_accept_state(s);
    else {
        struct in6_addr tmp;
        int ip = inet_pton(AF_INET, host, &tmp) == 1 || inet_pton(AF_INET6, host, &tmp) == 1;
        if (host[0] && !ip) { SSL_set_tlsext_host_name(s, host); SSL_set1_host(s, host); }
        else if (ip) X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(s), host);
        SSL_set_connect_state(s);
    }
    return (uint64_t)(uintptr_t)s;
}
void np_tls_free(uint64_t h) { SSL_free((SSL *)(uintptr_t)h); }
void np_tls_shutdown(uint64_t h) { ERR_clear_error(); SSL_shutdown((SSL *)(uintptr_t)h); }
// Shared result codes: -1 want read, -2 want write, -3 closed, -4 failed.
static int64_t tls_rc(SSL *s, int r) {
    switch (SSL_get_error(s, r)) {
    case SSL_ERROR_WANT_READ: return -1;
    case SSL_ERROR_WANT_WRITE: return -2;
    case SSL_ERROR_ZERO_RETURN: return -3;
    default: return -4;
    }
}
int64_t np_tls_handshake(uint64_t h) {
    SSL *s = (SSL *)(uintptr_t)h;
    ERR_clear_error();
    int r = SSL_do_handshake(s);
    return r == 1 ? 0 : tls_rc(s, r);
}
int64_t np_tls_read(uint64_t h, uint8_t *p, size_t n) {
    SSL *s = (SSL *)(uintptr_t)h;
    ERR_clear_error();
    int r = SSL_read(s, p, n > 1 << 30 ? 1 << 30 : (int)n);
    return r > 0 ? r : tls_rc(s, r);
}
int64_t np_tls_write(uint64_t h, const uint8_t *p, size_t n) {
    SSL *s = (SSL *)(uintptr_t)h;
    if (!n) return 0;
    ERR_clear_error();
    int r = SSL_write(s, p, n > 1 << 30 ? 1 << 30 : (int)n);
    return r > 0 ? r : tls_rc(s, r);
}
int64_t np_tls_error(uint8_t *p, size_t n) {
    unsigned long e = ERR_peek_last_error();
    if (!n) return 0;
    if (!e) { p[0] = 0; return 0; }
    ERR_error_string_n(e, (char *)p, n);
    return (int64_t)strlen((char *)p);
}
int64_t np_tls_version(uint64_t h, uint8_t *p, size_t n) {
    return snprintf((char *)p, n, "%s %s", SSL_get_version((SSL *)(uintptr_t)h),
                    SSL_get_cipher_name((SSL *)(uintptr_t)h));
}
// The raw subjectPublicKey BIT STRING contents, which CredSSP binds to.
static int64_t pubkey_of(X509 *x, uint8_t *p, size_t n) {
    if (!x) return -ENOENT;
    ASN1_BIT_STRING *b = X509_get0_pubkey_bitstr(x);
    if (!b || (size_t)b->length > n) return -EINVAL;
    memcpy(p, b->data, b->length);
    return b->length;
}
int64_t np_tls_pubkey(uint64_t h, int32_t local, uint8_t *p, size_t n) {
    SSL *s = (SSL *)(uintptr_t)h;
    if (local) return pubkey_of(SSL_get_certificate(s), p, n);
    X509 *x = SSL_get1_peer_certificate(s);
    int64_t r = pubkey_of(x, p, n);
    X509_free(x);
    return r;
}
int64_t np_tls_peer_der(uint64_t h, uint8_t *p, size_t n) {
    X509 *x = SSL_get1_peer_certificate((SSL *)(uintptr_t)h);
    if (!x) return -ENOENT;
    int len = i2d_X509(x, NULL);
    int64_t r = -ENOSPC;
    if (len > 0 && (size_t)len <= n) { uint8_t *q = p; r = i2d_X509(x, &q); }
    X509_free(x);
    return r;
}
// "key\tvalue" lines describing a DER certificate.
int64_t np_cert_info(const uint8_t *der, size_t dn, uint8_t *p, size_t n) {
    const uint8_t *q = der;
    X509 *x = d2i_X509(NULL, &q, (long)dn);
    if (!x) return -EINVAL;
    BIO *b = BIO_new(BIO_s_mem());
    BIO_puts(b, "subject\t");
    X509_NAME_print_ex(b, X509_get_subject_name(x), 0, XN_FLAG_RFC2253);
    BIO_puts(b, "\nissuer\t");
    X509_NAME_print_ex(b, X509_get_issuer_name(x), 0, XN_FLAG_RFC2253);
    BIO_puts(b, "\nserial\t");
    i2a_ASN1_INTEGER(b, X509_get0_serialNumber(x));
    BIO_puts(b, "\nnot_before\t");
    ASN1_TIME_print_ex(b, X509_get0_notBefore(x), ASN1_DTFLGS_ISO8601);
    BIO_puts(b, "\nnot_after\t");
    ASN1_TIME_print_ex(b, X509_get0_notAfter(x), ASN1_DTFLGS_ISO8601);
    int day = 0, sec = 0;
    ASN1_TIME_diff(&day, &sec, NULL, X509_get0_notAfter(x));
    BIO_printf(b, "\ndays_left\t%d", day);
    EVP_PKEY *k = X509_get0_pubkey(x);
    BIO_printf(b, "\nkey\t%s %d", k ? EVP_PKEY_get0_type_name(k) : "?", k ? EVP_PKEY_bits(k) : 0);
    BIO_printf(b, "\nsignature\t%s", OBJ_nid2ln(X509_get_signature_nid(x)));
    BIO_printf(b, "\nself_signed\t%s", X509_check_issued(x, x) == X509_V_OK ? "yes" : "no");
    GENERAL_NAMES *sans = X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL);
    for (int i = 0; i < sk_GENERAL_NAME_num(sans); i++) {
        BIO_puts(b, "\nsan\t");
        GENERAL_NAME_print(b, sk_GENERAL_NAME_value(sans, i));
    }
    if (sans) GENERAL_NAMES_free(sans);
    char *data;
    long len = BIO_get_mem_data(b, &data);
    int64_t r = -ENOSPC;
    if ((size_t)len <= n) { memcpy(p, data, len); r = len; }
    BIO_free(b);
    X509_free(x);
    return r;
}
// Writes a new self-signed RSA-2048 certificate; the key file is created 0600.
int32_t np_make_cert(const char *cert, const char *key, const char *cn) {
    EVP_PKEY *k = EVP_RSA_gen(2048);
    X509 *x = X509_new();
    int rc = -EIO, fd = -1;
    FILE *f = NULL;
    if (!k || !x) goto out;
    uint64_t sn;
    if (getrandom(&sn, sizeof sn, 0) != sizeof sn) goto out;
    X509_set_version(x, 2);
    ASN1_INTEGER_set_uint64(X509_get_serialNumber(x), sn >> 1);
    X509_gmtime_adj(X509_getm_notBefore(x), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x), 3650L * 86400);
    X509_set_pubkey(x, k);
    X509_NAME *nm = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_UTF8, (const unsigned char *)cn, -1, -1, 0);
    X509_set_issuer_name(x, nm);
    char san[300];
    snprintf(san, sizeof san, "DNS:%s", cn);
    const struct { int nid; const char *v; } ext[] = {
        {NID_subject_alt_name, san}, {NID_ext_key_usage, "serverAuth"}, {NID_basic_constraints, "CA:FALSE"}};
    for (size_t i = 0; i < 3; i++) {
        X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, ext[i].nid, ext[i].v);
        if (e) { X509_add_ext(x, e, -1); X509_EXTENSION_free(e); }
    }
    if (!X509_sign(x, k, EVP_sha256())) goto out;
    unlink(key);
    fd = open(key, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0 || !(f = fdopen(fd, "w"))) { rc = -errno; if (fd >= 0) close(fd); goto out; }
    int ok = PEM_write_PrivateKey(f, k, NULL, NULL, 0, NULL, NULL);
    if (fclose(f) || !ok) goto out;
    if (!(f = fopen(cert, "w"))) { rc = -errno; goto out; }
    ok = PEM_write_X509(f, x);
    rc = fclose(f) || !ok ? -EIO : 0;
out:
    X509_free(x);
    EVP_PKEY_free(k);
    return rc;
}

// ---------------------------------------------------------------- H.264

// FFmpeg is loaded on first use: linking it would pull in some hundred libraries before a
// connection could be answered, and hosts without it still get lossless graphics.
#define CODEC_FNS(X) \
    X(av_new_packet) X(av_packet_alloc) X(av_packet_free) X(av_packet_unref) X(avcodec_alloc_context3) X(avcodec_find_decoder) X(avcodec_find_encoder_by_name) X(avcodec_free_context) X(avcodec_open2) X(avcodec_receive_frame) X(avcodec_receive_packet) X(avcodec_send_frame) X(avcodec_send_packet)
#define UTIL_FNS(X) \
    X(av_buffer_unref) X(av_frame_alloc) X(av_frame_free) X(av_frame_get_buffer) X(av_frame_make_writable) X(av_hwdevice_ctx_create) X(av_hwframe_ctx_alloc) X(av_hwframe_ctx_init) X(av_hwframe_get_buffer) X(av_hwframe_transfer_data) X(av_image_copy_plane) X(av_image_copy_to_buffer) X(av_image_get_buffer_size) X(av_opt_set) X(av_opt_set_int)
#define X(n) __typeof__(n) *n;
static struct { CODEC_FNS(X) UTIL_FNS(X) } av;
#undef X
#define STR2(x) #x
#define STR(x) STR2(x)
static int av_load(void) {
    static int state; // 0 untried, 1 loaded, -1 missing
    if (state) return state;
    state = -1;
    // Struct layouts follow the major version, so only the one compiled against will do.
    void *c = dlopen("libavcodec.so." STR(LIBAVCODEC_VERSION_MAJOR), RTLD_LAZY | RTLD_LOCAL);
    void *u = dlopen("libavutil.so." STR(LIBAVUTIL_VERSION_MAJOR), RTLD_LAZY | RTLD_LOCAL);
    if (!c || !u) return state;
#define X(n) if (!(av.n = (__typeof__(n) *)dlsym(c, #n))) return state;
    CODEC_FNS(X)
#undef X
#define X(n) if (!(av.n = (__typeof__(n) *)dlsym(u, #n))) return state;
    UTIL_FNS(X)
#undef X
    void (*quiet)(int) = (void (*)(int))dlsym(u, "av_log_set_level");
    if (quiet) quiet(AV_LOG_FATAL);
    return state = 1;
}
#define av_buffer_unref av.av_buffer_unref
#define av_frame_alloc av.av_frame_alloc
#define av_frame_free av.av_frame_free
#define av_frame_get_buffer av.av_frame_get_buffer
#define av_frame_make_writable av.av_frame_make_writable
#define av_hwdevice_ctx_create av.av_hwdevice_ctx_create
#define av_hwframe_ctx_alloc av.av_hwframe_ctx_alloc
#define av_hwframe_ctx_init av.av_hwframe_ctx_init
#define av_hwframe_get_buffer av.av_hwframe_get_buffer
#define av_hwframe_transfer_data av.av_hwframe_transfer_data
#define av_image_copy_plane av.av_image_copy_plane
#define av_image_copy_to_buffer av.av_image_copy_to_buffer
#define av_image_get_buffer_size av.av_image_get_buffer_size
#define av_new_packet av.av_new_packet
#define av_opt_set av.av_opt_set
#define av_opt_set_int av.av_opt_set_int
#define av_packet_alloc av.av_packet_alloc
#define av_packet_free av.av_packet_free
#define av_packet_unref av.av_packet_unref
#define avcodec_alloc_context3 av.avcodec_alloc_context3
#define avcodec_find_decoder av.avcodec_find_decoder
#define avcodec_find_encoder_by_name av.avcodec_find_encoder_by_name
#define avcodec_free_context av.avcodec_free_context
#define avcodec_open2 av.avcodec_open2
#define avcodec_receive_frame av.avcodec_receive_frame
#define avcodec_receive_packet av.avcodec_receive_packet
#define avcodec_send_frame av.avcodec_send_frame
#define avcodec_send_packet av.avcodec_send_packet

struct enc { AVCodecContext *c; AVFrame *f, *hw; AVPacket *p; AVBufferRef *dev; int64_t pts; int w, h; };
void np_enc_close(uint64_t h) {
    struct enc *e = (void *)(uintptr_t)h;
    if (!e) return;
    avcodec_free_context(&e->c);
    av_frame_free(&e->f);
    av_frame_free(&e->hw);
    av_packet_free(&e->p);
    av_buffer_unref(&e->dev);
    free(e);
}
// kind: 1 NVENC, 2 VA-API, 3 x264. dev: a GPU index for NVENC, a render node for VA-API.
uint64_t np_enc_open(int32_t kind, int32_t w, int32_t h, int32_t fps, int32_t qp, const char *dev) {
    static const char *names[] = {"", "h264_nvenc", "h264_vaapi", "libx264"};
    if (kind < 1 || kind > 3 || w < 16 || h < 16 || (w & 1) || (h & 1)) return 0;
    if (av_load() < 0) return 0;
    const AVCodec *cd = avcodec_find_encoder_by_name(names[kind]);
    struct enc *e = calloc(1, sizeof *e);
    if (!cd || !e || !(e->c = avcodec_alloc_context3(cd))) goto bad;
    AVCodecContext *c = e->c;
    e->w = w; e->h = h;
    c->width = w; c->height = h;
    c->time_base = (AVRational){1, fps};
    c->framerate = (AVRational){fps, 1};
    c->gop_size = 1 << 20; // keyframes only on request
    c->max_b_frames = 0;
    c->color_range = AVCOL_RANGE_JPEG;
    c->colorspace = AVCOL_SPC_BT709;
    c->color_primaries = AVCOL_PRI_BT709;
    c->color_trc = AVCOL_TRC_BT709;
    c->pix_fmt = AV_PIX_FMT_NV12;
    c->flags |= AV_CODEC_FLAG_LOW_DELAY;
    if (kind == 1) {
        av_opt_set(c->priv_data, "preset", "p2", 0);
        av_opt_set(c->priv_data, "tune", "ull", 0);
        av_opt_set(c->priv_data, "profile", "high", 0);
        av_opt_set(c->priv_data, "rc", "constqp", 0);
        av_opt_set_int(c->priv_data, "qp", qp, 0);
        av_opt_set_int(c->priv_data, "delay", 0, 0);
        av_opt_set_int(c->priv_data, "zerolatency", 1, 0);
        av_opt_set_int(c->priv_data, "forced-idr", 1, 0);
        av_opt_set_int(c->priv_data, "surfaces", 2, 0);
        if (dev[0]) av_opt_set(c->priv_data, "gpu", dev, 0);
    } else if (kind == 2) {
        av_opt_set(c->priv_data, "rc_mode", "CQP", 0);
        av_opt_set_int(c->priv_data, "qp", qp, 0);
        av_opt_set_int(c->priv_data, "async_depth", 1, 0);
        av_opt_set_int(c->priv_data, "idr_interval", 0, 0);
        if (av_hwdevice_ctx_create(&e->dev, AV_HWDEVICE_TYPE_VAAPI, dev[0] ? dev : NULL, NULL, 0) < 0) goto bad;
        AVBufferRef *fr = av_hwframe_ctx_alloc(e->dev);
        if (!fr) goto bad;
        AVHWFramesContext *fc = (void *)fr->data;
        fc->format = AV_PIX_FMT_VAAPI;
        fc->sw_format = AV_PIX_FMT_NV12;
        fc->width = w; fc->height = h;
        fc->initial_pool_size = 4;
        if (av_hwframe_ctx_init(fr) < 0) { av_buffer_unref(&fr); goto bad; }
        c->hw_frames_ctx = fr;
        c->pix_fmt = AV_PIX_FMT_VAAPI;
    } else {
        av_opt_set(c->priv_data, "preset", "ultrafast", 0);
        av_opt_set(c->priv_data, "tune", "zerolatency", 0);
        av_opt_set_int(c->priv_data, "qp", qp, 0);
        av_opt_set_int(c->priv_data, "forced-idr", 1, 0);
        c->thread_count = 4;
        c->thread_type = FF_THREAD_SLICE;
    }
    if (avcodec_open2(c, cd, NULL) < 0) goto bad;
    if (!(e->f = av_frame_alloc()) || !(e->p = av_packet_alloc())) goto bad;
    e->f->format = AV_PIX_FMT_NV12;
    e->f->width = w; e->f->height = h;
    e->f->color_range = AVCOL_RANGE_JPEG;
    e->f->colorspace = AVCOL_SPC_BT709;
    if (av_frame_get_buffer(e->f, 0) < 0) goto bad;
    if (kind == 2) {
        if (!(e->hw = av_frame_alloc()) || av_hwframe_get_buffer(c->hw_frames_ctx, e->hw, 0) < 0) goto bad;
    }
    return (uint64_t)(uintptr_t)e;
bad:
    np_enc_close((uint64_t)(uintptr_t)e);
    return 0;
}
// Encodes one tightly packed NV12 frame. Returns the Annex B size.
int64_t np_enc_frame(uint64_t h, const uint8_t *nv12, size_t n, int32_t idr, uint8_t *out, size_t cap) {
    struct enc *e = (void *)(uintptr_t)h;
    size_t ys = (size_t)e->w * e->h;
    if (n < ys + ys / 2) return -EINVAL;
    if (av_frame_make_writable(e->f) < 0) return -ENOMEM;
    av_image_copy_plane(e->f->data[0], e->f->linesize[0], nv12, e->w, e->w, e->h);
    av_image_copy_plane(e->f->data[1], e->f->linesize[1], nv12 + ys, e->w, e->w, e->h / 2);
    AVFrame *f = e->f;
    if (e->hw) {
        if (av_hwframe_transfer_data(e->hw, e->f, 0) < 0) return -EIO;
        f = e->hw;
    }
    f->pts = e->pts++;
    f->pict_type = idr ? AV_PICTURE_TYPE_I : AV_PICTURE_TYPE_NONE;
#ifdef AV_FRAME_FLAG_KEY // FFmpeg 6.1 and later
    if (idr) f->flags |= AV_FRAME_FLAG_KEY; else f->flags &= ~AV_FRAME_FLAG_KEY;
#endif
    if (avcodec_send_frame(e->c, f) < 0) return -EIO;
    size_t at = 0;
    for (;;) {
        int r = avcodec_receive_packet(e->c, e->p);
        if (r == AVERROR(EAGAIN)) break;
        if (r < 0) return -EIO;
        if (at + e->p->size > cap) { av_packet_unref(e->p); return -ENOSPC; }
        memcpy(out + at, e->p->data, e->p->size);
        at += e->p->size;
        av_packet_unref(e->p);
    }
    return (int64_t)at;
}

struct dec { AVCodecContext *c; AVFrame *f; AVPacket *p; };
void np_dec_close(uint64_t h) {
    struct dec *d = (void *)(uintptr_t)h;
    if (!d) return;
    avcodec_free_context(&d->c);
    av_frame_free(&d->f);
    av_packet_free(&d->p);
    free(d);
}
uint64_t np_dec_open(void) {
    if (av_load() < 0) return 0;
    const AVCodec *cd = avcodec_find_decoder(AV_CODEC_ID_H264);
    struct dec *d = calloc(1, sizeof *d);
    if (!cd || !d || !(d->c = avcodec_alloc_context3(cd))) goto bad;
    d->c->flags |= AV_CODEC_FLAG_LOW_DELAY;
    d->c->thread_count = 1;
    if (avcodec_open2(d->c, cd, NULL) < 0 || !(d->f = av_frame_alloc()) || !(d->p = av_packet_alloc())) goto bad;
    return (uint64_t)(uintptr_t)d;
bad:
    np_dec_close((uint64_t)(uintptr_t)d);
    return 0;
}
// Decodes one access unit to tightly packed I420. dims gets width, height. 0 = no picture yet.
int64_t np_dec_frame(uint64_t h, const uint8_t *in, size_t n, uint8_t *out, size_t cap, uint32_t *dims, size_t nd) {
    struct dec *d = (void *)(uintptr_t)h;
    if (nd < 2 || av_new_packet(d->p, (int)n) < 0) return -EINVAL;
    memcpy(d->p->data, in, n);
    int r = avcodec_send_packet(d->c, d->p);
    av_packet_unref(d->p);
    if (r < 0) return -EIO;
    r = avcodec_receive_frame(d->c, d->f);
    if (r == AVERROR(EAGAIN)) return 0;
    if (r < 0) return -EIO;
    int w = d->f->width, hh = d->f->height;
    if (d->f->format != AV_PIX_FMT_YUV420P && d->f->format != AV_PIX_FMT_YUVJ420P) return -ENOTSUP;
    int need = av_image_get_buffer_size(AV_PIX_FMT_YUV420P, w, hh, 1);
    if (need < 0 || (size_t)need > cap) return -ENOSPC;
    dims[0] = w; dims[1] = hh;
    av_image_copy_to_buffer(out, need, (const uint8_t *const *)d->f->data, d->f->linesize, AV_PIX_FMT_YUV420P, w, hh, 1);
    return need;
}
