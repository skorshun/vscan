#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "net/conn.h"
#include "net/tls.h"
#include "util/log.h"
#include "util/time_utils.h"

#define IO_TIMEOUT_MS 2000
#define IDLE_MS       100

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            failures++;                                                          \
        }                                                                        \
    } while (0)

/* ---- a real TLS server on the other end of a socketpair ------------------ */

/* How the test server ends the conversation after answering "pong". */
enum server_ending {
    SERVER_CLOSE_NOTIFY, /* proper TLS shutdown, then close */
    SERVER_ABRUPT_CLOSE, /* close the socket without close_notify */
    SERVER_HOLD          /* stay silent until the client closes */
};

struct server {
    SSL_CTX *ctx;
    int fd;
    enum server_ending ending;
    char request[16];   /* what the client sent */
    char sni[64];       /* the server name the client sent, "" if none */
    int handshake_ok;
};

static SSL_CTX *server_ctx = NULL;
static SSL_CTX *legacy_server_ctx = NULL; /* speaks only TLS 1.0 */

#define DAY (24L * 3600L)

enum cert_signer {
    SIGNER_SELF,  /* self-signed */
    SIGNER_CA,    /* issued by a separate "vscan-ca" key */
    SIGNER_FORGED /* claims to be self-issued, but signed by another key */
};

/* What the generated server certificate looks like. */
struct cert_options {
    const char *common_name;
    const char *alt_names; /* OpenSSL syntax, "DNS:a,IP:1.2.3.4"; NULL for none */
    long valid_from;       /* seconds relative to now */
    long valid_until;
    enum cert_signer signer;
    int legacy;            /* the server speaks only TLS 1.0 */
};

static const struct cert_options DEFAULT_CERT = {
    "vscan-test", "DNS:lab.test,IP:127.0.0.1", 0, 3600, SIGNER_SELF, 0
};

static int add_alt_names(X509 *cert, const char *alt_names)
{
    if (alt_names == NULL) {
        return 0;
    }
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, alt_names);
    int ok = ext != NULL && X509_add_ext(cert, ext, -1) == 1;
    X509_EXTENSION_free(ext);
    return ok ? 0 : -1;
}

/* Sets the issuer name and signs the certificate as `signer` says. */
static int sign_cert(X509 *cert, EVP_PKEY *key, enum cert_signer signer)
{
    X509_NAME *ca_name = X509_NAME_new();
    EVP_PKEY *other_key = signer != SIGNER_SELF ? EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256")
                                                : NULL;
    int ok = ca_name != NULL && (signer == SIGNER_SELF || other_key != NULL);

    if (ok && signer == SIGNER_CA) {
        ok = X509_NAME_add_entry_by_txt(ca_name, "CN", MBSTRING_ASC,
                                        (const unsigned char *)"vscan-ca", -1, -1, 0) == 1 &&
             X509_set_issuer_name(cert, ca_name) == 1;
    } else if (ok) {
        ok = X509_set_issuer_name(cert, X509_get_subject_name(cert)) == 1;
    }
    ok = ok && X509_sign(cert, signer == SIGNER_SELF ? key : other_key, EVP_sha256()) != 0;

    X509_NAME_free(ca_name);
    EVP_PKEY_free(other_key);
    return ok ? 0 : -1;
}

/* A throwaway certificate, so the test needs no files. */
static SSL_CTX *make_server_ctx(const struct cert_options *options)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *cert = X509_new();

    if (ctx == NULL || key == NULL || cert == NULL) {
        goto fail;
    }
    if (options->legacy && (SSL_CTX_set_max_proto_version(ctx, TLS1_VERSION) != 1 ||
                            SSL_CTX_set_cipher_list(ctx, "DEFAULT:@SECLEVEL=0") != 1)) {
        goto fail;
    }
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), options->valid_from);
    X509_gmtime_adj(X509_getm_notAfter(cert), options->valid_until);
    X509_set_pubkey(cert, key);
    X509_NAME_add_entry_by_txt(X509_get_subject_name(cert), "CN", MBSTRING_ASC,
                               (const unsigned char *)options->common_name, -1, -1, 0);
    if (add_alt_names(cert, options->alt_names) != 0 ||
        sign_cert(cert, key, options->signer) != 0 ||
        SSL_CTX_use_certificate(ctx, cert) != 1 || SSL_CTX_use_PrivateKey(ctx, key) != 1) {
        goto fail;
    }
    X509_free(cert);
    EVP_PKEY_free(key);
    return ctx;

fail:
    ERR_print_errors_fp(stderr);
    X509_free(cert);
    EVP_PKEY_free(key);
    SSL_CTX_free(ctx);
    return NULL;
}

/* Blocking server: handshake, read "ping", answer "pong", end as configured. */
static void *server_main(void *arg)
{
    struct server *server = arg;
    SSL *ssl = SSL_new(server->ctx);

    if (ssl == NULL || SSL_set_fd(ssl, server->fd) != 1 || SSL_accept(ssl) != 1) {
        goto done;
    }
    server->handshake_ok = 1;

    const char *sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    snprintf(server->sni, sizeof(server->sni), "%s", sni != NULL ? sni : "");

    size_t n = 0;
    if (SSL_read_ex(ssl, server->request, sizeof(server->request) - 1, &n) == 1) {
        server->request[n] = '\0';
    }
    SSL_write_ex(ssl, "pong", 4, &n);

    if (server->ending == SERVER_HOLD) {
        char scratch[16] = "";
        SSL_read_ex(ssl, scratch, sizeof(scratch), &n); /* returns when the client closes */
    } else if (server->ending == SERVER_CLOSE_NOTIFY) {
        SSL_shutdown(ssl);
    }

done:
    SSL_free(ssl);
    close(server->fd);
    ERR_clear_error();
    return NULL;
}

/* fds[0]: non-blocking client end, like the scanner's sockets; fds[1]: peer. */
static int make_socketpair(int fds[2])
{
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        return -1;
    }
    int flags = fcntl(fds[0], F_GETFL, 0);
    return fcntl(fds[0], F_SETFL, flags | O_NONBLOCK);
}

static int start_server(struct server *server, pthread_t *thread, int fds[2], SSL_CTX *ctx,
                        enum server_ending ending)
{
    memset(server, 0, sizeof(*server));
    if (make_socketpair(fds) != 0) {
        return -1;
    }
    server->ctx = ctx;
    server->fd = fds[1];
    server->ending = ending;
    return pthread_create(thread, NULL, server_main, server) == 0 ? 0 : -1;
}

/* ---- tests ---------------------------------------------------------------- */

static void test_context_lifecycle(void)
{
    struct tls_context *context = tls_context_create();
    CHECK(context != NULL);
    tls_context_destroy(context);
    tls_context_destroy(NULL);
    tls_session_destroy(NULL);
}

static void test_roundtrip(struct tls_context *context, enum server_ending ending)
{
    struct server server;
    pthread_t thread;
    int fds[2] = { -1, -1 };
    struct tls_session *session = NULL;
    char buf[16] = "";

    if (start_server(&server, &thread, fds, server_ctx, ending) != 0) {
        CHECK(!"cannot start the test server");
        return;
    }

    CHECK(tls_connect(context, fds[0], "lab.test", IO_TIMEOUT_MS, &session) == TLS_OK);
    CHECK(session != NULL);
    if (session != NULL) {
        CHECK(tls_send_all(session, "ping", 4, IO_TIMEOUT_MS) == 0);

        double start = time_now_seconds();
        ssize_t n = tls_recv_some(session, buf, sizeof(buf), IO_TIMEOUT_MS, IDLE_MS);
        CHECK(n == 4 && memcmp(buf, "pong", 4) == 0);
        /* A silent but open peer must end the read after IDLE_MS, not the timeout. */
        CHECK(time_now_seconds() - start < 1.0);

        /* After the server closed, with or without close_notify, there is
         * simply no more data: that is not an error. */
        if (ending != SERVER_HOLD) {
            CHECK(tls_recv_some(session, buf, sizeof(buf), IO_TIMEOUT_MS, IDLE_MS) == 0);
        }
    }
    tls_session_destroy(session);
    close(fds[0]);
    pthread_join(thread, NULL);

    CHECK(server.handshake_ok);
    CHECK(strcmp(server.request, "ping") == 0);
    CHECK(strcmp(server.sni, "lab.test") == 0);
}

/* Decrypted bytes left inside OpenSSL must be returned without waiting on poll(). */
static void test_recv_returns_buffered_bytes(struct tls_context *context)
{
    struct server server;
    pthread_t thread;
    int fds[2] = { -1, -1 };
    struct tls_session *session = NULL;
    char buf[4] = "";

    if (start_server(&server, &thread, fds, server_ctx, SERVER_HOLD) != 0) {
        CHECK(!"cannot start the test server");
        return;
    }
    CHECK(tls_connect(context, fds[0], NULL, IO_TIMEOUT_MS, &session) == TLS_OK);
    if (session != NULL) {
        CHECK(tls_send_all(session, "ping", 4, IO_TIMEOUT_MS) == 0);
        CHECK(tls_recv_some(session, buf, 2, IO_TIMEOUT_MS, IDLE_MS) == 2);
        CHECK(memcmp(buf, "po", 2) == 0);

        double start = time_now_seconds();
        CHECK(tls_recv_some(session, buf, 2, IO_TIMEOUT_MS, IDLE_MS) == 2);
        CHECK(memcmp(buf, "ng", 2) == 0);
        CHECK(time_now_seconds() - start < 0.5);
    }
    tls_session_destroy(session);
    close(fds[0]);
    pthread_join(thread, NULL);

    CHECK(server.sni[0] == '\0'); /* no server name, no SNI */
}

static void test_ip_address_is_not_sent_as_sni(struct tls_context *context)
{
    struct server server;
    pthread_t thread;
    int fds[2] = { -1, -1 };
    struct tls_session *session = NULL;

    if (start_server(&server, &thread, fds, server_ctx, SERVER_CLOSE_NOTIFY) != 0) {
        CHECK(!"cannot start the test server");
        return;
    }
    CHECK(tls_connect(context, fds[0], "127.0.0.1", IO_TIMEOUT_MS, &session) == TLS_OK);
    if (session != NULL) {
        CHECK(tls_send_all(session, "ping", 4, IO_TIMEOUT_MS) == 0);
    }
    tls_session_destroy(session);
    close(fds[0]);
    pthread_join(thread, NULL);

    CHECK(server.handshake_ok);
    CHECK(server.sni[0] == '\0');
}

/* Outdated servers are exactly what a scanner must still be able to reach. */
static void test_legacy_tls10_server(struct tls_context *context)
{
    struct server server;
    pthread_t thread;
    int fds[2] = { -1, -1 };
    struct tls_session *session = NULL;

    if (start_server(&server, &thread, fds, legacy_server_ctx, SERVER_CLOSE_NOTIFY) != 0) {
        CHECK(!"cannot start the test server");
        return;
    }
    CHECK(tls_connect(context, fds[0], NULL, IO_TIMEOUT_MS, &session) == TLS_OK);
    if (session != NULL) {
        CHECK(tls_send_all(session, "ping", 4, IO_TIMEOUT_MS) == 0);
    }
    tls_session_destroy(session);
    close(fds[0]);
    pthread_join(thread, NULL);

    CHECK(server.handshake_ok);
}

/* A service that talks first with a plain-text banner is not TLS. */
static void test_plain_text_peer(struct tls_context *context)
{
    int fds[2] = { -1, -1 };
    struct tls_session *session = NULL;
    const char banner[] = "SSH-2.0-OpenSSH_9.6\r\n";

    CHECK(make_socketpair(fds) == 0);
    CHECK(write(fds[1], banner, sizeof(banner) - 1) == (ssize_t)(sizeof(banner) - 1));

    CHECK(tls_connect(context, fds[0], NULL, IO_TIMEOUT_MS, &session) == TLS_NOT_TLS);
    CHECK(session == NULL);
    close(fds[0]);
    close(fds[1]);
}

static void test_peer_closes(struct tls_context *context)
{
    int fds[2] = { -1, -1 };
    struct tls_session *session = NULL;

    CHECK(make_socketpair(fds) == 0);
    close(fds[1]);

    CHECK(tls_connect(context, fds[0], NULL, IO_TIMEOUT_MS, &session) == TLS_NOT_TLS);
    CHECK(session == NULL);
    close(fds[0]);
}

/* A peer that accepts the connection but never answers must not block the scan. */
static void test_silent_peer_times_out(struct tls_context *context)
{
    int fds[2] = { -1, -1 };
    struct tls_session *session = NULL;

    CHECK(make_socketpair(fds) == 0);

    double start = time_now_seconds();
    CHECK(tls_connect(context, fds[0], NULL, 200, &session) == TLS_TIMEOUT);
    double elapsed = time_now_seconds() - start;
    CHECK(elapsed >= 0.15 && elapsed < 1.0);
    CHECK(session == NULL);
    close(fds[0]);
    close(fds[1]);
}

/* A conn built on a TLS session must send and read through TLS, not the raw socket. */
static void test_conn_over_tls(struct tls_context *context)
{
    struct server server;
    pthread_t thread;
    int fds[2] = { -1, -1 };
    struct tls_session *session = NULL;
    char buf[16] = "";

    if (start_server(&server, &thread, fds, server_ctx, SERVER_CLOSE_NOTIFY) != 0) {
        CHECK(!"cannot start the test server");
        return;
    }
    CHECK(tls_connect(context, fds[0], NULL, IO_TIMEOUT_MS, &session) == TLS_OK);
    if (session != NULL) {
        struct conn conn = conn_tls(fds[0], session);
        CHECK(conn_send_all(&conn, "ping", 4, IO_TIMEOUT_MS) == 0);
        CHECK(conn_recv_some(&conn, buf, sizeof(buf), IO_TIMEOUT_MS, IDLE_MS) == 4);
        CHECK(memcmp(buf, "pong", 4) == 0);
    }
    tls_session_destroy(session);
    close(fds[0]);
    pthread_join(thread, NULL);

    CHECK(strcmp(server.request, "ping") == 0);
}

/* Handshake with a server using `ctx`, exchange ping/pong, collect tls_info. */
static int fetch_info(struct tls_context *context, SSL_CTX *ctx, struct tls_info *info)
{
    struct server server;
    pthread_t thread;
    int fds[2] = { -1, -1 };
    struct tls_session *session = NULL;
    char buf[8] = "";
    int status = -1;

    if (start_server(&server, &thread, fds, ctx, SERVER_CLOSE_NOTIFY) != 0) {
        return -1;
    }
    if (tls_connect(context, fds[0], NULL, IO_TIMEOUT_MS, &session) == TLS_OK) {
        status = tls_session_info(session, info);
        tls_send_all(session, "ping", 4, IO_TIMEOUT_MS);
        tls_recv_some(session, buf, sizeof(buf), IO_TIMEOUT_MS, IDLE_MS);
    }
    tls_session_destroy(session);
    close(fds[0]);
    pthread_join(thread, NULL);
    return status;
}

static void today_utc(char *out, size_t size, long offset)
{
    time_t now = time(NULL) + offset;
    struct tm tm = {0};
    gmtime_r(&now, &tm);
    strftime(out, size, "%Y-%m-%d", &tm);
}

static void test_session_info(struct tls_context *context)
{
    struct tls_info info;
    char today[16] = "";

    memset(&info, 0xAA, sizeof(info)); /* every field must be overwritten */
    CHECK(fetch_info(context, server_ctx, &info) == 0);
    CHECK(strcmp(info.version, "TLSv1.3") == 0);
    CHECK(strncmp(info.cipher, "TLS_", 4) == 0);
    CHECK(info.has_certificate);

    const struct tls_certificate *cert = &info.certificate;
    CHECK(strcmp(cert->subject, "CN=vscan-test") == 0);
    CHECK(strcmp(cert->issuer, "CN=vscan-test") == 0);
    CHECK(strcmp(cert->alt_names, "lab.test, 127.0.0.1") == 0);
    today_utc(today, sizeof(today), 0);
    CHECK(strcmp(cert->not_before, today) == 0);
    today_utc(today, sizeof(today), 3600);
    CHECK(strcmp(cert->not_after, today) == 0);
    CHECK(cert->days_left == 0);
    CHECK(!cert->expired);
    CHECK(!cert->not_yet_valid);
    CHECK(cert->self_signed);
    CHECK(strcmp(cert->key_type, "EC") == 0);
    CHECK(cert->key_bits == 256);
    CHECK(strcmp(cert->signature, "ecdsa-with-SHA256") == 0);
}

static void test_legacy_version_is_reported(struct tls_context *context)
{
    struct tls_info info;

    CHECK(fetch_info(context, legacy_server_ctx, &info) == 0);
    CHECK(strcmp(info.version, "TLSv1") == 0);
}

/* Expired, not yet valid, CA-issued, forged and no SAN: the cases a report must flag. */
static void test_certificate_states(struct tls_context *context)
{
    const struct cert_options expired = { "old", NULL, -10 * DAY, -3 * DAY, SIGNER_SELF, 0 };
    const struct cert_options future = { "new", NULL, 2 * DAY, 30 * DAY + 60, SIGNER_SELF, 0 };
    const struct cert_options issued = { "leaf", NULL, 0, 90 * DAY + 60, SIGNER_CA, 0 };
    const struct cert_options forged = { "fake", NULL, 0, 3600, SIGNER_FORGED, 0 };
    struct tls_info info;
    SSL_CTX *ctx = NULL;

    ctx = make_server_ctx(&expired);
    CHECK(ctx != NULL && fetch_info(context, ctx, &info) == 0);
    CHECK(info.certificate.expired && !info.certificate.not_yet_valid);
    CHECK(info.certificate.days_left == -3);
    CHECK(info.certificate.alt_names[0] == '\0');
    SSL_CTX_free(ctx);

    ctx = make_server_ctx(&future);
    CHECK(ctx != NULL && fetch_info(context, ctx, &info) == 0);
    CHECK(info.certificate.not_yet_valid && !info.certificate.expired);
    CHECK(info.certificate.days_left == 30);
    SSL_CTX_free(ctx);

    ctx = make_server_ctx(&issued);
    CHECK(ctx != NULL && fetch_info(context, ctx, &info) == 0);
    CHECK(!info.certificate.self_signed);
    CHECK(strcmp(info.certificate.subject, "CN=leaf") == 0);
    CHECK(strcmp(info.certificate.issuer, "CN=vscan-ca") == 0);
    CHECK(info.certificate.days_left == 90);
    SSL_CTX_free(ctx);

    /* Same name as issuer and subject is not enough: the signature must verify. */
    ctx = make_server_ctx(&forged);
    CHECK(ctx != NULL && fetch_info(context, ctx, &info) == 0);
    CHECK(strcmp(info.certificate.subject, info.certificate.issuer) == 0);
    CHECK(!info.certificate.self_signed);
    SSL_CTX_free(ctx);
}

/* Certificate text is attacker-controlled: it must come out printable. */
static void test_hostile_names_are_escaped(struct tls_context *context)
{
    const struct cert_options hostile = {
        /* "\x01" "b": a hex escape is greedy, "\x01b" would be one byte 0x1b. */
        "evil\r\n\x1b[31m", "DNS:a\x01" "b", 0, 3600, SIGNER_SELF, 0
    };
    struct tls_info info;
    SSL_CTX *ctx = make_server_ctx(&hostile);

    CHECK(ctx != NULL && fetch_info(context, ctx, &info) == 0);
    CHECK(strcmp(info.certificate.subject, "CN=evil\\r\\n\\x1b[31m") == 0);
    CHECK(strcmp(info.certificate.alt_names, "a\\x01b") == 0);
    SSL_CTX_free(ctx);
}

static void test_result_names(void)
{
    CHECK(strcmp(tls_result_to_string(TLS_OK), "ok") == 0);
    CHECK(strcmp(tls_result_to_string(TLS_NOT_TLS), "not tls") == 0);
    CHECK(strcmp(tls_result_to_string(TLS_TIMEOUT), "timeout") == 0);
    CHECK(strcmp(tls_result_to_string(TLS_ERROR), "error") == 0);
}

int main(void)
{
    log_set_level(LOG_LEVEL_NONE);
    signal(SIGPIPE, SIG_IGN); /* as in main.c: writes to a closed peer fail with EPIPE */

    struct cert_options legacy = DEFAULT_CERT;
    legacy.legacy = 1;
    server_ctx = make_server_ctx(&DEFAULT_CERT);
    legacy_server_ctx = make_server_ctx(&legacy);
    struct tls_context *context = tls_context_create();
    if (server_ctx == NULL || legacy_server_ctx == NULL || context == NULL) {
        printf("tls tests: cannot set up OpenSSL\n");
        return EXIT_FAILURE;
    }

    test_context_lifecycle();
    test_roundtrip(context, SERVER_CLOSE_NOTIFY);
    test_roundtrip(context, SERVER_ABRUPT_CLOSE);
    test_roundtrip(context, SERVER_HOLD);
    test_recv_returns_buffered_bytes(context);
    test_ip_address_is_not_sent_as_sni(context);
    test_legacy_tls10_server(context);
    test_plain_text_peer(context);
    test_peer_closes(context);
    test_silent_peer_times_out(context);
    test_conn_over_tls(context);
    test_session_info(context);
    test_legacy_version_is_reported(context);
    test_certificate_states(context);
    test_hostile_names_are_escaped(context);
    test_result_names();

    tls_context_destroy(context);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(legacy_server_ctx);

    if (failures > 0) {
        printf("tls tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("tls tests: all passed\n");
    return EXIT_SUCCESS;
}
