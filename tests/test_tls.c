#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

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

/* A throwaway self-signed certificate, so the test needs no files. */
static SSL_CTX *make_server_ctx(int legacy)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *cert = X509_new();

    if (ctx == NULL || key == NULL || cert == NULL) {
        goto fail;
    }
    if (legacy && (SSL_CTX_set_max_proto_version(ctx, TLS1_VERSION) != 1 ||
                   SSL_CTX_set_cipher_list(ctx, "DEFAULT:@SECLEVEL=0") != 1)) {
        goto fail;
    }
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
    X509_set_pubkey(cert, key);
    X509_NAME_add_entry_by_txt(X509_get_subject_name(cert), "CN", MBSTRING_ASC,
                               (const unsigned char *)"vscan-test", -1, -1, 0);
    X509_set_issuer_name(cert, X509_get_subject_name(cert));
    if (X509_sign(cert, key, EVP_sha256()) == 0 || SSL_CTX_use_certificate(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, key) != 1) {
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

    server_ctx = make_server_ctx(0);
    legacy_server_ctx = make_server_ctx(1);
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
