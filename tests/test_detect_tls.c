/*
 * TLS detection against real servers on 127.0.0.1 (ports chosen by the
 * kernel), so the test needs no outside network. Each server runs in its own
 * thread and counts the connections it accepted.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "fingerprint/matcher.h"
#include "net/target.h"
#include "net/tls.h"
#include "scan/connect_scan.h"
#include "scan/detect_tls.h"
#include "scan/scan_result.h"
#include "service/banner.h"
#include "util/log.h"

#define TIMEOUT_MS 400

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            failures++;                                                          \
        }                                                                        \
    } while (0)

/* ---- servers --------------------------------------------------------------- */

enum server_kind {
    SERVER_TLS_GREETER, /* TLS, then "220 vscan-test ESMTP ready" inside it (like SMTPS) */
    SERVER_TLS_SILENT,  /* TLS, then waits for the client to speak */
    SERVER_SILENT,      /* plain TCP, never says anything */
    SERVER_SSH          /* plain TCP, SSH greeting */
};

struct server {
    enum server_kind kind;
    int listen_fd;
    uint16_t port;
    int accepted;           /* connections served; read after the thread ends */
    char sni[64];           /* server name sent by the last TLS client, "" if none */
    atomic_bool stop;       /* set by the test, polled by the server thread */
    pthread_t thread;
};

static SSL_CTX *server_ctx = NULL;

/* A throwaway self-signed certificate, so the test needs no files. */
static SSL_CTX *make_server_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *cert = X509_new();
    int ok = ctx != NULL && key != NULL && cert != NULL;

    if (ok) {
        X509_set_version(cert, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
        X509_gmtime_adj(X509_getm_notBefore(cert), 0);
        X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
        X509_set_pubkey(cert, key);
        X509_NAME_add_entry_by_txt(X509_get_subject_name(cert), "CN", MBSTRING_ASC,
                                   (const unsigned char *)"detect-test", -1, -1, 0);
        X509_set_issuer_name(cert, X509_get_subject_name(cert));
        ok = X509_sign(cert, key, EVP_sha256()) != 0 && SSL_CTX_use_certificate(ctx, cert) == 1 &&
             SSL_CTX_use_PrivateKey(ctx, key) == 1;
    }
    X509_free(cert);
    EVP_PKEY_free(key);
    if (!ok) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

/* Reads until the client closes, so the server never closes first. */
static void drain(int fd, SSL *ssl)
{
    char scratch[256];
    size_t n = 0;

    if (ssl != NULL) {
        while (SSL_read_ex(ssl, scratch, sizeof(scratch), &n) == 1) {
        }
        return;
    }
    while (read(fd, scratch, sizeof(scratch)) > 0) {
    }
}

static void serve_one(struct server *server, int fd)
{
    static const char smtp[] = "220 vscan-test ESMTP ready\r\n";
    static const char ssh[] = "SSH-2.0-OpenSSH_9.6\r\n";
    SSL *ssl = NULL;
    size_t n = 0;

    if (server->kind == SERVER_TLS_GREETER || server->kind == SERVER_TLS_SILENT) {
        ssl = SSL_new(server_ctx);
        if (ssl == NULL || SSL_set_fd(ssl, fd) != 1 || SSL_accept(ssl) != 1) {
            goto done; /* e.g. a plain-text probe */
        }
        const char *sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
        snprintf(server->sni, sizeof(server->sni), "%s", sni != NULL ? sni : "");
        if (server->kind == SERVER_TLS_GREETER) {
            SSL_write_ex(ssl, smtp, sizeof(smtp) - 1, &n);
        }
    } else if (server->kind == SERVER_SSH) {
        (void)!write(fd, ssh, sizeof(ssh) - 1);
    }
    drain(fd, ssl);

done:
    SSL_free(ssl);
    ERR_clear_error();
    close(fd);
}

static void *server_main(void *arg)
{
    struct server *server = arg;
    struct pollfd pfd = { server->listen_fd, POLLIN, 0 };

    while (!atomic_load(&server->stop)) {
        if (poll(&pfd, 1, 20) <= 0) {
            continue;
        }
        int fd = accept(server->listen_fd, NULL, NULL);
        if (fd >= 0) {
            server->accepted++;
            serve_one(server, fd);
        }
    }
    return NULL;
}

static int start_server(struct server *server, enum server_kind kind)
{
    struct sockaddr_in addr = {0};
    socklen_t length = sizeof(addr);

    memset(server, 0, sizeof(*server));
    atomic_init(&server->stop, false);
    server->kind = kind;
    server->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    addr.sin_family = AF_INET;
    /* INADDR_LOOPBACK is not POSIX; strict POSIX headers on macOS hide it. */
    if (server->listen_fd < 0 || inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1 ||
        bind(server->listen_fd, (struct sockaddr *)&addr, length) != 0 ||
        listen(server->listen_fd, 8) != 0 ||
        getsockname(server->listen_fd, (struct sockaddr *)&addr, &length) != 0) {
        return -1;
    }
    server->port = ntohs(addr.sin_port);
    return pthread_create(&server->thread, NULL, server_main, server) == 0 ? 0 : -1;
}

static void stop_server(struct server *server)
{
    atomic_store(&server->stop, true);
    pthread_join(server->thread, NULL);
    close(server->listen_fd);
}

/* ---- helpers --------------------------------------------------------------- */

static char http_payload[] = "HEAD / HTTP/1.0\r\n\r\n";
static struct probe probe_items[] = {
    { "null", NULL, 0 },
    { "http", http_payload, sizeof(http_payload) - 1 },
};
static const struct probe_list probes = { probe_items, 2 };

static struct banner *make_banner(const char *text)
{
    struct banner *banner = calloc(1, sizeof(*banner));
    banner->length = strlen(text);
    memcpy(banner->data, text, banner->length);
    return banner;
}

static struct service_match *make_match(const char *service)
{
    struct service_match *match = calloc(1, sizeof(*match));
    snprintf(match->service, sizeof(match->service), "%s", service);
    return match;
}

/* ---- tests ----------------------------------------------------------------- */

static void test_candidates(void)
{
    struct port_result item = {0};

    item.state = PORT_CLOSED;
    CHECK(!scan_is_tls_candidate(&item));
    item.state = PORT_FILTERED;
    CHECK(!scan_is_tls_candidate(&item));

    item.state = PORT_OPEN; /* silent */
    CHECK(scan_is_tls_candidate(&item));

    item.banner = make_banner("\x16\x03\x01 something odd");
    CHECK(scan_is_tls_candidate(&item)); /* unrecognized banner */

    item.match = make_match("ssh");
    CHECK(!scan_is_tls_candidate(&item)); /* identified */
    free(item.banner);

    const char *https_replies[] = {
        "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n",
        "HTTP/1.1 400 Bad Request\r\nServer: nginx/1.27.5\r\n\r\n",
        "HTTP/1.1 400\r\n\r\n",
        "HTTP/1.1 400",
    };
    for (size_t i = 0; i < sizeof(https_replies) / sizeof(https_replies[0]); i++) {
        item.banner = make_banner(https_replies[i]);
        CHECK(scan_is_tls_candidate(&item));
        free(item.banner);
    }

    const char *plain_replies[] = {
        "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n",
        "HTTP/1.1 404 Not Found\r\n\r\n",
        "HTTP/1.1 4001 Odd\r\n\r\n",
        "HTTP/1.1 40",
        "HTTP/1.1",
        "220 400 reasons to use FTP\r\n",
    };
    for (size_t i = 0; i < sizeof(plain_replies) / sizeof(plain_replies[0]); i++) {
        item.banner = make_banner(plain_replies[i]);
        CHECK(!scan_is_tls_candidate(&item));
        free(item.banner);
    }
    free(item.match);
}

/*
 * One scan over four servers, as a connect scan with banners would have
 * left them:
 *   [0] TLS server that greets inside TLS: silent in plain text;
 *   [1] TLS server that waits: answered our HTTP probe with 400 (as Go does);
 *   [2] plain silent server: a candidate, but the handshake times out;
 *   [3] SSH server: identified, so it must not even be connected to.
 */
static void test_detect(struct tls_context *context)
{
    struct server servers[4];
    const enum server_kind kinds[4] = {
        SERVER_TLS_GREETER, SERVER_TLS_SILENT, SERVER_SILENT, SERVER_SSH
    };
    struct port_result items[4];
    struct scan_results results = { items, 4 };
    struct target target = {0};
    size_t found = 99;

    memset(items, 0, sizeof(items));
    for (size_t i = 0; i < 4; i++) {
        if (start_server(&servers[i], kinds[i]) != 0) {
            CHECK(!"cannot start a test server");
            return;
        }
        items[i].port = servers[i].port;
        items[i].state = PORT_OPEN;
    }
    items[1].banner = make_banner("HTTP/1.0 400 Bad Request\r\n\r\n"
                                  "Client sent an HTTP request to an HTTPS server.\n");
    items[1].match = make_match("http");
    items[3].banner = make_banner("SSH-2.0-OpenSSH_9.6\r\n");
    items[3].match = make_match("ssh");

    const struct scan_options options = {
        .timeout_ms = TIMEOUT_MS,
        .thread_count = 4,
        .grab_banners = true,
        .banner_timeout_ms = TIMEOUT_MS,
        .probes = &probes,
        .tls_context = context,
    };

    /* By name, so that SNI is sent ("localhost" resolves to 127.0.0.1 first). */
    CHECK(target_resolve("localhost", &target) == 0);
    CHECK(strcmp(target.ip, "127.0.0.1") == 0);
    CHECK(scan_detect_tls(&target, &options, &results, &found) == 0);
    CHECK(found == 2);

    /* [0]: TLS found, and the probes ran inside it */
    CHECK(items[0].tls != NULL);
    CHECK(items[0].tls != NULL && strncmp(items[0].tls->version, "TLSv1.", 6) == 0);
    CHECK(items[0].tls != NULL &&
          strcmp(items[0].tls->certificate.subject, "CN=detect-test") == 0);
    CHECK(items[0].banner != NULL && strcmp(items[0].banner->probe, "null") == 0);
    CHECK(items[0].banner != NULL && strncmp(items[0].banner->data, "220 vscan-test", 14) == 0);
    CHECK(items[0].match == NULL);

    /* [1]: the plain "400" answer and its match are replaced; nothing came over TLS */
    CHECK(items[1].tls != NULL);
    CHECK(items[1].banner == NULL);
    CHECK(items[1].match == NULL);

    /* [2]: no TLS, nothing changed */
    CHECK(items[2].tls == NULL);
    CHECK(items[2].banner == NULL);
    CHECK(items[2].match == NULL);

    /* [3]: not a candidate */
    CHECK(items[3].tls == NULL);
    CHECK(items[3].match != NULL && strcmp(items[3].match->service, "ssh") == 0);

    for (size_t i = 0; i < 4; i++) {
        stop_server(&servers[i]);
    }
    CHECK(servers[0].accepted == 1);
    CHECK(servers[1].accepted == 1);
    CHECK(servers[2].accepted == 1);
    CHECK(servers[3].accepted == 0);
    CHECK(strcmp(servers[0].sni, "localhost") == 0);
    CHECK(strcmp(servers[1].sni, "localhost") == 0);

    for (size_t i = 0; i < 4; i++) {
        free(items[i].banner);
        free(items[i].match);
        free(items[i].tls);
    }
}

static void test_nothing_to_do(struct tls_context *context)
{
    struct port_result item = {0};
    struct scan_results results = { &item, 1 };
    struct scan_results empty = { NULL, 0 };
    struct target target = {0};
    const struct scan_options options = {
        .timeout_ms = TIMEOUT_MS, .thread_count = 2, .grab_banners = true,
        .banner_timeout_ms = TIMEOUT_MS, .probes = &probes, .tls_context = context,
    };
    size_t found = 99;

    item.port = 1;
    item.state = PORT_CLOSED;
    CHECK(target_resolve("127.0.0.1", &target) == 0);
    CHECK(scan_detect_tls(&target, &options, &results, &found) == 0);
    CHECK(found == 0);
    found = 99;
    CHECK(scan_detect_tls(&target, &options, &empty, &found) == 0);
    CHECK(found == 0);
}

int main(void)
{
    log_set_level(LOG_LEVEL_NONE);
    signal(SIGPIPE, SIG_IGN);

    server_ctx = make_server_ctx();
    struct tls_context *context = tls_context_create();
    if (server_ctx == NULL || context == NULL) {
        printf("detect_tls tests: cannot set up OpenSSL\n");
        return EXIT_FAILURE;
    }

    test_candidates();
    test_detect(context);
    test_nothing_to_do(context);

    tls_context_destroy(context);
    SSL_CTX_free(server_ctx);

    if (failures > 0) {
        printf("detect_tls tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("detect_tls tests: all passed\n");
    return EXIT_SUCCESS;
}
