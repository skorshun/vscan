#include "net/tls.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdlib.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include "net/socket_io.h"
#include "util/log.h"
#include "util/time_utils.h"

struct tls_context {
    SSL_CTX *ssl_ctx;
};

struct tls_session {
    SSL *ssl;
    int fd;
    bool failed; /* a fatal error happened: SSL_shutdown() must not be called */
};

/* What an OpenSSL I/O call asks for after returning. */
enum tls_step {
    TLS_STEP_DONE,       /* the call succeeded */
    TLS_STEP_WANT_READ,  /* retry once the socket is readable */
    TLS_STEP_WANT_WRITE, /* retry once the socket is writable */
    TLS_STEP_CLOSED,     /* the peer closed the TLS connection */
    TLS_STEP_FAILED      /* protocol or socket error */
};

/*
 * OpenSSL keeps errors in a per-thread queue. Leftovers would be blamed on
 * the next call made by the same worker, so every failure drains the queue.
 */
static void log_openssl_errors(const char *what)
{
    unsigned long err = 0;
    while ((err = ERR_get_error()) != 0) {
        char text[256] = "";
        ERR_error_string_n(err, text, sizeof(text));
        log_debug("tls %s: %s", what, text);
    }
}

/* `ok` is the return value of an SSL_*_ex() call or SSL_connect(). */
static enum tls_step step_after(const SSL *ssl, int ok)
{
    if (ok == 1) {
        return TLS_STEP_DONE;
    }
    switch (SSL_get_error(ssl, ok)) {
    case SSL_ERROR_WANT_READ:
        return TLS_STEP_WANT_READ;
    case SSL_ERROR_WANT_WRITE:
        return TLS_STEP_WANT_WRITE;
    case SSL_ERROR_ZERO_RETURN:
        return TLS_STEP_CLOSED;
    default:
        return TLS_STEP_FAILED;
    }
}

/* Waits for what OpenSSL asked for. Returns 1 if ready, 0 on deadline, -1 on error. */
static int wait_for_step(int fd, enum tls_step step, double deadline)
{
    int left = time_remaining_ms(deadline);
    if (left == 0) {
        return 0;
    }
    return socket_wait(fd, step == TLS_STEP_WANT_WRITE ? POLLOUT : POLLIN, left);
}

struct tls_context *tls_context_create(void)
{
    struct tls_context *context = calloc(1, sizeof(*context));
    if (context == NULL) {
        log_error("out of memory");
        return NULL;
    }

    context->ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (context->ssl_ctx == NULL) {
        log_error("cannot create a TLS context");
        log_openssl_errors("context");
        free(context);
        return NULL;
    }

    SSL_CTX_set_verify(context->ssl_ctx, SSL_VERIFY_NONE, NULL);
    /* Security level 0 re-enables TLS 1.0/1.1 and weak ciphers: a scanner has
     * to complete the handshake with exactly the servers that need fixing. */
    SSL_CTX_set_security_level(context->ssl_ctx, 0);
    if (SSL_CTX_set_min_proto_version(context->ssl_ctx, TLS1_VERSION) != 1) {
        log_warn("TLS 1.0 is not available in this OpenSSL build");
    }
    /* Many servers close the socket without close_notify. Treat that as a
     * normal end of data instead of a protocol error (OpenSSL 3.0+). */
    SSL_CTX_set_options(context->ssl_ctx, SSL_OP_IGNORE_UNEXPECTED_EOF);
    return context;
}

void tls_context_destroy(struct tls_context *context)
{
    if (context == NULL) {
        return;
    }
    SSL_CTX_free(context->ssl_ctx);
    context->ssl_ctx = NULL;
    free(context);
}

/* Sends SNI unless `server_name` is missing or is an IP address literal. */
static int set_server_name(SSL *ssl, const char *server_name)
{
    unsigned char address[sizeof(struct in6_addr)] = {0};

    if (server_name == NULL || inet_pton(AF_INET, server_name, address) == 1 ||
        inet_pton(AF_INET6, server_name, address) == 1) {
        return 0;
    }
    return SSL_set_tlsext_host_name(ssl, server_name) == 1 ? 0 : -1;
}

static enum tls_result handshake(SSL *ssl, int fd, int timeout_ms)
{
    double deadline = time_now_seconds() + timeout_ms / 1000.0;

    for (;;) {
        ERR_clear_error();
        enum tls_step step = step_after(ssl, SSL_connect(ssl));
        if (step == TLS_STEP_DONE) {
            return TLS_OK;
        }
        if (step != TLS_STEP_WANT_READ && step != TLS_STEP_WANT_WRITE) {
            log_openssl_errors("handshake");
            return TLS_NOT_TLS;
        }

        int ready = wait_for_step(fd, step, deadline);
        if (ready == 0) {
            return TLS_TIMEOUT;
        }
        if (ready < 0) {
            return TLS_ERROR;
        }
    }
}

enum tls_result tls_connect(struct tls_context *context, int fd, const char *server_name,
                            int timeout_ms, struct tls_session **out)
{
    enum tls_result result = TLS_ERROR;
    struct tls_session *session = NULL;

    *out = NULL;

    session = calloc(1, sizeof(*session));
    if (session == NULL) {
        log_error("out of memory");
        goto cleanup;
    }
    session->fd = fd;

    ERR_clear_error();
    session->ssl = SSL_new(context->ssl_ctx);
    if (session->ssl == NULL || SSL_set_fd(session->ssl, fd) != 1 ||
        set_server_name(session->ssl, server_name) != 0) {
        log_error("cannot set up a TLS session");
        log_openssl_errors("setup");
        goto cleanup;
    }

    result = handshake(session->ssl, fd, timeout_ms);
    if (result == TLS_OK) {
        *out = session;
        session = NULL;
    } else {
        session->failed = true;
    }

cleanup:
    tls_session_destroy(session);
    return result;
}

int tls_send_all(struct tls_session *session, const void *data, size_t length, int timeout_ms)
{
    const char *bytes = data;
    size_t sent = 0;
    double deadline = time_now_seconds() + timeout_ms / 1000.0;

    while (sent < length) {
        size_t written = 0;

        /* After WANT_* OpenSSL requires the retry with the same buffer and
         * length; `sent` does not change in that case, so it gets exactly that. */
        ERR_clear_error();
        enum tls_step step = step_after(session->ssl, SSL_write_ex(session->ssl, bytes + sent,
                                                                   length - sent, &written));
        if (step == TLS_STEP_DONE) {
            sent += written;
            continue;
        }
        if (step != TLS_STEP_WANT_READ && step != TLS_STEP_WANT_WRITE) {
            session->failed = true;
            log_openssl_errors("write");
            return -1;
        }
        if (wait_for_step(session->fd, step, deadline) <= 0) {
            return -1;
        }
    }
    return 0;
}

ssize_t tls_recv_some(struct tls_session *session, void *buf, size_t size, int timeout_ms,
                      int idle_ms)
{
    char *bytes = buf;
    size_t received = 0;
    double deadline = time_now_seconds() + timeout_ms / 1000.0;

    while (received < size) {
        /* OpenSSL may already hold decrypted bytes that poll() cannot see:
         * waiting on the socket first would stall on data we already have. */
        if (SSL_pending(session->ssl) == 0) {
            int left = time_remaining_ms(deadline);
            int wait_ms = (received == 0 || idle_ms > left) ? left : idle_ms;
            if (wait_ms == 0) {
                break;
            }

            int ready = socket_wait(session->fd, POLLIN, wait_ms);
            if (ready == 0) {
                break; /* silence: nothing (more) to read */
            }
            if (ready < 0) {
                return received > 0 ? (ssize_t)received : -1;
            }
        }

        size_t n = 0;
        ERR_clear_error();
        enum tls_step step = step_after(session->ssl, SSL_read_ex(session->ssl, bytes + received,
                                                                  size - received, &n));
        if (step == TLS_STEP_DONE) {
            received += n;
        } else if (step == TLS_STEP_WANT_READ) {
            continue; /* a partial record or a handshake message, no data yet */
        } else if (step == TLS_STEP_WANT_WRITE) {
            if (wait_for_step(session->fd, step, deadline) <= 0) {
                break;
            }
        } else if (step == TLS_STEP_CLOSED) {
            break;
        } else {
            session->failed = true;
            log_openssl_errors("read");
            return received > 0 ? (ssize_t)received : -1;
        }
    }
    return (ssize_t)received;
}

void tls_session_destroy(struct tls_session *session)
{
    if (session == NULL) {
        return;
    }
    if (session->ssl != NULL) {
        /* One non-blocking attempt: the peer's reply is not worth waiting for.
         * OpenSSL forbids SSL_shutdown() after a fatal error. */
        if (!session->failed && SSL_is_init_finished(session->ssl)) {
            (void)SSL_shutdown(session->ssl);
        }
        SSL_free(session->ssl);
        session->ssl = NULL;
    }
    ERR_clear_error();
    free(session);
}

const char *tls_result_to_string(enum tls_result result)
{
    switch (result) {
    case TLS_OK:
        return "ok";
    case TLS_NOT_TLS:
        return "not tls";
    case TLS_TIMEOUT:
        return "timeout";
    case TLS_ERROR:
        return "error";
    }
    return "unknown";
}
