#include "net/tls.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "net/socket_io.h"
#include "util/log.h"
#include "util/text.h"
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

/* ---- session and certificate details ------------------------------------ */

/* Escapes `length` untrusted bytes into `out`, the only way text enters tls_info. */
static void copy_escaped(char *out, size_t out_size, const void *data, size_t length)
{
    text_escape(data, length, out, out_size);
}

static void copy_string(char *out, size_t out_size, const char *text)
{
    copy_escaped(out, out_size, text != NULL ? text : "", text != NULL ? strlen(text) : 0);
}

/*
 * RFC 2253 without OpenSSL's own escaping of control and non-ASCII bytes:
 * text_escape() is the single escaping layer, as for banners.
 */
static int name_to_text(const X509_NAME *name, char *out, size_t out_size)
{
    const unsigned long flags = XN_FLAG_RFC2253 & ~ASN1_STRFLGS_ESC_CTRL & ~ASN1_STRFLGS_ESC_MSB;
    BIO *bio = BIO_new(BIO_s_mem());
    char *data = NULL;

    if (bio == NULL) {
        log_error("out of memory");
        return -1;
    }
    if (name != NULL && X509_NAME_print_ex(bio, name, 0, flags) >= 0) {
        long length = BIO_get_mem_data(bio, &data);
        copy_escaped(out, out_size, data, length > 0 ? (size_t)length : 0);
    }
    BIO_free(bio);
    return 0;
}

static void date_to_text(const ASN1_TIME *time, char *out, size_t out_size)
{
    struct tm tm = {0};
    if (time != NULL && ASN1_TIME_to_tm(time, &tm) == 1) {
        strftime(out, out_size, "%Y-%m-%d", &tm);
    }
}

/* Appends ", " (unless `out` is empty) and one escaped alternative name. */
static void append_alt_name(char *out, size_t out_size, const void *data, size_t length)
{
    size_t used = strlen(out);
    if (used > 0) {
        if (used + 2 >= out_size) {
            return;
        }
        memcpy(out + used, ", ", 3);
        used += 2;
    }
    copy_escaped(out + used, out_size - used, data, length);
}

/* DNS names and IP addresses from the subjectAltName extension. */
static void alt_names_to_text(X509 *cert, char *out, size_t out_size)
{
    GENERAL_NAMES *names = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);

    for (int i = 0; i < sk_GENERAL_NAME_num(names); i++) {
        const GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
        int type = 0;
        const ASN1_STRING *value = GENERAL_NAME_get0_value(name, &type);
        const unsigned char *bytes = ASN1_STRING_get0_data(value);
        int length = ASN1_STRING_length(value);

        if (type == GEN_DNS) {
            append_alt_name(out, out_size, bytes, (size_t)length);
        } else if (type == GEN_IPADD && (length == 4 || length == 16)) {
            char address[INET6_ADDRSTRLEN] = "";
            inet_ntop(length == 4 ? AF_INET : AF_INET6, bytes, address, sizeof(address));
            append_alt_name(out, out_size, address, strlen(address));
        }
    }
    GENERAL_NAMES_free(names);
}

static void validity_to_info(const X509 *cert, struct tls_certificate *info)
{
    const ASN1_TIME *not_before = X509_get0_notBefore(cert);
    const ASN1_TIME *not_after = X509_get0_notAfter(cert);
    int days = 0;
    int seconds = 0;

    date_to_text(not_before, info->not_before, sizeof(info->not_before));
    date_to_text(not_after, info->not_after, sizeof(info->not_after));
    /* NULL as the start means "now". */
    if (ASN1_TIME_diff(&days, &seconds, NULL, not_after) == 1) {
        info->days_left = days;
    }
    info->expired = X509_cmp_current_time(not_after) < 0;
    info->not_yet_valid = X509_cmp_current_time(not_before) > 0;
}

static int certificate_to_info(X509 *cert, struct tls_certificate *info)
{
    const EVP_PKEY *key = X509_get0_pubkey(cert);
    int signature_nid = X509_get_signature_nid(cert);

    if (name_to_text(X509_get_subject_name(cert), info->subject, sizeof(info->subject)) != 0 ||
        name_to_text(X509_get_issuer_name(cert), info->issuer, sizeof(info->issuer)) != 0) {
        return -1;
    }
    alt_names_to_text(cert, info->alt_names, sizeof(info->alt_names));
    validity_to_info(cert, info);
    /* Checks the signature too, so a forged "self-issued" name is not enough. */
    info->self_signed = X509_self_signed(cert, 1) == 1;
    if (key != NULL) {
        copy_string(info->key_type, sizeof(info->key_type), EVP_PKEY_get0_type_name(key));
        info->key_bits = EVP_PKEY_get_bits(key);
    }
    if (signature_nid != NID_undef) {
        copy_string(info->signature, sizeof(info->signature), OBJ_nid2ln(signature_nid));
    }
    return 0;
}

int tls_session_info(const struct tls_session *session, struct tls_info *info)
{
    int status = 0;

    memset(info, 0, sizeof(*info));
    copy_string(info->version, sizeof(info->version), SSL_get_version(session->ssl));
    copy_string(info->cipher, sizeof(info->cipher),
                SSL_CIPHER_get_name(SSL_get_current_cipher(session->ssl)));

    /* get0: the certificate stays owned by the session. */
    X509 *cert = SSL_get0_peer_certificate(session->ssl);
    if (cert != NULL) {
        info->has_certificate = true;
        status = certificate_to_info(cert, &info->certificate);
    }
    ERR_clear_error();
    return status;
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
