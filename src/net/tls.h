#ifndef VSCAN_NET_TLS_H
#define VSCAN_NET_TLS_H

#include <stddef.h>
#include <sys/types.h>

/*
 * TLS client (OpenSSL) on top of an already connected non-blocking socket.
 * Like net/socket_io.h, every call is bounded by a timeout and waits with
 * poll(). The process should ignore SIGPIPE.
 *
 * Certificates are NOT verified: a scanner must be able to talk to servers
 * with self-signed or expired certificates, and report them, not refuse them.
 */

/* Opaque types: OpenSSL objects stay private to tls.c. */
struct tls_context;
struct tls_session;

enum tls_result {
    TLS_OK,
    TLS_NOT_TLS, /* the peer closed or answered something that is not a TLS handshake */
    TLS_TIMEOUT, /* the handshake did not finish within the timeout */
    TLS_ERROR    /* local failure: out of memory, OpenSSL setup */
};

/*
 * Settings shared by all connections of a scan. Create it once before the
 * workers start; afterwards tls_connect() may use it from several threads.
 * Accepts every protocol version from TLS 1.0 and every cipher, so that
 * outdated servers can be detected instead of being refused.
 * Returns NULL on failure (an error is logged). Release with tls_context_destroy().
 */
struct tls_context *tls_context_create(void);

/* Frees the context. Sessions keep their own reference to it. NULL is allowed. */
void tls_context_destroy(struct tls_context *context);

/*
 * Performs a TLS handshake on the connected socket `fd` within `timeout_ms`.
 * `server_name` is sent as SNI if it is a host name (SNI does not allow IP
 * addresses); it may be NULL. `context` is not const only because OpenSSL
 * counts references to it.
 * On TLS_OK stores a new session in *out, otherwise sets *out to NULL.
 * The caller releases the session with tls_session_destroy(). The socket
 * stays owned by the caller and must stay open until then.
 */
enum tls_result tls_connect(struct tls_context *context, int fd, const char *server_name,
                            int timeout_ms, struct tls_session **out);

/* Sends all `length` bytes within `timeout_ms`. Returns 0 on success, -1 otherwise. */
int tls_send_all(struct tls_session *session, const void *data, size_t length, int timeout_ms);

/*
 * Same contract as socket_recv_some(), for decrypted data: waits at most
 * `timeout_ms` for the first bytes, then stops after `idle_ms` of silence,
 * when the peer closes, or when the buffer is full.
 * Returns the number of bytes read (0 if nothing arrived) or -1 on error.
 */
ssize_t tls_recv_some(struct tls_session *session, void *buf, size_t size, int timeout_ms,
                      int idle_ms);

/*
 * Sends close_notify without waiting for the peer's answer and frees the
 * session. Does not close the socket. NULL is allowed.
 */
void tls_session_destroy(struct tls_session *session);

const char *tls_result_to_string(enum tls_result result);

#endif
