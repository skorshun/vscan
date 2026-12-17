#ifndef VSCAN_NET_CONN_H
#define VSCAN_NET_CONN_H

#include <stddef.h>
#include <sys/types.h>

struct tls_session; /* net/tls.h */

/*
 * A connected stream that can be written and read with timeouts: either a
 * plain TCP socket or a TLS session on top of one. Code above net/ (probes,
 * banners, HTTP) talks through it and does not care which one it got.
 *
 * A conn is a small value, usually on the stack. It owns nothing: whoever
 * opened the socket and the TLS session also releases them.
 */
struct conn {
    int fd;
    struct tls_session *tls; /* NULL for plain TCP */
};

/* A plain TCP connection on the connected non-blocking socket `fd`. */
struct conn conn_plain(int fd);

/* A TLS connection: `tls` was established on `fd` by tls_connect(). */
struct conn conn_tls(int fd, struct tls_session *tls);

/* Sends all `length` bytes within `timeout_ms`. Returns 0 on success, -1 otherwise. */
int conn_send_all(const struct conn *conn, const void *data, size_t length, int timeout_ms);

/*
 * Reads up to `size` bytes, as socket_recv_some(): waits at most `timeout_ms`
 * for the first data, then stops after `idle_ms` of silence, when the peer
 * closes, or when the buffer is full.
 * Returns the number of bytes read (0 if nothing arrived) or -1 on error.
 */
ssize_t conn_recv_some(const struct conn *conn, void *buf, size_t size, int timeout_ms,
                       int idle_ms);

#endif
