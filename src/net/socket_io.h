#ifndef VSCAN_NET_SOCKET_IO_H
#define VSCAN_NET_SOCKET_IO_H

#include <poll.h>
#include <stddef.h>
#include <sys/types.h>

/*
 * Timed I/O helpers for non-blocking sockets.
 * The process should ignore SIGPIPE: sending to a socket closed by the peer
 * would otherwise kill it.
 */

/*
 * Waits until `fd` is ready for `events` (POLLIN, POLLOUT).
 * Returns 1 if ready, 0 on timeout, -1 on error (errno is set).
 */
int socket_wait(int fd, short events, int timeout_ms);

/* Sends all `length` bytes within `timeout_ms`. Returns 0 on success, -1 otherwise. */
int socket_send_all(int fd, const void *data, size_t length, int timeout_ms);

/*
 * Reads up to `size` bytes. Waits at most `timeout_ms` for the first data;
 * after that stops as soon as the peer is silent for `idle_ms`, closes the
 * connection, or the buffer is full. The whole call never exceeds `timeout_ms`.
 * Returns the number of bytes read (0 if nothing arrived) or -1 on error.
 */
ssize_t socket_recv_some(int fd, void *buf, size_t size, int timeout_ms, int idle_ms);

#endif
