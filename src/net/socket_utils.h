#ifndef VSCAN_NET_SOCKET_UTILS_H
#define VSCAN_NET_SOCKET_UTILS_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

enum connect_result {
    CONNECT_SUCCESS,     /* TCP handshake completed */
    CONNECT_REFUSED,     /* peer answered with RST */
    CONNECT_TIMEOUT,     /* no answer within the timeout */
    CONNECT_UNREACHABLE, /* host/network unreachable (e.g. ICMP error) */
    CONNECT_FAILED       /* local error: could not create socket, etc. */
};

/*
 * Opens a TCP connection, waiting at most `timeout_ms` milliseconds.
 * On success returns a connected, non-blocking socket (caller closes it).
 * On failure returns -1. In both cases `*result` describes what happened.
 */
int tcp_connect_with_timeout(const struct sockaddr_storage *addr, socklen_t addr_len,
                             int timeout_ms, enum connect_result *result);

int socket_set_nonblocking(int fd);

/* Works for both IPv4 and IPv6 addresses. */
void sockaddr_set_port(struct sockaddr_storage *addr, uint16_t port);

/* Writes the IP address as text ("192.168.1.1" or "::1"). Returns 0 on success. */
int sockaddr_to_string(const struct sockaddr_storage *addr, char *buf, size_t size);

#endif
