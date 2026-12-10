#include "net/socket_utils.h"

#include "util/log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define ERROR_TEXT_MAX 128

/* Thread-safe replacement for strerror(): writes the message into `buf`. */
static const char *error_text(int err, char *buf, size_t size)
{
    if (strerror_r(err, buf, size) != 0) {
        snprintf(buf, size, "error %d", err);
    }
    return buf;
}

int socket_set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static enum connect_result classify_connect_error(int err)
{
    switch (err) {
    case 0:
        return CONNECT_SUCCESS;
    case ECONNREFUSED:
        return CONNECT_REFUSED;
    case ETIMEDOUT:
        return CONNECT_TIMEOUT;
    case EHOSTUNREACH:
    case ENETUNREACH:
        return CONNECT_UNREACHABLE;
    default:
        return CONNECT_FAILED;
    }
}

/*
 * Waits until a non-blocking connect() finishes.
 * Returns 0 if connected, otherwise an errno-like code (ETIMEDOUT on timeout).
 */
static int wait_for_connect(int fd, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLOUT };
    int rc;

    do {
        rc = poll(&pfd, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);

    if (rc < 0) {
        return errno;
    }
    if (rc == 0) {
        return ETIMEDOUT;
    }

    /* The socket is "writable" both on success and on failure;
     * SO_ERROR tells which one it was. */
    int so_error = 0;
    socklen_t len = sizeof(so_error);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &len) < 0) {
        return errno;
    }
    return so_error;
}

int tcp_connect_with_timeout(const struct sockaddr_storage *addr, socklen_t addr_len,
                             int timeout_ms, enum connect_result *result)
{
    char errbuf[ERROR_TEXT_MAX];

    int fd = socket(addr->ss_family, SOCK_STREAM, 0);
    if (fd < 0) {
        log_warn("socket() failed: %s", error_text(errno, errbuf, sizeof(errbuf)));
        *result = CONNECT_FAILED;
        return -1;
    }

    if (socket_set_nonblocking(fd) != 0) {
        log_warn("cannot make socket non-blocking: %s",
                 error_text(errno, errbuf, sizeof(errbuf)));
        close(fd);
        *result = CONNECT_FAILED;
        return -1;
    }

    int err = 0;
    if (connect(fd, (const struct sockaddr *)addr, addr_len) != 0) {
        err = (errno == EINPROGRESS) ? wait_for_connect(fd, timeout_ms) : errno;
    }

    *result = classify_connect_error(err);
    if (*result == CONNECT_FAILED) {
        log_debug("connect() failed: %s", error_text(err, errbuf, sizeof(errbuf)));
    }

    if (*result != CONNECT_SUCCESS) {
        close(fd);
        return -1;
    }
    return fd;
}

void sockaddr_set_port(struct sockaddr_storage *addr, uint16_t port)
{
    if (addr->ss_family == AF_INET) {
        ((struct sockaddr_in *)addr)->sin_port = htons(port);
    } else if (addr->ss_family == AF_INET6) {
        ((struct sockaddr_in6 *)addr)->sin6_port = htons(port);
    }
}

int sockaddr_to_string(const struct sockaddr_storage *addr, char *buf, size_t size)
{
    const void *ip = NULL;

    if (addr->ss_family == AF_INET) {
        ip = &((const struct sockaddr_in *)addr)->sin_addr;
    } else if (addr->ss_family == AF_INET6) {
        ip = &((const struct sockaddr_in6 *)addr)->sin6_addr;
    } else {
        return -1;
    }

    return inet_ntop(addr->ss_family, ip, buf, (socklen_t)size) != NULL ? 0 : -1;
}
