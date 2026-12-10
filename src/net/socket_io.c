#include "net/socket_io.h"

#include <errno.h>
#include <stdbool.h>
#include <sys/socket.h>

#include "util/time_utils.h"

/* Milliseconds left until `deadline` (seconds, monotonic), never negative. */
static int remaining_ms(double deadline)
{
    double left = (deadline - time_now_seconds()) * 1000.0;
    return left > 0 ? (int)left : 0;
}

/* The operation should simply be retried. */
static bool is_transient_error(int err)
{
    return err == EAGAIN || err == EWOULDBLOCK || err == EINTR;
}

int socket_wait(int fd, short events, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = events };
    int rc = 0;

    do {
        rc = poll(&pfd, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);

    if (rc < 0) {
        return -1;
    }
    return rc > 0 ? 1 : 0;
}

int socket_send_all(int fd, const void *data, size_t length, int timeout_ms)
{
    const char *bytes = data;
    size_t sent = 0;
    double deadline = time_now_seconds() + timeout_ms / 1000.0;

    /* send() may accept only part of the data, so loop until everything is out. */
    while (sent < length) {
        int left = remaining_ms(deadline);
        if (left == 0 || socket_wait(fd, POLLOUT, left) <= 0) {
            return -1;
        }

        ssize_t n = send(fd, bytes + sent, length - sent, 0);
        if (n < 0) {
            if (is_transient_error(errno)) {
                continue;
            }
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

ssize_t socket_recv_some(int fd, void *buf, size_t size, int timeout_ms, int idle_ms)
{
    char *bytes = buf;
    size_t received = 0;
    double deadline = time_now_seconds() + timeout_ms / 1000.0;

    while (received < size) {
        int left = remaining_ms(deadline);
        int wait_ms = (received == 0 || idle_ms > left) ? left : idle_ms;
        if (wait_ms == 0) {
            break;
        }

        int ready = socket_wait(fd, POLLIN, wait_ms);
        if (ready == 0) {
            break; /* silence: nothing (more) to read */
        }
        if (ready < 0) {
            return received > 0 ? (ssize_t)received : -1;
        }

        ssize_t n = recv(fd, bytes + received, size - received, 0);
        if (n == 0) {
            break; /* peer closed the connection */
        }
        if (n < 0) {
            if (is_transient_error(errno)) {
                continue;
            }
            return received > 0 ? (ssize_t)received : -1;
        }
        received += (size_t)n;
    }
    return (ssize_t)received;
}
