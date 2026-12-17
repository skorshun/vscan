#include "net/conn.h"

#include "net/socket_io.h"
#include "net/tls.h"

struct conn conn_plain(int fd)
{
    struct conn conn = { fd, NULL };
    return conn;
}

struct conn conn_tls(int fd, struct tls_session *tls)
{
    struct conn conn = { fd, tls };
    return conn;
}

int conn_send_all(const struct conn *conn, const void *data, size_t length, int timeout_ms)
{
    if (conn->tls != NULL) {
        return tls_send_all(conn->tls, data, length, timeout_ms);
    }
    return socket_send_all(conn->fd, data, length, timeout_ms);
}

ssize_t conn_recv_some(const struct conn *conn, void *buf, size_t size, int timeout_ms,
                       int idle_ms)
{
    if (conn->tls != NULL) {
        return tls_recv_some(conn->tls, buf, size, timeout_ms, idle_ms);
    }
    return socket_recv_some(conn->fd, buf, size, timeout_ms, idle_ms);
}
