#include "service/banner.h"

#include <stdio.h>
#include <string.h>

#include "net/conn.h"

/* After the first bytes arrive, stop reading once the service is quiet this long. */
#define BANNER_IDLE_MS 200

static int run_probe(const struct conn *conn, const struct probe *probe, int timeout_ms,
                     struct banner *out)
{
    if (probe->payload != NULL &&
        conn_send_all(conn, probe->payload, probe->payload_length, timeout_ms) != 0) {
        return -1;
    }

    ssize_t n = conn_recv_some(conn, out->data, BANNER_MAX, timeout_ms, BANNER_IDLE_MS);
    if (n <= 0) {
        return -1;
    }

    out->length = (size_t)n;
    out->data[n] = '\0';
    snprintf(out->probe, sizeof(out->probe), "%s", probe->name);
    return 0;
}

int banner_grab(const struct conn *conn, const struct probe_list *probes, int timeout_ms,
                struct banner *out)
{
    memset(out, 0, sizeof(*out));

    for (size_t i = 0; i < probes->count; i++) {
        if (run_probe(conn, &probes->items[i], timeout_ms, out) == 0) {
            return 0;
        }
    }
    return -1;
}
