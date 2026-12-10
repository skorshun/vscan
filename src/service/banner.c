#include "service/banner.h"

#include <string.h>

#include "net/socket_io.h"

/* After the first bytes arrive, stop reading once the service is quiet this long. */
#define BANNER_IDLE_MS 200

/* A probe is what we send to make a service answer. */
struct probe {
    const char *name;
    const char *payload; /* NULL: send nothing, just listen */
};

/* Tried in order on the same connection until one gets an answer. */
static const struct probe probes[] = {
    { "null", NULL },
    { "http", "HEAD / HTTP/1.0\r\nUser-Agent: vscan\r\n\r\n" },
};

#define PROBE_COUNT (sizeof(probes) / sizeof(probes[0]))

static int run_probe(int fd, const struct probe *probe, int timeout_ms, struct banner *out)
{
    if (probe->payload != NULL &&
        socket_send_all(fd, probe->payload, strlen(probe->payload), timeout_ms) != 0) {
        return -1;
    }

    ssize_t n = socket_recv_some(fd, out->data, BANNER_MAX, timeout_ms, BANNER_IDLE_MS);
    if (n <= 0) {
        return -1;
    }

    out->length = (size_t)n;
    out->data[n] = '\0';
    out->probe = probe->name;
    return 0;
}

int banner_grab(int fd, int timeout_ms, struct banner *out)
{
    memset(out, 0, sizeof(*out));

    for (size_t i = 0; i < PROBE_COUNT; i++) {
        if (run_probe(fd, &probes[i], timeout_ms, out) == 0) {
            return 0;
        }
    }
    return -1;
}
