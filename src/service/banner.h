#ifndef VSCAN_SERVICE_BANNER_H
#define VSCAN_SERVICE_BANNER_H

#include <stddef.h>

#include "service/probe.h"

struct conn; /* net/conn.h */

#define BANNER_MAX 1024

/* What a service sent us. Raw, untrusted bytes: escape before printing. */
struct banner {
    char data[BANNER_MAX + 1];   /* NUL-terminated, but may contain NUL bytes */
    size_t length;               /* number of valid bytes in `data` */
    char probe[PROBE_NAME_MAX];  /* name of the probe that got the answer */
};

/*
 * Reads a banner from a connection (plain TCP or TLS) by trying `probes` in
 * order on the same connection until one gets an answer. A probe without a payload just
 * listens, which catches services that talk first (SSH, FTP, SMTP...).
 * Each probe waits at most `timeout_ms`.
 * Returns 0 if any data was received, -1 otherwise.
 */
int banner_grab(const struct conn *conn, const struct probe_list *probes, int timeout_ms,
                struct banner *out);

#endif
