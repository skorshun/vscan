#ifndef VSCAN_SCAN_CONNECT_SCAN_H
#define VSCAN_SCAN_CONNECT_SCAN_H

#include <stdbool.h>
#include <stddef.h>

#include "net/port_range.h"
#include "net/target.h"
#include "scan/scan_result.h"
#include "service/probe.h"

struct conn;        /* net/conn.h */
struct banner;      /* service/banner.h */
struct tls_context; /* net/tls.h */

struct scan_options {
    int timeout_ms;                  /* per-port connect timeout */
    size_t thread_count;             /* number of ports probed in parallel */
    bool grab_banners;               /* read what open ports send */
    int banner_timeout_ms;           /* how long to wait for each banner probe */
    const struct probe_list *probes; /* required when grab_banners is set; not owned */
    /* Required by scan_detect_tls(); not owned. Not const: OpenSSL counts references. */
    struct tls_context *tls_context;
};

/*
 * TCP connect scan: tries a full TCP handshake with every port, in parallel,
 * and optionally reads banners from open ports.
 * Needs no special privileges. `results` must have room for ports->count items.
 * Returns 0 on success, -1 if the scan could not run.
 */
int connect_scan_run(const struct target *target, const struct port_list *ports,
                     const struct scan_options *options, struct scan_results *results);

/*
 * The two steps of scanning one port, shared with techniques that build on a
 * TCP connection (TLS detection). Both are safe to call from worker threads.
 */

/*
 * Connects to `port` of `target` within `timeout_ms` and reports the port
 * state in *state. Returns the connected non-blocking socket if the port is
 * open (the caller closes it), -1 otherwise.
 */
int connect_scan_port(const struct target *target, uint16_t port, int timeout_ms,
                      enum port_state *state);

/*
 * Reads a banner over `conn` with options->probes. Returns a heap-allocated
 * banner (release with free()) or NULL if the service sent nothing.
 * `port` is used only in log messages.
 */
struct banner *connect_scan_read_banner(const struct conn *conn, uint16_t port,
                                        const struct scan_options *options);

#endif
