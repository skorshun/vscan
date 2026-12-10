#ifndef VSCAN_SCAN_CONNECT_SCAN_H
#define VSCAN_SCAN_CONNECT_SCAN_H

#include <stdbool.h>
#include <stddef.h>

#include "net/port_range.h"
#include "net/target.h"
#include "scan/scan_result.h"
#include "service/probe.h"

struct scan_options {
    int timeout_ms;                  /* per-port connect timeout */
    size_t thread_count;             /* number of ports probed in parallel */
    bool grab_banners;               /* read what open ports send */
    int banner_timeout_ms;           /* how long to wait for each banner probe */
    const struct probe_list *probes; /* required when grab_banners is set; not owned */
};

/*
 * TCP connect scan: tries a full TCP handshake with every port, in parallel,
 * and optionally reads banners from open ports.
 * Needs no special privileges. `results` must have room for ports->count items.
 * Returns 0 on success, -1 if the scan could not run.
 */
int connect_scan_run(const struct target *target, const struct port_list *ports,
                     const struct scan_options *options, struct scan_results *results);

#endif
