#ifndef VSCAN_SCAN_CONNECT_SCAN_H
#define VSCAN_SCAN_CONNECT_SCAN_H

#include "net/port_range.h"
#include "net/target.h"
#include "scan/scan_result.h"

#include <stddef.h>

struct scan_options {
    int timeout_ms;      /* per-port connect timeout */
    size_t thread_count; /* number of ports probed in parallel */
};

/*
 * TCP connect scan: tries a full TCP handshake with every port, in parallel.
 * Needs no special privileges. `results` must have room for ports->count items.
 * Returns 0 on success, -1 if the scan could not run.
 */
int connect_scan_run(const struct target *target, const struct port_list *ports,
                     const struct scan_options *options, struct scan_results *results);

#endif
