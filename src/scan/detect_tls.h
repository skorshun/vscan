#ifndef VSCAN_SCAN_DETECT_TLS_H
#define VSCAN_SCAN_DETECT_TLS_H

#include <stdbool.h>
#include <stddef.h>

#include "net/target.h"
#include "scan/connect_scan.h"
#include "scan/scan_result.h"

/*
 * TLS detection: a second pass over the results of a connect scan with
 * banners. Ports that may be hiding TLS are connected to again and offered
 * a TLS handshake; where it succeeds, the probes run again inside TLS.
 */

/*
 * True if the port is worth a TLS handshake: it is open and either
 *   - was not identified (no banner, or a banner no rule recognizes), or
 *   - answered our valid HTTP probe with status 400, the usual reply of an
 *     HTTPS server to plain HTTP (Go, nginx, Apache).
 */
bool scan_is_tls_candidate(const struct port_result *item);

/*
 * Tries TLS on every candidate in parallel (options->thread_count workers).
 * The handshake must finish within options->banner_timeout_ms; SNI is
 * target->hostname unless it is an IP address. options->probes and
 * options->tls_context are required.
 *
 * On success a port gets `tls` (session and certificate details) and its
 * banner is replaced by the one read inside TLS (or NULL if the service sent
 * nothing); the old match is freed, so the port can be identified again.
 * Ports where the handshake fails are left untouched.
 *
 * Stores the number of TLS ports found in *found.
 * Returns 0 on success, -1 if the pass could not run.
 */
int scan_detect_tls(const struct target *target, const struct scan_options *options,
                    struct scan_results *results, size_t *found);

#endif
