#ifndef VSCAN_SCAN_IDENTIFY_H
#define VSCAN_SCAN_IDENTIFY_H

#include <stddef.h>

#include "fingerprint/fingerprint_db.h"
#include "scan/scan_result.h"

/*
 * Matches the banner of every open port against `db` and stores what was
 * recognized in result->match (heap-allocated, owned by the results).
 * Ports without a banner or without a matching rule keep match == NULL.
 * Returns the number of identified ports.
 */
size_t scan_identify_services(const struct fingerprint_db *db, struct scan_results *results);

#endif
