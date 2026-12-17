#ifndef VSCAN_SCAN_SCAN_RESULT_H
#define VSCAN_SCAN_SCAN_RESULT_H

#include <stddef.h>
#include <stdint.h>

enum port_state {
    PORT_OPEN,
    PORT_CLOSED,
    PORT_FILTERED,
    PORT_ERROR,
    PORT_STATE_COUNT /* number of states, keep it last */
};

/* Only pointers are stored here, so the full definitions are not needed. */
struct banner;        /* service/banner.h */
struct service_match; /* fingerprint/matcher.h */
struct tls_info;      /* net/tls.h */

struct port_result {
    uint16_t port;
    enum port_state state;
    struct banner *banner;       /* NULL unless the port is open and answered */
    struct service_match *match; /* NULL unless the banner was recognized */
    struct tls_info *tls;        /* NULL unless the port speaks TLS; banner then came over TLS */
    /* banner, match and tls are owned by the results, see scan_results_free() */
};

/* One entry per scanned port, in the same order as the port list. */
struct scan_results {
    struct port_result *items;
    size_t count;
};

/* Allocates `count` zeroed items. Returns 0 on success, -1 if out of memory. */
int scan_results_init(struct scan_results *results, size_t count);

/* Frees the items with their banners, matches and TLS details. Safe to call twice. */
void scan_results_free(struct scan_results *results);

const char *port_state_to_string(enum port_state state);

#endif
