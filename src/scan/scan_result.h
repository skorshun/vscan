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

struct port_result {
    uint16_t port;
    enum port_state state;
};

/* One entry per scanned port, in the same order as the port list. */
struct scan_results {
    struct port_result *items;
    size_t count;
};

int scan_results_init(struct scan_results *results, size_t count);
void scan_results_free(struct scan_results *results);

const char *port_state_to_string(enum port_state state);

#endif
