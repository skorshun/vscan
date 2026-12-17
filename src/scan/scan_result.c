#include "scan/scan_result.h"

#include <stdlib.h>

#include "util/log.h"

int scan_results_init(struct scan_results *results, size_t count)
{
    results->items = calloc(count, sizeof(*results->items));
    if (results->items == NULL) {
        log_error("out of memory");
        results->count = 0;
        return -1;
    }
    results->count = count;
    return 0;
}

void scan_results_free(struct scan_results *results)
{
    for (size_t i = 0; i < results->count; i++) {
        free(results->items[i].banner);
        free(results->items[i].match);
        free(results->items[i].tls);
    }
    free(results->items);
    results->items = NULL;
    results->count = 0;
}

const char *port_state_to_string(enum port_state state)
{
    switch (state) {
    case PORT_OPEN:
        return "open";
    case PORT_CLOSED:
        return "closed";
    case PORT_FILTERED:
        return "filtered";
    case PORT_ERROR:
        return "error";
    default:
        return "unknown";
    }
}
