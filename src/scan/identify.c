#include "scan/identify.h"

#include <stdlib.h>

#include "fingerprint/matcher.h"
#include "service/banner.h"
#include "util/log.h"

/* Returns a heap-allocated match, or NULL if no rule recognizes the banner. */
static struct service_match *identify_banner(const struct fingerprint_db *db,
                                             const struct banner *banner, uint16_t port)
{
    struct service_match *match = malloc(sizeof(*match));
    if (match == NULL) {
        log_warn("out of memory while identifying port %u", (unsigned)port);
        return NULL;
    }

    if (fingerprint_match(db, banner, match) != 0) {
        log_debug("port %u: banner not recognized", (unsigned)port);
        free(match);
        return NULL;
    }

    log_debug("port %u: identified as %s", (unsigned)port, match->service);
    return match;
}

size_t scan_identify_services(const struct fingerprint_db *db, struct scan_results *results)
{
    size_t identified = 0;

    for (size_t i = 0; i < results->count; i++) {
        struct port_result *item = &results->items[i];
        if (item->banner == NULL) {
            continue;
        }

        item->match = identify_banner(db, item->banner, item->port);
        if (item->match != NULL) {
            identified++;
        }
    }
    return identified;
}
