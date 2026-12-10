#ifndef VSCAN_NET_PORT_RANGE_H
#define VSCAN_NET_PORT_RANGE_H

#include <stddef.h>
#include <stdint.h>

/* Sorted list of unique TCP ports. */
struct port_list {
    uint16_t *ports;
    size_t count;
};

/*
 * Parses a port specification like "22", "1-1024" or "22,80,8000-8100".
 * Returns 0 on success, -1 on invalid input (an error is logged).
 * The caller must release the list with port_list_free().
 */
int port_list_parse(const char *spec, struct port_list *out);

void port_list_free(struct port_list *list);

#endif
