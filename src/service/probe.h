#ifndef VSCAN_SERVICE_PROBE_H
#define VSCAN_SERVICE_PROBE_H

#include <stddef.h>

#define PROBE_NAME_MAX  32
#define PROBE_COUNT_MAX 64

/* What to send to a service to make it answer. */
struct probe {
    char name[PROBE_NAME_MAX];
    char *payload;         /* NULL: send nothing, just listen; owned by the list */
    size_t payload_length;
};

/* Probes in the order they are tried. */
struct probe_list {
    struct probe *items;
    size_t count;
};

/*
 * Loads probes from a JSON file:
 *
 *   { "version": 1,
 *     "probes": [ { "name": "null" },
 *                 { "name": "http", "payload": "HEAD / HTTP/1.0\r\n\r\n" } ] }
 *
 * Names must be unique; payloads are text (JSON cannot carry NUL bytes).
 * Returns 0 on success, -1 on any error (logged). On success the caller
 * releases the list with probe_list_free().
 */
int probe_list_load(const char *path, struct probe_list *out);

/* Frees the probes and their payloads. Safe to call twice. */
void probe_list_free(struct probe_list *list);

#endif
