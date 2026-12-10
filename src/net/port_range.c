#include "net/port_range.h"

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "util/log.h"

#define MIN_PORT 1
#define MAX_PORT 65535

static int parse_port_number(const char *text, uint16_t *out)
{
    if (text == NULL || *text == '\0') {
        return -1;
    }

    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);

    if (errno != 0 || *end != '\0' || value < MIN_PORT || value > MAX_PORT) {
        return -1;
    }

    *out = (uint16_t)value;
    return 0;
}

/* Marks ports from a single token ("80" or "8000-8100") in the `selected` table. */
static int parse_token(char *token, bool *selected)
{
    uint16_t first = 0;
    uint16_t last = 0;
    char *dash = strchr(token, '-');

    if (dash == NULL) {
        if (parse_port_number(token, &first) != 0) {
            log_error("invalid port: '%s'", token);
            return -1;
        }
        last = first;
    } else {
        *dash = '\0';
        bool ok = parse_port_number(token, &first) == 0 &&
                  parse_port_number(dash + 1, &last) == 0;
        *dash = '-';

        if (!ok) {
            log_error("invalid port range: '%s'", token);
            return -1;
        }
        if (first > last) {
            log_error("port range start is greater than end: '%s'", token);
            return -1;
        }
    }

    /* `unsigned int`, not uint16_t: with uint16_t, `port <= 65535`
     * is always true and the loop would never end. */
    for (unsigned int port = first; port <= last; port++) {
        selected[port] = true;
    }
    return 0;
}

/* Builds the final list from the table: sorted and without duplicates. */
static int collect_selected_ports(const bool *selected, struct port_list *out)
{
    size_t count = 0;
    for (unsigned int port = MIN_PORT; port <= MAX_PORT; port++) {
        if (selected[port]) {
            count++;
        }
    }

    if (count == 0) {
        log_error("port specification contains no ports");
        return -1;
    }

    out->ports = malloc(count * sizeof(*out->ports));
    if (out->ports == NULL) {
        log_error("out of memory");
        return -1;
    }

    for (unsigned int port = MIN_PORT; port <= MAX_PORT; port++) {
        if (selected[port]) {
            out->ports[out->count++] = (uint16_t)port;
        }
    }
    return 0;
}

int port_list_parse(const char *spec, struct port_list *out)
{
    out->ports = NULL;
    out->count = 0;

    bool *selected = calloc(MAX_PORT + 1, sizeof(*selected));
    char *copy = strdup(spec); /* strtok_r modifies the string */
    int status = -1;

    if (selected == NULL || copy == NULL) {
        log_error("out of memory");
        goto cleanup;
    }

    char *saveptr = NULL;
    for (char *token = strtok_r(copy, ",", &saveptr); token != NULL;
         token = strtok_r(NULL, ",", &saveptr)) {
        if (parse_token(token, selected) != 0) {
            goto cleanup;
        }
    }

    status = collect_selected_ports(selected, out);

cleanup:
    free(copy);
    free(selected);
    if (status != 0) {
        port_list_free(out);
    }
    return status;
}

void port_list_free(struct port_list *list)
{
    free(list->ports);
    list->ports = NULL;
    list->count = 0;
}
