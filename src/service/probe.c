#include "service/probe.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "util/json_utils.h"
#include "util/log.h"

#define PROBES_FORMAT_VERSION 1

static int parse_name(const cJSON *item, size_t index, const char *path, struct probe *out)
{
    const char *name = json_get_string(item, "name");

    if (name == NULL || name[0] == '\0' || strlen(name) >= PROBE_NAME_MAX) {
        log_error("'%s': probe #%zu needs a \"name\" of 1-%d characters", path, index,
                  PROBE_NAME_MAX - 1);
        return -1;
    }
    snprintf(out->name, sizeof(out->name), "%s", name);
    return 0;
}

/* The payload is optional: a probe without one only listens. */
static int parse_payload(const cJSON *item, size_t index, const char *path, struct probe *out)
{
    if (cJSON_GetObjectItemCaseSensitive(item, "payload") == NULL) {
        return 0;
    }

    const char *payload = json_get_string(item, "payload");
    if (payload == NULL || payload[0] == '\0') {
        log_error("'%s': probe #%zu: \"payload\" must be a non-empty string", path, index);
        return -1;
    }

    out->payload = strdup(payload);
    if (out->payload == NULL) {
        log_error("out of memory");
        return -1;
    }
    out->payload_length = strlen(payload);
    return 0;
}

static bool has_probe_named(const struct probe_list *list, const char *name)
{
    for (size_t i = 0; i < list->count; i++) {
        if (strcmp(list->items[i].name, name) == 0) {
            return true;
        }
    }
    return false;
}

/* Parses one array element and appends it to `list` (which has room for it). */
static int append_probe(const cJSON *item, const char *path, struct probe_list *list)
{
    size_t index = list->count;
    struct probe *probe = &list->items[index];

    if (!cJSON_IsObject(item)) {
        log_error("'%s': probe #%zu is not an object", path, index);
        return -1;
    }
    if (parse_name(item, index, path, probe) != 0) {
        return -1;
    }
    if (has_probe_named(list, probe->name)) {
        log_error("'%s': duplicate probe name \"%s\"", path, probe->name);
        return -1;
    }
    if (parse_payload(item, index, path, probe) != 0) {
        return -1;
    }

    list->count++;
    return 0;
}

int probe_list_load(const char *path, struct probe_list *out)
{
    out->items = NULL;
    out->count = 0;

    cJSON *root = json_load_file(path);
    if (root == NULL) {
        return -1;
    }

    int status = -1;
    if (json_check_version(root, PROBES_FORMAT_VERSION, path) != 0) {
        goto cleanup;
    }

    const cJSON *probes = json_get_array(root, "probes");
    int total = probes != NULL ? cJSON_GetArraySize(probes) : 0;
    if (total < 1 || total > PROBE_COUNT_MAX) {
        log_error("'%s': \"probes\" must be an array of 1-%d probes", path, PROBE_COUNT_MAX);
        goto cleanup;
    }

    out->items = calloc((size_t)total, sizeof(*out->items));
    if (out->items == NULL) {
        log_error("out of memory");
        goto cleanup;
    }

    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, probes) {
        if (append_probe(item, path, out) != 0) {
            goto cleanup;
        }
    }
    status = 0;

cleanup:
    cJSON_Delete(root);
    if (status != 0) {
        probe_list_free(out);
    }
    return status;
}

void probe_list_free(struct probe_list *list)
{
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i].payload);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
}
