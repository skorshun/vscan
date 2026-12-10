#ifndef VSCAN_UTIL_JSON_UTILS_H
#define VSCAN_UTIL_JSON_UTILS_H

#include <stdbool.h>
#include <stddef.h>

#include "cjson/cJSON.h"

/* Data files are small; anything bigger is a mistake or an attack. */
#define JSON_FILE_MAX_SIZE (1024 * 1024)

/*
 * Reads and parses a JSON file whose top-level value must be an object.
 * Returns the parsed tree, which the caller releases with cJSON_Delete(),
 * or NULL on failure (an error with the line number is logged).
 * Not thread-safe: cJSON reports parse errors through a global.
 */
cJSON *json_load_file(const char *path);

/*
 * Checks that the integer field "version" equals `expected`, so that an
 * incompatible data file is rejected instead of misread.
 * Returns 0 if it matches, -1 otherwise (logged with `path` for context).
 */
int json_check_version(const cJSON *root, int expected, const char *path);

/* Returns the string value of `key`, or NULL if it is missing or not a string. */
const char *json_get_string(const cJSON *object, const char *key);

/* Returns the array value of `key`, or NULL if it is missing or not an array. */
const cJSON *json_get_array(const cJSON *object, const char *key);

/*
 * Reads an optional non-negative integer. A missing key yields `fallback`.
 * Returns 0 on success, -1 if the value is present but not a whole number
 * in the range 0..max.
 */
int json_get_size(const cJSON *object, const char *key, size_t fallback, size_t max,
                  size_t *out);

/*
 * Reads an optional boolean. A missing key yields `fallback`.
 * Returns 0 on success, -1 if the value is present but not true/false.
 */
int json_get_bool(const cJSON *object, const char *key, bool fallback, bool *out);

#endif
