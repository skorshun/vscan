#include "util/json_utils.h"

#include <math.h>
#include <stdlib.h>

#include "util/file.h"
#include "util/log.h"

/* 1-based line number of `position` inside `text`, for error messages. */
static size_t line_number(const char *text, const char *position)
{
    size_t line = 1;
    for (const char *p = text; p < position && *p != '\0'; p++) {
        if (*p == '\n') {
            line++;
        }
    }
    return line;
}

cJSON *json_load_file(const char *path)
{
    char *text = file_read_all(path, JSON_FILE_MAX_SIZE, NULL);
    if (text == NULL) {
        return NULL;
    }

    cJSON *root = cJSON_Parse(text);
    if (root == NULL) {
        const char *error = cJSON_GetErrorPtr();
        size_t line = error != NULL ? line_number(text, error) : 0;
        log_error("'%s': invalid JSON near line %zu", path, line);
    } else if (!cJSON_IsObject(root)) {
        log_error("'%s': top-level value must be an object", path);
        cJSON_Delete(root);
        root = NULL;
    }

    free(text);
    return root;
}

int json_check_version(const cJSON *root, int expected, const char *path)
{
    const cJSON *version = cJSON_GetObjectItemCaseSensitive(root, "version");

    if (!cJSON_IsNumber(version) || version->valuedouble != (double)expected) {
        log_error("'%s': unsupported or missing \"version\" (expected %d)", path, expected);
        return -1;
    }
    return 0;
}

const char *json_get_string(const cJSON *object, const char *key)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(object, key);
    return cJSON_IsString(item) ? item->valuestring : NULL;
}

const cJSON *json_get_array(const cJSON *object, const char *key)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(object, key);
    return cJSON_IsArray(item) ? item : NULL;
}

int json_get_size(const cJSON *object, const char *key, size_t fallback, size_t max,
                  size_t *out)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(object, key);
    if (item == NULL) {
        *out = fallback;
        return 0;
    }

    /* JSON has only doubles: reject 1.5, -1 and values above `max`. */
    if (!cJSON_IsNumber(item)) {
        return -1;
    }
    double value = item->valuedouble;
    if (value < 0 || value > (double)max || floor(value) != value) {
        return -1;
    }

    *out = (size_t)value;
    return 0;
}

int json_get_bool(const cJSON *object, const char *key, bool fallback, bool *out)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(object, key);
    if (item == NULL) {
        *out = fallback;
        return 0;
    }
    if (!cJSON_IsBool(item)) {
        return -1;
    }

    *out = cJSON_IsTrue(item);
    return 0;
}
