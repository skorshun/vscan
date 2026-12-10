#include "fingerprint/fingerprint_db.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "util/json_utils.h"
#include "util/log.h"

#define FINGERPRINTS_FORMAT_VERSION 1
#define REGEX_ERROR_MAX             128

/* ---- parsing a single rule ---------------------------------------------- */

/*
 * Copies the string field `key` into `*out`. A missing optional field
 * leaves `*out` NULL; a missing required field or a wrong type is an error.
 */
static int copy_string_field(const cJSON *item, const char *key, bool required,
                             const char *path, size_t index, char **out)
{
    *out = NULL;
    bool present = cJSON_GetObjectItemCaseSensitive(item, key) != NULL;
    const char *value = json_get_string(item, key);

    if (!present && !required) {
        return 0;
    }
    if (value == NULL || value[0] == '\0') {
        log_error("'%s': fingerprint #%zu: \"%s\" must be a non-empty string", path, index,
                  key);
        return -1;
    }

    *out = strdup(value);
    if (*out == NULL) {
        log_error("out of memory");
        return -1;
    }
    return 0;
}

static int read_numeric_fields(const cJSON *item, const char *path, size_t index,
                               struct fingerprint_rule *rule, bool *ignore_case)
{
    if (json_get_size(item, "version_group", 0, FINGERPRINT_GROUPS_MAX,
                      &rule->version_group) != 0 ||
        json_get_size(item, "info_group", 0, FINGERPRINT_GROUPS_MAX, &rule->info_group) != 0) {
        log_error("'%s': fingerprint #%zu: groups must be whole numbers 0-%d", path, index,
                  FINGERPRINT_GROUPS_MAX);
        return -1;
    }
    if (json_get_bool(item, "ignore_case", false, ignore_case) != 0) {
        log_error("'%s': fingerprint #%zu: \"ignore_case\" must be true or false", path,
                  index);
        return -1;
    }
    return 0;
}

static int compile_pattern(const char *pattern, bool ignore_case, const char *path,
                           size_t index, regex_t *out)
{
    int flags = REG_EXTENDED | (ignore_case ? REG_ICASE : 0);
    int rc = regcomp(out, pattern, flags);

    if (rc != 0) {
        char message[REGEX_ERROR_MAX] = "";
        regerror(rc, out, message, sizeof(message));
        log_error("'%s': fingerprint #%zu: bad pattern: %s", path, index, message);
        return -1;
    }
    return 0;
}

/* A group number must refer to a parenthesized group that exists in the pattern. */
static int check_groups(const struct fingerprint_rule *rule, const char *path, size_t index)
{
    size_t groups = rule->regex.re_nsub;

    if (rule->version_group > groups || rule->info_group > groups) {
        log_error("'%s': fingerprint #%zu: pattern has only %zu group(s)", path, index, groups);
        return -1;
    }
    return 0;
}

static void free_rule_strings(struct fingerprint_rule *rule)
{
    free(rule->service);
    free(rule->product);
    free(rule->probe);
    rule->service = NULL;
    rule->product = NULL;
    rule->probe = NULL;
}

/* All or nothing: on failure, everything allocated for the rule is released. */
static int parse_rule(const cJSON *item, const char *path, size_t index,
                      struct fingerprint_rule *rule)
{
    if (!cJSON_IsObject(item)) {
        log_error("'%s': fingerprint #%zu is not an object", path, index);
        return -1;
    }

    bool ignore_case = false;
    const char *pattern = json_get_string(item, "pattern");
    if (pattern == NULL || pattern[0] == '\0') {
        log_error("'%s': fingerprint #%zu needs a non-empty \"pattern\"", path, index);
        return -1;
    }
    if (read_numeric_fields(item, path, index, rule, &ignore_case) != 0) {
        return -1;
    }

    if (copy_string_field(item, "service", true, path, index, &rule->service) != 0 ||
        copy_string_field(item, "product", false, path, index, &rule->product) != 0 ||
        copy_string_field(item, "probe", false, path, index, &rule->probe) != 0) {
        free_rule_strings(rule);
        return -1;
    }

    if (compile_pattern(pattern, ignore_case, path, index, &rule->regex) != 0) {
        free_rule_strings(rule);
        return -1;
    }
    if (check_groups(rule, path, index) != 0) {
        regfree(&rule->regex);
        free_rule_strings(rule);
        return -1;
    }
    return 0;
}

/* ---- public API ---------------------------------------------------------- */

int fingerprint_db_load(const char *path, struct fingerprint_db *out)
{
    out->rules = NULL;
    out->count = 0;

    cJSON *root = json_load_file(path);
    if (root == NULL) {
        return -1;
    }

    int status = -1;
    if (json_check_version(root, FINGERPRINTS_FORMAT_VERSION, path) != 0) {
        goto cleanup;
    }

    const cJSON *rules = json_get_array(root, "fingerprints");
    int total = rules != NULL ? cJSON_GetArraySize(rules) : 0;
    if (total < 1 || total > FINGERPRINT_RULES_MAX) {
        log_error("'%s': \"fingerprints\" must be an array of 1-%d rules", path,
                  FINGERPRINT_RULES_MAX);
        goto cleanup;
    }

    out->rules = calloc((size_t)total, sizeof(*out->rules));
    if (out->rules == NULL) {
        log_error("out of memory");
        goto cleanup;
    }

    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, rules) {
        if (parse_rule(item, path, out->count, &out->rules[out->count]) != 0) {
            goto cleanup;
        }
        out->count++;
    }
    status = 0;

cleanup:
    cJSON_Delete(root);
    if (status != 0) {
        fingerprint_db_free(out);
    }
    return status;
}

void fingerprint_db_free(struct fingerprint_db *db)
{
    for (size_t i = 0; i < db->count; i++) {
        regfree(&db->rules[i].regex);
        free_rule_strings(&db->rules[i]);
    }
    free(db->rules);
    db->rules = NULL;
    db->count = 0;
}
