#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "util/json_utils.h"
#include "util/log.h"

#define FIXTURES "tests/fixtures/"

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            failures++;                                                          \
        }                                                                        \
    } while (0)

static void test_load_rejects_bad_files(void)
{
    CHECK(json_load_file(FIXTURES "json_broken.json") == NULL);
    CHECK(json_load_file(FIXTURES "json_array_root.json") == NULL);
    CHECK(json_load_file(FIXTURES "does-not-exist.json") == NULL);
}

static void test_check_version(const cJSON *root)
{
    CHECK(json_check_version(root, 1, "valid") == 0);
    CHECK(json_check_version(root, 2, "valid") != 0);

    cJSON *other = json_load_file(FIXTURES "json_version_2.json");
    CHECK(other != NULL);
    CHECK(json_check_version(other, 1, "version_2") != 0);
    cJSON_Delete(other);
}

static void test_get_string(const cJSON *root)
{
    const char *name = json_get_string(root, "name");
    CHECK(name != NULL && strcmp(name, "vscan") == 0);
    CHECK(json_get_string(root, "missing") == NULL);
    CHECK(json_get_string(root, "group") == NULL); /* a number, not a string */
}

static void test_get_array(const cJSON *root)
{
    const cJSON *items = json_get_array(root, "items");
    CHECK(items != NULL && cJSON_GetArraySize(items) == 3);
    CHECK(json_get_array(root, "name") == NULL);
}

static void test_get_size(const cJSON *root)
{
    size_t value = 0;
    CHECK(json_get_size(root, "group", 0, 9, &value) == 0 && value == 2);
    CHECK(json_get_size(root, "missing", 7, 9, &value) == 0 && value == 7);
    CHECK(json_get_size(root, "negative", 0, 9, &value) != 0);
    CHECK(json_get_size(root, "fraction", 0, 9, &value) != 0);
    CHECK(json_get_size(root, "big", 0, 9, &value) != 0);
    CHECK(json_get_size(root, "name", 0, 9, &value) != 0);
}

static void test_get_bool(const cJSON *root)
{
    bool flag = false;
    CHECK(json_get_bool(root, "flag", false, &flag) == 0 && flag);
    CHECK(json_get_bool(root, "missing", true, &flag) == 0 && flag);
    CHECK(json_get_bool(root, "not_bool", false, &flag) != 0);
}

int main(void)
{
    log_set_level(LOG_LEVEL_NONE);

    test_load_rejects_bad_files();

    cJSON *root = json_load_file(FIXTURES "json_valid.json");
    CHECK(root != NULL);
    if (root != NULL) {
        test_check_version(root);
        test_get_string(root);
        test_get_array(root);
        test_get_size(root);
        test_get_bool(root);
        cJSON_Delete(root);
    }

    if (failures > 0) {
        printf("json_utils tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("json_utils tests: all passed\n");
    return EXIT_SUCCESS;
}
