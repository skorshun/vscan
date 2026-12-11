#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "service/probe.h"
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

/* The shipped database must always load and keep its basic probes. */
static void test_loads_project_probes(void)
{
    struct probe_list list = {0};
    CHECK(probe_list_load("data/probes.json", &list) == 0);
    CHECK(list.count >= 2);

    if (list.count >= 2) {
        CHECK(strcmp(list.items[0].name, "null") == 0);
        CHECK(list.items[0].payload == NULL);
        CHECK(strcmp(list.items[1].name, "http") == 0);
        CHECK(list.items[1].payload != NULL &&
              strncmp(list.items[1].payload, "HEAD / HTTP/1.0\r\n", 17) == 0);
        CHECK(list.items[1].payload_length == strlen(list.items[1].payload));
    }

    probe_list_free(&list);
    probe_list_free(&list); /* must be safe */
    CHECK(list.items == NULL && list.count == 0);
}

static void test_rejects_invalid_files(void)
{
    const char *invalid[] = {
        FIXTURES "probes_duplicate.json",
        FIXTURES "probes_bad_payload.json",
        FIXTURES "probes_empty.json",
        FIXTURES "probes_no_name.json",
        FIXTURES "json_version_2.json",
    };

    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        struct probe_list list = {0};
        if (probe_list_load(invalid[i], &list) == 0) {
            fprintf(stderr, "FAIL: '%s' should be rejected\n", invalid[i]);
            failures++;
        }
        CHECK(list.items == NULL && list.count == 0);
        probe_list_free(&list);
    }
}

int main(void)
{
    log_set_level(LOG_LEVEL_NONE);

    test_loads_project_probes();
    test_rejects_invalid_files();

    if (failures > 0) {
        printf("probe tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("probe tests: all passed\n");
    return EXIT_SUCCESS;
}
