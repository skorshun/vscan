#include <stdio.h>
#include <stdlib.h>

#include "net/port_range.h"
#include "util/log.h"

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            failures++;                                                          \
        }                                                                        \
    } while (0)

static void test_single_port(void)
{
    struct port_list list = {0};
    CHECK(port_list_parse("80", &list) == 0);
    CHECK(list.count == 1);
    CHECK(list.count == 1 && list.ports[0] == 80);
    port_list_free(&list);
}

static void test_range(void)
{
    struct port_list list = {0};
    CHECK(port_list_parse("20-25", &list) == 0);
    CHECK(list.count == 6);
    CHECK(list.count == 6 && list.ports[0] == 20 && list.ports[5] == 25);
    port_list_free(&list);
}

static void test_mixed_sorted_and_unique(void)
{
    struct port_list list = {0};
    CHECK(port_list_parse("443,80,79-81,80", &list) == 0);
    CHECK(list.count == 4);
    if (list.count == 4) {
        CHECK(list.ports[0] == 79);
        CHECK(list.ports[1] == 80);
        CHECK(list.ports[2] == 81);
        CHECK(list.ports[3] == 443);
    }
    port_list_free(&list);
}

static void test_full_range(void)
{
    struct port_list list = {0};
    CHECK(port_list_parse("1-65535", &list) == 0);
    CHECK(list.count == 65535);
    port_list_free(&list);
}

static void test_invalid_specs(void)
{
    const char *invalid[] = { "", "0", "65536", "abc", "10-5", "80-", "-80", "1-2-3", "22,x" };

    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        struct port_list list = {0};
        int rc = port_list_parse(invalid[i], &list);
        if (rc == 0) {
            fprintf(stderr, "FAIL: '%s' should be rejected\n", invalid[i]);
            failures++;
        }
        CHECK(list.ports == NULL && list.count == 0);
    }
}

int main(void)
{
    log_set_level(LOG_LEVEL_NONE); /* invalid inputs log errors; keep output clean */

    test_single_port();
    test_range();
    test_mixed_sorted_and_unique();
    test_full_range();
    test_invalid_specs();

    if (failures > 0) {
        printf("port_range tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("port_range tests: all passed\n");
    return EXIT_SUCCESS;
}
