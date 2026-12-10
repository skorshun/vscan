#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "util/file.h"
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

static void test_reads_whole_file(void)
{
    size_t length = 0;
    char *text = file_read_all(FIXTURES "hello.txt", 1024, &length);
    CHECK(text != NULL);
    CHECK(length == 13);
    CHECK(text != NULL && strcmp(text, "hello, vscan\n") == 0);
    free(text);
}

static void test_reads_empty_file(void)
{
    size_t length = 99;
    char *text = file_read_all(FIXTURES "empty.txt", 1024, &length);
    CHECK(text != NULL);
    CHECK(length == 0);
    CHECK(text != NULL && text[0] == '\0');
    free(text);
}

static void test_length_is_optional(void)
{
    char *text = file_read_all(FIXTURES "hello.txt", 1024, NULL);
    CHECK(text != NULL);
    free(text);
}

static void test_exact_limit_is_allowed(void)
{
    char *text = file_read_all(FIXTURES "hello.txt", 13, NULL);
    CHECK(text != NULL);
    free(text);
}

static void test_file_over_limit_is_rejected(void)
{
    CHECK(file_read_all(FIXTURES "hello.txt", 12, NULL) == NULL);
}

static void test_missing_file_is_rejected(void)
{
    CHECK(file_read_all(FIXTURES "does-not-exist.txt", 1024, NULL) == NULL);
}

int main(void)
{
    log_set_level(LOG_LEVEL_NONE);

    test_reads_whole_file();
    test_reads_empty_file();
    test_length_is_optional();
    test_exact_limit_is_allowed();
    test_file_over_limit_is_rejected();
    test_missing_file_is_rejected();

    if (failures > 0) {
        printf("file tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("file tests: all passed\n");
    return EXIT_SUCCESS;
}
