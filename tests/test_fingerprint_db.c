#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fingerprint/fingerprint_db.h"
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

static bool string_equals(const char *actual, const char *expected)
{
    return actual != NULL && strcmp(actual, expected) == 0;
}

static void test_loads_all_fields(void)
{
    struct fingerprint_db db = {0};
    CHECK(fingerprint_db_load(FIXTURES "fingerprints_valid.json", &db) == 0);
    CHECK(db.count == 2);
    if (db.count != 2) {
        fingerprint_db_free(&db);
        return;
    }

    const struct fingerprint_rule *ssh = &db.rules[0];
    CHECK(string_equals(ssh->service, "ssh"));
    CHECK(string_equals(ssh->product, "OpenSSH"));
    CHECK(string_equals(ssh->probe, "null"));
    CHECK(ssh->version_group == 1);
    CHECK(ssh->info_group == 3);
    CHECK(ssh->regex.re_nsub == 3);

    const struct fingerprint_rule *ftp = &db.rules[1];
    CHECK(string_equals(ftp->service, "ftp"));
    CHECK(ftp->product == NULL);
    CHECK(ftp->probe == NULL);
    CHECK(ftp->version_group == 0 && ftp->info_group == 0);

    fingerprint_db_free(&db);
    fingerprint_db_free(&db); /* must be safe */
    CHECK(db.rules == NULL && db.count == 0);
}

static void test_rejects_invalid_files(void)
{
    const char *invalid[] = {
        FIXTURES "fingerprints_bad_regex.json",
        FIXTURES "fingerprints_bad_group.json",
        FIXTURES "fingerprints_no_service.json",
        FIXTURES "fingerprints_bad_flag.json",
        FIXTURES "fingerprints_second_bad.json", /* first rule must be freed */
        FIXTURES "json_version_2.json",
    };

    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        struct fingerprint_db db = {0};
        if (fingerprint_db_load(invalid[i], &db) == 0) {
            fprintf(stderr, "FAIL: '%s' should be rejected\n", invalid[i]);
            failures++;
        }
        CHECK(db.rules == NULL && db.count == 0);
        fingerprint_db_free(&db);
    }
}

int main(void)
{
    log_set_level(LOG_LEVEL_NONE);

    test_loads_all_fields();
    test_rejects_invalid_files();

    if (failures > 0) {
        printf("fingerprint_db tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("fingerprint_db tests: all passed\n");
    return EXIT_SUCCESS;
}
