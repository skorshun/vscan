#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fingerprint/fingerprint_db.h"
#include "fingerprint/matcher.h"
#include "service/banner.h"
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

static void make_banner(struct banner *banner, const char *data, size_t length,
                        const char *probe)
{
    memset(banner, 0, sizeof(*banner));
    memcpy(banner->data, data, length);
    banner->length = length;
    snprintf(banner->probe, sizeof(banner->probe), "%s", probe);
}

static void test_extracts_product_version_and_info(const struct fingerprint_db *db)
{
    const char data[] = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n";
    struct banner banner = {0};
    struct service_match match = {0};
    make_banner(&banner, data, sizeof(data) - 1, "null");

    CHECK(fingerprint_match(db, &banner, &match) == 0);
    CHECK(strcmp(match.service, "ssh") == 0);
    CHECK(strcmp(match.product, "OpenSSH") == 0);
    CHECK(strcmp(match.version, "9.6p1") == 0);
    CHECK(strcmp(match.info, "Ubuntu-3ubuntu13") == 0);
}

static void test_unused_optional_group_is_empty(const struct fingerprint_db *db)
{
    const char data[] = "SSH-2.0-OpenSSH_10.3\r\n";
    struct banner banner = {0};
    struct service_match match = {0};
    make_banner(&banner, data, sizeof(data) - 1, "null");

    CHECK(fingerprint_match(db, &banner, &match) == 0);
    CHECK(strcmp(match.version, "10.3") == 0);
    CHECK(match.info[0] == '\0');
}

static void test_probe_filter(const struct fingerprint_db *db)
{
    const char data[] = "SSH-2.0-OpenSSH_10.3\r\n";
    struct banner banner = {0};
    struct service_match match = {0};
    make_banner(&banner, data, sizeof(data) - 1, "http"); /* the ssh rule wants "null" */

    CHECK(fingerprint_match(db, &banner, &match) != 0);
}

static void test_ignore_case_and_missing_product(const struct fingerprint_db *db)
{
    const char data[] = "220 Welcome Alpine FTP server\r\n";
    struct banner banner = {0};
    struct service_match match = {0};
    make_banner(&banner, data, sizeof(data) - 1, "null");

    CHECK(fingerprint_match(db, &banner, &match) == 0);
    CHECK(strcmp(match.service, "ftp") == 0);
    CHECK(match.product[0] == '\0');
    CHECK(match.version[0] == '\0');
}

static void test_no_match(const struct fingerprint_db *db)
{
    const char data[] = "HTTP/1.1 200 OK\r\n";
    struct banner banner = {0};
    struct service_match match = {0};
    make_banner(&banner, data, sizeof(data) - 1, "http");

    CHECK(fingerprint_match(db, &banner, &match) != 0);
}

static void test_nul_bytes_are_matchable(const struct fingerprint_db *db)
{
    /* Start of a MySQL greeting: length, sequence, protocol 10, version, NUL. */
    const char data[] = { 'J', 0, 0, 0, 0x0a, '8', '.', '0', '.', '3', '6', 0, 'x' };
    struct banner banner = {0};
    struct service_match match = {0};
    make_banner(&banner, data, sizeof(data), "null");

    CHECK(fingerprint_match(db, &banner, &match) == 0);
    CHECK(strcmp(match.service, "mysql") == 0);
    CHECK(strcmp(match.version, "8.0.36") == 0);
}

static void test_long_group_is_truncated(const struct fingerprint_db *db)
{
    char data[200] = "LONG ";
    memset(data + 5, 'v', sizeof(data) - 5);
    struct banner banner = {0};
    struct service_match match = {0};
    make_banner(&banner, data, sizeof(data), "null");

    CHECK(fingerprint_match(db, &banner, &match) == 0);
    CHECK(strlen(match.version) == SERVICE_FIELD_MAX - 1);
}

int main(void)
{
    log_set_level(LOG_LEVEL_NONE);

    struct fingerprint_db text_db = {0};
    CHECK(fingerprint_db_load(FIXTURES "fingerprints_valid.json", &text_db) == 0);
    if (text_db.count > 0) {
        test_extracts_product_version_and_info(&text_db);
        test_unused_optional_group_is_empty(&text_db);
        test_probe_filter(&text_db);
        test_ignore_case_and_missing_product(&text_db);
        test_no_match(&text_db);
    }
    fingerprint_db_free(&text_db);

    struct fingerprint_db binary_db = {0};
    CHECK(fingerprint_db_load(FIXTURES "fingerprints_matching.json", &binary_db) == 0);
    if (binary_db.count > 0) {
        test_nul_bytes_are_matchable(&binary_db);
        test_long_group_is_truncated(&binary_db);
    }
    fingerprint_db_free(&binary_db);

    if (failures > 0) {
        printf("matcher tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("matcher tests: all passed\n");
    return EXIT_SUCCESS;
}
