/*
 * Regression tests for data/services.json: real-world banners and the
 * identification each one must produce.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fingerprint/fingerprint_db.h"
#include "fingerprint/matcher.h"
#include "service/banner.h"
#include "util/log.h"

#define SERVICES_DB "data/services.json"

static int failures = 0;

struct banner_case {
    const char *data;
    size_t length; /* 0: use strlen(data); binary cases give it explicitly */
    const char *service;
    const char *product;
    const char *version;
    const char *info;
};

static const char mariadb_greeting[] =
    "[\0\0\0\n11.8.10-MariaDB-ubu2404\0\r\0\0\0Ws_bM:xo\0";
static const char mysql_greeting[] = "J\0\0\0\n8.0.36\0\x08\0\0\0abc";
static const char mysql_denied[] =
    "E\0\0\0\xffj\x04Host '172.17.0.1' is not allowed to connect to this MySQL server";

static const struct banner_case cases[] = {
    /* SSH */
    { "SSH-2.0-OpenSSH_10.3\r\n", 0, "ssh", "OpenSSH", "10.3", "" },
    { "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", 0,
      "ssh", "OpenSSH", "9.6p1", "Ubuntu-3ubuntu13" },
    { "SSH-2.0-dropbear_2022.83\r\n", 0, "ssh", "Dropbear", "2022.83", "" },
    { "SSH-2.0-Cisco-1.25\r\n", 0, "ssh", "", "", "Cisco-1.25" },

    /* FTP */
    { "220 (vsFTPd 3.0.5)\r\n", 0, "ftp", "vsftpd", "3.0.5", "" },
    { "220 ProFTPD 1.3.8 Server (Debian) [::ffff:10.0.0.5]\r\n", 0,
      "ftp", "ProFTPD", "1.3.8", "" },
    { "220 Welcome Alpine ftp server https://hub.docker.com/r/delfer/alpine-ftp-server/\r\n", 0,
      "ftp", "", "", "" },

    /* SMTP */
    { "220 mail.example.com ESMTP Postfix (Ubuntu)\r\n", 0, "smtp", "Postfix", "", "Ubuntu" },
    { "220 mx.example.org ESMTP Exim 4.97 Mon, 01 Jan 2026 10:00:00 +0000\r\n", 0,
      "smtp", "Exim", "4.97", "" },
    { "220 cbeaaca66c41 Mailpit ESMTP Service ready\r\n", 0, "smtp", "Mailpit", "", "" },
    { "220 smtp.example.net ESMTP ready\r\n", 0, "smtp", "", "", "" },

    /* Mail retrieval */
    { "+OK Dovecot (Ubuntu) ready.\r\n", 0, "pop3", "Dovecot", "", "" },
    { "* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", 0, "imap", "Dovecot", "", "" },

    /* Databases and caches */
    { mariadb_greeting, sizeof(mariadb_greeting) - 1,
      "mysql", "MariaDB", "11.8.10", "ubu2404" },
    { mysql_greeting, sizeof(mysql_greeting) - 1, "mysql", "MySQL", "8.0.36", "" },
    { mysql_denied, sizeof(mysql_denied) - 1, "mysql", "", "", "MySQL" },
    { "-ERR unknown command 'HEAD', with args beginning with: '/' 'HTTP/1.0' \r\n", 0,
      "redis", "Redis", "", "" },
    { "-DENIED Redis is running in protected mode because protected mode is enabled\r\n", 0,
      "redis", "Redis", "", "" },

    /* HTTP */
    { "HTTP/1.1 200 OK\r\nServer: nginx/1.27.5\r\nDate: Thu, 10 Dec 2026 19:25:29 GMT\r\n\r\n",
      0, "http", "nginx", "1.27.5", "" },
    { "HTTP/1.1 200 OK\r\nDate: Thu, 10 Dec 2026 19:25:30 GMT\r\n"
      "Server: Apache/2.4.72 (Unix)\r\nETag: \"bf-661fdbf938440\"\r\n\r\n",
      0, "http", "Apache httpd", "2.4.72", "Unix" },
    { "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\nCF-RAY: 8c1a2b3c4d5e6f70-AMS\r\n\r\n",
      0, "http", "Cloudflare", "", "" },
    { "HTTP/1.0 200 OK\r\nServer: SimpleHTTP/0.6 Python/3.12.4\r\n\r\n", 0,
      "http", "Python http.server", "3.12.4", "" },
    { "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nServer: AirTunes/960.13.25\r\n\r\n", 0,
      "http", "Apple AirPlay", "960.13.25", "" },
    { "HTTP/1.1 200 OK\r\nserver: uvicorn\r\n\r\n", 0, "http", "", "", "uvicorn" },
    { "HTTP/1.0 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n", 0,
      "http", "", "", "" },

    /* Other */
    { "RFB 003.008\n", 0, "vnc", "", "", "003.008" },
};

static void check_field(size_t index, const char *name, const char *actual,
                        const char *expected)
{
    if (strcmp(actual, expected) != 0) {
        fprintf(stderr, "FAIL case #%zu: %s is \"%s\", expected \"%s\"\n", index, name,
                actual, expected);
        failures++;
    }
}

static void run_case(const struct fingerprint_db *db, size_t index,
                     const struct banner_case *test)
{
    struct banner banner = {0};
    struct service_match match = {0};

    banner.length = test->length != 0 ? test->length : strlen(test->data);
    memcpy(banner.data, test->data, banner.length);

    if (fingerprint_match(db, &banner, &match) != 0) {
        fprintf(stderr, "FAIL case #%zu: no rule matched\n", index);
        failures++;
        return;
    }
    check_field(index, "service", match.service, test->service);
    check_field(index, "product", match.product, test->product);
    check_field(index, "version", match.version, test->version);
    check_field(index, "info", match.info, test->info);
}

static void test_unknown_banner_does_not_match(const struct fingerprint_db *db)
{
    const char data[] = "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03";
    struct banner banner = {0};
    struct service_match match = {0};

    banner.length = sizeof(data) - 1;
    memcpy(banner.data, data, banner.length);
    if (fingerprint_match(db, &banner, &match) == 0) {
        fprintf(stderr, "FAIL: TLS bytes matched as \"%s\"\n", match.service);
        failures++;
    }
}

int main(void)
{
    log_set_level(LOG_LEVEL_ERROR);

    struct fingerprint_db db = {0};
    if (fingerprint_db_load(SERVICES_DB, &db) != 0) {
        printf("services_db tests: cannot load %s\n", SERVICES_DB);
        return EXIT_FAILURE;
    }

    size_t count = sizeof(cases) / sizeof(cases[0]);
    for (size_t i = 0; i < count; i++) {
        run_case(&db, i, &cases[i]);
    }
    test_unknown_banner_does_not_match(&db);
    fingerprint_db_free(&db);

    if (failures > 0) {
        printf("services_db tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("services_db tests: all passed (%zu banners)\n", count);
    return EXIT_SUCCESS;
}
