#ifndef VSCAN_FINGERPRINT_FINGERPRINT_DB_H
#define VSCAN_FINGERPRINT_FINGERPRINT_DB_H

#include <regex.h>
#include <stddef.h>

#define FINGERPRINT_RULES_MAX  1024
#define FINGERPRINT_GROUPS_MAX 9

/* If `regex` matches a banner, the service is `service` (and maybe `product`). */
struct fingerprint_rule {
    char *service;        /* "ssh", "http", ...; always set */
    char *product;        /* "OpenSSH"; NULL if the rule does not know it */
    char *probe;          /* only match answers to this probe; NULL: any probe */
    regex_t regex;        /* compiled POSIX extended regular expression */
    size_t version_group; /* capture group holding the version; 0: none */
    size_t info_group;    /* capture group holding extra details; 0: none */
};

/* Rules in file order: the first matching rule wins. */
struct fingerprint_db {
    struct fingerprint_rule *rules;
    size_t count;
};

/*
 * Loads fingerprint rules from a JSON file:
 *
 *   { "version": 1,
 *     "fingerprints": [
 *       { "service": "ssh", "product": "OpenSSH", "probe": "null",
 *         "pattern": "^SSH-[0-9.]+-OpenSSH_([A-Za-z0-9.]+)",
 *         "version_group": 1, "info_group": 0, "ignore_case": false } ] }
 *
 * Only "service" and "pattern" are required. Every pattern is compiled and
 * its group numbers are checked at load time.
 * Returns 0 on success, -1 on any error (logged). On success the caller
 * releases the database with fingerprint_db_free().
 */
int fingerprint_db_load(const char *path, struct fingerprint_db *out);

/* Frees all rules and their compiled patterns. Safe to call twice. */
void fingerprint_db_free(struct fingerprint_db *db);

#endif
