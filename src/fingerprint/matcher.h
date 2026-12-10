#ifndef VSCAN_FINGERPRINT_MATCHER_H
#define VSCAN_FINGERPRINT_MATCHER_H

#include "fingerprint/fingerprint_db.h"
#include "service/banner.h"

#define SERVICE_FIELD_MAX 64

/*
 * NUL bytes cannot reach regexec(), which works on C strings, so patterns
 * see every NUL byte of a banner as this character ("\u0001" in JSON).
 */
#define FINGERPRINT_NUL_PLACEHOLDER '\x01'

/*
 * What a banner revealed about a service. Fields are copied from untrusted
 * data and truncated to SERVICE_FIELD_MAX - 1 bytes: escape before printing.
 * Unknown fields are empty strings.
 */
struct service_match {
    char service[SERVICE_FIELD_MAX];
    char product[SERVICE_FIELD_MAX];
    char version[SERVICE_FIELD_MAX];
    char info[SERVICE_FIELD_MAX];
};

/*
 * Tries the rules in order and reports the first one that matches.
 * Returns 0 and fills `out` on a match, -1 if no rule matches.
 * Safe to call from several threads: regexec() does not modify the rules.
 */
int fingerprint_match(const struct fingerprint_db *db, const struct banner *banner,
                      struct service_match *out);

#endif
