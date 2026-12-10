#include "fingerprint/matcher.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

/* Copies the banner into `subject` as a C string that regexec() can see whole. */
static void prepare_subject(const struct banner *banner, char subject[BANNER_MAX + 1])
{
    size_t length = banner->length < BANNER_MAX ? banner->length : BANNER_MAX;

    for (size_t i = 0; i < length; i++) {
        char c = banner->data[i];
        subject[i] = c != '\0' ? c : FINGERPRINT_NUL_PLACEHOLDER;
    }
    subject[length] = '\0';
}

static bool rule_applies(const struct fingerprint_rule *rule, const struct banner *banner)
{
    return rule->probe == NULL || strcmp(rule->probe, banner->probe) == 0;
}

/* Copies capture group `group` into `out`; an unused group gives "". */
static void copy_group(const char *subject, const regmatch_t *groups, size_t group,
                       char *out, size_t size)
{
    out[0] = '\0';
    if (group == 0 || groups[group].rm_so < 0) {
        return;
    }

    size_t length = (size_t)(groups[group].rm_eo - groups[group].rm_so);
    if (length >= size) {
        length = size - 1;
    }
    memcpy(out, subject + groups[group].rm_so, length);
    out[length] = '\0';
}

static void fill_match(const struct fingerprint_rule *rule, const char *subject,
                       const regmatch_t *groups, struct service_match *out)
{
    snprintf(out->service, sizeof(out->service), "%s", rule->service);
    snprintf(out->product, sizeof(out->product), "%s",
             rule->product != NULL ? rule->product : "");
    copy_group(subject, groups, rule->version_group, out->version, sizeof(out->version));
    copy_group(subject, groups, rule->info_group, out->info, sizeof(out->info));
}

int fingerprint_match(const struct fingerprint_db *db, const struct banner *banner,
                      struct service_match *out)
{
    char subject[BANNER_MAX + 1] = "";
    prepare_subject(banner, subject);

    for (size_t i = 0; i < db->count; i++) {
        const struct fingerprint_rule *rule = &db->rules[i];
        regmatch_t groups[FINGERPRINT_GROUPS_MAX + 1] = {0};

        if (!rule_applies(rule, banner)) {
            continue;
        }
        if (regexec(&rule->regex, subject, FINGERPRINT_GROUPS_MAX + 1, groups, 0) == 0) {
            fill_match(rule, subject, groups, out);
            return 0;
        }
    }
    return -1;
}
