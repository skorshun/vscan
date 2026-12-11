#include "report/console_report.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "fingerprint/matcher.h"
#include "service/banner.h"
#include "util/text.h"

#define BANNER_PREVIEW_MAX 60
#define VERSION_TEXT_MAX   60
#define ELLIPSIS           "..."

/* Well-known name of the port from the system services database (/etc/services). */
static const char *service_name(uint16_t port)
{
    struct servent *entry = getservbyport(htons(port), "tcp");
    return entry != NULL ? entry->s_name : "unknown";
}

static void print_header(const struct target *target)
{
    if (strcmp(target->hostname, target->ip) == 0) {
        printf("\nScan report for %s\n", target->ip);
    } else {
        printf("\nScan report for %s (%s)\n", target->hostname, target->ip);
    }
}

static bool has_any_banner(const struct scan_results *results)
{
    for (size_t i = 0; i < results->count; i++) {
        if (results->items[i].banner != NULL) {
            return true;
        }
    }
    return false;
}

static bool is_unrecognized(const struct port_result *item)
{
    return item->banner != NULL && item->match == NULL;
}

/* Escapes `data` into `out`; if it does not fit, ends it with "...". */
static void escape_with_ellipsis(const char *data, size_t length, char *out, size_t size)
{
    size_t room = size - strlen(ELLIPSIS); /* reserve space for "..." */
    size_t consumed = text_escape(data, length, out, room);
    if (consumed < length) {
        size_t used = strlen(out);
        snprintf(out + used, size - used, "%s", ELLIPSIS);
    }
}

/* How many bytes of the banner to preview: the first line of a text banner,
 * everything for a binary one (0x0a there is data, not a line break). */
static size_t preview_length(const struct banner *banner)
{
    if (text_looks_binary(banner->data, banner->length)) {
        return banner->length;
    }

    size_t line = text_first_line_length(banner->data, banner->length);
    return line > 0 ? line : banner->length;
}

static void format_banner_preview(const struct banner *banner, char *out, size_t size)
{
    escape_with_ellipsis(banner->data, preview_length(banner), out, size);
}

/* "product version (info)", skipping the parts that are unknown. */
static void format_version(const struct service_match *match, char *out, size_t size)
{
    char raw[3 * SERVICE_FIELD_MAX + 8] = "";
    const char *space = match->product[0] != '\0' && match->version[0] != '\0' ? " " : "";
    int used = snprintf(raw, sizeof(raw), "%s%s%s", match->product, space, match->version);

    if (match->info[0] != '\0' && used >= 0 && (size_t)used < sizeof(raw)) {
        snprintf(raw + used, sizeof(raw) - (size_t)used, "%s(%s)", used > 0 ? " " : "",
                 match->info);
    }

    /* version and info come from the network: escape them like any banner */
    escape_with_ellipsis(raw, strlen(raw), out, size);
}

/* The identified service if there is one, otherwise the port's usual service. */
static const char *port_service(const struct port_result *item)
{
    return item->match != NULL ? item->match->service : service_name(item->port);
}

static void print_table_header(bool show_versions)
{
    if (show_versions) {
        printf("%-12s %-10s %-16s %s\n", "PORT", "STATE", "SERVICE", "VERSION");
    } else {
        printf("%-12s %-10s %s\n", "PORT", "STATE", "SERVICE");
    }
}

static void print_port_row(const struct port_result *item, bool show_versions)
{
    char port_label[16] = "";
    snprintf(port_label, sizeof(port_label), "%u/tcp", (unsigned)item->port);
    const char *state = port_state_to_string(item->state);
    const char *service = port_service(item);

    if (!show_versions) {
        printf("%-12s %-10s %s\n", port_label, state, service);
        return;
    }

    char version[VERSION_TEXT_MAX + 1] = "";
    if (item->match != NULL) {
        format_version(item->match, version, sizeof(version));
    }
    printf("%-12s %-10s %-16s %s\n", port_label, state, service, version);
}

static void print_open_ports(const struct scan_results *results, size_t open_count)
{
    if (open_count == 0) {
        printf("No open ports found.\n");
        return;
    }

    bool show_versions = has_any_banner(results);
    print_table_header(show_versions);

    for (size_t i = 0; i < results->count; i++) {
        if (results->items[i].state == PORT_OPEN) {
            print_port_row(&results->items[i], show_versions);
        }
    }
}

/* Banners that no fingerprint recognized: shown so new rules can be written. */
static void print_unrecognized_banners(const struct scan_results *results)
{
    bool header_printed = false;

    for (size_t i = 0; i < results->count; i++) {
        const struct port_result *item = &results->items[i];
        if (!is_unrecognized(item)) {
            continue;
        }
        if (!header_printed) {
            printf("\nUnrecognized banners:\n");
            header_printed = true;
        }

        char port_label[16] = "";
        char preview[BANNER_PREVIEW_MAX + 1] = "";
        snprintf(port_label, sizeof(port_label), "%u/tcp", (unsigned)item->port);
        format_banner_preview(item->banner, preview, sizeof(preview));
        printf("  %-12s %s\n", port_label, preview);
    }
}

static void count_states(const struct scan_results *results, size_t counts[PORT_STATE_COUNT])
{
    memset(counts, 0, PORT_STATE_COUNT * sizeof(counts[0]));
    for (size_t i = 0; i < results->count; i++) {
        counts[results->items[i].state]++;
    }
}

static void print_summary(const size_t counts[PORT_STATE_COUNT], size_t total,
                          double elapsed_seconds)
{
    printf("\n%zu open, %zu closed, %zu filtered", counts[PORT_OPEN], counts[PORT_CLOSED],
           counts[PORT_FILTERED]);
    if (counts[PORT_ERROR] > 0) {
        printf(", %zu error", counts[PORT_ERROR]);
    }
    printf(". Scanned %zu ports in %.2f s.\n", total, elapsed_seconds);
}

void report_print_console(const struct target *target, const struct scan_results *results,
                          double elapsed_seconds)
{
    size_t counts[PORT_STATE_COUNT] = {0};
    count_states(results, counts);

    print_header(target);
    print_open_ports(results, counts[PORT_OPEN]);
    print_unrecognized_banners(results);
    print_summary(counts, results->count, elapsed_seconds);
}
