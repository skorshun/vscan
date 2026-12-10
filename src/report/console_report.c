#include "report/console_report.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <string.h>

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

static void print_open_ports(const struct scan_results *results, size_t open_count)
{
    if (open_count == 0) {
        printf("No open ports found.\n");
        return;
    }

    printf("%-12s %-10s %s\n", "PORT", "STATE", "SERVICE");
    for (size_t i = 0; i < results->count; i++) {
        const struct port_result *item = &results->items[i];
        if (item->state != PORT_OPEN) {
            continue;
        }

        char port_label[16];
        snprintf(port_label, sizeof(port_label), "%u/tcp", (unsigned)item->port);
        printf("%-12s %-10s %s\n", port_label, port_state_to_string(item->state),
               service_name(item->port));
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
    size_t counts[PORT_STATE_COUNT];
    count_states(results, counts);

    print_header(target);
    print_open_ports(results, counts[PORT_OPEN]);
    print_summary(counts, results->count, elapsed_seconds);
}
