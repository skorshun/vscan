#include <signal.h>
#include <stdlib.h>

#include "cli/cli.h"
#include "fingerprint/fingerprint_db.h"
#include "net/port_range.h"
#include "net/target.h"
#include "report/console_report.h"
#include "scan/connect_scan.h"
#include "scan/identify.h"
#include "scan/scan_result.h"
#include "service/probe.h"
#include "util/log.h"
#include "util/sys_limits.h"
#include "util/time_utils.h"

/* File descriptors kept free for stdin/stdout/stderr, DNS lookups, etc. */
#define FD_RESERVE 16

#define PROBES_FILE   "data/probes.json"
#define SERVICES_FILE "data/services.json"

/* Data files needed for banner grabbing and service identification. */
struct data_files {
    struct probe_list probes;
    struct fingerprint_db fingerprints;
};

/*
 * Each worker holds at most one socket, so the thread count is limited by
 * the number of ports and by how many files the process may open.
 */
static size_t choose_thread_count(size_t requested, size_t port_count)
{
    size_t threads = requested < port_count ? requested : port_count;

    size_t fd_limit = sys_raise_fd_limit(threads + FD_RESERVE);
    if (fd_limit < threads + FD_RESERVE) {
        size_t allowed = fd_limit > FD_RESERVE ? fd_limit - FD_RESERVE : 1;
        log_warn("open file limit is %zu: using %zu threads instead of %zu", fd_limit,
                 allowed, threads);
        threads = allowed;
    }
    return threads;
}

/* On failure the caller still releases `data` with data_files_free(). */
static int data_files_load(struct data_files *data)
{
    if (probe_list_load(PROBES_FILE, &data->probes) != 0 ||
        fingerprint_db_load(SERVICES_FILE, &data->fingerprints) != 0) {
        return -1;
    }
    log_debug("loaded %zu probe(s) and %zu fingerprint(s)", data->probes.count,
              data->fingerprints.count);
    return 0;
}

static void data_files_free(struct data_files *data)
{
    fingerprint_db_free(&data->fingerprints);
    probe_list_free(&data->probes);
}

/* Runs the scan with everything already prepared and prints the report. */
static int execute_scan(const struct scan_config *config, const struct target *target,
                        const struct port_list *ports, const struct data_files *data,
                        struct scan_results *results)
{
    struct scan_options options = {
        .timeout_ms = config->timeout_ms,
        .thread_count = choose_thread_count((size_t)config->thread_count, ports->count),
        .grab_banners = config->grab_banners,
        .banner_timeout_ms = config->banner_timeout_ms,
        .probes = &data->probes,
    };

    log_info("Scanning %s (%s): %zu port(s), %zu thread(s), timeout %d ms", target->hostname,
             target->ip, ports->count, options.thread_count, options.timeout_ms);
    if (options.grab_banners) {
        log_info("Banner grabbing enabled: %zu probe(s), timeout %d ms per probe",
                 data->probes.count, options.banner_timeout_ms);
    }

    double started = time_now_seconds();
    int status = connect_scan_run(target, ports, &options, results);
    double elapsed = time_now_seconds() - started;

    if (status != 0) {
        return status;
    }

    if (options.grab_banners) {
        size_t identified = scan_identify_services(&data->fingerprints, results);
        log_info("Identified %zu service(s) from banners", identified);
    }
    report_print_console(target, results, elapsed);
    return 0;
    return status;
}

/* Loads and validates all inputs, runs the scan, then releases everything. */
static int run_scan(const struct scan_config *config)
{
    struct port_list ports = {0};
    struct data_files data = {0};
    struct target target = {0};
    struct scan_results results = {0};
    int status = -1;

    /* Cheap local checks first, network (DNS) last. */
    if (port_list_parse(config->port_spec, &ports) != 0) {
        goto cleanup;
    }
    if (config->grab_banners && data_files_load(&data) != 0) {
        goto cleanup;
    }
    if (target_resolve(config->target, &target) != 0 ||
        scan_results_init(&results, ports.count) != 0) {
        goto cleanup;
    }

    status = execute_scan(config, &target, &ports, &data, &results);

cleanup:
    scan_results_free(&results);
    data_files_free(&data);
    port_list_free(&ports);
    return status;
}

int main(int argc, char **argv)
{
    struct scan_config config = {0};

    enum cli_result cli = cli_parse(argc, argv, &config);
    if (cli != CLI_CONTINUE) {
        return cli == CLI_EXIT_OK ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    log_set_level(config.verbosity > 0 ? LOG_LEVEL_DEBUG : LOG_LEVEL_INFO);

    /* Writing to a socket the peer has closed raises SIGPIPE, which kills
     * the process by default. Ignore it: send() then fails with EPIPE. */
    signal(SIGPIPE, SIG_IGN);

    return run_scan(&config) == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
