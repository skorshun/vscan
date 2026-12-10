#include "cli/cli.h"

#include "util/log.h"

#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>

static const struct option long_options[] = {
    { "ports",   required_argument, NULL, 'p' },
    { "timeout", required_argument, NULL, 'T' },
    { "threads", required_argument, NULL, 'j' },
    { "verbose", no_argument,       NULL, 'v' },
    { "help",    no_argument,       NULL, 'h' },
    { "version", no_argument,       NULL, 'V' },
    { NULL, 0, NULL, 0 }
};

static const char *short_options = "p:T:j:vhV";

void cli_print_usage(const char *program_name)
{
    printf("Usage: %s [options] <target>\n"
           "\n"
           "Target:\n"
           "  hostname or IP address (IPv4 or IPv6)\n"
           "\n"
           "Options:\n"
           "  -p, --ports <spec>    ports to scan, e.g. 22 | 1-1024 | 22,80,8000-8100\n"
           "                        (default: %s)\n"
           "  -T, --timeout <ms>    connect timeout per port in milliseconds\n"
           "                        (default: %d, range: %d-%d)\n"
           "  -j, --threads <n>     number of ports probed in parallel\n"
           "                        (default: %d, range: %d-%d)\n"
           "  -v, --verbose         print debug output\n"
           "  -h, --help            show this help and exit\n"
           "  -V, --version         show version and exit\n",
           program_name, DEFAULT_PORT_SPEC, DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS,
           MAX_TIMEOUT_MS, DEFAULT_THREADS, MIN_THREADS, MAX_THREADS);
}

static void set_defaults(struct scan_config *config)
{
    config->target = NULL;
    config->port_spec = DEFAULT_PORT_SPEC;
    config->timeout_ms = DEFAULT_TIMEOUT_MS;
    config->thread_count = DEFAULT_THREADS;
    config->verbosity = 0;
}

static int parse_int_in_range(const char *text, long min, long max, int *out)
{
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);

    if (errno != 0 || end == text || *end != '\0' || value < min || value > max) {
        return -1;
    }
    *out = (int)value;
    return 0;
}

static enum cli_result parse_target(int argc, char **argv, struct scan_config *config)
{
    int positional_count = argc - optind;

    if (positional_count == 0) {
        log_error("no target specified (see --help)");
        return CLI_EXIT_ERROR;
    }
    if (positional_count > 1) {
        log_error("only one target is supported for now");
        return CLI_EXIT_ERROR;
    }

    config->target = argv[optind];
    return CLI_CONTINUE;
}

enum cli_result cli_parse(int argc, char **argv, struct scan_config *config)
{
    set_defaults(config);

    int opt;
    while ((opt = getopt_long(argc, argv, short_options, long_options, NULL)) != -1) {
        switch (opt) {
        case 'p':
            config->port_spec = optarg;
            break;
        case 'T':
            if (parse_int_in_range(optarg, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS,
                                   &config->timeout_ms) != 0) {
                log_error("invalid timeout '%s': expected %d-%d ms", optarg,
                          MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
                return CLI_EXIT_ERROR;
            }
            break;
        case 'j':
            if (parse_int_in_range(optarg, MIN_THREADS, MAX_THREADS,
                                   &config->thread_count) != 0) {
                log_error("invalid thread count '%s': expected %d-%d", optarg, MIN_THREADS,
                          MAX_THREADS);
                return CLI_EXIT_ERROR;
            }
            break;
        case 'v':
            config->verbosity++;
            break;
        case 'h':
            cli_print_usage(argv[0]);
            return CLI_EXIT_OK;
        case 'V':
            printf("vscan %s\n", VSCAN_VERSION);
            return CLI_EXIT_OK;
        default:
            /* getopt_long has already printed what was wrong */
            fprintf(stderr, "Try '%s --help' for more information.\n", argv[0]);
            return CLI_EXIT_ERROR;
        }
    }

    return parse_target(argc, argv, config);
}
