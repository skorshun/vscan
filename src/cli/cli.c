#include "cli/cli.h"

#include <errno.h>
/*
 * getopt_long() is an extension: POSIX specifies only getopt(), which has no
 * long options. glibc, musl and the BSD libcs (macOS) all provide it with the
 * same interface, and --long-option is the CLI convention users expect, so it
 * is used instead of a hand-written parser.
 */
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>

#include "util/log.h"

/* Long-only options get codes outside the character range so they cannot
 * clash with short options. */
enum {
    OPT_BANNER_TIMEOUT = 256,
    OPT_DATA_DIR
};

static const struct option long_options[] = {
    { "ports",          required_argument, NULL, 'p' },
    { "timeout",        required_argument, NULL, 'T' },
    { "threads",        required_argument, NULL, 'j' },
    { "banners",        no_argument,       NULL, 'b' },
    { "banner-timeout", required_argument, NULL, OPT_BANNER_TIMEOUT },
    { "data-dir",       required_argument, NULL, OPT_DATA_DIR },
    { "verbose",        no_argument,       NULL, 'v' },
    { "help",           no_argument,       NULL, 'h' },
    { "version",        no_argument,       NULL, 'V' },
    { NULL, 0, NULL, 0 }
};

static const char *short_options = "p:T:j:bvhV";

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
           "  -b, --banners         read banners from open ports\n"
           "      --banner-timeout <ms>\n"
           "                        wait per banner probe, used with -b\n"
           "                        (default: %d, range: %d-%d)\n"
           "      --data-dir <dir>  directory with probes.json and services.json,\n"
           "                        used with -b (default: %s)\n"
           "  -v, --verbose         print debug output\n"
           "  -h, --help            show this help and exit\n"
           "  -V, --version         show version and exit\n",
           program_name, DEFAULT_PORT_SPEC, DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS,
           MAX_TIMEOUT_MS, DEFAULT_THREADS, MIN_THREADS, MAX_THREADS,
           DEFAULT_BANNER_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS, DEFAULT_DATA_DIR);
}

static void set_defaults(struct scan_config *config)
{
    config->target = NULL;
    config->port_spec = DEFAULT_PORT_SPEC;
    config->timeout_ms = DEFAULT_TIMEOUT_MS;
    config->thread_count = DEFAULT_THREADS;
    config->grab_banners = false;
    config->banner_timeout_ms = DEFAULT_BANNER_TIMEOUT_MS;
    config->data_dir = DEFAULT_DATA_DIR;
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

/* Parses a numeric option value; `what` names it in the error message. */
static int parse_option_int(const char *what, const char *text, int min, int max, int *out)
{
    if (parse_int_in_range(text, min, max, out) != 0) {
        log_error("invalid %s '%s': expected %d-%d", what, text, min, max);
        return -1;
    }
    return 0;
}

/* Applies one option from getopt_long. Returns CLI_CONTINUE to keep parsing. */
static enum cli_result handle_option(int opt, const char *program_name,
                                     struct scan_config *config)
{
    switch (opt) {
    case 'p':
        config->port_spec = optarg;
        return CLI_CONTINUE;
    case 'T':
        if (parse_option_int("timeout (ms)", optarg, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS,
                             &config->timeout_ms) != 0) {
            return CLI_EXIT_ERROR;
        }
        return CLI_CONTINUE;
    case 'j':
        if (parse_option_int("thread count", optarg, MIN_THREADS, MAX_THREADS,
                             &config->thread_count) != 0) {
            return CLI_EXIT_ERROR;
        }
        return CLI_CONTINUE;
    case 'b':
        config->grab_banners = true;
        return CLI_CONTINUE;
    case OPT_BANNER_TIMEOUT:
        if (parse_option_int("banner timeout (ms)", optarg, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS,
                             &config->banner_timeout_ms) != 0) {
            return CLI_EXIT_ERROR;
        }
        return CLI_CONTINUE;
    case OPT_DATA_DIR:
        config->data_dir = optarg;
        return CLI_CONTINUE;
    case 'v':
        config->verbosity++;
        return CLI_CONTINUE;
    case 'h':
        cli_print_usage(program_name);
        return CLI_EXIT_OK;
    case 'V':
        printf("vscan %s\n", VSCAN_VERSION);
        return CLI_EXIT_OK;
    default:
        /* getopt_long has already printed what was wrong */
        fprintf(stderr, "Try '%s --help' for more information.\n", program_name);
        return CLI_EXIT_ERROR;
    }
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

    int opt = 0;
    while ((opt = getopt_long(argc, argv, short_options, long_options, NULL)) != -1) {
        enum cli_result result = handle_option(opt, argv[0], config);
        if (result != CLI_CONTINUE) {
            return result;
        }
    }

    return parse_target(argc, argv, config);
}
