#ifndef VSCAN_CLI_CLI_H
#define VSCAN_CLI_CLI_H

#include <stdbool.h>

#define VSCAN_VERSION "0.3.0"

#define DEFAULT_PORT_SPEC         "1-1024"
#define DEFAULT_TIMEOUT_MS        500
#define MIN_TIMEOUT_MS            1
#define MAX_TIMEOUT_MS            60000
#define DEFAULT_THREADS           100
#define MIN_THREADS               1
#define MAX_THREADS               2000
#define DEFAULT_BANNER_TIMEOUT_MS 1000
#define DEFAULT_DATA_DIR          "data"

/*
 * Everything the user configured on the command line.
 * String fields point into argv (or to string literals) and are not owned.
 */
struct scan_config {
    const char *target;
    const char *port_spec;
    int timeout_ms;
    int thread_count;
    bool grab_banners;
    int banner_timeout_ms;
    const char *data_dir;
    int verbosity;
};

enum cli_result {
    CLI_CONTINUE,   /* arguments are valid, run the scan */
    CLI_EXIT_OK,    /* --help / --version was printed */
    CLI_EXIT_ERROR  /* invalid arguments */
};

enum cli_result cli_parse(int argc, char **argv, struct scan_config *config);

void cli_print_usage(const char *program_name);

#endif
