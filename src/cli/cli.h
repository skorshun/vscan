#ifndef VSCAN_CLI_CLI_H
#define VSCAN_CLI_CLI_H

#define VSCAN_VERSION "0.2.0"

#define DEFAULT_PORT_SPEC  "1-1024"
#define DEFAULT_TIMEOUT_MS 500
#define MIN_TIMEOUT_MS     1
#define MAX_TIMEOUT_MS     60000
#define DEFAULT_THREADS    100
#define MIN_THREADS        1
#define MAX_THREADS        2000

/* Everything the user configured on the command line. */
struct scan_config {
    const char *target;
    const char *port_spec;
    int timeout_ms;
    int thread_count;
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
