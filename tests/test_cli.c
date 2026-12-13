#include <fcntl.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cli/cli.h"
#include "util/log.h"

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            failures++;                                                          \
        }                                                                        \
    } while (0)

/* Points stdout and stderr at /dev/null; returns the saved descriptors. */
static void silence_output(int *saved_out, int *saved_err)
{
    fflush(stdout);
    fflush(stderr);
    *saved_out = dup(STDOUT_FILENO);
    *saved_err = dup(STDERR_FILENO);

    int null_fd = open("/dev/null", O_WRONLY);
    if (null_fd >= 0) {
        dup2(null_fd, STDOUT_FILENO);
        dup2(null_fd, STDERR_FILENO);
        close(null_fd);
    }
}

static void restore_output(int saved_out, int saved_err)
{
    fflush(stdout);
    fflush(stderr);
    if (saved_out >= 0) {
        dup2(saved_out, STDOUT_FILENO);
        close(saved_out);
    }
    if (saved_err >= 0) {
        dup2(saved_err, STDERR_FILENO);
        close(saved_err);
    }
}

/*
 * Runs cli_parse() on a NULL-terminated argument vector, as if it were a fresh
 * process. Usage, version and error messages are discarded so that only test
 * failures reach the terminal.
 */
static enum cli_result parse(char **argv, struct scan_config *config)
{
    int argc = 0;
    while (argv[argc] != NULL) {
        argc++;
    }

    /*
     * getopt_long keeps state between calls, and not only in optind: it also
     * remembers its position inside a group of short options ("-vb") and, on
     * the BSDs (macOS included), which operands it has skipped while permuting
     * argv. A parse that stops on an error leaves that state behind, and
     * optind = 1 does not clear it. optind = 0 requests a full
     * reinitialization on glibc, musl and the BSDs; POSIX leaves it unspecified.
     */
    optind = 0;

    int saved_out = -1;
    int saved_err = -1;
    silence_output(&saved_out, &saved_err);
    enum cli_result result = cli_parse(argc, argv, config);
    restore_output(saved_out, saved_err);
    return result;
}

static void test_defaults(void)
{
    struct scan_config config = {0};
    CHECK(parse((char *[]){ "vscan", "localhost", NULL }, &config) == CLI_CONTINUE);
    CHECK(config.target != NULL && strcmp(config.target, "localhost") == 0);
    CHECK(strcmp(config.port_spec, DEFAULT_PORT_SPEC) == 0);
    CHECK(config.timeout_ms == DEFAULT_TIMEOUT_MS);
    CHECK(config.thread_count == DEFAULT_THREADS);
    CHECK(!config.grab_banners);
    CHECK(config.banner_timeout_ms == DEFAULT_BANNER_TIMEOUT_MS);
    CHECK(strcmp(config.data_dir, DEFAULT_DATA_DIR) == 0);
    CHECK(config.verbosity == 0);
}

static void test_short_options(void)
{
    struct scan_config config = {0};
    CHECK(parse((char *[]){ "vscan", "-p", "22,80", "-T", "250", "-j", "8", "-b", "-v",
                            "scanme.nmap.org", NULL },
                &config) == CLI_CONTINUE);
    CHECK(strcmp(config.port_spec, "22,80") == 0);
    CHECK(config.timeout_ms == 250);
    CHECK(config.thread_count == 8);
    CHECK(config.grab_banners);
    CHECK(config.verbosity == 1);
    CHECK(strcmp(config.target, "scanme.nmap.org") == 0);
}

static void test_long_options(void)
{
    struct scan_config config = {0};
    CHECK(parse((char *[]){ "vscan", "--ports", "1-100", "--timeout=750", "--threads", "16",
                            "--banners", "--banner-timeout", "3000", "--data-dir=/opt/vscan",
                            "--verbose", "::1", NULL },
                &config) == CLI_CONTINUE);
    CHECK(strcmp(config.port_spec, "1-100") == 0);
    CHECK(config.timeout_ms == 750);
    CHECK(config.thread_count == 16);
    CHECK(config.grab_banners);
    CHECK(config.banner_timeout_ms == 3000);
    CHECK(strcmp(config.data_dir, "/opt/vscan") == 0);
    CHECK(config.verbosity == 1);
    CHECK(strcmp(config.target, "::1") == 0);
}

static void test_grouped_and_repeated_flags(void)
{
    struct scan_config config = {0};
    CHECK(parse((char *[]){ "vscan", "-vvb", "-v", "-p80", "localhost", NULL }, &config)
          == CLI_CONTINUE);
    CHECK(config.verbosity == 3);
    CHECK(config.grab_banners);
    CHECK(strcmp(config.port_spec, "80") == 0);

    /* the last occurrence of an option wins */
    CHECK(parse((char *[]){ "vscan", "-T", "100", "-T", "200", "localhost", NULL }, &config)
          == CLI_CONTINUE);
    CHECK(config.timeout_ms == 200);
}

static void test_range_limits(void)
{
    struct scan_config config = {0};

    CHECK(parse((char *[]){ "vscan", "-T", "1", "-j", "1", "--banner-timeout", "1",
                            "localhost", NULL },
                &config) == CLI_CONTINUE);
    CHECK(config.timeout_ms == MIN_TIMEOUT_MS);
    CHECK(config.thread_count == MIN_THREADS);
    CHECK(config.banner_timeout_ms == MIN_TIMEOUT_MS);

    CHECK(parse((char *[]){ "vscan", "-T", "60000", "-j", "2000", "--banner-timeout", "60000",
                            "localhost", NULL },
                &config) == CLI_CONTINUE);
    CHECK(config.timeout_ms == MAX_TIMEOUT_MS);
    CHECK(config.thread_count == MAX_THREADS);
    CHECK(config.banner_timeout_ms == MAX_TIMEOUT_MS);
}

static void test_invalid_numbers(void)
{
    const char *options[] = { "-T", "-j", "--banner-timeout" };
    const char *values[] = {
        "", "abc", "10ms", "0", "-1", "60001", "2147483648", "99999999999999999999"
    };

    for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
        for (size_t j = 0; j < sizeof(values) / sizeof(values[0]); j++) {
            struct scan_config config = {0};
            enum cli_result result = parse((char *[]){ "vscan", (char *)options[i],
                                                       (char *)values[j], "localhost", NULL },
                                           &config);
            if (result != CLI_EXIT_ERROR) {
                fprintf(stderr, "FAIL: %s '%s' should be rejected\n", options[i], values[j]);
                failures++;
            }
        }
    }

    /* the thread limit is lower than the timeout limit */
    struct scan_config config = {0};
    CHECK(parse((char *[]){ "vscan", "-j", "2001", "localhost", NULL }, &config)
          == CLI_EXIT_ERROR);
}

static void test_invalid_usage(void)
{
    struct scan_config config = {0};

    /* no target */
    CHECK(parse((char *[]){ "vscan", NULL }, &config) == CLI_EXIT_ERROR);
    CHECK(parse((char *[]){ "vscan", "-b", NULL }, &config) == CLI_EXIT_ERROR);
    /* more than one target */
    CHECK(parse((char *[]){ "vscan", "host1", "host2", NULL }, &config) == CLI_EXIT_ERROR);
    /* unknown options */
    CHECK(parse((char *[]){ "vscan", "-x", "localhost", NULL }, &config) == CLI_EXIT_ERROR);
    CHECK(parse((char *[]){ "vscan", "--nope", "localhost", NULL }, &config)
          == CLI_EXIT_ERROR);
    /* an option without its required argument */
    CHECK(parse((char *[]){ "vscan", "localhost", "-p", NULL }, &config) == CLI_EXIT_ERROR);
    CHECK(parse((char *[]){ "vscan", "localhost", "--data-dir", NULL }, &config)
          == CLI_EXIT_ERROR);
    /* a flag does not take a value */
    CHECK(parse((char *[]){ "vscan", "--banners=yes", "localhost", NULL }, &config)
          == CLI_EXIT_ERROR);
}

/*
 * Runs after test_invalid_usage(), whose parses stop on errors: with a partial
 * getopt reset, "--" would restore optind from the operands skipped there.
 */
static void test_dash_dash_ends_options(void)
{
    struct scan_config config = {0};
    CHECK(parse((char *[]){ "vscan", "-v", "--", "-odd-host", NULL }, &config)
          == CLI_CONTINUE);
    CHECK(config.verbosity == 1);
    CHECK(config.target != NULL && strcmp(config.target, "-odd-host") == 0);
}

static void test_help_and_version(void)
{
    struct scan_config config = {0};

    CHECK(parse((char *[]){ "vscan", "-h", NULL }, &config) == CLI_EXIT_OK);
    CHECK(parse((char *[]){ "vscan", "--help", NULL }, &config) == CLI_EXIT_OK);
    CHECK(parse((char *[]){ "vscan", "-V", NULL }, &config) == CLI_EXIT_OK);
    CHECK(parse((char *[]){ "vscan", "--version", NULL }, &config) == CLI_EXIT_OK);

    /* they stop parsing at once: a missing target is not an error any more */
    CHECK(parse((char *[]){ "vscan", "-p", "80", "--help", NULL }, &config) == CLI_EXIT_OK);
    /* but an earlier invalid option still is */
    CHECK(parse((char *[]){ "vscan", "-T", "0", "--help", NULL }, &config) == CLI_EXIT_ERROR);
}

int main(void)
{
    log_set_level(LOG_LEVEL_NONE); /* invalid inputs log errors; keep output clean */

    test_defaults();
    test_short_options();
    test_long_options();
    test_grouped_and_repeated_flags();
    test_range_limits();
    test_invalid_numbers();
    test_invalid_usage();
    test_dash_dash_ends_options();
    test_help_and_version();

    if (failures > 0) {
        printf("cli tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("cli tests: all passed\n");
    return EXIT_SUCCESS;
}
