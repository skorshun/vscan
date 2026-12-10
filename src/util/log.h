#ifndef VSCAN_UTIL_LOG_H
#define VSCAN_UTIL_LOG_H

/* Diagnostic messages go to stderr; scan results go to stdout. */

enum log_level {
    LOG_LEVEL_NONE,
    LOG_LEVEL_ERROR,
    LOG_LEVEL_WARN,
    LOG_LEVEL_INFO,
    LOG_LEVEL_DEBUG
};

/* Lets the compiler check printf-style format strings. */
#define VSCAN_PRINTF_FMT(fmt_index) __attribute__((format(printf, fmt_index, fmt_index + 1)))

void log_set_level(enum log_level level);

void log_error(const char *fmt, ...) VSCAN_PRINTF_FMT(1);
void log_warn(const char *fmt, ...) VSCAN_PRINTF_FMT(1);
void log_info(const char *fmt, ...) VSCAN_PRINTF_FMT(1);
void log_debug(const char *fmt, ...) VSCAN_PRINTF_FMT(1);

#endif
