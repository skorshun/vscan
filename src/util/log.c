#include "util/log.h"

#include <stdarg.h>
#include <stdio.h>

#define LOG_MESSAGE_MAX 1024

static enum log_level current_level = LOG_LEVEL_INFO;

void log_set_level(enum log_level level)
{
    current_level = level;
}

static void log_write(enum log_level level, const char *prefix, const char *fmt, va_list args)
{
    if (level > current_level) {
        return;
    }

    /* Format first, then print with a single call so that lines from
     * different threads do not get mixed together. */
    char message[LOG_MESSAGE_MAX] = "";
    vsnprintf(message, sizeof(message), fmt, args);
    fprintf(stderr, "%s%s\n", prefix, message);
}

void log_error(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    log_write(LOG_LEVEL_ERROR, "[ERROR] ", fmt, args);
    va_end(args);
}

void log_warn(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    log_write(LOG_LEVEL_WARN, "[WARN]  ", fmt, args);
    va_end(args);
}

void log_info(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    log_write(LOG_LEVEL_INFO, "[*] ", fmt, args);
    va_end(args);
}

void log_debug(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    log_write(LOG_LEVEL_DEBUG, "[DEBUG] ", fmt, args);
    va_end(args);
}
