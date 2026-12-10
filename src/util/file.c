#include "util/file.h"

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "util/log.h"

char *file_read_all(const char *path, size_t max_size, size_t *length)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        log_error("cannot open '%s': %s", path, strerror(errno));
        return NULL;
    }

    /* One extra byte: to detect files over the limit and for the '\0'. */
    char *buffer = malloc(max_size + 1);
    if (buffer == NULL) {
        log_error("out of memory");
        fclose(file);
        return NULL;
    }

    size_t size = fread(buffer, 1, max_size + 1, file);
    bool failed = ferror(file) != 0;
    fclose(file);

    if (failed) {
        log_error("cannot read '%s'", path);
        free(buffer);
        return NULL;
    }
    if (size > max_size) {
        log_error("'%s' is larger than %zu bytes", path, max_size);
        free(buffer);
        return NULL;
    }

    buffer[size] = '\0';
    if (length != NULL) {
        *length = size;
    }
    return buffer;
}
