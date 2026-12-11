#ifndef VSCAN_UTIL_FILE_H
#define VSCAN_UTIL_FILE_H

#include <stddef.h>

/*
 * Reads a whole file into a NUL-terminated heap buffer.
 * Fails if the file is larger than `max_size` bytes.
 * On success returns the buffer, which the caller releases with free(),
 * and stores the number of bytes read in `*length` (if not NULL).
 * Returns NULL on failure (an error is logged).
 */
char *file_read_all(const char *path, size_t max_size, size_t *length);

#endif
