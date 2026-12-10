#ifndef VSCAN_SERVICE_BANNER_H
#define VSCAN_SERVICE_BANNER_H

#include <stddef.h>

#define BANNER_MAX 1024

/* What a service sent us. Raw, untrusted bytes: escape before printing. */
struct banner {
    char data[BANNER_MAX + 1]; /* NUL-terminated, but may contain NUL bytes */
    size_t length;             /* number of valid bytes in `data` */
    const char *probe;         /* name of the probe that got the answer */
};

/*
 * Reads a banner from a connected socket. First waits for the service to
 * speak on its own (SSH, FTP, SMTP...); if it stays silent, sends an HTTP
 * request and reads the answer. Each step waits at most `timeout_ms`.
 * Returns 0 if any data was received, -1 otherwise.
 */
int banner_grab(int fd, int timeout_ms, struct banner *out);

#endif
