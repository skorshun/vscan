#ifndef VSCAN_UTIL_SYS_LIMITS_H
#define VSCAN_UTIL_SYS_LIMITS_H

#include <stddef.h>

/*
 * Tries to allow the process to keep at least `wanted` files/sockets open
 * (raises the soft RLIMIT_NOFILE up to the hard limit if needed).
 * Returns the resulting limit, which may be lower than `wanted`.
 */
size_t sys_raise_fd_limit(size_t wanted);

#endif
