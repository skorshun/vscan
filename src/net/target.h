#ifndef VSCAN_NET_TARGET_H
#define VSCAN_NET_TARGET_H

#include <netinet/in.h>
#include <sys/socket.h>

#define TARGET_HOSTNAME_MAX 256

/* A host to scan: what the user typed and the address it resolved to. */
struct target {
    char hostname[TARGET_HOSTNAME_MAX];
    char ip[INET6_ADDRSTRLEN];
    struct sockaddr_storage addr; /* port is not set here */
    socklen_t addr_len;
};

/*
 * Resolves a hostname or IP literal ("scanme.nmap.org", "10.0.0.1", "::1").
 * IPv4 is preferred when the name has both IPv4 and IPv6 addresses.
 * Returns 0 on success, -1 on failure (an error is logged).
 */
int target_resolve(const char *hostname, struct target *out);

#endif
