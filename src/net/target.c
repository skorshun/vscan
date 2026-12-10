#include "net/target.h"

#include <netdb.h>
#include <stdio.h>
#include <string.h>

#include "net/socket_utils.h"
#include "util/log.h"

static const struct addrinfo *pick_preferred_address(const struct addrinfo *list)
{
    for (const struct addrinfo *ai = list; ai != NULL; ai = ai->ai_next) {
        if (ai->ai_family == AF_INET) {
            return ai;
        }
    }
    return list;
}

int target_resolve(const char *hostname, struct target *out)
{
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *list = NULL;
    int rc = getaddrinfo(hostname, NULL, &hints, &list);
    if (rc != 0) {
        log_error("cannot resolve '%s': %s", hostname, gai_strerror(rc));
        return -1;
    }

    const struct addrinfo *chosen = pick_preferred_address(list);

    memset(out, 0, sizeof(*out));
    snprintf(out->hostname, sizeof(out->hostname), "%s", hostname);
    memcpy(&out->addr, chosen->ai_addr, chosen->ai_addrlen);
    out->addr_len = chosen->ai_addrlen;
    freeaddrinfo(list);

    if (sockaddr_to_string(&out->addr, out->ip, sizeof(out->ip)) != 0) {
        log_error("cannot convert address of '%s' to text", hostname);
        return -1;
    }
    return 0;
}
