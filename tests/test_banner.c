#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "net/conn.h"
#include "service/banner.h"
#include "util/log.h"
#include "util/time_utils.h"

#define PROBE_TIMEOUT_MS 200

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            failures++;                                                          \
        }                                                                        \
    } while (0)

/* The same two probes as data/probes.json starts with: listen, then ask HTTP. */
static char http_payload[] = "HEAD / HTTP/1.0\r\n\r\n";
static struct probe probe_items[] = {
    { "null", NULL, 0 },
    { "http", http_payload, sizeof(http_payload) - 1 },
};
static const struct probe_list probes = { probe_items, 2 };

/* fds[0]: non-blocking scanner end; fds[1]: the service. */
static int make_socketpair(int fds[2])
{
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        return -1;
    }
    int flags = fcntl(fds[0], F_GETFL, 0);
    return fcntl(fds[0], F_SETFL, flags | O_NONBLOCK);
}

/* A service that stays silent until it gets a request, then answers it. */
struct answering_peer {
    int fd;
    char request[64];
    ssize_t request_length;
};

static void *answering_peer_main(void *arg)
{
    struct answering_peer *peer = arg;
    const char reply[] = "HTTP/1.0 200 OK\r\nServer: test\r\n\r\n";

    peer->request_length = read(peer->fd, peer->request, sizeof(peer->request));
    if (peer->request_length > 0) {
        (void)write(peer->fd, reply, sizeof(reply) - 1);
    }
    return NULL;
}

/* SSH, FTP, SMTP: the service talks first, the null probe is enough. */
static void test_service_talks_first(void)
{
    int fds[2] = { -1, -1 };
    struct banner banner;
    const char greeting[] = "SSH-2.0-OpenSSH_9.6\r\n";

    CHECK(make_socketpair(fds) == 0);
    CHECK(write(fds[1], greeting, sizeof(greeting) - 1) == (ssize_t)(sizeof(greeting) - 1));

    struct conn conn = conn_plain(fds[0]);
    CHECK(banner_grab(&conn, &probes, PROBE_TIMEOUT_MS, &banner) == 0);
    CHECK(banner.length == sizeof(greeting) - 1);
    CHECK(memcmp(banner.data, greeting, banner.length) == 0);
    CHECK(banner.data[banner.length] == '\0');
    CHECK(strcmp(banner.probe, "null") == 0);
    close(fds[0]);
    close(fds[1]);
}

/* HTTP: silent until asked, so the second probe on the same connection gets the answer. */
static void test_service_needs_a_probe(void)
{
    int fds[2] = { -1, -1 };
    struct banner banner;
    struct answering_peer peer = { -1, "", 0 };
    pthread_t thread;

    CHECK(make_socketpair(fds) == 0);
    peer.fd = fds[1];
    CHECK(pthread_create(&thread, NULL, answering_peer_main, &peer) == 0);

    struct conn conn = conn_plain(fds[0]);
    CHECK(banner_grab(&conn, &probes, PROBE_TIMEOUT_MS, &banner) == 0);
    CHECK(strcmp(banner.probe, "http") == 0);
    CHECK(strncmp(banner.data, "HTTP/1.0 200 OK", 15) == 0);

    close(fds[0]);
    pthread_join(thread, NULL);
    close(fds[1]);
    CHECK(peer.request_length == (ssize_t)(sizeof(http_payload) - 1));
    CHECK(memcmp(peer.request, http_payload, sizeof(http_payload) - 1) == 0);
}

/* Each probe waits its own timeout, and then the grab gives up. */
static void test_silent_service(void)
{
    int fds[2] = { -1, -1 };
    struct banner banner;

    CHECK(make_socketpair(fds) == 0);
    struct conn conn = conn_plain(fds[0]);

    double start = time_now_seconds();
    CHECK(banner_grab(&conn, &probes, PROBE_TIMEOUT_MS, &banner) == -1);
    double elapsed = time_now_seconds() - start;
    CHECK(elapsed >= 0.35 && elapsed < 1.5);
    CHECK(banner.length == 0);
    close(fds[0]);
    close(fds[1]);
}

static void test_service_closes_without_data(void)
{
    int fds[2] = { -1, -1 };
    struct banner banner;

    CHECK(make_socketpair(fds) == 0);
    close(fds[1]);
    struct conn conn = conn_plain(fds[0]);
    CHECK(banner_grab(&conn, &probes, PROBE_TIMEOUT_MS, &banner) == -1);
    close(fds[0]);
}

/* Binary protocols: NUL bytes are data, the length is what counts. */
static void test_binary_banner(void)
{
    int fds[2] = { -1, -1 };
    struct banner banner;
    const char packet[] = { 'J', '\0', '\0', '\0', '\x0a', '8', '.', '0' };

    CHECK(make_socketpair(fds) == 0);
    CHECK(write(fds[1], packet, sizeof(packet)) == (ssize_t)sizeof(packet));

    struct conn conn = conn_plain(fds[0]);
    CHECK(banner_grab(&conn, &probes, PROBE_TIMEOUT_MS, &banner) == 0);
    CHECK(banner.length == sizeof(packet));
    CHECK(memcmp(banner.data, packet, sizeof(packet)) == 0);
    close(fds[0]);
    close(fds[1]);
}

/* A service that sends more than BANNER_MAX is cut, and the buffer stays terminated. */
static void test_long_banner_is_truncated(void)
{
    int fds[2] = { -1, -1 };
    struct banner banner;
    char flood[BANNER_MAX + 500];

    memset(flood, 'A', sizeof(flood));
    CHECK(make_socketpair(fds) == 0);
    CHECK(write(fds[1], flood, sizeof(flood)) == (ssize_t)sizeof(flood));

    struct conn conn = conn_plain(fds[0]);
    CHECK(banner_grab(&conn, &probes, PROBE_TIMEOUT_MS, &banner) == 0);
    CHECK(banner.length == BANNER_MAX);
    CHECK(banner.data[BANNER_MAX] == '\0');
    close(fds[0]);
    close(fds[1]);
}

int main(void)
{
    log_set_level(LOG_LEVEL_NONE);
    signal(SIGPIPE, SIG_IGN);

    test_service_talks_first();
    test_service_needs_a_probe();
    test_silent_service();
    test_service_closes_without_data();
    test_binary_banner();
    test_long_banner_is_truncated();

    if (failures > 0) {
        printf("banner tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("banner tests: all passed\n");
    return EXIT_SUCCESS;
}
