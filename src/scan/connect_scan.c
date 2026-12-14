#include "scan/connect_scan.h"

#include <stdlib.h>
#include <unistd.h>

#include "core/thread_pool.h"
#include "net/conn.h"
#include "net/socket_utils.h"
#include "service/banner.h"
#include "util/log.h"

/* Everything a worker needs to scan one port. */
struct port_task {
    const struct target *target;
    const struct scan_options *options; /* shared, read-only */
    struct port_result *result;         /* each task owns exactly one result slot */
};

static enum port_state port_state_from_connect(enum connect_result result)
{
    switch (result) {
    case CONNECT_SUCCESS:
        return PORT_OPEN;
    case CONNECT_REFUSED:
        return PORT_CLOSED;
    case CONNECT_TIMEOUT:
    case CONNECT_UNREACHABLE:
        return PORT_FILTERED;
    case CONNECT_FAILED:
    default:
        return PORT_ERROR;
    }
}

/* Returns a connected socket if the port is open, -1 otherwise. */
static int connect_to_port(const struct target *target, uint16_t port, int timeout_ms,
                           enum port_state *state)
{
    struct sockaddr_storage addr = target->addr;
    sockaddr_set_port(&addr, port);

    enum connect_result result = CONNECT_FAILED;
    int fd = tcp_connect_with_timeout(&addr, target->addr_len, timeout_ms, &result);
    *state = port_state_from_connect(result);
    return fd;
}

/* Returns a heap-allocated banner, or NULL if the service sent nothing. */
static struct banner *read_banner(int fd, uint16_t port, const struct scan_options *options)
{
    struct banner *banner = malloc(sizeof(*banner));
    if (banner == NULL) {
        log_warn("out of memory while reading banner of port %u", (unsigned)port);
        return NULL;
    }

    struct conn conn = conn_plain(fd);
    if (banner_grab(&conn, options->probes, options->banner_timeout_ms, banner) != 0) {
        log_debug("port %u: no banner", (unsigned)port);
        free(banner);
        return NULL;
    }

    log_debug("port %u: %zu byte(s) via '%s' probe", (unsigned)port, banner->length,
              banner->probe);
    return banner;
}

/* Runs in a worker thread. Writes only to its own result slot, so no locking is needed. */
static void scan_port_task(void *arg)
{
    struct port_task *task = arg;
    const struct scan_options *options = task->options;
    struct port_result *result = task->result;

    int fd = connect_to_port(task->target, result->port, options->timeout_ms, &result->state);
    log_debug("port %u: %s", (unsigned)result->port, port_state_to_string(result->state));

    if (fd < 0) {
        return;
    }
    if (options->grab_banners) {
        result->banner = read_banner(fd, result->port, options);
    }
    close(fd);
}

/* Fills result slots and task descriptions before any thread touches them. */
static void prepare_tasks(const struct target *target, const struct port_list *ports,
                          const struct scan_options *options, struct scan_results *results,
                          struct port_task *tasks)
{
    for (size_t i = 0; i < ports->count; i++) {
        results->items[i].port = ports->ports[i];
        results->items[i].state = PORT_ERROR; /* stays so if the task never runs */
        results->items[i].banner = NULL;
        results->items[i].match = NULL;

        tasks[i].target = target;
        tasks[i].options = options;
        tasks[i].result = &results->items[i];
    }
}

int connect_scan_run(const struct target *target, const struct port_list *ports,
                     const struct scan_options *options, struct scan_results *results)
{
    struct port_task *tasks = calloc(ports->count, sizeof(*tasks));
    if (tasks == NULL) {
        log_error("out of memory");
        return -1;
    }
    prepare_tasks(target, ports, options, results, tasks);

    int status = -1;
    struct thread_pool *pool = thread_pool_create(options->thread_count);
    if (pool == NULL) {
        goto cleanup;
    }

    for (size_t i = 0; i < ports->count; i++) {
        if (thread_pool_submit(pool, scan_port_task, &tasks[i]) != 0) {
            goto cleanup;
        }
    }
    thread_pool_wait(pool);
    status = 0;

cleanup:
    /* Order matters: workers may still use `tasks` until the pool is destroyed. */
    thread_pool_destroy(pool);
    free(tasks);
    return status;
}
