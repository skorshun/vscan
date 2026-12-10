#include "scan/connect_scan.h"

#include "core/thread_pool.h"
#include "net/socket_utils.h"
#include "util/log.h"

#include <stdlib.h>
#include <unistd.h>

/* Everything a worker needs to scan one port. */
struct port_task {
    const struct target *target;
    int timeout_ms;
    struct port_result *result; /* each task owns exactly one result slot */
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

static enum port_state probe_port(const struct target *target, uint16_t port, int timeout_ms)
{
    struct sockaddr_storage addr = target->addr;
    sockaddr_set_port(&addr, port);

    enum connect_result result;
    int fd = tcp_connect_with_timeout(&addr, target->addr_len, timeout_ms, &result);
    if (fd >= 0) {
        close(fd);
    }
    return port_state_from_connect(result);
}

/* Runs in a worker thread. Writes only to its own result slot, so no locking is needed. */
static void scan_port_task(void *arg)
{
    struct port_task *task = arg;
    struct port_result *result = task->result;

    result->state = probe_port(task->target, result->port, task->timeout_ms);
    log_debug("port %u: %s", (unsigned)result->port, port_state_to_string(result->state));
}

/* Fills result slots and task descriptions before any thread touches them. */
static void prepare_tasks(const struct target *target, const struct port_list *ports,
                          int timeout_ms, struct scan_results *results, struct port_task *tasks)
{
    for (size_t i = 0; i < ports->count; i++) {
        results->items[i].port = ports->ports[i];
        results->items[i].state = PORT_ERROR; /* stays so if the task never runs */

        tasks[i].target = target;
        tasks[i].timeout_ms = timeout_ms;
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
    prepare_tasks(target, ports, options->timeout_ms, results, tasks);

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
