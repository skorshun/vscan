#include "scan/detect_tls.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "core/thread_pool.h"
#include "net/conn.h"
#include "net/tls.h"
#include "service/banner.h"
#include "util/log.h"

/* Everything a worker needs to try TLS on one port. */
struct tls_task {
    const struct target *target;
    const struct scan_options *options; /* shared, read-only */
    struct port_result *result;         /* each task owns exactly one result slot */
};

/* "HTTP/1.x 400 ...": the status code is the token after the first space. */
static bool is_http_bad_request(const struct banner *banner)
{
    static const char prefix[] = "HTTP/";
    static const char status[] = " 400";
    const size_t prefix_length = sizeof(prefix) - 1;
    const size_t status_length = sizeof(status) - 1;

    if (banner->length < prefix_length ||
        memcmp(banner->data, prefix, prefix_length) != 0) {
        return false;
    }

    const char *space = memchr(banner->data, ' ', banner->length);
    if (space == NULL) {
        return false;
    }
    size_t offset = (size_t)(space - banner->data);
    if (banner->length - offset < status_length ||
        memcmp(space, status, status_length) != 0) {
        return false;
    }
    /* "400" must be the whole code, not the start of "4001" */
    return banner->length - offset == status_length || space[status_length] == ' ' ||
           space[status_length] == '\r' || space[status_length] == '\n';
}

bool scan_is_tls_candidate(const struct port_result *item)
{
    if (item->state != PORT_OPEN) {
        return false;
    }
    if (item->match == NULL) {
        return true; /* silent, or an answer no rule knows */
    }
    return item->banner != NULL && is_http_bad_request(item->banner);
}

/* Replaces what the plain-text probes found with what TLS revealed. */
static void record_tls(struct port_result *result, struct tls_session *session, int fd,
                       const struct scan_options *options)
{
    struct tls_info *info = malloc(sizeof(*info));
    if (info == NULL) {
        log_warn("out of memory while reading TLS details of port %u", (unsigned)result->port);
        return;
    }
    if (tls_session_info(session, info) != 0) {
        log_debug("port %u: certificate only partly decoded", (unsigned)result->port);
    }

    struct conn conn = conn_tls(fd, session);
    struct banner *banner = connect_scan_read_banner(&conn, result->port, options);

    free(result->banner);
    free(result->match);
    result->banner = banner;
    result->match = NULL;
    result->tls = info;
}

/* Runs in a worker thread. Writes only to its own result slot, so no locking is needed. */
static void detect_tls_task(void *arg)
{
    struct tls_task *task = arg;
    const struct scan_options *options = task->options;
    struct port_result *result = task->result;
    enum port_state state = PORT_ERROR;
    struct tls_session *session = NULL;

    /* A new connection: the plain-text probes have already spoiled the first one. */
    int fd = connect_scan_port(task->target, result->port, options->timeout_ms, &state);
    if (fd < 0) {
        log_debug("port %u: %s on reconnect for TLS", (unsigned)result->port,
                  port_state_to_string(state));
        return;
    }

    enum tls_result outcome = tls_connect(options->tls_context, fd, task->target->hostname,
                                          options->banner_timeout_ms, &session);
    log_debug("port %u: TLS handshake: %s", (unsigned)result->port,
              tls_result_to_string(outcome));
    if (outcome == TLS_OK) {
        record_tls(result, session, fd, options);
    }

    tls_session_destroy(session);
    close(fd);
}

/* Collects candidates into `tasks`. Returns their number. */
static size_t prepare_tasks(const struct target *target, const struct scan_options *options,
                            struct scan_results *results, struct tls_task *tasks)
{
    size_t count = 0;

    for (size_t i = 0; i < results->count; i++) {
        if (!scan_is_tls_candidate(&results->items[i])) {
            continue;
        }
        tasks[count].target = target;
        tasks[count].options = options;
        tasks[count].result = &results->items[i];
        count++;
    }
    return count;
}

static size_t count_tls_ports(const struct scan_results *results)
{
    size_t count = 0;
    for (size_t i = 0; i < results->count; i++) {
        if (results->items[i].tls != NULL) {
            count++;
        }
    }
    return count;
}

int scan_detect_tls(const struct target *target, const struct scan_options *options,
                    struct scan_results *results, size_t *found)
{
    struct thread_pool *pool = NULL;
    int status = -1;

    *found = 0;
    if (results->count == 0) {
        return 0;
    }

    struct tls_task *tasks = calloc(results->count, sizeof(*tasks));
    if (tasks == NULL) {
        log_error("out of memory");
        return -1;
    }

    size_t task_count = prepare_tasks(target, options, results, tasks);
    log_debug("%zu port(s) to try TLS on", task_count);
    if (task_count == 0) {
        status = 0;
        goto cleanup;
    }

    size_t threads = options->thread_count < task_count ? options->thread_count : task_count;
    pool = thread_pool_create(threads);
    if (pool == NULL) {
        goto cleanup;
    }
    for (size_t i = 0; i < task_count; i++) {
        if (thread_pool_submit(pool, detect_tls_task, &tasks[i]) != 0) {
            goto cleanup;
        }
    }
    thread_pool_wait(pool);
    *found = count_tls_ports(results);
    status = 0;

cleanup:
    /* Order matters: workers may still use `tasks` until the pool is destroyed. */
    thread_pool_destroy(pool);
    free(tasks);
    return status;
}
