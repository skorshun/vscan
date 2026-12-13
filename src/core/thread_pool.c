#include "core/thread_pool.h"

#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "util/log.h"

struct task {
    task_fn fn;
    void *arg;
    struct task *next;
};

struct thread_pool {
    pthread_t *threads;
    size_t thread_count;

    pthread_mutex_t lock;          /* protects every field below */
    pthread_cond_t task_available; /* a task was queued, or the pool is shutting down */
    pthread_cond_t all_done;       /* `pending` dropped to zero */

    struct task *head;             /* FIFO queue: pop from head, push to tail */
    struct task *tail;
    size_t pending;                /* queued + currently running tasks */
    bool shutting_down;
};

/* ---- queue helpers: the caller must hold pool->lock ---------------------- */

static void queue_push(struct thread_pool *pool, struct task *task)
{
    task->next = NULL;
    if (pool->tail == NULL) {
        pool->head = task;
    } else {
        pool->tail->next = task;
    }
    pool->tail = task;
}

static struct task *queue_pop(struct thread_pool *pool)
{
    struct task *task = pool->head;
    if (task != NULL) {
        pool->head = task->next;
        if (pool->head == NULL) {
            pool->tail = NULL;
        }
    }
    return task;
}

/* ---- worker side --------------------------------------------------------- */

/* Sleeps until a task appears. Returns NULL when the pool shuts down and the queue is empty. */
static struct task *wait_for_task(struct thread_pool *pool)
{
    pthread_mutex_lock(&pool->lock);

    /* `while`, not `if`: a condition variable may wake up spuriously,
     * or another worker may grab the task first. */
    while (pool->head == NULL && !pool->shutting_down) {
        pthread_cond_wait(&pool->task_available, &pool->lock);
    }
    struct task *task = queue_pop(pool);

    pthread_mutex_unlock(&pool->lock);
    return task;
}

static void mark_task_finished(struct thread_pool *pool)
{
    pthread_mutex_lock(&pool->lock);
    pool->pending--;
    if (pool->pending == 0) {
        pthread_cond_broadcast(&pool->all_done);
    }
    pthread_mutex_unlock(&pool->lock);
}

static void *worker_main(void *arg)
{
    struct thread_pool *pool = arg;
    struct task *task = NULL;

    while ((task = wait_for_task(pool)) != NULL) {
        task->fn(task->arg); /* runs without the lock: workers proceed in parallel */
        free(task);
        mark_task_finished(pool);
    }
    return NULL;
}

/* ---- public API ---------------------------------------------------------- */

static void start_workers(struct thread_pool *pool, size_t wanted)
{
    for (size_t i = 0; i < wanted; i++) {
        /* pthread functions return an error code instead of setting errno */
        int rc = pthread_create(&pool->threads[i], NULL, worker_main, pool);
        if (rc != 0) {
            log_warn("started only %zu of %zu threads: %s", i, wanted, strerror(rc));
            return;
        }
        pool->thread_count++;
    }
}

/* Creates the lock and both condition variables, or none of them. */
static int init_sync(struct thread_pool *pool)
{
    bool have_lock = false;
    bool have_task_available = false;

    int rc = pthread_mutex_init(&pool->lock, NULL);
    if (rc != 0) {
        goto cleanup;
    }
    have_lock = true;

    rc = pthread_cond_init(&pool->task_available, NULL);
    if (rc != 0) {
        goto cleanup;
    }
    have_task_available = true;

    rc = pthread_cond_init(&pool->all_done, NULL);
    if (rc != 0) {
        goto cleanup;
    }
    return 0;

cleanup:
    log_error("cannot initialize thread pool synchronization: %s", strerror(rc));
    if (have_task_available) {
        pthread_cond_destroy(&pool->task_available);
    }
    if (have_lock) {
        pthread_mutex_destroy(&pool->lock);
    }
    return -1;
}

struct thread_pool *thread_pool_create(size_t thread_count)
{
    if (thread_count == 0) {
        log_error("thread pool needs at least one thread");
        return NULL;
    }

    struct thread_pool *pool = calloc(1, sizeof(*pool));
    if (pool == NULL) {
        log_error("out of memory");
        return NULL;
    }
    pool->threads = calloc(thread_count, sizeof(*pool->threads));
    if (pool->threads == NULL) {
        log_error("out of memory");
        free(pool);
        return NULL;
    }

    if (init_sync(pool) != 0) {
        free(pool->threads);
        free(pool);
        return NULL;
    }

    start_workers(pool, thread_count);
    if (pool->thread_count == 0) {
        log_error("could not start any worker thread");
        thread_pool_destroy(pool);
        return NULL;
    }
    return pool;
}

size_t thread_pool_size(const struct thread_pool *pool)
{
    return pool->thread_count;
}

int thread_pool_submit(struct thread_pool *pool, task_fn fn, void *arg)
{
    struct task *task = malloc(sizeof(*task));
    if (task == NULL) {
        log_error("out of memory");
        return -1;
    }
    task->fn = fn;
    task->arg = arg;

    pthread_mutex_lock(&pool->lock);
    queue_push(pool, task);
    pool->pending++;
    pthread_cond_signal(&pool->task_available); /* wake up one sleeping worker */
    pthread_mutex_unlock(&pool->lock);
    return 0;
}

void thread_pool_wait(struct thread_pool *pool)
{
    pthread_mutex_lock(&pool->lock);
    while (pool->pending > 0) {
        pthread_cond_wait(&pool->all_done, &pool->lock);
    }
    pthread_mutex_unlock(&pool->lock);
}

void thread_pool_destroy(struct thread_pool *pool)
{
    if (pool == NULL) {
        return;
    }

    pthread_mutex_lock(&pool->lock);
    pool->shutting_down = true;
    pthread_cond_broadcast(&pool->task_available); /* wake up all workers */
    pthread_mutex_unlock(&pool->lock);

    /* Workers drain the remaining queue before exiting. */
    for (size_t i = 0; i < pool->thread_count; i++) {
        pthread_join(pool->threads[i], NULL);
    }

    pthread_cond_destroy(&pool->all_done);
    pthread_cond_destroy(&pool->task_available);
    pthread_mutex_destroy(&pool->lock);
    free(pool->threads);
    free(pool);
}
