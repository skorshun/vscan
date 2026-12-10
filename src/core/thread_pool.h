#ifndef VSCAN_CORE_THREAD_POOL_H
#define VSCAN_CORE_THREAD_POOL_H

#include <stddef.h>

/* A unit of work: a function and the argument it will be called with. */
typedef void (*task_fn)(void *arg);

/* Opaque type: its fields are private to thread_pool.c. */
struct thread_pool;

/*
 * Starts `thread_count` worker threads that wait for tasks.
 * Returns NULL on failure (an error is logged).
 * The caller owns the pool and releases it with thread_pool_destroy().
 */
struct thread_pool *thread_pool_create(size_t thread_count);

/* Number of threads that actually started. */
size_t thread_pool_size(const struct thread_pool *pool);

/*
 * Queues a task. Some worker will call fn(arg) later.
 * The pool does not take ownership of `arg`: it must stay valid until
 * the task has finished, and the caller frees it afterwards.
 * Returns 0 on success, -1 if out of memory.
 */
int thread_pool_submit(struct thread_pool *pool, task_fn fn, void *arg);

/* Blocks until every submitted task has finished. The pool can be reused afterwards. */
void thread_pool_wait(struct thread_pool *pool);

/* Finishes all queued tasks, stops the threads and frees the pool. NULL is allowed. */
void thread_pool_destroy(struct thread_pool *pool);

#endif
