/*
 * Fault injection for thread_pool_create(): makes each pthread_*_init() call
 * fail in turn and checks that the pool reports the failure and destroys
 * every primitive it had already created.
 *
 * The pthread functions cannot be made to fail on demand, so this file
 * includes thread_pool.c itself after redirecting them with macros to the
 * counting wrappers below. The real thread_pool.o is not linked in.
 */
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

#include "util/log.h"

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            failures++;                                                          \
        }                                                                        \
    } while (0)

/* Number of the init call that fails (1, 2, ...); 0: none fails. */
static int fail_on_call = 0;
static int init_calls = 0;
static int live_primitives = 0; /* created and not yet destroyed */

static int should_fail(void)
{
    init_calls++;
    return init_calls == fail_on_call;
}

static int fake_mutex_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *attr)
{
    if (should_fail()) {
        return EAGAIN;
    }
    int rc = pthread_mutex_init(mutex, attr);
    if (rc == 0) {
        live_primitives++;
    }
    return rc;
}

static int fake_cond_init(pthread_cond_t *cond, const pthread_condattr_t *attr)
{
    if (should_fail()) {
        return ENOMEM;
    }
    int rc = pthread_cond_init(cond, attr);
    if (rc == 0) {
        live_primitives++;
    }
    return rc;
}

static int fake_mutex_destroy(pthread_mutex_t *mutex)
{
    live_primitives--;
    return pthread_mutex_destroy(mutex);
}

static int fake_cond_destroy(pthread_cond_t *cond)
{
    live_primitives--;
    return pthread_cond_destroy(cond);
}

#define pthread_mutex_init    fake_mutex_init
#define pthread_cond_init     fake_cond_init
#define pthread_mutex_destroy fake_mutex_destroy
#define pthread_cond_destroy  fake_cond_destroy

#include "core/thread_pool.c"

static void reset(int failing_call)
{
    fail_on_call = failing_call;
    init_calls = 0;
    live_primitives = 0;
}

/* thread_pool_create() initializes one mutex and two condition variables. */
static void test_each_init_failure_is_rolled_back(void)
{
    for (int call = 1; call <= 3; call++) {
        reset(call);
        struct thread_pool *pool = thread_pool_create(2);
        CHECK(pool == NULL);
        CHECK(init_calls == call); /* stops at the first failure */
        CHECK(live_primitives == 0);
        thread_pool_destroy(pool);
    }
}

static void test_no_failure_creates_and_destroys_all(void)
{
    reset(0);
    struct thread_pool *pool = thread_pool_create(2);
    CHECK(pool != NULL);
    CHECK(init_calls == 3);
    CHECK(live_primitives == 3);
    thread_pool_destroy(pool);
    CHECK(live_primitives == 0);
}

int main(void)
{
    log_set_level(LOG_LEVEL_NONE);

    test_each_init_failure_is_rolled_back();
    test_no_failure_creates_and_destroys_all();

    if (failures > 0) {
        printf("thread_pool_faults tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("thread_pool_faults tests: all passed\n");
    return EXIT_SUCCESS;
}
