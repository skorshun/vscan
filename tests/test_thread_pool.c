#include "core/thread_pool.h"
#include "util/log.h"

#include <stdio.h>
#include <stdlib.h>

#define TASK_COUNT 10000

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            failures++;                                                          \
        }                                                                        \
    } while (0)

/* Each task works on its own slot, like the scanner does with port results. */
struct slot {
    int input;
    int output;
};

static struct slot slots[TASK_COUNT];

static void double_value(void *arg)
{
    struct slot *slot = arg;
    slot->output = slot->input * 2;
}

static void reset_slots(void)
{
    for (int i = 0; i < TASK_COUNT; i++) {
        slots[i].input = i;
        slots[i].output = -1;
    }
}

static void submit_all(struct thread_pool *pool)
{
    for (int i = 0; i < TASK_COUNT; i++) {
        CHECK(thread_pool_submit(pool, double_value, &slots[i]) == 0);
    }
}

static int count_correct_slots(void)
{
    int correct = 0;
    for (int i = 0; i < TASK_COUNT; i++) {
        if (slots[i].output == i * 2) {
            correct++;
        }
    }
    return correct;
}

static void test_runs_all_tasks(void)
{
    struct thread_pool *pool = thread_pool_create(8);
    CHECK(pool != NULL);
    if (pool == NULL) {
        return;
    }
    CHECK(thread_pool_size(pool) == 8);

    reset_slots();
    submit_all(pool);
    thread_pool_wait(pool);
    CHECK(count_correct_slots() == TASK_COUNT);

    thread_pool_destroy(pool);
}

static void test_reuse_after_wait(void)
{
    struct thread_pool *pool = thread_pool_create(4);
    CHECK(pool != NULL);
    if (pool == NULL) {
        return;
    }

    for (int round = 0; round < 3; round++) {
        reset_slots();
        submit_all(pool);
        thread_pool_wait(pool);
        CHECK(count_correct_slots() == TASK_COUNT);
    }

    thread_pool_destroy(pool);
}

static void test_destroy_finishes_queued_tasks(void)
{
    struct thread_pool *pool = thread_pool_create(2);
    CHECK(pool != NULL);
    if (pool == NULL) {
        return;
    }

    reset_slots();
    submit_all(pool);
    thread_pool_destroy(pool); /* no wait() on purpose */
    CHECK(count_correct_slots() == TASK_COUNT);
}

static void test_wait_without_tasks(void)
{
    struct thread_pool *pool = thread_pool_create(3);
    CHECK(pool != NULL);
    if (pool == NULL) {
        return;
    }
    thread_pool_wait(pool); /* must return immediately */
    thread_pool_destroy(pool);
}

static void test_zero_threads_rejected(void)
{
    CHECK(thread_pool_create(0) == NULL);
}

int main(void)
{
    log_set_level(LOG_LEVEL_NONE);

    test_runs_all_tasks();
    test_reuse_after_wait();
    test_destroy_finishes_queued_tasks();
    test_wait_without_tasks();
    test_zero_threads_rejected();

    if (failures > 0) {
        printf("thread_pool tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("thread_pool tests: all passed\n");
    return EXIT_SUCCESS;
}
