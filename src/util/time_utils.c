#include "util/time_utils.h"

#include <time.h>

double time_now_seconds(void)
{
    struct timespec ts = {0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

int time_remaining_ms(double deadline)
{
    double left = (deadline - time_now_seconds()) * 1000.0;
    return left > 0 ? (int)left : 0;
}
