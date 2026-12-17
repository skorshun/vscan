#ifndef VSCAN_UTIL_TIME_UTILS_H
#define VSCAN_UTIL_TIME_UTILS_H

/* Monotonic time in seconds. Use only for measuring intervals. */
double time_now_seconds(void);

/* Milliseconds left until `deadline` (a time_now_seconds() value), never negative. */
int time_remaining_ms(double deadline);

#endif
