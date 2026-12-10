#include "util/sys_limits.h"

#include <errno.h>
#include <string.h>
#include <sys/resource.h>

#include "util/log.h"

size_t sys_raise_fd_limit(size_t wanted)
{
    struct rlimit limit = {0};
    if (getrlimit(RLIMIT_NOFILE, &limit) != 0) {
        log_warn("getrlimit failed: %s", strerror(errno));
        return wanted; /* unknown limit: hope for the best */
    }

    if (limit.rlim_cur >= (rlim_t)wanted) {
        return wanted;
    }

    rlim_t target = (rlim_t)wanted;
    if (limit.rlim_max != RLIM_INFINITY && target > limit.rlim_max) {
        target = limit.rlim_max;
    }

    struct rlimit raised = { .rlim_cur = target, .rlim_max = limit.rlim_max };
    if (setrlimit(RLIMIT_NOFILE, &raised) != 0) {
        log_debug("setrlimit(%llu) failed: %s", (unsigned long long)target, strerror(errno));
        return (size_t)limit.rlim_cur;
    }

    log_debug("open file limit raised from %llu to %llu", (unsigned long long)limit.rlim_cur,
              (unsigned long long)target);
    return (size_t)target;
}
