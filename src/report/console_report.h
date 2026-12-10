#ifndef VSCAN_REPORT_CONSOLE_REPORT_H
#define VSCAN_REPORT_CONSOLE_REPORT_H

#include "net/target.h"
#include "scan/scan_result.h"

/* Prints a human-readable report to stdout. */
void report_print_console(const struct target *target, const struct scan_results *results,
                          double elapsed_seconds);

#endif
