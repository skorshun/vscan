#ifndef VSCAN_UTIL_TEXT_H
#define VSCAN_UTIL_TEXT_H

#include <stdbool.h>
#include <stddef.h>

/*
 * Copies untrusted bytes into `out` as printable ASCII, safe for a terminal:
 * \r \n \t and backslash become two-character escapes, other non-printable
 * bytes become \xNN. `out` is always NUL-terminated (if out_size > 0) and an
 * escape sequence is never cut in half.
 * Returns how many input bytes were converted; less than `length` means
 * the output was truncated.
 */
size_t text_escape(const char *data, size_t length, char *out, size_t out_size);

/* Length of the first line: bytes before the first '\r' or '\n'. */
size_t text_first_line_length(const char *data, size_t length);

/*
 * True if the data contains control bytes other than \r, \n and \t,
 * i.e. it is a binary protocol message rather than text. Bytes >= 0x80
 * count as text, so UTF-8 is not treated as binary.
 */
bool text_looks_binary(const char *data, size_t length);

#endif
