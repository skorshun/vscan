#include "util/text.h"

#include <stdio.h>
#include <string.h>

#define ESCAPE_MAX 5 /* longest sequence "\xNN" plus '\0' */

/* Writes the printable form of one byte into `seq`. Returns its length. */
static size_t escape_byte(unsigned char c, char seq[ESCAPE_MAX])
{
    switch (c) {
    case '\r':
        memcpy(seq, "\\r", 3);
        return 2;
    case '\n':
        memcpy(seq, "\\n", 3);
        return 2;
    case '\t':
        memcpy(seq, "\\t", 3);
        return 2;
    case '\\':
        memcpy(seq, "\\\\", 3);
        return 2;
    default:
        break;
    }

    /* Plain ASCII range check: isprint() depends on the locale. */
    if (c >= 0x20 && c < 0x7f) {
        seq[0] = (char)c;
        seq[1] = '\0';
        return 1;
    }

    snprintf(seq, ESCAPE_MAX, "\\x%02x", c);
    return 4;
}

size_t text_escape(const char *data, size_t length, char *out, size_t out_size)
{
    if (out_size == 0) {
        return 0;
    }

    size_t written = 0;
    size_t consumed = 0;

    for (; consumed < length; consumed++) {
        char seq[ESCAPE_MAX] = "";
        size_t n = escape_byte((unsigned char)data[consumed], seq);

        if (written + n >= out_size) {
            break; /* keep room for the terminating '\0' */
        }
        memcpy(out + written, seq, n);
        written += n;
    }

    out[written] = '\0';
    return consumed;
}

size_t text_first_line_length(const char *data, size_t length)
{
    for (size_t i = 0; i < length; i++) {
        if (data[i] == '\r' || data[i] == '\n') {
            return i;
        }
    }
    return length;
}

bool text_looks_binary(const char *data, size_t length)
{
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char)data[i];
        bool is_control = c < 0x20 || c == 0x7f;
        bool is_whitespace = c == '\r' || c == '\n' || c == '\t';

        if (is_control && !is_whitespace) {
            return true;
        }
    }
    return false;
}
