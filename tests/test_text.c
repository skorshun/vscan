#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "util/text.h"

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            failures++;                                                          \
        }                                                                        \
    } while (0)

static void test_plain_text_is_unchanged(void)
{
    char out[64] = "";
    const char *in = "SSH-2.0-OpenSSH_9.6";
    CHECK(text_escape(in, strlen(in), out, sizeof(out)) == strlen(in));
    CHECK(strcmp(out, in) == 0);
}

static void test_control_characters_are_escaped(void)
{
    char out[64] = "";
    const char *in = "220 ok\r\n\tend\\";
    text_escape(in, strlen(in), out, sizeof(out));
    CHECK(strcmp(out, "220 ok\\r\\n\\tend\\\\") == 0);
}

static void test_binary_bytes_are_hex_escaped(void)
{
    char out[64] = "";
    const char in[] = { 'J', '\0', '\x1b', '[', '\xff' };
    CHECK(text_escape(in, sizeof(in), out, sizeof(out)) == sizeof(in));
    CHECK(strcmp(out, "J\\x00\\x1b[\\xff") == 0);
}

static void test_truncation_keeps_sequences_whole(void)
{
    char out[6] = ""; /* room for 5 characters */
    const char in[] = { 'a', 'b', '\x01', 'c' };
    size_t consumed = text_escape(in, sizeof(in), out, sizeof(out));
    CHECK(consumed == 2); /* "\x01" (4 chars) does not fit after "ab" */
    CHECK(strcmp(out, "ab") == 0);
}

static void test_tiny_buffers(void)
{
    char out[1] = { 'x' };
    CHECK(text_escape("abc", 3, out, sizeof(out)) == 0);
    CHECK(out[0] == '\0');
    CHECK(text_escape("abc", 3, out, 0) == 0); /* must not write anything */
}

static void test_first_line_length(void)
{
    CHECK(text_first_line_length("HTTP/1.1 200 OK\r\nServer: x", 26) == 15);
    CHECK(text_first_line_length("no newline", 10) == 10);
    CHECK(text_first_line_length("\nstarts with newline", 20) == 0);
    CHECK(text_first_line_length("", 0) == 0);
}

static void test_looks_binary(void)
{
    const char mysql_greeting[] = { 0x5b, 0x00, 0x00, 0x00, 0x0a, '1', '1', '.', '4' };

    CHECK(!text_looks_binary("SSH-2.0-OpenSSH_9.6\r\n", 21));
    CHECK(!text_looks_binary("220 ok\tready\n", 13));
    CHECK(!text_looks_binary("\xd0\x9f\xd1\x80\xd0\xb8", 6)); /* UTF-8 text */
    CHECK(text_looks_binary(mysql_greeting, sizeof(mysql_greeting)));
    CHECK(text_looks_binary("ESC\x1b[31m", 8));
    CHECK(!text_looks_binary("", 0));
}

int main(void)
{
    test_plain_text_is_unchanged();
    test_control_characters_are_escaped();
    test_binary_bytes_are_hex_escaped();
    test_truncation_keeps_sequences_whole();
    test_tiny_buffers();
    test_first_line_length();
    test_looks_binary();

    if (failures > 0) {
        printf("text tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("text tests: all passed\n");
    return EXIT_SUCCESS;
}
