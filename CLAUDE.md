# CLAUDE.md

Guidance for working on **vscan**, an educational network security scanner written in C.
The code is meant to be read and learned from: prefer clarity over cleverness, small
functions over long ones, and explicit behavior over implicit magic.

> Scan only hosts you own or are explicitly authorized to test: `localhost`, the Docker
> lab in `lab/`, or `scanme.nmap.org`.

---

## Commands

```sh
make                      # release build -> build/vscan
make test                 # build and run all unit tests
make clean                # remove build/
make SANITIZE=1           # sanitizer build (run `make clean` when switching modes)
make SANITIZE=1 test      # unit tests under sanitizers

leaks --atExit -- build/vscan -b -p 1-2000 localhost      # macOS leak check

docker compose -f lab/docker-compose.yml up -d            # start the test lab
build/vscan -b -p 1025,1465,2121,2222,8025,8080,8081,8082,8443,13306,16379 localhost
docker compose -f lab/docker-compose.yml down             # stop the test lab
```

**Toolchain caveat (macOS):** Apple's AddressSanitizer hangs at startup and
ThreadSanitizer segfaults even on an empty program. On macOS the Makefile enables only
UBSan; use `leaks` for memory checks and a Linux container for TSan/ASan.

---

## Architecture

```
src/
├── main.c        orchestration only: parse config, run modules in order, clean up
├── cli/          argv -> struct scan_config
├── core/         generic infrastructure (thread pool)
├── fingerprint/  fingerprint database loading and banner matching
├── net/          sockets, TLS, connections, timed I/O, address resolution, port lists
├── scan/         scan techniques, result structures, service identification
├── service/      talking to services: probes, banners
├── report/       output formatting
└── util/         logging, time, limits, text escaping, files, JSON helpers
data/             probe and fingerprint databases (JSON)
tests/            unit tests, one binary per module; fixtures in tests/fixtures/
third_party/      vendored libraries, kept unmodified (cJSON)
lab/              Docker Compose lab with real services
```

- **Dependencies point downward.** `net/` and `util/` know nothing about scanning;
  `scan/` maps network results to scanner terms; `report/` only reads results.
- **One module, one responsibility.** A new scan technique is a new file in `scan/`
  that fills the same `struct scan_results`; a new output format is a new file in
  `report/`.
- **Data over code.** Probes and fingerprints live in `data/*.json`, not in chains of
  `if`. Data files are validated completely at load time and carry a `"version"`.
- **Vendored code is not edited.** Update `third_party/` only by replacing files with
  a new upstream release; it is compiled without `-Werror`.
- **System libraries:** OpenSSL 3 is the only external dependency, used only by
  `net/tls.c`; its types never appear in headers. Only the binaries that need it link
  it (`OPENSSL_LDFLAGS`, `OPENSSL_LDLIBS` in the Makefile).
- **Minimize coupling.** Use forward declarations (`struct banner;`) when a header only
  needs a pointer.

---

## 1. C Language Standard & Style

- **Standard:** C11 (`-std=c11`) plus POSIX.1-2008 (`-D_POSIX_C_SOURCE=200809L`).
  Do not rely on GNU or BSD extensions.
- **Documented exceptions:** `__attribute__((format(printf, ...)))` in `util/log.h`,
  which lets the compiler verify format strings, and `getopt_long` in `cli/cli.c`,
  which provides long options on every target libc. Any new extension needs the same
  justification in a comment.
- **Warnings:** the code must compile cleanly with
  `-Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Werror`.
- **Formatting:**
  - 4 spaces, no tabs; lines at most 100 characters.
  - K&R braces: opening brace on the same line for control statements and on its own
    line for function definitions.
  - Braces are mandatory for every `if`, `else`, `for`, `while` and `do` body.
  - Functions without parameters are declared `f(void)`.
- **Naming:**
  - Functions and variables: `snake_case`, prefixed with the module name for public
    functions (`port_list_parse`, `thread_pool_submit`, `text_escape`).
  - Types: `struct snake_case` / `enum snake_case`, used **without** typedefs.
    Do not invent `_t` names: POSIX reserves that suffix.
  - The only typedefs are function pointer types, suffixed `_fn` (`task_fn`).
  - Macros, constants and enum values: `UPPER_SNAKE_CASE`, prefixed by domain
    (`PORT_OPEN`, `CONNECT_TIMEOUT`, `LOG_LEVEL_DEBUG`).
  - Everything not declared in a header is `static`.
- **Functions:** short, single-purpose, named for what they do. Extract helpers rather
  than nesting deeper than two or three levels.
- **Comments:** in English, only where the code cannot speak for itself: the *why*,
  invariants, ownership, and non-obvious pitfalls. Never restate what the code does.

## 2. Memory Management & Safety

- **Ownership is documented** in the header next to every function that returns or
  stores a pointer: who allocates, who frees, and with which function
  (`port_list_parse` → `port_list_free`).
- **Allocation:** check every `malloc`, `calloc` and `realloc` result for `NULL` and
  log the failure. Use `sizeof(*ptr)` rather than `sizeof(type)`.
- **Deallocation:** after `free()`, set to `NULL` every pointer that outlives the
  call: struct fields, globals and output parameters. Release functions (`*_free`,
  `*_destroy`) must be safe to call twice on the same object; functions that destroy
  heap objects (`*_destroy`) also accept `NULL`, like `free()` does.
- **Cleanup:** functions that acquire several resources use a single `cleanup:` label
  and `goto cleanup` on failure, releasing everything in reverse order.
- **Strings and buffers:**
  - Forbidden: `gets`, `strcpy`, `strcat`, `sprintf`, `strtok`, `atoi`.
  - Use `snprintf` for copying and formatting, `memcpy` with explicit lengths,
    `strtok_r`, and `strtol` with full validation (`errno`, end pointer, range).
  - Avoid `strncpy`: it does not guarantee NUL termination.
  - Binary data is always carried as `(pointer, length)`, never as a C string.
- **Const correctness:** pointer parameters are `const` unless the function writes
  through them.
- **Initialization:** initialize every variable at its declaration. Zero-initialize
  structs and arrays with `= {0}` (or `= ""` for strings). `va_list` is the only
  exception.
- **Integer safety:** use `unsigned int` (not `uint16_t`) for loop counters that must
  reach 65535; cast to `unsigned char` before inspecting bytes.

## 3. Headers & Includes

- **Include guards:** `#ifndef VSCAN_<DIR>_<FILE>_H` / `#define` / `#endif`.
  Do not mix with `#pragma once`.
- **Paths:** project headers are included relative to `src/`: `#include "net/target.h"`.
- **Order**, each group separated by a blank line and sorted alphabetically:
  1. The corresponding header (in `.c` files).
  2. Standard and system headers (`<stdio.h>`, `<sys/socket.h>`, ...).
  3. Third-party headers (`"cjson/cJSON.h"`).
  4. Other project headers.
- **Self-contained headers:** every header compiles on its own and includes what it
  uses.
- **Fixed-width types:** use `<stdint.h>` types (`uint16_t` for ports, `uint8_t` for
  bytes) and `size_t` for sizes and counts; plain `int` only for small counters,
  timeouts and return codes.
- **Error handling:** functions that can fail return `0` on success and `-1` (or an
  `enum` result) on failure, and deliver data through output pointers. Errors are
  logged once, at the place where the most context is available.

## 4. Concurrency

- Worker threads communicate only through the thread pool. A task writes **only** to
  the result slot it owns; shared data is read-only (`const`) while workers run.
- Any new shared mutable state requires a mutex, with a comment stating what it
  protects.
- Code that may run in a worker must use reentrant functions: `strerror_r`,
  `strtok_r`, `getaddrinfo`, `localtime_r`. Never call `strerror`, `getservbyport`
  or `gethostbyname` from a worker.
- `pthread_*` functions return error codes; they do not set `errno`.
- Condition variables are always waited on in a `while` loop.

## 5. Network I/O & Untrusted Input

- Every socket operation has a timeout; nothing may block indefinitely. Sockets are
  non-blocking and waited on with `poll()` (never `select()`).
- Total time of a multi-step operation is bounded by a deadline, not by a per-call
  timeout.
- `send()` may write partially: loop until everything is sent.
- `SIGPIPE` is ignored process-wide; write errors arrive as `EPIPE`.
- **Everything received from the network is untrusted.** Bound every read, never
  assume NUL termination or text encoding, and pass data through `text_escape()`
  before printing it.
- Network-active features (probes, payloads) are opt-in via CLI flags. The default
  behavior is the least intrusive scan.

## 6. Testing & Verification

- Every module with logic that can be tested without the network gets a test in
  `tests/test_<module>.c`, registered in the Makefile and run by `make test`.
- Every fingerprint in `data/services.json` is covered by a real banner in
  `tests/test_services_db.c`.
- Tests cover invalid input and edge cases, not just the happy path.
- Before every commit: `make` (no warnings) and `make test` (all passing).
- Before finishing a feature: run against the Docker lab, check for leaks with
  `leaks` (macOS) and run once with `SANITIZE=1`.

## 7. Git & Conventional Commits

All commit messages follow **Conventional Commits 1.0.0**.

### Format

```text
<type>[optional scope]: <description>

[optional body]

[optional footer(s)]
```

### Types

| Type | Use for |
|------|---------|
| `feat` | a new feature or capability |
| `fix` | a bug fix (memory leak, off-by-one, crash, wrong output) |
| `refactor` | a code change that neither fixes a bug nor adds a feature |
| `perf` | a performance improvement |
| `style` | formatting, whitespace, include order (no logic change) |
| `test` | adding or updating tests |
| `docs` | documentation (`README.md`, comments, `CLAUDE.md`) |
| `build` | build system and compiler flags (`Makefile`) |
| `ci` | CI/CD configuration |
| `chore` | maintenance: `.gitignore`, version bumps, the Docker lab |

**Scopes** are module names: `cli`, `core`, `fingerprint`, `net`, `scan`, `service`,
`report`, `util`, `data`, `lab`, `third_party`, `readme`. Omit the scope for changes
spanning many modules.

### Rules

- **Imperative mood:** `add buffer validation`, not `added` or `adds`.
- **Subject:** lowercase start, no trailing period, under 72 characters (aim for 50).
- **Body:** wrapped at 72 characters; explains *what* and *why*, not *how*.
- **Breaking changes:** `!` after the type/scope and a `BREAKING CHANGE: <details>`
  footer.
- **Atomic commits:** one logical change per commit. Refactors, fixes and features are
  separate commits; tests go in the same commit as the code they cover.
- **Every commit builds and passes `make test`**, so `git bisect` works on any commit.
- **Order:** commit bottom-up along the dependency graph (`net` → `service` → `scan` →
  `cli` → `report`), so each commit only depends on what is already committed.

### Branches

- `main` is always releasable; work happens on `<type>/<short-kebab-description>`
  branches (`feat/banner-grabbing`, `fix/binary-banner-preview`).
- Never commit to `main` directly, never force-push shared branches, never push
  without being asked.

### Examples

```text
feat(service): add banner grabbing with null and http probes
fix(report): preview binary banners from the start
refactor(cli): move option handling out of the parse loop
build: treat compiler warnings as errors
```

## 8. Definition of Done

A change is complete when:

1. `make` builds without warnings and `make test` passes.
2. New behavior is verified against real services (Docker lab or `localhost`).
3. `README.md` documents every new or changed CLI option and user-visible behavior.
4. The version in `src/cli/cli.h` is bumped when a roadmap stage is finished.
5. Commits follow section 7.
