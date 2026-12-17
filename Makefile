# vscan — educational network security scanner

CC        ?= cc
SRC_DIR   := src
LIB_DIR   := third_party
BUILD_DIR := build
OBJ_DIR   := $(BUILD_DIR)/obj
TARGET    := $(BUILD_DIR)/vscan

CPPFLAGS  := -I$(SRC_DIR) -I$(LIB_DIR) -D_POSIX_C_SOURCE=200809L -MMD -MP
CFLAGS    := -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Werror \
             -O2 -g -pthread
LDFLAGS   :=
LDLIBS    := -pthread -lm

# OpenSSL (TLS). On macOS it comes from Homebrew, outside the default search
# paths: the system LibreSSL ships no public headers. On Linux the distribution
# package (libssl-dev, openssl-dev) is found without help.
# Override with `make OPENSSL_PREFIX=/path/to/openssl`.
ifndef OPENSSL_PREFIX
  ifeq ($(shell uname -s),Darwin)
    OPENSSL_PREFIX := $(shell brew --prefix openssl@3 2>/dev/null)
  endif
endif
ifneq ($(OPENSSL_PREFIX),)
  CPPFLAGS        += -I$(OPENSSL_PREFIX)/include
  OPENSSL_LDFLAGS := -L$(OPENSSL_PREFIX)/lib
endif
OPENSSL_LDLIBS := -lssl -lcrypto

# Vendored code is not ours to fix: report its warnings, but do not fail on them.
LIB_CFLAGS = $(filter-out -Werror,$(CFLAGS))

# `make SANITIZE=1` builds with runtime checkers.
# On macOS only UBSan is used: Apple's ASan runtime hangs on recent macOS
# versions; use `leaks --atExit -- build/vscan ...` to find memory leaks there.
ifeq ($(shell uname -s),Darwin)
  SANITIZERS := undefined
else
  SANITIZERS := address,undefined
endif

ifeq ($(SANITIZE),1)
  CFLAGS  += -O0 -fsanitize=$(SANITIZERS) -fno-omit-frame-pointer
  LDFLAGS += -fsanitize=$(SANITIZERS)
endif

SRCS     := $(shell find $(SRC_DIR) -name '*.c')
LIB_SRCS := $(shell find $(LIB_DIR) -name '*.c')
OBJS     := $(SRCS:$(SRC_DIR)/%.c=$(OBJ_DIR)/%.o) $(LIB_SRCS:%.c=$(OBJ_DIR)/%.o)
DEPS     := $(OBJS:.o=.d)

.PHONY: all clean test run

all: $(TARGET)

$(TARGET): LDFLAGS += $(OPENSSL_LDFLAGS)
$(TARGET): LDLIBS  += $(OPENSSL_LDLIBS)
$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)

$(OBJ_DIR)/$(LIB_DIR)/%.o: $(LIB_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(LIB_CFLAGS) -c $< -o $@

$(OBJ_DIR)/%.o: $(SRC_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

# ---- tests -----------------------------------------------------------------
# Each test is linked only with the modules it needs.

# Everything needed to load a JSON data file.
JSON_OBJS := $(OBJ_DIR)/util/json_utils.o $(OBJ_DIR)/util/file.o $(OBJ_DIR)/util/log.o \
             $(OBJ_DIR)/third_party/cjson/cJSON.o

TEST_DIR  := $(BUILD_DIR)/tests
TEST_BINS := $(TEST_DIR)/test_port_range \
             $(TEST_DIR)/test_thread_pool \
             $(TEST_DIR)/test_thread_pool_faults \
             $(TEST_DIR)/test_text \
             $(TEST_DIR)/test_file \
             $(TEST_DIR)/test_json_utils \
             $(TEST_DIR)/test_probe \
             $(TEST_DIR)/test_fingerprint_db \
             $(TEST_DIR)/test_matcher \
             $(TEST_DIR)/test_services_db \
             $(TEST_DIR)/test_cli \
             $(TEST_DIR)/test_tls \
             $(TEST_DIR)/test_banner \
             $(TEST_DIR)/test_detect_tls

$(TEST_DIR)/test_port_range: tests/test_port_range.c \
	$(OBJ_DIR)/net/port_range.o $(OBJ_DIR)/util/log.o

$(TEST_DIR)/test_thread_pool: tests/test_thread_pool.c \
	$(OBJ_DIR)/core/thread_pool.o $(OBJ_DIR)/util/log.o

# Includes thread_pool.c itself to inject faults, so the source is a prerequisite
# (rebuild on change) but is not passed to the compiler a second time.
$(TEST_DIR)/test_thread_pool_faults: tests/test_thread_pool_faults.c src/core/thread_pool.c \
	$(OBJ_DIR)/util/log.o
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $(filter-out src/%,$^) -o $@ $(LDLIBS)

$(TEST_DIR)/test_text: tests/test_text.c $(OBJ_DIR)/util/text.o

$(TEST_DIR)/test_file: tests/test_file.c \
	$(OBJ_DIR)/util/file.o $(OBJ_DIR)/util/log.o

$(TEST_DIR)/test_json_utils: tests/test_json_utils.c $(JSON_OBJS)

$(TEST_DIR)/test_probe: tests/test_probe.c $(OBJ_DIR)/service/probe.o $(JSON_OBJS)

$(TEST_DIR)/test_fingerprint_db: tests/test_fingerprint_db.c \
	$(OBJ_DIR)/fingerprint/fingerprint_db.o $(JSON_OBJS)

$(TEST_DIR)/test_matcher: tests/test_matcher.c $(OBJ_DIR)/fingerprint/matcher.o \
	$(OBJ_DIR)/fingerprint/fingerprint_db.o $(JSON_OBJS)

$(TEST_DIR)/test_services_db: tests/test_services_db.c \
	$(OBJ_DIR)/fingerprint/matcher.o $(OBJ_DIR)/fingerprint/fingerprint_db.o $(JSON_OBJS)

$(TEST_DIR)/test_cli: tests/test_cli.c $(OBJ_DIR)/cli/cli.o $(OBJ_DIR)/util/log.o

$(TEST_DIR)/test_tls: LDFLAGS += $(OPENSSL_LDFLAGS)
$(TEST_DIR)/test_tls: LDLIBS  += $(OPENSSL_LDLIBS)
# Objects of a connection: net/conn dispatches to plain sockets or TLS.
CONN_OBJS := $(OBJ_DIR)/net/conn.o $(OBJ_DIR)/net/tls.o $(OBJ_DIR)/net/socket_io.o \
             $(OBJ_DIR)/util/text.o $(OBJ_DIR)/util/time_utils.o $(OBJ_DIR)/util/log.o

$(TEST_DIR)/test_tls: tests/test_tls.c $(CONN_OBJS)

# banner.c reads through net/conn, which can speak TLS, so OpenSSL is linked too.
$(TEST_DIR)/test_banner: LDFLAGS += $(OPENSSL_LDFLAGS)
$(TEST_DIR)/test_banner: LDLIBS  += $(OPENSSL_LDLIBS)
$(TEST_DIR)/test_banner: tests/test_banner.c $(OBJ_DIR)/service/banner.o $(CONN_OBJS)

# Real servers on 127.0.0.1: the scan modules, the thread pool and sockets.
$(TEST_DIR)/test_detect_tls: LDFLAGS += $(OPENSSL_LDFLAGS)
$(TEST_DIR)/test_detect_tls: LDLIBS  += $(OPENSSL_LDLIBS)
$(TEST_DIR)/test_detect_tls: tests/test_detect_tls.c $(OBJ_DIR)/scan/detect_tls.o \
	$(OBJ_DIR)/scan/connect_scan.o $(OBJ_DIR)/scan/scan_result.o $(OBJ_DIR)/core/thread_pool.o \
	$(OBJ_DIR)/net/socket_utils.o $(OBJ_DIR)/net/target.o $(OBJ_DIR)/service/banner.o $(CONN_OBJS)

$(TEST_DIR)/%:
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $^ -o $@ $(LDLIBS)

test: $(TEST_BINS)
	@for t in $(TEST_BINS); do ./$$t || exit 1; done

# ---- helpers ---------------------------------------------------------------

run: $(TARGET)
	./$(TARGET) -p 1-1024 127.0.0.1

clean:
	rm -rf $(BUILD_DIR)

-include $(DEPS)
