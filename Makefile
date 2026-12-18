# "Makefile" for graftcp.
# Copyright (C) 2016, 2018, 2020, 2021, 2023, 2024, 2026 Hmgle <dustgle@gmail.com>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

KERNEL := $(shell uname -s)
ifneq ($(KERNEL), Linux)
$(error only support Linux now.)
endif

BASE_VERSION ?= v0.12.0
RAW_VERSION := $(shell git rev-parse --is-inside-work-tree 1>/dev/null 2>&1 && \
               git describe --tags --always 2>/dev/null || echo "$(BASE_VERSION)")
ifeq ($(patsubst v%,,$(RAW_VERSION)),$(RAW_VERSION))
	VERSION := $(BASE_VERSION)
else
	VERSION := $(RAW_VERSION)
endif

# CROSS_COMPILE can be set on the command line
# make CROSS_COMPILE=arm-linux-gnueabi-
# Default value for CROSS_COMPILE is not to prefix executables

CROSS_COMPILE ?=

ifneq ($(CROSS_COMPILE),)
	CC = $(CROSS_COMPILE)gcc
	CXX = $(CROSS_COMPILE)g++
	AR = $(CROSS_COMPILE)ar
else
	ifeq ($(origin CC),default)
		CC := gcc
	endif
	ifeq ($(origin CXX),default)
		CXX := g++
	endif
	ifeq ($(origin AR),default)
		AR := ar
	endif
endif
ifeq ($(origin ARFLAGS),default)
	ARFLAGS := rcs
endif
GO ?= go

DEBUG ?= 0

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin

INSTALL ?= install -D

CFLAGS += -Wall -MMD -MP
ifeq ($(DEBUG),1)
	CFLAGS += -O0 -g
	GO_LDFLAGS ?=
	GO_GCFLAGS ?= all=-N -l
else
	CFLAGS += -O2 -DNDEBUG
	GO_LDFLAGS ?= -s -w
	GO_GCFLAGS ?=
endif

LOCAL_DIR := local
TARGET := $(LOCAL_DIR)/graftcp
ALIAS_TARGET := $(LOCAL_DIR)/mgraftcp

PTHREAD_FLAGS := -pthread

LIB_SRCS := graftcp.c syscall-policy.c endpoint.c rewrite.c util.c ptrace-ops.c cidr-trie.c bg-watcher.c
LIB_OBJS := $(LIB_SRCS:.c=.o)
LIB_DEPS := $(LIB_OBJS:.o=.d)

GO_BUILD_FILES := $(filter-out %_test.go,$(wildcard $(LOCAL_DIR)/*.go $(LOCAL_DIR)/cmd/mgraftcp/*.go))
GO_CACHE_DIR ?= $(CURDIR)/$(LOCAL_DIR)/.cache/go-build
GO_MOD_CACHE_DIR ?= $(CURDIR)/.gomodcache

CC_MACHINE := $(shell $(CC) -dumpmachine 2>/dev/null)
TARGET_GOARCH :=
TARGET_GOARM :=
ifneq ($(findstring x86_64,$(CC_MACHINE)),)
	TARGET_GOARCH := amd64
else ifneq ($(findstring aarch64,$(CC_MACHINE)),)
	TARGET_GOARCH := arm64
else ifneq ($(findstring arm,$(CC_MACHINE)),)
	TARGET_GOARCH := arm
	ifneq ($(or $(findstring gnueabihf,$(CC_MACHINE)),$(findstring musleabihf,$(CC_MACHINE))),)
		TARGET_GOARM := 7
	endif
else ifneq ($(or $(findstring i386,$(CC_MACHINE)),$(findstring i486,$(CC_MACHINE)),$(findstring i586,$(CC_MACHINE)),$(findstring i686,$(CC_MACHINE))),)
	TARGET_GOARCH := 386
endif

shell_quote = '$(subst ','"'"',$(1))'

# Preserve the Go toolchain default when Make has no caller-supplied flags.
ifeq ($(origin CGO_CPPFLAGS),undefined)
CGO_CPPFLAGS = $(shell GOTOOLCHAIN=local $(GO) env CGO_CPPFLAGS)
endif

# Go does not track external C library changes in its build/test cache.
# Hash the archive and its objects because thin archives only reference them.
GO_ENV = GOTOOLCHAIN=local GOCACHE=$(call shell_quote,$(GO_CACHE_DIR)) GOMODCACHE=$(call shell_quote,$(GO_MOD_CACHE_DIR)) \
	CGO_ENABLED=1 CC=$(call shell_quote,$(CC)) CXX=$(call shell_quote,$(CXX)) AR=$(call shell_quote,$(AR)) \
	CGO_CPPFLAGS=$(call shell_quote,$(CGO_CPPFLAGS))" -DGRAFTCP_ARCHIVE_HASH=$$(sha256sum libgraftcp.a $(LIB_OBJS) | sha256sum | cut -d ' ' -f 1)"
ifdef TARGET_GOARCH
	GO_ENV += GOOS=linux GOARCH=$(TARGET_GOARCH)
endif
ifdef TARGET_GOARM
	GO_ENV += GOARM=$(TARGET_GOARM)
endif

.DEFAULT_GOAL := all
.SUFFIXES:

.PHONY: all clean install uninstall test test-go test-c FORCE
all: $(TARGET) $(ALIAS_TARGET)

# Check effective options on every invocation, but preserve stamp timestamps
# when they are unchanged. Separate compilation from archive-only options.
# Stamps record the effective Make variable values.
C_CONFIG_STAMP := .cache/make/c-config
AR_CONFIG_STAMP := .cache/make/ar-config
GO_CONFIG_STAMP := .cache/make/go-config

FORCE:

define update_config_stamp
	tmp=$$(mktemp "$@.XXXXXX") && \
	trap 'rm -f -- "$$tmp"' EXIT && \
	trap 'exit 1' HUP INT TERM && \
	printf '%s\n' $(1) > "$$tmp" && \
	if ! cmp -s "$$tmp" "$@"; then mv -f -- "$$tmp" "$@"; fi
endef

$(C_CONFIG_STAMP): FORCE
	@mkdir -p $(dir $@)
	@$(call update_config_stamp,$(call shell_quote,CC=$(CC)) \
		$(call shell_quote,CPPFLAGS=$(CPPFLAGS)) \
		$(call shell_quote,CFLAGS=$(CFLAGS)))

$(AR_CONFIG_STAMP): FORCE
	@mkdir -p $(dir $@)
	@$(call update_config_stamp,$(call shell_quote,AR=$(AR)) \
		$(call shell_quote,ARFLAGS=$(ARFLAGS)))

$(GO_CONFIG_STAMP): FORCE
	@mkdir -p $(dir $@)
	@$(call update_config_stamp,$(call shell_quote,GO=$(GO)) \
		$(call shell_quote,GO_LDFLAGS=$(GO_LDFLAGS)) \
		$(call shell_quote,GO_GCFLAGS=$(GO_GCFLAGS)))

libgraftcp.a: $(LIB_OBJS) $(AR_CONFIG_STAMP) Makefile
	$(RM) $@
	$(AR) $(ARFLAGS) $@ $(LIB_OBJS)

%.o: %.c
	$(CC) $(CPPFLAGS) $(PTHREAD_FLAGS) $(CFLAGS) -c -o $@ $<

$(TARGET): libgraftcp.a $(GO_BUILD_FILES) $(LOCAL_DIR)/go.mod $(LOCAL_DIR)/go.sum $(GO_CONFIG_STAMP) Makefile
	$(RM) $@
	$(GO_ENV) $(GO) -C $(LOCAL_DIR) build -o $(notdir $@) $(if $(GO_GCFLAGS),-gcflags "$(GO_GCFLAGS)") -ldflags "$(GO_LDFLAGS) -X main.version=$(VERSION)" ./cmd/mgraftcp

$(ALIAS_TARGET): $(TARGET)
	$(RM) $@
	ln -s $(notdir $<) $@

install: $(TARGET) $(ALIAS_TARGET)
	$(INSTALL) $(TARGET) $(DESTDIR)$(BINDIR)/graftcp
	ln -sf graftcp $(DESTDIR)$(BINDIR)/mgraftcp

uninstall:
	$(RM) $(DESTDIR)$(BINDIR)/graftcp
	$(RM) $(DESTDIR)$(BINDIR)/mgraftcp

test: test-c test-go

test-go: libgraftcp.a
	@# The C compiler reads testdata probes at runtime, outside Go's test cache.
	$(GO_ENV) $(GO) -C $(LOCAL_DIR) test -count=1 ./...

CIDR_TRIE_TEST_BIN := cidr-trie_test
CIDR_TRIE_TEST_OBJS := cidr-trie_test.o cidr-trie.o
SOCKET_TABLE_TEST_BIN := socket-table_test
SOCKET_TABLE_TEST_OBJS := socket-table_test.o util.o
PTRACE_OPS_TEST_BIN := ptrace-ops_test
PTRACE_OPS_TEST_OBJS := ptrace-ops_test.o
SYSCALL_POLICY_TEST_BIN := syscall-policy_test
SYSCALL_POLICY_TEST_OBJS := syscall-policy_test.o
ENDPOINT_TEST_BIN := endpoint_test
ENDPOINT_TEST_OBJS := endpoint_test.o endpoint.o cidr-trie.o
BG_WATCHER_TEST_BIN := bg-watcher_test
BG_WATCHER_TEST_OBJS := bg-watcher_test.o bg-watcher.o util.o

$(LIB_OBJS) $(CIDR_TRIE_TEST_OBJS) $(SOCKET_TABLE_TEST_OBJS) $(PTRACE_OPS_TEST_OBJS) $(SYSCALL_POLICY_TEST_OBJS) $(ENDPOINT_TEST_OBJS) $(BG_WATCHER_TEST_OBJS) reaped-child_test.o: $(C_CONFIG_STAMP) Makefile

$(CIDR_TRIE_TEST_BIN): $(CIDR_TRIE_TEST_OBJS)
	$(CC) $(CFLAGS) -o $@ $^

$(SOCKET_TABLE_TEST_BIN): $(SOCKET_TABLE_TEST_OBJS)
	$(CC) $(PTHREAD_FLAGS) $(CFLAGS) -o $@ $^

$(PTRACE_OPS_TEST_BIN): $(PTRACE_OPS_TEST_OBJS)
	$(CC) $(CFLAGS) -o $@ $^

$(SYSCALL_POLICY_TEST_BIN): $(SYSCALL_POLICY_TEST_OBJS)
	$(CC) $(CFLAGS) -o $@ $^

$(ENDPOINT_TEST_BIN): $(ENDPOINT_TEST_OBJS)
	$(CC) $(CFLAGS) -o $@ $^

$(BG_WATCHER_TEST_BIN): $(BG_WATCHER_TEST_OBJS)
	$(CC) $(PTHREAD_FLAGS) $(CFLAGS) -o $@ $^

reaped-child_test: reaped-child_test.o $(filter-out graftcp.o,$(LIB_OBJS))
	$(CC) $(PTHREAD_FLAGS) $(CFLAGS) -o $@ $^

test-c: $(CIDR_TRIE_TEST_BIN) $(SOCKET_TABLE_TEST_BIN) $(PTRACE_OPS_TEST_BIN) $(SYSCALL_POLICY_TEST_BIN) $(ENDPOINT_TEST_BIN) $(BG_WATCHER_TEST_BIN) reaped-child_test
	./$(CIDR_TRIE_TEST_BIN)
	./$(SOCKET_TABLE_TEST_BIN)
	./$(PTRACE_OPS_TEST_BIN)
	./$(SYSCALL_POLICY_TEST_BIN)
	./$(ENDPOINT_TEST_BIN)
	./$(BG_WATCHER_TEST_BIN)
	./reaped-child_test stop-first
	./reaped-child_test death-first
	./reaped-child_test unqueued
	./reaped-child_test overlap
	./reaped-child_test untraced-vfork
	./reaped-child_test prepare-validation
	@for bad in "" "unexpected-mode" "death-first extra"; do \
		status=0; \
		./reaped-child_test $$bad 2>/dev/null || status=$$?; \
		if [ "$$status" -ne 2 ]; then \
			echo "expected exit 2 for invalid reaped-child_test args ($$bad), got $$status" >&2; \
			exit 1; \
		fi; \
	done

clean:
	$(RM) $(LIB_OBJS) $(LIB_DEPS) libgraftcp.a $(TARGET) $(ALIAS_TARGET) \
		$(CIDR_TRIE_TEST_BIN) $(CIDR_TRIE_TEST_OBJS) cidr-trie_test.d \
		$(SOCKET_TABLE_TEST_BIN) $(SOCKET_TABLE_TEST_OBJS) socket-table_test.d \
		$(PTRACE_OPS_TEST_BIN) $(PTRACE_OPS_TEST_OBJS) ptrace-ops_test.d \
		$(SYSCALL_POLICY_TEST_BIN) $(SYSCALL_POLICY_TEST_OBJS) syscall-policy_test.d \
		$(ENDPOINT_TEST_BIN) $(ENDPOINT_TEST_OBJS) endpoint_test.d \
		$(BG_WATCHER_TEST_BIN) $(BG_WATCHER_TEST_OBJS) bg-watcher_test.d \
		reaped-child_test reaped-child_test.o reaped-child_test.d \
		$(C_CONFIG_STAMP) $(AR_CONFIG_STAMP) $(GO_CONFIG_STAMP)

-include $(LIB_DEPS) cidr-trie_test.d socket-table_test.d ptrace-ops_test.d syscall-policy_test.d endpoint_test.d bg-watcher_test.d reaped-child_test.d
