/*
 * graftcp
 * Copyright (C) 2026 Hmgle <dustgle@gmail.com>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */
#ifndef GRAFTCP_BG_WATCHER_H
#define GRAFTCP_BG_WATCHER_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#define BG_WATCHER_DEFAULT_DELAY_MS  1000U
#define BG_WATCHER_RETRY_DELAY_MS    100U
#define BG_WATCHER_MAX_RETRIES       3U
#define BG_WATCHER_STOP_EMIT_WAIT_MS 20U
#define BG_WATCHER_MAX_SHOWN         10U
#define BG_WATCHER_NAME_MAX          64U

struct tracer_ctx;
struct bg_watcher_state;

typedef void (*bg_watcher_emit_fn)(int fd, const char *buf, size_t len, void *arg);

struct bg_watcher_opts {
	pid_t tracer_tid;		/* <= 0 captures SYS_gettid on caller thread */
	unsigned int delay_ms;		/* 0 uses BG_WATCHER_DEFAULT_DELAY_MS */
	unsigned int retry_ms;		/* 0 uses BG_WATCHER_RETRY_DELAY_MS */
	unsigned int max_retries;	/* 0 uses BG_WATCHER_MAX_RETRIES */
	unsigned int stop_wait_ms;	/* 0 uses BG_WATCHER_STOP_EMIT_WAIT_MS */
	const char *proc_root;		/* NULL uses "/proc" */
	int output_fd;			/* >= 0 overrides STDERR_FILENO; < 0 uses STDERR_FILENO */
	bg_watcher_emit_fn emit_fn;	/* NULL uses default best-effort emit */
	void *emit_arg;
};

struct bg_watcher {
	bool attempted;			/* tracer thread only: start attempted once */
	bool started;			/* tracer thread only: helper pthread active */
	pthread_t thread;
	struct bg_watcher_state *state;	/* refcounted state shared with helper thread */
};

struct bg_proc_entry {
	pid_t pid;
	pid_t sample_tid;
	char name[BG_WATCHER_NAME_MAX];
	bool from_leader;
};

void bg_watcher_start(struct tracer_ctx *ctx);
void bg_watcher_stop(struct tracer_ctx *ctx);

/* Helpers exposed for C unit tests. */
void bg_watcher_start_with_opts(struct tracer_ctx *ctx,
				const struct bg_watcher_opts *opts);
bool bg_watcher_is_local_fstype(const char *fstype);
int bg_watcher_collect_processes(const char *proc_root, pid_t tracer_tid,
				 const pid_t *tids, size_t tid_count,
				 struct bg_proc_entry **out_procs,
				 size_t *out_count);
size_t bg_watcher_format_warning(char *buf, size_t buf_size,
				 const struct bg_proc_entry *procs,
				 size_t count);

#endif
