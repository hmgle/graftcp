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
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "tracer.h"

struct proc_status_info {
	char name[BG_WATCHER_NAME_MAX];
	char state;
	pid_t tgid;
	pid_t pid;
	pid_t tracer_pid;
	bool has_name;
	bool has_state;
	bool has_tgid;
	bool has_pid;
	bool has_tracer_pid;
};

static bool is_live_state(char state)
{
	return state != '\0' && state != 'Z' && state != 'X' && state != 'x';
}

static bool parse_pid_field(const char *s, pid_t *out)
{
	char *end = NULL;
	long val;

	while (*s == ' ' || *s == '\t')
		s++;
	if (*s < '0' || *s > '9')
		return false;
	errno = 0;
	val = strtol(s, &end, 10);
	if (errno != 0 || end == s || val < 0 || val > INT_MAX)
		return false;
	while (*end == ' ' || *end == '\t')
		end++;
	if (*end != '\0' && *end != '\n' && *end != '\r')
		return false;
	*out = (pid_t)val;
	return true;
}

/*
 * Validate one UTF-8 sequence starting at raw[0..len-1].
 * Returns the valid sequence length (2..4) and decoded code point in *cp_out,
 * or 0 on invalid/truncated bytes and sets *skip_out to the maximal invalid
 * subpart length (1..3) to replace with a single '?'.
 */
static size_t decode_utf8_multibyte(const unsigned char *raw, size_t len,
				    uint32_t *cp_out, size_t *skip_out)
{
	unsigned char c0 = raw[0];

	*cp_out = 0;
	*skip_out = 1;

	if (c0 >= 0xc2U && c0 <= 0xdfU) {
		if (len >= 2 && (raw[1] & 0xc0U) == 0x80U) {
			*cp_out = ((uint32_t)(c0 & 0x1fU) << 6) |
				  (uint32_t)(raw[1] & 0x3fU);
			return 2;
		}
		return 0;
	}

	if (c0 >= 0xe0U && c0 <= 0xefU) {
		bool c1_ok = (len >= 2) &&
			     (raw[1] & 0xc0U) == 0x80U &&
			     !(c0 == 0xe0U && raw[1] < 0xa0U) &&
			     !(c0 == 0xedU && raw[1] > 0x9fU);
		if (!c1_ok)
			return 0;
		if (len >= 3 && (raw[2] & 0xc0U) == 0x80U) {
			*cp_out = ((uint32_t)(c0 & 0x0fU) << 12) |
				  ((uint32_t)(raw[1] & 0x3fU) << 6) |
				  (uint32_t)(raw[2] & 0x3fU);
			return 3;
		}
		*skip_out = 2;
		return 0;
	}

	if (c0 >= 0xf0U && c0 <= 0xf4U) {
		bool c1_ok = (len >= 2) &&
			     (raw[1] & 0xc0U) == 0x80U &&
			     !(c0 == 0xf0U && raw[1] < 0x90U) &&
			     !(c0 == 0xf4U && raw[1] > 0x8fU);
		if (!c1_ok)
			return 0;
		if (len < 3 || (raw[2] & 0xc0U) != 0x80U) {
			*skip_out = 2;
			return 0;
		}
		if (len >= 4 && (raw[3] & 0xc0U) == 0x80U) {
			*cp_out = ((uint32_t)(c0 & 0x07U) << 18) |
				  ((uint32_t)(raw[1] & 0x3fU) << 12) |
				  ((uint32_t)(raw[2] & 0x3fU) << 6) |
				  (uint32_t)(raw[3] & 0x3fU);
			return 4;
		}
		*skip_out = 3;
		return 0;
	}

	return 0;
}

static void sanitize_proc_name(const char *raw, size_t raw_len,
			       char *dst, size_t dst_size)
{
	size_t i = 0;
	size_t out = 0;

	if (dst_size == 0)
		return;
	while (raw_len > 0 && raw[raw_len - 1] == '\n')
		raw_len--;
	while (i < raw_len && out + 1 < dst_size) {
		unsigned char c = (unsigned char)raw[i];

		if (c < 0x80U) {
			if (c < 0x20U || c == 0x7fU)
				dst[out++] = '?';
			else
				dst[out++] = (char)c;
			i++;
			continue;
		}

		uint32_t cp = 0;
		size_t skip = 1;
		size_t seq_len = decode_utf8_multibyte((const unsigned char *)raw + i,
						       raw_len - i, &cp, &skip);
		if (seq_len == 0) {
			dst[out++] = '?';
			i += skip;
		} else if (cp >= 0x80U && cp <= 0x9fU) {
			/* Replace UTF-8 C1 control characters (e.g. U+009B CSI). */
			dst[out++] = '?';
			i += seq_len;
		} else if (out + seq_len < dst_size) {
			memcpy(dst + out, raw + i, seq_len);
			out += seq_len;
			i += seq_len;
		} else {
			/* Do not emit a partial UTF-8 sequence at the buffer limit. */
			break;
		}
	}
	if (out == 0) {
		if (dst_size >= 2) {
			dst[0] = '?';
			dst[1] = '\0';
		} else {
			dst[0] = '\0';
		}
		return;
	}
	dst[out] = '\0';
}

static int read_status_file(const char *path, struct proc_status_info *info)
{
	char buf[2048];
	size_t used = 0;
	int fd;
	char *line;

	memset(info, 0, sizeof(*info));
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	while (used + 1 < sizeof(buf)) {
		ssize_t n = read(fd, buf + used, sizeof(buf) - 1 - used);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			return -1;
		}
		if (n == 0)
			break;
		used += (size_t)n;
	}
	close(fd);
	buf[used] = '\0';

	line = buf;
	while (*line != '\0') {
		char *nl = strchr(line, '\n');

		if (nl != NULL)
			*nl = '\0';

		if (strncmp(line, "Name:", 5) == 0) {
			const char *val = line + 5;

			if (*val == '\t' || *val == ' ')
				val++;
			sanitize_proc_name(val, strlen(val),
					   info->name, sizeof(info->name));
			info->has_name = true;
		} else if (strncmp(line, "State:", 6) == 0) {
			const char *val = line + 6;

			while (*val == ' ' || *val == '\t')
				val++;
			if (*val != '\0') {
				info->state = *val;
				info->has_state = true;
			}
		} else if (strncmp(line, "Tgid:", 5) == 0) {
			if (parse_pid_field(line + 5, &info->tgid))
				info->has_tgid = true;
		} else if (strncmp(line, "Pid:", 4) == 0) {
			if (parse_pid_field(line + 4, &info->pid))
				info->has_pid = true;
		} else if (strncmp(line, "TracerPid:", 10) == 0) {
			if (parse_pid_field(line + 10, &info->tracer_pid))
				info->has_tracer_pid = true;
		}

		if (info->has_name && info->has_state && info->has_tgid &&
		    info->has_pid && info->has_tracer_pid)
			break;

		if (nl == NULL)
			break;
		line = nl + 1;
	}

	if (!info->has_name)
		snprintf(info->name, sizeof(info->name), "?");
	return 0;
}

static int cmp_bg_proc_entry(const void *lhs, const void *rhs)
{
	const struct bg_proc_entry *a = lhs;
	const struct bg_proc_entry *b = rhs;

	if (a->pid != b->pid)
		return a->pid < b->pid ? -1 : 1;
	if (a->from_leader != b->from_leader)
		return a->from_leader ? -1 : 1;
	if (a->sample_tid != b->sample_tid)
		return a->sample_tid < b->sample_tid ? -1 : 1;
	return 0;
}

static void resolve_leader_name(const char *proc_root, pid_t tracer_tid,
				struct bg_proc_entry *entry)
{
	char path[PATH_MAX];
	struct proc_status_info leader;
	int n;

	if (entry->from_leader)
		return;
	n = snprintf(path, sizeof(path), "%s/%d/status", proc_root, entry->pid);
	if (n < 0 || (size_t)n >= sizeof(path))
		return;
	if (read_status_file(path, &leader) != 0)
		return;
	if (!leader.has_name || !leader.has_tgid || leader.tgid != entry->pid)
		return;
	if (leader.has_tracer_pid && leader.tracer_pid == tracer_tid) {
		memcpy(entry->name, leader.name, sizeof(entry->name));
		return;
	}
	/* A thread group leader that exited before its worker threads stays in
	 * state Z and may report TracerPid 0. Re-check sample_tid under the
	 * leader's task/ directory to guard against PID reuse. */
	if (leader.has_state && leader.state == 'Z') {
		struct proc_status_info task_st;

		n = snprintf(path, sizeof(path), "%s/%d/task/%d/status",
			     proc_root, entry->pid, entry->sample_tid);
		if (n < 0 || (size_t)n >= sizeof(path))
			return;
		if (read_status_file(path, &task_st) == 0 &&
		    task_st.has_state && is_live_state(task_st.state) &&
		    task_st.has_tgid && task_st.tgid == entry->pid &&
		    task_st.has_tracer_pid && task_st.tracer_pid == tracer_tid) {
			memcpy(entry->name, leader.name, sizeof(entry->name));
		}
	}
}

int bg_watcher_collect_processes(const char *proc_root, pid_t tracer_tid,
				 const pid_t *tids, size_t tid_count,
				 struct bg_proc_entry **out_procs,
				 size_t *out_count)
{
	struct bg_proc_entry *entries;
	size_t n = 0;
	size_t unique = 0;
	size_t i;
	size_t resolve_limit;

	*out_procs = NULL;
	*out_count = 0;
	if (tid_count == 0 || tids == NULL || tracer_tid <= 0)
		return 0;
	if (proc_root == NULL || proc_root[0] == '\0')
		proc_root = "/proc";

	entries = calloc(tid_count, sizeof(*entries));
	if (entries == NULL)
		return -1;

	for (i = 0; i < tid_count; i++) {
		char path[PATH_MAX];
		struct proc_status_info st;
		int len;

		if (tids[i] <= 0)
			continue;
		len = snprintf(path, sizeof(path), "%s/%d/status",
			       proc_root, tids[i]);
		if (len < 0 || (size_t)len >= sizeof(path))
			continue;
		if (read_status_file(path, &st) != 0)
			continue;
		if (!st.has_state || !st.has_tgid || !st.has_tracer_pid)
			continue;
		if (st.has_pid && st.pid != tids[i])
			continue;
		if (st.tgid <= 0 || st.tracer_pid != tracer_tid)
			continue;
		if (!is_live_state(st.state))
			continue;

		entries[n].pid = st.tgid;
		entries[n].sample_tid = tids[i];
		entries[n].from_leader = (tids[i] == st.tgid);
		memcpy(entries[n].name, st.name, sizeof(entries[n].name));
		n++;
	}

	if (n == 0) {
		free(entries);
		return 0;
	}

	qsort(entries, n, sizeof(*entries), cmp_bg_proc_entry);
	for (i = 0; i < n; i++) {
		if (unique > 0 && entries[i].pid == entries[unique - 1].pid)
			continue;
		if (unique != i)
			entries[unique] = entries[i];
		unique++;
	}

	resolve_limit = unique < BG_WATCHER_MAX_SHOWN ?
			unique : BG_WATCHER_MAX_SHOWN;
	for (i = 0; i < resolve_limit; i++)
		resolve_leader_name(proc_root, tracer_tid, &entries[i]);

	*out_procs = entries;
	*out_count = unique;
	return 0;
}

static size_t append_fmt(char *buf, size_t buf_size, size_t pos,
			 const char *fmt, ...)
	__attribute__((format(printf, 4, 5)));

static size_t append_fmt(char *buf, size_t buf_size, size_t pos,
			 const char *fmt, ...)
{
	va_list ap;
	int n;

	if (pos >= buf_size)
		return buf_size > 0 ? buf_size - 1 : 0;
	va_start(ap, fmt);
	n = vsnprintf(buf + pos, buf_size - pos, fmt, ap);
	va_end(ap);
	if (n < 0)
		return pos;
	if ((size_t)n >= buf_size - pos)
		return buf_size - 1;
	return pos + (size_t)n;
}

size_t bg_watcher_format_warning(char *buf, size_t buf_size,
				 const struct bg_proc_entry *procs,
				 size_t count)
{
	size_t shown;
	size_t pos = 0;
	size_t i;

	if (buf == NULL || buf_size == 0 || procs == NULL || count == 0)
		return 0;
	buf[0] = '\0';

	pos = append_fmt(buf, buf_size, pos,
			 "graftcp: warning: command exited; waiting for %zu traced %s\n",
			 count, count == 1 ? "process" : "processes");
	shown = count < BG_WATCHER_MAX_SHOWN ? count : BG_WATCHER_MAX_SHOWN;
	for (i = 0; i < shown; i++) {
		pos = append_fmt(buf, buf_size, pos,
				 "graftcp:   PID %d (%s)\n",
				 procs[i].pid, procs[i].name);
	}
	if (count > BG_WATCHER_MAX_SHOWN) {
		pos = append_fmt(buf, buf_size, pos,
				 "graftcp:   ... and %zu more\n",
				 count - BG_WATCHER_MAX_SHOWN);
	}
	pos = append_fmt(buf, buf_size, pos,
			 "graftcp: proxying remains active; stopping graftcp also terminates remaining traced processes\n");
	return pos;
}

/*
 * Obtain an output descriptor that will not block on full pipes, sockets, or
 * terminals and will never mutate shared open-file-description flags on out_fd.
 * Regular files write directly to out_fd to preserve the shared file offset.
 * Pipes and terminals always open a private non-blocking description via
 * /proc/self/fd/N so another process clearing O_NONBLOCK cannot cause a block.
 * Non-writable descriptors (O_RDONLY, O_PATH) and arbitrary non-TTY character
 * devices are skipped to avoid injecting into input descriptors or triggering
 * device open side effects.
 * Returns -1 when safe non-blocking output is unavailable (caller drops msg).
 */
static int prepare_nonblocking_output(int out_fd, bool *use_send,
				      bool *close_after)
{
	struct stat st;
	int flags;
	int accmode;
	char path[64];
	int open_flags;
	int nb_fd;

	*use_send = false;
	*close_after = false;
	if (out_fd < 0)
		return -1;
	flags = fcntl(out_fd, F_GETFL);
	if (flags < 0)
		return -1;
#ifdef O_PATH
	if ((flags & O_PATH) != 0)
		return -1;
#endif
	accmode = flags & O_ACCMODE;
	if (accmode != O_WRONLY && accmode != O_RDWR)
		return -1;
	if (fstat(out_fd, &st) != 0)
		return -1;
	if (S_ISSOCK(st.st_mode)) {
		*use_send = true;
		return out_fd;
	}
	if (S_ISREG(st.st_mode))
		return out_fd;
	if (S_ISFIFO(st.st_mode)) {
		open_flags = O_WRONLY | O_NONBLOCK | O_CLOEXEC;
	} else if (S_ISCHR(st.st_mode) && isatty(out_fd)) {
		open_flags = O_WRONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY;
	} else {
		return -1;
	}

	if (snprintf(path, sizeof(path), "/proc/self/fd/%d", out_fd) >= (int)sizeof(path))
		return -1;
	nb_fd = open(path, open_flags);
	if (nb_fd < 0)
		return -1;
	*close_after = true;
	return nb_fd;
}

static void write_best_effort(int fd, bool use_send, const char *buf, size_t len)
{
	while (len > 0) {
		ssize_t n = use_send ?
			    send(fd, buf, len, MSG_DONTWAIT | MSG_NOSIGNAL) :
			    write(fd, buf, len);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return;
		}
		if (n == 0)
			return;
		buf += n;
		len -= (size_t)n;
	}
}

static int add_ms_to_monotonic(struct timespec *ts, unsigned int ms)
{
	time_t add_sec = (time_t)(ms / 1000U);
	long add_nsec = (long)((ms % 1000U) * 1000000UL);

	if (clock_gettime(CLOCK_MONOTONIC, ts) != 0)
		return -1;
	ts->tv_sec += add_sec;
	ts->tv_nsec += add_nsec;
	if (ts->tv_nsec >= 1000000000L) {
		ts->tv_sec += 1;
		ts->tv_nsec -= 1000000000L;
	}
	return 0;
}

/* Caller must hold bg->mu. Returns true if cancelled or wait failed. */
static bool wait_delay_locked(struct bg_watcher *bg, unsigned int delay_ms)
{
	struct timespec deadline;

	if (bg->cancelled)
		return true;
	if (delay_ms == 0)
		return false;
	if (add_ms_to_monotonic(&deadline, delay_ms) != 0)
		return true;

	while (!bg->cancelled) {
		int rc = pthread_cond_timedwait(&bg->cond, &bg->mu, &deadline);

		if (rc == ETIMEDOUT)
			return bg->cancelled;
		if (rc != 0 && rc != EINTR)
			return true;
	}
	return true;
}

static void *bg_watcher_main(void *arg)
{
	struct tracer_ctx *ctx = arg;
	struct bg_watcher *bg = &ctx->bg_watcher;
	const struct bg_watcher_opts *opts = bg->opts;
	const char *proc_root = (opts && opts->proc_root && opts->proc_root[0] != '\0') ?
				opts->proc_root : "/proc";
	unsigned int delay_ms = (opts && opts->delay_ms != 0) ?
				opts->delay_ms : BG_WATCHER_DEFAULT_DELAY_MS;
	unsigned int retry_ms = (opts && opts->retry_ms != 0) ?
				opts->retry_ms : BG_WATCHER_RETRY_DELAY_MS;
	unsigned int max_retries = (opts && opts->max_retries != 0) ?
				   opts->max_retries : BG_WATCHER_MAX_RETRIES;
	int out_fd = (opts && opts->output_fd >= 0) ?
		     opts->output_fd : STDERR_FILENO;
	unsigned int attempt;

	pthread_mutex_lock(&bg->mu);
	if (wait_delay_locked(bg, delay_ms)) {
		pthread_mutex_unlock(&bg->mu);
		return NULL;
	}
	pthread_mutex_unlock(&bg->mu);

	for (attempt = 0; attempt <= max_retries; attempt++) {
		pid_t *tids = NULL;
		size_t tid_count = 0;
		struct bg_proc_entry *procs = NULL;
		size_t proc_count = 0;

		if (snapshot_proc_tids(ctx, &tids, &tid_count) != 0)
			return NULL;
		if (tid_count > 0 &&
		    bg_watcher_collect_processes(proc_root, bg->tracer_tid,
						 tids, tid_count,
						 &procs, &proc_count) != 0) {
			free(tids);
			return NULL;
		}
		free(tids);

		if (proc_count > 0) {
			char msg[2048];
			size_t len = bg_watcher_format_warning(msg, sizeof(msg),
							       procs, proc_count);
			bool use_send = false;
			bool close_after = false;
			int write_fd;

			free(procs);
			if (len == 0)
				return NULL;

			write_fd = prepare_nonblocking_output(out_fd, &use_send,
							      &close_after);
			if (write_fd < 0)
				return NULL;

			pthread_mutex_lock(&bg->mu);
			if (!bg->cancelled)
				write_best_effort(write_fd, use_send, msg, len);
			pthread_mutex_unlock(&bg->mu);

			if (close_after)
				close(write_fd);
			return NULL;
		}
		free(procs);

		/* Abort early if proc_root is unavailable. */
		if (access(proc_root, R_OK | X_OK) != 0)
			return NULL;
		if (attempt == max_retries)
			return NULL;

		/* A fork/exit handoff may be in progress right at the 1s mark. */
		pthread_mutex_lock(&bg->mu);
		if (wait_delay_locked(bg, retry_ms)) {
			pthread_mutex_unlock(&bg->mu);
			return NULL;
		}
		pthread_mutex_unlock(&bg->mu);
	}
	return NULL;
}

void bg_watcher_start_with_opts(struct tracer_ctx *ctx,
				const struct bg_watcher_opts *opts)
{
	struct bg_watcher *bg;
	pthread_condattr_t cattr;
	sigset_t block_sigs, saved_sigs;
	bool condattr_init = false;
	bool procs_mu_init = false;
	bool mu_init = false;
	bool cond_init = false;
	bool sigs_blocked = false;

	if (ctx == NULL)
		return;
	bg = &ctx->bg_watcher;
	if (bg->attempted)
		return;
	bg->attempted = true;

	bg->opts = opts;
	bg->tracer_tid = (opts && opts->tracer_tid > 0) ?
			 opts->tracer_tid : (pid_t)syscall(SYS_gettid);
	if (bg->tracer_tid <= 0)
		return;

	if (pthread_mutex_init(&ctx->procs_mu, NULL) != 0)
		goto fail;
	procs_mu_init = true;

	if (pthread_mutex_init(&bg->mu, NULL) != 0)
		goto fail;
	mu_init = true;

	if (pthread_condattr_init(&cattr) != 0)
		goto fail;
	condattr_init = true;

	if (pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC) != 0)
		goto fail;

	if (pthread_cond_init(&bg->cond, &cattr) != 0)
		goto fail;
	cond_init = true;

	pthread_condattr_destroy(&cattr);
	condattr_init = false;

	bg->cancelled = false;
	ctx->procs_lock_active = true;

	/* Block asynchronous signals in the helper thread so it cannot steal
	 * signals meant for the Go runtime or the tracer thread. */
	if (sigfillset(&block_sigs) == 0) {
		sigdelset(&block_sigs, SIGSEGV);
		sigdelset(&block_sigs, SIGBUS);
		sigdelset(&block_sigs, SIGFPE);
		sigdelset(&block_sigs, SIGILL);
		if (pthread_sigmask(SIG_BLOCK, &block_sigs, &saved_sigs) == 0)
			sigs_blocked = true;
	}

	if (pthread_create(&bg->thread, NULL, bg_watcher_main, ctx) != 0) {
		if (sigs_blocked)
			(void)pthread_sigmask(SIG_SETMASK, &saved_sigs, NULL);
		goto fail;
	}
	if (sigs_blocked)
		(void)pthread_sigmask(SIG_SETMASK, &saved_sigs, NULL);

	bg->started = true;
	return;

fail:
	ctx->procs_lock_active = false;
	bg->opts = NULL;
	if (condattr_init)
		pthread_condattr_destroy(&cattr);
	if (cond_init)
		pthread_cond_destroy(&bg->cond);
	if (mu_init)
		pthread_mutex_destroy(&bg->mu);
	if (procs_mu_init)
		pthread_mutex_destroy(&ctx->procs_mu);
}

void bg_watcher_start(struct tracer_ctx *ctx)
{
	bg_watcher_start_with_opts(ctx, NULL);
}

void bg_watcher_stop(struct tracer_ctx *ctx)
{
	struct bg_watcher *bg;

	if (ctx == NULL)
		return;
	bg = &ctx->bg_watcher;
	if (!bg->started)
		return;

	pthread_mutex_lock(&bg->mu);
	bg->cancelled = true;
	pthread_cond_signal(&bg->cond);
	pthread_mutex_unlock(&bg->mu);

	(void)pthread_join(bg->thread, NULL);

	bg->started = false;
	bg->opts = NULL;
	ctx->procs_lock_active = false;
	pthread_cond_destroy(&bg->cond);
	pthread_mutex_destroy(&bg->mu);
	pthread_mutex_destroy(&ctx->procs_mu);
}
