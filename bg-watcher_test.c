/*
 * Unit and concurrency tests for bg-watcher.c and util.c proc table locking.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "tracer.h"

static int failures;

#define CHECK(cond, ...)							\
	do {									\
		if (!(cond)) {							\
			fprintf(stderr, "%s:%d: ", __FILE__, __LINE__);		\
			fprintf(stderr, __VA_ARGS__);				\
			fputc('\n', stderr);					\
			failures++;						\
		}								\
	} while (0)

static int mkdir_p(const char *path)
{
	char tmp[PATH_MAX];
	size_t len;

	if (snprintf(tmp, sizeof(tmp), "%s", path) >= (int)sizeof(tmp))
		return -1;
	len = strlen(tmp);
	if (len == 0)
		return -1;
	for (char *p = tmp + 1; *p != '\0'; p++) {
		if (*p == '/') {
			*p = '\0';
			if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
				return -1;
			*p = '/';
		}
	}
	if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
		return -1;
	return 0;
}

static int write_file_str(const char *path, const char *content)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	size_t len = strlen(content);

	if (fd < 0)
		return -1;
	while (len > 0) {
		ssize_t n = write(fd, content, len);

		if (n <= 0) {
			close(fd);
			return -1;
		}
		content += n;
		len -= (size_t)n;
	}
	return close(fd);
}

static int write_fake_status(const char *proc_root, pid_t tid,
			     const char *name, char state,
			     pid_t tgid, pid_t tracer_pid)
{
	char dir[PATH_MAX];
	char path[PATH_MAX];
	char body[512];

	if (snprintf(dir, sizeof(dir), "%s/%d", proc_root, tid) >= (int)sizeof(dir))
		return -1;
	if (mkdir_p(dir) != 0)
		return -1;
	if (snprintf(path, sizeof(path), "%s/status", dir) >= (int)sizeof(path))
		return -1;
	snprintf(body, sizeof(body),
		 "Name:\t%s\n"
		 "Umask:\t0022\n"
		 "State:\t%c (test)\n"
		 "Tgid:\t%d\n"
		 "Ngid:\t0\n"
		 "Pid:\t%d\n"
		 "PPid:\t1\n"
		 "TracerPid:\t%d\n",
		 name, state, tgid, tid, tracer_pid);
	return write_file_str(path, body);
}

static int write_fake_task_status(const char *proc_root, pid_t tgid, pid_t tid,
				  const char *name, char state, pid_t tracer_pid)
{
	char dir[PATH_MAX];
	char path[PATH_MAX];
	char body[512];

	if (snprintf(dir, sizeof(dir), "%s/%d/task/%d",
		     proc_root, tgid, tid) >= (int)sizeof(dir))
		return -1;
	if (mkdir_p(dir) != 0)
		return -1;
	if (snprintf(path, sizeof(path), "%s/status", dir) >= (int)sizeof(path))
		return -1;
	snprintf(body, sizeof(body),
		 "Name:\t%s\n"
		 "State:\t%c (test)\n"
		 "Tgid:\t%d\n"
		 "Pid:\t%d\n"
		 "TracerPid:\t%d\n",
		 name, state, tgid, tid, tracer_pid);
	return write_file_str(path, body);
}

static void sleep_ms(unsigned int ms)
{
	struct timespec ts;

	ts.tv_sec = (time_t)(ms / 1000U);
	ts.tv_nsec = (long)((ms % 1000U) * 1000000UL);
	while (nanosleep(&ts, &ts) < 0 && errno == EINTR)
		;
}

static uint64_t monotonic_ms_now(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static size_t read_all_fd(int fd, char *buf, size_t cap)
{
	size_t used = 0;

	while (used + 1 < cap) {
		ssize_t n = read(fd, buf + used, cap - 1 - used);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;
		used += (size_t)n;
	}
	buf[used] = '\0';
	return used;
}

static void drain_nonblocking(int fd)
{
	char buf[4096];
	int flags = fcntl(fd, F_GETFL);

	if (flags < 0)
		return;
	if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
		return;
	while (read(fd, buf, sizeof(buf)) > 0)
		;
	(void)fcntl(fd, F_SETFL, flags);
}

static void cleanup_tree(const char *root)
{
	char cmd[PATH_MAX + 32];

	if (root == NULL || strncmp(root, "/tmp/bg-watcher-test-", 21) != 0)
		return;
	snprintf(cmd, sizeof(cmd), "rm -rf -- '%s'", root);
	if (system(cmd) != 0)
		fprintf(stderr, "warning: cleanup failed for %s\n", root);
}

static void test_collect_dedup_sorting_and_filtering(void)
{
	char tmpl[] = "/tmp/bg-watcher-test-XXXXXX";
	char *root = mkdtemp(tmpl);
	const pid_t tracer_tid = 7777;
	const pid_t tids[] = {
		200, 102, 101, 100, 150, 151, 160, 161,
		250, 251, 260, 261, 270, 300, 310
	};
	struct bg_proc_entry *procs = NULL;
	size_t count = 0;

	CHECK(root != NULL, "mkdtemp failed");
	if (root == NULL)
		return;

	/* Multithreaded process (leader 100 + workers 101, 102) -> merged to 100. */
	CHECK(write_fake_status(root, 100, "app-main", 'S', 100, tracer_tid) == 0, "status 100");
	CHECK(write_fake_status(root, 101, "pool-1", 'S', 100, tracer_tid) == 0, "status 101");
	CHECK(write_fake_status(root, 102, "pool-2", 'R', 100, tracer_tid) == 0, "status 102");

	/* Group leader 150 exited first (Z, TracerPid 0), worker 151 still alive. */
	CHECK(write_fake_status(root, 150, "daemon-main", 'Z', 150, 0) == 0, "status 150");
	CHECK(write_fake_status(root, 151, "bg-thread", 'S', 150, tracer_tid) == 0, "status 151");
	CHECK(write_fake_task_status(root, 150, 151, "bg-thread", 'S', tracer_tid) == 0, "task 150/151");

	/* Leader 160 is an unrelated zombie (no matching task/161); fall back to worker name. */
	CHECK(write_fake_status(root, 160, "unrelated-z", 'Z', 160, 0) == 0, "status 160");
	CHECK(write_fake_status(root, 161, "worker-161", 'S', 160, tracer_tid) == 0, "status 161");

	/* Regular single-threaded live traced process. */
	CHECK(write_fake_status(root, 200, "worker-b", 'S', 200, tracer_tid) == 0, "status 200");

	/* PID reuse (TracerPid 0) and foreign tracer (TracerPid 9999) -> excluded. */
	CHECK(write_fake_status(root, 250, "reused-sshd", 'S', 250, 0) == 0, "status 250");
	CHECK(write_fake_status(root, 251, "other-traced", 'S', 251, 9999) == 0, "status 251");

	/* Dead/zombie single-threaded tasks -> excluded. */
	CHECK(write_fake_status(root, 260, "dead-z", 'Z', 260, tracer_tid) == 0, "status 260");
	CHECK(write_fake_status(root, 261, "dead-x", 'X', 261, tracer_tid) == 0, "status 261");

	/* TID 270 intentionally missing (vanished task). */

	/* Control chars, ANSI ESC, DEL, and UTF-8 C1 CSI (0xC2 0x9B) -> sanitized. */
	CHECK(write_fake_status(root, 300, "bad\x1b[31m\r\t\x7f\xc2\x9bname", 'S', 300, tracer_tid) == 0,
	      "status 300");

	/* Tracing stop ('t') is still a live traced process. */
	CHECK(write_fake_status(root, 310, "stopped-ok", 't', 310, tracer_tid) == 0, "status 310");

	/* Truncated UTF-8 from Linux 15-byte comm limit ("a五个字以上名称" -> "a五个字以\xe4\xb8"). */
	CHECK(write_fake_status(root, 320, "a\xe4\xba\x94\xe4\xb8\xaa\xe5\xad\x97\xe4\xbb\xa5\xe4\xb8",
				'S', 320, tracer_tid) == 0,
	      "status 320");

	/* Valid UTF-8 (2/3/4-byte) + invalid bytes (overlong, surrogate, stray 0xff) + C0/C1. */
	CHECK(write_fake_status(root, 330,
				"\xc3\xa9\xe4\xb8\xad\xf0\x9f\x9a\x80\xc0\xaf\xed\xa0\x80\xff\x1b\xc2\x85" "ok",
				'S', 330, tracer_tid) == 0,
	      "status 330");

	/* Long valid UTF-8 exceeding BG_WATCHER_NAME_MAX must stop on a code-point boundary. */
	{
		char long_utf8[128];
		size_t pos = 0;

		long_utf8[pos++] = 'x';
		for (int i = 0; i < 25; i++) {
			memcpy(long_utf8 + pos, "\xe4\xb8\xad", 3); /* '中' (3 bytes) */
			pos += 3;
		}
		long_utf8[pos] = '\0';
		CHECK(write_fake_status(root, 340, long_utf8, 'S', 340, tracer_tid) == 0,
		      "status 340");
	}

	const pid_t tids_all[] = {
		200, 102, 101, 100, 150, 151, 160, 161,
		250, 251, 260, 261, 270, 300, 310, 320, 330, 340
	};
	(void)tids;

	CHECK(bg_watcher_collect_processes(root, tracer_tid, tids_all,
					   sizeof(tids_all) / sizeof(tids_all[0]),
					   &procs, &count) == 0,
	      "collect failed");
	CHECK(count == 9, "got count %zu, want 9", count);
	if (count == 9 && procs != NULL) {
		CHECK(procs[0].pid == 100 && strcmp(procs[0].name, "app-main") == 0,
		      "procs[0] = %d (%s)", procs[0].pid, procs[0].name);
		CHECK(procs[1].pid == 150 && strcmp(procs[1].name, "daemon-main") == 0,
		      "procs[1] = %d (%s)", procs[1].pid, procs[1].name);
		CHECK(procs[2].pid == 160 && strcmp(procs[2].name, "worker-161") == 0,
		      "procs[2] = %d (%s)", procs[2].pid, procs[2].name);
		CHECK(procs[3].pid == 200 && strcmp(procs[3].name, "worker-b") == 0,
		      "procs[3] = %d (%s)", procs[3].pid, procs[3].name);
		CHECK(procs[4].pid == 300 && strcmp(procs[4].name, "bad?[31m????name") == 0,
		      "procs[4] = %d (%s)", procs[4].pid, procs[4].name);
		CHECK(procs[5].pid == 310 && strcmp(procs[5].name, "stopped-ok") == 0,
		      "procs[5] = %d (%s)", procs[5].pid, procs[5].name);
		CHECK(procs[6].pid == 320 &&
		      strcmp(procs[6].name, "a\xe4\xba\x94\xe4\xb8\xaa\xe5\xad\x97\xe4\xbb\xa5?") == 0,
		      "procs[6] = %d (%s)", procs[6].pid, procs[6].name);
		/* 0xc0, 0xaf -> ??, 0xed,0xa0,0x80 -> ???, 0xff -> ?, 0x1b -> ?, 0xc2 0x85 -> ? */
		CHECK(procs[7].pid == 330 &&
		      strcmp(procs[7].name, "\xc3\xa9\xe4\xb8\xad\xf0\x9f\x9a\x80????????ok") == 0,
		      "procs[7] = %d (%s)", procs[7].pid, procs[7].name);
		/* 1 + 20 * 3 = 61 bytes (< 64); 21st 3-byte char would need 64+1 bytes so stops cleanly. */
		CHECK(procs[8].pid == 340 && strlen(procs[8].name) == 61 &&
		      procs[8].name[0] == 'x' &&
		      memcmp(procs[8].name + 58, "\xe4\xb8\xad", 3) == 0,
		      "procs[8] = %d len=%zu", procs[8].pid, strlen(procs[8].name));
	}
	free(procs);
	cleanup_tree(root);
}

static void test_format_limit_and_singular_plural(void)
{
	struct bg_proc_entry one = {.pid = 42, .name = "sleep"};
	struct bg_proc_entry many[12];
	char buf[2048];
	size_t len;

	len = bg_watcher_format_warning(buf, sizeof(buf), &one, 1);
	CHECK(len > 0, "format 1 failed");
	CHECK(strstr(buf, "waiting for 1 traced process\n") != NULL, "missing singular header: %s", buf);
	CHECK(strstr(buf, "graftcp:   PID 42 (sleep)\n") != NULL, "missing PID line: %s", buf);
	CHECK(strstr(buf, "... and") == NULL, "unexpected overflow line: %s", buf);
	CHECK(strstr(buf, "proxying remains active") != NULL, "missing proxy footer: %s", buf);

	memset(many, 0, sizeof(many));
	for (int i = 0; i < 12; i++) {
		many[i].pid = 1000 + i;
		snprintf(many[i].name, sizeof(many[i].name), "job-%d", i);
	}
	len = bg_watcher_format_warning(buf, sizeof(buf), many, 12);
	CHECK(len > 0, "format 12 failed");
	CHECK(strstr(buf, "waiting for 12 traced processes\n") != NULL, "missing plural header: %s", buf);
	CHECK(strstr(buf, "PID 1000 (job-0)\n") != NULL, "missing first entry");
	CHECK(strstr(buf, "PID 1009 (job-9)\n") != NULL, "missing 10th entry");
	CHECK(strstr(buf, "PID 1010 (job-10)") == NULL, "11th entry should be truncated");
	CHECK(strstr(buf, "graftcp:   ... and 2 more\n") != NULL, "missing overflow line: %s", buf);
}

static void test_watcher_cancel_before_delay(void)
{
	char tmpl[] = "/tmp/bg-watcher-test-XXXXXX";
	char *root = mkdtemp(tmpl);
	struct tracer_ctx ctx = {0};
	int pipefd[2];
	char out[256];
	uint64_t t0, elapsed;

	CHECK(root != NULL && pipe(pipefd) == 0, "setup failed");
	if (root == NULL)
		return;
	CHECK(write_fake_status(root, 500, "short-job", 'S', 500, 8888) == 0, "status 500");
	CHECK(alloc_proc_info(&ctx, 500) != NULL, "alloc 500");

	struct bg_watcher_opts opts = {
		.tracer_tid = 8888,
		.delay_ms = 500,
		.proc_root = root,
		.output_fd = pipefd[1],
	};

	t0 = monotonic_ms_now();
	bg_watcher_start_with_opts(&ctx, &opts);
	sleep_ms(20);
	bg_watcher_stop(&ctx);
	elapsed = monotonic_ms_now() - t0;

	close(pipefd[1]);
	CHECK(read_all_fd(pipefd[0], out, sizeof(out)) == 0,
	      "cancelled watcher should stay silent, got: %s", out);
	close(pipefd[0]);
	CHECK(elapsed < 300, "cancel took too long: %llu ms", (unsigned long long)elapsed);

	free_all_proc_info(&ctx);
	cleanup_tree(root);
}

static void test_watcher_pid_replacement_and_handoff_retry(void)
{
	char tmpl[] = "/tmp/bg-watcher-test-XXXXXX";
	char *root = mkdtemp(tmpl);
	struct tracer_ctx ctx = {0};
	struct proc_info *old_p;
	int pipefd[2];
	char out[2048];
	size_t n;

	CHECK(root != NULL && pipe(pipefd) == 0, "setup failed");
	if (root == NULL)
		return;

	/* Initial task 400 is zombie at expiry, simulating fork/exit handoff. */
	CHECK(write_fake_status(root, 400, "old-shell", 'Z', 400, 9999) == 0, "status 400");
	CHECK(write_fake_status(root, 401, "handoff-ok", 'S', 401, 9999) == 0, "status 401");

	old_p = alloc_proc_info(&ctx, 400);
	CHECK(old_p != NULL, "alloc 400");

	struct bg_watcher_opts opts = {
		.tracer_tid = 9999,
		.delay_ms = 60,
		.retry_ms = 30,
		.max_retries = 8,
		.proc_root = root,
		.output_fd = pipefd[1],
	};

	bg_watcher_start_with_opts(&ctx, &opts);
	/* Let the initial 60ms wait expire while only zombie 400 exists, then swap to 401. */
	sleep_ms(85);
	free_proc_info(&ctx, old_p);
	CHECK(alloc_proc_info(&ctx, 401) != NULL, "alloc 401");
	sleep_ms(120);
	bg_watcher_stop(&ctx);

	close(pipefd[1]);
	n = read_all_fd(pipefd[0], out, sizeof(out));
	close(pipefd[0]);

	CHECK(n > 0, "expected warning after handoff");
	CHECK(strstr(out, "PID 401 (handoff-ok)") != NULL, "missing replaced PID 401: %s", out);
	CHECK(strstr(out, "PID 400") == NULL, "stale PID 400 leaked: %s", out);
	{
		char *first = strstr(out, "graftcp: warning:");
		CHECK(first != NULL && strstr(first + 1, "graftcp: warning:") == NULL,
		      "warning emitted more than once: %s", out);
	}

	free_all_proc_info(&ctx);
	cleanup_tree(root);
}

static void test_watcher_missing_proc_degrades_silently(void)
{
	struct tracer_ctx ctx = {0};
	int pipefd[2];
	char out[128];

	CHECK(pipe(pipefd) == 0, "pipe failed");
	CHECK(alloc_proc_info(&ctx, 1234) != NULL, "alloc 1234");

	struct bg_watcher_opts opts = {
		.tracer_tid = 4321,
		.delay_ms = 20,
		.retry_ms = 20,
		.max_retries = 3,
		.proc_root = "/tmp/bg-watcher-nonexistent-proc-root",
		.output_fd = pipefd[1],
	};

	bg_watcher_start_with_opts(&ctx, &opts);
	sleep_ms(80);
	bg_watcher_stop(&ctx);

	close(pipefd[1]);
	CHECK(read_all_fd(pipefd[0], out, sizeof(out)) == 0,
	      "missing proc_root should stay silent, got: %s", out);
	close(pipefd[0]);
	free_all_proc_info(&ctx);
}

static void test_nonblocking_pipe_socket_file_and_pty(void)
{
	char tmpl[] = "/tmp/bg-watcher-test-XXXXXX";
	char *root = mkdtemp(tmpl);

	CHECK(root != NULL, "mkdtemp failed");
	if (root == NULL)
		return;
	CHECK(write_fake_status(root, 800, "nb-job", 'S', 800, 6666) == 0, "status 800");

	/* 1. Full pipe drops without blocking and leaves shared fd blocking. */
	{
		int pipefd[2];
		int pipe_sz;
		char filler[4096];
		struct tracer_ctx ctx = {0};
		uint64_t t0, elapsed;
		int fl;

		CHECK(pipe(pipefd) == 0, "pipe failed");
		pipe_sz = fcntl(pipefd[1], F_GETPIPE_SZ);
		CHECK(pipe_sz > 0, "F_GETPIPE_SZ failed");
		memset(filler, 'A', sizeof(filler));

		fl = fcntl(pipefd[1], F_GETFL);
		CHECK(fl >= 0 && fcntl(pipefd[1], F_SETFL, fl | O_NONBLOCK) == 0, "set nonblock");
		while (write(pipefd[1], filler, sizeof(filler)) > 0)
			;
		CHECK(errno == EAGAIN || errno == EWOULDBLOCK, "fill pipe errno %d", errno);
		CHECK(fcntl(pipefd[1], F_SETFL, fl) == 0, "restore blocking");
		CHECK((fcntl(pipefd[1], F_GETFL) & O_NONBLOCK) == 0, "pipe write fd should be blocking");

		CHECK(alloc_proc_info(&ctx, 800) != NULL, "alloc 800");
		struct bg_watcher_opts opts = {
			.tracer_tid = 6666,
			.delay_ms = 15,
			.proc_root = root,
			.output_fd = pipefd[1],
		};
		bg_watcher_start_with_opts(&ctx, &opts);
		sleep_ms(60);
		t0 = monotonic_ms_now();
		bg_watcher_stop(&ctx);
		elapsed = monotonic_ms_now() - t0;
		CHECK(elapsed < 200, "stop blocked on full pipe: %llu ms", (unsigned long long)elapsed);
		CHECK((fcntl(pipefd[1], F_GETFL) & O_NONBLOCK) == 0,
		      "watcher mutated O_NONBLOCK on shared pipe fd");
		free_all_proc_info(&ctx);

		/* After draining, normal pipe receives the warning and stays blocking. */
		drain_nonblocking(pipefd[0]);
		memset(&ctx, 0, sizeof(ctx));
		CHECK(alloc_proc_info(&ctx, 800) != NULL, "alloc 800 normal");
		bg_watcher_start_with_opts(&ctx, &opts);
		sleep_ms(60);
		bg_watcher_stop(&ctx);
		CHECK((fcntl(pipefd[1], F_GETFL) & O_NONBLOCK) == 0,
		      "normal pipe write mutated O_NONBLOCK");
		close(pipefd[1]);
		{
			char out[2048];
			read_all_fd(pipefd[0], out, sizeof(out));
			CHECK(strstr(out, "PID 800 (nb-job)") != NULL,
			      "normal pipe missing warning: %s", out);
		}
		close(pipefd[0]);
		free_all_proc_info(&ctx);
	}

	/* 2. Full AF_UNIX socketpair drops via MSG_DONTWAIT, normal socket delivers. */
	{
		int sv[2];
		char filler[16384];
		struct tracer_ctx ctx = {0};
		uint64_t t0, elapsed;

		CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair failed");
		memset(filler, 'S', sizeof(filler));
		while (send(sv[1], filler, sizeof(filler), MSG_DONTWAIT | MSG_NOSIGNAL) > 0)
			;
		CHECK(errno == EAGAIN || errno == EWOULDBLOCK, "fill socket errno %d", errno);
		CHECK((fcntl(sv[1], F_GETFL) & O_NONBLOCK) == 0, "socket should stay blocking");

		CHECK(alloc_proc_info(&ctx, 800) != NULL, "alloc 800 sock");
		struct bg_watcher_opts opts = {
			.tracer_tid = 6666,
			.delay_ms = 15,
			.proc_root = root,
			.output_fd = sv[1],
		};
		bg_watcher_start_with_opts(&ctx, &opts);
		sleep_ms(60);
		t0 = monotonic_ms_now();
		bg_watcher_stop(&ctx);
		elapsed = monotonic_ms_now() - t0;
		CHECK(elapsed < 200, "stop blocked on full socket: %llu ms", (unsigned long long)elapsed);
		CHECK((fcntl(sv[1], F_GETFL) & O_NONBLOCK) == 0,
		      "watcher mutated O_NONBLOCK on socket");
		free_all_proc_info(&ctx);

		drain_nonblocking(sv[0]);
		memset(&ctx, 0, sizeof(ctx));
		CHECK(alloc_proc_info(&ctx, 800) != NULL, "alloc 800 sock normal");
		bg_watcher_start_with_opts(&ctx, &opts);
		sleep_ms(60);
		bg_watcher_stop(&ctx);
		shutdown(sv[1], SHUT_WR);
		{
			char out[2048];
			read_all_fd(sv[0], out, sizeof(out));
			CHECK(strstr(out, "PID 800 (nb-job)") != NULL,
			      "normal socket missing warning: %s", out);
		}
		close(sv[0]);
		close(sv[1]);
		free_all_proc_info(&ctx);
	}

	/* 3. Regular file preserves shared offset and never overwrites offset 0. */
	{
		char log_path[PATH_MAX];
		const char *prefix = "existing-log-line\n";
		int fd;
		struct tracer_ctx ctx = {0};
		char out[2048];

		snprintf(log_path, sizeof(log_path), "%s/stderr.log", root);
		fd = open(log_path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		CHECK(fd >= 0, "open regular log failed");
		if (fd >= 0) {
			CHECK(write(fd, prefix, strlen(prefix)) == (ssize_t)strlen(prefix),
			      "write prefix failed");
			CHECK(alloc_proc_info(&ctx, 800) != NULL, "alloc 800 reg");
			struct bg_watcher_opts opts = {
				.tracer_tid = 6666,
				.delay_ms = 15,
				.proc_root = root,
				.output_fd = fd,
			};
			bg_watcher_start_with_opts(&ctx, &opts);
			sleep_ms(60);
			bg_watcher_stop(&ctx);
			CHECK(lseek(fd, 0, SEEK_SET) == 0, "lseek failed");
			read_all_fd(fd, out, sizeof(out));
			CHECK(strncmp(out, prefix, strlen(prefix)) == 0,
			      "regular file prefix overwritten: %s", out);
			CHECK(strstr(out + strlen(prefix), "PID 800 (nb-job)") != NULL,
			      "regular file missing appended warning: %s", out);
			close(fd);
			free_all_proc_info(&ctx);
		}
	}

	/* 4. PTY slave: normal write works, full PTY drops without blocking, flags intact. */
	{
		int master_fd = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);

		if (master_fd >= 0) {
			char slave_name[128];

			if (grantpt(master_fd) == 0 && unlockpt(master_fd) == 0 &&
			    ptsname_r(master_fd, slave_name, sizeof(slave_name)) == 0) {
				int slave_fd = open(slave_name, O_WRONLY | O_NOCTTY | O_CLOEXEC);

				if (slave_fd >= 0) {
					struct tracer_ctx ctx = {0};
					struct bg_watcher_opts opts = {
						.tracer_tid = 6666,
						.delay_ms = 15,
						.proc_root = root,
						.output_fd = slave_fd,
					};

					CHECK(alloc_proc_info(&ctx, 800) != NULL, "alloc 800 pty");
					bg_watcher_start_with_opts(&ctx, &opts);
					sleep_ms(60);
					bg_watcher_stop(&ctx);
					CHECK((fcntl(slave_fd, F_GETFL) & O_NONBLOCK) == 0,
					      "PTY write mutated O_NONBLOCK");
					{
						char pbuf[2048];
						int mfl = fcntl(master_fd, F_GETFL);
						size_t used = 0;

						if (mfl >= 0)
							(void)fcntl(master_fd, F_SETFL, mfl | O_NONBLOCK);
						while (used + 1 < sizeof(pbuf)) {
							ssize_t rn = read(master_fd, pbuf + used,
									  sizeof(pbuf) - 1 - used);
							if (rn <= 0)
								break;
							used += (size_t)rn;
						}
						pbuf[used] = '\0';
						CHECK(strstr(pbuf, "PID 800 (nb-job)") != NULL,
						      "PTY missing warning: %s", pbuf);
					}
					free_all_proc_info(&ctx);

					/* Fill PTY buffer so blocking write would hang. */
					int nb_fill = open(slave_name,
							   O_WRONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
					if (nb_fill >= 0) {
						char filler[4096];
						uint64_t t0, elapsed;

						memset(filler, 'P', sizeof(filler));
						while (write(nb_fill, filler, sizeof(filler)) > 0)
							;
						close(nb_fill);

						memset(&ctx, 0, sizeof(ctx));
						CHECK(alloc_proc_info(&ctx, 800) != NULL, "alloc 800 pty full");
						bg_watcher_start_with_opts(&ctx, &opts);
						sleep_ms(60);
						t0 = monotonic_ms_now();
						bg_watcher_stop(&ctx);
						elapsed = monotonic_ms_now() - t0;
						CHECK(elapsed < 200, "stop blocked on full PTY: %llu ms",
						      (unsigned long long)elapsed);
						CHECK((fcntl(slave_fd, F_GETFL) & O_NONBLOCK) == 0,
						      "full PTY mutated O_NONBLOCK");
						free_all_proc_info(&ctx);
					}
					close(slave_fd);
				}
			}
			close(master_fd);
		}
	}

	/* 5. Read-only pipe end, O_PATH fd, and non-TTY char device must not receive writes. */
	{
		int pipefd[2];
		struct tracer_ctx ctx = {0};
		char out[256];

		CHECK(pipe(pipefd) == 0, "ro pipe failed");
		CHECK(alloc_proc_info(&ctx, 800) != NULL, "alloc 800 ro pipe");
		struct bg_watcher_opts opts = {
			.tracer_tid = 6666,
			.delay_ms = 15,
			.proc_root = root,
			.output_fd = pipefd[0], /* read-only end! */
		};
		bg_watcher_start_with_opts(&ctx, &opts);
		sleep_ms(60);
		bg_watcher_stop(&ctx);
		close(pipefd[1]);
		CHECK(read_all_fd(pipefd[0], out, sizeof(out)) == 0,
		      "read-only pipe end received injected data: %s", out);
		close(pipefd[0]);
		free_all_proc_info(&ctx);
	}
	/* 6. Already-O_NONBLOCK pipe still delivers via private re-open. */
	{
		int pipefd[2];
		int fl;
		struct tracer_ctx ctx = {0};
		char out[2048];

		CHECK(pipe(pipefd) == 0, "nb pipe failed");
		fl = fcntl(pipefd[1], F_GETFL);
		CHECK(fl >= 0 && fcntl(pipefd[1], F_SETFL, fl | O_NONBLOCK) == 0, "set O_NONBLOCK");
		CHECK(alloc_proc_info(&ctx, 800) != NULL, "alloc 800 nb pipe");
		struct bg_watcher_opts opts = {
			.tracer_tid = 6666,
			.delay_ms = 15,
			.proc_root = root,
			.output_fd = pipefd[1],
		};
		bg_watcher_start_with_opts(&ctx, &opts);
		sleep_ms(60);
		bg_watcher_stop(&ctx);
		CHECK((fcntl(pipefd[1], F_GETFL) & O_NONBLOCK) != 0,
		      "already-nonblocking pipe lost O_NONBLOCK");
		close(pipefd[1]);
		read_all_fd(pipefd[0], out, sizeof(out));
		CHECK(strstr(out, "PID 800 (nb-job)") != NULL,
		      "nonblocking pipe missing warning: %s", out);
		close(pipefd[0]);
		free_all_proc_info(&ctx);
	}
#ifdef O_PATH
	{
		char opath_file[PATH_MAX];
		int fd, pfd;
		struct stat st;
		struct tracer_ctx ctx = {0};

		snprintf(opath_file, sizeof(opath_file), "%s/opath.log", root);
		fd = open(opath_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		CHECK(fd >= 0, "create opath file");
		if (fd >= 0)
			close(fd);
		pfd = open(opath_file, O_PATH | O_CLOEXEC);
		CHECK(pfd >= 0, "open O_PATH");
		if (pfd >= 0) {
			CHECK(alloc_proc_info(&ctx, 800) != NULL, "alloc 800 opath");
			struct bg_watcher_opts opts = {
				.tracer_tid = 6666,
				.delay_ms = 15,
				.proc_root = root,
				.output_fd = pfd,
			};
			bg_watcher_start_with_opts(&ctx, &opts);
			sleep_ms(60);
			bg_watcher_stop(&ctx);
			close(pfd);
			free_all_proc_info(&ctx);
			CHECK(stat(opath_file, &st) == 0 && st.st_size == 0,
			      "O_PATH file unexpectedly modified (size=%lld)",
			      (long long)st.st_size);
		}
	}
#endif
	{
		int null_fd = open("/dev/null", O_WRONLY | O_CLOEXEC);

		if (null_fd >= 0) {
			struct tracer_ctx ctx = {0};
			struct bg_watcher_opts opts = {
				.tracer_tid = 6666,
				.delay_ms = 15,
				.proc_root = root,
				.output_fd = null_fd,
			};

			CHECK(alloc_proc_info(&ctx, 800) != NULL, "alloc 800 devnull");
			bg_watcher_start_with_opts(&ctx, &opts);
			sleep_ms(60);
			bg_watcher_stop(&ctx);
			close(null_fd);
			free_all_proc_info(&ctx);
		}
	}

	cleanup_tree(root);
}

static void test_watcher_concurrent_procs_mutations(void)
{
	char tmpl[] = "/tmp/bg-watcher-test-XXXXXX";
	char *root = mkdtemp(tmpl);
	struct tracer_ctx ctx = {0};
	int pipefd[2];
	char out[2048];
	struct proc_info *slots[32] = {0};

	CHECK(root != NULL && pipe(pipefd) == 0, "setup failed");
	if (root == NULL)
		return;

	CHECK(write_fake_status(root, 6000, "live-survivor", 'S', 6000, 5555) == 0,
	      "status 6000");

	struct bg_watcher_opts opts = {
		.tracer_tid = 5555,
		.delay_ms = 5,
		.retry_ms = 2,
		.max_retries = 40,
		.proc_root = root,
		.output_fd = pipefd[1],
	};

	bg_watcher_start_with_opts(&ctx, &opts);

	/* Hammer add/find/del concurrently while the watcher repeatedly snapshots ctx->procs. */
	for (int iter = 0; iter < 4000; iter++) {
		int idx = iter & 31;
		pid_t pid = 7000 + (iter % 128);

		if (slots[idx] != NULL) {
			CHECK(find_proc_info(&ctx, slots[idx]->pid) == slots[idx],
			      "find existing failed");
			free_proc_info(&ctx, slots[idx]);
			slots[idx] = NULL;
		}
		if (find_proc_info(&ctx, pid) == NULL) {
			slots[idx] = alloc_proc_info(&ctx, pid);
			CHECK(slots[idx] != NULL, "alloc failed");
			if (slots[idx] != NULL) {
				/* Exercise both hot-cache hit and miss paths lock-free. */
				CHECK(find_proc_info(&ctx, pid) == slots[idx], "hot find failed");
				CHECK(find_proc_info(&ctx, 999999) == NULL, "miss find failed");
			}
		}
		if (iter == 2000)
			CHECK(alloc_proc_info(&ctx, 6000) != NULL, "alloc 6000");
		if ((iter & 255) == 0)
			sleep_ms(1);
	}

	sleep_ms(40);
	bg_watcher_stop(&ctx);

	close(pipefd[1]);
	read_all_fd(pipefd[0], out, sizeof(out));
	close(pipefd[0]);
	CHECK(strstr(out, "PID 6000 (live-survivor)") != NULL,
	      "expected live-survivor warning during concurrent mutations, got: %s", out);

	free_all_proc_info(&ctx);

	/* Second round: race stop tightly against expiry to verify cancel safety. */
	for (int round = 0; round < 20; round++) {
		struct tracer_ctx race_ctx = {0};
		int rpipe[2];
		char rbuf[512];

		CHECK(pipe(rpipe) == 0, "race pipe");
		CHECK(alloc_proc_info(&race_ctx, 6000) != NULL, "race alloc");
		struct bg_watcher_opts race_opts = {
			.tracer_tid = 5555,
			.delay_ms = 2,
			.retry_ms = 2,
			.max_retries = 2,
			.proc_root = root,
			.output_fd = rpipe[1],
		};

		bg_watcher_start_with_opts(&race_ctx, &race_opts);
		sleep_ms((unsigned int)(round % 4));
		bg_watcher_stop(&race_ctx);
		close(rpipe[1]);
		(void)read_all_fd(rpipe[0], rbuf, sizeof(rbuf));
		close(rpipe[0]);
		free_all_proc_info(&race_ctx);
	}

	cleanup_tree(root);
}

static void test_watcher_idempotent_and_sigmask(void)
{
	struct tracer_ctx ctx = {0};
	sigset_t before, after;
	int pipefd[2];

	CHECK(pipe(pipefd) == 0, "pipe failed");
	/* Stop before start must be a safe no-op. */
	bg_watcher_stop(&ctx);

	CHECK(pthread_sigmask(SIG_SETMASK, NULL, &before) == 0, "get sigmask before");
	struct bg_watcher_opts opts = {
		.tracer_tid = 12345,
		.delay_ms = 500,
		.proc_root = "/tmp/bg-watcher-nonexistent-proc-root",
		.output_fd = pipefd[1],
	};

	bg_watcher_start_with_opts(&ctx, &opts);
	/* Second start must be a no-op while already attempted. */
	bg_watcher_start_with_opts(&ctx, &opts);
	CHECK(pthread_sigmask(SIG_SETMASK, NULL, &after) == 0, "get sigmask after");
	CHECK(sigismember(&before, SIGINT) == sigismember(&after, SIGINT) &&
	      sigismember(&before, SIGTERM) == sigismember(&after, SIGTERM) &&
	      sigismember(&before, SIGCHLD) == sigismember(&after, SIGCHLD),
	      "caller signal mask changed across bg_watcher_start");

	bg_watcher_stop(&ctx);
	/* Second stop must be a safe no-op. */
	bg_watcher_stop(&ctx);
	close(pipefd[0]);
	close(pipefd[1]);
}

struct slow_emit_ctx {
	pthread_mutex_t mu;
	pthread_cond_t cond;
	bool entered;
	bool release;
	bool done;
	int seen_fd;
	ssize_t written;
};

static void slow_emit_hook(int fd, const char *buf, size_t len, void *arg)
{
	struct slow_emit_ctx *sc = arg;

	pthread_mutex_lock(&sc->mu);
	sc->seen_fd = fd;
	sc->entered = true;
	pthread_cond_broadcast(&sc->cond);
	while (!sc->release)
		pthread_cond_wait(&sc->cond, &sc->mu);
	pthread_mutex_unlock(&sc->mu);

	sc->written = write(fd, buf, len);

	pthread_mutex_lock(&sc->mu);
	sc->done = true;
	pthread_cond_broadcast(&sc->cond);
	pthread_mutex_unlock(&sc->mu);
}

static void test_slow_io_detaches_without_uaf_or_cross_write(void)
{
	char tmpl[] = "/tmp/bg-watcher-test-XXXXXX";
	char *root = mkdtemp(tmpl);
	char log_path[PATH_MAX];
	char canary_path[PATH_MAX];
	const char *prefix = "before-slow-write\n";
	struct tracer_ctx *ctx;
	struct slow_emit_ctx sc;
	int orig_fd, canary_fd;
	uint64_t t0, elapsed;
	struct stat st;

	CHECK(root != NULL, "mkdtemp failed");
	if (root == NULL)
		return;
	CHECK(write_fake_status(root, 900, "slow-fuse-job", 'S', 900, 4444) == 0,
	      "status 900");

	snprintf(log_path, sizeof(log_path), "%s/slow.log", root);
	snprintf(canary_path, sizeof(canary_path), "%s/canary.log", root);

	orig_fd = open(log_path, O_RDWR | O_CREAT | O_TRUNC | O_APPEND | O_CLOEXEC, 0600);
	CHECK(orig_fd >= 0, "open slow.log");
	if (orig_fd < 0) {
		cleanup_tree(root);
		return;
	}
	CHECK(write(orig_fd, prefix, strlen(prefix)) == (ssize_t)strlen(prefix),
	      "write prefix");

	memset(&sc, 0, sizeof(sc));
	sc.seen_fd = -1;
	pthread_mutex_init(&sc.mu, NULL);
	pthread_cond_init(&sc.cond, NULL);

	/* Heap-allocate ctx so ASan catches any UAF after bg_watcher_stop frees it. */
	ctx = calloc(1, sizeof(*ctx));
	CHECK(ctx != NULL, "calloc ctx");
	CHECK(alloc_proc_info(ctx, 900) != NULL, "alloc 900");

	struct bg_watcher_opts opts = {
		.tracer_tid = 4444,
		.delay_ms = 10,
		.stop_wait_ms = 20,
		.proc_root = root,
		.output_fd = orig_fd,
		.emit_fn = slow_emit_hook,
		.emit_arg = &sc,
	};

	bg_watcher_start_with_opts(ctx, &opts);

	/* Wait until the helper thread is blocked inside slow I/O. */
	pthread_mutex_lock(&sc.mu);
	while (!sc.entered)
		pthread_cond_wait(&sc.cond, &sc.mu);
	pthread_mutex_unlock(&sc.mu);

	/* Stop must return promptly without waiting for the blocked emit hook. */
	t0 = monotonic_ms_now();
	bg_watcher_stop(ctx);
	elapsed = monotonic_ms_now() - t0;
	CHECK(elapsed < 150, "bg_watcher_stop stalled on slow I/O: %llu ms",
	      (unsigned long long)elapsed);

	/* Destroy and free ctx immediately while slow I/O is still blocked. */
	free_all_proc_info(ctx);
	memset(ctx, 0xa5, sizeof(*ctx));
	free(ctx);

	/* Close orig_fd and open a canary file that reuses orig_fd's fd number. */
	close(orig_fd);
	canary_fd = open(canary_path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	CHECK(canary_fd >= 0, "open canary.log");

	/* Now let the blocked I/O finish writing through its private dup_fd. */
	pthread_mutex_lock(&sc.mu);
	sc.release = true;
	pthread_cond_broadcast(&sc.cond);
	while (!sc.done)
		pthread_cond_wait(&sc.cond, &sc.mu);
	pthread_mutex_unlock(&sc.mu);

	/* Give the detached thread a moment to close dup_fd and unref state before LSan exits. */
	sleep_ms(30);

	CHECK(sc.seen_fd >= 0 && sc.seen_fd != orig_fd,
	      "helper did not use private dup_fd (seen=%d orig=%d)", sc.seen_fd, orig_fd);
	CHECK(sc.written > 0, "slow emit write failed: %zd", sc.written);

	if (canary_fd >= 0) {
		CHECK(fstat(canary_fd, &st) == 0 && st.st_size == 0,
		      "canary file received cross-written bytes (size=%lld)",
		      (long long)st.st_size);
		close(canary_fd);
	}

	{
		int verify_fd = open(log_path, O_RDONLY | O_CLOEXEC);
		char buf[2048];

		CHECK(verify_fd >= 0, "reopen slow.log");
		if (verify_fd >= 0) {
			read_all_fd(verify_fd, buf, sizeof(buf));
			close(verify_fd);
			CHECK(strncmp(buf, prefix, strlen(prefix)) == 0,
			      "slow.log prefix lost: %s", buf);
			CHECK(strstr(buf + strlen(prefix), "PID 900 (slow-fuse-job)") != NULL,
			      "slow.log missing warning: %s", buf);
		}
	}

	pthread_cond_destroy(&sc.cond);
	pthread_mutex_destroy(&sc.mu);
	CHECK(bg_watcher_is_local_fstype("ext4"), "ext4 should be local");
	CHECK(bg_watcher_is_local_fstype("tmpfs"), "tmpfs should be local");
	CHECK(bg_watcher_is_local_fstype("overlay"), "overlay should be local");
	CHECK(bg_watcher_is_local_fstype("devpts"), "devpts should be local");
	CHECK(!bg_watcher_is_local_fstype("fuse"), "fuse should be skipped");
	CHECK(!bg_watcher_is_local_fstype("fuse.slowfs"), "fuse subtype should be skipped");
	CHECK(!bg_watcher_is_local_fstype("fuseblk"), "fuseblk should be skipped");
	CHECK(!bg_watcher_is_local_fstype("nfs"), "nfs should be skipped");
	CHECK(!bg_watcher_is_local_fstype("nfs4"), "nfs4 should be skipped");
	CHECK(!bg_watcher_is_local_fstype("cifs"), "cifs should be skipped");
	CHECK(!bg_watcher_is_local_fstype("9p"), "9p should be skipped");
	CHECK(!bg_watcher_is_local_fstype(""), "empty fstype should be skipped");
	CHECK(!bg_watcher_is_local_fstype(NULL), "NULL fstype should be skipped");

	cleanup_tree(root);
}

int main(void)
{
	/* Outer timeout guard so make test fails fast on any blocking regression. */
	alarm(15);

	test_collect_dedup_sorting_and_filtering();
	test_format_limit_and_singular_plural();
	test_watcher_cancel_before_delay();
	test_watcher_pid_replacement_and_handoff_retry();
	test_watcher_missing_proc_degrades_silently();
	test_nonblocking_pipe_socket_file_and_pty();
	test_slow_io_detaches_without_uaf_or_cross_write();
	test_watcher_concurrent_procs_mutations();
	test_watcher_idempotent_and_sigmask();

	if (failures != 0) {
		fprintf(stderr, "bg-watcher_test: %d failure(s)\n", failures);
		return 1;
	}
	printf("bg-watcher tests passed\n");
	return 0;
}
