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

static size_t read_all_pipe(int fd, char *buf, size_t cap)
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

	CHECK(bg_watcher_collect_processes(root, tracer_tid, tids,
					   sizeof(tids) / sizeof(tids[0]),
					   &procs, &count) == 0,
	      "collect failed");
	CHECK(count == 6, "got count %zu, want 6", count);
	if (count == 6 && procs != NULL) {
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

	ctx.bg_watcher.tracer_tid = 8888;
	ctx.bg_watcher.delay_ms = 500;
	ctx.bg_watcher.proc_root = root;
	ctx.bg_watcher.custom_output_fd = true;
	ctx.bg_watcher.output_fd = pipefd[1];

	t0 = monotonic_ms_now();
	bg_watcher_start(&ctx);
	sleep_ms(20);
	bg_watcher_stop(&ctx);
	elapsed = monotonic_ms_now() - t0;

	close(pipefd[1]);
	CHECK(read_all_pipe(pipefd[0], out, sizeof(out)) == 0,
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

	ctx.bg_watcher.tracer_tid = 9999;
	ctx.bg_watcher.delay_ms = 60;
	ctx.bg_watcher.retry_ms = 30;
	ctx.bg_watcher.max_retries = 8;
	ctx.bg_watcher.proc_root = root;
	ctx.bg_watcher.custom_output_fd = true;
	ctx.bg_watcher.output_fd = pipefd[1];

	bg_watcher_start(&ctx);
	/* Let the initial 60ms wait expire while only zombie 400 exists, then swap to 401. */
	sleep_ms(85);
	free_proc_info(&ctx, old_p);
	CHECK(alloc_proc_info(&ctx, 401) != NULL, "alloc 401");
	sleep_ms(120);
	bg_watcher_stop(&ctx);

	close(pipefd[1]);
	n = read_all_pipe(pipefd[0], out, sizeof(out));
	close(pipefd[0]);

	CHECK(n > 0, "expected warning after handoff");
	CHECK(strstr(out, "PID 401 (handoff-ok)") != NULL, "missing replaced PID 401: %s", out);
	CHECK(strstr(out, "PID 400") == NULL, "stale PID 400 leaked: %s", out);
	/* Verify warning is emitted only once. */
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

	ctx.bg_watcher.tracer_tid = 4321;
	ctx.bg_watcher.delay_ms = 20;
	ctx.bg_watcher.retry_ms = 20;
	ctx.bg_watcher.max_retries = 3;
	ctx.bg_watcher.proc_root = "/tmp/bg-watcher-nonexistent-proc-root";
	ctx.bg_watcher.custom_output_fd = true;
	ctx.bg_watcher.output_fd = pipefd[1];

	bg_watcher_start(&ctx);
	sleep_ms(80);
	bg_watcher_stop(&ctx);

	close(pipefd[1]);
	CHECK(read_all_pipe(pipefd[0], out, sizeof(out)) == 0,
	      "missing proc_root should stay silent, got: %s", out);
	close(pipefd[0]);
	free_all_proc_info(&ctx);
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

	ctx.bg_watcher.tracer_tid = 5555;
	ctx.bg_watcher.delay_ms = 5;
	ctx.bg_watcher.retry_ms = 2;
	ctx.bg_watcher.max_retries = 40;
	ctx.bg_watcher.proc_root = root;
	ctx.bg_watcher.custom_output_fd = true;
	ctx.bg_watcher.output_fd = pipefd[1];

	bg_watcher_start(&ctx);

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
	read_all_pipe(pipefd[0], out, sizeof(out));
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
		race_ctx.bg_watcher.tracer_tid = 5555;
		race_ctx.bg_watcher.delay_ms = 2;
		race_ctx.bg_watcher.retry_ms = 2;
		race_ctx.bg_watcher.max_retries = 2;
		race_ctx.bg_watcher.proc_root = root;
		race_ctx.bg_watcher.custom_output_fd = true;
		race_ctx.bg_watcher.output_fd = rpipe[1];

		bg_watcher_start(&race_ctx);
		sleep_ms((unsigned int)(round % 4));
		bg_watcher_stop(&race_ctx);
		close(rpipe[1]);
		(void)read_all_pipe(rpipe[0], rbuf, sizeof(rbuf));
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
	ctx.bg_watcher.tracer_tid = 12345;
	ctx.bg_watcher.delay_ms = 500;
	ctx.bg_watcher.proc_root = "/tmp/bg-watcher-nonexistent-proc-root";
	ctx.bg_watcher.custom_output_fd = true;
	ctx.bg_watcher.output_fd = pipefd[1];

	bg_watcher_start(&ctx);
	/* Second start must be a no-op while already attempted. */
	bg_watcher_start(&ctx);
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

int main(void)
{
	test_collect_dedup_sorting_and_filtering();
	test_format_limit_and_singular_plural();
	test_watcher_cancel_before_delay();
	test_watcher_pid_replacement_and_handoff_retry();
	test_watcher_missing_proc_degrades_silently();
	test_watcher_concurrent_procs_mutations();
	test_watcher_idempotent_and_sigmask();

	if (failures != 0) {
		fprintf(stderr, "bg-watcher_test: %d failure(s)\n", failures);
		return 1;
	}
	printf("bg-watcher tests passed\n");
	return 0;
}
