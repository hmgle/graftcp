/*
 * Unit tests for util.c sparse-set socket FD tracking.
 */
#include <stdio.h>
#include <stdlib.h>
#include <netinet/udp.h>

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

static bool is_stream_fd(const struct proc_info *pinfp, int fd)
{
	struct tracked_socket *sock = find_tracked_socket(pinfp, fd);

	return sock != NULL && (sock->type & SOCK_TYPE_MASK) == SOCK_STREAM;
}

static bool fd_may_cork(const struct proc_info *pinfp, int fd)
{
	return tracked_socket_may_cork(find_tracked_socket(pinfp, fd));
}

static void test_basic_and_swap_remove(void)
{
	struct tracer_ctx ctx = {0};
	struct proc_info *p = alloc_proc_info(&ctx, 100);
	CHECK(p != NULL, "alloc_proc_info failed");

	for (int fd = 3; fd < 200; fd++) {
		int type = (fd & 1) ? SOCK_STREAM : (SOCK_DGRAM | SOCK_CLOEXEC);
		CHECK(track_socket_fd(p, fd, type) == 0, "track fd %d", fd);
	}
	CHECK(tracked_socket_count(p) == 197, "count = %u", tracked_socket_count(p));

	/* Remove every third fd in ascending order to exercise swap-with-last. */
	for (int fd = 3; fd < 200; fd += 3)
		untrack_socket_fd(p, fd);

	for (int fd = 0; fd < 210; fd++) {
		bool expected = fd >= 3 && fd < 200 && ((fd - 3) % 3 != 0);
		struct tracked_socket *s = find_tracked_socket(p, fd);

		CHECK((s != NULL) == expected, "fd %d presence mismatch", fd);
		if (expected && s != NULL) {
			CHECK(s->fd == fd, "fd %d stored as %d", fd, s->fd);
			CHECK(is_stream_fd(p, fd) == ((fd & 1) != 0),
			      "fd %d stream type mismatch", fd);
			CHECK(is_tracked_dgram_socket_fd(p, fd) == ((fd & 1) == 0),
			      "fd %d dgram type mismatch", fd);
		}
	}

	/* Untrack non-existent and negative fds safely. */
	untrack_socket_fd(p, -1);
	untrack_socket_fd(p, 999999);
	CHECK(find_tracked_socket(p, -1) == NULL, "negative fd found");

	free_proc_info(&ctx, p);
}

static void test_high_fds_and_ranges(void)
{
	struct tracer_ctx ctx = {0};
	struct proc_info *p = alloc_proc_info(&ctx, 101);
	CHECK(p != NULL, "alloc_proc_info failed");

	CHECK(track_socket_fd(p, 5, SOCK_STREAM) == 0, "track low 5");
	CHECK(track_socket_fd(p, 70000, SOCK_DGRAM) == 0, "track high 70000");
	CHECK(track_socket_fd(p, 1000000, SOCK_STREAM) == 0, "track high 1000000");
	CHECK(track_socket_fd(p, 500, SOCK_DGRAM) == 0, "track mid 500");

	CHECK(is_stream_fd(p, 5), "low 5 missing");
	CHECK(is_tracked_dgram_socket_fd(p, 500), "mid 500 missing");
	CHECK(is_tracked_dgram_socket_fd(p, 70000), "high 70000 missing");
	CHECK(is_stream_fd(p, 1000000), "high 1000000 missing");
	CHECK(!is_tracked_socket_fd(p, 70001), "high 70001 false positive");

	close_tracked_range(p, 400, 80000, true);
	close_exec_sockets(p);
	CHECK(is_stream_fd(p, 5), "low 5 wrongly closed");
	CHECK(!is_tracked_socket_fd(p, 500), "mid 500 survived cloexec");
	CHECK(!is_tracked_socket_fd(p, 70000), "high 70000 survived cloexec");
	CHECK(is_stream_fd(p, 1000000), "high 1000000 wrongly closed");

	close_tracked_range(p, 0, UINT_MAX, false);
	CHECK(tracked_socket_count(p) == 0, "range close left %u", tracked_socket_count(p));
	CHECK(!is_tracked_socket_fd(p, 5) && !is_tracked_socket_fd(p, 1000000),
	      "fds remained after close_tracked_range");

	free_proc_info(&ctx, p);
}

static void test_share_clone_and_cork(void)
{
	struct tracer_ctx ctx = {0};
	struct proc_info *parent = alloc_proc_info(&ctx, 200);
	struct proc_info *thread = alloc_proc_info(&ctx, 201);
	struct proc_info *child = alloc_proc_info(&ctx, 202);
	CHECK(parent && thread && child, "alloc_proc_info failed");

	CHECK(track_socket_fd(parent, 10, SOCK_DGRAM) == 0, "track 10");
	CHECK(copy_tracked_socket_fd(parent, parent, 10, 80000) == 0, "dup 10->80000");

	share_tracked_sockets(thread, parent);
	CHECK(tracked_socket_table_shared(parent) && tracked_socket_table_shared(thread),
	      "table should be shared");
	CHECK(track_socket_fd(thread, 11, SOCK_STREAM) == 0, "track 11 in thread");
	CHECK(is_stream_fd(parent, 11), "parent did not see thread fd");

	CHECK(copy_tracked_sockets(child, parent) == 0, "copy to child");
	CHECK(!tracked_socket_table_shared(child), "child table should be private");
	mark_socket_may_cork(child, 80000);
	CHECK(fd_may_cork(parent, 10), "cork state should share across fork+dup");

	CHECK(unshare_tracked_sockets(thread) == 0, "unshare thread");
	CHECK(!tracked_socket_table_shared(parent) && !tracked_socket_table_shared(thread),
	      "tables should be unshared");
	untrack_socket_fd(thread, 11);
	CHECK(is_stream_fd(parent, 11), "parent lost fd after unshare");
	CHECK(!is_tracked_socket_fd(thread, 11), "thread kept untracked fd");

	set_socket_cloexec(child, 10, true);
	close_exec_sockets(child);
	CHECK(!is_tracked_socket_fd(child, 10), "child fd 10 survived cloexec");
	CHECK(is_tracked_dgram_socket_fd(child, 80000), "child fd 80000 wrongly closed");

	free_all_proc_info(&ctx);
	CHECK(find_proc_info(&ctx, 200) == NULL && find_proc_info(&ctx, 201) == NULL &&
	      find_proc_info(&ctx, 202) == NULL, "free_all_proc_info left entries");
}

static void test_pending_dup_snapshot_survives_close(void)
{
	struct tracer_ctx ctx = {0};
	struct proc_info *p = alloc_proc_info(&ctx, 300);
	struct proc_info *sibling = alloc_proc_info(&ctx, 301);
	CHECK(p && sibling, "alloc_proc_info failed");

	share_tracked_sockets(sibling, p);
	CHECK(track_socket_fd(p, 12, SOCK_DGRAM) == 0, "track 12");
	p->exit_op = EXIT_DUP;
	snapshot_pending_dup_socket(p, 12);
	/* Simulate sibling closing oldfd before dup exits. */
	untrack_socket_fd(sibling, 12);
	CHECK(!is_tracked_socket_fd(p, 12), "fd 12 still tracked after close");
	CHECK(apply_pending_dup_snapshot(p, 15) == 0, "apply dup snapshot to 15");
	clear_pending_dup_snapshot(p);
	p->exit_op = EXIT_NONE;

	CHECK(is_tracked_dgram_socket_fd(p, 15), "duplicated fd 15 lost after oldfd close");
	mark_socket_may_cork(sibling, 15);
	CHECK(fd_may_cork(p, 15), "cork state missing on snapshot-applied fd");

	/* Snapshot cleared cleanly if tracee retires before EXIT_DUP finishes. */
	p->exit_op = EXIT_DUP;
	snapshot_pending_dup_socket(p, 15);
	free_all_proc_info(&ctx);
}

static bool pidfd_query_available(int fd)
{
#if defined(SYS_pidfd_open) && defined(SYS_pidfd_getfd)
	int pfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
	int remote_fd;

	if (pfd < 0)
		return false;
	remote_fd = (int)syscall(SYS_pidfd_getfd, pfd, fd, 0);
	close(pfd);
	if (remote_fd < 0)
		return false;
	close(remote_fd);
	return true;
#else
	(void)fd;
	return false;
#endif
}

static void test_discover_untracked_udp_socket(void)
{
	struct tracer_ctx ctx = {0};
	struct proc_info *p = alloc_proc_info(&ctx, getpid());
	int udp, tcp, corked, pipefd[2];
	struct tracked_socket *sock;
	int one = 1;

	CHECK(p != NULL, "alloc_proc_info failed");
	udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	tcp = socket(AF_INET, SOCK_STREAM, 0);
	corked = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	CHECK(udp >= 0 && tcp >= 0 && corked >= 0, "socket creation failed");
	if (!pidfd_query_available(udp)) {
		fprintf(stderr, "skipping socket discovery test: pidfd_getfd unavailable\n");
		close(udp);
		close(tcp);
		close(corked);
		free_proc_info(&ctx, p);
		return;
	}

	CHECK(find_or_discover_tracked_socket(p, tcp) == NULL,
	      "TCP socket was misclassified as UDP");
	CHECK(!is_tracked_socket_fd(p, tcp), "TCP socket was tracked");

	CHECK(setsockopt(corked, IPPROTO_UDP, UDP_CORK, &one, sizeof(one)) == 0,
	      "setsockopt UDP_CORK failed");

	sock = find_or_discover_tracked_socket(p, udp);
	CHECK(sock != NULL && (sock->type & SOCK_TYPE_MASK) == SOCK_DGRAM,
	      "UDP socket was not discovered");
	CHECK(is_tracked_dgram_socket_fd(p, udp), "discovered UDP socket not tracked");
	CHECK(find_or_discover_tracked_socket(p, udp) == sock,
	      "rediscovery replaced existing tracked entry");

	sock = find_or_discover_tracked_socket(p, corked);
	CHECK(sock != NULL && tracked_socket_may_cork(sock),
	      "pre-existing UDP_CORK state was not recorded");

	close_exec_sockets(p);
	CHECK(!is_tracked_socket_fd(p, udp), "learned fd survived close-on-exec");
	CHECK(find_or_discover_tracked_socket(p, udp) != NULL,
	      "UDP socket could not be rediscovered after exec");

	CHECK(pipe(pipefd) == 0, "pipe failed");
	CHECK(find_or_discover_tracked_socket(p, pipefd[0]) == NULL,
	      "non-socket fd was treated as a socket");
	close(pipefd[0]);
	close(pipefd[1]);

	{
		int unix_dgram = socket(AF_UNIX, SOCK_DGRAM, 0);

		if (unix_dgram >= 0) {
			CHECK(find_or_discover_tracked_socket(p, unix_dgram) == NULL,
			      "AF_UNIX datagram socket was treated as UDP");
			CHECK(!is_tracked_socket_fd(p, unix_dgram),
			      "AF_UNIX socket was tracked");
			close(unix_dgram);
		}
	}
	close(udp);
	close(tcp);
	close(corked);
	free_proc_info(&ctx, p);
}

static void test_proc_info_last_cache(void)
{
	struct tracer_ctx ctx = {0};
	struct proc_info *p1 = alloc_proc_info(&ctx, 501);
	struct proc_info *p2 = alloc_proc_info(&ctx, 502);

	CHECK(p1 && p2, "alloc_proc_info failed");
	CHECK(ctx.last_proc == p2, "last_proc should track most recent alloc");
	CHECK(find_proc_info(&ctx, 502) == p2, "cache hit for 502");
	CHECK(find_proc_info(&ctx, 501) == p1 && ctx.last_proc == p1,
	      "cache miss updates last_proc to 501");
	free_proc_info(&ctx, p1);
	CHECK(ctx.last_proc == NULL, "free_proc_info must invalidate last_proc");
	CHECK(find_proc_info(&ctx, 501) == NULL, "freed 501 must not be found");
	CHECK(find_proc_info(&ctx, 502) == p2 && ctx.last_proc == p2,
	      "remaining 502 still found");
	free_all_proc_info(&ctx);
	CHECK(ctx.last_proc == NULL, "free_all_proc_info clears last_proc");
}

int main(void)
{
	test_basic_and_swap_remove();
	test_high_fds_and_ranges();
	test_share_clone_and_cork();
	test_pending_dup_snapshot_survives_close();
	test_discover_untracked_udp_socket();
	test_proc_info_last_cache();

	if (failures != 0) {
		fprintf(stderr, "%d socket-table test(s) failed\n", failures);
		return 1;
	}
	puts("socket-table tests passed");
	return 0;
}
