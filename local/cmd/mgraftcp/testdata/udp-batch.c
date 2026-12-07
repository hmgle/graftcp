#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/udp.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { perror(#test); return 1; } } while (0)

static struct mmsghdr message(void *dest, socklen_t len, struct iovec *iov)
{
	return (struct mmsghdr){
		.msg_hdr = {.msg_name = dest, .msg_namelen = len, .msg_iov = iov, .msg_iovlen = 1},
		.msg_len = 999,
	};
}

/* The kernel caps an oversized vector at UIO_MAXIOV. Put the only
 * proxied entry at the limit and a distinct destination just beyond it. */
static int check_batch_limit(int fd, int dns_port)
{
	struct mmsghdr msgs[UIO_MAXIOV + 1];
	struct iovec part = {"a", 1};
	struct sockaddr_in sink = {.sin_family = AF_INET, .sin_port = htons(dns_port),
				   .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	struct sockaddr_in last = sink, extra = sink;

	last.sin_port = htons(7001);
	extra.sin_port = htons(7002);
	for (int i = 0; i < UIO_MAXIOV - 1; i++)
		msgs[i] = message(&sink, sizeof(sink), &part);
	msgs[UIO_MAXIOV - 1] = message(&last, sizeof(last), &part);
	msgs[UIO_MAXIOV] = message(&extra, sizeof(extra), &part);

#if ULONG_MAX > UINT_MAX
	/* Linux truncates vlen to unsigned int before applying the cap.
	 * Only the internal endpoint in slot zero may be visited. */
	struct sockaddr_in dns = sink;
	dns.sin_port = htons(53);
	msgs[1] = message(&dns, sizeof(dns), &part);
	CHECK(syscall(SYS_sendmmsg, fd, msgs, (1UL << 32) | 1, 0) == 1);
	CHECK(msgs[0].msg_len == 1 && msgs[1].msg_len == 999 && dns.sin_port == htons(53));
	msgs[1] = message(&sink, sizeof(sink), &part);
#endif

	CHECK(syscall(SYS_sendmmsg, fd, msgs, UIO_MAXIOV + 1, 0) == UIO_MAXIOV);
	CHECK(msgs[UIO_MAXIOV - 1].msg_len == 1 && msgs[UIO_MAXIOV].msg_len == 999);
	CHECK(ntohs(last.sin_port) == 7001 && ntohs(extra.sin_port) == 7002);
	return 0;
}

struct concurrent_race_ctx {
	int fd_b;
	int proxy_port;
	struct sockaddr_in *shared;
	int ready;
	int captured;
	int done;
};

static void *concurrent_sender(void *arg)
{
	struct concurrent_race_ctx *ctx = arg;
	uint16_t want_port = htons((uint16_t)ctx->proxy_port);
	uint32_t orig_addr = htonl(0x7f000009);
	struct sockaddr_in snap = {0};

	__atomic_store_n(&ctx->ready, 1, __ATOMIC_RELEASE);
	for (;;) {
		uint16_t port = __atomic_load_n(&ctx->shared->sin_port, __ATOMIC_ACQUIRE);
		uint32_t addr = __atomic_load_n(&ctx->shared->sin_addr.s_addr, __ATOMIC_ACQUIRE);

		if (port == want_port && addr != orig_addr &&
		    (ntohl(addr) & 0xff000000U) == 0x7f000000U) {
			snap.sin_family = AF_INET;
			snap.sin_port = port;
			snap.sin_addr.s_addr = addr;
			__atomic_store_n(&ctx->captured, 1, __ATOMIC_RELEASE);
			break;
		}
		if (__atomic_load_n(&ctx->done, __ATOMIC_ACQUIRE))
			return arg;
		sched_yield();
	}
	/* Send the observed 4-byte token IP so the test can look up the exact
	 * token regardless of which iteration won the race. */
	if (sendto(ctx->fd_b, &snap.sin_addr.s_addr, sizeof(snap.sin_addr.s_addr),
		   0, (struct sockaddr *)&snap, sizeof(snap)) !=
	    sizeof(snap.sin_addr.s_addr))
		return arg;
	return NULL;
}

/* Rewrites in sendmmsg expose loopback tokens to sibling threads sharing the
 * address buffer before the syscall enters the kernel. Even if the batch stops
 * early (uncorked or MSG_MORE), a concurrent sendto() that observed the exposed
 * token must remain routable until idle expiry. */
static int check_concurrent_exposed_route(int fd_a, int proxy_port, int flags)
{
	static struct sockaddr_in dummies[UIO_MAXIOV - 2];
	static struct mmsghdr msgs[UIO_MAXIOV];
	struct sockaddr_in shared = {
		.sin_family = AF_INET,
		.sin_port = htons(7002),
		.sin_addr.s_addr = htonl(0x7f000009),
	};
	struct sockaddr_in orig = shared;
	struct iovec part = {"a", 1};
	int fd_b = socket(AF_INET, SOCK_DGRAM, 0);
	struct concurrent_race_ctx ctx = {
		.fd_b = fd_b,
		.proxy_port = proxy_port,
		.shared = &shared,
	};
	pthread_t thread;
	void *res = NULL;

	CHECK(fd_b >= 0);
	msgs[0] = message(NULL, 0, &part);
	msgs[1] = message(&shared, sizeof(shared), &part);
	for (int i = 0; i < UIO_MAXIOV - 2; i++) {
		dummies[i].sin_family = AF_INET;
		dummies[i].sin_port = htons((uint16_t)proxy_port);
		dummies[i].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		msgs[i + 2] = message(&dummies[i], sizeof(dummies[i]), &part);
	}
	CHECK(pthread_create(&thread, NULL, concurrent_sender, &ctx) == 0);
	while (!__atomic_load_n(&ctx.ready, __ATOMIC_ACQUIRE))
		sched_yield();
	for (int iter = 0; iter < 500 && !__atomic_load_n(&ctx.captured, __ATOMIC_ACQUIRE); iter++) {
		/* Unconnected slot 0 makes the kernel fail the batch immediately. */
		CHECK(syscall(SYS_sendmmsg, fd_a, msgs, UIO_MAXIOV, flags) == -1 &&
		      errno == EDESTADDRREQ);
	}
	__atomic_store_n(&ctx.done, 1, __ATOMIC_RELEASE);
	CHECK(pthread_join(thread, &res) == 0 && res == NULL);
	CHECK(__atomic_load_n(&ctx.captured, __ATOMIC_ACQUIRE) == 1);
	CHECK(memcmp(&shared, &orig, sizeof(shared)) == 0);
	close(fd_b);
	return 0;
}

struct concurrent_retain_ctx {
	int fd_b;
	int proxy_port;
	const char *control_path;
	int cork_batch;
	struct sockaddr_in *shared;
	int ready;
	int captured;
	int done;
};

static int sync_with_sweep(const char *control_path)
{
	struct sockaddr_un control = {.sun_family = AF_UNIX};
	int sync_fd = socket(AF_UNIX, SOCK_STREAM, 0);
	char signal_byte = 0;

	if (sync_fd < 0 || strlen(control_path) >= sizeof(control.sun_path))
		return -1;
	strcpy(control.sun_path, control_path);
	if (connect(sync_fd, (struct sockaddr *)&control, sizeof(control)) < 0 ||
	    write(sync_fd, "R", 1) != 1 ||
	    read(sync_fd, &signal_byte, 1) != 1 || signal_byte != 'F') {
		close(sync_fd);
		return -1;
	}
	close(sync_fd);
	return 0;
}

static void *concurrent_retainer(void *arg)
{
	struct concurrent_retain_ctx *ctx = arg;
	uint16_t want_port = htons((uint16_t)ctx->proxy_port);
	struct sockaddr_in snap = {0}, snap_copy;

	__atomic_store_n(&ctx->ready, 1, __ATOMIC_RELEASE);
	for (;;) {
		uint16_t port = __atomic_load_n(&ctx->shared->sin_port, __ATOMIC_ACQUIRE);
		uint32_t addr = __atomic_load_n(&ctx->shared->sin_addr.s_addr, __ATOMIC_ACQUIRE);

		if (port == want_port &&
		    (ntohl(addr) & 0xff000000U) == 0x7f000000U) {
			snap.sin_family = AF_INET;
			snap.sin_port = port;
			snap.sin_addr.s_addr = addr;
			__atomic_store_n(&ctx->captured, 1, __ATOMIC_RELEASE);
			break;
		}
		if (__atomic_load_n(&ctx->done, __ATOMIC_ACQUIRE))
			return arg;
		sched_yield();
	}
	snap_copy = snap;
	if (ctx->cork_batch) {
		int flag = 1;
		struct sockaddr_in snap2 = snap;
		struct iovec parts[2] = {{"fir", 3}, {"st", 2}};
		struct mmsghdr batch[2] = {
			message(&snap, sizeof(snap), &parts[0]),
			message(&snap2, sizeof(snap2), &parts[1]),
		};

		if (setsockopt(ctx->fd_b, IPPROTO_UDP, UDP_CORK, &flag, sizeof(flag)) < 0 ||
		    syscall(SYS_sendmmsg, ctx->fd_b, batch, 2, 0) != 2 ||
		    memcmp(&snap, &snap_copy, sizeof(snap)) != 0 ||
		    memcmp(&snap2, &snap_copy, sizeof(snap2)) != 0)
			return arg;
	} else {
		if (connect(ctx->fd_b, (struct sockaddr *)&snap, sizeof(snap)) < 0 ||
		    memcmp(&snap, &snap_copy, sizeof(snap)) != 0)
			return arg;
	}
	while (!__atomic_load_n(&ctx->done, __ATOMIC_ACQUIRE))
		sched_yield();
	if (sync_with_sweep(ctx->control_path) < 0)
		return arg;
	if (ctx->cork_batch) {
		int flag = 0;

		if (setsockopt(ctx->fd_b, IPPROTO_UDP, UDP_CORK, &flag, sizeof(flag)) < 0)
			return arg;
	} else {
		if (send(ctx->fd_b, "hello", 5, 0) != 5)
			return arg;
	}
	return NULL;
}

/* A sibling thread that connects or corks using an already-exposed generic UDP
 * token must pin that route so datagrams sent after SweepIdle still route. */
static int check_concurrent_exposed_retain(int fd_a, int proxy_port,
					   int upstream_port,
					   const char *control_path,
					   int cork_batch)
{
	static struct sockaddr_in dummies[UIO_MAXIOV - 2];
	static struct mmsghdr msgs[UIO_MAXIOV];
	struct sockaddr_in shared = {
		.sin_family = AF_INET,
		.sin_port = htons((uint16_t)upstream_port),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	struct sockaddr_in orig = shared;
	struct iovec part = {"a", 1};
	int fd_b = socket(AF_INET, SOCK_DGRAM, 0);
	struct concurrent_retain_ctx ctx = {
		.fd_b = fd_b,
		.proxy_port = proxy_port,
		.control_path = control_path,
		.cork_batch = cork_batch,
		.shared = &shared,
	};
	pthread_t thread;
	void *res = NULL;

	CHECK(fd_b >= 0);
	msgs[0] = message(NULL, 0, &part);
	msgs[1] = message(&shared, sizeof(shared), &part);
	for (int i = 0; i < UIO_MAXIOV - 2; i++) {
		dummies[i].sin_family = AF_INET;
		dummies[i].sin_port = htons((uint16_t)proxy_port);
		dummies[i].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		msgs[i + 2] = message(&dummies[i], sizeof(dummies[i]), &part);
	}
	CHECK(pthread_create(&thread, NULL, concurrent_retainer, &ctx) == 0);
	while (!__atomic_load_n(&ctx.ready, __ATOMIC_ACQUIRE))
		sched_yield();
	for (int iter = 0; iter < 500 && !__atomic_load_n(&ctx.captured, __ATOMIC_ACQUIRE); iter++) {
		CHECK(syscall(SYS_sendmmsg, fd_a, msgs, UIO_MAXIOV, 0) == -1 &&
		      errno == EDESTADDRREQ);
	}
	__atomic_store_n(&ctx.done, 1, __ATOMIC_RELEASE);
	CHECK(pthread_join(thread, &res) == 0 && res == NULL);
	CHECK(__atomic_load_n(&ctx.captured, __ATOMIC_ACQUIRE) == 1);
	CHECK(memcmp(&shared, &orig, sizeof(shared)) == 0);
	close(fd_b);
	return 0;
}

static void *concurrent_dns_querier(void *arg)
{
	struct concurrent_race_ctx *ctx = arg;
	uint16_t want_port = htons((uint16_t)ctx->proxy_port);
	uint32_t want_addr = htonl(INADDR_LOOPBACK);
	struct sockaddr_in snap = {0};

	__atomic_store_n(&ctx->ready, 1, __ATOMIC_RELEASE);
	for (;;) {
		uint16_t port = __atomic_load_n(&ctx->shared->sin_port, __ATOMIC_ACQUIRE);
		uint32_t addr = __atomic_load_n(&ctx->shared->sin_addr.s_addr, __ATOMIC_ACQUIRE);

		if (port == want_port && addr == want_addr) {
			snap.sin_family = AF_INET;
			snap.sin_port = port;
			snap.sin_addr.s_addr = addr;
			__atomic_store_n(&ctx->captured, 1, __ATOMIC_RELEASE);
			break;
		}
		if (__atomic_load_n(&ctx->done, __ATOMIC_ACQUIRE))
			return arg;
		sched_yield();
	}
	/* Send DNS query using the rewritten address, wait for Thread A's failing
	 * sendmmsg to complete, then validate the reply source against shared. */
	if (sendto(ctx->fd_b, "Q", 1, 0, (struct sockaddr *)&snap, sizeof(snap)) != 1)
		return arg;
	while (!__atomic_load_n(&ctx->done, __ATOMIC_ACQUIRE))
		sched_yield();

	char reply = 0;
	struct sockaddr_in from = {0};
	socklen_t fromlen = sizeof(from);
	if (recvfrom(ctx->fd_b, &reply, 1, 0, (struct sockaddr *)&from, &fromlen) != 1 ||
	    reply != 'R')
		return arg;
	/* Resolver source validation: reply peer must still match shared. */
	if (from.sin_addr.s_addr != ctx->shared->sin_addr.s_addr ||
	    from.sin_port != ctx->shared->sin_port)
		return arg;
	return NULL;
}

static int check_concurrent_dns_reply(int fd_a, int dns_port)
{
	static struct sockaddr_in dummies[UIO_MAXIOV - 2];
	static struct mmsghdr msgs[UIO_MAXIOV];
	struct sockaddr_in shared = {
		.sin_family = AF_INET,
		.sin_port = htons(53),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	struct iovec part = {"q", 1};
	int fd_b = socket(AF_INET, SOCK_DGRAM, 0);
	struct concurrent_race_ctx ctx = {
		.fd_b = fd_b,
		.proxy_port = dns_port,
		.shared = &shared,
	};
	pthread_t thread;
	void *res = NULL;

	CHECK(fd_b >= 0);
	msgs[0] = message(NULL, 0, &part);
	msgs[1] = message(&shared, sizeof(shared), &part);
	for (int i = 0; i < UIO_MAXIOV - 2; i++) {
		dummies[i].sin_family = AF_INET;
		dummies[i].sin_port = htons((uint16_t)dns_port);
		dummies[i].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		msgs[i + 2] = message(&dummies[i], sizeof(dummies[i]), &part);
	}
	CHECK(pthread_create(&thread, NULL, concurrent_dns_querier, &ctx) == 0);
	while (!__atomic_load_n(&ctx.ready, __ATOMIC_ACQUIRE))
		sched_yield();
	for (int iter = 0; iter < 500 && !__atomic_load_n(&ctx.captured, __ATOMIC_ACQUIRE); iter++) {
		CHECK(syscall(SYS_sendmmsg, fd_a, msgs, UIO_MAXIOV, 0) == -1 &&
		      errno == EDESTADDRREQ);
	}
	__atomic_store_n(&ctx.done, 1, __ATOMIC_RELEASE);
	CHECK(pthread_join(thread, &res) == 0 && res == NULL);
	CHECK(__atomic_load_n(&ctx.captured, __ATOMIC_ACQUIRE) == 1);
	close(fd_b);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc != 3 && argc != 5)
		return 1;
	alarm(10);
	int v6 = strcmp(argv[1], "ipv6") == 0;
	int family = v6 ? AF_INET6 : AF_INET;
	int fd = socket(family, SOCK_DGRAM, 0);
	if (fd < 0 && errno == EAFNOSUPPORT)
		return 77;
	CHECK(fd >= 0);
	if (argc == 5 &&
	    (strcmp(argv[1], "concurrent-connect") == 0 ||
	     strcmp(argv[1], "concurrent-cork-batch") == 0))
		return check_concurrent_exposed_retain(
			fd, atoi(argv[2]), atoi(argv[3]), argv[4],
			strcmp(argv[1], "concurrent-cork-batch") == 0);
	if (argc != 3)
		return 1;
	if (strcmp(argv[1], "limit") == 0)
		return check_batch_limit(fd, atoi(argv[2]));
	if (strcmp(argv[1], "concurrent") == 0)
		return check_concurrent_exposed_route(fd, atoi(argv[2]), 0);
	if (strcmp(argv[1], "concurrent-more") == 0)
		return check_concurrent_exposed_route(fd, atoi(argv[2]), MSG_MORE);
	if (strcmp(argv[1], "concurrent-dns") == 0)
		return check_concurrent_dns_reply(fd, atoi(argv[2]));

	/* Use the syscall directly. Some libcs implement the wrapper as a
	 * loop of sendmsg calls, which would miss the tracer path under test. */
	union {
		struct sockaddr_in v4;
		struct sockaddr_in6 v6;
	} dest[3] = {0}, original[3];
	socklen_t len = v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
	const int ports[] = {7001, 7002, 53};
	for (int i = 0; i < 3; i++) {
		if (v6) {
			dest[i].v6.sin6_family = AF_INET6;
			dest[i].v6.sin6_port = htons(ports[i]);
			dest[i].v6.sin6_addr = in6addr_loopback;
		} else {
			dest[i].v4.sin_family = AF_INET;
			dest[i].v4.sin_port = htons(ports[i]);
			dest[i].v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		}
	}
	memcpy(original, dest, sizeof(dest));
	struct iovec iov[] = {{"a", 1}, {"bb", 2}, {"ccc", 3}, {"dddd", 4}};
	struct mmsghdr msgs[] = {
		message(NULL, 0, &iov[0]), message(&dest[1], len, &iov[1]),
		message(&dest[1], len, &iov[2]), message(&dest[2], len, &iov[3]),
	};
	CHECK(syscall(SYS_sendmmsg, fd, NULL, 0, 0) == 0);

	if (strcmp(argv[1], "partial") == 0) {
		/* No peer on this socket. The second entry stops the batch. */
		msgs[0] = message(&dest[0], len, &iov[0]);
		msgs[1] = message(NULL, 0, &iov[1]);
		CHECK(syscall(SYS_sendmmsg, fd, msgs, 4, 0) == 1);
		CHECK(msgs[0].msg_len == 1 && msgs[1].msg_len == 999 &&
		      msgs[2].msg_len == 999 && msgs[3].msg_len == 999);
		/* Generic addresses are restored; DNS rewrite stays in place so
		 * concurrent resolvers sharing the sockaddr still match replies. */
		CHECK(memcmp(original, dest, 2 * sizeof(dest[0])) == 0);
		CHECK(ntohs(dest[2].v4.sin_port) == atoi(argv[2]));
		/* A definite error in a fresh MSG_MORE entry restores its sockaddr. */
		struct sockaddr_in more_dest = dest[1].v4, more_orig;
		more_dest.sin_port = htons(7003);
		more_orig = more_dest;
		iov[2].iov_len = 65536;
		msgs[2] = message(&more_dest, sizeof(more_dest), &iov[2]);
		CHECK(syscall(SYS_sendmmsg, fd, &msgs[2], 1, MSG_MORE) == -1 && errno == EMSGSIZE);
		CHECK(memcmp(&more_dest, &more_orig, sizeof(more_dest)) == 0);
		return 0;
	}

	if (strcmp(argv[1], "cork-off") == 0) {
		int cork = 1;
		CHECK(setsockopt(fd, IPPROTO_UDP, UDP_CORK, &cork, sizeof(cork)) == 0);
		cork = 0;
		CHECK(setsockopt(fd, IPPROTO_UDP, UDP_CORK, &cork, sizeof(cork)) == 0);
	}
	void *shared_dest = &dest[1];
	if (v6) {
		/* A valid sockaddr_in6 can end at the last byte of a mapping. */
		size_t page = (size_t)sysconf(_SC_PAGESIZE);
		char *mapping = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
				     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		CHECK(mapping != MAP_FAILED && munmap(mapping + page, page) == 0);
		shared_dest = mapping + page - len;
		memcpy(shared_dest, &dest[1], len);
		msgs[1].msg_hdr.msg_name = shared_dest;
		msgs[2].msg_hdr.msg_name = shared_dest;

		/* Connecting to a mapped IPv4 token restricts later sends to
		 * IPv4, while the IPv6 DNS listener uses native ::1. */
		msgs[0] = message(&dest[0], len, &iov[0]);
	} else {
		CHECK(connect(fd, (struct sockaddr *)&dest[0], len) == 0);
	}
	CHECK(syscall(SYS_sendmmsg, fd, msgs, 4, 0) == 4);
	for (int i = 0; i < 4; i++)
		CHECK(msgs[i].msg_len == iov[i].iov_len);
	/* Generic addresses are restored. The DNS rewrite remains visible. */
	CHECK(memcmp(dest, original, 2 * sizeof(dest[0])) == 0);
	CHECK(memcmp(shared_dest, &original[1], len) == 0);
	in_port_t dns_port = v6 ? dest[2].v6.sin6_port : dest[2].v4.sin_port;
	CHECK(ntohs(dns_port) == atoi(argv[2]));
	return 0;
}
