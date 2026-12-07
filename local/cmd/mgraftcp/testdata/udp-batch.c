#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/udp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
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

int main(int argc, char **argv)
{
	if (argc != 3)
		return 1;
	alarm(10);
	int v6 = strcmp(argv[1], "ipv6") == 0;
	int family = v6 ? AF_INET6 : AF_INET;
	int fd = socket(family, SOCK_DGRAM, 0);
	if (fd < 0 && errno == EAFNOSUPPORT)
		return 77;
	CHECK(fd >= 0);
	if (strcmp(argv[1], "limit") == 0)
		return check_batch_limit(fd, atoi(argv[2]));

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
		CHECK(memcmp(original, dest, sizeof(dest)) == 0);
		/* A definite error in the first entry releases its reservation. */
		iov[2].iov_len = 65536;
		CHECK(syscall(SYS_sendmmsg, fd, &msgs[2], 1, MSG_MORE) == -1 && errno == EMSGSIZE);
		CHECK(memcmp(original, dest, sizeof(dest)) == 0);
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
