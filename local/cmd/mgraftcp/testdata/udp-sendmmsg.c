#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/udp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static struct sockaddr_in loopback(int port)
{
	struct sockaddr_in sa = {.sin_family = AF_INET};

	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa.sin_port = htons(port);
	return sa;
}

static struct mmsghdr to(struct sockaddr_in *dest, struct iovec *part)
{
	struct mmsghdr msg = {.msg_hdr = {
		.msg_name = dest, .msg_namelen = sizeof(*dest),
		.msg_iov = part, .msg_iovlen = 1,
	}};

	return msg;
}

static int page_end_ipv6(void)
{
	struct sockaddr_in6 dest = {.sin6_family = AF_INET6}, from;
	socklen_t addrlen = sizeof(dest);
	struct iovec part = {"proxy", 5};
	struct mmsghdr msg = {.msg_hdr = {
		.msg_namelen = sizeof(dest), .msg_iov = &part, .msg_iovlen = 1,
	}};
	long page = sysconf(_SC_PAGESIZE);
	int off = 0;
	int fd = socket(AF_INET6, SOCK_DGRAM, 0);
	char *mapping, buf[16];

	if (fd < 0 && errno == EAFNOSUPPORT)
		return 77;
	if (fd < 0 || setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off)) < 0 ||
	    bind(fd, (struct sockaddr *)&dest, sizeof(dest)) < 0 ||
	    getsockname(fd, (struct sockaddr *)&dest, &addrlen) < 0)
		return 1;
	dest.sin6_addr = in6addr_loopback;
	dest.sin6_scope_id = 1; /* Exercise the last four bytes on restore. */

	if (page < (long)sizeof(dest))
		return 2;
	mapping = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mapping == MAP_FAILED || munmap(mapping + page, page) < 0)
		return 2;
	msg.msg_hdr.msg_name = mapping + page - sizeof(dest);
	memcpy(msg.msg_hdr.msg_name, &dest, sizeof(dest));
	if (syscall(SYS_sendmmsg, fd, &msg, 1, 0) != 1 || msg.msg_len != part.iov_len)
		return 3;
	if (memcmp(msg.msg_hdr.msg_name, &dest, sizeof(dest)) != 0)
		return 4;

	/* The destination is our own socket. A direct send would arrive from
	 * our bound port. Forwarding through the proxy uses a second socket. */
	addrlen = sizeof(from);
	if (recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &addrlen) != 5 ||
	    memcmp(buf, part.iov_base, part.iov_len) != 0 ||
	    !IN6_IS_ADDR_LOOPBACK(&from.sin6_addr) || from.sin6_port == dest.sin6_port)
		return 5;
	return 0;
}

/* Returns the number of the first failed step. */
int main(int argc, char **argv)
{
	static char buf[70000];
	struct iovec small = {buf, 1}, oversized = {buf, sizeof(buf)};
	struct sockaddr_in a = loopback(1001), b = loopback(1002), c = loopback(1003);
	struct sockaddr_in d = loopback(1004), e = loopback(1005), f = loopback(1006);
	struct sockaddr_in a0 = a, b0 = b, d0 = d, dns = loopback(53), from;
	struct mmsghdr msgs[4] = {to(&a, &small), to(&a, &small), to(&b, &small), to(&d, &oversized)};
	socklen_t fromlen = sizeof(from);
	int on = 1, off = 0;
	int fd;

	alarm(10);
	if (argc == 2 && strcmp(argv[1], "page-end-ipv6") == 0)
		return page_end_ipv6();
	if (argc == 2 && (strcmp(argv[1], "dns6-fallback") == 0 ||
			  strcmp(argv[1], "dns6-v6only") == 0 ||
			  strcmp(argv[1], "dns6-v6only-fail") == 0)) {
		struct sockaddr_in6 dst = {.sin6_family = AF_INET6, .sin6_port = htons(53)};
		struct sockaddr_in6 from6;
		socklen_t from6len = sizeof(from6);
		int v6only = strcmp(argv[1], "dns6-fallback") == 0 ? 0 : 1;
		char q = 'Q', r = 0;

		if (inet_pton(AF_INET6, "2001:4860:4860::8888", &dst.sin6_addr) != 1)
			return 1;
		fd = socket(AF_INET6, SOCK_DGRAM, 0);
		if (fd < 0 && errno == EAFNOSUPPORT)
			return 77;
		if (fd < 0)
			return 2;
		if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) < 0)
			return 3;
		if (strcmp(argv[1], "dns6-v6only-fail") == 0) {
			static const unsigned char mapped_loopback[16] = {
				0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1
			};

			/* Without a [::1] DNS listener, a v6only socket must fail closed
			 * rather than leaking or hitting an unrelated [::1] port. Verify
			 * the destination was actually rewritten so hosts without an IPv6
			 * default route cannot false-pass on an untouched sendto() error. */
			if (sendto(fd, &q, 1, 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0)
				return 4;
			if (memcmp(&dst.sin6_addr, mapped_loopback, sizeof(mapped_loopback)) != 0 ||
			    dst.sin6_port == 0 || dst.sin6_port == htons(53))
				return 5;
			return 0;
		}
		if (sendto(fd, &q, 1, 0, (struct sockaddr *)&dst, sizeof(dst)) != 1)
			return 4;
		if (recvfrom(fd, &r, 1, 0, (struct sockaddr *)&from6, &from6len) != 1)
			return 5;
		if (strcmp(argv[1], "dns6-fallback") == 0 &&
		    (r != '4' || !IN6_IS_ADDR_V4MAPPED(&from6.sin6_addr)))
			return 6;
		if (strcmp(argv[1], "dns6-v6only") == 0 &&
		    (r != '6' || !IN6_IS_ADDR_LOOPBACK(&from6.sin6_addr)))
			return 7;
		return 0;
	}
	if (argc == 2 && strcmp(argv[1], "dns6-batch-mapped") == 0) {
		struct sockaddr_in6 dst_native = {.sin6_family = AF_INET6, .sin6_port = htons(53)};
		struct sockaddr_in6 dst_mapped = {.sin6_family = AF_INET6, .sin6_port = htons(53)};
		char q = 'Q';
		struct iovec part = {&q, 1};
		struct mmsghdr batch[2] = {
			{.msg_hdr = {.msg_name = &dst_native, .msg_namelen = sizeof(dst_native), .msg_iov = &part, .msg_iovlen = 1}},
			{.msg_hdr = {.msg_name = &dst_mapped, .msg_namelen = sizeof(dst_mapped), .msg_iov = &part, .msg_iovlen = 1}},
		};
		int v6only = 0;
		int got_v4 = 0, got_v6 = 0;

		if (inet_pton(AF_INET6, "2001:4860:4860::8888", &dst_native.sin6_addr) != 1 ||
		    inet_pton(AF_INET6, "::ffff:8.8.8.8", &dst_mapped.sin6_addr) != 1)
			return 1;
		fd = socket(AF_INET6, SOCK_DGRAM, 0);
		if (fd < 0 && errno == EAFNOSUPPORT)
			return 77;
		if (fd < 0)
			return 2;
		if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) < 0)
			return 3;
		if (syscall(SYS_sendmmsg, fd, batch, 2, 0) != 2)
			return 4;
		if (!IN6_IS_ADDR_LOOPBACK(&dst_native.sin6_addr) ||
		    !IN6_IS_ADDR_V4MAPPED(&dst_mapped.sin6_addr))
			return 5;
		for (int i = 0; i < 2; i++) {
			struct sockaddr_in6 from6;
			socklen_t from6len = sizeof(from6);
			char r = 0;

			if (recvfrom(fd, &r, 1, 0, (struct sockaddr *)&from6, &from6len) != 1)
				return 6;
			if (r == '4' && IN6_IS_ADDR_V4MAPPED(&from6.sin6_addr) &&
			    from6.sin6_port == dst_mapped.sin6_port)
				got_v4++;
			else if (r == '6' && IN6_IS_ADDR_LOOPBACK(&from6.sin6_addr) &&
				 from6.sin6_port == dst_native.sin6_port)
				got_v6++;
			else
				return 7;
		}
		return got_v4 == 1 && got_v6 == 1 ? 0 : 8;
	}
	if (argc == 3 && strcmp(argv[1], "shared-dest") == 0) {
		struct sockaddr_in dst = loopback(atoi(argv[2]));
		struct sockaddr_in orig = dst;
		struct mmsghdr batch[16];
		struct iovec parts[16];
		char payloads[16];

		fd = socket(AF_INET, SOCK_DGRAM, 0);
		if (fd < 0)
			return 1;
		for (int i = 0; i < 16; i++) {
			payloads[i] = (char)('a' + i);
			parts[i].iov_base = &payloads[i];
			parts[i].iov_len = 1;
			batch[i] = to(&dst, &parts[i]);
		}
		if (syscall(SYS_sendmmsg, fd, batch, 16, 0) != 16)
			return 2;
		if (memcmp(&dst, &orig, sizeof(dst)) != 0)
			return 3;
		return 0;
	}

	fd = socket(AF_INET, SOCK_DGRAM, 0);
#define RESTORED() (!memcmp(&a, &a0, sizeof(a)) && !memcmp(&b, &b0, sizeof(b)) && \
		    !memcmp(&d, &d0, sizeof(d)))

	if (argc == 2 && strcmp(argv[1], "dns") == 0) {
		/* Without generic UDP, a MSG_MORE batch needs no rewrite. */
		if (syscall(SYS_sendmmsg, fd, msgs, 2, MSG_MORE) != 2 || send(fd, buf, 1, 0) != 1)
			return 1;
		/* A DNS destination stays rewritten to match the reply source. */
		msgs[0] = to(&dns, &small);
		if (syscall(SYS_sendmmsg, fd, msgs, 1, 0) != 1 ||
		    recvfrom(fd, buf, 1, 0, (struct sockaddr *)&from, &fromlen) != 1 ||
		    from.sin_port != dns.sin_port)
			return 2;
		return 0;
	}

	if (syscall(SYS_sendmmsg, fd, msgs, 0, 0) != 0)
		return 1;
	/* The kernel ignores the upper bits of vlen: c must stay unregistered. */
	msgs[1] = to(&c, &small);
	if (syscall(SYS_sendmmsg, fd, msgs, ~0xffffffffUL | 1, 0) != 1 || !RESTORED())
		return 2;
	msgs[1] = msgs[0];
	/* A cork that is no longer set must not block later batches. */
	if (setsockopt(fd, IPPROTO_UDP, UDP_CORK, &on, sizeof(on)) < 0 ||
	    setsockopt(fd, IPPROTO_UDP, UDP_CORK, &off, sizeof(off)) < 0)
		return 3;
	/* Shared buffers and a partial send: the last datagram is too large. */
	if (syscall(SYS_sendmmsg, fd, msgs, 4, 0) != 3 || !RESTORED())
		return 4;
	/* The unsent message has its own buffer and can be retried once it fits. */
	msgs[3].msg_hdr.msg_iov = &small;
	if (syscall(SYS_sendmmsg, fd, msgs + 3, 1, 0) != 1 || !RESTORED())
		return 5;
	/* A rejected MSG_MORE batch must not pin its destination. */
	msgs[0] = to(&c, &oversized);
	if (syscall(SYS_sendmmsg, fd, msgs, 1, MSG_MORE) != -1 || !RESTORED())
		return 6;
	/* A short MSG_MORE batch may have queued the message it stopped at. */
	msgs[0] = to(&e, &small);
	msgs[1] = to(&f, &oversized);
	if (syscall(SYS_sendmmsg, fd, msgs, 2, MSG_MORE) != 1)
		return 7;
	return 0;
}
