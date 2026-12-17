#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/net.h>

#ifndef SYS_SENDMMSG
#define SYS_SENDMMSG 20
#endif

static int do_socket(int use_sc, int domain, int type, int proto)
{
	if (!use_sc)
		return (int)syscall(SYS_socket, domain, type, proto);
	uint32_t args[3] = {(uint32_t)domain, (uint32_t)type, (uint32_t)proto};
	return (int)syscall(SYS_socketcall, SYS_SOCKET, args);
}

static int do_connect(int use_sc, int fd, const struct sockaddr *sa, socklen_t len)
{
	if (!use_sc)
		return (int)syscall(SYS_connect, fd, sa, len);
	uint32_t args[3] = {(uint32_t)fd, (uint32_t)(uintptr_t)sa, (uint32_t)len};
	return (int)syscall(SYS_socketcall, SYS_CONNECT, args);
}

static int do_getpeername(int use_sc, int fd, struct sockaddr *sa, socklen_t *len)
{
	if (!use_sc)
		return (int)syscall(SYS_getpeername, fd, sa, len);
	uint32_t args[3] = {(uint32_t)fd, (uint32_t)(uintptr_t)sa, (uint32_t)(uintptr_t)len};
	return (int)syscall(SYS_socketcall, SYS_GETPEERNAME, args);
}

static ssize_t do_sendto(int use_sc, int fd, const void *buf, size_t len,
			 int flags, const struct sockaddr *sa, socklen_t salen)
{
	if (!use_sc)
		return syscall(SYS_sendto, fd, buf, len, flags, sa, salen);
	uint32_t args[6] = {
		(uint32_t)fd,
		(uint32_t)(uintptr_t)buf,
		(uint32_t)len,
		(uint32_t)flags,
		(uint32_t)(uintptr_t)sa,
		(uint32_t)salen,
	};
	return syscall(SYS_socketcall, SYS_SENDTO, args);
}

static ssize_t do_sendmsg(int use_sc, int fd, const struct msghdr *msg, int flags)
{
	if (!use_sc)
		return syscall(SYS_sendmsg, fd, msg, flags);
	uint32_t args[3] = {(uint32_t)fd, (uint32_t)(uintptr_t)msg, (uint32_t)flags};
	return syscall(SYS_socketcall, SYS_SENDMSG, args);
}

static int do_sendmmsg(int use_sc, int fd, struct mmsghdr *vec,
		       unsigned int vlen, int flags)
{
	if (!use_sc)
		return (int)syscall(SYS_sendmmsg, fd, vec, vlen, flags);
	uint32_t args[4] = {
		(uint32_t)fd,
		(uint32_t)(uintptr_t)vec,
		(uint32_t)vlen,
		(uint32_t)flags,
	};
	return (int)syscall(SYS_socketcall, SYS_SENDMMSG, args);
}

static int wait_readable(int fd, int timeout_ms)
{
	struct pollfd pfd = {.fd = fd, .events = POLLIN};
	int rc;

	do {
		rc = poll(&pfd, 1, timeout_ms);
	} while (rc < 0 && errno == EINTR);
	if (rc <= 0)
		return -1;
	return 0;
}

static void init_loopback_sa(struct sockaddr_in *sa, int port)
{
	memset(sa, 0, sizeof(*sa));
	sa->sin_family = AF_INET;
	sa->sin_port = htons((uint16_t)port);
	sa->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
}

static int check_sockaddr_unchanged(const struct sockaddr_in *got,
				    const struct sockaddr_in *want,
				    const char *label)
{
	if (memcmp(got, want, sizeof(*want)) != 0) {
		fprintf(stderr, "%s: sockaddr was not restored\n", label);
		return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc == 2 && strcmp(argv[1], "--check") == 0)
		return 0;
	if (argc != 9) {
		fprintf(stderr,
			"usage: %s <direct|socketcall> <tcp-port> <tcp-proxy-port> "
			"<udp-sendto-port> <udp-sendmsg-port> <udp-mmsg0-port> "
			"<udp-mmsg1-port> <udp-mmsg2-port>\n",
			argv[0]);
		return 2;
	}
	alarm(10);

	int use_sc = strcmp(argv[1], "socketcall") == 0;
	int tcp_port = atoi(argv[2]);
	int tcp_proxy_port = atoi(argv[3]);
	int udp_ports[5] = {
		atoi(argv[4]),
		atoi(argv[5]),
		atoi(argv[6]),
		atoi(argv[7]),
		atoi(argv[8]),
	};

	struct sockaddr_in tcp_sa, tcp_orig;
	init_loopback_sa(&tcp_sa, tcp_port);
	tcp_orig = tcp_sa;

	int s = do_socket(use_sc, AF_INET, SOCK_STREAM, 0);
	if (s < 0) {
		perror("socket tcp");
		return 10;
	}
	int dup_fd = dup2(s, s + 20);
	if (dup_fd < 0) {
		perror("dup2");
		return 11;
	}
	close(s);

	if (do_connect(use_sc, dup_fd, (struct sockaddr *)&tcp_sa, sizeof(tcp_sa)) < 0) {
		perror("connect tcp");
		return 12;
	}
	if (check_sockaddr_unchanged(&tcp_sa, &tcp_orig, "tcp connect") < 0)
		return 13;
	{
		struct sockaddr_in peer;
		socklen_t peer_len = sizeof(peer);

		memset(&peer, 0, sizeof(peer));
		if (do_getpeername(use_sc, dup_fd, (struct sockaddr *)&peer, &peer_len) < 0 ||
		    peer_len != sizeof(peer) ||
		    peer.sin_family != AF_INET ||
		    peer.sin_port != htons((uint16_t)tcp_proxy_port) ||
		    (ntohl(peer.sin_addr.s_addr) & 0xff000000U) != 0x7f000000U) {
			fprintf(stderr, "compat32 getpeername did not report proxy endpoint (port=%u want=%d)\n",
				ntohs(peer.sin_port), tcp_proxy_port);
			return 16;
		}
	}
	const char *req = use_sc ? "tcp-sc" : "tcp-dir";
	if (write(dup_fd, req, strlen(req)) != (ssize_t)strlen(req)) {
		perror("write tcp");
		return 14;
	}
	char reply[64] = {0};
	if (wait_readable(dup_fd, 5000) < 0) {
		fprintf(stderr, "tcp read timeout\n");
		return 17;
	}
	ssize_t n = read(dup_fd, reply, sizeof(reply) - 1);
	if (n <= 0 || strcmp(reply, req) != 0) {
		fprintf(stderr, "tcp reply mismatch: got %zd (%s)\n", n, reply);
		return 15;
	}
	close(dup_fd);

	int u = do_socket(use_sc, AF_INET, SOCK_DGRAM, 0);
	if (u < 0) {
		perror("socket udp");
		return 20;
	}

	/* Bind explicitly so we can include our own source port in every UDP
	 * payload and let the upstream servers verify traffic arrived from the
	 * proxy's socket rather than directly from this client socket. */
	struct sockaddr_in local_udp;
	init_loopback_sa(&local_udp, 0);
	if (bind(u, (struct sockaddr *)&local_udp, sizeof(local_udp)) < 0) {
		perror("bind udp");
		return 29;
	}
	socklen_t local_len = sizeof(local_udp);
	if (getsockname(u, (struct sockaddr *)&local_udp, &local_len) < 0) {
		perror("getsockname udp");
		return 30;
	}
	unsigned int client_port = ntohs(local_udp.sin_port);

	const char *tags[5] = {"u1", "u2", "b0", "b1", "b2"};
	char msgs[5][32];
	size_t msg_lens[5];
	struct sockaddr_in udp_sa[5], udp_orig[5];
	for (int i = 0; i < 5; i++) {
		int len = snprintf(msgs[i], sizeof(msgs[i]), "%s:%u", tags[i], client_port);
		if (len <= 0 || (size_t)len >= sizeof(msgs[i]))
			return 31;
		msg_lens[i] = (size_t)len;
		init_loopback_sa(&udp_sa[i], udp_ports[i]);
		udp_orig[i] = udp_sa[i];
	}

	/* 1) sendto */
	if (do_sendto(use_sc, u, msgs[0], msg_lens[0], 0,
		      (struct sockaddr *)&udp_sa[0], sizeof(udp_sa[0])) != (ssize_t)msg_lens[0]) {
		perror("sendto");
		return 21;
	}
	if (check_sockaddr_unchanged(&udp_sa[0], &udp_orig[0], "sendto") < 0)
		return 22;

	/* 2) sendmsg */
	struct iovec iov2 = {.iov_base = msgs[1], .iov_len = msg_lens[1]};
	struct msghdr hdr = {0};
	hdr.msg_name = &udp_sa[1];
	hdr.msg_namelen = sizeof(udp_sa[1]);
	hdr.msg_iov = &iov2;
	hdr.msg_iovlen = 1;
	if (do_sendmsg(use_sc, u, &hdr, 0) != (ssize_t)msg_lens[1]) {
		perror("sendmsg");
		return 23;
	}
	if (check_sockaddr_unchanged(&udp_sa[1], &udp_orig[1], "sendmsg") < 0)
		return 24;

	/* 3) sendmmsg batch (3 distinct destinations to exercise compat_mmsghdr batching) */
	struct iovec iovs[3];
	struct mmsghdr vec[3];
	memset(vec, 0, sizeof(vec));
	for (int i = 0; i < 3; i++) {
		iovs[i].iov_base = msgs[i + 2];
		iovs[i].iov_len = msg_lens[i + 2];
		vec[i].msg_hdr.msg_name = &udp_sa[i + 2];
		vec[i].msg_hdr.msg_namelen = sizeof(udp_sa[i + 2]);
		vec[i].msg_hdr.msg_iov = &iovs[i];
		vec[i].msg_hdr.msg_iovlen = 1;
	}
	if (do_sendmmsg(use_sc, u, vec, 3, 0) != 3) {
		perror("sendmmsg");
		return 25;
	}
	for (int i = 0; i < 3; i++) {
		if (check_sockaddr_unchanged(&udp_sa[i + 2], &udp_orig[i + 2], "sendmmsg") < 0)
			return 26;
	}

	/* Receive all 5 distinct echoed UDP datagrams. */
	unsigned int seen_mask = 0;
	for (int i = 0; i < 5; i++) {
		char buf[64];
		if (wait_readable(u, 5000) < 0) {
			fprintf(stderr, "udp recv %d timeout\n", i);
			return 28;
		}
		ssize_t r = recv(u, buf, sizeof(buf) - 1, 0);
		if (r <= 0) {
			fprintf(stderr, "udp recv %d got %zd (errno=%d)\n", i, r, errno);
			return 27;
		}
		buf[r] = '\0';
		int matched = -1;
		for (int j = 0; j < 5; j++) {
			if (strcmp(buf, msgs[j]) == 0) {
				matched = j;
				break;
			}
		}
		if (matched < 0 || (seen_mask & (1U << matched)) != 0) {
			fprintf(stderr, "udp recv %d unexpected payload '%s'\n", i, buf);
			return 32;
		}
		seen_mask |= 1U << matched;
	}
	close(u);
	return 0;
}
