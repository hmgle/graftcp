#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/net.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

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
	if (argc != 5) {
		fprintf(stderr, "usage: %s <direct|socketcall> <tcp-port> <udp-port> <tcp-proxy-port>\n", argv[0]);
		return 2;
	}
	int use_sc = strcmp(argv[1], "socketcall") == 0;
	int tcp_port = atoi(argv[2]);
	int udp_port = atoi(argv[3]);
	int tcp_proxy_port = atoi(argv[4]);

	struct sockaddr_in tcp_sa, tcp_orig;
	memset(&tcp_sa, 0, sizeof(tcp_sa));
	tcp_sa.sin_family = AF_INET;
	tcp_sa.sin_port = htons((uint16_t)tcp_port);
	tcp_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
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
	ssize_t n = read(dup_fd, reply, sizeof(reply) - 1);
	if (n <= 0 || strcmp(reply, req) != 0) {
		fprintf(stderr, "tcp reply mismatch: got %zd (%s)\n", n, reply);
		return 15;
	}
	close(dup_fd);

	struct sockaddr_in udp_sa, udp_orig;
	memset(&udp_sa, 0, sizeof(udp_sa));
	udp_sa.sin_family = AF_INET;
	udp_sa.sin_port = htons((uint16_t)udp_port);
	udp_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	udp_orig = udp_sa;

	int u = do_socket(use_sc, AF_INET, SOCK_DGRAM, 0);
	if (u < 0) {
		perror("socket udp");
		return 20;
	}

	/* 1) sendto */
	if (do_sendto(use_sc, u, "u1", 2, 0, (struct sockaddr *)&udp_sa, sizeof(udp_sa)) != 2) {
		perror("sendto");
		return 21;
	}
	if (check_sockaddr_unchanged(&udp_sa, &udp_orig, "sendto") < 0)
		return 22;

	/* 2) sendmsg */
	char m2[] = "u2";
	struct iovec iov2 = {.iov_base = m2, .iov_len = 2};
	struct msghdr hdr = {0};
	hdr.msg_name = &udp_sa;
	hdr.msg_namelen = sizeof(udp_sa);
	hdr.msg_iov = &iov2;
	hdr.msg_iovlen = 1;
	if (do_sendmsg(use_sc, u, &hdr, 0) != 2) {
		perror("sendmsg");
		return 23;
	}
	if (check_sockaddr_unchanged(&udp_sa, &udp_orig, "sendmsg") < 0)
		return 24;

	/* 3) sendmmsg batch (3 distinct sockaddr buffers to exercise compat_mmsghdr batching) */
	struct sockaddr_in batch_sa[3] = {udp_orig, udp_orig, udp_orig};
	char payloads[3][3] = {"b0", "b1", "b2"};
	struct iovec iovs[3];
	struct mmsghdr vec[3];
	memset(vec, 0, sizeof(vec));
	for (int i = 0; i < 3; i++) {
		iovs[i].iov_base = payloads[i];
		iovs[i].iov_len = 2;
		vec[i].msg_hdr.msg_name = &batch_sa[i];
		vec[i].msg_hdr.msg_namelen = sizeof(batch_sa[i]);
		vec[i].msg_hdr.msg_iov = &iovs[i];
		vec[i].msg_hdr.msg_iovlen = 1;
	}
	if (do_sendmmsg(use_sc, u, vec, 3, 0) != 3) {
		perror("sendmmsg");
		return 25;
	}
	for (int i = 0; i < 3; i++) {
		if (check_sockaddr_unchanged(&batch_sa[i], &udp_orig, "sendmmsg") < 0)
			return 26;
	}

	/* Receive all 5 echoed UDP datagrams. */
	for (int i = 0; i < 5; i++) {
		char buf[16];
		ssize_t r = recv(u, buf, sizeof(buf), 0);
		if (r != 2) {
			fprintf(stderr, "udp recv %d got %zd (errno=%d)\n", i, r, errno);
			return 27;
		}
	}
	close(u);
	return 0;
}
