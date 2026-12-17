#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static struct sockaddr_in make_v4(const char *ip, uint16_t port)
{
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) {
		fprintf(stderr, "inet_pton(%s) failed\n", ip);
		exit(2);
	}
	return sa;
}

static int check_peer_v4(int fd, const struct sockaddr_in *want, const char *label)
{
	struct sockaddr_in got;
	socklen_t len = sizeof(got);

	memset(&got, 0xcc, sizeof(got));
	if (getpeername(fd, (struct sockaddr *)&got, &len) < 0) {
		fprintf(stderr, "%s: getpeername failed: %s\n", label, strerror(errno));
		return -1;
	}
	if (len != sizeof(got) || got.sin_family != want->sin_family ||
	    got.sin_port != want->sin_port ||
	    got.sin_addr.s_addr != want->sin_addr.s_addr) {
		char got_ip[INET_ADDRSTRLEN], want_ip[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &got.sin_addr, got_ip, sizeof(got_ip));
		inet_ntop(AF_INET, &want->sin_addr, want_ip, sizeof(want_ip));
		fprintf(stderr, "%s: peer mismatch got=%s:%u(len=%u) want=%s:%u\n",
			label, got_ip, ntohs(got.sin_port), (unsigned)len,
			want_ip, ntohs(want->sin_port));
		return -1;
	}
	return 0;
}

static int check_truncation_v4(int fd, const struct sockaddr_in *want)
{
	unsigned char buf[sizeof(struct sockaddr_in)];
	socklen_t len = 4;

	memset(buf, 0xaa, sizeof(buf));
	if (getpeername(fd, (struct sockaddr *)buf, &len) < 0) {
		perror("getpeername truncated");
		return -1;
	}
	if (len != sizeof(struct sockaddr_in)) {
		fprintf(stderr, "truncated len=%u want %zu\n", (unsigned)len,
			sizeof(struct sockaddr_in));
		return -1;
	}
	if (memcmp(buf, want, 4) != 0) {
		fprintf(stderr, "truncated prefix bytes mismatch\n");
		return -1;
	}
	for (size_t i = 4; i < sizeof(buf); i++) {
		if (buf[i] != 0xaa) {
			fprintf(stderr, "truncated write overflowed at byte %zu\n", i);
			return -1;
		}
	}

	/* Zero-length buffer must still return full address length without writing. */
	memset(buf, 0x55, sizeof(buf));
	len = 0;
	if (getpeername(fd, (struct sockaddr *)buf, &len) < 0) {
		perror("getpeername zero-len");
		return -1;
	}
	if (len != sizeof(struct sockaddr_in) || buf[0] != 0x55) {
		fprintf(stderr, "zero-len getpeername failed: len=%u buf[0]=%#x\n",
			(unsigned)len, buf[0]);
		return -1;
	}
	return 0;
}

static int wait_nonblock_connect(int fd)
{
	struct pollfd pfd = {.fd = fd, .events = POLLOUT};
	int err = 0;
	socklen_t errlen = sizeof(err);

	if (poll(&pfd, 1, 5000) != 1) {
		fprintf(stderr, "poll for nonblock connect failed\n");
		return -1;
	}
	if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) < 0 || err != 0) {
		fprintf(stderr, "nonblock connect SO_ERROR=%d\n", err);
		return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc != 5) {
		fprintf(stderr, "usage: %s <proxied-tcp-port> <direct-tcp-port> <proxied-udp-port> <direct-udp-port>\n",
			argv[0]);
		return 2;
	}
	uint16_t proxied_tcp_port = (uint16_t)atoi(argv[1]);
	uint16_t direct_tcp_port = (uint16_t)atoi(argv[2]);
	uint16_t proxied_udp_port = (uint16_t)atoi(argv[3]);
	uint16_t direct_udp_port = (uint16_t)atoi(argv[4]);

	/* 127.0.0.10 is proxied (ignore_local=false, not blacklisted);
	 * 127.0.0.20 is blacklisted so it connects directly. */
	struct sockaddr_in proxied_tcp = make_v4("127.0.0.10", proxied_tcp_port);
	struct sockaddr_in direct_tcp = make_v4("127.0.0.20", direct_tcp_port);
	struct sockaddr_in proxied_udp = make_v4("127.0.0.10", proxied_udp_port);
	struct sockaddr_in direct_udp = make_v4("127.0.0.20", direct_udp_port);

	/* 1) Blocking TCP connect + truncation + zero-len + ENOTCONN check. */
	int s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0)
		return 10;
	{
		struct sockaddr_in tmp;
		socklen_t len = sizeof(tmp);
		if (getpeername(s, (struct sockaddr *)&tmp, &len) == 0 || errno != ENOTCONN) {
			fprintf(stderr, "unconnected getpeername did not fail with ENOTCONN\n");
			return 11;
		}
	}
	if (connect(s, (struct sockaddr *)&proxied_tcp, sizeof(proxied_tcp)) < 0) {
		perror("connect proxied tcp");
		return 12;
	}
	if (check_peer_v4(s, &proxied_tcp, "blocking tcp") < 0)
		return 13;
	if (check_truncation_v4(s, &proxied_tcp) < 0)
		return 14;
	close(s);

	/* 2) Non-blocking TCP connect (EINPROGRESS), including repeat connect()
	 * returning 0 / EISCONN, repeat connect() with a direct target, and
	 * TCP AF_UNSPEC disconnect + reconnect. */
	s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	if (s < 0)
		return 20;
	int rc = connect(s, (struct sockaddr *)&proxied_tcp, sizeof(proxied_tcp));
	if (rc < 0 && errno != EINPROGRESS) {
		perror("nonblock connect");
		return 21;
	}
	if (rc < 0 && wait_nonblock_connect(s) < 0)
		return 22;
	/* Repeat connect() after EINPROGRESS completes: Linux returns 0 while
	 * keeping the first connection; getpeername must still return proxied_tcp. */
	rc = connect(s, (struct sockaddr *)&proxied_tcp, sizeof(proxied_tcp));
	if (rc < 0 && errno != EISCONN) {
		perror("repeat nonblock connect");
		return 23;
	}
	if (check_peer_v4(s, &proxied_tcp, "nonblock tcp after repeat connect") < 0)
		return 24;
	/* Third connect() returns EISCONN and must keep peer intact. */
	if (connect(s, (struct sockaddr *)&direct_tcp, sizeof(direct_tcp)) == 0 ||
	    errno != EISCONN) {
		fprintf(stderr, "third tcp connect did not fail with EISCONN (errno=%d)\n", errno);
		return 25;
	}
	if (check_peer_v4(s, &proxied_tcp, "nonblock tcp after EISCONN") < 0)
		return 26;
	/* TCP AF_UNSPEC disconnect (even 2-byte addrlen) clears peer and allows reconnect. */
	{
		sa_family_t unspec_fam = AF_UNSPEC;
		struct sockaddr_in tmp;
		socklen_t len = sizeof(tmp);

		if (connect(s, (struct sockaddr *)&unspec_fam, sizeof(unspec_fam)) < 0) {
			perror("tcp AF_UNSPEC disconnect");
			return 27;
		}
		if (getpeername(s, (struct sockaddr *)&tmp, &len) == 0 || errno != ENOTCONN) {
			fprintf(stderr, "disconnected tcp getpeername did not fail with ENOTCONN\n");
			return 28;
		}
		rc = connect(s, (struct sockaddr *)&direct_tcp, sizeof(direct_tcp));
		if (rc < 0 && errno != EINPROGRESS) {
			perror("tcp reconnect direct after AF_UNSPEC");
			return 29;
		}
		if (rc < 0 && wait_nonblock_connect(s) < 0)
			return 29;
		if (check_peer_v4(s, &direct_tcp, "tcp direct after AF_UNSPEC") < 0)
			return 29;
	}
	close(s);

	/* 2b) Non-blocking TCP EINPROGRESS -> wait -> repeat connect() with a
	 * different (direct) address: Linux returns 0 keeping the first proxied
	 * connection, so getpeername must still return proxied_tcp. */
	s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	if (s < 0)
		return 90;
	rc = connect(s, (struct sockaddr *)&proxied_tcp, sizeof(proxied_tcp));
	if (rc < 0 && errno != EINPROGRESS)
		return 91;
	if (rc < 0 && wait_nonblock_connect(s) < 0)
		return 92;
	rc = connect(s, (struct sockaddr *)&direct_tcp, sizeof(direct_tcp));
	if (rc < 0 && errno != EISCONN)
		return 93;
	if (check_peer_v4(s, &proxied_tcp, "nonblock tcp repeat with direct addr") < 0)
		return 94;
	close(s);

	/* 3) dup BEFORE connect (non-blocking): fd2 connects, fd1 repeats connect,
	 * both see original peer. */
	int fd1 = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	if (fd1 < 0)
		return 30;
	int fd2 = dup(fd1);
	if (fd2 < 0)
		return 31;
	rc = connect(fd2, (struct sockaddr *)&proxied_tcp, sizeof(proxied_tcp));
	if (rc < 0 && errno != EINPROGRESS) {
		perror("dup-before-connect");
		return 32;
	}
	if (rc < 0 && wait_nonblock_connect(fd2) < 0)
		return 32;
	rc = connect(fd1, (struct sockaddr *)&proxied_tcp, sizeof(proxied_tcp));
	if (rc < 0 && errno != EISCONN)
		return 32;
	if (check_peer_v4(fd1, &proxied_tcp, "dup-before-connect fd1") < 0 ||
	    check_peer_v4(fd2, &proxied_tcp, "dup-before-connect fd2") < 0)
		return 33;
	close(fd2);
	close(fd1);

	/* 4) fork BEFORE connect: child connects, parent calls getpeername. */
	int ffd = socket(AF_INET, SOCK_STREAM, 0);
	if (ffd < 0)
		return 40;
	pid_t pid = fork();
	if (pid < 0)
		return 41;
	if (pid == 0) {
		if (connect(ffd, (struct sockaddr *)&proxied_tcp, sizeof(proxied_tcp)) < 0)
			_exit(42);
		_exit(0);
	}
	int status = 0;
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
		return 43;
	if (check_peer_v4(ffd, &proxied_tcp, "fork-before-connect parent") < 0)
		return 44;
	close(ffd);

	/* 5) Direct (blacklisted) TCP connect must return genuine direct peer untouched. */
	s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0)
		return 50;
	if (connect(s, (struct sockaddr *)&direct_tcp, sizeof(direct_tcp)) < 0) {
		perror("direct tcp connect");
		return 51;
	}
	if (check_peer_v4(s, &direct_tcp, "direct tcp") < 0)
		return 52;
	close(s);

	/* 6) UDP connect -> getpeername -> AF_UNSPEC dissolve -> direct reconnect -> proxied reconnect -> DNS connect. */
	int u = socket(AF_INET, SOCK_DGRAM, 0);
	if (u < 0)
		return 60;
	if (connect(u, (struct sockaddr *)&proxied_udp, sizeof(proxied_udp)) < 0) {
		perror("udp connect proxied");
		return 61;
	}
	if (check_peer_v4(u, &proxied_udp, "udp proxied") < 0)
		return 62;

	/* Dissolve via AF_UNSPEC. */
	struct sockaddr unspec;
	memset(&unspec, 0, sizeof(unspec));
	unspec.sa_family = AF_UNSPEC;
	if (connect(u, &unspec, sizeof(unspec)) < 0) {
		perror("udp dissolve");
		return 63;
	}
	{
		struct sockaddr_in tmp;
		socklen_t len = sizeof(tmp);
		if (getpeername(u, (struct sockaddr *)&tmp, &len) == 0 || errno != ENOTCONN) {
			fprintf(stderr, "dissolved udp getpeername did not fail with ENOTCONN\n");
			return 64;
		}
	}

	/* Reconnect directly to blacklisted UDP endpoint (must not be polluted). */
	if (connect(u, (struct sockaddr *)&direct_udp, sizeof(direct_udp)) < 0) {
		perror("udp connect direct");
		return 65;
	}
	if (check_peer_v4(u, &direct_udp, "udp direct after dissolve") < 0)
		return 66;

	/* Reconnect back to proxied UDP, then directly overwrite with direct UDP without AF_UNSPEC. */
	if (connect(u, (struct sockaddr *)&proxied_udp, sizeof(proxied_udp)) < 0) {
		perror("udp reconnect proxied");
		return 67;
	}
	if (check_peer_v4(u, &proxied_udp, "udp reconnected proxied") < 0)
		return 68;
	if (connect(u, (struct sockaddr *)&direct_udp, sizeof(direct_udp)) < 0) {
		perror("udp overwrite direct");
		return 69;
	}
	if (check_peer_v4(u, &direct_udp, "udp overwritten direct") < 0)
		return 70;

	/* DNS UDP connect (port 53) leaves sockaddr rewritten in place yet restores getpeername. */
	struct sockaddr_in dns_sa = make_v4("8.8.8.8", 53);
	struct sockaddr_in dns_orig = dns_sa;
	if (connect(u, (struct sockaddr *)&dns_sa, sizeof(dns_sa)) < 0) {
		perror("udp connect dns");
		return 71;
	}
	if (ntohs(dns_sa.sin_port) == 53) {
		fprintf(stderr, "dns connect did not leave rewrite in place\n");
		return 72;
	}
	if (check_peer_v4(u, &dns_orig, "udp dns connect") < 0)
		return 73;
	close(u);

	/* 7) IPv4-mapped IPv6 TCP connect preserves AF_INET6 sockaddr_in6. */
	int s6 = socket(AF_INET6, SOCK_STREAM, 0);
	if (s6 >= 0) {
		int v6only = 0;
		(void)setsockopt(s6, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
		struct sockaddr_in6 sa6, got6;
		socklen_t len6 = sizeof(got6);

		memset(&sa6, 0, sizeof(sa6));
		sa6.sin6_family = AF_INET6;
		sa6.sin6_port = htons(proxied_tcp_port);
		if (inet_pton(AF_INET6, "::ffff:127.0.0.10", &sa6.sin6_addr) == 1 &&
		    connect(s6, (struct sockaddr *)&sa6, sizeof(sa6)) == 0) {
			if (getpeername(s6, (struct sockaddr *)&got6, &len6) < 0 ||
			    len6 != sizeof(got6) || got6.sin6_family != AF_INET6 ||
			    got6.sin6_port != sa6.sin6_port ||
			    memcmp(&got6.sin6_addr, &sa6.sin6_addr, sizeof(sa6.sin6_addr)) != 0) {
				fprintf(stderr, "v4-mapped IPv6 getpeername mismatch\n");
				close(s6);
				return 80;
			}
		}
		close(s6);
	}

	return 0;
}
