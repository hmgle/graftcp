/*
 * graftcp
 * Copyright (C) 2016, 2018-2026 Hmgle <dustgle@gmail.com>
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
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <stddef.h>
#include <pwd.h>
#include <grp.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/uio.h>
#include <netinet/udp.h>
#include <linux/net.h>
#include <linux/version.h>
#if !defined(DISABLE_SECCOMP_BPF) && LINUX_VERSION_CODE >= KERNEL_VERSION(4, 8, 0)
#define ENABLE_SECCOMP_BPF
#endif
#ifdef ENABLE_SECCOMP_BPF
#include <linux/audit.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#endif /* ifdef ENABLE_SECCOMP_BPF */

#include "graftcp.h"
#include "cidr-trie.h"

/* Values from the Linux UAPI, also usable with older C library headers. */
#define GRAFTCP_CLOSE_RANGE_UNSHARE (1U << 1)
#define GRAFTCP_CLOSE_RANGE_CLOEXEC (1U << 2)

#ifndef PTRACE_O_EXITKILL
/* glibc declares this option as an enum, so use its Linux ABI value. */
#define PTRACE_O_EXITKILL (1U << 20)
#endif

#ifndef SYS_SENDMMSG
#define SYS_SENDMMSG 20
#endif

extern char **environ;

#define UDP_RESERVE_TOKEN_MASK 0xffffffffULL
#define UDP_RESERVE_NO_FINISH  (1ULL << 32)
#define UDP_RESERVE_PINNED     (1ULL << 33)

extern uint32_t mgraftcp_register_connect(int family, const void *addr,
					  uint16_t port);
extern uint64_t mgraftcp_reserve_udp(int family, const void *addr,
				     uint16_t port, int may_retain);
extern void mgraftcp_forget_connect(uint32_t token);
extern void mgraftcp_finish_udp_rewrite(uint32_t token, int rewritten);
extern void mgraftcp_start_udp_use(uint32_t token);
extern int mgraftcp_start_exposed_udp_use(uint32_t token);
extern void mgraftcp_finish_udp_use(uint32_t token, int accepted);

static const uint16_t DEFAULT_LOCAL_PORT = 2233;

static struct tracer_ctx g_tracer = {
	.ignore_local = true,
	.root_pid = -1,
	.startup_fd = -1,
};

static void child_write_str(const char *s)
{
	size_t len = 0;

	while (s[len] != '\0')
		len++;
	while (len > 0) {
		ssize_t written = write(STDERR_FILENO, s, len);

		if (written <= 0)
			return;
		s += written;
		len -= (size_t)written;
	}
}

static void child_write_errno(int err)
{
	char buf[32];
	size_t pos = sizeof(buf);
	unsigned int val = err < 0 ? (unsigned int)-err : (unsigned int)err;

	buf[--pos] = '\0';
	if (val == 0) {
		buf[--pos] = '0';
	} else {
		while (val > 0 && pos > 0) {
			buf[--pos] = (char)('0' + (val % 10));
			val /= 10;
		}
	}
	child_write_str(&buf[pos]);
}

static void child_die_errno(const char *what)
{
	int err = errno;

	child_write_str("graftcp: ");
	child_write_str(what);
	child_write_str(" failed: errno ");
	child_write_errno(err);
	child_write_str("\n");
	_exit(err == 0 ? 1 : err);
}

static bool port_matches(uint16_t port, uint16_t expected)
{
	return expected != 0 && ntohs(port) == expected;
}

static bool is_loopback4(uint32_t ip)
{
	return (ntohl(ip) & 0xff000000U) == 0x7f000000U;
}

static bool is_internal_proxy_endpoint4(const struct tracer_ctx *ctx,
					const struct sockaddr_in *sa,
					bool stream)
{
	if (!is_loopback4(sa->sin_addr.s_addr) && sa->sin_addr.s_addr != 0)
		return false;
	if (stream)
		return port_matches(sa->sin_port, ctx->local_port);
	return port_matches(sa->sin_port, ctx->dns_port) ||
	       port_matches(sa->sin_port, ctx->udp_port);
}

static bool is_internal_proxy_endpoint6(const struct tracer_ctx *ctx,
					const struct sockaddr_in6 *sa6,
					bool stream)
{
	const struct in6_addr *addr = &sa6->sin6_addr;
	uint32_t mapped4;

	if (IN6_IS_ADDR_LOOPBACK(addr) || IN6_IS_ADDR_UNSPECIFIED(addr)) {
		if (stream)
			return port_matches(sa6->sin6_port, ctx->local_port);
		return port_matches(sa6->sin6_port, ctx->dns6_port);
	}
	if (IN6_IS_ADDR_V4MAPPED(addr)) {
		memcpy(&mapped4, addr->s6_addr + 12, sizeof(mapped4));
		if (!is_loopback4(mapped4) && mapped4 != 0)
			return false;
		if (stream)
			return port_matches(sa6->sin6_port, ctx->local_port);
		return port_matches(sa6->sin6_port, ctx->dns_port) ||
		       port_matches(sa6->sin6_port, ctx->udp_port);
	}
	return false;
}

static void build_loopback_sockaddr4(struct sockaddr_in *sa, uint32_t token,
				     uint16_t port)
{
	memset(sa, 0, sizeof(*sa));
	sa->sin_family = AF_INET;
	sa->sin_port = htons(port);
	sa->sin_addr.s_addr = htonl(token);
}

static void build_loopback_sockaddr6(struct sockaddr_in6 *sa6, uint32_t token,
				     uint16_t port)
{
	uint32_t token_network = htonl(token);

	memset(sa6, 0, sizeof(*sa6));
	sa6->sin6_family = AF_INET6;
	sa6->sin6_port = htons(port);
	sa6->sin6_addr.s6_addr[10] = 0xff;
	sa6->sin6_addr.s6_addr[11] = 0xff;
	memcpy(sa6->sin6_addr.s6_addr + 12, &token_network,
	       sizeof(token_network));
}

static void build_dns_sockaddr6(struct sockaddr_in6 *sa6, uint16_t port)
{
	memset(sa6, 0, sizeof(*sa6));
	sa6->sin6_family = AF_INET6;
	sa6->sin6_port = htons(port);
	sa6->sin6_addr.s6_addr[15] = 1;
}

static bool ip4_is_ignore(const struct tracer_ctx *ctx, uint32_t ip);
static bool ip6_is_ignore(const struct tracer_ctx *ctx, const uint8_t *ip);

union inet_sockaddr {
	struct sockaddr_in v4;
	struct sockaddr_in6 v6;
};

/* dest_endpoint holds a tracee's destination sockaddr in raw binary form. */
struct dest_endpoint {
	sa_family_t family;
	union inet_sockaddr sa;
	socklen_t len;
	uint16_t port;
};

/* Build the local DNS proxy sockaddr when dest is a UDP/53 query and DNS
 * proxying is enabled. Returns the rewritten sockaddr byte length, or 0 when
 * dest is not rewritten as DNS.
 * Native IPv6 queries route to [::1]:DNS_PROXY_PORT6 when bound; IPv4,
 * IPv4-mapped IPv6, and unbound-IPv6 queries route to 127.0.0.1 /
 * ::ffff:127.0.0.1 on DNS_PROXY_PORT.
 * Invariant (enforced by client_prepare): DNS_PROXY_PORT6 != 0 implies
 * DNS_PROXY_PORT != 0. */
static size_t build_dns_rewrite_sockaddr(const struct tracer_ctx *ctx,
					 const struct dest_endpoint *dest,
					 union inet_sockaddr *out)
{
	if (ctx->dns_port == 0 || dest->port != 53)
		return 0;
	if (dest->family == AF_INET) {
		build_loopback_sockaddr4(&out->v4, INADDR_LOOPBACK,
					 ctx->dns_port);
		return sizeof(out->v4);
	}
	if (dest->family != AF_INET6)
		return 0;
	if (ctx->dns6_port != 0 &&
	    !IN6_IS_ADDR_V4MAPPED(&dest->sa.v6.sin6_addr))
		build_dns_sockaddr6(&out->v6, ctx->dns6_port);
	else
		build_loopback_sockaddr6(&out->v6, INADDR_LOOPBACK,
					 ctx->dns_port);
	return sizeof(out->v6);
}

static const void *dest_raw_ip(const struct dest_endpoint *dest)
{
	if (dest->family == AF_INET)
		return &dest->sa.v4.sin_addr;
	return &dest->sa.v6.sin6_addr;
}

/* Format dest IP only on error paths, avoiding inet_ntop on the hot path. */
static const char *format_dest_ip(const struct dest_endpoint *dest,
				  char buf[INET6_ADDRSTRLEN])
{
	if (inet_ntop(dest->family, dest_raw_ip(dest), buf, INET6_ADDRSTRLEN) == NULL)
		return "?";
	return buf;
}

static bool parse_dest_endpoint_buf(struct dest_endpoint *out, size_t read_len)
{
	out->family = out->sa.v4.sin_family;
	switch (out->family) {
	case AF_INET:
		out->len = sizeof(out->sa.v4);
		out->port = ntohs(out->sa.v4.sin_port);
		return out->port != 0;
	case AF_INET6:
		if (read_len < sizeof(out->sa.v6))
			return false;
		out->len = sizeof(out->sa.v6);
		out->port = ntohs(out->sa.v6.sin6_port);
		return out->port != 0;
	default:
		return false;
	}
}

/* read_dest_endpoint reads a sockaddr in a single memory operation. */
static bool read_dest_endpoint(struct tracer_ctx *ctx, struct proc_info *pinfp,
			       unsigned long addr, int addrlen,
			       struct dest_endpoint *out)
{
	size_t read_len;

	if (addr == 0 || addrlen < (int)sizeof(out->sa.v4) ||
	    addrlen > (int)sizeof(struct sockaddr_storage))
		return false;
	read_len = addrlen >= (int)sizeof(out->sa.v6) ?
		   sizeof(out->sa.v6) : sizeof(out->sa.v4);
	if (getdata(&ctx->ops, pinfp, addr, &out->sa, read_len) < 0)
		return false;

	return parse_dest_endpoint_buf(out, read_len);
}

/* dest_is_internal_proxy reports whether dest names one of the embedded
 * loopback proxy listeners we just installed, so we don't recurse into
 * ourselves.
 */
static bool dest_is_internal_proxy(const struct tracer_ctx *ctx,
				   const struct dest_endpoint *dest, bool stream)
{
	if (dest->family == AF_INET)
		return is_internal_proxy_endpoint4(ctx, &dest->sa.v4, stream);
	return is_internal_proxy_endpoint6(ctx, &dest->sa.v6, stream);
}

/* Returns the loopback token when dest addresses the embedded generic UDP
 * proxy listener, or 0 otherwise. */
static uint32_t dest_internal_udp_token(const struct tracer_ctx *ctx,
					const struct dest_endpoint *dest)
{
	uint32_t raw;

	if (ctx->udp_port == 0 || dest->port != ctx->udp_port)
		return 0;
	if (dest->family == AF_INET) {
		raw = dest->sa.v4.sin_addr.s_addr;
	} else if (dest->family == AF_INET6 &&
		   IN6_IS_ADDR_V4MAPPED(&dest->sa.v6.sin6_addr)) {
		memcpy(&raw, dest->sa.v6.sin6_addr.s6_addr + 12, sizeof(raw));
	} else {
		return 0;
	}
	return is_loopback4(raw) ? ntohl(raw) : 0;
}

/* dest_is_in_ignore_list reports whether dest's address is on the user-supplied
 * blacklist or outside the user-supplied whitelist.
 */
static bool dest_is_in_ignore_list(const struct tracer_ctx *ctx,
				   const struct dest_endpoint *dest)
{
	if (dest->family == AF_INET)
		return ip4_is_ignore(ctx, dest->sa.v4.sin_addr.s_addr);
	return ip6_is_ignore(ctx, dest->sa.v6.sin6_addr.s6_addr);
}

static void build_loopback_token_sockaddr(const struct dest_endpoint *dest,
					  uint32_t token, uint16_t loopback_port,
					  union inet_sockaddr *out)
{
	if (dest->family == AF_INET)
		build_loopback_sockaddr4(&out->v4, token, loopback_port);
	else
		build_loopback_sockaddr6(&out->v6, token, loopback_port);
}

/* write_loopback_token rewrites the tracee's destination sockaddr at addr to
 * point at the loopback token.
 */
static bool write_loopback_token(struct tracer_ctx *ctx, struct proc_info *pinfp,
				 unsigned long addr,
				 const struct dest_endpoint *dest,
				 uint32_t token, uint16_t loopback_port,
				 union inet_sockaddr *proxy_sa_out)
{
	union inet_sockaddr proxy_sa;

	build_loopback_token_sockaddr(dest, token, loopback_port, &proxy_sa);
	if (putdata(&ctx->ops, pinfp, addr, &proxy_sa, (size_t)dest->len) != 0)
		return false;
	if (proxy_sa_out != NULL)
		*proxy_sa_out = proxy_sa;
	return true;
}

static int load_ip_file(const char *path, cidr_trie_t **trie)
{
	FILE *f;
	char *line = NULL;
	size_t len = 0;
	ssize_t read;
	unsigned int line_no = 0;

	f = fopen(path, "r");
	if (f == NULL) {
		perror("fopen");
		return -1;
	}
	if (*trie == NULL) {
		*trie = cidr_trie_new();
		if (*trie == NULL) {
			perror("calloc");
			fclose(f);
			return -1;
		}
	}
	while ((read = getline(&line, &len, f)) != -1) {
		char *entry = line;
		char *comment;
		size_t entry_len;

		line_no++;
		comment = strchr(entry, '#');
		if (comment != NULL)
			*comment = '\0';
		while (*entry != '\0' && isspace((unsigned char)*entry))
			entry++;
		entry_len = strlen(entry);
		while (entry_len > 0 && isspace((unsigned char)entry[entry_len - 1]))
			entry[--entry_len] = '\0';

		/* skip empty/comment lines; let the parser validate the rest */
		if (entry_len == 0)
			continue;
		if (cidr_trie_insert_str(*trie, entry, 1) < 0)
			fprintf(stderr, "%s:%u: invalid CIDR entry: %s\n",
				path, line_no, entry);
	}
	free(line);
	fclose(f);
	return 0;
}

static bool ip4_is_ignore(const struct tracer_ctx *ctx, uint32_t ip)
{
	uint32_t host_ip = ntohl(ip);

	if (ctx->ignore_local &&
	    ((host_ip & 0xff000000U) == 0x7f000000U || host_ip == 0))
		return true;
	if (ctx->blacklist_ip && cidr4_trie_lookup(ctx->blacklist_ip, host_ip))
		return true;
	if (ctx->whitelist_ip && !cidr4_trie_lookup(ctx->whitelist_ip, host_ip))
		return true;
	return false;
}

static bool ip6_is_ignore(const struct tracer_ctx *ctx, const uint8_t *ip)
{
	struct in6_addr addr;

	memcpy(&addr, ip, sizeof(addr));
	if (IN6_IS_ADDR_V4MAPPED(&addr)) {
		uint32_t v4, host_v4;

		memcpy(&v4, ip + 12, sizeof(v4));
		host_v4 = ntohl(v4);
		if (ctx->ignore_local &&
		    ((host_v4 & 0xff000000U) == 0x7f000000U || host_v4 == 0))
			return true;
		if (ctx->blacklist_ip &&
		    (cidr4_trie_lookup(ctx->blacklist_ip, host_v4) ||
		     cidr6_trie_lookup(ctx->blacklist_ip, ip)))
			return true;
		if (ctx->whitelist_ip &&
		    !(cidr4_trie_lookup(ctx->whitelist_ip, host_v4) ||
		      cidr6_trie_lookup(ctx->whitelist_ip, ip)))
			return true;
		return false;
	}
	if (ctx->ignore_local &&
	    (IN6_IS_ADDR_LOOPBACK(&addr) || IN6_IS_ADDR_UNSPECIFIED(&addr)))
		return true;
	if (ctx->blacklist_ip && cidr6_trie_lookup(ctx->blacklist_ip, ip))
		return true;
	if (ctx->whitelist_ip && !cidr6_trie_lookup(ctx->whitelist_ip, ip))
		return true;
	return false;
}

enum tracer_syscall {
	TRACER_SYS_NONE = 0,
	TRACER_SYS_SOCKET,
	TRACER_SYS_CONNECT,
	TRACER_SYS_GETPEERNAME,
	TRACER_SYS_SENDTO,
	TRACER_SYS_SENDMSG,
	TRACER_SYS_SENDMMSG,
	TRACER_SYS_SETSOCKOPT,
	TRACER_SYS_CLOSE,
	TRACER_SYS_CLONE,
	TRACER_SYS_CLONE3,
	TRACER_SYS_FORK,
	TRACER_SYS_VFORK,
	TRACER_SYS_UNSHARE,
	TRACER_SYS_IOCTL,
	TRACER_SYS_CLOSE_RANGE,
	TRACER_SYS_DUP,
	TRACER_SYS_DUP2,
	TRACER_SYS_DUP3,
	TRACER_SYS_FCNTL,
	TRACER_SYS_SOCKETCALL,
};

#if defined(__x86_64__) && !defined(__ILP32__)
#define GRAFTCP_COMPAT_ABI TRACEE_ABI_I386
#define GRAFTCP_HAS_SOCKETCALL_BPF 1
#ifdef ENABLE_SECCOMP_BPF
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_X86_64
#define GRAFTCP_COMPAT_AUDIT_ARCH AUDIT_ARCH_I386
#endif
#elif defined(__i386__)
#define GRAFTCP_HAS_SOCKETCALL_BPF 1
#ifdef ENABLE_SECCOMP_BPF
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_I386
#endif
#elif (defined(__aarch64__) || defined(__arm64__)) && !defined(__AARCH64EB__)
#define GRAFTCP_COMPAT_ABI TRACEE_ABI_ARM32
#ifdef ENABLE_SECCOMP_BPF
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_AARCH64
#define GRAFTCP_COMPAT_AUDIT_ARCH AUDIT_ARCH_ARM
#endif
#elif defined(__arm__)
#ifdef ENABLE_SECCOMP_BPF
#if defined(__ARMEB__)
#ifdef AUDIT_ARCH_ARMEB
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_ARMEB
#endif
#else
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_ARM
#endif
#endif
#endif

#ifdef ENABLE_SECCOMP_BPF
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define SECCOMP_ARG_LO32_OFFSET(arg)					\
	(offsetof(struct seccomp_data, args[arg]) + sizeof(uint32_t))
#else
#define SECCOMP_ARG_LO32_OFFSET(arg)					\
	offsetof(struct seccomp_data, args[arg])
#endif

enum seccomp_label {
	BPF_LBL_ALLOW = 0,
	BPF_LBL_TRACE,
	BPF_LBL_COMPAT_ARCH,
	BPF_LBL_IOCTL,
	BPF_LBL_FCNTL,
	BPF_LBL_UNSHARE,
	BPF_LBL_SETSOCKOPT,
	BPF_LBL_SOCKET,
	BPF_LBL_SENDTO,
	BPF_LBL_SOCKETCALL,
	BPF_LBL_COUNT,
};

enum seccomp_mode_flag {
	SECCOMP_MODE_ALWAYS = 0,
	SECCOMP_MODE_DGRAM  = 1U << 0,
	SECCOMP_MODE_UDP    = 1U << 1,
};

struct syscall_rule_spec {
	uint32_t nr;
	enum tracer_syscall id;
	uint8_t target_label;
	uint8_t mode_flags;
};

#define SYSCALL_RULE(nr_val, id_val, lbl_val, mode_val) \
	{(uint32_t)(nr_val), (id_val), (uint8_t)(lbl_val), (uint8_t)(mode_val)}
#else
struct syscall_rule_spec {
	uint32_t nr;
	enum tracer_syscall id;
};

#define SYSCALL_RULE(nr_val, id_val, lbl_val, mode_val) \
	{(uint32_t)(nr_val), (id_val)}
#endif

static const struct syscall_rule_spec native_syscall_rules[] = {
	SYSCALL_RULE(SYS_close, TRACER_SYS_CLOSE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(SYS_socket, TRACER_SYS_SOCKET, BPF_LBL_SOCKET, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(SYS_connect, TRACER_SYS_CONNECT, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
#ifdef SYS_getpeername
	SYSCALL_RULE(SYS_getpeername, TRACER_SYS_GETPEERNAME, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
#endif
	SYSCALL_RULE(SYS_clone, TRACER_SYS_CLONE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(SYS_unshare, TRACER_SYS_UNSHARE, BPF_LBL_UNSHARE, SECCOMP_MODE_ALWAYS),
#ifdef SYS_clone3
	SYSCALL_RULE(SYS_clone3, TRACER_SYS_CLONE3, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
#endif
#ifdef SYS_fork
	SYSCALL_RULE(SYS_fork, TRACER_SYS_FORK, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
#endif
#ifdef SYS_vfork
	SYSCALL_RULE(SYS_vfork, TRACER_SYS_VFORK, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
#endif
#ifdef SYS_close_range
	SYSCALL_RULE(SYS_close_range, TRACER_SYS_CLOSE_RANGE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
#endif
	SYSCALL_RULE(SYS_ioctl, TRACER_SYS_IOCTL, BPF_LBL_IOCTL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(SYS_dup, TRACER_SYS_DUP, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
#ifdef SYS_dup2
	SYSCALL_RULE(SYS_dup2, TRACER_SYS_DUP2, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
#endif
	SYSCALL_RULE(SYS_dup3, TRACER_SYS_DUP3, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(SYS_fcntl, TRACER_SYS_FCNTL, BPF_LBL_FCNTL, SECCOMP_MODE_ALWAYS),
#ifdef SYS_fcntl64
	SYSCALL_RULE(SYS_fcntl64, TRACER_SYS_FCNTL, BPF_LBL_FCNTL, SECCOMP_MODE_ALWAYS),
#endif
	SYSCALL_RULE(SYS_sendto, TRACER_SYS_SENDTO, BPF_LBL_SENDTO, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(SYS_sendmsg, TRACER_SYS_SENDMSG, BPF_LBL_TRACE, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(SYS_sendmmsg, TRACER_SYS_SENDMMSG, BPF_LBL_TRACE, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(SYS_setsockopt, TRACER_SYS_SETSOCKOPT, BPF_LBL_SETSOCKOPT, SECCOMP_MODE_UDP),
#ifdef SYS_socketcall
	SYSCALL_RULE(SYS_socketcall, TRACER_SYS_SOCKETCALL, BPF_LBL_SOCKETCALL, SECCOMP_MODE_ALWAYS),
#endif
};

#if defined(__x86_64__) && !defined(__ILP32__)
/* Linux i386 syscall numbers for 32-bit compat tracees on x86_64. */
static const struct syscall_rule_spec compat_syscall_rules[] = {
	SYSCALL_RULE(2, TRACER_SYS_FORK, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(6, TRACER_SYS_CLOSE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(41, TRACER_SYS_DUP, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(54, TRACER_SYS_IOCTL, BPF_LBL_IOCTL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(55, TRACER_SYS_FCNTL, BPF_LBL_FCNTL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(63, TRACER_SYS_DUP2, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(102, TRACER_SYS_SOCKETCALL, BPF_LBL_SOCKETCALL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(120, TRACER_SYS_CLONE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(190, TRACER_SYS_VFORK, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(221, TRACER_SYS_FCNTL, BPF_LBL_FCNTL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(310, TRACER_SYS_UNSHARE, BPF_LBL_UNSHARE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(330, TRACER_SYS_DUP3, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(345, TRACER_SYS_SENDMMSG, BPF_LBL_TRACE, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(359, TRACER_SYS_SOCKET, BPF_LBL_SOCKET, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(362, TRACER_SYS_CONNECT, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(366, TRACER_SYS_SETSOCKOPT, BPF_LBL_SETSOCKOPT, SECCOMP_MODE_UDP),
	SYSCALL_RULE(368, TRACER_SYS_GETPEERNAME, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(369, TRACER_SYS_SENDTO, BPF_LBL_SENDTO, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(370, TRACER_SYS_SENDMSG, BPF_LBL_TRACE, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(435, TRACER_SYS_CLONE3, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(436, TRACER_SYS_CLOSE_RANGE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
};
#elif (defined(__aarch64__) || defined(__arm64__)) && !defined(__AARCH64EB__)
/* Linux ARM EABI syscall numbers for 32-bit compat tracees on aarch64. */
static const struct syscall_rule_spec compat_syscall_rules[] = {
	SYSCALL_RULE(2, TRACER_SYS_FORK, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(6, TRACER_SYS_CLOSE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(41, TRACER_SYS_DUP, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(54, TRACER_SYS_IOCTL, BPF_LBL_IOCTL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(55, TRACER_SYS_FCNTL, BPF_LBL_FCNTL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(63, TRACER_SYS_DUP2, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(120, TRACER_SYS_CLONE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(190, TRACER_SYS_VFORK, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(221, TRACER_SYS_FCNTL, BPF_LBL_FCNTL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(281, TRACER_SYS_SOCKET, BPF_LBL_SOCKET, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(283, TRACER_SYS_CONNECT, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(287, TRACER_SYS_GETPEERNAME, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(290, TRACER_SYS_SENDTO, BPF_LBL_SENDTO, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(294, TRACER_SYS_SETSOCKOPT, BPF_LBL_SETSOCKOPT, SECCOMP_MODE_UDP),
	SYSCALL_RULE(296, TRACER_SYS_SENDMSG, BPF_LBL_TRACE, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(337, TRACER_SYS_UNSHARE, BPF_LBL_UNSHARE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(358, TRACER_SYS_DUP3, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(374, TRACER_SYS_SENDMMSG, BPF_LBL_TRACE, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(435, TRACER_SYS_CLONE3, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(436, TRACER_SYS_CLOSE_RANGE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
};
#endif

static bool is_compat32_abi(enum tracee_abi abi)
{
	return abi == TRACEE_ABI_I386 || abi == TRACEE_ABI_ARM32;
}

static enum tracer_syscall lookup_syscall_rule(const struct syscall_rule_spec *table,
					       size_t count, int nr)
{
	if (nr < 0)
		return TRACER_SYS_NONE;
	for (size_t i = 0; i < count; i++) {
		if (table[i].nr == (uint32_t)nr)
			return table[i].id;
	}
	return TRACER_SYS_NONE;
}

static enum tracer_syscall resolve_syscall(enum tracee_abi abi, int nr)
{
	if (abi == TRACEE_ABI_NATIVE) {
		return lookup_syscall_rule(
			native_syscall_rules,
			sizeof(native_syscall_rules) / sizeof(native_syscall_rules[0]),
			nr);
	}
#ifdef GRAFTCP_COMPAT_ABI
	if (abi == GRAFTCP_COMPAT_ABI) {
		return lookup_syscall_rule(
			compat_syscall_rules,
			sizeof(compat_syscall_rules) / sizeof(compat_syscall_rules[0]),
			nr);
	}
#endif
	return TRACER_SYS_NONE;
}

#ifdef ENABLE_SECCOMP_BPF

struct seccomp_rule {
	uint32_t nr;
	uint8_t target_label;
};

struct bpf_fixup {
	uint16_t pc;
	uint8_t field; /* 0 = jf, 1 = jt, 2 = JA k */
	uint8_t label;
};

struct bpf_builder {
	struct sock_filter insns[256];
	uint16_t len;
	int16_t labels[BPF_LBL_COUNT];
	struct bpf_fixup fixups[256];
	uint16_t nfixups;
	bool overflow;
};

static void bpf_init(struct bpf_builder *b)
{
	b->len = 0;
	b->nfixups = 0;
	b->overflow = false;
	for (int i = 0; i < BPF_LBL_COUNT; i++)
		b->labels[i] = -1;
}

static uint16_t bpf_emit(struct bpf_builder *b, struct sock_filter insn)
{
	if (b->len >= (uint16_t)(sizeof(b->insns) / sizeof(b->insns[0]))) {
		b->overflow = true;
		return 0;
	}
	b->insns[b->len] = insn;
	return b->len++;
}

static void bpf_add_fixup(struct bpf_builder *b, uint16_t pc, uint8_t field,
			  uint8_t label)
{
	if (b->nfixups >= (uint16_t)(sizeof(b->fixups) / sizeof(b->fixups[0]))) {
		b->overflow = true;
		return;
	}
	b->fixups[b->nfixups].pc = pc;
	b->fixups[b->nfixups].field = field;
	b->fixups[b->nfixups].label = label;
	b->nfixups++;
}

static void bpf_bind(struct bpf_builder *b, enum seccomp_label label)
{
	b->labels[label] = (int16_t)b->len;
}

static void bpf_jmp_to(struct bpf_builder *b, uint16_t code, uint32_t k,
		       int jt_label, int jf_label)
{
	uint16_t pc = bpf_emit(b, (struct sock_filter)BPF_JUMP(code, k, 0, 0));

	if (jt_label >= 0)
		bpf_add_fixup(b, pc, 1, (uint8_t)jt_label);
	if (jf_label >= 0)
		bpf_add_fixup(b, pc, 0, (uint8_t)jf_label);
}

static void bpf_ja_to(struct bpf_builder *b, enum seccomp_label label)
{
	uint16_t pc = bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_JMP | BPF_JA, 0));

	bpf_add_fixup(b, pc, 2, (uint8_t)label);
}

static void bpf_emit_bst(struct bpf_builder *b, const struct seccomp_rule *rules,
			 unsigned int lo, unsigned int hi)
{
	unsigned int count = hi - lo;

	if (count == 0) {
		bpf_ja_to(b, BPF_LBL_ALLOW);
		return;
	}
	if (count == 1) {
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, rules[lo].nr,
			   rules[lo].target_label, BPF_LBL_ALLOW);
		return;
	}
	if (count == 2) {
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, rules[lo].nr,
			   rules[lo].target_label, -1);
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, rules[lo + 1].nr,
			   rules[lo + 1].target_label, BPF_LBL_ALLOW);
		return;
	}

	unsigned int mid = lo + count / 2;
	uint16_t branch_pc = bpf_emit(
		b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K,
						rules[mid].nr, 0, 0));
	bpf_emit_bst(b, rules, lo, mid);
	unsigned int right_delta = (unsigned int)b->len - (unsigned int)branch_pc - 1;
	if (right_delta > UINT8_MAX)
		b->overflow = true;
	else
		b->insns[branch_pc].jt = (uint8_t)right_delta;

	bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, rules[mid].nr,
		   rules[mid].target_label, -1);
	bpf_emit_bst(b, rules, mid + 1, hi);
}

static bool bpf_resolve(struct bpf_builder *b)
{
	if (b->overflow)
		return false;
	for (uint16_t i = 0; i < b->nfixups; i++) {
		struct bpf_fixup f = b->fixups[i];
		int target = b->labels[f.label];
		int delta;

		if (target < 0)
			return false;
		delta = target - (int)f.pc - 1;
		if (delta < 0)
			return false;
		if (f.field == 2) {
			b->insns[f.pc].k = (uint32_t)delta;
		} else {
			if (delta > UINT8_MAX)
				return false;
			if (f.field == 1)
				b->insns[f.pc].jt = (uint8_t)delta;
			else
				b->insns[f.pc].jf = (uint8_t)delta;
		}
	}
	return true;
}

static unsigned int collect_seccomp_rules(const struct syscall_rule_spec *specs,
					  size_t nspecs, bool trace_dgram,
					  bool trace_udp,
					  struct seccomp_rule *out,
					  size_t out_cap)
{
	unsigned int nrules = 0;

	for (size_t i = 0; i < nspecs; i++) {
		uint8_t mode = specs[i].mode_flags;

		if ((mode & SECCOMP_MODE_DGRAM) && !trace_dgram)
			continue;
		if ((mode & SECCOMP_MODE_UDP) && !trace_udp)
			continue;
		if (nrules >= out_cap)
			return 0;
		out[nrules].nr = specs[i].nr;
		out[nrules].target_label = specs[i].target_label;
		nrules++;
	}

	/* Insertion sort by syscall number (async-signal-safe, zero alloc). */
	for (unsigned int i = 1; i < nrules; i++) {
		struct seccomp_rule key = out[i];
		unsigned int j = i;

		while (j > 0 && out[j - 1].nr > key.nr) {
			out[j] = out[j - 1];
			j--;
		}
		out[j] = key;
	}
	return nrules;
}

static unsigned int build_seccomp_filter(struct bpf_builder *b, bool trace_dns,
					 bool trace_udp)
{
	struct seccomp_rule rules[32];
	bool trace_dgram = trace_dns || trace_udp;
	unsigned int nrules = collect_seccomp_rules(
		native_syscall_rules,
		sizeof(native_syscall_rules) / sizeof(native_syscall_rules[0]),
		trace_dgram, trace_udp,
		rules, sizeof(rules) / sizeof(rules[0]));

	if (nrules == 0)
		return 0;

	bpf_init(b);
#ifdef GRAFTCP_AUDIT_ARCH
	/* Match native ABI (and compat 32-bit ABI when supported); allow any
	 * other architecture safely so numbers never collide. */
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
						 offsetof(struct seccomp_data, arch)));
#ifdef GRAFTCP_COMPAT_AUDIT_ARCH
	bpf_emit(b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
						 GRAFTCP_AUDIT_ARCH, 1, 0));
	bpf_ja_to(b, BPF_LBL_COMPAT_ARCH);
#else
	bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, GRAFTCP_AUDIT_ARCH,
		   -1, BPF_LBL_ALLOW);
#endif
#endif
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
						 offsetof(struct seccomp_data, nr)));
	bpf_emit_bst(b, rules, 0, nrules);

#ifdef GRAFTCP_COMPAT_AUDIT_ARCH
	{
		struct seccomp_rule compat_rules[32];
		unsigned int ncompat = collect_seccomp_rules(
			compat_syscall_rules,
			sizeof(compat_syscall_rules) / sizeof(compat_syscall_rules[0]),
			trace_dgram, trace_udp,
			compat_rules, sizeof(compat_rules) / sizeof(compat_rules[0]));

		if (ncompat == 0)
			return 0;
		bpf_bind(b, BPF_LBL_COMPAT_ARCH);
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, GRAFTCP_COMPAT_AUDIT_ARCH,
			   -1, BPF_LBL_ALLOW);
		bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
							 offsetof(struct seccomp_data, nr)));
		bpf_emit_bst(b, compat_rules, 0, ncompat);
	}
#endif

	/* ioctl(fd, request): only FIOCLEX / FIONCLEX affect cloexec tracking. */
	bpf_bind(b, BPF_LBL_IOCTL);
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
						 SECCOMP_ARG_LO32_OFFSET(1)));
	bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, FIOCLEX, BPF_LBL_TRACE, -1);
	bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, FIONCLEX, BPF_LBL_TRACE,
		   BPF_LBL_ALLOW);

	/* fcntl(fd, cmd, ...): only F_DUPFD, F_DUPFD_CLOEXEC, F_SETFD matter. */
	bpf_bind(b, BPF_LBL_FCNTL);
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
						 SECCOMP_ARG_LO32_OFFSET(1)));
	bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, F_DUPFD, BPF_LBL_TRACE, -1);
	bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, F_DUPFD_CLOEXEC, BPF_LBL_TRACE, -1);
	bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, F_SETFD, BPF_LBL_TRACE,
		   BPF_LBL_ALLOW);

	/* unshare(flags): only CLONE_FILES splits the descriptor table. */
	bpf_bind(b, BPF_LBL_UNSHARE);
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
						 SECCOMP_ARG_LO32_OFFSET(0)));
	bpf_jmp_to(b, BPF_JMP | BPF_JSET | BPF_K, CLONE_FILES, BPF_LBL_TRACE,
		   BPF_LBL_ALLOW);

	/* setsockopt(fd, level, optname, ...): only UDP_CORK in generic UDP mode. */
	if (trace_udp) {
		bpf_bind(b, BPF_LBL_SETSOCKOPT);
		bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
							 SECCOMP_ARG_LO32_OFFSET(1)));
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP, -1,
			   BPF_LBL_ALLOW);
		bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
							 SECCOMP_ARG_LO32_OFFSET(2)));
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, UDP_CORK, BPF_LBL_TRACE,
			   BPF_LBL_ALLOW);
	}

	/* socket(domain, type, protocol): only AF_INET/AF_INET6 and active types. */
	bpf_bind(b, BPF_LBL_SOCKET);
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
						 SECCOMP_ARG_LO32_OFFSET(0)));
	bpf_emit(b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
						 AF_INET, 1, 0));
	bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, -1, BPF_LBL_ALLOW);
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
						 SECCOMP_ARG_LO32_OFFSET(1)));
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K,
						 SOCK_TYPE_MASK));
	if (!trace_dgram) {
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SOCK_STREAM,
			   BPF_LBL_TRACE, BPF_LBL_ALLOW);
	} else {
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SOCK_STREAM,
			   BPF_LBL_TRACE, -1);
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SOCK_DGRAM, -1,
			   BPF_LBL_ALLOW);
		bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
							 SECCOMP_ARG_LO32_OFFSET(2)));
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, 0, BPF_LBL_TRACE, -1);
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP,
			   BPF_LBL_TRACE, BPF_LBL_ALLOW);
	}

	/* sendto(fd, buf, len, flags, dest_addr, addrlen): skip connected or
	 * out-of-range calls that read_dest_endpoint() would reject. */
	if (trace_dgram) {
		bpf_bind(b, BPF_LBL_SENDTO);
		bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
							 SECCOMP_ARG_LO32_OFFSET(5)));
		bpf_jmp_to(b, BPF_JMP | BPF_JGE | BPF_K,
			   (uint32_t)sizeof(struct sockaddr_in), -1,
			   BPF_LBL_ALLOW);
		bpf_jmp_to(b, BPF_JMP | BPF_JGT | BPF_K,
			   (uint32_t)sizeof(struct sockaddr_storage),
			   BPF_LBL_ALLOW, BPF_LBL_TRACE);
	}

#ifdef GRAFTCP_HAS_SOCKETCALL_BPF
	/* socketcall(call, args): only trace multiplexed socket calls we handle. */
	bpf_bind(b, BPF_LBL_SOCKETCALL);
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
						 SECCOMP_ARG_LO32_OFFSET(0)));
	bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_SOCKET, BPF_LBL_TRACE, -1);
	bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_CONNECT, BPF_LBL_TRACE, -1);
	if (!trace_dgram) {
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_GETPEERNAME,
			   BPF_LBL_TRACE, BPF_LBL_ALLOW);
	} else {
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_GETPEERNAME,
			   BPF_LBL_TRACE, -1);
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_SENDTO,
			   BPF_LBL_TRACE, -1);
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_SENDMSG,
			   BPF_LBL_TRACE, -1);
		if (trace_udp) {
			bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_SENDMMSG,
				   BPF_LBL_TRACE, -1);
			bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_SETSOCKOPT,
				   BPF_LBL_TRACE, BPF_LBL_ALLOW);
		} else {
			bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_SENDMMSG,
				   BPF_LBL_TRACE, BPF_LBL_ALLOW);
		}
	}
#endif

	bpf_bind(b, BPF_LBL_TRACE);
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE));
	bpf_bind(b, BPF_LBL_ALLOW);
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

	if (!bpf_resolve(b))
		return 0;
	return b->len;
}

static void install_seccomp(const struct tracer_ctx *ctx)
{
	struct bpf_builder builder;
	unsigned int len = build_seccomp_filter(&builder, ctx->dns_port != 0,
						ctx->udp_port != 0);
	if (len == 0) {
		errno = EINVAL;
		child_die_errno("build_seccomp_filter");
	}
	struct sock_fprog prog = {
		.len = (unsigned short)len,
		.filter = builder.insns,
	};
	if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0)
		return;
	if (errno == EACCES) {
		/*
		 * https://www.kernel.org/doc/Documentation/prctl/no_new_privs.txt
		 *  Filters installed for the seccomp mode 2 sandbox persist across
		 *  execve and can change the behavior of newly-executed programs.
		 *  Unprivileged users are therefore only allowed to install such filters
		 *  if no_new_privs is set.
		 */
		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
			child_die_errno("prctl(PR_SET_NO_NEW_PRIVS)");
		if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog))
			child_die_errno("prctl(PR_SET_SECCOMP)");
		return;
	}
	child_die_errno("prctl(PR_SET_SECCOMP)");
}
#endif

static void socket_pre_handle(const struct tracer_ctx *ctx,
			      struct proc_info *pinfp,
			      const struct syscall_entry_info *info)
{
	int domain = (int)info->args[0];
	int type = (int)info->args[1];
	int socket_type = type & SOCK_TYPE_MASK;

	if (domain != AF_INET && domain != AF_INET6)
		return;
	if (socket_type != SOCK_STREAM && socket_type != SOCK_DGRAM)
		return;
	if (socket_type == SOCK_DGRAM) {
		int protocol;

		if (ctx->dns_port == 0 && ctx->udp_port == 0)
			return;

		protocol = (int)info->args[2];
		if (protocol != 0 && protocol != IPPROTO_UDP)
			return;
	}
	pinfp->exit_op = EXIT_SOCKET;
	pinfp->pending.socket.type = type;
}

struct peer_rewrite_info {
	enum peer_exit_action action;
	size_t orig_len;
	union inet_sockaddr orig_sa;
	size_t proxy_len;
	union inet_sockaddr proxy_sa;
};

static bool is_unspec_sockaddr(struct tracer_ctx *ctx, struct proc_info *pinfp,
			       unsigned long addr, int addrlen)
{
	sa_family_t family;

	if (addr == 0 || addrlen < (int)sizeof(family))
		return false;
	if (getdata(&ctx->ops, pinfp, addr, &family, sizeof(family)) < 0)
		return false;
	return family == AF_UNSPEC;
}

static void save_pending_sockaddr(struct proc_info *pinfp, unsigned long addr,
				  const void *sockaddr, size_t len,
				  uint32_t udp_token)
{
	if (len > sizeof(pinfp->pending.sockaddr.data))
		return;
	if (len == 0) {
		if (udp_token == 0)
			return;
		addr = 0;
	} else if (addr == 0 || sockaddr == NULL) {
		return;
	}
	memset(&pinfp->pending.sockaddr, 0, sizeof(pinfp->pending.sockaddr));
	pinfp->exit_op = EXIT_SOCKADDR_RESTORE;
	pinfp->pending.sockaddr.addr = addr;
	pinfp->pending.sockaddr.len = len;
	pinfp->pending.sockaddr.udp_token = udp_token;
	if (len > 0)
		memcpy(pinfp->pending.sockaddr.data, sockaddr, len);
}

static void attach_pending_connect_peer(struct proc_info *pinfp,
					struct tracked_socket *sock,
					const struct peer_rewrite_info *peer)
{
	struct socket_state *st;

	if (sock == NULL || peer == NULL || peer->action == PEER_ACTION_NONE)
		return;
	if (peer->action == PEER_ACTION_CLEAR ||
	    peer->action == PEER_ACTION_CLEAR_ON_FAIL) {
		if (sock->state == NULL || !sock->state->peer.valid)
			return;
		st = sock->state;
	} else {
		if (peer->orig_len == 0 ||
		    peer->orig_len > sizeof(pinfp->pending.sockaddr.peer_orig_sa) ||
		    peer->proxy_len == 0 ||
		    peer->proxy_len > sizeof(pinfp->pending.sockaddr.peer_proxy_sa))
			return;
		st = ensure_socket_state(sock);
		if (st == NULL)
			return;
	}
	if (pinfp->exit_op != EXIT_SOCKADDR_RESTORE) {
		memset(&pinfp->pending.sockaddr, 0, sizeof(pinfp->pending.sockaddr));
		pinfp->exit_op = EXIT_SOCKADDR_RESTORE;
	}
	retain_socket_state(st);
	pinfp->pending.sockaddr.peer_sock = st;
	pinfp->pending.sockaddr.peer_action = peer->action;
	if (peer->action == PEER_ACTION_UPDATE) {
		pinfp->pending.sockaddr.peer_orig_len = peer->orig_len;
		memcpy(pinfp->pending.sockaddr.peer_orig_sa, &peer->orig_sa,
		       peer->orig_len);
		pinfp->pending.sockaddr.peer_proxy_len = peer->proxy_len;
		memcpy(pinfp->pending.sockaddr.peer_proxy_sa, &peer->proxy_sa,
		       peer->proxy_len);
	}
}

static unsigned int pinned_udp_slot(sa_family_t family, const void *ip,
				    uint16_t port)
{
	uint32_t h = (uint32_t)family ^ ((uint32_t)port << 16);
	uint32_t w[4];

	if (family == AF_INET6) {
		memcpy(w, ip, sizeof(w));
		h ^= w[0] ^ w[1] ^ w[2] ^ w[3];
	} else {
		memcpy(w, ip, sizeof(w[0]));
		h ^= w[0];
	}
	h ^= h >> 16;
	h *= 0x85ebca6bU;
	h ^= h >> 13;
	return h & (PINNED_UDP_CACHE_SIZE - 1U);
}

static void canonical_dest_key(const struct dest_endpoint *dest,
			       sa_family_t *family_out, const void **ip_out,
			       size_t *iplen_out)
{
	if (dest->family == AF_INET6 &&
	    IN6_IS_ADDR_V4MAPPED(&dest->sa.v6.sin6_addr)) {
		*family_out = AF_INET;
		*ip_out = dest->sa.v6.sin6_addr.s6_addr + 12;
		*iplen_out = 4;
		return;
	}
	*family_out = dest->family;
	*ip_out = dest_raw_ip(dest);
	*iplen_out = dest->family == AF_INET ? 4 : 16;
}

static uint32_t lookup_pinned_udp_cache(const struct tracer_ctx *ctx,
					const struct dest_endpoint *dest)
{
	sa_family_t family;
	const void *ip;
	size_t iplen;
	const struct pinned_udp_entry *e;

	canonical_dest_key(dest, &family, &ip, &iplen);
	e = &ctx->pinned_udp_cache[pinned_udp_slot(family, ip, dest->port)];
	if (e->token != 0 && e->family == family &&
	    e->port == dest->port && memcmp(e->ip, ip, iplen) == 0)
		return e->token;
	return 0;
}

static void store_pinned_udp_cache(struct tracer_ctx *ctx,
				   const struct dest_endpoint *dest,
				   uint32_t token)
{
	sa_family_t family;
	const void *ip;
	size_t iplen;
	struct pinned_udp_entry *e;

	canonical_dest_key(dest, &family, &ip, &iplen);
	e = &ctx->pinned_udp_cache[pinned_udp_slot(family, ip, dest->port)];
	e->family = family;
	e->port = dest->port;
	memset(e->ip, 0, sizeof(e->ip));
	memcpy(e->ip, ip, iplen);
	e->token = token;
}

static bool dest_endpoint_equal(const struct dest_endpoint *a,
				const struct dest_endpoint *b)
{
	sa_family_t fa, fb;
	const void *ipa, *ipb;
	size_t lena, lenb;

	if (a->port != b->port)
		return false;
	canonical_dest_key(a, &fa, &ipa, &lena);
	canonical_dest_key(b, &fb, &ipb, &lenb);
	return fa == fb && lena == lenb && memcmp(ipa, ipb, lena) == 0;
}

/* Rewrites a UDP destination sockaddr. Returns true and populates saved_out
 * when the caller must restore the original sockaddr and/or settle a retained
 * UDP route token on syscall exit. DNS rewrites are always left in place so
 * concurrent or retrying resolvers keep matching the proxy peer address.
 */
static bool rewrite_udp_sockaddr(struct tracer_ctx *ctx,
				 struct proc_info *pinfp, unsigned long addr,
				 int addrlen, bool may_retain_dest,
				 struct saved_sockaddr *saved_out,
				 struct peer_rewrite_info *peer_out)
{
	struct dest_endpoint dest;
	union inet_sockaddr dns_sa;
	union inet_sockaddr proxy_sa;
	size_t dns_len;
	uint64_t reserved;
	uint32_t loopback_token;
	bool no_finish;
	bool rewritten;

	if (peer_out != NULL)
		memset(peer_out, 0, sizeof(*peer_out));
	if (pinfp == NULL || (ctx->dns_port == 0 && ctx->udp_port == 0) ||
	    addr == 0)
		return false;
	if (!read_dest_endpoint(ctx, pinfp, addr, addrlen, &dest))
		return false;
	if (dest_is_internal_proxy(ctx, &dest, false)) {
		if (peer_out != NULL)
			peer_out->action = PEER_ACTION_CLEAR;
		if (!may_retain_dest)
			return false;
		loopback_token = dest_internal_udp_token(ctx, &dest);
		if (loopback_token == 0 ||
		    !mgraftcp_start_exposed_udp_use(loopback_token))
			return false;
		saved_out->addr = 0;
		saved_out->len = 0;
		saved_out->token = loopback_token;
		saved_out->index = 0;
		return true;
	}

	dns_len = build_dns_rewrite_sockaddr(ctx, &dest, &dns_sa);
	if (dns_len != 0) {
		if (putdata(&ctx->ops, pinfp, addr, &dns_sa, dns_len) < 0) {
			fprintf(stderr, "graftcp rewrite DNS UDP failed\n");
			return false;
		}
		/* Leave DNS rewrite in place; only record peer info on connect(). */
		if (peer_out != NULL) {
			peer_out->action = PEER_ACTION_UPDATE;
			peer_out->orig_len = (size_t)dest.len;
			peer_out->orig_sa = dest.sa;
			peer_out->proxy_len = dns_len;
			peer_out->proxy_sa = dns_sa;
		}
		return false;
	}

	if (ctx->udp_port == 0 || dest_is_in_ignore_list(ctx, &dest))
		return false;

	loopback_token = lookup_pinned_udp_cache(ctx, &dest);
	if (loopback_token != 0) {
		no_finish = true;
	} else {
		reserved = mgraftcp_reserve_udp(dest.family, dest_raw_ip(&dest),
						dest.port, may_retain_dest);
		loopback_token = (uint32_t)(reserved & UDP_RESERVE_TOKEN_MASK);
		if (loopback_token == 0) {
			char ipbuf[INET6_ADDRSTRLEN];
			fprintf(stderr, "graftcp reserve UDP failed for %s:%d\n",
				format_dest_ip(&dest, ipbuf), dest.port);
			return false;
		}
		if (reserved & UDP_RESERVE_PINNED)
			store_pinned_udp_cache(ctx, &dest, loopback_token);
		no_finish = (reserved & UDP_RESERVE_NO_FINISH) != 0;
	}
	rewritten = write_loopback_token(ctx, pinfp, addr, &dest,
					 loopback_token, ctx->udp_port,
					 &proxy_sa);
	if (!rewritten) {
		char ipbuf[INET6_ADDRSTRLEN];
		fprintf(stderr, "graftcp rewrite UDP failed for %s:%d\n",
			format_dest_ip(&dest, ipbuf), dest.port);
		if (!no_finish)
			mgraftcp_finish_udp_rewrite(loopback_token, false);
		return false;
	}

	if (no_finish) {
		saved_out->token = 0;
	} else if (may_retain_dest) {
		mgraftcp_start_udp_use(loopback_token);
		saved_out->token = loopback_token;
	} else {
		mgraftcp_finish_udp_rewrite(loopback_token, true);
		saved_out->token = 0;
	}
	saved_out->addr = addr;
	saved_out->len = (size_t)dest.len;
	memcpy(saved_out->data, &dest.sa, saved_out->len);
	saved_out->index = 0;
	if (peer_out != NULL) {
		peer_out->action = PEER_ACTION_UPDATE;
		peer_out->orig_len = (size_t)dest.len;
		peer_out->orig_sa = dest.sa;
		peer_out->proxy_len = (size_t)dest.len;
		peer_out->proxy_sa = proxy_sa;
	}
	return true;
}

static void tcp_connect_pre_handle(struct tracer_ctx *ctx,
				   struct proc_info *pinfp,
				   struct tracked_socket *sock,
				   const struct syscall_entry_info *info)
{
	unsigned long addr = info->args[1];
	int addrlen = (int)info->args[2];
	struct dest_endpoint dest;
	union inet_sockaddr proxy_sa;
	struct peer_rewrite_info peer = {0};
	uint32_t loopback_token;

	if (sock->state != NULL && sock->state->peer.valid) {
		/* A TCP socket with an active or in-progress proxied connection
		 * only disconnects on AF_UNSPEC. Any other repeat connect()
		 * either finishes/reports the existing connection (0, EISCONN,
		 * EALREADY) or surfaces an async failure without dialing addr. */
		peer.action = is_unspec_sockaddr(ctx, pinfp, addr, addrlen) ?
			      PEER_ACTION_CLEAR : PEER_ACTION_CLEAR_ON_FAIL;
		attach_pending_connect_peer(pinfp, sock, &peer);
		return;
	}

	if (!read_dest_endpoint(ctx, pinfp, addr, addrlen, &dest) ||
	    dest_is_internal_proxy(ctx, &dest, true) ||
	    dest_is_in_ignore_list(ctx, &dest))
		return;

	loopback_token = mgraftcp_register_connect(dest.family, dest_raw_ip(&dest),
						   dest.port);
	if (loopback_token == 0) {
		char ipbuf[INET6_ADDRSTRLEN];
		fprintf(stderr, "graftcp register connect failed for %s:%d\n",
			format_dest_ip(&dest, ipbuf), dest.port);
		return;
	}
	if (!write_loopback_token(ctx, pinfp, addr, &dest, loopback_token,
				  ctx->local_port, &proxy_sa)) {
		char ipbuf[INET6_ADDRSTRLEN];
		fprintf(stderr, "graftcp rewrite connect failed for %s:%d\n",
			format_dest_ip(&dest, ipbuf), dest.port);
		mgraftcp_forget_connect(loopback_token);
		return;
	}
	save_pending_sockaddr(pinfp, addr, &dest.sa, (size_t)dest.len, 0);
	peer.action = PEER_ACTION_UPDATE;
	peer.orig_len = (size_t)dest.len;
	peer.orig_sa = dest.sa;
	peer.proxy_len = (size_t)dest.len;
	peer.proxy_sa = proxy_sa;
	attach_pending_connect_peer(pinfp, sock, &peer);
}

static void connect_pre_handle(struct tracer_ctx *ctx,
			       struct proc_info *pinfp,
			       const struct syscall_entry_info *info)
{
	int socket_fd = (int)info->args[0];
	struct tracked_socket *sock = find_tracked_socket(pinfp, socket_fd);
	int sock_type;
	struct saved_sockaddr saved;
	struct peer_rewrite_info peer = {0};

	if (sock == NULL)
		return;
	sock_type = sock->type & SOCK_TYPE_MASK;
	if (sock_type == SOCK_STREAM) {
		tcp_connect_pre_handle(ctx, pinfp, sock, info);
		return;
	}
	if (sock_type != SOCK_DGRAM)
		return;

	if (rewrite_udp_sockaddr(ctx, pinfp, info->args[1], (int)info->args[2],
				 true, &saved, &peer))
		save_pending_sockaddr(pinfp, saved.addr, saved.data, saved.len,
				      saved.token);
	if (peer.action == PEER_ACTION_NONE)
		peer.action = PEER_ACTION_CLEAR;
	attach_pending_connect_peer(pinfp, sock, &peer);
}

static void getpeername_pre_handle(struct tracer_ctx *ctx,
				   struct proc_info *pinfp,
				   const struct syscall_entry_info *info)
{
	int fd = (int)info->args[0];
	unsigned long addr = info->args[1];
	unsigned long addrlen_ptr = info->args[2];
	struct tracked_socket *sock = find_tracked_socket(pinfp, fd);
	int32_t caller_len = 0;

	if (sock == NULL || sock->state == NULL || !sock->state->peer.valid ||
	    addr == 0 || addrlen_ptr == 0)
		return;
	if (getdata(&ctx->ops, pinfp, addrlen_ptr, &caller_len,
		    sizeof(caller_len)) < 0 || caller_len < 0)
		return;

	retain_socket_state(sock->state);
	pinfp->exit_op = EXIT_GETPEERNAME;
	pinfp->pending.getpeername.sock_state = sock->state;
	pinfp->pending.getpeername.addr = addr;
	pinfp->pending.getpeername.addrlen_ptr = addrlen_ptr;
	pinfp->pending.getpeername.caller_len = (uint32_t)caller_len;
}

static void getpeername_exiting_handle(struct tracer_ctx *ctx,
				       struct proc_info *pinfp)
{
	struct socket_state *st = pinfp->pending.getpeername.sock_state;
	unsigned long addr = pinfp->pending.getpeername.addr;
	unsigned long addrlen_ptr = pinfp->pending.getpeername.addrlen_ptr;
	uint32_t caller_len = pinfp->pending.getpeername.caller_len;
	long child_ret;
	uint32_t kernel_len = 0;
	unsigned char actual_sa[sizeof(struct sockaddr_in6)];
	size_t cmp_len;
	size_t write_len;
	uint32_t out_len;

	if (st == NULL)
		return;
	child_ret = get_retval(&ctx->ops, pinfp->pid, pinfp->abi);
	if (errno != 0 || child_ret < 0)
		goto out;
	if (!st->peer.valid)
		goto out;

	/* Verify the kernel actually returned our rewritten proxy endpoint so
	 * direct connections or untracked/replaced sockets are never modified. */
	if (getdata(&ctx->ops, pinfp, addrlen_ptr, &kernel_len,
		    sizeof(kernel_len)) < 0)
		goto out;
	if (kernel_len != st->peer.proxy_len)
		goto out;
	cmp_len = caller_len < kernel_len ? caller_len : kernel_len;
	if (cmp_len > sizeof(actual_sa))
		cmp_len = sizeof(actual_sa);
	if (cmp_len > 0) {
		if (getdata(&ctx->ops, pinfp, addr, actual_sa, cmp_len) < 0)
			goto out;
		if (memcmp(actual_sa, st->peer.proxy_sa, cmp_len) != 0)
			goto out;
	}

	write_len = caller_len < st->peer.orig_len ?
		    caller_len : st->peer.orig_len;
	if (write_len > 0 &&
	    putdata(&ctx->ops, pinfp, addr, st->peer.orig_sa, write_len) < 0) {
		if (errno != ESRCH)
			fprintf(stderr, "graftcp restore getpeername addr failed\n");
		goto out;
	}
	out_len = (uint32_t)st->peer.orig_len;
	if (putdata(&ctx->ops, pinfp, addrlen_ptr, &out_len,
		    sizeof(out_len)) < 0 && errno != ESRCH)
		fprintf(stderr, "graftcp restore getpeername len failed\n");

out:
	clear_pending_getpeername(pinfp);
}

static bool udp_send_may_retain_dest(const struct tracked_socket *sock,
				     unsigned long flags)
{
	return (flags & MSG_MORE) != 0 || tracked_socket_may_cork(sock);
}

static void sendto_pre_handle(struct tracer_ctx *ctx,
			      struct proc_info *pinfp,
			      const struct syscall_entry_info *info)
{
	int socket_fd = (int)info->args[0];
	struct tracked_socket *sock = find_tracked_socket(pinfp, socket_fd);
	struct saved_sockaddr saved;

	if (sock == NULL || (sock->type & SOCK_TYPE_MASK) != SOCK_DGRAM)
		return;
	if (rewrite_udp_sockaddr(ctx, pinfp, info->args[4], (int)info->args[5],
				 udp_send_may_retain_dest(sock, info->args[3]),
				 &saved, NULL))
		save_pending_sockaddr(pinfp, saved.addr, saved.data, saved.len,
				      saved.token);
}

struct compat_msghdr {
	uint32_t msg_name;
	int32_t msg_namelen;
	uint32_t msg_iov;
	uint32_t msg_iovlen;
	uint32_t msg_control;
	uint32_t msg_controllen;
	uint32_t msg_flags;
};

struct compat_mmsghdr {
	struct compat_msghdr msg_hdr;
	uint32_t msg_len;
};

struct msg_dest_ref {
	unsigned long addr;
	int len;
};

static bool read_msghdr_dest(struct tracer_ctx *ctx, struct proc_info *pinfp,
			     unsigned long msg_addr, bool compat32,
			     struct msg_dest_ref *out)
{
	if (compat32) {
		struct compat_msghdr cmsg;

		if (getdata(&ctx->ops, pinfp, msg_addr, &cmsg,
			    offsetof(struct compat_msghdr, msg_namelen) +
			    sizeof(cmsg.msg_namelen)) < 0)
			return false;
		out->addr = (unsigned long)cmsg.msg_name;
		out->len = (int)cmsg.msg_namelen;
		return true;
	}
	struct msghdr msg;

	if (getdata(&ctx->ops, pinfp, msg_addr, &msg,
		    offsetof(struct msghdr, msg_namelen) +
		    sizeof(msg.msg_namelen)) < 0)
		return false;
	out->addr = (unsigned long)msg.msg_name;
	out->len = (int)msg.msg_namelen;
	return true;
}

static void sendmsg_pre_handle(struct tracer_ctx *ctx,
			       struct proc_info *pinfp,
			       const struct syscall_entry_info *info)
{
	int socket_fd = (int)info->args[0];
	unsigned long msg_addr = info->args[1];
	struct tracked_socket *sock = find_tracked_socket(pinfp, socket_fd);
	struct msg_dest_ref ref;
	struct saved_sockaddr saved;

	if (sock == NULL || (sock->type & SOCK_TYPE_MASK) != SOCK_DGRAM ||
	    msg_addr == 0)
		return;
	if (!read_msghdr_dest(ctx, pinfp, msg_addr, is_compat32_abi(info->abi), &ref))
		return;
	if (ref.addr == 0)
		return;
	if (rewrite_udp_sockaddr(ctx, pinfp, ref.addr, ref.len,
				 udp_send_may_retain_dest(sock, info->args[2]),
				 &saved, NULL))
		save_pending_sockaddr(pinfp, saved.addr, saved.data, saved.len,
				      saved.token);
}

/* Settle a sendmmsg batch. The kernel may hold the first `keep` messages. */
static void finish_udp_batch(struct tracer_ctx *ctx, struct proc_info *pinfp,
			     unsigned int keep, bool restore)
{
	unsigned int remaining = pinfp->batch_restore_count;

	pinfp->batch_needs_retval = false;
	if (remaining == 0)
		return;
	pinfp->batch_restore_count = 0;

	/* Restore in reverse order so overlapping buffers get their original
	 * bytes. Use a single batched process_vm_writev per 64-entry chunk,
	 * falling back to per-entry putdata if any target is read-only. */
	if (restore) {
		unsigned int pos = remaining;
		bool tracee_gone = false;

		while (pos > 0 && !tracee_gone) {
			unsigned int chunk = pos > 64 ? 64 : pos;
			struct iovec local_iov[64];
			struct iovec remote_iov[64];
			unsigned int niov = 0;
			size_t total = 0;

			for (unsigned int k = 0; k < chunk; k++) {
				struct saved_sockaddr *s =
					&pinfp->batch_restore[pos - 1 - k];
				if (s->len == 0)
					continue;
				local_iov[niov].iov_base = s->data;
				local_iov[niov].iov_len = s->len;
				remote_iov[niov].iov_base = (void *)s->addr;
				remote_iov[niov].iov_len = s->len;
				total += s->len;
				niov++;
			}
			if (niov == 0 ||
			    (niov > 1 &&
			     putdata_iov(&ctx->ops, pinfp, local_iov,
					 remote_iov, niov, total) == 0)) {
				pos -= chunk;
				continue;
			}
			for (unsigned int k = 0; k < niov; k++) {
				if (putdata(&ctx->ops, pinfp,
					    (unsigned long)remote_iov[k].iov_base,
					    local_iov[k].iov_base,
					    local_iov[k].iov_len) < 0) {
					if (errno == ESRCH) {
						tracee_gone = true;
						break;
					}
					fprintf(stderr, "graftcp restore sockaddr failed\n");
				}
			}
			pos -= chunk;
		}
	}

	while (remaining > 0) {
		struct saved_sockaddr *s = &pinfp->batch_restore[--remaining];

		if (s->token != 0)
			mgraftcp_finish_udp_use(s->token, s->index < keep);
	}
}

static void append_batch_restore(struct proc_info *pinfp,
				 const struct saved_sockaddr *saved,
				 unsigned int reserve_hint)
{
	if (pinfp->batch_restore_count >= pinfp->batch_restore_cap) {
		unsigned int new_cap = pinfp->batch_restore_cap ?
				       pinfp->batch_restore_cap * 2 : 16;
		struct saved_sockaddr *buf;

		if (new_cap < reserve_hint)
			new_cap = reserve_hint;
		buf = realloc(pinfp->batch_restore, new_cap * sizeof(*buf));
		if (buf == NULL) {
			perror("realloc");
			exit(1);
		}
		pinfp->batch_restore = buf;
		pinfp->batch_restore_cap = new_cap;
	}
	if (saved->token != 0)
		pinfp->batch_needs_retval = true;
	pinfp->batch_restore[pinfp->batch_restore_count++] = *saved;
}

/* Batch-rewrite a non-overlapping chunk of sendmmsg destinations in 2 syscalls
 * (1 process_vm_readv + 1 process_vm_writev). Returns false to fall back to
 * sequential handling if buffers overlap or any batch VM operation fails. */
static bool try_batch_rewrite_sendmmsg(struct tracer_ctx *ctx,
				       struct proc_info *pinfp,
				       const struct msg_dest_ref *refs,
				       unsigned int n,
				       unsigned int base_index,
				       unsigned int total_count,
				       bool may_retain)
{
	unsigned long addrs[64];
	size_t read_lens[64];
	unsigned int msg_indices[64];
	struct iovec read_local[64], read_remote[64];
	struct dest_endpoint dests[64];
	size_t read_total = 0;
	unsigned int ncand = 0;

	if (n <= 1 || (ctx->dns_port == 0 && ctx->udp_port == 0))
		return false;

	for (unsigned int k = 0; k < n; k++) {
		unsigned long a = refs[k].addr;
		int alen = refs[k].len;
		size_t rlen;
		bool dup = false;

		if (a == 0 || alen < (int)sizeof(struct sockaddr_in) ||
		    alen > (int)sizeof(struct sockaddr_storage))
			continue;
		rlen = alen >= (int)sizeof(struct sockaddr_in6) ?
		       sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
		if (a > ULONG_MAX - rlen)
			return false;
		/* Deduplicate identical destination buffers (keeping the first
		 * message index for retention settlement); bail to sequential
		 * on any partial overlap or differing read length. */
		for (unsigned int p = 0; p < ncand; p++) {
			if (a == addrs[p] && rlen == read_lens[p]) {
				dup = true;
				break;
			}
			if (a < addrs[p] + read_lens[p] &&
			    addrs[p] < a + rlen)
				return false;
		}
		if (dup)
			continue;
		addrs[ncand] = a;
		read_lens[ncand] = rlen;
		msg_indices[ncand] = base_index + k;
		read_local[ncand].iov_base = &dests[ncand].sa;
		read_local[ncand].iov_len = rlen;
		read_remote[ncand].iov_base = (void *)a;
		read_remote[ncand].iov_len = rlen;
		read_total += rlen;
		ncand++;
	}
	if (ncand == 0)
		return true;
	if (ncand == 1) {
		if (getdata(&ctx->ops, pinfp, addrs[0], &dests[0].sa, read_lens[0]) < 0)
			return false;
	} else if (getdata_iov(&ctx->ops, pinfp, read_local, read_remote, ncand,
			       read_total) < 0) {
		return false;
	}

	union inet_sockaddr rewritten_sa[64];
	struct iovec write_local[64], write_remote[64];
	struct saved_sockaddr pending_saved[64];
	uint32_t finish_tokens[64];
	bool finish_retained[64];
	bool is_dns[64];
	unsigned int nwrite = 0;
	size_t write_total = 0;

	bool have_last = false;
	struct dest_endpoint last_dest;
	uint32_t last_token = 0;
	bool last_no_finish = false;
	uint32_t last_exposed_token = 0;

	for (unsigned int c = 0; c < ncand; c++) {
		struct dest_endpoint *dest = &dests[c];
		size_t dns_len;

		if (!parse_dest_endpoint_buf(dest, read_lens[c]))
			continue;
		if (dest_is_internal_proxy(ctx, dest, false)) {
			if (may_retain) {
				uint32_t tok = dest_internal_udp_token(ctx, dest);
				if (tok != 0 && tok != last_exposed_token) {
					last_exposed_token = tok;
					if (mgraftcp_start_exposed_udp_use(tok)) {
						struct saved_sockaddr tok_only = {
							.token = tok,
							.index = msg_indices[c],
						};
						append_batch_restore(pinfp, &tok_only, total_count);
					}
				}
			}
			continue;
		}

		dns_len = build_dns_rewrite_sockaddr(ctx, dest, &rewritten_sa[nwrite]);
		if (dns_len != 0) {
			write_local[nwrite].iov_base = &rewritten_sa[nwrite];
			write_local[nwrite].iov_len = dns_len;
			write_remote[nwrite].iov_base = (void *)addrs[c];
			write_remote[nwrite].iov_len = dns_len;
			write_total += dns_len;
			is_dns[nwrite] = true;
			finish_tokens[nwrite] = 0;
			finish_retained[nwrite] = false;
			nwrite++;
			continue;
		}
		if (ctx->udp_port == 0 || dest_is_in_ignore_list(ctx, dest))
			continue;

		uint32_t token = 0;
		bool no_finish = false;

		if (!may_retain && have_last && last_no_finish &&
		    dest_endpoint_equal(dest, &last_dest)) {
			token = last_token;
			no_finish = true;
		} else if ((token = lookup_pinned_udp_cache(ctx, dest)) != 0) {
			no_finish = true;
		} else {
			uint64_t reserved = mgraftcp_reserve_udp(
				dest->family, dest_raw_ip(dest), dest->port,
				may_retain);
			token = (uint32_t)(reserved & UDP_RESERVE_TOKEN_MASK);
			if (token == 0) {
				char ipbuf[INET6_ADDRSTRLEN];
				fprintf(stderr, "graftcp reserve UDP failed for %s:%d\n",
					format_dest_ip(dest, ipbuf), dest->port);
				continue;
			}
			if (reserved & UDP_RESERVE_PINNED)
				store_pinned_udp_cache(ctx, dest, token);
			no_finish = (reserved & UDP_RESERVE_NO_FINISH) != 0;
			if (!may_retain && no_finish) {
				last_dest = *dest;
				last_token = token;
				last_no_finish = true;
				have_last = true;
			}
		}

		if (dest->family == AF_INET)
			build_loopback_sockaddr4(&rewritten_sa[nwrite].v4, token,
						 ctx->udp_port);
		else
			build_loopback_sockaddr6(&rewritten_sa[nwrite].v6, token,
						 ctx->udp_port);
		write_local[nwrite].iov_base = &rewritten_sa[nwrite];
		write_local[nwrite].iov_len = (size_t)dest->len;
		write_remote[nwrite].iov_base = (void *)addrs[c];
		write_remote[nwrite].iov_len = (size_t)dest->len;
		write_total += (size_t)dest->len;
		is_dns[nwrite] = false;
		finish_tokens[nwrite] = no_finish ? 0 : token;
		finish_retained[nwrite] = !no_finish && may_retain;
		pending_saved[nwrite].addr = addrs[c];
		pending_saved[nwrite].len = (size_t)dest->len;
		memcpy(pending_saved[nwrite].data, &dest->sa, (size_t)dest->len);
		pending_saved[nwrite].token = finish_retained[nwrite] ? token : 0;
		pending_saved[nwrite].index = msg_indices[c];
		nwrite++;
	}

	if (nwrite == 0)
		return true;

	if (nwrite > 1 &&
	    putdata_iov(&ctx->ops, pinfp, write_local, write_remote, nwrite, write_total) == 0) {
		for (unsigned int w = 0; w < nwrite; w++) {
			if (finish_tokens[w] != 0) {
				if (finish_retained[w])
					mgraftcp_start_udp_use(finish_tokens[w]);
				else
					mgraftcp_finish_udp_rewrite(finish_tokens[w], true);
			}
			if (!is_dns[w])
				append_batch_restore(pinfp, &pending_saved[w], total_count);
		}
		return true;
	}

	/* Fallback per-entry putdata handles .rodata (FOLL_FORCE) or partial
	 * write errors cleanly without re-reading already-rewritten buffers. */
	bool tracee_gone = false;
	for (unsigned int w = 0; w < nwrite; w++) {
		bool ok = !tracee_gone &&
			  putdata(&ctx->ops, pinfp,
				  (unsigned long)write_remote[w].iov_base,
				  write_local[w].iov_base,
				  write_local[w].iov_len) == 0;
		if (!ok) {
			if (!tracee_gone) {
				if (errno == ESRCH) {
					tracee_gone = true;
				} else if (is_dns[w]) {
					fprintf(stderr, "graftcp rewrite DNS UDP failed\n");
				} else {
					fprintf(stderr, "graftcp rewrite UDP failed\n");
				}
			}
			if (finish_tokens[w] != 0)
				mgraftcp_finish_udp_rewrite(finish_tokens[w], false);
			continue;
		}
		if (finish_tokens[w] != 0) {
			if (finish_retained[w])
				mgraftcp_start_udp_use(finish_tokens[w]);
			else
				mgraftcp_finish_udp_rewrite(finish_tokens[w], true);
		}
		if (!is_dns[w])
			append_batch_restore(pinfp, &pending_saved[w], total_count);
	}
	return true;
}

static void sendmmsg_pre_handle(struct tracer_ctx *ctx,
				struct proc_info *pinfp,
				const struct syscall_entry_info *info)
{
	int fd = (int)info->args[0];
	unsigned long base_addr = info->args[1];
	/* Like the kernel, use the low 32 bits of vlen and cap it at UIO_MAXIOV. */
	unsigned int count = (unsigned int)info->args[2];
	bool compat32 = is_compat32_abi(info->abi);
	size_t stride = compat32 ? sizeof(struct compat_mmsghdr) : sizeof(struct mmsghdr);
	unsigned long addr_limit = compat32 ? (unsigned long)UINT32_MAX : ULONG_MAX;
	struct tracked_socket *sock;
	union {
		struct mmsghdr native[64];
		struct compat_mmsghdr compat[64];
	} chunk_msgs;
	struct msg_dest_ref refs[64];
	bool may_retain;

	assert(pinfp->batch_restore_count == 0);
	if (count > UIO_MAXIOV)
		count = UIO_MAXIOV;
	if (count == 0 || base_addr == 0)
		return;
	sock = find_tracked_socket(pinfp, fd);
	if (sock == NULL || (sock->type & SOCK_TYPE_MASK) != SOCK_DGRAM)
		return;
	may_retain = udp_send_may_retain_dest(sock, info->args[3]);
	pinfp->batch_needs_retval = false;

	unsigned int i = 0;
	unsigned long addr = base_addr;
	while (i < count && addr <= addr_limit - stride) {
		unsigned int chunk = count - i;
		unsigned long max_fit = (addr_limit - addr) / stride;

		if (chunk > 64)
			chunk = 64;
		if (max_fit < chunk)
			chunk = max_fit == 0 ? 1U : (unsigned int)max_fit;

		ssize_t got = -1;
		unsigned int bulk_have = 0;
		bool hit_fault = false;

		if (chunk > 1) {
			size_t want_bytes = (size_t)chunk * stride;

			got = getdata_partial(&ctx->ops, pinfp, addr, &chunk_msgs, want_bytes);
			if (got >= 0) {
				bulk_have = (unsigned int)((size_t)got / stride);
				hit_fault = (size_t)got < want_bytes;
			}
		}

		if (got >= 0) {
			for (unsigned int k = 0; k < bulk_have; k++) {
				if (compat32) {
					refs[k].addr = (unsigned long)chunk_msgs.compat[k].msg_hdr.msg_name;
					refs[k].len = (int)chunk_msgs.compat[k].msg_hdr.msg_namelen;
				} else {
					refs[k].addr = (unsigned long)chunk_msgs.native[k].msg_hdr.msg_name;
					refs[k].len = (int)chunk_msgs.native[k].msg_hdr.msg_namelen;
				}
			}
			if (try_batch_rewrite_sendmmsg(ctx, pinfp, refs, bulk_have,
						       i, count, may_retain)) {
				i += bulk_have;
				addr += (unsigned long)bulk_have * stride;
			} else {
				for (unsigned int k = 0; k < bulk_have;
				     k++, i++, addr += stride) {
					struct saved_sockaddr saved;

					if (refs[k].addr == 0)
						continue;
					if (!rewrite_udp_sockaddr(ctx, pinfp,
								  refs[k].addr,
								  refs[k].len,
								  may_retain, &saved, NULL))
						continue;
					saved.index = i;
					append_batch_restore(pinfp, &saved, count);
				}
			}
			if (hit_fault) {
				/* One trailing entry may still have its msg_name/msg_namelen mapped. */
				struct msg_dest_ref tail;
				struct saved_sockaddr saved;

				if (i < count && addr <= addr_limit - stride &&
				    read_msghdr_dest(ctx, pinfp, addr, compat32, &tail) &&
				    tail.addr != 0 &&
				    rewrite_udp_sockaddr(ctx, pinfp, tail.addr, tail.len,
							 may_retain, &saved, NULL)) {
					saved.index = i;
					append_batch_restore(pinfp, &saved, count);
				}
				break;
			}
		} else {
			/* Single message or fallback without process_vm_readv. */
			for (unsigned int k = 0; k < chunk && addr <= addr_limit - stride;
			     k++, i++, addr += stride) {
				struct msg_dest_ref ref;
				struct saved_sockaddr saved;

				if (!read_msghdr_dest(ctx, pinfp, addr, compat32, &ref))
					goto done;
				if (ref.addr == 0)
					continue;
				if (!rewrite_udp_sockaddr(ctx, pinfp, ref.addr, ref.len,
							  may_retain, &saved, NULL))
					continue;
				saved.index = i;
				append_batch_restore(pinfp, &saved, count);
			}
		}
	}
done:
	if (pinfp->batch_restore_count > 0)
		pinfp->exit_op = EXIT_UDP_BATCH;
}

static void setsockopt_pre_handle(struct tracer_ctx *ctx,
				  struct proc_info *pinfp,
				  const struct syscall_entry_info *info)
{
	int fd, enabled;
	unsigned long addr;

	if (ctx->udp_port == 0 ||
	    (int)info->args[1] != IPPROTO_UDP ||
	    (int)info->args[2] != UDP_CORK ||
	    (long)info->args[4] < (long)sizeof(enabled))
		return;
	fd = (int)info->args[0];
	if (!is_tracked_dgram_socket_fd(pinfp, fd))
		return;
	addr = info->args[3];
	/* Mark before resuming. Another task sharing the socket can send
	 * before we observe the result. Keep it marked across toggles. */
	if (getdata(&ctx->ops, pinfp, addr, &enabled, sizeof(enabled)) < 0 || enabled)
		mark_socket_may_cork(pinfp, fd);
}

static void socketcall_pre_handle(struct tracer_ctx *ctx,
				  struct proc_info *pinfp,
				  const struct syscall_entry_info *info)
{
	int call = (int)info->args[0];
	unsigned long args_addr = info->args[1];
	uint32_t raw_args[6];
	size_t nargs;
	struct syscall_entry_info sub = {0};

	if (args_addr == 0)
		return;
	switch (call) {
	case SYS_SOCKET:
	case SYS_CONNECT:
	case SYS_GETPEERNAME:
		nargs = 3;
		break;
	case SYS_SENDTO:
		if (ctx->dns_port == 0 && ctx->udp_port == 0)
			return;
		nargs = 6;
		break;
	case SYS_SENDMSG:
		if (ctx->dns_port == 0 && ctx->udp_port == 0)
			return;
		nargs = 3;
		break;
	case SYS_SENDMMSG:
		if (ctx->dns_port == 0 && ctx->udp_port == 0)
			return;
		nargs = 4;
		break;
	case SYS_SETSOCKOPT:
		if (ctx->udp_port == 0)
			return;
		nargs = 5;
		break;
	default:
		return;
	}
	if (getdata(&ctx->ops, pinfp, args_addr, raw_args,
		    nargs * sizeof(raw_args[0])) < 0)
		return;
	sub.abi = info->abi;
	sub.nr = info->nr;
	for (size_t i = 0; i < nargs; i++)
		sub.args[i] = (unsigned long)raw_args[i];

	switch (call) {
	case SYS_SOCKET:
		socket_pre_handle(ctx, pinfp, &sub);
		break;
	case SYS_CONNECT:
		connect_pre_handle(ctx, pinfp, &sub);
		break;
	case SYS_GETPEERNAME:
		getpeername_pre_handle(ctx, pinfp, &sub);
		break;
	case SYS_SENDTO:
		sendto_pre_handle(ctx, pinfp, &sub);
		break;
	case SYS_SENDMSG:
		sendmsg_pre_handle(ctx, pinfp, &sub);
		break;
	case SYS_SENDMMSG:
		sendmmsg_pre_handle(ctx, pinfp, &sub);
		break;
	case SYS_SETSOCKOPT:
		setsockopt_pre_handle(ctx, pinfp, &sub);
		break;
	}
}

static void close_pre_handle(struct proc_info *pinfp,
			     const struct syscall_entry_info *info)
{
	untrack_socket_fd(pinfp, (int)info->args[0]);
}

static void dup_pre_handle(struct proc_info *pinfp,
			   const struct syscall_entry_info *info)
{
	int oldfd = (int)info->args[0];

	if (!tracked_socket_table_shared(pinfp) &&
	    !is_tracked_socket_fd(pinfp, oldfd))
		return;
	pinfp->exit_op = EXIT_DUP;
	pinfp->pending.dup.oldfd = oldfd;
	pinfp->pending.dup.newfd = -1;
	pinfp->pending.dup.fixed = false;
	pinfp->pending.dup.cloexec = false;
	snapshot_pending_dup_socket(pinfp, oldfd);
}

static void dup2_pre_handle(struct proc_info *pinfp,
			    const struct syscall_entry_info *info,
			    bool is_dup3)
{
	int oldfd = (int)info->args[0];
	int newfd = (int)info->args[1];

	if (oldfd == newfd)
		return;
	if (!tracked_socket_table_shared(pinfp) &&
	    !is_tracked_socket_fd(pinfp, oldfd) &&
	    !is_tracked_socket_fd(pinfp, newfd))
		return;
	pinfp->exit_op = EXIT_DUP;
	pinfp->pending.dup.oldfd = oldfd;
	pinfp->pending.dup.newfd = newfd;
	pinfp->pending.dup.fixed = true;
	pinfp->pending.dup.cloexec = is_dup3 &&
		(info->args[2] & O_CLOEXEC) != 0;
	snapshot_pending_dup_socket(pinfp, oldfd);
}

static void fcntl_pre_handle(struct proc_info *pinfp,
			     const struct syscall_entry_info *info)
{
	int oldfd = (int)info->args[0];
	int cmd = (int)info->args[1];

	if (!tracked_socket_table_shared(pinfp) &&
	    !is_tracked_socket_fd(pinfp, oldfd))
		return;
	if (cmd == F_SETFD) {
		pinfp->exit_op = EXIT_CLOEXEC;
		pinfp->pending.cloexec.fd = oldfd;
		pinfp->pending.cloexec.cloexec = (info->args[2] & FD_CLOEXEC) != 0;
		return;
	}
	if (cmd != F_DUPFD && cmd != F_DUPFD_CLOEXEC)
		return;
	pinfp->exit_op = EXIT_DUP;
	pinfp->pending.dup.oldfd = oldfd;
	pinfp->pending.dup.newfd = -1;
	pinfp->pending.dup.fixed = false;
	pinfp->pending.dup.cloexec = cmd == F_DUPFD_CLOEXEC;
	snapshot_pending_dup_socket(pinfp, oldfd);
}

static void dup_exiting_handle(struct proc_info *pinfp, int retfd)
{
	int newfd = pinfp->pending.dup.fixed ? pinfp->pending.dup.newfd : retfd;

	if (retfd >= 0 && newfd >= 0) {
		int rc;

		if (pinfp->pending.dup.fixed)
			untrack_socket_fd(pinfp, newfd);
		if (pinfp->pending.dup.has_snapshot)
			rc = apply_pending_dup_snapshot(pinfp, newfd);
		else
			rc = copy_tracked_socket_fd(pinfp, pinfp,
						    pinfp->pending.dup.oldfd,
						    newfd);
		if (rc < 0)
			fprintf(stderr, "graftcp failed to track duplicated socket fd %d\n",
				newfd);
		set_socket_cloexec(pinfp, newfd, pinfp->pending.dup.cloexec);
	}
	clear_pending_dup_snapshot(pinfp);
}

static uint64_t clone_pre_handle(struct proc_info *pinfp,
				 const struct syscall_entry_info *info)
{
	unsigned long flags = info->args[0];

#if defined(__x86_64__)
	if (flags & CLONE_UNTRACED) {
		unsigned long reg_off = info->abi == TRACEE_ABI_I386 ?
					(unsigned long)(sizeof(long) * RBX) :
					(unsigned long)(sizeof(long) * RDI);
		if (ptrace(PTRACE_POKEUSER, pinfp->pid,
			   (void *)reg_off,
			   (void *)(flags & ~CLONE_UNTRACED)) < 0)
			perror("ptrace(PTRACE_POKEUSER)");
		else
			flags &= ~CLONE_UNTRACED;
	}
#else
	(void)pinfp;
#endif
	return (uint64_t)flags;
}

static void socket_exiting_handle(struct proc_info *pinfp, int fd)
{
	if (fd < 0)
		return;
	if (track_socket_fd(pinfp, fd, pinfp->pending.socket.type) < 0)
		fprintf(stderr, "graftcp failed to track socket fd %d\n", fd);
}

static char **build_child_env_with_home(const char *home, char **entry_out)
{
	size_t count = 0;
	size_t home_len = strlen(home);
	char *entry = malloc(5 + home_len + 1);
	char **envp;
	bool replaced = false;

	if (entry == NULL) {
		perror("malloc");
		return NULL;
	}
	memcpy(entry, "HOME=", 5);
	memcpy(entry + 5, home, home_len + 1);

	if (environ != NULL) {
		while (environ[count] != NULL)
			count++;
	}
	envp = malloc((count + 2) * sizeof(*envp));
	if (envp == NULL) {
		free(entry);
		perror("malloc");
		return NULL;
	}
	for (size_t i = 0; i < count; i++) {
		if (!replaced && strncmp(environ[i], "HOME=", 5) == 0) {
			envp[i] = entry;
			replaced = true;
		} else {
			envp[i] = environ[i];
		}
	}
	if (!replaced)
		envp[count++] = entry;
	envp[count] = NULL;
	*entry_out = entry;
	return envp;
}

static void do_child(const struct tracer_ctx *ctx, const char *username,
		     char **argv, char **child_envp, int ready_fd,
		     pid_t tracer_pid)
{
	pid_t pid;
	char ready;
	ssize_t n;

	/* Until EXITKILL is installed, tracer death could leave us in SIGSTOP. */
	if (prctl(PR_SET_PDEATHSIG, (long)SIGKILL, 0L, 0L, 0L) < 0)
		child_die_errno("prctl(PR_SET_PDEATHSIG)");
	if (getppid() != tracer_pid)
		_exit(1);

	if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0)
		child_die_errno("ptrace(PTRACE_TRACEME)");

	pid = getpid();
	/*
	 * Induce a ptrace stop so the tracer can set PTRACE_O_TRACESECCOMP
	 * before any seccomp trace events can fire.
	 */
	if (kill(pid, SIGSTOP) < 0)
		child_die_errno("kill(SIGSTOP)");
	/* Detaching a stopped child resumes it, even if tracer setup failed. */
	do {
		n = read(ready_fd, &ready, 1);
	} while (n < 0 && errno == EINTR);
	if (n != 1 || ready != 'R')
		_exit(1);
	close(ready_fd);
	/* EXITKILL now owns the tracee lifetime. Avoid inheriting this at exec. */
	if (prctl(PR_SET_PDEATHSIG, 0L, 0L, 0L, 0L) < 0)
		child_die_errno("prctl(clear PR_SET_PDEATHSIG)");
	if (username &&
	    setgroups((size_t)ctx->run_group_count,
		      ctx->run_group_count > 0 ? ctx->run_groups : NULL) < 0)
		child_die_errno("setgroups");
#ifdef ENABLE_SECCOMP_BPF
	install_seccomp(ctx);
#endif
	if (username) {
		if (setregid(ctx->run_gid, ctx->run_gid) < 0)
			child_die_errno("setregid");
		if (setreuid(ctx->run_uid, ctx->run_uid) < 0)
			child_die_errno("setreuid");
	}
	if (child_envp != NULL)
		environ = child_envp;
	if (execvp(argv[0], argv) < 0)
		child_die_errno("execvp");
}

static int start_tracee(struct tracer_ctx *ctx, const char *username,
			char **argv, char **child_envp)
{
	pid_t child;
	pid_t tracer_pid = getpid();
	struct proc_info *pi;
	int pair[2];

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) < 0) {
		perror("startup socketpair");
		return -1;
	}
	child = fork();
	if (child < 0) {
		perror("fork");
		close(pair[0]);
		close(pair[1]);
		return -1;
	} else if (child == 0) {
		close(pair[0]);
		do_child(ctx, username, argv, child_envp, pair[1], tracer_pid);
	}
	close(pair[1]);
	ctx->startup_fd = pair[0];
	ctx->root_pid = child;
	pi = alloc_proc_info(ctx, child);
	if (pi == NULL) {
		perror("calloc");
		close(ctx->startup_fd);
		ctx->startup_fd = -1;
		ctx->root_pid = -1;
		if (kill(child, SIGKILL) == 0 || errno == ESRCH) {
			while (waitpid(child, NULL, __WALL) < 0 && errno == EINTR)
				;
		}
		return -1;
	}
	pi->flags |= FLAG_STARTUP;
	return 0;
}

/* A tracee can be in only one creation queue at a time (enforced by queue_state). */
static void enqueue_tracee(struct tracee_queue *queue, struct proc_info *p,
			   enum tracee_queue_state state)
{
	p->queue_state = state;
	p->creation_prev = queue->tail;
	p->creation_next = NULL;
	if (queue->tail)
		queue->tail->creation_next = p;
	else
		queue->head = p;
	queue->tail = p;
}

static void dequeue_tracee(struct tracee_queue *queue, struct proc_info *p)
{
	if (p->creation_prev)
		p->creation_prev->creation_next = p->creation_next;
	else
		queue->head = p->creation_next;
	if (p->creation_next)
		p->creation_next->creation_prev = p->creation_prev;
	else
		queue->tail = p->creation_prev;
	p->creation_prev = NULL;
	p->creation_next = NULL;
	p->queue_state = QUEUE_NONE;
}

static void start_child_creation(struct tracer_ctx *ctx, struct proc_info *p)
{
	if (p->queue_state == QUEUE_CREATOR)
		return;
	p->creation_seq = ++ctx->creation_seq;
	enqueue_tracee(&ctx->creators, p, QUEUE_CREATOR);
}

/* child_pid is zero if the creator retired without reporting a child. */
static bool finish_child_creation(struct tracer_ctx *ctx, struct proc_info *p,
				  pid_t child_pid)
{
	struct reaped_child **link = &ctx->reaped_children;
	bool matched = false;

	if (p->queue_state != QUEUE_CREATOR)
		return false;
	dequeue_tracee(&ctx->creators, p);
	while (*link) {
		struct reaped_child *child = *link;
		/* Overlapping creators may both report the same numeric PID.
		 * Keep rejecting ambiguous events until every candidate retires. */
		if (child_pid == child->pid && p->creation_seq <= child->creation_seq)
			matched = true;
		if (!ctx->creators.head || ctx->creators.head->creation_seq > child->creation_seq) {
			*link = child->next;
			free(child);
		} else {
			link = &child->next;
		}
	}
	return matched;
}

static void remove_waiting_child(struct tracer_ctx *ctx, struct proc_info *child)
{
	if (child->queue_state == QUEUE_WAITING_CHILD)
		dequeue_tracee(&ctx->waiting_children, child);
}

static int resume_tracee(struct tracer_ctx *ctx, struct proc_info *p, int sig)
{
	int request = PTRACE_SYSCALL;

#ifdef ENABLE_SECCOMP_BPF
	if (!exiting(p))
		request = PTRACE_CONT;
#endif
	if (ptrace(request, p->pid, 0, sig) == 0)
		return 0;
	if (errno != ESRCH)
		return -1;
	finish_child_creation(ctx, p, 0);
	return 0;
}

static int resume_unmatched_children(struct tracer_ctx *ctx)
{
	struct proc_info *oldest = ctx->creators.head;
	struct proc_info *child;

	/* Only creators already in the kernel when this stop was observed
	 * can supply the child's table. Later forks cannot prolong the wait. */
	while ((child = ctx->waiting_children.head) != NULL &&
	       (oldest == NULL || oldest->creation_seq > child->creation_seq)) {
		remove_waiting_child(ctx, child);
		fprintf(stderr, "graftcp: missing creation event for %d; inherited sockets are untracked\n",
			child->pid);
		if (resume_tracee(ctx, child, 0) < 0)
			return -1;
	}
	return 0;
}

static int remember_reaped_child(struct tracer_ctx *ctx, pid_t pid, uint64_t seq)
{
	struct reaped_child *child = malloc(sizeof(*child));

	if (child == NULL)
		return -1;
	child->pid = pid;
	child->creation_seq = seq;
	child->next = ctx->reaped_children;
	ctx->reaped_children = child;
	return 0;
}

static int inherit_child_proc_info(struct tracer_ctx *ctx,
				   struct proc_info *parent, unsigned event)
{
	unsigned long new_pid = 0;
	struct proc_info *child;

	if (event != PTRACE_EVENT_CLONE && event != PTRACE_EVENT_FORK &&
	    event != PTRACE_EVENT_VFORK)
		return 0;
	/* clone3 arguments can change after the entry stop. Without a
	 * queued creator the child may already have resumed or exited. */
	if (parent->queue_state != QUEUE_CREATOR)
		return 0;
	if (ptrace(PTRACE_GETEVENTMSG, parent->pid, 0, &new_pid) < 0) {
		int ret = errno == ESRCH ? 0 : -1;
		finish_child_creation(ctx, parent, 0);
		return ret;
	}
	if (finish_child_creation(ctx, parent, (pid_t)new_pid))
		return 0;
	child = find_proc_info(ctx, (pid_t)new_pid);
	if (!child)
		child = alloc_proc_info(ctx, (pid_t)new_pid);
	if (child == NULL)
		return -1;
	/* clone/clone3 can report any of these events, depending on its flags. */
	if (exiting(parent) && parent->exit_op == EXIT_CHILD_CREATE &&
	    (parent->pending.create.clone_flags & CLONE_FILES) != 0)
		share_tracked_sockets(child, parent);
	else if (copy_tracked_sockets(child, parent) < 0)
		return -1;

	if (child->queue_state == QUEUE_WAITING_CHILD) {
		remove_waiting_child(ctx, child);
		return resume_tracee(ctx, child, 0);
	}
	return 0;
}

static int trace_syscall_entering(struct tracer_ctx *ctx,
				  struct proc_info *pinfp)
{
	struct syscall_entry_info info;
	enum tracer_syscall sys;

	if (get_syscall_entry_info(&ctx->ops, pinfp->pid, &info) < 0)
		return -1;
	pinfp->abi = info.abi;
	pinfp->csn = info.nr;
	pinfp->exit_op = EXIT_NONE;
	sys = resolve_syscall(info.abi, info.nr);
	switch (sys) {
	case TRACER_SYS_NONE:
		break;
	case TRACER_SYS_SOCKET:
		socket_pre_handle(ctx, pinfp, &info);
		break;
	case TRACER_SYS_CONNECT:
		connect_pre_handle(ctx, pinfp, &info);
		break;
	case TRACER_SYS_GETPEERNAME:
		getpeername_pre_handle(ctx, pinfp, &info);
		break;
	case TRACER_SYS_SENDTO:
		sendto_pre_handle(ctx, pinfp, &info);
		break;
	case TRACER_SYS_SENDMSG:
		sendmsg_pre_handle(ctx, pinfp, &info);
		break;
	case TRACER_SYS_SENDMMSG:
		sendmmsg_pre_handle(ctx, pinfp, &info);
		break;
	case TRACER_SYS_SETSOCKOPT:
		setsockopt_pre_handle(ctx, pinfp, &info);
		break;
	case TRACER_SYS_CLOSE:
		close_pre_handle(pinfp, &info);
		break;
	case TRACER_SYS_CLONE: {
		uint64_t flags = clone_pre_handle(pinfp, &info);

		if (!(flags & CLONE_UNTRACED)) {
			start_child_creation(ctx, pinfp);
			pinfp->exit_op = EXIT_CHILD_CREATE;
			pinfp->pending.create.clone_flags = flags;
		}
		break;
	}
	case TRACER_SYS_CLONE3: {
		unsigned long addr = info.args[0];
		uint64_t flags = 0;

		/* flags is the first field of the Linux clone_args ABI. */
		if (getdata(&ctx->ops, pinfp, addr, &flags, sizeof(flags)) < 0)
			flags = 0;
		/* An untraced vfork can wait for its child without ever
		 * reporting a creation event. */
		if (!(flags & CLONE_UNTRACED)) {
			start_child_creation(ctx, pinfp);
			pinfp->exit_op = EXIT_CHILD_CREATE;
			pinfp->pending.create.clone_flags = flags;
		}
		break;
	}
	case TRACER_SYS_FORK:
	case TRACER_SYS_VFORK:
		start_child_creation(ctx, pinfp);
		pinfp->exit_op = EXIT_CHILD_CREATE;
		pinfp->pending.create.clone_flags = 0;
		break;
	case TRACER_SYS_UNSHARE:
		if ((info.args[0] & CLONE_FILES) != 0 &&
		    tracked_socket_table_shared(pinfp))
			pinfp->exit_op = EXIT_UNSHARE_FILES;
		break;
	case TRACER_SYS_IOCTL: {
		unsigned int req = (unsigned int)info.args[1];
		int fd = (int)info.args[0];

		if ((req == FIOCLEX || req == FIONCLEX) &&
		    (tracked_socket_table_shared(pinfp) ||
		     is_tracked_socket_fd(pinfp, fd))) {
			pinfp->exit_op = EXIT_CLOEXEC;
			pinfp->pending.cloexec.fd = fd;
			pinfp->pending.cloexec.cloexec = (req == FIOCLEX);
		}
		break;
	}
	case TRACER_SYS_CLOSE_RANGE: {
		unsigned int flags = (unsigned int)info.args[2];

		if (tracked_socket_count(pinfp) > 0 ||
		    tracked_socket_table_shared(pinfp)) {
			pinfp->exit_op = EXIT_CLOSE_RANGE;
			pinfp->pending.close_range.first = (unsigned int)info.args[0];
			pinfp->pending.close_range.last = (unsigned int)info.args[1];
			pinfp->pending.close_range.flags = flags;
		}
		break;
	}
	case TRACER_SYS_DUP:
		dup_pre_handle(pinfp, &info);
		break;
	case TRACER_SYS_DUP2:
		dup2_pre_handle(pinfp, &info, false);
		break;
	case TRACER_SYS_DUP3:
		dup2_pre_handle(pinfp, &info, true);
		break;
	case TRACER_SYS_FCNTL:
		fcntl_pre_handle(pinfp, &info);
		break;
	case TRACER_SYS_SOCKETCALL:
		socketcall_pre_handle(ctx, pinfp, &info);
		break;
	}
#ifdef ENABLE_SECCOMP_BPF
	/* Only stop on syscall exit when the exit path actually has work. */
	if (pinfp->exit_op != EXIT_NONE)
		pinfp->flags |= FLAG_INSYSCALL;
#else
	pinfp->flags |= FLAG_INSYSCALL;
#endif
	return 0;
}

static void finish_pending_udp_use(struct proc_info *pinfp, bool accepted)
{
	if (pinfp->exit_op == EXIT_SOCKADDR_RESTORE &&
	    pinfp->pending.sockaddr.udp_token != 0) {
		mgraftcp_finish_udp_use(pinfp->pending.sockaddr.udp_token,
					accepted);
		pinfp->pending.sockaddr.udp_token = 0;
	}
}

static void retire_tracee(struct tracer_ctx *ctx, struct proc_info *pinfp)
{
	/* A surviving socket alias may still use an in-flight destination. */
	finish_pending_udp_use(pinfp, true);
	finish_udp_batch(ctx, pinfp, UINT_MAX, false);
	clear_pending_dup_snapshot(pinfp);
	clear_pending_sockaddr_peer(pinfp);
	clear_pending_getpeername(pinfp);
	pinfp->exit_op = EXIT_NONE;
	finish_child_creation(ctx, pinfp, 0);
	remove_waiting_child(ctx, pinfp);
	free_proc_info(ctx, pinfp);
}

static void unshare_files(struct proc_info *pinfp)
{
	if (unshare_tracked_sockets(pinfp) < 0) {
		perror("copy socket table");
		exit(1);
	}
}

static void handle_exec(struct tracer_ctx *ctx, struct proc_info *pinfp)
{
	unsigned long old_tid = 0;
	struct proc_info *old;

	/* A non-leader exec takes over the leader's TID. */
	if (ptrace(PTRACE_GETEVENTMSG, pinfp->pid, 0, &old_tid) == 0 &&
	    old_tid != (unsigned long)pinfp->pid &&
	    (old = find_proc_info(ctx, (pid_t)old_tid)) != NULL) {
		share_tracked_sockets(pinfp, old);
		retire_tracee(ctx, old);
	}
	finish_child_creation(ctx, pinfp, 0);
	remove_waiting_child(ctx, pinfp);
	unshare_files(pinfp);
	close_exec_sockets(pinfp);
	finish_pending_udp_use(pinfp, true);
	finish_udp_batch(ctx, pinfp, UINT_MAX, false);
	clear_pending_dup_snapshot(pinfp);
	clear_pending_sockaddr_peer(pinfp);
	clear_pending_getpeername(pinfp);
	pinfp->exit_op = EXIT_NONE;
	/* Kernel resets dumpable/creds on exec; retry process_vm_readv/writev. */
	pinfp->flags &= ~FLAG_VM_RW_EPERM;
#ifdef ENABLE_SECCOMP_BPF
	pinfp->flags &= ~FLAG_INSYSCALL;
	pinfp->csn = -1;
#else
	/* PTRACE_SYSCALL also reports the successful exec's exit stop. */
	pinfp->flags |= FLAG_INSYSCALL;
	pinfp->csn = SYS_execve;
#endif
}

static int trace_syscall_exiting(struct tracer_ctx *ctx,
				 struct proc_info *pinfp)
{
	long child_ret;
	enum syscall_exit_op op = pinfp->exit_op;

	switch (op) {
	case EXIT_NONE:
		break;
	case EXIT_SOCKET:
		child_ret = get_retval(&ctx->ops, pinfp->pid, pinfp->abi);
		if (errno) {
			/* Let the wait loop collect the tracee exit status. */
			if (errno == ESRCH)
				break;
			perror("ptrace");
			exit(errno);
		}
		socket_exiting_handle(pinfp, (int)child_ret);
		break;
	case EXIT_SOCKADDR_RESTORE: {
		bool restore = pinfp->pending.sockaddr.len > 0;
		bool have_ret = false;
		long ret_val = 0;
		int ret_err = 0;

		if (pinfp->pending.sockaddr.udp_token != 0 ||
		    pinfp->pending.sockaddr.peer_sock != NULL) {
			ret_val = get_retval(&ctx->ops, pinfp->pid, pinfp->abi);
			ret_err = errno;
			have_ret = true;
		}
		if (pinfp->pending.sockaddr.udp_token != 0) {
			/* An unreadable result may have installed the destination. */
			finish_pending_udp_use(pinfp, ret_val >= 0 || ret_err != 0);
			if (ret_err == ESRCH)
				restore = false;
		}
		if (pinfp->pending.sockaddr.peer_sock != NULL) {
			if (have_ret && ret_err == 0) {
				struct socket_state *st =
					pinfp->pending.sockaddr.peer_sock;

				switch (pinfp->pending.sockaddr.peer_action) {
				case PEER_ACTION_NONE:
					break;
				case PEER_ACTION_CLEAR:
					if (ret_val == 0 ||
					    ret_val == -EINPROGRESS ||
					    ret_val == -EINTR)
						st->peer.valid = false;
					break;
				case PEER_ACTION_CLEAR_ON_FAIL:
					if (ret_val < 0 &&
					    ret_val != -EINPROGRESS &&
					    ret_val != -EINTR &&
					    ret_val != -EALREADY &&
					    ret_val != -EISCONN &&
					    ret_val != -EINVAL &&
					    ret_val != -EFAULT)
						st->peer.valid = false;
					break;
				case PEER_ACTION_UPDATE:
					if (ret_val == 0 ||
					    ret_val == -EINPROGRESS ||
					    ret_val == -EINTR) {
						st->peer.orig_len =
							pinfp->pending.sockaddr.peer_orig_len;
						memcpy(st->peer.orig_sa,
						       pinfp->pending.sockaddr.peer_orig_sa,
						       st->peer.orig_len);
						st->peer.proxy_len =
							pinfp->pending.sockaddr.peer_proxy_len;
						memcpy(st->peer.proxy_sa,
						       pinfp->pending.sockaddr.peer_proxy_sa,
						       st->peer.proxy_len);
						st->peer.valid = true;
					}
					break;
				}
			}
			if (ret_err == ESRCH)
				restore = false;
			clear_pending_sockaddr_peer(pinfp);
		}
		if (restore &&
		    putdata(&ctx->ops, pinfp, pinfp->pending.sockaddr.addr,
			    pinfp->pending.sockaddr.data,
			    pinfp->pending.sockaddr.len) < 0 &&
		    errno != ESRCH)
			fprintf(stderr, "graftcp restore sockaddr failed\n");
		break;
	}
	case EXIT_GETPEERNAME:
		getpeername_exiting_handle(ctx, pinfp);
		break;
	case EXIT_UDP_BATCH:
		if (!pinfp->batch_needs_retval) {
			finish_udp_batch(ctx, pinfp, UINT_MAX, true);
			break;
		}
		child_ret = get_retval(&ctx->ops, pinfp->pid, pinfp->abi);
		if (errno != 0) {
			/* An unreadable result may have sent the whole batch.
			 * Skip restore only if the tracee is gone (ESRCH). */
			finish_udp_batch(ctx, pinfp, UINT_MAX, errno != ESRCH);
			break;
		}
		/* The kernel queues a message before it stores msg_len, and does
		 * not count the message if that store faults. So the message
		 * after the last one counted may be queued too, as may the
		 * first one when the call fails with EFAULT. */
		finish_udp_batch(ctx, pinfp,
				 child_ret > 0 ? (unsigned int)child_ret + 1U :
				 (unsigned int)(child_ret == -EFAULT), true);
		break;
	case EXIT_DUP:
		child_ret = get_retval(&ctx->ops, pinfp->pid, pinfp->abi);
		if (errno) {
			clear_pending_dup_snapshot(pinfp);
			if (errno == ESRCH)
				break;
			perror("ptrace");
			exit(errno);
		}
		dup_exiting_handle(pinfp, (int)child_ret);
		break;
	case EXIT_CLOEXEC:
		child_ret = get_retval(&ctx->ops, pinfp->pid, pinfp->abi);
		if (errno) {
			if (errno == ESRCH)
				break;
			perror("ptrace");
			exit(errno);
		}
		if (child_ret >= 0)
			set_socket_cloexec(pinfp, pinfp->pending.cloexec.fd,
					   pinfp->pending.cloexec.cloexec);
		break;
	case EXIT_UNSHARE_FILES:
		if (get_retval(&ctx->ops, pinfp->pid, pinfp->abi) == 0 && errno == 0)
			unshare_files(pinfp);
		break;
	case EXIT_CLOSE_RANGE:
		if (get_retval(&ctx->ops, pinfp->pid, pinfp->abi) == 0 && errno == 0) {
			if (pinfp->pending.close_range.flags & GRAFTCP_CLOSE_RANGE_UNSHARE)
				unshare_files(pinfp);
			close_tracked_range(pinfp,
					    pinfp->pending.close_range.first,
					    pinfp->pending.close_range.last,
					    (pinfp->pending.close_range.flags &
					     GRAFTCP_CLOSE_RANGE_CLOEXEC) != 0);
		}
		break;
	case EXIT_CHILD_CREATE:
		break;
	}

	finish_child_creation(ctx, pinfp, 0);
	pinfp->exit_op = EXIT_NONE;
	pinfp->flags &= ~FLAG_INSYSCALL;
	return 0;
}

static bool is_syscall_stop(int status)
{
	return WIFSTOPPED(status) && WSTOPSIG(status) == (SIGTRAP | 0x80);
}

static bool is_group_stop(pid_t pid)
{
	siginfo_t si;

	errno = 0;
	if (ptrace(PTRACE_GETSIGINFO, pid, 0, &si) == 0)
		return false;
	return errno == EINVAL;
}

static int do_trace(struct tracer_ctx *ctx)
{
	pid_t child;
	int status;
	int sig;
	unsigned event;
	struct proc_info *pinfp;
	long ptrace_options = PTRACE_O_TRACESYSGOOD |
			      PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC |
#ifdef ENABLE_SECCOMP_BPF
			      PTRACE_O_TRACESECCOMP |
#endif
			      PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK |
			      PTRACE_O_EXITKILL;

	for (;;) {
		if (resume_unmatched_children(ctx) < 0)
			return -1;
		do {
			child = waitpid(-1, &status, __WALL);
		} while (child < 0 && errno == EINTR);
		if (child < 0) {
			if (errno == ECHILD)
				return 0;
			return -1;
		}
		pinfp = find_proc_info(ctx, child);
		if (!WIFSTOPPED(status)) {
			if (child == ctx->root_pid && WIFEXITED(status))
				ctx->exit_code = WEXITSTATUS(status);
			else if (child == ctx->root_pid && WIFSIGNALED(status))
				ctx->exit_code = 128 + WTERMSIG(status);
			if (!pinfp || pinfp->queue_state == QUEUE_WAITING_CHILD) {
				uint64_t seq = pinfp ? pinfp->creation_seq : ctx->creation_seq;

				if (ctx->creators.head &&
				    ctx->creators.head->creation_seq <= seq &&
				    remember_reaped_child(ctx, child, seq) < 0)
					return -1;
				if (!pinfp)
					continue;
			}
			retire_tracee(ctx, pinfp);
			continue;
		}
		if (!pinfp) {
			pinfp = alloc_proc_info(ctx, child);
			/* The child's initial stop can arrive before the parent's
			 * creation event. Install its table before it runs. */
			if (pinfp && WSTOPSIG(status) == SIGSTOP) {
				pinfp->creation_seq = ctx->creation_seq;
				enqueue_tracee(&ctx->waiting_children, pinfp,
					       QUEUE_WAITING_CHILD);
				continue;
			}
		}
		if (pinfp == NULL) {
			perror("calloc");
			exit(errno);
		}

		if (pinfp->flags & FLAG_STARTUP) {
			ssize_t n;

			if (ptrace(PTRACE_SETOPTIONS, child, 0,
				   ptrace_options) < 0) {
				int setup_errno = errno;

				/* SIGKILL can race the stop; wait for the exit status. */
				if (setup_errno == ESRCH)
					continue;
				/* EXITKILL is not active; the child is still at SIGSTOP. */
				if (kill(child, SIGKILL) < 0 && errno != ESRCH &&
				    ptrace(PTRACE_CONT, child, 0, SIGKILL) < 0 && errno != ESRCH) {
					perror("terminate tracee");
				} else {
					while (waitpid(child, NULL, __WALL) < 0) {
						if (errno == EINTR)
							continue;
						if (errno != ECHILD)
							perror("waitpid");
						break;
					}
				}
				errno = setup_errno;
				perror("ptrace(PTRACE_SETOPTIONS)");
				exit(setup_errno);
			}
			do {
				n = send(ctx->startup_fd, "R", 1, MSG_NOSIGNAL);
			} while (n < 0 && errno == EINTR);
			if (n < 0 && errno != EPIPE && errno != ECONNRESET) {
				perror("confirm tracee startup");
				exit(1);
			}
			close(ctx->startup_fd);
			ctx->startup_fd = -1;
			pinfp->flags &= ~FLAG_STARTUP;
		}
		event = ((unsigned)status >> 16);

		sig = 0;
		if (event != 0) {
			if (event == PTRACE_EVENT_EXEC)
				handle_exec(ctx, pinfp);
#ifdef ENABLE_SECCOMP_BPF
			if (event == PTRACE_EVENT_SECCOMP &&
			    trace_syscall_entering(ctx, pinfp) < 0 && errno != ESRCH)
				perror("trace_syscall_entering");
#endif
			if (inherit_child_proc_info(ctx, pinfp, event) < 0) {
				perror("initialize new tracee");
				return -1;
			}
			goto end;
		}
		if (is_syscall_stop(status)) {
			int rc = exiting(pinfp) ? trace_syscall_exiting(ctx, pinfp) :
				 trace_syscall_entering(ctx, pinfp);
			if (rc < 0 && errno != ESRCH)
				perror("trace_syscall");
			goto end;
		}

		sig = WSTOPSIG(status);
		if (sig == SIGSTOP ||
		    ((sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU) &&
		     is_group_stop(child)))
			sig = 0;
end:
		if (resume_tracee(ctx, pinfp, sig) < 0)
			return -1;
	}
	return 0;
}

static int prepare_run_groups(struct tracer_ctx *ctx, const char *username,
			      gid_t gid)
{
	gid_t *groups;
	int ngroups = 16;

	for (;;) {
		int requested = ngroups;

		groups = calloc((size_t)ngroups, sizeof(*groups));
		if (groups == NULL) {
			perror("calloc");
			return -1;
		}
		if (getgrouplist(username, gid, groups, &requested) >= 0) {
			free(ctx->run_groups);
			ctx->run_groups = groups;
			ctx->run_group_count = requested;
			return 0;
		}
		free(groups);
		if (requested > ngroups) {
			ngroups = requested;
			continue;
		}
		if (ngroups > INT_MAX / 2) {
			fprintf(stderr, "too many groups for user '%s'\n",
				username);
			return -1;
		}
		ngroups *= 2;
	}
}

static void tracer_ctx_destroy(struct tracer_ctx *ctx)
{
	struct proc_info *p;
	struct reaped_child *rc;

	if (ctx == NULL)
		return;
	if (ctx->startup_fd >= 0) {
		close(ctx->startup_fd);
		ctx->startup_fd = -1;
	}
	while ((p = first_proc_info(ctx)) != NULL)
		retire_tracee(ctx, p);
	ctx->creators.head = ctx->creators.tail = NULL;
	ctx->waiting_children.head = ctx->waiting_children.tail = NULL;
	while ((rc = ctx->reaped_children) != NULL) {
		ctx->reaped_children = rc->next;
		free(rc);
	}
	free(ctx->run_groups);
	cidr_trie_free(ctx->blacklist_ip);
	cidr_trie_free(ctx->whitelist_ip);
	memset(ctx, 0, sizeof(*ctx));
	ctx->ignore_local = true;
	ctx->root_pid = -1;
	ctx->startup_fd = -1;
}

int client_prepare(const struct graftcp_config *cfg, int argc, char **argv)
{
	struct tracer_ctx *ctx = &g_tracer;
	char **child_envp = NULL;
	char *home_entry = NULL;
	char **child_argv = NULL;
	const char *blackip_file_path;
	const char *whiteip_file_path;
	const char *username;

	tracer_ctx_destroy(ctx);

	if (cfg == NULL) {
		fprintf(stderr, "graftcp: missing tracer configuration\n");
		return 1;
	}
	if (cfg->dns6_port != 0 && cfg->dns_port == 0) {
		fprintf(stderr, "--dns6-port requires --dns-port\n");
		return 1;
	}
	if (argc <= 0 || argv == NULL || argv[0] == NULL || argv[0][0] == '\0') {
		fprintf(stderr, "graftcp: missing target command\n");
		return 1;
	}

	blackip_file_path = (cfg->blackip_file && cfg->blackip_file[0] != '\0') ?
			    cfg->blackip_file : NULL;
	whiteip_file_path = (cfg->whiteip_file && cfg->whiteip_file[0] != '\0') ?
			    cfg->whiteip_file : NULL;
	username = (cfg->username && cfg->username[0] != '\0') ?
		   cfg->username : NULL;

	ctx->ignore_local = cfg->ignore_local;
	if (blackip_file_path && load_ip_file(blackip_file_path, &ctx->blacklist_ip) < 0)
		goto fail;
	if (whiteip_file_path && load_ip_file(whiteip_file_path, &ctx->whitelist_ip) < 0)
		goto fail;
	ctx->local_port = cfg->local_port != 0 ? cfg->local_port : DEFAULT_LOCAL_PORT;
	ctx->dns_port = cfg->dns_port;
	ctx->dns6_port = cfg->dns6_port;
	ctx->udp_port = cfg->udp_port;

	if (username) {
		struct passwd *pent;

		if (geteuid() != 0) {
			fprintf(stderr, "You must be root to use the -u option\n");
			goto fail;
		}
		pent = getpwnam(username);
		if (pent == NULL) {
			fprintf(stderr, "Cannot find user '%s'\n", username);
			goto fail;
		}
		ctx->run_gid = pent->pw_gid;
		ctx->run_uid = pent->pw_uid;
		if (prepare_run_groups(ctx, username, ctx->run_gid) < 0)
			goto fail;
		child_envp = build_child_env_with_home(pent->pw_dir, &home_entry);
		if (child_envp == NULL)
			goto fail;
	}

	/* Ensure target argv is NULL-terminated without reading past argv[argc - 1]. */
	child_argv = malloc(((size_t)argc + 1) * sizeof(*child_argv));
	if (child_argv == NULL) {
		perror("malloc");
		goto fail;
	}
	memcpy(child_argv, argv, (size_t)argc * sizeof(*child_argv));
	child_argv[argc] = NULL;

	if (start_tracee(ctx, username, child_argv, child_envp) < 0)
		goto fail;

	free(child_argv);
	free(child_envp);
	free(home_entry);
	free(ctx->run_groups);
	ctx->run_groups = NULL;
	ctx->run_group_count = 0;
	return 0;

fail:
	free(child_argv);
	free(child_envp);
	free(home_entry);
	tracer_ctx_destroy(ctx);
	return 1;
}

int client_trace(void)
{
	struct tracer_ctx *ctx = &g_tracer;
	int ret = do_trace(ctx);
	int code = ret < 0 ? -1 : ctx->exit_code;

	tracer_ctx_destroy(ctx);
	return code;
}
