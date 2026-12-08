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
#include <getopt.h>
#include <stdlib.h>
#include <ctype.h>
#include <stddef.h>
#include <pwd.h>
#include <grp.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/uio.h>
#include <netinet/udp.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 8, 0)
#define ENABLE_SECCOMP_BPF
#endif
#ifdef ENABLE_SECCOMP_BPF
#include <linux/audit.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#endif /* ifdef ENABLE_SECCOMP_BPF */

#include "graftcp.h"
#include "cidr-trie.h"

#ifndef VERSION
#define VERSION "v0.10.0"
#endif

#ifdef SYS_close_range
/* Values from the Linux UAPI, also usable with older C library headers. */
#define GRAFTCP_CLOSE_RANGE_UNSHARE (1U << 1)
#define GRAFTCP_CLOSE_RANGE_CLOEXEC (1U << 2)
#endif

#ifndef PTRACE_O_EXITKILL
/* glibc declares this option as an enum, so use its Linux ABI value. */
#define PTRACE_O_EXITKILL (1U << 20)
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
static const bool DEFAULT_IGNORE_LOCAL = true;

static uint16_t LOCAL_PROXY_PORT;
static uint16_t DNS_PROXY_PORT;
static uint16_t DNS_PROXY_PORT6;
static uint16_t UDP_PROXY_PORT;

static bool IGNORE_LOCAL = true;
static cidr_trie_t *BLACKLIST_IP = NULL;
static cidr_trie_t *WHITELIST_IP = NULL;

static uid_t run_uid;
static gid_t run_gid;
static gid_t *run_groups;
static int run_group_count;

static int exit_code = 0;
static pid_t root_pid = -1;
static int startup_fd = -1;

struct tracee_queue {
	struct proc_info *head;
	struct proc_info *tail;
};

static struct tracee_queue creators;
static struct tracee_queue waiting_children;
static uint64_t creation_seq;

/* Only used when a child dies before its creator reports its PID. */
struct reaped_child {
	pid_t pid;
	uint64_t creation_seq;
	struct reaped_child *next;
};
static struct reaped_child *reaped_children;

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

/* xstrdup duplicates s and exits the process if allocation fails. The CLI
 * setup paths are not in a position to recover from OOM and would otherwise
 * each open-code the same perror+exit. */
static char *xstrdup(const char *s)
{
	char *copy = strdup(s);

	if (copy == NULL) {
		perror("strdup");
		exit(1);
	}
	return copy;
}

static uint16_t parse_port(const char *value, const char *option)
{
	char *end;
	unsigned long port;

	if (value == NULL || *value == '\0') {
		fprintf(stderr, "%s requires a port in 1..65535\n", option);
		exit(1);
	}
	errno = 0;
	port = strtoul(value, &end, 10);
	if (errno != 0 || *end != '\0' || port == 0 || port > UINT16_MAX) {
		fprintf(stderr, "%s invalid port '%s'; expected 1..65535\n",
			option, value);
		exit(1);
	}
	return (uint16_t)port;
}

static bool port_matches(uint16_t port, uint16_t expected)
{
	return expected != 0 && ntohs(port) == expected;
}

static bool is_loopback4(uint32_t ip)
{
	return (ntohl(ip) & 0xff000000U) == 0x7f000000U;
}

static bool is_internal_proxy_endpoint4(const struct sockaddr_in *sa,
					bool stream)
{
	if (!is_loopback4(sa->sin_addr.s_addr) && sa->sin_addr.s_addr != 0)
		return false;
	if (stream)
		return port_matches(sa->sin_port, LOCAL_PROXY_PORT);
	return port_matches(sa->sin_port, DNS_PROXY_PORT) ||
	       port_matches(sa->sin_port, UDP_PROXY_PORT);
}

static bool is_internal_proxy_endpoint6(const struct sockaddr_in6 *sa6,
					bool stream)
{
	const struct in6_addr *addr = &sa6->sin6_addr;
	uint32_t mapped4;

	if (IN6_IS_ADDR_LOOPBACK(addr) || IN6_IS_ADDR_UNSPECIFIED(addr)) {
		if (stream)
			return port_matches(sa6->sin6_port, LOCAL_PROXY_PORT);
		return port_matches(sa6->sin6_port, DNS_PROXY_PORT6);
	}
	if (IN6_IS_ADDR_V4MAPPED(addr)) {
		memcpy(&mapped4, addr->s6_addr + 12, sizeof(mapped4));
		if (!is_loopback4(mapped4) && mapped4 != 0)
			return false;
		if (stream)
			return port_matches(sa6->sin6_port, LOCAL_PROXY_PORT);
		return port_matches(sa6->sin6_port, DNS_PROXY_PORT) ||
		       port_matches(sa6->sin6_port, UDP_PROXY_PORT);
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

static bool ip4_is_ignore(uint32_t ip);
static bool ip6_is_ignore(const uint8_t *ip);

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
static size_t build_dns_rewrite_sockaddr(const struct dest_endpoint *dest,
					 union inet_sockaddr *out)
{
	if (DNS_PROXY_PORT == 0 || dest->port != 53)
		return 0;
	if (dest->family == AF_INET) {
		build_loopback_sockaddr4(&out->v4, INADDR_LOOPBACK,
					 DNS_PROXY_PORT);
		return sizeof(out->v4);
	}
	if (dest->family != AF_INET6)
		return 0;
	if (DNS_PROXY_PORT6 != 0 &&
	    !IN6_IS_ADDR_V4MAPPED(&dest->sa.v6.sin6_addr))
		build_dns_sockaddr6(&out->v6, DNS_PROXY_PORT6);
	else
		build_loopback_sockaddr6(&out->v6, INADDR_LOOPBACK,
					 DNS_PROXY_PORT);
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
static bool read_dest_endpoint(pid_t pid, unsigned long addr, int addrlen,
			       struct dest_endpoint *out)
{
	size_t read_len;

	if (addr == 0 || addrlen < (int)sizeof(out->sa.v4) ||
	    addrlen > (int)sizeof(struct sockaddr_storage))
		return false;
	read_len = addrlen >= (int)sizeof(out->sa.v6) ?
		   sizeof(out->sa.v6) : sizeof(out->sa.v4);
	if (getdata(pid, addr, &out->sa, read_len) < 0)
		return false;

	return parse_dest_endpoint_buf(out, read_len);
}

/* dest_is_internal_proxy reports whether dest names one of the embedded
 * loopback proxy listeners we just installed, so we don't recurse into
 * ourselves.
 */
static bool dest_is_internal_proxy(const struct dest_endpoint *dest, bool stream)
{
	if (dest->family == AF_INET)
		return is_internal_proxy_endpoint4(&dest->sa.v4, stream);
	return is_internal_proxy_endpoint6(&dest->sa.v6, stream);
}

/* Returns the loopback token when dest addresses the embedded generic UDP
 * proxy listener, or 0 otherwise. */
static uint32_t dest_internal_udp_token(const struct dest_endpoint *dest)
{
	uint32_t raw;

	if (UDP_PROXY_PORT == 0 || dest->port != UDP_PROXY_PORT)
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
static bool dest_is_in_ignore_list(const struct dest_endpoint *dest)
{
	if (dest->family == AF_INET)
		return ip4_is_ignore(dest->sa.v4.sin_addr.s_addr);
	return ip6_is_ignore(dest->sa.v6.sin6_addr.s6_addr);
}

/* write_loopback_token rewrites the tracee's destination sockaddr at addr to
 * point at the loopback token.
 */
static bool write_loopback_token(pid_t pid, unsigned long addr,
				 const struct dest_endpoint *dest,
				 uint32_t token, uint16_t loopback_port)
{
	union inet_sockaddr proxy_sa;

	if (dest->family == AF_INET)
		build_loopback_sockaddr4(&proxy_sa.v4, token, loopback_port);
	else
		build_loopback_sockaddr6(&proxy_sa.v6, token, loopback_port);
	return putdata(pid, addr, &proxy_sa, (size_t)dest->len) == 0;
}

static void load_ip_file(const char *path, cidr_trie_t **trie)
{
	FILE *f;
	char *line = NULL;
	size_t len = 0;
	ssize_t read;
	unsigned int line_no = 0;

	f = fopen(path, "r");
	if (f == NULL) {
		perror("fopen");
		exit(1);
	}
	if (*trie == NULL) {
		*trie = cidr_trie_new();
		if (*trie == NULL) {
			perror("calloc");
			exit(1);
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
}

static bool ip4_is_ignore(uint32_t ip)
{
	uint32_t host_ip = ntohl(ip);

	if (IGNORE_LOCAL &&
	    ((host_ip & 0xff000000U) == 0x7f000000U || host_ip == 0))
		return true;
	if (BLACKLIST_IP && cidr4_trie_lookup(BLACKLIST_IP, host_ip))
		return true;
	if (WHITELIST_IP && !cidr4_trie_lookup(WHITELIST_IP, host_ip))
		return true;
	return false;
}

static bool ip6_is_ignore(const uint8_t *ip)
{
	struct in6_addr addr;

	memcpy(&addr, ip, sizeof(addr));
	if (IN6_IS_ADDR_V4MAPPED(&addr)) {
		uint32_t v4, host_v4;

		memcpy(&v4, ip + 12, sizeof(v4));
		host_v4 = ntohl(v4);
		if (IGNORE_LOCAL &&
		    ((host_v4 & 0xff000000U) == 0x7f000000U || host_v4 == 0))
			return true;
		if (BLACKLIST_IP &&
		    (cidr4_trie_lookup(BLACKLIST_IP, host_v4) ||
		     cidr6_trie_lookup(BLACKLIST_IP, ip)))
			return true;
		if (WHITELIST_IP &&
		    !(cidr4_trie_lookup(WHITELIST_IP, host_v4) ||
		      cidr6_trie_lookup(WHITELIST_IP, ip)))
			return true;
		return false;
	}
	if (IGNORE_LOCAL &&
	    (IN6_IS_ADDR_LOOPBACK(&addr) || IN6_IS_ADDR_UNSPECIFIED(&addr)))
		return true;
	if (BLACKLIST_IP && cidr6_trie_lookup(BLACKLIST_IP, ip))
		return true;
	if (WHITELIST_IP && !cidr6_trie_lookup(WHITELIST_IP, ip))
		return true;
	return false;
}

#ifdef ENABLE_SECCOMP_BPF
#if defined(__x86_64__) && !defined(__ILP32__)
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__i386__)
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_I386
#elif (defined(__aarch64__) || defined(__arm64__)) && !defined(__AARCH64EB__)
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__arm__)
#if defined(__ARMEB__)
#ifdef AUDIT_ARCH_ARMEB
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_ARMEB
#endif
#else
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_ARM
#endif
#endif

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
	BPF_LBL_IOCTL,
	BPF_LBL_FCNTL,
	BPF_LBL_UNSHARE,
	BPF_LBL_SETSOCKOPT,
	BPF_LBL_SOCKET,
	BPF_LBL_COUNT,
};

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
	struct sock_filter insns[128];
	uint16_t len;
	int16_t labels[BPF_LBL_COUNT];
	struct bpf_fixup fixups[128];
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

static unsigned int build_seccomp_filter(struct bpf_builder *b, bool trace_dns,
					 bool trace_udp)
{
	struct seccomp_rule rules[24];
	unsigned int nrules = 0;
	bool trace_dgram = trace_dns || trace_udp;

#define ADD_RULE(syscall_nr, lbl) do {					\
	rules[nrules].nr = (uint32_t)(syscall_nr);			\
	rules[nrules].target_label = (uint8_t)(lbl);			\
	nrules++;							\
} while (0)

	ADD_RULE(SYS_close, BPF_LBL_TRACE);
	ADD_RULE(SYS_socket, BPF_LBL_SOCKET);
	ADD_RULE(SYS_connect, BPF_LBL_TRACE);
	ADD_RULE(SYS_clone, BPF_LBL_TRACE);
	ADD_RULE(SYS_unshare, BPF_LBL_UNSHARE);
#ifdef SYS_clone3
	ADD_RULE(SYS_clone3, BPF_LBL_TRACE);
#endif
#ifdef SYS_fork
	ADD_RULE(SYS_fork, BPF_LBL_TRACE);
#endif
#ifdef SYS_vfork
	ADD_RULE(SYS_vfork, BPF_LBL_TRACE);
#endif
#ifdef SYS_close_range
	ADD_RULE(SYS_close_range, BPF_LBL_TRACE);
#endif
	ADD_RULE(SYS_ioctl, BPF_LBL_IOCTL);
	ADD_RULE(SYS_dup, BPF_LBL_TRACE);
#ifdef SYS_dup2
	ADD_RULE(SYS_dup2, BPF_LBL_TRACE);
#endif
	ADD_RULE(SYS_dup3, BPF_LBL_TRACE);
	ADD_RULE(SYS_fcntl, BPF_LBL_FCNTL);
#ifdef SYS_fcntl64
	ADD_RULE(SYS_fcntl64, BPF_LBL_FCNTL);
#endif
	if (trace_dgram) {
		ADD_RULE(SYS_sendto, BPF_LBL_TRACE);
		ADD_RULE(SYS_sendmsg, BPF_LBL_TRACE);
		ADD_RULE(SYS_sendmmsg, BPF_LBL_TRACE);
	}
	if (trace_udp)
		ADD_RULE(SYS_setsockopt, BPF_LBL_SETSOCKOPT);
#undef ADD_RULE

	/* Insertion sort by syscall number (async-signal-safe, zero alloc). */
	for (unsigned int i = 1; i < nrules; i++) {
		struct seccomp_rule key = rules[i];
		unsigned int j = i;

		while (j > 0 && rules[j - 1].nr > key.nr) {
			rules[j] = rules[j - 1];
			j--;
		}
		rules[j] = key;
	}

	bpf_init(b);
#ifdef GRAFTCP_AUDIT_ARCH
	/* Only intercept native-ABI syscalls so compat syscalls never match
	 * unrelated native syscall numbers. */
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
						 offsetof(struct seccomp_data, arch)));
	bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, GRAFTCP_AUDIT_ARCH,
		   -1, BPF_LBL_ALLOW);
#endif
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
						 offsetof(struct seccomp_data, nr)));
	bpf_emit_bst(b, rules, 0, nrules);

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

	bpf_bind(b, BPF_LBL_TRACE);
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE));
	bpf_bind(b, BPF_LBL_ALLOW);
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

	if (!bpf_resolve(b))
		return 0;
	return b->len;
}

static void install_seccomp(void)
{
	struct bpf_builder builder;
	unsigned int len = build_seccomp_filter(&builder, DNS_PROXY_PORT != 0,
						UDP_PROXY_PORT != 0);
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

static void socket_pre_handle(struct proc_info *pinfp,
			      const struct syscall_entry_info *info)
{
#ifndef ENABLE_SECCOMP_BPF
	int domain = (int)info->args[0];
#endif
	int type = (int)info->args[1];
	int socket_type = type & SOCK_TYPE_MASK;

#ifndef ENABLE_SECCOMP_BPF
	if (domain != AF_INET && domain != AF_INET6)
		return;
	if (socket_type != SOCK_STREAM && socket_type != SOCK_DGRAM)
		return;
#endif
	if (socket_type == SOCK_DGRAM) {
		int protocol;

		if (DNS_PROXY_PORT == 0 && UDP_PROXY_PORT == 0)
			return;

		protocol = (int)info->args[2];
		if (protocol != 0 && protocol != IPPROTO_UDP)
			return;
	}
	pinfp->exit_op = EXIT_SOCKET;
	pinfp->pending.socket.type = type;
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
	pinfp->exit_op = EXIT_SOCKADDR_RESTORE;
	pinfp->pending.sockaddr.addr = addr;
	pinfp->pending.sockaddr.len = len;
	pinfp->pending.sockaddr.udp_token = udp_token;
	if (len > 0)
		memcpy(pinfp->pending.sockaddr.data, sockaddr, len);
}

/* Direct-mapped cache of permanently pinned UDP routes (valid until tracer exit). */
#define PINNED_UDP_CACHE_SIZE 64U
struct pinned_udp_entry {
	uint32_t token;
	sa_family_t family;
	uint16_t port;
	uint8_t ip[16];
};
static struct pinned_udp_entry pinned_udp_cache[PINNED_UDP_CACHE_SIZE];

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

static uint32_t lookup_pinned_udp_cache(const struct dest_endpoint *dest)
{
	sa_family_t family;
	const void *ip;
	size_t iplen;
	struct pinned_udp_entry *e;

	canonical_dest_key(dest, &family, &ip, &iplen);
	e = &pinned_udp_cache[pinned_udp_slot(family, ip, dest->port)];
	if (e->token != 0 && e->family == family &&
	    e->port == dest->port && memcmp(e->ip, ip, iplen) == 0)
		return e->token;
	return 0;
}

static void store_pinned_udp_cache(const struct dest_endpoint *dest,
				   uint32_t token)
{
	sa_family_t family;
	const void *ip;
	size_t iplen;
	struct pinned_udp_entry *e;

	canonical_dest_key(dest, &family, &ip, &iplen);
	e = &pinned_udp_cache[pinned_udp_slot(family, ip, dest->port)];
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
static bool rewrite_udp_sockaddr(struct proc_info *pinfp, unsigned long addr,
				 int addrlen, bool may_retain_dest,
				 struct saved_sockaddr *saved_out)
{
	struct dest_endpoint dest;
	union inet_sockaddr dns_sa;
	size_t dns_len;
	uint64_t reserved;
	uint32_t loopback_token;
	bool no_finish;
	bool rewritten;

	if (pinfp == NULL || (DNS_PROXY_PORT == 0 && UDP_PROXY_PORT == 0) ||
	    addr == 0)
		return false;
	if (!read_dest_endpoint(pinfp->pid, addr, addrlen, &dest))
		return false;
	if (dest_is_internal_proxy(&dest, false)) {
		if (!may_retain_dest)
			return false;
		loopback_token = dest_internal_udp_token(&dest);
		if (loopback_token == 0 ||
		    !mgraftcp_start_exposed_udp_use(loopback_token))
			return false;
		saved_out->addr = 0;
		saved_out->len = 0;
		saved_out->token = loopback_token;
		saved_out->index = 0;
		return true;
	}

	dns_len = build_dns_rewrite_sockaddr(&dest, &dns_sa);
	if (dns_len != 0) {
		if (putdata(pinfp->pid, addr, &dns_sa, dns_len) < 0)
			fprintf(stderr, "graftcp rewrite DNS UDP failed\n");
		return false;
	}

	if (UDP_PROXY_PORT == 0 || dest_is_in_ignore_list(&dest))
		return false;

	loopback_token = lookup_pinned_udp_cache(&dest);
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
			store_pinned_udp_cache(&dest, loopback_token);
		no_finish = (reserved & UDP_RESERVE_NO_FINISH) != 0;
	}
	rewritten = write_loopback_token(pinfp->pid, addr, &dest,
					 loopback_token, UDP_PROXY_PORT);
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
	return true;
}

static void tcp_connect_pre_handle(struct proc_info *pinfp,
				   const struct syscall_entry_info *info)
{
	unsigned long addr = info->args[1];
	int addrlen = (int)info->args[2];
	struct dest_endpoint dest;
	uint32_t loopback_token;

	if (!read_dest_endpoint(pinfp->pid, addr, addrlen, &dest))
		return;
	if (dest_is_internal_proxy(&dest, true))
		return;
	if (dest_is_in_ignore_list(&dest))
		return;

	loopback_token = mgraftcp_register_connect(dest.family, dest_raw_ip(&dest),
						   dest.port);
	if (loopback_token == 0) {
		char ipbuf[INET6_ADDRSTRLEN];
		fprintf(stderr, "graftcp register connect failed for %s:%d\n",
			format_dest_ip(&dest, ipbuf), dest.port);
		return;
	}
	if (!write_loopback_token(pinfp->pid, addr, &dest, loopback_token,
				  LOCAL_PROXY_PORT)) {
		char ipbuf[INET6_ADDRSTRLEN];
		fprintf(stderr, "graftcp rewrite connect failed for %s:%d\n",
			format_dest_ip(&dest, ipbuf), dest.port);
		mgraftcp_forget_connect(loopback_token);
		return;
	}
	save_pending_sockaddr(pinfp, addr, &dest.sa, (size_t)dest.len, 0);
}

static void connect_pre_handle(struct proc_info *pinfp,
			       const struct syscall_entry_info *info)
{
	int socket_fd = (int)info->args[0];
	struct tracked_socket *sock = find_tracked_socket(pinfp, socket_fd);
	int sock_type;
	struct saved_sockaddr saved;

	if (sock == NULL)
		return;
	sock_type = sock->type & SOCK_TYPE_MASK;
	if (sock_type == SOCK_STREAM) {
		tcp_connect_pre_handle(pinfp, info);
		return;
	}
	if (sock_type != SOCK_DGRAM)
		return;

	if (rewrite_udp_sockaddr(pinfp, info->args[1], (int)info->args[2],
				 true, &saved))
		save_pending_sockaddr(pinfp, saved.addr, saved.data, saved.len,
				      saved.token);
}

static bool udp_send_may_retain_dest(const struct tracked_socket *sock,
				     unsigned long flags)
{
	return (flags & MSG_MORE) != 0 || tracked_socket_may_cork(sock);
}

static void sendto_pre_handle(struct proc_info *pinfp,
			      const struct syscall_entry_info *info)
{
	int socket_fd = (int)info->args[0];
	struct tracked_socket *sock = find_tracked_socket(pinfp, socket_fd);
	struct saved_sockaddr saved;

	if (sock == NULL || (sock->type & SOCK_TYPE_MASK) != SOCK_DGRAM)
		return;
	if (rewrite_udp_sockaddr(pinfp, info->args[4], (int)info->args[5],
				 udp_send_may_retain_dest(sock, info->args[3]),
				 &saved))
		save_pending_sockaddr(pinfp, saved.addr, saved.data, saved.len,
				      saved.token);
}

static void sendmsg_pre_handle(struct proc_info *pinfp,
			       const struct syscall_entry_info *info)
{
	int socket_fd = (int)info->args[0];
	unsigned long msg_addr = info->args[1];
	struct tracked_socket *sock = find_tracked_socket(pinfp, socket_fd);
	struct msghdr msg;
	struct saved_sockaddr saved;

	if (sock == NULL || (sock->type & SOCK_TYPE_MASK) != SOCK_DGRAM ||
	    msg_addr == 0)
		return;
	if (getdata(pinfp->pid, msg_addr, &msg,
		    offsetof(struct msghdr, msg_namelen) +
		    sizeof(msg.msg_namelen)) < 0)
		return;
	if (msg.msg_name == NULL)
		return;
	if (rewrite_udp_sockaddr(pinfp, (unsigned long)msg.msg_name,
				 (int)msg.msg_namelen,
				 udp_send_may_retain_dest(sock, info->args[2]),
				 &saved))
		save_pending_sockaddr(pinfp, saved.addr, saved.data, saved.len,
				      saved.token);
}

/* Settle a sendmmsg batch. The kernel may hold the first `keep` messages. */
static void finish_udp_batch(struct proc_info *pinfp, unsigned int keep,
			     bool restore)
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
			     putdata_iov(pinfp->pid, local_iov,
					 remote_iov, niov, total) == 0)) {
				pos -= chunk;
				continue;
			}
			for (unsigned int k = 0; k < niov; k++) {
				if (putdata(pinfp->pid,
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
static bool try_batch_rewrite_sendmmsg(struct proc_info *pinfp,
				       const struct mmsghdr *msgs,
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

	if (n <= 1 || (DNS_PROXY_PORT == 0 && UDP_PROXY_PORT == 0))
		return false;

	for (unsigned int k = 0; k < n; k++) {
		unsigned long a = (unsigned long)msgs[k].msg_hdr.msg_name;
		int alen = (int)msgs[k].msg_hdr.msg_namelen;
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
		if (getdata(pinfp->pid, addrs[0], &dests[0].sa, read_lens[0]) < 0)
			return false;
	} else if (getdata_iov(pinfp->pid, read_local, read_remote, ncand,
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
		if (dest_is_internal_proxy(dest, false)) {
			if (may_retain) {
				uint32_t tok = dest_internal_udp_token(dest);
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

		dns_len = build_dns_rewrite_sockaddr(dest, &rewritten_sa[nwrite]);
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
		if (UDP_PROXY_PORT == 0 || dest_is_in_ignore_list(dest))
			continue;

		uint32_t token = 0;
		bool no_finish = false;

		if (!may_retain && have_last && last_no_finish &&
		    dest_endpoint_equal(dest, &last_dest)) {
			token = last_token;
			no_finish = true;
		} else if ((token = lookup_pinned_udp_cache(dest)) != 0) {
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
				store_pinned_udp_cache(dest, token);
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
						 UDP_PROXY_PORT);
		else
			build_loopback_sockaddr6(&rewritten_sa[nwrite].v6, token,
						 UDP_PROXY_PORT);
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
	    putdata_iov(pinfp->pid, write_local, write_remote, nwrite, write_total) == 0) {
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
			  putdata(pinfp->pid,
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

static void sendmmsg_pre_handle(struct proc_info *pinfp,
				const struct syscall_entry_info *info)
{
	int fd = (int)info->args[0];
	unsigned long base_addr = info->args[1];
	/* Like the kernel, use the low 32 bits of vlen and cap it at UIO_MAXIOV. */
	unsigned int count = (unsigned int)info->args[2];
	struct tracked_socket *sock;
	struct mmsghdr chunk_msgs[64];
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
	while (i < count && addr <= ULONG_MAX - sizeof(struct mmsghdr)) {
		unsigned int chunk = count - i;
		unsigned long max_fit = (ULONG_MAX - addr) / sizeof(struct mmsghdr);

		if (chunk > 64)
			chunk = 64;
		if (max_fit < chunk)
			chunk = max_fit == 0 ? 1U : (unsigned int)max_fit;

		ssize_t got = -1;
		unsigned int bulk_have = 0;
		bool hit_fault = false;

		if (chunk > 1) {
			size_t want_bytes = (size_t)chunk * sizeof(struct mmsghdr);

			got = getdata_partial(pinfp->pid, addr, chunk_msgs, want_bytes);
			if (got >= 0) {
				bulk_have = (unsigned int)((size_t)got / sizeof(struct mmsghdr));
				hit_fault = (size_t)got < want_bytes;
			}
		}

		if (got >= 0) {
			if (try_batch_rewrite_sendmmsg(pinfp, chunk_msgs, bulk_have,
						       i, count, may_retain)) {
				i += bulk_have;
				addr += (unsigned long)bulk_have * sizeof(struct mmsghdr);
			} else {
				for (unsigned int k = 0; k < bulk_have;
				     k++, i++, addr += sizeof(struct mmsghdr)) {
					struct saved_sockaddr saved;

					if (chunk_msgs[k].msg_hdr.msg_name == NULL)
						continue;
					if (!rewrite_udp_sockaddr(pinfp,
								  (unsigned long)chunk_msgs[k].msg_hdr.msg_name,
								  (int)chunk_msgs[k].msg_hdr.msg_namelen,
								  may_retain, &saved))
						continue;
					saved.index = i;
					append_batch_restore(pinfp, &saved, count);
				}
			}
			if (hit_fault) {
				/* One trailing entry may still have its msg_name/msg_namelen mapped. */
				struct msghdr hdr;
				struct saved_sockaddr saved;

				if (i < count && addr <= ULONG_MAX - sizeof(struct mmsghdr) &&
				    getdata(pinfp->pid, addr, &hdr,
					    offsetof(struct msghdr, msg_namelen) +
					    sizeof(hdr.msg_namelen)) == 0 &&
				    hdr.msg_name != NULL &&
				    rewrite_udp_sockaddr(pinfp,
							 (unsigned long)hdr.msg_name,
							 (int)hdr.msg_namelen,
							 may_retain, &saved)) {
					saved.index = i;
					append_batch_restore(pinfp, &saved, count);
				}
				break;
			}
		} else {
			/* Single message or fallback without process_vm_readv. */
			for (unsigned int k = 0; k < chunk && addr <= ULONG_MAX - sizeof(struct mmsghdr);
			     k++, i++, addr += sizeof(struct mmsghdr)) {
				struct msghdr hdr;
				struct saved_sockaddr saved;

				if (getdata(pinfp->pid, addr, &hdr,
					    offsetof(struct msghdr, msg_namelen) +
					    sizeof(hdr.msg_namelen)) < 0)
					goto done;
				if (hdr.msg_name == NULL)
					continue;
				if (!rewrite_udp_sockaddr(pinfp,
							  (unsigned long)hdr.msg_name,
							  (int)hdr.msg_namelen,
							  may_retain, &saved))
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

static void setsockopt_pre_handle(struct proc_info *pinfp,
				  const struct syscall_entry_info *info)
{
	int fd, enabled;
	unsigned long addr;

	if (UDP_PROXY_PORT == 0 ||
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
	if (getdata(pinfp->pid, addr, &enabled, sizeof(enabled)) < 0 || enabled)
		mark_socket_may_cork(pinfp, fd);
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
			    const struct syscall_entry_info *info)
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
	pinfp->pending.dup.cloexec = pinfp->csn == SYS_dup3 &&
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
		if (ptrace(PTRACE_POKEUSER, pinfp->pid,
			   (void *)(sizeof(long) * RDI),
			   (void *)(flags & ~CLONE_UNTRACED)) < 0)
			perror("ptrace(PTRACE_POKEUSER)");
		else
			flags &= ~CLONE_UNTRACED;
	}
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
		exit(1);
	}
	memcpy(entry, "HOME=", 5);
	memcpy(entry + 5, home, home_len + 1);

	if (environ != NULL) {
		while (environ[count] != NULL)
			count++;
	}
	envp = malloc((count + 2) * sizeof(*envp));
	if (envp == NULL) {
		perror("malloc");
		exit(1);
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

static void do_child(const char *username, char **argv, char **child_envp,
		     int ready_fd, pid_t tracer_pid)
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
	    setgroups((size_t)run_group_count,
		      run_group_count > 0 ? run_groups : NULL) < 0)
		child_die_errno("setgroups");
#ifdef ENABLE_SECCOMP_BPF
	install_seccomp();
#endif
	if (username) {
		if (setregid(run_gid, run_gid) < 0)
			child_die_errno("setregid");
		if (setreuid(run_uid, run_uid) < 0)
			child_die_errno("setreuid");
	}
	if (child_envp != NULL)
		environ = child_envp;
	if (execvp(argv[0], argv) < 0)
		child_die_errno("execvp");
}

static void start_tracee(const char *username, char **argv, char **child_envp)
{
	pid_t child;
	pid_t tracer_pid = getpid();
	struct proc_info *pi;
	int pair[2];

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) < 0) {
		perror("startup socketpair");
		exit(1);
	}
	child = fork();
	if (child < 0) {
		perror("fork");
		exit(errno);
	} else if (child == 0) {
		close(pair[0]);
		do_child(username, argv, child_envp, pair[1], tracer_pid);
	}
	close(pair[1]);
	startup_fd = pair[0];
	root_pid = child;
	pi = alloc_proc_info(child);
	if (pi == NULL) {
		perror("calloc");
		exit(errno);
	}
	pi->flags |= FLAG_STARTUP;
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

static void start_child_creation(struct proc_info *p)
{
	if (p->queue_state == QUEUE_CREATOR)
		return;
	p->creation_seq = ++creation_seq;
	enqueue_tracee(&creators, p, QUEUE_CREATOR);
}

/* child_pid is zero if the creator retired without reporting a child. */
static bool finish_child_creation(struct proc_info *p, pid_t child_pid)
{
	struct reaped_child **link = &reaped_children;
	bool matched = false;

	if (p->queue_state != QUEUE_CREATOR)
		return false;
	dequeue_tracee(&creators, p);
	while (*link) {
		struct reaped_child *child = *link;
		/* Overlapping creators may both report the same numeric PID.
		 * Keep rejecting ambiguous events until every candidate retires. */
		if (child_pid == child->pid && p->creation_seq <= child->creation_seq)
			matched = true;
		if (!creators.head || creators.head->creation_seq > child->creation_seq) {
			*link = child->next;
			free(child);
		} else {
			link = &child->next;
		}
	}
	return matched;
}

static void remove_waiting_child(struct proc_info *child)
{
	if (child->queue_state == QUEUE_WAITING_CHILD)
		dequeue_tracee(&waiting_children, child);
}

static int resume_tracee(struct proc_info *p, int sig)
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
	finish_child_creation(p, 0);
	return 0;
}

static int resume_unmatched_children(void)
{
	struct proc_info *oldest = creators.head;
	struct proc_info *child;

	/* Only creators already in the kernel when this stop was observed
	 * can supply the child's table. Later forks cannot prolong the wait. */
	while ((child = waiting_children.head) != NULL &&
	       (oldest == NULL || oldest->creation_seq > child->creation_seq)) {
		remove_waiting_child(child);
		fprintf(stderr, "graftcp: missing creation event for %d; inherited sockets are untracked\n",
			child->pid);
		if (resume_tracee(child, 0) < 0)
			return -1;
	}
	return 0;
}

static int remember_reaped_child(pid_t pid, uint64_t seq)
{
	struct reaped_child *child = malloc(sizeof(*child));

	if (child == NULL)
		return -1;
	child->pid = pid;
	child->creation_seq = seq;
	child->next = reaped_children;
	reaped_children = child;
	return 0;
}

static int inherit_child_proc_info(struct proc_info *parent, unsigned event)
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
		finish_child_creation(parent, 0);
		return ret;
	}
	if (finish_child_creation(parent, (pid_t)new_pid))
		return 0;
	child = find_proc_info((pid_t)new_pid);
	if (!child)
		child = alloc_proc_info((pid_t)new_pid);
	if (child == NULL)
		return -1;
	/* clone/clone3 can report any of these events, depending on its flags. */
	if (exiting(parent) && parent->exit_op == EXIT_CHILD_CREATE &&
	    (parent->pending.create.clone_flags & CLONE_FILES) != 0)
		share_tracked_sockets(child, parent);
	else if (copy_tracked_sockets(child, parent) < 0)
		return -1;

	if (child->queue_state == QUEUE_WAITING_CHILD) {
		remove_waiting_child(child);
		return resume_tracee(child, 0);
	}
	return 0;
}

static int trace_syscall_entering(struct proc_info *pinfp)
{
	struct syscall_entry_info info;

	if (get_syscall_entry_info(pinfp->pid, &info) < 0)
		return -1;
	pinfp->csn = info.nr;
	pinfp->exit_op = EXIT_NONE;
	switch (pinfp->csn) {
	case SYS_socket:
		socket_pre_handle(pinfp, &info);
		break;
	case SYS_connect:
		connect_pre_handle(pinfp, &info);
		break;
	case SYS_sendto:
		sendto_pre_handle(pinfp, &info);
		break;
	case SYS_sendmsg:
		sendmsg_pre_handle(pinfp, &info);
		break;
	case SYS_sendmmsg:
		sendmmsg_pre_handle(pinfp, &info);
		break;
	case SYS_setsockopt:
		setsockopt_pre_handle(pinfp, &info);
		break;
	case SYS_close:
		close_pre_handle(pinfp, &info);
		break;
	case SYS_clone: {
		uint64_t flags = clone_pre_handle(pinfp, &info);

		if (!(flags & CLONE_UNTRACED)) {
			start_child_creation(pinfp);
			pinfp->exit_op = EXIT_CHILD_CREATE;
			pinfp->pending.create.clone_flags = flags;
		}
		break;
	}
#ifdef SYS_clone3
	case SYS_clone3: {
		unsigned long addr = info.args[0];
		uint64_t flags = 0;

		/* flags is the first field of the Linux clone_args ABI. */
		if (getdata(pinfp->pid, addr, &flags, sizeof(flags)) < 0)
			flags = 0;
		/* An untraced vfork can wait for its child without ever
		 * reporting a creation event. */
		if (!(flags & CLONE_UNTRACED)) {
			start_child_creation(pinfp);
			pinfp->exit_op = EXIT_CHILD_CREATE;
			pinfp->pending.create.clone_flags = flags;
		}
		break;
	}
#endif
#ifdef SYS_fork
	case SYS_fork:
#endif
#ifdef SYS_vfork
	case SYS_vfork:
#endif
#if defined(SYS_fork) || defined(SYS_vfork)
		start_child_creation(pinfp);
		pinfp->exit_op = EXIT_CHILD_CREATE;
		pinfp->pending.create.clone_flags = 0;
		break;
#endif
	case SYS_unshare:
		if ((info.args[0] & CLONE_FILES) != 0 &&
		    tracked_socket_table_shared(pinfp))
			pinfp->exit_op = EXIT_UNSHARE_FILES;
		break;
	case SYS_ioctl: {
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
#ifdef SYS_close_range
	case SYS_close_range: {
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
#endif
	case SYS_dup:
		dup_pre_handle(pinfp, &info);
		break;
#ifdef SYS_dup2
	case SYS_dup2:
		dup2_pre_handle(pinfp, &info);
		break;
#endif
	case SYS_dup3:
		dup2_pre_handle(pinfp, &info);
		break;
	case SYS_fcntl:
		fcntl_pre_handle(pinfp, &info);
		break;
#ifdef SYS_fcntl64
	case SYS_fcntl64:
		fcntl_pre_handle(pinfp, &info);
		break;
#endif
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

static void retire_tracee(struct proc_info *pinfp)
{
	/* A surviving socket alias may still use an in-flight destination. */
	finish_pending_udp_use(pinfp, true);
	finish_udp_batch(pinfp, UINT_MAX, false);
	clear_pending_dup_snapshot(pinfp);
	pinfp->exit_op = EXIT_NONE;
	finish_child_creation(pinfp, 0);
	remove_waiting_child(pinfp);
	free_proc_info(pinfp);
}

static void unshare_files(struct proc_info *pinfp)
{
	if (unshare_tracked_sockets(pinfp) < 0) {
		perror("copy socket table");
		exit(1);
	}
}

static void handle_exec(struct proc_info *pinfp)
{
	unsigned long old_tid = 0;
	struct proc_info *old;

	/* A non-leader exec takes over the leader's TID. */
	if (ptrace(PTRACE_GETEVENTMSG, pinfp->pid, 0, &old_tid) == 0 &&
	    old_tid != (unsigned long)pinfp->pid &&
	    (old = find_proc_info((pid_t)old_tid)) != NULL) {
		share_tracked_sockets(pinfp, old);
		retire_tracee(old);
	}
	finish_child_creation(pinfp, 0);
	remove_waiting_child(pinfp);
	unshare_files(pinfp);
	close_exec_sockets(pinfp);
	finish_pending_udp_use(pinfp, true);
	finish_udp_batch(pinfp, UINT_MAX, false);
	clear_pending_dup_snapshot(pinfp);
	pinfp->exit_op = EXIT_NONE;
#ifdef ENABLE_SECCOMP_BPF
	pinfp->flags &= ~FLAG_INSYSCALL;
	pinfp->csn = -1;
#else
	/* PTRACE_SYSCALL also reports the successful exec's exit stop. */
	pinfp->flags |= FLAG_INSYSCALL;
	pinfp->csn = SYS_execve;
#endif
}

static int trace_syscall_exiting(struct proc_info *pinfp)
{
	long child_ret;
	enum syscall_exit_op op = pinfp->exit_op;

	switch (op) {
	case EXIT_NONE:
		break;
	case EXIT_SOCKET:
		child_ret = get_retval(pinfp->pid);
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

		if (pinfp->pending.sockaddr.udp_token != 0) {
			int ret_err;

			child_ret = get_retval(pinfp->pid);
			ret_err = errno;
			/* An unreadable result may have installed the destination. */
			finish_pending_udp_use(pinfp, child_ret >= 0 || ret_err != 0);
			if (ret_err == ESRCH)
				restore = false;
		}
		if (restore &&
		    putdata(pinfp->pid, pinfp->pending.sockaddr.addr,
			    pinfp->pending.sockaddr.data,
			    pinfp->pending.sockaddr.len) < 0 &&
		    errno != ESRCH)
			fprintf(stderr, "graftcp restore sockaddr failed\n");
		break;
	}
	case EXIT_UDP_BATCH:
		if (!pinfp->batch_needs_retval) {
			finish_udp_batch(pinfp, UINT_MAX, true);
			break;
		}
		child_ret = get_retval(pinfp->pid);
		if (errno != 0) {
			/* An unreadable result may have sent the whole batch.
			 * Skip restore only if the tracee is gone (ESRCH). */
			finish_udp_batch(pinfp, UINT_MAX, errno != ESRCH);
			break;
		}
		/* The kernel queues a message before it stores msg_len, and does
		 * not count the message if that store faults. So the message
		 * after the last one counted may be queued too, as may the
		 * first one when the call fails with EFAULT. */
		finish_udp_batch(pinfp, child_ret > 0 ? (unsigned int)child_ret + 1U :
				 (unsigned int)(child_ret == -EFAULT), true);
		break;
	case EXIT_DUP:
		child_ret = get_retval(pinfp->pid);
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
		child_ret = get_retval(pinfp->pid);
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
		if (get_retval(pinfp->pid) == 0 && errno == 0)
			unshare_files(pinfp);
		break;
#ifdef SYS_close_range
	case EXIT_CLOSE_RANGE:
		if (get_retval(pinfp->pid) == 0 && errno == 0) {
			if (pinfp->pending.close_range.flags & GRAFTCP_CLOSE_RANGE_UNSHARE)
				unshare_files(pinfp);
			close_tracked_range(pinfp,
					    pinfp->pending.close_range.first,
					    pinfp->pending.close_range.last,
					    (pinfp->pending.close_range.flags &
					     GRAFTCP_CLOSE_RANGE_CLOEXEC) != 0);
		}
		break;
#else
	case EXIT_CLOSE_RANGE:
		break;
#endif
	case EXIT_CHILD_CREATE:
		break;
	}

	finish_child_creation(pinfp, 0);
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

static int do_trace(void)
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
		if (resume_unmatched_children() < 0)
			return -1;
		do {
			child = waitpid(-1, &status, __WALL);
		} while (child < 0 && errno == EINTR);
		if (child < 0) {
			if (errno == ECHILD)
				return 0;
			return -1;
		}
		pinfp = find_proc_info(child);
		if (!WIFSTOPPED(status)) {
			if (child == root_pid && WIFEXITED(status))
				exit_code = WEXITSTATUS(status);
			else if (child == root_pid && WIFSIGNALED(status))
				exit_code = 128 + WTERMSIG(status);
			if (!pinfp || pinfp->queue_state == QUEUE_WAITING_CHILD) {
				uint64_t seq = pinfp ? pinfp->creation_seq : creation_seq;

				if (creators.head && creators.head->creation_seq <= seq &&
				    remember_reaped_child(child, seq) < 0)
					return -1;
				if (!pinfp)
					continue;
			}
			retire_tracee(pinfp);
			continue;
		}
		if (!pinfp) {
			pinfp = alloc_proc_info(child);
			/* The child's initial stop can arrive before the parent's
			 * creation event. Install its table before it runs. */
			if (pinfp && WSTOPSIG(status) == SIGSTOP) {
				pinfp->creation_seq = creation_seq;
				enqueue_tracee(&waiting_children, pinfp,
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
				n = send(startup_fd, "R", 1, MSG_NOSIGNAL);
			} while (n < 0 && errno == EINTR);
			if (n < 0 && errno != EPIPE && errno != ECONNRESET) {
				perror("confirm tracee startup");
				exit(1);
			}
			close(startup_fd);
			startup_fd = -1;
			pinfp->flags &= ~FLAG_STARTUP;
		}
		event = ((unsigned)status >> 16);

		sig = 0;
		if (event != 0) {
			if (event == PTRACE_EVENT_EXEC)
				handle_exec(pinfp);
#ifdef ENABLE_SECCOMP_BPF
			if (event == PTRACE_EVENT_SECCOMP &&
			    trace_syscall_entering(pinfp) < 0 && errno != ESRCH)
				perror("trace_syscall_entering");
#endif
			if (inherit_child_proc_info(pinfp, event) < 0) {
				perror("initialize new tracee");
				return -1;
			}
			goto end;
		}
		if (is_syscall_stop(status)) {
			int rc = exiting(pinfp) ? trace_syscall_exiting(pinfp) :
				 trace_syscall_entering(pinfp);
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
		if (resume_tracee(pinfp, sig) < 0)
			return -1;
	}
	return 0;
}

static void usage(char **argv)
{
	fprintf(stderr, "Usage: %s [options] prog [prog-args]\n\n"
		"Options:\n"
		"  -p --local-port=<embedded-listener-port>\n"
		"                    Which embedded listener port should be used? Default: 2233\n"
		"  -b --blackip-file=<black-ip-file-path>\n"
		"                    The IP in black-ip-file will connect direct\n"
		"  -w --whiteip-file=<white-ip-file-path>\n"
		"                    Only redirect the connect that destination ip in the\n"
		"                    white-ip-file to SOCKS5\n"
		"  -n --not-ignore-local\n"
		"                    Connecting to local is not changed by default, this\n"
		"                    option will redirect it to SOCKS5\n"
		"  -u --user=<username>\n"
		"                    Run command as USERNAME handling setuid and/or setgid\n"
		"  -D --dns-port=<embedded-dns-port>\n"
		"                    Redirect UDP/53 queries to the embedded IPv4 DNS listener\n"
		"     --dns6-port=<embedded-dns6-port>\n"
		"                    Redirect IPv6 UDP/53 queries to [::1] (requires --dns-port)\n"
		"  -U --udp-port=<embedded-udp-port>\n"
		"                    Redirect generic UDP packets to the embedded UDP listener\n"
		"  -V --version\n"
		"                    Show version\n"
		"  -h --help\n"
		"                    Display this help and exit\n"
		"\n", argv[0]);
}

static void prepare_run_groups(const char *username, gid_t gid)
{
	gid_t *groups;
	int ngroups = 16;

	for (;;) {
		int requested = ngroups;

		groups = calloc((size_t)ngroups, sizeof(*groups));
		if (groups == NULL) {
			perror("calloc");
			exit(1);
		}
		if (getgrouplist(username, gid, groups, &requested) >= 0) {
			free(run_groups);
			run_groups = groups;
			run_group_count = requested;
			return;
		}
		free(groups);
		if (requested > ngroups) {
			ngroups = requested;
			continue;
		}
		if (ngroups > INT_MAX / 2) {
			fprintf(stderr, "too many groups for user '%s'\n",
				username);
			exit(1);
		}
		ngroups *= 2;
	}
}

static void reset_tracer_state(void)
{
	struct reaped_child *rc;

	if (startup_fd >= 0) {
		close(startup_fd);
		startup_fd = -1;
	}
	free_all_proc_info();
	creators.head = creators.tail = NULL;
	waiting_children.head = waiting_children.tail = NULL;
	while ((rc = reaped_children) != NULL) {
		reaped_children = rc->next;
		free(rc);
	}
	creation_seq = 0;
	exit_code = 0;
	root_pid = -1;
	free(run_groups);
	run_groups = NULL;
	run_group_count = 0;
	cidr_trie_free(BLACKLIST_IP);
	BLACKLIST_IP = NULL;
	cidr_trie_free(WHITELIST_IP);
	WHITELIST_IP = NULL;
	memset(pinned_udp_cache, 0, sizeof(pinned_udp_cache));
}

int client_prepare(int argc, char **argv)
{
	int opt, index;
	char *blackip_file_path = NULL;
	char *whiteip_file_path = NULL;
	char *username = NULL;
	char **child_envp = NULL;
	char *home_entry = NULL;
	bool ignore_local = DEFAULT_IGNORE_LOCAL;
	uint16_t local_proxy_port = DEFAULT_LOCAL_PORT;
	uint16_t dns_proxy_port = 0;
	uint16_t dns_proxy_port6 = 0;
	uint16_t udp_proxy_port = 0;
	enum { OPT_DNS6_PORT = 256 };
	struct option long_opts[] = {
		{"help", no_argument, 0, 'h'},
		{"version", no_argument, 0, 'V'},
		{"local-port", required_argument, 0, 'p'},
		{"dns-port", required_argument, 0, 'D'},
		{"dns6-port", required_argument, 0, OPT_DNS6_PORT},
		{"udp-port", required_argument, 0, 'U'},
		{"blackip-file", required_argument, 0, 'b'},
		{"whiteip-file", required_argument, 0, 'w'},
		{"user", required_argument, 0, 'u'},
		{"not-ignore-local", no_argument, 0, 'n'},
		{0, 0, 0, 0}
	};

	reset_tracer_state();
	optind = 1;
	optarg = NULL;

	while ((opt = getopt_long(argc, argv, "+Vhp:D:U:b:w:u:n", long_opts,
				  &index)) != -1) {
		switch (opt) {
		case 'p':
			local_proxy_port = parse_port(optarg, "--local-port");
			break;
		case 'D':
			dns_proxy_port = parse_port(optarg, "--dns-port");
			break;
		case OPT_DNS6_PORT:
			dns_proxy_port6 = parse_port(optarg, "--dns6-port");
			break;
		case 'U':
			udp_proxy_port = parse_port(optarg, "--udp-port");
			break;
		case 'b':
			free(blackip_file_path);
			blackip_file_path = xstrdup(optarg);
			break;
		case 'w':
			free(whiteip_file_path);
			whiteip_file_path = xstrdup(optarg);
			break;
		case 'n':
			ignore_local = false;
			break;
		case 'u':
			free(username);
			username = xstrdup(optarg);
			break;
		case 'V':
			fprintf(stderr, "graftcp %s\n", VERSION);
			exit(0);
		case 'h':
			usage(argv);
			exit(0);
		default:
			usage(argv);
			exit(1);
		}
	}
	if (dns_proxy_port6 != 0 && dns_proxy_port == 0) {
		fprintf(stderr, "--dns6-port requires --dns-port\n");
		exit(1);
	}
	if (optind >= argc) {
		usage(argv);
		exit(1);
	}

	IGNORE_LOCAL = ignore_local;
	if (blackip_file_path)
		load_ip_file(blackip_file_path, &BLACKLIST_IP);
	if (whiteip_file_path)
		load_ip_file(whiteip_file_path, &WHITELIST_IP);
	LOCAL_PROXY_PORT = local_proxy_port;
	DNS_PROXY_PORT = dns_proxy_port;
	DNS_PROXY_PORT6 = dns_proxy_port6;
	UDP_PROXY_PORT = udp_proxy_port;

	if (username) {
		struct passwd *pent;

		if (geteuid() != 0) {
			fprintf(stderr, "You must be root to use the -u option\n");
			exit(1);
		}
		pent = getpwnam(username);
		if (pent == NULL) {
			fprintf(stderr, "Cannot find user '%s'\n", username);
			exit(1);
		}
		run_gid = pent->pw_gid;
		run_uid = pent->pw_uid;
		prepare_run_groups(username, run_gid);
		child_envp = build_child_env_with_home(pent->pw_dir, &home_entry);
	}

	/* Ensure target argv is NULL-terminated without a stack VLA in do_child. */
	char **child_argv = argv + optind;
	char **owned_argv = NULL;
	if (argv[argc] != NULL) {
		int child_argc = argc - optind;
		owned_argv = malloc(((size_t)child_argc + 1) * sizeof(*owned_argv));
		if (owned_argv == NULL) {
			perror("malloc");
			exit(1);
		}
		memcpy(owned_argv, child_argv, (size_t)child_argc * sizeof(*owned_argv));
		owned_argv[child_argc] = NULL;
		child_argv = owned_argv;
	}

	start_tracee(username, child_argv, child_envp);
	free(owned_argv);
	free(child_envp);
	free(home_entry);
	free(run_groups);
	run_groups = NULL;
	run_group_count = 0;
	free(blackip_file_path);
	free(whiteip_file_path);
	free(username);
	return 0;
}

int client_trace(void)
{
	int ret = do_trace();
	if (startup_fd >= 0) {
		close(startup_fd);
		startup_fd = -1;
	}
	return ret < 0 ? -1 : exit_code;
}

int client_main(int argc, char **argv)
{
	int ret;

	ret = client_prepare(argc, argv);
	if (ret != 0)
		return ret;
	return client_trace();
}
