/*
 * graftcp
 * Copyright (C) 2018, 2020-2026 Hmgle <dustgle@gmail.com>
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
#ifndef GRAFTCP_TRACER_H
#define GRAFTCP_TRACER_H

#include "graftcp.h"

#include <unistd.h>
#include <netinet/in.h>
#include <errno.h>
#include <limits.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/user.h>
#if defined(__x86_64__)
#include <sys/reg.h>
#elif defined(__arm__)
#include <asm/ptrace.h>
#elif defined(__arm64__) || defined(__aarch64__)
#include <asm/ptrace.h>
#include <linux/elf.h>
#endif
#include <linux/sched.h>
#include <linux/version.h>
#include <sys/syscall.h>
#include <fcntl.h>

#include "uthash.h"
#include "cidr-trie.h"

#if !defined(DISABLE_SECCOMP_BPF) && LINUX_VERSION_CODE >= KERNEL_VERSION(4, 8, 0)
#define ENABLE_SECCOMP_BPF
#endif

#ifndef SOCK_TYPE_MASK
#define SOCK_TYPE_MASK 0xf
#endif

/* Recognize clone3 from newer tracees even with older build headers. */
#ifndef SYS_clone3
#ifdef __NR_clone3
#define SYS_clone3 __NR_clone3
#elif defined(__i386__) || (defined(__x86_64__) && !defined(__ILP32__)) || \
      (defined(__arm__) && defined(__ARM_EABI__)) || defined(__aarch64__) || defined(__arm64__)
#define SYS_clone3 435
#endif
#endif

#ifndef SYS_SENDMMSG
#define SYS_SENDMMSG 20
#endif

#define FLAG_STARTUP     (1U << 0)
#define FLAG_INSYSCALL   (1U << 1)
#define FLAG_VM_RW_EPERM (1U << 2)

#define exiting(pinfp) (((pinfp)->flags & FLAG_INSYSCALL) != 0)

#define TRACKED_SOCKET_INITIAL_CAP 8U

struct udp_socket_state;
struct socket_table;
struct iovec;

struct tracked_socket {
	int fd;
	int type;
	struct udp_socket_state *udp;
};

struct saved_sockaddr {
	unsigned long addr;
	size_t len;
	unsigned char data[sizeof(struct sockaddr_in6)];
	uint32_t token;		/* nonzero if the kernel may retain it */
	unsigned int index;	/* first message sent to this address */
};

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

enum tracee_queue_state {
	QUEUE_NONE = 0,
	QUEUE_CREATOR,
	QUEUE_WAITING_CHILD,
};

enum tracee_abi {
	TRACEE_ABI_NATIVE = 0,
	TRACEE_ABI_I386,	/* 32-bit x86 compat on x86_64 */
	TRACEE_ABI_ARM32,	/* 32-bit ARM EABI compat on aarch64 */
	TRACEE_ABI_UNKNOWN,	/* unsupported ABI (e.g. x32) */
};

static inline bool is_compat32_abi(enum tracee_abi abi)
{
	return abi == TRACEE_ABI_I386 || abi == TRACEE_ABI_ARM32;
}

enum tracer_syscall {
	TRACER_SYS_NONE = 0,
	TRACER_SYS_SOCKET,
	TRACER_SYS_CONNECT,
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

enum syscall_exit_op {
	EXIT_NONE = 0,
	EXIT_SOCKET,
	EXIT_SOCKADDR_RESTORE,
	EXIT_UDP_BATCH,
	EXIT_DUP,
	EXIT_CLOEXEC,
	EXIT_UNSHARE_FILES,
	EXIT_CLOSE_RANGE,
	EXIT_CHILD_CREATE,
};

struct proc_info {
	pid_t pid;
	unsigned int flags;
	enum tracee_queue_state queue_state;
	enum syscall_exit_op exit_op;
	enum tracee_abi abi;
	int csn;		/* current syscall number */
	uint64_t creation_seq;
	struct proc_info *creation_prev;
	struct proc_info *creation_next;
	union {
		struct {
			int type;
		} socket;
		struct {
			unsigned long addr;
			size_t len;
			uint32_t udp_token;
			unsigned char data[sizeof(struct sockaddr_in6)];
		} sockaddr;
		struct {
			int oldfd;
			int newfd;
			bool fixed;
			bool cloexec;
			bool has_snapshot;
			int type;
			struct udp_socket_state *udp;
		} dup;
		struct {
			int fd;
			bool cloexec;
		} cloexec;
		struct {
			unsigned int first;
			unsigned int last;
			unsigned int flags;
		} close_range;
		struct {
			uint64_t clone_flags;
		} create;
	} pending;
	struct saved_sockaddr *batch_restore;	/* sendmmsg destinations */
	unsigned int batch_restore_count;
	unsigned int batch_restore_cap;
	bool batch_needs_retval;
	struct socket_table *files;
	UT_hash_handle hh;
};

struct syscall_entry_info {
	enum tracee_abi abi;
	int nr;
	unsigned long args[6];
};

struct ptrace_ops_state {
	/* 0 = unprobed, 1 = supported, -1 = unsupported (kernel < 5.3). */
	int syscall_info_support;
	/* Global disable after ENOSYS; per-TID EPERM lives in proc_info.flags. */
	bool process_vm_enosys;
};

struct tracee_queue {
	struct proc_info *head;
	struct proc_info *tail;
};

/* Only used when a child dies before its creator reports its PID. */
struct reaped_child {
	pid_t pid;
	uint64_t creation_seq;
	struct reaped_child *next;
};

/* Direct-mapped cache of permanently pinned UDP routes (valid until tracer exit). */
#define PINNED_UDP_CACHE_SIZE 64U
struct pinned_udp_entry {
	uint32_t token;
	sa_family_t family;
	uint16_t port;
	uint8_t ip[16];
};

struct tracer_ctx {
	uint16_t local_port;
	uint16_t dns_port;
	uint16_t dns6_port;
	uint16_t udp_port;

	bool ignore_local;
	cidr_trie_t *blacklist_ip;
	cidr_trie_t *whitelist_ip;

	uid_t run_uid;
	gid_t run_gid;
	gid_t *run_groups;
	int run_group_count;

	int exit_code;
	pid_t root_pid;
	int startup_fd;

	struct proc_info *procs;	/* uthash keyed by TID (proc_info.pid) */
	struct proc_info *last_proc;	/* single-entry hot-TID lookup cache */
	struct tracee_queue creators;
	struct tracee_queue waiting_children;
	uint64_t creation_seq;
	struct reaped_child *reaped_children;

	struct ptrace_ops_state ops;
	struct pinned_udp_entry pinned_udp_cache[PINNED_UDP_CACHE_SIZE];
};

struct proc_info *find_proc_info(struct tracer_ctx *ctx, pid_t pid);
struct proc_info *alloc_proc_info(struct tracer_ctx *ctx, pid_t pid);
struct proc_info *first_proc_info(struct tracer_ctx *ctx);
void free_proc_info(struct tracer_ctx *ctx, struct proc_info *p);
void free_all_proc_info(struct tracer_ctx *ctx);

int track_socket_fd(struct proc_info *pinfp, int fd, int type);
int copy_tracked_socket_fd(struct proc_info *dst, const struct proc_info *src,
			   int oldfd, int newfd);
void snapshot_pending_dup_socket(struct proc_info *pinfp, int oldfd);
int apply_pending_dup_snapshot(struct proc_info *pinfp, int newfd);
void clear_pending_dup_snapshot(struct proc_info *pinfp);
int copy_tracked_sockets(struct proc_info *dst, const struct proc_info *src);
void share_tracked_sockets(struct proc_info *dst, const struct proc_info *src);
int unshare_tracked_sockets(struct proc_info *pinfp);
void set_socket_cloexec(struct proc_info *pinfp, int fd, bool enabled);
void close_tracked_range(struct proc_info *pinfp, unsigned int first,
			 unsigned int last, bool cloexec);
void close_exec_sockets(struct proc_info *pinfp);
struct tracked_socket *find_tracked_socket(const struct proc_info *pinfp, int fd);
bool is_tracked_socket_fd(struct proc_info *pinfp, int fd);
bool is_tracked_dgram_socket_fd(struct proc_info *pinfp, int fd);
void untrack_socket_fd(struct proc_info *pinfp, int fd);
void mark_socket_may_cork(struct proc_info *pinfp, int fd);
bool tracked_socket_may_cork(const struct tracked_socket *sock);
unsigned int tracked_socket_count(const struct proc_info *pinfp);
bool tracked_socket_table_shared(const struct proc_info *pinfp);

int get_syscall_entry_info(struct ptrace_ops_state *ops, pid_t pid,
			   struct syscall_entry_info *info);
long get_retval(struct ptrace_ops_state *ops, pid_t pid, enum tracee_abi abi);

int getdata(struct ptrace_ops_state *ops, struct proc_info *pinfp,
	    unsigned long addr, void *dst, size_t len);
ssize_t getdata_partial(struct ptrace_ops_state *ops, struct proc_info *pinfp,
			unsigned long addr, void *dst, size_t len);
int getdata_iov(struct ptrace_ops_state *ops, struct proc_info *pinfp,
		const struct iovec *local_iov,
		const struct iovec *remote_iov, size_t iovcnt, size_t total_len);
int putdata(struct ptrace_ops_state *ops, struct proc_info *pinfp,
	    unsigned long addr, const void *src, size_t len);
int putdata_iov(struct ptrace_ops_state *ops, struct proc_info *pinfp,
		const struct iovec *local_iov,
		const struct iovec *remote_iov, size_t iovcnt, size_t total_len);

enum tracer_syscall resolve_syscall(enum tracee_abi abi, int nr);
#ifdef ENABLE_SECCOMP_BPF
int install_seccomp(bool trace_dns, bool trace_udp, const char **failed_op);
#endif

static inline void build_loopback_sockaddr4(struct sockaddr_in *sa,
					    uint32_t token, uint16_t port)
{
	memset(sa, 0, sizeof(*sa));
	sa->sin_family = AF_INET;
	sa->sin_port = htons(port);
	sa->sin_addr.s_addr = htonl(token);
}

static inline void build_loopback_sockaddr6(struct sockaddr_in6 *sa6,
					    uint32_t token, uint16_t port)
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

static inline void build_dns_sockaddr6(struct sockaddr_in6 *sa6, uint16_t port)
{
	memset(sa6, 0, sizeof(*sa6));
	sa6->sin6_family = AF_INET6;
	sa6->sin6_port = htons(port);
	sa6->sin6_addr.s6_addr[15] = 1;
}

static inline const void *dest_raw_ip(const struct dest_endpoint *dest)
{
	if (dest->family == AF_INET)
		return &dest->sa.v4.sin_addr;
	return &dest->sa.v6.sin6_addr;
}

static inline bool parse_dest_endpoint_buf(struct dest_endpoint *out,
					   size_t read_len)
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

static inline void canonical_dest_key(const struct dest_endpoint *dest,
				      sa_family_t *family_out,
				      const void **ip_out, size_t *iplen_out)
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

static inline bool dest_endpoint_equal(const struct dest_endpoint *a,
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

bool is_internal_proxy_endpoint4(const struct tracer_ctx *ctx,
				 const struct sockaddr_in *sa, bool stream);
bool is_internal_proxy_endpoint6(const struct tracer_ctx *ctx,
				 const struct sockaddr_in6 *sa6, bool stream);
size_t build_dns_rewrite_sockaddr(const struct tracer_ctx *ctx,
				  const struct dest_endpoint *dest,
				  union inet_sockaddr *out);
const char *format_dest_ip(const struct dest_endpoint *dest,
			   char buf[INET6_ADDRSTRLEN]);
bool dest_is_internal_proxy(const struct tracer_ctx *ctx,
			    const struct dest_endpoint *dest, bool stream);
uint32_t dest_internal_udp_token(const struct tracer_ctx *ctx,
				 const struct dest_endpoint *dest);
bool dest_is_in_ignore_list(const struct tracer_ctx *ctx,
			    const struct dest_endpoint *dest);
int load_ip_file(const char *path, cidr_trie_t **trie);
bool ip4_is_ignore(const struct tracer_ctx *ctx, uint32_t ip);
bool ip6_is_ignore(const struct tracer_ctx *ctx, const uint8_t *ip);

void connect_pre_handle(struct tracer_ctx *ctx, struct proc_info *pinfp,
			const struct syscall_entry_info *info);
void sendto_pre_handle(struct tracer_ctx *ctx, struct proc_info *pinfp,
		       const struct syscall_entry_info *info);
void sendmsg_pre_handle(struct tracer_ctx *ctx, struct proc_info *pinfp,
			const struct syscall_entry_info *info);
void sendmmsg_pre_handle(struct tracer_ctx *ctx, struct proc_info *pinfp,
			 const struct syscall_entry_info *info);
void rewrite_handle_exit(struct tracer_ctx *ctx, struct proc_info *pinfp);
void rewrite_abandon_pending(struct tracer_ctx *ctx, struct proc_info *pinfp);

#endif
