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
#ifndef GRAFTCP_H
#define GRAFTCP_H

#include <stdbool.h>
#include <stdint.h>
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
#include <sys/syscall.h>
#include <fcntl.h>

#include "uthash.h"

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

#if defined(__arm__) || defined(__arm64__) || defined(__aarch64__)

#ifndef SYS_socket
#define SYS_socket __NR_socket
#endif

#ifndef SYS_connect
#define SYS_connect __NR_connect
#endif

#ifndef SYS_sendto
#define SYS_sendto __NR_sendto
#endif

#ifndef SYS_sendmsg
#define SYS_sendmsg __NR_sendmsg
#endif

#ifndef SYS_sendmmsg
#define SYS_sendmmsg __NR_sendmmsg
#endif

#ifndef SYS_close
#define SYS_close __NR_close
#endif

#ifndef SYS_clone
#define SYS_clone __NR_clone
#endif

#ifndef SYS_dup
#define SYS_dup __NR_dup
#endif

#ifndef SYS_dup2
#ifdef __NR_dup2
#define SYS_dup2 __NR_dup2
#endif
#endif

#ifndef SYS_dup3
#define SYS_dup3 __NR_dup3
#endif

#ifndef SYS_fcntl
#define SYS_fcntl __NR_fcntl
#endif

#ifndef SYS_fcntl64
#ifdef __NR_fcntl64
#define SYS_fcntl64 __NR_fcntl64
#endif
#endif

#endif

#define FLAG_STARTUP   (1U << 0)
#define FLAG_INSYSCALL (1U << 1)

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

enum tracee_queue_state {
	QUEUE_NONE = 0,
	QUEUE_CREATOR,
	QUEUE_WAITING_CHILD,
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
	int nr;
	unsigned long args[6];
};

struct proc_info *find_proc_info(pid_t pid);
struct proc_info *alloc_proc_info(pid_t pid);
void free_proc_info(struct proc_info *p);
void free_all_proc_info(void);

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
bool is_tracked_stream_socket_fd(struct proc_info *pinfp, int fd);
bool is_tracked_dgram_socket_fd(struct proc_info *pinfp, int fd);
void untrack_socket_fd(struct proc_info *pinfp, int fd);
void mark_socket_may_cork(struct proc_info *pinfp, int fd);
bool socket_may_cork(struct proc_info *pinfp, int fd);
bool tracked_socket_may_cork(const struct tracked_socket *sock);
unsigned int tracked_socket_count(const struct proc_info *pinfp);
bool tracked_socket_table_shared(const struct proc_info *pinfp);

int get_syscall_entry_info(pid_t pid, struct syscall_entry_info *info);
long get_retval(pid_t pid);

int getdata(pid_t child, unsigned long addr, void *dst, size_t len);
ssize_t getdata_partial(pid_t child, unsigned long addr, void *dst, size_t len);
int getdata_iov(pid_t child, const struct iovec *local_iov,
		const struct iovec *remote_iov, size_t iovcnt, size_t total_len);
int putdata(pid_t child, unsigned long addr, const void *src, size_t len);
int putdata_iov(pid_t child, const struct iovec *local_iov,
		const struct iovec *remote_iov, size_t iovcnt, size_t total_len);

#endif
