/*
 * graftcp
 * Copyright (C) 2018, 2021-2026 Hmgle <dustgle@gmail.com>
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
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <netinet/udp.h>

#include "tracer.h"

#ifndef SO_DOMAIN
#define SO_DOMAIN 39
#endif
#ifndef SO_PROTOCOL
#define SO_PROTOCOL 38
#endif

#define DIRECT_FD_INITIAL_CAP 32U
#define DIRECT_FD_MAX_CAP     65536U

struct socket_table {
	unsigned int refs;
	unsigned int count;
	unsigned int cap;
	struct tracked_socket *sockets;
	/* Direct fd -> dense sockets[] index (-1 when absent) for fd < map_cap. */
	unsigned int map_cap;
	int32_t *fd_map;
	/* Number of tracked sockets with (unsigned int)fd >= map_cap. */
	unsigned int high_count;
};

/* Shared by the tracked descriptors referring to one UDP socket. */
struct udp_socket_state {
	unsigned int refs;
	bool may_cork;
};

static void release_udp_socket_state(struct udp_socket_state *udp)
{
	if (udp != NULL && --udp->refs == 0)
		free(udp);
}

static int find_tracked_socket_idx(const struct socket_table *files, int fd)
{
	if (files == NULL || fd < 0)
		return -1;
	if ((unsigned int)fd < files->map_cap)
		return (int)files->fd_map[fd];
	if (files->high_count == 0)
		return -1;
	for (unsigned int i = 0; i < files->count; i++) {
		if (files->sockets[i].fd == fd)
			return (int)i;
	}
	return -1;
}

static void ensure_fd_map(struct socket_table *files, unsigned int fd)
{
	unsigned int old_cap = files->map_cap;
	unsigned int new_cap = old_cap ? old_cap : DIRECT_FD_INITIAL_CAP;
	int32_t *fd_map;

	if (fd >= DIRECT_FD_MAX_CAP || fd < old_cap)
		return;
	while (new_cap <= fd)
		new_cap *= 2;
	fd_map = realloc(files->fd_map, (size_t)new_cap * sizeof(*fd_map));
	if (fd_map == NULL)
		return; /* Fallback cleanly to high_count scan on OOM. */
	for (unsigned int i = old_cap; i < new_cap; i++)
		fd_map[i] = -1;
	if (files->high_count > 0) {
		for (unsigned int i = 0; i < files->count; i++) {
			unsigned int sfd = (unsigned int)files->sockets[i].fd;

			if (sfd >= old_cap && sfd < new_cap) {
				fd_map[sfd] = (int32_t)i;
				files->high_count--;
			}
		}
	}
	files->fd_map = fd_map;
	files->map_cap = new_cap;
}

static int set_tracked_socket(struct proc_info *pinfp, struct tracked_socket socket)
{
	struct socket_table *files = pinfp->files;
	int idx = find_tracked_socket_idx(files, socket.fd);

	if (idx < 0) {
		if (files->count >= files->cap) {
			unsigned int new_cap;
			size_t bytes;
			struct tracked_socket *sockets;

			if (files->cap > UINT_MAX / 2)
				return -1;
			new_cap = files->cap ?
				  files->cap * 2 : TRACKED_SOCKET_INITIAL_CAP;
			bytes = (size_t)new_cap * sizeof(*files->sockets);
			if (bytes / sizeof(*files->sockets) != (size_t)new_cap)
				return -1;
			sockets = realloc(files->sockets, bytes);
			if (sockets == NULL)
				return -1;
			files->sockets = sockets;
			files->cap = new_cap;
		}
		ensure_fd_map(files, (unsigned int)socket.fd);
		idx = (int)files->count++;
		files->sockets[idx].udp = NULL;
		if ((unsigned int)socket.fd < files->map_cap)
			files->fd_map[socket.fd] = (int32_t)idx;
		else
			files->high_count++;
	}
	if (socket.udp != NULL)
		socket.udp->refs++;
	release_udp_socket_state(files->sockets[idx].udp);
	files->sockets[idx] = socket;
	return 0;
}

int track_socket_fd(struct proc_info *pinfp, int fd, int type)
{
	struct tracked_socket socket = {.fd = fd, .type = type};

	if (pinfp == NULL || fd < 0)
		return -1;
	if ((type & SOCK_TYPE_MASK) == SOCK_DGRAM) {
		socket.udp = calloc(1, sizeof(*socket.udp));
		if (socket.udp == NULL)
			return -1;
	}
	if (set_tracked_socket(pinfp, socket) < 0) {
		free(socket.udp);
		return -1;
	}
	return 0;
}

int copy_tracked_socket_fd(struct proc_info *dst, const struct proc_info *src,
			   int oldfd, int newfd)
{
	struct tracked_socket socket;
	int idx;

	if (dst == NULL || src == NULL || oldfd < 0 || newfd < 0)
		return -1;
	idx = find_tracked_socket_idx(src->files, oldfd);
	if (idx < 0)
		return 0;
	socket = src->files->sockets[idx];
	socket.fd = newfd;
	return set_tracked_socket(dst, socket);
}

void snapshot_pending_dup_socket(struct proc_info *pinfp, int oldfd)
{
	struct tracked_socket *sock;

	if (pinfp == NULL)
		return;
	pinfp->pending.dup.has_snapshot = false;
	pinfp->pending.dup.type = 0;
	pinfp->pending.dup.udp = NULL;
	sock = find_tracked_socket(pinfp, oldfd);
	if (sock == NULL)
		return;
	pinfp->pending.dup.has_snapshot = true;
	pinfp->pending.dup.type = sock->type;
	pinfp->pending.dup.udp = sock->udp;
	if (sock->udp != NULL)
		sock->udp->refs++;
}

int apply_pending_dup_snapshot(struct proc_info *pinfp, int newfd)
{
	struct tracked_socket socket;

	if (pinfp == NULL || newfd < 0 || !pinfp->pending.dup.has_snapshot)
		return 0;
	socket.fd = newfd;
	socket.type = pinfp->pending.dup.type;
	socket.udp = pinfp->pending.dup.udp;
	return set_tracked_socket(pinfp, socket);
}

void clear_pending_dup_snapshot(struct proc_info *pinfp)
{
	if (pinfp == NULL || pinfp->exit_op != EXIT_DUP ||
	    !pinfp->pending.dup.has_snapshot)
		return;
	release_udp_socket_state(pinfp->pending.dup.udp);
	pinfp->pending.dup.udp = NULL;
	pinfp->pending.dup.has_snapshot = false;
}

struct tracked_socket *find_tracked_socket(const struct proc_info *pinfp, int fd)
{
	int idx;

	if (pinfp == NULL)
		return NULL;
	idx = find_tracked_socket_idx(pinfp->files, fd);
	if (idx < 0)
		return NULL;
	return &pinfp->files->sockets[idx];
}

bool is_tracked_socket_fd(struct proc_info *pinfp, int fd)
{
	return find_tracked_socket(pinfp, fd) != NULL;
}

bool is_tracked_dgram_socket_fd(struct proc_info *pinfp, int fd)
{
	struct tracked_socket *sock = find_tracked_socket(pinfp, fd);

	return sock != NULL && (sock->type & SOCK_TYPE_MASK) == SOCK_DGRAM;
}

void mark_socket_may_cork(struct proc_info *pinfp, int fd)
{
	struct tracked_socket *sock = find_tracked_socket(pinfp, fd);

	if (sock != NULL && sock->udp != NULL)
		sock->udp->may_cork = true;
}

bool tracked_socket_may_cork(const struct tracked_socket *sock)
{
	return sock != NULL && sock->udp != NULL && sock->udp->may_cork;
}

#if defined(SYS_pidfd_open) && defined(SYS_pidfd_getfd)
static pid_t read_proc_tgid(pid_t tid)
{
	char path[64];
	char line[256];
	FILE *f;
	pid_t tgid = -1;

	snprintf(path, sizeof(path), "/proc/%d/status", (int)tid);
	f = fopen(path, "r");
	if (f == NULL)
		return -1;
	while (fgets(line, sizeof(line), f) != NULL) {
		if (strncmp(line, "Tgid:", 5) == 0) {
			char *end = NULL;
			long value = strtol(line + 5, &end, 10);

			if (end != line + 5 && value > 0)
				tgid = (pid_t)value;
			break;
		}
	}
	fclose(f);
	return tgid;
}

static int open_tracee_pidfd(pid_t tid)
{
	int pfd;
	pid_t tgid;

	pfd = (int)syscall(SYS_pidfd_open, tid, 0);
	if (pfd >= 0)
		return pfd;
	if (errno != ENOENT && errno != EINVAL)
		return -1;
	/* pidfd_open(2) requires a thread-group leader, not a TID. */
	tgid = read_proc_tgid(tid);
	if (tgid <= 0 || tgid == tid)
		return -1;
	return (int)syscall(SYS_pidfd_open, tgid, 0);
}

/*
 * SCM_RIGHTS-received (or otherwise inherited) descriptors are absent from
 * the tracked-socket table. Query the tracee's real socket metadata on first
 * use and register IPv4/IPv6 UDP sockets so normal send/connect/cork handling
 * applies. Returns NULL when the fd is not an IPv4/IPv6 UDP socket or when
 * its metadata cannot be queried.
 */
struct tracked_socket *discover_untracked_udp_socket(struct proc_info *pinfp,
						     int fd)
{
	int pfd;
	int remote_fd;
	int domain = 0;
	int type = 0;
	int protocol = 0;
	bool may_cork = false;
	socklen_t len;

	if (pinfp == NULL || fd < 0)
		return NULL;
	pfd = open_tracee_pidfd(pinfp->pid);
	if (pfd < 0)
		return NULL;
	remote_fd = (int)syscall(SYS_pidfd_getfd, pfd, fd, 0);
	close(pfd);
	if (remote_fd < 0)
		return NULL;

	len = sizeof(domain);
	if (getsockopt(remote_fd, SOL_SOCKET, SO_DOMAIN, &domain, &len) < 0)
		goto out;
	len = sizeof(type);
	if (getsockopt(remote_fd, SOL_SOCKET, SO_TYPE, &type, &len) < 0)
		goto out;
	len = sizeof(protocol);
	if (getsockopt(remote_fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &len) < 0)
		goto out;
	if (domain != AF_INET && domain != AF_INET6)
		goto out;
	if ((type & SOCK_TYPE_MASK) != SOCK_DGRAM || protocol != IPPROTO_UDP)
		goto out;
#ifdef UDP_CORK
	{
		int cork = 0;

		len = sizeof(cork);
		if (getsockopt(remote_fd, IPPROTO_UDP, UDP_CORK, &cork, &len) == 0 &&
		    cork != 0)
			may_cork = true;
	}
#endif
	close(remote_fd);
	/* Conservatively mark learned descriptors CLOEXEC in the tracked table.
	 * A non-CLOEXEC fd then simply becomes untracked at exec and is
	 * discovered again on next use; a CLOEXEC fd never leaves a stale entry. */
	if (track_socket_fd(pinfp, fd, (type & SOCK_TYPE_MASK) | SOCK_CLOEXEC) < 0)
		return NULL;
	if (may_cork)
		mark_socket_may_cork(pinfp, fd);
	return find_tracked_socket(pinfp, fd);

out:
	close(remote_fd);
	return NULL;
}
#else
struct tracked_socket *discover_untracked_udp_socket(struct proc_info *pinfp,
						     int fd)
{
	(void)pinfp;
	(void)fd;
	return NULL;
}
#endif

struct tracked_socket *find_or_discover_tracked_socket(struct proc_info *pinfp,
						       int fd)
{
	struct tracked_socket *sock = find_tracked_socket(pinfp, fd);

	if (sock == NULL)
		sock = discover_untracked_udp_socket(pinfp, fd);
	return sock;
}

unsigned int tracked_socket_count(const struct proc_info *pinfp)
{
	if (pinfp == NULL || pinfp->files == NULL)
		return 0;
	return pinfp->files->count;
}

bool tracked_socket_table_shared(const struct proc_info *pinfp)
{
	return pinfp != NULL && pinfp->files != NULL && pinfp->files->refs > 1;
}

static void untrack_socket_at(struct socket_table *files, unsigned int idx)
{
	int old_fd = files->sockets[idx].fd;
	unsigned int last;

	release_udp_socket_state(files->sockets[idx].udp);
	if ((unsigned int)old_fd < files->map_cap)
		files->fd_map[old_fd] = -1;
	else
		files->high_count--;

	last = --files->count;
	if (idx != last) {
		int moved_fd;

		files->sockets[idx] = files->sockets[last];
		moved_fd = files->sockets[idx].fd;
		if ((unsigned int)moved_fd < files->map_cap)
			files->fd_map[moved_fd] = (int32_t)idx;
	}
}

void untrack_socket_fd(struct proc_info *pinfp, int fd)
{
	int idx;

	if (pinfp == NULL)
		return;
	idx = find_tracked_socket_idx(pinfp->files, fd);
	if (idx >= 0)
		untrack_socket_at(pinfp->files, (unsigned int)idx);
}

static void release_socket_table(struct socket_table *files)
{
	if (--files->refs != 0)
		return;
	for (unsigned int i = 0; i < files->count; i++)
		release_udp_socket_state(files->sockets[i].udp);
	free(files->fd_map);
	free(files->sockets);
	free(files);
}

static struct socket_table *clone_socket_table(const struct socket_table *src)
{
	struct socket_table *files = calloc(1, sizeof(*files));

	if (files == NULL)
		return NULL;
	if (src->count != 0) {
		size_t size = (size_t)src->count * sizeof(*files->sockets);
		bool has_low = false;
		unsigned int max_low_fd = 0;

		files->sockets = malloc(size);
		if (!files->sockets) {
			free(files);
			return NULL;
		}
		memcpy(files->sockets, src->sockets, size);
		for (unsigned int i = 0; i < src->count; i++) {
			unsigned int sfd = (unsigned int)files->sockets[i].fd;

			if (files->sockets[i].udp != NULL)
				files->sockets[i].udp->refs++;
			if (sfd < DIRECT_FD_MAX_CAP) {
				if (!has_low || sfd > max_low_fd)
					max_low_fd = sfd;
				has_low = true;
			}
		}
		if (has_low) {
			unsigned int map_cap = DIRECT_FD_INITIAL_CAP;

			while (map_cap <= max_low_fd)
				map_cap *= 2;
			files->fd_map = malloc((size_t)map_cap * sizeof(*files->fd_map));
			if (files->fd_map != NULL) {
				for (unsigned int i = 0; i < map_cap; i++)
					files->fd_map[i] = -1;
				files->map_cap = map_cap;
			}
		}
		for (unsigned int i = 0; i < src->count; i++) {
			unsigned int sfd = (unsigned int)files->sockets[i].fd;

			if (sfd < files->map_cap)
				files->fd_map[sfd] = (int32_t)i;
			else
				files->high_count++;
		}
	}
	files->count = files->cap = src->count;
	files->refs = 1;
	return files;
}

int copy_tracked_sockets(struct proc_info *dst, const struct proc_info *src)
{
	struct socket_table *files;

	if (dst == NULL || src == NULL)
		return -1;
	files = clone_socket_table(src->files);
	if (files == NULL)
		return -1;
	release_socket_table(dst->files);
	dst->files = files;
	return 0;
}

void share_tracked_sockets(struct proc_info *dst, const struct proc_info *src)
{
	++src->files->refs;
	release_socket_table(dst->files);
	dst->files = src->files;
}

int unshare_tracked_sockets(struct proc_info *p)
{
	if (p->files->refs == 1)
		return 0;
	return copy_tracked_sockets(p, p);
}

void set_socket_cloexec(struct proc_info *p, int fd, bool enabled)
{
	struct tracked_socket *sock = find_tracked_socket(p, fd);

	if (sock == NULL)
		return;
	sock->type &= ~SOCK_CLOEXEC;
	if (enabled)
		sock->type |= SOCK_CLOEXEC;
}

void close_tracked_range(struct proc_info *p, unsigned int first,
			 unsigned int last, bool cloexec)
{
	unsigned int i = 0;

	while (i < p->files->count) {
		struct tracked_socket *sock = &p->files->sockets[i];

		if ((unsigned int)sock->fd < first || (unsigned int)sock->fd > last) {
			++i;
		} else if (cloexec) {
			sock->type |= SOCK_CLOEXEC;
			++i;
		} else {
			untrack_socket_at(p->files, i);
		}
	}
}

void close_exec_sockets(struct proc_info *p)
{
	unsigned int i = 0;

	while (i < p->files->count) {
		if (p->files->sockets[i].type & SOCK_CLOEXEC)
			untrack_socket_at(p->files, i);
		else
			++i;
	}
}

static void add_proc_info(struct tracer_ctx *ctx, struct proc_info *p)
{
	if (ctx == NULL || p == NULL)
		return;
	HASH_ADD(hh, ctx->procs, pid, sizeof(p->pid), p);
	ctx->last_proc = p;
}

static void del_proc_info(struct tracer_ctx *ctx, struct proc_info *p)
{
	if (ctx == NULL || p == NULL)
		return;
	if (ctx->last_proc == p)
		ctx->last_proc = NULL;
	HASH_DEL(ctx->procs, p);
}

struct proc_info *find_proc_info(struct tracer_ctx *ctx, pid_t pid)
{
	struct proc_info *p;

	if (ctx == NULL)
		return NULL;
	if (ctx->last_proc != NULL && ctx->last_proc->pid == pid)
		return ctx->last_proc;
	HASH_FIND(hh, ctx->procs, &pid, sizeof(pid), p);
	if (p != NULL)
		ctx->last_proc = p;
	return p;
}

struct proc_info *first_proc_info(struct tracer_ctx *ctx)
{
	return ctx != NULL ? ctx->procs : NULL;
}

struct proc_info *alloc_proc_info(struct tracer_ctx *ctx, pid_t pid)
{
	struct proc_info *newp;

	if (ctx == NULL)
		return NULL;
	newp = calloc(1, sizeof(*newp));
	if (newp == NULL)
		return NULL;
	newp->files = calloc(1, sizeof(*newp->files));
	if (newp->files == NULL) {
		free(newp);
		return NULL;
	}
	newp->files->refs = 1;
	newp->pid = pid;
	add_proc_info(ctx, newp);
	return newp;
}

void free_proc_info(struct tracer_ctx *ctx, struct proc_info *p)
{
	if (p == NULL)
		return;
	/* The tracer must settle outstanding route reservations first. */
	assert(p->batch_restore_count == 0 &&
	       !(p->exit_op == EXIT_SOCKADDR_RESTORE &&
		 p->pending.sockaddr.udp_token != 0));
	clear_pending_dup_snapshot(p);
	del_proc_info(ctx, p);
	release_socket_table(p->files);
	free(p->batch_restore);
	free(p);
}

void free_all_proc_info(struct tracer_ctx *ctx)
{
	struct proc_info *p, *tmp;

	if (ctx == NULL)
		return;
	HASH_ITER(hh, ctx->procs, p, tmp) {
		free_proc_info(ctx, p);
	}
}
