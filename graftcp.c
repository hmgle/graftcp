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
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <pwd.h>
#include <grp.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <netinet/udp.h>
#include <linux/net.h>

#include "tracer.h"
#include "endpoint.h"

/* Values from the Linux UAPI, also usable with older C library headers. */
#define GRAFTCP_CLOSE_RANGE_UNSHARE (1U << 1)
#define GRAFTCP_CLOSE_RANGE_CLOEXEC (1U << 2)

#ifndef PTRACE_O_EXITKILL
/* glibc declares this option as an enum, so use its Linux ABI value. */
#define PTRACE_O_EXITKILL (1U << 20)
#endif

extern char **environ;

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
	{
		const char *failed_op = NULL;

		if (install_seccomp(ctx->dns_port != 0, ctx->udp_port != 0,
				    &failed_op) < 0)
			child_die_errno(failed_op != NULL ? failed_op : "install_seccomp");
	}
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

static void retire_tracee(struct tracer_ctx *ctx, struct proc_info *pinfp)
{
	rewrite_abandon_pending(ctx, pinfp);
	clear_pending_dup_snapshot(pinfp);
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
	rewrite_abandon_pending(ctx, pinfp);
	clear_pending_dup_snapshot(pinfp);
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
	case EXIT_SOCKADDR_RESTORE:
	case EXIT_UDP_BATCH:
		rewrite_handle_exit(ctx, pinfp);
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
			bool root_exited_now = false;

			if (child == ctx->root_pid && WIFEXITED(status)) {
				ctx->exit_code = WEXITSTATUS(status);
				ctx->root_pid = -1;
				ctx->root_exited = true;
				root_exited_now = true;
			} else if (child == ctx->root_pid && WIFSIGNALED(status)) {
				ctx->exit_code = 128 + WTERMSIG(status);
				ctx->root_pid = -1;
				ctx->root_exited = true;
				root_exited_now = true;
			}
			if (!pinfp || pinfp->queue_state == QUEUE_WAITING_CHILD) {
				uint64_t seq = pinfp ? pinfp->creation_seq : ctx->creation_seq;

				if (ctx->creators.head &&
				    ctx->creators.head->creation_seq <= seq &&
				    remember_reaped_child(ctx, child, seq) < 0)
					return -1;
				if (!pinfp) {
					if (root_exited_now && ctx->procs != NULL)
						bg_watcher_start(ctx);
					continue;
				}
			}
			retire_tracee(ctx, pinfp);
			if (root_exited_now && ctx->procs != NULL)
				bg_watcher_start(ctx);
			continue;
		}
		if (!pinfp) {
			pinfp = alloc_proc_info(ctx, child);
			if (pinfp && ctx->root_exited && !ctx->bg_watcher.attempted)
				bg_watcher_start(ctx);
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
#ifdef ENABLE_SECCOMP_BPF
			if (event == PTRACE_EVENT_SECCOMP) {
				if (trace_syscall_entering(ctx, pinfp) < 0 && errno != ESRCH)
					perror("trace_syscall_entering");
			} else
#endif
			if (event == PTRACE_EVENT_EXEC) {
				handle_exec(ctx, pinfp);
			} else if (inherit_child_proc_info(ctx, pinfp, event) < 0) {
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
	bg_watcher_stop(ctx);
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

	/* tracer_ctx_destroy stops and joins bg_watcher before freeing ctx->procs. */
	tracer_ctx_destroy(ctx);
	return code;
}
