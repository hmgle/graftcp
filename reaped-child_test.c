/* Drive the real tracer, inspecting its process table after a late event. */
#define _GNU_SOURCE
/* Exercise private creation bookkeeping with deterministic event order. */
#include "graftcp.c"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

static pid_t root, child;
static int fork_status, death_status;
static bool report_stop, unqueued;

/* The tracee does not open sockets. */
uint32_t mgraftcp_register_connect(int family, const void *addr, uint16_t port) { (void)family; (void)addr; (void)port; abort(); }
uint64_t mgraftcp_reserve_udp(int family, const void *addr, uint16_t port, int may_retain) { (void)family; (void)addr; (void)port; (void)may_retain; abort(); }
void mgraftcp_forget_connect(uint32_t token) { (void)token; abort(); }
void mgraftcp_finish_udp_rewrite(uint32_t token, int rewritten) { (void)token; (void)rewritten; abort(); }
void mgraftcp_start_udp_use(uint32_t token) { (void)token; abort(); }
int mgraftcp_start_exposed_udp_use(uint32_t token) { (void)token; abort(); }
void mgraftcp_finish_udp_use(uint32_t token, int accepted) { (void)token; (void)accepted; abort(); }

/* Replay the real event with an unqueued creator. Check both possible
 * registry states without depending on a race in shared clone3 arguments. */
static void check_unqueued_event(void)
{
	struct proc_info parent = *find_proc_info(&g_tracer, root);
	struct proc_info *live;

	parent.queue_state = QUEUE_NONE;
#ifdef SYS_clone3
	parent.csn = SYS_clone3;
	parent.exit_op = EXIT_CHILD_CREATE;
	parent.pending.create.clone_flags = CLONE_UNTRACED | CLONE_FILES;
#endif
	if (inherit_child_proc_info(&g_tracer, &parent, PTRACE_EVENT_FORK) < 0 ||
	    find_proc_info(&g_tracer, child)) {
		fprintf(stderr, "unqueued creator recreated a reaped child\n");
		exit(1);
	}
	live = alloc_proc_info(&g_tracer, child);
	if (!live || track_socket_fd(live, 17, SOCK_DGRAM) < 0 ||
	    inherit_child_proc_info(&g_tracer, &parent, PTRACE_EVENT_FORK) < 0 ||
	    !is_tracked_dgram_socket_fd(live, 17)) {
		fprintf(stderr, "unqueued creator replaced a live child's socket table\n");
		exit(1);
	}
	free_proc_info(&g_tracer, live);
}

pid_t waitpid(pid_t pid, int *status, int options)
{
	unsigned long new_pid;
	pid_t result;

	if (pid != -1 || options != __WALL)
		return wait4(pid, status, options, NULL);
	if (death_status) {
		*status = death_status;
		death_status = 0;
		return child;
	}
	if (fork_status) {
		if (unqueued)
			check_unqueued_event();
		*status = fork_status;
		fork_status = 0;
		return root;
	}

	/* Collect the creator's event before reading the child's status. */
	result = wait4(root && !child ? root : -1, status, options, NULL);
	if (result <= 0)
		return result;
	if (!root)
		root = result;
	if ((unsigned)*status >> 16 != PTRACE_EVENT_FORK)
		return result;
	if (ptrace(PTRACE_GETEVENTMSG, root, 0, &new_pid) < 0)
		abort();
	child = (pid_t)new_pid;
	fork_status = *status;
	if (wait4(child, status, options, NULL) != child || !WIFSTOPPED(*status))
		abort();
	if (kill(child, SIGKILL) < 0 ||
	    wait4(child, &death_status, options, NULL) != child ||
	    !WIFSIGNALED(death_status) || WTERMSIG(death_status) != SIGKILL)
		abort();
	if (!report_stop) {
		*status = death_status;
		death_status = 0;
	}
	return child;
}

static int test_overlapping_creators(void)
{
	struct tracer_ctx ctx = {.ignore_local = true, .root_pid = -1, .startup_fd = -1};
	struct proc_info a = {0}, b = {0}, later = {0};
	pid_t reused_pid = 42;

	start_child_creation(&ctx, &a);
	start_child_creation(&ctx, &b);
	if (remember_reaped_child(&ctx, reused_pid, ctx.creation_seq) < 0)
		return 1;
	start_child_creation(&ctx, &later);
	/* B reports the reused PID first. A's late event must still be
	 * rejected. A creator started after the death is unambiguous. */
	if (!finish_child_creation(&ctx, &b, reused_pid) ||
	    finish_child_creation(&ctx, &later, reused_pid) ||
	    !finish_child_creation(&ctx, &a, reused_pid) ||
	    ctx.reaped_children != NULL) {
		fprintf(stderr, "incorrect PID match across overlapping forks\n");
		return 1;
	}
	/* handle_exec must clear per-TID process_vm EPERM cache. */
	{
		struct proc_info *p = alloc_proc_info(&ctx, 777);

		if (p == NULL)
			return 1;
		p->flags |= FLAG_VM_RW_EPERM;
		handle_exec(&ctx, p);
		if ((p->flags & FLAG_VM_RW_EPERM) != 0) {
			fprintf(stderr, "handle_exec did not clear FLAG_VM_RW_EPERM\n");
			tracer_ctx_destroy(&ctx);
			return 1;
		}
		tracer_ctx_destroy(&ctx);
	}
	return 0;
}

#if defined(SYS_clone3) && defined(CLONE_ARGS_SIZE_VER0)
static void stop_for_tracer(void)
{
	if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0 || kill(getpid(), SIGSTOP) < 0)
		_exit(1);
}

static int test_untraced_vfork(void)
{
	struct tracer_ctx ctx = {.ignore_local = true, .root_pid = -1, .startup_fd = -1};
	struct proc_info unrelated = {0}, live = {0}, a = {0}, b = {0};
	int gate[2], status;

	if (pipe(gate) < 0 || (unrelated.pid = fork()) < 0)
		return 1;
	if (unrelated.pid == 0) {
		struct clone_args args = {.flags = CLONE_UNTRACED | CLONE_VFORK,
					  .exit_signal = SIGCHLD};
		sigset_t blocked;
		char byte;
		close(gate[1]);
		sigemptyset(&blocked);
		sigaddset(&blocked, SIGCHLD);
		if (sigprocmask(SIG_BLOCK, &blocked, NULL) < 0)
			_exit(1);
		stop_for_tracer();
		pid_t pid = syscall(SYS_clone3, &args, CLONE_ARGS_SIZE_VER0);
		if (pid == 0)
			_exit(read(gate[0], &byte, 1) == 1 ? 0 : 1);
		if (pid < 0)
			_exit(errno == ENOSYS || errno == EPERM ? 77 : 1);
		_exit(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
		      WEXITSTATUS(status) == 0 ? 0 : 1);
	}
	if (waitpid(unrelated.pid, &status, 0) != unrelated.pid || !WIFSTOPPED(status) ||
	    ptrace(PTRACE_SETOPTIONS, unrelated.pid, 0, PTRACE_O_TRACESYSGOOD |
		   PTRACE_O_TRACEVFORK | PTRACE_O_EXITKILL) < 0 ||
	    ptrace(PTRACE_SYSCALL, unrelated.pid, 0, 0) < 0 ||
	    waitpid(unrelated.pid, &status, 0) != unrelated.pid || !is_syscall_stop(status) ||
	    trace_syscall_entering(&ctx, &unrelated) < 0 || unrelated.csn != SYS_clone3 ||
	    ptrace(PTRACE_CONT, unrelated.pid, 0, 0) < 0)
		return 1;

	if ((live.pid = fork()) < 0)
		return 1;
	if (live.pid == 0) {
		stop_for_tracer();
		_exit(write(gate[1], "R", 1) == 1 ? 0 : 1);
	}
	close(gate[1]);
	if (waitpid(live.pid, &status, 0) != live.pid || !WIFSTOPPED(status) ||
	    ptrace(PTRACE_SETOPTIONS, live.pid, 0, PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD) < 0)
		return 1;

	start_child_creation(&ctx, &a);
	start_child_creation(&ctx, &b);
	if (remember_reaped_child(&ctx, live.pid, ctx.creation_seq) < 0)
		return 1;
	live.creation_seq = ctx.creation_seq;
	enqueue_tracee(&ctx.waiting_children, &live, QUEUE_WAITING_CHILD);
	if (!finish_child_creation(&ctx, &b, live.pid) ||
	    !finish_child_creation(&ctx, &a, live.pid) ||
	    resume_unmatched_children(&ctx) < 0 || live.queue_state != QUEUE_NONE) {
		fprintf(stderr, "untraced vfork held the waiting child\n");
		return 1;
	}
	if (waitpid(live.pid, &status, 0) != live.pid)
		return 1;
	/* The non-seccomp tracer resumes to the next syscall stop. */
	if (is_syscall_stop(status) &&
	    (ptrace(PTRACE_CONT, live.pid, 0, 0) < 0 || waitpid(live.pid, &status, 0) != live.pid))
		return 1;
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
	    waitpid(unrelated.pid, &status, 0) != unrelated.pid ||
	    !WIFEXITED(status))
		return 1;
	close(gate[0]);
	if (WEXITSTATUS(status) == 77) {
		puts("clone3 unavailable at runtime; verified creator queue at syscall entry");
		return 0;
	}
	return WEXITSTATUS(status);
}
#endif

#ifdef ENABLE_SECCOMP_BPF
static uint32_t eval_cbpf(const struct sock_filter *insns, unsigned int len,
			  const struct seccomp_data *data)
{
	const unsigned char *pkt = (const unsigned char *)data;
	uint32_t A = 0;

	for (unsigned int pc = 0; pc < len; ) {
		const struct sock_filter *f = &insns[pc++];

		switch (f->code) {
		case BPF_LD | BPF_W | BPF_ABS: {
			uint32_t v;
			if (f->k + sizeof(v) > sizeof(*data))
				return UINT32_MAX;
			memcpy(&v, pkt + f->k, sizeof(v));
			A = v;
			break;
		}
		case BPF_ALU | BPF_AND | BPF_K:
			A &= f->k;
			break;
		case BPF_JMP | BPF_JA:
			pc += f->k;
			break;
		case BPF_JMP | BPF_JEQ | BPF_K:
			pc += (A == f->k) ? f->jt : f->jf;
			break;
		case BPF_JMP | BPF_JGE | BPF_K:
			pc += (A >= f->k) ? f->jt : f->jf;
			break;
		case BPF_JMP | BPF_JGT | BPF_K:
			pc += (A > f->k) ? f->jt : f->jf;
			break;
		case BPF_JMP | BPF_JSET | BPF_K:
			pc += (A & f->k) ? f->jt : f->jf;
			break;
		case BPF_RET | BPF_K:
			return f->k;
		default:
			return UINT32_MAX;
		}
	}
	return UINT32_MAX;
}

static uint32_t run_filter6(const struct bpf_builder *b, uint32_t arch,
			    uint32_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
			    uint64_t a3, uint64_t a4, uint64_t a5)
{
	struct seccomp_data d = {0};

	d.arch = arch;
	d.nr = (int)nr;
	d.args[0] = a0;
	d.args[1] = a1;
	d.args[2] = a2;
	d.args[3] = a3;
	d.args[4] = a4;
	d.args[5] = a5;
	return eval_cbpf(b->insns, b->len, &d);
}

static uint32_t run_filter(const struct bpf_builder *b, uint32_t arch,
			   uint32_t nr, uint64_t a0, uint64_t a1, uint64_t a2)
{
	return run_filter6(b, arch, nr, a0, a1, a2, 0, 0, 0);
}

static int verify_kernel_accepts_filter(const struct bpf_builder *b)
{
	pid_t pid = fork();
	int status;

	if (pid < 0)
		return 1;
	if (pid == 0) {
		struct sock_fprog prog = {
			.len = (unsigned short)b->len,
			.filter = (struct sock_filter *)b->insns,
		};
		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
			_exit(2);
		if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0)
			_exit(3);
		_exit(0);
	}
	return waitpid(pid, &status, 0) == pid &&
	       WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}

static int test_seccomp_filter(void)
{
	struct bpf_builder tcp, dns, udp, both;
	uint32_t native_arch =
#ifdef GRAFTCP_AUDIT_ARCH
		GRAFTCP_AUDIT_ARCH;
#else
		0;
#endif

	if (build_seccomp_filter(&tcp, false, false) == 0 ||
	    build_seccomp_filter(&dns, true, false) == 0 ||
	    build_seccomp_filter(&udp, false, true) == 0 ||
	    build_seccomp_filter(&both, true, true) == 0) {
		fprintf(stderr, "build_seccomp_filter failed\n");
		return 1;
	}
	if (verify_kernel_accepts_filter(&tcp) != 0 ||
	    verify_kernel_accepts_filter(&dns) != 0 ||
	    verify_kernel_accepts_filter(&udp) != 0 ||
	    verify_kernel_accepts_filter(&both) != 0) {
		fprintf(stderr, "kernel rejected built seccomp filter\n");
		return 1;
	}

#define EXPECT(b, nr, a0, a1, a2, want) do { \
	uint32_t got = run_filter(&(b), native_arch, (uint32_t)(nr), (uint64_t)(a0), (uint64_t)(a1), (uint64_t)(a2)); \
	if (got != (want)) { \
		fprintf(stderr, "seccomp mismatch at line %d: got %#x want %#x\n", __LINE__, got, (want)); \
		return 1; \
	} \
} while (0)

#define EXPECT6(b, nr, a0, a1, a2, a3, a4, a5, want) do { \
	uint32_t got = run_filter6(&(b), native_arch, (uint32_t)(nr), (uint64_t)(a0), (uint64_t)(a1), (uint64_t)(a2), (uint64_t)(a3), (uint64_t)(a4), (uint64_t)(a5)); \
	if (got != (want)) { \
		fprintf(stderr, "seccomp mismatch at line %d: got %#x want %#x\n", __LINE__, got, (want)); \
		return 1; \
	} \
} while (0)

#ifdef GRAFTCP_AUDIT_ARCH
	/* Wrong architecture must be allowed rather than mis-matched. */
	if (run_filter(&udp, native_arch ^ 1U, SYS_close, 0, 0, 0) != SECCOMP_RET_ALLOW) {
		fprintf(stderr, "wrong arch was not allowed\n");
		return 1;
	}
#endif
	/* Hot unrelated syscalls. */
	EXPECT(tcp, SYS_getpid, 0, 0, 0, SECCOMP_RET_ALLOW);
	EXPECT(udp, SYS_read, 0, 0, 0, SECCOMP_RET_ALLOW);
	EXPECT(udp, SYS_write, 0, 0, 0, SECCOMP_RET_ALLOW);

	/* fcntl argument filtering. */
	EXPECT(tcp, SYS_fcntl, 3, F_GETFL, 0, SECCOMP_RET_ALLOW);
	EXPECT(tcp, SYS_fcntl, 3, F_SETFL, O_NONBLOCK, SECCOMP_RET_ALLOW);
	EXPECT(tcp, SYS_fcntl, 3, F_GETFD, 0, SECCOMP_RET_ALLOW);
	EXPECT(tcp, SYS_fcntl, 3, F_DUPFD, 3, SECCOMP_RET_TRACE);
	EXPECT(tcp, SYS_fcntl, 3, F_DUPFD_CLOEXEC, 3, SECCOMP_RET_TRACE);
	EXPECT(tcp, SYS_fcntl, 3, F_SETFD, FD_CLOEXEC, SECCOMP_RET_TRACE);

	/* ioctl & unshare argument filtering. */
	EXPECT(tcp, SYS_ioctl, 3, 0x5413, 0, SECCOMP_RET_ALLOW);
	EXPECT(tcp, SYS_ioctl, 3, FIOCLEX, 0, SECCOMP_RET_TRACE);
	EXPECT(tcp, SYS_ioctl, 3, FIONCLEX, 0, SECCOMP_RET_TRACE);
	EXPECT(tcp, SYS_unshare, CLONE_NEWNS, 0, 0, SECCOMP_RET_ALLOW);
	EXPECT(tcp, SYS_unshare, CLONE_FILES | CLONE_NEWNS, 0, 0, SECCOMP_RET_TRACE);

	/* socket filtering across modes. */
	EXPECT(tcp, SYS_socket, AF_UNIX, SOCK_STREAM, 0, SECCOMP_RET_ALLOW);
	EXPECT(tcp, SYS_socket, AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0, SECCOMP_RET_TRACE);
	EXPECT(tcp, SYS_socket, AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0, SECCOMP_RET_TRACE);
	EXPECT(tcp, SYS_socket, AF_INET, SOCK_DGRAM, 0, SECCOMP_RET_ALLOW);
	EXPECT(dns, SYS_socket, AF_INET, SOCK_DGRAM, 0, SECCOMP_RET_TRACE);
	EXPECT(dns, SYS_socket, AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP, SECCOMP_RET_TRACE);
	EXPECT(udp, SYS_socket, AF_INET, SOCK_DGRAM, IPPROTO_ICMP, SECCOMP_RET_ALLOW);

	/* send* and setsockopt filtering across all four modes. */
	EXPECT6(tcp, SYS_sendto, 3, 0, 0, 0, 0, 0, SECCOMP_RET_ALLOW);
	EXPECT6(tcp, SYS_sendto, 3, 0, 0, 0, 0x1000, sizeof(struct sockaddr_in), SECCOMP_RET_ALLOW);
	EXPECT6(tcp, SYS_sendto, 3, 0, 0, 0, 0x1000, sizeof(struct sockaddr_in6), SECCOMP_RET_ALLOW);
	EXPECT6(tcp, SYS_sendto, 3, 0, 0, 0, 0x1000, sizeof(struct sockaddr_storage), SECCOMP_RET_ALLOW);
	{
		const struct bpf_builder *dgram_modes[] = {&dns, &udp, &both};

		for (size_t i = 0; i < sizeof(dgram_modes) / sizeof(dgram_modes[0]); i++) {
			const struct bpf_builder *m = dgram_modes[i];

			EXPECT6(*m, SYS_sendto, 3, 0, 0, 0, 0, 0, SECCOMP_RET_ALLOW);
			EXPECT6(*m, SYS_sendto, 3, 0, 0, 0, 0x1000, 1, SECCOMP_RET_ALLOW);
			EXPECT6(*m, SYS_sendto, 3, 0, 0, 0, 0x1000, sizeof(struct sockaddr_in) - 1, SECCOMP_RET_ALLOW);
			EXPECT6(*m, SYS_sendto, 3, 0, 0, 0, 0x1000, sizeof(struct sockaddr_in), SECCOMP_RET_TRACE);
			EXPECT6(*m, SYS_sendto, 3, 0, 0, 0, 0x1000, sizeof(struct sockaddr_in6), SECCOMP_RET_TRACE);
			EXPECT6(*m, SYS_sendto, 3, 0, 0, 0, 0x1000, sizeof(struct sockaddr_storage), SECCOMP_RET_TRACE);
			EXPECT6(*m, SYS_sendto, 3, 0, 0, 0, 0x1000, sizeof(struct sockaddr_storage) + 1, SECCOMP_RET_ALLOW);
			EXPECT6(*m, SYS_sendto, 3, 0, 0, 0, 0x1000, (uint32_t)-1, SECCOMP_RET_ALLOW);
			EXPECT6(*m, SYS_sendto, 3, 0, 0, 0, 0, (0xdeadbeefULL << 32) | 0U, SECCOMP_RET_ALLOW);
			EXPECT6(*m, SYS_sendto, 3, 0, 0, 0, 0x1000, (0xdeadbeefULL << 32) | sizeof(struct sockaddr_in), SECCOMP_RET_TRACE);
			EXPECT6(*m, SYS_sendto, 3, 0, 0, 0, 0x1000, (0xdeadbeefULL << 32) | (uint32_t)-1, SECCOMP_RET_ALLOW);
			EXPECT(*m, SYS_sendmsg, 3, 0, 0, SECCOMP_RET_TRACE);
			EXPECT(*m, SYS_sendmmsg, 3, 0, 0, SECCOMP_RET_TRACE);
		}
	}
	EXPECT(tcp, SYS_setsockopt, 3, IPPROTO_UDP, UDP_CORK, SECCOMP_RET_ALLOW);
	EXPECT(dns, SYS_setsockopt, 3, IPPROTO_UDP, UDP_CORK, SECCOMP_RET_ALLOW);
	EXPECT(udp, SYS_setsockopt, 3, IPPROTO_TCP, 1, SECCOMP_RET_ALLOW);
	EXPECT(udp, SYS_setsockopt, 3, IPPROTO_UDP, UDP_CORK, SECCOMP_RET_TRACE);
	EXPECT(both, SYS_socket, AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP, SECCOMP_RET_TRACE);
	EXPECT(both, SYS_setsockopt, 3, IPPROTO_TCP, 1, SECCOMP_RET_ALLOW);
	EXPECT(both, SYS_setsockopt, 3, IPPROTO_UDP, UDP_CORK, SECCOMP_RET_TRACE);

	/* Always-traced syscalls. */
	EXPECT(tcp, SYS_close, 3, 0, 0, SECCOMP_RET_TRACE);
	EXPECT(tcp, SYS_connect, 3, 0, 0, SECCOMP_RET_TRACE);
#ifdef SYS_getpeername
	EXPECT(tcp, SYS_getpeername, 3, 0, 0, SECCOMP_RET_ALLOW);
	EXPECT(both, SYS_getpeername, 3, 0, 0, SECCOMP_RET_ALLOW);
#endif
	EXPECT(tcp, SYS_clone, 0, 0, 0, SECCOMP_RET_TRACE);
	EXPECT(tcp, SYS_dup, 3, 0, 0, SECCOMP_RET_TRACE);
	EXPECT(tcp, SYS_dup3, 3, 4, 0, SECCOMP_RET_TRACE);
#ifdef SYS_socketcall
	EXPECT(tcp, SYS_socketcall, SYS_SOCKET, 0x1000, 0, SECCOMP_RET_TRACE);
	EXPECT(tcp, SYS_socketcall, SYS_CONNECT, 0x1000, 0, SECCOMP_RET_TRACE);
	EXPECT(tcp, SYS_socketcall, SYS_GETPEERNAME, 0x1000, 0, SECCOMP_RET_ALLOW);
	EXPECT(both, SYS_socketcall, SYS_GETPEERNAME, 0x1000, 0, SECCOMP_RET_ALLOW);
	EXPECT(tcp, SYS_socketcall, SYS_SEND, 0x1000, 0, SECCOMP_RET_ALLOW);
	EXPECT(tcp, SYS_socketcall, SYS_RECV, 0x1000, 0, SECCOMP_RET_ALLOW);
	EXPECT(tcp, SYS_socketcall, SYS_SENDTO, 0x1000, 0, SECCOMP_RET_ALLOW);
	EXPECT(tcp, SYS_socketcall, SYS_SETSOCKOPT, 0x1000, 0, SECCOMP_RET_ALLOW);
	EXPECT(dns, SYS_socketcall, SYS_SENDTO, 0x1000, 0, SECCOMP_RET_TRACE);
	EXPECT(dns, SYS_socketcall, SYS_SENDMSG, 0x1000, 0, SECCOMP_RET_TRACE);
	EXPECT(dns, SYS_socketcall, SYS_SENDMMSG, 0x1000, 0, SECCOMP_RET_TRACE);
	EXPECT(dns, SYS_socketcall, SYS_SETSOCKOPT, 0x1000, 0, SECCOMP_RET_ALLOW);
	EXPECT(udp, SYS_socketcall, SYS_SENDTO, 0x1000, 0, SECCOMP_RET_TRACE);
	EXPECT(udp, SYS_socketcall, SYS_SETSOCKOPT, 0x1000, 0, SECCOMP_RET_TRACE);
	EXPECT(both, SYS_socketcall, SYS_SENDMMSG, 0x1000, 0, SECCOMP_RET_TRACE);
	EXPECT(both, SYS_socketcall, SYS_SETSOCKOPT, 0x1000, 0, SECCOMP_RET_TRACE);
	EXPECT(both, SYS_socketcall, SYS_RECVFROM, 0x1000, 0, SECCOMP_RET_ALLOW);
#endif
#if defined(__x86_64__) && !defined(__ILP32__)
	/* x32 syscalls share AUDIT_ARCH_X86_64 with bit 30 set and must be allowed. */
	if (run_filter(&both, AUDIT_ARCH_X86_64, 0x40000000U | 42U, 3, 0, 0) != SECCOMP_RET_ALLOW) {
		fprintf(stderr, "x32 syscall was not allowed\n");
		return 1;
	}
	/* Compat i386 syscalls on x86_64 (direct and multiplexed socketcall). */
	if (run_filter(&tcp, AUDIT_ARCH_I386, 359, AF_INET, SOCK_STREAM, 0) != SECCOMP_RET_TRACE ||
	    run_filter(&tcp, AUDIT_ARCH_I386, 359, AF_UNIX, SOCK_STREAM, 0) != SECCOMP_RET_ALLOW ||
	    run_filter(&tcp, AUDIT_ARCH_I386, 362, 3, 0, 0) != SECCOMP_RET_TRACE ||
	    run_filter(&both, AUDIT_ARCH_I386, 368, 3, 0, 0) != SECCOMP_RET_ALLOW ||
	    run_filter(&tcp, AUDIT_ARCH_I386, 102, SYS_CONNECT, 0x1000, 0) != SECCOMP_RET_TRACE ||
	    run_filter(&both, AUDIT_ARCH_I386, 102, SYS_GETPEERNAME, 0x1000, 0) != SECCOMP_RET_ALLOW ||
	    run_filter(&tcp, AUDIT_ARCH_I386, 102, SYS_SEND, 0x1000, 0) != SECCOMP_RET_ALLOW ||
	    run_filter(&tcp, AUDIT_ARCH_I386, 102, SYS_SENDTO, 0x1000, 0) != SECCOMP_RET_ALLOW ||
	    run_filter(&both, AUDIT_ARCH_I386, 102, SYS_SENDMSG, 0x1000, 0) != SECCOMP_RET_TRACE ||
	    run_filter(&both, AUDIT_ARCH_I386, 102, SYS_SENDMMSG, 0x1000, 0) != SECCOMP_RET_TRACE ||
	    run_filter(&both, AUDIT_ARCH_I386, 102, SYS_SETSOCKOPT, 0x1000, 0) != SECCOMP_RET_TRACE ||
	    run_filter6(&both, AUDIT_ARCH_I386, 369, 3, 0, 0, 0, 0, 0) != SECCOMP_RET_ALLOW ||
	    run_filter6(&both, AUDIT_ARCH_I386, 369, 3, 0, 0, 0, 0x1000, sizeof(struct sockaddr_in)) != SECCOMP_RET_TRACE ||
	    run_filter(&both, AUDIT_ARCH_I386, 345, 3, 0, 0) != SECCOMP_RET_TRACE ||
	    run_filter(&both, AUDIT_ARCH_I386, 366, 3, IPPROTO_UDP, UDP_CORK) != SECCOMP_RET_TRACE ||
	    run_filter(&both, AUDIT_ARCH_I386, 221, 3, F_DUPFD_CLOEXEC, 3) != SECCOMP_RET_TRACE ||
	    run_filter(&both, AUDIT_ARCH_I386, 221, 3, F_GETFL, 0) != SECCOMP_RET_ALLOW ||
	    run_filter(&both, AUDIT_ARCH_I386, 20, 0, 0, 0) != SECCOMP_RET_ALLOW) {
		fprintf(stderr, "x86_64 compat i386 seccomp rule mismatch\n");
		return 1;
	}
#elif (defined(__aarch64__) || defined(__arm64__)) && !defined(__AARCH64EB__)
	/* Compat ARM EABI syscalls on aarch64. */
	if (run_filter(&tcp, AUDIT_ARCH_ARM, 281, AF_INET, SOCK_STREAM, 0) != SECCOMP_RET_TRACE ||
	    run_filter(&tcp, AUDIT_ARCH_ARM, 283, 3, 0, 0) != SECCOMP_RET_TRACE ||
	    run_filter(&both, AUDIT_ARCH_ARM, 287, 3, 0, 0) != SECCOMP_RET_ALLOW ||
	    run_filter6(&both, AUDIT_ARCH_ARM, 290, 3, 0, 0, 0, 0, 0) != SECCOMP_RET_ALLOW ||
	    run_filter6(&both, AUDIT_ARCH_ARM, 290, 3, 0, 0, 0, 0x1000, sizeof(struct sockaddr_in)) != SECCOMP_RET_TRACE ||
	    run_filter(&both, AUDIT_ARCH_ARM, 296, 3, 0, 0) != SECCOMP_RET_TRACE ||
	    run_filter(&both, AUDIT_ARCH_ARM, 374, 3, 0, 0) != SECCOMP_RET_TRACE ||
	    run_filter(&both, AUDIT_ARCH_ARM, 294, 3, IPPROTO_UDP, UDP_CORK) != SECCOMP_RET_TRACE ||
	    run_filter(&both, AUDIT_ARCH_ARM, 20, 0, 0, 0) != SECCOMP_RET_ALLOW) {
		fprintf(stderr, "aarch64 compat arm32 seccomp rule mismatch\n");
		return 1;
	}
#endif
#undef EXPECT6
#undef EXPECT
	/* Ensure O(1) switch dispatch stays in sync with static BPF rule tables. */
	for (size_t i = 0; i < sizeof(native_syscall_rules) / sizeof(native_syscall_rules[0]); i++) {
		if (resolve_syscall(TRACEE_ABI_NATIVE, (int)native_syscall_rules[i].nr) !=
		    native_syscall_rules[i].id) {
			fprintf(stderr, "native resolve_syscall mismatch for nr=%u\n",
				native_syscall_rules[i].nr);
			return 1;
		}
	}
#ifdef GRAFTCP_COMPAT_ABI
	for (size_t i = 0; i < sizeof(compat_syscall_rules) / sizeof(compat_syscall_rules[0]); i++) {
		if (resolve_syscall(GRAFTCP_COMPAT_ABI, (int)compat_syscall_rules[i].nr) !=
		    compat_syscall_rules[i].id) {
			fprintf(stderr, "compat resolve_syscall mismatch for nr=%u\n",
				compat_syscall_rules[i].nr);
			return 1;
		}
	}
#endif
	return 0;
}
#endif

static int test_dns_rewrite(void)
{
	struct tracer_ctx ctx = {.ignore_local = true, .root_pid = -1, .startup_fd = -1};
	struct dest_endpoint v4_dns = {.family = AF_INET, .len = sizeof(struct sockaddr_in), .port = 53};
	struct dest_endpoint v4_other = {.family = AF_INET, .len = sizeof(struct sockaddr_in), .port = 443};
	struct dest_endpoint v6_dns = {.family = AF_INET6, .len = sizeof(struct sockaddr_in6), .port = 53};
	struct dest_endpoint mapped_dns = {.family = AF_INET6, .len = sizeof(struct sockaddr_in6), .port = 53};
	struct dest_endpoint unix_ep = {.family = AF_UNIX, .len = sizeof(struct sockaddr_in), .port = 53};
	union inet_sockaddr out;
	struct sockaddr_in6 ep6;
	struct in6_addr expected_mapped = {{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1}}};
	int errpipe[2];
	pid_t pid;
	int status;
	char errbuf[256];
	ssize_t nread;

	v4_dns.sa.v4.sin_family = AF_INET;
	v4_dns.sa.v4.sin_port = htons(53);
	if (inet_pton(AF_INET, "8.8.8.8", &v4_dns.sa.v4.sin_addr) != 1)
		return 1;
	v4_other.sa.v4.sin_family = AF_INET;
	v4_other.sa.v4.sin_port = htons(443);
	v4_other.sa.v4.sin_addr = v4_dns.sa.v4.sin_addr;
	v6_dns.sa.v6.sin6_family = AF_INET6;
	v6_dns.sa.v6.sin6_port = htons(53);
	if (inet_pton(AF_INET6, "2001:4860:4860::8888", &v6_dns.sa.v6.sin6_addr) != 1)
		return 2;
	mapped_dns.sa.v6.sin6_family = AF_INET6;
	mapped_dns.sa.v6.sin6_port = htons(53);
	if (inet_pton(AF_INET6, "::ffff:8.8.8.8", &mapped_dns.sa.v6.sin6_addr) != 1)
		return 3;

	/* Disabled IPv4 DNS never rewrites, even if dns6_port is non-zero. */
	ctx.dns_port = 0;
	ctx.dns6_port = 5355;
	ctx.udp_port = 0;
	if (build_dns_rewrite_sockaddr(&ctx, &v4_dns, &out) != 0 ||
	    build_dns_rewrite_sockaddr(&ctx, &v6_dns, &out) != 0 ||
	    build_dns_rewrite_sockaddr(&ctx, &mapped_dns, &out) != 0)
		return 4;

	/* IPv4 DNS only: IPv6 and v4-mapped DNS both fall back to ::ffff:127.0.0.1:5353. */
	ctx.dns_port = 5353;
	ctx.dns6_port = 0;
	if (build_dns_rewrite_sockaddr(&ctx, &v4_other, &out) != 0 ||
	    build_dns_rewrite_sockaddr(&ctx, &unix_ep, &out) != 0)
		return 5;
	if (build_dns_rewrite_sockaddr(&ctx, &v4_dns, &out) != sizeof(out.v4) ||
	    out.v4.sin_family != AF_INET ||
	    out.v4.sin_port != htons(5353) ||
	    out.v4.sin_addr.s_addr != htonl(INADDR_LOOPBACK))
		return 6;
	if (build_dns_rewrite_sockaddr(&ctx, &v6_dns, &out) != sizeof(out.v6) ||
	    out.v6.sin6_family != AF_INET6 ||
	    out.v6.sin6_port != htons(5353) ||
	    memcmp(&out.v6.sin6_addr, &expected_mapped, sizeof(expected_mapped)) != 0)
		return 7;
	if (build_dns_rewrite_sockaddr(&ctx, &mapped_dns, &out) != sizeof(out.v6) ||
	    out.v6.sin6_family != AF_INET6 ||
	    out.v6.sin6_port != htons(5353) ||
	    memcmp(&out.v6.sin6_addr, &expected_mapped, sizeof(expected_mapped)) != 0)
		return 8;

	memset(&ep6, 0, sizeof(ep6));
	ep6.sin6_family = AF_INET6;
	ep6.sin6_addr = in6addr_loopback;
	ep6.sin6_port = htons(5353);
	if (is_internal_proxy_endpoint6(&ctx, &ep6, false))
		return 9;
	ep6.sin6_addr = expected_mapped;
	if (!is_internal_proxy_endpoint6(&ctx, &ep6, false))
		return 10;

	/* Both IPv4 and IPv6 DNS bound: native IPv6 uses [::1]:5355, mapped stays on 5353. */
	ctx.dns6_port = 5355;
	if (build_dns_rewrite_sockaddr(&ctx, &v6_dns, &out) != sizeof(out.v6) ||
	    out.v6.sin6_family != AF_INET6 ||
	    out.v6.sin6_port != htons(5355) ||
	    !IN6_IS_ADDR_LOOPBACK(&out.v6.sin6_addr))
		return 11;
	if (build_dns_rewrite_sockaddr(&ctx, &mapped_dns, &out) != sizeof(out.v6) ||
	    out.v6.sin6_family != AF_INET6 ||
	    out.v6.sin6_port != htons(5353) ||
	    memcmp(&out.v6.sin6_addr, &expected_mapped, sizeof(expected_mapped)) != 0)
		return 12;

	ep6.sin6_addr = in6addr_loopback;
	ep6.sin6_port = htons(5355);
	if (!is_internal_proxy_endpoint6(&ctx, &ep6, false))
		return 13;
	ep6.sin6_port = htons(5353);
	if (is_internal_proxy_endpoint6(&ctx, &ep6, false))
		return 14;
	ep6.sin6_addr = expected_mapped;
	ep6.sin6_port = htons(5355);
	if (is_internal_proxy_endpoint6(&ctx, &ep6, false))
		return 15;

	/* dest_internal_udp_token extracts loopback tokens only for udp_port. */
	ctx.udp_port = 45678;
	{
		struct dest_endpoint udp4 = {.family = AF_INET, .len = sizeof(struct sockaddr_in), .port = 45678};
		struct dest_endpoint udp6_mapped = {.family = AF_INET6, .len = sizeof(struct sockaddr_in6), .port = 45678};
		struct dest_endpoint udp6_loop = {.family = AF_INET6, .len = sizeof(struct sockaddr_in6), .port = 45678};
		struct dest_endpoint non_loop = {.family = AF_INET, .len = sizeof(struct sockaddr_in), .port = 45678};

		build_loopback_sockaddr4(&udp4.sa.v4, 0x7f00002aU, 45678);
		build_loopback_sockaddr6(&udp6_mapped.sa.v6, 0x7f00002bU, 45678);
		build_dns_sockaddr6(&udp6_loop.sa.v6, 45678);
		non_loop.sa.v4.sin_family = AF_INET;
		non_loop.sa.v4.sin_port = htons(45678);
		non_loop.sa.v4.sin_addr = v4_dns.sa.v4.sin_addr;
		if (dest_internal_udp_token(&ctx, &udp4) != 0x7f00002aU ||
		    dest_internal_udp_token(&ctx, &udp6_mapped) != 0x7f00002bU ||
		    dest_internal_udp_token(&ctx, &udp6_loop) != 0 ||
		    dest_internal_udp_token(&ctx, &non_loop) != 0 ||
		    dest_internal_udp_token(&ctx, &v4_dns) != 0)
			return 20;
		udp4.port = 5353;
		if (dest_internal_udp_token(&ctx, &udp4) != 0)
			return 21;
		udp4.port = 45678;
		ctx.udp_port = 0;
		if (dest_internal_udp_token(&ctx, &udp4) != 0)
			return 22;
	}

	/* Unspecified addresses (0.0.0.0, ::, ::ffff:0.0.0.0) must match internal
	 * proxy endpoints and ::/128 must be ignored under ignore_local. */
	{
		struct sockaddr_in any4 = {.sin_family = AF_INET, .sin_port = htons(2233)};
		struct sockaddr_in6 any6 = {.sin6_family = AF_INET6, .sin6_port = htons(2233)};
		struct in6_addr mapped_any = {{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0}}};
		struct in6_addr mapped_10 = {{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1}}};
		struct in_addr v4_10;
		struct dest_endpoint port0 = {.sa.v4 = {.sin_family = AF_INET, .sin_port = 0}};
		struct dest_endpoint port0_v6 = {.sa.v6 = {.sin6_family = AF_INET6, .sin6_port = 0}};

		ctx.local_port = 2233;
		ctx.dns6_port = 5355;
		if (!is_internal_proxy_endpoint4(&ctx, &any4, true) ||
		    !is_internal_proxy_endpoint6(&ctx, &any6, true))
			return 23;
		any6.sin6_port = htons(5355);
		if (!is_internal_proxy_endpoint6(&ctx, &any6, false))
			return 24;
		any6.sin6_addr = mapped_any;
		any6.sin6_port = htons(2233);
		if (!is_internal_proxy_endpoint6(&ctx, &any6, true))
			return 25;
		if (parse_dest_endpoint_buf(&port0, sizeof(port0.sa.v4)) ||
		    parse_dest_endpoint_buf(&port0_v6, sizeof(port0_v6.sa.v6)))
			return 26;

		ctx.ignore_local = true;
		if (!ip6_is_ignore(&ctx, in6addr_any.s6_addr))
			return 27;
		ctx.ignore_local = false;
		if (ip6_is_ignore(&ctx, in6addr_any.s6_addr))
			return 28;

		/* ::ffff:10.0.0.0/104 in blacklist_ip matches ::ffff:10.0.0.1
		 * without falsely matching pure IPv4 10.0.0.1. */
		ctx.blacklist_ip = cidr_trie_new();
		if (ctx.blacklist_ip == NULL ||
		    cidr_trie_insert_str(ctx.blacklist_ip, "::ffff:10.0.0.0/104", 1) < 0 ||
		    inet_pton(AF_INET, "10.0.0.1", &v4_10) != 1)
			return 29;
		if (!ip6_is_ignore(&ctx, mapped_10.s6_addr) ||
		    ip4_is_ignore(&ctx, v4_10.s_addr))
			return 30;
		cidr_trie_free(ctx.blacklist_ip);
		ctx.blacklist_ip = NULL;
		ctx.ignore_local = true;

		/* load_ip_file strips # comments and leading/trailing whitespace. */
		char tmpl[] = "/tmp/graftcp-ipfile-XXXXXX";
		int fd = mkstemp(tmpl);
		if (fd < 0)
			return 31;
		static const char sample[] =
			"# full-line comment\n"
			"   \t# indented comment\n"
			"  192.0.2.0/24  # inline comment\n"
			"\t2001:db8::/32\t\n";
		if (write(fd, sample, sizeof(sample) - 1) != (ssize_t)(sizeof(sample) - 1)) {
			close(fd);
			unlink(tmpl);
			return 32;
		}
		close(fd);
		if (load_ip_file(tmpl, &ctx.blacklist_ip) != 0) {
			unlink(tmpl);
			return 32;
		}
		unlink(tmpl);
		struct in_addr v4_doc;
		struct in6_addr v6_doc;
		if (inet_pton(AF_INET, "192.0.2.42", &v4_doc) != 1 ||
		    inet_pton(AF_INET6, "2001:db8::1", &v6_doc) != 1 ||
		    !ip4_is_ignore(&ctx, v4_doc.s_addr) ||
		    !ip6_is_ignore(&ctx, v6_doc.s6_addr)) {
			cidr_trie_free(ctx.blacklist_ip);
			ctx.blacklist_ip = NULL;
			return 33;
		}
		cidr_trie_free(ctx.blacklist_ip);
		ctx.blacklist_ip = NULL;
	}

	/* client_prepare must reject dns6_port without dns_port without exiting. */
	if (pipe(errpipe) < 0)
		return 16;
	pid = fork();
	if (pid < 0)
		return 17;
	if (pid == 0) {
		struct graftcp_config bad_cfg = {.dns6_port = 5355, .ignore_local = true};
		struct graftcp_config empty_cfg = {.ignore_local = true};
		char *bad_argv[] = {"/bin/true"};
		int rc;

		close(errpipe[0]);
		if (dup2(errpipe[1], STDERR_FILENO) < 0)
			_exit(98);
		close(errpipe[1]);
		rc = client_prepare(&bad_cfg, 1, bad_argv);
		if (rc != 1)
			_exit(97);
		if (client_prepare(NULL, 1, bad_argv) != 1 ||
		    client_prepare(&empty_cfg, 0, bad_argv) != 1)
			_exit(96);
		_exit(0);
	}
	close(errpipe[1]);
	{
		size_t total = 0;

		while (total < sizeof(errbuf) - 1) {
			nread = read(errpipe[0], errbuf + total, sizeof(errbuf) - 1 - total);
			if (nread < 0) {
				if (errno == EINTR)
					continue;
				close(errpipe[0]);
				return 18;
			}
			if (nread == 0)
				break;
			total += (size_t)nread;
		}
		errbuf[total] = '\0';
	}
	close(errpipe[0]);
	if (waitpid(pid, &status, 0) != pid ||
	    !WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
	    strstr(errbuf, "--dns6-port requires --dns-port") == NULL)
		return 19;
	return 0;
}

int main(int argc, char **argv)
{
	alarm(10);
	if (argc == 2 && strcmp(argv[1], "dns-rewrite") == 0)
		return test_dns_rewrite();
	if (argc == 2 && strcmp(argv[1], "seccomp-filter") == 0) {
#ifdef ENABLE_SECCOMP_BPF
		return test_seccomp_filter();
#else
		return 0;
#endif
	}
	if (argc == 2 && strcmp(argv[1], "untraced-vfork") == 0) {
#if defined(SYS_clone3) && defined(CLONE_ARGS_SIZE_VER0)
		return test_untraced_vfork();
#else
		puts("skipping untraced vfork test: no clone3 headers");
		return 0;
#endif
	}
	if (argc == 2 && strcmp(argv[1], "overlap") == 0)
		return test_overlapping_creators();
	if (argc == 2 && strcmp(argv[1], "tracee") == 0) {
		int status;
		pid_t pid = fork();
		if (pid == 0)
			_exit(1);
		return pid > 0 && waitpid(pid, &status, 0) == pid &&
		       WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL ? 0 : 1;
	}

	struct graftcp_config cfg = {.ignore_local = true};
	char *command[] = {argv[0], "tracee"};
	report_stop = argc == 2 && strcmp(argv[1], "stop-first") == 0;
	unqueued = argc == 2 && strcmp(argv[1], "unqueued") == 0;
	if (client_prepare(&cfg, 2, command) != 0)
		return 1;
	if (do_trace(&g_tracer) != 0 || g_tracer.exit_code != 0 || child <= 0) {
		tracer_ctx_destroy(&g_tracer);
		return 1;
	}
	if (find_proc_info(&g_tracer, child)) {
		fprintf(stderr, "late fork event recreated the reaped child's process table entry\n");
		tracer_ctx_destroy(&g_tracer);
		return 1;
	}
	tracer_ctx_destroy(&g_tracer);
	return 0;
}
