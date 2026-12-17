/*
 * White-box unit tests for syscall-policy.c (BPF builder, rule tables, and
 * O(1) syscall resolution).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>

/* Include directly to exercise internal BPF builder and static rule tables. */
#include "syscall-policy.c"

static int test_resolve_basics(void)
{
	if (resolve_syscall(TRACEE_ABI_NATIVE, SYS_socket) != TRACER_SYS_SOCKET ||
	    resolve_syscall(TRACEE_ABI_NATIVE, SYS_connect) != TRACER_SYS_CONNECT ||
	    resolve_syscall(TRACEE_ABI_NATIVE, SYS_close) != TRACER_SYS_CLOSE ||
	    resolve_syscall(TRACEE_ABI_NATIVE, SYS_getpid) != TRACER_SYS_NONE ||
	    resolve_syscall(TRACEE_ABI_UNKNOWN, SYS_connect) != TRACER_SYS_NONE) {
		fprintf(stderr, "resolve_syscall basic mismatch\n");
		return 1;
	}
	return 0;
}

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

int main(void)
{
	if (test_resolve_basics() != 0)
		return 1;
#ifdef ENABLE_SECCOMP_BPF
	if (test_seccomp_filter() != 0)
		return 1;
#endif
	puts("syscall-policy tests passed");
	return 0;
}
