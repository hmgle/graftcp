#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <linux/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <unistd.h>

#ifdef __GLIBC__
typedef enum __ptrace_request ptrace_request;
#else
typedef int ptrace_request;
#endif

static pid_t root;
static pid_t missing_tid;
static long worker_nr = -1;

static int matches_operation(long number)
{
	const char *operation = getenv("GRAFTCP_TEST_WORKER_SYSCALL");

	if (operation == NULL)
		return 0;
	if (number == SYS_socket && strcmp(operation, "socket") == 0)
		return 1;
	if (number == SYS_dup && strcmp(operation, "dup") == 0)
		return 1;
	if (number == SYS_fcntl && strcmp(operation, "fcntl") == 0)
		return 1;
	if (number == SYS_sendto && strcmp(operation, "sendto") == 0)
		return 1;
	if (number == SYS_sendmmsg && strcmp(operation, "sendmmsg") == 0)
		return 1;
	return 0;
}

ssize_t process_vm_writev(pid_t pid, const struct iovec *local_iov,
			  unsigned long liovcnt, const struct iovec *remote_iov,
			  unsigned long riovcnt, unsigned long flags)
{
	/* A task that disappeared at the register read must not be written to. */
	if (missing_tid && pid == missing_tid) {
		(void)write(STDERR_FILENO, "unexpected write after ESRCH\n",
			    sizeof("unexpected write after ESRCH\n") - 1);
		errno = ESRCH;
		return -1;
	}
	return syscall(SYS_process_vm_writev, pid, local_iov, liovcnt,
		       remote_iov, riovcnt, flags);
}

long ptrace(ptrace_request request, ...)
{
	va_list args;
	pid_t pid;
	unsigned long addr, data;
	long value, number;

	if (request == PTRACE_TRACEME)
		return syscall(SYS_ptrace, request, 0, 0, 0);

	va_start(args, request);
	pid = va_arg(args, pid_t);
	addr = va_arg(args, unsigned long);
	data = va_arg(args, unsigned long);
	va_end(args);

	/* A task that disappeared at the register read must not be written to. */
	if (request == PTRACE_POKEDATA && missing_tid && pid == missing_tid) {
		(void)write(STDERR_FILENO, "unexpected write after ESRCH\n",
			    sizeof("unexpected write after ESRCH\n") - 1);
		errno = ESRCH;
		return -1;
	}
	if (request == PTRACE_SETOPTIONS)
		root = pid;

#ifdef PTRACE_GET_SYSCALL_INFO
	if (request == PTRACE_GET_SYSCALL_INFO) {
		long res = syscall(SYS_ptrace, request, pid, addr, data);

		if (res >= 0 && root && pid != root && !missing_tid && data != 0) {
			const struct ptrace_syscall_info *si =
				(const struct ptrace_syscall_info *)data;

			if (si->op == PTRACE_SYSCALL_INFO_SECCOMP) {
				worker_nr = (long)si->seccomp.nr;
			} else if (si->op == PTRACE_SYSCALL_INFO_ENTRY) {
				worker_nr = (long)si->entry.nr;
			} else if (si->op == PTRACE_SYSCALL_INFO_EXIT &&
				   matches_operation(worker_nr)) {
				missing_tid = pid;
				(void)write(STDERR_FILENO, "injected ESRCH\n",
					    sizeof("injected ESRCH\n") - 1);
				errno = ESRCH;
				return -1;
			}
		}
		return res;
	}
#endif

#if defined(__x86_64__)
	/* Fallback x86-64 path uses PEEKUSER at rax to read the return value. */
	if (request == PTRACE_PEEKUSER && addr == offsetof(struct user, regs.rax) &&
	    root && pid != root && !missing_tid &&
	    syscall(SYS_ptrace, request, pid, offsetof(struct user, regs.orig_rax), &number) == 0 &&
	    matches_operation(number)) {
		missing_tid = pid;
		(void)write(STDERR_FILENO, "injected ESRCH\n", sizeof("injected ESRCH\n") - 1);
		errno = ESRCH;
		return -1;
	}
#endif

	if (request == PTRACE_PEEKTEXT || request == PTRACE_PEEKDATA ||
	    request == PTRACE_PEEKUSER) {
		if (syscall(SYS_ptrace, request, pid, addr, &value) < 0)
			return -1;
		errno = 0;
		return value;
	}
	return syscall(SYS_ptrace, request, pid, addr, data);
}
