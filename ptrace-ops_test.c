/*
 * Unit tests for ptrace-ops.c across both modern (PTRACE_GET_SYSCALL_INFO,
 * process_vm_readv/writev) and fallback (PTRACE_GETREGS/GETREGSET,
 * PTRACE_PEEKDATA/POKEDATA) paths.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

/* Include directly so we can exercise both modern and fallback paths. */
#include "ptrace-ops.c"

static int failures;

#define CHECK(cond, ...)							\
	do {									\
		if (!(cond)) {							\
			fprintf(stderr, "%s:%d: ", __FILE__, __LINE__);		\
			fprintf(stderr, __VA_ARGS__);				\
			fputc('\n', stderr);					\
			failures++;						\
		}								\
	} while (0)

static void wait_stop(pid_t pid, int *status)
{
	if (waitpid(pid, status, 0) != pid || !WIFSTOPPED(*status)) {
		fprintf(stderr, "unexpected waitpid status for %d\n", pid);
		exit(2);
	}
}

static void run_syscall_and_mem_tests(int use_syscall_info, int use_vm_rw)
{
	long page = sysconf(_SC_PAGESIZE);
	char *rw_map = mmap(NULL, (size_t)(2 * page), PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	char *ro_map = mmap(NULL, (size_t)page, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (rw_map == MAP_FAILED || ro_map == MAP_FAILED ||
	    munmap(rw_map + page, (size_t)page) < 0) {
		perror("mmap");
		exit(2);
	}

	/* Fill boundary and read-only buffers before fork so addresses match. */
	unsigned char pattern[28];
	for (size_t i = 0; i < sizeof(pattern); i++)
		pattern[i] = (unsigned char)(0x30 + i);
	char *page_end_28 = rw_map + page - sizeof(pattern);
	char *page_end_2 = rw_map + page - 2;
	memcpy(page_end_28, pattern, sizeof(pattern));
	memcpy(ro_map, pattern, sizeof(pattern));
	if (mprotect(ro_map, (size_t)page, PROT_READ) < 0) {
		perror("mprotect");
		exit(2);
	}

	pid_t child = fork();
	if (child < 0) {
		perror("fork");
		exit(2);
	}
	if (child == 0) {
		if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0 ||
		    kill(getpid(), SIGSTOP) < 0)
			_exit(2);
		/* Use sendto on a guaranteed-invalid fd to carry 6 args safely
		 * across all architectures (nr == -1 overwrites x0 on arm64). */
		long r = syscall(SYS_sendto, (long)0x11111, (long)0x22222,
				 (long)0x33333, (long)0x44444, (long)0x55555,
				 (long)0x66666);
		int ok = (r == -1 && errno == EBADF);
		/* Verify parent's writes to page_end_28 and ro_map took effect. */
		if (ok && memcmp(page_end_28, "ABCDEFGHIJKLMNOPQRSTUVWXYZ01", 28) != 0)
			ok = 0;
		if (ok && memcmp(ro_map, "rodata-cow-write", 16) != 0)
			ok = 0;
		_exit(ok ? 0 : 1);
	}

	struct ptrace_ops_state ops = {0};
	struct proc_info task = {.pid = child};

#ifdef PTRACE_GET_SYSCALL_INFO
	ops.syscall_info_support = use_syscall_info ? 0 : -1;
#else
	(void)use_syscall_info;
#endif
	ops.process_vm_enosys = !use_vm_rw;

	int status;
	wait_stop(child, &status);
	CHECK(ptrace(PTRACE_SETOPTIONS, child, 0,
		     PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL) == 0,
	      "PTRACE_SETOPTIONS failed");

	/* Advance to our sentinel syscall entry (SYS_sendto). */
	struct syscall_entry_info info;
	for (;;) {
		CHECK(ptrace(PTRACE_SYSCALL, child, 0, 0) == 0, "PTRACE_SYSCALL entry");
		wait_stop(child, &status);
		if (WSTOPSIG(status) != (SIGTRAP | 0x80))
			continue;
		CHECK(get_syscall_entry_info(&ops, child, &info) == 0,
		      "get_syscall_entry_info failed (si=%d)", use_syscall_info);
		if (info.nr == SYS_sendto)
			break;
		/* Skip syscall exit of unrelated syscalls (e.g. libc wrappers). */
		CHECK(ptrace(PTRACE_SYSCALL, child, 0, 0) == 0, "PTRACE_SYSCALL skip exit");
		wait_stop(child, &status);
	}

	CHECK(info.abi == TRACEE_ABI_NATIVE, "abi = %d, want native", (int)info.abi);
	CHECK(info.nr == SYS_sendto, "nr = %d, want %d", info.nr, SYS_sendto);
	CHECK(info.args[0] == 0x11111, "arg0 = %#lx", info.args[0]);
	CHECK(info.args[1] == 0x22222, "arg1 = %#lx", info.args[1]);
	CHECK(info.args[2] == 0x33333, "arg2 = %#lx", info.args[2]);
	CHECK(info.args[3] == 0x44444, "arg3 = %#lx", info.args[3]);
	CHECK(info.args[4] == 0x55555, "arg4 = %#lx", info.args[4]);
	CHECK(info.args[5] == 0x66666, "arg5 = %#lx", info.args[5]);

	/* Read 28 bytes right at the end of a mapped page next to unmapped guard. */
	unsigned char got[28] = {0};
	CHECK(getdata(&ops, &task, (unsigned long)page_end_28, got, sizeof(got)) == 0 &&
	      memcmp(got, pattern, sizeof(pattern)) == 0,
	      "getdata page_end_28 failed (vm=%d)", use_vm_rw);

	/* Read 2 bytes at page end. */
	unsigned char got2[2] = {0};
	CHECK(getdata(&ops, &task, (unsigned long)page_end_2, got2, 2) == 0 &&
	      memcmp(got2, pattern + 26, 2) == 0,
	      "getdata page_end_2 failed (vm=%d)", use_vm_rw);

	/* Reading across the unmapped page boundary must fail without disabling process_vm. */
	unsigned char cross[8];
	CHECK(getdata(&ops, &task, (unsigned long)page_end_2, cross, sizeof(cross)) < 0,
	      "getdata across guard page unexpectedly succeeded (vm=%d)", use_vm_rw);
	CHECK((task.flags & FLAG_VM_RW_EPERM) == 0,
	      "getdata EFAULT must not set FLAG_VM_RW_EPERM");

	/* Partial read across guard page returns only the mapped 2 bytes
	 * when the kernel supports process_vm_readv. */
	if (use_vm_rw && !ops.process_vm_enosys) {
		ssize_t partial = getdata_partial(&ops, &task, (unsigned long)page_end_2,
						  cross, sizeof(cross));
		CHECK(partial == 2 && memcmp(cross, pattern + 26, 2) == 0,
		      "getdata_partial = %zd (errno=%d), want 2", partial, errno);
	}

	/* Write 28 bytes right at page end. */
	CHECK(putdata(&ops, &task, (unsigned long)page_end_28,
		      "ABCDEFGHIJKLMNOPQRSTUVWXYZ01", 28) == 0,
	      "putdata page_end_28 failed (vm=%d)", use_vm_rw);

	/* Write to PROT_READ private page: must succeed via PTRACE_POKEDATA fallback
	 * without permanently disabling process_vm on this task or globally. */
	CHECK(putdata(&ops, &task, (unsigned long)ro_map, "rodata-cow-write", 16) == 0,
	      "putdata ro_map failed (vm=%d)", use_vm_rw);
	CHECK((task.flags & FLAG_VM_RW_EPERM) == 0,
	      "putdata EFAULT must not set FLAG_VM_RW_EPERM");

	/* NULL / zero-address guards must set EINVAL instead of leaving stale errno. */
	errno = 0;
	CHECK(getdata(&ops, &task, 0, got, 4) < 0 && errno == EINVAL,
	      "getdata(addr=0) errno = %d, want EINVAL", errno);
	errno = 0;
	CHECK(putdata(&ops, &task, 0, got, 4) < 0 && errno == EINVAL,
	      "putdata(addr=0) errno = %d, want EINVAL", errno);

	/* Multi-iovec batch write to rw_map. */
	if (use_vm_rw && !ops.process_vm_enosys) {
		char a[4] = "ABCD", b[4] = "EFGH";
		char check_a[4] = {0}, check_b[4] = {0};
		struct iovec local_iov[2] = {{a, 4}, {b, 4}};
		struct iovec remote_iov[2] = {{rw_map, 4}, {rw_map + 64, 4}};
		struct iovec short_remote[2] = {{rw_map, 4}, {ro_map, 4}};

		CHECK(putdata_iov(&ops, &task, local_iov, remote_iov, 2, 8) == 0,
		      "putdata_iov failed (errno=%d)", errno);
		CHECK(getdata(&ops, &task, (unsigned long)rw_map, check_a, 4) == 0 &&
		      memcmp(check_a, a, 4) == 0, "putdata_iov verify a");
		CHECK(getdata(&ops, &task, (unsigned long)(rw_map + 64), check_b, 4) == 0 &&
		      memcmp(check_b, b, 4) == 0, "putdata_iov verify b");

		/* Short write (second iov read-only) must set errno = EFAULT. */
		errno = 0;
		CHECK(putdata_iov(&ops, &task, local_iov, short_remote, 2, 8) < 0 &&
		      errno == EFAULT,
		      "putdata_iov short write errno = %d, want EFAULT", errno);
		CHECK((task.flags & FLAG_VM_RW_EPERM) == 0 && !ops.process_vm_enosys,
		      "putdata_iov EFAULT must not disable process_vm");
	}

	/* Advance to syscall exit and check -EBADF return value. */
	CHECK(ptrace(PTRACE_SYSCALL, child, 0, 0) == 0, "PTRACE_SYSCALL exit");
	wait_stop(child, &status);
	errno = 0;
	long ret = get_retval(&ops, child, info.abi);
	CHECK(errno == 0 && ret == -EBADF,
	      "get_retval = %ld (errno %d), want %d (si=%d)",
	      ret, errno, -EBADF, use_syscall_info);

	CHECK(ptrace(PTRACE_CONT, child, 0, 0) == 0, "PTRACE_CONT");
	CHECK(waitpid(child, &status, 0) == child &&
	      WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "child exited abnormally: status=%#x", status);

	munmap(rw_map, (size_t)page);
	munmap(ro_map, (size_t)page);
}

static void test_per_tid_eperm_isolation(void)
{
	long page = sysconf(_SC_PAGESIZE);
	char *buf = mmap(NULL, (size_t)page, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (buf == MAP_FAILED) {
		perror("mmap");
		exit(2);
	}
	memcpy(buf, "initial-payload!", 16);

	pid_t child_a = fork();
	if (child_a < 0) {
		perror("fork");
		exit(2);
	}
	if (child_a == 0) {
		if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0 ||
		    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0 ||
		    kill(getpid(), SIGSTOP) < 0)
			_exit(2);
		_exit(0);
	}

	pid_t child_b = fork();
	if (child_b < 0) {
		perror("fork");
		exit(2);
	}
	if (child_b == 0) {
		if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0 ||
		    kill(getpid(), SIGSTOP) < 0)
			_exit(2);
		_exit(memcmp(buf, "vm-fast-sibling!", 16) == 0 ? 0 : 1);
	}

	struct ptrace_ops_state ops = {0};
	struct proc_info task_a = {.pid = child_a};
	struct proc_info task_b = {.pid = child_b};
	int status;
	char got[16] = {0};

	wait_stop(child_a, &status);
	wait_stop(child_b, &status);
	CHECK(ptrace(PTRACE_SETOPTIONS, child_a, 0, PTRACE_O_EXITKILL) == 0,
	      "SETOPTIONS child_a");
	CHECK(ptrace(PTRACE_SETOPTIONS, child_b, 0, PTRACE_O_EXITKILL) == 0,
	      "SETOPTIONS child_b");

	/* Probe non-dumpable child A: process_vm_readv returns EPERM (when
	 * non-root and process_vm is supported), which must stay scoped to A. */
	(void)getdata(&ops, &task_a, (unsigned long)buf, got, 16);

	if (geteuid() != 0 && !ops.process_vm_enosys) {
		CHECK((task_a.flags & FLAG_VM_RW_EPERM) != 0,
		      "expected FLAG_VM_RW_EPERM on non-dumpable child_a");
		CHECK(!ops.process_vm_enosys,
		      "per-TID EPERM must not set global process_vm_enosys");
		errno = 0;
		CHECK(getdata_partial(&ops, &task_a, (unsigned long)buf, got, 16) < 0 &&
		      errno == EPERM,
		      "getdata_partial on EPERM task_a errno=%d, want EPERM", errno);
		CHECK(getdata_partial(&ops, &task_b, (unsigned long)buf, got, 16) == 16 &&
		      memcmp(got, "initial-payload!", 16) == 0,
		      "sibling child_b lost process_vm_readv after child_a EPERM");
		CHECK((task_b.flags & FLAG_VM_RW_EPERM) == 0,
		      "sibling child_b unexpectedly marked EPERM");

		/* Verify per-TID EPERM fallback to ptrace R/W and recovery after clear. */
		task_b.flags |= FLAG_VM_RW_EPERM;
		errno = 0;
		CHECK(getdata_partial(&ops, &task_b, (unsigned long)buf, got, 16) < 0 &&
		      errno == EPERM,
		      "getdata_partial with FLAG_VM_RW_EPERM want EPERM");
		CHECK(getdata(&ops, &task_b, (unsigned long)buf, got, 16) == 0 &&
		      memcmp(got, "initial-payload!", 16) == 0,
		      "getdata ptrace fallback under FLAG_VM_RW_EPERM failed");
		CHECK(putdata(&ops, &task_b, (unsigned long)buf, "ptrace-fallback!", 16) == 0,
		      "putdata ptrace fallback under FLAG_VM_RW_EPERM failed");
		task_b.flags &= ~FLAG_VM_RW_EPERM;
		CHECK(getdata_partial(&ops, &task_b, (unsigned long)buf, got, 16) == 16 &&
		      memcmp(got, "ptrace-fallback!", 16) == 0,
		      "process_vm_readv did not resume after clearing FLAG_VM_RW_EPERM");
	}

	CHECK(putdata(&ops, &task_b, (unsigned long)buf, "vm-fast-sibling!", 16) == 0,
	      "putdata on sibling child_b failed");

	CHECK(ptrace(PTRACE_CONT, child_a, 0, 0) == 0, "PTRACE_CONT child_a");
	CHECK(ptrace(PTRACE_CONT, child_b, 0, 0) == 0, "PTRACE_CONT child_b");
	CHECK(waitpid(child_a, &status, 0) == child_a &&
	      WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "child_a exited abnormally: status=%#x", status);
	CHECK(waitpid(child_b, &status, 0) == child_b &&
	      WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "child_b exited abnormally: status=%#x", status);

	munmap(buf, (size_t)page);
}

int main(void)
{
	alarm(10);
	run_syscall_and_mem_tests(1, 1);
	run_syscall_and_mem_tests(0, 0);
	run_syscall_and_mem_tests(1, 0);
	run_syscall_and_mem_tests(0, 1);
	test_per_tid_eperm_isolation();

	if (failures != 0) {
		fprintf(stderr, "%d ptrace-ops test(s) failed\n", failures);
		return 1;
	}
	puts("ptrace-ops tests passed");
	return 0;
}
