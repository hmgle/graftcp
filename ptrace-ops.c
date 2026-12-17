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
#define _GNU_SOURCE
#include "graftcp.h"
#include <sys/uio.h>
#include <linux/audit.h>
#include <linux/ptrace.h>

#ifndef offsetof
#define offsetof(a, b) __builtin_offsetof(a, b)
#endif

#if defined(__arm64__) || defined(__aarch64__)
struct arm_pt_regs {
	uint32_t uregs[18];
};
#define ARM_ORIG_r0 uregs[17]
#define ARM_r7      uregs[7]
#define ARM_r5      uregs[5]
#define ARM_r4      uregs[4]
#define ARM_r3      uregs[3]
#define ARM_r2      uregs[2]
#define ARM_r1      uregs[1]
#define ARM_r0      uregs[0]
#endif

#ifdef PTRACE_GET_SYSCALL_INFO
static bool is_unsupported_ptrace_errno(int err)
{
	return err == EIO || err == EINVAL || err == EOPNOTSUPP || err == ENOSYS;
}

static enum tracee_abi abi_from_audit_arch(uint32_t arch, int nr)
{
#if defined(__x86_64__) && !defined(__ILP32__)
	if (arch == AUDIT_ARCH_X86_64) {
		if (((uint32_t)nr & 0x40000000U) != 0)
			return TRACEE_ABI_UNKNOWN;
		return TRACEE_ABI_NATIVE;
	}
	if (arch == AUDIT_ARCH_I386)
		return TRACEE_ABI_I386;
	return TRACEE_ABI_UNKNOWN;
#elif defined(__i386__)
	(void)nr;
	return arch == AUDIT_ARCH_I386 ? TRACEE_ABI_NATIVE : TRACEE_ABI_UNKNOWN;
#elif (defined(__aarch64__) || defined(__arm64__)) && !defined(__AARCH64EB__)
	(void)nr;
	if (arch == AUDIT_ARCH_AARCH64)
		return TRACEE_ABI_NATIVE;
	if (arch == AUDIT_ARCH_ARM)
		return TRACEE_ABI_ARM32;
	return TRACEE_ABI_UNKNOWN;
#elif defined(__arm__)
	(void)nr;
#if defined(__ARMEB__)
#ifdef AUDIT_ARCH_ARMEB
	return arch == AUDIT_ARCH_ARMEB ? TRACEE_ABI_NATIVE : TRACEE_ABI_UNKNOWN;
#else
	(void)arch;
	return TRACEE_ABI_NATIVE;
#endif
#else
	return arch == AUDIT_ARCH_ARM ? TRACEE_ABI_NATIVE : TRACEE_ABI_UNKNOWN;
#endif
#else
	(void)arch;
	(void)nr;
	return TRACEE_ABI_NATIVE;
#endif
}
#endif

static bool is_compat32_tracee_abi(enum tracee_abi abi)
{
	return abi == TRACEE_ABI_I386 || abi == TRACEE_ABI_ARM32;
}

static int get_syscall_entry_info_regs(pid_t pid,
				       struct syscall_entry_info *info)
{
#if defined(__x86_64__)
	struct user_regs_struct regs;

	errno = 0;
	if (ptrace(PTRACE_GETREGS, pid, 0, &regs) < 0)
		return -1;
	if (regs.cs == 0x23) {
		info->abi = TRACEE_ABI_I386;
		info->nr = (int)(int32_t)regs.orig_rax;
		info->args[0] = (unsigned long)(uint32_t)regs.rbx;
		info->args[1] = (unsigned long)(uint32_t)regs.rcx;
		info->args[2] = (unsigned long)(uint32_t)regs.rdx;
		info->args[3] = (unsigned long)(uint32_t)regs.rsi;
		info->args[4] = (unsigned long)(uint32_t)regs.rdi;
		info->args[5] = (unsigned long)(uint32_t)regs.rbp;
		return 0;
	}
	info->nr = (int)regs.orig_rax;
	info->abi = (((uint32_t)regs.orig_rax & 0x40000000U) != 0) ?
		    TRACEE_ABI_UNKNOWN : TRACEE_ABI_NATIVE;
	info->args[0] = regs.rdi;
	info->args[1] = regs.rsi;
	info->args[2] = regs.rdx;
	info->args[3] = regs.r10;
	info->args[4] = regs.r8;
	info->args[5] = regs.r9;
	return 0;
#elif defined(__i386__)
	struct user_regs_struct regs;

	errno = 0;
	if (ptrace(PTRACE_GETREGS, pid, 0, &regs) < 0)
		return -1;
	info->abi = TRACEE_ABI_NATIVE;
	info->nr = (int)regs.orig_eax;
	info->args[0] = (unsigned long)regs.ebx;
	info->args[1] = (unsigned long)regs.ecx;
	info->args[2] = (unsigned long)regs.edx;
	info->args[3] = (unsigned long)regs.esi;
	info->args[4] = (unsigned long)regs.edi;
	info->args[5] = (unsigned long)regs.ebp;
	return 0;
#elif defined(__arm__)
	struct pt_regs regs;

	errno = 0;
	if (ptrace(PTRACE_GETREGS, pid, 0, &regs) < 0)
		return -1;
	info->abi = TRACEE_ABI_NATIVE;
	info->nr = (int)regs.ARM_r7;
	info->args[0] = (unsigned long)regs.ARM_ORIG_r0;
	info->args[1] = (unsigned long)regs.ARM_r1;
	info->args[2] = (unsigned long)regs.ARM_r2;
	info->args[3] = (unsigned long)regs.ARM_r3;
	info->args[4] = (unsigned long)regs.ARM_r4;
	info->args[5] = (unsigned long)regs.ARM_r5;
	return 0;
#elif defined(__arm64__) || defined(__aarch64__)
	union {
		struct user_pt_regs aarch64_r;
		struct arm_pt_regs arm_r;
	} regs;
	struct iovec iov = {
		.iov_base = &regs,
		.iov_len = sizeof(regs.aarch64_r),
	};

	errno = 0;
	if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov) < 0)
		return -1;
	switch (iov.iov_len) {
	case sizeof(regs.aarch64_r):
		info->abi = TRACEE_ABI_NATIVE;
		info->nr = (int)regs.aarch64_r.regs[8];
		for (int i = 0; i < 6; i++)
			info->args[i] = (unsigned long)regs.aarch64_r.regs[i];
		return 0;
	case sizeof(regs.arm_r):
		info->abi = TRACEE_ABI_ARM32;
		info->nr = (int)(int32_t)regs.arm_r.ARM_r7;
		info->args[0] = (unsigned long)(uint32_t)regs.arm_r.ARM_ORIG_r0;
		info->args[1] = (unsigned long)(uint32_t)regs.arm_r.ARM_r1;
		info->args[2] = (unsigned long)(uint32_t)regs.arm_r.ARM_r2;
		info->args[3] = (unsigned long)(uint32_t)regs.arm_r.ARM_r3;
		info->args[4] = (unsigned long)(uint32_t)regs.arm_r.ARM_r4;
		info->args[5] = (unsigned long)(uint32_t)regs.arm_r.ARM_r5;
		return 0;
	default:
		errno = EIO;
		return -1;
	}
#else
#error "unsupported architecture"
#endif
}

int get_syscall_entry_info(struct ptrace_ops_state *ops, pid_t pid,
			   struct syscall_entry_info *info)
{
	if (ops == NULL || info == NULL) {
		errno = EINVAL;
		return -1;
	}
#ifdef PTRACE_GET_SYSCALL_INFO
	if (ops->syscall_info_support >= 0) {
		struct ptrace_syscall_info si;

		errno = 0;
		if (ptrace(PTRACE_GET_SYSCALL_INFO, pid,
			   (void *)sizeof(si), &si) >= 0) {
			if (ops->syscall_info_support == 0)
				ops->syscall_info_support = 1;
			if (si.op == PTRACE_SYSCALL_INFO_SECCOMP) {
				info->nr = (int)si.seccomp.nr;
				info->abi = abi_from_audit_arch(si.arch, info->nr);
				if (!is_compat32_tracee_abi(info->abi)) {
					for (int i = 0; i < 6; i++)
						info->args[i] = (unsigned long)si.seccomp.args[i];
				} else {
					for (int i = 0; i < 6; i++)
						info->args[i] = (unsigned long)(uint32_t)si.seccomp.args[i];
				}
				return 0;
			}
			if (si.op == PTRACE_SYSCALL_INFO_ENTRY) {
				info->nr = (int)si.entry.nr;
				info->abi = abi_from_audit_arch(si.arch, info->nr);
				if (!is_compat32_tracee_abi(info->abi)) {
					for (int i = 0; i < 6; i++)
						info->args[i] = (unsigned long)si.entry.args[i];
				} else {
					for (int i = 0; i < 6; i++)
						info->args[i] = (unsigned long)(uint32_t)si.entry.args[i];
				}
				return 0;
			}
		} else if (errno == ESRCH) {
			return -1;
		} else if (is_unsupported_ptrace_errno(errno)) {
			ops->syscall_info_support = -1;
		}
	}
#endif
	return get_syscall_entry_info_regs(pid, info);
}

static long get_retval_regs(pid_t pid, enum tracee_abi abi)
{
#if defined(__x86_64__)
	errno = 0;
	long val = ptrace(PTRACE_PEEKUSER, pid,
			  (void *)offsetof(struct user, regs.rax), NULL);
	if (errno != 0)
		return -1;
	if (abi == TRACEE_ABI_I386)
		return (long)(int32_t)val;
	return val;
#elif defined(__i386__)
	struct user_regs_struct regs;
	(void)abi;

	errno = 0;
	if (ptrace(PTRACE_GETREGS, pid, 0, &regs) < 0)
		return -1;
	return (long)regs.eax;
#elif defined(__arm__)
	struct pt_regs regs;
	(void)abi;

	errno = 0;
	if (ptrace(PTRACE_GETREGS, pid, 0, &regs) < 0)
		return -1;
	return (long)regs.ARM_r0;
#elif defined(__arm64__) || defined(__aarch64__)
	union {
		struct user_pt_regs aarch64_r;
		struct arm_pt_regs arm_r;
	} regs;
	struct iovec iov = {
		.iov_base = &regs,
		.iov_len = sizeof(regs.aarch64_r),
	};
	(void)abi;

	errno = 0;
	if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov) < 0)
		return -1;
	switch (iov.iov_len) {
	case sizeof(regs.aarch64_r):
		return (long)regs.aarch64_r.regs[0];
	case sizeof(regs.arm_r):
		return (long)(int32_t)regs.arm_r.ARM_r0;
	default:
		errno = EIO;
		return -1;
	}
#else
#error "unsupported architecture"
#endif
}

long get_retval(struct ptrace_ops_state *ops, pid_t pid, enum tracee_abi abi)
{
	if (ops == NULL) {
		errno = EINVAL;
		return -1;
	}
#ifdef PTRACE_GET_SYSCALL_INFO
	if (ops->syscall_info_support >= 0) {
		struct ptrace_syscall_info si;

		errno = 0;
		if (ptrace(PTRACE_GET_SYSCALL_INFO, pid,
			   (void *)sizeof(si), &si) >= 0) {
			if (ops->syscall_info_support == 0)
				ops->syscall_info_support = 1;
			if (si.op == PTRACE_SYSCALL_INFO_EXIT) {
				long rval = (long)si.exit.rval;

				if (is_compat32_tracee_abi(abi))
					rval = (long)(int32_t)rval;
				return rval;
			}
		} else if (errno == ESRCH) {
			return -1;
		} else if (is_unsupported_ptrace_errno(errno)) {
			ops->syscall_info_support = -1;
		}
	}
#endif
	return get_retval_regs(pid, abi);
}

/* Position the last partial chunk inside a ptrace word. For a buffer at
 * least one word long, end the word at the buffer's last byte. For a
 * shorter buffer, use its containing word when possible. A short buffer
 * spanning two aligned words already requires both pages to be accessible
 * if the word boundary happens to be a page boundary. */
static size_t tail_word_offset(unsigned long addr, size_t len)
{
	if (len >= sizeof(long))
		return sizeof(long) - len % sizeof(long);
	size_t offset = addr % sizeof(long);
	return offset + len <= sizeof(long) ? offset : 0;
}

static int getdata_ptrace(pid_t child, unsigned long addr, void *dst, size_t len)
{
	char *laddr = dst;
	size_t i = 0;
	size_t words = len / sizeof(long);
	size_t rem = len % sizeof(long);
	union {
		long val;
		char chars[sizeof(long)];
	} data;

	while (i < words) {
		errno = 0;
		data.val = ptrace(PTRACE_PEEKDATA, child,
				  (void *)(addr + i * sizeof(long)), NULL);
		if (errno != 0)
			return -1;
		memcpy(laddr, data.chars, sizeof(long));
		++i;
		laddr += sizeof(long);
	}
	if (rem != 0) {
		size_t offset = tail_word_offset(addr, len);

		errno = 0;
		data.val = ptrace(PTRACE_PEEKDATA, child,
				  (void *)(addr + i * sizeof(long) - offset), NULL);
		if (errno != 0)
			return -1;
		memcpy(laddr, data.chars + offset, rem);
	}
	return 0;
}

static int putdata_ptrace(pid_t child, unsigned long addr, const void *src,
			  size_t len)
{
	const char *laddr = src;
	size_t i = 0;
	size_t words = len / sizeof(long);
	size_t rem = len % sizeof(long);
	union {
		long val;
		char chars[sizeof(long)];
	} data;

	while (i < words) {
		memcpy(data.chars, laddr, sizeof(long));
		errno = 0;
		if (ptrace(PTRACE_POKEDATA, child,
			   (void *)(addr + i * sizeof(long)),
			   (void *)data.val) < 0)
			return -1;
		++i;
		laddr += sizeof(long);
	}
	if (rem != 0) {
		size_t offset = tail_word_offset(addr, len);
		unsigned long word_addr = addr + i * sizeof(long) - offset;

		if (len >= sizeof(long)) {
			memcpy(data.chars, laddr - offset, sizeof(long));
		} else {
			errno = 0;
			data.val = ptrace(PTRACE_PEEKDATA, child,
					  (void *)word_addr, NULL);
			if (errno != 0)
				return -1;
			memcpy(data.chars + offset, laddr, rem);
		}
		if (ptrace(PTRACE_POKEDATA, child, (void *)word_addr,
			   (void *)data.val) < 0)
			return -1;
	}
	return 0;
}

static void record_process_vm_errno(struct ptrace_ops_state *ops,
				    struct proc_info *pinfp, int err)
{
	if (err == ENOSYS)
		ops->process_vm_enosys = true;
	else if (err == EPERM)
		pinfp->flags |= FLAG_VM_RW_EPERM;
}

int getdata(struct ptrace_ops_state *ops, struct proc_info *pinfp,
	    unsigned long addr, void *dst, size_t len)
{
	if (ops == NULL || pinfp == NULL || addr == 0 || dst == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (len == 0)
		return 0;

	if (!ops->process_vm_enosys && !(pinfp->flags & FLAG_VM_RW_EPERM)) {
		struct iovec local_iov = {.iov_base = dst, .iov_len = len};
		struct iovec remote_iov = {.iov_base = (void *)addr, .iov_len = len};
		ssize_t n = process_vm_readv(pinfp->pid, &local_iov, 1,
					     &remote_iov, 1, 0);

		if (n == (ssize_t)len)
			return 0;
		if (n >= 0) {
			errno = EFAULT;
			return -1;
		}
		if (errno == ESRCH || errno == EFAULT)
			return -1;
		record_process_vm_errno(ops, pinfp, errno);
	}
	return getdata_ptrace(pinfp->pid, addr, dst, len);
}

ssize_t getdata_partial(struct ptrace_ops_state *ops, struct proc_info *pinfp,
			unsigned long addr, void *dst, size_t len)
{
	if (ops == NULL || pinfp == NULL || addr == 0 || dst == NULL || len == 0) {
		errno = EINVAL;
		return -1;
	}
	if (ops->process_vm_enosys) {
		errno = ENOSYS;
		return -1;
	}
	if (pinfp->flags & FLAG_VM_RW_EPERM) {
		errno = EPERM;
		return -1;
	}
	struct iovec local_iov = {.iov_base = dst, .iov_len = len};
	struct iovec remote_iov = {.iov_base = (void *)addr, .iov_len = len};
	ssize_t n = process_vm_readv(pinfp->pid, &local_iov, 1, &remote_iov, 1, 0);

	if (n < 0)
		record_process_vm_errno(ops, pinfp, errno);
	return n;
}

int getdata_iov(struct ptrace_ops_state *ops, struct proc_info *pinfp,
		const struct iovec *local_iov,
		const struct iovec *remote_iov, size_t iovcnt, size_t total_len)
{
	if (ops == NULL || pinfp == NULL ||
	    local_iov == NULL || remote_iov == NULL ||
	    iovcnt == 0 || total_len == 0) {
		errno = EINVAL;
		return -1;
	}
	if (ops->process_vm_enosys) {
		errno = ENOSYS;
		return -1;
	}
	if (pinfp->flags & FLAG_VM_RW_EPERM) {
		errno = EPERM;
		return -1;
	}
	ssize_t n = process_vm_readv(pinfp->pid, local_iov, (unsigned long)iovcnt,
				     remote_iov, (unsigned long)iovcnt, 0);
	if (n == (ssize_t)total_len)
		return 0;
	if (n >= 0) {
		errno = EFAULT;
		return -1;
	}
	record_process_vm_errno(ops, pinfp, errno);
	return -1;
}

int putdata(struct ptrace_ops_state *ops, struct proc_info *pinfp,
	    unsigned long addr, const void *src, size_t len)
{
	if (ops == NULL || pinfp == NULL || addr == 0 || src == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (len == 0)
		return 0;

	if (!ops->process_vm_enosys && !(pinfp->flags & FLAG_VM_RW_EPERM)) {
		struct iovec local_iov = {.iov_base = (void *)src, .iov_len = len};
		struct iovec remote_iov = {.iov_base = (void *)addr, .iov_len = len};
		ssize_t n = process_vm_writev(pinfp->pid, &local_iov, 1,
					      &remote_iov, 1, 0);

		if (n == (ssize_t)len)
			return 0;
		if (n < 0) {
			if (errno == ESRCH)
				return -1;
			record_process_vm_errno(ops, pinfp, errno);
		}
		/* Fall back to PTRACE_POKEDATA on EFAULT/short write so
		 * read-only (.rodata) private pages still work via FOLL_FORCE. */
	}
	return putdata_ptrace(pinfp->pid, addr, src, len);
}

int putdata_iov(struct ptrace_ops_state *ops, struct proc_info *pinfp,
		const struct iovec *local_iov,
		const struct iovec *remote_iov, size_t iovcnt, size_t total_len)
{
	if (ops == NULL || pinfp == NULL ||
	    local_iov == NULL || remote_iov == NULL ||
	    iovcnt == 0 || total_len == 0) {
		errno = EINVAL;
		return -1;
	}
	if (ops->process_vm_enosys) {
		errno = ENOSYS;
		return -1;
	}
	if (pinfp->flags & FLAG_VM_RW_EPERM) {
		errno = EPERM;
		return -1;
	}
	ssize_t n = process_vm_writev(pinfp->pid, local_iov, (unsigned long)iovcnt,
				      remote_iov, (unsigned long)iovcnt, 0);
	if (n == (ssize_t)total_len)
		return 0;
	if (n >= 0) {
		errno = EFAULT;
		return -1;
	}
	record_process_vm_errno(ops, pinfp, errno);
	return -1;
}
