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
#include <stddef.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <netinet/udp.h>
#include <linux/net.h>

#include "tracer.h"
#ifdef ENABLE_SECCOMP_BPF
#include <linux/audit.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#endif

#if defined(__x86_64__) && !defined(__ILP32__)
#define GRAFTCP_COMPAT_ABI TRACEE_ABI_I386
#define GRAFTCP_HAS_SOCKETCALL_BPF 1
#ifdef ENABLE_SECCOMP_BPF
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_X86_64
#define GRAFTCP_COMPAT_AUDIT_ARCH AUDIT_ARCH_I386
#endif
#elif defined(__i386__)
#define GRAFTCP_HAS_SOCKETCALL_BPF 1
#ifdef ENABLE_SECCOMP_BPF
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_I386
#endif
#elif (defined(__aarch64__) || defined(__arm64__)) && !defined(__AARCH64EB__)
#define GRAFTCP_COMPAT_ABI TRACEE_ABI_ARM32
#ifdef ENABLE_SECCOMP_BPF
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_AARCH64
#define GRAFTCP_COMPAT_AUDIT_ARCH AUDIT_ARCH_ARM
#endif
#elif defined(__arm__)
#ifdef ENABLE_SECCOMP_BPF
#if defined(__ARMEB__)
#ifdef AUDIT_ARCH_ARMEB
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_ARMEB
#endif
#else
#define GRAFTCP_AUDIT_ARCH AUDIT_ARCH_ARM
#endif
#endif
#endif

#ifdef ENABLE_SECCOMP_BPF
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
	BPF_LBL_COMPAT_ARCH,
	BPF_LBL_IOCTL,
	BPF_LBL_FCNTL,
	BPF_LBL_UNSHARE,
	BPF_LBL_SETSOCKOPT,
	BPF_LBL_SOCKET,
	BPF_LBL_SENDTO,
	BPF_LBL_SOCKETCALL,
	BPF_LBL_COUNT,
};

enum seccomp_mode_flag {
	SECCOMP_MODE_ALWAYS = 0,
	SECCOMP_MODE_DGRAM  = 1U << 0,
	SECCOMP_MODE_UDP    = 1U << 1,
};

struct syscall_rule_spec {
	uint32_t nr;
	enum tracer_syscall id;
	uint8_t target_label;
	uint8_t mode_flags;
};

#define SYSCALL_RULE(nr_val, id_val, lbl_val, mode_val) \
	{(uint32_t)(nr_val), (id_val), (uint8_t)(lbl_val), (uint8_t)(mode_val)}

static const struct syscall_rule_spec native_syscall_rules[] = {
	SYSCALL_RULE(SYS_close, TRACER_SYS_CLOSE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(SYS_socket, TRACER_SYS_SOCKET, BPF_LBL_SOCKET, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(SYS_connect, TRACER_SYS_CONNECT, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(SYS_clone, TRACER_SYS_CLONE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(SYS_unshare, TRACER_SYS_UNSHARE, BPF_LBL_UNSHARE, SECCOMP_MODE_ALWAYS),
#ifdef SYS_clone3
	SYSCALL_RULE(SYS_clone3, TRACER_SYS_CLONE3, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
#endif
#ifdef SYS_fork
	SYSCALL_RULE(SYS_fork, TRACER_SYS_FORK, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
#endif
#ifdef SYS_vfork
	SYSCALL_RULE(SYS_vfork, TRACER_SYS_VFORK, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
#endif
#ifdef SYS_close_range
	SYSCALL_RULE(SYS_close_range, TRACER_SYS_CLOSE_RANGE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
#endif
	SYSCALL_RULE(SYS_ioctl, TRACER_SYS_IOCTL, BPF_LBL_IOCTL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(SYS_dup, TRACER_SYS_DUP, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
#ifdef SYS_dup2
	SYSCALL_RULE(SYS_dup2, TRACER_SYS_DUP2, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
#endif
	SYSCALL_RULE(SYS_dup3, TRACER_SYS_DUP3, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(SYS_fcntl, TRACER_SYS_FCNTL, BPF_LBL_FCNTL, SECCOMP_MODE_ALWAYS),
#ifdef SYS_fcntl64
	SYSCALL_RULE(SYS_fcntl64, TRACER_SYS_FCNTL, BPF_LBL_FCNTL, SECCOMP_MODE_ALWAYS),
#endif
	SYSCALL_RULE(SYS_sendto, TRACER_SYS_SENDTO, BPF_LBL_SENDTO, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(SYS_sendmsg, TRACER_SYS_SENDMSG, BPF_LBL_TRACE, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(SYS_sendmmsg, TRACER_SYS_SENDMMSG, BPF_LBL_TRACE, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(SYS_setsockopt, TRACER_SYS_SETSOCKOPT, BPF_LBL_SETSOCKOPT, SECCOMP_MODE_UDP),
#ifdef SYS_socketcall
	SYSCALL_RULE(SYS_socketcall, TRACER_SYS_SOCKETCALL, BPF_LBL_SOCKETCALL, SECCOMP_MODE_ALWAYS),
#endif
};

#if defined(__x86_64__) && !defined(__ILP32__)
/* Linux i386 syscall numbers for 32-bit compat tracees on x86_64. */
static const struct syscall_rule_spec compat_syscall_rules[] = {
	SYSCALL_RULE(2, TRACER_SYS_FORK, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(6, TRACER_SYS_CLOSE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(41, TRACER_SYS_DUP, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(54, TRACER_SYS_IOCTL, BPF_LBL_IOCTL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(55, TRACER_SYS_FCNTL, BPF_LBL_FCNTL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(63, TRACER_SYS_DUP2, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(102, TRACER_SYS_SOCKETCALL, BPF_LBL_SOCKETCALL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(120, TRACER_SYS_CLONE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(190, TRACER_SYS_VFORK, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(221, TRACER_SYS_FCNTL, BPF_LBL_FCNTL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(310, TRACER_SYS_UNSHARE, BPF_LBL_UNSHARE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(330, TRACER_SYS_DUP3, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(345, TRACER_SYS_SENDMMSG, BPF_LBL_TRACE, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(359, TRACER_SYS_SOCKET, BPF_LBL_SOCKET, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(362, TRACER_SYS_CONNECT, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(366, TRACER_SYS_SETSOCKOPT, BPF_LBL_SETSOCKOPT, SECCOMP_MODE_UDP),
	SYSCALL_RULE(369, TRACER_SYS_SENDTO, BPF_LBL_SENDTO, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(370, TRACER_SYS_SENDMSG, BPF_LBL_TRACE, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(435, TRACER_SYS_CLONE3, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(436, TRACER_SYS_CLOSE_RANGE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
};
#elif (defined(__aarch64__) || defined(__arm64__)) && !defined(__AARCH64EB__)
/* Linux ARM EABI syscall numbers for 32-bit compat tracees on aarch64. */
static const struct syscall_rule_spec compat_syscall_rules[] = {
	SYSCALL_RULE(2, TRACER_SYS_FORK, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(6, TRACER_SYS_CLOSE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(41, TRACER_SYS_DUP, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(54, TRACER_SYS_IOCTL, BPF_LBL_IOCTL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(55, TRACER_SYS_FCNTL, BPF_LBL_FCNTL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(63, TRACER_SYS_DUP2, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(120, TRACER_SYS_CLONE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(190, TRACER_SYS_VFORK, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(221, TRACER_SYS_FCNTL, BPF_LBL_FCNTL, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(281, TRACER_SYS_SOCKET, BPF_LBL_SOCKET, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(283, TRACER_SYS_CONNECT, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(290, TRACER_SYS_SENDTO, BPF_LBL_SENDTO, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(294, TRACER_SYS_SETSOCKOPT, BPF_LBL_SETSOCKOPT, SECCOMP_MODE_UDP),
	SYSCALL_RULE(296, TRACER_SYS_SENDMSG, BPF_LBL_TRACE, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(337, TRACER_SYS_UNSHARE, BPF_LBL_UNSHARE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(358, TRACER_SYS_DUP3, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(374, TRACER_SYS_SENDMMSG, BPF_LBL_TRACE, SECCOMP_MODE_DGRAM),
	SYSCALL_RULE(435, TRACER_SYS_CLONE3, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
	SYSCALL_RULE(436, TRACER_SYS_CLOSE_RANGE, BPF_LBL_TRACE, SECCOMP_MODE_ALWAYS),
};
#endif
#endif /* ENABLE_SECCOMP_BPF */

static enum tracer_syscall resolve_native_syscall(int nr)
{
	switch (nr) {
	case SYS_close:
		return TRACER_SYS_CLOSE;
	case SYS_socket:
		return TRACER_SYS_SOCKET;
	case SYS_connect:
		return TRACER_SYS_CONNECT;
	case SYS_sendto:
		return TRACER_SYS_SENDTO;
	case SYS_sendmsg:
		return TRACER_SYS_SENDMSG;
	case SYS_sendmmsg:
		return TRACER_SYS_SENDMMSG;
	case SYS_setsockopt:
		return TRACER_SYS_SETSOCKOPT;
	case SYS_clone:
		return TRACER_SYS_CLONE;
	case SYS_unshare:
		return TRACER_SYS_UNSHARE;
#ifdef SYS_clone3
	case SYS_clone3:
		return TRACER_SYS_CLONE3;
#endif
#ifdef SYS_fork
	case SYS_fork:
		return TRACER_SYS_FORK;
#endif
#ifdef SYS_vfork
	case SYS_vfork:
		return TRACER_SYS_VFORK;
#endif
#ifdef SYS_close_range
	case SYS_close_range:
		return TRACER_SYS_CLOSE_RANGE;
#endif
	case SYS_ioctl:
		return TRACER_SYS_IOCTL;
	case SYS_dup:
		return TRACER_SYS_DUP;
#ifdef SYS_dup2
	case SYS_dup2:
		return TRACER_SYS_DUP2;
#endif
	case SYS_dup3:
		return TRACER_SYS_DUP3;
	case SYS_fcntl:
#ifdef SYS_fcntl64
	case SYS_fcntl64:
#endif
		return TRACER_SYS_FCNTL;
#ifdef SYS_socketcall
	case SYS_socketcall:
		return TRACER_SYS_SOCKETCALL;
#endif
	default:
		return TRACER_SYS_NONE;
	}
}

#ifdef GRAFTCP_COMPAT_ABI
static enum tracer_syscall resolve_compat_syscall(int nr)
{
	switch (nr) {
	case 2:
		return TRACER_SYS_FORK;
	case 6:
		return TRACER_SYS_CLOSE;
	case 41:
		return TRACER_SYS_DUP;
	case 54:
		return TRACER_SYS_IOCTL;
	case 55:
	case 221:
		return TRACER_SYS_FCNTL;
	case 63:
		return TRACER_SYS_DUP2;
	case 120:
		return TRACER_SYS_CLONE;
	case 190:
		return TRACER_SYS_VFORK;
	case 435:
		return TRACER_SYS_CLONE3;
	case 436:
		return TRACER_SYS_CLOSE_RANGE;
#if defined(__x86_64__) && !defined(__ILP32__)
	case 102:
		return TRACER_SYS_SOCKETCALL;
	case 310:
		return TRACER_SYS_UNSHARE;
	case 330:
		return TRACER_SYS_DUP3;
	case 345:
		return TRACER_SYS_SENDMMSG;
	case 359:
		return TRACER_SYS_SOCKET;
	case 362:
		return TRACER_SYS_CONNECT;
	case 366:
		return TRACER_SYS_SETSOCKOPT;
	case 369:
		return TRACER_SYS_SENDTO;
	case 370:
		return TRACER_SYS_SENDMSG;
#elif (defined(__aarch64__) || defined(__arm64__)) && !defined(__AARCH64EB__)
	case 281:
		return TRACER_SYS_SOCKET;
	case 283:
		return TRACER_SYS_CONNECT;
	case 290:
		return TRACER_SYS_SENDTO;
	case 294:
		return TRACER_SYS_SETSOCKOPT;
	case 296:
		return TRACER_SYS_SENDMSG;
	case 337:
		return TRACER_SYS_UNSHARE;
	case 358:
		return TRACER_SYS_DUP3;
	case 374:
		return TRACER_SYS_SENDMMSG;
#endif
	default:
		return TRACER_SYS_NONE;
	}
}
#endif

enum tracer_syscall resolve_syscall(enum tracee_abi abi, int nr)
{
	if (abi == TRACEE_ABI_NATIVE)
		return resolve_native_syscall(nr);
#ifdef GRAFTCP_COMPAT_ABI
	if (abi == GRAFTCP_COMPAT_ABI)
		return resolve_compat_syscall(nr);
#endif
	return TRACER_SYS_NONE;
}

#ifdef ENABLE_SECCOMP_BPF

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
	struct sock_filter insns[256];
	uint16_t len;
	int16_t labels[BPF_LBL_COUNT];
	struct bpf_fixup fixups[256];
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

	bpf_emit_bst(b, rules, mid, hi);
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

static unsigned int collect_seccomp_rules(const struct syscall_rule_spec *specs,
					  size_t nspecs, bool trace_dgram,
					  bool trace_udp, bool omit_sendto,
					  struct seccomp_rule *out,
					  size_t out_cap)
{
	unsigned int nrules = 0;

	for (size_t i = 0; i < nspecs; i++) {
		uint8_t mode = specs[i].mode_flags;

		if ((mode & SECCOMP_MODE_DGRAM) && !trace_dgram)
			continue;
		if ((mode & SECCOMP_MODE_UDP) && !trace_udp)
			continue;
		if (omit_sendto && specs[i].id == TRACER_SYS_SENDTO)
			continue;
		if (nrules >= out_cap)
			return 0;
		out[nrules].nr = specs[i].nr;
		out[nrules].target_label = specs[i].target_label;
		nrules++;
	}

	/* Insertion sort by syscall number (async-signal-safe, zero alloc). */
	for (unsigned int i = 1; i < nrules; i++) {
		struct seccomp_rule key = out[i];
		unsigned int j = i;

		while (j > 0 && out[j - 1].nr > key.nr) {
			out[j] = out[j - 1];
			j--;
		}
		out[j] = key;
	}
	return nrules;
}

static unsigned int build_seccomp_filter(struct bpf_builder *b, bool trace_dns,
					 bool trace_udp)
{
	struct seccomp_rule rules[32];
	bool trace_dgram = trace_dns || trace_udp;
	unsigned int nrules = collect_seccomp_rules(
		native_syscall_rules,
		sizeof(native_syscall_rules) / sizeof(native_syscall_rules[0]),
		trace_dgram, trace_udp, trace_dgram,
		rules, sizeof(rules) / sizeof(rules[0]));

	if (nrules == 0)
		return 0;

	bpf_init(b);
#ifdef GRAFTCP_AUDIT_ARCH
	/* Match native ABI (and compat 32-bit ABI when supported); allow any
	 * other architecture safely so numbers never collide. */
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
						 offsetof(struct seccomp_data, arch)));
#ifdef GRAFTCP_COMPAT_AUDIT_ARCH
	bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, GRAFTCP_AUDIT_ARCH,
		   -1, BPF_LBL_COMPAT_ARCH);
#else
	bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, GRAFTCP_AUDIT_ARCH,
		   -1, BPF_LBL_ALLOW);
#endif
#endif
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
						 offsetof(struct seccomp_data, nr)));
	if (trace_dgram) {
		/* Connected send()/sendto(NULL, 0) cannot use the kernel's
		 * always-allow bitmap cache because sendto inspects args[5].
		 * Fast-path it ahead of the BST so TCP/UDP send() pays a single
		 * syscall-number compare before the addrlen check. */
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_sendto,
			   BPF_LBL_SENDTO, -1);
	}
	bpf_emit_bst(b, rules, 0, nrules);

#ifdef GRAFTCP_COMPAT_AUDIT_ARCH
	{
		struct seccomp_rule compat_rules[32];
		unsigned int ncompat = collect_seccomp_rules(
			compat_syscall_rules,
			sizeof(compat_syscall_rules) / sizeof(compat_syscall_rules[0]),
			trace_dgram, trace_udp, false,
			compat_rules, sizeof(compat_rules) / sizeof(compat_rules[0]));

		if (ncompat == 0)
			return 0;
		bpf_bind(b, BPF_LBL_COMPAT_ARCH);
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, GRAFTCP_COMPAT_AUDIT_ARCH,
			   -1, BPF_LBL_ALLOW);
		bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
							 offsetof(struct seccomp_data, nr)));
		bpf_emit_bst(b, compat_rules, 0, ncompat);
	}
#endif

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

	/* sendto(fd, buf, len, flags, dest_addr, addrlen): skip connected or
	 * out-of-range calls that read_dest_endpoint() would reject. */
	if (trace_dgram) {
		bpf_bind(b, BPF_LBL_SENDTO);
		bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
							 SECCOMP_ARG_LO32_OFFSET(5)));
		bpf_jmp_to(b, BPF_JMP | BPF_JGE | BPF_K,
			   (uint32_t)sizeof(struct sockaddr_in), -1,
			   BPF_LBL_ALLOW);
		bpf_jmp_to(b, BPF_JMP | BPF_JGT | BPF_K,
			   (uint32_t)sizeof(struct sockaddr_storage),
			   BPF_LBL_ALLOW, BPF_LBL_TRACE);
	}

#ifdef GRAFTCP_HAS_SOCKETCALL_BPF
	/* socketcall(call, args): only trace multiplexed socket calls we handle. */
	bpf_bind(b, BPF_LBL_SOCKETCALL);
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
						 SECCOMP_ARG_LO32_OFFSET(0)));
	bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_SOCKET, BPF_LBL_TRACE, -1);
	if (!trace_dgram) {
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_CONNECT,
			   BPF_LBL_TRACE, BPF_LBL_ALLOW);
	} else {
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_CONNECT,
			   BPF_LBL_TRACE, -1);
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_SENDTO,
			   BPF_LBL_TRACE, -1);
		bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_SENDMSG,
			   BPF_LBL_TRACE, -1);
		if (trace_udp) {
			bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_SENDMMSG,
				   BPF_LBL_TRACE, -1);
			bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_SETSOCKOPT,
				   BPF_LBL_TRACE, BPF_LBL_ALLOW);
		} else {
			bpf_jmp_to(b, BPF_JMP | BPF_JEQ | BPF_K, SYS_SENDMMSG,
				   BPF_LBL_TRACE, BPF_LBL_ALLOW);
		}
	}
#endif

	bpf_bind(b, BPF_LBL_TRACE);
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE));
	bpf_bind(b, BPF_LBL_ALLOW);
	bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

	if (!bpf_resolve(b))
		return 0;
	return b->len;
}

int install_seccomp(bool trace_dns, bool trace_udp, const char **failed_op)
{
	struct bpf_builder builder;
	unsigned int len = build_seccomp_filter(&builder, trace_dns, trace_udp);

	if (len == 0) {
		if (failed_op != NULL)
			*failed_op = "build_seccomp_filter";
		errno = EINVAL;
		return -1;
	}
	struct sock_fprog prog = {
		.len = (unsigned short)len,
		.filter = builder.insns,
	};
	if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0)
		return 0;
	if (errno == EACCES) {
		/*
		 * https://www.kernel.org/doc/Documentation/prctl/no_new_privs.txt
		 *  Filters installed for the seccomp mode 2 sandbox persist across
		 *  execve and can change the behavior of newly-executed programs.
		 *  Unprivileged users are therefore only allowed to install such filters
		 *  if no_new_privs is set.
		 */
		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
			if (failed_op != NULL)
				*failed_op = "prctl(PR_SET_NO_NEW_PRIVS)";
			return -1;
		}
		if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
			if (failed_op != NULL)
				*failed_op = "prctl(PR_SET_SECCOMP)";
			return -1;
		}
		return 0;
	}
	if (failed_op != NULL)
		*failed_op = "prctl(PR_SET_SECCOMP)";
	return -1;
}
#endif
