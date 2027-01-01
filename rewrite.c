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
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/uio.h>

#include "tracer.h"
#include "endpoint.h"

#define UDP_RESERVE_TOKEN_MASK 0xffffffffULL
#define UDP_RESERVE_NO_FINISH  (1ULL << 32)
#define UDP_RESERVE_PINNED     (1ULL << 33)

extern uint32_t mgraftcp_register_connect(int family, const void *addr,
					  uint16_t port);
extern uint64_t mgraftcp_reserve_udp(int family, const void *addr,
				     uint16_t port, int may_retain);
extern void mgraftcp_forget_connect(uint32_t token);
extern void mgraftcp_finish_udp_rewrite(uint32_t token, int rewritten);
extern void mgraftcp_start_udp_use(uint32_t token);
extern int mgraftcp_start_exposed_udp_use(uint32_t token);
extern void mgraftcp_finish_udp_use(uint32_t token, int accepted);

/* read_dest_endpoint reads a sockaddr in a single memory operation. */
static bool read_dest_endpoint(struct tracer_ctx *ctx, struct proc_info *pinfp,
			       unsigned long addr, int addrlen,
			       struct dest_endpoint *out)
{
	size_t read_len;

	if (addr == 0 || addrlen < (int)sizeof(out->sa.v4) ||
	    addrlen > (int)sizeof(struct sockaddr_storage))
		return false;
	read_len = addrlen >= (int)sizeof(out->sa.v6) ?
		   sizeof(out->sa.v6) : sizeof(out->sa.v4);
	if (getdata(&ctx->ops, pinfp, addr, &out->sa, read_len) < 0)
		return false;

	return parse_dest_endpoint_buf(out, read_len);
}

/* write_loopback_token rewrites the tracee's destination sockaddr at addr to
 * point at the loopback token.
 */
static bool write_loopback_token(struct tracer_ctx *ctx, struct proc_info *pinfp,
				 unsigned long addr,
				 const struct dest_endpoint *dest,
				 uint32_t token, uint16_t loopback_port)
{
	union inet_sockaddr proxy_sa;

	if (dest->family == AF_INET)
		build_loopback_sockaddr4(&proxy_sa.v4, token, loopback_port);
	else
		build_loopback_sockaddr6(&proxy_sa.v6, token, loopback_port);
	return putdata(&ctx->ops, pinfp, addr, &proxy_sa, (size_t)dest->len) == 0;
}

static void save_pending_sockaddr(struct proc_info *pinfp, unsigned long addr,
				  const void *sockaddr, size_t len,
				  uint32_t udp_token)
{
	if (len > sizeof(pinfp->pending.sockaddr.data))
		return;
	if (len == 0) {
		if (udp_token == 0)
			return;
		addr = 0;
	} else if (addr == 0 || sockaddr == NULL) {
		return;
	}
	pinfp->exit_op = EXIT_SOCKADDR_RESTORE;
	pinfp->pending.sockaddr.addr = addr;
	pinfp->pending.sockaddr.len = len;
	pinfp->pending.sockaddr.udp_token = udp_token;
	if (len > 0)
		memcpy(pinfp->pending.sockaddr.data, sockaddr, len);
}

static unsigned int pinned_udp_slot(sa_family_t family, const void *ip,
				    uint16_t port)
{
	uint32_t h = (uint32_t)family ^ ((uint32_t)port << 16);
	uint32_t w[4];

	if (family == AF_INET6) {
		memcpy(w, ip, sizeof(w));
		h ^= w[0] ^ w[1] ^ w[2] ^ w[3];
	} else {
		memcpy(w, ip, sizeof(w[0]));
		h ^= w[0];
	}
	h ^= h >> 16;
	h *= 0x85ebca6bU;
	h ^= h >> 13;
	return h & (PINNED_UDP_CACHE_SIZE - 1U);
}

static uint32_t lookup_pinned_udp_cache(const struct tracer_ctx *ctx,
					const struct dest_endpoint *dest)
{
	sa_family_t family;
	const void *ip;
	size_t iplen;
	const struct pinned_udp_entry *e;

	canonical_dest_key(dest, &family, &ip, &iplen);
	e = &ctx->pinned_udp_cache[pinned_udp_slot(family, ip, dest->port)];
	if (e->token != 0 && e->family == family &&
	    e->port == dest->port && memcmp(e->ip, ip, iplen) == 0)
		return e->token;
	return 0;
}

static void store_pinned_udp_cache(struct tracer_ctx *ctx,
				   const struct dest_endpoint *dest,
				   uint32_t token)
{
	sa_family_t family;
	const void *ip;
	size_t iplen;
	struct pinned_udp_entry *e;

	canonical_dest_key(dest, &family, &ip, &iplen);
	e = &ctx->pinned_udp_cache[pinned_udp_slot(family, ip, dest->port)];
	e->family = family;
	e->port = dest->port;
	memset(e->ip, 0, sizeof(e->ip));
	memcpy(e->ip, ip, iplen);
	e->token = token;
}

/* Rewrites a UDP destination sockaddr. Returns true and populates saved_out
 * when the caller must restore the original sockaddr and/or settle a retained
 * UDP route token on syscall exit. DNS rewrites are always left in place so
 * concurrent or retrying resolvers keep matching the proxy peer address.
 */
static bool rewrite_udp_sockaddr(struct tracer_ctx *ctx,
				 struct proc_info *pinfp, unsigned long addr,
				 int addrlen, bool may_retain_dest,
				 struct saved_sockaddr *saved_out)
{
	struct dest_endpoint dest;
	union inet_sockaddr dns_sa;
	size_t dns_len;
	uint64_t reserved;
	uint32_t loopback_token;
	bool no_finish;
	bool rewritten;

	if (pinfp == NULL || (ctx->dns_port == 0 && ctx->udp_port == 0) ||
	    addr == 0)
		return false;
	if (!read_dest_endpoint(ctx, pinfp, addr, addrlen, &dest))
		return false;
	if (dest_is_internal_proxy(ctx, &dest, false)) {
		if (!may_retain_dest)
			return false;
		loopback_token = dest_internal_udp_token(ctx, &dest);
		if (loopback_token == 0 ||
		    !mgraftcp_start_exposed_udp_use(loopback_token))
			return false;
		saved_out->addr = 0;
		saved_out->len = 0;
		saved_out->token = loopback_token;
		saved_out->index = 0;
		return true;
	}

	dns_len = build_dns_rewrite_sockaddr(ctx, &dest, &dns_sa);
	if (dns_len != 0) {
		if (putdata(&ctx->ops, pinfp, addr, &dns_sa, dns_len) < 0)
			fprintf(stderr, "graftcp rewrite DNS UDP failed\n");
		return false;
	}

	if (ctx->udp_port == 0 || dest_is_in_ignore_list(ctx, &dest))
		return false;

	loopback_token = lookup_pinned_udp_cache(ctx, &dest);
	if (loopback_token != 0) {
		no_finish = true;
	} else {
		reserved = mgraftcp_reserve_udp(dest.family, dest_raw_ip(&dest),
						dest.port, may_retain_dest);
		loopback_token = (uint32_t)(reserved & UDP_RESERVE_TOKEN_MASK);
		if (loopback_token == 0) {
			char ipbuf[INET6_ADDRSTRLEN];
			fprintf(stderr, "graftcp reserve UDP failed for %s:%d\n",
				format_dest_ip(&dest, ipbuf), dest.port);
			return false;
		}
		if (reserved & UDP_RESERVE_PINNED)
			store_pinned_udp_cache(ctx, &dest, loopback_token);
		no_finish = (reserved & UDP_RESERVE_NO_FINISH) != 0;
	}
	rewritten = write_loopback_token(ctx, pinfp, addr, &dest,
					 loopback_token, ctx->udp_port);
	if (!rewritten) {
		char ipbuf[INET6_ADDRSTRLEN];
		fprintf(stderr, "graftcp rewrite UDP failed for %s:%d\n",
			format_dest_ip(&dest, ipbuf), dest.port);
		if (!no_finish)
			mgraftcp_finish_udp_rewrite(loopback_token, false);
		return false;
	}

	if (no_finish) {
		saved_out->token = 0;
	} else if (may_retain_dest) {
		mgraftcp_start_udp_use(loopback_token);
		saved_out->token = loopback_token;
	} else {
		mgraftcp_finish_udp_rewrite(loopback_token, true);
		saved_out->token = 0;
	}
	saved_out->addr = addr;
	saved_out->len = (size_t)dest.len;
	memcpy(saved_out->data, &dest.sa, saved_out->len);
	saved_out->index = 0;
	return true;
}

static void tcp_connect_pre_handle(struct tracer_ctx *ctx,
				   struct proc_info *pinfp,
				   const struct syscall_entry_info *info)
{
	unsigned long addr = info->args[1];
	int addrlen = (int)info->args[2];
	struct dest_endpoint dest;
	uint32_t loopback_token;

	if (!read_dest_endpoint(ctx, pinfp, addr, addrlen, &dest))
		return;
	if (dest_is_internal_proxy(ctx, &dest, true))
		return;
	if (dest_is_in_ignore_list(ctx, &dest))
		return;

	loopback_token = mgraftcp_register_connect(dest.family, dest_raw_ip(&dest),
						   dest.port);
	if (loopback_token == 0) {
		char ipbuf[INET6_ADDRSTRLEN];
		fprintf(stderr, "graftcp register connect failed for %s:%d\n",
			format_dest_ip(&dest, ipbuf), dest.port);
		return;
	}
	if (!write_loopback_token(ctx, pinfp, addr, &dest, loopback_token,
				  ctx->local_port)) {
		char ipbuf[INET6_ADDRSTRLEN];
		fprintf(stderr, "graftcp rewrite connect failed for %s:%d\n",
			format_dest_ip(&dest, ipbuf), dest.port);
		mgraftcp_forget_connect(loopback_token);
		return;
	}
	save_pending_sockaddr(pinfp, addr, &dest.sa, (size_t)dest.len, 0);
}

void connect_pre_handle(struct tracer_ctx *ctx, struct proc_info *pinfp,
			const struct syscall_entry_info *info)
{
	int socket_fd = (int)info->args[0];
	struct tracked_socket *sock = find_tracked_socket(pinfp, socket_fd);
	int sock_type;
	struct saved_sockaddr saved;

	if (sock == NULL) {
		struct dest_endpoint dest;

		if (ctx->dns_port == 0 && ctx->udp_port == 0)
			return;
		if (!read_dest_endpoint(ctx, pinfp, info->args[1],
					(int)info->args[2], &dest))
			return;
		sock = discover_untracked_udp_socket(pinfp, socket_fd);
	}
	if (sock == NULL)
		return;
	sock_type = sock->type & SOCK_TYPE_MASK;
	if (sock_type == SOCK_STREAM) {
		tcp_connect_pre_handle(ctx, pinfp, info);
		return;
	}
	if (sock_type != SOCK_DGRAM)
		return;

	if (rewrite_udp_sockaddr(ctx, pinfp, info->args[1], (int)info->args[2],
				 true, &saved))
		save_pending_sockaddr(pinfp, saved.addr, saved.data, saved.len,
				      saved.token);
}

static bool udp_send_may_retain_dest(const struct tracked_socket *sock,
				     unsigned long flags)
{
	return (flags & MSG_MORE) != 0 || tracked_socket_may_cork(sock);
}

void sendto_pre_handle(struct tracer_ctx *ctx, struct proc_info *pinfp,
		       const struct syscall_entry_info *info)
{
	int socket_fd = (int)info->args[0];
	struct tracked_socket *sock = find_tracked_socket(pinfp, socket_fd);
	struct saved_sockaddr saved;

	if (info->args[4] == 0)
		return;
	if (sock == NULL) {
		struct dest_endpoint dest;

		if (!read_dest_endpoint(ctx, pinfp, info->args[4],
					(int)info->args[5], &dest))
			return;
		sock = discover_untracked_udp_socket(pinfp, socket_fd);
	}
	if (sock == NULL || (sock->type & SOCK_TYPE_MASK) != SOCK_DGRAM)
		return;
	if (rewrite_udp_sockaddr(ctx, pinfp, info->args[4], (int)info->args[5],
				 udp_send_may_retain_dest(sock, info->args[3]),
				 &saved))
		save_pending_sockaddr(pinfp, saved.addr, saved.data, saved.len,
				      saved.token);
}

struct compat_msghdr {
	uint32_t msg_name;
	int32_t msg_namelen;
	uint32_t msg_iov;
	uint32_t msg_iovlen;
	uint32_t msg_control;
	uint32_t msg_controllen;
	uint32_t msg_flags;
};

struct compat_mmsghdr {
	struct compat_msghdr msg_hdr;
	uint32_t msg_len;
};

struct msg_dest_ref {
	unsigned long addr;
	int len;
};

static bool read_msghdr_dest(struct tracer_ctx *ctx, struct proc_info *pinfp,
			     unsigned long msg_addr, bool compat32,
			     struct msg_dest_ref *out)
{
	if (compat32) {
		struct compat_msghdr cmsg;

		if (getdata(&ctx->ops, pinfp, msg_addr, &cmsg,
			    offsetof(struct compat_msghdr, msg_namelen) +
			    sizeof(cmsg.msg_namelen)) < 0)
			return false;
		out->addr = (unsigned long)cmsg.msg_name;
		out->len = (int)cmsg.msg_namelen;
		return true;
	}
	struct msghdr msg;

	if (getdata(&ctx->ops, pinfp, msg_addr, &msg,
		    offsetof(struct msghdr, msg_namelen) +
		    sizeof(msg.msg_namelen)) < 0)
		return false;
	out->addr = (unsigned long)msg.msg_name;
	out->len = (int)msg.msg_namelen;
	return true;
}

void sendmsg_pre_handle(struct tracer_ctx *ctx, struct proc_info *pinfp,
			const struct syscall_entry_info *info)
{
	int socket_fd = (int)info->args[0];
	unsigned long msg_addr = info->args[1];
	struct tracked_socket *sock = find_tracked_socket(pinfp, socket_fd);
	struct msg_dest_ref ref;
	struct saved_sockaddr saved;

	if (msg_addr == 0)
		return;
	if (sock != NULL && (sock->type & SOCK_TYPE_MASK) != SOCK_DGRAM)
		return;
	if (!read_msghdr_dest(ctx, pinfp, msg_addr, is_compat32_abi(info->abi), &ref))
		return;
	if (ref.addr == 0)
		return;
	if (sock == NULL) {
		struct dest_endpoint dest;

		if (!read_dest_endpoint(ctx, pinfp, ref.addr, ref.len, &dest))
			return;
		sock = discover_untracked_udp_socket(pinfp, socket_fd);
		if (sock == NULL)
			return;
	}
	if (rewrite_udp_sockaddr(ctx, pinfp, ref.addr, ref.len,
				 udp_send_may_retain_dest(sock, info->args[2]),
				 &saved))
		save_pending_sockaddr(pinfp, saved.addr, saved.data, saved.len,
				      saved.token);
}

/* Settle a sendmmsg batch. The kernel may hold the first `keep` messages. */
static void finish_udp_batch(struct tracer_ctx *ctx, struct proc_info *pinfp,
			     unsigned int keep, bool restore)
{
	unsigned int remaining = pinfp->batch_restore_count;

	pinfp->batch_needs_retval = false;
	if (remaining == 0)
		return;
	pinfp->batch_restore_count = 0;

	/* Restore in reverse order so overlapping buffers get their original
	 * bytes. Use a single batched process_vm_writev per 64-entry chunk,
	 * falling back to per-entry putdata if any target is read-only. */
	if (restore) {
		unsigned int pos = remaining;
		bool tracee_gone = false;

		while (pos > 0 && !tracee_gone) {
			unsigned int chunk = pos > 64 ? 64 : pos;
			struct iovec local_iov[64];
			struct iovec remote_iov[64];
			unsigned int niov = 0;
			size_t total = 0;

			for (unsigned int k = 0; k < chunk; k++) {
				struct saved_sockaddr *s =
					&pinfp->batch_restore[pos - 1 - k];
				if (s->len == 0)
					continue;
				local_iov[niov].iov_base = s->data;
				local_iov[niov].iov_len = s->len;
				remote_iov[niov].iov_base = (void *)s->addr;
				remote_iov[niov].iov_len = s->len;
				total += s->len;
				niov++;
			}
			if (niov == 0 ||
			    (niov > 1 &&
			     putdata_iov(&ctx->ops, pinfp, local_iov,
					 remote_iov, niov, total) == 0)) {
				pos -= chunk;
				continue;
			}
			for (unsigned int k = 0; k < niov; k++) {
				if (putdata(&ctx->ops, pinfp,
					    (unsigned long)remote_iov[k].iov_base,
					    local_iov[k].iov_base,
					    local_iov[k].iov_len) < 0) {
					if (errno == ESRCH) {
						tracee_gone = true;
						break;
					}
					fprintf(stderr, "graftcp restore sockaddr failed\n");
				}
			}
			pos -= chunk;
		}
	}

	while (remaining > 0) {
		struct saved_sockaddr *s = &pinfp->batch_restore[--remaining];

		if (s->token != 0)
			mgraftcp_finish_udp_use(s->token, s->index < keep);
	}
}

static void append_batch_restore(struct proc_info *pinfp,
				 const struct saved_sockaddr *saved,
				 unsigned int reserve_hint)
{
	if (pinfp->batch_restore_count >= pinfp->batch_restore_cap) {
		unsigned int new_cap = pinfp->batch_restore_cap ?
				       pinfp->batch_restore_cap * 2 : 16;
		struct saved_sockaddr *buf;

		if (new_cap < reserve_hint)
			new_cap = reserve_hint;
		buf = realloc(pinfp->batch_restore, new_cap * sizeof(*buf));
		if (buf == NULL) {
			perror("realloc");
			exit(1);
		}
		pinfp->batch_restore = buf;
		pinfp->batch_restore_cap = new_cap;
	}
	if (saved->token != 0)
		pinfp->batch_needs_retval = true;
	pinfp->batch_restore[pinfp->batch_restore_count++] = *saved;
}

/* Batch-rewrite a non-overlapping chunk of sendmmsg destinations in 2 syscalls
 * (1 process_vm_readv + 1 process_vm_writev). Returns false to fall back to
 * sequential handling if buffers overlap or any batch VM operation fails. */
static bool try_batch_rewrite_sendmmsg(struct tracer_ctx *ctx,
				       struct proc_info *pinfp,
				       const struct msg_dest_ref *refs,
				       unsigned int n,
				       unsigned int base_index,
				       unsigned int total_count,
				       bool may_retain)
{
	unsigned long addrs[64];
	size_t read_lens[64];
	unsigned int msg_indices[64];
	struct iovec read_local[64], read_remote[64];
	struct dest_endpoint dests[64];
	size_t read_total = 0;
	unsigned int ncand = 0;

	if (n <= 1 || (ctx->dns_port == 0 && ctx->udp_port == 0))
		return false;

	for (unsigned int k = 0; k < n; k++) {
		unsigned long a = refs[k].addr;
		int alen = refs[k].len;
		size_t rlen;
		bool dup = false;

		if (a == 0 || alen < (int)sizeof(struct sockaddr_in) ||
		    alen > (int)sizeof(struct sockaddr_storage))
			continue;
		rlen = alen >= (int)sizeof(struct sockaddr_in6) ?
		       sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
		if (a > ULONG_MAX - rlen)
			return false;
		/* Deduplicate identical destination buffers (keeping the first
		 * message index for retention settlement); bail to sequential
		 * on any partial overlap or differing read length. */
		for (unsigned int p = 0; p < ncand; p++) {
			if (a == addrs[p] && rlen == read_lens[p]) {
				dup = true;
				break;
			}
			if (a < addrs[p] + read_lens[p] &&
			    addrs[p] < a + rlen)
				return false;
		}
		if (dup)
			continue;
		addrs[ncand] = a;
		read_lens[ncand] = rlen;
		msg_indices[ncand] = base_index + k;
		read_local[ncand].iov_base = &dests[ncand].sa;
		read_local[ncand].iov_len = rlen;
		read_remote[ncand].iov_base = (void *)a;
		read_remote[ncand].iov_len = rlen;
		read_total += rlen;
		ncand++;
	}
	if (ncand == 0)
		return true;
	if (ncand == 1) {
		if (getdata(&ctx->ops, pinfp, addrs[0], &dests[0].sa, read_lens[0]) < 0)
			return false;
	} else if (getdata_iov(&ctx->ops, pinfp, read_local, read_remote, ncand,
			       read_total) < 0) {
		return false;
	}

	union inet_sockaddr rewritten_sa[64];
	struct iovec write_local[64], write_remote[64];
	struct saved_sockaddr pending_saved[64];
	uint32_t finish_tokens[64];
	bool finish_retained[64];
	bool is_dns[64];
	unsigned int nwrite = 0;
	size_t write_total = 0;

	bool have_last = false;
	struct dest_endpoint last_dest;
	uint32_t last_token = 0;
	bool last_no_finish = false;
	uint32_t last_exposed_token = 0;

	for (unsigned int c = 0; c < ncand; c++) {
		struct dest_endpoint *dest = &dests[c];
		size_t dns_len;

		if (!parse_dest_endpoint_buf(dest, read_lens[c]))
			continue;
		if (dest_is_internal_proxy(ctx, dest, false)) {
			if (may_retain) {
				uint32_t tok = dest_internal_udp_token(ctx, dest);
				if (tok != 0 && tok != last_exposed_token) {
					last_exposed_token = tok;
					if (mgraftcp_start_exposed_udp_use(tok)) {
						struct saved_sockaddr tok_only = {
							.token = tok,
							.index = msg_indices[c],
						};
						append_batch_restore(pinfp, &tok_only, total_count);
					}
				}
			}
			continue;
		}

		dns_len = build_dns_rewrite_sockaddr(ctx, dest, &rewritten_sa[nwrite]);
		if (dns_len != 0) {
			write_local[nwrite].iov_base = &rewritten_sa[nwrite];
			write_local[nwrite].iov_len = dns_len;
			write_remote[nwrite].iov_base = (void *)addrs[c];
			write_remote[nwrite].iov_len = dns_len;
			write_total += dns_len;
			is_dns[nwrite] = true;
			finish_tokens[nwrite] = 0;
			finish_retained[nwrite] = false;
			nwrite++;
			continue;
		}
		if (ctx->udp_port == 0 || dest_is_in_ignore_list(ctx, dest))
			continue;

		uint32_t token = 0;
		bool no_finish = false;

		if (!may_retain && have_last && last_no_finish &&
		    dest_endpoint_equal(dest, &last_dest)) {
			token = last_token;
			no_finish = true;
		} else if ((token = lookup_pinned_udp_cache(ctx, dest)) != 0) {
			no_finish = true;
		} else {
			uint64_t reserved = mgraftcp_reserve_udp(
				dest->family, dest_raw_ip(dest), dest->port,
				may_retain);
			token = (uint32_t)(reserved & UDP_RESERVE_TOKEN_MASK);
			if (token == 0) {
				char ipbuf[INET6_ADDRSTRLEN];
				fprintf(stderr, "graftcp reserve UDP failed for %s:%d\n",
					format_dest_ip(dest, ipbuf), dest->port);
				continue;
			}
			if (reserved & UDP_RESERVE_PINNED)
				store_pinned_udp_cache(ctx, dest, token);
			no_finish = (reserved & UDP_RESERVE_NO_FINISH) != 0;
			if (!may_retain && no_finish) {
				last_dest = *dest;
				last_token = token;
				last_no_finish = true;
				have_last = true;
			}
		}

		if (dest->family == AF_INET)
			build_loopback_sockaddr4(&rewritten_sa[nwrite].v4, token,
						 ctx->udp_port);
		else
			build_loopback_sockaddr6(&rewritten_sa[nwrite].v6, token,
						 ctx->udp_port);
		write_local[nwrite].iov_base = &rewritten_sa[nwrite];
		write_local[nwrite].iov_len = (size_t)dest->len;
		write_remote[nwrite].iov_base = (void *)addrs[c];
		write_remote[nwrite].iov_len = (size_t)dest->len;
		write_total += (size_t)dest->len;
		is_dns[nwrite] = false;
		finish_tokens[nwrite] = no_finish ? 0 : token;
		finish_retained[nwrite] = !no_finish && may_retain;
		pending_saved[nwrite].addr = addrs[c];
		pending_saved[nwrite].len = (size_t)dest->len;
		memcpy(pending_saved[nwrite].data, &dest->sa, (size_t)dest->len);
		pending_saved[nwrite].token = finish_retained[nwrite] ? token : 0;
		pending_saved[nwrite].index = msg_indices[c];
		nwrite++;
	}

	if (nwrite == 0)
		return true;

	if (nwrite > 1 &&
	    putdata_iov(&ctx->ops, pinfp, write_local, write_remote, nwrite, write_total) == 0) {
		for (unsigned int w = 0; w < nwrite; w++) {
			if (finish_tokens[w] != 0) {
				if (finish_retained[w])
					mgraftcp_start_udp_use(finish_tokens[w]);
				else
					mgraftcp_finish_udp_rewrite(finish_tokens[w], true);
			}
			if (!is_dns[w])
				append_batch_restore(pinfp, &pending_saved[w], total_count);
		}
		return true;
	}

	/* Fallback per-entry putdata handles .rodata (FOLL_FORCE) or partial
	 * write errors cleanly without re-reading already-rewritten buffers. */
	bool tracee_gone = false;
	for (unsigned int w = 0; w < nwrite; w++) {
		bool ok = !tracee_gone &&
			  putdata(&ctx->ops, pinfp,
				  (unsigned long)write_remote[w].iov_base,
				  write_local[w].iov_base,
				  write_local[w].iov_len) == 0;
		if (!ok) {
			if (!tracee_gone) {
				if (errno == ESRCH) {
					tracee_gone = true;
				} else if (is_dns[w]) {
					fprintf(stderr, "graftcp rewrite DNS UDP failed\n");
				} else {
					fprintf(stderr, "graftcp rewrite UDP failed\n");
				}
			}
			if (finish_tokens[w] != 0)
				mgraftcp_finish_udp_rewrite(finish_tokens[w], false);
			continue;
		}
		if (finish_tokens[w] != 0) {
			if (finish_retained[w])
				mgraftcp_start_udp_use(finish_tokens[w]);
			else
				mgraftcp_finish_udp_rewrite(finish_tokens[w], true);
		}
		if (!is_dns[w])
			append_batch_restore(pinfp, &pending_saved[w], total_count);
	}
	return true;
}

void sendmmsg_pre_handle(struct tracer_ctx *ctx, struct proc_info *pinfp,
			 const struct syscall_entry_info *info)
{
	int fd = (int)info->args[0];
	unsigned long base_addr = info->args[1];
	/* Like the kernel, use the low 32 bits of vlen and cap it at UIO_MAXIOV. */
	unsigned int count = (unsigned int)info->args[2];
	bool compat32 = is_compat32_abi(info->abi);
	size_t stride = compat32 ? sizeof(struct compat_mmsghdr) : sizeof(struct mmsghdr);
	unsigned long addr_limit = compat32 ? (unsigned long)UINT32_MAX : ULONG_MAX;
	struct tracked_socket *sock;
	union {
		struct mmsghdr native[64];
		struct compat_mmsghdr compat[64];
	} chunk_msgs;
	struct msg_dest_ref refs[64];
	bool may_retain;

	assert(pinfp->batch_restore_count == 0);
	if (count > UIO_MAXIOV)
		count = UIO_MAXIOV;
	if (count == 0 || base_addr == 0)
		return;
	sock = find_tracked_socket(pinfp, fd);
	if (sock == NULL) {
		struct msg_dest_ref ref;
		struct dest_endpoint dest;

		if (!read_msghdr_dest(ctx, pinfp, base_addr, compat32, &ref) ||
		    ref.addr == 0 ||
		    !read_dest_endpoint(ctx, pinfp, ref.addr, ref.len, &dest))
			return;
		sock = discover_untracked_udp_socket(pinfp, fd);
	}
	if (sock == NULL || (sock->type & SOCK_TYPE_MASK) != SOCK_DGRAM)
		return;
	may_retain = udp_send_may_retain_dest(sock, info->args[3]);
	pinfp->batch_needs_retval = false;

	unsigned int i = 0;
	unsigned long addr = base_addr;
	while (i < count && addr <= addr_limit - stride) {
		unsigned int chunk = count - i;
		unsigned long max_fit = (addr_limit - addr) / stride;

		if (chunk > 64)
			chunk = 64;
		if (max_fit < chunk)
			chunk = max_fit == 0 ? 1U : (unsigned int)max_fit;

		ssize_t got = -1;
		unsigned int bulk_have = 0;
		bool hit_fault = false;

		if (chunk > 1) {
			size_t want_bytes = (size_t)chunk * stride;

			got = getdata_partial(&ctx->ops, pinfp, addr, &chunk_msgs, want_bytes);
			if (got >= 0) {
				bulk_have = (unsigned int)((size_t)got / stride);
				hit_fault = (size_t)got < want_bytes;
			}
		}

		if (got >= 0) {
			for (unsigned int k = 0; k < bulk_have; k++) {
				if (compat32) {
					refs[k].addr = (unsigned long)chunk_msgs.compat[k].msg_hdr.msg_name;
					refs[k].len = (int)chunk_msgs.compat[k].msg_hdr.msg_namelen;
				} else {
					refs[k].addr = (unsigned long)chunk_msgs.native[k].msg_hdr.msg_name;
					refs[k].len = (int)chunk_msgs.native[k].msg_hdr.msg_namelen;
				}
			}
			if (try_batch_rewrite_sendmmsg(ctx, pinfp, refs, bulk_have,
						       i, count, may_retain)) {
				i += bulk_have;
				addr += (unsigned long)bulk_have * stride;
			} else {
				for (unsigned int k = 0; k < bulk_have;
				     k++, i++, addr += stride) {
					struct saved_sockaddr saved;

					if (refs[k].addr == 0)
						continue;
					if (!rewrite_udp_sockaddr(ctx, pinfp,
								  refs[k].addr,
								  refs[k].len,
								  may_retain, &saved))
						continue;
					saved.index = i;
					append_batch_restore(pinfp, &saved, count);
				}
			}
			if (hit_fault) {
				/* One trailing entry may still have its msg_name/msg_namelen mapped. */
				struct msg_dest_ref tail;
				struct saved_sockaddr saved;

				if (i < count && addr <= addr_limit - stride &&
				    read_msghdr_dest(ctx, pinfp, addr, compat32, &tail) &&
				    tail.addr != 0 &&
				    rewrite_udp_sockaddr(ctx, pinfp, tail.addr, tail.len,
							 may_retain, &saved)) {
					saved.index = i;
					append_batch_restore(pinfp, &saved, count);
				}
				break;
			}
		} else {
			/* Single message or fallback without process_vm_readv. */
			for (unsigned int k = 0; k < chunk && addr <= addr_limit - stride;
			     k++, i++, addr += stride) {
				struct msg_dest_ref ref;
				struct saved_sockaddr saved;

				if (!read_msghdr_dest(ctx, pinfp, addr, compat32, &ref))
					goto done;
				if (ref.addr == 0)
					continue;
				if (!rewrite_udp_sockaddr(ctx, pinfp, ref.addr, ref.len,
							  may_retain, &saved))
					continue;
				saved.index = i;
				append_batch_restore(pinfp, &saved, count);
			}
		}
	}
done:
	if (pinfp->batch_restore_count > 0)
		pinfp->exit_op = EXIT_UDP_BATCH;
}

static void finish_pending_udp_use(struct proc_info *pinfp, bool accepted)
{
	if (pinfp->exit_op == EXIT_SOCKADDR_RESTORE &&
	    pinfp->pending.sockaddr.udp_token != 0) {
		mgraftcp_finish_udp_use(pinfp->pending.sockaddr.udp_token,
					accepted);
		pinfp->pending.sockaddr.udp_token = 0;
	}
}

void rewrite_handle_exit(struct tracer_ctx *ctx, struct proc_info *pinfp)
{
	long child_ret;

	switch (pinfp->exit_op) {
	case EXIT_SOCKADDR_RESTORE: {
		bool restore = pinfp->pending.sockaddr.len > 0;

		if (pinfp->pending.sockaddr.udp_token != 0) {
			int ret_err;

			child_ret = get_retval(&ctx->ops, pinfp->pid, pinfp->abi);
			ret_err = errno;
			/* An unreadable result may have installed the destination. */
			finish_pending_udp_use(pinfp, child_ret >= 0 || ret_err != 0);
			if (ret_err == ESRCH)
				restore = false;
		}
		if (restore &&
		    putdata(&ctx->ops, pinfp, pinfp->pending.sockaddr.addr,
			    pinfp->pending.sockaddr.data,
			    pinfp->pending.sockaddr.len) < 0 &&
		    errno != ESRCH)
			fprintf(stderr, "graftcp restore sockaddr failed\n");
		break;
	}
	case EXIT_UDP_BATCH:
		if (!pinfp->batch_needs_retval) {
			finish_udp_batch(ctx, pinfp, UINT_MAX, true);
			break;
		}
		child_ret = get_retval(&ctx->ops, pinfp->pid, pinfp->abi);
		if (errno != 0) {
			/* An unreadable result may have sent the whole batch.
			 * Skip restore only if the tracee is gone (ESRCH). */
			finish_udp_batch(ctx, pinfp, UINT_MAX, errno != ESRCH);
			break;
		}
		/* The kernel queues a message before it stores msg_len, and does
		 * not count the message if that store faults. So the message
		 * after the last one counted may be queued too, as may the
		 * first one when the call fails with EFAULT. */
		finish_udp_batch(ctx, pinfp,
				 child_ret > 0 ? (unsigned int)child_ret + 1U :
				 (unsigned int)(child_ret == -EFAULT), true);
		break;
	default:
		break;
	}
}

void rewrite_abandon_pending(struct tracer_ctx *ctx, struct proc_info *pinfp)
{
	/* A surviving socket alias may still use an in-flight destination. */
	finish_pending_udp_use(pinfp, true);
	finish_udp_batch(ctx, pinfp, UINT_MAX, false);
}
