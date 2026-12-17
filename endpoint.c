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
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>

#include "tracer.h"
#include "endpoint.h"

static bool port_matches(uint16_t port, uint16_t expected)
{
	return expected != 0 && ntohs(port) == expected;
}

static bool is_loopback4(uint32_t ip)
{
	return (ntohl(ip) & 0xff000000U) == 0x7f000000U;
}

static bool is_internal_proxy_endpoint4(const struct tracer_ctx *ctx,
					const struct sockaddr_in *sa,
					bool stream)
{
	if (!is_loopback4(sa->sin_addr.s_addr) && sa->sin_addr.s_addr != 0)
		return false;
	if (stream)
		return port_matches(sa->sin_port, ctx->local_port);
	return port_matches(sa->sin_port, ctx->dns_port) ||
	       port_matches(sa->sin_port, ctx->udp_port);
}

static bool is_internal_proxy_endpoint6(const struct tracer_ctx *ctx,
					const struct sockaddr_in6 *sa6,
					bool stream)
{
	const struct in6_addr *addr = &sa6->sin6_addr;
	uint32_t mapped4;

	if (IN6_IS_ADDR_LOOPBACK(addr) || IN6_IS_ADDR_UNSPECIFIED(addr)) {
		if (stream)
			return port_matches(sa6->sin6_port, ctx->local_port);
		return port_matches(sa6->sin6_port, ctx->dns6_port);
	}
	if (IN6_IS_ADDR_V4MAPPED(addr)) {
		memcpy(&mapped4, addr->s6_addr + 12, sizeof(mapped4));
		if (!is_loopback4(mapped4) && mapped4 != 0)
			return false;
		if (stream)
			return port_matches(sa6->sin6_port, ctx->local_port);
		return port_matches(sa6->sin6_port, ctx->dns_port) ||
		       port_matches(sa6->sin6_port, ctx->udp_port);
	}
	return false;
}

static void build_dns_sockaddr6(struct sockaddr_in6 *sa6, uint16_t port)
{
	memset(sa6, 0, sizeof(*sa6));
	sa6->sin6_family = AF_INET6;
	sa6->sin6_port = htons(port);
	sa6->sin6_addr.s6_addr[15] = 1;
}

/* Build the local DNS proxy sockaddr when dest is a UDP/53 query and DNS
 * proxying is enabled. Returns the rewritten sockaddr byte length, or 0 when
 * dest is not rewritten as DNS.
 * Native IPv6 queries route to [::1]:DNS_PROXY_PORT6 when bound; IPv4,
 * IPv4-mapped IPv6, and unbound-IPv6 queries route to 127.0.0.1 /
 * ::ffff:127.0.0.1 on DNS_PROXY_PORT.
 * Invariant (enforced by client_prepare): DNS_PROXY_PORT6 != 0 implies
 * DNS_PROXY_PORT != 0. */
size_t build_dns_rewrite_sockaddr(const struct tracer_ctx *ctx,
				  const struct dest_endpoint *dest,
				  union inet_sockaddr *out)
{
	if (ctx->dns_port == 0 || dest->port != 53)
		return 0;
	if (dest->family == AF_INET) {
		build_loopback_sockaddr4(&out->v4, INADDR_LOOPBACK,
					 ctx->dns_port);
		return sizeof(out->v4);
	}
	if (dest->family != AF_INET6)
		return 0;
	if (ctx->dns6_port != 0 &&
	    !IN6_IS_ADDR_V4MAPPED(&dest->sa.v6.sin6_addr))
		build_dns_sockaddr6(&out->v6, ctx->dns6_port);
	else
		build_loopback_sockaddr6(&out->v6, INADDR_LOOPBACK,
					 ctx->dns_port);
	return sizeof(out->v6);
}

/* Format dest IP only on error paths, avoiding inet_ntop on the hot path. */
const char *format_dest_ip(const struct dest_endpoint *dest,
			   char buf[INET6_ADDRSTRLEN])
{
	if (inet_ntop(dest->family, dest_raw_ip(dest), buf, INET6_ADDRSTRLEN) == NULL)
		return "?";
	return buf;
}

/* dest_is_internal_proxy reports whether dest names one of the embedded
 * loopback proxy listeners we just installed, so we don't recurse into
 * ourselves.
 */
bool dest_is_internal_proxy(const struct tracer_ctx *ctx,
			    const struct dest_endpoint *dest, bool stream)
{
	if (dest->family == AF_INET)
		return is_internal_proxy_endpoint4(ctx, &dest->sa.v4, stream);
	return is_internal_proxy_endpoint6(ctx, &dest->sa.v6, stream);
}

/* Returns the loopback token when dest addresses the embedded generic UDP
 * proxy listener, or 0 otherwise. */
uint32_t dest_internal_udp_token(const struct tracer_ctx *ctx,
				 const struct dest_endpoint *dest)
{
	uint32_t raw;

	if (ctx->udp_port == 0 || dest->port != ctx->udp_port)
		return 0;
	if (dest->family == AF_INET) {
		raw = dest->sa.v4.sin_addr.s_addr;
	} else if (dest->family == AF_INET6 &&
		   IN6_IS_ADDR_V4MAPPED(&dest->sa.v6.sin6_addr)) {
		memcpy(&raw, dest->sa.v6.sin6_addr.s6_addr + 12, sizeof(raw));
	} else {
		return 0;
	}
	return is_loopback4(raw) ? ntohl(raw) : 0;
}

static bool ip4_is_ignore(const struct tracer_ctx *ctx, uint32_t ip)
{
	uint32_t host_ip = ntohl(ip);

	if (ctx->ignore_local &&
	    ((host_ip & 0xff000000U) == 0x7f000000U || host_ip == 0))
		return true;
	if (ctx->blacklist_ip && cidr4_trie_lookup(ctx->blacklist_ip, host_ip))
		return true;
	if (ctx->whitelist_ip && !cidr4_trie_lookup(ctx->whitelist_ip, host_ip))
		return true;
	return false;
}

static bool ip6_is_ignore(const struct tracer_ctx *ctx, const uint8_t *ip)
{
	struct in6_addr addr;

	memcpy(&addr, ip, sizeof(addr));
	if (IN6_IS_ADDR_V4MAPPED(&addr)) {
		uint32_t v4, host_v4;

		memcpy(&v4, ip + 12, sizeof(v4));
		host_v4 = ntohl(v4);
		if (ctx->ignore_local &&
		    ((host_v4 & 0xff000000U) == 0x7f000000U || host_v4 == 0))
			return true;
		if (ctx->blacklist_ip &&
		    (cidr4_trie_lookup(ctx->blacklist_ip, host_v4) ||
		     cidr6_trie_lookup(ctx->blacklist_ip, ip)))
			return true;
		if (ctx->whitelist_ip &&
		    !(cidr4_trie_lookup(ctx->whitelist_ip, host_v4) ||
		      cidr6_trie_lookup(ctx->whitelist_ip, ip)))
			return true;
		return false;
	}
	if (ctx->ignore_local &&
	    (IN6_IS_ADDR_LOOPBACK(&addr) || IN6_IS_ADDR_UNSPECIFIED(&addr)))
		return true;
	if (ctx->blacklist_ip && cidr6_trie_lookup(ctx->blacklist_ip, ip))
		return true;
	if (ctx->whitelist_ip && !cidr6_trie_lookup(ctx->whitelist_ip, ip))
		return true;
	return false;
}

/* dest_is_in_ignore_list reports whether dest's address is on the user-supplied
 * blacklist or outside the user-supplied whitelist.
 */
bool dest_is_in_ignore_list(const struct tracer_ctx *ctx,
			    const struct dest_endpoint *dest)
{
	if (dest->family == AF_INET)
		return ip4_is_ignore(ctx, dest->sa.v4.sin_addr.s_addr);
	return ip6_is_ignore(ctx, dest->sa.v6.sin6_addr.s6_addr);
}

int load_ip_file(const char *path, cidr_trie_t **trie)
{
	FILE *f;
	char *line = NULL;
	size_t len = 0;
	ssize_t read;
	unsigned int line_no = 0;

	f = fopen(path, "r");
	if (f == NULL) {
		perror("fopen");
		return -1;
	}
	if (*trie == NULL) {
		*trie = cidr_trie_new();
		if (*trie == NULL) {
			perror("calloc");
			fclose(f);
			return -1;
		}
	}
	while ((read = getline(&line, &len, f)) != -1) {
		char *entry = line;
		char *comment;
		size_t entry_len;

		line_no++;
		comment = strchr(entry, '#');
		if (comment != NULL)
			*comment = '\0';
		while (*entry != '\0' && isspace((unsigned char)*entry))
			entry++;
		entry_len = strlen(entry);
		while (entry_len > 0 && isspace((unsigned char)entry[entry_len - 1]))
			entry[--entry_len] = '\0';

		/* skip empty/comment lines; let the parser validate the rest */
		if (entry_len == 0)
			continue;
		if (cidr_trie_insert_str(*trie, entry, 1) < 0)
			fprintf(stderr, "%s:%u: invalid CIDR entry: %s\n",
				path, line_no, entry);
	}
	free(line);
	fclose(f);
	return 0;
}
