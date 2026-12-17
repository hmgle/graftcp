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
#ifndef GRAFTCP_ENDPOINT_H
#define GRAFTCP_ENDPOINT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "cidr-trie.h"

struct tracer_ctx;

union inet_sockaddr {
	struct sockaddr_in v4;
	struct sockaddr_in6 v6;
};

/* dest_endpoint holds a tracee's destination sockaddr in raw binary form. */
struct dest_endpoint {
	sa_family_t family;
	union inet_sockaddr sa;
	socklen_t len;
	uint16_t port;
};

static inline void build_loopback_sockaddr4(struct sockaddr_in *sa,
					    uint32_t token, uint16_t port)
{
	memset(sa, 0, sizeof(*sa));
	sa->sin_family = AF_INET;
	sa->sin_port = htons(port);
	sa->sin_addr.s_addr = htonl(token);
}

static inline void build_loopback_sockaddr6(struct sockaddr_in6 *sa6,
					    uint32_t token, uint16_t port)
{
	uint32_t token_network = htonl(token);

	memset(sa6, 0, sizeof(*sa6));
	sa6->sin6_family = AF_INET6;
	sa6->sin6_port = htons(port);
	sa6->sin6_addr.s6_addr[10] = 0xff;
	sa6->sin6_addr.s6_addr[11] = 0xff;
	memcpy(sa6->sin6_addr.s6_addr + 12, &token_network,
	       sizeof(token_network));
}

static inline void build_dns_sockaddr6(struct sockaddr_in6 *sa6, uint16_t port)
{
	memset(sa6, 0, sizeof(*sa6));
	sa6->sin6_family = AF_INET6;
	sa6->sin6_port = htons(port);
	sa6->sin6_addr.s6_addr[15] = 1;
}

static inline const void *dest_raw_ip(const struct dest_endpoint *dest)
{
	if (dest->family == AF_INET)
		return &dest->sa.v4.sin_addr;
	return &dest->sa.v6.sin6_addr;
}

static inline bool parse_dest_endpoint_buf(struct dest_endpoint *out,
					   size_t read_len)
{
	out->family = out->sa.v4.sin_family;
	switch (out->family) {
	case AF_INET:
		out->len = sizeof(out->sa.v4);
		out->port = ntohs(out->sa.v4.sin_port);
		return out->port != 0;
	case AF_INET6:
		if (read_len < sizeof(out->sa.v6))
			return false;
		out->len = sizeof(out->sa.v6);
		out->port = ntohs(out->sa.v6.sin6_port);
		return out->port != 0;
	default:
		return false;
	}
}

static inline void canonical_dest_key(const struct dest_endpoint *dest,
				      sa_family_t *family_out,
				      const void **ip_out, size_t *iplen_out)
{
	if (dest->family == AF_INET6 &&
	    IN6_IS_ADDR_V4MAPPED(&dest->sa.v6.sin6_addr)) {
		*family_out = AF_INET;
		*ip_out = dest->sa.v6.sin6_addr.s6_addr + 12;
		*iplen_out = 4;
		return;
	}
	*family_out = dest->family;
	*ip_out = dest_raw_ip(dest);
	*iplen_out = dest->family == AF_INET ? 4 : 16;
}

static inline bool dest_endpoint_equal(const struct dest_endpoint *a,
				       const struct dest_endpoint *b)
{
	sa_family_t fa, fb;
	const void *ipa, *ipb;
	size_t lena, lenb;

	if (a->port != b->port)
		return false;
	canonical_dest_key(a, &fa, &ipa, &lena);
	canonical_dest_key(b, &fb, &ipb, &lenb);
	return fa == fb && lena == lenb && memcmp(ipa, ipb, lena) == 0;
}

bool is_internal_proxy_endpoint4(const struct tracer_ctx *ctx,
				 const struct sockaddr_in *sa, bool stream);
bool is_internal_proxy_endpoint6(const struct tracer_ctx *ctx,
				 const struct sockaddr_in6 *sa6, bool stream);
size_t build_dns_rewrite_sockaddr(const struct tracer_ctx *ctx,
				  const struct dest_endpoint *dest,
				  union inet_sockaddr *out);
const char *format_dest_ip(const struct dest_endpoint *dest,
			   char buf[INET6_ADDRSTRLEN]);
bool dest_is_internal_proxy(const struct tracer_ctx *ctx,
			    const struct dest_endpoint *dest, bool stream);
uint32_t dest_internal_udp_token(const struct tracer_ctx *ctx,
				 const struct dest_endpoint *dest);
bool dest_is_in_ignore_list(const struct tracer_ctx *ctx,
			    const struct dest_endpoint *dest);
int load_ip_file(const char *path, cidr_trie_t **trie);
bool ip4_is_ignore(const struct tracer_ctx *ctx, uint32_t ip);
bool ip6_is_ignore(const struct tracer_ctx *ctx, const uint8_t *ip);

#endif
