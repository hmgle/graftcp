/*
 * Unit tests for endpoint.c (sockaddr parsing, DNS rewrite construction,
 * internal proxy detection, IP filtering, and CIDR file loading).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>

#include "tracer.h"
#include "endpoint.h"

static struct dest_endpoint make_dest4(struct in_addr addr, uint16_t port)
{
	struct dest_endpoint ep = {0};

	ep.family = AF_INET;
	ep.len = sizeof(ep.sa.v4);
	ep.port = port;
	ep.sa.v4.sin_family = AF_INET;
	ep.sa.v4.sin_port = htons(port);
	ep.sa.v4.sin_addr = addr;
	return ep;
}

static struct dest_endpoint make_dest6(struct in6_addr addr, uint16_t port)
{
	struct dest_endpoint ep = {0};

	ep.family = AF_INET6;
	ep.len = sizeof(ep.sa.v6);
	ep.port = port;
	ep.sa.v6.sin6_family = AF_INET6;
	ep.sa.v6.sin6_port = htons(port);
	ep.sa.v6.sin6_addr = addr;
	return ep;
}

static int test_endpoint_and_dns(void)
{
	struct tracer_ctx ctx = {.ignore_local = true, .root_pid = -1, .startup_fd = -1};
	struct in_addr v4_dns_addr;
	struct in6_addr v6_dns_addr;
	struct in6_addr mapped_dns_addr;
	struct dest_endpoint v4_dns;
	struct dest_endpoint v4_other;
	struct dest_endpoint v6_dns;
	struct dest_endpoint mapped_dns;
	struct dest_endpoint unix_ep = {.family = AF_UNIX, .len = sizeof(struct sockaddr_in), .port = 53};
	struct dest_endpoint ep6;
	union inet_sockaddr out;
	struct in6_addr expected_mapped = {{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1}}};

	if (inet_pton(AF_INET, "8.8.8.8", &v4_dns_addr) != 1)
		return 1;
	if (inet_pton(AF_INET6, "2001:4860:4860::8888", &v6_dns_addr) != 1)
		return 2;
	if (inet_pton(AF_INET6, "::ffff:8.8.8.8", &mapped_dns_addr) != 1)
		return 3;
	v4_dns = make_dest4(v4_dns_addr, 53);
	v4_other = make_dest4(v4_dns_addr, 443);
	v6_dns = make_dest6(v6_dns_addr, 53);
	mapped_dns = make_dest6(mapped_dns_addr, 53);

	/* IPv4 and IPv4-mapped IPv6 to the same address/port compare equal. */
	if (!dest_endpoint_equal(&v4_dns, &mapped_dns) ||
	    dest_endpoint_equal(&v4_dns, &v4_other) ||
	    dest_endpoint_equal(&v4_dns, &v6_dns))
		return 4;

	/* Disabled IPv4 DNS never rewrites, even if dns6_port is non-zero. */
	ctx.dns_port = 0;
	ctx.dns6_port = 5355;
	ctx.udp_port = 0;
	if (build_dns_rewrite_sockaddr(&ctx, &v4_dns, &out) != 0 ||
	    build_dns_rewrite_sockaddr(&ctx, &v6_dns, &out) != 0 ||
	    build_dns_rewrite_sockaddr(&ctx, &mapped_dns, &out) != 0)
		return 5;

	/* IPv4 DNS only: IPv6 and v4-mapped DNS both fall back to ::ffff:127.0.0.1:5353. */
	ctx.dns_port = 5353;
	ctx.dns6_port = 0;
	if (build_dns_rewrite_sockaddr(&ctx, &v4_other, &out) != 0 ||
	    build_dns_rewrite_sockaddr(&ctx, &unix_ep, &out) != 0)
		return 6;
	if (build_dns_rewrite_sockaddr(&ctx, &v4_dns, &out) != sizeof(out.v4) ||
	    out.v4.sin_family != AF_INET ||
	    out.v4.sin_port != htons(5353) ||
	    out.v4.sin_addr.s_addr != htonl(INADDR_LOOPBACK))
		return 7;
	if (build_dns_rewrite_sockaddr(&ctx, &v6_dns, &out) != sizeof(out.v6) ||
	    out.v6.sin6_family != AF_INET6 ||
	    out.v6.sin6_port != htons(5353) ||
	    memcmp(&out.v6.sin6_addr, &expected_mapped, sizeof(expected_mapped)) != 0)
		return 8;
	if (build_dns_rewrite_sockaddr(&ctx, &mapped_dns, &out) != sizeof(out.v6) ||
	    out.v6.sin6_family != AF_INET6 ||
	    out.v6.sin6_port != htons(5353) ||
	    memcmp(&out.v6.sin6_addr, &expected_mapped, sizeof(expected_mapped)) != 0)
		return 9;

	ep6 = make_dest6(in6addr_loopback, 5353);
	if (dest_is_internal_proxy(&ctx, &ep6, false))
		return 10;
	ep6 = make_dest6(expected_mapped, 5353);
	if (!dest_is_internal_proxy(&ctx, &ep6, false))
		return 11;

	/* Both IPv4 and IPv6 DNS bound: native IPv6 uses [::1]:5355, mapped stays on 5353. */
	ctx.dns6_port = 5355;
	if (build_dns_rewrite_sockaddr(&ctx, &v6_dns, &out) != sizeof(out.v6) ||
	    out.v6.sin6_family != AF_INET6 ||
	    out.v6.sin6_port != htons(5355) ||
	    !IN6_IS_ADDR_LOOPBACK(&out.v6.sin6_addr))
		return 12;
	if (build_dns_rewrite_sockaddr(&ctx, &mapped_dns, &out) != sizeof(out.v6) ||
	    out.v6.sin6_family != AF_INET6 ||
	    out.v6.sin6_port != htons(5353) ||
	    memcmp(&out.v6.sin6_addr, &expected_mapped, sizeof(expected_mapped)) != 0)
		return 13;

	ep6 = make_dest6(in6addr_loopback, 5355);
	if (!dest_is_internal_proxy(&ctx, &ep6, false))
		return 14;
	ep6 = make_dest6(in6addr_loopback, 5353);
	if (dest_is_internal_proxy(&ctx, &ep6, false))
		return 15;
	ep6 = make_dest6(expected_mapped, 5355);
	if (dest_is_internal_proxy(&ctx, &ep6, false))
		return 16;

	/* dest_internal_udp_token extracts loopback tokens only for udp_port. */
	ctx.udp_port = 45678;
	{
		struct dest_endpoint udp4 = {.family = AF_INET, .len = sizeof(struct sockaddr_in), .port = 45678};
		struct dest_endpoint udp6_mapped = {.family = AF_INET6, .len = sizeof(struct sockaddr_in6), .port = 45678};
		struct dest_endpoint udp6_loop = make_dest6(in6addr_loopback, 45678);
		struct dest_endpoint non_loop = make_dest4(v4_dns_addr, 45678);

		build_loopback_sockaddr4(&udp4.sa.v4, 0x7f00002aU, 45678);
		build_loopback_sockaddr6(&udp6_mapped.sa.v6, 0x7f00002bU, 45678);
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
		struct in_addr any4_addr = {.s_addr = htonl(INADDR_ANY)};
		struct dest_endpoint any4 = make_dest4(any4_addr, 2233);
		struct dest_endpoint any6 = make_dest6(in6addr_any, 2233);
		struct in6_addr mapped_any = {{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0}}};
		struct in6_addr mapped_10 = {{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1}}};
		struct in_addr v4_10;
		struct dest_endpoint mapped_10_ep = make_dest6(mapped_10, 443);
		struct dest_endpoint v4_10_ep;
		struct dest_endpoint port0 = {.sa.v4 = {.sin_family = AF_INET, .sin_port = 0}};
		struct dest_endpoint port0_v6 = {.sa.v6 = {.sin6_family = AF_INET6, .sin6_port = 0}};

		ctx.local_port = 2233;
		ctx.dns6_port = 5355;
		if (!dest_is_internal_proxy(&ctx, &any4, true) ||
		    !dest_is_internal_proxy(&ctx, &any6, true))
			return 23;
		any6 = make_dest6(in6addr_any, 5355);
		if (!dest_is_internal_proxy(&ctx, &any6, false))
			return 24;
		any6 = make_dest6(mapped_any, 2233);
		if (!dest_is_internal_proxy(&ctx, &any6, true))
			return 25;
		if (parse_dest_endpoint_buf(&port0, sizeof(port0.sa.v4)) ||
		    parse_dest_endpoint_buf(&port0_v6, sizeof(port0_v6.sa.v6)))
			return 26;

		any6 = make_dest6(in6addr_any, 443);
		ctx.ignore_local = true;
		if (!dest_is_in_ignore_list(&ctx, &any6))
			return 27;
		ctx.ignore_local = false;
		if (dest_is_in_ignore_list(&ctx, &any6))
			return 28;

		/* ::ffff:10.0.0.0/104 in blacklist_ip matches ::ffff:10.0.0.1
		 * without falsely matching pure IPv4 10.0.0.1. */
		ctx.blacklist_ip = cidr_trie_new();
		if (ctx.blacklist_ip == NULL ||
		    cidr_trie_insert_str(ctx.blacklist_ip, "::ffff:10.0.0.0/104", 1) < 0 ||
		    inet_pton(AF_INET, "10.0.0.1", &v4_10) != 1)
			return 29;
		v4_10_ep = make_dest4(v4_10, 443);
		if (!dest_is_in_ignore_list(&ctx, &mapped_10_ep) ||
		    dest_is_in_ignore_list(&ctx, &v4_10_ep))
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
		struct dest_endpoint v4_doc_ep;
		struct dest_endpoint v6_doc_ep;
		if (inet_pton(AF_INET, "192.0.2.42", &v4_doc) != 1 ||
		    inet_pton(AF_INET6, "2001:db8::1", &v6_doc) != 1) {
			cidr_trie_free(ctx.blacklist_ip);
			ctx.blacklist_ip = NULL;
			return 33;
		}
		v4_doc_ep = make_dest4(v4_doc, 443);
		v6_doc_ep = make_dest6(v6_doc, 443);
		if (!dest_is_in_ignore_list(&ctx, &v4_doc_ep) ||
		    !dest_is_in_ignore_list(&ctx, &v6_doc_ep)) {
			cidr_trie_free(ctx.blacklist_ip);
			ctx.blacklist_ip = NULL;
			return 33;
		}
		cidr_trie_free(ctx.blacklist_ip);
		ctx.blacklist_ip = NULL;
	}

	return 0;
}

int main(void)
{
	int rc = test_endpoint_and_dns();

	if (rc != 0) {
		fprintf(stderr, "endpoint test failed with code %d\n", rc);
		return 1;
	}
	puts("endpoint tests passed");
	return 0;
}
