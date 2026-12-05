/*
 * graftcp
 * Copyright (C) 2023, 2026 Hmgle <dustgle@gmail.com>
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

/* Inspired by nginx: ngx_radix_tree.c */
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <errno.h>

#include "cidr-trie.h"

#define TRIE_INITIAL_CAP 64U

static uint32_t trie_alloc_node(trie_t *trie)
{
	if (trie->count >= trie->cap) {
		uint32_t new_cap;
		trie_node_t *nodes;

		if (trie->cap > UINT32_MAX / 2)
			return 0;
		new_cap = trie->cap ? trie->cap * 2 : TRIE_INITIAL_CAP;
		size_t bytes = (size_t)new_cap * sizeof(*nodes);
		if (bytes / sizeof(*nodes) != (size_t)new_cap)
			return 0;
		nodes = realloc(trie->nodes, bytes);
		if (nodes == NULL)
			return 0;
		trie->nodes = nodes;
		trie->cap = new_cap;
	}
	uint32_t idx = trie->count++;
	trie->nodes[idx].child[0] = 0;
	trie->nodes[idx].child[1] = 0;
	trie->nodes[idx].value = TRIE_NO_VALUE;
	return idx;
}

trie_t *trie_new(void)
{
	trie_t *trie = calloc(1, sizeof(*trie));
	if (trie == NULL)
		return NULL;
	trie->nodes = calloc(TRIE_INITIAL_CAP, sizeof(*trie->nodes));
	if (trie->nodes == NULL) {
		free(trie);
		return NULL;
	}
	trie->cap = TRIE_INITIAL_CAP;
	trie->count = 1; /* index 0 is root */
	trie->nodes[0].value = TRIE_NO_VALUE;
	return trie;
}

void trie_free(trie_t *trie)
{
	if (trie == NULL)
		return;
	free(trie->nodes);
	free(trie);
}

int trie32_insert(trie_t *trie, const struct cidr_s *cidr, int value)
{
	uint32_t idx = 0;

	if (trie == NULL || trie->nodes == NULL || trie->count == 0 || cidr == NULL)
		return -1;

	for (uint32_t bit = 0x80000000U; bit & cidr->mask; bit >>= 1) {
		unsigned int dir = (cidr->addr & bit) != 0;
		uint32_t next = trie->nodes[idx].child[dir];

		if (next == 0) {
			next = trie_alloc_node(trie);
			if (next == 0)
				return -1;
			trie->nodes[idx].child[dir] = next;
		}
		idx = next;
	}
	trie->nodes[idx].value = value;
	return 0;
}

#define IPV4_MAX_TEXT_LENGTH 15
#define IPV6_MAX_TEXT_LENGTH 45

static int parse_prefix(const char *text, int max, int *prefix)
{
	char *end;
	long value;

	if (text == NULL || text[0] < '0' || text[0] > '9')
		return -1;
	errno = 0;
	value = strtol(text, &end, 10);
	if (errno != 0 || end == text || *end != '\0' ||
	    value < 0 || value > max)
		return -1;
	*prefix = (int)value;
	return 0;
}

static int parse_cidr(const char *line, struct cidr_s *cidr)
{
	const char *p;
	int prefix;
	char ipbuf[IPV4_MAX_TEXT_LENGTH + 1];
	struct in_addr addr;

	p = strchr(line, '/');
	if (p) {
		if (p == line || p - line > IPV4_MAX_TEXT_LENGTH)
			return -1;
		memcpy(ipbuf, line, (size_t)(p - line));
		ipbuf[p - line] = '\0';
		if (inet_pton(AF_INET, ipbuf, &addr) != 1)
			return -1;
		if (parse_prefix(p + 1, 32, &prefix) < 0)
			return -1;
		cidr->addr = ntohl(addr.s_addr);
		cidr->mask = prefix ?
			     (uint32_t)(0xffffffffU << (32 - prefix)) : 0;
	} else {
		if (inet_pton(AF_INET, line, &addr) != 1)
			return -1;
		cidr->mask = 0xffffffffU;
		cidr->addr = ntohl(addr.s_addr);
	}
	return 0;
}

int trie32_insert_str(trie_t *trie, const char *ipstr, int value)
{
	struct cidr_s cidr;

	if (ipstr == NULL || parse_cidr(ipstr, &cidr))
		return -1;
	return trie32_insert(trie, &cidr, value);
}

int trie32_lookup(const trie_t *trie, uint32_t ip)
{
	uint32_t idx = 0;
	int value = TRIE_NO_VALUE;

	if (trie == NULL || trie->nodes == NULL || trie->count == 0)
		return TRIE_NO_VALUE;

	for (int shift = 31; ; shift--) {
		const trie_node_t *node = &trie->nodes[idx];

		if (node->value != TRIE_NO_VALUE)
			value = node->value;
		if (shift < 0)
			break;
		idx = node->child[(ip >> shift) & 1U];
		if (idx == 0)
			break;
	}
	return value;
}

int trie128_insert(trie_t *trie, const struct cidr6_s *cidr6, int value)
{
	uint32_t idx = 0;

	if (trie == NULL || trie->nodes == NULL || trie->count == 0 || cidr6 == NULL)
		return -1;

	for (unsigned int i = 0; i < 16; i++) {
		for (uint8_t bit = 0x80; bit != 0; bit >>= 1) {
			if (!(bit & cidr6->mask.s6_addr[i]))
				goto done;
			unsigned int dir = (cidr6->addr.s6_addr[i] & bit) != 0;
			uint32_t next = trie->nodes[idx].child[dir];

			if (next == 0) {
				next = trie_alloc_node(trie);
				if (next == 0)
					return -1;
				trie->nodes[idx].child[dir] = next;
			}
			idx = next;
		}
	}
done:
	trie->nodes[idx].value = value;
	return 0;
}

static void build_ipv6_mask(struct in6_addr *mask, int prefix)
{
	unsigned int i;

	memset(mask->s6_addr, 0, 16);
	for (i = 0; prefix >= 8 && i < 16; i++, prefix -= 8)
		mask->s6_addr[i] = 0xff;
	if (prefix > 0 && i < 16)
		mask->s6_addr[i] = (unsigned char)(0xffU << (8 - prefix));
}

static int parse_cidr6(const char *line, struct cidr6_s *cidr6)
{
	const char *p;
	int prefix;
	char ip6buf[IPV6_MAX_TEXT_LENGTH + 1];

	p = strchr(line, '/');
	if (p) {
		if (p == line || p - line > IPV6_MAX_TEXT_LENGTH)
			return -1;
		memcpy(ip6buf, line, (size_t)(p - line));
		ip6buf[p - line] = '\0';
		if (inet_pton(AF_INET6, ip6buf, &cidr6->addr) != 1)
			return -1;
		if (parse_prefix(p + 1, 128, &prefix) < 0)
			return -1;
		build_ipv6_mask(&cidr6->mask, prefix);
	} else {
		if (inet_pton(AF_INET6, line, &cidr6->addr) != 1)
			return -1;
		memset(cidr6->mask.s6_addr, 0xff, 16);
	}
	return 0;
}

int trie128_insert_str(trie_t *trie, const char *ipstr, int value)
{
	struct cidr6_s cidr6;

	if (ipstr == NULL || parse_cidr6(ipstr, &cidr6))
		return -1;
	return trie128_insert(trie, &cidr6, value);
}

int trie128_lookup(const trie_t *trie, const uint8_t *ip)
{
	uint32_t idx = 0;
	int value = TRIE_NO_VALUE;

	if (trie == NULL || trie->nodes == NULL || trie->count == 0 || ip == NULL)
		return TRIE_NO_VALUE;

	for (unsigned int bit_idx = 0; ; bit_idx++) {
		const trie_node_t *node = &trie->nodes[idx];

		if (node->value != TRIE_NO_VALUE)
			value = node->value;
		if (bit_idx == 128)
			break;
		unsigned int dir = (ip[bit_idx >> 3] >> (7U - (bit_idx & 7U))) & 1U;
		idx = node->child[dir];
		if (idx == 0)
			break;
	}
	return value;
}

cidr_trie_t *cidr_trie_new(void)
{
	return calloc(1, sizeof(cidr_trie_t));
}

void cidr_trie_free(cidr_trie_t *cidr_trie)
{
	if (cidr_trie == NULL)
		return;
	trie_free(cidr_trie->cidr4_trie);
	trie_free(cidr_trie->cidr6_trie);
	free(cidr_trie);
}

int cidr_trie_insert_str(cidr_trie_t *cidr_trie, const char *ipstr, int value)
{
	if (cidr_trie == NULL || ipstr == NULL)
		return -1;

	if (strchr(ipstr, ':')) {
		if (cidr_trie->cidr6_trie == NULL)
			cidr_trie->cidr6_trie = trie_new();
		if (cidr_trie->cidr6_trie == NULL)
			return -1;
		return trie128_insert_str(cidr_trie->cidr6_trie, ipstr, value);
	}
	if (cidr_trie->cidr4_trie == NULL)
		cidr_trie->cidr4_trie = trie_new();
	if (cidr_trie->cidr4_trie == NULL)
		return -1;
	return trie32_insert_str(cidr_trie->cidr4_trie, ipstr, value);
}

int cidr4_trie_lookup(const cidr_trie_t *cidr_trie, uint32_t ip)
{
	if (cidr_trie == NULL || cidr_trie->cidr4_trie == NULL)
		return TRIE_NO_VALUE;
	return trie32_lookup(cidr_trie->cidr4_trie, ip);
}

int cidr6_trie_lookup(const cidr_trie_t *cidr_trie, const uint8_t *ip)
{
	if (cidr_trie == NULL || cidr_trie->cidr6_trie == NULL)
		return TRIE_NO_VALUE;
	return trie128_lookup(cidr_trie->cidr6_trie, ip);
}
