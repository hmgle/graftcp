/*
 * graftcp
 * Copyright (C) 2018, 2020-2026 Hmgle <dustgle@gmail.com>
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
#ifndef GRAFTCP_H
#define GRAFTCP_H

#include <stdbool.h>
#include <stdint.h>

struct graftcp_config {
	uint16_t local_port;
	uint16_t dns_port;
	uint16_t dns6_port;
	uint16_t udp_port;
	bool ignore_local;
	const char *blackip_file;
	const char *whiteip_file;
	const char *username;
};

int client_prepare(const struct graftcp_config *cfg, int argc, char **argv);
int client_trace(void);

#endif
