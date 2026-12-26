/*
 * lwan - web server
 * Copyright (c) 2026 L. A. F. Pereira <l@tia.mat.br>
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301,
 * USA.
 */

#pragma once

enum psi_kind {
    PSI_MEM,
    PSI_IO,
    PSI_CPU,
    PSI_MAX,
};

#define PSI_REARM_TIMEOUT 6000

struct psi;

bool lwan_psi_init(int epoll_fd);
void lwan_psi_shutdown(void);

enum psi_kind lwan_psi_handle_event(struct psi *event);
void lwan_psi_reset_pressure(enum psi_kind kind);

bool lwan_psi_is_under_pressure(uint32_t mask);
bool lwan_psi_is_under_pressure_any(uint32_t mask);
