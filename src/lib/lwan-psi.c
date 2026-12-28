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

#include <fcntl.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

#include "lwan-private.h"
#include "lwan-psi.h"

#ifdef __linux__
static struct psi {
    const char *trigger;
    const char *path;
    int fd;
} psi[] = {
    [PSI_MEM] = {.trigger = "some 2000000 6000000", /* 2s over 6s */
                 .path = "/proc/pressure/memory",
                 .fd = -1},
    [PSI_IO] = {.trigger = "some 3000000 6000000", /* 3s over 6s */
                .path = "/proc/pressure/io",
                .fd = -1},
    [PSI_CPU] = {.trigger = "some 4000000 6000000", /* 4s over 6s */
                 .path = "/proc/pressure/cpu",
                 .fd = -1},
};

__attribute__((aligned(64))) static _Atomic uint32_t under_pressure;
#endif

bool lwan_psi_init(int epoll_fd)
{
#ifdef __linux__
    if (epoll_fd < 0)
        return false;

    for (int i = 0; i < PSI_MAX; i++) {
        struct psi *p = &psi[i];

        if (p->fd >= 0)
            continue;

        /* FIXME: support cgroups */
        p->fd = open(p->path, O_RDWR | O_CLOEXEC | O_NONBLOCK);
        if (p->fd < 0) {
            lwan_log_warning("Could not open %s: is PSI support enabled?",
                             p->path);
            goto cleanup;
        }

        /* +1 for the NUL terminator (PSI requires it!) */
        /* FIXME: ensure PSI_REARM_TIMEOUT makes sense with the trigger */
        if (write(p->fd, p->trigger, strlen(p->trigger) + 1) < 0) {
            lwan_log_perror("Could not register trigger for PSI %s", p->path);
            goto cleanup;
        }

        struct epoll_event ev = {.events = EPOLLPRI, .data.ptr = p};
        if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, p->fd, &ev) < 0) {
            lwan_log_perror("Could not register PSI %s in epoll", p->path);
            goto cleanup;
        }
    }

    lwan_log_debug("PSI watchers registered");
    return true;

cleanup:
    lwan_psi_shutdown();
    return false;
#else
    (void)epoll_fd;
    return true;
#endif
}

void lwan_psi_shutdown(void)
{
#ifdef __linux__
    for (int i = 0; i < PSI_MAX; i++) {
        if (psi[i].fd >= 0) {
            close(psi[i].fd);
            psi[i].fd = -1;
        }
    }
#endif
}

#if !defined(NDEBUG) && defined(__linux__)
static const char *trigger_name(const struct psi *p)
{
    return strrchr(p->path, '/') + 1;
}
#endif

enum psi_kind lwan_psi_handle_event(struct psi *p)
{
#ifdef __linux__
    if (p >= &psi[0] && p < &psi[PSI_MAX]) {
        int index = (int)(p - &psi[0]);
        atomic_fetch_or_explicit(&under_pressure, 1 << index,
                                 memory_order_relaxed);
        lwan_log_debug("Tripped PSI trigger '%s'", trigger_name(&psi[index]));
        return (enum psi_kind)index;
    }
#else
    (void)p;
#endif
    return PSI_MAX;
}

void lwan_psi_reset_pressure(enum psi_kind kind)
{
#ifdef __linux__
    atomic_fetch_and_explicit(&under_pressure, ~(1 << kind),
                              memory_order_relaxed);
    lwan_log_debug("Reset PSI trigger '%s'", trigger_name(&psi[kind]));
#else
    (void)kind;
#endif
}

bool lwan_psi_is_under_pressure(uint32_t mask)
{
#ifdef __linux__
    uint32_t pressure =
        atomic_load_explicit(&under_pressure, memory_order_relaxed);

    return (pressure & mask) == mask;
#else
    (void)mask;
    return false;
#endif
}

bool lwan_psi_is_under_pressure_any(uint32_t mask)
{
#ifdef __linux__
    return atomic_load_explicit(&under_pressure, memory_order_relaxed) & mask;
#else
    (void)mask;
    return false;
#endif
}
