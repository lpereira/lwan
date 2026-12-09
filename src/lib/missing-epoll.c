/*
 * lwan - web server
 * Copyright (c) 2012 L. A. F. Pereira <l@tia.mat.br>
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

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "lwan-private.h"

#if !defined(LWAN_HAVE_EPOLL) && defined(LWAN_HAVE_KQUEUE)
#include <sys/event.h>
#include <sys/time.h>
#include <sys/types.h>

int epoll_create1(int flags)
{
#if defined(LWAN_HAVE_KQUEUE1)
    return kqueue1(flags & EPOLL_CLOEXEC ? O_CLOEXEC : 0);
#else
    int fd = kqueue();

    if (flags & EPOLL_CLOEXEC) {
        int flags;

        flags = fcntl(fd, F_GETFD);
        if (flags < 0) {
            close(fd);
            return -1;
        }

        if (fcntl(fd, F_SETFD, flags | O_CLOEXEC) < 0) {
            close(fd);
            return -1;
        }
    }

    return fd;
#endif
}

static bool
is_socket(int fd)
{
    struct stat st;
    return fstat(fd, &st) < 0 ? false : !!S_ISSOCK(st.st_mode);
}

static int
epoll_ctl_add_mod(int epfd, int op, int fd, struct epoll_event *event)
{
    struct kevent evs[2];
    struct kevent evs_out[2];
    int nevents = 0;
    void *udata = event->data.ptr;
    int add_flags = EV_ADD | EV_RECEIPT;
    int del_flags = EV_DELETE | EV_RECEIPT;
    int r;

    if (event->events & EPOLLONESHOT)
        add_flags |= EV_ONESHOT;
    if (event->events & EPOLLET)
        add_flags |= EV_CLEAR;

    if ((event->events & (EPOLLIN | EPOLLOUT)) == 0) {
        /* Just track the file descriptor if it's closed or an error
         * happens; we don't actually care if it's writable or not.  This is
         * used to track suspended coroutines (due to things like timers or
         * async/await). */
        if (is_socket(fd)) {
            /* To ensure that we don't process any event if something is
             * received when this file descriptor is in this particular
             * state, set the low water mark (NOTE_LOWAT) to an impossibly
             * large value (INT_MAX); this will still allow kqueue to notify
             * us when sockets are closed or errors happen, though.  */
            EV_SET(&evs[nevents++], fd, EVFILT_READ, add_flags, NOTE_LOWAT,
                   INT_MAX, udata);
        } else {
            /* We don't use NOTE_LOWAT for anything that's not a socket
             * because that's not mentioned in the man pages for EVFILT_READ
             * in OpenBSD and FreeBSD -- and we don't really know if this
             * would error out or be ignored.  Let's just hope that the
             * layer above this shim handles events from this fd correctly. */
            EV_SET(&evs[nevents++], fd, EVFILT_READ, add_flags, 0, 0, udata);
        }
        EV_SET(&evs[nevents++], fd, EVFILT_WRITE, del_flags, 0, 0, udata);
    } else {
        if (event->events & EPOLLIN) {
            EV_SET(&evs[nevents++], fd, EVFILT_READ, add_flags, 0, 0, udata);
        } else if (op == EPOLL_CTL_MOD) {
            EV_SET(&evs[nevents++], fd, EVFILT_READ, del_flags, 0, 0, udata);
        }

        if (event->events & EPOLLOUT) {
            EV_SET(&evs[nevents++], fd, EVFILT_WRITE, add_flags, 0, 0, udata);
        } else if (op == EPOLL_CTL_MOD) {
            EV_SET(&evs[nevents++], fd, EVFILT_WRITE, del_flags, 0, 0, udata);
        }
    }

    r = kevent(epfd, evs, nevents, evs_out, nevents, NULL);
    if (r < 0)
        return r;

    for (int i = 0; i < r; i++) {
        if (evs_out[i].data) {
            if (evs[i].flags & EV_DELETE && evs_out[i].data == ENOENT) {
                /* ENOENT is fine for EV_DELETE as we mostly use it to ensure
                 * that a single filter is active for a particular file
                 * descriptor, in order to implement similar semantics of epoll
                 */
                continue;
            }

            errno = (int)evs_out[i].data;
            return -1;
        }
    }

    return 0;
}

static int epoll_ctl_del(int epfd, int fd)
{
    /* kqueue considers registrations with different filters as different
     * registrations, unlike epoll, so we need to remove both */
    struct kevent evs[2];
    struct kevent evs_out[2];
    int r;

    EV_SET(&evs[0], fd, EVFILT_READ, EV_DELETE | EV_RECEIPT, 0, 0, NULL);
    EV_SET(&evs[1], fd, EVFILT_WRITE, EV_DELETE | EV_RECEIPT, 0, 0, NULL);

    r = kevent(epfd, evs, 2, evs_out, 2, NULL);
    if (r < 0)
        return r;

    const int read_data = (int)evs_out[0].data;
    const int write_data = (int)evs_out[1].data;

    if (read_data == write_data && read_data == ENOENT) {
        errno = ENOENT;
        return -1;
    }

    if (read_data && read_data != ENOENT) {
        errno = read_data;
        return -1;
    }

    if (write_data && write_data != ENOENT) {
        errno = write_data;
        return -1;
    }

    return 0;
}

int epoll_ctl(int epfd, int op, int fd, struct epoll_event *event)
{
    switch (op) {
    case EPOLL_CTL_ADD:
    case EPOLL_CTL_MOD:
        if (!event) {
            errno = EFAULT;
            return -1;
        }

        return epoll_ctl_add_mod(epfd, op, fd, event);

    case EPOLL_CTL_DEL:
        return epoll_ctl_del(epfd, fd);
    }

    errno = EINVAL;
    return -1;
}

static struct timespec *to_timespec(struct timespec *t, int ms)
{
    if (ms < 0)
        return NULL;

    t->tv_sec = ms / 1000;
    t->tv_nsec = (ms % 1000) * 1000000;

    return t;
}

static int kevent_ident_cmp(const void *ptr0, const void *ptr1)
{
    const struct kevent *ev0 = ptr0;
    const struct kevent *ev1 = ptr1;
    return (ev0->ident > ev1->ident) - (ev0->ident < ev1->ident);
}

int epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout)
{
    if (UNLIKELY(maxevents <= 0)) {
        errno = EINVAL;
        return -1;
    }

    const int n_evs = LWAN_MIN(1024, maxevents);
    struct kevent *evs = alloca(sizeof(*evs) * (size_t)n_evs);
    struct epoll_event *ev = events;
    struct epoll_event *cur = ev;
    struct timespec tmspec;
    int i, r;

    r = kevent(epfd, NULL, 0, evs, n_evs, to_timespec(&tmspec, timeout));
    if (UNLIKELY(r < 0)) {
        return -1;
    }

    qsort(evs, (size_t)r, sizeof(struct kevent), kevent_ident_cmp);

    uintptr_t last = (uintptr_t)0xbebacafe;
    for (i = 0; i < r; i++) {
        struct kevent *kev = &evs[i];

        if (kev->ident != last) {
            cur = ev;
            cur->events = 0;
            cur->data.ptr = kev->udata;
            ev++;
        }

        if (kev->flags & EV_ERROR) {
            cur->events |= EPOLLERR;
        }
        if (kev->flags & EV_EOF) {
            cur->events |= EPOLLRDHUP;
        }
        if (kev->filter == EVFILT_READ) {
            cur->events |= EPOLLIN;
        } else if (kev->filter == EVFILT_WRITE) {
            cur->events |= EPOLLOUT;
        }

        last = kev->ident;
    }

    return (int)(intptr_t)(ev - events);
}
#elif !defined(LWAN_HAVE_EPOLL)
#error epoll() not implemented for this platform
#endif
