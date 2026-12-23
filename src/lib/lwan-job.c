/*
 * lwan - web server
 * Copyright (c) 2012, 2013 L. A. F. Pereira <l@tia.mat.br>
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 */

#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <ioprio.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/time.h>
#include <unistd.h>

#include "lwan-arena.h"
#include "lwan-private.h"
#include "lwan-log.h"
#include "timeout.h"

struct job {
    bool (*cb)(void *data);
    void *data;

    struct timeout timeout;
    int timeout_value;
};

static pthread_t self;
static pthread_mutex_t queue_mutex = PTHREAD_MUTEX_INITIALIZER;

static struct timeouts *timeouts;
static int epoll_fd = -1;

static struct arena job_arena;

DEFINE_ARRAY_TYPE(jobs_array, struct job *)
struct jobs_array jobs_array;

void lwan_job_thread_main_loop(void)
{
    /* Idle priority for the calling thread.   Magic value of `7` obtained from
     * sample program in linux/Documentation/block/ioprio.txt.  This is a no-op
     * on anything but Linux.  */
    ioprio_set(IOPRIO_WHO_PROCESS, 0, IOPRIO_PRIO_VALUE(IOPRIO_CLASS_IDLE, 7));

    lwan_set_thread_name("job");

    while (true) {
        if (LIKELY(!pthread_mutex_lock(&queue_mutex))) {
            struct epoll_event epoll_events[8];
            struct timespec now;

            clock_gettime(monotonic_clock_id, &now);
            timeouts_update(timeouts,
                (timeout_t)(now.tv_sec * 1000 + now.tv_nsec / 1000000));

            int timeout = (int)timeouts_timeout(timeouts);
            int n_events = epoll_wait(epoll_fd, epoll_events, 8, timeout);
            if (n_events < 0) {
                lwan_log_critical_perror("job thread epoll");
                __builtin_unreachable();
            }

            while (true) {
                struct timeout *t = timeouts_get(timeouts);

                if (!t)
                    break;

                struct job *job = container_of(t, struct job, timeout);

                if (!job->cb) {
                    /* Job has been deleted, so don't rearm the timeout. */
                    continue;
                } else if (job->cb(job->data)) {
                    job->timeout_value = 1000;
                } else if (job->timeout_value < 15000) {
                    job->timeout_value += 1000;
                } else {
                    assert(job->timeout_value == 15000);
                }

                timeouts_add(timeouts, &job->timeout, (timeout_t)job->timeout_value);
            }

            pthread_mutex_unlock(&queue_mutex);
        }
    }
}

void lwan_job_thread_init(void)
{
    assert(epoll_fd == -1);

    lwan_log_debug("Initializing low priority job thread");

    arena_init(&job_arena);
    jobs_array_init(&jobs_array);

    self = pthread_self();

#ifdef SCHED_IDLE
    struct sched_param sched_param = {
        .sched_priority = 0
    };
    if (pthread_setschedparam(self, SCHED_IDLE, &sched_param) < 0)
        lwan_log_perror("pthread_setschedparam");
#endif  /* SCHED_IDLE */

    epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd < 0) {
        lwan_log_critical_perror("Couldn't create epoll for job thread");
        __builtin_unreachable();
    }

    int timeout_error;
    timeouts = timeouts_open(&timeout_error);
    if (!timeouts) {
        errno = timeout_error;
        lwan_log_critical_perror("Could not initialize timer wheel for job thread");
        __builtin_unreachable();
    }

}

void lwan_job_thread_shutdown(void)
{
    assert(self != pthread_self());

    lwan_log_debug("Shutting down job thread");

    if (LIKELY(!pthread_mutex_lock(&queue_mutex))) {
        int r;

        arena_reset(&job_arena);

        /* FIXME: need to signal epoll? */
        close(epoll_fd);
        epoll_fd = -1;

        r = pthread_join(self, NULL);
        if (r) {
            errno = r;
            lwan_log_perror("pthread_join");
        }

        timeouts_close(timeouts);
        pthread_mutex_unlock(&queue_mutex);
    }
}

void lwan_job_add(bool (*cb)(void *data), void *data)
{
    assert(cb);

    if (LIKELY(!pthread_mutex_lock(&queue_mutex))) {
        struct job *job = arena_alloc(&job_arena, sizeof(*job));
        struct timespec now;

        if (!job)
            lwan_log_critical_perror("calloc");

        job->cb = cb;
        job->data = data;
        job->timeout_value = 1000;

        clock_gettime(monotonic_clock_id, &now);
        timeouts_update(timeouts,
            (timeout_t)(now.tv_sec * 1000 + now.tv_nsec / 1000000));

        timeouts_add(timeouts, &job->timeout, (timeout_t)job->timeout_value);

        struct job **ptr = jobs_array_append(&jobs_array);
        if (ptr) {
            *ptr = job;
        } else {
            lwan_log_warning("Couldn't keep track of a job; deleting it is impossible");
        }

        pthread_mutex_unlock(&queue_mutex);
    } else {
        lwan_log_warning("Couldn't lock job mutex");
    }
}

void lwan_job_del(bool (*cb)(void *data), void *data)
{
    assert(cb);

    if (!pthread_mutex_lock(&queue_mutex)) {
        struct job **iter;

        LWAN_ARRAY_FOREACH(&jobs_array, iter) {
            struct job *job = *iter;

            if (job->cb == cb && job->data == data) {
                job->cb = NULL;
                job->data = NULL;
                break;
            }
        }

        pthread_mutex_unlock(&queue_mutex);
    } else {
        lwan_log_warning("couldn't delete job");
    }
}
