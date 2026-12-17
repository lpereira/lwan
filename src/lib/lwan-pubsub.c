/*
 * lwan - web server
 * Copyright (c) 2020 L. A. F. Pereira <l@tia.mat.br>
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

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <unistd.h>

#if defined(LWAN_HAVE_EVENTFD)
#include <sys/eventfd.h>
#endif

#include "list.h"
#include "lwan-array.h"
#include "lwan-private.h"
#include "ringbuffer.h"

struct lwan_pubsub_topic {
    struct list_head subscribers;
    pthread_rwlock_t lock;
};

struct lwan_pubsub_msg {
    struct lwan_value value;
    unsigned int refcount;
};

DEFINE_RING_BUFFER_TYPE(lwan_pubsub_msg_ref_ring, struct lwan_pubsub_msg *, 16)

struct lwan_pubsub_msg_ref {
    struct list_node ref;
    struct lwan_pubsub_msg_ref_ring ring;
};

struct lwan_pubsub_subscriber {
    struct list_node subscriber;

    pthread_mutex_t lock;
    struct list_head msg_refs;

    int event_fd[2];
};

static void lwan_pubsub_queue_init(struct lwan_pubsub_subscriber *sub)
{
    list_head_init(&sub->msg_refs);
}

static bool lwan_pubsub_queue_put(struct lwan_pubsub_subscriber *sub,
                                  const struct lwan_pubsub_msg *msg)
{
    struct lwan_pubsub_msg_ref *ref;

    ref = list_tail(&sub->msg_refs, struct lwan_pubsub_msg_ref, ref);
    if (ref) {
        /* Try putting the message in the last ringbuffer in this queue: if it's
         * full, will need to allocate a new ring buffer, even if others might
         * have space in them:  the FIFO order must be preserved, and short of
         * compacting the queue at this point -- which will eventually happen
         * as it is consumed -- this is the only option. */
        if (lwan_pubsub_msg_ref_ring_try_put(&ref->ring, &msg))
            return true;
    }

    ref = malloc(sizeof(*ref));
    if (!ref)
        return false;

    lwan_pubsub_msg_ref_ring_init(&ref->ring);
    lwan_pubsub_msg_ref_ring_put(&ref->ring, &msg);
    list_add_tail(&sub->msg_refs, &ref->ref);

    return true;
}

static struct lwan_pubsub_msg *
lwan_pubsub_queue_get(struct lwan_pubsub_subscriber *sub)
{
    struct lwan_pubsub_msg_ref *ref, *next;

    list_for_each_safe (&sub->msg_refs, ref, next, ref) {
        struct lwan_pubsub_msg *msg;

        if (lwan_pubsub_msg_ref_ring_empty(&ref->ring)) {
            list_del(&ref->ref);
            free(ref);
            continue;
        }

        msg = lwan_pubsub_msg_ref_ring_get(&ref->ring);

        if (ref->ref.next != ref->ref.prev) {
            /* If this segment isn't the last one, try pulling in just one
             * element from the next segment, as there's space in the
             * current segment now.
             *
             * This might lead to an empty ring buffer segment in the middle
             * of the linked list.  This is by design, to introduce some
             * hysteresis and avoid the pathological case where malloc churn
             * will happen when subscribers consume at the same rate as
             * publishers are able to publish.
             *
             * The condition above will take care of these empty segments
             * once they're dealt with, eventually compacting the queue
             * completely (and ultimately reducing it to an empty list
             * without any ring buffers).
             */
            struct lwan_pubsub_msg_ref *next_ring;

            next_ring = container_of(ref->ref.next, struct lwan_pubsub_msg_ref, ref);
            if (!lwan_pubsub_msg_ref_ring_empty(&next_ring->ring)) {
                const struct lwan_pubsub_msg *next_msg;

                next_msg = lwan_pubsub_msg_ref_ring_get(&next_ring->ring);
                lwan_pubsub_msg_ref_ring_put(&ref->ring, &next_msg);
            }
        }

        return msg;
    }

    return NULL;
}

static void lwan_pubsub_unsubscribe_internal(struct lwan_pubsub_topic *topic,
                                             struct lwan_pubsub_subscriber *sub,
                                             bool take_topic_lock);

struct lwan_pubsub_topic *lwan_pubsub_new_topic(void)
{
    struct lwan_pubsub_topic *topic = calloc(1, sizeof(*topic));

    if (!topic)
        return NULL;

    list_head_init(&topic->subscribers);
    pthread_rwlock_init(&topic->lock, NULL);

    return topic;
}

void lwan_pubsub_free_topic(struct lwan_pubsub_topic *topic)
{
    struct lwan_pubsub_subscriber *iter, *next;

    pthread_rwlock_wrlock(&topic->lock);
    list_for_each_safe (&topic->subscribers, iter, next, subscriber)
        lwan_pubsub_unsubscribe_internal(topic, iter, false);
    pthread_rwlock_unlock(&topic->lock);

    pthread_rwlock_destroy(&topic->lock);

    free(topic);
}

void lwan_pubsub_msg_done(struct lwan_pubsub_msg *msg)
{
    if (!ATOMIC_DEC(msg->refcount)) {
        free(msg->value.value);
        free(msg);
    }
}

static void notify_waiters(const struct lwan_pubsub_subscriber *sub)
{
    if (UNLIKELY(sub->event_fd[1] < 0)) {
        return;
    }

    while (true) {
        uint64_t num = 1;
        ssize_t written = write(sub->event_fd[1], &num, sizeof(num));

        if (LIKELY(written == (ssize_t)sizeof(num)))
            break;

        if (UNLIKELY(written < 0)) {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            lwan_log_perror("write to eventfd failed, ignoring");
            break;
        }
    }
}

DEFINE_ARRAY_TYPE_INLINEFIRST(retry_array, struct lwan_pubsub_subscriber *)

static void publish_to_sub_and_unlock(struct lwan_pubsub_subscriber *sub,
                                      struct lwan_pubsub_msg *msg)
{
    if (!lwan_pubsub_queue_put(sub, msg)) {
        lwan_log_warning("Couldn't enqueue message, dropping");
        ATOMIC_DEC(msg->refcount);
    }
    pthread_mutex_unlock(&sub->lock);

    /* FIXME: maybe store sub in an array to batch notifications with
     * sub->lock unlocked?  */
    notify_waiters(sub);
}

static bool lwan_pubsub_publish_value(struct lwan_pubsub_topic *topic,
                                      const struct lwan_value value)
{
    struct lwan_pubsub_msg *msg = malloc(sizeof(*msg));
    struct lwan_pubsub_subscriber *sub;
    struct retry_array retry;

    if (!msg)
        return false;

    /* Initialize refcount to 1, so we can drop one ref after publishing to
     * all subscribers.  If it drops to 0, it means we didn't publish the
     * message and we can free it.  */
    msg->refcount = 1;
    msg->value = value;

    retry_array_init(&retry);

    pthread_rwlock_rdlock(&topic->lock);
    list_for_each (&topic->subscribers, sub, subscriber) {
        ATOMIC_INC(msg->refcount);

        if (LIKELY(!pthread_mutex_trylock(&sub->lock))) {
            publish_to_sub_and_unlock(sub, msg);
        } else {
            /* If this subscriber lock is contended, let's try again without
             * blocking the publisher.  */
            struct lwan_pubsub_subscriber **retry_sub;

            retry_sub = retry_array_append(&retry);
            if (retry_sub) {
                *retry_sub = sub;
            } else {
                pthread_mutex_lock(&sub->lock);
                publish_to_sub_and_unlock(sub, msg);
            }
        }
    }

    int retry_count = 2;
    while (retry_array_len(&retry)) {
        for (size_t i = 0; i < retry_array_len(&retry);) {
            sub = *retry_array_get_elem(&retry, i);
            if (retry_count) {
                if (pthread_mutex_trylock(&sub->lock)) {
                    /* This lock is still contended, so let's skip this
                     * subscriber once more when the outer loop goes through
                     * the retry list again.  */
                    i++;
                    continue;
                }
            } else {
                pthread_mutex_lock(&sub->lock);
            }
            publish_to_sub_and_unlock(sub, msg);
            retry_array_swap_and_remove(&retry, i);
        }
        if (retry_count)
            retry_count--;
    }

    retry_array_reset(&retry);

    pthread_rwlock_unlock(&topic->lock);

    lwan_pubsub_msg_done(msg);

    return true;
}

static void *my_memdup(const void *src, size_t len)
{
    void *dup = malloc(len);

    return dup ? memcpy(dup, src, len) : NULL;
}

bool lwan_pubsub_publish(struct lwan_pubsub_topic *topic,
                         const void *contents,
                         size_t len)
{
    const struct lwan_value value = { .value = my_memdup(contents, len), .len = len };

    if (!value.value)
        return false;

    if (!lwan_pubsub_publish_value(topic, value)) {
        free(value.value);
        return false;
    }

    return true;
}

bool lwan_pubsub_publishf(struct lwan_pubsub_topic *topic,
                          const char *format,
                          ...)
{
    char *msg;
    int len;
    va_list ap;

    va_start(ap, format);
    len = vasprintf(&msg, format, ap);
    va_end(ap);

    if (len < 0)
        return false;

    const struct lwan_value value = { .value = msg, .len = (size_t)len };
    return lwan_pubsub_publish_value(topic, value);
}

struct lwan_pubsub_subscriber *
lwan_pubsub_subscribe(struct lwan_pubsub_topic *topic)
{
    struct lwan_pubsub_subscriber *sub = calloc(1, sizeof(*sub));

    if (!sub)
        return NULL;

    sub->event_fd[0] = -1;
    sub->event_fd[1] = -1;

    pthread_mutex_init(&sub->lock, NULL);
    lwan_pubsub_queue_init(sub);

    pthread_rwlock_wrlock(&topic->lock);
    list_add(&topic->subscribers, &sub->subscriber);
    pthread_rwlock_unlock(&topic->lock);

    return sub;
}

struct lwan_pubsub_msg *lwan_pubsub_consume(struct lwan_pubsub_subscriber *sub)
{
    struct lwan_pubsub_msg *msg;

    pthread_mutex_lock(&sub->lock);
    msg = lwan_pubsub_queue_get(sub);
    pthread_mutex_unlock(&sub->lock);

    if (msg && sub->event_fd[0] >= 0) {
        uint64_t discard;
        LWAN_NO_DISCARD(read(sub->event_fd[0], &discard, sizeof(uint64_t)));
    }

    return msg;
}

static void lwan_pubsub_unsubscribe_internal(struct lwan_pubsub_topic *topic,
                                             struct lwan_pubsub_subscriber *sub,
                                             bool take_topic_lock)
{
    struct lwan_pubsub_msg *iter;

    if (take_topic_lock)
        pthread_rwlock_wrlock(&topic->lock);
    list_del(&sub->subscriber);
    if (take_topic_lock)
        pthread_rwlock_unlock(&topic->lock);

    pthread_mutex_lock(&sub->lock);
    while ((iter = lwan_pubsub_queue_get(sub)))
        lwan_pubsub_msg_done(iter);
    pthread_mutex_unlock(&sub->lock);

    pthread_mutex_destroy(&sub->lock);

    if (sub->event_fd[0] != sub->event_fd[1]) {
        close(sub->event_fd[0]);
        close(sub->event_fd[1]);
    } else if (LIKELY(sub->event_fd[0] >= 0)) {
        close(sub->event_fd[0]);
    }

    free(sub);
}

void lwan_pubsub_unsubscribe(struct lwan_pubsub_topic *topic,
                             struct lwan_pubsub_subscriber *sub)
{
    return (void)lwan_pubsub_unsubscribe_internal(topic, sub, true);
}

const struct lwan_value *lwan_pubsub_msg_value(const struct lwan_pubsub_msg *msg)
{
    return &msg->value;
}

int lwan_pubsub_get_notification_fd(struct lwan_pubsub_subscriber *sub)
{
    if (sub->event_fd[0] < 0) {
#if defined(LWAN_HAVE_EVENTFD)
        int efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK | EFD_SEMAPHORE);
        if (efd < 0) {
            return -1;
        }

        sub->event_fd[0] = sub->event_fd[1] = efd;
#else
        if (pipe2(sub->event_fd, O_CLOEXEC | O_NONBLOCK) < 0) {
            return -1;
        }
#endif
    }

    return sub->event_fd[0];
}
