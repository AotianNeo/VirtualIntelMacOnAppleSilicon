/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * poll(2) file descriptor monitoring
 *
 * Uses qemu_poll_ns(), except for long waits on the shared main AioContext
 * on macOS, where native poll(2) avoids a lost wakeup in select(2).
 */

#include "qemu/osdep.h"
#include "aio-posix.h"
#include "qemu/rcu_queue.h"

#ifdef __APPLE__
#include <limits.h>
#include <poll.h>
#include "qemu/main-loop.h"
#include "qemu/timer.h"

/* Native poll() uses the GPollFD array in place. */
G_STATIC_ASSERT(sizeof(GPollFD) == sizeof(struct pollfd));
G_STATIC_ASSERT(offsetof(GPollFD, fd) == offsetof(struct pollfd, fd));
G_STATIC_ASSERT(offsetof(GPollFD, events) == offsetof(struct pollfd, events));
G_STATIC_ASSERT(offsetof(GPollFD, revents) == offsetof(struct pollfd, revents));
G_STATIC_ASSERT(G_IO_IN == POLLIN);
G_STATIC_ASSERT(G_IO_OUT == POLLOUT);
G_STATIC_ASSERT(G_IO_PRI == POLLPRI);
G_STATIC_ASSERT(G_IO_ERR == POLLERR);
G_STATIC_ASSERT(G_IO_HUP == POLLHUP);
G_STATIC_ASSERT(G_IO_NVAL == POLLNVAL);
#endif

/*
 * These thread-local variables are used only in fdmon_poll_wait() around the
 * call to the poll() system call.  In particular they are not used while
 * aio_poll is performing callbacks, which makes it much easier to think about
 * reentrancy!
 *
 * Stack-allocated arrays would be perfect but they have size limitations;
 * heap allocation is expensive enough that we want to reuse arrays across
 * calls to aio_poll().  And because poll() has to be called without holding
 * any lock, the arrays cannot be stored in AioContext.  Thread-local data
 * has none of the disadvantages of these three options.
 */
static __thread GPollFD *pollfds;
static __thread AioHandler **nodes;
static __thread unsigned npfd, nalloc;
static __thread Notifier pollfds_cleanup_notifier;

static void pollfds_cleanup(Notifier *n, void *unused)
{
    g_assert(npfd == 0);
    g_free(pollfds);
    g_free(nodes);
    nalloc = 0;
}

static void add_pollfd(AioHandler *node)
{
    if (npfd == nalloc) {
        if (nalloc == 0) {
            pollfds_cleanup_notifier.notify = pollfds_cleanup;
            qemu_thread_atexit_add(&pollfds_cleanup_notifier);
            nalloc = 8;
        } else {
            g_assert(nalloc <= INT_MAX);
            nalloc *= 2;
        }
        pollfds = g_renew(GPollFD, pollfds, nalloc);
        nodes = g_renew(AioHandler *, nodes, nalloc);
    }
    nodes[npfd] = node;
    pollfds[npfd] = (GPollFD) {
        .fd = node->pfd.fd,
        .events = node->pfd.events,
    };
    npfd++;
}

static int fdmon_poll_wait(AioContext *ctx, AioHandlerList *ready_list,
                            int64_t timeout)
{
    AioHandler *node;
    unsigned i;
    int ret;
#ifdef __APPLE__
    bool darwin_poll = false;
#endif

    assert(npfd == 0);

    QLIST_FOREACH_RCU(node, &ctx->aio_handlers, node) {
        if (!QLIST_IS_INSERTED(node, node_deleted) && node->pfd.events) {
            add_pollfd(node);
        }
    }

    /* epoll(7) is faster above a certain number of fds */
    if (fdmon_epoll_try_upgrade(ctx, npfd)) {
        QLIST_FOREACH_RCU(node, &ctx->aio_handlers, node) {
            if (!QLIST_IS_INSERTED(node, node_deleted) && node->pfd.events) {
                g_source_remove_poll(&ctx->source, &node->pfd);
            }
        }
        npfd = 0; /* we won't need pollfds[], reset npfd */
        return ctx->fdmon_ops->wait(ctx, ready_list, timeout);
    }

#ifdef __APPLE__
    /*
     * os_host_main_loop_wait() drops the BQL while polling GLib's fds.
     * Only the main AioContext is also polled by a vCPU holding the BQL
     * in AIO_WAIT_WHILE.  Concurrent select() calls on the same fd can
     * lose a wakeup on Darwin, so use native poll() for the latter wait.
     *
     * Leave IOThread and standalone waits uncapped.  Keep short waits on
     * qemu_poll_ns() for pselect()'s sub-ms precision (HPET and VBlank).
     */
    if (ctx == qemu_get_aio_context() &&
        (timeout < 0 || timeout >= 5 * SCALE_MS)) {
        /*
         * Bound even a missed wakeup to one second.  Main-context callers
         * such as AIO_WAIT_WHILE recheck their condition and poll again.
         */
        int64_t capped_timeout = timeout < 0 ? NANOSECONDS_PER_SECOND :
                                 MIN(timeout, NANOSECONDS_PER_SECOND);

        /* Darwin limits nfds to OPEN_MAX and may enforce a lower rlimit. */
        if (npfd <= OPEN_MAX) {
            ret = poll((struct pollfd *)pollfds, npfd,
                       qemu_timeout_ns_to_ms(capped_timeout));
            if (ret < 0 && errno == EINVAL) {
                ret = qemu_poll_ns(pollfds, npfd, capped_timeout);
            } else {
                darwin_poll = true;
            }
        } else {
            ret = qemu_poll_ns(pollfds, npfd, capped_timeout);
        }

        /*
         * Darwin reports POLLNVAL even for valid devices like /dev/null or
         * /dev/tty.  Recheck the whole set with select()-backed g_poll()
         * without blocking first; if nothing is ready and no fd is EBADF
         * (e.g. an idle /dev/tty), fall back to blocking qemu_poll_ns()
         * with the capped timeout instead of spinning.
         */
        if (darwin_poll && ret > 0) {
            for (i = 0; i < npfd; i++) {
                if (pollfds[i].revents & G_IO_NVAL) {
                    ret = g_poll(pollfds, npfd, 0);
                    darwin_poll = false;
                    if (ret == 0) {
                        ret = qemu_poll_ns(pollfds, npfd, capped_timeout);
                    }
                    break;
                }
            }
        }
    } else
#endif
    {
        ret = qemu_poll_ns(pollfds, npfd, timeout);
    }

    if (ret > 0) {
        for (i = 0; i < npfd; i++) {
            int revents = pollfds[i].revents;

#ifdef __APPLE__
            /*
             * Darwin suppresses POLLOUT on POLLHUP, even on a writable
             * half-closed socket, and collapses both receive and send
             * shutdown into POLLHUP.  For combined read/write watches,
             * recheck the descriptor with select()-backed g_poll() to
             * preserve exact directional readiness while keeping any
             * native G_IO_ERR.  For write-only watches, add G_IO_ERR so
             * aio_dispatch_handler() wakes io_write().
             */
            if (darwin_poll && (pollfds[i].events & G_IO_OUT) &&
                (revents & G_IO_HUP)) {
                if (pollfds[i].events & G_IO_IN) {
                    GPollFD probe = {
                        .fd = pollfds[i].fd,
                        .events = pollfds[i].events,
                    };
                    int probe_ret = g_poll(&probe, 1, 0);

                    if (probe_ret > 0) {
                        revents = probe.revents | (revents & G_IO_ERR);
                    } else if (probe_ret == 0) {
                        revents &= G_IO_ERR;
                    } else {
                        revents |= G_IO_ERR;
                    }
                } else {
                    revents |= G_IO_ERR;
                }
            }
#endif
            if (revents) {
                aio_add_ready_handler(ready_list, nodes[i], revents);
            }
        }
    }

    npfd = 0;
    return ret;
}

static void fdmon_poll_update(AioContext *ctx,
                              AioHandler *old_node,
                              AioHandler *new_node)
{
    if (old_node) {
        /*
         * If the GSource is in the process of being destroyed then
         * g_source_remove_poll() causes an assertion failure.  Skip removal in
         * that case, because glib cleans up its state during destruction
         * anyway.
         */
        if (!g_source_is_destroyed(&ctx->source)) {
            g_source_remove_poll(&ctx->source, &old_node->pfd);
        }
    }

    if (new_node) {
        g_source_add_poll(&ctx->source, &new_node->pfd);
    }
}

static void fdmon_poll_gsource_prepare(AioContext *ctx)
{
    /* Do nothing */
}

static bool fdmon_poll_gsource_check(AioContext *ctx)
{
    AioHandler *node;
    bool result = false;

    /*
     * We have to walk very carefully in case aio_set_fd_handler is
     * called while we're walking.
     */
    qemu_lockcnt_inc(&ctx->list_lock);

    QLIST_FOREACH_RCU(node, &ctx->aio_handlers, node) {
        int revents = node->pfd.revents & node->pfd.events;

        if (revents & (G_IO_IN | G_IO_HUP | G_IO_ERR) && node->io_read) {
            result = true;
            break;
        }
        if (revents & (G_IO_OUT | G_IO_ERR) && node->io_write) {
            result = true;
            break;
        }
    }

    qemu_lockcnt_dec(&ctx->list_lock);

    return result;
}

static void fdmon_poll_gsource_dispatch(AioContext *ctx,
                                        AioHandlerList *ready_list)
{
    AioHandler *node;

    QLIST_FOREACH_RCU(node, &ctx->aio_handlers, node) {
        int revents = node->pfd.revents;

        if (revents) {
            aio_add_ready_handler(ready_list, node, revents);
        }
    }
}

const FDMonOps fdmon_poll_ops = {
    .update = fdmon_poll_update,
    .wait = fdmon_poll_wait,
    .need_wait = aio_poll_disabled,
    .gsource_prepare = fdmon_poll_gsource_prepare,
    .gsource_check = fdmon_poll_gsource_check,
    .gsource_dispatch = fdmon_poll_gsource_dispatch,
};

void fdmon_poll_downgrade(AioContext *ctx)
{
    AioHandler *node;

    ctx->fdmon_ops = &fdmon_poll_ops;

    QLIST_FOREACH_RCU(node, &ctx->aio_handlers, node) {
        if (!QLIST_IS_INSERTED(node, node_deleted) && node->pfd.events) {
            g_source_add_poll(&ctx->source, &node->pfd);
        }
    }
}
