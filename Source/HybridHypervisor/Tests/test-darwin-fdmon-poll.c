/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Live Darwin fdmon-poll regression tests.  From the repository root:
 *
 * clang -Wall -Wextra -Werror -ISource/vendor/qemu/include Source/HybridHypervisor/Tests/test-darwin-fdmon-poll.c $(pkg-config --cflags --libs glib-2.0) -o /tmp/test-darwin-fdmon-poll
 * /tmp/test-darwin-fdmon-poll
 */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <glib.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* Use QEMU's lists without a configured QEMU build. */
#include "qemu/queue.h"
#define QEMU_OSDEP_H
#define QEMU_MAIN_LOOP_H
#define QEMU_TIMER_H
#define AIO_POSIX_H
#define QEMU_RCU_QUEUE_H
#define QLIST_FOREACH_RCU QLIST_FOREACH
#define SCALE_MS 1000000
#define NANOSECONDS_PER_SECOND 1000000000LL
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
/* MIN comes from GLib. */

typedef struct AioContext AioContext;
typedef struct AioHandler AioHandler;
typedef QLIST_HEAD(, AioHandler) AioHandlerList;
typedef void IOHandler(void *);
typedef struct Notifier {
    void (*notify)(struct Notifier *, void *);
} Notifier;
typedef unsigned QemuLockCnt;

struct AioHandler {
    GPollFD pfd;
    IOHandler *io_read;
    IOHandler *io_write;
    void *opaque;
    QLIST_ENTRY(AioHandler) node, node_ready, node_deleted;
};

typedef struct FDMonOps {
    void (*update)(AioContext *, AioHandler *, AioHandler *);
    int (*wait)(AioContext *, AioHandlerList *, int64_t);
    bool (*need_wait)(AioContext *);
    void (*gsource_prepare)(AioContext *);
    bool (*gsource_check)(AioContext *);
    void (*gsource_dispatch)(AioContext *, AioHandlerList *);
} FDMonOps;

struct AioContext {
    GSource source;
    AioHandlerList aio_handlers;
    const FDMonOps *fdmon_ops;
    QemuLockCnt list_lock;
    Notifier notifier;
};

static AioContext main_ctx, other_ctx;
static AioContext *test_main_ctx = &main_ctx;

static AioContext *qemu_get_aio_context(void)
{
    return test_main_ctx;
}

#define qemu_lockcnt_inc(count) (++*(count))
#define qemu_lockcnt_dec(count) (--*(count))
#define qemu_thread_atexit_add(notifier) ((void)(notifier))
#define fdmon_epoll_try_upgrade(ctx, nfds) false

static bool aio_poll_disabled(AioContext *ctx G_GNUC_UNUSED)
{
    return true;
}

static void aio_add_ready_handler(AioHandlerList *ready_list, AioHandler *node,
                                  int revents)
{
    QLIST_SAFE_REMOVE(node, node_ready);
    node->pfd.revents = revents;
    QLIST_INSERT_HEAD(ready_list, node, node_ready);
}

static int qemu_timeout_ns_to_ms(int64_t ns)
{
    int64_t ms;

    if (ns < 0) {
        return -1;
    }
    if (!ns) {
        return 0;
    }
    ms = DIV_ROUND_UP(ns, SCALE_MS);
    return MIN(ms, INT32_MAX);
}

/* Observe the actual calls, including which limit triggered a fallback. */
static struct {
    unsigned qemu_calls;
    guint nfds;
    int64_t timeout;
    unsigned native_calls;
    int native_errno;
    int native_ms;
    unsigned rechecks;
    bool inject_nval_once;
} spy;

static int qemu_poll_ns(GPollFD *fds, guint nfds, int64_t timeout)
{
    spy.qemu_calls++;
    spy.nfds = nfds;
    spy.timeout = timeout;
    return g_poll(fds, nfds, qemu_timeout_ns_to_ms(timeout));
}

static int native_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
    int ret;

    if (spy.inject_nval_once) {
        spy.inject_nval_once = false;
        g_assert_cmpuint(nfds, >, 0);
        for (nfds_t i = 0; i < nfds; i++) {
            fds[i].revents = 0;
        }
        fds[0].revents = POLLNVAL;
        ret = 1;
        errno = 0;
    } else {
        ret = poll(fds, nfds, timeout);
    }

    spy.native_calls++;
    spy.native_errno = ret < 0 ? errno : 0;
    spy.native_ms = timeout;
    return ret;
}

static int recheck_poll(GPollFD *fds, guint nfds, int timeout)
{
    spy.rechecks++;
    g_assert_cmpint(timeout, ==, 0);
    return g_poll(fds, nfds, timeout);
}

void fdmon_poll_downgrade(AioContext *ctx);
#define poll native_poll
#define g_poll recheck_poll
/* QEMU's cleanup and GSource callbacks have unused parameters. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-parameter"
#include "../../vendor/qemu/util/fdmon-poll.c"
#pragma clang diagnostic pop
#undef g_poll
#undef poll

/* Mirror aio-posix.c for handlers without io_poll or busy polling. */
static void aio_set_fd_handler(AioContext *ctx, AioHandler *node, int fd,
                               IOHandler *io_read, IOHandler *io_write,
                               void *opaque)
{
    node->pfd.fd = fd;
    node->io_read = io_read;
    node->io_write = io_write;
    node->opaque = opaque;
    node->pfd.events = (io_read ? G_IO_IN | G_IO_HUP | G_IO_ERR : 0);
    node->pfd.events |= (io_write ? G_IO_OUT | G_IO_ERR : 0);
    QLIST_INSERT_HEAD(&ctx->aio_handlers, node, node);
}

static bool aio_dispatch_handler(AioContext *ctx, AioHandler *node)
{
    bool progress = false;
    int revents = node->pfd.revents & node->pfd.events;

    node->pfd.revents = 0;
    if (!QLIST_IS_INSERTED(node, node_deleted) &&
        (revents & (G_IO_IN | G_IO_HUP | G_IO_ERR)) && node->io_read) {
        node->io_read(node->opaque);
        if (node->opaque != &ctx->notifier) {
            progress = true;
        }
    }
    if (!QLIST_IS_INSERTED(node, node_deleted) &&
        (revents & (G_IO_OUT | G_IO_ERR)) && node->io_write) {
        node->io_write(node->opaque);
        progress = true;
    }
    return progress;
}

typedef struct {
    unsigned reads, writes;
} Callbacks;

static void on_read(void *opaque)
{
    Callbacks *calls = opaque;

    calls->reads++;
}

static void on_write(void *opaque)
{
    Callbacks *calls = opaque;

    calls->writes++;
}

/* Verify exact read and write callback counts independently. */
static int check_wait_rw(AioContext *ctx, int fd, int events, int64_t timeout,
                         int expected_ret, unsigned expected_reads,
                         unsigned expected_writes)
{
    AioHandlerList ready = QLIST_HEAD_INITIALIZER(ready);
    AioHandler node = { 0 };
    Callbacks calls = { 0 };
    int ret, saved_errno, revents;

    aio_set_fd_handler(ctx, &node, fd, events & POLLIN ? on_read : NULL,
                       events & POLLOUT ? on_write : NULL, &calls);
    memset(&spy, 0, sizeof(spy));
    ret = fdmon_poll_wait(ctx, &ready, timeout);
    saved_errno = errno;
    g_assert_cmpint(ret, ==, expected_ret);
    revents = node.pfd.revents;
    if (ret > 0) {
        g_assert_true(QLIST_FIRST(&ready) == &node);
        QLIST_REMOVE(&node, node_ready);
        g_assert_cmpint(aio_dispatch_handler(ctx, &node), ==,
                        (expected_reads > 0 || expected_writes > 0));
    } else if (ret < 0) {
        g_assert_cmpint(saved_errno, ==, EBADF);
    }
    g_assert_true(QLIST_EMPTY(&ready));
    g_assert_cmpuint(calls.reads, ==, expected_reads);
    g_assert_cmpuint(calls.writes, ==, expected_writes);
    QLIST_REMOVE(&node, node);
    return revents;
}

static int check_wait(AioContext *ctx, int fd, int events, int64_t timeout,
                      int expected_ret)
{
    return check_wait_rw(ctx, fd, events, timeout, expected_ret,
                         expected_ret > 0 && (events & POLLIN) ? 1 : 0,
                         expected_ret > 0 && (events & POLLOUT) ? 1 : 0);
}

static void check_qemu_poll(guint nfds, int64_t timeout)
{
    g_assert_cmpuint(spy.qemu_calls, ==, 1);
    g_assert_cmpuint(spy.nfds, ==, nfds);
    g_assert_cmpint(spy.timeout, ==, timeout);
    g_assert_cmpuint(spy.rechecks, ==, 0);
}

static void check_native_poll(int timeout_ms, unsigned rechecks)
{
    g_assert_cmpuint(spy.native_calls, ==, 1);
    g_assert_cmpint(spy.native_errno, ==, 0);
    g_assert_cmpint(spy.native_ms, ==, timeout_ms);
    g_assert_cmpuint(spy.qemu_calls, ==, 0);
    g_assert_cmpuint(spy.rechecks, ==, rechecks);
}

static void fill_buffer(int fd)
{
    static const char data[16384];
    struct pollfd pfd = { .fd = fd, .events = POLLOUT };
    gint64 deadline = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;
    int flags;

    g_assert_no_errno(flags = fcntl(fd, F_GETFL));
    g_assert_no_errno(fcntl(fd, F_SETFL, flags | O_NONBLOCK));
    do {
        ssize_t n = write(fd, data, sizeof(data));

        if (n < 0) {
            int ret;

            g_assert_cmpint(errno, ==, EAGAIN);
            /* TCP ACKs can free space after the first EAGAIN. */
            g_assert_no_errno(ret = poll(&pfd, 1, 50));
            if (!ret) {
                return;
            }
            g_assert_cmphex(pfd.revents, ==, POLLOUT);
        } else {
            g_assert_cmpint(n, >, 0);
        }
    } while (g_get_monotonic_time() < deadline);
    g_error("send buffer did not fill");
}

static int check_hangup_rw(int fd, short events, unsigned expected_reads,
                           unsigned expected_writes)
{
    struct pollfd pfd = { .fd = fd, .events = events };
    bool combined = (events & (POLLIN | POLLOUT)) == (POLLIN | POLLOUT);
    int revents;

    g_assert_cmpint(poll(&pfd, 1, 0), ==, 1);
    g_assert_cmphex(pfd.revents & (POLLHUP | POLLOUT), ==, POLLHUP);
    revents = check_wait_rw(&main_ctx, fd, events, 5 * SCALE_MS, 1,
                            expected_reads, expected_writes);
    check_native_poll(5, combined ? 1 : 0);
    if (combined) {
        g_assert_cmphex(revents & G_IO_IN, ==, expected_reads ? G_IO_IN : 0);
        g_assert_cmphex(revents & G_IO_OUT, ==,
                        expected_writes ? G_IO_OUT : 0);
    } else {
        g_assert_cmphex(revents & (G_IO_HUP | G_IO_ERR), ==,
                        G_IO_HUP | G_IO_ERR);
    }
    return pfd.revents;
}

static int check_hangup(int fd, short events)
{
    return check_hangup_rw(fd, events, (events & POLLIN) ? 1 : 0,
                           (events & POLLOUT) ? 1 : 0);
}

static void test_pipe(void)
{
    int fds[2];

    g_assert_no_errno(pipe(fds));
    fill_buffer(fds[1]);
    close(fds[0]);
    check_hangup(fds[1], POLLOUT);
    close(fds[1]);
}

static void test_unix(void)
{
    int fds[2];

    g_assert_no_errno(socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
    fill_buffer(fds[0]);
    close(fds[1]);
    check_hangup(fds[0], POLLOUT);
    check_hangup(fds[0], POLLIN | POLLOUT);
    close(fds[0]);
}

static void tcp_pair(int fds[2])
{
    struct sockaddr_in addr = {
        .sin_len = sizeof(addr),
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    socklen_t len = sizeof(addr);
    int listener;
    int size = 8192;

    g_assert_no_errno(listener = socket(AF_INET, SOCK_STREAM, 0));
    g_assert_no_errno(setsockopt(listener, SOL_SOCKET, SO_RCVBUF,
                                &size, sizeof(size)));
    g_assert_no_errno(bind(listener, (struct sockaddr *)&addr, len));
    g_assert_no_errno(getsockname(listener, (struct sockaddr *)&addr, &len));
    g_assert_no_errno(listen(listener, 1));
    g_assert_no_errno(fds[0] = socket(AF_INET, SOCK_STREAM, 0));
    g_assert_no_errno(setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF,
                                &size, sizeof(size)));
    g_assert_no_errno(connect(fds[0], (struct sockaddr *)&addr, len));
    g_assert_no_errno(fds[1] = accept(listener, NULL, NULL));
    close(listener);
}

static void wait_for_peer_close(int fd, short events)
{
    struct pollfd pfd = { .fd = fd, .events = events };
    gint64 deadline = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;

    do {
        int ret = poll(&pfd, 1, 100);

        if (ret < 0 && errno == EINTR) {
            continue;
        }
        g_assert_cmpint(ret, >=, 0);
        if (ret && (pfd.revents & POLLHUP)) {
            return;
        }
    } while (g_get_monotonic_time() < deadline);
    g_error("timed out waiting for peer close (events %#x, revents %#x)",
            events, pfd.revents);
}

static void test_tcp_fin(void)
{
    int fds[2];
    struct pollfd writer;
    char byte;

    tcp_pair(fds);
    fill_buffer(fds[0]);
    /* Observe FIN before close() can discard unread data and send a reset. */
    g_assert_no_errno(shutdown(fds[1], SHUT_WR));
    wait_for_peer_close(fds[0], POLLIN);
    /* Refill any send-window space freed by the peer's FIN/ACK. */
    fill_buffer(fds[0]);
    g_assert_cmpint(recv(fds[0], &byte, 1, MSG_PEEK | MSG_DONTWAIT), ==, 0);
    /* Peer only closed its write side while our send buffer is full: read only. */
    check_hangup_rw(fds[0], POLLIN | POLLOUT, 1, 0);

    /*
     * Probe POLLOUT alone at FIN too.  A write-only watch may remain
     * blocked until the peer also closes its read side.
     */
    writer = (struct pollfd) { .fd = fds[0], .events = POLLOUT };
    g_assert_no_errno(poll(&writer, 1, 0));
    g_assert_cmphex(writer.revents & POLLOUT, ==, 0);
    if (writer.revents & POLLHUP) {
        check_hangup(fds[0], POLLOUT);
    }
    g_assert_no_errno(close(fds[1]));
    wait_for_peer_close(fds[0], POLLOUT);
    check_hangup(fds[0], POLLOUT);
    check_hangup(fds[0], POLLIN | POLLOUT);
    close(fds[0]);
}

static void test_tcp_rst(void)
{
    struct linger reset = { .l_onoff = 1, .l_linger = 0 };
    int fds[2];
    char byte;

    tcp_pair(fds);
    fill_buffer(fds[0]);
    g_assert_no_errno(setsockopt(fds[1], SOL_SOCKET, SO_LINGER,
                                &reset, sizeof(reset)));
    g_assert_no_errno(close(fds[1]));
    wait_for_peer_close(fds[0], POLLOUT);
    check_hangup(fds[0], POLLOUT);
    check_hangup(fds[0], POLLIN | POLLOUT);
    /* Consume the pending socket error only after both dispatch checks. */
    g_assert_cmpint(recv(fds[0], &byte, 1, MSG_DONTWAIT), ==, -1);
    g_assert_cmpint(errno, ==, ECONNRESET);
    close(fds[0]);
}

static void check_writable_half_close(int fds[2])
{
    struct pollfd reader = { .fd = fds[1], .events = POLLIN };
    int revents;
    char byte;

    g_assert_no_errno(shutdown(fds[1], SHUT_WR));
    /* Waiting for output would return immediately on an empty socket. */
    wait_for_peer_close(fds[0], POLLIN);
    revents = check_hangup(fds[0], POLLIN | POLLOUT);
    g_assert_cmphex(revents & POLLIN, ==, POLLIN);
    g_assert_cmpint(write(fds[0], "x", 1), ==, 1);
    g_assert_cmpint(poll(&reader, 1, 2000), ==, 1);
    g_assert_cmpint(recv(fds[1], &byte, 1, MSG_DONTWAIT), ==, 1);
    g_assert_cmpint(byte, ==, 'x');
    close(fds[0]);
    close(fds[1]);
}

static void test_unix_half_close(void)
{
    int fds[2];

    g_assert_no_errno(socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
    check_writable_half_close(fds);
}

static void test_unix_half_close_directional(void)
{
    int fds[2];
    char byte = 0;

    /* Peer SHUT_WR with full send buffer -> readable EOF only, no spurious write. */
    g_assert_no_errno(socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
    fill_buffer(fds[0]);
    g_assert_no_errno(shutdown(fds[1], SHUT_WR));
    check_hangup_rw(fds[0], POLLIN | POLLOUT, 1, 0);
    g_assert_cmpint(write(fds[0], "x", 1), ==, -1);
    g_assert_cmpint(errno, ==, EAGAIN);
    close(fds[0]);
    close(fds[1]);

    /* Local SHUT_WR with no incoming data -> writable/EPIPE only, no spurious read. */
    g_assert_no_errno(socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
    g_assert_no_errno(shutdown(fds[0], SHUT_WR));
    check_hangup_rw(fds[0], POLLIN | POLLOUT, 0, 1);
    g_assert_cmpint(recv(fds[0], &byte, 1, MSG_DONTWAIT), ==, -1);
    g_assert_cmpint(errno, ==, EAGAIN);
    close(fds[0]);
    close(fds[1]);
}

static void test_tcp_half_close(void)
{
    int fds[2];

    tcp_pair(fds);
    check_writable_half_close(fds);
}

typedef struct {
    int fd;
    unsigned delay_ms;
} DelayedWriteArgs;

static void *delayed_write_ms(void *opaque)
{
    DelayedWriteArgs *args = opaque;

    g_usleep(args->delay_ms * 1000UL);
    g_assert_cmpint(write(args->fd, "x", 1), ==, 1);
    return NULL;
}

static void run_idle_pollnval_case(int idle_fd, bool inject_nval)
{
    AioHandlerList ready = QLIST_HEAD_INITIALIZER(ready);
    AioHandler idle_node = { 0 };
    AioHandler pipe_node = { 0 };
    Callbacks idle_calls = { 0 };
    Callbacks pipe_calls = { 0 };
    int pfds[2];
    DelayedWriteArgs args;
    pthread_t writer;
    gint64 start, elapsed;
    int ret;

    g_assert_no_errno(pipe(pfds));
    if (idle_fd >= 0) {
        aio_set_fd_handler(&main_ctx, &idle_node, idle_fd, on_read, NULL,
                           &idle_calls);
    }
    aio_set_fd_handler(&main_ctx, &pipe_node, pfds[0], on_read, NULL,
                       &pipe_calls);

    args = (DelayedWriteArgs) { .fd = pfds[1], .delay_ms = 150 };
    memset(&spy, 0, sizeof(spy));
    spy.inject_nval_once = inject_nval;
    start = g_get_monotonic_time();
    g_assert_cmpint(pthread_create(&writer, NULL, delayed_write_ms, &args),
                    ==, 0);
    ret = fdmon_poll_wait(&main_ctx, &ready, 5 * NANOSECONDS_PER_SECOND);
    elapsed = g_get_monotonic_time() - start;
    g_assert_cmpint(pthread_join(writer, NULL), ==, 0);

    g_assert_cmpint(ret, ==, 1);
    g_assert_cmpuint(spy.native_calls, ==, 1);
    g_assert_cmpint(spy.native_ms, ==, 1000);
    g_assert_cmpuint(spy.rechecks, ==, 1);
    g_assert_cmpuint(spy.qemu_calls, ==, 1);
    g_assert_cmpuint(spy.nfds, ==, idle_fd >= 0 ? 2 : 1);
    g_assert_cmpint(spy.timeout, ==, NANOSECONDS_PER_SECOND);
    g_assert_cmpint(elapsed, >=, 100 * 1000);
    g_assert_true(QLIST_FIRST(&ready) == &pipe_node);
    QLIST_REMOVE(&pipe_node, node_ready);
    g_assert_true(QLIST_EMPTY(&ready));
    g_assert_true(aio_dispatch_handler(&main_ctx, &pipe_node));
    g_assert_cmpuint(pipe_calls.reads, ==, 1);
    g_assert_cmpuint(idle_calls.reads, ==, 0);
    g_test_message("idle POLLNVAL (%s) blocked %.1f ms",
                   idle_fd >= 0 ? "/dev/tty" : "injected", elapsed / 1000.0);

    QLIST_REMOVE(&pipe_node, node);
    if (idle_fd >= 0) {
        QLIST_REMOVE(&idle_node, node);
    }
    close(pfds[0]);
    close(pfds[1]);
}

static void test_idle_pollnval(void)
{
    int tty_fd;

    /* Deterministic fallback check even when no controlling /dev/tty exists. */
    run_idle_pollnval_case(-1, true);

    tty_fd = open("/dev/tty", O_RDWR | O_NONBLOCK);
    if (tty_fd >= 0) {
        struct pollfd pfd = { .fd = tty_fd, .events = POLLIN };
        GPollFD gpfd = { .fd = tty_fd, .events = G_IO_IN };

        if (poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLNVAL) &&
            g_poll(&gpfd, 1, 0) == 0) {
            run_idle_pollnval_case(tty_fd, false);
        } else {
            g_test_message("/dev/tty not idle POLLNVAL; deterministic check ran");
        }
        close(tty_fd);
    } else {
        g_assert_cmpint(errno, ==, ENXIO);
        g_test_message("no controlling /dev/tty (ENXIO); deterministic check ran");
    }
}

static void test_dev_null(void)
{
    struct pollfd pfd;
    int fd;
    int revents;

    g_assert_no_errno(fd = open("/dev/null", O_RDWR));
    pfd = (struct pollfd) { .fd = fd, .events = POLLIN | POLLOUT };
    g_assert_cmpint(poll(&pfd, 1, 0), ==, 1);
    g_assert_cmphex(pfd.revents, ==, POLLNVAL);

    revents = check_wait(&main_ctx, fd, POLLIN, -1, 1);
    check_native_poll(1000, 1);
    g_assert_cmphex(revents, ==, G_IO_IN);
    revents = check_wait(&main_ctx, fd, POLLOUT, -1, 1);
    check_native_poll(1000, 1);
    g_assert_cmphex(revents, ==, G_IO_OUT);

    g_assert_no_errno(close(fd));
    check_wait(&main_ctx, fd, POLLIN, -1, -1);
    check_native_poll(1000, 1);
}

static void check_fd_limit(unsigned count, int64_t timeout)
{
    AioHandler *padding = g_new0(AioHandler, count - 1);
    int fds[2];

    g_assert_no_errno(pipe(fds));
    g_assert_cmpint(write(fds[1], "x", 1), ==, 1);
    for (unsigned i = 0; i < count - 1; i++) {
        padding[i].pfd = (GPollFD) { .fd = -1, .events = G_IO_IN };
        QLIST_INSERT_HEAD(&main_ctx.aio_handlers, &padding[i], node);
    }
    check_wait(&main_ctx, fds[0], POLLIN, timeout, 1);
    check_qemu_poll(count, NANOSECONDS_PER_SECOND);
    if (count > OPEN_MAX) {
        g_assert_cmpuint(spy.native_calls, ==, 0);
    } else {
        g_assert_cmpuint(spy.native_calls, ==, 1);
        g_assert_cmpint(spy.native_errno, ==, EINVAL);
    }
    QLIST_INIT(&main_ctx.aio_handlers);
    g_free(padding);
    close(fds[0]);
    close(fds[1]);
}

static void test_open_max(void)
{
    check_fd_limit(OPEN_MAX + 1, -1);
    check_fd_limit(OPEN_MAX + 1, 5 * NANOSECONDS_PER_SECOND);
}

static void test_rlimit(void)
{
    pid_t pid;
    int status;
    unsigned count = MIN((unsigned)FD_SETSIZE + 1, (unsigned)OPEN_MAX);

    g_assert_no_errno(pid = fork());
    if (!pid) {
        struct rlimit limit;

        g_assert_no_errno(getrlimit(RLIMIT_NOFILE, &limit));
        limit.rlim_cur = 64;
        g_assert_no_errno(setrlimit(RLIMIT_NOFILE, &limit));
        check_fd_limit(count, -1);
        _exit(0);
    }
    g_assert_cmpint(waitpid(pid, &status, 0), ==, pid);
    g_assert_true(WIFEXITED(status));
    g_assert_cmpint(WEXITSTATUS(status), ==, 0);
}

static void test_other_context(void)
{
    int fds[2];
    DelayedWriteArgs args;
    pthread_t writer;
    gint64 start, elapsed;

    g_assert_no_errno(pipe(fds));
    args = (DelayedWriteArgs) { .fd = fds[1], .delay_ms = 1250 };
    start = g_get_monotonic_time();
    g_assert_cmpint(pthread_create(&writer, NULL, delayed_write_ms, &args),
                    ==, 0);
    check_wait(&other_ctx, fds[0], POLLIN, -1, 1);
    elapsed = g_get_monotonic_time() - start;
    check_qemu_poll(1, -1);
    g_assert_cmpuint(spy.native_calls, ==, 0);
    g_assert_cmpint(elapsed, >=, 1150 * 1000);
    g_assert_cmpint(pthread_join(writer, NULL), ==, 0);
    g_test_message("IOThread waited %.1f ms", elapsed / 1000.0);

    /* The read callback counts invocations without consuming the byte. */
    check_wait(&other_ctx, fds[0], POLLIN, 5 * NANOSECONDS_PER_SECOND, 1);
    check_qemu_poll(1, 5 * NANOSECONDS_PER_SECOND);
    g_assert_cmpuint(spy.native_calls, ==, 0);
    close(fds[0]);
    close(fds[1]);
}

static void test_main_context(void)
{
    int fds[2];
    gint64 start, elapsed;

    g_assert_no_errno(pipe(fds));
    check_wait(&main_ctx, fds[0], POLLIN, 0, 0);
    check_qemu_poll(1, 0);
    g_assert_cmpuint(spy.native_calls, ==, 0);
    check_wait(&main_ctx, fds[0], POLLIN, 2 * SCALE_MS, 0);
    check_qemu_poll(1, 2 * SCALE_MS);
    g_assert_cmpuint(spy.native_calls, ==, 0);

    start = g_get_monotonic_time();
    check_wait(&main_ctx, fds[0], POLLIN, -1, 0);
    elapsed = g_get_monotonic_time() - start;
    check_native_poll(1000, 0);
    g_test_message("watchdog returned after %.1f ms", elapsed / 1000.0);
    g_assert_cmpint(elapsed, >=, 900 * 1000);
    g_assert_cmpint(elapsed, <=, 2500 * 1000);
    close(fds[0]);
    close(fds[1]);
}

int main(int argc, char **argv)
{
    int ret;

    g_test_init(&argc, &argv, NULL);
    /* Fail a broken infinite wait even if the watchdog regresses. */
    alarm(20);
    g_test_add_func("/darwin/pipe", test_pipe);
    g_test_add_func("/darwin/unix", test_unix);
    g_test_add_func("/darwin/unix-half-close", test_unix_half_close);
    g_test_add_func("/darwin/unix-half-close-directional",
                    test_unix_half_close_directional);
    g_test_add_func("/darwin/tcp-fin", test_tcp_fin);
    g_test_add_func("/darwin/tcp-rst", test_tcp_rst);
    g_test_add_func("/darwin/tcp-half-close", test_tcp_half_close);
    g_test_add_func("/darwin/dev-null", test_dev_null);
    g_test_add_func("/darwin/idle-pollnval", test_idle_pollnval);
    g_test_add_func("/darwin/open-max", test_open_max);
    g_test_add_func("/darwin/rlimit", test_rlimit);
    g_test_add_func("/darwin/other-context", test_other_context);
    g_test_add_func("/darwin/main-context", test_main_context);
    ret = g_test_run();
    pollfds_cleanup(NULL, NULL);
    return ret;
}
