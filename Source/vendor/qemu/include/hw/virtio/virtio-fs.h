/*
 * In-process VirtIO-FS device (host POSIX / macOS APFS backend)
 *
 * Copyright (c) 2026 Virtual Aero Glass Contributors
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or
 * (at your option) any later version.  See the COPYING file in the
 * top-level directory.
 */

#ifndef QEMU_VIRTIO_FS_H
#define QEMU_VIRTIO_FS_H

#include "qemu/queue.h"
#include "qemu/thread.h"

/*
 * Pure POSIX/FUSE 7.31+ backend definitions.
 * Kept decoupled from VirtIODevice/QOM/BQL so unit tests can link
 * hw/virtio/virtio-fs-posix.c directly against libqemuutil.
 */

#define VIRTIO_FS_DEFAULT_NUM_REQUEST_QUEUES 4
#define VIRTIO_FS_MAX_REQUEST_QUEUES         8
#define VIRTIO_FS_DEFAULT_QUEUE_SIZE         1024
#define VIRTIO_FS_DEFAULT_NUM_WORKERS        16
#define VIRTIO_FS_MAX_WORKERS                64
#define VIRTIO_FS_HIPRIO_WORKERS             2
#define VIRTIO_FS_MAX_SPINNERS               2
#define VIRTIO_FS_SPIN_BUDGET_NS             25000LL /* 25 us bounded spin */
#define VIRTIO_FS_INLINE_RW_MAX_BYTES        (64U * 1024U)
#define VIRTIO_FS_INLINE_RW_STALL_NS         2000000LL   /* 2 ms */
#define VIRTIO_FS_INLINE_RW_BACKOFF_NS       100000000LL /* 100 ms */
#define VIRTIO_FS_DEFAULT_MAX_WRITE          (1024U * 1024U)
#define VIRTIO_FS_MAX_ALLOWED_WRITE          (4U * 1024U * 1024U)
#define VIRTIO_FS_REVOKED_GRACE_MS           3000LL

#define VIRTIO_FS_OPCODE_STATS_MAX           64
#define VIRTIO_FS_LATENCY_BUCKETS            6
#define VIRTIO_FS_STAGE_BUCKETS              24

typedef struct VirtIOFSStageStat {
    uint64_t count;
    uint64_t total_ns;
    uint64_t max_ns;
    uint64_t buckets[VIRTIO_FS_STAGE_BUCKETS];
} VirtIOFSStageStat;

typedef struct VirtIOFSStageSummary {
    uint64_t count;
    double avg_us;
    double p99_us;
    double max_us;
} VirtIOFSStageSummary;

typedef struct VirtIOFSPosix VirtIOFSPosix;

typedef struct VirtIOFSShareSpec {
    const char *name;
    const char *path;
    bool read_only;
} VirtIOFSShareSpec;

typedef struct VirtIOFSShareSnapshot {
    char *name;
    char *path;
    bool read_only;
    bool case_sensitive;
    uint32_t slot_id;
    uint64_t root_nodeid;
} VirtIOFSShareSnapshot;

typedef struct VirtIOFSUpdateResult {
    uint64_t generation;
    uint32_t count;
    uint32_t revoked_pending;
} VirtIOFSUpdateResult;

typedef struct VirtIOFSOpcodeStat {
    uint32_t opcode;
    const char *name;
    uint64_t count;
    uint64_t errors;
    uint64_t bytes;
    uint64_t total_ns;
    uint64_t max_ns;
} VirtIOFSOpcodeStat;

typedef struct VirtIOFSStatsSnapshot {
    uint64_t generation;
    bool fuse_initialized;
    uint64_t inflight_reqs;
    uint64_t max_inflight_reqs;
    uint64_t active_inodes;
    uint64_t active_handles;
    uint64_t active_dir_handles;
    uint64_t tier1_fd_count;
    uint64_t tier1_fd_limit;
    uint64_t tier1_fd_hits;
    uint64_t tier1_fd_misses;
    uint64_t tier1_fd_evictions;
    uint64_t tier2_fd_count;
    uint64_t tier2_fd_limit;
    uint64_t tier2_fd_hits;
    uint64_t tier2_fd_misses;
    uint64_t tier2_fd_evictions;
    uint64_t latency_buckets[VIRTIO_FS_LATENCY_BUCKETS];
    VirtIOFSOpcodeStat opcodes[VIRTIO_FS_OPCODE_STATS_MAX];
} VirtIOFSStatsSnapshot;

typedef struct VirtIOFSPosixConfig {
    uint32_t max_write;          /* 0 -> VIRTIO_FS_DEFAULT_MAX_WRITE */
    uint32_t fd_budget_override; /* 0 -> derive from RLIMIT_NOFILE - 512 */
    int64_t revoked_grace_ms;    /* <= 0 -> VIRTIO_FS_REVOKED_GRACE_MS */
} VirtIOFSPosixConfig;

/* Lifecycle */
VirtIOFSPosix *virtio_fs_posix_new(const VirtIOFSPosixConfig *cfg);
void virtio_fs_posix_free(VirtIOFSPosix *fs);

/*
 * Reset FUSE session state (closes all open handles, dir handles, and
 * non-root inodes; keeps active ShareSlots intact for the next boot/mount).
 */
void virtio_fs_posix_reset_session(VirtIOFSPosix *fs);

/*
 * Atomically replace active ShareSlots (0 <-> N, N -> M, rw -> ro).
 * Returns 0 on success or -errno (and sets *err_msg if non-NULL, caller g_free).
 */
int virtio_fs_posix_update_shares(VirtIOFSPosix *fs,
                                  const VirtIOFSShareSpec *specs,
                                  size_t count,
                                  VirtIOFSUpdateResult *out_res,
                                  char **err_msg);

/*
 * Snapshot active shares (caller frees array + strings via
 * virtio_fs_posix_free_share_snapshots).
 */
VirtIOFSShareSnapshot *virtio_fs_posix_query_shares(VirtIOFSPosix *fs,
                                                    size_t *out_count);
void virtio_fs_posix_free_share_snapshots(VirtIOFSShareSnapshot *snaps,
                                          size_t count);

/*
 * Reap revoked ShareSlots whose handles have drained or whose grace deadline
 * expired (or all revoked slots immediately when force == true).
 * Returns the number of revoked slots still awaiting drain.
 */
uint32_t virtio_fs_posix_reap_revoked(VirtIOFSPosix *fs, bool force);

/*
 * Process one FUSE request directly on scatter-gather buffers.
 * out_sg / out_num: guest -> host (fuse_in_header + args + write payload)
 * in_sg  / in_num : host -> guest (fuse_out_header + reply payload)
 * Returns total bytes written into in_sg (0 for no-reply opcodes like FORGET).
 */
size_t virtio_fs_posix_handle_req(VirtIOFSPosix *fs,
                                  const struct iovec *out_sg,
                                  unsigned int out_num,
                                  const struct iovec *in_sg,
                                  unsigned int in_num);

/* Query telemetry counters (optionally resetting counters after capture). */
void virtio_fs_posix_get_stats(VirtIOFSPosix *fs,
                               VirtIOFSStatsSnapshot *out,
                               bool reset);

/* Monotonic nanosecond clock shared across device & POSIX backend */
int64_t virtio_fs_now_ns(void);

/* Lock-free per-stage latency recording & p99/avg/max summary */
void virtio_fs_stage_record(VirtIOFSStageStat *st, int64_t elapsed_ns);
void virtio_fs_stage_snapshot(VirtIOFSStageStat *st,
                              VirtIOFSStageSummary *out,
                              bool reset);

/*
 * Fast-path classifier for virtio_fs_handle_vq(): returns true iff the
 * request in out_sg can safely execute inline under BQL without blocking
 * on disk/network I/O or serializing concurrent bursts.
 */
bool virtio_fs_posix_is_fast_inline(VirtIOFSPosix *fs,
                                    const struct iovec *out_sg,
                                    unsigned int out_num,
                                    bool vq_idle,
                                    bool allow_inline_rw,
                                    bool *out_is_rw);

/*
 * Dedicated fixed-size pthread worker pool with intrusive lock-free-polled
 * queue, bounded adaptive spin (0% idle CPU), and RCU thread hooks.
 */
typedef struct VirtIOFSWorkNode {
    struct VirtIOFSWorkNode *next;
} VirtIOFSWorkNode;

typedef void (*VirtIOFSWorkFn)(VirtIOFSWorkNode *node, void *opaque);
typedef void (*VirtIOFSThreadHook)(void);
typedef struct VirtIOFSWorkerPool VirtIOFSWorkerPool;

VirtIOFSWorkerPool *virtio_fs_pool_new(const char *name_prefix,
                                       uint32_t num_threads,
                                       uint32_t max_spinners,
                                       int64_t spin_budget_ns,
                                       VirtIOFSWorkFn work_fn,
                                       void *opaque,
                                       VirtIOFSThreadHook on_thread_start,
                                       VirtIOFSThreadHook on_thread_exit);
void virtio_fs_pool_push(VirtIOFSWorkerPool *pool, VirtIOFSWorkNode *node);
void virtio_fs_pool_free(VirtIOFSWorkerPool *pool);

/* Wire translation & PUA helpers (also exported for unit testing) */
int32_t virtio_fs_darwin_errno_to_linux(int host_errno);
int virtio_fs_linux_oflags_to_darwin(uint32_t linux_flags,
                                     bool *out_wants_write);
const char *virtio_fs_opcode_name(uint32_t opcode);

/*
 * PUA mapping helpers:
 * - guest_to_host: validates component safety (no '/', '\0', '.', '..').
 *   When is_create == true, rejects raw Windows-illegal ASCII chars with -EINVAL.
 *   Decodes valid U+F000|ch PUA sequences back to host ASCII.
 *   Returns g_malloc'd NUL-terminated string, or NULL with *linux_err set.
 * - host_to_guest: NFC-normalizes valid UTF-8 non-ASCII names and maps
 *   Windows-illegal ASCII chars to U+F000|ch. Returns g_malloc'd string.
 */
char *virtio_fs_pua_guest_to_host(const char *guest_name,
                                  size_t len,
                                  bool is_create,
                                  int32_t *linux_err);
char *virtio_fs_pua_host_to_guest(const char *host_name,
                                  size_t len,
                                  size_t *out_len);

#ifndef VIRTIO_FS_POSIX_ONLY

#include "hw/virtio/virtio.h"
#include "qom/object.h"
#include "qemu/timer.h"

#define TYPE_VIRTIO_FS "virtio-fs-device"
OBJECT_DECLARE_SIMPLE_TYPE(VirtIOFS, VIRTIO_FS)

typedef struct VirtIOFSConf {
    char *tag;
    char *shares_file;
    uint16_t num_request_queues;
    uint16_t queue_size;
    uint16_t num_workers;
    uint32_t max_write;
} VirtIOFSConf;

typedef struct VirtIOFSReq VirtIOFSReq;

struct VirtIOFS {
    VirtIODevice parent;
    VirtIOFSConf conf;

    VirtQueue *hiprio_vq;
    VirtQueue **req_vqs;

    VirtIOFSPosix *posix;

    VirtIOFSWorkerPool *req_pool;
    VirtIOFSWorkerPool *hiprio_pool;

    QemuMutex worker_lock;
    QemuCond worker_idle_cond;
    uint32_t workers_active;
    bool resetting;
    uint64_t reset_epoch;

    QemuMutex complete_lock;
    QSIMPLEQ_HEAD(, VirtIOFSReq) completed_list;
    bool bh_scheduled;
    QEMUBH *complete_bh;

    QEMUTimer *revoked_reap_timer;
    int64_t inline_rw_backoff_until_ns;

    /* Lock-free per-stage pipeline latency telemetry */
    uint64_t inline_fastpath_reqs;
    uint64_t direct_complete_reqs;
    VirtIOFSStageStat stage_dispatch_queue;
    VirtIOFSStageStat stage_posix_exec;
    VirtIOFSStageStat stage_bh_complete;
    VirtIOFSStageStat stage_bh_wait;
    VirtIOFSStageStat stage_bh_push;

    QLIST_ENTRY(VirtIOFS) next;
};

#endif /* !VIRTIO_FS_POSIX_ONLY */

#endif /* QEMU_VIRTIO_FS_H */
