/*
 * In-process VirtIO-FS device (VirtIODevice, worker pools, QMP control)
 *
 * Copyright (c) 2026 Virtual Aero Glass Contributors
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or
 * (at your option) any later version.  See the COPYING file in the
 * top-level directory.
 */

#include "qemu/osdep.h"
#include "standard-headers/linux/fuse.h"
#include "standard-headers/linux/virtio_fs.h"
#include "qemu/iov.h"
#include "qapi/error.h"
#include "qapi/qapi-commands-virtio.h"
#include "qobject/qdict.h"
#include "qobject/qjson.h"
#include "qobject/qlist.h"
#include "qobject/qobject.h"
#include "hw/core/qdev-properties.h"
#include "hw/virtio/virtio-access.h"
#include "hw/virtio/virtio-fs.h"
#include "migration/vmstate.h"
#include "qemu/error-report.h"
#include "qemu/main-loop.h"
#include "qemu/module.h"
#include "qemu/rcu.h"
#include "qemu/timer.h"

/*
 * VirtIOFSReq MUST keep VirtQueueElement as its very first field because
 * virtqueue_pop(vq, sizeof(VirtIOFSReq)) allocates and returns a pointer
 * that callers cast between VirtQueueElement* and VirtIOFSReq*.
 */
struct VirtIOFSReq {
    VirtQueueElement elem;
    VirtIOFS *fs;
    VirtQueue *vq;
    uint16_t vq_idx;
    bool is_hiprio;
    bool executed;
    uint64_t reset_epoch;
    size_t in_len;
    int64_t vq_pop_ns;
    int64_t worker_start_ns;
    int64_t worker_done_ns;
    VirtIOFSWorkNode work_node;
    QSIMPLEQ_ENTRY(VirtIOFSReq) next;
};

/* Protected by BQL (realize/unrealize/QMP all execute under BQL). */
static QLIST_HEAD(, VirtIOFS) virtio_fs_devices =
    QLIST_HEAD_INITIALIZER(virtio_fs_devices);

static void virtio_fs_revoked_reap_cb(void *opaque)
{
    VirtIOFS *fs = opaque;
    uint32_t remaining;

    if (!fs->posix) {
        return;
    }

    remaining = virtio_fs_posix_reap_revoked(fs->posix, false);
    if (remaining > 0) {
        timer_mod(fs->revoked_reap_timer,
                  qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + 250);
    }
}

static void virtio_fs_schedule_revoked_reap(VirtIOFS *fs, uint32_t pending)
{
    if (pending > 0 && fs->revoked_reap_timer) {
        timer_mod(fs->revoked_reap_timer,
                  qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + 250);
    }
}

/*
 * Complete a batch of finished requests while holding the BQL (called either
 * from virtio_fs_complete_bh on the main loop OR directly from an RCU-registered
 * worker thread after a non-blocking bql_trylock()).
 */
static void virtio_fs_complete_batch_bql(VirtIOFS *fs,
                                         QSIMPLEQ_HEAD(, VirtIOFSReq) *batch,
                                         bool is_direct)
{
    VirtIODevice *vdev = VIRTIO_DEVICE(fs);
    QSIMPLEQ_HEAD(, VirtIOFSReq) done_batch = QSIMPLEQ_HEAD_INITIALIZER(done_batch);
    VirtIOFSReq *req;
    uint64_t notify_mask = 0;
    uint64_t cur_epoch;
    bool is_resetting;
    int64_t t_bh_start, t_bh_done;
    uint16_t i;

    g_assert(bql_locked());

    t_bh_start = virtio_fs_now_ns();
    is_resetting = qatomic_read(&fs->resetting);
    cur_epoch = qatomic_read(&fs->reset_epoch);

    while ((req = QSIMPLEQ_FIRST(batch)) != NULL) {
        QSIMPLEQ_REMOVE_HEAD(batch, next);
        if (is_resetting || req->reset_epoch != cur_epoch) {
            virtqueue_detach_element(req->vq, &req->elem, 0);
            g_free(req);
            continue;
        }
        virtqueue_push(req->vq, &req->elem, req->in_len);
        if (req->vq_idx < 64) {
            notify_mask |= (1ULL << req->vq_idx);
        } else {
            virtio_notify(vdev, req->vq);
        }
        QSIMPLEQ_INSERT_TAIL(&done_batch, req, next);
    }

    if (notify_mask) {
        if (notify_mask & 1ULL) {
            virtio_notify(vdev, fs->hiprio_vq);
        }
        for (i = 0; i < fs->conf.num_request_queues; i++) {
            if (notify_mask & (1ULL << (i + 1))) {
                virtio_notify(vdev, fs->req_vqs[i]);
            }
        }
    }

    t_bh_done = virtio_fs_now_ns();
    while ((req = QSIMPLEQ_FIRST(&done_batch)) != NULL) {
        QSIMPLEQ_REMOVE_HEAD(&done_batch, next);
        if (req->executed) {
            if (is_direct) {
                qatomic_inc(&fs->direct_complete_reqs);
            }
            virtio_fs_stage_record(&fs->stage_bh_wait,
                                   t_bh_start - req->worker_done_ns);
            virtio_fs_stage_record(&fs->stage_bh_push,
                                   t_bh_done - t_bh_start);
            virtio_fs_stage_record(&fs->stage_bh_complete,
                                   t_bh_done - req->worker_done_ns);
        }
        g_free(req);
    }
}

static void virtio_fs_complete_bh(void *opaque)
{
    VirtIOFS *fs = opaque;
    QSIMPLEQ_HEAD(, VirtIOFSReq) batch = QSIMPLEQ_HEAD_INITIALIZER(batch);

    qemu_mutex_lock(&fs->complete_lock);
    QSIMPLEQ_CONCAT(&batch, &fs->completed_list);
    fs->bh_scheduled = false;
    qemu_mutex_unlock(&fs->complete_lock);

    if (!QSIMPLEQ_EMPTY(&batch)) {
        virtio_fs_complete_batch_bql(fs, &batch, false);
    }
}

static inline void virtio_fs_worker_finish(VirtIOFS *fs)
{
    uint32_t prev = qatomic_fetch_dec(&fs->workers_active);
    g_assert(prev > 0);
    smp_mb__after_rmw();
    if (prev == 1 && unlikely(qatomic_load_acquire(&fs->resetting))) {
        qemu_mutex_lock(&fs->worker_lock);
        if (qatomic_read(&fs->workers_active) == 0 &&
            qatomic_read(&fs->resetting)) {
            qemu_cond_broadcast(&fs->worker_idle_cond);
        }
        qemu_mutex_unlock(&fs->worker_lock);
    }
}

static void virtio_fs_enqueue_bh_completion(VirtIOFS *fs, VirtIOFSReq *req)
{
    bool schedule_bh = false;

    qemu_mutex_lock(&fs->complete_lock);
    QSIMPLEQ_INSERT_TAIL(&fs->completed_list, req, next);
    if (!fs->bh_scheduled && !qatomic_read(&fs->resetting)) {
        fs->bh_scheduled = true;
        schedule_bh = true;
    }
    qemu_mutex_unlock(&fs->complete_lock);

    if (schedule_bh) {
        qemu_bh_schedule(fs->complete_bh);
    }
}

static void virtio_fs_worker_fn(VirtIOFSWorkNode *node, void *user_data)
{
    VirtIOFSReq *req = container_of(node, VirtIOFSReq, work_node);
    VirtIOFS *fs = user_data;
    int64_t t_start = virtio_fs_now_ns();

    if (!qatomic_read(&fs->resetting) &&
        req->reset_epoch == qatomic_read(&fs->reset_epoch)) {
        int64_t t_done;

        req->worker_start_ns = t_start;
        req->in_len = virtio_fs_posix_handle_req(fs->posix,
                                                 req->elem.out_sg,
                                                 req->elem.out_num,
                                                 req->elem.in_sg,
                                                 req->elem.in_num);
        t_done = virtio_fs_now_ns();
        req->worker_done_ns = t_done;
        req->executed = true;

        virtio_fs_stage_record(&fs->stage_dispatch_queue,
                               t_start - req->vq_pop_ns);
        virtio_fs_stage_record(&fs->stage_posix_exec,
                               t_done - t_start);
    } else {
        req->in_len = 0;
        req->executed = false;
    }

    /*
     * Non-blocking direct completion: try to grab BQL without EVER blocking
     * (so virtio_fs_drain_queues() waiting on worker_idle_cond under BQL can
     * NEVER deadlock). When BQL is free, push + virtio_notify directly from
     * this RCU-registered worker thread with ~0us bh-wait.
     */
    if (req->executed && !qatomic_load_acquire(&fs->resetting) &&
        bql_trylock()) {
        DeviceState *dev = DEVICE(fs);
        if (!qatomic_read(&fs->resetting) &&
            !dev->mem_reentrancy_guard.engaged_in_io) {
            QSIMPLEQ_HEAD(, VirtIOFSReq) batch = QSIMPLEQ_HEAD_INITIALIZER(batch);

            qemu_mutex_lock(&fs->complete_lock);
            QSIMPLEQ_CONCAT(&batch, &fs->completed_list);
            if (fs->bh_scheduled) {
                fs->bh_scheduled = false;
                if (fs->complete_bh) {
                    qemu_bh_cancel(fs->complete_bh);
                }
            }
            qemu_mutex_unlock(&fs->complete_lock);

            QSIMPLEQ_INSERT_TAIL(&batch, req, next);
            dev->mem_reentrancy_guard.engaged_in_io = true;
            virtio_fs_complete_batch_bql(fs, &batch, true);
            dev->mem_reentrancy_guard.engaged_in_io = false;
            bql_unlock();
            virtio_fs_worker_finish(fs);
            return;
        }
        bql_unlock();
    }

    virtio_fs_enqueue_bh_completion(fs, req);
    virtio_fs_worker_finish(fs);
}

/*
 * vCPU-safe drain: NEVER calls AIO_WAIT_WHILE (which asserts
 * in_aio_context_home_thread() when triggered from a vCPU thread writing
 * device_status = 0). Workers ONLY ever use non-blocking bql_trylock(),
 * never blocking bql_lock(), so waiting on worker_idle_cond under BQL
 * cannot deadlock.
 */
static void virtio_fs_drain_queues(VirtIOFS *fs, bool keep_resetting)
{
    QSIMPLEQ_HEAD(, VirtIOFSReq) leftover = QSIMPLEQ_HEAD_INITIALIZER(leftover);
    VirtIOFSReq *req;

    qemu_mutex_lock(&fs->worker_lock);
    qatomic_set_mb(&fs->resetting, true);
    qatomic_set(&fs->reset_epoch, fs->reset_epoch + 1);
    while (qatomic_read(&fs->workers_active) > 0) {
        qemu_cond_wait(&fs->worker_idle_cond, &fs->worker_lock);
    }
    qemu_mutex_unlock(&fs->worker_lock);

    if (fs->complete_bh) {
        qemu_bh_cancel(fs->complete_bh);
    }

    qemu_mutex_lock(&fs->complete_lock);
    QSIMPLEQ_CONCAT(&leftover, &fs->completed_list);
    fs->bh_scheduled = false;
    qemu_mutex_unlock(&fs->complete_lock);

    while ((req = QSIMPLEQ_FIRST(&leftover)) != NULL) {
        QSIMPLEQ_REMOVE_HEAD(&leftover, next);
        virtqueue_detach_element(req->vq, &req->elem, 0);
        g_free(req);
    }

    if (!keep_resetting) {
        qemu_mutex_lock(&fs->worker_lock);
        qatomic_set_mb(&fs->resetting, false);
        qemu_mutex_unlock(&fs->worker_lock);
    }
}

static void virtio_fs_handle_vq(VirtIODevice *vdev, VirtQueue *vq)
{
    VirtIOFS *fs = VIRTIO_FS(vdev);
    bool is_hiprio = (vq == fs->hiprio_vq);
    VirtIOFSWorkerPool *pool = is_hiprio ? fs->hiprio_pool : fs->req_pool;
    uint16_t vq_idx = virtio_get_queue_index(vq);
    uint64_t epoch = qatomic_read(&fs->reset_epoch);
    QSIMPLEQ_HEAD(, VirtIOFSReq) inline_done = QSIMPLEQ_HEAD_INITIALIZER(inline_done);
    bool need_inline_notify = false;
    VirtIOFSReq *req;

    if (qatomic_read(&fs->resetting) || !vdev->started) {
        return;
    }

    while ((req = virtqueue_pop(vq, sizeof(VirtIOFSReq))) != NULL) {
        bool vq_idle;
        bool allow_inline_rw;
        bool is_rw = false;

        req->fs = fs;
        req->vq = vq;
        req->vq_idx = vq_idx;
        req->is_hiprio = is_hiprio;
        req->executed = false;
        req->reset_epoch = epoch;
        req->in_len = 0;
        req->vq_pop_ns = virtio_fs_now_ns();

        /*
         * Safe inline fast-path: bypasses worker pool + BH hops for
         * pure-memory FUSE ops and QD1 local-share GETATTR/LOOKUP/small R/W
         * (<= 64 KiB, cached FD, non-O_SYNC, with adaptive stall backoff).
         */
        vq_idle = (qatomic_read(&fs->workers_active) == 0 &&
                   virtio_queue_empty(vq));
        allow_inline_rw = (req->vq_pop_ns >= fs->inline_rw_backoff_until_ns);
        if (virtio_fs_posix_is_fast_inline(fs->posix,
                                           req->elem.out_sg, req->elem.out_num,
                                           vq_idle, allow_inline_rw, &is_rw)) {
            int64_t t_done;
            int64_t exec_ns;

            req->worker_start_ns = req->vq_pop_ns;
            req->in_len = virtio_fs_posix_handle_req(fs->posix,
                                                     req->elem.out_sg,
                                                     req->elem.out_num,
                                                     req->elem.in_sg,
                                                     req->elem.in_num);
            t_done = virtio_fs_now_ns();
            exec_ns = t_done - req->worker_start_ns;
            req->worker_done_ns = t_done;
            req->executed = true;

            if (is_rw && unlikely(exec_ns > VIRTIO_FS_INLINE_RW_STALL_NS)) {
                fs->inline_rw_backoff_until_ns =
                    t_done + VIRTIO_FS_INLINE_RW_BACKOFF_NS;
            }

            virtio_fs_stage_record(&fs->stage_dispatch_queue, 0);
            virtio_fs_stage_record(&fs->stage_posix_exec, exec_ns);
            qatomic_inc(&fs->inline_fastpath_reqs);

            virtqueue_push(vq, &req->elem, req->in_len);
            QSIMPLEQ_INSERT_TAIL(&inline_done, req, next);
            need_inline_notify = true;
            continue;
        }

        qatomic_inc(&fs->workers_active);
        virtio_fs_pool_push(pool, &req->work_node);
    }

    if (need_inline_notify) {
        int64_t t_done;

        virtio_notify(vdev, vq);
        t_done = virtio_fs_now_ns();
        while ((req = QSIMPLEQ_FIRST(&inline_done)) != NULL) {
            int64_t push_ns = t_done - req->worker_done_ns;

            QSIMPLEQ_REMOVE_HEAD(&inline_done, next);
            virtio_fs_stage_record(&fs->stage_bh_wait, 0);
            virtio_fs_stage_record(&fs->stage_bh_push, push_ns);
            virtio_fs_stage_record(&fs->stage_bh_complete, push_ns);
            g_free(req);
        }
    }
}

static void virtio_fs_get_config(VirtIODevice *vdev, uint8_t *config)
{
    VirtIOFS *fs = VIRTIO_FS(vdev);
    struct virtio_fs_config fscfg = {};

    if (fs->conf.tag) {
        memcpy((char *)fscfg.tag, fs->conf.tag,
               MIN(strlen(fs->conf.tag), sizeof(fscfg.tag)));
    }
    virtio_stl_p(vdev, &fscfg.num_request_queues, fs->conf.num_request_queues);
    memcpy(config, &fscfg, sizeof(fscfg));
}

static uint64_t virtio_fs_get_features(VirtIODevice *vdev,
                                       uint64_t features,
                                       Error **errp)
{
    virtio_add_feature(&features, VIRTIO_F_VERSION_1);
    virtio_add_feature(&features, VIRTIO_RING_F_INDIRECT_DESC);
    virtio_add_feature(&features, VIRTIO_RING_F_EVENT_IDX);
    return features;
}

static void virtio_fs_reset(VirtIODevice *vdev)
{
    VirtIOFS *fs = VIRTIO_FS(vdev);

    virtio_fs_drain_queues(fs, false);
    if (fs->posix) {
        virtio_fs_posix_reset_session(fs->posix);
    }
}

static int virtio_fs_set_status(VirtIODevice *vdev, uint8_t status)
{
    VirtIOFS *fs = VIRTIO_FS(vdev);
    uint16_t i;

    if (status & VIRTIO_CONFIG_S_DRIVER_OK) {
        /* Kick any buffers that may have been queued before DRIVER_OK */
        if (fs->hiprio_vq && !virtio_queue_empty(fs->hiprio_vq)) {
            virtio_fs_handle_vq(vdev, fs->hiprio_vq);
        }
        for (i = 0; i < fs->conf.num_request_queues; i++) {
            if (fs->req_vqs[i] && !virtio_queue_empty(fs->req_vqs[i])) {
                virtio_fs_handle_vq(vdev, fs->req_vqs[i]);
            }
        }
    } else if (vdev->status & VIRTIO_CONFIG_S_DRIVER_OK) {
        virtio_fs_drain_queues(fs, false);
    }
    return 0;
}

static bool virtio_fs_load_shares_file(VirtIOFS *fs, const char *path,
                                       Error **errp)
{
    g_autofree char *contents = NULL;
    gsize length = 0;
    GError *gerr = NULL;
    QObject *root = NULL;
    QList *list = NULL;
    QListEntry *entry;
    GArray *specs = NULL;
    GPtrArray *owned_strs = NULL;
    VirtIOFSUpdateResult res = {};
    char *backend_err = NULL;
    int rc;

    if (!g_file_get_contents(path, &contents, &length, &gerr)) {
        error_setg(errp, "virtio-fs: cannot read shares-file '%s': %s",
                   path, gerr ? gerr->message : "I/O error");
        g_clear_error(&gerr);
        return false;
    }

    root = qobject_from_json(contents, errp);
    if (!root) {
        return false;
    }

    if (qobject_type(root) == QTYPE_QLIST) {
        list = qobject_to(QList, root);
    } else if (qobject_type(root) == QTYPE_QDICT) {
        QDict *dict = qobject_to(QDict, root);
        QObject *shares_obj = qdict_get(dict, "shares");
        if (!shares_obj || qobject_type(shares_obj) != QTYPE_QLIST) {
            error_setg(errp, "virtio-fs: shares-file '%s' missing 'shares' array",
                       path);
            qobject_unref(root);
            return false;
        }
        list = qobject_to(QList, shares_obj);
    } else {
        error_setg(errp, "virtio-fs: shares-file '%s' must be JSON object or array",
                   path);
        qobject_unref(root);
        return false;
    }

    specs = g_array_new(FALSE, TRUE, sizeof(VirtIOFSShareSpec));
    owned_strs = g_ptr_array_new_with_free_func(g_free);

    QLIST_FOREACH_ENTRY(list, entry) {
        QDict *item = qobject_to(QDict, qlist_entry_obj(entry));
        const char *name;
        const char *spath;
        bool ro;
        VirtIOFSShareSpec spec;

        if (!item) {
            error_setg(errp, "virtio-fs: shares-file '%s' entry must be JSON object",
                       path);
            goto fail;
        }
        name = qdict_get_try_str(item, "name");
        spath = qdict_get_try_str(item, "path");
        ro = qdict_get_try_bool(item, "readonly", false);
        if (!name || !spath) {
            error_setg(errp, "virtio-fs: shares-file '%s' entry requires 'name' and 'path'",
                       path);
            goto fail;
        }

        spec.name = g_strdup(name);
        spec.path = g_strdup(spath);
        spec.read_only = ro;
        g_ptr_array_add(owned_strs, (gpointer)spec.name);
        g_ptr_array_add(owned_strs, (gpointer)spec.path);
        g_array_append_val(specs, spec);
    }

    rc = virtio_fs_posix_update_shares(fs->posix,
                                       (const VirtIOFSShareSpec *)specs->data,
                                       specs->len, &res, &backend_err);
    if (rc < 0) {
        error_setg(errp, "virtio-fs: failed to load shares-file '%s': %s",
                   path, backend_err ? backend_err : g_strerror(-rc));
        g_free(backend_err);
        goto fail;
    }

    g_array_unref(specs);
    g_ptr_array_unref(owned_strs);
    qobject_unref(root);
    return true;

fail:
    if (specs) {
        g_array_unref(specs);
    }
    if (owned_strs) {
        g_ptr_array_unref(owned_strs);
    }
    qobject_unref(root);
    return false;
}

static void virtio_fs_device_realize(DeviceState *dev, Error **errp)
{
    VirtIODevice *vdev = VIRTIO_DEVICE(dev);
    VirtIOFS *fs = VIRTIO_FS(dev);
    VirtIOFSPosixConfig pcfg = {};
    size_t tag_len;
    uint16_t i;

    if (!fs->conf.tag || fs->conf.tag[0] == '\0') {
        g_free(fs->conf.tag);
        fs->conf.tag = g_strdup("vag_shares");
    }
    tag_len = strlen(fs->conf.tag);
    if (tag_len > sizeof_field(struct virtio_fs_config, tag)) {
        error_setg(errp, "virtio-fs: tag property must be %zu bytes or less",
                   sizeof_field(struct virtio_fs_config, tag));
        return;
    }

    if (fs->conf.num_request_queues == 0 ||
        fs->conf.num_request_queues > VIRTIO_FS_MAX_REQUEST_QUEUES) {
        error_setg(errp, "virtio-fs: num-request-queues must be between 1 and %u",
                   VIRTIO_FS_MAX_REQUEST_QUEUES);
        return;
    }

    if (!is_power_of_2(fs->conf.queue_size) ||
        fs->conf.queue_size < 16 ||
        fs->conf.queue_size > VIRTQUEUE_MAX_SIZE) {
        error_setg(errp, "virtio-fs: queue-size must be a power of 2 in [16, %u]",
                   VIRTQUEUE_MAX_SIZE);
        return;
    }

    if (fs->conf.num_workers == 0 ||
        fs->conf.num_workers > VIRTIO_FS_MAX_WORKERS) {
        error_setg(errp, "virtio-fs: num-workers must be between 1 and %u",
                   VIRTIO_FS_MAX_WORKERS);
        return;
    }

    if (fs->conf.max_write < 4096 ||
        fs->conf.max_write > VIRTIO_FS_MAX_ALLOWED_WRITE) {
        error_setg(errp, "virtio-fs: max-write must be between 4096 and %u",
                   VIRTIO_FS_MAX_ALLOWED_WRITE);
        return;
    }

    pcfg.max_write = fs->conf.max_write;
    pcfg.revoked_grace_ms = VIRTIO_FS_REVOKED_GRACE_MS;
    fs->posix = virtio_fs_posix_new(&pcfg);
    if (!fs->posix) {
        error_setg(errp, "virtio-fs: failed to initialize POSIX backend");
        return;
    }

    if (fs->conf.shares_file && fs->conf.shares_file[0] != '\0') {
        if (!virtio_fs_load_shares_file(fs, fs->conf.shares_file, errp)) {
            goto err_posix;
        }
    }

    qemu_mutex_init(&fs->worker_lock);
    qemu_cond_init(&fs->worker_idle_cond);
    qemu_mutex_init(&fs->complete_lock);
    QSIMPLEQ_INIT(&fs->completed_list);
    fs->workers_active = 0;
    fs->resetting = false;
    fs->reset_epoch = 1;
    fs->bh_scheduled = false;

    fs->req_pool = virtio_fs_pool_new("vfs-req", fs->conf.num_workers,
                                      VIRTIO_FS_MAX_SPINNERS,
                                      VIRTIO_FS_SPIN_BUDGET_NS,
                                      virtio_fs_worker_fn, fs,
                                      rcu_register_thread,
                                      rcu_unregister_thread);
    fs->hiprio_pool = virtio_fs_pool_new("vfs-hi", VIRTIO_FS_HIPRIO_WORKERS,
                                         0, 0,
                                         virtio_fs_worker_fn, fs,
                                         rcu_register_thread,
                                         rcu_unregister_thread);

    fs->complete_bh = qemu_bh_new_guarded(virtio_fs_complete_bh, fs,
                                          &dev->mem_reentrancy_guard);
    fs->revoked_reap_timer = timer_new_ms(QEMU_CLOCK_REALTIME,
                                          virtio_fs_revoked_reap_cb, fs);

    virtio_init(vdev, VIRTIO_ID_FS, sizeof(struct virtio_fs_config));

    fs->hiprio_vq = virtio_add_queue(vdev, fs->conf.queue_size,
                                     virtio_fs_handle_vq);
    fs->req_vqs = g_new0(VirtQueue *, fs->conf.num_request_queues);
    for (i = 0; i < fs->conf.num_request_queues; i++) {
        fs->req_vqs[i] = virtio_add_queue(vdev, fs->conf.queue_size,
                                          virtio_fs_handle_vq);
    }

    QLIST_INSERT_HEAD(&virtio_fs_devices, fs, next);
    return;

err_posix:
    virtio_fs_posix_free(fs->posix);
    fs->posix = NULL;
}

static void virtio_fs_device_unrealize(DeviceState *dev)
{
    VirtIODevice *vdev = VIRTIO_DEVICE(dev);
    VirtIOFS *fs = VIRTIO_FS(dev);
    uint16_t i;

    QLIST_REMOVE(fs, next);

    virtio_fs_drain_queues(fs, true);

    if (fs->revoked_reap_timer) {
        timer_free(fs->revoked_reap_timer);
        fs->revoked_reap_timer = NULL;
    }
    if (fs->complete_bh) {
        qemu_bh_delete(fs->complete_bh);
        fs->complete_bh = NULL;
    }
    if (fs->hiprio_pool) {
        virtio_fs_pool_free(fs->hiprio_pool);
        fs->hiprio_pool = NULL;
    }
    if (fs->req_pool) {
        virtio_fs_pool_free(fs->req_pool);
        fs->req_pool = NULL;
    }

    virtio_delete_queue(fs->hiprio_vq);
    for (i = 0; i < fs->conf.num_request_queues; i++) {
        virtio_delete_queue(fs->req_vqs[i]);
    }
    g_free(fs->req_vqs);
    fs->req_vqs = NULL;
    virtio_cleanup(vdev);

    if (fs->posix) {
        virtio_fs_posix_free(fs->posix);
        fs->posix = NULL;
    }

    qemu_mutex_destroy(&fs->complete_lock);
    qemu_cond_destroy(&fs->worker_idle_cond);
    qemu_mutex_destroy(&fs->worker_lock);
}

/* QMP device lookup helper (runs under BQL). */
static VirtIOFS *virtio_fs_find_device(const char *id, Error **errp)
{
    VirtIOFS *fs;

    if (!id || id[0] == '\0') {
        VirtIOFS *first = QLIST_FIRST(&virtio_fs_devices);
        if (!first) {
            error_setg(errp, "No virtio-fs device realized");
            return NULL;
        }
        if (QLIST_NEXT(first, next) != NULL) {
            error_setg(errp, "Multiple virtio-fs devices present; specify 'id'");
            return NULL;
        }
        return first;
    }

    QLIST_FOREACH(fs, &virtio_fs_devices, next) {
        DeviceState *dev = DEVICE(fs);
        Object *parent = OBJECT(fs)->parent;
        g_autofree char *cpath = object_get_canonical_path(OBJECT(fs));
        g_autofree char *ppath = parent ? object_get_canonical_path(parent) : NULL;

        if ((dev->id && strcmp(dev->id, id) == 0) ||
            (fs->conf.tag && strcmp(fs->conf.tag, id) == 0) ||
            (cpath && strcmp(cpath, id) == 0) ||
            (ppath && strcmp(ppath, id) == 0)) {
            return fs;
        }
        if (parent && object_dynamic_cast(parent, TYPE_DEVICE)) {
            DeviceState *pdev = DEVICE(parent);
            if (pdev->id && strcmp(pdev->id, id) == 0) {
                return fs;
            }
        }
    }

    error_setg(errp, "virtio-fs device '%s' not found", id);
    return NULL;
}

VirtioFSUpdateSharesResult *qmp_virtiofs_update_shares(const char *id,
                                                       VirtioFSShareList *shares,
                                                       Error **errp)
{
    VirtIOFS *fs = virtio_fs_find_device(id, errp);
    VirtioFSShareList *node;
    GArray *specs;
    VirtIOFSUpdateResult res = {};
    VirtioFSUpdateSharesResult *qres;
    char *backend_err = NULL;
    int rc;

    if (!fs) {
        return NULL;
    }

    specs = g_array_new(FALSE, TRUE, sizeof(VirtIOFSShareSpec));
    for (node = shares; node != NULL; node = node->next) {
        VirtIOFSShareSpec s = {
            .name = node->value->name,
            .path = node->value->path,
            .read_only = node->value->has_readonly ? node->value->readonly : false,
        };
        g_array_append_val(specs, s);
    }

    rc = virtio_fs_posix_update_shares(fs->posix,
                                       (const VirtIOFSShareSpec *)specs->data,
                                       specs->len, &res, &backend_err);
    g_array_unref(specs);
    if (rc < 0) {
        error_setg(errp, "%s", backend_err ? backend_err : g_strerror(-rc));
        g_free(backend_err);
        return NULL;
    }

    virtio_fs_schedule_revoked_reap(fs, res.revoked_pending);

    qres = g_new0(VirtioFSUpdateSharesResult, 1);
    qres->generation = res.generation;
    qres->count = res.count;
    qres->revoked_pending = res.revoked_pending;
    return qres;
}

VirtioFSShareInfoList *qmp_query_virtiofs_shares(const char *id, Error **errp)
{
    VirtIOFS *fs = virtio_fs_find_device(id, errp);
    VirtIOFSShareSnapshot *snaps;
    size_t count = 0;
    size_t i;
    VirtioFSShareInfoList *head = NULL;
    VirtioFSShareInfoList **tail = &head;

    if (!fs) {
        return NULL;
    }

    snaps = virtio_fs_posix_query_shares(fs->posix, &count);
    for (i = 0; i < count; i++) {
        VirtioFSShareInfo *info = g_new0(VirtioFSShareInfo, 1);
        info->name = g_strdup(snaps[i].name);
        info->path = g_strdup(snaps[i].path);
        info->readonly = snaps[i].read_only;
        info->case_sensitive = snaps[i].case_sensitive;
        info->slot_id = snaps[i].slot_id;
        info->root_nodeid = snaps[i].root_nodeid;
        QAPI_LIST_APPEND(tail, info);
    }
    virtio_fs_posix_free_share_snapshots(snaps, count);
    return head;
}

VirtioFSStats *qmp_query_virtiofs_stats(const char *id,
                                        bool has_reset, bool reset,
                                        Error **errp)
{
    VirtIOFS *fs = virtio_fs_find_device(id, errp);
    VirtIOFSStatsSnapshot snap = {};
    VirtIOFSStageSummary st_dispatch = {};
    VirtIOFSStageSummary st_posix = {};
    VirtIOFSStageSummary st_bh_complete = {};
    VirtIOFSStageSummary st_bh_wait = {};
    VirtIOFSStageSummary st_bh_push = {};
    bool do_reset = has_reset && reset;
    VirtioFSStats *out;
    uint64List **btail;
    VirtioFSOpcodeStatsList **otail;
    size_t i;

    if (!fs) {
        return NULL;
    }

    virtio_fs_posix_get_stats(fs->posix, &snap, do_reset);
    virtio_fs_stage_snapshot(&fs->stage_dispatch_queue, &st_dispatch, do_reset);
    virtio_fs_stage_snapshot(&fs->stage_posix_exec, &st_posix, do_reset);
    virtio_fs_stage_snapshot(&fs->stage_bh_complete, &st_bh_complete, do_reset);
    virtio_fs_stage_snapshot(&fs->stage_bh_wait, &st_bh_wait, do_reset);
    virtio_fs_stage_snapshot(&fs->stage_bh_push, &st_bh_push, do_reset);

    out = g_new0(VirtioFSStats, 1);
    out->generation = snap.generation;
    out->fuse_initialized = snap.fuse_initialized;
    out->inflight_reqs = snap.inflight_reqs;
    out->max_inflight_reqs = snap.max_inflight_reqs;
    out->active_inodes = snap.active_inodes;
    out->active_handles = snap.active_handles;
    out->active_dir_handles = snap.active_dir_handles;
    out->tier1_fd_count = snap.tier1_fd_count;
    out->tier1_fd_limit = snap.tier1_fd_limit;
    out->tier1_fd_hits = snap.tier1_fd_hits;
    out->tier1_fd_misses = snap.tier1_fd_misses;
    out->tier1_fd_evictions = snap.tier1_fd_evictions;
    out->tier2_fd_count = snap.tier2_fd_count;
    out->tier2_fd_limit = snap.tier2_fd_limit;
    out->tier2_fd_hits = snap.tier2_fd_hits;
    out->tier2_fd_misses = snap.tier2_fd_misses;
    out->tier2_fd_evictions = snap.tier2_fd_evictions;

    out->stage_sample_count = st_bh_complete.count;
    out->inline_fastpath_reqs = do_reset ?
        qatomic_xchg(&fs->inline_fastpath_reqs, 0) :
        qatomic_read(&fs->inline_fastpath_reqs);
    out->direct_complete_reqs = do_reset ?
        qatomic_xchg(&fs->direct_complete_reqs, 0) :
        qatomic_read(&fs->direct_complete_reqs);
    out->dispatch_queue_avg_us = st_dispatch.avg_us;
    out->dispatch_queue_p99_us = st_dispatch.p99_us;
    out->dispatch_queue_max_us = st_dispatch.max_us;
    out->posix_exec_avg_us = st_posix.avg_us;
    out->posix_exec_p99_us = st_posix.p99_us;
    out->posix_exec_max_us = st_posix.max_us;
    out->bh_complete_avg_us = st_bh_complete.avg_us;
    out->bh_complete_p99_us = st_bh_complete.p99_us;
    out->bh_complete_max_us = st_bh_complete.max_us;
    out->bh_wait_avg_us = st_bh_wait.avg_us;
    out->bh_wait_p99_us = st_bh_wait.p99_us;
    out->bh_wait_max_us = st_bh_wait.max_us;
    out->bh_push_avg_us = st_bh_push.avg_us;
    out->bh_push_p99_us = st_bh_push.p99_us;
    out->bh_push_max_us = st_bh_push.max_us;

    btail = &out->latency_buckets;
    for (i = 0; i < VIRTIO_FS_LATENCY_BUCKETS; i++) {
        QAPI_LIST_APPEND(btail, snap.latency_buckets[i]);
    }

    otail = &out->opcodes;
    for (i = 0; i < VIRTIO_FS_OPCODE_STATS_MAX; i++) {
        if (snap.opcodes[i].count == 0) {
            continue;
        }
        VirtioFSOpcodeStats *op = g_new0(VirtioFSOpcodeStats, 1);
        op->opcode = snap.opcodes[i].opcode;
        op->name = g_strdup(snap.opcodes[i].name);
        op->count = snap.opcodes[i].count;
        op->errors = snap.opcodes[i].errors;
        op->bytes = snap.opcodes[i].bytes;
        op->total_ns = snap.opcodes[i].total_ns;
        op->max_ns = snap.opcodes[i].max_ns;
        QAPI_LIST_APPEND(otail, op);
    }
    return out;
}

static const VMStateDescription vmstate_virtio_fs = {
    .name = "virtio-fs",
    .unmigratable = 1,
    .minimum_version_id = 1,
    .version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_VIRTIO_DEVICE,
        VMSTATE_END_OF_LIST()
    },
};

static const Property virtio_fs_properties[] = {
    DEFINE_PROP_STRING("tag", VirtIOFS, conf.tag),
    DEFINE_PROP_STRING("shares-file", VirtIOFS, conf.shares_file),
    DEFINE_PROP_UINT16("num-request-queues", VirtIOFS, conf.num_request_queues,
                       VIRTIO_FS_DEFAULT_NUM_REQUEST_QUEUES),
    DEFINE_PROP_UINT16("queue-size", VirtIOFS, conf.queue_size,
                       VIRTIO_FS_DEFAULT_QUEUE_SIZE),
    DEFINE_PROP_UINT16("num-workers", VirtIOFS, conf.num_workers,
                       VIRTIO_FS_DEFAULT_NUM_WORKERS),
    DEFINE_PROP_UINT32("max-write", VirtIOFS, conf.max_write,
                       VIRTIO_FS_DEFAULT_MAX_WRITE),
};

static void virtio_fs_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    VirtioDeviceClass *vdc = VIRTIO_DEVICE_CLASS(klass);

    device_class_set_props(dc, virtio_fs_properties);
    dc->vmsd = &vmstate_virtio_fs;
    set_bit(DEVICE_CATEGORY_STORAGE, dc->categories);
    vdc->realize = virtio_fs_device_realize;
    vdc->unrealize = virtio_fs_device_unrealize;
    vdc->get_features = virtio_fs_get_features;
    vdc->get_config = virtio_fs_get_config;
    vdc->set_status = virtio_fs_set_status;
    vdc->reset = virtio_fs_reset;
}

static const TypeInfo virtio_fs_info = {
    .name = TYPE_VIRTIO_FS,
    .parent = TYPE_VIRTIO_DEVICE,
    .instance_size = sizeof(VirtIOFS),
    .class_init = virtio_fs_class_init,
};

static void virtio_fs_register_types(void)
{
    type_register_static(&virtio_fs_info);
}

type_init(virtio_fs_register_types)
