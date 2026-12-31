// Standalone host test. Build from the repo root and run from the same directory
// if __FILE__ is relative, so the monitor source checks can find the file.
#undef NDEBUG
#include "engine_abi.h"

#include <assert.h>
#include <ctype.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

_Static_assert(sizeof(EngineCtx) == 54496, "EngineCtx size changed");
_Static_assert(sizeof(EngineCtx) <= CTX_SLOT, "EngineCtx exceeds its slot");
_Static_assert(_Alignof(EngineCtx) == 16 && CTX_SLOT % _Alignof(EngineCtx) == 0, "EngineCtx alignment");
_Static_assert(offsetof(EngineCtx, rmap_limit) == 54480, "rmap_limit moved");
_Static_assert(offsetof(EngineCtx, rmap_limit) ==
               offsetof(EngineCtx, hv_stimer_adopt_pending_exp) + sizeof(((EngineCtx *)0)->hv_stimer_adopt_pending_exp),
               "rmap_limit must follow the previous ABI tail");
_Static_assert(offsetof(EngineCtx, rmap_limit_pad) == 54484, "rmap_limit padding moved");
_Static_assert(offsetof(EngineCtx, stat_rmap_reclaim) == 54488, "stat_rmap_reclaim moved");

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

// Match Monitor/monitor.c's production capacity and slab defaults;
// test_slab_batches() sweeps all batch sizes 1..RMAP_SLAB_CAP.
#ifndef RMAP_NODES
#define RMAP_NODES ((64ULL << 20) / 8)
#endif
#define RMAP_SLAB_CAP 128u
static u32 slab_batch = 64u;
#define RMAP_SLAB_BATCH slab_batch
enum { NCPU = 4, SMALL_LIMIT = 128 };

// Only the free-list link is accessed by the allocator.
typedef struct { u32 next; } RmapNode;
typedef struct {
    u32 lock_depth, read_depth, rmap_slab_cnt;
    u8 held_rmap_alloc_lock;
    u32 rmap_slab[RMAP_SLAB_CAP];
} MonCpu;

static EngineCtx ctx;
static EngineCtx *const c = &ctx, *const c0 = &ctx;
static bool smp;
static _Thread_local MonCpu *me;
static union { MonCpu cpu; unsigned char slot[CTX_SLOT]; } cpus[NCPU];
#undef PRIV_VA
#define PRIV_VA ((uintptr_t)cpus - OFF_MON_CPU)
#define LOCK_REQUIRED() assert(me->lock_depth)
#define LOCK_OR_READ_REQUIRED() assert(me->lock_depth || me->read_depth)

static RmapNode *rmap_nodes;
static u32 rmap_next, rmap_free, rmap_free_count, zap_why;
static pthread_mutex_t alloc_lock = PTHREAD_MUTEX_INITIALIZER;

static void check_pthread(int error) {
    if (error) {
        fprintf(stderr, "pthread: %s\n", strerror(error));
        abort();
    }
}

static void rmap_alloc_lock_acquire(void) {
    if (!smp || me->lock_depth)
        return;
    assert(!me->held_rmap_alloc_lock);
    check_pthread(pthread_mutex_lock(&alloc_lock));
    me->held_rmap_alloc_lock = 1u;
}
static void rmap_alloc_lock_release(void) {
    if (me->held_rmap_alloc_lock) {
        me->held_rmap_alloc_lock = 0;
        check_pthread(pthread_mutex_unlock(&alloc_lock));
    }
}
static u32 view_evict(void);
static bool keepers_release_stale(void);
static void shadow_drop_all(void);
static void stop(u32 reason, u64 arg1, u64 arg2, u64 arg3, u64 arg4);

// Mirror the monitor functions, including the per-CPU slot stride.
enum { MIRROR_FIRST = __LINE__ + 1 };
#define RMAP_LOW 4096u
#define RMAP_HIGH 65536u
#define RMAP_MIN_LIMIT 16u
_Static_assert(RMAP_LOW > MAX_VCPUS * RMAP_SLAB_CAP + 16u, "the slabs can hide the whole margin");

static inline u32 rmap_node_limit(void) {
    u32 limit = c->rmap_limit;
    if (!limit || limit >= RMAP_NODES)
        return (u32)RMAP_NODES;
    return limit < RMAP_MIN_LIMIT ? RMAP_MIN_LIMIT : limit;
}

static inline bool rmap_slab_enabled(void) {
    return smp && !c->global_mon_lock && rmap_node_limit() >= 8u * RMAP_LOW;
}

static void rmap_drain_all_slabs(void) {
    LOCK_REQUIRED();
    u32 ncpus = smp ? c0->vcpu_count : 1u;
    for (u32 cpu = 0; cpu < ncpus; cpu++) {
        MonCpu *m = (MonCpu *)(PRIV_VA + OFF_MON_CPU + (u64)cpu * CTX_SLOT);
        while (m->rmap_slab_cnt) {
            u32 node = m->rmap_slab[--m->rmap_slab_cnt];
            rmap_nodes[node].next = rmap_free;
            rmap_free = node;
            rmap_free_count++;
        }
    }
}

static inline u32 rmap_nodes_free(void) {
    u32 limit = rmap_node_limit();
    return rmap_free_count + (limit > rmap_next ? limit - rmap_next : 0u);
}

static u32 rmap_node_alloc_try(void) {
    LOCK_OR_READ_REQUIRED();
    if (me->rmap_slab_cnt)
        return me->rmap_slab[--me->rmap_slab_cnt];
    rmap_alloc_lock_acquire();
    u32 want = rmap_slab_enabled() ? RMAP_SLAB_BATCH : 1u;
    u32 first = 0, got = 0;
    while (got < want) {
        u32 node = 0;
        if (rmap_free) {
            node = rmap_free;
            rmap_free = rmap_nodes[node].next;
            rmap_free_count--;
        } else if (rmap_next < rmap_node_limit()) {
            node = rmap_next++;
        } else {
            break;
        }
        if (got == 0)
            first = node;
        else if (me->rmap_slab_cnt < RMAP_SLAB_CAP)
            me->rmap_slab[me->rmap_slab_cnt++] = node;
        else {
            rmap_nodes[node].next = rmap_free;
            rmap_free = node;
            rmap_free_count++;
            break;
        }
        got++;
    }
    rmap_alloc_lock_release();
    if (!first && (!smp || me->lock_depth)) {
        rmap_drain_all_slabs();
        if (rmap_free) {
            first = rmap_free;
            rmap_free = rmap_nodes[first].next;
            rmap_free_count--;
        }
    }
    return first;
}

static void rmap_node_free(u32 node) {
    if (!node)
        return;
    if (rmap_slab_enabled() && !me->lock_depth) {
        if (me->rmap_slab_cnt < RMAP_SLAB_CAP) {
            me->rmap_slab[me->rmap_slab_cnt++] = node;
            return;
        }
        rmap_alloc_lock_acquire();
        rmap_nodes[node].next = rmap_free;
        rmap_free = node;
        rmap_free_count++;
        for (u32 k = 0; k < RMAP_SLAB_BATCH && me->rmap_slab_cnt; k++) {
            u32 n = me->rmap_slab[--me->rmap_slab_cnt];
            rmap_nodes[n].next = rmap_free;
            rmap_free = n;
            rmap_free_count++;
        }
        rmap_alloc_lock_release();
        return;
    }
    rmap_alloc_lock_acquire();
    rmap_nodes[node].next = rmap_free;
    rmap_free = node;
    rmap_free_count++;
    rmap_alloc_lock_release();
}

static void rmap_reclaim(void) {
    LOCK_REQUIRED();
    u32 limit = rmap_node_limit();
    u32 low = limit / 8 < RMAP_LOW ? limit / 8 : RMAP_LOW, high = limit / 4 < RMAP_HIGH ? limit / 4 : RMAP_HIGH;
    low = low ? low : 1u;
    high = high > low ? high : low;
    if (rmap_nodes_free() >= low)
        return;
    rmap_drain_all_slabs();
    if (rmap_nodes_free() >= low)
        return;
    c->stat_rmap_reclaim++;
    zap_why = KILL_RECLAIM;
    while (rmap_nodes_free() < high) {
        u32 evicted = view_evict();
        if (evicted == MAX_VIEWS && keepers_release_stale())
            evicted = view_evict();
        if (evicted == MAX_VIEWS)
            break;
    }
    if (rmap_nodes_free() < low)
        shadow_drop_all();
    if (rmap_nodes_free() < low)
        stop(STOP_SHADOW_FULL, 0, 3, rmap_nodes_free(), 0);
}
enum { MIRROR_LAST = __LINE__ - 1 };

// Each view owns a disjoint range of already allocated nodes. Pinned nodes
// become available only on a full drop. Bound the trace to catch retry loops.
static struct {
    u32 views[4], evicted, pinned, released, stopped_at;
    bool stale;
    char calls[16];
    size_t count;
} sim;

static void record(char call) {
    assert(zap_why == KILL_RECLAIM && c->stat_rmap_reclaim == 1);
    assert(sim.count + 1 < sizeof(sim.calls));
    sim.calls[sim.count++] = call;
}

static void release_nodes(u32 count) {
    while (count--) {
        assert(sim.released + 1 < rmap_next);
        rmap_node_free(++sim.released);
    }
}

static u32 view_evict(void) {
    record('E');
    assert(sim.evicted < sizeof(sim.views) / sizeof(sim.views[0]));
    if (sim.stale || !sim.views[sim.evicted])
        return MAX_VIEWS;
    release_nodes(sim.views[sim.evicted]);
    return sim.evicted++;
}

static bool keepers_release_stale(void) {
    record('K');
    bool released = sim.stale;
    sim.stale = false;
    return released;
}

static void shadow_drop_all(void) {
    record('D');
    release_nodes(sim.pinned);
    sim.pinned = 0;
}

static void stop(u32 reason, u64 arg1, u64 arg2, u64 arg3, u64 arg4) {
    record('S');
    assert(reason == STOP_SHADOW_FULL && !arg1 && arg2 == 3 && arg3 == rmap_nodes_free() && !arg4);
    sim.stopped_at = (u32)arg3;
}

static void reset(u32 limit, u32 unused) {
    memset(&sim, 0, sizeof(sim));
    memset(cpus, 0, sizeof(cpus));
    ctx = (EngineCtx){ .vcpu_count = NCPU, .rmap_limit = limit };
    smp = true;
    me = &cpus[0].cpu;
    me->lock_depth = 1;
    rmap_free = rmap_free_count = zap_why = 0;
    assert(unused < rmap_node_limit());
    rmap_next = rmap_node_limit() - unused;
}

static void expect_reclaim(const char *calls, u32 available) {
    rmap_reclaim();
    assert(strcmp(sim.calls, calls) == 0);
    assert(c->stat_rmap_reclaim == (calls[0] != 0));
    assert(rmap_nodes_free() == available);
    assert(me->rmap_slab_cnt == 0);
}

static void test_small_smp(void) {
    reset(SMALL_LIMIT, 0);
    assert(!rmap_slab_enabled());
    sim.views[0] = 32;
    expect_reclaim("E", 32);
    assert(rmap_free == 32 && rmap_free_count == 32);
    for (u32 i = 32; i; --i) {
        me = &cpus[1 + i % (NCPU - 1)].cpu;
        me->read_depth = 1;
        assert(!rmap_slab_enabled() && !me->lock_depth);
        assert(rmap_node_alloc_try() == i && me->rmap_slab_cnt == 0);
    }
    assert(!rmap_free_count && !rmap_free && !rmap_node_alloc_try());
}

static atomic_uint ready;
static atomic_bool owned[SMALL_LIMIT];

static void *worker(void *cpu) {
    me = cpu;
    me->read_depth = 1;
    assert(!me->lock_depth && !rmap_slab_enabled());
    atomic_fetch_add(&ready, 1);
    while (atomic_load(&ready) < NCPU)
        sched_yield();
    for (unsigned i = 0; i < 1024; ++i) {
        u32 held[8];
        for (unsigned j = 0; j < 8; ++j) {
            u32 node = rmap_node_alloc_try();
            assert(node && node < SMALL_LIMIT);
            assert(!atomic_exchange(&owned[node], true));
            held[j] = node;
        }
        for (unsigned j = 0; j < 8; ++j) {
            assert(atomic_exchange(&owned[held[j]], false));
            rmap_node_free(held[j]);
        }
    }
    assert(!me->rmap_slab_cnt);
    return NULL;
}

static void test_concurrent_free(void) {
    reset(SMALL_LIMIT, 0);
    release_nodes(SMALL_LIMIT - 1); // Node zero is the null link.
    me->lock_depth = 0;
    atomic_store(&ready, 0);
    for (u32 i = 0; i < SMALL_LIMIT; ++i)
        atomic_store(&owned[i], false);
    pthread_t threads[NCPU];
    for (unsigned i = 0; i < NCPU; ++i)
        check_pthread(pthread_create(&threads[i], NULL, worker, &cpus[i].cpu));
    for (unsigned i = 0; i < NCPU; ++i)
        check_pthread(pthread_join(threads[i], NULL));
    me = &cpus[0].cpu;
    me->read_depth = 0;
    me->lock_depth = 1;
    assert(rmap_free_count == SMALL_LIMIT - 1 && rmap_next == SMALL_LIMIT);
    bool seen[SMALL_LIMIT] = { false };
    for (u32 i = 1; i < SMALL_LIMIT; ++i) {
        u32 node = rmap_node_alloc_try();
        assert(node && node < SMALL_LIMIT && !seen[node]);
        seen[node] = true;
    }
    assert(!rmap_free && !rmap_free_count && !rmap_node_alloc_try());
}

static void test_default_smp(void) {
    reset(0, RMAP_LOW - 30);
    assert(rmap_node_limit() == RMAP_NODES && rmap_slab_enabled());
    me->lock_depth = 0;
    for (u32 i = 1; i < NCPU; ++i) {
        me = &cpus[i].cpu;
        me->read_depth = 1;
        release_nodes(10);
        assert(me->rmap_slab_cnt == 10);
        me->read_depth = 0;
    }
    me = &cpus[0].cpu;
    me->lock_depth = 1;
    assert(rmap_nodes_free() == RMAP_LOW - 30 && !rmap_free_count);
    expect_reclaim("", RMAP_LOW);
    assert(rmap_free_count == 30);
    for (u32 i = 1; i < NCPU; ++i)
        assert(!cpus[i].cpu.rmap_slab_cnt);

    reset(0, RMAP_LOW - 30);
    sim.views[0] = 60;
    expect_reclaim("EEK", RMAP_LOW + 30);
    assert(rmap_free_count == 60 && rmap_free == 60);

    reset(0, RMAP_LOW - 30);
    sim.views[0] = RMAP_HIGH / 2;
    sim.views[1] = RMAP_HIGH / 2 - rmap_nodes_free() - 1;
    sim.views[2] = 1;
    sim.views[3] = 1; // Leave this view intact at exactly the high mark.
    expect_reclaim("EEE", RMAP_HIGH);
    assert(sim.evicted == 3);
}

static void test_tiny_limits(void) {
    // Before clamping, 1..7 yielded low == 0 and 8..15 yielded low == 1.
    for (u32 limit = 1; limit < 16; ++limit) {
        reset(limit, 2);
        assert(rmap_node_limit() == 16 && !rmap_slab_enabled());
        expect_reclaim("", 2);

        reset(limit, 1);
        sim.views[0] = 2;
        sim.views[1] = sim.views[2] = 1;
        expect_reclaim("EE", 4);

        reset(limit, 0);
        sim.pinned = 2;
        expect_reclaim("EKD", 2);

        reset(limit, 0);
        sim.pinned = limit % 2;
        expect_reclaim("EKDS", limit % 2);
        assert(sim.stopped_at == limit % 2);
    }
}

static void test_keepers(void) {
    reset(SMALL_LIMIT, 0);
    sim.stale = true;
    sim.views[0] = 32;
    expect_reclaim("EKE", 32);

    reset(SMALL_LIMIT, 0);
    sim.stale = true;
    sim.pinned = 16;
    expect_reclaim("EKED", 16);

    reset(SMALL_LIMIT, 0);
    sim.pinned = 16;
    expect_reclaim("EKD", 16);
}

static void test_slab_threshold(void) {
    reset(8 * RMAP_LOW - 1, 0);
    assert(!rmap_slab_enabled());
    reset(8 * RMAP_LOW, 0);
    assert(rmap_slab_enabled());
    smp = false;
    assert(!rmap_slab_enabled());
    smp = true;
    c->global_mon_lock = 1;
    assert(!rmap_slab_enabled());
    reset(RMAP_NODES, 0);
    assert(rmap_node_limit() == RMAP_NODES);
    reset(UINT32_MAX, 0);
    assert(rmap_node_limit() == RMAP_NODES);

    // Only an exclusive allocation may drain a peer on exhaustion.
    reset(0, 0);
    me->lock_depth = 0;
    me->read_depth = 1;
    rmap_node_free(1);
    assert(me->rmap_slab_cnt == 1);
    me->read_depth = 0;
    me = &cpus[1].cpu;
    me->read_depth = 1;
    assert(!rmap_node_alloc_try());
    me->read_depth = 0;
    me->lock_depth = 1;
    assert(rmap_node_alloc_try() == 1 && !cpus[0].cpu.rmap_slab_cnt);
}

static void test_slab_batches(void) {
    u32 saved_batch = slab_batch;
    for (u32 batch = 1; batch <= RMAP_SLAB_CAP; ++batch) {
        slab_batch = batch;
        reset(0, batch);
        me->lock_depth = 0;
        me->read_depth = 1;
        assert(rmap_node_alloc_try() == (u32)RMAP_NODES - batch);
        assert(me->rmap_slab_cnt == batch - 1 && !rmap_nodes_free());
        for (u32 i = 1; i < batch; ++i)
            assert(rmap_node_alloc_try() == (u32)RMAP_NODES - i);
        assert(!rmap_node_alloc_try());

        // Fill the local slab and force a spill at the top of the mapping.
        release_nodes(RMAP_SLAB_CAP);
        rmap_node_free((u32)RMAP_NODES - 1);
        assert(rmap_free_count == 1 + batch && me->rmap_slab_cnt == RMAP_SLAB_CAP - batch);
        me->read_depth = 0;
        me->lock_depth = 1;
        rmap_drain_all_slabs();
        assert(rmap_nodes_free() == RMAP_SLAB_CAP + 1 && !me->rmap_slab_cnt);
    }
    slab_batch = saved_batch;
}

// Normalize a range of lines from a C source file (stripping // comments and whitespace).
static void normalize_lines(FILE *file, unsigned first_line, unsigned last_line, char *out, size_t capacity) {
    char *line = NULL;
    size_t size = 0, used = 0;
    for (unsigned i = 1; i <= last_line; ++i) {
        if (getline(&line, &size, file) < 0) {
            fprintf(stderr, "Unexpected EOF before line %u\n", i);
            exit(EXIT_FAILURE);
        }
        if (i < first_line)
            continue;
        char *comment = strstr(line, "//");
        if (comment)
            *comment = 0;
        for (char *p = line; *p; ++p) {
            if (!isspace((unsigned char)*p)) {
                assert(used + 1 < capacity);
                out[used++] = *p;
            }
        }
    }
    out[used] = 0;
    free(line);
}

// Normalize Monitor/monitor.c's rmap allocator block and rmap_reclaim() by markers (no brittle line numbers).
static void normalize_monitor_rmap(FILE *file, char *out, size_t capacity) {
    char *line = NULL;
    size_t size = 0, used = 0;
    int mode = 0; // 0 = scanning, 1 = rmap allocator section, 2 = rmap_reclaim body
    int brace_depth = 0;
    bool in_rmap_node_free = false, got_alloc = false, got_reclaim = false;
    while (getline(&line, &size, file) >= 0) {
        if (mode == 0) {
            if (!got_alloc && strstr(line, "// ---- rmap: who maps this frame writable ----")) {
                mode = 1;
                continue;
            }
            if (!got_reclaim && strstr(line, "static void rmap_reclaim(void) {")) {
                mode = 2;
                brace_depth = 0;
            } else {
                continue;
            }
        }
        if (mode == 1 && strstr(line, "static void rmap_node_free(u32 node)")) {
            in_rmap_node_free = true;
            brace_depth = 0;
        }
        char *comment = strstr(line, "//");
        if (comment)
            *comment = 0;
        for (char *p = line; *p; ++p) {
            if ((mode == 2 || in_rmap_node_free) && (*p == '{' || *p == '}'))
                brace_depth += (*p == '{') ? 1 : -1;
            if (!isspace((unsigned char)*p)) {
                assert(used + 1 < capacity);
                out[used++] = *p;
            }
        }
        if (mode == 1 && in_rmap_node_free && brace_depth == 0) {
            in_rmap_node_free = false;
            got_alloc = true;
            mode = 0;
        } else if (mode == 2 && brace_depth == 0) {
            got_reclaim = true;
            mode = 0;
            break;
        }
    }
    out[used] = 0;
    free(line);
    assert(got_alloc && got_reclaim && "could not locate rmap functions in monitor.c");
}

static FILE *open_monitor_source(void) {
    char path[PATH_MAX];
    const char *slash = strrchr(__FILE__, '/');
    int prefix = slash ? (int)(slash + 1 - __FILE__) : 0;
    int len = snprintf(path, sizeof(path), "%.*s../Monitor/monitor.c", prefix, __FILE__);
    assert(len > 0 && (size_t)len < sizeof(path));
    FILE *f = fopen(path, "r");
    if (f) return f;
    f = fopen("Source/HybridHypervisor/Monitor/monitor.c", "r");
    if (f) return f;
    f = fopen("Monitor/monitor.c", "r");
    if (f) return f;
    perror(path);
    exit(EXIT_FAILURE);
}

static void check_monitor(void) {
    char monitor[16384], mirror[16384];
    FILE *mf = open_monitor_source();
    normalize_monitor_rmap(mf, monitor, sizeof(monitor));
    fclose(mf);

    FILE *sf = fopen(__FILE__, "r");
    if (!sf) {
        sf = fopen("Source/HybridHypervisor/Tests/test-rmap-reclaim.c", "r");
        if (!sf)
            sf = fopen("Tests/test-rmap-reclaim.c", "r");
    }
    if (!sf) {
        perror(__FILE__);
        exit(EXIT_FAILURE);
    }
    normalize_lines(sf, MIRROR_FIRST, MIRROR_LAST, mirror, sizeof(mirror));
    fclose(sf);

    // Every single normalized line of the mirrored allocator + rmap_node_free + rmap_reclaim
    // must match Monitor/monitor.c verbatim.
    assert(strcmp(monitor, mirror) == 0 && "rmap allocator/reclaim mirror diverged from monitor.c");
}

int main(void) {
    check_monitor();
    const size_t bytes = (size_t)RMAP_NODES * sizeof(*rmap_nodes);
    rmap_nodes = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (rmap_nodes == MAP_FAILED) {
        perror("mmap rmap_nodes");
        return EXIT_FAILURE;
    }
    test_slab_threshold();
    test_small_smp();
    test_concurrent_free();
    test_default_smp();
    test_tiny_limits();
    test_keepers();
    test_slab_batches();
    if (munmap(rmap_nodes, bytes)) {
        perror("munmap rmap_nodes");
        return EXIT_FAILURE;
    }
    puts("rmap reclaim: all tests passed");
    return EXIT_SUCCESS;
}
