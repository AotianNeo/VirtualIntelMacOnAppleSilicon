// Build like test-t2-pending.c. Reproduce a delayed cache miss at the exact
// publication boundary, without scheduling races, a guest or a cache file.
#include "../Sources/CEngine/aot_cache.c"
#include <assert.h>

int main(void) {
    // Untouched prefix, appended tail, no notification to the host.
    setenv("LC_HVDBT_HOT_SMC", "1", 1);
    AotCache *hot = aot_open("/dev/null", 1, 4096);
    assert(hot && !hot->frame_cache);
    uint8_t append[4096] = {0};
    uint64_t first = aot_hash_frame_cached(hot, 0, append);
    append[4095] = 42;
    assert(aot_hash_frame_cached(hot, 0, append) != first);
    aot_close(hot, false);
    unsetenv("LC_HVDBT_HOT_SMC");

    AotCache c = {0};
    assert(pthread_mutex_init(&c.frame_lock, NULL) == 0);
    c.frame_cache = calloc(AOT_FRAME_CACHE_SLOTS, sizeof(*c.frame_cache));
    assert(c.frame_cache);
    uint8_t page[4096] = {0};
    uint64_t other = 4096;
    while (aot_frame_slot(other) != aot_frame_slot(0)) other += 4096;
    AotFrameHashEntry *e = &c.frame_cache[aot_frame_slot(0)];

    // Start a miss, then race it with invalidation on an empty slot.
    uint64_t seq = e->seq, old = aot_hash_page(page);
    aot_invalidate_frame_hash(&c, other + 4);
    assert(!aot_try_publish_frame_hash(&c, e, seq, other, old));
    page[0] = 1;
    assert(aot_hash_frame_cached(&c, 0, page) == aot_hash_page(page));

    // Same race on a collision. The unrelated frame must still be a hit.
    seq = e->seq;
    aot_invalidate_frame_hash(&c, other);
    assert(!aot_try_publish_frame_hash(&c, e, seq, other, old));
    uint64_t hits = c.stats.page_hash_cache_hits;
    assert(aot_hash_frame_cached(&c, 0, page) == aot_hash_page(page));
    assert(c.stats.page_hash_cache_hits == hits + 1);

    // A delayed publication cannot replace a newer record for the same frame.
    seq = e->seq;
    aot_invalidate_frame_hash(&c, 0);
    page[0] = 2;
    uint64_t fresh = aot_hash_frame_cached(&c, 0, page);
    assert(!aot_try_publish_frame_hash(&c, e, seq, 0, old));
    assert(fresh == aot_hash_page(page) && aot_hash_frame_cached(&c, 0, page) == fresh);

    // Global clear fences even a miss whose slot has never been used.
    AotFrameHashEntry *empty = &c.frame_cache[aot_frame_slot(4096)];
    assert(empty->seq == 0);
    aot_clear_frame_hashes(&c);
    assert(!aot_try_publish_frame_hash(&c, empty, 0, 4096, old));
    free(c.frame_cache);
    pthread_mutex_destroy(&c.frame_lock);
    puts("PASS AOT frame hash invalidation during delayed misses");
}
