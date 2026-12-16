// Exercise both windows of a direct AOT hit without running a guest.
// Build like test-t2-aot-snapshot.c.
#include "../Sources/CEngine/aot_cache.c"
#include "../Sources/CEngine/translate.c"
#include <assert.h>

int main(void) {
    AotCache cache = {0};
    assert(pthread_mutex_init(&cache.frame_lock, NULL) == 0);
    cache.frame_cache = calloc(AOT_FRAME_CACHE_SLOTS, sizeof(*cache.frame_cache));
    assert(cache.frame_cache);
    aot_cache = &cache;
    u8 ram[3 * 4096] = {0};
    cfg.ram = ram;
    cfg.ram_size = sizeof ram;
    T2RegionPages rp = {
        .pages = {{0x3000, 0, 21, 3}, {0x4000, 4096, 0, 4}, {0x2000, 8192, 4094, 2}}
    };
    HostBlock hb = {.rip = 0x3015, .frame = {0, 4096, 8192}, .extra_page = {0x4000, 0x2000}};
    const u8 *slices[T2_MAX_PAGES];
    bool watch[T2_MAX_PAGES];
    for (u8 i = 0; i < 3; i++)
        ram[rp.pages[i].frame_gpa + rp.pages[i].snap_off] = (u8)(11 + i);
    for (u8 n = 1; n <= 3; n++) {
        rp.n_pages = n;
        u64 key = aot_compute_mp_page_hash(&rp, NULL);
        assert(key);
        for (u8 i = 0; i < n; i++) {
            const T2PageSlice *s = &rp.pages[i];
            u8 *bytes = ram + s->frame_gpa + s->snap_off;
            u32 last = s->snap_len - 1U;

            // A hit whose key predates the copy must fall back to recompilation.
            bytes[last]++;
            assert(aot_compute_mp_page_hash(&rp, NULL) == key); // Deliberately stale.
            assert(!aot_snapshot_t2_hit(&rp, key, slices));
            bytes[last]--;
            assert(aot_snapshot_t2_hit(&rp, key, slices));
            assert(slices[i] != bytes);
            assert(t2_verify_slices(&hb, rp.pages, n, slices, watch));

            // A guest write after the copy must not change the expected bytes.
            bytes[last]++;
            assert(slices[i][last] != bytes[last]);
            assert(!t2_verify_slices(&hb, rp.pages, n, slices, watch));
            bytes[last]--;
        }
    }
    u64 key = aot_compute_mp_page_hash(&rp, NULL);
    ram[32]++; // A change outside the slice still changes the full-page key.
    assert(!aot_snapshot_t2_hit(&rp, key, slices));
    ram[32]--;
    cfg.ram_size--;
    assert(!aot_snapshot_t2_hit(&rp, key, slices));
    cfg.ram_size++;
    rp.pages[2].snap_len++;
    assert(!aot_snapshot_t2_hit(&rp, key, slices));
    free(cache.frame_cache);
    pthread_mutex_destroy(&cache.frame_lock);
    puts("PASS Tier-2 direct AOT hits verify copied pages and immutable publication slices");
    return 0;
}
