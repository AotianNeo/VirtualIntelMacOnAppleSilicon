// Build like test-t2-pending.c. No guest, persistent cache or clock needed.
#include "../Sources/CEngine/aot_cache.c"
#include "../Sources/CEngine/translate.c"
#include <assert.h>

int main(void) {
    AotCache cache = {0}; // A null frame_cache forces uncached page hashing for lookup.
    aot_cache = &cache;
    u8 ram[3 * 4096] = {0};
    cfg.ram = ram;
    cfg.ram_size = sizeof ram;
    T2RegionPages rp = {
        .n_pages = 1,
        .pages = {{0x3000, 0, 21, 3}, {0x4000, 4096, 0, 4}, {0x2000, 8192, 4094, 2}}
    };
    const u8 head[] = {1, 2, 3}, next[] = {4, 5, 6, 7}, prev[] = {8, 9};
    const u8 *snaps[] = {head, next, prev};
    for (int i = 0; i < 3; ++i) {
        const T2PageSlice *s = &rp.pages[i];
        memcpy(ram + s->frame_gpa + s->snap_off, snaps[i], s->snap_len);
    }
    // Change the page between successful publication and AOT recording.
    // A delayed record must skip B rather than cache A under B's key.
    u64 original = aot_compute_mp_page_hash(&rp, snaps);
    assert(original == aot_hash_page(ram));
    ram[22]++;
    assert(aot_compute_mp_page_hash(&rp, NULL) != original);
    assert(!aot_compute_mp_page_hash(&rp, snaps));
    ram[22]--;
    // Changes outside the decoded slice are fine, with a fresh full-page key.
    ram[200]++;
    u64 updated = aot_compute_mp_page_hash(&rp, snaps);
    assert(updated && updated != original && updated == aot_compute_mp_page_hash(&rp, NULL));
    rp.n_pages = 3;
    u64 combined = aot_compute_mp_page_hash(&rp, snaps);
    assert(combined && combined == aot_compute_mp_page_hash(&rp, NULL));
    for (int i = 0; i < 3; ++i) {
        const T2PageSlice *s = &rp.pages[i];
        u8 *last = ram + s->frame_gpa + s->snap_off + s->snap_len - 1;
        (*last)++;
        assert(!aot_compute_mp_page_hash(&rp, snaps));
        (*last)--;
    }
    T2PageSlice tmp = rp.pages[1];
    rp.pages[1] = rp.pages[2];
    rp.pages[2] = tmp;
    const u8 *sorted[] = {head, prev, next};
    assert(aot_compute_mp_page_hash(&rp, sorted) == combined);
    rp.pages[1].snap_len = 3;
    assert(!aot_compute_mp_page_hash(&rp, sorted));
    puts("PASS Tier-2 AOT record key bound to decoder snapshots");
}
