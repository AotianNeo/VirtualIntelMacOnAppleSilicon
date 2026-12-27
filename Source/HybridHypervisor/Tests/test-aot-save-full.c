// Build like test-t2-pending.c. Fill the persistent cache past its limit
// session after session, as a VM does. The index has to stay evenly filled:
// a lookup of a block that isn't there reads up to the next free slot.
#include "../Sources/CEngine/aot_cache.c"
#include <assert.h>

enum { MAX_BYTES = 4 << 20, SESSIONS = 40, NEW_BLOCKS = 4000 };

static AotBlockView make_block(uint32_t number, uint32_t words, uint32_t *code) {
    for (uint32_t i = 0; i < words; i++)
        code[i] = number + i;
    AotBlockView v = { .key = { .page_hash = number * 0x9E3779B97F4A7C15ULL + 1, .abi_hash = 1 },
                       .code = code, .code_words = words };
    return v;
}

static bool cached_words(AotCache *c, uint32_t number, uint32_t words) {
    uint32_t code[64];
    assert(words <= 64);
    AotBlockView want = make_block(number, words, code), got;
    return aot_lookup(c, &want.key, &got) && got.code_words == words
        && memcmp(got.code, code, (size_t)words * sizeof(uint32_t)) == 0;
}

static uint32_t longest_run(const AotCache *c) {
    uint32_t run = 0, longest = 0, n = c->disk_buckets;
    for (uint32_t i = 0; i < n * 2U; i++) {
        run = c->disk_index[i & (n - 1U)].rec_off ? run + 1U : 0U;
        if (run > n)
            run = n;
        if (run > longest)
            longest = run;
    }
    return longest;
}

static double avg_miss_probes(const AotCache *c) {
    uint32_t mask = c->disk_buckets - 1U;
    uint64_t total = 0;
    const uint32_t samples = 4096U;
    for (uint32_t i = 0; i < samples; i++) {
        AotKey k = { .page_hash = (0x80000000ULL + i) * 0x9E3779B97F4A7C15ULL + 1, .abi_hash = 1 };
        uint32_t h = (uint32_t)aot_hash_key(&k) & mask;
        uint32_t probes = 1U;
        while (c->disk_index[h].rec_off != 0 && probes < c->disk_buckets) {
            h = (h + 1U) & mask;
            probes++;
        }
        total += probes;
    }
    return (double)total / (double)samples;
}

static void make_temp_path(char *path) {
    int fd = mkstemp(path);
    assert(fd >= 0);
    int closed = close(fd);
    assert(closed == 0);
}

static void test_steady_sessions(void) {
    char path[] = "/tmp/aot-save-full.XXXXXX";
    make_temp_path(path);

    uint32_t next = 0, worst = 0, kept = 0;
    for (int session = 0; session < SESSIONS; session++) {
        AotCache *c = aot_open(path, 1, MAX_BYTES);
        assert(c);
        for (uint32_t i = 0; i < NEW_BLOCKS; i++) {
            uint32_t code[64];
            AotBlockView v = make_block(next++, 64, code);
            bool ok = aot_record(c, &v);
            assert(ok);
        }
        aot_close(c, true);

        c = aot_open(path, 1, MAX_BYTES);
        assert(c && c->disk_map && c->disk_size <= MAX_BYTES);
        kept = c->disk_entry_count;
        uint32_t run = longest_run(c);
        if (run > worst)
            worst = run;
        // All of this session's blocks are there
        for (uint32_t i = next - NEW_BLOCKS; i < next; i++) {
            bool hit = cached_words(c, i, 64);
            assert(hit);
        }
        aot_close(c, false);
    }
    printf("steady: %u blocks kept of %u, longest run of used slots %u\n", kept, next, worst);
    assert(kept > 2 * NEW_BLOCKS && kept < next);   // it was full
    assert(worst < 200);

    // Exactly the newest `kept` blocks survive (both across and within sessions)
    AotCache *c = aot_open(path, 1, MAX_BYTES);
    assert(c && c->disk_map);
    for (uint32_t i = next - kept; i < next; i++) {
        bool hit = cached_words(c, i, 64);
        assert(hit);
    }
    bool oldest_hit = cached_words(c, 0, 64);
    assert(!oldest_hit);
    bool boundary_hit = cached_words(c, next - kept - 1U, 64);
    assert(!boundary_hit);
    aot_close(c, false);
    int removed = unlink(path);
    assert(removed == 0);
}

// Mixed-size partial-session truncation: S1 fills stage_cur at ~0.7 load with
// 22,500 small (16-word) blocks; S2 writes 13,000 larger (48-word) blocks under
// the same 4 MiB cap so disk_buckets shrinks to S1's old stage_cur->buckets.
// Serializing staged records in hash-slot order creates a >4,000-slot run here;
// reverse insertion order keeps the index evenly filled and drops oldest S1 blocks.
static void test_mixed_size_partial_truncation(void) {
    char path[] = "/tmp/aot-save-mixed.XXXXXX";
    make_temp_path(path);

    const uint32_t s1_blocks = 22500U, s2_blocks = 13000U;
    AotCache *c = aot_open(path, 1, MAX_BYTES);
    assert(c);
    for (uint32_t i = 0; i < s1_blocks; i++) {
        uint32_t code[64];
        AotBlockView v = make_block(i, 16, code);
        bool ok = aot_record(c, &v);
        assert(ok);
    }
    aot_close(c, true);

    c = aot_open(path, 1, MAX_BYTES);
    assert(c && c->disk_map && c->disk_entry_count == s1_blocks);
    uint32_t s1_run = longest_run(c);
    double s1_miss = avg_miss_probes(c);
    for (uint32_t i = 0; i < s2_blocks; i++) {
        uint32_t code[64];
        AotBlockView v = make_block(s1_blocks + i, 48, code);
        bool ok = aot_record(c, &v);
        assert(ok);
    }
    aot_close(c, true);

    c = aot_open(path, 1, MAX_BYTES);
    assert(c && c->disk_map && c->disk_size <= MAX_BYTES);
    uint32_t kept = c->disk_entry_count;
    uint32_t s2_run = longest_run(c);
    double s2_miss = avg_miss_probes(c);
    printf("mixed-size: S1(22500x16w) run=%u miss=%.2f; S2(kept=%u buckets=%u) run=%u miss=%.2f\n",
           s1_run, s1_miss, kept, c->disk_buckets, s2_run, s2_miss);
    assert(kept > s2_blocks && kept < s1_blocks + s2_blocks);
    assert(s1_run < 200 && s2_run < 200);
    assert(s2_miss < 10.0);

    // All S2 blocks and the newest (kept - s2_blocks) S1 blocks survive; oldest S1 blocks went.
    uint32_t s1_kept = kept - s2_blocks;
    for (uint32_t i = s1_blocks - s1_kept; i < s1_blocks; i++) {
        bool hit = cached_words(c, i, 16);
        assert(hit);
    }
    for (uint32_t i = s1_blocks; i < s1_blocks + s2_blocks; i++) {
        bool hit = cached_words(c, i, 48);
        assert(hit);
    }
    bool oldest_hit = cached_words(c, 0, 16);
    assert(!oldest_hit);
    bool boundary_hit = cached_words(c, s1_blocks - s1_kept - 1U, 16);
    assert(!boundary_hit);
    aot_close(c, false);
    int removed = unlink(path);
    assert(removed == 0);
}

// Multi-session 11 MiB / 32,000-block workload: partial eviction on every save
// must not degrade longest_run across sessions.
static void test_large_partial_sessions(void) {
    char path[] = "/tmp/aot-save-11m.XXXXXX";
    make_temp_path(path);

    const uint64_t cap = 11ULL << 20;
    const uint32_t per_session = 32000U;
    uint32_t next = 0, worst = 0, kept = 0;

    for (int session = 0; session < 4; session++) {
        AotCache *c = aot_open(path, 1, cap);
        assert(c);
        for (uint32_t i = 0; i < per_session; i++) {
            uint32_t code[64];
            AotBlockView v = make_block(next++, 64, code);
            bool ok = aot_record(c, &v);
            assert(ok);
        }
        aot_close(c, true);

        c = aot_open(path, 1, cap);
        assert(c && c->disk_map && c->disk_size <= cap);
        kept = c->disk_entry_count;
        uint32_t run = longest_run(c);
        if (run > worst)
            worst = run;
        aot_close(c, false);
    }

    printf("11MiB-32k: %u blocks kept of %u, longest run of used slots %u\n", kept, next, worst);
    assert(kept > per_session && kept < next);
    assert(worst < 200);

    AotCache *c = aot_open(path, 1, cap);
    assert(c && c->disk_map);
    for (uint32_t i = next - kept; i < next; i++) {
        bool hit = cached_words(c, i, 64);
        assert(hit);
    }
    bool oldest_hit = cached_words(c, 0, 64);
    assert(!oldest_hit);
    bool boundary_hit = cached_words(c, next - kept - 1U, 64);
    assert(!boundary_hit);
    aot_close(c, false);
    int removed = unlink(path);
    assert(removed == 0);
}

int main(void) {
    test_steady_sessions();
    test_mixed_size_partial_truncation();
    test_large_partial_sessions();
    puts("PASS a full AOT cache drops its oldest blocks and stays evenly filled");
}
