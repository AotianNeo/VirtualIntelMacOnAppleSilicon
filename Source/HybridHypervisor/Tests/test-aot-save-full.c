// Build like test-t2-pending.c. Fill the persistent cache past its limit
// session after session, as a VM does. The index has to stay evenly filled:
// a lookup of a block that isn't there reads up to the next free slot.
#include "../Sources/CEngine/aot_cache.c"
#include <assert.h>

enum { MAX_BYTES = 4 << 20, SESSIONS = 40, NEW_BLOCKS = 4000 };

static AotBlockView block(uint32_t number, uint32_t code[64]) {
    for (uint32_t i = 0; i < 64; i++)
        code[i] = number + i;
    AotBlockView v = { .key = { .page_hash = number * 0x9E3779B97F4A7C15ULL + 1, .abi_hash = 1 },
                       .code = code, .code_words = 64 };
    return v;
}

static bool cached(AotCache *c, uint32_t number) {
    uint32_t code[64];
    AotBlockView want = block(number, code), got;
    return aot_lookup(c, &want.key, &got) && got.code_words == 64
        && memcmp(got.code, code, sizeof(code)) == 0;
}

static uint32_t longest_run(const AotCache *c) {
    uint32_t run = 0, longest = 0;
    for (uint32_t i = 0; i < c->disk_buckets; i++) {
        run = c->disk_index[i].rec_off ? run + 1 : 0;
        if (run > longest)
            longest = run;
    }
    return longest;
}

int main(void) {
    char path[] = "/tmp/aot-save-full.XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    close(fd);

    uint32_t next = 0, worst = 0, kept = 0;
    for (int session = 0; session < SESSIONS; session++) {
        AotCache *c = aot_open(path, 1, MAX_BYTES);
        assert(c);
        for (uint32_t i = 0; i < NEW_BLOCKS; i++) {
            uint32_t code[64];
            AotBlockView v = block(next++, code);
            assert(aot_record(c, &v));
        }
        aot_close(c, true);

        c = aot_open(path, 1, MAX_BYTES);
        assert(c && c->disk_map && c->disk_size <= MAX_BYTES);
        kept = c->disk_entry_count;
        uint32_t run = longest_run(c);
        if (run > worst)
            worst = run;
        // All of this session's blocks are there
        for (uint32_t i = next - NEW_BLOCKS; i < next; i++)
            assert(cached(c, i));
        aot_close(c, false);
    }
    printf("%u blocks kept of %u, longest run of used slots %u\n", kept, next, worst);
    assert(kept > 2 * NEW_BLOCKS && kept < next);   // it was full
    assert(worst < 200);

    // The oldest blocks went, not the ones that happen to be last in the index
    AotCache *c = aot_open(path, 1, MAX_BYTES);
    uint32_t whole_sessions = kept / NEW_BLOCKS;
    for (uint32_t i = next - whole_sessions * NEW_BLOCKS; i < next; i++)
        assert(cached(c, i));
    assert(!cached(c, 0));
    aot_close(c, false);
    unlink(path);
    puts("PASS a full AOT cache drops its oldest blocks and stays evenly filled");
}
