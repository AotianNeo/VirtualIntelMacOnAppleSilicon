// Host-side atomics on state shared with the monitor. Swift has no atomics on imported C fields.
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#include "engine_abi.h"
#include "engine_api.h"

void engine_spin_hint(void) { __asm__ volatile("yield"); }

void engine_ctx_post_vector_ex(void *ctx, uint8_t vector, bool level, bool auto_eoi) {
    EngineCtx *c = ctx;
    uint32_t idx = vector / 32;
    uint32_t bit = 1u << (vector & 31);
    if (auto_eoi) {
        __atomic_fetch_and(&c->apic_host_level[idx], ~bit, __ATOMIC_SEQ_CST);
        __atomic_fetch_or(&c->apic_host_auto_eoi[idx], bit, __ATOMIC_SEQ_CST);
    } else if (level) {
        __atomic_fetch_and(&c->apic_host_auto_eoi[idx], ~bit, __ATOMIC_SEQ_CST);
        __atomic_fetch_or(&c->apic_host_level[idx], bit, __ATOMIC_SEQ_CST);
    } else {
        __atomic_fetch_and(&c->apic_host_level[idx], ~bit, __ATOMIC_SEQ_CST);
        __atomic_fetch_and(&c->apic_host_auto_eoi[idx], ~bit, __ATOMIC_SEQ_CST);
    }
    // SEQ_CST pairs with hybrid_fast_irr_prio_recompute() Dekker store-then-scan.
    __atomic_fetch_or(&c->apic_host_irr[idx], bit, __ATOMIC_SEQ_CST);
    uint32_t prio = vector & 0xf0u;
    uint32_t cur = __atomic_load_n(&c->hybrid_fast_irr_prio, __ATOMIC_RELAXED);
    while (prio > cur) {
        if (__atomic_compare_exchange_n(&c->hybrid_fast_irr_prio, &cur, prio, true,
                                        __ATOMIC_SEQ_CST, __ATOMIC_RELAXED))
            break;
    }
}

void engine_ctx_post_vector(void *ctx, uint8_t vector, bool level) {
    engine_ctx_post_vector_ex(ctx, vector, level, false);
}

void engine_ctx_set_stop(void *ctx) { __atomic_store_n(&((EngineCtx *)ctx)->stop_requested, 1, __ATOMIC_RELEASE); }

bool engine_ctx_stop_requested(void *ctx) { return __atomic_load_n(&((EngineCtx *)ctx)->stop_requested, __ATOMIC_ACQUIRE) != 0; }

void engine_ctx_set_irq_line(void *ctx, bool level) { __atomic_store_n(&((EngineCtx *)ctx)->irq_line, level, __ATOMIC_RELEASE); }

void engine_ctx_apic_auto_eoi_ptrs(void *ctx, uint32_t **host_auto_eoi_out, uint32_t **auto_eoi_out) {
    EngineCtx *c = ctx;
    if (host_auto_eoi_out) *host_auto_eoi_out = c->apic_host_auto_eoi;
    if (auto_eoi_out) *auto_eoi_out = c->apic_auto_eoi;
}

bool engine_ctx_has_fast_ipi(void *ctx) {
    EngineCtx *c = ctx;
    if (__atomic_load_n(&c->hybrid_fast_irr_prio, __ATOMIC_ACQUIRE) != 0)
        return true;
    for (int i = 0; i < 8; i++) {
        if ((__atomic_load_n(&c->apic_host_irr[i], __ATOMIC_ACQUIRE) |
             __atomic_load_n(&c->apic_host_auto_eoi[i], __ATOMIC_ACQUIRE)) != 0)
            return true;
    }
    return false;
}

bool engine_ctx_wake_due(void *ctx, uint64_t guest_cnt) {
    EngineCtx *c = ctx;
    if (__atomic_load_n(&c->stop_requested, __ATOMIC_ACQUIRE) != 0 ||
        __atomic_load_n(&c->irq_line, __ATOMIC_ACQUIRE) != 0 ||
        __atomic_load_n(&c->hybrid_fast_irr_prio, __ATOMIC_ACQUIRE) != 0)
        return true;
    for (int i = 0; i < 8; i++) {
        if ((__atomic_load_n(&c->apic_host_irr[i], __ATOMIC_ACQUIRE) |
             __atomic_load_n(&c->apic_host_level[i], __ATOMIC_ACQUIRE) |
             __atomic_load_n(&c->apic_host_auto_eoi[i], __ATOMIC_ACQUIRE)) != 0)
            return true;
    }
    uint64_t dl = __atomic_load_n(&c->apic_deadline_cnt, __ATOMIC_ACQUIRE);
    return dl != 0 && guest_cnt >= dl;
}

// Puts each frame of a written range that holds code or page tables on the monitor's list. True if there were any: the vCPU then needs a kick.
// Uses CAS reservation on note_head (never advancing past NOTE_RING_CAP) + hierarchical note_summary bitmap so full-ring
// overflow neither leaves permanent zero holes nor misses concurrent lower-frame writes.
bool engine_ctx_note_write(void *ctx, unsigned char *page_info, uint32_t *note_ring, uint64_t *note_summary, uint64_t gpa, uint64_t bytes) {
    EngineCtx *c = ctx;
    bool any = false;
    if (!bytes || gpa >= c->ram_size)
        return false;
    uint64_t top = (bytes < c->ram_size - gpa) ? (gpa + bytes) : c->ram_size;
    for (uint64_t at = gpa & ~0xFFFULL; at < top; at += 4096) {
        uint32_t fr = (uint32_t)(at >> 12);
        unsigned char pi = __atomic_load_n(&page_info[fr], __ATOMIC_ACQUIRE);
        if (!(pi & (PI_CODE | PI_PT)) || (pi & PI_NOTE))
            continue;
        if (__atomic_fetch_or(&page_info[fr], PI_NOTE, __ATOMIC_SEQ_CST) & PI_NOTE)
            continue;
        any = true;
        // Publish summary bit with SEQ_CST before ring reservation or overflow flag so overflow rescans never miss fr.
        uint32_t grp = fr >> NOTE_SUMMARY_SHIFT;
        __atomic_fetch_or(&note_summary[grp >> 6], 1ULL << (grp & 63U), __ATOMIC_SEQ_CST);
        uint32_t head = __atomic_load_n(&c->note_head, __ATOMIC_ACQUIRE);
        for (;;) {
            uint32_t tail = __atomic_load_n(&c->note_tail, __ATOMIC_ACQUIRE);
            if ((uint32_t)(head - tail) >= NOTE_RING_CAP) {
                __atomic_store_n(&c->note_overflow, 1, __ATOMIC_SEQ_CST);
                break;
            }
            if (__atomic_compare_exchange_n(&c->note_head, &head, head + 1U, true,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                __atomic_store_n(&note_ring[head & NOTE_RING_MASK], fr + 1U, __ATOMIC_RELEASE);
                break;
            }
        }
    }
    return any;
}

// RAM mapped as QEMU's memory-backend-shm does it, for the hybrid test. shm_open is variadic, so Swift can't call it.
void *engine_test_shared_ram(uint64_t bytes) {
    char name[] = "/lc-engine-test-ram";
    int fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
    shm_unlink(name);
    if (fd < 0 || ftruncate(fd, (off_t)bytes) != 0)
        return NULL;
    void *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    return p == MAP_FAILED ? NULL : p;
}
