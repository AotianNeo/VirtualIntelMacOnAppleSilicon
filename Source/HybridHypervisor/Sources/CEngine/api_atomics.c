// Host-side atomics on state shared with the monitor. Swift has no atomics on imported C fields.
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <unistd.h>
#include "engine_abi.h"
#include "engine_api.h"

void engine_spin_hint(void) { __asm__ volatile("yield"); }

bool engine_csprng_fill(void *out, size_t bytes) {
    if (!out || bytes == 0 || bytes > 256)
        return false;
    return getentropy(out, bytes) == 0;
}

void engine_ctx_post_vector_ex(void *ctx, uint8_t vector, bool level, bool auto_eoi) {
    EngineCtx *c = ctx;
    uint32_t idx = vector / 32;
    uint32_t bit = 1u << (vector & 31);
    // Keep AutoEOI and ordinary IRR posts in disjoint atomic bitmaps so a single post is never
    // split/duplicated or stripped of AutoEOI by a concurrent post or consumer exchange.
    // SEQ_CST pairs with hybrid_fast_irr_prio_recompute() Dekker store-then-scan.
    if (auto_eoi) {
        // Leave apic_host_level intact in case a level-triggered IRQ shares this vector.
        __atomic_fetch_or(&c->apic_host_auto_eoi[idx], bit, __ATOMIC_SEQ_CST);
    } else if (level) {
        __atomic_fetch_or(&c->apic_host_level[idx], bit, __ATOMIC_SEQ_CST);
        __atomic_fetch_or(&c->apic_host_irr[idx], bit, __ATOMIC_SEQ_CST);
    } else {
        __atomic_fetch_and(&c->apic_host_level[idx], ~bit, __ATOMIC_SEQ_CST);
        __atomic_fetch_or(&c->apic_host_irr[idx], bit, __ATOMIC_SEQ_CST);
    }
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
             __atomic_load_n(&c->apic_host_auto_eoi[i], __ATOMIC_ACQUIRE)) != 0)
            return true;
    }
    uint64_t dl = __atomic_load_n(&c->apic_deadline_cnt, __ATOMIC_ACQUIRE);
    return dl != 0 && guest_cnt >= dl;
}

void engine_hv_init_block(void *priv, bool enabled, uint32_t feat_eax, uint32_t feat_edx,
                          uint32_t enlighten_eax, uint32_t spinlock_attempts, bool fast_stimer) {
    if (!priv)
        return;
    HvSharedBlock *hv = (HvSharedBlock *)((uint8_t *)priv + HV_SHARED_OFF);
    if (__atomic_load_n(&hv->magic, __ATOMIC_ACQUIRE) == HV_SHARED_MAGIC)
        return;
    memset(hv, 0, HV_SHARED_SIZE);
    hv->version = HV_SHARED_VERSION;
    if (enabled) {
        hv->feat_eax = feat_eax;
        hv->feat_edx = feat_edx;
        hv->enlighten_eax = enlighten_eax;
        hv->spinlock_attempts = spinlock_attempts;
        hv->fast_stimer_ctl = fast_stimer ? 1u : 0u;
        hv->enabled = 1u;
    } else {
        hv->enabled = 0u;
    }
    __atomic_store_n(&hv->magic, HV_SHARED_MAGIC, __ATOMIC_RELEASE);
}

void engine_hv_reset_state(void *priv) {
    if (!priv)
        return;
    HvSharedBlock *hv = (HvSharedBlock *)((uint8_t *)priv + HV_SHARED_OFF);
    if (__atomic_load_n(&hv->magic, __ATOMIC_ACQUIRE) != HV_SHARED_MAGIC)
        return;
    __atomic_store_n(&hv->guest_os_id, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&hv->hypercall_msr, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&hv->ref_tsc_msr, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&hv->tsc_seq, 0u, __ATOMIC_RELEASE);
    uint32_t prev_ctl = __atomic_load_n(&hv->fast_stimer_ctl, __ATOMIC_RELAXED);
    uint32_t next_ctl = (((prev_ctl >> 1) + 1u) << 1) | (prev_ctl & 1u);
    __atomic_store_n(&hv->fast_stimer_ctl, next_ctl, __ATOMIC_RELEASE);
    for (int i = 0; i < MAX_VCPUS; i++) {
        __atomic_store_n(&hv->cpu[i].apic_assist_msr, 0ULL, __ATOMIC_RELEASE);
        hv->cpu[i].pending_apic_assist_val = 0ULL;
        __atomic_store_n(&hv->cpu[i].pending_apic_assist, 0u, __ATOMIC_RELEASE);
        memset(&hv->stimer_handoff[i], 0, sizeof(hv->stimer_handoff[i]));
    }
    hv->part_sync_gen_os_id = 0ULL;
    hv->part_sync_gen_os_id_zero = 0ULL;
    hv->part_sync_gen_hc_nonzero_os = 0ULL;
    hv->part_sync_gen_hypercall = 0ULL;
    hv->part_sync_gen_ref_tsc = 0ULL;
    hv->pending_guest_os_id = 0ULL;
    hv->pending_hypercall_msr = 0ULL;
    hv->pending_ref_tsc_msr = 0ULL;
    __atomic_store_n(&hv->part_sync_done_gen, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&hv->part_sync_seq, 0ULL, __ATOMIC_RELEASE);
}

bool engine_hv_fast_stimer_enabled_priv(void *priv) {
    if (!priv)
        return false;
    HvSharedBlock *hv = (HvSharedBlock *)((uint8_t *)priv + HV_SHARED_OFF);
    return __atomic_load_n(&hv->magic, __ATOMIC_ACQUIRE) == HV_SHARED_MAGIC &&
           hv->enabled != 0 &&
           (__atomic_load_n(&hv->fast_stimer_ctl, __ATOMIC_ACQUIRE) & 1u) != 0 &&
           (hv->feat_eax & HV_FEAT_SYNTIMERS) != 0 &&
           ((hv->feat_edx & HV_FEAT_STIMER_DIRECT_EDX) != 0 ||
            (hv->feat_eax & HV_FEAT_SYNIC) != 0);
}

void engine_hv_get_state(void *priv, uint32_t cpu_index, EngineHyperVState *out) {
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    if (!priv || cpu_index >= MAX_VCPUS)
        return;
    HvSharedBlock *hv = (HvSharedBlock *)((uint8_t *)priv + HV_SHARED_OFF);
    if (__atomic_load_n(&hv->magic, __ATOMIC_ACQUIRE) != HV_SHARED_MAGIC ||
        __atomic_load_n(&hv->enabled, __ATOMIC_ACQUIRE) == 0)
        return;
    uint32_t feat = __atomic_load_n(&hv->feat_eax, __ATOMIC_RELAXED);
    uint64_t s1, done, g_os, g_os_zero, g_hc, g_hc_nz, g_tsc, v_os, v_hc, v_tsc;
    for (;;) {
        s1 = __atomic_load_n(&hv->part_sync_seq, __ATOMIC_ACQUIRE);
        if (s1 & 1ULL) {
            __asm__ volatile("yield");
            continue;
        }
        done = __atomic_load_n(&hv->part_sync_done_gen, __ATOMIC_ACQUIRE);
        g_os = hv->part_sync_gen_os_id;
        g_os_zero = hv->part_sync_gen_os_id_zero;
        g_hc = hv->part_sync_gen_hypercall;
        g_hc_nz = hv->part_sync_gen_hc_nonzero_os;
        g_tsc = hv->part_sync_gen_ref_tsc;
        v_os = hv->pending_guest_os_id;
        v_hc = hv->pending_hypercall_msr;
        v_tsc = hv->pending_ref_tsc_msr;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&hv->part_sync_seq, __ATOMIC_ACQUIRE) == s1)
            break;
    }
    bool os_pending = g_os > done && g_os <= s1;
    bool os_zero_pending = g_os_zero > done && g_os_zero <= s1;
    bool hc_nz_after_zero = g_hc_nz > g_os_zero && g_hc_nz <= s1;
    bool hc_pending = g_hc > done && g_hc <= s1;
    bool tsc_pending = g_tsc > done && g_tsc <= s1;
    uint64_t os_id = os_pending ? v_os : __atomic_load_n(&hv->guest_os_id, __ATOMIC_ACQUIRE);
    uint64_t hc_msr;
    if (hc_pending) {
        bool hc_disabled_by_zero = os_zero_pending && !hc_nz_after_zero;
        hc_msr = (!hc_disabled_by_zero && os_id != 0 && (v_hc & 1ULL)) ? ((v_hc & ~0xFFFULL) | 1ULL) : (v_hc & ~1ULL);
    } else {
        hc_msr = __atomic_load_n(&hv->hypercall_msr, __ATOMIC_ACQUIRE);
        if ((os_pending && !os_id) || (os_zero_pending && !hc_nz_after_zero))
            hc_msr &= ~1ULL;
    }
    uint64_t tsc_msr = (tsc_pending && (feat & HV_FEAT_REFERENCE_TSC))
        ? v_tsc : __atomic_load_n(&hv->ref_tsc_msr, __ATOMIC_ACQUIRE);
    HvCpuShared *hvc = &hv->cpu[cpu_index];
    uint64_t aa_msr = (__atomic_load_n(&hvc->pending_apic_assist, __ATOMIC_ACQUIRE) != 0 &&
                       (feat & HV_FEAT_APIC_ACCESS))
        ? hvc->pending_apic_assist_val
        : __atomic_load_n(&hvc->apic_assist_msr, __ATOMIC_ACQUIRE);
    out->guest_os_id = os_id;
    out->hypercall_msr = hc_msr;
    out->ref_tsc_msr = tsc_msr;
    out->apic_assist_msr = aa_msr;
}

void engine_hv_sync_from_host(void *priv, uint32_t cpu_index, const EngineHyperVState *state, uint32_t mask) {
    if (!priv || !state || !mask || cpu_index >= MAX_VCPUS)
        return;
    HvSharedBlock *hv = (HvSharedBlock *)((uint8_t *)priv + HV_SHARED_OFF);
    if (__atomic_load_n(&hv->magic, __ATOMIC_ACQUIRE) != HV_SHARED_MAGIC ||
        __atomic_load_n(&hv->enabled, __ATOMIC_ACQUIRE) == 0)
        return;
    uint32_t part_mask = mask & (ENGINE_HV_SYNC_GUEST_OS_ID | ENGINE_HV_SYNC_HYPERCALL | ENGINE_HV_SYNC_REF_TSC);
    if (part_mask) {
        uint64_t s = __atomic_load_n(&hv->part_sync_seq, __ATOMIC_RELAXED);
        uint64_t next = s + 2ULL;
        __atomic_store_n(&hv->part_sync_seq, s + 1ULL, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        uint64_t done = __atomic_load_n(&hv->part_sync_done_gen, __ATOMIC_ACQUIRE);
        uint64_t os_now;
        if (part_mask & ENGINE_HV_SYNC_GUEST_OS_ID) {
            os_now = state->guest_os_id;
            hv->pending_guest_os_id = os_now;
            hv->part_sync_gen_os_id = next;
            if (os_now == 0ULL) {
                hv->part_sync_gen_os_id_zero = next;
                hv->pending_hypercall_msr &= ~1ULL;
                hv->part_sync_gen_hc_nonzero_os = 0ULL;
            }
        } else if (hv->part_sync_gen_os_id > done && hv->part_sync_gen_os_id <= s) {
            os_now = hv->pending_guest_os_id;
        } else {
            os_now = __atomic_load_n(&hv->guest_os_id, __ATOMIC_ACQUIRE);
        }
        if (part_mask & ENGINE_HV_SYNC_HYPERCALL) {
            hv->pending_hypercall_msr = (os_now != 0ULL) ? state->hypercall_msr : (state->hypercall_msr & ~1ULL);
            hv->part_sync_gen_hypercall = next;
            if (os_now != 0ULL)
                hv->part_sync_gen_hc_nonzero_os = next;
        }
        if (part_mask & ENGINE_HV_SYNC_REF_TSC) {
            hv->pending_ref_tsc_msr = state->ref_tsc_msr;
            hv->part_sync_gen_ref_tsc = next;
        }
        __atomic_store_n(&hv->part_sync_seq, next, __ATOMIC_RELEASE);
    }
    if (mask & ENGINE_HV_SYNC_APIC_ASSIST) {
        HvCpuShared *hvc = &hv->cpu[cpu_index];
        hvc->pending_apic_assist_val = state->apic_assist_msr;
        __atomic_store_n(&hvc->pending_apic_assist, 1u, __ATOMIC_RELEASE);
    }
}

void engine_hv_get_stimer_handoff_priv(void *priv, uint32_t cpu_index, EngineHvStimerState *out) {
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    if (!priv || cpu_index >= MAX_VCPUS)
        return;
    HvSharedBlock *hv = (HvSharedBlock *)((uint8_t *)priv + HV_SHARED_OFF);
    if (__atomic_load_n(&hv->magic, __ATOMIC_ACQUIRE) != HV_SHARED_MAGIC ||
        __atomic_load_n(&hv->enabled, __ATOMIC_ACQUIRE) == 0)
        return;
    HvStimerHandoff *h = &hv->stimer_handoff[cpu_index];
    uint32_t mask = __atomic_load_n(&h->handoff_mask, __ATOMIC_ACQUIRE) & 0xFu;
    uint32_t raw_pmask = h->handoff_pending_mask & 0xFu;
    if (mask || raw_pmask) {
        uint32_t nmask = h->handoff_next_exp_mask & mask;
        out->mask = mask;
        out->pending_mask = raw_pmask;
        out->next_exp_mask = nmask;
        for (int i = 0; i < 4; i++) {
            out->cfg[i] = h->handoff_cfg[i];
            out->cnt[i] = h->handoff_cnt[i];
            out->pending_exp[i] = (raw_pmask & (1u << i)) ? h->handoff_pending_exp[i] : 0ULL;
            out->next_exp_ns[i] = (nmask & (1u << i)) ? h->handoff_next_exp_ns[i] : 0ULL;
        }
        h->handoff_pending_mask = 0u;
        h->handoff_next_exp_mask = 0u;
        __atomic_store_n(&h->handoff_mask, 0u, __ATOMIC_RELEASE);
    } else {
        // Defensive fallback if engine_run() stopped before EL1 consumed adopted STIMERs.
        uint32_t amask = __atomic_load_n(&h->adopt_mask, __ATOMIC_ACQUIRE) & 0xFu;
        if (amask) {
            uint32_t apmask = h->adopt_pending_mask & amask;
            uint32_t anmask = h->adopt_next_exp_mask & amask;
            out->mask = amask;
            out->pending_mask = apmask;
            out->next_exp_mask = anmask;
            for (int i = 0; i < 4; i++) {
                out->cfg[i] = h->adopt_cfg[i];
                out->cnt[i] = h->adopt_cnt[i];
                out->pending_exp[i] = (apmask & (1u << i)) ? h->adopt_pending_exp[i] : 0ULL;
                out->next_exp_ns[i] = (anmask & (1u << i)) ? h->adopt_next_exp_ns[i] : 0ULL;
            }
            h->adopt_pending_mask = 0u;
            h->adopt_next_exp_mask = 0u;
            __atomic_store_n(&h->adopt_mask, 0u, __ATOMIC_RELEASE);
        }
    }
}

void engine_hv_set_stimer_adopt_priv(void *priv, uint32_t cpu_index, const EngineHvStimerState *state) {
    if (!priv || !state || cpu_index >= MAX_VCPUS)
        return;
    HvSharedBlock *hv = (HvSharedBlock *)((uint8_t *)priv + HV_SHARED_OFF);
    if (__atomic_load_n(&hv->magic, __ATOMIC_ACQUIRE) != HV_SHARED_MAGIC ||
        __atomic_load_n(&hv->enabled, __ATOMIC_ACQUIRE) == 0)
        return;
    HvStimerHandoff *h = &hv->stimer_handoff[cpu_index];
    h->handoff_pending_mask = 0u;
    h->handoff_next_exp_mask = 0u;
    __atomic_store_n(&h->handoff_mask, 0u, __ATOMIC_RELEASE);
    uint32_t mask = state->mask & 0xFu;
    uint32_t pmask = state->pending_mask & mask;
    uint32_t nmask = state->next_exp_mask & mask;
    for (int i = 0; i < 4; i++) {
        h->adopt_cfg[i] = state->cfg[i];
        h->adopt_cnt[i] = state->cnt[i];
        h->adopt_pending_exp[i] = (pmask & (1u << i)) ? state->pending_exp[i] : 0ULL;
        h->adopt_next_exp_ns[i] = (nmask & (1u << i)) ? state->next_exp_ns[i] : 0ULL;
    }
    h->adopt_pending_mask = pmask;
    h->adopt_next_exp_mask = nmask;
    if (state->synic_valid) {
        h->synic_simp = state->synic_simp;
        for (int s = 0; s < 16; s++)
            h->synic_sint[s] = state->synic_sint[s];
        __atomic_store_n(&h->synic_valid, 1u, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&h->synic_valid, 0u, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&h->adopt_mask, mask, __ATOMIC_RELEASE);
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
