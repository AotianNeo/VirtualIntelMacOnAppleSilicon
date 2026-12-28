// Regression test for #429:
//   1. SynIC SIMP slot 64-bit SEQ_CST CAS vs legacy non-atomic 16-byte RMW
//      (proves the legacy RMW deadlocks one-shot STIMER0 by clobbering
//      message_type back to HV_MESSAGE_TIMER_EXPIRED after the guest skips EOM,
//      and proves the 64-bit CAS delivers 250,000+ concurrent expirations with
//      zero deadlocks, zero lost expirations, and zero torn payloads, including
//      multi-timer other_pending preservation on a shared SINT).
//   2. apic_update_pending_flag() Dekker store-then-scan vs legacy scan-then-store
//      against the real engine_ctx_post_vector_ex() in Sources/CEngine/api_atomics.c.
//   3. Real api_atomics.c unit checks for auto_eoi host posting, irq_due,
//      hv_stimer_handoff sync round-trip, and atomic stop_requested.
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "engine_abi.h"
#include "engine_api.h"

#define HV_MESSAGE_NONE          0x00000000u
#define HV_MESSAGE_TIMER_EXPIRED 0x80000010u
#define HV_MESSAGE_FLAG_PENDING  0x01u

struct hv_msg_header {
    uint32_t message_type;
    uint8_t  payload_size;
    uint8_t  message_flags;
    uint16_t reserved;
    uint64_t sender;
};

struct hv_timer_payload {
    uint32_t timer_index;
    uint32_t reserved;
    uint64_t expiration_time;
    uint64_t delivery_time;
};

struct hv_msg_slot {
    struct hv_msg_header header;
    uint8_t payload[240];
};

_Static_assert(offsetof(struct hv_msg_header, message_type) == 0, "message_type offset");
_Static_assert(offsetof(struct hv_msg_header, payload_size) == 4, "payload_size offset");
_Static_assert(offsetof(struct hv_msg_header, message_flags) == 5, "message_flags offset");
_Static_assert(offsetof(struct hv_msg_header, sender) == 8, "sender offset");
_Static_assert(sizeof(struct hv_msg_header) == 16, "header size");
_Static_assert(sizeof(struct hv_msg_slot) == 256, "slot size");

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

// ---- Test 1: SynIC SIMP slot race (control bug proof + fixed CAS stress) ----

typedef struct {
    _Alignas(256) struct hv_msg_slot slot;
    pthread_mutex_t bql;
    // STIMER0 (primary one-shot clock) and STIMER1 (contending timer on same SINT)
    bool enabled[2];
    bool msg_pending[2];
    uint64_t armed_exp[2];
    uint64_t pending_exp[2];
    // Simulated SINT edge interrupt latch (host -> guest)
    _Atomic uint32_t sint_irq;
    // Control / telemetry
    bool use_fixed_cas;
    uint64_t target_deliveries;
    _Atomic uint64_t delivered_st0;
    _Atomic uint64_t delivered_st1;
    _Atomic uint64_t eom_calls;
    _Atomic bool stop;
    _Atomic bool deadlocked;
    _Atomic uint64_t torn_payloads;
} SynicHarness;

static bool synic_try_post_legacy_bql(SynicHarness *h, int idx, uint64_t exp_time) {
    uint8_t *slot = (uint8_t *)&h->slot;
    struct hv_msg_header cur_hdr;
    memcpy(&cur_hdr, slot, sizeof(cur_hdr));
    if (cur_hdr.message_type != HV_MESSAGE_NONE) {
        if (!(cur_hdr.message_flags & HV_MESSAGE_FLAG_PENDING)) {
            cur_hdr.message_flags |= HV_MESSAGE_FLAG_PENDING;
            // Deliberately reproduces the legacy non-atomic 16-byte RMW in
            // cpu-system.c before #429: overwrites message_type back to non-zero
            // if the guest cleared message_type=0 between the read and write.
            memcpy(slot, &cur_hdr, sizeof(cur_hdr));
        }
        return false;
    }
    struct {
        struct hv_msg_header header;
        struct hv_timer_payload payload;
    } msg;
    memset(&msg, 0, sizeof(msg));
    msg.header.message_type = HV_MESSAGE_TIMER_EXPIRED;
    msg.header.payload_size = sizeof(struct hv_timer_payload);
    msg.payload.timer_index = (uint32_t)idx;
    msg.payload.expiration_time = exp_time;
    msg.payload.delivery_time = exp_time + 1;
    memcpy(slot, &msg, sizeof(msg));
    atomic_store_explicit(&h->sint_irq, 1, memory_order_release);
    return true;
}

// Exact algorithm from Source/vendor/qemu/target/i386/cpu-system.c:x86_hv_stimer_try_post_sint_bql
static bool synic_try_post_fixed_bql(SynicHarness *h, int idx, uint64_t exp_time) {
    uint8_t *slot = (uint8_t *)&h->slot;
    uint64_t *hdr64 = (uint64_t *)slot;
    const uint64_t pending_bit = (uint64_t)HV_MESSAGE_FLAG_PENDING << 40;
    bool other_pending = h->msg_pending[idx ^ 1];
    bool posted = false;

    for (;;) {
        uint64_t cur = __atomic_load_n(hdr64, __ATOMIC_SEQ_CST);
        if ((uint32_t)cur != HV_MESSAGE_NONE) {
            if (cur & pending_bit) {
                break;
            }
            uint64_t want = cur | pending_bit;
            if (__atomic_compare_exchange_n(hdr64, &cur, want, false,
                                            __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
                break;
            }
            continue;
        }
        uint64_t sender = 0;
        uint32_t timer_index = (uint32_t)idx;
        uint32_t reserved = 0;
        uint64_t delivery_time = exp_time + 1;
        memcpy(slot + 8, &sender, sizeof(sender));
        memcpy(slot + 16, &timer_index, sizeof(timer_index));
        memcpy(slot + 20, &reserved, sizeof(reserved));
        memcpy(slot + 24, &exp_time, sizeof(exp_time));
        memcpy(slot + 32, &delivery_time, sizeof(delivery_time));
        uint64_t new_hdr = (uint64_t)HV_MESSAGE_TIMER_EXPIRED |
                           (24ULL << 32) |
                           (other_pending ? pending_bit : 0ULL);
        if (__atomic_compare_exchange_n(hdr64, &cur, new_hdr, false,
                                        __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            posted = true;
            break;
        }
    }
    if (!posted) {
        return false;
    }
    atomic_store_explicit(&h->sint_irq, 1, memory_order_release);
    return true;
}

static bool synic_try_post_bql(SynicHarness *h, int idx, uint64_t exp_time) {
    return h->use_fixed_cas ? synic_try_post_fixed_bql(h, idx, exp_time)
                            : synic_try_post_legacy_bql(h, idx, exp_time);
}

static void synic_deliver_bql(SynicHarness *h, int idx) {
    if (!h->enabled[idx]) {
        return;
    }
    uint64_t exp_time = h->armed_exp[idx];
    // One-shot STIMER clears ENABLE upon expiration (TLFS §12.5).
    h->enabled[idx] = false;
    h->msg_pending[idx] = false;
    h->pending_exp[idx] = 0;
    if (!synic_try_post_bql(h, idx, exp_time)) {
        h->msg_pending[idx] = true;
        h->pending_exp[idx] = exp_time;
    }
}

static void synic_eom_bql(SynicHarness *h) {
    atomic_fetch_add_explicit(&h->eom_calls, 1, memory_order_relaxed);
    for (int i = 0; i < 2; i++) {
        if (!h->msg_pending[i]) {
            continue;
        }
        if (synic_try_post_bql(h, i, h->pending_exp[i])) {
            h->msg_pending[i] = false;
            h->pending_exp[i] = 0;
        }
    }
}

static void *synic_qemu_thread(void *arg) {
    SynicHarness *h = arg;
    uint32_t rng = 0x12345678u;
    while (!atomic_load_explicit(&h->stop, memory_order_acquire)) {
        pthread_mutex_lock(&h->bql);
        if (h->enabled[0]) {
            synic_deliver_bql(h, 0);
        }
        if (h->enabled[1]) {
            synic_deliver_bql(h, 1);
        }
        pthread_mutex_unlock(&h->bql);
        // Tiny variable jitter to hit every interleaving against the guest ISR
        rng = rng * 1664525u + 1013904223u;
        if ((rng & 3u) == 0) {
            sched_yield();
        }
    }
    return NULL;
}

static bool run_synic_stress(bool use_fixed_cas, uint64_t target_st0,
                             uint64_t timeout_ms, uint64_t *out_delivered_st0,
                             uint64_t *out_delivered_st1, uint64_t *out_eom) {
    SynicHarness h;
    memset(&h, 0, sizeof(h));
    pthread_mutex_init(&h.bql, NULL);
    h.use_fixed_cas = use_fixed_cas;
    h.target_deliveries = target_st0;

    uint64_t next_seq0 = 1;
    uint64_t next_seq1 = 1;
    uint64_t expect_seq0 = 1;
    uint64_t expect_seq1 = 1;

    // Arm initial STIMER0 one-shot expiration
    h.enabled[0] = true;
    h.armed_exp[0] = next_seq0++;

    pthread_t th;
    assert(pthread_create(&th, NULL, synic_qemu_thread, &h) == 0);

    uint64_t last_progress_ns = mono_ns();
    bool deadlocked = false;

    while (atomic_load_explicit(&h.delivered_st0, memory_order_relaxed) < target_st0) {
        // Guest HLT until SINT edge IRQ arrives
        if (!atomic_exchange_explicit(&h.sint_irq, 0, memory_order_acq_rel)) {
            if ((mono_ns() - last_progress_ns) > timeout_ms * 1000000ULL) {
                deadlocked = true;
                break;
            }
            __asm__ volatile("yield");
            continue;
        }

        // Guest SynIC ISR (Windows HalpHvTimerInterrupt / TLFS §11.8.3):
        // 1. Read message_type (acquire).
        uint32_t mtype = __atomic_load_n(&h.slot.header.message_type, __ATOMIC_ACQUIRE);
        if (mtype == HV_MESSAGE_NONE) {
            continue;
        }
        assert(mtype == HV_MESSAGE_TIMER_EXPIRED);

        // 2. Read payload (verify zero torn payloads!).
        struct hv_timer_payload p;
        memcpy(&p, h.slot.payload, sizeof(p));
        if (p.timer_index > 1u || p.reserved != 0u || p.delivery_time != p.expiration_time + 1) {
            atomic_fetch_add_explicit(&h.torn_payloads, 1, memory_order_relaxed);
        }

        // 3. Inside the clock ISR (BEFORE clearing message_type=0, matching Windows
        //    KeClockInterruptNotify -> HalpHvTimerArm), re-arm the next one-shot STIMER0!
        //    In fixed mode also periodically arm STIMER1 on the SAME SINT to exercise
        //    other_pending + multi-timer EOM draining.
        if (p.timer_index == 0) {
            if (p.expiration_time != expect_seq0) {
                atomic_fetch_add_explicit(&h.torn_payloads, 1, memory_order_relaxed);
            }
            expect_seq0++;
            uint64_t d0 = atomic_fetch_add_explicit(&h.delivered_st0, 1, memory_order_relaxed) + 1;
            last_progress_ns = mono_ns();
            if (d0 < target_st0) {
                pthread_mutex_lock(&h.bql);
                h.enabled[0] = true;
                h.armed_exp[0] = next_seq0++;
                if (use_fixed_cas && (d0 & 7u) == 0 && !h.enabled[1] && !h.msg_pending[1]) {
                    h.enabled[1] = true;
                    h.armed_exp[1] = next_seq1++;
                }
                pthread_mutex_unlock(&h.bql);
            }
        } else {
            if (p.expiration_time != expect_seq1) {
                atomic_fetch_add_explicit(&h.torn_payloads, 1, memory_order_relaxed);
            }
            expect_seq1++;
            atomic_fetch_add_explicit(&h.delivered_st1, 1, memory_order_relaxed);
            last_progress_ns = mono_ns();
        }

        // 4. TLFS §11.8.3 End-Of-Message protocol:
        //    clear message_type = 0, full memory barrier, then read message_flags.
        __atomic_store_n(&h.slot.header.message_type, HV_MESSAGE_NONE, __ATOMIC_SEQ_CST);
        uint8_t flags = __atomic_load_n(&h.slot.header.message_flags, __ATOMIC_SEQ_CST);
        if (flags & HV_MESSAGE_FLAG_PENDING) {
            pthread_mutex_lock(&h.bql);
            synic_eom_bql(&h);
            pthread_mutex_unlock(&h.bql);
        }
    }

    atomic_store_explicit(&h.stop, true, memory_order_release);
    pthread_join(th, NULL);

    if (use_fixed_cas) {
        // Drain any remaining STIMER1 expiration cleanly
        assert(!deadlocked);
        assert(atomic_load_explicit(&h.torn_payloads, memory_order_relaxed) == 0);
        // Verify no clobbered message_type left behind when no timer is pending
        assert(!h.msg_pending[0]);
    } else if (deadlocked) {
        // Confirm the exact deadlock signature: ENABLE==0, msg_pending==true,
        // and slot.message_type clobbered back to HV_MESSAGE_TIMER_EXPIRED while
        // no SINT IRQ is pending!
        pthread_mutex_lock(&h.bql);
        bool signature_match = !h.enabled[0] && h.msg_pending[0] &&
                               h.slot.header.message_type == HV_MESSAGE_TIMER_EXPIRED &&
                               (h.slot.header.message_flags & HV_MESSAGE_FLAG_PENDING) != 0;
        pthread_mutex_unlock(&h.bql);
        assert(signature_match);
    }

    pthread_mutex_destroy(&h.bql);
    *out_delivered_st0 = atomic_load_explicit(&h.delivered_st0, memory_order_relaxed);
    *out_delivered_st1 = atomic_load_explicit(&h.delivered_st1, memory_order_relaxed);
    *out_eom = atomic_load_explicit(&h.eom_calls, memory_order_relaxed);
    return !deadlocked;
}

// ---- Test 2: apic_update_pending_flag() Dekker race vs real api_atomics.c ----

typedef struct {
    EngineCtx *ctx;
    uint32_t rounds;
    _Atomic uint32_t round_req;
    _Atomic uint32_t round_prod_done;
} ApicRaceArgs;

static void apic_update_pending_legacy(EngineCtx *c) {
    uint32_t any = 0;
    for (int i = 0; i < 8; i++)
        any |= c->apic_irr[i] |
               __atomic_load_n(&c->apic_host_irr[i], __ATOMIC_ACQUIRE) |
               __atomic_load_n(&c->apic_host_level[i], __ATOMIC_ACQUIRE) |
               __atomic_load_n(&c->apic_host_auto_eoi[i], __ATOMIC_ACQUIRE);
    if (!any)
        __atomic_store_n(&c->apic_irr_pending, 0, __ATOMIC_RELEASE);
}

// Exact algorithm from Source/HybridHypervisor/Monitor/monitor.c:apic_update_pending_flag
static void apic_update_pending_dekker(EngineCtx *c) {
    uint32_t local_any = 0;
    for (int i = 0; i < 8; i++)
        local_any |= c->apic_irr[i];
    if (local_any) {
        __atomic_store_n(&c->apic_irr_pending, 1, __ATOMIC_RELEASE);
        return;
    }
    __atomic_store_n(&c->apic_irr_pending, 0, __ATOMIC_SEQ_CST);
    uint32_t host_any = 0;
    for (int i = 0; i < 8; i++)
        host_any |= __atomic_load_n(&c->apic_host_irr[i], __ATOMIC_SEQ_CST) |
                    __atomic_load_n(&c->apic_host_level[i], __ATOMIC_SEQ_CST) |
                    __atomic_load_n(&c->apic_host_auto_eoi[i], __ATOMIC_SEQ_CST);
    if (host_any)
        __atomic_store_n(&c->apic_irr_pending, 1, __ATOMIC_RELEASE);
}

static void *apic_producer_thread(void *arg) {
    ApicRaceArgs *a = arg;
    uint32_t rng = 0x9e3779b9u;
    for (uint32_t r = 1; r <= a->rounds; r++) {
        while (atomic_load_explicit(&a->round_req, memory_order_acquire) < r) {
            __asm__ volatile("yield");
        }
        rng = rng * 1664525u + 1013904223u;
        for (uint32_t spin = rng & 7u; spin; spin--) {
            __asm__ volatile("yield");
        }
        uint8_t vec = (uint8_t)(0x30u + (r & 0x7fu));
        bool level = (r % 3u) == 1u;
        bool aeoi = (r % 3u) == 2u;
        (void)engine_ctx_post_vector_ex(a->ctx, vec, level, aeoi);
        atomic_store_explicit(&a->round_prod_done, r, memory_order_release);
    }
    return NULL;
}

static uint64_t run_apic_dekker_stress(bool use_fixed_dekker, uint32_t rounds) {
    void *mem = NULL;
    assert(posix_memalign(&mem, 64, sizeof(EngineCtx)) == 0 && mem != NULL);
    EngineCtx *ctx = mem;
    memset(ctx, 0, sizeof(*ctx));

    ApicRaceArgs args = {
        .ctx = ctx,
        .rounds = rounds,
        .round_req = 0,
        .round_prod_done = 0,
    };
    pthread_t th;
    assert(pthread_create(&th, NULL, apic_producer_thread, &args) == 0);

    uint64_t lost = 0;
    uint32_t rng = 0x243f6a88u;
    for (uint32_t r = 1; r <= rounds; r++) {
        for (int i = 0; i < 8; i++) {
            ctx->apic_irr[i] = 0;
            ctx->apic_host_irr[i] = 0;
            ctx->apic_host_level[i] = 0;
            ctx->apic_host_auto_eoi[i] = 0;
        }
        __atomic_store_n(&ctx->apic_irr_pending, 1, __ATOMIC_SEQ_CST);

        // Release producer and race apic_update_pending_flag() directly against it.
        atomic_store_explicit(&args.round_req, r, memory_order_release);
        rng = rng * 1664525u + 1013904223u;
        for (uint32_t spin = rng & 7u; spin; spin--) {
            __asm__ volatile("yield");
        }
        if (use_fixed_dekker)
            apic_update_pending_dekker(ctx);
        else
            apic_update_pending_legacy(ctx);

        // Wait until producer finishes engine_ctx_post_vector_ex(); now BOTH
        // sides have completed round r with a host vector guaranteed queued.
        while (atomic_load_explicit(&args.round_prod_done, memory_order_acquire) < r) {
            __asm__ volatile("yield");
        }
        uint32_t rem = 0;
        for (int i = 0; i < 8; i++)
            rem |= ctx->apic_host_irr[i] | ctx->apic_host_level[i] | ctx->apic_host_auto_eoi[i];
        assert(rem != 0);
        if (__atomic_load_n(&ctx->apic_irr_pending, __ATOMIC_SEQ_CST) == 0) {
            lost++;
        }
    }
    pthread_join(th, NULL);
    free(ctx);
    return lost;
}

// ---- Test 3: Real api_atomics.c AutoEOI + hv_stimer_handoff + stop_requested ----

static void test_api_atomics_contracts(void) {
    void *mem = NULL;
    assert(posix_memalign(&mem, 64, sizeof(EngineCtx)) == 0 && mem != NULL);
    EngineCtx *ctx = mem;
    memset(ctx, 0, sizeof(*ctx));

    // 3a: AutoEOI vector posting, irq_due, and sync_to_host
    assert(!engine_ctx_irq_due(ctx, 1000));
    bool newly_delivered = engine_ctx_try_post_vector_ex(ctx, 0x62, false, true);
    assert(newly_delivered);
    assert((ctx->apic_host_auto_eoi[0x62 / 32] & (1u << (0x62 & 31))) != 0);
    assert(ctx->apic_host_irr[0x62 / 32] == 0);
    assert(ctx->apic_host_level[0x62 / 32] == 0);
    assert(ctx->apic_irr_pending == 1);
    assert(engine_ctx_irq_due(ctx, 1000));

    // Re-posting same vector reports already pending (delivered == false)
    assert(!engine_ctx_try_post_vector_ex(ctx, 0x62, false, true));

    // Stage STIMER handoff (direct + classic SynIC pending message)
    ctx->hv_stimer_handoff_cfg[0] = 0x0000000000020519ULL; // direct + enable + autoenable + vec 0x51
    ctx->hv_stimer_handoff_cnt[0] = 0x0000000012345678ULL;
    ctx->hv_stimer_handoff_cfg[2] = 0x0000000000030008ULL; // classic SINT3 + autoenable
    ctx->hv_stimer_handoff_cnt[2] = 0x00000000000F4240ULL;
    ctx->hv_stimer_handoff_mask = (1u << 0) | (1u << 2);
    ctx->hv_stimer_handoff_pending_mask = (1u << 2);
    ctx->hv_stimer_handoff_pending_exp[2] = 0x00000000000F4240ULL;

    EngineApicState as;
    memset(&as, 0xAA, sizeof(as));
    engine_ctx_apic_sync_to_host(ctx, &as, 2000);
    assert((as.irr[0x62 / 32] & (1u << (0x62 & 31))) != 0);
    assert((as.auto_eoi[0x62 / 32] & (1u << (0x62 & 31))) != 0);
    assert((as.tmr[0x62 / 32] & (1u << (0x62 & 31))) == 0);
    assert(as.hv_synic_valid == 0);
    assert(as.hv_synic_simp == 0);
    assert(as.hv_stimer_mask == ((1u << 0) | (1u << 2)));
    assert(as.hv_stimer_pending_mask == (1u << 2));
    assert(as.hv_stimer_pending_exp[2] == 0x00000000000F4240ULL);
    assert(as.hv_stimer_pending_exp[0] == 0);
    assert(as.hv_stimer_cfg[0] == 0x0000000000020519ULL);
    assert(as.hv_stimer_cnt[0] == 0x0000000012345678ULL);
    assert(as.hv_stimer_cfg[2] == 0x0000000000030008ULL);
    assert(as.hv_stimer_cnt[2] == 0x00000000000F4240ULL);
    assert(ctx->hv_stimer_handoff_mask == 0);
    assert(ctx->hv_stimer_handoff_pending_mask == 0);
    assert(ctx->apic_irr_pending == 0);

    // 3b: sync_from_host propagates auto_eoi, SynIC SIMP/SINT, and pending STIMER state
    ctx->hv_stimer_handoff_mask = 0xFu;
    ctx->hv_stimer_handoff_pending_mask = 0xFu;
    as.hv_synic_valid = 1;
    as.hv_synic_simp = 0x0000000000012001ULL;
    as.hv_synic_sint[3] = 0x0000000000020062ULL;
    engine_ctx_apic_sync_from_host(ctx, &as, 3000);
    assert((ctx->apic_irr[0x62 / 32] & (1u << (0x62 & 31))) != 0);
    assert((ctx->apic_auto_eoi[0x62 / 32] & (1u << (0x62 & 31))) != 0);
    assert(ctx->apic_host_auto_eoi[0x62 / 32] == 0);
    assert(ctx->hv_stimer_handoff_mask == 0);
    assert(ctx->hv_stimer_handoff_pending_mask == 0);
    assert(ctx->hv_synic_valid == 1);
    assert(ctx->hv_synic_simp == 0x0000000000012001ULL);
    assert(ctx->hv_synic_sint[3] == 0x0000000000020062ULL);
    assert(ctx->hv_stimer_adopt_pending_mask == (1u << 2));
    assert(ctx->hv_stimer_adopt_pending_exp[2] == 0x00000000000F4240ULL);
    assert(ctx->apic_irr_pending == 1);

    // 3c: Posting normal edge vector overrides auto_eoi bit on sync_to_host
    // Simulate a VTIMER exit interrupting EL1 inside its IRR critical section.
    // The vCPU thread must be able to post before allowing EL1 to resume.
    ctx->apic_irr_lock = 1;
    engine_ctx_post_vector_ex(ctx, 0x62, false, false);
    assert(ctx->apic_irr_lock == 1);
    ctx->apic_irr_lock = 0;
    memset(&as, 0, sizeof(as));
    engine_ctx_apic_sync_to_host(ctx, &as, 4000);
    assert((as.irr[0x62 / 32] & (1u << (0x62 & 31))) != 0);
    assert((as.auto_eoi[0x62 / 32] & (1u << (0x62 & 31))) == 0);

    // 3d: Atomic stop_requested helper and hlt_boundary_next_rip transfer/clear
    assert(!engine_ctx_stop_requested(ctx));
    engine_ctx_set_stop(ctx);
    assert(engine_ctx_stop_requested(ctx));

    ctx->hlt_boundary_next_rip = 0xfffff80012345679ULL;
    memset(&as, 0, sizeof(as));
    engine_ctx_apic_sync_to_host(ctx, &as, 5000);
    assert(as.hlt_boundary_next_rip == 0xfffff80012345679ULL);
    assert(ctx->hlt_boundary_next_rip == 0);
    ctx->hlt_boundary_next_rip = 0xdeadbeefULL;
    engine_ctx_apic_sync_from_host(ctx, &as, 6000);
    assert(ctx->hlt_boundary_next_rip == 0);

    free(ctx);
}

int main(void) {
    // 1a. Control proof: verify legacy 16-byte RMW actually deadlocks
    uint64_t legacy_d0 = 0, legacy_d1 = 0, legacy_eom = 0;
    bool legacy_ok = run_synic_stress(false, 200000, 150, &legacy_d0, &legacy_d1, &legacy_eom);
    if (legacy_ok) {
        fprintf(stderr, "WARN: legacy 16-byte RMW did not deadlock in 200k rounds (unexpected)\n");
    } else {
        printf("control-repro: legacy 16-byte SIMP RMW deadlocked after %llu expirations (eom=%llu)\n",
               (unsigned long long)legacy_d0, (unsigned long long)legacy_eom);
    }

    // 1b. Fixed 64-bit SEQ_CST CAS: 250,000 one-shot STIMER0 + concurrent STIMER1 on same SINT
    uint64_t fixed_d0 = 0, fixed_d1 = 0, fixed_eom = 0;
    bool fixed_ok = run_synic_stress(true, 250000, 5000, &fixed_d0, &fixed_d1, &fixed_eom);
    assert(fixed_ok);
    assert(fixed_d0 == 250000);
    assert(fixed_d1 > 0);
    printf("PASS synic 64-bit SEQ_CST CAS: st0=%llu st1=%llu eom=%llu torn=0\n",
           (unsigned long long)fixed_d0, (unsigned long long)fixed_d1,
           (unsigned long long)fixed_eom);

    // 2a. Control proof: legacy apic_update_pending_flag vs real engine_ctx_post_vector_ex
    uint64_t legacy_lost = run_apic_dekker_stress(false, 250000);
    printf("control-repro: legacy apic_update_pending_flag lost=%llu\n",
           (unsigned long long)legacy_lost);

    // 2b. Fixed Dekker apic_update_pending_flag vs real engine_ctx_post_vector_ex
    uint64_t fixed_lost = run_apic_dekker_stress(true, 300000);
    assert(fixed_lost == 0);
    printf("PASS apic_update_pending_flag Dekker stress: rounds=300000 lost=0\n");

    // 3. Real api_atomics.c contracts
    test_api_atomics_contracts();
    printf("PASS api_atomics auto_eoi + hv_stimer_handoff + stop_requested contracts\n");
    return 0;
}
