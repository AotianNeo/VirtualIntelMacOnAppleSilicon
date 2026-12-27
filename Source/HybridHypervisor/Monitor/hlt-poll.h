#pragma once

#include <stdbool.h>
#include <stdint.h>

// CNTVCT_EL0 runs at 24 MHz on the Apple Silicon host. XP's SMP scheduler
// moves work between idle CPUs in bursts. A 20 us poll misses many of those
// handoffs and turns a local interrupt into a host sleep and wakeup.
typedef struct {
    uint32_t step;
    uint32_t cap;
    uint32_t fast_wake;
    bool gradual_decay;
} HltPollPolicy;

static inline HltPollPolicy hlt_poll_policy(bool xp_guest, uint32_t vcpus) {
    if (xp_guest && vcpus > 1)
        return (HltPollPolicy){50u * 24u, 250u * 24u, 500u * 24u, false};
    // Non-XP guests use the 100 us adaptive window (step 10 us, cap 100 us) with gradual >>= 1 decay
    // on >= 100 us sleeps so bursty SMP IPIs and GPU completions stay polled without burning idle CPU.
    return (HltPollPolicy){10u * 24u, 100u * 24u, 100u * 24u, true};
}

static inline uint32_t hlt_poll_after_wake(HltPollPolicy policy, uint32_t current,
                                           uint64_t sleep_ticks, bool irq) {
    if (sleep_ticks >= policy.fast_wake)
        return policy.gradual_decay ? (current >> 1) : 0u;
    if (!irq)
        return current;
    if (!current)
        return policy.step;
    return current >= policy.cap / 2u ? policy.cap : current * 2u;
}
