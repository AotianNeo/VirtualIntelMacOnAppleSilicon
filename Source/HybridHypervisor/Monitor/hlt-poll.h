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
} HltPollPolicy;

static inline HltPollPolicy hlt_poll_policy(bool xp_guest, uint32_t vcpus) {
    if (xp_guest && vcpus > 1)
        return (HltPollPolicy){50u * 24u, 250u * 24u, 500u * 24u};
    return (HltPollPolicy){5u * 24u, 20u * 24u, 100u * 24u};
}

static inline uint32_t hlt_poll_after_wake(HltPollPolicy policy, uint32_t current,
                                           uint64_t sleep_ticks, bool irq) {
    if (sleep_ticks >= policy.fast_wake)
        return 0;
    if (!irq)
        return current;
    if (!current)
        return policy.step;
    return current >= policy.cap / 2u ? policy.cap : current * 2u;
}
