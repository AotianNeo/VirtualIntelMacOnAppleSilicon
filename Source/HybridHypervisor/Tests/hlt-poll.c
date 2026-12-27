#include <assert.h>
#include "../Monitor/hlt-poll.h"

static void check(HltPollPolicy p, uint32_t step, uint32_t cap, uint32_t reset, bool gradual) {
    uint32_t cur = 0;
    assert(hlt_poll_after_wake(p, cur, 0, false) == 0);
    for (int i = 0; i < 12; i++) {
        uint32_t expected = !cur ? step : cur * 2;
        cur = hlt_poll_after_wake(p, cur, reset - 1, true);
        assert(cur == (expected > cap ? cap : expected));
        assert(hlt_poll_after_wake(p, cur, 1, false) == cur);
        assert(hlt_poll_after_wake(p, cur, reset, true) == (gradual ? (cur >> 1) : 0u));
        assert(hlt_poll_after_wake(p, cur, UINT64_MAX, false) == (gradual ? (cur >> 1) : 0u));
    }
    assert(cur == cap);
}

int main(void) {
    check(hlt_poll_policy(false, 16), 240, 2400, 2400, true);
    check(hlt_poll_policy(true, 1), 240, 2400, 2400, true);
    check(hlt_poll_policy(true, 2), 1200, 6000, 12000, false);
    check(hlt_poll_policy(true, 16), 1200, 6000, 12000, false);
}
