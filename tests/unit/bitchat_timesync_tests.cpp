// Ported from the MeshCore-BitChat fork (test/test_bitchat_time_sync).
#include "test.h"
#include <helpers/bitchat/BitchatTimeSync.h>

namespace {
typedef BitchatTimeSyncPolicy P;
const int64_t MIN = 60000;
const int64_t HOUR = 3600000;
}

TEST(bitchat_ts_untrusted, "UNIT-BITCHAT-TIME-001", "Untrusted clock adopts even an unverified announce") {
    P p;
    CHECK(p.shouldAdopt(P::CLOCK_UNTRUSTED, false, -5 * HOUR, 1, 0));
    CHECK(p.shouldAdopt(P::CLOCK_UNTRUSTED, false, 5 * HOUR, 1, 0));
}
TEST(bitchat_ts_unverified, "UNIT-BITCHAT-TIME-002", "Unverified announces never move a weak or trusted clock") {
    P p;
    CHECK(!p.shouldAdopt(P::CLOCK_WEAK, false, 5 * MIN, 1, 0));
    CHECK(!p.shouldAdopt(P::CLOCK_TRUSTED, false, 5 * MIN, 1, 0));
    CHECK(!p.shouldAdopt(P::CLOCK_TRUSTED, false, -5 * MIN, 1, 0));
}
TEST(bitchat_ts_weak, "UNIT-BITCHAT-TIME-003", "A verified announce replaces a weak clock in either direction") {
    P p;
    CHECK(p.shouldAdopt(P::CLOCK_WEAK, true, -3 * HOUR, 1, 0));
    CHECK(p.shouldAdopt(P::CLOCK_WEAK, true, 10, 1, 0));
}
TEST(bitchat_ts_tolerance, "UNIT-BITCHAT-TIME-004", "A trusted clock ignores differences up to 60 s") {
    P p;
    CHECK(!p.shouldAdopt(P::CLOCK_TRUSTED, true, MIN, 1, 0));
    CHECK(!p.shouldAdopt(P::CLOCK_TRUSTED, true, -MIN, 1, 0));
    CHECK(!P::needsVerification(P::CLOCK_TRUSTED, 30000));
    CHECK(P::needsVerification(P::CLOCK_TRUSTED, 2 * MIN));
    CHECK(P::needsVerification(P::CLOCK_WEAK, 0));
    CHECK(P::needsVerification(P::CLOCK_UNTRUSTED, 0));
}
TEST(bitchat_ts_forward, "UNIT-BITCHAT-TIME-005", "A trusted clock moves forward on one verified peer") {
    P p;
    CHECK(p.shouldAdopt(P::CLOCK_TRUSTED, true, 2 * MIN, 1, 0));
}
TEST(bitchat_ts_back_one, "UNIT-BITCHAT-TIME-006", "A trusted clock never jumps back on one peer") {
    P p;
    for (uint32_t t = 0; t < 600000; t += 5000) CHECK(!p.shouldAdopt(P::CLOCK_TRUSTED, true, -10 * MIN, 1, t));
}
TEST(bitchat_ts_back_two, "UNIT-BITCHAT-TIME-007", "Backwards needs two agreeing peers and consumes the candidate") {
    P p;
    CHECK(!p.shouldAdopt(P::CLOCK_TRUSTED, true, -10 * MIN, 1, 1000));
    CHECK(p.shouldAdopt(P::CLOCK_TRUSTED, true, -10 * MIN + 20000, 2, 20000));
    CHECK(!p.shouldAdopt(P::CLOCK_TRUSTED, true, -10 * MIN, 3, 30000));
}
TEST(bitchat_ts_disagree, "UNIT-BITCHAT-TIME-008", "Backwards is refused when the peers disagree") {
    P p;
    CHECK(!p.shouldAdopt(P::CLOCK_TRUSTED, true, -10 * MIN, 1, 1000));
    CHECK(!p.shouldAdopt(P::CLOCK_TRUSTED, true, -30 * MIN, 2, 2000));
}
TEST(bitchat_ts_expire, "UNIT-BITCHAT-TIME-009", "The backwards confirmation window expires") {
    P p;
    CHECK(!p.shouldAdopt(P::CLOCK_TRUSTED, true, -10 * MIN, 1, 1000));
    CHECK(!p.shouldAdopt(P::CLOCK_TRUSTED, true, -10 * MIN, 2, 1000 + P::CONFIRM_WINDOW_MS + 1));
}
TEST(bitchat_ts_forward_clears, "UNIT-BITCHAT-TIME-010", "A forward adoption clears the backwards candidate") {
    P p;
    CHECK(!p.shouldAdopt(P::CLOCK_TRUSTED, true, -10 * MIN, 1, 1000));
    CHECK(p.shouldAdopt(P::CLOCK_TRUSTED, true, 5 * MIN, 3, 2000));
    CHECK(!p.shouldAdopt(P::CLOCK_TRUSTED, true, -10 * MIN, 2, 3000));
}
TEST(bitchat_ts_wrap, "UNIT-BITCHAT-TIME-011", "The confirmation window survives millis() wraparound") {
    P p;
    CHECK(!p.shouldAdopt(P::CLOCK_TRUSTED, true, -10 * MIN, 1, 0xFFFFF000u));
    CHECK(p.shouldAdopt(P::CLOCK_TRUSTED, true, -10 * MIN, 2, 0x00001000u));
}
