// Copyright (c) 2012-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <sync.h>
#include <block_queue.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>
#include <boost/thread/mutex.hpp>

#include <mutex>
#include <thread>
#include <atomic>
#include <chrono>
#include <set>
#include <vector>

namespace {
template <typename MutexType>
void TestPotentialDeadLockDetected(MutexType& mutex1, MutexType& mutex2)
{
    {
        LOCK2(mutex1, mutex2);
    }
    BOOST_CHECK(LockStackEmpty());
    bool error_thrown = false;
    try {
        LOCK2(mutex2, mutex1);
    } catch (const std::logic_error& e) {
        BOOST_CHECK_EQUAL(e.what(), "potential deadlock detected: mutex1 -> mutex2 -> mutex1");
        error_thrown = true;
    }
    BOOST_CHECK(LockStackEmpty());
    #ifdef DEBUG_LOCKORDER
    BOOST_CHECK(error_thrown);
    #else
    BOOST_CHECK(!error_thrown);
    #endif
}

#ifdef DEBUG_LOCKORDER
template <typename MutexType>
void TestDoubleLock2(MutexType& m)
{
    ENTER_CRITICAL_SECTION(m);
    LEAVE_CRITICAL_SECTION(m);
}

template <typename MutexType>
void TestDoubleLock(bool should_throw)
{
    const bool prev = g_debug_lockorder_abort;
    g_debug_lockorder_abort = false;

    MutexType m;
    ENTER_CRITICAL_SECTION(m);
    if (should_throw) {
        BOOST_CHECK_EXCEPTION(
            TestDoubleLock2(m), std::logic_error, [](const std::logic_error& e) {
                return strcmp(e.what(), "double lock detected") == 0;
            });
    } else {
        BOOST_CHECK_NO_THROW(TestDoubleLock2(m));
    }
    LEAVE_CRITICAL_SECTION(m);

    BOOST_CHECK(LockStackEmpty());

    g_debug_lockorder_abort = prev;
}
#endif /* DEBUG_LOCKORDER */

template <typename MutexType>
void TestInconsistentLockOrderDetected(MutexType& mutex1, MutexType& mutex2) NO_THREAD_SAFETY_ANALYSIS
{
    ENTER_CRITICAL_SECTION(mutex1);
    ENTER_CRITICAL_SECTION(mutex2);
#ifdef DEBUG_LOCKORDER
    BOOST_CHECK_EXCEPTION(LEAVE_CRITICAL_SECTION(mutex1), std::logic_error, HasReason("mutex1 was not most recent critical section locked"));
#endif // DEBUG_LOCKORDER
    LEAVE_CRITICAL_SECTION(mutex2);
    LEAVE_CRITICAL_SECTION(mutex1);
    BOOST_CHECK(LockStackEmpty());
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(sync_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(potential_deadlock_detected)
{
    #ifdef DEBUG_LOCKORDER
    bool prev = g_debug_lockorder_abort;
    g_debug_lockorder_abort = false;
    #endif

    RecursiveMutex rmutex1, rmutex2;
    TestPotentialDeadLockDetected(rmutex1, rmutex2);
    // The second test ensures that lock tracking data have not been broken by exception.
    TestPotentialDeadLockDetected(rmutex1, rmutex2);

    Mutex mutex1, mutex2;
    TestPotentialDeadLockDetected(mutex1, mutex2);
    // The second test ensures that lock tracking data have not been broken by exception.
    TestPotentialDeadLockDetected(mutex1, mutex2);

    #ifdef DEBUG_LOCKORDER
    g_debug_lockorder_abort = prev;
    #endif
}

/* Double lock would produce an undefined behavior. Thus, we only do that if
 * DEBUG_LOCKORDER is activated to detect it. We don't want non-DEBUG_LOCKORDER
 * build to produce tests that exhibit known undefined behavior. */
#ifdef DEBUG_LOCKORDER
BOOST_AUTO_TEST_CASE(double_lock_mutex)
{
    TestDoubleLock<Mutex>(true /* should throw */);
}

BOOST_AUTO_TEST_CASE(double_lock_boost_mutex)
{
    TestDoubleLock<boost::mutex>(true /* should throw */);
}

BOOST_AUTO_TEST_CASE(double_lock_recursive_mutex)
{
    TestDoubleLock<RecursiveMutex>(false /* should not throw */);
}
#endif /* DEBUG_LOCKORDER */

BOOST_AUTO_TEST_CASE(inconsistent_lock_order_detected)
{
#ifdef DEBUG_LOCKORDER
    bool prev = g_debug_lockorder_abort;
    g_debug_lockorder_abort = false;
#endif // DEBUG_LOCKORDER

    RecursiveMutex rmutex1, rmutex2;
    TestInconsistentLockOrderDetected(rmutex1, rmutex2);
    // By checking lock order consistency (CheckLastCritical) before any unlocking (LeaveCritical)
    // the lock tracking data must not have been broken by exception.
    TestInconsistentLockOrderDetected(rmutex1, rmutex2);

    Mutex mutex1, mutex2;
    TestInconsistentLockOrderDetected(mutex1, mutex2);
    // By checking lock order consistency (CheckLastCritical) before any unlocking (LeaveCritical)
    // the lock tracking data must not have been broken by exception.
    TestInconsistentLockOrderDetected(mutex1, mutex2);

#ifdef DEBUG_LOCKORDER
    g_debug_lockorder_abort = prev;
#endif // DEBUG_LOCKORDER
}

BOOST_AUTO_TEST_SUITE_END()

// ----------------------------------------------------------------------------
// Sync-perf Step 2b.1: BlockQueue - the bounded intake->connect block
// hand-off. Pure-logic tests (no node setup, no fixture): FIFO order, both
// backpressure caps, timeout / wake-on-put / shutdown-wakes-getter semantics,
// Clear, peak tracking, and thread-safety under single and multi producer.
// ----------------------------------------------------------------------------
BOOST_AUTO_TEST_SUITE(block_queue_tests)

namespace {
BlockHandoffItem MakeItem(int height, int64_t bytes)
{
    BlockHandoffItem it;
    it.block = std::make_shared<const CBlock>();
    it.pocketBlock = std::make_shared<PocketHelpers::PocketBlock>();
    it.height = height;
    it.bytes = bytes;
    return it;
}
}  // namespace

BOOST_AUTO_TEST_CASE(bq_fifo_order)
{
    BlockQueue q(10, 1 << 20);
    for (int h = 1; h <= 3; h++) BOOST_CHECK(q.Put(MakeItem(h, 100)));
    BOOST_CHECK_EQUAL(q.Size(), 3u);
    BOOST_CHECK_EQUAL(q.Bytes(), 300u);
    for (int h = 1; h <= 3; h++) {
        BlockHandoffItem out;
        BOOST_CHECK(q.Get(out, std::chrono::milliseconds(100)));
        BOOST_CHECK_EQUAL(out.height, h);
    }
    BOOST_CHECK(q.Empty());
    BOOST_CHECK_EQUAL(q.Bytes(), 0u);
}

BOOST_AUTO_TEST_CASE(bq_item_count_cap_backpressure)
{
    BlockQueue q(2, 1 << 20);
    BOOST_CHECK(q.Put(MakeItem(1, 10)));
    BOOST_CHECK(q.Put(MakeItem(2, 10)));
    BOOST_CHECK(!q.Put(MakeItem(3, 10)));          // at the item cap
    BOOST_CHECK_EQUAL(q.Size(), 2u);
    BlockHandoffItem out;
    BOOST_CHECK(q.Get(out, std::chrono::milliseconds(10)));
    BOOST_CHECK_EQUAL(out.height, 1);
    BOOST_CHECK(q.Put(MakeItem(3, 10)));           // room freed
    BOOST_CHECK_EQUAL(q.Size(), 2u);
}

BOOST_AUTO_TEST_CASE(bq_byte_cap_backpressure)
{
    BlockQueue q(100, 100);                        // 100-byte cap
    BOOST_CHECK(q.Put(MakeItem(1, 60)));
    BOOST_CHECK_EQUAL(q.Bytes(), 60u);
    BOOST_CHECK(!q.Put(MakeItem(2, 60)));          // 60 + 60 > 100
    BOOST_CHECK_EQUAL(q.Bytes(), 60u);
    BlockHandoffItem out;
    BOOST_CHECK(q.Get(out, std::chrono::milliseconds(10)));
    BOOST_CHECK_EQUAL(q.Bytes(), 0u);
    BOOST_CHECK(q.Put(MakeItem(2, 60)));           // room freed
}

BOOST_AUTO_TEST_CASE(bq_oversized_item_never_enqueues)
{
    BlockQueue q(10, 100);
    BOOST_CHECK(!q.Put(MakeItem(1, 200)));         // alone exceeds the byte cap
    BOOST_CHECK(q.Empty());
    BOOST_CHECK_EQUAL(q.Bytes(), 0u);
}

BOOST_AUTO_TEST_CASE(bq_get_times_out_when_empty)
{
    BlockQueue q(10, 1 << 20);
    auto t0 = std::chrono::steady_clock::now();
    BlockHandoffItem out;
    BOOST_CHECK(!q.Get(out, std::chrono::milliseconds(120)));
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::steady_clock::now() - t0).count();
    BOOST_CHECK(ms >= 100);                        // it actually waited
}

BOOST_AUTO_TEST_CASE(bq_get_wakes_on_put)
{
    BlockQueue q(10, 1 << 20);
    std::thread producer([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        q.Put(MakeItem(42, 10));
    });
    BlockHandoffItem out;
    BOOST_CHECK(q.Get(out, std::chrono::milliseconds(2000)));
    BOOST_CHECK_EQUAL(out.height, 42);
    producer.join();
}

BOOST_AUTO_TEST_CASE(bq_shutdown_wakes_blocked_getter)
{
    BlockQueue q(10, 1 << 20);
    std::atomic<bool> got{true};
    std::thread consumer([&] {
        BlockHandoffItem out;
        got = q.Get(out, std::chrono::milliseconds(5000));   // should return false on shutdown
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    q.Shutdown();
    consumer.join();
    BOOST_CHECK(!got.load());                        // shutdown made Get return false
    BOOST_CHECK(q.ShutdownRequested());
}

BOOST_AUTO_TEST_CASE(bq_put_get_after_shutdown_fail)
{
    BlockQueue q(10, 1 << 20);
    q.Shutdown();
    BOOST_CHECK(!q.Put(MakeItem(1, 10)));
    BlockHandoffItem out;
    BOOST_CHECK(!q.Get(out, std::chrono::milliseconds(10)));
}

BOOST_AUTO_TEST_CASE(bq_clear_discards_without_shutdown)
{
    BlockQueue q(10, 1 << 20);
    q.Put(MakeItem(1, 10));
    q.Put(MakeItem(2, 10));
    BOOST_CHECK_EQUAL(q.Size(), 2u);
    q.Clear();
    BOOST_CHECK(q.Empty());
    BOOST_CHECK_EQUAL(q.Bytes(), 0u);
    BOOST_CHECK(!q.ShutdownRequested());             // Clear is not Shutdown
    BOOST_CHECK(q.Put(MakeItem(3, 10)));             // still usable afterwards
}

BOOST_AUTO_TEST_CASE(bq_peak_items_tracked)
{
    BlockQueue q(10, 1 << 20);
    q.Put(MakeItem(1, 10));
    q.Put(MakeItem(2, 10));
    q.Put(MakeItem(3, 10));
    BOOST_CHECK_EQUAL(q.PeakItems(), 3u);
    BlockHandoffItem out;
    q.Get(out, std::chrono::milliseconds(10));
    BOOST_CHECK_EQUAL(q.Size(), 2u);
    BOOST_CHECK_EQUAL(q.PeakItems(), 3u);            // peak is retained
}

BOOST_AUTO_TEST_CASE(bq_single_producer_consumer_preserves_order)
{
    BlockQueue q(50, 1 << 20);
    const int N = 500;
    std::thread producer([&] {
        for (int i = 0; i < N; i++)
            while (!q.Put(MakeItem(i, 10))) std::this_thread::yield();
    });
    std::vector<int> got;
    for (int i = 0; i < N; i++) {
        BlockHandoffItem out;
        BOOST_REQUIRE(q.Get(out, std::chrono::milliseconds(5000)));
        got.push_back(out.height);
    }
    producer.join();
    BOOST_CHECK_EQUAL(got.size(), (size_t)N);
    for (int i = 0; i < N; i++) BOOST_CHECK_EQUAL(got[i], i);   // FIFO preserved
}

BOOST_AUTO_TEST_CASE(bq_multi_producer_no_loss_no_duplicates)
{
    BlockQueue q(4096, 64 << 20);
    const int PRODUCERS = 4, PER = 250, TOTAL = PRODUCERS * PER;
    std::atomic<int> produced{0};
    std::vector<std::thread> producers;
    for (int p = 0; p < PRODUCERS; p++) {
        producers.emplace_back([&, p] {
            for (int i = 0; i < PER; i++) {
                BlockHandoffItem it = MakeItem(p * PER + i, 10);
                while (!q.Put(it)) std::this_thread::yield();   // copy: `it` stays valid for retries
                produced.fetch_add(1);
            }
        });
    }
    std::set<int> seen;
    for (int i = 0; i < TOTAL; i++) {
        BlockHandoffItem out;
        BOOST_REQUIRE(q.Get(out, std::chrono::milliseconds(5000)));
        BOOST_CHECK(seen.insert(out.height).second);            // no duplicates
    }
    for (auto& t : producers) t.join();
    BOOST_CHECK_EQUAL(produced.load(), TOTAL);
    BOOST_CHECK_EQUAL(seen.size(), (size_t)TOTAL);              // no loss
}

BOOST_AUTO_TEST_SUITE_END()
