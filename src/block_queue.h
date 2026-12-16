#ifndef POCKETNET_BLOCK_QUEUE_H
#define POCKETNET_BLOCK_QUEUE_H

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>

#include <primitives/block.h>
#include <uint256.h>
#include <pocketdb/helpers/TransactionHelper.h>

// Sync-perf Step 2b (profile/step2-intake-split-design.md §2): a bounded,
// thread-safe FIFO for the intake -> connect block hand-off.
//
// The intake stage (the message thread) runs the CONTEXT-FREE work - block
// deserialization and CheckBlock (merkle root + block signature) - and Puts
// the validated block here. The connect stage (the sole main.sqlite3 writer)
// Gets blocks and runs the CONTEXT-DEPENDENT work (SocialConsensusHelper::Check,
// AcceptBlock, InsertTransactions, ActivateBestChain, indexing). Splitting them
// lets the node keep downloading and pre-validating while the connect thread is
// stalled on a WAL TRUNCATE checkpoint, instead of going completely dark - and
// keeps our side from stalling bursty peers during those freezes.
//
// Bounded by BOTH item count and total serialized bytes. Put is NON-BLOCKING:
// it returns false when the queue is full (backpressure), so intake slows
// upstream (stops requesting blocks) rather than blocking the message thread or
// growing memory without bound during a long stall. Get blocks with a timeout
// and wakes on Shutdown.
//
// This is the 2b.1 foundation: standalone and unit-tested, NOT yet wired into
// the sync path. Wiring (2b.2+) is gated, consensus-sensitive, and tested
// separately - see the design doc §3-5.

struct BlockHandoffItem
{
    std::shared_ptr<const CBlock> block;          // deserialized + CheckBlock'd (fChecked = true)
    PocketHelpers::PocketBlockRef pocketBlock;    // parsed social payload
    int height = 0;
    uint256 hash;
    int64_t bytes = 0;   // serialized block size, set by the producer for the byte cap
};

class BlockQueue
{
public:
    BlockQueue(size_t maxItems, size_t maxBytes)
        : m_maxItems(maxItems), m_maxBytes(maxBytes), m_bytes(0), m_peakItems(0), m_shutdown(false)
    {
    }

    BlockQueue(const BlockQueue&) = delete;
    BlockQueue& operator=(const BlockQueue&) = delete;

    // Non-blocking enqueue. Returns false when the queue is at the item or byte
    // cap (backpressure) or after Shutdown - the caller applies the backpressure.
    // An item whose own `bytes` alone exceeds maxBytes can never be enqueued;
    // callers must cap block size upstream if that is a concern.
    bool Put(BlockHandoffItem item)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_shutdown)
            return false;
        if (m_q.size() >= m_maxItems || m_bytes + item.bytes > (int64_t)m_maxBytes)
            return false;
        m_bytes += item.bytes;
        m_q.push_back(std::move(item));
        if (m_q.size() > m_peakItems)
            m_peakItems = m_q.size();
        m_notEmpty.notify_one();
        return true;
    }

    // Blocking dequeue; waits up to `timeout` for an item. Returns false on
    // timeout or Shutdown. Shutdown STOPS consumption (queued blocks are
    // abandoned, correct for node shutdown - they are re-fetched on restart);
    // use Clear to discard without the shutdown signal.
    bool Get(BlockHandoffItem& out, std::chrono::milliseconds timeout)
    {
        std::unique_lock<std::mutex> lock(m_mutex);
        if (!m_notEmpty.wait_for(lock, timeout, [this] { return m_shutdown || !m_q.empty(); }))
            return false;                      // timed out
        if (m_shutdown)
            return false;                      // shutdown: stop, do not drain
        out = std::move(m_q.front());
        m_q.pop_front();
        m_bytes -= out.bytes;
        return true;
    }

    // Wake all waiting Getters (they return false) and make subsequent Put/Get
    // return false. Idempotent. Does NOT clear queued items (Size/Bytes still
    // report them) - call Clear separately to discard.
    void Shutdown()
    {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_shutdown = true;
        }
        m_notEmpty.notify_all();
    }

    // Discard queued items without a shutdown signal (e.g. after a reorg, when
    // queued blocks may be stale). Resets byte accounting.
    void Clear()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_q.clear();
        m_bytes = 0;
    }

    size_t Size() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_q.size();
    }

    size_t Bytes() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return (size_t)m_bytes;
    }

    bool Empty() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_q.empty();
    }

    bool ShutdownRequested() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_shutdown;
    }

    // High-water mark of queue occupancy (diagnostics / tests).
    size_t PeakItems() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_peakItems;
    }

private:
    mutable std::mutex m_mutex;
    std::condition_variable m_notEmpty;
    std::deque<BlockHandoffItem> m_q;
    size_t m_maxItems;
    size_t m_maxBytes;
    int64_t m_bytes;
    size_t m_peakItems;
    bool m_shutdown;
};

#endif // POCKETNET_BLOCK_QUEUE_H