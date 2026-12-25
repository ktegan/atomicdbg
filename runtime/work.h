// --jobs: the subtrees of the search that no worker has taken yet. A subtree
// is all executions that start with some choices.
#pragma once
#include "graph.h"

#include <atomic>

namespace adbg {

// In memory shared by the explorer and the workers.
class Work {
public:
  // ---------------------------------------------------------------- the explorer, while no worker runs
  void startRound(uint64_t runsSoFar);
  void addWholeTree();       // the subtree of no choices
  // Whether every subtree was searched to its end.
  bool finished() const { return done; }
  // The parts of the list that a checkpoint saves. Their size depends on the
  // Sizes, so it saves these first.
  struct Sizes { uint32_t items, choices; } size;
  bool sizesFit() const { return size.items <= kMaxItems && size.choices <= kPool; }
  std::array<Bytes, 2> saved() { return {{{items, size.items * sizeof(Item)}, {pool, size.choices * sizeof(Choice)}}}; }

  // ---------------------------------------------------------------- the workers
  // Waits for a subtree and puts its first choices into S. False when the
  // round is over or stopped.
  bool take(uint32_t &len);
  // Another worker waits, and there is nothing for it.
  bool wanted() const { return idle && !size.items; }
  // Gives away the other choices at the first choice from the floor'th on that
  // has any. The worker keeps the current one, and raises its floor above it.
  void donate(uint32_t &floor);
  // Gives away all that is left of the worker's subtree. False if it does not fit.
  bool putBack(uint32_t floor);

  std::atomic<uint64_t> runs;   // of all workers
  std::atomic<bool> stop;       // the round ends early: a worker failed, ran out of budget, or found new racy units
  std::atomic<bool> pause;      // the explorer wants to save: workers put back their subtrees
  std::atomic<uint32_t> spawners[kMaxThreads]; // TestOut::spawners of all workers

private:
  static constexpr uint32_t kMaxItems = 1 << 16, kPool = 1 << 22;
  struct Item { uint32_t off, len; }; // its choices: pool[off, off + len)
  struct Lock {
    Work &w;
    explicit Lock(Work &w);
    ~Lock() { w.lock.store(0, std::memory_order_release); }
  };
  bool push(uint32_t d, uint32_t k);

  std::atomic<int> lock;
  std::atomic<int> idle; // workers waiting in take
  std::atomic<bool> done;
  Item items[kMaxItems];
  Choice pool[kPool]; // in the order of the items
};

} // namespace adbg
