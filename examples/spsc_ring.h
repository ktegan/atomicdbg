// Bounded single-producer, single-consumer ring buffer. Every operation uses
// seq_cst explicitly; `adbg weaken examples/spsc_test.cpp --target
// examples/spsc_ring.h` finds the weakest orders that still pass.
#pragma once
#include <atomic>
#include <cstddef>

template <class T, std::size_t N>
class SpscRing {
  std::atomic<std::size_t> head{0}; // next slot to read
  std::atomic<std::size_t> tail{0}; // next slot to write
  T slots[N];

public:
  bool push(const T &v) {
    std::size_t t = tail.load(std::memory_order_seq_cst);
    if (t - head.load(std::memory_order_seq_cst) == N) return false;
    slots[t % N] = v;
    tail.store(t + 1, std::memory_order_seq_cst);
    return true;
  }

  bool pop(T &out) {
    std::size_t h = head.load(std::memory_order_seq_cst);
    if (tail.load(std::memory_order_seq_cst) == h) return false;
    out = slots[h % N];
    head.store(h + 1, std::memory_order_seq_cst);
    return true;
  }
};
