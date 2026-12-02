// Seqlock: one writer, readers retry until they see the same even sequence
// number before and after copying.
//
//   adbg check examples/seqlock_test.cpp
#include <atomic>
#include <atomicdbg.h>
#include <cstdint>
#include <cstring>
#include <thread>

// expect seqlock_without_fences: assertion

struct Pair {
  uint64_t a, b; // a == b in every published value
};

template <bool Fences>
struct SeqLock {
  std::atomic<uint64_t> seq{0};
  Pair data{0, 0};

  void write(const Pair &v) {
    uint64_t s = seq.load(std::memory_order_relaxed);
    seq.store(s + 1, std::memory_order_relaxed);
    if constexpr (Fences) std::atomic_thread_fence(std::memory_order_release);
    {
      ADBG_RACY_SCOPE();
      std::memcpy(&data, &v, sizeof v);
    }
    seq.store(s + 2, std::memory_order_release);
  }

  Pair read() {
    for (;;) {
      uint64_t s0 = seq.load(std::memory_order_acquire);
      if (s0 & 1) continue;
      Pair out;
      {
        ADBG_RACY_SCOPE();
        std::memcpy(&out, &data, sizeof out);
      }
      if constexpr (Fences) std::atomic_thread_fence(std::memory_order_acquire);
      if (seq.load(std::memory_order_relaxed) == s0) return out;
    }
  }
};

template <bool Fences>
void run() {
  SeqLock<Fences> L;
  std::thread w([&] {
    L.write({1, 1});
    L.write({2, 2});
  });
  Pair p = L.read();
  ADBG_ASSERT(p.a == p.b, "reader returned a torn value");
  w.join();
}

ADBG_TEST(seqlock_with_fences) { run<true>(); }
ADBG_TEST(seqlock_without_fences) { run<false>(); }
