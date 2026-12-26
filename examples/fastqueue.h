// Single-producer, multi-consumer broadcast queue in the style of David Gross,
// "When Nanoseconds Matter" (CppCon 2024). The writer never waits: it
// overwrites old messages, and a reader detects that it was overrun by
// checking mWriteCounter after copying.
//
// Fixed = false uses the orders from the talk. We believe that this can go wrong
// on x86 if the compiler swaps memory accesses, which C++ allows here. It did
// not happen in the programs that we built with GCC 15 and Clang 21. On
// processors with weaker ordering, such as ARM64, we believe that the processor
// can swap them too. Fences prevent both.
//
// Fixed = true uses fences, the seqlock pattern from Boehm, "Can seqlocks get
// along with programming language memory models?" (MSPC 2012).
//
// This is our own version of the queue, not the code of the talk, whose slides
// say that they are simplified. atomicdbg is still under development, so take
// these conclusions with a grain of salt.
#pragma once
#include <atomic>
#include <atomicdbg.h>
#include <cstdint>
#include <cstring>

template <class T, std::size_t Slots, bool Fixed = false>
class FastQueue {
  static constexpr std::size_t N = sizeof(T) * Slots;
  std::atomic<uint64_t> mWriteCounter{0}; // bytes the writer may be overwriting
  std::atomic<uint64_t> mReadCounter{0};  // bytes fully written
  alignas(8) unsigned char mBuffer[N];
  uint64_t mWritePos = 0;

public:
  void write(const T &v) {
    uint64_t end = mWritePos + sizeof(T);
    if constexpr (Fixed) {
      mWriteCounter.store(end, std::memory_order_relaxed);
      std::atomic_thread_fence(std::memory_order_release); // orders the store before the copy
    } else {
      mWriteCounter.store(end, std::memory_order_release); // does not order the copy
    }
    unsigned char *dst = mBuffer + mWritePos % N;
    {
      ADBG_RACY_SCOPE(); // readers may copy concurrently; the counters detect it
      std::memcpy(dst, &v, sizeof(T));
    }
    mReadCounter.store(end, std::memory_order_release);
    mWritePos = end;
  }

  enum Result { Empty, Ok, Overrun };

  struct Reader {
    FastQueue &q;
    uint64_t pos = 0;

    Result read(T &out) {
      if (q.mReadCounter.load(std::memory_order_acquire) == pos) return Empty;
      const unsigned char *src = q.mBuffer + pos % N;
      {
        ADBG_RACY_SCOPE();
        std::memcpy(&out, src, sizeof(T));
      }
      uint64_t w;
      if constexpr (Fixed) {
        std::atomic_thread_fence(std::memory_order_acquire); // orders the copy before the load
        w = q.mWriteCounter.load(std::memory_order_relaxed);
      } else {
        w = q.mWriteCounter.load(std::memory_order_acquire); // does not order the copy
      }
      if (w - pos > N) return Overrun;
      pos += sizeof(T);
      return Ok;
    }
  };
};
