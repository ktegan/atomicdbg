// A location read with two sizes, as in libstdc++'s shared_ptr release. The
// tool re-creates it when the size changes, so how often depends on the order.
#include <atomic>
#include <atomicdbg.h>
#include <thread>

ADBG_TEST(mixed_size_reads) {
  alignas(8) unsigned v[2] = {1, 2};
  auto both = [&] { std::atomic_ref<unsigned long>(*reinterpret_cast<unsigned long *>(v)).load(std::memory_order_relaxed); };
  std::thread t([&] { std::atomic_ref<unsigned>(v[0]).load(std::memory_order_relaxed); });
  both();
  both();
  t.join();
}
