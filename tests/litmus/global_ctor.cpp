// Threads, locks and clocks used by a global constructor, before main.
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include "atomicdbg.h"
struct Early {
  std::mutex m;
  std::condition_variable cv;
  int n = 0;
  Early() {
    std::thread t([this] { std::lock_guard<std::mutex> l(m); n = 1; cv.notify_one(); });
    { std::unique_lock<std::mutex> l(m); cv.wait(l, [this] { return n == 1; }); }
    t.join();
    if (std::chrono::steady_clock::now().time_since_epoch().count() > 0) ++n;
  }
} early;
ADBG_TEST(global_constructor_syncs) { ADBG_ASSERT(early.n == 2, "constructor"); }
