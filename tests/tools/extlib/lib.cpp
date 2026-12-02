// Compiled without instrumentation by tests/tools.py. Relaxed publish: a bug.
#include <atomic>
extern "C" void ext_publish(int *data, std::atomic<int> *flag) { *data = 1; flag->store(1, std::memory_order_relaxed); }
extern "C" int ext_consume(int *data, std::atomic<int> *flag) { return flag->load(std::memory_order_acquire) ? *data : -1; }
