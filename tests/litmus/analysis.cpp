// Programs whose dependencies the promise analysis must follow. If it does
// not, the runtime check reports an error. Each test has its own functions
// and variables, because the analysis merges the callers of a function.
#include <atomicdbg.h>
#include <atomic>
#include <pthread.h>

constexpr auto rlx = std::memory_order_relaxed;
template <int N> std::atomic<int> x;
template <int N> std::atomic<int> y;
template <int N> void *writer(void *) { y<N>.store(1, rlx); return nullptr; }
template <int N> void *reader(void *) { (void)x<N>.load(rlx); return writer<N>(nullptr); }
template <int N> void *copier(void *) { x<N>.store(y<N>.load(rlx), rlx); return nullptr; }

static auto *volatile create = pthread_create;
static auto *volatile join = pthread_join;

// expect spawn_by_pointer_cxx: exhaustive
// args spawn_by_pointer_cxx: --model c++ --bound -1
ADBG_TEST(spawn_by_pointer_cxx) {
  x<0> = 0, y<0> = 0;
  pthread_t a, b;
  create(&a, nullptr, copier<0>, nullptr), pthread_create(&b, nullptr, reader<0>, nullptr);
  pthread_join(a, nullptr), pthread_join(b, nullptr);
}

// expect join_by_pointer_cxx: exhaustive
// args join_by_pointer_cxx: --model c++ --bound -1
ADBG_TEST(join_by_pointer_cxx) {
  x<1> = 0, y<1> = 0;
  pthread_t a, b;
  pthread_create(&a, nullptr, copier<1>, nullptr);
  pthread_create(&b, nullptr, [](void *) -> void * {
    pthread_t c;
    pthread_create(&c, nullptr, [](void *) -> void * { (void)x<1>.load(rlx); return nullptr; }, nullptr);
    join(c, nullptr);
    return writer<1>(nullptr);
  }, nullptr);
  pthread_join(a, nullptr), pthread_join(b, nullptr);
}
