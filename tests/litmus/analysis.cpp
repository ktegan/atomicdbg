// Programs whose dependencies the promise analysis must follow. If it does
// not, the runtime check reports an error. Each test has its own functions
// and variables, because the analysis merges the callers of a function.
#include <atomicdbg.h>
#include <atomic>
#include <cstdlib>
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

// Load buffering in which the second store goes through what `address`
// returns: x<N>, by way of arithmetic on pointers.
template <int N, class F> void throughPointer(F address) {
  x<N> = 0, y<N> = 0;
  pthread_t t;
  pthread_create(&t, nullptr, [](void *p) -> void * {
    (void)y<N>.load(rlx);
    (*(F *)p)()->store(1, rlx);
    return nullptr;
  }, &address);
  (void)x<N>.load(rlx);
  y<N>.store(1, rlx);
  pthread_join(t, nullptr);
}
using Atomic = std::atomic<int>;
static Atomic other;

// expect pointer_fetch_add_cxx: exhaustive
// args pointer_fetch_add_cxx: --model c++ --bound -1
ADBG_TEST(pointer_fetch_add_cxx) {
  throughPointer<2>([] {
    static Atomic *const both[] = {&other, &x<2>};
    Atomic *const *p = both;
    __atomic_fetch_add(&p, sizeof *p, __ATOMIC_RELAXED);
    return *p;
  });
}
// expect integer_intrinsic_cxx: exhaustive
// args integer_intrinsic_cxx: --model c++ --bound -1
ADBG_TEST(integer_intrinsic_cxx) {
  throughPointer<3>([] {
    uintptr_t a = (uintptr_t)&other;
    if (__builtin_add_overflow((uintptr_t)&x<3>, (uintptr_t)0, &a)) abort();
    return (Atomic *)a;
  });
}
// The dynamic loader picks the function.
extern "C" {
static void storeX() { x<4>.store(1, rlx); }
[[gnu::used]] void (*pickStore())() { return storeX; }
void picked() __attribute__((ifunc("pickStore")));
}
// expect ifunc_cxx: exhaustive
// args ifunc_cxx: --model c++ --bound -1
ADBG_TEST(ifunc_cxx) { throughPointer<4>([] { picked(); return &other; }); }
