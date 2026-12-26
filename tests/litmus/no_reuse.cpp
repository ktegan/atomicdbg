// --no-reuse: uses of freed memory that a plain adbg check misses.
#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <memory_resource>
#include <new>
#include <sstream>
#include <thread>
#include <atomicdbg.h>

using namespace std;
constexpr auto RLX = memory_order_relaxed;

// args used_by_library: --no-reuse
// expect used_by_library: use_after_free
ADBG_TEST(used_by_library) {
  char *s = strdup("12");
  thread([=] { s[1] = '3'; }).join();
  free(s);
  ADBG_OBSERVE("value", strtol(s, nullptr, 10));
}

// No other thread can reach the block.
// args private_block: --no-reuse
// expect private_block: use_after_free
ADBG_TEST(private_block) {
  int *p = (int *)malloc(sizeof *p);
  free(p);
  *p = 2;
}

// Without --no-reuse the block belongs to one of the new pointers then.
template <int> static void allocatedAgain() {
  int *p = new int(1);
  thread([=] { *p = 2; }).join();
  delete p;
  int *b[8];
  for (int *&q : b) q = new int(3);
  thread([=] { *p = 4; }).join();
  for (int *q : b) delete q;
}
// args allocated_again: --no-reuse
// expect allocated_again: use_after_free
ADBG_TEST(allocated_again) { allocatedAgain<0>(); }
ADBG_TEST(allocated_again_missed) { allocatedAgain<1>(); }

// A block of several pages, and its last byte.
// args large_block: --no-reuse
// expect large_block: use_after_free
ADBG_TEST(large_block) {
  char *p = (char *)calloc(5, 4000);
  ADBG_ASSERT(!p[19999]);
  free(p);
  p[19999] = 1;
}

// The library frees it a second time.
// args freed_twice_in_library: --no-reuse
// expect freed_twice_in_library: use_after_free
ADBG_TEST(freed_twice_in_library) {
  auto *r = pmr::new_delete_resource();
  void *p = r->allocate(8);
  r->deallocate(p, 8);
  r->deallocate(p, 8);
}

// args old_block_of_realloc: --no-reuse
// expect old_block_of_realloc: use_after_free
ADBG_TEST(old_block_of_realloc) {
  int *p = (int *)malloc(8);
  p[0] = 7;
  int *q = (int *)realloc(p, 100);
  ADBG_ASSERT(q[0] == 7);
  p[0] = 8;
}

// Only possible if y is read before it is written: the other thread has not
// reached its exchange, which comes first.
// args use_while_promised: --no-reuse --model c++
// expect use_while_promised: use_after_free
ADBG_TEST(use_while_promised) {
  atomic<int> y{0}, z{0};
  char *s = strdup("12");
  free(s);
  thread t([&] {
    z.exchange(1, RLX);
    y.store(1, RLX);
  });
  if (y.load(RLX) && !z.exchange(2, RLX)) ADBG_OBSERVE("value", strtol(s, nullptr, 10));
  t.join();
}

// ---- no failure
// args all_allocators: --no-reuse
ADBG_TEST(all_allocators) {
  auto aligned = [](void *p, size_t a) { return p && (uintptr_t)p % a == 0; };
  void *b[] = {malloc(0), calloc(3, 5), aligned_alloc(64, 128), aligned_alloc(1 << 16, 1 << 16), ::operator new(9), ::operator new(9, align_val_t(256))};
  void *q;
  ADBG_ASSERT(!posix_memalign(&q, 128, 10) && aligned(q, 128) && posix_memalign(&q, 3, 10) == EINVAL);
  ADBG_ASSERT(aligned(b[2], 64) && aligned(b[3], 1 << 16) && aligned(b[5], 256));
  thread([&] { memset(b[3], 1, 1 << 16); }).join();
  free(q), ::operator delete(b[4]), ::operator delete(b[5], align_val_t(256));
  for (int i = 0; i < 4; ++i) free(b[i]);
  free(nullptr);
  volatile size_t huge = PTRDIFF_MAX;
  char *p = (char *)realloc(nullptr, 4);
  p[0] = 'a';
  ADBG_ASSERT(!malloc(huge) && !realloc(p, huge) && !calloc(huge, 3));
  thread([=] { ADBG_ASSERT(p[0] == 'a'); }).join();
  p = (char *)reallocarray(p, 100, 100);
  thread([=] { ADBG_ASSERT(p[0] == 'a'); }).join();
  ADBG_ASSERT(!realloc(p, 0));
  ostringstream o;
  for (int i = 0; i < 100; ++i) o << i;
  ADBG_ASSERT(o.str().size() == 190);
  try { throw runtime_error("text"); } catch (const exception &e) { ADBG_ASSERT(!strcmp(e.what(), "text")); }
}

// It was allocated before the test, and has no page of its own.
static int *early = new int(5);
// args allocated_early: --no-reuse
ADBG_TEST(allocated_early) {
  thread([] { ++*early; }).join();
  ADBG_ASSERT(*early == 6);
  delete early;
}

// The PASS line says that no allocation gets a freed block.
// args aba_missed: --no-reuse
// expect aba_missed: bounded
ADBG_TEST(aba_missed) {
  int *a = new int(1);
  atomic<int *> head{a};
  thread t([&] { delete head.exchange(nullptr); head = new int(2); });
  t.join();
  delete head.load();
}

// The report names the operation, though the runtime reads the memory for it.
// args atomic_in_freed_block: --no-reuse
// expect atomic_in_freed_block: data_race
ADBG_TEST(atomic_in_freed_block) {
  auto *a = new atomic<int>(1);
  atomic<bool> freed{false};
  thread t([&] { delete a; freed.store(true, RLX); });
  if (freed.load(RLX)) a->fetch_add(1);
  t.join();
}
// args racy_in_freed_block: --no-reuse
// expect racy_in_freed_block: use_after_free
ADBG_TEST(racy_in_freed_block) {
  int *p = (int *)malloc(8), v;
  free(p);
  ADBG_RACY_SCOPE();
  memcpy(&v, p, sizeof v);
}
