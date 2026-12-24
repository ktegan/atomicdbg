// Fixtures for the promise analysis (pass/PromiseAnalysis.cpp), run by tests/tools.py.
#include <atomicdbg.h>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <exception>
#include <mutex>
#include <pthread.h>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <threads.h>
#include <vector>

using namespace std;
constexpr auto RLX = memory_order_relaxed;
constexpr auto ACQ = memory_order_acquire;
constexpr auto REL = memory_order_release;

// A seqlock read in a retry loop by the main thread: it writes nothing the
// writer reads, so its loads need no later writes' values.
ADBG_TEST(seqlock_reader) {
  atomic<unsigned> seq{0};
  atomic<int> a{0}, b{0};
  int ra, rb;
  thread w([&] {
    for (int v = 1; v <= 2; ++v) {
      unsigned s = seq.load(RLX);
      seq.store(s + 1, RLX);
      atomic_thread_fence(REL);
      a.store(v, RLX);
      b.store(v, RLX);
      seq.store(s + 2, REL);
    }
  });
  for (;;) {
    unsigned s0 = seq.load(ACQ);  // @reader
    if (s0 & 1) continue;
    ra = a.load(RLX);
    rb = b.load(RLX);
    atomic_thread_fence(ACQ);
    if (seq.load(RLX) == s0) break;
  }
  ADBG_ASSERT(ra == rb, "torn read");
  w.join();
}

// Load buffering: each thread's store after its load is read by the other.
ADBG_TEST(load_buffering) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread t([&] { r1 = x.load(RLX); y.store(1, RLX); });
  r2 = y.load(RLX);
  x.store(1, RLX);
  t.join();
  ADBG_REACHABLE(r1 == 1 && r2 == 1, "load buffering");
}

// The reader passes a pointer to a function the analysis does not know.
ADBG_TEST(unknown_call) {
  atomic<int> x{0};
  char buf[16];
  thread t([&] { x.store(1, RLX); });
  int r = x.load(RLX);
  snprintf(buf, sizeof buf, "%d", r);
  t.join();
}

// Each thread allocates an atomic of its own: the executions found must not
// depend on which thread allocated first (heap_in_main allocates in main).
ADBG_TEST(heap_in_threads) {
  atomic<int> x{0};
  int r = 0;
  thread a([&] { auto *p = new atomic<int>(0); p->store(1, RLX); x.store(1, RLX); delete p; });
  thread b([&] { auto *q = new atomic<int>(0); q->store(2, RLX); r = x.load(RLX); delete q; });
  a.join();
  b.join();
  ADBG_OBSERVE("r", r);
}

ADBG_TEST(heap_in_main) {
  atomic<int> x{0};
  int r = 0;
  auto *p = new atomic<int>(0), *q = new atomic<int>(0);
  thread a([&] { p->store(1, RLX); x.store(1, RLX); });
  thread b([&] { q->store(2, RLX); r = x.load(RLX); });
  a.join();
  b.join();
  delete p;
  delete q;
  ADBG_OBSERVE("r", r);
}

static atomic<int> gx, gy;

// Main writes gy through the pointer pthread_join hands back; w reads gy.
static void *give_gy(void *) { return &gy; }
static void *read_gy(void *) {
  int b = gy.load(RLX);
  gx.store(1, RLX);
  ADBG_OBSERVE("b", b);
  return nullptr;
}
ADBG_TEST(join_result) {
  gx.store(0, RLX);
  gy.store(0, RLX);
  pthread_t t1, t2;
  pthread_create(&t1, nullptr, give_gy, nullptr);
  pthread_create(&t2, nullptr, read_gy, nullptr);
  void *rv;
  pthread_join(t1, &rv);
  int a = gx.load(RLX);
  static_cast<atomic<int> *>(rv)->store(a + 1, RLX);
  pthread_join(t2, nullptr);
  ADBG_OBSERVE("a", a);
}

// A thread_local's destructor writes gy = a + 1 when the thread ends, before
// it is joined.
struct WriteAtExit {
  int v = 0;
  ~WriteAtExit() { gy.store(v, RLX); }
};
static thread_local WriteAtExit atExit;
ADBG_TEST(thread_local_dtor) {
  gx.store(0, RLX);
  gy.store(0, RLX);
  thread r([] { WriteAtExit &e = atExit; int a = gx.load(RLX); e.v = a + 1; ADBG_OBSERVE("a", a); });
  thread w([] { int b = gy.load(RLX); gx.store(1, RLX); ADBG_OBSERVE("b", b); });
  r.join();
  w.join();
  ADBG_ASSERT(gy.load(RLX) != 0, "the destructor ran before the join");
}

// A caught exception's destructor, run by __cxa_end_catch, writes gy = a + 1.
struct WriteWhenCaught {
  int v;
  ~WriteWhenCaught() { gy.store(v, RLX); }
};
ADBG_TEST(exception_dtor) {
  gx.store(0, RLX);
  gy.store(0, RLX);
  thread r([] {
    int a = gx.load(RLX);
    try { throw WriteWhenCaught{a + 1}; } catch (WriteWhenCaught &) {}
    ADBG_OBSERVE("a", a);
  });
  thread w([] { int b = gy.load(RLX); gx.store(1, RLX); ADBG_OBSERVE("b", b); });
  r.join();
  w.join();
}

// The catch runs std::runtime_error's destructor, which is in libstdc++ and
// touches only the exception. thrd_join writes only its result. free writes
// nothing that a test may read.
ADBG_TEST(library_exception) {
  gx.store(0, RLX);
  thread w([] { gx.store(1, RLX); });
  int a = gx.load(RLX);
  try { throw runtime_error("r"); } catch (runtime_error &) {}
  ADBG_OBSERVE("a", a);
  w.join();
}
ADBG_TEST(c11_join_result) {
  gx.store(0, RLX);
  thrd_t t;
  int res = -1;
  thrd_create(&t, [](void *) { return gx.load(RLX); }, nullptr);
  gx.store(1, RLX);
  thrd_join(t, &res);
  ADBG_OBSERVE("res", res);
}
ADBG_TEST(free_after_read) {
  gx.store(0, RLX);
  void *p = malloc(4);
  thread r([&] { int a = gx.load(RLX); free(p); ADBG_OBSERVE("a", a); });
  gx.store(1, RLX);
  r.join();
}

// Releasing the last std::exception_ptr to an exception runs its destructor,
// which writes gy = 2 after the read. Only the exception, a copy, writes.
// (The release also writes the exception's reference count, which already
// keeps the read: all exceptions are one object to the analysis.)
struct WriteOnRelease {
  bool real = false;
  WriteOnRelease() = default;
  WriteOnRelease(const WriteOnRelease &) : real(true) {}
  ~WriteOnRelease() { if (real) gy.store(2, RLX); }
};
ADBG_TEST(exception_ptr_made) {
  gx.store(0, RLX);
  gy.store(0, RLX);
  thread r([] {
    exception_ptr e = make_exception_ptr(WriteOnRelease{});
    int a = gx.load(RLX);
    e = nullptr;
    ADBG_OBSERVE("a", a);
  });
  thread w([] { int b = gy.load(RLX); gx.store(1, RLX); ADBG_OBSERVE("b", b); });
  r.join();
  w.join();
}
ADBG_TEST(exception_ptr_caught) {
  gx.store(0, RLX);
  gy.store(0, RLX);
  thread r([] {
    exception_ptr e;
    WriteOnRelease thrown; // outside the try: the throw copies it
    try { throw thrown; } catch (...) { e = current_exception(); }
    int a = gx.load(RLX);
    e = nullptr;
    ADBG_OBSERVE("a", a);
  });
  thread w([] { int b = gy.load(RLX); gx.store(1, RLX); ADBG_OBSERVE("b", b); });
  r.join();
  w.join();
}

// std::call_once's body, run by libstdc++ through pthread_once, writes
// gy = a + 1.
static std::once_flag onceFlag;
ADBG_TEST(call_once_body) {
  gx.store(0, RLX);
  gy.store(0, RLX);
  thread r([] {
    int a = gx.load(RLX);
    call_once(onceFlag, [&] { gy.store(a + 1, RLX); });
    ADBG_OBSERVE("a", a);
  });
  thread w([] { int b = gy.load(RLX); gx.store(1, RLX); ADBG_OBSERVE("b", b); });
  r.join();
  w.join();
}

// A pointer from the C library (strstr(s, "") is s) writes gy = a + 1.
static atomic<int> *fromLibc;
ADBG_TEST(external_pointer) {
  gx.store(0, RLX);
  gy.store(0, RLX);
  fromLibc = reinterpret_cast<atomic<int> *>(strstr(reinterpret_cast<char *>(&gy), ""));
  thread r([] { int a = gx.load(RLX); fromLibc->store(a + 1, RLX); ADBG_OBSERVE("a", a); });
  thread w([] { int b = gy.load(RLX); gx.store(1, RLX); ADBG_OBSERVE("b", b); });
  r.join();
  w.join();
}

// The read writes gy, which w reads, so it is kept although a call the
// analysis cannot follow (through an integer) may run after it.
static volatile uintptr_t noCode;
ADBG_TEST(keep_before_unknown_code) {
  gx.store(0, RLX);
  gy.store(0, RLX);
  thread r([] {
    int a = gx.load(RLX);
    gy.store(a + 1, RLX);
    if (uintptr_t f = noCode) reinterpret_cast<void (*)()>(f)();
    ADBG_OBSERVE("a", a);
  });
  thread w([] { int b = gy.load(RLX); gx.store(1, RLX); ADBG_OBSERVE("b", b); });
  r.join();
  w.join();
}

// r holds gz's address as an integer, and casts it back in a function before
// the one that stores it. r also makes a virtual call on an error category. w
// builds, copies and destroys exceptions. r writes nothing that w reads, so
// r's read needs no later writes' values.
static atomic<int> gz;
static uintptr_t heldZ;
atomic<int> *viaInteger() { return reinterpret_cast<atomic<int> *>(heldZ); }
ADBG_TEST(library_and_integer_pointers) {
  gx.store(0, RLX);
  heldZ = reinterpret_cast<uintptr_t>(&gz);
  thread r([] {
    int a = gx.load(RLX);
    viaInteger()->store(a + 1, RLX);
    ADBG_OBSERVE("a", a + generic_category().name()[0] - 'g');
  });
  thread w([] {
    { runtime_error e(string("e")); logic_error l("l"); runtime_error copy(e); }
    gx.store(1, RLX);
  });
  r.join();
  w.join();
}

// As above, but w reads gz: a=1, b=2 must be found.
ADBG_TEST(integer_pointer_flow) {
  gx.store(0, RLX);
  gz.store(0, RLX);
  heldZ = reinterpret_cast<uintptr_t>(&gz);
  thread r([] { int a = gx.load(RLX); viaInteger()->store(a + 1, RLX); ADBG_OBSERVE("a", a); });
  thread w([] { int b = gz.load(RLX); gx.store(1, RLX); ADBG_OBSERVE("b", b); });
  r.join();
  w.join();
}

// Pointer arithmetic in std::vector's loops; the global's destructor runs at
// exit, after the runtime's own globals are gone.
static vector<atomic<int> *> vec;
ADBG_TEST(vector_of_pointers) {
  gx.store(0, RLX);
  vec.clear();
  for (int i = 0; i < 3; ++i) vec.push_back(&gx);
  thread t([] { vec[2]->store(1, RLX); });
  int r = vec[1]->load(RLX);
  t.join();
  ADBG_OBSERVE("r", r);
}

// The same values observed in either order are one outcome.
ADBG_TEST(observe_order) {
  thread t([] { ADBG_OBSERVE("a", 1); });
  ADBG_OBSERVE("b", 2);
  t.join();
}

// A read's value can leave its thread through a join: main's store, or another thread's, comes after it.
static atomic<int> joinX, joinY;
static void *readX(void *) { int a = joinX.load(RLX); ADBG_OBSERVE("a", a); return nullptr; }
static void *readY(void *) { int b = joinY.load(RLX); ADBG_OBSERVE("b", b); return nullptr; }
static void *readYstoreX(void *) { readY(nullptr); joinX.store(1, RLX); return nullptr; }
template <void *(*Read)(void *), int Store>
static void *joinThenStore(void *) {
  pthread_t t;
  pthread_create(&t, nullptr, Read, nullptr);
  pthread_join(t, nullptr);
  (Store ? joinY : joinX).store(1, RLX);
  return nullptr;
}
static void runBoth(void *(*f)(void *), void *(*g)(void *)) {
  pthread_t p, q;
  pthread_create(&p, nullptr, f, nullptr);
  pthread_create(&q, nullptr, g, nullptr);
  pthread_join(p, nullptr);
  pthread_join(q, nullptr);
}
ADBG_TEST(store_after_join) { runBoth(joinThenStore<readX, 1>, readYstoreX); }
ADBG_TEST(both_store_after_join) { runBoth(joinThenStore<readX, 1>, joinThenStore<readY, 0>); }

// An empty asm returns its input pointer.
ADBG_TEST(pointer_through_asm) {
  runBoth([](void *) -> void * {
    readX(nullptr);
    atomic<int> *p = &joinY;
    asm("" : "+r"(p));
    p->store(1, RLX);
    return nullptr;
  }, readYstoreX);
}

// The callee gets a copy of the struct, and shares that.
struct Big { alignas(4) int y; long pad[4]; };
__attribute__((noinline)) static void shareCopy(Big b) {
  atomic<int> x{0};
  thread t([&] { int v = atomic_ref<int>(b.y).load(RLX); x.store(v, RLX); });
  int r = x.load(RLX);
  atomic_ref<int>(b.y).store(1, RLX);
  t.join();
  ADBG_REACHABLE(r == 1, "the thread's store is read before ours");
}
ADBG_TEST(struct_by_value) { shareCopy({}); }
