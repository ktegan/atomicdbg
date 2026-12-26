// Soundness of the search itself: legal schedules and read values must not
// be skipped, and a PASS must only claim what was explored.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <linux/futex.h>
#include <mutex>
#include <semaphore.h>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>
#include "atomicdbg.h"
using namespace std;
#define RLX memory_order_relaxed
#define ACQ memory_order_acquire
#define REL memory_order_release

// T1 polls a few times and gives up. Nothing stops it from running before T2.
// expect bounded_poll_gives_up: assertion
ADBG_TEST(bounded_poll_gives_up) {
  atomic<int> flag{0};
  bool gave_up = false;
  thread t2([&] { flag.store(1); });
  thread t1([&] {
    for (int i = 0; i < 5; ++i)
      if (flag.load()) return;
    gave_up = true;
  });
  t1.join();
  t2.join();
  ADBG_ASSERT(!gave_up, "T1 gave up before T2 set the flag");
}

// Notify before the store: atomic::wait (spin, then futex wait) can miss it.
// expect spin_then_park_lost_wakeup: deadlock
ADBG_TEST(spin_then_park_lost_wakeup) {
  atomic<int> x{0};
  thread a([&] { x.notify_one(); x.store(1); });
  x.wait(0);
  a.join();
}

// A loop that rereads an unchanging value but ends is not a livelock.
ADBG_TEST(loop_100_reads) {
  atomic<int> x{0};
  int sum = 0;
  thread t([&] { for (int i = 0; i < 100; ++i) sum += x.load(RLX); });
  t.join();
  ADBG_ASSERT(sum == 0, "sum");
}

// Each iteration reads f stale, then v (newest, unchanged): the stale-read
// bound ends the loop, not a livelock.
ADBG_TEST(stale_then_unchanged_spin) {
  atomic<int> f{1}, v{1};
  thread t([&] { while (f.load(memory_order_acquire) && v.load(memory_order_acquire) == 1) {} });
  f.store(0, memory_order_release);
  t.join();
}

// The waiter sets and clears a guard around each poll (a debug-build
// reentrancy check): a spin, so it yields to the thread it waits for.
ADBG_TEST(guard_spin) {
  atomic<bool> busy{false};
  atomic<int> ready{0};
  thread t([&] { ready.store(1, memory_order_release); });
  for (;;) {
    busy.store(true, memory_order_relaxed);
    int r = ready.load(memory_order_acquire);
    busy.store(false, memory_order_relaxed);
    if (r) break;
  }
  t.join();
}

// A guard spinner with nothing to wait for is a livelock.
// expect guard_spin_forever: livelock
ADBG_TEST(guard_spin_forever) {
  atomic<bool> busy{false};
  atomic<int> ready{0};
  while (true) {
    busy.store(true, memory_order_relaxed);
    int r = ready.load(memory_order_acquire);
    busy.store(false, memory_order_relaxed);
    if (r) break;
  }
}

// T waits to see the guard set, which happens only inside the spinner's
// loop: not a livelock.
ADBG_TEST(guard_spin_watched) {
  atomic<bool> busy{false};
  atomic<int> ready{0};
  thread t([&] {
    while (!busy.load(memory_order_relaxed)) {}
    ready.store(1, memory_order_release);
  });
  for (;;) {
    busy.store(true, memory_order_relaxed);
    int r = ready.load(memory_order_acquire);
    busy.store(false, memory_order_relaxed);
    if (r) break;
  }
  t.join();
}

// After T ends, each iteration rereads three unchanged locations before f,
// which T changed: not a livelock. (Globals: a store to the spinner's own
// frame would change its stack.)
atomic<int> sa, sb, sc, sf;
ADBG_TEST(spin_unchanged_before_changed) {
  thread t([] { sf.store(1, RLX); });
  while (!(sa.load(RLX) + sb.load(RLX) + sc.load(RLX) + sf.load(RLX))) {}
  t.join();
}

// The same loop with nothing to wait for is a livelock.
// expect spin_unchanged_forever: livelock
ADBG_TEST(spin_unchanged_forever) {
  thread t([] { sb.load(RLX); });
  while (!(sa.load(RLX) + sb.load(RLX) + sc.load(RLX) + sf.load(RLX))) {}
  t.join();
}

// Every pass finds other leftovers of earlier calls below its stack frame.
// They are not part of the loop's state: this is a livelock too.
[[gnu::noinline]] void leaveBytes() {
  int b[1000];
  for (int &x : b) x = rand();
  asm volatile("" : : "r"(b) : "memory");
}
[[gnu::noinline]] int loadPadded() {
  struct { char c; int unused[400], v; } r;
  r.c = 1;
  return r.v = sa.load(RLX);
}
// expect spin_leftover_stack: livelock
ADBG_TEST(spin_leftover_stack) {
  thread t([] { sb.load(RLX); });
  do leaveBytes(); while (!loadPadded());
  t.join();
}

// Loops that end by a count of their passes: no livelock, wherever it is kept.
ADBG_TEST(count_thread_local) {
  static thread_local int n;
  while (!sa.load(RLX)) if (++n == 20) break;
}
ADBG_TEST(count_far_up_the_stack) {
  int n = 0;
  char large[70000];
  asm volatile("" : : "r"(large) : "memory");
  while (!sa.load(RLX)) if (++n == 20) break;
}

// Every number of passes is reached.
// args count_thread_local_stopped: --bound -1
ADBG_TEST(count_thread_local_stopped) {
  static thread_local int n;
  atomic<int> stop{0};
  thread t([&] { stop.store(1, RLX); });
  while (!stop.load(RLX)) if (++n == 7) break;
  t.join();
  ADBG_REACHABLE(n == 0, "0");
  ADBG_REACHABLE(n == 1, "1");
  ADBG_REACHABLE(n == 5, "5");
  ADBG_REACHABLE(n == 7, "7");
}

// Loops that write something new on every pass still spin: the search ends.
// args poll_counter: --bound 2
ADBG_TEST(poll_counter) {
  atomic<int> ready{0}, polls{0};
  int data = 0;
  thread t([&] {
    while (!ready.load(memory_order_acquire)) polls.fetch_add(1, RLX);
    ADBG_ASSERT(data == 1, "data");
  });
  data = 1;
  ready.store(1, memory_order_release);
  t.join();
}

// The two loops change a common counter, which neither waits for.
// args two_poll_counters: --bound 1
ADBG_TEST(two_poll_counters) {
  atomic<int> ready{0}, polls{0};
  auto poll = [&] { while (!ready.load(memory_order_acquire)) polls.fetch_add(1, RLX); };
  thread t(poll), u(poll);
  ready.store(1, memory_order_release);
  t.join();
  u.join();
}

// T waits for a counter that the other loop changes: that is progress.
// args poll_counter_watched: --bound 0
ADBG_TEST(poll_counter_watched) {
  atomic<int> stop{0}, beat{0}, polls{0};
  thread t([&] {
    while (beat.load(RLX) < 6) polls.fetch_add(1, RLX);
    stop.store(1, RLX);
  });
  while (!stop.load(RLX)) beat.fetch_add(1, RLX);
  t.join();
  ADBG_REACHABLE(beat.load(RLX) > 6, "beat on");
}

// A loop that ends by itself: every number of passes is still reached.
// args counted_passes: --bound -1
ADBG_TEST(counted_passes) {
  atomic<int> stop{0}, sum{0};
  thread t([&] { for (int i = 0; i < 7 && !stop.load(RLX); ++i) sum.fetch_add(1, RLX); });
  stop.store(1, RLX);
  t.join();
  int s = sum.load(RLX);
  ADBG_REACHABLE(s == 0, "0");
  ADBG_REACHABLE(s == 5, "5");
  ADBG_REACHABLE(s == 7, "7");
}

// T2 reads x before T1 runs (not stale), then two stale reads after seeing
// y == 1: within --stale-repeat 2.
ADBG_TEST(prune_keeps_stale_budget) {
  atomic<int> x{0}, y{0};
  int a = -1, b = -1, c = -1, d = -1;
  thread t1([&] { x.store(1, RLX); y.store(1, RLX); });
  thread t2([&] { a = x.load(RLX); b = y.load(RLX); c = x.load(RLX); d = x.load(RLX); });
  t1.join();
  t2.join();
  ADBG_REACHABLE(a == 0 && b == 1 && c == 0 && d == 0, "0100");
}

// Three stale reads in a row are allowed but beyond --stale-repeat 2, so the
// search is not exhaustive even without a preemption bound.
// args three_stale_reads: --bound -1
// expect three_stale_reads: bounded
ADBG_TEST(three_stale_reads) {
  atomic<int> x{0}, y{0};
  int a = -1, b = -1, c = -1;
  thread t([&] { x.store(1, RLX); y.store(1, RLX); });
  if (y.load(RLX)) { a = x.load(RLX); b = x.load(RLX); c = x.load(RLX); }
  t.join();
  ADBG_ASSERT(!(a == 0 && b == 0 && c == 0), "three stale reads");
}

// Two spurious failures in a row are beyond --spurious 1.
// args weak_cas_two_tries: --bound -1
// expect weak_cas_two_tries: bounded
ADBG_TEST(weak_cas_two_tries) {
  atomic<int> x{0};
  bool ok = false;
  for (int i = 0; i < 2 && !ok; ++i) { int e = 0; ok = x.compare_exchange_weak(e, 1, RLX); }
  ADBG_ASSERT(ok, "weak CAS failed twice");
}

// Every execution exceeds --max-steps: nothing was checked.
// args all_pruned: --max-steps 50
// expect all_pruned: incomplete
ADBG_TEST(all_pruned) {
  atomic<int> c{0};
  for (int i = 0; i < 100; ++i) c.fetch_add(1, RLX);
  ADBG_ASSERT(false, "bug at the end of a long execution");
}

// A wait synchronizes with every earlier post, so their order matters: the
// last thread may take the post that does not come after the write of data.
// args post_order: --bound -1
// expect post_order: data_race
ADBG_TEST(post_order) {
  sem_t s;
  sem_init(&s, 0, 0);
  atomic<int> go{0};
  int data = 0;
  thread a([&] { data = 1; sem_post(&s); }), b([&] { sem_post(&s); });
  thread c([&] { sem_wait(&s); go.store(1, RLX); });
  thread d([&] { sem_wait(&s); if (go.load(RLX)) { volatile int r = data; (void)r; } });
  a.join(), b.join(), c.join(), d.join();
}

// The second thread runs the initializer, and it sees what a third did after
// both threads were ready.
// args who_runs_once: --bound -1
ADBG_TEST(who_runs_once) {
  once_flag once;
  atomic<int> setting{0}, ready[2]{};
  int by = -1, saw = 0;
  auto user = [&](int i) {
    ready[i].store(1, RLX);
    call_once(once, [&] { saw = setting.load(), by = i; });
  };
  thread a(user, 0), b(user, 1), c([&] { if (ready[0].load(RLX) && ready[1].load(RLX)) setting.store(1); });
  a.join(), b.join(), c.join();
  ADBG_REACHABLE(by == 1 && saw, "the second thread, late");
}

// An allocation may get a block that another thread has just freed. There are
// several, as the runtime may take one itself.
// args reused_block: --bound -1
// expect reused_block: assertion
ADBG_TEST(reused_block) {
  int *a[8];
  for (int *&p : a) p = new int(1);
  atomic<int *> head{a[0]};
  atomic<int> freed{0}, x{0};
  thread t([&] {
    head = nullptr;
    for (int *p : a) delete p;
    freed.store(1, RLX);
  });
  x.store(1, RLX);
  int *b = new int(2);
  freed.load(RLX);
  bool same = find(a, a + 8, b) != a + 8;
  t.join();
  delete b;
  ADBG_ASSERT(!same, "the address was used again");
}

// Which of several freed blocks it gets is a limit of the search, if an atomic
// has held a pointer to one.
// args one_of_two_blocks: --bound -1
// expect one_of_two_blocks: bounded
ADBG_TEST(one_of_two_blocks) {
  int *a = new int(1), *b = new int(2);
  atomic<int *> head{b};
  thread t([=] { delete a; }), u([&] { delete head.exchange(nullptr); });
  t.join(), u.join();
  delete new int(3);
}

// A loop that takes from a semaphore ends. One that posts gives every count.
ADBG_TEST(drain_semaphore) {
  sem_t s;
  sem_init(&s, 0, 10);
  atomic<int> stop{0};
  thread t([&] { while (sem_trywait(&s) == 0) if (stop.load(RLX)) break; });
  t.join();
}
// expect post_in_loop: assertion
ADBG_TEST(post_in_loop) {
  sem_t s;
  sem_init(&s, 0, 0);
  atomic<int> stop{0};
  thread t([&] { while (!stop.load(RLX)) sem_post(&s); });
  int v;
  sem_getvalue(&s, &v);
  stop.store(1, RLX);
  t.join();
  ADBG_ASSERT(v < 3);
}

// The table of 16-byte values that loads may read early is full.
struct P16 { long a, b; };
// args many_wide_values: --model c++
// expect many_wide_values: bounded
ADBG_TEST(many_wide_values) {
  atomic<P16> x{{0, 0}};
  for (int i = 1; i <= 4200; ++i) x.store({i, 7}, RLX);
}

// The atomic is first used after the allocation, or the free comes just before the allocation.
// args reuse_seen_later: --bound -1
// expect reuse_seen_later: bounded
ADBG_TEST(reuse_seen_later) {
  atomic<int> go{0};
  int *a = new int(1);
  atomic<int *> head{a};
  thread t([&] { if (go.load(ACQ)) delete a; else a = nullptr; });
  go.store(1, REL);
  int *b = new int(2);
  (void)head.load(RLX);
  t.join();
  delete b;
}

// Time may pass between the end of a thread and the end of its join.
// args time_passes_before_join: --bound -1
// expect time_passes_before_join: assertion
ADBG_TEST(time_passes_before_join) {
  using Clock = std::chrono::steady_clock;
  constexpr auto time = std::chrono::seconds(5);
  atomic<int> go{0};
  auto start = Clock::now();
  thread sleeper([&] { while (!go.load(ACQ)) {} std::this_thread::sleep_for(time); });
  thread t([&] { go.store(1, REL); });
  t.join();
  ADBG_ASSERT(Clock::now() - start < time);
  sleeper.join();
}

// The same between two looks at the clock, around the start of a thread.
// args time_passes_at_thread_start: --bound -1
// expect time_passes_at_thread_start: assertion
ADBG_TEST(time_passes_at_thread_start) {
  using Clock = std::chrono::steady_clock;
  constexpr auto time = std::chrono::seconds(5);
  auto start = Clock::now();
  thread sleeper([&] { std::this_thread::sleep_for(time); });
  bool before = Clock::now() - start < time;
  thread t([] {});
  ADBG_ASSERT(!before || Clock::now() - start < time);
  sleeper.join(), t.join();
}

// A sleep starts after another thread's sleep has ended, or before. Its end is part of the state.
static void sleepsInTurn(auto sleep) {
  using Clock = std::chrono::steady_clock;
  atomic<int> x{0};
  auto start = Clock::now();
  bool late = false;
  thread a([&] {
    x.load(RLX);
    sleep();
    late = Clock::now() - start >= std::chrono::seconds(2);
  });
  thread b(sleep);
  a.join(), b.join();
  ADBG_REACHABLE(late, "one sleep after the other");
}
// args sleeps_in_turn: --bound -1
ADBG_TEST(sleeps_in_turn) { sleepsInTurn([] { std::this_thread::sleep_for(std::chrono::seconds(1)); }); }
// args futex_waits_in_turn: --bound -1
ADBG_TEST(futex_waits_in_turn) {
  sleepsInTurn([] {
    alignas(4) int word = 0;
    timespec second{1, 0};
    syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 0, &second, nullptr, 0);
  });
}

// A use of a freed block is found only before the block is allocated again.
static atomic<long *> shared;
static atomic<int> x, y;
// args use_before_reuse: --bound -1
// expect use_before_reuse: data_race
ADBG_TEST(use_before_reuse) {
  shared = (long *)calloc(12, 8);
  thread t([] {
    long *p = shared.load(ACQ);
    x.load(RLX);
    if (p) (void)*(volatile long *)p;
  });
  long *p = shared.exchange(nullptr, ACQ);
  y.store(1, RLX);
  free(p);
  p = (long *)malloc(96);
  y.load(RLX);
  t.join();
  free(p);
}
