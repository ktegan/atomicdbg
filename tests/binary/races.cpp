// Small programs with data that a lock or a flag protects, or almost protects. Every value of ADBG_OBSERVE is compared.
#include <atomicdbg.h>
#include <atomic>
#include <thread>
using namespace std;
#define RLX memory_order_relaxed
#define REL memory_order_release
#define ACQ memory_order_acquire
template <class A, class B> static void both(A a, B b) { thread t(a), u(b); t.join(); u.join(); }

ADBG_TEST(flag_acquire) {  // data without a race
  atomic<int> f{0}; int d = 0, r = -1;
  both([&] { d = 1; f.store(1, REL); }, [&] { if (f.load(ACQ)) r = d; });
  ADBG_OBSERVE("r", r);
}
ADBG_TEST(flag_relaxed) {  // a race: -1, 0 and 1
  atomic<int> f{0}, d{0}; int r = -1;
  both([&] { d.store(1, RLX); f.store(1, REL); }, [&] { if (f.load(RLX)) r = d.load(RLX); });
  ADBG_OBSERVE("r", r);
}
ADBG_TEST(flag_store_relaxed) {
  atomic<int> f{0}, d{0}; int r = -1;
  both([&] { d.store(1, RLX); f.store(1, RLX); }, [&] { if (f.load(ACQ)) r = d.load(RLX); });
  ADBG_OBSERVE("r", r);
}
ADBG_TEST(try_locks) {  // each reads what the other wrote, or skips
  atomic<int> l{0}; int d = 0, r = 0, s = 0;
  both([&] { if (!l.exchange(1, ACQ)) { r = ++d; l.store(0, REL); } }, [&] { if (!l.exchange(1, ACQ)) { s = ++d; l.store(0, REL); } });
  ADBG_OBSERVE("r", 100 * d + 10 * r + s);
}
ADBG_TEST(try_lock_relaxed) {  // the lock does not order the data
  atomic<int> l{0}, d{0}; int r = 0, s = 0;
  auto f = [&](int &out) { if (!l.exchange(1, RLX)) { out = d.load(RLX) + 1; d.store(out, RLX); l.store(0, REL); } };
  both([&] { f(r); }, [&] { f(s); });
  ADBG_OBSERVE("r", 100 * d + 10 * r + s);
}
ADBG_TEST(ticket) {  // who comes second reads both words of the first
  atomic<int> n{0}, done{0}; int a = 0, b = 0, r = -1;
  auto f = [&] { if (n.fetch_add(1, RLX) == 0) { a = 1; b = 2; done.store(1, REL); } else if (done.load(ACQ)) r = 10 * a + b; };
  both(f, f);
  ADBG_OBSERVE("r", r);
}
ADBG_TEST(passed_on_by_rmw) {  // a relaxed RMW between the release and the acquire
  atomic<int> f{0}; int d = 0, r = -1;
  thread t([&] { d = 1; f.store(1, REL); }), u([&] { f.fetch_add(1, RLX); }), v([&] { if (f.load(ACQ) == 2) r = d; });
  t.join(); u.join(); v.join();
  ADBG_OBSERVE("r", r);
}
ADBG_TEST(bytes_of_a_word) {  // each byte has its own owner
  atomic<int> f{0}; alignas(8) char c[8] = {}; int r = -1;
  both([&] { c[1] = 1; f.store(1, REL); c[3] = 3; }, [&] { c[2] = 2; if (f.load(ACQ)) r = c[1] + 10 * c[2]; });
  ADBG_OBSERVE("r", 100 * r + c[3]);
}
ADBG_TEST(two_locks) {
  atomic<int> l{0}, m{0}; int d = 0, e = 0, r = 0, s = 0;
  both([&] { if (!l.exchange(1, ACQ)) { d = 1; l.store(0, REL); } if (!m.exchange(1, ACQ)) { r = e; m.store(0, REL); } },
       [&] { if (!m.exchange(1, ACQ)) { e = 1; m.store(0, REL); } if (!l.exchange(1, ACQ)) { s = d; l.store(0, REL); } });
  ADBG_OBSERVE("r", 10 * r + s);
}
ADBG_TEST(early_store) {  // the store after the flag may come first
  atomic<int> f{0}, x{0}; int r = 0, s = 0;
  both([&] { f.store(1, REL); x.store(1, RLX); }, [&] { r = x.load(RLX); s = f.load(ACQ); });
  ADBG_OBSERVE("r", 10 * r + s);
}
