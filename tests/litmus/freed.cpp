// Uses of freed memory that happen after the free, so that they are no data race.
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <memory>
#include <mutex>
#include <new>
#include <sstream>
#include <string>
#include <thread>
#include <atomicdbg.h>

using namespace std;

// expect after_acquire: use_after_free
ADBG_TEST(after_acquire) {
  int *p = new int(1);
  atomic<int> freed{0};
  thread t([&] { delete p; freed.store(1, memory_order_release); });
  if (freed.load(memory_order_acquire)) *p = 2;
  t.join();
}

// expect after_join: use_after_free
ADBG_TEST(after_join) {
  int *p = (int *)malloc(sizeof *p);
  thread([=] { *p = 1; free(p); }).join();
  ADBG_ASSERT(*p == 1);
}

// Both threads find that they are the last user.
// expect freed_twice: use_after_free
ADBG_TEST(freed_twice) {
  static mutex m;
  static int refs;
  refs = 2;
  int *o = new int;
  auto drop = [=] {
    { lock_guard l(m); --refs; }
    lock_guard l(m);
    if (refs == 0) delete o;
  };
  thread a(drop), b(drop);
  a.join(), b.join();
}

// expect lock_after_free: use_after_free
ADBG_TEST(lock_after_free) {
  auto *m = new mutex;
  thread([=] { delete m; }).join();
  lock_guard l(*m);
}

// expect atomic_after_free: use_after_free
ADBG_TEST(atomic_after_free) {
  auto *a = new atomic<int>(1);
  thread([=] { delete a; }).join();
  a->load();
}

// A racy scope allows races, but no use of freed memory.
// expect racy_after_free: use_after_free
ADBG_TEST(racy_after_free) {
  int *p = new int(1), v;
  thread([=] { delete p; }).join();
  ADBG_RACY_SCOPE();
  memcpy(&v, p, sizeof v);
}

// expect string_after_free: use_after_free
ADBG_TEST(string_after_free) {
  char *s = strdup("text");
  thread([=] { free(s); }).join();
  ADBG_ASSERT(strlen(s) < 5);
}

// args freed_ignored: --ignore use_after_free:freed.cpp
ADBG_TEST(freed_ignored) {
  int *p = new int(1);
  atomic<int> freed{0};
  thread t([&] { delete p; freed.store(1); });
  if (freed.load()) *p = 2;
  t.join();
}

// ---- memory that is in use again: no failure
static void freeBlocks(size_t n) {
  void *b[24];
  for (void *&p : b) p = malloc(n);
  thread([&] { for (void *p : b) memset(p, 1, n); }).join();
  for (void *p : b) free(p);
}

// Shared libraries allocate it, with operator new, malloc and realloc.
ADBG_TEST(reused_by_library) {
  for (size_t n : {24, 40, 100, 200, 500, 1000}) freeBlocks(n);
  static string s;
  s.clear(), s.shrink_to_fit();
  for (int i = 0; i < 60; ++i) s.append("0123456789");
  ostringstream o;
  o << s << 1.5;
  static string t;
  t = o.str();
  char *text;
  size_t n;
  FILE *f = open_memstream(&text, &n);
  for (int i = 0; i < 30; ++i) fprintf(f, "%s", s.c_str());
  fclose(f);
  static string e;
  try { throw runtime_error(s); } catch (const exception &x) { e = x.what(); }
  thread([=] { ADBG_ASSERT(s[599] == '9' && t[0] == '0' && text[n - 1] == '9' && e == s); }).join();
  free(text);
}

// The same after an operator new that threw.
ADBG_TEST(reused_after_bad_alloc) {
  volatile size_t huge = PTRDIFF_MAX;
  try { operator delete(operator new(huge)); } catch (const bad_alloc &) {}
  freeBlocks(3000);
  static string s[20];
  for (string &x : s) {
    ostringstream o;
    o << setw(90) << 1;
    x = o.str();
  }
  thread([] { for (string &x : s) ADBG_ASSERT(x[89] == '1'); }).join();
}

// After a realloc that fails, the block is still there.
ADBG_TEST(realloc_fails) {
  int *p = (int *)malloc(sizeof *p);
  *p = 1;
  volatile size_t huge = PTRDIFF_MAX;
  ADBG_ASSERT(!realloc(p, huge));
  thread([=] { ADBG_ASSERT(*p == 1); }).join();
  free(p);
}

// A constructor that throws after placement new frees nothing.
ADBG_TEST(placement_delete) {
  struct Throws { int a; Throws(int x) : a(x) { if (x) throw x; } };
  auto *s = (Throws *)malloc(sizeof(Throws));
  try { new (s) Throws(1); } catch (int) {}
  new (s) Throws(0);
  thread([=] { ADBG_ASSERT(s->a == 0); }).join();
  free(s);
}
