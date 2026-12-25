// adbg reorder: branches, loops, calls, dependencies and locations.
// Each "reorder" line names a function, two line labels and what is expected
// of those operations. A label is written after an at sign.
//   swap       they may swap
//   fixed      they keep their order
//   exclusive  they never run in the same pass
//   none       one of them is not a memory operation at all
#include <atomic>
#include "atomicdbg.h"
using namespace std;

atomic<int> x, y, z;
atomic<int> arr[4];
atomic<int *> p;
int data[4];
struct Node { atomic<int> v; };
Node n1, n2;

// reorder branches: then else exclusive
// reorder branches: then after swap
// reorder branches: else after swap
void branches(bool c) {
  if (c) x.store(1, memory_order_release); // @then
  else y.store(1, memory_order_relaxed);   // @else
  z.store(1, memory_order_relaxed);        // @after
}

// The fence orders the load and the store on one path only.
// reorder join_one: j1 j2 swap
void join_one(bool c) {
  x.load(memory_order_relaxed); // @j1
  if (c) atomic_thread_fence(memory_order_acquire);
  y.store(1, memory_order_relaxed); // @j2
}

// reorder join_both: jb1 jb2 fixed
void join_both(bool c) {
  x.load(memory_order_relaxed); // @jb1
  if (c) atomic_thread_fence(memory_order_acquire);
  else atomic_thread_fence(memory_order_seq_cst);
  y.store(1, memory_order_relaxed); // @jb2
}

// The release store keeps this iteration's store before it, but not the
// next iteration's.
// reorder loop_wrap: first rel fixed
// reorder loop_wrap: rel first swap
void loop_wrap() {
  for (int i = 0; i < 2; ++i) {
    y.store(i, memory_order_relaxed); // @first
    x.store(i, memory_order_release); // @rel
  }
}

// reorder spin: acq write fixed
// reorder spin: before write swap
void spin() {
  y.store(1, memory_order_relaxed);         // @before
  while (!x.load(memory_order_acquire)) {}  // @acq
  data[0] = 1;                              // @write
}

void publish(atomic<int> &flag) { flag.store(1, memory_order_release); } // @pub
int consume_one() { return x.load(memory_order_acquire); }                // @get

// reorder calls: cdata pub fixed
// reorder calls: pub cafter swap
// reorder calls: get cafter fixed
void calls() {
  data[1] = 1;                      // @cdata
  publish(y);
  consume_one();
  z.store(1, memory_order_relaxed); // @cafter
}

// C++ does not order operations through dependencies (only consume would).
// reorder deps: dload indep swap
// reorder deps: dload addr swap
// reorder deps: vload val swap
// reorder deps: dload val swap
void deps() {
  int *q = p.load(memory_order_relaxed); // @dload
  y.store(1, memory_order_relaxed);      // @indep
  *q = 1;                                // @addr
  int v = x.load(memory_order_relaxed);  // @vload
  z.store(v + 1, memory_order_relaxed);  // @val
}

// reorder locs: la lb swap
// reorder locs: la lc fixed
// reorder locs: aa ab fixed
void locs() {
  n1.v.store(1, memory_order_relaxed);   // @la
  n2.v.store(1, memory_order_relaxed);   // @lb
  (n1).v.store(2, memory_order_relaxed); // @lc
  atomic<int> &r = z;
  z.store(1, memory_order_relaxed);      // @aa
  r.store(2, memory_order_relaxed);      // @ab
}

// Locals are shared when a lambda captures them by reference or their
// address escapes.
// reorder escape: eshared erel fixed
// reorder escape: eaddr erel fixed
// reorder escape: epriv erel none
void escape() {
  int shared = 0, priv = 0, addr = 0;
  auto f = [&shared] { return shared; };
  int *escaped = &addr;
  shared = 1;                       // @eshared
  addr = 1;                         // @eaddr
  priv = 1;                         // @epriv
  x.store(1, memory_order_release); // @erel
  (void)f; (void)escaped; (void)priv;
}

// Inside a lambda, by-reference captures are shared and copies are not.
// reorder captures: cref crel fixed
// reorder captures: ccopy crel none
void captures() {
  int a = 0, b = 0;
  auto g = [&a, b]() mutable {
    a = 1;                            // @cref
    b = 1;                            // @ccopy
    x.store(1, memory_order_release); // @crel
  };
  g();
}

// Store forwarding: the acquire load can read the thread's own store before
// other threads see that store. So y's store can become visible first.
// reorder fwd_acq: fs fy swap
void fwd_acq() {
  x.store(1, memory_order_relaxed); // @fs
  x.load(memory_order_acquire);
  y.store(1, memory_order_relaxed); // @fy
}

// reorder fwd_plain: fp1 fp2 swap
void fwd_plain() {
  data[2] = 42;                     // @fp1
  int v = data[2];
  x.store(v, memory_order_relaxed); // @fp2
}

// A failed CAS is only a load with the failure order.
// reorder casfail_acq: cas1 after1 swap
void casfail_acq() {
  int e = 0;
  x.compare_exchange_strong(e, 1, memory_order_acquire, memory_order_relaxed); // @cas1
  y.store(1, memory_order_relaxed);                                           // @after1
}

// reorder casfail_sc: scst cas2 swap
void casfail_sc() {
  y.store(1, memory_order_seq_cst); // @scst
  int e = 0;
  x.compare_exchange_strong(e, 1, memory_order_seq_cst, memory_order_relaxed); // @cas2
}

// A relaxed fence has no effect.
// reorder relaxed_fence: rf1 rf2 swap
void relaxed_fence() {
  x.load(memory_order_relaxed); // @rf1
  atomic_thread_fence(memory_order_relaxed);
  y.store(1, memory_order_relaxed); // @rf2
}

// Orders that are constants but not written as a name.
// reorder var_order: vo1 vo2 swap
void var_order() {
  constexpr memory_order mo = memory_order_relaxed;
  x.store(1, mo); // @vo1
  y.load(mo);     // @vo2
}

// reorder cast_order: co1 co2 swap
void cast_order() {
  data[0] = 1;                      // @co1
  x.store(1, (memory_order)0);      // @co2
}

void store_with(atomic<int> &a, memory_order mo) { a.store(1, mo); } // @sw
// reorder param_order: po1 sw swap
void param_order() {
  data[0] = 1; // @po1
  store_with(x, memory_order_relaxed);
}

template <memory_order M> void store_t(atomic<int> &a) { a.store(1, M); } // @st
// reorder tmpl_order: to1 st swap
void tmpl_order() {
  data[0] = 1; // @to1
  store_t<memory_order_relaxed>(x);
}

// The same expression can name different objects.
// reorder ptr_reassign: pr1 pr2 swap
void ptr_reassign() {
  atomic<int> *p = &x;
  p->store(1, memory_order_relaxed); // @pr1
  p = &y;
  p->load(memory_order_relaxed);     // @pr2
}

// reorder idx_change: ic1 ic2 swap
void idx_change(int i) {
  arr[i].store(1, memory_order_relaxed); // @ic1
  ++i;
  arr[i].load(memory_order_relaxed);     // @ic2
}

// p->f and (*p).f are the same object.
// reorder deref_forms: df1 df2 fixed
void deref_forms(atomic<int> *p) {
  p->store(1, memory_order_relaxed); // @df1
  (*p).load(memory_order_relaxed);   // @df2
}

// The override, not Base::sync, runs: nothing is known about it.
struct Base { virtual void sync() { x.load(memory_order_acquire); } };
// reorder vcall: vb va swap
void vcall(Base *b) {
  y.load(memory_order_relaxed);     // @vb
  b->sync();
  z.store(1, memory_order_relaxed); // @va
}

// A racy scope around a call covers the callee's accesses: they are relaxed
// atomics, so the acquire fence orders them after the load.
void copy_in(int *dst) { dst[0] = data[3]; } // @ci
// reorder racy_callee: rc0 ci fixed
void racy_callee(int *out) {
  x.load(memory_order_relaxed); // @rc0
  atomic_thread_fence(memory_order_acquire);
  {
    adbg::RacyScope s;
    copy_in(out);
  }
}

// The index may differ in the next iteration.
int next_index(int);
// reorder loop_unknown_index: lu lu swap
void loop_unknown_index(int n) {
  for (int i = 0; i < n; ++i) arr[next_index(i)].store(1, memory_order_relaxed); // @lu
}

// A compare_exchange that fails is only a load, which the fence does not order.
// reorder cas_after_release_fence: cf1 cf2 swap
// reorder rmw_after_release_fence: rr1 rr2 fixed
void cas_after_release_fence(int e) {
  x.load(memory_order_relaxed); // @cf1
  atomic_thread_fence(memory_order_release);
  y.compare_exchange_strong(e, 5, memory_order_relaxed); // @cf2
}
void rmw_after_release_fence() {
  x.load(memory_order_relaxed); // @rr1
  atomic_thread_fence(memory_order_release);
  y.fetch_add(1, memory_order_relaxed); // @rr2
}

// An element is identified by the index's value, also through a call.
static void set_element(int i) { arr[i].store(1, memory_order_relaxed); } // @el
// reorder elements_by_call: el el swap
void elements_by_call() {
  set_element(0);
  set_element(1);
}
static void set_arr(int i) { arr[i].store(1, memory_order_relaxed); } // @sa
// reorder same_element_by_call: sa e1 fixed
void same_element_by_call() {
  set_arr(1);
  arr[2 - 1].store(2, memory_order_relaxed); // @e1
}
// reorder next_element: ne0 ne1 swap
// reorder next_element: ne0 ne2 fixed
void next_element(int i) {
  arr[i].store(1, memory_order_relaxed);         // @ne0
  arr[i + 1].store(1, memory_order_relaxed);     // @ne1
  arr[i + 0 * 2].store(2, memory_order_relaxed); // @ne3
  arr[i].store(3, memory_order_relaxed);         // @ne2
}
// reorder same_name_index: sn1 sn2 swap
void same_name_index(int a, int b) {
  { const int i = a; arr[i].store(1, memory_order_relaxed); } // @sn1
  { const int i = b; arr[i].store(1, memory_order_relaxed); } // @sn2
}
// The callee changes its parameter.
static void two_nodes(Node *n, Node *next) {
  n->v.store(1, memory_order_relaxed); // @tn1
  n = next;
  n->v.store(1, memory_order_relaxed); // @tn2
}
// reorder walk_nodes: tn1 tn2 swap
void walk_nodes() { two_nodes(&n1, &n2); }

// Constructors and destructors run their operations.
struct FenceAtEnd { ~FenceAtEnd() { atomic_thread_fence(memory_order_seq_cst); } };
struct FenceAtStart { FenceAtStart() { atomic_thread_fence(memory_order_seq_cst); } };
// reorder fence_in_destructor: fd1 fd2 fixed
int fence_in_destructor() {
  x.store(1, memory_order_relaxed); // @fd1
  { FenceAtEnd f; }
  return y.load(memory_order_relaxed); // @fd2
}
// reorder fence_in_constructor: fc1 fc2 fixed
int fence_in_constructor() {
  x.store(1, memory_order_relaxed); // @fc1
  FenceAtStart f;
  return y.load(memory_order_relaxed); // @fc2
}
struct Guard {
  atomic<int> &l;
  explicit Guard(atomic<int> &l) : l(l) { while (l.exchange(1, memory_order_acquire)) {} } // @glock
  ~Guard() { l.store(0, memory_order_release); } // @gunlock
};
// reorder guarded: glock gd fixed
// reorder guarded: gd gunlock fixed
void guarded() {
  Guard g(z);
  data[0] = 1; // @gd
}

// A handler runs after a call that may throw, not after the rest of the block.
void may_throw();
// reorder handler: h1 h2 swap
// reorder handler: h2 h3 exclusive
// reorder handler: h2 h4 swap
void handler() {
  x.store(1, memory_order_relaxed); // @h1
  try {
    may_throw();
    y.store(1, memory_order_relaxed); // @h3
  } catch (...) {
    z.store(1, memory_order_relaxed); // @h2
  }
  p.store(nullptr, memory_order_relaxed); // @h4
}
// reorder fence_before_throw: ft1 ft2 fixed
void fence_before_throw() {
  x.store(1, memory_order_relaxed); // @ft1
  try {
    atomic_thread_fence(memory_order_seq_cst);
    may_throw();
  } catch (...) {
    y.store(1, memory_order_relaxed); // @ft2
  }
}

// In a lambda, `this` is the enclosing object.
struct HasLambda {
  atomic<int> v;
  // reorder call_lambda: tl1 tl2 fixed
  void call_lambda() {
    auto f = [this] { v.store(1, memory_order_relaxed); }; // @tl1
    f();
    v.store(2, memory_order_relaxed); // @tl2
  }
};

// Fences and atomics that are builtins or free functions.
// reorder builtin_fence: bf1 bf2 fixed
void builtin_fence() {
  x.store(1, memory_order_relaxed); // @bf1
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  (void)y.load(memory_order_relaxed); // @bf2
}
// reorder sync_fence: sf1 sf2 fixed
void sync_fence() {
  x.store(1, memory_order_relaxed); // @sf1
  __sync_synchronize();
  (void)y.load(memory_order_relaxed); // @sf2
}
// reorder sync_lock: sl1 sl2 fixed
// reorder sync_lock: sl2 sl3 fixed
int word;
void sync_lock() {
  while (__sync_lock_test_and_set(&word, 1)) {} // @sl1
  data[0] = 1; // @sl2
  __sync_lock_release(&word); // @sl3
}
// reorder free_flag: ff1 ff2 fixed
// reorder free_flag: ff2 ff3 fixed
atomic_flag flag;
void free_flag() {
  atomic_flag_test_and_set_explicit(&flag, memory_order_acquire); // @ff1
  data[0] = 1; // @ff2
  atomic_flag_clear_explicit(&flag, memory_order_release); // @ff3
}

// A pointer that changes through a reference or its address points elsewhere.
void advance(atomic<int> *&p);
void advance(atomic<int> **p);
inline void step(atomic<int> *&p) { ++p; }
// reorder pointer_by_reference: pref1 pref2 swap
void pointer_by_reference(atomic<int> *p) {
  p->store(1, memory_order_relaxed); // @pref1
  advance(p);
  p->store(2, memory_order_relaxed); // @pref2
}
// reorder pointer_by_address: pa1 pa2 swap
void pointer_by_address(atomic<int> *p) {
  p->store(1, memory_order_relaxed); // @pa1
  advance(&p);
  p->store(2, memory_order_relaxed); // @pa2
}
// reorder pointer_stepped_inline: pi1 pi2 swap
void pointer_stepped_inline(atomic<int> *p) {
  p->store(1, memory_order_relaxed); // @pi1
  step(p);
  p->store(2, memory_order_relaxed); // @pi2
}
// reorder pointer_local_reference: pl1 pl2 swap
void pointer_local_reference(atomic<int> *p) {
  atomic<int> *&r = p;
  p->store(1, memory_order_relaxed); // @pl1
  ++r;
  p->store(2, memory_order_relaxed); // @pl2
}
// A callee that only reads the pointer through a const reference leaves it.
inline int peek(atomic<int> *const &p) { return p->load(memory_order_relaxed); }
// reorder pointer_by_const_reference: pc1 pc2 fixed
void pointer_by_const_reference(atomic<int> *p) {
  p->store(1, memory_order_relaxed); // @pc1
  peek(p);
  p->store(2, memory_order_relaxed); // @pc2
}
