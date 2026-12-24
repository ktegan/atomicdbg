// atomicdbg runtime: explores executions of an instrumented test under a
// view-based model of the C++ memory model. The default, --model rc11, is
// C++20 without load buffering. --model c++ adds load buffering.
//
// Each execution runs in a forked child. Threads are real pthreads, but only
// one runs at a time, all on one kernel thread (see switchTo). The runtime picks
// which thread performs the next atomic operation, and which write each atomic
// load reads from. It records every choice, so the parent can enumerate
// alternatives depth-first. A run starts from a stopped copy of an earlier one
// where it can (see snapshot).
//
// Model summary:
//  * Each location has a modification order (mo) of writes. A load may read
//    any write not older than what coherence and happens-before make the
//    thread see. A store may be placed anywhere in mo after what the thread
//    has seen. An RMW is placed directly after the write it reads.
//  * Happens-before is tracked with vector clocks. Release writes carry the
//    writer's clock, and acquire reads join it. Release and acquire fences use
//    the usual fence rules.
//  * seq_cst: executions are generated without the single total order S. They
//    are discarded once the constraints C++20 puts on S form a cycle.
//  * --model c++: a load, RMW or CAS may also read a promise: a value that a
//    write executed later will provide (see promise.cpp).
//  * Plain accesses are not scheduling points. They are checked for data races
//    (FastTrack-style shadow state) and read real memory.
//
// This header has the state of an execution and what the runtime's files share.
#pragma once
#include "rt.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <map>
#include <pthread.h>
#include <random>
#include <string>
#include <unordered_map>
#include <vector>

namespace adbg {

extern Shared *S;
extern Options O;
extern bool g_active; // inside a child execution, test running

inline uint64_t mix(uint64_t x) {
  x += 0x9e3779b97f4a7c15ull;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
  return x ^ (x >> 31);
}
inline uint64_t mix(uint64_t a, uint64_t b) { return mix(a ^ mix(b)); }

struct VC {
  uint32_t c[kMaxThreads] = {};
  void join(const VC &o) {
    for (int i = 0; i < kMaxThreads; ++i) c[i] = std::max(c[i], o.c[i]);
  }
};

struct WriteRec {
  int tid = -1;       // -1: initial value
  uint32_t clk = 0;   // writer's clock at the write
  uint64_t val = 0;
  VC msg;             // clock released to acquiring readers
  VC dep;             // events the value may depend on (see Thread::dep)
  int relEv = -1;     // event providing the release (for sw edges)
  bool rmwTaken = false;
  int ev = -1;
};

// Thread tid read write w at its clock clk. Coherence orders what happens after.
struct ReadRec {
  int tid;
  uint32_t clk;
  int w;
};

struct Loc {
  int uid;                    // index in AllLocs, for events
  uintptr_t addr;
  uint64_t key;               // identity in execution graphs (heapKey)
  int size;
  bool racy;
  std::vector<int> mo;        // write ids, oldest first
  std::vector<ReadRec> reads;
  std::vector<int> ops;       // indices into Ops
};

// An atomic operation or fence, as needed for the seq_cst check.
struct AOp {
  int ev, tid;
  bool sc, fence;
  Loc *L;
  int rw = -1, ww = -1; // write read, write made
  VC pre, post;         // thread clock before and after the operation
  uint8_t kind, order;
};

enum TState { Runnable, Blocked, Finished };
enum WaitKind { WNone, WJoin, WAll, WMutex, WCond, WFutex, WParked };

constexpr int kSpinLimit = 2; // idle rounds before a livelock is reported
constexpr int kSpinCap = 8;   // with --bound -1, continued spins in a row
constexpr int kSpinRun = 64;  // spin reads one continue pays for
constexpr int kWritePasses = 4; // passes that write before a loop counts as spinning

// Recognises a thread that only waits for another thread's write: it rereads
// the newest value at the same place and has changed nothing in between, or
// has done so kWritePasses times in a row while changing something.
struct Spin {
  // Pure: its locals are unchanged too, so another iteration does nothing new.
  // Yield: they changed (a loop counter, say).
  enum Kind { None, Yield, Pure } kind = None;

  // The thread's own state at an operation. writes is a sum of hashes of what
  // its writes changed: writing v over u at a adds h(a, v) - h(a, u), so
  // setting a guard and clearing it again leaves the sum as it was.
  struct At {
    uint64_t locals = 0, writes = 0;
    bool operator==(const At &) const = default;
  } now;
  uint64_t earlier[8] = {}; // last values of now.writes
  uint8_t nearlier = 0;

  struct Read {
    uint64_t val = 0;
    const char *src = nullptr;
    int stale = 0; // stale or promised reads in a row
    int w = 0;     // write read, -1: promised
    int passes = 0; // rereads in a row between which the thread changed something
    At at;
    uint64_t nstale = 0;
  };
  std::unordered_map<uintptr_t, Read> last; // the last read of each location
  uint64_t nstale = 0; // stale and promised reads of any location

  struct Retry { int n = 0; At at; }; // spurious failures or wakeups in a row
  std::unordered_map<const void *, Retry> spurious; // by weak CAS site or object waited on

  uintptr_t addr = 0;          // location of the last pure spin read
  std::vector<uintptr_t> idle; // locations spun on in idle rounds since the last progress
  int continued = 0;           // times in a row it was continued while spinning
  int freeReads = 0;           // spin reads left before it yields again
  uintptr_t writing = 0;       // location it spins on although it changes something on every pass

  void read(uintptr_t a, uint64_t val, const char *src, int w, bool stale) {
    Read &r = last[a];
    // With a stale read since the last read of a, the loop still has newer values to see.
    bool again = r.src == src && r.val == val && !stale, wrote = r.at.writes != now.writes;
    int passes = again ? std::min(r.passes + wrote, kWritePasses) : 0;
    if (passes >= kWritePasses) writing = a;
    else if (writing == a) writing = 0;
    if (again && (!wrote || passes >= kWritePasses)) {
      if (!wrote && r.at.locals == now.locals && r.nstale == nstale) kind = Pure, addr = a;
      else if (freeReads > 0) --freeReads;
      else kind = Yield;
    }
    nstale += stale;
    r = {val, src, stale ? r.stale + 1 : 0, w, passes, now, nstale};
  }
  void readPromised(uintptr_t a, uint64_t val, const char *src) {
    Read &r = last[a];
    r = {val, src, r.stale + 1, -1, 0, now, ++nstale};
  }
  // Whether the thread may read another stale or promised value of a.
  bool mayReadStale(uintptr_t a) const {
    auto r = last.find(a);
    return r == last.end() || r->second.stale < O.staleRepeat;
  }
  // The newest value of a changed from u to v. Returns whether that restores
  // an earlier state of the thread.
  bool wrote(uintptr_t a, uint64_t v, uint64_t u) {
    now.writes += mix(a, v) - mix(a, u);
    bool restored = std::count(earlier, earlier + 8, now.writes);
    earlier[nearlier++ % 8] = now.writes;
    return restored;
  }
  // An idle round lets the thread go round again. Returns whether it spun on
  // a location it had not spun on since the last progress.
  bool idleRound() {
    bool fresh = kind == Pure && std::find(idle.begin(), idle.end(), addr) == idle.end();
    if (fresh) idle.push_back(addr);
    kind = None;
    return fresh;
  }
  // Continued although it spins.
  void resume() { ++continued, kind = None, freeReads = kSpinRun; }
  // Something changed, at address a if it was an atomic write. Loops that write
  // on every pass count their own changes and each other's as progress only for
  // the location they wait for.
  void changed(const Spin &by, uintptr_t a) {
    idle.clear();
    if (kind != Pure && writing && by.writing && writing != a) return;
    kind = None, continued = freeReads = 0;
  }
  // The budgets left, which the thread's events do not show.
  uint64_t hash() const {
    uint64_t h = writing;
    for (uintptr_t a : idle) h += mix(a, 3);
    for (auto &[a, r] : last)
      if (r.stale || r.passes) h += mix(a, r.stale | (uint64_t)r.passes << 32);
    for (auto &[site, r] : spurious)
      if (r.n) h += mix((uintptr_t)site, r.n + 100);
    return h;
  }
};

struct Thread {
  int id;
  TState st = Runnable;
  bool started = false; // it has reached its first operation
  VC vc;
  VC pendAcq;          // clocks from relaxed reads, joined by an acquire fence
  int pendRelEv = -1;
  VC fenceRel;         // clock at the last release fence, zero before one
  int fenceRelEv = -1;
  Spin spin;
  char *frame = nullptr, *stackTop = nullptr; // instrumented code's stack: [frame, stackTop)
  int racy = 0;
  WaitKind wait = WNone;
  const void *waitObj = nullptr;
  uint32_t futexBits = 0; bool futexPrivate = false; // of the futex wait it is in
  bool timed = false, timedOut = false; // blocked with a deadline; woke by timing out
  int timeouts = 0;                     // timeouts in a row
  clockid_t dlClock;
  int64_t deadline;                     // ns on dlClock
  uint32_t clockEv = ~0u;               // events at its last clock_gettime
  int waitTid = -1;
  int joining = -1;                     // at the scheduling point of a join of this thread
  bool joined = false;
  pthread_t handle{};
  void *ret = nullptr;                  // for pthread_join
  void *sp = nullptr;                   // its saved stack pointer while another thread runs (see switchTo)
  int saved = 0;                        // 1 once sp is set for the first time
  // Non-temporal stores not yet performed, oldest first (ntPerform).
  struct NtStore { uintptr_t a; std::vector<uint8_t> bytes; const char *src; bool racy; };
  std::vector<NtStore> nt;
  // Units written by the thread's current or just-ended string operation
  // (strRepeat); strOpen while it runs.
  struct StrUnit { Loc *L; uintptr_t b, e; uint8_t bytes[8]; const char *src; int w; };
  std::vector<StrUnit> str;
  bool strOpen = false;
  void *(*fn)(void *) = nullptr;
  void *arg = nullptr;
  int spawnEv = -1, endEv = -1;
  uint64_t lin = 1;    // lineage: the same in every execution, unlike id
  uint32_t nspawned = 0;
  int lastInput = -1;  // last event that may have brought in other threads' values (a read, lock, join...)
  int clearedEv = -1;  // first read the promise analysis cleared, or join of a thread with one: no other
                       // thread reads what this thread writes later
  uint32_t nallocs = 0; // heap blocks allocated so far (see heapKey)
  VC dep;              // this thread's next event may depend on thread j's first dep.c[j] events, through
                       // sb and rf from writes already made. Locks and waits depend on all events
  const char *lastSrc = nullptr;
  // At the start of its current operation: choices made, own events, hash of
  // the choices. Certifications replay to there.
  uint32_t opChoice = 0, opNev = 0;
  uint64_t opHash = 0;
  bool branched = false;            // made a choice since it was last certified (see recertify)
  uint32_t certEv = 0;              // S->nevents when it was last certified
  uint64_t h = 0;      // hash of this thread's events so far
  uint32_t nev = 0;    // events so far
  uint64_t timedOutAt = 0; // hash of the values of nev at which a wait timed out
};

// --model c++: the value of a write not executed yet, read by one or more
// loads. The execution counts only if such a write provides it before the end.
struct Reader {
  int tid;
  uint32_t clk; // reading thread's clock at the read
  int ev, op;   // event and its Ops index
  uint32_t nch, nev; uint64_t h; // Thread::opChoice, opNev, opHash at the read
};
struct Promise {
  int id;                 // unique in the execution
  Loc *L;
  uint64_t val;
  std::vector<Reader> rd; // rd[0] happens before the others
  int low;                // the write goes after this write in mo
  int high = -1;          // ... and before this one (-1: no bound)
  bool adj = false;       // ... immediately before it: high is an RMW reading the value
  bool spread = false;    // a write, unlock or notify that may depend on rd[0] was made
  // Open promises on L whose write comes before this one's in mo, or (not
  // strict) may also be the same write.
  std::vector<std::pair<int, bool>> before = {}; // (id, strict)
  bool lowEq = false, highEq = false; // while a write is kept: it may be low or high itself
  bool tried = false;     // considered for the write being kept
  uint32_t cannot = 0;    // threads whose certification failed (see certified)
  uint64_t base = 0;      // if a thread not yet spawned may keep it: hash of what ran before its first read
  // Thread k may keep it only after making the early stores of one of the sets.
  struct Need { int k; std::vector<std::vector<EarlyStore>> sets; };
  std::vector<Need> needs = {};
};
struct KeptRead { int tid, ev, w; };
// Failures found while promises are open, reported once they are kept. For a
// race, the later access is at failEvent, by thread tid at clock clk. The
// earlier one is by raceTid at clock raceClk, at event raceEv or later. A race
// stops no thread.
struct Deferred {
  int st;
  const char *src;
  std::string msg, raceWhat;
  int failEvent, raceTid;
  const char *raceSrc;
  int tid;
  uint32_t clk, raceClk;
  int raceEv;
};

// The definition of F that the runtime's own hides, looked up on first use:
// global constructors call these functions before main.
template <auto *F> decltype(F) realFn(const char *name, const char *ver = nullptr) {
  static std::atomic<decltype(F)> fn; // constant-initialized: a guard would call __cxa_guard_acquire
  auto f = fn.load(std::memory_order_relaxed);
  if (!f) {
    void *p = ver ? dlvsym(RTLD_NEXT, name, ver) : nullptr;
    f = (decltype(F))(p ? p : dlsym(RTLD_NEXT, name));
    fn.store(f, std::memory_order_relaxed);
  }
  return f;
}
#define REAL(f) realFn<&f>(#f)
#define REAL_COND(f) realFn<&f>(#f, "GLIBC_2.3.2") // dlsym may find the older condition variables

// States reached (graph.cpp). An entry counts if gen is the current round.
struct Visited { uint64_t key; uint32_t gen; int32_t preempt; };
constexpr size_t kVisited = 1 << 22;
// Execution graphs found by the current search, across its rounds.
struct Found { uint64_t key; uint32_t gen; };
constexpr size_t kFound = 1 << 20;

struct HbSpec { std::string file; int line = -1; };

// Heap blocks the test allocated, by start. Freed ones stay until a new block
// overlaps them. Execution graphs name an address in a block by the allocating
// thread, its count of allocations and the offset. The address itself depends
// on the order in which threads allocated, and these do not.
struct Block { uintptr_t end; int tid; uint32_t n; };

// execution.cpp: how an execution starts and ends
void deferFailure(int st, const char *src, const char *msg, uint32_t raceClk = 0, int raceEv = 0);
void countIgnored(int k);
int ignoreSpec(int st, const char *src);
extern const char *const kIgnoreNotify;
void addOutcome(const Outcome &a);
extern int doneFd[2];
[[noreturn]] void finish(int st, const char *src, const char *fmt, ...);
bool checked();

// sched.cpp: which thread runs, blocking, virtual time
extern Thread *T[kMaxThreads];
extern int nthreads;
extern constinit thread_local Thread *self;
extern std::atomic<int> g_turn;
extern int preemptions;
extern int idleRounds; // scheduling rounds in which every thread was spinning
extern int64_t vclock; // ns the test's clocks have advanced (see clockNow)
void pickNext(bool countSteps, bool commutes = false);
void opStart();
void block(WaitKind k, const void *obj, int tid);
void wake(Thread *t);
constexpr int kClocks = 12;
int64_t ns(const timespec &ts);
int64_t clockNow(clockid_t c);
void initClocks();
bool spuriousWake(const void *obj);
bool blockUntil(WaitKind k, const void *obj, const timespec *abs, clockid_t clk);
void progress(const Thread *restorer = nullptr, uintptr_t a = 0);

// snapshot.cpp: thread switches, choices, stopped copies of an execution
extern uint64_t choiceHash;
extern std::mt19937_64 rng;
long rawCall(long nr, long a = 0, long b = 0, long c = 0, long d = 0);
void waitWhile(int *f, int v);
#ifdef __x86_64__
extern const bool oneKernelThread;
#else
constexpr bool oneKernelThread = false;
#endif
void switchTo(Thread *next);
void waitFirstTurn();
void setFlag(int *f, int v);
void endWithExplorer();
uint32_t choose(uint32_t n, uint8_t kind);

// memory.cpp: events, atomic locations, reads and writes
extern std::vector<AOp> Ops;
extern std::vector<WriteRec> W;
extern std::map<uintptr_t, Loc *> Locs; // live locations by address
extern std::vector<Loc *> AllLocs; // including freed ones
int logEv(EvKind k, int order, Loc *L, uintptr_t addr, uint64_t size, uint64_t val, const char *src);
uint64_t mask(uint64_t v, int n);
WideVal *wideSlot(uint64_t v);
uint64_t toVal(const void *p, uint64_t n);
bool promisable(uint64_t v, uint64_t n);
void fromVal(void *out, uint64_t v, uint64_t n);
extern std::map<uintptr_t, Block> Blocks;
uint64_t heapKey(uintptr_t a);
Loc &atomicLoc(uintptr_t a, uint64_t n, const char *src);
Loc &racyUnit(uintptr_t b, const char *src);
int pos(const Loc &L, int w);
int lowBound(const Loc &L, const Thread &t);
uint64_t localsHash();
void applyRead(Loc &L, int w, int order, int ev, const char *src);
extern bool scRecheck; // a seq_cst read got its write: check the seq_cst order again
extern bool mcaRecheck; // a read got a later write, or happens-before grew: check --model mca again
int insertWrite(Loc &L, uint64_t v, int order, int ev, int rmwOf, bool atEnd = false, int rp = -1);
void opDone();
void plainWriteLocs(uintptr_t a, uint64_t n, int ev);
void eraseLocs(uintptr_t a, uint64_t n);
bool mixedLoad(uintptr_t a, uint64_t n, int order, void *out, const char *src);

// promise.cpp: load buffering (--model c++) and the promise analysis's verdicts
extern std::vector<Promise> Promises; // open ones
extern std::vector<Deferred> deferred;
extern bool parked; // a thread stopped at a deferred failure
extern bool allKept; // the last open promise was kept in the current operation
extern int soloMask; // while threads run alone to certify a promise: mask of those that may run, else 0
extern int soloWrites; // W.size() when they started to
extern int analysedModules;
std::map<const char *, const char *> &unanalysedWhy();
extern bool readNoPromises; // the current read takes no promised values
const char *whyUnanalysed(const char *src);
void noteRead(const char *src, int bits);
void analysedRead(int bits, const char *src);
void checkAnalysis(int u, int wev, const char *src, const char *what);
void markSpread();
void checkKeepable();
bool addValue(OfferSet *tab, uint64_t a, uint32_t n, uint64_t v, uint32_t mask);
extern std::vector<std::pair<const char *, const char *>> heldReach; // (name, src)
void markReach(const char *name, const char *src, bool hit);
void noteValue(Loc &L, uint64_t v, int tid);
std::vector<int> promisesBefore(const Loc &L);
bool readFits(const Loc &L, const std::vector<int> &H, int w);
bool writeFits(const Loc &L, const std::vector<int> &H, int q);
void boundBy(const Loc &L, const std::vector<int> &H, int w);
bool promiseBudget(const Loc &L);
void noteAsked(uint64_t a, uint32_t n, uint32_t tids);
bool isAsked(uint64_t a, uint32_t n, uint32_t tids);
std::vector<uint64_t> offeredVals(const Loc &L, const std::vector<int> &H, const std::vector<int> &c,
                                  const std::vector<int> &J);
bool precedes(int b, const Promise &a);
void certifyFor(Promise &p, int u);
void madeEarly(const Loc &L, int id);
int readPromise(Loc &L, const std::vector<int> &H, int k, uint64_t v, int order, int ev);
void promisesKept();
[[noreturn]] void startSolo();
void recertify();
void keepPromises(Loc &L, int id);

// order.cpp: checks of the whole execution against the model
bool scCyclic();
bool mcaCyclic();
bool incoherent();

// graph.cpp: states and execution graphs explored before
extern Visited *visited; // shared with the parent
extern uint32_t roundGen; // current round of the search
extern Found *found; // shared with the parent
extern uint32_t searchGen; // current search
extern std::vector<std::pair<int, uint32_t>> evId; // event -> (thread, index in thread)
extern bool refold; // a kept promise changed events that may be folded already
bool foundBefore();
bool seenState();

// access.cpp: data races, --hb, plain, racy-scope and non-temporal accesses
extern HbSpec hbA, hbB;
HbSpec parseSpec(const std::string &s);
void hbPre(const char *src);
void hbPost(const char *src);
bool access(uintptr_t a, uint64_t n, bool write, bool atomicKind, const char *src);
void eraseRange(uintptr_t a, uint64_t n);
void racyRead(uintptr_t a, uint64_t n, uint8_t *out, const char *src);
void racyWrite(uintptr_t a, uint64_t n, const uint8_t *in, const char *src, bool string = false);
void strRepeat();
void ntDrain();
void ntBefore(uintptr_t a, uint64_t n, uintptr_t a2 = 0, uint64_t n2 = 0);
void plainRead(uintptr_t a, uint64_t n, void *out, const char *src);
void plainWrite(uintptr_t a, uint64_t n, const void *in, const char *src);

// futex.cpp
extern int futexTid; // this thread holds the kernel's futex locks: no other thread runs
extern bool futexInWait; // it is in a wait
extern std::unordered_map<uintptr_t, int> futexSeen; // per futex word: newest write a wake or requeue saw

// symbols.cpp: names of addresses and source places
void loadSymbols();
void nameObject(uintptr_t a, uint64_t n, const char *name);
std::string shortSrc(const char *src);

inline bool active() { return g_active && self; }

// A scheduling point. Unless `drain` is false, the thread's non-temporal
// stores land first (fences, RMWs and synchronisation calls drain them).
// commutes: see pickNext. A thread's start commutes too, so its first
// operation needs no choice of its own. It is inlined into the entry points: the
// instrumented caller's frame starts above the entry point's return address.
[[gnu::always_inline]] inline void sched(bool drain = true, bool commutes = false) {
  if (drain && self && !self->nt.empty()) ntDrain();
  if (self) self->frame = (char *)__builtin_frame_address(0) + 2 * sizeof(void *);
  if (self && !Promises.empty() && !soloMask) recertify();
  if (self && !self->started) self->started = commutes = true;
  if (!self || self->id != futexTid) pickNext(true, commutes);
  if (self && !self->str.empty()) strRepeat();
  if (self) opStart();
}

// Writes a load at src may read, newest first. `keep(w)` filters stale candidates.
template <class F>
std::vector<int> candidates(const Loc &L, const char *src, F keep) {
  Thread &t = *self;
  t.spin.now.locals = localsHash();
  std::vector<int> c;
  int lo = lowBound(L, t);
  if (t.id == futexTid && futexInWait)
    if (auto it = futexSeen.find(L.addr); it != futexSeen.end()) lo = std::max(lo, pos(L, it->second));
  for (int i = L.mo.size() - 1; i >= lo; --i)
    if (i == (int)L.mo.size() - 1 || keep(L.mo[i])) c.push_back(L.mo[i]);
  // Bound how often a thread reads stale values of L in a row, so spin loops
  // eventually observe newer writes.
  // Rereading the last write read is no loss if nothing else changed.
  if (c.size() > 1 && !t.spin.mayReadStale(L.addr)) {
    const Spin::Read &r = t.spin.last[L.addr];
    bool repeat = r.src == src && r.at == t.spin.now;
    for (size_t i = 1; i < c.size(); ++i)
      if (!repeat || c[i] != r.w) S->capped |= CapStale;
    c.resize(1);
  }
  return c;
}

} // namespace adbg
