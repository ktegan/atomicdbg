// atomicdbg runtime: explores executions of an instrumented test under a
// view-based model of the C++ memory model. The model is RC11. With --model
// c++ it is the C++ standard's model, which also allows load buffering.
//
// Each execution runs in a forked child. Threads are real pthreads, but only
// one runs at a time, all on one kernel thread (see switchTo). The runtime picks which thread performs the next atomic
// operation, and which write each atomic load reads from. It records every
// choice, so the parent can enumerate alternatives depth-first. A run starts
// from a stopped copy of an earlier one where it can (see snapshot).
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
//    write executed later will provide (see "load buffering").
//  * Plain accesses are not scheduling points. They are checked for data races
//    (FastTrack-style shadow state) and read real memory.

#include "rt.h"

#include <algorithm>
#include <alloca.h>
#include <atomic>
#include <cerrno>
#include <climits>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <poll.h>
#include <link.h>
#include <linux/futex.h>
#include <malloc.h>
#include <map>
#include <pthread.h>
#include <random>
#include <sched.h>
#include <semaphore.h>
#include <set>
#include <signal.h>
#include <string>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <threads.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using namespace adbg;

namespace {

Shared *S;
Options O;
bool g_active; // inside a child execution, test running
const char *curTest; // in a child execution: the test's name

// ---------------------------------------------------------------- clocks

struct VC {
  uint32_t c[kMaxThreads] = {};
  void join(const VC &o) {
    for (int i = 0; i < kMaxThreads; ++i) c[i] = std::max(c[i], o.c[i]);
  }
};

// ---------------------------------------------------------------- model state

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
std::vector<AOp> Ops;
bool anySc, anyScFence;

enum TState { Runnable, Blocked, Finished };
enum WaitKind { WNone, WJoin, WAll, WMutex, WCond, WFutex, WParked };

constexpr int kSpinLimit = 2; // idle rounds before a livelock is reported
constexpr int kSpinCap = 8;   // with --bound -1, continued spins in a row
constexpr int kSpinRun = 64;  // spin reads one continue pays for
constexpr int kWritePasses = 4; // passes that write before a loop counts as spinning

uint64_t mix(uint64_t x);
uint64_t mix(uint64_t a, uint64_t b);

// Recognises a thread that only waits for another thread's write: it rereads
// the newest value at the same place and has changed nothing in between, or
// has done so kWritePasses times in a row while changing something.
struct Spin {
  // Pure: the stack is unchanged too, so another iteration does nothing new.
  // Yield: the stack changed (a loop counter, say).
  enum Kind { None, Yield, Pure } kind = None;

  // The thread's own state at an operation. writes is a sum of hashes of what
  // its writes changed: writing v over u at a adds h(a, v) - h(a, u), so
  // setting a guard and clearing it again leaves the sum as it was.
  struct At {
    uint64_t stack = 0, writes = 0;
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
      if (!wrote && r.at.stack == now.stack && r.nstale == nstale) kind = Pure, addr = a;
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
  int inEv = -1;       // last event that may have brought in other threads' values (a read, lock, join...)
  int prunedEv = -1;   // first read the promise analysis cleared, or join of a thread with one: no other
                       // thread reads what this thread writes later
  uint32_t nallocs = 0; // heap blocks allocated so far (see heapKey)
  VC dep;              // per thread j, 1 + last event of j this thread's events may depend on through
                       // sb and rf (promised reads aside); locks and waits count as depending on all
  const char *lastSrc = nullptr;
  uint32_t opChoice = 0, opNev = 0; // choices made and own events at the start of its current operation
  uint64_t opHash = 0;              // ... and the hash of those choices
  bool branched = false;            // made a choice since it was last certified (see recertify)
  uint32_t certEv = 0;              // ... S->nevents then
  uint64_t h = 0;      // hash of this thread's events so far
  uint32_t nev = 0;    // events so far
  uint64_t timedOutAt = 0; // hash of the values of nev at which a wait timed out
};

std::vector<WriteRec> W;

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
std::vector<Promise> Promises; // open ones
int nextPromise;
struct KeptRead { int tid, ev, w; };
std::vector<KeptRead> Kept;    // reads of kept promises and the writes that kept them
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
std::vector<Deferred> deferred;
bool parked;      // a thread stopped at a deferred failure
bool allKept;     // the last open promise was kept in the current operation
uint64_t choiceHash;
int soloMask;     // certifying: the threads that may run (0: not started)
int soloWrites;   // ... and W.size() when they started
std::map<uintptr_t, Loc *> Locs; // live locations by address
std::vector<Loc *> AllLocs;      // including freed ones
Thread *T[kMaxThreads];
int nthreads;
thread_local Thread *self;
std::atomic<int> g_turn;
int preemptions;
int idleRounds;              // scheduling rounds in which every thread was spinning
std::mt19937_64 rng;

// Per-byte race detection state: the last plain write, and the last plain
// read, atomic write and atomic read of each thread that accessed the byte.
enum AccKind : uint8_t { AccRead, AccAtomicWrite, AccAtomicRead };
struct Shadow {
  int8_t wtid = -1;
  uint32_t tmask = 0;
  uint32_t wclk = 0;
  int32_t wev = 0;     // S->nevents at the access
  const char *wsrc = nullptr;
  struct Acc { uint8_t tid, kind; uint32_t clk; int32_t ev; const char *src; };
  std::vector<Acc> acc;
};
std::unordered_map<uintptr_t, Shadow> Sh;

struct MutexState {
  int owner = -1, count = 0; // count: recursive locks held
  VC rel;
  int relEv = -1;
};
std::unordered_map<const void *, MutexState> Mx;

// ---------------------------------------------------------------- real pthreads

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

// ---------------------------------------------------------------- symbols

struct Sym { uintptr_t addr; size_t size; std::string name; };
std::vector<Sym> Syms;

// Reads object symbols from the executable's .symtab to name globals.
void loadSymbols() {
  int fd = open("/proc/self/exe", O_RDONLY);
  if (fd < 0) return;
  off_t len = lseek(fd, 0, SEEK_END);
  auto *base = (const uint8_t *)mmap(nullptr, len, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (base == MAP_FAILED) return;
  uintptr_t bias = 0;
  dl_iterate_phdr([](dl_phdr_info *i, size_t, void *b) { *(uintptr_t *)b = i->dlpi_addr; return 1; }, &bias);
  auto *eh = (const Elf64_Ehdr *)base;
  auto *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
  for (int i = 0; i < eh->e_shnum; ++i) {
    if (sh[i].sh_type != SHT_SYMTAB) continue;
    auto *syms = (const Elf64_Sym *)(base + sh[i].sh_offset);
    const char *str = (const char *)(base + sh[sh[i].sh_link].sh_offset);
    for (size_t k = 0; k < sh[i].sh_size / sizeof(Elf64_Sym); ++k)
      if (ELF64_ST_TYPE(syms[k].st_info) == STT_OBJECT && syms[k].st_size)
        Syms.push_back({bias + syms[k].st_value, syms[k].st_size, str + syms[k].st_name});
  }
  std::sort(Syms.begin(), Syms.end(), [](auto &a, auto &b) { return a.addr < b.addr; });
  munmap((void *)base, len);
}

std::string demangle(const std::string &n);

// Named stack variables and struct fields, registered by instrumented code,
// also by the program's static constructors: these are constructed first.
struct Obj { uintptr_t addr; uint64_t size; const char *name; };
__attribute__((init_priority(101))) std::vector<Obj> Objs;
__attribute__((init_priority(101))) std::unordered_map<uintptr_t, uint32_t> ObjAt; // addr * 31 + size -> index

void nameObject(uintptr_t a, uint64_t n, const char *name) {
  auto [it, fresh] = ObjAt.try_emplace(a * 31 + n, Objs.size());
  if (fresh) Objs.push_back({a, n, name});
  else Objs[it->second].name = name;
}

std::string symbolize(uintptr_t a) {
  const Obj *best = nullptr;
  for (const Obj &o : Objs)
    if (a >= o.addr && a < o.addr + o.size && (!best || o.size < best->size)) best = &o;
  if (best) return a == best->addr ? best->name : best->name + std::string("+") + std::to_string(a - best->addr);
  auto it = std::upper_bound(Syms.begin(), Syms.end(), a, [](uintptr_t x, const Sym &s) { return x < s.addr; });
  if (it != Syms.begin()) {
    --it;
    if (a < it->addr + it->size) {
      std::string n = demangle(it->name);
      return a == it->addr ? n : n + "+" + std::to_string(a - it->addr);
    }
  }
  char buf[32];
  snprintf(buf, sizeof buf, "0x%lx", (unsigned long)a);
  return buf;
}

} // namespace

extern "C" char *__cxa_demangle(const char *, char *, size_t *, int *);

namespace {

std::string demangle(const std::string &n) {
  if (n.compare(0, 2, "_Z")) return n; // a C name: "v" would demangle as the type void
  int st = 0;
  char *d = __cxa_demangle(n.c_str(), nullptr, nullptr, &st);
  if (!d) return n;
  std::string r = d;
  free(d);
  return r;
}

// "dir/file.cpp:12:5" -> "file.cpp:12"
std::string shortSrc(const char *src) {
  if (!src) return "?";
  std::string s = src;
  auto c = s.rfind(':');
  if (c != std::string::npos && s.rfind(':', c - 1) != std::string::npos) s.resize(c);
  auto sl = s.rfind('/');
  return sl == std::string::npos ? s : s.substr(sl + 1);
}

// ---------------------------------------------------------------- execution end

void finalize() {
  for (Loc *L : AllLocs) {
    int prev = -1;
    for (int w : L->mo) {
      int ev = W[w].ev;
      if (ev < 0) continue;
      if (prev >= 0) S->events[prev].moNext = ev;
      prev = ev;
    }
  }
  S->nlocs = std::min<uint32_t>(AllLocs.size(), kMaxLocs);
  for (uint32_t i = 0; i < S->nlocs; ++i) {
    LocInfo &li = S->locs[i];
    li.addr = AllLocs[i]->addr;
    li.size = AllLocs[i]->size;
    li.racy = AllLocs[i]->racy;
    snprintf(li.name, sizeof li.name, "%s", symbolize(AllLocs[i]->addr).c_str());
  }
  // Plain accesses, mutexes and condition variables get entries too, so the
  // parent can name them.
  std::unordered_map<uintptr_t, int> plain;
  for (uint32_t i = 0; i < S->nevents; ++i) {
    Event &e = S->events[i];
    if (e.loc >= 0 || !e.addr || S->nlocs >= kMaxLocs) continue;
    auto [it, fresh] = plain.try_emplace(e.addr, S->nlocs);
    if (fresh) {
      LocInfo &li = S->locs[S->nlocs++];
      li = {};
      li.addr = e.addr;
      li.size = e.size;
      snprintf(li.name, sizeof li.name, "%s", symbolize(e.addr).c_str());
    }
    e.loc = it->second;
  }
}

void pickNext(bool countSteps, bool commutes = false);

void deferFailure(int st, const char *src, const char *msg, uint32_t raceClk = 0, int raceEv = 0) {
  deferred.push_back({st, src, msg, S->raceWhat, S->failEvent, S->raceTid, S->raceSrc, self->id,
                      self->vc.c[self->id], raceClk, raceEv});
}

// Stops the current thread at a failure until the open promises are kept.
[[noreturn]] void defer(int st, const char *src, const char *msg) {
  deferFailure(st, src, msg);
  parked = true;
  self->st = Blocked;
  self->wait = WParked;
  for (;;) pickNext(false);
}

// ---------------------------------------------------------------- --ignore
//
// A spec KIND[:PLACE] matches a failure of that kind; "*" matches any. PLACE
// is "file" or "file:line" and matches whole path components. It matches the
// failing operation, the other access of a data race, or a stuck thread.
// libstdc++-notify matches a deadlock or livelock in which a load of
// libstdc++'s waiter count read a stale value. After a matching data race the
// thread goes on, and nothing is reported. Any other matching failure drops
// the execution.

const char *const kIgnoreNotify = "libstdc++-notify";

bool atPlace(const char *src, const std::string &place) {
  if (!src) return false;
  for (const char *p = strstr(src, place.c_str()); p; p = strstr(p + 1, place.c_str()))
    if ((p == src || p[-1] == '/') && (!p[place.size()] || p[place.size()] == ':')) return true;
  return false;
}

bool staleWaiterCount(int st) {
  if (st != StDeadlock && st != StLivelock) return false;
  for (uint32_t i = 0; i < S->nevents; ++i) {
    const Event &e = S->events[i];
    if (e.stale && e.kind == EvLoad && symbolize(e.addr).find("std::__detail::__waiter_pool") != std::string::npos)
      return true;
  }
  return false;
}

void countIgnored(int k) { S->ignoredNow |= 1u << k; }

int ignoreSpec(int st, const char *src) {
  if (st < StAssert || st > StHang) return -1;
  for (size_t k = 0; k < O.ignore.size(); ++k) {
    const std::string &s = O.ignore[k];
    if (s == kIgnoreNotify) {
      if (staleWaiterCount(st)) return k;
      continue;
    }
    size_t c = s.find(':');
    std::string place = c == std::string::npos ? "" : s.substr(c + 1);
    if (s.substr(0, c) != "*" && s.substr(0, c) != statusName(st)) continue;
    if (place.empty() || atPlace(src, place) || (st == StRace && atPlace(S->raceSrc, place))) return k;
    if (st == StDeadlock || st == StLivelock)
      for (int i = 0; i < nthreads; ++i)
        if (T[i]->st != Finished && atPlace(T[i]->lastSrc, place)) return k;
  }
  return -1;
}

void addOutcome(const Outcome &a) {
  if (!a.n) return;
  for (uint32_t i = 0; i < S->noutcomes; ++i) {
    const Outcome &b = S->outcomes[i];
    bool same = a.n == b.n; // the same values by name, observed in any order
    for (uint32_t k = 0; same && k < a.n; ++k) {
      same = false;
      for (uint32_t j = 0; j < b.n && !same; ++j) same = !strcmp(a.names[k], b.names[j]) && a.vals[k] == b.vals[j];
    }
    if (same) return;
  }
  if (S->noutcomes == kMaxOutcomes) S->outcomesFull = true;
  else S->outcomes[S->noutcomes++] = a;
}

// --graphs: appends this execution as one line.
void writeGraph() {
  std::string g = "{\"test\":\"" + std::string(curTest) + "\",\"status\":\"" + std::string(statusName(S->status)) + "\",\"model\":\"" +
                  (O.mca ? "mca" : O.cxx ? "c++" : "rc11") + "\",\"outcome\":{";
  for (uint32_t k = 0; k < S->obs.n; ++k)
    g += (k ? ",\"" : "\"") + std::string(S->obs.names[k]) + "\":" + std::to_string(S->obs.vals[k]);
  g += "}," + graphJson(*S) + "}";
  for (char &c : g) if (c == '\n') c = ' ';
  g += '\n';
  int fd = open(O.graphs.c_str(), O_WRONLY | O_APPEND | O_CREAT, 0644);
  if (fd < 0) return;
  for (size_t off = 0; off < g.size();) {
    ssize_t n = write(fd, g.data() + off, g.size() - off);
    if (n <= 0) break;
    off += n;
  }
  close(fd);
}

// The child writes its pid here just before it exits, so the explorer can
// go on while the kernel tears the child down.
int doneFd[2] = {-1, -1};
void signalDone() {
  pid_t me = (pid_t)REAL(syscall)(SYS_getpid);
  if (doneFd[1] >= 0) REAL(syscall)(SYS_write, doneFd[1], &me, sizeof me);
}

bool foundBefore();

[[noreturn]] void finish(int st, const char *src, const char *fmt, ...) {
  char msg[sizeof S->msg];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(msg, sizeof msg, fmt, ap);
  va_end(ap);
  if (!Promises.empty()) {
    // The execution is only valid if the promised writes happen.
    if (self && (st == StAssert || st == StHb || st == StDeadlock || st == StError)) defer(st, src, msg);
    if (st == StOk) {
      st = StRedundant;
      snprintf(msg, sizeof msg, "a promised value was never written");
    }
  }
  if (int k = ignoreSpec(st, src); k >= 0) {
    countIgnored(k);
    S->ignoredDrop = true;
    st = StRedundant;
    snprintf(msg, sizeof msg, "ignored (--ignore %s)", O.ignore[k].c_str());
  } else if (staleWaiterCount(st)) {
    size_t n = strlen(msg);
    snprintf(msg + n, sizeof msg - n, "\n  libstdc++'s notify read a stale waiter count and skipped the wake: a lost wakeup "
             "in libstdc++ itself (see README); --ignore %s skips these executions", kIgnoreNotify);
  }
  if (st == StOk && !S->certifying) addOutcome(S->obs);
  if (st == StOk && !S->certifying && !S->random && foundBefore()) {
    st = StRedundant;
    snprintf(msg, sizeof msg, "an execution found before");
  }
  S->status = st;
  S->failSrc = src;
  memcpy(S->msg, msg, sizeof msg);
  finalize();
  // The report code below must not reach the runtime's interposed functions
  // (its function-local statics would run the scheduler).
  g_active = false;
  if (!O.graphs.empty() && st != StRedundant && st != StCert && !S->certifying) writeGraph();
  fflush(stdout);
  fflush(stderr);
  signalDone();
  _exit(st == StOk ? 0 : 1);
}

// ---------------------------------------------------------------- scheduling

// Switching threads. pthread_create gives each test thread its stack and its
// thread-local storage. On x86-64 the first thread's kernel thread then runs
// them all: a switch changes the stack pointer and the FS register, which
// points to the thread-local storage. The new kernel threads stop at once and
// never run again. Elsewhere each thread keeps its kernel thread and waits for
// g_turn.
#ifdef __x86_64__
extern "C" {
// Saves the current thread, its stack pointer in *sp, and continues the thread saved as `to`.
void adbgSwitch(void **sp, void *to);
// Saves the current thread the same way, sets *saved, and stops the kernel
// thread. It no longer uses the stack once *saved is set.
void adbgPark(void **sp, int *saved);
}
asm(R"(
.pushsection .text
.macro ADBG_SAVE
  push %rbx
  push %rbp
  push %r12
  push %r13
  push %r14
  push %r15
  sub $8, %rsp
  stmxcsr (%rsp)
  fnstcw 4(%rsp)
  rdfsbase %rax
  push %rax
  mov %rsp, (%rdi)
.endm
.globl adbgSwitch
.hidden adbgSwitch
.type adbgSwitch, @function
adbgSwitch:
  ADBG_SAVE
  mov %rsi, %rsp
  pop %rax
  wrfsbase %rax
  ldmxcsr (%rsp)
  fldcw 4(%rsp)
  add $8, %rsp
  pop %r15
  pop %r14
  pop %r13
  pop %r12
  pop %rbp
  pop %rbx
  ret
.size adbgSwitch, . - adbgSwitch
.globl adbgPark
.hidden adbgPark
.type adbgPark, @function
adbgPark:
  ADBG_SAVE
  movl $1, (%rsi)
  mov %rsi, %rdi       # futex(saved, FUTEX_WAKE, 1)
  mov $1, %esi
  mov $1, %edx
  mov $202, %eax
  syscall
1:
  mov $34, %eax        # pause()
  syscall
  jmp 1b
.size adbgPark, . - adbgPark
.popsection
)");
// HWCAP2_FSGSBASE: the kernel allows wrfsbase. ADBG_KERNEL_THREADS is for testing the other way.
const bool oneKernelThread = getauxval(AT_HWCAP2) & 2 && !getenv("ADBG_KERNEL_THREADS");
#else
constexpr bool oneKernelThread = false;
void adbgSwitch(void **, void *) {}
void adbgPark(void **, int *) {}
#endif

long rawCall(long nr, long a = 0, long b = 0, long c = 0, long d = 0) { return REAL(syscall)(nr, a, b, c, d, 0L, 0L); }
void waitWhile(int *f, int v) {
  while (__atomic_load_n(f, __ATOMIC_ACQUIRE) == v) rawCall(SYS_futex, (long)f, FUTEX_WAIT, v);
}

void futexWait(int v) {
  REAL(syscall)(SYS_futex, (int *)&g_turn, FUTEX_WAIT_PRIVATE, v, nullptr, nullptr, 0);
}

void giveTurn(int id) {
  g_turn.store(id, std::memory_order_release);
  REAL(syscall)(SYS_futex, (int *)&g_turn, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
}

void waitTurn(int id) {
  for (int v; (v = g_turn.load(std::memory_order_acquire)) != id;) futexWait(v);
}

void switchTo(Thread *next) {
  Thread *t = self;
  if (oneKernelThread) return adbgSwitch(&t->sp, next->sp);
  giveTurn(next->id);
  if (t->st != Finished) waitTurn(t->id);
}

// A new thread waits here to be switched to for the first time.
void waitFirstTurn() {
  if (!oneKernelThread) return waitTurn(self->id);
  uint64_t all = ~0ull; // signals go to the kernel thread that runs
  rawCall(SYS_rt_sigprocmask, SIG_BLOCK, (long)&all, 0, sizeof all);
  adbgPark(&self->sp, &self->saved);
}


// Wakes all waiters: a copy just killed may still wait on the slot of the one that is meant.
void setFlag(int *f, int v) {
  __atomic_store_n(f, v, __ATOMIC_RELEASE);
  rawCall(SYS_futex, (long)f, FUTEX_WAKE, INT_MAX);
}

// Ends this process when the explorer ends, or now if it has.
void endWithExplorer() {
  prctl(PR_SET_PDEATHSIG, SIGKILL);
  if (rawCall(SYS_getppid) != S->explorer) rawCall(SYS_exit_group, 3);
}

// Makes room for a snapshot: drops the one whose loss costs least, close to
// its neighbours and far from here.
bool thinSnaps() {
  if (S->ndead == kMaxSnaps) return false;
  uint32_t best = 0;
  double least = HUGE_VAL;
  for (uint32_t i = 0; i + 1 < S->nsnaps; ++i) {
    double cost = double(S->snaps[i + 1].nevents - (i ? S->snaps[i - 1].nevents : 0)) / (S->nevents - S->snaps[i].nevents + 1);
    if (cost < least) least = cost, best = i;
  }
  rawCall(SYS_kill, S->snaps[best].pid, SIGKILL);
  S->dead[S->ndead++] = S->snaps[best].pid;
  std::copy(S->snaps + best + 1, S->snaps + S->nsnaps--, S->snaps + best);
  return true;
}

// Leaves a stopped copy of this process, so that later runs need not replay
// the choices before `depth`. Returns in this execution, and in each run that
// starts from the copy. It needs all threads on this kernel thread.
void snapshot(uint32_t depth) {
  // What the execution has put in shared memory and in its output.
  static ExecOut out;
  static Event events[kMaxEvents];
  static LocInfo locs[kMaxLocs];
  static char text[1 << 14];
  if (S->nsnaps == kMaxSnaps && !thinSnaps()) return;
  long len = rawCall(SYS_lseek, 1, 0, SEEK_END);
  if (len < 0 || len > (long)sizeof text || rawCall(SYS_pread64, 1, (long)text, len, 0) != len) return;
  out = *S;
  std::copy(S->events, S->events + S->nevents, events);
  std::copy(S->locs, S->locs + S->nlocs, locs);
  uint64_t used = 0;
  for (uint32_t i = 0; i < S->nsnaps; ++i) used |= 1ull << S->snaps[i].slot;
  uint32_t slot = __builtin_ctzll(~used);
  int *go = &S->go[slot];
  *go = GoWait;
  // The copies are the explorer's children. fork() would free the other threads' stacks.
  auto copy = [] {
    long pid = rawCall(SYS_clone, CLONE_PARENT | SIGCHLD);
    if (!pid) endWithExplorer();
    return (int)pid;
  };
  if (int pid = copy()) {
    if (pid > 0) S->snaps[S->nsnaps++] = {pid, depth, out.nevents, slot};
    return;
  }
  for (;;) {
    waitWhile(go, GoWait);
    if (*go == GoRun) break;
    *go = GoWait;
    int pid = copy();
    if (!pid) break;
    setFlag(&S->runner, pid);
  }
  static_cast<ExecOut &>(*S) = out;
  std::copy(events, events + out.nevents, S->events);
  std::copy(locs, locs + out.nlocs, S->locs);
  rawCall(SYS_ftruncate, 1, 0);
  rawCall(SYS_pwrite64, 1, (long)text, len, 0);
  rawCall(SYS_lseek, 1, len, SEEK_SET);
  alarm(O.timeoutSec);
}

uint32_t choose(uint32_t n, uint8_t kind) {
  if (n <= 1) return 0;
  uint32_t i = S->nchoices;
  if (i >= kMaxChoices) finish(StBound, nullptr, "too many choices in one execution");
  // Later runs differ here if this choice is new, or replayed with alternatives left.
  if (oneKernelThread && !S->random && !S->certifying && (i >= S->prefixLen || S->choices[i].idx + 1 < S->choices[i].count)) snapshot(i);
  uint32_t idx;
  if (i < S->prefixLen) {
    idx = S->choices[i].idx;
    if (S->choices[i].count != n || S->choices[i].kind != kind) {
      S->nondeterministic = true;
      if (idx >= n) idx = 0;
    }
  } else {
    idx = S->random ? rng() % n : 0;
  }
  S->choices[i] = {idx, n, kind};
  S->nchoices = i + 1;
  choiceHash = mix(choiceHash, idx | (uint64_t)n << 32 | (uint64_t)kind << 60);
  if (kind != ChSched && self) self->branched = true;
  return idx;
}

const char *waitDesc(Thread *t) {
  static char buf[128];
  switch (t->wait) {
  case WJoin: snprintf(buf, sizeof buf, "joining T%d", t->waitTid); break;
  case WAll: snprintf(buf, sizeof buf, "waiting for all threads to finish"); break;
  case WMutex: snprintf(buf, sizeof buf, "waiting for mutex %s", symbolize((uintptr_t)t->waitObj).c_str()); break;
  case WCond: snprintf(buf, sizeof buf, "waiting on condition variable %s", symbolize((uintptr_t)t->waitObj).c_str()); break;
  case WFutex: snprintf(buf, sizeof buf, "waiting for a notify on %s", symbolize((uintptr_t)t->waitObj).c_str()); break;
  case WParked: snprintf(buf, sizeof buf, "stopped at a failure"); break;
  default: snprintf(buf, sizeof buf, "?");
  }
  return buf;
}

[[noreturn]] void stuck() {
  if (!Promises.empty()) finish(StRedundant, nullptr, "a promised value was never written");
  std::string m;
  bool spin = false;
  for (int i = 0; i < nthreads; ++i) {
    Thread *t = T[i];
    if (t->st == Finished) continue;
    if (t->st == Runnable) { spin = true; m += "T" + std::to_string(i) + " spinning; "; }
    else m += "T" + std::to_string(i) + " " + waitDesc(t) + "; ";
  }
  if (spin)
    finish(StLivelock, self->lastSrc, "no thread can make progress: %s(spinning threads keep reading values no other thread will change)", m.c_str());
  finish(StDeadlock, self->lastSrc, "deadlock: %s", m.c_str());
}

// ---------------------------------------------------------------- state caching
//
// The future of an execution depends only on its execution graph so far. The
// graph is each thread's events, the writes they read from, and the
// modification order of each location. An interleaving is pruned if it reaches
// a graph already explored with at least as many preemptions left.

struct Visited { uint64_t key; uint32_t gen; int32_t preempt; };
constexpr size_t kVisited = 1 << 22;
Visited *V;        // shared with the parent
uint32_t vGen;     // current round of the search
// Execution graphs found by the current search, across its rounds.
struct Found { uint64_t key; uint32_t gen; };
constexpr size_t kFound = 1 << 20;
Found *F;          // shared with the parent
uint32_t sGen;     // current search
std::vector<std::pair<int, uint32_t>> evId; // event -> (thread, index in thread)
uint32_t folded;   // events already folded into thread hashes

uint64_t mix(uint64_t x) {
  x += 0x9e3779b97f4a7c15ull;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
  return x ^ (x >> 31);
}
uint64_t mix(uint64_t a, uint64_t b) { return mix(a ^ mix(b)); }

uint64_t ident(int ev) { return ev < 0 ? (uint64_t)(ev + 3) : mix(evId[ev].first + 16, evId[ev].second); }

uint64_t eventHash(const Event &e, uint64_t (*id)(int) = ident) {
  uint64_t k = mix(e.kind | e.order << 8 | e.racy << 16 | (uint64_t)(e.other + 1) << 24, e.addr);
  k = mix(k, e.size ^ mix(e.value, e.old));
  return mix(k, id(e.rf) ^ mix(id(e.sync)));
}

bool refold; // a kept promise changed events that may be folded already
void foldEvents() {
  if (refold) {
    refold = false, folded = 0;
    for (Thread *t : T) if (t) t->h = 0;
  }
  for (; folded < S->nevents; ++folded) T[S->events[folded].tid]->h = mix(T[S->events[folded].tid]->h, eventHash(S->events[folded]));
}

// initVals: hash initial values (a block's earlier contents, for heap memory).
uint64_t moHash(const Loc &L, uint64_t m, bool initVals = true, uint64_t (*id)(int) = ident) {
  for (int w : L.mo) m = mix(m, W[w].ev >= 0 ? id(W[w].ev) : mix(W[w].tid + 7, initVals ? W[w].val : 0));
  return m;
}

int64_t vclock; // ns the test's clocks have advanced (see clockNow)

uint64_t stateHash() {
  foldEvents();
  // Which thread ran last matters to a preemption bound, and to a thread with spin reads left: a switch ends them.
  bool last = O.bound >= 0;
  for (int i = 0; i < nthreads; ++i) last |= T[i]->spin.freeReads != 0;
  uint64_t h = mix(mix((last ? self->id : 0) + 1000 * idleRounds), vclock);
  for (int i = 0; i < nthreads; ++i) {
    Thread &t = *T[i];
    uint64_t th = mix(t.h + t.timedOutAt, i | t.st << 4 | t.spin.kind << 6 | t.wait << 8 | (uint64_t)t.spin.continued << 16 | (uint64_t)t.spin.freeReads << 32);
    if (t.wait == WFutex) th += mix((uintptr_t)t.waitObj, 5); // a requeue may have moved it
    h += mix(th + t.spin.hash());
  }
  auto wid = [](int w) { return w < 0 || W[w].ev < 0 ? (uint64_t)w : ident(W[w].ev); };
  for (const Promise &p : Promises) {
    uint64_t ph = mix(mix(ident(p.rd[0].ev), p.val), mix(wid(p.low) ^ p.rd.size() << 32 ^ (uint64_t)p.adj << 49, wid(p.high)));
    for (auto [b, strict] : p.before)
      for (const Promise &q : Promises)
        if (q.id == b) ph += mix(ident(q.rd[0].ev), strict);
    ph += mix(p.cannot, 11) + p.base;
    for (const Promise::Need &n : p.needs) {
      uint64_t nh = 0;
      for (auto &set : n.sets) {
        uint64_t sh = 0;
        for (const EarlyStore &e : set) sh += mix(mix(e.addr, e.val), wid(e.next));
        nh += mix(sh);
      }
      ph += mix(nh, n.k);
    }
    h += mix(ph);
  }
  for (const Deferred &d : deferred) h = mix(h, d.st | (uint64_t)d.failEvent << 8);
  for (auto &[a, L] : Locs) h += moHash(*L, a);
  return h;
}

uint64_t heapKey(uintptr_t a);

// Events of the graph foundBefore hashes: those it skips are logged or not
// depending on the interleaving.
bool inGraph(const Event &e) { return e.kind != EvFree && ((e.kind != EvRead && e.kind != EvWrite) || e.racy); }

// An event named by its thread and its index among the thread's inGraph events.
std::vector<uint64_t> graphIds;
uint64_t graphId(int ev) { return ev < 0 ? (uint64_t)(ev + 3) : graphIds[ev]; }

// True if the search found this execution graph before, e.g. in an earlier round.
bool foundBefore() {
  // Hashed afresh: heapKey names the locations, and the values that point
  // into heap blocks.
  // Plain accesses (logged for --graphs) and frees are left out. Race-free
  // plain reads follow from the rest. Frees, and the threads' own heap
  // bookkeeping, depend on the order threads allocated in.
  std::vector<uint64_t> th(nthreads);
  std::vector<uint32_t> n(nthreads);
  graphIds.resize(S->nevents);
  for (uint32_t i = 0; i < S->nevents; ++i) {
    const Event &e = S->events[i];
    graphIds[i] = mix(e.tid + 16, n[e.tid] * 2 + !inGraph(e)); // a skipped event: as the next one, marked
    n[e.tid] += inGraph(e);
  }
  for (uint32_t i = 0; i < S->nevents; ++i) {
    const Event &e = S->events[i];
    if (!inGraph(e)) continue;
    Event k = e;
    if (e.loc >= 0) k.addr = AllLocs[e.loc]->key;
    k.value = heapKey(e.value), k.old = heapKey(e.old); // pointers into heap blocks too
    th[e.tid] = mix(th[e.tid], eventHash(k, graphId));
  }
  uint64_t h = 0;
  for (int i = 0; i < nthreads; ++i) h += mix(th[i], i);
  // A location never written adds nothing to its reads, and accesses of two
  // sizes leave one behind in some interleavings only (dropUnwritten).
  for (Loc *L : AllLocs)
    if (L->mo.size() > 1) h += moHash(*L, L->key, false, graphId);
  // --jobs: other workers' executions use F at the same time. A slot is
  // claimed by setting gen to sGen | kBusy, then filled.
  constexpr uint32_t kBusy = 1u << 31;
  for (size_t i = h % kFound, probe = 0, spins = 0; probe < 64;) {
    Found &f = F[i];
    uint32_t g = __atomic_load_n(&f.gen, __ATOMIC_ACQUIRE);
    if (g == (sGen | kBusy) && ++spins < (1u << 24)) continue;
    if (g != sGen && g != (sGen | kBusy)) {
      if (__atomic_compare_exchange_n(&f.gen, &g, sGen | kBusy, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        f.key = h;
        __atomic_store_n(&f.gen, sGen, __ATOMIC_RELEASE);
        return false;
      }
      continue;
    }
    if (g == sGen && f.key == h) return true;
    ++probe, spins = 0, i = (i + 1) % kFound;
  }
  return false;
}

// Records the current state; true if it was explored before with at most
// as many preemptions used.
bool seenState() {
  uint64_t h = stateHash();
  int pre = O.bound < 0 ? 0 : preemptions;
  for (size_t i = h % kVisited, probe = 0; probe < 64; ++probe, i = (i + 1) % kVisited) {
    Visited &v = V[i];
    if (v.gen != vGen) { v = {h, vGen, pre}; return false; }
    if (v.key != h) continue;
    if (v.preempt <= pre) return true;
    v.preempt = pre;
    return false;
  }
  return false;
}

void timeOut(Thread *t);

// Picks the thread that performs the next operation and hands it the turn.
// Called by the current thread before each visible operation.
// Thread u, or a thread it spawns, may still write without happening after
// thread tid's step at clock clk. A thread not spawned yet counts through the
// threads that spawned that thread id in earlier executions.
bool mayWrite(int u, int tid, uint32_t clk) {
  auto after = [&](const Thread &x) { return x.vc.c[tid] >= clk; };
  if (u >= nthreads) {
    for (int s = 0; s < u; ++s)
      if (S->spawners[u] >> s & 1 && mayWrite(s, tid, clk)) return true;
    return false;
  }
  const Thread &x = *T[u];
  return x.st != Finished && !after(x) && !(x.joining >= 0 && after(*T[x.joining])) &&
         !(x.st == Blocked && (x.wait == WParked || (x.wait == WJoin && after(*T[x.waitTid]))));
}

// Whether thread u spawned, in some execution, a thread that does not exist yet.
bool maySpawn(int u) {
  return std::any_of(S->spawners + nthreads, S->spawners + kMaxThreads, [&](uint32_t s) { return s >> u & 1; });
}

bool mayDepend(int u, const Promise &p);
int pos(const Loc &L, int w);
int lowBound(const Loc &L, const Thread &t);

// The promise analysis (pass/PromiseAnalysis.cpp) puts its verdict above an
// atomic read's order. Either no later write may depend on the read, or the
// analysis does not cover it (unanalysedWhy has the reason). The verdict holds
// only for a whole program in one instrumented module.
int analysedModules;
std::map<const char *, const char *> &unanalysedWhy() { // filled by constructors
  static std::map<const char *, const char *> m;
  return m;
}
bool readNoPromises; // the current read takes no promised values

const char *whyUnanalysed(const char *src) {
  if (analysedModules != 1) return analysedModules ? "the program has several instrumented translation units" : "built without the analysis";
  auto it = unanalysedWhy().find(src);
  return it == unanalysedWhy().end() ? "not analysed" : it->second;
}

void noteRead(const char *src, int bits) {
  for (uint32_t i = (uintptr_t)src % kMaxAnalysed, k = 0; k < kMaxAnalysed; ++k, i = (i + 1) % kMaxAnalysed) {
    AnalysedRead &a = S->analysed[i];
    if (a.src == src) return;
    if (!a.src) { a = {src, (uint8_t)bits}; return; }
  }
}

// Applies the analysis bits of the current read, after sched().
void analysedRead(int bits, const char *src) {
  if (analysedModules != 1) bits = NotAnalysed;
  readNoPromises = O.cxx && O.promiseAnalysis && bits & NoPromises;
  if (O.promiseAnalysis && bits & NoPromises && self->prunedEv < 0) self->prunedEv = S->nevents;
  if (!O.cxx || S->certifying) return;
  noteRead(src, bits);
  if (bits & NotAnalysed && O.failIfNotSafe && O.promiseAnalysis)
    finish(StError, src, "--fail-if-not-safe: the promise analysis does not cover this read (%s); without the option such reads take the slower search",
           whyUnanalysed(src));
}

// Run-time check of the analysis: a read of thread u's write wev by another
// thread, or a thread u starts, must not follow u's cleared read.
void checkAnalysis(int u, int wev, const char *src, const char *what) {
  int pe = T[u]->prunedEv;
  if (pe >= 0 && wev >= pe)
    finish(StError, src, "the promise analysis is wrong: it found that nothing thread %d does after the read or join at %s reaches another thread, but %s",
           u, pe < (int)S->nevents && S->events[pe].src ? S->events[pe].src : "?", what);
}

// The current thread passes on what it may depend on.
void markSpread() {
  for (Promise &p : Promises) p.spread = p.spread || mayDepend(self->id, p);
}

// Discards the execution once no thread can still keep some promise. A thread
// can if it may still write, and may depend on the first read. The dependency
// may exist now, or come later through a thread that is running or not joined.
// Also discards it once a promise stays open for --promise-events events.
void checkKeepable() {
  for (const Promise &p : Promises) {
    if (O.promiseEvents && !S->certifying && S->nevents - p.rd[0].ev > (uint32_t)O.promiseEvents) {
      S->capped |= CapPromise;
      finish(StRedundant, nullptr, "a promise stayed open for --promise-events events");
    }
    bool live = p.spread, can = false;
    for (int u = 0; u < nthreads && !live; ++u) live = (T[u]->st != Finished || !T[u]->joined) && mayDepend(u, p);
    // A thread that has seen p's upper bound, or a later write, writes after it (coherence).
    for (int u = 0; u < nthreads && live && !can; ++u)
      can = mayWrite(u, p.rd[0].tid, p.rd[0].clk) && (!(p.cannot >> u & 1) || maySpawn(u)) &&
            !(p.high >= 0 && lowBound(*p.L, *T[u]) >= pos(*p.L, p.high));
    if (!can) finish(StRedundant, nullptr, "a promised value can no longer be written");
  }
}

// commutes: the current thread's next step gives the same graph before or
// after any step of the others, up to thread numbers. So it needs no choice.
void pickNext(bool countSteps, bool commutes) {
  Thread *t = self;
  if (!Promises.empty()) checkKeepable();
  if (countSteps && ++S->steps > O.maxSteps)
    finish(StBound, nullptr, "execution exceeded %lu steps", (unsigned long)O.maxSteps);
  // With a preemption bound it stays a choice: the order decides what the bound cuts off.
  if (commutes && O.bound < 0 && t->st == Runnable && !t->spin.kind) return;
  // The state is checked once per new event: without one it is the state
  // already recorded at the previous scheduling point of this execution, or
  // of the one whose choices it replays.
  if (S->nevents != S->checkedAt) {
    S->checkedAt = S->nevents;
    if (!S->random && !S->certifying && S->nchoices >= S->prefixLen && S->nevents > S->checkedTo && seenState())
      finish(StRedundant, nullptr, "reached an already explored state");
  }
  // Spinning threads yield. A yield spinner may also continue, at the cost of
  // a preemption; a pure spinner would only repeat itself.
  // A blocked thread with a deadline may time out: for free when no other
  // thread can run, otherwise at the cost of a preemption.
  int alts[kMaxThreads], n = 0, spin[kMaxThreads], ns = 0, tmo[kMaxThreads], nt = 0;
  auto may = [](int i) { return !soloMask || soloMask >> i & 1; };
  bool cur = t->st == Runnable && !t->spin.kind && may(t->id);
  if (cur) alts[n++] = t->id;
  bool canPreempt = !cur || O.bound < 0 || preemptions < O.bound;
  for (int i = 0; i < nthreads; ++i) {
    Thread &u = *T[i];
    if (!may(i)) continue;
    if (u.st == Blocked && u.timed) { tmo[nt++] = i; continue; }
    if (u.st != Runnable) continue;
    if (!u.spin.kind) {
      if (i == t->id) continue;
      if (canPreempt) alts[n++] = i;
      else S->boundHit = true;
    } else if (u.spin.kind == Spin::Yield) {
      if (O.bound < 0 ? u.spin.continued < kSpinCap : preemptions < O.bound) spin[ns++] = i;
      else if (O.bound < 0) S->capped |= CapSpin;
      else S->boundHit = true;
    }
  }
  bool freeTimeouts = n == 0 && ns == 0;
  if (freeTimeouts)
    for (int k = 0; k < nt; ++k) alts[n++] = tmo[k];
  if (n == 0) {
    // Only spinning threads remain. Let them run again; report a livelock if
    // pure spinners keep spinning with no other progress. A round counts only
    // once each spinner rereads a location it already reread since the last
    // progress: a loop may reread several unchanged locations before one that
    // changed. With a thread parked at a failure, spinners only matter if
    // they keep the promises: yield spinners get kSpinCap rounds.
    bool anySpin = false, pure = true, fresh = false;
    for (int i = 0; i < nthreads; ++i)
      if (Spin &sp = T[i]->spin; T[i]->st == Runnable && sp.kind && may(i)) {
        anySpin = true;
        pure &= sp.kind == Spin::Pure;
        fresh |= sp.idleRound();
      }
    if (anySpin && !pure && parked && ++idleRounds > kSpinCap) {
      S->capped |= CapSpin;
      stuck();
    }
    if (!anySpin || (pure && !fresh && ++idleRounds > kSpinLimit)) stuck();
    return pickNext(false);
  }
  for (int k = 0; k < ns; ++k) alts[n + k] = spin[k];
  int nc = 0; // charged timeouts
  for (int k = 0; k < nt && !freeTimeouts; ++k) {
    if (O.bound < 0 ? T[tmo[k]]->timeouts < kSpinCap : preemptions < O.bound) alts[n + ns + nc++] = tmo[k];
    else if (O.bound < 0) S->capped |= CapSpin;
    else S->boundHit = true;
  }
  int pick = choose(n + ns + nc, ChSched), next = alts[pick];
  if (pick >= n + ns) ++preemptions;
  else if (pick >= n) {
    // Others stall while it runs: one preemption covers a run of spin reads.
    ++preemptions;
    T[next]->spin.resume();
  } else if (cur && next != t->id) ++preemptions;
  if (next != t->id) t->spin.freeReads = 0;
  if (T[next]->st == Blocked) timeOut(T[next]);
  if (next == t->id) return;
  switchTo(T[next]);
}

// Inlined into the entry points: the instrumented caller's frame starts above
// the entry point's return address.
[[noreturn]] void startSolo();

// Records where the current thread's operation starts (see certified).
void opStart() {
  Thread &t = *self;
  t.opChoice = S->nchoices;
  t.opNev = t.nev;
  t.opHash = choiceHash;
  const CertReq &q = S->certReq;
  if (S->certifying && !soloMask && !(q.mask >> t.id & 1) && t.id == q.rtid && t.nev == q.nev) startSolo();
}

int futexTid = -1; // this thread holds the kernel's futex locks: no other thread runs
bool futexInWait;  // it is in a wait
std::unordered_map<uintptr_t, int> futexSeen; // per futex word: newest write a wake or requeue saw

void ntDrain();
void strRepeat();
void recertify();
// A scheduling point. Unless `drain` is false, the thread's non-temporal
// stores land first (fences, RMWs and synchronisation calls drain them).
// commutes: see pickNext. A thread's start commutes too, so its first
// operation needs no choice of its own.
[[gnu::always_inline]] inline void sched(bool drain = true, bool commutes = false) {
  if (drain && self && !self->nt.empty()) ntDrain();
  if (self) self->frame = (char *)__builtin_frame_address(0) + 2 * sizeof(void *);
  if (self && !Promises.empty() && !soloMask) recertify();
  if (self && !self->started) self->started = commutes = true;
  if (!self || self->id != futexTid) pickNext(true, commutes);
  if (self && !self->str.empty()) strRepeat();
  if (self) opStart();
}

void block(WaitKind k, const void *obj, int tid) {
  self->st = Blocked;
  self->wait = k;
  self->waitObj = obj;
  self->waitTid = tid;
  pickNext(false);
}

void wake(Thread *t) {
  t->st = Runnable;
  t->wait = WNone;
  t->waitObj = nullptr;
  t->timed = t->timedOut = false;
  t->timeouts = 0;
}

// During a test, clocks show the time the run started plus vclock, the same in
// every execution. Timeouts advance vclock to their deadline, and so does
// reading a clock again with no event in between (by 1 ms), so that loops
// polling a clock end.
constexpr int kClocks = 12;
int64_t clockBase[kClocks];
int64_t ns(const timespec &ts) { return ts.tv_sec * 1000000000ll + ts.tv_nsec; }
int64_t clockNow(clockid_t c) { return (c >= 0 && c < kClocks ? clockBase[c] : 0) + vclock; }

void initClocks() {
  for (int c = 0; c < kClocks; ++c) {
    timespec ts{};
    if (REAL(clock_gettime)(c, &ts) == 0) clockBase[c] = ns(ts);
  }
}

void timeOut(Thread *t) {
  int64_t now = clockNow(t->dlClock);
  if (t->deadline > now) vclock += t->deadline - now;
  int n = t->timeouts + 1;
  wake(t);
  t->timedOut = true;
  t->timeouts = n;
}

// Blocks until woken or, if abs is set, until the deadline; true on timeout.
bool blockUntil(WaitKind k, const void *obj, const timespec *abs, clockid_t clk) {
  if (abs) {
    self->timed = true;
    self->dlClock = clk;
    self->deadline = ns(*abs);
  }
  block(k, obj, -1);
  if (self->timedOut) { // the thread can tell a timeout from a wakeup
    self->timedOutAt = mix(self->timedOutAt, self->nev);
  }
  return self->timedOut;
}

// Something changed that spinning threads may be waiting for. If the change only
// restored the writer's earlier state, such as a guard cleared after a poll,
// pass the writer: it keeps spinning. Such a change delays a livelock report
// only if another thread can run, as that one may wait for the value in between.
// a: address of the atomic write that changed it, if any.
void progress(const Thread *restorer = nullptr, uintptr_t a = 0) {
  for (int i = 0; i < nthreads; ++i) {
    Thread &x = *T[i];
    if (&x == restorer) continue;
    if (!restorer || x.st == Runnable) idleRounds = 0;
    x.spin.changed(self->spin, a);
  }
}

// ---------------------------------------------------------------- events

int logEv(EvKind k, int order, Loc *L, uintptr_t addr, uint64_t size, uint64_t val, const char *src) {
  if (S->nevents >= kMaxEvents) finish(StBound, src, "event log full");
  int id = S->nevents++;
  Event &e = S->events[id];
  e = {};
  e.tid = self->id;
  e.kind = k;
  e.order = order;
  e.loc = L ? L->uid : -1;
  e.pair = k == EvRmw && O.mca && O.rmwPairs == RmwPairsAll;
  if (k <= EvFence && src) // record coverage
    for (size_t h = (uintptr_t)src >> 3, n = 0; n < kMaxLocs; ++h, ++n) {
      const char *&c = S->covered[h % kMaxLocs];
      if (c == src) break;
      if (!c) { c = src; break; }
    }
  e.addr = addr;
  e.shared = false;
  e.size = size;
  e.value = val;
  e.rf = -2;
  e.sync = -1;
  e.moNext = -1;
  e.other = -1;
  e.src = src;
  if (src) self->lastSrc = src;
  // Plain reads need no entry: one that saw another thread's write without
  // happens-before is a race.
  if (k == EvLoad || k == EvRmw || k == EvCasFail || k == EvLock || k == EvJoin || k == EvWait) self->inEv = id;
  if (k == EvLock || k == EvWait)
    for (uint32_t &c : self->dep.c) c = id;
  if (k == EvWrite || k == EvUnlock || k == EvNotify) markSpread();
  evId.push_back({self->id, self->nev++});
  if (k <= EvFence) {
    Ops.push_back({id, self->id, order == SeqCst, k == EvFence, L, -1, -1, self->vc, {}, k, (uint8_t)order});
    if (L) L->ops.push_back(Ops.size() - 1);
  }
  return id;
}

// ---------------------------------------------------------------- happens-before query

struct HbSpec { std::string file; int line = -1; };
HbSpec hbA, hbB;
std::unordered_map<const char *, uint8_t> hbRole;
std::vector<std::pair<int, uint32_t>> hbAs; // (tid, clock) of A events this execution

HbSpec parseSpec(const std::string &s) {
  HbSpec h;
  auto c = s.rfind(':');
  if (c == std::string::npos) { h.line = atoi(s.c_str()); return h; }
  h.file = s.substr(0, c);
  h.line = atoi(s.c_str() + c + 1);
  return h;
}

bool matches(const HbSpec &h, const char *src) {
  if (h.line < 0 || !src) return false;
  std::string s = src;
  auto c2 = s.rfind(':');
  if (c2 == std::string::npos) return false;
  auto c1 = s.rfind(':', c2 - 1);
  if (c1 == std::string::npos) return false;
  if (atoi(s.c_str() + c1 + 1) != h.line) return false;
  std::string f = s.substr(0, c1);
  // The spec names whole trailing path components: b.h matches dir/b.h, not ab.h.
  size_t n = h.file.size();
  return h.file.empty() || f == h.file ||
         (f.size() > n && f.compare(f.size() - n, n, h.file) == 0 && f[f.size() - n - 1] == '/');
}

uint8_t role(const char *src) {
  if (hbA.line < 0) return 0;
  auto it = hbRole.find(src);
  if (it != hbRole.end()) return it->second;
  uint8_t r = (matches(hbA, src) ? 1 : 0) | (matches(hbB, src) ? 2 : 0);
  hbRole[src] = r;
  return r;
}

void hbPre(const char *src) {
  if (role(src) & 1) hbAs.push_back({self->id, self->vc.c[self->id]});
}

void hbPost(const char *src) {
  if (!(role(src) & 2)) return;
  __atomic_fetch_add(&S->hbChecks, 1, __ATOMIC_RELAXED);
  size_t n = hbAs.size() - (role(src) & 1); // an event does not happen before itself
  for (size_t i = 0; i < n; ++i)
    if (self->vc.c[hbAs[i].first] >= hbAs[i].second) return;
  finish(StHb, src, "%s ran without any %s happening before it", shortSrc(src).c_str(), O.hbA.c_str());
}

// ---------------------------------------------------------------- race detection


// Checks [a, a+n) for conflicting accesses not ordered by happens-before.
// `atomicKind` covers atomics and racy-scope accesses: these never race with
// each other, only with plain accesses. Returns true if another thread has
// touched these bytes before.
bool access(uintptr_t a, uint64_t n, bool write, bool atomicKind, const char *src) {
  Thread &t = *self;
  uint32_t ep = t.vc.c[t.id];
  bool shared = false;
  int ev = -1;
  // With promises open, the race counts once they are kept; the thread goes on.
  auto race = [&](int u, uint32_t clk, int oev, const char *osrc, const char *what) {
    S->raceTid = u;
    S->raceSrc = osrc;
    if (int k = ignoreSpec(StRace, src); k >= 0) return countIgnored(k); // not reported; the thread goes on
    snprintf(S->raceWhat, sizeof S->raceWhat, "%s", what);
    if (ev < 0) ev = logEv(write ? EvWrite : EvRead, Relaxed, nullptr, a, n, 0, src);
    S->failEvent = ev;
    char msg[512];
    snprintf(msg, sizeof msg, "data race on %s: T%d %s %s at %s conflicts with %s by T%d at %s; neither happens before the other",
             symbolize(a).c_str(), t.id, atomicKind ? "atomic" : "plain", write ? "write" : "read",
             shortSrc(src).c_str(), what, u, shortSrc(osrc).c_str());
    if (Promises.empty()) finish(StRace, src, "%s", msg);
    deferFailure(StRace, src, msg, clk, oev);
  };
  static const char *what[] = {"a plain read", "an atomic write", "an atomic read"};
  for (uintptr_t b = a; b < a + n; ++b) {
    Shadow &s = Sh[b];
    s.tmask |= 1u << t.id;
    if (s.tmask & ~(1u << t.id)) shared = true;
    if (s.wtid >= 0 && s.wtid != t.id && t.vc.c[s.wtid] < s.wclk) race(s.wtid, s.wclk, s.wev, s.wsrc, "a plain write");
    for (const Shadow::Acc &x : s.acc) {
      bool conflict = x.kind == AccRead ? write : x.kind == AccAtomicWrite ? !atomicKind : !atomicKind && write;
      if (x.tid != t.id && conflict && x.clk > t.vc.c[x.tid]) race(x.tid, x.clk, x.ev, x.src, what[x.kind]);
    }
    if (write && !atomicKind) { s.wtid = t.id; s.wclk = ep; s.wev = S->nevents; s.wsrc = src; continue; }
    uint8_t kind = !atomicKind ? AccRead : write ? AccAtomicWrite : AccAtomicRead;
    auto it = std::find_if(s.acc.begin(), s.acc.end(), [&](auto &x) { return x.tid == t.id && x.kind == kind; });
    if (it == s.acc.end()) s.acc.push_back({(uint8_t)t.id, kind, ep, (int32_t)S->nevents, src});
    else { it->clk = ep; it->ev = S->nevents; it->src = src; }
  }
  return shared;
}

// ---------------------------------------------------------------- locations

uint64_t mask(uint64_t v, int n) { return n >= 8 ? v : v & ((1ull << (8 * n)) - 1); }

// Values of up to 8 bytes are held as integers. Larger ones are held as a
// hash of their bytes (the same in every execution) and kept in Blobs.
constexpr uint64_t kMaxAtomic = 256;
std::unordered_map<uint64_t, std::string> Blobs;

// The slot of key v in S->wide, or null when it is absent and the table full.
WideVal *wideSlot(uint64_t v) {
  for (uint32_t i = v % kMaxWide, k = 0; k < kMaxWide; ++k, i = (i + 1) % kMaxWide)
    if (S->wide[i].key == v || !S->wide[i].key) return &S->wide[i];
  return nullptr;
}

uint64_t toVal(const void *p, uint64_t n) {
  uint64_t v = 0;
  if (n <= 8) { memcpy(&v, p, n); return v; }
  std::string b((const char *)p, n);
  v = std::hash<std::string>()(b) | 1;
  auto [it, fresh] = Blobs.try_emplace(v, b);
  WideVal *w = n <= kMaxPromised ? wideSlot(v) : nullptr;
  if ((!fresh && it->second != b) || (w && w->key && memcmp(w->bytes, p, n)))
    finish(StError, nullptr, "hash collision between %lu-byte atomic values", (unsigned long)n);
  if (w && !w->key) memcpy(w->bytes, p, n), w->key = v;
  return v;
}

// Whether a promise may give value v of n bytes: its bytes are known.
bool promisable(uint64_t v, uint64_t n) {
  if (n <= 8) return true;
  WideVal *w = n <= kMaxPromised ? wideSlot(v) : nullptr;
  return w && w->key == v;
}

void fromVal(void *out, uint64_t v, uint64_t n) {
  if (n <= 8) { memcpy(out, &v, n); return; }
  auto it = Blobs.find(v);
  if (it == Blobs.end()) it = Blobs.emplace(v, std::string((const char *)wideSlot(v)->bytes, n)).first; // a promised value
  memcpy(out, it->second.data(), n);
}

// First Locs key that can overlap address a.
uintptr_t overlapFrom(uintptr_t a) { return a >= kMaxAtomic ? a - (kMaxAtomic - 1) : 0; }

void eraseLocs(uintptr_t a, uint64_t n);

Loc *findOverlap(uintptr_t a, uint64_t n) {
  auto it = Locs.lower_bound(overlapFrom(a));
  for (; it != Locs.end() && it->first < a + n; ++it)
    if (it->first + it->second->size > a) return it->second;
  return nullptr;
}

// Heap blocks the test allocated, by start. Freed ones stay until a new block
// overlaps them. Execution graphs name an address in a block by the allocating
// thread, its count of allocations and the offset. The address itself depends
// on the order in which threads allocated, and these do not.
struct Block { uintptr_t end; int tid; uint32_t n; };
std::map<uintptr_t, Block> Blocks;

uint64_t heapKey(uintptr_t a) {
  auto it = Blocks.upper_bound(a);
  if (it == Blocks.begin() || (--it)->second.end <= a) return a;
  return mix(mix(it->second.tid + 1, it->second.n), a - it->first);
}

Loc &newLoc(uintptr_t a, int n, bool racy) {
  Loc &L = *(Locs[a] = new Loc);
  L.uid = AllLocs.size();
  AllLocs.push_back(&L);
  L.addr = a;
  L.key = heapKey(a);
  L.size = n;
  L.racy = racy;
  WriteRec w;
  w.val = toVal((void *)a, n);
  W.push_back(w);
  L.mo.push_back(W.size() - 1);
  return L;
}

// Drops overlapping atomic locations that still hold only their initial
// value: nothing has synchronized through them.
void dropUnwritten(uintptr_t a, uint64_t n) {
  for (Loc *o; (o = findOverlap(a, n)) && !o->racy && o->mo.size() == 1;) eraseLocs(o->addr, o->size);
}

Loc &atomicLoc(uintptr_t a, uint64_t n, const char *src) {
  if (n > kMaxAtomic) finish(StError, src, "%lu-byte atomics are not supported", (unsigned long)n);
  auto it = Locs.find(a);
  if (it != Locs.end() && it->second->size == (int)n && !it->second->racy) return *it->second;
  dropUnwritten(a, n);
  if (Loc *o = findOverlap(a, n))
    finish(StError, src, "atomic access to %s (%lu bytes) overlaps %s location %s (%d bytes); mixed-size access is not supported",
           symbolize(a).c_str(), (unsigned long)n, o->racy ? "racy-scope" : "atomic", symbolize(o->addr).c_str(), o->size);
  return newLoc(a, n, false);
}

// Racy-scope bytes are grouped into units of up to O.racyGranule bytes that
// never overlap an atomic location. Each unit tears independently.
Loc &racyUnit(uintptr_t b, const char *src) {
  uintptr_t G = O.racyGranule;
  uintptr_t lo = b & ~(G - 1), hi = lo + G;
  auto it = Locs.lower_bound(overlapFrom(lo));
  for (; it != Locs.end() && it->first < hi; ++it) {
    Loc &L = *it->second;
    uintptr_t s = L.addr, e = L.addr + L.size;
    if (e <= lo) continue;
    if (L.racy && b >= s && b < e) return L;
    if (L.racy) { if (e <= b) lo = std::max(lo, e); else hi = std::min(hi, s); continue; }
    if (b >= s && b < e) finish(StError, src, "racy-scope access to %s overlaps atomic %s", symbolize(b).c_str(), symbolize(s).c_str());
    if (e <= b) lo = std::max(lo, e); else hi = std::min(hi, s);
  }
  return newLoc(lo, hi - lo, true);
}

int pos(const Loc &L, int w) {
  for (size_t i = L.mo.size(); i-- > 0;) // most queries are for a new one
    if (L.mo[i] == w) return i;
  return 0;
}

bool hbW(const WriteRec &w, const Thread &t) { return w.tid < 0 || t.vc.c[w.tid] >= w.clk; }

// Oldest mo position thread t may still read (or must write after).
int lowBound(const Loc &L, const Thread &t) {
  int lo = 0;
  for (int i = L.mo.size() - 1; i > 0; --i)
    if (hbW(W[L.mo[i]], t)) { lo = i; break; }
  for (const ReadRec &r : L.reads)
    if (t.vc.c[r.tid] >= r.clk)
      for (int i = L.mo.size() - 1; i > lo; --i)
        if (L.mo[i] == r.w) lo = i;
  return lo;
}

// Hash of the instrumented code's stack (its locals, at -O0), nearest 64 KB.
uint64_t stackHash() {
  Thread &t = *self;
  if (!t.frame || t.frame >= t.stackTop) return 0;
  uint64_t h = 0, v;
  for (char *p = t.frame; p + 8 <= t.stackTop && p < t.frame + 65536; p += 8) {
    memcpy(&v, p, 8);
    h = mix(h, v);
  }
  return h;
}

// Writes a load at src may read, newest first. `keep(w)` filters stale candidates.
template <class F>
std::vector<int> candidates(const Loc &L, const char *src, F keep) {
  Thread &t = *self;
  t.spin.now.stack = stackHash();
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

void applyRead(Loc &L, int w, int order, int ev, const char *src) {
  Thread &t = *self;
  const WriteRec &wr = W[w];
  Event &e = S->events[ev];
  Ops.back().rw = w;
  e.rf = wr.ev;
  if (wr.tid >= 0 && wr.tid != t.id) checkAnalysis(wr.tid, wr.ev, src, "this read reads a later write of it");
  t.dep.join(wr.dep);
  e.stale = w != L.mo.back();
  if (isAcq(order)) {
    t.vc.join(wr.msg);
    e.sync = wr.relEv;
  } else {
    t.pendAcq.join(wr.msg);
    if (wr.relEv >= 0) t.pendRelEv = wr.relEv;
  }
  uint32_t clk = t.vc.c[t.id];
  if (!L.reads.empty() && L.reads.back().tid == t.id && L.reads.back().clk == clk) L.reads.back().w = w;
  else L.reads.push_back({t.id, clk, w});
  t.spin.read(L.addr, wr.val, src, w, e.stale);
}

// ---------------------------------------------------------------- load buffering
//
// --model c++ drops RC11's requirement that sb and rf be acyclic. A load, RMW
// or CAS may read a value from a promise: a write that has not executed yet.
// An execution with promises counts if
//  * a later write keeps each promise (fulfill);
//  * the writing thread could have promised the value. Running alone from the
//    first read, it must write it (certified). This rules out out-of-thin-air
//    values;
//  * the execution, with all promises kept, satisfies coherence, RMW atomicity
//    (incoherent) and the seq_cst order (scCyclic). Failures found while
//    promises are open are reported only then.
// A keeping write may carry a release. It synchronizes with a reader that
// acquires only if the release came before the acquire (lateSync).
//
// The rest prunes the search.
//  * Promises are for sb/rf cycles only. If a later write does not depend on
//    the read, the search reaches the same execution by running that write
//    first (mayDepend).
//  * The values offered for a location are those written to it in earlier
//    executions (S->futures), by threads that had read something. The search
//    repeats while it finds new ones that some load could take (S->asked).
//  * Each promised write has bounds on its place in modification order
//    (Promise::low, high, adj, before). They stop accesses after a promised
//    read from reading or writing what coherence would reject at the end.
//    Without them, loops after a promised read run on through stale values.

void opDone();
bool scRecheck;  // a seq_cst read got its write: check the seq_cst order again
bool mcaRecheck; // a read got a later write, or happens-before grew: check --model mca again

FutureSet *findSet(FutureSet *tab, uint64_t a, uint32_t n, bool create) {
  for (size_t i = mix(a, n) % kMaxFutureSets, k = 0; k < kMaxFutureSets; ++k, i = (i + 1) % kMaxFutureSets) {
    FutureSet &f = tab[i];
    if (f.addr == a && f.size == n) return &f;
    if (!f.addr) {
      if (!create) return nullptr;
      f.addr = a, f.size = n, f.n = 0;
      return &f;
    }
  }
  return nullptr;
}

// Mask of threads that wrote v, or 0.
uint32_t writers(FutureSet *tab, uint64_t a, uint32_t n, uint64_t v) {
  FutureSet *f = findSet(tab, a, n, false);
  for (uint32_t i = 0; f && i < f->n; ++i)
    if (f->vals[i] == v) return f->tids[i];
  return 0;
}

// Adds v, written by the threads in mask; false if nothing was new or v does not fit.
bool addValue(FutureSet *tab, uint64_t a, uint32_t n, uint64_t v, uint32_t mask) {
  FutureSet *f = findSet(tab, a, n, true);
  if (!f) { S->capped |= CapFuture; return false; }
  uint32_t i = std::find(f->vals, f->vals + f->n, v) - f->vals;
  if (i == f->n) {
    if (f->n == kMaxFutureVals) { S->capped |= CapFuture; return false; }
    f->vals[f->n] = v;
    f->tids[f->n++] = 0;
  }
  if ((f->tids[i] | mask) == f->tids[i]) return false;
  f->tids[i] |= mask;
  return true;
}

// Values written and ADBG_REACHABLE hits while promises are open count once
// they are kept.
struct Held { Loc *L; uint64_t v; int tid; };
std::vector<Held> heldVals;
std::vector<std::pair<const char *, const char *>> heldReach; // (name, src)

void markReach(const char *name, const char *src, bool hit) {
  for (int i = 0; i < S->nreach; ++i)
    if (S->reach[i].name == name) { S->reach[i].hit |= hit; return; }
  if (S->nreach < kMaxReach) S->reach[S->nreach++] = {name, src, hit};
}

// Thread tid wrote v to L.
void noteValue(Loc &L, uint64_t v, int tid) {
  if (!O.cxx || soloMask || L.racy || L.size > (int)kMaxPromised) return;
  if (!Promises.empty()) heldVals.push_back({&L, v, tid});
  else if (!(writers(S->futures, L.addr, L.size, v) >> tid & 1)) addValue(S->newFutures, L.addr, L.size, v, 1u << tid);
}

// Open promises on L whose first read happens before the current thread's next step.
std::vector<int> promisesBefore(const Loc &L) {
  std::vector<int> r;
  for (size_t i = 0; i < Promises.size(); ++i)
    if (Promises[i].L == &L && self->vc.c[Promises[i].rd[0].tid] >= Promises[i].rd[0].clk) r.push_back(i);
  return r;
}

// An access after the promises H may read w: each promised write can precede w.
bool readFits(const Loc &L, const std::vector<int> &H, int w) {
  for (int i : H) {
    const Promise &p = Promises[i];
    if (pos(L, w) <= pos(L, p.low) || (p.adj && pos(L, w) < pos(L, p.high))) return false;
  }
  return true;
}

// A write after the promises H may go at index q of L.mo: after each promised write.
bool writeFits(const Loc &L, const std::vector<int> &H, int q) {
  for (int i : H)
    if (q <= pos(L, Promises[i].adj ? Promises[i].high : Promises[i].low)) return false;
  return true;
}

// The current access, after the promises H, reads or makes w: each promised write precedes w.
void boundBy(const Loc &L, const std::vector<int> &H, int w) {
  for (int i : H)
    if (Promises[i].high < 0 || pos(L, w) < pos(L, Promises[i].high)) Promises[i].high = w;
}

// Promise reads count as stale reads: a thread reads at most O.staleRepeat
// stale or promised values of a location in a row (see candidates).
bool promiseBudget(const Loc &L) {
  return self->spin.mayReadStale(L.addr);
}

bool unpromisedLoad; // this execution loaded a location that takes no promises

// Values a new promise may give: offered ones that no candidate or joinable
// promise J has, written by a thread that may still write. An access after
// the open promises H starts one only if fewer than --stale-repeat.
Asked *findAsked(uint64_t a, uint32_t n) { // its slot, or a free one
  for (size_t i = mix(a, n) % kMaxFutureSets, k = 0; k < kMaxFutureSets; ++k, i = (i + 1) % kMaxFutureSets)
    if (Asked &x = S->asked[i]; !x.addr || (x.addr == a && x.size == n)) return &x;
  return nullptr;
}
void noteAsked(uint64_t a, uint32_t n, uint32_t tids) {
  if (Asked *x = findAsked(a, n)) *x = {a, n, x->tids | tids};
  else S->askedFull = true;
}
bool isAsked(uint64_t a, uint32_t n, uint32_t tids) {
  Asked *x = findAsked(a, n);
  return S->askedFull || !x || x->tids & tids;
}

std::vector<uint64_t> futureVals(const Loc &L, const std::vector<int> &H, const std::vector<int> &c,
                                 const std::vector<int> &J) {
  std::vector<uint64_t> r;
  if (O.cxx && (L.racy || L.size > (int)kMaxPromised)) unpromisedLoad = true;
  if (!O.cxx || readNoPromises || soloMask || L.racy || L.size > (int)kMaxPromised) return r;
  uint32_t may = 0; // threads not started yet all count: S->spawners may not know yet who starts them
  for (int u = 0; u < kMaxThreads; ++u) may |= (uint32_t)(u >= nthreads || mayWrite(u, self->id, self->vc.c[self->id])) << u;
  noteAsked(L.addr, L.size, may);
  if (!promiseBudget(L) || (int)H.size() >= O.staleRepeat) {
    if (findSet(S->futures, L.addr, L.size, false)) S->capped |= CapStale;
    return r;
  }
  FutureSet *f = findSet(S->futures, L.addr, L.size, false);
  for (uint32_t i = 0; f && i < f->n; ++i)
    for (int u = 0; u < kMaxThreads; ++u)
      if (f->tids[i] >> u & 1 && mayWrite(u, self->id, self->vc.c[self->id])) {
        if (promisable(f->vals[i], L.size) &&
            std::none_of(c.begin(), c.end(), [&](int w) { return W[w].val == f->vals[i]; }) &&
            std::none_of(J.begin(), J.end(), [&](int k) { return Promises[k].val == f->vals[i]; }))
          r.push_back(f->vals[i]);
        break;
      }
  return r;
}

// Promise b's write precedes promise a's, through `before` edges.
bool precedes(int b, const Promise &a) {
  for (auto [x, strict] : a.before) {
    if (x == b) return true;
    for (const Promise &q : Promises)
      if (q.id == x && precedes(b, q)) return true;
  }
  return false;
}

// The promises in H an access may read too: ones whose write can still
// follow what the access must see and every other promise in H. An RMW
// (rmw(k) for promise k) also needs it unread by RMWs.
template <class F>
std::vector<int> joinable(const Loc &L, const std::vector<int> &H, F rmw) {
  std::vector<int> J;
  if (readNoPromises) return J;
  for (int k : H) {
    const Promise &p = Promises[k];
    if ((rmw(k) && p.adj) || (p.high >= 0 && lowBound(L, *self) >= pos(L, p.high))) continue;
    if (std::any_of(H.begin(), H.end(), [&](int j) { return j != k && precedes(p.id, Promises[j]); })) continue;
    J.push_back(k);
  }
  if (!J.empty() && !promiseBudget(L)) { S->capped |= CapStale; J.clear(); }
  return J;
}

const CertEntry &certified(const Promise &p, int k);
const CertEntry &certified(const Promise &p, uint64_t hash, uint32_t nch, uint32_t nev, int rtid, uint32_t ks, uint64_t lin);

// Whether a is thread k, or spawned it (or an ancestor of it) after event ev.
bool descends(int k, int a, int ev) {
  while (k != a && k && T[k]->spawnEv > ev) k = S->events[T[k]->spawnEv].tid;
  return k == a;
}

// Whether write id on L is the last early store that n still needs.
bool meets(const Promise &p, Promise::Need &n, const Loc &L, int id) {
  int u = W[id].tid, ev = p.rd[0].ev;
  if (!descends(u, n.k, ev) && !descends(n.k, u, ev)) return false;
  bool done = false;
  for (auto &set : n.sets) {
    std::erase_if(set, [&](const EarlyStore &e) {
      return e.addr == L.addr && (int)e.size == L.size && e.val == W[id].val && pos(L, id) < pos(L, e.next);
    });
    done |= set.empty();
  }
  return done;
}

// Notes the result of certifying p for thread k, as of event ev.
void addCert(Promise &p, int k, const CertEntry &c, int ev) {
  if (c.res == 1) p.cannot |= 1u << k;
  if (c.res != 3) return;
  Promise::Need n{k, {}};
  for (uint32_t i = 0; i < c.nsets; ++i) n.sets.emplace_back(c.sets[i].s, c.sets[i].s + c.sets[i].n);
  for (auto &[a, L] : Locs)
    for (int w : L->mo)
      if (W[w].ev > ev && meets(p, n, *L, w)) return;
  p.needs.push_back(std::move(n));
}

// The threads that wrote p's value in some execution, by id. All threads if
// ids may differ between executions.
uint32_t wroteIt(const Promise &p) {
  uint32_t by = 0;
  for (uint32_t s : S->spawners) by |= s;
  return by & (by - 1) ? ~0u : writers(S->futures, p.L->addr, p.L->size, p.val);
}

// Certifies p for thread u.
void certifyFor(Promise &p, int u) {
  const Reader &r = p.rd[0];
  if (u != r.tid && wroteIt(p) >> u & 1 && mayWrite(u, r.tid, r.clk)) addCert(p, u, certified(p, u), r.ev);
  else p.cannot |= 1u << u;
}

// Certifies a new promise for every thread that could keep it. Threads
// spawned later are certified then. The state hash covers the results, so
// states that differ in them stay apart. If no thread can keep it, the
// execution is discarded now rather than at its end.
void certifyNew(Promise &p) {
  const Reader &r = p.rd[0];
  bool any = false, later = false;
  for (int u = 0; u < nthreads; ++u) {
    certifyFor(p, u);
    any |= !(p.cannot >> u & 1);
  }
  for (int u = nthreads; u < kMaxThreads; ++u) later |= wroteIt(p) >> u & 1 && mayWrite(u, r.tid, r.clk);
  if (later)
    for (int u = 0; u < nthreads; ++u) p.base += mix(T[u]->lin, u == r.tid ? r.nev : T[u]->nev);
  if (!any && !later) finish(StRedundant, nullptr, "a promised value cannot be certified");
}

bool mayKeep(const Promise &p, int k) {
  return !(p.cannot >> k & 1) && std::none_of(p.needs.begin(), p.needs.end(), [&](const Promise::Need &n) { return n.k == k; });
}

// The current thread made write id: it may be an early store that promises need.
void madeEarly(const Loc &L, int id) {
  for (Promise &p : Promises)
    std::erase_if(p.needs, [&](Promise::Need &n) { return meets(p, n, L, id); });
}

// The current access reads v from promise k, or from a new promise if k < 0.
// The access is event ev, just logged, after the promises H. Returns the
// promise's index.
int readPromise(Loc &L, const std::vector<int> &H, int k, uint64_t v, int order, int ev) {
  Thread &t = *self;
  int low = L.mo[lowBound(L, t)];
  Reader r{t.id, t.vc.c[t.id], ev, (int)Ops.size() - 1, t.opChoice, t.opNev, t.opHash};
  bool fresh = k < 0; // a new promise's write is newer than those of H; a joined one's may equal them
  if (fresh) {
    Promises.push_back({nextPromise++, &L, v, {r}, low});
    k = Promises.size() - 1;
  } else {
    Promises[k].rd.push_back(r);
    if (pos(L, low) > pos(L, Promises[k].low)) Promises[k].low = low;
  }
  for (int j : H)
    if (j != k) Promises[k].before.push_back({Promises[j].id, fresh});
  t.spin.readPromised(L.addr, v, S->events[ev].src);
  if (fresh) certifyNew(Promises[k]);
  return k;
}

void promisesKept() {
  for (auto &[L, v, tid] : heldVals) noteValue(*L, v, tid);
  heldVals.clear();
  for (auto &[name, src] : heldReach) markReach(name, src, true);
  heldReach.clear();
  if (deferred.empty()) return;
  auto it = std::find_if(deferred.begin(), deferred.end(), [](const Deferred &d) {
    S->raceSrc = d.raceSrc;
    return ignoreSpec(d.st, d.src) < 0;
  });
  const Deferred &d = it == deferred.end() ? deferred[0] : *it;
  S->failEvent = d.failEvent;
  S->raceTid = d.raceTid;
  S->raceSrc = d.raceSrc;
  snprintf(S->raceWhat, sizeof S->raceWhat, "%s", d.raceWhat.c_str());
  finish(d.st, d.src, "%s", d.msg.c_str());
}

// Whether thread u's next write may depend on p's first read through sb and
// rf. This includes rf from kept promises. It also includes an open promised
// read, whose write may depend on p. If there is no dependency, running u
// first gives the same execution without a promise.
bool mayDepend(int u, const Promise &p) {
  VC d = T[u]->dep;
  d.c[u] = S->nevents;
  std::vector<bool> used(Kept.size());
  for (bool grew = true; grew;) {
    grew = false;
    for (size_t i = 0; i < Kept.size(); ++i)
      if (!used[i] && d.c[Kept[i].tid] > (uint32_t)Kept[i].ev) { used[i] = grew = true; d.join(W[Kept[i].w].dep); }
  }
  for (const Promise &q : Promises)
    for (const Reader &r : q.rd)
      if (d.c[r.tid] > (uint32_t)r.ev && (&q != &p || &r != &p.rd[0])) return true;
  return d.c[p.rd[0].tid] > (uint32_t)p.rd[0].ev;
}

// Promise p was kept by write id: bounds the promises ordered with it.
void orderKept(Loc &L, const Promise &p, int id) {
  for (Promise &q : Promises) {
    if (q.L != &L) continue;
    for (size_t e = 0; e < q.before.size(); ++e) {
      auto [b, strict] = q.before[e];
      if (b != p.id) continue;
      if (pos(L, id) > pos(L, q.low)) q.low = id, q.lowEq = !strict;
      else if (q.low == id) q.lowEq &= !strict;
      q.before.erase(q.before.begin() + e--);
    }
    for (auto [b, strict] : p.before) {
      if (b != q.id) continue;
      if (q.adj) { // q's write stays right before its RMW
        if (pos(L, id) < pos(L, q.high)) finish(StRedundant, nullptr, "promises on one location cannot be ordered");
      } else if (q.high < 0 || pos(L, id) < pos(L, q.high)) q.high = id, q.highEq = !strict;
      else if (q.high == id) q.highEq &= !strict;
    }
    if (q.high >= 0 && (pos(L, q.low) > pos(L, q.high) || (q.low == q.high && !(q.lowEq && q.highEq))))
      finish(StRedundant, nullptr, "promises on one location cannot be ordered");
  }
}

// Whether w releases through its own thread after p's first read (w is a
// release, or follows a release fence). As in the promising semantics, such
// a write is never promised: hardware orders the thread's reads before it.
bool ownRelease(const WriteRec &w, const Promise &p) {
  if (w.relEv <= p.rd[0].ev || S->events[w.relEv].tid != w.tid) return false;
  if (unpromisedLoad) S->capped |= CapLateSync;
  return true;
}

// A write executed only now releases msg (from event relEv). Thread tid
// acquired it earlier, at event `at` (a read or acquire fence). This patches
// the clocks of what tid did since. That is exact only if tid passed nothing
// on since. Its plain accesses since must not race with what now happens
// before them, because they would have seen it. Coherence is checked once all
// promises are kept (see incoherent).
bool lateSync(int tid, int at, const VC &msg, int relEv, bool apply) {
  // A release after `at` would happen before what the thread ran since. The
  // runtime does not see all of that (a frame's end, say). The search reaches
  // the execution by running the release first instead. A release is never
  // promised, as in the promising semantics, so the cycle then needs a promise
  // at another read. Loads of racy locations, or of atomics over 16 bytes,
  // take no promises. With such loads the search is not complete.
  if (relEv > at) {
    if (unpromisedLoad) S->capped |= CapLateSync;
    return false;
  }
  Thread &t = *T[tid];
  for (uint32_t e = at + 1; e < S->nevents; ++e) {
    const Event &E = S->events[e];
    if (E.tid != tid) continue;
    bool rel = (E.kind == EvStore || E.kind == EvRmw || E.kind == EvFence) && isRel(E.order);
    if (rel || E.kind == EvUnlock || E.kind == EvSpawn || E.kind == EvNotify || E.kind == EvWait || (E.kind == EvEnd && t.joined))
      return false;
  }
  for (const Deferred &d : deferred)
    if (d.st == StRace && d.raceTid == tid && d.raceEv > at && msg.c[d.tid] >= d.clk) return false;
  // An acq_rel fence or RMW at `at` also releases msg, through the writes
  // that carry its release: none may have been read by another thread yet.
  for (const WriteRec &x : W)
    if (x.tid == tid && x.relEv == at)
      for (uint32_t e = x.ev + 1; e < S->nevents; ++e)
        if (S->events[e].rf == x.ev && S->events[e].tid != tid) return false;
  if (!apply) return true;
  for (WriteRec &x : W)
    if (x.tid == tid && x.relEv == at) x.msg.join(msg);
  if (t.fenceRelEv == at) t.fenceRel.join(msg);
  t.vc.join(msg);
  size_t first = std::lower_bound(Ops.begin(), Ops.end(), at, [](const AOp &o, int ev) { return o.ev < ev; }) - Ops.begin();
  for (size_t i = first; i < Ops.size(); ++i)
    if (Ops[i].tid == tid) {
      if (Ops[i].ev != at) Ops[i].pre.join(msg);
      Ops[i].post.join(msg);
    }
  // Races of the thread's later accesses with what now happens before them are gone.
  std::erase_if(deferred, [&](const Deferred &d) {
    return d.st == StRace && d.tid == tid && d.failEvent > at && msg.c[d.raceTid] >= d.raceClk;
  });
  S->events[at].sync = relEv;
  scRecheck = mcaRecheck = true;
  return true;
}

// No out-of-thin-air values, as in the promising semantics. The thread that
// writes p's value must have been able to promise it at p's first read. So it
// must write the value when it runs alone from there, with the threads it
// spawns. If it was spawned after that read, its ancestor that existed runs
// until it spawns it. The parent finds out by replaying to the read (see
// certify), and caches the answer.
//
// The promising semantics asks for this in every memory that other threads
// could leave behind. They may have taken every place before an existing
// store. So the thread makes its stores after all existing ones. It may make
// one earlier only if it could promise that store too (see EarlyStore).
const CertEntry &certified(const Promise &p, int k) {
  static const CertEntry fails{0, 1, 0, {}};
  const Reader &r = p.rd[0];
  uint64_t lin = T[k]->lin;
  while (k && T[k]->spawnEv > r.ev) k = S->events[T[k]->spawnEv].tid;
  return k == r.tid ? fails : certified(p, r.h, r.nch, r.nev, r.tid, 1u << k, lin);
}

const CertEntry &certified(const Promise &p, uint64_t hash, uint32_t nch, uint32_t nev, int rtid, uint32_t ks, uint64_t lin) {
  uint64_t key = mix(mix(mix(hash, lin), rtid | (uint64_t)nev << 8 | (uint64_t)ks << 40), mix(mix(p.L->addr, p.L->size), p.val)) | 1;
  for (uint32_t i = key % kMaxCerts, n = 0; n < kMaxCerts && S->certs[i].key; ++n, i = (i + 1) % kMaxCerts)
    if (S->certs[i].key == key) return S->certs[i];
  uint64_t like = mix(mix(p.L->addr, p.val), lin);
  for (uint32_t i = 0; i < S->nevents; ++i)
    if (const Event &e = S->events[i]; ks >> e.tid & 1) like = mix(like, mix(e.addr, mix(e.value, e.old)));
  for (auto &[a, L] : Locs) {
    uint64_t h = a;
    for (int w : L->mo) h = mix(h, W[w].val);
    like += mix(h);
  }
  S->certReq = {key, like, nch, nev, rtid, ks, lin, p.L->addr, p.val, (uint32_t)p.L->size};
  finish(StCert, nullptr, "a promise needs certification");
}

// Certifying: only the writing thread and the threads it spawns run on,
// without promises.
void runSolo() {
  Promises.clear();
  heldVals.clear();
  heldReach.clear();
  deferred.clear();
  soloMask = S->certReq.mask;
  soloWrites = W.size();
}

// At the promise's first read, the reading thread stops.
[[noreturn]] void startSolo() {
  runSolo();
  self->st = Blocked;
  self->wait = WParked;
  for (;;) pickNext(false);
}

// The promising semantics certifies a thread's promises again after each of
// its steps, before other threads run. Called before the current thread's next
// step. A step without a choice that reads nothing new cannot matter: the
// earlier certification ran through it.
void recertify() {
  Thread &t = *self;
  const CertReq &q = S->certReq;
  if (S->certifying && q.mask >> t.id & 1 && t.id == q.rtid && t.nev == q.nev && S->nchoices == q.n0) return runSolo();
  for (Promise &p : Promises) {
    int ev = p.rd[0].ev;
    if (p.cannot >> t.id & 1 || !mayWrite(t.id, p.rd[0].tid, p.rd[0].clk)) continue;
    bool check = t.branched;
    auto news = [&](int from) { return from >= ev && S->events[from].tid != t.id; };
    for (uint32_t e = std::max<uint32_t>(t.certEv, ev); e < S->nevents && !check; ++e)
      check = S->events[e].tid == t.id && (news(S->events[e].rf) || news(S->events[e].sync));
    if (!check) continue;
    uint32_t ks = 0;
    for (int u = 0; u < nthreads; ++u)
      if (descends(u, t.id, ev)) ks |= 1u << u;
    addCert(p, t.id, certified(p, choiceHash, S->nchoices, t.nev, t.id, ks, t.lin), S->nevents);
  }
  t.branched = false;
  t.certEv = S->nevents;
}

// Write id provides the value of the open promises on L it fits; keeping
// each is a choice, as a later write may provide it instead.
void fulfill(Loc &L, int id) {
  const WriteRec &w = W[id];
  int q = pos(L, id);
  // Used if w releases. acq: the readers of p that acquire it now, as (thread,
  // event of the read or of a later acquire fence). rlx: the relaxed readers,
  // which get it at a later fence. An RMW that reads p passes it on to its own
  // readers, and so on along the release sequence.
  std::vector<std::pair<int, int>> acq, rlx;
  std::vector<int> chain;
  auto readers = [&](const Promise &p) {
    acq.clear(), rlx.clear(), chain.clear();
    auto reader = [&](int tid, int ev) {
      for (uint32_t e = ev; e < S->nevents; ++e) {
        const Event &E = S->events[e];
        if (E.tid == tid && isAcq(E.order) && (e == (uint32_t)ev || E.kind == EvFence)) { acq.push_back({tid, (int)e}); return; }
      }
      rlx.push_back({tid, ev});
    };
    for (const Reader &r : p.rd) reader(r.tid, r.ev);
    if (p.adj) chain.push_back(p.high);
    for (size_t k = 0; k < chain.size(); ++k)
      for (const AOp &o : Ops)
        if (o.L == &L && o.rw == chain[k]) {
          reader(o.tid, o.ev);
          if (o.ww >= 0) chain.push_back(o.ww);
        }
    std::sort(acq.begin(), acq.end()); // the first event per thread covers the rest
    acq.erase(std::unique(acq.begin(), acq.end(), [](auto &a, auto &b) { return a.first == b.first; }), acq.end());
  };
  auto syncs = [&](bool apply) {
    for (auto [tid, ev] : acq)
      if (!lateSync(tid, ev, w.msg, w.relEv, apply)) return false;
    return true;
  };
  for (Promise &p : Promises) p.tried = false;
  for (size_t i = 0; i < Promises.size();) {
    Promise &p = Promises[i];
    if (p.tried) { ++i; continue; }
    p.tried = true;
    bool fits = p.L == &L && p.val == w.val && (q > pos(L, p.low) || (p.lowEq && id == p.low)) &&
                (p.high < 0 || (p.adj ? q + 1 == pos(L, p.high) : q < pos(L, p.high) || (p.highEq && id == p.high))) &&
                mayDepend(w.tid, p) && !ownRelease(w, p);
    if (fits && w.relEv >= 0) {
      readers(p);
      fits = syncs(false);
    }
    if (!fits || !mayKeep(p, w.tid) || choose(2, ChMo)) { ++i; continue; }
    if (p.adj) W[id].rmwTaken = true;
    if (w.relEv >= 0) {
      syncs(true);
      for (int c : chain) {
        W[c].msg.join(w.msg);
        if (W[c].relEv < 0) W[c].relEv = w.relEv;
      }
      for (auto [tid, ev] : rlx) { // for a later acquire fence
        T[tid]->pendAcq.join(w.msg);
        T[tid]->pendRelEv = w.relEv;
      }
    }
    for (const Reader &r : p.rd) {
      T[r.tid]->inEv = S->nevents; // the value arrives now
      S->events[r.ev].rf = w.ev;
      Ops[r.op].rw = id;
      Kept.push_back({r.tid, r.ev, id});
      if (r.tid != w.tid) checkAnalysis(w.tid, w.ev, S->events[r.ev].src, "a promised read reads a later write of it");
      scRecheck |= Ops[r.op].sc;
      mcaRecheck = true;
      L.reads.push_back({r.tid, r.clk, id});
    }
    Promise kept = std::move(p);
    Promises.erase(Promises.begin() + i);
    orderKept(L, kept, id);
    i = 0; // promises tried before may now fit
    allKept = Promises.empty();
    refold = true;
  }
  for (Promise &p : Promises) p.lowEq = p.highEq = false;
}

// Adds a write to L's modification order; returns the write id.
// atEnd: place it last in modification order. rp: the promise an RMW reads.
int insertWrite(Loc &L, uint64_t v, int order, int ev, int rmwOf, bool atEnd = false, int rp = -1) {
  Thread &t = *self;
  const CertReq &q = S->certReq;
  if (soloMask && t.lin == q.lin && L.addr == q.addr && L.size == (int)q.size && mask(v, L.size) == q.val) {
    S->certOk = true;
    finish(StOk, nullptr, "certified");
  }
  auto H = promisesBefore(L);
  WriteRec w;
  w.tid = t.id;
  w.clk = t.vc.c[t.id];
  w.val = mask(v, L.size);
  w.ev = ev;
  w.dep = t.dep;
  w.dep.c[t.id] = ev + 1;
  if (isRel(order)) { w.msg = t.vc; w.relEv = ev; }
  else { w.msg = t.fenceRel; w.relEv = t.fenceRelEv; }
  if (rmwOf >= 0) {
    // Release sequence: an RMW passes on what the write it read released.
    w.msg.join(W[rmwOf].msg);
    if (w.relEv < 0) w.relEv = W[rmwOf].relEv;
    W[rmwOf].rmwTaken = true;
  }
  uint64_t prevNewest = W[L.mo.back()].val;
  // Writes that change the newest value end a spin, unless they restore the
  // writer's earlier state. Plain writes count only through a later atomic
  // write or unlock, which others must see first.
  bool restored = w.val != prevNewest && t.spin.wrote(L.addr, w.val, prevNewest);
  W.push_back(w);
  int id = W.size() - 1;
  int n = L.mo.size(), p = rmwOf >= 0 ? pos(L, rmwOf) + 1 : n;
  if (rmwOf < 0 && !atEnd) {
    std::vector<int> ps;
    int lo = lowBound(L, t), hi = rp >= 0 && Promises[rp].high >= 0 ? pos(L, Promises[rp].high) : n;
    for (int q = hi; q > lo; --q)
      if ((q == n || !W[L.mo[q - 1]].rmwTaken) && writeFits(L, H, q)) ps.push_back(q);
    if (ps.empty()) finish(StRedundant, nullptr, "no place in modification order fits the promises");
    auto next = [&](int q) { return std::find_if(L.mo.begin() + q, L.mo.end(), [](int w) { return w < soloWrites; }); };
    if (soloMask && !S->certEarly && std::erase_if(ps, [&](int q) { return next(q) != L.mo.end(); })) S->earlySkipped = true;
    p = ps[choose(ps.size(), ChMo)];
    if (soloMask && next(p) != L.mo.end()) {
      EarlySet &e = S->early;
      if (e.n < kMaxEarly) e.s[e.n] = {L.addr, W[id].val, (uint32_t)L.size, (uint32_t)*next(p)};
      ++e.n;
    }
  }
  L.mo.insert(L.mo.begin() + p, id);
  Ops.back().ww = id;
  boundBy(L, H, id);
  madeEarly(L, id);
  if (rp >= 0) Promises[rp].adj = true;
  // A promise needs a writer that may depend on its read, and not a release (ownRelease).
  if (t.inEv >= 0 && !isRel(order)) noteValue(L, W[id].val, t.id);
  markSpread();
  if (!Promises.empty()) fulfill(L, id);
  if (p == n) {
    fromVal((void *)L.addr, W[id].val, L.size);
    if (W[id].val != prevNewest) progress(restored ? &t : nullptr, L.addr);
  }
  if (isRel(order)) t.vc.c[t.id]++;
  return id;
}

// ---------------------------------------------------------------- seq_cst
//
// C++20 [atomics.order] requires a single total order S over seq_cst
// operations and fences. S must be consistent with
//  * "strongly happens before" between seq_cst operations, and
//  * coherence order between operations A and B on one object. A seq_cst fence
//    X that happens before A can stand in for A. A seq_cst fence Y that B
//    happens before can stand in for B.
// Such an S exists iff these constraints are acyclic. The graph below has a
// node per operation, and only seq_cst ones get real edges. Helper nodes keep
// it linear in size:
//  * Src(A) -> V(k) -> V(k+1) -> ... -> Dst(B): within an object, coherence is
//    a strict weak order by mo position. The V nodes chain its levels.
//  * A seq_cst fence X with X hb A feeds Src(A). Dst(B) feeds a fence Y with B
//    hb Y. Only the nearest fence per thread is linked; sb covers the rest.

// a happens before b
bool hbOp(const AOp &a, const AOp &b) {
  return a.tid == b.tid ? a.ev < b.ev : b.post.c[a.tid] >= a.pre.c[a.tid];
}

bool cyclic(const std::vector<std::vector<int>> &adj);

bool scCyclic() {
  int n = Ops.size();
  std::vector<std::vector<int>> adj(3 * n);
  auto src = [&](int i) { return n + i; };
  auto dst = [&](int i) { return 2 * n + i; };
  std::vector<int> sc[kMaxThreads], fences[kMaxThreads];
  for (int i = 0; i < n; ++i)
    if (Ops[i].sc) (Ops[i].fence ? fences : sc)[Ops[i].tid].push_back(i);
  for (int t = 0; t < nthreads; ++t) { // fences take part in sb and shb too
    sc[t].insert(sc[t].end(), fences[t].begin(), fences[t].end());
    std::sort(sc[t].begin(), sc[t].end());
  }
  // Strongly happens before: A sb D, or A sb B hb C sb D. The latest A of
  // each other thread suffices.
  for (int t = 0; t < nthreads; ++t)
    for (size_t k = 0; k < sc[t].size(); ++k) {
      const AOp &d = Ops[sc[t][k]];
      if (k) adj[sc[t][k - 1]].push_back(sc[t][k]);
      for (int u = 0; u < nthreads; ++u) {
        if (u == t) continue;
        auto it = std::partition_point(sc[u].begin(), sc[u].end(), [&](int a) { return Ops[a].post.c[u] <= d.pre.c[u]; });
        if (it != sc[u].begin()) adj[*(it - 1)].push_back(sc[t][k]);
      }
    }
  // Coherence order: a write (or RMW) at mo position p has key 2p, and a read
  // of it has key 2p+1. A is coherence-ordered before B iff key(A) < key(B).
  for (Loc *L : AllLocs) {
    std::vector<int> ops; // without loads of open promises
    for (int i : L->ops)
      if (Ops[i].rw >= 0 || Ops[i].ww >= 0) ops.push_back(i);
    if (ops.empty()) continue;
    std::unordered_map<int, int> mpos;
    for (size_t i = 0; i < L->mo.size(); ++i) mpos[L->mo[i]] = i;
    std::vector<int> key, levels;
    for (int i : ops) {
      const AOp &o = Ops[i];
      key.push_back(o.ww >= 0 ? 2 * mpos[o.ww] : 2 * mpos[o.rw] + 1);
      levels.push_back(key.back());
    }
    std::sort(levels.begin(), levels.end());
    levels.erase(std::unique(levels.begin(), levels.end()), levels.end());
    int v0 = adj.size();
    adj.resize(v0 + levels.size());
    for (size_t g = 0; g + 1 < levels.size(); ++g) adj[v0 + g].push_back(v0 + g + 1);
    for (size_t k = 0; k < ops.size(); ++k) {
      size_t g = std::lower_bound(levels.begin(), levels.end(), key[k]) - levels.begin();
      adj[v0 + g].push_back(dst(ops[k]));
      if (g + 1 < levels.size()) adj[src(ops[k])].push_back(v0 + g + 1);
    }
  }
  for (int i = 0; i < n; ++i) {
    const AOp &o = Ops[i];
    if (o.fence) continue;
    if (o.sc) { adj[i].push_back(src(i)); adj[dst(i)].push_back(i); }
    for (int u = 0; u < nthreads; ++u) {
      auto &f = fences[u];
      auto x = std::partition_point(f.begin(), f.end(), [&](int j) { return hbOp(Ops[j], o); });
      if (x != f.begin()) adj[*(x - 1)].push_back(src(i));
      auto y = std::partition_point(f.begin(), f.end(), [&](int j) { return !hbOp(o, Ops[j]); });
      if (y != f.end()) adj[dst(i)].push_back(*y);
    }
  }
  return cyclic(adj);
}

bool cyclic(const std::vector<std::vector<int>> &adj) {
  std::vector<uint8_t> color(adj.size());
  std::vector<std::pair<int, size_t>> stack;
  for (size_t r = 0; r < adj.size(); ++r) {
    if (color[r]) continue;
    stack.push_back({r, 0});
    color[r] = 1;
    while (!stack.empty()) {
      auto &[v, k] = stack.back();
      if (k == adj[v].size()) { color[v] = 2; stack.pop_back(); continue; }
      int w = adj[v][k++];
      if (color[w] == 1) return true;
      if (!color[w]) { color[w] = 1; stack.push_back({w, 0}); }
    }
  }
  return false;
}

// ---------------------------------------------------------------- --model mca
//
// The compiler may reorder operations as far as their memory orders allow.
// Multi-copy-atomic hardware (x86, AArch64, RISC-V) then makes each write
// visible to all other threads at once. Such hardware may also reorder within
// a thread, but the compiler may make those reorderings too. So an execution
// is possible iff one order of all operations fits
//  * what the compiler must keep in program order (below);
//  * happens-before between threads;
//  * reads-from between threads (a thread may read its own write early);
//  * modification order;
//  * from-reads: a read comes before the writes after the one it read.
// The compiler must keep these in program order:
//  * an acquire load or RMW, then anything;
//  * anything, then a release store or RMW;
//  * a read, an acquire fence, then anything;
//  * anything, a release fence, then a write;
//  * anything, a seq_cst fence, then anything;
//  * two seq_cst operations;
//  * two operations on one location.
// Some RMWs run as a load-exclusive/store-exclusive pair: LDAXR/STLXR on
// AArch64 without LSE atomics, and LR/SC for compare-exchange on RISC-V. The
// read and the write of a pair are placed separately. Acquire orders what
// follows the read, and release what precedes the write. Nothing orders later
// operations after the write. Single-instruction RMWs (x86 locked
// instructions, RISC-V AMOs) are one point.
bool mcaCyclic() {
  int n = Ops.size();
  std::vector<std::vector<int>> adj(n);
  auto node = [&] { adj.emplace_back(); return (int)adj.size() - 1; };
  // Chains carry order forward linearly: feed adds a source, take a target.
  auto feed = [&](int &chain, int src) {
    int c = node();
    if (chain >= 0) adj[chain].push_back(c);
    adj[src].push_back(c);
    chain = c;
  };
  auto take = [&](int chain, int dst) { if (chain >= 0) adj[chain].push_back(dst); };
  std::vector<int> byThread[kMaxThreads], wn(n); // wn: the node of an operation's write
  for (int i = 0; i < n; ++i) {
    byThread[Ops[i].tid].push_back(i);
    bool pair = S->events[Ops[i].ev].pair;
    wn[i] = pair ? node() : i;
    if (pair) adj[i].push_back(wn[i]);
  }
  for (int t = 0; t < nthreads; ++t) {
    int afterAcq = -1, reads = -1, beforeRel = -1, afterRelFence = -1, sc = -1;
    std::unordered_map<Loc *, int> last;
    for (int i : byThread[t]) {
      const AOp &o = Ops[i];
      bool acq = isAcq(o.order), rel = isRel(o.order);
      if (o.sc) {
        if (sc >= 0) adj[sc].push_back(i);
        sc = wn[i];
      }
      if (o.fence) {
        if (o.sc) { take(beforeRel, i); feed(afterAcq, i); continue; }
        if (acq) { take(reads, i); feed(afterAcq, i); }
        if (rel) {
          int f = acq ? node() : i;
          take(beforeRel, f);
          feed(afterRelFence, f);
        }
        continue;
      }
      bool r = o.kind != EvStore, w = o.kind == EvStore || o.kind == EvRmw;
      take(afterAcq, i);
      if (w && rel) take(beforeRel, wn[i]);
      if (w) take(afterRelFence, wn[i]);
      if (r && acq) feed(afterAcq, i);
      if (r) feed(reads, i);
      feed(beforeRel, wn[i]);
      auto [it, fresh] = last.emplace(o.L, wn[i]);
      if (!fresh) { adj[it->second].push_back(i); it->second = wn[i]; }
    }
  }
  // Happens-before from thread u goes through a chain of nodes H(u, k).
  // Operations of u with clock k feed H(u, k), which reaches H(u, k+1) and so
  // on. An operation of another thread that knows clock k of u takes from H(u,
  // k).
  for (int u = 0; u < nthreads; ++u) {
    std::map<uint32_t, int> h;
    for (int i : byThread[u])
      if (!Ops[i].fence) h.emplace(Ops[i].pre.c[u], -1);
    int prev = -1;
    for (auto &[k, x] : h) {
      x = node();
      if (prev >= 0) adj[prev].push_back(x);
      prev = x;
    }
    for (int i : byThread[u])
      if (!Ops[i].fence) adj[wn[i]].push_back(h[Ops[i].pre.c[u]]);
    if (h.empty()) continue;
    for (int i = 0; i < n; ++i) {
      if (Ops[i].tid == u || Ops[i].fence) continue;
      auto it = h.upper_bound(Ops[i].post.c[u]);
      if (it != h.begin()) adj[std::prev(it)->second].push_back(i);
    }
  }
  // Reads-from between threads, modification order and from-reads.
  std::vector<int> opOf(W.size(), -1), frTo(W.size(), -1);
  for (int i = 0; i < n; ++i)
    if (Ops[i].ww >= 0) opOf[Ops[i].ww] = i;
  for (Loc *L : AllLocs) {
    int next = -1; // first operation writing after mo position p
    for (int p = L->mo.size() - 1; p >= 0; --p) {
      int w = L->mo[p];
      frTo[w] = next;
      if (opOf[w] >= 0) {
        if (next >= 0) adj[wn[opOf[w]]].push_back(wn[next]);
        next = opOf[w];
      }
    }
  }
  for (int i = 0; i < n; ++i) {
    const AOp &o = Ops[i];
    if (o.rw < 0) continue; // a promise not kept yet
    int w = opOf[o.rw], f = frTo[o.ww >= 0 ? o.ww : o.rw];
    if (w >= 0 && Ops[w].tid != o.tid) adj[wn[w]].push_back(i);
    if (f >= 0) adj[i].push_back(wn[f]);
  }
  return cyclic(adj);
}

// C++20 [intro.races] coherence (write-write, write-read, read-write and
// read-read) and RMW atomicity over the atomic operations so far. Keys are as
// in scCyclic: 2p for a write at mo position p, and 2p+1 for a read of it. If
// operation A happens before B, A's last key must be at most B's first key.
// Reads of one write share a key.
bool incoherent() {
  for (Loc *L : AllLocs) {
    std::unordered_map<int, int> mpos;
    for (size_t i = 0; i < L->mo.size(); ++i) mpos[L->mo[i]] = i;
    std::vector<int> ops[kMaxThreads], last[kMaxThreads]; // per thread: ops, prefix max of last keys
    for (int i : L->ops) {
      const AOp &o = Ops[i];
      if (o.rw < 0 && o.ww < 0) continue;
      if (o.rw >= 0 && o.ww >= 0 && mpos[o.ww] != mpos[o.rw] + 1) return true;
      int k = o.ww >= 0 ? 2 * mpos[o.ww] : 2 * mpos[o.rw] + 1;
      ops[o.tid].push_back(i);
      last[o.tid].push_back(last[o.tid].empty() ? k : std::max(k, last[o.tid].back()));
    }
    for (int t = 0; t < nthreads; ++t)
      for (int b : ops[t]) {
        const AOp &o = Ops[b];
        int first = o.rw >= 0 ? 2 * mpos[o.rw] + 1 : 2 * mpos[o.ww];
        for (int u = 0; u < nthreads; ++u) {
          auto it = std::partition_point(ops[u].begin(), ops[u].end(), [&](int a) { return a != b && hbOp(Ops[a], o); });
          if (it != ops[u].begin() && last[u][it - ops[u].begin() - 1] > first) return true;
        }
      }
  }
  return false;
}

// Ends the current operation; discards the execution if no seq_cst order
// fits. Once the open promises are kept, checks the whole execution and
// reports what was held back.
void opDone() {
  S->promisesOpen = !Promises.empty();
  AOp &o = Ops.back();
  o.post = self->vc;
  anySc |= o.sc;
  anyScFence |= o.sc && o.fence;
  if (anySc && (o.sc || anyScFence || scRecheck || allKept) && scCyclic())
    finish(StRedundant, nullptr, "no seq_cst total order is consistent with this execution");
  scRecheck = false;
  if (O.mca) {
    // Only a read of an older write or a write placed before a newer one
    // can close a cycle; the other edges follow execution order.
    bool back = o.L && (o.ww >= 0 ? o.L->mo.back() != o.ww : o.rw >= 0 && o.L->mo.back() != o.rw);
    if ((back || mcaRecheck || allKept) && mcaCyclic())
      finish(StRedundant, nullptr, "no single order of writes, as multi-copy-atomic hardware has, fits this execution");
    mcaRecheck = false;
  }
  if (allKept) {
    allKept = false;
    if (incoherent()) finish(StRedundant, nullptr, "the promised writes break coherence");
    promisesKept();
  }
}

// Plain writes to bytes of a modelled location become non-atomic writes in its history.
void plainWriteLocs(uintptr_t a, uint64_t n, int ev) {
  if (Locs.empty()) return;
  auto it = Locs.lower_bound(overlapFrom(a));
  for (; it != Locs.end() && it->first < a + n; ++it) {
    Loc &L = *it->second;
    if (L.addr + L.size <= a) continue;
    WriteRec w;
    w.tid = self->id;
    w.clk = self->vc.c[self->id];
    w.val = toVal((void *)L.addr, L.size); // real memory already holds the new bytes
    w.ev = ev;
    W.push_back(w);
    L.mo.push_back(W.size() - 1);
    progress();
  }
}

void eraseLocs(uintptr_t a, uint64_t n) {
  auto it = Locs.lower_bound(a);
  while (it != Locs.end() && it->first < a + n) it = Locs.erase(it);
}

void eraseRange(uintptr_t a, uint64_t n) {
  if (n > Sh.size()) {
    for (auto it = Sh.begin(); it != Sh.end();) it = it->first - a < n ? Sh.erase(it) : std::next(it);
  } else {
    for (uintptr_t b = a; b < a + n; ++b) Sh.erase(b);
  }
  eraseLocs(a, n);
}

// A load that overlaps atomic locations of other sizes reads the newest value
// of each. For example, std::shared_ptr reads both counts at once. All bytes
// are then from one instant. Bytes in no atomic location come from memory.
// False if there is no such overlap.
bool mixedLoad(uintptr_t a, uint64_t n, int order, void *out, const char *src) {
  auto it = Locs.find(a);
  if (n > 8 || (it != Locs.end() && it->second->size == (int)n && !it->second->racy)) return false;
  dropUnwritten(a, n);
  Loc *o = findOverlap(a, n);
  if (!o || o->racy) return false;
  access(a, n, false, true, src);
  self->spin.now.stack = stackHash();
  for (it = Locs.lower_bound(overlapFrom(a)); it != Locs.end() && it->first < a + n; ++it) {
    Loc &L = *it->second;
    if (L.addr + L.size <= a || L.racy) continue;
    int w = L.mo.back();
    int ev = logEv(EvLoad, order, &L, L.addr, L.size, W[w].val, src);
    applyRead(L, w, order, ev, src);
    opDone();
  }
  memcpy(out, (void *)a, n); // memory holds the newest values
  return true;
}

// ---------------------------------------------------------------- racy scopes

void racyRead(uintptr_t a, uint64_t n, uint8_t *out, const char *src) {
  for (uintptr_t b = a; b < a + n;) {
    sched(false);
    Loc &L = racyUnit(b, src);
    access(b, std::min<uint64_t>(L.addr + L.size, a + n) - b, false, true, src);
    auto c = candidates(L, src, [](int) { return true; });
    int w = c[choose(c.size(), ChRead)];
    int ev = logEv(EvLoad, Relaxed, &L, L.addr, L.size, W[w].val, src);
    S->events[ev].racy = 1;
    applyRead(L, w, Relaxed, ev, src);
    opDone();
    uint64_t v = W[w].val;
    for (; b < a + n && b < L.addr + L.size; ++b) out[b - a] = (uint8_t)(v >> (8 * (b - L.addr)));
  }
}

// Writes bytes [b, e) of racy unit L; returns the write. `last`: the write
// goes last in modification order.
int racyStore(Loc &L, uintptr_t b, uintptr_t e, const uint8_t *in, const char *src, bool last) {
  access(b, e - b, true, true, src);
  // The other bytes of a partly written unit keep their newest values,
  // so the write goes last in modification order.
  last |= b != L.addr || e != L.addr + L.size;
  uint64_t v = W[L.mo.back()].val;
  for (uintptr_t x = b; x < e; ++x) {
    int sh = 8 * (x - L.addr);
    v = (v & ~(0xffull << sh)) | ((uint64_t)in[x - b] << sh);
  }
  int ev = logEv(EvStore, Relaxed, &L, L.addr, L.size, v, src);
  S->events[ev].racy = 1;
  return insertWrite(L, v, Relaxed, ev, -1, last);
}

// `string`: a memcpy or memset, which may run as a fast-string instruction
// (strRepeat).
void racyWrite(uintptr_t a, uint64_t n, const uint8_t *in, const char *src, bool string = false) {
  string &= !O.ntPlain;
  Thread &t = *self;
  for (uintptr_t b = a; b < a + n;) {
    t.strOpen = string && b != a; // the first point ends an earlier operation's window
    sched(false);
    Loc &L = racyUnit(b, src);
    uintptr_t e = std::min<uint64_t>(L.addr + L.size, a + n);
    int w = racyStore(L, b, e, in + (b - a), src, false);
    if (string) {
      Thread::StrUnit u{&L, b, e, {}, src, w};
      memcpy(u.bytes, in + (b - a), e - b);
      t.str.push_back(u);
    }
    b = e;
    opDone();
  }
  t.strOpen = false;
}

// A fast-string instruction (REP MOVS, REP STOS) may store a byte again after
// another processor's store to it, until the instruction ends (Rattle's x86
// hardware notes, entry 6). So a unit may be stored again if another thread
// wrote it after this thread's write. That can happen at each scheduling point
// during a string operation, and at the thread's first one after it.
void strRepeat() {
  Thread &t = *self;
  for (auto &u : t.str) {
    Loc &L = *u.L;
    bool later = false;
    for (int i = (int)L.mo.size() - 1; i >= 0 && L.mo[i] != u.w; --i) later |= W[L.mo[i]].tid != t.id;
    if (!later || !choose(2, ChStr)) continue;
    opStart();
    u.w = racyStore(L, u.b, u.e, u.bytes, u.src, true);
    opDone();
  }
  if (!t.strOpen) t.str.clear();
}

bool active() { return g_active && self; }

// For instrumented code. A thread that pthread_create here did not start would
// run unchecked, so it is an error.
bool checked() {
  if (!g_active || self) return g_active;
  S->status = StError;
  snprintf(S->msg, sizeof S->msg, "instrumented code runs in a thread that adbg did not start");
  signalDone();
  _exit(1);
}

// ---------------------------------------------------------------- non-temporal stores

void plainWrite(uintptr_t a, uint64_t n, const void *in, const char *src);

// x86 orders non-temporal stores (MOVNT*) only by SFENCE, MFENCE and locked
// instructions. It keeps their order only against accesses to the same bytes
// (SDM 3A §11.2.2, APM 2 Table 7-4). So a thread's non-temporal store may be
// performed at any later point, up to the first of these:
//  * the thread's next fence, RMW, seq_cst store or synchronisation call;
//  * its next access to those bytes;
//  * its end.
// The non-x86 hardware models order them as plain stores (O.ntPlain).
void ntPerform(size_t i) {
  Thread &t = *self;
  auto hits = [](const Thread::NtStore &x, uintptr_t a, uint64_t n) { return x.a < a + n && a < x.a + x.bytes.size(); };
  for (size_t j = 0; j < i; ++j)
    if (hits(t.nt[j], t.nt[i].a, t.nt[i].bytes.size())) { // first the older ones to the same bytes, all before i
      size_t n = t.nt.size();
      ntPerform(j);
      return ntPerform(i - (n - t.nt.size()));
    }
  Thread::NtStore x = std::move(t.nt[i]);
  t.nt.erase(t.nt.begin() + i);
  int racy = t.racy;
  t.racy = x.racy;
  if (x.racy) racyWrite(x.a, x.bytes.size(), x.bytes.data(), x.src);
  else plainWrite(x.a, x.bytes.size(), x.bytes.data(), x.src);
  t.racy = racy;
}

void ntDrain() {
  while (!self->nt.empty()) ntPerform(choose(self->nt.size(), ChNt));
}

// Called before the thread accesses [a, a+n); n = 0 means no bytes. Its stores
// to those bytes land, and any others may.
void ntBefore(uintptr_t a, uint64_t n, uintptr_t a2 = 0, uint64_t n2 = 0) {
  Thread &t = *self;
  for (size_t i = 0; i < t.nt.size();) {
    const auto &x = t.nt[i];
    uintptr_t e = x.a + x.bytes.size();
    if ((x.a < a + n && a < e) || (x.a < a2 + n2 && a2 < e)) ntPerform(i), i = 0; // may perform older ones too
    else ++i;
  }
  for (uint32_t k; !t.nt.empty() && (k = choose(t.nt.size() + 1, ChNt));) ntPerform(k - 1);
}

void plainRead(uintptr_t a, uint64_t n, void *out, const char *src) {
  hbPre(src);
  bool shared = access(a, n, false, false, src);
  memmove(out, (void *)a, n);
  if (shared || role(src) || !O.graphs.empty()) { // --graphs: every access, for an external race check
    uint64_t v = 0;
    memcpy(&v, out, std::min<uint64_t>(n, 8));
    logEv(EvRead, Relaxed, nullptr, a, n, v, src);
  }
  hbPost(src);
}

void plainWrite(uintptr_t a, uint64_t n, const void *in, const char *src) {
  hbPre(src);
  bool shared = access(a, n, true, false, src);
  memmove((void *)a, in, n);
  int ev = -1;
  if (shared || role(src) || !O.graphs.empty()) { // --graphs: every access, for an external race check
    uint64_t v = 0;
    memcpy(&v, in, std::min<uint64_t>(n, 8));
    ev = logEv(EvWrite, Relaxed, nullptr, a, n, v, src);
  }
  plainWriteLocs(a, n, ev);
  hbPost(src);
}

// ---------------------------------------------------------------- threads

// pthread_key_create's destructors, by key (pthread_key_create below).
std::atomic<void (*)(void *)> keyDtors[PTHREAD_KEYS_MAX];

// Runs the thread's pthread key destructors as glibc would after it, so that
// they run while the thread is still scheduled.
void runKeyDtors() {
  for (int round = 0; round < PTHREAD_DESTRUCTOR_ITERATIONS; ++round) {
    bool ran = false;
    for (unsigned k = 0; k < PTHREAD_KEYS_MAX; ++k) {
      auto d = keyDtors[k].load(std::memory_order_acquire);
      void *v = d ? pthread_getspecific(k) : nullptr;
      if (!v) continue;
      pthread_setspecific(k, nullptr);
      d(v);
      ran = true;
    }
    if (!ran) return;
  }
}

void threadExit() {
  if (!self->str.empty()) sched(false); // a string operation's last units may repeat
  runKeyDtors();
  ntDrain();
  Thread *t = self;
  t->st = Finished;
  t->endEv = logEv(EvEnd, Relaxed, nullptr, 0, 0, 0, nullptr);
  bool allDone = true;
  for (int i = 1; i < nthreads; ++i) allDone &= T[i]->st == Finished;
  for (int i = 0; i < nthreads; ++i) {
    Thread *u = T[i];
    if (u->st != Blocked) continue;
    if ((u->wait == WJoin && u->waitTid == t->id) || (u->wait == WAll && allDone)) wake(u);
  }
  progress();
  pickNext(false);
}

extern "C" int __cxa_thread_atexit_impl(void (*)(void *), void *, void *);
extern "C" void *__dso_handle;

void *trampoline(void *p) {
  Thread *t = (Thread *)p;
  self = t;
  t->stackTop = (char *)__builtin_frame_address(0);
  waitFirstTurn();
  // glibc reuses the stacks (with their static TLS) of threads that have
  // ended, after they have exited: to this thread they are new memory.
  pthread_attr_t at;
  if (!pthread_getattr_np(pthread_self(), &at)) {
    void *lo;
    size_t n;
    if (!pthread_attr_getstack(&at, &lo, &n)) eraseRange((uintptr_t)lo, n);
    pthread_attr_destroy(&at);
  }
  int ev = logEv(EvStart, Relaxed, nullptr, 0, 0, 0, nullptr);
  S->events[ev].sync = t->spawnEv;
  // Registered first, so it runs last of the thread's thread_local
  // destructors: their effects come before the thread ends. With one kernel
  // thread it does not return.
  __cxa_thread_atexit_impl([](void *) { threadExit(); }, nullptr, &__dso_handle);
  return t->ret = t->fn(t->arg);
}

// Newest first: handles of joined threads are reused.
Thread *byHandle(pthread_t h) {
  for (int i = nthreads - 1; i > 0; --i)
    if (pthread_equal(T[i]->handle, h)) return T[i];
  return nullptr;
}

bool isRecursive(const pthread_mutex_t *m) { return (m->__data.__kind & 3) == PTHREAD_MUTEX_RECURSIVE_NP; }

// Locks a mutex-like object; returns 0, EBUSY (tryOnly) or ETIMEDOUT (abs).
int mutexLock(const void *m, const char *src, bool recursive = false, bool tryOnly = false,
              const timespec *abs = nullptr, clockid_t clk = CLOCK_REALTIME) {
  MutexState &M = Mx[m];
  if (M.owner == self->id && recursive) { ++M.count; return 0; }
  while (M.owner != -1) {
    if (tryOnly) return EBUSY;
    if (M.owner == self->id) finish(StDeadlock, src, "T%d locks mutex %s it already holds", self->id, symbolize((uintptr_t)m).c_str());
    if (blockUntil(WMutex, m, abs, clk)) return ETIMEDOUT;
  }
  M.owner = self->id;
  M.count = 1;
  self->vc.join(M.rel);
  int ev = logEv(EvLock, Acquire, nullptr, (uintptr_t)m, sizeof(pthread_mutex_t), 0, src);
  S->events[ev].sync = M.relEv;
  return 0;
}

// obj was unlocked, posted or initialized: the threads waiting for it try again.
void wakeWaiters(const void *obj) {
  for (int i = 0; i < nthreads; ++i)
    if (T[i]->st == Blocked && T[i]->wait == WMutex && T[i]->waitObj == obj) wake(T[i]);
  progress();
}

void mutexUnlock(const void *m, const char *src) {
  MutexState &M = Mx[m];
  if (M.owner == self->id && --M.count > 0) return;
  M.relEv = logEv(EvUnlock, Release, nullptr, (uintptr_t)m, sizeof(pthread_mutex_t), 0, src);
  M.rel = self->vc;
  M.owner = -1;
  self->vc.c[self->id]++;
  wakeWaiters(m);
}

struct Test { const char *name; void (*fn)(); };
std::vector<Test> &tests() { static std::vector<Test> t; return t; }

void onSignal(int sig) {
  if (self && sig != SIGALRM && !Promises.empty()) defer(StSignal, self->lastSrc, strsignal(sig));
  if (self && !Promises.empty()) { // a timeout: the promises cannot be kept now
    S->status = StRedundant;
    S->capped |= CapUnconfirmed;
    snprintf(S->msg, sizeof S->msg, "a promised value was never written (timed out)");
    signalDone();
    _exit(1);
  }
  S->status = sig == SIGALRM ? StHang : StSignal;
  if (sig == SIGALRM)
    snprintf(S->msg, sizeof S->msg, "execution did not finish within the timeout, after %lu operations (a thread may loop forever, or spin on a plain, non-atomic variable)", (unsigned long)S->steps);
  else snprintf(S->msg, sizeof S->msg, "%s", strsignal(sig));
  S->failSrc = self ? self->lastSrc : nullptr;
  signalDone();
  _exit(1);
}

[[noreturn]] void runChild(const Test &t, int outFd) {
  endWithExplorer();
  curTest = t.name;
  dup2(outFd, 1);
  dup2(outFd, 2);
  for (int s : {SIGSEGV, SIGBUS, SIGFPE, SIGABRT, SIGILL, SIGALRM}) signal(s, onSignal);
  alarm(O.timeoutSec);
  rng.seed(S->seed);
  if (!O.hbA.empty()) {
    hbA = parseSpec(O.hbA);
    hbB = parseSpec(O.hbB);
  }
  Thread *t0 = new Thread;
  t0->id = 0;
  t0->vc.c[0] = 1;
  T[nthreads++] = t0;
  self = t0;
  t0->stackTop = (char *)__builtin_frame_address(0);
  g_turn = 0;
  g_active = true;
  logEv(EvStart, Relaxed, nullptr, 0, 0, 0, nullptr);
  t.fn();
  ntDrain();
  bool allDone;
  while (true) {
    allDone = true;
    for (int i = 1; i < nthreads; ++i) allDone &= T[i]->st == Finished;
    if (allDone) break;
    block(WAll, nullptr, -1);
  }
  for (int i = 1; i < nthreads; ++i) t0->vc.join(T[i]->vc);
  finish(StOk, nullptr, "ok");
}

// ---------------------------------------------------------------- explorer

uint64_t parseNum(const char *s) { return strtoull(s, nullptr, 10); }

void usage() {
  fprintf(stderr,
          "usage: %s [options]\n"
          "  --test NAME         run only this test\n"
          "  --model M           rc11 (default); c++ (also allows load buffering); mca (c++ where writes\n"
          "                      reach all other threads at once); or hardware: x86, aarch64/arm64,\n"
          "                      riscv (= mca with their RMW instructions), power, armv7 (= c++)\n"
          "  --bound N           preemption bound (default 2, -1 = unbounded)\n"
          "  --random N          sample N random executions instead of systematic search\n"
          "  --seed N            random seed\n"
          "  --max-execs N       stop after N runs, discarded ones included (default 1000000)\n"
          "  --max-steps N       prune executions longer than N operations (default 20000)\n"
          "  --stale-repeat N    a thread may read stale values of one location N times in a row (default 2)\n"
          "  --promise-events N  --model c++: drop executions where a load's value from a later write stays\n"
          "                      unwritten for N events (default 0: no limit)\n"
          "  --no-promise-analysis  --model c++: offer later writes' values at every read, also where the\n"
          "                      static analysis found that no later write can depend on the read\n"
          "  --fail-if-not-safe  --model c++: fail at a read the static analysis does not cover\n"
          "  --spurious N        a compare_exchange_weak may fail spuriously N times in a row, and a condition\n"
          "                      variable or futex wait may wake spuriously N times in a row (default 1)\n"
          "  --time SEC          raise the preemption bound from 0 until SEC seconds are spent\n"
          "  --granule N         bytes per tearing unit in racy scopes: 1,2,4,8 (default 8)\n"
          "  --timeout SEC       per-execution timeout (default 10)\n"
          "  --hb A B            check that every B is preceded (happens-before) by some A;\n"
          "                      A and B are file:line or line\n"
          "  --json FILE         write a machine-readable report\n"
          "  --graphs FILE       append each execution's graph to FILE, one JSON object per line\n"
          "  --jobs N            search in N processes (default 1)\n"
          "  --checkpoint FILE   save the search to FILE every 10 minutes and on SIGINT or SIGTERM;\n"
          "                      the same command resumes from it (needs --test)\n"
          "  --checkpoint-every SEC  save every SEC seconds instead\n"
          "  --quiet             only print the result line\n",
          "adbg-test");
}

bool parseArgs(int argc, char **argv) {
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    static const std::set<std::string> free = {"--jobs", "--checkpoint-every", "--max-execs", "--timeout", "--quiet", "--stats"};
    bool fixed = !free.count(a);
    if (fixed) O.fixedArgs += a + '\n';
    auto next = [&]() -> const char * {
      if (i + 1 >= argc) { fprintf(stderr, "missing value for %s\n", a.c_str()); exit(2); }
      if (fixed) O.fixedArgs += argv[i + 1] + std::string("\n");
      return argv[++i];
    };
    if (a == "--test") O.test = next();
    else if (a == "--model") {
      // Hardware names: x86, AArch64 and RISC-V are multi-copy atomic; POWER and ARMv7 are not.
      static const std::map<std::string, const char *> base = {
          {"rc11", "rc11"}, {"c++", "c++"}, {"mca", "mca"}, {"x86", "mca"}, {"aarch64", "mca"},
          {"arm64", "mca"}, {"riscv", "mca"}, {"power", "c++"}, {"armv7", "c++"}};
      auto it = base.find(O.model = next());
      if (it == base.end()) {
        fprintf(stderr, "--model must be rc11, c++, mca, x86, aarch64, arm64, riscv, power or armv7\n");
        return false;
      }
      O.cxx = it->second != std::string("rc11");
      O.mca = it->second == std::string("mca");
      O.rmwPairs = O.model == "x86" ? RmwPairsNone : O.model == "riscv" ? RmwPairsCas : RmwPairsAll;
      O.ntPlain = O.model != it->second && O.model != "x86"; // the non-x86 hardware
    }
    else if (a == "--bound") O.bound = atoi(next());
    else if (a == "--random") O.randomRuns = parseNum(next());
    else if (a == "--seed") O.seed = parseNum(next());
    else if (a == "--max-execs") O.maxExecs = parseNum(next());
    else if (a == "--max-steps") O.maxSteps = parseNum(next());
    else if (a == "--stale-repeat") O.staleRepeat = atoi(next());
    else if (a == "--promise-events") O.promiseEvents = atoi(next());
    else if (a == "--no-promise-analysis") O.promiseAnalysis = false;
    else if (a == "--fail-if-not-safe") O.failIfNotSafe = true;
    else if (a == "--spurious") O.spurious = atoi(next());
    else if (a == "--time") O.timeSec = atoi(next());
    else if (a == "--granule") O.racyGranule = atoi(next());
    else if (a == "--timeout") O.timeoutSec = atoi(next());
    else if (a == "--hb") { O.hbA = next(); O.hbB = next(); }
    else if (a == "--json") O.json = next();
    else if (a == "--graphs") O.graphs = next();
    else if (a == "--coverage") O.coverage = next();
    else if (a == "--quiet") O.quiet = true;
    else if (a == "--stats") O.stats = true;
    else if (a == "--jobs") O.jobs = std::clamp(atoi(next()), 1, kMaxJobs);
    else if (a == "--checkpoint") O.checkpoint = next();
    else if (a == "--checkpoint-every") O.checkpointSec = std::max(1, atoi(next()));
    else if (a == "--ignore") {
      std::string s = next(), kind = s.substr(0, s.find(':'));
      bool ok = s == kIgnoreNotify || kind == "*";
      for (int st = StAssert; st <= StHang; ++st) ok |= kind == statusName(st);
      if (!ok || (int)O.ignore.size() == kMaxIgnore) {
        fprintf(stderr, "--ignore %s: expected KIND[:PLACE] with KIND a failure kind or *, or %s (at most %d)\n",
                s.c_str(), kIgnoreNotify, kMaxIgnore);
        return false;
      }
      O.ignore.push_back(s);
    }
    else { usage(); return false; }
  }
  if (!O.checkpoint.empty() && (O.test.empty() || O.randomRuns)) {
    fprintf(stderr, "--checkpoint needs --test and no --random\n");
    return false;
  }
  if (O.racyGranule != 1 && O.racyGranule != 2 && O.racyGranule != 4 && O.racyGranule != 8) {
    fprintf(stderr, "--granule must be 1, 2, 4 or 8\n");
    return false;
  }
  return true;
}

std::string readFd(int fd) {
  std::string s;
  char buf[4096];
  for (off_t off = 0;;) {
    ssize_t n = pread(fd, buf, sizeof buf, off);
    if (n <= 0) break;
    s.append(buf, n);
    off += n;
  }
  return s;
}

void writeCoverage() {
  if (O.coverage.empty()) return;
  FILE *f = fopen(O.coverage.c_str(), "a");
  if (!f) return;
  for (const char *c : S->covered)
    if (c) fprintf(f, "%s\n", c);
  fclose(f);
}

double now() {
  timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec * 1e-9;
}

// --model c++: merges the values found in this round into those offered;
// true if some load could take a new one. If none could, another round would
// only repeat this one.
bool mergeFutures() {
  bool grew = false;
  for (const FutureSet &f : S->newFutures)
    for (uint32_t i = 0; f.addr && i < f.n; ++i)
      grew |= addValue(S->futures, f.addr, f.size, f.vals[i], f.tids[i]) && isAsked(f.addr, f.size, f.tids[i]);
  memset(S->newFutures, 0, sizeof S->newFutures);
  return grew;
}

constexpr int kMaxRounds = 8;
constexpr int kCertRuns = 64; // executions one certification may try
uint64_t certRuns, certifications;
// --stats: discarded runs by reason, and certification runs.
struct Discarded { char why[sizeof S->msg]; uint64_t n; } discarded[32];
void noteDiscarded(const char *why) {
  for (Discarded &d : discarded)
    if (!d.n || !strcmp(d.why, why)) {
      if (!d.n) snprintf(d.why, sizeof d.why, "%s", why);
      ++d.n;
      return;
    }
}

// Runs one execution with the current choice prefix.
// A child may die or hang with promises open, where its own handlers cannot
// help. For example, a stray write through a promised pointer can wreck its
// stack. Such a failure would count only once the promises are kept, and they
// cannot be.
void unconfirmed() {
  if (!S->promisesOpen) return;
  S->status = StRedundant;
  S->capped |= CapUnconfirmed;
  snprintf(S->msg, sizeof S->msg, "a promised value was never written (the execution ended unexpectedly)");
}

// The test runs on the explorer's stack, below runOne's frame. Its stack
// variables must have the same addresses in every execution. But runOne has
// several callers: search, certify, and the --jobs workers. So runOne starts
// the child at this fixed address.
char *runBase;
constexpr size_t kRunDepth = 1 << 20; // below main's frame

// Children that ended, or will at once, for runOne to wait for. Not on the
// heap (see certify).
pid_t exiting[64];
int nexiting;
void reapLater(pid_t p) {
  if (nexiting < 64) exiting[nexiting++] = p;
  else waitpid(p, nullptr, 0);
}

void dropSnaps(uint32_t depth) { // those taken at choice `depth` or later
  for (; S->nsnaps && S->snaps[S->nsnaps - 1].depth >= depth; --S->nsnaps) {
    kill(S->snaps[S->nsnaps - 1].pid, SIGKILL);
    reapLater(S->snaps[S->nsnaps - 1].pid);
  }
}

// Starts the next run from the deepest snapshot on its path. -1: there is none.
pid_t startFromSnap() {
  for (; S->ndead; --S->ndead) waitpid(S->dead[S->ndead - 1], nullptr, 0);
  uint32_t end = S->certifying ? S->certReq.n0 : S->prefixLen, k = S->nsnaps;
  if (!S->certifying) dropSnaps(end), k = S->nsnaps;
  while (k && S->snaps[k - 1].depth >= end) --k;
  // Something else, such as the kernel when memory runs out, may have killed a copy.
  auto gone = [&] {
    if (waitpid(S->snaps[k - 1].pid, nullptr, WNOHANG) == 0) return false;
    std::copy(S->snaps + k, S->snaps + S->nsnaps--, S->snaps + k - 1);
    return true;
  };
  while (k && gone()) --k;
  if (!k) return -1;
  Snap s = S->snaps[k - 1];
  const Choice &c = S->choices[s.depth];
  if (!S->certifying && s.depth + 1 == end && c.idx + 1 == c.count) { // the last run that needs it
    --S->nsnaps;
    setFlag(&S->go[s.slot], GoRun);
    return s.pid;
  }
  S->runner = 0;
  setFlag(&S->go[s.slot], GoFork);
  while (!__atomic_load_n(&S->runner, __ATOMIC_ACQUIRE)) {
    timespec second{1, 0};
    rawCall(SYS_futex, (long)&S->runner, FUTEX_WAIT, 0, (long)&second);
    if (!S->runner && gone()) return -1;
  }
  return S->runner;
}

void runOne(const Test &t, int outFd) {
  static_cast<ExecOut &>(*S) = {};
  S->explorer = getpid();
  ftruncate(outFd, 0);
  fflush(stdout);
  if (doneFd[0] < 0 && pipe2(doneFd, O_NONBLOCK) != 0) doneFd[0] = doneFd[1] = -1;
  for (int i = 0; i < nexiting;)
    if (waitpid(exiting[i], nullptr, WNOHANG) != 0) exiting[i] = exiting[--nexiting];
    else ++i;
  char *frame = (char *)__builtin_frame_address(0);
  if (frame <= runBase) {
    S->status = StError;
    snprintf(S->msg, sizeof S->msg, "the explorer's stack is deeper than %zu bytes", kRunDepth);
    return;
  }
  volatile char *pad = (char *)alloca(frame - runBase);
  pad[0] = 0;
  pid_t pid = startFromSnap();
  if (pid < 0 && (pid = fork()) == 0) runChild(t, outFd);
  // Pids from other children (one killed just after it wrote) are skipped.
  auto doneNow = [&] {
    bool mine = false;
    for (pid_t who; read(doneFd[0], &who, sizeof who) == sizeof who;) mine |= who == pid;
    return mine;
  };
  if (int pfd = doneFd[0] < 0 ? -1 : (int)syscall(SYS_pidfd_open, pid, 0); pfd >= 0) {
    pollfd p[2] = {{doneFd[0], POLLIN, 0}, {pfd, POLLIN, 0}};
    // The child's alarm normally ends it; this catches a child stuck where
    // the alarm cannot (its handler is not async-signal-safe).
    int ms = O.timeoutSec > 0 ? (O.timeoutSec + 10) * 1000 : -1, n;
    bool done = false;
    do {
      while ((n = poll(p, 2, ms)) < 0 && errno == EINTR) {}
      done = n > 0 && doneNow();
    } while (n > 0 && !done && !(p[1].revents & POLLIN));
    close(pfd);
    if (n == 0) {
      kill(pid, SIGKILL);
      waitpid(pid, nullptr, 0);
      S->status = StHang;
      snprintf(S->msg, sizeof S->msg, "execution did not finish within the timeout and was killed");
      unconfirmed();
      return;
    }
    if (done) {
      reapLater(pid);
      if (S->status == StError && S->msg[0] == 0) snprintf(S->msg, sizeof S->msg, "execution signalled its end without a result");
      return;
    }
  }
  int ws = 0;
  waitpid(pid, &ws, 0);
  if (doneFd[0] >= 0) doneNow();
  if (S->status == StError && S->msg[0] == 0) {
    snprintf(S->msg, sizeof S->msg, "execution ended unexpectedly (%s)",
             WIFSIGNALED(ws) ? strsignal(WTERMSIG(ws)) : "exit without finishing the test");
    unconfirmed();
  }
}

// Adds a set of early stores with which a certification succeeded. False if
// it succeeded without any, or if the set does not fit.
bool addEarlySet(CertEntry &c, const EarlySet &a) {
  if (!a.n || a.n > kMaxEarly) return false;
  auto has = [](const EarlySet &s, const EarlyStore &x) {
    return std::any_of(s.s, s.s + s.n, [&](const EarlyStore &y) { return !memcmp(&x, &y, sizeof x); });
  };
  for (uint32_t i = 0; i < c.nsets; ++i)
    if (std::all_of(c.sets[i].s, c.sets[i].s + c.sets[i].n, [&](const EarlyStore &x) { return has(a, x); })) return true;
  if (c.nsets == kMaxEarlySets) return false;
  c.sets[c.nsets++] = a;
  return true;
}

// The choices with which a thread wrote a promised value alone. A similar
// certification tries them first, as one success is enough. Not on the heap
// (see certify).
struct Witness { uint64_t like; uint32_t n; Choice c[24]; };
Witness witnesses[1024];

// Decides the certification an execution stopped for after `stopped`
// choices (see certified): replays the choices before the promise's first
// read, then searches the writing thread's own choices.
// The stopped execution then runs again. The states it recorded do not count
// as explored.
void certify(const Test &t, int outFd, uint32_t stopped) {
  const CertReq q = S->certReq;
  S->checkedTo = S->checkedAt;
  // Not on the heap: children inherit the explorer's heap layout, and
  // addresses identify locations across executions.
  static Choice saved[kMaxChoices];
  std::copy(S->choices + q.n0, S->choices + stopped, saved);
  uint8_t capped = S->capped;
  bool boundHit = S->boundHit, nondet = S->nondeterministic;
  uint64_t hbChecks = S->hbChecks;
  CertEntry e{q.key, 1, 0, {}};
  S->certifying = true;
  S->random = false;
  S->earlySkipped = false;
  ++certifications;
  Witness &wit = witnesses[q.like % std::size(witnesses)];
  if (wit.like == q.like) {
    std::copy(wit.c, wit.c + wit.n, S->choices + q.n0);
    S->prefixLen = q.n0 + wit.n;
    S->certEarly = false;
    runOne(t, outFd);
    ++certRuns;
    if (S->certOk) e.res = 2;
  }
  // First without early stores. If that fails, with them: every set that
  // works, or no condition if there are too many.
  for (int early = 0; early < 2 && e.res == 1 && (!early || S->earlySkipped); ++early) {
    S->certEarly = early;
    S->prefixLen = q.n0;
    for (int runs = 0;; ++runs) {
      if (runs == kCertRuns) {
        if (e.nsets) e.res = 2;
        else if (early || !S->earlySkipped) capped |= CapCert;
        break;
      }
      runOne(t, outFd);
      ++certRuns;
      if (S->certOk && !early && S->nchoices - q.n0 <= std::size(wit.c)) {
        wit.like = q.like, wit.n = S->nchoices - q.n0;
        std::copy(S->choices + q.n0, S->choices + S->nchoices, wit.c);
      }
      if (S->certOk && !addEarlySet(e, S->early)) { e.res = 2; break; }
      int i = (int)S->nchoices - 1;
      while (i >= (int)q.n0 && S->choices[i].idx + 1 >= S->choices[i].count) --i;
      if (i < (int)q.n0) break;
      S->choices[i].idx++;
      S->prefixLen = i + 1;
    }
  }
  if (e.res == 1 && e.nsets) e.res = 3;
  S->certifying = false;
  S->capped = capped;
  S->boundHit = boundHit;
  S->nondeterministic = nondet;
  S->hbChecks = hbChecks;
  std::copy(saved, saved + (stopped - q.n0), S->choices + q.n0);
  for (uint32_t i = q.key % kMaxCerts, n = 0;; ++n, i = (i + 1) % kMaxCerts) {
    if (n == kMaxCerts) { memset(S->certs, 0, sizeof S->certs); n = 0; }
    if (!S->certs[i].key) { S->certs[i] = e; break; }
  }
}

struct Search {
  uint64_t execs = 0, pruned = 0, redundant = 0;
  int rounds = 0;
  bool complete = false, failed = false;
};

// --jobs N: the search runs in N worker processes. Each takes a subtree (a
// choice prefix) from a shared stack. When another worker is idle, it gives
// away the other choices at its shallowest open choice point. A round ends
// when every worker is idle. The explorer then merges what the workers found
// (later writes' values, certifications, outcomes) and starts the next round.
// F is shared, so each execution graph counts once. Workers do not allocate on
// the heap, because executions forked from any of them must see the same
// addresses.
//
// --checkpoint FILE: the explorer saves the search to FILE every
// --checkpoint-every seconds, and on SIGINT or SIGTERM. The workers first put
// the rest of their subtrees back on the stack and stop. The explorer then
// goes on, or exits after a signal. The same command resumes from FILE.
constexpr uint32_t kMaxItems = 1 << 16, kPool = 1 << 22;
struct Item { uint32_t off, len; }; // prefix: pool[off, off + len)
struct WorkerOut {
  uint64_t execs, pruned, redundant, certRuns, certifications;
  bool failed, cut; // cut: --max-execs or --time stopped it
  Discarded discarded[32];
  uint32_t outLen;
  char out[1 << 16]; // the failing execution's output
};
struct Coord {
  std::atomic<int> lock;
  int idle;
  bool finished, stop, pause;
  std::atomic<uint64_t> runs;
  std::atomic<uint32_t> spawners[kMaxThreads];
  uint32_t nitems, poolUsed; // the items' prefixes lie in pool in stack order
  Item items[kMaxItems];
  WorkerOut out[kMaxJobs];
  Choice pool[kPool];
};
Coord *C;
Shared *Sw[kMaxJobs];
volatile sig_atomic_t stopSignal; // SIGINT or SIGTERM: save the checkpoint and exit

void lockC() {
  for (int z = 0; !C->lock.compare_exchange_weak(z, 1, std::memory_order_acquire); z = 0) sched_yield();
}
void unlockC() { C->lock.store(0, std::memory_order_release); }

// Pushes the prefix S->choices[0, d) followed by choice d with index k; false if full.
bool pushItem(uint32_t d, uint32_t k) {
  if (C->nitems == kMaxItems || C->poolUsed + d + 1 > kPool) return false;
  Item &it = C->items[C->nitems++];
  it = {C->poolUsed, d + 1};
  Choice *c = C->pool + it.off;
  std::copy(S->choices, S->choices + d + 1, c);
  c[d].idx = k;
  C->poolUsed += d + 1;
  return true;
}

// Takes an item into S->choices; false when the round is over or stopped.
bool takeItem(uint32_t &len) {
  lockC();
  ++C->idle;
  for (;;) {
    if (C->stop || C->finished || C->pause) break;
    if (C->nitems) {
      const Item &it = C->items[--C->nitems];
      std::copy(C->pool + it.off, C->pool + it.off + it.len, S->choices);
      len = it.len;
      C->poolUsed = it.off;
      --C->idle;
      unlockC();
      return true;
    }
    if (C->idle == O.jobs) { C->finished = true; break; }
    unlockC();
    timespec ts{0, 100000};
    nanosleep(&ts, nullptr);
    lockC();
  }
  unlockC();
  return false;
}

// Gives away the other choices at the shallowest open choice point at or
// below floor; the worker keeps the current one and no longer backtracks
// above it.
void donate(uint32_t &floor) {
  lockC();
  for (uint32_t d = floor; d < S->nchoices; ++d) {
    const Choice &c = S->choices[d];
    if (c.idx + 1 >= c.count) continue;
    uint32_t n0 = C->nitems, p0 = C->poolUsed;
    bool ok = true;
    for (uint32_t k = c.count - 1; ok && k > c.idx; --k) ok = pushItem(d, k);
    if (ok) floor = d + 1;
    else C->nitems = n0, C->poolUsed = p0;
    break;
  }
  unlockC();
}

[[noreturn]] void worker(const Test &t, int j, double deadline, pid_t explorer) {
  prctl(PR_SET_PDEATHSIG, SIGKILL); // do not outlive the explorer
  if (getppid() != explorer) _exit(3);
  signal(SIGINT, SIG_IGN); // the explorer saves and stops the search
  signal(SIGTERM, SIG_IGN);
  S = Sw[j];
  // The worker's own state cache, in place of the explorer's: the same layout.
  if (mmap(V, sizeof(Visited) * kVisited, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0) == MAP_FAILED)
    _exit(3);
  if (doneFd[0] >= 0) close(doneFd[0]), close(doneFd[1]), doneFd[0] = doneFd[1] = -1;
  int outFd = memfd_create("adbg-output", 0);
  WorkerOut &w = C->out[j];
  certRuns = certifications = 0;
  memset(discarded, 0, sizeof discarded);
  uint32_t floor;
  while (takeItem(floor)) {
    dropSnaps(0);
    S->prefixLen = floor;
    for (;;) {
      for (int k = 0; k < kMaxThreads; ++k) S->spawners[k] |= C->spawners[k].load(std::memory_order_relaxed);
      runOne(t, outFd);
      for (int k = 0; k < kMaxThreads; ++k) C->spawners[k].fetch_or(S->spawners[k], std::memory_order_relaxed);
      if (S->status == StCert) {
        uint32_t stopped = S->nchoices;
        certify(t, outFd, stopped);
        S->prefixLen = stopped;
        continue;
      }
      S->checkedTo = 0;
      ++C->runs;
      if (S->status != StRedundant || S->ignoredDrop)
        for (size_t k = 0; k < O.ignore.size(); ++k) S->ignored[k] += S->ignoredNow >> k & 1;
      if (S->status == StRedundant) {
        ++w.redundant;
        if (O.stats) noteDiscarded(S->msg);
      } else ++w.execs;
      if (S->status == StBound) ++w.pruned;
      else if (S->status != StOk && S->status != StRedundant) {
        std::string out = readFd(outFd);
        w.outLen = std::min(out.size(), sizeof w.out);
        memcpy(w.out, out.data(), w.outLen);
        w.failed = true;
        lockC();
        C->stop = true;
        unlockC();
        goto done;
      }
      if (C->pause) { // the rest of the subtree goes back on the stack
        lockC();
        for (uint32_t d = floor; d < S->nchoices; ++d)
          for (uint32_t k = S->choices[d].idx + 1; k < S->choices[d].count; ++k)
            if (!pushItem(d, k)) C->stop = w.cut = true; // cannot be saved: the search is cut
        unlockC();
        goto done;
      }
      int i = (int)S->nchoices - 1;
      while (i >= (int)floor && S->choices[i].idx + 1 >= S->choices[i].count) --i;
      if (i >= (int)floor && C->idle && !C->nitems) {
        donate(floor);
        while (i >= (int)floor && S->choices[i].idx + 1 >= S->choices[i].count) --i;
      }
      if (i < (int)floor) break;
      S->choices[i].idx++;
      S->prefixLen = i + 1;
      if (C->stop || C->runs >= O.maxExecs || (deadline && now() > deadline)) {
        w.cut = true;
        lockC();
        C->stop = true;
        unlockC();
        goto done;
      }
    }
  }
done:
  w.certRuns = certRuns;
  w.certifications = certifications;
  memcpy(w.discarded, discarded, sizeof discarded);
  _exit(0);
}

// Adds a worker's findings to S.
void mergeWorker(const Shared &w) {
  S->boundHit |= w.boundHit;
  S->capped |= w.capped;
  S->nondeterministic |= w.nondeterministic;
  S->hbChecks += w.hbChecks;
  for (int k = 0; k < kMaxIgnore; ++k) S->ignored[k] += w.ignored[k];
  for (const char *c : w.covered)
    for (size_t h = (uintptr_t)c >> 3, n = 0; c && n < kMaxLocs; ++h, ++n) {
      const char *&d = S->covered[h % kMaxLocs];
      if (d == c) break;
      if (!d) { d = c; break; }
    }
  for (const AnalysedRead &a : w.analysed)
    if (a.src) noteRead(a.src, a.bits);
  for (int i = 0; i < w.nreach; ++i) {
    int k = 0;
    while (k < S->nreach && S->reach[k].name != w.reach[i].name) ++k;
    if (k < S->nreach) S->reach[k].hit |= w.reach[i].hit;
    else if (S->nreach < kMaxReach) S->reach[S->nreach++] = w.reach[i];
  }
  for (uint32_t i = 0; i < w.noutcomes; ++i) addOutcome(w.outcomes[i]);
  S->outcomesFull |= w.outcomesFull;
  for (const WideVal &v : w.wide)
    if (WideVal *d = v.key ? wideSlot(v.key) : nullptr; d && !d->key) *d = v;
  for (const CertEntry &c : w.certs)
    for (uint32_t i = c.key % kMaxCerts, n = 0; c.key && n < kMaxCerts; ++n, i = (i + 1) % kMaxCerts) {
      if (S->certs[i].key == c.key) break;
      if (!S->certs[i].key) { S->certs[i] = c; break; }
    }
  for (const FutureSet &f : w.newFutures)
    for (uint32_t i = 0; f.addr && i < f.n; ++i) addValue(S->newFutures, f.addr, f.size, f.vals[i], f.tids[i]);
  for (const Asked &x : w.asked)
    if (x.addr) noteAsked(x.addr, x.size, x.tids);
  S->askedFull |= w.askedFull;
  for (int k = 0; k < kMaxThreads; ++k) S->spawners[k] |= w.spawners[k];
}

// The checkpoint: the search state between explore's bounds and rounds.
struct Checkpoint {
  char magic[8];
  char test[256];
  uint64_t layout[5];   // addresses that executions depend on; must match to resume
  uint64_t args;        // hash of Options::fixedArgs; must match too
  int bound, done;      // explore: the bound being searched, the largest searched completely
  bool hit;
  Search r;
  uint32_t vGen, sGen;
  double left;          // --time seconds left
  uint64_t certRuns, certifications;
  uint32_t nitems, poolUsed;
};
constexpr char kMagic[8] = "adbgck4";
int ckDone = -2;
bool ckHit = true;
bool resuming;
uint64_t layout[5];

// Maps the workers' memory far below where the kernel places new mappings. The
// test's thread stacks are mapped later, and so get the same addresses as
// without --jobs. This matters because programs may hash thread-local
// addresses.
void mapWorkers() {
  if (C) return;
  size_t nc = (sizeof(Coord) + 4095) & ~(size_t)4095, n = nc + sizeof(Shared) * kMaxJobs;
  int fl = MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE;
  char *m = (char *)mmap((void *)0x100000000000, n, PROT_READ | PROT_WRITE, fl | MAP_FIXED_NOREPLACE, -1, 0);
  if (m == MAP_FAILED) m = (char *)mmap(nullptr, n, PROT_READ | PROT_WRITE, fl, -1, 0);
  if (m == MAP_FAILED) { perror("mmap"); _exit(2); }
  C = (Coord *)m;
  for (int j = 0; j < kMaxJobs; ++j) Sw[j] = (Shared *)(m + nc + j * sizeof(Shared));
}

void noteLayout() {
  mapWorkers();
  void *m = malloc(64), *pm = mmap(nullptr, 1 << 20, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  layout[0] = (uint64_t)runBase, layout[1] = (uint64_t)sbrk(0), layout[2] = (uint64_t)m, layout[3] = (uint64_t)&noteLayout;
  layout[4] = (uint64_t)pm;
  free(m);
  munmap(pm, 1 << 20);
}

bool writeAll(int fd, const void *p, size_t n) {
  for (const char *c = (const char *)p; n;) {
    ssize_t k = write(fd, c, n);
    if (k <= 0) return false;
    c += k, n -= k;
  }
  return true;
}
bool readAll(int fd, void *p, size_t n) {
  for (char *c = (char *)p; n;) {
    ssize_t k = read(fd, c, n);
    if (k <= 0) return false;
    c += k, n -= k;
  }
  return true;
}

void saveCheckpoint(const Test &t, const Search &r, double deadline) {
  Checkpoint h{};
  memcpy(h.magic, kMagic, sizeof kMagic);
  snprintf(h.test, sizeof h.test, "%s", t.name);
  memcpy(h.layout, layout, sizeof layout);
  h.args = std::hash<std::string>()(O.fixedArgs);
  h.bound = O.bound, h.done = ckDone, h.hit = ckHit, h.r = r;
  h.vGen = vGen, h.sGen = sGen;
  h.left = deadline ? deadline - now() : 0;
  h.certRuns = certRuns, h.certifications = certifications;
  h.nitems = C->nitems, h.poolUsed = C->poolUsed;
  static char tmp[4096]; // not on the heap (see the --jobs comment)
  snprintf(tmp, sizeof tmp, "%s.tmp", O.checkpoint.c_str());
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  bool ok = fd >= 0 && writeAll(fd, &h, sizeof h) && writeAll(fd, S, sizeof *S) && writeAll(fd, F, sizeof(Found) * kFound) &&
            writeAll(fd, discarded, sizeof discarded) && writeAll(fd, C->items, sizeof(Item) * h.nitems) &&
            writeAll(fd, C->pool, sizeof(Choice) * h.poolUsed) && fsync(fd) == 0;
  if (fd >= 0) close(fd);
  if (!ok || rename(tmp, O.checkpoint.c_str()) != 0) fprintf(stderr, "adbg: could not write the checkpoint %s\n", O.checkpoint.c_str());
}

// Loads the checkpoint for test t if there is one; exits if it does not fit.
bool loadCheckpoint(const Test &t, Search &r, double &deadline) {
  int fd = open(O.checkpoint.c_str(), O_RDONLY);
  if (fd < 0) return false;
  static Checkpoint h;
  auto bad = [&](const char *why) {
    fprintf(stderr, "adbg: cannot resume from %s: %s\n", O.checkpoint.c_str(), why);
    _exit(2);
  };
  if (!readAll(fd, &h, sizeof h) || memcmp(h.magic, kMagic, sizeof kMagic)) bad("not a checkpoint of this version");
  if (strcmp(h.test, t.name)) bad("it is for another test");
  if (h.args != std::hash<std::string>()(O.fixedArgs)) bad("the options differ");
  if (memcmp(h.layout, layout, sizeof layout))
    bad("the memory layout differs (another build, command line or environment; runs with a checkpoint need "
        "address randomization off, which adbg sets)");
  if (!readAll(fd, S, sizeof *S) || !readAll(fd, F, sizeof(Found) * kFound) || !readAll(fd, discarded, sizeof discarded) ||
      h.nitems > kMaxItems || h.poolUsed > kPool || !readAll(fd, C->items, sizeof(Item) * h.nitems) ||
      !readAll(fd, C->pool, sizeof(Choice) * h.poolUsed))
    bad("the file is truncated");
  close(fd);
  O.bound = h.bound, ckDone = h.done, ckHit = h.hit, r = h.r;
  vGen = h.vGen, sGen = h.sGen;
  if (deadline) deadline = now() + h.left;
  certRuns = h.certRuns, certifications = h.certifications;
  C->nitems = h.nitems, C->poolUsed = h.poolUsed;
  resuming = true;
  return true;
}

void onStopSignal(int) { stopSignal = 1; }

void searchParallel(const Test &t, int outFd, Search &r, double deadline) {
  mapWorkers();
  C->runs = r.execs + r.redundant;
  bool fresh = !resuming;
  resuming = false;
  double nextSave = now() + O.checkpointSec;
  for (;;) {
    C->idle = 0;
    C->finished = C->stop = C->pause = false;
    if (fresh) C->nitems = 1, C->poolUsed = 0, C->items[0] = {0, 0};
    fresh = true;
    for (int k = 0; k < kMaxThreads; ++k) C->spawners[k] = S->spawners[k];
    memset(C->out, 0, sizeof C->out);
    fflush(nullptr);
    pid_t pids[kMaxJobs], self = getpid();
    for (int j = 0; j < O.jobs; ++j) {
      memcpy(Sw[j], S, sizeof(Shared));
      Sw[j]->hbChecks = 0;
      memset(Sw[j]->ignored, 0, sizeof Sw[j]->ignored);
      memset(Sw[j]->newFutures, 0, sizeof Sw[j]->newFutures);
      if ((pids[j] = fork()) == 0) worker(t, j, deadline, self);
    }
    bool cut = false, lost = false;
    int failed = -1;
    for (int left = O.jobs, ws; left;) {
      for (int j = 0; j < O.jobs; ++j) {
        if (!pids[j] || waitpid(pids[j], &ws, WNOHANG) == 0) continue;
        pids[j] = 0, --left;
        if (WIFEXITED(ws) && WEXITSTATUS(ws) == 0) continue;
        if (!lost) // the others would wait for it, for its lock or for it to be idle
          for (int k = 0; k < O.jobs; ++k)
            if (pids[k]) kill(pids[k], SIGKILL);
        lost = true;
      }
      if (!left) break;
      if (!O.checkpoint.empty() && !C->pause && (stopSignal || now() >= nextSave)) C->pause = true;
      timespec ts{0, 50000000};
      nanosleep(&ts, nullptr);
    }
    for (int j = 0; j < O.jobs; ++j) {
      const WorkerOut &w = C->out[j];
      r.execs += w.execs, r.pruned += w.pruned, r.redundant += w.redundant;
      certRuns += w.certRuns, certifications += w.certifications;
      for (const Discarded &d : w.discarded)
        for (uint64_t n = 0; n < d.n; ++n) noteDiscarded(d.why);
      if (w.failed && failed < 0) failed = j;
      cut |= w.cut;
      mergeWorker(*Sw[j]);
    }
    if (lost && failed < 0) {
      S->status = StError, S->nevents = 0, S->failSrc = nullptr;
      snprintf(S->msg, sizeof S->msg, "a --jobs worker process died");
      ftruncate(outFd, 0);
      r.failed = true;
      return;
    }
    if (failed >= 0) {
      uint64_t hb = S->hbChecks, ignored[kMaxIgnore];
      memcpy(ignored, S->ignored, sizeof ignored);
      memcpy(S, Sw[failed], sizeof(Shared));
      S->hbChecks = hb;
      memcpy(S->ignored, ignored, sizeof ignored);
      ftruncate(outFd, 0);
      pwrite(outFd, C->out[failed].out, C->out[failed].outLen, 0);
      r.failed = true;
      return;
    }
    if (cut) return;
    if (C->pause && !C->finished) { // saved mid-round: the items are the rest of it
      saveCheckpoint(t, r, deadline);
      if (stopSignal) {
        printf("STOPPED  %s  %lu executions so far; the same command resumes from %s\n", t.name, (unsigned long)r.execs,
               O.checkpoint.c_str());
        fflush(nullptr);
        _exit(3);
      }
      nextSave = now() + O.checkpointSec;
      fresh = false;
      continue;
    }
    if (O.cxx && mergeFutures()) {
      if (++r.rounds < kMaxRounds) { ++vGen; continue; }
      S->capped |= CapFuture;
    }
    r.complete = true;
    return;
  }
}

// Depth-first search over all choices with the current preemption bound,
// until a failure, the end of the search, --max-execs or `deadline`.
void search(const Test &t, int outFd, Search &r, double deadline) {
  if (resuming) return searchParallel(t, outFd, r, deadline);
  ++vGen, ++sGen;
  S->prefixLen = 0;
  S->boundHit = false;
  r.rounds = 0;
  r.complete = false;
  S->random = O.randomRuns > 0;
  if ((O.jobs > 1 || !O.checkpoint.empty()) && !S->random) return searchParallel(t, outFd, r, deadline);
  for (;;) {
    S->random = O.randomRuns > 0;
    S->seed = O.seed * 1000003 + r.execs + r.redundant;
    runOne(t, outFd);
    if (S->status == StCert) { // certify, then run the same choices again
      uint32_t stopped = S->nchoices;
      certify(t, outFd, stopped);
      S->prefixLen = stopped;
      continue;
    }
    S->checkedTo = 0;
    if (S->status != StRedundant || S->ignoredDrop) // count executions each --ignore spec matched
      for (size_t k = 0; k < O.ignore.size(); ++k) S->ignored[k] += S->ignoredNow >> k & 1;
    if (S->status == StRedundant) { // explored before, or no valid seq_cst order
      ++r.redundant;
      if (O.stats) noteDiscarded(S->msg);
    } else ++r.execs;
    if (S->status == StBound) ++r.pruned;
    else if (S->status != StOk && S->status != StRedundant) { r.failed = true; return; }
    if (S->random) {
      if (O.cxx) mergeFutures();
      if (r.execs >= O.randomRuns || r.execs + r.redundant >= O.maxExecs || (deadline && now() > deadline)) return;
      S->prefixLen = 0;
      continue;
    }
    int i = (int)S->nchoices - 1;
    while (i >= 0 && S->choices[i].idx + 1 >= S->choices[i].count) --i;
    if (i < 0 && O.cxx && mergeFutures()) {
      // Search again, offering the new values.
      if (++r.rounds < kMaxRounds) { ++vGen; S->prefixLen = 0; continue; }
      S->capped |= CapFuture;
    }
    if (i < 0) { r.complete = true; return; }
    S->choices[i].idx++;
    S->prefixLen = i + 1;
    if (r.execs + r.redundant >= O.maxExecs || (deadline && now() > deadline)) return;
  }
}

// Returns true if the test passed.
bool explore(const Test &t, int outFd) {
  memset(static_cast<TestOut *>(S), 0, sizeof(TestOut));
  certRuns = certifications = 0;
  memset(discarded, 0, sizeof discarded);
  // With --time, search with bound 0, 1, 2, ... until the budget is spent.
  double deadline = O.timeSec > 0 ? now() + O.timeSec : 0;
  if (deadline && !O.randomRuns) O.bound = 0;
  Search r;
  int done = -2;     // largest bound searched completely
  bool hit = true;   // that search was cut off by its bound
  if (!O.checkpoint.empty()) {
    noteLayout();
    if (loadCheckpoint(t, r, deadline)) done = ckDone, hit = ckHit;
    signal(SIGINT, onStopSignal);
    signal(SIGTERM, onStopSignal);
  }
  for (;;) {
    ckDone = done, ckHit = hit;
    search(t, outFd, r, deadline);
    if (r.failed) {
      std::string out = readFd(outFd);
      printReport(*S, O, t.name, r.execs, out);
      writeJson(*S, O, t.name, r.execs, r.pruned, false, out);
      writeCoverage();
      return false;
    }
    if (!r.complete || S->random) break;
    done = O.bound;
    hit = S->boundHit && done >= 0;
    if (!hit || !deadline) break;
    ++O.bound;
  }
  bool complete = done != -2, exhaustive = complete && !hit && !S->capped && !r.pruned;
  if (done >= 0) O.bound = done;
  S->boundHit = !exhaustive;
  if (!S->random && r.pruned == r.execs) {
    printf("INCOMPLETE  %s  all %lu executions were cut off (%s); nothing was checked\n", t.name,
           (unsigned long)r.execs, S->msg);
    S->status = StBound;
    writeJson(*S, O, t.name, r.execs, r.pruned, complete, "");
    return false;
  }
  for (int i = 0; i < S->nreach; ++i)
    if (!S->reach[i].hit) {
      S->status = StAssert;
      S->failSrc = S->reach[i].src;
      S->nevents = 0;
      snprintf(S->msg, sizeof S->msg, "ADBG_REACHABLE(\"%s\") was never true in %lu executions%s", S->reach[i].name,
               (unsigned long)r.execs, exhaustive ? "" : " (the search was not exhaustive)");
      printReport(*S, O, t.name, r.execs, "");
      writeJson(*S, O, t.name, r.execs, r.pruned, done != -2, "");
      return false;
    }
  S->status = StOk;
  S->nevents = 0;
  std::string lim;
  std::vector<std::string> limits;
  auto add = [&](bool on, std::string s) {
    if (on) lim += (lim.empty() ? "" : ", ") + s, limits.push_back(s);
  };
  add(hit, std::to_string(done) + " preemptions");
  add(r.pruned, std::to_string(O.maxSteps) + " operations per execution (--max-steps)");
  add(S->capped & CapStale, std::to_string(O.staleRepeat) + " stale reads in a row (--stale-repeat)");
  add(S->capped & CapSpurious, std::to_string(O.spurious) + " spurious CAS failures or wakeups in a row (--spurious)");
  add(S->capped & CapSpin, std::to_string(kSpinCap) + " continued spin loop iterations");
  add(S->capped & CapFuture, std::to_string(kMaxFutureVals) + " values per location and " + std::to_string(kMaxRounds) +
                                 " rounds for later writes (--model " + O.model + ")");
  add(S->capped & CapPromise, std::to_string(O.promiseEvents) + " events with a later write's value unwritten (--promise-events)");
  add(S->capped & CapCert, std::to_string(kCertRuns) + " executions per certification (--model " + O.model + ")");
  add(S->capped & CapLateSync, "releases not promised (racy loads and loads over 16 bytes take no promises)");
  add(S->capped & CapUnconfirmed, "executions that crashed or timed out before a later write's value was written");
  std::string how = S->random ? "random sample"
                    : exhaustive ? "exhaustive"
                    : complete && !lim.empty() ? "exhaustive up to " + lim
                    : complete ? "not exhaustive"
                    : deadline ? "--time ran out, not exhaustive"
                    : "stopped at --max-execs, not exhaustive; " + std::to_string(r.redundant) +
                          " other runs discarded as already explored or invalid";
  if (deadline && done >= 0 && !exhaustive) how += "; --time ran out at " + std::to_string(done + 1);
  printf("PASS  %s  %lu executions (%s)", t.name, (unsigned long)r.execs, how.c_str());
  if (r.pruned) printf(", %lu pruned by --max-steps", (unsigned long)r.pruned);
  printf("\n");
  for (size_t k = 0; k < O.ignore.size(); ++k)
    if (S->ignored[k]) printf("      --ignore %s matched in %lu executions\n", O.ignore[k].c_str(), (unsigned long)S->ignored[k]);
  if (!O.hbA.empty())
    printf("      happens-before %s -> %s held in every execution (%lu checks)%s\n", O.hbA.c_str(), O.hbB.c_str(),
           (unsigned long)S->hbChecks, S->hbChecks ? "" : "  WARNING: B never executed");
  if (S->nondeterministic)
    printf("      WARNING: the test is not deterministic for a fixed schedule; results may be incomplete\n");
  // The search varies the latest choices first: cut off, it has barely varied the early ones.
  if (!S->random && !complete)
    printf("      WARNING: the search was cut off and varied mostly the executions' last choices; "
           "--random N samples them all\n");
  if (O.stats) {
    printf("      runs: %lu executions, %lu discarded, %lu certification runs for %lu certifications\n",
           (unsigned long)r.execs, (unsigned long)r.redundant, (unsigned long)certRuns, (unsigned long)certifications);
    std::sort(std::begin(discarded), std::end(discarded), [](auto &a, auto &b) { return a.n > b.n; });
    for (const Discarded &d : discarded)
      if (d.n) printf("        %lu discarded: %s\n", (unsigned long)d.n, d.why);
  }
  if (S->noutcomes && !O.quiet) {
    printf("      %u outcome%s%s:\n", S->noutcomes, S->noutcomes == 1 ? "" : "s",
           S->outcomesFull ? " (table full, more exist)" : "");
    for (uint32_t i = 0; i < S->noutcomes; ++i) {
      const Outcome &o = S->outcomes[i];
      printf("       ");
      for (uint32_t k = 0; k < o.n; ++k) printf(" %s=%lld;", o.names[k], (long long)o.vals[k]);
      printf("\n");
    }
  }
  if (O.cxx && O.promiseAnalysis && !O.quiet) {
    int n[3] = {};
    for (const AnalysedRead &a : S->analysed)
      if (a.src) ++n[a.bits & NotAnalysed ? 2 : a.bits & NoPromises];
    printf("      promise analysis: %d reads need no later writes' values, %d may, %d not covered\n", n[1], n[0], n[2]);
    for (const AnalysedRead &a : S->analysed)
      if (a.src && a.bits & NotAnalysed) printf("        not covered: %s: %s\n", a.src, whyUnanalysed(a.src));
  }
  writeJson(*S, O, t.name, r.execs, r.pruned, complete, "", &limits, &how);
  writeCoverage();
  return true;
}

} // namespace

// ---------------------------------------------------------------- instrumentation entry points

extern "C" {

void __adbg_register_test(const char *name, void (*fn)()) { tests().push_back({name, fn}); }

void __adbg_analysis(const char *const *tab, int n) {
  ++analysedModules;
  for (int i = 0; i < n; ++i) unanalysedWhy()[tab[2 * i]] = tab[2 * i + 1];
}

void __adbg_assert_fail(const char *msg, const char *src) {
  if (!checked()) { fprintf(stderr, "assertion failed: %s at %s\n", msg, src); abort(); }
  S->failEvent = logEv(EvAssert, Relaxed, nullptr, 0, 0, 0, src);
  finish(StAssert, src, "assertion failed: %s", msg);
}

void __adbg_reachable(const char *name, int hit, const char *src) {
  if (!S || S->certifying) return;
  // An execution with open promises counts only once they are kept.
  if (hit && !Promises.empty()) heldReach.push_back({name, src});
  markReach(name, src, hit && Promises.empty());
}

void __adbg_observe(const char *name, long long value) {
  if (!checked() || S->certifying) return;
  Outcome &o = S->obs;
  uint32_t k = std::find_if(o.names, o.names + o.n, [&](const char *s) { return !strcmp(s, name); }) - o.names;
  if (k == kMaxObs) return;
  if (k == o.n) o.names[o.n++] = name;
  o.vals[k] = value;
}

void __adbg_racy(int enter) {
  if (self) self->racy += enter ? 1 : -1;
}

} // extern "C"

// What an atomic access does with the value it reads.
struct ReadUse {
  enum { Load, Rmw, Cas } kind;
  uint64_t expected = 0;             // of a CAS
  const Spin::Retry *weak = nullptr; // of a weak CAS: its spurious failures so far
  bool writes(uint64_t v) const { return kind == Rmw || (kind == Cas && v == expected); }
};

struct ReadChoice {
  int w;       // the write read, -1: a promised value
  uint64_t val;
  int promise; // the open promise that gives val, -1: a new one
  bool writes; // an RMW, or a CAS that succeeds
};

// Chooses what the current access reads, after the promises H on L. A write
// that an RMW has read is not read by another.
static ReadChoice chooseRead(Loc &L, const std::vector<int> &H, const ReadUse &use, const char *src) {
  std::vector<ReadChoice> r;
  bool maySpurious = use.weak && use.weak->n < O.spurious;
  auto add = [&](int w, uint64_t v, int promise, bool taken) {
    bool writes = use.writes(v);
    if (writes && !taken) r.push_back({w, v, promise, true});
    if (!writes || maySpurious) r.push_back({w, v, promise, false});
  };
  auto c = candidates(L, src, [&](int w) { return use.kind != ReadUse::Rmw || !W[w].rmwTaken; });
  std::erase_if(c, [&](int w) { return !readFits(L, H, w); });
  // candidates has updated spin.now. A retry with nothing changed loses nothing.
  bool repeat = use.weak && use.weak->n && use.weak->at == self->spin.now;
  for (int w : c) {
    if (use.weak && !maySpurious && !repeat && W[w].val == use.expected) S->capped |= CapSpurious;
    add(w, W[w].val, -1, W[w].rmwTaken);
  }
  auto J = joinable(L, H, [&](int k) { return use.writes(Promises[k].val); });
  // A taken write can only be read without writing: a promise may still give its value.
  std::erase_if(c, [&](int w) { return use.writes(W[w].val) && W[w].rmwTaken; });
  for (uint64_t v : futureVals(L, H, c, J)) add(-1, v, -1, false);
  for (int j : J) add(-1, Promises[j].val, j, false);
  if (r.empty()) finish(StRedundant, nullptr, "no write fits the promises");
  return r[choose(r.size(), ChRead)];
}

// Performs the chosen read as event ev. Returns the promise read, or -1.
static int performRead(Loc &L, const std::vector<int> &H, const ReadChoice &c, int order, int ev, const char *src) {
  if (c.w < 0) return readPromise(L, H, c.promise, c.val, order, ev);
  boundBy(L, H, c.w);
  applyRead(L, c.w, order, ev, src);
  return -1;
}

extern "C" {

void __adbg_load(void *p, uint64_t n, int order, void *out, const char *src) {
  int bits = order >> kReadBitsShift;
  order &= 0xff;
  if (!checked()) { memcpy(out, p, n); return; }
  ntBefore((uintptr_t)p, n);
  sched(false);
  analysedRead(bits, src);
  hbPre(src);
  if (mixedLoad((uintptr_t)p, n, order, out, src)) return hbPost(src);
  Loc &L = atomicLoc((uintptr_t)p, n, src);
  access((uintptr_t)p, n, false, true, src);
  auto H = promisesBefore(L);
  auto c = chooseRead(L, H, {ReadUse::Load}, src);
  int ev = logEv(EvLoad, order, &L, (uintptr_t)p, n, c.val, src);
  performRead(L, H, c, order, ev, src);
  opDone();
  fromVal(out, c.val, n);
  hbPost(src);
}

void __adbg_store(void *p, uint64_t n, int order, void *in, const char *src) {
  if (!checked()) { memcpy(p, in, n); return; }
  if (order != SeqCst) ntBefore((uintptr_t)p, n); // x86: seq_cst stores are XCHG
  sched(order == SeqCst);
  hbPre(src);
  Loc &L = atomicLoc((uintptr_t)p, n, src);
  access((uintptr_t)p, n, true, true, src);
  uint64_t v = toVal(in, n);
  int ev = logEv(EvStore, order, &L, (uintptr_t)p, n, v, src);
  insertWrite(L, v, order, ev, -1);
  opDone();
  hbPost(src);
}

static uint64_t rmwApply(int op, uint64_t old, uint64_t v, int n) {
  auto sx = [n](uint64_t x) { int s = 64 - 8 * n; return (int64_t)(x << s) >> s; };
  auto fp = [&](auto f) -> uint64_t {
    if (n == 4) { float a, b; uint32_t o = old, w = v; memcpy(&a, &o, 4); memcpy(&b, &w, 4); float r = f(a, b); uint32_t x; memcpy(&x, &r, 4); return x; }
    if (n != 8) finish(StError, nullptr, "unsupported atomic arithmetic on a %d-byte floating-point type", n);
    double a, b, r; memcpy(&a, &old, 8); memcpy(&b, &v, 8); r = f(a, b); uint64_t x; memcpy(&x, &r, 8); return x;
  };
  switch (op) {
  case RmwXchg: return v;
  case RmwAdd: return old + v;
  case RmwSub: return old - v;
  case RmwAnd: return old & v;
  case RmwNand: return ~(old & v);
  case RmwOr: return old | v;
  case RmwXor: return old ^ v;
  case RmwMax: return sx(old) > sx(v) ? old : v;
  case RmwMin: return sx(old) < sx(v) ? old : v;
  case RmwUMax: return mask(old, n) > mask(v, n) ? old : v;
  case RmwUMin: return mask(old, n) < mask(v, n) ? old : v;
  case RmwFAdd: return fp([](auto a, auto b) { return a + b; });
  case RmwFSub: return fp([](auto a, auto b) { return a - b; });
  case RmwFMax: return fp([](auto a, auto b) { return a > b ? a : b; });
  case RmwFMin: return fp([](auto a, auto b) { return a < b ? a : b; });
  }
  finish(StError, nullptr, "unsupported atomic read-modify-write operation %d", op);
}

void __adbg_rmw(void *p, uint64_t n, int op, int order, void *in, void *out, const char *src) {
  int bits = order >> kReadBitsShift;
  order &= 0xff;
  if (n > 8 && op != RmwXchg) finish(StError, src, "unsupported %lu-byte atomic read-modify-write", (unsigned long)n);
  if (!checked()) {
    if (n > 8) { memcpy(out, p, n); memcpy(p, in, n); return; }
    uint64_t v = 0, old = 0;
    memcpy(&v, in, n);
    memcpy(&old, p, n);
    uint64_t nv = rmwApply(op, old, v, n);
    memcpy(p, &nv, n);
    memcpy(out, &old, n);
    return;
  }
  uint64_t v = toVal(in, n);
  sched();
  analysedRead(bits, src);
  hbPre(src);
  Loc &L = atomicLoc((uintptr_t)p, n, src);
  access((uintptr_t)p, n, true, true, src);
  auto H = promisesBefore(L);
  auto c = chooseRead(L, H, {ReadUse::Rmw}, src);
  uint64_t nv = mask(rmwApply(op, c.val, v, n), n);
  int ev = logEv(EvRmw, order, &L, (uintptr_t)p, n, nv, src);
  S->events[ev].old = c.val;
  int promise = performRead(L, H, c, order, ev, src);
  insertWrite(L, nv, order, ev, c.w, false, promise);
  opDone();
  fromVal(out, c.val, n);
  hbPost(src);
}

int __adbg_cas(void *p, uint64_t n, int succ, int fail, int weak, void *expp, void *desp, void *out, const char *src) {
  int bits = succ >> kReadBitsShift;
  succ &= 0xff;
  if (!checked()) {
    bool ok = !memcmp(p, expp, n);
    memmove(out, p, n);
    if (ok) memcpy(p, desp, n);
    return ok;
  }
  uint64_t e = toVal(expp, n), d = toVal(desp, n);
  sched();
  analysedRead(bits, src);
  hbPre(src);
  Loc &L = atomicLoc((uintptr_t)p, n, src);
  auto &sp = self->spin.spurious[src];
  auto H = promisesBefore(L);
  auto c = chooseRead(L, H, {ReadUse::Cas, e, weak ? &sp : nullptr}, src);
  bool ok = c.writes;
  sp = {!ok && c.val == e ? sp.n + 1 : 0, self->spin.now};
  if (sp.n) idleRounds = 0, self->spin.idle.clear(); // the retry may succeed: progress
  access((uintptr_t)p, n, ok, true, src);
  int order = ok ? succ : fail, ev = logEv(ok ? EvRmw : EvCasFail, order, &L, (uintptr_t)p, n, ok ? d : c.val, src);
  S->events[ev].pair |= ok && O.mca && O.rmwPairs == RmwPairsCas;
  S->events[ev].old = c.val;
  int promise = performRead(L, H, c, order, ev, src);
  if (ok) insertWrite(L, d, succ, ev, c.w, false, promise);
  opDone();
  fromVal(out, c.val, n);
  hbPost(src);
  return ok;
}

void __adbg_name(void *p, uint64_t n, const char *name) { nameObject((uintptr_t)p, n, name); }

void __adbg_fence(int order, const char *src) {
  if (!checked()) { __atomic_thread_fence(__ATOMIC_SEQ_CST); return; }
  if (order != SeqCst) ntBefore(0, 0);
  sched(order == SeqCst);
  hbPre(src);
  Thread &t = *self;
  int ev = logEv(EvFence, order, nullptr, 0, 0, 0, src);
  if (isAcq(order)) {
    t.vc.join(t.pendAcq);
    S->events[ev].sync = t.pendRelEv;
    t.pendRelEv = -1;
  }
  if (isRel(order)) {
    t.fenceRel = t.vc;
    t.fenceRelEv = ev;
    t.vc.c[t.id]++;
  }
  opDone();
  hbPost(src);
}

void __adbg_read(void *p, uint64_t n, void *out, const char *src) {
  if (!checked()) { memcpy(out, p, n); return; }
  ntBefore((uintptr_t)p, n);
  if (self->racy) racyRead((uintptr_t)p, n, (uint8_t *)out, src);
  else plainRead((uintptr_t)p, n, out, src);
}

void __adbg_write(void *p, uint64_t n, void *in, const char *src) {
  if (!checked()) { memcpy(p, in, n); return; }
  ntBefore((uintptr_t)p, n);
  if (self->racy) racyWrite((uintptr_t)p, n, (const uint8_t *)in, src);
  else plainWrite((uintptr_t)p, n, in, src);
}

// A non-temporal store (MOVNT*): see ntPerform.
void __adbg_write_nt(void *p, uint64_t n, void *in, const char *src) {
  if (!checked() || O.ntPlain) return __adbg_write(p, n, in, src);
  self->nt.push_back({(uintptr_t)p, std::vector<uint8_t>((uint8_t *)in, (uint8_t *)in + n), src, self->racy > 0});
}

// SFENCE: the thread's non-temporal stores land.
void __adbg_sfence(const char *) {
  if (!checked()) { __builtin_ia32_sfence(); return; }
  ntDrain();
}

void __adbg_memcpy(void *dst, void *srcp, uint64_t n, int shared, const char *src) {
  if (!checked() || n == 0) { memmove(dst, srcp, n); return; }
  ntBefore((uintptr_t)srcp, n, (uintptr_t)dst, n);
  std::vector<uint8_t> buf(n);
  if (!(shared & SharedSrc)) memcpy(buf.data(), srcp, n);
  else if (self->racy) racyRead((uintptr_t)srcp, n, buf.data(), src);
  else plainRead((uintptr_t)srcp, n, buf.data(), src);
  if (!(shared & SharedDst)) memcpy(dst, buf.data(), n);
  else if (self->racy) racyWrite((uintptr_t)dst, n, buf.data(), src, true);
  else plainWrite((uintptr_t)dst, n, buf.data(), src);
}

void __adbg_memset(void *dst, int v, uint64_t n, const char *src) {
  if (!checked() || n == 0) { memset(dst, v, n); return; }
  ntBefore((uintptr_t)dst, n);
  std::vector<uint8_t> buf(n, (uint8_t)v);
  if (self->racy) racyWrite((uintptr_t)dst, n, buf.data(), src, true);
  else plainWrite((uintptr_t)dst, n, buf.data(), src);
}

// A plain read or write of a range, without the data (e.g. by strlen).
void __adbg_access(void *p, uint64_t n, int write, const char *src) {
  if (!checked() || !n || self->racy) return;
  ntBefore((uintptr_t)p, n);
  hbPre(src);
  access((uintptr_t)p, n, write, false, src);
  hbPost(src);
}

void __adbg_alloc(void *p, uint64_t n) {
  if (!checked() || !p) return;
  Blocks.erase(Blocks.lower_bound((uintptr_t)p), Blocks.lower_bound((uintptr_t)p + n));
  Blocks[(uintptr_t)p] = {(uintptr_t)p + n, self->id, self->nallocs++};
  // New memory, though it may have been freed where nothing is instrumented
  // (libstdc++ frees exception objects).
  eraseRange((uintptr_t)p, n);
}

void __adbg_free(void *p) {
  if (!checked() || !p) return;
  // The bytes allocated; malloc's usable size for blocks from elsewhere.
  auto it = Blocks.find((uintptr_t)p);
  size_t n = it != Blocks.end() ? it->second.end - it->first : malloc_usable_size(p);
  ntBefore((uintptr_t)p, n);
  access((uintptr_t)p, n, true, false, self->lastSrc);
  // --graphs: the storage ends here, and a later allocation of it is a new
  // object ([new.delete.dataraces]).
  if (!O.graphs.empty()) logEv(EvFree, Relaxed, nullptr, (uintptr_t)p, n, 0, self->lastSrc);
  eraseRange((uintptr_t)p, n);
}

// ---------------------------------------------------------------- pthread interposition

int pthread_create(pthread_t *th, const pthread_attr_t *attr, void *(*fn)(void *), void *arg) {
  if (!active()) return REAL(pthread_create)(th, attr, fn, arg);
  sched(true, true);
  if (nthreads >= kMaxThreads) finish(StError, self->lastSrc, "more than %d threads", kMaxThreads);
  checkAnalysis(self->id, S->nevents, self->lastSrc, "it starts a thread");
  Thread *n = new Thread;
  n->id = nthreads;
  n->vc = self->vc;
  n->vc.c[n->id] = 1;
  n->inEv = self->inEv;
  n->dep = self->dep;
  n->fn = fn;
  n->arg = arg;
  n->spawnEv = logEv(EvSpawn, Release, nullptr, 0, 0, 0, self->lastSrc);
  n->dep.c[self->id] = n->spawnEv + 1;
  S->events[n->spawnEv].other = n->id;
  T[nthreads++] = n;
  S->spawners[n->id] |= 1u << self->id;
  n->lin = mix(self->lin, ++self->nspawned);
  if (soloMask >> self->id & 1) soloMask = n->lin == S->certReq.lin ? 1 << n->id : soloMask | 1 << n->id;
  n->branched = true;
  for (Promise &p : Promises) certifyFor(p, n->id);
  self->vc.c[self->id]++;
  int r = REAL(pthread_create)(&n->handle, attr, trampoline, n);
  *th = n->handle;
  if (oneKernelThread && !r) waitWhile(&n->saved, 0);
  return r;
}

int pthread_key_create(pthread_key_t *key, void (*dtor)(void *)) {
  int r = REAL(pthread_key_create)(key, dtor);
  if (r == 0 && *key < PTHREAD_KEYS_MAX) keyDtors[*key].store(dtor, std::memory_order_release);
  return r;
}

int pthread_key_delete(pthread_key_t key) {
  if (key < PTHREAD_KEYS_MAX) keyDtors[key].store(nullptr, std::memory_order_release);
  return REAL(pthread_key_delete)(key);
}

int pthread_join(pthread_t th, void **ret) {
  Thread *t = active() ? byHandle(th) : nullptr;
  if (!t) return REAL(pthread_join)(th, ret);
  self->joining = t->id;
  sched(true, true);
  self->joining = -1;
  while (t->st != Finished) block(WJoin, nullptr, t->id);
  self->vc.join(t->vc);
  self->dep.join(t->dep);
  self->dep.c[t->id] = t->endEv + 1;
  t->joined = true;
  if (t->prunedEv >= 0 && self->prunedEv < 0) self->prunedEv = S->nevents;
  int ev = logEv(EvJoin, Acquire, nullptr, 0, 0, 0, self->lastSrc);
  S->events[ev].sync = t->endEv;
  S->events[ev].other = t->id;
  if (ret) *ret = t->ret;
  return 0;
}

void pthread_exit(void *ret) {
  if (active()) self->ret = ret;
  ((void (*)(void *))dlsym(RTLD_NEXT, "pthread_exit"))(ret);
  __builtin_unreachable();
}

int pthread_mutex_lock(pthread_mutex_t *m) {
  if (!active()) return REAL(pthread_mutex_lock)(m);
  sched();
  return mutexLock(m, self->lastSrc, isRecursive(m));
}

int pthread_mutex_trylock(pthread_mutex_t *m) {
  if (!active()) return REAL(pthread_mutex_trylock)(m);
  sched();
  return mutexLock(m, self->lastSrc, isRecursive(m), true);
}

int pthread_mutex_clocklock(pthread_mutex_t *m, clockid_t clk, const struct timespec *abs) {
  if (!active()) return REAL(pthread_mutex_clocklock)(m, clk, abs);
  sched();
  return mutexLock(m, self->lastSrc, isRecursive(m), false, abs, clk);
}

int pthread_mutex_timedlock(pthread_mutex_t *m, const struct timespec *abs) {
  if (!active()) return REAL(pthread_mutex_timedlock)(m, abs);
  sched();
  return mutexLock(m, self->lastSrc, isRecursive(m), false, abs, CLOCK_REALTIME);
}

int pthread_spin_lock(pthread_spinlock_t *l) {
  if (!active()) return REAL(pthread_spin_lock)(l);
  sched();
  return mutexLock((const void *)l, self->lastSrc);
}

int pthread_spin_trylock(pthread_spinlock_t *l) {
  if (!active()) return REAL(pthread_spin_trylock)(l);
  sched();
  return mutexLock((const void *)l, self->lastSrc, false, true);
}

int pthread_spin_unlock(pthread_spinlock_t *l) {
  if (!active()) return REAL(pthread_spin_unlock)(l);
  sched();
  mutexUnlock((const void *)l, self->lastSrc);
  return 0;
}

// Reader-writer locks (std::shared_mutex). Readers synchronize with earlier
// writers, writers with earlier readers and writers.
struct RwState {
  int writer = -1, readers = 0;
  VC wrel, rrel;
  int relEv = -1;
};
std::unordered_map<const void *, RwState> Rw;

static int rwLock(pthread_rwlock_t *l, bool write, bool tryOnly, const timespec *abs = nullptr,
                  clockid_t clk = CLOCK_REALTIME) {
  sched();
  RwState &R = Rw[l];
  while (R.writer != -1 || (write && R.readers)) {
    if (R.writer == self->id) return EDEADLK;
    if (tryOnly) return EBUSY;
    if (blockUntil(WMutex, l, abs, clk)) return ETIMEDOUT;
  }
  if (write) {
    R.writer = self->id;
    self->vc.join(R.rrel);
  } else ++R.readers;
  self->vc.join(R.wrel);
  int ev = logEv(EvLock, Acquire, nullptr, (uintptr_t)l, sizeof *l, write, self->lastSrc);
  S->events[ev].sync = R.relEv;
  S->events[ev].shared = !write;
  return 0;
}

#define RWLOCK(name, ...) \
  int pthread_rwlock_##name(pthread_rwlock_t *l) { \
    if (!active()) return REAL(pthread_rwlock_##name)(l); \
    return rwLock(l, __VA_ARGS__); \
  }
RWLOCK(rdlock, false, false)
RWLOCK(wrlock, true, false)
RWLOCK(tryrdlock, false, true)
RWLOCK(trywrlock, true, true)
#undef RWLOCK

int pthread_rwlock_timedrdlock(pthread_rwlock_t *l, const struct timespec *abs) {
  if (!active()) return REAL(pthread_rwlock_timedrdlock)(l, abs);
  return rwLock(l, false, false, abs);
}
int pthread_rwlock_timedwrlock(pthread_rwlock_t *l, const struct timespec *abs) {
  if (!active()) return REAL(pthread_rwlock_timedwrlock)(l, abs);
  return rwLock(l, true, false, abs);
}
int pthread_rwlock_clockrdlock(pthread_rwlock_t *l, clockid_t clk, const struct timespec *abs) {
  if (!active()) return REAL(pthread_rwlock_clockrdlock)(l, clk, abs);
  return rwLock(l, false, false, abs, clk);
}
int pthread_rwlock_clockwrlock(pthread_rwlock_t *l, clockid_t clk, const struct timespec *abs) {
  if (!active()) return REAL(pthread_rwlock_clockwrlock)(l, clk, abs);
  return rwLock(l, true, false, abs, clk);
}

int pthread_rwlock_unlock(pthread_rwlock_t *l) {
  if (!active()) return REAL(pthread_rwlock_unlock)(l);
  sched();
  RwState &R = Rw[l];
  int ev = logEv(EvUnlock, Release, nullptr, (uintptr_t)l, sizeof *l, 0, self->lastSrc);
  if (R.writer == self->id) {
    R.writer = -1;
    R.wrel = self->vc;
    R.relEv = ev;
  } else if (R.readers) {
    S->events[ev].shared = true;
    --R.readers;
    R.rrel.join(self->vc);
  }
  self->vc.c[self->id]++;
  wakeWaiters(l);
  return 0;
}

// One-time initialization: pthread_once (std::call_once) and function-local
// statics. Callers that find it done synchronize with its completion.
struct OnceState {
  int state = 0, owner = -1; // 0 not run, 1 running, 2 done
  VC rel;
  int relEv = -1;
};
std::unordered_map<const void *, OnceState> Once;

// True if the caller must run the initialization.
static bool onceBegin(const void *o, const char *src) {
  sched();
  OnceState &Ob = Once[o];
  while (Ob.state == 1) {
    if (Ob.owner == self->id) finish(StDeadlock, src, "T%d recursively runs a one-time initialization", self->id);
    block(WMutex, o, -1);
  }
  if (Ob.state == 2) {
    self->vc.join(Ob.rel);
    int ev = logEv(EvLock, Acquire, nullptr, (uintptr_t)o, 1, 0, src);
    S->events[ev].sync = Ob.relEv;
    return false;
  }
  Ob.state = 1;
  Ob.owner = self->id;
  return true;
}

static void onceEnd(const void *o, bool done, const char *src) {
  OnceState &Ob = Once[o];
  Ob.state = done ? 2 : 0;
  Ob.owner = -1;
  if (done) {
    Ob.relEv = logEv(EvUnlock, Release, nullptr, (uintptr_t)o, 1, 0, src);
    Ob.rel = self->vc;
    self->vc.c[self->id]++;
  }
  wakeWaiters(o);
}

int pthread_once(pthread_once_t *o, void (*fn)()) {
  if (!active()) return REAL(pthread_once)(o, fn);
  // *o is as in glibc: 0 for a new object, 2 once done. Done without a record
  // here: it ran before the test.
  constexpr int kDone = 2;
  if (*o == 0) { if (auto it = Once.find(o); it != Once.end() && it->second.state == 2) Once.erase(it); }
  else if (*o == kDone && !Once.count(o)) return 0;
  const char *src = self->lastSrc;
  if (onceBegin(o, src)) {
    try { fn(); } catch (...) { onceEnd(o, false, src); throw; }
    *o = kDone;
    onceEnd(o, true, src);
  }
  return 0;
}

// The compiler's inline check of a static's guard byte is an instrumented
// acquire load; the release below makes it see the static as initialized.
int __cxa_guard_acquire(int64_t *g) {
  if (!active()) return REAL(__cxa_guard_acquire)(g);
  return onceBegin(g, self->lastSrc);
}

void __cxa_guard_release(int64_t *g) {
  if (!active()) return REAL(__cxa_guard_release)(g);
  uint8_t one = 1;
  __adbg_store(g, 1, Release, &one, self->lastSrc);
  onceEnd(g, true, self->lastSrc);
}

void __cxa_guard_abort(int64_t *g) {
  if (!active()) return REAL(__cxa_guard_abort)(g);
  onceEnd(g, false, self->lastSrc);
}

// Semaphores. A wait synchronizes with all earlier posts.
struct SemState {
  int64_t value = 0;
  VC rel;
  int relEv = -1;
};
std::unordered_map<const void *, SemState> Sem;

static SemState &semOf(sem_t *s) {
  auto it = Sem.find(s);
  if (it == Sem.end()) {
    int v = 0;
    REAL(sem_getvalue)(s, &v);
    it = Sem.emplace(s, SemState{v, {}, -1}).first;
  }
  return it->second;
}

int sem_init(sem_t *s, int pshared, unsigned v) {
  int r = REAL(sem_init)(s, pshared, v);
  if (active()) Sem[s] = SemState{v, {}, -1};
  return r;
}

int sem_post(sem_t *s) {
  if (!active()) return REAL(sem_post)(s);
  sched();
  SemState &X = semOf(s);
  ++X.value;
  X.relEv = logEv(EvUnlock, Release, nullptr, (uintptr_t)s, sizeof *s, X.value, self->lastSrc);
  X.rel.join(self->vc);
  self->vc.c[self->id]++;
  wakeWaiters(s);
  return 0;
}

static int semWait(sem_t *s, bool tryOnly, const timespec *abs, clockid_t clk) {
  sched();
  SemState &X = semOf(s);
  while (X.value == 0) {
    if (tryOnly) { errno = EAGAIN; return -1; }
    if (blockUntil(WMutex, s, abs, clk)) { errno = ETIMEDOUT; return -1; }
  }
  --X.value;
  self->vc.join(X.rel);
  int ev = logEv(EvLock, Acquire, nullptr, (uintptr_t)s, sizeof *s, X.value, self->lastSrc);
  S->events[ev].sync = X.relEv;
  return 0;
}

int sem_wait(sem_t *s) {
  if (!active()) return REAL(sem_wait)(s);
  return semWait(s, false, nullptr, CLOCK_REALTIME);
}
int sem_trywait(sem_t *s) {
  if (!active()) return REAL(sem_trywait)(s);
  return semWait(s, true, nullptr, CLOCK_REALTIME);
}
int sem_timedwait(sem_t *s, const struct timespec *abs) {
  if (!active()) return REAL(sem_timedwait)(s, abs);
  return semWait(s, false, abs, CLOCK_REALTIME);
}
int sem_clockwait(sem_t *s, clockid_t clk, const struct timespec *abs) {
  if (!active()) return REAL(sem_clockwait)(s, clk, abs);
  return semWait(s, false, abs, clk);
}
int sem_getvalue(sem_t *s, int *v) {
  if (!active()) return REAL(sem_getvalue)(s, v);
  *v = semOf(s).value;
  return 0;
}

int clock_gettime(clockid_t c, struct timespec *ts) {
  if (!active() || c < 0 || c >= kClocks || c == CLOCK_PROCESS_CPUTIME_ID || c == CLOCK_THREAD_CPUTIME_ID)
    return REAL(clock_gettime)(c, ts);
  static thread_local uint32_t lastEv = ~0u;
  if (lastEv == S->nevents) vclock += 1000000;
  lastEv = S->nevents;
  int64_t t = clockNow(c);
  ts->tv_sec = t / 1000000000;
  ts->tv_nsec = t % 1000000000;
  return 0;
}

int pthread_mutex_unlock(pthread_mutex_t *m) {
  if (!active()) return REAL(pthread_mutex_unlock)(m);
  sched();
  mutexUnlock(m, self->lastSrc);
  return 0;
}

// Whether the current wait on obj returns spuriously: up to --spurious times in a row.
static bool spuriousWake(const void *obj) {
  auto &sp = self->spin.spurious[obj];
  bool spurious = false;
  if (sp.n < O.spurious) spurious = choose(2, ChWake) == 1;
  else if (sp.at != self->spin.now) S->capped |= CapSpurious;
  sp = {spurious ? sp.n + 1 : 0, self->spin.now};
  return spurious;
}

static int condWait(pthread_cond_t *c, pthread_mutex_t *m, const timespec *abs, clockid_t clk) {
  sched();
  const char *src = self->lastSrc;
  Thread &t = *self;
  t.spin.now.stack = stackHash();
  mutexUnlock(m, src);
  int ev = logEv(EvWait, Relaxed, nullptr, (uintptr_t)c, 0, 0, src);
  bool spurious = spuriousWake(c);
  bool timeout = !spurious && blockUntil(WCond, c, abs, clk);
  S->events[ev].old = timeout;
  mutexLock(m, src, isRecursive(m));
  return timeout ? ETIMEDOUT : 0;
}

int pthread_cond_wait(pthread_cond_t *c, pthread_mutex_t *m) {
  if (!active()) return REAL_COND(pthread_cond_wait)(c, m);
  return condWait(c, m, nullptr, CLOCK_REALTIME);
}

int pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *ts) {
  if (!active()) return REAL_COND(pthread_cond_timedwait)(c, m, ts);
  return condWait(c, m, ts, c->__data.__wrefs & 2 ? CLOCK_MONOTONIC : CLOCK_REALTIME);
}

int pthread_cond_clockwait(pthread_cond_t *c, pthread_mutex_t *m, clockid_t clk, const struct timespec *ts) {
  if (!active())
    return REAL(pthread_cond_clockwait)(c, m, clk, ts);
  return condWait(c, m, ts, clk);
}

static void condNotify(pthread_cond_t *c, bool all) {
  sched();
  std::vector<Thread *> ws;
  for (int i = 0; i < nthreads; ++i)
    if (T[i]->st == Blocked && T[i]->wait == WCond && T[i]->waitObj == c) ws.push_back(T[i]);
  logEv(EvNotify, Relaxed, nullptr, (uintptr_t)c, 0, ws.size(), self->lastSrc);
  if (ws.empty()) return;
  if (all) for (Thread *t : ws) wake(t);
  else wake(ws[choose(ws.size(), ChWake)]);
  progress();
}

int pthread_cond_signal(pthread_cond_t *c) {
  if (!active()) return REAL_COND(pthread_cond_signal)(c);
  condNotify(c, false);
  return 0;
}

int pthread_cond_broadcast(pthread_cond_t *c) {
  if (!active()) return REAL_COND(pthread_cond_broadcast)(c);
  condNotify(c, true);
  return 0;
}

// C11 threads. glibc's types are the pthread ones, and its functions call
// pthread's without passing through the ones above.
static int c11(int r) { return r == 0 ? thrd_success : r == EBUSY ? thrd_busy : r == ETIMEDOUT ? thrd_timedout : thrd_error; }
static pthread_mutex_t *mtx(mtx_t *m) { return (pthread_mutex_t *)m; }
static pthread_cond_t *cnd(cnd_t *c) { return (pthread_cond_t *)c; }
// As in glibc, the int result is returned in the register of a pointer result.
int thrd_create(thrd_t *t, thrd_start_t fn, void *arg) { return c11(pthread_create(t, nullptr, (void *(*)(void *))(void *)fn, arg)); }
int thrd_join(thrd_t t, int *res) {
  void *r;
  int e = pthread_join(t, &r);
  if (res && !e) *res = (int)(intptr_t)r;
  return c11(e);
}
void thrd_exit(int res) { pthread_exit((void *)(intptr_t)res); }
int mtx_lock(mtx_t *m) { return c11(pthread_mutex_lock(mtx(m))); }
int mtx_trylock(mtx_t *m) { return c11(pthread_mutex_trylock(mtx(m))); }
int mtx_timedlock(mtx_t *m, const struct timespec *abs) { return c11(pthread_mutex_timedlock(mtx(m), abs)); }
int mtx_unlock(mtx_t *m) { return c11(pthread_mutex_unlock(mtx(m))); }
int cnd_wait(cnd_t *c, mtx_t *m) { return c11(pthread_cond_wait(cnd(c), mtx(m))); }
int cnd_timedwait(cnd_t *c, mtx_t *m, const struct timespec *abs) { return c11(pthread_cond_timedwait(cnd(c), mtx(m), abs)); }
int cnd_signal(cnd_t *c) { return c11(pthread_cond_signal(cnd(c))); }
int cnd_broadcast(cnd_t *c) { return c11(pthread_cond_broadcast(cnd(c))); }
void call_once(once_flag *o, void (*fn)()) { pthread_once((pthread_once_t *)o, fn); }
int tss_create(tss_t *key, tss_dtor_t dtor) { return c11(pthread_key_create(key, dtor)); }
void tss_delete(tss_t key) { pthread_key_delete(key); }

#define UNSUPPORTED(name, params, ...) \
  int name params { \
    if (active()) finish(StError, self->lastSrc, #name " is not supported"); \
    return REAL(name)(__VA_ARGS__); \
  }
UNSUPPORTED(pthread_barrier_wait, (pthread_barrier_t *b), b)
UNSUPPORTED(pthread_cancel, (pthread_t t), t)
UNSUPPORTED(pthread_tryjoin_np, (pthread_t t, void **r), t, r)
UNSUPPORTED(pthread_timedjoin_np, (pthread_t t, void **r, const struct timespec *abs), t, r, abs)
UNSUPPORTED(pthread_clockjoin_np, (pthread_t t, void **r, clockid_t c, const struct timespec *abs), t, r, c, abs)
#undef UNSUPPORTED

// Futexes, used by std::atomic::wait/notify and through them by std::latch,
// std::barrier and std::counting_semaphore. Results and errors are those of
// Linux. PI futexes and the futex2 system calls are not supported.
//
// The kernel runs a full barrier (smp_mb) before reading *addr in wait, before
// looking for waiters in wake, and at the start of requeue. It is modeled as a
// seq_cst fence. Wait reads *addr and queues the thread under a lock that the
// other operations also take, so no other thread runs in between.
// A wait after a wake reads the newest write to *addr that the wake saw, or a
// newer one. This is because wait adds itself to a waiter count before its
// barrier, and wake checks that count after its own.

// abs: absolute deadline on clk, or null.
// The wait may also return 0 spuriously, up to --spurious times in a row:
// futex(2) tells callers to expect that.
static long futexWait(int *addr, int val, const timespec *abs, clockid_t clk, uint32_t bits, bool priv) {
  Thread &t = *self;
  const char *src = t.lastSrc;
  __adbg_fence(SeqCst, src);
  int cur;
  futexTid = t.id, futexInWait = true;
  __adbg_load(addr, 4, Relaxed, &cur, src);
  futexTid = -1, futexInWait = false;
  int ev = logEv(EvWait, Relaxed, nullptr, (uintptr_t)addr, 4, val, src);
  if (cur != val) { errno = EAGAIN; return -1; }
  t.spin.now.stack = stackHash();
  if (spuriousWake(addr)) return 0;
  t.futexBits = bits, t.futexPrivate = priv;
  if (blockUntil(WFutex, addr, abs, clk)) { S->events[ev].old = 1; errno = ETIMEDOUT; return -1; }
  return 0;
}

// A later wait on addr sees what the current thread sees now.
static void futexSaw(int *addr) {
  auto l = Locs.find((uintptr_t)addr);
  if (l == Locs.end()) return;
  Loc &L = *l->second;
  int w = L.mo[lowBound(L, *self)];
  auto [it, fresh] = futexSeen.emplace((uintptr_t)addr, w);
  if (!fresh && pos(L, w) > pos(L, it->second)) it->second = w;
}

// Threads waiting on addr. Private and shared waits do not see each other.
static std::vector<Thread *> futexWaiters(int *addr, uint32_t bits, bool priv) {
  std::vector<Thread *> ws;
  for (int i = 0; i < nthreads; ++i)
    if (T[i]->st == Blocked && T[i]->wait == WFutex && T[i]->waitObj == addr && T[i]->futexPrivate == priv && T[i]->futexBits & bits)
      ws.push_back(T[i]);
  return ws;
}

// Wakes n of the threads, or all if there are fewer. With `to`, moves them
// there instead. Returns how many.
static int futexPick(std::vector<Thread *> &ws, int n, int *to = nullptr) {
  int k = 0;
  for (; !ws.empty() && k < n; ++k) {
    size_t i = (size_t)(n - k) >= ws.size() ? 0 : choose(ws.size(), ChWake);
    if (to) ws[i]->waitObj = to;
    else wake(ws[i]);
    ws.erase(ws.begin() + i);
  }
  return k;
}

// Wakes n threads, but at least one, as the kernel does.
static int futexWakeQueue(int *addr, int n, uint32_t bits, bool priv) {
  futexSaw(addr);
  auto ws = futexWaiters(addr, bits, priv);
  logEv(EvNotify, Relaxed, nullptr, (uintptr_t)addr, 4, ws.size(), self->lastSrc);
  int woken = futexPick(ws, std::max(n, 1));
  if (woken) progress();
  return woken;
}

// Wakes nWake waiters of a and moves nMove others to b. If cmp is set, only
// if *a == *cmp.
static long futexRequeue(int *a, int *b, int nWake, int nMove, const int *cmp, bool priv) {
  const char *src = self->lastSrc;
  __adbg_fence(SeqCst, src);
  if (cmp) {
    int cur;
    futexTid = self->id;
    __adbg_load(a, 4, Relaxed, &cur, src);
    futexTid = -1;
    if (cur != *cmp) { errno = EAGAIN; return -1; }
  }
  futexSaw(a), futexSaw(b);
  auto ws = futexWaiters(a, ~0u, priv);
  logEv(EvNotify, Relaxed, nullptr, (uintptr_t)a, 4, ws.size(), src);
  int n = futexPick(ws, nWake);
  n += futexPick(ws, nMove, b);
  if (n) progress();
  return n;
}

// Changes *b as op says, wakes waiters of a, and wakes waiters of b if b's old
// value compares as op says. The kernel's atomic operation is a full barrier
// for what follows it.
static long futexWakeOp(int *a, int *b, int nA, int nB, uint32_t op, bool priv) {
  auto sx12 = [](uint32_t x) { return (int)(x << 20) >> 20; };
  int kind = op >> 28 & 7, cmp = op >> 24 & 15, arg = sx12(op >> 12), cmparg = sx12(op), old;
  if (op >> 31) arg = 1 << (arg & 31);
  if (kind > FUTEX_OP_XOR) { errno = ENOSYS; return -1; }
  if (kind == FUTEX_OP_ANDN) arg = ~arg;
  constexpr int kRmw[] = {0, 1, 5, 3, 6}; // llvm::AtomicRMWInst::BinOp
  const char *src = self->lastSrc;
  sched();
  futexTid = self->id;
  __adbg_rmw(b, 4, kRmw[kind], SeqCst, &arg, &old, src);
  __adbg_fence(SeqCst, src);
  futexTid = -1;
  if (cmp > FUTEX_OP_CMP_GE) { errno = ENOSYS; return -1; }
  bool hit = cmp == FUTEX_OP_CMP_EQ ? old == cmparg : cmp == FUTEX_OP_CMP_NE ? old != cmparg :
             cmp == FUTEX_OP_CMP_LT ? old < cmparg : cmp == FUTEX_OP_CMP_LE ? old <= cmparg :
             cmp == FUTEX_OP_CMP_GT ? old > cmparg : old >= cmparg;
  int n = futexWakeQueue(a, nA, ~0u, priv);
  if (hit) n += futexWakeQueue(b, nB, ~0u, priv);
  else futexSaw(b);
  return n;
}

static long futexCall(int *addr, int op, int val, const timespec *ts, int *addr2, uint32_t val3) {
  int cmd = op & FUTEX_CMD_MASK, val2 = (int)(intptr_t)ts;
  bool priv = op & FUTEX_PRIVATE_FLAG, realtime = op & FUTEX_CLOCK_REALTIME;
  bool waits = cmd == FUTEX_WAIT || cmd == FUTEX_WAIT_BITSET, moves = cmd == FUTEX_REQUEUE || cmd == FUTEX_CMP_REQUEUE;
  auto fail = [](int e) { errno = e; return -1L; };
  if (!waits && !moves && cmd != FUTEX_WAKE && cmd != FUTEX_WAKE_BITSET && cmd != FUTEX_WAKE_OP)
    finish(StError, self->lastSrc, "futex operation %d is not supported", cmd);
  if (waits && ts && (ts->tv_sec < 0 || (unsigned long)ts->tv_nsec >= 1000000000)) return fail(EINVAL);
  if (realtime && !waits) return fail(ENOSYS);
  uint32_t bits = cmd == FUTEX_WAIT_BITSET || cmd == FUTEX_WAKE_BITSET ? val3 : ~0u;
  if (!bits || (uintptr_t)addr % 4) return fail(EINVAL);
  if ((moves || cmd == FUTEX_WAKE_OP) && (uintptr_t)addr2 % 4) return fail(EINVAL);
  if (moves && (val < 0 || val2 < 0)) return fail(EINVAL);
  if (moves) return futexRequeue(addr, addr2, val, val2, cmd == FUTEX_CMP_REQUEUE ? (int *)&val3 : nullptr, priv);
  if (cmd == FUTEX_WAKE_OP) return futexWakeOp(addr, addr2, val, val2, val3, priv);
  if (!waits) {
    __adbg_fence(SeqCst, self->lastSrc);
    return futexWakeQueue(addr, val, bits, priv);
  }
  clockid_t clk = realtime ? CLOCK_REALTIME : CLOCK_MONOTONIC;
  timespec abs;
  if (cmd == FUTEX_WAIT && ts) { // relative timeout
    int64_t d = clockNow(clk) + ns(*ts);
    abs = {d / 1000000000, d % 1000000000};
    ts = &abs;
  }
  return futexWait(addr, val, ts, clk, bits, priv);
}

long syscall(long nr, ...) {
  va_list ap;
  va_start(ap, nr);
  long a[6];
  for (long &x : a) x = va_arg(ap, long);
  va_end(ap);
  if (active()) {
    if (nr == SYS_futex) return futexCall((int *)a[0], (int)a[1], (int)a[2], (const timespec *)a[3], (int *)a[4], (uint32_t)a[5]);
    // futex_waitv, futex_wake, futex_wait, futex_requeue: the same on all architectures
    if (nr == 449 || (nr >= 454 && nr <= 456)) finish(StError, self->lastSrc, "futex2 system call %ld is not supported", nr);
  }
  return REAL(syscall)(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
}

} // extern "C"

std::string adbg::addrName(uint64_t a) { return symbolize(a); }

int main(int argc, char **argv) {
  // glibc's per-thread cache (tcache) returns its blocks to the heap when the
  // OS thread exits, at a time the scheduler does not control. Heap addresses,
  // and with them pointer values and state hashes, would then differ between
  // runs. Run without it.
  constexpr const char *kNoTcache = "glibc.malloc.tcache_count=0";
  // A checkpoint is resumed in another process, which must lay out memory
  // the same way: no address randomization.
  bool ck = false;
  for (int i = 1; i < argc; ++i) ck |= !strcmp(argv[i], "--checkpoint");
  int pers = personality(0xffffffff);
  const char *e = getenv("GLIBC_TUNABLES");
  if (!e || !strstr(e, kNoTcache) || (ck && pers != -1 && !(pers & ADDR_NO_RANDOMIZE))) {
    if (!e || !strstr(e, kNoTcache))
      setenv("GLIBC_TUNABLES", (e && *e ? std::string(e) + ":" + kNoTcache : std::string(kNoTcache)).c_str(), 1);
    if (ck && pers != -1) personality(pers | ADDR_NO_RANDOMIZE);
    execv("/proc/self/exe", argv); // if it fails, run as it is
  }
  // 64 KB aligned: the same for command lines of slightly different length.
  runBase = (char *)(((uintptr_t)__builtin_frame_address(0) - kRunDepth) & ~(uintptr_t)0xffff);
  if (!parseArgs(argc, argv)) return 2;
  initClocks();
  loadSymbols();
  S = (Shared *)mmap(nullptr, sizeof(Shared), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  V = (Visited *)mmap(nullptr, sizeof(Visited) * kVisited, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  F = (Found *)mmap(nullptr, sizeof(Found) * kFound, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (S == MAP_FAILED || V == MAP_FAILED || F == MAP_FAILED) { perror("mmap"); return 2; }
  int outFd = memfd_create("adbg-output", 0);
  for (const Test &t : tests()) O.ntests += O.test.empty() || O.test == t.name;
  int failed = 0, ran = 0;
  for (const Test &t : tests()) {
    if (!O.test.empty() && O.test != t.name) continue;
    ++ran;
    failed += !explore(t, outFd);
    if (!O.checkpoint.empty()) unlink(O.checkpoint.c_str());
  }
  if (!ran) fprintf(stderr, "no tests found%s%s\n", O.test.empty() ? "" : " named ", O.test.c_str());
  // Not exit(): the tests' global destructors would run instrumented code
  // after the runtime's own globals are gone.
  fflush(nullptr);
  _exit(!ran ? 2 : failed ? 1 : 0);
}
