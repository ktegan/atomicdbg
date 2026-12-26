// The atomic part of the memory model: events, locations, modification orders
// and the reads and writes of them.
//
//  * Each location has a modification order (mo) of writes. A load may read
//    any write not older than what coherence and happens-before make the
//    thread see. A store may be placed anywhere in mo after what the thread
//    has seen. An RMW is placed directly after the write it reads.
//  * Happens-before is tracked with vector clocks. Release writes carry the
//    writer's clock, and acquire reads join it. Release and acquire fences use
//    the usual fence rules.
#pragma once
#include <climits>
#include "shared.h"
#include "thread.h"

#include <map>

namespace adbg {

struct WriteRec {
  int tid = -1;       // -1: initial value
  uint32_t clk = 0;   // writer's clock at the write
  uint64_t val = 0;
  VC msg;             // clock released to acquiring readers
  VC dep;             // events the value may depend on (see Thread::dep)
  int relEv = -1;     // event providing the release (for sw edges)
  bool rmwTaken = false; // an RMW read it: no other RMW may
  bool plain = false;    // the initial value, or not written by an atomic or racy access
  int ev = -1;
};

// The bytes [lo, hi) of a location.
struct Span {
  int lo = 0, hi = INT_MAX;
  bool meets(Span o) const { return lo < o.hi && o.lo < hi; }
  bool covers(Span o) const { return lo <= o.lo && o.hi <= hi; }
};

// Thread tid read write w at its clock clk. Coherence orders what happens after.
struct ReadRec {
  int tid;
  uint32_t clk;
  int w;
  Span span = {};
  bool mixed = false; // part of a mixedLoad
};

struct Loc {
  int uid;                    // index in AllLocs, and Event::loc
  uintptr_t addr;
  uint64_t key;               // identity in execution graphs (heapKey)
  int size;
  bool racy;                  // a unit that only racy-scope accesses have used
  std::vector<int> mo;        // write ids, oldest first
  std::vector<ReadRec> reads;
  std::vector<int> ops;       // indices into Ops
};

// An atomic operation or fence, as the checks in order.cpp need it.
struct AOp {
  int ev, tid;
  bool sc, fence;
  Loc *L;
  int rw = -1, ww = -1; // write read, write made
  VC pre, post;         // thread clock before and after the operation
  uint8_t kind, order;
  Span span = {};       // the bytes accessed
};

// A thread's start, end or join, or an operation on a lock or semaphore: an
// acquire, a release, or a look at it (EvPoll).
struct SyncOp {
  int ev, tid;
  bool acquire;
  VC vc; // thread clock, after an acquire
};

// The execution so far.
extern std::vector<WriteRec> W;         // writes, by id
extern std::vector<AOp> Ops;
extern std::vector<SyncOp> SyncOps;     // for --model mca
extern std::map<uintptr_t, Loc *> Locs; // live locations by address
extern std::vector<Loc *> AllLocs;      // including freed ones

// ---------------------------------------------------------------- events
// Appends event e of the current thread and returns its index. Fills in e.tid.
// An atomic operation or fence also gets an entry in Ops.
int logEv(Event e);
// The same for an atomic operation on L, with the value that it reads or writes.
int logAtomic(EvKind kind, int order, const Loc &L, uint64_t value, const char *src);
// The same for a racy-scope access to some bytes of L. value: of all of L.
int logRacy(EvKind kind, const Loc &L, Span span, uint64_t value, const char *src);

// ---------------------------------------------------------------- values
// Values of up to 8 bytes are held as integers, larger ones as a hash of
// their bytes.
uint64_t mask(uint64_t v, int n); // the low n bytes of v
uint64_t toVal(const void *p, uint64_t n);
void fromVal(void *out, uint64_t v, uint64_t n);
// Whether a promise may give value v of n bytes: its bytes are known.
bool promisable(uint64_t v, uint64_t n);

// ---------------------------------------------------------------- locations
// Accesses in racy scopes use units of up to --granule bytes. No access covers
// only part of a unit, except a racy read of part of an atomic location. So the
// units depend on all the accesses of the test. The search learns them: an
// execution whose accesses do not fit its units is discarded, and the search
// starts again with smaller ones (see RacyWord).

// The location of an atomic access, made on first use. An access that
// overlaps an atomic location of another size is an error.
Loc &atomicLoc(uintptr_t a, uint64_t n, const char *src);
// The unit or atomic location that holds byte b of a racy-scope access to [b, e).
Loc &racyUnit(uintptr_t b, uintptr_t e);
// The location at a, or null.
const Loc *findLoc(uintptr_t a);
// Forgets the locations in [a, a+n): the memory is freed or new.
void eraseLocs(uintptr_t a, uint64_t n);

// Whether an atomic location has held a pointer into [a, end), perhaps with a
// tag in its upper bits or beside it.
bool pointerHeld(uintptr_t a, uintptr_t end);

// The position of write w in L.mo.
int pos(const Loc &L, int w);
// The oldest position in L.mo that thread t may still read in these bytes. Its
// next write goes after the oldest one for all bytes.
int oldestReadable(const Loc &L, const Thread &t, Span span = {});

// ---------------------------------------------------------------- reads and writes
// What an atomic access does with the value it reads.
struct ReadUse {
  enum Kind { Load, Rmw, Cas } kind;
  bool mayTakePromise = false;       // see analysis.h
  uint64_t expected = 0;             // of a CAS
  const Spin::Retry *weak = nullptr; // of a weak CAS: its spurious failures so far
  int atLeast = -1;                  // a write: it reads this one or a newer one
  bool racy = false;                 // in a racy scope
  Span span = {};                    // the bytes read; all but racy loads read the whole location
  bool writes(uint64_t v) const { return kind == Rmw || (kind == Cas && v == expected); }
};

// The writes that the current access at src may read, newest first.
std::vector<int> candidates(const Loc &L, const ReadUse &use, const char *src);
// The current thread reads write w, as event ev, just logged.
void applyRead(int ev, int w);

// Where a new write goes in modification order.
struct Place {
  enum { Any,          // a choice
         Last,
         AfterWrite,   // directly after write id: an RMW that read it
         AfterPromise, // directly after the write that keeps promise id, an index in Promises
  } kind = Any;
  int id = -1;
};
// Adds the write of event ev, just logged, to its location's modification order.
// Returns the write's id.
int insertWrite(int ev, Place at = {});
// Ends the current operation: checks the execution against the model, and
// discards it if it is not allowed.
void opDone();

// A load that overlaps atomic locations of other sizes, as std::shared_ptr
// reads both counts at once. It reads the newest value of each. Bytes in no
// atomic location come from memory. False if there is no such overlap.
bool mixedLoad(uintptr_t a, uint64_t n, int order, void *out, const char *src);
// A plain write to bytes of atomic locations, already in memory, as event ev:
// a non-atomic write in their histories.
void plainWriteLocs(uintptr_t a, uint64_t n, int ev);

} // namespace adbg
