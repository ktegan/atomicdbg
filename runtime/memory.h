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

// Thread tid read write w at its clock clk. Coherence orders what happens after.
struct ReadRec {
  int tid;
  uint32_t clk;
  int w;
  bool mixed = false; // part of a mixedLoad
};

struct Loc {
  int uid;                    // index in AllLocs, and Event::loc
  uintptr_t addr;
  uint64_t key;               // identity in execution graphs (heapKey)
  int size;
  bool racy;                  // a unit of racy-scope accesses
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
};

// The execution so far.
extern std::vector<WriteRec> W;         // writes, by id
extern std::vector<AOp> Ops;
extern std::map<uintptr_t, Loc *> Locs; // live locations by address
extern std::vector<Loc *> AllLocs;      // including freed ones

// ---------------------------------------------------------------- events
// Appends an event of the current thread and returns its index. e: what is
// particular to it. The thread, and the location of an atomic operation, are
// filled in.
int logEv(Event e);
// The same for an atomic operation on L.
int logAtomic(EvKind kind, int order, const Loc &L, uint64_t value, const char *src);

// ---------------------------------------------------------------- values
// Values of up to 8 bytes are held as integers, larger ones as a hash of
// their bytes.
uint64_t mask(uint64_t v, int n); // the low n bytes of v
uint64_t toVal(const void *p, uint64_t n);
void fromVal(void *out, uint64_t v, uint64_t n);
// Whether a promise may give value v of n bytes: its bytes are known.
bool promisable(uint64_t v, uint64_t n);

// ---------------------------------------------------------------- heap blocks
// The current thread allocated [a, a+n). Freed blocks are remembered until a
// new one overlaps them.
void heapAllocated(uintptr_t a, uint64_t n);
void heapFreed(uintptr_t a); // by the current thread
// The bounds of the block that contains a, or {a, a} if there is none.
std::pair<uintptr_t, uintptr_t> heapBlock(uintptr_t a);
// The size of the block that starts at a, or 0 if the test did not allocate it.
uint64_t heapBlockSize(uintptr_t a);
// Identity of address a in execution graphs. An address in a heap block is
// named by the allocating thread, its count of allocations and the offset. The
// address itself depends on the order in which threads allocated.
uint64_t heapKey(uintptr_t a);

// ---------------------------------------------------------------- locations
// The location of an atomic access, made on first use. An access that
// overlaps a location of another size is an error.
Loc &atomicLoc(uintptr_t a, uint64_t n, const char *src);
// The unit that holds byte b of a racy-scope access.
Loc &racyUnit(uintptr_t b, const char *src);
// The location at a, or null.
const Loc *findLoc(uintptr_t a);
// Forgets the locations in [a, a+n): the memory is freed or new.
void eraseLocs(uintptr_t a, uint64_t n);

// The position of write w in L.mo.
int pos(const Loc &L, int w);
// The oldest mo position thread t may still read. It must write after it.
int lowBound(const Loc &L, const Thread &t);

// ---------------------------------------------------------------- reads and writes
// What an atomic access does with the value it reads.
struct ReadUse {
  enum Kind { Load, Rmw, Cas } kind;
  bool mayTakePromise = false;       // see analysis.h
  uint64_t expected = 0;             // of a CAS
  const Spin::Retry *weak = nullptr; // of a weak CAS: its spurious failures so far
  int atLeast = -1;                  // a write: it reads this one or a newer one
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
         AfterPromise, // directly after open promise id, once that is kept
  } kind = Any;
  int id = -1;
};
// Adds the write of event ev, just logged, to its location's modification order.
// Returns the write's id.
int insertWrite(int ev, Place at = {});
// Ends the current operation: checks the execution against the model, and
// discards it if it is not allowed.
void opDone();

// A load that overlaps atomic locations of other sizes; false if there is no
// such overlap.
bool mixedLoad(uintptr_t a, uint64_t n, int order, void *out, const char *src);
// A plain write to bytes of atomic locations, already in memory, as event ev.
void plainWriteLocs(uintptr_t a, uint64_t n, int ev);

} // namespace adbg
