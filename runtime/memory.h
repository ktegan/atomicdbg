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

// The execution so far.
extern std::vector<WriteRec> W;         // writes, by id
extern std::vector<AOp> Ops;
extern std::map<uintptr_t, Loc *> Locs; // live locations by address
extern std::vector<Loc *> AllLocs;      // including freed ones

// Appends an event of the current thread and returns its index. L: the atomic
// location, or null.
int logEv(EvKind k, int order, Loc *L, uintptr_t addr, uint64_t size, uint64_t val, const char *src);

// Values of up to 8 bytes are held as integers, larger ones as a hash of
// their bytes.
uint64_t mask(uint64_t v, int n); // the low n bytes of v
uint64_t toVal(const void *p, uint64_t n);
void fromVal(void *out, uint64_t v, uint64_t n);
// Whether a promise may give value v of n bytes: its bytes are known.
bool promisable(uint64_t v, uint64_t n);
WideVal *wideSlot(uint64_t v);

// Heap blocks the test allocated, by start. Freed ones stay until a new block
// overlaps them. Execution graphs name an address in a block by the allocating
// thread, its count of allocations and the offset. The address itself depends
// on the order in which threads allocated, and these do not.
struct Block { uintptr_t end; int tid; uint32_t n; };
extern std::map<uintptr_t, Block> Blocks;
uint64_t heapKey(uintptr_t a); // identity of address a in execution graphs

// The location of an atomic access, made on first use. An access that
// overlaps a location of another size is an error.
Loc &atomicLoc(uintptr_t a, uint64_t n, const char *src);
// The unit that holds byte b of a racy-scope access.
Loc &racyUnit(uintptr_t b, const char *src);
// Forgets the locations in [a, a+n): the memory is freed or new.
void eraseLocs(uintptr_t a, uint64_t n);

// The position of write w in L.mo.
int pos(const Loc &L, int w);
// The oldest mo position thread t may still read. It must write after it.
int lowBound(const Loc &L, const Thread &t);
// Hash of what the test's code keeps for the current thread: its stack and
// its thread_local variables.
uint64_t localsHash();

// The writes that the current access at src may read, newest first. skipTaken:
// leave out older writes that an RMW has read.
std::vector<int> candidates(const Loc &L, const char *src, bool skipTaken = false);
// The current thread reads write w, as event ev.
void applyRead(Loc &L, int w, int order, int ev, const char *src);
// Adds a write to L's modification order; returns the write id.
// rmwOf: the write an RMW read, or -1. rp: the index of the promise it read, or
// -1. atEnd: place it last.
int insertWrite(Loc &L, uint64_t v, int order, int ev, int rmwOf, bool atEnd = false, int rp = -1);
// Ends the current operation: checks the execution against the model, and
// discards it if it is not allowed.
void opDone();

// A load that overlaps atomic locations of other sizes; false if there is no
// such overlap.
bool mixedLoad(uintptr_t a, uint64_t n, int order, void *out, const char *src);
// A plain write to bytes of atomic locations, already in memory, as event ev.
void plainWriteLocs(uintptr_t a, uint64_t n, int ev);

extern bool scRecheck;  // a seq_cst read got its write: check the seq_cst order again
extern bool mcaRecheck; // a read got a later write, or happens-before grew: check --model mca again

} // namespace adbg
