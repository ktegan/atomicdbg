// --model c++: promises, that is, reads of values that are written later.
#pragma once
#include "memory.h"

namespace adbg {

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

extern std::vector<Promise> Promises; // open ones
extern bool allKept; // the last open promise was kept in the current operation

// Open promises on L whose first read happens before the current thread's next
// step, as indices into Promises. The functions below take them as H.
std::vector<int> promisesBefore(const Loc &L);
// An access after the promises H may read w: each promised write can precede w.
bool readFits(const Loc &L, const std::vector<int> &H, int w);
// A write after the promises H may go at index q of L.mo: after each promised write.
bool writeFits(const Loc &L, const std::vector<int> &H, int q);
// The current access, after the promises H, reads or makes w: each promised write precedes w.
void boundBy(const Loc &L, const std::vector<int> &H, int w);
// Promise b's write precedes promise a's, through `before` edges.
bool precedes(int b, const Promise &a);
// Whether the current thread may read another promised value of L now.
bool promiseBudget(const Loc &L);
// The current access reads v from promise k, or from a new promise if k < 0.
// The access is event ev, just logged, after the promises H. Returns the
// promise's index.
int readPromise(Loc &L, const std::vector<int> &H, int k, uint64_t v, int order, int ev);
// Write id provides the value of the open promises on L it fits; keeping each
// is a choice, as a later write may provide it instead.
void keepPromises(Loc &L, int id);
// All promises are kept: reports what was held back.
void promisesKept();
// The current thread passes on what it may depend on.
void markSpread();
// Discards the execution once no thread can still keep some promise.
void checkKeepable();
// Whether thread u, or a thread it spawns, may still write without happening
// after thread tid's step at clock clk.
bool mayWrite(int u, int tid, uint32_t clk);

} // namespace adbg
