// The explorer: the parent process, which runs executions and picks their choices.
#pragma once
#include "model.h"

namespace adbg {

struct Test { const char *name; void (*fn)(); };

struct Search {
  uint64_t execs = 0, pruned = 0, redundant = 0;
  int rounds = 0;
  bool complete = false, failed = false;
};

[[noreturn]] void runChild(const Test &t, int outFd); // execution.cpp

// main.cpp
std::vector<Test> &tests();

// explore.cpp: the search
std::string readFd(int fd);
double now();
bool mergeOffers();
constexpr int kMaxRounds = 8;
extern uint64_t certRuns, certifications;
// --stats: discarded runs by reason, and certification runs.
struct Discarded { char why[sizeof S->msg]; uint64_t n; };
extern Discarded discarded[32];
void noteDiscarded(const char *why, uint64_t n = 1);
extern char *runBase; // the runs' stack, below main's frame
constexpr size_t kRunDepth = 1 << 20;
void dropSnaps(uint32_t depth);
void runOne(const Test &t, int outFd);
void certify(const Test &t, int outFd, uint32_t stopped);
bool explore(const Test &t, int outFd);

// parallel.cpp: --jobs and --checkpoint
extern int ckDone;
extern bool ckHit;
extern bool resuming;
void noteLayout();
bool loadCheckpoint(const Test &t, Search &r, double &deadline);
void onStopSignal(int);
void searchParallel(const Test &t, int outFd, Search &r, double deadline);

} // namespace adbg
