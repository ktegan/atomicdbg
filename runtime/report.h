// Text and JSON reports.
#pragma once
#include "search.h"

namespace adbg {

// Something that cut off part of the search.
struct Limit {
  const char *kind; // for programs, such as "stale-repeat"
  std::string what; // for people
};

// How the check of a test ended. S has the rest: its status and message, the
// failing execution, and what all executions add up to.
struct TestResult {
  const char *test;
  const Search &search;
  bool complete = false;           // the search with some bound ended
  bool exhaustive = false;         // ... and no limit cut anything off
  std::vector<Limit> limits;       // of a pass: those that did
  std::string how;                 // of a pass: how far the search went, in words
  std::string output;              // of a failure: what the execution printed

  // The bound of the verdict: the last one completed, or the one that failed.
  int bound() const { return search.failed || search.doneBound < 0 ? search.bound : search.doneBound; }
};

void printResult(const TestResult &r);
void writeJson(const TestResult &r);    // --json
void writeResults(const TestResult &r); // --results

[[noreturn]] void outputFailed(const std::string &file); // errno says why

const char *statusName(int s);
std::string eventText(const Event &e); // of S->events
std::string executionJson(const char *test); // the execution in S, on one line

} // namespace adbg
