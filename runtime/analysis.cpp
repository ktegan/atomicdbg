#include "analysis.h"

#include "execution.h"
#include "tables.h"

#include <map>
#include <set>

namespace adbg {

static int analysedModules;
static std::map<const char *, const char *> &unanalysedWhy() { // filled by constructors
  static std::map<const char *, const char *> m;
  return m;
}

// Filled by the modules' constructors, so constructed before them.
static __attribute__((init_priority(101))) std::set<void *> functions;
void addFunctions(void *const *tab, int n) { functions.insert(tab, tab + n); }
bool isInstrumented(void *f) { return f && functions.count(f); }

void addUnanalysed(const char *const *tab, int n) {
  ++analysedModules;
  for (int i = 0; i < n; ++i) unanalysedWhy()[tab[2 * i]] = tab[2 * i + 1];
}

const char *whyUnanalysed(const char *src) {
  if (analysedModules != 1) return analysedModules ? "the program has several instrumented translation units" : "built without the analysis";
  auto it = unanalysedWhy().find(src);
  return it == unanalysedWhy().end() ? "not analysed" : it->second;
}

bool mayTakePromise(int verdict, const char *src) {
  if (analysedModules != 1) verdict = NotAnalysed;
  bool clears = O.promiseAnalysis && verdict & NoPromises;
  if (clears && self->clearedEv < 0) self->clearedEv = S->nevents;
  if (!O.cxx) return false;
  if (S->mode != Mode::Certify) {
    noteAnalysed(src, verdict);
    if (verdict & NotAnalysed && O.failIfNotSafe && O.promiseAnalysis)
      fail(StError, src, "--fail-if-not-safe: the promise analysis does not cover this read (%s); without the option such reads take the slower search",
           whyUnanalysed(src));
  }
  return !clears;
}

void checkAnalysis(int u, int wev, const char *src, const char *what) {
  int pe = T[u]->clearedEv;
  if (pe >= 0 && wev >= pe)
    fail(StError, src, "the promise analysis is wrong: it found that nothing thread %d does after the read or join at %s reaches another thread, but %s",
         u, pe < (int)S->nevents && S->events[pe].src ? S->events[pe].src : "?", what);
}

} // namespace adbg
