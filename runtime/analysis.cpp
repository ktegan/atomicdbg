// The promise analysis (pass/PromiseAnalysis.cpp) puts its verdict above an
// atomic read's order. Either no later write may depend on the read, or the
// analysis does not cover it (unanalysedWhy has the reason). The verdict holds
// only for a whole program in one instrumented module.
#include "analysis.h"

#include "execution.h"

namespace adbg {

static int analysedModules;
static std::map<const char *, const char *> &unanalysedWhy() { // filled by constructors
  static std::map<const char *, const char *> m;
  return m;
}
bool readNoPromises;

void addUnanalysed(const char *const *tab, int n) {
  ++analysedModules;
  for (int i = 0; i < n; ++i) unanalysedWhy()[tab[2 * i]] = tab[2 * i + 1];
}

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

void analysedRead(int bits, const char *src) {
  if (analysedModules != 1) bits = NotAnalysed;
  readNoPromises = O.cxx && O.promiseAnalysis && bits & NoPromises;
  if (O.promiseAnalysis && bits & NoPromises && self->clearedEv < 0) self->clearedEv = S->nevents;
  if (!O.cxx || S->certifying) return;
  noteRead(src, bits);
  if (bits & NotAnalysed && O.failIfNotSafe && O.promiseAnalysis)
    finish(StError, src, "--fail-if-not-safe: the promise analysis does not cover this read (%s); without the option such reads take the slower search",
           whyUnanalysed(src));
}

void checkAnalysis(int u, int wev, const char *src, const char *what) {
  int pe = T[u]->clearedEv;
  if (pe >= 0 && wev >= pe)
    finish(StError, src, "the promise analysis is wrong: it found that nothing thread %d does after the read or join at %s reaches another thread, but %s",
           u, pe < (int)S->nevents && S->events[pe].src ? S->events[pe].src : "?", what);
}

} // namespace adbg
