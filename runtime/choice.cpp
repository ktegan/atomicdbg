#include "choice.h"

#include "execution.h"
#include "hash.h"
#include "snapshot.h"

#include <random>

namespace adbg {

uint64_t choiceHash;
static std::mt19937_64 rng;
void seedChoices(uint64_t seed) { rng.seed(seed); }

uint32_t choose(uint32_t n, ChoiceKind kind) {
  if (n <= 1) return 0;
  uint32_t i = S->nchoices, idx = 0;
  if (i >= kMaxChoices) cutOff(CapChoices, "too many choices in one execution");
  Choice &c = S->choices[i];
  auto replayed = [i] { return i < S->prefixLen; };
  // A later run may differ here: leave a snapshot for it to start from.
  if (S->mode == Mode::Search && (!replayed() || c.idx + 1 < c.count)) leaveSnapshot(i);
  // Asked again: in a run that starts from the snapshot, prefixLen has changed.
  if (replayed()) {
    idx = c.idx;
    if (c.count != n || c.kind != kind) {
      S->nondeterministic = true;
      if (idx >= n) idx = 0;
    }
  } else if (S->mode == Mode::Sample) idx = rng() % n;
  c = {idx, n, kind};
  S->nchoices = i + 1;
  choiceHash = mix(choiceHash, idx | (uint64_t)n << 32 | (uint64_t)kind << 60);
  if (kind != ChSched) self->branched = true;
  return idx;
}

} // namespace adbg
