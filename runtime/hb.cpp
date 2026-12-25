#include "hb.h"

#include "execution.h"
#include "symbols.h"

#include <unordered_map>

namespace adbg {

// A source place: "line" or "file:line".
struct SourcePlace { std::string file; int line = -1; };
static SourcePlace placeA, placeB;
static std::unordered_map<const char *, uint8_t> roles;
static std::vector<std::pair<int, uint32_t>> ranA; // thread and its clock at each run of A
static size_t lastA[kMaxThreads]; // by thread: the index of its last entry

static SourcePlace parse(const std::string &s) {
  size_t c = s.rfind(':');
  if (c == std::string::npos) return {"", atoi(s.c_str())};
  return {s.substr(0, c), atoi(s.c_str() + c + 1)};
}

void initHbQuery() {
  if (O.hbA.empty()) return;
  placeA = parse(O.hbA), placeB = parse(O.hbB);
}

static bool matches(const SourcePlace &h, const char *src) {
  if (h.line < 0 || !src) return false;
  std::string s = src;
  auto c2 = s.rfind(':');
  if (c2 == std::string::npos) return false;
  auto c1 = s.rfind(':', c2 - 1);
  if (c1 == std::string::npos) return false;
  if (atoi(s.c_str() + c1 + 1) != h.line) return false;
  std::string f = s.substr(0, c1);
  // It names whole trailing path components: b.h matches dir/b.h, not ab.h.
  size_t n = h.file.size();
  return h.file.empty() || f == h.file ||
         (f.size() > n && f.compare(f.size() - n, n, h.file) == 0 && f[f.size() - n - 1] == '/');
}

enum Role : uint8_t { IsA = 1, IsB = 2 };

static uint8_t role(const char *src) {
  if (placeA.line < 0) return 0;
  auto [it, fresh] = roles.try_emplace(src);
  if (fresh) it->second = (matches(placeA, src) ? IsA : 0) | (matches(placeB, src) ? IsB : 0);
  return it->second;
}

bool hbWatched(const char *src) { return role(src); }

void hbPre(const char *src) {
  if (!(role(src) & IsA)) return;
  lastA[self->id] = ranA.size();
  ranA.push_back({self->id, self->clock()});
}

void hbPost(const char *src) {
  if (!(role(src) & IsB)) return;
  __atomic_fetch_add(&S->hbChecks, 1, __ATOMIC_RELAXED);
  size_t own = role(src) & IsA ? lastA[self->id] : ranA.size(); // an event does not happen before itself
  for (size_t i = 0; i < ranA.size(); ++i)
    if (i != own && self->vc.c[ranA[i].first] >= ranA[i].second) return;
  fail(StHb, src, "%s ran without any %s happening before it", shortSrc(src).c_str(), O.hbA.c_str());
}

} // namespace adbg
