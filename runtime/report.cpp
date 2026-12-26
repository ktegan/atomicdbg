// Text and JSON reports. The JSON is the interface for external UIs; see
// docs/json-format.md.

#include "report.h"

#include "analysis.h"
#include "symbols.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <functional>
#include <iterator>
#include <map>
#include <string>
#include <unistd.h>
#include <vector>

namespace adbg {

static const char *orderName(int o) {
  static const char *n[] = {"relaxed", "consume", "acquire", "release", "acq_rel", "seq_cst"};
  return o < 6 ? n[o] : "?";
}

static const char *kindName(int k) {
  static constexpr const char *n[] = {"load", "store", "rmw", "cas_fail", "fence", "read", "write", "spawn",
                                      "start", "end", "join", "lock", "unlock", "wait", "notify", "assert", "free", "poll"};
  static_assert(std::size(n) == EvPoll + 1);
  return n[k];
}

static std::string sourceLine(const Src &s) {
  static std::map<std::string, std::vector<std::string>> cache;
  if (s.line <= 0) return "";
  auto it = cache.find(s.file);
  if (it == cache.end()) {
    std::vector<std::string> lines(1);
    if (FILE *f = fopen(s.file.c_str(), "r")) { // not std::getline: libstdc++.so would allocate the strings
      for (int c; (c = getc_unlocked(f)) != EOF;)
        if (c == '\n') lines.emplace_back();
        else lines.back() += (char)c;
      fclose(f);
    }
    it = cache.emplace(s.file, std::move(lines)).first;
  }
  if (s.line > (int)it->second.size()) return "";
  std::string l = it->second[s.line - 1];
  size_t b = l.find_first_not_of(" \t");
  return b == std::string::npos ? "" : l.substr(b);
}

static std::string locName(const Event &e) {
  if (e.loc < 0 || e.loc >= (int)S->nlocs) return symbolize(e.addr);
  const LocInfo &l = S->locs[e.loc];
  if (!e.racy || e.size == l.size) return l.name;
  uint64_t lo = e.addr - l.addr;
  return std::string(l.name) + " bytes " + std::to_string(lo) + "-" + std::to_string(lo + e.size - 1);
}

// The length of the UTF-8 character at s[i], or 0 if there is none.
static size_t utf8Length(const std::string &s, size_t i) {
  auto c = (unsigned char)s[i];
  size_t n = c < 0x80 ? 1 : c >= 0xc2 && c < 0xe0 ? 2 : c >= 0xe0 && c < 0xf0 ? 3 : c >= 0xf0 && c < 0xf5 ? 4 : 0;
  for (size_t k = 1; k < n; ++k)
    if (i + k >= s.size() || ((unsigned char)s[i + k] & 0xc0) != 0x80) return 0;
  return n;
}

// Bytes that are not UTF-8 become U+FFFD.
static std::string jsonStr(const std::string &s) {
  std::string r = "\"";
  for (size_t i = 0, n; i < s.size(); i += std::max<size_t>(n, 1)) {
    unsigned char c = s[i];
    if (n = utf8Length(s, i); n != 1) { r += n ? s.substr(i, n) : "\uFFFD"; continue; }
    if (c == '"' || c == '\\') { r += '\\'; r += c; }
    else if (c == '\n') r += "\\n";
    else if (c == '\t') r += "\\t";
    else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); r += b; }
    else r += c;
  }
  return r + "\"";
}

const char *statusName(int s) {
  static const char *n[] = {"ok", "assertion", "data_race", "use_after_free", "deadlock", "livelock",
                            "happens_before", "signal", "hang", "cut_off", "error", "redundant", "certify"};
  static_assert(std::size(n) == StCert + 1);
  return s >= 0 && s <= StCert ? n[s] : "?";
}

std::string eventText(const Event &e) {
  char b[256];
  std::string loc = locName(e);
  unsigned long v = e.value, old = e.old;
  switch (e.kind) {
  case EvLoad: snprintf(b, sizeof b, "load  %-8s %s -> %lu", orderName(e.order), loc.c_str(), v); break;
  case EvStore: snprintf(b, sizeof b, "store %-8s %s = %lu", orderName(e.order), loc.c_str(), v); break;
  case EvRmw: snprintf(b, sizeof b, "rmw   %-8s %s %lu -> %lu", orderName(e.order), loc.c_str(), old, v); break;
  case EvCasFail: snprintf(b, sizeof b, "cas   %-8s %s failed, read %lu", orderName(e.order), loc.c_str(), v); break;
  case EvFence: snprintf(b, sizeof b, "fence %s", orderName(e.order)); break;
  case EvRead: snprintf(b, sizeof b, "read  plain    %s (%lu bytes)", loc.c_str(), (unsigned long)e.size); break;
  case EvWrite: snprintf(b, sizeof b, "write plain    %s (%lu bytes)", loc.c_str(), (unsigned long)e.size); break;
  case EvSpawn: snprintf(b, sizeof b, "spawn T%d", e.other); break;
  case EvStart: snprintf(b, sizeof b, "start"); break;
  case EvEnd: snprintf(b, sizeof b, "end"); break;
  case EvJoin: snprintf(b, sizeof b, "join  T%d", e.other); break;
  case EvLock: snprintf(b, sizeof b, "lock  %s%s", loc.c_str(), e.shared ? "  (shared)" : ""); break;
  case EvUnlock: snprintf(b, sizeof b, "unlock %s%s", loc.c_str(), e.shared ? "  (shared)" : ""); break;
  case EvWait: snprintf(b, sizeof b, "wait  %s", loc.c_str()); break;
  case EvNotify: snprintf(b, sizeof b, "notify %s (%lu waiting)", loc.c_str(), v); break;
  case EvAssert: snprintf(b, sizeof b, "ASSERTION FAILED"); break;
  case EvFree: snprintf(b, sizeof b, "free  %s (%lu bytes)", loc.c_str(), (unsigned long)e.size); break;
  case EvPoll: snprintf(b, sizeof b, "poll  %s: %lu available", loc.c_str(), v); break;
  default: snprintf(b, sizeof b, "?");
  }
  std::string r = b;
  if (e.racy) r += "  [racy]";
  if (e.kind == EvLoad || e.kind == EvRmw || e.kind == EvCasFail) {
    r += e.rf == -1 ? "  (initial value)" : e.rf < 0 ? "  (promised: a later write's value, not yet written)"
                                                : "  (from #" + std::to_string(e.rf) + ")";
    if (e.rf > &e - S->events) r += " LATER WRITE";
    if (e.stale) r += " STALE";
  }
  if (e.sync >= 0 && e.kind != EvStart) r += "  syncs with #" + std::to_string(e.sync);
  return r;
}

static void printFailure(const TestResult &r) {
  Src fs = parseSrc(S->failSrc);
  printf("FAIL  %s  (%s, execution %lu)\n", r.test, statusName(S->status), (unsigned long)r.search.n.execs);
  printf("  %s\n", S->msg);
  if (S->failSrc) printf("  at %s:%d  %s\n", base(fs.file).c_str(), fs.line, sourceLine(fs).c_str());
  if (O.quiet || S->nevents == 0) return;

  printf("\n  Failing execution (%u events):\n", S->nevents);
  printf("  %5s  %-3s  %-58s %s\n", "#", "thr", "operation", "source");
  for (uint32_t i = 0; i < S->nevents; ++i) {
    const Event &e = S->events[i];
    // Collapse repeated identical operations (spin loops).
    uint32_t j = i;
    while (j + 1 < S->nevents && S->events[j + 1].tid == e.tid && S->events[j + 1].src == e.src &&
           S->events[j + 1].kind == e.kind && S->events[j + 1].value == e.value && S->events[j + 1].rf == e.rf &&
           S->events[j + 1].other == e.other && S->events[j + 1].addr == e.addr && e.src)
      ++j;
    Src s = parseSrc(e.src);
    std::string op = eventText(e);
    if (j > i) op += "  x" + std::to_string(j - i + 1);
    std::string where = e.src ? shortSrc(e.src) : "";
    printf("  %5u  T%-2d  %-58s %-18s %s\n", i, e.tid, op.c_str(), where.c_str(),
           e.src ? sourceLine(s).substr(0, 70).c_str() : "");
    i = j;
  }
  if (S->status == StRace) {
    Src o = parseSrc(S->raceSrc);
    printf("\n  Conflicting earlier access: %s by T%d at %s:%d  %s\n", S->raceWhat, S->raceTid, base(o.file).c_str(),
           o.line, sourceLine(o).c_str());
  }
  if (!r.output.empty()) printf("\n  Program output in this execution:\n%s\n", r.output.c_str());
}

static void printPass(const TestResult &r) {
  const Counts &n = r.search.n;
  printf("PASS  %s  %lu executions (%s)", r.test, (unsigned long)n.execs, r.how.c_str());
  if (n.cutOff) printf(", %lu cut off (%s)", (unsigned long)n.cutOff, n.cutOffBy);
  printf("\n");
  for (size_t k = 0; k < O.ignore.size(); ++k)
    if (S->ignored[k]) printf("      --ignore %s matched in %lu executions\n", O.ignore[k].c_str(), (unsigned long)S->ignored[k]);
  if (!O.hbA.empty())
    printf("      happens-before %s -> %s held in every execution (%lu checks)%s\n", O.hbA.c_str(), O.hbB.c_str(),
           (unsigned long)S->hbChecks, S->hbChecks ? "" : "  WARNING: B never executed");
  if (S->nondeterministic)
    printf("      WARNING: the test is not deterministic for a fixed schedule; results may be incomplete\n");
  // The search varies the latest choices first: cut off, it has barely varied the early ones.
  if (!O.randomRuns && !r.complete)
    printf("      WARNING: the search was cut off and varied mostly the executions' last choices; "
           "--random N samples them all\n");
}

static void printStats(const Counts &n) {
  printf("      runs: %lu executions, %lu discarded, %lu certification runs for %lu certifications\n", (unsigned long)n.execs,
         (unsigned long)n.discarded, (unsigned long)n.certRuns, (unsigned long)n.certifications);
  std::vector<const Counts::Reason *> rs;
  for (const auto &r : n.reasons)
    if (r.n) rs.push_back(&r);
  std::sort(rs.begin(), rs.end(), [](auto a, auto b) { return a->n > b->n; });
  for (auto r : rs) printf("        %lu discarded: %s\n", (unsigned long)r->n, r->why);
}

// Whether some execution observed something.
static bool anyObserved() { return S->noutcomes > 1 || (S->noutcomes && S->outcomes[0].n); }

static void printOutcomes() {
  if (!anyObserved()) return;
  printf("      %u outcome%s%s:\n", S->noutcomes, S->noutcomes == 1 ? "" : "s", S->outcomesFull ? " (table full, more exist)" : "");
  for (const Outcome *o = S->outcomes; o < S->outcomes + S->noutcomes; ++o) {
    printf(o->n ? "       " : "        (nothing observed)");
    for (uint32_t k = 0; k < o->n; ++k) printf(" %s=%lld;", o->names[k], (long long)o->vals[k]);
    printf("\n");
  }
}

// The reads that the promise analysis saw, by its answer.
struct AnalysisCounts {
  int cleared = 0, may = 0, uncovered = 0;
  AnalysisCounts() {
    for (const AnalysedRead &a : S->analysed)
      if (a.src) ++(a.bits & NotAnalysed ? uncovered : a.bits & NoPromises ? cleared : may);
  }
};

static void printAnalysis() {
  auto [cleared, may, uncovered] = AnalysisCounts();
  printf("      promise analysis: %d reads need no later writes' values, %d may, %d not covered\n", cleared, may, uncovered);
  for (const AnalysedRead &a : S->analysed)
    if (a.src && a.bits & NotAnalysed) printf("        not covered: %s: %s\n", a.src, whyUnanalysed(a.src));
}

void printResult(const TestResult &r) {
  if (S->status == StCutOff && !r.search.n.execs)
    printf("INCOMPLETE  %s  all %lu runs were discarded; nothing was checked\n", r.test, (unsigned long)r.search.n.discarded);
  else if (S->status == StCutOff)
    printf("INCOMPLETE  %s  all %lu executions were cut off (%s); nothing was checked\n", r.test,
           (unsigned long)r.search.n.execs, r.search.n.cutOffBy);
  if (S->status != StOk && S->status != StCutOff) {
    printFailure(r);
    if (S->capped & CapUnseen)
      printf("  note: the checker does not see what the %s does to shared memory, so this failure may be wrong\n", S->unseen);
  }
  if (S->status != StOk) return;
  printPass(r);
  if (O.stats) printStats(r.search.n);
  if (O.quiet) return;
  printOutcomes();
  if (O.cxx && O.promiseAnalysis) printAnalysis();
}

// ---------------------------------------------------------------- JSON
static std::string jsonSrc(const char *p) {
  if (!p) return "null";
  Src s = parseSrc(p);
  return "{\"file\":" + jsonStr(s.file) + ",\"line\":" + std::to_string(s.line) + ",\"col\":" + std::to_string(s.col) +
         ",\"text\":" + jsonStr(sourceLine(s)) + "}";
}

// The execution in S: "locations":[...],"events":[...]
static std::string graphJson() {
  std::string r;
  char buf[512];
  r += "\"locations\":[";
  for (uint32_t i = 0; i < S->nlocs; ++i) {
    snprintf(buf, sizeof buf, "%s{\"id\":%u,\"name\":%s,\"addr\":%lu,\"size\":%u,\"racy\":%s}", i ? "," : "", i,
             jsonStr(S->locs[i].name).c_str(), (unsigned long)S->locs[i].addr, S->locs[i].size,
             S->locs[i].racy ? "true" : "false");
    r += buf;
  }
  r += "],\n\"events\":[\n";
  for (uint32_t i = 0; i < S->nevents; ++i) {
    const Event &e = S->events[i];
    snprintf(buf, sizeof buf,
             "%s{\"id\":%u,\"tid\":%d,\"kind\":\"%s\",\"order\":\"%s\",\"loc\":%d,\"addr\":%lu,\"size\":%lu,"
             "\"value\":%lu,\"old\":%lu,\"rf\":%d,\"stale\":%s,\"racy\":%s,\"pair\":%s,\"shared\":%s,\"sync\":%d,\"mo_next\":%d,\"other\":%d,",
             i ? ",\n" : "", i, e.tid, kindName(e.kind), orderName(e.order), e.loc, (unsigned long)e.addr,
             (unsigned long)e.size, (unsigned long)e.value, (unsigned long)e.old, e.rf, e.stale ? "true" : "false",
             e.racy ? "true" : "false", e.pair ? "true" : "false", e.shared ? "true" : "false", e.sync, e.moNext, e.other);
    r += buf;
    r += "\"label\":" + jsonStr(eventText(e)) + ",\"src\":" + jsonSrc(e.src) + "}";
  }
  return r + "\n]";
}

// ADBG_OBSERVE values, as {name: value}
static std::string outcomeJson(const Outcome &o) {
  std::string r = "{";
  for (uint32_t k = 0; k < o.n; ++k) r += (k ? "," : "") + jsonStr(o.names[k]) + ":" + std::to_string(o.vals[k]);
  return r + "}";
}

std::string executionJson(const char *test) {
  std::string r = "{\"test\":" + jsonStr(test) + ",\"status\":" + jsonStr(statusName(S->status)) + ",\"model\":" + jsonStr(O.model) +
                  ",\"base_model\":" + jsonStr(O.baseModel) + ",\"outcome\":" + outcomeJson(S->obs) + "," + graphJson() + "}";
  std::replace(r.begin(), r.end(), '\n', ' ');
  return r;
}

static const char *jsonBool(bool b) { return b ? "true" : "false"; }

// "name":[f(0),f(1),...], with n items
static std::string jsonList(const char *name, size_t n, const std::function<std::string(size_t)> &f) {
  std::string r = std::string("\"") + name + "\":[";
  for (size_t i = 0; i < n; ++i) r += (i ? "," : "") + f(i);
  return r + "],";
}

// The fields of a test's result, without the failing execution.
static std::string resultJson(const TestResult &r) {
  auto n = [](auto v) { return std::to_string(v); };
  auto field = [](const char *name, const std::string &v) { return std::string("\"") + name + "\":" + v + ","; };
  // S->msg belongs to the last run, which only a failure ends the search with.
  std::string message = S->status == StOk ? "" : S->status != StCutOff ? S->msg
                        : r.search.n.execs ? r.search.n.cutOffBy : "all runs were discarded";
  std::string s = "\"tool\":\"atomicdbg\",\"kind\":\"check\",\"version\":1," + field("tests", n(O.ntests)) + field("test", jsonStr(r.test)) +
                  field("result", S->status == StOk ? "\"pass\"" : S->status == StCutOff ? "\"incomplete\"" : "\"fail\"") +
                  field("status", jsonStr(statusName(S->status))) + field("message", jsonStr(message)) +
                  field("model", jsonStr(O.model)) + field("base_model", jsonStr(O.baseModel));
  s += jsonList("ignored", O.ignore.size(), [&](size_t k) {
    return "{\"spec\":" + jsonStr(O.ignore[k]) + ",\"executions\":" + n(S->ignored[k]) + "}";
  });
  s += field("executions", n(r.search.n.execs)) + field("cut_off", n(r.search.n.cutOff)) + field("complete", jsonBool(r.complete)) +
       field("exhaustive", jsonBool(r.exhaustive)) + field("preemption_bound", n(r.bound()));
  if (S->status == StOk) {
    s += jsonList("limits", r.limits.size(), [&](size_t k) { return jsonStr(r.limits[k].what); });
    s += jsonList("limit_kinds", r.limits.size(), [&](size_t k) { return jsonStr(r.limits[k].kind); });
    s += field("how", jsonStr(r.how));
  }
  if (O.cxx && O.promiseAnalysis) {
    AnalysisCounts c;
    s += field("promise_analysis", "{\"cleared\":" + n(c.cleared) + ",\"may\":" + n(c.may) + ",\"uncovered\":" + n(c.uncovered) + "}");
  }
  if (!O.hbA.empty()) s += field("hb_query", "{\"a\":" + jsonStr(O.hbA) + ",\"b\":" + jsonStr(O.hbB) + ",\"checks\":" + n(S->hbChecks) + "}");
  s += field("fail_src", jsonSrc(S->failSrc)) + field("fail_event", n(S->status == StOk ? -1 : S->failEvent));
  s += jsonList("outcomes", anyObserved() ? S->noutcomes : 0, [](size_t i) { return outcomeJson(S->outcomes[i]); });
  s += field("outcomes_complete", jsonBool(!S->outcomesFull)) + field("deterministic", jsonBool(!S->nondeterministic));
  if (S->status == StRace)
    s += field("race", "{\"tid\":" + n(S->raceTid) + ",\"what\":" + jsonStr(S->raceWhat) + ",\"src\":" + jsonSrc(S->raceSrc) + "}");
  s.pop_back(); // the comma
  return s;
}

static FILE *openOutput(const std::string &file, const char *mode) {
  FILE *f = fopen(file.c_str(), mode);
  if (!f) outputFailed(file);
  return f;
}
static void closeOutput(FILE *f, const std::string &file) {
  bool bad = ferror(f);
  if (fclose(f) || bad) outputFailed(file);
}
void outputFailed(const std::string &file) {
  fprintf(stderr, "adbg: cannot write %s: %s\n", file.c_str(), strerror(errno));
  fflush(nullptr);
  _exit(2);
}

void writeResults(const TestResult &r) {
  if (O.results.empty()) return;
  FILE *f = openOutput(O.results, "a");
  fprintf(f, "{%s}\n", resultJson(r).c_str());
  closeOutput(f, O.results);
}

void writeJson(const TestResult &r) {
  static bool failed = false; // the report of the first test that fails stays
  if (O.json.empty() || failed) return;
  failed = S->status != StOk && S->status != StCutOff;
  FILE *f = openOutput(O.json, "w");
  fprintf(f, "{%s,\n%s,\n", resultJson(r).c_str(), graphJson().c_str());
  // Edges: po (program order), rf (reads-from), sw (synchronizes-with), mo (modification order).
  fprintf(f, "\"edges\":[\n");
  bool first = true;
  auto edge = [&](int a, int b, const char *t) {
    fprintf(f, "%s{\"from\":%d,\"to\":%d,\"type\":\"%s\"}", first ? "" : ",\n", a, b, t);
    first = false;
  };
  std::map<int, int> lastOf;
  for (uint32_t i = 0; i < S->nevents; ++i) {
    const Event &e = S->events[i];
    if (lastOf.count(e.tid)) edge(lastOf[e.tid], i, "po");
    lastOf[e.tid] = i;
    if (e.rf >= 0) edge(e.rf, i, "rf");
    if (e.sync >= 0) edge(e.sync, i, "sw");
    if (e.moNext >= 0) edge(i, e.moNext, "mo");
  }
  fprintf(f, "\n],\n\"output\":%s}\n", jsonStr(r.output).c_str());
  closeOutput(f, O.json);
}

} // namespace adbg
