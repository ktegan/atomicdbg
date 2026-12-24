// Text and JSON reports. The JSON is the interface for external UIs; see
// docs/json-format.md.

#include "report.h"

#include "symbols.h"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <string>
#include <vector>

namespace adbg {

namespace {

const char *orderName(int o) {
  static const char *n[] = {"relaxed", "consume", "acquire", "release", "acq_rel", "seq_cst"};
  return o < 6 ? n[o] : "?";
}

const char *kindName(int k) {
  static const char *n[] = {"load", "store", "rmw", "cas_fail", "fence", "read", "write", "spawn",
                            "start", "end", "join", "lock", "unlock", "wait", "notify", "assert", "free"};
  return k < 17 ? n[k] : "?";
}

struct Src { std::string file; int line = 0, col = 0; };

Src parseSrc(const char *s) {
  Src r;
  if (!s) return r;
  std::string str = s;
  auto c2 = str.rfind(':');
  auto c1 = c2 == std::string::npos || c2 == 0 ? std::string::npos : str.rfind(':', c2 - 1);
  if (c1 == std::string::npos) { r.file = str; return r; }
  r.file = str.substr(0, c1);
  r.line = atoi(str.c_str() + c1 + 1);
  r.col = atoi(str.c_str() + c2 + 1);
  return r;
}

std::string base(const std::string &f) {
  auto p = f.rfind('/');
  return p == std::string::npos ? f : f.substr(p + 1);
}

std::string sourceLine(const Src &s) {
  static std::map<std::string, std::vector<std::string>> cache;
  if (s.line <= 0) return "";
  auto it = cache.find(s.file);
  if (it == cache.end()) {
    std::vector<std::string> lines;
    std::ifstream in(s.file);
    for (std::string l; std::getline(in, l);) lines.push_back(l);
    it = cache.emplace(s.file, std::move(lines)).first;
  }
  if (s.line > (int)it->second.size()) return "";
  std::string l = it->second[s.line - 1];
  size_t b = l.find_first_not_of(" \t");
  return b == std::string::npos ? "" : l.substr(b);
}

std::string locName(const Shared &S, const Event &e) {
  if (e.loc >= 0 && e.loc < (int)S.nlocs) return S.locs[e.loc].name;
  return symbolize(e.addr);
}

std::string jsonStr(const std::string &s) {
  std::string r = "\"";
  for (unsigned char c : s) {
    if (c == '"' || c == '\\') { r += '\\'; r += c; }
    else if (c == '\n') r += "\\n";
    else if (c == '\t') r += "\\t";
    else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); r += b; }
    else r += c;
  }
  return r + "\"";
}

} // namespace

const char *statusName(int s) {
  static const char *n[] = {"ok", "assertion", "data_race", "deadlock", "livelock",
                            "happens_before", "signal", "hang", "bound", "error", "redundant", "certify"};
  return s >= 0 && s < 12 ? n[s] : "?";
}

std::string eventText(const Shared &S, const Event &e) {
  char b[256];
  std::string loc = locName(S, e);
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
  default: snprintf(b, sizeof b, "?");
  }
  std::string r = b;
  if (e.racy) r += "  [racy]";
  if (e.kind == EvLoad || e.kind == EvRmw || e.kind == EvCasFail) {
    r += e.rf == -1 ? "  (initial value)" : e.rf < 0 ? "  (promised: a later write's value, not yet written)"
                                                : "  (from #" + std::to_string(e.rf) + ")";
    if (e.rf > &e - S.events) r += " LATER WRITE";
    if (e.stale) r += " STALE";
  }
  if (e.sync >= 0 && e.kind != EvStart) r += "  syncs with #" + std::to_string(e.sync);
  return r;
}

void printReport(const Shared &S, const Options &O, const char *test, uint64_t execs, const std::string &output) {
  Src fs = parseSrc(S.failSrc);
  printf("FAIL  %s  (%s, execution %lu)\n", test, statusName(S.status), (unsigned long)execs);
  printf("  %s\n", S.msg);
  if (S.failSrc) printf("  at %s:%d  %s\n", base(fs.file).c_str(), fs.line, sourceLine(fs).c_str());
  if (O.quiet || S.nevents == 0) return;

  printf("\n  Failing execution (%u events):\n", S.nevents);
  printf("  %5s  %-3s  %-58s %s\n", "#", "thr", "operation", "source");
  for (uint32_t i = 0; i < S.nevents; ++i) {
    const Event &e = S.events[i];
    // Collapse repeated identical operations (spin loops).
    uint32_t j = i;
    while (j + 1 < S.nevents && S.events[j + 1].tid == e.tid && S.events[j + 1].src == e.src &&
           S.events[j + 1].kind == e.kind && S.events[j + 1].value == e.value && S.events[j + 1].rf == e.rf &&
           S.events[j + 1].other == e.other && S.events[j + 1].addr == e.addr && e.src)
      ++j;
    Src s = parseSrc(e.src);
    std::string op = eventText(S, e);
    if (j > i) op += "  x" + std::to_string(j - i + 1);
    std::string where = e.src ? base(s.file) + ":" + std::to_string(s.line) : "";
    printf("  %5u  T%-2d  %-58s %-18s %s\n", i, e.tid, op.c_str(), where.c_str(),
           e.src ? sourceLine(s).substr(0, 70).c_str() : "");
    i = j;
  }
  if (S.status == StRace) {
    Src o = parseSrc(S.raceSrc);
    printf("\n  Conflicting earlier access: %s by T%d at %s:%d  %s\n", S.raceWhat, S.raceTid, base(o.file).c_str(),
           o.line, sourceLine(o).c_str());
  }
  if (!output.empty()) printf("\n  Program output in this execution:\n%s\n", output.c_str());
}

std::string graphJson(const Shared &S) {
  std::string r;
  char buf[512];
  auto src = [&](const char *p) {
    Src s = parseSrc(p);
    if (!p) return std::string("null");
    return "{\"file\":" + jsonStr(s.file) + ",\"line\":" + std::to_string(s.line) + ",\"col\":" +
           std::to_string(s.col) + ",\"text\":" + jsonStr(sourceLine(s)) + "}";
  };
  r += "\"locations\":[";
  for (uint32_t i = 0; i < S.nlocs; ++i) {
    snprintf(buf, sizeof buf, "%s{\"id\":%u,\"name\":%s,\"addr\":%lu,\"size\":%u,\"racy\":%s}", i ? "," : "", i,
             jsonStr(S.locs[i].name).c_str(), (unsigned long)S.locs[i].addr, S.locs[i].size,
             S.locs[i].racy ? "true" : "false");
    r += buf;
  }
  r += "],\n\"events\":[\n";
  for (uint32_t i = 0; i < S.nevents; ++i) {
    const Event &e = S.events[i];
    snprintf(buf, sizeof buf,
             "%s{\"id\":%u,\"tid\":%d,\"kind\":\"%s\",\"order\":\"%s\",\"loc\":%d,\"addr\":%lu,\"size\":%lu,"
             "\"value\":%lu,\"old\":%lu,\"rf\":%d,\"stale\":%s,\"racy\":%s,\"pair\":%s,\"shared\":%s,\"sync\":%d,\"mo_next\":%d,\"other\":%d,",
             i ? ",\n" : "", i, e.tid, kindName(e.kind), orderName(e.order), e.loc, (unsigned long)e.addr,
             (unsigned long)e.size, (unsigned long)e.value, (unsigned long)e.old, e.rf, e.stale ? "true" : "false",
             e.racy ? "true" : "false", e.pair ? "true" : "false", e.shared ? "true" : "false", e.sync, e.moNext, e.other);
    r += buf;
    r += "\"label\":" + jsonStr(eventText(S, e)) + ",\"src\":" + src(e.src) + "}";
  }
  return r + "\n]";
}

void writeJson(const Shared &S, const Options &O, const char *test, uint64_t execs, uint64_t pruned, bool complete,
               const std::string &output, const std::vector<std::string> *limits, const std::string *how) {
  if (O.json.empty()) return;
  FILE *f = fopen(O.json.c_str(), "w");
  if (!f) { perror(O.json.c_str()); return; }
  auto src = [&](const char *p) {
    Src s = parseSrc(p);
    if (!p) return std::string("null");
    return "{\"file\":" + jsonStr(s.file) + ",\"line\":" + std::to_string(s.line) + ",\"col\":" +
           std::to_string(s.col) + ",\"text\":" + jsonStr(sourceLine(s)) + "}";
  };
  fprintf(f, "{\"tool\":\"atomicdbg\",\"kind\":\"check\",\"version\":1,\"tests\":%d,\n", O.ntests);
  fprintf(f, "\"test\":%s,\"result\":\"%s\",\"status\":\"%s\",\"message\":%s,\n", jsonStr(test).c_str(),
          S.status == StOk ? "pass" : S.status == StBound ? "incomplete" : "fail", statusName(S.status), jsonStr(S.msg).c_str());
  fprintf(f, "\"model\":\"%s\",\"base_model\":\"%s\",", O.model.c_str(), O.mca ? "mca" : O.cxx ? "c++" : "rc11");
  fprintf(f, "\"ignored\":[");
  for (size_t k = 0; k < O.ignore.size(); ++k)
    fprintf(f, "%s{\"spec\":%s,\"executions\":%lu}", k ? "," : "", jsonStr(O.ignore[k]).c_str(), (unsigned long)S.ignored[k]);
  fprintf(f, "],");
  fprintf(f, "\"executions\":%lu,\"pruned\":%lu,\"complete\":%s,\"exhaustive\":%s,\"preemption_bound\":%d,\n",
          (unsigned long)execs, (unsigned long)pruned, complete ? "true" : "false",
          complete && !S.boundHit ? "true" : "false", O.bound);
  if (limits) {
    fprintf(f, "\"limits\":[");
    for (size_t k = 0; k < limits->size(); ++k) fprintf(f, "%s%s", k ? "," : "", jsonStr((*limits)[k]).c_str());
    fprintf(f, "],\"how\":%s,\n", jsonStr(*how).c_str());
  }
  if (!O.hbA.empty())
    fprintf(f, "\"hb_query\":{\"a\":%s,\"b\":%s,\"checks\":%lu},\n", jsonStr(O.hbA).c_str(), jsonStr(O.hbB).c_str(),
            (unsigned long)S.hbChecks);
  fprintf(f, "\"fail_src\":%s,\"fail_event\":%d,\n", src(S.failSrc).c_str(), S.status == StOk ? -1 : S.failEvent);
  fprintf(f, "\"outcomes\":[");
  for (uint32_t i = 0; i < S.noutcomes; ++i) {
    const Outcome &o = S.outcomes[i];
    fprintf(f, "%s{", i ? "," : "");
    for (uint32_t k = 0; k < o.n; ++k) fprintf(f, "%s%s:%lld", k ? "," : "", jsonStr(o.names[k]).c_str(), (long long)o.vals[k]);
    fprintf(f, "}");
  }
  fprintf(f, "],\"outcomes_complete\":%s,\n", S.outcomesFull ? "false" : "true");
  if (S.status == StRace)
    fprintf(f, "\"race\":{\"tid\":%d,\"what\":%s,\"src\":%s},\n", S.raceTid, jsonStr(S.raceWhat).c_str(),
            src(S.raceSrc).c_str());

  fprintf(f, "%s,\n", graphJson(S).c_str());
  // Edges: po (program order), rf (reads-from), sw (synchronizes-with), mo (modification order).
  fprintf(f, "\"edges\":[\n");
  bool first = true;
  auto edge = [&](int a, int b, const char *t) {
    fprintf(f, "%s{\"from\":%d,\"to\":%d,\"type\":\"%s\"}", first ? "" : ",\n", a, b, t);
    first = false;
  };
  std::map<int, int> lastOf;
  for (uint32_t i = 0; i < S.nevents; ++i) {
    const Event &e = S.events[i];
    if (lastOf.count(e.tid)) edge(lastOf[e.tid], i, "po");
    lastOf[e.tid] = i;
    if (e.rf >= 0) edge(e.rf, i, "rf");
    if (e.sync >= 0) edge(e.sync, i, "sw");
    if (e.moNext >= 0) edge(i, e.moNext, "mo");
  }
  fprintf(f, "\n],\n\"output\":%s}\n", jsonStr(output).c_str());
  fclose(f);
}

} // namespace adbg
