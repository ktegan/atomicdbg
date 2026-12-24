// Names of addresses and source places for messages.
#include "symbols.h"

#include <algorithm>
#include <cstring>
#include <unordered_map>
#include <vector>

#include <cstdio>
#include <cstdlib>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>

extern "C" char *__cxa_demangle(const char *, char *, size_t *, int *);

namespace adbg {

struct Sym { uintptr_t addr; size_t size; std::string name; };
static std::vector<Sym> Syms;

// Reads object symbols from the executable's .symtab to name globals.
void loadSymbols() {
  int fd = open("/proc/self/exe", O_RDONLY);
  if (fd < 0) return;
  off_t len = lseek(fd, 0, SEEK_END);
  auto *base = (const uint8_t *)mmap(nullptr, len, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (base == MAP_FAILED) return;
  uintptr_t bias = 0;
  dl_iterate_phdr([](dl_phdr_info *i, size_t, void *b) { *(uintptr_t *)b = i->dlpi_addr; return 1; }, &bias);
  auto *eh = (const Elf64_Ehdr *)base;
  auto *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
  for (int i = 0; i < eh->e_shnum; ++i) {
    if (sh[i].sh_type != SHT_SYMTAB) continue;
    auto *syms = (const Elf64_Sym *)(base + sh[i].sh_offset);
    const char *str = (const char *)(base + sh[sh[i].sh_link].sh_offset);
    for (size_t k = 0; k < sh[i].sh_size / sizeof(Elf64_Sym); ++k)
      if (ELF64_ST_TYPE(syms[k].st_info) == STT_OBJECT && syms[k].st_size)
        Syms.push_back({bias + syms[k].st_value, syms[k].st_size, str + syms[k].st_name});
  }
  std::sort(Syms.begin(), Syms.end(), [](auto &a, auto &b) { return a.addr < b.addr; });
  munmap((void *)base, len);
}

static std::string demangle(const std::string &n) {
  if (n.compare(0, 2, "_Z")) return n; // a C name: "v" would demangle as the type void
  int st = 0;
  char *d = __cxa_demangle(n.c_str(), nullptr, nullptr, &st);
  if (!d) return n;
  std::string r = d;
  free(d);
  return r;
}

// Named stack variables and struct fields, registered by instrumented code,
// also by the program's static constructors: these are constructed first.
struct Obj { uintptr_t addr; uint64_t size; const char *name; };
static __attribute__((init_priority(101))) std::vector<Obj> Objs;
static __attribute__((init_priority(101))) std::unordered_map<uintptr_t, uint32_t> ObjAt; // addr * 31 + size -> index

void nameObject(uintptr_t a, uint64_t n, const char *name) {
  auto [it, fresh] = ObjAt.try_emplace(a * 31 + n, Objs.size());
  if (fresh) Objs.push_back({a, n, name});
  else Objs[it->second].name = name;
}

std::string symbolize(uintptr_t a) {
  const Obj *best = nullptr;
  for (const Obj &o : Objs)
    if (a >= o.addr && a < o.addr + o.size && (!best || o.size < best->size)) best = &o;
  if (best) return a == best->addr ? best->name : best->name + std::string("+") + std::to_string(a - best->addr);
  auto it = std::upper_bound(Syms.begin(), Syms.end(), a, [](uintptr_t x, const Sym &s) { return x < s.addr; });
  if (it != Syms.begin()) {
    --it;
    if (a < it->addr + it->size) {
      std::string n = demangle(it->name);
      return a == it->addr ? n : n + "+" + std::to_string(a - it->addr);
    }
  }
  char buf[32];
  snprintf(buf, sizeof buf, "0x%lx", (unsigned long)a);
  return buf;
}



// "dir/file.cpp:12:5" -> "file.cpp:12"
std::string shortSrc(const char *src) {
  if (!src) return "?";
  std::string s = src;
  auto c = s.rfind(':');
  if (c != std::string::npos && s.rfind(':', c - 1) != std::string::npos) s.resize(c);
  auto sl = s.rfind('/');
  return sl == std::string::npos ? s : s.substr(sl + 1);
}

} // namespace adbg
