"""herd7 C litmus tests: parsing and translation to atomicdbg tests.

A state is a frozenset of (name, value). A name is a location, or
thread:register.

Supports the C11 subset: atomic_* calls with explicit orders, fences, plain
int accesses, locals and control flow. Kernel-style tests (READ_ONCE,
smp_mb, spin_lock, ...) follow the Linux kernel model, not C++, and are
rejected.
"""
import dataclasses, itertools, pathlib, re, typing

KERNEL = re.compile(r"\b(READ_ONCE|WRITE_ONCE|smp_\w+|spin_\w+|rcu_\w+|synchronize_rcu|xchg\w*|cmpxchg\w*|atomic_(add|sub|inc|dec)(_\w+)?\b(?!_explicit))")
VALUE = re.compile(r"(-?\d+)")


class Unsupported(Exception):
    """The test uses something that a translation cannot express."""


class Thread(typing.NamedTuple):
    number: int
    params: list  # (type, location) for each pointer parameter
    body: str


@dataclasses.dataclass
class Test:
    """A parsed litmus test. A name in it is a location, or `thread:register`."""
    name: str
    init: dict      # {location: (type or "", value)}
    threads: list
    kind: str       # "exists", "~exists" or "forall"
    cond: str       # the final condition, without kind
    observed: list  # the names whose final values herd7 prints
    file: pathlib.Path | None = None  # set by load()
    source: str = ""                  # its ADBG_TEST, set by load()

    def registers(self, thread):
        """The observed registers of a thread, given by number."""
        return [name.split(":")[1] for name in self.observed if name.startswith(f"{thread}:")]


def strip_comments(s):
    s = re.sub(r"\(\*.*?\*\)", " ", s, flags=re.S)
    s = re.sub(r"//[^\n]*", " ", s)
    return re.sub(r"/\*.*?\*/", " ", s, flags=re.S)


def match_brace(s, i):
    """Index just past the brace matching s[i] == '{'."""
    depth = 0
    for j in range(i, len(s)):
        if s[j] == "{": depth += 1
        elif s[j] == "}":
            depth -= 1
            if depth == 0: return j + 1
    raise Unsupported("unbalanced braces")


def parse(text):
    """The Test in a .litmus file's text."""
    s = strip_comments(text)
    m = re.match(r'\s*C\s+(\S+)\s*(?:"[^"]*"\s*)?', s)
    if not m: raise Unsupported("not a C litmus test")
    name, i = m.group(1), m.end()
    while (km := re.compile(r"\w+=[^\n]*\n\s*").match(s, i)): i = km.end()  # Generator=..., Orig=...
    if s[i:i + 1] != "{": raise Unsupported("no initial state")
    j = match_brace(s, i)
    init = {}
    for item in s[i + 1:j - 1].split(";"):
        item = item.strip()
        if not item: continue
        im = re.fullmatch(r"(?:(?P<type>[\w ]+?\*?)\s+)?\[?(?P<var>[\w:]+)\]?\s*(?:=\s*(?P<val>\S+))?", item)
        if not im: raise Unsupported(f"initial state: {item}")
        if ":" in im["var"]: raise Unsupported("initial register values")
        val = im["val"] or "0"
        if not VALUE.fullmatch(val): raise Unsupported(f"initial value {val}")
        init[im["var"]] = ((im["type"] or "").strip(), int(val))
    i = j
    threads = []
    while True:
        m = re.compile(r"\s*(?:void\s+)?P(\d+)\s*\(([^)]*)\)\s*").match(s, i)
        if not m: break
        params = []
        for p in filter(None, (x.strip() for x in m.group(2).split(","))):
            pm = re.fullmatch(r"(.*?)\*\s*(\w+)", p)
            if not pm: raise Unsupported(f"parameter {p}")
            params.append((pm.group(1).strip(), pm.group(2)))
        b = m.end()
        if s[b] != "{": raise Unsupported("thread body")
        e = match_brace(s, b)
        threads.append(Thread(int(m.group(1)), params, s[b + 1:e - 1]))
        i = e
    if not threads: raise Unsupported("no threads")
    rest = s[i:]
    observed = []
    lm = re.search(r"locations\s*\[([^\]]*)\]", rest)
    if lm: observed += [x.strip() for x in lm.group(1).split(";") if x.strip()]
    if re.search(r"\bfilter\b", rest): raise Unsupported("filter clause")
    cm = re.search(r"(~\s*exists|exists|forall)\s*(.*)", rest, re.S)
    if not cm: raise Unsupported("no final condition")
    kind, cond = re.sub(r"\s", "", cm.group(1)), cm.group(2).strip()
    for tok in re.findall(r"(\d+:\w+|\[?[A-Za-z_]\w*\]?)\s*!?=", cond):
        tok = tok.strip("[]")
        if tok not in observed: observed.append(tok)
    body = " ".join(t.body for t in threads)
    if KERNEL.search(body): raise Unsupported("Linux kernel primitives")
    if re.search(r"\b(spin|lock|unlock|mutex)\w*\s*\(", body): raise Unsupported("locks")
    return Test(name, init, threads, kind, cond, observed)


def ident(name):
    """name as an identifier."""
    return re.sub(r"\W", "_", name)


def thread_body(params, body, regs):
    """A thread's body, checked, with the registers in `regs` declared at its top."""
    if re.search(r"\breturn\b", body): raise Unsupported("return in a thread")
    for ty, var in params:
        if "atomic" not in ty and re.search(rf"\batomic_\w+\(\s*{var}\b", body):
            raise Unsupported("atomic operation on a non-atomic location")
        if re.search(r"\bconst\b", ty) and re.search(rf"\*\s*{var}\s*=[^=]", body):
            raise Unsupported("write through a const pointer")
    pre = []
    for r in regs:  # a register declared in a nested block is 0 when the block does not run
        m = re.search(rf"\b(?:int|long|long long|intptr_t)\s+{r}\b", body)
        if m and body[:m.start()].count("{") > body[:m.start()].count("}"):
            body = body[:m.start()] + r + body[m.end():]
            pre.append(f"int {r} = 0;")
    return " ".join(pre) + body


def translate(t, tag):
    """C++ source for litmus test t as ADBG_TEST `tag`, observing what herd prints."""
    types = {}
    for _, params, _ in t.threads:
        for ty, var in params: types.setdefault(var, ty)
    for var, (ty, _) in t.init.items():
        if ty: types.setdefault(var, ty.rstrip("*").strip())
        else: types.setdefault(var, "int")
    out = [f"namespace ns_{tag} {{"]
    for var, ty in types.items():
        if "*" in ty: raise Unsupported("pointer-valued locations")
        ty = types[var] = re.sub(r"\b(const|volatile)\b", "", ty).strip()  # the threads' parameters keep them
        out.append(f"{ty} {var};")
    for n, params, body in t.threads:
        rs = t.registers(n)
        for r in rs: out.append(f"long long out_{n}_{r};")
        sig = ", ".join(f"{ty} *{var}" for ty, var in params)
        save = "".join(f" out_{n}_{r} = {r};" for r in rs)
        body = thread_body(params, body, rs)
        out.append(f"void P{n}({sig}) {{\n{body}\n{save}\n}}")
    out.append(f"}}\nADBG_TEST({tag}) {{\n  using namespace ns_{tag};")
    for var, ty in types.items():
        v = t.init.get(var, ("", 0))[1]
        out.append(f"  atomic_store_explicit(&{var}, {v}, memory_order_relaxed);" if "atomic" in ty else f"  {var} = {v};")
    for n, params, _ in t.threads:
        out.append(f"  std::thread t{n}(P{n}" + "".join(f", &{var}" for _, var in params) + ");")
    for n, _, _ in t.threads: out.append(f"  t{n}.join();")
    for o in t.observed:
        if ":" in o:
            n, r = o.split(":")
            if int(n) not in (x.number for x in t.threads): raise Unsupported(f"register {o}")
            out.append(f'  ADBG_OBSERVE("{o}", out_{n}_{r});')
        elif o in types:
            ty = types[o]
            val = f"atomic_load_explicit(&{o}, memory_order_relaxed)" if "atomic" in ty else o
            out.append(f'  ADBG_OBSERVE("{o}", {val});')
        else:
            raise Unsupported(f"location {o}")
    out.append("}")
    return "\n".join(out)


def racy(t):
    """Test t with plain variables, accessed in racy scopes, for the atomic
    locations that it only loads and stores with relaxed order. None if it has
    no such location. The outcomes should be the same."""
    relaxed = r"\batomic_(load|store)_explicit\(\s*{}\s*((?:,[^,()]*)?),\s*memory_order_relaxed\s*\)"
    names = {var: ty for _, params, _ in t.threads for ty, var in params}
    names = [v for v, ty in names.items() if ty == "atomic_int" and not (v in t.init and t.init[v][0])
             and all(len(re.findall(rf"\b{v}\b", b)) == len(re.findall(relaxed.format(v), b)) for _, _, b in t.threads)]
    if not names: return None
    threads = []
    for n, params, body in t.threads:
        for v in names: body = re.sub(relaxed.format(v), rf"racy_\1({v}\2)", body)
        threads.append(Thread(n, [("long" if v in names else ty, v) for ty, v in params], body))
    return dataclasses.replace(t, threads=threads)


def find(paths):
    """The .litmus files among paths and below the directories among them."""
    return sorted(p for x in map(pathlib.Path, paths) for p in ([x] if x.suffix == ".litmus" else x.rglob("*.litmus")))


def load(paths, change=lambda t: t):
    """The tests among paths, as {tag: Test}, and {name: why} for those that
    cannot be translated. A tag is unique and an identifier; it names the
    test's ADBG_TEST. change may alter a test before its translation, or give
    None to leave it out."""
    tests, unsupported = {}, {}
    for f in find(paths):
        name = f.stem
        try:
            t = parse(f.read_text())
            name = t.name
            tag = f"t{len(tests)}_{ident(name)[:60]}"
            if not (t := change(t)): continue
            t.file, t.source = f, translate(t, tag)
            tests[tag] = t
        except Unsupported as e:
            unsupported[name] = str(e)
    return tests, unsupported


def assembly(arch, t, columns, inits, locations, cond):
    """A litmus test for herd7's architecture `arch`, with test t's name and
    kind. columns has the lines of each thread, the first being its name."""
    inits = [*inits, *(f"{x}={v};" for x, (_, v) in t.init.items() if v)]
    width = [max(map(len, c)) + 1 for c in columns]
    rows = itertools.zip_longest(*columns, fillvalue="")
    body = [" " + "|".join(f" {x:<{w}}" for x, w in zip(row, width)) + ";" for row in rows]
    return "\n".join([f"{arch} {t.name}\n{{\n{' '.join(inits)}\n}}", *body, f"locations [{'; '.join(locations)};]", f"{t.kind} {cond}", ""])


def state(text, rename=lambda name: name):
    """The state '1:r0=0; [x]=1;'. rename gives a name to use instead, or None to leave a value out."""
    pairs = ((rename(k.strip().strip("[]")), v) for k, v in (kv.split("=") for kv in text.split(";") if kv.strip()))
    return frozenset((k, int(v)) for k, v in pairs if k is not None)


def fmt(st):
    """The inverse of state(), sorted by name."""
    return " ".join(f"{k}={v};" for k, v in sorted(st))


def holds(cond, states):
    """Whether some state satisfies a final condition (without its quantifier)."""
    e = re.sub(r"\[?((?:\d+:)?[A-Za-z_]\w*)\]?\s*(!?=)\s*(-?\d+)",
               lambda m: f"(s[{m[1]!r}] {'!=' if m[2] == '!=' else '=='} {m[3]})", cond)
    e = e.replace("/\\", " and ").replace("\\/", " or ").replace("~", " not ")
    return any(eval(e, {"__builtins__": {}}, {"s": dict(s)}) for s in states)


PRELUDE = """#include <stdatomic.h>
#include <atomicdbg.h>
#include <thread>
static inline long racy_load(long *p) { ADBG_RACY_SCOPE(); return *p; }
static inline void racy_store(long *p, long v) { ADBG_RACY_SCOPE(); *p = v; }
"""
