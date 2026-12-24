"""Translates straight-line C11 litmus tests to AArch64, x86-64 and RISC-V with
the standard mappings of C++ atomics, as GCC and Clang compile them
(https://www.cl.cam.ac.uk/~pes20/cpp/cpp0xmappings.html):

  AArch64: load relaxed LDR, acquire/seq_cst LDAR; store relaxed STR,
           release/seq_cst STLR; fence acquire DMB ISHLD, relaxed nothing, others DMB ISH;
           RMWs as LSE SWP/LDADD with A/L by order.
  x86-64:  loads and non-seq_cst stores MOV; seq_cst store XCHG; seq_cst
           fence MFENCE, other fences nothing; exchange XCHG (herd7 has no XADD).
  RISC-V:  load acquire lw; fence r,rw; seq_cst load fence rw,rw; lw; fence r,rw;
           store release fence rw,w; sw; seq_cst store the same;
           fence acquire fence r,rw, release fence rw,w, acq_rel fence.tso,
           seq_cst fence rw,rw; RMWs amoswap.w/amoadd.w with .aq/.rl/.aqrl.
"""
import re

import litmus
from litmus import Unsupported

ORD = r"memory_order_(\w+)"
STMTS = [
    ("load", re.compile(r"int\s+([A-Za-z_]\w*)\s*=\s*atomic_load_explicit\(\s*(\w+)\s*,\s*" + ORD + r"\s*\)")),
    ("store", re.compile(r"atomic_store_explicit\(\s*(\w+)\s*,\s*(-?\d+)\s*,\s*" + ORD + r"\s*\)")),
    ("fence", re.compile(r"atomic_thread_fence\(\s*" + ORD + r"\s*\)")),
    ("xchg", re.compile(r"int\s+([A-Za-z_]\w*)\s*=\s*atomic_exchange_explicit\(\s*(\w+)\s*,\s*(-?\d+)\s*,\s*" + ORD + r"\s*\)")),
    ("add", re.compile(r"int\s+([A-Za-z_]\w*)\s*=\s*atomic_fetch_add_explicit\(\s*(\w+)\s*,\s*(-?\d+)\s*,\s*" + ORD + r"\s*\)")),
    ("pload", re.compile(r"int\s+([A-Za-z_]\w*)\s*=\s*\*\s*(\w+)")),
    ("pstore", re.compile(r"\*\s*(\w+)\s*=\s*(-?\d+)")),
]


def ops(body):
    """The statements of a thread, as dicts: k is the kind (load, store, xchg,
    add or fence), o the order, x the location, r the register, v the value."""
    out = []
    for s in filter(None, (x.strip() for x in body.split(";"))):
        for kind, rx in STMTS:
            if m := rx.fullmatch(s):
                g = m.groups()
                if kind == "load": out.append(dict(k="load", r=g[0], x=g[1], o=g[2]))
                elif kind == "store": out.append(dict(k="store", x=g[0], v=int(g[1]), o=g[2]))
                elif kind == "fence": out.append(dict(k="fence", o=g[0]))
                elif kind in ("xchg", "add"): out.append(dict(k=kind, r=g[0], x=g[1], v=int(g[2]), o=g[3]))
                elif kind == "pload": out.append(dict(k="load", r=g[0], x=g[1], o="relaxed"))
                else: out.append(dict(k="store", x=g[0], v=int(g[1]), o="relaxed"))
                break
        else:
            raise Unsupported(f"statement not straight-line atomics: {s}")
    return out


ACQ = {"acquire", "consume", "acq_rel", "seq_cst"}
REL = {"release", "acq_rel", "seq_cst"}


# For each architecture: the code of thread n, whose statements are ops() and
# whose parameters point to locs. Returns its lines, the initial values of its
# registers, and {C register: machine register}.

def aarch64(n, code, locs):
    addr = {x: f"X{10 + i}" for i, x in enumerate(locs)}
    regs, lines = {}, []
    for op in code:
        if op["k"] == "fence":
            if op["o"] != "relaxed": lines.append("DMB ISHLD" if op["o"] in ("acquire", "consume") else "DMB ISH")
            continue
        a = addr[op["x"]]
        if "r" in op: regs[op["r"]] = f"X{len(regs)}"
        w = lambda r: "W" + regs[r][1:]
        if op["k"] == "load": lines.append(f"{'LDAR' if op['o'] in ACQ else 'LDR'} {w(op['r'])},[{a}]")
        elif op["k"] == "store":
            lines += [f"MOV W20,#{op['v']}", f"{'STLR' if op['o'] in REL else 'STR'} W20,[{a}]"]
        else:
            sfx = ("A" if op["o"] in ACQ else "") + ("L" if op["o"] in REL else "")
            ins = "SWP" if op["k"] == "xchg" else "LDADD"
            lines += [f"MOV W20,#{op['v']}", f"{ins}{sfx} W20,{w(op['r'])},[{a}]"]
    init = " ".join(f"{n}:{r}={x};" for x, r in addr.items())
    return lines, init, regs


X86_REGS = ["eax", "ebx", "ecx", "edx", "esi", "edi", "r8d", "r9d"]


def x86(_n, code, _locs):
    regs, lines = {}, []
    for op in code:
        if op["k"] == "fence":
            if op["o"] == "seq_cst": lines.append("MFENCE")
            continue
        x = op["x"]
        if "r" in op:
            if len(regs) == len(X86_REGS) - 1: raise Unsupported("too many registers for x86")
            regs[op["r"]] = X86_REGS[len(regs)]
        if op["k"] == "load": lines.append(f"MOVL ({x}),%{regs[op['r']]}")
        elif op["k"] == "store":
            if op["o"] == "seq_cst": lines += [f"MOVL ${op['v']},%r9d", f"XCHGL %r9d,({x})"]
            else: lines.append(f"MOVL ${op['v']},({x})")
        elif op["k"] == "xchg": lines += [f"MOVL ${op['v']},%{regs[op['r']]}", f"XCHGL %{regs[op['r']]},({x})"]
        else: raise Unsupported("fetch_add: herd7's x86 model has no XADD")
    return lines, "", {r: "r" + a[1:] if a.startswith("e") else a[:-1] for r, a in regs.items()}


def riscv(n, code, locs):
    addr = {x: f"x{10 + i}" for i, x in enumerate(locs)}
    regs, lines = {}, []
    fence = {"acquire": "fence r,rw", "consume": "fence r,rw", "release": "fence rw,w", "acq_rel": "fence.tso",
             "seq_cst": "fence rw,rw"}
    for op in code:
        if op["k"] == "fence":
            if op["o"] != "relaxed": lines.append(fence[op["o"]])
            continue
        a = addr[op["x"]]
        if "r" in op: regs[op["r"]] = f"x{5 + len(regs)}" if len(regs) < 3 else f"x{28 + len(regs) - 3}"
        if op["k"] == "load":
            if op["o"] == "seq_cst": lines.append("fence rw,rw")
            lines.append(f"lw {regs[op['r']]},0({a})")
            if op["o"] in ACQ: lines.append("fence r,rw")
        elif op["k"] == "store":
            if op["o"] in REL: lines.append("fence rw,w")
            lines += [f"ori x9,x0,{op['v']}", f"sw x9,0({a})"]
        else:
            sfx = ".aqrl" if op["o"] in ("acq_rel", "seq_cst") else ".aq" if op["o"] in ACQ else ".rl" if op["o"] in REL else ""
            ins = "amoswap.w" if op["k"] == "xchg" else "amoadd.w"
            lines += [f"ori x9,x0,{op['v']}", f"{ins}{sfx} {regs[op['r']]},x9,({a})"]
    init = " ".join(f"{n}:{r}={x};" for x, r in addr.items())
    return lines, init, regs


ARCHS = {  # {name: (herd7's name, how a thread is compiled)}
    "aarch64": ("AArch64", aarch64),
    "x86": ("X86_64", x86),
    "riscv": ("RISCV", riscv),
}


def translate(t, arch):
    """Test t for herd7's model of arch, and {register: its C name}, both as thread:register."""
    head, compile_thread = ARCHS[arch]
    columns, inits, names = [], [], {}
    for n, params, body in t.threads:
        lines, init, regs = compile_thread(n, ops(body), [v for _, v in params])
        columns.append([f"P{n}"] + lines)
        if init: inits.append(init)
        for c, a in regs.items(): names[f"{n}:{a}"] = f"{n}:{c}"
    registers = {c: a for a, c in names.items()}
    for o in t.observed:
        if ":" in o and o not in registers: raise Unsupported(f"register {o} not written")
    cond = t.cond
    for c, a in registers.items(): cond = re.sub(rf"\b{re.escape(c)}\b", a, cond)
    return litmus.assembly(head, t, columns, inits, [registers.get(o, o) for o in t.observed], cond), names
