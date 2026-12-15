#!/usr/bin/env python3
"""The compiled-code layer: compiles each thread of C11 litmus tests with the
real compiler (clang -O2) for a target, turns the assembly it emits into a
litmus test for that architecture, runs it on herd7's model of the hardware,
and checks that every outcome is one atomicdbg allows for the target
(`--model aarch64|x86|riscv`). This covers what the compiler actually emits
rather than the textbook mappings that herd_diff.py --arch assumes (the
approach of Téléchat, Geeson and Sewell).

  validate/compiled.py --arch aarch64 --report build/litmus/aarch64.json [TEST.litmus | DIR]...

REPORT.json is from `herd_diff.py --arch ARCH --report ...` (its atomicdbg
outcomes). Registers are passed out through memory, so herd observes them:
through pointer parameters on aarch64 and riscv, through globals on x86
(too few argument registers). --conditions prints herd's verdict on each
test's own exists clause.
"""
import argparse, concurrent.futures as cf, json, os, pathlib, re, subprocess, sys, tempfile
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import litmus

CC = "clang-21"
TARGET = {"aarch64": "aarch64-linux-gnu", "riscv": "riscv64-linux-gnu", "x86": "x86_64-linux-gnu"}
HEAD = {"aarch64": "AArch64", "riscv": "RISCV", "x86": "X86_64"}
PARAM_REGS = {"aarch64": [f"X{i}" for i in range(8)], "riscv": [f"x{10 + i}" for i in range(8)]}
RV_ABI = {"zero": "x0", "ra": "x1", "sp": "x2", "gp": "x3", "tp": "x4", "t0": "x5", "t1": "x6", "t2": "x7",
          "s0": "x8", "s1": "x9", **{f"a{i}": f"x{10 + i}" for i in range(8)},
          **{f"s{i}": f"x{16 + i}" for i in range(2, 12)}, **{f"t{i}": f"x{25 + i}" for i in range(3, 7)}}


class Unsupported(Exception):
    pass


def c_source(t, arch):
    """One C function per thread; observed registers go out through pointers.
    On x86, which passes only six arguments in registers, locations and
    outputs are globals instead (g_x, out_N_r)."""
    out = ["#include <stdatomic.h>"]
    regs = {}
    for n, params, body in t["threads"]:
        rs = [o.split(":")[1] for o in t["observed"] if ":" in o and o.split(":")[0] == str(n)]
        regs[n] = rs
        if arch == "x86":
            out += [f"extern {ty} g_{v};" for ty, v in params] + [f"extern int out_{n}_{r};" for r in rs]
            ptrs = " ".join(f"{ty} *{v} = &g_{v};" for ty, v in params)
            save = " ".join(f"out_{n}_{r} = {r};" for r in rs)
            out.append(f"void P{n}(void) {{\n{ptrs}\n{litmus.thread_body(params, body, rs)}\n{save}\n}}")
            continue
        sig = ", ".join([f"{ty} *{v}" for ty, v in params] + [f"int *out_{r}" for r in rs])
        save = " ".join(f"*out_{r} = {r};" for r in rs)
        out.append(f"void P{n}({sig}) {{\n{litmus.thread_body(params, body, rs)}\n{save}\n}}")
    return "\n".join(out) + "\n", regs


def functions(asm):
    """{name: [instruction lines]} from clang's assembly output."""
    fns, cur = {}, None
    for l in asm.splitlines():
        l = re.split(r"\s(//|#)\s", " " + l)[0].strip() if not l.lstrip().startswith(("//", "#")) else ""
        if not l: continue
        if m := re.fullmatch(r"(P\d+):", l): cur = fns.setdefault(m[1], []); continue
        if cur is None: continue
        if re.fullmatch(r"\.L\w+:", l): cur.append(l); continue
        if l.startswith("."): continue
        cur.append(l)
    return fns


def convert(arch, lines):
    """clang assembly lines -> herd7 syntax; drops the final return."""
    out = []
    for l in lines:
        if l in ("ret", "retq") or l.startswith(".Lfunc_end"): continue
        if re.fullmatch(r"\.L\w+:", l): out.append(l[2:]); continue  # .LBB0_2: -> BB0_2:
        l = re.sub(r"\.L(\w+)", r"\1", l)
        if arch == "aarch64":
            ins, _, ops = l.partition("\t") if "\t" in l else l.partition(" ")
            ops = re.sub(r"\b([wx]\d+|wzr|xzr)\b", lambda m: m[1].upper(), ops.replace(" ", ""))
            if ins in ("b", "cbz", "cbnz", "tbz", "tbnz") or ins.startswith("b."):
                out.append(f"{ins.upper()} {ops}")
            else:
                out.append(f"{ins.upper()} {ops}")
        elif arch == "riscv":
            ins, _, ops = l.replace("\t", " ").partition(" ")
            ops = ",".join(RV_ABI.get(x.strip(), x.strip()) for x in re.split(r",", ops))
            ops = re.sub(r"\((\w+)\)", lambda m: f"({RV_ABI.get(m[1], m[1])})", ops)
            if ins == "li": d, v = ops.split(","); ins, ops = "ori", f"{d},x0,{v}"
            elif ins == "mv": d, s = ops.split(","); ins, ops = "addi", f"{d},{s},0"
            elif ins == "sext.w": d, s = ops.split(","); ins, ops = "addiw", f"{d},{s},0"
            out.append(f"{ins} {ops}")
        else:
            ins, _, ops = l.replace("\t", " ").partition(" ")
            if ins == "lock": ins, _, ops = ops.strip().partition(" "); ins = "lock " + ins
            ops = ops.replace(" ", "")
            if re.fullmatch(r"lock\s+or[lq]\s+\$0,\s*-?\d*\(%rsp\)", l.strip()):
                out.append("MFENCE")  # clang's seq_cst fence: a locked no-op on the stack
                continue
            if ins.startswith("lea") and "(%rip)" in ops: raise Unsupported("address of a global in a register")
            ops = re.sub(r"\b(?:g_)?(\w+)\(%rip\)", r"(\1)", ops)
            out.append(f"{ins.upper()} {ops}")
    return out


def to_litmus(t, arch, fns, regs):
    cols, inits = [], []
    for n, params, _ in t["threads"]:
        if arch == "x86":
            cols.append([f"P{n}"] + convert(arch, fns[f"P{n}"]))
            continue
        names = [v for _, v in params] + [f"out_{n}_{r}" for r in regs[n]]
        if len(names) > len(PARAM_REGS[arch]): raise Unsupported("too many parameters")
        for v, r in zip(names, PARAM_REGS[arch]): inits.append(f"{n}:{r}={v};")
        cols.append([f"P{n}"] + convert(arch, fns[f"P{n}"]))
    for var, (_, v) in t["init"].items():
        if v: inits.append(f"{var}={v};")
    locs = [f"out_{o.replace(':', '_')}" if ":" in o else o for o in t["observed"]]
    rows = max(len(c) for c in cols)
    width = [max(len(x) for x in c) + 1 for c in cols]
    body = [" " + "|".join(f" {(c[i] if i < len(c) else ''):<{w}}" for c, w in zip(cols, width)) + ";" for i in range(rows)]
    outs = " ".join(f"int out_{n}_{r};" for n in regs for r in regs[n])  # declared for herd's typing
    return (f"{HEAD[arch]} {t['name']}\n{{\n{' '.join(inits)}\n}}\n" + "\n".join(body) +
            f"\nlocations [{'; '.join(locs)};]\n{t['kind']} ({re.sub(r'(\d+):(\w+)', r'out_\1_\2', t['cond'])})\n")


def states(out):
    res, on = set(), False
    for l in out.splitlines():
        if l.startswith("States"): on = True; continue
        if on:
            if not re.search(r"=", l) or l.startswith(("Ok", "No", "Witnesses", "Condition", "Observation")): on = False; continue
            kv = {}
            for a in filter(None, (x.strip() for x in l.split(";"))):
                k, _, v = a.partition("=")
                k = k.strip().strip("[]")
                if ":" in k: continue  # machine registers; C registers come out through memory
                if m := re.fullmatch(r"out_(\d+)_(\w+)", k): k = f"{m[1]}:{m[2]}"
                kv[k] = int(v)
            res.add(" ".join(f"{k}={v};" for k, v in sorted(kv.items())))
    return res


def run_one(f, arch, work, cflags=()):
    t = litmus.parse(pathlib.Path(f).read_text())
    src, regs = c_source(t, arch)
    c = work / f"{pathlib.Path(f).stem}.c"
    c.write_text(src)
    r = subprocess.run([CC, f"--target={TARGET[arch]}", "-O2", "-S", "-ffreestanding", "-fno-asynchronous-unwind-tables",
                        "-fno-stack-protector", *cflags] + (["-fno-pic"] if arch == "x86" else []) + ["-o", "-", str(c)], capture_output=True, text=True)
    if r.returncode: raise Unsupported("compile: " + r.stderr.strip().splitlines()[-1])
    fns = functions(r.stdout)
    text = to_litmus(t, arch, fns, regs)
    lf = work / f"{pathlib.Path(f).stem}.{arch}.litmus"
    lf.write_text(text)
    h = subprocess.run(["herd7", str(lf)], capture_output=True, text=True, timeout=600)
    st = states(h.stdout)
    if not st: raise Unsupported("herd: " + (h.stdout + h.stderr).strip().splitlines()[-1] if (h.stdout + h.stderr).strip() else "herd: no output")
    obs = re.search(r"^Observation \S+ (\w+)", h.stdout, re.M)
    return t["name"], st, obs[1] if obs else "?"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--arch", choices=sorted(TARGET), required=True)
    ap.add_argument("--report", required=True, help="herd_diff.py report (atomicdbg's outcomes; --arch ARCH or any --model)")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--cflags", default="", help="extra compiler flags, e.g. -march=armv8.1-a")
    ap.add_argument("--conditions", action="store_true", help="print herd7's verdict on each test's condition")
    ap.add_argument("--keep", help="directory to keep the generated .c and .litmus files in")
    a = ap.parse_args()
    report = json.loads(pathlib.Path(a.report).read_text())
    rep = report["results"]
    files = [p for x in a.paths for p in ([pathlib.Path(x)] if x.endswith(".litmus") else sorted(pathlib.Path(x).rglob("*.litmus")))]
    norm = lambda s: " ".join(sorted(s.split()))
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(a.keep or tmp)
        work.mkdir(parents=True, exist_ok=True)
        ok, bad, skipped, observations = 0, [], {}, {}
        with cf.ThreadPoolExecutor(a.jobs) as ex:
            futs = {ex.submit(run_one, f, a.arch, work, a.cflags.split()): f for f in files}
            for fu in cf.as_completed(futs):
                try:
                    name, st, obs = fu.result()
                    observations[name] = obs
                except (Unsupported, litmus.Unsupported, subprocess.TimeoutExpired, KeyError, ValueError) as e:
                    k = str(e).split(":")[0][:60]
                    skipped[k] = skipped.get(k, 0) + 1
                    continue
                r = rep.get(name)
                if not r or r["adbg_status"] != "ok":
                    skipped["no atomicdbg result"] = skipped.get("no atomicdbg result", 0) + 1
                    continue
                allowed = {norm(s) for s in r["adbg"]}
                extra = {s for s in st if norm(s) not in allowed}
                if extra: bad.append((name, sorted(extra)))
                else: ok += 1
    print(f"clang -O2 --target={TARGET[a.arch]}{' ' + a.cflags if a.cflags else ''} on herd7's {HEAD[a.arch]} model vs atomicdbg --model {report['model']}: "
          f"{ok + len(bad)} tests compared")
    print(f"  compiled code shows only outcomes atomicdbg allows: {ok}")
    print(f"  compiled code shows outcomes atomicdbg forbids: {len(bad)}")
    for n, e in bad[:30]: print(f"    MODEL BUG?  {n}: {'  '.join(e)}")
    for k, v in sorted(skipped.items(), key=lambda x: -x[1]): print(f"  skipped ({k}): {v}")
    if a.conditions:
        for n in sorted(observations): print(f"  condition {observations[n]:<10} {n}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
