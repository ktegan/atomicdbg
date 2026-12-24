#!/usr/bin/env python3
"""The compiled-code layer: checks the code a real compiler emits.

For each C11 litmus test, it compiles each thread with clang -O2 for a target.
It turns the assembly into a litmus test for that architecture, and runs it on
herd7's model of the hardware. atomicdbg must allow every outcome for the
target (`--model aarch64|x86|riscv`). In contrast, herd_diff.py --arch assumes
the textbook mappings. The approach is that of Téléchat (Geeson and Sewell).

  validate/compiler_diff.py --arch aarch64 --adbg-from build/litmus/aarch64.json [TEST.litmus | DIR]...

The atomicdbg outcomes come from the report of `herd_diff.py --arch ARCH
--report ...`. Each thread writes its registers to memory, so that herd
observes them. It uses pointer parameters on aarch64 and riscv, and globals on
x86, which has too few argument registers. --conditions prints herd's verdict
on each test's own exists clause.
"""
import argparse, collections, concurrent.futures, os, pathlib, re, subprocess, sys, tempfile

import herd7, litmus, report, verdict
from litmus import Unsupported

CC = os.environ.get("ADBG_CC", "clang-21")
TARGET = {"aarch64": "aarch64-linux-gnu", "riscv": "riscv64-linux-gnu", "x86": "x86_64-linux-gnu"}
HEAD = {"aarch64": "AArch64", "riscv": "RISCV", "x86": "X86_64"}  # herd7's names
PARAM_REGS = {"aarch64": [f"X{i}" for i in range(8)], "riscv": [f"x{10 + i}" for i in range(8)]}
RV_ABI = {"zero": "x0", "ra": "x1", "sp": "x2", "gp": "x3", "tp": "x4", "t0": "x5", "t1": "x6", "t2": "x7",
          "s0": "x8", "s1": "x9", **{f"a{i}": f"x{10 + i}" for i in range(8)},
          **{f"s{i}": f"x{16 + i}" for i in range(2, 12)}, **{f"t{i}": f"x{25 + i}" for i in range(3, 7)}}


def c_source(t, arch):
    """One C function per thread; observed registers go out through pointers.
    On x86, which passes only six arguments in registers, locations and
    outputs are globals instead (g_x, out_N_r)."""
    out = ["#include <stdatomic.h>"]
    for n, params, body in t.threads:
        regs = t.registers(n)
        code = litmus.thread_body(params, body, regs)
        if arch == "x86":
            out += [f"extern {ty} g_{v};" for ty, v in params] + [f"extern int out_{n}_{r};" for r in regs]
            pointers = " ".join(f"{ty} *{v} = &g_{v};" for ty, v in params)
            save = " ".join(f"out_{n}_{r} = {r};" for r in regs)
            out.append(f"void P{n}(void) {{\n{pointers}\n{code}\n{save}\n}}")
        else:
            sig = ", ".join([f"{ty} *{v}" for ty, v in params] + [f"int *out_{r}" for r in regs])
            save = " ".join(f"*out_{r} = {r};" for r in regs)
            out.append(f"void P{n}({sig}) {{\n{code}\n{save}\n}}")
    return "\n".join(out) + "\n"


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


def to_litmus(t, arch, fns):
    """Test t with the compiled functions as its threads. The registers it observes are locations out_N_r."""
    columns, inits = [], []
    for n, params, _ in t.threads:
        if f"P{n}" not in fns: raise Unsupported("no function in the assembly")
        columns.append([f"P{n}"] + convert(arch, fns[f"P{n}"]))
        if arch == "x86": continue
        names = [v for _, v in params] + [f"out_{n}_{r}" for r in t.registers(n)]
        if len(names) > len(PARAM_REGS[arch]): raise Unsupported("too many parameters")
        inits += [f"{n}:{r}={v};" for v, r in zip(names, PARAM_REGS[arch])]
    location = lambda s: re.sub(r"(\d+):(\w+)", r"out_\1_\2", s)
    return litmus.assembly(HEAD[arch], t, columns, inits, map(location, t.observed), f"({location(t.cond)})")


def c_name(name):
    """The name in the C test of a location of to_litmus(). None for a machine register."""
    return None if ":" in name else re.sub(r"^out_(\d+)_(\w+)$", r"\1:\2", name)


def compiled(t, arch, work, cflags=()):
    """herd7's Answer for test t compiled for arch."""
    source, test = work / f"{t.file.stem}.c", work / f"{t.file.stem}.{arch}.litmus"
    source.write_text(c_source(t, arch))
    r = subprocess.run([CC, f"--target={TARGET[arch]}", "-O2", "-S", "-ffreestanding", "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
                        *(["-fno-pic"] if arch == "x86" else []), *cflags, "-o", "-", str(source)], capture_output=True, text=True)
    if r.returncode: raise Unsupported("compile: " + (r.stderr.strip().splitlines() or ["no message"])[-1])
    test.write_text(to_litmus(t, arch, functions(r.stdout)))
    return herd7.run(test, rename=c_name)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--arch", choices=sorted(TARGET), required=True)
    ap.add_argument("--adbg-from", metavar="REPORT", required=True, help="atomicdbg's outcomes: a --report of herd_diff.py --arch ARCH")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--cflags", default="", help="extra compiler flags, e.g. -march=armv8.1-a")
    ap.add_argument("--conditions", action="store_true", help="print herd7's verdict on each test's condition")
    ap.add_argument("--keep", help="directory to keep the generated .c and .litmus files in")
    a = ap.parse_args()
    ours = report.load(a.adbg_from, [a.arch]).tests
    tests, unsupported = litmus.load(a.paths)
    compared, problems, observations = 0, [], {}
    skipped = collections.Counter({"outside the supported C subset": len(unsupported)})
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(a.keep or tmp)
        work.mkdir(parents=True, exist_ok=True)
        with concurrent.futures.ThreadPoolExecutor(a.jobs) as ex:
            jobs = {t.name: ex.submit(compiled, t, a.arch, work, a.cflags.split()) for t in tests.values()}
        for name, job in sorted(jobs.items()):
            try:
                answer = job.result()
            except (Unsupported, herd7.Error) as e:
                skipped["no answer from herd7" if isinstance(e, herd7.Error) else str(e).split(":")[0]] += 1
                continue
            observations[name] = answer.observation
            if name not in ours or ours[name].status != "ok":
                skipped["no states from atomicdbg"] += 1
                continue
            compared += 1
            if extra := answer.states - ours[name].states:
                problems.append(f"atomicdbg --model {a.arch} forbids an outcome of {name}: {'  '.join(sorted(map(litmus.fmt, extra)))}")
    print(f"clang -O2 --target={TARGET[a.arch]} {a.cflags} on herd7's {HEAD[a.arch]} model vs atomicdbg --model {a.arch}: {compared} tests compared")
    if a.conditions:
        for name in sorted(observations): print(f"  condition {observations[name]:<10} {name}")
    return verdict.finish(compared, problems, skipped, allowed=skipped)


if __name__ == "__main__":
    sys.exit(main())
