#!/usr/bin/env python3
"""Checks adbg binary on litmus tests. Needs its Python packages.

  validate/binary_diff.py [--count N] [--seed S]
  validate/binary_diff.py [--count N] [--seed S] DIR_OR_FILE...

The first form compares it with herd7's x86-TSO model on assembly tests from diy7. Both run the same instructions, so the
sets of outcomes must be equal. herd7 and diy7 must be in PATH.

The second form takes C11 tests (gen_corpus.py makes some). GCC and clang build them at several levels. Each outcome must
be one that adbg check --model x86 finds, since that model covers every compiler. Tests with a data race are left out."""
import argparse, collections, json, os, pathlib, random, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

import adbg_run, herd7, litmus

ROOT = pathlib.Path(__file__).resolve().parent.parent
EDGES = "PodRR PodRW PodWR PodWW PosRR PosRW PosWR PosWW MFencedWR MFencedRR Rfe Fre Coe Rfi Fri Coi"
ATOMIC = "[Exch,PodWR] [Exch,PodWW] [PodRW,Exch] [PodWW,Exch] [Exch,PodRR]"
BATCH = 12
BUILDS = [("clang++-21", "-O0"), ("clang++-21", "-O2"), ("g++", "-O0"), ("g++", "-O2")]
CLOBBERS = '"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "memory"'


def generate(directory):
    """Litmus tests of up to 6 edges and 4 threads."""
    subprocess.run(["diy7", "-arch", "X86_64", "-size", "6", "-nprocs", "4", "-safe", f"{EDGES} {ATOMIC}", "-o", str(directory)],
                   capture_output=True)
    return sorted(directory.glob("*.litmus"))


class Test:
    def __init__(self, path, i):
        self.path, self.name, text = path, f"t{i}", path.read_text()
        body = text[text.index("{"):]
        initial, rest = body[1:body.index("}")], body[body.index("}") + 1:]
        if re.search(r"=\s*[1-9]", initial): sys.exit(f"{path}: initial values are not supported")
        table, self.condition = re.split(r"\n(?=exists|forall|~exists|locations|filter)", rest, maxsplit=1)
        rows = [r.rstrip(" ;").split("|") for r in table.strip().splitlines()]
        self.threads = [[r[t].strip() for r in rows[1:] if r[t].strip()] for t in range(len(rows[0]))]
        self.registers = sorted(set(re.findall(r"(\d+):(r\w+)=", self.condition)))
        self.variables = sorted(set(re.findall(r"\((\w+)\)", table)))
        self.observed = [v for v in self.variables if re.search(rf"\[?\b{v}\b\]?=", self.condition)]

    def source(self):
        """An ADBG_TEST with the instructions as inline assembly. It stores the registers of the condition at the end."""
        n, out = self.name, ["#include <atomicdbg.h>", "#include <thread>", 'extern "C" {']
        out += [f"alignas(64) int {n}_{v};" for v in self.variables] + [f"long {n}_{t}_{r};" for t, r in self.registers] + ["}"]
        for t, code in enumerate(self.threads):
            lines = [re.sub(r"\((\w+)\)", rf"{n}_\1(%rip)", c) for c in code]
            lines += [f"movq %{r}, {n}_{u}_{r}(%rip)" for u, r in self.registers if int(u) == t]
            code = " ".join(json.dumps(l.replace("%", "%%") + "\n") for l in lines)
            out.append(f"static void {n}_p{t}() {{ asm volatile({code} ::: {CLOBBERS}); }}")
        out.append(f"ADBG_TEST({n}) {{")
        out += [f"  std::thread a{t}({n}_p{t});" for t in range(len(self.threads))] + [f"  a{t}.join();" for t in range(len(self.threads))]
        out += [f'  ADBG_OBSERVE("{t}:{r}", (int){n}_{t}_{r});' for t, r in self.registers]
        out += [f'  ADBG_OBSERVE("{v}", {n}_{v});' for v in self.observed]
        return "\n".join(out + ["}"]) + "\n"


def run_binary(source, *options, compiler=None):
    """{test: its result} from adbg binary."""
    results = source.with_suffix(".".join(["", compiler or "", *options, "json"]).replace("=", ""))
    env = {**os.environ, **({"ADBG_CXX": compiler} if compiler else {})}
    r = subprocess.run([sys.executable, str(ROOT / "adbg"), "binary", str(source), "--results", str(results), *options], capture_output=True, text=True, env=env)
    if not results.exists(): sys.exit(r.stdout[-1000:] + r.stderr[-1000:])
    return {x["test"]: x for x in map(json.loads, results.read_text().splitlines())}


def states(result):
    return frozenset(frozenset(o.items()) for o in result["outcomes"])


def batches(items):
    return [items[i:i + BATCH] for i in range(0, len(items), BATCH)]


def show(states):
    return "; ".join(sorted(map(litmus.fmt, states)))


def compare_assembly(args, tmp, pool):
    """Compares with herd7. Returns the number of tests that differ, or None if there are none."""
    (tmp / "litmus").mkdir()
    paths = generate(tmp / "litmus")
    chosen = random.Random(args.seed).sample(paths, min(args.count, len(paths)))
    tests = [Test(p, i) for i, p in enumerate(chosen)]

    def run(batch):
        source = tmp / f"{batch[0].name}.cpp"
        source.write_text("".join(t.source() for t in batch))
        return run_binary(source)
    ours = {k: v for r in pool.map(run, batches(tests)) for k, v in r.items()}
    different = outcomes = 0
    for t, herd in zip(tests, pool.map(lambda t: herd7.run(t.path), tests)):
        mine, expected = states(ours[t.name]), frozenset(frozenset((k.strip("[]"), v) for k, v in s) for s in herd.states)
        outcomes += len(expected)
        if ours[t.name]["complete"] and mine == expected: continue
        different += 1
        print(f"DIFFERENT {t.path.name}: {ours[t.name]['message']} only adbg: {show(mine - expected)}  only herd7: {show(expected - mine)}")
    print(f"{len(paths)} tests generated, {len(tests)} compared: {len(tests) - different} equal, {different} different; {outcomes} outcomes")
    return different if tests else None


def compare_source(args, tmp, pool):
    """Compares with adbg check --model x86. Returns the number of tests that show another outcome."""
    loaded = list(litmus.load(args.paths)[0].items())
    loaded = random.Random(args.seed).sample(loaded, min(args.count, len(loaded)))

    def run(batch):
        """[(test, Result of adbg check, {build: result})]"""
        sources = {tag: t.source for tag, t in batch}
        model = adbg_run.run_tests(sources, "x86", tmp)
        source = tmp / f"{batch[0][0]}_binary.cpp"
        source.write_text(litmus.PRELUDE + "\n".join(sources.values()))
        built = {b: run_binary(source, "--std=c++23", f"--opt={b[1]}", compiler=b[0]) for b in BUILDS}
        return [(t.name, model[tag], {b: r[tag] for b, r in built.items()}) for tag, t in batch]
    counts = collections.Counter()
    for name, model, built in (r for rs in pool.map(run, batches(loaded)) for r in rs):
        if model.status != "ok" or not model.exhaustive:
            counts[model.status] += 1
            continue
        counts["compared"] += 1
        counts["outcomes of the model"] += len(model.states)
        counts["outcomes of the programs"] += len(frozenset().union(*map(states, built.values())))
        for build, r in built.items():
            extra = states(r) - model.states
            if r["complete"] and not extra: continue
            counts["different"] += 1
            print(f"DIFFERENT {name} {' '.join(build)}: {r['message']} only the program: {show(extra)}")
    print(f"{len(loaded)} tests, {len(BUILDS)} builds each: " + ", ".join(f"{k} {n}" for k, n in counts.items()))
    return counts["different"] if counts["compared"] else None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--count", type=int, default=400, help="compare this many tests, chosen at random (default 400)")
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(max(1, (os.cpu_count() or 4) * 3 // 4)) as pool:
        different = (compare_source if args.paths else compare_assembly)(args, pathlib.Path(tmp), pool)
    return 1 if different or different is None else 0


if __name__ == "__main__":
    sys.exit(main())
