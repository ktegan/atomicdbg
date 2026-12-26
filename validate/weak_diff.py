"""Compares the search of adbg binary with herd7's AArch64 and RISC-V models on assembly litmus tests, such as those of diy7.
usage: weak_diff.py TEST.litmus...

Both run the same instructions, so the outcomes must be equal."""
import collections, itertools, os, pathlib, re, subprocess, sys, tempfile, time
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from binary import arm64, promising, riscv64
from binary.clocks import merged
from binary.layout import NoVerdict
from binary.promising import Search
from binary.weak_state import Thread, merge

TARGET = {arm64: ["--target=aarch64", "-march=armv8.4-a"], riscv64: ["--target=riscv64", "-march=rv64gc", "-mno-relax"]}
CODE, DATA, LIMIT = 0x10000, 0x40000, 8  # seconds for each test


def assemble(lines, arch):
    source = "\n".join(re.sub(r"\b(LC\d+|Fail\d+|L[a-z]*\d+)\b", r".L\1", l) for l in lines) + "\n"
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["clang-21", *TARGET[arch], "-c", "-x", "assembler", "-", "-o", d + "/o"], input=source.encode(), check=True)
        subprocess.run(["llvm-objcopy-21", "-O", "binary", "-j", ".text", d + "/o", d + "/b"], check=True)
        return pathlib.Path(d, "b").read_bytes()


def parse(text, arch):
    """(code of each thread, initial registers of each, {location: address}, initial memory)"""
    body = text[text.index("{"):]
    initial, rest = body[1:body.index("}")], body[body.index("}") + 1:]
    table = re.split(r"\n(?=exists|forall|~exists|locations|filter)", rest, maxsplit=1)[0]
    rows = [r.rstrip().rstrip(";").split("|") for r in table.strip().splitlines()]
    codes = [assemble([r[t].strip() for r in rows[1:] if r[t].strip()], arch) for t in range(len(rows[0]))]
    places, regs, mem = {}, [[0] * arch.COUNT for _ in codes], {}
    place = lambda name: places.setdefault(name, DATA + 64 * len(places))
    for entry in re.split(r"[;\n]", initial):
        if m := re.match(r"\s*(\d+):[Xx](\d+)=(\w+)\s*$", entry): regs[int(m[1])][int(m[2])] = int(m[3], 0) if m[3][0].isdigit() else place(m[3])
        elif m := re.match(r"\s*(?:(u?int\d+_t|int) )?\[?(\w+)\]?=(\w+)\s*$", entry): mem[place(m[2])] = int(m[3], 0)
    return codes, regs, places, mem


def ours(text, wanted):
    """The outcomes that adbg allows: sets of "0:X1=2" and "[x]=1", for what `wanted` names."""
    arch = riscv64 if text.startswith("RISCV") else arm64
    codes, regs, places, mem = parse(text, arch)
    memory = {CODE: bytearray(0x10000), DATA: bytearray(0x10000)}
    for t, c in enumerate(codes): memory[CODE][t * 4096:t * 4096 + len(c)] = c
    for a, v in mem.items(): memory[DATA][a - DATA:a - DATA + 8] = v.to_bytes(8, "little")
    root = CODE + 0xf000
    first = Thread(0, root, [0] * arch.COUNT, {}, (1,))
    search = Search(arch.Emulator(memory), {}, {root, *(CODE + t * 4096 + len(c) for t, c in enumerate(codes))}, first, time.time() + LIMIT, arch=arch)
    for t, r in enumerate(regs):
        kid = search.thread_id(0, t)
        first.kids[kid] = Thread(kid, CODE + t * 4096, r, {}, (0,) * (kid + 1)).simplify()
    first.created = len(regs)
    first.simplify()
    orders, identity = {}, search.identity

    def remember(writes):
        return orders.setdefault(identity(writes), writes) and identity(writes)

    search.identity = remember
    search.run()
    if not search.complete: raise TimeoutError(search.why)
    found = set()
    for writes in orders.values():
        if not search.alone(first, writes).ok: continue
        final = {a: v.to_bytes(8, "little") for a, v in mem.items()}
        for w in writes: final[w.address] = w.data
        for ends in itertools.product(*(search.alone(k, writes).ends for k in first.kids.values())):
            private, notes, hb = {a: d for e in ends for a, d in e.mem}, {}, ()
            for e in ends:
                merge(notes, hb, e.notes, lambda w: (search.emulator.word(w), 0))
                hb = merged(hb, e.hb)
            private.update((w, d) for w, (d, _, _) in notes.items())
            outcome = set()
            for name in wanted:
                if m := re.match(r"(\d+):[Xx](\d+)$", name): value = ends[int(m[1])].log[0][1][int(m[2])] & 0xffffffff
                else: value = int.from_bytes({**private, **final}.get(places.get(name.strip("[]")), bytes(8))[:4], "little")
                outcome.add(f"{name}={value}")
            found.add(frozenset(outcome))
    return found


class WithRegisters(promising.Alone):
    """The outcomes of litmus tests need all registers."""

    def end(self, th, first):
        return super().end(th, first)._replace(log=(("saw", tuple(th.regs[:32])),))


promising.Alone = WithRegisters


def compare(path):
    text, name = pathlib.Path(path).read_text(), pathlib.Path(path).name
    mixed = ["-variant", "mixed"] if re.search(r"uint64_t \w+\[", text) else []  # accesses of several sizes to an array
    try: out = subprocess.run(["herd7", *mixed, path], capture_output=True, text=True, timeout=LIMIT).stdout
    except subprocess.TimeoutExpired: return name, "herd7 not finished", "", 0, 0
    herd = {frozenset(x.strip() for x in l.split(";") if x.strip()) for l in out.splitlines() if l.endswith(";") and "=" in l}
    if not herd: return name, "herd7 gives nothing", out[:200], 0, 0
    start = time.time()
    try: mine = ours(text, sorted({x.split("=")[0] for o in herd for x in o}))
    except TimeoutError as e: return name, "not finished", str(e), 0, time.time() - start
    except Exception as e: return name, "error", f"{type(e).__name__} {e}"[:300], 0, time.time() - start
    if mine == herd: return name, "equal", "", len(herd), time.time() - start
    show = lambda x: " | ".join(" ".join(sorted(o)) for o in list(x)[:3])
    kind = "we allow more" if mine > herd else "we allow less" if mine < herd else "different"
    return name, kind, f"only ours: {show(mine - herd)}  only herd7: {show(herd - mine)}", len(herd), time.time() - start


def main():
    counts, shown, slowest = collections.Counter(), collections.Counter(), (0, "")
    with ProcessPoolExecutor(min(12, os.cpu_count())) as pool:
        for name, result, text, outcomes, seconds in pool.map(compare, sys.argv[1:], chunksize=4):
            counts[result] += 1
            counts["outcomes"] += outcomes
            slowest = max(slowest, (round(seconds, 2), name))
            shown[result] += 1
            if text and shown[result] <= 6: print(f"{result}: {name}  {text}")
    print(dict(counts), "slowest", slowest)
    return 0 if counts["equal"] == len(sys.argv) - 1 else 1


if __name__ == "__main__":
    sys.exit(main())
