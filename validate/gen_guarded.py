"""Writes random litmus tests where a thread uses data only after it has seen a flag or taken a lock, for RISC-V or ARM64. There adbg binary
may treat the data as free of races, so they check that it finds the races that are left.
usage: gen_guarded.py riscv64|aarch64 DIR COUNT [SEED], then weak_diff.py DIR/*.litmus"""
import pathlib
import random
import sys

RISCV = {"load": "lw {0},0({1})", "store": "sw {0},0({1})", "set": "ori {0},x0,{1}", "skip": "beq {0},x0,{1}", "lock": "bne {0},x0,{1}",
         "acquire": "fence r,rw", "release": "fence rw,w", "fences": ["fence rw,rw", "fence.tso", "fence w,w", "fence r,r", "fence r,w"],
         "swaps": ["amoswap.w {0},{1},({2})", "amoswap.w.aq {0},{1},({2})", "amoswap.w.rl {0},{1},({2})", "amoswap.w.aqrl {0},{1},({2})"],
         "strong": [], "x": "x{}", "w": "x{}", "zero": "x0"}
ARM = {"load": "LDR {0},[{1}]", "store": "STR {0},[{1}]", "set": "MOV {0},#{1}", "skip": "CBZ {0},{1}", "lock": "CBNZ {0},{1}",
       "acquire": "DMB ISHLD", "release": "DMB ISH", "fences": ["DMB ISH", "DMB ISHST", "DMB ISHLD"],
       "swaps": [f"SWP{o} {{1}},{{0}},[{{2}}]" for o in ("", "A", "L", "AL")], "strong": ["LDAR {0},[{1}]", "STLR {0},[{1}]"],
       "x": "X{}", "w": "W{}", "zero": "WZR"}


class Thread:
    def __init__(self, a, t):
        self.a, self.t, self.code, self.next, self.seen, self.value = a, t, [], 10, [], 2 * t + 1

    def result(self):
        self.next += 1
        self.seen.append(self.next - 1)
        return self.a["w"].format(self.next - 1)

    def new(self):
        """A register with a new value."""
        self.code.append(self.a["set"].format(self.a["w"].format(5), self.value))
        self.value += 1
        return self.a["w"].format(5)

    def data(self):
        x = self.a["x"].format(6)
        for _ in range(random.choice([1, 1, 2])):
            if random.random() < .5: self.code.append(self.a["load"].format(self.result(), x))
            else: self.code.append(self.a["store"].format(self.new(), x))

    def fence(self, right):
        """Mostly the right fence, else another or none."""
        k = random.random()
        if k < .65: self.code.append(self.a[right])
        elif k < .85: self.code.append(random.choice(self.a["fences"]))

    def publish(self, flag):
        if self.a["strong"] and random.random() < .25: return self.code.append(self.a["strong"][1].format(self.new(), flag))
        self.fence("release")
        if random.random() < .25: self.data()  # not covered by the fence
        self.code.append(self.a["store"].format(self.new(), flag))

    def guard(self, flag):
        r, lock = self.result(), random.random() < .3
        if lock: self.code.append(random.choice(self.a["swaps"]).format(r, self.new(), flag))
        elif self.a["strong"] and random.random() < .3: self.code.append(self.a["strong"][0].format(r, flag))
        else: self.code.append(self.a["load"].format(r, flag))
        early = random.random() < .3
        if early: self.fence("acquire")
        self.code.append(self.a["lock" if lock and random.random() < .5 else "skip"].format(r, f"LC{self.t}"))
        if not early: self.fence("acquire")


def test(a, name):
    threads, flags = [Thread(a, t) for t in range(random.choice([2, 2, 3]))], [a["x"].format(7), a["x"].format(8)]
    for t in threads:
        first = t.t == 0 or random.random() < .15
        if not first: t.guard(flags[0] if t.t == 1 or random.random() < .4 else flags[1])
        if len(threads) == 2 or t.t != 1 or random.random() < .6: t.data()
        if first or random.random() < .5: t.publish(flags[0] if first else random.choice(flags))
        t.code.append(f"LC{t.t}:")
    seen = [f"{t.t}:{a['x'].format(r)}" for t in threads for r in t.seen]
    rows = max(len(t.code) for t in threads)
    init = "\n".join("; ".join(f"{t.t}:{a['x'].format(r)}={v}" for r, v in ((6, "x"), (7, "y"), (8, "z"))) + ";" for t in threads)
    lines = [" | ".join(f"P{t.t}" for t in threads)] + [" | ".join(t.code[k] if k < len(t.code) else "" for t in threads) for k in range(rows)]
    return (f"{'RISCV' if a is RISCV else 'AArch64'} {name}\n{{\n{init}\n}}\n" + "".join(f" {l} ;\n" for l in lines)
            + f"locations [x;y;z;{''.join(s + ';' for s in seen)}]\nexists (x=0)\n")


def main():
    machine, out, count = sys.argv[1], pathlib.Path(sys.argv[2]), int(sys.argv[3])
    random.seed(int(sys.argv[4]) if len(sys.argv) > 4 else 1)
    out.mkdir(parents=True, exist_ok=True)
    for n in range(count): (out / f"G{n:04d}.litmus").write_text(test({"riscv64": RISCV, "aarch64": ARM}[machine], f"G{n:04d}"))


main()
