"""Compares the RISC-V instructions that binary/riscv64.py computes itself with QEMU, on random and special values.
usage: riscv64_instructions.py. Needs Clang, lld and qemu-riscv64."""
import pathlib
import random
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from binary import riscv64
from driver.toolchain import CC

SPECIAL = [0, 1, 2, 63, 64, 0x7f, 0x80, 0xff00, 0x8000, 0x7fffffff, 0x80000000, 0xffffffff, 1 << 32, 1 << 63, (1 << 63) - 1, (1 << 64) - 1]
A0, A1, A2 = 10, 11, 12  # the result, and the two inputs


def instructions():
    three = lambda op, f3: op | A0 << 7 | f3 << 12 | A1 << 15
    for op, f7, f3 in riscv64.TWO: yield three(op, f3) | (0 if (op, f7, f3) == (0x3b, 0x04, 4) else A2) << 20 | f7 << 25
    for op, f3, top in riscv64.ONE: yield three(op, f3) | top << 20
    for op, f3, top in riscv64.SHIFT:
        for n in (0, 1, 7, 31) if (op, f3) == (0x1b, 5) else (0, 1, 7, 31, 32, 63): yield three(op, f3) | n << 20 | top << 26


def main():
    random.seed(1)
    codes = list(instructions())
    values = [(random.choice(SPECIAL), random.choice(SPECIAL)) for _ in range(60)] + [(random.getrandbits(64), random.getrandbits(64)) for _ in range(60)]
    text = ".globl _start\n_start: la s0, in\nla s1, out\nli s2, %d\n1: ld a1, 0(s0)\nld a2, 8(s0)\naddi s0, s0, 16\n" % len(values)
    text += "".join(f".word {w:#x}\nsd a0, {8 * k}(s1)\n" for k, w in enumerate(codes)) + f"addi s1, s1, {8 * len(codes)}\naddi s2, s2, -1\nbnez s2, 2f\n"
    size = 8 * len(codes) * len(values)
    text += f"li a7, 64\nli a0, 1\nla a1, out\nli a2, {size}\necall\nli a7, 93\nli a0, 0\necall\n2: j 1b\n.data\n.balign 8\nin: "
    text += "\n".join(f".quad {a:#x}, {b:#x}" for a, b in values) + f"\n.bss\n.balign 8\nout: .zero {size}\n"
    with tempfile.TemporaryDirectory() as tmp:
        pathlib.Path(tmp, "t.s").write_text(text)
        subprocess.run([CC, "--target=riscv64", "-march=rv64gc", "-nostdlib", "-static", f"-fuse-ld={shutil.which('ld.lld') or 'lld'}", f"{tmp}/t.s", "-o", f"{tmp}/t"], check=True)
        out = subprocess.run(["qemu-riscv64", "-cpu", "max", f"{tmp}/t"], capture_output=True, check=True).stdout
    found, bad = iter(struct.unpack(f"<{size // 8}Q", out)), 0
    for values_of in values:
        for w in codes:
            i = riscv64.Instruction(0, w, 4, f"{w:#010x}")
            mine, theirs = i.compute(*(values_of[r - A1] for r in i.reads)), next(found)
            if mine != theirs:
                bad += 1
                if bad < 10: print(f"different: {i.text} funct3 {w >> 12 & 7} of {values_of[0]:#x}, {values_of[1]:#x}: {mine:#x}, QEMU {theirs:#x}")
    print(f"{len(codes)} instructions, {len(values)} inputs, {bad} different")
    return bad > 0


sys.exit(main())
