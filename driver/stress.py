"""adbg stress: runs the tests natively on this machine."""
import pathlib, subprocess, sys, tempfile

from driver.toolchain import CXX, ROOT, Compiler, is_source


def stress(args):
    """Builds the tests without instrumentation, with runtime/stress.c, and runs them."""
    mode = [args.opt, "-g", "-pthread", "-DADBG_STRESS", *(["-fsanitize=thread"] if args.tsan else [])]
    compiler, own = Compiler.of(args), Compiler("", (), (), ())
    commands = {ROOT / "runtime/stress.c": own} | {pathlib.Path(f).resolve(): compiler for f in args.files}
    with tempfile.TemporaryDirectory() as tmp:
        inputs = []
        for i, (f, c) in enumerate(commands.items()):
            inputs.append(f"{tmp}/{i}.o" if is_source(f) else str(f))
            if is_source(f) and subprocess.run([*c.command(f, *mode), "-c", "-o", inputs[-1]]).returncode:
                sys.exit("adbg: compilation failed")
        exe = f"{tmp}/stress"
        if subprocess.run([CXX, *mode, *inputs, *args.cxxflags, "-ldl", "-o", exe]).returncode: sys.exit("adbg: link failed")
        a = ["--delay", str(args.delay)]
        if args.test: a += ["--test", args.test]
        a += ["--time", str(args.time)] if args.time else ["--iterations", str(args.iterations)]
        return subprocess.run([exe, *a]).returncode
