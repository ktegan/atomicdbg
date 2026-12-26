"""adbg binary: checks the machine code of the tests, as the compiler and linker made it, on x86, ARM64 or RISC-V."""
import hashlib, json, os, pathlib, platform, re, shutil, subprocess, sys, tempfile, time

from driver import runner
from driver.toolchain import CC, CXX, ROOT, Compiler, is_c, is_source, usage

NAMES = {"x86_64": "x86", "aarch64": "ARM64", "riscv64": "RISC-V"}

# The processor that a name of --arch or a hardware --model stands for, as Clang and ELF files call it.
PROCESSOR = {"aarch64": "aarch64", "arm64": "aarch64", "riscv": "riscv64"}


class CannotCheck(Exception):
    """The program cannot be built or checked. The message says why."""


class WrongOption(CannotCheck):
    """The same, because of the user's options."""


def binary(args):
    """Runs adbg binary. One file that is an executable is checked as it is. Everything else is compiled and linked first."""
    if args.time <= 0: usage("--time must be positive")
    for f in args.files:
        if not os.path.isfile(f): usage(f"{f}: no such file")
    try:
        if why := unavailable(): raise CannotCheck(why)
        with tempfile.TemporaryDirectory() as tmp:
            program = os.path.realpath(args.files[0])
            if len(args.files) > 1 or is_source(program) or not is_program(program):
                program = build(args.files, Compiler.of(args), args.opt, tmp, PROCESSOR.get(args.arch))
            elif args.cxxflags or args.define or args.include or args.arch: usage("compiler flags have no effect on a finished program")
            results = run_tests(program, args.test, args.time)
    except WrongOption as e: usage(e)
    except CannotCheck as e: sys.exit(f"adbg: {e}")
    if args.results:
        with open(args.results, "a") as f: f.writelines(json.dumps(r) + "\n" for r in results)
    return 0 if all(r["result"] == "pass" for r in results) else 1


def unavailable():
    """Why adbg binary cannot run here, or ""."""
    if platform.machine() not in NAMES or sys.platform != "linux": return "adbg binary needs Linux on x86-64, ARM64 or RISC-V"
    try:
        import capstone, unicorn
    except ImportError as e:
        return f"adbg binary needs the Python packages unicorn and capstone: pip install unicorn capstone  ({e})"
    return ""


def is_program(file):
    """Whether the file is an ELF executable. A position-independent one has the type of a shared library, so the name decides."""
    with open(file, "rb") as f: head = f.read(18)
    return head[:4] == b"\x7fELF" and head[16] in (2, 3) and not re.search(r"\.so(\.|$)", file)


def cross(target):
    """The flags with which Clang compiles, and those with which it links, for another processor. ADBG_SYSROOT: where that one's
    libraries are, if not where the distribution installs them."""
    if not target: return [], []
    if "clang" not in pathlib.Path(CXX).name: raise WrongOption(f"--arch needs Clang. For GCC, set ADBG_CXX and ADBG_CC to a compiler for {target}")
    root, name = os.environ.get("ADBG_SYSROOT"), pathlib.Path(CXX).name.replace("clang++", "lld")
    flags = [f"--target={target}-linux-gnu", *([f"--sysroot={root}", f"--gcc-toolchain={root}/usr"] if root else [])]
    return flags, [*flags, f"-fuse-ld={name if shutil.which(name) else 'lld'}"]


def build(files, compiler, opt, tmp, target=None):
    """Builds the tests with the user's compiler and flags. Only -g is added, which does not change the code."""
    commands, inputs, (compiling, linking) = {}, [], cross(target)
    names = {"aarch64": "arm64", "riscv64": "riscv64"}
    hint = f". Building for {target} needs its C++ library, such as libstdc++-14-dev-{names[target]}-cross, or ADBG_SYSROOT" if target else ""
    for i, f in enumerate(pathlib.Path(f).resolve() for f in files):
        inputs.append(f"{tmp}/{i}.o" if is_source(f) else str(f))
        if is_source(f): commands[inputs[-1]] = compiler.command(f, *compiling, opt, "-g", "-pthread", "-DADBG_STRESS")
    start, program = f"{tmp}/start.o", f"{tmp}/test"
    commands[start] = [CC, *compiling, "-O1", str(ROOT / "runtime/binary.c")]
    for out, command in commands.items():
        if subprocess.run([*command, "-c", "-o", out]).returncode: raise CannotCheck(f"compilation failed{hint}")
    if subprocess.run([CXX, *linking, opt, "-g", "-pthread", *inputs, start, *compiler.cxxflags, "-o", program]).returncode: raise CannotCheck(f"link failed{hint}")
    print("built with: " + " ".join([CC if all(map(is_c, files)) else CXX, *([f"--target={target}"] if target else []), opt, *(f"-D{d}" for d in compiler.define), *compiler.cxxflags]))
    return program


def run_tests(program, only, limit):
    """Checks the program's tests, or only the one named, for up to `limit` seconds each. Prints and returns their results."""
    from binary.process import NoVerdict, machine_of, starter
    data = pathlib.Path(program).read_bytes()
    made_by = subprocess.run(["readelf", "-p", ".comment", program], capture_output=True, text=True).stdout
    made_by = ", ".join(dict.fromkeys(re.findall(r"\]\s+(.*)", made_by))) or "unknown"
    print(f"program: sha256 {hashlib.sha256(data).hexdigest()[:16]}, compilers: {made_by}", flush=True)
    if (machine := machine_of(program)) not in NAMES: raise CannotCheck(f"programs for {machine} are not supported")
    try: command = starter(program)
    except NoVerdict as e: raise CannotCheck(e)
    listed = subprocess.run([*command, program, "--list"], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if command and listed.returncode: raise CannotCheck(f"the program does not start: {listed.stderr.strip()}")
    if listed.returncode or b"adbg_binary_start" not in data:
        raise CannotCheck("this program is not linked with runtime/binary.c, or is stripped")
    tests = [t for t in listed.stdout.split() if only in (None, t)]
    if not tests: raise WrongOption(f"no test {only}" if only else "no tests")
    results = []
    for test in tests:
        try:
            result = run_test(program, test, limit)
        except NoVerdict as e:
            print(f"INCOMPLETE  {test}  nothing was checked: {e}", flush=True)
            result = {"result": "incomplete", "message": str(e), "complete": False, "outcomes": []}
        results.append({"test": test, **result})
    return results


def run_test(program, test, limit):
    """Checks one test and prints the result. Returns what --results gets."""
    from binary.layout import Failure
    from binary.process import Process
    start = time.time()
    process = Process(program, test)
    if process.machine == "x86_64":
        from binary.search import Search
        search = Search(process, start, limit)
    else:
        from binary import promising
        search = promising.of(process, start, limit)
    try:
        outcomes, failure = search.run(), None
    except Failure as e:
        outcomes, failure = {}, str(e)
    size = f"{search.size()}, {time.time() - start:.1f} s"
    unreached = [k for k, hit in search.reached.items() if not hit]
    if failure:
        failure = demangled(failure)
        print(f"FAIL  {test}  {failure}  ({size})")
        print_trace(process, search.path(), {t: [rip, *search.callers(stack)] for t, rip, stack in search.here})
    elif not search.complete and not outcomes: print(f"INCOMPLETE  {test}  no execution ended  ({size})")
    else: print(f"PASS  {test}  {f'every execution on {NAMES[process.machine]}' if search.complete else f'not exhaustive: {search.why}'}  ({size})")
    if not failure:
        for outcome in sorted(outcomes):
            if outcome: print("    " + "  ".join(f"{n}={v}" for n, v in outcome))
        # No failure: other hardware or another compiler may reach it.
        for n, place in unreached if search.complete else (): print(f"    never on {NAMES[process.machine]}: {n}  ({place})")
    sys.stdout.flush()
    return {"result": "fail" if failure else "pass" if outcomes else "incomplete", "message": failure or "",
            "complete": search.complete and not failure, "outcomes": [dict(o) for o in sorted(outcomes)]}


def print_trace(process, steps, here):
    """Prints the steps that led to a failure, and where threads are then. here: {thread: its position, and its callers'}."""
    def access(a, d): return f"{process.describe(a)} = {int.from_bytes(d, 'little'):#x}"

    def brief(s): return f"its {'store to' if s.writes else 'load of'} {process.describe((s.writes or s.reads)[0][0])}"

    lines, out = process.lines({s.rip for s in steps} | {a for at in here.values() for a in at}), []
    for s in steps:
        if s.what == "store": text = "store  " + ", ".join(access(*w) for w in s.writes) + "  reaches memory"
        elif s.what == "fail": text = "store  " + ", ".join(access(*w) for w in s.writes) + "  fails"
        elif s.what in ("wake", "timeout"): text = {"wake": "wakes up spuriously", "timeout": "times out"}[s.what]
        elif s.writes and s.reads: text = "rmw    " + ", ".join(access(*r) for r in s.reads) + "  ->  " + ", ".join(access(*w) for w in s.writes)
        elif s.reads: text = "load   " + ", ".join(access(*r) for r in s.reads)
        elif s.writes: text = "store  " + ", ".join(access(*w) for w in s.writes)
        else: text = "fence" if s.what == "run" else s.what
        if s.over: text += f"  (before {brief(s.over)})"
        out.append(f"    T{s.thread}  {text:<62}  {os.path.basename(lines.get(s.rip, ''))}".rstrip())
    for t, addresses in here.items():
        own = [lines[a] for a in addresses if a in lines]
        mine = next((l for l in own if not l.startswith("/usr/")), own[0] if own else "")
        if mine: out.append(f"    T{t}  {'is here':<62}  {os.path.basename(mine)}")
    if out: print(demangled("\n".join(out)))


def demangled(text):
    return subprocess.run(["c++filt"], input=text, capture_output=True, text=True).stdout.rstrip("\n")
