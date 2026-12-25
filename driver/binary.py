"""adbg binary: checks the machine code of the tests, as the compiler and linker made it, on x86-TSO."""
import hashlib, json, os, pathlib, platform, re, subprocess, sys, tempfile, time

from driver import runner
from driver.toolchain import CC, CXX, ROOT, Compiler, is_c, is_source, usage


def binary(args):
    try:
        import capstone, unicorn
    except ImportError as e:
        sys.exit(f"adbg: adbg binary needs the Python packages unicorn and capstone: pip install unicorn capstone  ({e})")
    if platform.machine() != "x86_64" or sys.platform != "linux": sys.exit("adbg: adbg binary needs Linux on x86-64")
    if args.time <= 0: usage("--time must be positive")
    with tempfile.TemporaryDirectory() as tmp:
        program = os.path.realpath(args.files[0])
        if len(args.files) > 1 or is_source(program) or not is_program(program): program = build(args, tmp)
        elif args.cxxflags or args.define or args.include: usage("compiler flags have no effect on a finished program")
        return check(program, args)


def is_program(file):
    with open(file, "rb") as f: head = f.read(18)
    return head[:4] == b"\x7fELF" and head[16] in (2, 3) and not re.search(r"\.so(\.|$)", file)


def build(args, tmp):
    """Builds the tests with the user's compiler and flags. Only -g is added, which does not change the code."""
    compiler, commands, inputs = Compiler.of(args), {}, []
    for i, f in enumerate(pathlib.Path(f).resolve() for f in args.files):
        inputs.append(f"{tmp}/{i}.o" if is_source(f) else str(f))
        if is_source(f): commands[inputs[-1]] = compiler.command(f, args.opt, "-g", "-pthread", "-DADBG_STRESS")
    start, program = f"{tmp}/start.o", f"{tmp}/test"
    commands[start] = [CC, "-O1", str(ROOT / "runtime/binary.c")]
    for out, command in commands.items():
        if subprocess.run([*command, "-c", "-o", out]).returncode: sys.exit("adbg: compilation failed")
    if subprocess.run([CXX, args.opt, "-g", "-pthread", *inputs, start, *args.cxxflags, "-o", program]).returncode: sys.exit("adbg: link failed")
    print("built with: " + " ".join([CC if all(map(is_c, args.files)) else CXX, args.opt, *(f"-D{d}" for d in args.define), *args.cxxflags]))
    return program


def check(program, args):
    from binary.process import NoVerdict
    data = pathlib.Path(program).read_bytes()
    made_by = subprocess.run(["readelf", "-p", ".comment", program], capture_output=True, text=True).stdout
    made_by = ", ".join(dict.fromkeys(re.findall(r"\]\s+(.*)", made_by))) or "unknown"
    print(f"program: sha256 {hashlib.sha256(data).hexdigest()[:16]}, compilers: {made_by}", flush=True)
    listed = subprocess.run([program, "--list"], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    tests = [t for t in listed.stdout.split() if args.test in (None, t)]
    if listed.returncode or b"adbg_binary_start" not in data: sys.exit("adbg: this program is not linked with runtime/binary.c")
    if not tests: usage(f"no test {args.test}" if args.test else "no tests")
    ok = True
    for test in tests:
        try:
            result = run_test(program, test, args.time)
        except NoVerdict as e:
            print(f"INCOMPLETE  {test}  nothing was checked: {e}", flush=True)
            result = {"result": "incomplete", "message": str(e), "complete": False, "outcomes": []}
        ok &= result["result"] == "pass"
        if args.results:
            with open(args.results, "a") as f: f.write(json.dumps({"test": test, **result}) + "\n")
    return 0 if ok else 1


def run_test(program, test, limit):
    """Checks one test and prints the result. Returns what --results gets."""
    from binary.emulator import Failure
    from binary.process import Process
    from binary.search import Search
    start = time.time()
    process = Process(program, test)
    search = Search(process, start, limit)
    try:
        outcomes, failure = search.run(), None
    except Failure as e:
        outcomes, failure = {}, str(e)
    size = f"{len(search.parents)} states, {time.time() - start:.1f} s"
    unreached = [k for k, hit in search.reached.items() if not hit]
    if failure:
        failure = demangled(failure)
        print(f"FAIL  {test}  {failure}  ({size})")
        print_trace(process, search.path(), {t: [rip, *search.callers(stack)] for t, rip, stack in search.here})
    elif not search.complete and not outcomes: print(f"INCOMPLETE  {test}  no execution ended  ({size})")
    else: print(f"PASS  {test}  {'every execution on x86' if search.complete else 'not exhaustive: stopped at --time'}  ({size})")
    if not failure:
        for outcome in sorted(outcomes):
            if outcome: print("    " + "  ".join(f"{n}={v}" for n, v in outcome))
        # No failure: other hardware or another compiler may reach it.
        for n, place in unreached if search.complete else (): print(f"    never on x86: {n}  ({place})")
    sys.stdout.flush()
    return {"result": "fail" if failure else "pass" if outcomes else "incomplete", "message": failure or "",
            "complete": search.complete and not failure, "outcomes": [dict(o) for o in sorted(outcomes)]}


def print_trace(process, steps, here):
    """Prints the steps that led to a failure, and where threads are then. here: {thread: its position, and its callers'}."""
    from binary.emulator import BLOCK, BLOCKS, HEAP, HEAPS, MAX_THREADS, STACK, STACKS
    from binary.models import FUNCTIONS

    def name(a):
        for what, start, size in ("stack", STACKS, STACK), ("thread data", BLOCKS, BLOCK), ("heap", HEAPS, HEAP):
            if start <= a < start + MAX_THREADS * size: return f"T{(a - start) // size}'s {what}+{(a - start) % size:#x}"
        return process.name(a) or hex(a)

    def access(a, d): return f"{name(a)} = {int.from_bytes(d, 'little'):#x}"

    lines, out = process.lines({s.rip for s in steps} | {a for at in here.values() for a in at}), []
    for s in steps:
        if s.what == "store": text = "store  " + ", ".join(access(*w) for w in s.writes) + "  reaches memory"
        elif s.what in ("wake", "timeout"): text = {"wake": "wakes up spuriously", "timeout": "times out"}[s.what]
        elif s.writes and s.reads: text = "rmw    " + ", ".join(access(*r) for r in s.reads) + "  ->  " + ", ".join(access(*w) for w in s.writes)
        elif s.reads: text = "load   " + ", ".join(access(*r) for r in s.reads)
        elif s.writes: text = "store  " + ", ".join(access(*w) for w in s.writes)
        else: text = "fence" if s.what == "run" else s.what
        out.append(f"    T{s.thread}  {text:<62}  {os.path.basename(lines.get(s.rip, ''))}".rstrip())
    for t, addresses in here.items():
        own = [lines[a] for a in addresses if a in lines]
        mine = next((l for l in own if not l.startswith("/usr/")), own[0] if own else "")
        if mine: out.append(f"    T{t}  {'is here':<62}  {os.path.basename(mine)}")
    if out: print(demangled("\n".join(out)))


def demangled(text):
    return subprocess.run(["c++filt"], input=text, capture_output=True, text=True).stdout.rstrip("\n")
