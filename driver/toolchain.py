"""Builds the tool, and compiles the user's sources with it."""
import concurrent.futures, dataclasses, hashlib, json, os, pathlib, re, shutil, subprocess, sys, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
PLUGIN = BUILD / "libAtomicDbgPass.so"
RUNTIME = BUILD / "libadbg_rt.a"
REORDER = BUILD / "adbg-reorder"
CXX = os.environ.get("ADBG_CXX", "clang++-21" if shutil.which("clang++-21") else "clang++")
CC = os.environ.get("ADBG_CC", "clang-21" if shutil.which("clang-21") else "clang")
SOURCE = {".cpp", ".cc", ".cxx", ".c++", ".C", ".c"}


def usage(message):
    """Ends adbg with the status for wrong arguments."""
    print(f"adbg: {message}", file=sys.stderr)
    sys.exit(2)


def run(cmd):
    """Runs a command and returns its output. If it fails, prints why and exits."""
    r = subprocess.run(list(map(str, cmd)), capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        sys.exit(f"adbg: command failed: {' '.join(map(str, cmd))}")
    return r.stdout


def build_tool():
    """Builds the plugin, the runtime and adbg-reorder if a source is newer than the last build."""
    sources = [p for d in ("pass", "runtime", "reorder", "include") for p in (ROOT / d).rglob("*")]
    sources.append(ROOT / "CMakeLists.txt")
    stamp, start = BUILD / "built", time.time()  # the time of the last build that succeeded
    if all(o.exists() for o in (PLUGIN, RUNTIME, REORDER, stamp)):
        if stamp.stat().st_mtime >= max(p.stat().st_mtime for p in sources if p.is_file()):
            return
    if not (BUILD / "CMakeCache.txt").exists():
        run(["cmake", "-S", ROOT, "-B", BUILD, "-DCMAKE_CXX_COMPILER=" + CXX])
    run(["cmake", "--build", BUILD, "-j", os.cpu_count() or 4])
    stamp.touch()
    os.utime(stamp, (start, start))


def is_source(file):
    return pathlib.Path(file).suffix in SOURCE


def is_c(file):
    return pathlib.Path(file).suffix == ".c"


@dataclasses.dataclass(frozen=True)
class Compiler:
    """The user's compiler options. Every compile command and every parse of a source uses them."""
    std: str
    include: tuple
    define: tuple
    cxxflags: tuple
    overlay: "Overlay | None" = None

    @staticmethod
    def of(args):
        return Compiler(args.std, tuple(map(os.path.abspath, args.include)), tuple(args.define), tuple(args.cxxflags))

    def flags(self, file, *mode):
        """The flags for `file`. The user's come after `mode`, the flags of the adbg command."""
        return [*([] if is_c(file) else ["-std=" + self.std]), *mode, "-I", str(ROOT / "include"),
                *(f"-I{i}" for i in self.include), *(f"-D{d}" for d in self.define), *self.cxxflags,
                *(["-ivfsoverlay", str(self.overlay.file)] if self.overlay else [])]

    def command(self, file, *mode):
        return [CC if is_c(file) else CXX, *self.flags(file, *mode), str(file)]


class Overlay:
    """Other contents for some files, which only the compiler sees. The files on disk stay as they are."""

    def __init__(self, contents, directory):
        """contents: {path as the compiler spells it: bytes}. The copies are written to `directory`."""
        self.contents = contents
        directory.mkdir(parents=True, exist_ok=True)
        roots = []
        for i, (path, data) in enumerate(contents.items()):
            copy = directory / str(i)
            copy.write_bytes(data)
            roots.append({"name": str(path), "type": "file", "external-contents": str(copy)})
        self.file = directory / "overlay.yaml"
        self.file.write_text(json.dumps({"version": 0, "use-external-names": False, "roots": roots}))


def dependencies(cmd):
    """The files that a compile command reads, spelled as the compiler does."""
    rule = run([*cmd, "-M", "-MT", "x"]).replace("\\\n", " ")
    words = re.findall(r"(?:\\.|\$\$|[^\s\\]|\\(?=\S))+", rule.removeprefix("x:"))
    return [re.sub(r"\\([ #])", r"\1", w).replace("$$", "$") for w in words]


def parallel(f, items):
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        return list(pool.map(f, items))


def linked_files(flags):
    """The files that the flags name for the linker: by path, or as -lNAME in a -LDIR."""
    dirs = [f[2:] for f in flags if f.startswith("-L")]
    libs = [f"{d}/lib{f[2:]}{ext}" for f in flags if f.startswith("-l") for d in dirs for ext in (".so", ".a")]
    return [f for f in [*flags, *libs] if os.path.isfile(f)]


def cache_key(files, commands, inputs, compiler):
    """Hash of all that a test binary depends on: the commands, the files they read, and the tool."""
    overlay = compiler.overlay.contents if compiler.overlay else {}
    mutant = os.environ.get("ADBG_ANALYSIS_MUTANT", "")  # a planted analysis bug (pass/Mutant.h)
    h = hashlib.sha1(repr((CXX, CC, [str(f) for f in files], mutant)).encode())
    for f, deps in zip(commands, parallel(dependencies, commands.values())):
        flags = commands[f] if not overlay else commands[f][:commands[f].index("-ivfsoverlay")]  # its contents count, not its name
        h.update(repr(flags).encode())
        for d in sorted(set(deps)):
            h.update(d.encode() + b"\0" + hashlib.sha1(overlay.get(os.path.abspath(d)) or pathlib.Path(d).read_bytes()).digest())
    for f in [PLUGIN, RUNTIME, *inputs, *linked_files(compiler.cxxflags)]:
        h.update(hashlib.sha1(pathlib.Path(f).read_bytes()).digest() if os.path.exists(f) else b"")
    return h.hexdigest()[:12]


def build_test(exe, files, commands, compiler):
    """Compiles the sources with instrumentation, and links all files with the runtime."""
    tmp = exe.with_name(f"{exe.name}.{os.getpid()}")
    objects = {f: f"{tmp}.{i}.o" for i, f in enumerate(commands)}
    build = lambda cmd: subprocess.run(cmd, capture_output=True, text=True)
    try:
        for r in parallel(lambda f: build([*commands[f], f"-fpass-plugin={PLUGIN}", "-c", "-o", objects[f]]), commands):
            if r.returncode != 0:
                sys.stderr.write(r.stderr)
                sys.exit("adbg: compilation failed")
        # The whole runtime: the linker would leave out interposers that only a shared library uses.
        rt = ["-Wl,--whole-archive", str(RUNTIME), "-Wl,--no-whole-archive"]
        r = build([CXX, *(str(objects.get(f, f)) for f in files), *compiler.cxxflags, *rt, "-ldl", "-o", str(tmp)])
        if r.returncode != 0:
            sys.stderr.write(r.stderr)
            sys.exit("adbg: link failed")
        os.replace(tmp, exe)  # atomic: concurrent runs never see a partial binary
    finally:
        for o in objects.values(): pathlib.Path(o).unlink(missing_ok=True)


def compile_test(files, compiler, opt, out_dir):
    """Makes the test binary for some sources. Returns its path.
    Other inputs (objects, libraries) are linked as they are.
    The binary is reused while the commands, the files they read and the tool are unchanged."""
    commands, inputs = {}, []
    for f in files:
        if is_source(f): commands[f] = compiler.command(f, "-g", opt, "-fno-discard-value-names", "-DATOMICDBG")
        else:
            inputs.append(f)
            print(f"adbg: warning: {pathlib.Path(f).name} is not compiled by adbg, so it is uninstrumented: "
                  "its atomics and memory accesses are invisible to the checker", file=sys.stderr)
    exe = out_dir / f"test-{cache_key(files, commands, inputs, compiler)}"
    if exe.exists(): os.utime(exe)
    else:
        evict(out_dir)
        build_test(exe, files, commands, compiler)
    return exe


def evict(cache):
    """Deletes test binaries unused for two days, then the least recently used beyond ADBG_CACHE_MB
    (default 1024). Those used in the last minute stay, and so do builds in progress."""
    cached = []
    for old in cache.glob("test-*"):
        try:
            st = old.stat()
            cached.append((st.st_mtime, st.st_size, old))
        except FileNotFoundError:
            pass
    megabytes = os.environ.get("ADBG_CACHE_MB", "1024")
    if not megabytes.isdigit(): usage(f"ADBG_CACHE_MB={megabytes}: expected a number")
    total, limit, now = sum(c[1] for c in cached), int(megabytes) << 20, time.time()
    for mtime, size, old in sorted(cached):
        if mtime > now - 60 or (mtime > now - 2 * 86400 and total <= limit): break
        if "." in old.name and mtime > now - 2 * 86400: continue  # an output of build_test
        old.unlink(missing_ok=True)
        total -= size


def reorder_command(file, compiler, *options):
    """The adbg-reorder command for a source."""
    file = pathlib.Path(file).resolve()
    return [str(REORDER), str(file), *options, "--", *compiler.flags(file, "-DATOMICDBG")]
