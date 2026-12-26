"""Runs a compiled test binary."""
import ctypes, json, os, pathlib, signal, subprocess

from driver.toolchain import usage

# Options that go to the test binary as they are. The runtime has their defaults (runtime/options.h).
VALUES = ["test", "model", "bound", "random", "seed", "max_execs", "max_steps", "time", "jobs", "checkpoint", "checkpoint_every",
          "stale_repeat", "spurious", "promise_events", "granule", "timeout", "json", "graphs"]
SWITCHES = ["no_reuse", "no_promise_analysis", "fail_if_not_safe", "quiet", "stats"]


def runtime_args(args):
    """The test binary's arguments for those of adbg."""
    option = lambda name: "--" + name.replace("_", "-")
    given = {k: v for k, v in vars(args).items() if v is not None}
    a = [x for name in VALUES if name in given for x in (option(name), str(given[name]))]
    a += [option(name) for name in SWITCHES if given.get(name)]
    for spec in ignore_specs(args): a += ["--ignore", spec]
    return a


def ignore_specs(args):
    """--ignore specs, then those of --ignore-file (one per line, # starts a comment)."""
    specs = list(args.ignore or [])
    if args.ignore_file:
        try: text = pathlib.Path(args.ignore_file).read_text()
        except OSError as e: usage(f"--ignore-file {args.ignore_file}: {e.strerror}")
        for line in text.splitlines():
            line = line.split("#")[0].strip()
            if line: specs.append(line)
    return specs


def spawn(cmd, **kw):
    """Starts a test binary that gets SIGTERM when this process dies, even by SIGKILL."""
    libc, parent = ctypes.CDLL(None), os.getpid()
    def die_with_parent():
        libc.prctl(1, signal.SIGTERM)  # PR_SET_PDEATHSIG
        if os.getppid() != parent: os._exit(1)
    return subprocess.Popen(cmd, preexec_fn=die_with_parent, **kw)


def read_results(file):
    """The results in a --results file (docs/json-format.md)."""
    return list(map(json.loads, pathlib.Path(file).read_text().splitlines())) if os.path.exists(file) else []
