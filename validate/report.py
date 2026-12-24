"""The file in which herd_diff.py keeps a comparison, for the scripts that
start from atomicdbg's results."""
import dataclasses, json, pathlib, subprocess, sys

import litmus

ROOT = pathlib.Path(__file__).resolve().parent.parent


def revision():
    """The commit of this checkout, with "-dirty" if files changed since."""
    return subprocess.run(["git", "-C", str(ROOT), "describe", "--always", "--dirty"], capture_output=True, text=True).stdout.strip()


@dataclasses.dataclass
class Test:
    """One test's results. States are as in litmus.state."""
    file: pathlib.Path
    status: str                 # atomicdbg's, as in adbg_run.Result
    how: str
    executions: int | None
    states: frozenset
    herd_executions: int | None
    herd_states: frozenset      # empty if herd7 gave none


@dataclasses.dataclass
class Report:
    model: str                  # atomicdbg's --model
    cat: str | None             # herd7's model; None: its model of the hardware `model`
    tests: dict                 # {name: Test}
    counts: dict                # {kind of result: number of tests}
    diffs: list                 # {test, file, kind, info, expected} for each test that does not match
    unsupported: dict           # {name: why it was not translated}
    revision: str = dataclasses.field(default_factory=revision)

    def save(self, path):
        states = lambda s: sorted(map(litmus.fmt, s))
        results = {name: dict(file=str(t.file.resolve()), adbg_status=t.status, adbg_how=t.how, adbg_execs=t.executions,
                              herd_execs=t.herd_executions, adbg=states(t.states), herd=states(t.herd_states))
                   for name, t in self.tests.items()}
        fields = {**vars(self), "results": results}
        del fields["tests"]
        pathlib.Path(path).write_text(json.dumps(fields, indent=1))


def load(path, models=None):
    """The Report in a file. Exits if it is not about one of `models`."""
    d = json.loads(pathlib.Path(path).read_text())
    if models and d["model"] not in models: sys.exit(f"{path} is about --model {d['model']}, not {' or '.join(models)}")
    if (rev := d.get("revision", "an unknown revision")) != (now := revision()):
        print(f"note: {path} was made at {rev}; this is {now}", file=sys.stderr)
    states = lambda s: frozenset(map(litmus.state, s))
    tests = {name: Test(ROOT / r["file"], r["adbg_status"], r["adbg_how"], r["adbg_execs"], states(r["adbg"]), r["herd_execs"], states(r["herd"]))
             for name, r in d["results"].items()}
    return Report(d["model"], d["cat"], tests, d["counts"], d["diffs"], d["unsupported"], rev)
