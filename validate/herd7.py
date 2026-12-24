"""Runs herd7 and reads its answer."""
import dataclasses, pathlib, re, subprocess

import litmus

CAT = pathlib.Path(__file__).parent / "cat"


class Error(Exception):
    """herd7 gave no answer."""


@dataclasses.dataclass
class Answer:
    states: frozenset       # the final states the model allows (litmus.state)
    undefined: bool         # whether the model calls the test undefined, by a data race
    executions: int | None  # None if herd7 does not say
    observation: str        # how the final condition held: Always, Sometimes or Never


def run(path, cat=None, rename=lambda name: name, timeout=600):
    """The answer for a litmus test under the model `cat`, or under herd7's
    model of the test's architecture. rename maps the names in the states, and
    gives None for one to leave out."""
    cmd = ["herd7", "-I", str(CAT), *(["-model", str(cat)] if cat else []), str(path)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise Error(f"no result after {timeout} s")
    lines = r.stdout.splitlines()
    first = next((i for i, l in enumerate(lines) if l.startswith("States ")), None)
    if first is None: raise Error((r.stderr or r.stdout).strip()[-300:] or "no output")
    states = lines[first + 1:first + 1 + int(lines[first].split()[1])]
    try:
        states = frozenset(litmus.state(s, rename) for s in states)
    except ValueError:  # a symbolic value: it depends only on itself
        raise Error("a value out of thin air")
    count = re.search(r"Positive: (\d+) Negative: (\d+)", r.stdout)
    observation = re.search(r"^Observation \S+ (\w+)", r.stdout, re.M)
    return Answer(states, any(l.strip() in ("Undef", "Flag *undef*") for l in lines), count and int(count[1]) + int(count[2]),
                  observation[1] if observation else "?")
