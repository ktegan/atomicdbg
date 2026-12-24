"""Runs GenMC (Kokologiannakis et al.), a model checker for C11 programs."""
import pathlib, re, subprocess

EXE = pathlib.Path(__file__).resolve().parent.parent / "build/genmc-src/Release/bin/genmc"


def run(file, *options, defines=(), timeout=3600):
    """GenMC's verdict on a C file, and a detail. The verdict is "ok",
    "assertion", "data_race", or "error" if GenMC gave no answer."""
    r = subprocess.run([str(EXE), "--disable-estimation", *options, "--", *(f"-D{d}" for d in defines), str(file)],
                       capture_output=True, text=True, timeout=timeout)
    out = r.stdout + r.stderr
    count = re.search(r"complete executions explored: (\d+)", out)
    count = f"{count[1]} executions" if count else ""
    if "Assertion violation" in out: return "assertion", count
    if r.returncode == 0 and "No errors were detected" in out: return "ok", count
    if re.search(r"[Rr]ace|conflicts with event", out): return "data_race", count
    return "error", (out.strip().splitlines() or ["no output"])[-1]
