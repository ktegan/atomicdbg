"""What makes a check pass: it compared something, found no problem, and knows
why anything was left out."""
import sys


def finish(compared, problems, not_checked=None, allowed=(), show=40):
    """Prints how a check ended. Returns its exit status, 0 or 1.
    compared     number of comparisons with an answer
    problems     one text for each comparison that failed
    not_checked  {reason: how many comparisons have no answer because of it}
    allowed      the reasons that do not fail the check"""
    for p in problems[:show]: print(f"  WRONG {p}")
    if len(problems) > show: print(f"  ... {len(problems) - show} more")
    not_checked = {why: n for why, n in (not_checked or {}).items() if n}
    for why, n in sorted(not_checked.items()): print(f"  not checked: {n}  {why}")
    if not compared: print("  NOTHING WAS CHECKED")
    return 1 if problems or not compared or set(not_checked) - set(allowed) else 0


def expected(path):
    """{test: kind} from a file of known differences: a test, the kind of
    difference and the reason on each line. # starts a comment."""
    known = {}
    for line in path.read_text().splitlines() if path.exists() else ():
        if not (line := line.split("#")[0].strip()): continue
        if len(words := line.split(None, 2)) < 3: sys.exit(f"{path}: needs a test, a kind and a reason: {line}")
        known[words[0]] = words[1]
    return known
