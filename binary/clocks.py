"""Vector clocks. Each counts the threads which each thread has started."""
import itertools


def before(t, clock, other):
    """Whether what thread t does at `clock` is ordered before what a thread with the clock `other` does."""
    return len(other) > t and other[t] > clock[t]


def passed(t, clock):
    """A clock that orders all that thread t did so far, with its clock `clock`, before what comes next."""
    return clock[:t] + (clock[t] + 1,) + clock[t + 1:]


def merged(a, b):
    return tuple(max(x) for x in itertools.zip_longest(a, b, fillvalue=0))


# Views of the search in promising.py: sets of writes, as numbers. Bit n - 1 is the write of time n.
def at(time):
    """The view of one write. Time 0 is the start."""
    return 1 << time - 1 if time else 0


def bits(view):
    """The times in a view, in order."""
    while view:
        yield (view & -view).bit_length()
        view &= view - 1


def union(views, start=0):
    for v in views: start |= v
    return start
