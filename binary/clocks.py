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
