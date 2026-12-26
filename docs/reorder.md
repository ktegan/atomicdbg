# May these lines swap? `adbg reorder`

`adbg reorder` shows which memory operations of a function may move past each
other. It reads the source and applies the rules for memory orders. It needs no
test, and does not run the code.

```sh
./adbg reorder examples/seqlock_test.cpp --func write --query 24,28
```

This is the writer of a seqlock that lacks a fence. Line 24 makes the counter
odd, to tell readers that a change is in progress. Line 28 copies the data:

```
SeqLock<false>::write  (seqlock_test.cpp:22-31)
    #  line  operation                                                    can move past
    1    23  load relaxed  seq                                            v3
    2    24  store relaxed  seq                                           v3
    3    28  store relaxed (memcpy, racy scope)  data                     ^1 ^2
    4    30  store release  seq                                           -
  query: line 24 (store relaxed  seq) vs line 28 (store relaxed (memcpy, racy scope)  data)
    CAN be reordered: no rule orders them.
```

So a reader can see the new data while the counter still looks even. In the
version with a fence, the same query gives:

```
    always in program order, because:
      line 24 -> line 28: release fence at line 25: earlier operations stay before later atomic stores
```

A common mistake is to make line 24 a release store instead. A release store only
keeps *earlier* operations before it, and an acquire load only keeps *later*
operations after it. Neither orders the copy that follows line 24.

## Reorder or check?

`reorder` looks at one function. It cannot tell whether a reordering does any
harm, because that depends on the other threads. Use it to understand code, or to
settle what a memory order means. Use [`adbg check`](check.md) to find out whether
the code is correct.

`--func NAME` picks the functions whose name contains NAME. `--query A,B` explains
two lines. `--json FILE` writes a [JSON report](json-format.md).
[Limitations](limitations.md#adbg-reorder) says what it assumes.
