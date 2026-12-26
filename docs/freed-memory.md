# Uses of freed memory

Lock-free code often frees a node while another thread still reads it.
`adbg check` reports such a use as `use_after_free`, and shows the free and the
use. It needs no option for memory from `malloc` and `new`.

A use can also be hidden, for the two reasons below.

## Code that atomicdbg does not compile: `--no-reuse`

`--no-reuse` finds uses of freed memory that the normal search misses, such as
those by code that atomicdbg does not compile. Each block gets pages of its own.
They are locked when the block is freed, and never used again. The failure is
`use_after_free`. For code that atomicdbg does not compile, it names the library
and the last operation before the use.

An ABA problem needs a freed block that is used again, so this search does not
find it. Run the tests without `--no-reuse` as well. The PASS line names this
limit. Each block takes at least one page, usually 4 KB.
[Limitations](limitations.md) lists what is still missed.

## Your own memory pool

atomicdbg does not know when a program's own memory pool frees a block. Say so
in the pool:

```cpp
void put(Node *n) {
  ADBG_POOL_FREE(&n->value, sizeof n->value);
  ... // push n onto the free list
}
Node *get() {
  ... // pop n from the free list
  ADBG_POOL_ALLOC(&n->value, sizeof n->value);
  return n;
}
```

- A use of a free block is reported, also without `--no-reuse`.
- The pool must order each free before the next allocation of the block, for
  example with release and acquire. Otherwise the two are a data race.
- Leave out the bytes that the pool uses while the block is free, such as the
  link of the free list.
- After `ADBG_POOL_ALLOC` the bytes are a new object. Put it before the
  constructor.
- Only `adbg check` and the commands that use it act on these macros. For
  `adbg stress` and `adbg binary` they do nothing.
