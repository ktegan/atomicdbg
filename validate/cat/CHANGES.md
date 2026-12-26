# How the reference models differ from published ones

| model | contents | role |
|---|---|---|
| herd7's `rc11.cat` | RC11 (Lahav et al., PLDI 2017) | the starting point, unmodified |
| `cpp20.cat` | `rc11.cat` with changes 1 and 2, without its no-thin-air axiom (change 4) | upper bound for `--model c++` |
| `rc11-cpp20.cat` | `cpp20.cat` plus RC11's no-thin-air axiom | must equal `--model rc11` |
| `cpp20-promising.cat` | `cpp20.cat` plus change 5 | must equal `--model c++` on tests without dependencies |
| `cpp20-promising-ctrl.cat` | `cpp20-promising.cat`, with control dependencies kept | must equal `--model c++` on `gen_corpus.py --deps` |
| GenMC's `--imm` | IMM, a model of the hardware C++ compiles to (Podkopaev et al., POPL 2019) | lower bound for `--model c++` |

`bounds.py` checks two things about `--model c++`:

- The C++20 axioms allow everything it finds.
- It finds everything IMM allows.

Between these bounds, atomicdbg follows the promising semantics (Kang et al.,
POPL 2017), called PS below. The last section lists where it differs from PS.

The tests named here are in `validate/models/`. Each one states its source,
its purpose, and the verdict expected from every model. `bounds.py` checks
these verdicts, and the test suite runs `bounds.py`. Tests ending in `_cxx`
are in `tests/litmus/lb.cpp`.

## 1. Only RMWs continue a release sequence

    rc11.cat   let rs = [W]; (sb & loc)?; [W & atomic]; (rf; myrmw)*
    cpp20.cat  let rs = [W & atomic]; (rf; myrmw)*

**Source:** [intro.races] p5, changed in C++20 by P0982. After the first
store, "every subsequent operation is an atomic read-modify-write operation".
Before C++20, a later store by the same thread also continued the sequence.
RC11, PS and the IMM paper use the old rule. GenMC uses the new one.

**Effect:** weaker than RC11.

**Tests:**
- The change: `rs_same_thread_store`, `rs_store_then_rmw`.
- What stays the same: `rs_rmw_same_thread`, `rs_rmw_other_thread`,
  `rs_store_other_thread`, `rs_release_fence`.
- It changes no generated test.

## 2. The seq_cst order: "strongly happens before" of C++20

    rc11.cat   let scb = sb | sbl; hb; sbl | hbl | mo | rb
    cpp20.cat  let scb = sb | sb; hb; sb | hbl | mo | rb

**Source:** [intro.races] defines "strongly happens before": A is sequenced
before B, B happens before C, and C is sequenced before D. The seq_cst order
keeps it ([atomics.order] p4). In RC11, `sbl` leaves out pairs on one location:
A and B must access different ones, and so must C and D.

**Effect:** stronger than RC11.

**Tests:** `sc_store_then_store`. No generated test differs.

## 3. The seq_cst order: RC11's rule for coherence, not the wording of C++20

    rc11.cat, cpp20.cat  let scb = ... | hbl | mo | rb
    [atomics.order]      let scb = ... | hbl | (eco & (A * A))

**Source:** [atomics.order] p3.4 makes coherence-ordered-before transitive.
Suppose a relaxed store overwrites a seq_cst one, and a seq_cst load sees it.
The wording then puts the first store before the load in the seq_cst order.
RC11 does not.

The wording is a mistake: LWG 3941 (Boehm, found by Lahav). On x86 a thread may
read its own store before other threads see it, which breaks the rule. The C++
memory model group wants a fix that keeps such implementations valid. The issue
has no new wording yet. So atomicdbg follows RC11 here. Between two seq_cst
fences both have the transitive rule.

**Effect:** none on `rc11.cat`. Weaker than the wording of C++20. The wording
forbids IRIW with seq_cst loads and relaxed stores, and RC11 allows it.

**Tests:**
- Where the two differ: `sc_sb_own_store`, `sc_own_store_overwrites`,
  `sc_iriw_relaxed_stores`, `sc_iriw_release_stores`.
- Where they agree: `sc_iriw_acquire_loads`, `sc_iriw_one_acquire_load`,
  `sc_iriw_fences`, `sc_sb_fences`, `mp_fences`.
- `gen_corpus.py --early` writes more tests like the first two.

## 4. No axiom against load buffering

    rc11.cat   acyclic (sb | rf) as no-thin-air
    cpp20.cat  (none)

**Source:** the standard has no such axiom. It only recommends that
implementations avoid out-of-thin-air values ([atomics.order] p8). RC11's
axiom forbids all load buffering, but Arm and POWER allow load buffering.

**Effect:** weaker than RC11. `cpp20.cat` also allows out-of-thin-air values,
so it is only an upper bound.

An axiom sees one execution at a time. That is not enough to tell whether a
dependency is real. For example, a branch may store the same value either way.
Then the store does not depend on the branch. atomicdbg uses certification, as
PS does: the thread must be able to write the promised value when it runs
alone.

**Tests that must be allowed**, because one store does not depend on its load:
`lb`, `lb_copy_one`, `lb_ctrl_one`, `lb_three_threads`, `lb_rmw_both`,
`lb_rmw_reads_later`, `lb_rmw_unused`, `lb_rmw_then_store`,
`lb_rmw_competition`.

**Tests that must be forbidden**, because the value comes out of thin air:
`lb_copy_both`, `lb_ctrl_both`, `lb_three_ctrl`, `lb_ctrl_different_values`,
`lb_dep_through_memory`, `lb_addr_cxx`.

**Tests with a fake dependency.** Hardware keeps the dependency, but a
compiler may remove it, so C++ allows them: `lb_fake_data_both`,
`lb_fake_data_copy`, `lb_fake_ctrl_both`, `lb_fake_ctrl_copy`,
`lb_ctrl_other_store`, `lb_fake_addr_cxx`, `lb_addr_load_cxx`.

**Tests of coherence around a promise:** `lb_own_store`,
`lb_own_store_through_others`, `lb_read_newer_first`.

herd7 cannot compute a value that depends on itself, such as
`y = r + 1 - r`. Its "Never" means nothing on such a test. The expected
verdict is then `-`, which means not checked.

## 5. Releases are not promised

    let relord = [R]; po; [W & rel] | [R]; po; [F & rel]; po; [W]
    acyclic (relord | rf) as release-not-promised

**Source:** PS section 4.1. A release store cannot be promised, and neither
can a store after a release fence. IMM has the same order. Arm and POWER keep
the earlier loads before the release. The C++20 axioms have no such rule.

**Effect:** stronger than the C++20 axioms. It changes 71 of the generated
tests.

**Tests that this rule forbids:** `lb_release_both`, `lb_sc_store_both`,
`lb_release_rmw_both`, `lb_release_fence_both`. In `lb_release_copy` the rule
covers one side and a real dependency the other. `cpp20-promising.cat` does
not know about the dependency, so it allows that test.

**Tests that stay allowed**, because another store on the cycle can be
promised: `lb_release_one`, `lb_release_fence_one`,
`lb_release_other_location`, `imm_rfi_from_release`.

**Tests that the C++20 axioms already forbid:** `lb_sc_fence_both`,
`lb_acq_rel_fence_both`, `lb_release_acquire`.

**Tests with acquires.** A promise may pass an acquire. PS allows this so that
compilers can remove acquire loads: `lb_acquire_both`, `lb_acquire_copy`,
`lb_acquire_fence_both`, `lb_sc_loads`, `lb_acquire_elimination`.

## Where `--model c++` differs from PS

atomicdbg allows more than PS in these three tests. The C++20 axioms allow all
three.

- **`lb_release_same_location`**: a thread does `y.rel = 1; y.rlx = 2`. PS does
  not let it promise the second store. The IMM paper has the same rule, and
  says it is there for release sequences (section 3.3). In C++20 the second
  store is not in the release sequence (change 1). A compiler may therefore
  delete the first store, because the second overwrites it. The second store
  can then move above earlier loads.
- **`lb_strong_rmw`**: PS forbids this because another thread's RMW could win.
  IMM adds a fence after such RMWs on ARMv8 to match. C++ compilers do not add
  that fence, and ARMv8 then allows the outcome. `lb_strong_rmw_lse`,
  `lb_strong_rmw_exclusive` and `lb_strong_rmw_fence` in
  `validate/models/aarch64/` show this on herd7's AArch64 model.
- **`imm_psc`**: a cycle of seq_cst fences and a dependency. The C++20 axioms
  do not combine the two, and neither does RC11. No promise is involved, and
  `--model rc11` allows it too. AArch64 forbids it.

## What certification forbids beyond the axioms

The C++20 axioms allow these tests. PS and `--model c++` forbid them.

- **`imm_detour`**: PS certifies a promise in every future memory. Other
  threads may by then have filled the places before their existing stores. So
  the certification cannot put its own new store before one of those and then
  read the newer one. AArch64 and POWER forbid the outcome.
- **`lb_needs_help`**: PS certifies again after every step. Here the thread
  can write the value alone at first, but later only with another thread's
  help.

PS has no seq_cst accesses. atomicdbg uses the C++20 axioms for them.

## Where GenMC's IMM is stricter than the paper

The lower bound does not cover these three tests. atomicdbg allows them, and
so does the IMM paper.

- `lb_rmw_unused` and `lb_rmw_then_store`: GenMC keeps the store of every RMW
  before later stores. The paper does this only for RMWs marked strong.
- `lb_own_store_through_others`: GenMC forbids it.
