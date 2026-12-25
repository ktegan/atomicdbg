// The tables of TestOut: what the executions of one test add up to. With
// --jobs each worker fills its own copy, and the explorer merges them.
#pragma once
#include "shared.h"

#include <cstddef>

namespace adbg {

// The entry of an open-addressing hash table for which is(e) holds, else the
// first one for which isFree(e) holds. Null if the table is full without it.
template <class E, size_t N, class Is, class IsFree>
E *findSlot(E (&tab)[N], uint64_t hash, Is is, IsFree isFree) {
  for (size_t i = hash % N, k = 0; k < N; ++k, i = (i + 1) % N)
    if (is(tab[i]) || isFree(tab[i])) return &tab[i];
  return nullptr;
}

// --coverage: the atomic operation at src ran.
void noteCovered(const char *src);
// The atomic read at src ran, with these ReadBits.
void noteAnalysed(const char *src, int bits);
// ADBG_REACHABLE(name) at src ran, and its condition held if `hit`.
void noteReach(const char *name, const char *src, bool hit);
// The ADBG_OBSERVE values of an execution.
void addOutcome(const Outcome &a);

// The bytes of a value of 9 to kMaxPromisedBytes bytes, by its hash v (see toVal).
// The slot is free if its key is 0. Null: the table is full.
WideVal *wideSlot(uint64_t v);

// --model c++: the values offered for the n-byte location at a, or null.
const OfferSet *offersFor(uint64_t a, uint32_t n);
// Mask of the threads that wrote the offered value v there, or 0.
uint32_t offeredBy(uint64_t a, uint32_t n, uint64_t v);
// The threads in mask wrote v: the next round of the search offers it.
void addOffer(uint64_t a, uint32_t n, uint64_t v, uint32_t mask);
// A read of the location takes promises, and the threads in mask may still
// write it.
void noteAsked(uint64_t a, uint32_t n, uint32_t mask);
// Ends a round: offers the values it found. True if some read could take a
// new one. If none could, another round would only repeat this one.
bool mergeOffers();

// What is known of the word named `key`, or null.
const RacyWord *racyWord(uint64_t key);
// An execution found r. Returns whether that is new to this round.
bool noteRacyWord(const RacyWord &r);
// The executions so far found new units: the search uses them from now on, and
// must start again.
bool adoptRacyWords();

// The result of the certification `key`, or null.
const CertEntry *findCert(uint64_t key);
// False if the table was full: it drops the older results.
bool addCert(const CertEntry &e);

// --jobs: makes w a copy of S for a worker. What is counted, not collected,
// starts at zero, so that it can be added up.
void startWorkerCopy(Shared &w);
// Adds a worker's findings to S.
void mergeWorker(const Shared &w);

} // namespace adbg
