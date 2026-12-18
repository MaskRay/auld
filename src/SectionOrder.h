//===- SectionOrder.h - the order of input sections ------------*- C++ -*-===//

// lld's buildSectionOrder, maybeShuffle and sortISDBySectionOrder (Writer.cpp).
#ifndef LLD_ELF_SECTIONORDER_H
#define LLD_ELF_SECTIONORDER_H

#include "InputFiles.h"
#include "Support/Hash.h"

namespace lld::elf {
// What lld's Symbol for a local symbol is.
struct LocalSym {
  enum Kind : uint8_t {
    Undefined,
    // In a section that was dropped when the file was parsed.
    Discarded,
    Absolute,
    // In a section that --gc-sections or /DISCARD/ dropped: lld's Defined
    // until the writer demotes it.
    Dead,
    Defined,
  } kind;
  // The section of a Dead or Defined symbol, ICF's kept section included.
  InputSection *sec = nullptr;
};
LocalSym classifyLocal(const ObjFile &f, uint32_t symIndex);
// maybeWarnUnorderableSymbol for a local symbol.
void warnUnorderableLocal(Ctx &, const ObjFile &f, uint32_t symIndex,
                          LocalSym::Kind kind);

// An insertion-ordered set: open addressing over a 64-bit hash of the key.
template <class K, class Hash> class IndexedSet {
  struct Slot {
    uint32_t tag;
    uint32_t idx;
  };
  SmallVector<Slot, 0> slots;
  size_t mask = 1023;

public:
  IndexedSet() : slots(1024) {}
  SmallVector<K, 0> keys;
  SmallVector<uint64_t, 0> hashes;
  // The index of `key`, and false if it was in the set already.
  std::pair<uint32_t, bool> insert(const K &key) {
    uint64_t h = Hash()(key);
    size_t b = h & mask;
    for (Slot s; (s = slots[b]).idx; b = (b + 1) & mask)
      if (s.tag == uint32_t(h >> 32) && keys[s.idx - 1] == key)
        return {s.idx - 1, false};
    keys.push_back(key);
    hashes.push_back(h);
    slots[b] = {uint32_t(h >> 32), uint32_t(keys.size())};
    if (keys.size() * 2 > slots.size()) {
      slots.assign(slots.size() * 2, Slot{});
      mask = slots.size() - 1;
      for (size_t i = 0, e = keys.size(); i != e; ++i) {
        size_t b = hashes[i] & mask;
        while (slots[b].idx)
          b = (b + 1) & mask;
        slots[b] = {uint32_t(hashes[i] >> 32), uint32_t(i + 1)};
      }
    }
    return {uint32_t(keys.size() - 1), true};
  }
  // One more than the index of `key`, or 0.
  uint32_t find(const K &key) const {
    uint64_t h = Hash()(key);
    for (size_t b = h & mask;; b = (b + 1) & mask) {
      Slot s = slots[b];
      if (!s.idx)
        return 0;
      if (s.tag == uint32_t(h >> 32) && keys[s.idx - 1] == key)
        return s.idx;
    }
  }
};
struct NameHash {
  uint64_t operator()(StringRef s) const { return xxh3_64bits(s); }
};
// For keys whose bytes are their value: pointers, pairs of pointers.
struct BytesHash {
  template <class K> uint64_t operator()(const K &k) const {
    return xxh3_64bits(&k, sizeof(K));
  }
};
struct NameTable : IndexedSet<StringRef, NameHash> {};

// llvm::DenseMapInfo<StringRef>::getHashValue of a name with this XXH3 hash.
inline uint32_t denseMapHash(uint64_t xxh3) {
  return uint32_t(xxh3 ^ 0xff51afd7ed558ccdULL);
}

// Calls fn(line) for the lines of args::getLines (trimmed; not empty, not a
// comment) until it returns false.
template <class F> void forEachLine(MemoryBufferRef mb, F fn) {
  StringRef buf = mb.getBuffer();
  for (const char *p = buf.data(), *end = p + buf.size();;) {
    auto *nl = static_cast<const char *>(memchr(p, '\n', end - p));
    StringRef s = StringRef(p, (nl ? nl : end) - p).trim();
    if (!s.empty() && s[0] != '#' && !fn(s))
      return;
    if (!nl)
      return;
    p = nl + 1;
  }
}

// Parse the symbol ordering file and warn for any duplicate entries.
SmallVector<StringRef, 0> getSymbolOrderingFile(Ctx &, MemoryBufferRef mb);

// Before markLive, /DISCARD/ and ICF drop sections: records the sections
// that --shuffle-sections and the call graph profile still see.
void saveInitialSections(Ctx &, bool callGraphOrderingFile);
// lld's GdbIndexSection::create erases dead sections from ctx.inputSections.
void eraseDeadShuffleCandidates(Ctx &);

// Sorts the input sections of every output section by the priorities of
// --symbol-ordering-file, the call graph profile and --shuffle-sections.
void sortSectionsByOrder(Ctx &);

// --randomize-section-padding: inserts PaddingSections before input sections.
void randomizeSectionPadding(Ctx &);
} // namespace lld::elf

#endif
