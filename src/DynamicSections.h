//===- DynamicSections.h - dynamic output sections --------------*- C++ -*-===//

// The parts of lld/ELF/SyntheticSections.h that only a dynamically linked
// output has: .dynsym and its hash tables, .dynamic, symbol versions, .plt.
#ifndef LLD_ELF_DYNAMICSECTIONS_H
#define LLD_ELF_DYNAMICSECTIONS_H

#include "SyntheticSections.h"

namespace lld::elf {
// .dynsym: the exported and the preemptible symbols, in the order .gnu.hash
// needs.
class DynSymbolTableSection final : public SyntheticSection {
public:
  struct Entry {
    Symbol *sym;
    uint32_t strTabOffset;
    // The GNU hash of the name: set for a defined symbol if .gnu.hash exists.
    uint32_t hash = 0;
  };
  DynSymbolTableSection(Ctx &ctx, StringTableSection &strTabSec);
  // Collects the symbols in symbol table order and adds their names to
  // .dynstr; computeBinding if .symtab's pass did not set the bindings.
  void addSymbols(bool computeBinding);
  void finalizeContents() override;
  size_t numWriteTasks() const override {
    return (symbols.size() + symsPerTask - 1) / symsPerTask;
  }
  void writeTo(uint8_t *buf, size_t task) override;
  template <class E> void writeTask(uint8_t *buf, size_t task);
  // Writes the names of a run of symbols into .dynstr, for its write tasks.
  void writeNames(uint8_t *strBuf, size_t task) const;
  size_t getNumSymbols() const { return symbols.size() + 1; }

  SmallVector<Entry, 0> symbols;
  StringTableSection &strTabSec;

private:
  static constexpr size_t symsPerTask = 4096;
};

class GnuHashTableSection final : public SyntheticSection {
public:
  GnuHashTableSection(Ctx &ctx);
  void finalizeContents() override;
  void writeTo(uint8_t *buf, size_t) override;

  // Adds symbols to the hash table.
  // Sorts the input to satisfy GNU hash section requirements.
  void addSymbols(SmallVectorImpl<DynSymbolTableSection::Entry> &symbols);

private:
  template <class E> void writeTask(uint8_t *buf);
  // See the definition of the bloom filter in writeTo.
  enum { Shift2 = 26 };

  // The symbols in the table are the defined ones: addSymbols left them at
  // the end of .dynsym's list, sorted by bucket.
  size_t numDefined = 0;
  size_t maskWords = 0;
  size_t nBuckets = 0;
};

class HashTableSection final : public SyntheticSection {
public:
  HashTableSection(Ctx &ctx);
  void finalizeContents() override;
  void writeTo(uint8_t *buf, size_t) override;
};

class DynamicSection final : public SyntheticSection {
public:
  DynamicSection(Ctx &ctx);
  void finalizeContents() override;
  void writeTo(uint8_t *buf, size_t) override;

private:
  std::vector<std::pair<int32_t, uint64_t>> computeContents();
};

// The .gnu.version_d section, which specifies the base version of this
// shared object or executable and the versions a version script defines.
class VersionDefinitionSection final : public SyntheticSection {
public:
  VersionDefinitionSection(Ctx &ctx);
  void finalizeContents() override;
  void writeTo(uint8_t *buf, size_t) override;

private:
  enum { EntrySize = 28 };
  void writeOne(uint8_t *buf, uint32_t index, StringRef name, size_t nameOff);
  StringRef getFileDefName();

  unsigned fileDefNameOff = 0;
  SmallVector<unsigned, 0> verDefNameOffs;
};

// The .gnu.version section: a table of version indices parallel to .dynsym.
class VersionTableSection final : public SyntheticSection {
public:
  VersionTableSection(Ctx &ctx);
  void finalizeContents() override;
  void writeTo(uint8_t *buf, size_t) override;
  bool isNeeded() const override;
};

// The .gnu.version_r section: the versions of the shared libraries that the
// output's undefined symbols need.
class VersionNeedSection final : public SyntheticSection {
  struct Vernaux {
    uint32_t hash;
    uint16_t id;
    bool weak;
    uint32_t nameStrTab;
  };
  struct Verneed {
    uint32_t nameStrTab;
    SmallVector<Vernaux, 0> vernauxs;
  };
  SmallVector<Verneed, 0> verneeds;

public:
  VersionNeedSection(Ctx &ctx);
  void finalizeContents() override;
  void writeTo(uint8_t *buf, size_t) override;
  bool isNeeded() const override;
};

// The PLT entries of the preemptible functions. On x86 with IBT this is
// .plt.sec, and .plt (IBTPltSection) holds the lazy binding stubs.
class PltSection final : public SyntheticSection {
public:
  PltSection(Ctx &ctx);
  void addEntry(Symbol &sym);
  bool isNeeded() const override;
  void writeTo(uint8_t *buf, size_t) override;
  size_t getNumEntries() const { return entries.size(); }

  size_t headerSize;
  // PPC32: PLTresolve after the entries.
  size_t footerSize = 0;
  SmallVector<const Symbol *, 0> entries;
};

class IBTPltSection final : public SyntheticSection {
public:
  IBTPltSection(Ctx &ctx);
  bool isNeeded() const override;
  void writeTo(uint8_t *buf, size_t) override;
};

// .rela.dyn in Android's packed format (--pack-dyn-relocs=android): groups
// of SLEB128-encoded deltas. Its size depends on addresses, so the address
// loop computes every dynamic relocation and encodes them.
class AndroidPackedRelocationSection final : public RelocationSection {
public:
  AndroidPackedRelocationSection(Ctx &ctx, const char *name);
  bool updateAllocSize() override;
  void updateSize() override { size = relocData.size(); }
  bool isWrittenInPlace() const override { return false; }
  void writeTo(uint8_t *buf, size_t) override;
  void sortRelocs() override {}

private:
  SmallVector<uint8_t, 0> relocData;
  // The records at the current layout, as RelocationSection has them.
  SmallVector<Elf_Rela, 0> scratch;
};

// lld's addVerneed: gives a symbol defined in a shared library the Vernaux
// identifier of its version.
void addVerneed(Ctx &, Symbol &ss);
} // namespace lld::elf

#endif
