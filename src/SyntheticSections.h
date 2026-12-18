//===- SyntheticSections.h - lld/ELF/SyntheticSections.h --------*- C++ -*-===//
#ifndef LLD_ELF_SYNTHETICSECTIONS_H
#define LLD_ELF_SYNTHETICSECTIONS_H

#include "InputFiles.h"
#include "InputSection.h"
#include "OutputSections.h"

namespace lld::elf {
// A linker-made section. The only section class with virtual functions; the
// vptr precedes the InputSection, so convert with asSynthetic().
class SyntheticSection : public InputSection {
public:
  SyntheticSection(Ctx &ctx, const char *name, uint32_t type, uint64_t flags,
                   uint32_t addralign)
      : InputSection(ctx.internalFile, name, type, flags, addralign,
                     /*entsize=*/0, /*size=*/0, Synthetic),
        ctx(ctx) {}

  // False: removeUnusedSyntheticSections() drops the section.
  virtual bool isNeeded() const { return true; }
  // Runs after the relocation scan; sets `size`.
  virtual void finalizeContents() {}
  // The parts writeTo can produce independently; 0: written by other means.
  virtual size_t numWriteTasks() const { return 1; }
  // Writes part `task`; buf is where the section starts.
  virtual void writeTo(uint8_t *buf, size_t task) = 0;

  Ctx &ctx;
};

inline SyntheticSection *asSynthetic(InputSection *s) {
  assert(s->kind == InputSection::Synthetic);
  return static_cast<SyntheticSection *>(s);
}

// For each common symbol and each copy-relocated symbol, a section of this
// kind reserves space in .bss or .bss.rel.ro.
class BssSection final : public SyntheticSection {
public:
  BssSection(Ctx &ctx, const char *name, uint64_t size, uint32_t addralign)
      : SyntheticSection(ctx, name, llvm::ELF::SHT_NOBITS,
                         llvm::ELF::SHF_ALLOC | llvm::ELF::SHF_WRITE,
                         addralign) {
    this->bss = true;
    this->size = size;
  }
  // In a section with file contents (a script) these bytes are zeros.
  void writeTo(uint8_t *buf, size_t) override {
    if (LLVM_UNLIKELY(ctx.reusedOutput))
      memset(buf, 0, size);
  }
  bool isNeeded() const override { return size != 0; }
};

// .note.GNU-stack of a relocatable output: empty, always present.
class GnuStackSection final : public SyntheticSection {
public:
  GnuStackSection(Ctx &ctx)
      : SyntheticSection(ctx, ".note.GNU-stack", llvm::ELF::SHT_PROGBITS, 0,
                         1) {}
  void writeTo(uint8_t *, size_t) override {}
};

// .note.gnu.build-id: writeTo writes the note header and Writer::writeBuildId
// the hash, once the rest of the output is written.
class BuildIdSection final : public SyntheticSection {
public:
  static constexpr unsigned headerSize = 16;
  BuildIdSection(Ctx &ctx);
  void writeTo(uint8_t *buf, size_t) override;
  size_t hashSize() const { return size - headerSize; }
};

// .note.gnu.property: the AND of the input files' feature bits.
class GnuPropertySection final : public SyntheticSection {
public:
  GnuPropertySection(Ctx &ctx);
  void writeTo(uint8_t *buf, size_t) override;
};

// .note.package: the string of --package-metadata.
class PackageMetadataNote final : public SyntheticSection {
public:
  PackageMetadataNote(Ctx &ctx);
  void writeTo(uint8_t *buf, size_t) override;
};

// Filler that --randomize-section-padding puts before an input section.
class PaddingSection final : public SyntheticSection {
public:
  PaddingSection(Ctx &ctx, uint64_t amount, OutputSection *parent);
  void writeTo(uint8_t *buf, size_t) override;
};

// Zero-size NOBITS section whose output section is padded to a page, so that
// the PT_GNU_RELRO segment ends at a page boundary.
class RelroPaddingSection final : public SyntheticSection {
public:
  RelroPaddingSection(Ctx &ctx);
  void writeTo(uint8_t *, size_t) override {}
};

// A global, or local symbol `symIdx` of `file`: locals have no Symbol.
struct SymRef {
  Symbol *sym = nullptr;
  const ObjFile *file = nullptr;
  uint32_t symIdx = 0;
};

// One word of .got.
struct GotEntry : SymRef {
  enum Kind : uint8_t {
    Zero, // a dynamic relocation computes it
    VA,   // the symbol's address (the offset in the TLS segment if TLS)
    // The VA of a general dynamic pair's second word: lld writes it as a
    // word-size offset from the first, so it straddles the slots in x32.
    GdOffset,
    TpOff, // the symbol's offset from the thread pointer
    One,   // the TLS module index of the executable
    // AArch64 PAuth: the signing schema (address diversity, IA or DA key).
    AuthFunc,
    AuthData,
    Dynamic, // the address of .dynamic: the first header word of .got
    TocBase, // the PPC64 TOC base: the header word of .got
  } kind = VA;
};

// The GOT is data: entries are added serially after the relocation scan and
// writeTo computes every word; the relocation apply never writes into .got.
class GotSection final : public SyntheticSection {
public:
  GotSection(Ctx &ctx);
  // Returns the index of the new entry.
  uint32_t addEntry(SymRef ref, GotEntry::Kind kind = GotEntry::VA);
  // Reserves the two words of the module index of local-dynamic TLS.
  bool addTlsIndex();
  uint64_t getTlsIndexVA() const { return getVA() + tlsIndexOff; }
  void finalizeContents() override;
  bool isNeeded() const override;
  void writeTo(uint8_t *buf, size_t) override;

  SmallVector<GotEntry, 0> entries;
  uint32_t tlsIndexOff = -1;
  // True if _GLOBAL_OFFSET_TABLE_-relative relocations use this section.
  std::atomic<bool> hasGotOffRel{false};
  // Sets hasGotOffRel; the load spares the scan threads a contended store.
  void setGotOffRel() {
    if (!hasGotOffRel.load(std::memory_order_relaxed))
      hasGotOffRel.store(true, std::memory_order_relaxed);
  }
  // True if a GOT load was relaxed; relaxOnce() may still need the entry.
  std::atomic<bool> hasDeferredEntries{false};

private:
  template <bool BE> void writeEntries(uint8_t *buf);
};

class GotPltSection final : public SyntheticSection {
public:
  GotPltSection(Ctx &ctx);
  void addEntry(Symbol &sym);
  bool isNeeded() const override;
  void writeTo(uint8_t *buf, size_t) override;

  SmallVector<const Symbol *, 0> entries;
  // True if _GLOBAL_OFFSET_TABLE_ or a GOT-relative relocation refers here.
  std::atomic<bool> hasGotPltOffRel{false};
};

// The GOT slots of the .iplt entries: targets of the IRELATIVE relocations.
class IgotPltSection final : public SyntheticSection {
public:
  IgotPltSection(Ctx &ctx);
  void addEntry(Symbol &sym);
  bool isNeeded() const override { return !entries.empty(); }
  void writeTo(uint8_t *buf, size_t) override;

  SmallVector<const Symbol *, 0> entries;
};

// PLT entries of non-preemptible ifunc symbols.
class IpltSection final : public SyntheticSection {
public:
  IpltSection(Ctx &ctx);
  void addEntry(Symbol &sym);
  bool isNeeded() const override { return !entries.empty(); }
  void writeTo(uint8_t *buf, size_t) override;

  SmallVector<const Symbol *, 0> entries;
};

// A dynamic relocation the linker makes itself (GOT, PLT and copy slots).
struct DynamicReloc {
  enum Kind : uint8_t {
    AddendOnly,         // no symbol; r_addend is the addend
    AgainstSymbol,      // the symbol's .dynsym index; r_addend is the addend
    SymVA,              // no symbol; r_addend is the symbol's address + addend
    AgainstSymbolPltVA, // -z mark-plt: the index, and the PLT entry's address
  };
  uint32_t type;
  Kind kind;
  const InputSection *sec;
  uint64_t offsetInSec;
  SymRef ref = {};
  int64_t addend = 0;
};

// .rela.dyn and .rela.plt. Layout: the relative relocations sorted by
// address, the others (sorted by symbol index under -z combreloc), then the
// IRELATIVE ones. Those of input sections are written by the relocation
// apply (DynRelWriter); the section itself writes the linker's records.
class RelocationSection : public SyntheticSection {
public:
  RelocationSection(Ctx &ctx, const char *name, bool combreloc);
  void addReloc(const DynamicReloc &r);
  // lld's addAddendOnlyRelocIfNonPreemptible; true if the place holds the
  // addend (--apply-dynamic-relocs).
  bool addAddendOnlyRelocIfNonPreemptible(uint32_t dynType,
                                          const InputSection &isec,
                                          uint64_t offsetInSec, SymRef ref,
                                          bool preemptible);
  bool isNeeded() const override { return numEntries() != 0; }
  void finalizeContents() override;
  void writeTo(uint8_t *buf, size_t) override;
  // Runs when every task has written: sorts as lld's computeRels does.
  virtual void sortRelocs();
  // lld's updateAllocSize: true if the size changed.
  virtual bool updateAllocSize() { return false; }

  size_t numRelative() const {
    return size_t(numInputRelative) + relativeRelocs.size();
  }
  size_t numEntries() const {
    return numRelative() + numInputSymbolic + relocs.size() + numInputAuth +
           lateRelocs.size();
  }
  // Sets where the relocation apply writes.
  void setBuf(uint8_t *b);
  virtual void updateSize() { size = numEntries() * entsize; }
  // False if the section is not an array of Elf_Rel[a] in the output: the
  // relocation apply then writes to a scratch array.
  virtual bool isWrittenInPlace() const { return true; }

  // relativeRelocs: the linker's own R_*_RELATIVE, in .got and .branch_lt.
  SmallVector<DynamicReloc, 0> relocs, relativeRelocs;
  // Records added by the address loop: moved here from .relr.auth.dyn.
  SmallVector<DynamicReloc, 0> lateRelocs;
  // The relocations of input sections (finalizeDynRelCounts).
  uint32_t numInputRelative = 0, numInputSymbolic = 0;
  // The R_AARCH64_AUTH_RELATIVE of input sections, and the index of the
  // first one in `buf`.
  uint32_t numInputAuth = 0, inputAuthStart = 0;
  // The index of relativeRelocs, .got's, among the relative relocations.
  uint32_t gotRelativeStart = 0;
  // DT_RELACOUNT.
  size_t relativeCount = 0;
  // The size of relativeRelocs at finalizeContents: lld has the records of
  // the input sections after these.
  uint32_t numEarlyRelative = 0;
  // Where DynRelWriter writes: the section in the output file.
  uint8_t *buf = nullptr;
  // The size of an entry there: Elf_Rel or Elf_Rela.
  uint32_t relEntSize;
  // emitDynRel's format: relEntSize, plus bigEndianRel for a big-endian output.
  static constexpr uint32_t bigEndianRel = 0x100;
  uint32_t relFormat;
  int32_t dynamicTag, sizeDynamicTag;
  bool combreloc;

protected:
  // r_offset, r_info and r_addend of a record.
  Elf_Rela compute(const DynamicReloc &rel) const;
  // Writes a record at p in the output format.
  void put(uint8_t *p, const DynamicReloc &rel) const;
  // Writes relativeRelocs to their places in buf.
  void writeGotRelative(uint8_t *buf) const;
};

// .relr.dyn: the relative relocations at even offsets of sections with an
// alignment of two or more, as a list of addresses and bitmaps.
// .relr.auth.dyn: the same for the R_AARCH64_AUTH_ABS64 of input sections.
class RelrSection final : public SyntheticSection {
public:
  RelrSection(Ctx &ctx, bool isAArch64Auth = false);
  // .relr.auth.dyn: moves the relocations whose value does not fit the 32
  // bits of the place to .rela.dyn; true if any moved.
  bool moveLargeAuthRelocs();
  void addGotReloc(uint64_t offset) { gotOffsets.push_back(offset); }
  bool isNeeded() const override {
    return numInputRelocs || !gotOffsets.empty();
  }
  bool updateAllocSize();
  void writeTo(uint8_t *buf, size_t) override;

  // The linker's own: offsets in .got.
  SmallVector<uint32_t, 0> gotOffsets;
  // Those of input sections (finalizeDynRelCounts).
  uint32_t numInputRelocs = 0;

private:
  const bool isAArch64Auth;
  SmallVector<uint64_t, 0> relrRelocs;
};

class StringTableSection final : public SyntheticSection {
public:
  StringTableSection(Ctx &ctx, const char *name, bool dynamic = false);
  // Appends s and returns its offset; with hashIt, equal strings share one
  // copy.
  unsigned addString(StringRef s, bool hashIt = true);
  // Appends n bytes and returns their offset: `write(arg, buf, task)` fills
  // them in numTasks write tasks, `buf` being the section's contents. Once.
  unsigned addGap(size_t n, void (*write)(void *arg, uint8_t *buf, size_t task),
                  void *arg, size_t numTasks);
  size_t numWriteTasks() const override { return 1 + gapTasks; }
  // Task 0 writes the strings, the others the gap.
  void writeTo(uint8_t *buf, size_t task) override;

private:
  DenseMap<CachedHashStringRef, unsigned> stringMap;
  // A gap is an entry without data.
  SmallVector<StringRef, 0> strings;
  void (*gapWrite)(void *arg, uint8_t *buf, size_t task) = nullptr;
  void *gapArg = nullptr;
  size_t gapTasks = 0;
};

// lld's addSyntheticLocal: a local symbol of `section`, also in .symtab.
Symbol *addSyntheticLocal(Ctx &ctx, StringRef name, uint8_t type,
                          uint64_t value, uint64_t size, InputSection &section);

// .symtab. Local symbols come straight from the input files' symbol tables;
// the linker's own locals are the few Symbol objects in syntheticLocals.
class SymbolTableSection final : public SyntheticSection {
public:
  SymbolTableSection(Ctx &ctx, StringTableSection &strTabSec);
  // lld's addSyntheticLocal: a local symbol of a linker-made entity. After
  // addSymbols() it grows the sections at once (thunks, erratum patches).
  void addSyntheticLocal(Symbol *sym);
  // Gives the symbols added after addSymbols() their indices.
  void finalizeLateLocals();
  // The index of a symbol of a thunk or patch; for --emit-relocs with
  // --branch-to-branch, which names such a symbol in a copied relocation.
  uint32_t getLateLocalIndex(const Symbol *sym) const {
    return lateLocalIndices.lookup(sym);
  }
  // -r and --emit-relocs: the STT_SECTION symbol of output section `os`.
  void addSectionSymbol(Symbol *sym, OutputSection *os);
  // Set in an entry of ObjFile::symtabIndices whose symbol is STT_SECTION.
  static constexpr uint32_t sectionSymBit = uint32_t(1) << 31;
  // Counts the symbols and their names: sets the sizes of .symtab, .strtab
  // and .symtab_shndx, and the binding of the global symbols.
  void addSymbols();
  void finalizeContents() override;
  size_t numWriteTasks() const override { return numTasks; }
  // Also writes the names into .strtab and fills .symtab_shndx.
  void writeTo(uint8_t *buf, size_t task) override;
  size_t getNumSymbols() const { return numSymbols; }

  StringTableSection &strTabSec;
  SmallVector<Symbol *, 0> syntheticLocals;
  // The leading syntheticLocals, added with the synthetic sections: they
  // precede the files' locals in .strtab and .symtab.
  uint32_t numEarlyLocals = 0;

private:
  struct FileLocals;
  struct GlobalChunk;
  struct Extra;
  // Fills ObjFile::symtabIndices of every file and
  // OutputSection::sectionSymIndex, once the indices are final.
  void assignSymbolIndices();
  SmallVector<std::pair<Symbol *, OutputSection *>, 0> sectionSymbols;
  template <class E> void writeTask(uint8_t *buf, size_t task);
  template <class E, bool Arm>
  void writeLocals(uint8_t *buf, size_t fileBegin, size_t fileEnd);
  template <class E> void writeGlobals(uint8_t *buf, size_t chunk);
  template <class E> void writeCommonSymbols(uint8_t *buf, size_t chunk);
  template <class E> void writeExtras(uint8_t *buf);
  template <class E>
  void writeSym(uint8_t *buf, uint32_t index, const Symbol &sym,
                uint32_t nameOff);
  void assignIndices();

  FileLocals *fileLocals = nullptr;
  GlobalChunk *chunks = nullptr;
  size_t numChunks = 0;
  SmallVector<Extra, 0> extras;
  // The synthetic STT_FILE symbol that precedes localized globals, if any.
  uint32_t sttFileIndex = 0;
  bool synthSttFile = false;
  bool symbolsAdded = false;
  // The extras at the end that were added after addSymbols().
  uint32_t numLateLocals = 0;
  DenseMap<const Symbol *, uint32_t> lateLocalIndices;
  size_t numFileTasks = 0;
  size_t numTasks = 0;
  size_t numSymbols = 1;
  // The index of the first global symbol: sh_info.
  uint32_t firstGlobal = 1;
};

class SymtabShndxSection final : public SyntheticSection {
public:
  SymtabShndxSection(Ctx &ctx);
  bool isNeeded() const override;
  void finalizeContents() override;
  size_t numWriteTasks() const override { return 0; }
  void writeTo(uint8_t *, size_t) override {}
};

// The merged contents of the mergeable input sections of one output section
// that agree in flags and entry size (lld's MergeNoTailSection, and
// MergeTailSection at -O2 for strings).
class MergeSyntheticSection final : public SyntheticSection {
public:
  static constexpr size_t numShards = 32;

  MergeSyntheticSection(Ctx &ctx, const char *name, uint32_t type,
                        uint64_t flags, uint32_t addralign);
  size_t numWriteTasks() const override { return numShards; }
  void writeTo(uint8_t *buf, size_t task) override;

  // Adds every live piece to its shard, in the order of the pieces.
  void addPieces();
  // The same for a section with many pieces, with parallel loops inside:
  // waves of sections are partitioned by shard, then each shard is filled.
  void addPiecesInWaves();
  // Assigns shard offsets (or tail-merges) and sets `size`.
  void finalizeShards();
  // Turns the pieces' shard-relative offsets into section offsets.
  void fixPieceOffsets(MergeInputSection &sec) const;

  static size_t getShardId(uint32_t hash) {
    return hash >> (31 - countr_zero(numShards));
  }

  MutableArrayRef<MergeInputSection *> sections;
  // The number of pieces of all input sections.
  uint64_t numPieces = 0;
  // True for lld's MergeTailSection.
  bool tail;

private:
  struct Entry {
    const uint8_t *data;
    uint32_t size;
    uint32_t hash;
    uint64_t off;
  };
  // An insert-only hash set of the strings of one shard, in insertion order.
  struct alignas(64) Shard {
    Entry *entries = nullptr;
    uint32_t numEntries = 0;
    uint32_t capacity = 0;
    // Open addressing: hash << 32 | entry index + 1; 0 if empty.
    uint64_t *table = nullptr;
    uint32_t tableSize = 0;
    // Tail merging: a new string's offset is its index among the entries.
    bool indexed = false;
    uint64_t size = 0;
    uint64_t add(const uint8_t *data, uint32_t size, uint32_t hash,
                 uint32_t addralign);
    void grow();
    // Fetches the table slot that a string with this hash probes first.
    void prefetch(uint32_t hash) const {
      if (tableSize)
        __builtin_prefetch(&table[hash & (tableSize - 1)]);
    }
    // Fetches the entry and the string that slot refers to, if it matches.
    void prefetchEntry(uint32_t hash) const {
      if (!tableSize)
        return;
      uint64_t slot = table[hash & (tableSize - 1)];
      if (slot >> 32 == hash)
        __builtin_prefetch(&entries[uint32_t(slot) - 1]);
    }
    void prefetchString(uint32_t hash) const {
      if (!tableSize)
        return;
      uint64_t slot = table[hash & (tableSize - 1)];
      if (slot >> 32 == hash)
        __builtin_prefetch(entries[uint32_t(slot) - 1].data);
    }
  };
  Shard shards[numShards];
  uint64_t shardOffsets[numShards];
};

// The combined .eh_frame: unique CIEs, then the live FDEs in input order.
class EhFrameSection final : public SyntheticSection {
public:
  EhFrameSection(Ctx &ctx);
  bool isNeeded() const override { return isLive() && !sections.empty(); }
  void finalizeContents() override;
  // A task writes the records of sectionsPerTask input sections: about 100
  // KiB, so that neighbours rarely fault on the same output page.
  static constexpr size_t sectionsPerTask = 32;
  size_t numWriteTasks() const override {
    return (sections.size() + sectionsPerTask - 1) / sectionsPerTask;
  }
  void writeTo(uint8_t *buf, size_t task) override;

  SmallVector<EhInputSection *, 0> sections;
  // Per input section: the index of its first live FDE among all live FDEs.
  SmallVector<uint32_t, 0> firstFdes;
  size_t numFdes = 0;
  // Every live FDE is for an address inside its symbol's SHF_ALLOC section.
  bool fdesInSections = true;
};

class EhFrameHeader final : public SyntheticSection {
public:
  EhFrameHeader(Ctx &ctx);
  bool isNeeded() const override;
  void finalizeContents() override;
  bool updateAllocSize();
  // Written after the .eh_frame tasks, which have filled the table.
  size_t numWriteTasks() const override { return 0; }
  void writeTo(uint8_t *buf, size_t) override;
  // Sets the table entries of the FDEs of .eh_frame's input section i. Its
  // write task calls this: it has just read their symbols.
  void fillFdeTable(size_t i);

private:
  struct FdeData {
    int64_t pcRel;
    int64_t fdeVARel;
  };
  template <class Fn> void forEachFde(size_t i, Fn fn);
  // Per live FDE in .eh_frame order; pcRel is INT64_MAX for a zero-range one.
  FdeData *fdeTable = nullptr;
  // True if the 64-bit encodings are needed.
  bool large = false;
};

// Representation of the combined .ARM.exidx input sections. We process these
// as a SyntheticSection like .eh_frame as we need to merge duplicate entries
// and add terminating sentinel entries.
//
// The .ARM.exidx input sections after SHF_LINK_ORDER processing is done form
// a table that the unwinder can derive (Addresses are encoded as offsets from
// table):
// | Address of function | Unwind instructions for function |
// where the unwind instructions are either a small number of unwind or the
// special EXIDX_CANTUNWIND entry representing no unwinding information.
// When an exception is thrown from an address A, the unwinder searches the
// table for the closest table entry with Address of function <= A. This means
// that for two consecutive table entries:
// | A1 | U1 |
// | A2 | U2 |
// The range of addresses described by U1 is [A1, A2)
//
// There are two cases where we need a linker generated table entry to fixup
// the address ranges in the table
// Case 1:
// - A sentinel entry added with an address higher than all
// executable sections. This was needed to work around libunwind bug pr31091.
// - After address assignment we need to find the highest addressed executable
// section and use the limit of that section so that the unwinder never
// matches it.
// Case 2:
// - InputSections without a .ARM.exidx section (usually from Assembly)
// need a table entry so that they terminate the range of the previously
// function. This is pr40277.
//
// Instead of storing pointers to the .ARM.exidx InputSections from
// InputObjects, we store pointers to the executable sections that need
// .ARM.exidx sections. We can then use the dependentSections of these to
// either find the .ARM.exidx section or know that we need to generate one.
class ARMExidxSyntheticSection final : public SyntheticSection {
public:
  ARMExidxSyntheticSection(Ctx &);

  // Add an input section to the ARMExidxSyntheticSection. Returns whether the
  // section needs to be removed from the main input section list.
  bool addSection(InputSection *isec);

  void writeTo(uint8_t *buf, size_t) override;
  bool isNeeded() const override;
  // Sort and remove duplicate entries.
  void finalizeContents() override;
  InputSection *getLinkOrderDep() const;

  // Links to the ARMExidxSections so we can transfer the relocations once the
  // layout is known.
  SmallVector<InputSection *, 0> exidxSections;

private:
  // Instead of storing pointers to the .ARM.exidx InputSections from
  // InputObjects, we store pointers to the executable sections that need
  // .ARM.exidx sections. We can then use the dependentSections of these to
  // either find the .ARM.exidx section or know that we need to generate one.
  SmallVector<InputSection *, 0> executableSections;

  // Value of executableSecitons before finalizeContents(), so that it can be
  // run repeateadly during fixed point iteration.
  SmallVector<InputSection *, 0> originalExecutableSections;

  // The executable InputSection with the highest address to use for the
  // sentinel. We store separately from ExecutableSections as merging of
  // duplicate entries may mean this InputSection is removed from
  // ExecutableSections.
  InputSection *sentinel = nullptr;
};

// PPC64 .branch_lt: the destinations of the long branch thunks. Defined in
// Arch/PPC64.cpp.
class PPC64LongBranchTargetSection final : public SyntheticSection {
public:
  PPC64LongBranchTargetSection(Ctx &);
  uint64_t getEntryVA(const SymRef &sym, int64_t addend);
  std::optional<uint32_t> addEntry(const SymRef &sym, int64_t addend);
  void writeTo(uint8_t *buf, size_t) override;
  bool isNeeded() const override;
  void finalizeContents() override { finalized = true; }

private:
  SmallVector<std::pair<SymRef, int64_t>, 0> entries;
  // Keyed by the Symbol, or by the Elf_Sym of a local.
  DenseMap<std::pair<const void *, int64_t>, uint32_t> entryIndex;
  bool finalized = false;
};

// Creates the .comment (and .interp) sections of the internal file.
void createInternalSections(Ctx &);
void createSyntheticSections(Ctx &);
void splitSections(Ctx &);
// True unless --gc-sections left a global symbol out of the symbol tables:
// one in a dead piece of a mergeable section, an unused non-Defined one.
bool includeInSymtabGc(const Symbol &);
inline bool includeInSymtab(Ctx &ctx, const Symbol &b) {
  return LLVM_LIKELY(!ctx.arg.gcSections) || includeInSymtabGc(b);
}
// lld's binding of `b` after its symbol table pass, which with --strip-all
// and no .dynsym has not run here.
inline uint8_t finalBinding(Ctx &ctx, const Symbol &b) {
  return b.isUsedInRegularObj && includeInSymtab(ctx, b) ? b.computeBinding(ctx)
                                                         : b.binding;
}
void combineEhSections(Ctx &);
// Rewrites the symbols defined in mergeable sections to their offsets in
// the merged sections.
void resolveMergedSymbols(Ctx &);

// EhFrame.cpp
enum : uint8_t {
  DW_EH_PE_absptr = 0x00,
  DW_EH_PE_udata2 = 0x02,
  DW_EH_PE_udata4 = 0x03,
  DW_EH_PE_udata8 = 0x04,
  DW_EH_PE_signed = 0x08,
  DW_EH_PE_sdata2 = 0x0a,
  DW_EH_PE_sdata4 = 0x0b,
  DW_EH_PE_sdata8 = 0x0c,
  DW_EH_PE_pcrel = 0x10,
  DW_EH_PE_datarel = 0x30,
  DW_EH_PE_aligned = 0x50,
};
uint8_t getFdeEncoding(const EhInputSection &sec, const EhSectionPiece &p);
bool hasLSDA(const EhInputSection &sec, const EhSectionPiece &p);
// There is one FDE per function. Returns the section of the function if the
// given FDE points to a live function. Icf: ICF may have folded sections.
template <bool Icf>
inline InputSection *isFdeLive(const EhInputSection &sec,
                               const EhSectionPiece &fde) {
  // An FDE should point to some function because FDEs are to describe
  // functions. That's however not always the case due to an issue of
  // ld.gold with -r. ld.gold may discard only functions and leave their
  // corresponding FDEs, which results in creating bad .eh_frame sections.
  // To deal with that, we ignore such FDEs.
  if (fde.firstRelocation == uint32_t(-1))
    return nullptr;
  auto &f = *static_cast<const ObjFile *>(sec.file);
  SymbolRef ref = f.getSymbol(sec.rels[fde.firstRelocation].getSymbol());
  // FDEs for garbage-collected or merged-by-ICF sections are dead.
  if (!ref.isLocal()) {
    const Symbol &d = ref.global();
    return d.isDefined() && !d.folded && d.section && d.section->isLive()
               ? d.section
               : nullptr;
  }
  if (ref.elfSym().st_shndx == llvm::ELF::SHN_UNDEF)
    return nullptr;
  uint32_t shndx = f.getSectionIndex(ref.elfSym(), ref.index);
  InputSection *s = f.getSections()[shndx];
  return s && s != f.ctx.discardedSec && s->isLive() &&
                 !(Icf && f.isFolded(shndx, s))
             ? s
             : nullptr;
}
bool hasZeroPcRange(const EhInputSection &sec, const EhSectionPiece &p,
                    uint8_t enc);
// RISC-V: the same for an FDE whose pc_range bytes are zero, from the
// relocations that compute the range.
bool hasZeroRelocatedPcRange(const EhInputSection &sec, const EhSectionPiece &p,
                             uint8_t enc);
} // namespace lld::elf

#endif
