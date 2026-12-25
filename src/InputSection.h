//===- InputSection.h - 64-byte input sections ------------------*- C++ -*-===//

// lld/ELF/InputSection.h on one struct: lld's SectionBase and InputSectionBase
// do not exist, and what the input file already has is not copied.
#ifndef LLD_ELF_INPUTSECTION_H
#define LLD_ELF_INPUTSECTION_H

#include "Config.h"
#include "Crel.h"

namespace lld::elf {
class MergeSyntheticSection;
struct InputSectionDescription;
struct SymRef;
struct RelaxAux;
struct DynRelCount;

// The relocations of a section in one format, as they sit in the input file:
// an array for REL and RELA, a streaming decoder for CREL (lld's Relocs).
template <class RelTy> struct Relocs : ArrayRef<RelTy> {
  Relocs() = default;
  Relocs(ArrayRef<RelTy> a) : ArrayRef<RelTy>(a) {}
};
template <> struct Relocs<Elf_Crel> : RelocsCrel {
  using RelocsCrel::RelocsCrel;
};

// Returned by InputSection::relsOrRelas. At least two members are empty.
struct RelsOrRelas {
  Relocs<Elf_Rel> rels;
  Relocs<Elf_Rela> relas;
  Relocs<Elf_Crel> crels;
  bool areRelocsRel() const { return rels.size(); }
  bool areRelocsCrel() const { return crels.size(); }
  // False for SHT_REL and SHT_CREL, and for a section without relocations.
  bool isRela() const { return relas.data() != nullptr; }
  size_t size() const { return rels.size() + relas.size() + crels.size(); }
};

// A section of an input file, or a linker-made section that sits in the same
// lists. One cache line, no vtable; the subclasses below only add data.
class alignas(64) InputSection {
public:
  enum Kind : uint8_t {
    Regular,
    // A zero-size section that marks the start or end of an output section,
    // for symbols lld defines relative to an OutputSection. In no list.
    Anchor,
    Merge,
    Spill,
    Synthetic,
    // The kinds from here on are not in lld's list of input sections.
    EHFrame,
    // A regular section that a synthetic section writes (.ARM.exidx).
    Combined,
  };

  struct ObjMsg {
    const InputSection *sec;
    uint64_t offset;
  };
  struct SrcMsg {
    const InputSection &sec;
    // The name of lld's `sym`: a local symbol has no Symbol.
    StringRef symName;
    uint64_t offset;
  };

  // The file which contains this section: an ObjFile, a BinaryFile, the
  // internal file for a synthetic section, nullptr for the discarded sentinel.
  InputFile *file;
  // The output section this section is assigned to.
  OutputSection *parent = nullptr;
  uint64_t size;
  // Offset from the beginning of the output section.
  uint64_t outSecOff = 0;
  // NUL-terminated: in the mapped file's section name table, or a literal.
  const char *nameData;
  // The low word of sh_flags; see getFlagsAbove31() for the rest.
  uint32_t flags;
  uint32_t type;
  // Index of the SHT_REL[A]/SHT_CREL section that applies to this section.
  // Relocations are never materialized: relsOrRelas() points into the file.
  uint32_t relSecIdx = 0;
  // Index of the section header in `file`; 0 if the section has none. The
  // contents, sh_link and sh_info are read from that header.
  uint32_t shndx;
  uint32_t entsize;
  Kind kind;
  // 0 if --gc-sections found the section dead. Set from parallel marking.
  // 3: also, marking found that its relocations need nothing from the scan.
  // The scan adds 8 (hasDynRels).
  std::atomic<uint8_t> live{1};
  // True if the bytes in the file are compressed (SHF_COMPRESSED). Never
  // cleared: content() decompresses on demand.
  uint8_t compressed : 1 = 0;
  // The remaining bits are written at creation or in serial passes only.
  uint8_t bss : 1 = 0;
  uint8_t nopFiller : 1 = 0;
  // Has a priority in sortSectionsByOrder's section order.
  uint8_t ordered : 1 = 0;
  // log2 of lld's addralign.
  uint8_t p2align;

  // A section described by header `shndx` of `file`; `name` is its validated
  // name (ObjFile::getSectionName).
  InputSection(ObjFile &file, const Elf_Shdr &header, uint32_t shndx,
               const char *name, Kind kind = Regular);
  // A section without a header. `name` must outlive the link.
  InputSection(InputFile *file, const char *name, uint32_t type, uint64_t flags,
               uint32_t addralign, uint32_t entsize, uint64_t size,
               Kind kind = Regular);

  // lld's isa<InputSection>: placed in an output section as is, unlike
  // SHF_MERGE and .eh_frame sections, which a synthetic section combines.
  bool isDirectToOS() const {
    return kind == Regular || kind == Synthetic || kind == Spill;
  }

  StringRef name() const { return nameData; }
  uint32_t addralign() const { return uint32_t(1) << p2align; }
  void setAddralign(uint32_t v) { p2align = countr_zero(uint64_t(v)); }
  // sh_link and sh_info; 0 for a section without a header.
  uint32_t link() const;
  uint32_t info() const;
  // sh_flags bits 32-63 (none is defined). The output section's sh_flags
  // inherits them, so whoever computes it ORs this in.
  uint64_t getFlagsAbove31() const;

  // The address of `offset` in a section whose bytes are placed as is.
  uint64_t getVA(uint64_t offset = 0) const;

  bool isLive() const { return live.load(std::memory_order_relaxed) != 0; }
  void markLive() { live.store(1, std::memory_order_relaxed); }
  bool needsScan() const { return live.load(std::memory_order_relaxed) == 1; }
  void markNoScan() { live.store(3, std::memory_order_relaxed); }
  void markDead() { live.store(0, std::memory_order_relaxed); }
  // The scan found dynamic relocations; see ObjFile::findDynRelCount.
  bool hasDynRels() const { return live.load(std::memory_order_relaxed) & 8; }
  void setHasDynRels() {
    live.store(live.load(std::memory_order_relaxed) | 8,
               std::memory_order_relaxed);
  }

  // The section bytes: in the mapped file, or decompressed on first use and
  // then kept (lld's contentMaybeDecompress). Null data for SHT_NOBITS.
  ArrayRef<uint8_t> content() const;
  // The bytes in the file, compressed or not.
  ArrayRef<uint8_t> rawContent() const;
  // Decompresses a `compressed` section into `out`, which holds `size` bytes.
  void decompress(uint8_t *out) const;

  // Relocations that refer to this section, straight from the mapped file.
  RelsOrRelas relsOrRelas() const;

  // The section that a relocation section (-r, --emit-relocs) refers to, or
  // nullptr.
  InputSection *getRelocatedSection() const;

  // lld's relaxAux, dependentSections and nextInSectionGroup, kept in side
  // arrays of the file (ObjFile::relaxAux, dependents, nextInSectionGroup).
  RelaxAux *relaxAux() const;
  void setRelaxAux(RelaxAux *aux) const;
  ArrayRef<InputSection *> dependentSections() const;
  InputSection *nextInSectionGroup() const;

  // The section a SHF_LINK_ORDER section is ordered by; nullptr if sh_link
  // is 0.
  InputSection *getLinkOrderDep() const;

  // Returns a source location string. Used to construct an error message.
  std::string getLocation(uint64_t offset) const;
  ObjMsg getObjMsg(uint64_t offset) const { return {this, offset}; }
  SrcMsg getSrcMsg(StringRef symName, uint64_t offset) const {
    return {*this, symName, offset};
  }

  // Get a symbol that encloses this offset from within the section. If type is
  // not zero, return a symbol with the specified type.
  SymRef getEnclosingSymbol(uint64_t offset, uint8_t type = 0) const;
  SymRef getEnclosingFunction(uint64_t offset) const;

private:
  ArrayRef<uint8_t> contentSlow() const;
  void parseCompressedHeader(Ctx &, ObjFile &);
};
static_assert(sizeof(InputSection) == 64 && alignof(InputSection) == 64,
              "an input section is exactly one cache line");

// A piece of a mergeable section: one string or one fixed-size record.
struct SectionPiece {
  uint32_t inputOff;
  uint32_t live : 1;
  // The hash until the sections are merged, then the number of the string (0 if
  // the piece is dead): an index in MergeSyntheticSection::offsets.
  uint32_t id : 31;
};

// A SHF_MERGE section of an input file. The back end splits it into pieces.
class MergeInputSection : public InputSection {
public:
  MergeInputSection(ObjFile &f, const Elf_Shdr &header, uint32_t shndx,
                    const char *name)
      : InputSection(f, header, shndx, name, Merge) {}

  // Splits the section into strings or fixed-size records and hashes them.
  void splitIntoPieces();
  // The piece that contains `offset`; the last one if it is past the end.
  SectionPiece &getSectionPiece(uint64_t offset) const {
    if (!(flags & llvm::ELF::SHF_STRINGS))
      return pieces[std::min<uint64_t>(offset / entsize, numPieces - 1)];
    if (offsetIndex) {
      // The piece at the start of the offset's bucket, then a short walk: two
      // steps without a branch are enough for most.
      if (offset >= size)
        return pieces[numPieces - 1];
      SectionPiece *p = pieces + offsetIndex[offset >> indexShift];
      p += p[1].inputOff <= offset;
      p += p[1].inputOff <= offset;
      while (p[1].inputOff <= offset)
        ++p;
      return *p;
    }
    // Find the last piece whose inputOff <= offset, without a branch.
    SectionPiece *p = pieces;
    for (size_t n = numPieces; n > 1; n -= n / 2)
      p = __builtin_unpredictable(p[n / 2].inputOff <= offset) ? p + n / 2 : p;
    return *p;
  }
  // Translates an offset in the section to one in the merged section.
  uint64_t getParentOffset(uint64_t offset) const;

  // Null until the merge for a debug section, whose strings are all live.
  // One more than numPieces: the last has only inputOff, the section's size.
  SectionPiece *pieces = nullptr;
  uint32_t numPieces = 0;
  // Strings: bucket (offset >> indexShift) -> the piece that contains the
  // bucket's first byte; null for a section with few pieces.
  uint8_t indexShift = 0;
  uint32_t *offsetIndex = nullptr;
  // The synthetic section that holds the merged contents.
  MergeSyntheticSection *mergedSec = nullptr;
};

// A CIE or FDE of a .eh_frame section.
struct EhSectionPiece {
  uint32_t inputOff;
  uint32_t size;
  // Offset in the output .eh_frame, for an FDE from EhInputSection::fdesOff;
  // -1 for a dead FDE or a duplicate CIE.
  uint32_t outputOff = -1;
  // Index of the first relocation in the piece, or -1.
  uint32_t firstRelocation;
  union {
    // For an FDE, the index of its CIE in `cies`.
    uint32_t cie;
    // For a CIE, its FDE pointer encoding once .eh_frame is finalized.
    uint32_t fdeEncoding;
  };
};

// A .eh_frame section of an input file. The back end splits it into records.
class EhInputSection : public InputSection {
public:
  EhInputSection(ObjFile &f, const Elf_Shdr &header, uint32_t shndx,
                 const char *name)
      : InputSection(f, header, shndx, name, EHFrame) {}

  // Splits the section into CIE and FDE records.
  void split();
  // Translates an offset in the section to one in the output .eh_frame.
  uint64_t getParentOffset(uint64_t offset) const;
  ArrayRef<uint8_t> data(const EhSectionPiece &p) const {
    return {content().data() + p.inputOff, p.size};
  }

  EhSectionPiece *cies = nullptr, *fdes = nullptr;
  uint32_t numCies = 0, numFdes = 0;
  // The relocations sorted by offset: the mapped SHT_RELA, or a copy that is
  // sorted, or decoded from SHT_REL (with the implicit addends) or SHT_CREL.
  const Elf_Rela *rels = nullptr;
  uint32_t numRels = 0;
  // The output offset of the first live FDE.
  uint64_t fdesOff = 0;
  // Per CIE: the output offset of the CIE that represents it.
  uint32_t *cieOutputOffs = nullptr;
  DynRelCount *dynRelCount = nullptr;
};

// lld's SymbolAnchor: the start or the end of a symbol defined in a section
// that linker relaxation shrinks.
struct SymbolAnchor {
  uint64_t offset;
  // The symbol's value, which its size follows: in a Symbol, or in the
  // unaligned Elf_Sym of a local.
  uint8_t *valueAndSize;
  bool end; // true for the anchor of st_value+st_size
};

// lld's RelaxAux: the state of linker relaxation (RISC-V) for a section with
// relocations in an executable output section (ObjFile::relaxAux).
struct RelaxAux {
  // This records symbol start and end offsets which will be adjusted according
  // to the nearest relocDeltas element.
  ArenaVec<SymbolAnchor> anchors;
  // True if relaxation deleted bytes or changed a relocation's type.
  bool relaxed = false;
  // For relocations[i], the actual offset is
  //   r_offset - (i ? relocDeltas[i-1] : 0).
  uint32_t *relocDeltas = nullptr;
  // For relocations[i], the actual type is relocTypes[i] unless that is 0.
  uint32_t *relocTypes = nullptr;
  SmallVector<uint32_t, 0> writes;

  // The offset in the output of relocation i of `rels`, the relocations of
  // the section: those at one r_offset move together.
  uint64_t getOffset(ArrayRef<Elf_Rela> rels, size_t i) const {
    const uint64_t offset = rels[i].r_offset;
    while (i && rels[i - 1].r_offset == offset)
      --i;
    return offset - (i ? relocDeltas[i - 1] : 0);
  }
};

// A placeholder for a section that may be moved to a later position of the
// linker script if its memory region overflows (lld's PotentialSpillSection).
class PotentialSpillSection : public InputSection {
public:
  PotentialSpillSection(const InputSection &source,
                        InputSectionDescription &isd)
      : InputSection(source.file, source.nameData, source.type, source.flags,
                     source.addralign(), source.addralign(), 0, Spill),
        isd(&isd) {}

  // The next potential spill location for the same source input section.
  PotentialSpillSection *next = nullptr;
  InputSectionDescription *isd;
};

// The subclass of a section whose kind was tested (lld's cast<>).
inline MergeInputSection *asMerge(InputSection *s) {
  assert(s->kind == InputSection::Merge);
  return static_cast<MergeInputSection *>(s);
}
inline EhInputSection *asEh(InputSection *s) {
  assert(s->kind == InputSection::EHFrame);
  return static_cast<EhInputSection *>(s);
}
inline PotentialSpillSection *asSpill(InputSection *s) {
  assert(s->kind == InputSection::Spill);
  return static_cast<PotentialSpillSection *>(s);
}

inline bool isStaticRelSecType(uint32_t type) {
  return type == llvm::ELF::SHT_RELA || type == llvm::ELF::SHT_CREL ||
         type == llvm::ELF::SHT_REL;
}

inline bool isDebugSection(const InputSection &sec) {
  return (sec.flags & llvm::ELF::SHF_ALLOC) == 0 &&
         strncmp(sec.nameData, ".debug", 6) == 0;
}

std::string toStr(Ctx &, const InputSection *);
const ELFSyncStream &operator<<(const ELFSyncStream &, const InputSection *);
const ELFSyncStream &operator<<(const ELFSyncStream &, InputSection::ObjMsg &&);
const ELFSyncStream &operator<<(const ELFSyncStream &, InputSection::SrcMsg &&);
} // namespace lld::elf

#endif
