//===- OutputSections.h - port of lld/ELF/OutputSections.h ------*- C++ -*-===//
#ifndef LLD_ELF_OUTPUTSECTIONS_H
#define LLD_ELF_OUTPUTSECTIONS_H

#include "InputSection.h"
#include "LinkerScript.h"

namespace lld::elf {
class MergeSyntheticSection;
struct CompressedData;
struct MemoryRegion;
struct OutputSectionDesc;
struct SymbolAssignment;

struct PhdrEntry {
  PhdrEntry(Ctx &ctx, unsigned type, unsigned flags)
      : p_align(type == llvm::ELF::PT_LOAD ? ctx.arg.maxPageSize : 0),
        p_type(type), p_flags(flags) {}
  void add(OutputSection *sec);

  uint64_t p_paddr = 0;
  uint64_t p_vaddr = 0;
  uint64_t p_memsz = 0;
  uint64_t p_filesz = 0;
  uint64_t p_offset = 0;
  uint32_t p_align = 0;
  uint32_t p_type = 0;
  uint32_t p_flags = 0;

  OutputSection *firstSec = nullptr;
  OutputSection *lastSec = nullptr;
  bool hasLMA = false;

  uint64_t lmaOffset = 0;
};

// One step of laying out an output section.
struct LayoutCommand {
  // nullptr: the run of orphans. Else the script's node: an input section
  // description, an assignment or a BYTE()-family command.
  SectionCommand *ast = nullptr;
  // Orphans and input descriptions: the sections in output order. An arena
  // array that is replaced or compacted, never grown.
  MutableArrayRef<InputSection *> sections;
  // Where in the output section a BYTE()-family command writes, or where the
  // script engine laid out the first input section. Unset for assignments.
  uint64_t offset = 0;
  bool isInput() const { return !ast || ast->kind == InputSectionKind; }
};

// The orphans of one source of input sections (the COMMON symbols, an object
// file, the linker's own sections) for one output section.
struct InputRun {
  OutputSection *os = nullptr;
  // The run after it in the output section.
  InputRun *next = nullptr;
  // Where the next section goes in OutputSection::orphans.
  uint32_t pos = 0;
  uint32_t count = 0;
  uint32_t type;
  uint32_t flags;
  uint32_t entsize;
  uint32_t orFlags = 0;
  uint8_t p2align = 0;
  bool hasMerge = false;
  // True if every section has the run's type, entsize and SHF_TLS bit and is
  // neither mergeable nor synthetic: the run folds as one section.
  bool uniform = true;
};

// A section in the output file. Not a kind of input section: a symbol that
// lld defines relative to an OutputSection points at one of the two anchors.
class OutputSection {
public:
  OutputSection(Ctx &ctx, StringRef name, uint32_t type, uint64_t flags)
      : name(name), flags(flags), type(type), ctx(ctx),
        anchors{{nullptr, "", 0, 0, 1, 0, 0, InputSection::Anchor},
                {nullptr, "", 0, 0, 1, 0, 0, InputSection::Anchor}} {
    anchors[0].parent = anchors[1].parent = this;
  }

  // anchor(false): the start; a symbol's value is its offset (__ehdr_start).
  // anchor(true): the end, for symbols with value 0 (_end, __stop_foo).
  InputSection *anchor(bool end) { return &anchors[end]; }

  uint64_t size() const { return size_; }
  // The only way to change the size: the end anchor moves with it.
  void setSize(uint64_t v) {
    size_ = v;
    anchors[1].outSecOff = v;
  }

  // Without SECTIONS there is one command and no copy; otherwise `flat`,
  // which flattenInputSections() fills once after layout.
  ArrayRef<InputSection *> getInputSections() const {
    if (commands.size() == 1)
      return commands[0].sections;
    return flat;
  }

  uint32_t getPhdrFlags() const;
  uint64_t getLMA() const { return ptLoad ? addr + ptLoad->lmaOffset : addr; }
  template <class E> void writeHeaderTo(typename E::Shdr *sHdr) const;

  void addRun(InputRun *run) {
    run->os = this;
    run->pos = numOrphans;
    numOrphans += run->count;
    *runsEnd = run;
    runsEnd = &run->next;
  }
  // lld's commitSection: folds a section's type, flags, alignment and entsize
  // into the output section and diagnoses mismatches.
  void commitSection(InputSection *isec);
  void mergeHeader(uint64_t secFlags, uint32_t secEntsize, uint32_t secAlign);
  // Folds mergeable inputs into MergeSyntheticSections and derives the
  // section header from the inputs.
  void finalizeInputSections();
  void finalize();
  void sortInitFini();
  void sortCtorsDtors();
  std::array<uint8_t, 4> getFiller() const;
  // Writes input sections [begin, begin + writeTaskSize) and the filler that
  // follows each.
  void writeInputSections(size_t begin) const;
  template <bool CopyRelocs> void writeInputSectionsImpl(size_t begin) const;
  // Fills `flat` if the section has more than one command.
  void flattenInputSections();
  // Writes the values of BYTE(), SHORT(), LONG() and QUAD().
  void writeDataCommands() const;

  // Section header.
  StringRef name;
  uint64_t addr = 0;
  uint64_t offset = 0;
  // All 64 bits of sh_flags.
  uint64_t flags;
  uint32_t type;
  uint32_t addralign = 1;
  uint32_t entsize = 0;
  uint32_t link = 0;
  uint32_t info = 0;
  uint32_t sectionIndex = UINT32_MAX;
  uint32_t shName = 0;

  // Contents.
  std::vector<LayoutCommand> commands;
  ArrayRef<InputSection *> flat;
  // The merged string sections among the input sections.
  ArrayRef<MergeSyntheticSection *> mergeSections;
  bool hasInputSections = false;

  // Layout.
  bool relro = false;
  // What fixSectionAlignments decided for the first section of a segment.
  enum SegmentStart : uint8_t {
    Inline,
    NewPage,
    SamePageOffset,
    TlsPageOffset
  } segmentStart = Inline;
  uint32_t sortRank = 0;
  PhdrEntry *ptLoad = nullptr;
  // --section-start, or a script's address expression.
  std::optional<uint64_t> addrExpr;

  // Script; desc is null for an orphan.
  const OutputSectionDesc *desc = nullptr;
  MemoryRegion *memRegion = nullptr;
  MemoryRegion *lmaRegion = nullptr;
  // The names of the script's program headers for the section: its own, or
  // those propagated from the section before.
  ArrayRef<StringRef> phdrs;
  bool typeIsSet = false;
  bool nonAlloc = false;
  // True if a symbol is defined relative to the section: keeps it if empty.
  bool usedInExpression = false;
  // True for the placeholder parent of the sections of a CLASS definition.
  bool isClass = false;

  // Writing: the output file, or memory while compressing.
  uint8_t *loc = nullptr;
  CompressedData *compressed = nullptr;

  // -r, --emit-relocs.
  OutputSection *relocationSection = nullptr;
  uint32_t sectionSymIndex = 0;
  // The header and the records of a non-SHF_ALLOC SHT_CREL section.
  ArrayRef<uint8_t> crel;

  // The orphans placed here, in input order.
  InputRun *runs = nullptr;
  InputRun **runsEnd = &runs;
  // The room that reserveOrphans made for them.
  InputSection **orphans = nullptr;
  uint32_t numOrphans = 0;

  Ctx &ctx;

  static constexpr size_t writeTaskSize = 128;

private:
  uint64_t size_ = 0;
  InputSection anchors[2];
};

inline uint64_t InputSection::getVA(uint64_t offset) const {
  return (parent ? parent->addr : 0) + outSecOff + offset;
}

int getPriority(StringRef s);
// The output section of a placed section (lld's getOutputSection): an input
// .eh_frame is in the synthetic .eh_frame's.
OutputSection *getOutputSection(Ctx &, const InputSection *s);
// The output section name that an orphan section gets.
StringRef getOutputSectionName(Ctx &, const InputSection *s);
// Places every live section that no script command claimed.
void addOrphanSections(Ctx &);
// finalizeInputSections of every output section, then the string merging.
void finalizeInputSections(Ctx &);
uint64_t getHeaderSize(Ctx &);
} // namespace lld::elf

#endif
