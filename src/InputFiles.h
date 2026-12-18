//===- InputFiles.h - port of lld/ELF/InputFiles.h --------------*- C++ -*-===//
#ifndef LLD_ELF_INPUTFILES_H
#define LLD_ELF_INPUTFILES_H

#include "Config.h"
#include "InputSection.h"
#include "Symbols.h"

struct LtoInput;
struct LtoInputInfo;

namespace lld::elf {
class InputSection;
class Symbol;
struct SymbolRef;
class DWARFCache;
struct ObjDwarf;

// Returns "<internal>", "foo.a(bar.o)" or "baz.o".
std::string toStr(Ctx &, const InputFile *f);
const ELFSyncStream &operator<<(const ELFSyncStream &, const InputFile *);

// llvm::object::getELFSectionTypeName for x86-64 and AArch64.
std::string getELFSectionTypeName(uint32_t machine, uint32_t type);

// Opens a given file.
std::optional<MemoryBufferRef> readFile(Ctx &, StringRef path);

// Add symbols in File to the symbol table.
void parseFile(Ctx &, InputFile *file);

// A .deplibs entry or a bitcode file's dependent library.
void addDependentLibrary(Ctx &, StringRef specifier, const InputFile *f);

#ifdef LLD_ELF_FORCE_TRANSCODE
inline constexpr bool forceTranscode = true;
#else
inline constexpr bool forceTranscode = false;
#endif

// ELF64LE copies of the headers of a file of another kind (of every file with
// LLD_ELF_FORCE_TRANSCODE).
struct Transcoded {
  Elf_Ehdr ehdr;
  // e_phnum entries; all zero if llvm::object would reject them.
  const Elf_Phdr *phdrs;
  // By section: 1 once the table has been checked and converted.
  uint8_t *done;
};

// The root class of input files.
class InputFile {
public:
  Ctx &ctx;

protected:
  // The interned global symbols of an ELF file, indexed by symbol number
  // minus firstGlobal. Local symbols have no objects: see SymbolRef.
  Symbol **globals = nullptr;
  uint32_t numSymbols = 0;
  // The one table from section index to section, parallel to the section
  // headers: nullptr (not an input), ctx.discardedSec (dropped) or a section.
  InputSection **sections = nullptr;
  uint32_t numSections = 0;
  // One bit per section; allocated by the first dropSection.
  uint64_t *dropped = nullptr;

public:
  enum Kind : uint8_t {
    ObjKind,
    SharedKind,
    BitcodeKind,
    BinaryKind,
    InternalKind,
  };

  InputFile(Ctx &ctx, Kind k, MemoryBufferRef m)
      : ctx(ctx), mb(m), fileKind(k) {}

  Kind kind() const { return fileKind; }

  bool isElf() const {
    Kind k = kind();
    return k == ObjKind || k == SharedKind;
  }
  bool isInternal() const { return kind() == InternalKind; }

  StringRef getName() const { return mb.getBufferIdentifier(); }
  MemoryBufferRef mb;

  // Returns sections. It is a runtime error to call this function
  // on files that don't have the notion of sections.
  ArrayRef<InputSection *> getSections() const {
    return {sections, numSections};
  }
  // ICF: the entry of a folded section becomes the kept section.
  void setSection(size_t i, InputSection *s) { sections[i] = s; }
  // /DISCARD/, --gc-sections: the section's entry becomes the discarded
  // sentinel. One thread per file at a time.
  void dropSection(size_t i, InputSection *discarded) {
    sections[i] = discarded;
    if (!dropped) {
      size_t n = (numSections + 63) / 64;
      dropped = allocN<uint64_t>(n);
      memset(dropped, 0, n * sizeof(uint64_t));
    }
    dropped[i / 64] |= uint64_t(1) << i % 64;
  }
  // True if dropSection dropped section `i`: to lld it is a dead section,
  // not the discarded one, and its symbols are demoted (they keep their size).
  bool isDropped(size_t i) const {
    return dropped && (dropped[i / 64] >> i % 64 & 1);
  }
  // True if ICF folded section `i` into `s`, its entry (not discarded). Read by
  // scanRelocations, getErrorPlace, isLiveDefined and isFdeLive.
  bool isFolded(size_t i, const InputSection *s) const {
    return s->shndx != i || s->file != this;
  }
  // The table before markLive, /DISCARD/ and ICF changed it; kept only for
  // the call graph profile (saveInitialSections).
  InputSection **initialSections = nullptr;

  // Get filename to use for linker script processing.
  std::string getNameForScript() const;

  // For --warn-backrefs: files in one --start-group/--start-lib range share
  // an ID, any other file gets a new one.
  uint32_t groupId = 0;

  // If this is an architecture-specific file, the following members
  // have ELF type (i.e. ELF{32,64}{LE,BE}) and target machine type.
  uint16_t emachine = llvm::ELF::EM_NONE;
  const Kind fileKind;
  ELFKind ekind = ELFNoneKind;
  uint8_t osabi = 0;
  uint8_t abiVersion = 0;

  // True if this is a relocatable object file/bitcode file in an ar archive
  // or between --start-lib and --end-lib.
  bool lazy = false;

  // True if this is an argument for --just-symbols. Usually false.
  bool justSymbols = false;

  // Non-empty if this file is in an archive.
  StringRef archiveName;
};

class ELFFileBase : public InputFile {
public:
  ELFFileBase(Ctx &ctx, Kind k, MemoryBufferRef m) : InputFile(ctx, k, m) {}
  static bool classof(const InputFile *f) { return f->isElf(); }

  // Reads the file's kind, and for another kind than ELF64LE its e_machine
  // and EI_OSABI; false if auld does not link that kind.
  bool readKind();
  // Validates the section header table and locates the symbol table.
  void init();

  const Elf_Ehdr &getHeader() const {
    if (LLVM_UNLIKELY(transcoded != nullptr))
      return transcoded->ehdr;
    return *reinterpret_cast<const Elf_Ehdr *>(mb.getBufferStart());
  }
  const uint8_t *base() const {
    return reinterpret_cast<const uint8_t *>(mb.getBufferStart());
  }
  // The bytes of a section: a converted table may lie below the mapping.
  const uint8_t *data(const Elf_Shdr &sec) const {
    return reinterpret_cast<const uint8_t *>(uintptr_t(base()) + sec.sh_offset);
  }
  const Elf_Phdr *getPhdrs() const {
    if (LLVM_UNLIKELY(transcoded != nullptr))
      return transcoded->phdrs;
    return reinterpret_cast<const Elf_Phdr *>(base() + getHeader().e_phoff);
  }
  // The largest offset of the file's class: llvm::object's uintX_t.
  uint64_t uintMax() const {
    return ekind == ELF32LEKind || ekind == ELF32BEKind ? UINT32_MAX
                                                        : UINT64_MAX;
  }
  // True if section `i` of a transcoded file has been checked and converted.
  bool isTranscoded(uint32_t i) const {
    return transcoded && transcoded->done[i];
  }
  // llvm::object's bounds test of a table that a reader skips if it fails;
  // converts the table of a transcoded file.
  bool inFile(const Elf_Shdr &sec) {
    if (LLVM_UNLIKELY(transcoded != nullptr))
      return transcodeTable<false>(sec);
    return UINT64_MAX - sec.sh_offset >= sec.sh_size &&
           sec.sh_offset + sec.sh_size <= mb.getBufferSize();
  }

  StringRef getStringTable() const { return stringTable; }

  ArrayRef<Symbol *> getGlobalSymbols() const {
    return ArrayRef<Symbol *>(globals, numSymbols - firstGlobal);
  }
  MutableArrayRef<Symbol *> getMutableGlobalSymbols() {
    return MutableArrayRef<Symbol *>(globals, numSymbols - firstGlobal);
  }
  uint32_t getFirstGlobal() const { return firstGlobal; }

  ArrayRef<Elf_Shdr> getELFShdrs() const { return {elfShdrs, numELFShdrs}; }
  ArrayRef<Elf_Sym> getELFSyms() const { return {elfSyms, numSymbols}; }
  // The symbol table as a copy that every later reader sees: for the pass
  // that moves local symbols (--optimize-bb-jumps). Not thread-safe.
  MutableArrayRef<Elf_Sym> getWritableELFSyms();
  ArrayRef<Elf_Sym> getGlobalELFSyms() const {
    return getELFSyms().slice(firstGlobal);
  }

  // Bounds-checked section contents (llvm::object::ELFFile). On error they
  // report a Fatal prefixed with this file's name.
  ArrayRef<uint8_t> getSectionContents(const Elf_Shdr &sec);
  template <class T>
  ArrayRef<T> getSectionContentsAsArray(const Elf_Shdr &sec) {
    return {reinterpret_cast<const T *>(
                checkedSectionData(sec, sizeof(T))),
            size_t(sec.sh_size / sizeof(T))};
  }
  // ELFFile::getSectionContentsAsArray's checks, for `entsize`-byte records
  // and offsets up to `max`; a failure is a Fatal, or false if !Diagnose.
  template <bool Diagnose>
  bool checkArray(const Elf_Shdr &sec, uint64_t entsize, uint64_t max);
  // Checks table `sec` of a transcoded file with its record size by sh_type,
  // then converts it once (Transcode.cpp); contents are only checked.
  template <bool Diagnose> bool transcodeTable(const Elf_Shdr &sec);
  // llvm::object::ELFFile::getSectionName: the name in shstrtab, validated
  // (Fatal on an sh_name past the end), so it can be kept as a pointer.
  const char *getSectionName(const Elf_Shdr &sec) const {
    if (LLVM_UNLIKELY(sec.sh_name >= shstrtab.size()))
      return invalidSectionName(sec);
    return shstrtab.data() + sec.sh_name;
  }

  // Set for a file whose records are converted (Transcode.cpp).
  Transcoded *transcoded = nullptr;
  // Transcode.cpp: the headers, converted when the file is loaded.
  void transcodeHeaders();
  void shareTranscoded(const ELFFileBase &first, bool shareGroups);

protected:
  // ELFFile::sections(), in the file's class and byte order.
  template <class E> ArrayRef<typename E::Shdr> readShdrTable();
  const uint8_t *checkedSectionData(const Elf_Shdr &sec, size_t entsize);
  template <class E> void transcodeHeadersT();
  const char *invalidSectionName(const Elf_Shdr &sec) const;
  StringRef getStringTable(const Elf_Shdr &sec);

  StringRef stringTable;
  const Elf_Shdr *elfShdrs = nullptr;
  const Elf_Sym *elfSyms = nullptr;
  bool elfSymsCopied = false;
  uint32_t numELFShdrs = 0;
  uint32_t firstGlobal = 0;

public:
  // Section name string table; empty until an ObjFile is initialized.
  StringRef shstrtab;
  // Name of source file obtained from STT_FILE, if present.
  StringRef sourceFile;
  uint32_t andFeatures = 0;
  bool hasCommonSyms = false;
  std::optional<AArch64PauthAbiCoreInfo> aarch64PauthAbiCoreInfo;
};

// A SHT_GROUP section, digested when the file is loaded.
struct GroupDigest {
  uint32_t secIdx;
  // GRP_COMDAT groups are deduplicated by signature; others are always kept.
  bool comdat;
  // Set by ObjFile::parse: lld's keepGroup, false for a COMDAT group whose
  // signature an earlier group has taken.
  bool kept;
  // The interned signature of a COMDAT group.
  Symbol *signature;
};

// An undefined symbol that a relocation at `offset` of `sec` refers to.
struct UndefinedDiag {
  const ObjFile *file;
  const InputSection *sec;
  uint64_t offset;
  uint32_t symIdx;
  bool isWarning;
};

// The dynamic relocations of one input section: what the scan counted, and
// where the apply writes them.
struct DynRelCount {
  uint32_t numRelative = 0, numSymbolic = 0, numRelr = 0;
  // Index among the relative relocations of .rela.dyn, and among the
  // relocations of input sections that follow them: for .eh_frame from their
  // start, else from the file's dynSymbolicBase.
  uint32_t relativeStart = 0, symbolicStart = 0;
  // The offsets of the entries of .relr.dyn.
  uint32_t *relrOffsets = nullptr;
};
// A section with dynamic relocations.
struct DynRelRun {
  const InputSection *sec;
  DynRelCount *count;
};

// .o file.
class ObjFile : public ELFFileBase {
public:
  static bool classof(const InputFile *f) { return f->kind() == ObjKind; }

  ObjFile(Ctx &ctx, MemoryBufferRef m) : ELFFileBase(ctx, ObjKind, m) {}

  // ignoreComdats: keep every group (the objects of LTO).
  void parse(bool ignoreComdats = false);
  void parseLazy();

  // Load phase (parallel): hashes and interns every global name that has no
  // '@', and digests the SHT_GROUP sections.
  void internSymbols();
  // The load of a member of an archive that is named again: what init() and
  // internSymbols() found for `original`. `globals` and `groups` are shared
  // until parse().
  void shareLoaded();
  // The same member of the archive's first occurrence, or nullptr.
  const ObjFile *original = nullptr;

  StringRef getShtGroupSignature(const Elf_Shdr &sec);

  // Get cached DWARF information: owned by the debug-info features.

  // SHT_LLVM_ADDRSIG section header, or nullptr.
  const Elf_Shdr *addrsigSec = nullptr;

  // SHT_LLVM_CALL_GRAPH_PROFILE section index.
  uint32_t cgProfileSectionIndex = 0;
  // By section index: the priority sortSectionsByOrder gave the section, 0
  // if none. Allocated when a link orders its sections.
  std::atomic<int32_t> *sectionPriority = nullptr;

  // True if the file defines functions compiled with
  // -fsplit-stack. Usually false.
  bool splitStack = false;

  // True if the file defines functions compiled with -fsplit-stack,
  // but had one or more functions with the no_split_stack attribute.
  bool someNoSplitStack = false;

  // True if parse() must walk the section headers as lld does, because the
  // file has dependent libraries or a SHT_GROUP that may need a diagnostic.
  bool needsSerialSectionScan = false;

  void initSectionsAndLocalSyms();
  void postParse();

  // postParse results, concatenated in file order by the driver.
  ArenaVec<DuplicateSymbol> duplicates;
  ArenaVec<std::pair<Symbol *, unsigned>> nonPrevailingSyms;

  ArrayRef<GroupDigest> getGroups() const { return {groups, numGroups}; }
  // Indices of the SHT_GROUP sections, collected by init() for internSymbols().
  ArenaVec<uint32_t> groupSections;
  ArrayRef<uint32_t> getShndxTable() const { return shndxTable; }

  // The symbol with index `symbolIndex`: what a relocation refers to.
  SymbolRef getSymbol(uint32_t symbolIndex) const;
  // st_shndx with SHN_XINDEX resolved; 0 for the other reserved indices and
  // for an index past the section table.
  uint32_t getSectionIndex(const Elf_Sym &sym, uint32_t symIndex) const {
    uint32_t idx = sym.st_shndx;
    if (LLVM_LIKELY(idx < llvm::ELF::SHN_LORESERVE))
      return LLVM_LIKELY(idx < numSections) ? idx : 0;
    if (idx != llvm::ELF::SHN_XINDEX || symIndex >= shndxTable.size())
      return 0;
    idx = read32le(&shndxTable.data()[symIndex]);
    return idx < numSections ? idx : 0;
  }
  // The name of a local symbol.
  StringRef getLocalName(const Elf_Sym &sym) const {
    return stringTable.data() +
           (sym.st_name < stringTable.size() ? uint32_t(sym.st_name) : 0);
  }

  // SHT_REL and SHT_CREL relocation sections decoded to Elf64_Rela, by section
  // index; allocated and filled on first use (getRelas).
  std::atomic<std::atomic<const Elf_Rela *> *> decodedRelas{nullptr};
  // Symbol::flags of the local symbols, by symbol index; allocated by the
  // first relocation scan that sets one (setLocalFlags).
  std::atomic<std::atomic<uint16_t> *> localFlags{nullptr};
  void setLocalFlags(uint32_t symIndex, uint16_t bits);
  uint16_t getLocalFlags(uint32_t symIndex) const {
    auto *f = localFlags.load(std::memory_order_acquire);
    return f ? f[symIndex].load(std::memory_order_relaxed) : 0;
  }
  // By section index: the dynamic relocations of the sections; allocated by
  // the first scan that counts one.
  std::atomic<DynRelCount *> dynRelCounts{nullptr};
  DynRelCount *getDynRelCounts();
  // The totals of the sections other than .eh_frame (which other tasks
  // scan), and where the file's symbolic relocations start in .rela.dyn.
  uint32_t numDynRelative = 0, numDynSymbolic = 0, numDynRelr = 0;
  uint32_t dynSymbolicBase = 0;
  // By section index: the R_AARCH64_AUTH_ABS64 that become AUTH_RELATIVE
  // (from authRelaBase) or .relr.auth.dyn entries (relocation indices).
  DynRelCount *authRelCounts = nullptr;
  uint32_t numAuthRela = 0, numAuthRelr = 0, authRelaBase = 0;
  // (symbol index, ctx.symAux index) of the few locals with GOT or PLT
  // slots, sorted by symbol index. Filled serially after the scan.
  ArenaVec<std::pair<uint32_t, uint32_t>> localAux;
  // -r and --emit-relocs, by symbol index: the .symtab index a copied
  // relocation gets (SymbolTableSection::getSymbolIndex).
  uint32_t *symtabIndices = nullptr;
  // By symbol index: the merged-section offset of a named local defined in
  // a mergeable section. Allocated by the pass that rewrites such symbols.
  uint64_t *localMergedOffsets = nullptr;

  // Side arrays indexed by section index, each allocated only by a file that
  // needs it.
  // lld's nextInSectionGroup: the next member of a group that --gc-sections
  // keeps or drops as a unit (circular); 0 if the section is in none.
  uint32_t *nextInSectionGroup = nullptr;
  // lld's dependentSections (SHF_LINK_ORDER and --emit-relocs sections).
  ArenaVec<InputSection *> *dependents = nullptr;
  // --icf: 1 for a section that must stay unique; once the candidates are
  // numbered, 1 + a candidate's number, a larger unique ID for another section.
  std::atomic<uint32_t> *icfIds = nullptr;
  // --icf with --emit-relocs: the dead dependent sections of folded sections,
  // which have left the section table but not their relocation sections.
  InputSection **deadDependents = nullptr;
  // By section index: the linker relaxation state of a section that has one.
  RelaxAux **relaxAux = nullptr;
  // Decompressed contents of `compressed` sections, set on first use.
  std::atomic<std::atomic<uint8_t *> *> decompressed{nullptr};
  // lld's ELFFileBase::getDwarf: source locations for diagnostics, read from
  // the debug sections by the first diagnostic that asks.
  DWARFCache *getDwarf();
  std::atomic<ObjDwarf *> dwarf{nullptr};
  // True if a section has sh_flags bits above 31 (getFlagsAbove31).
  bool hasSectionFlagsAbove31 = false;
  // True if a kept section has relocations in a SHT_REL or SHT_CREL section.
  bool hasRelSections = false;
  bool hasCrelSections = false;
  // PPC64: the scan found a small code model TOC relocation (R_PPC64_TOC16,
  // R_PPC64_TOC16_DS): the file's .toc goes first.
  bool ppc64SmallCodeModelTocRelocs = false;
  // What the relocation scan queued for reportUndefinedSymbols: from the
  // file's sections, from its .eh_frame sections (separate tasks), and from
  // its .ARM.exidx sections (reported between the two).
  ArenaVec<UndefinedDiag> undefs;
  ArenaVec<UndefinedDiag> ehUndefs;
  ArenaVec<UndefinedDiag> exidxUndefs;
  // Set by splitSections: the file's .eh_frame sections, and whether it has
  // a mergeable section.
  ArenaVec<EhInputSection *> ehSections;
  bool hasMergeSections = false;

  // The internal file: a buffer and a made-up section header table for the
  // sections the linker contributes as ordinary input (.comment, .interp).
  struct InternalTag {};
  ObjFile(Ctx &ctx, InternalTag, StringRef name)
      : ELFFileBase(ctx, InternalKind, MemoryBufferRef("", name)) {
    ekind = ELF64LEKind;
  }
  void setInternalSections(StringRef buf, const Elf_Shdr *shdrs,
                           InputSection **secs, uint32_t n) {
    mb = MemoryBufferRef(buf, mb.getBufferIdentifier());
    elfShdrs = shdrs;
    numELFShdrs = n;
    sections = secs;
    numSections = n;
  }

private:
  void initializeSections();
  void scanSectionsSerially();
  bool keepGroup(GroupDigest &g);
  Symbol *insertGlobal(size_t i);
  void initializeSymbols();
  void initializeJustSymbols();

  InputSection *getRelocTarget(uint32_t idx, uint32_t info);
  InputSection *createInputSection(uint32_t idx, const Elf_Shdr &sec,
                                   const char *name);
  bool shouldMerge(const Elf_Shdr &sec, const char *name);
  void addDependentSection(uint32_t target, InputSection *dependent);
  void handleSectionGroup(const Elf_Shdr &sec);
  uint32_t getExtendedSymbolTableIndex(const Elf_Sym &sym, unsigned symIndex);

  // If the section header table has an SHT_SYMTAB_SHNDX section.
  ArrayRef<uint32_t> shndxTable;
  GroupDigest *groups = nullptr;
  uint32_t numGroups = 0;
};

// .so file.
class SharedFile : public ELFFileBase {
public:
  SharedFile(Ctx &ctx, MemoryBufferRef m, StringRef defaultSoName);

  // Version index -> vd_hash and vda_name of its first Verdaux; name is ~0u
  // for an index without a version, or with a name outside the string table.
  struct VerdefDigest {
    uint32_t hash, name;
  };
  ArrayRef<VerdefDigest> verdefs;

  // Elf_Vernaux identifiers for the entries of verdefs, if the output needs
  // Elf_Verneed records for this file; otherwise empty.
  struct VerneedInfo {
    uint16_t id = 0;
    bool weak = true;
  };
  SmallVector<VerneedInfo, 0> verneedInfo;

  SmallVector<StringRef, 0> dtNeeded;
  StringRef soName;

  static bool classof(const InputFile *f) { return f->kind() == SharedKind; }

  void parse();
  // Load phase (parallel): reads the version sections and classifies each
  // global of .dynsym for parse(), interning the names it adds.
  void internSymbols();

  // Used for --as-needed
  std::atomic<bool> isNeeded;

  // Non-weak undefined symbols which are not yet resolved when the SO is
  // parsed. Only filled for `--no-allow-shlib-undefined`.
  SmallVector<Symbol *, 0> requiredSymbols;

private:
  bool parseVerneed(const Elf_Shdr *sec, bool quiet);
  template <class E> bool parseVerneedT(const Elf_Shdr *sec, bool quiet);
  void classifySymbols();
  void parseGnuAndFeatures();

  // What parse() does with a global of .dynsym: lld's checks in its order.
  enum DynKind : uint8_t { Add, BadName, BadLocal, BadNeedIndex, BadDefIndex };
  struct DynSym {
    // The symbols of its name and of "name@version"; nullptr for a name
    // with a '@', which parse() inserts by name.
    Symbol *plain, *versioned;
    uint32_t verName; // offset of the version's name in the string table
    uint16_t ver;     // .gnu.version entry
    DynKind kind;
  };
  // Version index -> offset of its Vernaux name (lld's parseVerneed).
  ArrayRef<uint32_t> verneeds;
  const Elf_Shdr *versymSec = nullptr, *verneedSec = nullptr;
  // nullptr if a version section needs parse()'s diagnostics.
  DynSym *dynSyms = nullptr;
};

// An LLVM bitcode file, whose symbols auld-lto.so lists (src/LTO.cpp).
class BitcodeFile : public InputFile {
public:
  BitcodeFile(Ctx &ctx, MemoryBufferRef m) : InputFile(ctx, BitcodeKind, m) {}
  static bool classof(const InputFile *f) { return f->kind() == BitcodeKind; }
  // Load phase: lto::InputFile::create, on any thread.
  void load(bool fatLTOObject, uint64_t offsetInArchive);
  void parse();
  void parseLazy();
  void postParse();
  ArrayRef<Symbol *> getSymbols() const { return {globals, numSymbols}; }

  // lld's obj; null if load failed or the plugin could not be loaded.
  LtoInput *obj = nullptr;
  LtoInputInfo *info = nullptr;
  SmallVector<bool, 0> keptComdats;
};

class BinaryFile : public InputFile {
public:
  explicit BinaryFile(Ctx &ctx, MemoryBufferRef m)
      : InputFile(ctx, BinaryKind, m) {}
  static bool classof(const InputFile *f) { return f->kind() == BinaryKind; }
  void parse();
};

InputFile *createInternalFile(Ctx &, StringRef name);
// e_machine of an ELF file of any class and byte order.
uint16_t readEMachine(MemoryBufferRef mb);

// The symbol a relocation refers to, by its index in the file's symbol table:
// a global has a Symbol, a local only its Elf_Sym in the mapped file.
struct SymbolRef {
  const ObjFile *file = nullptr;
  uint32_t index = 0;

  explicit operator bool() const { return file != nullptr; }
  bool isLocal() const { return index < file->getFirstGlobal(); }
  // The Symbol of a global.
  Symbol &global() const {
    return *file->getGlobalSymbols()[index - file->getFirstGlobal()];
  }
  // The symbol table entry: for a local, the symbol itself.
  const Elf_Sym &elfSym() const { return file->getELFSyms()[index]; }

  // The accessors below are for locals; a global answers them through its
  // Symbol, which symbol resolution may have taken from another file.

  // The section a local is defined in: nullptr if it is absolute or
  // undefined, ctx.discardedSec if its section was dropped.
  InputSection *localSection() const {
    return file->getSections()[file->getSectionIndex(elfSym(), index)];
  }
  // lld makes a local an Undefined if it is SHN_UNDEF or its section was
  // discarded, and a Defined otherwise.
  bool isLocalDefined() const {
    return elfSym().st_shndx != llvm::ELF::SHN_UNDEF &&
           localSection() != file->ctx.discardedSec;
  }
  StringRef localName() const { return file->getLocalName(elfSym()); }
};

inline SymbolRef ObjFile::getSymbol(uint32_t symbolIndex) const {
  if (LLVM_UNLIKELY(symbolIndex >= numSymbols))
    Fatal(ctx) << this << ": invalid symbol index";
  return {this, symbolIndex};
}

std::string toStr(Ctx &, SymbolRef);

inline ArrayRef<uint8_t> InputSection::content() const {
  if (LLVM_UNLIKELY(compressed || shndx == 0))
    return contentSlow();
  auto *f = static_cast<const ELFFileBase *>(file);
  const Elf_Shdr &hdr = f->getELFShdrs()[shndx];
  return {hdr.sh_type == llvm::ELF::SHT_NOBITS ? nullptr : f->data(hdr),
          size_t(size)};
}
inline uint32_t InputSection::link() const {
  if (LLVM_UNLIKELY(shndx == 0))
    return 0;
  return static_cast<const ELFFileBase *>(file)->getELFShdrs()[shndx].sh_link;
}
inline uint32_t InputSection::info() const {
  if (LLVM_UNLIKELY(shndx == 0))
    return 0;
  return static_cast<const ELFFileBase *>(file)->getELFShdrs()[shndx].sh_info;
}
inline uint64_t InputSection::getFlagsAbove31() const {
  if (LLVM_LIKELY(shndx == 0 ||
                  !static_cast<const ObjFile *>(file)->hasSectionFlagsAbove31))
    return 0;
  uint64_t f =
      static_cast<const ELFFileBase *>(file)->getELFShdrs()[shndx].sh_flags;
  return f & ~uint64_t(UINT32_MAX);
}

inline InputSection *InputSection::getLinkOrderDep() const {
  uint32_t l = link();
  return l ? file->getSections()[l] : nullptr;
}

inline InputSection *InputSection::nextInSectionGroup() const {
  if (shndx == 0)
    return nullptr;
  auto *f = static_cast<const ObjFile *>(file);
  if (!f->nextInSectionGroup || !f->nextInSectionGroup[shndx])
    return nullptr;
  return f->getSections()[f->nextInSectionGroup[shndx]];
}

inline ArrayRef<InputSection *> InputSection::dependentSections() const {
  auto *f = static_cast<const ObjFile *>(file);
  if (shndx == 0 || !f->dependents)
    return {};
  return {f->dependents[shndx].data, f->dependents[shndx].size};
}
} // namespace lld::elf

#endif
