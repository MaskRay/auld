//===- InputFiles.cpp - port of lld/ELF/InputFiles.cpp --------------------===//

// An object file is loaded and its global names interned in parallel, then
// resolved serially in lld's order; sections follow in parallel.

#include "InputFiles.h"
#include "Archive.h"
#include "Config.h"
#include "Crel.h"
#include "Driver.h"
#include "InputSection.h"
#include "LLDDwarfObj.h"
#include "LinkerScript.h"
#include "Memtag.h"
#include "Relocations.h"
#include "ScriptParser.h"
#include "Support/Tar.h"
#include "Support/TimeProfiler.h"
#include "SymbolTable.h"
#include "Symbols.h"
#include "Target.h"

using namespace llvm::ELF;
using namespace lld;
using namespace lld::elf;

// Returns "<internal>", "foo.a(bar.o)" or "baz.o".
std::string elf::toStr(Ctx &ctx, const InputFile *f) {
  if (!f)
    return "<internal>";
  if (f->archiveName.empty())
    return f->getName().str();
  return f->archiveName + "(" + f->getName() + ")";
}

const ELFSyncStream &elf::operator<<(const ELFSyncStream &s,
                                     const InputFile *f) {
  return s << toStr(s.ctx, f);
}

static ELFKind getELFKind(Ctx &ctx, MemoryBufferRef mb, StringRef archiveName) {
  StringRef buf = mb.getBuffer();
  unsigned char size = ELFCLASSNONE;
  unsigned char endian = ELFDATANONE;
  if (buf.size() >= EI_NIDENT) {
    size = buf[EI_CLASS];
    endian = buf[EI_DATA];
  }

  auto report = [&](StringRef msg) {
    StringRef filename = mb.getBufferIdentifier();
    if (archiveName.empty())
      Fatal(ctx) << filename << ": " << msg;
    else
      Fatal(ctx) << archiveName << "(" << filename << "): " << msg;
  };

  if (!buf.starts_with("\177ELF"))
    report("not an ELF file");
  if (endian != ELFDATA2LSB && endian != ELFDATA2MSB)
    report("corrupted ELF file: invalid data encoding");
  if (size != ELFCLASS32 && size != ELFCLASS64)
    report("corrupted ELF file: invalid file class");

  size_t bufSize = buf.size();
  if ((size == ELFCLASS32 && bufSize < 52) ||
      (size == ELFCLASS64 && bufSize < sizeof(Elf_Ehdr)))
    report("corrupted ELF file: file is too short");

  if (size == ELFCLASS32)
    return (endian == ELFDATA2LSB) ? ELF32LEKind : ELF32BEKind;
  return (endian == ELFDATA2LSB) ? ELF64LEKind : ELF64BEKind;
}

std::optional<MemoryBufferRef> elf::readFile(Ctx &ctx, StringRef path) {
  TimeTraceScope timeScope("Load input files", path);

  // The --chroot option changes our virtual root directory.
  // This is useful when you are dealing with files created by --reproduce.
  if (!ctx.arg.chroot.empty() && path.starts_with("/"))
    path = ctx.saver.save(ctx.arg.chroot + path);

  auto it = ctx.arg.remapInputs.find(path);
  if (it != ctx.arg.remapInputs.end()) {
    path = it->second;
  } else {
    for (const auto &[pat, toFile] : ctx.arg.remapInputsWildcards) {
      if (pat.match(path)) {
        path = toFile;
        break;
      }
    }
  }

  Log(ctx) << path;
  if (!ctx.arg.dependencyFile.empty())
    ctx.arg.dependencyFiles.insert(path.str());

  MappedFile mf;
  if (auto pre = ctx.preloaded.find(path); pre != ctx.preloaded.end())
    mf = pre->second;
  else
    mf = mapFile(path.str().c_str());
  if (mf.err) {
    ErrAlways(ctx) << "cannot open " << path << ": " << errnoMessage(mf.err);
    return std::nullopt;
  }
  if (ctx.tar)
    ctx.tar->append(relativeToRoot(path), StringRef(mf.data, mf.size));
  return MemoryBufferRef(StringRef(mf.data, mf.size), path);
}

// All input object files must be for the same architecture.
static bool isCompatible(Ctx &ctx, InputFile *file) {
  if (!file->isElf() && !isa<BitcodeFile>(file))
    return true;

  if (file->ekind == ctx.arg.ekind && file->emachine == ctx.arg.emachine)
    return true;

  StringRef target =
      !ctx.arg.bfdname.empty() ? ctx.arg.bfdname : ctx.arg.emulation;
  if (!target.empty()) {
    Err(ctx) << file << " is incompatible with " << target;
    return false;
  }

  InputFile *existing = nullptr;
  if (!ctx.objectFiles.empty())
    existing = ctx.objectFiles[0];
  else if (!ctx.sharedFiles.empty())
    existing = ctx.sharedFiles[0];
  else if (!ctx.bitcodeFiles.empty())
    existing = ctx.bitcodeFiles[0];
  auto diag = Err(ctx);
  diag << file << " is incompatible";
  if (existing)
    diag << " with " << existing;
  return false;
}

static void doParseFile(Ctx &ctx, InputFile *file) {
  if (!isCompatible(ctx, file))
    return;

  // Lazy object file
  if (file->lazy) {
    if (auto *f = dyn_cast<BitcodeFile>(file)) {
      ctx.lazyBitcodeFiles.push_back(f);
      f->parseLazy();
    } else {
      cast<ObjFile>(file)->parseLazy();
    }
    return;
  }

  if (ctx.arg.trace)
    Msg(ctx) << file;

  if (file->kind() == InputFile::ObjKind) {
    auto *f = cast<ObjFile>(file);
    ctx.objectFiles.push_back(f);
    f->parse();
  } else if (auto *f = dyn_cast<SharedFile>(file)) {
    f->parse();
  } else if (auto *f = dyn_cast<BitcodeFile>(file)) {
    ctx.bitcodeFiles.push_back(f);
    f->parse();
  } else {
    ctx.binaryFiles.push_back(cast<BinaryFile>(file));
    cast<BinaryFile>(file)->parse();
  }
}

// Add symbols in File to the symbol table.
void elf::parseFile(Ctx &ctx, InputFile *file) { doParseFile(ctx, file); }

// Concatenates arguments to construct a string representing an error location.
std::string InputFile::getNameForScript() const {
  if (archiveName.empty())
    return getName().str();
  return archiveName + ":" + getName();
}

// An ELF object file may contain a `.deplibs` section.
void elf::addDependentLibrary(Ctx &ctx, StringRef specifier,
                              const InputFile *f) {
  if (!ctx.arg.dependentLibraries)
    return;
  if (std::optional<std::string> s = searchLibraryBaseName(ctx, specifier))
    ctx.driver.addFile(ctx.saver.save(*s), /*withLOption=*/true);
  else if (std::optional<std::string> s = findFromSearchPaths(ctx, specifier))
    ctx.driver.addFile(ctx.saver.save(*s), /*withLOption=*/true);
  else if (fs::exists(specifier))
    ctx.driver.addFile(specifier, /*withLOption=*/false);
  else
    ErrAlways(ctx)
        << f << ": unable to find library from dependent library specifier: "
        << specifier;
}

//===--- llvm::object::ELFFile accessors, with its error text ---===//

static std::string secIndexForError(const ELFFileBase &f, const Elf_Shdr &sec) {
  return "[index " + std::to_string(&sec - f.getELFShdrs().data()) + "]";
}

// llvm::object::getELFSectionTypeName for x86-64, AArch64 and RISC-V.
std::string elf::getELFSectionTypeName(uint32_t machine, uint32_t type) {
#define CASE(x)                                                                \
  case x:                                                                      \
    return #x;
  if (machine == EM_X86_64) {
    switch (type) { CASE(SHT_X86_64_UNWIND) }
  } else if (machine == EM_AARCH64) {
    switch (type) {
      CASE(SHT_AARCH64_AUTH_RELR)
      CASE(SHT_AARCH64_MEMTAG_GLOBALS_DYNAMIC)
      CASE(SHT_AARCH64_MEMTAG_GLOBALS_STATIC)
    }
  } else if (machine == EM_RISCV) {
    switch (type) { CASE(SHT_RISCV_ATTRIBUTES) }
  }
  switch (type) {
    CASE(SHT_NULL)
    CASE(SHT_PROGBITS)
    CASE(SHT_SYMTAB)
    CASE(SHT_STRTAB)
    CASE(SHT_RELA)
    CASE(SHT_HASH)
    CASE(SHT_DYNAMIC)
    CASE(SHT_NOTE)
    CASE(SHT_NOBITS)
    CASE(SHT_REL)
    CASE(SHT_SHLIB)
    CASE(SHT_DYNSYM)
    CASE(SHT_INIT_ARRAY)
    CASE(SHT_FINI_ARRAY)
    CASE(SHT_PREINIT_ARRAY)
    CASE(SHT_GROUP)
    CASE(SHT_SYMTAB_SHNDX)
    CASE(SHT_RELR)
    CASE(SHT_CREL)
    CASE(SHT_ANDROID_REL)
    CASE(SHT_ANDROID_RELA)
    CASE(SHT_ANDROID_RELR)
    CASE(SHT_LLVM_ODRTAB)
    CASE(SHT_LLVM_LINKER_OPTIONS)
    CASE(SHT_LLVM_CALL_GRAPH_PROFILE)
    CASE(SHT_LLVM_ADDRSIG)
    CASE(SHT_LLVM_DEPENDENT_LIBRARIES)
    CASE(SHT_LLVM_SYMPART)
    CASE(SHT_LLVM_PART_EHDR)
    CASE(SHT_LLVM_PART_PHDR)
    CASE(SHT_LLVM_BB_ADDR_MAP)
    CASE(SHT_LLVM_OFFLOADING)
    CASE(SHT_LLVM_LTO)
    CASE(SHT_LLVM_JT_SIZES)
    CASE(SHT_LLVM_CFI_JUMP_TABLE)
    CASE(SHT_LLVM_CALL_GRAPH)
    CASE(SHT_LLVM_DYNDBG_ELF)
    CASE(SHT_GNU_SFRAME)
    CASE(SHT_GNU_ATTRIBUTES)
    CASE(SHT_GNU_HASH)
    CASE(SHT_GNU_verdef)
    CASE(SHT_GNU_verneed)
    CASE(SHT_GNU_versym)
  default:
    return "Unknown";
  }
#undef CASE
}

template <bool Diagnose>
LLVM_ATTRIBUTE_ALWAYS_INLINE bool
ELFFileBase::checkArray(const Elf_Shdr &sec, uint64_t entsize, uint64_t max) {
  if (sec.sh_entsize != entsize && entsize != 1) {
    if constexpr (Diagnose)
      Fatal(ctx) << this << ": section " << secIndexForError(*this, sec)
                 << " has invalid sh_entsize: expected " << entsize
                 << ", but got " << uint64_t(sec.sh_entsize);
    return false;
  }
  uint64_t offset = sec.sh_offset;
  uint64_t size = sec.sh_size;
  if (size % entsize) {
    if constexpr (Diagnose)
      Fatal(ctx) << this << ": section " << secIndexForError(*this, sec)
                 << " has an invalid sh_size (" << size
                 << ") which is not a multiple of its sh_entsize ("
                 << uint64_t(sec.sh_entsize) << ")";
    return false;
  }
  if (max - offset < size) {
    if constexpr (Diagnose)
      Fatal(ctx) << this << ": section " << secIndexForError(*this, sec)
                 << " has a sh_offset (0x" << utohexstr(offset, true)
                 << ") + sh_size (0x" << utohexstr(size, true)
                 << ") that cannot be represented";
    return false;
  }
  if (offset + size > mb.getBufferSize()) {
    if constexpr (Diagnose)
      Fatal(ctx) << this << ": section " << secIndexForError(*this, sec)
                 << " has a sh_offset (0x" << utohexstr(offset, true)
                 << ") + sh_size (0x" << utohexstr(size, true)
                 << ") that is greater than the file size (0x"
                 << utohexstr(mb.getBufferSize(), true) << ")";
    return false;
  }
  return true;
}

template bool ELFFileBase::checkArray<true>(const Elf_Shdr &, uint64_t,
                                            uint64_t);
template bool ELFFileBase::checkArray<false>(const Elf_Shdr &, uint64_t,
                                             uint64_t);

const uint8_t *ELFFileBase::checkedSectionData(const Elf_Shdr &sec,
                                               size_t entsize) {
  if (LLVM_UNLIKELY(transcoded != nullptr)) {
    // Only serial passes get here for a table that needs a copy.
    transcodeTable<true>(sec);
    return data(sec);
  }
  checkArray<true>(sec, entsize, UINT64_MAX);
  return base() + sec.sh_offset;
}

MutableArrayRef<Elf_Sym> ELFFileBase::getWritableELFSyms() {
  if (!elfSymsCopied) {
    Elf_Sym *copy = allocN<Elf_Sym>(numSymbols);
    memcpy(static_cast<void *>(copy), elfSyms, numSymbols * sizeof(Elf_Sym));
    elfSyms = copy;
    elfSymsCopied = true;
  }
  return {const_cast<Elf_Sym *>(elfSyms), numSymbols};
}

ArrayRef<uint8_t> ELFFileBase::getSectionContents(const Elf_Shdr &sec) {
  return {checkedSectionData(sec, 1), size_t(sec.sh_size)};
}

StringRef ELFFileBase::getStringTable(const Elf_Shdr &sec) {
  if (sec.sh_type != SHT_STRTAB)
    Fatal(ctx) << this << ": invalid sh_type for string table section "
               << secIndexForError(*this, sec)
               << ": expected SHT_STRTAB, but got "
               << getELFSectionTypeName(emachine, sec.sh_type);
  ArrayRef<uint8_t> data = getSectionContents(sec);
  if (data.empty())
    Fatal(ctx) << this << ": SHT_STRTAB string table section "
               << secIndexForError(*this, sec) << " is empty";
  if (data.back() != '\0')
    Fatal(ctx) << this << ": SHT_STRTAB string table section "
               << secIndexForError(*this, sec) << " is non-null terminated";
  return toStringRef(data);
}

template <class E> ArrayRef<typename E::Shdr> ELFFileBase::readShdrTable() {
  using Shdr = typename E::Shdr;
  using uintX_t = typename E::UInt;
  const auto &eh = *reinterpret_cast<const typename E::Ehdr *>(base());
  const uintX_t shoff = eh.e_shoff;
  const uint64_t fileSize = mb.getBufferSize();
  if (shoff == 0)
    return {};
  if (eh.e_shentsize != sizeof(Shdr))
    Fatal(ctx) << this << ": invalid e_shentsize in ELF header: "
               << unsigned(eh.e_shentsize);
  if (shoff + sizeof(Shdr) > fileSize ||
      uintX_t(shoff + uintX_t(sizeof(Shdr))) < shoff)
    Fatal(ctx) << this
               << ": section header table goes past the end of the file: "
                  "e_shoff = 0x"
               << utohexstr(shoff, true);
  auto *first = reinterpret_cast<const Shdr *>(base() + shoff);
  // e_shnum == 0 means the count is in sh_size of the first section.
  uint64_t num = eh.e_shnum ? uint64_t(eh.e_shnum) : uint64_t(first->sh_size);
  if (num > UINT64_MAX / sizeof(Shdr))
    Fatal(ctx) << this
               << ": invalid number of sections specified in the NULL "
                  "section's sh_size field ("
               << num << ")";
  const uint64_t tableSize = num * sizeof(Shdr);
  if (shoff + tableSize < shoff)
    Fatal(ctx) << this << ": invalid section header table offset (e_shoff = 0x"
               << utohexstr(shoff, true)
               << ") or invalid number of sections specified in the first "
                  "section header's sh_size field (0x"
               << utohexstr(num, true) << ")";
  // Section table goes past end of file!
  if (shoff + tableSize > fileSize)
    Fatal(ctx) << this << ": section table goes past the end of file";
  return {first, size_t(num)};
}
template ArrayRef<ELF32LE::Shdr> ELFFileBase::readShdrTable<ELF32LE>();
template ArrayRef<ELF32BE::Shdr> ELFFileBase::readShdrTable<ELF32BE>();
template ArrayRef<ELF64LE::Shdr> ELFFileBase::readShdrTable<ELF64LE>();
template ArrayRef<ELF64BE::Shdr> ELFFileBase::readShdrTable<ELF64BE>();

bool ELFFileBase::readKind() {
  ekind = getELFKind(ctx, mb, archiveName);
  if (ekind == ELF64LEKind)
    return true;
  // Enough for inferMachineType and isCompatible; errorUnsupportedTarget
  // reports the rest.
  emachine = readEMachine(mb);
  osabi = mb.getBuffer()[EI_OSABI];
  return isLinkableKind(ekind, emachine);
}

void ELFFileBase::init() {
  // ELFFile::sections().
  if (LLVM_UNLIKELY(forceTranscode || ekind != ELF64LEKind)) {
    transcodeHeaders();
  } else {
    ArrayRef<ELF64LE::Shdr> shdrs = readShdrTable<ELF64LE>();
    elfShdrs = reinterpret_cast<const Elf_Shdr *>(shdrs.data());
    numELFShdrs = shdrs.size();
  }

  // Initialize trivial attributes.
  const Elf_Ehdr &eh = getHeader();
  emachine = eh.e_machine;
  osabi = eh.e_ident[EI_OSABI];
  abiVersion = eh.e_ident[EI_ABIVERSION];

  ArrayRef<Elf_Shdr> sections = getELFShdrs();

  // Find a symbol table. For an object file the same walk over the section
  // headers also collects what internSymbols() needs.
  const Elf_Shdr *symtabSec = nullptr;
  if (fileKind == SharedKind) {
    for (const Elf_Shdr &sec : sections)
      if (sec.sh_type == SHT_DYNSYM) {
        symtabSec = &sec;
        break;
      }
  } else {
    auto *obj = static_cast<ObjFile *>(this);
    for (size_t i = 0, e = sections.size(); i != e; ++i) {
      uint32_t type = sections[i].sh_type;
      if (LLVM_LIKELY(type == SHT_PROGBITS || type == SHT_RELA))
        continue;
      if (type == SHT_SYMTAB) {
        if (!symtabSec)
          symtabSec = &sections[i];
      } else if (type == SHT_GROUP) {
        obj->groupSections.push_back(i);
      } else if (type == SHT_LLVM_DEPENDENT_LIBRARIES ||
                 type == SHT_LLVM_DYNDBG_ELF ||
                 (type == SHT_ARM_ATTRIBUTES && emachine == EM_ARM)) {
        obj->needsSerialSectionScan = true;
      }
    }
  }

  if (!symtabSec)
    return;

  // Initialize members corresponding to a symbol table.
  firstGlobal = symtabSec->sh_info;

  ArrayRef<Elf_Sym> eSyms = getSectionContentsAsArray<Elf_Sym>(*symtabSec);
  if (firstGlobal == 0 || firstGlobal > eSyms.size())
    Fatal(ctx) << this << ": invalid sh_info in symbol table";

  elfSyms = eSyms.data();
  numSymbols = eSyms.size();
  // ELFFile::getStringTableForSymtab().
  if (symtabSec->sh_link >= sections.size())
    Fatal(ctx) << this
               << ": invalid section index: " << uint32_t(symtabSec->sh_link);
  stringTable = getStringTable(sections[symtabSec->sh_link]);
}

//===--- ObjFile: load phase ---===//

// Load phase: hashes and interns the global names and the COMDAT signatures,
// and splits the global symbol indices into defined and undefined ones.
void ObjFile::internSymbols() {
  ArrayRef<Elf_Shdr> shdrs = getELFShdrs();

  // ELFFile::getSectionStringTable(), which lld does not call for a
  // --just-symbols file.
  const Elf_Ehdr &eh = getHeader();
  if (!shdrs.empty() && !justSymbols) {
    uint32_t index = eh.e_shstrndx;
    if (index == SHN_XINDEX)
      index = shdrs[0].sh_link;
    if (index) {
      if (index >= shdrs.size())
        Fatal(ctx) << this << ": section header string table index " << index
                   << " does not exist";
      shstrtab = getStringTable(shdrs[index]);
    }
  }

  ArrayRef<Elf_Sym> eSyms = getELFSyms();
  SymbolTable &symtab = *ctx.symtab;
  const char *strtab = stringTable.data();
  const size_t strtabSize = stringTable.size();
  if (numSymbols) {
    const size_t numGlobals = numSymbols - firstGlobal;
    globals = allocN<Symbol *>(numGlobals);
    // A lookup is a chain of cache misses: hash a batch of names and fetch
    // their buckets before interning it.
    constexpr size_t batch = 16;
    const char *names[batch];
    uint32_t sizes[batch];
    uint64_t hashes[batch];
    for (size_t base = firstGlobal, end = numSymbols; base < end;
         base += batch) {
      const size_t n = std::min(batch, end - base);
      for (size_t j = 0; j != n; ++j) {
        names[j] = nullptr;
        uint32_t off = eSyms[base + j].st_name;
        // Names with '@' and invalid ones are left to the serial parse.
        if (LLVM_LIKELY(off < strtabSize)) {
          const char *name = strtab + off;
          size_t len = strlen(name);
          if (LLVM_LIKELY(!memchr(name, '@', len))) {
            names[j] = name;
            sizes[j] = len;
            hashes[j] = xxh3_64bits(name, len);
            symtab.prefetchBucket(hashes[j]);
          }
        }
      }
      Symbol **out = globals + (base - firstGlobal);
      for (size_t j = 0; j != n; ++j)
        out[j] = names[j]
                     ? symtab.intern(StringRef(names[j], sizes[j]), hashes[j])
                     : nullptr;
    }
  }

  // Digest the SHT_GROUP sections init() found.
  uint32_t n = groupSections.size;
  if (!n)
    return;
  groups = allocN<GroupDigest>(n);
  numGroups = n;
  for (uint32_t k = 0; k != n; ++k) {
    const uint32_t i = groupSections[k];
    const Elf_Shdr &sec = shdrs[i];
    GroupDigest &g = groups[k];
    g = {i, false, false, nullptr};
    // What lld reports with a Fatal is left to scanSectionsSerially.
    uint64_t size = sec.sh_size;
    if (sec.sh_info >= numSymbols || eSyms[sec.sh_info].st_name >= strtabSize ||
        sec.sh_entsize != 4 || size % 4 || size == 0 || !inFile(sec)) {
      needsSerialSectionScan = true;
      continue;
    }
    const uint8_t *entries = data(sec);
    uint32_t flag = read32le(entries);
    if (flag && flag != GRP_COMDAT) {
      needsSerialSectionScan = true;
      continue;
    }
    // So is what it reports only for a group it keeps or only for one it
    // drops: an invalid name, an invalid member.
    if (sec.sh_name >= shstrtab.size() && sec.sh_name != 0)
      needsSerialSectionScan = true;
    for (size_t j = 1, e = size / 4; j != e; ++j)
      if (read32le(entries + j * 4) >= shdrs.size())
        needsSerialSectionScan = true;
    if (!flag)
      continue;
    g.comdat = true;
    // The signature is interned by its whole name and shares the symbol of
    // that name, which the group usually defines.
    const uint32_t symIdx = sec.sh_info;
    if (symIdx >= firstGlobal)
      g.signature = globals[symIdx - firstGlobal];
    if (!g.signature) {
      const char *sig = strtab + eSyms[symIdx].st_name;
      size_t len = strlen(sig);
      g.signature = symtab.intern(StringRef(sig, len), xxh3_64bits(sig, len));
    }
  }
}

void ObjFile::shareLoaded() {
  const ObjFile &first = *original;
  ekind = first.ekind;
  emachine = first.emachine;
  osabi = first.osabi;
  abiVersion = first.abiVersion;
  // A file of another kind has not been read past its header.
  if (!isLinkableKind(ekind, emachine))
    return;
  elfShdrs = first.elfShdrs;
  numELFShdrs = first.numELFShdrs;
  elfSyms = first.elfSyms;
  numSymbols = first.numSymbols;
  firstGlobal = first.firstGlobal;
  stringTable = first.stringTable;
  shstrtab = first.shstrtab;
  needsSerialSectionScan = first.needsSerialSectionScan;
  globals = first.globals;
  groups = first.groups;
  numGroups = first.numGroups;
  if (LLVM_UNLIKELY(first.transcoded != nullptr))
    shareTranscoded(first, !needsSerialSectionScan);
}

void ObjFile::setLocalFlags(uint32_t symIndex, uint16_t bits) {
  std::atomic<uint16_t> *f = localFlags.load(std::memory_order_acquire);
  if (LLVM_UNLIKELY(!f)) {
    // The first thread to set a flag of this file publishes the array.
    auto *fresh = allocN<std::atomic<uint16_t>>(firstGlobal);
    memset(static_cast<void *>(fresh), 0, firstGlobal * sizeof(*fresh));
    if (localFlags.compare_exchange_strong(f, fresh, std::memory_order_acq_rel))
      f = fresh;
  }
  if ((f[symIndex].load(std::memory_order_relaxed) & bits) != bits)
    f[symIndex].fetch_or(bits, std::memory_order_relaxed);
}

DynRelCount *ObjFile::getDynRelCounts() {
  DynRelCount *c = dynRelCounts.load(std::memory_order_acquire);
  if (LLVM_UNLIKELY(!c)) {
    // A file's .eh_frame sections are scanned by other tasks than the rest.
    auto *fresh = allocN<DynRelCount>(numSections);
    memset(static_cast<void *>(fresh), 0, numSections * sizeof(*fresh));
    if (dynRelCounts.compare_exchange_strong(c, fresh,
                                             std::memory_order_acq_rel))
      c = fresh;
  }
  return c;
}

//===--- ObjFile: serial resolution ---===//

// lld's keepGroup: the first COMDAT group with a signature wins, also among
// the groups of one file.
bool ObjFile::keepGroup(GroupDigest &g) {
  if (!g.comdat)
    return true;
  bool taken = g.signature->comdatTaken;
  g.signature->comdatTaken = true;
  return !taken;
}

// lld's ObjFile::parse loop over the section headers, for the rare files that
// have something to do or to report there.
void ObjFile::scanSectionsSerially() {
  ArrayRef<Elf_Shdr> objSections = getELFShdrs();
  GroupDigest *group = groups;
  for (size_t i = 0, size = objSections.size(); i != size; ++i) {
    const Elf_Shdr &sec = objSections[i];
    if (LLVM_LIKELY(sec.sh_type == SHT_PROGBITS))
      continue;
    if (sec.sh_type == SHT_GROUP) {
      getShtGroupSignature(sec);
      ArrayRef<uint32_t> entries = getSectionContentsAsArray<uint32_t>(sec);
      if (entries.empty())
        Fatal(ctx) << this << ": empty SHT_GROUP";
      uint32_t flag = read32le(entries.data());
      if (flag && flag != GRP_COMDAT)
        Fatal(ctx) << this << ": unsupported SHT_GROUP format";

      GroupDigest &g = *group++;
      g.kept = keepGroup(g);
      if (g.kept) {
        // lld creates the group's section here, which checks its name.
        if (!ctx.arg.resolveGroups)
          getSectionName(sec);
      } else {
        for (size_t j = 1; j != entries.size(); ++j) {
          uint32_t secIndex = read32le(&entries.data()[j]);
          if (secIndex >= size)
            Fatal(ctx) << this
                       << ": invalid section index in group: " << secIndex;
        }
      }
      continue;
    }

    if (sec.sh_type == SHT_LLVM_DEPENDENT_LIBRARIES && !ctx.arg.relocatable) {
      StringRef name = getSectionName(sec);
      ArrayRef<uint8_t> data = getSectionContents(sec);
      if (!data.empty() && data.back() != '\0') {
        Err(ctx)
            << this
            << ": corrupted dependent libraries section (unterminated string): "
            << name;
      } else {
        for (const char *d = reinterpret_cast<const char *>(data.begin()),
                        *e = reinterpret_cast<const char *>(data.end());
             d < e;) {
          StringRef s(d);
          addDependentLibrary(ctx, s, this);
          d += s.size() + 1;
        }
      }
      continue;
    }

    if (sec.sh_type == SHT_LLVM_DYNDBG_ELF)
      ErrAlways(ctx) << this
                     << ": dynamic debugging (SHT_LLVM_DYNDBG_ELF)"
                        " is not supported yet";
    else if (sec.sh_type == SHT_ARM_ATTRIBUTES && ctx.arg.emachine == EM_ARM)
      readARMAttributes(ctx, *this, i, sec);
  }
}

void ObjFile::parse(bool ignoreComdats) {
  // Resolution writes these arrays, and so do the passes over the files of
  // the link: the first occurrence of the member may be among them.
  if (LLVM_UNLIKELY(original != nullptr)) {
    if (size_t n = numSymbols ? numSymbols - firstGlobal : 0) {
      globals = allocN<Symbol *>(n);
      memcpy(globals, original->globals, n * sizeof(Symbol *));
    }
    if (numGroups) {
      groups = allocN<GroupDigest>(numGroups);
      memcpy(groups, original->groups, numGroups * sizeof(GroupDigest));
    }
  }

  // The groups of an LTO object are kept and do not compete.
  if (LLVM_UNLIKELY(ignoreComdats))
    for (size_t k = 0; k != numGroups; ++k)
      groups[k].comdat = false;

  // Read a section table. justSymbols is usually false.
  if (this->justSymbols) {
    initializeJustSymbols();
  } else if (LLVM_UNLIKELY(needsSerialSectionScan)) {
    // Handle dependent libraries and selection of section groups as these
    // are not done in parallel. Usually only the digested groups need a look.
    scanSectionsSerially();
  } else {
    constexpr size_t ahead = 8;
    for (size_t k = 0, e = numGroups; k != e; ++k) {
      if (k + ahead < e)
        __builtin_prefetch(groups[k + ahead].signature, 1);
      groups[k].kept = keepGroup(groups[k]);
    }
  }
  // This file is the last of ctx.objectFiles: the files that the symbols
  // below extract follow it.
  ctx.objectsParsed.advance(ctx.objectFiles.size());

  // Read a symbol table.
  initializeSymbols();
}

// Sections with SHT_GROUP and comdat bits define comdat section groups.
StringRef ObjFile::getShtGroupSignature(const Elf_Shdr &sec) {
  ArrayRef<Elf_Sym> symbols = getELFSyms();
  if (sec.sh_info >= symbols.size())
    Fatal(ctx) << this << ": invalid symbol index";
  const Elf_Sym &sym = symbols[sec.sh_info];
  if (sym.st_name >= stringTable.size())
    Fatal(ctx) << this << ": st_name (0x" << utohexstr(sym.st_name, true)
               << ") is past the end of the string table of size 0x"
               << utohexstr(stringTable.size(), true);
  return stringTable.data() + sym.st_name;
}

bool ObjFile::shouldMerge(const Elf_Shdr &sec, const char *name) {
  // On a regular link we don't merge sections if -O0 (default is -O1).
  if (ctx.arg.optimize == 0 && !ctx.arg.relocatable)
    return false;

  // A mergeable section with size 0 is useless because they don't have any data
  // to merge.
  if (sec.sh_size == 0)
    return false;

  // Check for sh_entsize.
  uint64_t entSize = sec.sh_entsize;
  if (entSize == 0)
    return false;
  if (sec.sh_size % entSize)
    ErrAlways(ctx) << this << ":(" << name << "): SHF_MERGE section size ("
                   << uint64_t(sec.sh_size)
                   << ") must be a multiple of sh_entsize (" << entSize << ")";
  if (sec.sh_flags & SHF_WRITE)
    Err(ctx) << this << ":(" << name
             << "): writable SHF_MERGE section is not supported";

  return true;
}

// This is for --just-symbols.
void ObjFile::initializeJustSymbols() {
  sections = allocN<InputSection *>(numELFShdrs);
  numSections = numELFShdrs;
  for (uint32_t i = 0; i != numELFShdrs; ++i)
    sections[i] = nullptr;
}

static bool isKnownSpecificSectionType(uint32_t t, uint32_t flags) {
  if (SHT_LOUSER <= t && t <= SHT_HIUSER && !(flags & SHF_ALLOC))
    return true;
  if (SHT_LOOS <= t && t <= SHT_HIOS && !(flags & SHF_OS_NONCONFORMING))
    return true;
  // Allow all processor-specific types. This is different from GNU ld.
  return SHT_LOPROC <= t && t <= SHT_HIPROC;
}

const char *ELFFileBase::invalidSectionName(const Elf_Shdr &sec) const {
  if (sec.sh_name == 0)
    return "";
  Fatal(ctx) << "a section " << secIndexForError(*this, sec)
             << " has an invalid sh_name (0x" << utohexstr(sec.sh_name, true)
             << ") offset which goes past the end of the section name "
                "string table";
  __builtin_unreachable();
}

// Records `dependent` in lld's dependentSections of section `target`.
void ObjFile::addDependentSection(uint32_t target, InputSection *dependent) {
  if (!dependents) {
    dependents = allocN<ArenaVec<InputSection *>>(numSections);
    std::uninitialized_value_construct_n(dependents, numSections);
  }
  dependents[target].push_back(dependent);
}

// Record the membership of a section group so that in the garbage collection
// pass, section group members are kept or discarded as a unit.
void ObjFile::handleSectionGroup(const Elf_Shdr &sec) {
  const uint8_t *entries = data(sec);
  const size_t num = sec.sh_size / 4;
  bool hasAlloc = false;
  for (size_t j = 1; j != num; ++j) {
    uint32_t index = read32le(entries + j * 4);
    if (index >= numSections)
      return;
    if (InputSection *s = sections[index])
      if (s != ctx.discardedSec && s->flags & SHF_ALLOC)
        hasAlloc = true;
  }

  // If any member has the SHF_ALLOC flag, the whole group is subject to garbage
  // collection.
  if (!hasAlloc)
    return;

  // Connect the members in a circular list via nextInSectionGroup.
  if (!nextInSectionGroup) {
    nextInSectionGroup = allocN<uint32_t>(numSections);
    memset(nextInSectionGroup, 0, size_t(numSections) * sizeof(uint32_t));
  }
  uint32_t head = 0, prev = 0;
  for (size_t j = 1; j != num; ++j) {
    uint32_t index = read32le(entries + j * 4);
    InputSection *s = sections[index];
    if (!s || s == ctx.discardedSec)
      continue;
    if (prev)
      nextInSectionGroup[prev] = index;
    else
      head = index;
    prev = index;
  }
  if (prev)
    nextInSectionGroup[prev] = head;
}

namespace {
// The two subsections of SHT_AARCH64_ATTRIBUTES that lld reads: the PAuth
// ABI's platform and schema, and the BTI/PAC/GCS bits as GNU property bits.
struct AArch64BuildAttrSubsections {
  uint64_t pauthPlatform = 0, pauthSchema = 0;
  uint32_t andFeatures = 0;
};
} // namespace

// Parses the extended build attributes format (LLVM's ELFExtendedAttrParser):
//   'A' [ <uint32 length> <NTBS vendor> <uint8 optional> <uint8 type>
//         <uleb128 tag, uleb128 or NTBS value>* ]*
// Returns the error message, or "" on success.
static std::string
parseAArch64BuildAttributes(ArrayRef<uint8_t> sec, bool be,
                            AArch64BuildAttrSubsections &out) {
  const size_t size = sec.size();
  size_t pos = 0;
  std::string err;
  // DataExtractor's diagnostics.
  auto canRead = [&](size_t n) {
    if (size - pos >= n)
      return true;
    err = "unexpected end of data at offset 0x" + utohexstr(size, true) +
          " while reading [0x" + utohexstr(pos, true) + ", 0x" +
          utohexstr(pos + n, true) + ")";
    return false;
  };
  auto getCStr = [&](StringRef &s) {
    const void *nul = memchr(sec.data() + pos, 0, size - pos);
    if (!nul) {
      err = "no null terminated string at offset 0x" + utohexstr(pos, true);
      return false;
    }
    s = StringRef(reinterpret_cast<const char *>(sec.data()) + pos,
                  static_cast<const uint8_t *>(nul) - (sec.data() + pos));
    pos += s.size() + 1;
    return true;
  };
  auto getULEB128 = [&](uint64_t &v) {
    const char *error = nullptr;
    unsigned n;
    v = decodeULEB128(sec.data() + pos, &n, sec.data() + size, &error);
    if (error) {
      err = "unable to decode LEB128 at offset 0x" + utohexstr(pos, true, 8) +
            ": " + error;
      return false;
    }
    pos += n;
    return true;
  };

  if (!canRead(1))
    return err;
  uint8_t formatVersion = sec[pos++];
  if (formatVersion != 'A')
    return "unrecognized format-version: 0x" + utohexstr(formatVersion);
  unsigned seenPauth = 0, seenFeatures = 0;

  while (pos != size) {
    if (!canRead(4))
      return err;
    uint32_t length = read32(sec.data() + pos, be);
    pos += 4;
    // Minimal valid Extended Build Attributes subsection size is at
    // least 8: length(4) name(at least a single char + null) optionality(1) and
    // type(1)
    // Extended Build Attributes subsection has to fit inside the section.
    if (length < 8 || length > size - pos + 4)
      return "invalid Extended Build Attributes subsection size at offset: " +
             utohexstr(pos - 4);
    StringRef vendor;
    if (!getCStr(vendor) || !canRead(1))
      return err;
    uint8_t isOptional = sec[pos++];
    if (isOptional > 1)
      return "\ninvalid Optionality at offset " + utohexstr(pos - 4) + ": " +
             utohexstr(isOptional) + " (Options are 1|0)";
    if (!canRead(1))
      return err;
    uint8_t type = sec[pos++];
    if (type > 1)
      return "\ninvalid Type at offset " + utohexstr(pos - 4) + ": " +
             utohexstr(type) + " (Options are 1|0)";

    const bool pauth = vendor == "aeabi_pauthabi";
    const bool features = vendor == "aeabi_feature_and_bits";
    // Size: 4 bytes, Vendor Name: vendor.size() + 1 (null termination),
    // optionality: 1, type: 1
    const size_t end = pos + length - (4 + vendor.size() + 1 + 1 + 1);
    while (pos < end) {
      uint64_t tag, value = 0;
      if (!getULEB128(tag))
        return err;
      StringRef str;
      if (type ? !getCStr(str) : !getULEB128(value))
        return err;
      // The first value of a tag wins.
      if (tag > 2)
        continue;
      if (pauth && !(seenPauth & 1u << tag)) {
        seenPauth |= 1u << tag;
        if (tag == 1)
          out.pauthPlatform = value;
        else if (tag == 2)
          out.pauthSchema = value;
      } else if (features && !(seenFeatures & 1u << tag)) {
        seenFeatures |= 1u << tag;
        out.andFeatures |= value << tag;
      }
    }
  }
  return "";
}

static void
handleAArch64BAAndGnuProperties(Ctx &ctx, ObjFile *file,
                                const AArch64BuildAttrSubsections &baInfo) {
  // Missing subsections have zero-initialized data fields, so we must check
  // presence before comparing against GNU properties.
  bool baPauthInfoPresent = baInfo.pauthPlatform || baInfo.pauthSchema;

  if (file->aarch64PauthAbiCoreInfo) {
    // Check for data mismatch.
    if (baPauthInfoPresent &&
        (baInfo.pauthPlatform != file->aarch64PauthAbiCoreInfo->platform ||
         baInfo.pauthSchema != file->aarch64PauthAbiCoreInfo->version))
      Err(ctx) << file
               << " GNU properties and build attributes have conflicting "
                  "AArch64 PAuth data";
    if (baInfo.andFeatures && baInfo.andFeatures != file->andFeatures)
      Err(ctx) << file
               << " GNU properties and build attributes have conflicting "
                  "AArch64 PAuth data";
  } else {
    // When BuildAttributes are missing, PauthABI value defaults to (TagPlatform
    // = 0, TagSchema = 0). GNU properties do not write PAuthAbiCoreInfo if GNU
    // property is not present. To match this behaviour, we only write
    // PAuthAbiCoreInfo when there is at least one non-zero value. The
    // specification reserves TagPlatform = 0, TagSchema = 1 values to match the
    // 'Invalid' GNU property section with platform = 0, version = 0.
    if (baPauthInfoPresent) {
      if (baInfo.pauthPlatform == 0 && baInfo.pauthSchema == 1)
        file->aarch64PauthAbiCoreInfo = {0, 0};
      else
        file->aarch64PauthAbiCoreInfo = {baInfo.pauthPlatform,
                                         baInfo.pauthSchema};
    }
    file->andFeatures |= baInfo.andFeatures;
  }
}

void ObjFile::initializeSections() {
  ArrayRef<Elf_Shdr> objSections = getELFShdrs();
  uint64_t size = objSections.size();
  InputSection *discarded = ctx.discardedSec;

  sections = allocN<InputSection *>(size);
  numSections = size;
  std::fill_n(sections, size, nullptr);

  // What lld's parse() did to `sections`, in its order: a kept group gets a
  // section of its own (-r), the members of a dropped group are discarded.
  for (const GroupDigest &g : getGroups()) {
    const Elf_Shdr &sec = objSections[g.secIdx];
    if (g.kept) {
      if (!ctx.arg.resolveGroups)
        sections[g.secIdx] =
            make<InputSection>(*this, sec, g.secIdx, getSectionName(sec));
      continue;
    }
    const uint8_t *entries = data(sec);
    for (size_t j = 1, e = sec.sh_size / 4; j != e; ++j)
      sections[read32le(entries + j * 4)] = discarded;
  }
  if (LLVM_UNLIKELY(needsSerialSectionScan)) {
    for (size_t i = 0; i != size; ++i)
      if (objSections[i].sh_type == SHT_LLVM_DEPENDENT_LIBRARIES &&
          !ctx.arg.relocatable)
        sections[i] = discarded;
    // lld keeps the first .ARM.attributes even in a dropped group that it read
    // before the section.
    if (ctx.armAttributesFile == this) {
      uint32_t k = ctx.armAttributesSec;
      bool laterDrop = false;
      for (const GroupDigest &g : getGroups()) {
        const uint8_t *entries = data(objSections[g.secIdx]);
        for (size_t j = 1, e = objSections[g.secIdx].sh_size / 4; j != e; ++j)
          laterDrop |=
              !g.kept && g.secIdx > k && read32le(entries + j * 4) == k;
      }
      if (!laterDrop)
        sections[k] = nullptr;
    }
  }

  AArch64BuildAttrSubsections aarch64BAsubSections;
  bool hasAArch64BuildAttributes = false;
  // Groups whose members --gc-sections has to keep or drop as a unit.
  uint32_t *selectedGroups = nullptr;
  uint32_t numSelectedGroups = 0;
  const GroupDigest *nextGroup = groups, *groupsEnd = groups + numGroups;
  for (size_t i = 0; i != size; ++i) {
    if (this->sections[i] == discarded)
      continue;
    const Elf_Shdr &sec = objSections[i];
    const uint32_t type = sec.sh_type;

    // SHF_EXCLUDE'ed sections are discarded by the linker.
    if ((sec.sh_flags & SHF_EXCLUDE) && !ctx.arg.relocatable) {
      if (type == SHT_LLVM_CALL_GRAPH_PROFILE)
        cgProfileSectionIndex = i;
      if (type == SHT_LLVM_ADDRSIG) {
        // We ignore the address-significance table if we know that the object
        // file was created by objcopy or ld -r.
        if (sec.sh_link != 0)
          this->addrsigSec = &sec;
        else if (ctx.arg.icf == ICFLevel::Safe)
          Warn(ctx) << this
                    << ": --icf=safe conservatively ignores "
                       "SHT_LLVM_ADDRSIG [index "
                    << i
                    << "] with sh_link=0 "
                       "(likely created using objcopy or ld -r)";
      }
      this->sections[i] = discarded;
      continue;
    }

    // Extract Build Attributes section contents into aarch64BAsubSections.
    // Input objects may contain both build Build Attributes and GNU
    // properties. We delay processing Build Attributes until we have finished
    // reading all sections so that we can check that these are consistent.
    if (LLVM_UNLIKELY(type == SHT_AARCH64_ATTRIBUTES) &&
        ctx.arg.emachine == EM_AARCH64) {
      ArrayRef<uint8_t> contents(base() + sec.sh_offset, sec.sh_size);
      AArch64BuildAttrSubsections parsed;
      std::string e =
          parseAArch64BuildAttributes(contents, isBigEndian(ekind), parsed);
      if (!e.empty()) {
        InputSection isec(*this, sec, i, getSectionName(sec));
        Warn(ctx) << &isec << ": " << e;
      } else {
        aarch64BAsubSections = parsed;
        hasAArch64BuildAttributes = true;
      }
      this->sections[i] = discarded;
      continue;
    }

    switch (type) {
    case SHT_GROUP: {
      if (!ctx.arg.relocatable)
        sections[i] = discarded;
      // Use the verdict parse() recorded for this group. Only --gc-sections
      // reads the group links.
      while (nextGroup != groupsEnd && nextGroup->secIdx < i)
        ++nextGroup;
      if (ctx.arg.gcSections && nextGroup != groupsEnd &&
          nextGroup->secIdx == i && nextGroup->kept) {
        if (!selectedGroups)
          selectedGroups = allocN<uint32_t>(numGroups);
        selectedGroups[numSelectedGroups++] = i;
      }
      break;
    }
    case SHT_SYMTAB_SHNDX: {
      // ELFFile::getSHNDXTable().
      ArrayRef<uint32_t> v = getSectionContentsAsArray<uint32_t>(sec);
      if (sec.sh_link >= size)
        Fatal(ctx) << this
                   << ": invalid section index: " << uint32_t(sec.sh_link);
      const Elf_Shdr &symTable = objSections[sec.sh_link];
      if (symTable.sh_type != SHT_SYMTAB && symTable.sh_type != SHT_DYNSYM)
        Fatal(ctx) << this << ": SHT_SYMTAB_SHNDX section is linked with "
                   << getELFSectionTypeName(emachine, symTable.sh_type)
                   << " section (expected SHT_SYMTAB/SHT_DYNSYM)";
      uint64_t syms = symTable.sh_size / sizeof(Elf_Sym);
      if (v.size() != syms)
        Fatal(ctx) << this << ": SHT_SYMTAB_SHNDX has " << v.size()
                   << " entries, but the symbol table associated has " << syms;
      shndxTable = v;
      break;
    }
    case SHT_SYMTAB:
    case SHT_STRTAB:
    case SHT_REL:
    case SHT_RELA:
    case SHT_CREL:
    case SHT_NULL:
      break;
    case SHT_PROGBITS:
    case SHT_NOTE:
    case SHT_NOBITS:
    case SHT_INIT_ARRAY:
    case SHT_FINI_ARRAY:
    case SHT_PREINIT_ARRAY:
      this->sections[i] = createInputSection(i, sec, getSectionName(sec));
      break;
    case SHT_LLVM_LTO:
      // Discard .llvm.lto in a relocatable link that does not use the bitcode.
      if (ctx.arg.relocatable && !ctx.arg.fatLTOObjects) {
        sections[i] = discarded;
        break;
      }
      [[fallthrough]];
    default:
      // Only the link's first .ARM.attributes section is kept.
      if (LLVM_UNLIKELY(type == SHT_ARM_ATTRIBUTES) &&
          ctx.arg.emachine == EM_ARM) {
        sections[i] = ctx.armAttributesFile == this && ctx.armAttributesSec == i
                          ? createInputSection(i, sec, getSectionName(sec))
                          : discarded;
        break;
      }
      this->sections[i] = createInputSection(i, sec, getSectionName(sec));
      if (ctx.arg.rejectMismatch &&
          !isKnownSpecificSectionType(type, sec.sh_flags))
        Err(ctx) << this->sections[i] << ": unknown section type 0x"
                 << utohexstr(type, true);
      // Producing a static binary with MTE globals is not currently
      // supported: the sections are unused metadata.
      if (type == SHT_AARCH64_MEMTAG_GLOBALS_STATIC &&
          ctx.arg.emachine == EM_AARCH64 && !canHaveMemtagGlobals(ctx))
        sections[i] = discarded;
      break;
    }
  }

  // We have a second loop.
  for (size_t i = 0; i != size; ++i) {
    if (this->sections[i] == discarded)
      continue;
    const Elf_Shdr &sec = objSections[i];

    if (isStaticRelSecType(sec.sh_type)) {
      // Find a relocation target section and associate this section with that.
      const uint32_t info = sec.sh_info;
      InputSection *s = getRelocTarget(i, info);
      if (!s)
        continue;

      // A mergeable section with relocations is handled as a non-mergeable
      // one. Same header, so same fields: only the kind changes.
      if (s->kind == InputSection::Merge)
        s->kind = InputSection::Regular;

      hasRelSections |= sec.sh_type == SHT_REL;
      hasCrelSections |= sec.sh_type == SHT_CREL;
      if (s->relSecIdx != 0)
        ErrAlways(ctx) << s
                       << ": multiple relocation sections to one section are "
                          "not supported";
      s->relSecIdx = i;

      // Relocation sections are usually removed from the output, so return
      // `nullptr` for the normal case.
      if (ctx.arg.copyRelocs) {
        sections[i] = make<InputSection>(*this, sec, i, getSectionName(sec));
        // If the relocated section is discarded, the relocation section
        // should be discarded as well.
        addDependentSection(info, sections[i]);
      }
      // Before the parallel passes read it; after the InputSection above
      // checked the file's values.
      if (LLVM_UNLIKELY(transcoded != nullptr))
        inFile(sec);
      continue;
    }

    // A SHF_LINK_ORDER section with sh_link=0 is handled as if it did not have
    // the flag.
    if (!sec.sh_link || !(sec.sh_flags & SHF_LINK_ORDER))
      continue;

    InputSection *linkSec = nullptr;
    if (sec.sh_link < size)
      linkSec = this->sections[sec.sh_link];
    if (!linkSec) {
      ErrAlways(ctx) << this
                     << ": invalid sh_link index: " << uint32_t(sec.sh_link);
      continue;
    }

    // A SHF_LINK_ORDER section is discarded if its linked-to section is
    // discarded.
    InputSection *isec = this->sections[i];
    if (linkSec != discarded)
      addDependentSection(sec.sh_link, isec);
    if (!linkSec->isDirect())
      ErrAlways(ctx)
          << "a section " << isec->name()
          << " with SHF_LINK_ORDER should not refer a non-regular section: "
          << linkSec;
  }

  // Handle AArch64 Build Attributes and GNU properties:
  // - Err on mismatched values.
  // - Store missing values as GNU properties.
  if (hasAArch64BuildAttributes)
    handleAArch64BAAndGnuProperties(ctx, this, aarch64BAsubSections);

  for (uint32_t k = 0; k != numSelectedGroups; ++k)
    handleSectionGroup(objSections[selectedGroups[k]]);
}

InputSection *ObjFile::getRelocTarget(uint32_t idx, uint32_t info) {
  if (info < numSections) {
    InputSection *target = this->sections[info];

    // Strictly speaking, a relocation section must be included in the group of
    // the section it relocates.
    if (target == ctx.discardedSec)
      return nullptr;

    if (target != nullptr)
      return target;
  }

  Err(ctx) << this << ": relocation section (index " << idx
           << ") has invalid sh_info (" << info << ')';
  return nullptr;
}

// The note header at p, in the byte order of the file.
static Elf_Nhdr readNhdr(const ELFFileBase &f, const uint8_t *p) {
  const bool be = isBigEndian(f.ekind);
  return {read32(p, be), read32(p + 4, be), read32(p + 8, be)};
}

static void parseGnuPropertyNote(Ctx &ctx, ELFFileBase &f,
                                 uint32_t featureAndType,
                                 ArrayRef<uint8_t> &desc, const uint8_t *base,
                                 ArrayRef<uint8_t> *data = nullptr) {
  auto err = [&](const uint8_t *place) -> ELFSyncStream {
    auto diag = Err(ctx);
    diag << &f << ":(" << ".note.gnu.property+0x"
         << utohexstr(place - base, true) << "): ";
    return diag;
  };
  // Properties are padded to the file's word size.
  const uint64_t align =
      f.ekind == ELF32LEKind || f.ekind == ELF32BEKind ? 4 : 8;
  const bool be = isBigEndian(f.ekind);

  while (!desc.empty()) {
    const uint8_t *place = desc.data();
    if (desc.size() < 8)
      return void(err(place) << "program property is too short");
    uint32_t type = read32(desc.data(), be);
    uint32_t size = read32(desc.data() + 4, be);
    desc = desc.slice(8);
    if (desc.size() < alignTo(size, align))
      return void(err(place) << "program property is too short");

    if (type == featureAndType) {
      // We found a FEATURE_1_AND field.
      if (size < 4)
        return void(err(place) << "FEATURE_1_AND entry is too short");
      f.andFeatures |= read32(desc.data(), be);
    } else if (ctx.arg.emachine == EM_AARCH64 &&
               type == GNU_PROPERTY_AARCH64_FEATURE_PAUTH) {
      ArrayRef<uint8_t> contents = data ? *data : desc;
      if (f.aarch64PauthAbiCoreInfo) {
        return void(
            err(contents.data())
            << "multiple GNU_PROPERTY_AARCH64_FEATURE_PAUTH entries are "
               "not supported");
      } else if (size != 16) {
        return void(err(contents.data())
                    << "GNU_PROPERTY_AARCH64_FEATURE_PAUTH entry "
                       "is invalid: expected 16 bytes, but got "
                    << size);
      }
      f.aarch64PauthAbiCoreInfo = {read64(&desc[0], be), read64(&desc[8], be)};
    }

    // Padding is present in the note descriptor, if necessary.
    desc = desc.slice(alignTo(size, align));
  }
}

static void readGnuProperty(Ctx &ctx, const InputSection &sec, ObjFile &f) {
  uint32_t featureAndType;
  switch (ctx.arg.emachine) {
  case EM_386:
  case EM_X86_64:
    featureAndType = GNU_PROPERTY_X86_FEATURE_1_AND;
    break;
  case EM_AARCH64:
    featureAndType = GNU_PROPERTY_AARCH64_FEATURE_1_AND;
    break;
  case EM_RISCV:
    featureAndType = GNU_PROPERTY_RISCV_FEATURE_1_AND;
    break;
  default:
    return;
  }

  ArrayRef<uint8_t> data = sec.content();
  const size_t align = sec.addralign();
  auto err = [&](const uint8_t *place) -> ELFSyncStream {
    auto diag = Err(ctx);
    diag << sec.file << ":(" << sec.name() << "+0x"
         << utohexstr(place - sec.content().data(), true) << "): ";
    return diag;
  };
  while (!data.empty()) {
    // Read one NOTE record.
    if (data.size() < sizeof(Elf_Nhdr))
      return void(err(data.data()) << "data is too short");
    const Elf_Nhdr nhdr = readNhdr(f, data.data());
    if (data.size() < nhdr.getSize(align))
      return void(err(data.data()) << "data is too short");

    StringRef noteName(reinterpret_cast<const char *>(data.data()) +
                           sizeof(nhdr),
                       nhdr.n_namesz);
    if (!noteName.empty() && noteName.back() == '\0')
      noteName = noteName.drop_back();
    if (nhdr.n_type != NT_GNU_PROPERTY_TYPE_0 || noteName != "GNU") {
      data = data.slice(nhdr.getSize(align));
      continue;
    }

    // Read a body of a NOTE record, which consists of type-length-value fields.
    ArrayRef<uint8_t> desc(
        data.data() + alignToPowerOf2(sizeof(nhdr) + nhdr.n_namesz, align),
        nhdr.n_descsz);
    const uint8_t *base = sec.content().data();
    parseGnuPropertyNote(ctx, f, featureAndType, desc, base, &data);

    // Go to next NOTE record to look for more FEATURE_1_AND descriptions.
    data = data.slice(nhdr.getSize(align));
  }
}

// The function may be called concurrently for different input files.
InputSection *ObjFile::createInputSection(uint32_t idx, const Elf_Shdr &sec,
                                          const char *name) {
  if (name[0] == '.' && name[1] == 'n') {
    StringRef n(name);
    if (n == ".note.GNU-stack") {
      if ((sec.sh_flags & SHF_EXECINSTR) && !ctx.arg.relocatable &&
          ctx.arg.zGnustack != GnuStackKind::Exec) {
        Err(ctx) << this
                 << ": requires an executable stack, but -z execstack is not "
                    "specified";
      }
      return ctx.discardedSec;
    }

    if (n == ".note.gnu.property") {
      readGnuProperty(ctx, InputSection(*this, sec, idx, name), *this);
      return ctx.discardedSec;
    }

    // Split stacks is a feature to support a discontiguous stack, commonly used
    // in the programming language Go.
    if (n == ".note.GNU-split-stack") {
      if (ctx.arg.relocatable) {
        ErrAlways(ctx) << "cannot mix split-stack and non-split-stack in a "
                          "relocatable link";
        return ctx.discardedSec;
      }
      this->splitStack = true;
      ctx.hasSplitStack.store(true, std::memory_order_relaxed);
      return ctx.discardedSec;
    }

    if (n == ".note.GNU-no-split-stack") {
      this->someNoSplitStack = true;
      return ctx.discardedSec;
    }

    // Strip existing .note.gnu.build-id sections so that the output won't have
    // more than one build-id.
    if (n == ".note.gnu.build-id")
      return ctx.discardedSec;
  }

  // The linker merges EH (exception handling) frames and creates a
  // .eh_frame_hdr section for runtime.
  if (name[0] == '.' && name[1] == 'e' && !ctx.arg.relocatable &&
      strcmp(name, ".eh_frame") == 0)
    return make<EhInputSection>(*this, sec, idx, name);

  if ((sec.sh_flags & SHF_MERGE) && shouldMerge(sec, name))
    return make<MergeInputSection>(*this, sec, idx, name);
  return make<InputSection>(*this, sec, idx, name);
}

// Inserts the global with symbol index i by name: one that has a '@'.
Symbol *ObjFile::insertGlobal(size_t i) {
  uint32_t off = elfSyms[i].st_name;
  if (off >= stringTable.size())
    Fatal(ctx) << this << ": st_name (0x" << utohexstr(off, true)
               << ") is past the end of the string table of size 0x"
               << utohexstr(stringTable.size(), true);
  return ctx.symtab->insert(StringRef(stringTable.data() + off));
}

// Replays lld's resolution of this file's global symbols over the symbols
// internSymbols() left in `globals`: no name is hashed or compared here.
void ObjFile::initializeSymbols() {
  ArrayRef<Elf_Sym> eSyms = getELFSyms();
  SymbolTable &symtab = *ctx.symtab;
  const size_t numGlobals = numSymbols ? numSymbols - firstGlobal : 0;
  Symbol **globals = this->globals;

  // The symbols are spread over the table: fetch them ahead of their use.
  constexpr size_t ahead = 16;
  for (size_t i = 0; i != numGlobals; ++i) {
    if (i + ahead < numGlobals)
      __builtin_prefetch(globals[i + ahead], 1);
    Symbol *sym = globals[i];
    if (LLVM_LIKELY(sym != nullptr))
      symtab.insert(sym);
    else
      globals[i] = insertGlobal(firstGlobal + i);
  }

  // Perform symbol resolution on non-local symbols: the defined ones first.
  for (size_t i = firstGlobal, e = numSymbols; i != e; ++i) {
    const Elf_Sym &eSym = eSyms[i];
    if (eSym.st_shndx == SHN_UNDEF)
      continue;
    uint8_t binding = eSym.getBinding();
    uint8_t stOther = eSym.st_other;
    uint8_t type = eSym.getType();
    uint64_t value = eSym.st_value;
    uint64_t size = eSym.st_size;

    Symbol *sym = globals[i - firstGlobal];
    sym->isUsedInRegularObj = true;
    if (LLVM_UNLIKELY(eSym.st_shndx == SHN_COMMON)) {
      if (value == 0 || value >= UINT32_MAX)
        Err(ctx) << this << ": common symbol '" << sym->getName()
                 << "' has invalid alignment: " << value;
      hasCommonSyms = true;
      sym->resolve(ctx,
                   CommonSymbol{this, binding, stOther, type, value, size});
      continue;
    }

    // Handle global defined symbols. Symbol::section will be set in postParse.
    sym->resolve(ctx,
                 Defined{this, binding, stOther, type, value, size, nullptr});
  }

  // Undefined symbols (excluding those defined relative to non-prevailing
  // sections) can trigger recursive extract.
  for (size_t i = firstGlobal, e = numSymbols; i != e; ++i) {
    const Elf_Sym &eSym = eSyms[i];
    if (eSym.st_shndx != SHN_UNDEF)
      continue;
    Symbol *sym = globals[i - firstGlobal];
    sym->resolve(
        ctx, Undefined{this, eSym.getBinding(), eSym.st_other, eSym.getType()});
    sym->isUsedInRegularObj = true;
    sym->referenced = true;
  }
}

uint32_t ObjFile::getExtendedSymbolTableIndex(const Elf_Sym &sym,
                                              unsigned symIndex) {
  if (symIndex >= shndxTable.size())
    Fatal(ctx) << "extended symbol index (" << symIndex
               << ") is past the end of the SHT_SYMTAB_SHNDX section of size "
               << shndxTable.size();
  return read32le(&shndxTable.data()[symIndex]);
}

// Local symbols get no objects (see SymbolRef): only lld's checks are left.
void ObjFile::initSectionsAndLocalSyms() {
  if (!justSymbols)
    initializeSections();

  ArrayRef<Elf_Sym> eSyms = getELFSyms();
  for (size_t i = 0, end = firstGlobal; i != end; ++i) {
    const Elf_Sym &eSym = eSyms[i];
    uint32_t secIdx = eSym.st_shndx;
    if (LLVM_UNLIKELY(secIdx == SHN_XINDEX))
      secIdx = getExtendedSymbolTableIndex(eSym, i);
    else if (secIdx >= SHN_LORESERVE)
      secIdx = 0;
    if (LLVM_UNLIKELY(secIdx >= numSections)) {
      Err(ctx) << this << ": invalid section index: " << secIdx;
      // lld's absolute symbol, so that --noinhibit-exec indexes no section.
      getWritableELFSyms()[i].st_shndx = SHN_ABS;
    }
    if (LLVM_UNLIKELY(eSym.getBinding() != STB_LOCAL))
      ErrAlways(ctx) << this << ": non-local symbol (" << i
                     << ") found at index < .symtab's sh_info (" << end << ")";

    if (LLVM_UNLIKELY(stringTable.size() <= eSym.st_name))
      Err(ctx) << this << ": invalid symbol name offset";
    if (eSym.getType() == STT_FILE)
      sourceFile = getLocalName(eSym);
  }
}

// Called after all ObjFile::parse is called for all ObjFiles. This checks
// duplicate symbols and may do symbol property merge in the future.
void ObjFile::postParse() {
  InputSection *discarded = ctx.discardedSec;
  ArrayRef<Elf_Sym> eSyms = getELFSyms();
  for (size_t i = firstGlobal, end = eSyms.size(); i != end; ++i) {
    const Elf_Sym &eSym = eSyms[i];
    Symbol &sym = *globals[i - firstGlobal];
    uint32_t secIdx = eSym.st_shndx;
    uint8_t binding = eSym.getBinding();
    if (LLVM_UNLIKELY(binding != STB_GLOBAL && binding != STB_WEAK &&
                      binding != STB_GNU_UNIQUE))
      Err(ctx) << this << ": symbol (" << i
               << ") has invalid binding: " << (int)binding;

    // Exempt STT_NOTYPE, which may come from hand-written assembly or bitcode
    // module asm (STT_NOTYPE before LTO).
    if (LLVM_UNLIKELY(sym.isTls() != (eSym.getType() == STT_TLS)) &&
        eSym.getType() != STT_NOTYPE &&
        !(sym.type == STT_NOTYPE && sym.file && isa<BitcodeFile>(sym.file)))
      Err(ctx) << "TLS attribute mismatch: " << &sym << "\n>>> in " << sym.file
               << "\n>>> in " << this;

    // Handle non-COMMON defined symbol below. !sym.file allows a symbol
    // assignment to redefine a symbol without an error.
    if (!sym.isDefined() || secIdx == SHN_UNDEF)
      continue;
    if (LLVM_UNLIKELY(secIdx >= SHN_LORESERVE)) {
      if (secIdx == SHN_COMMON)
        continue;
      if (secIdx == SHN_XINDEX)
        secIdx = getExtendedSymbolTableIndex(eSym, i);
      else
        secIdx = 0;
    }

    if (LLVM_UNLIKELY(secIdx >= numSections)) {
      Err(ctx) << this << ": invalid section index: " << secIdx;
      continue;
    }
    InputSection *sec = sections[secIdx];
    if (sec == discarded) {
      if (sym.traced) {
        printTraceSymbol(
            Undefined{this, sym.binding, sym.stOther, sym.type, secIdx},
            sym.getName());
      }
      if (sym.file == this)
        nonPrevailingSyms.push_back({&sym, secIdx});
      continue;
    }

    if (sym.file == this) {
      sym.section = sec;
      continue;
    }

    if (sym.binding == STB_WEAK || binding == STB_WEAK)
      continue;
    duplicates.push_back({&sym, this, sec, eSym.st_value});
  }
}

//===--- SharedFile ---===//

SharedFile::SharedFile(Ctx &ctx, MemoryBufferRef m, StringRef defaultSoName)
    : ELFFileBase(ctx, SharedKind, m),
      soName(defaultSoName), isNeeded(!ctx.arg.asNeeded) {}

// lld's parseVerdefs, except that a record outside the section ends the chain
// and a version whose name is not in the string table is absent (name ~0u).
template <class E>
static ArrayRef<SharedFile::VerdefDigest> parseVerdefs(ELFFileBase &f,
                                                       const Elf_Shdr *sec) {
  if (!sec || !f.inFile(*sec))
    return {};
  const uint8_t *begin = f.data(*sec), *end = begin + sec->sh_size;
  SharedFile::VerdefDigest *verdefs = nullptr;
  uint32_t size = 0;
  // Two walks: size the table, then fill it.
  for (int fill = 0; fill != 2; ++fill) {
    const uint8_t *p = begin;
    for (unsigned i = 0;
         i != sec->sh_info && p + sizeof(typename E::Verdef) <= end; ++i) {
      auto *vd = reinterpret_cast<const typename E::Verdef *>(p);
      if (!fill) {
        size = std::max<uint32_t>(size, vd->vd_ndx + 1);
      } else if (p + vd->vd_aux + sizeof(typename E::Verdaux) <= end) {
        auto *aux =
            reinterpret_cast<const typename E::Verdaux *>(p + vd->vd_aux);
        if (aux->vda_name < f.getStringTable().size())
          verdefs[vd->vd_ndx] = {vd->vd_hash, aux->vda_name};
      }
      p += vd->vd_next;
    }
    if (!fill) {
      verdefs = allocN<SharedFile::VerdefDigest>(size);
      memset(verdefs, 0xff, size * sizeof(*verdefs));
    }
  }
  return {verdefs, size};
}

// Parse SHT_GNU_verneed to properly set the name of a versioned undefined
// symbol. Quiet, it returns false where lld reports an error.
bool SharedFile::parseVerneed(const Elf_Shdr *sec, bool quiet) {
  return isBigEndian(ekind) ? parseVerneedT<ELF64BE>(sec, quiet)
                            : parseVerneedT<ELF64LE>(sec, quiet);
}

template <class E>
bool SharedFile::parseVerneedT(const Elf_Shdr *sec, bool quiet) {
  if (!sec)
    return true;
  if (!quiet)
    getSectionContents(*sec); // lld's Fatal for a section outside the file
  else if (!inFile(*sec))
    return false;
  const uint8_t *begin = data(*sec), *end = begin + sec->sh_size;
  uint32_t *table = nullptr, size = 0;
  // Two walks: size the table, then fill it and report what is wrong.
  for (int fill = 0; fill != 2; ++fill) {
    auto bad = [&](const char *msg) {
      if (fill && !quiet)
        Err(ctx) << this << msg;
      return quiet;
    };
    const uint8_t *p = begin;
    for (unsigned i = 0; i != sec->sh_info; ++i) {
      if (p + sizeof(typename E::Verneed) > end) {
        if (bad(" has an invalid Verneed"))
          return false;
        break;
      }
      auto *vn = reinterpret_cast<const typename E::Verneed *>(p);
      const uint8_t *q = p + vn->vn_aux;
      for (unsigned j = 0; j != vn->vn_cnt; ++j) {
        if (q + sizeof(typename E::Vernaux) > end) {
          if (bad(" has an invalid Vernaux"))
            return false;
          break;
        }
        auto *aux = reinterpret_cast<const typename E::Vernaux *>(q);
        if (aux->vna_name >= stringTable.size()) {
          if (bad(" has a Vernaux with an invalid vna_name"))
            return false;
          break;
        }
        uint32_t version = aux->vna_other & VERSYM_VERSION;
        if (fill)
          table[version] = aux->vna_name;
        else
          size = std::max(size, version + 1);
        q += aux->vna_next;
      }
      p += vn->vn_next;
    }
    if (!fill) {
      table = allocN<uint32_t>(size);
      std::fill_n(table, size, 0);
    }
  }
  verneeds = {table, size};
  return true;
}

// Parse PT_GNU_PROPERTY segments in DSO. The process is similar to
// readGnuProperty, but we don't have the InputSection information.
void SharedFile::parseGnuAndFeatures() {
  if (ctx.arg.emachine != EM_AARCH64)
    return;
  const Elf_Ehdr &eh = getHeader();
  // ELFFile::program_headers().
  if (eh.e_phnum && eh.e_phentsize != (uintMax() == UINT32_MAX
                                           ? sizeof(ELF32LE::Phdr)
                                           : sizeof(Elf_Phdr)))
    Fatal(ctx) << this << ": invalid e_phentsize: " << unsigned(eh.e_phentsize);
  uint64_t headersSize = uint64_t(eh.e_phnum) * eh.e_phentsize;
  uint64_t phOff = eh.e_phoff;
  if (phOff + headersSize < phOff || phOff + headersSize > mb.getBufferSize())
    Fatal(ctx) << this << ": program headers are longer than binary of size "
               << mb.getBufferSize() << ": e_phoff = 0x"
               << utohexstr(phOff, true)
               << ", e_phnum = " << unsigned(eh.e_phnum)
               << ", e_phentsize = " << unsigned(eh.e_phentsize);
  const Elf_Phdr *phdrs = getPhdrs();
  for (unsigned i = 0; i != eh.e_phnum; ++i) {
    const Elf_Phdr &phdr = phdrs[i];
    if (phdr.p_type != PT_GNU_PROPERTY)
      continue;
    const uint8_t *note = base() + phdr.p_offset;
    const Elf_Nhdr nhdr = readNhdr(*this, note);
    StringRef noteName(reinterpret_cast<const char *>(note) + sizeof(nhdr),
                       nhdr.n_namesz);
    if (!noteName.empty() && noteName.back() == '\0')
      noteName = noteName.drop_back();
    if (nhdr.n_type != NT_GNU_PROPERTY_TYPE_0 || noteName != "GNU")
      continue;

    ArrayRef<uint8_t> desc(
        note + alignToPowerOf2(sizeof(nhdr) + nhdr.n_namesz, phdr.p_align),
        nhdr.n_descsz);
    parseGnuPropertyNote(ctx, *this, GNU_PROPERTY_AARCH64_FEATURE_1_AND, desc,
                         base());
  }
}

// We do not usually care about alignments of data in shared object files
// because the loader takes care of it.
static uint32_t getAlignment(ArrayRef<Elf_Shdr> sections, const Elf_Sym &sym) {
  uint64_t ret = UINT64_MAX;
  if (sym.st_value)
    ret = 1ULL << countr_zero((uint64_t)sym.st_value);
  if (0 < sym.st_shndx && sym.st_shndx < sections.size())
    ret = std::min<uint64_t>(ret, sections[sym.st_shndx].sh_addralign);
  return (ret > UINT32_MAX) ? 0 : ret;
}

// Decides what parse() does with each global of .dynsym and interns the names
// it inserts. A .gnu.version shorter than .dynsym reads as VER_NDX_GLOBAL.
void SharedFile::classifySymbols() {
  ArrayRef<Elf_Versym> versym;
  if (versymSec)
    versym = {reinterpret_cast<const Elf_Versym *>(data(*versymSec)),
              size_t(versymSec->sh_size / sizeof(Elf_Versym))};
  SymbolTable &symtab = *ctx.symtab;
  const size_t strtabSize = stringTable.size();
  ArrayRef<Elf_Sym> syms = getGlobalELFSyms();
  dynSyms = allocN<DynSym>(syms.size());
  for (size_t i = 0, e = syms.size(); i != e; ++i) {
    const Elf_Sym &sym = syms[i];
    DynSym &d = dynSyms[i];
    const size_t k = firstGlobal + i;
    const uint16_t ver = k < versym.size() ? versym[k].vs_index : VER_NDX_GLOBAL;
    const uint16_t idx = ver & ~VERSYM_HIDDEN;
    d = {nullptr, nullptr, 0, ver, Add};
    if (sym.st_name >= strtabSize) {
      d.kind = BadName;
      continue;
    }
    if (sym.getBinding() == STB_LOCAL) {
      d.kind = BadLocal;
      continue;
    }
    // Index 0 (VER_NDX_LOCAL) is used for unversioned undefined symbols.
    const bool versioned = ver != VER_NDX_LOCAL && ver != VER_NDX_GLOBAL;
    if (sym.isUndefined()) {
      if (versioned && idx >= verneeds.size()) {
        d.kind = BadNeedIndex;
        continue;
      }
    } else if (ver == VER_NDX_LOCAL ||
               (versioned &&
                (idx >= verdefs.size() || verdefs[idx].name == ~0u))) {
      d.kind = BadDefIndex;
      continue;
    }
    if (versioned)
      d.verName = sym.isUndefined() ? verneeds[idx] : verdefs[idx].name;

    const char *name = stringTable.data() + sym.st_name;
    size_t len = strlen(name);
    if (memchr(name, '@', len))
      continue;
    if (sym.isUndefined() ? !versioned : ver == idx)
      d.plain = symtab.intern(StringRef(name, len), xxh3_64bits(name, len));
    if (!versioned)
      continue;
    const char *verName = stringTable.data() + d.verName;
    size_t verLen = strlen(verName);
    if (memchr(verName, '@', verLen))
      continue;
    // "name@verName". If another thread interned the same name first, this
    // copy stays unused.
    char *buf = static_cast<char *>(arena().alloc(len + verLen + 2, 1));
    memcpy(buf, name, len);
    buf[len] = '@';
    memcpy(buf + len + 1, verName, verLen + 1);
    d.versioned = symtab.intern(StringRef(buf, len + verLen + 1),
                                xxh3_64bits(buf, len + verLen + 1));
  }
}

// Load phase: reads the version sections and classifies the symbols, unless
// parse() has to report what is wrong with them. Runs on a worker: no malloc.
void SharedFile::internSymbols() {
  const Elf_Shdr *verdefSec = nullptr;
  for (const Elf_Shdr &sec : getELFShdrs()) {
    if (sec.sh_type == SHT_GNU_versym)
      versymSec = &sec;
    else if (sec.sh_type == SHT_GNU_verdef)
      verdefSec = &sec;
    else if (sec.sh_type == SHT_GNU_verneed)
      verneedSec = &sec;
  }
  verdefs = isBigEndian(ekind) ? parseVerdefs<ELF64BE>(*this, verdefSec)
                               : parseVerdefs<ELF64LE>(*this, verdefSec);
  if (numSymbols == 0 || !parseVerneed(verneedSec, /*quiet=*/true))
    return;
  if (versymSec && !(inFile(*versymSec) &&
                     versymSec->sh_entsize == sizeof(Elf_Versym) &&
                     versymSec->sh_size % sizeof(Elf_Versym) == 0))
    return;
  classifySymbols();
}

// Fully parse the shared object file.
void SharedFile::parse() {
  ArrayRef<Elf_Dyn> dynamicTags;
  ArrayRef<Elf_Shdr> sections = getELFShdrs();

  for (const Elf_Shdr &sec : sections)
    if (sec.sh_type == SHT_DYNAMIC)
      dynamicTags = getSectionContentsAsArray<Elf_Dyn>(sec);

  if (versymSec && numSymbols == 0) {
    ErrAlways(ctx) << "SHT_GNU_versym should be associated with symbol table";
    return;
  }

  // Search for a DT_SONAME tag to initialize this->soName.
  for (const Elf_Dyn &dyn : dynamicTags) {
    if (dyn.d_tag == DT_NEEDED) {
      uint64_t val = dyn.getVal();
      if (val >= this->stringTable.size()) {
        Err(ctx) << this << ": invalid DT_NEEDED entry";
        return;
      }
      dtNeeded.push_back(this->stringTable.data() + val);
    } else if (dyn.d_tag == DT_SONAME) {
      uint64_t val = dyn.getVal();
      if (val >= this->stringTable.size()) {
        Err(ctx) << this << ": invalid DT_SONAME entry";
        return;
      }
      soName = this->stringTable.data() + val;
    }
  }

  // DSOs are uniquified not by filename but by soname.
  auto [it, wasInserted] = ctx.symtab->soNames.try_emplace(soName, this);

  if (isNeeded)
    it->second->isNeeded.store(true, std::memory_order_relaxed);
  if (!wasInserted)
    return;

  ctx.sharedFiles.push_back(this);

  // What internSymbols() left undone, in lld's order of diagnostics.
  if (!dynSyms)
    parseVerneed(verneedSec, /*quiet=*/false);
  parseGnuAndFeatures();
  if (!dynSyms) {
    if (versymSec)
      getSectionContentsAsArray<Elf_Versym>(*versymSec); // lld's Fatal
    classifySymbols();
  }

  // Add symbols to the symbol table.
  ArrayRef<Elf_Sym> syms = getGlobalELFSyms();
  for (size_t i = 0, e = syms.size(); i != e; ++i) {
    const Elf_Sym &sym = syms[i];
    const DynSym &d = dynSyms[i];
    const uint16_t ver = d.ver, idx = ver & ~VERSYM_HIDDEN;
    if (LLVM_UNLIKELY(d.kind != Add)) {
      if (d.kind == BadName)
        Fatal(ctx) << this << ": st_name (0x" << utohexstr(sym.st_name, true)
                   << ") is past the end of the string table of size 0x"
                   << utohexstr(stringTable.size(), true);
      StringRef name = stringTable.data() + sym.st_name;
      if (d.kind == BadLocal)
        Err(ctx) << this << ": invalid local symbol '" << name
                 << "' in global part of symbol table";
      else
        ErrAlways(ctx) << "corrupt input file: version "
                       << (d.kind == BadNeedIndex ? "need" : "definition")
                       << " index " << idx << " for symbol " << name
                       << " is out of bounds\n>>> defined in " << this;
      continue;
    }

    // The symbol of the name, or of "name@version".
    auto insert = [&](bool versioned) {
      Symbol *s = versioned ? d.versioned : d.plain;
      if (!s) {
        std::string name = stringTable.data() + sym.st_name;
        if (versioned)
          (name += '@') += stringTable.data() + d.verName;
        s = ctx.symtab->insert(name);
      }
      ctx.symtab->insert(s);
      if (versioned)
        s->hasVersionSuffix = true;
      return s;
    };
    const bool versioned = ver != VER_NDX_LOCAL && ver != VER_NDX_GLOBAL;
    if (sym.isUndefined()) {
      Symbol *s = insert(versioned);
      s->resolve(
          ctx, Undefined{this, sym.getBinding(), sym.st_other, sym.getType()});
      s->isExported = true;
      if (sym.getBinding() != STB_WEAK &&
          ctx.arg.unresolvedSymbolsInShlib != UnresolvedPolicy::Ignore)
        requiredSymbols.push_back(s);
      continue;
    }

    // The plain name unless the version is hidden, and with a version also
    // "name@version" for undefined symbols with explicit versions.
    const SharedSymbol newSym{*this,         sym.getBinding(), sym.st_other,
                              sym.getType(), sym.st_value,     sym.st_size,
                              getAlignment(sections, sym)};
    auto addShared = [&](bool versioned) {
      Symbol *s = insert(versioned);
      s->resolve(ctx, newSym);
      s->dsoDefined = true;
      if (s->file == this)
        s->versionId = idx;
    };
    if (ver == idx)
      addShared(false);
    if (versioned)
      addShared(true);
  }
}

//===--- BinaryFile and file creation ---===//

void BinaryFile::parse() {
  ArrayRef<uint8_t> data = arrayRefFromStringRef(mb.getBuffer());
  auto *section = make<InputSection>(this, ".data", SHT_PROGBITS,
                                     SHF_ALLOC | SHF_WRITE, /*addralign=*/8,
                                     /*entsize=*/0, data.size());
  sections = allocN<InputSection *>(1);
  sections[0] = section;
  numSections = 1;

  std::string s = "_binary_" + mb.getBufferIdentifier().str();
  for (char &c : s)
    if (!isAlnum(c))
      c = '_';

  StringSaver &ss = ctx.saver;
  ctx.symtab->addAndCheckDuplicate(
      ss.save(s + "_start"),
      Defined{this, STB_GLOBAL, STV_DEFAULT, STT_OBJECT, 0, 0, section});
  ctx.symtab->addAndCheckDuplicate(
      ss.save(s + "_end"), Defined{this, STB_GLOBAL, STV_DEFAULT, STT_OBJECT,
                                   data.size(), 0, section});
  ctx.symtab->addAndCheckDuplicate(
      ss.save(s + "_size"), Defined{this, STB_GLOBAL, STV_DEFAULT, STT_OBJECT,
                                    data.size(), 0, nullptr});
}

InputFile *elf::createInternalFile(Ctx &ctx, StringRef name) {
  auto *file = make<ObjFile>(ctx, ObjFile::InternalTag{}, name);
  // References from an internal file do not lead to --warn-backrefs
  // diagnostics.
  file->groupId = 0;
  return file;
}

uint16_t elf::readEMachine(MemoryBufferRef mb) {
  StringRef buf = mb.getBuffer();
  return buf[EI_DATA] == ELFDATA2MSB
             ? uint16_t(uint8_t(buf[18]) << 8 | uint8_t(buf[19]))
             : read16le(buf.data() + 18);
}

void ObjFile::parseLazy() {
  // The first occurrence of this member has had its turn: each symbol it
  // defines is in the table and is Lazy, Defined, Common or Shared, which
  // resolve(LazySymbol) leaves alone. Only a demoted shared symbol is
  // undefined again; a Defined one may have a --warn-backrefs record to erase.
  if (original && !ctx.sharedSymbolDemoted && ctx.backwardReferences.empty())
    return;

  SymbolTable &symtab = *ctx.symtab;
  ArrayRef<Elf_Sym> eSyms = getELFSyms();
  constexpr size_t ahead = 16;

  // resolve() may trigger this->extract() if an existing symbol is an undefined
  // symbol.
  for (size_t i = firstGlobal, e = numSymbols; i != e; ++i) {
    if (i + ahead < e)
      __builtin_prefetch(globals[i + ahead - firstGlobal], 1);
    if (eSyms[i].st_shndx == SHN_UNDEF)
      continue;
    Symbol *sym = globals[i - firstGlobal];
    if (LLVM_LIKELY(sym != nullptr))
      symtab.insert(sym);
    else
      globals[i - firstGlobal] = sym = insertGlobal(i);
    sym->resolve(ctx, LazySymbol{*this});
    if (!lazy)
      break;
  }
}

// lld's DWARFCache of one object file, with the warnings of building it.
struct elf::ObjDwarf {
  LLDDwarfObj dobj;
  Diags diags;
  OnceDiags warnings;
  std::optional<DWARFCache> cache;

  explicit ObjDwarf(const ObjFile &file);
};

LLDDwarfObj::LLDDwarfObj(const ObjFile &file) : file(file) {
  const std::pair<StringRef, DWARFSection *> relocated[NumSections] = {
      {".debug_addr", &obj.addrSection},
      {".debug_gnu_pubnames", &obj.gnuPubnamesSection},
      {".debug_gnu_pubtypes", &obj.gnuPubtypesSection},
      {".debug_line", &obj.lineSection},
      {".debug_names", &obj.namesSection},
      {".debug_ranges", &obj.rangesSection},
      {".debug_rnglists", &obj.rnglistsSection},
      {".debug_str_offsets", &obj.strOffsetsSection},
      {".debug_info", &obj.infoSection},
  };
  // Get the ELF sections to retrieve sh_flags. See the SHF_GROUP comment below.
  ArrayRef<Elf_Shdr> objSections = file.getELFShdrs();
  ArrayRef<InputSection *> sections = file.getSections();
  for (size_t i = 0, e = sections.size(); i != e; ++i) {
    InputSection *sec = sections[i];
    if (!sec)
      continue;
    StringRef name = sec->name();
    if (name == ".debug_abbrev") {
      obj.abbrevSection = toStringRef(sec->content());
      continue;
    }
    if (name == ".debug_str") {
      obj.strSection = toStringRef(sec->content());
      continue;
    }
    if (name == ".debug_line_str") {
      obj.lineStrSection = toStringRef(sec->content());
      continue;
    }
    // lld reads (and so decompresses) this one too.
    if (name == ".debug_loclists") {
      sec->content();
      continue;
    }
    for (uint32_t id = 0; id != std::size(relocated); ++id) {
      if (name != relocated[id].first)
        continue;
      // In DWARF v5, -fdebug-types-section places type units in .debug_info
      // sections in COMDAT groups: not compile units, so they are ignored.
      if (relocated[id].second == &obj.infoSection &&
          (objSections[i].sh_flags & SHF_GROUP))
        break;
      *relocated[id].second = {toStringRef(sec->content()), id};
      secs[id] = sec;
      // The reader adds SHT_REL's addends from the bytes: a diagnostic may
      // read DWARF before the target that decodes them exists.
      RelsOrRelas r = sec->relsOrRelas();
      if (r.areRelocsRel()) {
        auto *relas = allocN<Elf_Rela>(r.rels.size());
        for (size_t k = 0; k != r.rels.size(); ++k) {
          relas[k].r_offset = r.rels[k].r_offset;
          relas[k].r_info = r.rels[k].r_info;
        }
        rels[id] = {{relas, r.rels.size()}, true};
      } else {
        rels[id] = {getRelas(*sec), false};
      }
      break;
    }
  }
  obj.find = find;
  obj.ctx = this;
  obj.isBE = isBigEndian(file.ekind);
}

ObjDwarf::ObjDwarf(const ObjFile &file) : dobj(file) {
  cache.emplace(dobj.obj, diags);

  // lld warns with the bare message about a line table (one warning per
  // joined error) and with the file name before the context's own reports.
  for (const Diag &d : diags) {
    if (d.kind != Diag::Report) {
      warnings.warnings.push_back(file.getName().str() + ": " + d.msg);
      continue;
    }
    StringRef rest = d.msg;
    while (!rest.empty()) {
      auto [msg, tail] = rest.split('\n');
      warnings.warnings.push_back(msg.str());
      rest = tail;
    }
  }
}

// LLDDwarfObj::findAux: the relocation at pos, if any.
static bool findAux(const ObjFile &file, const LLDDwarfObj::Rels &rels,
                    uint64_t pos, RelocAddrEntry &out) {
  ArrayRef<Elf_Rela> relas = rels.relas;
  auto it =
      std::partition_point(relas.begin(), relas.end(),
                           [=](const Elf_Rela &a) { return a.r_offset < pos; });
  if (it == relas.end() || it->r_offset != pos)
    return false;
  SymbolRef ref = file.getSymbol(it->getSymbol());
  out.SectionIndex = file.getSectionIndex(ref.elfSym(), ref.index);

  // An undefined symbol may be a symbol defined in a discarded section; lld
  // resolves the relocation all the same, with the value 0.
  out.Value = 0;
  if (ref.isLocal()) {
    if (ref.isLocalDefined())
      out.Value = ref.elfSym().st_value;
  } else if (ref.global().isDefined()) {
    out.Value = ref.global().value;
  }
  out.AddLocData = rels.implicitAddends;
  if (!rels.implicitAddends)
    out.Value += it->r_addend;
  return true;
}

bool LLDDwarfObj::find(const void *ctx, const DWARFSection &sec, uint64_t pos,
                       RelocAddrEntry &out) {
  auto &d = *static_cast<const LLDDwarfObj *>(ctx);
  return findAux(d.file, d.rels[sec.id], pos, out);
}

DWARFCache *ObjFile::getDwarf() {
  // Reading is pure: if two threads race, one result is dropped.
  ObjDwarf *d = dwarf.load(std::memory_order_acquire);
  if (!d) {
    auto *fresh = new ObjDwarf(*this);
    if (dwarf.compare_exchange_strong(d, fresh, std::memory_order_acq_rel))
      d = fresh;
    else
      delete fresh;
  }
  ctx.e.warnOnce(d->warnings);
  return &*d->cache;
}
