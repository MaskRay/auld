//===- SyntheticSections.cpp - port of lld/ELF/SyntheticSections.cpp ------===//

#include "SyntheticSections.h"
#include "DebugNames.h"
#include "Driver.h"
#include "DynamicSections.h"
#include "GdbIndex.h"
#include "Memtag.h"
#include "Relocations.h"
#include "Support/Hash.h"
#include "Support/Parallel.h"
#include "Support/TimeProfiler.h"
#include "SymbolTable.h"
#include "Target.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

// Returns an LLD version string.
static StringRef getVersion(Ctx &ctx) {
  // Check LLD_VERSION first for ease of testing.
  // You can get consistent output by using the environment variable.
  // This is only for testing.
  if (const char *s = getenv("LLD_VERSION"); s && *s)
    return s;
  return ctx.saver.save("Linker: " + getLLDVersion());
}

static bool needsInterpSection(Ctx &ctx) {
  return !ctx.arg.relocatable && !ctx.arg.shared &&
         !ctx.arg.dynamicLinker.empty() && ctx.script->needsInterpSection();
}

// .comment (a mergeable string section with the LLD version) and .interp are
// ordinary sections of the internal file, which gets a made-up section header
// table and a buffer that holds their contents.
void elf::createInternalSections(Ctx &ctx) {
  if (ctx.arg.relocatable)
    return;
  StringRef comment = getVersion(ctx);
  StringRef interp = needsInterpSection(ctx) ? ctx.arg.dynamicLinker : "";
  uint32_t n = interp.empty() ? 2 : 3;
  size_t size = comment.size() + 1 + (interp.empty() ? 0 : interp.size() + 1);
  char *buf = allocN<char>(size);
  memcpy(buf, comment.data(), comment.size());
  buf[comment.size()] = 0;

  auto *shdrs = callocN<Elf_Shdr>(n);
  shdrs[1].sh_type = SHT_PROGBITS;
  shdrs[1].sh_flags = SHF_MERGE | SHF_STRINGS;
  shdrs[1].sh_size = comment.size() + 1;
  shdrs[1].sh_entsize = 1;
  shdrs[1].sh_addralign = 1;
  if (n == 3) {
    memcpy(buf + comment.size() + 1, interp.data(), interp.size());
    buf[size - 1] = 0;
    shdrs[2].sh_type = SHT_PROGBITS;
    shdrs[2].sh_flags = SHF_ALLOC;
    shdrs[2].sh_offset = comment.size() + 1;
    shdrs[2].sh_size = interp.size() + 1;
    shdrs[2].sh_addralign = 1;
  }

  auto *file = static_cast<ObjFile *>(ctx.internalFile);
  auto **sections = allocN<InputSection *>(n);
  file->setInternalSections({buf, size}, shdrs, sections, n);
  sections[0] = nullptr;
  sections[1] = make<MergeInputSection>(*file, shdrs[1], 1, ".comment");
  if (n == 3)
    sections[2] = make<InputSection>(*file, shdrs[2], 2, ".interp");
}

//===--- .note.gnu.property, .relro_padding ---===//

static size_t getHashSize(Ctx &ctx) {
  switch (ctx.arg.buildId) {
  case BuildIdKind::Fast:
    return 8;
  case BuildIdKind::Md5:
  case BuildIdKind::Uuid:
    return 16;
  case BuildIdKind::Sha1:
    return 20;
  case BuildIdKind::Hexstring:
    return ctx.arg.buildIdVector.size();
  default:
    llvm_unreachable("unknown BuildIdKind");
  }
}

BuildIdSection::BuildIdSection(Ctx &ctx)
    : SyntheticSection(ctx, ".note.gnu.build-id", SHT_NOTE, SHF_ALLOC, 4) {
  size = headerSize + getHashSize(ctx);
}

void BuildIdSection::writeTo(uint8_t *buf, size_t) {
  write32(ctx, buf, 4);                   // Name size
  write32(ctx, buf + 4, hashSize());      // Content size
  write32(ctx, buf + 8, NT_GNU_BUILD_ID); // Type
  memcpy(buf + 12, "GNU", 4);             // Name string
  // The hash covers the output with this field zero.
  memset(buf + headerSize, 0, hashSize());
}

GnuPropertySection::GnuPropertySection(Ctx &ctx)
    : SyntheticSection(ctx, ".note.gnu.property", SHT_NOTE, SHF_ALLOC,
                       ctx.arg.wordsize) {
  size = 16;
  if (ctx.arg.andFeatures != 0)
    size += ctx.arg.is64 ? 16 : 12;
  if (ctx.aarch64PauthAbiCoreInfo)
    size += 4 + 4 + AArch64PauthAbiCoreInfo::size();
}

void GnuPropertySection::writeTo(uint8_t *buf, size_t) {
  write32(ctx, buf, 4);                          // Name size
  write32(ctx, buf + 4, size - 16);              // Content size
  write32(ctx, buf + 8, NT_GNU_PROPERTY_TYPE_0); // Type
  memcpy(buf + 12, "GNU", 4);                    // Name string

  unsigned offset = 16;
  if (ctx.arg.andFeatures != 0) {
    uint32_t featureAndType = GNU_PROPERTY_X86_FEATURE_1_AND;
    if (ctx.arg.emachine == EM_AARCH64)
      featureAndType = GNU_PROPERTY_AARCH64_FEATURE_1_AND;
    else if (ctx.arg.emachine == EM_RISCV)
      featureAndType = GNU_PROPERTY_RISCV_FEATURE_1_AND;
    write32(ctx, buf + offset, featureAndType);          // Feature type
    write32(ctx, buf + offset + 4, 4);                   // Feature size
    write32(ctx, buf + offset + 8, ctx.arg.andFeatures); // Feature flags
    if (ctx.arg.is64)
      write32(ctx, buf + offset + 12, 0); // Padding
    offset += ctx.arg.is64 ? 16 : 12;
  }

  if (ctx.aarch64PauthAbiCoreInfo) {
    write32(ctx, buf + offset + 0, GNU_PROPERTY_AARCH64_FEATURE_PAUTH);
    write32(ctx, buf + offset + 4, AArch64PauthAbiCoreInfo::size());
    write64(ctx, buf + offset + 8, ctx.aarch64PauthAbiCoreInfo->platform);
    write64(ctx, buf + offset + 16, ctx.aarch64PauthAbiCoreInfo->version);
  }
}

PackageMetadataNote::PackageMetadataNote(Ctx &ctx)
    : SyntheticSection(ctx, ".note.package", SHT_NOTE, SHF_ALLOC,
                       /*addralign=*/4) {
  size = sizeof(Elf_Nhdr) + 4 + alignTo(ctx.arg.packageMetadata.size() + 1, 4);
}

void PackageMetadataNote::writeTo(uint8_t *buf, size_t) {
  size_t n = ctx.arg.packageMetadata.size();
  write32(ctx, buf, 4);
  write32(ctx, buf + 4, n + 1);
  write32(ctx, buf + 8, FDO_PACKAGING_METADATA);
  memcpy(buf + 12, "FDO", 4);
  memcpy(buf + 16, ctx.arg.packageMetadata.data(), n);
  memset(buf + 16 + n, 0, size - 16 - n);
}

PaddingSection::PaddingSection(Ctx &ctx, uint64_t amount, OutputSection *parent)
    : SyntheticSection(ctx, ".padding", SHT_PROGBITS, SHF_ALLOC, 1) {
  size = amount;
  this->parent = parent;
}

void PaddingSection::writeTo(uint8_t *buf, size_t) {
  std::array<uint8_t, 4> filler = parent->getFiller();
  uint8_t *end = buf + size;
  for (; buf + 4 <= end; buf += 4)
    memcpy(buf, &filler[0], 4);
  memcpy(buf, &filler[0], end - buf);
}

//===--- .got, .got.plt, .iplt ---===//

GotSection::GotSection(Ctx &ctx)
    : SyntheticSection(ctx, ".got", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE,
                       ctx.target->gotEntrySize) {
  entries.resize(ctx.target->gotHeaderEntriesNum, {{}, GotEntry::Zero});
  if (!entries.empty())
    entries[0].kind = ctx.arg.emachine == EM_PPC64 ? GotEntry::TocBase
                                                   : GotEntry::Dynamic;
}

uint32_t GotSection::addEntry(SymRef ref, GotEntry::Kind kind) {
  entries.push_back({ref, kind});
  return entries.size() - 1;
}

// Reserves TLS entries for a TLS module ID and a TLS block offset.
// In total it takes two GOT slots.
bool GotSection::addTlsIndex() {
  if (tlsIndexOff != uint32_t(-1))
    return false;
  tlsIndexOff = entries.size() * ctx.target->gotEntrySize;
  entries.push_back({{}, GotEntry::Zero});
  entries.push_back({{}, GotEntry::Zero});
  return true;
}

void GotSection::finalizeContents() {
  // On PPC64 .got may be needed but empty: without .TOC., just the header.
  if (ctx.arg.emachine == EM_PPC64 &&
      entries.size() <= ctx.target->gotHeaderEntriesNum &&
      !ctx.sym.globalOffsetTable)
    size = 0;
  else
    size = entries.size() * ctx.target->gotEntrySize;
}

bool GotSection::isNeeded() const {
  // Needed if the GOT symbol is used or the number of entries is more than just
  // the header. A GOT with just the header may not be needed.
  return hasGotOffRel || ctx.hasDeferredGot ||
         entries.size() > ctx.target->gotHeaderEntriesNum;
}

void GotSection::writeTo(uint8_t *buf, size_t) {
  // On PPC64 .got may be needed but empty. Skip the write.
  if (size == 0)
    return;
  const uint8_t *start = buf;
  // i386 has 4-byte entries; x32 has 8-byte ones holding 32-bit values.
  const bool word32 = ctx.target->gotEntrySize == 4;
  const bool x32 = !ctx.arg.is64 && !word32;
  for (const GotEntry &e : entries) {
    uint64_t v = 0;
    switch (e.kind) {
    case GotEntry::Zero:
      break;
    case GotEntry::VA:
      v = e.getVA(ctx);
      break;
    case GotEntry::GdOffset:
      v = e.getVA(ctx) - ctx.target->gdOffsetBias;
      // x32: lld's R_X86_64_DTPOFF64 at the first word + 4.
      if (LLVM_UNLIKELY(x32)) {
        write64le(buf - 4, v);
        write32le(buf + 4, 0);
        buf += 8;
        continue;
      }
      break;
    case GotEntry::TpOff:
      v = getTlsTpOffset(ctx, e);
      break;
    case GotEntry::One:
      v = 1;
      break;
    // A signed GOT entry holds its schema: address diversity (bit 63) and
    // the key (bits 61:60), IA for an STT_FUNC symbol and DA for any other.
    case GotEntry::AuthFunc:
      v = uint64_t(1) << 63;
      break;
    case GotEntry::AuthData:
      v = uint64_t(1) << 63 | uint64_t(0b10) << 60;
      break;
    case GotEntry::Dynamic:
      v = ctx.in.dynamic->getVA();
      break;
    case GotEntry::TocBase:
      v = getPPC64TocBase(ctx);
      break;
    }
    // x32: lld writes the word with R_X86_64_32.
    if (LLVM_UNLIKELY(x32) && v > UINT32_MAX) {
      reportRangeError({*this, uint64_t(buf - start), R_X86_64_32, 0},
                       std::to_string(v), 0, UINT32_MAX, e);
      v = uint32_t(v);
    }
    if (LLVM_UNLIKELY(word32)) {
      write32(ctx, buf, v);
      buf += 4;
      continue;
    }
    write64(ctx, buf, v);
    buf += 8;
  }
}

// On PowerPC the .plt section is used to hold the table of function addresses
// instead of the .got.plt, and the type is SHT_NOBITS similar to a .bss
// section. I don't know why we have a BSS style type for the section but it is
// consistent across both 64-bit PowerPC ABIs as well as the 32-bit PowerPC ABI.
GotPltSection::GotPltSection(Ctx &ctx)
    : SyntheticSection(ctx, ".got.plt", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE,
                       ctx.target->gotEntrySize) {
  if (ctx.arg.emachine == EM_PPC) {
    nameData = ".plt";
  } else if (ctx.arg.emachine == EM_PPC64) {
    type = SHT_NOBITS;
    nameData = ".plt";
  }
  size = ctx.target->gotPltHeaderEntriesNum * ctx.target->gotEntrySize;
}

void GotPltSection::writeTo(uint8_t *buf, size_t) {
  ctx.target->writeGotPltHeader(buf);
  buf += ctx.target->gotPltHeaderEntriesNum * ctx.target->gotEntrySize;
  for (const Symbol *b : ctx.in.plt->entries) {
    ctx.target->writeGotPlt(buf, *b);
    buf += ctx.target->gotEntrySize;
  }
}

bool GotPltSection::isNeeded() const {
  // We need to emit GOTPLT even if it's empty if there's a relocation relative
  // to it.
  return !ctx.in.plt->entries.empty() || hasGotPltOffRel;
}

// On ARM the IgotPltSection is part of the GotSection. On PowerPC64 the
// GotPltSection is renamed to '.plt' so the IgotPltSection is named the same.
IgotPltSection::IgotPltSection(Ctx &ctx)
    : SyntheticSection(ctx,
                       ctx.arg.emachine == EM_ARM     ? ".got"
                       : ctx.arg.emachine == EM_PPC64 ? ".plt"
                                                      : ".got.plt",
                       ctx.arg.emachine == EM_PPC64 ? SHT_NOBITS : SHT_PROGBITS,
                       SHF_ALLOC | SHF_WRITE, ctx.target->gotEntrySize) {}

void IgotPltSection::writeTo(uint8_t *buf, size_t) {
  // An entry is its IRELATIVE's addend, the resolver: written under
  // --apply-dynamic-relocs, on i386 and ARM always, on PowerPC never.
  const bool word32 = ctx.target->gotEntrySize == 4;
  if ((!ctx.arg.writeAddends && ctx.arg.emachine != EM_386 &&
       ctx.arg.emachine != EM_IAMCU && ctx.arg.emachine != EM_ARM) ||
      ctx.arg.emachine == EM_PPC || ctx.arg.emachine == EM_PPC64)
    return;
  for (const Symbol *b : ctx.in.iplt->entries) {
    if (word32)
      write32(ctx, buf, b->getVA(ctx));
    else
      write64(ctx, buf, b->getVA(ctx));
    buf += ctx.target->gotEntrySize;
  }
}

IpltSection::IpltSection(Ctx &ctx)
    : SyntheticSection(ctx, ".iplt", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR,
                       16) {
  // On AArch64, PLT entries only do loads from the .got.plt section, so the
  // .iplt section can be marked with the SHF_AARCH64_PURECODE section flag.
  if (ctx.arg.emachine == EM_AARCH64)
    flags |= SHF_AARCH64_PURECODE;

  if (ctx.arg.emachine == EM_PPC || ctx.arg.emachine == EM_PPC64) {
    nameData = ".glink";
    setAddralign(4);
  }
}

void IpltSection::addEntry(Symbol &sym) {
  ctx.symAux[sym.auxIdx].pltIdx = entries.size();
  entries.push_back(&sym);
  size = entries.size() * ctx.target->ipltEntrySize;
  ctx.in.igotPlt->size = entries.size() * ctx.target->gotEntrySize;
}

void IpltSection::writeTo(uint8_t *buf, size_t) {
  uint32_t off = 0;
  for (const Symbol *sym : entries) {
    ctx.target->writeIplt(buf + off, *sym, getVA() + off);
    off += ctx.target->ipltEntrySize;
  }
}

//===--- .shstrtab, .strtab ---===//

StringTableSection::StringTableSection(Ctx &ctx, const char *name, bool dynamic)
    : SyntheticSection(ctx, name, SHT_STRTAB, dynamic ? uint64_t(SHF_ALLOC) : 0,
                       1) {
  strings.push_back("");
  stringMap.try_emplace(CachedHashStringRef(""), 0);
  size = 1;
}

unsigned StringTableSection::addString(StringRef s) {
  auto [it, inserted] = stringMap.try_emplace(CachedHashStringRef(s), size);
  if (inserted) {
    size += s.size() + 1;
    strings.push_back(s);
  }
  return it->second;
}

unsigned StringTableSection::addNames(const DynSymbolTableSection &d,
                                      size_t n) {
  dynSym = &d;
  strings.push_back(StringRef(nullptr, n));
  size += n;
  return size - n;
}

size_t StringTableSection::numWriteTasks() const {
  return 1 + (dynSym ? dynSym->numWriteTasks() : 0);
}

void StringTableSection::writeTo(uint8_t *buf, size_t task) {
  if (task)
    return dynSym->writeNames(buf, task - 1);
  for (StringRef s : strings) {
    if (!s.data()) {
      buf += s.size();
      continue;
    }
    memcpy(buf, s.data(), s.size());
    buf[s.size()] = '\0';
    buf += s.size() + 1;
  }
}

//===--- .symtab ---===//

// lld's includeInSymtab and shouldKeepInSymtab for local symbol `i` of `f`:
// true if it is copied to .symtab.
LLVM_ATTRIBUTE_ALWAYS_INLINE static bool
keepLocal(Ctx &ctx, const ObjFile &f, uint32_t i, const Elf_Sym &es) {
  // An Undefined (SHN_UNDEF, or in a discarded section) is not copied.
  if (es.st_shndx == SHN_UNDEF)
    return false;
  const InputSection *sec = f.getSections()[f.getSectionIndex(es, i)];
  // A dead section is not in the table (markLive, /DISCARD/).
  if (sec == ctx.discardedSec)
    return false;
  if (es.getType() == STT_SECTION)
    return false;
  // --gc-sections: a symbol in a dead piece of a mergeable section.
  if (LLVM_UNLIKELY(ctx.arg.gcSections) && sec &&
      sec->kind == InputSection::Merge &&
      !static_cast<const MergeInputSection *>(sec)
           ->getSectionPiece(es.st_value)
           .live)
    return false;
  // If --emit-relocs or -r is given, symbols referenced by relocations from
  // live sections are preserved: tested where the symbol would be dropped.
  auto used = [&] { return ctx.arg.copyRelocs && (f.getLocalFlags(i) & USED); };
  // Exclude local symbols pointing to .ARM.exidx sections.
  // They are probably mapping symbols "$d", which are optional for these
  // sections. After merging the .ARM.exidx sections, some of these symbols
  // may become dangling. The easiest way to avoid the issue is not to add
  // them to the symbol table from the beginning.
  if (LLVM_UNLIKELY(ctx.arg.emachine == EM_ARM) && sec &&
      sec->type == SHT_ARM_EXIDX)
    return used();
  if (ctx.arg.discard == DiscardPolicy::None)
    return true;
  if (ctx.arg.discard == DiscardPolicy::All)
    return used();

  // In ELF assembly .L symbols are normally discarded by the assembler.
  // If the assembler fails to do so, the linker discards them if
  // * --discard-locals is used.
  // * The symbol is in a SHF_MERGE section, which is normally the reason for
  //   the assembler keeping the .L symbol.
  StringRef name = f.getLocalName(es);
  if (name.starts_with(".L") && (ctx.arg.discard == DiscardPolicy::Locals ||
                                 (sec && (sec->flags & SHF_MERGE))))
    return used();
  // If --retain-symbols-file= is specified, keep in .symtab only listed symbols
  // plus those referenced by emitted relocations.
  if (LLVM_UNLIKELY(ctx.arg.retainSymbols.has_value()))
    return ctx.arg.retainSymbols->count(name) || used();
  return true;
}

bool elf::includeInSymtabGc(const Symbol &b) {
  if (!b.isDefined())
    return b.hasFlag(USED);
  // Always include absolute symbols.
  const InputSection *sec = b.section;
  if (!sec || sec->kind != InputSection::Merge)
    return true;
  return b.isSection() || static_cast<const MergeInputSection *>(sec)
                              ->getSectionPiece(b.value)
                              .live;
}

// True if a global symbol is copied to .symtab (the symbol loop of lld's
// finalizeSections).
static bool keepGlobal(Ctx &ctx, const Symbol &sym) {
  if (!sym.isUsedInRegularObj)
    return false;
  return !ctx.arg.retainSymbols || (ctx.arg.copyRelocs && sym.hasFlag(USED)) ||
         ctx.arg.retainSymbols->count(sym.getName());
}

// -r: the name of the STT_FILE symbol that precedes the locals of a file
// without one.
static StringRef getSynthFileName(const ObjFile &f) {
  return path::filename(f.getName());
}

struct SymbolTableSection::FileLocals {
  uint32_t numSyms;
  uint32_t strSize;
  // The .symtab index of the first local and the .strtab offset of its name.
  uint32_t firstIndex;
  uint32_t strOff;
  bool hasSttFile;
  // -r: the locals follow a synthesized STT_FILE symbol.
  bool synthFile;
};

struct SymbolTableSection::GlobalChunk {
  uint32_t numLocal;
  uint32_t numGlobal;
  uint32_t strSize;
  uint32_t firstLocalIndex;
  uint32_t firstGlobalIndex;
  uint32_t strOff;
  // Without the synthetic STT_FILE symbol: the localized symbols, which the
  // serial pass groups by file, with their name offsets in the chunk.
  ArenaVec<std::pair<Symbol *, uint32_t>> localized;
};

// A local symbol with a Symbol object: a synthetic local, the synthetic
// STT_FILE symbol or a localized global that is grouped with its file.
struct SymbolTableSection::Extra {
  Symbol *sym;
  uint32_t index;
  uint32_t nameOff;
};

SymbolTableSection::SymbolTableSection(Ctx &ctx, StringTableSection &strTabSec)
    : SyntheticSection(ctx, ".symtab", SHT_SYMTAB, 0, ctx.arg.wordsize),
      strTabSec(strTabSec) {
  entsize = LLD_ELF_SIZEOF(ctx, Sym);
}

Symbol *elf::addSyntheticLocal(Ctx &ctx, StringRef name, uint8_t type,
                               uint64_t value, uint64_t size,
                               InputSection &section) {
  Symbol *s = makeDefined(section.file, name, STB_LOCAL, STV_DEFAULT, type,
                          value, size, &section);
  if (ctx.in.symTab)
    ctx.in.symTab->addSyntheticLocal(s);

  if (ctx.arg.emachine == EM_ARM && !ctx.arg.isLE && ctx.arg.armBe8 &&
      (section.flags & SHF_EXECINSTR))
    // Adding Linker generated mapping symbols to the arm specific mapping
    // symbols list.
    addArmSyntheticSectionMappingSymbol(ctx, s);
  return s;
}

void SymbolTableSection::addSyntheticLocal(Symbol *sym) {
  if (!symbolsAdded) {
    syntheticLocals.push_back(sym);
    return;
  }
  // A symbol of a thunk or patch: lld appends its name to .strtab, behind the
  // globals. assignIndices() gives the symbol its place.
  StringRef name = sym->getName();
  extras.push_back({sym, 0, name.empty() ? 0 : uint32_t(strTabSec.size)});
  if (!name.empty())
    strTabSec.size += name.size() + 1;
  ++numLateLocals;
  size += entsize;
  if (ctx.in.symTabShndx)
    ctx.in.symTabShndx->size += 4;
}

void SymbolTableSection::addSectionSymbol(Symbol *sym, OutputSection *os) {
  sectionSymbols.push_back({sym, os});
}

static constexpr size_t symFilesPerTask = 8;

// The bytes of .strtab that a symbol's name takes: none if it is empty.
static uint32_t strTabSize(StringRef name) {
  return name.empty() ? 0 : name.size() + 1;
}

// Writes a name at strOff, which moves behind it, and returns its st_name.
static uint32_t writeName(uint8_t *strBuf, uint32_t &strOff, StringRef name) {
  if (name.empty())
    return 0;
  memcpy(strBuf + strOff, name.data(), name.size());
  strBuf[strOff + name.size()] = 0;
  return std::exchange(strOff, strOff + name.size() + 1);
}

// Counts in parallel over files and symbol chunks, then assigns indices and
// name offsets serially: lld's addSymbol order decides .strtab, its
// sortSymTabSymbols the order of .symtab.
void SymbolTableSection::addSymbols() {
  size_t numFiles = ctx.objectFiles.size();
  fileLocals = allocN<FileLocals>(numFiles);
  parallelFor(ctx, 0, numFiles, [&](size_t i) {
    const ObjFile &f = *ctx.objectFiles[i];
    FileLocals fl{};
    ArrayRef<Elf_Sym> syms = f.getELFSyms();
    for (uint32_t j = 1, e = f.getFirstGlobal(); j < e; ++j) {
      const Elf_Sym &es = syms[j];
      if (!keepLocal(ctx, f, j, es))
        continue;
      ++fl.numSyms;
      fl.strSize += strTabSize(f.getLocalName(es));
      fl.hasSttFile |= es.getType() == STT_FILE;
    }
    // For -r, synthesize an STT_FILE named after the input file for an input
    // that contributes local symbols but no STT_FILE.
    if (ctx.arg.relocatable && ctx.arg.discard != DiscardPolicy::All &&
        fl.numSyms && !fl.hasSttFile) {
      fl.synthFile = true;
      ++fl.numSyms;
      fl.strSize += strTabSize(getSynthFileName(f));
    }
    fileLocals[i] = fl;
  });

  bool hasSttFile = false;
  for (size_t i = 0; i != numFiles; ++i)
    hasSttFile |= fileLocals[i].hasSttFile;
  for (Symbol *sym : syntheticLocals)
    hasSttFile |= sym->isFile();

  // Now that we have defined all possible global symbols including linker-
  // synthesized ones. Visit all symbols to give the finishing touches.
  numChunks = ctx.symtab->getNumChunks();
  chunks = allocN<GlobalChunk>(numChunks);
  const bool relocatable = ctx.arg.relocatable;
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    GlobalChunk gc{};
    for (Symbol *sym : ctx.symtab->getChunk(c)) {
      if (!sym->isUsedInRegularObj)
        continue;
      // Not in .symtab or .dynsym, as if it was not used: the later passes
      // then need not ask again, when mergeable sections are gone.
      if (!includeInSymtab(ctx, *sym)) {
        sym->isUsedInRegularObj = false;
        continue;
      }
      if (!relocatable)
        sym->binding = sym->computeBinding(ctx);
      if (!keepGlobal(ctx, *sym))
        continue;
      if (sym->isLocal()) {
        ++gc.numLocal;
        if (!hasSttFile)
          gc.localized.push_back({sym, gc.strSize});
      } else {
        ++gc.numGlobal;
      }
      gc.strSize += strTabSize(sym->getName());
    }
    chunks[c] = std::move(gc);
  });

  // .strtab: the early synthetic locals, the files' locals, the other
  // synthetic locals, then the globals.
  uint32_t strOff = 1;
  size_t numSymbols = 1;
  auto addExtra = [&](Symbol *sym) {
    const uint32_t n = strTabSize(sym->getName());
    extras.push_back({sym, 0, n ? strOff : 0});
    strOff += n;
  };
  for (Symbol *sym : ArrayRef(syntheticLocals).take_front(numEarlyLocals))
    addExtra(sym);
  for (size_t i = 0; i != numFiles; ++i) {
    fileLocals[i].strOff = strOff;
    strOff += fileLocals[i].strSize;
    numSymbols += fileLocals[i].numSyms;
  }
  // The section symbols were added before the relocation scan.
  for (auto &p : sectionSymbols)
    addExtra(p.first);
  for (Symbol *sym : ArrayRef(syntheticLocals).slice(numEarlyLocals))
    addExtra(sym);
  for (size_t c = 0; c != numChunks; ++c) {
    chunks[c].strOff = strOff;
    strOff += chunks[c].strSize;
    numSymbols += chunks[c].numLocal + chunks[c].numGlobal;
    synthSttFile |= hasSttFile && chunks[c].numLocal;
  }
  strTabSec.size = strOff;

  numSymbols += extras.size() + synthSttFile;
  size = numSymbols * entsize;
  if (ctx.in.symTabShndx)
    ctx.in.symTabShndx->size = numSymbols * 4;

  if (!synthSttFile)
    for (size_t c = 0; c != numChunks; ++c)
      for (auto [sym, off] : chunks[c].localized)
        extras.push_back(
            {sym, 0, sym->getName().empty() ? 0 : chunks[c].strOff + off});
  symbolsAdded = true;

  numFileTasks = (numFiles + symFilesPerTask - 1) / symFilesPerTask;
  numTasks = 1 + numFileTasks + numChunks;
}

// .symtab: local symbols grouped by file in the order the files first
// appear among the locals, then the localized globals behind a synthetic
// STT_FILE symbol (if a file has one), then the globals.
void SymbolTableSection::assignIndices() {
  size_t numFiles = ctx.objectFiles.size();
  // Behind the synthetic STT_FILE symbol the symbols of thunks and patches
  // follow the localized globals; otherwise they are grouped by file.
  MutableArrayRef<Extra> grouped = extras, late;
  if (synthSttFile) {
    late = grouped.slice(extras.size() - numLateLocals);
    grouped = grouped.slice(0, extras.size() - numLateLocals);
  }
  // The groups: the linker's early locals, the files with locals of their
  // own, then the others in the order of their first extra.
  DenseMap<const InputFile *, uint32_t> groups;
  if (numEarlyLocals)
    groups[syntheticLocals[0]->file] = 0;
  if (!grouped.empty())
    for (size_t i = 0; i != numFiles; ++i)
      if (fileLocals[i].numSyms)
        groups[ctx.objectFiles[i]] = i + 1;
  // Per group: the number of extras, then the index of the first.
  SmallVector<uint32_t, 0> starts(numFiles + 1);
  for (Extra &e : grouped) {
    auto [it, inserted] =
        groups.try_emplace(e.sym->file, uint32_t(starts.size()));
    if (inserted)
      starts.push_back(0);
    e.index = starts[it->second]++;
  }
  uint32_t index = 1;
  for (size_t i = 0; i != starts.size(); ++i) {
    // The extras of a file follow its own locals.
    if (i != 0 && i <= numFiles) {
      fileLocals[i - 1].firstIndex = index;
      index += fileLocals[i - 1].numSyms;
    }
    index += std::exchange(starts[i], index);
  }
  for (Extra &e : grouped)
    e.index += starts[groups[e.sym->file]];
  if (synthSttFile) {
    sttFileIndex = index++;
    for (size_t c = 0; c != numChunks; ++c) {
      chunks[c].firstLocalIndex = index;
      index += chunks[c].numLocal;
    }
    for (Extra &e : late)
      e.index = index++;
  }
  firstGlobal = index;
  for (size_t c = 0; c != numChunks; ++c) {
    chunks[c].firstGlobalIndex = index;
    index += chunks[c].numGlobal;
  }
}

void SymbolTableSection::finalizeContents() {
  if (OutputSection *sec = strTabSec.parent)
    parent->link = sec->sectionIndex;
  assignIndices();
  parent->info = firstGlobal;
  if (ctx.arg.copyRelocs)
    assignSymbolIndices();
}

// lld's getSymbolIndex for every symbol a copied relocation may refer to,
// computed once: per file in parallel, the globals through ctx.symAux.
void SymbolTableSection::assignSymbolIndices() {
  for (size_t i = 0; i != sectionSymbols.size(); ++i)
    sectionSymbols[i].second->sectionSymIndex =
        extras[numEarlyLocals + i].index;

  // auxToIndex[auxIdx] is the .symtab index. Global symbol i without a
  // ctx.symAux entry gets entry firstAux + i.
  for (const Extra &e : ArrayRef(extras).slice(extras.size() - numLateLocals)) {
    e.sym->auxIdx = ctx.symAux.size();
    ctx.symAux.emplace_back();
  }
  ArrayRef<Symbol *> syms = ctx.symtab->getSymbols();
  const uint32_t firstAux = ctx.symAux.size();
  ctx.symAux.resize(firstAux + syms.size());
  auxToIndex = callocN<uint32_t>(ctx.symAux.size());
  std::atomic<bool> hasSectionGlobal{false};
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    uint32_t aux = firstAux + c * SymbolTable::chunkSize;
    uint32_t localIndex = chunks[c].firstLocalIndex;
    uint32_t globalIndex = chunks[c].firstGlobalIndex;
    for (Symbol *sym : ctx.symtab->getChunk(c)) {
      const uint32_t newAux = aux++;
      if (!keepGlobal(ctx, *sym))
        continue;
      if (!sym->auxIdx)
        sym->auxIdx = newAux;
      if (!sym->isLocal())
        auxToIndex[sym->auxIdx] = globalIndex++;
      else if (sttFileIndex)
        auxToIndex[sym->auxIdx] = localIndex++;
      if (LLVM_UNLIKELY(sym->isSection()))
        hasSectionGlobal.store(true, std::memory_order_relaxed);
    }
  });
  // The symbols of thunks and patches, and the localized globals that are
  // grouped with their files.
  for (const Extra &e : extras)
    if (e.sym->auxIdx)
      auxToIndex[e.sym->auxIdx] = e.index;

  InputSection *discarded = ctx.discardedSec;
  // lld maps a section symbol to the last STT_SECTION symbol of its output
  // section in .symtab, which a named symbol of that type in an input can be.
  if (LLVM_UNLIKELY(hasSectionGlobal))
    for (Symbol *sym : syms)
      if (const InputSection *sec = sym->getSection();
          sym->isSection() && keepGlobal(ctx, *sym) && sec &&
          sec != discarded && sec->isLive())
        if (OutputSection *os = getOutputSection(ctx, sec))
          os->sectionSymIndex =
              std::max(os->sectionSymIndex, auxToIndex[sym->auxIdx]);
  auto sectionSymIndex = [&](const InputSection *sec) {
    const OutputSection *os = nullptr;
    if (sec && sec != discarded && sec->isLive())
      os = getOutputSection(ctx, sec);
    return (os ? os->sectionSymIndex : 0) | sectionSymBit;
  };
  parallelFor(ctx, 0, ctx.objectFiles.size(), [&](size_t i) {
    ObjFile &f = *ctx.objectFiles[i];
    const FileLocals &fl = fileLocals[i];
    ArrayRef<Elf_Sym> elfSyms = f.getELFSyms();
    uint32_t *indices = allocN<uint32_t>(std::max<size_t>(elfSyms.size(), 1));
    indices[0] = 0;
    uint32_t index = fl.firstIndex + fl.synthFile;
    uint32_t firstGlobal = f.getFirstGlobal();
    for (uint32_t j = 1; j < firstGlobal; ++j) {
      const Elf_Sym &es = elfSyms[j];
      if (keepLocal(ctx, f, j, es))
        indices[j] = index++;
      else if (es.getType() == STT_SECTION)
        indices[j] =
            sectionSymIndex(es.st_shndx == SHN_UNDEF
                                ? nullptr
                                : f.getSections()[f.getSectionIndex(es, j)]);
      else
        indices[j] = 0;
    }
    ArrayRef<Symbol *> globals = f.getGlobalSymbols();
    for (size_t j = 0; j != globals.size(); ++j) {
      const Symbol &sym = *globals[j];
      indices[firstGlobal + j] = LLVM_UNLIKELY(sym.isSection())
                                     ? sectionSymIndex(sym.getSection())
                                     : auxToIndex[sym.auxIdx];
    }
    f.symtabIndices = indices;
  });
}

// Where .symtab_shndx goes, or nullptr if the section is not in the output.
static uint8_t *getShndxBuf(Ctx &ctx) {
  SymtabShndxSection *s = ctx.in.symTabShndx;
  if (!s || !s->parent || !s->parent->loc)
    return nullptr;
  return s->parent->loc + s->outSecOff;
}

static uint8_t *getStrTabBuf(StringTableSection &s) {
  return s.parent->loc + s.outSecOff;
}

template <class E>
LLVM_ATTRIBUTE_ALWAYS_INLINE void
SymbolTableSection::writeSym(uint8_t *buf, uint32_t index, const Symbol &sym,
                             uint32_t nameOff) {
  auto *eSym = reinterpret_cast<typename E::Sym *>(buf) + index;
  const OutputSection *os = setSymbol(ctx, *eSym, sym, nameOff);
  // When -r is specified, a COMMON symbol is not allocated. Its st_shndx holds
  // SHN_COMMON and st_value holds the alignment.
  if (LLVM_UNLIKELY(ctx.arg.relocatable) && sym.isDefined() && sym.section &&
      sym.section->bss) {
    eSym->st_shndx = SHN_COMMON;
    eSym->st_value = sym.section->addralign();
  } else if (LLVM_UNLIKELY(eSym->st_shndx == SHN_XINDEX)) {
    if (uint8_t *shndxBuf = getShndxBuf(ctx))
      writeE<uint32_t, E::isBE>(shndxBuf + index * 4, os->sectionIndex);
  }
}

template <class E>
void SymbolTableSection::writeLocals(uint8_t *buf, size_t fileBegin,
                                     size_t fileEnd) {
  uint8_t *strBuf = getStrTabBuf(strTabSec);
  uint8_t *shndxBuf = getShndxBuf(ctx);
  for (size_t i = fileBegin; i != fileEnd; ++i) {
    const ObjFile &f = *ctx.objectFiles[i];
    const FileLocals &fl = fileLocals[i];
    if (!fl.numSyms)
      continue;
    auto *eSym = reinterpret_cast<typename E::Sym *>(buf) + fl.firstIndex;
    uint32_t index = fl.firstIndex;
    uint32_t strOff = fl.strOff;
    if (LLVM_UNLIKELY(fl.synthFile)) {
      *eSym = {};
      eSym->st_name = writeName(strBuf, strOff, getSynthFileName(f));
      eSym->st_info = stInfo(STB_LOCAL, STT_FILE);
      eSym->st_shndx = SHN_ABS;
      ++eSym;
      ++index;
    }
    ArrayRef<Elf_Sym> syms = f.getELFSyms();
    for (uint32_t j = 1, e = f.getFirstGlobal(); j < e; ++j) {
      const Elf_Sym &es = syms[j];
      if (!keepLocal(ctx, f, j, es))
        continue;
      eSym->st_name = writeName(strBuf, strOff, f.getLocalName(es));
      eSym->st_other = es.st_other;
      const InputSection *sec = f.getSections()[f.getSectionIndex(es, j)];
      const OutputSection *os = sec ? sec->parent : nullptr;
      uint8_t type = es.getType();
      uint64_t symSize = es.st_size;
      // An ifunc with a direct relocation has become its .iplt entry.
      if (LLVM_UNLIKELY(isCanonicalLocalIfunc(f, j, es))) {
        type = STT_FUNC;
        symSize = 0;
        os = ctx.in.iplt->parent;
      }
      eSym->st_info = stInfo(STB_LOCAL, type);
      uint32_t shndx = getSymSectionIndex(os);
      eSym->st_shndx = shndx;
      eSym->st_value = getRelocSymVA(f, j, 0);
      eSym->st_size = symSize;
      if (LLVM_UNLIKELY(shndx == SHN_XINDEX) && shndxBuf)
        writeE<uint32_t, E::isBE>(shndxBuf + index * 4, os->sectionIndex);
      ++eSym;
      ++index;
    }
  }
}

template <class E>
void SymbolTableSection::writeGlobals(uint8_t *buf, size_t c) {
  uint8_t *strBuf = getStrTabBuf(strTabSec);
  const GlobalChunk &gc = chunks[c];
  uint32_t localIndex = gc.firstLocalIndex;
  uint32_t globalIndex = gc.firstGlobalIndex;
  uint32_t strOff = gc.strOff;
  for (Symbol *sym : ctx.symtab->getChunk(c)) {
    if (!keepGlobal(ctx, *sym))
      continue;
    uint32_t nameOff = writeName(strBuf, strOff, sym->getName());
    if (!sym->isLocal())
      writeSym<E>(buf, globalIndex++, *sym, nameOff);
    else if (sttFileIndex)
      writeSym<E>(buf, localIndex++, *sym, nameOff);
  }
}

template <class E> void SymbolTableSection::writeExtras(uint8_t *buf) {
  uint8_t *strBuf = getStrTabBuf(strTabSec);
  for (const Extra &e : extras) {
    writeSym<E>(buf, e.index, *e.sym, e.nameOff);
    // A localized global's name is written with its chunk.
    if (uint32_t off = e.nameOff; !e.sym->isUsedInRegularObj)
      writeName(strBuf, off, e.sym->getName());
  }
  // The null symbol. Every byte of the table is written: the output buffer
  // need not start as zeros (Writer::zeroReusedOutput).
  auto *eSyms = reinterpret_cast<typename E::Sym *>(buf);
  eSyms[0] = {};
  if (sttFileIndex) {
    eSyms[sttFileIndex] = {};
    eSyms[sttFileIndex].st_info = stInfo(STB_LOCAL, STT_FILE);
    eSyms[sttFileIndex].st_shndx = SHN_ABS;
  }
}

template <class E>
void SymbolTableSection::writeTask(uint8_t *buf, size_t task) {
  if (task == 0)
    return writeExtras<E>(buf);
  --task;
  if (task < numFileTasks) {
    size_t begin = task * symFilesPerTask;
    size_t end =
        std::min(begin + symFilesPerTask, size_t(ctx.objectFiles.size()));
    return writeLocals<E>(buf, begin, end);
  }
  writeGlobals<E>(buf, task - numFileTasks);
}

void SymbolTableSection::writeTo(uint8_t *buf, size_t task) {
  invokeOnKind(ctx.arg.ekind,
               [&](auto e) { writeTask<decltype(e)>(buf, task); });
}

SymtabShndxSection::SymtabShndxSection(Ctx &ctx)
    : SyntheticSection(ctx, ".symtab_shndx", SHT_SYMTAB_SHNDX, 0, 4) {
  this->entsize = 4;
}

bool SymtabShndxSection::isNeeded() const {
  // SHT_SYMTAB can hold symbols with section indices values up to
  // SHN_LORESERVE. If we need more, we want to use extension SHT_SYMTAB_SHNDX
  // section. Problem is that we reveal the final section indices a bit too
  // late, and we do not know them here. For simplicity, we just always create
  // a .symtab_shndx section when the amount of output sections is huge.
  size_t size = 0;
  for (const Command &cmd : ctx.sectionCommands)
    if (cmd.osec)
      ++size;
  return size >= SHN_LORESERVE;
}

void SymtabShndxSection::finalizeContents() {
  parent->link = ctx.in.symTab->parent->sectionIndex;
}

//===--- merged strings ---===//

MergeSyntheticSection::MergeSyntheticSection(Ctx &ctx, const char *name,
                                             uint32_t type, uint64_t flags,
                                             uint32_t addralign)
    : SyntheticSection(ctx, name, type, flags, addralign) {}

using String = MergeSyntheticSection::String;

namespace {
// The distinct strings of a merged section: an insert-only hash table that
// threads fill at the same time. When it is full they all stop, and it grows.
class StringTable {
public:
  // A piece's place in the input: the section's index, then the offset.
  using Pos = uint64_t;
  struct Entry {
    const uint8_t *data;
    uint32_t size;
    uint32_t hash;
    // The first occurrence so far.
    std::atomic<Pos> first;
  };

  StringTable(Ctx &ctx, uint32_t n)
      : ctx(ctx), blocks(ctx.pool.threadCount()) {
    allocate(n + blocks.size() * blockSize);
  }
  // Returns the number of the string, 0 if the table is full. `isFirst` is set
  // if no occurrence before `pos` has been seen.
  uint32_t insert(const uint8_t *data, uint32_t size, uint32_t hash, Pos pos,
                  bool &isFirst);
  void grow();
  uint32_t numIds() const { return std::min(next.load(), capacity); }

  // Prefetches, in this order: the slot, the entry, its string.
  void prefetch(uint32_t hash) const {
    __builtin_prefetch(&slots[hash & mask]);
  }
  const Entry *guess(uint32_t hash) const {
    uint64_t slot = slots[hash & mask].load(std::memory_order_acquire);
    return slot >> 32 == hash ? &entries[uint32_t(slot)] : nullptr;
  }

  Entry *entries;

private:
  void allocate(uint32_t n);

  Ctx &ctx;
  // The entry numbers that a thread hands out next.
  struct alignas(64) Block {
    uint32_t cur = 0, end = 0;
  };
  static constexpr uint32_t blockSize = 64;
  SmallVector<Block, 0> blocks;

  // Open addressing: hash << 32 | entry number; 0 if empty.
  std::atomic<uint64_t> *slots;
  uint32_t mask;
  // Entry 0 is not used, nor are some at the end of a thread's block.
  uint32_t capacity;
  std::atomic<uint32_t> next{1};
};
} // namespace

// Zeroed storage. Random accesses by several threads would fault on the same
// pages at the same time.
template <class T> static T *allocZeroed(Ctx &ctx, size_t n) {
  T *p = allocN<T>(n);
  constexpr size_t grain = (1 << 16) / sizeof(T);
  parallelFor(ctx, 0, n / grain + 1, [&](size_t i) {
    memset(static_cast<void *>(p + i * grain), 0,
           std::min(grain, n - i * grain) * sizeof(T));
  });
  return p;
}

void StringTable::allocate(uint32_t n) {
  capacity = n;
  mask = bit_ceil(size_t(n) * 3 / 2) - 1;
  entries = allocZeroed<Entry>(ctx, capacity);
  slots = allocZeroed<std::atomic<uint64_t>>(ctx, size_t(mask) + 1);
}

void StringTable::grow() {
  const Entry *old = entries;
  const uint32_t n = numIds();
  next = n;
  allocate(capacity * 2);
  parallelFor(
      ctx, 1, n,
      [&](size_t i) {
        const Entry &e = old[i];
        if (!e.data)
          return;
        memcpy(static_cast<void *>(&entries[i]), &e, sizeof(e));
        for (uint32_t j = e.hash & mask;; j = (j + 1) & mask) {
          uint64_t slot = 0;
          if (slots[j].compare_exchange_strong(slot, uint64_t(e.hash) << 32 | i,
                                               std::memory_order_release,
                                               std::memory_order_relaxed))
            return;
        }
      },
      4096);
}

LLVM_ATTRIBUTE_ALWAYS_INLINE uint32_t
StringTable::insert(const uint8_t *data, uint32_t size, uint32_t hash, Pos pos,
                    bool &isFirst) {
  Block &block = blocks[threadIndex];
  for (uint32_t j = hash & mask;; j = (j + 1) & mask) {
    uint64_t slot = slots[j].load(std::memory_order_acquire);
    if (!slot) {
      if (block.cur == block.end) {
        block.cur = next.fetch_add(blockSize, std::memory_order_relaxed);
        block.end = std::min(block.cur + blockSize, capacity);
        if (block.cur >= capacity) {
          block = {};
          return 0;
        }
      }
      Entry &e = entries[block.cur];
      e.data = data;
      e.size = size;
      e.hash = hash;
      e.first.store(pos, std::memory_order_relaxed);
      if (slots[j].compare_exchange_strong(
              slot, uint64_t(hash) << 32 | block.cur, std::memory_order_acq_rel,
              std::memory_order_acquire)) {
        isFirst = true;
        return block.cur++;
      }
      // Another thread took the slot; the entry is used for the next string.
      e.data = nullptr;
    }
    if (slot >> 32 != hash)
      continue;
    Entry &e = entries[uint32_t(slot)];
    if (e.size != size || memcmp(e.data, data, size) != 0)
      continue;
    Pos first = e.first.load(std::memory_order_relaxed);
    while (pos < first)
      if (e.first.compare_exchange_weak(first, pos,
                                        std::memory_order_relaxed)) {
        isFirst = true;
        break;
      }
    return uint32_t(slot);
  }
}

void MergeSyntheticSection::merge() {
  // A piece that was the first occurrence of its string when it was inserted.
  // One of an earlier section may have been inserted since.
  struct Candidate {
    StringTable::Pos pos;
    uint32_t number;
  };
  struct alignas(64) Chunk {
    // The next section and piece to insert, and the end.
    uint32_t sec, endSec, piece = 0;
    ArenaVec<Candidate> candidates;
    // Per shard: the number and the size of the chunk's strings, then where
    // they go.
    std::array<uint32_t, numShards> count;
    std::array<uint64_t, numShards> off;
  };
  // Without pieces yet, guess: debug strings have many duplicates.
  StringTable table(ctx, numPieces ? numPieces * 3 / 4 : inputSize / 1024);

  const size_t numSections = sections.size();
  SmallVector<Chunk, 0> chunks(
      isLarge() ? std::min({numSections, size_t(inputSize >> 14),
                            size_t(64) * ctx.pool.threadCount()})
                : 1);
  for (size_t i = 0, n = chunks.size(); i != n; ++i) {
    chunks[i].sec = numSections * i / n;
    chunks[i].endSec = numSections * (i + 1) / n;
  }

  // Inserts the pieces of a chunk; false if the table is full.
  auto insert = [&](Chunk &c) {
    struct Item {
      const uint8_t *data;
      uint32_t size;
      uint32_t hash;
      uint32_t piece;
      const StringTable::Entry *guess;
    };
    for (; c.sec != c.endSec; ++c.sec, c.piece = 0) {
      MergeInputSection *sec = sections[c.sec];
      if (!sec->pieces)
        sec->splitIntoPieces();
      const uint8_t *data = sec->content().data();
      SectionPiece *pieces = sec->pieces;
      for (uint32_t i = c.piece, e = sec->numPieces; i != e;) {
        // In batches, to have the misses of a table lookup overlap.
        constexpr uint32_t batchSize = 16;
        Item items[batchSize];
        uint32_t n = 0;
        for (; i != e && n != batchSize; ++i) {
          if (!pieces[i].live) {
            pieces[i].id = 0;
            continue;
          }
          uint32_t begin = pieces[i].inputOff;
          uint32_t size = pieces[i + 1].inputOff - begin;
          table.prefetch(pieces[i].id);
          __builtin_prefetch(data + begin);
          items[n++] = {data + begin, size, pieces[i].id, i, nullptr};
        }
        for (Item &it : MutableArrayRef(items, n))
          if ((it.guess = table.guess(it.hash)))
            __builtin_prefetch(it.guess);
        for (Item &it : MutableArrayRef(items, n))
          if (it.guess)
            __builtin_prefetch(it.guess->data);
        for (Item &it : MutableArrayRef(items, n)) {
          StringTable::Pos pos =
              uint64_t(c.sec) << 32 | pieces[it.piece].inputOff;
          bool isFirst = false;
          uint32_t number =
              table.insert(it.data, it.size, it.hash, pos, isFirst);
          if (!number) {
            c.piece = it.piece;
            return false;
          }
          pieces[it.piece].id = number;
          if (isFirst)
            c.candidates.push_back({pos, number});
        }
      }
    }
    return true;
  };
  for (;;) {
    std::atomic<bool> full = false;
    parallelForEach(ctx, chunks, [&](Chunk &c) {
      if (!insert(c))
        full.store(true, std::memory_order_relaxed);
    });
    if (!full)
      break;
    table.grow();
  }

  // Lay out the shards, each in the order of the first occurrences.
  const uint64_t align = addralign();
  auto forEachString = [&](Chunk &c, auto fn) {
    for (const Candidate &s : c.candidates) {
      const StringTable::Entry &e = table.entries[s.number];
      if (e.first.load(std::memory_order_relaxed) == s.pos)
        fn(s.number, e, getShardId(e.hash));
    }
  };
  parallelForEach(ctx, chunks, [&](Chunk &c) {
    c.count = {};
    c.off = {};
    forEachString(c, [&](uint32_t, const StringTable::Entry &e, size_t shard) {
      ++c.count[shard];
      c.off[shard] += alignToPowerOf2(e.size, align);
    });
  });
  uint32_t numStrings = 0;
  uint64_t off = 0;
  for (size_t i = 0; i != numShards; ++i)
    for (Chunk &c : chunks) {
      numStrings += std::exchange(c.count[i], numStrings);
      off += std::exchange(c.off[i], off);
    }
  strings = {allocN<String>(numStrings), numStrings};
  offsets = allocN<uint64_t>(table.numIds());
  offsets[0] = 0;
  parallelForEach(ctx, chunks, [&](Chunk &c) {
    forEachString(
        c, [&](uint32_t number, const StringTable::Entry &e, size_t shard) {
          offsets[number] = c.off[shard];
          strings[c.count[shard]++] = {c.off[shard], e.data, e.size, number};
          c.off[shard] += alignToPowerOf2(e.size, align);
        });
  });
  if ((flags & SHF_STRINGS) && ctx.arg.optimize >= 2)
    mergeTails();
  else
    // The last string is not padded.
    size = numStrings ? strings.back().off + strings.back().size : 0;
}

// The 8 bytes ending `pos` bytes from the end of a string as a little-endian
// integer, so comparing keys compares the reversed strings; missing bytes are
// 0.
static uint64_t tailKey(const uint8_t *data, size_t len, size_t pos) {
  if (pos >= len)
    return 0;
  size_t r = len - pos;
  if (r >= 8)
    return read64le(data + r - 8);
  uint64_t key = 0;
  for (size_t i = 0; i != r; ++i)
    key |= uint64_t(data[i]) << (8 * (8 - r + i));
  return key;
}

// True if a reversed is greater than b reversed, given that their last `pos`
// bytes are equal; a string follows the strings it is a suffix of.
static bool tailGreater(const String &a, const String &b, size_t pos) {
  const uint8_t *ea = a.data + a.size, *eb = b.data + b.size;
  for (size_t i = pos, n = std::min(a.size, b.size); i < n; ++i) {
    uint8_t ca = ea[-1 - ptrdiff_t(i)], cb = eb[-1 - ptrdiff_t(i)];
    if (ca != cb)
      return ca > cb;
  }
  return a.size > b.size;
}

// llvm::StringTableBuilder's multikeySort: sorts strings whose last `pos`
// bytes are equal by the keys at `pos`, then each run of equal keys at pos + 8.
static void multikeySort(MutableArrayRef<String> vec, size_t pos) {
  for (; vec.size() > 1; pos += 8) {
    for (String &s : vec)
      s.off = tailKey(s.data, s.size, pos);
    if (vec.size() <= 8)
      break;
    std::sort(vec.begin(), vec.end(),
              [](const String &a, const String &b) { return a.off > b.off; });
    // Every key is 0: the strings have run out or have only NULs left.
    if (!vec[0].off)
      break;
    size_t i = 0;
    for (size_t j = 1; j != vec.size(); ++j)
      if (vec[j].off != vec[i].off) {
        multikeySort(vec.slice(i, j - i), pos + 8);
        i = j;
      }
    vec = vec.slice(i);
  }
  std::sort(vec.begin(), vec.end(), [pos](const String &a, const String &b) {
    return a.off != b.off ? a.off > b.off : tailGreater(a, b, pos);
  });
}

// Lays the strings out in llvm::StringTableBuilder's order, which the strings
// alone decide, so that one that ends another shares its bytes.
void MergeSyntheticSection::mergeTails() {
  // The sort is by the last bytes first, greatest first. A counting sort by
  // the last two bytes leaves buckets that are sorted on their own; every
  // string of a string section ends with a zero byte, so the few buckets
  // for another last byte need not be fine.
  constexpr size_t numBuckets = 512;
  auto bucketOf = [](const String &s) -> size_t {
    uint64_t key = tailKey(s.data, s.size, 0);
    return numBuckets - 1 - (key >> 56 ? 256 + (key >> 56) : key >> 48);
  };
  // Per slice and bucket: the number of strings, then where they go.
  const size_t n = strings.size();
  constexpr size_t numSlices = 32;
  auto sliceBegin = [&](size_t i) { return n * i / numSlices; };
  auto *counts = allocN<std::array<uint32_t, numBuckets>>(numSlices);
  parallelFor(ctx, 0, numSlices, [&](size_t i) {
    counts[i] = {};
    for (size_t j = sliceBegin(i); j != sliceBegin(i + 1); ++j)
      ++counts[i][bucketOf(strings[j])];
  });
  SmallVector<std::pair<uint32_t, uint32_t>, 0> buckets;
  uint32_t pos = 0;
  for (size_t b = 0; b != numBuckets; ++b) {
    uint32_t begin = pos;
    for (size_t i = 0; i != numSlices; ++i)
      pos += std::exchange(counts[i][b], pos);
    if (pos - begin > 1)
      buckets.push_back({begin, pos - begin});
  }
  String *order = allocN<String>(n);
  parallelFor(ctx, 0, numSlices, [&](size_t i) {
    for (size_t j = sliceBegin(i); j != sliceBegin(i + 1); ++j)
      order[counts[i][bucketOf(strings[j])]++] = strings[j];
  });
  parallelFor(ctx, 0, buckets.size(), [&](size_t i) {
    multikeySort({order + buckets[i].first, buckets[i].second}, 0);
  });
  strings = {order, n};

  const uint32_t align = addralign();
  uint64_t off = 0;
  StringRef previous;
  constexpr size_t ahead = 8;
  for (size_t i = 0; i != n; ++i) {
    String &s = strings[i];
    if (i + ahead < n)
      __builtin_prefetch(strings[i + ahead].data + strings[i + ahead].size - 1);
    StringRef str(reinterpret_cast<const char *>(s.data), s.size);
    if (previous.ends_with(str) && (off - s.size) % align == 0) {
      s.off = off - s.size;
      // Nothing to write.
      s.size = 0;
      continue;
    }
    s.off = off = alignToPowerOf2(off, align);
    off += s.size;
    previous = str;
  }
  size = off;
  parallelFor(
      ctx, 0, n, [&](size_t i) { offsets[strings[i].number] = strings[i].off; },
      4096);
}

void MergeSyntheticSection::writeTo(uint8_t *buf, size_t task) {
  constexpr size_t ahead = 8;
  for (size_t i = task * stringsPerTask,
              e = std::min(i + stringsPerTask, strings.size());
       i != e; ++i) {
    if (i + ahead < e)
      __builtin_prefetch(strings[i + ahead].data);
    memcpy(buf + strings[i].off, strings[i].data, strings[i].size);
  }
}

// Aligned: the loops lose 2% where the function starts at another offset in a
// cache line.
__attribute__((aligned(64))) void MergeInputSection::splitIntoPieces() {
  Ctx &ctx = file->ctx;
  ArrayRef<uint8_t> data = content();
  const bool live = !(flags & SHF_ALLOC) || !ctx.arg.gcSections;
  const size_t entSize = entsize;
  if (!(flags & SHF_STRINGS)) {
    numPieces = data.size() / entSize;
    pieces = allocN<SectionPiece>(numPieces + 1);
    for (size_t i = 0, j = 0; j != numPieces; i += entSize, ++j)
      pieces[j] = {uint32_t(i), live,
                   uint32_t(xxh3_64bits(data.data() + i, entSize)) >> 1};
    pieces[numPieces] = {uint32_t(size), false, 0};
    return;
  }

  const char *p = reinterpret_cast<const char *>(data.data());
  const char *begin = p, *end = p + data.size();
  auto isNull = [=](const char *b) {
    return std::all_of(b, b + entSize, [](char c) { return c == 0; });
  };
  if (!isNull(end - entSize)) {
    Err(ctx) << this << ": string is not null terminated";
    numPieces = 1;
    pieces = allocN<SectionPiece>(2);
    pieces[0] = {uint32_t(entSize), false, 0};
    pieces[1] = {uint32_t(size), false, 0};
    return;
  }
  // The number of strings is not known in advance: the array grows in place
  // while it is the arena's last object.
  size_t n = 0, capacity = 64;
  pieces = allocN<SectionPiece>(capacity);
  do {
    const char *e = p;
    if (entSize == 1)
      e += strlen(p);
    else
      while (!isNull(e))
        e += entSize;
    if (LLVM_UNLIKELY(n + 1 == capacity)) {
      const size_t sz = capacity * sizeof(SectionPiece);
      if (!arena().resizeLast(pieces, sz, 2 * sz)) {
        SectionPiece *fresh = allocN<SectionPiece>(2 * capacity);
        memcpy(static_cast<void *>(fresh), pieces, n * sizeof(SectionPiece));
        asanPoison(pieces, sz);
        pieces = fresh;
      }
      capacity *= 2;
    }
    pieces[n++] = {uint32_t(p - begin), live,
                   uint32_t(xxh3_64bits(p, e - p)) >> 1};
    p = e + entSize;
  } while (p != end);
  numPieces = n;
  pieces[n] = {uint32_t(size), false, 0};
  arena().resizeLast(pieces, capacity * sizeof(SectionPiece),
                     (n + 1) * sizeof(SectionPiece));

  // Relocations against the section symbol look pieces up by offset: with
  // many pieces, a bucket index (one or two buckets per piece) beats bisecting.
  if (n < 64)
    return;
  indexShift = Log2_64(size / n);
  const uint64_t bucketSize = uint64_t(1) << indexShift;
  const size_t numBuckets = ((size - 1) >> indexShift) + 1;
  // The last piece that starts in a bucket covers the start of the next one.
  offsetIndex = allocN<uint32_t>(numBuckets + 1);
  memset(offsetIndex, 0, (numBuckets + 1) * sizeof(uint32_t));
  for (size_t i = 0; i != n; ++i)
    offsetIndex[(pieces[i].inputOff + bucketSize - 1) >> indexShift] = i;
  for (size_t b = 1; b != numBuckets; ++b)
    offsetIndex[b] = std::max(offsetIndex[b], offsetIndex[b - 1]);
}

// Debug strings: the merge splits them and then has them in cache. Not with
// --strip-debug, where symbols need their pieces and nothing is merged, and
// not if the missing terminator is to be reported.
static bool isSplitByMerge(Ctx &ctx, const InputSection &sec) {
  return (sec.flags & (SHF_ALLOC | SHF_STRINGS)) == SHF_STRINGS &&
         sec.entsize == 1 && ctx.arg.strip == StripPolicy::None &&
         sec.content().back() == 0;
}

void elf::splitSections(Ctx &ctx) {
  TimeTraceScope timeScope("Split sections");
  size_t numObjs = ctx.objectFiles.size();
  parallelForDiags(ctx, 0, numObjs + 1, [&](size_t i) {
    auto *file = i == numObjs ? static_cast<ObjFile *>(ctx.internalFile)
                              : ctx.objectFiles[i];
    InputSection *discarded = ctx.discardedSec;
    for (InputSection *sec : file->getSections()) {
      if (!sec || sec == discarded)
        continue;
      if (sec->kind == InputSection::Merge) {
        if (!isSplitByMerge(ctx, *sec))
          asMerge(sec)->splitIntoPieces();
        file->hasMergeSections = true;
      } else if (sec->kind == InputSection::EHFrame) {
        asEh(sec)->split();
        file->ehSections.push_back(asEh(sec));
      }
    }
  });
}

void elf::resolveMergedSymbols(Ctx &ctx) {
  parallelForEach(ctx, ctx.objectFiles, [](ObjFile *file) {
    if (!file->hasMergeSections)
      return;
    for (Symbol *sym : file->getGlobalSymbols()) {
      if (sym->file != file || !sym->isDefined() || !sym->section ||
          sym->section->kind != InputSection::Merge)
        continue;
      MergeInputSection *ms = asMerge(sym->section);
      // Symbol::getVA handles a section symbol: its addend selects the piece.
      if (!ms->mergedSec || sym->isSection())
        continue;
      sym->value = ms->getParentOffset(sym->value);
      sym->section = ms->mergedSec;
    }
  });
}

void elf::combineEhSections(Ctx &ctx) {
  EhFrameSection &eh = *ctx.in.ehFrame;
  for (ObjFile *file : ctx.objectFiles)
    for (EhInputSection *sec : file->ehSections) {
      eh.p2align = std::max(eh.p2align, sec->p2align);
      eh.sections.push_back(sec);
    }
}

//===--- .eh_frame, .eh_frame_hdr ---===//

EhFrameSection::EhFrameSection(Ctx &ctx)
    : SyntheticSection(ctx, ".eh_frame", SHT_PROGBITS, SHF_ALLOC, 1) {}

void EhFrameSection::finalizeContents() {
  // Uniquify CIEs by their contents and the symbols their relocations
  // refer to.
  struct Cie {
    ArrayRef<uint8_t> data;
    SymRef personality;
    uint64_t hash;
    uint32_t off;
    uint8_t fdeEncoding;
  };
  // What the serial loop below needs of an input section.
  struct Input {
    Cie *cies = nullptr;
    uint64_t fdesSize = 0;
    uint32_t numCies = 0, numFdes = 0;
    bool fdesInSections = true;
  };
  SmallVector<Input, 0> inputs(sections.size());
  parallelFor(ctx, 0, sections.size(), [&](size_t i) {
    EhInputSection &sec = *sections[i];
    sec.parent = parent;
    if (!sec.isLive())
      return;
    Input &in = inputs[i];
    auto &f = *static_cast<const ObjFile *>(sec.file);
    in.numCies = sec.numCies;
    in.cies = allocN<Cie>(sec.numCies);
    sec.cieOutputOffs = allocN<uint32_t>(sec.numCies);
    for (uint32_t j = 0; j != sec.numCies; ++j) {
      const EhSectionPiece &cie = sec.cies[j];
      Cie &key = *new (&in.cies[j]) Cie{sec.data(cie), {}, 0, 0, 0};
      if (cie.firstRelocation != uint32_t(-1))
        key.personality =
            f.getSymbol(sec.rels[cie.firstRelocation].getSymbol());
      key.hash = xxh3_64bits(key.data.data(), key.data.size()) ^
                 uintptr_t(key.personality.key());
    }

    // Live FDEs follow in input order.
    uint32_t size = 0;
    for (uint32_t j = 0; j != sec.numFdes; ++j) {
      EhSectionPiece &fde = sec.fdes[j];
      InputSection *s = isFdeLive(sec, fde);
      if (!s)
        continue;
      const Elf_Rela &rel = sec.rels[fde.firstRelocation];
      uint64_t value = f.getSymbol(rel.getSymbol()).getValue();
      in.fdesInSections &=
          (s->flags & SHF_ALLOC) && value + rel.r_addend <= s->size;
      fde.outputOff = size;
      size += fde.size;
      ++in.numFdes;
    }
    in.fdesSize = size;
  });

  DenseMap<uint64_t, SmallVector<Cie, 0>> cieMap;
  uint64_t off = 0;
  for (size_t i = 0, e = sections.size(); i != e; ++i) {
    for (uint32_t j = 0; j != inputs[i].numCies; ++j) {
      Cie &key = inputs[i].cies[j];
      EhSectionPiece &cie = sections[i]->cies[j];
      SmallVector<Cie, 0> &v = cieMap[key.hash];
      auto it = elf::find_if(v, [&](const Cie &c) {
        return c.personality == key.personality &&
               c.data.size() == key.data.size() &&
               memcmp(c.data.data(), key.data.data(), key.data.size()) == 0;
      });
      if (it == v.end()) {
        key.off = cie.outputOff = off;
        off += cie.size;
        key.fdeEncoding = getFdeEncoding(*sections[i], cie);
        uint8_t enc = key.fdeEncoding & 0x70;
        if (enc != DW_EH_PE_absptr && enc != DW_EH_PE_pcrel)
          Err(ctx) << "unknown FDE size encoding";
        it = v.insert(v.end(), key);
      }
      // A CIE is parsed once; its duplicates take the encoding from it.
      sections[i]->cieOutputOffs[j] = it->off;
      cie.fdeEncoding = it->fdeEncoding;
    }
  }
  firstFdes.reserve(sections.size());
  for (size_t i = 0, e = sections.size(); i != e; ++i) {
    sections[i]->fdesOff = off;
    off += inputs[i].fdesSize;
    firstFdes.push_back(numFdes);
    numFdes += inputs[i].numFdes;
    fdesInSections &= inputs[i].fdesInSections;
  }

  // The LSB standard does not allow a .eh_frame section with zero
  // Call Frame Information records. glibc unwind-dw2-fde.c
  // classify_object_over_fdes expects there is a CIE record length 0 as a
  // terminator. Thus we add one unconditionally.
  off += 4;

  this->size = off;
}

static void writeEhRecords(Ctx &ctx, EhInputSection *sec, uint8_t *buf) {
  for (uint32_t i = 0; i != sec->numCies; ++i)
    if (const EhSectionPiece &cie = sec->cies[i]; cie.outputOff != uint32_t(-1))
      memcpy(buf + cie.outputOff, sec->data(cie).data(), cie.size);
  for (uint32_t i = 0; i != sec->numFdes; ++i) {
    const EhSectionPiece &fde = sec->fdes[i];
    if (fde.outputOff == uint32_t(-1))
      continue;
    const size_t off = sec->fdesOff + fde.outputOff;
    memcpy(buf + off, sec->data(fde).data(), fde.size);

    // FDE's second word should have the offset to an associated CIE.
    // Write it.
    write32(ctx, buf + off + 4, off + 4 - sec->cieOutputOffs[fde.cie]);
  }
}

void EhFrameSection::writeTo(uint8_t *buf, size_t task) {
  // The terminator: a CIE of length 0.
  if (task == 0)
    write32le(buf + size - 4, 0);
  EhFrameHeader *hdr = ctx.in.ehFrameHdr;
  for (size_t s = task * sectionsPerTask,
              end = std::min(s + sectionsPerTask, sections.size());
       s != end; ++s) {
    EhInputSection *sec = sections[s];
    writeEhRecords(ctx, sec, buf);
    // Apply relocations to CIE personality pointers, FDE initial_location
    // fields, and LSDA pointers.
    ctx.target->relocateEh(*sec, buf);
    if (hdr)
      hdr->fillFdeTable(s);
  }
}

EhFrameHeader::EhFrameHeader(Ctx &ctx)
    : SyntheticSection(ctx, ".eh_frame_hdr", SHT_PROGBITS, SHF_ALLOC, 4) {}

bool EhFrameHeader::isNeeded() const {
  return isLive() && ctx.in.ehFrame->isNeeded();
}

void EhFrameHeader::finalizeContents() {
  // Compute size: 4-byte header + eh_frame_ptr + fde_count + FDE table.
  // Initially `large` is false; updateAllocSize may set it to true if addresses
  // exceed the 32-bit range, then call finalizeContents again.
  size_t numFdes = ctx.in.ehFrame->numFdes;
  size = 4 + (large ? 8 : 4) + 4 + numFdes * (large ? 16 : 8);
  if (!fdeTable)
    fdeTable = allocN<FdeData>(numFdes);
}

// Call fn with the .eh_frame order index, pcRel and fdeVARel of each live FDE
// of .eh_frame's input section i that is not zero-range. pcRel and fdeVARel
// are relative to .eh_frame_hdr's VA.
template <class Fn> void EhFrameHeader::forEachFde(size_t i, Fn fn) {
  EhFrameSection &ehFrame = *ctx.in.ehFrame;
  uint64_t hdrVA = getVA();
  uint64_t ehFrameVA = ehFrame.parent->addr;
  EhInputSection *sec = ehFrame.sections[i];
  auto &f = *static_cast<const ObjFile *>(sec->file);
  // RISC-V: zero bytes may be relocated to a range.
  const bool relocatedRange = ctx.arg.emachine == EM_RISCV;
  size_t j = ehFrame.firstFdes[i];
  for (uint32_t k = 0; k != sec->numFdes; ++k) {
    const EhSectionPiece &fde = sec->fdes[k];
    if (fde.outputOff == uint32_t(-1))
      continue;
    size_t idx = j++;
    // Discard zero-range FDE, otherwise it would displace the FDE of the
    // next function, which shares its address.
    if (uint8_t enc = sec->cies[fde.cie].fdeEncoding;
        hasZeroPcRange(*sec, fde, enc) &&
        (!relocatedRange || hasZeroRelocatedPcRange(*sec, fde, enc)))
      continue;
    // The FDE has passed `isFdeLive`, so the first relocation's symbol is a
    // live Defined.
    const Elf_Rela &reloc = sec->rels[fde.firstRelocation];
    int64_t pcRel =
        getRelocSymVA(f, reloc.getSymbol(), 0) + reloc.r_addend - hdrVA;
    int64_t fdeVARel = ehFrameVA + sec->fdesOff + fde.outputOff - hdrVA;
    fn(idx, pcRel, fdeVARel);
  }
}

void EhFrameHeader::fillFdeTable(size_t i) {
  if (!fdeTable || !parent)
    return;
  EhFrameSection &ehFrame = *ctx.in.ehFrame;
  size_t end = i + 1 == ehFrame.sections.size() ? ehFrame.numFdes
                                                : ehFrame.firstFdes[i + 1];
  std::fill(fdeTable + ehFrame.firstFdes[i], fdeTable + end,
            FdeData{INT64_MAX, 0});
  forEachFde(i, [&](size_t idx, int64_t pcRel, int64_t fdeVARel) {
    fdeTable[idx] = {pcRel, fdeVARel};
  });
}

bool EhFrameHeader::updateAllocSize() {
  // This is called after `finalizeSynthetic`, so in the typical case without
  // .relr.dyn, this function will not change the size and assignAddresses
  // will not need another iteration.
  EhFrameSection *ehFrame = ctx.in.ehFrame;

  // Determine if 64-bit encodings are needed. Not if the allocated sections
  // span less than 2^31 and every FDE is for an address in a section.
  std::atomic<bool> newLarge = !isInt<32>(ehFrame->parent->addr - getVA() - 4);
  uint64_t minVA = UINT64_MAX, maxVA = 0;
  for (const OutputSection *os : ctx.outputSections)
    if (os->flags & SHF_ALLOC) {
      minVA = std::min(minVA, os->addr);
      maxVA = std::max(maxVA, os->addr + os->size());
    }
  if (maxVA - minVA > uint64_t(INT32_MAX) || !ehFrame->fdesInSections)
    parallelFor(ctx, 0, ehFrame->sections.size(), [&](size_t i) {
      forEachFde(i, [&](size_t, int64_t pcRel, int64_t fdeVARel) {
        if (!isInt<32>(pcRel) || !isInt<32>(fdeVARel))
          newLarge.store(true, std::memory_order_relaxed);
      });
    });
  large = newLarge;

  // Compute size.
  size_t oldSize = size;
  finalizeContents();

  // Don't allow the section to shrink; otherwise the size of the section can
  // oscillate infinitely.
  if (size < oldSize)
    size = oldSize;

  return size != oldSize;
}

// The table holds the FDEs sorted by PC. Usually there is only one FDE at an
// address, but there can be more than one FDEs pointing to the address. Keep
// the first in .eh_frame.
void EhFrameHeader::writeTo(uint8_t *buf, size_t) {
  EhFrameSection &ehFrame = *ctx.in.ehFrame;
  // No write task of .eh_frame has run if it has no file contents.
  if (!ehFrame.parent->loc || ehFrame.parent->type == SHT_NOBITS)
    parallelFor(ctx, 0, ehFrame.sections.size(),
                [&](size_t i) { fillFdeTable(i); });

  // Stable sort by PC. The entries usually form ascending runs, so merge
  // adjacent runs pairwise.
  MutableArrayRef<FdeData> fdes(fdeTable, ehFrame.numFdes);
  auto less = [](const FdeData &a, const FdeData &b) {
    return a.pcRel < b.pcRel;
  };
  SmallVector<size_t, 0> runs = {0};
  for (size_t i = 1, e = fdes.size(); i < e; ++i)
    if (less(fdes[i], fdes[i - 1]))
      runs.push_back(i);
  runs.push_back(fdes.size());
  const size_t numRuns = runs.size() - 1;
  auto at = [&](size_t r) { return fdes.begin() + runs[std::min(r, numRuns)]; };
  for (size_t w = 1; w < numRuns; w *= 2)
    parallelFor(
        ctx, 0, (numRuns + 2 * w - 1) / (2 * w),
        [&](size_t i) {
          size_t r = i * 2 * w;
          std::inplace_merge(at(r), at(r + w), at(r + 2 * w), less);
        },
        std::max<size_t>(64 / w, 1));
  size_t n = std::unique(fdes.begin(), fdes.end(),
                         [](const FdeData &a, const FdeData &b) {
                           return a.pcRel == b.pcRel;
                         }) -
             fdes.begin();
  // The entries of zero-range FDEs sort last.
  if (n && fdes[n - 1].pcRel == INT64_MAX)
    --n;

  int64_t ehFramePtr = ehFrame.parent->addr - getVA() - 4;
  auto writeField = [&](uint8_t *buf, uint64_t val) {
    large ? write64(ctx, buf, val) : write32(ctx, buf, val);
  };
  // version
  buf[0] = 1;
  // eh_frame_ptr_enc
  buf[1] = DW_EH_PE_pcrel | (large ? DW_EH_PE_sdata8 : DW_EH_PE_sdata4);
  // fde_count_enc
  buf[2] = DW_EH_PE_udata4;
  // table_enc
  buf[3] = DW_EH_PE_datarel | (large ? DW_EH_PE_sdata8 : DW_EH_PE_sdata4);
  buf += 4;
  writeField(buf, ehFramePtr);
  buf += large ? 8 : 4;
  write32(ctx, buf, n);
  buf += 4;
  const size_t entSize = large ? 16 : 8;
  parallelFor(
      ctx, 0, n,
      [&](size_t i) {
        assert(large || isInt<32>(fdes[i].pcRel));
        writeField(buf + i * entSize, fdes[i].pcRel);
        writeField(buf + i * entSize + entSize / 2, fdes[i].fdeVARel);
      },
      4096);
}

void elf::createSyntheticSections(Ctx &ctx) {
  auto add = [&](auto *sec) {
    ctx.syntheticSections.push_back(sec);
    return sec;
  };

  if (ctx.arg.zSectionHeader)
    ctx.in.shStrTab = make<StringTableSection>(ctx, ".shstrtab");

  ctx.out.programHeaders = make<OutputSection>(ctx, "", 0, SHF_ALLOC);
  ctx.out.programHeaders->addralign = ctx.arg.wordsize;

  if (ctx.arg.strip != StripPolicy::All) {
    ctx.in.strTab = make<StringTableSection>(ctx, ".strtab");
    ctx.in.symTab = make<SymbolTableSection>(ctx, *ctx.in.strTab);
    ctx.in.symTabShndx = make<SymtabShndxSection>(ctx);
  }

  ctx.in.bss = add(make<BssSection>(ctx, ".bss", 0, 1));
  // If there is a SECTIONS command and a .data.rel.ro section name use name
  // .data.rel.ro.bss so that we match in the .data.rel.ro output section.
  // This makes sure our relro is contiguous.
  bool hasDataRelRo = ctx.script->hasSectionsCommand &&
                      ctx.script->findOutputDesc(".data.rel.ro");
  ctx.in.bssRelRo = add(make<BssSection>(
      ctx, hasDataRelRo ? ".data.rel.ro.bss" : ".bss.rel.ro", 0, 1));

  // lld's initTargetSpecificSections.
  if (ctx.arg.emachine == EM_PPC64) {
    ctx.in.ppc64LongBranchTarget = add(make<PPC64LongBranchTargetSection>(ctx));
  }

  if (ctx.arg.emachine == EM_ARM) {
    ctx.in.armCmseSGSection = add(createArmCmseSGSection(ctx));
  }
  if (ctx.arg.emachine == EM_PPC) {
    ctx.in.ppc32Got2 = add(createPPC32Got2Section(ctx));
  }

  if ((ctx.arg.emachine == EM_386 || ctx.arg.emachine == EM_X86_64) &&
      (ctx.arg.andFeatures & GNU_PROPERTY_X86_FEATURE_1_IBT)) {
    ctx.in.ibtPlt = add(make<IBTPltSection>(ctx));
  }

  const char *relaDynName = ctx.arg.isRela ? ".rela.dyn" : ".rel.dyn";

  if (ctx.arg.buildId != BuildIdKind::None) {
    ctx.in.buildId = add(make<BuildIdSection>(ctx));
  }

  // dynSymTab is always present to simplify several finalizeSections
  // functions.
  ctx.in.dynStrTab = make<StringTableSection>(ctx, ".dynstr", true);
  ctx.in.dynSymTab = make<DynSymbolTableSection>(ctx, *ctx.in.dynStrTab);
  ctx.in.dynamic = make<DynamicSection>(ctx);
  // A relocatable output has none of the dynamic or .eh_frame sections: the
  // ones other passes consult stay unplaced.
  const bool relocatable = ctx.arg.relocatable;

  if (!relocatable && hasMemtag(ctx)) {
    if (ctx.arg.memtagAndroidNote) {
      ctx.in.memtagAndroidNote = add(make<MemtagAndroidNote>(ctx));
    }
    if (canHaveMemtagGlobals(ctx)) {
      ctx.in.memtagGlobalDescriptors = add(make<MemtagGlobalDescriptors>(ctx));
    }
  }

  if (ctx.arg.androidPackDynRelocs)
    ctx.in.relaDyn = make<AndroidPackedRelocationSection>(ctx, relaDynName);
  else
    ctx.in.relaDyn = make<RelocationSection>(ctx, relaDynName);

  if (ctx.hasDynsym) {
    add(ctx.in.dynSymTab);

    ctx.in.verSym = add(make<VersionTableSection>(ctx));

    if (!namedVersionDefs(ctx).empty()) {
      ctx.in.verDef = add(make<VersionDefinitionSection>(ctx));
    }

    ctx.in.verNeed = add(make<VersionNeedSection>(ctx));

    if (ctx.arg.gnuHash) {
      ctx.in.gnuHashTab = add(make<GnuHashTableSection>(ctx));
    }

    if (ctx.arg.sysvHash) {
      ctx.in.hashTab = add(make<HashTableSection>(ctx));
    }

    add(ctx.in.dynamic);
    add(ctx.in.dynStrTab);
  }
  if (!relocatable)
    add(ctx.in.relaDyn);

  if (ctx.arg.relrPackDynRelocs && !relocatable) {
    ctx.in.relrDyn = add(make<RelrSection>(ctx));
    // As lld, for every target: only AArch64 PAuth relocations go here.
    ctx.in.relrAuthDyn = add(make<RelrSection>(ctx, /*isAArch64Auth=*/true));
  }

  if (ctx.arg.ehFrameHdr && !relocatable) {
    ctx.in.ehFrameHdr = add(make<EhFrameHeader>(ctx));
  }
  ctx.in.ehFrame = make<EhFrameSection>(ctx);
  if (!relocatable)
    add(ctx.in.ehFrame);
  // This section replaces all the individual .ARM.exidx InputSections.
  if (ctx.arg.emachine == EM_ARM && !relocatable) {
    ctx.in.armExidx = add(make<ARMExidxSyntheticSection>(ctx));
  }

  if (!ctx.arg.packageMetadata.empty() && !relocatable)
    add(make<PackageMetadataNote>(ctx));

  ctx.in.got = add(make<GotSection>(ctx));
  ctx.in.gotPlt = add(make<GotPltSection>(ctx));
  ctx.in.igotPlt = add(make<IgotPltSection>(ctx));
  // Add .relro_padding if DATA_SEGMENT_RELRO_END is used; otherwise, add the
  // section in the absence of PHDRS/SECTIONS commands.
  if (ctx.arg.zRelro &&
      ((!ctx.script->hasPhdrsCommands() && !ctx.script->hasSectionsCommand) ||
       ctx.script->seenRelroEnd)) {
    ctx.in.relroPadding = add(make<SyntheticSection>(
        ctx, ".relro_padding", SHT_NOBITS, SHF_ALLOC | SHF_WRITE, 1));
  }

  // _GLOBAL_OFFSET_TABLE_ is defined relative to either .got.plt or .got. Treat
  // it as a relocation and ensure the referenced section is created.
  if (ctx.sym.globalOffsetTable) {
    if (ctx.target->gotBaseSymInGotPlt)
      ctx.in.gotPlt->hasGotPltOffRel = true;
    else
      ctx.in.got->hasGotOffRel = true;
  }

  // We always need to add rel[a].plt to output if it has entries.
  // Even for static linking it can contain R_[*]_IRELATIVE relocations.
  ctx.in.relaPlt = add(make<RelocationSection>(
      ctx, ctx.arg.isRela ? ".rela.plt" : ".rel.plt"));

  ctx.in.plt = add(make<PltSection>(ctx));
  ctx.in.iplt = add(make<IpltSection>(ctx));

  if (ctx.arg.andFeatures || ctx.aarch64PauthAbiCoreInfo)
    add(make<GnuPropertySection>(ctx));

  // Made by the driver, before --gc-sections drops the dead sections.
  if (ctx.in.debugNames)
    add(ctx.in.debugNames);
  if (ctx.in.gdbIndex)
    add(ctx.in.gdbIndex);

  // .note.GNU-stack is always added when we are creating a re-linkable
  // object file.
  if (relocatable)
    add(make<SyntheticSection>(ctx, ".note.GNU-stack", SHT_PROGBITS, 0, 1));

  if (ctx.in.symTab) {
    ctx.in.symTab->numEarlyLocals = ctx.in.symTab->syntheticLocals.size();
    add(ctx.in.symTab);
  }
  if (ctx.in.symTabShndx)
    add(ctx.in.symTabShndx);
  if (ctx.in.shStrTab)
    add(ctx.in.shStrTab);
  if (ctx.in.strTab)
    add(ctx.in.strTab);
}
