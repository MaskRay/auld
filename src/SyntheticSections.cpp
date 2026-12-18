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

  auto *shdrs = allocN<Elf_Shdr>(n);
  memset(static_cast<void *>(shdrs), 0, sizeof(Elf_Shdr) * n);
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

RelroPaddingSection::RelroPaddingSection(Ctx &ctx)
    : SyntheticSection(ctx, ".relro_padding", SHT_NOBITS, SHF_ALLOC | SHF_WRITE,
                       1) {}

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
  return hasGotOffRel || hasDeferredEntries ||
         entries.size() > ctx.target->gotHeaderEntriesNum;
}

template <bool BE> void GotSection::writeEntries(uint8_t *buf) {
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
      v = elf::getVA(ctx, e);
      break;
    case GotEntry::GdOffset:
      v = elf::getVA(ctx, e) - ctx.target->gdOffsetBias;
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
      writeE<uint32_t, BE>(buf, v);
      buf += 4;
      continue;
    }
    writeE<uint64_t, BE>(buf, v);
    buf += 8;
  }
}

void GotSection::writeTo(uint8_t *buf, size_t) {
  // On PPC64 .got may be needed but empty. Skip the write.
  if (size == 0)
    return;
  invokeOnByteOrder(ctx, [&](auto be) { writeEntries<be>(buf); });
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

void GotPltSection::addEntry(Symbol &sym) {
  entries.push_back(&sym);
  size = (ctx.target->gotPltHeaderEntriesNum + entries.size()) *
         ctx.target->gotEntrySize;
}

void GotPltSection::writeTo(uint8_t *buf, size_t) {
  ctx.target->writeGotPltHeader(buf);
  buf += ctx.target->gotPltHeaderEntriesNum * ctx.target->gotEntrySize;
  for (const Symbol *b : entries) {
    ctx.target->writeGotPlt(buf, *b);
    buf += ctx.target->gotEntrySize;
  }
}

bool GotPltSection::isNeeded() const {
  // We need to emit GOTPLT even if it's empty if there's a relocation relative
  // to it.
  return !entries.empty() || hasGotPltOffRel;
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

void IgotPltSection::addEntry(Symbol &sym) {
  entries.push_back(&sym);
  size = entries.size() * ctx.target->gotEntrySize;
}

void IgotPltSection::writeTo(uint8_t *buf, size_t) {
  // An entry is its IRELATIVE's addend, the resolver: written under
  // --apply-dynamic-relocs, on i386 and ARM always, on PowerPC never.
  const bool word32 = ctx.target->gotEntrySize == 4;
  if ((!ctx.arg.writeAddends && ctx.arg.emachine != EM_386 &&
       ctx.arg.emachine != EM_IAMCU && ctx.arg.emachine != EM_ARM) ||
      ctx.arg.emachine == EM_PPC || ctx.arg.emachine == EM_PPC64)
    return;
  for (const Symbol *b : entries) {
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

unsigned StringTableSection::addString(StringRef s, bool hashIt) {
  if (hashIt) {
    auto r = stringMap.try_emplace(CachedHashStringRef(s), size);
    if (!r.second)
      return r.first->second;
  }
  if (s.empty())
    return 0;
  unsigned ret = this->size;
  this->size = this->size + s.size() + 1;
  strings.push_back(s);
  return ret;
}

unsigned StringTableSection::addGap(size_t n,
                                    void (*write)(void *, uint8_t *, size_t),
                                    void *arg, size_t numTasks) {
  unsigned ret = this->size;
  if (n) {
    this->size = this->size + n;
    strings.push_back(StringRef(nullptr, n));
    gapWrite = write;
    gapArg = arg;
    gapTasks = numTasks;
  }
  return ret;
}

void StringTableSection::writeTo(uint8_t *buf, size_t task) {
  if (task)
    return gapWrite(gapArg, buf, task - 1);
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

// Calls f(std::bool_constant<Arm>) for an EM_ARM output or not: keepLocal
// tests the machine once per loop, not once per symbol.
template <class F> static void invokeOnArm(Ctx &ctx, F f) {
  if (LLVM_UNLIKELY(ctx.arg.emachine == EM_ARM))
    f(std::true_type());
  else
    f(std::false_type());
}

// lld's includeInSymtab and shouldKeepInSymtab for local symbol `i` of `f`:
// true if it is copied to .symtab. Arm: the output is EM_ARM.
template <bool Arm>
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
  if (Arm && sec && sec->type == SHT_ARM_EXIDX)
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

static constexpr size_t symChunkSize = 4096;
static constexpr size_t symFilesPerTask = 8;

// Counts in parallel over files and symbol chunks, then assigns indices and
// name offsets serially: lld's addSymbol order decides .strtab, its
// sortSymTabSymbols the order of .symtab.
void SymbolTableSection::addSymbols() {
  size_t numFiles = ctx.objectFiles.size();
  fileLocals = allocN<FileLocals>(numFiles);
  invokeOnArm(ctx, [&](auto arm) {
    parallelFor(ctx, 0, numFiles, [&](size_t i) {
      const ObjFile &f = *ctx.objectFiles[i];
      FileLocals fl{};
      ArrayRef<Elf_Sym> syms = f.getELFSyms();
      for (uint32_t j = 1, e = f.getFirstGlobal(); j < e; ++j) {
        const Elf_Sym &es = syms[j];
        if (!keepLocal<arm>(ctx, f, j, es))
          continue;
        ++fl.numSyms;
        if (size_t n = strlen(f.getLocalName(es).data()))
          fl.strSize += n + 1;
        fl.hasSttFile |= es.getType() == STT_FILE;
      }
      // For -r, synthesize an STT_FILE named after the input file for an input
      // that contributes local symbols but no STT_FILE.
      if (ctx.arg.relocatable && ctx.arg.discard != DiscardPolicy::All &&
          fl.numSyms && !fl.hasSttFile) {
        fl.synthFile = true;
        ++fl.numSyms;
        if (size_t n = getSynthFileName(f).size())
          fl.strSize += n + 1;
      }
      fileLocals[i] = fl;
    });
  });

  bool hasSttFile = false;
  for (size_t i = 0; i != numFiles; ++i)
    hasSttFile |= fileLocals[i].hasSttFile;
  for (Symbol *sym : syntheticLocals)
    hasSttFile |= sym->isFile();

  // Now that we have defined all possible global symbols including linker-
  // synthesized ones. Visit all symbols to give the finishing touches.
  ArrayRef<Symbol *> syms = ctx.symtab->getSymbols();
  numChunks = (syms.size() + symChunkSize - 1) / symChunkSize;
  chunks = allocN<GlobalChunk>(numChunks);
  const bool relocatable = ctx.arg.relocatable;
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    GlobalChunk gc{};
    size_t begin = c * symChunkSize;
    for (Symbol *sym :
         syms.slice(begin, std::min(symChunkSize, syms.size() - begin))) {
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
      if (uint32_t n = sym->getName().size())
        gc.strSize += n + 1;
    }
    chunks[c] = std::move(gc);
  });

  // .strtab: the early synthetic locals, the files' locals, the other
  // synthetic locals, then the globals.
  uint32_t earlyStrOff = 1, strOff = 1;
  for (Symbol *sym : ArrayRef(syntheticLocals).take_front(numEarlyLocals))
    if (uint32_t n = sym->getName().size())
      strOff += n + 1;
  for (size_t i = 0; i != numFiles; ++i) {
    fileLocals[i].strOff = strOff;
    strOff += fileLocals[i].strSize;
  }
  // The section symbols were added before the relocation scan.
  for (auto &p : sectionSymbols)
    extras.push_back({p.first, 0, 0});
  for (size_t i = 0; i != syntheticLocals.size(); ++i) {
    Symbol *sym = syntheticLocals[i];
    uint32_t &off = i < numEarlyLocals ? earlyStrOff : strOff;
    extras.push_back({sym, 0, sym->getName().empty() ? 0 : off});
    if (uint32_t n = sym->getName().size())
      off += n + 1;
  }
  size_t numLocalized = 0;
  for (size_t c = 0; c != numChunks; ++c) {
    chunks[c].strOff = strOff;
    strOff += chunks[c].strSize;
    numLocalized += chunks[c].numLocal;
  }
  strTabSec.size = strOff;

  synthSttFile = hasSttFile && numLocalized;
  if (!synthSttFile)
    for (size_t c = 0; c != numChunks; ++c)
      for (auto [sym, off] : chunks[c].localized)
        extras.push_back(
            {sym, 0, sym->getName().empty() ? 0 : chunks[c].strOff + off});
  symbolsAdded = true;
  assignIndices();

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
  // The extras of a file follow its own locals; a file without locals of
  // its own gets a group behind those of the files that have some.
  DenseMap<const InputFile *, uint32_t> fileIndex;
  if (!grouped.empty())
    for (size_t i = 0; i != numFiles; ++i)
      if (fileLocals[i].numSyms)
        fileIndex[ctx.objectFiles[i]] = i;
  SmallVector<uint32_t, 0> extraCounts(numFiles);
  auto addToGroup = [&](Extra &e) {
    auto [it, inserted] =
        fileIndex.try_emplace(e.sym->file, uint32_t(extraCounts.size()));
    if (inserted)
      extraCounts.push_back(0);
    e.index = extraCounts[it->second]++;
  };
  // The early synthetic locals lead their group, which leads all groups.
  const size_t firstEarly = sectionSymbols.size();
  for (Extra &e : grouped.slice(firstEarly, numEarlyLocals))
    addToGroup(e);
  for (Extra &e : grouped.slice(0, firstEarly))
    addToGroup(e);
  for (Extra &e : grouped.slice(firstEarly + numEarlyLocals))
    addToGroup(e);
  uint32_t index = 1;
  SmallVector<uint32_t, 0> extraStart(extraCounts.size());
  size_t earlyGroup = numEarlyLocals
                          ? fileIndex[syntheticLocals[0]->file]
                          : extraCounts.size();
  if (earlyGroup != extraCounts.size()) {
    extraStart[earlyGroup] = index;
    index += extraCounts[earlyGroup];
  }
  for (size_t i = 0; i != extraCounts.size(); ++i) {
    if (i < numFiles) {
      fileLocals[i].firstIndex = index;
      index += fileLocals[i].numSyms;
    }
    if (i == earlyGroup)
      continue;
    extraStart[i] = index;
    index += extraCounts[i];
  }
  for (Extra &e : grouped)
    e.index += extraStart[fileIndex[e.sym->file]];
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
  numSymbols = index;
  size = numSymbols * entsize;
  if (ctx.in.symTabShndx)
    ctx.in.symTabShndx->size = numSymbols * 4;
}

void SymbolTableSection::finalizeLateLocals() {
  if (!numLateLocals)
    return;
  assignIndices();
  if (ctx.arg.copyRelocs && ctx.arg.branchToBranch)
    for (const Extra &e : ArrayRef(extras).slice(extras.size() - numLateLocals))
      lateLocalIndices[e.sym] = e.index;
}

void SymbolTableSection::finalizeContents() {
  if (OutputSection *sec = strTabSec.parent)
    parent->link = sec->sectionIndex;
  parent->info = firstGlobal;
  if (ctx.arg.copyRelocs)
    assignSymbolIndices();
}

// lld's getSymbolIndex for every symbol a copied relocation may refer to,
// computed once: per file in parallel, the globals through ctx.symAux.
void SymbolTableSection::assignSymbolIndices() {
  for (size_t i = 0; i != sectionSymbols.size(); ++i)
    sectionSymbols[i].second->sectionSymIndex = extras[i].index;

  // Give the symbols of .symtab without a ctx.symAux entry one (count, then
  // assign, in chunks): auxToIndex[auxIdx] is the .symtab index.
  ArrayRef<Symbol *> syms = ctx.symtab->getSymbols();
  SmallVector<uint32_t, 0> newAux(numChunks + 1);
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    uint32_t count = 0;
    size_t begin = c * symChunkSize;
    for (Symbol *sym :
         syms.slice(begin, std::min(symChunkSize, syms.size() - begin)))
      count += keepGlobal(ctx, *sym) && sym->auxIdx == 0;
    newAux[c + 1] = count;
  });
  uint32_t next = ctx.symAux.size();
  for (size_t c = 0; c != numChunks; ++c) {
    uint32_t count = newAux[c + 1];
    newAux[c] = next;
    next += count;
  }
  ctx.symAux.resize(next);
  uint32_t *auxToIndex = allocN<uint32_t>(next);
  memset(auxToIndex, 0, sizeof(uint32_t) * next);
  std::atomic<bool> hasSectionGlobal{false};
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    const GlobalChunk &gc = chunks[c];
    uint32_t aux = newAux[c];
    uint32_t localIndex = gc.firstLocalIndex;
    uint32_t globalIndex = gc.firstGlobalIndex;
    size_t begin = c * symChunkSize;
    for (Symbol *sym :
         syms.slice(begin, std::min(symChunkSize, syms.size() - begin))) {
      if (!keepGlobal(ctx, *sym))
        continue;
      if (!sym->auxIdx)
        sym->auxIdx = aux++;
      if (!sym->isLocal())
        auxToIndex[sym->auxIdx] = globalIndex++;
      else if (sttFileIndex)
        auxToIndex[sym->auxIdx] = localIndex++;
      if (LLVM_UNLIKELY(sym->isSection()))
        hasSectionGlobal.store(true, std::memory_order_relaxed);
    }
  });
  // The localized globals that are grouped with their files.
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
  invokeOnArm(ctx, [&](auto arm) {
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
        if (keepLocal<arm>(ctx, f, j, es))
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
  });
}

static uint32_t getSymSectionIndex(const OutputSection *os) {
  if (!os)
    return SHN_ABS;
  return os->sectionIndex >= SHN_LORESERVE ? uint32_t(SHN_XINDEX)
                                           : os->sectionIndex;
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
void SymbolTableSection::writeSym(uint8_t *buf, uint32_t index,
                                  const Symbol &sym, uint32_t nameOff) {
  auto *eSym = reinterpret_cast<typename E::Sym *>(buf) + index;
  eSym->st_name = nameOff;
  eSym->st_info = stInfo(sym.binding, sym.type);
  eSym->st_other = sym.stOther;
  uint32_t shndx = SHN_UNDEF;
  const OutputSection *os = nullptr;
  if (sym.isDefined() && !sym.hasFlag(NEEDS_COPY)) {
    os = sym.section ? sym.section->parent : nullptr;
    shndx = getSymSectionIndex(os);
  }
  eSym->st_shndx = shndx;
  eSym->st_value = sym.getVA(ctx);
  eSym->st_size = shndx != SHN_UNDEF ? sym.size : 0;
  if (LLVM_UNLIKELY(shndx == SHN_XINDEX))
    if (uint8_t *shndxBuf = getShndxBuf(ctx))
      writeE<uint32_t, E::isBE>(shndxBuf + index * 4, os->sectionIndex);
}

template <class E, bool Arm>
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
      StringRef name = getSynthFileName(f);
      *eSym = {};
      eSym->st_name = name.empty() ? 0 : strOff;
      if (!name.empty()) {
        memcpy(strBuf + strOff, name.data(), name.size());
        strBuf[strOff + name.size()] = 0;
        strOff += name.size() + 1;
      }
      eSym->st_info = stInfo(STB_LOCAL, STT_FILE);
      eSym->st_shndx = SHN_ABS;
      ++eSym;
      ++index;
    }
    ArrayRef<Elf_Sym> syms = f.getELFSyms();
    for (uint32_t j = 1, e = f.getFirstGlobal(); j < e; ++j) {
      const Elf_Sym &es = syms[j];
      if (!keepLocal<Arm>(ctx, f, j, es))
        continue;
      StringRef name = f.getLocalName(es).data();
      eSym->st_name = name.empty() ? 0 : strOff;
      if (!name.empty()) {
        memcpy(strBuf + strOff, name.data(), name.size() + 1);
        strOff += name.size() + 1;
      }
      eSym->st_other = es.st_other;
      const InputSection *sec = f.getSections()[f.getSectionIndex(es, j)];
      const OutputSection *os = sec ? sec->parent : nullptr;
      uint8_t type = es.getType();
      uint64_t symSize = es.st_size;
      // An ifunc with a direct relocation has become its .iplt entry.
      if (LLVM_UNLIKELY(type == STT_GNU_IFUNC) &&
          (f.getLocalFlags(j) & HAS_DIRECT_RELOC) && !ctx.arg.zIfuncNoplt) {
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
  ArrayRef<Symbol *> syms = ctx.symtab->getSymbols();
  const GlobalChunk &gc = chunks[c];
  uint32_t localIndex = gc.firstLocalIndex;
  uint32_t globalIndex = gc.firstGlobalIndex;
  uint32_t strOff = gc.strOff;
  size_t begin = c * symChunkSize;
  for (Symbol *sym :
       syms.slice(begin, std::min(symChunkSize, syms.size() - begin))) {
    if (!keepGlobal(ctx, *sym))
      continue;
    StringRef name = sym->getName();
    uint32_t nameOff = name.empty() ? 0 : strOff;
    if (!name.empty()) {
      memcpy(strBuf + strOff, name.data(), name.size());
      strBuf[strOff + name.size()] = 0;
      strOff += name.size() + 1;
    }
    if (!sym->isLocal())
      writeSym<E>(buf, globalIndex++, *sym, nameOff);
    else if (sttFileIndex)
      writeSym<E>(buf, localIndex++, *sym, nameOff);
  }
  if (LLVM_UNLIKELY(ctx.arg.relocatable))
    writeCommonSymbols<E>(buf, c);
}

// When -r is specified, a COMMON symbol is not allocated. Its st_shndx holds
// SHN_COMMON and st_value holds the alignment.
template <class E>
void SymbolTableSection::writeCommonSymbols(uint8_t *buf, size_t c) {
  uint8_t *shndxBuf = getShndxBuf(ctx);
  ArrayRef<Symbol *> syms = ctx.symtab->getSymbols();
  uint32_t index = chunks[c].firstGlobalIndex;
  size_t begin = c * symChunkSize;
  for (Symbol *sym :
       syms.slice(begin, std::min(symChunkSize, syms.size() - begin))) {
    if (!keepGlobal(ctx, *sym) || sym->isLocal())
      continue;
    auto *eSym = reinterpret_cast<typename E::Sym *>(buf) + index;
    if (sym->isDefined() && sym->section && sym->section->bss) {
      eSym->st_shndx = SHN_COMMON;
      eSym->st_value = sym->section->addralign();
      if (shndxBuf)
        writeE<uint32_t, E::isBE>(shndxBuf + index * 4, 0);
    }
    ++index;
  }
}

template <class E> void SymbolTableSection::writeExtras(uint8_t *buf) {
  uint8_t *strBuf = getStrTabBuf(strTabSec);
  for (const Extra &e : extras) {
    writeSym<E>(buf, e.index, *e.sym, e.nameOff);
    // A localized global's name is written with its chunk.
    if (e.sym->isUsedInRegularObj || !e.nameOff)
      continue;
    StringRef name = e.sym->getName();
    memcpy(strBuf + e.nameOff, name.data(), name.size());
    strBuf[e.nameOff + name.size()] = 0;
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
    return invokeOnArm(ctx, [&](auto arm) {
      writeLocals<E, decltype(arm)::value>(buf, begin, end);
    });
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
    : SyntheticSection(ctx, name, type, flags, addralign),
      tail((flags & SHF_STRINGS) && ctx.arg.optimize >= 2) {
  for (Shard &s : shards)
    s.indexed = tail;
}

void MergeSyntheticSection::Shard::grow() {
  uint32_t newSize = tableSize ? tableSize * 2 : 256;
  uint64_t *t = allocN<uint64_t>(newSize);
  memset(t, 0, sizeof(uint64_t) * newSize);
  for (uint32_t i = 0; i != numEntries; ++i) {
    uint32_t j = entries[i].hash & (newSize - 1);
    while (t[j])
      j = (j + 1) & (newSize - 1);
    t[j] = uint64_t(entries[i].hash) << 32 | (i + 1);
  }
  table = t;
  tableSize = newSize;
}

// Returns the offset of the string in the shard, adding it if it is new.
// Inlined into the loops that add every piece.
LLVM_ATTRIBUTE_ALWAYS_INLINE uint64_t MergeSyntheticSection::Shard::add(
    const uint8_t *data, uint32_t len, uint32_t hash, uint32_t addralign) {
  if (LLVM_UNLIKELY((numEntries + 1) * 4 > tableSize * 3))
    grow();
  uint32_t mask = tableSize - 1;
  uint32_t j = hash & mask;
  for (; table[j]; j = (j + 1) & mask) {
    if (table[j] >> 32 != hash)
      continue;
    const Entry &e = entries[uint32_t(table[j]) - 1];
    if (e.size == len && memcmp(e.data, data, len) == 0)
      return e.off;
  }
  if (numEntries == capacity) {
    uint32_t n = capacity ? capacity * 2 : 128;
    Entry *p = allocN<Entry>(n);
    if (numEntries)
      memcpy(static_cast<void *>(p), entries, sizeof(Entry) * numEntries);
    entries = p;
    capacity = n;
  }
  uint64_t off = alignToPowerOf2(size, addralign);
  size = off + len;
  if (LLVM_UNLIKELY(indexed))
    off = numEntries;
  entries[numEntries] = {data, len, hash, off};
  table[j] = uint64_t(hash) << 32 | ++numEntries;
  return off;
}

void MergeSyntheticSection::addPieces() {
  const uint32_t align = addralign();
  for (MergeInputSection *sec : sections) {
    const uint8_t *data = sec->content().data();
    SectionPiece *pieces = sec->pieces;
    for (size_t i = 0, e = sec->numPieces; i != e; ++i) {
      if (!pieces[i].live)
        continue;
      size_t begin = pieces[i].inputOff;
      size_t end = i + 1 == e ? sec->size : pieces[i + 1].inputOff;
      pieces[i].outputOff = shards[getShardId(pieces[i].hash)].add(
          data + begin, end - begin, pieces[i].hash, align);
    }
  }
}

void MergeSyntheticSection::addPiecesInWaves() {
  // A live piece on its way through a shard: the string, then its offset.
  struct Ref {
    union {
      const uint8_t *data;
      uint64_t off;
    };
    uint32_t len;
    uint32_t hash;
  };
  const uint32_t align = addralign();
  // A wave is a run of sections with about 4M pieces; its chunks are what
  // one task partitions.
  constexpr size_t waveSize = size_t(1) << 22;
  const size_t chunkSize = std::max<size_t>(
      std::min<size_t>(numPieces, waveSize) / (4 * ctx.pool.threadCount()),
      4096);
  const size_t numSections = sections.size();
  auto waveEnd = [&](size_t begin, size_t &pieces) {
    size_t i = begin;
    pieces = 0;
    do
      pieces += sections[i++]->numPieces;
    while (i != numSections && pieces + sections[i]->numPieces <= waveSize);
    return i;
  };
  size_t maxWave = 0;
  for (size_t next = 0, n; next != numSections;) {
    next = waveEnd(next, n);
    maxWave = std::max(maxWave, n);
  }
  Ref *refs = allocN<Ref>(maxWave);

  SmallVector<size_t, 0> starts;
  // Per chunk and shard: the number of live pieces, then where they go.
  SmallVector<std::array<uint32_t, numShards>, 0> counts;
  for (size_t next = 0; next != numSections;) {
    size_t wavePieces;
    size_t end = waveEnd(next, wavePieces);
    starts.clear();
    while (next != end) {
      starts.push_back(next);
      size_t chunkPieces = 0;
      do
        chunkPieces += sections[next++]->numPieces;
      while (next != end &&
             chunkPieces + sections[next]->numPieces <= chunkSize);
    }
    starts.push_back(end);
    const size_t numChunks = starts.size() - 1;
    counts.resize(numChunks);

    parallelFor(ctx, 0, numChunks, [&](size_t c) {
      std::array<uint32_t, numShards> n = {};
      for (size_t i = starts[c]; i != starts[c + 1]; ++i) {
        const SectionPiece *pieces = sections[i]->pieces;
        for (size_t j = 0, e = sections[i]->numPieces; j != e; ++j)
          n[getShardId(pieces[j].hash)] += pieces[j].live;
      }
      counts[c] = n;
    });
    uint32_t shardBegin[numShards + 1];
    uint32_t pos = 0;
    for (size_t s = 0; s != numShards; ++s) {
      shardBegin[s] = pos;
      for (size_t c = 0; c != numChunks; ++c) {
        uint32_t n = counts[c][s];
        counts[c][s] = pos;
        pos += n;
      }
    }
    shardBegin[numShards] = pos;
    parallelFor(ctx, 0, numChunks, [&](size_t c) {
      std::array<uint32_t, numShards> at = counts[c];
      for (size_t i = starts[c]; i != starts[c + 1]; ++i) {
        MergeInputSection *sec = sections[i];
        const uint8_t *data = sec->content().data();
        const SectionPiece *pieces = sec->pieces;
        for (size_t j = 0, e = sec->numPieces; j != e; ++j) {
          if (!pieces[j].live)
            continue;
          size_t begin = pieces[j].inputOff;
          size_t end = j + 1 == e ? sec->size : pieces[j + 1].inputOff;
          Ref &r = refs[at[getShardId(pieces[j].hash)]++];
          r.data = data + begin;
          r.len = end - begin;
          r.hash = pieces[j].hash;
        }
      }
    });

    // Each shard takes its strings in the order of the pieces. The table
    // slot and the string of a later entry are fetched ahead.
    parallelFor(ctx, 0, numShards, [&](size_t shardId) {
      Shard &shard = shards[shardId];
      Ref *r = refs + shardBegin[shardId], *e = refs + shardBegin[shardId + 1];
      constexpr size_t ahead = 12;
      for (; r != e; ++r) {
        if (size_t(e - r) > ahead) {
          shard.prefetch(r[ahead].hash);
          __builtin_prefetch(r[ahead].data);
          shard.prefetchEntry(r[ahead - 4].hash);
          shard.prefetchString(r[ahead - 8].hash);
        }
        r->off = shard.add(r->data, r->len, r->hash, align);
      }
    });

    parallelFor(ctx, 0, numChunks, [&](size_t c) {
      std::array<uint32_t, numShards> at = counts[c];
      for (size_t i = starts[c]; i != starts[c + 1]; ++i) {
        SectionPiece *pieces = sections[i]->pieces;
        for (size_t j = 0, e = sections[i]->numPieces; j != e; ++j)
          if (pieces[j].live)
            pieces[j].outputOff = refs[at[getShardId(pieces[j].hash)]++].off;
      }
    });
  }
}

namespace {
struct TailEntry {
  uint64_t key;
  const uint8_t *data;
  uint32_t len;
  // The entry of the string: its shard and its index there.
  uint32_t shard : 5;
  uint32_t idx : 27;
};
static_assert(MergeSyntheticSection::numShards <= 32);
} // namespace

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
static bool tailGreater(const TailEntry &a, const TailEntry &b, size_t pos) {
  const uint8_t *ea = a.data + a.len, *eb = b.data + b.len;
  for (size_t i = pos, n = std::min(a.len, b.len); i < n; ++i) {
    uint8_t ca = ea[-1 - ptrdiff_t(i)], cb = eb[-1 - ptrdiff_t(i)];
    if (ca != cb)
      return ca > cb;
  }
  return a.len > b.len;
}

// llvm::StringTableBuilder's multikeySort: sorts strings whose last `pos`
// bytes are equal by the keys at `pos`, then each run of equal keys at pos + 8.
static void multikeySort(MutableArrayRef<TailEntry> vec, size_t pos) {
  for (; vec.size() > 1; pos += 8) {
    for (TailEntry &e : vec)
      e.key = tailKey(e.data, e.len, pos);
    if (vec.size() <= 8)
      break;
    std::sort(
        vec.begin(), vec.end(),
        [](const TailEntry &a, const TailEntry &b) { return a.key > b.key; });
    // Every key is 0: the strings have run out or have only NULs left.
    if (!vec[0].key)
      break;
    size_t i = 0;
    for (size_t j = 1; j != vec.size(); ++j)
      if (vec[j].key != vec[i].key) {
        multikeySort(vec.slice(i, j - i), pos + 8);
        i = j;
      }
    vec = vec.slice(i);
  }
  std::sort(vec.begin(), vec.end(),
            [pos](const TailEntry &a, const TailEntry &b) {
              return a.key != b.key ? a.key > b.key : tailGreater(a, b, pos);
            });
}

void MergeSyntheticSection::finalizeShards() {
  const uint32_t align = addralign();
  if (!tail) {
    // Compute an in-section offset for each shard.
    uint64_t off = 0;
    for (size_t i = 0; i != numShards; ++i) {
      if (shards[i].size > 0)
        off = alignToPowerOf2(off, align);
      shardOffsets[i] = off;
      off += shards[i].size;
    }
    size = off;
    return;
  }

  // Tail merging: the distinct strings in llvm::StringTableBuilder's order,
  // which the strings alone decide. A piece's outputOff is the index of its
  // string in its shard until fixPieceOffsets.
  //
  // The sort is by the last bytes first, greatest first. A counting sort by
  // the last two bytes leaves buckets that are sorted on their own; every
  // string of a string section ends with a zero byte, so the few buckets
  // for another last byte need not be fine.
  constexpr size_t numBuckets = 512;
  auto bucketOf = [](uint64_t key) -> size_t {
    return numBuckets - 1 - (key >> 56 ? 256 + (key >> 56) : key >> 48);
  };
  // Per bucket and shard: the number of strings, then where they go.
  auto *counts = allocN<std::array<uint32_t, numShards>>(numBuckets);
  memset(static_cast<void *>(counts), 0, sizeof(*counts) * numBuckets);
  parallelFor(ctx, 0, numShards, [&](size_t i) {
    const Shard &s = shards[i];
    for (uint32_t j = 0; j != s.numEntries; ++j)
      ++counts[bucketOf(tailKey(s.entries[j].data, s.entries[j].size, 0))][i];
  });
  SmallVector<std::pair<uint32_t, uint32_t>, 0> buckets;
  uint32_t n = 0;
  for (size_t b = 0; b != numBuckets; ++b) {
    uint32_t begin = n;
    for (uint32_t &c : counts[b]) {
      uint32_t count = c;
      c = n;
      n += count;
    }
    if (n - begin > 1)
      buckets.push_back({begin, n - begin});
  }
  TailEntry *order = allocN<TailEntry>(n);
  parallelFor(ctx, 0, numShards, [&](size_t i) {
    const Shard &s = shards[i];
    for (uint32_t j = 0; j != s.numEntries; ++j) {
      uint64_t key = tailKey(s.entries[j].data, s.entries[j].size, 0);
      order[counts[bucketOf(key)][i]++] = {key, s.entries[j].data,
                                           s.entries[j].size, uint32_t(i), j};
    }
  });
  parallelFor(ctx, 0, buckets.size(), [&](size_t i) {
    multikeySort({order + buckets[i].first, buckets[i].second}, 0);
  });

  // A string that ends the one before it shares its bytes. The offset goes
  // to `key`, with the lowest bit set if the string has bytes of its own.
  uint64_t off = 0;
  StringRef previous;
  constexpr size_t ahead = 8;
  for (uint32_t i = 0; i != n; ++i) {
    TailEntry &t = order[i];
    if (i + ahead < n)
      __builtin_prefetch(order[i + ahead].data + order[i + ahead].len - 1);
    StringRef str(reinterpret_cast<const char *>(t.data), t.len);
    if (previous.ends_with(str)) {
      uint64_t pos = off - str.size();
      if (pos % align == 0) {
        t.key = pos << 1;
        continue;
      }
    }
    off = alignToPowerOf2(off, align);
    t.key = off << 1 | 1;
    off += str.size();
    previous = str;
  }
  size = off;
  // writeTo copies the strings that have bytes of their own.
  parallelFor(
      ctx, 0, n,
      [&](size_t i) {
        const TailEntry &t = order[i];
        Entry &e = shards[t.shard].entries[t.idx];
        e.off = t.key >> 1;
        if (!(t.key & 1))
          e.size = 0;
      },
      4096);
}

void MergeSyntheticSection::fixPieceOffsets(MergeInputSection &sec) const {
  SectionPiece *pieces = sec.pieces;
  if (tail) {
    for (size_t i = 0, e = sec.numPieces; i != e; ++i)
      if (pieces[i].live)
        pieces[i].outputOff =
            shards[getShardId(pieces[i].hash)].entries[pieces[i].outputOff].off;
    return;
  }
  for (size_t i = 0, e = sec.numPieces; i != e; ++i)
    if (pieces[i].live)
      pieces[i].outputOff += shardOffsets[getShardId(pieces[i].hash)];
}

void MergeSyntheticSection::writeTo(uint8_t *buf, size_t task) {
  const Shard &s = shards[task];
  buf += tail ? 0 : shardOffsets[task];
  for (uint32_t i = 0; i != s.numEntries; ++i)
    memcpy(buf + s.entries[i].off, s.entries[i].data, s.entries[i].size);
}

void MergeInputSection::splitIntoPieces() {
  Ctx &ctx = file->ctx;
  ArrayRef<uint8_t> data = content();
  const bool live = !(flags & SHF_ALLOC) || !ctx.arg.gcSections;
  const size_t entSize = entsize;
  if (!(flags & SHF_STRINGS)) {
    numPieces = data.size() / entSize;
    pieces = allocN<SectionPiece>(numPieces);
    for (size_t i = 0, j = 0; j != numPieces; i += entSize, ++j)
      pieces[j] = {uint32_t(i), live,
                   uint32_t(xxh3_64bits(data.data() + i, entSize)) >> 1, 0};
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
    pieces = allocN<SectionPiece>(1);
    pieces[0] = {uint32_t(entSize), false, 0, 0};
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
    if (LLVM_UNLIKELY(n == capacity)) {
      const size_t sz = sizeof(SectionPiece);
      if (!arena().resizeLast(pieces, n * sz, 2 * n * sz)) {
        SectionPiece *fresh = allocN<SectionPiece>(2 * n);
        memcpy(static_cast<void *>(fresh), pieces, n * sz);
        asanPoison(pieces, n * sz);
        pieces = fresh;
      }
      capacity = 2 * n;
    }
    pieces[n++] = {uint32_t(p - begin), live,
                   uint32_t(xxh3_64bits(p, e - p)) >> 1, 0};
    p = e + entSize;
  } while (p != end);
  numPieces = n;
  arena().resizeLast(pieces, capacity * sizeof(SectionPiece),
                     n * sizeof(SectionPiece));

  // Relocations against the section symbol look pieces up by offset: with
  // many pieces, a bucket index (about one bucket per piece) beats bisecting.
  if (n < 64)
    return;
  indexShift = Log2_64(bit_ceil(size / n));
  size_t numBuckets = ((size - 1) >> indexShift) + 1;
  offsetIndex = allocN<uint32_t>(numBuckets);
  for (size_t b = 0, j = 0; b != numBuckets; ++b) {
    uint64_t start = uint64_t(b) << indexShift;
    while (j + 1 != n && pieces[j + 1].inputOff <= start)
      ++j;
    offsetIndex[b] = j;
  }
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
  // Uniquify CIEs by their contents and where their relocations point to: a
  // global's Symbol, or the file and index of a local.
  struct Cie {
    ArrayRef<uint8_t> data;
    const void *personality;
    uint32_t personalityIdx;
    uint32_t off;
    uint8_t fdeEncoding;
  };
  DenseMap<uint64_t, SmallVector<Cie, 0>> cieMap;
  uint64_t off = 0;
  for (EhInputSection *sec : sections) {
    sec->parent = parent;
    if (!sec->isLive())
      continue;
    auto &f = *static_cast<const ObjFile *>(sec->file);
    sec->cieOutputOffs = allocN<uint32_t>(sec->numCies);
    for (uint32_t i = 0; i != sec->numCies; ++i) {
      EhSectionPiece &cie = sec->cies[i];
      Cie key{sec->data(cie), nullptr, 0, uint32_t(off), 0};
      if (cie.firstRelocation != uint32_t(-1)) {
        SymbolRef ref = f.getSymbol(sec->rels[cie.firstRelocation].getSymbol());
        if (ref.isLocal()) {
          key.personality = &f;
          key.personalityIdx = ref.index;
        } else {
          key.personality = &ref.global();
        }
      }
      uint64_t h = xxh3_64bits(key.data.data(), key.data.size()) ^
                   uintptr_t(key.personality) ^ key.personalityIdx;
      SmallVector<Cie, 0> &v = cieMap[h];
      auto it = elf::find_if(v, [&](const Cie &c) {
        return c.personality == key.personality &&
               c.personalityIdx == key.personalityIdx &&
               c.data.size() == key.data.size() &&
               memcmp(c.data.data(), key.data.data(), key.data.size()) == 0;
      });
      if (it == v.end()) {
        cie.outputOff = off;
        off += cie.size;
        key.fdeEncoding = getFdeEncoding(*sec, cie);
        uint8_t enc = key.fdeEncoding & 0x70;
        if (enc != DW_EH_PE_absptr && enc != DW_EH_PE_pcrel)
          Err(ctx) << "unknown FDE size encoding";
        it = v.insert(v.end(), key);
      }
      // A CIE is parsed once; its duplicates take the encoding from it.
      sec->cieOutputOffs[i] = it->off;
      cie.fdeEncoding = it->fdeEncoding;
    }
  }

  // Place live FDEs after the CIEs in input order. Compute section-relative
  // offsets in parallel, then add each section's base offset.
  struct FdeRange {
    uint64_t off = 0, size = 0;
    size_t num = 0;
    bool inSections = true;
  };
  SmallVector<FdeRange, 0> ranges(sections.size());
  parallelFor(ctx, 0, sections.size(), [&](size_t i) {
    EhInputSection &sec = *sections[i];
    if (!sec.isLive())
      return;
    FdeRange &r = ranges[i];
    auto &f = *static_cast<const ObjFile *>(sec.file);
    auto place = [&](auto isLive) {
      for (uint32_t j = 0; j != sec.numFdes; ++j) {
        EhSectionPiece &fde = sec.fdes[j];
        InputSection *s = isLive(fde);
        if (!s)
          continue;
        const Elf_Rela &rel = sec.rels[fde.firstRelocation];
        SymbolRef ref = f.getSymbol(rel.getSymbol());
        uint64_t value =
            ref.isLocal() ? ref.elfSym().st_value : ref.global().value;
        r.inSections &=
            (s->flags & SHF_ALLOC) && value + rel.r_addend <= s->size;
        fde.outputOff = r.size;
        r.size += fde.size;
        ++r.num;
      }
    };
    // Only --icf leaves the FDEs of folded sections to drop.
    if (ctx.arg.icf != ICFLevel::None)
      place([&](EhSectionPiece &fde) { return isFdeLive<true>(sec, fde); });
    else
      place([&](EhSectionPiece &fde) { return isFdeLive<false>(sec, fde); });
  });
  firstFdes.reserve(sections.size());
  for (FdeRange &r : ranges) {
    r.off = off;
    off += r.size;
    firstFdes.push_back(numFdes);
    numFdes += r.num;
    fdesInSections &= r.inSections;
  }
  parallelFor(ctx, 0, sections.size(), [&](size_t i) {
    EhInputSection &sec = *sections[i];
    for (uint32_t j = 0; j != sec.numFdes; ++j)
      if (sec.fdes[j].outputOff != -1)
        sec.fdes[j].outputOff += ranges[i].off;
  });

  // The LSB standard does not allow a .eh_frame section with zero
  // Call Frame Information records. glibc unwind-dw2-fde.c
  // classify_object_over_fdes expects there is a CIE record length 0 as a
  // terminator. Thus we add one unconditionally.
  off += 4;

  this->size = off;
}

template <bool BE> static void writeCieFde(uint8_t *buf, ArrayRef<uint8_t> d) {
  memcpy(buf, d.data(), d.size());
  // Fix the size field. -4 since size does not include the size field itself.
  writeE<uint32_t, BE>(buf, d.size() - 4);
}

template <bool BE>
static void writeEhRecords(EhInputSection *sec, uint8_t *buf) {
  for (uint32_t i = 0; i != sec->numCies; ++i)
    if (sec->cies[i].outputOff != -1)
      writeCieFde<BE>(buf + sec->cies[i].outputOff, sec->data(sec->cies[i]));
  for (uint32_t i = 0; i != sec->numFdes; ++i) {
    const EhSectionPiece &fde = sec->fdes[i];
    if (fde.outputOff == -1)
      continue;
    size_t off = fde.outputOff;
    writeCieFde<BE>(buf + off, sec->data(fde));

    // FDE's second word should have the offset to an associated CIE.
    // Write it.
    writeE<uint32_t, BE>(buf + off + 4, off + 4 - sec->cieOutputOffs[fde.cie]);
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
    invokeOnByteOrder(ctx, [&](auto be) { writeEhRecords<be>(sec, buf); });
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
    if (fde.outputOff == -1)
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
    int64_t fdeVARel = ehFrameVA + fde.outputOff - hdrVA;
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
// the first in .eh_frame: of equal PCs, the one with the lowest address.
void EhFrameHeader::writeTo(uint8_t *buf, size_t) {
  EhFrameSection &ehFrame = *ctx.in.ehFrame;
  const FdeData *fdes = fdeTable;
  const size_t n = ehFrame.numFdes;
  // No write task of .eh_frame has run if it has no file contents.
  if (!ehFrame.parent->loc || ehFrame.parent->type == SHT_NOBITS)
    parallelFor(ctx, 0, ehFrame.sections.size(),
                [&](size_t i) { fillFdeTable(i); });

  int64_t ehFramePtr = ehFrame.parent->addr - getVA() - 4;
  // version
  buf[0] = 1;
  // eh_frame_ptr_enc
  buf[1] = DW_EH_PE_pcrel | (large ? DW_EH_PE_sdata8 : DW_EH_PE_sdata4);
  // fde_count_enc
  buf[2] = DW_EH_PE_udata4;
  // table_enc
  buf[3] = DW_EH_PE_datarel | (large ? DW_EH_PE_sdata8 : DW_EH_PE_sdata4);
  buf += 4;
  large ? write64(ctx, buf, ehFramePtr) : write32(ctx, buf, ehFramePtr);
  buf += large ? 8 : 4;
  uint8_t *countBuf = buf;
  buf += 4;
  write32le(countBuf, 0);

  // The range of the PCs, per chunk of the table in parallel.
  constexpr size_t chunkSize = 16384, maxBuckets = 1024;
  const size_t numChunks = (n + chunkSize - 1) / chunkSize;
  auto forChunk = [&](size_t c, auto fn) {
    for (size_t i = c * chunkSize, e = std::min(n, i + chunkSize); i != e; ++i)
      if (fdes[i].pcRel != INT64_MAX)
        fn(fdes[i]);
  };
  SmallVector<std::pair<int64_t, int64_t>, 0> ranges(numChunks);
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    int64_t lo = INT64_MAX, hi = INT64_MIN;
    forChunk(c, [&](const FdeData &d) {
      lo = std::min(lo, d.pcRel);
      hi = std::max(hi, d.pcRel);
    });
    ranges[c] = {lo, hi};
  });
  int64_t lo = INT64_MAX, hi = INT64_MIN;
  for (auto [l, h] : ranges) {
    lo = std::min(lo, l);
    hi = std::max(hi, h);
  }
  if (lo > hi)
    return;
  assert(large || (isInt<32>(lo) && isInt<32>(hi)));

  // Up to 1024 buckets of increasing PC: count per chunk, place, then sort
  // and deduplicate each bucket on its own.
  const uint64_t span = uint64_t(hi) - uint64_t(lo);
  unsigned shift = 0;
  while (span >> shift >= maxBuckets)
    ++shift;
  const size_t numBuckets = (span >> shift) + 1;
  auto bucket = [&](const FdeData &d) {
    return (uint64_t(d.pcRel) - uint64_t(lo)) >> shift;
  };
  SmallVector<uint32_t, 0> counts(numChunks * numBuckets);
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    uint32_t *count = &counts[c * numBuckets];
    forChunk(c, [&](const FdeData &d) { ++count[bucket(d)]; });
  });
  SmallVector<uint32_t, 0> bucketStart(numBuckets + 1);
  uint32_t total = 0;
  for (size_t b = 0; b != numBuckets; ++b) {
    bucketStart[b] = total;
    for (size_t c = 0; c != numChunks; ++c)
      total += std::exchange(counts[c * numBuckets + b], total);
  }
  bucketStart[numBuckets] = total;
  std::unique_ptr<FdeData[]> sorted(new FdeData[total]);
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    uint32_t *pos = &counts[c * numBuckets];
    forChunk(c, [&](const FdeData &d) { sorted[pos[bucket(d)]++] = d; });
  });
  SmallVector<uint32_t, 0> outStart(numBuckets + 1);
  parallelFor(
      ctx, 0, numBuckets,
      [&](size_t b) {
        FdeData *first = &sorted[bucketStart[b]],
                *last = &sorted[bucketStart[b + 1]];
        std::sort(first, last, [](const FdeData &a, const FdeData &b) {
          return a.pcRel != b.pcRel ? a.pcRel < b.pcRel
                                    : a.fdeVARel < b.fdeVARel;
        });
        outStart[b + 1] = std::unique(first, last,
                                      [](const FdeData &a, const FdeData &b) {
                                        return a.pcRel == b.pcRel;
                                      }) -
                          first;
      },
      16);
  for (size_t b = 0; b != numBuckets; ++b)
    outStart[b + 1] += outStart[b];
  write32(ctx, countBuf, outStart[numBuckets]);
  size_t entSize = large ? 16 : 8;
  invokeOnByteOrder(ctx, [&](auto be) {
    auto writeField = [&](uint8_t *buf, uint64_t val) {
      large ? writeE<uint64_t, be>(buf, val) : writeE<uint32_t, be>(buf, val);
    };
    parallelFor(
        ctx, 0, numBuckets,
        [&](size_t b) {
          const FdeData *d = &sorted[bucketStart[b]];
          uint8_t *p = buf + outStart[b] * entSize;
          for (uint32_t i = outStart[b]; i != outStart[b + 1];
               ++i, ++d, p += entSize) {
            writeField(p, d->pcRel);
            writeField(p + entSize / 2, d->fdeVARel);
          }
        },
        16);
  });
}

void elf::createSyntheticSections(Ctx &ctx) {
  auto add = [&](SyntheticSection *sec) {
    ctx.syntheticSections.push_back(sec);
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

  ctx.in.bss = make<BssSection>(ctx, ".bss", 0, 1);
  add(ctx.in.bss);
  // If there is a SECTIONS command and a .data.rel.ro section name use name
  // .data.rel.ro.bss so that we match in the .data.rel.ro output section.
  // This makes sure our relro is contiguous.
  bool hasDataRelRo = ctx.script->hasSectionsCommand &&
                      ctx.script->findOutputDesc(".data.rel.ro");
  ctx.in.bssRelRo = make<BssSection>(
      ctx, hasDataRelRo ? ".data.rel.ro.bss" : ".bss.rel.ro", 0, 1);
  add(ctx.in.bssRelRo);

  // lld's initTargetSpecificSections.
  if (ctx.arg.emachine == EM_PPC64) {
    ctx.in.ppc64LongBranchTarget = make<PPC64LongBranchTargetSection>(ctx);
    add(ctx.in.ppc64LongBranchTarget);
  }

  if (ctx.arg.emachine == EM_ARM) {
    ctx.in.armCmseSGSection = createArmCmseSGSection(ctx);
    add(ctx.in.armCmseSGSection);
  }
  if (ctx.arg.emachine == EM_PPC) {
    ctx.in.ppc32Got2 = createPPC32Got2Section(ctx);
    add(ctx.in.ppc32Got2);
  }

  if ((ctx.arg.emachine == EM_386 || ctx.arg.emachine == EM_X86_64) &&
      (ctx.arg.andFeatures & GNU_PROPERTY_X86_FEATURE_1_IBT)) {
    ctx.in.ibtPlt = make<IBTPltSection>(ctx);
    add(ctx.in.ibtPlt);
  }

  const char *relaDynName = ctx.arg.isRela ? ".rela.dyn" : ".rel.dyn";

  if (ctx.arg.buildId != BuildIdKind::None) {
    ctx.in.buildId = make<BuildIdSection>(ctx);
    add(ctx.in.buildId);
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
      ctx.in.memtagAndroidNote = make<MemtagAndroidNote>(ctx);
      add(ctx.in.memtagAndroidNote);
    }
    if (canHaveMemtagGlobals(ctx)) {
      ctx.in.memtagGlobalDescriptors = make<MemtagGlobalDescriptors>(ctx);
      add(ctx.in.memtagGlobalDescriptors);
    }
  }

  if (ctx.arg.androidPackDynRelocs)
    ctx.in.relaDyn = make<AndroidPackedRelocationSection>(ctx, relaDynName);
  else
    ctx.in.relaDyn =
        make<RelocationSection>(ctx, relaDynName, /*combreloc=*/true);

  if (ctx.hasDynsym) {
    add(ctx.in.dynSymTab);

    ctx.in.verSym = make<VersionTableSection>(ctx);
    add(ctx.in.verSym);

    if (!namedVersionDefs(ctx).empty()) {
      ctx.in.verDef = make<VersionDefinitionSection>(ctx);
      add(ctx.in.verDef);
    }

    ctx.in.verNeed = make<VersionNeedSection>(ctx);
    add(ctx.in.verNeed);

    if (ctx.arg.gnuHash) {
      ctx.in.gnuHashTab = make<GnuHashTableSection>(ctx);
      add(ctx.in.gnuHashTab);
    }

    if (ctx.arg.sysvHash) {
      ctx.in.hashTab = make<HashTableSection>(ctx);
      add(ctx.in.hashTab);
    }

    add(ctx.in.dynamic);
    add(ctx.in.dynStrTab);
  }
  if (!relocatable)
    add(ctx.in.relaDyn);

  if (ctx.arg.relrPackDynRelocs && !relocatable) {
    ctx.in.relrDyn = make<RelrSection>(ctx);
    add(ctx.in.relrDyn);
    // As lld, for every target: only AArch64 PAuth relocations go here.
    ctx.in.relrAuthDyn = make<RelrSection>(ctx, /*isAArch64Auth=*/true);
    add(ctx.in.relrAuthDyn);
  }

  if (ctx.arg.ehFrameHdr && !relocatable) {
    ctx.in.ehFrameHdr = make<EhFrameHeader>(ctx);
    add(ctx.in.ehFrameHdr);
  }
  ctx.in.ehFrame = make<EhFrameSection>(ctx);
  if (!relocatable)
    add(ctx.in.ehFrame);
  // This section replaces all the individual .ARM.exidx InputSections.
  if (ctx.arg.emachine == EM_ARM && !relocatable) {
    ctx.in.armExidx = make<ARMExidxSyntheticSection>(ctx);
    add(ctx.in.armExidx);
  }

  if (!ctx.arg.packageMetadata.empty() && !relocatable)
    add(make<PackageMetadataNote>(ctx));

  ctx.in.got = make<GotSection>(ctx);
  add(ctx.in.got);
  ctx.in.gotPlt = make<GotPltSection>(ctx);
  add(ctx.in.gotPlt);
  ctx.in.igotPlt = make<IgotPltSection>(ctx);
  add(ctx.in.igotPlt);
  // Add .relro_padding if DATA_SEGMENT_RELRO_END is used; otherwise, add the
  // section in the absence of PHDRS/SECTIONS commands.
  if (ctx.arg.zRelro &&
      ((!ctx.script->hasPhdrsCommands() && !ctx.script->hasSectionsCommand) ||
       ctx.script->seenRelroEnd)) {
    ctx.in.relroPadding = make<RelroPaddingSection>(ctx);
    add(ctx.in.relroPadding);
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
  ctx.in.relaPlt = make<RelocationSection>(
      ctx, ctx.arg.isRela ? ".rela.plt" : ".rel.plt", /*combreloc=*/false);
  add(ctx.in.relaPlt);

  ctx.in.plt = make<PltSection>(ctx);
  add(ctx.in.plt);
  ctx.in.iplt = make<IpltSection>(ctx);
  add(ctx.in.iplt);

  if (ctx.arg.andFeatures || ctx.aarch64PauthAbiCoreInfo) {
    ctx.in.gnuProperty = make<GnuPropertySection>(ctx);
    add(ctx.in.gnuProperty);
  }

  // Made by the driver, before --gc-sections drops the dead sections.
  if (ctx.in.debugNames)
    add(ctx.in.debugNames);
  if (ctx.in.gdbIndex)
    add(ctx.in.gdbIndex);

  // .note.GNU-stack is always added when we are creating a re-linkable
  // object file.
  if (relocatable) {
    ctx.in.gnuStack = make<GnuStackSection>(ctx);
    add(ctx.in.gnuStack);
  }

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
