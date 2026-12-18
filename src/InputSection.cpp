//===- InputSection.cpp - the front-end part of lld/ELF/InputSection.cpp --===//

#include "InputSection.h"
#include "Compress.h"
#include "DWARF.h"
#include "InputFiles.h"
#include "Support/File.h"
#include "Symbols.h"

using namespace llvm::ELF;
using namespace lld;
using namespace lld::elf;

// Returns a string to construct an error message.
std::string elf::toStr(Ctx &ctx, const InputSection *sec) {
  return toStr(ctx, sec->file) + ":(" + sec->name() + ")";
}

const ELFSyncStream &elf::operator<<(const ELFSyncStream &s,
                                     const InputSection *sec) {
  return s << toStr(s.ctx, sec);
}

InputSection::InputSection(InputFile *file, const char *name, uint32_t type,
                           uint64_t flags, uint32_t addralign, uint32_t entsize,
                           uint64_t size, Kind kind)
    : file(file), nameData(name), size(size), flags(flags), type(type),
      shndx(0), entsize(entsize), kind(kind), compressed(0), bss(0),
      nopFiller(0), ordered(0) {
  // The ELF spec states that a value of 0 means the section has
  // no alignment constraints.
  uint32_t v = std::max<uint32_t>(addralign, 1);
  setAddralign(isPowerOf2_64(v) ? v : 1);
}

static uint64_t getFlags(Ctx &ctx, uint64_t flags) {
  flags &= ~(uint64_t)SHF_INFO_LINK;
  if (ctx.arg.resolveGroups)
    flags &= ~(uint64_t)SHF_GROUP;
  return flags;
}

InputSection::InputSection(ObjFile &file, const Elf_Shdr &hdr, uint32_t shndx,
                           const char *name, Kind kind)
    : file(&file), nameData(name), size(hdr.sh_size),
      flags(getFlags(file.ctx, hdr.sh_flags)), type(hdr.sh_type), shndx(shndx),
      entsize(hdr.sh_entsize), kind(kind), compressed(0), bss(0), nopFiller(0),
      ordered(0) {
  Ctx &ctx = file.ctx;
  if (LLVM_UNLIKELY(hdr.sh_flags >> 32))
    file.hasSectionFlagsAbove31 = true;
  // check(obj.getSectionContents(hdr)), in the file's class: no file name in
  // the message. A converted table's header was checked before conversion.
  uint64_t offset = hdr.sh_offset;
  if (hdr.sh_type != SHT_NOBITS &&
      LLVM_UNLIKELY(UINT64_MAX - offset < size ||
                    offset + size > file.mb.getBufferSize()) &&
      !file.isTranscoded(shndx)) {
    auto secIndex = [&] { return "[index " + std::to_string(shndx) + "]"; };
    if (file.uintMax() - offset < size)
      Fatal(ctx) << "section " << secIndex() << " has a sh_offset (0x"
                 << utohexstr(offset, true) << ") + sh_size (0x"
                 << utohexstr(size, true) << ") that cannot be represented";
    Fatal(ctx) << "section " << secIndex() << " has a sh_offset (0x"
               << utohexstr(offset, true) << ") + sh_size (0x"
               << utohexstr(size, true)
               << ") that is greater than the file size (0x"
               << utohexstr(file.mb.getBufferSize(), true) << ")";
  }
  if ((kind == Merge || kind == EHFrame) && size > UINT32_MAX)
    ErrAlways(ctx) << this << ": section too large";

  // The ELF spec states that a value of 0 means the section has
  // no alignment constraints.
  uint32_t v = std::max<uint32_t>(uint32_t(hdr.sh_addralign), 1);
  if (LLVM_UNLIKELY(!isPowerOf2_64(v))) {
    Err(ctx) << this << ": sh_addralign is not a power of 2";
    v = 1;
  }
  setAddralign(v);

  // If SHF_COMPRESSED is set, parse the header. The legacy .zdebug format is no
  // longer supported.
  if (LLVM_UNLIKELY(flags & SHF_COMPRESSED))
    parseCompressedHeader(ctx, file);

  if (LLVM_UNLIKELY(hdr.sh_addralign > UINT32_MAX)) {
    Err(ctx) << &file << ": section sh_addralign is too large";
    setAddralign(1);
  }
}

// Reads the Elf_Chdr at the start of `raw` in the class and byte order of
// `f`; returns its size, or 0 if `raw` is shorter.
static size_t readChdr(const InputFile *f, ArrayRef<uint8_t> raw,
                       uint32_t &type, uint64_t &size, uint64_t &addralign) {
  return invokeOnKind(static_cast<const ELFFileBase *>(f)->ekind,
                      [&](auto e) -> size_t {
                        using Chdr = typename decltype(e)::Chdr;
                        if (raw.size() < sizeof(Chdr))
                          return 0;
                        auto *h = reinterpret_cast<const Chdr *>(raw.data());
                        type = h->ch_type;
                        size = h->ch_size;
                        addralign = h->ch_addralign;
                        return sizeof(Chdr);
                      });
}

void InputSection::decompress(uint8_t *out) const {
  Ctx &ctx = file->ctx;
  ArrayRef<uint8_t> in = rawContent();
  uint32_t type;
  uint64_t chSize, chAlign;
  in = in.slice(readChdr(file, in, type, chSize, chAlign));
  if (const char *e = elf::decompress(type, in, out, size))
    Err(ctx) << this << ": decompress failed: " << e;
}

ArrayRef<uint8_t> InputSection::rawContent() const {
  if (shndx == 0) {
    if (file && file->kind() == InputFile::BinaryKind)
      return arrayRefFromStringRef(file->mb.getBuffer());
    return {};
  }
  auto *f = static_cast<const ELFFileBase *>(file);
  const Elf_Shdr &hdr = f->getELFShdrs()[shndx];
  if (hdr.sh_type == SHT_NOBITS)
    return {nullptr, size_t(size)};
  return {f->data(hdr), size_t(hdr.sh_size)};
}

// content() of a section without a header or with compressed bytes.
ArrayRef<uint8_t> InputSection::contentSlow() const {
  if (!compressed)
    return rawContent();
  // The first thread to decompress the section publishes its buffer.
  auto *f = static_cast<ObjFile *>(file);
  std::atomic<uint8_t *> *table =
      f->decompressed.load(std::memory_order_acquire);
  if (!table) {
    auto *fresh = allocN<std::atomic<uint8_t *>>(f->getSections().size());
    for (size_t i = 0, e = f->getSections().size(); i != e; ++i)
      new (&fresh[i]) std::atomic<uint8_t *>(nullptr);
    if (f->decompressed.compare_exchange_strong(table, fresh,
                                                std::memory_order_acq_rel))
      table = fresh;
  }
  uint8_t *buf = table[shndx].load(std::memory_order_acquire);
  if (!buf) {
    uint8_t *fresh = allocN<uint8_t>(size);
    decompress(fresh);
    if (table[shndx].compare_exchange_strong(buf, fresh,
                                             std::memory_order_acq_rel))
      buf = fresh;
  }
  return {buf, size_t(size)};
}

void InputSection::parseCompressedHeader(Ctx &ctx, ObjFile &f) {
  flags &= ~SHF_COMPRESSED;

  // New-style header
  ArrayRef<uint8_t> raw = rawContent();
  uint32_t type;
  uint64_t chSize, chAlign;
  if (!readChdr(&f, raw, type, chSize, chAlign)) {
    ErrAlways(ctx) << this << ": corrupted compressed section";
    return;
  }
  if (type != ELFCOMPRESS_ZLIB && type != ELFCOMPRESS_ZSTD) {
    ErrAlways(ctx) << this << ": unsupported compression type (" << type << ")";
    return;
  }

  // lld takes ch_addralign as is; a non-power-of-2 value has no log2.
  uint32_t align = std::max<uint32_t>(chAlign, 1);
  if (!isPowerOf2_32(align)) {
    ErrAlways(ctx) << this
                   << ": ch_addralign that is not a power of 2"
                      " is not supported yet";
    align = 1;
  }
  setAddralign(align);
  compressed = true;
  size = chSize;
  // lld decompresses allocated sections now and the others when first read.
  if (flags & SHF_ALLOC)
    content();
}

RelsOrRelas InputSection::relsOrRelas() const {
  RelsOrRelas ret;
  if (relSecIdx == 0)
    return ret;
  auto *f = static_cast<ELFFileBase *>(file);
  const Elf_Shdr &shdr = f->getELFShdrs()[relSecIdx];
  if (LLVM_LIKELY(shdr.sh_type == SHT_RELA))
    ret.relas = f->getSectionContentsAsArray<Elf_Rela>(shdr);
  else if (shdr.sh_type == SHT_REL)
    ret.rels = f->getSectionContentsAsArray<Elf_Rel>(shdr);
  else
    ret.crels =
        Relocs<Elf_Crel>(f->getSectionContents(shdr).data(),
                         f->ekind == ELF32LEKind || f->ekind == ELF32BEKind);
  return ret;
}

SymbolRef InputSection::getEnclosingSymbol(uint64_t offset,
                                           uint8_t type) const {
  if (!file || file->kind() != InputFile::ObjKind)
    return {};
  auto *f = static_cast<const ObjFile *>(file);
  ArrayRef<Elf_Sym> eSyms = f->getELFSyms();
  // Locals first, as in the symbol table: they are read from the file.
  for (uint32_t i = 0, e = f->getFirstGlobal(); i != e; ++i) {
    const Elf_Sym &eSym = eSyms[i];
    if (eSym.st_shndx != SHN_UNDEF &&
        f->getSections()[f->getSectionIndex(eSym, i)] == this &&
        eSym.st_value <= offset && offset < eSym.st_value + eSym.st_size &&
        (type == 0 || type == eSym.getType()))
      return {f, i};
  }
  ArrayRef<Symbol *> globals = f->getGlobalSymbols();
  for (uint32_t i = 0, e = globals.size(); i != e; ++i) {
    const Symbol *d = globals[i];
    if (d->isDefined() && d->section == this && d->value <= offset &&
        offset < d->value + d->size && (type == 0 || type == d->type))
      return {f, f->getFirstGlobal() + i};
  }
  return {};
}

SymbolRef InputSection::getEnclosingFunction(uint64_t offset) const {
  return getEnclosingSymbol(offset, STT_FUNC);
}

// Returns an object file location string. Used to construct an error message.
std::string InputSection::getLocation(uint64_t offset) const {
  std::string secAndOffset = name() + "+0x" + utohexstr(offset, true) + ")";

  Ctx &ctx = file->ctx;
  std::string filename = toStr(ctx, file);
  if (SymbolRef d = getEnclosingFunction(offset))
    return filename + ":(function " + toStr(ctx, d) + ": " + secAndOffset;

  return filename + ":(" + secAndOffset;
}

static void printFileLine(const ELFSyncStream &s, StringRef path,
                          unsigned line) {
  StringRef filename = path::filename(path);
  s << filename << ':' << line;
  if (filename != path)
    s << " (" << path << ':' << line << ')';
}

// Prints a source location that looks like this:
//   foo.c:42 (/home/alice/possibly/very/long/path/foo.c:42)
const ELFSyncStream &elf::operator<<(const ELFSyncStream &s,
                                     InputSection::SrcMsg &&msg) {
  auto &sec = msg.sec;
  if (sec.file->kind() != InputFile::ObjKind)
    return s;
  auto &file = cast<ObjFile>(*sec.file);

  // First, look up the DWARF line table.
  ArrayRef<InputSection *> sections = file.getSections();
  uint64_t sectionIndex =
      sec.shndx < sections.size() && sections[sec.shndx] == &sec ? sec.shndx
                                                                 : UndefSection;
  DWARFCache *dwarf = file.getDwarf();
  if (auto info = dwarf->getDILineInfo(msg.offset, sectionIndex))
    printFileLine(s, info->FileName, info->Line);
  else if (auto fileLine = dwarf->getVariableLoc(msg.symName))
    // If it failed, look up again as a variable.
    printFileLine(s, fileLine->first, fileLine->second);
  else
    // File.sourceFile contains STT_FILE symbol, and that is a last resort.
    s << file.sourceFile;
  return s;
}

// Returns a filename string along with an optional section name.
const ELFSyncStream &elf::operator<<(const ELFSyncStream &s,
                                     InputSection::ObjMsg &&msg) {
  auto *sec = msg.sec;
  s << sec->file->getName() << ":(";

  // Find a symbol that encloses a given location.
  if (SymbolRef d = sec->getEnclosingSymbol(msg.offset))
    s << toStr(s.ctx, d);
  else
    s << sec->name() << "+0x" << utohexstr(msg.offset, true);
  s << ')';
  if (!sec->file->archiveName.empty())
    s << " in archive " << sec->file->archiveName;
  return s;
}

InputSection *InputSection::getRelocatedSection() const {
  if (shndx == 0 || !isStaticRelSecType(type))
    return nullptr;
  InputSection **dead = static_cast<const ObjFile *>(file)->deadDependents;
  if (LLVM_UNLIKELY(dead && dead[info()]))
    return dead[info()];
  return file->getSections()[info()];
}
