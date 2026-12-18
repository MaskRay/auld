//===- DWARFDump.cpp - print what src/DWARF.cpp reads from object files ---===//

// The output is a normalized text form that unittests/dwarf-compare.py also
// derives from llvm-dwarfdump. --bench measures throughput instead.

#include "DWARF.h"
#include "ELFTypes.h"
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

using namespace lld;

using namespace lld::elf;
using namespace llvm::ELF;

namespace {
// A relocatable ELF64LE file, read the way LLDDwarfObj reads an ObjFile.
struct Object {
  const char *base = nullptr;
  size_t size = 0;
  ArrayRef<Elf_Shdr> shdrs;
  const char *shstrtab = nullptr;
  ArrayRef<Elf_Sym> syms;
  const char *strtab = nullptr;
  const char *shndxTable = nullptr;
  // Indexed by section: its SHT_RELA or SHT_REL records, sorted by offset.
  struct Relocs {
    const char *data = nullptr;
    size_t count = 0;
    bool isRela = true;
    size_t entSize = sizeof(Elf_Rela);
  };
  std::vector<Relocs> relocs;
  DWARFObject dobj;
  // llvm-dwarfdump prints the units of all of them, lld reads the last.
  unsigned numInfoSections = 0;

  StringRef name(uint32_t i) const { return shstrtab + shdrs[i].sh_name; }

  StringRef content(uint32_t i) {
    const Elf_Shdr &sh = shdrs[i];
    StringRef raw(base + sh.sh_offset,
                  sh.sh_type == SHT_NOBITS ? 0 : sh.sh_size);
    if (!(sh.sh_flags & SHF_COMPRESSED))
      return raw;
    auto *chdr = reinterpret_cast<const Elf_Chdr *>(raw.data());
    if (chdr->ch_type != ELFCOMPRESS_ZLIB) {
      fprintf(stderr, "unsupported compression in %s\n", name(i).str().c_str());
      exit(2);
    }
    uLongf n = chdr->ch_size;
    char *buf = allocN<char>(n ? n : 1);
    if (uncompress(
            reinterpret_cast<Bytef *>(buf), &n,
            reinterpret_cast<const Bytef *>(raw.data() + sizeof(Elf_Chdr)),
            raw.size() - sizeof(Elf_Chdr)) != Z_OK) {
      fprintf(stderr, "uncompress failed\n");
      exit(2);
    }
    return StringRef(buf, n);
  }

  // llvm::object::decodeCrel, into Elf_Rela records.
  static Relocs decodeCrel(StringRef content) {
    DWARFDataExtractor data(content);
    DWARFDataExtractor::Cursor cur(0);
    const uint64_t hdr = data.getULEB128(cur);
    size_t count = hdr / 8;
    const size_t flagBits = hdr & 4 ? 3 : 2;
    const size_t shift = hdr % 4;
    Elf_Rela *out = allocN<Elf_Rela>(count ? count : 1);
    uint64_t offset = 0, addend = 0;
    uint32_t symIdx = 0, type = 0;
    size_t n = 0;
    for (; n != count; ++n) {
      const uint8_t b = data.getU8(cur);
      offset += b >> flagBits;
      if (b >= 0x80)
        offset += (data.getULEB128(cur) << (7 - flagBits)) - (0x80 >> flagBits);
      if (b & 1)
        symIdx += data.getSLEB128(cur);
      if (b & 2)
        type += data.getSLEB128(cur);
      if (b & 4 & hdr)
        addend += data.getSLEB128(cur);
      if (!cur)
        break;
      out[n] = {offset << shift, uint64_t(symIdx) << 32 | type,
                int64_t(addend)};
    }
    return {reinterpret_cast<const char *>(out), n, (hdr & 4) != 0};
  }

  // LLDDwarfObj::findAux.
  static bool find(const void *ctx, const DWARFSection &sec, uint64_t pos,
                   RelocAddrEntry &out) {
    const Object &o = *static_cast<const Object *>(ctx);
    const Relocs &r = o.relocs[sec.id];
    size_t entSize = r.entSize;
    size_t lo = 0, hi = r.count;
    while (lo != hi) {
      size_t mid = (lo + hi) / 2;
      if (read64le(r.data + mid * entSize) < pos)
        lo = mid + 1;
      else
        hi = mid;
    }
    if (lo == r.count || read64le(r.data + lo * entSize) != pos)
      return false;
    auto *rel = reinterpret_cast<const Elf_Rela *>(r.data + lo * entSize);
    const Elf_Sym &sym = o.syms[rel->getSymbol()];
    uint32_t shndx = sym.st_shndx;
    if (shndx == SHN_XINDEX && o.shndxTable)
      shndx = read32le(o.shndxTable + 4 * rel->getSymbol());
    else if (shndx >= SHN_LORESERVE)
      shndx = 0;
    out.SectionIndex = shndx;
    // An undefined or common symbol is not a Defined: its value reads as 0.
    out.Value = sym.st_shndx != SHN_UNDEF && sym.st_shndx != SHN_COMMON
                    ? sym.st_value
                    : 0;
    out.AddLocData = !r.isRela;
    if (r.isRela)
      out.Value += rel->r_addend;
    return true;
  }

  bool open(const char *path) {
    int fd = ::open(path, O_RDONLY);
    if (fd < 0)
      return false;
    struct stat st;
    fstat(fd, &st);
    size = st.st_size;
    void *p = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED || size < sizeof(Elf_Ehdr))
      return false;
    base = static_cast<const char *>(p);
    auto *eh = reinterpret_cast<const Elf_Ehdr *>(base);
    if (memcmp(base, "\177ELF", 4) || eh->e_ident[4] != 2 ||
        eh->e_ident[5] != 1 || eh->e_type != ET_REL)
      return false;
    auto *sh = reinterpret_cast<const Elf_Shdr *>(base + eh->e_shoff);
    uint32_t shnum = eh->e_shnum ? eh->e_shnum : sh[0].sh_size;
    uint32_t shstrndx =
        eh->e_shstrndx == SHN_XINDEX ? sh[0].sh_link : eh->e_shstrndx;
    shdrs = {sh, shnum};
    shstrtab = base + sh[shstrndx].sh_offset;
    relocs.resize(shnum);
    for (uint32_t i = 0; i != shnum; ++i) {
      const Elf_Shdr &s = sh[i];
      if (s.sh_type == SHT_SYMTAB) {
        syms = {reinterpret_cast<const Elf_Sym *>(base + s.sh_offset),
                s.sh_size / sizeof(Elf_Sym)};
        strtab = base + sh[s.sh_link].sh_offset;
      } else if (s.sh_type == SHT_SYMTAB_SHNDX)
        shndxTable = base + s.sh_offset;
      else if ((s.sh_type == SHT_RELA || s.sh_type == SHT_REL) &&
               s.sh_info < shnum)
        relocs[s.sh_info] = {base + s.sh_offset,
                             size_t(s.sh_size / s.sh_entsize),
                             s.sh_type == SHT_RELA, size_t(s.sh_entsize)};
      else if (s.sh_type == SHT_CREL && s.sh_info < shnum)
        relocs[s.sh_info] =
            decodeCrel(StringRef(base + s.sh_offset, s.sh_size));
    }
    dobj.find = find;
    dobj.ctx = this;
    for (uint32_t i = 0; i != shnum; ++i) {
      StringRef n = name(i);
      if (!n.starts_with(".debug_"))
        continue;
      DWARFSection *m = n == ".debug_addr"           ? &dobj.addrSection
                        : n == ".debug_gnu_pubnames" ? &dobj.gnuPubnamesSection
                        : n == ".debug_gnu_pubtypes" ? &dobj.gnuPubtypesSection
                        : n == ".debug_line"         ? &dobj.lineSection
                        : n == ".debug_names"        ? &dobj.namesSection
                        : n == ".debug_ranges"       ? &dobj.rangesSection
                        : n == ".debug_rnglists"     ? &dobj.rnglistsSection
                        : n == ".debug_str_offsets"  ? &dobj.strOffsetsSection
                                                     : nullptr;
      // Type units of DWARF v5 live in .debug_info sections of COMDAT groups.
      if (n == ".debug_info" && !(sh[i].sh_flags & SHF_GROUP))
        m = &dobj.infoSection;
      numInfoSections += n == ".debug_info";
      if (m) {
        m->Data = content(i);
        m->id = i;
      } else if (n == ".debug_abbrev") {
        dobj.abbrevSection = content(i);
      } else if (n == ".debug_str") {
        dobj.strSection = content(i);
      } else if (n == ".debug_line_str") {
        dobj.lineStrSection = content(i);
      }
    }
    return true;
  }

  // "name" idx, as llvm-dwarfdump -v names the section of an address.
  void printSection(uint64_t idx) const {
    if (idx == UndefSection)
      printf(" -");
    else if (idx < shdrs.size())
      printf(" \"%s\" %" PRIu64, name(idx).str().c_str(), idx);
    else
      printf(" ? %" PRIu64, idx);
  }
};

void printDiags(const Diags &diags, size_t from = 0) {
  static const char *const kinds[] = {"warning", "recoverable", "report"};
  for (size_t i = from; i != diags.size(); ++i) {
    // A joined error has one message per line: keep the record on one line.
    std::string msg;
    for (char c : diags[i].msg)
      msg += c == '\n' ? std::string("\\n") : std::string(1, c);
    printf("DIAG %s %s\n", kinds[diags[i].kind], msg.c_str());
  }
}

void dumpCus(Object &o) {
  Diags diags;
  DWARFContext dwarf(o.dobj, diags);
  for (const CuEntry &cu : readCuList(dwarf))
    printf("CU 0x%08" PRIx64 " 0x%08" PRIx64 "\n", cu.cuOffset, cu.cuLength);
  printDiags(diags);
}

// The loop of lld's readAddressAreas, before its InputSection filter.
void dumpRanges(Object &o) {
  Diags diags;
  DWARFContext dwarf(o.dobj, diags);
  uint32_t cuIdx = 0;
  readCuList(dwarf);
  ArrayRef<DWARFUnit *> units = dwarf.compile_units();
  printDiags(diags);
  diags.clear();
  for (DWARFUnit *cu : units) {
    DWARFAddressRangesVector ranges;
    Error e = cu->tryExtractDIEsIfNeeded(false);
    if (!e)
      e = cu->collectAddressRanges(ranges);
    printDiags(diags);
    diags.clear();
    if (e) {
      printf("RANGEERR %u %s\n", cuIdx, e.msg.c_str());
      return;
    }
    for (const DWARFAddressRange &r : ranges) {
      printf("RANGE 0x%08" PRIx64 " 0x%016" PRIx64 " 0x%016" PRIx64,
             cu->getOffset(), r.LowPC, r.HighPC);
      o.printSection(r.SectionIndex);
      putchar('\n');
    }
    ++cuIdx;
  }
  ArenaVec<AddressEntry> areas;
  Diags diags2;
  DWARFContext dwarf2(o.dobj, diags2);
  if (!readAddressAreas(dwarf2, areas))
    printf("AREAS %u\n", areas.size);
}

void printString(const char *s) {
  putchar('"');
  for (; *s; ++s) {
    if (*s == '\\' || *s == '"')
      putchar('\\');
    putchar(*s);
  }
  putchar('"');
}

// The tables of .debug_line in section order, as DWARFDebugLine::SectionParser
// walks them; a table takes its unit from the first DW_AT_stmt_list naming it.
void dumpLine(Object &o) {
  Diags diags;
  DWARFContext dwarf(o.dobj, diags);
  std::map<uint64_t, DWARFUnit *> lineToUnit;
  for (DWARFUnit *cu : dwarf.compile_units())
    if (DWARFDie die = cu->getUnitDIE())
      if (auto off = dwarf::toSectionOffset(die.find(dwarf::DW_AT_stmt_list)))
        lineToUnit.insert({*off, cu});
  diags.clear();
  uint64_t offset = 0;
  DWARFDataExtractor data(o.dobj, o.dobj.lineSection, 0);
  while (data.isValidOffset(offset)) {
    auto it = lineToUnit.find(offset);
    DWARFUnit *u = it == lineToUnit.end() ? nullptr : it->second;
    data.setAddressSize(u ? u->getAddressByteSize() : 0);
    DWARFDebugLine::LineTable lt;
    uint64_t oldOffset = offset;
    Error e = lt.parse(data, &offset, dwarf, u, diags);
    const DWARFDebugLine::Prologue &p = lt.Prologue;
    printf("LINE 0x%08" PRIx64 " version %u\n", oldOffset, p.getVersion());
    unsigned base = p.getVersion() >= 5 ? 0 : 1;
    for (size_t i = 0; i != p.IncludeDirectories.size(); ++i) {
      printf("DIR %zu ", i + base);
      printString(dwarf::toString(p.IncludeDirectories[i], "<invalid>"));
      putchar('\n');
    }
    for (size_t i = 0; i != p.FileNames.size(); ++i) {
      printf("FILE %zu %" PRIu64 " ", i + base, p.FileNames[i].DirIdx);
      printString(dwarf::toString(p.FileNames[i].Name, "<invalid>"));
      putchar('\n');
    }
    for (const DWARFDebugLine::Row &r : lt.Rows)
      printf("ROW 0x%016" PRIx64 " %u %u %u %u%s\n", r.Address.Address, r.Line,
             r.Column, r.File, r.OpIndex, r.EndSequence ? " end_sequence" : "");
    printDiags(diags);
    diags.clear();
    if (e)
      printf("LINEERR %s\n", e.msg.c_str());
    // SectionParser::moveToNextTable
    bool lengthValid =
        p.isDWARF64() ? true : p.TotalLength < dwarf::DW_LENGTH_lo_reserved;
    if (!lengthValid || p.TotalLength == 0)
      break;
    offset = oldOffset + p.TotalLength + p.sizeofTotalLength();
  }
}

void dumpPub(Object &o) {
  for (int types = 0; types != 2; ++types) {
    const DWARFSection &sec =
        types ? o.dobj.gnuPubtypesSection : o.dobj.gnuPubnamesSection;
    Diags diags;
    ArenaVec<DWARFDebugPubTable::SetHeader> sets;
    ArenaVec<DWARFDebugPubTable::Entry> entries;
    DWARFDebugPubTable::parse(DWARFDataExtractor(o.dobj, sec, 8), true, sets,
                              entries, diags);
    uint32_t e = 0;
    for (uint32_t i = 0; i != sets.size; ++i) {
      const auto &s = sets[i];
      printf("%s 0x%" PRIx64 " %u 0x%08" PRIx64 " 0x%08" PRIx64 "\n",
             types ? "PUBTYPES" : "PUBNAMES", s.Length, s.Version, s.Offset,
             s.Size);
      for (; e != entries.size && entries[e].SetIndex == i; ++e) {
        printf("PUB 0x%08" PRIx64 " 0x%02x ", entries[e].SecOffset,
               entries[e].Descriptor);
        printString(entries[e].Name.str().c_str());
        putchar('\n');
      }
    }
    for (Diag &d : diags)
      d.msg = (types ? "(.debug_gnu_pubtypes): " : "(.debug_gnu_pubnames): ") +
              d.msg;
    printDiags(diags);
  }
}

void dumpNames(Object &o) {
  DWARFDataExtractor as(o.dobj, o.dobj.namesSection, 8);
  DWARFDebugNames names(as);
  Error e = names.extract();
  for (const DWARFDebugNames::NameIndex &ni : names.NameIndices) {
    const auto &h = ni.getHeader();
    printf("NAMES 0x%" PRIx64 " length 0x%" PRIx64
           " format %s version %u cus %u ltus %u "
           "ftus %u buckets %u names %u abbrevsize %u aug '%s'\n",
           ni.getUnitOffset(), h.UnitLength,
           h.Format == dwarf::DWARF64 ? "DWARF64" : "DWARF32", h.Version,
           h.CompUnitCount, h.LocalTypeUnitCount, h.ForeignTypeUnitCount,
           h.BucketCount, h.NameCount, h.AbbrevTableSize,
           h.AugmentationString.str().c_str());
    const auto &l = ni.getOffsets();
    printf("OFFSETS %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
           " %" PRIu64 "\n",
           l.CUsBase, l.BucketsBase, l.HashesBase, l.StringOffsetsBase,
           l.EntryOffsetsBase, l.EntriesBase);
    for (const DWARFDebugNames::Abbrev &a : ni.getAbbrevs()) {
      printf("ABBREV 0x%x tag 0x%x", a.Code, unsigned(a.Tag));
      for (const auto &attr : a.Attributes())
        printf(" 0x%x:0x%x", attr.Index, unsigned(attr.Form));
      putchar('\n');
    }
  }
  if (e)
    printf("NAMESERR %s\n", e.msg.c_str());
}

// InputSectionBase::SrcMsg of lld: the line table, then the variable, then
// the STT_FILE name.
std::string srcMsg(Object &o, DWARFCache &cache, uint64_t sec, uint64_t off,
                   StringRef sym) {
  auto fileLine = [](const std::string &path, unsigned line) {
    size_t slash = path.rfind('/');
    std::string filename =
        slash == std::string::npos ? path : path.substr(slash + 1);
    if (filename.empty() && !path.empty())
      filename = ".";
    std::string r = filename + ":" + std::to_string(line);
    if (filename != path)
      r += " (" + path + ":" + std::to_string(line) + ")";
    return r;
  };
  if (auto info = cache.getDILineInfo(off, sec))
    return fileLine(info->FileName, info->Line);
  if (auto loc = cache.getVariableLoc(sym))
    return fileLine(loc->first, loc->second);
  std::string sourceFile;
  for (const Elf_Sym &s : o.syms)
    if (s.getBinding() == STB_LOCAL && s.getType() == STT_FILE)
      sourceFile = o.strtab + s.st_name;
  return sourceFile;
}

// The source location lld prints for each query SEC:OFFSET:SYMBOL and, with
// --symbols, for the definition of each global symbol.
void dumpCache(Object &o, const std::vector<std::string> &queries, bool symbols,
               bool undefRefs) {
  Diags diags;
  DWARFCache cache(o.dobj, diags);
  printDiags(diags);
  for (const std::string &q : queries) {
    uint64_t sec = strtoull(q.c_str(), nullptr, 0);
    size_t colon = q.find(':');
    uint64_t off = strtoull(q.c_str() + colon + 1, nullptr, 0);
    std::string sym = q.substr(q.find(':', colon + 1) + 1);
    printf("SRCMSG %s %s\n", q.c_str(),
           srcMsg(o, cache, sec, off, sym).c_str());
  }
  // lld's scan order: allocated sections by index, relocations in order. It
  // reports the first three references of each undefined symbol.
  if (undefRefs) {
    std::map<uint32_t, unsigned> seen;
    for (uint32_t i = 0; i != o.shdrs.size(); ++i) {
      const Object::Relocs &r = o.relocs[i];
      if (!(o.shdrs[i].sh_flags & SHF_ALLOC))
        continue;
      for (size_t j = 0; j != r.count; ++j) {
        auto *rel = reinterpret_cast<const Elf_Rela *>(r.data + j * r.entSize);
        const Elf_Sym &s = o.syms[rel->getSymbol()];
        if (s.getBinding() != STB_GLOBAL || s.st_shndx != SHN_UNDEF ||
            ++seen[rel->getSymbol()] > 3)
          continue;
        // Without line information lld looks up the variable around the
        // reference (getEnclosingSymbol), else the undefined symbol.
        const char *name = o.strtab + s.st_name, *enclosing = name;
        for (const Elf_Sym &d : o.syms.slice(1))
          if (d.st_shndx == i && d.st_value <= rel->r_offset &&
              rel->r_offset < d.st_value + d.st_size) {
            enclosing = o.strtab + d.st_name;
            break;
          }
        printf("UNDEF %s %s\n", name,
               srcMsg(o, cache, i, rel->r_offset, enclosing).c_str());
      }
    }
  }
  if (!symbols)
    return;
  for (size_t i = 0; i != o.syms.size(); ++i) {
    const Elf_Sym &s = o.syms[i];
    if (s.getBinding() == STB_LOCAL || s.st_shndx == SHN_UNDEF ||
        s.st_shndx == SHN_COMMON || s.st_shndx == SHN_ABS)
      continue;
    uint32_t shndx =
        s.st_shndx == SHN_XINDEX ? read32le(o.shndxTable + 4 * i) : s.st_shndx;
    const char *name = o.strtab + s.st_name;
    printf("SYM %s %s\n", name,
           srcMsg(o, cache, shndx, s.st_value, name).c_str());
  }
}

double now() {
  return std::chrono::duration<double>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

// Reads every byte of a section so that page faults are not timed.
uint64_t touch(StringRef s) {
  uint64_t sum = 0;
  for (size_t i = 0; i < s.size(); i += 64)
    sum += uint8_t(s[i]);
  return sum;
}

void bench(std::vector<Object> &objs, int reps) {
  uint64_t infoBytes = 0, rangeBytes = 0, lineBytes = 0, pubBytes = 0, sink = 0;
  for (Object &o : objs) {
    const DWARFObject &d = o.dobj;
    infoBytes += d.infoSection.Data.size();
    rangeBytes += d.rangesSection.Data.size() + d.rnglistsSection.Data.size() +
                  d.addrSection.Data.size();
    lineBytes += d.lineSection.Data.size();
    pubBytes +=
        d.gnuPubnamesSection.Data.size() + d.gnuPubtypesSection.Data.size();
    for (const DWARFSection *s :
         {&d.infoSection, &d.rangesSection, &d.rnglistsSection, &d.addrSection,
          &d.lineSection, &d.gnuPubnamesSection, &d.gnuPubtypesSection,
          &d.strOffsetsSection})
      sink += touch(s->Data);
    sink +=
        touch(d.abbrevSection) + touch(d.strSection) + touch(d.lineStrSection);
    for (const Object::Relocs &r : o.relocs)
      sink += touch(StringRef(r.data, r.count * r.entSize));
  }
  auto best = [&](auto fn) {
    double t = 1e30;
    for (int i = 0; i != reps; ++i) {
      double t0 = now();
      fn();
      t = std::min(t, now() - t0);
    }
    return t;
  };
  auto mbs = [](uint64_t bytes, double t) { return bytes / 1e6 / t; };

  uint64_t cus = 0, areas = 0;
  double t = best([&] {
    cus = areas = 0;
    for (Object &o : objs) {
      Diags diags;
      DWARFContext dwarf(o.dobj, diags);
      cus += readCuList(dwarf).size;
      ArenaVec<AddressEntry> a;
      readAddressAreas(dwarf, a);
      areas += a.size;
    }
  });
  printf("cu list + address areas, all DIEs walked as lld does: %.3f s, %.0f "
         "MB/s of "
         ".debug_info (%" PRIu64 " CUs, %" PRIu64
         " areas, %.1f MB info, %.1f MB "
         "ranges/rnglists/addr)\n",
         t, mbs(infoBytes, t), cus, areas, infoBytes / 1e6, rangeBytes / 1e6);

  t = best([&] {
    areas = 0;
    for (Object &o : objs) {
      Diags diags;
      DWARFContext dwarf(o.dobj, diags);
      DWARFAddressRangesVector r;
      for (DWARFUnit *cu : dwarf.compile_units())
        if (!cu->tryExtractDIEsIfNeeded(true))
          cu->collectAddressRanges(r);
      areas += r.size;
    }
  });
  printf("cu list + address ranges, unit DIE only: %.3f s, %.0f MB/s of range "
         "data, %.0f "
         "MB/s of .debug_info (%" PRIu64 " ranges)\n",
         t, mbs(rangeBytes, t), mbs(infoBytes, t), areas);

  uint64_t entries = 0;
  t = best([&] {
    entries = 0;
    for (Object &o : objs) {
      Diags diags;
      ArenaVec<DWARFDebugPubTable::SetHeader> sets;
      ArenaVec<DWARFDebugPubTable::Entry> e;
      for (const DWARFSection *s :
           {&o.dobj.gnuPubnamesSection, &o.dobj.gnuPubtypesSection})
        DWARFDebugPubTable::parse(DWARFDataExtractor(o.dobj, *s, 8), true, sets,
                                  e, diags);
      entries += e.size;
    }
  });
  if (pubBytes)
    printf("gnu_pubnames + gnu_pubtypes: %.3f s, %.0f MB/s (%" PRIu64
           " entries, %.1f MB)\n",
           t, mbs(pubBytes, t), entries, pubBytes / 1e6);

  // Line tables: parse through DWARFCache, then look up the middle of each
  // sequence the way getDILineInfo is asked for a section offset.
  uint64_t rows = 0, lookups = 0, hits = 0;
  double tParse = 1e30, tLookup = 1e30;
  for (int i = 0; i != reps; ++i) {
    rows = lookups = hits = 0;
    double parse = 0, lookup = 0;
    for (Object &o : objs) {
      Diags diags;
      double t0 = now();
      DWARFContext dwarf(o.dobj, diags);
      std::vector<const DWARFDebugLine::LineTable *> tables;
      for (DWARFUnit *cu : dwarf.compile_units()) {
        Error err;
        if (const DWARFDebugLine::LineTable *lt =
                dwarf.getLineTableForUnit(cu, err))
          tables.push_back(lt);
      }
      double t1 = now();
      for (const DWARFDebugLine::LineTable *lt : tables) {
        rows += lt->Rows.size();
        for (const DWARFDebugLine::Sequence &s : lt->Sequences) {
          uint32_t row = lt->lookupAddress(
              {s.LowPC + (s.HighPC - s.LowPC) / 2, s.SectionIndex});
          ++lookups;
          hits += row != DWARFDebugLine::LineTable::UnknownRowIndex;
          sink += row;
        }
      }
      parse += t1 - t0;
      lookup += now() - t1;
    }
    tParse = std::min(tParse, parse);
    tLookup = std::min(tLookup, lookup);
  }
  printf("line tables: parse %.3f s, %.0f MB/s of .debug_line (%" PRIu64
         " rows, %.1f MB); "
         "lookup %.1f ns each (%" PRIu64 " lookups, %" PRIu64 " hits)\n",
         tParse, mbs(lineBytes, tParse), rows, lineBytes / 1e6,
         lookups ? tLookup / lookups * 1e9 : 0, lookups, hits);
  if (sink == 1)
    putchar(' ');
}
} // namespace

int main(int argc, char **argv) {
  bool cus = false, ranges = false, line = false, pub = false, names = false,
       cache = false;
  bool symbols = false, undefRefs = false;
  int benchReps = 0;
  std::vector<std::string> queries, files;
  for (int i = 1; i < argc; ++i) {
    StringRef a = argv[i];
    if (a == "--cus")
      cus = true;
    else if (a == "--ranges")
      ranges = true;
    else if (a == "--line")
      line = true;
    else if (a == "--pub")
      pub = true;
    else if (a == "--names")
      names = true;
    else if (a == "--cache")
      cache = true;
    else if (a == "--symbols")
      symbols = true;
    else if (a == "--undef-refs")
      undefRefs = true;
    else if (a.starts_with("--srcmsg="))
      queries.push_back(a.substr(9).str());
    else if (a.starts_with("--bench="))
      benchReps = atoi(a.substr(8).str().c_str());
    else if (a.starts_with("@")) {
      FILE *f = fopen(argv[i] + 1, "r");
      char buf[4096];
      while (f && fgets(buf, sizeof(buf), f)) {
        buf[strcspn(buf, "\n")] = 0;
        if (buf[0])
          files.push_back(buf);
      }
      if (f)
        fclose(f);
    } else
      files.push_back(a.str());
  }
  if (benchReps) {
    std::vector<Object> objs;
    objs.reserve(files.size());
    for (const std::string &f : files) {
      objs.emplace_back();
      if (!objs.back().open(f.c_str()))
        objs.pop_back();
      else
        objs.back().dobj.ctx = &objs.back();
    }
    printf("%zu objects\n", objs.size());
    bench(objs, benchReps);
    return 0;
  }
  int ret = 0;
  for (const std::string &f : files) {
    Object o;
    printf("OBJECT %s\n", f.c_str());
    if (!o.open(f.c_str())) {
      printf("SKIP not a relocatable ELF64LE file\n");
      ret = 1;
      continue;
    }
    if (o.numInfoSections > 1)
      printf("INFOSECTIONS %u\n", o.numInfoSections);
    if (cus)
      dumpCus(o);
    if (ranges)
      dumpRanges(o);
    if (line)
      dumpLine(o);
    if (pub)
      dumpPub(o);
    if (names)
      dumpNames(o);
    if (cache || symbols || undefRefs || !queries.empty())
      dumpCache(o, queries, symbols, undefRefs);
  }
  return ret;
}
