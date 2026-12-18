//===- MapFile.cpp - port of lld/ELF/MapFile.cpp --------------------------===//

// -Map: output sections, their input sections and their symbols by address.
// Workers format parts of the file; the main thread writes them in order.

#include "MapFile.h"
#include "InputFiles.h"
#include "LinkerScript.h"
#include "Memtag.h"
#include "OutputSections.h"
#include "Relocations.h"
#include "Support/Parallel.h"
#include "Support/TimeProfiler.h"
#include "Support/Timer.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include <mutex>

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

namespace {
// A symbol that the map prints below `sec`. (file, index) is its place in
// lld's getSymbols order: object file, then symbol table index.
struct MapSymbol {
  const InputSection *sec;
  uint64_t va;
  uint32_t file;
  uint32_t index;
};

// The symbols of the sections of one input file (the last bucket: of the
// linker's own sections), sorted by section, then address, then place.
struct Bucket {
  MapSymbol *syms = nullptr;
  size_t num = 0;
  // Symbols of this file that sit in sections of other files.
  MapSymbol *foreign = nullptr;
  size_t numForeign = 0;
  // toStr(file) of an object file.
  std::string name;
};

struct MapWriter {
  Ctx &ctx;
  SmallVector<Bucket, 0> buckets;
  DenseMap<const InputFile *, uint32_t> fileIndex;

  explicit MapWriter(Ctx &ctx) : ctx(ctx) {}
  uint32_t bucketOf(const InputSection *sec) const;
  void writeFileName(std::string &os, const InputFile *file) const;
  template <class Fn> void forEachSymbol(uint32_t fileIdx, Fn fn) const;
  void collectSymbols();
  void sortBucket(Bucket &b, ArrayRef<MapSymbol> extra);
  void writeSymbols(std::string &os, const InputSection *isec) const;
  void writeEhFrame(std::string &os, const EhFrameSection *sec) const;
  void writeSections(std::string &os, const OutputSection *osec,
                     ArrayRef<InputSection *> sections) const;
  void write(int fd);
};
} // namespace

static constexpr char indent8[] = "        ";          // 8 spaces
static constexpr char indent16[] = "                "; // 16 spaces
static constexpr size_t mapTaskSize = 128;

// Appends v right-justified in `width` columns, as %*llx or %*lld do.
static char *writeNum(char *p, uint64_t v, int width, unsigned base) {
  char digits[20];
  int n = 0;
  do {
    digits[n++] = "0123456789abcdef"[v % base];
    v /= base;
  } while (v);
  for (int i = n; i < width; ++i)
    *p++ = ' ';
  while (n)
    *p++ = digits[--n];
  return p;
}

// The width of the VMA and LMA columns: 16 for ELF64, 8 for ELF32.
static int addrWidth = 16;

// Print out the first three columns of a line.
static void writeHeader(std::string &os, uint64_t vma, uint64_t lma,
                        uint64_t size, uint64_t align) {
  char buf[88];
  char *p = writeNum(buf, vma, addrWidth, 16);
  *p++ = ' ';
  p = writeNum(p, lma, addrWidth, 16);
  *p++ = ' ';
  p = writeNum(p, size, 8, 16);
  *p++ = ' ';
  p = writeNum(p, align, 5, 10);
  *p++ = ' ';
  os.append(buf, p);
}

uint32_t MapWriter::bucketOf(const InputSection *sec) const {
  auto it = fileIndex.find(sec->file);
  return it == fileIndex.end() ? buckets.size() - 1 : it->second;
}

void MapWriter::writeFileName(std::string &os, const InputFile *file) const {
  auto it = fileIndex.find(file);
  os += it == fileIndex.end() ? toStr(ctx, file) : buckets[it->second].name;
}

// Calls fn(section, symbol index) for all symbols that we want to print out,
// in symbol table order: lld's getSymbols for one file.
template <class Fn>
void MapWriter::forEachSymbol(uint32_t fileIdx, Fn fn) const {
  const ObjFile &f = *ctx.objectFiles[fileIdx];
  ArrayRef<Elf_Sym> syms = f.getELFSyms();
  const uint32_t firstGlobal = f.getFirstGlobal();
  // lld keys a symbol of a mergeable or .eh_frame section by its input
  // section, which no output section lists: such symbols are not printed.
  for (uint32_t i = 1; i < firstGlobal; ++i) {
    const Elf_Sym &es = syms[i];
    if (es.getType() == STT_SECTION || es.st_shndx == SHN_UNDEF)
      continue;
    const InputSection *sec = f.getSections()[f.getSectionIndex(es, i)];
    if (!sec || sec == ctx.discardedSec)
      continue;
    if (es.getType() == STT_GNU_IFUNC &&
        (f.getLocalFlags(i) & HAS_DIRECT_RELOC))
      sec = ctx.in.iplt;
    if (sec->isDirect() && sec->isLive())
      fn(sec, i);
  }
  ArrayRef<Symbol *> globals = f.getGlobalSymbols();
  for (uint32_t i = 0, e = globals.size(); i != e; ++i) {
    const Symbol &sym = *globals[i];
    if (!sym.isDefined() || sym.isSection())
      continue;
    const InputSection *sec = sym.section;
    if (!sec || !sec->isLive() || !sec->isDirect())
      continue;
    if (sec->kind == InputSection::Synthetic) {
      // resolveMergedSymbols moved the symbol to the merged section.
      if (sec->flags & SHF_MERGE)
        continue;
      if (sym.file != &f && !sym.hasFlag(NEEDS_COPY) && !sec->bss)
        continue;
    } else if (sym.file != &f && !sym.hasFlag(NEEDS_COPY)) {
      continue;
    }
    fn(sec, firstGlobal + i);
  }
}

// lld's getSymbols and getSectionSyms: the symbols by section, each list
// sorted by address.
void MapWriter::collectSymbols() {
  const size_t numFiles = ctx.objectFiles.size();
  buckets.resize(numFiles + 1);
  for (size_t i = 0; i != numFiles; ++i)
    fileIndex[ctx.objectFiles[i]] = i;

  DeferredDiags diags;
  parallelFor(ctx, 0, numFiles, [&](size_t i) {
    const ObjFile &f = *ctx.objectFiles[i];
    Bucket &b = buckets[i];
    b.name = toStr(ctx, &f);
    size_t num = 0, numForeign = 0;
    forEachSymbol(i, [&](const InputSection *sec, uint32_t) {
      ++(sec->file == &f ? num : numForeign);
    });
    b.syms = allocN<MapSymbol>(num);
    b.foreign = allocN<MapSymbol>(numForeign);
    const uint32_t firstGlobal = f.getFirstGlobal();
    runDeferred(diags, i, [&] {
      forEachSymbol(i, [&](const InputSection *sec, uint32_t idx) {
        uint64_t va = idx < firstGlobal
                          ? getLocalVA(f, idx, 0)
                          : f.getGlobalSymbols()[idx - firstGlobal]->getVA(ctx);
        MapSymbol s{sec, va, uint32_t(i), idx};
        if (sec->file == &f)
          b.syms[b.num++] = s;
        else
          b.foreign[b.numForeign++] = s;
      });
    });
  });
  // lld asks for every address twice (getSectionSyms, getSymbolStrings), so
  // a diagnostic of getVA (STT_TLS without PT_TLS) comes out in two rounds.
  std::vector<DeferredDiags::Diag> first;
  for (DeferredDiags::Diag &d : diags.diags) {
    if (!d.once)
      first.push_back(d);
    d.task += numFiles;
  }
  diags.diags.insert(diags.diags.end(), first.begin(), first.end());
  ctx.e.replay(diags);

  // Hand the foreign symbols to the buckets of their sections: a counting
  // sort, so they stay in file order.
  auto foreignOf = [&](size_t i) {
    return ArrayRef(buckets[i].foreign, buckets[i].numForeign);
  };
  SmallVector<uint32_t, 0> start(numFiles + 2);
  for (size_t i = 0; i != numFiles; ++i)
    for (const MapSymbol &s : foreignOf(i))
      ++start[bucketOf(s.sec) + 1];
  for (size_t i = 0; i <= numFiles; ++i)
    start[i + 1] += start[i];
  SmallVector<MapSymbol, 0> foreign(start.back());
  SmallVector<uint32_t, 0> next(start.begin(), start.end() - 1);
  for (size_t i = 0; i != numFiles; ++i)
    for (const MapSymbol &s : foreignOf(i))
      foreign[next[bucketOf(s.sec)]++] = s;
  parallelFor(ctx, 0, numFiles + 1, [&](size_t i) {
    sortBucket(buckets[i],
               ArrayRef(foreign).slice(start[i], start[i + 1] - start[i]));
  });
}

void MapWriter::sortBucket(Bucket &b, ArrayRef<MapSymbol> extra) {
  if (!extra.empty()) {
    MapSymbol *all = allocN<MapSymbol>(b.num + extra.size());
    std::copy_n(b.syms, b.num, all);
    std::copy(extra.begin(), extra.end(), all + b.num);
    b.syms = all;
    b.num += extra.size();
  }
  // Sort symbols by address. We want to print out symbols in the order in the
  // output file rather than the order they appeared in the input files.
  std::sort(b.syms, b.syms + b.num, [](const MapSymbol &l, const MapSymbol &r) {
    return std::tuple(uintptr_t(l.sec), l.va, l.file, l.index) <
           std::tuple(uintptr_t(r.sec), r.va, r.file, r.index);
  });

  // Deduplicate symbols which need a canonical PLT entry/copy relocation or
  // sit in a COMMON section: each referring file lists one, at one address.
  auto symbolOf = [&](const MapSymbol &s) -> const Symbol * {
    const ObjFile &f = *ctx.objectFiles[s.file];
    return s.index < f.getFirstGlobal()
               ? nullptr
               : f.getGlobalSymbols()[s.index - f.getFirstGlobal()];
  };
  size_t out = 0;
  for (size_t i = 0, runBegin = 0; i != b.num; ++i) {
    const MapSymbol &s = b.syms[i];
    if (out && (b.syms[out - 1].sec != s.sec || b.syms[out - 1].va != s.va))
      runBegin = out;
    bool dup = false;
    if (out != runBegin)
      if (const Symbol *sym = symbolOf(s))
        for (size_t j = runBegin; j != out && !dup; ++j)
          dup = symbolOf(b.syms[j]) == sym;
    if (!dup)
      b.syms[out++] = s;
  }
  b.num = out;
}

void MapWriter::writeSymbols(std::string &os, const InputSection *isec) const {
  const Bucket &b = buckets[bucketOf(isec)];
  const MapSymbol *begin = b.syms, *end = begin + b.num;
  const MapSymbol *s =
      std::partition_point(begin, end, [=](const MapSymbol &m) {
        return uintptr_t(m.sec) < uintptr_t(isec);
      });
  const OutputSection *osec = isec->parent;
  for (; s != end && s->sec == isec; ++s) {
    const ObjFile &f = *ctx.objectFiles[s->file];
    const uint32_t firstGlobal = f.getFirstGlobal();
    uint64_t lma = osec ? osec->getLMA() + s->va - osec->addr : 0;
    if (s->index < firstGlobal) {
      // A canonical ifunc is its .iplt entry, which has no size.
      bool inIplt = isec == ctx.in.iplt;
      writeHeader(os, s->va, lma, inIplt ? 0 : f.getELFSyms()[s->index].st_size,
                  1);
      os += indent16;
      os += toStr(ctx, SymbolRef{&f, s->index});
    } else {
      const Symbol &sym = *f.getGlobalSymbols()[s->index - firstGlobal];
      writeHeader(os, s->va, lma, sym.getSize(), 1);
      os += indent16;
      os += toStr(ctx, sym);
    }
    os += '\n';
  }
}

// Print .eh_frame contents piece by piece. Pieces that are contiguous both
// in the input file and in the output are squashed.
void MapWriter::writeEhFrame(std::string &os, const EhFrameSection *sec) const {
  struct Piece {
    const EhInputSection *sec;
    uint64_t inputOff, outputOff, size;
  };
  SmallVector<Piece, 0> pieces;
  auto add = [&](const EhInputSection *s, const EhSectionPiece &p) {
    if (p.outputOff == -1)
      return;
    // If P is adjacent to Last, squash the two.
    if (!pieces.empty()) {
      Piece &last = pieces.back();
      if (last.sec == s && last.inputOff + last.size == p.inputOff &&
          last.outputOff + last.size == uint64_t(p.outputOff)) {
        last.size += p.size;
        return;
      }
    }
    pieces.push_back({s, p.inputOff, uint64_t(p.outputOff), p.size});
  };

  // Gather section pieces in output order.
  for (const EhInputSection *s : sec->sections)
    for (const EhSectionPiece &cie : ArrayRef(s->cies, s->numCies))
      add(s, cie);
  for (const EhInputSection *s : sec->sections)
    for (const EhSectionPiece &fde : ArrayRef(s->fdes, s->numFdes))
      add(s, fde);

  // Print out section pieces.
  const OutputSection *osec = sec->parent;
  for (const Piece &p : pieces) {
    writeHeader(os, osec->addr + p.outputOff, osec->getLMA() + p.outputOff,
                p.size, 1);
    os += indent8;
    writeFileName(os, p.sec->file);
    os += ":(";
    os += p.sec->name();
    os += "+0x";
    os += utohexstr(p.inputOff, true);
    os += ")\n";
  }
}

// Dump symbols for each input section.
void MapWriter::writeSections(std::string &os, const OutputSection *osec,
                              ArrayRef<InputSection *> sections) const {
  for (const InputSection *isec : sections) {
    if (isec == ctx.in.ehFrame) {
      writeEhFrame(os, ctx.in.ehFrame);
      continue;
    }

    writeHeader(os, isec->getVA(), osec->getLMA() + isec->outSecOff, isec->size,
                isec->addralign());
    os += indent8;
    writeFileName(os, isec->file);
    os += ":(";
    os += isec->name();
    os += ")\n";
    writeSymbols(os, isec);
  }
}

void MapWriter::write(int fd) {
  // Collect symbol info that we want to print out.
  collectSymbols();

  // What one part holds: the lines up to an output section's first input
  // sections, or mapTaskSize input sections.
  struct Task {
    const OutputSection *osec;
    ArrayRef<InputSection *> sections;
  };
  SmallVector<Task, 0> tasks;
  std::vector<std::string> parts;
  // Print out the header line.
  addrWidth = ctx.arg.is64 ? 16 : 8;
  std::string os = ctx.arg.is64 ? "             VMA              LMA     Size "
                                  "Align Out     In      Symbol\n"
                                : "     VMA      LMA     Size Align Out     "
                                  "In      Symbol\n";
  auto flush = [&] {
    parts.push_back(std::move(os));
    tasks.push_back({});
    os.clear();
  };

  const OutputSection *osec = nullptr;
  for (const Command &cmd : ctx.sectionCommands) {
    if (const SymbolAssignment *assign = cmd.assign) {
      if (assign->provide && !assign->sym)
        continue;
      uint64_t lma = osec ? osec->getLMA() + assign->addr - osec->addr : 0;
      writeHeader(os, assign->addr, lma, assign->size, 1);
      os += assign->commandString;
      os += '\n';
      continue;
    }

    osec = cmd.osec;
    writeHeader(os, osec->addr, osec->getLMA(), osec->size(), osec->addralign);
    os += osec->name;
    os += '\n';

    for (const LayoutCommand &sub : osec->commands) {
      if (sub.isInput()) {
        if (sub.sections.empty())
          continue;
        flush();
        for (size_t i = 0, n = sub.sections.size(); i < n; i += mapTaskSize) {
          parts.emplace_back();
          tasks.push_back({osec, ArrayRef<InputSection *>(sub.sections)
                                     .slice(i, std::min(mapTaskSize, n - i))});
        }
      } else if (auto *data = dyn_cast<ByteCommand>(sub.ast)) {
        writeHeader(os, osec->addr + data->offset,
                    osec->getLMA() + data->offset, data->size, 1);
        os += indent8;
        os += data->commandString;
        os += '\n';
      } else if (auto *assign = dyn_cast<SymbolAssignment>(sub.ast)) {
        if (assign->provide && !assign->sym)
          continue;
        writeHeader(os, assign->addr,
                    osec->getLMA() + assign->addr - osec->addr, assign->size,
                    1);
        os += indent8;
        os += assign->commandString;
        os += '\n';
      }
    }
  }
  flush();

  // The workers format the parts in increasing order while this thread
  // writes those that are complete and formats when it has none to write.
  const size_t n = tasks.size();
  std::unique_ptr<std::atomic<bool>[]> done(new std::atomic<bool>[n]());
  // A written part's buffer is reused: its pages are mapped and in cache.
  std::vector<std::string> pool;
  std::mutex mu;
  AsyncFor format(ctx, n, [&](size_t i) {
    if (tasks[i].osec) {
      {
        std::lock_guard lock(mu);
        if (!pool.empty()) {
          parts[i] = std::move(pool.back());
          pool.pop_back();
        }
      }
      writeSections(parts[i], tasks[i].osec, tasks[i].sections);
    }
    done[i].store(true, std::memory_order_release);
  });
  for (size_t i = 0; i != n; ++i) {
    while (!done[i].load(std::memory_order_acquire))
      if (!format.help())
        cpuRelax();
    ctx.writeAuxiliaryFile(fd, parts[i], /*last=*/false);
    parts[i].clear();
    std::lock_guard lock(mu);
    pool.push_back(std::move(parts[i]));
  }
  format.join();
}

// --cref: for each global symbol, the file that defines it followed by the
// files that use it.
static void writeCref(Ctx &ctx, std::string &os) {
  // Collect symbols and files.
  MapVector<Symbol *, SetVector<InputFile *>> map;
  for (ObjFile *file : ctx.objectFiles) {
    // Local symbols are not in the table.
    for (Symbol *sym : file->getGlobalSymbols())
      if (sym->isShared() ||
          (sym->isDefined() && finalBinding(ctx, *sym) != STB_LOCAL))
        map[sym].insert(file);
  }

  auto print = [&](StringRef a, StringRef b) {
    os += a;
    if (a.size() < 49)
      os.append(49 - a.size(), ' ');
    os += ' ';
    os += b;
    os += '\n';
  };

  // Print a blank line and a header. The format matches GNU ld.
  os += "\nCross Reference Table\n\n";
  print("Symbol", "File");

  // Print out a table.
  for (auto &kv : map) {
    Symbol *sym = kv.first;
    SetVector<InputFile *> &files = kv.second;

    print(toStr(ctx, *sym), toStr(ctx, sym->file));
    for (InputFile *file : files)
      if (file != sym->file)
        print("", toStr(ctx, file));
  }
}

void elf::writeMapAndCref(Ctx &ctx) {
  if (ctx.arg.mapFile.empty() && !ctx.arg.cref)
    return;

  TimeTraceScope timeScope("Write map file");
  Timer t("map");

  // Open a map file for writing.
  StringRef mapFile = ctx.arg.mapFile.empty() ? "-" : ctx.arg.mapFile;
  int fd = ctx.openAuxiliaryFile(mapFile);
  if (fd < 0) {
    ErrAlways(ctx) << "cannot open " << mapFile << ": " << errnoMessage(errno);
    return;
  }

  if (!ctx.arg.mapFile.empty()) {
    // lld's map writer asks every section for its size: one more round of
    // this section's diagnostics, and the size at the final addresses.
    if (auto *sec = ctx.in.memtagGlobalDescriptors; sec && sec->parent)
      sec->updateSize();
    MapWriter(ctx).write(fd);
  }
  std::string cref;
  if (ctx.arg.cref)
    writeCref(ctx, cref);
  ctx.writeAuxiliaryFile(fd, cref);
}
