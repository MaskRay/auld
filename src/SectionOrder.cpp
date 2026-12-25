//===- SectionOrder.cpp - the order of input sections ---------------------===//

#include "SectionOrder.h"
#include "CallGraphSort.h"
#include "InputSources.h"
#include "OutputSections.h"
#include "Support/Hash.h"
#include "Support/Parallel.h"
#include "Support/Timer.h"
#include "SymbolTable.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include "Target.h"
#include <algorithm>
#include <random>

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

LocalSym elf::classifyLocal(const ObjFile &f, uint32_t symIndex) {
  const Elf_Sym &eSym = f.getELFSyms()[symIndex];
  if (eSym.st_shndx == SHN_UNDEF)
    return {LocalSym::Undefined};
  uint32_t idx = f.getSectionIndex(eSym, symIndex);
  InputSection *discarded = f.ctx.discardedSec;
  InputSection *cur = f.getSections()[idx];
  InputSection *sec =
      cur == discarded && f.initialSections ? f.initialSections[idx] : cur;
  if (sec == discarded)
    return {LocalSym::Discarded};
  if (!sec)
    return {LocalSym::Absolute};
  return {sec->isLive() ? LocalSym::Defined : LocalSym::Dead, sec};
}

void elf::maybeWarnUnorderableSymbol(Ctx &ctx, const Symbol &sym) {
  LocalSym::Kind kind = LocalSym::Defined;
  if (sym.isUndefined())
    kind = sym.discardedSecIdx ? LocalSym::Discarded : LocalSym::Undefined;
  else if (!sym.isDefined())
    kind = LocalSym::Shared;
  else if (!sym.section)
    kind = LocalSym::Absolute;
  else if (sym.section->kind == InputSection::Anchor)
    kind = LocalSym::Synthetic;
  else if (!sym.section->isLive())
    kind = LocalSym::Dead;
  maybeWarnUnorderableSymbol(ctx, sym.file, sym.getName(), kind);
}

void elf::maybeWarnUnorderableSymbol(Ctx &ctx, const InputFile *file,
                                     StringRef name, LocalSym::Kind kind) {
  // If UnresolvedPolicy::Ignore is used, no "undefined symbol" error/warning is
  // emitted.
  if (!ctx.arg.warnSymbolOrdering || kind == LocalSym::Defined ||
      (kind == LocalSym::Undefined &&
       ctx.arg.unresolvedSymbols == UnresolvedPolicy::Ignore))
    return;
  // Indexed by LocalSym::Kind.
  static constexpr const char *what[] = {"undefined", "discarded", "absolute",
                                         "discarded", "",          "synthetic",
                                         "shared"};
  Warn(ctx) << file << ": unable to order " << what[kind]
            << " symbol: " << name;
}

const NameTable *elf::getSymbolOrderingFile(Ctx &ctx, MemoryBufferRef mb) {
  auto *table = make<NameTable>();
  forEachLine(mb, [&](StringRef s) {
    if (!table->insert(s).second && ctx.arg.warnSymbolOrdering)
      Warn(ctx) << mb.getBufferIdentifier()
                << ": duplicate ordered symbol: " << s;
    return true;
  });
  return table->keys.empty() ? nullptr : table;
}

void elf::saveInitialSections(Ctx &ctx, bool callGraphOrderingFile) {
  // The call graph profile names local symbols of sections that die.
  if (ctx.arg.callGraphProfileSort != CGProfileSortKind::None)
    for (ObjFile *f : ctx.objectFiles)
      if (callGraphOrderingFile || f->cgProfileSectionIndex)
        f->initialSections = saveArray(f->getSections()).data();
  if (ctx.arg.shuffleSections.empty())
    return;
  // --shuffle-sections permutes lld's ctx.inputSections, where sections
  // that die later stay. The synthetic sections follow at the end.
  InputSources sources(ctx);
  for (size_t source = 0, e = sources.size() - 1; source != e; ++source)
    sources.forEach(source, [&](InputSection *s, uint32_t) {
      if (s->isDirectToOS() && !isStripped(ctx, *s))
        ctx.shuffleCandidates.push_back(s);
    });
}

void elf::eraseDeadShuffleCandidates(Ctx &ctx) {
  elf::erase_if(ctx.shuffleCandidates, [](InputSection *s) {
    if (InputSection *rel = s->getRelocatedSection())
      return !rel->isLive();
    return !s->isLive();
  });
}

namespace {
// lld's DenseMap<const InputSectionBase *, int>: the priorities of the
// sections with `ordered` set, by section index in their file.
struct SectionOrder {
  // Sections without a header: COMMON symbols, synthetic and binary sections.
  DenseMap<const InputSection *, int> others;

  int &operator[](InputSection *s) {
    s->ordered = 1;
    if (!s->shndx)
      return others[s];
    auto &f = *static_cast<ObjFile *>(s->file);
    if (!f.sectionPriority)
      f.sectionPriority = allocN<int32_t>(f.getSections().size());
    return f.sectionPriority[s->shndx];
  }
  int get(const InputSection *s) const {
    return s->shndx ? static_cast<const ObjFile *>(s->file)
                          ->sectionPriority[s->shndx]
                    : others.find(s)->second;
  }
  // Gives s the priority prio unless it has a lower one.
  void lower(InputSection *s, int prio) {
    bool had = s->ordered;
    int &p = (*this)[s];
    p = had ? std::min(p, prio) : prio;
  }
};
} // namespace

// The section order: --symbol-ordering-file takes precedence, the call
// graph profile orders the sections of symbols the file doesn't name.
static void buildSectionOrder(Ctx &ctx, SectionOrder &order) {
  size_t numProfiled = 0;
  if (!ctx.arg.callGraphProfile.empty()) {
    auto profileOrder = computeCallGraphProfileOrder(ctx);
    for (auto [sec, prio] : profileOrder)
      order[const_cast<InputSection *>(sec)] = prio;
    numProfiled = profileOrder.size();
  }

  if (!ctx.arg.symbolOrderingFile)
    return;
  const NameTable &table = *ctx.arg.symbolOrderingFile;
  ArrayRef<StringRef> names = table.keys;

  // Name i of the ordering file has the priority firstPriority + i.
  const int firstPriority = -numProfiled - names.size();

  std::unique_ptr<std::atomic<uint8_t>[]> present(
      new std::atomic<uint8_t>[names.size()]());

  // We want both global and local symbols. We get the global ones from the
  // symbol table (in chunks) and iterate the object files for the local ones.
  const size_t numChunks = ctx.symtab->getNumChunks();
  const size_t numWork = numChunks + ctx.objectFiles.size();
  // By task: the matched sections and their priorities.
  SmallVector<SmallVector<std::pair<InputSection *, int>, 0>, 0> matched(
      numWork);
  parallelForDiags(ctx, 0, numWork, [&](size_t w) {
    auto match = [&](StringRef name) -> int {
      uint32_t idx = table.find(name);
      if (!idx)
        return 0;
      present[idx - 1].store(1, std::memory_order_relaxed);
      return firstPriority + int(idx - 1);
    };
    if (w < numChunks) {
      for (Symbol *sym : ctx.symtab->getChunk(w)) {
        int prio = match(sym->getName());
        if (!prio)
          continue;
        maybeWarnUnorderableSymbol(ctx, *sym);
        if (sym->isDefined() && sym->section &&
            sym->section->kind != InputSection::Anchor)
          matched[w].push_back({sym->section, prio});
      }
      return;
    }
    const ObjFile &f = *ctx.objectFiles[w - numChunks];
    ArrayRef<Elf_Sym> eSyms = f.getELFSyms();
    for (uint32_t i = 1, e = f.getFirstGlobal(); i < e; ++i) {
      if (!eSyms[i].st_name)
        continue;
      StringRef name = f.getLocalName(eSyms[i]);
      int prio = match(name);
      if (!prio)
        continue;
      // The writer has demoted the symbols of dead sections.
      LocalSym s = classifyLocal(f, i);
      maybeWarnUnorderableSymbol(ctx, &f, name, s.kind);
      if (s.kind == LocalSym::Defined)
        matched[w].push_back({s.sec, prio});
    }
  });
  for (auto &v : matched)
    for (auto [sec, prio] : v)
      order.lower(sec, prio);

  if (!ctx.arg.warnSymbolOrdering)
    return;
  size_t i = 0;
  while (i != names.size() && present[i].load(std::memory_order_relaxed))
    ++i;
  if (i == names.size())
    return;
  // lld walks a DenseMap<CachedHashStringRef, ...> of the names.
  DenseMap<CachedHashStringRef, uint32_t> map;
  for (size_t i = 0, e = names.size(); i != e; ++i)
    map.try_emplace(
        CachedHashStringRef(names[i], denseMapHash(table.hashes[i])), i);
  for (auto [name, idx] : map)
    if (!present[idx].load(std::memory_order_relaxed))
      Warn(ctx) << "symbol ordering file: no such symbol: " << name.val();
}

// llvm::shuffle: std::shuffle depends on the standard library.
template <class It, class RNG> static void shuffle(It first, It last, RNG &&g) {
  for (auto size = last - first; size > 1; ++first, (void)--size) {
    auto offset = decltype(size)(g() % size);
    if (offset != 0)
      std::iter_swap(first, first + offset);
  }
}

// Adds random priorities to sections not already in the map.
static void maybeShuffle(Ctx &ctx, SectionOrder &order) {
  if (ctx.arg.shuffleSections.empty())
    return;

  SmallVector<InputSection *, 0> matched,
      sections = std::move(ctx.shuffleCandidates);
  for (SyntheticSection *s : ctx.syntheticSections)
    sections.push_back(s);

  matched.reserve(sections.size());
  for (const auto &patAndSeed : ctx.arg.shuffleSections) {
    matched.clear();
    for (InputSection *sec : sections)
      if (patAndSeed.first.match(sec->name()))
        matched.push_back(sec);
    const uint32_t seed = patAndSeed.second;
    if (seed == UINT32_MAX) {
      // Seed -1 reverses: the order is stable even if the number of sections
      // changes, which catches static initialization order bugs reliably.
      std::reverse(matched.begin(), matched.end());
    } else {
      std::mt19937 g(seed ? seed : std::random_device()());
      ::shuffle(matched.begin(), matched.end(), g);
    }
    size_t i = 0;
    for (InputSection *&sec : sections)
      if (patAndSeed.first.match(sec->name()))
        sec = matched[i++];
  }

  // Existing priorities are < 0, so use priorities >= 0 for the missing
  // sections.
  int prio = 0;
  for (InputSection *sec : sections)
    if (!sec->ordered)
      order[sec] = prio++;
}

// Sorts the sections in ISD according to the provided section order.
static void sortISDBySectionOrder(Ctx &ctx, LayoutCommand &cmd,
                                  const SectionOrder &order,
                                  uint64_t thunkSectionSpacing) {
  MutableArrayRef<InputSection *> secs = cmd.sections;
  const size_t n = secs.size();
  size_t i = 0;
  while (i != n && !secs[i]->ordered)
    ++i;
  if (i == n)
    return;

  // The unordered sections stay in the span, compacted to its front.
  auto *ordered = allocN<std::pair<InputSection *, int32_t>>(n - i);
  size_t numOrdered = 0, numUnordered = i;
  uint64_t unorderedSize = 0;
  uint64_t totalSize = 0;
  if (thunkSectionSpacing)
    for (size_t j = 0; j != i; ++j)
      unorderedSize += secs[j]->size;
  totalSize = unorderedSize;
  for (; i != n; ++i) {
    InputSection *isec = secs[i];
    if (thunkSectionSpacing)
      totalSize += isec->size;
    if (isec->ordered) {
      ordered[numOrdered++] = {isec, order.get(isec)};
      continue;
    }
    secs[numUnordered++] = isec;
    unorderedSize += isec->size;
  }
  // As lld: an unstable sort whose input order decides the order of sections
  // with one priority (local symbols of one name).
  std::sort(ordered, ordered + numOrdered,
            [](const auto &a, const auto &b) { return a.second < b.second; });

  // With limited-range branches the ordered (hot) sections go to the mid-point
  // of a large executable description: fewer thunks to enter or leave them.
  size_t insPt = 0;
  if (thunkSectionSpacing && totalSize >= thunkSectionSpacing) {
    uint64_t unorderedPos = 0;
    for (; insPt != numUnordered; ++insPt) {
      unorderedPos += secs[insPt]->size;
      if (unorderedPos > unorderedSize / 2)
        break;
    }
  }

  std::copy_backward(secs.begin() + insPt, secs.begin() + numUnordered,
                     secs.end());
  for (size_t j = 0; j != numOrdered; ++j)
    secs[insPt + j] = ordered[j].first;
}

void elf::sortSectionsByOrder(Ctx &ctx) {
  if (LLVM_LIKELY(ctx.arg.callGraphProfile.empty() &&
                  !ctx.arg.symbolOrderingFile &&
                  ctx.arg.shuffleSections.empty()))
    return;
  Timer t("order");
  SectionOrder order;
  // Assign negative priorities.
  buildSectionOrder(ctx, order);
  // Assign non-negative priorities due to --shuffle-sections.
  maybeShuffle(ctx, order);

  const uint64_t spacing = ctx.target->getThunkSectionSpacing();
  parallelFor(ctx, 0, ctx.sectionCommands.size(), [&](size_t i) {
    OutputSection *osec = ctx.sectionCommands[i].osec;
    // Never sort these.
    if (!osec || osec->name == ".init" || osec->name == ".fini")
      return;
    // A least significant digit radix sort: sortInitFini and sortCtorsDtors
    // sort stably again by a more significant key.
    for (LayoutCommand &cmd : osec->commands)
      if (cmd.isInput())
        sortISDBySectionOrder(ctx, cmd, order,
                              osec->flags & SHF_EXECINSTR ? spacing : 0);
  });
}

static bool canInsertPadding(OutputSection *sec) {
  StringRef s = sec->name;
  return s == ".bss" || s == ".data" || s == ".data.rel.ro" || s == ".lbss" ||
         s == ".ldata" || s == ".lrodata" || s == ".ltext" || s == ".rodata" ||
         s.starts_with(".text");
}

void elf::randomizeSectionPadding(Ctx &ctx) {
  std::mt19937 g(*ctx.arg.randomizeSectionPadding);
  PhdrEntry *curPtLoad = nullptr;
  for (OutputSection *os : ctx.outputSections) {
    if (!canInsertPadding(os))
      continue;
    for (LayoutCommand &cmd : os->commands) {
      if (!cmd.isInput())
        continue;
      SmallVector<InputSection *, 0> tmp;
      if (os->ptLoad != curPtLoad) {
        tmp.push_back(make<PaddingSection>(ctx, g() % ctx.arg.maxPageSize, os));
        curPtLoad = os->ptLoad;
      }
      for (InputSection *isec : cmd.sections) {
        // Probability of inserting padding is 1 in 16.
        if (g() % 16 == 0)
          tmp.push_back(make<PaddingSection>(ctx, isec->addralign(), os));
        tmp.push_back(isec);
      }
      cmd.sections = saveArray(tmp);
    }
  }
}
