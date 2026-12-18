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

void elf::warnUnorderableLocal(Ctx &ctx, const ObjFile &f, uint32_t symIndex,
                               LocalSym::Kind kind) {
  if (!ctx.arg.warnSymbolOrdering)
    return;
  const char *what;
  switch (kind) {
  case LocalSym::Defined:
    return;
  case LocalSym::Undefined:
    // If UnresolvedPolicy::Ignore is used, no "undefined symbol" error/warning
    // is emitted.
    if (ctx.arg.unresolvedSymbols == UnresolvedPolicy::Ignore)
      return;
    what = "undefined";
    break;
  case LocalSym::Absolute:
    what = "absolute";
    break;
  default:
    what = "discarded";
    break;
  }
  Warn(ctx) << &f << ": unable to order " << what
            << " symbol: " << f.getLocalName(f.getELFSyms()[symIndex]);
}

SmallVector<StringRef, 0> elf::getSymbolOrderingFile(Ctx &ctx,
                                                     MemoryBufferRef mb) {
  // buildSectionOrder looks the symbol names up in the same table.
  auto *table = make<NameTable>();
  forEachLine(mb, [&](StringRef s) {
    if (!table->insert(s).second && ctx.arg.warnSymbolOrdering)
      Warn(ctx) << mb.getBufferIdentifier()
                << ": duplicate ordered symbol: " << s;
    return true;
  });
  ctx.symbolOrderTable = table;
  return table->keys;
}

void elf::saveInitialSections(Ctx &ctx, bool callGraphOrderingFile) {
  // The call graph profile names local symbols of sections that die.
  if (ctx.arg.callGraphProfileSort != CGProfileSortKind::None)
    for (ObjFile *f : ctx.objectFiles)
      if (callGraphOrderingFile || f->cgProfileSectionIndex) {
        ArrayRef<InputSection *> secs = f->getSections();
        f->initialSections = allocN<InputSection *>(secs.size());
        std::copy(secs.begin(), secs.end(), f->initialSections);
      }
  if (ctx.arg.shuffleSections.empty())
    return;
  // --shuffle-sections permutes lld's ctx.inputSections, where sections
  // that die later stay. The synthetic sections follow at the end.
  InputSources sources(ctx);
  const bool stripDebug = ctx.arg.strip != StripPolicy::None;
  for (size_t source = 0, e = sources.size() - 1; source != e; ++source)
    sources.forEach(source, [&](InputSection *s, uint32_t) {
      if (!s->isDirect())
        return;
      // --strip-debug and --strip-all drop the debug sections and their
      // relocation sections.
      if (LLVM_UNLIKELY(stripDebug)) {
        if (isDebugSection(*s))
          return;
        if (InputSection *rel = s->getRelocatedSection();
            rel && isDebugSection(*rel))
          return;
      }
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
// lld's DenseMap<const InputSectionBase *, int>. A stored priority is lld's
// if that is negative and one more otherwise, so that 0 means "none".
class SectionOrder {
public:
  explicit SectionOrder(Ctx &ctx) {
    size_t n = ctx.internalFile->getSections().size();
    for (ObjFile *f : ctx.objectFiles)
      n += f->getSections().size();
    auto *p = static_cast<std::atomic<int32_t> *>(mmapAnon(n * 4));
    auto give = [&](InputFile *f) {
      static_cast<ObjFile *>(f)->sectionPriority = p;
      p += f->getSections().size();
    };
    for (ObjFile *f : ctx.objectFiles)
      give(f);
    give(ctx.internalFile);
  }

  static int32_t encode(int prio) { return prio < 0 ? prio : prio + 1; }
  // The slot of a section that has a header; such a section is in an ObjFile.
  static std::atomic<int32_t> &slot(const InputSection *s) {
    return static_cast<const ObjFile *>(s->file)->sectionPriority[s->shndx];
  }

  bool empty() const { return !any.load(std::memory_order_relaxed); }
  int32_t get(const InputSection *s) const {
    if (LLVM_LIKELY(s->shndx != 0))
      return slot(s).load(std::memory_order_relaxed);
    if (LLVM_LIKELY(others.empty()))
      return 0;
    auto it = others.find(s);
    return it == others.end() ? 0 : it->second;
  }
  // Serial phases only.
  void set(const InputSection *s, int32_t v) {
    any.store(true, std::memory_order_relaxed);
    if (s->shndx != 0)
      slot(s).store(v, std::memory_order_relaxed);
    else
      others[s] = v;
  }
  // priority = std::min(priority, v) for a negative v. Thread-safe for a
  // section with a header; false for the others, which the caller queues.
  bool lower(const InputSection *s, int32_t v) {
    if (s->shndx == 0)
      return false;
    if (empty())
      any.store(true, std::memory_order_relaxed);
    std::atomic<int32_t> &a = slot(s);
    for (int32_t cur = a.load(std::memory_order_relaxed);
         (cur == 0 || v < cur) &&
         !a.compare_exchange_weak(cur, v, std::memory_order_relaxed);)
      ;
    return true;
  }
  void lowerSerial(const InputSection *s, int32_t v) {
    if (lower(s, v))
      return;
    any.store(true, std::memory_order_relaxed);
    int32_t &cur = others[s];
    cur = std::min(cur, v);
  }

private:
  std::atomic<bool> any{false};
  // Sections without a header: COMMON symbols, synthetic and binary sections.
  DenseMap<const InputSection *, int32_t> others;
};
} // namespace

// The section order: --symbol-ordering-file takes precedence, the call
// graph profile orders the sections of symbols the file doesn't name.
static void buildSectionOrder(Ctx &ctx, SectionOrder &order) {
  size_t numProfiled = 0;
  if (!ctx.arg.callGraphProfile.empty()) {
    auto profileOrder = computeCallGraphProfileOrder(ctx);
    for (auto [sec, prio] : profileOrder)
      order.set(sec, prio);
    numProfiled = profileOrder.size();
  }

  if (ctx.arg.symbolOrderingFile.empty())
    return;
  const NameTable &table = *ctx.symbolOrderTable;
  ArrayRef<StringRef> names = table.keys;

  // Name i of the ordering file has the negative priority firstPriority + i;
  // a section without a named symbol has the lowest priority, 0.
  const int firstPriority = -numProfiled - names.size();

  auto *present = static_cast<std::atomic<uint8_t> *>(mmapAnon(names.size()));

  // We want both global and local symbols. We get the global ones from the
  // symbol table (in chunks) and iterate the object files for the local ones.
  ArrayRef<Symbol *> syms = ctx.symtab->getSymbols();
  constexpr size_t chunkSize = 4096;
  const size_t numChunks = (syms.size() + chunkSize - 1) / chunkSize;
  const size_t numWork = numChunks + ctx.objectFiles.size();
  // By task: the priorities for sections without a header.
  std::unique_ptr<ArenaVec<std::pair<InputSection *, int32_t>>[]> others(
      new ArenaVec<std::pair<InputSection *, int32_t>>[numWork]);
  parallelForDiags(ctx, 0, numWork, [&](size_t w) {
    auto match = [&](StringRef name) -> int {
      uint32_t idx = table.find(name);
      if (!idx)
        return 0;
      if (!present[idx - 1].load(std::memory_order_relaxed))
        present[idx - 1].store(1, std::memory_order_relaxed);
      return firstPriority + int(idx - 1);
    };
    auto lower = [&](InputSection *sec, int prio) {
      if (!order.lower(sec, prio))
        others[w].push_back({sec, prio});
    };
    if (w < numChunks) {
      size_t begin = w * chunkSize;
      for (Symbol *sym :
           syms.slice(begin, std::min(chunkSize, syms.size() - begin))) {
        int prio = match(sym->getName());
        if (!prio)
          continue;
        maybeWarnUnorderableSymbol(ctx, sym);
        if (sym->isDefined() && sym->section &&
            sym->section->kind != InputSection::Anchor)
          lower(sym->section, prio);
      }
      return;
    }
    const ObjFile &f = *ctx.objectFiles[w - numChunks];
    ArrayRef<Elf_Sym> eSyms = f.getELFSyms();
    for (uint32_t i = 1, e = f.getFirstGlobal(); i < e; ++i) {
      if (!eSyms[i].st_name)
        continue;
      int prio = match(f.getLocalName(eSyms[i]));
      if (!prio)
        continue;
      // The writer has demoted the symbols of dead sections.
      LocalSym s = classifyLocal(f, i);
      warnUnorderableLocal(ctx, f, i, s.kind);
      if (s.kind == LocalSym::Defined)
        lower(s.sec, prio);
    }
  });
  for (size_t w = 0; w != numWork; ++w)
    for (auto [sec, prio] : others[w])
      order.lowerSerial(sec, prio);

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
    if (!order.get(sec))
      order.set(sec, SectionOrder::encode(prio++));
}

// Sorts the sections in ISD according to the provided section order.
static void sortISDBySectionOrder(Ctx &ctx, LayoutCommand &cmd,
                                  const SectionOrder &order,
                                  uint64_t thunkSectionSpacing) {
  MutableArrayRef<InputSection *> secs = cmd.sections;
  const size_t n = secs.size();
  size_t i = 0;
  while (i != n && !order.get(secs[i]))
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
    if (int32_t prio = order.get(isec)) {
      ordered[numOrdered++] = {isec, prio};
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
                  ctx.arg.symbolOrderingFile.empty() &&
                  ctx.arg.shuffleSections.empty()))
    return;
  Timer t("order");
  SectionOrder order(ctx);
  // Assign negative priorities.
  buildSectionOrder(ctx, order);
  // Assign non-negative priorities due to --shuffle-sections.
  maybeShuffle(ctx, order);
  if (order.empty())
    return;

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
      InputSection **secs = allocN<InputSection *>(tmp.size());
      std::copy(tmp.begin(), tmp.end(), secs);
      cmd.sections = {secs, tmp.size()};
    }
  }
}
