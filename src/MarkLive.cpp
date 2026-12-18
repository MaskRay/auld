//===- MarkLive.cpp - port of lld/ELF/MarkLive.cpp ------------------------===//

// --gc-sections: markLive sets InputSection::live of the sections reachable
// from the GC root symbols and sections; the rest is left out of the output.

#include "MarkLive.h"
#include "Driver.h"
#include "InputFiles.h"
#include "InputSources.h"
#include "LinkerScript.h"
#include "Relocatable.h"
#include "Relocations.h"
#include "Support/Parallel.h"
#include "Support/TimeProfiler.h"
#include "SymbolTable.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include "Target.h"
#include <unordered_map>

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

namespace {
// Something that can have an independent reason for being live: a section, a
// global or local symbol, an offset in a section.
struct LiveItem {
  enum Kind : uint32_t { None, Section, Global, Local, SecOffset };
  Kind kind = None;
  // Local: the symbol index. SecOffset: the offset.
  uint32_t n = 0;
  // An InputSection, a Symbol, the ObjFile of a local.
  const void *p = nullptr;

  LiveItem() = default;
  LiveItem(const InputSection *sec) : kind(Section), p(sec) {}
  LiveItem(const InputSection *sec, uint32_t off)
      : kind(SecOffset), n(off), p(sec) {}
  LiveItem(SymbolRef ref) {
    if (!ref)
      return;
    kind = ref.isLocal() ? Local : Global;
    n = ref.isLocal() ? ref.index : 0;
    p = ref.isLocal() ? static_cast<const void *>(ref.file) : &ref.global();
  }
  LiveItem(const Symbol *sym) : kind(Global), p(sym) {}
  bool operator==(const LiveItem &) const = default;
  bool isSymbol() const { return kind == Global || kind == Local; }
};

struct LiveItemHash {
  size_t operator()(const LiveItem &i) const {
    return std::hash<uint64_t>()(uintptr_t(i.p) ^ uint64_t(i.n) << 40 ^
                                 uint64_t(i.kind) << 60);
  }
};

// The most proximate reason that something is live.
struct LiveReason {
  LiveItem item;
  const char *desc = nullptr;
};

// lld's ctx.inputSections by source: leading sections, object files, binary
// files. Not in it, so never dead: .eh_frame and stripped debug sections.
struct Sources : InputSources {
  bool strip;
  Sources(Ctx &ctx)
      : InputSources(ctx), strip(ctx.arg.strip != StripPolicy::None) {}
  size_t size() const { return 1 + numObjs + numBins; }
  template <class F> void forEach(size_t source, F fn) const {
    InputSources::forEach(source, [&](InputSection *s, uint32_t) {
      if (LLVM_UNLIKELY(strip)) {
        if (isDebugSection(*s))
          return;
        if (InputSection *rel = s->getRelocatedSection())
          if (isDebugSection(*rel))
            return;
      }
      fn(s);
    });
  }
};

using Stack = ArenaVec<InputSection *>;

template <bool TrackWhyLive> class MarkLive {
public:
  MarkLive(Ctx &ctx)
      : ctx(ctx), numThreads(ctx.pool.threadCount()),
        markUsed(needsUsedSymbols(ctx)) {
    queues = allocN<Stack>(2 * numThreads);
    stacks = queues + numThreads;
    for (size_t i = 0; i != 2 * numThreads; ++i)
      new (&queues[i]) Stack;
  }

  void run();

private:
  // Calls fn(i) for i in [0, n): in lld's serial order if the reasons are
  // tracked, as the first reason found is the one that is kept.
  template <class F> void forEach(size_t n, F fn, size_t grain = 1) {
    if (TrackWhyLive)
      for (size_t i = 0; i != n; ++i)
        fn(i);
    else
      parallelFor(ctx, 0, n, fn, grain);
  }

  void enqueue(InputSection *sec, uint64_t offset, LiveItem sym,
               LiveReason reason);
  ArrayRef<InputSection *> cNamedLookup(StringRef name) const;
  void markSymbol(Symbol *sym, const char *reason);
  void addRootSection(InputSection *sec, Stack &cNamed);
  void markSection(InputSection *sec, Stack &stack, LiveItem sym,
                   LiveReason reason);
  void markWhole(InputSection *sec, Stack &stack, LiveReason reason);
  void visitRelocs(InputSection &sec, ArrayRef<Elf_Rela> rels,
                   bool implicitAddends, Stack &stack, bool fromFDE);
  void scanEhFrameSection(EhInputSection &eh);
  void visit(InputSection &sec, Stack &stack);
  void markParallel();
  void printWhyLive(LiveItem s) const;

  Ctx &ctx;
  const size_t numThreads;
  // -r and --emit-relocs: .symtab keeps only the symbols of relocations.
  const bool markUsed;

  // Sections to visit, by the thread that found them, and the depth-first
  // stacks of markParallel.
  Stack *queues, *stacks;

  // There are normally few input sections whose names are valid C
  // identifiers: "__start_<name>" and "__stop_<name>" map to them.
  DenseMap<StringRef, SmallVector<InputSection *, 0>> cNamedSections;

  // The most proximate reason that something is live. Only the first
  // discovered reason of each LiveItem is admitted, which keeps this acyclic.
  std::unordered_map<LiveItem, LiveReason, LiveItemHash> whyLive;
};
} // namespace

// Marks the section live; true if it was dead.
static bool setLive(InputSection *sec) {
  // Load, then exchange: no atomic RMW on an already visited section.
  return !sec->live.load(std::memory_order_relaxed) &&
         !sec->live.exchange(1, std::memory_order_relaxed);
}

// In mergeable sections, each piece of data has an independent liveness bit.
static void markPiece(InputSection *sec, uint64_t offset) {
  SectionPiece &piece = asMerge(sec)->getSectionPiece(offset);
  // `live` is bit 0 of the word after inputOff.
  auto &word = *reinterpret_cast<std::atomic<uint32_t> *>(&piece.inputOff + 1);
  if (!(word.load(std::memory_order_relaxed) & 1))
    word.fetch_or(1, std::memory_order_relaxed);
}

template <bool TrackWhyLive>
void MarkLive<TrackWhyLive>::enqueue(InputSection *sec, uint64_t offset,
                                     LiveItem sym, LiveReason reason) {
  if (sec->kind == InputSection::Merge)
    markPiece(sec, offset);
  markSection(sec, queues[threadIndex], sym, reason);
}

// Marks `sec` live and pushes it onto `stack` if it was dead; `sym` and
// `reason` are why, when the reasons are tracked.
template <bool TrackWhyLive>
LLVM_ATTRIBUTE_ALWAYS_INLINE void
MarkLive<TrackWhyLive>::markSection(InputSection *sec, Stack &stack,
                                    LiveItem sym, LiveReason reason) {
  if (!setLive(sec))
    return;

  if (TrackWhyLive) {
    if (sym.kind != LiveItem::None) {
      // If a specific symbol is referenced, that keeps it live. The symbol
      // then keeps its section live.
      whyLive.try_emplace(sym, reason);
      whyLive.try_emplace(sec, LiveReason{sym, "contained live symbol"});
    } else {
      // Otherwise, the reference generically keeps the section live.
      whyLive.try_emplace(sec, reason);
    }
  }

  if (!sec->isDirect())
    return;
  stack.push_back(sec);
  // What its visit reads first: the header of its relocation section.
  if (uint32_t i = sec->relSecIdx)
    __builtin_prefetch(
        &static_cast<const ELFFileBase *>(sec->file)->getELFShdrs()[i]);
}

// An edge to all of `sec`. lld's serial marking (--why-live) also marks the
// first piece of a mergeable section; its parallel marking does not.
template <bool TrackWhyLive>
LLVM_ATTRIBUTE_ALWAYS_INLINE void
MarkLive<TrackWhyLive>::markWhole(InputSection *sec, Stack &stack,
                                  LiveReason reason) {
  if (TrackWhyLive && sec->kind == InputSection::Merge)
    markPiece(sec, 0);
  markSection(sec, stack, {}, reason);
}

// The sections that a reference to the undefined symbol `name` retains.
template <bool TrackWhyLive>
ArrayRef<InputSection *>
MarkLive<TrackWhyLive>::cNamedLookup(StringRef name) const {
  if (LLVM_LIKELY(cNamedSections.empty()) || !name.starts_with("__st"))
    return {};
  auto it = cNamedSections.find(name);
  if (it == cNamedSections.end())
    return {};
  return it->second;
}

template <bool TrackWhyLive>
void MarkLive<TrackWhyLive>::markSymbol(Symbol *sym, const char *reason) {
  if (sym && sym->isDefined())
    if (InputSection *sec = sym->section;
        sec && sec->kind != InputSection::Anchor)
      enqueue(sec, sym->value, sym, {{}, reason});
}

// .eh_frame is always live. Its CIEs keep personality functions alive and
// its FDEs their LSDAs; an FDE's reference to its function keeps nothing.
template <bool TrackWhyLive>
void MarkLive<TrackWhyLive>::scanEhFrameSection(EhInputSection &eh) {
  if (TrackWhyLive)
    whyLive.try_emplace(&eh, LiveReason{{}, "exception handling frame"});
  // Decoded by EhInputSection::split, with the addends of SHT_REL.
  const Elf_Rela *rels = eh.rels;
  Stack &stack = queues[threadIndex];
  for (const EhSectionPiece &cie : ArrayRef(eh.cies, eh.numCies))
    if (cie.firstRelocation != uint32_t(-1))
      visitRelocs(eh, ArrayRef(rels + cie.firstRelocation, 1), false, stack,
                  false);
  // The relocations of the FDEs, in runs of adjacent ones.
  size_t begin = 0, end = 0;
  for (const EhSectionPiece &fde : ArrayRef(eh.fdes, eh.numFdes)) {
    if (fde.firstRelocation == uint32_t(-1))
      continue;
    if (fde.firstRelocation != end) {
      visitRelocs(eh, ArrayRef(rels + begin, rels + end), false, stack, true);
      begin = end = fde.firstRelocation;
    }
    uint64_t pieceEnd = uint64_t(fde.inputOff) + fde.size;
    while (end < eh.numRels && rels[end].r_offset < pieceEnd)
      ++end;
  }
  visitRelocs(eh, ArrayRef(rels + begin, rels + end), false, stack, true);
}

// True for the sections that the loader uses directly: they are never
// garbage-collected.
static bool isReserved(InputSection *sec) {
  switch (sec->type) {
  case SHT_FINI_ARRAY:
  case SHT_INIT_ARRAY:
  case SHT_PREINIT_ARRAY:
    return true;
  case SHT_NOTE:
    // SHT_NOTE sections in a group are subject to garbage collection.
    return !sec->nextInSectionGroup();
  default:
    // Also SHT_PROGBITS .init_array (https://golang.org/issue/50295) and
    // .init_array.N (https://github.com/rust-lang/rust/issues/92181).
    StringRef s = sec->name();
    return s == ".init" || s == ".fini" || s.starts_with(".init_array") ||
           s == ".jcr" || s.starts_with(".ctors") || s.starts_with(".dtors");
  }
}

// One step of lld's loop over ctx.inputSections. Sections whose names are
// C identifiers go to `cNamed`.
template <bool TrackWhyLive>
void MarkLive<TrackWhyLive>::addRootSection(InputSection *sec, Stack &cNamed) {
  if (sec->flags & SHF_GNU_RETAIN) {
    enqueue(sec, /*offset=*/0, {}, {{}, "retained"});
    return;
  }
  if (sec->flags & SHF_LINK_ORDER)
    return;

  // A non-SHF_ALLOC section is retained with its dependents, but not visited,
  // unless it is a relocation section (-r, --emit-relocs) or a group member.
  if (!(sec->flags & SHF_ALLOC)) {
    if (!isStaticRelSecType(sec->type) && !sec->nextInSectionGroup()) {
      sec->markLive();
      for (InputSection *isec : sec->dependentSections())
        isec->markLive();
      if (markUsed)
        markUsedSymbols(*sec, /*globals=*/true);
    }
  }

  // Preserve special sections and those which are specified in linker
  // script KEEP command.
  if (isReserved(sec)) {
    enqueue(sec, /*offset=*/0, {}, {{}, "reserved"});
  } else if (ctx.script->shouldKeep(sec)) {
    enqueue(sec, /*offset=*/0, {}, {{}, "KEEP in linker script"});
  } else if (StringRef name = sec->name();
             (!ctx.arg.zStartStopGC || name.starts_with("__libc_")) &&
             isValidCIdentifier(name)) {
    // -z start-stop-gc does not apply to __libc_atexit and the like of
    // glibc's libc.a before 2.34 (https://sourceware.org/PR27492).
    cNamed.push_back(sec);
  }
}

// The collector: finds the GC roots, then marks what they reach.
template <bool TrackWhyLive> void MarkLive<TrackWhyLive>::run() {
  // Add GC root symbols.

  // Preserve externally-visible symbols if the symbols defined by this
  // file can interpose other ELF file's symbols at runtime.
  ArrayRef<Symbol *> syms = ctx.symtab->getSymbols();
  constexpr size_t chunkSize = 8192;
  forEach((syms.size() + chunkSize - 1) / chunkSize, [&](size_t c) {
    size_t begin = c * chunkSize;
    for (Symbol *sym :
         syms.slice(begin, std::min(chunkSize, syms.size() - begin)))
      if (sym->isExported)
        markSymbol(sym, "externally visible symbol");
  });

  markSymbol(ctx.symtab->find(ctx.arg.entry), "entry point");
  markSymbol(ctx.symtab->find(ctx.arg.init), "initializer function");
  markSymbol(ctx.symtab->find(ctx.arg.fini), "finalizer function");
  for (StringRef s : ctx.arg.undefined)
    markSymbol(ctx.symtab->find(s), "undefined command line flag");
  for (StringRef s : ctx.script->referencedSymbols)
    markSymbol(ctx.symtab->find(s), "referenced by linker script");
  for (auto &[_, entry] : ctx.symtab->cmseSymMap) {
    markSymbol(entry.sym, "ARM CMSE symbol");
    markSymbol(entry.acleSeSym, "ARM CMSE symbol");
  }

  // Preserve the personality routines and LSDAs that .eh_frame sections
  // refer to.
  DeferredDiags diags;
  forEach(ctx.objectFiles.size(), [&](size_t i) {
    runDeferred(diags, i, [&] {
      for (EhInputSection *eh : ctx.objectFiles[i]->ehSections)
        scanEhFrameSection(*eh);
    });
  });
  ctx.e.replay(diags);

  // The sections that are roots by themselves. A source's sections are taken
  // in order: a non-SHF_ALLOC section marks its dependents live.
  Sources sources(ctx);
  Stack *cNamed = allocN<Stack>(sources.size());
  forEach(sources.size(), [&](size_t i) {
    Stack v;
    sources.forEach(i, [&](InputSection *sec) { addRootSection(sec, v); });
    cNamed[i] = std::move(v);
  });
  for (size_t i = 0, e = sources.size(); i != e; ++i)
    for (InputSection *sec : cNamed[i]) {
      cNamedSections[ctx.saver.save("__start_" + sec->name())].push_back(sec);
      cNamedSections[ctx.saver.save("__stop_" + sec->name())].push_back(sec);
    }

  if (TrackWhyLive) {
    // lld's serial order: the first reason found is the one that is kept.
    Stack &queue = queues[0];
    while (!queue.empty())
      visit(*queue[--queue.size], queue);
  } else {
    markParallel();
  }

  if (TrackWhyLive) {
    auto matches = [&](StringRef name) {
      return std::any_of(
          ctx.arg.whyLive.begin(), ctx.arg.whyLive.end(),
          [&](const GlobPattern &pat) { return pat.match(name); });
    };
    for (Symbol *sym : syms)
      if (matches(sym->getName()))
        printWhyLive(sym);
    // Handle local symbols, skipping the symbol at index 0 and section
    // symbols, which usually have empty names and are technically not live.
    for (ObjFile *file : ctx.objectFiles) {
      for (uint32_t i = 1, e = file->getFirstGlobal(); i < e; ++i) {
        SymbolRef ref{file, i};
        if (ref.isLocalDefined() && ref.elfSym().getType() != STT_SECTION &&
            matches(ref.localName()))
          printWhyLive(ref);
      }
      // A symbol after the locals may have the binding STB_LOCAL as well.
      for (Symbol *sym : file->getGlobalSymbols())
        if (sym->isLocal() && sym->isDefined() && !sym->isSection() &&
            matches(sym->getName()))
          printWhyLive(sym);
    }
  }
}

// Print the stack of reasons that the given symbol is live.
template <bool TrackWhyLive>
void MarkLive<TrackWhyLive>::printWhyLive(LiveItem s) const {
  // The section and value of a Defined symbol.
  auto definition = [](LiveItem item) -> std::pair<InputSection *, uint64_t> {
    if (item.kind == LiveItem::Local) {
      SymbolRef ref{static_cast<const ObjFile *>(item.p), item.n};
      return {ref.localSection(), ref.elfSym().st_value};
    }
    auto *sym = static_cast<const Symbol *>(item.p);
    InputSection *sec = sym->getSection();
    if (sec && sec->kind == InputSection::Anchor)
      sec = nullptr;
    return {sec, sym->value};
  };
  auto isSection = [](LiveItem item) {
    if (item.kind == LiveItem::Local)
      return SymbolRef{static_cast<const ObjFile *>(item.p), item.n}
                 .elfSym()
                 .getType() == STT_SECTION;
    return static_cast<const Symbol *>(item.p)->isSection();
  };

  // Skip dead symbols. A symbol is dead if it belongs to a dead section or if
  // it refers to a dead mergeable section piece.
  if (auto [sec, value] = definition(s); sec) {
    if (!sec->isLive())
      return;
    if (!isSection(s) && sec->kind == InputSection::Merge &&
        !asMerge(sec)->getSectionPiece(value).live)
      return;
  }

  auto msg = Msg(ctx);

  const auto printSymbol = [&](LiveItem s) {
    if (s.kind == LiveItem::Local) {
      SymbolRef ref{static_cast<const ObjFile *>(s.p), s.n};
      msg << ref.file << ":(" << toStr(ctx, ref) << ')';
    } else {
      auto *sym = static_cast<const Symbol *>(s.p);
      msg << sym->file << ":(" << sym << ')';
    }
  };

  msg << "live symbol: ";
  printSymbol(s);

  LiveItem cur = s;
  while (true) {
    auto it = whyLive.find(cur);
    LiveReason reason;
    // If there is a specific reason this item is live...
    if (it != whyLive.end()) {
      reason = it->second;
    } else {
      // A non-SHF_ALLOC section is retained without a reason: lld aborts.
      if (!cur.isSymbol())
        break;
      // This item is live, but it has no tracked reason. It must be an
      // unreferenced symbol in a live section or a symbol with no section.
      InputSection *sec = definition(cur).first;
      reason = sec ? LiveReason{sec, "in live section"}
                   : LiveReason{{}, "no section"};
    }

    if (reason.item.kind == LiveItem::None) {
      msg << " (" << reason.desc << ')';
      break;
    }

    msg << "\n>>> " << reason.desc << ": ";
    // The reason may not yet have been resolved to a symbol; do so now.
    if (reason.item.kind == LiveItem::SecOffset) {
      auto *sec = static_cast<const InputSection *>(reason.item.p);
      SymbolRef sym = sec->getEnclosingSymbol(reason.item.n);
      cur = sym ? LiveItem(sym) : LiveItem(sec);
    } else {
      cur = reason.item;
    }

    if (cur.isSymbol())
      printSymbol(cur);
    else
      msg << static_cast<const InputSection *>(cur.p);
  }
}

// Marks the sections that the relocations of `sec` refer to; with `fromFDE`,
// only LSDAs.
template <bool TrackWhyLive>
LLVM_ATTRIBUTE_ALWAYS_INLINE void
MarkLive<TrackWhyLive>::visitRelocs(InputSection &sec, ArrayRef<Elf_Rela> rels,
                                    bool implicitAddends, Stack &stack,
                                    bool fromFDE) {
  auto &f = *static_cast<const ObjFile *>(sec.file);
  // The addend of a relocation to a section symbol; lld reads it only then,
  // with its error for a REL type without one.
  auto getAddend = [&](const Elf_Rela &r) -> int64_t {
    if (LLVM_UNLIKELY(implicitAddends))
      return ctx.target->getImplicitAddend(sec.content(), r.r_offset,
                                           r.getType());
    return r.r_addend;
  };
  // The section a Defined symbol is in; `offset` selects the piece of a
  // mergeable section.
  auto markDefined = [&](const Elf_Rela &r, LiveReason reason, uint32_t symIdx,
                         InputSection *relSec, uint64_t offset,
                         bool isSection) {
    // An FDE keeps only its LSDA live, not its function; and not an LSDA in a
    // group or with SHF_LINK_ORDER, which lives and dies with its text section.
    if (fromFDE && ((relSec->flags & (SHF_EXECINSTR | SHF_LINK_ORDER)) ||
                    relSec->nextInSectionGroup()))
      return;
    if (relSec->kind == InputSection::Merge) {
      if (isSection) {
        offset += getAddend(r);
        // An out-of-bounds offset has no piece.
        if (offset >= relSec->size)
          return;
      }
      markPiece(relSec, offset);
    } else if (TrackWhyLive && isSection) {
      offset += getAddend(r);
    }
    LiveItem canonicalSym;
    if (TrackWhyLive)
      canonicalSym = isSection ? LiveItem(relSec->getEnclosingSymbol(offset))
                               : LiveItem(SymbolRef{&f, symIdx});
    markSection(relSec, stack, canonicalSym, reason);
  };

  const uint32_t firstGlobal = f.getFirstGlobal();
  Symbol *const *globals = f.getGlobalSymbols().data() - firstGlobal;
  const Elf_Sym *eSyms = f.getELFSyms().data();
  InputSection *const *sections = f.getSections().data();
  InputSection *discarded = ctx.discardedSec;
  // -r and --emit-relocs keep the local symbols of relocations in .symtab.
  const bool copyRelocs = ctx.arg.copyRelocs;
  for (const Elf_Rela &r : rels) {
    LiveReason reason;
    if (TrackWhyLive)
      reason = {LiveItem(&sec, r.r_offset), "referenced by"};
    const uint32_t symIdx = f.getSymbol(r.getSymbol()).index;
    if (symIdx >= firstGlobal) {
      // If a symbol is referenced in a live section, it is used.
      Symbol &sym = *globals[symIdx];
      sym.setFlags(USED);
      if (sym.isDefined()) {
        if (InputSection *relSec = sym.section)
          markDefined(r, reason, symIdx, relSec, sym.value, sym.isSection());
      } else {
        if (TrackWhyLive && sym.isShared() && !sym.isWeak())
          whyLive.try_emplace(&sym, reason);
        for (InputSection *csec : cNamedLookup(sym.getName()))
          markWhole(csec, stack, reason);
      }
      continue;
    }
    if (LLVM_UNLIKELY(copyRelocs))
      setSymFlags(f, symIdx, USED);
    const Elf_Sym &es = eSyms[symIdx];
    InputSection *relSec = sections[f.getSectionIndex(es, symIdx)];
    if (LLVM_UNLIKELY(es.st_shndx == SHN_UNDEF || relSec == discarded)) {
      for (InputSection *csec : cNamedLookup(f.getLocalName(es)))
        markWhole(csec, stack, reason);
    } else if (relSec) {
      markDefined(r, reason, symIdx, relSec, es.st_value,
                  es.getType() == STT_SECTION);
    }
  }
}

// Mark the sections that sec references and push the newly marked ones onto
// stack.
template <bool TrackWhyLive>
void MarkLive<TrackWhyLive>::visit(InputSection &sec, Stack &stack) {
  if (sec.relSecIdx) {
    RelsOrRelas rels = sec.relsOrRelas();
    visitRelocs(sec,
                rels.isRela() ? ArrayRef<Elf_Rela>(rels.relas)
                              : decodeRelasOnce(sec, rels),
                rels.areRelocsRel(), stack, false);
  }
  if (sec.shndx) {
    for (InputSection *isec : sec.dependentSections())
      markWhole(isec, stack, {&sec, "depended on by section"});
    // Mark the next group member.
    if (InputSection *next = sec.nextInSectionGroup())
      markWhole(next, stack, {&sec, "in section group with"});
  }
}

// Level-synchronous marking: workers claim chunks of the level and walk
// depth-first; once one is idle, the others move their stacks to the next.
template <bool TrackWhyLive> void MarkLive<TrackWhyLive>::markParallel() {
  DeferredDiags diags;
  for (;;) {
    size_t n = 0;
    for (size_t i = 0; i != numThreads; ++i)
      n += queues[i].size;
    if (n == 0)
      break;
    InputSection **level = allocN<InputSection *>(n);
    for (size_t i = 0, k = 0; i != numThreads; ++i) {
      if (queues[i].size)
        memcpy(level + k, queues[i].data, queues[i].size * sizeof(*level));
      k += queues[i].size;
      queues[i].size = 0;
    }

    std::atomic<bool> anyIdle{false};
    const size_t chunkSize = std::clamp<size_t>(n / (4 * numThreads), 1, 64);
    // Shard i first takes chunk i, so `nextChunk` starts at chunk `numThreads`.
    std::atomic<size_t> nextChunk{numThreads * chunkSize};
    parallelFor(ctx, 0, numThreads, [&](size_t shard) {
      runDeferred(diags, shard, [&] {
        Stack &stack = stacks[threadIndex];
        size_t visited = 0;
        for (size_t begin = shard * chunkSize; begin < n;
             begin =
                 nextChunk.fetch_add(chunkSize, std::memory_order_relaxed)) {
          size_t end = std::min(begin + chunkSize, n);
          for (size_t i = begin; i != end; ++i)
            stack.push_back(level[i]);
          while (!stack.empty()) {
            visit(*stack[--stack.size], stack);
            // Not before 256 visits: each level ends with a barrier, and a
            // deep, narrow graph would otherwise take many levels.
            if (++visited >= 256 && !stack.empty() &&
                anyIdle.load(std::memory_order_relaxed)) {
              Stack &queue = queues[threadIndex];
              for (InputSection *s : stack)
                queue.push_back(s);
              stack.size = 0;
            }
          }
        }
        if (!anyIdle.load(std::memory_order_relaxed))
          anyIdle.store(true, std::memory_order_relaxed);
      });
    });
    ctx.e.replay(diags);
  }
}

// Report garbage-collected sections.
static void printGcSections(Ctx &ctx, const Sources &sources) {
  if (ctx.arg.printGcSections.empty())
    return;
  int fd = ctx.openAuxiliaryFile(ctx.arg.printGcSections);
  if (fd < 0) {
    Err(ctx) << "cannot open --print-gc-sections= file "
             << ctx.arg.printGcSections << ": " << errnoMessage(errno);
    return;
  }
  std::string os, prefix;
  const InputFile *file = nullptr;
  for (size_t i = 0, e = sources.size(); i != e; ++i)
    sources.forEach(i, [&](InputSection *sec) {
      if (sec->isLive())
        return;
      if (sec->file != file) {
        file = sec->file;
        prefix = "removing unused section " + toStr(ctx, file) + ":(";
      }
      os += prefix;
      os += sec->name();
      os += ")\n";
    });
  ctx.writeAuxiliaryFile(fd, os);
}

// Leaves InputSection::live set for the sections that go to the output,
// and SharedFile::isNeeded for the DSOs that the output needs.
void elf::markLive(Ctx &ctx) {
  TimeTraceScope timeScope("markLive");
  ArrayRef<Symbol *> syms = ctx.symtab->getSymbols();
  // Sets isNeeded of the DSOs that define a symbol for which `used` holds.
  auto markNeeded = [&](auto used) {
    if (ctx.sharedFiles.empty())
      return;
    parallelFor(
        ctx, 0, syms.size(),
        [&](size_t i) {
          Symbol *s = syms[i];
          if (s->isShared() && used(s) && !s->isWeak())
            static_cast<SharedFile *>(s->file)->isNeeded.store(
                true, std::memory_order_relaxed);
        },
        8192);
  };

  // If --gc-sections is not given, retain all input sections.
  if (!ctx.arg.gcSections) {
    // If a DSO defines a symbol referenced in a regular object, it is needed.
    markNeeded([](Symbol *s) { return s->isUsedInRegularObj; });
    return;
  }

  Sources sources(ctx);
  parallelFor(ctx, 0, sources.size(), [&](size_t i) {
    sources.forEach(i, [](InputSection *sec) { sec->markDead(); });
  });

  // Follow the graph to mark all live sections.
  if (ctx.arg.whyLive.empty())
    MarkLive<false>(ctx).run();
  else
    MarkLive<true>(ctx).run();

  // Determine which DSOs are needed. A DSO is needed if a non-weak SharedSymbol
  // is used from a live section.
  markNeeded([](Symbol *s) { return s->hasFlag(USED); });

  printGcSections(ctx, sources);
}

// lld demotes the local symbols of a dead section (--gc-sections, the inputs
// of --gdb-index and --debug-names) to Undefined. Here the section leaves its
// file's table, like one that /DISCARD/ dropped.
void elf::dropDeadSections(Ctx &ctx) {
  if (!ctx.arg.gcSections && !ctx.arg.gdbIndex && !ctx.arg.debugNames)
    return;
  InputSection *discarded = ctx.discardedSec;
  parallelForEach(ctx, ctx.objectFiles, [&](ObjFile *f) {
    ArrayRef<InputSection *> secs = f->getSections();
    for (uint32_t i = 1, e = secs.size(); i < e; ++i) {
      InputSection *s = secs[i];
      if (!s || s == discarded || s->isLive())
        continue;
      // A live SHF_LINK_ORDER section may link to it: the error names it.
      bool named = false;
      for (InputSection *d : s->dependentSections())
        named |= d->isLive();
      if (!named)
        f->dropSection(i, discarded);
    }
  });
}
