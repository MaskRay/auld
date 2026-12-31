//===- DynRelocs.cpp - .rela.dyn, .relr.dyn and their counters ------------===//

#include "DynRelocs.h"
#include "DynamicSections.h"
#include "Support/LEB128.h"
#include "Support/Parallel.h"
#include "Thunks.h"
#include <numeric>

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

//===--- scan side ---===//

void DynScan::addRelr(uint64_t offset) {
  if (!relrOffsets)
    relrOffsets = allocN<uint32_t>(relrCapacity);
  relrOffsets[numRelr++] = offset;
}

void DynScan::store() {
  // Give the unused tail of relrOffsets back if nothing was allocated since.
  if (relrOffsets)
    arena().resizeLast(relrOffsets, relrCapacity * sizeof(*relrOffsets),
                       numRelr * sizeof(*relrOffsets));
  auto &file = const_cast<ObjFile &>(f);
  DynRelCount &c = file.addDynRelCount(const_cast<InputSection &>(sec));
  c.numRelative = numRelative;
  c.numSymbolic = numSymbolic;
  c.numRelr = numRelr;
  c.relrOffsets = relrOffsets;
  // One task scans a file's sections in order: the file's totals so far are
  // where this section's symbolic relocations start.
  if (sec.kind != InputSection::EHFrame) {
    c.symbolicStart = file.numDynSymbolic;
    file.numDynRelative += numRelative;
    file.numDynSymbolic += numSymbolic;
    file.numDynRelr += numRelr;
  }
}

void DynScan::reportAbsolute(uint32_t type, uint32_t symIdx, uint64_t offset) {
  auto diag = Err(ctx);
  diag << "relocation " << getRelocTypeName(ctx, type)
       << " cannot refer to absolute symbol: " << SymRef(f, symIdx);
  printLocation(diag, sec, f, symIdx, offset);
}

// Return true if we can define a symbol in the executable that
// contains the value/function of a symbol defined in a shared
// library.
static bool canDefineSymbolInExecutable(Ctx &ctx, Symbol &sym) {
  // If the symbol has default visibility the symbol defined in the
  // executable will preempt it.
  // Note that we want the visibility of the shared symbol itself, not
  // the visibility of the symbol in the output file we are producing.
  if (!sym.dsoProtected)
    return true;

  // If we are allowed to break address equality of functions, defining
  // a plt entry will allow the program to call the function in the
  // .so, but the .so and the executable will no agree on the address
  // of the function. Similar logic for objects.
  return ((sym.isFunc() && ctx.arg.ignoreFunctionAddressEquality) ||
          (sym.isObject() && ctx.arg.ignoreDataAddressEquality));
}

void DynScan::copyOrError(RelGroup g, uint32_t type, uint32_t symIdx,
                          uint64_t offset) {
  SymRef ref(f, symIdx);
  // When producing an executable, we can perform copy relocations (for
  // STT_OBJECT) and canonical PLT (for STT_FUNC) if sym is defined by a DSO.
  // In a PIE, the reference must be independent of the load base.
  if (!ref.isLocal() && !ctx.arg.shared && ref.global()->isShared() &&
      (!ctx.arg.pie || g != RelGroup::Abs)) {
    Symbol &sym = *ref.global();
    if (!canDefineSymbolInExecutable(ctx, sym)) {
      auto diag = Err(ctx);
      diag << "cannot preempt symbol: " << &sym;
      printLocation(diag, sec, f, symIdx, offset);
      return;
    }

    if (sym.isObject()) {
      // Produce a copy relocation.
      if (!ctx.arg.zCopyreloc) {
        auto diag = Err(ctx);
        diag << "unresolvable relocation " << getRelocTypeName(ctx, type)
             << " against symbol '" << &sym
             << "'; recompile with -fPIC or remove '-z nocopyreloc'";
        printLocation(diag, sec, f, symIdx, offset);
      }
      sym.setFlags(NEEDS_COPY);
      return;
    }

    // This handles a non PIC program call to function in a shared library:
    // create a PLT entry and use that as the function value (a canonical
    // PLT entry), so that pointer equality still works.
    if (sym.isFunc()) {
      // For position independent executable on i386, the plt entry requires
      // ebx to be set.
      if (ctx.arg.pie && ctx.arg.emachine == llvm::ELF::EM_386) {
        auto diag = Err(ctx);
        diag << "symbol '" << &sym
             << "' cannot be preempted; recompile with -fPIE";
        printLocation(diag, sec, f, symIdx, offset);
      }
      sym.setFlags(NEEDS_COPY | NEEDS_PLT);
      return;
    }
  }
  reportNonPic(type, symIdx, offset);
}

void DynScan::reportNonPic(uint32_t type, uint32_t symIdx, uint64_t offset) {
  SymRef ref(f, symIdx);
  auto diag = Err(ctx);
  diag << "relocation " << getRelocTypeName(ctx, type)
       << " cannot be used against ";
  StringRef name = ref.getName();
  if (name.empty())
    diag << "local symbol";
  else
    diag << "symbol '" << ref << "'";
  diag << "; recompile with -fPIC";
  printLocation(diag, sec, f, symIdx, offset);
}

//===--- apply side ---===//

//===--- counts -> indices ---===//

void elf::finalizeDynRelCounts(Ctx &ctx) {
  RelocationSection &r = *ctx.in.relaDyn;
  uint32_t relative = 0, symbolic = 0, relr = 0;
  // lld scans the .eh_frame sections first, then the files in order.
  for (EhInputSection *s : ctx.in.ehFrame->sections) {
    DynRelCount *c = s->dynRelCount;
    if (!c)
      continue;
    c->symbolicStart = symbolic;
    relative += c->numRelative;
    symbolic += c->numSymbolic;
    relr += c->numRelr;
  }

  for (ObjFile *f : ctx.objectFiles) {
    f->dynSymbolicBase = symbolic;
    relative += f->numDynRelative;
    symbolic += f->numDynSymbolic;
    relr += f->numDynRelr;
  }
  r.numInputRelative = relative;
  r.numInputSymbolic = symbolic;
  r.updateSize();
  if (ctx.in.relrDyn)
    ctx.in.relrDyn->numInputRelocs = relr;
}

ArrayRef<DynRelRun> elf::getDynRelRuns(Ctx &ctx) {
  SmallVector<DynRelRun, 0> &out = ctx.dynRelRuns;
  if (!out.empty())
    return out;

  struct Task {
    ArrayRef<InputSection *> secs;
    ArenaVec<DynRelRun> runs;
  };
  SmallVector<Task, 0> tasks;
  constexpr size_t chunkSize = 4096;
  for (OutputSection *os : ctx.outputSections) {
    for (LayoutCommand &lc : os->commands) {
      ArrayRef<InputSection *> secs = lc.sections;
      for (size_t i = 0; i < secs.size(); i += chunkSize)
        tasks.push_back(
            {secs.slice(i, std::min(chunkSize, secs.size() - i)), {}});
    }
  }
  parallelFor(ctx, 0, tasks.size(), [&](size_t i) {
    ArenaVec<DynRelRun> runs;
    auto add = [&](const InputSection *s) {
      if (s->hasDynRels())
        runs.push_back(
            {s, static_cast<const ObjFile *>(s->file)->findDynRelCount(*s)});
    };
    for (InputSection *s : tasks[i].secs) {
      if (s->kind == InputSection::Regular) {
        if (s->relSecIdx)
          add(s);
      } else if (s == ctx.in.ehFrame) {
        for (EhInputSection *eh : ctx.in.ehFrame->sections)
          add(eh);
      }
    }
    tasks[i].runs = std::move(runs);
  });
  size_t n = 0;
  for (Task &t : tasks)
    n += t.runs.size;
  out.reserve(n);
  for (Task &t : tasks)
    out.append(t.runs.begin(), t.runs.end());
  return out;
}

// Where the dynamic relocations of a run's section are: a relocation of an
// input .eh_frame has its offset in the output section.
static uint64_t getRunVA(Ctx &ctx, const InputSection *sec) {
  return sec->kind == InputSection::EHFrame ? ctx.in.ehFrame->getVA()
                                            : sec->getVA();
}

void elf::assignRelativeIndices(Ctx &ctx) {
  RelocationSection &r = *ctx.in.relaDyn;
  // The linker's own relative relocations: one run at .got's address;
  // sortRelocs moves those of .branch_lt where they are out of order.
  const uint64_t gotVA = ctx.in.got->getVA();
  bool gotPending = true;
  uint32_t n = 0;
  if (r.numInputRelative)
    for (const DynRelRun &run : getDynRelRuns(ctx)) {
      if (!run.count->numRelative)
        continue;
      if (gotPending && getRunVA(ctx, run.sec) > gotVA) {
        r.gotRelativeStart = n;
        n += r.relativeRelocs.size();
        gotPending = false;
      }
      run.count->relativeStart = n;
      n += run.count->numRelative;
    }
  if (gotPending)
    r.gotRelativeStart = n;
}

//===--- .rela.dyn, .rela.plt ---===//

void elf::encodeRels(Ctx &ctx, uint8_t *buf, bool isRela,
                     ArrayRef<Elf_Rela> rels) {
  invokeOnKind(ctx.arg.ekind, [&](auto e) {
    using E = decltype(e);
    for (const Elf_Rela &rel : rels) {
      auto *r = reinterpret_cast<typename E::Rela *>(buf);
      r->r_offset = rel.r_offset;
      r->r_info = E::Rel::info(rel.r_info);
      if (isRela)
        r->r_addend = rel.r_addend;
      buf += isRela ? sizeof(typename E::Rela) : sizeof(typename E::Rel);
    }
  });
}

RelocationSection::RelocationSection(Ctx &ctx, const char *name)
    : SyntheticSection(ctx, name, ctx.arg.isRela ? SHT_RELA : SHT_REL,
                       SHF_ALLOC, ctx.arg.wordsize),
      dynamicTag(ctx.arg.isRela ? DT_RELA : DT_REL),
      sizeDynamicTag(ctx.arg.isRela ? DT_RELASZ : DT_RELSZ) {
  entsize =
      ctx.arg.isRela ? LLD_ELF_SIZEOF(ctx, Rela) : LLD_ELF_SIZEOF(ctx, Rel);
}

void RelocationSection::addReloc(const DynamicReloc &r) {
  if (r.type == ctx.target->relativeRel)
    relativeRelocs.push_back(r);
  else
    relocs.push_back(r);
  updateSize();
}

bool RelocationSection::addAddendOnlyRelocIfNonPreemptible(
    uint32_t dynType, const InputSection &isec, uint64_t offsetInSec,
    SymRef ref, bool preemptible) {
  // No need to write an addend to the section for preemptible symbols.
  if (preemptible) {
    addReloc({dynType, DynamicReloc::AgainstSymbol, &isec, offsetInSec, ref});
    return false;
  }
  addReloc({dynType, DynamicReloc::SymVA, &isec, offsetInSec, ref});
  return ctx.arg.writeAddends;
}

void RelocationSection::finalizeContents() {
  // Cache the count for DT_RELACOUNT: relocations that the address loop adds
  // (GOT entries of relaxOnce) are not counted, as in lld.
  if (!ctx.arg.androidPackDynRelocs)
    relativeCount = numRelative();
  numEarlyRelative = relativeRelocs.size();

  if (ctx.in.relaPlt == this && ctx.in.gotPlt->parent) {
    parent->flags |= SHF_INFO_LINK;
    parent->info = ctx.in.gotPlt->parent->sectionIndex;
  }
}

void RelocationSection::put(Elf_Rela *&p, const DynamicReloc &rel) const {
  uint64_t sym = 0;
  int64_t addend = rel.addend;
  switch (rel.kind) {
  case DynamicReloc::AddendOnly:
    break;
  case DynamicReloc::AgainstSymbol:
    sym = rel.ref.global()->getDynsymIdx(ctx);
    break;
  case DynamicReloc::SymVA:
    addend = rel.ref.getVA(ctx, rel.addend);
    break;
  case DynamicReloc::AgainstSymbolPltVA:
    sym = rel.ref.global()->getDynsymIdx(ctx);
    addend += rel.ref.global()->getPltVA(ctx);
    break;
  }
  *p++ = {rel.sec->getVA(rel.offsetInSec), sym << 32 | rel.type, addend};
}

void RelocationSection::writeTo(uint8_t *out, size_t) {
  // .rela.dyn: Writer::writeSections sorts and encodes it at the end.
  if (buf)
    return writeRecords(buf);
  writeRels(ctx, out, ctx.arg.isRela, size,
            [&](MutableArrayRef<Elf_Rela> v) { writeRecords(v.data()); });
}

void RelocationSection::writeRecords(Elf_Rela *buf) const {
  Elf_Rela *p = buf + gotRelativeStart;
  for (const DynamicReloc &rel : relativeRelocs)
    put(p, rel);

  // Place IRELATIVE relocations last so that other dynamic relocations are
  // applied before IFUNC resolvers run.
  p = buf + numRelative() + numInputSymbolic;
  const uint32_t iRelativeRel = ctx.target->iRelativeRel;
  for (const DynamicReloc &rel : relocs)
    if (rel.type != iRelativeRel)
      put(p, rel);
  for (const DynamicReloc &rel : relocs)
    if (rel.type == iRelativeRel)
      put(p, rel);
}

// The runs in the order in which lld scans sections with one thread: the
// .eh_frame sections, then by file and section.
static SmallVector<DynRelRun, 0> getDynRelRunsAsScanned(Ctx &ctx) {
  SmallVector<DynRelRun, 0> v;
  for (EhInputSection *s : ctx.in.ehFrame->sections)
    if (s->dynRelCount)
      v.push_back({s, s->dynRelCount});
  for (ObjFile *f : ctx.objectFiles)
    for (DynRelCount &c : f->dynRelCounts)
      v.push_back({f->getSections()[c.shndx], &c});
  return v;
}

// The relative records of `r` (as the apply wrote them) in the order lld has
// them before it sorts: its own up to finalizeContents, those of the input
// sections as scanned, its own later ones.
static SmallVector<Elf_Rela, 0>
getRelativeAsScanned(Ctx &ctx, const RelocationSection &r) {
  const Elf_Rela *rels = r.buf;
  SmallVector<Elf_Rela, 0> v;
  v.reserve(r.numRelative());
  auto own = [&](size_t i) { return rels[r.gotRelativeStart + i]; };
  for (size_t i = 0; i != r.numEarlyRelative; ++i)
    v.push_back(own(i));
  if (r.numInputRelative)
    for (const DynRelRun &run : getDynRelRunsAsScanned(ctx))
      v.append(rels + run.count->relativeStart,
               rels + run.count->relativeStart + run.count->numRelative);
  for (size_t i = r.numEarlyRelative; i != r.relativeRelocs.size(); ++i)
    v.push_back(own(i));
  return v;
}

constexpr auto offsetLess = [](const Elf_Rela &a, const Elf_Rela &b) {
  return a.r_offset < b.r_offset;
};

// The sections are in address order, so the relative records usually are
// sorted as written. If not, or if two offsets are equal, the order is that
// of lld's sort of its own arrangement: getRelativeAsScanned, then sort.
template <class It> static bool isStrictlySorted(It begin, It end) {
  return std::adjacent_find(begin, end, [](const auto &a, const auto &b) {
           return a.r_offset >= b.r_offset;
         }) == end;
}

// Sorts by symbol and offset: a counting sort by symbol, then each symbol's by
// offset. If two are equal, the order is that of std::sort, as in lld.
static void sortBySymbol(Ctx &ctx, MutableArrayRef<Elf_Rela> rels) {
  auto less = [](const Elf_Rela &a, const Elf_Rela &b) {
    if (a.getSymbol() != b.getSymbol())
      return a.getSymbol() < b.getSymbol();
    return a.r_offset < b.r_offset;
  };
  const SmallVector<Elf_Rela, 0> v(rels.begin(), rels.end());
  const size_t numSyms =
      ctx.in.dynSymTab ? ctx.in.dynSymTab->getNumSymbols() : 1;
  std::vector<uint32_t> next(numSyms + 1);
  for (const Elf_Rela &r : v)
    ++next[r.getSymbol() + 1];
  std::partial_sum(next.begin(), next.end(), next.begin());
  for (const Elf_Rela &r : v)
    rels[next[r.getSymbol()]++] = r;
  for (size_t i = 0, start = 0; i != numSyms; start = next[i++])
    std::sort(rels.begin() + start, rels.begin() + next[i], less);
  if (std::adjacent_find(rels.begin(), rels.end(), std::not_fn(less)) !=
      rels.end()) {
    std::copy(v.begin(), v.end(), rels.begin());
    std::sort(rels.begin(), rels.end(), less);
  }
}

void RelocationSection::sortRelocs() {
  if (!buf || ctx.arg.androidPackDynRelocs)
    return;
  // Sort by (!IsRelative,SymIndex,r_offset). DT_REL[A]COUNT requires us to
  // place R_*_RELATIVE first. SymIndex is to improve locality, while r_offset
  // is to make results easier to read.
  Elf_Rela *other = buf + numRelative();
  if (!isStrictlySorted(buf, other)) {
    SmallVector<Elf_Rela, 0> v = getRelativeAsScanned(ctx, *this);
    parallelSort(v.begin(), v.end(), offsetLess);
    std::copy(v.begin(), v.end(), buf);
  }
  // The others are as lld has them (the scan's, the section's own, the late
  // ones): std::sort gives lld's order among equal keys.
  size_t numIrelative = 0;
  for (const DynamicReloc &rel : relocs)
    numIrelative += rel.type == ctx.target->iRelativeRel;
  sortBySymbol(ctx, {other, numEntries() - numRelative() - numIrelative});
}

//===--- Android packed .rela.dyn ---===//

AndroidPackedRelocationSection::AndroidPackedRelocationSection(Ctx &ctx,
                                                               const char *name)
    : RelocationSection(ctx, name) {
  type = ctx.arg.isRela ? SHT_ANDROID_RELA : SHT_ANDROID_REL;
  dynamicTag = ctx.arg.isRela ? DT_ANDROID_RELA : DT_ANDROID_REL;
  sizeDynamicTag = ctx.arg.isRela ? DT_ANDROID_RELASZ : DT_ANDROID_RELSZ;
  entsize = 1;
}

// Writes the dynamic relocations of `runs`, whose contents are not written:
// applies the relocations of the sections to throwaway copies.
static void applyToCopies(Ctx &ctx, ArrayRef<DynRelRun> runs) {
  uint8_t *ehBuf = nullptr;
  for (const DynRelRun &run : runs)
    if (run.sec->kind == InputSection::EHFrame && !ehBuf)
      ehBuf = new uint8_t[ctx.in.ehFrame->size]();
  // The scan recorded no relocation against a symbol that it reported as
  // undefined, and did not count one: this pass does not apply those.
  DenseMap<const InputSection *, SmallVector<uint32_t, 0>> reported;
  if (errCount(ctx))
    for (ObjFile *f : ctx.objectFiles)
      for (const UndefinedDiag &u : f->undefs)
        if (!u.isWarning)
          reported[u.sec].push_back(u.symIdx);
  parallelFor(ctx, 0, runs.size(), [&](size_t i) {
    auto *sec = const_cast<InputSection *>(runs[i].sec);
    auto undefs = reported.find(sec);
    // The diagnostics are reported when the section is written, if it is.
    DeferredDiags discarded;
    runDeferred(discarded, 0, [&] {
      if (sec->kind == InputSection::EHFrame) {
        ctx.target->relocateEh(*static_cast<EhInputSection *>(sec), ehBuf);
        return;
      }
      // A TLS relaxation at an edge of the section writes beyond it.
      constexpr size_t pad = 32;
      const size_t allocSize = sec->size + 2 * pad;
      auto *alloc = allocN<uint8_t>(allocSize), *copy = alloc + pad;
      ArrayRef<uint8_t> content = sec->content();
      if (content.data())
        memcpy(copy, content.data(), sec->size);
      else
        memset(copy, 0, sec->size);
      ArrayRef<BranchFixup> given = getBranchFixups(ctx, *sec);
      SmallVector<BranchFixup, 0> fixups(given.begin(), given.end());
      if (LLVM_UNLIKELY(undefs != reported.end())) {
        ArrayRef<Elf_Rela> rels = getRelas(*sec);
        for (uint32_t i = 0; i != rels.size(); ++i)
          if (is_contained(undefs->second, rels[i].getSymbol()))
            setFixup(fixups, {i});
      }
      ctx.target->relocateAlloc(*sec, copy, fixups);
      // Give the copy back unless something was allocated behind it.
      arena().resizeLast(alloc, allocSize, 0);
    });
  });
  delete[] ehBuf;
}

void elf::writeNobitsDynRels(Ctx &ctx) {
  SmallVector<DynRelRun, 0> runs;
  for (const DynRelRun &run : getDynRelRuns(ctx)) {
    const InputSection *sec = run.sec->kind == InputSection::EHFrame
                                  ? ctx.in.ehFrame
                                  : run.sec;
    if (sec->type == SHT_NOBITS || sec->parent->type == SHT_NOBITS)
      runs.push_back(run);
  }
  applyToCopies(ctx, runs);
}

bool AndroidPackedRelocationSection::updateAllocSize() {
  // This function computes the contents of an Android-format packed relocation
  // section.
  //
  // This format compresses relocations by using relocation groups to factor out
  // fields that are common between relocations and storing deltas from previous
  // relocations in SLEB128 format (which has a short representation for small
  // numbers). A relocation section consists of a header containing the literal
  // bytes 'APS2' followed by a sequence of SLEB128-encoded integers. The first
  // two elements are the total number of relocations in the section and an
  // initial r_offset value. The remaining elements define a sequence of
  // relocation groups. Each relocation group starts with a header consisting of
  // the number of relocations in the group, its flags, and whichever of
  // r_offset delta, r_info and r_addend delta the flags say the group shares;
  // the relocations follow with the fields that are not shared.
  const size_t oldSize = size;

  // Write the section as an array of records to `scratch`.
  scratch.resize(numEntries());
  buf = scratch.data();
  assignRelativeIndices(ctx);
  writeRecords(buf);
  if (numInputRelative || numInputSymbolic)
    applyToCopies(ctx, getDynRelRuns(ctx));

  contents.clear();
  append("APS2");
  auto add = [&](int64_t v) {
    uint8_t leb[10];
    append(toStringRef({leb, encodeSLEB128(v, leb)}));
  };

  // The format header includes the number of relocations and the initial
  // offset (we set this to zero because the first relocation group will
  // perform the initial adjustment).
  add(numEntries());
  add(0);

  // An offset and an addend are relative to those of the previous relocation.
  const bool isRela = ctx.arg.isRela;
  uint64_t offset = 0;
  uint64_t addend = 0;
  auto addGroup = [&](size_t numRels, unsigned flags) {
    add(numRels);
    add(flags);
  };
  auto addOffset = [&](const Elf_Rela &r) {
    add(r.r_offset - offset);
    offset = r.r_offset;
  };
  auto addAddend = [&](const Elf_Rela &r) {
    if (!isRela)
      return;
    add(r.r_addend - addend);
    addend = r.r_addend;
  };
  const unsigned hasAddendIfRela =
      isRela ? RELOCATION_GROUP_HAS_ADDEND_FLAG : 0;

  SmallVector<Elf_Rela, 0> relatives(scratch.begin(),
                                     scratch.begin() + numRelative());
  if (!isStrictlySorted(relatives.begin(), relatives.end())) {
    relatives = getRelativeAsScanned(ctx, *this);
    std::sort(relatives.begin(), relatives.end(), offsetLess);
  }
  SmallVector<Elf_Rela, 0> nonRelatives(scratch.begin() + numRelative(),
                                        scratch.end());
  // The fields as the output's Elf_Rel[a] holds them.
  for (SmallVector<Elf_Rela, 0> *v : {&relatives, &nonRelatives})
    for (Elf_Rela &r : *v) {
      if (!isRela)
        r.r_addend = 0;
      if (!ctx.arg.is64) {
        r.r_info = ELF32LE::Rel::info(r.r_info);
        r.r_addend = SignExtend64(r.r_addend, 32);
      }
    }

  // Find groups of relative relocations which are spaced one word apart from
  // one another. These generally correspond to vtable entries. The format
  // allows these groups to be encoded using a sort of run-length encoding, but
  // each group will cost 7 bytes in addition to the offset from the previous
  // group, so it is only profitable to do this for groups of size 8 or larger.
  // The first of two groups sets the current offset to the start of the run
  // (and also encodes the first relocation), and the second encodes the
  // remaining relocations.
  SmallVector<Elf_Rela, 0> ungrouped;
  for (auto i = relatives.begin(), e = relatives.end(); i != e;) {
    auto j = i + 1;
    while (j != e && (j - 1)->r_offset + ctx.arg.wordsize == j->r_offset)
      ++j;
    if (j - i < 8) {
      ungrouped.insert(ungrouped.end(), i, j);
      i = j;
      continue;
    }
    const unsigned flags = RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG |
                           RELOCATION_GROUPED_BY_INFO_FLAG | hasAddendIfRela;
    addGroup(1, flags);
    addOffset(*i);
    add(ctx.target->relativeRel);
    addAddend(*i);
    addGroup(j - i - 1, flags);
    add(ctx.arg.wordsize);
    add(ctx.target->relativeRel);
    while (++i != j)
      addAddend(*i);
    offset = (j - 1)->r_offset;
  }

  if (!ungrouped.empty()) {
    addGroup(ungrouped.size(),
             RELOCATION_GROUPED_BY_INFO_FLAG | hasAddendIfRela);
    add(ctx.target->relativeRel);
    for (const Elf_Rela &r : ungrouped) {
      addOffset(r);
      addAddend(r);
    }
  }

  // For non-relative relocations, we would like to:
  //   1. Have relocations with the same symbol offset to be consecutive, so
  //      that the runtime linker can speed-up symbol lookup by implementing an
  //      1-entry cache.
  //   2. Group relocations by r_info to reduce the size of the relocation
  //      section.
  // Since the symbol offset is the high bits in r_info, sorting by r_info
  // allows us to do both.
  //
  // For Rela, we also want to sort by r_addend when r_info is the same. This
  // enables us to group by r_addend as well.
  std::sort(nonRelatives.begin(), nonRelatives.end(),
            [](const Elf_Rela &a, const Elf_Rela &b) {
              return std::tuple(uint64_t(a.r_info), int64_t(a.r_addend),
                                uint64_t(a.r_offset)) <
                     std::tuple(uint64_t(b.r_info), int64_t(b.r_addend),
                                uint64_t(b.r_offset));
            });

  // Group relocations with the same r_info. Note that each group emits a group
  // header and that may make the relocation section larger. It is hard to
  // estimate the size of a group header as the encoded size of that varies
  // based on r_info. However, we can approximate this trade-off by the number
  // of values encoded. Each group header contains 3 values, and each relocation
  // in a group encodes one less value, as compared to when it is not grouped.
  // Therefore, we only group relocations if there are 3 or more of them with
  // the same r_info.
  //
  // For Rela, the addend for most non-relative relocations is zero, and thus we
  // can usually get a smaller relocation section if we group relocations with 0
  // addend as well.
  ungrouped.clear();
  for (auto i = nonRelatives.begin(), e = nonRelatives.end(); i != e;) {
    auto j = std::find_if(i, e, [&](const Elf_Rela &r) {
      return r.r_info != i->r_info || r.r_addend != i->r_addend;
    });
    if (j - i < 3 || i->r_addend != 0) {
      ungrouped.insert(ungrouped.end(), i, j);
      i = j;
      continue;
    }
    addGroup(j - i, RELOCATION_GROUPED_BY_INFO_FLAG);
    add(i->r_info);
    for (; i != j; ++i)
      addOffset(*i);
    addend = 0;
  }

  // Sort ungrouped relocations by offset to minimize the encoded length.
  std::sort(ungrouped.begin(), ungrouped.end(), offsetLess);
  if (!ungrouped.empty()) {
    addGroup(ungrouped.size(), hasAddendIfRela);
    for (const Elf_Rela &r : ungrouped) {
      addOffset(r);
      add(r.r_info);
      addAddend(r);
    }
  }

  // Don't allow the section to shrink; otherwise the size of the section can
  // oscillate infinitely.
  if (size < oldSize)
    append(std::string(oldSize - size, '\0'));

  // Returns whether the section size changed. We need to keep recomputing both
  // section layout and the contents of this section until the size converges
  // because changing this section's size can affect section layout, which in
  // turn can affect the sizes of the LEB-encoded integers stored in this
  // section.
  return size != oldSize;
}

//===--- .relr.dyn ---===//

RelrSection::RelrSection(Ctx &ctx, bool isAArch64Auth)
    : SyntheticSection(
          ctx, isAArch64Auth ? ".relr.auth.dyn" : ".relr.dyn",
          isAArch64Auth
              ? SHT_AARCH64_AUTH_RELR
              : (ctx.arg.useAndroidRelrTags ? SHT_ANDROID_RELR : SHT_RELR),
          SHF_ALLOC, ctx.arg.wordsize) {
  entsize = ctx.arg.wordsize;
}

bool RelrSection::updateAllocSize() {
  // This function computes the contents of an SHT_RELR packed relocation
  // section: a sequence of [ AAAAAAAA BBBBBBB1 BBBBBBB1 ... AAAAAAAA BBBBBB1
  // ... ], i.e. an address (it encodes one relocation), followed by any number
  // of bitmaps, each for up to 63 relocations at the words that follow.
  size_t oldSize = relrRelocs.size();
  relrRelocs.clear();

  const size_t wordsize = ctx.arg.wordsize;
  // Number of bits to use for the relocation offsets bitmap.
  const size_t nBits = wordsize * 8 - 1;

  // Get offsets for all relative relocations and sort them: those of input
  // sections come in address order, and the linker's own as a run of .got.
  SmallVector<DynRelRun, 0> runs;
  SmallVector<uint32_t, 0> starts;
  uint32_t numInput = 0;
  if (numInputRelocs)
    for (const DynRelRun &run : getDynRelRuns(ctx)) {
      if (!run.count->numRelr)
        continue;
      runs.push_back(run);
      starts.push_back(numInput);
      numInput += run.count->numRelr;
    }
  const size_t e = numInput + relocs.size();
  std::unique_ptr<uint64_t[]> offsets(new uint64_t[e]);
  parallelFor(
      ctx, 0, runs.size(),
      [&](size_t i) {
        const DynRelCount &c = *runs[i].count;
        const uint64_t va = getRunVA(ctx, runs[i].sec);
        uint64_t *out = &offsets[starts[i]];
        for (uint32_t j = 0; j != c.numRelr; ++j)
          out[j] = va + c.relrOffsets[j];
      },
      64);
  uint64_t *begin = offsets.get(), *mid = begin + numInput, *end = begin + e;
  for (size_t i = 0; i != relocs.size(); ++i)
    mid[i] = relocs[i].sec->getVA(relocs[i].offsetInSec);
  if (std::is_sorted(begin, mid) && std::is_sorted(mid, end))
    std::inplace_merge(begin, mid, end);
  else
    std::sort(begin, end);

  // For each leading relocation, find following ones that can be folded
  // as a bitmap and fold them.
  for (size_t i = 0; i != e;) {
    // Add a leading relocation.
    relrRelocs.push_back(offsets[i]);
    uint64_t base = offsets[i] + wordsize;
    ++i;

    // Find foldable relocations to construct bitmaps.
    for (;;) {
      uint64_t bitmap = 0;
      for (; i != e; ++i) {
        uint64_t d = offsets[i] - base;
        if (d >= nBits * wordsize || d % wordsize)
          break;
        bitmap |= uint64_t(1) << (d / wordsize);
      }
      if (!bitmap)
        break;
      relrRelocs.push_back((bitmap << 1) | 1);
      base += nBits * wordsize;
    }
  }

  // Don't allow the section to shrink; otherwise the size of the section can
  // oscillate infinitely. Trailing 1s do not decode to more relocations.
  if (relrRelocs.size() < oldSize) {
    Log(ctx) << ".relr.dyn needs " << (oldSize - relrRelocs.size())
             << " padding word(s)";
    relrRelocs.resize(oldSize, 1);
  }

  size = relrRelocs.size() * wordsize;
  return relrRelocs.size() != oldSize;
}

void RelrSection::writeTo(uint8_t *buf, size_t) {
  for (uint64_t v : relrRelocs) {
    writeUint(ctx, buf, v);
    buf += ctx.arg.wordsize;
  }
}
