//===- Relocations.cpp - port of lld/ELF/Relocations.cpp ------------------===//

// The target-independent parts of the relocation pipeline:
//
//   scanRelocations()        parallel  per .eh_frame and per file: flags
//   reportUndefinedSymbols() serial    what the scan queued, in task order
//   postScanRelocations()    serial    flags -> GOT and PLT slots, lld's order
//
// The per-relocation loops are the target's (Arch/*.cpp).

#include "Relocations.h"
#include "AArch64ErrataFix.h"
#include "DynRelocs.h"
#include "DynamicSections.h"
#include "LTO.h"
#include "Memtag.h"
#include "Support/Parallel.h"
#include "Support/Timer.h"
#include "SymbolTable.h"
#include "SyntheticSections.h"
#include "Target.h"
#include "llvm/Demangle/Demangle.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

//===--- addresses ---===//

uint64_t Symbol::getVA(Ctx &ctx, int64_t addend) const {
  if (!isDefined())
    return addend;
  const InputSection *sec = section;
  if (!sec)
    return value + addend;
  uint64_t va;
  if (LLVM_UNLIKELY(sec->kind == InputSection::EHFrame ||
                    sec->kind == InputSection::Merge)) {
    if (sec->kind == InputSection::EHFrame) {
      va = ctx.in.ehFrame->getVA(
          static_cast<const EhInputSection *>(sec)->getParentOffset(value));
    } else {
      // What resolveMergedSymbols left: for a section symbol the addend
      // selects the piece, and the section's end has the value 0.
      auto *ms = static_cast<const MergeInputSection *>(sec);
      uint64_t offset = value;
      if (isSection()) {
        offset += addend;
        if (offset >= ms->size) {
          if (offset > ms->size)
            Err(ctx) << ms << ": offset 0x" << utohexstr(offset, true)
                     << " is outside the section";
          return addend;
        }
      }
      // In no merged section (--strip-debug): lld's address of nothing, 0,
      // plus the offset in the piece.
      va = ms->getParentOffset(offset);
      if (ms->mergedSec)
        va = ms->mergedSec->getVA(va);
      if (isSection())
        va -= addend;
    }
  } else {
    va = sec->getVA(value);
  }
  if (LLVM_UNLIKELY(isTls()) && !ctx.arg.relocatable) {
    if (!ctx.tlsPhdr || !ctx.tlsPhdr->firstSec) {
      Err(ctx) << file
               << " has an STT_TLS symbol but doesn't have a PT_TLS segment";
      return addend;
    }
    va -= ctx.tlsPhdr->firstSec->addr;
  }
  return va + addend;
}

uint64_t Symbol::getGotVA(Ctx &ctx) const {
  if (gotInIgot)
    return ctx.in.igotPlt->getVA() + getPltIdx(ctx) * ctx.target->gotEntrySize;
  return ctx.in.got->getVA() + getGotIdx(ctx) * ctx.target->gotEntrySize;
}

uint64_t Symbol::getGotPltVA(Ctx &ctx) const {
  if (isInIplt)
    return ctx.in.igotPlt->getVA() + getPltIdx(ctx) * ctx.target->gotEntrySize;
  return ctx.in.gotPlt->getVA() +
         (getPltIdx(ctx) + ctx.target->gotPltHeaderEntriesNum) *
             ctx.target->gotEntrySize;
}

uint64_t Symbol::getPltVA(Ctx &ctx) const {
  if (isInIplt)
    return ctx.in.iplt->getVA() + getPltIdx(ctx) * ctx.target->ipltEntrySize;
  return ctx.in.plt->getVA() + ctx.in.plt->headerSize +
         getPltIdx(ctx) * ctx.target->pltEntrySize;
}

const SymbolAux &elf::getAux(const ObjFile &f, uint32_t symIdx) {
  Ctx &ctx = f.ctx;
  if (symIdx >= f.getFirstGlobal())
    return ctx
        .symAux[f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->auxIdx];
  auto *it = std::partition_point(
      f.localAux.begin(), f.localAux.end(),
      [=](const std::pair<uint32_t, uint32_t> &p) { return p.first < symIdx; });
  if (it != f.localAux.end() && it->first == symIdx)
    return ctx.symAux[it->second];
  return ctx.symAux[0];
}

// True if local `symIdx` is an ifunc whose address is its .iplt entry.
static bool isCanonicalLocalIfunc(const ObjFile &f, uint32_t symIdx,
                                  const Elf_Sym &es) {
  return es.getType() == STT_GNU_IFUNC &&
         (f.getLocalFlags(symIdx) & HAS_DIRECT_RELOC) && !f.ctx.arg.zIfuncNoplt;
}

uint64_t elf::getLocalVA(const ObjFile &f, uint32_t symIdx, int64_t addend) {
  Ctx &ctx = f.ctx;
  const Elf_Sym &es = f.getELFSyms()[symIdx];
  // An Undefined (also if its section was discarded) has the value 0.
  if (es.st_shndx == SHN_UNDEF)
    return addend;
  const InputSection *sec = f.getSections()[f.getSectionIndex(es, symIdx)];
  if (!sec)
    return es.st_value + addend;
  if (sec == ctx.discardedSec)
    return addend;
  if (LLVM_UNLIKELY(isCanonicalLocalIfunc(f, symIdx, es)))
    return ctx.in.iplt->getVA() +
           getAux(f, symIdx).pltIdx * ctx.target->ipltEntrySize + addend;

  uint64_t offset = es.st_value;
  uint64_t va;
  const bool isSection = es.getType() == STT_SECTION;
  // The addend of a relocation against a section symbol selects the piece.
  if (isSection)
    offset += addend;
  if (sec->kind == InputSection::Merge) {
    auto *ms = static_cast<const MergeInputSection *>(sec);
    if (isSection && offset >= ms->size) {
      if (offset > ms->size)
        Err(ctx) << ms << ": offset 0x" << utohexstr(offset, true)
                 << " is outside the section";
      return addend;
    }
    // In no merged section (--strip-debug): lld's address of nothing, 0,
    // plus the offset in the piece.
    va = ms->getParentOffset(offset);
    if (ms->mergedSec)
      va = ms->mergedSec->getVA(va);
  } else if (sec->kind == InputSection::EHFrame) {
    va = ctx.in.ehFrame->getVA(
        static_cast<const EhInputSection *>(sec)->getParentOffset(offset));
  } else {
    va = sec->getVA(offset);
  }
  if (isSection)
    va -= addend;

  if (es.getType() == STT_TLS && !ctx.arg.relocatable) {
    if (!ctx.tlsPhdr || !ctx.tlsPhdr->firstSec) {
      Err(ctx) << &f
               << " has an STT_TLS symbol but doesn't have a PT_TLS segment";
      return addend;
    }
    va -= ctx.tlsPhdr->firstSec->addr;
  }
  return va + addend;
}

uint64_t elf::getVA(Ctx &ctx, const SymRef &ref, int64_t addend) {
  return ref.sym ? ref.sym->getVA(ctx, addend)
                 : getRelocSymVA(*ref.file, ref.symIdx, addend);
}

uint64_t elf::getGotVA(const ObjFile &f, uint32_t symIdx) {
  Ctx &ctx = f.ctx;
  if (symIdx >= f.getFirstGlobal())
    return f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->getGotVA(ctx);
  const SymbolAux &aux = getAux(f, symIdx);
  // A local ifunc that is only called or loaded uses its .igot.plt slot.
  if (aux.gotIdx == uint32_t(-1))
    return ctx.in.igotPlt->getVA() + aux.pltIdx * ctx.target->gotEntrySize;
  return ctx.in.got->getVA() + aux.gotIdx * ctx.target->gotEntrySize;
}

uint64_t elf::getPltVA(const ObjFile &f, uint32_t symIdx) {
  Ctx &ctx = f.ctx;
  if (symIdx >= f.getFirstGlobal())
    return f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->getPltVA(ctx);
  // A local symbol has a PLT entry only if it is an ifunc.
  return ctx.in.iplt->getVA() +
         getAux(f, symIdx).pltIdx * ctx.target->ipltEntrySize;
}

uint64_t elf::getSymSize(const ObjFile &f, uint32_t symIdx) {
  if (symIdx >= f.getFirstGlobal()) {
    // As in lld, a Defined or Shared that was demoted to Undefined (its
    // section is dead, its DSO not needed) still has its size.
    const Symbol &s = *f.getGlobalSymbols()[symIdx - f.getFirstGlobal()];
    return s.isDefined() || s.isShared() || s.isUndefined() ? s.size : 0;
  }
  SymbolRef ref{&f, symIdx};
  const Elf_Sym &es = ref.elfSym();
  if (ref.isLocalDefined() ||
      (es.st_shndx != SHN_UNDEF && f.isDropped(f.getSectionIndex(es, symIdx))))
    return es.st_size;
  return 0;
}

// A TLS symbol's virtual address `va` is relative to the TLS segment. Add a
// target-specific adjustment to produce a thread-pointer-relative offset.
static int64_t getTpOffset(Ctx &ctx, uint64_t va) {
  PhdrEntry *tls = ctx.tlsPhdr;
  // Variant 1: TP is followed by a gap of two pointers and alignment padding,
  // then the static TLS blocks.
  if (ctx.arg.emachine == EM_AARCH64 || ctx.arg.emachine == EM_ARM)
    return va + ctx.arg.wordsize * 2 +
           ((tls->p_vaddr - ctx.arg.wordsize * 2) & (tls->p_align - 1));
  // Adjusted Variant 1: TP is 0x7000 past the start of the TLS blocks.
  if (ctx.arg.emachine == EM_PPC || ctx.arg.emachine == EM_PPC64)
    return va + (tls->p_vaddr & (tls->p_align - 1)) - 0x7000;
  // Variant 1 without the gap.
  if (ctx.arg.emachine == EM_RISCV)
    return va + (tls->p_vaddr & (tls->p_align - 1));
  // Variant 2: the TLS segment ends at the thread pointer.
  return va - tls->p_memsz -
         ((-tls->p_vaddr - tls->p_memsz) & (tls->p_align - 1));
}

int64_t elf::getTlsTpOffset(const ObjFile &f, uint32_t symIdx) {
  Ctx &ctx = f.ctx;
  // On targets that support TLSDESC, _TLS_MODULE_BASE_@tpoff = 0.
  if (symIdx >= f.getFirstGlobal()) {
    const Symbol &s = *f.getGlobalSymbols()[symIdx - f.getFirstGlobal()];
    if (s.isUndefined() || &s == ctx.sym.tlsModuleBase)
      return 0;
  } else if (!SymbolRef{&f, symIdx}.isLocalDefined()) {
    return 0;
  }
  // Without a PT_TLS lld does not ask for the address, which would complain.
  if (!ctx.tlsPhdr)
    return 0;
  return getTpOffset(ctx, getRelocSymVA(f, symIdx, 0));
}

int64_t elf::getTlsTpOffset(Ctx &ctx, const SymRef &ref) {
  if (!ref.sym)
    return getTlsTpOffset(*ref.file, ref.symIdx);
  if (ref.sym->isUndefined() || ref.sym == ctx.sym.tlsModuleBase ||
      !ctx.tlsPhdr)
    return 0;
  return getTpOffset(ctx, ref.sym->getVA(ctx));
}

//===--- diagnostics ---===//

// lld's getErrorPlace: the section that holds the byte at `offset` of `sec`,
// in the output file once it is open and in the input file before, or null.
static const InputSection *getErrorPlace(const InputSection &sec,
                                         uint64_t &offset) {
  // As lld, the type test also skips SHT_INIT_ARRAY and other types with bit 3.
  auto holds = [&](const InputSection *s, uint64_t off) {
    if (!s->parent || (s->type & SHT_NOBITS) || off >= s->size)
      return false;
    offset = off;
    return true;
  };
  Ctx &ctx = sec.file->ctx;
  // lld searches ctx.inputSections, which the sections made in the address
  // loop (thunks, erratum patches) are not in.
  if (sec.kind == InputSection::Synthetic &&
      std::none_of(ctx.syntheticSections.begin(), ctx.syntheticSections.end(),
                   [&](const SyntheticSection *s) { return s == &sec; }))
    return nullptr;
  if (LLVM_UNLIKELY(ctx.compressing)) {
    // A section being compressed is written to memory that lld's search does
    // not know.
    if (!ctx.bufferStart)
      return nullptr;
    // lld takes the input sections of a compressed section to be where they
    // would be uncompressed: they hide what follows in the file.
    uint64_t pos = sec.parent->offset + sec.outSecOff + offset;
    for (ObjFile *f : ctx.objectFiles)
      for (const InputSection *s : f->getSections())
        if (s && s->kind == InputSection::Regular && s->parent &&
            holds(s, pos - s->parent->offset - s->outSecOff))
          return s;
  }
  // lld walks every input section in input order, and one that ICF folded
  // still has its output section, at the offset 0.
  if (LLVM_UNLIKELY(ctx.arg.icf != ICFLevel::None) && ctx.bufferStart &&
      sec.parent) {
    const uint64_t pos = sec.outSecOff + offset;
    for (ObjFile *f : ctx.objectFiles) {
      ArrayRef<InputSection *> secs = f->getSections();
      for (uint32_t i = 1, e = secs.size(); i != e; ++i) {
        if (f == sec.file && i == sec.shndx &&
            sec.kind == InputSection::Regular)
          return holds(&sec, offset) ? &sec : nullptr;
        const InputSection *kept = secs[i];
        if (!kept || kept == ctx.discardedSec || !f->isFolded(i, kept) ||
            kept->parent != sec.parent)
          continue;
        const Elf_Shdr &hdr = f->getELFShdrs()[i];
        if ((hdr.sh_type & SHT_NOBITS) || pos >= hdr.sh_size)
          continue;
        offset = pos;
        return make<InputSection>(*f, hdr, i, f->getSectionName(hdr));
      }
    }
  }
  // lld finds an .ARM.exidx section that ctx.in.armExidx writes as that.
  if (LLVM_LIKELY(sec.kind != InputSection::Combined && holds(&sec, offset)))
    return &sec;
  if (!ctx.bufferStart) {
    const uint8_t *loc = sec.content().data() + offset;
    for (const InputSection *s :
         static_cast<ObjFile *>(sec.file)->getSections())
      if (s && s->kind == InputSection::Regular &&
          holds(s, loc - s->content().data()))
        return s;
    return nullptr;
  }
  uint64_t pos = sec.parent->offset + sec.outSecOff + offset;
  // lld's ctx.inputSections has no MergeSyntheticSection.
  for (const OutputSection *os : ctx.outputSections)
    for (const InputSection *s : os->getInputSections())
      if (holds(s, pos - os->offset - s->outSecOff))
        return is_contained(os->mergeSections, s) ? nullptr : s;
  return nullptr;
}

std::string elf::getErrorLoc(const InputSection &sec, uint64_t offset) {
  const InputSection *place = getErrorPlace(sec, offset);
  if (!place)
    return "";
  // lld's getErrorPlace also makes the source location, which nobody prints
  // here: a warning about the file's debug info comes out all the same.
  if (place->file)
    ELFSyncStream(sec.file->ctx, DiagLevel::None)
        << place->getSrcMsg("", offset);
  return place->getLocation(offset) + ": ";
}

// Construct a message in the following format.
//
// >>> defined in /home/alice/src/foo.o
// >>> referenced by bar.c:12 (/home/alice/src/bar.c:12)
// >>>               /home/alice/src/bar.o:(.text+0x1)
void elf::printLocation(const ELFSyncStream &s, const InputSection &sec,
                        const ObjFile &f, uint32_t symIdx, uint64_t off) {
  SymbolRef ref{&f, symIdx};
  s << "\n>>> defined in "
    << (ref.isLocal() ? static_cast<const InputFile *>(&f) : ref.global().file);
  s << "\n>>> referenced by ";
  auto tell = s.os.size();
  s << sec.getSrcMsg(ref.isLocal() ? ref.localName() : ref.global().getName(),
                     off);
  if (tell != s.os.size())
    s << "\n>>>               ";
  s << sec.getObjMsg(off);
}

void elf::reportRangeError(const RelocLoc &loc, const std::string &v,
                           int64_t min, uint64_t max) {
  // An erratum patch applies a relocation of the section that it patches.
  const InputSection &relSec =
      Patch843419Section::classof(&loc.sec)
          ? *static_cast<const Patch843419Section &>(loc.sec).patchee
          : loc.sec;
  if (redirectedDest)
    return reportRangeError(loc, v, min, max, *redirectedDest);
  // A relocation the linker applies without a symbol has symIdx -1.
  if (loc.symIdx == uint32_t(-1))
    return reportRangeError(loc, v, min, max, SymRef{});
  auto &f = *static_cast<const ObjFile *>(relSec.file);
  SymRef dest{nullptr, &f, loc.symIdx};
  if (loc.symIdx >= f.getFirstGlobal())
    dest.sym = f.getGlobalSymbols()[loc.symIdx - f.getFirstGlobal()];
  reportRangeError(loc, v, min, max, dest);
}

thread_local const SymRef *elf::redirectedDest;

void elf::reportRangeError(const RelocLoc &loc, const std::string &v,
                           int64_t min, uint64_t max, const SymRef &dest) {
  Ctx &ctx = loc.sec.file->ctx;
  // An input .eh_frame has the symbol; the place is in the output .eh_frame.
  const bool isEh = loc.sec.kind == InputSection::EHFrame;
  const InputSection &sec = isEh ? *ctx.in.ehFrame : loc.sec;
  uint64_t offset = loc.offset;
  const InputSection *place = getErrorPlace(sec, offset);
  auto diag = Err(ctx);
  diag << (place ? place->getLocation(offset) + ": " : "") << "relocation "
       << getRelocTypeName(ctx, loc.type) << " out of range: " << v
       << " is not in [" << min << ", " << max << ']';

  const InputFile *definedIn = nullptr;
  if (dest.sym || dest.file) {
    const InputSection *symSec;
    bool isSection = false;
    std::string name;
    if (dest.sym) {
      symSec = dest.sym->getSection();
      definedIn = dest.sym->file;
      name = toStr(ctx, *dest.sym);
    } else {
      SymbolRef ref{dest.file, dest.symIdx};
      isSection = ref.elfSym().getType() == STT_SECTION;
      symSec = ref.isLocalDefined() ? ref.localSection() : nullptr;
      definedIn = dest.file;
      name = toStr(ctx, ref);
    }
    if (!isSection)
      diag << "; references '" << name << '\'';
    else if (symSec)
      diag << "; references section '" << symSec->name() << "'";
    else
      definedIn = nullptr;
    if (isSection)
      definedIn = nullptr;

    if (ctx.arg.emachine == EM_X86_64 && loc.type == R_X86_64_PC32 && symSec &&
        symSec->parent && (symSec->parent->flags & SHF_X86_64_LARGE)) {
      diag << "; R_X86_64_PC32 should not reference a section marked "
              "SHF_X86_64_LARGE";
    }
  }
  ELFSyncStream src(ctx, DiagLevel::None);
  if (place && place->file)
    src << place->getSrcMsg("", offset);
  if (!src.os.empty())
    diag << "\n>>> referenced by " << src.os;
  if (definedIn)
    diag << "\n>>> defined in " << definedIn;

  if (place && place->name().starts_with(".debug"))
    diag << "; consider recompiling with -fdebug-types-section to reduce size "
            "of debug sections";
}

void elf::reportUnknownRelocation(const ObjFile &f, const std::string &loc,
                                  uint32_t type, uint32_t symIdx) {
  Err(f.ctx) << loc << "unknown relocation (" << type << ") against symbol "
             << toStr(f.ctx, SymbolRef{&f, symIdx});
}

void elf::reportUnknownRelocation(const RelocLoc &l) {
  std::string loc = getErrorLoc(l.sec, l.offset);
  // A relocation the linker applies without a symbol has symIdx -1.
  if (l.symIdx != uint32_t(-1))
    return reportUnknownRelocation(*static_cast<const ObjFile *>(l.sec.file),
                                   loc, l.type, l.symIdx);
  Err(l.sec.file->ctx) << loc << "unknown relocation (" << l.type << ')';
}

void elf::reportNoImplicitAddend(Ctx &ctx, uint32_t type) {
  auto diag = InternalErr(ctx, nullptr);
  diag << "cannot read addend for relocation " << getRelocTypeName(ctx, type);
  // lld's toStr(RelType).
  if (getRelocTypeName(ctx, type) == "Unknown")
    diag << " (" << type << ')';
}

void elf::decodeRelas(const InputSection &sec, const RelsOrRelas &rels,
                      Elf_Rela *out, bool report) {
  if (rels.areRelocsCrel()) {
    for (const Elf_Crel &c : rels.crels) {
      out->r_offset = c.r_offset;
      out->setSymbolAndType(c.r_symidx, c.r_type);
      out++->r_addend = c.r_addend;
    }
    return;
  }
  if (!rels.areRelocsRel())
    return;
  Ctx &ctx = sec.file->ctx;
  const ArrayRef<uint8_t> data = sec.content();
  for (const Elf_Rel &r : rels.rels) {
    out->r_offset = r.r_offset;
    out->r_info = r.r_info;
    out++->r_addend =
        ctx.target->getImplicitAddend(data, r.r_offset, r.getType(), report);
  }
}

// The entry of ObjFile::decodedRelas for the relocations of `sec`.
static std::atomic<const Elf_Rela *> &getDecodedSlot(const InputSection &sec) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  // Threads may race to publish the table or an entry: the loser's is unused.
  auto *table = f.decodedRelas.load(std::memory_order_acquire);
  if (!table) {
    const size_t numSections = f.getSections().size();
    auto *fresh = allocN<std::atomic<const Elf_Rela *>>(numSections);
    for (size_t i = 0; i != numSections; ++i)
      new (&fresh[i]) std::atomic<const Elf_Rela *>(nullptr);
    if (f.decodedRelas.compare_exchange_strong(table, fresh,
                                               std::memory_order_acq_rel))
      table = fresh;
  }
  return table[sec.relSecIdx];
}

ArrayRef<Elf_Rela> elf::getDecodedRelas(const InputSection &sec,
                                        const RelsOrRelas &rels) {
  const size_t n = rels.size();
  if (!n)
    return {};
  std::atomic<const Elf_Rela *> &slot = getDecodedSlot(sec);
  const Elf_Rela *relas = slot.load(std::memory_order_acquire);
  if (!relas) {
    auto *fresh = allocN<Elf_Rela>(n);
    decodeRelas(sec, rels, fresh, false);
    if (slot.compare_exchange_strong(relas, fresh, std::memory_order_acq_rel))
      relas = fresh;
  }
  return {relas, n};
}

void elf::sortScannedRelas(const InputSection &sec, ArrayRef<Elf_Rela> rels) {
  auto byOffset = [](const Elf_Rela &a, const Elf_Rela &b) {
    return a.r_offset < b.r_offset;
  };
  if (std::is_sorted(rels.begin(), rels.end(), byOffset))
    return;
  auto *sorted = allocN<Elf_Rela>(rels.size());
  std::copy(rels.begin(), rels.end(), sorted);
  std::stable_sort(sorted, sorted + rels.size(), byOffset);
  getDecodedSlot(sec).store(sorted, std::memory_order_release);
}

ArrayRef<Elf_Rela> elf::getScannedRelas(const InputSection &sec) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  if (auto *table = f.decodedRelas.load(std::memory_order_acquire))
    if (const Elf_Rela *relas =
            table[sec.relSecIdx].load(std::memory_order_acquire))
      return {relas, sec.relsOrRelas().size()};
  return getRelas(sec);
}

ArrayRef<Elf_Rela> elf::decodeRelasOnce(const InputSection &sec,
                                        const RelsOrRelas &rels) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const size_t n = rels.size();
  if (auto *table = f.decodedRelas.load(std::memory_order_acquire))
    if (const Elf_Rela *relas =
            table[sec.relSecIdx].load(std::memory_order_acquire))
      return {relas, n};
  static thread_local std::unique_ptr<Elf_Rela[]> buf;
  static thread_local size_t cap;
  if (cap < n)
    buf.reset(new Elf_Rela[cap = n]);
  decodeRelas(sec, rels, buf.get(), false);
  return {buf.get(), n};
}

void elf::reportTlsLeInShared(const ObjFile &f, const InputSection &sec,
                              uint32_t type, uint32_t symIdx, uint64_t offset) {
  auto diag = Err(f.ctx);
  diag << "relocation " << getRelocTypeName(f.ctx, type) << " against "
       << toStr(f.ctx, SymbolRef{&f, symIdx}) << " cannot be used with -shared";
  printLocation(diag, sec, f, symIdx, offset);
}

bool elf::isIfuncSym(const ObjFile &f, uint32_t symIdx) {
  if (symIdx >= f.getFirstGlobal())
    return f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->isGnuIFunc();
  return f.getELFSyms()[symIdx].getType() == STT_GNU_IFUNC &&
         SymbolRef{&f, symIdx}.isLocalDefined();
}

void elf::reportAlignmentError(const RelocLoc &loc, uint64_t v, int n) {
  Ctx &ctx = loc.sec.file->ctx;
  Err(ctx) << getErrorLoc(loc.sec, loc.offset)
           << "improper alignment for relocation "
           << getRelocTypeName(ctx, loc.type) << ": 0x" << utohexstr(v)
           << " is not aligned to " << n << " bytes";
}

//===--- undefined symbols ---===//

bool elf::maybeReportUndefined(ArenaVec<UndefinedDiag> &queue, const ObjFile &f,
                               uint32_t symIdx, const InputSection &sec,
                               uint64_t offset) {
  Ctx &ctx = f.ctx;
  SymbolRef ref{&f, symIdx};
  bool canBeExternal = false;
  uint32_t discardedSecIdx;
  if (ref.isLocal()) {
    discardedSecIdx = f.getSectionIndex(ref.elfSym(), symIdx);
  } else {
    const Symbol &sym = ref.global();
    // If versioned, issue an error (even if the symbol is weak) because we
    // don't know the defining filename which is required to construct a
    // Verneed entry.
    if (sym.hasVersionSuffix) {
      queue.push_back({&f, &sec, offset, symIdx, false});
      return true;
    }
    if (sym.isWeak())
      return false;
    canBeExternal = sym.visibility() == STV_DEFAULT;
    discardedSecIdx = sym.discardedSecIdx;
  }
  if (ctx.arg.unresolvedSymbols == UnresolvedPolicy::Ignore && canBeExternal)
    return false;

  // clang (as of 2019-06-12) / gcc (as of 8.2.1) PPC64 may emit a .rela.toc
  // which references a switch table in a discarded .rodata/.text section. The
  // .toc and the .rela.toc are incorrectly not placed in the comdat. The ELF
  // spec says references from outside the group to a STB_LOCAL symbol are not
  // allowed. Work around the bug.
  if (discardedSecIdx != 0 && (sec.name() == ".got2" || sec.name() == ".toc"))
    return false;

  bool isWarning =
      (ctx.arg.unresolvedSymbols == UnresolvedPolicy::Warn && canBeExternal) ||
      ctx.arg.noinhibitExec;
  queue.push_back({&f, &sec, offset, symIdx, isWarning});
  return !isWarning;
}

// The discarded section an Undefined was defined in, 0 if none.
static uint32_t getDiscardedSecIdx(const UndefinedDiag &undef) {
  SymbolRef ref{undef.file, undef.symIdx};
  if (!ref.isLocal())
    return ref.global().discardedSecIdx;
  uint32_t idx = undef.file->getSectionIndex(ref.elfSym(), undef.symIdx);
  return undef.file->getSections()[idx] == undef.file->ctx.discardedSec ? idx
                                                                        : 0;
}

static void maybeReportDiscarded(Ctx &ctx, std::string &msg,
                                 const UndefinedDiag &undef) {
  SymbolRef ref{undef.file, undef.symIdx};
  // The file the symbol was defined in: a global may come from another file.
  const InputFile *symFile = ref.isLocal() ? undef.file : ref.global().file;
  uint32_t discardedSecIdx = getDiscardedSecIdx(undef);
  if (!symFile || symFile->kind() != InputFile::ObjKind || !discardedSecIdx)
    return;
  auto *file = const_cast<ObjFile *>(static_cast<const ObjFile *>(symFile));
  ArrayRef<Elf_Shdr> objSections = file->getELFShdrs();

  uint8_t type =
      ref.isLocal() ? uint8_t(ref.elfSym().getType()) : ref.global().type;
  if (type == STT_SECTION) {
    msg += "relocation refers to a discarded section: ";
    msg += file->getSectionName(objSections[discardedSecIdx]);
  } else {
    msg += "relocation refers to a symbol in a discarded section: " +
           toStr(ctx, ref);
  }
  msg += "\n>>> defined in " + toStr(ctx, file);

  const Elf_Shdr &elfSec = objSections[discardedSecIdx - 1];
  if (elfSec.sh_type != SHT_GROUP)
    return;

  // If the discarded section is a COMDAT.
  StringRef signature = file->getShtGroupSignature(elfSec);
  const Symbol *sigSym = nullptr;
  for (const GroupDigest &g : file->getGroups())
    if (g.secIdx == discardedSecIdx - 1)
      sigSym = g.signature;
  const InputFile *prevailing = nullptr;
  for (ObjFile *f : ctx.objectFiles) {
    for (const GroupDigest &g : f->getGroups())
      if (g.comdat && g.kept && g.signature == sigSym)
        prevailing = f;
    if (prevailing)
      break;
  }
  if (!prevailing && sigSym)
    prevailing = findComdatOwner(ctx, signature);
  if (sigSym && prevailing) {
    msg += "\n>>> section group signature: " + signature.str() +
           "\n>>> prevailing definition is in " + toStr(ctx, prevailing);
    if (!ref.isLocal() && ref.global().nonPrevailing) {
      msg += "\n>>> or the symbol in the prevailing group had STB_WEAK "
             "binding and the symbol in a non-prevailing group had STB_GLOBAL "
             "binding. Mixing groups with STB_WEAK and STB_GLOBAL binding "
             "signature is not supported";
    }
  }
}

// Check whether the definition name def is a mangled function name that matches
// the reference name ref.
static bool canSuggestExternCForCXX(StringRef ref, StringRef def) {
  llvm::ItaniumPartialDemangler d;
  std::string name = def.str();
  if (d.partialDemangle(name.c_str()))
    return false;
  char *buf = d.getFunctionName(nullptr, nullptr);
  if (!buf)
    return false;
  bool ret = ref == buf;
  free(buf);
  return ret;
}

namespace {
// A symbol the spell corrector suggests: a global, or a local of the file.
struct Spelling {
  std::string name;
  const InputFile *file = nullptr;
  explicit operator bool() const { return file != nullptr; }
};
} // namespace

// Suggest an alternative spelling of an "undefined symbol" diagnostic. Returns
// the suggested symbol, which is either in the symbol table, or in the same
// file of sym.
static Spelling getAlternativeSpelling(Ctx &ctx, const UndefinedDiag &undef,
                                       StringRef name, std::string &pre_hint,
                                       std::string &post_hint) {
  SymbolRef ref{undef.file, undef.symIdx};
  const InputFile *symFile = ref.isLocal() ? undef.file : ref.global().file;
  // The defined, named local symbols of the file, first definition first.
  SmallVector<std::pair<StringRef, uint32_t>, 0> locals;
  const ObjFile *file = nullptr;
  if (symFile && symFile->kind() == InputFile::ObjKind) {
    file = static_cast<const ObjFile *>(symFile);
    uint32_t discardedSecIdx = getDiscardedSecIdx(undef);
    if (discardedSecIdx != 0 &&
        file->getSections()[discardedSecIdx] == ctx.discardedSec &&
        !file->isDropped(discardedSecIdx))
      return {};

    DenseSet<StringRef> seen;
    for (uint32_t i = 1, e = file->getFirstGlobal(); i < e; ++i) {
      SymbolRef l{file, i};
      if (l.isLocalDefined() && !l.localName().empty() &&
          seen.insert(l.localName()).second)
        locals.push_back({l.localName(), i});
    }
  }
  auto local = [&](uint32_t i) {
    return Spelling{toStr(ctx, SymbolRef{file, i}), file};
  };
  auto global = [&](const Symbol *s) {
    return Spelling{toStr(ctx, *s), s->file};
  };

  auto suggest = [&](StringRef newName) -> Spelling {
    // If defined locally.
    for (auto &[n, i] : locals)
      if (n == newName)
        return local(i);

    // If in the symbol table and not undefined.
    if (const Symbol *s = ctx.symtab->find(newName))
      if (!s->isUndefined())
        return global(s);

    return {};
  };

  // This loop enumerates all strings of Levenshtein distance 1 as typo
  // correction candidates and suggests the one that exists as a non-undefined
  // symbol.
  for (size_t i = 0, e = name.size(); i != e + 1; ++i) {
    // Insert a character before name[i].
    std::string newName = name.substr(0, i).str() + "0" + name.substr(i).str();
    for (char c = '0'; c <= 'z'; ++c) {
      newName[i] = c;
      if (Spelling s = suggest(newName))
        return s;
    }
    if (i == e)
      break;

    // Substitute name[i].
    newName = std::string(name);
    for (char c = '0'; c <= 'z'; ++c) {
      newName[i] = c;
      if (Spelling s = suggest(newName))
        return s;
    }

    // Transpose name[i] and name[i+1]. This is of edit distance 2 but it is
    // common.
    if (i + 1 < e) {
      newName[i] = name[i + 1];
      newName[i + 1] = name[i];
      if (Spelling s = suggest(newName))
        return s;
    }

    // Delete name[i].
    newName = name.substr(0, i).str() + name.substr(i + 1).str();
    if (Spelling s = suggest(newName))
      return s;
  }

  // Case mismatch, e.g. Foo vs FOO.
  for (auto &[n, i] : locals)
    if (name.equals_insensitive(n))
      return local(i);
  for (Symbol *sym : ctx.symtab->getSymbols())
    if (!sym->isUndefined() && name.equals_insensitive(sym->getName()))
      return global(sym);

  // The reference may be a mangled name while the definition is not. Suggest a
  // missing extern "C".
  if (name.starts_with("_Z")) {
    std::string buf = name.str();
    llvm::ItaniumPartialDemangler d;
    if (!d.partialDemangle(buf.c_str()))
      if (char *buf = d.getFunctionName(nullptr, nullptr)) {
        Spelling s = suggest(buf);
        free(buf);
        if (s) {
          pre_hint = ": extern \"C\" ";
          return s;
        }
      }
  } else {
    Spelling s;
    for (auto &[n, i] : locals)
      if (canSuggestExternCForCXX(name, n)) {
        s = local(i);
        break;
      }
    if (!s)
      for (Symbol *sym : ctx.symtab->getSymbols())
        if (canSuggestExternCForCXX(name, sym->getName())) {
          s = global(sym);
          break;
        }
    if (s) {
      pre_hint = " to declare ";
      post_hint = " as extern \"C\"?";
      return s;
    }
  }

  return {};
}

namespace {
struct UndefinedLoc {
  const InputSection *sec;
  uint64_t offset;
};
} // namespace

static void reportUndefinedSymbol(Ctx &ctx, const UndefinedDiag &undef,
                                  ArrayRef<UndefinedLoc> locs,
                                  bool correctSpelling) {
  SymbolRef ref{undef.file, undef.symIdx};
  std::string msg;
  uint8_t symVisibility =
      ref.isLocal() ? ref.elfSym().getVisibility() : ref.global().visibility();
  StringRef name = ref.isLocal() ? ref.localName() : ref.global().getName();

  auto visibility = [&]() {
    switch (symVisibility) {
    case STV_INTERNAL:
      return "internal ";
    case STV_HIDDEN:
      return "hidden ";
    case STV_PROTECTED:
      return "protected ";
    default:
      return "";
    }
  };

  maybeReportDiscarded(ctx, msg, undef);
  if (msg.empty())
    msg =
        std::string("undefined ") + visibility() + "symbol: " + toStr(ctx, ref);

  const size_t maxUndefReferences = 3;
  for (UndefinedLoc l : locs.take_front(maxUndefReferences)) {
    const InputSection &sec = *l.sec;
    uint64_t offset = l.offset;

    msg += "\n>>> referenced by ";
    // In the absence of line number information, utilize DW_TAG_variable (if
    // present) for the enclosing symbol (e.g. var in `int *a[] = {&undef};`).
    SymbolRef enclosing = sec.getEnclosingSymbol(offset);
    StringRef srcSym = !enclosing            ? name
                       : enclosing.isLocal() ? enclosing.localName()
                                             : enclosing.global().getName();
    ELFSyncStream s(ctx, DiagLevel::None);
    s << sec.getSrcMsg(srcSym, offset);
    if (!s.os.empty())
      s << "\n>>>               ";
    s << sec.getObjMsg(offset);
    msg += s.os;
  }

  if (maxUndefReferences < locs.size())
    msg += "\n>>> referenced " +
           std::to_string(locs.size() - maxUndefReferences) + " more times";

  if (correctSpelling) {
    std::string pre_hint = ": ", post_hint;
    if (Spelling corrected =
            getAlternativeSpelling(ctx, undef, name, pre_hint, post_hint)) {
      msg += "\n>>> did you mean" + pre_hint + corrected.name + post_hint +
             "\n>>> defined in: " + toStr(ctx, corrected.file);
    }
  }

  if (name.starts_with("_ZTV"))
    msg += "\n>>> the vtable symbol may be undefined because the class is "
           "missing its key function "
           "(see https://lld.llvm.org/missingkeyfunction)";
  if (ctx.arg.gcSections && ctx.arg.zStartStopGC &&
      name.starts_with("__start_")) {
    msg += "\n>>> the encapsulation symbol needs to be retained under "
           "--gc-sections properly; consider -z nostart-stop-gc "
           "(see https://lld.llvm.org/ELF/start-stop-gc)";
  }

  if (undef.isWarning)
    Warn(ctx) << msg;
  else
    ctx.e.error(msg, ErrorTag::SymbolNotFound, {name});
}

void elf::reportUndefinedSymbols(Ctx &ctx) {
  // What the scan queued in lld's task order: the .eh_frame sections, the
  // .ARM.exidx sections, then the files.
  SmallVector<UndefinedDiag, 0> undefs;
  for (ObjFile *f : ctx.objectFiles)
    for (const UndefinedDiag &u : f->ehUndefs)
      undefs.push_back(u);
  for (ObjFile *f : ctx.objectFiles)
    for (const UndefinedDiag &u : f->exidxUndefs)
      undefs.push_back(u);
  for (ObjFile *f : ctx.objectFiles)
    for (const UndefinedDiag &u : f->undefs)
      undefs.push_back(u);
  if (undefs.empty())
    return;

  // Find the first "undefined symbol" diagnostic for each symbol, and
  // collect all "referenced from" lines at the first diagnostic.
  SmallVector<SmallVector<UndefinedLoc, 0>, 0> locs(undefs.size());
  DenseMap<std::pair<const void *, uint32_t>, size_t> firstRef;
  for (size_t i = 0; i != undefs.size(); ++i) {
    const UndefinedDiag &u = undefs[i];
    SymbolRef ref{u.file, u.symIdx};
    std::pair<const void *, uint32_t> key =
        ref.isLocal() ? std::pair<const void *, uint32_t>{u.file, u.symIdx}
                      : std::pair<const void *, uint32_t>{&ref.global(), 0};
    auto [it, inserted] = firstRef.try_emplace(key, i);
    locs[it->second].push_back({u.sec, u.offset});
  }

  // Enable spell corrector for the first 2 diagnostics.
  for (size_t i = 0; i != undefs.size(); ++i)
    if (!locs[i].empty())
      reportUndefinedSymbol(ctx, undefs[i], locs[i], i < 2);
}

//===--- scan ---===//

void elf::scanRelocations(Ctx &ctx) {
  // Scan all relocations. Each relocation goes through a series of tests to
  // determine if it needs special treatment, such as creating GOT, PLT,
  // copy relocations, etc. Note that relocations for non-alloc sections are
  // directly processed by relocateNonAlloc.
  ArrayRef<EhInputSection *> eh = ctx.in.ehFrame->sections;
  // The .ARM.exidx sections of ctx.in.armExidx by file, which the file's task
  // scans first: they are Combined, not Regular.
  DenseMap<const InputFile *, ArrayRef<InputSection *>> exidx;
  if (ctx.in.armExidx && ctx.in.armExidx->isLive()) {
    ArrayRef<InputSection *> all = ctx.in.armExidx->exidxSections;
    for (size_t i = 0, j; i != all.size(); i = j) {
      for (j = i + 1; j != all.size() && all[j]->file == all[i]->file;)
        ++j;
      exidx[all[i]->file] = all.slice(i, j - i);
    }
  }
  TargetInfo &target = *ctx.target;
  const bool icf = ctx.arg.icf != ICFLevel::None;
  // Tasks: each input .eh_frame, then each object file.
  parallelForDiags(ctx, 0, eh.size() + ctx.objectFiles.size(), [&](size_t i) {
    if (i < eh.size()) {
      if (eh[i]->numRels && eh[i]->isLive())
        target.scanEhSection(*eh[i]);
      return;
    }
    ObjFile *f = ctx.objectFiles[i - eh.size()];
    if (LLVM_UNLIKELY(!exidx.empty()))
      if (auto it = exidx.find(f); it != exidx.end())
        for (InputSection *s : it->second)
          if (s->relSecIdx && s->isLive())
            target.scanSection(*s);
    auto scan = [&](InputSection *s) {
      if (s && s->kind == InputSection::Regular && s->relSecIdx &&
          (s->flags & SHF_ALLOC) && s->isLive())
        target.scanSection(*s);
    };
    ArrayRef<InputSection *> sections = f->getSections();
    if (LLVM_LIKELY(!icf)) {
      for (InputSection *s : sections)
        scan(s);
      return;
    }
    // The entry of a section that ICF folded is the kept section.
    for (size_t j = 0, e = sections.size(); j != e; ++j)
      if (sections[j] && !f->isFolded(j, sections[j]))
        scan(sections[j]);
  });
}

//===--- slot allocation ---===//

static bool isAbsolute(const SymRef &ref) {
  return ref.sym ? isAbsoluteSym(*ref.sym)
                 : isAbsoluteSym(*ref.file, ref.symIdx);
}

// Adds a relative relocation for a word of .got; returns what the word holds.
static GotEntry::Kind addRelativeGotReloc(Ctx &ctx, uint64_t off, SymRef ref) {
  // If relrDyn section is enabled, add the relocation to it. relrDyn sections
  // don't store the addend values, so we must write it to the relocated
  // address. MTE globals may need to store the original addend as well so
  // cannot use relrDyn.
  if (ctx.in.relrDyn &&
      !(ref.sym ? ref.sym->isTagged() : isTaggedSym(*ref.file, ref.symIdx))) {
    ctx.in.relrDyn->addGotReloc(off);
    return GotEntry::VA;
  }
  ctx.in.relaDyn->addReloc(
      {ctx.target->relativeRel, DynamicReloc::SymVA, ctx.in.got, off, ref});
  return ctx.arg.writeAddends ? GotEntry::VA : GotEntry::Zero;
}

static void addGotEntry(Ctx &ctx, SymbolAux &aux, SymRef ref,
                        bool preemptible) {
  GotSection &got = *ctx.in.got;
  uint64_t off = got.entries.size() * ctx.target->gotEntrySize;

  // If preemptible, emit a GLOB_DAT relocation.
  if (preemptible) {
    aux.gotIdx = got.addEntry(ref, GotEntry::Zero);
    ctx.in.relaDyn->addReloc(
        {ctx.target->gotRel, DynamicReloc::AgainstSymbol, &got, off, ref});
    return;
  }

  // Otherwise, the value is either a link-time constant or the load base
  // plus a constant.
  if (!ctx.arg.isPic || isAbsolute(ref))
    aux.gotIdx = got.addEntry(ref, GotEntry::VA);
  else
    aux.gotIdx = got.addEntry(ref, addRelativeGotReloc(ctx, off, ref));
}

// A signed GOT entry of the AArch64 PAuth ABI: the word holds the signing
// schema, and a dynamic relocation supplies the address.
static void addGotAuthEntry(Ctx &ctx, SymbolAux &aux, SymRef ref,
                            bool preemptible) {
  GotSection &got = *ctx.in.got;
  uint64_t off = got.entries.size() * ctx.target->gotEntrySize;
  const bool undefined =
      ref.sym ? ref.sym->isUndefined()
              : !SymbolRef{ref.file, ref.symIdx}.isLocalDefined();
  const uint8_t type = ref.sym
                           ? ref.sym->type
                           : SymbolRef{ref.file, ref.symIdx}.elfSym().getType();
  const GotEntry::Kind schema =
      type == STT_FUNC ? GotEntry::AuthFunc : GotEntry::AuthData;

  // If preemptible, emit a GLOB_DAT relocation.
  if (preemptible) {
    aux.gotIdx = got.addEntry(ref, schema);
    ctx.in.relaDyn->addReloc(
        {R_AARCH64_AUTH_GLOB_DAT, DynamicReloc::AgainstSymbol, &got, off, ref});
    return;
  }

  // Signed GOT requires dynamic relocation unless the symbol is
  // non-preemptible and undefined.
  if (undefined) {
    aux.gotIdx = got.addEntry(ref, GotEntry::Zero);
    return;
  }
  aux.gotIdx = got.addEntry(ref, schema);
  ctx.in.relaDyn->addReloc(
      {R_AARCH64_AUTH_RELATIVE, DynamicReloc::SymVA, &got, off, ref});
}

// lld's Symbol::getName for a global or a local symbol.
static StringRef getName(SymRef ref) {
  return ref.sym ? ref.sym->getName()
                 : SymbolRef{ref.file, ref.symIdx}.localName();
}

// The GOT entry of a symbol; false if it asked for both kinds (an error).
static bool addGotEntries(Ctx &ctx, SymbolAux &aux, SymRef ref, uint16_t flags,
                          bool preemptible) {
  if (LLVM_UNLIKELY(flags & NEEDS_GOT_AUTH)) {
    if (flags & NEEDS_GOT) {
      Err(ctx) << "both AUTH and non-AUTH GOT entries for '" << getName(ref)
               << "' requested, but only one type of GOT entry per symbol is "
                  "supported";
      return false;
    }
    addGotAuthEntry(ctx, aux, ref, preemptible);
  } else if (flags & NEEDS_GOT) {
    addGotEntry(ctx, aux, ref, preemptible);
  }
  return true;
}

static void addTpOffsetGotEntry(Ctx &ctx, SymbolAux &aux, SymRef ref,
                                bool preemptible) {
  GotSection &got = *ctx.in.got;
  uint64_t off = got.entries.size() * ctx.target->gotEntrySize;
  if (!preemptible && !ctx.arg.shared) {
    aux.gotIdx = got.addEntry(ref, GotEntry::TpOff);
    return;
  }
  bool written = ctx.in.relaDyn->addAddendOnlyRelocIfNonPreemptible(
      ctx.target->tlsGotRel, got, off, ref, preemptible);
  aux.gotIdx = got.addEntry(ref, written ? GotEntry::VA : GotEntry::Zero);
}

// The TLS slots of a symbol: TLSDESC, general dynamic (two words each) and
// initial exec.
static void addTlsEntries(Ctx &ctx, SymbolAux &aux, SymRef ref, uint16_t flags,
                          bool preemptible) {
  GotSection &got = *ctx.in.got;
  RelocationSection &relaDyn = *ctx.in.relaDyn;
  const unsigned wordsize = ctx.arg.wordsize;

  if (LLVM_UNLIKELY(flags & NEEDS_TLSDESC_AUTH)) {
    if (flags & NEEDS_TLSDESC) {
      Err(ctx)
          << "both AUTH and non-AUTH TLSDESC entries for '" << getName(ref)
          << "' requested, but only one type of TLSDESC entry per symbol is "
             "supported";
      return;
    }
    aux.tlsDescIdx = got.entries.size();
    relaDyn.addAddendOnlyRelocIfNonPreemptible(
        R_AARCH64_AUTH_TLSDESC, got, aux.tlsDescIdx * ctx.target->gotEntrySize,
        ref, preemptible);
    // Both words hold a signing schema: the resolver is a function.
    got.addEntry(ref, GotEntry::AuthFunc);
    got.addEntry(ref, GotEntry::AuthData);
  } else if (flags & NEEDS_TLSDESC) {
    aux.tlsDescIdx = got.entries.size();
    uint64_t off = aux.tlsDescIdx * ctx.target->gotEntrySize;
    bool written = relaDyn.addAddendOnlyRelocIfNonPreemptible(
        ctx.target->tlsDescRel, got, off, ref, preemptible);
    // The addend is stored in the second word.
    got.addEntry(ref, GotEntry::Zero);
    got.addEntry(ref, written ? GotEntry::VA : GotEntry::Zero);
  }
  if (flags & NEEDS_TLSGD) {
    aux.tlsGdIdx = got.entries.size();
    uint64_t off = aux.tlsGdIdx * ctx.target->gotEntrySize;
    uint64_t offsetOff = off + wordsize;
    if (preemptible) {
      relaDyn.addReloc({ctx.target->tlsModuleIndexRel,
                        DynamicReloc::AgainstSymbol, &got, off, ref});
      // If the symbol is preemptible we need the dynamic linker to write
      // the offset too.
      relaDyn.addReloc({ctx.target->tlsOffsetRel, DynamicReloc::AgainstSymbol,
                        &got, offsetOff, ref});
      got.addEntry(ref, GotEntry::Zero);
      got.addEntry(ref, GotEntry::Zero);
    } else {
      if (ctx.arg.shared) {
        relaDyn.addReloc({ctx.target->tlsModuleIndexRel,
                          DynamicReloc::AddendOnly, &got, off});
        got.addEntry(ref, GotEntry::Zero);
      } else {
        // Write one to the GOT slot.
        got.addEntry(ref, GotEntry::One);
      }
      got.addEntry(ref, GotEntry::GdOffset);
    }
  }
  // PPC64: an R_*_DTPREL64 value, which no dynamic relocation computes.
  if (flags & NEEDS_GOT_DTPREL)
    aux.gotIdx = got.addEntry(ref, GotEntry::GdOffset);
  if (flags & NEEDS_TLSIE)
    addTpOffsetGotEntry(ctx, aux, ref, preemptible);
}

// IRELATIVE relocations go to .rela.plt under Android packing: before
// Android V, RELR relocations were applied after the packed ones, so a
// resolver would read unrelocated globals.
static RelocationSection &getIRelativeSection(Ctx &ctx) {
  return ctx.arg.androidPackDynRelocs ? *ctx.in.relaPlt : *ctx.in.relaDyn;
}

static void addIpltEntry(Ctx &ctx, Symbol &irelativeSym) {
  irelativeSym.isInIplt = true;
  irelativeSym.allocateAux(ctx);
  ctx.in.iplt->addEntry(irelativeSym);
  ctx.in.igotPlt->addEntry(irelativeSym);
  getIRelativeSection(ctx).addReloc(
      {ctx.target->iRelativeRel,
       DynamicReloc::SymVA,
       ctx.in.igotPlt,
       irelativeSym.getPltIdx(ctx) * ctx.target->gotEntrySize,
       {&irelativeSym}});
}

// Handle a reference to a non-preemptible ifunc: the symbol gets an entry in
// .iplt, whose .igot.plt slot an IRELATIVE relocation fills at run time.
static void handleNonPreemptibleIfunc(Ctx &ctx, Symbol &sym, uint16_t flags) {
  if (!(flags & (NEEDS_GOT | NEEDS_GOT_AUTH | NEEDS_PLT | HAS_DIRECT_RELOC)))
    return;
  // We only support one kind of GOT entry, and IPLT entries currently always
  // use non-AUTH GOT entries.
  if (flags & NEEDS_GOT_AUTH) {
    Err(ctx)
        << "AUTH GOT entry for non-preemptible ifunc '" << sym.getName()
        << "' requested, but R_AARCH64_AUTH_IRELATIVE is not supported yet";
    return;
  }

  if (flags & HAS_DIRECT_RELOC) {
    // A direct relocation needs a link-time address: the symbol becomes its
    // .iplt entry (a canonical PLT), and a local copy keeps the resolver.
    Symbol *irelativeSym =
        makeDefined(sym.section->file, sym.getName(), STB_LOCAL, STV_DEFAULT,
                    sym.type, sym.value, sym.size, sym.section);
    if (ctx.in.symTab)
      ctx.in.symTab->addSyntheticLocal(irelativeSym);
    addIpltEntry(ctx, *irelativeSym);
    sym.isInIplt = true;
    sym.allocateAux(ctx);
    ctx.symAux.back().pltIdx = irelativeSym->getPltIdx(ctx);
    sym.section = ctx.in.iplt;
    sym.value = sym.getPltIdx(ctx) * ctx.target->ipltEntrySize;
    sym.size = 0;
    // It's important to set the symbol type here so that dynamic loaders
    // don't try to call the PLT as if it were an ifunc resolver.
    sym.type = STT_FUNC;

    if (flags & NEEDS_GOT)
      addGotEntry(ctx, ctx.symAux.back(), {&sym}, sym.isPreemptible);
  } else {
    // An ifunc that is only called or loaded through the GOT uses its
    // .igot.plt slot: no .got entry.
    addIpltEntry(ctx, sym);
    if (flags & NEEDS_GOT)
      sym.gotInIgot = true;
  }
}

// Returns true if a given shared symbol is in a read-only segment in a DSO.
static bool isReadOnly(const Symbol &ss) {
  // Determine if the symbol is read-only by scanning the DSO's program headers.
  const auto &file = *static_cast<const SharedFile *>(ss.file);
  const Elf_Ehdr &eh = file.getHeader();
  for (const Elf_Phdr &phdr : ArrayRef<Elf_Phdr>(file.getPhdrs(), eh.e_phnum))
    if ((phdr.p_type == PT_LOAD || phdr.p_type == PT_GNU_RELRO) &&
        !(phdr.p_flags & PF_W) && ss.value >= phdr.p_vaddr &&
        ss.value < phdr.p_vaddr + phdr.p_memsz)
      return true;
  return false;
}

// Returns symbols at the same offset as a given symbol, including SS itself.
//
// If two or more symbols are at the same offset, and at least one of
// them are copied by a copy relocation, all of them need to be copied.
// Otherwise, they would refer to different places at runtime.
static SmallVector<Symbol *, 4> getSymbolsAt(Ctx &ctx, Symbol &ss) {
  const auto &file = *static_cast<const SharedFile *>(ss.file);

  SmallVector<Symbol *, 4> ret;
  auto insert = [&](Symbol *sym) {
    if (!is_contained(ret, sym))
      ret.push_back(sym);
  };
  for (const Elf_Sym &s : file.getGlobalELFSyms()) {
    if (s.st_shndx == SHN_UNDEF || s.st_shndx == SHN_ABS ||
        s.getType() == STT_TLS || s.st_value != ss.value)
      continue;
    StringRef name = file.getStringTable().data() + s.st_name;
    Symbol *sym = ctx.symtab->find(name);
    if (sym && sym->isShared())
      insert(sym);
  }

  // The loop does not check SHT_GNU_verneed, so ret does not contain
  // non-default version symbols. If ss has a non-default version, ret won't
  // contain ss. Just add ss unconditionally. If a non-default version alias is
  // separately copy relocated, it and ss will have different addresses.
  // Fortunately this case is impractical and fails with GNU ld as well.
  insert(&ss);
  return ret;
}

// When a symbol is copy relocated or we create a canonical plt entry, it is
// effectively a defined symbol. In the case of copy relocation the symbol is
// in .bss and in the case of a canonical plt entry it is in .plt. This function
// replaces the existing symbol with a Defined pointing to the appropriate
// location.
static void replaceWithDefined(Ctx &ctx, Symbol &sym, InputSection &sec,
                               uint64_t value, uint64_t size) {
  uint16_t versionId = sym.versionId;
  Defined(sym.file, sym.binding, sym.stOther, sym.type, value, size, &sec)
      .overwrite(sym);

  sym.versionId = versionId;
  sym.isUsedInRegularObj = true;
  // A copy relocated alias may need a GOT entry; NO_GOT_RELAX is what the
  // scan decided for its GOT loads.
  sym.flags.fetch_and(NEEDS_GOT | NEEDS_GOT_AUTH | NO_GOT_RELAX | TAGGED,
                      std::memory_order_relaxed);
}

namespace {
// The sections of the copy relocations, appended to .bss and .bss.rel.ro
// when the symbols are done.
struct CopySections {
  SmallVector<InputSection *, 0> secs[2];
};
} // namespace

// Reserve space in .bss or .bss.rel.ro for copy relocation: the dynamic
// linker copies the data of the DSO's symbol there at load time, so that
// non-PIC code can refer to it directly. The symbol's size, protection,
// alignment and aliases become part of the ABI.
static void addCopyRelSymbol(Ctx &ctx, Symbol &ss, CopySections &copies) {
  // Copy relocation against zero-sized symbol doesn't make sense.
  uint64_t symSize = ss.size;
  if (symSize == 0 || ss.alignment == 0)
    Err(ctx) << "cannot create a copy relocation for symbol " << &ss;

  // See if this symbol is in a read-only segment. If so, preserve the symbol's
  // memory protection by reserving space in the .bss.rel.ro section.
  bool isRO = isReadOnly(ss);
  BssSection *sec = make<BssSection>(ctx, isRO ? ".bss.rel.ro" : ".bss",
                                     symSize, ss.alignment);
  OutputSection *osec = (isRO ? ctx.in.bssRelRo : ctx.in.bss)->parent;
  copies.secs[isRO].push_back(sec);
  osec->commitSection(sec);

  // Look through the DSO's dynamic symbol table for aliases and create a
  // dynamic symbol for each one. This causes the copy relocation to correctly
  // interpose any aliases.
  for (Symbol *sym : getSymbolsAt(ctx, ss))
    replaceWithDefined(ctx, *sym, *sec, 0, sym->size);

  ctx.in.relaDyn->addReloc(
      {ctx.target->copyRel, DynamicReloc::AgainstSymbol, sec, 0, {&ss}});
}

// Appends the sections to the last command of the output section: a new
// array, as nothing may grow a span in place.
static void appendSections(OutputSection &osec, ArrayRef<InputSection *> secs) {
  if (secs.empty())
    return;
  if (osec.commands.empty() || !osec.commands.back().isInput())
    osec.commands.emplace_back();
  LayoutCommand &cmd = osec.commands.back();
  size_t n = cmd.sections.size();
  InputSection **p = allocN<InputSection *>(n + secs.size());
  std::copy(cmd.sections.begin(), cmd.sections.end(), p);
  std::copy(secs.begin(), secs.end(), p + n);
  cmd.sections = {p, n + secs.size()};
}

static void handleGlobal(Ctx &ctx, Symbol &sym, CopySections &copies,
                         bool &needsTlsIe) {
  uint16_t flags = sym.flags.load(std::memory_order_relaxed);
  if (LLVM_UNLIKELY(ctx.arg.zIfuncNoplt) && sym.isGnuIFunc() &&
      (flags & NEEDS_COPY)) {
    // -z ifunc-noplt: the scan kept a relocation against the ifunc.
    sym.isExported = true;
    sym.flags.fetch_and(~NEEDS_COPY, std::memory_order_relaxed);
    flags &= ~NEEDS_COPY;
  }
  if (sym.isGnuIFunc() && sym.isDefined() && !sym.isPreemptible &&
      !ctx.arg.zIfuncNoplt)
    return handleNonPreemptibleIfunc(ctx, sym, flags);
  if (LLVM_UNLIKELY(flags & TAGGED) && sym.isDefined())
    ctx.in.memtagGlobalDescriptors->addSymbol({&sym});
  if (!sym.needsDynReloc())
    return;
  sym.allocateAux(ctx);
  // An index, not a reference: the calls below may grow ctx.symAux.
  const uint32_t auxIdx = sym.auxIdx;
  const bool preemptible = sym.isPreemptible;

  if (!addGotEntries(ctx, ctx.symAux[auxIdx], {&sym}, flags, preemptible))
    return;
  if (flags & NEEDS_PLT) {
    ctx.in.plt->addEntry(sym);
    ctx.in.gotPlt->addEntry(sym);
    DynamicReloc::Kind kind =
        preemptible ? DynamicReloc::AgainstSymbol : DynamicReloc::SymVA;
    if (preemptible && ctx.arg.zMarkPlt)
      kind = DynamicReloc::AgainstSymbolPltVA;
    ctx.in.relaPlt->addReloc(
        {ctx.target->pltRel,
         kind,
         ctx.in.gotPlt,
         (sym.getPltIdx(ctx) + ctx.target->gotPltHeaderEntriesNum) *
             ctx.target->gotEntrySize,
         {&sym}});
  }
  if (flags & NEEDS_COPY) {
    if (sym.isObject()) {
      // NEEDS_COPY is cleared for sym and its aliases so that in
      // later iterations aliases won't cause redundant copies.
      if (sym.isShared())
        addCopyRelSymbol(ctx, sym, copies);
    } else if (!sym.isDefined()) {
      // A canonical PLT entry: the symbol's address is its PLT entry.
      replaceWithDefined(ctx, sym, *ctx.in.plt,
                         ctx.target->pltHeaderSize +
                             ctx.target->pltEntrySize * sym.getPltIdx(ctx),
                         0);
      sym.setFlags(NEEDS_COPY);
      if (ctx.arg.emachine == EM_PPC) {
        // PPC32 canonical PLT entries are at the beginning of .glink
        sym.value = ctx.in.plt->headerSize;
        ctx.in.plt->headerSize += 16;
        ctx.in.plt->size += 16;
      }
    }
  }

  if (!sym.isTls())
    return;
  if (flags & NEEDS_TLSIE)
    needsTlsIe = true;
  addTlsEntries(ctx, ctx.symAux[auxIdx], {&sym}, flags, preemptible);
}

// The same steps for the local symbols of a file; fills f.localAux.
static void handleLocals(Ctx &ctx, ObjFile &f, bool &needsTlsIe) {
  if (!f.localFlags.load(std::memory_order_relaxed))
    return;
  ArrayRef<Elf_Sym> syms = f.getELFSyms();
  constexpr uint16_t needsSlot = NEEDS_GOT | NEEDS_GOT_AUTH | NEEDS_TLSDESC |
                                 NEEDS_TLSDESC_AUTH | NEEDS_TLSGD |
                                 NEEDS_GOT_DTPREL | NEEDS_TLSIE;
  for (uint32_t i = 1, e = f.getFirstGlobal(); i < e; ++i) {
    uint16_t flags = f.getLocalFlags(i);
    if (!flags)
      continue;
    const Elf_Sym &es = syms[i];
    SymbolRef ref{&f, i};
    if (es.getType() == STT_GNU_IFUNC && ref.isLocalDefined() &&
        !ctx.arg.zIfuncNoplt) {
      if (!(flags &
            (NEEDS_GOT | NEEDS_GOT_AUTH | NEEDS_PLT | HAS_DIRECT_RELOC)))
        continue;
      if (flags & NEEDS_GOT_AUTH) {
        Err(ctx) << "AUTH GOT entry for non-preemptible ifunc '"
                 << ref.localName()
                 << "' requested, but R_AARCH64_AUTH_IRELATIVE"
                    " is not supported yet";
        continue;
      }
      // The .iplt entry needs a Symbol: one that keeps the resolver.
      Symbol *irelativeSym = makeDefined(
          &f, ref.localName(), STB_LOCAL, STV_DEFAULT, STT_GNU_IFUNC,
          es.st_value, es.st_size, ref.localSection());
      if ((flags & HAS_DIRECT_RELOC) && ctx.in.symTab)
        ctx.in.symTab->addSyntheticLocal(irelativeSym);
      addIpltEntry(ctx, *irelativeSym);
      if ((flags & HAS_DIRECT_RELOC) && (flags & NEEDS_GOT))
        addGotEntry(ctx, ctx.symAux[irelativeSym->auxIdx], {nullptr, &f, i},
                    false);
      f.localAux.push_back({i, irelativeSym->auxIdx});
      continue;
    }
    if (LLVM_UNLIKELY(flags & TAGGED) && ref.isLocalDefined())
      ctx.in.memtagGlobalDescriptors->addSymbol({nullptr, &f, i});
    if (!(flags & needsSlot))
      continue;
    const uint32_t auxIdx = ctx.symAux.size();
    f.localAux.push_back({i, auxIdx});
    ctx.symAux.emplace_back();
    SymRef sref{nullptr, &f, i};
    if (!addGotEntries(ctx, ctx.symAux[auxIdx], sref, flags, false))
      continue;
    if (es.getType() != STT_TLS)
      continue;
    if (flags & NEEDS_TLSIE)
      needsTlsIe = true;
    addTlsEntries(ctx, ctx.symAux[auxIdx], sref, flags, false);
  }
}

void elf::postScanRelocations(Ctx &ctx) {
  ctx.target->finalizeRelocScan();

  GotSection &got = *ctx.in.got;
  if (ctx.needsTlsLd.load(std::memory_order_relaxed) && got.addTlsIndex()) {
    if (ctx.arg.shared)
      ctx.in.relaDyn->addReloc({ctx.target->tlsModuleIndexRel,
                                DynamicReloc::AddendOnly, &got,
                                got.tlsIndexOff});
    else
      got.entries[got.tlsIndexOff / ctx.target->gotEntrySize].kind =
          GotEntry::One;
  }

  // Collect the symbols with any flag in parallel, so that the serial loop
  // touches only those.
  ArrayRef<Symbol *> syms = ctx.symtab->getSymbols();
  constexpr size_t chunkSize = 8192;
  size_t numChunks = (syms.size() + chunkSize - 1) / chunkSize;
  auto *flagged = allocN<ArenaVec<Symbol *>>(numChunks);
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    ArenaVec<Symbol *> v;
    size_t begin = c * chunkSize;
    for (Symbol *sym :
         syms.slice(begin, std::min(chunkSize, syms.size() - begin)))
      if (sym->flags.load(std::memory_order_relaxed) & ~USED)
        v.push_back(sym);
    flagged[c] = std::move(v);
  });
  CopySections copies;
  bool needsTlsIe = false;
  for (size_t c = 0; c != numChunks; ++c)
    for (Symbol *sym : flagged[c])
      handleGlobal(ctx, *sym, copies, needsTlsIe);
  if (!copies.secs[0].empty())
    appendSections(*ctx.in.bss->parent, copies.secs[0]);
  if (!copies.secs[1].empty())
    appendSections(*ctx.in.bssRelRo->parent, copies.secs[1]);

  // Local symbols may need the aforementioned non-preemptible ifunc and GOT
  // handling. They don't need regular PLT.
  for (ObjFile *f : ctx.objectFiles)
    handleLocals(ctx, *f, needsTlsIe);

  if (needsTlsIe)
    ctx.hasTlsIe.store(true, std::memory_order_relaxed);

  if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
    finalizeDynRelCounts(ctx);

  if (ctx.arg.branchToBranch) {
    Timer t("b2b");
    ctx.target->applyBranchToBranchOpt();
  }
}

bool elf::addLateGotEntry(Ctx &ctx, const ObjFile &f, uint32_t symIdx) {
  if (symIdx >= f.getFirstGlobal()) {
    Symbol &sym = *f.getGlobalSymbols()[symIdx - f.getFirstGlobal()];
    // The symbol may have an entry for its .dynsym index alone.
    if (sym.auxIdx == 0)
      sym.allocateAux(ctx);
    else if (sym.isInGot(ctx))
      return false;
    addGotEntry(ctx, ctx.symAux[sym.auxIdx], {&sym}, sym.isPreemptible);
    return true;
  }
  if (&getAux(f, symIdx) != &ctx.symAux[0])
    return false;
  // Keep localAux sorted by symbol index.
  auto &file = const_cast<ObjFile &>(f);
  file.localAux.push_back({symIdx, uint32_t(ctx.symAux.size())});
  std::sort(file.localAux.begin(), file.localAux.end());
  addGotEntry(ctx, ctx.symAux.emplace_back(), {nullptr, &f, symIdx}, false);
  return true;
}
