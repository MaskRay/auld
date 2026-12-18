//===- Relocations.h - port of lld/ELF/Relocations.h ------------*- C++ -*-===//

// Relocations are never materialized. The scan walks the mapped relocation
// section (RELA, REL or CREL) and sets flags on symbols; the apply walks the
// same bytes again and decides alike from state that does not change between.
#ifndef LLD_ELF_RELOCATIONS_H
#define LLD_ELF_RELOCATIONS_H

#include "InputFiles.h"
#include "OutputSections.h"
#include "Symbols.h"

namespace lld::elf {
struct SymRef;

// Where a relocation is: enough to build lld's diagnostics on failure.
struct RelocLoc {
  const InputSection &sec;
  uint64_t offset;
  uint32_t type;
  uint32_t symIdx;
};

struct BranchFixup;

void scanRelocations(Ctx &);
void reportUndefinedSymbols(Ctx &);
void postScanRelocations(Ctx &);
// Split-stack: adjusts the prologues of the functions of `sec` (written at
// [buf, end)) that call other code, and adds to the section's fixups the calls
// of __morestack that go to __morestack_non_split instead.
void adjustSplitStackFunctionPrologues(Ctx &, InputSection &sec, uint8_t *buf,
                                       uint8_t *end,
                                       SmallVector<BranchFixup, 0> &fixups);
// Gives a relaxed GOT load its GOT entry back; true if it had none.
bool addLateGotEntry(Ctx &, const ObjFile &f, uint32_t symIdx);

// Queues an undefined-symbol diagnostic. Returns true if the relocation
// should be skipped (an error was reported).
bool maybeReportUndefined(ArenaVec<UndefinedDiag> &queue, const ObjFile &f,
                          uint32_t symIdx, const InputSection &sec,
                          uint64_t offset);

// Sets scan flags on the symbol a relocation refers to: on the Symbol of a
// global, in the file's side array for a local.
inline void setSymFlags(const ObjFile &f, uint32_t symIdx, uint16_t bits) {
  if (symIdx >= f.getFirstGlobal())
    f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->setFlags(bits);
  else
    const_cast<ObjFile &>(f).setLocalFlags(symIdx, bits);
}
inline uint16_t getSymFlags(const ObjFile &f, uint32_t symIdx) {
  if (symIdx >= f.getFirstGlobal())
    return f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->flags.load(
        std::memory_order_relaxed);
  return f.getLocalFlags(symIdx);
}
// True if the symbol is tagged under the AArch64 MemtagABI.
inline bool isTaggedSym(const ObjFile &f, uint32_t symIdx) {
  return getSymFlags(f, symIdx) & TAGGED;
}

// S + A of a local symbol that is not in a plain section: mergeable,
// .eh_frame, absolute, discarded, TLS, ifunc.
uint64_t getLocalVA(const ObjFile &f, uint32_t symIdx, int64_t addend);
// The ctx.symAux entry of a symbol; entry 0 if it has none.
const SymbolAux &getAux(const ObjFile &f, uint32_t symIdx);
uint64_t getGotVA(const ObjFile &f, uint32_t symIdx);
uint64_t getPltVA(const ObjFile &f, uint32_t symIdx);
uint64_t getSymSize(const ObjFile &f, uint32_t symIdx);
// lld's getTlsTpOffset: the offset of a TLS symbol from the thread pointer.
int64_t getTlsTpOffset(const ObjFile &f, uint32_t symIdx);
int64_t getTlsTpOffset(Ctx &, const SymRef &ref);
// S + A for a Symbol or a local symbol of a file.
uint64_t getVA(Ctx &, const SymRef &ref, int64_t addend = 0);

// S + A: the hot function of the apply pass.
LLVM_ATTRIBUTE_ALWAYS_INLINE uint64_t getRelocSymVA(const ObjFile &f,
                                                    uint32_t symIdx,
                                                    int64_t addend) {
  constexpr uint32_t special =
      1 << llvm::ELF::STT_TLS | 1 << llvm::ELF::STT_GNU_IFUNC;
  if (symIdx >= f.getFirstGlobal()) {
    // A named STT_SECTION symbol may be one that resolveMergedSymbols left in
    // its mergeable section, where the addend selects the piece.
    constexpr uint32_t slow = special | 1 << llvm::ELF::STT_SECTION;
    const Symbol &s = *f.getGlobalSymbols()[symIdx - f.getFirstGlobal()];
    if (LLVM_LIKELY(s.isDefined() && !(1u << s.type & slow))) {
      const InputSection *sec = s.section;
      if (!sec)
        return s.value + addend;
      if (LLVM_LIKELY(sec->kind != InputSection::EHFrame && sec->parent))
        return sec->parent->addr + sec->outSecOff + s.value + addend;
    }
    return s.getVA(f.ctx, addend);
  }
  const Elf_Sym &es = f.getELFSyms()[symIdx];
  uint32_t shndx = es.st_shndx;
  if (LLVM_LIKELY(shndx - 1 < llvm::ELF::SHN_LORESERVE - 1 &&
                  !(1u << es.getType() & special)))
    if (const InputSection *sec = f.getSections()[shndx];
        sec && sec->kind == InputSection::Regular && sec->parent)
      return sec->parent->addr + sec->outSecOff + es.st_value + addend;
  return getLocalVA(f, symIdx, addend);
}

// Range-check failures: lld's reportRangeError.
void reportRangeError(const RelocLoc &loc, const std::string &v, int64_t min,
                      uint64_t max);
// The same for a redirected branch: it refers to `dest`, not to loc.symIdx.
void reportRangeError(const RelocLoc &loc, const std::string &v, int64_t min,
                      uint64_t max, const SymRef &dest);
// Not null: what the relocation being applied refers to in place of its
// loc.symIdx (a redirected branch of a target whose apply takes a RelocLoc).
extern thread_local const SymRef *redirectedDest;

inline void checkInt(const RelocLoc &loc, int64_t v, int n) {
  if (LLVM_UNLIKELY(v != SignExtend64(v, n)))
    reportRangeError(loc, std::to_string(v), minIntN(n), maxIntN(n));
}
inline void checkUInt(const RelocLoc &loc, uint64_t v, int n) {
  if (LLVM_UNLIKELY((v >> n) != 0))
    reportRangeError(loc, std::to_string(v), 0, maxUIntN(n));
}
inline void checkIntUInt(const RelocLoc &loc, uint64_t v, int n) {
  // For the case where the value is either signed or unsigned.
  if (LLVM_UNLIKELY(v != (uint64_t)SignExtend64(v, n) && (v >> n) != 0))
    reportRangeError(loc, std::to_string((int64_t)v), minIntN(n), maxUIntN(n));
}

void reportAlignmentError(const RelocLoc &loc, uint64_t v, int n);
inline void checkAlignment(const RelocLoc &loc, uint64_t v, int n) {
  if (LLVM_UNLIKELY((v & (n - 1)) != 0))
    reportAlignmentError(loc, v, n);
}

// lld's getErrorPlace(loc).loc for the byte at `offset` of `sec`.
std::string getErrorLoc(const InputSection &sec, uint64_t offset);
// ">>> defined in ...\n>>> referenced by ..." of lld's printLocation.
void printLocation(const ELFSyncStream &s, const InputSection &sec,
                   const ObjFile &f, uint32_t symIdx, uint64_t off);

// lld's error for a REL relocation of a type without an implicit addend.
void reportNoImplicitAddend(Ctx &, uint32_t type);

// Decodes the SHT_REL or SHT_CREL relocations of `sec` into `out`; the addends
// of REL are read from its input bytes, with lld's error if `report`.
void decodeRelas(const InputSection &sec, const RelsOrRelas &rels,
                 Elf_Rela *out, bool report);
// The decoded copy that the section's file keeps (ObjFile::decodedRelas).
ArrayRef<Elf_Rela> getDecodedRelas(const InputSection &sec,
                                   const RelsOrRelas &rels);
// The same in a buffer of the calling thread, valid until its next call,
// unless the file has its copy already.
ArrayRef<Elf_Rela> decodeRelasOnce(const InputSection &sec,
                                   const RelsOrRelas &rels);
// The relocations of `sec` as an array, for a consumer that looks ahead or
// keeps indices: the mapped SHT_RELA, or SHT_REL and SHT_CREL decoded once.
inline ArrayRef<Elf_Rela> getRelas(const InputSection &sec) {
  RelsOrRelas rels = sec.relsOrRelas();
  if (LLVM_UNLIKELY(!rels.isRela()))
    return getDecodedRelas(sec, rels);
  return rels.relas;
}
// The same for a consumer that reads them once, in order: SHT_REL and
// SHT_CREL are decoded by decodeRelasOnce.
inline ArrayRef<Elf_Rela> readRelas(const InputSection &sec) {
  RelsOrRelas rels = sec.relsOrRelas();
  if (LLVM_UNLIKELY(!rels.isRela()))
    return decodeRelasOnce(sec, rels);
  return rels.relas;
}
// For a target whose scan records relocations sorted by offset: if `rels` is
// not, makes a sorted copy the file's decoded copy of the relocations of `sec`.
void sortScannedRelas(const InputSection &sec, ArrayRef<Elf_Rela> rels);
// getRelas for a section that was scanned: the copy of sortScannedRelas if any.
ArrayRef<Elf_Rela> getScannedRelas(const InputSection &sec);
// Calls fn(readRelas(sec), implicitAddends): SHT_RELA inline with a
// std::false_type, SHT_REL and SHT_CREL out of line with a bool.
template <class F>
LLVM_ATTRIBUTE_NOINLINE void
invokeOnDecodedRelas(const InputSection &sec, const RelsOrRelas &rels, F &fn) {
  fn(decodeRelasOnce(sec, rels), rels.areRelocsRel());
}
template <class F>
LLVM_ATTRIBUTE_ALWAYS_INLINE void invokeOnRelas(const InputSection &sec, F fn) {
  RelsOrRelas rels = sec.relsOrRelas();
  if (LLVM_UNLIKELY(!rels.isRela()))
    invokeOnDecodedRelas(sec, rels, fn);
  else
    fn(ArrayRef<Elf_Rela>(rels.relas), std::false_type());
}

// Diagnostics of the targets' scan loops.
void reportUnknownRelocation(const ObjFile &f, const std::string &loc,
                             uint32_t type, uint32_t symIdx);
// The same from the apply, for a type that the target cannot write.
void reportUnknownRelocation(const RelocLoc &l);
void reportTlsLeInShared(const ObjFile &f, const InputSection &sec,
                         uint32_t type, uint32_t symIdx, uint64_t offset);

// What the scan needs to know of the symbol of a relocation.
struct ScanSym {
  bool undef;
  bool ifunc;
  bool preemptible = false;
};

template <bool Dyn>
LLVM_ATTRIBUTE_ALWAYS_INLINE ScanSym getScanSym(const ObjFile &f,
                                                uint32_t symIdx) {
  if (symIdx >= f.getFirstGlobal()) {
    // A global: the interned Symbol.
    const Symbol &s = *f.getGlobalSymbols()[symIdx - f.getFirstGlobal()];
    ScanSym r{Dyn ? s.isUndefined() : !s.isDefined(), s.isGnuIFunc()};
    if (Dyn)
      r.preemptible = s.isPreemptible;
    return r;
  }
  // A local: the Elf_Sym in the file.
  const Elf_Sym &es = f.getELFSyms()[symIdx];
  return {symIdx && !SymbolRef{&f, symIdx}.isLocalDefined(),
          es.getType() == llvm::ELF::STT_GNU_IFUNC};
}

LLVM_ATTRIBUTE_ALWAYS_INLINE bool isPreemptibleSym(const ObjFile &f,
                                                   uint32_t symIdx) {
  return symIdx >= f.getFirstGlobal() &&
         f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->isPreemptible;
}

// True if the symbol is a defined ifunc.
bool isIfuncSym(const ObjFile &f, uint32_t symIdx);

// lld's Symbol::isSection for the symbol of a relocation.
inline bool isSectionSym(const ObjFile &f, uint32_t symIdx) {
  if (symIdx >= f.getFirstGlobal())
    return f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->isSection();
  return f.getELFSyms()[symIdx].getType() == llvm::ELF::STT_SECTION;
}

// lld's isAbsoluteOrTls: the address does not depend on the load base.
inline bool isAbsoluteOrTls(const ObjFile &f, uint32_t symIdx) {
  if (symIdx >= f.getFirstGlobal()) {
    const Symbol &s = *f.getGlobalSymbols()[symIdx - f.getFirstGlobal()];
    return !s.isDefined() || !s.section || s.isTls();
  }
  SymbolRef ref{&f, symIdx};
  return !ref.isLocalDefined() || !ref.localSection() ||
         ref.elfSym().getType() == llvm::ELF::STT_TLS;
}

// True if the symbol's address is its .iplt entry or it is called through
// one: a non-preemptible ifunc.
inline bool isInIplt(const ObjFile &f, uint32_t symIdx) {
  if (symIdx >= f.getFirstGlobal())
    return f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->isInIplt;
  return f.getELFSyms()[symIdx].getType() == llvm::ELF::STT_GNU_IFUNC &&
         &getAux(f, symIdx) != &f.ctx.symAux[0];
}

// lld's R_TPREL: the addend alone for an undefined symbol.
inline uint64_t getTpRel(const ObjFile &f, uint32_t symIdx, int64_t a) {
  return getTlsTpOffset(f, symIdx) + a;
}

// True if a non-SHF_ALLOC section may refer to the symbol: it is a Defined
// (not in a discarded or dead section) that ICF did not fold.
inline bool isLiveDefined(const ObjFile &f, uint32_t symIdx,
                          bool foldedIsLive) {
  if (symIdx >= f.getFirstGlobal()) {
    const Symbol &s = *f.getGlobalSymbols()[symIdx - f.getFirstGlobal()];
    return s.isDefined() && (foldedIsLive || !s.folded);
  }
  const Elf_Sym &es = f.getELFSyms()[symIdx];
  if (es.st_shndx == llvm::ELF::SHN_UNDEF)
    return false;
  uint32_t shndx = f.getSectionIndex(es, symIdx);
  const InputSection *s = f.getSections()[shndx];
  return !s || (s != f.ctx.discardedSec && s->isLive() &&
                (foldedIsLive || !f.isFolded(shndx, s)));
}

// Translates increasing offsets in an input .eh_frame to offsets in the
// output section; -1 for an offset in a dead piece.
class OffsetGetter {
public:
  explicit OffsetGetter(const EhInputSection &sec)
      : i(sec.cies), ciesEnd(sec.cies + sec.numCies), ciesBegin(sec.cies),
        j(sec.fdes), fdesEnd(sec.fdes + sec.numFdes), fdesBegin(sec.fdes) {}

  // Translates `off`, which must increase across calls, to the output offset;
  // -1 if it is in no live piece, with an error if `report` and it is in none.
  uint64_t get(Ctx &ctx, uint64_t off, bool report) {
    while (j != fdesEnd && j->inputOff <= off)
      ++j;
    const EhSectionPiece *it = j;
    if (j == fdesBegin || j[-1].inputOff + j[-1].size <= off) {
      while (i != ciesEnd && i->inputOff <= off)
        ++i;
      if (i == ciesBegin || i[-1].inputOff + i[-1].size <= off) {
        if (report)
          Err(ctx) << ".eh_frame: relocation is not in any piece";
        return -1;
      }
      it = i;
    }

    // Offset -1 means that the piece is dead (i.e. garbage collected).
    if (it[-1].outputOff == -1)
      return -1;
    return it[-1].outputOff + (off - it[-1].inputOff);
  }

private:
  const EhSectionPiece *i, *ciesEnd, *ciesBegin;
  const EhSectionPiece *j, *fdesEnd, *fdesBegin;
};
} // namespace lld::elf

#endif
