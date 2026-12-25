//===- DynRelocs.h - dynamic relocations of input sections ------*- C++ -*-===//

// The dynamic relocations of input sections are never records: the scan
// counts them per section (DynScan), prefix sums turn the counts into start
// indices, and the apply writes them straight into .rela.dyn (DynRelWriter).
// Both sides decide through DynRelocContext::classify, from state that does
// not change in between, but for Symbol::absoluteChanged.
#ifndef LLD_ELF_DYNRELOCS_H
#define LLD_ELF_DYNRELOCS_H

#include "Relocations.h"
#include "SyntheticSections.h"
#include "Target.h"

namespace lld::elf {
// What lld's isStaticLinkTimeConstant and processAux decide for a relocation.
enum class DynAction : uint8_t {
  Const,    // a link-time constant
  AbsError, // PC-relative reference to an absolute symbol: an error, constant
  Relative, // R_*_RELATIVE, or an entry of .relr.dyn
  Symbolic, // a dynamic relocation against the symbol
  Copy,     // copy relocation or canonical PLT entry, else an error
};
// What the relocation computes: S + A, S + A - (a place in the file), Z + A,
// the low bits of S + A (independent of the load base).
enum class RelGroup : uint8_t { Abs, Rel, Size, LowBits };
// lld's getDynRel(type): no dynamic form, symbolicRel, or the type itself.
enum class DynRel : uint8_t { None, Symbolic, Other };
// What the apply writes at the relocated place.
enum class DynPlace : uint8_t { Skip, Value, Addend };

// lld's isAbsolute.
inline bool isAbsoluteSym(const ObjFile &f, uint32_t symIdx) {
  return SymRef(f, symIdx).isAbsolute();
}
inline bool isUndefinedSym(const ObjFile &f, uint32_t symIdx) {
  return SymRef(f, symIdx).isUndefined();
}

void emitDynRelOther(uint8_t *cur, uint32_t format, uint64_t offset,
                     uint64_t info, int64_t addend);

// Writes the Elf_Rel[a] of RelocationSection::relFormat `format` at `cur` and
// advances; `info` has the ELF64 layout.
inline void emitDynRel(uint8_t *&cur, uint32_t format, uint64_t offset,
                       uint64_t info, int64_t addend) {
  auto *r = reinterpret_cast<Elf_Rela *>(cur);
  if (LLVM_LIKELY(format == sizeof(Elf_Rela))) {
    r->r_offset = offset;
    r->r_info = info;
    r->r_addend = addend;
  } else if (format == sizeof(Elf_Rel)) {
    r->r_offset = offset;
    r->r_info = info;
  } else {
    emitDynRelOther(cur, format, offset, info, addend);
  }
  cur += uint8_t(format);
}

// What scan and apply share so that they decide alike.
struct DynRelocContext {
  Ctx &ctx;
  const InputSection &sec;
  const ObjFile &f;
  const bool pic;
  // Use a simple -z notext rule that treats all sections except .eh_frame as
  // writable. GNU ld does not produce dynamic relocations in .eh_frame.
  const bool canWrite;
  // Relative relocations at even offsets go to .relr.dyn.
  const bool relr;

  DynRelocContext(Ctx &ctx, const InputSection &sec)
      : ctx(ctx), sec(sec), f(*static_cast<const ObjFile *>(sec.file)),
        pic(ctx.arg.isPic),
        canWrite((sec.flags & llvm::ELF::SHF_WRITE) ||
                 !(ctx.arg.zText || sec.kind == InputSection::EHFrame)),
        relr(ctx.in.relrDyn && sec.p2align >= 1) {}

  bool useRelr(uint64_t offset) const {
    return relr && offset % 2 == 0 && offset <= UINT32_MAX;
  }

  // AtScan: a symbol is absolute or TLS as the scan saw it.
  template <bool AtScan = true>
  LLVM_ATTRIBUTE_ALWAYS_INLINE DynAction classify(RelGroup g, DynRel rel,
                                                  uint32_t symIdx) const {
    bool preemptible = false;
    if (symIdx >= f.getFirstGlobal()) {
      const Symbol &s = *f.getGlobalSymbols()[symIdx - f.getFirstGlobal()];
      preemptible = s.isPreemptible;
      if (preemptible) {
        // The behavior of an undefined weak reference is implementation
        // defined. Dynamic -no-pie linking avoids dynamic relocations.
        if (s.isUndefined() && !pic)
          return DynAction::Const;
      } else {
        if (!pic)
          return DynAction::Const;
        if (s.isAbsoluteOrTls() != (AtScan && s.absoluteChanged))
          return g == RelGroup::Rel && !s.isUndefined() && !s.scriptDefined
                     ? DynAction::AbsError
                     : DynAction::Const;
        if (g != RelGroup::Abs)
          return DynAction::Const;
      }
    } else {
      if (!pic)
        return DynAction::Const;
      const SymRef ref(f, symIdx);
      if (!ref.getSection() || ref.getType() == llvm::ELF::STT_TLS)
        return g == RelGroup::Rel && ref.isDefined() ? DynAction::AbsError
                                                     : DynAction::Const;
      if (g != RelGroup::Abs)
        return DynAction::Const;
    }
    if (canWrite) {
      if (rel == DynRel::Symbolic && !preemptible)
        return DynAction::Relative;
      if (rel != DynRel::None)
        return DynAction::Symbolic;
    }
    return DynAction::Copy;
  }

  // True if the scan answered DynAction::Copy with a copy relocation or a
  // canonical PLT entry: the symbol was shared then and is defined now.
  bool wasCopied(RelGroup g, uint32_t symIdx) const {
    if (ctx.arg.shared || symIdx < f.getFirstGlobal())
      return false;
    const Symbol &s = *f.getGlobalSymbols()[symIdx - f.getFirstGlobal()];
    return s.isPreemptible && s.isDefined() &&
           (!ctx.arg.pie || g != RelGroup::Abs);
  }

  // What DynRelWriter::relocate leaves to the place. lld's scan records the
  // relocation unless it is Skip.
  DynPlace getPlace(RelGroup g, DynRel rel, uint32_t symIdx, uint64_t offset,
                    int64_t a) const {
    switch (classify(g, rel, symIdx)) {
    case DynAction::Const:
    case DynAction::AbsError:
      break;
    case DynAction::Relative:
      return useRelr(offset) || ctx.arg.writeAddends ? DynPlace::Value
                                                     : DynPlace::Skip;
    case DynAction::Symbolic:
      return ctx.arg.writeAddends && a != 0 ? DynPlace::Addend : DynPlace::Skip;
    case DynAction::Copy:
      return wasCopied(g, symIdx) ? DynPlace::Value : DynPlace::Skip;
    }
    return DynPlace::Value;
  }
};

// The scan side: the counters of one section, on the stack.
struct DynScan : DynRelocContext {
  uint32_t numRelative = 0, numSymbolic = 0, numRelr = 0;
  uint32_t *relrOffsets = nullptr;
  // An upper bound of the section's entries in .relr.dyn.
  const uint32_t relrCapacity;

  DynScan(Ctx &ctx, const InputSection &sec, size_t numRels)
      : DynRelocContext(ctx, sec), relrCapacity(numRels) {}

  // `offset` is the place: in the section, or in the output .eh_frame.
  // relrOk is false for a symbol whose relative relocations need an addend.
  LLVM_ATTRIBUTE_ALWAYS_INLINE void process(RelGroup g, DynRel rel,
                                            uint32_t type, uint32_t symIdx,
                                            uint64_t offset,
                                            bool relrOk = true) {
    switch (classify<false>(g, rel, symIdx)) {
    case DynAction::Const:
      break;
    case DynAction::Relative:
      if (relrOk && useRelr(offset))
        addRelr(offset);
      else
        ++numRelative;
      break;
    case DynAction::Symbolic:
      ++numSymbolic;
      break;
    case DynAction::AbsError:
      reportAbsolute(type, symIdx, offset);
      break;
    case DynAction::Copy:
      copyOrError(g, type, symIdx, offset);
      break;
    }
  }
  // -z ifunc-noplt: a reference to an ifunc keeps its relocation, against
  // the symbol, which is exported for that. An ifunc is never copy
  // relocated, so NEEDS_COPY on one tells postScanRelocations to export it.
  void processIfuncNoplt(uint32_t symIdx) {
    ++numSymbolic;
    if (symIdx >= f.getFirstGlobal())
      f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->setFlags(NEEDS_COPY);
  }
  // A relocation against the symbol that the target classified itself.
  void addSymbolic() { ++numSymbolic; }
  // lld's R_GOT in PIC (i386): a relative relocation to the GOT entry. Aux:
  // through processAux, which may use .relr.dyn and needs a writable place;
  // otherwise (handleTlsIe) always in .rel.dyn.
  void processGotRelative(uint32_t type, uint32_t symIdx, uint64_t offset,
                          bool aux) {
    if (aux && !canWrite)
      return reportNonPic(type, symIdx, offset);
    if (aux && useRelr(offset))
      addRelr(offset);
    else
      ++numRelative;
  }
  void finish() {
    if (numRelative | numSymbolic | numRelr)
      store();
  }

  // A copy relocation or a canonical PLT entry, else lld's error.
  void copyOrError(RelGroup g, uint32_t type, uint32_t symIdx, uint64_t offset);
  // lld's "relocation ... cannot be used against symbol; recompile with
  // -fPIC".
  void reportNonPic(uint32_t type, uint32_t symIdx, uint64_t offset);

private:
  void addRelr(uint64_t offset);
  void reportAbsolute(uint32_t type, uint32_t symIdx, uint64_t offset);
  void store();
};

// The apply side: two cursors into the mapped .rela.dyn. AtScan is needed if
// Ctx::absoluteChanged.
template <bool AtScan> struct DynRelWriter : DynRelocContext {
  uint8_t *relative = nullptr, *symbolic = nullptr;
  const uint32_t format;
  const bool writeAddends;

  DynRelWriter(Ctx &ctx, const InputSection &sec)
      : DynRelocContext(ctx, sec), format(ctx.in.relaDyn->relFormat),
        writeAddends(ctx.arg.writeAddends) {
    if (!sec.hasDynRels())
      return;
    const DynRelCount *c = f.findDynRelCount(sec);
    const RelocationSection &r = *ctx.in.relaDyn;
    relative = r.buf + size_t(c->relativeStart) * r.relEntSize;
    symbolic =
        r.buf + (r.numRelative() + c->symbolicStart +
                 (sec.kind == InputSection::EHFrame ? 0 : f.dynSymbolicBase)) *
                    r.relEntSize;
  }

  // Writes the dynamic relocation of the relocation at `p`, if it has one,
  // and says what goes to the place itself.
  LLVM_ATTRIBUTE_ALWAYS_INLINE DynPlace relocate(RelGroup g, DynRel rel,
                                                 uint32_t type, uint32_t symIdx,
                                                 uint64_t offset, uint64_t p,
                                                 int64_t a,
                                                 bool relrOk = true) {
    switch (classify<AtScan>(g, rel, symIdx)) {
    case DynAction::Const:
    case DynAction::AbsError:
      return DynPlace::Value;
    case DynAction::Relative:
      // .relr.dyn has no addends: the place holds the value.
      if (relrOk && useRelr(offset))
        return DynPlace::Value;
      emit(relative, p, ctx.target->relativeRel, getRelocSymVA(f, symIdx, a));
      return writeAddends ? DynPlace::Value : DynPlace::Skip;
    case DynAction::Symbolic:
      return relocateSymbolic(rel == DynRel::Symbolic ? ctx.target->symbolicRel
                                                      : type,
                              symIdx, p, a);
    case DynAction::Copy:
      return wasCopied(g, symIdx) ? DynPlace::Value : DynPlace::Skip;
    }
    return DynPlace::Value;
  }

  // Sets val to what goes to the place: compute(), or the addend of a dynamic
  // relocation, which is written if `mayBeDyn` and there is one. False if the
  // place keeps what it has.
  template <class Fn>
  LLVM_ATTRIBUTE_ALWAYS_INLINE bool
  resolve(bool mayBeDyn, RelGroup g, DynRel rel, uint32_t type, uint32_t symIdx,
          uint64_t offset, uint64_t p, int64_t a, uint64_t &val, Fn compute) {
    if (mayBeDyn) {
      DynPlace place = relocate(g, rel, type, symIdx, offset, p, a);
      if (place == DynPlace::Skip)
        return false;
      if (place == DynPlace::Addend) {
        val = a;
        return true;
      }
    }
    val = compute();
    return true;
  }

  // A relocation of `type` against the symbol, as DynScan::addSymbolic or
  // processIfuncNoplt counted it.
  DynPlace relocateSymbolic(uint32_t type, uint32_t symIdx, uint64_t p,
                            int64_t a) {
    uint64_t sym = 0;
    if (symIdx >= f.getFirstGlobal())
      sym =
          f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->getDynsymIdx(ctx);
    emit(symbolic, p, sym << 32 | type, a);
    return writeAddends && a != 0 ? DynPlace::Addend : DynPlace::Skip;
  }
  // The relocation DynScan::processGotRelative counted; val is the address
  // of the GOT entry plus the addend.
  DynPlace relocateGotRelative(uint64_t offset, uint64_t p, uint64_t val,
                               bool aux) {
    if (aux && !canWrite)
      return DynPlace::Skip;
    if (aux && useRelr(offset))
      return DynPlace::Value;
    emit(relative, p, ctx.target->relativeRel, val);
    return writeAddends ? DynPlace::Value : DynPlace::Skip;
  }

private:
  void emit(uint8_t *&cur, uint64_t offset, uint64_t info, int64_t addend) {
    emitDynRel(cur, format, offset, info, addend);
  }
};

// The scan side of a link without dynamic relocations.
struct NoDynScan {
  NoDynScan(Ctx &, const InputSection &, size_t) {}
  void process(RelGroup, DynRel, uint32_t, uint32_t, uint64_t, bool = true) {}
  void processIfuncNoplt(uint32_t) {}
  void addSymbolic() {}
  void processGotRelative(uint32_t, uint32_t, uint64_t, bool) {}
  void finish() {}
};

// The apply side of a link without dynamic relocations.
struct NoDynRelWriter {
  NoDynRelWriter(Ctx &, const InputSection &) {}
  DynAction classify(RelGroup, DynRel, uint32_t) const {
    return DynAction::Const;
  }
  DynPlace relocate(RelGroup, DynRel, uint32_t, uint32_t, uint64_t, uint64_t,
                    int64_t, bool = true) {
    return DynPlace::Value;
  }
  template <class Fn>
  LLVM_ATTRIBUTE_ALWAYS_INLINE bool
  resolve(bool, RelGroup, DynRel, uint32_t, uint32_t, uint64_t, uint64_t,
          int64_t, uint64_t &val, Fn compute) {
    val = compute();
    return true;
  }
  DynPlace relocateSymbolic(uint32_t, uint32_t, uint64_t, int64_t) {
    return DynPlace::Value;
  }
  DynPlace relocateGotRelative(uint64_t, uint64_t, uint64_t, bool) {
    return DynPlace::Value;
  }
};

// The apply side by dispatchDynApply's constant.
template <int Dyn>
using DynRelWriterFor =
    std::conditional_t<Dyn != 0, DynRelWriter<Dyn == 2>, NoDynRelWriter>;

// After the scan: totals and the start indices of the symbolic relocations,
// in lld's --threads=1 order of adding them.
void finalizeDynRelCounts(Ctx &);
// After layout: each section's first relative relocation, in address order.
void assignRelativeIndices(Ctx &);
// The sections with dynamic relocations in output order; built on first use.
ArrayRef<DynRelRun> getDynRelRuns(Ctx &);
} // namespace lld::elf

#endif
