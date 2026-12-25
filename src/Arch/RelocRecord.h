//===- RelocRecord.h - targets that classify to lld's records ---*- C++ -*-===//

// The relocations of i386, ARM and PPC32, one implementation for the scan and
// the apply: a target says once, in getRecord, what lld's scan would record.
// The 64-bit targets have loops of their own, which are faster.
#ifndef LLD_ELF_ARCH_RELOCRECORD_H
#define LLD_ELF_ARCH_RELOCRECORD_H

#include "TargetImpl.h"

namespace lld::elf {
// lld's RelExpr. GOT is _GLOBAL_OFFSET_TABLE_, G a symbol's GOT entry.
enum class RelExpr : uint8_t {
  Unknown,
  None,
  // May need a dynamic relocation, even if the symbol is not preemptible.
  Abs,
  Sbrel,
  TpRel,
  TpRelNeg,
  // May need one if the symbol is preemptible.
  GotRel,    // S + A - GOT
  PCA,       // PC with the place aligned down to 4 bytes
  ProcessPC, // PC through lld's process()
  PC,
  // Link-time constants, but for Got in PIC.
  PltPC,
  Ppc32PltRel,
  GotOnlyPC, // GOT + A - P
  Got,
  GotOff, // G + A - .got
  GotPlt, // G + A - GOT
  GotPC,
  TlsGd, // the last three relative to GOT, or to the place
  TlsGdPC,
  TlsLd,
  TlsLdPC,
  TlsDesc,
};

// The bits of RelocRecord::mods.
enum : uint8_t {
  // lld records it without process(): a link-time constant.
  RecConstant = 1,
  // The output needs _GLOBAL_OFFSET_TABLE_.
  RecGotBase = 2,
  // A TLS relocation relaxed to `expr`: relaxTls applies it.
  RecRelax = 4 | RecConstant,
  // The same, and the next relocation, of the call of __tls_get_addr, is gone.
  RecRelaxCall = 8 | RecRelax,
};

struct RelocRecord {
  constexpr RelocRecord(RelExpr expr = RelExpr::Unknown, uint16_t flags = 0,
                        uint8_t mods = 0)
      : expr(expr), mods(mods), flags(flags) {}
  RelExpr expr;
  uint8_t mods;
  // What the symbol needs: NEEDS_GOT, NEEDS_TLSIE, ...
  uint16_t flags;
};

// The interface of a target, which is also its Plain class:
//   getRecord(ctx, type, data, offset, preemptible): data is the section's
//     content, or null.
//   getDynRel(ctx, type).
//   relocate(ctx, l, loc, val): lld's relocate for a type that needs no
//     relaxation; false if it cannot write it. val is sign-extended from 32
//     bits, here and in relaxTls. redirectedDest is set for a relocateFixup.
//   relaxTls(ctx, l, loc, expr, val): applies a RecRelax.
template <class T> struct RecordBase : PlainBase {
  // Type 0 is skipped before its symbol is checked.
  static constexpr bool noneFirst = false;
  // -z ifunc-noplt has an effect.
  static constexpr bool ifuncNoplt = false;
  // The type of the dynamic relocation for DynRel::Other.
  static uint32_t getDynType(uint32_t type) { return type; }
  // S + A - P for an undefined symbol.
  static uint64_t getUndefPCRel(uint32_t type, int64_t a, uint64_t p) {
    return a - p;
  }
  static void write(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val) {
    T::relocate(ctx, l, loc, SignExtend64(val, 32));
  }
  static void relaxTls(Ctx &, const RelocLoc &, uint8_t *, RelExpr, uint64_t) {}
};

inline bool isTpRel(RelExpr expr) {
  return expr == RelExpr::TpRel || expr == RelExpr::TpRelNeg;
}

// True if -z ifunc-noplt turns the relocation, if it is to an ifunc, into a
// dynamic one: lld's process() sees it.
inline bool isIfuncNoplt(const Ctx &ctx, const RelocRecord &rec) {
  return !(rec.mods & RecConstant) && !(rec.flags & ~NEEDS_GOT) &&
         rec.expr >= RelExpr::Abs && rec.expr <= RelExpr::GotPlt &&
         !(isTpRel(rec.expr) && ctx.arg.shared);
}

// Dyn is false if the output has no dynamic symbol table: every relocation
// is then a link-time constant, and nothing is classified or counted.
template <class T, bool Dyn, class Implicit>
void scanRecords(Ctx &ctx, InputSection &sec, ArrayRef<Elf_Rela> rels,
                 Implicit implicit) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const uint8_t *data = sec.content().data();
  auto setGotBase = [&] {
    if (ctx.target->gotBaseSymInGotPlt)
      ctx.in.gotPlt->setGotPltOffRel();
    else
      ctx.in.got->setGotOffRel();
  };
  auto passIfunc = [&](uint32_t type, const Elf_Rela &r) {
    if (!T::ifuncNoplt)
      return false;
    const RelocRecord rec = T::getRecord(ctx, type, data, r.r_offset, false);
    if (!isIfuncNoplt(ctx, rec))
      return false;
    if (rec.mods & RecGotBase)
      setGotBase();
    return true;
  };
  auto scanOne = [&](const ScanItem<Dyn> &it,
                     size_t &i) __attribute__((always_inline)) {
    const RelocRecord rec =
        T::getRecord(ctx, it.type, data, it.r.r_offset, it.preemptible);
    if (rec.flags)
      it.setFlags(rec.flags);
    if (rec.mods & RecGotBase)
      setGotBase();
    i += rec.mods >> 3;
    if (rec.mods & RecConstant)
      return;
    const DynRel dynRel = T::getDynRel(ctx, it.type);
    switch (rec.expr) {
    case RelExpr::Unknown:
      reportUnknownRelocation(f, getErrorLoc(sec, it.r.r_offset), it.type,
                              it.symIdx);
      break;
    case RelExpr::Abs:
    case RelExpr::Sbrel:
      it.direct(RelGroup::Abs, dynRel);
      break;
    case RelExpr::TpRel:
    case RelExpr::TpRelNeg:
      it.tlsLe(dynRel);
      break;
    case RelExpr::GotRel:
    case RelExpr::PCA:
    case RelExpr::ProcessPC:
      it.direct(RelGroup::Rel, dynRel);
      break;
    case RelExpr::PC:
      it.pcRel(dynRel);
      break;
    case RelExpr::PltPC:
    case RelExpr::Ppc32PltRel:
      it.plt(dynRel);
      break;
    case RelExpr::GotOnlyPC:
      if (it.ifunc)
        it.setFlags(HAS_DIRECT_RELOC);
      break;
    case RelExpr::Got:
      if (Dyn && ctx.arg.isPic)
        it.dyn.processGotRelative(it.type, it.symIdx, it.r.r_offset,
                                  rec.flags == NEEDS_GOT);
      break;
    case RelExpr::TlsLd:
    case RelExpr::TlsLdPC:
      ctx.needsTlsLd.store(true, std::memory_order_relaxed);
      break;
    default:
      break;
    }
  };
  scanRelocs<Dyn, T::noneFirst>(ctx, sec, rels, implicit, scanOne, passIfunc);
}

// What an RE_ARM_SBREL is relative to.
uint64_t getARMStaticBase(Ctx &ctx, const ObjFile &f, uint32_t symIdx);

// lld's getRelocTargetVA; `got` is the address of _GLOBAL_OFFSET_TABLE_.
template <class T>
LLVM_ATTRIBUTE_ALWAYS_INLINE uint64_t
getRelocTargetVA(Ctx &ctx, const ObjFile &f, RelExpr expr, uint32_t type,
                 uint32_t symIdx, int64_t a, uint64_t p, uint64_t got) {
  switch (expr) {
  case RelExpr::Unknown:
  case RelExpr::None:
    return 0;
  case RelExpr::Abs:
    return getRelocSymVA(f, symIdx, a);
  case RelExpr::Sbrel:
    return getRelocSymVA(f, symIdx, a) - getARMStaticBase(ctx, f, symIdx);
  case RelExpr::TpRel:
    return getTpRel(f, symIdx, a);
  case RelExpr::TpRelNeg:
    return a - getTlsTpOffset(f, symIdx);
  case RelExpr::GotRel:
    return getRelocSymVA(f, symIdx, a) - got;
  case RelExpr::PltPC:
  case RelExpr::Ppc32PltRel:
    if (isPreemptibleSym(f, symIdx) || isInIplt(f, symIdx))
      return getPltVA(f, symIdx) + (expr == RelExpr::PltPC ? a : 0) - p;
    // The 0x8000 bit of the addend selects the call stub: not for direct calls.
    if (expr == RelExpr::Ppc32PltRel)
      a &= ~0x8000;
    [[fallthrough]];
  case RelExpr::PCA:
  case RelExpr::ProcessPC:
  case RelExpr::PC:
    if (expr == RelExpr::PCA)
      p &= ~3;
    if (LLVM_UNLIKELY(isUndefinedSym(f, symIdx)))
      return T::getUndefPCRel(type, a, p);
    return getRelocSymVA(f, symIdx, a) - p;
  case RelExpr::GotOnlyPC:
    return got + a - p;
  case RelExpr::Got:
    return getGotVA(f, symIdx) + a;
  case RelExpr::GotOff:
    return getAux(f, symIdx).gotIdx * ctx.target->gotEntrySize + a;
  case RelExpr::GotPlt:
    return getGotVA(f, symIdx) + a - got;
  case RelExpr::GotPC:
    return getGotVA(f, symIdx) + a - p;
  case RelExpr::TlsGd:
    return getTlsGdVA(f, symIdx) + a - got;
  case RelExpr::TlsGdPC:
    return getTlsGdVA(f, symIdx) + a - p;
  case RelExpr::TlsLd:
    return ctx.in.got->getTlsIndexVA() + a - got;
  case RelExpr::TlsLdPC:
    return ctx.in.got->getTlsIndexVA() + a - p;
  case RelExpr::TlsDesc:
    return getTlsDescVA(f, symIdx) + a - got;
  }
  llvm_unreachable("unknown expression");
}

// Applies a branch that goes to a thunk or an erratum patch, or that the
// linker made, in place of relocation `r` (null for a branch the linker added).
template <class T>
void relocateFixup(Ctx &ctx, const InputSection &sec, uint8_t *buf,
                   const BranchFixup &fx, const Elf_Rela *r) {
  const uint32_t type = fx.type ? fx.type : r->getType();
  const uint64_t offset = fx.type ? fx.offset : uint64_t(r->r_offset);
  const uint64_t p = sec.getVA(offset);
  SymRef thunk(fx.thunk);
  uint64_t val;
  if (fx.thunk)
    // lld's R_PC to the thunk's symbol with the addend -pcBias.
    val = fx.thunk->getVA(ctx, -getPCBias(ctx, type)) - p;
  else if (fx.dest.isInPlt(ctx))
    val = fx.dest.getPltVA(ctx) + fx.addend - p;
  else if (fx.dest.isUndefined())
    val = T::getUndefPCRel(type, fx.addend, p);
  else
    val = fx.dest.getVA(ctx, fx.addend) - p;
  redirectedDest = fx.thunk ? &thunk : &fx.dest;
  T::relocate(ctx, {sec, offset, type, r ? r->getSymbol() : uint32_t(-1)},
              buf + offset, SignExtend64(val, 32));
  redirectedDest = nullptr;
}

template <class T, int Dyn>
void relocateRecords(Ctx &ctx, InputSection &sec, uint8_t *buf,
                     ArrayRef<Elf_Rela> rels) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  // getRecord reads what the scan read: the input's bytes.
  const uint8_t *data = sec.content().data();
  const uint64_t secAddr = sec.getVA();
  const uint64_t got = ctx.target->gotBaseSymInGotPlt ? ctx.in.gotPlt->getVA()
                                                      : ctx.in.got->getVA();
  const bool pic = Dyn && ctx.arg.isPic;
  DynRelWriterFor<Dyn> dyn(ctx, sec);
  // Sorted by relocation index; empty for almost every section.
  ArrayRef<BranchFixup> fixups = getBranchFixups(ctx, sec);
  for (size_t i = 0, e = rels.size(); i < e; ++i) {
    const Elf_Rela &r = rels[i];
    if (LLVM_UNLIKELY(!fixups.empty()) && fixups[0].relIdx == i) {
      relocateFixup<T>(ctx, sec, buf, fixups[0], &r);
      fixups = fixups.slice(1);
      continue;
    }
    const uint32_t type = r.getType(), symIdx = r.getSymbol();
    const uint64_t offset = r.r_offset, p = secAddr + offset;
    const int64_t a = r.r_addend;
    const RelocLoc l{sec, offset, type, symIdx};
    const bool preemptible = Dyn && isPreemptibleSym(f, symIdx);
    const RelocRecord rec = T::getRecord(ctx, type, data, offset, preemptible);
    const RelExpr expr = rec.expr;
    const bool constant = rec.mods & RecConstant;
    i += rec.mods >> 3;
    uint64_t val;
    if (T::ifuncNoplt && LLVM_UNLIKELY(ctx.arg.zIfuncNoplt) &&
        isIfuncNoplt(ctx, rec) && isIfuncSym(f, symIdx)) {
      // The place holds the addend under --apply-dynamic-relocs.
      if (dyn.relocateSymbolic(type, symIdx, p, a) != DynPlace::Addend)
        continue;
      val = a;
    } else if (!constant &&
               (expr <= RelExpr::None || (isTpRel(expr) && ctx.arg.shared))) {
      // The scan reported an error, but for None.
      continue;
    } else if (expr == RelExpr::Got && pic) {
      val = getGotVA(f, symIdx) + a;
      if (dyn.relocateGotRelative(offset, p, val, rec.flags == NEEDS_GOT) ==
          DynPlace::Skip)
        continue;
    } else {
      const bool abs = expr <= RelExpr::TpRelNeg;
      const bool mayBeDyn =
          !constant && expr <= RelExpr::PC && (preemptible || (pic && abs));
      if (!dyn.resolve(mayBeDyn, abs ? RelGroup::Abs : RelGroup::Rel,
                       T::getDynRel(ctx, type), T::getDynType(type), symIdx,
                       offset, p, a, val, [&]() __attribute__((always_inline)) {
                         return getRelocTargetVA<T>(ctx, f, expr, type, symIdx,
                                                    a, p, got);
                       }))
        continue;
    }
    val = SignExtend64(val, 32);
    if (rec.mods & RecRelax & ~RecConstant)
      T::relaxTls(ctx, l, buf + offset, expr, val);
    else if (!T::relocate(ctx, l, buf + offset, val))
      reportUnknownRelocation(l);
  }
  // The branches the linker added.
  for (const BranchFixup &fx : fixups)
    relocateFixup<T>(ctx, sec, buf, fx, nullptr);
}

template <class T> class RecordTarget : public PlainTarget<T> {
public:
  using PlainTarget<T>::PlainTarget;
  using PlainTarget<T>::ctx;
  void scanSection(InputSection &sec) override {
    invokeOnRelas(sec, [&](ArrayRef<Elf_Rela> rels, auto implicit) {
      dispatchDyn(ctx, [&](auto dyn) {
        scanRecords<T, dyn>(ctx, sec, rels, implicit);
      });
    });
  }
  void relocateAlloc(InputSection &sec, uint8_t *buf) override {
    relocateAlloc(sec, buf, readRelas(sec));
  }
  void relocateAlloc(InputSection &sec, uint8_t *buf,
                     ArrayRef<Elf_Rela> relas) override {
    dispatchDynApply(
        ctx, [&](auto dyn) { relocateRecords<T, dyn>(ctx, sec, buf, relas); });
  }
  void findOutOfRangeBranches(InputSection &sec, ArenaVec<uint32_t> &out,
                              bool &near) const override {
    auto &f = *static_cast<ObjFile *>(sec.file);
    const uint64_t secAddr = sec.getVA();
    ArrayRef<Elf_Rela> rels = getRelas(sec);
    for (size_t i = 0, e = rels.size(); i < e; ++i) {
      const Elf_Rela &r = rels[i];
      const uint32_t type = r.getType();
      const RelocRecord rec =
          T::getRecord(ctx, type, nullptr, r.r_offset, false);
      if (rec.expr == RelExpr::PltPC || rec.expr == RelExpr::Ppc32PltRel) {
        const SymRef dest(f, r.getSymbol());
        int64_t a = r.r_addend;
        if (rec.expr == RelExpr::Ppc32PltRel && !dest.isInPlt(ctx))
          a &= ~0x8000;
        if (this->needsThunk(type, secAddr + r.r_offset, dest, a))
          out.push_back(i);
      }
      i += rec.mods >> 3;
    }
  }
  void relocateAbs(const RelocLoc &l, uint8_t *loc,
                   uint64_t val) const override {
    // Undefined in lld: -r with a REL type that has an addend to read only.
    if (!T::relocate(ctx, l, loc, SignExtend64(val, 32)))
      reportUnknownRelocation(l);
  }
};
} // namespace lld::elf

#endif
