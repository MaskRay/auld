//===- TargetImpl.h - port of lld/ELF/Arch/TargetImpl.h ---------*- C++ -*-===//

// --branch-to-branch: a control transfer to an unconditional jump goes to the
// jump's destination. lld rewrites its Relocation records one by one; here a
// parallel pass finds the few candidates and a serial pass replays lld's
// order over them, writing BranchFixups.
#ifndef LLD_ELF_ARCH_TARGETIMPL_H
#define LLD_ELF_ARCH_TARGETIMPL_H

#include "DynRelocs.h"
#include "InputFiles.h"
#include "Relocations.h"
#include "Support/LEB128.h"
#include "Support/Parallel.h"
#include "SyntheticSections.h"
#include "Thunks.h"

namespace lld::elf {
// lld's getRelExpr for the relocation types that .eh_frame and non-SHF_ALLOC
// sections accept (R_ABS and R_DTPREL are Abs); Invalid for the others.
enum class PlainExpr : uint8_t {
  Invalid,
  None,
  Abs,
  GotPltRel,
  Size,
  PC,
  GotPltOnlyPC,
  // RE_RISCV_ADD: S + A, always a link-time constant.
  RiscvAdd,
  // RE_RISCV_LEB128: a SET at the offset of the SUB after it writes S1 - S2.
  RiscvSetUleb128,
  RiscvSubUleb128,
  // RE_ARM_SBREL: S + A outside SHF_ALLOC sections.
  ArmSbrel,
};

// A plain relocation type: its expression and lld's getDynRel.
struct PlainRel {
  PlainExpr expr;
  DynRel dynRel = DynRel::None;
  RelGroup group() const {
    return expr == PlainExpr::Abs    ? RelGroup::Abs
           : expr == PlainExpr::Size ? RelGroup::Size
                                     : RelGroup::Rel;
  }
};

// The loops below take a Plain class, a target's plain relocations:
//   classify(type): its PlainRel.
//   write(ctx, l, loc, val): lld's relocateNoSym.
//   writeTombstone(ctx, l, loc, val): the same for a tombstone value, if that
//     is written in another way.
struct PlainBase {
  // A non-SHF_ALLOC section's GotPltOnlyPC is applied with a warning, as a PC
  // is (i386), instead of being an error.
  static constexpr bool gotPcIsPC = false;
  // classify returns the Riscv* expressions.
  static constexpr bool riscvExprs = false;
  // In .eh_frame a PC to an undefined symbol is the addend, or 0 if
  // undefPCIsZero (PPC32, which ignores the addend).
  static constexpr bool undefPCIsPlace = false, undefPCIsZero = false;
  // A range error in .eh_frame names the output section.
  static constexpr bool ehLocIsOutput = false;
};

// Calls fn(std::true_type()) if a relocation may be other than a link-time
// constant, and fn(std::false_type()) otherwise.
template <class F>
LLVM_ATTRIBUTE_ALWAYS_INLINE void dispatchDyn(Ctx &ctx, F fn) {
  if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
    fn(std::true_type());
  else
    fn(std::false_type());
}

// dispatchDyn for the apply: 2 instead of true if Ctx::absoluteChanged.
template <class F>
LLVM_ATTRIBUTE_ALWAYS_INLINE void dispatchDynApply(Ctx &ctx, F fn) {
  if (LLVM_UNLIKELY(ctx.absoluteChanged))
    [&]() LLVM_ATTRIBUTE_NOINLINE { fn(std::integral_constant<int, 2>()); }();
  else
    dispatchDyn(ctx, fn);
}

// A relocation as a target's scan sees it.
template <bool Dyn> struct ScanItem {
  DynScan &dyn;
  const InputSection &sec;
  const ObjFile &f;
  const Elf_Rela &r;
  const uint32_t type, symIdx;
  const bool ifunc, preemptible;
  // Only then can the relocation be other than a link-time constant.
  const bool slow;

  LLVM_ATTRIBUTE_ALWAYS_INLINE void setFlags(uint16_t bits) const {
    setSymFlags(f, symIdx, bits);
  }
  // lld's process(): R_ABS and the other expressions it decides alone.
  LLVM_ATTRIBUTE_ALWAYS_INLINE void
  direct(RelGroup g, DynRel rel = DynRel::None, bool relrOk = true) const {
    if (ifunc)
      setFlags(HAS_DIRECT_RELOC);
    if (slow)
      dyn.process(g, rel, type, symIdx, r.r_offset, relrOk);
  }
  // lld's processR_PC: a constant unless the symbol is preemptible or absolute.
  LLVM_ATTRIBUTE_ALWAYS_INLINE void pcRel(DynRel rel = DynRel::None) const {
    if (ifunc)
      setFlags(HAS_DIRECT_RELOC);
    if (slow && (preemptible || isAbsoluteSym(f, symIdx)))
      dyn.process(RelGroup::Rel, rel, type, symIdx, r.r_offset);
  }
  // lld's processR_PLT_PC: a call to a non-preemptible function that is not an
  // ifunc is direct.
  LLVM_ATTRIBUTE_ALWAYS_INLINE void plt(DynRel rel = DynRel::None) const {
    if (ifunc || preemptible)
      setFlags(NEEDS_PLT);
    else if (slow && isAbsoluteSym(f, symIdx))
      dyn.process(RelGroup::Rel, rel, type, symIdx, r.r_offset);
  }
  // TLS Local Exec.
  LLVM_ATTRIBUTE_ALWAYS_INLINE void tlsLe(DynRel rel = DynRel::None) const {
    if (Dyn && f.ctx.arg.shared)
      reportTlsLeInShared(f, sec, type, symIdx, r.r_offset);
    else
      direct(RelGroup::Abs, rel);
  }
};

struct NoPassIfunc {
  bool operator()(uint32_t, const Elf_Rela &) const { return false; }
};

// lld's scan loop over the relocations of an SHF_ALLOC section, around the
// target's switch scanOne(ScanItem, i), which may advance i past a paired
// relocation. Dyn is false if the output has no dynamic symbol table: every
// relocation is then a link-time constant, and nothing is classified or
// counted. rels and implicitAddends are those of invokeOnRelas. NoneFirst:
// type 0 (R_*_NONE) is skipped before its symbol is checked (ARM). x86 has
// passIfunc(type, r): -z ifunc-noplt passes r through.
template <bool Dyn, bool NoneFirst = false, class Implicit, class ScanOne,
          class PassIfunc = NoPassIfunc>
LLVM_ATTRIBUTE_ALWAYS_INLINE void
scanRelocs(Ctx &ctx, InputSection &sec, ArrayRef<Elf_Rela> rels,
           Implicit implicitAddends, ScanOne scanOne, PassIfunc passIfunc = {}) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const bool pic = Dyn && ctx.arg.isPic;
  const bool ifuncNoplt = Dyn && ctx.arg.zIfuncNoplt;
  // lld reads every addend before the scan: the error for a REL type without
  // one.
  if (implicitAddends)
    for (const Elf_Rela &r : rels)
      ctx.target->getImplicitAddend(sec.content(), r.r_offset, r.getType());
  DynScan dyn(ctx, sec, rels.size());
  for (size_t i = 0, n = rels.size(); i < n; ++i) {
    const Elf_Rela &r = rels[i];
    uint32_t type = r.getType(), symIdx = f.checkSymbolIndex(r.getSymbol());
    if (NoneFirst && type == 0)
      continue;
    ScanSym s = getScanSym<Dyn>(f, symIdx);
    if (LLVM_UNLIKELY(s.undef) && symIdx != 0 &&
        maybeReportUndefined(sec.kind == InputSection::Combined ? f.exidxUndefs
                                                                : f.undefs,
                             f, symIdx, sec, r.r_offset))
      continue;
    const bool ifunc = LLVM_UNLIKELY(s.ifunc);
    // We were asked not to generate PLT entries for ifuncs. Instead, pass the
    // direct relocation on through.
    if (ifunc && ifuncNoplt && passIfunc(type, r)) {
      dyn.processIfuncNoplt(symIdx);
      continue;
    }
    scanOne(ScanItem<Dyn>{dyn, sec, f, r, type, symIdx, ifunc, s.preemptible,
                          Dyn && (s.preemptible || pic)},
            i);
  }
  dyn.finish();
}

// lld's RelocScan for an .eh_frame section.
template <class Plain> void scanEhPlain(Ctx &ctx, EhInputSection &sec) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  OffsetGetter getter(sec);
  const bool hasDyn = ctx.hasDynsym || ctx.arg.zIfuncNoplt;
  const bool pic = hasDyn && ctx.arg.isPic;
  DynScan dyn(ctx, sec, sec.numRels);
  for (uint32_t i = 0; i != sec.numRels; ++i) {
    const Elf_Rela &r = sec.rels[i];
    uint32_t type = r.getType(), symIdx = f.checkSymbolIndex(r.getSymbol());
    const PlainRel p = Plain::classify(type);
    // Ignore R_*_NONE and other marker relocations.
    if (p.expr == PlainExpr::None)
      continue;
    if (p.expr == PlainExpr::Invalid) {
      reportUnknownRelocation(f, "", type, symIdx);
      continue;
    }
    uint64_t offset = getter.get(ctx, r.r_offset, true);
    // Skip if the relocation offset is within a dead piece.
    if (offset == uint64_t(-1))
      continue;
    ScanSym s =
        hasDyn ? getScanSym<true>(f, symIdx) : getScanSym<false>(f, symIdx);
    if (s.undef && maybeReportUndefined(f.ehUndefs, f, symIdx, sec, offset))
      continue;
    if (s.ifunc && ctx.arg.zIfuncNoplt) {
      dyn.processIfuncNoplt(symIdx);
      continue;
    }
    if (s.ifunc)
      setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
    // GotPltOnlyPC and RiscvAdd are link-time constants.
    if ((s.preemptible || pic) && p.expr != PlainExpr::GotPltOnlyPC &&
        !(Plain::riscvExprs && p.expr == PlainExpr::RiscvAdd))
      dyn.process(p.group(), p.dynRel, type, symIdx, offset);
  }
  dyn.finish();
}

// Relocations of non-SHF_ALLOC sections (.debug_*). A reference to a
// discarded or folded section gets lld's tombstone value.
template <class Plain, class Implicit>
void relocateNonAllocPlain(Ctx &ctx, InputSection &sec, uint8_t *buf,
                           ArrayRef<Elf_Rela> rels, Implicit implicitAddends) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const bool isDebug = isDebugSection(sec);
  const StringRef name = sec.name();
  // lld resolves a relocation in .debug_line to a folded function.
  const bool foldedIsLive = ctx.arg.icf == ICFLevel::None ||
                            (isDebug && name == ".debug_line");
  std::optional<uint64_t> tombstone;
  if (isDebug) {
    if (name == ".debug_loc" || name == ".debug_ranges")
      tombstone = 1;
    else if (name == ".debug_names")
      tombstone = UINT64_MAX; // tombstone value
    else
      tombstone = 0;
  }
  for (size_t i = ctx.arg.deadRelocInNonAlloc.size(); i-- != 0;)
    if (ctx.arg.deadRelocInNonAlloc[i].first.match(name)) {
      tombstone = ctx.arg.deadRelocInNonAlloc[i].second;
      break;
    }

  const bool relocatable = ctx.arg.relocatable;
  // The last section symbol of merged strings: most relocations of debug
  // sections refer to .debug_str by the same one.
  uint32_t stringsSym = -1;
  const MergeInputSection *strings = nullptr;
  for (const Elf_Rela *it = rels.begin(), *end = rels.end(); it != end; ++it) {
    const Elf_Rela &r = *it;
    const uint32_t type = r.getType();
    const uint32_t symIdx = f.checkSymbolIndex(r.getSymbol());
    const uint64_t offset = r.r_offset;
    uint8_t *bufLoc = buf + offset;
    // The addend of REL is in the output: an earlier relocation may have
    // changed it.
    const int64_t addend =
        implicitAddends
            ? ctx.target->getImplicitAddend({buf, sec.size}, offset, type)
            : int64_t(r.r_addend);
    // -r leaves the content alone, except for the implicit addend of a REL
    // relocation to a section symbol.
    const bool unchanged =
        relocatable && (!implicitAddends || !SymRef(f, symIdx).isSection());
    const PlainExpr expr = Plain::classify(type).expr;
    if (expr == PlainExpr::None)
      continue;
    if (LLVM_UNLIKELY(expr == PlainExpr::Invalid)) {
      reportUnknownRelocation(f, getErrorLoc(sec, offset), type, symIdx);
      continue;
    }
    // A relocation without a symbol index: range errors name no symbol.
    const RelocLoc l{sec, offset, type, uint32_t(-1)};

    switch (expr) {
    case PlainExpr::Abs:
      if (symIdx != stringsSym && !relocatable) {
        SymRef ref(f, symIdx);
        InputSection *s = ref.isSection()
                              ? ref.getLiveSection(true).value_or(nullptr)
                              : nullptr;
        if (s && s->kind == InputSection::Merge && asMerge(s)->mergedSec &&
            ref.getValue() == 0) {
          stringsSym = symIdx;
          strings = asMerge(s);
        }
      }
      if (symIdx == stringsSym && uint64_t(addend) < strings->size) {
        Plain::write(
            ctx, l, bufLoc,
            strings->mergedSec->getVA(strings->getParentOffset(addend)));
        continue;
      }
      if (tombstone &&
          LLVM_UNLIKELY(!(SymRef(f, symIdx).getLiveSection(foldedIsLive)))) {
        if constexpr (requires { &Plain::writeTombstone; })
          Plain::writeTombstone(ctx, l, bufLoc, *tombstone);
        else
          Plain::write(ctx, l, bufLoc, *tombstone);
        continue;
      }
      [[fallthrough]];
    case PlainExpr::GotPltRel:
    case PlainExpr::RiscvAdd:
    case PlainExpr::ArmSbrel:
      if (!unchanged)
        Plain::write(ctx, l, bufLoc, getRelocSymVA(f, symIdx, addend));
      continue;
    case PlainExpr::RiscvSetUleb128: {
      if (it + 1 == end || it[1].r_offset != offset ||
          Plain::classify(it[1].getType()).expr != PlainExpr::RiscvSubUleb128) {
        Err(ctx) << sec.getLocation(offset)
                 << ": R_RISCV_SET_ULEB128 not paired with R_RISCV_SUB_ULEB128";
        return;
      }
      ++it;
      uint64_t val =
          tombstone && !SymRef(f, symIdx).getLiveSection(true)
              ? *tombstone
              : getRelocSymVA(f, symIdx, addend) -
                    (getRelocSymVA(f, f.checkSymbolIndex(it->getSymbol()), 0) +
                     it->r_addend);
      if (overwriteULEB128(bufLoc, val) >= 0x80)
        Err(ctx) << sec.getLocation(offset) << ": ULEB128 value " << val
                 << " exceeds available space; references '"
                 << SymRef(f, symIdx) << "'";
      continue;
    }
    case PlainExpr::Size:
      if (!unchanged)
        Plain::write(ctx, l, bufLoc, getSymSize(f, symIdx) + addend);
      continue;
    default:
      break;
    }
    if (unchanged)
      continue;

    // If the control reaches here, we found a PC-relative relocation in a
    // non-ALLOC section. Since non-ALLOC section is not loaded into memory
    // at runtime, the notion of PC-relative doesn't make sense here. So,
    // this is a usage error. However, GNU linkers historically accept such
    // relocations without any errors and relocate them as if they were at
    // address 0. For bug-compatibility, we accept them with warnings. We
    // know Steel Bank Common Lisp as of 2018 have this bug.
    //
    // GCC 8.0 or earlier have a bug that they emit R_386_GOTPC relocations
    // against _GLOBAL_OFFSET_TABLE_ for .debug_info. The bug has been fixed in
    // 2017 (https://gcc.gnu.org/bugzilla/show_bug.cgi?id=82630), but we need to
    // keep this bug-compatible code for a while.
    const bool isErr = expr != PlainExpr::PC && !Plain::gotPcIsPC;
    {
      ELFSyncStream diag(ctx, isErr && !ctx.arg.noinhibitExec
                                  ? DiagLevel::Err
                                  : DiagLevel::Warn);
      diag << sec.getLocation(offset) << ": has non-ABS relocation "
           << getRelocTypeName(ctx, type) << " against symbol '"
           << SymRef(f, symIdx) << "'";
    }
    if (isErr)
      continue;
    // Written through a copy of the place: only the bytes inside the section
    // change (an i386 R_386_GOTPC may be anywhere).
    uint8_t place[8] = {};
    const size_t inside =
        offset < sec.size ? std::min<uint64_t>(sec.size - offset, 8) : 0;
    memcpy(place, bufLoc, inside);
    Plain::write(ctx, l, place,
                 getRelocSymVA(f, symIdx, addend - offset - sec.outSecOff));
    memcpy(bufLoc, place, inside);
  }
}

// Relocations of an .eh_frame section, written to its place in the output.
// AtScan: as DynRelWriter's.
template <class Plain, bool AtScan>
void relocateEhPlain(Ctx &ctx, EhInputSection &sec, uint8_t *buf) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  EhFrameSection &eh = *ctx.in.ehFrame;
  const uint64_t secAddr = eh.getVA();
  OffsetGetter getter(sec);
  const bool hasDyn = ctx.hasDynsym || ctx.arg.zIfuncNoplt;
  const bool pic = hasDyn && ctx.arg.isPic;
  DynRelWriter<AtScan> dyn(ctx, sec);
  for (uint32_t i = 0; i != sec.numRels; ++i) {
    const Elf_Rela &r = sec.rels[i];
    const uint32_t type = r.getType(), symIdx = r.getSymbol();
    const PlainRel pr = Plain::classify(type);
    if (pr.expr == PlainExpr::Invalid || pr.expr == PlainExpr::None)
      continue;
    uint64_t offset = getter.get(ctx, r.r_offset, false);
    if (offset == uint64_t(-1))
      continue;
    const uint64_t p = secAddr + offset;
    const int64_t a = r.r_addend;
    uint64_t val;
    switch (pr.expr) {
    case PlainExpr::PC:
      if (Plain::undefPCIsPlace && isUndefinedSym(f, symIdx))
        // An undefined weak symbol resolves to the place.
        val = Plain::undefPCIsZero ? 0 : a;
      else
        val = getRelocSymVA(f, symIdx, a) - p;
      break;
    case PlainExpr::Size:
      val = getSymSize(f, symIdx) + a;
      break;
    case PlainExpr::GotPltRel:
      val = getRelocSymVA(f, symIdx, a) - ctx.in.gotPlt->getVA();
      break;
    case PlainExpr::GotPltOnlyPC:
      val = ctx.in.gotPlt->getVA() + a - p;
      break;
    default:
      val = getRelocSymVA(f, symIdx, a);
      break;
    }
    if (ctx.arg.zIfuncNoplt && isIfuncSym(f, symIdx)) {
      if (dyn.relocateSymbolic(type, symIdx, p, a) != DynPlace::Addend)
        continue;
      val = a;
    } else if (hasDyn && (pic || isPreemptibleSym(f, symIdx)) &&
               pr.expr != PlainExpr::GotPltOnlyPC &&
               !(Plain::riscvExprs && pr.expr == PlainExpr::RiscvAdd)) {
      DynPlace place =
          dyn.relocate(pr.group(), pr.dynRel, type, symIdx, offset, p, a);
      if (place == DynPlace::Skip)
        continue;
      if (place == DynPlace::Addend)
        val = a;
    }
    const RelocLoc l = Plain::ehLocIsOutput
                           ? RelocLoc{eh, offset, type, uint32_t(-1)}
                           : RelocLoc{sec, offset, type, symIdx};
    Plain::write(ctx, l, buf + offset, val);
  }
}

// The overrides of a target: Plain32 is the Plain class of ELFCLASS32 outputs.
template <class Plain, class Plain32 = Plain>
class PlainTarget : public TargetInfo {
public:
  using TargetInfo::TargetInfo;
  void scanEhSection(EhInputSection &sec) override {
    withPlain([&](auto plain) { scanEhPlain<decltype(plain)>(ctx, sec); });
  }
  void relocateNonAlloc(InputSection &sec, uint8_t *buf) override {
    withPlain([&](auto plain) {
      invokeOnRelas(sec, [&](ArrayRef<Elf_Rela> rels, auto implicit) {
        relocateNonAllocPlain<decltype(plain)>(ctx, sec, buf, rels, implicit);
      });
    });
  }
  void relocateEh(EhInputSection &sec, uint8_t *buf) override {
    withPlain([&](auto plain) {
      if (LLVM_UNLIKELY(ctx.absoluteChanged))
        relocateEhPlain<decltype(plain), true>(ctx, sec, buf);
      else
        relocateEhPlain<decltype(plain), false>(ctx, sec, buf);
    });
  }

private:
  template <class F> void withPlain(F fn) {
    if (std::is_same_v<Plain, Plain32> || LLVM_LIKELY(ctx.arg.is64))
      fn(Plain());
    else
      fn(Plain32());
  }
};

// A Traits class provides what lld's three callbacks compute:
//   getControlTransferAddend(f, r): if relocation r is used for control
//     transfer instructions (e.g. branch, branch-link or call) or code
//     references (e.g. virtual function pointers) and indicates an
//     address-insignificant reference, the effective addend (the addend that
//     determines its branch destination), otherwise std::nullopt.
//   isJump(content, offset), jumpRelocOffset, isJumpReloc(type), addendBias:
//     lld's getBranchInfoAtTarget finds the relocation of an unconditional
//     jump at `offset`; its effective addend is r_addend + addendBias.
//   makeFixup(relIdx, r1, sym, r2): lld's redirectControlTransferRelocations,
//     r1 (against sym) so that it branches directly to the target of r2.
// lld sorts the records of each section by offset; tables are taken to be
// sorted (an unsorted one gives a deterministic output that may not be lld's).
template <class Traits> class BranchToBranch {
  struct Candidate {
    uint32_t shndx, relIdx;
  };

  Ctx &ctx;
  bool refused = false;
  // Places (section and offset in one word) that are known not to hold a
  // jump: most calls go to a function that other calls go to as well.
  static constexpr size_t noJumpSize = 1 << 16;
  std::unique_ptr<std::atomic<uint64_t>[]> noJump{
      new std::atomic<uint64_t>[noJumpSize]()};

public:
  explicit BranchToBranch(Ctx &ctx) : ctx(ctx) {}
  // True if a live section has the type that the option's other half,
  // lld's relaxCFIJumpTables, looks for.
  std::atomic<bool> hasCfiJumpTable{false};

  void run() {
    ArrayRef<ObjFile *> files = ctx.objectFiles;
    SmallVector<ArenaVec<Candidate>, 0> cands(files.size());
    parallelFor(ctx, 0, files.size(),
                [&](size_t i) { collect(*files[i], cands[i]); });

    // Needs to run serially because it reads what earlier steps wrote.
    for (size_t i = 0; i != files.size(); ++i)
      for (const Candidate &c : cands[i])
        redirect(*files[i], c);
  }

private:
  // The control transfer relocations of `f` whose destination is a jump.
  void collect(ObjFile &f, ArenaVec<Candidate> &cands) {
    ArrayRef<InputSection *> sections = f.getSections();
    for (uint32_t shndx = 1; shndx < sections.size(); ++shndx) {
      InputSection *s = sections[shndx];
      // ICF points the entry of a folded section at the section it kept.
      if (!s || s->file != &f || s->shndx != shndx)
        continue;
      if (LLVM_UNLIKELY(s->type == llvm::ELF::SHT_LLVM_CFI_JUMP_TABLE) &&
          s->isLive())
        hasCfiJumpTable.store(true, std::memory_order_relaxed);
      if (!isScanned(s))
        continue;
      ArrayRef<Elf_Rela> rels = getRelas(*s);
      const Elf_Rela *relas = rels.data();
      for (size_t k = 0, n = rels.size(); k != n; ++k) {
        const Elf_Rela &r = relas[k];
        std::optional<uint64_t> addend = Traits::getControlTransferAddend(f, r);
        if (LLVM_LIKELY(!addend))
          continue;
        auto [target, value] = getTarget(SymRef(f, r.getSymbol()));
        if (!target)
          continue;
        // A place is one word if the section pointer has 41 significant bits
        // and the offset 23.
        uint64_t offset = value + *addend;
        uint64_t place = uintptr_t(target) >> 6 | offset << 41;
        const bool oneWord = !(uintptr_t(target) >> 47 | offset >> 23);
        auto &known = noJump[(place ^ place >> 16) % noJumpSize];
        if (oneWord && known.load(std::memory_order_relaxed) == place)
          continue;
        // What the relocation refers to does not change, so that this is
        // lld's verdict at the relocation's turn.
        if (!getBranchInfoAtTarget(target, offset)) {
          if (oneWord)
            known.store(place, std::memory_order_relaxed);
        } else if (!ctx.target->isDroppedByScan(*s, relas, k)) {
          cands.push_back({shndx, uint32_t(k)});
        }
      }
    }
  }

  // The sections whose relocations lld's scan records.
  static bool isScanned(const InputSection *s) {
    return s && s->kind == InputSection::Regular && s->relSecIdx &&
           (s->flags & llvm::ELF::SHF_ALLOC) && s->isLive();
  }

  // The section and the value of a symbol that a branch may be followed
  // through, or {nullptr, 0}.
  static std::pair<InputSection *, uint64_t> getTarget(const SymRef &sym) {
    // We don't allow preemptible symbols or ifuncs (may go somewhere else),
    // absolute symbols (runtime behavior unknown), ...
    if (sym.isPreemptible() || sym.getType() == llvm::ELF::STT_GNU_IFUNC)
      return {nullptr, 0};
    return sym.getSectionAndValue();
  }

  // If control that is transferred to `offset` of `sec` gets to a relocated
  // branch instruction there, the section and the index of its relocation.
  std::optional<std::pair<InputSection *, uint32_t>>
  getBranchInfoAtTarget(InputSection *sec, uint64_t offset) const {
    // ... non-executable or writable memory (ditto) or non-regular sections
    // (no section data).
    if (!(sec->flags & llvm::ELF::SHF_EXECINSTR) ||
        (sec->flags & llvm::ELF::SHF_WRITE) || !isScanned(sec) ||
        !Traits::isJump(sec->content(), offset))
      return std::nullopt;
    ArrayRef<Elf_Rela> rels = getRelas(*sec);
    const Elf_Rela *relas = rels.begin(), *end = rels.end();
    // The first relocation at the offset that the scan recorded.
    offset += Traits::jumpRelocOffset;
    const Elf_Rela *it = std::partition_point(
        relas, end, [=](const Elf_Rela &r) { return r.r_offset < offset; });
    for (; it != end && it->r_offset == offset; ++it) {
      if (ctx.target->isDroppedByScan(*sec, relas, it - relas))
        continue;
      if (!Traits::isJumpReloc(it->getType()))
        break;
      return std::pair(sec, uint32_t(it - relas));
    }
    return std::nullopt;
  }

  // lld records a jump to an ifunc under -z ifunc-noplt as R_ADDEND, and a
  // branch to it gets that value.
  void checkJump(const InputSection &sec, uint32_t relIdx) {
    if (LLVM_LIKELY(!ctx.arg.zIfuncNoplt || !ctx.arg.writeAddends) || refused ||
        findFixup(getBranchFixups(ctx, sec), relIdx) ||
        !isIfuncSym(*static_cast<const ObjFile *>(sec.file),
                    getRelas(sec)[relIdx].getSymbol()))
      return;
    refused = true;
    ErrAlways(ctx) << "--branch-to-branch to a jump to an ifunc with -z "
                      "ifunc-noplt and --apply-dynamic-relocs"
                      " is not supported yet";
  }

  // lld's loop body.
  void redirect(ObjFile &f, const Candidate &c) {
    const InputSection &sec = *f.getSections()[c.shndx];
    const Elf_Rela &r = getRelas(sec)[c.relIdx];
    SymRef sym(f, r.getSymbol());
    // collect() found the first jump; then lld follows five more.
    BranchFixup st{0, 0, 0, sym,
                   int64_t(*Traits::getControlTransferAddend(f, r)) -
                       Traits::addendBias};
    // Avoid getting stuck in an infinite loop if we encounter a branch
    // that (possibly indirectly) branches to itself. It is unlikely
    // that more than 5 iterations will ever be needed in practice.
    for (size_t iterations = 6; iterations--;) {
      auto [target, value] = getTarget(st.dest);
      if (!target)
        break;
      auto next = getBranchInfoAtTarget(target,
                                        value + st.addend + Traits::addendBias);
      if (!next)
        break;
      checkJump(*next->first, next->second);
      st = getRecord(ctx, *next->first, next->second);
    }
    if (!st.type)
      return;
    BranchFixup fx = Traits::makeFixup(c.relIdx, r, sym, st);
    // Else it is the relocation as it is: nothing to record.
    if (fx.dest != sym || fx.addend != r.r_addend || fx.direct)
      setFixup(ctx, sec, fx);
  }
};
} // namespace lld::elf

#endif
