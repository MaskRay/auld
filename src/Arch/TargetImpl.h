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
// The symbol of a relocation of `f`.
inline SymRef getRelocSymRef(const ObjFile &f, uint32_t symIdx) {
  if (symIdx >= f.getFirstGlobal())
    return {f.getGlobalSymbols()[symIdx - f.getFirstGlobal()], &f, symIdx};
  return {nullptr, &f, symIdx};
}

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

// lld's Symbol::isUndefined for the symbol of a relocation.
inline bool isUndefinedSym(const ObjFile &f, uint32_t symIdx) {
  if (symIdx >= f.getFirstGlobal())
    return f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->isUndefined();
  return !SymbolRef{&f, symIdx}.isLocalDefined();
}

// The loops below take a Plain class, a target's plain relocations:
//   classify(type): its PlainRel.
//   write(ctx, l, loc, val), writeTombstone(...): lld's relocateNoSym.
//   gotPcIsPC: a non-SHF_ALLOC section's GotPltOnlyPC is applied with a
//     warning, as a PC is (i386), instead of being an error.
//   riscvExprs: classify returns the Riscv* expressions.
//   undefPCIsPlace: in .eh_frame a PC to an undefined symbol is the addend,
//     or 0 if undefPCIsZero (PPC32, which ignores the addend).
//   ehLocIsOutput: a range error in .eh_frame names the output section.

// lld's scan loop over the relocations of an SHF_ALLOC section, around the
// target's switch scanOne(dyn, i, r, type, symIdx, s, ifunc, slow), which may
// advance i past a paired relocation. passIfunc(type, r): -z ifunc-noplt
// passes r through. Dyn is false if the output has no dynamic symbol table:
// every relocation is then a link-time constant, and nothing is classified or
// counted. rels and implicitAddends are those of invokeOnRelas. NoneFirst: type
// 0 (R_*_NONE) is skipped before its symbol is checked (ARM).
template <bool Dyn, bool NoneFirst = false, class Implicit, class PassIfunc,
          class ScanOne>
LLVM_ATTRIBUTE_ALWAYS_INLINE void
scanRelocs(Ctx &ctx, InputSection &sec, ArrayRef<Elf_Rela> rels,
           Implicit implicitAddends, PassIfunc passIfunc, ScanOne scanOne) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const bool pic = Dyn && ctx.arg.isPic;
  const bool ifuncNoplt = Dyn && ctx.arg.zIfuncNoplt;
  std::conditional_t<Dyn, DynScan, NoDynScan> dyn(ctx, sec, rels.size());
  for (size_t i = 0, n = rels.size(); i < n; ++i) {
    const Elf_Rela &r = rels[i];
    uint32_t type = r.getType(), symIdx = f.getSymbol(r.getSymbol()).index;
    if (NoneFirst && type == 0)
      continue;
    ScanSym s = getScanSym<Dyn>(f, symIdx);
    if (LLVM_UNLIKELY(s.undef) && symIdx != 0 &&
        maybeReportUndefined(sec.kind == InputSection::Combined ? f.exidxUndefs
                                                                : f.undefs,
                             f, symIdx, sec, r.r_offset))
      continue;
    // lld reads the addend here: the error for a REL type without one.
    if (implicitAddends)
      ctx.target->getImplicitAddend(sec.content(), r.r_offset, type);
    const bool ifunc = LLVM_UNLIKELY(s.ifunc);
    // We were asked not to generate PLT entries for ifuncs. Instead, pass the
    // direct relocation on through.
    if (ifunc && ifuncNoplt && passIfunc(type, r)) {
      dyn.processIfuncNoplt(symIdx);
      continue;
    }
    // Only then can a relocation be other than a link-time constant.
    scanOne(dyn, i, r, type, symIdx, s, ifunc, Dyn && (s.preemptible || pic));
  }
  dyn.finish();
}

// lld's RelocScan for an .eh_frame section.
template <bool Dyn, class Plain>
void scanEhPlain(Ctx &ctx, EhInputSection &sec) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  OffsetGetter getter(sec);
  const bool pic = Dyn && ctx.arg.isPic;
  std::conditional_t<Dyn, DynScan, NoDynScan> dyn(ctx, sec, sec.numRels);
  for (uint32_t i = 0; i != sec.numRels; ++i) {
    const Elf_Rela &r = sec.rels[i];
    uint32_t type = r.getType(), symIdx = f.getSymbol(r.getSymbol()).index;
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
    ScanSym s = getScanSym<Dyn>(f, symIdx);
    if (s.undef && maybeReportUndefined(f.ehUndefs, f, symIdx, sec, offset))
      continue;
    if (s.ifunc && Dyn && ctx.arg.zIfuncNoplt) {
      dyn.processIfuncNoplt(symIdx);
      continue;
    }
    if (s.ifunc)
      setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
    // GotPltOnlyPC and RiscvAdd are link-time constants.
    if (Dyn && (s.preemptible || pic) && p.expr != PlainExpr::GotPltOnlyPC &&
        !(Plain::riscvExprs && p.expr == PlainExpr::RiscvAdd))
      dyn.process(p.group(), p.dynRel, type, symIdx, offset);
  }
  dyn.finish();
}

// Relocations of non-SHF_ALLOC sections (.debug_*). A reference to a
// discarded or folded section gets lld's tombstone value.
// Icf: ICF may have folded sections.
template <bool Icf, class Plain, class Implicit>
void relocateNonAllocImpl(Ctx &ctx, InputSection &sec, uint8_t *buf,
                          ArrayRef<Elf_Rela> rels, Implicit implicitAddends) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const bool isDebug = isDebugSection(sec);
  const StringRef name = sec.name();
  // lld resolves a relocation in .debug_line to a folded function.
  const bool foldedIsLive = !Icf || (isDebug && name == ".debug_line");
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
  for (const Elf_Rela *it = rels.begin(), *end = rels.end(); it != end; ++it) {
    const Elf_Rela &r = *it;
    const uint32_t type = r.getType();
    const uint32_t symIdx = f.getSymbol(r.getSymbol()).index;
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
        relocatable && (!implicitAddends || !isSectionSym(f, symIdx));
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
      if (tombstone && LLVM_UNLIKELY(!isLiveDefined(f, symIdx, foldedIsLive))) {
        Plain::writeTombstone(ctx, l, bufLoc, *tombstone);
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
          tombstone && !isLiveDefined(f, symIdx, true)
              ? *tombstone
              : getRelocSymVA(f, symIdx, addend) -
                    (getRelocSymVA(f, f.getSymbol(it->getSymbol()).index, 0) +
                     it->r_addend);
      if (overwriteULEB128(bufLoc, val) >= 0x80)
        Err(ctx) << sec.getLocation(offset) << ": ULEB128 value " << val
                 << " exceeds available space; references '"
                 << toStr(ctx, SymbolRef{&f, symIdx}) << "'";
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
           << toStr(ctx, SymbolRef{&f, symIdx}) << "'";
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

template <class Plain, class Implicit>
void relocateNonAllocPlain(Ctx &ctx, InputSection &sec, uint8_t *buf,
                           ArrayRef<Elf_Rela> rels, Implicit implicitAddends) {
  if (LLVM_UNLIKELY(ctx.arg.icf != ICFLevel::None))
    relocateNonAllocImpl<true, Plain>(ctx, sec, buf, rels, implicitAddends);
  else
    relocateNonAllocImpl<false, Plain>(ctx, sec, buf, rels, implicitAddends);
}

// Relocations of an .eh_frame section, written to its place in the output.
template <bool Dyn, class Plain>
void relocateEhPlain(Ctx &ctx, EhInputSection &sec, uint8_t *buf) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  EhFrameSection &eh = *ctx.in.ehFrame;
  const uint64_t secAddr = eh.getVA();
  OffsetGetter getter(sec);
  const bool pic = Dyn && ctx.arg.isPic;
  std::conditional_t<Dyn, DynRelWriter, NoDynRelWriter> dyn(ctx, sec);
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
        val = requires { requires Plain::undefPCIsZero; } ? 0 : a;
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
    if (Dyn && ctx.arg.zIfuncNoplt && isIfuncSym(f, symIdx)) {
      if (dyn.relocateIfuncNoplt(type, symIdx, p, a) != DynPlace::Addend)
        continue;
      val = a;
    } else if (Dyn && (pic || isPreemptibleSym(f, symIdx)) &&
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
//   isDroppedByScan(sec, relas, i): true if lld's scan does not record
//     relocation i.
// lld sorts the records of each section by offset; tables are taken to be
// sorted (an unsorted one gives a deterministic output that may not be lld's).
template <class Traits> class BranchToBranch {
  // lld's Relocation record as the serial pass has it: the input's, or what an
  // earlier step redirected it to.
  using State = BranchFixup;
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
    for (size_t i = 0; i != files.size(); ++i) {
      Candidate *c = cands[i].begin(), *e = cands[i].end();
      while (c != e) {
        Candidate *sectionEnd = c;
        while (sectionEnd != e && sectionEnd->shndx == c->shndx)
          ++sectionEnd;
        redirectSection(*files[i], {c, size_t(sectionEnd - c)});
        c = sectionEnd;
      }
    }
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
        auto [target, value] = getTarget(getRelocSymRef(f, r.getSymbol()));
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
        } else if (!Traits::isDroppedByScan(*s, relas, k)) {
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
    if (const Symbol *s = sym.sym) {
      if (!s->isDefined() || s->isPreemptible || s->isGnuIFunc())
        return {nullptr, 0};
      return {s->section, s->value};
    }
    SymbolRef ref{sym.file, sym.symIdx};
    const Elf_Sym &es = ref.elfSym();
    if (!ref.isLocalDefined() || es.getType() == llvm::ELF::STT_GNU_IFUNC)
      return {nullptr, 0};
    // A copy: std::pair would bind a reference to the packed field.
    return {ref.localSection(), uint64_t(es.st_value)};
  }

  // If control that is transferred to `offset` of `sec` gets to a relocated
  // branch instruction there, the section and the index of its relocation.
  static std::optional<std::pair<InputSection *, uint32_t>>
  getBranchInfoAtTarget(InputSection *sec, uint64_t offset) {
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
      if (Traits::isDroppedByScan(*sec, relas, it - relas))
        continue;
      if (!Traits::isJumpReloc(it->getType()))
        break;
      return std::pair(sec, uint32_t(it - relas));
    }
    return std::nullopt;
  }

  State getState(const InputSection *sec, uint32_t relIdx) {
    if (ctx.branchFixups) {
      auto it = ctx.branchFixups->map.find(sec);
      if (it != ctx.branchFixups->map.end()) {
        auto fx = std::partition_point(
            it->second.begin(), it->second.end(),
            [=](const BranchFixup &fx) { return fx.relIdx < relIdx; });
        if (fx != it->second.end() && fx->relIdx == relIdx)
          return *fx;
      }
    }
    auto &f = *static_cast<const ObjFile *>(sec->file);
    const Elf_Rela &r = getRelas(*sec)[relIdx];
    // lld records the jump as R_ADDEND, and a branch to it gets that value.
    if (LLVM_UNLIKELY(ctx.arg.zIfuncNoplt && ctx.arg.writeAddends) &&
        isIfuncSym(f, r.getSymbol()) && !refused) {
      refused = true;
      ErrAlways(ctx) << "--branch-to-branch to a jump to an ifunc with -z "
                        "ifunc-noplt and --apply-dynamic-relocs"
                        " is not supported yet";
    }
    return {relIdx, r.getType(), r.r_offset, getRelocSymRef(f, r.getSymbol()),
            r.r_addend};
  }

  // lld's loop body for the candidates of one section.
  void redirectSection(ObjFile &f, ArrayRef<Candidate> cands) {
    InputSection *sec = f.getSections()[cands[0].shndx];
    const Elf_Rela *relas = getRelas(*sec).data();
    SmallVector<BranchFixup, 0> *list = nullptr;
    for (const Candidate &c : cands) {
      const Elf_Rela &r = relas[c.relIdx];
      SymRef sym = getRelocSymRef(f, r.getSymbol());
      // collect() found the first jump; then lld follows five more.
      State st{0, 0, 0, sym,
               int64_t(*Traits::getControlTransferAddend(f, r)) -
                   Traits::addendBias};
      // Avoid getting stuck in an infinite loop if we encounter a branch
      // that (possibly indirectly) branches to itself. It is unlikely
      // that more than 5 iterations will ever be needed in practice.
      for (size_t iterations = 6; iterations--;) {
        auto [target, value] = getTarget(st.dest);
        if (!target)
          break;
        auto next = getBranchInfoAtTarget(
            target, value + st.addend + Traits::addendBias);
        if (!next)
          break;
        st = getState(next->first, next->second);
      }
      if (!st.type)
        continue;
      BranchFixup fx = Traits::makeFixup(c.relIdx, r, sym, st);
      // The relocation as it is: nothing to record.
      if (fx.dest.file == &f && fx.dest.symIdx == r.getSymbol() &&
          fx.addend == r.r_addend && !fx.direct)
        continue;
      if (!list) {
        if (!ctx.branchFixups)
          ctx.branchFixups = new BranchFixups;
        list = &ctx.branchFixups->map[sec];
      }
      list->insert(std::partition_point(list->begin(), list->end(),
                                        [&](const BranchFixup &o) {
                                          return o.relIdx < fx.relIdx;
                                        }),
                   fx);
    }
  }
};
} // namespace lld::elf

#endif
