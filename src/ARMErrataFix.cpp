//===- ARMErrataFix.cpp - port of lld/ELF/ARMErrataFix.cpp ----------------===//
// This file implements Section Patching for the purpose of working around the
// Cortex-a8 erratum 657417 "A 32bit branch instruction that spans 2 4K regions
// can result in an incorrect instruction fetch or processor deadlock." The
// erratum affects all but r1p7, r2p5, r2p6, r3p1 and r3p2 revisions of the
// Cortex-A8. A high level description of the patching technique is given in
// the opening comment of AArch64ErrataFix.cpp.
//===----------------------------------------------------------------------===//

#include "ARMErrataFix.h"
#include "InputFiles.h"
#include "LinkerScript.h"
#include "OutputSections.h"
#include "Relocations.h"
#include "Symbols.h"
#include "Target.h"
#include "Thunks.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

// The documented title for Erratum 657417 is:
// "A 32bit branch instruction that spans two 4K regions can result in an
// incorrect instruction fetch or processor deadlock". Graphically using a
// 32-bit B.w instruction encoded as a pair of halfwords 0xf7fe 0xbfff
// xxxxxx000 // Memory region 1 start
// target:
// ...
// xxxxxxffe f7fe // First halfword of branch to target:
// xxxxxx000 // Memory region 2 start
// xxxxxx002 bfff // Second halfword of branch to target:
//
// The specific trigger conditions that can be detected at link time are:
// - There is a 32-bit Thumb-2 branch instruction with an address of the form
//   xxxxxxFFE. The first 2 bytes of the instruction are in 4KiB region 1, the
//   second 2 bytes are in region 2.
// - The branch instruction is one of BLX, BL, B.w BCC.w
// - The instruction preceding the branch is a 32-bit non-branch instruction.
// - The target of the branch is in region 1.
//
// The linker mitigation for the fix is to redirect any branch that meets the
// erratum conditions to a patch section containing a branch to the target.
//
// As adding patch sections may move branches onto region boundaries the patch
// must iterate until no more patches are added.
//
// Example, before:
// 00000FFA func: NOP.w      // 32-bit Thumb function
// 00000FFE       B.W func   // 32-bit branch spanning 2 regions, dest in 1st.
// Example, after:
// 00000FFA func: NOP.w      // 32-bit Thumb function
// 00000FFE       B.w __CortexA8657417_00000FFE
// 00001002       2 - bytes padding
// 00001004 __CortexA8657417_00000FFE: B.w func

class elf::Patch657417Section final : public SyntheticSection {
public:
  Patch657417Section(Ctx &, InputSection *p, uint64_t off, uint32_t instr,
                     bool isARM);

  void writeTo(uint8_t *buf, size_t) override;

  // Get the virtual address of the branch instruction at patcheeOffset.
  uint64_t getBranchAddr() const;

  static bool classof(const InputSection *d) {
    return d->kind == InputSection::Synthetic && d->nameData == sectionName;
  }

  // The Section we are patching.
  const InputSection *patchee;
  // The offset of the instruction in the Patchee section we are patching.
  uint64_t patcheeOffset;
  // A label for the start of the Patch that we can use as a relocation target.
  Symbol *patchSym;
  // A decoding of the branch instruction at patcheeOffset.
  uint32_t instr;
  // True If the patch is to be written in ARM state, otherwise the patch will
  // be written in Thumb state.
  bool isARM;

private:
  static const char sectionName[];
};

const char Patch657417Section::sectionName[] = ".text.patch";

// Return true if the half-word, when taken as the first of a pair of halfwords
// is the first half of a 32-bit instruction.
// Reference from ARM Architecture Reference Manual ARMv7-A and ARMv7-R edition
// section A6.3: 32-bit Thumb instruction encoding
// |             HW1                   |               HW2                |
// | 1 1 1 | op1 (2) | op2 (7) | x (4) |op|           x (15)              |
// With op1 == 0b00, a 16-bit instruction is encoded.
//
// We test only the first halfword, looking for op != 0b00.
static bool is32bitInstruction(uint16_t hw) {
  return (hw & 0xe000) == 0xe000 && (hw & 0x1800) != 0x0000;
}

// Reference from ARM Architecture Reference Manual ARMv7-A and ARMv7-R edition
// section A6.3.4 Branches and miscellaneous control.
// |             HW1              |               HW2                |
// | 1 1 1 | 1 0 | op (7) | x (4) | 1 | op1 (3) | op2 (4) | imm8 (8) |
// op1 == 0x0 op != x111xxx | Conditional branch (Bcc.W)
// op1 == 0x1               | Branch (B.W)
// op1 == 1x0               | Branch with Link and Exchange (BLX.w)
// op1 == 1x1               | Branch with Link (BL.W)

static bool isBcc(uint32_t instr) {
  return (instr & 0xf800d000) == 0xf0008000 &&
         (instr & 0x03800000) != 0x03800000;
}

static bool isB(uint32_t instr) { return (instr & 0xf800d000) == 0xf0009000; }

static bool isBLX(uint32_t instr) { return (instr & 0xf800d000) == 0xf000c000; }

static bool isBL(uint32_t instr) { return (instr & 0xf800d000) == 0xf000d000; }

static bool is32bitBranch(uint32_t instr) {
  return isBcc(instr) || isB(instr) || isBL(instr) || isBLX(instr);
}

Patch657417Section::Patch657417Section(Ctx &ctx, InputSection *p, uint64_t off,
                                       uint32_t instr, bool isARM)
    : SyntheticSection(ctx, sectionName, SHT_PROGBITS,
                       SHF_ALLOC | SHF_EXECINSTR, 4),
      patchee(p), patcheeOffset(off), instr(instr), isARM(isARM) {
  this->parent = p->parent;
  this->size = 4;
  patchSym = addSyntheticLocal(
      ctx, ctx.saver.save("__CortexA8657417_" + utohexstr(getBranchAddr())),
      STT_FUNC, isARM ? 0 : 1, size, *this);
  addSyntheticLocal(ctx, isARM ? "$a" : "$t", STT_NOTYPE, 0, 0, *this);
}

uint64_t Patch657417Section::getBranchAddr() const {
  return patchee->getVA(patcheeOffset);
}

// Given a branch instruction instr at sourceAddr work out its destination
// address. This is only used when the branch instruction has no relocation.
static uint64_t getThumbDestAddr(Ctx &ctx, uint64_t sourceAddr,
                                 uint32_t instr) {
  uint8_t buf[4];
  write16le(buf, instr >> 16);
  write16le(buf + 2, instr & 0x0000ffff);
  int64_t offset = 0;
  if (isBcc(instr))
    ctx.target->readImplicitAddend(buf, R_ARM_THM_JUMP19, offset);
  else if (isB(instr))
    ctx.target->readImplicitAddend(buf, R_ARM_THM_JUMP24, offset);
  else
    ctx.target->readImplicitAddend(buf, R_ARM_THM_CALL, offset);
  // A BLX instruction from Thumb to Arm may have an address that is
  // not 4-byte aligned. As Arm instructions are always 4-byte aligned
  // the instruction is calculated (from Arm ARM):
  // targetAddress = Align(PC, 4) + imm32
  // where
  //   Align(x, y) = y * (x Div y)
  // which corresponds to alignDown.
  if (isBLX(instr))
    sourceAddr = alignDown(sourceAddr, 4);
  return sourceAddr + offset + 4;
}

void Patch657417Section::writeTo(uint8_t *buf, size_t) {
  // The base instruction of the patch is always a 32-bit unconditional branch.
  if (isARM)
    write32le(buf, 0xea000000);
  else
    write32le(buf, 0x9000f000);
  // If we have a relocation then apply it.
  if (!getBranchFixups(ctx, *this).empty()) {
    ctx.target->relocateAlloc(*this, buf);
    return;
  }

  // If we don't have a relocation then we must calculate and write the offset
  // ourselves.
  // Get the destination offset from the addend in the branch instruction.
  // We cannot use the instruction in the patchee section as this will have
  // been altered to point to us!
  uint64_t s = getThumbDestAddr(ctx, getBranchAddr(), instr);
  // A BLX changes the state of the branch in the patch to Arm state, which
  // has a PC Bias of 8, whereas in all other cases the branch is in Thumb
  // state with a PC Bias of 4.
  uint64_t pcBias = isBLX(instr) ? 8 : 4;
  uint64_t p = getVA(pcBias);
  ctx.target->relocateNoSym(*this, 0, buf,
                            isARM ? R_ARM_JUMP24 : R_ARM_THM_JUMP24, s - p);
}

namespace {
// The fields of lld's Relocation of a branch that the patcher reads: the
// section's relocation relIdx, or a fixup that replaces it or was added.
struct BranchRel {
  uint32_t relIdx;
  uint32_t type;
  SymRef sym;
  int64_t addend;
  // A redirection to a thunk: the relocation's own destination is in sym.
  Symbol *thunk;
};
} // namespace

static bool isThumbBranchType(uint32_t type) {
  return type == R_ARM_THM_JUMP19 || type == R_ARM_THM_JUMP24 ||
         type == R_ARM_THM_CALL;
}

// lld's search of the section's relocations for the branch at off: those of
// the input first, then those the patcher added.
static std::optional<BranchRel> findBranchRel(Ctx &ctx,
                                              const InputSection &isec,
                                              uint64_t off) {
  ArrayRef<BranchFixup> fixups = getBranchFixups(ctx, isec);
  ArrayRef<Elf_Rela> rels;
  if (isec.relSecIdx)
    rels = getRelas(isec);
  for (uint32_t i = 0, e = rels.size(); i != e; ++i) {
    const Elf_Rela &r = rels[i];
    if (r.r_offset != off || !isThumbBranchType(r.getType()))
      continue;
    auto *fx = std::partition_point(
        fixups.begin(), fixups.end(),
        [=](const BranchFixup &fx) { return fx.relIdx < i; });
    if (fx != fixups.end() && fx->relIdx == i && fx->type)
      return BranchRel{i, fx->type, fx->dest, fx->addend, fx->thunk};
    auto &f = *static_cast<const ObjFile *>(isec.file);
    uint32_t symIdx = r.getSymbol();
    SymRef dest{nullptr, &f, symIdx};
    if (symIdx >= f.getFirstGlobal())
      dest = {f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]};
    return BranchRel{i, r.getType(), dest, r.r_addend,
                     fx != fixups.end() && fx->relIdx == i ? fx->thunk
                                                           : nullptr};
  }
  for (const BranchFixup &fx : fixups)
    if (fx.relIdx >= rels.size() && fx.offset == off &&
        isThumbBranchType(fx.type))
      return BranchRel{fx.relIdx, fx.type, fx.dest, fx.addend, fx.thunk};
  return std::nullopt;
}

// lld's r->sym->getVA() + r->addend, or getPltVA() for an R_PLT_PC.
static uint64_t getBranchDest(Ctx &ctx, const BranchRel &r) {
  // A branch to a thunk is lld's R_PC with the addend -4 (Thumb PC bias).
  if (r.thunk)
    return r.thunk->getVA(ctx) - 4;
  return (isInPlt(ctx, r.sym) ? getPltVA(ctx, r.sym) : getVA(ctx, r.sym)) +
         r.addend;
}

// Given a branch instruction spanning two 4KiB regions, at offset off from the
// start of isec, return true if the destination of the branch is within the
// first of the two 4Kib regions.
static bool branchDestInFirstRegion(Ctx &ctx, const InputSection *isec,
                                    uint64_t off, uint32_t instr,
                                    const std::optional<BranchRel> &r) {
  uint64_t sourceAddr = isec->getVA(0) + off;
  assert((sourceAddr & 0xfff) == 0xffe);
  uint64_t destAddr;
  // If there is a branch relocation at the same offset we must use this to
  // find the destination address as the branch could be indirected via a thunk
  // or the PLT.
  if (r) {
    // Account for Thumb PC bias, usually cancelled to 0 by addend of -4.
    destAddr = getBranchDest(ctx, *r) + 4;
  } else {
    // If there is no relocation, we must have an intra-section branch
    // We must extract the offset from the addend manually.
    destAddr = getThumbDestAddr(ctx, sourceAddr, instr);
  }

  return (destAddr & 0xfffff000) == (sourceAddr & 0xfffff000);
}

// Return true if a branch can reach a patch section placed after isec.
// The Bcc.w instruction has a range of 1 MiB, all others have 16 MiB.
static bool patchInRange(Ctx &ctx, const InputSection *isec, uint64_t off,
                         uint32_t instr) {

  // We need the branch at source to reach a patch section placed immediately
  // after isec. As there can be more than one patch in the patch section we
  // add 0x100 as contingency to account for worst case of 1 branch every 4KiB
  // for a 1 MiB range.
  return ctx.target->inBranchRange(
      isBcc(instr) ? R_ARM_THM_JUMP19 : R_ARM_THM_JUMP24, isec->getVA(off),
      isec->getVA() + isec->size + 0x100);
}

namespace {
struct ScanResult {
  // Offset of branch within its InputSection.
  uint64_t off;
  // Cached decoding of the branch instruction.
  uint32_t instr;
  // Branch relocation at off. Will be empty if no relocation exists.
  std::optional<BranchRel> rel;
};
} // namespace

// Detect the erratum sequence, returning the offset of the branch instruction
// and a decoding of the branch. If the erratum sequence is not found then
// return an offset of 0 for the branch. 0 is a safe value to use for no patch
// as there must be at least one 32-bit non-branch instruction before the
// branch so the minimum offset for a patch is 4.
static ScanResult scanCortexA8Errata657417(Ctx &ctx, InputSection *isec,
                                           ArrayRef<uint8_t> content,
                                           uint64_t &off, uint64_t limit) {
  uint64_t isecAddr = isec->getVA(0);
  // Advance Off so that (isecAddr + off) modulo 0x1000 is at least 0xffa. We
  // need to check for a 32-bit instruction immediately before a 32-bit branch
  // at 0xffe modulo 0x1000.
  off = alignToPowerOf2(isecAddr + off - 0xffa, 0x1000) + 0xffa - isecAddr;
  if (off >= limit || limit - off < 8) {
    // Need at least 2 4-byte sized instructions to trigger erratum.
    off = limit;
    return {0, 0, std::nullopt};
  }

  ScanResult scanRes = {0, 0, std::nullopt};
  // ARMv7-A Thumb 32-bit instructions are encoded 2 consecutive
  // little-endian halfwords.
  const uint8_t *instBuf = content.data() + off;
  uint16_t hw11 = read16le(instBuf);
  uint16_t hw12 = read16le(instBuf + 2);
  uint16_t hw21 = read16le(instBuf + 4);
  uint16_t hw22 = read16le(instBuf + 6);
  if (is32bitInstruction(hw11) && is32bitInstruction(hw21)) {
    uint32_t instr1 = (hw11 << 16) | hw12;
    uint32_t instr2 = (hw21 << 16) | hw22;
    if (!is32bitBranch(instr1) && is32bitBranch(instr2)) {
      // Find a relocation for the branch if it exists. This will be used
      // to determine the target.
      uint64_t branchOff = off + 4;
      scanRes.rel = findBranchRel(ctx, *isec, branchOff);
      if (branchDestInFirstRegion(ctx, isec, branchOff, instr2, scanRes.rel)) {
        if (patchInRange(ctx, isec, branchOff, instr2)) {
          scanRes.off = branchOff;
          scanRes.instr = instr2;
        } else {
          Warn(ctx) << isec->file
                    << ": skipping cortex-a8 657417 erratum sequence, section "
                    << isec->name() << " is too large to patch";
        }
      }
    }
  }
  off += 0x1000;
  return scanRes;
}

void ARMErr657417Patcher::init() {
  // The Arm ABI permits a mix of ARM, Thumb and Data in the same
  // InputSection. We must only scan Thumb instructions to avoid false
  // matches. We use the mapping symbols in the InputObjects to identify this
  // data, caching the results in sectionMap so we don't have to recalculate
  // it each pass.

  // The ABI Section 4.5.5 Mapping symbols; defines local symbols that describe
  // half open intervals [Symbol Value, Next Symbol Value) of code and data
  // within sections. If there is no next symbol then the half open interval is
  // [Symbol Value, End of section). The type, code or data, is determined by
  // the mapping symbol name, $a for Arm code, $t for Thumb code, $d for data.
  //
  // For each InputSection make sure the mapping symbols are in sorted in
  // ascending order and are in alternating Thumb, non-Thumb order.
  for (auto &kv : getArmMappingSymbols(ctx)) {
    SmallVector<MapSym, 0> &mapSyms = sectionMap[kv.first];
    for (ArmMappingSymbol sym : kv.second)
      mapSyms.push_back({sym.value, sym.state == CodeState::Thumb});
    normalizeMapSyms(mapSyms);
  }
  initialized = true;
}

// Given a branch instruction described by ScanRes redirect it to a patch
// section containing an unconditional branch instruction to the target.
// Ensure that this patch section is 4-byte aligned so that the branch cannot
// span two 4 KiB regions. Place the patch section so that it is always after
// isec so the branch we are patching always goes forwards.
static void implementPatch(Ctx &ctx, const ScanResult &sr, InputSection *isec,
                           std::vector<Patch657417Section *> &patches) {
  Log(ctx) << "detected cortex-a8-657419 erratum sequence starting at "
           << utohexstr(isec->getVA(sr.off)) << " in unpatched output";
  if (!ctx.branchFixups)
    ctx.branchFixups = new BranchFixups;
  Patch657417Section *psec;
  // We have two cases to deal with.
  // Case 1. There is a relocation at patcheeOffset to a symbol. The
  // unconditional branch in the patch must have a relocation so that any
  // further redirection via the PLT or a Thunk happens as normal. At
  // patcheeOffset we redirect the existing relocation to a Symbol defined at
  // the start of the patch section.
  //
  // Case 2. There is no relocation at patcheeOffset. We are unlikely to have
  // a symbol that we can use as a target for a relocation in the patch section.
  // Luckily we know that the destination cannot be indirected via the PLT or
  // a Thunk so we can just write the destination directly.
  if (sr.rel) {
    // Case 1. We have an existing relocation to redirect to patch and a
    // Symbol target.

    // Create a branch relocation for the unconditional branch in the patch.
    // This can be redirected via the PLT or Thunks.
    const BranchRel &rel = *sr.rel;
    uint32_t patchRelType = R_ARM_THM_JUMP24;
    int64_t patchRelAddend = rel.addend;
    bool destIsARM = false;
    if (isBL(sr.instr) || isBLX(sr.instr)) {
      // The final target of the branch may be ARM or Thumb, if the target
      // is ARM then we write the patch in ARM state to avoid a state change
      // Thunk from the patch to the target.
      uint64_t dstSymAddr = rel.thunk ? rel.thunk->getVA(ctx)
                            : isInPlt(ctx, rel.sym) ? getPltVA(ctx, rel.sym)
                                                    : getVA(ctx, rel.sym);
      destIsARM = (dstSymAddr & 1) == 0;
    }
    psec = make<Patch657417Section>(ctx, isec, sr.off, sr.instr, destIsARM);
    if (destIsARM) {
      // The patch will be in ARM state. Use an ARM relocation and account for
      // the larger ARM PC-bias of 8 rather than Thumb's 4.
      patchRelType = R_ARM_JUMP24;
      patchRelAddend -= 4;
    }
    // Through a thunk, the patch's branch goes where the thunk goes, with the
    // original addend, if the thunk becomes unreachable.
    ctx.branchFixups->map[psec] = {
        {0, patchRelType, 0, rel.sym, rel.thunk ? rel.addend : patchRelAddend,
         rel.thunk}};
    // Redirect the existing branch relocation to the patch.
    SmallVector<BranchFixup, 0> &fixups = ctx.branchFixups->map[isec];
    BranchFixup toPatch{rel.relIdx, rel.type, sr.off, {psec->patchSym}, -4,
                        nullptr};
    auto it = std::partition_point(
        fixups.begin(), fixups.end(),
        [&](const BranchFixup &fx) { return fx.relIdx < rel.relIdx; });
    if (it != fixups.end() && it->relIdx == rel.relIdx)
      *it = toPatch;
    else
      fixups.insert(it, toPatch);
  } else {
    // Case 2. We do not have a relocation to the patch. Add a relocation of the
    // appropriate type to the patch at patcheeOffset.

    // The destination is ARM if we have a BLX.
    psec =
        make<Patch657417Section>(ctx, isec, sr.off, sr.instr, isBLX(sr.instr));
    uint32_t type;
    if (isBcc(sr.instr))
      type = R_ARM_THM_JUMP19;
    else if (isB(sr.instr))
      type = R_ARM_THM_JUMP24;
    else
      type = R_ARM_THM_CALL;
    // Behind the section's relocations and the branches added before.
    SmallVector<BranchFixup, 0> &fixups = ctx.branchFixups->map[isec];
    uint32_t relIdx = isec->relSecIdx ? getRelas(*isec).size() : 0;
    if (!fixups.empty())
      relIdx = std::max(relIdx, fixups.back().relIdx + 1);
    fixups.push_back({relIdx, type, sr.off, {psec->patchSym}, -4, nullptr});
  }
  patches.push_back(psec);
}

// Scan all the instructions in InputSectionDescription, for each instance of
// the erratum sequence create a Patch657417Section. We return the list of
// Patch657417Sections that need to be applied to the InputSectionDescription.
std::vector<Patch657417Section *>
ARMErr657417Patcher::patchInputSectionDescription(LayoutCommand &isd) {
  std::vector<Patch657417Section *> patches;
  for (InputSection *isec : isd.sections) {
    // LLD doesn't use the erratum sequence in SyntheticSections.
    if (isec->kind != InputSection::Regular)
      continue;
    // Use sectionMap to make sure we only scan Thumb code and not Arm or inline
    // data. We have already sorted mapSyms in ascending order and removed
    // consecutive mapping symbols of the same type. Our range of executable
    // instructions to scan is therefore [thumbSym->value, nonThumbSym->value)
    // or [thumbSym->value, section size).
    auto it = sectionMap.find(isec);
    if (it == sectionMap.end())
      continue;
    ArrayRef<MapSym> mapSyms = it->second;
    ArrayRef<uint8_t> content = isec->content();
    for (size_t thumbSym = 0; thumbSym < mapSyms.size(); thumbSym += 2) {
      size_t nonThumbSym = thumbSym + 1;
      uint64_t off = mapSyms[thumbSym].value;
      uint64_t limit = content.size();
      if (nonThumbSym != mapSyms.size())
        limit = std::min(limit, mapSyms[nonThumbSym].value);

      while (off < limit) {
        ScanResult sr = scanCortexA8Errata657417(ctx, isec, content, off, limit);
        if (sr.off)
          implementPatch(ctx, sr, isec, patches);
      }
    }
  }
  return patches;
}

bool ARMErr657417Patcher::createFixes() {
  if (!initialized)
    init();

  bool addressesChanged = false;
  for (OutputSection *os : ctx.outputSections) {
    if (!(os->flags & SHF_ALLOC) || !(os->flags & SHF_EXECINSTR))
      continue;
    for (LayoutCommand &isd : os->commands)
      if (isd.isInput()) {
        std::vector<Patch657417Section *> patches =
            patchInputSectionDescription(isd);
        if (!patches.empty()) {
          insertPatches<Patch657417Section,
                        &Patch657417Section::getBranchAddr>(
              isd, patches, 0x100000 - 0x7500);
          addressesChanged = true;
        }
      }
  }
  return addressesChanged;
}
