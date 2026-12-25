//===- Thunks.cpp - port of lld/ELF/Thunks.cpp and lld's ThunkCreator -----===//

// lld's ThunkCreator (Relocations.cpp), ThunkSection (SyntheticSections.cpp)
// and the AArch64, ARM, PPC32 and PPC64 thunks (Thunks.cpp).

#include "Thunks.h"
#include "LinkerScript.h"
#include "Relocations.h"
#include "Support/Parallel.h"
#include "Symbols.h"
#include "Target.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

const BranchFixup *elf::findFixup(ArrayRef<BranchFixup> fixups,
                                  uint32_t relIdx) {
  const BranchFixup *it = std::partition_point(
      fixups.begin(), fixups.end(),
      [=](const BranchFixup &fx) { return fx.relIdx < relIdx; });
  return it != fixups.end() && it->relIdx == relIdx ? it : nullptr;
}

BranchFixup elf::getRecord(Ctx &ctx, const InputSection &sec,
                           uint32_t relIdx) {
  if (const BranchFixup *fx = findFixup(getBranchFixups(ctx, sec), relIdx))
    return *fx;
  const Elf_Rela &r = getRelas(sec)[relIdx];
  auto &f = *static_cast<const ObjFile *>(sec.file);
  return {relIdx, r.getType(), r.r_offset, SymRef(f, r.getSymbol()),
          r.r_addend};
}

void elf::setFixup(SmallVector<BranchFixup, 0> &fixups,
                   const BranchFixup &fx) {
  auto it = std::partition_point(
      fixups.begin(), fixups.end(),
      [&](const BranchFixup &o) { return o.relIdx < fx.relIdx; });
  if (it != fixups.end() && it->relIdx == fx.relIdx)
    *it = fx;
  else
    fixups.insert(it, fx);
}

void elf::setFixup(Ctx &ctx, const InputSection &sec, const BranchFixup &fx) {
  if (!ctx.branchFixups)
    ctx.branchFixups = new BranchFixups;
  setFixup(ctx.branchFixups->map[&sec], fx);
}

uint32_t elf::getAddedFixupIdx(Ctx &ctx, const InputSection &sec) {
  uint32_t relIdx = sec.relsOrRelas().size();
  ArrayRef<BranchFixup> fixups = getBranchFixups(ctx, sec);
  return fixups.empty() ? relIdx : std::max(relIdx, fixups.back().relIdx + 1);
}

namespace lld::elf {
// A range extension or ARM interworking thunk, an AArch64 BTI landing pad or a
// PowerPC call stub. Short (a B, a BTI falling through) while that reaches.
struct Thunk {
  enum Kind : uint8_t {
    ABSLong,
    ABSXOLong,
    ADRP,
    BTILandingPad,
    // lld's PPC64 call stubs, of a fixed size.
    PPC64PltCallStub,
    PPC64R12SetupStub,
    PPC64R2SaveStub,
    // lld's PPC64PILongBranchThunk and PPC64PDLongBranchThunk.
    PPC64LongBranch,
    // lld's ARMThunk classes: short is a B to an ARM destination.
    ARMV7ABSLong,
    ARMV7PILong,
    ARMV5LongLdrPc,
    ARMV4PILongBX,
    ARMV4PILong,
    ARMV4ABSLongBX,
    // lld's ThumbThunk classes: short is a B.W to a Thumb destination.
    ThumbV7ABSLong,
    ThumbV7PILong,
    ThumbV6MABSLong,
    ThumbV6MABSXOLong,
    ThumbV6MPILong,
    ThumbV4PILongBX,
    ThumbV4PILong,
    ThumbV4ABSLongBX,
    ThumbV4ABSLong,
    // lld's PPC32PltCallStub and PPC32LongThunk.
    PPC32PltCallStub,
    PPC32LongThunk,
  };

  Thunk(Ctx &ctx, const SymRef &d, int64_t a, Kind kind, bool mayNeedLandingPad)
      : ctx(ctx), destination(d), addend(a), kind(kind),
        mayNeedLandingPad(mayNeedLandingPad) {
    // lld's thunkAccessed: a PLT entry reached through a thunk needs a BTI.
    if (Symbol *sym = d.global())
      sym->setFlags(THUNK_ACCESSED);
    if (isThumb())
      alignment = 2;
    else if (kind == PPC64R12SetupStub || kind == PPC64R2SaveStub)
      alignment = 16;
  }

  bool isARM() const { return kind >= ARMV7ABSLong && kind < ThumbV7ABSLong; }
  bool isThumb() const {
    return kind >= ThumbV7ABSLong && kind <= ThumbV4ABSLong;
  }
  bool isPPC64() const {
    return kind >= PPC64PltCallStub && kind <= PPC64LongBranch;
  }
  bool isPPC32() const { return kind >= PPC32PltCallStub; }
  uint32_t size();
  void writeTo(uint8_t *buf);
  void writeARMLong(uint8_t *buf);
  void writePPC32(uint8_t *buf);
  void writePPC64(uint8_t *buf);
  void addSymbols();
  bool getMayUseShortThunk();
  bool getARMMayUseShortThunk();
  // lld's isCompatibleWith: a branch of `type` and `addend` in `isec` may
  // reuse this thunk.
  bool isCompatibleWith(const InputSection &isec, uint32_t type,
                        int64_t addend) const;
  bool needsSyntheticLandingPad() {
    return mayNeedLandingPad && !getMayUseShortThunk();
  }
  void addSymbol(StringRef name, uint8_t type, uint64_t value) {
    syms.push_back(
        addSyntheticLocal(ctx, name, type, value + offset, /*size=*/0, *tsec));
  }
  void setOffset(uint64_t newOffset) {
    for (Symbol *d : syms)
      d->value = d->value - offset + newOffset;
    offset = newOffset;
  }
  uint64_t getDestVA() const {
    return destination.isInPlt(ctx) ? destination.getPltVA(ctx)
                                    : destination.getVA(ctx, addend);
  }
  Symbol *getThunkTargetSym() const { return syms[0]; }

  Ctx &ctx;
  SymRef destination;
  int64_t addend;
  // The landing pad a long thunk branches to if mayNeedLandingPad.
  Symbol *landingPad = nullptr;
  // The thunk's symbol, then its mapping symbols.
  SmallVector<Symbol *, 3> syms;
  // The section the thunk is in; its offset there.
  ThunkSection *tsec = nullptr;
  // PPC32PltCallStub: the file of the call site, whose .got2 r30 may point to.
  const InputFile *file = nullptr;
  uint64_t offset = 0;
  uint32_t alignment = 4;
  Kind kind;
  // BTI is on and the destination is not a BTI landing pad.
  bool mayNeedLandingPad;
  bool mayUseShortThunk = true;
  // PPC64R12SetupStub: the destination's PLT entry (__plt_pcrel_).
  bool gotPlt = false;
};
} // namespace lld::elf

namespace {
struct KindInfo {
  // Of the name of the thunk's symbol.
  const char *prefix;
  uint8_t longSize;
  // Where the long form has a $d; 0 if it has none.
  uint8_t dataOff = 0;
  // Where the long form of a Thumb thunk switches to ARM; 0 if it does not.
  uint8_t armOff = 0;
};
} // namespace

// Indexed by Thunk::Kind, without PPC32's.
static constexpr KindInfo kinds[] = {
    {"__AArch64AbsLongThunk_", 16, 8},
    {"__AArch64AbsXOLongThunk_", 20},
    {"__AArch64ADRPThunk_", 12},
    {"__AArch64BTIThunk_", 8},
    {"__plt_", 20},
    {"__gep_setup_", 32},
    {"__toc_save_", 32},
    {"__long_branch_", 32},
    {"__ARMv7ABSLongThunk_", 12},
    {"__ARMV7PILongThunk_", 16},
    {"__ARMv5LongLdrPcThunk_", 8, 4},
    {"__ARMv4PILongBXThunk_", 16, 12},
    {"__ARMv4PILongThunk_", 12, 8},
    {"__ARMv4ABSLongBXThunk_", 12, 8},
    {"__Thumbv7ABSLongThunk_", 10},
    {"__ThumbV7PILongThunk_", 12},
    {"__Thumbv6MABSLongThunk_", 12, 8},
    {"__Thumbv6MABSXOLongThunk_", 20},
    {"__Thumbv6MPILongThunk_", 16, 12},
    {"__Thumbv4PILongBXThunk_", 16, 12, 4},
    {"__Thumbv4PILongThunk_", 20, 16, 4},
    {"__Thumbv4ABSLongBXThunk_", 12, 8, 4},
    {"__Thumbv4ABSLongThunk_", 16, 12, 4},
};

uint32_t Thunk::size() {
  if (isPPC32())
    return kind == PPC32LongThunk && ctx.arg.isPic ? 32 : 16;
  if (isPPC64() && kind != PPC64R2SaveStub)
    return kinds[kind].longSize;
  if (getMayUseShortThunk())
    return isPPC64() ? 8 : 4;
  return kinds[kind].longSize;
}

bool Thunk::getMayUseShortThunk() {
  if (!mayUseShortThunk)
    return false;
  if (isARM() || isThumb())
    return getARMMayUseShortThunk();
  uint64_t p = getThunkTargetSym()->getVA(ctx);
  // PPC64R2SaveStub: the b after its std; once long, it stays long.
  if (kind == PPC64R2SaveStub)
    return mayUseShortThunk = isInt<26>(destination.getVA(ctx, 0) - (p + 4));
  if (kind == BTILandingPad) {
    // If the target is the following instruction then we can fall
    // through without the indirect branch.
    uint64_t s = destination.getVA(ctx, addend);
    // This function is called before addresses are stable.  We need to
    // work out the range from the thunk to the next section but the
    // address of the start of the next section depends on the size of
    // the thunks in the previous pass.  s - p + offset == 0 represents
    // the first pass where the Thunk and following section are assigned
    // the same offset.  s - p <= 4 is the last Thunk in the Thunk
    // Section.
    return mayUseShortThunk = s - p + offset == 0 || s - p <= 4;
  }
  mayUseShortThunk = isInt<28>(getDestVA() - p);
  if (!mayUseShortThunk && kind == ABSLong) {
    addSymbol("$d", STT_NOTYPE, kinds[kind].dataOff);
    // The ldr in the long Thunk requires 8-byte alignment when
    // unaligned accesses are disabled.
    alignment = 8;
  }
  return mayUseShortThunk;
}

void Thunk::addSymbols() {
  if (kind == PPC32PltCallStub) {
    std::string name = utohexstr(addend, /*lowerCase=*/true);
    if (name.size() < 8)
      name.insert(0, 8 - name.size(), '0');
    if (!ctx.arg.isPic)
      name += ".plt_call32.";
    else if (addend >= 0x8000)
      name += ".got2.plt_pic32.";
    else
      name += ".plt_pic32.";
    name += destination.getName();
    addSymbol(ctx.saver.save(name), STT_FUNC, 0);
    return;
  }
  if (kind == PPC32LongThunk) {
    addSymbol(ctx.saver.save("__LongThunk_" + destination.getName()), STT_FUNC,
              0);
    return;
  }
  if (isPPC64()) {
    const char *pre = gotPlt ? "__plt_pcrel_" : kinds[kind].prefix;
    addSymbol(ctx.saver.save(pre + destination.getName()), STT_FUNC, 0);
    // lld's needsTocRestore: the call needs a nop to restore r2 into.
    if (kind == PPC64PltCallStub || kind == PPC64R2SaveStub)
      syms[0]->archSpecificBit = true;
    if (kind == PPC64PltCallStub)
      syms[0]->file = const_cast<InputFile *>(destination.getFile());
    return;
  }
  addSymbol(ctx.saver.save(kinds[kind].prefix + destination.getName()),
            STT_FUNC, isThumb());
  addSymbol(isThumb() ? "$t" : isARM() ? "$a" : "$x", STT_NOTYPE, 0);
  // As lld, only the kinds that have a $d when long decide their form here.
  if (kinds[kind].dataOff)
    (void)getMayUseShortThunk();
}

// ARM Target Thunks
static uint64_t getARMThunkDestVA(Ctx &ctx, const SymRef &s) {
  uint64_t v = s.isInPlt(ctx) ? s.getPltVA(ctx) : s.getVA(ctx, 0);
  return SignExtend64(v, 32);
}

// lld's ARMThunk and ThumbThunk::getMayUseShortThunk: whether a B in the
// thunk's state reaches the destination, which must be in that state too.
bool Thunk::getARMMayUseShortThunk() {
  const uint64_t s = getARMThunkDestVA(ctx, destination);
  const uint64_t p = getThunkTargetSym()->getVA(ctx);
  if (isARM())
    mayUseShortThunk = !(s & 1) && isInt<26>(s - p - 8);
  else
    // To use a short thunk the destination must be Thumb and the target must
    // have the wide branch instruction B.w. This instruction is included when
    // Thumb 2 is present, or in v8-M (and above) baseline architectures.
    // armJ1J2BranchEncoding is available in all architectures with a profile
    // and the one v6 CPU that implements Thumb 2 (Arm1156t2-s).
    // Movt and Movw instructions require Thumb 2 or v8-M baseline.
    mayUseShortThunk = (s & 1) && ctx.arg.armJ1J2BranchEncoding &&
                       ctx.arg.armHasMovtMovw && isInt<25>(s - (p & ~1) - 4);
  if (!mayUseShortThunk) {
    // lld's addLongMapSyms.
    if (uint8_t off = kinds[kind].armOff)
      addSymbol("$a", STT_NOTYPE, off);
    if (uint8_t off = kinds[kind].dataOff)
      addSymbol("$d", STT_NOTYPE, off);
  }
  return mayUseShortThunk;
}

bool Thunk::isCompatibleWith(const InputSection &isec, uint32_t type,
                             int64_t addend) const {
  if (kind == PPC32PltCallStub)
    return !ctx.arg.isPic || (isec.file == file && addend == this->addend);
  if (kind == PPC64R12SetupStub)
    return type == R_PPC64_REL24_NOTOC;
  if (isPPC64())
    return type == R_PPC64_REL24 || type == R_PPC64_REL14;
  if (isARM()) {
    // v4T does not have BLX, so also deny R_ARM_THM_CALL
    if (!ctx.arg.armHasBlx && type == R_ARM_THM_CALL)
      return false;
    // Thumb branch relocations can't use BLX
    return type != R_ARM_THM_JUMP19 && type != R_ARM_THM_JUMP24;
  }
  if (isThumb()) {
    // v4T does not have BLX, so also deny R_ARM_CALL
    if (!ctx.arg.armHasBlx && type == R_ARM_CALL)
      return false;
    // ARM branch relocations can't use BLX
    return type != R_ARM_JUMP24 && type != R_ARM_PC24 && type != R_ARM_PLT32;
  }
  return true;
}

void Thunk::writeARMLong(uint8_t *buf) {
  const TargetInfo &target = *ctx.target;
  auto reloc = [&](uint64_t off, uint32_t type, uint64_t val) {
    target.relocateNoSym(*tsec, offset + off, buf + off, type, val);
  };
  uint64_t s = getARMThunkDestVA(ctx, destination);
  uint64_t p = getThunkTargetSym()->getVA(ctx) & ~uint64_t(1);
  switch (kind) {
  case ARMV7ABSLong:
    write32(ctx, buf + 0, 0xe300c000); // movw ip,:lower16:S
    write32(ctx, buf + 4, 0xe340c000); // movt ip,:upper16:S
    write32(ctx, buf + 8, 0xe12fff1c); // bx   ip
    reloc(0, R_ARM_MOVW_ABS_NC, s);
    reloc(4, R_ARM_MOVT_ABS, s);
    break;
  case ARMV7PILong:
    write32(ctx, buf + 0,
            0xe30fcff0); // P:  movw ip,:lower16:S - (P + (L1-P) + 8)
    write32(ctx, buf + 4,
            0xe340c000); //     movt ip,:upper16:S - (P + (L1-P) + 8)
    write32(ctx, buf + 8, 0xe08cc00f);  // L1: add  ip, ip, pc
    write32(ctx, buf + 12, 0xe12fff1c); //     bx   ip
    reloc(0, R_ARM_MOVW_PREL_NC, s - p - 16);
    reloc(4, R_ARM_MOVT_PREL, s - p - 16);
    break;
  case ThumbV7ABSLong:
    write16(ctx, buf + 0, 0xf240); // movw ip, :lower16:S
    write16(ctx, buf + 2, 0x0c00);
    write16(ctx, buf + 4, 0xf2c0); // movt ip, :upper16:S
    write16(ctx, buf + 6, 0x0c00);
    write16(ctx, buf + 8, 0x4760); // bx   ip
    reloc(0, R_ARM_THM_MOVW_ABS_NC, s);
    reloc(4, R_ARM_THM_MOVT_ABS, s);
    break;
  case ThumbV7PILong:
    write16(ctx, buf + 0, 0xf64f); // P:  movw ip,:lower16:S - (P + (L1-P) + 4)
    write16(ctx, buf + 2, 0x7cf4);
    write16(ctx, buf + 4, 0xf2c0); //     movt ip,:upper16:S - (P + (L1-P) + 4)
    write16(ctx, buf + 6, 0x0c00);
    write16(ctx, buf + 8, 0x44fc);  // L1: add  ip, pc
    write16(ctx, buf + 10, 0x4760); //     bx   ip
    reloc(0, R_ARM_THM_MOVW_PREL_NC, s - p - 12);
    reloc(4, R_ARM_THM_MOVT_PREL, s - p - 12);
    break;
  case ThumbV6MABSLong:
    // Most Thumb instructions cannot access the high registers r8 - r15. As
    // the only register we can corrupt is r12 we must instead spill a low
    // register to the stack to use as a scratch register. We push r1 even
    // though we don't need to get some space to use for the return address.
    write16(ctx, buf + 0, 0xb403); // push {r0, r1} ; Obtain scratch registers
    write16(ctx, buf + 2, 0x4801); // ldr r0, [pc, #4] ; L1
    write16(ctx, buf + 4, 0x9001); // str r0, [sp, #4] ; SP + 4 = S
    write16(ctx, buf + 6, 0xbd01); // pop {r0, pc} ; restore r0 and branch
    write32(ctx, buf + 8, 0x00000000); // L1: .word S
    reloc(8, R_ARM_ABS32, s);
    break;
  case ThumbV6MABSXOLong:
    write16(ctx, buf + 0, 0xb403);  // push {r0, r1} ; Obtain scratch registers
    write16(ctx, buf + 2, 0x2000);  // movs r0, :upper8_15:S
    write16(ctx, buf + 4, 0x0200);  // lsls r0, r0, #8
    write16(ctx, buf + 6, 0x3000);  // adds r0, :upper0_7:S
    write16(ctx, buf + 8, 0x0200);  // lsls r0, r0, #8
    write16(ctx, buf + 10, 0x3000); // adds r0, :lower8_15:S
    write16(ctx, buf + 12, 0x0200); // lsls r0, r0, #8
    write16(ctx, buf + 14, 0x3000); // adds r0, :lower0_7:S
    write16(ctx, buf + 16, 0x9001); // str r0, [sp, #4] ; SP + 4 = S
    write16(ctx, buf + 18, 0xbd01); // pop {r0, pc} ; restore r0 and branch
    reloc(2, R_ARM_THM_ALU_ABS_G3, s);
    reloc(6, R_ARM_THM_ALU_ABS_G2_NC, s);
    reloc(10, R_ARM_THM_ALU_ABS_G1_NC, s);
    reloc(14, R_ARM_THM_ALU_ABS_G0_NC, s);
    break;
  case ThumbV6MPILong:
    write16(ctx, buf + 0, 0xb401);  // P:  push {r0}        ; scratch register
    write16(ctx, buf + 2, 0x4802);  //     ldr r0, [pc, #8] ; L2
    write16(ctx, buf + 4, 0x4684);  //     mov ip, r0       ; high to low
    write16(ctx, buf + 6, 0xbc01);  //     pop {r0}         ; restore scratch
    write16(ctx, buf + 8, 0x44e7);  // L1: add pc, ip       ; transfer control
    write16(ctx, buf + 10, 0x46c0); //     nop              ; pad to 4 bytes
    write32(ctx, buf + 12, 0x00000000); // L2: .word S - (P + (L1 - P) + 4)
    reloc(12, R_ARM_REL32, s - p - 12);
    break;
  case ARMV5LongLdrPc:
    write32(ctx, buf + 0, 0xe51ff004); // ldr pc, [pc,#-4] ; L1
    write32(ctx, buf + 4, 0x00000000); // L1: .word S
    reloc(4, R_ARM_ABS32, s);
    break;
  case ARMV4ABSLongBX:
    write32(ctx, buf + 0, 0xe59fc000); // ldr r12, [pc] ; L1
    write32(ctx, buf + 4, 0xe12fff1c); // bx r12
    write32(ctx, buf + 8, 0x00000000); // L1: .word S
    reloc(8, R_ARM_ABS32, s);
    break;
  case ThumbV4ABSLongBX:
    write16(ctx, buf + 0, 0x4778);     // bx pc
    write16(ctx, buf + 2, 0xe7fd);     // b #-6 ; Arm recommended sequence
    write32(ctx, buf + 4, 0xe51ff004); // ldr pc, [pc, #-4] ; L1
    write32(ctx, buf + 8, 0x00000000); // L1: .word S
    reloc(8, R_ARM_ABS32, s);
    break;
  case ThumbV4ABSLong:
    write16(ctx, buf + 0, 0x4778);      // bx pc
    write16(ctx, buf + 2, 0xe7fd);      // b #-6 ; Arm recommended sequence
    write32(ctx, buf + 4, 0xe59fc000);  // ldr r12, [pc] ; L1
    write32(ctx, buf + 8, 0xe12fff1c);  // bx r12
    write32(ctx, buf + 12, 0x00000000); // L1: .word S
    reloc(12, R_ARM_ABS32, s);
    break;
  case ARMV4PILongBX:
    write32(ctx, buf + 0, 0xe59fc004);  // P:  ldr ip, [pc,#4] ; L2
    write32(ctx, buf + 4, 0xe08fc00c);  // L1: add ip, pc, ip
    write32(ctx, buf + 8, 0xe12fff1c);  //     bx ip
    write32(ctx, buf + 12, 0x00000000); // L2: .word S - (P + (L1 - P) + 8)
    reloc(12, R_ARM_REL32, s - p - 12);
    break;
  case ARMV4PILong:
    write32(ctx, buf + 0, 0xe59fc000); // P:  ldr ip, [pc] ; L2
    write32(ctx, buf + 4, 0xe08ff00c); // L1: add pc, pc, r12
    write32(ctx, buf + 8, 0x00000000); // L2: .word S - (P + (L1 - P) + 8)
    reloc(8, R_ARM_REL32, s - p - 12);
    break;
  case ThumbV4PILongBX:
    write16(ctx, buf + 0, 0x4778);      // P:  bx pc
    write16(ctx, buf + 2, 0xe7fd);      //     b #-6 ; Arm recommended sequence
    write32(ctx, buf + 4, 0xe59fc000);  //     ldr r12, [pc] ; L2
    write32(ctx, buf + 8, 0xe08cf00f);  // L1: add pc, r12, pc
    write32(ctx, buf + 12, 0x00000000); // L2: .word S - (P + (L1 - P) + 8)
    reloc(12, R_ARM_REL32, s - p - 16);
    break;
  case ThumbV4PILong:
    write16(ctx, buf + 0, 0x4778);      // P:  bx pc
    write16(ctx, buf + 2, 0xe7fd);      //     b #-6 ; Arm recommended sequence
    write32(ctx, buf + 4, 0xe59fc004);  //     ldr ip, [pc,#4] ; L2
    write32(ctx, buf + 8, 0xe08fc00c);  // L1: add ip, pc, ip
    write32(ctx, buf + 12, 0xe12fff1c); //     bx ip
    write32(ctx, buf + 16, 0x00000000); // L2: .word S - (P + (L1 - P) + 8)
    reloc(16, R_ARM_REL32, s - p - 16);
    break;
  default:
    llvm_unreachable("not an ARM thunk");
  }
}

// The .got.plt (.plt) slot of a PLT entry, or the .igot.plt slot of an
// ifunc.
static uint64_t getGotPltVA(Ctx &ctx, const SymRef &s) {
  if (Symbol *sym = s.global())
    return sym->getGotPltVA(ctx);
  return ctx.in.igotPlt->getVA() +
         getAux(*s.localFile(), s.localIdx()).pltIdx * ctx.target->gotEntrySize;
}

// lld's PPC32PltCallStub::writeTo and PPC32LongThunk::writeTo.
void Thunk::writePPC32(uint8_t *buf) {
  uint64_t p = getThunkTargetSym()->getVA(ctx);
  if (kind == PPC32PltCallStub) {
    writePPC32PltCallStub(ctx, buf, p, getGotPltVA(ctx, destination), file,
                          addend);
    return;
  }
  auto ha = [](uint32_t v) -> uint16_t { return (v + 0x8000) >> 16; };
  auto lo = [](uint32_t v) -> uint16_t { return v; };
  uint32_t d = destination.getVA(ctx, addend);
  if (ctx.arg.isPic) {
    uint32_t off = d - (p + 8);
    write32(ctx, buf + 0, 0x7c0802a6);            // mflr r12,0
    write32(ctx, buf + 4, 0x429f0005);            // bcl r20,r31,.+4
    write32(ctx, buf + 8, 0x7d8802a6);            // mtctr r12
    write32(ctx, buf + 12, 0x3d8c0000 | ha(off)); // addis r12,r12,off@ha
    write32(ctx, buf + 16, 0x398c0000 | lo(off)); // addi r12,r12,off@l
    write32(ctx, buf + 20, 0x7c0803a6);           // mtlr r0
    buf += 24;
  } else {
    write32(ctx, buf + 0, 0x3d800000 | ha(d)); // lis r12,d@ha
    write32(ctx, buf + 4, 0x398c0000 | lo(d)); // addi r12,r12,d@l
    buf += 8;
  }
  write32(ctx, buf + 0, 0x7d8903a6); // mtctr r12
  write32(ctx, buf + 4, 0x4e800420); // bctr
}

void Thunk::writeTo(uint8_t *buf) {
  const TargetInfo &target = *ctx.target;
  if (isPPC32())
    return writePPC32(buf);
  if (isPPC64())
    return writePPC64(buf);
  if (isARM() || isThumb()) {
    if (!getMayUseShortThunk())
      return writeARMLong(buf);
    uint64_t s = getARMThunkDestVA(ctx, destination);
    uint64_t p = getThunkTargetSym()->getVA(ctx);
    if (isARM()) {
      write32(ctx, buf, 0xea000000); // b S
      target.relocateNoSym(*tsec, offset, buf, R_ARM_JUMP24, s - p - 8);
    } else {
      write16(ctx, buf + 0, 0xf000); // b.w S
      write16(ctx, buf + 2, 0xb000);
      target.relocateNoSym(*tsec, offset, buf, R_ARM_THM_JUMP24, s - p - 4);
    }
    return;
  }
  uint64_t p = getThunkTargetSym()->getVA(ctx);
  if (kind == BTILandingPad) {
    write32(ctx, buf, 0xd503245f); // BTI c, in lld's byte order
    // A short one falls through to the destination in the following section.
    if (!getMayUseShortThunk()) {
      write32(ctx, buf + 4, 0x14000000); // B S
      target.relocateNoSym(*tsec, offset + 4, buf + 4, R_AARCH64_CALL26,
                           destination.getVA(ctx, addend) - (p + 4));
    }
    return;
  }
  if (getMayUseShortThunk()) {
    // As lld, in the output's byte order: aarch64_be gets a broken branch.
    write32(ctx, buf, 0x14000000); // b S
    target.relocateNoSym(*tsec, offset, buf, R_AARCH64_CALL26, getDestVA() - p);
    return;
  }
  // If mayNeedLandingPad is true then destination is an
  // AArch64BTILandingPadThunk that defines landingPad.
  assert(!mayNeedLandingPad || landingPad != nullptr);
  uint64_t s = mayNeedLandingPad ? landingPad->getVA(ctx, 0) : getDestVA();
  switch (kind) {
  case ABSLong: {
    const uint8_t data[] = {
        0x50, 0x00, 0x00, 0x58, //     ldr x16, L0
        0x00, 0x02, 0x1f, 0xd6, //     br  x16
        0x00, 0x00, 0x00, 0x00, // L0: .xword S
        0x00, 0x00, 0x00, 0x00,
    };
    memcpy(buf, data, sizeof(data));
    target.relocateNoSym(*tsec, offset + 8, buf + 8, R_AARCH64_ABS64, s);
    break;
  }
  case ABSXOLong: {
    // Compatible with execute-only code.
    const uint8_t data[] = {
        0x10, 0x00, 0x80, 0xd2, // movz x16, :abs_g0_nc:S, lsl #0
        0x10, 0x00, 0xa0, 0xf2, // movk x16, :abs_g1_nc:S, lsl #16
        0x10, 0x00, 0xc0, 0xf2, // movk x16, :abs_g2_nc:S, lsl #32
        0x10, 0x00, 0xe0, 0xf2, // movk x16, :abs_g3:S,    lsl #48
        0x00, 0x02, 0x1f, 0xd6, // br   x16
    };
    memcpy(buf, data, sizeof(data));
    const uint32_t types[] = {
        R_AARCH64_MOVW_UABS_G0_NC, R_AARCH64_MOVW_UABS_G1_NC,
        R_AARCH64_MOVW_UABS_G2_NC, R_AARCH64_MOVW_UABS_G3};
    for (unsigned i = 0; i != 4; ++i)
      target.relocateNoSym(*tsec, offset + 4 * i, buf + 4 * i, types[i], s);
    break;
  }
  case ADRP: {
    // A range of 4 GiB: enough for the small code model, the only one clang
    // and gcc support for position-independent code.
    const uint8_t data[] = {
        0x10, 0x00, 0x00, 0x90, // adrp x16, Dest
        0x10, 0x02, 0x00, 0x91, // add  x16, x16, :lo12:Dest
        0x00, 0x02, 0x1f, 0xd6, // br   x16
    };
    memcpy(buf, data, sizeof(data));
    target.relocateNoSym(*tsec, offset, buf, R_AARCH64_ADR_PREL_PG_HI21,
                         getAArch64Page(s) - getAArch64Page(p));
    target.relocateNoSym(*tsec, offset + 4, buf + 4, R_AARCH64_ADD_ABS_LO12_NC,
                         s);
    break;
  }
  default:
    break;
  }
}

void elf::writePPC64LoadAndBranch(Ctx &ctx, uint8_t *buf, uint64_t p,
                                  uint64_t addr, bool toc) {
  uint64_t offset;
  uint32_t reg;
  if (toc) {
    offset = addr - getPPC64TocBase(ctx);
    reg = 2;
  } else {
    offset = addr - p;
    reg = 12;
  }
  uint16_t offHa = (offset + 0x8000) >> 16;
  uint16_t offLo = offset & 0xffff;

  write32(ctx, buf + 0,
          0x3d800000 | (reg << 16) | offHa); // addis r12, r[2|12], OffHa
  write32(ctx, buf + 4, 0xe98c0000 | offLo); // ld    r12, OffLo(r12)
  write32(ctx, buf + 8, 0x7d8903a6);         // mtctr r12
  write32(ctx, buf + 12, 0x4e800420);        // bctr
}

void Thunk::writePPC64(uint8_t *buf) {
  const uint64_t p = getThunkTargetSym()->getVA(ctx);
  if (kind == PPC64PltCallStub) {
    // Save the TOC pointer to the save-slot reserved in the call frame.
    write32(ctx, buf + 0, 0xf8410018); // std     r2,24(r1)
    writePPC64LoadAndBranch(ctx, buf + 4, p + 4, getGotPltVA(ctx, destination));
    return;
  }
  if (kind == PPC64LongBranch) {
    writePPC64LoadAndBranch(
        ctx, buf, p,
        ctx.in.ppc64LongBranchTarget->getEntryVA(destination, addend));
    return;
  }
  if (kind == PPC64R2SaveStub) {
    const uint64_t s = destination.getVA(ctx, 0);
    const int64_t offset = s - (p + 4);
    write32(ctx, buf + 0, 0xf8410018); // std  r2,24(r1)
    // The branch offset needs to fit in 26 bits.
    if (getMayUseShortThunk()) {
      write32(ctx, buf + 4, 0x48000000 | (offset & 0x03fffffc)); // b <offset>
    } else if (isInt<34>(offset)) {
      int nextInstOffset;
      uint64_t tocOffset = s - getPPC64TocBase(ctx);
      if (tocOffset >> 16 > 0) {
        // addis r12, r2, top of offset; addi r12, r12, bottom of offset
        write32(ctx, buf + 4, 0x3d820000 | ((tocOffset >> 16) & 0xffff));
        write32(ctx, buf + 8, 0x398c0000 | (tocOffset & 0xffff));
        nextInstOffset = 12;
      } else {
        // addi r12, r2, offset
        write32(ctx, buf + 4, 0x39820000 | (tocOffset & 0xffff));
        nextInstOffset = 8;
      }
      write32(ctx, buf + nextInstOffset, 0x7d8903a6);     // mtctr r12
      write32(ctx, buf + nextInstOffset + 4, 0x4e800420); // bctr
    } else {
      // lld adds the .branch_lt entry here, after the section's size is final:
      // the slot past its end is never written.
      writePPC64LoadAndBranch(
          ctx, buf + 4, p + 4,
          ctx.in.ppc64LongBranchTarget->getEntryVA(destination, addend));
    }
    return;
  }
  // PPC64R12SetupStub.
  int64_t offset =
      (gotPlt ? getGotPltVA(ctx, destination) : destination.getVA(ctx)) - p;
  if (!isInt<34>(offset)) {
    auto diag = Err(ctx);
    diag << getErrorLoc(*tsec, this->offset)
         << "R12 setup stub offset is out of range: " << offset
         << " is not in [" << minIntN(34) << ", " << maxIntN(34) << "]";
    if (!destination.getName().empty())
      diag << "; references '" << destination << "'\n>>> defined in "
           << destination.getFile();
  }

  int nextInstOffset;
  if (ctx.arg.power10Stubs) {
    const uint64_t imm = (((offset >> 16) & 0x3ffff) << 32) | (offset & 0xffff);
    // pld 12, func@plt@pcrel or  paddi r12, 0, func@pcrel
    writePrefixedInst(ctx, buf,
                      (gotPlt ? 0x04100000E5800000 : 0x0610000039800000) | imm);
    nextInstOffset = 8;
  } else {
    uint32_t off = offset - 8;
    write32(ctx, buf + 0, 0x7d8802a6);  // mflr 12
    write32(ctx, buf + 4, 0x429f0005);  // bcl 20,31,.+4
    write32(ctx, buf + 8, 0x7d6802a6);  // mflr 11
    write32(ctx, buf + 12, 0x7d8803a6); // mtlr 12
    write32(ctx, buf + 16,
            0x3d8b0000 | ((off + 0x8000) >> 16)); // addis 12,11,off@ha
    if (gotPlt)
      write32(ctx, buf + 20, 0xe98c0000 | (off & 0xffff)); // ld 12, off@l(12)
    else
      write32(ctx, buf + 20, 0x398c0000 | (off & 0xffff)); // addi 12,12,off@l
    nextInstOffset = 24;
  }
  write32(ctx, buf + nextInstOffset, 0x7d8903a6);     // mtctr r12
  write32(ctx, buf + nextInstOffset + 4, 0x4e800420); // bctr
}

// When indirect branches are restricted, such as AArch64 BTI Thunks may need
// to target a linker generated landing pad instead of the target. As linker
// generated branches are via x16 the BTI landing pads are defined as: BTI C,
// BTI J, BTI JC, PACIASP, PACIBSP.
static bool isAArch64BTILandingPad(Ctx &ctx, const SymRef &s, int64_t a) {
  // PLT entries accessed indirectly have a BTI c.
  if (s.isInPlt(ctx))
    return true;
  auto [isec, value] = s.getSectionAndValue();
  if (!isec || !isec->isDirectToOS())
    // All places that we cannot disassemble are responsible for making
    // the target a BTI landing pad.
    return true;
  uint64_t off = value + a;
  // Likely user error, but protect ourselves against out of bounds
  // access.
  if (off >= isec->size)
    return true;
  // Synthetic sections may have a size but empty data - Assume that they won't
  // contain a landing pad
  if (isec->kind == InputSection::Synthetic)
    return false;
  const uint8_t *buf = isec->content().data();
  if (!buf || off + 4 > isec->size)
    return false;

  const uint32_t instr = read32le(buf + off);
  // All BTI instructions are HINT instructions which all have same encoding
  // apart from bits [11:5]
  if ((instr & 0xd503201f) == 0xd503201f &&
      is_contained({/*PACIASP*/ 0xd503233fu, /*PACIBSP*/ 0xd503237fu,
                    /*BTI C*/ 0xd503245fu, /*BTI J*/ 0xd503249fu,
                    /*BTI JC*/ 0xd50324dfu},
                   instr))
    return true;
  return false;
}

// Creates a thunk for long branches or Thumb-ARM interworking.
// Arm Architectures v4t does not support Thumb2 technology, and does not
// support BLX or LDR Arm/Thumb state switching. This means that
// - MOVT and MOVW instructions cannot be used.
// - We can't rewrite BL in place to BLX. We will need thunks.
//
// TODO: use B for short Thumb->Arm thunks instead of LDR (this doesn't work for
//       Arm->Thumb, as in Arm state no BX PC trick; it doesn't switch state).
static Thunk::Kind addThunkArmv4(Ctx &ctx, uint32_t reloc, const SymRef &s,
                                 int64_t a) {
  bool thumb_target = s.getVA(ctx, a) & 1;

  switch (reloc) {
  case R_ARM_PC24:
  case R_ARM_PLT32:
  case R_ARM_JUMP24:
  case R_ARM_CALL:
    if (ctx.arg.picThunk) {
      if (thumb_target)
        return Thunk::ARMV4PILongBX;
      return Thunk::ARMV4PILong;
    }
    if (thumb_target)
      return Thunk::ARMV4ABSLongBX;
    return Thunk::ARMV5LongLdrPc;
  case R_ARM_THM_CALL:
    if (ctx.arg.picThunk) {
      if (thumb_target)
        return Thunk::ThumbV4PILong;
      return Thunk::ThumbV4PILongBX;
    }
    if (thumb_target)
      return Thunk::ThumbV4ABSLong;
    return Thunk::ThumbV4ABSLongBX;
  }
  Fatal(ctx) << "relocation " << getRelocTypeName(ctx, reloc) << " to " << s
             << " not supported for Armv4 or Armv4T target";
  llvm_unreachable("");
}

// Creates a thunk for Thumb-ARM interworking compatible with Armv5 and Armv6.
// Arm Architectures v5 and v6 do not support Thumb2 technology. This means that
// - MOVT and MOVW instructions cannot be used
// - Only Thumb relocation that can generate a Thunk is a BL, this can always
//   be transformed into a BLX
static Thunk::Kind addThunkArmv5v6(Ctx &ctx, uint32_t reloc, const SymRef &s) {
  switch (reloc) {
  case R_ARM_PC24:
  case R_ARM_PLT32:
  case R_ARM_JUMP24:
  case R_ARM_CALL:
  case R_ARM_THM_CALL:
    if (ctx.arg.picThunk)
      return Thunk::ARMV4PILongBX;
    return Thunk::ARMV5LongLdrPc;
  }
  Fatal(ctx) << "relocation " << getRelocTypeName(ctx, reloc) << " to " << s
             << " not supported for Armv5 or Armv6 targets";
  llvm_unreachable("");
}

// Create a thunk for Thumb long branch on V6-M.
// Arm Architecture v6-M only supports Thumb instructions. This means
// - MOVT and MOVW instructions cannot be used.
// - Only a limited number of instructions can access registers r8 and above
// - No interworking support is needed (all Thumb).
static Thunk::Kind addThunkV6M(Ctx &ctx, const InputSection &isec,
                               uint32_t reloc, const SymRef &s) {
  const bool isPureCode = isec.parent->flags & SHF_ARM_PURECODE;
  switch (reloc) {
  case R_ARM_THM_JUMP19:
  case R_ARM_THM_JUMP24:
  case R_ARM_THM_CALL:
    if (ctx.arg.isPic) {
      if (!isPureCode)
        return Thunk::ThumbV6MPILong;

      Fatal(ctx)
          << "relocation " << getRelocTypeName(ctx, reloc) << " to " << s
          << " not supported for Armv6-M targets for position independent"
             " and execute only code";
      llvm_unreachable("");
    }
    if (isPureCode)
      return Thunk::ThumbV6MABSXOLong;
    return Thunk::ThumbV6MABSLong;
  }
  Fatal(ctx) << "relocation " << getRelocTypeName(ctx, reloc) << " to " << s
             << " not supported for Armv6-M targets";
  llvm_unreachable("");
}

// Creates a thunk for Thumb-ARM interworking or branch range extension.
static Thunk::Kind addThunkArm(Ctx &ctx, const InputSection &isec,
                               uint32_t reloc, const SymRef &s, int64_t a) {
  // Decide which Thunk is needed based on:
  // Available instruction set
  // - An Arm Thunk can only be used if Arm state is available.
  // - A Thumb Thunk can only be used if Thumb state is available.
  // - Can only use a Thunk if it uses instructions that the Target supports.
  // Relocation is branch or branch and link
  // - Branch instructions cannot change state, can only select Thunk that
  //   starts in the same state as the caller.
  // - Branch and link relocations can change state, can select Thunks from
  //   either Arm or Thumb.
  // Position independent Thunks if we require position independent code.
  // Execute Only Thunks if the output section is execute only code.

  // Handle architectures that have restrictions on the instructions that they
  // can use in Thunks. The flags below are set by reading the BuildAttributes
  // of the input objects. InputFiles.cpp contains the mapping from ARM
  // architecture to flag.
  if (!ctx.arg.armHasMovtMovw) {
    if (ctx.arg.armJ1J2BranchEncoding)
      return addThunkV6M(ctx, isec, reloc, s);
    if (ctx.arg.armHasBlx)
      return addThunkArmv5v6(ctx, reloc, s);
    return addThunkArmv4(ctx, reloc, s, a);
  }

  switch (reloc) {
  case R_ARM_PC24:
  case R_ARM_PLT32:
  case R_ARM_JUMP24:
  case R_ARM_CALL:
    if (ctx.arg.picThunk)
      return Thunk::ARMV7PILong;
    return Thunk::ARMV7ABSLong;
  case R_ARM_THM_JUMP19:
  case R_ARM_THM_JUMP24:
  case R_ARM_THM_CALL:
    if (ctx.arg.picThunk)
      return Thunk::ThumbV7PILong;
    return Thunk::ThumbV7ABSLong;
  }
  llvm_unreachable("");
}

static Thunk *addThunkPPC64(Ctx &ctx, uint32_t type, const SymRef &s,
                            int64_t a) {
  assert((type == R_PPC64_REL14 || type == R_PPC64_REL24 ||
          type == R_PPC64_REL24_NOTOC) &&
         "unexpected relocation type for thunk");

  // If we are emitting stubs for NOTOC relocations, we need to tell
  // the PLT resolver that there can be multiple TOCs.
  if (type == R_PPC64_REL24_NOTOC)
    ctx.target->ppc64DynamicSectionOpt = 0x2;

  if (s.isInPlt(ctx)) {
    if (type == R_PPC64_REL24_NOTOC) {
      Thunk *t = make<Thunk>(ctx, s, 0, Thunk::PPC64R12SetupStub, false);
      t->gotPlt = true;
      return t;
    }
    return make<Thunk>(ctx, s, 0, Thunk::PPC64PltCallStub, false);
  }

  // This check looks at the st_other bits of the callee. If the value is 1
  // then the callee clobbers the TOC and we need an R2 save stub when RelType
  // is R_PPC64_REL14 or R_PPC64_REL24.
  const uint8_t stOther = s.getStOther();
  if (type != R_PPC64_REL24_NOTOC && (stOther >> 5) == 1)
    return make<Thunk>(ctx, s, a, Thunk::PPC64R2SaveStub, false);

  if (type == R_PPC64_REL24_NOTOC)
    return make<Thunk>(ctx, s, 0, Thunk::PPC64R12SetupStub, false);

  // A long branch thunk branches to the local entry point that its .branch_lt
  // entry holds; in a PIC link a relative relocation fills that entry in.
  std::optional<uint32_t> index = ctx.in.ppc64LongBranchTarget->addEntry(s, a);
  if (ctx.arg.picThunk && index)
    ctx.in.relaDyn->addReloc(
        {ctx.target->relativeRel, DynamicReloc::SymVA,
         ctx.in.ppc64LongBranchTarget, *index * UINT64_C(8), s,
         a + getPPC64GlobalEntryToLocalEntryOffset(ctx, stOther)});
  return make<Thunk>(ctx, s, a, Thunk::PPC64LongBranch, false);
}

// For a branch of `sec` to symbol S create a Thunk to be added to a synthetic
// ThunkSection.
static Thunk *addThunk(Ctx &ctx, const InputSection &sec, uint32_t type,
                       const SymRef &s, int64_t a) {
  if (ctx.arg.emachine == EM_ARM)
    return make<Thunk>(ctx, s, a, addThunkArm(ctx, sec, type, s, a), false);
  if (ctx.arg.emachine == EM_PPC) {
    // lld's addThunkPPC32.
    if (!s.isInPlt(ctx))
      return make<Thunk>(ctx, s, a, Thunk::PPC32LongThunk, false);
    Thunk *t = make<Thunk>(ctx, s, a, Thunk::PPC32PltCallStub, false);
    t->file = sec.file;
    return t;
  }
  if (ctx.arg.emachine == EM_PPC64)
    return addThunkPPC64(ctx, type, s, a);
  assert(is_contained({R_AARCH64_CALL26, R_AARCH64_JUMP26, R_AARCH64_PLT32},
                      type));
  bool mayNeedLandingPad =
      (ctx.arg.andFeatures & GNU_PROPERTY_AARCH64_FEATURE_1_BTI) &&
      !isAArch64BTILandingPad(ctx, s, a);
  Thunk::Kind kind = ctx.arg.picThunk ? Thunk::ADRP
                     : sec.parent->flags & SHF_AARCH64_PURECODE
                         ? Thunk::ABSXOLong
                         : Thunk::ABSLong;
  return make<Thunk>(ctx, s, a, kind, mayNeedLandingPad);
}

ThunkSection::ThunkSection(Ctx &ctx, OutputSection *os, uint64_t off)
    : SyntheticSection(ctx, ".text.thunk", SHT_PROGBITS,
                       SHF_ALLOC | SHF_EXECINSTR,
                       ctx.arg.emachine == EM_PPC64 ? 16 : 4) {
  this->parent = os;
  this->outSecOff = off;
}

void ThunkSection::addThunk(Thunk *t) {
  thunks.push_back(t);
  t->tsec = this;
  t->addSymbols();
}

void ThunkSection::writeTo(uint8_t *buf, size_t) {
  // The gaps between thunks and the rounding for the erratum are zero.
  memset(buf, 0, size);
  for (Thunk *t : thunks)
    t->writeTo(buf + t->offset);
}

// Move forward thunks to the right half and sort them by destination VA:
//
// dstA, dstB, [backward A, B], [forward D, C], dstC, dstD
//
// A forward thunk's distance grows when a thunk after it grows. Ordering
// forward thunks by descending destination keeps the most promotable ones
// lowest, where their growth stays below the rest. A backward thunk's distance
// grows only with a promotion before it, already applied by
// ThunkSection::assignOffsets when we reach it, so backward thunks need no
// ordering and stay ahead of forward thunks in creation order.
void ThunkSection::sortByDestination() {
  uint64_t base = getVA();
  SmallVector<std::pair<uint64_t, Thunk *>, 0> keys(thunks.size());
  for (size_t i = 0; i != thunks.size(); ++i)
    keys[i] = {thunks[i]->getDestVA(), thunks[i]};
  auto forward =
      std::stable_partition(keys.begin(), keys.end(),
                            [base](const auto &k) { return k.first <= base; });
  std::stable_sort(forward, keys.end(), [](const auto &a, const auto &b) {
    return a.first > b.first;
  });
  for (size_t i = 0; i != thunks.size(); ++i)
    thunks[i] = keys[i].second;
}

bool ThunkSection::assignOffsets() {
  uint64_t off = 0, moved = 0;
  bool changed = false;
  for (Thunk *t : thunks) {
    if (t->alignment > addralign()) {
      setAddralign(t->alignment);
      changed = true;
    }
    off = alignToPowerOf2(off, t->alignment);
    moved = std::max(moved, absDiff(t->offset, off));
    t->setOffset(off);
    uint32_t thunkSize = t->size();
    t->getThunkTargetSym()->size = thunkSize;
    off += thunkSize;
  }
  ctx.script->moved += moved;
  if (off != thunksSize)
    changed = true;
  thunksSize = off;
  size = roundUpSizeForErrata ? alignTo(off, 4096) : off;
  return changed;
}

// Thunk Implementation
//
// Thunks (sometimes called stubs, veneers or branch islands) are small pieces
// of code that the linker inserts inbetween a caller and a callee. The thunks
// are added at link time rather than compile time as the decision on whether
// a thunk is needed, such as the caller and callee being out of range, can only
// be made at link time.
//
// lld's ThunkCreator walks the Relocation records of every executable section
// and rewrites those that need a thunk. Here a parallel scan finds the branches
// that are out of range (most links have none, and are done); the serial part
// is lld's, over those branches and the ones redirected in earlier passes.

static bool mergeCmp(const InputSection *a, const InputSection *b) {
  // std::merge requires a strict weak ordering.
  if (a->outSecOff < b->outSecOff)
    return true;

  // As in lld, any synthetic section counts as a ThunkSection here: a new
  // ThunkSection goes before the non-synthetic sections at its offset.
  if (a->outSecOff == b->outSecOff && a != b)
    return a->kind == InputSection::Synthetic &&
           b->kind != InputSection::Synthetic;

  return false;
}

// Call Fn on every executable InputSection accessed via the linker script
// InputSectionDescription::Sections.
template <class F> static void forEachInputSectionDescription(Ctx &ctx, F fn) {
  for (OutputSection *os : ctx.outputSections) {
    if (!(os->flags & SHF_ALLOC) || !(os->flags & SHF_EXECINSTR))
      continue;
    for (LayoutCommand &cmd : os->commands)
      if (cmd.isInput())
        fn(os, &cmd);
  }
}

// Insert the Thunks for OutputSection OS into their designated place
// in the Sections vector, and recalculate the InputSection output section
// offsets.
// This may invalidate any output section offsets stored outside of InputSection
void ThunkCreator::mergeThunks() {
  forEachInputSectionDescription(ctx, [&](OutputSection *os,
                                          LayoutCommand *isd) {
    auto it = thunkSections.find(isd);
    if (it == thunkSections.end() || it->second.empty())
      return;

    // Remove any zero sized precreated Thunks.
    erase_if(it->second, [](const std::pair<ThunkSection *, uint32_t> &ts) {
      return ts.first->size == 0;
    });

    // ISD->ThunkSections contains all created ThunkSections, including
    // those inserted in previous passes. Extract the Thunks created this
    // pass and order them in ascending outSecOff.
    SmallVector<InputSection *, 0> newThunks;
    for (std::pair<ThunkSection *, uint32_t> ts : it->second)
      if (ts.second == pass)
        newThunks.push_back(ts.first);
    if (newThunks.empty())
      return;
    stable_sort(newThunks, [](const InputSection *a, const InputSection *b) {
      return a->outSecOff < b->outSecOff;
    });

    // Merge sorted vectors of Thunks and InputSections by outSecOff. The
    // span is replaced, never grown.
    size_t n = isd->sections.size() + newThunks.size();
    InputSection **tmp = allocN<InputSection *>(n);
    std::merge(isd->sections.begin(), isd->sections.end(), newThunks.begin(),
               newThunks.end(), tmp, mergeCmp);
    isd->sections = {tmp, n};
  });
}

int64_t elf::getPCBias(Ctx &ctx, uint32_t type) {
  if (ctx.arg.emachine == EM_ARM) {
    switch (type) {
    case R_ARM_THM_JUMP19:
    case R_ARM_THM_JUMP24:
    case R_ARM_THM_CALL:
      return 4;
    default:
      return 8;
    }
  }
  return 0;
}

// A ThunkSection of `list` that a branch of relocation `type` at `src` reaches,
// or null.
ThunkSection *ThunkCreator::findThunkSec(const ThunkSecList &list,
                                         uint32_t type, uint64_t src) {
  // See the comment in getThunkKey for -pcBias below.
  const int64_t pcBias = getPCBias(ctx, type);
  for (std::pair<ThunkSection *, uint32_t> tp : list) {
    ThunkSection *ts = tp.first;
    uint64_t tsBase = ts->getVA() - pcBias;
    uint64_t tsLimit = tsBase + ts->size;
    if (ctx.target->inBranchRange(type, src,
                                  (src > tsLimit) ? tsBase : tsLimit))
      return ts;
  }
  return nullptr;
}

// Find or create a ThunkSection within the InputSectionDescription (ISD) that
// is in range of Src. An ISD maps to a range of InputSections described by a
// linker script section pattern such as { .text .text.* }.
ThunkSection *ThunkCreator::getISDThunkSec(OutputSection *os,
                                           InputSection *isec,
                                           LayoutCommand *isd,
                                           const BranchFixup &rel,
                                           uint64_t src) {
  if (ThunkSection *ts = findThunkSec(thunkSections[isd], rel.type, src))
    return ts;

  // No suitable ThunkSection exists. This can happen when there is a branch
  // with lower range than the ThunkSection spacing or when there are too
  // many Thunks. Create a new ThunkSection as close to the InputSection as
  // possible. Error if InputSection is so large we cannot place ThunkSection
  // anywhere in Range.
  uint64_t thunkSecOff = isec->outSecOff;
  if (!ctx.target->inBranchRange(rel.type, src,
                                 os->addr + thunkSecOff + rel.addend)) {
    thunkSecOff = isec->outSecOff + isec->size;
    if (!ctx.target->inBranchRange(rel.type, src,
                                   os->addr + thunkSecOff + rel.addend))
      Fatal(ctx) << "InputSection too large for range extension thunk "
                 << isec->getObjMsg(rel.offset);
  }
  return addThunkSection(os, isd, thunkSecOff);
}

// Add a Thunk that needs to be placed in a ThunkSection that immediately
// precedes its Target.
ThunkSection *ThunkCreator::getISThunkSec(InputSection *isec) {
  for (auto &p : thunkedSections)
    if (p.first == isec)
      return p.second;

  // Find InputSectionRange within Target Output Section (TOS) that the
  // InputSection (IS) that we need to precede is in.
  OutputSection *tos = isec->parent;
  for (LayoutCommand &isd : tos->commands) {
    if (!isd.isInput() || isd.sections.empty())
      continue;

    InputSection *first = isd.sections.front();
    InputSection *last = isd.sections.back();

    if (isec->outSecOff < first->outSecOff || last->outSecOff < isec->outSecOff)
      continue;

    ThunkSection *ts =
        addThunkSection(tos, &isd, isec->outSecOff, /*isPrefix=*/true);
    thunkedSections.push_back({isec, ts});
    return ts;
  }

  return nullptr;
}

// Create one or more ThunkSections per OS that can be used to place Thunks.
// We attempt to place the ThunkSections using the following desirable
// properties:
// - Within range of the maximum number of callers
// - Minimise the number of ThunkSections
//
// We follow a simple but conservative heuristic to place ThunkSections at
// offsets that are multiples of a Target specific branch range.
// For an InputSectionDescription that is smaller than the range, a single
// ThunkSection at the end of the range will do.
//
// For an InputSectionDescription that is more than twice the size of the range,
// we place the last ThunkSection at range bytes from the end of the
// InputSectionDescription in order to increase the likelihood that the
// distance from a thunk to its target will be sufficiently small to
// allow for the creation of a short thunk.
void ThunkCreator::createInitialThunkSections() {
  uint32_t thunkSectionSpacing = ctx.target->getThunkSectionSpacing();
  forEachInputSectionDescription(
      ctx, [&](OutputSection *os, LayoutCommand *isd) {
        if (isd->sections.empty())
          return;

        uint32_t isdBegin = isd->sections.front()->outSecOff;
        uint32_t isdEnd =
            isd->sections.back()->outSecOff + isd->sections.back()->size;
        uint32_t lastThunkLowerBound = -1;
        if (isdEnd - isdBegin > thunkSectionSpacing * 2)
          lastThunkLowerBound = isdEnd - thunkSectionSpacing;

        uint32_t isecLimit;
        uint32_t prevIsecLimit = isdBegin;
        uint32_t thunkUpperBound = isdBegin + thunkSectionSpacing;

        for (const InputSection *isec : isd->sections) {
          isecLimit = isec->outSecOff + isec->size;
          if (isecLimit > thunkUpperBound) {
            addThunkSection(os, isd, prevIsecLimit);
            thunkUpperBound = prevIsecLimit + thunkSectionSpacing;
          }
          if (isecLimit > lastThunkLowerBound)
            break;
          prevIsecLimit = isecLimit;
        }
        addThunkSection(os, isd, isecLimit);
      });
}

ThunkSection *ThunkCreator::addThunkSection(OutputSection *os,
                                            LayoutCommand *isd, uint64_t off,
                                            bool isPrefix) {
  auto *ts = make<ThunkSection>(ctx, os, off);
  if ((ctx.arg.fixCortexA53Errata843419 || ctx.arg.fixCortexA8) &&
      !isd->sections.empty() && !isPrefix) {
    // The errata fixes are sensitive to addresses modulo 4 KiB. When we add
    // thunks we disturb the base addresses of sections placed after the thunks
    // this makes patches we have generated redundant, and may cause us to
    // generate more patches as different instructions are now in sensitive
    // locations. When we generate more patches we may force more branches to
    // go out of range, causing more thunks to be generated. In pathological
    // cases this can cause the address dependent content pass not to converge.
    // We fix this by rounding up the size of the ThunkSection to 4KiB, this
    // limits the insertion of a ThunkSection on the addresses modulo 4 KiB,
    // which means that adding Thunks to the section does not invalidate
    // errata patches for following code.
    // Rounding up the size to 4KiB has consequences for code-size and can
    // trip up linker script defined assertions. For example the linux kernel
    // has an assertion that what LLD represents as an InputSectionDescription
    // does not exceed 4 KiB even if the overall OutputSection is > 128 Mib.
    // We use the heuristic of rounding up the size when both of the following
    // conditions are true:
    // 1.) The OutputSection is larger than the ThunkSectionSpacing. This
    //     accounts for the case where no single InputSectionDescription is
    //     larger than the OutputSection size. This is conservative but simple.
    // 2.) The InputSectionDescription is larger than 4 KiB. This will prevent
    //     any assertion failures that an InputSectionDescription is < 4 KiB
    //     in size.
    //
    // isPrefix is a ThunkSection explicitly inserted before its target
    // section. We suppress the rounding up of the size of these ThunkSections
    // as unlike normal ThunkSections, they are small in size, but when BTI is
    // enabled very frequent. This can bloat code-size and push the errata
    // patches out of branch range.
    uint64_t isdSize = isd->sections.back()->outSecOff +
                       isd->sections.back()->size -
                       isd->sections.front()->outSecOff;
    if (os->size() > ctx.target->getThunkSectionSpacing() && isdSize > 4096)
      ts->roundUpSizeForErrata = true;
  }
  thunkSections[isd].push_back({ts, pass});
  return ts;
}

static bool isThunkSectionCompatible(InputSection *source, Thunk &thunk) {
  OutputSection *sourceOS = source->parent;
  OutputSection *targetOS = thunk.getThunkTargetSym()->section->parent;
  assert(sourceOS && targetOS);

  // Thunks in a different Overlay Output Section can't be reused
  // as we can't guarantee that the Overlay will be in memory.
  return sourceOS == targetOS || !(targetOS->desc && targetOS->desc->inOverlay);
}

Thunk *ThunkCreator::makeThunk(const InputSection &isec,
                               const BranchFixup &rel) {
  // resolveMergedSymbols moved the symbol: lld's key is the input section.
  const InputSection *sec = rel.dest.getSectionAndValue().first;
  if (sec && sec->kind == InputSection::Synthetic && (sec->flags & SHF_MERGE) &&
      !rel.dest.isInPlt(ctx) && !mergeErrorReported) {
    mergeErrorReported = true;
    ErrAlways(ctx) << "a range extension thunk to a symbol in a mergeable "
                      "section is not supported yet";
  }
  return addThunk(ctx, isec, rel.type, rel.dest, rel.addend);
}

ThunkCreator::ThunkKey ThunkCreator::getThunkKey(const BranchFixup &rel) {
  // Arm and Thumb have a PC Bias of 8 and 4 respectively, this is cancelled
  // out in the relocation addend. We compensate for the PC bias so that
  // an Arm and Thumb relocation to the same destination get the same keyAddend,
  // which is usually 0.
  const int64_t pcBias = getPCBias(ctx, rel.type);

  // We use a ((section, offset), addend) pair to find the thunk position if
  // possible so that we create only one thunk for aliased symbols or ICFed
  // sections. There may be multiple relocations sharing the same (section,
  // offset + addend) pair. We may revert the relocation back to its original
  // non-Thunk target, so we cannot fold offset + addend.
  ThunkKey key{{nullptr, 0}, rel.addend + pcBias};
  if (!rel.dest.isInPlt(ctx))
    key.first = rel.dest.getSectionAndValue();
  // A symbol without a section, or in the PLT, is the key itself.
  if (!key.first.first)
    key.first.first = rel.dest.key();
  return key;
}

std::pair<Thunk *, bool> ThunkCreator::getThunk(InputSection *isec,
                                                const BranchFixup &rel,
                                                uint64_t src) {
  const int64_t pcBias = getPCBias(ctx, rel.type);
  SmallVector<Thunk *, 0> &thunkVec = thunkedSymbols[getThunkKey(rel)];

  // Check existing Thunks for Sym to see if they can be reused
  for (Thunk *t : thunkVec)
    if (isThunkSectionCompatible(isec, *t) &&
        t->isCompatibleWith(*isec, rel.type, rel.addend) &&
        ctx.target->inBranchRange(rel.type, src,
                                  t->getThunkTargetSym()->getVA(ctx, -pcBias)))
      return std::make_pair(t, false);

  // No existing compatible Thunk in range, create a new one
  thunkVec.push_back(makeThunk(*isec, rel));
  return std::make_pair(thunkVec.back(), true);
}

// When indirect branches are restricted, such as AArch64 BTI Thunks may need
// to target a linker generated landing pad instead of the target. This needs
// to be done once per pass as the need for a BTI thunk is dependent whether
// a thunk is short or long. We iterate over all the thunks to make sure we
// catch thunks that have been created but are no longer live. Non-live thunks
// are not reachable via normalizeExistingThunk() but are still written.
bool ThunkCreator::addSyntheticLandingPads() {
  bool addressesChanged = false;
  for (Thunk *t : allThunks) {
    if (!t->needsSyntheticLandingPad())
      continue;
    auto [sec, value] = t->destination.getSectionAndValue();
    Thunk *&lpt = landingPadsBySectionAndAddend[{{sec, value}, t->addend}];
    if (!lpt) {
      lpt = make<Thunk>(ctx, t->destination, t->addend, Thunk::BTILandingPad,
                        false);
      addressesChanged = true;
      getISThunkSec(sec)->addThunk(lpt);
    }
    t->landingPad = lpt->getThunkTargetSym();
  }
  return addressesChanged;
}

// True if the distance of a branch to `thunk` has less than thunkSlack left.
bool ThunkCreator::isNear(uint32_t type, uint64_t src, const Symbol &thunk) {
  const uint64_t dst = thunk.getVA(ctx, -getPCBias(ctx, type));
  return !ctx.target->inBranchRange(type, src, dst - TargetInfo::thunkSlack) ||
         !ctx.target->inBranchRange(type, src, dst + TargetInfo::thunkSlack);
}

// True if redirectBranches would leave the fixups of `sec` as they are: every
// branch of `rels` has a thunk, and every thunk is still in range.
bool ThunkCreator::isSettled(const InputSection &sec,
                             const ArenaVec<uint32_t> &rels, bool &near) {
  ArrayRef<BranchFixup> fixups = getBranchFixups(ctx, sec);
  const uint32_t *k = rels.begin(), *ke = rels.end();
  const Elf_Rela *relas = nullptr;
  for (const BranchFixup &fx : fixups) {
    if (!fx.thunk || (k != ke && *k < fx.relIdx))
      return false;
    if (k != ke && *k == fx.relIdx)
      ++k;
    uint32_t type = fx.type;
    uint64_t offset = fx.offset;
    if (!type) {
      if (!relas)
        relas = getRelas(sec).data();
      type = relas[fx.relIdx].getType();
      offset = relas[fx.relIdx].r_offset;
    }
    const uint64_t src = sec.getVA(offset);
    if (isNear(type, src, *fx.thunk)) {
      near = true;
      if (!ctx.target->inBranchRange(
              type, src, fx.thunk->getVA(ctx, -getPCBias(ctx, type))))
        return false;
    }
  }
  return k == ke;
}

// Finds the sections of `isd` that are not settled, with the branches that
// needsThunk is true for, and in a pass over all sections also those `near`.
SmallVector<ThunkCreator::Candidates, 0>
ThunkCreator::collectCandidates(LayoutCommand &isd) {
  constexpr size_t chunkSize = 512;
  ArrayRef<InputSection *> secs = isd.sections;
  if (!scanAll)
    secs = nearSections[&isd];
  SmallVector<ArenaVec<Candidates>, 0> chunks((secs.size() + chunkSize - 1) /
                                              chunkSize);
  parallelFor(ctx, 0, chunks.size(), [&](size_t c) {
    const size_t begin = c * chunkSize;
    for (InputSection *sec :
         secs.slice(begin, std::min(chunkSize, secs.size() - begin))) {
      ArenaVec<uint32_t> rels;
      bool near = false;
      if (sec->kind == InputSection::Regular && sec->relSecIdx)
        ctx.target->findOutOfRangeBranches(*sec, rels, near);
      const bool settled = isSettled(*sec, rels, near);
      if (LLVM_UNLIKELY(!settled || (near && scanAll)))
        chunks[c].push_back({sec, std::move(rels), near, settled});
    }
  });
  SmallVector<Candidates, 0> ret;
  for (ArenaVec<Candidates> &c : chunks)
    for (Candidates &cand : c)
      ret.push_back(std::move(cand));
  return ret;
}

// redirectBranches for all of `cands` at once: a branch's thunk depends only on
// earlier branches to its destination. No-op if a ThunkSection must be added.
void ThunkCreator::redirectInParallel(LayoutCommand *isd,
                                      MutableArrayRef<Candidates> cands) {
  struct NewThunk {
    size_t first; // the index of the branch that needs it
    ThunkSection *tsec;
    Symbol *sym;
  };
  // Without constructors: the array is not to be cleared.
  struct Branch {
    const void *keySec;
    uint64_t keyValue;
    int64_t keyAddend;
    uint64_t src;
    NewThunk *thunk;
    uint32_t type;
    ThunkKey key() const { return {{keySec, keyValue}, keyAddend}; }
  };
  constexpr size_t numShards = 32, grain = 256;
  SmallVector<size_t, 0> starts(cands.size() + 1);
  for (size_t i = 0; i != cands.size(); ++i)
    starts[i + 1] = starts[i] + cands[i].rels.size;
  const size_t n = starts.back();
  if (n < 4096 || ctx.arg.threadCount == 1 || ctx.branchFixups)
    return;

  const auto branches = std::make_unique_for_overwrite<Branch[]>(n);
  const auto shards = std::make_unique_for_overwrite<uint8_t[]>(n);
  std::atomic<bool> failed{false};
  parallelFor(
      ctx, 0, cands.size(),
      [&](size_t c) {
        Branch *b = &branches[starts[c]];
        for (uint32_t relIdx : cands[c].rels) {
          const BranchFixup rel = getRecord(ctx, *cands[c].sec, relIdx);
          const uint64_t src = cands[c].sec->getVA(rel.offset);
          if (!ctx.target->needsThunk(rel.type, src, rel.dest, rel.addend))
            failed.store(true, std::memory_order_relaxed);
          const ThunkKey key = getThunkKey(rel);
          shards[b - branches.get()] =
              DenseMapInfo<ThunkKey>::getHashValue(key) * 0x9e3779b9u >> 27;
          *b++ = {key.first.first, key.first.second, key.second, src, nullptr,
                  rel.type};
        }
      },
      grain);

  const ThunkSecList &tsecs = thunkSections[isd];
  SmallVector<ArenaVec<NewThunk *>, 0> made(numShards);
  parallelFor(ctx, 0, numShards, [&](size_t s) {
    DenseMap<ThunkKey, SmallVector<NewThunk *, 0>> map;
    for (size_t i = 0; i != n; ++i) {
      if (shards[i] != s)
        continue;
      Branch &b = branches[i];
      SmallVector<NewThunk *, 0> &vec = map[b.key()];
      for (NewThunk *t : vec)
        if (ctx.target->inBranchRange(b.type, b.src, t->tsec->getVA())) {
          b.thunk = t;
          break;
        }
      if (b.thunk)
        continue;
      ThunkSection *tsec = findThunkSec(tsecs, b.type, b.src);
      if (!tsec) {
        failed.store(true, std::memory_order_relaxed);
        return;
      }
      b.thunk = make<NewThunk>(NewThunk{i, tsec, nullptr});
      vec.push_back(b.thunk);
      made[s].push_back(b.thunk);
    }
  });
  if (failed)
    return;

  SmallVector<NewThunk *, 0> order;
  for (ArenaVec<NewThunk *> &m : made)
    order.append(m.begin(), m.end());
  sort(order, [](NewThunk *a, NewThunk *b) { return a->first < b->first; });
  thunkedSymbols.reserve(order.size());
  size_t c = 0;
  for (NewThunk *t : order) {
    while (starts[c + 1] <= t->first)
      ++c;
    const BranchFixup rel =
        getRecord(ctx, *cands[c].sec, cands[c].rels[t->first - starts[c]]);
    Thunk *thunk = makeThunk(*cands[c].sec, rel);
    thunkedSymbols[branches[t->first].key()].push_back(thunk);
    t->tsec->addThunk(thunk);
    allThunks.push_back(thunk);
    t->sym = thunk->getThunkTargetSym();
  }

  ctx.branchFixups = new BranchFixups;
  ctx.branchFixups->map.reserve(cands.size());
  for (Candidates &c : cands)
    if (!c.settled)
      ctx.branchFixups->map.try_emplace(c.sec);
  parallelFor(
      ctx, 0, cands.size(),
      [&](size_t c) {
        Candidates &cand = cands[c];
        if (cand.settled)
          return;
        SmallVector<BranchFixup, 0> list;
        list.reserve(cand.rels.size);
        const Branch *b = &branches[starts[c]];
        for (uint32_t relIdx : cand.rels) {
          list.push_back({.relIdx = relIdx, .thunk = b->thunk->sym});
          cand.near = cand.near || isNear(b->type, b->src, *b->thunk->sym);
          ++b;
        }
        ctx.branchFixups->map.find(cand.sec)->second = std::move(list);
        cand.settled = true;
      },
      grain);
}

// lld's loop body over the relocations of `isec`, for the candidates only.
// Returns true if a branch with a fixup is `near`.
bool ThunkCreator::redirectBranches(OutputSection *os, LayoutCommand *isd,
                                    InputSection *isec,
                                    const ArenaVec<uint32_t> &rels) {
  if (!ctx.branchFixups)
    ctx.branchFixups = new BranchFixups;
  SmallVector<BranchFixup, 0> &list = ctx.branchFixups->map[isec];
  const BranchFixup *o = list.data(), *oe = o + list.size();
  SmallVector<BranchFixup, 0> updated;
  bool near = false;
  auto &f = *static_cast<ObjFile *>(isec->file);
  const Elf_Rela *relas = nullptr;
  // The union of rels and list, in relocation order.
  for (const uint32_t *k = rels.begin(), *ke = rels.end();
       k != ke || o != oe;) {
    const uint32_t i = o == oe || (k != ke && *k < o->relIdx) ? *k : o->relIdx;
    if (k != ke && *k == i)
      ++k;
    BranchFixup fx{i};
    if (o != oe && o->relIdx == i)
      fx = *o++;
    // lld's Relocation.
    BranchFixup rel;
    if (fx.type) {
      rel = fx;
    } else {
      if (!relas)
        relas = getRelas(*isec).data();
      const Elf_Rela &r = relas[i];
      rel = {i, r.getType(), r.r_offset, SymRef(f, r.getSymbol()), r.r_addend};
      // lld's scan clears the call stub bit of a direct R_PPC_PLTREL24.
      if (LLVM_UNLIKELY(ctx.arg.emachine == EM_PPC) &&
          rel.type == R_PPC_PLTREL24 && !rel.dest.isInPlt(ctx))
        rel.addend &= ~0x8000;
    }
    uint64_t src = isec->getVA(rel.offset);

    // If we are a relocation to an existing Thunk, check if it is
    // still in range. If not then Rel will be altered to point to its
    // original target so another Thunk can be generated.
    if (fx.thunk) {
      if (ctx.target->inBranchRange(
              rel.type, src, fx.thunk->getVA(ctx, -getPCBias(ctx, rel.type)))) {
        near = near || isNear(rel.type, src, *fx.thunk);
        updated.push_back(fx);
        continue;
      }
      // Like lld, go on with the thunk's destination: maybe an alias of rel's.
      for (Thunk *t : thunkedSymbols[getThunkKey(rel)])
        if (t->getThunkTargetSym() == fx.thunk) {
          rel.dest = t->destination;
          rel.addend = t->addend;
          break;
        }
      fx.thunk = nullptr;
    }

    if (ctx.target->needsThunk(rel.type, src, rel.dest, rel.addend)) {
      Thunk *t;
      bool isNew;
      std::tie(t, isNew) = getThunk(isec, rel, src);

      if (isNew) {
        // Find or create a ThunkSection for the new Thunk
        getISDThunkSec(os, isec, isd, rel, src)->addThunk(t);
        allThunks.push_back(t);
      }

      // Redirect relocation to Thunk, we never go via the PLT to a Thunk
      fx.thunk = t->getThunkTargetSym();
    }
    near = near || !fx.thunk || isNear(rel.type, src, *fx.thunk);
    if (fx.thunk || fx.type)
      updated.push_back(fx);
  }

  list = std::move(updated);
  return near;
}

// Process all relocations from the InputSections that have been assigned
// to InputSectionDescriptions and redirect through Thunks if needed. The
// function should be called iteratively until it returns false.
//
// PreConditions:
// All InputSections that may need a Thunk are reachable from
// OutputSectionCommands.
//
// All OutputSections have an address and all InputSections have an offset
// within the OutputSection.
//
// The offsets between caller (relocation place) and callee
// (relocation target) will not be modified outside of createThunks().
//
// PostConditions:
// If return value is true then ThunkSections have been inserted into
// OutputSections. All relocations that needed a Thunk based on the information
// available to createThunks() on entry have been redirected to a Thunk. Note
// that adding Thunks changes offsets between caller and callee so more Thunks
// may be required.
//
// If return value is false then no more Thunks are needed, and createThunks has
// made no changes. If the target requires range extension thunks, currently
// ARM, then any future change in offset between caller and callee risks a
// relocation out of range error.
bool ThunkCreator::createThunks(uint32_t pass) {
  this->pass = pass;
  bool addressesChanged = false;
  LinkerScript &script = *ctx.script;
  // Only AArch64 finds near branches. A script can move symbols, and the
  // erratum fix adds branches.
  scanAll = pass == 0 || ctx.arg.emachine != EM_AARCH64 || script.active ||
            ctx.arg.fixCortexA53Errata843419 ||
            script.moved > TargetInfo::thunkSlack / 2;
  if (scanAll) {
    nearSections.clear();
    script.moved = 0;
  }
  if (ctx.arg.emachine == EM_AARCH64)
    addressesChanged = addSyntheticLandingPads();

  // Create all the Thunks and insert them into synthetic ThunkSections. The
  // ThunkSections are later inserted back into InputSectionDescriptions.
  // We separate the creation of ThunkSections from the insertion of the
  // ThunkSections as ThunkSections are not always inserted into the same
  // InputSectionDescription as the caller.
  forEachInputSectionDescription(
      ctx, [&](OutputSection *os, LayoutCommand *isd) {
        // assignOffsets of the command before may have moved its thunks.
        SmallVector<Candidates, 0> cands = collectCandidates(*isd);
        if (pass == 0 && thunkSections.empty() &&
            ctx.target->getThunkSectionSpacing() &&
            any_of(cands, [](const Candidates &c) { return !c.settled; }))
          createInitialThunkSections();
        if (pass == 0 && ctx.arg.emachine == EM_AARCH64)
          redirectInParallel(isd, cands);
        for (const Candidates &c : cands) {
          bool near = c.near;
          if (!c.settled)
            near |= redirectBranches(os, isd, c.sec, c.rels);
          if (near && scanAll)
            nearSections[isd].push_back(c.sec);
        }

        auto it = thunkSections.find(isd);
        if (it == thunkSections.end())
          return;
        for (auto &p : it->second) {
          // Sort in pass 0, which creates most thunks.
          if (pass == 0)
            p.first->sortByDestination();
          addressesChanged |= p.first->assignOffsets();
        }
      });

  for (auto &p : thunkedSections)
    addressesChanged |= p.second->assignOffsets();

  // Merge all created synthetic ThunkSections back into OutputSection
  mergeThunks();
  return addressesChanged;
}
