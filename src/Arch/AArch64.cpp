//===- AArch64.cpp - port of lld/ELF/Arch/AArch64.cpp ---------------------===//

// The scan walks the relocations of a section in the input's format, the
// apply an Elf64_Rela array (SHT_REL and SHT_CREL are decoded). getRelExpr says
// what a relocation type is; the two must decide alike.

#include "AArch64ErrataFix.h"
#include "DynRelocs.h"
#include "DynamicSections.h"
#include "InputFiles.h"
#include "OutputSections.h"
#include "Relocations.h"
#include "Support/Parallel.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include "Target.h"
#include "TargetImpl.h"
#include "Thunks.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

struct AArch64Plain;

namespace {
class AArch64 : public PlainTarget<AArch64Plain> {
public:
  AArch64(Ctx &);
  void scanSection(InputSection &sec) override;
  void finalizeRelocScan() override;
  void relocateAlloc(InputSection &sec, uint8_t *buf) override;
  void relocateAlloc(InputSection &sec, uint8_t *buf,
                     ArrayRef<Elf_Rela> relas) override;
  bool readImplicitAddend(const uint8_t *buf, uint32_t type,
                          int64_t &a) const override;
  void relocateAbs(const RelocLoc &l, uint8_t *loc,
                   uint64_t val) const override;
  void applyBranchToBranchOpt() override;
  bool isDroppedByScan(const InputSection &sec, const Elf_Rela *relas,
                       size_t i) const override;
  bool needsThunk(uint32_t type, uint64_t branchAddr, const SymRef &s,
                  int64_t a) const override;
  uint32_t getThunkSectionSpacing() const override;
  bool inBranchRange(uint32_t type, uint64_t src, uint64_t dst) const override;
  void findOutOfRangeBranches(InputSection &sec, ArenaVec<uint32_t> &out,
                              bool &near) const override;
  void writeGotPlt(uint8_t *buf, const Symbol &s) const override;
  void writePltHeader(uint8_t *buf) const override;
  void writePlt(uint8_t *buf, const Symbol &sym,
                uint64_t pltEntryAddr) const override;

  // The IRELATIVE relocations of R_AARCH64_FUNCINIT64, each file's in scan
  // order.
  std::mutex funcInitMu;
  SmallVector<DynamicReloc, 0> funcInits;
  // True if the scan counted a relative relocation of the PAuth ABI.
  std::atomic<bool> hasAuthReloc{false};

private:
  void setScanClasses();
};

class AArch64BtiPac final : public AArch64 {
public:
  AArch64BtiPac(Ctx &);
  void writePltHeader(uint8_t *buf) const override;
  void writePlt(uint8_t *buf, const Symbol &sym,
                uint64_t pltEntryAddr) const override;

private:
  bool btiHeader; // bti instruction needed in PLT Header and Entry
  enum {
    PEK_NoAuth,
    PEK_AuthHint, // use autia1716 instr for authenticated branch in PLT entry
    PEK_Auth,     // use braa instr for authenticated branch in PLT entry
  } pacEntryKind;
};
} // namespace

// Return the bits [Start, End] from Val shifted Start bits.
// For instance, getBits(0xF0, 4, 8) returns 0xF.
static uint64_t getBits(uint64_t val, int start, int end) {
  uint64_t mask = ((uint64_t)1 << (end + 1 - start)) - 1;
  return (val >> start) & mask;
}

AArch64::AArch64(Ctx &ctx) : PlainTarget(ctx) {
  copyRel = R_AARCH64_COPY;
  relativeRel = R_AARCH64_RELATIVE;
  iRelativeRel = R_AARCH64_IRELATIVE;
  gotRel = R_AARCH64_GLOB_DAT;
  pltRel = R_AARCH64_JUMP_SLOT;
  symbolicRel = R_AARCH64_ABS64;
  tlsDescRel = R_AARCH64_TLSDESC;
  tlsGotRel = R_AARCH64_TLS_TPREL64;
  pltHeaderSize = 32;
  pltEntrySize = 16;
  ipltEntrySize = 16;
  defaultMaxPageSize = 65536;

  // Align to the 2 MiB page size (known as a superpage or huge page).
  // FreeBSD automatically promotes 2 MiB-aligned allocations.
  defaultImageBase = 0x200000;

  needsThunks = true;
  setScanClasses();
}

void AArch64::writeGotPlt(uint8_t *buf, const Symbol &) const {
  write64(ctx, buf, ctx.in.plt->getVA());
}

static void write32AArch64Addr(uint8_t *l, uint64_t imm) {
  uint32_t immLo = (imm & 0x3) << 29;
  uint32_t immHi = (imm & 0x1FFFFC) << 3;
  uint64_t mask = (0x3 << 29) | (0x1FFFFC << 3);
  write32le(l, (read32le(l) & ~mask) | immLo | immHi);
}

static void writeMaskedBits32le(uint8_t *p, int32_t v, uint32_t mask) {
  write32le(p, (read32le(p) & ~mask) | v);
}

// Update the immediate field in a AARCH64 ldr, str, and add instruction.
static void write32Imm12(uint8_t *l, uint64_t imm) {
  writeMaskedBits32le(l, (imm & 0xFFF) << 10, 0xFFF << 10);
}

// Update the immediate field in an AArch64 movk, movn or movz instruction
// for a signed relocation, and update the opcode of a movn or movz instruction
// to match the sign of the operand.
static void writeSMovWImm(uint8_t *loc, uint32_t imm) {
  uint32_t inst = read32le(loc);
  // Opcode field is bits 30, 29, with 10 = movz, 00 = movn and 11 = movk.
  if (!(inst & (1 << 29))) {
    // movn or movz.
    if (imm & 0x10000) {
      // Change opcode to movn, which takes an inverted operand.
      imm ^= 0xFFFF;
      inst &= ~(1 << 30);
    } else {
      // Change opcode to movz.
      inst |= 1 << 30;
    }
  }
  write32le(loc, inst | ((imm & 0xFFFF) << 5));
}

// Writes `val`, the value of a relocation of type l.type, to the place. Data
// words are in the output's byte order; instructions are always little-endian.
static void relocate(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val) {
  switch (l.type) {
  case R_AARCH64_ABS16:
    checkIntUInt(l, val, 16);
    write16(ctx, loc, val);
    break;
  case R_AARCH64_PREL16:
    checkInt(l, val, 16);
    write16(ctx, loc, val);
    break;
  case R_AARCH64_ABS32:
    checkIntUInt(l, val, 32);
    write32(ctx, loc, val);
    break;
  case R_AARCH64_PATCHINST:
    checkUInt(l, val, 32);
    write32le(loc, val);
    break;
  case R_AARCH64_PREL32:
  case R_AARCH64_PLT32:
  case R_AARCH64_GOTPCREL32:
    checkInt(l, val, 32);
    write32(ctx, loc, val);
    break;
  case R_AARCH64_ABS64:
  case R_AARCH64_PREL64:
  case R_AARCH64_TLS_DTPREL64:
    write64(ctx, loc, val);
    break;
  case R_AARCH64_AUTH_ABS64:
    // The addend of a .relr.auth.dyn entry is a 32-bit value; the upper 32
    // bits of the place encode the signing schema.
    checkInt(l, val, 32);
    write32(ctx, loc, val);
    break;
  case R_AARCH64_ADD_ABS_LO12_NC:
  case R_AARCH64_AUTH_GOT_ADD_LO12_NC:
    write32Imm12(loc, val);
    break;
  case R_AARCH64_ADR_GOT_PAGE:
  case R_AARCH64_AUTH_ADR_GOT_PAGE:
  case R_AARCH64_ADR_PREL_PG_HI21:
  case R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21:
  case R_AARCH64_TLSDESC_ADR_PAGE21:
  case R_AARCH64_AUTH_TLSDESC_ADR_PAGE21:
    checkInt(l, val, 33);
    [[fallthrough]];
  case R_AARCH64_ADR_PREL_PG_HI21_NC:
    write32AArch64Addr(loc, val >> 12);
    break;
  case R_AARCH64_ADR_PREL_LO21:
  case R_AARCH64_AUTH_GOT_ADR_PREL_LO21:
    checkInt(l, val, 21);
    write32AArch64Addr(loc, val);
    break;
  case R_AARCH64_JUMP26:
    // Normally we would just write the bits of the immediate field, however
    // when patching instructions for the cpu errata fix -fix-cortex-a53-843419
    // we want to replace a non-branch instruction with a branch immediate
    // instruction. By writing all the bits of the instruction including the
    // opcode and the immediate (0 001 | 01 imm26) we can do this
    // transformation by placing a R_AARCH64_JUMP26 relocation at the offset of
    // the instruction we want to patch.
    write32le(loc, 0x14000000);
    [[fallthrough]];
  case R_AARCH64_CALL26:
    checkInt(l, val, 28);
    writeMaskedBits32le(loc, (val & 0x0FFFFFFC) >> 2, 0x0FFFFFFC >> 2);
    break;
  case R_AARCH64_CONDBR19:
  case R_AARCH64_LD_PREL_LO19:
  case R_AARCH64_GOT_LD_PREL19:
  case R_AARCH64_AUTH_GOT_LD_PREL19:
    checkAlignment(l, val, 4);
    checkInt(l, val, 21);
    writeMaskedBits32le(loc, (val & 0x1FFFFC) << 3, 0x1FFFFC << 3);
    break;
  case R_AARCH64_TLSLE_LDST8_TPREL_LO12:
    checkUInt(l, val, 12);
    [[fallthrough]];
  case R_AARCH64_LDST8_ABS_LO12_NC:
  case R_AARCH64_TLSLE_LDST8_TPREL_LO12_NC:
    write32Imm12(loc, getBits(val, 0, 11));
    break;
  case R_AARCH64_TLSLE_LDST16_TPREL_LO12:
    checkUInt(l, val, 12);
    [[fallthrough]];
  case R_AARCH64_LDST16_ABS_LO12_NC:
  case R_AARCH64_TLSLE_LDST16_TPREL_LO12_NC:
    checkAlignment(l, val, 2);
    write32Imm12(loc, getBits(val, 1, 11));
    break;
  case R_AARCH64_TLSLE_LDST32_TPREL_LO12:
    checkUInt(l, val, 12);
    [[fallthrough]];
  case R_AARCH64_LDST32_ABS_LO12_NC:
  case R_AARCH64_TLSLE_LDST32_TPREL_LO12_NC:
    checkAlignment(l, val, 4);
    write32Imm12(loc, getBits(val, 2, 11));
    break;
  case R_AARCH64_TLSLE_LDST64_TPREL_LO12:
    checkUInt(l, val, 12);
    [[fallthrough]];
  case R_AARCH64_LDST64_ABS_LO12_NC:
  case R_AARCH64_LD64_GOT_LO12_NC:
  case R_AARCH64_AUTH_LD64_GOT_LO12_NC:
  case R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC:
  case R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC:
  case R_AARCH64_TLSDESC_LD64_LO12:
  case R_AARCH64_AUTH_TLSDESC_LD64_LO12:
    checkAlignment(l, val, 8);
    write32Imm12(loc, getBits(val, 3, 11));
    break;
  case R_AARCH64_TLSLE_LDST128_TPREL_LO12:
    checkUInt(l, val, 12);
    [[fallthrough]];
  case R_AARCH64_LDST128_ABS_LO12_NC:
  case R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC:
    checkAlignment(l, val, 16);
    write32Imm12(loc, getBits(val, 4, 11));
    break;
  case R_AARCH64_LD64_GOTPAGE_LO15:
    checkAlignment(l, val, 8);
    write32Imm12(loc, getBits(val, 3, 14));
    break;
  case R_AARCH64_MOVW_UABS_G0:
    checkUInt(l, val, 16);
    [[fallthrough]];
  case R_AARCH64_MOVW_UABS_G0_NC:
    writeMaskedBits32le(loc, (val & 0xFFFF) << 5, 0xFFFF << 5);
    break;
  case R_AARCH64_MOVW_UABS_G1:
    checkUInt(l, val, 32);
    [[fallthrough]];
  case R_AARCH64_MOVW_UABS_G1_NC:
    writeMaskedBits32le(loc, (val & 0xFFFF0000) >> 11, 0xFFFF0000 >> 11);
    break;
  case R_AARCH64_MOVW_UABS_G2:
    checkUInt(l, val, 48);
    [[fallthrough]];
  case R_AARCH64_MOVW_UABS_G2_NC:
    writeMaskedBits32le(loc, (val & 0xFFFF00000000) >> 27,
                        0xFFFF00000000 >> 27);
    break;
  case R_AARCH64_MOVW_UABS_G3:
    writeMaskedBits32le(loc, (val & 0xFFFF000000000000) >> 43,
                        0xFFFF000000000000 >> 43);
    break;
  case R_AARCH64_MOVW_PREL_G0:
  case R_AARCH64_MOVW_SABS_G0:
  case R_AARCH64_TLSLE_MOVW_TPREL_G0:
    checkInt(l, val, 17);
    [[fallthrough]];
  case R_AARCH64_MOVW_PREL_G0_NC:
  case R_AARCH64_TLSLE_MOVW_TPREL_G0_NC:
    writeSMovWImm(loc, val);
    break;
  case R_AARCH64_MOVW_PREL_G1:
  case R_AARCH64_MOVW_SABS_G1:
  case R_AARCH64_TLSLE_MOVW_TPREL_G1:
    checkInt(l, val, 33);
    [[fallthrough]];
  case R_AARCH64_MOVW_PREL_G1_NC:
  case R_AARCH64_TLSLE_MOVW_TPREL_G1_NC:
    writeSMovWImm(loc, val >> 16);
    break;
  case R_AARCH64_MOVW_PREL_G2:
  case R_AARCH64_MOVW_SABS_G2:
  case R_AARCH64_TLSLE_MOVW_TPREL_G2:
    checkInt(l, val, 49);
    [[fallthrough]];
  case R_AARCH64_MOVW_PREL_G2_NC:
    writeSMovWImm(loc, val >> 32);
    break;
  case R_AARCH64_MOVW_PREL_G3:
    writeSMovWImm(loc, val >> 48);
    break;
  case R_AARCH64_TSTBR14:
    checkInt(l, val, 16);
    writeMaskedBits32le(loc, (val & 0xFFFC) << 3, 0xFFFC << 3);
    break;
  case R_AARCH64_TLSLE_ADD_TPREL_HI12:
    checkUInt(l, val, 24);
    if (ctx.arg.relax && (val >> 12) == 0) {
      uint32_t inst = read32le(loc);
      // The W-form zero-extends Xd, so only the X-form is a nop.
      if ((inst & (1u << 31)) && (inst & 0x1f) == ((inst >> 5) & 0x1f)) {
        write32le(loc, 0xd503201f); // nop
        break;
      }
    }
    write32Imm12(loc, val >> 12);
    break;
  case R_AARCH64_TLSLE_ADD_TPREL_LO12:
    checkUInt(l, val, 12);
    write32Imm12(loc, val);
    break;
  case R_AARCH64_TLSLE_ADD_TPREL_LO12_NC:
  case R_AARCH64_TLSDESC_ADD_LO12:
  case R_AARCH64_AUTH_TLSDESC_ADD_LO12:
    write32Imm12(loc, val);
    break;
  case R_AARCH64_TLSDESC:
    // For R_AARCH64_TLSDESC the addend is stored in the second 64-bit word.
    write64(ctx, loc + 8, val);
    break;
  default:
    // Undefined in lld: -r with a REL type that has an addend to read only.
    reportUnknownRelocation(l);
  }
}

void AArch64::relocateAbs(const RelocLoc &l, uint8_t *loc, uint64_t val) const {
  relocate(ctx, l, loc, val);
}

// Fills in adrp x16; ldr x17, [x16]; add x16, x16 at `off` of `sec` for the
// .got.plt entry at `got`.
static void relocatePltCode(Ctx &ctx, const InputSection &sec, uint64_t off,
                            uint8_t *buf, uint64_t got) {
  const TargetInfo &t = *ctx.target;
  t.relocateNoSym(sec, off, buf, R_AARCH64_ADR_PREL_PG_HI21,
                  getAArch64Page(got) - getAArch64Page(sec.getVA() + off));
  t.relocateNoSym(sec, off + 4, buf + 4, R_AARCH64_LDST64_ABS_LO12_NC, got);
  t.relocateNoSym(sec, off + 8, buf + 8, R_AARCH64_ADD_ABS_LO12_NC, got);
}

// Writes the PLT header with its code at `off`.
static void writePltHeaderAt(Ctx &ctx, uint8_t *buf, uint64_t off) {
  const uint8_t pltData[] = {
      0xf0, 0x7b, 0xbf, 0xa9, // stp    x16, x30, [sp,#-16]!
      0x10, 0x00, 0x00, 0x90, // adrp   x16, Page(&(.got.plt[2]))
      0x11, 0x02, 0x40, 0xf9, // ldr    x17, [x16, Offset(&(.got.plt[2]))]
      0x10, 0x02, 0x00, 0x91, // add    x16, x16, Offset(&(.got.plt[2]))
      0x20, 0x02, 0x1f, 0xd6, // br     x17
  };
  memcpy(buf + off, pltData, sizeof(pltData));
  for (uint64_t i = off + sizeof(pltData); i != 32; i += 4)
    write32le(buf + i, 0xd503201f); // nop
  relocatePltCode(ctx, *ctx.in.plt, off + 4, buf + off + 4,
                  ctx.in.gotPlt->getVA() + 16);
}

void AArch64::writePltHeader(uint8_t *buf) const {
  writePltHeaderAt(ctx, buf, 0);
}

static void relocatePltEntry(Ctx &ctx, const Symbol &sym, uint8_t *buf,
                             uint64_t pltEntryAddr) {
  const InputSection &sec =
      sym.isInIplt ? static_cast<InputSection &>(*ctx.in.iplt) : *ctx.in.plt;
  relocatePltCode(ctx, sec, pltEntryAddr - sec.getVA(), buf,
                  sym.getGotPltVA(ctx));
}

void AArch64::writePlt(uint8_t *buf, const Symbol &sym,
                       uint64_t pltEntryAddr) const {
  const uint8_t inst[] = {
      0x10, 0x00, 0x00, 0x90, // adrp x16, Page(&(.got.plt[n]))
      0x11, 0x02, 0x40, 0xf9, // ldr  x17, [x16, Offset(&(.got.plt[n]))]
      0x10, 0x02, 0x00, 0x91, // add  x16, x16, Offset(&(.got.plt[n]))
      0x20, 0x02, 0x1f, 0xd6  // br   x17
  };
  memcpy(buf, inst, sizeof(inst));
  relocatePltEntry(ctx, sym, buf, pltEntryAddr);
}

// True if the relocation type is a branch that a thunk can extend.
static bool isThunkableBranch(uint32_t type) {
  // ELF for the ARM 64-bit architecture, section Call and Jump relocations
  // only permits range extension thunks for R_AARCH64_CALL26 and
  // R_AARCH64_JUMP26 relocation types.
  return type == R_AARCH64_CALL26 || type == R_AARCH64_JUMP26 ||
         type == R_AARCH64_PLT32;
}

// inBranchRange for a type that isThunkableBranch, by `slack` bytes at least.
static bool isBranchInRange(uint32_t type, uint64_t src, uint64_t dst,
                            uint64_t slack = 0) {
  // The AArch64 call and unconditional branch instructions have a range of
  // +/- 128 MiB. The PLT32 relocation supports a range up to +/- 2 GiB.
  uint64_t range =
      (type == R_AARCH64_PLT32 ? (UINT64_C(1) << 31) : (128 * 1024 * 1024)) -
      slack;
  if (dst > src) {
    // Immediate of branch is signed.
    range -= 4;
    return dst - src <= range;
  }
  return src - dst <= range;
}

bool AArch64::inBranchRange(uint32_t type, uint64_t src, uint64_t dst) const {
  return !isThunkableBranch(type) || isBranchInRange(type, src, dst);
}

// lld's scan records an R_AARCH64_AUTH_TLSDESC_CALL only against a symbol
// that is undefined and not preemptible.
static bool isUnrecordedAuthTlsDescCall(const ObjFile &f, const Elf_Rela &r) {
  return r.getType() == R_AARCH64_AUTH_TLSDESC_CALL &&
         (!isUndefinedSym(f, r.getSymbol()) ||
          isPreemptibleSym(f, r.getSymbol()));
}

namespace {
// The expressions of the relocations of input sections, named after lld's.
enum class RelExpr : uint8_t {
  Unknown,
  None,
  Abs,
  Abs64,
  AuthAbs64,
  FuncInit,
  LowBits, // the low 12 bits: independent of the load base
  PagePC,
  PltPC,
  GotPagePC,
  Got,
  GotPage,
  GotPC,
  // The others.
  PatchInst,
  PC,
  AuthGotPagePC,
  AuthGot,
  AuthGotPC,
  TpRel,
  TlsIe,
  TlsDesc,
  TlsDescCall,
  AuthTlsDesc,
};
} // namespace

LLVM_ATTRIBUTE_ALWAYS_INLINE static RelExpr getRelExpr(uint32_t type) {
  switch (type) {
  case R_AARCH64_NONE:
    return RelExpr::None;
  case R_AARCH64_ABS16:
  case R_AARCH64_ABS32:
  case R_AARCH64_MOVW_SABS_G0:
  case R_AARCH64_MOVW_SABS_G1:
  case R_AARCH64_MOVW_SABS_G2:
  case R_AARCH64_MOVW_UABS_G0:
  case R_AARCH64_MOVW_UABS_G0_NC:
  case R_AARCH64_MOVW_UABS_G1:
  case R_AARCH64_MOVW_UABS_G1_NC:
  case R_AARCH64_MOVW_UABS_G2:
  case R_AARCH64_MOVW_UABS_G2_NC:
  case R_AARCH64_MOVW_UABS_G3:
    return RelExpr::Abs;
  case R_AARCH64_ABS64:
    return RelExpr::Abs64;
  case R_AARCH64_AUTH_ABS64:
    return RelExpr::AuthAbs64;
  case R_AARCH64_FUNCINIT64:
    return RelExpr::FuncInit;
  case R_AARCH64_ADD_ABS_LO12_NC:
  case R_AARCH64_LDST128_ABS_LO12_NC:
  case R_AARCH64_LDST16_ABS_LO12_NC:
  case R_AARCH64_LDST32_ABS_LO12_NC:
  case R_AARCH64_LDST64_ABS_LO12_NC:
  case R_AARCH64_LDST8_ABS_LO12_NC:
    return RelExpr::LowBits;
  case R_AARCH64_ADR_PREL_PG_HI21:
  case R_AARCH64_ADR_PREL_PG_HI21_NC:
    return RelExpr::PagePC;
  case R_AARCH64_PLT32:
  case R_AARCH64_CALL26:
  case R_AARCH64_CONDBR19:
  case R_AARCH64_JUMP26:
  case R_AARCH64_TSTBR14:
    return RelExpr::PltPC;
  case R_AARCH64_ADR_GOT_PAGE:
    return RelExpr::GotPagePC;
  case R_AARCH64_LD64_GOT_LO12_NC:
    return RelExpr::Got;
  case R_AARCH64_LD64_GOTPAGE_LO15:
    return RelExpr::GotPage;
  case R_AARCH64_GOTPCREL32:
  case R_AARCH64_GOT_LD_PREL19:
    return RelExpr::GotPC;
  case R_AARCH64_PATCHINST:
    return RelExpr::PatchInst;
  case R_AARCH64_PREL16:
  case R_AARCH64_PREL32:
  case R_AARCH64_PREL64:
  case R_AARCH64_ADR_PREL_LO21:
  case R_AARCH64_LD_PREL_LO19:
  case R_AARCH64_MOVW_PREL_G0:
  case R_AARCH64_MOVW_PREL_G0_NC:
  case R_AARCH64_MOVW_PREL_G1:
  case R_AARCH64_MOVW_PREL_G1_NC:
  case R_AARCH64_MOVW_PREL_G2:
  case R_AARCH64_MOVW_PREL_G2_NC:
  case R_AARCH64_MOVW_PREL_G3:
    return RelExpr::PC;
  case R_AARCH64_AUTH_ADR_GOT_PAGE:
    return RelExpr::AuthGotPagePC;
  case R_AARCH64_AUTH_LD64_GOT_LO12_NC:
  case R_AARCH64_AUTH_GOT_ADD_LO12_NC:
    return RelExpr::AuthGot;
  case R_AARCH64_AUTH_GOT_LD_PREL19:
  case R_AARCH64_AUTH_GOT_ADR_PREL_LO21:
    return RelExpr::AuthGotPC;
  case R_AARCH64_TLSLE_ADD_TPREL_HI12:
  case R_AARCH64_TLSLE_ADD_TPREL_LO12:
  case R_AARCH64_TLSLE_ADD_TPREL_LO12_NC:
  case R_AARCH64_TLSLE_LDST8_TPREL_LO12:
  case R_AARCH64_TLSLE_LDST8_TPREL_LO12_NC:
  case R_AARCH64_TLSLE_LDST16_TPREL_LO12:
  case R_AARCH64_TLSLE_LDST16_TPREL_LO12_NC:
  case R_AARCH64_TLSLE_LDST32_TPREL_LO12:
  case R_AARCH64_TLSLE_LDST32_TPREL_LO12_NC:
  case R_AARCH64_TLSLE_LDST64_TPREL_LO12:
  case R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC:
  case R_AARCH64_TLSLE_LDST128_TPREL_LO12:
  case R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC:
  case R_AARCH64_TLSLE_MOVW_TPREL_G0:
  case R_AARCH64_TLSLE_MOVW_TPREL_G0_NC:
  case R_AARCH64_TLSLE_MOVW_TPREL_G1:
  case R_AARCH64_TLSLE_MOVW_TPREL_G1_NC:
  case R_AARCH64_TLSLE_MOVW_TPREL_G2:
    return RelExpr::TpRel;
  case R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21:
  case R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC:
    return RelExpr::TlsIe;
  case R_AARCH64_TLSDESC_ADR_PAGE21:
  case R_AARCH64_TLSDESC_LD64_LO12:
  case R_AARCH64_TLSDESC_ADD_LO12:
    return RelExpr::TlsDesc;
  case R_AARCH64_TLSDESC_CALL:
    return RelExpr::TlsDescCall;
  case R_AARCH64_AUTH_TLSDESC_ADR_PAGE21:
  case R_AARCH64_AUTH_TLSDESC_LD64_LO12:
  case R_AARCH64_AUTH_TLSDESC_ADD_LO12:
  case R_AARCH64_AUTH_TLSDESC_CALL:
    return RelExpr::AuthTlsDesc;
  }
  return RelExpr::Unknown;
}

void AArch64::setScanClasses() {
  for (uint32_t type = 0; type != scanClasses.size(); ++type)
    switch (getRelExpr(type)) {
    case RelExpr::Abs:
    case RelExpr::Abs64:
      if (!ctx.arg.isPic)
        scanClasses[type] = ScanClass::Direct;
      break;
    case RelExpr::LowBits:
    case RelExpr::PC:
    case RelExpr::PagePC:
      scanClasses[type] = ScanClass::Direct;
      break;
    case RelExpr::PltPC:
      if (type != R_AARCH64_PLT32) // THUNK_ACCESSED
        scanClasses[type] = ScanClass::Call;
      break;
    case RelExpr::GotPagePC:
    case RelExpr::Got:
    case RelExpr::GotPage:
    case RelExpr::GotPC:
      scanClasses[type] = ScanClass::Got;
      break;
    default:
      break;
    }
  for (uint32_t type : {R_AARCH64_NONE, R_AARCH64_PREL32, R_AARCH64_PREL64})
    scanClasses[type] = ScanClass::Plain;
}

// R_AARCH64_FUNCINIT64 always needs a dynamic relocation: an IRELATIVE whose
// resolver is the symbol, added to .rela.dyn by finalizeRelocScan.
LLVM_ATTRIBUTE_NOINLINE static void
scanFuncInit(Ctx &ctx, AArch64 &target, InputSection &sec, const ObjFile &f,
             uint32_t symIdx, uint64_t offset, int64_t addend) {
  const uint32_t type = R_AARCH64_FUNCINIT64;
  // Use a simple -z notext rule that treats all sections as writable.
  if (!(sec.flags & SHF_WRITE) && ctx.arg.zText)
    return DynScan(ctx, sec, 0).copyOrError(RelGroup::Abs, type, symIdx,
                                            offset);
  const SymRef ref(f, symIdx);
  if (ref.isPreemptible() || isIfuncSym(f, symIdx)) {
    auto diag = Err(ctx);
    diag << "relocation " << getRelocTypeName(ctx, type)
         << " cannot be used against "
         << (ref.isPreemptible() ? "preemptible" : "ifunc") << " symbol '"
         << ref << "'";
    printLocation(diag, sec, f, symIdx, offset);
    return;
  }
  std::lock_guard<std::mutex> lock(target.funcInitMu);
  target.funcInits.push_back({target.iRelativeRel, DynamicReloc::SymVA, &sec,
                              offset, ref, addend});
}

// lld's AArch64::getImplicitAddend; false if the type has no addend to read.
bool AArch64::readImplicitAddend(const uint8_t *buf, uint32_t type,
                                 int64_t &a) const {
  const bool be = !ctx.arg.isLE;
  switch (type) {
  case R_AARCH64_TLSDESC:
    a = read64(buf + 8, be);
    return true;
  case R_AARCH64_NONE:
  case R_AARCH64_GLOB_DAT:
  case R_AARCH64_AUTH_GLOB_DAT:
  case R_AARCH64_JUMP_SLOT:
    a = 0;
    return true;
  case R_AARCH64_ABS16:
  case R_AARCH64_PREL16:
    a = SignExtend64(read16(buf, be), 16);
    return true;
  case R_AARCH64_ABS32:
  case R_AARCH64_PREL32:
    a = SignExtend64(read32(buf, be), 32);
    return true;
  case R_AARCH64_ABS64:
  case R_AARCH64_PREL64:
  case R_AARCH64_RELATIVE:
  case R_AARCH64_IRELATIVE:
  case R_AARCH64_TLS_TPREL64:
    a = read64(buf, be);
    return true;

    // The rest relocate the immediate field of an instruction. The 16-bit
    // immediate of MOVZ/MOVK is added to the low bits of the value, unshifted.
  case R_AARCH64_MOVW_UABS_G0:
  case R_AARCH64_MOVW_UABS_G0_NC:
  case R_AARCH64_MOVW_UABS_G1:
  case R_AARCH64_MOVW_UABS_G1_NC:
  case R_AARCH64_MOVW_UABS_G2:
  case R_AARCH64_MOVW_UABS_G2_NC:
  case R_AARCH64_MOVW_UABS_G3:
    a = SignExtend64(getBits(read32le(buf), 5, 20), 16);
    return true;

    // TBZ and TBNZ have a 14-bit offset measured in instructions.
  case R_AARCH64_TSTBR14:
    a = SignExtend64(getBits(read32le(buf), 5, 18) << 2, 16);
    return true;

    // B.cond and LDR (literal) have a 19-bit offset measured in instructions.
  case R_AARCH64_CONDBR19:
  case R_AARCH64_LD_PREL_LO19:
    a = SignExtend64(getBits(read32le(buf), 5, 23) << 2, 21);
    return true;

    // ADD (immediate), whose immediate is taken not to be shifted by 12.
  case R_AARCH64_ADD_ABS_LO12_NC:
    a = SignExtend64(getBits(read32le(buf), 10, 21), 12);
    return true;

    // ADR and ADRP split the 21-bit immediate in two fields; as for MOVW,
    // ADRP's shift by 12 is not applied.
  case R_AARCH64_ADR_PREL_LO21:
  case R_AARCH64_ADR_PREL_PG_HI21:
  case R_AARCH64_ADR_PREL_PG_HI21_NC:
    a = SignExtend64((getBits(read32le(buf), 5, 23) << 2) |
                         getBits(read32le(buf), 29, 30),
                     21);
    return true;

    // B and BL have a 26-bit offset measured in instructions.
  case R_AARCH64_JUMP26:
  case R_AARCH64_CALL26:
    a = SignExtend64(getBits(read32le(buf), 0, 25) << 2, 28);
    return true;
  }
  return false;
}

namespace {
// What R_AARCH64_AUTH_ABS64 becomes; scan and apply decide alike.
enum class AuthAction : uint8_t {
  Const,    // the addend: no dynamic relocation, no signing schema
  Error,    // a read-only place under -z text
  Symbolic, // R_AARCH64_AUTH_ABS64 against the symbol
  Relr,     // an entry of .relr.auth.dyn, unless the address loop moved it
  Rela,     // R_AARCH64_AUTH_RELATIVE
};
} // namespace

static AuthAction classifyAuth(Ctx &ctx, const InputSection &sec,
                               const ObjFile &f, uint32_t symIdx,
                               uint64_t offset) {
  const bool preemptible = isPreemptibleSym(f, symIdx);
  // R_AARCH64_AUTH_ABS64 requires a dynamic relocation unless the symbol is
  // non-preemptible and undefined.
  if (!preemptible && isUndefinedSym(f, symIdx))
    return AuthAction::Const;
  // Use a simple -z notext rule that treats all sections as writable.
  if (!(sec.flags & SHF_WRITE) && ctx.arg.zText)
    return AuthAction::Error;
  if (preemptible)
    return AuthAction::Symbolic;
  // .relr.auth.dyn does not support odd offsets. MTE globals may need to
  // store the original addend as well so cannot use it.
  if (ctx.in.relrAuthDyn && sec.p2align >= 1 && offset % 2 == 0 &&
      !(ctx.in.memtagGlobalDescriptors && isTaggedSym(f, symIdx)))
    return AuthAction::Relr;
  return AuthAction::Rela;
}

// MemtagABI: a relative relocation whose addend leaves the tagged symbol's
// [0, size) stores the negated addend in the place, for the loader's `ldg`.
static bool isOutsideTaggedSym(const ObjFile &f, uint32_t symIdx, int64_t a) {
  return a < 0 || uint64_t(a) >= SymRef(f, symIdx).getSize();
}

// Scans relocation `relIdx` of `numRels`, an R_AARCH64_AUTH_ABS64; true if
// it stays as a dynamic relocation against the symbol.
LLVM_ATTRIBUTE_NOINLINE static bool
scanAuthAbs(Ctx &ctx, AArch64 &target, InputSection &sec, ObjFile &f,
            uint32_t symIdx, uint64_t offset, uint32_t relIdx,
            uint32_t numRels) {
  const AuthAction action = classifyAuth(ctx, sec, f, symIdx, offset);
  if (action == AuthAction::Error)
    // Copy relocations/canonical PLT entries are unsupported for
    // R_AARCH64_AUTH_ABS64.
    DynScan(ctx, sec, 0).reportNonPic(R_AARCH64_AUTH_ABS64, symIdx, offset);
  if (action != AuthAction::Relr && action != AuthAction::Rela)
    return action == AuthAction::Symbolic;
  if (!target.hasAuthReloc.load(std::memory_order_relaxed))
    target.hasAuthReloc.store(true, std::memory_order_relaxed);
  // One task scans a file's sections in order: the file's totals so far are
  // where this section's relocations start.
  if (!f.authRelCounts)
    f.authRelCounts = callocN<DynRelCount>(f.getSections().size());
  DynRelCount &c = f.authRelCounts[sec.shndx];
  if (!c.any()) {
    c.relativeStart = f.numAuthRela;
    f.addDynRelCount(sec).hasAuth = true;
  }
  if (action == AuthAction::Rela) {
    ++c.numRelative;
    ++f.numAuthRela;
    return false;
  }
  if (!c.relrOffsets)
    c.relrOffsets = allocN<uint32_t>(numRels - relIdx);
  c.relrOffsets[c.numRelr++] = relIdx;
  ++f.numAuthRelr;
  return false;
}

// Dyn is false if the output has no dynamic symbol table: every relocation
// but R_AARCH64_AUTH_ABS64 is then a link-time constant, and nothing else is
// classified or counted.
template <bool Dyn, class Implicit>
static void scan(Ctx &ctx, AArch64 &target, InputSection &sec,
                 ArrayRef<Elf_Rela> rels, Implicit implicit) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const bool shared = Dyn && ctx.arg.shared;
  const bool memtag = Dyn && ctx.in.memtagGlobalDescriptors;
  const size_t n = rels.size();
  auto scanOne = [&](const ScanItem<Dyn> &it, size_t &i) {
    switch (getRelExpr(it.type)) {
    case RelExpr::None:
      break;

      // Absolute relocations:
    case RelExpr::PatchInst:
      if (!isAbsoluteSym(f, it.symIdx))
        Err(ctx) << getErrorLoc(sec, it.r.r_offset)
                 << "R_AARCH64_PATCHINST relocation against non-absolute "
                    "symbol "
                 << SymRef(f, it.symIdx);
      [[fallthrough]];
    case RelExpr::Abs:
      it.direct(RelGroup::Abs);
      break;
    case RelExpr::Abs64:
      // MTE globals may need to store the original addend: no .relr.dyn.
      it.direct(RelGroup::Abs, DynRel::Symbolic,
                !(memtag && isTaggedSym(f, it.symIdx)));
      break;
    case RelExpr::FuncInit: {
      if (it.ifunc)
        it.setFlags(HAS_DIRECT_RELOC);
      scanFuncInit(ctx, target, sec, f, it.symIdx, it.r.r_offset,
                   it.r.r_addend);
      break;
    }
      // Only the low 12 bits are used: independent of the load base.
    case RelExpr::LowBits:
      it.direct(RelGroup::LowBits);
      break;

      // PC-relative relocations: a constant unless the symbol is preemptible
      // or absolute.
    case RelExpr::PC:
      it.pcRel();
      break;

      // Page-PC relocations:
    case RelExpr::PagePC:
      it.direct(RelGroup::Rel);
      break;

      // PLT-generating relocations: a call to a non-preemptible function
      // that is not an ifunc is direct.
    case RelExpr::PltPC:
      // A PLT entry reached through a PLT32 may be an indirect branch target.
      if (it.type == R_AARCH64_PLT32 && it.symIdx >= f.getFirstGlobal())
        it.setFlags(THUNK_ACCESSED);
      it.plt();
      break;

      // GOT relocations:
    case RelExpr::GotPagePC:
    case RelExpr::Got:
    case RelExpr::GotPage:
    case RelExpr::GotPC:
      it.setFlags(NEEDS_GOT);
      break;

    case RelExpr::AuthAbs64:
      if (it.ifunc)
        it.setFlags(HAS_DIRECT_RELOC);
      if (scanAuthAbs(ctx, target, sec, f, it.symIdx, it.r.r_offset, i, n))
        it.dyn.addSymbolic();
      break;

      // AUTH GOT relocations: always a link-time constant, the address of a
      // signed GOT entry.
    case RelExpr::AuthGot:
    case RelExpr::AuthGotPC:
    case RelExpr::AuthGotPagePC:
      it.setFlags(NEEDS_GOT_AUTH);
      break;

      // TLS LE relocations:
    case RelExpr::TpRel:
      it.tlsLe();
      break;

      // TLS IE relocations:
    case RelExpr::TlsIe:
      // Otherwise optimized to Local Exec.
      if (shared || it.preemptible)
        it.setFlags(NEEDS_TLSIE);
      break;

      // TLSDESC relocations:
    case RelExpr::TlsDesc:
      if (shared)
        it.setFlags(NEEDS_TLSDESC);
      else if (it.preemptible) // Optimized to Initial Exec.
        it.setFlags(NEEDS_TLSIE);
      break;
    case RelExpr::TlsDescCall:
      break;

      // AUTH TLSDESC relocations: never optimized to LE/IE. A reference to
      // an undefined non-preemptible symbol resolves to the addend.
    case RelExpr::AuthTlsDesc:
      if (it.preemptible || !isUndefinedSym(f, it.symIdx))
        it.setFlags(NEEDS_TLSDESC_AUTH);
      break;

    case RelExpr::Unknown:
      reportUnknownRelocation(f, getErrorLoc(sec, it.r.r_offset), it.type,
                              it.symIdx);
      break;
    }
  };
  scanRelocs<Dyn>(ctx, sec, rels, implicit, scanOne);
}

void AArch64::scanSection(InputSection &sec) {
  invokeOnRelas(sec, [&](ArrayRef<Elf_Rela> rels, auto implicit) {
    dispatchDyn(ctx,
                [&](auto dyn) { scan<dyn>(ctx, *this, sec, rels, implicit); });
  });
}

// Adds the IRELATIVE relocations of R_AARCH64_FUNCINIT64, in lld's
// --threads=1 order.
void AArch64::finalizeRelocScan() {
  if (hasAuthReloc) {
    // The R_AARCH64_AUTH_RELATIVE of a file start where those of the files
    // before it end: lld's --threads=1 order.
    uint32_t rela = 0, relr = 0;
    for (ObjFile *f : ctx.objectFiles) {
      f->authRelaBase = rela;
      rela += f->numAuthRela;
      relr += f->numAuthRelr;
    }
    ctx.in.relaDyn->numInputAuth = rela;
    ctx.in.relaDyn->updateSize();
    if (ctx.in.relrAuthDyn)
      ctx.in.relrAuthDyn->numInputRelocs = relr;
  }
  if (funcInits.empty())
    return;
  // Files are scanned in parallel: put them in lld's --threads=1 order.
  DenseMap<const InputFile *, uint32_t> fileIndex;
  for (size_t i = 0; i != ctx.objectFiles.size(); ++i)
    fileIndex[ctx.objectFiles[i]] = i;
  std::stable_sort(funcInits.begin(), funcInits.end(),
                   [&](const DynamicReloc &a, const DynamicReloc &b) {
                     return fileIndex.lookup(a.sec->file) <
                            fileIndex.lookup(b.sec->file);
                   });
  for (const DynamicReloc &r : funcInits)
    ctx.in.relaDyn->addReloc(r);
}

// The plain relocations (TargetImpl.h).
struct AArch64Plain : PlainBase {
  static constexpr bool undefPCIsPlace = true, ehLocIsOutput = true;
  LLVM_ATTRIBUTE_ALWAYS_INLINE static PlainRel classify(uint32_t type) {
    switch (type) {
    case R_AARCH64_NONE:
      return {PlainExpr::None};
    case R_AARCH64_ABS64:
      return {PlainExpr::Abs, DynRel::Symbolic};
    case R_AARCH64_ABS32:
    case R_AARCH64_TLS_DTPREL64:
      return {PlainExpr::Abs};
    case R_AARCH64_PREL32:
    case R_AARCH64_PREL64:
      return {PlainExpr::PC};
    }
    return {PlainExpr::Invalid};
  }
  LLVM_ATTRIBUTE_ALWAYS_INLINE static void
  write(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val) {
    relocate(ctx, l, loc, val);
  }
};

// TLSDESC Global-Dynamic relocation are in the form:
//   adrp    x0, :tlsdesc:v             [R_AARCH64_TLSDESC_ADR_PAGE21]
//   ldr     x1, [x0, #:tlsdesc_lo12:v  [R_AARCH64_TLSDESC_LD64_LO12]
//   add     x0, x0, :tlsdesc_los:v     [R_AARCH64_TLSDESC_ADD_LO12]
//   .tlsdesccall                       [R_AARCH64_TLSDESC_CALL]
//   blr     x1
// And it can optimized to:
//   movz    x0, #0x0, lsl #16
//   movk    x0, #0x10
//   nop
//   nop
static void relaxTlsGdToLe(const RelocLoc &l, uint8_t *loc, uint64_t val) {
  checkUInt(l, val, 32);

  switch (l.type) {
  case R_AARCH64_TLSDESC_ADD_LO12:
  case R_AARCH64_TLSDESC_CALL:
    write32le(loc, 0xd503201f); // nop
    return;
  case R_AARCH64_TLSDESC_ADR_PAGE21:
    write32le(loc, 0xd2a00000 | (((val >> 16) & 0xffff) << 5)); // movz
    return;
  case R_AARCH64_TLSDESC_LD64_LO12:
    write32le(loc, 0xf2800000 | ((val & 0xffff) << 5)); // movk
    return;
  default:
    llvm_unreachable("unsupported relocation for TLS GD to LE relaxation");
  }
}

// The same sequence can be optimized to:
//   adrp    x0, :gottprel:v
//   ldr     x0, [x0, :gottprel_lo12:v]
//   nop
//   nop
static void relaxTlsGdToIe(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                           uint64_t val) {
  switch (l.type) {
  case R_AARCH64_TLSDESC_ADD_LO12:
  case R_AARCH64_TLSDESC_CALL:
    write32le(loc, 0xd503201f); // nop
    break;
  case R_AARCH64_TLSDESC_ADR_PAGE21:
    write32le(loc, 0x90000000); // adrp
    relocate(
        ctx,
        {l.sec, l.offset, R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, uint32_t(-1)},
        loc, val);
    break;
  case R_AARCH64_TLSDESC_LD64_LO12:
    write32le(loc, 0xf9400000); // ldr
    relocate(
        ctx,
        {l.sec, l.offset, R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC, uint32_t(-1)},
        loc, val);
    break;
  default:
    llvm_unreachable("unsupported relocation for TLS GD to IE relaxation");
  }
}

static void relaxTlsIeToLe(const RelocLoc &l, uint8_t *loc, uint64_t val) {
  checkUInt(l, val, 32);

  if (l.type == R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21) {
    // Generate MOVZ.
    uint32_t regNo = read32le(loc) & 0x1f;
    write32le(loc, (0xd2a00000 | regNo) | (((val >> 16) & 0xffff) << 5));
    return;
  }
  // Generate MOVK.
  uint32_t regNo = read32le(loc) & 0x1f;
  write32le(loc, (0xf2800000 | regNo) | ((val & 0xffff) << 5));
}

namespace {
// lld's AArch64Relaxer over the Elf64_Rela of one section. The relocations
// lld pairs are neighbours among those its scan recorded.
struct Relaxer {
  Ctx &ctx;
  const InputSection &sec;
  const ObjFile &f;
  const Elf_Rela *relas;
  const size_t num;
  const uint64_t secAddr;
  const bool shared;
  const ArrayRef<BranchFixup> fixups;
  // The symbols whose ADRP+LDR GOT loads cannot all be relaxed; built by the
  // first R_AARCH64_ADR_GOT_PAGE.
  SmallVector<uintptr_t, 0> unsafeToRelaxAdrpLdr;
  bool built = false;

  // True if a branch to an erratum patch replaced relocation `i`, a load:
  // build() then keeps its ADRP from being relaxed.
  bool isReplaced(size_t i) const {
    if (LLVM_LIKELY(fixups.empty()))
      return false;
    const BranchFixup *fx = findFixup(fixups, i);
    return fx && fx->type;
  }

  // The relocation after `i` that lld's scan recorded, or num.
  size_t next(size_t i) const {
    for (++i; i != num; ++i) {
      uint32_t type = relas[i].getType();
      if (type != R_AARCH64_NONE &&
          !(type == R_AARCH64_TLSDESC_CALL && shared) &&
          !isUnrecordedAuthTlsDescCall(f, relas[i]))
        break;
    }
    return i;
  }
  // Identifies the symbol of a relocation: two symbol table entries of a
  // file can name the same global.
  uintptr_t symKey(uint32_t symIdx) const {
    if (symIdx >= f.getFirstGlobal())
      return uintptr_t(f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]);
    return symIdx;
  }

  bool isLegalAdrpLdrRelaxationCandidate(const Elf_Rela &adrpRel,
                                         const Elf_Rela &ldrRel) const;
  void build();
  bool tryRelaxAdrpAdd(const Elf_Rela &adrpRel, const Elf_Rela &addRel,
                       uint8_t *buf) const;
  bool tryRelaxAdrpLdr(const Elf_Rela &adrpRel, const Elf_Rela &ldrRel,
                       uint8_t *buf);
};
} // namespace

bool Relaxer::tryRelaxAdrpAdd(const Elf_Rela &adrpRel, const Elf_Rela &addRel,
                              uint8_t *buf) const {
  // When the address of sym is within the range of ADR then
  // we may relax
  // ADRP xn, sym
  // ADD  xn, xn, :lo12: sym
  // to
  // NOP
  // ADR xn, sym
  if (!ctx.arg.relax || addRel.getType() != R_AARCH64_ADD_ABS_LO12_NC)
    return false;
  // Check if the relocations apply to consecutive instructions.
  if (adrpRel.r_offset + 4 != addRel.r_offset)
    return false;
  if (symKey(adrpRel.getSymbol()) != symKey(addRel.getSymbol()))
    return false;
  if (adrpRel.r_addend != 0 || addRel.r_addend != 0)
    return false;

  uint32_t adrpInstr = read32le(buf + adrpRel.r_offset);
  uint32_t addInstr = read32le(buf + addRel.r_offset);
  // Check if the first instruction is ADRP and the second instruction is ADD.
  if ((adrpInstr & 0x9f000000) != 0x90000000 ||
      (addInstr & 0xffc00000) != 0x91000000)
    return false;
  uint32_t adrpDestReg = adrpInstr & 0x1f;
  uint32_t addDestReg = addInstr & 0x1f;
  uint32_t addSrcReg = (addInstr >> 5) & 0x1f;
  if (adrpDestReg != addDestReg || adrpDestReg != addSrcReg)
    return false;

  // Check if the address difference is within 1MiB range.
  int64_t val =
      getRelocSymVA(f, adrpRel.getSymbol(), 0) - (secAddr + addRel.r_offset);
  if (val < -1024 * 1024 || val >= 1024 * 1024)
    return false;

  // nop
  write32le(buf + adrpRel.r_offset, 0xd503201f);
  // adr x_<dest_reg>
  write32le(buf + addRel.r_offset, 0x10000000 | adrpDestReg);
  relocate(ctx,
           {sec, addRel.r_offset, R_AARCH64_ADR_PREL_LO21, adrpRel.getSymbol()},
           buf + addRel.r_offset, val);
  return true;
}

bool Relaxer::isLegalAdrpLdrRelaxationCandidate(const Elf_Rela &adrpRel,
                                                const Elf_Rela &ldrRel) const {
  // Check if the relocations apply to consecutive instructions.
  if (adrpRel.r_offset + 4 != ldrRel.r_offset)
    return false;
  // Check if the relocations reference the same symbol and
  // skip undefined, preemptible and STT_GNU_IFUNC symbols.
  const uint32_t symIdx = adrpRel.getSymbol();
  if (symKey(symIdx) != symKey(ldrRel.getSymbol()))
    return false;
  // An ifunc with a direct relocation is its .iplt entry by now: a function.
  SymRef ref(f, symIdx);
  if (!ref.isDefined() || ref.isPreemptible() ||
      (ref.getType() == STT_GNU_IFUNC &&
       !(getSymFlags(f, symIdx) & HAS_DIRECT_RELOC)))
    return false;
  const bool absolute = !ref.getSection();
  // Check if the addends of the both relocations are zero.
  if (adrpRel.r_addend != 0 || ldrRel.r_addend != 0)
    return false;
  // The section's bytes as they are in the file: nothing is applied yet.
  const uint8_t *data = sec.content().data();
  if (!data) // SHT_NOBITS
    return false;
  uint32_t adrpInstr = read32le(data + adrpRel.r_offset);
  uint32_t ldrInstr = read32le(data + ldrRel.r_offset);
  // Check if the first instruction is ADRP and the second instruction is LDR.
  if ((adrpInstr & 0x9f000000) != 0x90000000 ||
      (ldrInstr & 0x3b000000) != 0x39000000)
    return false;
  // Check the value of the sf bit.
  if (!(ldrInstr >> 31))
    return false;
  uint32_t adrpDestReg = adrpInstr & 0x1f;
  uint32_t ldrDestReg = ldrInstr & 0x1f;
  uint32_t ldrSrcReg = (ldrInstr >> 5) & 0x1f;
  // Check if ADPR and LDR use the same register.
  if (adrpDestReg != ldrDestReg || adrpDestReg != ldrSrcReg)
    return false;

  // GOT references to absolute symbols can't be relaxed to use ADRP/ADD in
  // position-independent code because these instructions produce a relative
  // address.
  if (ctx.arg.isPic && absolute)
    return false;
  // Check if the address difference is within 4GB range.
  int64_t val = getAArch64Page(getRelocSymVA(f, symIdx, 0)) -
                getAArch64Page(secAddr + adrpRel.r_offset);
  return val == SignExtend64(val, 33);
}

// For a given symbol R_AARCH64_ADR_GOT_PAGE and R_AARCH64_LD64_GOT_LO12_NC
// relaxation is all-or-nothing. We can't relax only some of them, as there
// may be a jump destination between the two relocations.
void Relaxer::build() {
  built = true;
  auto insert = [&](uint32_t symIdx) {
    uintptr_t key = symKey(symIdx);
    if (!is_contained(unsafeToRelaxAdrpLdr, key))
      unsafeToRelaxAdrpLdr.push_back(key);
  };
  for (size_t i = next(size_t(-1)); i != num; i = next(i)) {
    if (isReplaced(i))
      continue;
    uint32_t type = relas[i].getType();
    if (type == R_AARCH64_ADR_GOT_PAGE) {
      size_t j = next(i);
      if (j != num && !isReplaced(j) &&
          relas[j].getType() == R_AARCH64_LD64_GOT_LO12_NC &&
          !is_contained(unsafeToRelaxAdrpLdr, symKey(relas[i].getSymbol())) &&
          isLegalAdrpLdrRelaxationCandidate(relas[i], relas[j])) {
        i = j;
        continue;
      }
      insert(relas[i].getSymbol());
    } else if (type == R_AARCH64_LD64_GOT_LO12_NC) {
      insert(relas[i].getSymbol());
    }
  }
}

bool Relaxer::tryRelaxAdrpLdr(const Elf_Rela &adrpRel, const Elf_Rela &ldrRel,
                              uint8_t *buf) {
  // When the definition of sym is not preemptible then we may
  // be able to relax
  // ADRP xn, :got: sym
  // LDR xn, [ xn :got_lo12: sym]
  // to
  // ADRP xn, sym
  // ADD xn, xn, :lo_12: sym

  if (!ctx.arg.relax || ldrRel.getType() != R_AARCH64_LD64_GOT_LO12_NC)
    return false;
  if (!built)
    build();
  const uint32_t symIdx = adrpRel.getSymbol();
  if (is_contained(unsafeToRelaxAdrpLdr, symKey(symIdx)))
    return false;

  uint32_t adrpInstr = read32le(buf + adrpRel.r_offset);
  uint32_t adrpDestReg = adrpInstr & 0x1f;

  // adrp x_<dest_reg>
  write32le(buf + adrpRel.r_offset, 0x90000000 | adrpDestReg);
  // add x_<dest reg>, x_<dest reg>
  write32le(buf + ldrRel.r_offset,
            0x91000000 | adrpDestReg | (adrpDestReg << 5));

  uint64_t symVA = getRelocSymVA(f, symIdx, 0);
  relocate(ctx, {sec, adrpRel.r_offset, R_AARCH64_ADR_PREL_PG_HI21, symIdx},
           buf + adrpRel.r_offset,
           getAArch64Page(symVA) - getAArch64Page(secAddr + adrpRel.r_offset));
  relocate(ctx, {sec, ldrRel.r_offset, R_AARCH64_ADD_ABS_LO12_NC, symIdx},
           buf + ldrRel.r_offset, symVA);
  // The pair is now ADRP+ADD of the symbol with zero addends.
  Elf_Rela addRel = ldrRel;
  addRel.setSymbolAndType(symIdx, R_AARCH64_ADD_ABS_LO12_NC);
  tryRelaxAdrpAdd(adrpRel, addRel, buf);
  return true;
}

// Applies a branch that goes to a thunk or that the linker made, in place of
// relocation `r` (null for a branch the linker added).
static void relocateFixup(Ctx &ctx, const InputSection &sec, uint64_t secAddr,
                          uint8_t *buf, const BranchFixup &fx,
                          const Elf_Rela *r) {
  const uint32_t type = fx.type ? fx.type : r->getType();
  const uint64_t offset = fx.type ? fx.offset : uint64_t(r->r_offset);
  const uint64_t p = secAddr + offset;
  uint64_t val;
  // The addend of a branch to a thunk is cleared, as in lld.
  if (fx.thunk)
    val = fx.thunk->getVA(ctx) - p;
  else if (fx.dest.isInPlt(ctx))
    val = fx.dest.getPltVA(ctx) + fx.addend - p;
  else if (fx.dest.isUndefined())
    val = type == R_AARCH64_PLT32 ? fx.addend : fx.addend + 4;
  else
    val = fx.dest.getVA(ctx, fx.addend) - p;
  if (LLVM_LIKELY(!fx.type && isInt<28>(val)))
    return relocate(ctx, {sec, offset, type, r->getSymbol()}, buf + offset,
                    val);
  // A range error names the destination, which may be of another file.
  SymRef thunk(fx.thunk);
  redirectedDest = fx.thunk ? &thunk : &fx.dest;
  relocate(ctx, {sec, offset, type, r ? r->getSymbol() : uint32_t(-1)},
           buf + offset, val);
  redirectedDest = nullptr;
}

// Rewrites the adrp, ldr, add and call of an AUTH TLSDESC sequence to
// mrs x0, tpidr_el0; neg x0, x0; nop; nop: the symbol resolves to zero.
static void relaxAuthTlsDescForNonPreemptibleUndefined(uint8_t *loc,
                                                       uint32_t type) {
  switch (type) {
  case R_AARCH64_AUTH_TLSDESC_ADR_PAGE21:
    write32le(loc, 0xd53bd040); // mrs x0, tpidr_el0
    return;
  case R_AARCH64_AUTH_TLSDESC_LD64_LO12:
    write32le(loc, 0xcb0003e0); // neg x0, x0
    return;
  case R_AARCH64_AUTH_TLSDESC_ADD_LO12:
  case R_AARCH64_AUTH_TLSDESC_CALL:
    write32le(loc, 0xd503201f); // nop
    return;
  default:
    llvm_unreachable("unsupported relocation for non-preemptible undefined "
                     "AUTH TLSDESC relaxation");
  }
}

// Applies relocation `relIdx` of `sec`, an R_AARCH64_AUTH_ABS64, as the scan
// classified it. authCur is the section's cursor into .rela.dyn.
template <class DynWriter>
LLVM_ATTRIBUTE_NOINLINE static void
relocateAuthAbs(Ctx &ctx, DynWriter &dyn, const RelocLoc &l,
                const InputSection &sec, const ObjFile &f, uint32_t relIdx,
                uint64_t p, int64_t a, uint8_t *loc, uint8_t *&authCur) {
  uint64_t val;
  switch (classifyAuth(ctx, sec, f, l.symIdx, l.offset)) {
  case AuthAction::Const:
    // Resolve to the addend. No dynamic relocation and corresponding signing
    // schema encoding is needed.
    write64(ctx, loc, a);
    return;
  case AuthAction::Error:
    return;
  case AuthAction::Symbolic:
    if (dyn.relocateSymbolic(l.type, l.symIdx, p, a) != DynPlace::Addend)
      return;
    val = a;
    break;
  case AuthAction::Relr: {
    const DynRelCount &c = f.authRelCounts[sec.shndx];
    // Moved to .rela.dyn by the address loop: the place is left as it is.
    if (!std::binary_search(c.relrOffsets, c.relrOffsets + c.numRelr, relIdx))
      return;
    val = getRelocSymVA(f, l.symIdx, a);
    break;
  }
  case AuthAction::Rela: {
    const RelocationSection &r = *ctx.in.relaDyn;
    if (!authCur)
      authCur = r.buf + size_t(r.inputAuthStart + f.authRelaBase +
                               f.authRelCounts[sec.shndx].relativeStart) *
                            r.relEntSize;
    val = getRelocSymVA(f, l.symIdx, a);
    emitDynRel(authCur, r.relFormat, p, R_AARCH64_AUTH_RELATIVE, val);
    if (ctx.in.memtagGlobalDescriptors && isTaggedSym(f, l.symIdx) &&
        isOutsideTaggedSym(f, l.symIdx, a))
      val = -a;
    else if (!ctx.arg.writeAddends)
      return;
    break;
  }
  }
  relocate(ctx, l, loc, val);
}

// Applies relocations [relas, relas + n) to the bytes of `sec` at buf. Their
// symbols are those of the file of relSec: `sec` itself, or the section that
// the Patch843419Section `sec` took its relocation from.
template <int Dyn>
static void relocateImpl(Ctx &ctx, InputSection &sec, InputSection &relSec,
                         const Elf_Rela *relas, const size_t n, uint8_t *buf,
                         ArrayRef<BranchFixup> fixups) {
  auto &f = *static_cast<ObjFile *>(relSec.file);
  const uint64_t secAddr = sec.getVA();
  const bool pic = Dyn && ctx.arg.isPic;
  const bool shared = Dyn && ctx.arg.shared;
  DynRelWriterFor<Dyn> dyn(ctx, relSec);
  const bool memtag = ctx.in.memtagGlobalDescriptors != nullptr;
  Relaxer relaxer{ctx, sec, f, relas, n, secAddr, shared, fixups};
  // Where the section's R_AARCH64_AUTH_RELATIVE go; set by the first one.
  uint8_t *authCur = nullptr;
  for (size_t i = 0; i < n; ++i) {
    const Elf_Rela &r = relas[i];
    if (LLVM_UNLIKELY(!fixups.empty()) && fixups[0].relIdx == i) {
      relocateFixup(ctx, sec, secAddr, buf, fixups[0], &r);
      fixups = fixups.slice(1);
      continue;
    }
    const uint32_t type = r.getType(), symIdx = r.getSymbol();
    uint8_t *loc = buf + r.r_offset;
    const uint64_t p = secAddr + r.r_offset;
    const int64_t a = r.r_addend;
    const RelocLoc l{sec, r.r_offset, type, symIdx};
    const bool preemptible = Dyn && isPreemptibleSym(f, symIdx);
    // Only then can a relocation be other than a link-time constant.
    const bool slow = Dyn && (preemptible || pic);
    uint64_t val;
    auto symVA = [&]() __attribute__((always_inline)) {
      return getRelocSymVA(f, symIdx, a);
    };
    auto viaDyn = [&](bool mayBeDyn, RelGroup g, DynRel rel,
                      const auto &compute) __attribute__((always_inline)) {
      return dyn.resolve(mayBeDyn, g, rel, type, symIdx, r.r_offset, p, a, val,
                         compute);
    };
    switch (getRelExpr(type)) {
      // Branches: to the PLT entry, or direct.
    case RelExpr::PltPC:
      if (LLVM_UNLIKELY(preemptible || isInIplt(f, symIdx)))
        val = getPltVA(f, symIdx) + a - p;
      // A branch to an undefined weak symbol resolves to the next
      // instruction, a PLT32 to the place.
      else if (LLVM_UNLIKELY(isUndefinedSym(f, symIdx)))
        val = type == R_AARCH64_PLT32 ? a : a + 4;
      else
        val = getRelocSymVA(f, symIdx, a) - p;
      break;

    case RelExpr::PC:
      if (!viaDyn(preemptible, RelGroup::Rel, DynRel::None, [&] {
            // An undefined weak symbol resolves to the place.
            return LLVM_UNLIKELY(isUndefinedSym(f, symIdx)) ? a : symVA() - p;
          }))
        continue;
      break;

    case RelExpr::PagePC: {
      if (preemptible && dyn.relocate(RelGroup::Rel, DynRel::None, type, symIdx,
                                      r.r_offset, p, a) == DynPlace::Skip)
        continue;
      if (type == R_AARCH64_ADR_PREL_PG_HI21) {
        size_t j = relaxer.next(i);
        if (j != n && relaxer.tryRelaxAdrpAdd(r, relas[j], buf)) {
          i = j;
          continue;
        }
      }
      // A hidden undefined weak symbol is STB_LOCAL: it resolves to 0.
      const Symbol *s = symIdx >= f.getFirstGlobal()
                            ? f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]
                            : nullptr;
      bool undefWeak =
          s && s->isUndefWeak() && finalBinding(ctx, *s) == STB_WEAK;
      val = getAArch64Page(undefWeak ? p + a : getRelocSymVA(f, symIdx, a)) -
            getAArch64Page(p);
      break;
    }

    case RelExpr::PatchInst:
      if (isUndefinedSym(f, symIdx))
        continue;
      [[fallthrough]];
    case RelExpr::Abs:
      if (!viaDyn(slow, RelGroup::Abs, DynRel::None, symVA))
        continue;
      break;
    case RelExpr::Abs64:
      if (slow) {
        const bool tagged = memtag && isTaggedSym(f, symIdx);
        DynPlace place = dyn.relocate(RelGroup::Abs, DynRel::Symbolic, type,
                                      symIdx, r.r_offset, p, a, !tagged);
        if (LLVM_UNLIKELY(tagged) && isOutsideTaggedSym(f, symIdx, a) &&
            dyn.classify(RelGroup::Abs, DynRel::Symbolic, symIdx) ==
                DynAction::Relative) {
          write64(ctx, loc, -a);
          continue;
        }
        if (place == DynPlace::Skip)
          continue;
        if (place == DynPlace::Addend) {
          write64(ctx, loc, a);
          continue;
        }
      }
      write64(ctx, loc, getRelocSymVA(f, symIdx, a));
      continue;
    case RelExpr::AuthAbs64:
      relocateAuthAbs(ctx, dyn, l, relSec, f, i, p, a, loc, authCur);
      continue;
    case RelExpr::LowBits:
      if (!viaDyn(preemptible, RelGroup::LowBits, DynRel::None, symVA))
        continue;
      break;

    case RelExpr::GotPagePC: {
      size_t j = relaxer.next(i);
      // Tagged symbols have upper address bits that are added by the dynamic
      // loader, and thus need the full 64-bit GOT entry: no relaxation.
      if (j != n && !(memtag && isTaggedSym(f, symIdx)) &&
          relaxer.tryRelaxAdrpLdr(r, relas[j], buf)) {
        i = j;
        continue;
      }
      [[fallthrough]];
    }
    case RelExpr::AuthGotPagePC:
      val = getAArch64Page(getGotVA(f, symIdx) + a) - getAArch64Page(p);
      break;
    case RelExpr::Got:
    case RelExpr::AuthGot:
      val = getGotVA(f, symIdx) + a;
      break;
    case RelExpr::GotPage:
      val = getGotVA(f, symIdx) + a - getAArch64Page(ctx.in.got->getVA());
      break;
    case RelExpr::GotPC:
    case RelExpr::AuthGotPC:
      val = getGotVA(f, symIdx) + a - p;
      break;

    case RelExpr::TpRel:
      // The scan reported an error.
      if (shared)
        continue;
      if (!viaDyn(slow, RelGroup::Abs, DynRel::None,
                  [&] { return getTpRel(f, symIdx, a); }))
        continue;
      break;

    case RelExpr::TlsIe:
      if (!shared && !preemptible) {
        relaxTlsIeToLe(l, loc, getTpRel(f, symIdx, a));
        continue;
      }
      val = getGotVA(f, symIdx) + a;
      if (type == R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21)
        val = getAArch64Page(val) - getAArch64Page(p);
      break;

    case RelExpr::TlsDesc:
      if (!shared && !preemptible) {
        relaxTlsGdToLe(l, loc, getTpRel(f, symIdx, a));
        continue;
      }
      val = (shared ? getTlsDescVA(f, symIdx) : getGotVA(f, symIdx)) + a;
      if (type == R_AARCH64_TLSDESC_ADR_PAGE21)
        val = getAArch64Page(val) - getAArch64Page(p);
      if (shared)
        break;
      relaxTlsGdToIe(ctx, l, loc, val);
      continue;
    case RelExpr::TlsDescCall:
      // Optimized to Initial Exec or Local Exec: a nop either way.
      if (!shared)
        relaxTlsGdToLe(l, loc, getTpRel(f, symIdx, a));
      continue;

    case RelExpr::AuthTlsDesc:
      if (!preemptible && isUndefinedSym(f, symIdx)) {
        relaxAuthTlsDescForNonPreemptibleUndefined(loc, type);
        continue;
      }
      if (type == R_AARCH64_AUTH_TLSDESC_CALL)
        continue;
      val = getTlsDescVA(f, symIdx) + a;
      if (type == R_AARCH64_AUTH_TLSDESC_ADR_PAGE21)
        val = getAArch64Page(val) - getAArch64Page(p);
      break;

    default:
      // R_AARCH64_NONE, R_AARCH64_FUNCINIT64 (the place is left to its
      // IRELATIVE), or a type the scan reported.
      continue;
    }
    relocate(ctx, l, loc, val);
  }
  // The branches the linker added.
  for (const BranchFixup &fx : fixups)
    relocateFixup(ctx, sec, secAddr, buf, fx, nullptr);
}

void AArch64::relocateAlloc(InputSection &sec, uint8_t *buf) {
  AArch64::relocateAlloc(sec, buf, ArrayRef<Elf_Rela>());
}

void AArch64::relocateAlloc(InputSection &sec, uint8_t *buf,
                            ArrayRef<Elf_Rela> given) {
  InputSection *relSec = &sec;
  const Elf_Rela *relas;
  size_t num;
  Elf_Rela moved;
  if (LLVM_UNLIKELY(sec.kind == InputSection::Synthetic)) {
    // A Patch843419Section: the relocation of the instruction it copied.
    auto &ps = static_cast<Patch843419Section &>(sec);
    relSec = const_cast<InputSection *>(ps.patchee);
    num = ps.movedRel != uint32_t(-1);
    if (num) {
      moved = getRelas(*relSec)[ps.movedRel];
      moved.r_offset = 0;
    }
    relas = &moved;
  } else {
    // The relaxations look at the next relocation.
    ArrayRef<Elf_Rela> rels = given.data() ? given : getRelas(sec);
    relas = rels.data();
    num = rels.size();
  }
  // Sorted by relocation index; empty for almost every section.
  ArrayRef<BranchFixup> fixups = getBranchFixups(ctx, sec);
  dispatchDynApply(ctx, [&](auto dyn) {
    relocateImpl<dyn>(ctx, sec, *relSec, relas, num, buf, fixups);
  });
}

PatcheeReloc elf::getAArch64PatcheeReloc(Ctx &ctx, const InputSection &sec,
                                         uint64_t offset) {
  auto &f = *static_cast<const ObjFile *>(sec.file);
  ArrayRef<Elf_Rela> rels = getRelas(sec);
  for (size_t i = 0; i != rels.size(); ++i) {
    const Elf_Rela &r = rels[i];
    if (r.r_offset != offset)
      continue;
    const uint32_t type = r.getType(), symIdx = r.getSymbol();
    // lld's scan keeps no Relocation for these: its search does not see them.
    if (type == R_AARCH64_NONE || type == R_AARCH64_FUNCINIT64 ||
        (type == R_AARCH64_TLSDESC_CALL && ctx.arg.shared))
      continue;
    if (type == R_AARCH64_JUMP26)
      return {PatcheeReloc::Skip};
    // Optimized to Local Exec: the ADRP becomes a MOVZ.
    if ((type == R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 ||
         type == R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC) &&
        !ctx.arg.shared && !isPreemptibleSym(f, symIdx))
      return {PatcheeReloc::Skip};
    return {PatcheeReloc::Move, uint32_t(i)};
  }
  return {PatcheeReloc::None};
}

// lld's needsThunk for a relocation of an executable section; the callers
// test the type. Sets `near` if the branch is in range by less than thunkSlack.
static bool needsThunk(const ObjFile &f, const Elf_Rela &r, uint64_t src,
                       bool &near) {
  const uint32_t symIdx = r.getSymbol();
  bool plt = isPreemptibleSym(f, symIdx) || isInIplt(f, symIdx);
  // If s is an undefined weak symbol and does not have a PLT entry then it will
  // be resolved as a branch to the next instruction. If it is hidden, its
  // binding has been converted to local, so we just check isUndefined() here. A
  // undefined non-weak symbol will have been errored.
  if (!plt && isUndefinedSym(f, symIdx))
    return false;
  uint64_t dst =
      plt ? getPltVA(f, symIdx) : getRelocSymVA(f, symIdx, r.r_addend);
  if (LLVM_LIKELY(
          isBranchInRange(r.getType(), src, dst, TargetInfo::thunkSlack)))
    return false;
  const bool inRange = isBranchInRange(r.getType(), src, dst);
  near |= inRange;
  return !inRange;
}

bool AArch64::needsThunk(uint32_t type, uint64_t branchAddr, const SymRef &s,
                         int64_t a) const {
  // A branch to a preemptible symbol or to an ifunc goes to its PLT entry.
  const Symbol *sym = s.global();
  bool plt = sym ? sym->isPreemptible || sym->isInIplt
                 : isInIplt(*s.localFile(), s.localIdx());
  if (!plt && s.isUndefined())
    return false;
  // The scan reported the undefined symbol: lld has dropped the relocation.
  if (sym && sym->isPreemptible && !sym->isInPlt(ctx))
    return false;
  // ELF for the ARM 64-bit architecture, section Call and Jump relocations
  // only permits range extension thunks for R_AARCH64_CALL26 and
  // R_AARCH64_JUMP26 relocation types.
  if (!isThunkableBranch(type))
    return false;
  uint64_t dst = plt ? s.getPltVA(ctx) : s.getVA(ctx, a);
  return !inBranchRange(type, branchAddr, dst);
}

uint32_t AArch64::getThunkSectionSpacing() const {
  // See comment in Arch/ARM.cpp for a more detailed explanation of
  // getThunkSectionSpacing(). For AArch64 the only branches we are permitted to
  // Thunk have a range of +/- 128 MiB
  return (128 * 1024 * 1024) - 0x30000;
}

void AArch64::findOutOfRangeBranches(InputSection &sec, ArenaVec<uint32_t> &out,
                                     bool &near) const {
  auto &f = *static_cast<ObjFile *>(sec.file);
  ArrayRef<Elf_Rela> rels = getRelas(sec);
  const uint64_t secAddr = sec.getVA();
  for (size_t i = 0; i != rels.size(); ++i) {
    const Elf_Rela &r = rels[i];
    if (isThunkableBranch(r.getType()) &&
        LLVM_UNLIKELY(::needsThunk(f, r, secAddr + r.r_offset, near)))
      out.push_back(i);
  }
}

AArch64BtiPac::AArch64BtiPac(Ctx &ctx) : AArch64(ctx) {
  btiHeader = (ctx.arg.andFeatures & GNU_PROPERTY_AARCH64_FEATURE_1_BTI);
  // A BTI (Branch Target Indicator) Plt Entry is only required if the
  // address of the PLT entry can be taken by the program, which permits an
  // indirect jump to the PLT entry. This can happen when the address
  // of the PLT entry for a function is canonicalised due to the address of
  // the function in an executable being taken by a shared library, or
  // non-preemptible ifunc referenced by non-GOT-generating, non-PLT-generating
  // relocations.
  // The PAC PLT entries require dynamic loader support and this isn't known
  // from properties in the objects, so we use the command line flag.
  // By default we only use hint-space instructions, but if we detect the
  // PAuthABI, which requires v8.3-A, we can use the non-hint space
  // instructions.

  if (!ctx.arg.zPacPlt)
    pacEntryKind = PEK_NoAuth;
  else if (ctx.aarch64PauthAbiCoreInfo &&
           ctx.aarch64PauthAbiCoreInfo->isValid())
    pacEntryKind = PEK_Auth;
  else
    pacEntryKind = PEK_AuthHint;
  pltEntrySize = 24;
  ipltEntrySize = 24;
}

void AArch64BtiPac::writePltHeader(uint8_t *buf) const {
  // PltHeader is called indirectly by plt[N]. Prefix the code with a BTI C
  // instruction.
  if (btiHeader)
    write32le(buf, 0xd503245f); // bti c
  writePltHeaderAt(ctx, buf, btiHeader ? 4 : 0);
}

void AArch64BtiPac::writePlt(uint8_t *buf, const Symbol &sym,
                             uint64_t pltEntryAddr) const {
  // The PLT entry is of the form: [bti c] adrp ldr add (branch) [nop]

  // NEEDS_COPY indicates a non-ifunc canonical PLT entry whose address may
  // escape to shared objects. isInIplt indicates a non-preemptible ifunc. Its
  // address may escape if referenced by a direct relocation. If relative
  // vtables are used then if the vtable is in a shared object the offsets will
  // be to the PLT entry. The condition is conservative.
  bool hasBti = btiHeader && (sym.hasFlag(NEEDS_COPY) || sym.isInIplt ||
                              sym.hasFlag(THUNK_ACCESSED));
  if (hasBti) {
    write32le(buf, 0xd503245f); // bti c
    buf += 4;
    pltEntryAddr += 4;
  }
  AArch64::writePlt(buf, sym, pltEntryAddr);

  constexpr uint32_t nop = 0xd503201f;
  write32le(buf + 16, nop);
  if (pacEntryKind == PEK_AuthHint) {
    write32le(buf + 12, 0xd503219f); // autia1716
    write32le(buf + 16, 0xd61f0220); // br x17
  } else if (pacEntryKind == PEK_Auth) {
    write32le(buf + 12, 0xd71f0a30); // braa x17, x16
  }
  // Without the BTI c instruction, round out the size.
  if (!hasBti)
    write32le(buf + 20, nop);
}

bool AArch64::isDroppedByScan(const InputSection &sec, const Elf_Rela *relas,
                              size_t i) const {
  auto &f = *static_cast<const ObjFile *>(sec.file);
  const Elf_Rela &r = relas[i];
  const uint32_t type = r.getType(), symIdx = r.getSymbol();
  // The place of a FUNCINIT64 is left to its IRELATIVE.
  if (type == R_AARCH64_NONE || type == R_AARCH64_FUNCINIT64 ||
      (type == R_AARCH64_TLSDESC_CALL && ctx.arg.shared) ||
      isUnrecordedAuthTlsDescCall(f, r))
    return true;
  return type == R_AARCH64_ABS64 &&
         DynRelocContext(ctx, sec).getPlace(RelGroup::Abs, DynRel::Symbolic,
                                            symIdx, r.r_offset,
                                            r.r_addend) == DynPlace::Skip;
}

namespace {
struct BranchToBranchTraits {
  // The relocation of a B is at the instruction; its addend is the effective
  // one.
  static constexpr uint64_t jumpRelocOffset = 0;
  static constexpr int64_t addendBias = 0;

  static std::optional<uint64_t> getControlTransferAddend(const ObjFile &f,
                                                          const Elf_Rela &r) {
    // Identify a control transfer relocation for the branch-to-branch
    // optimization. A "control transfer relocation" means a B or BL
    // target but it also includes relative vtable relocations for example.
    //
    // We require the relocation type to be JUMP26, CALL26 or PLT32. With a
    // relocation type of PLT32 the value may be assumed to be used for
    // branching directly to the symbol and the addend is only used to produce
    // the relocated value (hence the effective addend is always 0). This is
    // because if a PLT is needed the addend will be added to the address of
    // the PLT, and it doesn't make sense to branch into the middle of a PLT.
    // For example, relative vtable relocations use PLT32 and 0 or a positive
    // value as the addend but still are used to branch to the symbol.
    //
    // With JUMP26 or CALL26 the only reasonable interpretation of a non-zero
    // addend is that we are branching to symbol+addend so that becomes the
    // effective addend.
    uint32_t type = r.getType();
    if (type == R_AARCH64_PLT32)
      return 0;
    if (type == R_AARCH64_JUMP26 || type == R_AARCH64_CALL26)
      return r.r_addend;
    return std::nullopt;
  }

  // lld looks for the relocation alone.
  static bool isJump(ArrayRef<uint8_t>, uint64_t) { return true; }
  static bool isJumpReloc(uint32_t type) { return type == R_AARCH64_JUMP26; }

  static BranchFixup makeFixup(uint32_t relIdx, const Elf_Rela &r1,
                               const SymRef &, const BranchFixup &r2) {
    // With PLT32 we must respect the original addend as that affects the
    // value's interpretation. With the other relocation types the original
    // addend is irrelevant because it referred to an offset within the
    // original target section so we overwrite it.
    int64_t addend =
        r1.getType() == R_AARCH64_PLT32 ? r1.r_addend + r2.addend : r2.addend;
    return {relIdx, r1.getType(), r1.r_offset, r2.dest, addend};
  }
};
} // namespace

void AArch64::applyBranchToBranchOpt() {
  BranchToBranch<BranchToBranchTraits>(ctx).run();
}

void elf::setAArch64TargetInfo(Ctx &ctx) {
  if ((ctx.arg.andFeatures & GNU_PROPERTY_AARCH64_FEATURE_1_BTI) ||
      ctx.arg.zPacPlt)
    ctx.target.reset(new AArch64BtiPac(ctx));
  else
    ctx.target.reset(new AArch64(ctx));
}
