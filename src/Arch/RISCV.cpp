//===- RISCV.cpp - port of lld/ELF/Arch/RISCV.cpp -------------------------===//

// RV32 and RV64. Scan and apply each switch on the type and must decide alike;
// the apply writes a relaxed section from its input bytes and its RelaxAux.

#include "DynRelocs.h"
#include "DynamicSections.h"
#include "InputFiles.h"
#include "OutputSections.h"
#include "Relocatable.h"
#include "Relocations.h"
#include "Support/ELFAttributeParser.h"
#include "Support/LEB128.h"
#include "Support/RISCVISAInfo.h"
#include "Support/TimeProfiler.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include "Target.h"
#include "TargetImpl.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

namespace {
class RISCV final : public TargetInfo {
public:
  RISCV(Ctx &);
  uint32_t calcEFlags() const override;
  void scanSection(InputSection &sec) override;
  void scanEhSection(EhInputSection &sec) override;
  void relocateAlloc(InputSection &sec, uint8_t *buf) override;
  void relocateNonAlloc(InputSection &sec, uint8_t *buf) override;
  void relocateEh(EhInputSection &sec, uint8_t *buf) override;
  bool readImplicitAddend(const uint8_t *buf, uint32_t type,
                          int64_t &a) const override;
  void relocateAbs(const RelocLoc &l, uint8_t *loc,
                   uint64_t val) const override;
  void writeGotPlt(uint8_t *buf, const Symbol &s) const override;
  void writePltHeader(uint8_t *buf) const override;
  void writePlt(uint8_t *buf, const Symbol &sym,
                uint64_t pltEntryAddr) const override;
  bool isDroppedByScan(const InputSection &sec, const Elf_Rela *relas,
                       size_t i) const override;
  bool relaxOnce(int pass) override;
  bool synthesizeAlign(uint64_t &dot, InputSection *sec) override;
  void finalizeRelax(int passes) override;

private:
  // The following two variables are used by synthesized ALIGN relocations.
  InputSection *baseSec = nullptr;
  // r_offset and r_addend pairs.
  SmallVector<std::pair<uint64_t, uint64_t>, 0> synthesizedAligns;
};
} // namespace

// These are internal relocation numbers for GP/X0 relaxation. They aren't part
// of the psABI spec.
#define INTERNAL_R_RISCV_GPREL_I 256
#define INTERNAL_R_RISCV_GPREL_S 257
#define INTERNAL_R_RISCV_X0REL_I 258
#define INTERNAL_R_RISCV_X0REL_S 259

static const uint64_t dtpOffset = 0x800;

namespace {
enum Op {
  ADDI = 0x13,
  AUIPC = 0x17,
  JALR = 0x67,
  LD = 0x3003,
  LUI = 0x37,
  LW = 0x2003,
  SRLI = 0x5013,
  SUB = 0x40000033,
};

enum Reg {
  X_X0 = 0,
  X_RA = 1,
  X_GP = 3,
  X_TP = 4,
  X_T0 = 5,
  X_T1 = 6,
  X_T2 = 7,
  X_A0 = 10,
  X_T3 = 28,
};
} // namespace

static uint32_t hi20(uint32_t val) { return (val + 0x800) >> 12; }
static uint32_t lo12(uint32_t val) { return val & 4095; }

static uint32_t itype(uint32_t op, uint32_t rd, uint32_t rs1, uint32_t imm) {
  return op | (rd << 7) | (rs1 << 15) | (imm << 20);
}
static uint32_t rtype(uint32_t op, uint32_t rd, uint32_t rs1, uint32_t rs2) {
  return op | (rd << 7) | (rs1 << 15) | (rs2 << 20);
}
static uint32_t utype(uint32_t op, uint32_t rd, uint32_t imm) {
  return op | (rd << 7) | (imm << 12);
}

// Extract bits v[begin:end], where range is inclusive, and begin must be < 63.
static uint32_t extractBits(uint64_t v, uint32_t begin, uint32_t end) {
  return (v & ((1ULL << (begin + 1)) - 1)) >> end;
}

static uint32_t setLO12_I(uint32_t insn, uint32_t imm) {
  return (insn & 0xfffff) | (imm << 20);
}
static uint32_t setLO12_S(uint32_t insn, uint32_t imm) {
  return (insn & 0x1fff07f) | (extractBits(imm, 11, 5) << 25) |
         (extractBits(imm, 4, 0) << 7);
}

RISCV::RISCV(Ctx &ctx) : TargetInfo(ctx) {
  copyRel = R_RISCV_COPY;
  pltRel = R_RISCV_JUMP_SLOT;
  relativeRel = R_RISCV_RELATIVE;
  iRelativeRel = R_RISCV_IRELATIVE;
  if (ctx.arg.is64) {
    symbolicRel = R_RISCV_64;
    tlsModuleIndexRel = R_RISCV_TLS_DTPMOD64;
    tlsOffsetRel = R_RISCV_TLS_DTPREL64;
    tlsGotRel = R_RISCV_TLS_TPREL64;
  } else {
    symbolicRel = R_RISCV_32;
    tlsModuleIndexRel = R_RISCV_TLS_DTPMOD32;
    tlsOffsetRel = R_RISCV_TLS_DTPREL32;
    tlsGotRel = R_RISCV_TLS_TPREL32;
  }
  gotRel = symbolicRel;
  tlsDescRel = R_RISCV_TLSDESC;
  gotEntrySize = ctx.arg.wordsize;
  gdOffsetBias = dtpOffset;

  // .got[0] = _DYNAMIC
  gotHeaderEntriesNum = 1;

  // .got.plt[0] = _dl_runtime_resolve, .got.plt[1] = link_map
  gotPltHeaderEntriesNum = 2;

  pltHeaderSize = 32;
  pltEntrySize = 16;
  ipltEntrySize = 16;
}

static uint32_t getEFlags(const InputFile *f) {
  return static_cast<const ObjFile *>(f)->getHeader().e_flags;
}

uint32_t RISCV::calcEFlags() const {
  // If there are only binary input files (from -b binary), use a
  // value of 0 for the ELF header flags.
  if (ctx.objectFiles.empty())
    return 0;

  uint32_t target = getEFlags(ctx.objectFiles.front());
  for (ObjFile *f : ctx.objectFiles) {
    uint32_t eflags = getEFlags(f);
    if (eflags & EF_RISCV_RVC)
      target |= EF_RISCV_RVC;

    if ((eflags & EF_RISCV_FLOAT_ABI) != (target & EF_RISCV_FLOAT_ABI))
      Err(ctx) << f
               << ": cannot link object files with different "
                  "floating-point ABI from "
               << ctx.objectFiles[0];

    if ((eflags & EF_RISCV_RVE) != (target & EF_RISCV_RVE))
      Err(ctx) << f << ": cannot link object files with different EF_RISCV_RVE";
  }

  return target;
}

bool RISCV::readImplicitAddend(const uint8_t *buf, uint32_t type,
                               int64_t &a) const {
  switch (type) {
  default:
    return false;
  case R_RISCV_32:
  case R_RISCV_TLS_DTPMOD32:
  case R_RISCV_TLS_DTPREL32:
  case R_RISCV_TLS_TPREL32:
    a = SignExtend64(read32le(buf), 32);
    return true;
  case R_RISCV_64:
  case R_RISCV_TLS_DTPMOD64:
  case R_RISCV_TLS_DTPREL64:
  case R_RISCV_TLS_TPREL64:
    a = read64le(buf);
    return true;
  case R_RISCV_RELATIVE:
  case R_RISCV_IRELATIVE:
    a = ctx.arg.is64 ? read64le(buf) : read32le(buf);
    return true;
  case R_RISCV_NONE:
  case R_RISCV_JUMP_SLOT:
    // These relocations are defined as not having an implicit addend.
    a = 0;
    return true;
  case R_RISCV_TLSDESC:
    a = ctx.arg.is64 ? read64le(buf + 8) : read32le(buf + 4);
    return true;
  }
}

void RISCV::writeGotPlt(uint8_t *buf, const Symbol &s) const {
  if (ctx.arg.is64)
    write64le(buf, ctx.in.plt->getVA());
  else
    write32le(buf, ctx.in.plt->getVA());
}

void RISCV::writePltHeader(uint8_t *buf) const {
  // If using lpad (CFI):
  //
  // 1:  auipc  t3, %pcrel_hi(.got.plt)
  //     sub    t1, t1, t2
  //     l[w|d] t2, %pcrel_lo(1b)(t3)
  //     addi   t1, t1, -(hdr size + 16)
  //     addi   t0, t3, %pcrel_lo(1b)
  //     srli   t1, t1, log2(16/PTRSIZE)
  //     l[w|d] t0, PTRSIZE(t0)
  //     jr     t2
  //
  // If not using lpad:
  //
  // 1:  auipc  t2, %pcrel_hi(.got.plt)
  //     sub    t1, t1, t3
  //     l[w|d] t3, %pcrel_lo(1b)(t2)     ; t3 = _dl_runtime_resolve
  //     addi   t1, t1, -pltHeaderSize-12 ; t1 = &.plt[i] - &.plt[0]
  //     addi   t0, t2, %pcrel_lo(1b)
  //     srli   t1, t1, (rv64?1:2)        ; t1 = &.got.plt[i] - &.got.plt[0]
  //     l[w|d] t0, Wordsize(t0)          ; t0 = link_map
  //     jr     t3
  bool lpad =
      ctx.arg.andFeatures & GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED;
  uint32_t offset = ctx.in.gotPlt->getVA() - ctx.in.plt->getVA();
  uint32_t load = ctx.arg.is64 ? LD : LW;
  uint32_t auipcReg = lpad ? X_T3 : X_T2;
  uint32_t workReg = lpad ? X_T2 : X_T3;

  write32le(buf + 0, utype(AUIPC, auipcReg, hi20(offset)));
  write32le(buf + 4, rtype(SUB, X_T1, X_T1, workReg));
  write32le(buf + 8, itype(load, workReg, auipcReg, lo12(offset)));
  write32le(buf + 12,
            itype(ADDI, X_T1, X_T1, -pltHeaderSize - (lpad ? 16 : 12)));
  write32le(buf + 16, itype(ADDI, X_T0, auipcReg, lo12(offset)));
  write32le(buf + 20, itype(SRLI, X_T1, X_T1, ctx.arg.is64 ? 1 : 2));
  write32le(buf + 24, itype(load, X_T0, X_T0, ctx.arg.wordsize));
  write32le(buf + 28, itype(JALR, X_X0, workReg, 0));
}

void RISCV::writePlt(uint8_t *buf, const Symbol &sym,
                     uint64_t pltEntryAddr) const {
  // If using lpad:
  //
  //     lpad 0
  // 1:  auipc   t2, %pcrel_hi(function@.got.plt)
  //     l[w|d]  t2, %pcrel_lo(1b)(t2)
  //     jalr    t1, t2
  //
  // If not using lpad:
  //
  // 1:  auipc   t3, %pcrel_hi(f@.got.plt)
  //     l[w|d]  t3, %pcrel_lo(1b)(t3)
  //     jalr    t1, t3
  //     nop
  bool lpad =
      ctx.arg.andFeatures & GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED;
  uint32_t auipcOffset = lpad * 4;
  uint32_t offset = sym.getGotPltVA(ctx) - pltEntryAddr - auipcOffset;
  uint32_t rd = lpad ? X_T2 : X_T3;
  if (lpad)
    write32le(buf + 0, utype(AUIPC, X_X0, 0)); // lpad 0
  write32le(buf + 0 + auipcOffset, utype(AUIPC, rd, hi20(offset)));
  write32le(buf + 4 + auipcOffset,
            itype(ctx.arg.is64 ? LD : LW, rd, rd, lo12(offset)));
  write32le(buf + 8 + auipcOffset, itype(JALR, X_T1, rd, 0));
  if (!lpad)
    write32le(buf + 12, itype(ADDI, X_X0, X_X0, 0));
}

// The relocation types that lld's process() sees: -z ifunc-noplt turns a
// reference to an ifunc into a dynamic relocation.
static bool isIfuncNopltType(uint32_t type) {
  switch (type) {
  case R_RISCV_32:
  case R_RISCV_64:
  case R_RISCV_HI20:
  case R_RISCV_LO12_I:
  case R_RISCV_LO12_S:
  case R_RISCV_PCREL_LO12_I:
  case R_RISCV_PCREL_LO12_S:
  case R_RISCV_CALL:
  case R_RISCV_CALL_PLT:
  case R_RISCV_PLT32:
  case R_RISCV_GOT_HI20:
  case R_RISCV_GOT32_PCREL:
  case R_RISCV_ADD8:
  case R_RISCV_ADD16:
  case R_RISCV_ADD32:
  case R_RISCV_ADD64:
  case R_RISCV_SET6:
  case R_RISCV_SET8:
  case R_RISCV_SET16:
  case R_RISCV_SET32:
  case R_RISCV_SUB6:
  case R_RISCV_SUB8:
  case R_RISCV_SUB16:
  case R_RISCV_SUB32:
  case R_RISCV_SUB64:
  case R_RISCV_SET_ULEB128:
  case R_RISCV_SUB_ULEB128:
    return true;
  }
  return false;
}

// Dyn is false if the output has no dynamic symbol table: every relocation
// is then a link-time constant, and nothing is classified or counted.
template <bool Dyn, class Implicit>
static void scan(Ctx &ctx, InputSection &sec, ArrayRef<Elf_Rela> rels,
                 Implicit implicit) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const bool shared = Dyn && ctx.arg.shared;
  const uint32_t symbolicRel = ctx.target->symbolicRel;
  StringRef vendor;
  auto passIfunc = [](uint32_t type, const Elf_Rela &) {
    return isIfuncNopltType(type);
  };
  auto scanOne = [&](auto &dyn, size_t &i, const Elf_Rela &r, uint32_t type,
                     uint32_t symIdx, ScanSym s, bool ifunc, bool slow) {
    switch (type) {
    case R_RISCV_NONE:
      break;

      // Absolute relocations:
    case R_RISCV_32:
    case R_RISCV_64:
    case R_RISCV_HI20:
    case R_RISCV_LO12_I:
    case R_RISCV_LO12_S:
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow)
        dyn.process(RelGroup::Abs,
                    type == symbolicRel ? DynRel::Symbolic : DynRel::None, type,
                    symIdx, r.r_offset);
      break;

      // PC-relative relocations:
    case R_RISCV_JAL:
    case R_RISCV_BRANCH:
    case R_RISCV_PCREL_HI20:
    case R_RISCV_RVC_BRANCH:
    case R_RISCV_RVC_JUMP:
    case R_RISCV_32_PCREL:
    case R_RISCV_PCREL_LO12_I:
    case R_RISCV_PCREL_LO12_S:
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow && (s.preemptible || isAbsoluteSym(f, symIdx)))
        dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      break;

      // PLT-generating relocations: a call to a non-preemptible function
      // that is not an ifunc is direct.
    case R_RISCV_CALL:
    case R_RISCV_CALL_PLT:
    case R_RISCV_PLT32:
      if (ifunc || s.preemptible)
        setSymFlags(f, symIdx, NEEDS_PLT);
      else if (slow && isAbsoluteSym(f, symIdx))
        dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      break;

      // GOT-generating relocations:
    case R_RISCV_GOT_HI20:
    case R_RISCV_GOT32_PCREL:
      setSymFlags(f, symIdx, NEEDS_GOT);
      break;

      // TLS relocations:
    case R_RISCV_TPREL_HI20:
    case R_RISCV_TPREL_LO12_I:
    case R_RISCV_TPREL_LO12_S:
      if (shared) {
        reportTlsLeInShared(f, sec, type, symIdx, r.r_offset);
        break;
      }
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow)
        dyn.process(RelGroup::Abs, DynRel::None, type, symIdx, r.r_offset);
      break;
    case R_RISCV_TLS_GOT_HI20:
      // There is no IE to LE optimization.
      setSymFlags(f, symIdx, NEEDS_TLSIE);
      break;
    case R_RISCV_TLS_GD_HI20:
      // There is no GD to IE/LE optimization.
      setSymFlags(f, symIdx, NEEDS_TLSGD);
      break;

      // TLSDESC relocations:
    case R_RISCV_TLSDESC_HI20:
      if (shared)
        setSymFlags(f, symIdx, NEEDS_TLSDESC);
      else if (s.preemptible) // Optimized to Initial Exec.
        setSymFlags(f, symIdx, NEEDS_TLSIE);
      break;
      // These reference a label, not the TLS symbol.
    case R_RISCV_TLSDESC_LOAD_LO12:
    case R_RISCV_TLSDESC_ADD_LO12:
    case R_RISCV_TLSDESC_CALL:
      break;

      // Relaxation hints:
    case R_RISCV_ALIGN:
    case R_RISCV_TPREL_ADD:
    case R_RISCV_RELAX:
      break;

      // Misc relocations:
    case R_RISCV_ADD8:
    case R_RISCV_ADD16:
    case R_RISCV_ADD32:
    case R_RISCV_ADD64:
    case R_RISCV_SET6:
    case R_RISCV_SET8:
    case R_RISCV_SET16:
    case R_RISCV_SET32:
    case R_RISCV_SUB6:
    case R_RISCV_SUB8:
    case R_RISCV_SUB16:
    case R_RISCV_SUB32:
    case R_RISCV_SUB64:
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      break;
    case R_RISCV_SET_ULEB128:
    case R_RISCV_SUB_ULEB128:
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow)
        dyn.process(RelGroup::Size, DynRel::None, type, symIdx, r.r_offset);
      break;

    case R_RISCV_VENDOR:
      if (i + 1 == rels.size() || rels[i + 1].getType() - 192u > 63u) {
        Err(ctx) << getErrorLoc(sec, r.r_offset)
                 << "R_RISCV_VENDOR is not followed by a relocation of code "
                    "192 to 255";
        break;
      }
      vendor = symIdx >= f.getFirstGlobal()
                   ? SymbolRef{&f, symIdx}.global().getName()
                   : SymbolRef{&f, symIdx}.localName();
      break;
    default: {
      if (vendor.empty()) {
        reportUnknownRelocation(f, getErrorLoc(sec, r.r_offset), type, symIdx);
        break;
      }
      Err(ctx) << getErrorLoc(sec, r.r_offset)
               << "unknown vendor-specific relocation (" << type
               << ") in namespace '" << vendor << "' against symbol '"
               << toStr(ctx, SymbolRef{&f, symIdx}) << "'";
      vendor = "";
      break;
    }
    }
  };
  scanRelocs<Dyn>(ctx, sec, rels, implicit, passIfunc, scanOne);
}

void RISCV::scanSection(InputSection &sec) {
  const bool dyn = ctx.hasDynsym || ctx.arg.zIfuncNoplt;
  invokeOnRelas(sec, [&](ArrayRef<Elf_Rela> rels, auto implicit) {
    dyn ? scan<true>(ctx, sec, rels, implicit)
        : scan<false>(ctx, sec, rels, implicit);
    // lld sorts its records by offset: later passes search and pair them.
    sortScannedRelas(sec, rels);
  });
}

// lld's RISCV::relocate: writes val as `type` does.
static void relocate(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint32_t type,
                     uint64_t val) {
  const unsigned bits = ctx.arg.wordsize * 8;

  switch (type) {
  case R_RISCV_32:
    write32le(loc, val);
    return;
  case R_RISCV_64:
    write64le(loc, val);
    return;

  case R_RISCV_RVC_BRANCH: {
    checkInt(l, val, 9);
    checkAlignment(l, val, 2);
    uint16_t insn = read16le(loc) & 0xE383;
    uint16_t imm8 = extractBits(val, 8, 8) << 12;
    uint16_t imm4_3 = extractBits(val, 4, 3) << 10;
    uint16_t imm7_6 = extractBits(val, 7, 6) << 5;
    uint16_t imm2_1 = extractBits(val, 2, 1) << 3;
    uint16_t imm5 = extractBits(val, 5, 5) << 2;
    insn |= imm8 | imm4_3 | imm7_6 | imm2_1 | imm5;

    write16le(loc, insn);
    return;
  }

  case R_RISCV_RVC_JUMP: {
    checkInt(l, val, 12);
    checkAlignment(l, val, 2);
    uint16_t insn = read16le(loc) & 0xE003;
    uint16_t imm11 = extractBits(val, 11, 11) << 12;
    uint16_t imm4 = extractBits(val, 4, 4) << 11;
    uint16_t imm9_8 = extractBits(val, 9, 8) << 9;
    uint16_t imm10 = extractBits(val, 10, 10) << 8;
    uint16_t imm6 = extractBits(val, 6, 6) << 7;
    uint16_t imm7 = extractBits(val, 7, 7) << 6;
    uint16_t imm3_1 = extractBits(val, 3, 1) << 3;
    uint16_t imm5 = extractBits(val, 5, 5) << 2;
    insn |= imm11 | imm4 | imm9_8 | imm10 | imm6 | imm7 | imm3_1 | imm5;

    write16le(loc, insn);
    return;
  }

  case R_RISCV_JAL: {
    checkInt(l, val, 21);
    checkAlignment(l, val, 2);

    uint32_t insn = read32le(loc) & 0xFFF;
    uint32_t imm20 = extractBits(val, 20, 20) << 31;
    uint32_t imm10_1 = extractBits(val, 10, 1) << 21;
    uint32_t imm11 = extractBits(val, 11, 11) << 20;
    uint32_t imm19_12 = extractBits(val, 19, 12) << 12;
    insn |= imm20 | imm10_1 | imm11 | imm19_12;

    write32le(loc, insn);
    return;
  }

  case R_RISCV_BRANCH: {
    checkInt(l, val, 13);
    checkAlignment(l, val, 2);

    uint32_t insn = read32le(loc) & 0x1FFF07F;
    uint32_t imm12 = extractBits(val, 12, 12) << 31;
    uint32_t imm10_5 = extractBits(val, 10, 5) << 25;
    uint32_t imm4_1 = extractBits(val, 4, 1) << 8;
    uint32_t imm11 = extractBits(val, 11, 11) << 7;
    insn |= imm12 | imm10_5 | imm4_1 | imm11;

    write32le(loc, insn);
    return;
  }

  // auipc + jalr pair
  case R_RISCV_CALL:
  case R_RISCV_CALL_PLT: {
    int64_t hi = SignExtend64(val + 0x800, bits) >> 12;
    checkInt(l, hi, 20);
    if (isInt<20>(hi)) {
      relocate(ctx, l, loc, R_RISCV_PCREL_HI20, val);
      relocate(ctx, l, loc + 4, R_RISCV_PCREL_LO12_I, val);
    }
    return;
  }

  case R_RISCV_GOT_HI20:
  case R_RISCV_PCREL_HI20:
  case R_RISCV_TLSDESC_HI20:
  case R_RISCV_TLS_GD_HI20:
  case R_RISCV_TLS_GOT_HI20:
  case R_RISCV_TPREL_HI20:
  case R_RISCV_HI20: {
    uint64_t hi = val + 0x800;
    checkInt(l, SignExtend64(hi, bits) >> 12, 20);
    write32le(loc, (read32le(loc) & 0xFFF) | (hi & 0xFFFFF000));
    return;
  }

  case R_RISCV_PCREL_LO12_I:
  case R_RISCV_TLSDESC_LOAD_LO12:
  case R_RISCV_TLSDESC_ADD_LO12:
  case R_RISCV_TPREL_LO12_I:
  case R_RISCV_LO12_I: {
    uint64_t hi = (val + 0x800) >> 12;
    uint64_t lo = val - (hi << 12);
    write32le(loc, setLO12_I(read32le(loc), lo & 0xfff));
    return;
  }

  case R_RISCV_PCREL_LO12_S:
  case R_RISCV_TPREL_LO12_S:
  case R_RISCV_LO12_S: {
    uint64_t hi = (val + 0x800) >> 12;
    uint64_t lo = val - (hi << 12);
    write32le(loc, setLO12_S(read32le(loc), lo));
    return;
  }

  case INTERNAL_R_RISCV_X0REL_I:
  case INTERNAL_R_RISCV_X0REL_S: {
    checkInt(l, val, 12);
    uint32_t insn = (read32le(loc) & ~(31 << 15)) | (X_X0 << 15);
    if (type == INTERNAL_R_RISCV_X0REL_I)
      insn = setLO12_I(insn, val);
    else
      insn = setLO12_S(insn, val);
    write32le(loc, insn);
    return;
  }

  case INTERNAL_R_RISCV_GPREL_I:
  case INTERNAL_R_RISCV_GPREL_S: {
    const Symbol *gp = ctx.sym.riscvGlobalPointer;
    int64_t displace = SignExtend64(val - gp->getVA(ctx), bits);
    checkInt(l, displace, 12);
    uint32_t insn = (read32le(loc) & ~(31 << 15)) | (X_GP << 15);
    if (type == INTERNAL_R_RISCV_GPREL_I)
      insn = setLO12_I(insn, displace);
    else
      insn = setLO12_S(insn, displace);
    write32le(loc, insn);
    return;
  }

  case R_RISCV_ADD8:
    *loc += val;
    return;
  case R_RISCV_ADD16:
    write16le(loc, read16le(loc) + val);
    return;
  case R_RISCV_ADD32:
    write32le(loc, read32le(loc) + val);
    return;
  case R_RISCV_ADD64:
    write64le(loc, read64le(loc) + val);
    return;
  case R_RISCV_SUB6:
    *loc = (*loc & 0xc0) | (((*loc & 0x3f) - val) & 0x3f);
    return;
  case R_RISCV_SUB8:
    *loc -= val;
    return;
  case R_RISCV_SUB16:
    write16le(loc, read16le(loc) - val);
    return;
  case R_RISCV_SUB32:
    write32le(loc, read32le(loc) - val);
    return;
  case R_RISCV_SUB64:
    write64le(loc, read64le(loc) - val);
    return;
  case R_RISCV_SET6:
    *loc = (*loc & 0xc0) | (val & 0x3f);
    return;
  case R_RISCV_SET8:
    *loc = val;
    return;
  case R_RISCV_SET16:
    write16le(loc, val);
    return;
  case R_RISCV_SET32:
    write32le(loc, val);
    return;
  case R_RISCV_32_PCREL:
  case R_RISCV_PLT32:
  case R_RISCV_GOT32_PCREL:
    checkInt(l, val, 32);
    write32le(loc, val);
    return;

  case R_RISCV_TLS_DTPREL32:
    write32le(loc, val - dtpOffset);
    break;
  case R_RISCV_TLS_DTPREL64:
    write64le(loc, val - dtpOffset);
    break;

  case R_RISCV_RELAX:
    return;
  case R_RISCV_TLSDESC:
    // The addend is stored in the second word.
    if (ctx.arg.is64)
      write64le(loc + 8, val);
    else
      write32le(loc + 4, val);
    break;
  default:
    // Undefined in lld: a type that its relocate does not know.
    break;
  }
}

void RISCV::relocateAbs(const RelocLoc &l, uint8_t *loc, uint64_t val) const {
  relocate(ctx, l, loc, l.type, val);
}

// The plain relocations (TargetImpl.h).
template <bool Is64> struct RISCVPlain {
  static constexpr bool gotPcIsPC = false, riscvExprs = true,
                        undefPCIsPlace = false, ehLocIsOutput = false;
  LLVM_ATTRIBUTE_ALWAYS_INLINE static PlainRel classify(uint32_t type) {
    switch (type) {
    case R_RISCV_NONE:
      return {PlainExpr::None};
    case R_RISCV_32:
      return {PlainExpr::Abs, Is64 ? DynRel::None : DynRel::Symbolic};
    case R_RISCV_64:
      return {PlainExpr::Abs, Is64 ? DynRel::Symbolic : DynRel::None};
    case R_RISCV_ADD8:
    case R_RISCV_ADD16:
    case R_RISCV_ADD32:
    case R_RISCV_ADD64:
    case R_RISCV_SET6:
    case R_RISCV_SET8:
    case R_RISCV_SET16:
    case R_RISCV_SET32:
    case R_RISCV_SUB6:
    case R_RISCV_SUB8:
    case R_RISCV_SUB16:
    case R_RISCV_SUB32:
    case R_RISCV_SUB64:
      return {PlainExpr::RiscvAdd};
    case R_RISCV_32_PCREL:
      return {PlainExpr::PC};
    case R_RISCV_SET_ULEB128:
      return {PlainExpr::RiscvSetUleb128};
    case R_RISCV_SUB_ULEB128:
      return {PlainExpr::RiscvSubUleb128};
    }
    return {PlainExpr::Invalid};
  }
  LLVM_ATTRIBUTE_ALWAYS_INLINE static void
  write(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val) {
    relocate(ctx, l, loc, l.type, Is64 ? val : SignExtend64(val, 32));
  }
  static void writeTombstone(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                             uint64_t val) {
    write(ctx, l, loc, val);
  }
};

// Calls fn(std::true_type()) for RV64, fn(std::false_type()) for RV32.
template <class F> static void invokeOnIs64(Ctx &ctx, F fn) {
  ctx.arg.is64 ? fn(std::true_type()) : fn(std::false_type());
}

void RISCV::scanEhSection(EhInputSection &sec) {
  const bool dyn = ctx.hasDynsym || ctx.arg.zIfuncNoplt;
  invokeOnIs64(ctx, [&](auto is64) {
    dyn ? scanEhPlain<true, RISCVPlain<is64>>(ctx, sec)
        : scanEhPlain<false, RISCVPlain<is64>>(ctx, sec);
  });
}

static void tlsdescToIe(Ctx &ctx, uint8_t *loc, uint32_t type, uint64_t val) {
  switch (type) {
  case R_RISCV_TLSDESC_HI20:
  case R_RISCV_TLSDESC_LOAD_LO12:
    write32le(loc, 0x00000013); // nop
    break;
  case R_RISCV_TLSDESC_ADD_LO12:
    write32le(loc, utype(AUIPC, X_A0, hi20(val))); // auipc a0,<hi20>
    break;
  case R_RISCV_TLSDESC_CALL:
    if (ctx.arg.is64)
      write32le(loc, itype(LD, X_A0, X_A0, lo12(val))); // ld a0,<lo12>(a0)
    else
      write32le(loc, itype(LW, X_A0, X_A0, lo12(val))); // lw a0,<lo12>(a0)
    break;
  }
}

static void tlsdescToLe(uint8_t *loc, uint32_t type, uint64_t val) {
  switch (type) {
  case R_RISCV_TLSDESC_HI20:
  case R_RISCV_TLSDESC_LOAD_LO12:
    write32le(loc, 0x00000013); // nop
    return;
  case R_RISCV_TLSDESC_ADD_LO12:
    if (isInt<12>(val))
      write32le(loc, 0x00000013); // nop
    else
      write32le(loc, utype(LUI, X_A0, hi20(val))); // lui a0,<hi20>
    return;
  case R_RISCV_TLSDESC_CALL:
    if (isInt<12>(val))
      write32le(loc, itype(ADDI, X_A0, 0, val)); // addi a0,zero,<lo12>
    else
      write32le(loc, itype(ADDI, X_A0, X_A0, lo12(val))); // addi a0,a0,<lo12>
    return;
  }
}

static RelaxAux *getRelaxAux(const InputSection &sec) {
  RelaxAux **table = static_cast<const ObjFile *>(sec.file)->relaxAux;
  return table ? table[sec.shndx] : nullptr;
}

static bool isDroppedByScan(Ctx &ctx, const InputSection &sec,
                            const Elf_Rela &r) {
  auto &f = *static_cast<const ObjFile *>(sec.file);
  const uint32_t type = r.getType(), symIdx = r.getSymbol();
  if (type == R_RISCV_NONE || type == R_RISCV_VENDOR ||
      (type == R_RISCV_TLSDESC_CALL && ctx.arg.shared) ||
      ((type == R_RISCV_RELAX || type == R_RISCV_TPREL_ADD) && !ctx.arg.relax))
    return true;
  if (!ctx.hasDynsym && !ctx.arg.zIfuncNoplt)
    return false;
  // Dynamic relocations: recorded if the place is written.
  if (ctx.arg.zIfuncNoplt && isIfuncNopltType(type) && isIfuncSym(f, symIdx))
    return !(ctx.arg.writeAddends && r.r_addend != 0);
  const bool preemptible = isPreemptibleSym(f, symIdx);
  if (!preemptible && !ctx.arg.isPic)
    return false;
  RelGroup group;
  switch (type) {
  case R_RISCV_TPREL_HI20:
  case R_RISCV_TPREL_LO12_I:
  case R_RISCV_TPREL_LO12_S:
    if (ctx.arg.shared)
      return true;
    [[fallthrough]];
  case R_RISCV_32:
  case R_RISCV_64:
  case R_RISCV_HI20:
  case R_RISCV_LO12_I:
  case R_RISCV_LO12_S:
    group = RelGroup::Abs;
    break;
  case R_RISCV_JAL:
  case R_RISCV_BRANCH:
  case R_RISCV_PCREL_HI20:
  case R_RISCV_RVC_BRANCH:
  case R_RISCV_RVC_JUMP:
  case R_RISCV_32_PCREL:
  case R_RISCV_PCREL_LO12_I:
  case R_RISCV_PCREL_LO12_S:
    if (!preemptible && !isAbsoluteSym(f, symIdx))
      return false;
    group = RelGroup::Rel;
    break;
  default:
    return false;
  }
  return DynRelocContext(ctx, sec).getPlace(
             group,
             type == ctx.target->symbolicRel ? DynRel::Symbolic : DynRel::None,
             symIdx, r.r_offset, r.r_addend) == DynPlace::Skip;
}

// True if lld's scan dropped `r`, which then neither relaxes nor pairs with a
// %pcrel_lo: for the types that do, only after an error or as an ifunc.
static bool isDropped(Ctx &ctx, const InputSection &sec, const Elf_Rela &r) {
  return LLVM_UNLIKELY(ctx.arg.noinhibitExec || ctx.arg.zIfuncNoplt) &&
         isDroppedByScan(ctx, sec, r);
}

// True if lld's scan records relocation i and an R_RISCV_RELAX right after
// it: with --no-relax it records none.
static bool relaxable(Ctx &ctx, const InputSection &sec,
                      ArrayRef<Elf_Rela> rels, size_t i) {
  return i + 1 != rels.size() && rels[i + 1].getType() == R_RISCV_RELAX &&
         ctx.arg.relax && !isDropped(ctx, sec, rels[i]);
}

// lld's Symbol::isTls for the symbol of a relocation.
static bool isTlsSym(const ObjFile &f, uint32_t symIdx) {
  if (symIdx >= f.getFirstGlobal())
    return f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->isTls();
  return f.getELFSyms()[symIdx].getType() == STT_TLS;
}

// lld's R_TPREL: the addend alone for an undefined or a non-TLS symbol.
static uint64_t getRISCVTpRel(const ObjFile &f, uint32_t symIdx, int64_t a) {
  return isTlsSym(f, symIdx) ? getTpRel(f, symIdx, a) : a;
}

// S + A - P of a PC-relative relocation; an undefined weak symbol resolves
// to the place for a branch, else to 0.
static uint64_t getPCRelValue(const ObjFile &f, uint32_t type, uint32_t symIdx,
                              int64_t a, uint64_t p) {
  if (LLVM_UNLIKELY(isUndefinedSym(f, symIdx))) {
    switch (type) {
    case R_RISCV_BRANCH:
    case R_RISCV_JAL:
    case R_RISCV_CALL:
    case R_RISCV_CALL_PLT:
    case R_RISCV_RVC_BRANCH:
    case R_RISCV_RVC_JUMP:
    case R_RISCV_PLT32:
      return a;
    }
    return a - p;
  }
  return getRelocSymVA(f, symIdx, a) - p;
}

namespace {
// The relocations of a section and where relaxation moved them.
struct SecRelocs {
  const InputSection &sec;
  ArrayRef<Elf_Rela> rels;
  // Null for a section that relaxation left alone.
  const RelaxAux *aux;

  uint64_t offset(size_t i) const {
    return LLVM_UNLIKELY(aux) ? aux->getOffset(rels, i)
                              : uint64_t(rels[i].r_offset);
  }
};
} // namespace

// For PC-relative indirect relocations (R_RISCV_PCREL_LO12_*), the symbol
// referenced by the LO12 relocation points to the corresponding HI20
// relocation, and the value is that of the HI20 relocation at the symbol.
// False (with lld's error) if there is none.
static bool getPCRelLo12Value(Ctx &ctx, const SecRelocs &sr, size_t loIdx,
                              uint64_t loOffset, uint64_t &val) {
  const InputSection &sec = sr.sec;
  auto &f = *static_cast<const ObjFile *>(sec.file);
  const Elf_Rela &lo = sr.rels[loIdx];
  const uint32_t symIdx = lo.getSymbol();
  const int64_t addend = lo.r_addend;
  const SymbolRef ref{&f, symIdx};
  const bool global = symIdx >= f.getFirstGlobal();
  const InputSection *hiSec;
  uint64_t value;
  bool defined;
  if (global) {
    const Symbol &s = ref.global();
    defined = s.isDefined();
    hiSec = s.getSection();
    value = s.value;
  } else {
    defined = ref.isLocalDefined();
    hiSec = defined ? ref.localSection() : nullptr;
    value = ref.elfSym().st_value;
  }
  // For the diagnostics only: a local's name costs a string table lookup.
  auto name = [&] { return global ? ref.global().getName() : ref.localName(); };
  if (!defined) {
    Err(ctx) << sec.getLocation(loOffset) << " points to undefined symbol";
    return false;
  }
  if (!hiSec) {
    Err(ctx) << sec.getLocation(loOffset)
             << ": R_RISCV_PCREL_LO12 relocation points to an absolute symbol: "
             << name();
    return false;
  }
  if (hiSec != &sec) {
    Err(ctx) << sec.getLocation(loOffset)
             << ": R_RISCV_PCREL_LO12 relocation points to a symbol '" << name()
             << "' in a different section '" << hiSec->name() << "'";
    return false;
  }

  if (addend != 0)
    Warn(ctx) << sec.getLocation(loOffset)
              << ": non-zero addend in R_RISCV_PCREL_LO12 relocation to "
              << sec.getObjMsg(value) << " is ignored";

  // Relocations are sorted by offset, so we can use binary search.
  const uint64_t hiOffset = value + addend;
  size_t i =
      std::partition_point(sr.rels.begin(), sr.rels.end(),
                           [&](const Elf_Rela &r) {
                             return sr.offset(&r - sr.rels.data()) < hiOffset;
                           }) -
      sr.rels.begin();
  const uint64_t p = getRelocSymVA(f, symIdx, 0);
  for (; i != sr.rels.size() && sr.offset(i) == hiOffset; ++i) {
    const Elf_Rela &hi = sr.rels[i];
    const uint32_t hiSym = hi.getSymbol();
    if (isDropped(ctx, sec, hi))
      continue;
    switch (hi.getType()) {
    case R_RISCV_PCREL_HI20:
      val = getPCRelValue(f, R_RISCV_PCREL_HI20, hiSym, hi.r_addend, p);
      return true;
    case R_RISCV_GOT_HI20:
    case R_RISCV_TLS_GOT_HI20:
      val = getGotVA(f, hiSym) + hi.r_addend - p;
      return true;
    case R_RISCV_TLS_GD_HI20:
      val = ctx.in.got->getVA() +
            getAux(f, hiSym).tlsGdIdx * ctx.target->gotEntrySize + hi.r_addend -
            p;
      return true;
    }
  }

  Err(ctx) << sec.getLocation(loOffset)
           << ": R_RISCV_PCREL_LO12 relocation points to "
           << sec.getObjMsg(value)
           << " without an associated R_RISCV_PCREL_HI20 relocation";
  return false;
}

// The bytes that writeRelaxedContent writes at relocation `r` in place of the
// input's: the NOPs of a realigned R_RISCV_ALIGN, or a relaxed instruction.
static uint32_t getSkip(const Elf_Rela &r, uint32_t newType, uint32_t remove) {
  // For R_RISCV_ALIGN, we will place `offset` in a location (among NOPs)
  // to satisfy the alignment requirement. If both `remove` and r.addend
  // are multiples of 4, it is as if we have skipped some NOPs. Otherwise
  // we are in the middle of a 4-byte NOP, and we need to rewrite the NOP
  // sequence.
  if (r.getType() == R_RISCV_ALIGN)
    return remove % 4 || r.r_addend % 4 ? r.r_addend - remove : 0;
  switch (newType) {
  case R_RISCV_RVC_JUMP:
    return 2;
  case R_RISCV_JAL:
  // relaxTlsLe rewrote the instruction; the relocation keeps its type.
  case R_RISCV_TPREL_LO12_I:
  case R_RISCV_TPREL_LO12_S:
    return 4;
  }
  return 0;
}

// lld's finalizeRelax for one section: writes its contents without the bytes
// that relaxation deleted, the relaxed instructions rewritten.
static void writeRelaxedContent(const InputSection &sec,
                                ArrayRef<Elf_Rela> rels, const RelaxAux &aux,
                                uint8_t *p) {
  ArrayRef<uint8_t> old = sec.rawContent();
  size_t writesIdx = 0;
  uint64_t offset = 0;
  int64_t delta = 0;

  // Update section content: remove NOPs for R_RISCV_ALIGN and rewrite
  // instructions for relaxed relocations.
  for (size_t i = 0, e = rels.size(); i != e; ++i) {
    uint32_t remove = aux.relocDeltas[i] - delta;
    delta = aux.relocDeltas[i];
    if (remove == 0 && aux.relocTypes[i] == R_RISCV_NONE)
      continue;

    // Copy from last location to the current relocated location.
    const Elf_Rela &r = rels[i];
    uint64_t size = r.r_offset - offset;
    memcpy(p, old.data() + offset, size);
    p += size;

    const uint32_t skip = getSkip(r, aux.relocTypes[i], remove);
    if (r.getType() == R_RISCV_ALIGN) {
      uint32_t j = 0;
      for (; j + 4 <= skip; j += 4)
        write32le(p + j, 0x00000013); // nop
      if (j != skip) {
        assert(j + 2 == skip);
        write16le(p + j, 0x0001); // c.nop
      }
    } else if (skip == 2) {
      write16le(p, aux.writes[writesIdx++]);
    } else if (skip == 4) {
      write32le(p, aux.writes[writesIdx++]);
    }

    p += skip;
    offset = r.r_offset + skip + remove;
  }
  memcpy(p, old.data() + offset, old.size() - offset);
}

template <bool Dyn>
static void relocateAllocImpl(Ctx &ctx, InputSection &sec, uint8_t *buf,
                              ArrayRef<Elf_Rela> rels) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const uint64_t secAddr = sec.getVA();
  const bool pic = Dyn && ctx.arg.isPic;
  const bool shared = Dyn && ctx.arg.shared;
  const bool ifuncNoplt = Dyn && ctx.arg.zIfuncNoplt;
  const uint32_t symbolicRel = ctx.target->symbolicRel;
  const unsigned gotEntrySize = ctx.target->gotEntrySize;
  // Relaxation changed this section: its bytes, and where and of what type
  // its relocations are.
  const RelaxAux *aux = getRelaxAux(sec);
  if (aux && !aux->relaxed)
    aux = nullptr;
  if (LLVM_UNLIKELY(aux))
    writeRelaxedContent(sec, rels, *aux, buf);
  const SecRelocs sr{sec, rels, aux};
  std::conditional_t<Dyn, DynRelWriter, NoDynRelWriter> dyn(ctx, sec);
  uint64_t tlsdescVal = 0;
  bool tlsdescRelax = false, isToLe = false;
  for (size_t i = 0, n = rels.size(); i < n; ++i) {
    const Elf_Rela &r = rels[i];
    // The type that lld's scan recorded, which decides the value.
    const uint32_t origType = r.getType(), symIdx = r.getSymbol();
    const uint32_t type = LLVM_UNLIKELY(aux) && aux->relocTypes[i]
                              ? aux->relocTypes[i]
                              : origType;
    const uint64_t offset = sr.offset(i);
    uint8_t *loc = buf + offset;
    const uint64_t p = secAddr + offset;
    const int64_t a = r.r_addend;
    const RelocLoc l{sec, offset, type, symIdx};
    if (LLVM_UNLIKELY(ifuncNoplt) && isIfuncNopltType(origType) &&
        isIfuncSym(f, symIdx)) {
      // The place holds the addend under --apply-dynamic-relocs.
      if (dyn.relocateIfuncNoplt(origType, symIdx, secAddr + r.r_offset, a) ==
          DynPlace::Addend)
        relocate(ctx, l, loc, type, a);
      continue;
    }
    const bool preemptible = Dyn && isPreemptibleSym(f, symIdx);
    // Only then can a relocation be other than a link-time constant.
    const bool slow = Dyn && (preemptible || pic);
    uint64_t val;
    switch (origType) {
      // Absolute relocations. lld keeps the place of a dynamic relocation as
      // the scan saw it, before relaxation.
    case R_RISCV_32:
    case R_RISCV_64:
    case R_RISCV_HI20:
    case R_RISCV_LO12_I:
    case R_RISCV_LO12_S:
      if (slow) {
        DynPlace place = dyn.relocate(
            RelGroup::Abs,
            origType == symbolicRel ? DynRel::Symbolic : DynRel::None, origType,
            symIdx, r.r_offset, secAddr + r.r_offset, a);
        if (place == DynPlace::Skip)
          continue;
        if (place == DynPlace::Addend) {
          val = a;
          break;
        }
      }
      val = getRelocSymVA(f, symIdx, a);
      break;

      // PC-relative relocations:
    case R_RISCV_JAL:
    case R_RISCV_BRANCH:
    case R_RISCV_PCREL_HI20:
    case R_RISCV_RVC_BRANCH:
    case R_RISCV_RVC_JUMP:
    case R_RISCV_32_PCREL:
    case R_RISCV_PCREL_LO12_I:
    case R_RISCV_PCREL_LO12_S:
      if (slow && (preemptible || isAbsoluteSym(f, symIdx)) &&
          dyn.relocate(RelGroup::Rel, DynRel::None, origType, symIdx,
                       r.r_offset, secAddr + r.r_offset, a) == DynPlace::Skip)
        continue;
      if (origType != R_RISCV_PCREL_LO12_I && origType != R_RISCV_PCREL_LO12_S)
        val = getPCRelValue(f, origType, symIdx, a, p);
      else if (!getPCRelLo12Value(ctx, sr, i, offset, val))
        val = 0;
      break;

      // Calls: to the PLT entry, or direct.
    case R_RISCV_CALL:
    case R_RISCV_CALL_PLT:
    case R_RISCV_PLT32:
      if (LLVM_UNLIKELY(preemptible || isInIplt(f, symIdx)))
        val = getPltVA(f, symIdx) + a - p;
      else
        val = getPCRelValue(f, origType, symIdx, a, p);
      break;

    case R_RISCV_GOT_HI20:
    case R_RISCV_GOT32_PCREL:
    case R_RISCV_TLS_GOT_HI20:
      val = getGotVA(f, symIdx) + a - p;
      break;
    case R_RISCV_TLS_GD_HI20:
      val = ctx.in.got->getVA() + getAux(f, symIdx).tlsGdIdx * gotEntrySize +
            a - p;
      break;

    case R_RISCV_TPREL_HI20:
    case R_RISCV_TPREL_LO12_I:
    case R_RISCV_TPREL_LO12_S:
      // The scan reported an error.
      if (shared)
        continue;
      if (slow && dyn.relocate(RelGroup::Abs, DynRel::None, origType, symIdx,
                               r.r_offset, secAddr + r.r_offset,
                               a) == DynPlace::Skip)
        continue;
      val = getRISCVTpRel(f, symIdx, a);
      break;

    case R_RISCV_TLSDESC_HI20:
      if (shared) {
        // Shared object: store &got(sym)-PC for the following L[DW]/ADDI.
        val = tlsdescVal = ctx.in.got->getVA() +
                           getAux(f, symIdx).tlsDescIdx * gotEntrySize + a - p;
        break;
      }
      // Executable: TLSDESC->LE or TLSDESC->IE.
      isToLe = !preemptible;
      if (isToLe) {
        val = tlsdescVal = getRISCVTpRel(f, symIdx, a);
      } else {
        // tlsdescVal will be finalized after we see R_RISCV_TLSDESC_ADD_LO12.
        // The net effect is that tlsdescVal will be smaller than `val` to
        // take into account of NOP instructions (in the absence of
        // R_RISCV_RELAX) before AUIPC.
        val = getGotVA(f, symIdx) + a - p;
        tlsdescVal = val + offset;
      }
      tlsdescRelax = relaxable(ctx, sec, rels, i);
      if (!tlsdescRelax) {
        if (isToLe)
          tlsdescToLe(loc, type, val);
        else
          tlsdescToIe(ctx, loc, type, val);
      }
      continue;
    case R_RISCV_TLSDESC_LOAD_LO12:
    case R_RISCV_TLSDESC_ADD_LO12:
    case R_RISCV_TLSDESC_CALL:
      if (shared) {
        if (type == R_RISCV_TLSDESC_CALL)
          continue;
        // Shared object: propagate the stored GOT value.
        val = tlsdescVal;
        break;
      }
      // Executable: IE or LE instruction rewrite.
      if (!isToLe && type == R_RISCV_TLSDESC_ADD_LO12)
        tlsdescVal -= offset;
      val = tlsdescVal;
      // When NOP conversion is eligible and relaxation applies, don't write a
      // NOP in case an unrelated instruction follows the current instruction.
      if (tlsdescRelax &&
          (type == R_RISCV_TLSDESC_LOAD_LO12 ||
           (type == R_RISCV_TLSDESC_ADD_LO12 && isToLe && !hi20(val))))
        continue;
      if (isToLe)
        tlsdescToLe(loc, type, val);
      else
        tlsdescToIe(ctx, loc, type, val);
      continue;

    case R_RISCV_ADD8:
    case R_RISCV_ADD16:
    case R_RISCV_ADD32:
    case R_RISCV_ADD64:
    case R_RISCV_SET6:
    case R_RISCV_SET8:
    case R_RISCV_SET16:
    case R_RISCV_SET32:
    case R_RISCV_SUB6:
    case R_RISCV_SUB8:
    case R_RISCV_SUB16:
    case R_RISCV_SUB32:
    case R_RISCV_SUB64:
      val = getRelocSymVA(f, symIdx, a);
      break;
    case R_RISCV_SET_ULEB128:
      if (i + 1 < n) {
        const Elf_Rela &r1 = rels[i + 1];
        if (r1.getType() == R_RISCV_SUB_ULEB128 && r.r_offset == r1.r_offset) {
          uint64_t v = getRelocSymVA(f, symIdx, a) -
                       getRelocSymVA(f, r1.getSymbol(), r1.r_addend);
          if (overwriteULEB128(loc, v) >= 0x80)
            Err(ctx) << sec.getLocation(offset) << ": ULEB128 value " << v
                     << " exceeds available space; references '"
                     << toStr(ctx, SymbolRef{&f, symIdx}) << "'";
          ++i;
          continue;
        }
      }
      Err(ctx) << sec.getLocation(offset)
               << ": R_RISCV_SET_ULEB128 not paired with R_RISCV_SUB_ULEB128";
      return;
    default:
      // R_RISCV_NONE, a relaxation hint, or a type the scan reported.
      continue;
    }
    relocate(ctx, l, loc, type, val);
  }
}

void RISCV::relocateAlloc(InputSection &sec, uint8_t *buf) {
  ArrayRef<Elf_Rela> rels = getScannedRelas(sec);
  if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
    relocateAllocImpl<true>(ctx, sec, buf, rels);
  else
    relocateAllocImpl<false>(ctx, sec, buf, rels);
}

bool RISCV::isDroppedByScan(const InputSection &sec, const Elf_Rela *relas,
                            size_t i) const {
  return ::isDroppedByScan(ctx, sec, relas[i]);
}

void RISCV::relocateNonAlloc(InputSection &sec, uint8_t *buf) {
  // Only --icf leaves symbols of folded sections to look for.
  const bool icf = ctx.arg.icf != ICFLevel::None;
  invokeOnRelas(sec, [&](ArrayRef<Elf_Rela> rels, auto implicit) {
    invokeOnIs64(ctx, [&](auto is64) {
      icf ? relocateNonAllocPlain<true, RISCVPlain<is64>>(ctx, sec, buf, rels,
                                                          implicit)
          : relocateNonAllocPlain<false, RISCVPlain<is64>>(ctx, sec, buf, rels,
                                                           implicit);
    });
  });
}

void RISCV::relocateEh(EhInputSection &sec, uint8_t *buf) {
  const bool dyn = ctx.hasDynsym || ctx.arg.zIfuncNoplt;
  invokeOnIs64(ctx, [&](auto is64) {
    dyn ? relocateEhPlain<true, RISCVPlain<is64>>(ctx, sec, buf)
        : relocateEhPlain<false, RISCVPlain<is64>>(ctx, sec, buf);
  });
}

static uint64_t readValue(const uint8_t *p) {
  uint64_t v;
  memcpy(&v, p, 8);
  return v;
}
static void writeValue(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

// The anchors of a symbol whose value is at `valueAndSize`: its start, and
// its end unless the size is 0, which the end would leave alone.
static unsigned countAnchors(const uint8_t *valueAndSize) {
  return 1 + (readValue(valueAndSize + 8) != 0);
}
static void addAnchors(RelaxAux &aux, uint8_t *valueAndSize) {
  uint64_t value = readValue(valueAndSize);
  aux.anchors[aux.numAnchors++] = {value, valueAndSize, false};
  if (uint64_t size = readValue(valueAndSize + 8))
    aux.anchors[aux.numAnchors++] = {value + size, valueAndSize, true};
}

// The RelaxAux that gets the anchors of a symbol defined in `sec`, or nullptr.
static RelaxAux *getAnchorAux(const InputSection *sec) {
  return sec && (sec->flags & SHF_EXECINSTR) &&
                 sec->kind == InputSection::Regular && sec->shndx
             ? getRelaxAux(*sec)
             : nullptr;
}

static void initSymbolAnchors(Ctx &ctx) {
  static_assert(offsetof(Symbol, size) == offsetof(Symbol, value) + 8 &&
                offsetof(Elf_Sym, st_size) == offsetof(Elf_Sym, st_value) + 8);
  ArrayRef<ObjFile *> files = ctx.objectFiles;
  // A section in an executable output section gets a RelaxAux if it has a
  // relocation that deletes bytes or changes: without one nothing moves.
  const bool relax = ctx.arg.relax;
  parallelForEach(ctx, files, [&](ObjFile *f) {
    ArrayRef<InputSection *> sections = f->getSections();
    for (uint32_t i = 1; i < sections.size(); ++i) {
      InputSection *sec = sections[i];
      if (!sec || sec->kind != InputSection::Regular || sec->file != f ||
          sec->shndx != i || !sec->relSecIdx || !sec->isLive() ||
          !sec->parent || !(sec->parent->flags & SHF_EXECINSTR) ||
          sec->type == SHT_NOBITS)
        continue;
      ArrayRef<Elf_Rela> rels = getScannedRelas(*sec);
      size_t n = rels.size();
      if (!any_of(rels, [=](const Elf_Rela &r) {
            return r.getType() == R_RISCV_ALIGN ||
                   (relax && r.getType() == R_RISCV_RELAX);
          }))
        continue;
      if (!f->relaxAux) {
        f->relaxAux = allocN<RelaxAux *>(sections.size());
        memset(f->relaxAux, 0, sections.size() * sizeof(RelaxAux *));
      }
      auto *aux = make<RelaxAux>();
      aux->relocDeltas = allocN<uint32_t>(n);
      aux->relocTypes = allocN<uint32_t>(n);
      memset(aux->relocDeltas, 0, n * sizeof(uint32_t));
      f->relaxAux[i] = aux;
    }
  });

  // Store symbol anchors for adjusting st_value/st_size during relaxation.
  // We include symbols where d->file == file for the prevailing copies.
  //
  // For a defined symbol foo, we may have `d->file != file` with --wrap=foo.
  // We should process foo, as the defining object file's symbol table may not
  // contain foo after redirectSymbols changed the foo entry to __wrap_foo. Use
  // `d->scriptDefined` to include such symbols.
  //
  // `relaxAux->anchors` may contain duplicate symbols, but that is fine.
  //
  // Calls fn(own, aux, value) for each such symbol: `aux` of its section is
  // not the file's `own` if --wrap redirected it or ICF folded the section.
  auto forEachAnchored = [&](ObjFile *f, auto fn) {
    ArrayRef<InputSection *> sections = f->getSections();
    // A local symbol is its entry in the file: one that moves gives the file
    // a symbol table of its own.
    for (uint32_t i = 1, e = f->getFirstGlobal(); i < e; ++i) {
      const Elf_Sym &es = f->getELFSyms()[i];
      if (es.st_shndx == SHN_UNDEF)
        continue;
      const InputSection *sec = sections[f->getSectionIndex(es, i)];
      if (RelaxAux *aux = getAnchorAux(sec))
        fn(sec->file == f, *aux,
           reinterpret_cast<uint8_t *>(&f->getWritableELFSyms()[i]) +
               offsetof(Elf_Sym, st_value));
    }
    for (Symbol *sym : f->getGlobalSymbols())
      if (sym->isDefined() && (sym->file == f || sym->scriptDefined))
        if (RelaxAux *aux = getAnchorAux(sym->section))
          fn(sym->section->file == f, *aux,
             reinterpret_cast<uint8_t *>(&sym->value));
  };
  // Count: a file's task the symbols in its own sections, the main thread the
  // few others and the IRELATIVE symbols, whose addends move with them.
  struct Foreign {
    RelaxAux *aux;
    uint8_t *valueAndSize;
  };
  SmallVector<SmallVector<Foreign, 0>, 0> foreign(files.size());
  auto forEachOnMainThread = [&](auto fn) {
    for (SmallVector<Foreign, 0> &v : foreign)
      for (Foreign &fa : v)
        fn(*fa.aux, fa.valueAndSize);
    for (const Symbol *d : ctx.in.iplt->entries)
      if (RelaxAux *aux = getAnchorAux(d->section))
        fn(*aux, reinterpret_cast<uint8_t *>(&const_cast<Symbol *>(d)->value));
  };
  parallelFor(ctx, 0, files.size(), [&](size_t i) {
    forEachAnchored(files[i], [&](bool own, RelaxAux &aux, uint8_t *d) {
      if (own)
        aux.numAnchors += countAnchors(d);
      else
        foreign[i].push_back({&aux, d});
    });
  });
  forEachOnMainThread(
      [](RelaxAux &aux, uint8_t *d) { aux.numAnchors += countAnchors(d); });

  // Fill, in the same order.
  parallelFor(ctx, 0, files.size(), [&](size_t i) {
    RelaxAux **table = files[i]->relaxAux;
    for (size_t j = 1, e = table ? files[i]->getSections().size() : 0; j < e;
         ++j)
      if (RelaxAux *aux = table[j]) {
        aux->anchors = allocN<SymbolAnchor>(aux->numAnchors);
        aux->numAnchors = 0;
      }
    forEachAnchored(files[i], [&](bool own, RelaxAux &aux, uint8_t *d) {
      if (own)
        addAnchors(aux, d);
    });
  });
  forEachOnMainThread(addAnchors);

  // Sort anchors by offset so that we can find the closest relocation
  // efficiently. For two symbols with anchors at the same offset, their
  // order does not matter.
  parallelForEach(ctx, files, [&](ObjFile *f) {
    if (!f->relaxAux)
      return;
    for (size_t i = 1, e = f->getSections().size(); i != e; ++i)
      if (RelaxAux *aux = f->relaxAux[i])
        std::sort(aux->anchors, aux->anchors + aux->numAnchors,
                  [](const SymbolAnchor &a, const SymbolAnchor &b) {
                    return std::make_pair(a.offset, a.end) <
                           std::make_pair(b.offset, b.end);
                  });
  });
}

namespace {
// lld's relax() for one section in one pass.
struct Relaxer {
  Ctx &ctx;
  InputSection &sec;
  RelaxAux &aux;
  const ObjFile &f;
  ArrayRef<Elf_Rela> rels;
  const uint8_t *data;
  const uint64_t size;
  const bool dyn = ctx.hasDynsym || ctx.arg.zIfuncNoplt;

  Relaxer(Ctx &ctx, InputSection &sec, RelaxAux &aux)
      : ctx(ctx), sec(sec), aux(aux),
        f(*static_cast<const ObjFile *>(sec.file)),
        rels(getScannedRelas(sec)),
        data(sec.rawContent().data()), size(sec.rawContent().size()) {}

  bool run(int pass);
  void relaxCall(size_t i, uint64_t loc, const Elf_Rela &r, uint32_t &remove);
  void relaxTlsLe(size_t i, const Elf_Rela &r, uint32_t &remove);
  void relaxHi20Lo12(size_t i, const Elf_Rela &r, uint32_t &remove);
  // The input instruction at `offset`; 0 if it is not inside the section.
  uint32_t read32(uint64_t offset) const {
    return offset < size && size - offset >= 4 ? read32le(data + offset) : 0;
  }
};
} // namespace

// Relax R_RISCV_CALL/R_RISCV_CALL_PLT auipc+jalr to c.j, c.jal, or jal.
void Relaxer::relaxCall(size_t i, uint64_t loc, const Elf_Rela &r,
                        uint32_t &remove) {
  const bool rvc = getEFlags(sec.file) & EF_RISCV_RVC;
  const uint32_t symIdx = r.getSymbol();
  const uint32_t rd = extractBits(read32(r.r_offset + 4), 11, 7);
  const uint64_t dest =
      (dyn && isPreemptibleSym(f, symIdx)) || isInIplt(f, symIdx)
          ? getPltVA(f, symIdx) + r.r_addend
          : getRelocSymVA(f, symIdx, r.r_addend);
  const int64_t displace = dest - loc;

  // When the caller specifies the old value of `remove`, disallow its
  // increment.
  if (remove >= 6 && rvc && isInt<12>(displace) && rd == X_X0) {
    aux.relocTypes[i] = R_RISCV_RVC_JUMP;
    aux.writes.push_back(0xa001); // c.j
    remove = 6;
  } else if (remove >= 6 && rvc && isInt<12>(displace) && rd == X_RA &&
             !ctx.arg.is64) { // RV32C only
    aux.relocTypes[i] = R_RISCV_RVC_JUMP;
    aux.writes.push_back(0x2001); // c.jal
    remove = 6;
  } else if (remove >= 4 && isInt<21>(displace)) {
    aux.relocTypes[i] = R_RISCV_JAL;
    aux.writes.push_back(0x6f | rd << 7); // jal
    remove = 4;
  } else {
    remove = 0;
  }
}

// Relax local-exec TLS when hi20 is zero.
void Relaxer::relaxTlsLe(size_t i, const Elf_Rela &r, uint32_t &remove) {
  uint64_t val = getRelocSymVA(f, r.getSymbol(), r.r_addend);
  if (hi20(val) != 0)
    return;
  uint32_t insn = read32(r.r_offset);
  switch (r.getType()) {
  case R_RISCV_TPREL_HI20:
  case R_RISCV_TPREL_ADD:
    // Remove lui rd, %tprel_hi(x) and add rd, rd, tp, %tprel_add(x).
    aux.relocTypes[i] = R_RISCV_RELAX;
    remove = 4;
    break;
  case R_RISCV_TPREL_LO12_I:
    // addi rd, rd, %tprel_lo(x) => addi rd, tp, st_value(x)
    aux.relocTypes[i] = R_RISCV_TPREL_LO12_I;
    insn = (insn & ~(31 << 15)) | (X_TP << 15);
    aux.writes.push_back(setLO12_I(insn, val));
    break;
  case R_RISCV_TPREL_LO12_S:
    // sw rs, %tprel_lo(x)(rd) => sw rs, st_value(x)(rd)
    aux.relocTypes[i] = R_RISCV_TPREL_LO12_S;
    insn = (insn & ~(31 << 15)) | (X_TP << 15);
    aux.writes.push_back(setLO12_S(insn, val));
    break;
  }
}

void Relaxer::relaxHi20Lo12(size_t i, const Elf_Rela &r, uint32_t &remove) {
  const uint64_t val = getRelocSymVA(f, r.getSymbol(), r.r_addend);
  uint32_t i12 = INTERNAL_R_RISCV_X0REL_I, s12 = INTERNAL_R_RISCV_X0REL_S;
  // Fold into use of x0+offset
  if (!isInt<12>(val)) {
    const Symbol *gp = ctx.sym.riscvGlobalPointer;
    if (!gp || !isInt<12>(val - gp->getVA(ctx)))
      return;
    i12 = INTERNAL_R_RISCV_GPREL_I;
    s12 = INTERNAL_R_RISCV_GPREL_S;
  }

  switch (r.getType()) {
  case R_RISCV_HI20:
    // Remove lui rd, %hi20(x).
    aux.relocTypes[i] = R_RISCV_RELAX;
    remove = 4;
    break;
  case R_RISCV_LO12_I:
    aux.relocTypes[i] = i12;
    break;
  case R_RISCV_LO12_S:
    aux.relocTypes[i] = s12;
    break;
  }
}

bool Relaxer::run(int pass) {
  const uint64_t secAddr = sec.getVA();
  const bool shared = ctx.arg.shared;
  bool changed = false;
  ArrayRef<SymbolAnchor> sa(aux.anchors, aux.numAnchors);
  // Where in the input the bytes that the last relaxation replaces end.
  uint64_t delta = 0, prevEnd = 0;
  bool tlsdescRelax = false, toLeShortForm = false;
  auto moveAnchor = [&](const SymbolAnchor &a) {
    if (a.end)
      writeValue(a.valueAndSize + 8,
                 a.offset - delta - readValue(a.valueAndSize));
    else
      writeValue(a.valueAndSize, a.offset - delta);
  };

  std::fill_n(aux.relocTypes, rels.size(), R_RISCV_NONE);
  aux.writes.clear();
  aux.relaxed = false;
  for (size_t i = 0, n = rels.size(); i != n; ++i) {
    const Elf_Rela &r = rels[i];
    const uint64_t loc = secAddr + r.r_offset - delta;
    uint32_t &cur = aux.relocDeltas[i], remove = 0;
    const size_t numWrites = aux.writes.size();
    switch (r.getType()) {
    case R_RISCV_ALIGN: {
      const uint64_t nextLoc = loc + r.r_addend;
      const uint64_t align = PowerOf2Ceil(r.r_addend + 2);
      // All bytes beyond the alignment boundary should be removed.
      remove = nextLoc - ((loc + align - 1) & -align);
      // If we can't satisfy this alignment, we've found a bad input.
      if (LLVM_UNLIKELY(static_cast<int32_t>(remove) < 0)) {
        Err(ctx) << "insufficient padding bytes for R_RISCV_ALIGN: "
                 << r.r_addend
                 << " bytes available "
                    "for requested alignment of "
                 << align << " bytes";
        remove = 0;
      }
      break;
    }
    case R_RISCV_CALL:
    case R_RISCV_CALL_PLT:
      // Prevent oscillation between states by disallowing the increment of
      // `remove` after a few passes. The previous `remove` value is
      // `cur-delta`.
      if (relaxable(ctx, sec, rels, i)) {
        remove = pass < 4 ? 6 : cur - delta;
        relaxCall(i, loc, r, remove);
      }
      break;
    case R_RISCV_TPREL_HI20:
    case R_RISCV_TPREL_ADD:
    case R_RISCV_TPREL_LO12_I:
    case R_RISCV_TPREL_LO12_S:
      if (relaxable(ctx, sec, rels, i))
        relaxTlsLe(i, r, remove);
      break;
    case R_RISCV_HI20:
    case R_RISCV_LO12_I:
    case R_RISCV_LO12_S:
      if (relaxable(ctx, sec, rels, i))
        relaxHi20Lo12(i, r, remove);
      break;
    case R_RISCV_TLSDESC_HI20:
      // For TLSDESC=>LE, we can use the short form if hi20 is zero.
      tlsdescRelax = relaxable(ctx, sec, rels, i);
      toLeShortForm =
          tlsdescRelax && !shared &&
          !(dyn && isPreemptibleSym(f, r.getSymbol())) &&
          !hi20(getRelocSymVA(f, r.getSymbol(), r.r_addend));
      [[fallthrough]];
    case R_RISCV_TLSDESC_LOAD_LO12:
      // For TLSDESC=>LE/IE, AUIPC and L[DW] are removed if relaxable.
      if (tlsdescRelax && !shared)
        remove = 4;
      break;
    case R_RISCV_TLSDESC_ADD_LO12:
      if (toLeShortForm)
        remove = 4;
      break;
    }

    if (uint32_t &newType = aux.relocTypes[i]; remove || newType) {
      // Undefined in lld: the bytes to replace overlap those of the relaxation
      // before or leave the section.
      const uint64_t end = r.r_offset + getSkip(r, newType, remove) + remove;
      if (LLVM_UNLIKELY(r.r_offset < prevEnd || end > size)) {
        Err(ctx) << sec.getLocation(r.r_offset) << ": cannot relax "
                 << getRelocTypeName(ctx, r.getType())
                 << ": it overlaps another relaxation or the section end";
        remove = 0;
        newType = R_RISCV_NONE;
        aux.writes.resize(numWrites);
      } else {
        prevEnd = end;
        aux.relaxed = true;
      }
    }

    // For all anchors whose offsets are <= r.offset, they are preceded by
    // the previous relocation whose `relocDeltas` value equals `delta`.
    // Decrease their st_value and update their st_size.
    for (; sa.size() && sa[0].offset <= r.r_offset; sa = sa.slice(1))
      moveAnchor(sa[0]);
    delta += remove;
    if (delta != cur) {
      cur = delta;
      changed = true;
    }
  }

  for (const SymbolAnchor &a : sa)
    moveAnchor(a);
  // Inform assignAddresses that the size has changed.
  if (!isUInt<32>(delta))
    Err(ctx) << "section size decrease is too large: " << delta;
  sec.size = size - delta;
  return changed;
}

// When relaxing just R_RISCV_ALIGN, relocDeltas is usually changed only once in
// the absence of a linker script. For call and load/store R_RISCV_RELAX, code
// shrinkage may reduce displacement and make more relocations eligible for
// relaxation. Code shrinkage may increase displacement to a call/load/store
// target at a higher fixed address, invalidating an earlier relaxation. Any
// change in section sizes can have cascading effect and require another
// relaxation pass.
bool RISCV::relaxOnce(int pass) {
  TimeTraceScope timeScope("RISC-V relaxOnce");
  if (pass == 0)
    initSymbolAnchors(ctx);

  bool changed = false;
  for (OutputSection *osec : ctx.outputSections) {
    if (!(osec->flags & SHF_EXECINSTR))
      continue;
    for (LayoutCommand &lc : osec->commands)
      if (lc.isInput())
        for (InputSection *sec : lc.sections)
          if (sec->kind == InputSection::Regular && sec->shndx)
            if (RelaxAux *aux = getRelaxAux(*sec))
              changed |= Relaxer(ctx, *sec, *aux).run(pass);
  }
  return changed;
}

// Without linker relaxation enabled for a particular relocatable file or
// section, the assembler will not generate R_RISCV_ALIGN relocations for
// alignment directives. This becomes problematic in a two-stage linking
// process: ld -r a.o b.o -o ab.o; ld ab.o -o ab. This function synthesizes an
// R_RISCV_ALIGN relocation at section start when needed.
//
// When called with an input section (`sec` is not null): If the section
// alignment is >= 4, advance `dot` to insert NOPs and synthesize an ALIGN
// relocation.
//
// When called after all input sections are processed (`sec` is null): The
// relocation section of `baseSec` gets all the newly synthesized ALIGN
// relocations (ctx.synthesizedRelocs).
bool RISCV::synthesizeAlign(uint64_t &dot, InputSection *sec) {
  if (sec) {
    RelsOrRelas raw;
    if (sec->kind == InputSection::Regular && sec->shndx)
      raw = sec->relsOrRelas();
    ArrayRef<Elf_Rela> rels = raw.size() ? getRelas(*sec) : ArrayRef<Elf_Rela>();
    if (!baseSec) {
      // Record the first input section with RELAX relocations. We will
      // synthesize ALIGN relocations here.
      if (any_of(rels, [](const Elf_Rela &rel) {
            return rel.getType() == R_RISCV_RELAX;
          }))
        baseSec = sec;
    } else if (sec->addralign() >= 4) {
      // If the alignment is > 4, synthesize an ALIGN unless an ALIGN relocation
      // at offset 0 already guarantees `addralign`. Note: A weaker ALIGN at
      // offset 0 from older assemblers do not suppress synthesis (e.g.
      // `.p2align 2; .option norelax; nop; .p2align 3` does not suppress
      // synthesized `.p2align 3`).
      const bool hasAddend = !raw.areRelocsRel();
      bool covered = any_of(rels, [&](const Elf_Rela &rel) {
        return rel.r_offset == 0 && rel.getType() == R_RISCV_ALIGN &&
               hasAddend && uint64_t(rel.r_addend) >= sec->addralign() - 2;
      });
      if (!covered) {
        synthesizedAligns.emplace_back(dot - baseSec->getVA(),
                                       sec->addralign() - 2);
        dot += sec->addralign() - 2;
        return true;
      }
    }
    return false;
  }
  if (!baseSec)
    return false;

  // lld rewrites the relocation section of baseSec as SHT_RELA; here the
  // writers of relocation sections append the synthesized relocations.
  InputSection *relSec = baseSec->file->getSections()[baseSec->relSecIdx];
  baseSec = nullptr;
  if (synthesizedAligns.empty() && !ctx.synthesizedRelocs)
    return false;
  if (relSec->type == SHT_REL) {
    ErrAlways(ctx) << relSec
                   << ": a synthesized R_RISCV_ALIGN in a SHT_REL section is "
                      "not supported yet";
    synthesizedAligns.clear();
    return false;
  }
  if (!ctx.synthesizedRelocs)
    ctx.synthesizedRelocs = new SynthesizedRelocs;
  auto [it, inserted] = ctx.synthesizedRelocs->map.try_emplace(relSec);
  SynthesizedRelocs::Entry &entry = it->second;
  if (inserted)
    entry.inputSize = relSec->size;
  entry.relas.clear();
  for (auto [offset, addend] : synthesizedAligns)
    entry.relas.push_back({offset, R_RISCV_ALIGN, int64_t(addend)});
  relSec->size =
      entry.inputSize + entry.relas.size() * LLD_ELF_SIZEOF(ctx, Rela);
  synthesizedAligns.clear();
  return false;
}

void RISCV::finalizeRelax(int passes) {
  Log(ctx) << "relaxation passes: " << passes;
}

namespace {
// Representation of the merged .riscv.attributes input sections. The psABI
// specifies merge policy for attributes. E.g. if we link an object without an
// extension with an object with the extension, the output Tag_RISCV_arch shall
// contain the extension. Some tools like objdump parse .riscv.attributes and
// disabling some instructions if the first Tag_RISCV_arch does not contain an
// extension.
class RISCVAttributesSection final : public SyntheticSection {
public:
  RISCVAttributesSection(Ctx &ctx)
      : SyntheticSection(ctx, ".riscv.attributes", SHT_RISCV_ATTRIBUTES, 0, 1) {
  }

  void writeTo(uint8_t *buf, size_t) override;

  static constexpr StringRef vendor = "riscv";
  SmallVector<std::pair<unsigned, unsigned>, 0> intAttr;
  SmallVector<std::pair<unsigned, StringRef>, 0> strAttr;
  // The input sections that this one merges.
  SmallVector<InputSection *, 0> inputs;
};
} // namespace

// The value of `tag`, inserted as `value` if it has none; true if inserted.
template <class V>
static std::pair<V *, bool>
tryEmplace(SmallVector<std::pair<unsigned, V>, 0> &attrs, unsigned tag,
           V value) {
  for (auto &attr : attrs)
    if (attr.first == tag)
      return {&attr.second, false};
  attrs.emplace_back(tag, value);
  return {&attrs.back().second, true};
}

static void mergeArch(Ctx &ctx, RISCVISAUtils::OrderedExtensionMap &mergedExts,
                      unsigned &mergedXlen, const InputSection *sec,
                      StringRef s) {
  auto maybeInfo = RISCVISAInfo::parseNormalizedArchString(s);
  if (!maybeInfo) {
    Err(ctx) << sec << ": " << s << ": " << maybeInfo.takeError();
    return;
  }

  // Merge extensions.
  RISCVISAInfo &info = *maybeInfo;
  if (mergedExts.empty()) {
    mergedExts = info.getExtensions();
    mergedXlen = info.getXLen();
  } else {
    for (const auto &ext : info.getExtensions()) {
      auto p = mergedExts.insert(ext);
      if (!p.second) {
        if (std::tie(p.first->second.Major, p.first->second.Minor) <
            std::tie(ext.second.Major, ext.second.Minor))
          p.first->second = ext.second;
      }
    }
  }
}

static void mergeAtomic(Ctx &ctx, unsigned &merged,
                        const InputSection *oldSection,
                        const InputSection *newSection,
                        RISCVAttrs::RISCVAtomicAbiTag oldTag,
                        RISCVAttrs::RISCVAtomicAbiTag newTag) {
  using RISCVAttrs::RISCVAtomicAbiTag;
  // Same tags stay the same, and UNKNOWN is compatible with anything
  if (oldTag == newTag || newTag == RISCVAtomicAbiTag::UNKNOWN)
    return;

  auto reportAbiError = [&]() {
    Err(ctx) << "atomic abi mismatch for " << oldSection->name() << "\n>>> "
             << oldSection << ": atomic_abi=" << static_cast<unsigned>(oldTag)
             << "\n>>> " << newSection
             << ": atomic_abi=" << static_cast<unsigned>(newTag);
  };

  auto reportUnknownAbiError = [&](const InputSection *section,
                                   RISCVAtomicAbiTag tag) {
    switch (tag) {
    case RISCVAtomicAbiTag::UNKNOWN:
    case RISCVAtomicAbiTag::A6C:
    case RISCVAtomicAbiTag::A6S:
    case RISCVAtomicAbiTag::A7:
      return;
    };
    Err(ctx) << "unknown atomic abi for " << section->name() << "\n>>> "
             << section << ": atomic_abi=" << static_cast<unsigned>(tag);
  };
  switch (oldTag) {
  case RISCVAtomicAbiTag::UNKNOWN:
    merged = static_cast<unsigned>(newTag);
    return;
  case RISCVAtomicAbiTag::A6C:
    switch (newTag) {
    case RISCVAtomicAbiTag::A6S:
      merged = static_cast<unsigned>(RISCVAtomicAbiTag::A6C);
      return;
    case RISCVAtomicAbiTag::A7:
      reportAbiError();
      return;
    case RISCVAttrs::RISCVAtomicAbiTag::UNKNOWN:
    case RISCVAttrs::RISCVAtomicAbiTag::A6C:
      return;
    };
    break;

  case RISCVAtomicAbiTag::A6S:
    switch (newTag) {
    case RISCVAtomicAbiTag::A6C:
      merged = static_cast<unsigned>(RISCVAtomicAbiTag::A6C);
      return;
    case RISCVAtomicAbiTag::A7:
      merged = static_cast<unsigned>(RISCVAtomicAbiTag::A7);
      return;
    case RISCVAttrs::RISCVAtomicAbiTag::UNKNOWN:
    case RISCVAttrs::RISCVAtomicAbiTag::A6S:
      return;
    };
    break;

  case RISCVAtomicAbiTag::A7:
    switch (newTag) {
    case RISCVAtomicAbiTag::A6S:
      merged = static_cast<unsigned>(RISCVAtomicAbiTag::A7);
      return;
    case RISCVAtomicAbiTag::A6C:
      reportAbiError();
      return;
    case RISCVAttrs::RISCVAtomicAbiTag::UNKNOWN:
    case RISCVAttrs::RISCVAtomicAbiTag::A7:
      return;
    };
    break;
  };

  // If we get here, then we have an invalid tag, so report it.
  // Putting these checks at the end allows us to only do these checks when we
  // need to, since this is expected to be a rare occurrence.
  reportUnknownAbiError(oldSection, oldTag);
  reportUnknownAbiError(newSection, newTag);
}

static RISCVAttributesSection *
mergeAttributesSection(Ctx &ctx, const SmallVector<InputSection *, 0> &sections) {
  using RISCVAttrs::RISCVAtomicAbiTag;
  RISCVISAUtils::OrderedExtensionMap exts;
  const InputSection *firstStackAlign = nullptr;
  const InputSection *firstAtomicAbi = nullptr;
  unsigned firstStackAlignValue = 0, xlen = 0;
  bool hasArch = false;

  auto &merged = *make<RISCVAttributesSection>(ctx);
  merged.inputs = sections;

  // Collect all tags values from attributes section.
  const auto &attributesTags = RISCVAttrs::getRISCVAttributeTags();
  for (const InputSection *sec : sections) {
    RISCVAttributeParser parser;
    if (std::string e = parser.parse(sec->content(), /*isLE=*/true); !e.empty())
      Warn(ctx) << sec << ": " << e;
    for (const auto &tag : attributesTags) {
      switch (RISCVAttrs::AttrType(tag.attr)) {
        // Integer attributes.
      case RISCVAttrs::STACK_ALIGN:
        if (auto i = parser.getAttributeValue(tag.attr)) {
          auto r = tryEmplace(merged.intAttr, tag.attr, *i);
          if (r.second) {
            firstStackAlign = sec;
            firstStackAlignValue = *i;
          } else if (*r.first != *i) {
            Err(ctx) << sec << " has stack_align=" << *i << " but "
                     << firstStackAlign
                     << " has stack_align=" << firstStackAlignValue;
          }
        }
        continue;
      case RISCVAttrs::UNALIGNED_ACCESS:
        if (auto i = parser.getAttributeValue(tag.attr))
          *tryEmplace(merged.intAttr, tag.attr, 0u).first |= *i;
        continue;

        // String attributes.
      case RISCVAttrs::ARCH:
        if (auto s = parser.getAttributeString(tag.attr)) {
          hasArch = true;
          mergeArch(ctx, exts, xlen, sec, *s);
        }
        continue;

        // Attributes which use the default handling.
      case RISCVAttrs::PRIV_SPEC:
      case RISCVAttrs::PRIV_SPEC_MINOR:
      case RISCVAttrs::PRIV_SPEC_REVISION:
        break;

      case RISCVAttrs::AttrType::ATOMIC_ABI:
        if (auto i = parser.getAttributeValue(tag.attr)) {
          auto r = tryEmplace(merged.intAttr, tag.attr, *i);
          if (r.second)
            firstAtomicAbi = sec;
          else
            mergeAtomic(ctx, *r.first, firstAtomicAbi, sec,
                        static_cast<RISCVAtomicAbiTag>(*r.first),
                        static_cast<RISCVAtomicAbiTag>(*i));
        }
        continue;
      }

      // Fallback for deprecated priv_spec* and other unknown attributes: retain
      // the attribute if all input sections agree on the value. GNU ld uses 0
      // and empty strings as default values which are not dumped to the output.
      // TODO Adjust after resolution to
      // https://github.com/riscv-non-isa/riscv-elf-psabi-doc/issues/352
      if (tag.attr % 2 == 0) {
        if (auto i = parser.getAttributeValue(tag.attr)) {
          auto r = tryEmplace(merged.intAttr, tag.attr, *i);
          if (!r.second && *r.first != *i)
            *r.first = 0;
        }
      } else if (auto s = parser.getAttributeString(tag.attr)) {
        auto r = tryEmplace(merged.strAttr, tag.attr, *s);
        if (!r.second && *r.first != *s)
          *r.first = {};
      }
    }
  }

  if (hasArch && xlen != 0) {
    if (auto result = RISCVISAInfo::createFromExtMap(xlen, exts)) {
      tryEmplace(merged.strAttr, unsigned(RISCVAttrs::ARCH),
                 ctx.saver.save(result->toString()));
    } else {
      Err(ctx) << result.takeError();
    }
  }

  // lld writes the attributes in the order of its DenseMap, whose 64 buckets
  // the tags hash to without a collision.
  auto byBucket = [](const auto &a, const auto &b) {
    return (a.first * 37u & 63) < (b.first * 37u & 63);
  };
  stable_sort(merged.intAttr, byBucket);
  stable_sort(merged.strAttr, byBucket);

  // The total size of headers: format-version [ <section-length> "vendor-name"
  // [ <file-tag> <size>.
  size_t size = 5 + merged.vendor.size() + 1 + 5;
  for (auto &attr : merged.intAttr)
    if (attr.second != 0)
      size += getULEB128Size(attr.first) + getULEB128Size(attr.second);
  for (auto &attr : merged.strAttr)
    if (!attr.second.empty())
      size += getULEB128Size(attr.first) + attr.second.size() + 1;
  merged.size = size;
  return &merged;
}

void RISCVAttributesSection::writeTo(uint8_t *buf, size_t) {
  uint8_t *const end = buf + size;
  // The NULs of the vendor name and of the strings.
  memset(buf, 0, size);
  *buf = ELFAttrs::Format_Version;
  write32(ctx, buf + 1, size - 1);
  buf += 5;

  memcpy(buf, vendor.data(), vendor.size());
  buf += vendor.size() + 1;

  *buf = ELFAttrs::File;
  write32(ctx, buf + 1, end - buf);
  buf += 5;

  for (auto &attr : intAttr) {
    if (attr.second == 0)
      continue;
    buf += encodeULEB128(attr.first, buf);
    buf += encodeULEB128(attr.second, buf);
  }
  for (auto &attr : strAttr) {
    if (attr.second.empty())
      continue;
    buf += encodeULEB128(attr.first, buf);
    memcpy(buf, attr.second.data(), attr.second.size());
    buf += attr.second.size() + 1;
  }
}

void elf::mergeRISCVAttributesSections(Ctx &ctx) {
  // Find the input SHT_RISCV_ATTRIBUTES sections; return if none is found.
  ArrayRef<ObjFile *> files = ctx.objectFiles;
  SmallVector<SmallVector<uint32_t, 0>, 0> found(files.size());
  parallelFor(ctx, 0, files.size(), [&](size_t i) {
    ArrayRef<InputSection *> secs = files[i]->getSections();
    for (uint32_t j = 1; j < secs.size(); ++j)
      if (secs[j] && secs[j] != ctx.discardedSec &&
          secs[j]->type == SHT_RISCV_ATTRIBUTES)
        found[i].push_back(j);
  });
  SmallVector<InputSection *, 0> sections;
  for (size_t i = 0; i != files.size(); ++i)
    for (uint32_t j : found[i])
      sections.push_back(files[i]->getSections()[j]);
  if (sections.empty())
    return;

  // Add the merged section: until the sections are assigned, it has the
  // place of the first one in the section tables, and the others have none.
  ctx.in.riscvAttributes = mergeAttributesSection(ctx, sections);
  for (InputSection *sec : sections)
    static_cast<ObjFile *>(sec->file)->setSection(sec->shndx, nullptr);
  static_cast<ObjFile *>(sections[0]->file)
      ->setSection(sections[0]->shndx, ctx.in.riscvAttributes);
}

void elf::restoreRISCVAttributesInputs(Ctx &ctx) {
  if (ctx.in.riscvAttributes)
    for (InputSection *sec :
         static_cast<RISCVAttributesSection *>(ctx.in.riscvAttributes)->inputs)
      static_cast<ObjFile *>(sec->file)->setSection(sec->shndx, sec);
}

void elf::setRISCVTargetInfo(Ctx &ctx) { ctx.target.reset(new RISCV(ctx)); }
