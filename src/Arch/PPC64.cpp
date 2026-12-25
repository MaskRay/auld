//===- PPC64.cpp - port of lld/ELF/Arch/PPC64.cpp -------------------------===//

// The ELFv2 ABI in both byte orders. getRelExpr classifies a relocation type
// for the scan and the apply, which decide alike.

#include "DynRelocs.h"
#include "DynamicSections.h"
#include "InputFiles.h"
#include "OutputSections.h"
#include "Relocations.h"
#include "SymbolTable.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include "Target.h"
#include "TargetImpl.h"
#include "Thunks.h"
#include <mutex>

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

constexpr uint64_t ppc64TocOffset = 0x8000;
constexpr uint64_t dynamicThreadPointerOffset = 0x8000;

struct PPC64Plain;

namespace {
// The instruction encoding of bits 21-30 from the ISA for the Xform and Dform
// instructions that can be used as part of the initial exec TLS sequence.
enum XFormOpcd {
  LBZX = 87,
  LHZX = 279,
  LWZX = 23,
  LDX = 21,
  STBX = 215,
  STHX = 407,
  STWX = 151,
  STDX = 149,
  LHAX = 343,
  LWAX = 341,
  LFSX = 535,
  LFDX = 599,
  STFSX = 663,
  STFDX = 727,
  ADD = 266,
};

enum DFormOpcd {
  LBZ = 34,
  LBZU = 35,
  LHZ = 40,
  LHZU = 41,
  LHAU = 43,
  LWZ = 32,
  LWZU = 33,
  LFSU = 49,
  LFDU = 51,
  STB = 38,
  STBU = 39,
  STH = 44,
  STHU = 45,
  STW = 36,
  STWU = 37,
  STFSU = 53,
  STFDU = 55,
  LHA = 42,
  LFS = 48,
  LFD = 50,
  STFS = 52,
  STFD = 54,
  ADDI = 14
};

enum DSFormOpcd { LD = 58, LWA = 58, STD = 62 };

constexpr uint32_t NOP = 0x60000000;

// The prefixes of the MLS and 8LS forms of a prefixed load or store.
constexpr uint64_t PREFIX_MLS = 0x0610000000000000;
constexpr uint64_t PREFIX_8LS = 0x0410000000000000;

// Masks to apply to legacy instructions when converting them to prefixed,
// pc-relative versions. For the most part, the primary opcode is shared
// between the legacy instruction and the suffix of its prefixed version.
// However, there are some instances where that isn't the case (DS-Form and
// DQ-form instructions).
constexpr uint32_t OPC_AND_RST = 0xffe00000; // Primary opc (0-5), R[ST] (6-10).
constexpr uint32_t ONLY_RST = 0x03e00000;    // [RS]T (6-10).

// A load or store that has a prefixed, pc-relative version: lld's PPCInsns.def.
struct PCRelOptInsn {
  // The legacy instruction, and the opcode bits that tell it from others.
  uint32_t legacy, opcMask;
  uint64_t prefixed;
  // The bits of the legacy instruction to keep.
  uint32_t mask;
};

constexpr PCRelOptInsn pcRelOptInsns[] = {
    {0x88000000, 0xfc000000, PREFIX_MLS, OPC_AND_RST},           // lbz
    {0xa0000000, 0xfc000000, PREFIX_MLS, OPC_AND_RST},           // lhz
    {0x80000000, 0xfc000000, PREFIX_MLS, OPC_AND_RST},           // lwz
    {0xa8000000, 0xfc000000, PREFIX_MLS, OPC_AND_RST},           // lha
    {0xe8000002, 0xfc000003, PREFIX_8LS | 0xa4000000, ONLY_RST}, // lwa
    {0xe8000000, 0xfc000003, PREFIX_8LS | 0xe4000000, ONLY_RST}, // ld
    {0xc0000000, 0xfc000000, PREFIX_MLS, OPC_AND_RST},           // lfs
    {0xe4000003, 0xfc000003, PREFIX_8LS | 0xac000000, ONLY_RST}, // lxssp
    {0xc8000000, 0xfc000000, PREFIX_MLS, OPC_AND_RST},           // lfd
    {0xe4000002, 0xfc000003, PREFIX_8LS | 0xa8000000, ONLY_RST}, // lxsd
    {0xf4000001, 0xfc000007, PREFIX_8LS | 0xc8000000, ONLY_RST}, // lxv
    {0x18000000, 0xfc00000f, PREFIX_8LS | 0xe8000000, OPC_AND_RST}, // lxvp

    {0x98000000, 0xfc000000, PREFIX_MLS, OPC_AND_RST},           // stb
    {0xb0000000, 0xfc000000, PREFIX_MLS, OPC_AND_RST},           // sth
    {0x90000000, 0xfc000000, PREFIX_MLS, OPC_AND_RST},           // stw
    {0xf8000000, 0xfc000003, PREFIX_8LS | 0xf4000000, ONLY_RST}, // std
    {0xd0000000, 0xfc000000, PREFIX_MLS, OPC_AND_RST},           // stfs
    {0xf4000003, 0xfc000003, PREFIX_8LS | 0xbc000000, ONLY_RST}, // stxssp
    {0xd8000000, 0xfc000000, PREFIX_MLS, OPC_AND_RST},           // stfd
    {0xf4000002, 0xfc000003, PREFIX_8LS | 0xb8000000, ONLY_RST}, // stxsd
    {0xf4000005, 0xfc000007, PREFIX_8LS | 0xd8000000, ONLY_RST}, // stxv
    {0x18000001, 0xfc00000f, PREFIX_8LS | 0xf8000000, OPC_AND_RST}, // stxvp
};

class PPC64 final : public PlainTarget<PPC64Plain> {
public:
  PPC64(Ctx &);
  uint32_t calcEFlags() const override;
  void scanSection(InputSection &sec) override;
  void relocateAlloc(InputSection &sec, uint8_t *buf) override;
  bool readImplicitAddend(const uint8_t *buf, uint32_t type,
                          int64_t &a) const override;
  void relocateAbs(const RelocLoc &l, uint8_t *loc,
                   uint64_t val) const override;
  void writePltHeader(uint8_t *buf) const override;
  void writePlt(uint8_t *buf, const Symbol &sym,
                uint64_t pltEntryAddr) const override;
  void writeIplt(uint8_t *buf, const Symbol &sym,
                 uint64_t pltEntryAddr) const override;
  bool needsThunk(uint32_t type, uint64_t branchAddr, const SymRef &s,
                  int64_t a) const override;
  bool adjustPrologueForCrossSplitStack(uint8_t *loc, uint8_t *end,
                                        uint8_t stOther) const override;
  bool isDroppedByScan(const InputSection &sec, const Elf_Rela *relas,
                       size_t i) const override;
  uint32_t getThunkSectionSpacing() const override;
  bool inBranchRange(uint32_t type, uint64_t src, uint64_t dst) const override;
  void findOutOfRangeBranches(InputSection &sec, ArenaVec<uint32_t> &out,
                              bool &near) const override;

  // lld's ctx.ppc64noTocRelax: the .toc entries (section, offset) that an
  // R_PPC64_TOC16_LO refers to, whose TOC16_HA/LO_DS are not relaxed.
  std::mutex noTocRelaxMu;
  DenseSet<std::pair<const InputSection *, int64_t>> noTocRelax;
};
} // namespace

uint64_t elf::getPPC64TocBase(Ctx &ctx) {
  // The TOC consists of sections .got, .toc, .tocbss, .plt in that order. The
  // TOC starts where the first of these sections starts. We always create a
  // .got when we see a relocation that uses it, so for us the start is always
  // the .got.
  uint64_t tocVA = ctx.in.got->getVA();

  // Per the ppc64-elf-linux ABI, The TOC base is TOC value plus 0x8000
  // thus permitting a full 64 Kbytes segment. Note that the glibc startup
  // code (crt1.o) assumes that you can get from the TOC base to the
  // start of the .toc section with only a single (signed) 16-bit relocation.
  return tocVA + ppc64TocOffset;
}

unsigned elf::getPPC64GlobalEntryToLocalEntryOffset(Ctx &ctx, uint8_t stOther) {
  // The offset is encoded into the 3 most significant bits of the st_other
  // field, with some special values described in section 3.4.1 of the ABI:
  // 0   --> Zero offset between the GEP and LEP, and the function does NOT use
  //         the TOC pointer (r2). r2 will hold the same value on returning from
  //         the function as it did on entering the function.
  // 1   --> Zero offset between the GEP and LEP, and r2 should be treated as a
  //         caller-saved register for all callers.
  // 2-6 --> The  binary logarithm of the offset eg:
  //         2 --> 2^2 = 4 bytes -->  1 instruction.
  //         6 --> 2^6 = 64 bytes --> 16 instructions.
  // 7   --> Reserved.
  uint8_t gepToLep = (stOther >> 5) & 7;
  if (gepToLep < 2)
    return 0;

  // The value encoded in the st_other bits is the
  // log-base-2(offset).
  if (gepToLep < 7)
    return 1 << gepToLep;

  ErrAlways(ctx)
      << "reserved value of 7 in the 3 most-significant-bits of st_other";
  return 0;
}

// A prefixed instruction is two words, the prefix first.
static uint64_t readPrefixedInst(Ctx &ctx, const uint8_t *loc) {
  uint64_t fullInstr = read64(loc, !ctx.arg.isLE);
  return ctx.arg.isLE ? fullInstr << 32 | fullInstr >> 32 : fullInstr;
}
void elf::writePrefixedInst(Ctx &ctx, uint8_t *loc, uint64_t insn) {
  write64(ctx, loc, ctx.arg.isLE ? insn << 32 | insn >> 32 : insn);
}

// Relocation masks following the #lo(value), #hi(value), #ha(value),
// #higher(value), #highera(value), #highest(value), and #highesta(value)
// macros defined in section 4.5.1. Relocation Types of the PPC-elf64abi
// document.
static uint16_t lo(uint64_t v) { return v; }
static uint16_t hi(uint64_t v) { return v >> 16; }
static uint64_t ha(uint64_t v) { return (v + 0x8000) >> 16; }
static uint16_t higher(uint64_t v) { return v >> 32; }
static uint16_t highera(uint64_t v) { return (v + 0x8000) >> 32; }
static uint16_t highest(uint64_t v) { return v >> 48; }
static uint16_t highesta(uint64_t v) { return (v + 0x8000) >> 48; }

// Extracts the 'PO' field of an instruction encoding.
static uint8_t getPrimaryOpCode(uint32_t encoding) { return (encoding >> 26); }

static bool isDQFormInstruction(uint32_t encoding) {
  switch (getPrimaryOpCode(encoding)) {
  default:
    return false;
  case 6: // Power10 paired loads/stores (lxvp, stxvp).
  case 56:
    // The only instruction with a primary opcode of 56 is `lq`.
    return true;
  case 61:
    // There are both DS and DQ instruction forms with this primary opcode.
    // Namely `lxv` and `stxv` are the DQ-forms that use it.
    // The DS 'XO' bits being set to 01 is restricted to DQ form.
    return (encoding & 3) == 0x1;
  }
}

static uint64_t getPCRelativeForm(uint32_t encoding) {
  for (const PCRelOptInsn &i : pcRelOptInsns) {
    if ((encoding & i.opcMask) != i.legacy)
      continue;
    uint64_t pcrelEncoding = i.prefixed | (encoding & i.mask);
    // The [S/T]X bit of lxv and stxv moves from bit 28 to 5.
    if (i.opcMask == 0xfc000007)
      pcrelEncoding |= (encoding & 0x8) << 23;
    return pcrelEncoding;
  }
  return UINT64_C(-1);
}

static bool isInstructionUpdateForm(uint32_t encoding) {
  switch (getPrimaryOpCode(encoding)) {
  default:
    return false;
  case LBZU:
  case LHAU:
  case LHZU:
  case LWZU:
  case LFSU:
  case LFDU:
  case STBU:
  case STHU:
  case STWU:
  case STFSU:
  case STFDU:
    return true;
    // LWA has the same opcode as LD, and the DS bits is what differentiates
    // between LD/LDU/LWA
  case LD:
  case STD:
    return (encoding & 3) == 1;
  }
}

// Compute the total displacement between the prefixed instruction that gets
// to the start of the data and the load/store instruction that has the offset
// into the data structure.
// For example:
// paddi 3, 0, 1000, 1
// lwz 3, 20(3)
// Should add up to 1020 for total displacement.
static int64_t getTotalDisp(uint64_t prefixedInsn, uint32_t accessInsn) {
  int64_t disp34 = SignExtend64(
      ((prefixedInsn & 0x3ffff00000000) >> 16) | (prefixedInsn & 0xffff), 34);
  int32_t disp16 = SignExtend64(accessInsn & 0xffff, 16);
  // For DS and DQ form instructions, we need to mask out the XO bits.
  if (isDQFormInstruction(accessInsn))
    disp16 &= ~0xf;
  else if (is_contained({57, 58, 61, 62}, getPrimaryOpCode(accessInsn)))
    disp16 &= ~0x3;
  return disp34 + disp16;
}

// There are a number of places when we either want to read or write an
// instruction when handling a half16 relocation type. On big-endian the buffer
// pointer is pointing into the middle of the word we want to extract, and on
// little-endian it is pointing to the start of the word. These 2 helpers are to
// simplify reading and writing in that context.
static void writeFromHalf16(Ctx &ctx, uint8_t *loc, uint32_t insn) {
  write32(ctx, ctx.arg.isLE ? loc : loc - 2, insn);
}
static uint32_t readFromHalf16(Ctx &ctx, const uint8_t *loc) {
  return read32(ctx, ctx.arg.isLE ? loc : loc - 2);
}

PPC64::PPC64(Ctx &ctx) : PlainTarget(ctx) {
  copyRel = R_PPC64_COPY;
  gotRel = R_PPC64_GLOB_DAT;
  pltRel = R_PPC64_JMP_SLOT;
  relativeRel = R_PPC64_RELATIVE;
  iRelativeRel = R_PPC64_IRELATIVE;
  symbolicRel = R_PPC64_ADDR64;
  pltHeaderSize = 60;
  pltEntrySize = 4;
  ipltEntrySize = 16; // PPC64PltCallStub::size
  gotHeaderEntriesNum = 1;
  gotPltHeaderEntriesNum = 2;
  // The offset word of a general dynamic pair is an R_PPC64_DTPREL64.
  gdOffsetBias = dynamicThreadPointerOffset;
  needsThunks = true;

  tlsModuleIndexRel = R_PPC64_DTPMOD64;
  tlsOffsetRel = R_PPC64_DTPREL64;

  tlsGotRel = R_PPC64_TPREL64;

  needsMoreStackNonSplit = false;

  // We need 64K pages (at least under glibc/Linux, the loader won't
  // set different permissions on a finer granularity than that).
  defaultMaxPageSize = 65536;

  // The PPC64 ELF ABI v1 spec, says:
  //
  //   It is normally desirable to put segments with different characteristics
  //   in separate 256 Mbyte portions of the address space, to give the
  //   operating system full paging flexibility in the 64-bit address space.
  //
  // And because the lowest non-zero 256M boundary is 0x10000000, PPC64 linkers
  // use 0x10000000 as the starting address.
  defaultImageBase = 0x10000000;

  elf::write32(ctx, trapInstr.data(), 0x7fe00008);
}

// This file implements v2 ABI. This function makes sure that all
// object files have v2 or an unspecified version as an ABI version.
uint32_t PPC64::calcEFlags() const {
  for (ObjFile *f : ctx.objectFiles) {
    uint32_t flag = f->getHeader().e_flags;
    if (flag == 1)
      ErrAlways(ctx) << f << ": ABI version 1 is not supported";
    else if (flag > 2)
      ErrAlways(ctx) << f << ": unrecognized e_flags: " << flag;
  }
  return 2;
}

static bool isTocOptType(uint32_t type) {
  switch (type) {
  case R_PPC64_GOT16_HA:
  case R_PPC64_GOT16_LO_DS:
  case R_PPC64_TOC16_HA:
  case R_PPC64_TOC16_LO_DS:
  case R_PPC64_TOC16_LO:
    return true;
  default:
    return false;
  }
}

// lld's PPC64::relocate after the TLS relaxations: writes `val`, the value of
// a relocation of type l.type, to the place.
static void relocate(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val) {
  const uint32_t type = l.type;
  const bool shouldTocOptimize = ctx.arg.tocOptimize && isTocOptType(type);
  switch (type) {
  case R_PPC64_ADDR14: {
    checkAlignment(l, val, 4);
    // Preserve the AA/LK bits in the branch instruction
    uint8_t aalk = loc[3];
    write16(ctx, loc + 2, (aalk & 3) | (val & 0xfffc));
    break;
  }
  case R_PPC64_GOT16:
  case R_PPC64_GOT_TLSGD16:
  case R_PPC64_GOT_TLSLD16:
  case R_PPC64_TOC16:
  case R_PPC64_DTPREL16: // semantically subtracts DTP offset (== tocOffset)
    val -= ppc64TocOffset;
    [[fallthrough]];
  case R_PPC64_ADDR16:
    checkIntUInt(l, val, 16);
    write16(ctx, loc, val);
    break;
  case R_PPC64_ADDR32:
    checkIntUInt(l, val, 32);
    write32(ctx, loc, val);
    break;
  case R_PPC64_GOT16_DS:
  case R_PPC64_TOC16_DS:
  case R_PPC64_GOT_DTPREL16_DS:
  case R_PPC64_GOT_TPREL16_DS:
  case R_PPC64_DTPREL16_DS:
    val -= ppc64TocOffset;
    [[fallthrough]];
  case R_PPC64_ADDR16_DS:
  case R_PPC64_TPREL16_DS: {
    checkInt(l, val, 16);
    // DQ-form instructions use bits 28-31 as part of the instruction encoding
    // DS-form instructions only use bits 30-31.
    uint16_t mask = isDQFormInstruction(readFromHalf16(ctx, loc)) ? 0xf : 0x3;
    checkAlignment(l, lo(val), mask + 1);
    write16(ctx, loc, (read16(ctx, loc) & mask) | lo(val));
  } break;
  case R_PPC64_GOT16_HA:
  case R_PPC64_GOT_TLSGD16_HA:
  case R_PPC64_GOT_TLSLD16_HA:
  case R_PPC64_GOT_TPREL16_HA:
  case R_PPC64_GOT_DTPREL16_HA:
  case R_PPC64_TOC16_HA:
  case R_PPC64_DTPREL16_HA:
    val -= ppc64TocOffset;
    [[fallthrough]];
  case R_PPC64_ADDR16_HA:
  case R_PPC64_REL16_HA:
  case R_PPC64_TPREL16_HA:
    if (shouldTocOptimize && ha(val) == 0)
      writeFromHalf16(ctx, loc, NOP);
    else {
      checkInt(l, val + 0x8000, 32);
      write16(ctx, loc, ha(val));
    }
    break;
  case R_PPC64_GOT16_HI:
  case R_PPC64_GOT_TLSGD16_HI:
  case R_PPC64_GOT_TLSLD16_HI:
  case R_PPC64_GOT_TPREL16_HI:
  case R_PPC64_GOT_DTPREL16_HI:
  case R_PPC64_TOC16_HI:
  case R_PPC64_DTPREL16_HI:
    val -= ppc64TocOffset;
    [[fallthrough]];
  case R_PPC64_ADDR16_HI:
  case R_PPC64_REL16_HI:
  case R_PPC64_TPREL16_HI:
    checkInt(l, val, 32);
    write16(ctx, loc, hi(val));
    break;
  case R_PPC64_ADDR16_HIGH:
    write16(ctx, loc, hi(val));
    break;
  case R_PPC64_DTPREL16_HIGHER:
    val -= ppc64TocOffset;
    [[fallthrough]];
  case R_PPC64_ADDR16_HIGHER:
  case R_PPC64_TPREL16_HIGHER:
    write16(ctx, loc, higher(val));
    break;
  case R_PPC64_DTPREL16_HIGHERA:
    val -= ppc64TocOffset;
    [[fallthrough]];
  case R_PPC64_ADDR16_HIGHERA:
  case R_PPC64_TPREL16_HIGHERA:
    write16(ctx, loc, highera(val));
    break;
  case R_PPC64_DTPREL16_HIGHEST:
    val -= ppc64TocOffset;
    [[fallthrough]];
  case R_PPC64_ADDR16_HIGHEST:
  case R_PPC64_TPREL16_HIGHEST:
    write16(ctx, loc, highest(val));
    break;
  case R_PPC64_DTPREL16_HIGHESTA:
    val -= ppc64TocOffset;
    [[fallthrough]];
  case R_PPC64_ADDR16_HIGHESTA:
  case R_PPC64_TPREL16_HIGHESTA:
    write16(ctx, loc, highesta(val));
    break;
  case R_PPC64_GOT16_LO:
  case R_PPC64_GOT_TLSGD16_LO:
  case R_PPC64_GOT_TLSLD16_LO:
  case R_PPC64_TOC16_LO:
  case R_PPC64_DTPREL16_LO:
    val -= ppc64TocOffset;
    [[fallthrough]];
  case R_PPC64_ADDR16_LO:
  case R_PPC64_REL16_LO:
  case R_PPC64_TPREL16_LO:
    // When the high-adjusted part of a toc relocation evaluates to 0, it is
    // changed into a nop. The lo part then needs to be updated to use the
    // toc-pointer register r2, as the base register.
    if (shouldTocOptimize && ha(val) == 0) {
      uint32_t insn = readFromHalf16(ctx, loc);
      if (isInstructionUpdateForm(insn))
        Err(ctx) << getErrorLoc(l.sec, l.offset)
                 << "can't toc-optimize an update instruction: 0x"
                 << utohexstr(insn, true);
      writeFromHalf16(ctx, loc, (insn & 0xffe00000) | 0x00020000 | lo(val));
    } else {
      write16(ctx, loc, lo(val));
    }
    break;
  case R_PPC64_GOT16_LO_DS:
  case R_PPC64_GOT_TPREL16_LO_DS:
  case R_PPC64_GOT_DTPREL16_LO_DS:
  case R_PPC64_TOC16_LO_DS:
  case R_PPC64_DTPREL16_LO_DS:
    val -= ppc64TocOffset;
    [[fallthrough]];
  case R_PPC64_ADDR16_LO_DS:
  case R_PPC64_TPREL16_LO_DS: {
    // DQ-form instructions use bits 28-31 as part of the instruction encoding
    // DS-form instructions only use bits 30-31.
    uint32_t insn = readFromHalf16(ctx, loc);
    uint16_t mask = isDQFormInstruction(insn) ? 0xf : 0x3;
    checkAlignment(l, lo(val), mask + 1);
    if (shouldTocOptimize && ha(val) == 0) {
      // When the high-adjusted part of a toc relocation evaluates to 0, it is
      // changed into a nop. The lo part then needs to be updated to use the toc
      // pointer register r2, as the base register.
      if (isInstructionUpdateForm(insn))
        Err(ctx) << getErrorLoc(l.sec, l.offset)
                 << "can't toc-optimize an update instruction: 0x"
                 << utohexstr(insn, true);
      insn &= 0xffe00000 | mask;
      writeFromHalf16(ctx, loc, insn | 0x00020000 | lo(val));
    } else {
      write16(ctx, loc, (read16(ctx, loc) & mask) | lo(val));
    }
  } break;
  case R_PPC64_TPREL16:
    checkInt(l, val, 16);
    write16(ctx, loc, val);
    break;
  case R_PPC64_REL32:
    checkInt(l, val, 32);
    write32(ctx, loc, val);
    break;
  case R_PPC64_DTPREL64:
    val -= dynamicThreadPointerOffset;
    [[fallthrough]];
  case R_PPC64_ADDR64:
  case R_PPC64_REL64:
  case R_PPC64_TOC:
    write64(ctx, loc, val);
    break;
  case R_PPC64_REL14: {
    uint32_t mask = 0x0000FFFC;
    checkInt(l, val, 16);
    checkAlignment(l, val, 4);
    write32(ctx, loc, (read32(ctx, loc) & ~mask) | (val & mask));
    break;
  }
  case R_PPC64_REL24:
  case R_PPC64_REL24_NOTOC: {
    uint32_t mask = 0x03FFFFFC;
    checkInt(l, val, 26);
    checkAlignment(l, val, 4);
    write32(ctx, loc, (read32(ctx, loc) & ~mask) | (val & mask));
    break;
  }
  case R_PPC64_DTPREL34:
    val -= dynamicThreadPointerOffset;
    [[fallthrough]];
  case R_PPC64_PCREL34:
  case R_PPC64_GOT_PCREL34:
  case R_PPC64_GOT_TLSGD_PCREL34:
  case R_PPC64_GOT_TLSLD_PCREL34:
  case R_PPC64_GOT_TPREL_PCREL34:
  case R_PPC64_TPREL34: {
    const uint64_t si0Mask = 0x00000003ffff0000;
    const uint64_t si1Mask = 0x000000000000ffff;
    const uint64_t fullMask = 0x0003ffff0000ffff;
    checkInt(l, val, 34);

    uint64_t instr = readPrefixedInst(ctx, loc) & ~fullMask;
    writePrefixedInst(ctx, loc,
                      instr | ((val & si0Mask) << 16) | (val & si1Mask));
    break;
  }
  // If we encounter a PCREL_OPT relocation that we won't optimize.
  case R_PPC64_PCREL_OPT:
    break;
  default:
    reportUnknownRelocation(l);
    break;
  }
}

// lld's relocateNoSym inside a relaxation: a relocation of `type` at
// `delta` bytes from the place of `l`.
static void relocateNoSym(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                          int64_t delta, uint32_t type, uint64_t val) {
  relocate(ctx, {l.sec, l.offset + delta, type, uint32_t(-1)}, loc + delta,
           val);
}

// True if the instructions a relaxation rewrites, [from, to) relative to the
// place, are in the section; lld would write outside it.
static bool checkRelaxRange(Ctx &ctx, const RelocLoc &l, int64_t from,
                            int64_t to) {
  if (int64_t(l.offset) + from >= 0 && l.offset + to <= l.sec.size)
    return true;
  Err(ctx) << getErrorLoc(l.sec, l.offset) << "relocation "
           << getRelocTypeName(ctx, l.type)
           << " relaxes an instruction outside its section";
  return false;
}

void PPC64::relocateAbs(const RelocLoc &l, uint8_t *loc, uint64_t val) const {
  relocate(ctx, l, loc, val);
}

static void relaxGot(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val,
                     int64_t addend) {
  switch (l.type) {
  case R_PPC64_TOC16_HA:
    // Convert "addis reg, 2, .LC0@toc@h" to "addis reg, 2, var@toc@h" or "nop".
    relocate(ctx, l, loc, val);
    break;
  case R_PPC64_TOC16_LO_DS: {
    // Convert "ld reg, .LC0@toc@l(reg)" to "addi reg, reg, var@toc@l" or
    // "addi reg, 2, var@toc".
    uint32_t insn = readFromHalf16(ctx, loc);
    if (getPrimaryOpCode(insn) != LD)
      ErrAlways(ctx)
          << "expected a 'ld' for got-indirect to toc-relative relaxing";
    writeFromHalf16(ctx, loc, (insn & 0x03ffffff) | 0x38000000);
    relocateNoSym(ctx, l, loc, 0, R_PPC64_TOC16_LO, val);
    break;
  }
  case R_PPC64_GOT_PCREL34: {
    // Clear the first 8 bits of the prefix and the first 6 bits of the
    // instruction (the primary opcode).
    uint64_t insn = readPrefixedInst(ctx, loc);
    if ((insn & 0xfc000000) != 0xe4000000)
      ErrAlways(ctx)
          << "expected a 'pld' for got-indirect to pc-relative relaxing";
    insn &= ~0xff000000fc000000;

    // Replace the cleared bits with the values for PADDI (0x600000038000000);
    insn |= 0x600000038000000;
    writePrefixedInst(ctx, loc, insn);
    relocate(ctx, l, loc, val);
    break;
  }
  case R_PPC64_PCREL_OPT: {
    // An access instruction outside the section (lld crashes): not relaxed.
    if (const uint64_t at = l.offset + uint64_t(addend);
        at > l.sec.size || l.sec.size - at < 4)
      break;

    // We can only relax this if the R_PPC64_GOT_PCREL34 at this offset can
    // be relaxed. The eligibility for the relaxation needs to be determined
    // on that relocation since this one does not relocate a symbol.
    uint64_t insn = readPrefixedInst(ctx, loc);
    uint32_t accessInsn = read32(ctx, loc + addend);
    uint64_t pcRelInsn = getPCRelativeForm(accessInsn);

    // This error is not necessary for correctness but is emitted for now
    // to ensure we don't miss these opportunities in real code. It can be
    // removed at a later date.
    if (pcRelInsn == UINT64_C(-1)) {
      Err(ctx)
          << "unrecognized instruction for R_PPC64_PCREL_OPT relaxation: 0x"
          << utohexstr(accessInsn, true);
      break;
    }

    int64_t totalDisp = getTotalDisp(insn, accessInsn);
    if (!isInt<34>(totalDisp))
      break; // Displacement doesn't fit.
    // Convert the PADDI to the prefixed version of accessInsn and convert
    // accessInsn to a nop.
    writePrefixedInst(ctx, loc,
                      pcRelInsn | ((totalDisp & 0x3ffff0000) << 16) |
                          (totalDisp & 0xffff));
    write32(ctx, loc + addend, NOP); // nop accessInsn.
    break;
  }
  default:
    break;
  }
}

// lld's adjustGotPcExpr: true (R_RELAX_GOT_PC) if a pld at `offset` of the
// input section may become a paddi.
static bool isRelaxableGotPc(Ctx &ctx, const InputSection &sec,
                             uint64_t offset) {
  if (!ctx.arg.pcRelOptimize)
    return false;
  // It only makes sense to optimize pld since paddi means that the address
  // of the object in the GOT is required rather than the object itself.
  ArrayRef<uint8_t> data = sec.content();
  if (!data.data() || offset + 8 > data.size())
    return false;
  uint64_t insn = readPrefixedInst(ctx, data.data() + offset);
  return (insn & 0xfc000000) == 0xe4000000;
}

// The .toc section that symbol `symIdx` of `f` is the section symbol of.
static const InputSection *getTocSection(const ObjFile &f, uint32_t symIdx) {
  SymRef ref(f, symIdx);
  const InputSection *sec = ref.isSection() ? ref.getSection() : nullptr;
  return sec && sec->name() == ".toc" ? sec : nullptr;
}

// When accessing a symbol defined in another translation unit, compilers
// reserve a .toc entry, allocate a local label and generate toc-indirect
// instructions:
//
//   addis 3, 2, .LC0@toc@ha  # R_PPC64_TOC16_HA
//   ld    3, .LC0@toc@l(3)   # R_PPC64_TOC16_LO_DS, load the address from a .toc entry
//   ld/lwa 3, 0(3)           # load the value from the address
//
//   .section .toc,"aw",@progbits
//   .LC0: .tc var[TC],var
//
// If var is defined, non-preemptable and addressable with a 32-bit signed
// offset from the toc base, the address of var can be computed by adding an
// offset to the toc base, saving a load.
//
//   addis 3,2,var@toc@ha     # this may be relaxed to a nop,
//   addi  3,3,var@toc@l      # then this becomes addi 3,2,var@toc
//   ld/lwa 3, 0(3)           # load the value from the address
//
// Returns true if the relaxation is performed.
static bool tryRelaxPPC64TocIndirection(Ctx &ctx, const PPC64 &target,
                                        const RelocLoc &l, const ObjFile &f,
                                        int64_t a, uint8_t *bufLoc) {
  if (a < 0)
    return false;

  // If the symbol is not the .toc section, this isn't a toc-indirection.
  const InputSection *tocSec = getTocSection(f, l.symIdx);
  if (!tocSec)
    return false;
  // An R_PPC64_TOC16_LO (.toc + addend) may refer to the TOC entry, and the
  // R_PPC64_TOC16_HA may not be paired with an R_PPC64_TOC16_LO_DS.
  if (!target.noTocRelax.empty() && target.noTocRelax.contains({tocSec, a}))
    return false;

  // Find the R_PPC64_ADDR64 in .rela.toc with matching offset.
  //
  // .rela.toc contains exclusively R_PPC64_ADDR64 relocations sorted by
  // r_offset: 0, 8, 16, etc. For a given Offset, Offset / 8 gives us the
  // relocation index in most cases.
  //
  // In rare cases a TOC entry may store a constant that doesn't need an
  // R_PPC64_ADDR64, the corresponding r_offset is therefore missing. Offset / 8
  // points to a relocation with larger r_offset. Do a linear probe then.
  // Constants are extremely uncommon in .toc and the extra number of array
  // accesses can be seen as a small constant.
  RelsOrRelas rr = tocSec->relsOrRelas();
  ArrayRef<Elf_Rela> relas = rr.relas;
  if (relas.empty())
    return false;
  const Elf_Rela *found = nullptr;
  uint64_t offset = a;
  uint64_t index = std::min<uint64_t>(offset / 8, relas.size() - 1);
  for (;;) {
    if (relas[index].r_offset == offset) {
      found = &relas[index];
      break;
    }
    if (relas[index].r_offset < offset || index == 0)
      break;
    --index;
  }
  if (!found)
    return false;

  // Only non-preemptable defined symbols can be relaxed.
  auto &tf = *static_cast<const ObjFile *>(tocSec->file);
  const uint32_t symIdx = found->getSymbol();
  const SymRef ref(tf, symIdx);
  if (!ref.isDefined() || ref.isPreemptible())
    return false;

  // Two instructions can materialize a 32-bit signed offset from the toc base.
  uint64_t tocRelative =
      getRelocSymVA(tf, symIdx, found->r_addend) - getPPC64TocBase(ctx);
  if (!isInt<32>(tocRelative))
    return false;

  // Add PPC64TocOffset that will be subtracted by PPC64::relocate().
  relaxGot(ctx, l, bufLoc, tocRelative + ppc64TocOffset, a);
  return true;
}

// Relaxes the call that the TLSGD or TLSLD `l` marks: bl; nop -> nop; insn
// (returns true), or bl x@notoc, whose place is a byte further, -> notocInsn.
static bool relaxTlsCall(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                         uint32_t insn, uint32_t notocInsn) {
  const int64_t misalign = reinterpret_cast<uintptr_t>(loc) % 4;
  if (misalign > 1) {
    Err(ctx) << getRelocTypeName(ctx, l.type)
             << " has unexpected byte alignment";
    return false;
  }
  if (!checkRelaxRange(ctx, l, -misalign, misalign ? 3 : 8))
    return false;
  if (misalign) {
    write32(ctx, loc - 1, notocInsn);
    return false;
  }
  write32(ctx, loc, NOP);
  write32(ctx, loc + 4, insn);
  return true;
}

static void relaxTlsGdToLe(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                           uint64_t val) {
  // Reference: 3.7.4.2 of the 64-bit ELF V2 abi supplement.
  // The general dynamic code sequence for a global `x` will look like:
  // Instruction                    Relocation                Symbol
  // addis r3, r2, x@got@tlsgd@ha   R_PPC64_GOT_TLSGD16_HA      x
  // addi  r3, r3, x@got@tlsgd@l    R_PPC64_GOT_TLSGD16_LO      x
  // bl __tls_get_addr(x@tlsgd)     R_PPC64_TLSGD               x
  //                                R_PPC64_REL24               __tls_get_addr
  // nop                            None                       None

  // Relaxing to local exec entails converting:
  // addis r3, r2, x@got@tlsgd@ha    into      nop
  // addi  r3, r3, x@got@tlsgd@l     into      addis r3, r13, x@tprel@ha
  // bl __tls_get_addr(x@tlsgd)      into      nop
  // nop                             into      addi r3, r3, x@tprel@l

  switch (l.type) {
  case R_PPC64_GOT_TLSGD16_HA:
    writeFromHalf16(ctx, loc, NOP);
    break;
  case R_PPC64_GOT_TLSGD16:
  case R_PPC64_GOT_TLSGD16_LO:
    writeFromHalf16(ctx, loc, 0x3c6d0000); // addis r3, r13
    relocateNoSym(ctx, l, loc, 0, R_PPC64_TPREL16_HA, val);
    break;
  case R_PPC64_GOT_TLSGD_PCREL34:
    // Relax from paddi r3, 0, x@got@tlsgd@pcrel, 1 to
    //            paddi r3, r13, x@tprel, 0
    writePrefixedInst(ctx, loc, 0x06000000386d0000);
    relocateNoSym(ctx, l, loc, 0, R_PPC64_TPREL34, val);
    break;
  case R_PPC64_TLSGD:
    // Since we are relocating a half16 type relocation and Loc + 4 points to
    // the start of an instruction we need to advance the buffer by an extra
    // 2 bytes on BE.
    if (relaxTlsCall(ctx, l, loc, 0x38630000, NOP)) // addi r3, r3
      relocateNoSym(ctx, l, loc, 4 + (ctx.arg.isLE ? 0 : 2), R_PPC64_TPREL16_LO,
                    val);
    break;
  default:
    // GOT_TLSGD16_HI: the scan reported lld's llvm_unreachable.
    break;
  }
}

static void relaxTlsLdToLe(Ctx &ctx, const RelocLoc &l, uint8_t *loc) {
  // Reference: 3.7.4.3 of the 64-bit ELF V2 abi supplement.
  // The local dynamic code sequence for a global `x` will look like:
  // Instruction                    Relocation                Symbol
  // addis r3, r2, x@got@tlsld@ha   R_PPC64_GOT_TLSLD16_HA      x
  // addi  r3, r3, x@got@tlsld@l    R_PPC64_GOT_TLSLD16_LO      x
  // bl __tls_get_addr(x@tlsgd)     R_PPC64_TLSLD               x
  //                                R_PPC64_REL24               __tls_get_addr
  // nop                            None                       None

  // Relaxing to local exec entails converting:
  // addis r3, r2, x@got@tlsld@ha   into      nop
  // addi  r3, r3, x@got@tlsld@l    into      addis r3, r13, 0
  // bl __tls_get_addr(x@tlsgd)     into      nop
  // nop                            into      addi r3, r3, 4096

  switch (l.type) {
  case R_PPC64_GOT_TLSLD16_HA:
    writeFromHalf16(ctx, loc, NOP);
    break;
  case R_PPC64_GOT_TLSLD16_LO:
    writeFromHalf16(ctx, loc, 0x3c6d0000); // addis r3, r13, 0
    break;
  case R_PPC64_GOT_TLSLD_PCREL34:
    // Relax from paddi r3, 0, x1@got@tlsld@pcrel, 1 to
    //            paddi r3, r13, 0x1000, 0
    writePrefixedInst(ctx, loc, 0x06000000386d1000);
    break;
  case R_PPC64_TLSLD:
    relaxTlsCall(ctx, l, loc, 0x38631000, NOP); // addi r3, r3, 4096
    break;
  default:
    // GOT_TLSLD16, GOT_TLSLD16_HI: the scan reported lld's llvm_unreachable.
    break;
  }
}

// Map X-Form instructions to their D-Form or DS-Form counterparts; 0 if there
// is none.
unsigned elf::getPPCDFormOp(unsigned secondaryOp) {
  static constexpr std::pair<unsigned, unsigned> ops[] = {
      {LBZX, LBZ << 26},
      {LHZX, LHZ << 26},
      {LWZX, LWZ << 26},
      {STBX, STB << 26},
      {STHX, STH << 26},
      {STWX, STW << 26},
      {LHAX, LHA << 26},
      {LFSX, LFS << 26},
      {LFDX, LFD << 26},
      {STFSX, STFS << 26},
      {STFDX, STFD << 26},
      {ADD, ADDI << 26},
      // DS-Form: the low bits tell lwa from ld.
      {LWAX, LWA << 26 | 0x2},
      {LDX, LD << 26},
      {STDX, unsigned(STD) << 26},
  };
  for (auto [xForm, dForm] : ops)
    if (xForm == secondaryOp)
      return dForm;
  return 0;
}

static void relaxTlsIeToLe(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                           uint64_t val) {
  // The initial exec code sequence for a global `x` will look like:
  // Instruction                    Relocation                Symbol
  // addis r9, r2, x@got@tprel@ha   R_PPC64_GOT_TPREL16_HA      x
  // ld    r9, x@got@tprel@l(r9)    R_PPC64_GOT_TPREL16_LO_DS   x
  // add r9, r9, x@tls              R_PPC64_TLS                 x

  // Relaxing to local exec entails converting:
  // addis r9, r2, x@got@tprel@ha       into        nop
  // ld r9, x@got@tprel@l(r9)           into        addis r9, r13, x@tprel@ha
  // add r9, r9, x@tls                  into        addi r9, r9, x@tprel@l

  // x@tls R_PPC64_TLS is a relocation which does not compute anything,
  // it is replaced with r13 (thread pointer).

  // The add instruction in the initial exec sequence has multiple variations
  // that need to be handled. If we are building an address it will use an add
  // instruction, if we are accessing memory it will use any of the X-form
  // indexed load or store instructions.

  unsigned offset = ctx.arg.isLE ? 0 : 2;
  switch (l.type) {
  case R_PPC64_GOT_TPREL16_HA:
    write32(ctx, loc - offset, NOP);
    break;
  case R_PPC64_GOT_TPREL16_LO_DS:
  case R_PPC64_GOT_TPREL16_DS: {
    uint32_t regNo = read32(ctx, loc - offset) & 0x03e00000; // bits 6-10
    write32(ctx, loc - offset, 0x3c0d0000 | regNo);          // addis RegNo, r13
    relocateNoSym(ctx, l, loc, 0, R_PPC64_TPREL16_HA, val);
    break;
  }
  case R_PPC64_GOT_TPREL_PCREL34: {
    const uint64_t pldRT = readPrefixedInst(ctx, loc) & 0x0000000003e00000;
    // paddi RT(from pld), r13, symbol@tprel, 0
    writePrefixedInst(ctx, loc, 0x06000000380d0000 | pldRT);
    relocateNoSym(ctx, l, loc, 0, R_PPC64_TPREL34, val);
    break;
  }
  case R_PPC64_TLS: {
    // If the offset is not 4 byte aligned then we have a PCRel type reloc.
    // This version of the relocation is offset by one byte from the
    // instruction it references.
    const int64_t pcrel = reinterpret_cast<uintptr_t>(loc) % 4;
    if (pcrel > 1) {
      Err(ctx) << "R_PPC64_TLS must be either 4 byte aligned or one byte "
                  "offset from 4 byte aligned";
      break;
    }
    if (!checkRelaxRange(ctx, l, -pcrel, pcrel ? 3 : 4))
      break;
    auto reportInsn = [&] {
      (pcrel ? Err(ctx) : ErrAlways(ctx))
          << "unrecognized instruction for IE to LE R_PPC64_TLS";
    };
    loc -= pcrel;
    uint32_t tlsInstr = read32(ctx, loc);
    if (getPrimaryOpCode(tlsInstr) != 31)
      reportInsn();
    uint32_t secondaryOp = (tlsInstr & 0x000007fe) >> 1; // bits 21-30
    // The add is a special case and should be turned into a nop. The paddi
    // that comes before it will already have computed the address of the
    // symbol.
    if (pcrel && secondaryOp == ADD) {
      // Check if the add uses the same result register as the input register.
      uint32_t rt = (tlsInstr & 0x03E00000) >> 21; // bits 6-10
      uint32_t ra = (tlsInstr & 0x001F0000) >> 16; // bits 11-15
      // mr rt, ra
      write32(ctx, loc,
              ra == rt ? NOP
                       : 0x7C000378 | (rt << 16) | (ra << 21) | (ra << 11));
      break;
    }
    uint32_t dFormOp = getPPCDFormOp(secondaryOp);
    if (dFormOp == 0)
      reportInsn();
    write32(ctx, loc, dFormOp | (tlsInstr & 0x03ff0000));
    if (!pcrel) {
      const uint8_t op = getPrimaryOpCode(dFormOp);
      relocateNoSym(ctx, l, loc, offset,
                    dFormOp == 0 || op == LD || op == STD
                        ? R_PPC64_TPREL16_LO_DS
                        : R_PPC64_TPREL16_LO,
                    val);
    }
    break;
  }
  default:
    // GOT_TPREL16_HI: the scan reported lld's llvm_unreachable.
    break;
  }
}

// Reference: 3.7.4.1 of the 64-bit ELF V2 abi supplement.
// The general dynamic code sequence for a global `x` uses 4 instructions.
// Instruction                    Relocation                Symbol
// addis r3, r2, x@got@tlsgd@ha   R_PPC64_GOT_TLSGD16_HA      x
// addi  r3, r3, x@got@tlsgd@l    R_PPC64_GOT_TLSGD16_LO      x
// bl __tls_get_addr(x@tlsgd)     R_PPC64_TLSGD               x
//                                R_PPC64_REL24               __tls_get_addr
// nop                            None                       None
//
// Relaxing to initial-exec entails:
// 1) Convert the addis/addi pair that builds the address of the tls_index
//    struct for 'x' to an addis/ld pair that loads an offset from a got-entry.
// 2) Convert the call to __tls_get_addr to a nop.
// 3) Convert the nop following the call to an add of the loaded offset to the
//    thread pointer.
// Since the nop must directly follow the call, the R_PPC64_TLSGD relocation is
// used as the relaxation hint for both steps 2 and 3.
static void relaxTlsGdToIe(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                           uint64_t val) {
  switch (l.type) {
  case R_PPC64_GOT_TLSGD16_HA:
    // This is relaxed from addis rT, r2, sym@got@tlsgd@ha to
    //                      addis rT, r2, sym@got@tprel@ha.
    relocateNoSym(ctx, l, loc, 0, R_PPC64_GOT_TPREL16_HA, val);
    return;
  case R_PPC64_GOT_TLSGD16:
  case R_PPC64_GOT_TLSGD16_LO: {
    // Relax from addi  r3, rA, sym@got@tlsgd@l to
    //            ld r3, sym@got@tprel@l(rA)
    uint32_t ra = (readFromHalf16(ctx, loc) & (0x1f << 16));
    writeFromHalf16(ctx, loc, 0xe8600000 | ra);
    relocateNoSym(ctx, l, loc, 0, R_PPC64_GOT_TPREL16_LO_DS, val);
    return;
  }
  case R_PPC64_GOT_TLSGD_PCREL34: {
    // Relax from paddi r3, 0, sym@got@tlsgd@pcrel, 1 to
    //            pld r3, sym@got@tprel@pcrel
    writePrefixedInst(ctx, loc, 0x04100000e4600000);
    relocateNoSym(ctx, l, loc, 0, R_PPC64_GOT_TPREL_PCREL34, val);
    return;
  }
  case R_PPC64_TLSGD:
    relaxTlsCall(ctx, l, loc, 0x7c636a14, 0x7c636a14); // add r3, r3, r13
    return;
  default:
    // GOT_TLSGD16_HI: the scan reported lld's llvm_unreachable.
    return;
  }
}

// A relaxation that lld does not have (its llvm_unreachable): the apply leaves
// the place alone.
static void reportNoTlsRelax(const InputSection &sec, uint64_t offset,
                             const char *msg) {
  Err(sec.file->ctx) << getErrorLoc(sec, offset) << msg;
}

// What the scan and the apply do for a relocation type.
enum class RelExpr : uint8_t {
  None,
  Unknown,
  PC,
  // Those that lld's scan passes to RelocScan::process.
  Abs,
  Symbolic,
  GotOff,
  GotPCRel34,
  GotRel,
  // GotRel that tryRelaxPPC64TocIndirection may relax.
  TocIndirect,
  TocBase,
  Call,
  CallNoToc,
  // TLS and the marker relocations.
  TpRel,
  GotTpRel,
  Tls,
  GotTlsGd,
  TlsCall,
  GotTlsLd,
  DtpRel,
  GotDtpRel,
  PCRelOpt,
};

LLVM_ATTRIBUTE_ALWAYS_INLINE static RelExpr getRelExpr(uint32_t type) {
  switch (type) {
  case R_PPC64_NONE:
    return RelExpr::None;
  case R_PPC64_ADDR16:
  case R_PPC64_ADDR16_DS:
  case R_PPC64_ADDR16_HA:
  case R_PPC64_ADDR16_HI:
  case R_PPC64_ADDR16_HIGH:
  case R_PPC64_ADDR16_HIGHER:
  case R_PPC64_ADDR16_HIGHERA:
  case R_PPC64_ADDR16_HIGHEST:
  case R_PPC64_ADDR16_HIGHESTA:
  case R_PPC64_ADDR16_LO:
  case R_PPC64_ADDR16_LO_DS:
  case R_PPC64_ADDR32:
    return RelExpr::Abs;
  case R_PPC64_ADDR64:
    return RelExpr::Symbolic;
  case R_PPC64_REL16_LO:
  case R_PPC64_REL16_HA:
  case R_PPC64_REL16_HI:
  case R_PPC64_REL32:
  case R_PPC64_REL64:
  case R_PPC64_PCREL34:
    return RelExpr::PC;
  case R_PPC64_GOT16:
  case R_PPC64_GOT16_DS:
  case R_PPC64_GOT16_HA:
  case R_PPC64_GOT16_HI:
  case R_PPC64_GOT16_LO:
  case R_PPC64_GOT16_LO_DS:
    return RelExpr::GotOff;
  case R_PPC64_GOT_PCREL34:
    return RelExpr::GotPCRel34;
  case R_PPC64_PCREL_OPT:
    return RelExpr::PCRelOpt;
  case R_PPC64_TOC16:
  case R_PPC64_TOC16_DS:
  case R_PPC64_TOC16_HI:
  case R_PPC64_TOC16_LO:
    return RelExpr::GotRel;
  case R_PPC64_TOC16_HA:
  case R_PPC64_TOC16_LO_DS:
    return RelExpr::TocIndirect;
  case R_PPC64_TOC:
    return RelExpr::TocBase;
  case R_PPC64_REL14:
  case R_PPC64_REL24:
    return RelExpr::Call;
  case R_PPC64_REL24_NOTOC:
    return RelExpr::CallNoToc;
  case R_PPC64_TPREL16:
  case R_PPC64_TPREL16_HA:
  case R_PPC64_TPREL16_LO:
  case R_PPC64_TPREL16_HI:
  case R_PPC64_TPREL16_DS:
  case R_PPC64_TPREL16_LO_DS:
  case R_PPC64_TPREL16_HIGHER:
  case R_PPC64_TPREL16_HIGHERA:
  case R_PPC64_TPREL16_HIGHEST:
  case R_PPC64_TPREL16_HIGHESTA:
  case R_PPC64_TPREL34:
    return RelExpr::TpRel;
  case R_PPC64_GOT_TPREL16_HA:
  case R_PPC64_GOT_TPREL16_LO_DS:
  case R_PPC64_GOT_TPREL16_DS:
  case R_PPC64_GOT_TPREL16_HI:
  case R_PPC64_GOT_TPREL_PCREL34:
    return RelExpr::GotTpRel;
  case R_PPC64_TLS:
    return RelExpr::Tls;
  case R_PPC64_GOT_TLSGD16:
  case R_PPC64_GOT_TLSGD16_HA:
  case R_PPC64_GOT_TLSGD16_HI:
  case R_PPC64_GOT_TLSGD16_LO:
  case R_PPC64_GOT_TLSGD_PCREL34:
    return RelExpr::GotTlsGd;
  case R_PPC64_TLSGD:
  case R_PPC64_TLSLD:
    return RelExpr::TlsCall;
  case R_PPC64_GOT_TLSLD16:
  case R_PPC64_GOT_TLSLD16_HA:
  case R_PPC64_GOT_TLSLD16_HI:
  case R_PPC64_GOT_TLSLD16_LO:
  case R_PPC64_GOT_TLSLD_PCREL34:
    return RelExpr::GotTlsLd;
  case R_PPC64_DTPREL16:
  case R_PPC64_DTPREL16_DS:
  case R_PPC64_DTPREL16_HA:
  case R_PPC64_DTPREL16_HI:
  case R_PPC64_DTPREL16_HIGHER:
  case R_PPC64_DTPREL16_HIGHERA:
  case R_PPC64_DTPREL16_HIGHEST:
  case R_PPC64_DTPREL16_HIGHESTA:
  case R_PPC64_DTPREL16_LO:
  case R_PPC64_DTPREL16_LO_DS:
  case R_PPC64_DTPREL64:
  case R_PPC64_DTPREL34:
    return RelExpr::DtpRel;
  case R_PPC64_GOT_DTPREL16_HA:
  case R_PPC64_GOT_DTPREL16_LO_DS:
  case R_PPC64_GOT_DTPREL16_DS:
  case R_PPC64_GOT_DTPREL16_HI:
    return RelExpr::GotDtpRel;
  }
  return RelExpr::Unknown;
}

// lld's optimizeTlsGdLd and missingTlsGdLdMarker of a section, computed at its
// first GD or LD relocation (lld warns before the section's other diagnostics).
struct TlsGdLd {
  int8_t state = -1;
  bool get(Ctx &ctx, const InputSection &sec, ArrayRef<Elf_Rela> rels,
           bool shared, bool warn) {
    if (state >= 0)
      return state;
    bool hasGotGdLd = false, hasMarker = false;
    for (const Elf_Rela &r : rels) {
      const uint32_t type = r.getType();
      const RelExpr expr = getRelExpr(type);
      if (expr == RelExpr::TlsCall) {
        hasMarker = true;
        break;
      }
      hasGotGdLd |=
          (expr == RelExpr::GotTlsGd || expr == RelExpr::GotTlsLd) &&
          type != R_PPC64_GOT_TLSGD_PCREL34 &&
          type != R_PPC64_GOT_TLSLD_PCREL34;
    }
    const bool missing = hasGotGdLd && !hasMarker;
    if (missing && warn)
      Warn(ctx) << sec.file
                << ": disable TLS relaxation due to R_PPC64_GOT_TLS* "
                   "relocations without R_PPC64_TLSGD/R_PPC64_TLSLD "
                   "relocations";
    state = !missing && !shared;
    return state;
  }
};

// Dyn is false if the output has no dynamic symbol table: every relocation is
// then a link-time constant, and nothing is classified or counted.
template <bool Dyn, class Implicit>
static void scan(Ctx &ctx, PPC64 &target, InputSection &sec,
                 ArrayRef<Elf_Rela> rels, Implicit implicit) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const bool shared = Dyn && ctx.arg.shared;
  const size_t n = rels.size();
  TlsGdLd tls;
  auto scanOne = [&](const ScanItem<Dyn> &it, size_t &i) {
    switch (getRelExpr(it.type)) {
    case RelExpr::None:
      break;

      // Absolute relocations:
    case RelExpr::Abs:
      it.direct(RelGroup::Abs);
      break;
    case RelExpr::Symbolic:
      it.direct(RelGroup::Abs, DynRel::Symbolic);
      break;

      // PC-relative relocations: a constant unless the symbol is preemptible
      // or absolute.
    case RelExpr::PC:
      it.pcRel();
      break;

      // GOT-generating relocations:
    case RelExpr::GotOff:
      it.setFlags(NEEDS_GOT);
      break;
    case RelExpr::GotPCRel34:
      // A pld of a non-preemptible symbol becomes a paddi: no GOT entry.
      // NO_GOT_RELAX: the apply sees a canonical PLT entry as no ifunc.
      if (it.preemptible || it.ifunc || isAbsoluteOrTls(f, it.symIdx))
        it.setFlags(NEEDS_GOT | NO_GOT_RELAX);
      else if (isRelaxableGotPc(ctx, sec, it.r.r_offset)) {
        if (!ctx.hasDeferredGot.load(std::memory_order_relaxed))
          ctx.hasDeferredGot.store(true, std::memory_order_relaxed);
      } else
        it.setFlags(NEEDS_GOT);
      break;
    case RelExpr::PCRelOpt:
      if (isRelaxableGotPc(ctx, sec, it.r.r_offset)) {
        ctx.in.got->setGotOffRel();
        if (it.slow)
          it.dyn.process(RelGroup::Rel, DynRel::None, it.type, it.symIdx,
                         it.r.r_offset);
      }
      break;

      // TOC-relative relocations:
    case RelExpr::GotRel:
      if (it.type == R_PPC64_TOC16 || it.type == R_PPC64_TOC16_DS)
        f.ppc64SmallCodeModelTocRelocs = true;
      if (it.type == R_PPC64_TOC16_LO)
        // Record the TOC entry (.toc + addend) as not relaxable.
        if (const InputSection *toc = getTocSection(f, it.symIdx)) {
          std::lock_guard<std::mutex> lock(target.noTocRelaxMu);
          target.noTocRelax.insert({toc, it.r.r_addend});
        }
      [[fallthrough]];
    case RelExpr::TocIndirect:
      ctx.in.got->setGotOffRel();
      it.direct(RelGroup::Rel);
      break;
    case RelExpr::TocBase:
      ctx.in.got->setGotOffRel();
      if (it.ifunc)
        it.setFlags(HAS_DIRECT_RELOC);
      // The TOC base depends on the load base: a relative relocation in PIC.
      if (it.slow) {
        if (it.preemptible)
          it.dyn.process(RelGroup::Abs, DynRel::Symbolic, it.type, it.symIdx,
                         it.r.r_offset);
        else
          it.dyn.processGotRelative(it.type, it.symIdx, it.r.r_offset, true);
      }
      break;

      // PLT-generating relocations: a call to a non-preemptible function
      // that is not an ifunc is direct.
    case RelExpr::Call:
    case RelExpr::CallNoToc:
      it.plt();
      break;

      // TLS LE:
    case RelExpr::TpRel:
      it.tlsLe();
      break;

      // TLS IE: otherwise optimized to Local Exec.
    case RelExpr::GotTpRel:
      if (shared || it.preemptible)
        it.setFlags(NEEDS_TLSIE);
      else if (it.type == R_PPC64_GOT_TPREL16_HI)
        reportNoTlsRelax(sec, it.r.r_offset, "unknown relocation for IE to LE");
      break;
    case RelExpr::Tls:
      break;

      // TLS GD:
    case RelExpr::GotTlsGd:
      if (!tls.get(ctx, sec, rels, shared, true)) {
        it.setFlags(NEEDS_TLSGD);
        break;
      }
      if (it.preemptible) // Optimized to Initial Exec.
        it.setFlags(NEEDS_TLSIE);
      if (it.type == R_PPC64_GOT_TLSGD16_HI)
        reportNoTlsRelax(sec, it.r.r_offset,
                         it.preemptible ? "unsupported relocation for TLS GD "
                                          "to IE relaxation"
                                        : "unsupported relocation for TLS GD "
                                          "to LE relaxation");
      break;
    // bl __tls_get_addr(x@tlsgd) is relocated by R_PPC64_TLSGD and
    // R_PPC64_REL24. After optimization we no longer call __tls_get_addr
    // and should skip both relocations to avoid a false dependence on
    // __tls_get_addr being defined.
    case RelExpr::TlsCall:
      if (i + 1 == n) {
        auto diag = Err(ctx);
        diag << "R_PPC64_TLSGD/R_PPC64_TLSLD may not be the last "
                "relocation";
        printLocation(diag, sec, f, it.symIdx, it.r.r_offset);
        break;
      }
      // A section with a marker relaxes unless -shared.
      if (shared)
        break;
      if (it.type == R_PPC64_TLSLD && it.preemptible)
        reportNoTlsRelax(sec, it.r.r_offset,
                         "unsupported relocation for TLS LD to LE relaxation");
      ++i; // skip REL24
      break;

      // TLS LD:
    case RelExpr::GotTlsLd:
      if (!tls.get(ctx, sec, rels, shared, true))
        ctx.needsTlsLd.store(true, std::memory_order_relaxed);
      else if (it.type == R_PPC64_GOT_TLSLD16 ||
               it.type == R_PPC64_GOT_TLSLD16_HI)
        reportNoTlsRelax(sec, it.r.r_offset,
                         "unsupported relocation for TLS LD to LE relaxation");
      break;
    case RelExpr::DtpRel:
      break;
    case RelExpr::GotDtpRel:
      it.setFlags(NEEDS_GOT_DTPREL);
      break;

    case RelExpr::Unknown:
      reportUnknownRelocation(f, getErrorLoc(sec, it.r.r_offset), it.type,
                              it.symIdx);
      break;
    }
  };
  scanRelocs<Dyn>(ctx, sec, rels, implicit, scanOne);
}

void PPC64::scanSection(InputSection &sec) {
  invokeOnRelas(sec, [&](ArrayRef<Elf_Rela> rels, auto implicit) {
    dispatchDyn(ctx,
                [&](auto dyn) { scan<dyn>(ctx, *this, sec, rels, implicit); });
  });
}

// The plain relocations (TargetImpl.h).
struct PPC64Plain : PlainBase {
  static constexpr bool ehLocIsOutput = true;
  LLVM_ATTRIBUTE_ALWAYS_INLINE static PlainRel classify(uint32_t type) {
    switch (type) {
    case R_PPC64_NONE:
      return {PlainExpr::None};
    case R_PPC64_ADDR16:
    case R_PPC64_ADDR32:
    case R_PPC64_DTPREL64:
      return {PlainExpr::Abs};
    case R_PPC64_ADDR64:
      return {PlainExpr::Abs, DynRel::Symbolic};
    case R_PPC64_REL32:
    case R_PPC64_REL64:
      return {PlainExpr::PC};
    }
    return {PlainExpr::Invalid};
  }
  LLVM_ATTRIBUTE_ALWAYS_INLINE static void
  write(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val) {
    relocate(ctx, l, loc, val);
  }
};

// lld's Symbol::getGotOffset (R_GOT_OFF), in 32 bits: an ifunc whose GOT entry
// is in .igot.plt has none in .got and gets index -1.
static uint64_t getGotOffset(const ObjFile &f, uint32_t symIdx) {
  return uint32_t(getAux(f, symIdx).gotIdx * f.ctx.target->gotEntrySize);
}

// lld's RE_PPC64_CALL: a call of a function that shares the TOC goes to its
// local entry point.
static uint64_t getCallVA(Ctx &ctx, uint64_t symVA, uint64_t p,
                          uint8_t stOther) {
  // If we have an undefined weak symbol, we might get here with a symbol
  // address of zero. That could overflow, but the code must be unreachable,
  // so don't bother doing anything at all.
  if (!symVA)
    return 0;
  return symVA - p + getPPC64GlobalEntryToLocalEntryOffset(ctx, stOther);
}

// Applies relocation `r` of `sec`, a branch that goes to a thunk.
static void relocateBranchToThunk(Ctx &ctx, const InputSection &sec,
                                  uint64_t secAddr, uint8_t *buf,
                                  const BranchFixup &fx, const Elf_Rela &r) {
  const uint32_t type = r.getType();
  const uint64_t offset = r.r_offset;
  uint8_t *loc = buf + offset;
  if (type != R_PPC64_REL24_NOTOC) {
    // If this is a call to __tls_get_addr, it may be part of a TLS
    // sequence that has been relaxed and turned into a nop. In this
    // case, we don't want to handle it as a call.
    if (read32(ctx, loc) == NOP)
      return;

    // Patch a nop (0x60000000) to a ld.
    if (fx.thunk->archSpecificBit) {
      // gcc/gfortran 5.4, 6.3 and earlier versions do not add nop for
      // recursive calls even if the function is preemptible. This is not
      // wrong in the common case where the function is not preempted at
      // runtime. Just ignore.
      if ((offset + 8 > sec.size || read32(ctx, loc + 4) != NOP) &&
          fx.thunk->file != sec.file) {
        // Use substr(6) to remove the "__plt_" prefix.
        Err(ctx) << getErrorLoc(sec, offset) << "call to "
                 << StringRef(toStr(ctx, *fx.thunk)).substr(6)
                 << " lacks nop, can't restore toc";
        return;
      }
      // lld writes past the end of the section for a call that ends it.
      if (offset + 8 <= sec.size)
        write32(ctx, loc + 4, 0xe8410018); // ld %r2, 24(%r1)
    }
  }
  // lld's RE_PPC64_CALL to the thunk's symbol, whose addend is cleared.
  const SymRef dest(fx.thunk);
  redirectedDest = &dest;
  relocate(ctx, {sec, offset, type, uint32_t(-1)}, loc,
           getCallVA(ctx, fx.thunk->getVA(ctx), secAddr + offset,
                     fx.thunk->stOther));
  redirectedDest = nullptr;
}

template <int Dyn>
static void relocateImpl(Ctx &ctx, const PPC64 &target, InputSection &sec,
                         uint8_t *buf, ArrayRef<Elf_Rela> rels,
                         ArrayRef<BranchFixup> fixups) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const uint64_t secAddr = sec.getVA();
  const bool pic = Dyn && ctx.arg.isPic;
  const bool shared = Dyn && ctx.arg.shared;
  DynRelWriterFor<Dyn> dyn(ctx, sec);
  const uint64_t gotVA = ctx.in.got->getVA();
  TlsGdLd tls;
  uint64_t lastPPCRelaxedRelocOff = -1;
  for (size_t i = 0, n = rels.size(); i < n; ++i) {
    const Elf_Rela &r = rels[i];
    if (LLVM_UNLIKELY(!fixups.empty()) && fixups[0].relIdx == i) {
      relocateBranchToThunk(ctx, sec, secAddr, buf, fixups[0], r);
      fixups = fixups.slice(1);
      continue;
    }
    const uint32_t type = r.getType(), symIdx = r.getSymbol();
    const uint64_t offset = r.r_offset;
    uint8_t *loc = buf + offset;
    const uint64_t p = secAddr + offset;
    const int64_t a = r.r_addend;
    const RelocLoc l{sec, offset, type, symIdx};
    const bool preemptible = Dyn && isPreemptibleSym(f, symIdx);
    // Only then can a relocation be other than a link-time constant.
    const bool slow = Dyn && (preemptible || pic);
    uint64_t val;
    auto symVA = [&]() __attribute__((always_inline)) {
      return getRelocSymVA(f, symIdx, a);
    };
    auto viaDyn = [&](bool mayBeDyn, RelGroup g, DynRel rel,
                      const auto &compute) __attribute__((always_inline)) {
      return dyn.resolve(mayBeDyn, g, rel, type, symIdx, offset, p, a, val,
                         compute);
    };
    // Called here, the compiler folds its switch into this one.
    switch (getRelExpr(type)) {
    case RelExpr::Abs:
      if (!viaDyn(slow, RelGroup::Abs, DynRel::None, symVA))
        continue;
      break;
    case RelExpr::Symbolic:
      if (!viaDyn(slow, RelGroup::Abs, DynRel::Symbolic, symVA))
        continue;
      write64(ctx, loc, val);
      continue;

    case RelExpr::PC:
      if (!viaDyn(preemptible, RelGroup::Rel, DynRel::None,
                  [&] { return symVA() - p; }))
        continue;
      break;

      // lld's R_GOT_OFF: relative to .got.
    case RelExpr::GotOff:
      val = getGotOffset(f, symIdx) + a;
      break;
    case RelExpr::GotPCRel34:
      if (!(getSymFlags(f, symIdx) & NO_GOT_RELAX) &&
          isRelaxableGotPc(ctx, sec, offset)) {
        lastPPCRelaxedRelocOff = offset;
        relaxGot(ctx, l, loc, getRelocSymVA(f, symIdx, a) - p, a);
        continue;
      }
      val = getGotVA(f, symIdx) + a - p;
      break;
    case RelExpr::PCRelOpt:
      // R_PPC64_PCREL_OPT must appear immediately after R_PPC64_GOT_PCREL34
      // at the same offset. Only relax if the associated GOT_PCREL34 was
      // relaxed.
      if (offset == lastPPCRelaxedRelocOff)
        relaxGot(ctx, l, loc, 0, a);
      continue;

      // lld's R_GOTREL: relative to .got.
    case RelExpr::GotRel:
      if (!viaDyn(preemptible, RelGroup::Rel, DynRel::None,
                  [&] { return symVA() - gotVA; }))
        continue;
      break;
    case RelExpr::TocIndirect:
      if (preemptible && dyn.relocate(RelGroup::Rel, DynRel::None, type, symIdx,
                                      offset, p, a) == DynPlace::Skip)
        continue;
      if (ctx.arg.tocOptimize &&
          tryRelaxPPC64TocIndirection(ctx, target, l, f, a, loc))
        continue;
      val = getRelocSymVA(f, symIdx, a) - gotVA;
      break;
    case RelExpr::TocBase: {
      // lld adds the TOC base to the addend in its scan, before .got has an
      // address: 0x8000.
      const int64_t a2 = pic ? a + int64_t(ppc64TocOffset) : a;
      const uint64_t v = getPPC64TocBase(ctx) + a2;
      if (slow && !preemptible &&
          dyn.relocateGotRelative(offset, p, v, true) == DynPlace::Skip)
        continue;
      if (dyn.resolve(preemptible, RelGroup::Abs, DynRel::Symbolic, type,
                      symIdx, offset, p, a2, val, [=] { return v; }))
        write64(ctx, loc, val);
      continue;
    }

    case RelExpr::Call:
      // If this is a call to __tls_get_addr, it may be part of a TLS
      // sequence that has been relaxed and turned into a nop. In this
      // case, we don't want to handle it as a call.
      if (read32(ctx, loc) == NOP)
        continue;
      // A call through the PLT has a thunk; lld's RE_PPC64_CALL_PLT.
      if (LLVM_UNLIKELY(preemptible || isInIplt(f, symIdx)))
        val = getPltVA(f, symIdx) + a - p;
      else
        val = getCallVA(ctx, getRelocSymVA(f, symIdx, a), p,
                        SymRef(f, symIdx).getStOther());
      break;
    case RelExpr::CallNoToc:
      if (LLVM_UNLIKELY(preemptible || isInIplt(f, symIdx)))
        val = getPltVA(f, symIdx) + a - p;
      else
        val = getRelocSymVA(f, symIdx, a) - p;
      break;

    case RelExpr::TpRel:
      // The scan reported an error.
      if (shared)
        continue;
      if (!viaDyn(slow, RelGroup::Abs, DynRel::None,
                  [&] { return getTpRel(f, symIdx, a); }))
        continue;
      break;

    case RelExpr::GotTpRel:
      if (!shared && !preemptible) {
        relaxTlsIeToLe(ctx, l, loc, getTpRel(f, symIdx, a));
        continue;
      }
      val = type == R_PPC64_GOT_TPREL_PCREL34 ? getGotVA(f, symIdx) + a - p
                                              : getGotOffset(f, symIdx) + a;
      break;
    case RelExpr::Tls:
      if (!shared && !preemptible)
        relaxTlsIeToLe(ctx, l, loc, getTpRel(f, symIdx, a));
      continue;

    case RelExpr::GotTlsGd: {
      const bool pcrel = type == R_PPC64_GOT_TLSGD_PCREL34;
      if (tls.get(ctx, sec, rels, shared, false)) {
        if (preemptible)
          relaxTlsGdToIe(ctx, l, loc,
                         pcrel ? getGotVA(f, symIdx) + a - p
                               : getGotOffset(f, symIdx) + a);
        else
          relaxTlsGdToLe(ctx, l, loc, getTpRel(f, symIdx, a));
        continue;
      }
      val = gotVA + getAux(f, symIdx).tlsGdIdx * target.gotEntrySize + a -
            (pcrel ? p : gotVA);
      break;
    }
    case RelExpr::TlsCall: {
      // Not the last (an error), and relaxed unless -shared: lld's record,
      // one byte further for the NOTOC call, and the call is skipped.
      if (i + 1 == n || shared)
        continue;
      const int64_t delta = rels[i + 1].getType() == R_PPC64_REL24_NOTOC;
      const RelocLoc ml{sec, offset + delta, type, symIdx};
      if (type == R_PPC64_TLSLD) {
        // A preemptible symbol: the scan reported it.
        if (!preemptible)
          relaxTlsLdToLe(ctx, ml, loc + delta);
      } else if (preemptible) {
        relaxTlsGdToIe(ctx, ml, loc + delta, 0);
      } else {
        relaxTlsGdToLe(ctx, ml, loc + delta, getTpRel(f, symIdx, a));
      }
      ++i;
      continue;
    }

    case RelExpr::GotTlsLd:
      if (tls.get(ctx, sec, rels, shared, false)) {
        relaxTlsLdToLe(ctx, l, loc);
        continue;
      }
      val = type == R_PPC64_GOT_TLSLD_PCREL34
                ? ctx.in.got->getTlsIndexVA() + a - p
                : ctx.in.got->tlsIndexOff + a;
      break;
    case RelExpr::DtpRel:
      val = getRelocSymVA(f, symIdx, a);
      break;
      // lld's R_TLSLD_GOT_OFF: the symbol's GOT entry relative to .got.
    case RelExpr::GotDtpRel:
      val = getGotOffset(f, symIdx) + a;
      break;

    case RelExpr::None:
    case RelExpr::Unknown: // the scan reported it
      continue;
    }
    relocate(ctx, l, loc, val);
  }
}

void PPC64::relocateAlloc(InputSection &sec, uint8_t *buf) {
  ArrayRef<Elf_Rela> rels = getRelas(sec);
  // Sorted by relocation index; empty for almost every section.
  ArrayRef<BranchFixup> fixups = getBranchFixups(ctx, sec);
  dispatchDynApply(ctx, [&](auto dyn) {
    relocateImpl<dyn>(ctx, *this, sec, buf, rels, fixups);
  });
}

// lld's PPC64::getImplicitAddend; false if the type has no addend to read.
bool PPC64::readImplicitAddend(const uint8_t *buf, uint32_t type,
                               int64_t &a) const {
  switch (type) {
  case R_PPC64_NONE:
  case R_PPC64_GLOB_DAT:
  case R_PPC64_JMP_SLOT:
    a = 0;
    return true;
  case R_PPC64_REL32:
    a = SignExtend64(read32(ctx, buf), 32);
    return true;
  case R_PPC64_ADDR64:
  case R_PPC64_REL64:
  case R_PPC64_RELATIVE:
  case R_PPC64_IRELATIVE:
  case R_PPC64_DTPMOD64:
  case R_PPC64_DTPREL64:
  case R_PPC64_TPREL64:
    a = read64(buf, !ctx.arg.isLE);
    return true;
  default:
    return false;
  }
}

void PPC64::writePltHeader(uint8_t *buf) const {
  // The generic resolver stub goes first.
  elf::write32(ctx, buf + 0, 0x7c0802a6);  // mflr r0
  elf::write32(ctx, buf + 4, 0x429f0005);  // bcl  20,4*cr7+so,8 <_glink+0x8>
  elf::write32(ctx, buf + 8, 0x7d6802a6);  // mflr r11
  elf::write32(ctx, buf + 12, 0x7c0803a6); // mtlr r0
  elf::write32(ctx, buf + 16, 0x7d8b6050); // subf r12, r11, r12
  elf::write32(ctx, buf + 20, 0x380cffcc); // subi r0,r12,52
  elf::write32(ctx, buf + 24, 0x7800f082); // srdi r0,r0,62,2
  elf::write32(ctx, buf + 28, 0xe98b002c); // ld   r12,44(r11)
  elf::write32(ctx, buf + 32, 0x7d6c5a14); // add  r11,r12,r11
  elf::write32(ctx, buf + 36, 0xe98b0000); // ld   r12,0(r11)
  elf::write32(ctx, buf + 40, 0xe96b0008); // ld   r11,8(r11)
  elf::write32(ctx, buf + 44, 0x7d8903a6); // mtctr   r12
  elf::write32(ctx, buf + 48, 0x4e800420); // bctr

  // The 'bcl' instruction will set the link register to the address of the
  // following instruction ('mflr r11'). Here we store the offset from that
  // instruction  to the first entry in the GotPlt section.
  int64_t gotPltOffset = ctx.in.gotPlt->getVA() - (ctx.in.plt->getVA() + 8);
  elf::write64(ctx, buf + 52, gotPltOffset);
}

void PPC64::writePlt(uint8_t *buf, const Symbol &sym,
                     uint64_t /*pltEntryAddr*/) const {
  int32_t offset = pltHeaderSize + sym.getPltIdx(ctx) * pltEntrySize;
  // bl __glink_PLTresolve
  elf::write32(ctx, buf, 0x48000000 | ((-offset) & 0x03fffffc));
}

void PPC64::writeIplt(uint8_t *buf, const Symbol &sym,
                      uint64_t pltEntryAddr) const {
  writePPC64LoadAndBranch(ctx, buf, pltEntryAddr, sym.getGotPltVA(ctx),
                          /*toc=*/false);
}

bool PPC64::needsThunk(uint32_t type, uint64_t branchAddr, const SymRef &s,
                       int64_t a) const {
  if (type != R_PPC64_REL14 && type != R_PPC64_REL24 &&
      type != R_PPC64_REL24_NOTOC)
    return false;

  // If a function is in the Plt it needs to be called with a call-stub.
  if (s.isInPlt(ctx))
    return true;

  // This check looks at the st_other bits of the callee with relocation
  // R_PPC64_REL14 or R_PPC64_REL24. If the value is 1, then the callee
  // clobbers the TOC and we need an R2 save stub.
  const uint8_t stOther = s.getStOther();
  if (type != R_PPC64_REL24_NOTOC && (stOther >> 5) == 1)
    return true;

  if (type == R_PPC64_REL24_NOTOC && (stOther >> 5) > 1)
    return true;

  // An undefined weak symbol not in a PLT does not need a thunk. If it is
  // hidden, its binding has been converted to local, so we just check
  // isUndefined() here. A undefined non-weak symbol has been errored.
  if (s.isUndefined())
    return false;

  // If the offset exceeds the range of the branch type then it will need
  // a range-extending thunk.
  // See the comment in getRelocTargetVA() about RE_PPC64_CALL.
  return !inBranchRange(
      type, branchAddr,
      s.getVA(ctx, a) + getPPC64GlobalEntryToLocalEntryOffset(ctx, stOther));
}

namespace {
// lld's .text InputSection of the internal file that writeSequence makes.
class PPC64SaveRestoreSection final : public SyntheticSection {
public:
  PPC64SaveRestoreSection(Ctx &ctx, ArrayRef<uint8_t> data)
      : SyntheticSection(ctx, ".text", SHT_PROGBITS, SHF_ALLOC, 4),
        data(data) {
    size = data.size();
  }
  void writeTo(uint8_t *buf, size_t) override {
    memcpy(buf, data.data(), data.size());
  }

  ArrayRef<uint8_t> data;
};
} // namespace

// If from is 14, write ${prefix}14: firstInsn; ${prefix}15:
// firstInsn+0x200008; ...; ${prefix}31: firstInsn+(31-14)*0x200008; $tail
// The labels are defined only if they exist in the symbol table.
static void writeSequence(Ctx &ctx, const char *prefix, int from,
                          uint32_t firstInsn, ArrayRef<uint32_t> tail) {
  SmallVector<std::pair<Symbol *, int>, 0> defined;
  char name[16];
  for (int r = from; r < 32; ++r) {
    snprintf(name, sizeof(name), "%s%d", prefix, r);
    Symbol *sym = ctx.symtab->find(name);
    if (sym && !sym->isDefined())
      defined.push_back({sym, r - from});
  }
  if (defined.empty())
    return;

  // The full section content has the extent of [begin, end). We drop unused
  // instructions and write [first,end).
  const int first = defined[0].second;
  const size_t size = 32 - from - first + tail.size();
  auto *buf = allocN<uint32_t>(size);
  uint32_t *ptr = buf;
  for (int r = from + first; r < 32; ++r)
    write32(ctx, ptr++, firstInsn + 0x200008 * (r - from));
  for (uint32_t insn : tail)
    write32(ctx, ptr++, insn);

  auto *sec = make<PPC64SaveRestoreSection>(
      ctx, ArrayRef(reinterpret_cast<uint8_t *>(buf), 4 * size));
  ctx.leadingSections.push_back(sec);
  for (auto [sym, i] : defined)
    sym->resolve(ctx, Defined{ctx.internalFile, STB_GLOBAL, STV_HIDDEN,
                              STT_FUNC, uint64_t(4 * (i - first)),
                              /*size=*/0, sec});
}

// Implements some save and restore functions as described by ELF V2 ABI to be
// compatible with GCC. With GCC -Os, when the number of call-saved registers
// exceeds a certain threshold, GCC generates _savegpr0_* _restgpr0_* calls and
// expects the linker to define them. See
// https://sourceware.org/pipermail/binutils/2002-February/017444.html and
// https://sourceware.org/pipermail/binutils/2004-August/036765.html . This is
// weird because libgcc.a would be the natural place. The linker generation
// approach has the advantage that the linker can generate multiple copies to
// avoid long branch thunks. However, we don't consider the advantage
// significant enough to complicate our trunk implementation, so we take the
// simple approach and synthesize .text sections providing the implementation.
void elf::addPPC64SaveRestore(Ctx &ctx) {
  constexpr uint32_t blr = 0x4e800020, mtlr_0 = 0x7c0803a6;

  // _restgpr0_14: ld 14, -144(1); _restgpr0_15: ld 15, -136(1); ...
  // Tail: ld 0, 16(1); mtlr 0; blr
  writeSequence(ctx, "_restgpr0_", 14, 0xe9c1ff70, {0xe8010010, mtlr_0, blr});
  // _restgpr1_14: ld 14, -144(12); _restgpr1_15: ld 15, -136(12); ...
  // Tail: blr
  writeSequence(ctx, "_restgpr1_", 14, 0xe9ccff70, {blr});
  // _savegpr0_14: std 14, -144(1); _savegpr0_15: std 15, -136(1); ...
  // Tail: std 0, 16(1); blr
  writeSequence(ctx, "_savegpr0_", 14, 0xf9c1ff70, {0xf8010010, blr});
  // _savegpr1_14: std 14, -144(12); _savegpr1_15: std 15, -136(12); ...
  // Tail: blr
  writeSequence(ctx, "_savegpr1_", 14, 0xf9ccff70, {blr});
}

// lld's getErrorLoc(ctx, loc) for a place in an output section's bytes.
static std::string getErrorLoc(Ctx &ctx, const uint8_t *loc) {
  for (OutputSection *os : ctx.outputSections) {
    const uint64_t pos = loc - (ctx.bufferStart + os->offset);
    if (pos >= os->size())
      continue;
    for (InputSection *s : os->getInputSections())
      if (pos - s->outSecOff < s->size)
        return getErrorLoc(*s, pos - s->outSecOff);
  }
  return "";
}

// The prologue for a split-stack function is expected to look roughly
// like this:
//      ld r0, -0x7000-64(r13)
//      addis r12, r1, ha(-stack-frame size)
//      addi  r12, r12, l(-stack-frame size)
//      cmpld cr7,r12,r0
//      blt- cr7, .Lallocate_more_stack
// The linkers job here is to increase the stack size used in the addis/addi
// pair by split-stack-size-adjust.
// addis r12, r1, ha(-stack-frame size - split-stack-adjust-size)
// addi  r12, r12, l(-stack-frame size - split-stack-adjust-size)
bool PPC64::adjustPrologueForCrossSplitStack(uint8_t *loc, uint8_t *end,
                                             uint8_t stOther) const {
  // If the caller has a global entry point adjust the buffer past it. The start
  // of the split-stack prologue will be at the local entry point.
  loc += getPPC64GlobalEntryToLocalEntryOffset(ctx, stOther);

  // At the very least we expect to see a load of some split-stack data from the
  // tcb, and 2 instructions that calculate the ending stack address this
  // function will require. If there is not enough room for at least 3
  // instructions it can't be a split-stack prologue.
  if (loc + 12 >= end)
    return false;

  // First instruction must be `ld r0, -0x7000-64(r13)`
  if (read32(ctx, loc) != 0xe80d8fc0)
    return false;

  int16_t hiImm = 0;
  int16_t loImm = 0;
  // First instruction can be either an addis if the frame size is larger then
  // 32K, or an addi if the size is less then 32K.
  int32_t firstInstr = read32(ctx, loc + 4);
  if (getPrimaryOpCode(firstInstr) == 15) {
    hiImm = firstInstr & 0xFFFF;
  } else if (getPrimaryOpCode(firstInstr) == 14) {
    loImm = firstInstr & 0xFFFF;
  } else {
    return false;
  }

  // Second instruction is either an addi or a nop. If the first instruction was
  // an addi then LoImm is set and the second instruction must be a nop.
  uint32_t secondInstr = read32(ctx, loc + 8);
  if (!loImm && getPrimaryOpCode(secondInstr) == 14) {
    loImm = secondInstr & 0xFFFF;
  } else if (secondInstr != NOP) {
    return false;
  }

  // The register operands of the first instruction should be the stack-pointer
  // (r1) as the input (RA) and r12 as the output (RT). If the second
  // instruction is not a nop, then it should use r12 as both input and output.
  auto checkRegOperands = [](uint32_t instr, uint8_t expectedRT,
                             uint8_t expectedRA) {
    return ((instr & 0x3E00000) >> 21 == expectedRT) &&
           ((instr & 0x1F0000) >> 16 == expectedRA);
  };
  if (!checkRegOperands(firstInstr, 12, 1))
    return false;
  if (secondInstr != NOP && !checkRegOperands(secondInstr, 12, 12))
    return false;

  int32_t stackFrameSize = (hiImm * 65536) + loImm;
  // Check that the adjusted size doesn't overflow what we can represent with 2
  // instructions.
  if (stackFrameSize < ctx.arg.splitStackAdjustSize + INT32_MIN) {
    Err(ctx) << getErrorLoc(ctx, loc)
             << "split-stack prologue adjustment overflows";
    return false;
  }

  int32_t adjustedStackFrameSize =
      stackFrameSize - ctx.arg.splitStackAdjustSize;

  loImm = adjustedStackFrameSize & 0xFFFF;
  hiImm = (adjustedStackFrameSize + 0x8000) >> 16;
  if (hiImm) {
    write32(ctx, loc + 4, 0x3d810000 | (uint16_t)hiImm);
    // If the low immediate is zero the second instruction will be a nop.
    secondInstr = loImm ? 0x398C0000 | (uint16_t)loImm : NOP;
    write32(ctx, loc + 8, secondInstr);
  } else {
    // addi r12, r1, imm
    write32(ctx, loc + 4, (0x39810000) | (uint16_t)loImm);
    write32(ctx, loc + 8, NOP);
  }

  return true;
}

// lld's scan records neither R_PPC64_NONE, nor R_PPC64_TLS when it is not
// relaxed, nor a marker when -shared, nor the relocation after a marker.
bool PPC64::isDroppedByScan(const InputSection &sec, const Elf_Rela *relas,
                            size_t i) const {
  auto isMarker = [](const Elf_Rela &r) {
    return r.getType() == R_PPC64_TLSGD || r.getType() == R_PPC64_TLSLD;
  };
  const bool shared = ctx.arg.shared;
  // The markers before i alternate between scanned and skipped.
  size_t j = i;
  while (!shared && j && isMarker(relas[j - 1]))
    --j;
  if ((i - j) % 2)
    return true;
  const Elf_Rela &r = relas[i];
  switch (r.getType()) {
  case R_PPC64_NONE:
    return true;
  case R_PPC64_TLS:
    return shared ||
           isPreemptibleSym(*static_cast<const ObjFile *>(sec.file),
                            r.getSymbol());
  case R_PPC64_TLSGD:
  case R_PPC64_TLSLD:
    return shared;
  }
  return false;
}

uint32_t PPC64::getThunkSectionSpacing() const {
  // See comment in Arch/ARM.cpp for a more detailed explanation of
  // getThunkSectionSpacing(). For PPC64 we pick the constant here based on
  // R_PPC64_REL24, which is used by unconditional branch instructions.
  // 0x2000000 = (1 << 24-1) * 4
  return 0x2000000;
}

bool PPC64::inBranchRange(uint32_t type, uint64_t src, uint64_t dst) const {
  int64_t offset = dst - src;
  if (type == R_PPC64_REL14)
    return isInt<16>(offset);
  if (type == R_PPC64_REL24 || type == R_PPC64_REL24_NOTOC)
    return isInt<26>(offset);
  return true;
}

// The calls that needsThunk may be true for: those through the PLT, to a
// function whose st_other asks for a stub, or out of range.
void PPC64::findOutOfRangeBranches(InputSection &sec, ArenaVec<uint32_t> &out,
                                   bool &near) const {
  auto &f = *static_cast<ObjFile *>(sec.file);
  ArrayRef<Elf_Rela> rels = getRelas(sec);
  const uint64_t secAddr = sec.getVA();
  for (size_t i = 0, n = rels.size(); i != n; ++i) {
    const Elf_Rela &r = rels[i];
    const uint32_t type = r.getType(), symIdx = r.getSymbol();
    // A call; the one after a relaxed marker has no record in lld.
    if ((type != R_PPC64_REL14 && type != R_PPC64_REL24 &&
         type != R_PPC64_REL24_NOTOC) ||
        isDroppedByScan(sec, rels.data(), i))
      continue;
    const SymRef ref(f, symIdx);
    const uint8_t stOther = ref.getStOther();
    if (ref.isInPlt(ctx) ||
        (type != R_PPC64_REL24_NOTOC ? stOther >> 5 == 1 : stOther >> 5 > 1) ||
        (!isUndefinedSym(f, symIdx) &&
         !inBranchRange(
             type, secAddr + r.r_offset,
             getRelocSymVA(f, symIdx, r.r_addend) +
                 getPPC64GlobalEntryToLocalEntryOffset(ctx, stOther))))
      out.push_back(i);
  }
}

// If linking position-dependent code then the table will store the addresses
// directly in the binary so the section has type SHT_PROGBITS. If linking
// position-independent code the section has type SHT_NOBITS since it will be
// allocated and filled in by the dynamic linker.
PPC64LongBranchTargetSection::PPC64LongBranchTargetSection(Ctx &ctx)
    : SyntheticSection(ctx, ".branch_lt",
                       ctx.arg.isPic ? SHT_NOBITS : SHT_PROGBITS,
                       SHF_ALLOC | SHF_WRITE, 8) {}

uint64_t PPC64LongBranchTargetSection::getEntryVA(const SymRef &sym,
                                                  int64_t addend) {
  auto it = entryIndex.find({sym.key(), addend});
  // An R2 save stub out of 34-bit range asks after the size is final, as lld.
  return getVA() + (it == entryIndex.end() ? entries.size() : it->second) * 8;
}

std::optional<uint32_t>
PPC64LongBranchTargetSection::addEntry(const SymRef &sym, int64_t addend) {
  auto res = entryIndex.try_emplace({sym.key(), addend}, entries.size());
  if (!res.second)
    return std::nullopt;
  entries.emplace_back(sym, addend);
  size = entries.size() * 8;
  return res.first->second;
}

void PPC64LongBranchTargetSection::writeTo(uint8_t *buf, size_t) {
  // If linking non-pic we have the final addresses of the targets and they get
  // written to the table directly. For pic the dynamic linker will allocate
  // the section and fill it.
  if (ctx.arg.isPic)
    return;

  for (auto [sym, addend] : entries) {
    // Need calls to branch to the local entry-point since a long-branch
    // must be a local-call.
    elf::write64(ctx, buf,
                 sym.getVA(ctx, addend) + getPPC64GlobalEntryToLocalEntryOffset(
                                              ctx, sym.getStOther()));
    buf += 8;
  }
}

bool PPC64LongBranchTargetSection::isNeeded() const {
  // `removeUnusedSyntheticSections()` is called before thunk allocation which
  // is too early to determine if this section will be empty or not. We need
  // Finalized to keep the section alive until after thunk creation. Finalized
  // only gets set to true once `finalizeSections()` is called after thunk
  // creation. Because of this, if we don't create any long-branch thunks we end
  // up with an empty .branch_lt section in the binary.
  return !finalized || !entries.empty();
}

void elf::setPPC64TargetInfo(Ctx &ctx) { ctx.target.reset(new PPC64(ctx)); }
