//===- PPC64.cpp - port of lld/ELF/Arch/PPC64.cpp -------------------------===//

// The ELFv2 ABI in both byte orders. Every relocation type is in the scan's
// and the apply's switch, and the two decide alike.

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

enum class PPCLegacyInsn : uint32_t {
  NOINSN = 0,
  // Loads.
  LBZ = 0x88000000,
  LHZ = 0xa0000000,
  LWZ = 0x80000000,
  LHA = 0xa8000000,
  LWA = 0xe8000002,
  LD = 0xe8000000,
  LFS = 0xC0000000,
  LXSSP = 0xe4000003,
  LFD = 0xc8000000,
  LXSD = 0xe4000002,
  LXV = 0xf4000001,
  LXVP = 0x18000000,

  // Stores.
  STB = 0x98000000,
  STH = 0xb0000000,
  STW = 0x90000000,
  STD = 0xf8000000,
  STFS = 0xd0000000,
  STXSSP = 0xf4000003,
  STFD = 0xd8000000,
  STXSD = 0xf4000002,
  STXV = 0xf4000005,
  STXVP = 0x18000001
};
enum class PPCPrefixedInsn : uint64_t {
  NOINSN = 0,
  PREFIX_MLS = 0x0610000000000000,
  PREFIX_8LS = 0x0410000000000000,

  // Loads.
  PLBZ = PREFIX_MLS,
  PLHZ = PREFIX_MLS,
  PLWZ = PREFIX_MLS,
  PLHA = PREFIX_MLS,
  PLWA = PREFIX_8LS | 0xa4000000,
  PLD = PREFIX_8LS | 0xe4000000,
  PLFS = PREFIX_MLS,
  PLXSSP = PREFIX_8LS | 0xac000000,
  PLFD = PREFIX_MLS,
  PLXSD = PREFIX_8LS | 0xa8000000,
  PLXV = PREFIX_8LS | 0xc8000000,
  PLXVP = PREFIX_8LS | 0xe8000000,

  // Stores.
  PSTB = PREFIX_MLS,
  PSTH = PREFIX_MLS,
  PSTW = PREFIX_MLS,
  PSTD = PREFIX_8LS | 0xf4000000,
  PSTFS = PREFIX_MLS,
  PSTXSSP = PREFIX_8LS | 0xbc000000,
  PSTFD = PREFIX_MLS,
  PSTXSD = PREFIX_8LS | 0xb8000000,
  PSTXV = PREFIX_8LS | 0xd8000000,
  PSTXVP = PREFIX_8LS | 0xf8000000
};

static bool checkPPCLegacyInsn(uint32_t encoding) {
  PPCLegacyInsn insn = static_cast<PPCLegacyInsn>(encoding);
  if (insn == PPCLegacyInsn::NOINSN)
    return false;
#define PCREL_OPT(Legacy, PCRel, InsnMask)                                     \
  if (insn == PPCLegacyInsn::Legacy)                                           \
    return true;
#include "PPCInsns.def"
#undef PCREL_OPT
  return false;
}

// Masks to apply to legacy instructions when converting them to prefixed,
// pc-relative versions. For the most part, the primary opcode is shared
// between the legacy instruction and the suffix of its prefixed version.
// However, there are some instances where that isn't the case (DS-Form and
// DQ-form instructions).
enum class LegacyToPrefixMask : uint64_t {
  NOMASK = 0x0,
  OPC_AND_RST = 0xffe00000, // Primary opc (0-5) and R[ST] (6-10).
  ONLY_RST = 0x3e00000,     // [RS]T (6-10).
  ST_STX28_TO5 =
      0x8000000003e00000, // S/T (6-10) - The [S/T]X bit moves from 28 to 5.
};

class PPC64 final : public TargetInfo {
public:
  PPC64(Ctx &);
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
  void findOutOfRangeBranches(InputSection &sec,
                              ArenaVec<uint32_t> &out) const override;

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

// The st_other of the symbol of a relocation, or of a branch destination.
static uint8_t getStOther(const ObjFile &f, uint32_t symIdx) {
  if (symIdx >= f.getFirstGlobal())
    return f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->stOther;
  return f.getELFSyms()[symIdx].st_other;
}
uint8_t elf::getStOther(const SymRef &s) {
  return s.sym ? s.sym->stOther : ::getStOther(*s.file, s.symIdx);
}

template <bool BE> static uint16_t read16(const uint8_t *p) {
  return readE<uint16_t, BE>(p);
}
template <bool BE> static uint32_t read32(const uint8_t *p) {
  return readE<uint32_t, BE>(p);
}
template <bool BE> static void write16(uint8_t *p, uint16_t v) {
  writeE<uint16_t, BE>(p, v);
}
template <bool BE> static void write32(uint8_t *p, uint32_t v) {
  writeE<uint32_t, BE>(p, v);
}
template <bool BE> static void write64(uint8_t *p, uint64_t v) {
  writeE<uint64_t, BE>(p, v);
}

// A prefixed instruction is two words, the prefix first.
template <bool BE> static uint64_t readPrefixedInst(const uint8_t *loc) {
  uint64_t fullInstr = readE<uint64_t, BE>(loc);
  return BE ? fullInstr : (fullInstr << 32 | fullInstr >> 32);
}
template <bool BE> static void writePrefixedInst(uint8_t *loc, uint64_t insn) {
  writeE<uint64_t, BE>(loc, BE ? insn : insn << 32 | insn >> 32);
}

void elf::writePrefixedInst(Ctx &ctx, uint8_t *loc, uint64_t insn) {
  invokeOnByteOrder(ctx, [&](auto be) { ::writePrefixedInst<be>(loc, insn); });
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

static bool isDSFormInstruction(PPCLegacyInsn insn) {
  switch (insn) {
  default:
    return false;
  case PPCLegacyInsn::LWA:
  case PPCLegacyInsn::LD:
  case PPCLegacyInsn::LXSD:
  case PPCLegacyInsn::LXSSP:
  case PPCLegacyInsn::STD:
  case PPCLegacyInsn::STXSD:
  case PPCLegacyInsn::STXSSP:
    return true;
  }
}

static PPCLegacyInsn getPPCLegacyInsn(uint32_t encoding) {
  uint32_t opc = encoding & 0xfc000000;

  // If the primary opcode is shared between multiple instructions, we need to
  // fix it up to match the actual instruction we are after.
  if ((opc == 0xe4000000 || opc == 0xe8000000 || opc == 0xf4000000 ||
       opc == 0xf8000000) &&
      !isDQFormInstruction(encoding))
    opc = encoding & 0xfc000003;
  else if (opc == 0xf4000000)
    opc = encoding & 0xfc000007;
  else if (opc == 0x18000000)
    opc = encoding & 0xfc00000f;

  // If the value is not one of the enumerators in PPCLegacyInsn, we want to
  // return PPCLegacyInsn::NOINSN.
  if (!checkPPCLegacyInsn(opc))
    return PPCLegacyInsn::NOINSN;
  return static_cast<PPCLegacyInsn>(opc);
}

static PPCPrefixedInsn getPCRelativeForm(PPCLegacyInsn insn) {
  switch (insn) {
#define PCREL_OPT(Legacy, PCRel, InsnMask)                                     \
  case PPCLegacyInsn::Legacy:                                                  \
    return PPCPrefixedInsn::PCRel
#include "PPCInsns.def"
#undef PCREL_OPT
  }
  return PPCPrefixedInsn::NOINSN;
}

static LegacyToPrefixMask getInsnMask(PPCLegacyInsn insn) {
  switch (insn) {
#define PCREL_OPT(Legacy, PCRel, InsnMask)                                     \
  case PPCLegacyInsn::Legacy:                                                  \
    return LegacyToPrefixMask::InsnMask
#include "PPCInsns.def"
#undef PCREL_OPT
  }
  return LegacyToPrefixMask::NOMASK;
}
static uint64_t getPCRelativeForm(uint32_t encoding) {
  PPCLegacyInsn origInsn = getPPCLegacyInsn(encoding);
  PPCPrefixedInsn pcrelInsn = getPCRelativeForm(origInsn);
  if (pcrelInsn == PPCPrefixedInsn::NOINSN)
    return UINT64_C(-1);
  LegacyToPrefixMask origInsnMask = getInsnMask(origInsn);
  uint64_t pcrelEncoding =
      (uint64_t)pcrelInsn | (encoding & (uint64_t)origInsnMask);

  // If the mask requires moving bit 28 to bit 5, do that now.
  if (origInsnMask == LegacyToPrefixMask::ST_STX28_TO5)
    pcrelEncoding |= (encoding & 0x8) << 23;
  return pcrelEncoding;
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
  else if (isDSFormInstruction(getPPCLegacyInsn(accessInsn)))
    disp16 &= ~0x3;
  return disp34 + disp16;
}

// There are a number of places when we either want to read or write an
// instruction when handling a half16 relocation type. On big-endian the buffer
// pointer is pointing into the middle of the word we want to extract, and on
// little-endian it is pointing to the start of the word. These 2 helpers are to
// simplify reading and writing in that context.
template <bool BE> static void writeFromHalf16(uint8_t *loc, uint32_t insn) {
  write32<BE>(BE ? loc - 2 : loc, insn);
}
template <bool BE> static uint32_t readFromHalf16(const uint8_t *loc) {
  return read32<BE>(BE ? loc - 2 : loc);
}

PPC64::PPC64(Ctx &ctx) : TargetInfo(ctx) {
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
template <bool BE>
static void relocate(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val) {
  const uint32_t type = l.type;
  const bool shouldTocOptimize = ctx.arg.tocOptimize && isTocOptType(type);
  switch (type) {
  case R_PPC64_ADDR14: {
    checkAlignment(l, val, 4);
    // Preserve the AA/LK bits in the branch instruction
    uint8_t aalk = loc[3];
    write16<BE>(loc + 2, (aalk & 3) | (val & 0xfffc));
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
    write16<BE>(loc, val);
    break;
  case R_PPC64_ADDR32:
    checkIntUInt(l, val, 32);
    write32<BE>(loc, val);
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
    uint16_t mask = isDQFormInstruction(readFromHalf16<BE>(loc)) ? 0xf : 0x3;
    checkAlignment(l, lo(val), mask + 1);
    write16<BE>(loc, (read16<BE>(loc) & mask) | lo(val));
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
      writeFromHalf16<BE>(loc, NOP);
    else {
      checkInt(l, val + 0x8000, 32);
      write16<BE>(loc, ha(val));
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
    write16<BE>(loc, hi(val));
    break;
  case R_PPC64_ADDR16_HIGH:
    write16<BE>(loc, hi(val));
    break;
  case R_PPC64_DTPREL16_HIGHER:
    val -= ppc64TocOffset;
    [[fallthrough]];
  case R_PPC64_ADDR16_HIGHER:
  case R_PPC64_TPREL16_HIGHER:
    write16<BE>(loc, higher(val));
    break;
  case R_PPC64_DTPREL16_HIGHERA:
    val -= ppc64TocOffset;
    [[fallthrough]];
  case R_PPC64_ADDR16_HIGHERA:
  case R_PPC64_TPREL16_HIGHERA:
    write16<BE>(loc, highera(val));
    break;
  case R_PPC64_DTPREL16_HIGHEST:
    val -= ppc64TocOffset;
    [[fallthrough]];
  case R_PPC64_ADDR16_HIGHEST:
  case R_PPC64_TPREL16_HIGHEST:
    write16<BE>(loc, highest(val));
    break;
  case R_PPC64_DTPREL16_HIGHESTA:
    val -= ppc64TocOffset;
    [[fallthrough]];
  case R_PPC64_ADDR16_HIGHESTA:
  case R_PPC64_TPREL16_HIGHESTA:
    write16<BE>(loc, highesta(val));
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
      uint32_t insn = readFromHalf16<BE>(loc);
      if (isInstructionUpdateForm(insn))
        Err(ctx) << getErrorLoc(l.sec, l.offset)
                 << "can't toc-optimize an update instruction: 0x"
                 << utohexstr(insn, true);
      writeFromHalf16<BE>(loc, (insn & 0xffe00000) | 0x00020000 | lo(val));
    } else {
      write16<BE>(loc, lo(val));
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
    uint32_t insn = readFromHalf16<BE>(loc);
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
      writeFromHalf16<BE>(loc, insn | 0x00020000 | lo(val));
    } else {
      write16<BE>(loc, (read16<BE>(loc) & mask) | lo(val));
    }
  } break;
  case R_PPC64_TPREL16:
    checkInt(l, val, 16);
    write16<BE>(loc, val);
    break;
  case R_PPC64_REL32:
    checkInt(l, val, 32);
    write32<BE>(loc, val);
    break;
  case R_PPC64_DTPREL64:
    val -= dynamicThreadPointerOffset;
    [[fallthrough]];
  case R_PPC64_ADDR64:
  case R_PPC64_REL64:
  case R_PPC64_TOC:
    write64<BE>(loc, val);
    break;
  case R_PPC64_REL14: {
    uint32_t mask = 0x0000FFFC;
    checkInt(l, val, 16);
    checkAlignment(l, val, 4);
    write32<BE>(loc, (read32<BE>(loc) & ~mask) | (val & mask));
    break;
  }
  case R_PPC64_REL24:
  case R_PPC64_REL24_NOTOC: {
    uint32_t mask = 0x03FFFFFC;
    checkInt(l, val, 26);
    checkAlignment(l, val, 4);
    write32<BE>(loc, (read32<BE>(loc) & ~mask) | (val & mask));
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

    uint64_t instr = readPrefixedInst<BE>(loc) & ~fullMask;
    writePrefixedInst<BE>(loc,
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
template <bool BE>
static void relocateNoSym(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                          int64_t delta, uint32_t type, uint64_t val) {
  relocate<BE>(ctx, {l.sec, l.offset + delta, type, uint32_t(-1)}, loc + delta,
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
  invokeOnByteOrder(ctx, [&](auto be) { relocate<be>(ctx, l, loc, val); });
}

template <bool BE>
static void relaxGot(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val,
                     int64_t addend) {
  switch (l.type) {
  case R_PPC64_TOC16_HA:
    // Convert "addis reg, 2, .LC0@toc@h" to "addis reg, 2, var@toc@h" or "nop".
    relocate<BE>(ctx, l, loc, val);
    break;
  case R_PPC64_TOC16_LO_DS: {
    // Convert "ld reg, .LC0@toc@l(reg)" to "addi reg, reg, var@toc@l" or
    // "addi reg, 2, var@toc".
    uint32_t insn = readFromHalf16<BE>(loc);
    if (getPrimaryOpCode(insn) != LD)
      ErrAlways(ctx)
          << "expected a 'ld' for got-indirect to toc-relative relaxing";
    writeFromHalf16<BE>(loc, (insn & 0x03ffffff) | 0x38000000);
    relocateNoSym<BE>(ctx, l, loc, 0, R_PPC64_TOC16_LO, val);
    break;
  }
  case R_PPC64_GOT_PCREL34: {
    // Clear the first 8 bits of the prefix and the first 6 bits of the
    // instruction (the primary opcode).
    uint64_t insn = readPrefixedInst<BE>(loc);
    if ((insn & 0xfc000000) != 0xe4000000)
      ErrAlways(ctx)
          << "expected a 'pld' for got-indirect to pc-relative relaxing";
    insn &= ~0xff000000fc000000;

    // Replace the cleared bits with the values for PADDI (0x600000038000000);
    insn |= 0x600000038000000;
    writePrefixedInst<BE>(loc, insn);
    relocate<BE>(ctx, l, loc, val);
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
    uint64_t insn = readPrefixedInst<BE>(loc);
    uint32_t accessInsn = read32<BE>(loc + addend);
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
    writePrefixedInst<BE>(loc, pcRelInsn | ((totalDisp & 0x3ffff0000) << 16) |
                                   (totalDisp & 0xffff));
    write32<BE>(loc + addend, NOP); // nop accessInsn.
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
  if (offset + 8 > data.size())
    return false;
  uint64_t insn =
      ctx.arg.isLE ? readPrefixedInst<false>(data.data() + offset)
                   : readPrefixedInst<true>(data.data() + offset);
  return (insn & 0xfc000000) == 0xe4000000;
}

// The .toc section that symbol `symIdx` of `f` is the section symbol of.
static const InputSection *getTocSection(const ObjFile &f, uint32_t symIdx) {
  const InputSection *sec;
  if (symIdx >= f.getFirstGlobal()) {
    const Symbol &s = *f.getGlobalSymbols()[symIdx - f.getFirstGlobal()];
    if (!s.isDefined() || !s.isSection())
      return nullptr;
    sec = s.section;
  } else {
    SymbolRef ref{&f, symIdx};
    if (ref.elfSym().getType() != STT_SECTION || !ref.isLocalDefined())
      return nullptr;
    sec = ref.localSection();
  }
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
template <bool BE>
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
  if (symIdx >= tf.getFirstGlobal()) {
    const Symbol &s = *tf.getGlobalSymbols()[symIdx - tf.getFirstGlobal()];
    if (!s.isDefined() || s.isPreemptible)
      return false;
  } else if (!SymbolRef{&tf, symIdx}.isLocalDefined()) {
    return false;
  }

  // Two instructions can materialize a 32-bit signed offset from the toc base.
  uint64_t tocRelative =
      getRelocSymVA(tf, symIdx, found->r_addend) - getPPC64TocBase(ctx);
  if (!isInt<32>(tocRelative))
    return false;

  // Add PPC64TocOffset that will be subtracted by PPC64::relocate().
  relaxGot<BE>(ctx, l, bufLoc, tocRelative + ppc64TocOffset, a);
  return true;
}

template <bool BE>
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
    writeFromHalf16<BE>(loc, NOP);
    break;
  case R_PPC64_GOT_TLSGD16:
  case R_PPC64_GOT_TLSGD16_LO:
    writeFromHalf16<BE>(loc, 0x3c6d0000); // addis r3, r13
    relocateNoSym<BE>(ctx, l, loc, 0, R_PPC64_TPREL16_HA, val);
    break;
  case R_PPC64_GOT_TLSGD_PCREL34:
    // Relax from paddi r3, 0, x@got@tlsgd@pcrel, 1 to
    //            paddi r3, r13, x@tprel, 0
    writePrefixedInst<BE>(loc, 0x06000000386d0000);
    relocateNoSym<BE>(ctx, l, loc, 0, R_PPC64_TPREL34, val);
    break;
  case R_PPC64_TLSGD: {
    // PC Relative Relaxation:
    // Relax from bl __tls_get_addr@notoc(x@tlsgd) to
    //            nop
    // TOC Relaxation:
    // Relax from bl __tls_get_addr(x@tlsgd)
    //            nop
    // to
    //            nop
    //            addi r3, r3, x@tprel@l
    const uintptr_t locAsInt = reinterpret_cast<uintptr_t>(loc);
    if (locAsInt % 4 < 2 && !checkRelaxRange(ctx, l, -int64_t(locAsInt % 4),
                                             locAsInt % 4 ? 3 : 8))
      break;
    if (locAsInt % 4 == 0) {
      write32<BE>(loc, NOP);            // nop
      write32<BE>(loc + 4, 0x38630000); // addi r3, r3
      // Since we are relocating a half16 type relocation and Loc + 4 points to
      // the start of an instruction we need to advance the buffer by an extra
      // 2 bytes on BE.
      relocateNoSym<BE>(ctx, l, loc, 4 + (BE ? 2 : 0), R_PPC64_TPREL16_LO, val);
    } else if (locAsInt % 4 == 1) {
      write32<BE>(loc - 1, NOP);
    } else {
      Err(ctx) << "R_PPC64_TLSGD has unexpected byte alignment";
    }
    break;
  }
  default:
    // GOT_TLSGD16_HI: the scan reported lld's llvm_unreachable.
    break;
  }
}

template <bool BE>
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
    writeFromHalf16<BE>(loc, NOP);
    break;
  case R_PPC64_GOT_TLSLD16_LO:
    writeFromHalf16<BE>(loc, 0x3c6d0000); // addis r3, r13, 0
    break;
  case R_PPC64_GOT_TLSLD_PCREL34:
    // Relax from paddi r3, 0, x1@got@tlsld@pcrel, 1 to
    //            paddi r3, r13, 0x1000, 0
    writePrefixedInst<BE>(loc, 0x06000000386d1000);
    break;
  case R_PPC64_TLSLD: {
    // PC Relative Relaxation:
    // Relax from bl __tls_get_addr@notoc(x@tlsld)
    // to
    //            nop
    // TOC Relaxation:
    // Relax from bl __tls_get_addr(x@tlsld)
    //            nop
    // to
    //            nop
    //            addi r3, r3, 4096
    const uintptr_t locAsInt = reinterpret_cast<uintptr_t>(loc);
    if (locAsInt % 4 < 2 && !checkRelaxRange(ctx, l, -int64_t(locAsInt % 4),
                                             locAsInt % 4 ? 3 : 8))
      break;
    if (locAsInt % 4 == 0) {
      write32<BE>(loc, NOP);
      write32<BE>(loc + 4, 0x38631000); // addi r3, r3, 4096
    } else if (locAsInt % 4 == 1) {
      write32<BE>(loc - 1, NOP);
    } else {
      Err(ctx) << "R_PPC64_TLSLD has unexpected byte alignment";
    }
    break;
  }
  default:
    // GOT_TLSLD16, GOT_TLSLD16_HI: the scan reported lld's llvm_unreachable.
    break;
  }
}

// Map X-Form instructions to their DS-Form counterparts, if applicable.
// The full encoding is returned here to distinguish between the different
// DS-Form instructions.
unsigned elf::getPPCDSFormOp(unsigned secondaryOp) {
  switch (secondaryOp) {
  case LWAX:
    return (LWA << 26) | 0x2;
  case LDX:
    return LD << 26;
  case STDX:
    return STD << 26;
  default:
    return 0;
  }
}

unsigned elf::getPPCDFormOp(unsigned secondaryOp) {
  switch (secondaryOp) {
  case LBZX:
    return LBZ << 26;
  case LHZX:
    return LHZ << 26;
  case LWZX:
    return LWZ << 26;
  case STBX:
    return STB << 26;
  case STHX:
    return STH << 26;
  case STWX:
    return STW << 26;
  case LHAX:
    return LHA << 26;
  case LFSX:
    return LFS << 26;
  case LFDX:
    return LFD << 26;
  case STFSX:
    return STFS << 26;
  case STFDX:
    return STFD << 26;
  case ADD:
    return ADDI << 26;
  default:
    return 0;
  }
}

template <bool BE>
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

  unsigned offset = BE ? 2 : 0;
  switch (l.type) {
  case R_PPC64_GOT_TPREL16_HA:
    write32<BE>(loc - offset, NOP);
    break;
  case R_PPC64_GOT_TPREL16_LO_DS:
  case R_PPC64_GOT_TPREL16_DS: {
    uint32_t regNo = read32<BE>(loc - offset) & 0x03e00000; // bits 6-10
    write32<BE>(loc - offset, 0x3c0d0000 | regNo);          // addis RegNo, r13
    relocateNoSym<BE>(ctx, l, loc, 0, R_PPC64_TPREL16_HA, val);
    break;
  }
  case R_PPC64_GOT_TPREL_PCREL34: {
    const uint64_t pldRT = readPrefixedInst<BE>(loc) & 0x0000000003e00000;
    // paddi RT(from pld), r13, symbol@tprel, 0
    writePrefixedInst<BE>(loc, 0x06000000380d0000 | pldRT);
    relocateNoSym<BE>(ctx, l, loc, 0, R_PPC64_TPREL34, val);
    break;
  }
  case R_PPC64_TLS: {
    const uintptr_t locAsInt = reinterpret_cast<uintptr_t>(loc);
    if (locAsInt % 4 < 2 && !checkRelaxRange(ctx, l, -int64_t(locAsInt % 4),
                                             locAsInt % 4 ? 3 : 4))
      break;
    if (locAsInt % 4 == 0) {
      uint32_t primaryOp = getPrimaryOpCode(read32<BE>(loc));
      if (primaryOp != 31)
        ErrAlways(ctx) << "unrecognized instruction for IE to LE R_PPC64_TLS";
      uint32_t secondaryOp = (read32<BE>(loc) & 0x000007fe) >> 1; // bits 21-30
      uint32_t dFormOp = getPPCDFormOp(secondaryOp);
      uint32_t finalReloc;
      if (dFormOp == 0) { // Expecting a DS-Form instruction.
        dFormOp = getPPCDSFormOp(secondaryOp);
        if (dFormOp == 0)
          ErrAlways(ctx) << "unrecognized instruction for IE to LE R_PPC64_TLS";
        finalReloc = R_PPC64_TPREL16_LO_DS;
      } else
        finalReloc = R_PPC64_TPREL16_LO;
      write32<BE>(loc, dFormOp | (read32<BE>(loc) & 0x03ff0000));
      relocateNoSym<BE>(ctx, l, loc, offset, finalReloc, val);
    } else if (locAsInt % 4 == 1) {
      // If the offset is not 4 byte aligned then we have a PCRel type reloc.
      // This version of the relocation is offset by one byte from the
      // instruction it references.
      uint32_t tlsInstr = read32<BE>(loc - 1);
      uint32_t primaryOp = getPrimaryOpCode(tlsInstr);
      if (primaryOp != 31)
        Err(ctx) << "unrecognized instruction for IE to LE R_PPC64_TLS";
      uint32_t secondaryOp = (tlsInstr & 0x000007FE) >> 1; // bits 21-30
      // The add is a special case and should be turned into a nop. The paddi
      // that comes before it will already have computed the address of the
      // symbol.
      if (secondaryOp == 266) {
        // Check if the add uses the same result register as the input register.
        uint32_t rt = (tlsInstr & 0x03E00000) >> 21; // bits 6-10
        uint32_t ra = (tlsInstr & 0x001F0000) >> 16; // bits 11-15
        if (ra == rt) {
          write32<BE>(loc - 1, NOP);
        } else {
          // mr rt, ra
          write32<BE>(loc - 1,
                      0x7C000378 | (rt << 16) | (ra << 21) | (ra << 11));
        }
      } else {
        uint32_t dFormOp = getPPCDFormOp(secondaryOp);
        if (dFormOp == 0) { // Expecting a DS-Form instruction.
          dFormOp = getPPCDSFormOp(secondaryOp);
          if (dFormOp == 0)
            Err(ctx) << "unrecognized instruction for IE to LE R_PPC64_TLS";
        }
        write32<BE>(loc - 1, (dFormOp | (tlsInstr & 0x03ff0000)));
      }
    } else {
      Err(ctx) << "R_PPC64_TLS must be either 4 byte aligned or one byte "
                  "offset from 4 byte aligned";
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
template <bool BE>
static void relaxTlsGdToIe(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                           uint64_t val) {
  switch (l.type) {
  case R_PPC64_GOT_TLSGD16_HA:
    // This is relaxed from addis rT, r2, sym@got@tlsgd@ha to
    //                      addis rT, r2, sym@got@tprel@ha.
    relocateNoSym<BE>(ctx, l, loc, 0, R_PPC64_GOT_TPREL16_HA, val);
    return;
  case R_PPC64_GOT_TLSGD16:
  case R_PPC64_GOT_TLSGD16_LO: {
    // Relax from addi  r3, rA, sym@got@tlsgd@l to
    //            ld r3, sym@got@tprel@l(rA)
    uint32_t ra = (readFromHalf16<BE>(loc) & (0x1f << 16));
    writeFromHalf16<BE>(loc, 0xe8600000 | ra);
    relocateNoSym<BE>(ctx, l, loc, 0, R_PPC64_GOT_TPREL16_LO_DS, val);
    return;
  }
  case R_PPC64_GOT_TLSGD_PCREL34: {
    // Relax from paddi r3, 0, sym@got@tlsgd@pcrel, 1 to
    //            pld r3, sym@got@tprel@pcrel
    writePrefixedInst<BE>(loc, 0x04100000e4600000);
    relocateNoSym<BE>(ctx, l, loc, 0, R_PPC64_GOT_TPREL_PCREL34, val);
    return;
  }
  case R_PPC64_TLSGD: {
    // PC Relative Relaxation:
    // Relax from bl __tls_get_addr@notoc(x@tlsgd) to
    //            nop
    // TOC Relaxation:
    // Relax from bl __tls_get_addr(x@tlsgd)
    //            nop
    // to
    //            nop
    //            add r3, r3, r13
    const uintptr_t locAsInt = reinterpret_cast<uintptr_t>(loc);
    if (locAsInt % 4 < 2 && !checkRelaxRange(ctx, l, -int64_t(locAsInt % 4),
                                             locAsInt % 4 ? 3 : 8))
      return;
    if (locAsInt % 4 == 0) {
      write32<BE>(loc, NOP);            // bl __tls_get_addr(sym@tlsgd) --> nop
      write32<BE>(loc + 4, 0x7c636a14); // nop --> add r3, r3, r13
    } else if (locAsInt % 4 == 1) {
      // bl __tls_get_addr(sym@tlsgd) --> add r3, r3, r13
      write32<BE>(loc - 1, 0x7c636a14);
    } else {
      Err(ctx) << "R_PPC64_TLSGD has unexpected byte alignment";
    }
    return;
  }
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
      switch (r.getType()) {
      case R_PPC64_TLSGD:
      case R_PPC64_TLSLD:
        hasMarker = true;
        break;
      case R_PPC64_GOT_TLSGD16:
      case R_PPC64_GOT_TLSGD16_HA:
      case R_PPC64_GOT_TLSGD16_HI:
      case R_PPC64_GOT_TLSGD16_LO:
      case R_PPC64_GOT_TLSLD16:
      case R_PPC64_GOT_TLSLD16_HA:
      case R_PPC64_GOT_TLSLD16_HI:
      case R_PPC64_GOT_TLSLD16_LO:
        hasGotGdLd = true;
        break;
      }
      if (hasMarker)
        break;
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

// The types that lld's scan passes to RelocScan::process, where
// -z ifunc-noplt turns a reference to an ifunc into a dynamic relocation.
static bool isIfuncNopltType(uint32_t type, bool shared) {
  switch (type) {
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
  case R_PPC64_ADDR64:
  case R_PPC64_GOT16:
  case R_PPC64_GOT16_DS:
  case R_PPC64_GOT16_HA:
  case R_PPC64_GOT16_HI:
  case R_PPC64_GOT16_LO:
  case R_PPC64_GOT16_LO_DS:
  case R_PPC64_GOT_PCREL34:
  case R_PPC64_TOC16:
  case R_PPC64_TOC16_DS:
  case R_PPC64_TOC16_HI:
  case R_PPC64_TOC16_LO:
  case R_PPC64_TOC16_HA:
  case R_PPC64_TOC16_LO_DS:
  case R_PPC64_TOC:
  case R_PPC64_REL14:
  case R_PPC64_REL24:
  case R_PPC64_REL24_NOTOC:
    return true;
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
    // -shared reports these instead.
    return !shared;
  default:
    return false;
  }
}

// Dyn is false if the output has no dynamic symbol table: every relocation is
// then a link-time constant, and nothing is classified or counted.
template <bool Dyn, class Implicit>
static void scan(Ctx &ctx, PPC64 &target, InputSection &sec,
                 ArrayRef<Elf_Rela> rels, Implicit implicit) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const bool shared = Dyn && ctx.arg.shared;
  const size_t n = rels.size();
  TlsGdLd tls;
  auto passIfunc = [=](uint32_t type, const Elf_Rela &) {
    return isIfuncNopltType(type, shared);
  };
  auto scanOne = [&](auto &dyn, size_t &i, const Elf_Rela &r, uint32_t type,
                     uint32_t symIdx, ScanSym s, bool ifunc, bool slow) {
    switch (type) {
    case R_PPC64_NONE:
      break;

      // Absolute relocations:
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
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow)
        dyn.process(RelGroup::Abs, DynRel::None, type, symIdx, r.r_offset);
      break;
    case R_PPC64_ADDR64:
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow)
        dyn.process(RelGroup::Abs, DynRel::Symbolic, type, symIdx, r.r_offset);
      break;

      // PC-relative relocations: a constant unless the symbol is preemptible
      // or absolute.
    case R_PPC64_REL16_LO:
    case R_PPC64_REL16_HA:
    case R_PPC64_REL16_HI:
    case R_PPC64_REL32:
    case R_PPC64_REL64:
    case R_PPC64_PCREL34:
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow && (s.preemptible || isAbsoluteSym(f, symIdx)))
        dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      break;

      // GOT-generating relocations:
    case R_PPC64_GOT16:
    case R_PPC64_GOT16_DS:
    case R_PPC64_GOT16_HA:
    case R_PPC64_GOT16_HI:
    case R_PPC64_GOT16_LO:
    case R_PPC64_GOT16_LO_DS:
      setSymFlags(f, symIdx, NEEDS_GOT);
      break;
    case R_PPC64_GOT_PCREL34:
      // A pld of a non-preemptible symbol becomes a paddi: no GOT entry.
      // NO_GOT_RELAX: the apply sees a canonical PLT entry as no ifunc.
      if (s.preemptible || ifunc || isAbsoluteOrTls(f, symIdx))
        setSymFlags(f, symIdx, NEEDS_GOT | NO_GOT_RELAX);
      else if (isRelaxableGotPc(ctx, sec, r.r_offset)) {
        if (!ctx.in.got->hasDeferredEntries.load(std::memory_order_relaxed))
          ctx.in.got->hasDeferredEntries.store(true, std::memory_order_relaxed);
      }
      else
        setSymFlags(f, symIdx, NEEDS_GOT);
      break;
    case R_PPC64_PCREL_OPT:
      if (isRelaxableGotPc(ctx, sec, r.r_offset)) {
        ctx.in.got->setGotOffRel();
        if (slow)
          dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      }
      break;

      // TOC-relative relocations:
    case R_PPC64_TOC16:
    case R_PPC64_TOC16_DS:
      f.ppc64SmallCodeModelTocRelocs = true;
      [[fallthrough]];
    case R_PPC64_TOC16_HI:
    case R_PPC64_TOC16_HA:
    case R_PPC64_TOC16_LO_DS:
      ctx.in.got->setGotOffRel();
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow)
        dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      break;
    case R_PPC64_TOC16_LO:
      // Record the TOC entry (.toc + addend) as not relaxable.
      if (const InputSection *toc = getTocSection(f, symIdx)) {
        std::lock_guard<std::mutex> lock(target.noTocRelaxMu);
        target.noTocRelax.insert({toc, r.r_addend});
      }
      ctx.in.got->setGotOffRel();
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow)
        dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      break;
    case R_PPC64_TOC:
      ctx.in.got->setGotOffRel();
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      // The TOC base depends on the load base: a relative relocation in PIC.
      if (slow) {
        if (s.preemptible)
          dyn.process(RelGroup::Abs, DynRel::Symbolic, type, symIdx,
                      r.r_offset);
        else
          dyn.processGotRelative(type, symIdx, r.r_offset, true);
      }
      break;

      // PLT-generating relocations: a call to a non-preemptible function
      // that is not an ifunc is direct.
    case R_PPC64_REL14:
    case R_PPC64_REL24:
    case R_PPC64_REL24_NOTOC:
      if (ifunc || s.preemptible)
        setSymFlags(f, symIdx, NEEDS_PLT);
      else if (slow && isAbsoluteSym(f, symIdx))
        dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      break;

      // TLS LE:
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
      if (shared) {
        reportTlsLeInShared(f, sec, type, symIdx, r.r_offset);
        break;
      }
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow)
        dyn.process(RelGroup::Abs, DynRel::None, type, symIdx, r.r_offset);
      break;

      // TLS IE: otherwise optimized to Local Exec.
    case R_PPC64_GOT_TPREL16_HA:
    case R_PPC64_GOT_TPREL16_LO_DS:
    case R_PPC64_GOT_TPREL16_DS:
    case R_PPC64_GOT_TPREL16_HI:
    case R_PPC64_GOT_TPREL_PCREL34:
      if (shared || s.preemptible)
        setSymFlags(f, symIdx, NEEDS_TLSIE);
      else if (type == R_PPC64_GOT_TPREL16_HI)
        reportNoTlsRelax(sec, r.r_offset, "unknown relocation for IE to LE");
      break;
    case R_PPC64_TLS:
      break;

      // TLS GD:
    case R_PPC64_GOT_TLSGD16:
    case R_PPC64_GOT_TLSGD16_HA:
    case R_PPC64_GOT_TLSGD16_HI:
    case R_PPC64_GOT_TLSGD16_LO:
    case R_PPC64_GOT_TLSGD_PCREL34:
      if (!tls.get(ctx, sec, rels, shared, true)) {
        setSymFlags(f, symIdx, NEEDS_TLSGD);
        break;
      }
      if (s.preemptible) // Optimized to Initial Exec.
        setSymFlags(f, symIdx, NEEDS_TLSIE);
      if (type == R_PPC64_GOT_TLSGD16_HI)
        reportNoTlsRelax(sec, r.r_offset,
                         s.preemptible ? "unsupported relocation for TLS GD "
                                         "to IE relaxation"
                                       : "unsupported relocation for TLS GD "
                                         "to LE relaxation");
      break;
    // bl __tls_get_addr(x@tlsgd) is relocated by R_PPC64_TLSGD and
    // R_PPC64_REL24. After optimization we no longer call __tls_get_addr
    // and should skip both relocations to avoid a false dependence on
    // __tls_get_addr being defined.
    case R_PPC64_TLSGD:
    case R_PPC64_TLSLD:
      if (i + 1 == n) {
        auto diag = Err(ctx);
        diag << "R_PPC64_TLSGD/R_PPC64_TLSLD may not be the last "
                "relocation";
        printLocation(diag, sec, f, symIdx, r.r_offset);
        break;
      }
      // A section with a marker relaxes unless -shared.
      if (shared)
        break;
      if (type == R_PPC64_TLSLD && s.preemptible)
        reportNoTlsRelax(sec, r.r_offset,
                         "unsupported relocation for TLS LD to LE relaxation");
      ++i; // skip REL24
      break;

      // TLS LD:
    case R_PPC64_GOT_TLSLD16:
    case R_PPC64_GOT_TLSLD16_HA:
    case R_PPC64_GOT_TLSLD16_HI:
    case R_PPC64_GOT_TLSLD16_LO:
    case R_PPC64_GOT_TLSLD_PCREL34:
      if (!tls.get(ctx, sec, rels, shared, true))
        ctx.needsTlsLd.store(true, std::memory_order_relaxed);
      else if (type == R_PPC64_GOT_TLSLD16 || type == R_PPC64_GOT_TLSLD16_HI)
        reportNoTlsRelax(sec, r.r_offset,
                         "unsupported relocation for TLS LD to LE relaxation");
      break;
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
      break;
    case R_PPC64_GOT_DTPREL16_HA:
    case R_PPC64_GOT_DTPREL16_LO_DS:
    case R_PPC64_GOT_DTPREL16_DS:
    case R_PPC64_GOT_DTPREL16_HI:
      setSymFlags(f, symIdx, NEEDS_GOT_DTPREL);
      break;

    default:
      reportUnknownRelocation(f, getErrorLoc(sec, r.r_offset), type, symIdx);
      break;
    }
  };
  scanRelocs<Dyn>(ctx, sec, rels, implicit, passIfunc, scanOne);
}

void PPC64::scanSection(InputSection &sec) {
  const bool dyn = ctx.hasDynsym || ctx.arg.zIfuncNoplt;
  invokeOnRelas(sec, [&](ArrayRef<Elf_Rela> rels, auto implicit) {
    dyn ? scan<true>(ctx, *this, sec, rels, implicit)
        : scan<false>(ctx, *this, sec, rels, implicit);
  });
}

// The plain relocations (TargetImpl.h).
template <bool BE> struct PPC64Plain {
  static constexpr bool gotPcIsPC = false, riscvExprs = false,
                        undefPCIsPlace = false, ehLocIsOutput = true;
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
    relocate<BE>(ctx, l, loc, val);
  }
  static void writeTombstone(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                             uint64_t val) {
    relocate<BE>(ctx, l, loc, val);
  }
};

void PPC64::scanEhSection(EhInputSection &sec) {
  // The byte order matters to neither classify nor the scan.
  if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
    scanEhPlain<true, PPC64Plain<false>>(ctx, sec);
  else
    scanEhPlain<false, PPC64Plain<false>>(ctx, sec);
}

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
template <bool BE>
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
    if (read32<BE>(loc) == NOP)
      return;

    // Patch a nop (0x60000000) to a ld.
    if (fx.thunk->archSpecificBit) {
      // gcc/gfortran 5.4, 6.3 and earlier versions do not add nop for
      // recursive calls even if the function is preemptible. This is not
      // wrong in the common case where the function is not preempted at
      // runtime. Just ignore.
      if ((offset + 8 > sec.size || read32<BE>(loc + 4) != NOP) &&
          fx.thunk->file != sec.file) {
        // Use substr(6) to remove the "__plt_" prefix.
        Err(ctx) << getErrorLoc(sec, offset) << "call to "
                 << StringRef(toStr(ctx, *fx.thunk)).substr(6)
                 << " lacks nop, can't restore toc";
        return;
      }
      // lld writes past the end of the section for a call that ends it.
      if (offset + 8 <= sec.size)
        write32<BE>(loc + 4, 0xe8410018); // ld %r2, 24(%r1)
    }
  }
  // lld's RE_PPC64_CALL to the thunk's symbol, whose addend is cleared.
  const SymRef dest{fx.thunk};
  redirectedDest = &dest;
  relocate<BE>(ctx, {sec, offset, type, uint32_t(-1)}, loc,
               getCallVA(ctx, fx.thunk->getVA(ctx), secAddr + offset,
                         fx.thunk->stOther));
  redirectedDest = nullptr;
}

template <bool Dyn, bool BE>
static void relocateImpl(Ctx &ctx, const PPC64 &target, InputSection &sec,
                         uint8_t *buf, ArrayRef<Elf_Rela> rels,
                         ArrayRef<BranchFixup> fixups) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const uint64_t secAddr = sec.getVA();
  const bool pic = Dyn && ctx.arg.isPic;
  const bool shared = Dyn && ctx.arg.shared;
  const bool ifuncNoplt = Dyn && ctx.arg.zIfuncNoplt;
  std::conditional_t<Dyn, DynRelWriter, NoDynRelWriter> dyn(ctx, sec);
  const uint64_t gotVA = ctx.in.got->getVA();
  TlsGdLd tls;
  uint64_t lastPPCRelaxedRelocOff = -1;
  for (size_t i = 0, n = rels.size(); i < n; ++i) {
    const Elf_Rela &r = rels[i];
    if (LLVM_UNLIKELY(!fixups.empty()) && fixups[0].relIdx == i) {
      relocateBranchToThunk<BE>(ctx, sec, secAddr, buf, fixups[0], r);
      fixups = fixups.slice(1);
      continue;
    }
    const uint32_t type = r.getType(), symIdx = r.getSymbol();
    const uint64_t offset = r.r_offset;
    uint8_t *loc = buf + offset;
    const uint64_t p = secAddr + offset;
    const int64_t a = r.r_addend;
    const RelocLoc l{sec, offset, type, symIdx};
    if (LLVM_UNLIKELY(ifuncNoplt) && isIfuncNopltType(type, shared) &&
        isIfuncSym(f, symIdx)) {
      // The place holds the addend under --apply-dynamic-relocs.
      if (dyn.relocateIfuncNoplt(type, symIdx, p, a) == DynPlace::Addend)
        relocate<BE>(ctx, l, loc, a);
      continue;
    }
    const bool preemptible = Dyn && isPreemptibleSym(f, symIdx);
    // Only then can a relocation be other than a link-time constant.
    const bool slow = Dyn && (preemptible || pic);
    uint64_t val;
    switch (type) {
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
      if (slow && dyn.relocate(RelGroup::Abs, DynRel::None, type, symIdx,
                               offset, p, a) == DynPlace::Skip)
        continue;
      val = getRelocSymVA(f, symIdx, a);
      break;
    case R_PPC64_ADDR64:
      if (slow) {
        DynPlace place = dyn.relocate(RelGroup::Abs, DynRel::Symbolic, type,
                                      symIdx, offset, p, a);
        if (place == DynPlace::Skip)
          continue;
        if (place == DynPlace::Addend) {
          write64<BE>(loc, a);
          continue;
        }
      }
      write64<BE>(loc, getRelocSymVA(f, symIdx, a));
      continue;

    case R_PPC64_REL16_LO:
    case R_PPC64_REL16_HA:
    case R_PPC64_REL16_HI:
    case R_PPC64_REL32:
    case R_PPC64_REL64:
    case R_PPC64_PCREL34:
      if (preemptible && dyn.relocate(RelGroup::Rel, DynRel::None, type, symIdx,
                                      offset, p, a) == DynPlace::Skip)
        continue;
      val = getRelocSymVA(f, symIdx, a) - p;
      break;

      // lld's R_GOT_OFF: relative to .got.
    case R_PPC64_GOT16:
    case R_PPC64_GOT16_DS:
    case R_PPC64_GOT16_HA:
    case R_PPC64_GOT16_HI:
    case R_PPC64_GOT16_LO:
    case R_PPC64_GOT16_LO_DS:
      val = getGotOffset(f, symIdx) + a;
      break;
    case R_PPC64_GOT_PCREL34:
      if (!(getSymFlags(f, symIdx) & NO_GOT_RELAX) &&
          isRelaxableGotPc(ctx, sec, offset)) {
        lastPPCRelaxedRelocOff = offset;
        relaxGot<BE>(ctx, l, loc, getRelocSymVA(f, symIdx, a) - p, a);
        continue;
      }
      val = getGotVA(f, symIdx) + a - p;
      break;
    case R_PPC64_PCREL_OPT:
      // R_PPC64_PCREL_OPT must appear immediately after R_PPC64_GOT_PCREL34
      // at the same offset. Only relax if the associated GOT_PCREL34 was
      // relaxed.
      if (offset == lastPPCRelaxedRelocOff)
        relaxGot<BE>(ctx, l, loc, 0, a);
      continue;

      // lld's R_GOTREL: relative to .got.
    case R_PPC64_TOC16_HA:
    case R_PPC64_TOC16_LO_DS:
      if (slow && dyn.relocate(RelGroup::Rel, DynRel::None, type, symIdx,
                               offset, p, a) == DynPlace::Skip)
        continue;
      if (ctx.arg.tocOptimize &&
          tryRelaxPPC64TocIndirection<BE>(ctx, target, l, f, a, loc))
        continue;
      val = getRelocSymVA(f, symIdx, a) - gotVA;
      break;
    case R_PPC64_TOC16:
    case R_PPC64_TOC16_DS:
    case R_PPC64_TOC16_HI:
    case R_PPC64_TOC16_LO:
      if (slow && dyn.relocate(RelGroup::Rel, DynRel::None, type, symIdx,
                               offset, p, a) == DynPlace::Skip)
        continue;
      val = getRelocSymVA(f, symIdx, a) - gotVA;
      break;
    case R_PPC64_TOC: {
      // lld adds the TOC base to the addend in its scan, before .got has an
      // address: 0x8000.
      const int64_t a2 = pic ? a + int64_t(ppc64TocOffset) : a;
      const uint64_t v = getPPC64TocBase(ctx) + a2;
      if (slow) {
        if (preemptible) {
          DynPlace place = dyn.relocate(RelGroup::Abs, DynRel::Symbolic, type,
                                        symIdx, offset, p, a2);
          if (place == DynPlace::Skip)
            continue;
          if (place == DynPlace::Addend) {
            write64<BE>(loc, a2);
            continue;
          }
        } else if (dyn.relocateGotRelative(offset, p, v, true) ==
                   DynPlace::Skip) {
          continue;
        }
      }
      write64<BE>(loc, v);
      continue;
    }

    case R_PPC64_REL14:
    case R_PPC64_REL24:
      // If this is a call to __tls_get_addr, it may be part of a TLS
      // sequence that has been relaxed and turned into a nop. In this
      // case, we don't want to handle it as a call.
      if (read32<BE>(loc) == NOP)
        continue;
      // A call through the PLT has a thunk; lld's RE_PPC64_CALL_PLT.
      if (LLVM_UNLIKELY(preemptible || isInIplt(f, symIdx)))
        val = getPltVA(f, symIdx) + a - p;
      else
        val = getCallVA(ctx, getRelocSymVA(f, symIdx, a), p,
                        getStOther(f, symIdx));
      break;
    case R_PPC64_REL24_NOTOC:
      if (LLVM_UNLIKELY(preemptible || isInIplt(f, symIdx)))
        val = getPltVA(f, symIdx) + a - p;
      else
        val = getRelocSymVA(f, symIdx, a) - p;
      break;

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
      // The scan reported an error.
      if (shared)
        continue;
      if (slow && dyn.relocate(RelGroup::Abs, DynRel::None, type, symIdx,
                               offset, p, a) == DynPlace::Skip)
        continue;
      val = getTpRel(f, symIdx, a);
      break;

    case R_PPC64_GOT_TPREL16_HA:
    case R_PPC64_GOT_TPREL16_LO_DS:
    case R_PPC64_GOT_TPREL16_DS:
    case R_PPC64_GOT_TPREL16_HI:
    case R_PPC64_GOT_TPREL_PCREL34:
      if (!shared && !preemptible) {
        relaxTlsIeToLe<BE>(ctx, l, loc, getTpRel(f, symIdx, a));
        continue;
      }
      val = type == R_PPC64_GOT_TPREL_PCREL34 ? getGotVA(f, symIdx) + a - p
                                              : getGotOffset(f, symIdx) + a;
      break;
    case R_PPC64_TLS:
      if (!shared && !preemptible)
        relaxTlsIeToLe<BE>(ctx, l, loc, getTpRel(f, symIdx, a));
      continue;

    case R_PPC64_GOT_TLSGD16:
    case R_PPC64_GOT_TLSGD16_HA:
    case R_PPC64_GOT_TLSGD16_HI:
    case R_PPC64_GOT_TLSGD16_LO:
    case R_PPC64_GOT_TLSGD_PCREL34: {
      const bool pcrel = type == R_PPC64_GOT_TLSGD_PCREL34;
      if (tls.get(ctx, sec, rels, shared, false)) {
        if (preemptible)
          relaxTlsGdToIe<BE>(ctx, l, loc,
                             pcrel ? getGotVA(f, symIdx) + a - p
                                   : getGotOffset(f, symIdx) + a);
        else
          relaxTlsGdToLe<BE>(ctx, l, loc, getTpRel(f, symIdx, a));
        continue;
      }
      val = gotVA + getAux(f, symIdx).tlsGdIdx * target.gotEntrySize + a -
            (pcrel ? p : gotVA);
      break;
    }
    case R_PPC64_TLSGD:
    case R_PPC64_TLSLD: {
      // Not the last (an error), and relaxed unless -shared: lld's record,
      // one byte further for the NOTOC call, and the call is skipped.
      if (i + 1 == n || shared)
        continue;
      const int64_t delta = rels[i + 1].getType() == R_PPC64_REL24_NOTOC;
      const RelocLoc ml{sec, offset + delta, type, symIdx};
      if (type == R_PPC64_TLSLD) {
        // A preemptible symbol: the scan reported it.
        if (!preemptible)
          relaxTlsLdToLe<BE>(ctx, ml, loc + delta);
      } else if (preemptible) {
        relaxTlsGdToIe<BE>(ctx, ml, loc + delta, 0);
      } else {
        relaxTlsGdToLe<BE>(ctx, ml, loc + delta, getTpRel(f, symIdx, a));
      }
      ++i;
      continue;
    }

    case R_PPC64_GOT_TLSLD16:
    case R_PPC64_GOT_TLSLD16_HA:
    case R_PPC64_GOT_TLSLD16_HI:
    case R_PPC64_GOT_TLSLD16_LO:
    case R_PPC64_GOT_TLSLD_PCREL34:
      if (tls.get(ctx, sec, rels, shared, false)) {
        relaxTlsLdToLe<BE>(ctx, l, loc);
        continue;
      }
      val = type == R_PPC64_GOT_TLSLD_PCREL34
                ? ctx.in.got->getTlsIndexVA() + a - p
                : ctx.in.got->tlsIndexOff + a;
      break;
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
      val = getRelocSymVA(f, symIdx, a);
      break;
      // lld's R_TLSLD_GOT_OFF: the symbol's GOT entry relative to .got.
    case R_PPC64_GOT_DTPREL16_HA:
    case R_PPC64_GOT_DTPREL16_LO_DS:
    case R_PPC64_GOT_DTPREL16_DS:
    case R_PPC64_GOT_DTPREL16_HI:
      val = getGotOffset(f, symIdx) + a;
      break;

    default:
      // R_PPC64_NONE, or a type the scan reported.
      continue;
    }
    relocate<BE>(ctx, l, loc, val);
  }
}

void PPC64::relocateAlloc(InputSection &sec, uint8_t *buf) {
  ArrayRef<Elf_Rela> rels = getRelas(sec);
  // Sorted by relocation index; empty for almost every section.
  ArrayRef<BranchFixup> fixups = getBranchFixups(ctx, sec);
  invokeOnByteOrder(ctx, [&](auto be) {
    if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
      relocateImpl<true, be>(ctx, *this, sec, buf, rels, fixups);
    else
      relocateImpl<false, be>(ctx, *this, sec, buf, rels, fixups);
  });
}

template <bool BE>
static void relocateNonAllocT(Ctx &ctx, InputSection &sec, uint8_t *buf) {
  // Only --icf leaves symbols of folded sections to look for.
  invokeOnRelas(sec, [&](ArrayRef<Elf_Rela> rels, auto implicit) {
    if (LLVM_UNLIKELY(ctx.arg.icf != ICFLevel::None))
      relocateNonAllocPlain<true, PPC64Plain<BE>>(ctx, sec, buf, rels,
                                                  implicit);
    else
      relocateNonAllocPlain<false, PPC64Plain<BE>>(ctx, sec, buf, rels,
                                                   implicit);
  });
}

void PPC64::relocateNonAlloc(InputSection &sec, uint8_t *buf) {
  invokeOnByteOrder(ctx,
                    [&](auto be) { relocateNonAllocT<be>(ctx, sec, buf); });
}

void PPC64::relocateEh(EhInputSection &sec, uint8_t *buf) {
  invokeOnByteOrder(ctx, [&](auto be) {
    if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
      relocateEhPlain<true, PPC64Plain<be>>(ctx, sec, buf);
    else
      relocateEhPlain<false, PPC64Plain<be>>(ctx, sec, buf);
  });
}

// lld's PPC64::getImplicitAddend; false if the type has no addend to read.
template <bool BE>
static bool readAddend(const uint8_t *buf, uint32_t type, int64_t &a) {
  switch (type) {
  case R_PPC64_NONE:
  case R_PPC64_GLOB_DAT:
  case R_PPC64_JMP_SLOT:
    a = 0;
    return true;
  case R_PPC64_REL32:
    a = SignExtend64(read32<BE>(buf), 32);
    return true;
  case R_PPC64_ADDR64:
  case R_PPC64_REL64:
  case R_PPC64_RELATIVE:
  case R_PPC64_IRELATIVE:
  case R_PPC64_DTPMOD64:
  case R_PPC64_DTPREL64:
  case R_PPC64_TPREL64:
    a = readE<uint64_t, BE>(buf);
    return true;
  default:
    return false;
  }
}

bool PPC64::readImplicitAddend(const uint8_t *buf, uint32_t type,
                               int64_t &a) const {
  return invokeOnByteOrder(
      ctx, [&](auto be) { return readAddend<be>(buf, type, a); });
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
  if (isInPlt(ctx, s))
    return true;

  // This check looks at the st_other bits of the callee with relocation
  // R_PPC64_REL14 or R_PPC64_REL24. If the value is 1, then the callee
  // clobbers the TOC and we need an R2 save stub.
  const uint8_t stOther = getStOther(s);
  if (type != R_PPC64_REL24_NOTOC && (stOther >> 5) == 1)
    return true;

  if (type == R_PPC64_REL24_NOTOC && (stOther >> 5) > 1)
    return true;

  // An undefined weak symbol not in a PLT does not need a thunk. If it is
  // hidden, its binding has been converted to local, so we just check
  // isUndefined() here. A undefined non-weak symbol has been errored.
  if (isUndefined(s))
    return false;

  // If the offset exceeds the range of the branch type then it will need
  // a range-extending thunk.
  // See the comment in getRelocTargetVA() about RE_PPC64_CALL.
  return !inBranchRange(
      type, branchAddr,
      getVA(ctx, s, a) + getPPC64GlobalEntryToLocalEntryOffset(ctx, stOther));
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
void PPC64::findOutOfRangeBranches(InputSection &sec,
                                   ArenaVec<uint32_t> &out) const {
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
    // -z ifunc-noplt passes a reference to an ifunc on to the dynamic loader.
    if (LLVM_UNLIKELY(ctx.arg.zIfuncNoplt) && isIfuncSym(f, symIdx))
      continue;
    const uint8_t stOther = getStOther(f, symIdx);
    if (isInPlt(ctx, getRelocSymRef(f, symIdx)) ||
        (type != R_PPC64_REL24_NOTOC ? stOther >> 5 == 1 : stOther >> 5 > 1) ||
        (!isUndefinedSym(f, symIdx) &&
         !inBranchRange(type, secAddr + r.r_offset,
                        getRelocSymVA(f, symIdx, r.r_addend) +
                            getPPC64GlobalEntryToLocalEntryOffset(ctx,
                                                                  stOther))))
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

static std::pair<const void *, int64_t> getEntryKey(const SymRef &sym,
                                                    int64_t addend) {
  if (sym.sym)
    return {sym.sym, addend};
  return {&sym.file->getELFSyms()[sym.symIdx], addend};
}

uint64_t PPC64LongBranchTargetSection::getEntryVA(const SymRef &sym,
                                                  int64_t addend) {
  auto it = entryIndex.find(getEntryKey(sym, addend));
  // An R2 save stub out of 34-bit range asks after the size is final, as lld.
  return getVA() + (it == entryIndex.end() ? entries.size() : it->second) * 8;
}

std::optional<uint32_t>
PPC64LongBranchTargetSection::addEntry(const SymRef &sym, int64_t addend) {
  auto res = entryIndex.try_emplace(getEntryKey(sym, addend), entries.size());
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
                 elf::getVA(ctx, sym, addend) +
                     getPPC64GlobalEntryToLocalEntryOffset(ctx,
                                                           getStOther(sym)));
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
