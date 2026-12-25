//===- PPC.cpp - port of lld/ELF/Arch/PPC.cpp -----------------------------===//

// 32-bit PowerPC, secure PLT ABI, both byte orders. The scan and the apply
// decide alike; values are sign-extended from 32 bits, as in lld.

#include "DynRelocs.h"
#include "DynamicSections.h"
#include "InputFiles.h"
#include "OutputSections.h"
#include "RelocRecord.h"
#include "Relocations.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include "Target.h"
#include "Thunks.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

// Undefine the macro predefined by GCC powerpc32.
#undef PPC

struct PPCRelocs;

namespace {
class PPC final : public RecordTarget<PPCRelocs> {
public:
  PPC(Ctx &);
  bool readImplicitAddend(const uint8_t *buf, uint32_t type,
                          int64_t &a) const override;
  // PltSection writes .glink through the header: the entries are its parts.
  void writePltHeader(uint8_t *buf) const override;
  void writeIplt(uint8_t *buf, const Symbol &sym,
                 uint64_t pltEntryAddr) const override;
  void writeGotPlt(uint8_t *buf, const Symbol &s) const override;
  bool needsThunk(uint32_t type, uint64_t branchAddr, const SymRef &s,
                  int64_t a) const override;
  uint32_t getThunkSectionSpacing() const override;
  bool inBranchRange(uint32_t type, uint64_t src, uint64_t dst) const override;
  void findOutOfRangeBranches(InputSection &sec, ArenaVec<uint32_t> &out,
                              bool &near) const override;
};

// Used to compute outSecOff of .got2 in each object file. This is needed to
// synthesize PLT entries for PPC32 Secure PLT ABI.
class Got2Section final : public SyntheticSection {
public:
  Got2Section(Ctx &ctx)
      : SyntheticSection(ctx, ".got2", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 4) {
  }
  bool isNeeded() const override;
  void finalizeContents() override;

  // lld's InputFile::ppc32Got2.
  DenseMap<const InputFile *, const InputSection *> fileGot2;
};
} // namespace

static uint16_t lo(uint32_t v) { return v; }
static uint16_t ha(uint32_t v) { return (v + 0x8000) >> 16; }

static uint32_t readFromHalf16(Ctx &ctx, const uint8_t *loc) {
  return read32(ctx, ctx.arg.isLE ? loc : loc - 2);
}

static void writeFromHalf16(Ctx &ctx, uint8_t *loc, uint32_t insn) {
  write32(ctx, ctx.arg.isLE ? loc : loc - 2, insn);
}

void elf::writePPC32PltCallStub(Ctx &ctx, uint8_t *buf, uint64_t p,
                                uint64_t gotPltVA, const InputFile *file,
                                std::optional<int64_t> addend) {
  if (!ctx.arg.isPic) {
    write32(ctx, buf + 0, 0x3d600000 | (gotPltVA + 0x8000) >> 16); // lis r11,ha
    write32(ctx, buf + 4, 0x816b0000 | (uint16_t)gotPltVA); // lwz r11,l(r11)
    write32(ctx, buf + 8, 0x7d6903a6);                      // mtctr r11
    write32(ctx, buf + 12, 0x4e800420);                     // bctr
    return;
  }
  uint32_t offset;
  uint32_t reg;
  uint64_t written = 0;
  if (!addend) {
    // We're a (position-independent) IPLT entry, so cannot assume anything
    // about what value the caller left in r30 as this could be an indirect
    // call.
    write32(ctx, buf + 0, 0x7c0802a6);  //    mflr r0
    write32(ctx, buf + 4, 0x429f0005);  //    bcl 20, 31, 1f
    write32(ctx, buf + 8, 0x7d6802a6);  // 1: mflr r11
    write32(ctx, buf + 12, 0x7c0803a6); //    mtlr r0
    offset = gotPltVA - p - 8;
    reg = 11;
    written = 16;
  } else if (*addend >= 0x8000) {
    // The stub loads an address relative to r30 (.got2+Addend). Addend is
    // almost always 0x8000. The address of .got2 is different in another object
    // file, so a stub cannot be shared.
    const InputSection *got2 = getPPC32Got2(ctx, file);
    const OutputSection *os = ctx.in.ppc32Got2->parent;
    reg = 30;
    offset = gotPltVA - ((os ? os->addr : 0) + (got2 ? got2->outSecOff : 0) +
                         *addend);
  } else {
    // The stub loads an address relative to _GLOBAL_OFFSET_TABLE_ (which is
    // currently the address of .got).
    reg = 30;
    offset = gotPltVA - ctx.in.got->getVA();
  }
  uint16_t ha = (offset + 0x8000) >> 16, l = (uint16_t)offset;
  if (ha == 0) {
    write32(ctx, buf + written + 0,
            0x81600000 | (reg << 16) | l);        // lwz r11,l(r[11|30])
    write32(ctx, buf + written + 4, 0x7d6903a6);  // mtctr r11
    write32(ctx, buf + written + 8, 0x4e800420);  // bctr
    write32(ctx, buf + written + 12, 0x60000000); // nop
  } else {
    write32(ctx, buf + written + 0,
            0x3d600000 | (reg << 16) | ha);          // addis r11,r[11|30],ha
    write32(ctx, buf + written + 4, 0x816b0000 | l); // lwz r11,l(r11)
    write32(ctx, buf + written + 8, 0x7d6903a6);     // mtctr r11
    write32(ctx, buf + written + 12, 0x4e800420);    // bctr
  }
}

static void writePPC32GlinkSection(Ctx &ctx, uint8_t *buf, size_t numEntries) {
  PltSection &plt = *ctx.in.plt;
  // Create canonical PLT entries for non-PIE code. Compilers don't generate
  // non-GOT-non-PLT relocations referencing external functions for -fpie/-fPIE.
  uint32_t glink = plt.getVA(); // VA of .glink
  if (!ctx.arg.isPic) {
    for (const Symbol *sym : plt.entries) {
      if (!sym->isDefined() || sym->section != &plt)
        continue;
      writePPC32PltCallStub(ctx, buf, glink, sym->getGotPltVA(ctx), nullptr, 0);
      buf += 16;
      glink += 16;
    }
  }

  // On PPC Secure PLT ABI, bl foo@plt jumps to a call stub, which loads an
  // absolute address from a specific .plt slot (usually called .got.plt on
  // other targets) and jumps there.
  //
  // a) With immediate binding (BIND_NOW), the .plt entry is resolved at load
  // time. The .glink section is not used.
  // b) With lazy binding, the .plt entry points to a `b PLTresolve`
  // instruction in .glink, filled in by PPC::writeGotPlt().

  // Write N `b PLTresolve` first.
  for (size_t i = 0; i != numEntries; ++i)
    write32(ctx, buf + 4 * i, 0x48000000 | 4 * (numEntries - i));
  buf += 4 * numEntries;

  // Then write PLTresolve(), which has two forms: PIC and non-PIC. PLTresolve()
  // computes the PLT index (by computing the distance from the landing b to
  // itself) and calls _dl_runtime_resolve() (in glibc).
  uint32_t got = ctx.in.got->getVA();
  const uint8_t *end = buf + 64;
  if (ctx.arg.isPic) {
    uint32_t afterBcl = 4 * plt.getNumEntries() + 12;
    uint32_t gotBcl = got + 4 - (glink + afterBcl);
    write32(ctx, buf + 0,
            0x3d6b0000 | ha(afterBcl)); // addis r11,r11,1f-glink@ha
    write32(ctx, buf + 4, 0x7c0802a6);  // mflr r0
    write32(ctx, buf + 8, 0x429f0005);  // bcl 20,30,.+4
    write32(ctx, buf + 12,
            0x396b0000 | lo(afterBcl)); // 1: addi r11,r11,1b-glink@l
    write32(ctx, buf + 16, 0x7d8802a6); // mflr r12
    write32(ctx, buf + 20, 0x7c0803a6); // mtlr r0
    write32(ctx, buf + 24, 0x7d6c5850); // sub r11,r11,r12
    write32(ctx, buf + 28, 0x3d8c0000 | ha(gotBcl)); // addis 12,12,GOT+4-1b@ha
    if (ha(gotBcl) == ha(gotBcl + 4)) {
      write32(ctx, buf + 32,
              0x800c0000 | lo(gotBcl)); // lwz r0,r12,GOT+4-1b@l(r12)
      write32(ctx, buf + 36,
              0x818c0000 | lo(gotBcl + 4)); // lwz r12,r12,GOT+8-1b@l(r12)
    } else {
      write32(ctx, buf + 32,
              0x840c0000 | lo(gotBcl));       // lwzu r0,r12,GOT+4-1b@l(r12)
      write32(ctx, buf + 36, 0x818c0000 | 4); // lwz r12,r12,4(r12)
    }
    write32(ctx, buf + 40, 0x7c0903a6); // mtctr 0
    write32(ctx, buf + 44, 0x7c0b5a14); // add r0,11,11
    write32(ctx, buf + 48, 0x7d605a14); // add r11,0,11
    write32(ctx, buf + 52, 0x4e800420); // bctr
    buf += 56;
  } else {
    write32(ctx, buf + 0, 0x3d800000 | ha(got + 4)); // lis     r12,GOT+4@ha
    write32(ctx, buf + 4, 0x3d6b0000 | ha(-glink)); // addis   r11,r11,-glink@ha
    if (ha(got + 4) == ha(got + 8))
      write32(ctx, buf + 8, 0x800c0000 | lo(got + 4)); // lwz r0,GOT+4@l(r12)
    else
      write32(ctx, buf + 8, 0x840c0000 | lo(got + 4)); // lwzu r0,GOT+4@l(r12)
    write32(ctx, buf + 12, 0x396b0000 | lo(-glink)); // addi    r11,r11,-glink@l
    write32(ctx, buf + 16, 0x7c0903a6);              // mtctr   r0
    write32(ctx, buf + 20, 0x7c0b5a14);              // add     r0,r11,r11
    if (ha(got + 4) == ha(got + 8))
      write32(ctx, buf + 24, 0x818c0000 | lo(got + 8)); // lwz r12,GOT+8@l(r12)
    else
      write32(ctx, buf + 24, 0x818c0000 | 4); // lwz r12,4(r12)
    write32(ctx, buf + 28, 0x7d605a14);       // add     r11,r0,r11
    write32(ctx, buf + 32, 0x4e800420);       // bctr
    buf += 36;
  }

  // Pad with nop. They should not be executed.
  for (; buf < end; buf += 4)
    write32(ctx, buf, 0x60000000);
}

PPC::PPC(Ctx &ctx) : RecordTarget(ctx) {
  copyRel = R_PPC_COPY;
  gotRel = R_PPC_GLOB_DAT;
  pltRel = R_PPC_JMP_SLOT;
  relativeRel = R_PPC_RELATIVE;
  iRelativeRel = R_PPC_IRELATIVE;
  symbolicRel = R_PPC_ADDR32;
  gotEntrySize = 4;
  gotHeaderEntriesNum = 3;
  gotPltHeaderEntriesNum = 0;
  pltHeaderSize = 0;
  pltEntrySize = 4;
  ipltEntrySize = ctx.arg.isPic ? 32 : 16;

  needsThunks = true;

  tlsModuleIndexRel = R_PPC_DTPMOD32;
  tlsOffsetRel = R_PPC_DTPREL32;
  tlsGotRel = R_PPC_TPREL32;
  // R_PPC_DTPREL32 writes the offset in the TLS block less 0x8000.
  gdOffsetBias = 0x8000;

  defaultMaxPageSize = 65536;
  defaultImageBase = 0x10000000;

  write32(ctx, trapInstr.data(), 0x7fe00008);
}

void PPC::writePltHeader(uint8_t *buf) const {
  writePPC32GlinkSection(ctx, buf, ctx.in.plt->getNumEntries());
}

void PPC::writeIplt(uint8_t *buf, const Symbol &sym,
                    uint64_t pltEntryAddr) const {
  // In -pie or -shared mode we can't rely on r30 for indirect calls, nor for
  // direct calls with a different TOC base to the resolver.
  writePPC32PltCallStub(ctx, buf, pltEntryAddr, sym.getGotPltVA(ctx), sym.file,
                        std::nullopt);
}

void PPC::writeGotPlt(uint8_t *buf, const Symbol &s) const {
  // Address of the symbol resolver stub in .glink .
  write32(ctx, buf,
          ctx.in.plt->getVA() + ctx.in.plt->headerSize + 4 * s.getPltIdx(ctx));
}

static bool isBranch(uint32_t type) {
  return type == R_PPC_LOCAL24PC || type == R_PPC_REL24 ||
         type == R_PPC_PLTREL24;
}

bool PPC::needsThunk(uint32_t type, uint64_t branchAddr, const SymRef &s,
                     int64_t a) const {
  if (!isBranch(type))
    return false;
  if (s.isInPlt(ctx))
    return true;
  if (Symbol *sym = s.global(); sym && sym->isUndefWeak())
    return false;
  return !PPC::inBranchRange(type, branchAddr, s.getVA(ctx, a));
}

uint32_t PPC::getThunkSectionSpacing() const { return 0x2000000; }

bool PPC::inBranchRange(uint32_t type, uint64_t src, uint64_t dst) const {
  uint64_t offset = dst - src;
  if (isBranch(type))
    return isInt<26>(offset);
  llvm_unreachable("unsupported relocation type used in branch");
}

void PPC::findOutOfRangeBranches(InputSection &sec, ArenaVec<uint32_t> &out,
                                 bool &near) const {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const uint64_t secAddr = sec.getVA();
  ArrayRef<Elf_Rela> rels = getRelas(sec);
  for (uint32_t i = 0, e = rels.size(); i < e; ++i) {
    const Elf_Rela &r = rels[i];
    const uint32_t type = r.getType(), symIdx = r.getSymbol();
    // The scan dropped the call of __tls_get_addr after a relaxed marker.
    if ((type == R_PPC_TLSGD || type == R_PPC_TLSLD) && !ctx.arg.shared) {
      ++i;
      continue;
    }
    if (!isBranch(type))
      continue;
    SymRef dest(f, symIdx);
    int64_t a = r.r_addend;
    // The scan clears the call stub bit of a direct R_PPC_PLTREL24.
    if (type == R_PPC_PLTREL24 && !dest.isInPlt(ctx))
      a &= ~0x8000;
    if (needsThunk(type, secAddr + r.r_offset, dest, a))
      out.push_back(i);
  }
}

// lld's PPC::getImplicitAddend; false if the type has no addend to read.
bool PPC::readImplicitAddend(const uint8_t *buf, uint32_t type,
                             int64_t &a) const {
  switch (type) {
  case R_PPC_NONE:
  case R_PPC_GLOB_DAT:
  case R_PPC_JMP_SLOT:
    a = 0;
    return true;
  case R_PPC_ADDR32:
  case R_PPC_REL32:
  case R_PPC_RELATIVE:
  case R_PPC_IRELATIVE:
  case R_PPC_DTPMOD32:
  case R_PPC_DTPREL32:
  case R_PPC_TPREL32:
    a = SignExtend64(read32(ctx, buf), 32);
    return true;
  }
  return false;
}

// lld's PPC::relocate without the TLS relaxations: writes `val` as the type of
// `l` does; false for a type that it cannot write.
static bool relocate(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val) {
  // The DTPREL types write the offset less 0x8000 as their ADDR counterparts.
  if (l.type >= R_PPC_DTPREL16 && l.type <= R_PPC_DTPREL32)
    val -= 0x8000;
  switch (l.type) {
  case R_PPC_DTPREL16:
    checkIntUInt(l, val, 16);
    write16(ctx, loc, val);
    return true;
  case R_PPC_GOT16:
  case R_PPC_TPREL16:
  case R_PPC_GOT_TLSGD16:
  case R_PPC_GOT_TLSLD16:
  case R_PPC_GOT_TPREL16:
    checkInt(l, val, 16);
    write16(ctx, loc, val);
    return true;
  case R_PPC_ADDR16_HA:
  case R_PPC_DTPREL16_HA:
  case R_PPC_REL16_HA:
  case R_PPC_TPREL16_HA:
    write16(ctx, loc, ha(val));
    return true;
  case R_PPC_ADDR16_HI:
  case R_PPC_DTPREL16_HI:
  case R_PPC_REL16_HI:
  case R_PPC_TPREL16_HI:
    write16(ctx, loc, val >> 16);
    return true;
  case R_PPC_ADDR16_LO:
  case R_PPC_DTPREL16_LO:
  case R_PPC_REL16_LO:
  case R_PPC_TPREL16_LO:
    write16(ctx, loc, val);
    return true;
  case R_PPC_ADDR32:
  case R_PPC_DTPREL32:
  case R_PPC_REL32:
    write32(ctx, loc, val);
    return true;
  case R_PPC_REL14:
  case R_PPC_ADDR24:
  case R_PPC_REL24:
  case R_PPC_LOCAL24PC:
  case R_PPC_PLTREL24: {
    const unsigned bits = l.type == R_PPC_REL14 ? 16 : 26;
    const uint32_t mask = (1 << bits) - 4;
    checkInt(l, val, bits);
    checkAlignment(l, val, 4);
    write32(ctx, loc, (read32(ctx, loc) & ~mask) | (val & mask));
    return true;
  }
  case R_PPC_TLSGD:
  case R_PPC_TLSLD:
  case R_PPC_TLS:
    return true;
  }
  return false;
}

static void relaxTlsGdToIe(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                           uint64_t val) {
  if (l.type == R_PPC_GOT_TLSGD16) {
    // addi rT, rA, x@got@tlsgd --> lwz rT, x@got@tprel(rA)
    uint32_t insn = readFromHalf16(ctx, loc);
    writeFromHalf16(ctx, loc, 0x80000000 | (insn & 0x03ff0000));
    relocate(ctx, {l.sec, l.offset, R_PPC_GOT_TPREL16, uint32_t(-1)}, loc,
             val);
  } else {
    // bl __tls_get_addr(x@tldgd) --> add r3, r3, r2
    write32(ctx, loc, 0x7c631214);
  }
}

static void relaxTlsGdToLe(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                           uint64_t val) {
  if (l.type == R_PPC_GOT_TLSGD16)
    // addi r3, r31, x@got@tlsgd --> addis r3, r2, x@tprel@ha
    writeFromHalf16(ctx, loc, 0x3c620000 | ha(val));
  else
    // bl __tls_get_addr(x@tldgd) --> add r3, r3, x@tprel@l
    write32(ctx, loc, 0x38630000 | lo(val));
}

static void relaxTlsLdToLe(Ctx &ctx, uint32_t type, uint8_t *loc) {
  if (type == R_PPC_GOT_TLSLD16)
    // addi r3, rA, x@got@tlsgd --> addis r3, r2, 0
    writeFromHalf16(ctx, loc, 0x3c620000);
  else
    // r3+x@dtprel computes r3+x-0x8000, while we want it to compute r3+x@tprel
    // = r3+x-0x7000, so add 4096 to r3.
    // bl __tls_get_addr(x@tlsld) --> addi r3, r3, 4096
    write32(ctx, loc, 0x38631000);
}

static void relaxTlsIeToLe(Ctx &ctx, uint32_t type, uint8_t *loc,
                           uint64_t val) {
  if (type == R_PPC_GOT_TPREL16) {
    // lwz rT, x@got@tprel(rA) --> addis rT, r2, x@tprel@ha
    uint32_t rt = readFromHalf16(ctx, loc) & 0x03e00000;
    writeFromHalf16(ctx, loc, 0x3c020000 | rt | ha(val));
    return;
  }
  uint32_t insn = read32(ctx, loc);
  if (insn >> 26 != 31)
    ErrAlways(ctx) << "unrecognized instruction for IE to LE R_PPC_TLS";
  // addi rT, rT, x@tls --> addi rT, rT, x@tprel@l
  unsigned secondaryOp = (read32(ctx, loc) & 0x000007fe) >> 1;
  uint32_t dFormOp = getPPCDFormOp(secondaryOp);
  if (dFormOp == 0)
    ErrAlways(ctx) << "unrecognized instruction for IE to LE R_PPC_TLS";
  write32(ctx, loc, (dFormOp | (insn & 0x03ff0000) | lo(val)));
}

struct PPCRelocs : RecordBase<PPCRelocs> {
  static constexpr bool undefPCIsPlace = true, undefPCIsZero = true;

  LLVM_ATTRIBUTE_ALWAYS_INLINE static RelocRecord
  getRecord(Ctx &ctx, uint32_t type, const uint8_t *, uint64_t,
            bool preemptible) {
    const bool shared = ctx.arg.shared;
    switch (type) {
    case R_PPC_NONE:
      return RelExpr::None;
    case R_PPC_ADDR16_HA:
    case R_PPC_ADDR16_HI:
    case R_PPC_ADDR16_LO:
    case R_PPC_ADDR24:
    case R_PPC_ADDR32:
      return RelExpr::Abs;
    case R_PPC_REL14:
    case R_PPC_REL32:
    case R_PPC_REL16_LO:
    case R_PPC_REL16_HI:
    case R_PPC_REL16_HA:
      return RelExpr::PC;
    case R_PPC_GOT16:
      return {RelExpr::GotOff, NEEDS_GOT};
    case R_PPC_PLTREL24:
      return {RelExpr::Ppc32PltRel, 0, RecGotBase};
    case R_PPC_LOCAL24PC:
    case R_PPC_REL24:
      return RelExpr::PltPC;

    case R_PPC_TPREL16:
    case R_PPC_TPREL16_HA:
    case R_PPC_TPREL16_LO:
    case R_PPC_TPREL16_HI:
      return RelExpr::TpRel;
    case R_PPC_GOT_TPREL16:
      if (shared || preemptible)
        return {RelExpr::GotOff, NEEDS_TLSIE};
      return {RelExpr::TpRel, 0, RecRelax};
    case R_PPC_TLS:
      if (shared || preemptible)
        return RelExpr::None;
      return {RelExpr::TpRel, 0, RecRelax};
    case R_PPC_GOT_TLSGD16:
      if (shared)
        return {RelExpr::TlsGd, NEEDS_TLSGD};
      if (preemptible)
        return {RelExpr::GotOff, NEEDS_TLSIE, RecRelax};
      return {RelExpr::TpRel, 0, RecRelax};
    case R_PPC_TLSGD:
    case R_PPC_TLSLD:
      if (shared)
        return RelExpr::None;
      return {type == R_PPC_TLSLD || preemptible ? RelExpr::None
                                                 : RelExpr::TpRel,
              0, RecRelaxCall};
    case R_PPC_GOT_TLSLD16:
      if (shared)
        return RelExpr::TlsLd;
      return {RelExpr::None, 0, RecRelax};
    case R_PPC_DTPREL16:
    case R_PPC_DTPREL16_HA:
    case R_PPC_DTPREL16_HI:
    case R_PPC_DTPREL16_LO:
    case R_PPC_DTPREL32:
      return {RelExpr::Abs, 0, RecConstant};
    }
    return RelExpr::Unknown;
  }
  static DynRel getDynRel(Ctx &, uint32_t type) {
    return type == R_PPC_ADDR32 ? DynRel::Symbolic : DynRel::None;
  }
  static uint64_t getUndefPCRel(uint32_t, int64_t, uint64_t) { return 0; }

  static bool relocate(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                       uint64_t val) {
    return ::relocate(ctx, l, loc, val);
  }
  static void relaxTls(Ctx &ctx, const RelocLoc &l, uint8_t *loc, RelExpr expr,
                       uint64_t val) {
    if (l.type == R_PPC_GOT_TPREL16 || l.type == R_PPC_TLS)
      relaxTlsIeToLe(ctx, l.type, loc, val);
    else if (l.type == R_PPC_GOT_TLSLD16 || l.type == R_PPC_TLSLD)
      relaxTlsLdToLe(ctx, l.type, loc);
    else if (expr == RelExpr::TpRel)
      relaxTlsGdToLe(ctx, l, loc, val);
    else
      relaxTlsGdToIe(ctx, l, loc, val);
  }
  // lld's R_PC to the thunk's symbol, the addend cleared.
  static void relocateFixup(Ctx &ctx, const InputSection &sec, uint8_t *buf,
                            const BranchFixup &fx, const Elf_Rela *r) {
    const uint64_t offset = r->r_offset;
    SymRef thunk(fx.thunk);
    redirectedDest = &thunk;
    ::relocate(ctx, {sec, offset, r->getType(), r->getSymbol()}, buf + offset,
               SignExtend64(fx.thunk->getVA(ctx) - (sec.getVA() + offset), 32));
    redirectedDest = nullptr;
  }

  // Of .eh_frame and non-SHF_ALLOC sections (TargetImpl.h): lld's getRelExpr
  // knows only these.
  static PlainRel classify(uint32_t type) {
    switch (type) {
    case R_PPC_NONE:
      return {PlainExpr::None};
    case R_PPC_ADDR32:
      return {PlainExpr::Abs, DynRel::Symbolic};
    case R_PPC_DTPREL32:
      return {PlainExpr::Abs, DynRel::None};
    case R_PPC_REL32:
      return {PlainExpr::PC, DynRel::None};
    }
    return {PlainExpr::Invalid};
  }
};

void elf::setPPCTargetInfo(Ctx &ctx) { ctx.target.reset(new PPC(ctx)); }

bool Got2Section::isNeeded() const {
  if (!parent)
    return false;
  for (const LayoutCommand &cmd : parent->commands)
    if (cmd.isInput())
      for (const InputSection *isec : cmd.sections)
        if (isec != this)
          return true;
  return false;
}

void Got2Section::finalizeContents() {
  // PPC32 may create multiple GOT sections for -fPIC/-fPIE, one per file in
  // .got2 . This function computes outSecOff of each .got2 to be used in
  // PPC32PltCallStub::writeTo(). The purpose of this empty synthetic section is
  // to collect input sections named ".got2".
  for (const LayoutCommand &cmd : parent->commands)
    if (cmd.isInput())
      for (const InputSection *isec : cmd.sections)
        // isec->file may be nullptr for MergeSyntheticSection.
        if (isec != this && isec->file)
          fileGot2[isec->file] = isec;
}

SyntheticSection *elf::createPPC32Got2Section(Ctx &ctx) {
  return make<Got2Section>(ctx);
}

const InputSection *elf::getPPC32Got2(Ctx &ctx, const InputFile *file) {
  auto &got2 = *static_cast<Got2Section *>(ctx.in.ppc32Got2);
  return got2.fileGot2.lookup(file);
}
