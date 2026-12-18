//===- PPC.cpp - port of lld/ELF/Arch/PPC.cpp -----------------------------===//

// 32-bit PowerPC, secure PLT ABI, both byte orders. The scan and the apply
// decide alike; values are sign-extended from 32 bits, as in lld.

#include "DynRelocs.h"
#include "DynamicSections.h"
#include "InputFiles.h"
#include "OutputSections.h"
#include "Relocations.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include "Target.h"
#include "TargetImpl.h"
#include "Thunks.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

// Undefine the macro predefined by GCC powerpc32.
#undef PPC

namespace {
class PPC final : public TargetInfo {
public:
  PPC(Ctx &);
  void scanSection(InputSection &sec) override;
  void scanEhSection(EhInputSection &sec) override;
  void relocateAlloc(InputSection &sec, uint8_t *buf) override;
  void relocateAlloc(InputSection &sec, uint8_t *buf,
                     ArrayRef<Elf_Rela> relas) override;
  void relocateNonAlloc(InputSection &sec, uint8_t *buf) override;
  void relocateEh(EhInputSection &sec, uint8_t *buf) override;
  bool readImplicitAddend(const uint8_t *buf, uint32_t type,
                          int64_t &a) const override;
  void relocateAbs(const RelocLoc &l, uint8_t *loc,
                   uint64_t val) const override;
  // PltSection writes .glink through the header: the entries are its parts.
  void writePltHeader(uint8_t *buf) const override;
  void writeIplt(uint8_t *buf, const Symbol &sym,
                 uint64_t pltEntryAddr) const override;
  void writeGotPlt(uint8_t *buf, const Symbol &s) const override;
  bool needsThunk(uint32_t type, uint64_t branchAddr, const SymRef &s,
                  int64_t a) const override;
  uint32_t getThunkSectionSpacing() const override;
  bool inBranchRange(uint32_t type, uint64_t src, uint64_t dst) const override;
  void findOutOfRangeBranches(InputSection &sec,
                              ArenaVec<uint32_t> &out) const override;
};

// Used to compute outSecOff of .got2 in each object file. This is needed to
// synthesize PLT entries for PPC32 Secure PLT ABI.
class Got2Section final : public SyntheticSection {
public:
  Got2Section(Ctx &ctx)
      : SyntheticSection(ctx, ".got2", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 4) {
  }
  bool isNeeded() const override;
  void writeTo(uint8_t *, size_t) override {}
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

// Truncates to 32 bits and sign-extends, as lld does to every value.
static uint64_t sext32(uint64_t v) { return SignExtend64(v, 32); }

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

PPC::PPC(Ctx &ctx) : TargetInfo(ctx) {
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
  if (isInPlt(ctx, s))
    return true;
  if (s.sym && s.sym->isUndefWeak())
    return false;
  return !PPC::inBranchRange(type, branchAddr, getVA(ctx, s, a));
}

uint32_t PPC::getThunkSectionSpacing() const { return 0x2000000; }

bool PPC::inBranchRange(uint32_t type, uint64_t src, uint64_t dst) const {
  uint64_t offset = dst - src;
  if (isBranch(type))
    return isInt<26>(offset);
  llvm_unreachable("unsupported relocation type used in branch");
}

void PPC::findOutOfRangeBranches(InputSection &sec,
                                 ArenaVec<uint32_t> &out) const {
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
    SymRef dest = getRelocSymRef(f, symIdx);
    int64_t a = r.r_addend;
    // The scan clears the call stub bit of a direct R_PPC_PLTREL24.
    if (type == R_PPC_PLTREL24 && !isInPlt(ctx, dest))
      a &= ~0x8000;
    if (needsThunk(type, secAddr + r.r_offset, dest, a) &&
        !(ctx.arg.zIfuncNoplt && isIfuncSym(f, symIdx)))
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

// The relocation types that lld's process() sees: -z ifunc-noplt turns a
// reference to an ifunc into a dynamic relocation.
static bool isIfuncNopltType(uint32_t type, bool shared) {
  switch (type) {
  case R_PPC_ADDR16_HA:
  case R_PPC_ADDR16_HI:
  case R_PPC_ADDR16_LO:
  case R_PPC_ADDR24:
  case R_PPC_ADDR32:
  case R_PPC_GOT16:
  case R_PPC_LOCAL24PC:
  case R_PPC_REL24:
  case R_PPC_PLTREL24:
    return true;
  case R_PPC_TPREL16:
  case R_PPC_TPREL16_HA:
  case R_PPC_TPREL16_LO:
  case R_PPC_TPREL16_HI:
    // -shared reports these instead.
    return !shared;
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
  auto passIfunc = [&](uint32_t type, const Elf_Rela &) {
    if (!isIfuncNopltType(type, shared))
      return false;
    if (type == R_PPC_PLTREL24)
      ctx.in.got->setGotOffRel();
    return true;
  };
  // lld's process(): R_ABS, R_TPREL and the other expressions it decides
  // alone.
  auto process = [&](auto &dyn, const Elf_Rela &r, uint32_t type,
                     uint32_t symIdx, bool ifunc, bool slow, RelGroup g,
                     DynRel rel) {
    if (ifunc)
      setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
    if (slow)
      dyn.process(g, rel, type, symIdx, r.r_offset);
  };
  auto scanOne = [&](auto &dyn, size_t &i, const Elf_Rela &r, uint32_t type,
                     uint32_t symIdx, ScanSym s, bool ifunc, bool slow) {
    switch (type) {
    case R_PPC_NONE:
      break;
      // Absolute relocations:
    case R_PPC_ADDR16_HA:
    case R_PPC_ADDR16_HI:
    case R_PPC_ADDR16_LO:
    case R_PPC_ADDR24:
      process(dyn, r, type, symIdx, ifunc, slow, RelGroup::Abs, DynRel::None);
      break;
    case R_PPC_ADDR32:
      process(dyn, r, type, symIdx, ifunc, slow, RelGroup::Abs,
              DynRel::Symbolic);
      break;

      // PC-relative relocations (lld's processR_PC):
    case R_PPC_REL14:
    case R_PPC_REL32:
    case R_PPC_REL16_LO:
    case R_PPC_REL16_HI:
    case R_PPC_REL16_HA:
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow && (s.preemptible || isAbsoluteSym(f, symIdx)))
        dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      break;

      // GOT-generating relocation:
    case R_PPC_GOT16:
      setSymFlags(f, symIdx, NEEDS_GOT);
      break;

      // PLT-generating relocations (lld's processR_PLT_PC): a call to a
      // non-preemptible function that is not an ifunc is direct.
    case R_PPC_PLTREL24:
      ctx.in.got->setGotOffRel();
      [[fallthrough]];
    case R_PPC_LOCAL24PC:
    case R_PPC_REL24:
      if (ifunc || s.preemptible)
        setSymFlags(f, symIdx, NEEDS_PLT);
      else if (slow && isAbsoluteSym(f, symIdx))
        dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      break;

      // TLS LE:
    case R_PPC_TPREL16:
    case R_PPC_TPREL16_HA:
    case R_PPC_TPREL16_LO:
    case R_PPC_TPREL16_HI:
      if (shared) {
        reportTlsLeInShared(f, sec, type, symIdx, r.r_offset);
        break;
      }
      process(dyn, r, type, symIdx, ifunc, slow, RelGroup::Abs, DynRel::None);
      break;

      // TLS IE (otherwise optimized to Local Exec):
    case R_PPC_GOT_TPREL16:
      if (shared || s.preemptible)
        setSymFlags(f, symIdx, NEEDS_TLSIE);
      break;
    case R_PPC_TLS:
      break;

      // TLS GD:
    case R_PPC_GOT_TLSGD16:
      if (shared)
        setSymFlags(f, symIdx, NEEDS_TLSGD);
      else if (s.preemptible)
        setSymFlags(f, symIdx, NEEDS_TLSIE);
      break;
    case R_PPC_TLSGD:
    case R_PPC_TLSLD:
      if (!shared)
        ++i; // Skip REL24
      break;

      // TLS LD:
    case R_PPC_GOT_TLSLD16:
      if (shared)
        ctx.needsTlsLd.store(true, std::memory_order_relaxed);
      break;
    case R_PPC_DTPREL16:
    case R_PPC_DTPREL16_HA:
    case R_PPC_DTPREL16_HI:
    case R_PPC_DTPREL16_LO:
    case R_PPC_DTPREL32:
      break;

    default:
      reportUnknownRelocation(f, getErrorLoc(sec, r.r_offset), type, symIdx);
      break;
    }
  };
  scanRelocs<Dyn>(ctx, sec, rels, implicit, passIfunc, scanOne);
}

void PPC::scanSection(InputSection &sec) {
  const bool dyn = ctx.hasDynsym || ctx.arg.zIfuncNoplt;
  invokeOnRelas(sec, [&](ArrayRef<Elf_Rela> rels, auto implicit) {
    dyn ? scan<true>(ctx, sec, rels, implicit)
        : scan<false>(ctx, sec, rels, implicit);
  });
}

// lld's PPC::relocate without the TLS relaxations: writes `val` as the type of
// `l` does; false for a type that it cannot write.
static bool relocate(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val) {
  uint32_t type = l.type;
  // The DTPREL types write the offset less 0x8000 as their ADDR counterparts.
  switch (type) {
  case R_PPC_DTPREL16:
    type = R_PPC_ADDR16;
    val -= 0x8000;
    break;
  case R_PPC_DTPREL16_HA:
    type = R_PPC_ADDR16_HA;
    val -= 0x8000;
    break;
  case R_PPC_DTPREL16_HI:
    type = R_PPC_ADDR16_HI;
    val -= 0x8000;
    break;
  case R_PPC_DTPREL16_LO:
    type = R_PPC_ADDR16_LO;
    val -= 0x8000;
    break;
  case R_PPC_DTPREL32:
    type = R_PPC_ADDR32;
    val -= 0x8000;
    break;
  }
  switch (type) {
  case R_PPC_ADDR16:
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
  case R_PPC_GOT_TLSGD16_HA:
  case R_PPC_GOT_TLSLD16_HA:
  case R_PPC_GOT_TPREL16_HA:
  case R_PPC_REL16_HA:
  case R_PPC_TPREL16_HA:
    write16(ctx, loc, ha(val));
    return true;
  case R_PPC_ADDR16_HI:
  case R_PPC_GOT_TLSGD16_HI:
  case R_PPC_GOT_TLSLD16_HI:
  case R_PPC_GOT_TPREL16_HI:
  case R_PPC_REL16_HI:
  case R_PPC_TPREL16_HI:
    write16(ctx, loc, val >> 16);
    return true;
  case R_PPC_ADDR16_LO:
  case R_PPC_GOT_TLSGD16_LO:
  case R_PPC_GOT_TLSLD16_LO:
  case R_PPC_GOT_TPREL16_LO:
  case R_PPC_REL16_LO:
  case R_PPC_TPREL16_LO:
    write16(ctx, loc, val);
    return true;
  case R_PPC_ADDR32:
  case R_PPC_REL32:
    write32(ctx, loc, val);
    return true;
  case R_PPC_REL14: {
    uint32_t mask = 0x0000FFFC;
    checkInt(l, val, 16);
    checkAlignment(l, val, 4);
    write32(ctx, loc, (read32(ctx, loc) & ~mask) | (val & mask));
    return true;
  }
  case R_PPC_ADDR24:
  case R_PPC_REL24:
  case R_PPC_LOCAL24PC:
  case R_PPC_PLTREL24: {
    uint32_t mask = 0x03FFFFFC;
    checkInt(l, val, 26);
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

void PPC::relocateAbs(const RelocLoc &l, uint8_t *loc, uint64_t val) const {
  // Undefined in lld: -r with a REL type that has an addend to read only.
  if (!relocate(ctx, l, loc, sext32(val)))
    reportUnknownRelocation(l);
}

// The plain relocations (TargetImpl.h): lld's getRelExpr knows only these.
struct PPCPlain {
  static constexpr bool gotPcIsPC = false, riscvExprs = false,
                        undefPCIsPlace = true, undefPCIsZero = true,
                        ehLocIsOutput = false;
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
  static void write(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val) {
    relocate(ctx, l, loc, sext32(val));
  }
  static void writeTombstone(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                             uint64_t val) {
    relocate(ctx, l, loc, sext32(val));
  }
};

void PPC::scanEhSection(EhInputSection &sec) {
  if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
    scanEhPlain<true, PPCPlain>(ctx, sec);
  else
    scanEhPlain<false, PPCPlain>(ctx, sec);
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
  if (dFormOp == 0) { // Expecting a DS-Form instruction.
    dFormOp = getPPCDSFormOp(secondaryOp);
    if (dFormOp == 0)
      ErrAlways(ctx) << "unrecognized instruction for IE to LE R_PPC_TLS";
  }
  write32(ctx, loc, (dFormOp | (insn & 0x03ff0000) | lo(val)));
}

// lld's R_PC: S + A - P, and 0 for an undefined (weak) symbol.
static uint64_t getPCRel(const ObjFile &f, uint32_t symIdx, int64_t a,
                         uint64_t p) {
  if (LLVM_UNLIKELY(isUndefinedSym(f, symIdx)))
    return 0;
  return getRelocSymVA(f, symIdx, a) - p;
}

template <bool Dyn>
static void relocateImpl(Ctx &ctx, InputSection &sec, uint8_t *buf,
                         ArrayRef<Elf_Rela> rels) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const uint64_t secAddr = sec.getVA();
  const bool shared = Dyn && ctx.arg.shared;
  const bool pic = Dyn && ctx.arg.isPic;
  const bool ifuncNoplt = Dyn && ctx.arg.zIfuncNoplt;
  std::conditional_t<Dyn, DynRelWriter, NoDynRelWriter> dyn(ctx, sec);
  // The branches to thunks, sorted by relocation index.
  ArrayRef<BranchFixup> fixups = getBranchFixups(ctx, sec);
  for (size_t i = 0, e = rels.size(); i < e; ++i) {
    const Elf_Rela &r = rels[i];
    const uint32_t type = r.getType(), symIdx = r.getSymbol();
    const uint64_t offset = r.r_offset;
    uint8_t *loc = buf + offset;
    const uint64_t p = secAddr + offset;
    const int64_t a = r.r_addend;
    const RelocLoc l{sec, offset, type, symIdx};
    if (LLVM_UNLIKELY(!fixups.empty()) && fixups[0].relIdx == i) {
      // lld's R_PC to the thunk's symbol, the addend cleared.
      SymRef thunk{fixups[0].thunk};
      redirectedDest = &thunk;
      relocate(ctx, l, loc, sext32(fixups[0].thunk->getVA(ctx) - p));
      redirectedDest = nullptr;
      fixups = fixups.slice(1);
      continue;
    }
    if (LLVM_UNLIKELY(ifuncNoplt) && isIfuncNopltType(type, shared) &&
        isIfuncSym(f, symIdx)) {
      // The place holds the addend under --apply-dynamic-relocs.
      if (dyn.relocateIfuncNoplt(type, symIdx, p, a) == DynPlace::Addend)
        relocate(ctx, l, loc, sext32(a));
      continue;
    }
    const bool preemptible = Dyn && isPreemptibleSym(f, symIdx);
    // Only then can a relocation be other than a link-time constant.
    const bool slow = Dyn && (preemptible || pic);
    // The dynamic relocation of lld's processAux, if any; false if the place
    // keeps what it has.
    auto viaDyn = [&](RelGroup g, DynRel rel, uint64_t &val) {
      if (!slow)
        return true;
      DynPlace place = dyn.relocate(g, rel, type, symIdx, offset, p, a);
      if (place == DynPlace::Skip)
        return false;
      if (place == DynPlace::Addend)
        val = a;
      return true;
    };
    uint64_t val;
    switch (type) {
    case R_PPC_ADDR16_HA:
    case R_PPC_ADDR16_HI:
    case R_PPC_ADDR16_LO:
    case R_PPC_ADDR24:
      val = getRelocSymVA(f, symIdx, a);
      if (!viaDyn(RelGroup::Abs, DynRel::None, val))
        continue;
      break;
    case R_PPC_ADDR32:
      val = getRelocSymVA(f, symIdx, a);
      if (!viaDyn(RelGroup::Abs, DynRel::Symbolic, val))
        continue;
      break;

    case R_PPC_REL14:
    case R_PPC_REL32:
    case R_PPC_REL16_LO:
    case R_PPC_REL16_HI:
    case R_PPC_REL16_HA:
      val = getPCRel(f, symIdx, a, p);
      if (preemptible && !viaDyn(RelGroup::Rel, DynRel::None, val))
        continue;
      break;

    case R_PPC_GOT16:
      val = getAux(f, symIdx).gotIdx * ctx.target->gotEntrySize + a;
      break;

    case R_PPC_LOCAL24PC:
    case R_PPC_REL24:
    case R_PPC_PLTREL24:
      if (LLVM_UNLIKELY(preemptible || isInIplt(f, symIdx))) {
        // R_PPC_PLTREL24's addend tells what r30 holds, not the destination.
        val = getPltVA(f, symIdx) + (type == R_PPC_PLTREL24 ? 0 : a) - p;
        break;
      }
      // The 0x8000 bit of r_addend selects call stub type; mask it for direct
      // calls.
      val = getPCRel(f, symIdx, type == R_PPC_PLTREL24 ? a & ~0x8000 : a, p);
      break;

    case R_PPC_TPREL16:
    case R_PPC_TPREL16_HA:
    case R_PPC_TPREL16_LO:
    case R_PPC_TPREL16_HI:
      // The scan reported an error.
      if (shared)
        continue;
      val = getTpRel(f, symIdx, a);
      if (!viaDyn(RelGroup::Abs, DynRel::None, val))
        continue;
      break;

    case R_PPC_GOT_TPREL16:
      if (!shared && !preemptible) {
        relaxTlsIeToLe(ctx, type, loc, sext32(getTpRel(f, symIdx, a)));
        continue;
      }
      val = getAux(f, symIdx).gotIdx * ctx.target->gotEntrySize + a;
      break;
    case R_PPC_TLS:
      if (!shared && !preemptible)
        relaxTlsIeToLe(ctx, type, loc, sext32(getTpRel(f, symIdx, a)));
      continue;

    case R_PPC_GOT_TLSGD16:
      if (shared) {
        val = getAux(f, symIdx).tlsGdIdx * ctx.target->gotEntrySize + a;
        break;
      }
      if (preemptible)
        relaxTlsGdToIe(
            ctx, l, loc,
            sext32(getAux(f, symIdx).gotIdx * ctx.target->gotEntrySize + a));
      else
        relaxTlsGdToLe(ctx, l, loc, sext32(getTpRel(f, symIdx, a)));
      continue;
    case R_PPC_TLSGD:
      if (!shared) {
        if (preemptible)
          relaxTlsGdToIe(ctx, l, loc, 0);
        else
          relaxTlsGdToLe(ctx, l, loc, sext32(getTpRel(f, symIdx, a)));
        ++i; // The paired call is gone.
      }
      continue;
    case R_PPC_TLSLD:
      if (!shared) {
        relaxTlsLdToLe(ctx, type, loc);
        ++i; // The paired call is gone.
      }
      continue;
    case R_PPC_GOT_TLSLD16:
      if (shared) {
        val = ctx.in.got->tlsIndexOff + a;
        break;
      }
      relaxTlsLdToLe(ctx, type, loc);
      continue;

    case R_PPC_DTPREL16:
    case R_PPC_DTPREL16_HA:
    case R_PPC_DTPREL16_HI:
    case R_PPC_DTPREL16_LO:
    case R_PPC_DTPREL32:
      val = getRelocSymVA(f, symIdx, a);
      break;

    default:
      // R_PPC_NONE, or a type the scan reported.
      continue;
    }
    relocate(ctx, l, loc, sext32(val));
  }
}

void PPC::relocateAlloc(InputSection &sec, uint8_t *buf) {
  relocateAlloc(sec, buf, readRelas(sec));
}

void PPC::relocateAlloc(InputSection &sec, uint8_t *buf,
                        ArrayRef<Elf_Rela> relas) {
  if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
    relocateImpl<true>(ctx, sec, buf, relas);
  else
    relocateImpl<false>(ctx, sec, buf, relas);
}

void PPC::relocateNonAlloc(InputSection &sec, uint8_t *buf) {
  // Only --icf leaves symbols of folded sections to look for.
  invokeOnRelas(sec, [&](ArrayRef<Elf_Rela> rels, auto implicit) {
    if (ctx.arg.icf != ICFLevel::None)
      relocateNonAllocPlain<true, PPCPlain>(ctx, sec, buf, rels, implicit);
    else
      relocateNonAllocPlain<false, PPCPlain>(ctx, sec, buf, rels, implicit);
  });
}

void PPC::relocateEh(EhInputSection &sec, uint8_t *buf) {
  if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
    relocateEhPlain<true, PPCPlain>(ctx, sec, buf);
  else
    relocateEhPlain<false, PPCPlain>(ctx, sec, buf);
}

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
