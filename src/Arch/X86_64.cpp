//===- X86_64.cpp - port of lld/ELF/Arch/X86_64.cpp -----------------------===//

// The scan and the apply walk the relocations of a section in the input's
// format. Each type is in both switches, and the two must decide alike.

#include "DynRelocs.h"
#include "DynamicSections.h"
#include "InputFiles.h"
#include "OutputSections.h"
#include "Relocations.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include "Target.h"
#include "TargetImpl.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

namespace {
// How a GOT load can be rewritten when the symbol's address is a link-time
// constant: lld's R_GOT_PC, R_RELAX_GOT_PC and R_RELAX_GOT_PC_NOPIC.
enum class GotRelax : uint8_t { None, PC, NoPic };

class X86_64 : public TargetInfo {
public:
  X86_64(Ctx &ctx);
  void scanSection(InputSection &sec) override;
  void scanEhSection(EhInputSection &sec) override;
  void relocateAlloc(InputSection &sec, uint8_t *buf) override;
  void relocateAlloc(InputSection &sec, uint8_t *buf,
                     ArrayRef<BranchFixup> fixups) override;
  void relocateAlloc(InputSection &sec, uint8_t *buf,
                     ArrayRef<Elf_Rela> relas) override;
  bool adjustPrologueForCrossSplitStack(uint8_t *loc, uint8_t *end,
                                        uint8_t stOther) const override;
  void relocateNonAlloc(InputSection &sec, uint8_t *buf) override;
  void relocateEh(EhInputSection &sec, uint8_t *buf) override;
  bool relaxOnce(int pass) override;
  bool readImplicitAddend(const uint8_t *buf, uint32_t type,
                          int64_t &a) const override;
  void relocateAbs(const RelocLoc &l, uint8_t *loc,
                   uint64_t val) const override;
  bool deleteFallThruJmpInsn(InputSection &is, InputSection *nextIS) override;
  void applyBranchToBranchOpt() override;
  void relaxCFIJumpTables() override;
  // Applies `rels`, the relocations of a slice of a jump table, to its bytes.
  void relocateSlice(InputSection &slice, uint8_t *buf,
                     ArrayRef<Elf_Rela> rels);
  bool isDroppedByScan(const InputSection &sec, const Elf_Rela *relas,
                       size_t i) const override;
  void writeGotPltHeader(uint8_t *buf) const override;
  void writeGotPlt(uint8_t *buf, const Symbol &s) const override;
  void writePltHeader(uint8_t *buf) const override;
  void writePlt(uint8_t *buf, const Symbol &sym,
                uint64_t pltEntryAddr) const override;

  // Per section, the sorted indices of the relaxable GOT loads that
  // relaxOnce() found out of reach in some pass: they use their GOT entry.
  DenseMap<const InputSection *, std::vector<uint32_t>> keptGotLoads;
  // True if a section may have kept GOT loads or branch fixups: relocateAlloc
  // then asks relocateAllocSide, which is true if it applied the relocations.
  bool hasSideTables = false;
  // True if --branch-to-branch saw a live SHT_LLVM_CFI_JUMP_TABLE section.
  bool hasCfiJumpTable = false;
  bool relocateAllocSide(InputSection &sec, uint8_t *buf);
  bool keepsGotLoad(const InputSection &sec, uint32_t relIdx) const;
  bool keepGotLoads(InputSection &sec);
};

// In -z force-ibt mode, all direct jump targets start with endbr64, and so do
// the .iplt entries.
class IntelIBT final : public X86_64 {
public:
  IntelIBT(Ctx &ctx) : X86_64(ctx) { pltHeaderSize = 0; }
  void writeGotPlt(uint8_t *buf, const Symbol &s) const override;
  void writePlt(uint8_t *buf, const Symbol &sym,
                uint64_t pltEntryAddr) const override;
  void writeIBTPlt(uint8_t *buf, size_t numEntries) const override;

  static const unsigned IBTPltHeaderSize = 16;
};

// These nonstandard PLT entries are to migtigate Spectre v2 security
// vulnerability. In order to mitigate Spectre v2, we want to avoid indirect
// branch instructions such as `jmp *GOTPLT(%rip)`. So, in the following PLT
// entries, we use a CALL followed by MOV and RET to do the same thing as an
// indirect jump. That instruction sequence is so-called "retpoline".
//
// We have two types of retpoline PLTs as a size optimization. If `-z now`
// is specified, all dynamic symbols are resolved at load-time. Thus, when
// that option is given, we can omit code for symbol lazy resolution.
class Retpoline final : public X86_64 {
public:
  Retpoline(Ctx &);
  void writeGotPlt(uint8_t *buf, const Symbol &s) const override;
  void writePltHeader(uint8_t *buf) const override;
  void writePlt(uint8_t *buf, const Symbol &sym,
                uint64_t pltEntryAddr) const override;
};

class RetpolineZNow final : public X86_64 {
public:
  RetpolineZNow(Ctx &);
  void writeGotPlt(uint8_t *buf, const Symbol &s) const override {}
  void writePltHeader(uint8_t *buf) const override;
  void writePlt(uint8_t *buf, const Symbol &sym,
                uint64_t pltEntryAddr) const override;
};
} // namespace

X86_64::X86_64(Ctx &ctx) : TargetInfo(ctx) {
  copyRel = R_X86_64_COPY;
  gotRel = R_X86_64_GLOB_DAT;
  pltRel = R_X86_64_JUMP_SLOT;
  relativeRel = R_X86_64_RELATIVE;
  iRelativeRel = R_X86_64_IRELATIVE;
  symbolicRel = ctx.arg.is64 ? R_X86_64_64 : R_X86_64_32;
  tlsDescRel = R_X86_64_TLSDESC;
  tlsGotRel = R_X86_64_TPOFF64;
  tlsModuleIndexRel = R_X86_64_DTPMOD64;
  tlsOffsetRel = R_X86_64_DTPOFF64;
  gotBaseSymInGotPlt = true;
  gotEntrySize = 8;
  pltHeaderSize = 16;
  pltEntrySize = 16;
  static const uint8_t nop1[] = {0x90};
  static const uint8_t nop2[] = {0x66, 0x90};
  static const uint8_t nop3[] = {0x0f, 0x1f, 0x00};
  static const uint8_t nop4[] = {0x0f, 0x1f, 0x40, 0x00};
  static const uint8_t nop5[] = {0x0f, 0x1f, 0x44, 0x00, 0x00};
  static const uint8_t nop6[] = {0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00};
  static const uint8_t nop7[] = {0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00};
  static const uint8_t nop8[] = {0x0F, 0x1F, 0x84, 0x00,
                                 0x00, 0x00, 0x00, 0x00};
  static const uint8_t nop9[] = {0x66, 0x0F, 0x1F, 0x84, 0x00,
                                 0x00, 0x00, 0x00, 0x00};
  static const ArrayRef<uint8_t> nops[] = {nop1, nop2, nop3, nop4, nop5,
                                           nop6, nop7, nop8, nop9};
  nopInstrs = nops;
  ipltEntrySize = 16;
  trapInstr = {0xcc, 0xcc, 0xcc, 0xcc}; // 0xcc = INT3

  // Align to the large page size (known as a superpage or huge page).
  // FreeBSD automatically promotes large, superpage-aligned allocations.
  defaultImageBase = 0x200000;
}

void X86_64::writeGotPltHeader(uint8_t *buf) const {
  // The first entry holds the link-time address of _DYNAMIC. It is documented
  // in the psABI and glibc before Aug 2021 used the entry to compute run-time
  // load address of the shared object (note that this is relevant for linking
  // ld.so, not any other program).
  write64le(buf, ctx.in.dynamic->getVA());
}

void X86_64::writeGotPlt(uint8_t *buf, const Symbol &s) const {
  // Entries in .got.plt initially points back to the corresponding
  // PLT entries with a fixed offset to skip the first instruction.
  write64le(buf, s.getPltVA(ctx) + 6);
}

void X86_64::writePltHeader(uint8_t *buf) const {
  const uint8_t pltData[] = {
      0xff, 0x35, 0,    0,    0, 0, // pushq GOTPLT+8(%rip)
      0xff, 0x25, 0,    0,    0, 0, // jmp *GOTPLT+16(%rip)
      0x0f, 0x1f, 0x40, 0x00,       // nop
  };
  memcpy(buf, pltData, sizeof(pltData));
  uint64_t gotPlt = ctx.in.gotPlt->getVA();
  uint64_t plt = ctx.in.ibtPlt ? ctx.in.ibtPlt->getVA() : ctx.in.plt->getVA();
  write32le(buf + 2, gotPlt - plt + 2); // GOTPLT+8
  write32le(buf + 8, gotPlt - plt + 4); // GOTPLT+16
}

void X86_64::writePlt(uint8_t *buf, const Symbol &sym,
                      uint64_t pltEntryAddr) const {
  const uint8_t inst[] = {
      0xff, 0x25, 0, 0, 0, 0, // jmpq *got(%rip)
      0x68, 0,    0, 0, 0,    // pushq <relocation index>
      0xe9, 0,    0, 0, 0,    // jmpq plt[0]
  };
  memcpy(buf, inst, sizeof(inst));

  write32le(buf + 2, sym.getGotPltVA(ctx) - pltEntryAddr - 6);
  write32le(buf + 7, sym.getPltIdx(ctx));
  write32le(buf + 12, ctx.in.plt->getVA() - pltEntryAddr - 16);
}

void IntelIBT::writeGotPlt(uint8_t *buf, const Symbol &s) const {
  uint64_t va = ctx.in.ibtPlt->getVA() + IBTPltHeaderSize +
                s.getPltIdx(ctx) * pltEntrySize;
  write64le(buf, va);
}

void IntelIBT::writePlt(uint8_t *buf, const Symbol &sym,
                        uint64_t pltEntryAddr) const {
  const uint8_t Inst[] = {
      0xf3, 0x0f, 0x1e, 0xfa,       // endbr64
      0xff, 0x25, 0,    0,    0, 0, // jmpq *got(%rip)
      0x66, 0x0f, 0x1f, 0x44, 0, 0, // nop
  };
  memcpy(buf, Inst, sizeof(Inst));
  write32le(buf + 6, sym.getGotPltVA(ctx) - pltEntryAddr - 10);
}

void IntelIBT::writeIBTPlt(uint8_t *buf, size_t numEntries) const {
  writePltHeader(buf);
  buf += IBTPltHeaderSize;

  const uint8_t inst[] = {
      0xf3, 0x0f, 0x1e, 0xfa,    // endbr64
      0x68, 0,    0,    0,    0, // pushq <relocation index>
      0xe9, 0,    0,    0,    0, // jmpq plt[0]
      0x66, 0x90,                // nop
  };

  for (size_t i = 0; i < numEntries; ++i) {
    memcpy(buf, inst, sizeof(inst));
    write32le(buf + 5, i);
    write32le(buf + 10, -pltHeaderSize - sizeof(inst) * i - 30);
    buf += sizeof(inst);
  }
}

Retpoline::Retpoline(Ctx &ctx) : X86_64(ctx) {
  pltHeaderSize = 48;
  pltEntrySize = 32;
  ipltEntrySize = 32;
}

void Retpoline::writeGotPlt(uint8_t *buf, const Symbol &s) const {
  write64le(buf, s.getPltVA(ctx) + 17);
}

void Retpoline::writePltHeader(uint8_t *buf) const {
  const uint8_t insn[] = {
      0xff, 0x35, 0,    0,    0,    0,       // 0:    pushq GOTPLT+8(%rip)
      0x4c, 0x8b, 0x1d, 0,    0,    0,    0, // 6:    mov GOTPLT+16(%rip), %r11
      0xe8, 0x0e, 0x00, 0x00, 0x00,          // d:    callq next
      0xf3, 0x90,                            // 12: loop: pause
      0x0f, 0xae, 0xe8,                      // 14:   lfence
      0xeb, 0xf9,                            // 17:   jmp loop
      0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 19:   int3; .align 16
      0x4c, 0x89, 0x1c, 0x24,                   // 20: next: mov %r11, (%rsp)
      0xc3,                                     // 24:   ret
      0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 25:   int3; padding
      0xcc, 0xcc, 0xcc, 0xcc,                   // 2c:   int3; padding
  };
  memcpy(buf, insn, sizeof(insn));

  uint64_t gotPlt = ctx.in.gotPlt->getVA();
  uint64_t plt = ctx.in.plt->getVA();
  write32le(buf + 2, gotPlt - plt - 6 + 8);
  write32le(buf + 9, gotPlt - plt - 13 + 16);
}

void Retpoline::writePlt(uint8_t *buf, const Symbol &sym,
                         uint64_t pltEntryAddr) const {
  const uint8_t insn[] = {
      0x4c, 0x8b, 0x1d, 0,    0,    0, 0, // 0:  mov foo@GOTPLT(%rip), %r11
      0xe8, 0,    0,    0,    0,          // 7:  callq plt+0x20
      0xe9, 0,    0,    0,    0,          // c:  jmp plt+0x12
      0x68, 0,    0,    0,    0,          // 11: pushq <relocation index>
      0xe9, 0,    0,    0,    0,          // 16: jmp plt+0
      0xcc, 0xcc, 0xcc, 0xcc, 0xcc,       // 1b: int3; padding
  };
  memcpy(buf, insn, sizeof(insn));

  uint64_t off = pltEntryAddr - ctx.in.plt->getVA();

  write32le(buf + 3, sym.getGotPltVA(ctx) - pltEntryAddr - 7);
  write32le(buf + 8, -off - 12 + 32);
  write32le(buf + 13, -off - 17 + 18);
  write32le(buf + 18, sym.getPltIdx(ctx));
  write32le(buf + 23, -off - 27);
}

RetpolineZNow::RetpolineZNow(Ctx &ctx) : X86_64(ctx) {
  pltHeaderSize = 32;
  pltEntrySize = 16;
  ipltEntrySize = 16;
}

void RetpolineZNow::writePltHeader(uint8_t *buf) const {
  const uint8_t insn[] = {
      0xe8, 0x0b, 0x00, 0x00, 0x00, // 0:    call next
      0xf3, 0x90,                   // 5:  loop: pause
      0x0f, 0xae, 0xe8,             // 7:    lfence
      0xeb, 0xf9,                   // a:    jmp loop
      0xcc, 0xcc, 0xcc, 0xcc,       // c:    int3; .align 16
      0x4c, 0x89, 0x1c, 0x24,       // 10: next: mov %r11, (%rsp)
      0xc3,                         // 14:   ret
      0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 15:   int3; padding
      0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 1a:   int3; padding
      0xcc,                         // 1f:   int3; padding
  };
  memcpy(buf, insn, sizeof(insn));
}

void RetpolineZNow::writePlt(uint8_t *buf, const Symbol &sym,
                             uint64_t pltEntryAddr) const {
  const uint8_t insn[] = {
      0x4c, 0x8b, 0x1d, 0,    0, 0, 0, // mov foo@GOTPLT(%rip), %r11
      0xe9, 0,    0,    0,    0,       // jmp plt+0
      0xcc, 0xcc, 0xcc, 0xcc,          // int3; padding
  };
  memcpy(buf, insn, sizeof(insn));

  write32le(buf + 3, sym.getGotPltVA(ctx) - pltEntryAddr - 7);
  write32le(buf + 8, ctx.in.plt->getVA() - pltEntryAddr - 12);
}

static GotRelax gotRelaxMode(Ctx &ctx, uint32_t type, int64_t addend,
                             const uint8_t *loc) {
  // Only R_X86_64_[REX_]|[CODE_4_]GOTPCRELX can be relaxed. GNU as may emit
  // GOTPCRELX with addend != -4. Such an instruction does not load the full GOT
  // entry, so we cannot relax the relocation. E.g. movl x@GOTPCREL+4(%rip),
  // %rax (addend=0) loads the high 32 bits of the GOT entry.
  if (!ctx.arg.relax || addend != -4 ||
      (type != R_X86_64_GOTPCRELX && type != R_X86_64_REX_GOTPCRELX &&
       type != R_X86_64_CODE_4_GOTPCRELX))
    return GotRelax::None;
  const uint8_t op = loc[-2];
  const uint8_t modRm = loc[-1];

  // FIXME: When PIC is disabled and foo is defined locally in the
  // lower 32 bit address space, memory operand in mov can be converted into
  // immediate operand. Otherwise, mov must be changed to lea. We support only
  // latter relaxation at this moment.
  if (op == 0x8b)
    return GotRelax::PC;

  // Relax call and jmp.
  if (op == 0xff && (modRm == 0x15 || modRm == 0x25))
    return GotRelax::PC;

  // We don't support test/binop instructions without a REX prefix.
  if (type == R_X86_64_GOTPCRELX)
    return GotRelax::None;

  // Relaxation of test, adc, add, and, cmp, or, sbb, sub, xor.
  // If PIC then no relaxation is available.
  return ctx.arg.isPic ? GotRelax::None : GotRelax::NoPic;
}

// True for the types that lld's scan passes to RelocScan::process, where
// -z ifunc-noplt turns a reference to an ifunc into a dynamic relocation;
// PC-relative and TLS types take other paths.
static bool isIfuncNopltType(uint32_t type) {
  switch (type) {
  case R_X86_64_8:
  case R_X86_64_16:
  case R_X86_64_32:
  case R_X86_64_32S:
  case R_X86_64_64:
  case R_X86_64_GOTPC32:
  case R_X86_64_GOTPC64:
  case R_X86_64_GOTOFF64:
  case R_X86_64_GOT32:
  case R_X86_64_GOT64:
  case R_X86_64_PLTOFF64:
  case R_X86_64_GOTPCREL:
  case R_X86_64_GOTPCRELX:
  case R_X86_64_REX_GOTPCRELX:
  case R_X86_64_CODE_4_GOTPCRELX:
  case R_X86_64_PLT32:
  case R_X86_64_TPOFF32:
  case R_X86_64_TPOFF64:
  case R_X86_64_SIZE32:
  case R_X86_64_SIZE64:
    return true;
  }
  return false;
}

static bool usesGotPltBase(uint32_t type) {
  return type == R_X86_64_GOTPC32 || type == R_X86_64_GOTPC64 ||
         type == R_X86_64_GOTOFF64 || type == R_X86_64_GOT32 ||
         type == R_X86_64_GOT64 || type == R_X86_64_PLTOFF64;
}

// lld's X86_64::getImplicitAddend; false if the type has no addend to read.
static bool readAddend(const uint8_t *buf, uint32_t type, int64_t &a) {
  switch (type) {
  case R_X86_64_8:
  case R_X86_64_PC8:
    a = SignExtend64(*buf, 8);
    return true;
  case R_X86_64_16:
  case R_X86_64_PC16:
    a = SignExtend64(read16le(buf), 16);
    return true;
  case R_X86_64_32:
  case R_X86_64_32S:
  case R_X86_64_TPOFF32:
  case R_X86_64_GOT32:
  case R_X86_64_GOTPC32:
  case R_X86_64_GOTPC32_TLSDESC:
  case R_X86_64_GOTPCREL:
  case R_X86_64_GOTPCRELX:
  case R_X86_64_REX_GOTPCRELX:
  case R_X86_64_CODE_4_GOTPCRELX:
  case R_X86_64_PC32:
  case R_X86_64_GOTTPOFF:
  case R_X86_64_CODE_4_GOTTPOFF:
  case R_X86_64_CODE_6_GOTTPOFF:
  case R_X86_64_PLT32:
  case R_X86_64_TLSGD:
  case R_X86_64_TLSLD:
  case R_X86_64_DTPOFF32:
  case R_X86_64_SIZE32:
    a = SignExtend64(read32le(buf), 32);
    return true;
  case R_X86_64_64:
  case R_X86_64_TPOFF64:
  case R_X86_64_DTPOFF64:
  case R_X86_64_DTPMOD64:
  case R_X86_64_PC64:
  case R_X86_64_SIZE64:
  case R_X86_64_GLOB_DAT:
  case R_X86_64_GOT64:
  case R_X86_64_GOTOFF64:
  case R_X86_64_GOTPC64:
  case R_X86_64_PLTOFF64:
  case R_X86_64_IRELATIVE:
  case R_X86_64_RELATIVE:
    a = read64le(buf);
    return true;
  case R_X86_64_TLSDESC:
    a = read64le(buf + 8);
    return true;
  case R_X86_64_JUMP_SLOT:
  case R_X86_64_NONE:
    // These relocations are defined as not having an implicit addend.
    a = 0;
    return true;
  }
  return false;
}

bool X86_64::readImplicitAddend(const uint8_t *buf, uint32_t type,
                                int64_t &a) const {
  return readAddend(buf, type, a);
}

// Dyn is false if the output has no dynamic symbol table: every relocation
// is then a link-time constant, and nothing is classified or counted.
template <bool Dyn, class Implicit>
static void scan(Ctx &ctx, InputSection &sec, ArrayRef<Elf_Rela> rels,
                 Implicit implicit) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const uint8_t *data = sec.content().data();
  const bool shared = Dyn && ctx.arg.shared;
  // The pointer-sized absolute relocation has a dynamic form: R_X86_64_32 in
  // x32, R_X86_64_64 otherwise.
  const bool x32 = Dyn && !ctx.arg.is64;
  auto passIfunc = [&](uint32_t type, const Elf_Rela &) {
    if (!isIfuncNopltType(type) ||
        ((type == R_X86_64_TPOFF32 || type == R_X86_64_TPOFF64) && shared))
      return false;
    if (usesGotPltBase(type))
      ctx.in.gotPlt->hasGotPltOffRel.store(true, std::memory_order_relaxed);
    return true;
  };
  auto scanOne = [&](auto &dyn, size_t &i, const Elf_Rela &r, uint32_t type,
                     uint32_t symIdx, ScanSym s, bool ifunc, bool slow) {
    switch (type) {
    case R_X86_64_NONE:
      break;

      // Absolute relocations:
    case R_X86_64_8:
    case R_X86_64_16:
    case R_X86_64_32:
    case R_X86_64_32S:
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow)
        dyn.process(RelGroup::Abs,
                    LLVM_UNLIKELY(x32) && type == R_X86_64_32 ? DynRel::Symbolic
                                                              : DynRel::None,
                    type, symIdx, r.r_offset);
      break;
    case R_X86_64_64:
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow)
        dyn.process(RelGroup::Abs,
                    LLVM_UNLIKELY(x32) ? DynRel::None : DynRel::Symbolic, type,
                    symIdx, r.r_offset);
      break;

      // PC-relative relocations: a constant unless the symbol is preemptible
      // or absolute.
    case R_X86_64_PC8:
    case R_X86_64_PC16:
    case R_X86_64_PC32:
    case R_X86_64_PC64:
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow && (s.preemptible || isAbsoluteSym(f, symIdx)))
        dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      break;

      // GOT-base-relative and size relocations: a direct reference.
    case R_X86_64_GOTPC32:
    case R_X86_64_GOTPC64:
      if (!ctx.in.gotPlt->hasGotPltOffRel.load(std::memory_order_relaxed))
        ctx.in.gotPlt->hasGotPltOffRel.store(true, std::memory_order_relaxed);
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      break;
    case R_X86_64_GOTOFF64:
      if (!ctx.in.gotPlt->hasGotPltOffRel.load(std::memory_order_relaxed))
        ctx.in.gotPlt->hasGotPltOffRel.store(true, std::memory_order_relaxed);
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow)
        dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      break;
    case R_X86_64_SIZE32:
    case R_X86_64_SIZE64:
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow)
        dyn.process(RelGroup::Size, DynRel::Other, type, symIdx, r.r_offset);
      break;

      // GOT-generating relocations:
    case R_X86_64_GOT32:
    case R_X86_64_GOT64:
      if (!ctx.in.gotPlt->hasGotPltOffRel.load(std::memory_order_relaxed))
        ctx.in.gotPlt->hasGotPltOffRel.store(true, std::memory_order_relaxed);
      setSymFlags(f, symIdx, NEEDS_GOT);
      break;
    case R_X86_64_GOTPCREL:
    case R_X86_64_GOTPCRELX:
    case R_X86_64_REX_GOTPCRELX:
    case R_X86_64_CODE_4_GOTPCRELX:
      if (gotRelaxMode(ctx, type, r.r_addend, data + r.r_offset) ==
          GotRelax::None)
        setSymFlags(f, symIdx, NEEDS_GOT);
      else if (ifunc || s.preemptible || isAbsoluteOrTls(f, symIdx))
        setSymFlags(f, symIdx, NEEDS_GOT | NO_GOT_RELAX);
      // Relaxed; relaxOnce() adds the entry if the target is out of reach.
      else if (!ctx.in.got->hasDeferredEntries.load(std::memory_order_relaxed))
        ctx.in.got->hasDeferredEntries.store(true, std::memory_order_relaxed);
      break;

      // PLT-generating relocations: a call to a non-preemptible function
      // that is not an ifunc is direct.
    case R_X86_64_PLTOFF64:
      if (!ctx.in.gotPlt->hasGotPltOffRel.load(std::memory_order_relaxed))
        ctx.in.gotPlt->hasGotPltOffRel.store(true, std::memory_order_relaxed);
      if (ifunc || s.preemptible)
        setSymFlags(f, symIdx, NEEDS_PLT);
      else if (slow)
        dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      break;
    case R_X86_64_PLT32:
      if (ifunc || s.preemptible)
        setSymFlags(f, symIdx, NEEDS_PLT);
      else if (slow && isAbsoluteSym(f, symIdx))
        dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      break;

      // TLS relocations:
    case R_X86_64_TPOFF32:
    case R_X86_64_TPOFF64:
      if (shared) {
        reportTlsLeInShared(f, sec, type, symIdx, r.r_offset);
        break;
      }
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow)
        dyn.process(RelGroup::Abs, DynRel::None, type, symIdx, r.r_offset);
      break;
    case R_X86_64_DTPOFF32:
    case R_X86_64_DTPOFF64:
    case R_X86_64_TLSDESC_CALL:
      break;
    case R_X86_64_GOTTPOFF:
    case R_X86_64_CODE_4_GOTTPOFF:
    case R_X86_64_CODE_6_GOTTPOFF:
      // Otherwise optimized to Local Exec.
      if (shared || s.preemptible)
        setSymFlags(f, symIdx, NEEDS_TLSIE);
      break;
    case R_X86_64_TLSGD:
      if (shared) {
        setSymFlags(f, symIdx, NEEDS_TLSGD);
      } else {
        // Optimized to Initial Exec or Local Exec: skip the paired call.
        if (s.preemptible)
          setSymFlags(f, symIdx, NEEDS_TLSIE);
        ++i;
      }
      break;
    case R_X86_64_TLSLD:
      if (shared)
        ctx.needsTlsLd.store(true, std::memory_order_relaxed);
      else
        ++i; // Optimized to Local Exec: skip the paired call.
      break;
    case R_X86_64_GOTPC32_TLSDESC:
    case R_X86_64_CODE_4_GOTPC32_TLSDESC:
      if (shared)
        setSymFlags(f, symIdx, NEEDS_TLSDESC);
      else if (s.preemptible)
        setSymFlags(f, symIdx, NEEDS_TLSIE);
      break;

    default:
      reportUnknownRelocation(f, getErrorLoc(sec, r.r_offset), type, symIdx);
      break;
    }
  };
  scanRelocs<Dyn>(ctx, sec, rels, implicit, passIfunc, scanOne);
}

void X86_64::scanSection(InputSection &sec) {
  const bool dyn = ctx.hasDynsym || ctx.arg.zIfuncNoplt;
  invokeOnRelas(sec, [&](ArrayRef<Elf_Rela> rels, auto implicit) {
    dyn ? scan<true>(ctx, sec, rels, implicit)
        : scan<false>(ctx, sec, rels, implicit);
  });
}

// Writes a value that needs no instruction rewriting. Returns false if the
// type is not of that kind.
LLVM_ATTRIBUTE_ALWAYS_INLINE static bool
relocatePlain(const RelocLoc &l, uint8_t *loc, uint32_t type, uint64_t val) {
  switch (type) {
  case R_X86_64_8:
    checkIntUInt(l, val, 8);
    *loc = val;
    return true;
  case R_X86_64_PC8:
    checkInt(l, val, 8);
    *loc = val;
    return true;
  case R_X86_64_16:
    checkIntUInt(l, val, 16);
    write16le(loc, val);
    return true;
  case R_X86_64_PC16:
    checkInt(l, val, 16);
    write16le(loc, val);
    return true;
  case R_X86_64_32:
    checkUInt(l, val, 32);
    write32le(loc, val);
    return true;
  case R_X86_64_32S:
  case R_X86_64_GOT32:
  case R_X86_64_GOTPC32:
  case R_X86_64_GOTPCREL:
  case R_X86_64_PC32:
  case R_X86_64_PLT32:
  case R_X86_64_DTPOFF32:
  case R_X86_64_SIZE32:
  case R_X86_64_TPOFF32:
    checkInt(l, val, 32);
    write32le(loc, val);
    return true;
  case R_X86_64_64:
  case R_X86_64_TPOFF64:
  case R_X86_64_DTPOFF64:
  case R_X86_64_PC64:
  case R_X86_64_SIZE64:
  case R_X86_64_GOT64:
  case R_X86_64_GOTOFF64:
  case R_X86_64_GOTPC64:
  case R_X86_64_PLTOFF64:
    write64le(loc, val);
    return true;
  }
  return false;
}

// The plain relocations (TargetImpl.h). X32: lld sign-extends each value from
// bit 31.
template <bool X32> struct X86_64Plain {
  static constexpr bool gotPcIsPC = false, riscvExprs = false,
                        undefPCIsPlace = false, ehLocIsOutput = false;
  LLVM_ATTRIBUTE_ALWAYS_INLINE static PlainRel classify(uint32_t type) {
    switch (type) {
    case R_X86_64_NONE:
      return {PlainExpr::None};
    case R_X86_64_64:
      return {PlainExpr::Abs, X32 ? DynRel::None : DynRel::Symbolic};
    case R_X86_64_32:
      return {PlainExpr::Abs, X32 ? DynRel::Symbolic : DynRel::None};
    case R_X86_64_8:
    case R_X86_64_16:
    case R_X86_64_32S:
    case R_X86_64_DTPOFF32:
    case R_X86_64_DTPOFF64:
      return {PlainExpr::Abs};
    case R_X86_64_SIZE32:
    case R_X86_64_SIZE64:
      return {PlainExpr::Size, DynRel::Other};
    case R_X86_64_PC8:
    case R_X86_64_PC16:
    case R_X86_64_PC32:
    case R_X86_64_PC64:
      return {PlainExpr::PC};
    case R_X86_64_GOTOFF64:
      return {PlainExpr::GotPltRel};
    case R_X86_64_GOTPC32:
    case R_X86_64_GOTPC64:
      return {PlainExpr::GotPltOnlyPC};
    }
    return {PlainExpr::Invalid};
  }
  LLVM_ATTRIBUTE_ALWAYS_INLINE static void
  write(Ctx &, const RelocLoc &l, uint8_t *loc, uint64_t val) {
    relocatePlain(l, loc, l.type, X32 ? SignExtend64(val, 32) : val);
  }
  // A tombstone does not overflow R_X86_64_32.
  static void writeTombstone(Ctx &, const RelocLoc &l, uint8_t *loc,
                             uint64_t val) {
    if (X32)
      val = SignExtend64(val, 32);
    relocatePlain(l, loc, l.type,
                  l.type == R_X86_64_32 ? static_cast<uint32_t>(val) : val);
  }
};

void X86_64::scanEhSection(EhInputSection &sec) {
  if (!(ctx.hasDynsym || ctx.arg.zIfuncNoplt))
    scanEhPlain<false, X86_64Plain<false>>(ctx, sec);
  else if (ctx.arg.is64)
    scanEhPlain<true, X86_64Plain<false>>(ctx, sec);
  else
    scanEhPlain<true, X86_64Plain<true>>(ctx, sec);
}

static bool isPltOff64Tls(const uint8_t *loc) {
  return loc[4] == 0x48 && loc[5] == 0xb8;
}

static void relaxTlsGdToLe(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                           uint64_t val) {
  if (l.type == R_X86_64_TLSGD) {
    if (isPltOff64Tls(loc)) {
      // Convert
      //   leaq x@tlsgd(%rip),%rdi
      //   movabsq $__tls_get_addr@pltoff, %rax
      //   addq %rbx, %rax
      //   call *%rax
      // to the following two instructions and a NOP.
      const uint8_t inst[] = {
          0x64, 0x48, 0x8b, 0x04, 0x25, 0x00, 0x00,
          0x00, 0x00,                            // mov %fs:0x0,%rax
          0x48, 0x8d, 0x80, 0,    0,    0,    0, // lea x@tpoff,%rax
          0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00,    // 6-byte nop
      };
      memcpy(loc - 3, inst, sizeof(inst));
      write32le(loc + 9, val + 4);
      return;
    }
    // Convert
    //   .byte 0x66
    //   leaq x@tlsgd(%rip), %rdi
    //   .word 0x6666
    //   rex64
    //   call __tls_get_addr@plt
    // to the following two instructions.
    const uint8_t inst[] = {
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x00, 0x00,
        0x00, 0x00,                            // mov %fs:0x0,%rax
        0x48, 0x8d, 0x80, 0,    0,    0,    0, // lea x@tpoff,%rax
    };
    memcpy(loc - 4, inst, sizeof(inst));

    // The original code used a pc relative relocation and so we have to
    // compensate for the -4 in had in the addend.
    write32le(loc + 8, val + 4);
  } else if (l.type == R_X86_64_GOTPC32_TLSDESC ||
             l.type == R_X86_64_CODE_4_GOTPC32_TLSDESC) {
    // Convert leaq x@tlsdesc(%rip), %REG to movq $x@tpoff, %REG.
    if ((loc[-3] & 0xfb) != 0x48 || loc[-2] != 0x8d ||
        (loc[-1] & 0xc7) != 0x05) {
      Err(ctx) << getErrorLoc(l.sec,
                              l.offset -
                                  (l.type == R_X86_64_GOTPC32_TLSDESC ? 3 : 4))
               << "R_X86_64_GOTPC32_TLSDESC/R_X86_64_CODE_4_GOTPC32_TLSDESC "
                  "must be used in leaq x@tlsdesc(%rip), %REG";
      return;
    }
    if (l.type == R_X86_64_GOTPC32_TLSDESC) {
      loc[-3] = 0x48 | ((loc[-3] >> 2) & 1);
    } else {
      loc[-3] = (loc[-3] & ~0x44) | ((loc[-3] & 0x44) >> 2);
    }
    loc[-2] = 0xc7;
    loc[-1] = 0xc0 | ((loc[-1] >> 3) & 7);

    write32le(loc, val + 4);
  } else {
    // Convert call *x@tlsdesc(%REG) to xchg ax, ax.
    loc[0] = 0x66;
    loc[1] = 0x90;
  }
}

// In some conditions,
// R_X86_64_GOTTPOFF/R_X86_64_CODE_4_GOTTPOFF/R_X86_64_CODE_6_GOTTPOFF
// relocation can be optimized to R_X86_64_TPOFF32 so that it does not use GOT.
static void relaxTlsIeToLe(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                           uint64_t val) {
  uint8_t *inst = loc - 3;
  uint8_t reg = loc[-1] >> 3;
  uint8_t *regSlot = loc - 1;

  if (l.type == R_X86_64_GOTTPOFF) {
    // Note that ADD with RSP or R12 is converted to ADD instead of LEA
    // because LEA with these registers needs 4 bytes to encode and thus
    // wouldn't fit the space.

    if (memcmp(inst, "\x48\x03\x25", 3) == 0) {
      // "addq foo@gottpoff(%rip),%rsp" -> "addq $foo,%rsp"
      memcpy(inst, "\x48\x81\xc4", 3);
    } else if (memcmp(inst, "\x4c\x03\x25", 3) == 0) {
      // "addq foo@gottpoff(%rip),%r12" -> "addq $foo,%r12"
      memcpy(inst, "\x49\x81\xc4", 3);
    } else if (memcmp(inst, "\x4c\x03", 2) == 0) {
      // "addq foo@gottpoff(%rip),%r[8-15]" -> "leaq foo(%r[8-15]),%r[8-15]"
      memcpy(inst, "\x4d\x8d", 2);
      *regSlot = 0x80 | (reg << 3) | reg;
    } else if (memcmp(inst, "\x48\x03", 2) == 0) {
      // "addq foo@gottpoff(%rip),%reg -> "leaq foo(%reg),%reg"
      memcpy(inst, "\x48\x8d", 2);
      *regSlot = 0x80 | (reg << 3) | reg;
    } else if (memcmp(inst, "\x4c\x8b", 2) == 0) {
      // "movq foo@gottpoff(%rip),%r[8-15]" -> "movq $foo,%r[8-15]"
      memcpy(inst, "\x49\xc7", 2);
      *regSlot = 0xc0 | reg;
    } else if (memcmp(inst, "\x48\x8b", 2) == 0) {
      // "movq foo@gottpoff(%rip),%reg" -> "movq $foo,%reg"
      memcpy(inst, "\x48\xc7", 2);
      *regSlot = 0xc0 | reg;
    } else {
      Err(ctx)
          << getErrorLoc(l.sec, l.offset - 3)
          << "R_X86_64_GOTTPOFF must be used in MOVQ or ADDQ instructions only";
    }
  } else if (l.type == R_X86_64_CODE_4_GOTTPOFF) {
    if (loc[-4] != 0xd5) {
      Err(ctx) << getErrorLoc(l.sec, l.offset - 4)
               << "invalid prefix with R_X86_64_CODE_4_GOTTPOFF!";
      return;
    }
    const uint8_t rex = loc[-3];
    loc[-3] = (rex & ~0x44) | (rex & 0x44) >> 2;
    *regSlot = 0xc0 | reg;

    if (loc[-2] == 0x8b) {
      // "movq foo@gottpoff(%rip),%r[16-31]" -> "movq $foo,%r[16-31]"
      loc[-2] = 0xc7;
    } else if (loc[-2] == 0x03) {
      // "addq foo@gottpoff(%rip),%r[16-31]" -> "addq $foo,%r[16-31]"
      loc[-2] = 0x81;
    } else {
      Err(ctx) << getErrorLoc(l.sec, l.offset - 4)
               << "R_X86_64_CODE_4_GOTTPOFF must be used in MOVQ or ADDQ "
                  "instructions only";
    }
  } else {
    if (loc[-6] != 0x62) {
      Err(ctx) << getErrorLoc(l.sec, l.offset - 6)
               << "invalid prefix with R_X86_64_CODE_6_GOTTPOFF!";
      return;
    }
    // Check bits are satisfied:
    //   loc[-5]: X==1 (inverted polarity), (loc[-5] & 0x7) == 0x4
    //   loc[-4]: W==1, X2==1 (inverted polarity), pp==0b00(NP)
    //   loc[-3]: NF==1 or ND==1
    //   loc[-2]: opcode==0x1 or opcode==0x3
    //   loc[-1]: Mod==0b00, RM==0b101
    if (((loc[-5] & 0x47) == 0x44) && ((loc[-4] & 0x87) == 0x84) &&
        ((loc[-3] & 0x14) != 0) && (loc[-2] == 0x1 || loc[-2] == 0x3) &&
        ((loc[-1] & 0xc7) == 0x5)) {
      // "addq %reg1, foo@GOTTPOFF(%rip), %reg2" -> "addq $foo, %reg1, %reg2"
      // "addq foo@GOTTPOFF(%rip), %reg1, %reg2" -> "addq $foo, %reg1, %reg2"
      // "{nf} addq %reg1, foo@GOTTPOFF(%rip), %reg2"
      //   -> "{nf} addq $foo, %reg1, %reg2"
      // "{nf} addq name@GOTTPOFF(%rip), %reg1, %reg2"
      //   -> "{nf} addq $foo, %reg1, %reg2"
      // "{nf} addq name@GOTTPOFF(%rip), %reg" -> "{nf} addq $foo, %reg"
      loc[-2] = 0x81;
      // Move R bits to B bits in EVEX payloads and ModRM byte.
      const uint8_t evexPayload0 = loc[-5];
      if ((evexPayload0 & (1 << 7)) == 0)
        loc[-5] = (evexPayload0 | (1 << 7)) & ~(1 << 5);
      if ((evexPayload0 & (1 << 4)) == 0)
        loc[-5] = evexPayload0 | (1 << 4) | (1 << 3);
      *regSlot = 0xc0 | reg;
    } else {
      Err(ctx) << getErrorLoc(l.sec, l.offset - 6)
               << "R_X86_64_CODE_6_GOTTPOFF must be used in ADDQ instructions "
                  "with NDD/NF/NDD+NF only";
    }
  }

  // The original code used a PC relative relocation.
  // Need to compensate for the -4 it had in the addend.
  write32le(loc, val + 4);
}

static void relaxTlsLdToLe(Ctx &ctx, const RelocLoc &l, uint8_t *loc) {
  const uint8_t inst[] = {
      0x66, 0x66,                                           // .word 0x6666
      0x66,                                                 // .byte 0x66
      0x64, 0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00, // mov %fs:0,%rax
  };

  if (loc[4] == 0xe8) {
    // Convert
    //   leaq bar@tlsld(%rip), %rdi           # 48 8d 3d <Loc>
    //   callq __tls_get_addr@PLT             # e8 <disp32>
    //   leaq bar@dtpoff(%rax), %rcx
    // to
    //   .word 0x6666
    //   .byte 0x66
    //   mov %fs:0,%rax
    //   leaq bar@tpoff(%rax), %rcx
    memcpy(loc - 3, inst, sizeof(inst));
    return;
  }

  if (loc[4] == 0xff && loc[5] == 0x15) {
    // Convert
    //   leaq  x@tlsld(%rip),%rdi               # 48 8d 3d <Loc>
    //   call *__tls_get_addr@GOTPCREL(%rip)    # ff 15 <disp32>
    // to
    //   .long  0x66666666
    //   movq   %fs:0,%rax
    // See "Table 11.9: LD -> LE Code Transition (LP64)" in
    // https://raw.githubusercontent.com/wiki/hjl-tools/x86-psABI/x86-64-psABI-1.0.pdf
    loc[-3] = 0x66;
    memcpy(loc - 2, inst, sizeof(inst));
    return;
  }

  if (isPltOff64Tls(loc)) {
    // Convert
    //   leaq  bar@tlsld(%rip), %rdi
    //   movabsq $__tls_get_addr@pltoff, %rax
    //   addq %rbx, %rax
    //   call *%rax
    // to the following two instructions.
    const uint8_t inst[] = {
        0x66, 0x66, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00,
        0x00, 0x00, 0x00, 0x00,                               // 13-byte nop
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00, // movq %fs:0,%rax
    };
    memcpy(loc - 3, inst, sizeof(inst));
    return;
  }

  ErrAlways(ctx)
      << getErrorLoc(l.sec, l.offset - 3)
      << "expected R_X86_64_PLT32 or R_X86_64_GOTPCRELX after R_X86_64_TLSLD";
}

// A subset of relaxations can only be applied for no-PIC. This method
// handles such relaxations. Instructions encoding information was taken from:
// "Intel 64 and IA-32 Architectures Software Developer's Manual V2"
// (http://www.intel.com/content/dam/www/public/us/en/documents/manuals/
//    64-ia-32-architectures-software-developer-instruction-set-reference-manual-325383.pdf)
static void relaxGotNoPic(uint8_t *loc, uint64_t val, uint8_t op, uint8_t modRm,
                          bool isRex2) {
  const uint8_t rex = loc[-3];
  // Convert "test %reg, foo@GOTPCREL(%rip)" to "test $foo, %reg".
  if (op == 0x85) {
    // See "TEST-Logical Compare" (4-428 Vol. 2B),
    // TEST r/m64, r64 uses "full" ModR / M byte (no opcode extension).

    // ModR/M byte has form XX YYY ZZZ, where
    // YYY is MODRM.reg(register 2), ZZZ is MODRM.rm(register 1).
    // XX has different meanings:
    // 00: The operand's memory address is in reg1.
    // 01: The operand's memory address is reg1 + a byte-sized displacement.
    // 10: The operand's memory address is reg1 + a word-sized displacement.
    // 11: The operand is reg1 itself.
    // If an instruction requires only one operand, the unused reg2 field
    // holds extra opcode bits rather than a register code
    // 0xC0 == 11 000 000 binary.
    // 0x38 == 00 111 000 binary.
    // We transfer reg2 to reg1 here as operand.
    // See "2.1.3 ModR/M and SIB Bytes" (Vol. 2A 2-3).
    loc[-1] = 0xc0 | (modRm & 0x38) >> 3; // ModR/M byte.

    // Change opcode from TEST r/m64, r64 to TEST r/m64, imm32
    // See "TEST-Logical Compare" (4-428 Vol. 2B).
    loc[-2] = 0xf7;

    // Move R bit to the B bit in REX/REX2 byte.
    // REX byte is encoded as 0100WRXB, where
    // 0100 is 4bit fixed pattern.
    // REX.W When 1, a 64-bit operand size is used. Otherwise, when 0, the
    //   default operand size is used (which is 32-bit for most but not all
    //   instructions).
    // REX.R This 1-bit value is an extension to the MODRM.reg field.
    // REX.X This 1-bit value is an extension to the SIB.index field.
    // REX.B This 1-bit value is an extension to the MODRM.rm field or the
    // SIB.base field.
    // See "2.2.1.2 More on REX Prefix Fields " (2-8 Vol. 2A).
    //
    // REX2 prefix is encoded as 0xd5|M|R2|X2|B2|WRXB, where
    // 0xd5 is 1byte fixed pattern.
    // REX2's [W,R,X,B] have the same meanings as REX's.
    // REX2.M encodes the map id.
    // R2/X2/B2 provides the fifth and most siginicant bits of the R/X/B
    // register identifiers, each of which can now address all 32 GPRs.
    if (isRex2)
      loc[-3] = (rex & ~0x44) | (rex & 0x44) >> 2;
    else
      loc[-3] = (rex & ~0x4) | (rex & 0x4) >> 2;
    write32le(loc, val);
    return;
  }

  // If we are here then we need to relax the adc, add, and,
  // cmp, or, sbb, sub, xor instruction.

  // Convert "binop foo@GOTPCREL(%rip), %reg" to "binop $foo, %reg".
  // Logic is close to one for test instruction above, but we also
  // write opcode extension here, see below for details.
  loc[-1] = 0xc0 | (modRm & 0x38) >> 3 | (op & 0x3c); // ModR/M byte.

  // Primary opcode is 0x81, opcode extension is one of:
  // 000b = ADD, 001b is OR, 010b is ADC, 011b is SBB,
  // 100b is AND, 101b is SUB, 110b is XOR, 111b is CMP.
  // This value was wrote to MODRM.reg in a line above.
  // See "3.2 INSTRUCTIONS (A-M)" (Vol. 2A 3-15),
  // "INSTRUCTION SET REFERENCE, N-Z" (Vol. 2B 4-1) for
  // descriptions about each operation.
  loc[-2] = 0x81;
  if (isRex2)
    loc[-3] = (rex & ~0x44) | (rex & 0x44) >> 2;
  else
    loc[-3] = (rex & ~0x4) | (rex & 0x4) >> 2;
  write32le(loc, val);
}

static void relaxGot(uint8_t *loc, uint32_t type, uint64_t val) {
  const uint8_t op = loc[-2];
  const uint8_t modRm = loc[-1];

  // Convert "mov foo@GOTPCREL(%rip),%reg" to "lea foo(%rip),%reg".
  if (op == 0x8b) {
    loc[-2] = 0x8d;
    write32le(loc, val);
    return;
  }

  if (op != 0xff) {
    // We are relaxing a rip relative to an absolute, so compensate
    // for the old -4 addend.
    relaxGotNoPic(loc, val + 4, op, modRm, type == R_X86_64_CODE_4_GOTPCRELX);
    return;
  }

  // Convert call/jmp instructions.
  if (modRm == 0x15) {
    // ABI says we can convert "call *foo@GOTPCREL(%rip)" to "nop; call foo".
    // Instead we convert to "addr32 call foo" where addr32 is an instruction
    // prefix. That makes result expression to be a single instruction.
    loc[-2] = 0x67; // addr32 prefix
    loc[-1] = 0xe8; // call
    write32le(loc, val);
    return;
  }

  // Convert "jmp *foo@GOTPCREL(%rip)" to "jmp foo; nop".
  // jmp doesn't return, so it is fine to use nop here, it is just a stub.
  loc[-2] = 0xe9; // jmp
  loc[3] = 0x90;  // nop
  write32le(loc - 1, val + 1);
}

static void relaxTlsGdToIe(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                           uint64_t val) {
  if (l.type == R_X86_64_TLSGD) {
    if (isPltOff64Tls(loc)) {
      // Convert
      //   leaq x@tlsgd(%rip), %rdi             # 48 8d 3d <disp32>, TLSLD
      //   movabsq $__tls_get_addr@pltoff, %rax # 48 b8 <imm64>, PLTOFF64
      //   addq %REG, %rax
      //   callq *%rax
      // to the following three instructions.
      const uint8_t inst[] = {
          0x64, 0x48, 0x8b, 0x04, 0x25, 0x00, 0x00,
          0x00, 0x00,                            // mov %fs:0x0,%rax
          0x48, 0x03, 0x05, 0,    0,    0,    0, // addq x@gottpoff(%rip),%rax
          0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00,    // nopw 0x0(%rax,%rax,1)
      };
      memcpy(loc - 3, inst, sizeof(inst));
      // Both code sequences are PC relatives, but since we are moving the
      // constant forward by 9 bytes we have to subtract the value by 9.
      checkInt(l, val - 9, 32);
      write32le(loc + 9, val - 9);
      return;
    }
    // Convert
    //   .byte 0x66
    //   leaq x@tlsgd(%rip), %rdi
    //   .word 0x6666
    //   rex64
    //   call __tls_get_addr@plt
    // to the following two instructions.
    const uint8_t inst[] = {
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x00, 0x00,
        0x00, 0x00,                            // mov %fs:0x0,%rax
        0x48, 0x03, 0x05, 0,    0,    0,    0, // addq x@gottpoff(%rip),%rax
    };
    memcpy(loc - 4, inst, sizeof(inst));

    // Both code sequences are PC relatives, but since we are moving the
    // constant forward by 8 bytes we have to subtract the value by 8.
    checkInt(l, val - 8, 32);
    write32le(loc + 8, val - 8);
  } else {
    // Convert leaq x@tlsdesc(%rip), %REG to movq x@gottpoff(%rip), %REG.
    if ((loc[-3] & 0xfb) != 0x48 || loc[-2] != 0x8d ||
        (loc[-1] & 0xc7) != 0x05) {
      Err(ctx) << getErrorLoc(l.sec,
                              l.offset -
                                  (l.type == R_X86_64_GOTPC32_TLSDESC ? 3 : 4))
               << "R_X86_64_GOTPC32_TLSDESC/R_X86_64_CODE_4_GOTPC32_TLSDESC "
                  "must be used in leaq x@tlsdesc(%rip), %REG";
      return;
    }
    loc[-2] = 0x8b;
    checkInt(l, val, 32);
    write32le(loc, val);
  }
}

// The value of a branch that --branch-to-branch or --optimize-bb-jumps
// redirected.
static uint64_t getFixupVA(Ctx &ctx, const BranchFixup &fx) {
  if (fx.plt || (!fx.direct && isInPlt(ctx, fx.dest)))
    return getPltVA(ctx, fx.dest) + fx.addend;
  return getVA(ctx, fx.dest, fx.addend);
}

// As lld, a GOTPCRELX type whose expression is not R_GOT_PC is relaxed.
void X86_64::relocateAbs(const RelocLoc &l, uint8_t *loc, uint64_t val) const {
  if (relocatePlain(l, loc, l.type, val))
    return;
  switch (l.type) {
  case R_X86_64_GOTPCRELX:
  case R_X86_64_REX_GOTPCRELX:
  case R_X86_64_CODE_4_GOTPCRELX:
    relaxGot(loc, l.type, val);
    break;
  case R_X86_64_GOTPC32_TLSDESC:
  case R_X86_64_CODE_4_GOTPC32_TLSDESC:
  case R_X86_64_TLSDESC_CALL:
  case R_X86_64_TLSGD:
  case R_X86_64_TLSLD:
  case R_X86_64_GOTTPOFF:
  case R_X86_64_CODE_4_GOTTPOFF:
  case R_X86_64_CODE_6_GOTTPOFF:
    checkInt(l, val, 32);
    write32le(loc, val);
    break;
  case R_X86_64_TLSDESC:
    // The addend is stored in the second 64-bit word.
    write64le(loc + 8, val);
    break;
  default:
    // Undefined in lld: -r with a REL type that has an addend to read only.
    reportUnknownRelocation(l);
  }
}

// Side: the section has branch fixups, or relaxOnce() kept GOT loads, so
// that each relaxable one is looked up.
template <bool Dyn, bool Side>
static void relocate(Ctx &ctx, X86_64 &target, InputSection &sec, uint8_t *buf,
                     ArrayRef<Elf_Rela> rels,
                     ArrayRef<BranchFixup> fixups = {}) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const uint64_t secAddr = sec.getVA();
  const bool pic = Dyn && ctx.arg.isPic;
  const bool shared = Dyn && ctx.arg.shared;
  const bool ifuncNoplt = Dyn && ctx.arg.zIfuncNoplt;
  // As in scan: R_X86_64_32 has the dynamic form in x32.
  const bool x32 = Dyn && !ctx.arg.is64;
  std::conditional_t<Dyn, DynRelWriter, NoDynRelWriter> dyn(ctx, sec);
  for (const Elf_Rela *it = rels.begin(), *end = rels.end(); it < end; ++it) {
    const Elf_Rela &r = *it;
    const size_t i = it - rels.begin();
    const uint32_t type = r.getType(), symIdx = r.getSymbol();
    const uint64_t offset = r.r_offset;
    uint8_t *loc = buf + offset;
    const uint64_t p = secAddr + offset;
    const int64_t a = r.r_addend;
    const RelocLoc l{sec, offset, type, symIdx};
    if (Side && !fixups.empty() && fixups[0].relIdx == i) {
      const BranchFixup &fx = fixups[0];
      fixups = fixups.slice(1);
      // Without a type the jump is gone.
      if (!fx.type)
        continue;
      // The place is one byte if --optimize-bb-jumps gave a Jcc the
      // R_X86_64_PC8 of the jump behind it.
      unsigned bits = 32;
      uint64_t val;
      if (LLVM_LIKELY(fx.type == R_X86_64_PLT32 || fx.type == R_X86_64_PC32)) {
        val = getFixupVA(ctx, fx) - p;
      } else if (fx.jcc && fx.type == R_X86_64_PC8) {
        bits = 8;
        val = getFixupVA(ctx, fx) - p;
      } else {
        // Split-stack: lld applies the record as the scan left it.
        const GotRelax mode = gotRelaxMode(ctx, fx.type, a, loc);
        const bool kept = mode == GotRelax::None ||
                          (getSymFlags(f, symIdx) & NO_GOT_RELAX) ||
                          target.keepsGotLoad(sec, i);
        // A GOT load that was relaxed is a direct call of the fixup's symbol.
        if (!kept && mode == GotRelax::PC) {
          relaxGot(loc, fx.type, getVA(ctx, fx.dest, fx.addend) - p);
          continue;
        }
        if (!kept || !fx.dest.sym ||
            (fx.type != R_X86_64_GOTPCREL && fx.type != R_X86_64_GOTPCRELX &&
             fx.type != R_X86_64_REX_GOTPCRELX &&
             fx.type != R_X86_64_CODE_4_GOTPCRELX)) {
          ErrAlways(ctx)
              << "split-stack: a call of __morestack with relocation "
              << getRelocTypeName(ctx, fx.type) << " is not supported yet";
          continue;
        }
        // One that was not takes the GOT entry of the fixup's symbol; lld gives
        // it none, and without one the index is -1.
        val = fx.dest.sym->getGotVA(ctx) + fx.addend - p;
      }
      if (LLVM_UNLIKELY(val != uint64_t(SignExtend64(val, bits))))
        reportRangeError({sec, offset, fx.type, fx.dest.symIdx},
                         std::to_string(int64_t(val)), minIntN(bits),
                         maxIntN(bits), fx.dest);
      if (bits == 8)
        *loc = val;
      else
        write32le(loc, val);
      if (fx.jcc) {
        loc[-2] = 0x0f;
        loc[-1] = fx.jcc;
      }
      continue;
    }
    if (LLVM_UNLIKELY(ifuncNoplt) && isIfuncNopltType(type) &&
        isIfuncSym(f, symIdx) &&
        !((type == R_X86_64_TPOFF32 || type == R_X86_64_TPOFF64) && shared)) {
      // The place holds the addend under --apply-dynamic-relocs.
      if (dyn.relocateIfuncNoplt(type, symIdx, p, a) == DynPlace::Addend &&
          !relocatePlain(l, loc, type, a))
        relaxGot(loc, type, a);
      continue;
    }
    const bool preemptible = Dyn && isPreemptibleSym(f, symIdx);
    // Only then can a relocation be other than a link-time constant.
    const bool slow = Dyn && (preemptible || pic);
    uint64_t val;
    switch (type) {
    case R_X86_64_PC32:
    case R_X86_64_PC8:
    case R_X86_64_PC16:
    case R_X86_64_PC64:
      if (slow && (preemptible || isAbsoluteSym(f, symIdx)) &&
          dyn.relocate(RelGroup::Rel, DynRel::None, type, symIdx, offset, p,
                       a) == DynPlace::Skip)
        continue;
      val = getRelocSymVA(f, symIdx, a) - p;
      break;
    case R_X86_64_PLT32:
      val = (LLVM_UNLIKELY(preemptible || isInIplt(f, symIdx))
                 ? getPltVA(f, symIdx) + a
                 : getRelocSymVA(f, symIdx, a)) -
            p;
      break;
    case R_X86_64_8:
    case R_X86_64_16:
    case R_X86_64_32:
    case R_X86_64_32S:
      if (slow) {
        DynPlace place = dyn.relocate(RelGroup::Abs,
                                      LLVM_UNLIKELY(x32) && type == R_X86_64_32
                                          ? DynRel::Symbolic
                                          : DynRel::None,
                                      type, symIdx, offset, p, a);
        if (place == DynPlace::Skip)
          continue;
        // Only a symbolic one (x32) leaves the addend.
        if (place == DynPlace::Addend) {
          val = a;
          break;
        }
      }
      val = getRelocSymVA(f, symIdx, a);
      break;
    case R_X86_64_64:
      if (slow) {
        DynPlace place = dyn.relocate(
            RelGroup::Abs, LLVM_UNLIKELY(x32) ? DynRel::None : DynRel::Symbolic,
            type, symIdx, offset, p, a);
        if (place == DynPlace::Skip)
          continue;
        if (place == DynPlace::Addend) {
          write64le(loc, a);
          continue;
        }
      }
      write64le(loc, getRelocSymVA(f, symIdx, a));
      continue;
    case R_X86_64_GOTPC32:
    case R_X86_64_GOTPC64:
      val = ctx.in.gotPlt->getVA() + a - p;
      break;
    case R_X86_64_GOTOFF64:
      if (slow && dyn.relocate(RelGroup::Rel, DynRel::None, type, symIdx,
                               offset, p, a) == DynPlace::Skip)
        continue;
      val = getRelocSymVA(f, symIdx, a) - ctx.in.gotPlt->getVA();
      break;
    case R_X86_64_PLTOFF64:
      if (preemptible || isInIplt(f, symIdx)) {
        val = getPltVA(f, symIdx) + a - ctx.in.gotPlt->getVA();
        break;
      }
      if (slow && dyn.relocate(RelGroup::Rel, DynRel::None, type, symIdx,
                               offset, p, a) == DynPlace::Skip)
        continue;
      val = getRelocSymVA(f, symIdx, a) - ctx.in.gotPlt->getVA();
      break;
    case R_X86_64_GOT32:
    case R_X86_64_GOT64:
      val = getGotVA(f, symIdx) + a - ctx.in.gotPlt->getVA();
      break;
    case R_X86_64_GOTPCREL:
      val = getGotVA(f, symIdx) + a - p;
      break;
    case R_X86_64_GOTPCRELX:
    case R_X86_64_REX_GOTPCRELX:
    case R_X86_64_CODE_4_GOTPCRELX: {
      // The scan's test again: relax the instruction, or use the GOT entry.
      GotRelax mode = gotRelaxMode(ctx, type, a, loc);
      if (mode != GotRelax::None && !(getSymFlags(f, symIdx) & NO_GOT_RELAX)) {
        val = mode == GotRelax::NoPic ? getRelocSymVA(f, symIdx, a)
                                      : getRelocSymVA(f, symIdx, a) - p;
        if (!Side || !target.keepsGotLoad(sec, i)) {
          relaxGot(loc, type, val);
          continue;
        }
      }
      val = getGotVA(f, symIdx) + a - p;
      checkInt(l, val, 32);
      write32le(loc, val);
      continue;
    }
    case R_X86_64_TPOFF32:
    case R_X86_64_TPOFF64:
      // The scan reported an error.
      if (shared)
        continue;
      if (slow && dyn.relocate(RelGroup::Abs, DynRel::None, type, symIdx,
                               offset, p, a) == DynPlace::Skip)
        continue;
      val = getTpRel(f, symIdx, a);
      break;
    case R_X86_64_DTPOFF32:
    case R_X86_64_DTPOFF64:
      val = shared ? getRelocSymVA(f, symIdx, a) : getTpRel(f, symIdx, a);
      break;
    case R_X86_64_GOTTPOFF:
    case R_X86_64_CODE_4_GOTTPOFF:
    case R_X86_64_CODE_6_GOTTPOFF:
      if (shared || preemptible) {
        val = getGotVA(f, symIdx) + a - p;
        checkInt(l, val, 32);
        write32le(loc, val);
      } else {
        relaxTlsIeToLe(ctx, l, loc, getTpRel(f, symIdx, a));
      }
      continue;
    case R_X86_64_TLSGD:
      if (shared) {
        val = ctx.in.got->getVA() +
              getAux(f, symIdx).tlsGdIdx * ctx.target->gotEntrySize + a - p;
        checkInt(l, val, 32);
        write32le(loc, val);
        continue;
      }
      if (preemptible)
        relaxTlsGdToIe(ctx, l, loc, getGotVA(f, symIdx) + a - p);
      else
        relaxTlsGdToLe(ctx, l, loc, getTpRel(f, symIdx, a));
      ++it; // The paired call is gone.
      continue;
    case R_X86_64_GOTPC32_TLSDESC:
    case R_X86_64_CODE_4_GOTPC32_TLSDESC:
      if (shared) {
        val = ctx.in.got->getVA() +
              getAux(f, symIdx).tlsDescIdx * ctx.target->gotEntrySize + a - p;
        checkInt(l, val, 32);
        write32le(loc, val);
      } else if (preemptible) {
        relaxTlsGdToIe(ctx, l, loc, getGotVA(f, symIdx) + a - p);
      } else {
        relaxTlsGdToLe(ctx, l, loc, getTpRel(f, symIdx, a));
      }
      continue;
    case R_X86_64_TLSDESC_CALL:
      if (!shared)
        relaxTlsGdToLe(ctx, l, loc, getTpRel(f, symIdx, a));
      continue;
    case R_X86_64_TLSLD:
      if (shared) {
        val = ctx.in.got->getTlsIndexVA() + a - p;
        checkInt(l, val, 32);
        write32le(loc, val);
        continue;
      }
      relaxTlsLdToLe(ctx, l, loc);
      ++it; // The paired call is gone.
      continue;
    case R_X86_64_SIZE32:
    case R_X86_64_SIZE64:
      val = getSymSize(f, symIdx) + a;
      if (slow) {
        DynPlace place = dyn.relocate(RelGroup::Size, DynRel::Other, type,
                                      symIdx, offset, p, a);
        if (place == DynPlace::Skip)
          continue;
        if (place == DynPlace::Addend)
          val = a;
      }
      break;
    default:
      // R_X86_64_NONE, or a type the scan reported.
      continue;
    }
    relocatePlain(l, loc, type, val);
  }
}

// The relocations `rels` of `sec`, with the side tables.
static void relocateSide(Ctx &ctx, X86_64 &target, InputSection &sec,
                         uint8_t *buf, ArrayRef<Elf_Rela> rels,
                         ArrayRef<BranchFixup> fixups) {
  if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
    relocate<true, true>(ctx, target, sec, buf, rels, fixups);
  else
    relocate<false, true>(ctx, target, sec, buf, rels, fixups);
}

// True if relocation `i` follows a TLSGD or TLSLD that is optimized: lld's
// scan takes the two as one.
static bool followsTlsPair(Ctx &ctx, const Elf_Rela *relas, size_t i) {
  if (ctx.arg.shared)
    return false;
  size_t n = 0;
  auto isTlsPair = [](uint32_t t) {
    return t == R_X86_64_TLSGD || t == R_X86_64_TLSLD;
  };
  while (n != i && isTlsPair(relas[i - 1 - n].getType()))
    ++n;
  return n % 2;
}

void X86_64::relocateAlloc(InputSection &sec, uint8_t *buf,
                           ArrayRef<BranchFixup> fixups) {
  relocateSide(ctx, *this, sec, buf, readRelas(sec), fixups);
}

void X86_64::relocateAlloc(InputSection &sec, uint8_t *buf,
                           ArrayRef<Elf_Rela> relas) {
  relocateSide(ctx, *this, sec, buf, relas, getBranchFixups(ctx, sec));
}

// Out of line: relocateAlloc's frame is that of a link without side tables.
LLVM_ATTRIBUTE_NOINLINE bool X86_64::relocateAllocSide(InputSection &sec,
                                                       uint8_t *buf) {
  ArrayRef<BranchFixup> fixups = getBranchFixups(ctx, sec);
  if (keptGotLoads.empty() && fixups.empty())
    return false;
  relocateAlloc(sec, buf, fixups);
  return true;
}

// A split-stack prologue starts by checking the amount of stack remaining
// in one of two ways:
// A) Comparing of the stack pointer to a field in the tcb.
// B) Or a load of a stack pointer offset with an lea to r10 or r11.
bool X86_64::adjustPrologueForCrossSplitStack(uint8_t *loc, uint8_t *end,
                                              uint8_t stOther) const {
  if (!ctx.arg.is64) {
    ErrAlways(ctx) << "target doesn't support split stacks";
    return false;
  }
  if (loc + 8 >= end)
    return false;

  // Replace "cmp %fs:0x70,%rsp" and subsequent branch
  // with "stc, nopl 0x0(%rax,%rax,1)"
  if (memcmp(loc, "\x64\x48\x3b\x24\x25", 5) == 0) {
    memcpy(loc, "\xf9\x0f\x1f\x84\x00\x00\x00\x00", 8);
    return true;
  }

  // Adjust "lea X(%rsp),%rYY" to lea "(X - 0x4000)(%rsp),%rYY" where rYY could
  // be r10 or r11. The lea instruction feeds a subsequent compare which checks
  // if there is X available stack space. Making X larger effectively reserves
  // that much additional space. The stack grows downward so subtract the value.
  if (memcmp(loc, "\x4c\x8d\x94\x24", 4) == 0 ||
      memcmp(loc, "\x4c\x8d\x9c\x24", 4) == 0) {
    // The offset bytes are encoded four bytes after the start of the
    // instruction.
    write32le(loc + 4, read32le(loc + 4) - 0x4000);
    return true;
  }
  return false;
}

void X86_64::relocateAlloc(InputSection &sec, uint8_t *buf) {
  if (LLVM_UNLIKELY(hasSideTables) && relocateAllocSide(sec, buf))
    return;
  // SHT_REL and SHT_CREL take the instantiations with side tables.
  RelsOrRelas rels = sec.relsOrRelas();
  if (LLVM_UNLIKELY(!rels.isRela()))
    return X86_64::relocateAlloc(sec, buf, decodeRelasOnce(sec, rels));
  if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
    relocate<true, false>(ctx, *this, sec, buf, rels.relas);
  else
    relocate<false, false>(ctx, *this, sec, buf, rels.relas);
}

void X86_64::relocateNonAlloc(InputSection &sec, uint8_t *buf) {
  // Only --icf leaves symbols of folded sections to look for.
  invokeOnRelas(sec, [&](ArrayRef<Elf_Rela> rels, auto implicit) {
    if (LLVM_UNLIKELY(!ctx.arg.is64))
      relocateNonAllocPlain<true, X86_64Plain<true>>(ctx, sec, buf, rels,
                                                     implicit);
    else if (LLVM_UNLIKELY(ctx.arg.icf != ICFLevel::None))
      relocateNonAllocPlain<true, X86_64Plain<false>>(ctx, sec, buf, rels,
                                                      implicit);
    else
      relocateNonAllocPlain<false, X86_64Plain<false>>(ctx, sec, buf, rels,
                                                       implicit);
  });
}

void X86_64::relocateEh(EhInputSection &sec, uint8_t *buf) {
  const bool dyn = ctx.hasDynsym || ctx.arg.zIfuncNoplt;
  if (LLVM_UNLIKELY(!ctx.arg.is64))
    dyn ? relocateEhPlain<true, X86_64Plain<true>>(ctx, sec, buf)
        : relocateEhPlain<false, X86_64Plain<true>>(ctx, sec, buf);
  else
    dyn ? relocateEhPlain<true, X86_64Plain<false>>(ctx, sec, buf)
        : relocateEhPlain<false, X86_64Plain<false>>(ctx, sec, buf);
}

bool X86_64::keepsGotLoad(const InputSection &sec, uint32_t relIdx) const {
  auto it = keptGotLoads.find(&sec);
  return it != keptGotLoads.end() &&
         std::binary_search(it->second.begin(), it->second.end(), relIdx);
}

// Records the relaxed GOT loads of `sec` whose target is out of 32-bit reach.
// Returns true if a GOT entry was added.
bool X86_64::keepGotLoads(InputSection &sec) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const uint8_t *data = sec.content().data();
  ArrayRef<Elf_Rela> rels = readRelas(sec);
  bool changed = false;
  for (size_t i = 0, n = rels.size(); i != n; ++i) {
    const Elf_Rela &r = rels[i];
    uint32_t type = r.getType(), symIdx = r.getSymbol();
    if (type != R_X86_64_GOTPCRELX && type != R_X86_64_REX_GOTPCRELX &&
        type != R_X86_64_CODE_4_GOTPCRELX)
      continue;
    GotRelax mode = gotRelaxMode(ctx, type, r.r_addend, data + r.r_offset);
    if (mode == GotRelax::None || (getSymFlags(f, symIdx) & NO_GOT_RELAX))
      continue;
    uint64_t v = getRelocSymVA(f, symIdx, 0);
    if (mode == GotRelax::PC)
      v -= 4 + sec.getVA(r.r_offset);
    if (isInt<32>(v))
      continue;
    // lld's rel.expr = R_GOT_PC: the load is not looked at again.
    hasSideTables = true;
    std::vector<uint32_t> &kept = keptGotLoads[&sec];
    auto it = std::lower_bound(kept.begin(), kept.end(), uint32_t(i));
    if (it != kept.end() && *it == i)
      continue;
    kept.insert(it, i);
    changed |= addLateGotEntry(ctx, f, symIdx);
  }
  return changed;
}

// A relaxed GOT load needs its GOT entry back if its target ended up out of
// 32-bit reach. Returns true if a GOT entry was added.
bool X86_64::relaxOnce(int pass) {
  uint64_t minVA = UINT64_MAX, maxVA = 0;
  for (OutputSection *osec : ctx.outputSections) {
    if (!(osec->flags & SHF_ALLOC))
      continue;
    minVA = std::min(minVA, osec->addr);
    maxVA = std::max(maxVA, osec->addr + osec->size());
  }
  // If the max VA is under 2^31, GOTPCRELX relocations cannot overflow. In
  // -pie/-shared, the condition can be relaxed to test the max VA difference as
  // there is no R_RELAX_GOT_PC_NOPIC.
  if (isUInt<31>(maxVA) || (isUInt<31>(maxVA - minVA) && ctx.arg.isPic))
    return false;

  bool changed = false;
  for (OutputSection *osec : ctx.outputSections) {
    if (!(osec->flags & SHF_EXECINSTR))
      continue;
    for (const LayoutCommand &lc : osec->commands)
      for (InputSection *sec : lc.sections) {
        if (sec->kind == InputSection::Regular && sec->relSecIdx)
          changed |= keepGotLoads(*sec);
      }
  }
  return changed;
}

// The second opcode byte of the Jcc rel32 with the inverse condition: JE and
// JNE, JG and JLE, JGE and JL, JB and JAE, JBE and JA. 0 if there is none.
static uint8_t invertJcc(uint8_t op) {
  return (op >= 0x82 && op <= 0x87) || (op >= 0x8c && op <= 0x8f) ? op ^ 1 : 0;
}

// Deletes direct jump instruction in input sections that jumps to the
// following section as it is not required.  If there are two consecutive jump
// instructions, it checks if they can be flipped and one can be deleted.
// For example:
// .section .text
// a.BB.foo:
//    ...
//    10: jne aa.BB.foo
//    16: jmp bar
// aa.BB.foo:
//    ...
//
// can be converted to:
// a.BB.foo:
//   ...
//   10: je bar  #jne flipped to je and the jmp is deleted.
// aa.BB.foo:
//   ...
bool X86_64::deleteFallThruJmpInsn(InputSection &is, InputSection *nextIS) {
  const unsigned sizeOfDirectJmpInsn = 5;

  // Only a section that the scan recorded relocations of has some.
  if (nextIS == nullptr || is.kind != InputSection::Regular || !is.relSecIdx ||
      !(is.flags & SHF_ALLOC))
    return false;

  if (is.size < sizeOfDirectJmpInsn)
    return false;

  auto &f = *static_cast<ObjFile *>(is.file);
  ArrayRef<Elf_Rela> rels = getRelas(is);
  const Elf_Rela *relas = rels.data();
  const size_t num = rels.size();
  ArrayRef<BranchFixup> fixups = getBranchFixups(ctx, is);
  // lld's Relocation record: the input's, or as --branch-to-branch left it.
  auto getRecord = [&](size_t i) {
    auto fx = std::partition_point(
        fixups.begin(), fixups.end(),
        [=](const BranchFixup &fx) { return fx.relIdx < i; });
    if (fx != fixups.end() && fx->relIdx == i)
      return *fx;
    const Elf_Rela &r = relas[i];
    return BranchFixup{uint32_t(i),
                       r.getType(),
                       r.r_offset,
                       getRelocSymRef(f, r.getSymbol()),
                       r.r_addend,
                       nullptr,
                       r.getType() != R_X86_64_PLT32};
  };
  // Return the relocation index for input section IS with a specific Offset.
  // Returns the number of relocations if no such relocation is found.
  auto getRelocationWithOffset = [&](uint64_t offset) {
    for (size_t i = num; i-- != 0;)
      if (relas[i].r_offset == offset && !isDroppedByScan(is, relas, i))
        return i;
    return num;
  };
  // Return true if relocation i points to the first instruction in the
  // next section.
  auto isFallThruRelocation = [&](size_t i) {
    uint32_t type = relas[i].getType();
    if (type != R_X86_64_PLT32 && type != R_X86_64_PC32 && type != R_X86_64_PC8)
      return false;
    // -z ifunc-noplt: lld's record holds the addend alone.
    if (ctx.arg.zIfuncNoplt && type == R_X86_64_PLT32 &&
        isIfuncSym(f, relas[i].getSymbol()))
      return false;
    uint64_t addrLoc = is.getVA(relas[i].r_offset);
    uint64_t targetOffset = getFixupVA(ctx, getRecord(i)) - addrLoc;

    // If this jmp is a fall thru, the target offset is the beginning of the
    // next section.
    return addrLoc + 4 + targetOffset == nextIS->getVA();
  };
  auto setFixups = [&](std::initializer_list<BranchFixup> list) {
    if (!ctx.branchFixups)
      ctx.branchFixups = new BranchFixups;
    hasSideTables = true;
    SmallVector<BranchFixup, 0> &v = ctx.branchFixups->map[&is];
    for (const BranchFixup &fx : list) {
      auto it =
          std::partition_point(v.begin(), v.end(), [&](const BranchFixup &o) {
            return o.relIdx < fx.relIdx;
          });
      if (it != v.end() && it->relIdx == fx.relIdx)
        *it = fx;
      else
        v.insert(it, fx);
    }
  };

  // If this jmp insn can be removed, it is the last insn and the
  // relocation is 4 bytes before the end.
  size_t rIndex = getRelocationWithOffset(is.size - 4);
  if (rIndex == num)
    return false;
  const Elf_Rela &r = relas[rIndex];

  // Check if the relocation corresponds to a direct jmp.
  const uint8_t *secContents = is.content().data();
  // If it is not a direct jmp instruction, there is nothing to do here.
  if (*(secContents + r.r_offset - 1) != 0xe9)
    return false;

  // What is not applied: --emit-relocs with --branch-to-branch copies lld's
  // record, which keeps its symbol and addend and gets the offset 0.
  BranchFixup cancelled = getRecord(rIndex);
  cancelled.type = 0;
  cancelled.offset = 0;

  if (isFallThruRelocation(rIndex)) {
    // This is a fall thru and can be deleted.
    setFixups({cancelled});
    is.size -= sizeOfDirectJmpInsn;
    is.nopFiller = true;
    return true;
  }

  // Now, check if flip and delete is possible.
  const unsigned sizeOfJmpCCInsn = 6;
  // To flip, there must be at least one JmpCC and one direct jmp.
  if (is.size < sizeOfDirectJmpInsn + sizeOfJmpCCInsn)
    return false;

  size_t rbIndex = getRelocationWithOffset(is.size - sizeOfDirectJmpInsn - 4);
  if (rbIndex == num)
    return false;
  const Elf_Rela &rB = relas[rbIndex];

  const uint8_t *jmpInsnB = secContents + rB.r_offset - 1;
  if (jmpInsnB[-1] != 0x0f || !invertJcc(*jmpInsnB))
    return false;

  if (!isFallThruRelocation(rbIndex))
    return false;

  // jmpCC jumps to the fall thru block, the branch can be flipped and the
  // jmp can be deleted. Move R's values to rB except the offset.
  BranchFixup flipped = getRecord(rIndex);
  if ((flipped.type != R_X86_64_PLT32 && flipped.type != R_X86_64_PC32 &&
       flipped.type != R_X86_64_PC8) ||
      (ctx.arg.zIfuncNoplt && isIfuncSym(f, r.getSymbol()))) {
    ErrAlways(ctx) << "--optimize-bb-jumps: a jump with relocation "
                   << getRelocTypeName(ctx, flipped.type)
                   << (flipped.type == R_X86_64_PLT32 ? " to an ifunc" : "")
                   << " is not supported yet";
    return false;
  }
  flipped.relIdx = rbIndex;
  flipped.offset = rB.r_offset;
  flipped.jcc = invertJcc(*jmpInsnB);
  // Cancel R
  setFixups({flipped, cancelled});
  is.size -= sizeOfDirectJmpInsn;
  is.nopFiller = true;
  return true;
}

bool X86_64::isDroppedByScan(const InputSection &sec, const Elf_Rela *relas,
                             size_t i) const {
  auto &f = *static_cast<const ObjFile *>(sec.file);
  const Elf_Rela &r = relas[i];
  const uint32_t type = r.getType(), symIdx = r.getSymbol();
  if (type == R_X86_64_NONE)
    return true;
  // A TLSGD or TLSLD that is optimized takes the next relocation with it.
  if (followsTlsPair(ctx, relas, i) ||
      (ctx.arg.shared && type == R_X86_64_TLSDESC_CALL))
    return true;
  if (!ctx.hasDynsym && !ctx.arg.zIfuncNoplt)
    return false;
  // Dynamic relocations: recorded if the place is written.
  const bool tpoffShared =
      (type == R_X86_64_TPOFF32 || type == R_X86_64_TPOFF64) && ctx.arg.shared;
  if (ctx.arg.zIfuncNoplt && isIfuncNopltType(type) && isIfuncSym(f, symIdx) &&
      !tpoffShared)
    return !(ctx.arg.writeAddends && r.r_addend != 0);
  if (!isPreemptibleSym(f, symIdx) && !ctx.arg.isPic)
    return false;
  DynRelocContext dc(ctx, sec);
  if (type == ctx.target->symbolicRel)
    return dc.getPlace(RelGroup::Abs, DynRel::Symbolic, symIdx, r.r_offset,
                       r.r_addend) == DynPlace::Skip;
  if (type == R_X86_64_SIZE32 || type == R_X86_64_SIZE64)
    return dc.getPlace(RelGroup::Size, DynRel::Other, symIdx, r.r_offset,
                       r.r_addend) == DynPlace::Skip;
  return false;
}

namespace {
struct BranchToBranchTraits {
  // The relocation of a JMP rel32 is one byte into the instruction and
  // relative to its end.
  static constexpr uint64_t jumpRelocOffset = 1;
  static constexpr int64_t addendBias = 4;

  static std::optional<uint64_t> getControlTransferAddend(const ObjFile &f,
                                                          const Elf_Rela &r) {
    // Identify a control transfer relocation for the branch-to-branch
    // optimization. A "control transfer relocation" usually means a CALL or JMP
    // target but it also includes relative vtable relocations for example.
    //
    // We require the relocation type to be PLT32. With a relocation type of
    // PLT32 the value may be assumed to be used for branching directly to the
    // symbol and the addend is only used to produce the relocated value (hence
    // the effective addend is always 0). This is because if a PLT is needed the
    // addend will be added to the address of the PLT, and it doesn't make sense
    // to branch into the middle of a PLT. For example, relative vtable
    // relocations use PLT32 and 0 or a positive value as the addend but still
    // are used to branch to the symbol.
    //
    // STT_SECTION symbols are a special case on x86 because the LLVM assembler
    // uses them for branches to local symbols which are assembled as referring
    // to the section symbol with the addend equal to the symbol value - 4.
    if (r.getType() != R_X86_64_PLT32)
      return std::nullopt;
    if (isSectionSym(f, r.getSymbol()))
      return r.r_addend + 4;
    return 0;
  }

  // JMP immediate.
  static bool isJump(ArrayRef<uint8_t> content, uint64_t offset) {
    return content.size() > offset && content.data() && content[offset] == 0xe9;
  }
  // Unlike with getControlTransferAddend() it is valid to accept a PC32
  // relocation here because we know that this is actually a JMP and not some
  // other reference, so the interpretation is that we add 4 to the addend and
  // use that as the effective addend.
  static bool isJumpReloc(uint32_t type) {
    return type == R_X86_64_PC32 || type == R_X86_64_PLT32;
  }

  static BranchFixup makeFixup(uint32_t relIdx, const Elf_Rela &r1,
                               const SymRef &sym, const BranchFixup &r2) {
    // The STT_SECTION check handles the case described above. In that case
    // the original addend is irrelevant because it referred to an offset
    // within the original target section so we overwrite it.
    //
    // The +4 is here to compensate for r2.addend which will likely be -4,
    // but may also be addend-4 in case of a PC32 branch to symbol+addend.
    int64_t addend = isSectionSym(*sym.file, sym.symIdx)
                         ? r2.addend
                         : r1.r_addend + r2.addend + 4;
    return {relIdx,
            r1.getType(),
            r1.r_offset,
            r2.dest,
            addend,
            nullptr,
            r2.direct || r2.type == R_X86_64_PC32};
  }

  static bool isDroppedByScan(const InputSection &sec, const Elf_Rela *relas,
                              size_t i) {
    Ctx &ctx = sec.file->ctx;
    return static_cast<X86_64 &>(*ctx.target)
        .X86_64::isDroppedByScan(sec, relas, i);
  }
};
} // namespace

void X86_64::applyBranchToBranchOpt() {
  BranchToBranch<BranchToBranchTraits> opt(ctx);
  opt.run();
  hasSideTables |= ctx.branchFixups != nullptr;
  hasCfiJumpTable = opt.hasCfiJumpTable;
}

void X86_64::relocateSlice(InputSection &slice, uint8_t *buf,
                           ArrayRef<Elf_Rela> rels) {
  relocateSide(ctx, *this, slice, buf, rels, getBranchFixups(ctx, slice));
}

namespace {
// lld's slice of a SHT_LLVM_CFI_JUMP_TABLE section: an InputSection of the
// same file with part of the contents and of the relocations.
class JumpTableSlice final : public SyntheticSection {
  const uint8_t *data;
  // With offsets in the slice.
  ArrayRef<Elf_Rela> rels;

public:
  JumpTableSlice(Ctx &ctx, const InputSection &table, const uint8_t *data,
                 uint64_t size, ArrayRef<Elf_Rela> rels)
      : SyntheticSection(ctx, table.nameData, table.type, table.flags,
                         table.entsize),
        data(data), rels(rels) {
    file = table.file;
    entsize = table.entsize;
    this->size = size;
  }
  void writeTo(uint8_t *buf, size_t) override {
    memcpy(buf, data, size);
    static_cast<X86_64 &>(*ctx.target).relocateSlice(*this, buf, rels);
  }
};
} // namespace

void X86_64::relaxCFIJumpTables() {
  if (!hasCfiJumpTable)
    return;
  // Relax CFI jump tables.
  // - Split jump table into pieces and place target functions inside the jump
  //   table if small enough.
  // - Move jump table before last called function and delete last branch
  //   instruction.
  DenseMap<InputSection *, SmallVector<InputSection *, 0>> sectionReplacements;
  // lld's Relocation: a relocation that the scan recorded, and what
  // --branch-to-branch made of it.
  struct Rec {
    Elf_Rela r;
    const BranchFixup *fixup;
  };
  SmallVector<Rec, 0> rels;
  for (OutputSection *osec : ctx.outputSections) {
    if (!(osec->flags & SHF_EXECINSTR))
      continue;
    for (LayoutCommand &lc : osec->commands)
      for (InputSection *sec : lc.sections) {
        if (sec->type != SHT_LLVM_CFI_JUMP_TABLE || sec->entsize == 0 ||
            sec->size % sec->entsize != 0 || sec->kind != InputSection::Regular)
          continue;
        auto &f = *static_cast<ObjFile *>(sec->file);
        const uint64_t entsize = sec->entsize, size = sec->size;
        const uint8_t *data = sec->content().data();
        // A slice has neither a power of two as alignment nor the table's
        // place in .rela.dyn.
        DynRelCount *counts = f.dynRelCounts.load(std::memory_order_relaxed);
        if (!isPowerOf2_64(entsize) ||
            (counts &&
             (counts[sec->shndx].numRelative | counts[sec->shndx].numSymbolic |
              counts[sec->shndx].numRelr))) {
          ErrAlways(ctx) << "--branch-to-branch with a SHT_LLVM_CFI_JUMP_TABLE "
                            "section that has dynamic relocations or an entry "
                            "size that is not a power of two"
                            " is not supported yet";
          continue;
        }

        rels.clear();
        if (sec->relSecIdx) {
          ArrayRef<Elf_Rela> all = getRelas(*sec);
          ArrayRef<BranchFixup> fixups = getBranchFixups(ctx, *sec);
          for (size_t i = 0; i != all.size(); ++i) {
            while (!fixups.empty() && fixups[0].relIdx < i)
              fixups = fixups.slice(1);
            if (!isDroppedByScan(*sec, all.data(), i))
              rels.push_back({all[i], !fixups.empty() && fixups[0].relIdx == i
                                          ? &fixups[0]
                                          : nullptr});
          }
          // The order of lld's scan under --branch-to-branch.
          std::stable_sort(rels.begin(), rels.end(),
                           [](const Rec &l, const Rec &r) {
                             return l.r.r_offset < r.r.r_offset;
                           });
        }

        // We're going to replace the jump table with this list of sections.
        // This list will be made up of slices of the original section and
        // function bodies that were moved into the jump table.
        SmallVector<InputSection *, 0> replacements;

        // r is the only relocation in a jump table entry. Figure out whether
        // it is a branch pointing to the start of a statically known section
        // that hasn't already been moved while processing a different jump
        // table section, and if so return it.
        auto getMovableSection = [&](const Rec &r) -> InputSection * {
          const BranchFixup *fx = r.fixup && r.fixup->type ? r.fixup : nullptr;
          uint32_t type = fx ? fx->type : r.r.getType();
          if (type != R_X86_64_PC32 && type != R_X86_64_PLT32)
            return nullptr;
          SymRef sym = fx ? fx->dest : getRelocSymRef(f, r.r.getSymbol());
          InputSection *target;
          uint64_t value;
          if (const Symbol *s = sym.sym) {
            if (!s->isDefined() || s->isPreemptible || s->isGnuIFunc())
              return nullptr;
            target = s->section;
            value = s->value;
          } else {
            SymbolRef ref{sym.file, sym.symIdx};
            if (!ref.isLocalDefined() ||
                ref.elfSym().getType() == STT_GNU_IFUNC)
              return nullptr;
            target = ref.localSection();
            value = ref.elfSym().st_value;
          }
          // Usual addend for branch targets.
          if (value + (fx ? fx->addend : r.r.r_addend) != -4ull)
            return nullptr;
          // lld's dyn_cast<InputSection>: a merged section is none.
          if (!target || !target->isDirect() || (target->flags & SHF_MERGE) ||
              sectionReplacements.count(target))
            return nullptr;
          return target;
        };

        // Figure out the movable section for the last entry. We do this first
        // because the last entry controls which output section the jump table
        // is placed into, which affects move eligibility for other sections.
        InputSection *lastSec = nullptr;
        // If the jump table section is more aligned than the entry size, skip
        // this because there's no guarantee that we'll be able to emit a
        // padding section that places the last entry at a correctly aligned
        // address.
        if (sec->addralign() <= entsize && !rels.empty() &&
            rels.back().r.r_offset >= size - entsize &&
            !(rels.size() >= 2 &&
              rels[rels.size() - 2].r.r_offset >= size - entsize))
          lastSec = getMovableSection(rels.back());
        OutputSection *targetOutputSec;
        if (lastSec) {
          // If the last section is more aligned than the jump table, we need
          // to emit a padding section before the jump table to ensure that
          // the last section ends up at the correct alignment.
          if (lastSec->addralign() > sec->addralign()) {
            // We need to add enough padding to make this equal to zero.
            size_t mod = (size - entsize) % lastSec->addralign();
            if (mod != 0) {
              auto *pad = make<PaddingSection>(ctx, lastSec->addralign() - mod,
                                               lastSec->parent);
              pad->p2align = lastSec->p2align;
              replacements.push_back(pad);
            } else {
              sec->p2align = lastSec->p2align;
            }
          }

          // We've already decided to move the output section so make sure
          // that we don't try to move it again.
          sectionReplacements[lastSec] = {};
          targetOutputSec = lastSec->parent;
        } else {
          targetOutputSec = sec->parent;
        }

        // First, push the original jump table section. This is only so that
        // it can act as a relocation target. Later on, we will set the size
        // of the jump table section to 0 so that the slices and moved function
        // bodies become the actual relocation targets.
        replacements.push_back(sec);

        // Add the slice [begin, end) of the original section to the
        // replacement list. [rbegin, rend) is the slice of the relocation
        // list that covers [begin, end).
        auto addSectionSlice = [&](size_t begin, size_t end, size_t rbegin,
                                   size_t rend) {
          Elf_Rela *relas = allocN<Elf_Rela>(rend - rbegin);
          SmallVector<BranchFixup, 0> fixups;
          for (size_t i = rbegin; i != rend; ++i) {
            relas[i - rbegin] = rels[i].r;
            relas[i - rbegin].r_offset = rels[i].r.r_offset - begin;
            if (const BranchFixup *fx = rels[i].fixup) {
              fixups.push_back(*fx);
              fixups.back().relIdx = i - rbegin;
              fixups.back().offset -= begin;
            }
          }
          auto *slice =
              make<JumpTableSlice>(ctx, *sec, data + begin, end - begin,
                                   ArrayRef<Elf_Rela>(relas, rend - rbegin));
          if (!fixups.empty())
            ctx.branchFixups->map[slice] = std::move(fixups);
          replacements.push_back(slice);
        };

        // Walk the jump table entries other than the last one looking for
        // sections that are small enough to be moved into the jump table and
        // in the same section as the jump table's destination.
        size_t begin = 0, cur = 0, rbegin = 0, rcur = 0;
        while (cur != size - entsize) {
          size_t next = cur + entsize;
          size_t rnext = rcur;
          while (rnext != rels.size() && rels[rnext].r.r_offset < next)
            ++rnext;
          if (rcur + 1 == rnext) {
            if (InputSection *target = getMovableSection(rels[rcur]);
                target && target->size != 0 && target->size <= entsize &&
                target->addralign() <= entsize &&
                target->parent == targetOutputSec) {
              // Okay, we found a small enough section. Move it into the jump
              // table. First add a slice for the unmodified jump table
              // entries before this one. This slice may be of zero size if
              // two consecutive functions are moved to the jump table, and is
              // used to correctly align the target function.
              addSectionSlice(begin, cur, rbegin, rcur);
              // Add the target to our replacement list, and set the target's
              // replacement list to the empty list. This removes it from its
              // original position and adds it here, as well as causing
              // future getMovableSection() queries to return nullptr.
              replacements.push_back(target);
              sectionReplacements[target] = {};
              begin = next;
              rbegin = rnext;
            }
          }
          cur = next;
          rcur = rnext;
        }

        // Finally, process the last entry. If it is movable, move the entire
        // jump table behind it and delete the last entry (so that the last
        // function's body acts as the last jump table entry), otherwise leave
        // the jump table where it is and keep the last entry.
        if (lastSec) {
          addSectionSlice(begin, cur, rbegin, rcur);
          replacements.push_back(lastSec);
          sectionReplacements[sec] = {};
          for (InputSection *s : replacements)
            s->parent = lastSec->parent;
          sectionReplacements[lastSec] = std::move(replacements);
        } else {
          addSectionSlice(begin, size, rbegin, rels.size());
          for (InputSection *s : replacements)
            s->parent = sec->parent;
          sectionReplacements[sec] = std::move(replacements);
        }

        // Everything from the original section has been recreated, so delete
        // the original contents.
        if (ctx.branchFixups)
          ctx.branchFixups->map.erase(sec);
        sec->relSecIdx = 0;
        sec->size = 0;
      }
  }

  if (sectionReplacements.empty())
    return;

  // Now that we have the complete mapping of replacements, go through the
  // input section lists and apply the replacements.
  for (OutputSection *osec : ctx.outputSections) {
    if (!(osec->flags & SHF_EXECINSTR))
      continue;
    for (LayoutCommand &lc : osec->commands) {
      if (!lc.isInput())
        continue;
      SmallVector<InputSection *, 0> newSections;
      for (InputSection *sec : lc.sections) {
        auto i = sectionReplacements.find(sec);
        if (i == sectionReplacements.end())
          newSections.push_back(sec);
        else
          newSections.append(i->second.begin(), i->second.end());
      }
      InputSection **secs = allocN<InputSection *>(newSections.size());
      std::copy(newSections.begin(), newSections.end(), secs);
      lc.sections = {secs, newSections.size()};
    }
  }
}

void elf::setX86_64TargetInfo(Ctx &ctx) {
  if (ctx.arg.zRetpolineplt) {
    if (ctx.arg.zNow)
      ctx.target.reset(new RetpolineZNow(ctx));
    else
      ctx.target.reset(new Retpoline(ctx));
    return;
  }

  if (ctx.arg.andFeatures & GNU_PROPERTY_X86_FEATURE_1_IBT)
    ctx.target.reset(new IntelIBT(ctx));
  else
    ctx.target.reset(new X86_64(ctx));
}
