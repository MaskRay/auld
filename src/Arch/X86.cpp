//===- X86.cpp - port of lld/ELF/Arch/X86.cpp -----------------------------===//

// i386 (and IAMCU). RelocRecord.h has the scan and the apply; relTypes and
// X86Relocs say what a relocation type is.

#include "DynRelocs.h"
#include "DynamicSections.h"
#include "InputFiles.h"
#include "OutputSections.h"
#include "RelocRecord.h"
#include "Relocations.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include "Target.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

struct X86Relocs;

namespace {
class X86 : public RecordTarget<X86Relocs> {
public:
  X86(Ctx &ctx);
  bool readImplicitAddend(const uint8_t *buf, uint32_t type,
                          int64_t &a) const override;
  void writeGotPltHeader(uint8_t *buf) const override;
  void writeGotPlt(uint8_t *buf, const Symbol &s) const override;
  void writePltHeader(uint8_t *buf) const override;
  void writePlt(uint8_t *buf, const Symbol &sym,
                uint64_t pltEntryAddr) const override;
};

// If Intel Indirect Branch Tracking is enabled, we have to emit special PLT
// entries containing endbr32 instructions. A PLT entry will be split into two
// parts, one in .plt.sec (writePlt), and the other in .plt (writeIBTPlt).
class IntelIBT final : public X86 {
public:
  IntelIBT(Ctx &ctx) : X86(ctx) { pltHeaderSize = 0; }
  void writeGotPlt(uint8_t *buf, const Symbol &s) const override;
  void writePlt(uint8_t *buf, const Symbol &sym,
                uint64_t pltEntryAddr) const override;
  void writeIBTPlt(uint8_t *buf, size_t numEntries) const override;

  static const unsigned IBTPltHeaderSize = 16;
};

class Retpoline final : public X86 {
public:
  Retpoline(Ctx &);
  void writeGotPlt(uint8_t *buf, const Symbol &s) const override;
  void writePltHeader(uint8_t *buf) const override;
  void writePlt(uint8_t *buf, const Symbol &sym,
                uint64_t pltEntryAddr) const override;

private:
  uint8_t *writeLoad(uint8_t *buf, uint32_t slot) const;
};
} // namespace

X86::X86(Ctx &ctx) : RecordTarget(ctx) {
  copyRel = R_386_COPY;
  gotRel = R_386_GLOB_DAT;
  pltRel = R_386_JUMP_SLOT;
  iRelativeRel = R_386_IRELATIVE;
  relativeRel = R_386_RELATIVE;
  symbolicRel = R_386_32;
  tlsDescRel = R_386_TLS_DESC;
  tlsGotRel = R_386_TLS_TPOFF;
  tlsModuleIndexRel = R_386_TLS_DTPMOD32;
  tlsOffsetRel = R_386_TLS_DTPOFF32;
  gotBaseSymInGotPlt = true;
  gotEntrySize = 4;
  pltHeaderSize = 16;
  pltEntrySize = 16;
  ipltEntrySize = 16;
  trapInstr = {0xcc, 0xcc, 0xcc, 0xcc}; // 0xcc = INT3

  // Align to the non-PAE large page size (known as a superpage or huge page).
  // FreeBSD automatically promotes large, superpage-aligned allocations.
  defaultImageBase = 0x400000;
}

void X86::writeGotPltHeader(uint8_t *buf) const {
  write32le(buf, ctx.in.dynamic->getVA());
}

void X86::writeGotPlt(uint8_t *buf, const Symbol &s) const {
  // Entries in .got.plt initially points back to the corresponding
  // PLT entries with a fixed offset to skip the first instruction.
  write32le(buf, s.getPltVA(ctx) + 6);
}

void X86::writePltHeader(uint8_t *buf) const {
  // The GOT is addressed through %ebx or directly.
  const bool pic = ctx.arg.isPic;
  const uint8_t inst[] = {
      0xff, uint8_t(pic ? 0xb3 : 0x35), 0, 0, 0, 0, // pushl GOTPLT+4
      0xff, uint8_t(pic ? 0xa3 : 0x25), 0, 0, 0, 0, // jmp *GOTPLT+8
      0x90, 0x90, 0x90, 0x90,                       // nop
  };
  memcpy(buf, inst, sizeof(inst));
  const uint32_t gotPlt = pic ? 0 : ctx.in.gotPlt->getVA();
  write32le(buf + 2, gotPlt + 4);
  write32le(buf + 8, gotPlt + 8);
}

// The operand of the jmp through the GOT slot, relative to %ebx if PIC.
static uint32_t getPltSlot(Ctx &ctx, const Symbol &sym) {
  return sym.getGotPltVA(ctx) - (ctx.arg.isPic ? ctx.in.gotPlt->getVA() : 0);
}

void X86::writePlt(uint8_t *buf, const Symbol &sym,
                   uint64_t pltEntryAddr) const {
  unsigned relOff = ctx.in.relaPlt->entsize * sym.getPltIdx(ctx);
  const uint8_t inst[] = {
      0xff, uint8_t(ctx.arg.isPic ? 0xa3 : 0x25), 0, 0, 0, 0, // jmp *foo@GOT
      0x68, 0, 0, 0, 0, // pushl $reloc_offset
      0xe9, 0, 0, 0, 0, // jmp .PLT0@PC
  };
  memcpy(buf, inst, sizeof(inst));
  write32le(buf + 2, getPltSlot(ctx, sym));
  write32le(buf + 7, relOff);
  write32le(buf + 12, ctx.in.plt->getVA() - pltEntryAddr - 16);
}

void IntelIBT::writeGotPlt(uint8_t *buf, const Symbol &s) const {
  uint64_t va = ctx.in.ibtPlt->getVA() + IBTPltHeaderSize +
                s.getPltIdx(ctx) * pltEntrySize;
  write32le(buf, va);
}

void IntelIBT::writePlt(uint8_t *buf, const Symbol &sym,
                        uint64_t /*pltEntryAddr*/) const {
  const uint8_t inst[] = {
      0xf3, 0x0f, 0x1e, 0xfb, // endbr32
      0xff, uint8_t(ctx.arg.isPic ? 0xa3 : 0x25), 0, 0, 0, 0, // jmp *foo@GOT
      0x66, 0x0f, 0x1f, 0x44, 0, 0, // nop
  };
  memcpy(buf, inst, sizeof(inst));
  write32le(buf + 6, getPltSlot(ctx, sym));
}

void IntelIBT::writeIBTPlt(uint8_t *buf, size_t numEntries) const {
  writePltHeader(buf);
  buf += IBTPltHeaderSize;

  const uint8_t inst[] = {
      0xf3, 0x0f, 0x1e, 0xfb,    // endbr32
      0x68, 0,    0,    0,    0, // pushl $reloc_offset
      0xe9, 0,    0,    0,    0, // jmpq .PLT0@PC
      0x66, 0x90,                // nop
  };

  for (size_t i = 0; i < numEntries; ++i) {
    memcpy(buf, inst, sizeof(inst));
    write32le(buf + 5, i * sizeof(ELF32LE::Rel));
    write32le(buf + 10, -pltHeaderSize - sizeof(inst) * i - 30);
    buf += sizeof(inst);
  }
}

Retpoline::Retpoline(Ctx &ctx) : X86(ctx) {
  pltHeaderSize = 48;
  pltEntrySize = 32;
  ipltEntrySize = 32;
}

// Writes the load of a GOT slot into %eax, which is a byte longer if PIC, and
// returns its end.
uint8_t *Retpoline::writeLoad(uint8_t *buf, uint32_t slot) const {
  if (ctx.arg.isPic) {
    *buf++ = 0x8b; // mov slot(%ebx), %eax
    *buf++ = 0x83;
  } else {
    *buf++ = 0xa1; // mov slot, %eax
  }
  write32le(buf, slot);
  return buf + 4;
}

void Retpoline::writeGotPlt(uint8_t *buf, const Symbol &s) const {
  // The pushl of the PLT entry.
  write32le(buf, s.getPltVA(ctx) + (ctx.arg.isPic ? 17 : 16));
}

void Retpoline::writePltHeader(uint8_t *buf) const {
  const bool pic = ctx.arg.isPic;
  const uint32_t gotPlt = pic ? 0 : ctx.in.gotPlt->getVA();
  memset(buf, 0xcc, pltHeaderSize); // int3
  buf[0] = 0xff;                    // pushl GOTPLT+4
  buf[1] = pic ? 0xb3 : 0x35;
  write32le(buf + 2, gotPlt + 4);
  buf[6] = 0x50; // pushl %eax
  uint8_t *p = writeLoad(buf + 7, gotPlt + 8);
  const uint8_t loop[] = {
      0xe8, 0,    0,    0, 0, //       call next
      0xf3, 0x90,             // loop: pause
      0x0f, 0xae, 0xe8,       //       lfence
      0xeb, 0xf9,             //       jmp loop; .align 16
  };
  memcpy(p, loop, sizeof(loop));
  write32le(p + 1, buf + 0x20 - (p + 5));
  const uint8_t next[] = {
      0x89, 0x0c, 0x24,       // 20: next: mov %ecx, (%esp)
      0x8b, 0x4c, 0x24, 0x04, // 23:   mov 0x4(%esp), %ecx
      0x89, 0x44, 0x24, 0x04, // 27:   mov %eax ,0x4(%esp)
      0x89, 0xc8,             // 2b:   mov %ecx, %eax
      0x59,                   // 2d:   pop %ecx
      0xc3,                   // 2e:   ret
  };
  memcpy(buf + 0x20, next, sizeof(next));
}

void Retpoline::writePlt(uint8_t *buf, const Symbol &sym,
                         uint64_t pltEntryAddr) const {
  memset(buf, 0xcc, pltEntrySize); // int3
  buf[0] = 0x50;                   // pushl %eax
  uint8_t *p = writeLoad(buf + 1, getPltSlot(ctx, sym));
  const uint8_t insn[] = {
      0xe8, 0, 0, 0, 0, // call plt+0x20
      0xe9, 0, 0, 0, 0, // jmp loop, in the header
      0x68, 0, 0, 0, 0, // pushl $reloc_offset
      0xe9, 0, 0, 0, 0, // jmp plt+0
  };
  memcpy(p, insn, sizeof(insn));
  // The PLT relative to p.
  const uint32_t plt = ctx.in.plt->getVA() - pltEntryAddr - (p - buf);
  write32le(p + 1, plt + 0x20 - 5);
  write32le(p + 6, plt + (ctx.arg.isPic ? 0x12 : 0x11) - 10);
  write32le(p + 11, ctx.in.relaPlt->entsize * sym.getPltIdx(ctx));
  write32le(p + 16, plt - 20);
}

namespace {
struct RelType {
  RelocRecord rec; // of a TLS relocation in a DSO
  uint8_t bits;    // of the word that relocatePlain writes, or 0
};
} // namespace

static constexpr auto relTypes = [] {
  std::array<RelType, R_386_GOT32X + 1> t{};
  t[R_386_NONE] = {RelExpr::None, 0};
  t[R_386_8] = {RelExpr::Abs, 8};
  t[R_386_16] = {RelExpr::Abs, 16};
  t[R_386_32] = {RelExpr::Abs, 32};
  t[R_386_PC8] = {RelExpr::PC, 8};
  t[R_386_PC16] = {RelExpr::PC, 16};
  t[R_386_PC32] = {RelExpr::PC, 32};
  t[R_386_PLT32] = {RelExpr::PltPC, 32};
  t[R_386_GOTPC] = {{RelExpr::GotOnlyPC, 0, RecGotBase}, 32};
  t[R_386_GOTOFF] = {{RelExpr::GotRel, 0, RecGotBase}, 32};
  t[R_386_GOT32] = {{RelExpr::GotPlt, NEEDS_GOT, RecGotBase}, 32};
  t[R_386_GOT32X] = {{RelExpr::GotPlt, NEEDS_GOT, RecGotBase}, 32};
  t[R_386_TLS_LE] = {RelExpr::TpRel, 32};
  t[R_386_TLS_LE_32] = {RelExpr::TpRelNeg, 32};
  t[R_386_TLS_LDO_32] = {{RelExpr::Abs, 0, RecConstant}, 32};
  t[R_386_TLS_IE] = {{RelExpr::Got, NEEDS_TLSIE}, 32};
  t[R_386_TLS_GOTIE] = {{RelExpr::GotPlt, NEEDS_TLSIE, RecGotBase}, 32};
  t[R_386_TLS_GD] = {{RelExpr::TlsGd, NEEDS_TLSGD, RecGotBase}, 32};
  t[R_386_TLS_LDM] = {{RelExpr::TlsLd, 0, RecGotBase}, 32};
  t[R_386_TLS_GOTDESC] = {{RelExpr::TlsDesc, NEEDS_TLSDESC, RecGotBase}, 32};
  t[R_386_TLS_DESC_CALL] = {RelExpr::None, 32};
  // Dynamic relocations: written without a symbol.
  t[R_386_RELATIVE] = {RelExpr::Unknown, 32};
  t[R_386_TLS_DTPMOD32] = {RelExpr::Unknown, 32};
  t[R_386_TLS_DTPOFF32] = {RelExpr::Unknown, 32};
  t[R_386_TLS_TPOFF] = {RelExpr::Unknown, 32};
  t[R_386_TLS_TPOFF32] = {RelExpr::Unknown, 32};
  return t;
}();

static RelType getRelType(uint32_t type) {
  return type < relTypes.size() ? relTypes[type] : RelType{};
}

// lld's X86::getImplicitAddend; false if the type has no addend to read.
bool X86::readImplicitAddend(const uint8_t *buf, uint32_t type,
                             int64_t &a) const {
  switch (type) {
  case R_386_GLOB_DAT:
  case R_386_IRELATIVE:
  case R_386_TLS_GD_32:
  case R_386_TLS_IE_32:
    a = SignExtend64(read32le(buf), 32);
    return true;
  case R_386_TLS_DESC:
    a = SignExtend64(read32le(buf + 4), 32);
    return true;
  case R_386_NONE:
  case R_386_JUMP_SLOT:
    // These relocations are defined as not having an implicit addend.
    a = 0;
    return true;
  }
  switch (getRelType(type).bits) {
  case 8:
    a = SignExtend64(*buf, 8);
    return true;
  case 16:
    a = SignExtend64(read16le(buf), 16);
    return true;
  case 32:
    a = SignExtend64(read32le(buf), 32);
    return true;
  }
  return false;
}

// R_386_GOT32(X) is used for both absolute GOT access (foo@GOT, non-PIC,
// G + A => R_GOT) and register-relative GOT access (foo@GOT(%ebx), PIC,
// G + A - GOT => R_GOTPLT). The ModRM byte tells them apart.
static bool isAbsoluteGot(const uint8_t *data, uint64_t offset) {
  // Null for SHT_NOBITS.
  return data && offset && (data[offset - 1] & 0xc7) == 0x5;
}

// lld's X86::relocate: writes a value that needs no instruction rewriting.
// Returns false if the type is not of that kind.
static bool relocatePlain(const RelocLoc &l, uint8_t *loc, uint64_t val) {
  switch (l.type) {
  case R_386_8:
    // R_386_{PC,}{8,16} are not part of the i386 psABI, but they are
    // being used for some 16-bit programs such as boot loaders, so
    // we want to support them.
    checkIntUInt(l, val, 8);
    *loc = val;
    return true;
  case R_386_PC8:
    checkInt(l, val, 8);
    *loc = val;
    return true;
  case R_386_16:
    checkIntUInt(l, val, 16);
    write16le(loc, val);
    return true;
  case R_386_PC16:
    // R_386_PC16 is normally used with 16 bit code. In that situation
    // the PC is 16 bits, just like the addend. This means that it can
    // point from any 16 bit address to any other if the possibility
    // of wrapping is included.
    // The only restriction we have to check then is that the destination
    // address fits in 16 bits. That is impossible to do here. The problem is
    // that we are passed the final value, which already had the
    // current location subtracted from it.
    // We just check that Val fits in 17 bits. This misses some cases, but
    // should have no false positives.
    checkInt(l, val, 17);
    write16le(loc, val);
    return true;
  case R_386_TLS_DESC:
    // The addend is stored in the second 32-bit word.
    write32le(loc + 4, val);
    return true;
  }
  if (getRelType(l.type).bits != 32)
    return false;
  checkInt(l, val, 32);
  write32le(loc, val);
  return true;
}

// Relaxes general dynamic or TLSDESC to initial exec if `toIe`, else to local
// exec.
static void relaxTlsGd(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val,
                       bool toIe) {
  if (l.type == R_386_TLS_GD) {
    // Convert (loc[-2] == 0x04)
    //   leal x@tlsgd(, %ebx, 1), %eax
    //   call ___tls_get_addr@plt
    // or
    //   leal x@tlsgd(%reg), %eax
    //   call *___tls_get_addr@got(%reg)
    // to
    //   movl %gs:0, %eax
    //   addl x@gottpoff(%ebx), %eax, or subl x@ntpoff(%ebx), %eax
    const uint8_t movl[] = {0x65, 0xa1, 0, 0, 0, 0};
    uint8_t *w = loc[-2] == 0x04 ? loc - 3 : loc - 2;
    memcpy(w, movl, sizeof(movl));
    w[6] = toIe ? 0x03 : 0x81;
    w[7] = toIe ? 0x83 : 0xe8;
    write32le(w + 8, val);
  } else if (l.type == R_386_TLS_GOTDESC) {
    // Convert leal x@tlsdesc(%ebx), %eax to movl x@gotntpoff(%ebx), %eax or
    // leal x@ntpoff, %eax.
    //
    // Note: call *x@tlsdesc(%eax) may not immediately follow this instruction.
    if (memcmp(loc - 2, "\x8d\x83", 2)) {
      ErrAlways(ctx)
          << getErrorLoc(l.sec, l.offset - 2)
          << "R_386_TLS_GOTDESC must be used in leal x@tlsdesc(%ebx), %eax";
      return;
    }
    if (toIe)
      loc[-2] = 0x8b;
    else
      loc[-1] = 0x05;
    write32le(loc, val);
  } else {
    // Convert call *x@tlsdesc(%eax) to xchg ax, ax.
    loc[0] = 0x66;
    loc[1] = 0x90;
  }
}

// In some conditions, relocations can be optimized to avoid using GOT.
// This function does that for Initial Exec to Local Exec case.
static void relaxTlsIeToLe(uint8_t *loc, uint32_t type, uint64_t val) {
  // Ulrich's document section 6.2 says that @gotntpoff can
  // be used with MOVL or ADDL instructions.
  // @indntpoff is similar to @gotntpoff, but for use in
  // position dependent code.
  uint8_t reg = (loc[-1] >> 3) & 7;

  if (type == R_386_TLS_IE) {
    if (loc[-1] == 0xa1) {
      // "movl foo@indntpoff,%eax" -> "movl $foo,%eax"
      // This case is different from the generic case below because
      // this is a 5 byte instruction while below is 6 bytes.
      loc[-1] = 0xb8;
    } else if (loc[-2] == 0x8b) {
      // "movl foo@indntpoff,%reg" -> "movl $foo,%reg"
      loc[-2] = 0xc7;
      loc[-1] = 0xc0 | reg;
    } else {
      // "addl foo@indntpoff,%reg" -> "addl $foo,%reg"
      loc[-2] = 0x81;
      loc[-1] = 0xc0 | reg;
    }
  } else {
    if (loc[-2] == 0x8b) {
      // "movl foo@gottpoff(%rip),%reg" -> "movl $foo,%reg"
      loc[-2] = 0xc7;
      loc[-1] = 0xc0 | reg;
    } else {
      // "addl foo@gotntpoff(%rip),%reg" -> "leal foo(%reg),%reg"
      loc[-2] = 0x8d;
      loc[-1] = 0x80 | (reg << 3) | reg;
    }
  }
  write32le(loc, val);
}

static void relaxTlsLdToLe(uint8_t *loc) {
  if (loc[4] == 0xe8) {
    // Convert
    //   leal x(%reg),%eax
    //   call ___tls_get_addr@plt
    // to
    const uint8_t inst[] = {
        0x65, 0xa1, 0x00, 0x00, 0x00, 0x00, // movl %gs:0,%eax
        0x90,                               // nop
        0x8d, 0x74, 0x26, 0x00,             // leal 0(%esi,1),%esi
    };
    memcpy(loc - 2, inst, sizeof(inst));
    return;
  }

  // Convert
  //   leal x(%reg),%eax
  //   call *___tls_get_addr@got(%reg)
  // to
  const uint8_t inst[] = {
      0x65, 0xa1, 0x00, 0x00, 0x00, 0x00, // movl %gs:0,%eax
      0x8d, 0xb6, 0x00, 0x00, 0x00, 0x00, // leal (%esi),%esi
  };
  memcpy(loc - 2, inst, sizeof(inst));
}

struct X86Relocs : RecordBase<X86Relocs> {
  static constexpr bool gotPcIsPC = true, ifuncNoplt = true;

  LLVM_ATTRIBUTE_ALWAYS_INLINE static RelocRecord
  getRecord(Ctx &ctx, uint32_t type, const uint8_t *data, uint64_t offset,
            bool preemptible) {
    const RelocRecord rec = getRelType(type).rec;
    if ((type == R_386_GOT32 || type == R_386_GOT32X) &&
        isAbsoluteGot(data, offset))
      return {RelExpr::Got, NEEDS_GOT};
    if (ctx.arg.shared)
      return rec;
    const uint8_t relax = rec.mods | RecRelax;
    const uint8_t relaxCall = rec.mods | RecRelaxCall;
    switch (type) {
    case R_386_TLS_LDO_32:
      return {RelExpr::TpRel, 0, RecConstant};
    case R_386_TLS_IE:
    case R_386_TLS_GOTIE:
      if (preemptible)
        return rec;
      return {RelExpr::TpRel, 0, relax};
    case R_386_TLS_GD:
      if (preemptible)
        return {RelExpr::GotPlt, NEEDS_TLSIE, relaxCall};
      return {RelExpr::TpRelNeg, 0, relaxCall};
    case R_386_TLS_LDM:
      return {RelExpr::None, 0, relaxCall};
    case R_386_TLS_GOTDESC:
      if (preemptible)
        return {RelExpr::GotPlt, NEEDS_TLSIE, relax};
      return {RelExpr::TpRel, 0, relax};
    case R_386_TLS_DESC_CALL:
      return {RelExpr::None, 0, relax};
    }
    return rec;
  }

  static DynRel getDynRel(Ctx &, uint32_t type) {
    return type == R_386_32 ? DynRel::Symbolic : DynRel::Other;
  }
  static uint32_t getDynType(uint32_t type) {
    return type == R_386_TLS_LE      ? R_386_TLS_TPOFF
           : type == R_386_TLS_LE_32 ? R_386_TLS_TPOFF32
                                     : type;
  }

  static bool relocate(Ctx &, const RelocLoc &l, uint8_t *loc, uint64_t val) {
    return relocatePlain(l, loc, val);
  }
  static void relaxTls(Ctx &ctx, const RelocLoc &l, uint8_t *loc, RelExpr expr,
                       uint64_t val) {
    if (l.type == R_386_TLS_IE || l.type == R_386_TLS_GOTIE)
      relaxTlsIeToLe(loc, l.type, val);
    else if (l.type == R_386_TLS_LDM)
      relaxTlsLdToLe(loc);
    else
      relaxTlsGd(ctx, l, loc, val, expr == RelExpr::GotPlt);
  }

  // Of .eh_frame and non-SHF_ALLOC sections (TargetImpl.h).
  static PlainRel classify(uint32_t type) {
    const DynRel rel = type == R_386_32 ? DynRel::Symbolic : DynRel::Other;
    switch (getRelType(type).rec.expr) {
    case RelExpr::None:
      if (type != R_386_NONE)
        return {PlainExpr::Invalid};
      return {PlainExpr::None};
    case RelExpr::Abs:
      return {PlainExpr::Abs, rel};
    case RelExpr::PC:
      return {PlainExpr::PC, rel};
    case RelExpr::GotRel:
      return {PlainExpr::GotPltRel, rel};
    case RelExpr::GotOnlyPC:
      return {PlainExpr::GotPltOnlyPC, rel};
    default:
      return {PlainExpr::Invalid};
    }
  }
};

void elf::setX86TargetInfo(Ctx &ctx) {
  if (ctx.arg.zRetpolineplt)
    ctx.target.reset(new Retpoline(ctx));
  else if (ctx.arg.andFeatures & GNU_PROPERTY_X86_FEATURE_1_IBT)
    ctx.target.reset(new IntelIBT(ctx));
  else
    ctx.target.reset(new X86(ctx));
}
