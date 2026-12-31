//===- Target.cpp - target selection (lld/ELF/Target.cpp) -----------------===//

#include "Target.h"
#include "Relocations.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

void elf::setTarget(Ctx &ctx) {
  // inferMachineType has rejected the machines lld supports and auld does
  // not.
  switch (ctx.arg.emachine) {
  case EM_AARCH64:
    return setAArch64TargetInfo(ctx);
  case EM_ARM:
    return setARMTargetInfo(ctx);
  case EM_386:
  case EM_IAMCU:
    return setX86TargetInfo(ctx);
  case EM_PPC:
    return setPPCTargetInfo(ctx);
  case EM_PPC64:
    return setPPC64TargetInfo(ctx);
  case EM_RISCV:
    return setRISCVTargetInfo(ctx);
  case EM_X86_64:
    return setX86_64TargetInfo(ctx);
  default:
    Fatal(ctx) << "unsupported e_machine value: " << ctx.arg.emachine;
  }
}

bool TargetInfo::adjustPrologueForCrossSplitStack(uint8_t *loc, uint8_t *end,
                                                  uint8_t stOther) const {
  Err(ctx) << "target doesn't support split stacks";
  return false;
}

uint64_t TargetInfo::getImageBase() const {
  // Use --image-base if set. Fall back to the target default if not.
  if (ctx.arg.imageBase)
    return *ctx.arg.imageBase;
  return ctx.arg.isPic ? 0 : defaultImageBase;
}

int64_t TargetInfo::getImplicitAddend(ArrayRef<uint8_t> bytes, uint64_t offset,
                                      uint32_t type, bool report) const {
  // No type reads more than 8 bytes.
  uint8_t tail[8] = {};
  const uint8_t *p = tail;
  // SHT_NOBITS: zeros.
  if (LLVM_UNLIKELY(!bytes.data()))
    bytes = {};
  if (LLVM_LIKELY(offset < bytes.size() && bytes.size() - offset >= 8))
    p = bytes.data() + offset;
  else if (offset < bytes.size())
    memcpy(tail, bytes.data() + offset, bytes.size() - offset);
  int64_t a = 0;
  if (!readImplicitAddend(p, type, a) && report)
    reportNoImplicitAddend(ctx, type);
  return a;
}

void TargetInfo::relocateNoSym(const InputSection &sec, uint64_t offset,
                               uint8_t *loc, uint32_t type,
                               uint64_t val) const {
  relocateAbs({sec, offset, type, uint32_t(-1)}, loc, val);
}

StringRef elf::getRelocTypeName(Ctx &ctx, uint32_t type) {
#define ELF_RELOC(name, value)                                                 \
  case value:                                                                  \
    return #name;
  if (ctx.arg.emachine == EM_X86_64)
    switch (type) {
#include "llvm/BinaryFormat/ELFRelocs/x86_64.def"
    }
  else if (ctx.arg.emachine == EM_AARCH64)
    switch (type) {
#include "llvm/BinaryFormat/ELFRelocs/AArch64.def"
    }
  else if (ctx.arg.emachine == EM_386 || ctx.arg.emachine == EM_IAMCU)
    switch (type) {
#include "llvm/BinaryFormat/ELFRelocs/i386.def"
    }
  else if (ctx.arg.emachine == EM_PPC)
    switch (type) {
#include "llvm/BinaryFormat/ELFRelocs/PowerPC.def"
    }
  else if (ctx.arg.emachine == EM_RISCV)
    switch (type) {
#include "llvm/BinaryFormat/ELFRelocs/RISCV.def"
    }
  else if (ctx.arg.emachine == EM_ARM)
    switch (type) {
#include "llvm/BinaryFormat/ELFRelocs/ARM.def"
    }
  else if (ctx.arg.emachine == EM_PPC64)
    switch (type) {
#include "llvm/BinaryFormat/ELFRelocs/PowerPC64.def"
    }
#undef ELF_RELOC
  return "Unknown";
}
