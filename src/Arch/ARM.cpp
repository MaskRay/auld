//===- ARM.cpp - port of lld/ELF/Arch/ARM.cpp -----------------------------===//

// ARM and Thumb, little- and big-endian. The scan and the apply read SHT_REL
// relocations in place; every type is in both switches, which decide alike.

#include "DynRelocs.h"
#include "DynamicSections.h"
#include "InputFiles.h"
#include "OutputSections.h"
#include "Relocations.h"
#include "Support/ELFAttributeParser.h"
#include "Support/File.h"
#include "SymbolTable.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include "Target.h"
#include "TargetImpl.h"
#include "Thunks.h"
#include <fcntl.h>
#include <unistd.h>

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

namespace {
class ARM final : public TargetInfo {
public:
  ARM(Ctx &);
  uint32_t calcEFlags() const override;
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
  void relocateNoSym(const InputSection &sec, uint64_t offset, uint8_t *loc,
                     uint32_t type, uint64_t val) const override;
  void writeGotPlt(uint8_t *buf, const Symbol &s) const override;
  void writePltHeader(uint8_t *buf) const override;
  void writePlt(uint8_t *buf, const Symbol &sym,
                uint64_t pltEntryAddr) const override;
  uint32_t getThunkSectionSpacing() const override;
  bool inBranchRange(uint32_t type, uint64_t src, uint64_t dst) const override;
  bool needsThunk(uint32_t type, uint64_t branchAddr, const SymRef &s,
                  int64_t a) const override;
  void findOutOfRangeBranches(InputSection &sec,
                              ArenaVec<uint32_t> &out) const override;

  // --be8: the mapping symbols that the linker added to executable sections,
  // in the order it added them.
  SmallVector<const Symbol *, 0> syntheticMappingSymbols;
};
} // namespace

ARM::ARM(Ctx &ctx) : TargetInfo(ctx) {
  copyRel = R_ARM_COPY;
  relativeRel = R_ARM_RELATIVE;
  iRelativeRel = R_ARM_IRELATIVE;
  gotRel = R_ARM_GLOB_DAT;
  pltRel = R_ARM_JUMP_SLOT;
  symbolicRel = R_ARM_ABS32;
  tlsGotRel = R_ARM_TLS_TPOFF32;
  tlsModuleIndexRel = R_ARM_TLS_DTPMOD32;
  tlsOffsetRel = R_ARM_TLS_DTPOFF32;
  gotEntrySize = 4;
  pltHeaderSize = 32;
  pltEntrySize = 16;
  ipltEntrySize = 16;
  trapInstr = {0xd4, 0xd4, 0xd4, 0xd4};
  needsThunks = true;
  defaultMaxPageSize = 65536;
}

uint32_t ARM::calcEFlags() const {
  // The ABIFloatType is used by loaders to detect the floating point calling
  // convention.
  uint32_t abiFloatType = 0;

  // Set the EF_ARM_BE8 flag in the ELF header, if ELF file is big-endian
  // with BE-8 code.
  uint32_t armBE8 = 0;

  if (ctx.arg.armVFPArgs == ARMVFPArgKind::Base ||
      ctx.arg.armVFPArgs == ARMVFPArgKind::Default)
    abiFloatType = EF_ARM_ABI_FLOAT_SOFT;
  else if (ctx.arg.armVFPArgs == ARMVFPArgKind::VFP)
    abiFloatType = EF_ARM_ABI_FLOAT_HARD;

  if (!ctx.arg.isLE && ctx.arg.armBe8)
    armBE8 = EF_ARM_BE8;

  // We don't currently use any features incompatible with EF_ARM_EABI_VER5,
  // but we don't have any firm guarantees of conformance. Linux AArch64
  // kernels (as of 2016) require an EABI version to be set.
  return EF_ARM_EABI_VER5 | abiFloatType | armBE8;
}

// True if we should use Thumb PLTs, which currently require Thumb2, and are
// only used if the target does not have the ARM ISA.
static bool useThumbPLTs(Ctx &ctx) {
  return ctx.arg.armHasThumb2ISA && !ctx.arg.armHasArmISA;
}

void ARM::writeGotPlt(uint8_t *buf, const Symbol &) const {
  write32(ctx, buf, ctx.in.plt->getVA());
}

// Long form PLT Header that does not have any restrictions on the displacement
// of the .plt from the .got.plt.
static void writePltHeaderLong(Ctx &ctx, uint8_t *buf) {
  write32(ctx, buf + 0, 0xe52de004);  //     str lr, [sp,#-4]!
  write32(ctx, buf + 4, 0xe59fe004);  //     ldr lr, L2
  write32(ctx, buf + 8, 0xe08fe00e);  // L1: add lr, pc, lr
  write32(ctx, buf + 12, 0xe5bef008); //     ldr pc, [lr, #8]
  write32(ctx, buf + 16, 0x00000000); // L2: .word   &(.got.plt) - L1 - 8
  write32(ctx, buf + 20, 0xd4d4d4d4); //     Pad to 32-byte boundary
  write32(ctx, buf + 24, 0xd4d4d4d4); //     Pad to 32-byte boundary
  write32(ctx, buf + 28, 0xd4d4d4d4);
  uint64_t gotPlt = ctx.in.gotPlt->getVA();
  uint64_t l1 = ctx.in.plt->getVA() + 8;
  write32(ctx, buf + 16, gotPlt - l1 - 8);
}

// The default PLT header requires the .got.plt to be within 128 Mb of the
// .plt in the positive direction.
void ARM::writePltHeader(uint8_t *buf) const {
  if (useThumbPLTs(ctx)) {
    // The instruction sequence for thumb:
    //
    // 0: b500          push    {lr}
    // 2: f8df e008     ldr.w   lr, [pc, #0x8]          @ 0xe <func+0xe>
    // 6: 44fe          add     lr, pc
    // 8: f85e ff08     ldr     pc, [lr, #8]!
    // e:               .word   .got.plt - .plt - 16
    //
    // At 0x8, we want to jump to .got.plt, the -16 accounts for 8 bytes from
    // `pc` in the add instruction and 8 bytes for the `lr` adjustment.
    //
    uint64_t offset = ctx.in.gotPlt->getVA() - ctx.in.plt->getVA() - 16;
    write16(ctx, buf + 0, 0xb500);
    // Split into two halves to support endianness correctly.
    write16(ctx, buf + 2, 0xf8df);
    write16(ctx, buf + 4, 0xe008);
    write16(ctx, buf + 6, 0x44fe);
    // Split into two halves to support endianness correctly.
    write16(ctx, buf + 8, 0xf85e);
    write16(ctx, buf + 10, 0xff08);
    write32(ctx, buf + 12, offset);

    memcpy(buf + 16, trapInstr.data(), 4); // Pad to 32-byte boundary
    memcpy(buf + 20, trapInstr.data(), 4);
    memcpy(buf + 24, trapInstr.data(), 4);
    memcpy(buf + 28, trapInstr.data(), 4);
  } else {
    // Use a similar sequence to that in writePlt(), the difference is the
    // calling conventions mean we use lr instead of ip. The PLT entry is
    // responsible for saving lr on the stack, the dynamic loader is responsible
    // for reloading it.
    const uint32_t pltData[] = {
        0xe52de004, // L1: str lr, [sp,#-4]!
        0xe28fe600, //     add lr, pc,  #0x0NN00000 &(.got.plt - L1 - 4)
        0xe28eea00, //     add lr, lr,  #0x000NN000 &(.got.plt - L1 - 4)
        0xe5bef000, //     ldr pc, [lr, #0x00000NNN] &(.got.plt -L1 - 4)
    };

    uint64_t offset = ctx.in.gotPlt->getVA() - ctx.in.plt->getVA() - 4;
    if (!isUInt<27>(offset)) {
      // We cannot encode the Offset, use the long form.
      writePltHeaderLong(ctx, buf);
      return;
    }
    write32(ctx, buf + 0, pltData[0]);
    write32(ctx, buf + 4, pltData[1] | ((offset >> 20) & 0xff));
    write32(ctx, buf + 8, pltData[2] | ((offset >> 12) & 0xff));
    write32(ctx, buf + 12, pltData[3] | (offset & 0xfff));
    memcpy(buf + 16, trapInstr.data(), 4); // Pad to 32-byte boundary
    memcpy(buf + 20, trapInstr.data(), 4);
    memcpy(buf + 24, trapInstr.data(), 4);
    memcpy(buf + 28, trapInstr.data(), 4);
  }
}

// Long form PLT entries that do not have any restrictions on the displacement
// of the .plt from the .got.plt.
static void writePltLong(Ctx &ctx, uint8_t *buf, uint64_t gotPltEntryAddr,
                         uint64_t pltEntryAddr) {
  write32(ctx, buf + 0, 0xe59fc004);  //     ldr ip, L2
  write32(ctx, buf + 4, 0xe08cc00f);  // L1: add ip, ip, pc
  write32(ctx, buf + 8, 0xe59cf000);  //     ldr pc, [ip]
  write32(ctx, buf + 12, 0x00000000); // L2: .word   Offset(&(.got.plt) - L1 - 8
  uint64_t l1 = pltEntryAddr + 4;
  write32(ctx, buf + 12, gotPltEntryAddr - l1 - 8);
}

// The default PLT entries require the .got.plt to be within 128 Mb of the
// .plt in the positive direction.
void ARM::writePlt(uint8_t *buf, const Symbol &sym,
                   uint64_t pltEntryAddr) const {
  if (!useThumbPLTs(ctx)) {
    uint64_t offset = sym.getGotPltVA(ctx) - pltEntryAddr - 8;

    // The PLT entry is similar to the example given in Appendix A of ELF for
    // the Arm Architecture. Instead of using the Group Relocations to find the
    // optimal rotation for the 8-bit immediate used in the add instructions we
    // hard code the most compact rotations for simplicity. This saves a load
    // instruction over the long plt sequences.
    const uint32_t pltData[] = {
        0xe28fc600, // L1: add ip, pc,  #0x0NN00000  Offset(&(.got.plt) - L1 - 8
        0xe28cca00, //     add ip, ip,  #0x000NN000  Offset(&(.got.plt) - L1 - 8
        0xe5bcf000, //     ldr pc, [ip, #0x00000NNN] Offset(&(.got.plt) - L1 - 8
    };
    if (!isUInt<27>(offset)) {
      // We cannot encode the Offset, use the long form.
      writePltLong(ctx, buf, sym.getGotPltVA(ctx), pltEntryAddr);
      return;
    }
    write32(ctx, buf + 0, pltData[0] | ((offset >> 20) & 0xff));
    write32(ctx, buf + 4, pltData[1] | ((offset >> 12) & 0xff));
    write32(ctx, buf + 8, pltData[2] | (offset & 0xfff));
    memcpy(buf + 12, trapInstr.data(), 4); // Pad to 16-byte boundary
  } else {
    uint64_t offset = sym.getGotPltVA(ctx) - pltEntryAddr - 12;

    // A PLT entry will be:
    //
    //       movw ip, #<lower 16 bits>
    //       movt ip, #<upper 16 bits>
    //       add ip, pc
    //   L1: ldr.w pc, [ip]
    //       b L1
    //
    // where ip = r12 = 0xc
    InputSection &sec =
        sym.isInIplt ? static_cast<InputSection &>(*ctx.in.iplt) : *ctx.in.plt;
    const uint64_t off = pltEntryAddr - sec.getVA();

    // movw ip, #<lower 16 bits>
    write16(ctx, buf + 2, 0x0c00); // use `ip`
    relocateNoSym(sec, off, buf, R_ARM_THM_MOVW_ABS_NC, offset);

    // movt ip, #<upper 16 bits>
    write16(ctx, buf + 6, 0x0c00); // use `ip`
    relocateNoSym(sec, off + 4, buf + 4, R_ARM_THM_MOVT_ABS, offset);

    write16(ctx, buf + 8, 0x44fc);  // add ip, pc
    write16(ctx, buf + 10, 0xf8dc); // ldr.w   pc, [ip] (bottom half)
    write16(ctx, buf + 12, 0xf000); // ldr.w   pc, [ip] (upper half)
    write16(ctx, buf + 14, 0xe7fc); // Branch to previous instruction
  }
}

// lld's addPltHeaderSymbols and addPltSymbols, which PltSection::addSymbols
// and IpltSection::addSymbols call.
void elf::addARMPltSymbols(Ctx &ctx) {
  const bool thumb = useThumbPLTs(ctx);
  // The symbols of `n` entries from offset `off` of `isec`.
  auto addPltSymbols = [&](InputSection &isec, size_t n, uint64_t off) {
    for (; n; --n, off += ctx.target->pltEntrySize) {
      if (thumb) {
        addSyntheticLocal(ctx, "$t", STT_NOTYPE, off, 0, isec);
      } else {
        addSyntheticLocal(ctx, "$a", STT_NOTYPE, off, 0, isec);
        addSyntheticLocal(ctx, "$d", STT_NOTYPE, off + 12, 0, isec);
      }
    }
  };
  if (PltSection *plt = ctx.in.plt; plt && plt->isNeeded()) {
    if (thumb) {
      addSyntheticLocal(ctx, "$t", STT_NOTYPE, 0, 0, *plt);
      addSyntheticLocal(ctx, "$d", STT_NOTYPE, 12, 0, *plt);
    } else {
      addSyntheticLocal(ctx, "$a", STT_NOTYPE, 0, 0, *plt);
      addSyntheticLocal(ctx, "$d", STT_NOTYPE, 16, 0, *plt);
    }
    addPltSymbols(*plt, plt->entries.size(), ctx.target->pltHeaderSize);
  }
  if (IpltSection *iplt = ctx.in.iplt; iplt && iplt->isNeeded())
    addPltSymbols(*iplt, iplt->entries.size(), 0);
}

//===--- .ARM.attributes ---===//

// For ARM only, to set the EF_ARM_ABI_FLOAT_SOFT or EF_ARM_ABI_FLOAT_HARD
// flag in the ELF Header we need to look at Tag_ABI_VFP_args to find out how
// the input objects have been compiled.
static void updateARMVFPArgs(Ctx &ctx, const ARMAttributeParser &attributes,
                             const InputFile *f) {
  std::optional<unsigned> attr =
      attributes.getAttributeValue(ARMBuildAttrs::ABI_VFP_args);
  if (!attr)
    // If an ABI tag isn't present then it is implicitly given the value of 0
    // which maps to ARMBuildAttrs::BaseAAPCS. However many assembler files,
    // including some in glibc that don't use FP args (and should have value 3)
    // don't have the attribute so we do not consider an implicit value of 0
    // as a clash.
    return;

  unsigned vfpArgs = *attr;
  ARMVFPArgKind arg;
  switch (vfpArgs) {
  case ARMBuildAttrs::BaseAAPCS:
    arg = ARMVFPArgKind::Base;
    break;
  case ARMBuildAttrs::HardFPAAPCS:
    arg = ARMVFPArgKind::VFP;
    break;
  case ARMBuildAttrs::ToolChainFPPCS:
    // Tool chain specific convention that conforms to neither AAPCS variant.
    arg = ARMVFPArgKind::ToolChain;
    break;
  case ARMBuildAttrs::CompatibleFPAAPCS:
    // Object compatible with all conventions.
    return;
  default:
    ErrAlways(ctx) << f << ": unknown Tag_ABI_VFP_args value: " << vfpArgs;
    return;
  }
  // Follow ld.bfd and error if there is a mix of calling conventions.
  if (ctx.arg.armVFPArgs != arg && ctx.arg.armVFPArgs != ARMVFPArgKind::Default)
    ErrAlways(ctx) << f << ": incompatible Tag_ABI_VFP_args";
  else
    ctx.arg.armVFPArgs = arg;
}

// The ARM support in lld makes some use of instructions that are not available
// on all ARM architectures. Namely:
// - Use of BLX instruction for interworking between ARM and Thumb state.
// - Use of the extended Thumb branch encoding in relocation.
// - Use of the MOVT/MOVW instructions in Thumb Thunks.
// The ARM Attributes section contains information about the architecture chosen
// at compile time. We follow the convention that if at least one input object
// is compiled with an architecture that supports these features then lld is
// permitted to use them.
static void updateSupportedARMFeatures(Ctx &ctx,
                                       const ARMAttributeParser &attributes) {
  std::optional<unsigned> attr =
      attributes.getAttributeValue(ARMBuildAttrs::CPU_arch);
  if (!attr)
    return;
  auto arch = *attr;
  switch (arch) {
  case ARMBuildAttrs::Pre_v4:
  case ARMBuildAttrs::v4:
  case ARMBuildAttrs::v4T:
    // Architectures prior to v5 do not support BLX instruction
    break;
  case ARMBuildAttrs::v5T:
  case ARMBuildAttrs::v5TE:
  case ARMBuildAttrs::v5TEJ:
  case ARMBuildAttrs::v6:
  case ARMBuildAttrs::v6KZ:
  case ARMBuildAttrs::v6K:
    ctx.arg.armHasBlx = true;
    // Architectures used in pre-Cortex processors do not support
    // The J1 = 1 J2 = 1 Thumb branch range extension, with the exception
    // of Architecture v6T2 (arm1156t2-s and arm1156t2f-s) that do.
    break;
  default:
    // All other Architectures have BLX and extended branch encoding
    ctx.arg.armHasBlx = true;
    ctx.arg.armJ1J2BranchEncoding = true;
    if (arch != ARMBuildAttrs::v6_M && arch != ARMBuildAttrs::v6S_M)
      // All Architectures used in Cortex processors with the exception
      // of v6-M and v6S-M have the MOVT and MOVW instructions.
      ctx.arg.armHasMovtMovw = true;
    break;
  }

  // Only ARMv8-M or later architectures have CMSE support.
  std::optional<unsigned> profile =
      attributes.getAttributeValue(ARMBuildAttrs::CPU_arch_profile);
  if (!profile)
    return;
  if (arch >= ARMBuildAttrs::v8_M_Base &&
      profile == ARMBuildAttrs::MicroControllerProfile)
    ctx.arg.armCMSESupport = true;

  // The thumb PLT entries require Thumb2 which can be used on multiple archs.
  // For now, let's limit it to ones where ARM isn't available and we know have
  // Thumb2.
  std::optional<unsigned> armISA =
      attributes.getAttributeValue(ARMBuildAttrs::ARM_ISA_use);
  std::optional<unsigned> thumb =
      attributes.getAttributeValue(ARMBuildAttrs::THUMB_ISA_use);
  ctx.arg.armHasArmISA |= armISA && *armISA >= ARMBuildAttrs::Allowed;
  ctx.arg.armHasThumb2ISA |= thumb && *thumb >= ARMBuildAttrs::AllowThumb32;
}

void elf::readARMAttributes(Ctx &ctx, ObjFile &f, uint32_t i,
                            const Elf_Shdr &sec) {
  ARMAttributeParser attributes;
  ArrayRef<uint8_t> contents(f.data(sec), sec.sh_size);
  std::string e = attributes.parse(contents, !isBigEndian(f.ekind));
  if (!e.empty()) {
    InputSection isec(f, sec, i, f.getSectionName(sec));
    Warn(ctx) << &isec << ": " << e;
    return;
  }
  updateSupportedARMFeatures(ctx, attributes);
  updateARMVFPArgs(ctx, attributes, &f);
  // FIXME: Retain the first attribute section we see. The eglibc ARM
  // dynamic loaders require the presence of an attribute section for
  // dlopen to work. In a full implementation we would merge all attribute
  // sections.
  if (!ctx.armAttributesFile) {
    ctx.armAttributesFile = &f;
    ctx.armAttributesSec = i;
  }
}

//===--- .ARM.exidx ---===//

ARMExidxSyntheticSection::ARMExidxSyntheticSection(Ctx &ctx)
    : SyntheticSection(ctx, ".ARM.exidx", SHT_ARM_EXIDX,
                       SHF_ALLOC | SHF_LINK_ORDER, ctx.arg.wordsize) {}

static InputSection *findExidxSection(InputSection *isec) {
  for (InputSection *d : isec->dependentSections())
    if (d->type == SHT_ARM_EXIDX && d->isLive())
      return d;
  return nullptr;
}

static bool isValidExidxSectionDep(InputSection *isec) {
  return (isec->flags & SHF_ALLOC) && (isec->flags & SHF_EXECINSTR) &&
         isec->size > 0;
}

bool ARMExidxSyntheticSection::addSection(InputSection *isec) {
  if (isec->type == SHT_ARM_EXIDX) {
    if (InputSection *dep = isec->getLinkOrderDep())
      if (isValidExidxSectionDep(dep)) {
        exidxSections.push_back(isec);
        // Every exidxSection is 8 bytes, we need an estimate of
        // size before assignAddresses can be called. Final size
        // will only be known after finalize is called.
        size += 8;
      }
    return true;
  }

  if (isValidExidxSectionDep(isec)) {
    executableSections.push_back(isec);
    return false;
  }

  // FIXME: we do not output a relocation section when --emit-relocs is used
  // as we do not have relocation sections for linker generated table entries
  // and we would have to erase at a late stage relocations from merged entries.
  // Given that exception tables are already position independent and a binary
  // analyzer could derive the relocations we choose to erase the relocations.
  if (ctx.arg.emitRelocs && isec->type == SHT_REL)
    if (InputSection *ex = isec->getRelocatedSection())
      if (ex->type == SHT_ARM_EXIDX)
        return true;

  return false;
}

// References to .ARM.Extab Sections have bit 31 clear and are not the
// special EXIDX_CANTUNWIND bit-pattern.
static bool isExtabRef(uint32_t unwind) {
  return (unwind & 0x80000000) == 0 && unwind != 0x1;
}

// Return true if the .ARM.exidx section Cur can be merged into the .ARM.exidx
// section Prev, where Cur follows Prev in the table. This can be done if the
// unwinding instructions in Cur are identical to Prev. Linker generated
// EXIDX_CANTUNWIND entries are represented by nullptr as they do not have an
// InputSection.
static bool isDuplicateArmExidxSec(Ctx &ctx, InputSection *prev,
                                   InputSection *cur) {
  // Get the last table Entry from the previous .ARM.exidx section. If Prev is
  // nullptr then it will be a synthesized EXIDX_CANTUNWIND entry.
  uint32_t prevUnwind = 1;
  if (prev) {
    // A section too small for an entry is never merged into.
    if (prev->content().size() < 4)
      return false;
    prevUnwind = read32(prev->content().data() + prev->content().size() - 4,
                        !ctx.arg.isLE);
  }
  if (isExtabRef(prevUnwind))
    return false;

  // We consider the unwind instructions of an .ARM.exidx table entry
  // a duplicate if the previous unwind instructions if:
  // - Both are the special EXIDX_CANTUNWIND.
  // - Both are the same inline unwind instructions.
  // We do not attempt to follow and check links into .ARM.extab tables as
  // consecutive identical entries are rare and the effort to check that they
  // are identical is high.

  // If Cur is nullptr then this is synthesized EXIDX_CANTUNWIND entry.
  if (cur == nullptr)
    return prevUnwind == 1;

  ArrayRef<uint8_t> content = cur->content();
  for (size_t offset = 4; offset + 4 <= content.size(); offset += 8) {
    uint32_t curUnwind = read32(content.data() + offset, !ctx.arg.isLE);
    if (isExtabRef(curUnwind) || curUnwind != prevUnwind)
      return false;
  }
  // All table entries in this .ARM.exidx Section can be merged into the
  // previous Section.
  return true;
}

// The .ARM.exidx table must be sorted in ascending order of the address of the
// functions the table describes. std::optionally duplicate adjacent table
// entries can be removed. At the end of the function the executableSections
// must be sorted in ascending order of address, Sentinel is set to the
// InputSection with the highest address and any InputSections that have
// mergeable .ARM.exidx table entries are removed from it.
void ARMExidxSyntheticSection::finalizeContents() {
  // Ensure that any fixed-point iterations after the first see the original set
  // of sections.
  if (!originalExecutableSections.empty())
    executableSections = originalExecutableSections;
  else if (ctx.arg.enableNonContiguousRegions)
    originalExecutableSections = executableSections;

  // The executableSections and exidxSections that we use to derive the final
  // contents of this SyntheticSection are populated before
  // processSectionCommands() and ICF. A /DISCARD/ entry in SECTIONS command or
  // ICF may remove executable InputSections and their dependent .ARM.exidx
  // section that we recorded earlier.
  auto isDiscarded = [](const InputSection *isec) { return !isec->isLive(); };
  erase_if(exidxSections, isDiscarded);
  // We need to remove discarded InputSections and InputSections without
  // .ARM.exidx sections that if we generated the .ARM.exidx it would be out
  // of range.
  auto isDiscardedOrOutOfRange = [this](InputSection *isec) {
    if (!isec->isLive())
      return true;
    if (findExidxSection(isec))
      return false;
    int64_t off = static_cast<int64_t>(isec->getVA() - getVA());
    return off != SignExtend64(off, 31);
  };
  erase_if(executableSections, isDiscardedOrOutOfRange);

  // Sort the executable sections that may or may not have associated
  // .ARM.exidx sections by order of ascending address. This requires the
  // relative positions of InputSections and OutputSections to be known.
  auto compareByFilePosition = [](const InputSection *a,
                                  const InputSection *b) {
    OutputSection *aOut = a->parent;
    OutputSection *bOut = b->parent;

    if (aOut != bOut)
      return aOut->addr < bOut->addr;
    return a->outSecOff < b->outSecOff;
  };
  stable_sort(executableSections, compareByFilePosition);
  sentinel = executableSections.back();
  // std::optionally merge adjacent duplicate entries.
  if (ctx.arg.mergeArmExidx) {
    SmallVector<InputSection *, 0> selectedSections;
    selectedSections.reserve(executableSections.size());
    selectedSections.push_back(executableSections[0]);
    size_t prev = 0;
    for (size_t i = 1; i < executableSections.size(); ++i) {
      InputSection *ex1 = findExidxSection(executableSections[prev]);
      InputSection *ex2 = findExidxSection(executableSections[i]);
      if (!isDuplicateArmExidxSec(ctx, ex1, ex2)) {
        selectedSections.push_back(executableSections[i]);
        prev = i;
      }
    }
    executableSections = std::move(selectedSections);
  }
  // offset is within the SyntheticSection.
  size_t offset = 0;
  size = 0;
  for (InputSection *isec : executableSections) {
    if (InputSection *d = findExidxSection(isec)) {
      // lld sets offset alone: a symbol in d is right only once written.
      d->outSecOff = offset + outSecOff;
      d->parent = parent;
      offset += d->size;
    } else {
      offset += 8;
    }
  }
  // Size includes Sentinel.
  size = offset + 8;
}

InputSection *ARMExidxSyntheticSection::getLinkOrderDep() const {
  return executableSections.front();
}

// To write the .ARM.exidx table from the ExecutableSections we have three cases
// 1.) The InputSection has a .ARM.exidx InputSection in its dependent sections.
//     We write the .ARM.exidx section contents and apply its relocations.
// 2.) The InputSection does not have a dependent .ARM.exidx InputSection. We
//     must write the contents of an EXIDX_CANTUNWIND directly. We use the
//     start of the InputSection as the purpose of the linker generated
//     section is to terminate the address range of the previous entry.
// 3.) A trailing EXIDX_CANTUNWIND sentinel section is required at the end of
//     the table to terminate the address range of the final entry.
void ARMExidxSyntheticSection::writeTo(uint8_t *buf, size_t) {

  // A linker generated CANTUNWIND entry is made up of two words:
  // 0x0 with R_ARM_PREL31 relocation to target.
  // 0x1 with EXIDX_CANTUNWIND.
  uint64_t offset = 0;
  for (InputSection *isec : executableSections) {
    assert(isec->parent != nullptr);
    if (InputSection *d = findExidxSection(isec)) {
      ArrayRef<uint8_t> content = d->content();
      memcpy(buf + offset, content.data(), content.size());
      // Recalculate outSecOff as finalizeAddressDependentContent()
      // may have altered syntheticSection outSecOff.
      if (d->outSecOff != offset + outSecOff)
        d->outSecOff = offset + outSecOff;
      ctx.target->relocateAlloc(*d, buf + offset);
      offset += d->size;
    } else {
      // A Linker generated CANTUNWIND section.
      write32(ctx, buf + offset + 0, 0x0);
      write32(ctx, buf + offset + 4, 0x1);
      uint64_t s = isec->getVA();
      uint64_t p = getVA() + offset;
      ctx.target->relocateNoSym(*this, offset, buf + offset, R_ARM_PREL31,
                                s - p);
      offset += 8;
    }
  }
  // Write Sentinel CANTUNWIND entry.
  write32(ctx, buf + offset + 0, 0x0);
  write32(ctx, buf + offset + 4, 0x1);
  uint64_t s = sentinel->getVA(sentinel->size);
  uint64_t p = getVA() + offset;
  ctx.target->relocateNoSym(*this, offset, buf + offset, R_ARM_PREL31, s - p);
  assert(size == offset + 8);
}

bool ARMExidxSyntheticSection::isNeeded() const {
  return any_of(exidxSections,
                [](InputSection *isec) { return isec->isLive(); });
}

void elf::combineARMExidxSections(Ctx &ctx) {
  ARMExidxSyntheticSection &ex = *ctx.in.armExidx;
  for (ObjFile *f : ctx.objectFiles)
    for (InputSection *s : f->getSections())
      if (s && s != ctx.discardedSec && s->kind == InputSection::Regular &&
          s->isLive() && ex.addSection(s))
        s->kind = InputSection::Combined;
}

//===--- Relocations ---===//

// Rotate a 32-bit unsigned value right by a specified amt of bits.
static uint32_t rotr32(uint32_t val, uint32_t amt) {
  return (val >> amt) | (val << ((32 - amt) & 31));
}

// lld's getImplicitAddend; false if the type has no addend to read.
template <bool BE>
static bool readAddend(Ctx &ctx, const uint8_t *buf, uint32_t type,
                       int64_t &a) {
  auto read16 = [](const uint8_t *p) { return readE<uint16_t, BE>(p); };
  auto read32 = [](const uint8_t *p) { return readE<uint32_t, BE>(p); };
  switch (type) {
  default:
    return false;
  case R_ARM_ABS32:
  case R_ARM_BASE_PREL:
  case R_ARM_GLOB_DAT:
  case R_ARM_GOTOFF32:
  case R_ARM_GOT_BREL:
  case R_ARM_GOT_PREL:
  case R_ARM_IRELATIVE:
  case R_ARM_REL32:
  case R_ARM_RELATIVE:
  case R_ARM_SBREL32:
  case R_ARM_TARGET1:
  case R_ARM_TARGET2:
  case R_ARM_TLS_DTPMOD32:
  case R_ARM_TLS_DTPOFF32:
  case R_ARM_TLS_GD32:
  case R_ARM_TLS_IE32:
  case R_ARM_TLS_LDM32:
  case R_ARM_TLS_LE32:
  case R_ARM_TLS_LDO32:
  case R_ARM_TLS_TPOFF32:
    a = SignExtend64(read32(buf), 32);
    return true;
  case R_ARM_PREL31:
    a = SignExtend64(read32(buf), 31);
    return true;
  case R_ARM_CALL:
  case R_ARM_JUMP24:
  case R_ARM_PC24:
  case R_ARM_PLT32:
    a = SignExtend64(read32(buf) << 2, 26);
    return true;
  case R_ARM_THM_JUMP8:
    a = SignExtend64(read16(buf) << 1, 9);
    return true;
  case R_ARM_THM_JUMP11:
    a = SignExtend64(read16(buf) << 1, 12);
    return true;
  case R_ARM_THM_JUMP19: {
    // Encoding T3: A = S:J2:J1:imm10:imm6:0
    uint16_t hi = read16(buf);
    uint16_t lo = read16(buf + 2);
    a = SignExtend64(((hi & 0x0400) << 10) |     // S
                         ((lo & 0x0800) << 8) |  // J2
                         ((lo & 0x2000) << 5) |  // J1
                         ((hi & 0x003f) << 12) | // imm6
                         ((lo & 0x07ff) << 1),   // imm11:0
                     20);
    return true;
  }
  case R_ARM_THM_CALL:
    if (!ctx.arg.armJ1J2BranchEncoding) {
      // Older Arm architectures do not support R_ARM_THM_JUMP24 and have
      // different encoding rules and range due to J1 and J2 always being 1.
      uint16_t hi = read16(buf);
      uint16_t lo = read16(buf + 2);
      a = SignExtend64(((hi & 0x7ff) << 12) |   // imm11
                           ((lo & 0x7ff) << 1), // imm11:0
                       22);
      return true;
    }
    [[fallthrough]];
  case R_ARM_THM_JUMP24: {
    // Encoding B T4, BL T1, BLX T2: A = S:I1:I2:imm10:imm11:0
    // I1 = NOT(J1 EOR S), I2 = NOT(J2 EOR S)
    uint16_t hi = read16(buf);
    uint16_t lo = read16(buf + 2);
    a = SignExtend64(((hi & 0x0400) << 14) |                        // S
                         (~((lo ^ (hi << 3)) << 10) & 0x00800000) | // I1
                         (~((lo ^ (hi << 1)) << 11) & 0x00400000) | // I2
                         ((hi & 0x003ff) << 12) |                   // imm0
                         ((lo & 0x007ff) << 1),                     // imm11:0
                     24);
    return true;
  }
  // ELF for the ARM Architecture 4.6.1.1 the implicit addend for MOVW and
  // MOVT is in the range -32768 <= A < 32768
  case R_ARM_MOVW_ABS_NC:
  case R_ARM_MOVT_ABS:
  case R_ARM_MOVW_PREL_NC:
  case R_ARM_MOVT_PREL:
  case R_ARM_MOVW_BREL_NC:
  case R_ARM_MOVT_BREL: {
    uint64_t val = read32(buf) & 0x000f0fff;
    a = SignExtend64(((val & 0x000f0000) >> 4) | (val & 0x00fff), 16);
    return true;
  }
  case R_ARM_THM_MOVW_ABS_NC:
  case R_ARM_THM_MOVT_ABS:
  case R_ARM_THM_MOVW_PREL_NC:
  case R_ARM_THM_MOVT_PREL:
  case R_ARM_THM_MOVW_BREL_NC:
  case R_ARM_THM_MOVT_BREL: {
    // Encoding T3: A = imm4:i:imm3:imm8
    uint16_t hi = read16(buf);
    uint16_t lo = read16(buf + 2);
    a = SignExtend64(((hi & 0x000f) << 12) |    // imm4
                         ((hi & 0x0400) << 1) | // i
                         ((lo & 0x7000) >> 4) | // imm3
                         (lo & 0x00ff),         // imm8
                     16);
    return true;
  }
  case R_ARM_THM_ALU_ABS_G0_NC:
  case R_ARM_THM_ALU_ABS_G1_NC:
  case R_ARM_THM_ALU_ABS_G2_NC:
  case R_ARM_THM_ALU_ABS_G3:
    a = read16(buf) & 0xff;
    return true;
  case R_ARM_ALU_PC_G0:
  case R_ARM_ALU_PC_G0_NC:
  case R_ARM_ALU_PC_G1:
  case R_ARM_ALU_PC_G1_NC:
  case R_ARM_ALU_PC_G2: {
    // 12-bit immediate is a modified immediate made up of a 4-bit even
    // right rotation and 8-bit constant. After the rotation the value
    // is zero-extended. When bit 23 is set the instruction is an add, when
    // bit 22 is set it is a sub.
    uint32_t instr = read32(buf);
    uint32_t val = rotr32(instr & 0xff, ((instr & 0xf00) >> 8) * 2);
    a = (instr & 0x00400000) ? -int64_t(val) : int64_t(val);
    return true;
  }
  case R_ARM_LDR_PC_G0:
  case R_ARM_LDR_PC_G1:
  case R_ARM_LDR_PC_G2: {
    // ADR (literal) add = bit23, sub = bit22
    // LDR (literal) u = bit23 unsigned imm12
    bool u = read32(buf) & 0x00800000;
    uint32_t imm12 = read32(buf) & 0xfff;
    a = u ? int64_t(imm12) : -int64_t(imm12);
    return true;
  }
  case R_ARM_LDRS_PC_G0:
  case R_ARM_LDRS_PC_G1:
  case R_ARM_LDRS_PC_G2: {
    // LDRD/LDRH/LDRSB/LDRSH (literal) u = bit23 unsigned imm8
    uint32_t opcode = read32(buf);
    bool u = opcode & 0x00800000;
    uint32_t imm4l = opcode & 0xf;
    uint32_t imm4h = (opcode & 0xf00) >> 4;
    a = u ? int64_t(imm4h | imm4l) : -int64_t(imm4h | imm4l);
    return true;
  }
  case R_ARM_THM_ALU_PREL_11_0: {
    // Thumb2 ADR, which is an alias for a sub or add instruction with an
    // unsigned immediate.
    // ADR encoding T2 (sub), T3 (add) i:imm3:imm8
    uint16_t hi = read16(buf);
    uint16_t lo = read16(buf + 2);
    uint64_t imm = (hi & 0x0400) << 1 | // i
                   (lo & 0x7000) >> 4 | // imm3
                   (lo & 0x00ff);       // imm8
    // For sub, addend is negative, add is positive.
    a = (hi & 0x00f0) ? -imm : imm;
    return true;
  }
  case R_ARM_THM_PC8:
    // ADR and LDR (literal) encoding T1
    // From ELF for the ARM Architecture the initial signed addend is formed
    // from an unsigned field using expression (((imm8:00 + 4) & 0x3ff) – 4)
    // this trick permits the PC bias of -4 to be encoded using imm8 = 0xff
    a = ((((read16(buf) & 0xff) << 2) + 4) & 0x3ff) - 4;
    return true;
  case R_ARM_THM_PC12: {
    // LDR (literal) encoding T2, add = (U == '1') imm12
    bool u = read16(buf) & 0x0080;
    uint64_t imm12 = read16(buf + 2) & 0x0fff;
    a = u ? imm12 : -imm12;
    return true;
  }
  case R_ARM_NONE:
  case R_ARM_V4BX:
  case R_ARM_JUMP_SLOT:
    // These relocations are defined as not having an implicit addend.
    a = 0;
    return true;
  }
}

bool ARM::readImplicitAddend(const uint8_t *buf, uint32_t type,
                             int64_t &a) const {
  return invokeOnByteOrder(
      ctx, [&](auto be) { return readAddend<be>(ctx, buf, type, a); });
}

// lld's Symbol::isFunc and isInPlt for the symbol of a relocation.
static bool isFuncSym(const ObjFile &f, uint32_t symIdx) {
  if (symIdx >= f.getFirstGlobal())
    return f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]->isFunc();
  uint8_t type = f.getELFSyms()[symIdx].getType();
  // lld's handleNonPreemptibleIfunc makes a local ifunc whose address is taken
  // STT_FUNC: it is its .iplt entry.
  return type == STT_FUNC || (type == STT_GNU_IFUNC &&
                              (getSymFlags(f, symIdx) & HAS_DIRECT_RELOC) &&
                              getAux(f, symIdx).pltIdx != uint32_t(-1));
}
static bool isFuncSym(const RelocLoc &l) {
  return isFuncSym(*static_cast<const ObjFile *>(l.sec.file), l.symIdx);
}
static bool isInPltSym(const RelocLoc &l) {
  auto &f = *static_cast<const ObjFile *>(l.sec.file);
  if (l.symIdx >= f.getFirstGlobal())
    return f.getGlobalSymbols()[l.symIdx - f.getFirstGlobal()]->isInPlt(f.ctx);
  return getAux(f, l.symIdx).pltIdx != uint32_t(-1);
}

// Helper to produce message text when LLD detects that a CALL relocation to
// a non STT_FUNC symbol that may result in incorrect interworking between ARM
// or Thumb.
static void stateChangeWarning(Ctx &ctx, const RelocLoc &l) {
  auto &f = *static_cast<const ObjFile *>(l.sec.file);
  SymbolRef ref{&f, l.symIdx};
  std::string loc = getErrorLoc(l.sec, l.offset);
  std::string hint;
  {
    ELFSyncStream src(ctx, DiagLevel::None);
    src << l.sec.getSrcMsg("", l.offset);
    if (!src.os.empty())
      hint = "; " + src.os;
  }
  StringRef relt = getRelocTypeName(ctx, l.type);
  if (isSectionSym(f, l.symIdx)) {
    // Section symbols must be defined and in a section. Users cannot change
    // the type. Use the section name as getName() returns an empty string.
    const InputSection *sec =
        ref.isLocal() ? ref.localSection() : ref.global().section;
    Warn(ctx) << loc << "branch and link relocation: " << relt
              << " to STT_SECTION symbol " << (sec ? sec->name() : "")
              << " ; interworking not performed" << hint;
  } else {
    // Warn with hint on how to alter the symbol type.
    StringRef name = ref.isLocal() ? ref.localName() : ref.global().getName();
    Warn(ctx)
        << loc << "branch and link relocation: " << relt
        << " to non STT_FUNC symbol: " << name
        << " interworking not performed; consider using directive '.type "
        << name
        << ", %function' to give symbol type STT_FUNC if interworking between "
           "ARM and Thumb is required"
        << hint;
  }
}

static std::pair<uint32_t, uint32_t> getRemAndLZForGroup(unsigned group,
                                                         uint32_t val) {
  uint32_t rem, lz;
  do {
    lz = (val ? __builtin_clz(val) : 32) & ~1;
    rem = val;
    if (lz == 32) // implies rem == 0
      break;
    val &= 0xffffff >> lz;
  } while (group--);
  return {rem, lz};
}

template <bool BE>
static void encodeAluGroup(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                           uint64_t val, int group, bool check) {
  // ADD/SUB (immediate) add = bit23, sub = bit22
  // immediate field carries is a 12-bit modified immediate, made up of a 4-bit
  // even rotate right and an 8-bit immediate.
  uint32_t opcode = 0x00800000;
  if (val >> 63) {
    opcode = 0x00400000;
    val = -val;
  }
  uint32_t imm, lz;
  std::tie(imm, lz) = getRemAndLZForGroup(group, val);
  uint32_t rot = 0;
  if (lz < 24) {
    imm = rotr32(imm, 24 - lz);
    rot = (lz + 8) << 7;
  }
  if (check && imm > 0xff)
    Err(ctx) << getErrorLoc(l.sec, l.offset) << "unencodeable immediate " << val
             << " for relocation " << getRelocTypeName(ctx, l.type);
  writeE<uint32_t, BE>(loc, (readE<uint32_t, BE>(loc) & 0xff3ff000) | opcode |
                                rot | (imm & 0xff));
}

template <bool BE>
static void encodeLdrGroup(const RelocLoc &l, uint8_t *loc, uint64_t val,
                           int group) {
  // R_ARM_LDR_PC_Gn is S + A - P, we have ((S + A) | T) - P, if S is a
  // function then addr is 0 (modulo 2) and Pa is 0 (modulo 4) so we can clear
  // bottom bit to recover S + A - P.
  if (isFuncSym(l))
    val &= ~0x1;
  // LDR (literal) u = bit23
  uint32_t opcode = 0x00800000;
  if (val >> 63) {
    opcode = 0x0;
    val = -val;
  }
  uint32_t imm = getRemAndLZForGroup(group, val).first;
  checkUInt(l, imm, 12);
  writeE<uint32_t, BE>(loc,
                       (readE<uint32_t, BE>(loc) & 0xff7ff000) | opcode | imm);
}

template <bool BE>
static void encodeLdrsGroup(const RelocLoc &l, uint8_t *loc, uint64_t val,
                            int group) {
  // R_ARM_LDRS_PC_Gn is S + A - P, we have ((S + A) | T) - P, if S is a
  // function then addr is 0 (modulo 2) and Pa is 0 (modulo 4) so we can clear
  // bottom bit to recover S + A - P.
  if (isFuncSym(l))
    val &= ~0x1;
  // LDRD/LDRH/LDRSB/LDRSH (literal) u = bit23
  uint32_t opcode = 0x00800000;
  if (val >> 63) {
    opcode = 0x0;
    val = -val;
  }
  uint32_t imm = getRemAndLZForGroup(group, val).first;
  checkUInt(l, imm, 8);
  writeE<uint32_t, BE>(loc, (readE<uint32_t, BE>(loc) & 0xff7ff0f0) | opcode |
                                ((imm & 0xf0) << 4) | (imm & 0xf));
}

// lld's ARM::relocate: writes val as type l.type does; false for an unknown
// type. toThunk: the branch goes to a thunk's symbol in place of l.symIdx.
template <bool BE>
static bool relocate(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val,
                     bool toThunk = false) {
  auto read16 = [](const uint8_t *p) { return readE<uint16_t, BE>(p); };
  auto read32 = [](const uint8_t *p) { return readE<uint32_t, BE>(p); };
  auto write16 = [](uint8_t *p, uint16_t v) { writeE<uint16_t, BE>(p, v); };
  auto write32 = [](uint8_t *p, uint32_t v) { writeE<uint32_t, BE>(p, v); };
  val = SignExtend64(val, 32);
  switch (l.type) {
  case R_ARM_ABS32:
  case R_ARM_BASE_PREL:
  case R_ARM_GOTOFF32:
  case R_ARM_GOT_BREL:
  case R_ARM_GOT_PREL:
  case R_ARM_REL32:
  case R_ARM_RELATIVE:
  case R_ARM_SBREL32:
  case R_ARM_TARGET1:
  case R_ARM_TARGET2:
  case R_ARM_TLS_GD32:
  case R_ARM_TLS_IE32:
  case R_ARM_TLS_LDM32:
  case R_ARM_TLS_LDO32:
  case R_ARM_TLS_LE32:
  case R_ARM_TLS_TPOFF32:
  case R_ARM_TLS_DTPOFF32:
    write32(loc, val);
    break;
  case R_ARM_PREL31:
    checkInt(l, val, 31);
    write32(loc, (read32(loc) & 0x80000000) | (val & ~0x80000000));
    break;
  case R_ARM_CALL: {
    // R_ARM_CALL is used for BL and BLX instructions, for symbols of type
    // STT_FUNC we choose whether to write a BL or BLX depending on the
    // value of bit 0 of Val. With bit 0 == 1 denoting Thumb. If the symbol is
    // not of type STT_FUNC then we must preserve the original instruction.
    bool bit0Thumb = val & 1;
    bool isBlx = (read32(loc) & 0xfe000000) == 0xfa000000;
    bool isFunc = toThunk || isFuncSym(l);
    // lld 10.0 and before always used bit0Thumb when deciding to write a BLX
    // even when type not STT_FUNC.
    if (!isFunc && isBlx != bit0Thumb)
      stateChangeWarning(ctx, l);
    if (isFunc ? bit0Thumb : isBlx) {
      // The BLX encoding is 0xfa:H:imm24 where Val = imm24:H:'1'
      checkInt(l, val, 26);
      write32(loc, 0xfa000000 |                    // opcode
                       ((val & 2) << 23) |         // H
                       ((val >> 2) & 0x00ffffff)); // imm24
      break;
    }
    // BLX (always unconditional) instruction to an ARM Target, select an
    // unconditional BL.
    write32(loc, 0xeb000000 | (read32(loc) & 0x00ffffff));
    // fall through as BL encoding is shared with B
  }
    [[fallthrough]];
  case R_ARM_JUMP24:
  case R_ARM_PC24:
  case R_ARM_PLT32:
    checkInt(l, val, 26);
    write32(loc, (read32(loc) & ~0x00ffffff) | ((val >> 2) & 0x00ffffff));
    break;
  case R_ARM_THM_JUMP8:
    // We do a 9 bit check because val is right-shifted by 1 bit.
    checkInt(l, val, 9);
    write16(loc, (read16(loc) & 0xff00) | ((val >> 1) & 0x00ff));
    break;
  case R_ARM_THM_JUMP11:
    // We do a 12 bit check because val is right-shifted by 1 bit.
    checkInt(l, val, 12);
    write16(loc, (read16(loc) & 0xf800) | ((val >> 1) & 0x07ff));
    break;
  case R_ARM_THM_JUMP19:
    // Encoding T3: Val = S:J2:J1:imm6:imm11:0
    checkInt(l, val, 21);
    write16(loc, (read16(loc) & 0xfbc0) |        // opcode cond
                     ((val >> 10) & 0x0400) |    // S
                     ((val >> 12) & 0x003f));    // imm6
    write16(loc + 2, 0x8000 |                    // opcode
                         ((val >> 8) & 0x0800) | // J2
                         ((val >> 5) & 0x2000) | // J1
                         ((val >> 1) & 0x07ff)); // imm11
    break;
  case R_ARM_THM_CALL: {
    // R_ARM_THM_CALL is used for BL and BLX instructions, for symbols of type
    // STT_FUNC we choose whether to write a BL or BLX depending on the
    // value of bit 0 of Val. With bit 0 == 0 denoting ARM, if the symbol is
    // not of type STT_FUNC then we must preserve the original instruction.
    // PLT entries are always ARM state so we know we need to interwork.
    bool bit0Thumb = val & 1;
    bool useThumb = bit0Thumb || useThumbPLTs(ctx);
    bool isBlx = (read16(loc + 2) & 0x1000) == 0;
    bool funcOrPlt = toThunk || isFuncSym(l) || isInPltSym(l);
    // lld 10.0 and before always used bit0Thumb when deciding to write a BLX
    // even when type not STT_FUNC.
    if (!funcOrPlt && isBlx == useThumb)
      stateChangeWarning(ctx, l);
    if (funcOrPlt ? !useThumb : isBlx) {
      // We are writing a BLX. Ensure BLX destination is 4-byte aligned. As
      // the BLX instruction may only be two byte aligned. This must be done
      // before overflow check.
      val = alignTo(val, 4);
      write16(loc + 2, read16(loc + 2) & ~0x1000);
    } else {
      write16(loc + 2, (read16(loc + 2) & ~0x1000) | 1 << 12);
    }
    if (!ctx.arg.armJ1J2BranchEncoding) {
      // Older Arm architectures do not support R_ARM_THM_JUMP24 and have
      // different encoding rules and range due to J1 and J2 always being 1.
      checkInt(l, val, 23);
      write16(loc, 0xf000 |                         // opcode
                       ((val >> 12) & 0x07ff));     // imm11
      write16(loc + 2, (read16(loc + 2) & 0xd000) | // opcode
                           0x2800 |                 // J1 == J2 == 1
                           ((val >> 1) & 0x07ff));  // imm11
      break;
    }
  }
    // Fall through as rest of encoding is the same as B.W
    [[fallthrough]];
  case R_ARM_THM_JUMP24:
    // Encoding B  T4, BL T1, BLX T2: Val = S:I1:I2:imm10:imm11:0
    checkInt(l, val, 25);
    write16(loc, 0xf000 |                     // opcode
                     ((val >> 14) & 0x0400) | // S
                     ((val >> 12) & 0x03ff)); // imm10
    write16(loc + 2,
            (read16(loc + 2) & 0xd000) |                    // opcode
                (((~(val >> 10)) ^ (val >> 11)) & 0x2000) | // J1
                (((~(val >> 11)) ^ (val >> 13)) & 0x0800) | // J2
                ((val >> 1) & 0x07ff));                     // imm11
    break;
  case R_ARM_MOVW_ABS_NC:
  case R_ARM_MOVW_PREL_NC:
  case R_ARM_MOVW_BREL_NC:
    write32(loc, (read32(loc) & ~0x000f0fff) | ((val & 0xf000) << 4) |
                     (val & 0x0fff));
    break;
  case R_ARM_MOVT_ABS:
  case R_ARM_MOVT_PREL:
  case R_ARM_MOVT_BREL:
    write32(loc, (read32(loc) & ~0x000f0fff) | (((val >> 16) & 0xf000) << 4) |
                     ((val >> 16) & 0xfff));
    break;
  case R_ARM_THM_MOVT_ABS:
  case R_ARM_THM_MOVT_PREL:
  case R_ARM_THM_MOVT_BREL:
    // Encoding T1: A = imm4:i:imm3:imm8
    write16(loc, 0xf2c0 |                         // opcode
                     ((val >> 17) & 0x0400) |     // i
                     ((val >> 28) & 0x000f));     // imm4
    write16(loc + 2, (read16(loc + 2) & 0x8f00) | // opcode
                         ((val >> 12) & 0x7000) | // imm3
                         ((val >> 16) & 0x00ff)); // imm8
    break;
  case R_ARM_THM_MOVW_ABS_NC:
  case R_ARM_THM_MOVW_PREL_NC:
  case R_ARM_THM_MOVW_BREL_NC:
    // Encoding T3: A = imm4:i:imm3:imm8
    write16(loc, 0xf240 |                         // opcode
                     ((val >> 1) & 0x0400) |      // i
                     ((val >> 12) & 0x000f));     // imm4
    write16(loc + 2, (read16(loc + 2) & 0x8f00) | // opcode
                         ((val << 4) & 0x7000) |  // imm3
                         (val & 0x00ff));         // imm8
    break;
  case R_ARM_THM_ALU_ABS_G3:
    write16(loc, (read16(loc) & ~0x00ff) | ((val >> 24) & 0x00ff));
    break;
  case R_ARM_THM_ALU_ABS_G2_NC:
    write16(loc, (read16(loc) & ~0x00ff) | ((val >> 16) & 0x00ff));
    break;
  case R_ARM_THM_ALU_ABS_G1_NC:
    write16(loc, (read16(loc) & ~0x00ff) | ((val >> 8) & 0x00ff));
    break;
  case R_ARM_THM_ALU_ABS_G0_NC:
    write16(loc, (read16(loc) & ~0x00ff) | (val & 0x00ff));
    break;
  case R_ARM_ALU_PC_G0:
    encodeAluGroup<BE>(ctx, l, loc, val, 0, true);
    break;
  case R_ARM_ALU_PC_G0_NC:
    encodeAluGroup<BE>(ctx, l, loc, val, 0, false);
    break;
  case R_ARM_ALU_PC_G1:
    encodeAluGroup<BE>(ctx, l, loc, val, 1, true);
    break;
  case R_ARM_ALU_PC_G1_NC:
    encodeAluGroup<BE>(ctx, l, loc, val, 1, false);
    break;
  case R_ARM_ALU_PC_G2:
    encodeAluGroup<BE>(ctx, l, loc, val, 2, true);
    break;
  case R_ARM_LDR_PC_G0:
    encodeLdrGroup<BE>(l, loc, val, 0);
    break;
  case R_ARM_LDR_PC_G1:
    encodeLdrGroup<BE>(l, loc, val, 1);
    break;
  case R_ARM_LDR_PC_G2:
    encodeLdrGroup<BE>(l, loc, val, 2);
    break;
  case R_ARM_LDRS_PC_G0:
    encodeLdrsGroup<BE>(l, loc, val, 0);
    break;
  case R_ARM_LDRS_PC_G1:
    encodeLdrsGroup<BE>(l, loc, val, 1);
    break;
  case R_ARM_LDRS_PC_G2:
    encodeLdrsGroup<BE>(l, loc, val, 2);
    break;
  case R_ARM_THM_ALU_PREL_11_0: {
    // ADR encoding T2 (sub), T3 (add) i:imm3:imm8
    int64_t imm = val;
    uint16_t sub = 0;
    if (imm < 0) {
      imm = -imm;
      sub = 0x00a0;
    }
    checkUInt(l, imm, 12);
    write16(loc, (read16(loc) & 0xfb0f) | sub | (imm & 0x800) >> 1);
    write16(loc + 2,
            (read16(loc + 2) & 0x8f00) | (imm & 0x700) << 4 | (imm & 0xff));
    break;
  }
  case R_ARM_THM_PC8:
    // ADR and LDR literal encoding T1 positive offset only imm8:00
    // R_ARM_THM_PC8 is S + A - Pa, we have ((S + A) | T) - Pa, if S is a
    // function then addr is 0 (modulo 2) and Pa is 0 (modulo 4) so we can clear
    // bottom bit to recover S + A - Pa.
    if (isFuncSym(l))
      val &= ~0x1;
    checkUInt(l, val, 10);
    checkAlignment(l, val, 4);
    write16(loc, (read16(loc) & 0xff00) | (val & 0x3fc) >> 2);
    break;
  case R_ARM_THM_PC12: {
    // LDR (literal) encoding T2, add = (U == '1') imm12
    // imm12 is unsigned
    // R_ARM_THM_PC12 is S + A - Pa, we have ((S + A) | T) - Pa, if S is a
    // function then addr is 0 (modulo 2) and Pa is 0 (modulo 4) so we can clear
    // bottom bit to recover S + A - Pa.
    if (isFuncSym(l))
      val &= ~0x1;
    int64_t imm12 = val;
    uint16_t u = 0x0080;
    if (imm12 < 0) {
      imm12 = -imm12;
      u = 0;
    }
    checkUInt(l, imm12, 12);
    write16(loc, read16(loc) | u);
    write16(loc + 2, (read16(loc + 2) & 0xf000) | imm12);
    break;
  }
  default:
    return false;
  }
  return true;
}

void ARM::relocateAbs(const RelocLoc &l, uint8_t *loc, uint64_t val) const {
  bool known = invokeOnByteOrder(
      ctx, [&](auto be) { return relocate<be>(ctx, l, loc, val); });
  // Undefined in lld: -r with a REL type that has an addend to read only.
  if (!known)
    reportUnknownRelocation(l);
}

void ARM::relocateNoSym(const InputSection &sec, uint64_t offset, uint8_t *loc,
                        uint32_t type, uint64_t val) const {
  const RelocLoc l{sec, offset, type, uint32_t(-1)};
  invokeOnByteOrder(ctx,
                    [&](auto be) { return relocate<be>(ctx, l, loc, val); });
}

// The relocation types that lld's process() sees: -z ifunc-noplt turns a
// reference to an ifunc into a dynamic relocation.
static bool isIfuncNopltType(uint32_t type) {
  switch (type) {
  case R_ARM_V4BX:
  case R_ARM_THM_JUMP8:
  case R_ARM_THM_JUMP11:
  case R_ARM_MOVW_PREL_NC:
  case R_ARM_MOVT_PREL:
  case R_ARM_REL32:
  case R_ARM_THM_MOVW_PREL_NC:
  case R_ARM_THM_MOVT_PREL:
  case R_ARM_TLS_IE32:
  case R_ARM_TLS_GD32:
  case R_ARM_TLS_LDM32:
    return false;
  }
  return true;
}

// The types whose expression is RE_ARM_PCA: R_PC with the place aligned down
// to 4 bytes.
static bool isPcaType(uint32_t type) {
  switch (type) {
  case R_ARM_ALU_PC_G0:
  case R_ARM_ALU_PC_G0_NC:
  case R_ARM_ALU_PC_G1:
  case R_ARM_ALU_PC_G1_NC:
  case R_ARM_ALU_PC_G2:
  case R_ARM_LDR_PC_G0:
  case R_ARM_LDR_PC_G1:
  case R_ARM_LDR_PC_G2:
  case R_ARM_LDRS_PC_G0:
  case R_ARM_LDRS_PC_G1:
  case R_ARM_LDRS_PC_G2:
  case R_ARM_THM_ALU_PREL_11_0:
  case R_ARM_THM_PC8:
  case R_ARM_THM_PC12:
    return true;
  }
  return false;
}

static void setGotOffRel(Ctx &ctx) {
  if (!ctx.in.got->hasGotOffRel.load(std::memory_order_relaxed))
    ctx.in.got->hasGotOffRel.store(true, std::memory_order_relaxed);
}

// Dyn is false if the output has no dynamic symbol table: every relocation
// is then a link-time constant, and nothing is classified or counted.
template <bool Dyn, class Implicit>
static void scan(Ctx &ctx, InputSection &sec, ArrayRef<Elf_Rela> rels,
                 Implicit implicit) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const bool shared = Dyn && ctx.arg.shared;
  auto passIfunc = [&](uint32_t type, const Elf_Rela &r) {
    if (!isIfuncNopltType(type) || (type == R_ARM_TLS_LE32 && shared))
      return false;
    if (type == R_ARM_GOTOFF32 || type == R_ARM_BASE_PREL)
      setGotOffRel(ctx);
    return true;
  };
  // lld's process(): R_ABS, R_PC and the other expressions it decides alone.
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
    case R_ARM_V4BX:
      break;

      // Absolute relocations:
    case R_ARM_ABS32:
      process(dyn, r, type, symIdx, ifunc, slow, RelGroup::Abs,
              DynRel::Symbolic);
      break;
    case R_ARM_MOVW_ABS_NC:
    case R_ARM_MOVT_ABS:
    case R_ARM_THM_MOVW_ABS_NC:
    case R_ARM_THM_MOVT_ABS:
    case R_ARM_THM_ALU_ABS_G0_NC:
    case R_ARM_THM_ALU_ABS_G1_NC:
    case R_ARM_THM_ALU_ABS_G2_NC:
    case R_ARM_THM_ALU_ABS_G3:
      process(dyn, r, type, symIdx, ifunc, slow, RelGroup::Abs, DynRel::None);
      break;

      // PC-relative relocations (lld's processR_PC):
    case R_ARM_THM_JUMP8:
    case R_ARM_THM_JUMP11:
    case R_ARM_MOVW_PREL_NC:
    case R_ARM_MOVT_PREL:
    case R_ARM_REL32:
    case R_ARM_THM_MOVW_PREL_NC:
    case R_ARM_THM_MOVT_PREL:
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      if (slow && (s.preemptible || isAbsoluteSym(f, symIdx)))
        dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      break;
      // R_PC variant (place aligned down to 4-byte boundary):
    case R_ARM_ALU_PC_G0:
    case R_ARM_ALU_PC_G0_NC:
    case R_ARM_ALU_PC_G1:
    case R_ARM_ALU_PC_G1_NC:
    case R_ARM_ALU_PC_G2:
    case R_ARM_LDR_PC_G0:
    case R_ARM_LDR_PC_G1:
    case R_ARM_LDR_PC_G2:
    case R_ARM_LDRS_PC_G0:
    case R_ARM_LDRS_PC_G1:
    case R_ARM_LDRS_PC_G2:
    case R_ARM_THM_ALU_PREL_11_0:
    case R_ARM_THM_PC8:
    case R_ARM_THM_PC12:
      process(dyn, r, type, symIdx, ifunc, slow, RelGroup::Rel, DynRel::None);
      break;

      // PLT-generating relocations (lld's processR_PLT_PC): a call to a
      // non-preemptible function that is not an ifunc is direct.
    case R_ARM_CALL:
    case R_ARM_JUMP24:
    case R_ARM_PC24:
    case R_ARM_PLT32:
    case R_ARM_PREL31:
    case R_ARM_THM_JUMP19:
    case R_ARM_THM_JUMP24:
    case R_ARM_THM_CALL:
      if (ifunc || s.preemptible)
        setSymFlags(f, symIdx, NEEDS_PLT);
      else if (slow && isAbsoluteSym(f, symIdx))
        dyn.process(RelGroup::Rel, DynRel::None, type, symIdx, r.r_offset);
      break;

      // GOT relocations:
    case R_ARM_GOT_BREL:
    case R_ARM_GOT_PREL:
      setSymFlags(f, symIdx, NEEDS_GOT);
      break;
    case R_ARM_GOTOFF32:
      setGotOffRel(ctx);
      process(dyn, r, type, symIdx, ifunc, slow, RelGroup::Rel, DynRel::None);
      break;
    case R_ARM_BASE_PREL:
      setGotOffRel(ctx);
      if (ifunc)
        setSymFlags(f, symIdx, HAS_DIRECT_RELOC);
      break;

      // RE_ARM_SBREL relocations:
    case R_ARM_SBREL32:
    case R_ARM_MOVW_BREL_NC:
    case R_ARM_MOVW_BREL:
    case R_ARM_MOVT_BREL:
    case R_ARM_THM_MOVW_BREL_NC:
    case R_ARM_THM_MOVW_BREL:
    case R_ARM_THM_MOVT_BREL:
      process(dyn, r, type, symIdx, ifunc, slow, RelGroup::Abs, DynRel::None);
      break;

      // Platform-specific relocations:
    case R_ARM_TARGET1:
      if (ctx.arg.target1Rel)
        process(dyn, r, type, symIdx, ifunc, slow, RelGroup::Rel, DynRel::None);
      else
        process(dyn, r, type, symIdx, ifunc, slow, RelGroup::Abs,
                DynRel::Symbolic);
      break;
    case R_ARM_TARGET2:
      if (ctx.arg.target2 == Target2Policy::Rel)
        process(dyn, r, type, symIdx, ifunc, slow, RelGroup::Rel, DynRel::None);
      else if (ctx.arg.target2 == Target2Policy::Abs)
        process(dyn, r, type, symIdx, ifunc, slow, RelGroup::Abs, DynRel::None);
      else
        setSymFlags(f, symIdx, NEEDS_GOT);
      break;

      // TLS relocations (no optimization):
    case R_ARM_TLS_LE32:
      if (shared) {
        reportTlsLeInShared(f, sec, type, symIdx, r.r_offset);
        break;
      }
      process(dyn, r, type, symIdx, ifunc, slow, RelGroup::Abs, DynRel::None);
      break;
    case R_ARM_TLS_IE32:
      setSymFlags(f, symIdx, NEEDS_TLSIE);
      break;
    case R_ARM_TLS_GD32:
      setSymFlags(f, symIdx, NEEDS_TLSGD);
      break;
    case R_ARM_TLS_LDM32:
      ctx.needsTlsLd.store(true, std::memory_order_relaxed);
      break;
    case R_ARM_TLS_LDO32:
      process(dyn, r, type, symIdx, ifunc, slow, RelGroup::Abs, DynRel::None);
      break;

    default:
      reportUnknownRelocation(f, getErrorLoc(sec, r.r_offset), type, symIdx);
      break;
    }
  };
  scanRelocs<Dyn, /*NoneFirst=*/true>(ctx, sec, rels, implicit, passIfunc,
                                      scanOne);
}

void ARM::scanSection(InputSection &sec) {
  const bool dyn = ctx.hasDynsym || ctx.arg.zIfuncNoplt;
  invokeOnRelas(sec, [&](ArrayRef<Elf_Rela> rels, auto implicit) {
    dyn ? scan<true>(ctx, sec, rels, implicit)
        : scan<false>(ctx, sec, rels, implicit);
  });
  // ctx.in.armExidx writes the .ARM.exidx sections, but not their dynamic
  // relocations.
  if (dyn && sec.type == SHT_ARM_EXIDX)
    if (const DynRelCount *c = static_cast<ObjFile *>(sec.file)->dynRelCounts;
        c && (c[sec.shndx].numRelative | c[sec.shndx].numSymbolic |
              c[sec.shndx].numRelr))
      ErrAlways(ctx) << &sec
                     << ": dynamic relocations in .ARM.exidx sections are not "
                        "supported yet";
}

// The plain relocations (TargetImpl.h): lld's getRelExpr knows only these.
template <bool BE> struct ARMPlain {
  static constexpr bool gotPcIsPC = false, riscvExprs = false,
                        undefPCIsPlace = true, ehLocIsOutput = false;
  LLVM_ATTRIBUTE_ALWAYS_INLINE static PlainRel classify(uint32_t type) {
    switch (type) {
    case R_ARM_NONE:
      return {PlainExpr::None};
    case R_ARM_ABS32:
      return {PlainExpr::Abs, DynRel::Symbolic};
    case R_ARM_TLS_LDO32:
      return {PlainExpr::Abs, DynRel::None};
    case R_ARM_REL32:
      return {PlainExpr::PC, DynRel::None};
    case R_ARM_SBREL32:
      return {PlainExpr::ArmSbrel, DynRel::None};
    }
    return {PlainExpr::Invalid};
  }
  static void write(Ctx &ctx, const RelocLoc &l, uint8_t *loc, uint64_t val) {
    relocate<BE>(ctx, l, loc, val);
  }
  static void writeTombstone(Ctx &ctx, const RelocLoc &l, uint8_t *loc,
                             uint64_t val) {
    relocate<BE>(ctx, l, loc, val);
  }
};

void ARM::scanEhSection(EhInputSection &sec) {
  invokeOnByteOrder(ctx, [&](auto be) {
    if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
      scanEhPlain<true, ARMPlain<be>>(ctx, sec);
    else
      scanEhPlain<false, ARMPlain<be>>(ctx, sec);
  });
}

// The ARM and AArch64 ABI handle pc-relative relocations to undefined weak
// references specially. The general rule is that the value of the symbol in
// this context is the address of the place P. A further special case is that
// branch relocations to an undefined weak reference resolve to the next
// instruction.
static uint32_t getARMUndefinedRelativeWeakVA(uint32_t type, uint32_t a,
                                              uint32_t p) {
  switch (type) {
  // Unresolved branch relocations to weak references resolve to next
  // instruction, this will be either 2 or 4 bytes on from P.
  case R_ARM_THM_JUMP8:
  case R_ARM_THM_JUMP11:
    return p + 2 + a;
  case R_ARM_CALL:
  case R_ARM_JUMP24:
  case R_ARM_PC24:
  case R_ARM_PLT32:
  case R_ARM_PREL31:
  case R_ARM_THM_JUMP19:
  case R_ARM_THM_JUMP24:
    return p + 4 + a;
  case R_ARM_THM_CALL:
    // We don't want an interworking BLX to ARM
    return p + 5 + a;
  // Unresolved non branch pc-relative relocations
  // R_ARM_TARGET2 which can be resolved relatively is not present as it never
  // targets a weak-reference.
  case R_ARM_THM_PC8:
    // p + a is unrepresentable as negative immediates can't be encoded.
    return p;
  default:
    return p + a;
  }
}

// lld's R_PC and RE_ARM_PCA: S + A - P, with lld's place for an undefined
// symbol.
static uint64_t getPCRel(const ObjFile &f, uint32_t type, uint32_t symIdx,
                         int64_t a, uint64_t p) {
  if (isPcaType(type))
    // Some PC relative ARM (Thumb) relocations align down the place.
    p = p & 0xfffffffc;
  if (LLVM_UNLIKELY(isUndefinedSym(f, symIdx)))
    return getARMUndefinedRelativeWeakVA(type, a, p) - p;
  return getRelocSymVA(f, symIdx, a) - p;
}

// ARM SBREL relocations are of the form S + A - B where B is the static base
// The ARM ABI defines base to be "addressing origin of the output segment
// defining the symbol S". We defined the "addressing origin"/static base to be
// the base of the PT_LOAD segment containing the Sym.
// The procedure call standard only defines a Read Write Position Independent
// RWPI variant so in practice we should expect the static base to be the base
// of the RW segment.
static uint64_t getARMStaticBase(Ctx &ctx, const ObjFile &f, uint32_t symIdx) {
  SymbolRef ref{&f, symIdx};
  const InputSection *sec = nullptr;
  if (!ref.isLocal()) {
    if (ref.global().isDefined())
      sec = ref.global().section;
  } else if (ref.isLocalDefined()) {
    sec = ref.localSection();
  }
  OutputSection *os = sec ? getOutputSection(ctx, sec) : nullptr;
  if (!os || !os->ptLoad || !os->ptLoad->firstSec) {
    Err(ctx) << "SBREL relocation to "
             << (ref.isLocal() ? ref.localName() : ref.global().getName())
             << " without static base";
    return 0;
  }
  return os->ptLoad->firstSec->addr;
}

// Applies a branch that goes to a thunk or an erratum patch, or that the
// linker made, in place of relocation `r` (null for a branch the linker added).
template <bool BE>
static void relocateFixup(Ctx &ctx, const InputSection &sec, uint8_t *buf,
                          const BranchFixup &fx, const Elf_Rela *r) {
  const uint32_t type = fx.type ? fx.type : r->getType();
  const uint64_t offset = fx.type ? fx.offset : uint64_t(r->r_offset);
  const uint64_t p = sec.getVA(offset);
  SymRef thunk{fx.thunk};
  uint64_t val;
  if (fx.thunk) {
    // lld's R_PC to the thunk's symbol with the addend -pcBias.
    val = fx.thunk->getVA(ctx, -getPCBias(ctx, type)) - p;
  } else if (isInPlt(ctx, fx.dest)) {
    val = getPltVA(ctx, fx.dest) + fx.addend - p;
  } else if (isUndefined(fx.dest)) {
    val = getARMUndefinedRelativeWeakVA(type, fx.addend, p) - p;
  } else {
    val = getVA(ctx, fx.dest, fx.addend) - p;
  }
  redirectedDest = fx.thunk ? &thunk : &fx.dest;
  relocate<BE>(ctx, {sec, offset, type, r ? r->getSymbol() : uint32_t(-1)},
               buf + offset, val, true);
  redirectedDest = nullptr;
}

template <bool Dyn, bool BE>
static void relocateImpl(Ctx &ctx, InputSection &sec, uint8_t *buf,
                         ArrayRef<Elf_Rela> rels) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const uint64_t secAddr = sec.getVA();
  const bool shared = Dyn && ctx.arg.shared;
  const bool pic = Dyn && ctx.arg.isPic;
  const bool ifuncNoplt = Dyn && ctx.arg.zIfuncNoplt;
  std::conditional_t<Dyn, DynRelWriter, NoDynRelWriter> dyn(ctx, sec);
  // Sorted by relocation index; empty for almost every section.
  ArrayRef<BranchFixup> fixups = getBranchFixups(ctx, sec);
  for (size_t i = 0, e = rels.size(); i != e; ++i) {
    const Elf_Rela &r = rels[i];
    const uint32_t type = r.getType(), symIdx = r.getSymbol();
    const uint64_t offset = r.r_offset;
    uint8_t *loc = buf + offset;
    const uint64_t p = secAddr + offset;
    const int64_t a = r.r_addend;
    const RelocLoc l{sec, offset, type, symIdx};
    if (LLVM_UNLIKELY(!fixups.empty()) && fixups[0].relIdx == i) {
      relocateFixup<BE>(ctx, sec, buf, fixups[0], &r);
      fixups = fixups.slice(1);
      continue;
    }
    if (LLVM_UNLIKELY(ifuncNoplt) && isIfuncNopltType(type) &&
        isIfuncSym(f, symIdx) && !(type == R_ARM_TLS_LE32 && shared)) {
      // The place holds the addend under --apply-dynamic-relocs.
      if (dyn.relocateIfuncNoplt(type, symIdx, p, a) == DynPlace::Addend)
        relocate<BE>(ctx, l, loc, a);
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
    case R_ARM_ABS32:
      val = getRelocSymVA(f, symIdx, a);
      if (!viaDyn(RelGroup::Abs, DynRel::Symbolic, val))
        continue;
      break;
    case R_ARM_MOVW_ABS_NC:
    case R_ARM_MOVT_ABS:
    case R_ARM_THM_MOVW_ABS_NC:
    case R_ARM_THM_MOVT_ABS:
    case R_ARM_THM_ALU_ABS_G0_NC:
    case R_ARM_THM_ALU_ABS_G1_NC:
    case R_ARM_THM_ALU_ABS_G2_NC:
    case R_ARM_THM_ALU_ABS_G3:
      val = getRelocSymVA(f, symIdx, a);
      if (!viaDyn(RelGroup::Abs, DynRel::None, val))
        continue;
      break;

    case R_ARM_THM_JUMP8:
    case R_ARM_THM_JUMP11:
    case R_ARM_MOVW_PREL_NC:
    case R_ARM_MOVT_PREL:
    case R_ARM_REL32:
    case R_ARM_THM_MOVW_PREL_NC:
    case R_ARM_THM_MOVT_PREL:
      val = getPCRel(f, type, symIdx, a, p);
      if ((preemptible || isAbsoluteSym(f, symIdx)) &&
          !viaDyn(RelGroup::Rel, DynRel::None, val))
        continue;
      break;
    case R_ARM_ALU_PC_G0:
    case R_ARM_ALU_PC_G0_NC:
    case R_ARM_ALU_PC_G1:
    case R_ARM_ALU_PC_G1_NC:
    case R_ARM_ALU_PC_G2:
    case R_ARM_LDR_PC_G0:
    case R_ARM_LDR_PC_G1:
    case R_ARM_LDR_PC_G2:
    case R_ARM_LDRS_PC_G0:
    case R_ARM_LDRS_PC_G1:
    case R_ARM_LDRS_PC_G2:
    case R_ARM_THM_ALU_PREL_11_0:
    case R_ARM_THM_PC8:
    case R_ARM_THM_PC12:
      val = getPCRel(f, type, symIdx, a, p);
      if (!viaDyn(RelGroup::Rel, DynRel::None, val))
        continue;
      break;

    case R_ARM_CALL:
    case R_ARM_JUMP24:
    case R_ARM_PC24:
    case R_ARM_PLT32:
    case R_ARM_PREL31:
    case R_ARM_THM_JUMP19:
    case R_ARM_THM_JUMP24:
    case R_ARM_THM_CALL:
      if (LLVM_UNLIKELY(preemptible || isInIplt(f, symIdx))) {
        val = getPltVA(f, symIdx) + a - p;
        break;
      }
      val = getPCRel(f, type, symIdx, a, p);
      if (isAbsoluteSym(f, symIdx) && !viaDyn(RelGroup::Rel, DynRel::None, val))
        continue;
      break;

    case R_ARM_GOT_BREL:
      val = getAux(f, symIdx).gotIdx * ctx.target->gotEntrySize + a;
      break;
    case R_ARM_GOT_PREL:
      val = getGotVA(f, symIdx) + a - p;
      break;
    case R_ARM_GOTOFF32:
      val = getRelocSymVA(f, symIdx, a) - ctx.in.got->getVA();
      if (!viaDyn(RelGroup::Rel, DynRel::None, val))
        continue;
      break;
    case R_ARM_BASE_PREL:
      val = ctx.in.got->getVA() + a - p;
      break;

    case R_ARM_SBREL32:
    case R_ARM_MOVW_BREL_NC:
    case R_ARM_MOVW_BREL:
    case R_ARM_MOVT_BREL:
    case R_ARM_THM_MOVW_BREL_NC:
    case R_ARM_THM_MOVW_BREL:
    case R_ARM_THM_MOVT_BREL:
      val = getRelocSymVA(f, symIdx, a) - getARMStaticBase(ctx, f, symIdx);
      if (!viaDyn(RelGroup::Abs, DynRel::None, val))
        continue;
      break;

    case R_ARM_TARGET1:
      if (ctx.arg.target1Rel) {
        val = getPCRel(f, type, symIdx, a, p);
        if (!viaDyn(RelGroup::Rel, DynRel::None, val))
          continue;
      } else {
        val = getRelocSymVA(f, symIdx, a);
        if (!viaDyn(RelGroup::Abs, DynRel::Symbolic, val))
          continue;
      }
      break;
    case R_ARM_TARGET2:
      if (ctx.arg.target2 == Target2Policy::Rel) {
        val = getPCRel(f, type, symIdx, a, p);
        if (!viaDyn(RelGroup::Rel, DynRel::None, val))
          continue;
      } else if (ctx.arg.target2 == Target2Policy::Abs) {
        val = getRelocSymVA(f, symIdx, a);
        if (!viaDyn(RelGroup::Abs, DynRel::None, val))
          continue;
      } else {
        val = getGotVA(f, symIdx) + a - p;
      }
      break;

    case R_ARM_TLS_LE32:
      // The scan reported an error.
      if (shared)
        continue;
      val = getTpRel(f, symIdx, a);
      if (!viaDyn(RelGroup::Abs, DynRel::None, val))
        continue;
      break;
    case R_ARM_TLS_IE32:
      val = getGotVA(f, symIdx) + a - p;
      break;
    case R_ARM_TLS_GD32:
      val = ctx.in.got->getVA() +
            getAux(f, symIdx).tlsGdIdx * ctx.target->gotEntrySize + a - p;
      break;
    case R_ARM_TLS_LDM32:
      val = ctx.in.got->getTlsIndexVA() + a - p;
      break;
    case R_ARM_TLS_LDO32:
      val = getRelocSymVA(f, symIdx, a);
      if (!viaDyn(RelGroup::Abs, DynRel::None, val))
        continue;
      break;
    default:
      // R_ARM_NONE, R_ARM_V4BX, or a type the scan reported.
      continue;
    }
    relocate<BE>(ctx, l, loc, val);
  }
  // The branches the linker added.
  for (const BranchFixup &fx : fixups)
    relocateFixup<BE>(ctx, sec, buf, fx, nullptr);
}

void ARM::relocateAlloc(InputSection &sec, uint8_t *buf) {
  if (LLVM_UNLIKELY(sec.kind == InputSection::Synthetic)) {
    // An erratum patch: its branch is its only relocation.
    invokeOnByteOrder(ctx, [&](auto be) {
      for (const BranchFixup &fx : getBranchFixups(ctx, sec))
        relocateFixup<be>(ctx, sec, buf, fx, nullptr);
    });
    return;
  }
  relocateAlloc(sec, buf, readRelas(sec));
}

void ARM::relocateAlloc(InputSection &sec, uint8_t *buf,
                        ArrayRef<Elf_Rela> relas) {
  invokeOnByteOrder(ctx, [&](auto be) {
    if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
      relocateImpl<true, be>(ctx, sec, buf, relas);
    else
      relocateImpl<false, be>(ctx, sec, buf, relas);
  });
}

void ARM::relocateNonAlloc(InputSection &sec, uint8_t *buf) {
  // Only --icf leaves symbols of folded sections to look for.
  invokeOnRelas(sec, [&](ArrayRef<Elf_Rela> rels, auto implicit) {
    invokeOnByteOrder(ctx, [&](auto be) {
      if (ctx.arg.icf != ICFLevel::None)
        relocateNonAllocPlain<true, ARMPlain<be>>(ctx, sec, buf, rels,
                                                  implicit);
      else
        relocateNonAllocPlain<false, ARMPlain<be>>(ctx, sec, buf, rels,
                                                   implicit);
    });
  });
}

void ARM::relocateEh(EhInputSection &sec, uint8_t *buf) {
  invokeOnByteOrder(ctx, [&](auto be) {
    if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
      relocateEhPlain<true, ARMPlain<be>>(ctx, sec, buf);
    else
      relocateEhPlain<false, ARMPlain<be>>(ctx, sec, buf);
  });
}

//===--- Thunks ---===//

uint32_t ARM::getThunkSectionSpacing() const {
  // The placing of pre-created ThunkSections is controlled by the value
  // thunkSectionSpacing returned by getThunkSectionSpacing(). The aim is to
  // place the ThunkSection such that all branches from the InputSections
  // prior to the ThunkSection can reach a Thunk placed at the end of the
  // ThunkSection. Graphically:
  // | up to thunkSectionSpacing .text input sections |
  // | ThunkSection                                   |
  // | up to thunkSectionSpacing .text input sections |
  // | ThunkSection                                   |

  // Pre-created ThunkSections are spaced roughly 16MiB apart on ARMv7. This
  // is to match the most common expected case of a Thumb 2 encoded BL, BLX or
  // B.W:
  // ARM B, BL, BLX range +/- 32MiB
  // Thumb B.W, BL, BLX range +/- 16MiB
  // Thumb B<cc>.W range +/- 1MiB
  // If a branch cannot reach a pre-created ThunkSection a new one will be
  // created so we can handle the rare cases of a Thumb 2 conditional branch.
  // We intentionally use a lower size for thunkSectionSpacing than the maximum
  // branch range so the end of the ThunkSection is more likely to be within
  // range of the branch instruction that is furthest away. The value we shorten
  // thunkSectionSpacing by is set conservatively to allow us to create 16,384
  // 12 byte Thunks at any offset in a ThunkSection without risk of a branch to
  // one of the Thunks going out of range.

  // On Arm the thunkSectionSpacing depends on the range of the Thumb Branch
  // range. On earlier Architectures such as ARMv4, ARMv5 and ARMv6 (except
  // ARMv6T2) the range is +/- 4MiB.

  return (ctx.arg.armJ1J2BranchEncoding) ? 0x1000000 - 0x30000
                                         : 0x400000 - 0x7500;
}

bool ARM::inBranchRange(uint32_t type, uint64_t src, uint64_t dst) const {
  if ((dst & 0x1) == 0)
    // Destination is ARM, if ARM caller then Src is already 4-byte aligned.
    // If Thumb Caller (BLX) the Src address has bottom 2 bits cleared to ensure
    // destination will be 4 byte aligned.
    src &= ~0x3;
  else
    // Bit 0 == 1 denotes Thumb state, it is not part of the range.
    dst &= ~0x1;

  int64_t offset = SignExtend64(dst - src, 32);
  switch (type) {
  case R_ARM_PC24:
  case R_ARM_PLT32:
  case R_ARM_JUMP24:
  case R_ARM_CALL:
    return isInt<26>(offset);
  case R_ARM_THM_JUMP19:
    return isInt<21>(offset);
  case R_ARM_THM_JUMP24:
  case R_ARM_THM_CALL:
    return ctx.arg.armJ1J2BranchEncoding ? isInt<25>(offset)
                                         : isInt<23>(offset);
  default:
    return true;
  }
}

bool ARM::needsThunk(uint32_t type, uint64_t src, const SymRef &sym,
                     int64_t a) const {
  switch (type) {
  case R_ARM_PC24:
  case R_ARM_PLT32:
  case R_ARM_JUMP24:
  case R_ARM_CALL:
  case R_ARM_THM_JUMP19:
  case R_ARM_THM_JUMP24:
  case R_ARM_THM_CALL:
    break;
  default:
    return false;
  }
  // lld's R_PLT_PC: a preemptible symbol or an ifunc.
  const bool plt = sym.sym ? sym.sym->isPreemptible || sym.sym->isInIplt
                           : isInIplt(*sym.file, sym.symIdx);
  // If s is an undefined weak symbol and does not have a PLT entry then it will
  // be resolved as a branch to the next instruction. If it is hidden, its
  // binding has been converted to local, so we just check isUndefined() here. A
  // undefined non-weak symbol will have been errored.
  if (isUndefined(sym) && !isInPlt(ctx, sym))
    return false;
  const uint64_t s = getVA(ctx, sym);
  const bool isFunc =
      sym.sym ? sym.sym->isFunc() : isFuncSym(*sym.file, sym.symIdx);
  // A state change from ARM to Thumb and vice versa must go through an
  // interworking thunk if the relocation type is not R_ARM_CALL or
  // R_ARM_THM_CALL.
  switch (type) {
  case R_ARM_PC24:
  case R_ARM_PLT32:
  case R_ARM_JUMP24:
    // Source is ARM, all PLT entries are ARM so no interworking required.
    // Otherwise we need to interwork if STT_FUNC Symbol has bit 0 set (Thumb).
    if (isFunc && !plt && (s & 1))
      return true;
    [[fallthrough]];
  case R_ARM_CALL: {
    uint64_t dst = plt ? getPltVA(ctx, sym) : s;
    return !ctx.target->inBranchRange(type, src, dst + a) ||
           (!ctx.arg.armHasBlx && (s & 1));
  }
  case R_ARM_THM_JUMP19:
  case R_ARM_THM_JUMP24:
    // Source is Thumb, when all PLT entries are ARM interworking is required.
    // Otherwise we need to interwork if STT_FUNC Symbol has bit 0 clear (ARM).
    if ((plt && !useThumbPLTs(ctx)) || (isFunc && (s & 1) == 0))
      return true;
    [[fallthrough]];
  case R_ARM_THM_CALL: {
    uint64_t dst = plt ? getPltVA(ctx, sym) : s;
    return !ctx.target->inBranchRange(type, src, dst + a) ||
           (!ctx.arg.armHasBlx && (s & 1) == 0);
  }
  }
  return false;
}

void ARM::findOutOfRangeBranches(InputSection &sec,
                                 ArenaVec<uint32_t> &out) const {
  auto &f = *static_cast<ObjFile *>(sec.file);
  const uint64_t secAddr = sec.getVA();
  ArrayRef<Elf_Rela> rels = getRelas(sec);
  for (uint32_t i = 0, e = rels.size(); i != e; ++i) {
    const Elf_Rela &r = rels[i];
    const uint32_t symIdx = r.getSymbol();
    SymRef dest{nullptr, &f, symIdx};
    if (symIdx >= f.getFirstGlobal())
      dest = {f.getGlobalSymbols()[symIdx - f.getFirstGlobal()]};
    if (needsThunk(r.getType(), secAddr + r.r_offset, dest, r.r_addend) &&
        !(ctx.arg.zIfuncNoplt && isIfuncSym(f, symIdx)))
      out.push_back(i);
  }
}

//===--- BE8 ---===//

// The state that mapping symbol `name` begins; nullopt if it is none.
static std::optional<CodeState> getMappingSymbolState(StringRef name) {
  if (name.size() < 2 || name[0] != '$' || (name.size() > 2 && name[2] != '.'))
    return std::nullopt;
  if (name[1] == 'a')
    return CodeState::Arm;
  if (name[1] == 't')
    return CodeState::Thumb;
  if (name[1] == 'd')
    return CodeState::Data;
  return std::nullopt;
}

// Synthetic sections are not backed by an ELF file where we can access the
// symbol table, instead mapping symbols added to synthetic sections are stored
// in the synthetic symbol table. Due to the presence of strip (--strip-all),
// we can not rely on the synthetic symbol table retaining the mapping symbols.
// Instead we record the mapping symbols locally.
void elf::addArmSyntheticSectionMappingSymbol(Ctx &ctx, const Symbol *sym) {
  if (getMappingSymbolState(sym->getName()))
    static_cast<ARM &>(*ctx.target).syntheticMappingSymbols.push_back(sym);
}

static void toLittleEndianInstructions(uint8_t *buf, uint64_t start,
                                       uint64_t end, uint64_t width) {
  CodeState curState = static_cast<CodeState>(width);
  if (curState == CodeState::Arm)
    for (uint64_t i = start; i < end; i += width)
      write32le(buf + i, readE<uint32_t, true>(buf + i));

  if (curState == CodeState::Thumb)
    for (uint64_t i = start; i < end; i += width)
      write16le(buf + i, readE<uint16_t, true>(buf + i));
}

// Arm BE8 big endian format requires instructions to be little endian, with
// the initial contents big-endian. Convert the big-endian instructions to
// little endian leaving literal data untouched. We use mapping symbols to
// identify half open intervals of Arm code [$a, non $a) and Thumb code
// [$t, non $t) and convert these to little endian a word or half word at a
// time respectively.
static void convertSectionToBE8(InputSection *sec, uint8_t *buf,
                                ArrayRef<ArmMappingSymbol> mapSyms) {
  CodeState curState = CodeState::Data;
  uint64_t start = 0, width = 0, size = sec->size;
  for (const ArmMappingSymbol &msym : mapSyms) {
    CodeState newState = msym.state;
    if (newState == curState)
      continue;

    if (curState != CodeState::Data) {
      width = static_cast<uint64_t>(curState);
      toLittleEndianInstructions(buf, start, msym.value, width);
    }
    start = msym.value;
    curState = newState;
  }

  // Passed last mapping symbol, may need to reverse
  // up to end of section.
  if (curState != CodeState::Data) {
    width = static_cast<uint64_t>(curState);
    toLittleEndianInstructions(buf, start, size, width);
  }
}

DenseMap<const InputSection *, SmallVector<ArmMappingSymbol, 0>>
elf::getArmMappingSymbols(Ctx &ctx) {
  DenseMap<const InputSection *, SmallVector<ArmMappingSymbol, 0>> sectionMap;
  for (ObjFile *f : ctx.objectFiles)
    for (uint32_t i = 1, e = f->getFirstGlobal(); i < e; ++i) {
      SymbolRef ref{f, i};
      if (!ref.isLocalDefined())
        continue;
      std::optional<CodeState> state = getMappingSymbolState(ref.localName());
      const InputSection *sec = ref.localSection();
      if (state && sec && sec->kind == InputSection::Regular &&
          (sec->flags & SHF_EXECINSTR))
        sectionMap[sec].push_back({ref.elfSym().st_value, *state});
    }
  return sectionMap;
}

void elf::convertArmInstructionsToBE8(Ctx &ctx) {
  // lld's addArmInputSectionMappingSymbols and sortArmMappingSymbols: the
  // mapping symbols of every executable input section, in ascending order.
  auto sectionMap = getArmMappingSymbols(ctx);
  for (const Symbol *sym :
       static_cast<ARM &>(*ctx.target).syntheticMappingSymbols)
    sectionMap[sym->section].push_back(
        {sym->value, *getMappingSymbolState(sym->getName())});
  for (auto &kv : sectionMap)
    std::stable_sort(kv.second.begin(), kv.second.end(),
                     [](const ArmMappingSymbol &a, const ArmMappingSymbol &b) {
                       return a.value < b.value;
                     });

  for (OutputSection *os : ctx.outputSections) {
    if (!(os->flags & SHF_EXECINSTR) || !os->loc || os->type == SHT_NOBITS)
      continue;
    for (LayoutCommand &cmd : os->commands)
      for (InputSection *sec : cmd.sections)
        if (auto it = sectionMap.find(sec); it != sectionMap.end())
          convertSectionToBE8(sec, os->loc + sec->outSecOff, it->second);
  }
}

//===--- CMSE ---===//

// The Arm Cortex-M Security Extensions (CMSE) splits a system into two parts;
// the non-secure and secure states with the secure state inaccessible from the
// non-secure state, apart from an area of memory in secure state called the
// secure gateway which is accessible from non-secure state. The secure gateway
// contains one or more entry points which must start with a landing pad
// instruction SG. Arm recommends that the secure gateway consists only of
// secure gateway veneers, which are made up of a SG instruction followed by a
// branch to the destination in secure state. Full details can be found in Arm
// v8-M Security Extensions Requirements on Development Tools.
//
// The CMSE model of software development requires the non-secure and secure
// states to be developed as two separate programs. The non-secure developer is
// provided with an import library defining symbols describing the entry points
// in the secure gateway. No additional linker support is required for the
// non-secure state.
//
// Development of the secure state requires linker support to manage the secure
// gateway veneers. The management consists of:
// - Creation of new secure gateway veneers based on symbol conventions.
// - Checking the address of existing secure gateway veneers.
// - Warning when existing secure gateway veneers removed.
//
// The secure gateway veneers are created in an import library, which is just an
// ELF object with a symbol table. The import library is controlled by two
// command line options:
// --in-implib (specify an input import library from a previous revision of the
// program).
// --out-implib (specify an output import library to be created by the linker).
//
// The input import library is used to manage consistency of the secure entry
// points. The output import library is for new and updated secure entry points.
//
// The symbol convention that identifies secure entry functions is the prefix
// __acle_se_ for a symbol called name the linker is expected to create a secure
// gateway veneer if symbols __acle_se_name and name have the same address.
// After creating a secure gateway veneer the symbol name labels the secure
// gateway veneer and the __acle_se_name labels the function definition.
//
// The implementation:
// - Reads an existing import library with importCmseSymbols().
// - Determines which new secure gateway veneers to create and redirects calls
//   within the secure state to the __acle_se_ prefixed symbol with
//   processArmCmseSymbols().
// - Models the SG veneers as a synthetic section.

constexpr char ACLESESYM_PREFIX[] = "__acle_se_";
constexpr int ACLESESYM_SIZE = 8;

namespace {
struct CmseSGVeneer {
  CmseSGVeneer(Symbol *sym, Symbol *acleSeSym,
               std::optional<uint64_t> addr = std::nullopt)
      : sym(sym), acleSeSym(acleSeSym), entAddr{addr} {}
  static const size_t size{ACLESESYM_SIZE};
  std::optional<uint64_t> getAddr() const { return entAddr; };

  Symbol *sym;
  Symbol *acleSeSym;
  uint64_t offset = 0;
  const std::optional<uint64_t> entAddr;
};

class ArmCmseSGSection final : public SyntheticSection {
public:
  ArmCmseSGSection(Ctx &ctx);
  bool isNeeded() const override { return !entries.empty(); }
  uint64_t getSize() const;
  void writeTo(uint8_t *buf, size_t) override;
  void addSGVeneer(Symbol *sym, Symbol *ext_sym);
  void addMappingSymbol();
  void finalizeContents() override;
  uint64_t impLibMaxAddr = 0;
  SmallVector<std::pair<Symbol *, Symbol *>, 0> entries;
  SmallVector<CmseSGVeneer *, 0> sgVeneers;
  uint64_t newEntries = 0;
};
} // namespace

// lld's ObjFile::importCmseSymbols.
void elf::importCmseSymbols(Ctx &ctx, ObjFile &f) {
  ArrayRef<Elf_Sym> eSyms = f.getELFSyms();
  StringRef stringTable = f.getStringTable();
  auto getName = [&](const Elf_Sym &eSym) -> StringRef {
    if (eSym.st_name >= stringTable.size())
      Fatal(ctx) << &f << ": st_name (0x" << utohexstr(eSym.st_name, true)
                 << ") is past the end of the string table of size 0x"
                 << utohexstr(stringTable.size(), true);
    return stringTable.data() + eSym.st_name;
  };
  // Error for local symbols. The symbol at index 0 is LOCAL. So skip it.
  for (size_t i = 1, end = f.getFirstGlobal(); i < end; ++i) {
    Err(ctx) << "CMSE symbol '" << getName(eSyms[i]) << "' in import library '"
             << &f << "' is not global";
  }

  for (size_t i = f.getFirstGlobal(), end = eSyms.size(); i < end; ++i) {
    const Elf_Sym &eSym = eSyms[i];
    StringRef name = getName(eSym);

    if (eSym.st_shndx != SHN_ABS) {
      Err(ctx) << "CMSE symbol '" << name << "' in import library '" << &f
               << "' is not absolute";
      continue;
    }

    if (!(eSym.st_value & 1) || (eSym.getType() != STT_FUNC)) {
      Err(ctx) << "CMSE symbol '" << name << "' in import library '" << &f
               << "' is not a Thumb function definition";
      continue;
    }

    if (ctx.symtab->cmseImportLib.contains(name)) {
      Err(ctx) << "CMSE symbol '" << name
               << "' is multiply defined in import library '" << &f << "'";
      continue;
    }

    if (eSym.st_size != ACLESESYM_SIZE) {
      Warn(ctx) << "CMSE symbol '" << name << "' in import library '" << &f
                << "' does not have correct size of " << ACLESESYM_SIZE
                << " bytes";
    }

    ctx.symtab->cmseImportLib[name] =
        makeDefined(nullptr, name, eSym.getBinding(), eSym.st_other,
                    eSym.getType(), eSym.st_value, eSym.st_size, nullptr);
  }
}

// Check symbol attributes of the acleSeSym, sym pair.
// Both symbols should be global/weak Thumb code symbol definitions.
static bool checkCmseSymAttributes(Ctx &ctx, Symbol *acleSeSym, Symbol *sym) {
  auto check = [&](Symbol *s, StringRef type) {
    if (!(s->isDefined() && s->isFunc() && (s->value & 1))) {
      Err(ctx) << s->file << ": cmse " << type << " symbol '" << s->getName()
               << "' is not a Thumb function definition";
      return false;
    }
    if (!s->section) {
      Err(ctx) << s->file << ": cmse " << type << " symbol '" << s->getName()
               << "' cannot be an absolute symbol";
      return false;
    }
    return true;
  };
  return check(acleSeSym, "special") && check(sym, "entry");
}

// Look for [__acle_se_<sym>, <sym>] pairs, as specified in the Cortex-M
// Security Extensions specification.
// 1) <sym> : A standard function name.
// 2) __acle_se_<sym> : A special symbol that prefixes the standard function
// name with __acle_se_.
// Both these symbols are Thumb function symbols with external linkage.
// <sym> may be redefined in .gnu.sgstubs.
void elf::processArmCmseSymbols(Ctx &ctx) {
  if (!ctx.arg.cmseImplib)
    return;
  // Only symbols with external linkage end up in ctx.symtab, so no need to do
  // linkage checks. Only check symbol type.
  for (Symbol *acleSeSym : ctx.symtab->getSymbols()) {
    if (!acleSeSym->getName().starts_with(ACLESESYM_PREFIX))
      continue;
    // If input object build attributes do not support CMSE, error and disable
    // further scanning for <sym>, __acle_se_<sym> pairs.
    if (!ctx.arg.armCMSESupport) {
      Err(ctx) << "CMSE is only supported by ARMv8-M architecture or later";
      ctx.arg.cmseImplib = false;
      break;
    }

    // Try to find the associated symbol definition.
    // Symbol must have external linkage.
    StringRef name = acleSeSym->getName().substr(strlen(ACLESESYM_PREFIX));
    Symbol *sym = ctx.symtab->find(name);
    if (!sym) {
      Err(ctx) << acleSeSym->file << ": cmse special symbol '"
               << acleSeSym->getName()
               << "' detected, but no associated entry function definition '"
               << name << "' with external linkage found";
      continue;
    }

    if (!checkCmseSymAttributes(ctx, acleSeSym, sym))
      continue;

    // <sym> may be redefined later in the link in .gnu.sgstubs
    ctx.symtab->cmseSymMap[name] = {acleSeSym, sym};
  }

  // If this is an Arm CMSE secure app, replace references to entry symbol <sym>
  // with its corresponding special symbol __acle_se_<sym>.
  if (ctx.symtab->cmseSymMap.empty())
    return;
  parallelForEach(ctx, ctx.objectFiles, [&](ObjFile *file) {
    for (Symbol *&sym : file->getMutableGlobalSymbols()) {
      auto it = ctx.symtab->cmseSymMap.find(sym->getName());
      if (it != ctx.symtab->cmseSymMap.end())
        sym = it->second.acleSeSym;
    }
  });
  // A local symbol has no object to redirect.
  for (ObjFile *file : ctx.objectFiles) {
    ArrayRef<Elf_Sym> eSyms = file->getELFSyms();
    for (uint32_t i = 1, e = file->getFirstGlobal(); i < e; ++i) {
      StringRef name = file->getLocalName(eSyms[i]);
      if (!name.empty() && ctx.symtab->cmseSymMap.contains(name))
        Err(ctx) << file << ": local symbol '" << name
                 << "' with the name of a CMSE entry function is not "
                    "supported yet";
    }
  }
}

ArmCmseSGSection::ArmCmseSGSection(Ctx &ctx)
    : SyntheticSection(ctx, ".gnu.sgstubs", SHT_PROGBITS,
                       SHF_ALLOC | SHF_EXECINSTR,
                       /*addralign=*/32) {
  entsize = ACLESESYM_SIZE;
  // The range of addresses used in the CMSE import library should be fixed.
  for (auto &[_, sym] : ctx.symtab->cmseImportLib) {
    if (impLibMaxAddr <= sym->value)
      impLibMaxAddr = sym->value + sym->size;
  }
  if (ctx.symtab->cmseSymMap.empty())
    return;
  addMappingSymbol();
  for (auto &[_, entryFunc] : ctx.symtab->cmseSymMap)
    addSGVeneer(entryFunc.acleSeSym, entryFunc.sym);
  for (auto &[_, sym] : ctx.symtab->cmseImportLib) {
    if (!ctx.symtab->inCMSEOutImpLib.contains(sym->getName()))
      Warn(ctx)
          << "entry function '" << sym->getName()
          << "' from CMSE import library is not present in secure application";
  }

  if (!ctx.symtab->cmseImportLib.empty() && ctx.arg.cmseOutputLib.empty()) {
    for (auto &[_, entryFunc] : ctx.symtab->cmseSymMap) {
      Symbol *sym = entryFunc.sym;
      if (!ctx.symtab->inCMSEOutImpLib.contains(sym->getName()))
        Warn(ctx) << "new entry function '" << sym->getName()
                  << "' introduced but no output import library specified";
    }
  }
  // Only the size without veneers depends on the address.
  if (!sgVeneers.empty())
    size = getSize();
  else
    size = newEntries * entsize;
}

void ArmCmseSGSection::addSGVeneer(Symbol *acleSeSym, Symbol *sym) {
  entries.emplace_back(acleSeSym, sym);
  if (ctx.symtab->cmseImportLib.contains(sym->getName()))
    ctx.symtab->inCMSEOutImpLib.insert(sym->getName());
  // Symbol addresses different, nothing to do.
  if (acleSeSym->file != sym->file || acleSeSym->value != sym->value)
    return;
  // Only secure symbols with values equal to that of it's non-secure
  // counterpart needs to be in the .gnu.sgstubs section.
  CmseSGVeneer *ss;
  auto it = ctx.symtab->cmseImportLib.find(sym->getName());
  if (it != ctx.symtab->cmseImportLib.end()) {
    Symbol *impSym = it->second;
    ss = make<CmseSGVeneer>(sym, acleSeSym, impSym->value);
  } else {
    ss = make<CmseSGVeneer>(sym, acleSeSym);
    ++newEntries;
  }
  sgVeneers.push_back(ss);
}

void ArmCmseSGSection::writeTo(uint8_t *buf, size_t) {
  for (CmseSGVeneer *s : sgVeneers) {
    uint8_t *p = buf + s->offset;
    write16(ctx, p + 0, 0xe97f); // SG
    write16(ctx, p + 2, 0xe97f);
    write16(ctx, p + 4, 0xf000); // B.W S
    write16(ctx, p + 6, 0xb000);
    ctx.target->relocateNoSym(*this, s->offset + 4, p + 4, R_ARM_THM_JUMP24,
                              s->acleSeSym->getVA(ctx) -
                                  (getVA() + s->offset + s->size));
  }
}

void ArmCmseSGSection::addMappingSymbol() {
  addSyntheticLocal(ctx, "$t", STT_NOTYPE, /*off=*/0, /*size=*/0, *this);
}

uint64_t ArmCmseSGSection::getSize() const {
  if (sgVeneers.empty())
    return (impLibMaxAddr ? impLibMaxAddr - getVA() : 0) + newEntries * entsize;

  return entries.size() * entsize;
}

void ArmCmseSGSection::finalizeContents() {
  if (sgVeneers.empty())
    return;

  auto it =
      std::stable_partition(sgVeneers.begin(), sgVeneers.end(),
                            [](auto *i) { return i->getAddr().has_value(); });
  std::sort(sgVeneers.begin(), it, [](auto *a, auto *b) {
    return a->getAddr().value() < b->getAddr().value();
  });
  // This is the partition of the veneers with fixed addresses.
  uint64_t addr = (*sgVeneers.begin())->getAddr().has_value()
                      ? (*sgVeneers.begin())->getAddr().value()
                      : getVA();
  // Check if the start address of '.gnu.sgstubs' correspond to the
  // linker-synthesized veneer with the lowest address.
  if ((getVA() & ~1) != (addr & ~1)) {
    Err(ctx)
        << "start address of '.gnu.sgstubs' is different from previous link";
    return;
  }

  for (size_t i = 0, e = sgVeneers.size(); i != e; ++i) {
    CmseSGVeneer *s = sgVeneers[i];
    s->offset = i * s->size;
    Defined(file, s->sym->binding, s->sym->stOther, s->sym->type,
            s->offset | 1, s->size, this)
        .overwrite(*s->sym);
  }
}

SyntheticSection *elf::createArmCmseSGSection(Ctx &ctx) {
  return make<ArmCmseSGSection>(ctx);
}

bool elf::updateArmCmseSGSize(Ctx &ctx) {
  auto &sec = static_cast<ArmCmseSGSection &>(*ctx.in.armCmseSGSection);
  if (!sec.parent || !sec.isNeeded() || !sec.sgVeneers.empty() ||
      !sec.impLibMaxAddr)
    return false;
  uint64_t oldSize = sec.size;
  sec.size = sec.getSize();
  return sec.size != oldSize;
}

// Write the CMSE import library to disk.
// The CMSE import library is a relocatable object with only a symbol table.
// The symbols are copies of the (absolute) symbols of the secure gateways
// in the executable output by this link.
// See Arm® v8-M Security Extensions: Requirements on Development Tools
// https://developer.arm.com/documentation/ecm0359818/latest
template <class E> static void writeImportLib(Ctx &ctx) {
  // The sections .strtab, .symtab and .shstrtab, then the section headers.
  SmallVector<std::pair<StringRef, ArmCmseEntryFunction>, 0> syms(
      ctx.symtab->cmseSymMap.begin(), ctx.symtab->cmseSymMap.end());
  std::sort(syms.begin(), syms.end(), [&](const auto &a, const auto &b) {
    return a.second.sym->getVA(ctx) < b.second.sym->getVA(ctx);
  });
  // Copy the secure gateway entry symbols to the import library symbol table.
  // As .symtab requires, the symbols that computeBinding localizes go first.
  struct ImpSym {
    uint32_t strTabOffset;
    uint8_t binding;
    uint64_t value, size;
  };
  SmallVector<ImpSym, 0> impSyms;
  uint64_t strTabSize = 1;
  for (auto &p : syms) {
    Symbol *d = p.second.sym;
    impSyms.push_back({uint32_t(strTabSize), d->computeBinding(ctx),
                       d->getVA(ctx), d->size});
    strTabSize += d->getName().size() + 1;
  }
  const uint32_t numLocals =
      std::stable_partition(
          impSyms.begin(), impSyms.end(),
          [](const ImpSym &s) { return s.binding == STB_LOCAL; }) -
      impSyms.begin();

  static constexpr char shStrTab[] = "\0.strtab\0.symtab\0.shstrtab";
  struct Sec {
    uint32_t name, type, link, info, addralign, entsize;
    uint64_t offset, size;
  } secs[3] = {
      {1, SHT_STRTAB, 0, 0, 1, 0, 0, strTabSize},
      {9, SHT_SYMTAB, 1, numLocals + 1, uint32_t(ctx.arg.wordsize),
       sizeof(typename E::Sym), 0,
       (impSyms.size() + 1) * sizeof(typename E::Sym)},
      {17, SHT_STRTAB, 0, 0, 1, 0, 0, sizeof(shStrTab)},
  };
  uint64_t off = sizeof(typename E::Ehdr);
  for (Sec &sec : secs) {
    sec.offset = alignToPowerOf2(off, sec.addralign);
    off = sec.offset + sec.size;
  }

  const uint64_t sectionHeaderOff = alignToPowerOf2(off, ctx.arg.wordsize);
  const unsigned shnum = std::size(secs) + 1;
  const uint64_t fileSize = sectionHeaderOff + shnum * sizeof(typename E::Shdr);
  std::vector<uint8_t> buffer(fileSize);
  uint8_t *const buf = buffer.data();

  // Write the ELF Header
  memcpy(buf, "\177ELF", 4);
  auto *eHdr = reinterpret_cast<typename E::Ehdr *>(buf);
  eHdr->e_type = ET_REL;
  eHdr->e_entry = 0;
  eHdr->e_shoff = sectionHeaderOff;
  eHdr->e_ident[EI_CLASS] = ELFCLASS32;
  eHdr->e_ident[EI_DATA] = ctx.arg.isLE ? ELFDATA2LSB : ELFDATA2MSB;
  eHdr->e_ident[EI_VERSION] = EV_CURRENT;
  eHdr->e_ident[EI_OSABI] = ctx.arg.osabi;
  eHdr->e_ident[EI_ABIVERSION] = 0;
  eHdr->e_machine = EM_ARM;
  eHdr->e_version = EV_CURRENT;
  eHdr->e_flags = ctx.arg.eflags;
  eHdr->e_ehsize = sizeof(typename E::Ehdr);
  eHdr->e_phnum = 0;
  eHdr->e_shentsize = sizeof(typename E::Shdr);
  eHdr->e_phoff = 0;
  eHdr->e_phentsize = 0;
  eHdr->e_shnum = shnum;
  eHdr->e_shstrndx = 3;

  // Write the section header table.
  auto *sHdrs = reinterpret_cast<typename E::Shdr *>(buf + eHdr->e_shoff);
  for (const Sec &sec : secs) {
    ++sHdrs;
    sHdrs->sh_name = sec.name;
    sHdrs->sh_type = sec.type;
    sHdrs->sh_offset = sec.offset;
    sHdrs->sh_size = sec.size;
    sHdrs->sh_link = sec.link;
    sHdrs->sh_info = sec.info;
    sHdrs->sh_addralign = sec.addralign;
    sHdrs->sh_entsize = sec.entsize;
  }

  // Write the section contents.
  uint8_t *strBuf = buf + secs[0].offset + 1;
  for (auto &p : syms) {
    StringRef name = p.second.sym->getName();
    memcpy(strBuf, name.data(), name.size());
    strBuf += name.size() + 1;
  }
  auto *eSym = reinterpret_cast<typename E::Sym *>(buf + secs[1].offset) + 1;
  for (const ImpSym &s : impSyms) {
    eSym->st_name = s.strTabOffset;
    eSym->st_info = (s.binding << 4) | STT_FUNC;
    eSym->st_other = 0;
    eSym->st_shndx = SHN_ABS;
    eSym->st_value = s.value;
    eSym->st_size = s.size;
    ++eSym;
  }
  memcpy(buf + secs[2].offset, shStrTab, sizeof(shStrTab));

  StringRef path = ctx.arg.cmseOutputLib;
  fs::file_status st;
  if (fs::status(path.str().c_str(), st) == 0 &&
      st.type == fs::file_type::regular)
    fs::remove(path.str().c_str());
  int fd = openFile(path.str().c_str(), O_WRONLY | O_CREAT | O_TRUNC);
  if (fd < 0) {
    Err(ctx) << "failed to open " << path << ": " << errnoMessage(errno);
    return;
  }
  for (size_t done = 0; done != fileSize;) {
    ssize_t n = ::write(fd, buf + done, fileSize - done);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0) {
      Err(ctx) << "failed to write output '" << path
               << "': " << errnoMessage(errno);
      break;
    }
    done += n;
  }
  close(fd);
}

void elf::writeARMCmseImportLib(Ctx &ctx) {
  if (ctx.arg.isLE)
    writeImportLib<ELF32LE>(ctx);
  else
    writeImportLib<ELF32BE>(ctx);
}

void elf::setARMTargetInfo(Ctx &ctx) { ctx.target.reset(new ARM(ctx)); }
