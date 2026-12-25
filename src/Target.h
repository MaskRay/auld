//===- Target.h - port of lld/ELF/Target.h ----------------------*- C++ -*-===//
#ifndef LLD_ELF_TARGET_H
#define LLD_ELF_TARGET_H

#include "Config.h"
#include "Support/Arena.h"
#include <array>

namespace lld::elf {
struct SymRef;
struct RelocLoc;
struct BranchFixup;

// What markLive() does of the relocation scan, by relocation type.
enum class ScanClass : uint8_t {
  Scan, // nothing: the section is left to the scan
  // Nothing is needed if the symbol is defined in a section and neither
  // preemptible, TLS nor an ifunc.
  Plain,  // also valid in .eh_frame
  Direct, // not valid there
  Call,   // the same; a preemptible symbol gets a PLT entry
  Got,
  GotRelax, // noteRelaxedGotLoad() decides
};

// The relocation passes make one virtual call per section, never one per
// relocation (but noteRelaxedGotLoad): a target implements the loops.
class TargetInfo {
public:
  TargetInfo(Ctx &ctx) : ctx(ctx) {}
  virtual uint32_t calcEFlags() const { return 0; }
  virtual ~TargetInfo() = default;

  // Sets flags on the symbols that the section's relocations refer to.
  virtual void scanSection(InputSection &sec) {}
  virtual void scanEhSection(EhInputSection &sec) {}
  // For markLive: true if `r` is a GOT load that is relaxed, whose symbol is
  // defined in a section and neither preemptible, TLS nor an ifunc.
  virtual bool noteRelaxedGotLoad(const InputSection &sec, const Elf_Rela &r) {
    return false;
  }
  // Runs once after the scan, before the GOT and PLT slots are allocated.
  virtual void finalizeRelocScan() {}
  // Apply the relocations of a section whose bytes are at buf.
  virtual void relocateAlloc(InputSection &sec, uint8_t *buf) {}
  virtual void relocateNonAlloc(InputSection &sec, uint8_t *buf) {}
  // buf is where the output .eh_frame starts.
  virtual void relocateEh(EhInputSection &sec, uint8_t *buf) {}
  // --branch-to-branch: redirects control transfers to unconditional jumps
  // (ctx.branchFixups). Runs once after the GOT and PLT slots are allocated.
  virtual void applyBranchToBranchOpt() {}
  // --branch-to-branch: moves small functions into the SHT_LLVM_CFI_JUMP_TABLE
  // sections that jump to them. Runs before the first address assignment.
  virtual void relaxCFIJumpTables() {}
  // True if lld's scan does not record relocation `i` of `sec`, a section
  // that it scans: --branch-to-branch then does not see the relocation, and
  // --emit-relocs does not copy it.
  virtual bool isDroppedByScan(const InputSection &sec, const Elf_Rela *relas,
                               size_t i) const {
    return false;
  }
  // The same with the section's fixups given: split-stack makes some when the
  // section is written.
  virtual void relocateAlloc(InputSection &sec, uint8_t *buf,
                             ArrayRef<BranchFixup> fixups) {
    relocateAlloc(sec, buf);
  }
  // The same with `relas` in place of the section's relocations: the same
  // relocations by index, some of them made R_*_NONE.
  virtual void relocateAlloc(InputSection &sec, uint8_t *buf,
                             ArrayRef<Elf_Rela> relas) {}
  // Rewrites the split-stack prologue of the function at loc so that it has
  // room for a callee that was not compiled with -fsplit-stack.
  virtual bool adjustPrologueForCrossSplitStack(uint8_t *loc, uint8_t *end,
                                                uint8_t stOther) const;
  // If a target needs to rewrite calls to __morestack to instead call
  // __morestack_non_split when a split-stack enabled caller calls a
  // non-split-stack callee this will return true. Otherwise returns false.
  bool needsMoreStackNonSplit = true;
  // --optimize-bb-jumps: deletes the jump at the end of `is` if it goes to
  // nextIS, which follows; true if `is` got smaller.
  virtual bool deleteFallThruJmpInsn(InputSection &is, InputSection *nextIS) {
    return false;
  }
  // Do a linker relaxation pass and return true if we changed something.
  virtual bool relaxOnce(int pass) { return false; }
  // -r: called as address assignment reaches `sec` at `dot`, then with null at
  // the output section's end. True if it advanced `dot` over alignment NOPs.
  virtual bool synthesizeAlign(uint64_t &dot, InputSection *sec) {
    return false;
  }
  // Runs once after the address loop, which made `passes` passes.
  virtual void finalizeRelax(int passes) {}
  // Decide whether a Thunk is needed for the relocation from File
  // targeting S.
  virtual bool needsThunk(uint32_t type, uint64_t branchAddr, const SymRef &s,
                          int64_t a) const {
    return false;
  }
  // On systems with range extensions we place collections of Thunks at
  // regular spacings that enable the majority of branches reach the Thunks.
  // a value of 0 means range extension thunks are not supported.
  virtual uint32_t getThunkSectionSpacing() const { return 0; }
  // Return true if we can reach dst from src with RelType type.
  virtual bool inBranchRange(uint32_t type, uint64_t src, uint64_t dst) const {
    return true;
  }
  // Appends the indices of the relocations of `sec` that needsThunk is true
  // for: the form of needsThunk that the parallel scan calls once per section.
  // AArch64 sets `near` if another branch has less than thunkSlack left.
  virtual void findOutOfRangeBranches(InputSection &sec,
                                      ArenaVec<uint32_t> &out,
                                      bool &near) const {}
  static constexpr uint64_t thunkSlack = 4 << 20;
  // lld's getImplicitAddend: the addend of a REL relocation of `type`, read
  // from the place. False for a type that has none.
  virtual bool readImplicitAddend(const uint8_t *buf, uint32_t type,
                                  int64_t &a) const {
    return false;
  }
  // The same at `offset` of `bytes`, with lld's error if `report`; bytes past
  // the end read as zero.
  int64_t getImplicitAddend(ArrayRef<uint8_t> bytes, uint64_t offset,
                            uint32_t type, bool report = true) const;
  // lld's relocate with an R_ABS expression: writes val as the type of `l`
  // does, without relaxation.
  virtual void relocateAbs(const RelocLoc &l, uint8_t *loc,
                           uint64_t val) const {}
  // Applies a relocation without a symbol at `offset` of a section of the
  // linker's own; loc is the place.
  void relocateNoSym(const InputSection &sec, uint64_t offset, uint8_t *loc,
                     uint32_t type, uint64_t val) const;
  virtual void writeGotPltHeader(uint8_t *buf) const {}
  virtual void writeGotPlt(uint8_t *buf, const Symbol &s) const {}
  // If lazy binding is supported, the first entry of the PLT has code to call
  // the dynamic linker to resolve PLT entries the first time they are called.
  virtual void writePltHeader(uint8_t *buf) const {}
  virtual void writePlt(uint8_t *buf, const Symbol &sym,
                        uint64_t pltEntryAddr) const {}
  // All supported targets use the same format for .plt and .iplt entries.
  virtual void writeIplt(uint8_t *buf, const Symbol &sym,
                         uint64_t pltEntryAddr) const {
    writePlt(buf, sym, pltEntryAddr);
  }
  virtual void writeIBTPlt(uint8_t *buf, size_t numEntries) const {}

  uint64_t getImageBase() const;

  Ctx &ctx;
  unsigned defaultCommonPageSize = 4096;
  unsigned defaultMaxPageSize = 4096;
  uint64_t defaultImageBase = 0x10000;

  uint32_t copyRel = 0;
  uint32_t gotRel = 0;
  uint32_t pltRel = 0;
  uint32_t relativeRel = 0;
  uint32_t iRelativeRel = 0;
  uint32_t symbolicRel = 0;
  // By relocation type; larger types are ScanClass::Scan.
  std::array<ScanClass, 320> scanClasses{};
  uint32_t tlsDescRel = 0;
  uint32_t tlsGotRel = 0;
  uint32_t tlsModuleIndexRel = 0;
  uint32_t tlsOffsetRel = 0;
  unsigned gotEntrySize = 8;
  // The number of GotEntry::Dynamic words that .got starts with.
  unsigned gotHeaderEntriesNum = 0;
  // What the offset word of a general dynamic TLS pair in .got is less than
  // the symbol's offset in the TLS segment.
  unsigned gdOffsetBias = 0;
  unsigned pltEntrySize = 16;
  unsigned pltHeaderSize = 16;
  unsigned ipltEntrySize = 16;
  // On systems with range extensions we place the GOT header entries first.
  unsigned gotPltHeaderEntriesNum = 3;
  // True if _GLOBAL_OFFSET_TABLE_ is relative to .got.plt, false if .got.
  bool gotBaseSymInGotPlt = false;
  // True if the target creates range extension thunks: the address loop then
  // calls createThunks instead of relaxOnce.
  bool needsThunks = false;
  // On PPC ELF V2 abi, the dynamic section needs DT_PPC64_OPT (DT_LOPROC + 3)
  // to be set to 0x2 if there can be multiple TOC's. Although we do not emit
  // multiple TOC's, there can be a mix of TOC and NOTOC addressing which
  // is functionally equivalent.
  int ppc64DynamicSectionOpt = 0;
  // A 4-byte field corresponding to one or more trap instructions, used to pad
  // executable OutputSections.
  std::array<uint8_t, 4> trapInstr = {};
  // Stores the NOP instructions of different sizes for the target architecture:
  // nopInstrs[n - 1] has n bytes.
  ArrayRef<ArrayRef<uint8_t>> nopInstrs;
};

void setTarget(Ctx &);
void setAArch64TargetInfo(Ctx &);
// The page address of `expr`, whatever page size the platform has.
inline uint64_t getAArch64Page(uint64_t expr) {
  return expr & ~uint64_t(0xFFF);
}
void setARMTargetInfo(Ctx &);
// lld's parse of .ARM.attributes section `i` of `f`, even in a discarded group:
// the features, the VFP arguments, and the link's first section kept.
void readARMAttributes(Ctx &, ObjFile &f, uint32_t i, const Elf_Shdr &sec);
// lld's end of combineEhSections: ctx.in.armExidx takes the live .ARM.exidx
// sections (and their --emit-relocs sections), which become Combined.
void combineARMExidxSections(Ctx &);
// After postScanRelocations: the mapping symbols of .plt and .iplt.
void addARMPltSymbols(Ctx &);
enum class CodeState { Data = 0, Thumb = 2, Arm = 4 };
struct ArmMappingSymbol {
  uint64_t value;
  CodeState state;
};
// The $a, $t and $d symbols of each executable input section, in symbol order.
DenseMap<const InputSection *, SmallVector<ArmMappingSymbol, 0>>
getArmMappingSymbols(Ctx &);
// --be8: records a mapping symbol that the linker added to an executable
// section.
void addArmSyntheticSectionMappingSymbol(Ctx &, const Symbol *sym);
// --be8: after the sections are written, the instructions of executable
// sections become little-endian.
void convertArmInstructionsToBE8(Ctx &);
// Arm CMSE: lld's ObjFile::importCmseSymbols for the --in-implib file.
void importCmseSymbols(Ctx &, ObjFile &f);
void processArmCmseSymbols(Ctx &);
// Creates ctx.in.armCmseSGSection (.gnu.sgstubs).
SyntheticSection *createArmCmseSGSection(Ctx &);
// The size of .gnu.sgstubs that depends on its address; true if it changed.
bool updateArmCmseSGSize(Ctx &);
// --out-implib, after the output is written.
void writeARMCmseImportLib(Ctx &);
void setPPCTargetInfo(Ctx &);
// Creates ctx.in.ppc32Got2, the empty last section of the output .got2.
SyntheticSection *createPPC32Got2Section(Ctx &);
// lld's InputFile::ppc32Got2: the .got2 of `file` in the output, or null.
const InputSection *getPPC32Got2(Ctx &, const InputFile *file);
// A call stub at p that jumps through the word at gotPltVA. addend: that of
// the R_PPC_PLTREL24 of a call site in `file`; nullopt for an .iplt entry.
void writePPC32PltCallStub(Ctx &, uint8_t *buf, uint64_t p, uint64_t gotPltVA,
                           const InputFile *file,
                           std::optional<int64_t> addend);
void setPPC64TargetInfo(Ctx &);
// The TOC base: .got + 0x8000.
uint64_t getPPC64TocBase(Ctx &ctx);
// The offset of the local entry point from the global entry point encoded in
// the st_other bits of a PPC64 function.
unsigned getPPC64GlobalEntryToLocalEntryOffset(Ctx &, uint8_t stOther);
// Writes a PPC64 prefixed instruction, the prefix first.
void writePrefixedInst(Ctx &, uint8_t *loc, uint64_t insn);
// Defines the _savegpr0_14 ... _restgpr1_31 that are referenced and undefined.
void addPPC64SaveRestore(Ctx &);
// The D-form and DS-form opcodes of an X-form load or store (TLS IE to LE).
unsigned getPPCDFormOp(unsigned secondaryOp);
void setRISCVTargetInfo(Ctx &);
// Creates ctx.in.riscvAttributes from the input .riscv.attributes sections.
// Call before the sections are assigned to output sections.
void mergeRISCVAttributesSections(Ctx &);
// After that: the input sections stay without an output section, as symbols
// may be defined in them.
void restoreRISCVAttributesInputs(Ctx &);
void setX86TargetInfo(Ctx &);
void setX86_64TargetInfo(Ctx &);

// The name of a relocation type of the output machine, or "Unknown".
StringRef getRelocTypeName(Ctx &, uint32_t type);
} // namespace lld::elf

#endif
