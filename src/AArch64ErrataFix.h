//===- AArch64ErrataFix.h - port of lld/ELF/AArch64ErrataFix.h --*- C++ -*-===//
#ifndef LLD_ELF_AARCH64ERRATAFIX_H
#define LLD_ELF_AARCH64ERRATAFIX_H

#include "SyntheticSections.h"

namespace lld::elf {
// A mapping symbol: [value, the next one's value) is code or not.
struct MapSym {
  uint64_t value;
  bool code;
};
// Sorts the mapping symbols of a section, drops repeated kinds and leading
// non-code: what remains alternates code, non-code, starting with code.
void normalizeMapSyms(SmallVector<MapSym, 0> &mapSyms);

// Insert the PatchSections we have created back into the
// InputSectionDescription. As inserting patches alters the addresses of
// InputSections that follow them, we try and place the patches after all the
// executable sections, although we may need to insert them earlier if the
// InputSectionDescription is larger than the maximum branch range.
template <class PatchSection, uint64_t (PatchSection::*getPatcheeAddr)() const>
void insertPatches(LayoutCommand &isd, std::vector<PatchSection *> &patches,
                   uint64_t spacing) {
  uint64_t isecLimit;
  uint64_t prevIsecLimit = isd.sections.front()->outSecOff;
  uint64_t patchUpperBound = prevIsecLimit + spacing;
  uint64_t outSecAddr = isd.sections.front()->parent->addr;

  // Set the outSecOff of patches to the place where we want to insert them.
  // We use a similar strategy to Thunk placement. Place patches roughly
  // every multiple of maximum branch range.
  auto patchIt = patches.begin();
  auto patchEnd = patches.end();
  for (const InputSection *isec : isd.sections) {
    isecLimit = isec->outSecOff + isec->size;
    if (isecLimit > patchUpperBound) {
      while (patchIt != patchEnd) {
        if (((*patchIt)->*getPatcheeAddr)() - outSecAddr >= prevIsecLimit)
          break;
        (*patchIt)->outSecOff = prevIsecLimit;
        ++patchIt;
      }
      patchUpperBound = prevIsecLimit + spacing;
    }
    prevIsecLimit = isecLimit;
  }
  for (; patchIt != patchEnd; ++patchIt) {
    (*patchIt)->outSecOff = isecLimit;
  }

  // Merge all patch sections. We use the outSecOff assigned above to
  // determine the insertion point. This is ok as we only merge into an
  // InputSectionDescription once per pass, and at the end of the pass
  // assignAddresses() will recalculate all the outSecOff values. The span is
  // replaced, never grown.
  size_t n = isd.sections.size() + patches.size();
  InputSection **tmp = allocN<InputSection *>(n);
  auto mergeCmp = [](const InputSection *a, const InputSection *b) {
    if (a->outSecOff != b->outSecOff)
      return a->outSecOff < b->outSecOff;
    return PatchSection::classof(a) && !PatchSection::classof(b);
  };
  std::merge(isd.sections.begin(), isd.sections.end(), patches.begin(),
             patches.end(), tmp, mergeCmp);
  isd.sections = {tmp, n};
}

// The patch of one instance of erratum 843419: the load or store that a
// branch replaces in the patched section, and a branch back.
class Patch843419Section final : public SyntheticSection {
public:
  Patch843419Section(Ctx &, InputSection *p, uint64_t off,
                     Symbol *patcheeCodeSym);

  void writeTo(uint8_t *buf, size_t) override;

  uint64_t getLDSTAddr() const;

  static bool classof(const InputSection *d) {
    return d->kind == InputSection::Synthetic && d->nameData == sectionName;
  }

  // The Section we are patching.
  const InputSection *patchee;
  // The offset of the instruction in the patchee section we are patching.
  uint64_t patcheeOffset;
  // A label for the start of the Patch that we can use as a relocation target.
  Symbol *patchSym;
  // The relocation of the patched instruction, which is applied to the copy
  // in the patch; -1 if the instruction has none.
  uint32_t movedRel = -1;

private:
  static const char sectionName[];
};

class AArch64Err843419Patcher {
public:
  AArch64Err843419Patcher(Ctx &ctx) : ctx(ctx) {}
  // Return true if Patches have been added to the OutputSections.
  bool createFixes();

private:
  struct SectionInfo {
    // lld's section symbol of the patchee: the file's STT_SECTION symbol
    // (made on first use), or a synthetic local in .symtab.
    Symbol *sectionSym = nullptr;
    const ObjFile *symFile = nullptr;
    uint32_t sectionSymIdx = 0;
    SmallVector<MapSym, 0> mapSyms;
  };
  // An instance of the erratum in section `sec` of an input command.
  struct Match {
    uint32_t sec;
    uint64_t startAddr;
    uint64_t patcheeOffset;
  };

  void init();
  void scan(const LayoutCommand &isd, size_t begin, size_t end,
            ArenaVec<Match> &out) const;
  void implementPatch(uint64_t adrpAddr, uint64_t patcheeOffset,
                      InputSection *isec, SectionInfo &info,
                      std::vector<Patch843419Section *> &patches);

  Ctx &ctx;
  // A cache of the mapping symbols defined by the InputSection sorted in order
  // of ascending value with redundant symbols removed. These describe
  // the ranges of code and data in an executable InputSection.
  DenseMap<const InputSection *, SectionInfo> sectionMap;

  bool initialized = false;
};

// What becomes of the relocation of an instruction that is patched.
struct PatcheeReloc {
  enum Kind {
    None, // the instruction has no relocation
    Move, // relocation relIdx moves to the copy in the patch
    Skip, // a branch already, or TLS IE that is relaxed to LE: no patch
  } kind;
  uint32_t relIdx = 0;
};
// In Arch/AArch64.cpp, which knows what the scan and the apply do.
PatcheeReloc getAArch64PatcheeReloc(Ctx &, const InputSection &sec,
                                    uint64_t offset);
} // namespace lld::elf

#endif
