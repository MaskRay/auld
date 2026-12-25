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

// Calls fn(content, off, limit) for every code range [off, limit) of `isec`,
// whose normalized mapping symbols are `mapSyms`; fn advances off.
template <class F>
void forEachCodeRange(const InputSection &isec, ArrayRef<MapSym> mapSyms,
                      F fn) {
  ArrayRef<uint8_t> content = isec.content();
  if (!content.data())
    return;
  for (size_t i = 0; i < mapSyms.size(); i += 2) {
    uint64_t off = mapSyms[i].value;
    uint64_t limit = content.size();
    if (i + 1 != mapSyms.size())
      limit = std::min(limit, mapSyms[i + 1].value);
    while (off < limit)
      fn(content, off, limit);
  }
}

// The replacement of one instruction that triggers an erratum: a branch in the
// patched section leads to it.
class ErratumPatch : public SyntheticSection {
public:
  uint64_t getPatcheeAddr() const { return patchee->getVA(patcheeOffset); }

  static bool classof(const InputSection *d) {
    return d->kind == InputSection::Synthetic && d->nameData == sectionName;
  }

  // The Section we are patching.
  const InputSection *patchee;
  // The offset of the instruction in the patchee section we are patching.
  uint64_t patcheeOffset;
  // A label for the start of the Patch that we can use as a relocation target.
  Symbol *patchSym;

protected:
  // The patch symbol's name is `prefix` and the address of the instruction.
  ErratumPatch(Ctx &ctx, InputSection *p, uint64_t off, uint64_t size,
               StringRef prefix, StringRef mapSym);

private:
  static const char sectionName[];
};

void insertPatches(LayoutCommand &isd, ArrayRef<ErratumPatch *> patches,
                   uint64_t spacing);

// The patch of one instance of erratum 843419: the load or store that a
// branch replaces in the patched section, and a branch back.
class Patch843419Section final : public ErratumPatch {
public:
  Patch843419Section(Ctx &, InputSection *p, uint64_t off,
                     Symbol *patcheeCodeSym);

  void writeTo(uint8_t *buf, size_t) override;

  // The relocation of the patched instruction, which is applied to the copy
  // in the patch; -1 if the instruction has none.
  uint32_t movedRel = -1;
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
                      std::vector<ErratumPatch *> &patches);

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
