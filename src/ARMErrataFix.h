//===- ARMErrataFix.h - port of lld/ELF/ARMErrataFix.h ----------*- C++ -*-===//
#ifndef LLD_ELF_ARMERRATAFIX_H
#define LLD_ELF_ARMERRATAFIX_H

#include "AArch64ErrataFix.h"

namespace lld::elf {
class Patch657417Section;

class ARMErr657417Patcher {
public:
  ARMErr657417Patcher(Ctx &ctx) : ctx(ctx) {}
  // Return true if Patches have been added to the OutputSections.
  bool createFixes();

private:
  std::vector<Patch657417Section *>
  patchInputSectionDescription(LayoutCommand &isd);

  void init();

  Ctx &ctx;
  // A cache of the mapping symbols defined by the InputSection sorted in order
  // of ascending value with redundant symbols removed. These describe
  // the ranges of code and data in an executable InputSection. Code is Thumb.
  DenseMap<const InputSection *, SmallVector<MapSym, 0>> sectionMap;

  bool initialized = false;
};
} // namespace lld::elf

#endif
