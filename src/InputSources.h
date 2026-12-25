//===- InputSources.h - lld's ctx.inputSections, by source ------*- C++ -*-===//
#ifndef LLD_ELF_INPUTSOURCES_H
#define LLD_ELF_INPUTSOURCES_H

#include "InputFiles.h"
#include "SyntheticSections.h"

namespace lld::elf {
// The sources of input sections in lld's order: ctx.leadingSections, each
// object and binary file, the internal file, the synthetic sections.
struct InputSources {
  Ctx &ctx;
  size_t numObjs, numBins;
  InputSources(Ctx &ctx)
      : ctx(ctx), numObjs(ctx.objectFiles.size()),
        numBins(ctx.binaryFiles.size()) {}
  size_t size() const { return numObjs + numBins + 3; }
  InputFile *file(size_t source) const {
    return source <= numObjs
               ? static_cast<InputFile *>(ctx.objectFiles[source - 1])
           : source <= numObjs + numBins
               ? static_cast<InputFile *>(ctx.binaryFiles[source - 1 - numObjs])
               : ctx.internalFile;
  }
  // Calls fn(section, index): the index is the section's in its file, or its
  // position among the leading or synthetic sections.
  template <class F> void forEach(size_t source, F fn) const {
    if (source == 0) {
      uint32_t i = 0;
      for (SyntheticSection *s : ctx.leadingSections)
        fn(s, i++);
    } else if (source == size() - 1) {
      uint32_t i = 0;
      for (SyntheticSection *s : ctx.syntheticSections)
        fn(s, i++);
    } else {
      InputSection *discarded = ctx.discardedSec;
      ArrayRef<InputSection *> secs = file(source)->getSections();
      for (uint32_t i = 0, e = secs.size(); i != e; ++i)
        if (InputSection *s = secs[i];
            s && s != discarded && s->kind < InputSection::EHFrame)
          fn(s, i);
    }
  }
};

// --strip-debug and --strip-all drop the debug sections and their relocation
// sections.
inline bool isStripped(Ctx &ctx, const InputSection &sec) {
  if (LLVM_LIKELY(ctx.arg.strip == StripPolicy::None))
    return false;
  const InputSection *rel = sec.getRelocatedSection();
  return isDebugSection(sec) || (rel && isDebugSection(*rel));
}
} // namespace lld::elf

#endif
