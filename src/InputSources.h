//===- InputSources.h - lld's ctx.inputSections, by source ------*- C++ -*-===//
#ifndef LLD_ELF_INPUTSOURCES_H
#define LLD_ELF_INPUTSOURCES_H

#include "InputFiles.h"
#include "SyntheticSections.h"

namespace lld::elf {
// The sources of input sections in lld's order: ctx.leadingSections, each
// object and binary file, the internal file, the synthetic sections. A file
// with many sections is several sources.
struct InputSources {
  struct Range {
    InputFile *file;
    uint32_t begin, end;
  };
  static constexpr uint32_t rangeSize = 4096;
  Ctx &ctx;
  SmallVector<Range, 0> ranges;
  InputSources(Ctx &ctx) : ctx(ctx) {
    ranges.reserve(ctx.objectFiles.size() + ctx.binaryFiles.size() + 1);
    auto add = [&](InputFile *file) {
      uint32_t begin = 0, end = file->getSections().size();
      for (; end - begin > rangeSize; begin += rangeSize)
        ranges.push_back({file, begin, begin + rangeSize});
      ranges.push_back({file, begin, end});
    };
    for (ObjFile *file : ctx.objectFiles)
      add(file);
    for (BinaryFile *file : ctx.binaryFiles)
      add(file);
    add(ctx.internalFile);
  }
  size_t size() const { return ranges.size() + 2; }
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
      const Range &range = ranges[source - 1];
      ArrayRef<InputSection *> secs = range.file->getSections();
      for (uint32_t i = range.begin; i != range.end; ++i)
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
