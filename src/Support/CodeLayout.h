//===- CodeLayout.h - llvm's CodeLayout.h, cdsort ---------------*- C++ -*-===//
#ifndef LLD_ELF_CODELAYOUT_H
#define LLD_ELF_CODELAYOUT_H

#include "Support/ADT.h"
#include <vector>

namespace lld::elf::codelayout {
struct EdgeCount {
  uint64_t src;
  uint64_t dst;
  uint64_t count;
};

/// Cache-Directed Sort of the functions of a call graph: a size per node, a
/// nonzero count per call, no recursive calls. Returns the order.
std::vector<uint64_t>
computeCacheDirectedLayout(ArrayRef<uint64_t> FuncSizes,
                           ArrayRef<EdgeCount> CallCounts);
} // namespace lld::elf::codelayout

#endif
