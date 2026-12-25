//===- CallGraphSort.h - port of lld/ELF/CallGraphSort.h --------*- C++ -*-===//
#ifndef LLD_ELF_CALLGRAPHSORT_H
#define LLD_ELF_CALLGRAPHSORT_H

#include "Config.h"

namespace lld::elf {
// lld's DenseMap from section to priority, as the list of its entries.
using SectionPriorities = SmallVector<std::pair<const InputSection *, int>, 0>;

// Reads --call-graph-ordering-file into ctx.arg.callGraphProfile.
void readCallGraph(Ctx &, MemoryBufferRef mb);
// Reads the SHT_LLVM_CALL_GRAPH_PROFILE sections into it.
void readCallGraphsFromObjectFiles(Ctx &);

SectionPriorities computeCallGraphProfileOrder(Ctx &);
} // namespace lld::elf

#endif
