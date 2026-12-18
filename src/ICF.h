//===- ICF.h - port of lld/ELF/ICF.h ----------------------------*- C++ -*-===//
#ifndef LLD_ELF_ICF_H
#define LLD_ELF_ICF_H

#include "Support/ADT.h"

namespace lld::elf {
struct Ctx;

// --icf: folds identical sections into the first of each class in input
// order. `keepUnique` holds the --keep-unique symbol names.
void doIcf(Ctx &, ArrayRef<StringRef> keepUnique);
} // namespace lld::elf

#endif
