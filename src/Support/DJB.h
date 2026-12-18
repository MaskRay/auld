//===- DJB.h - the hash of the DWARF accelerator tables ---------*- C++ -*-===//
#ifndef LLD_ELF_DJB_H
#define LLD_ELF_DJB_H

#include "Support/StringRef.h"

namespace lld::elf {
// llvm::sys::unicode::foldCharSimple: the simple case folding of Unicode.
int foldCharSimple(int c);

// llvm::caseFoldingDjbHash: the Bernstein hash of the name folded by the
// DWARF v5 rules; bytes that are not UTF-8 hash as U+FFFD.
uint32_t caseFoldingDjbHash(StringRef buffer, uint32_t h = 5381);
} // namespace lld::elf

#endif
