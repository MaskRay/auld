//===- Hash.h - XXH3, bit-compatible with llvm::xxh3_64bits ----*- C++ -*-===//
#ifndef LLD_ELF_HASH_H
#define LLD_ELF_HASH_H

#include "Support/ADT.h"
#define XXH_INLINE_ALL
#define XXH_NO_STREAM
#include "xxhash.h"

namespace lld::elf {
LLVM_ATTRIBUTE_ALWAYS_INLINE uint64_t xxh3_64bits(const void *p, size_t n) {
  return XXH3_64bits(p, n);
}
inline uint64_t xxh3_64bits(StringRef s) {
  return XXH3_64bits(s.data(), s.size());
}
} // namespace lld::elf

#endif
