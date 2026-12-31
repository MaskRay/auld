//===- BuildId.h - --build-id hashing (Writer::writeBuildId) ----*- C++ -*-===//
#ifndef LLD_ELF_BUILDID_H
#define LLD_ELF_BUILDID_H

#include "Support/ADT.h"
#include <system_error>

namespace lld::elf {
struct Ctx;
// llvm::BLAKE3::hash<n>(data): the first n bytes of the BLAKE3 output.
void blake3(uint8_t *dest, size_t n, ArrayRef<uint8_t> data);

// The hash of the hashes of data's 1 MiB chunks. The size of hashBuf selects
// the hash: 8 (fast) = xxh3_64, 16 (md5) and 20 (sha1, tree) = BLAKE3 cut to
// that size. lld passes the whole output with the note's hash still zero.
void computeHash(Ctx &ctx, MutableArrayRef<uint8_t> hashBuf,
                 ArrayRef<uint8_t> data);

// --build-id=uuid: size random bytes, at most 256.
std::error_code getRandomBytes(void *buffer, size_t size);
} // namespace lld::elf

#endif
