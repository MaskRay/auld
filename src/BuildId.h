//===- BuildId.h - --build-id hashing (Writer::writeBuildId) ----*- C++ -*-===//
#ifndef LLD_ELF_BUILDID_H
#define LLD_ELF_BUILDID_H

#include "Support/ADT.h"
#include <system_error>

namespace lld::elf {
struct Ctx;
// llvm::BLAKE3::hash<n>(data): the first n bytes of the BLAKE3 output.
void blake3(uint8_t *dest, size_t n, ArrayRef<uint8_t> data);

// What lld hashes a chunk with: fast = xxh3_64 (8 bytes, little-endian),
// md5 = BLAKE3 cut to 16 bytes, sha1 and tree = BLAKE3 cut to 20 bytes.
using HashFn = void (*)(uint8_t *dest, ArrayRef<uint8_t> arr);
void hashFast(uint8_t *dest, ArrayRef<uint8_t> arr);
void hashMd5(uint8_t *dest, ArrayRef<uint8_t> arr);
void hashSha1(uint8_t *dest, ArrayRef<uint8_t> arr);

// hashFn over the hashFn digests of data's 1 MiB chunks; hashBuf.size() is the
// digest size. lld passes the whole output with the note's hash still zero.
void computeHash(Ctx &ctx, MutableArrayRef<uint8_t> hashBuf,
                 ArrayRef<uint8_t> data, HashFn hashFn);

// --build-id=uuid: size bytes of /dev/urandom.
std::error_code getRandomBytes(void *buffer, size_t size);
} // namespace lld::elf

#endif
