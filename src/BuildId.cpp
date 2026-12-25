//===- BuildId.cpp --------------------------------------------------------===//

#include "BuildId.h"
#include "Config.h"
#include "Support/Hash.h"
#include "Support/Parallel.h"
#include "llvm-c/blake3.h"
#include <cerrno>
#ifdef _WIN32
#include <windows.h>

#include <bcrypt.h>
#else
#include <sys/random.h>
#include <unistd.h>
#endif

using namespace lld;
using namespace lld::elf;

void elf::blake3(uint8_t *dest, size_t n, ArrayRef<uint8_t> data) {
  llvm_blake3_hasher hasher;
  llvm_blake3_hasher_init(&hasher);
  llvm_blake3_hasher_update(&hasher, data.data(), data.size());
  llvm_blake3_hasher_finalize(&hasher, dest, n);
}

static void hashChunk(uint8_t *dest, size_t n, ArrayRef<uint8_t> data) {
  if (n != 8)
    return blake3(dest, n, data);
  uint64_t h = xxh3_64bits(data.data(), data.size());
  memcpy(dest, &h, 8);
}

void elf::computeHash(Ctx &ctx, MutableArrayRef<uint8_t> hashBuf,
                      ArrayRef<uint8_t> data) {
  // lld's split(data, 1 MiB): the last chunk holds 1 to 2^20 bytes, and empty
  // data has no chunk.
  constexpr size_t chunkSize = 1024 * 1024;
  const size_t numChunks = (data.size() + chunkSize - 1) / chunkSize;
  const size_t hashesSize = numChunks * hashBuf.size();
  uint8_t *hashes = allocN<uint8_t>(hashesSize);

  parallelFor(ctx, 0, numChunks, [&](size_t i) {
    size_t off = i * chunkSize;
    hashChunk(hashes + i * hashBuf.size(), hashBuf.size(),
              data.slice(off, std::min(chunkSize, data.size() - off)));
  });

  hashChunk(hashBuf.data(), hashBuf.size(), {hashes, hashesSize});
}

std::error_code elf::getRandomBytes(void *buffer, size_t size) {
#ifdef _WIN32
  if (BCryptGenRandom(nullptr, static_cast<PUCHAR>(buffer), size,
                      BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
    return std::error_code(EIO, std::system_category());
  return {};
#else
  if (getentropy(buffer, size) == -1)
    return std::error_code(errno, std::generic_category());
  return {};
#endif
}
