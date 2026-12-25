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
#include <fcntl.h>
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

void elf::hashFast(uint8_t *dest, ArrayRef<uint8_t> arr) {
  uint64_t h = xxh3_64bits(arr.data(), arr.size());
  memcpy(dest, &h, 8);
}
void elf::hashMd5(uint8_t *dest, ArrayRef<uint8_t> arr) {
  blake3(dest, 16, arr);
}
void elf::hashSha1(uint8_t *dest, ArrayRef<uint8_t> arr) {
  blake3(dest, 20, arr);
}

void elf::computeHash(Ctx &ctx, MutableArrayRef<uint8_t> hashBuf,
                      ArrayRef<uint8_t> data, HashFn hashFn) {
  // lld's split(data, 1 MiB): the last chunk holds 1 to 2^20 bytes, and empty
  // data has no chunk.
  constexpr size_t chunkSize = 1024 * 1024;
  const size_t numChunks = (data.size() + chunkSize - 1) / chunkSize;
  const size_t hashesSize = numChunks * hashBuf.size();
  uint8_t *hashes = allocN<uint8_t>(hashesSize);

  parallelFor(ctx, 0, numChunks, [&](size_t i) {
    size_t off = i * chunkSize;
    hashFn(hashes + i * hashBuf.size(),
           data.slice(off, std::min(chunkSize, data.size() - off)));
  });

  hashFn(hashBuf.data(), ArrayRef<uint8_t>(hashes, hashesSize));
}

std::error_code elf::getRandomBytes(void *buffer, size_t size) {
#ifdef _WIN32
  if (BCryptGenRandom(nullptr, static_cast<PUCHAR>(buffer), size,
                      BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
    return std::error_code(EIO, std::system_category());
  return {};
#else
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd == -1)
    return std::error_code(errno, std::generic_category());
  std::error_code ret;
  ssize_t bytesRead = read(fd, buffer, size);
  if (bytesRead == -1)
    ret = std::error_code(errno, std::generic_category());
  else if (bytesRead != static_cast<ssize_t>(size))
    ret = std::error_code(EIO, std::system_category());
  if (close(fd) == -1)
    ret = std::error_code(errno, std::generic_category());
  return ret;
#endif
}
