//===- Compress.h - SHF_COMPRESSED sections, written and read as lld does -===//
#ifndef LLD_ELF_COMPRESS_H
#define LLD_ELF_COMPRESS_H

#include "ELFTypes.h"
#include "Support/ADT.h"

namespace lld::elf {
enum class DebugCompressionType : uint8_t { None, Zlib, Zstd };

struct CompressedShard {
  const uint8_t *data; // in the arena of the thread that compressed it
  uint64_t offset;     // from the start of the section, Elf_Chdr included
  uint32_t size;
  uint32_t adler; // Adler-32 of the input shard (zlib)
};

// lld's CompressedData.
struct CompressedData {
  CompressedShard *shards = nullptr;
  uint32_t numShards = 0;
  uint32_t type = 0;     // ELFCOMPRESS_ZLIB or ELFCOMPRESS_ZSTD
  uint32_t level = 0;    // as given: 0 is the default
  uint32_t checksum = 0; // Adler-32 of the whole input (zlib)
  // Nonzero if deflateInit2 failed (zlib level > 9): lld then reports
  // "--compress-sections: deflateInit2 returned <n>" once per input shard.
  int deflateInitError = 0;
  uint64_t uncompressedSize = 0;
  uint64_t compressedSize = 0; // sh_size: Elf_Chdr, zlib header/trailer, shards
  // The class and byte order of the Elf_Chdr: the output's.
  bool is64 = true, isBE = false;
};

// The compression in OutputSection::maybeCompress, in three steps so that one
// parallel loop can take the shards of several sections. type: Zlib or Zstd.
void startCompress(CompressedData &c, uint64_t size, DebugCompressionType type,
                   unsigned level);
// Compresses shard i of `data` (c.uncompressedSize bytes); any thread.
void compressShard(CompressedData &c, const uint8_t *data, size_t i);
// Sets the shard offsets and compressedSize. False if that is not smaller than
// the input: lld then leaves the section as it is, but with alignment 1.
bool finishCompress(CompressedData &c);

// The compressed branch of OutputSection::writeTo into buf[0, compressedSize):
// the Elf_Chdr with the zlib header and trailer, and shards [begin, end).
void writeChdr(const CompressedData &c, uint8_t *buf);
void writeShards(const CompressedData &c, uint8_t *buf, size_t begin,
                 size_t end);

// decompressAux: `in` follows the Elf_Chdr of ch_type `type`. Returns null, or
// what lld's Err prints after ": decompress failed: ".
const char *decompress(uint32_t type, ArrayRef<uint8_t> in, uint8_t *out,
                       size_t size);
} // namespace lld::elf

#endif
