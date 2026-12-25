//===- Compress.cpp - port of lld's section (de)compression ---------------===//

// The output is a function of zlib's and zstd's output-buffer sizes as well as
// their parameters, so the buffers keep the sizes lld's SmallVectors have.
#include "Compress.h"
#include "ELFTypes.h"
#include "Support/Arena.h"
#include <cstdio>
#include <cstdlib>
#include <zlib.h>
#define ZSTD_STATIC_LINKING_ONLY // ZSTD_initStaticCCtx
#include <zstd.h>

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

constexpr size_t shardSize = 1 << 20;

namespace {
// A buffer that is resized like lld's SmallVector<uint8_t, 0> but stays in
// place: it is the last allocation of this thread's arena.
struct ShardBuf {
  uint8_t *data;
  size_t size;

  explicit ShardBuf(size_t n) : data(allocN<uint8_t>(n)), size(n) {}
  void resize_for_overwrite(size_t n) {
    if (!arena().resizeLast(data, size, n)) {
      uint8_t *p = allocN<uint8_t>(n);
      memcpy(p, data, size);
      asanPoison(data, size);
      data = p;
    }
    size = n;
  }
  void truncate(size_t n) {
    arena().resizeLast(data, size, n);
    size = n;
  }
};
} // namespace

// A thread's compression states live in its arena and are reset per shard:
// the workers call neither malloc nor free.
static thread_local z_stream zlibStream;
static thread_local int zlibLevel;
static thread_local bool zlibReady;
static thread_local ZSTD_CCtx *zstdCtx;
static thread_local size_t zstdCtxSize;

static void deflateShard(ArrayRef<uint8_t> in, int level, int flush,
                         CompressedShard &shard, int &err) {
  z_stream &s = zlibStream;
  if (zlibReady && zlibLevel == level) {
    deflateReset(&s);
  } else {
    s = {};
    s.zalloc = [](voidpf, uInt items, uInt size) -> voidpf {
      return arena().alloc(size_t(items) * size, 16);
    };
    s.zfree = [](voidpf, voidpf) {};
    // 15 and 8 are default. windowBits=-15 is negative to generate raw deflate
    // data with no zlib header or trailer.
    auto res = deflateInit2(&s, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    zlibReady = res == 0;
    zlibLevel = level;
    if (res != 0) {
      // Every shard fails alike.
      __atomic_store_n(&err, res, __ATOMIC_RELAXED);
      return;
    }
  }
  s.next_in = const_cast<uint8_t *>(in.data());
  s.avail_in = in.size();

  // Half of the input size, grown by 1.5x if insufficient.
  ShardBuf out(std::max<size_t>(in.size() / 2, 64));
  size_t pos = 0;
  do {
    if (pos == out.size)
      out.resize_for_overwrite(out.size * 3 / 2);
    s.next_out = out.data + pos;
    s.avail_out = out.size - pos;
    (void)deflate(&s, flush);
    pos = s.next_out - out.data;
  } while (s.avail_out == 0);

  out.truncate(pos);
  shard.data = out.data;
  shard.size = pos;
}

// ZSTD's streaming compression API, one frame per shard.
static void zstdShard(ArrayRef<uint8_t> in, int level, CompressedShard &shard) {
  // A static context cannot grow: it gets what any input needs at this level.
  if (size_t need = ZSTD_estimateCStreamSize(level); zstdCtxSize < need) {
    zstdCtx = ZSTD_initStaticCCtx(arena().alloc(need, 64), need);
    if (!zstdCtx)
      zstdCtx = ZSTD_createCCtx();
    zstdCtxSize = need;
  }
  ZSTD_CCtx *cctx = zstdCtx;
  ZSTD_CCtx_reset(cctx, ZSTD_reset_session_and_parameters);
  ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, level);
  ZSTD_inBuffer zib = {in.data(), in.size(), 0};
  // A quarter of the input size, grown by 1.5x if insufficient.
  ShardBuf out(std::max<size_t>(zib.size / 4, 64));
  ZSTD_outBuffer zob = {out.data, out.size, 0};
  for (;;) {
    size_t size = ZSTD_compressStream2(cctx, &zob, &zib, ZSTD_e_end);
    if (size == 0)
      break;
    if (ZSTD_isError(size)) {
      fprintf(stderr, "auld: zstd: %s\n", ZSTD_getErrorName(size));
      _Exit(1);
    }
    if (zob.pos == zob.size) {
      out.resize_for_overwrite(zob.size * 3 / 2);
      zob = {out.data, out.size, zob.pos};
    }
  }
  out.truncate(zob.pos);
  shard.data = out.data;
  shard.size = zob.pos;
}

// The input is split into 1-MiB shards.
static size_t shardInSize(const CompressedData &c, size_t i) {
  return std::min<uint64_t>(shardSize, c.uncompressedSize - i * shardSize);
}

void elf::startCompress(CompressedData &c, uint64_t size,
                        DebugCompressionType type, unsigned level) {
  c.numShards = (size + shardSize - 1) / shardSize;
  c.shards = allocN<CompressedShard>(c.numShards);
  for (size_t i = 0; i != c.numShards; ++i)
    c.shards[i] = {};
  c.type =
      type == DebugCompressionType::Zstd ? ELFCOMPRESS_ZSTD : ELFCOMPRESS_ZLIB;
  // 1 (Z_BEST_SPEED) is the default zlib compression level.
  c.level = c.type == ELFCOMPRESS_ZLIB && !level ? Z_BEST_SPEED : level;
  c.uncompressedSize = size;
}

void elf::compressShard(CompressedData &c, const uint8_t *data, size_t i) {
  ArrayRef<uint8_t> in(data + i * shardSize, shardInSize(c, i));
  if (c.type == ELFCOMPRESS_ZSTD)
    return zstdShard(in, c.level, c.shards[i]);
  // Z_SYNC_FLUSH for all shards but the last flushes the output to a byte
  // boundary to be concatenated with the next shard.
  deflateShard(in, c.level, i != c.numShards - 1 ? Z_SYNC_FLUSH : Z_FINISH,
               c.shards[i], c.deflateInitError);
  c.shards[i].adler = adler32(1, in.data(), in.size());
}

bool elf::finishCompress(CompressedData &c) {
  const bool zlib = c.type == ELFCOMPRESS_ZLIB;
  // Update section size and combine Adler-32 checksums.
  uint32_t checksum = 1; // Initial Adler-32 value
  uint64_t compressedSize =
      (c.is64 ? sizeof(ELF64LE::Chdr) : sizeof(ELF32LE::Chdr)) +
      (zlib ? 2 : 0); // zlib header
  for (size_t i = 0; i != c.numShards; ++i) {
    c.shards[i].offset = compressedSize;
    compressedSize += c.shards[i].size;
    if (zlib)
      checksum =
          adler32_combine(checksum, c.shards[i].adler, shardInSize(c, i));
  }
  if (zlib)
    compressedSize += 4; // checksum
  c.checksum = checksum;
  c.compressedSize = compressedSize;
  return compressedSize < c.uncompressedSize;
}

template <class E>
static size_t writeChdrT(const CompressedData &c, uint8_t *buf) {
  // maybeCompress set the output section's alignment to 1.
  auto *h = reinterpret_cast<typename E::Chdr *>(buf);
  *h = {};
  h->ch_type = c.type;
  h->ch_size = c.uncompressedSize;
  h->ch_addralign = 1;
  return sizeof(*h);
}

void elf::writeChdr(const CompressedData &c, uint8_t *buf) {
  size_t n = c.is64 ? (c.isBE ? writeChdrT<ELF64BE>(c, buf)
                              : writeChdrT<ELF64LE>(c, buf))
                    : (c.isBE ? writeChdrT<ELF32BE>(c, buf)
                              : writeChdrT<ELF32LE>(c, buf));
  if (c.type == ELFCOMPRESS_ZLIB) {
    buf[n] = 0x78;     // CMF
    buf[n + 1] = 0x01; // FLG: best speed
    uint8_t *p = buf + c.compressedSize - 4;
    for (int i = 0; i != 4; ++i)
      p[i] = c.checksum >> (24 - 8 * i);
  }
}

void elf::writeShards(const CompressedData &c, uint8_t *buf, size_t begin,
                      size_t end) {
  for (size_t i = begin; i != end; ++i)
    if (c.shards[i].size)
      memcpy(buf + c.shards[i].offset, c.shards[i].data, c.shards[i].size);
}

static const char *convertZlibCodeToString(int code) {
  switch (code) {
  case Z_MEM_ERROR:
    return "zlib error: Z_MEM_ERROR";
  case Z_BUF_ERROR:
    return "zlib error: Z_BUF_ERROR";
  case Z_STREAM_ERROR:
    return "zlib error: Z_STREAM_ERROR";
  case Z_DATA_ERROR:
    return "zlib error: Z_DATA_ERROR";
  default:
    return "zlib error";
  }
}

const char *elf::decompress(uint32_t type, ArrayRef<uint8_t> in, uint8_t *out,
                            size_t size) {
  if (type == ELFCOMPRESS_ZLIB) {
    uLongf n = size;
    int res = ::uncompress(out, &n, in.data(), in.size());
    return res ? convertZlibCodeToString(res) : nullptr;
  }
  size_t res = ZSTD_decompress(out, size, in.data(), in.size());
  return ZSTD_isError(res) ? ZSTD_getErrorName(res) : nullptr;
}
