//===- CompressTests.cpp - Compress.{h,cpp} against lld's algorithm -------===//

// auld-compress-tests [--threads=N]                      the tests
// ... compress <zlib|zstd> <level> <in> <out> [<reps>]   section bytes, MB/s
// ... decompress <in> <out>                              the inverse
#include "Compress.h"
#include "Config.h"
#include "ELFTypes.h"
#include "Support/Parallel.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <zlib.h>
#include <zstd.h>

using namespace llvm::ELF;
using namespace lld;
using namespace lld::elf;

static int failures;
#define CHECK(cond)                                                            \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
      ++failures;                                                              \
    }                                                                          \
  } while (0)

using Bytes = std::vector<uint8_t>;

// maybeCompress and writeTo transcribed from lld, serial, one fresh buffer and
// context per shard. Empty if the section would stay uncompressed.
static Bytes lldCompress(ArrayRef<uint8_t> data, DebugCompressionType type,
                         unsigned level) {
  const size_t shardSize = 1 << 20;
  std::vector<ArrayRef<uint8_t>> shardsIn;
  for (ArrayRef<uint8_t> arr = data; !arr.empty();
       arr = arr.slice(shardsIn.back().size()))
    shardsIn.push_back(arr.take_front(shardSize));
  const size_t numShards = shardsIn.size();
  std::vector<Bytes> shardsOut(numShards);
  uint32_t checksum = 1;
  if (type == DebugCompressionType::Zstd) {
    for (size_t i = 0; i != numShards; ++i) {
      Bytes &out = shardsOut[i];
      ZSTD_CCtx *cctx = ZSTD_createCCtx();
      ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, level);
      ZSTD_inBuffer zib = {shardsIn[i].data(), shardsIn[i].size(), 0};
      ZSTD_outBuffer zob = {nullptr, 0, 0};
      size_t size;
      do {
        if (zob.pos == zob.size) {
          out.resize(zob.size ? zob.size * 3 / 2
                              : std::max<size_t>(zib.size / 4, 64));
          zob = {out.data(), out.size(), zob.pos};
        }
        size = ZSTD_compressStream2(cctx, &zob, &zib, ZSTD_e_end);
      } while (size != 0);
      out.resize(zob.pos);
      ZSTD_freeCCtx(cctx);
    }
  } else {
    if (!level)
      level = Z_BEST_SPEED;
    for (size_t i = 0; i != numShards; ++i) {
      ArrayRef<uint8_t> in = shardsIn[i];
      Bytes &out = shardsOut[i];
      z_stream s = {};
      deflateInit2(&s, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
      s.next_in = const_cast<uint8_t *>(in.data());
      s.avail_in = in.size();
      size_t pos = 0;
      out.resize(std::max<size_t>(in.size() / 2, 64));
      do {
        if (pos == out.size())
          out.resize(out.size() * 3 / 2);
        s.next_out = out.data() + pos;
        s.avail_out = out.size() - pos;
        (void)deflate(&s, i != numShards - 1 ? Z_SYNC_FLUSH : Z_FINISH);
        pos = s.next_out - out.data();
      } while (s.avail_out == 0);
      out.resize(pos);
      deflateEnd(&s);
      checksum = adler32_combine(checksum, adler32(1, in.data(), in.size()),
                                 in.size());
    }
  }

  bool zlib = type == DebugCompressionType::Zlib;
  Elf_Chdr chdr = {zlib ? ELFCOMPRESS_ZLIB : ELFCOMPRESS_ZSTD, 0, data.size(),
                   1};
  Bytes sec(reinterpret_cast<uint8_t *>(&chdr),
            reinterpret_cast<uint8_t *>(&chdr + 1));
  if (zlib)
    sec.insert(sec.end(), {0x78, 0x01});
  for (Bytes &s : shardsOut)
    sec.insert(sec.end(), s.begin(), s.end());
  if (zlib)
    for (int i = 0; i != 4; ++i)
      sec.push_back(checksum >> (24 - 8 * i));
  return sec.size() >= data.size() ? Bytes() : sec;
}

// The steps of Writer::compressSections. False if the section stays as it is.
static bool compress(Ctx &ctx, ArrayRef<uint8_t> data,
                     DebugCompressionType type, unsigned level,
                     CompressedData &c) {
  startCompress(c, data.size(), type, level);
  parallelFor(ctx, 0, c.numShards,
              [&](size_t i) { compressShard(c, data.data(), i); });
  return finishCompress(c);
}

static void writeTo(const CompressedData &c, uint8_t *buf) {
  writeChdr(c, buf);
  writeShards(c, buf, 0, c.numShards);
}

// The section auld writes; empty if compress() declines.
static Bytes auldCompress(Ctx &ctx, ArrayRef<uint8_t> data,
                          DebugCompressionType type, unsigned level,
                          CompressedData *res = nullptr) {
  CompressedData c;
  Bytes sec;
  if (compress(ctx, data, type, level, c)) {
    // writeTo must write every byte, including ch_reserved.
    sec.assign(c.compressedSize, 0xcc);
    writeTo(c, sec.data());
  }
  if (res)
    *res = c;
  return sec;
}

static uint64_t rngState = 88172645463325252;
static uint8_t rnd() {
  rngState ^= rngState << 13;
  rngState ^= rngState >> 7;
  rngState ^= rngState << 17;
  return rngState;
}

// Runs of random bytes, zeros and a short period, `run` bytes each: with
// run = 1 MiB the random shards outgrow their first output buffer.
static Bytes mixed(size_t size, size_t run) {
  Bytes v(size);
  for (size_t i = 0; i != size; ++i) {
    size_t kind = i / run % 3;
    v[i] = kind == 0 ? rnd() : kind == 1 ? 0 : "nars\0lld"[rnd() % 8];
  }
  return v;
}

static void testCompress(Ctx &ctx) {
  const size_t mib = 1 << 20;
  struct {
    size_t size, run;
  } inputs[] = {{0, 1},
                {1, 1},
                {64, 64},
                {4096, 512},
                {mib, 4096},
                {mib + 1, 4096},
                {2 * mib + 123, mib}};
  struct {
    DebugCompressionType type;
    unsigned level;
  } modes[] = {{DebugCompressionType::Zlib, 0},
               {DebugCompressionType::Zlib, 6},
               {DebugCompressionType::Zstd, 0},
               {DebugCompressionType::Zstd, 7}};
  for (auto &in : inputs) {
    Bytes data = mixed(in.size, in.run);
    for (auto &m : modes) {
      CompressedData c;
      Bytes sec = auldCompress(ctx, data, m.type, m.level, &c);
      CHECK(sec == lldCompress(data, m.type, m.level));
      CHECK(c.numShards == (in.size + mib - 1) / mib);
      CHECK(c.deflateInitError == 0);
      CHECK(sec.empty() == (in.size < 4096));
      if (sec.empty())
        continue;
      auto *chdr = reinterpret_cast<const Elf_Chdr *>(sec.data());
      CHECK(chdr->ch_size == data.size() && chdr->ch_addralign == 1);
      Bytes out(data.size());
      CHECK(!decompress(chdr->ch_type, ArrayRef(sec).slice(sizeof(Elf_Chdr)),
                        out.data(), out.size()));
      CHECK(out == data);
    }
  }

  // deflateInit2 rejects level 10 in every shard; lld still sums the sizes.
  Bytes data = mixed(mib + 1, 4096);
  CompressedData c;
  CHECK(compress(ctx, data, DebugCompressionType::Zlib, 10, c));
  CHECK(c.deflateInitError == Z_STREAM_ERROR && c.numShards == 2);
  CHECK(c.compressedSize == sizeof(Elf_Chdr) + 6);
}

// A sync flush that ends exactly at the end of the output buffer makes zlib
// emit a second 5-byte marker (zlib.h, Z_SYNC_FLUSH), so lld's sizes matter.
static void testSyncFlushAtBufferEnd(Ctx &ctx) {
  const size_t mib = 1 << 20;
  Bytes random = mixed(mib / 2, mib), data, big(2 * mib);
  // The deflated size of `len` random bytes and zeros up to 1 MiB.
  auto deflated = [&](size_t len) {
    data.assign(mib + 1, 0);
    memcpy(data.data(), random.data(), len);
    z_stream s = {};
    deflateInit2(&s, 1, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    s.next_in = data.data();
    s.avail_in = mib;
    s.next_out = big.data();
    s.avail_out = big.size();
    deflate(&s, Z_SYNC_FLUSH);
    deflateEnd(&s);
    return size_t(s.total_out);
  };
  size_t len = mib / 2 - 6000, size;
  for (int i = 0; i != 16 && (size = deflated(len)) != mib / 2; ++i)
    len += mib / 2 - size;
  CHECK(size == mib / 2);
  CompressedData c;
  CHECK(auldCompress(ctx, data, DebugCompressionType::Zlib, 0, &c) ==
        lldCompress(data, DebugCompressionType::Zlib, 0));
  CHECK(c.shards && c.shards[0].size == mib / 2 + 5);
}

static void testDecompressErrors(Ctx &ctx) {
  Bytes data = mixed(8192, 512), out(data.size());
  auto error = [&](Bytes sec, size_t size) {
    const char *e =
        decompress(reinterpret_cast<const Elf_Chdr *>(sec.data())->ch_type,
                   ArrayRef(sec).slice(sizeof(Elf_Chdr)), out.data(), size);
    return std::string(e ? e : "");
  };
  Bytes z = auldCompress(ctx, data, DebugCompressionType::Zlib, 0);
  CHECK(error(z, data.size() - 1) == "zlib error: Z_BUF_ERROR");
  // Cut inside the deflate data: without only the last byte of the checksum,
  // zlib 1.3 reports Z_BUF_ERROR and later versions Z_DATA_ERROR.
  CHECK(error(Bytes(z.begin(), z.begin() + z.size() / 2), data.size()) ==
        "zlib error: Z_DATA_ERROR");
  z[sizeof(Elf_Chdr)] = 0;
  CHECK(error(z, data.size()) == "zlib error: Z_DATA_ERROR");

  z = auldCompress(ctx, data, DebugCompressionType::Zstd, 0);
  CHECK(error(z, data.size() - 1) == "Destination buffer is too small");
  CHECK(error(Bytes(z.begin(), z.end() - 1), data.size()) ==
        "Src size is incorrect");
  z[sizeof(Elf_Chdr)] = 0;
  CHECK(error(z, data.size()) == "Unknown frame descriptor");
}

static Bytes readFile(const char *path) {
  Bytes v;
  FILE *f = fopen(path, "rb");
  if (!f) {
    perror(path);
    exit(2);
  }
  fseek(f, 0, SEEK_END);
  v.resize(ftell(f));
  rewind(f);
  if (fread(v.data(), 1, v.size(), f) != v.size())
    exit(2);
  fclose(f);
  return v;
}

static void writeFile(const char *path, const Bytes &v) {
  FILE *f = fopen(path, "wb");
  if (!f || fwrite(v.data(), 1, v.size(), f) != v.size() || fclose(f)) {
    perror(path);
    exit(2);
  }
}

// Writes what lld writes for a section holding <in>: compressed if that is
// smaller, else unchanged. Prints the best compress() throughput of <reps>.
static int compressFile(Ctx &ctx, char **a, int n) {
  auto type = !strcmp(a[0], "zstd") ? DebugCompressionType::Zstd
                                    : DebugCompressionType::Zlib;
  Bytes data = readFile(a[2]), sec;
  double best = 1e99;
  for (int reps = n > 4 ? atoi(a[4]) : 1; reps > 0; --reps) {
    auto t0 = std::chrono::steady_clock::now();
    CompressedData c;
    bool compressed = compress(ctx, data, type, strtoul(a[1], nullptr, 10), c);
    std::chrono::duration<double> d = std::chrono::steady_clock::now() - t0;
    best = std::min(best, d.count());
    if (compressed) {
      sec.resize(c.compressedSize);
      writeTo(c, sec.data());
    } else {
      sec = data;
    }
  }
  writeFile(a[3], sec);
  printf("%zu -> %zu bytes, %.0f MB/s\n", data.size(), sec.size(),
         data.size() / best / 1e6);
  return 0;
}

static int decompressFile(char **a) {
  Bytes sec = readFile(a[0]);
  if (sec.size() < sizeof(Elf_Chdr)) {
    fprintf(stderr, "error: corrupted compressed section\n");
    return 1;
  }
  auto *chdr = reinterpret_cast<const Elf_Chdr *>(sec.data());
  // Zero like lld's output file, which --noinhibit-exec keeps after an error.
  Bytes out(chdr->ch_size);
  const char *e = decompress(chdr->ch_type, ArrayRef(sec).slice(sizeof(*chdr)),
                             out.data(), out.size());
  if (e)
    fprintf(stderr, "error: decompress failed: %s\n", e);
  writeFile(a[1], out);
  return e != nullptr;
}

int main(int argc, char **argv) {
  unsigned threads = 8;
  if (argc > 1 && !strncmp(argv[1], "--threads=", 10)) {
    threads = atoi(argv[1] + 10);
    ++argv, --argc;
  }
  Ctx &ctx = *new Ctx;
  ctx.pool.init(threads);
  if (argc >= 6 && !strcmp(argv[1], "compress"))
    return compressFile(ctx, argv + 2, argc - 2);
  if (argc == 4 && !strcmp(argv[1], "decompress"))
    return decompressFile(argv + 2);
  testCompress(ctx);
  testSyncFlushAtBufferEnd(ctx);
  testDecompressErrors(ctx);
  if (failures) {
    fprintf(stderr, "%d CHECK(s) failed\n", failures);
    return 1;
  }
  puts("compress tests passed");
  return 0;
}
