//===- BuildIdTests.cpp ---------------------------------------------------===//

// usage: auld-buildid-tests [--threads=N] [lld-output...]
// No file: digests from LLVM Support. Files: recompute each one's build ID.

#include "BuildId.h"
#include "Config.h"
#include "Support/Parallel.h"
#include "TestSupport.h"
#include <chrono>

using namespace lld;

using namespace lld::elf;
using namespace llvm::ELF;

// Input: the first `size` bytes of the xorshift stream of the XXH3 test.
static const struct {
  size_t size;
  const char *blake3, *fast, *md5, *sha1;
} cases[] = {
    {0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
     "c294d3380580062d", "af1349b9f5f9a1a6a0404dea36dcc949",
     "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9"},
    {1, "32684bfa28c0c84d6f210511aace0efc5171c7889148ba89208d5aa29705fa98",
     "5e422a098e9388e1", "313c55257c994837b547f8e5da6406b7",
     "d98fa414b2853dc9156103dd502883ef469d967c"},
    {1023, "4f96f9a2c51c74a6094e29513e0684383bf12d7bd7d323d5d097b1aaea186755",
     "17ca090d314b2bdb", "52eb6fd7e733adc9acd29d53d70f5389",
     "ae1a98121d466efcc7d59793b2eed1983217bf83"},
    {1024, "9dfa38a25e22e7cc8c1ff7a7e6a81332264da4d3c23bfce27e016784d68ccc33",
     "7500e354e747661a", "ac041964642a0dc403ff1d86c454effc",
     "75242f4f7b886904cbf10d7866b3daeadbc9e938"},
    {1025, "39c0d2694e986afba767c8f04c10705e23e57c7a349ebd36965551e69391a5b2",
     "8e1abcde586e332c", "1352e8f8ede8d99a88437dd94933810a",
     "9cadf6dc5b80054fa4596b6a02142919a01dd628"},
    {65536, "fde6227f46bdc21ce84d5220f567954b56c289331ee12cc6346b3c9a512fd68a",
     "38657f23b33c60f5", "ca03b276dfc964f1aec3deaaefa8d303",
     "9aceaf3d0db8a2fb68596baa63c0473c7453471f"},
    {1048575,
     "41c112b525b6354f431b44f9b843c9a3995a3363dafb16cae748c869c41fa448",
     "e19f270deeaa1325", "1ab3f95ab51d33b96deb15eb9dee128c",
     "d2714cbd03d8836fbdaf543e294d29577e7a51cb"},
    {1048576,
     "10f43afcab5a5da87986cf87b39cad7034651bcd2ee65a3fde7375e899af4248",
     "1e507067157c894f", "8354a6508298adac03a44516e253059c",
     "cafd2b0b38fdb8c87d59ffc344db50aa7b6e44f4"},
    {1048577,
     "711d3ebe7907ac1b349d2179ce141790e02386cdb7f9fcca9d1b4ec027e71ac3",
     "86b1368b107ffdf1", "63851735adc5d763985e0c26f6a85719",
     "901b44bcc26fc926319d3893203c63366132b0fe"},
    {2097152,
     "a1c6f9592e268a41f3731487afca5c9952bf7debf532b3d6527ca75c55015719",
     "4b07dbd290caa198", "705795dc6837a6281018808f981edd64",
     "6d33c739593e1c0cdf911709381a839323dd92fe"},
    {2097153,
     "016248be0aa044c50e745f15cb70230043f2c21b2127512d1fb22c12f8af069b",
     "8f407a3834850d8a", "1d9055e2cf5aa3b3053fcb1c2c6d6839",
     "dc0bcb6507003c25e31887fa68f00f836d7e9cf0"},
    {5255225,
     "ad8bd6c9d822f30487370a99be1b6985f86cca06f4b2968604892b09eb6b8d5e",
     "cdae2d13af18e66b", "597c9de49aae24a9887d7dcdcc83adcc",
     "5a3d88c07626c63bf6e7add9662fe03065e82bdd"},
};

static std::string tree(Ctx &ctx, ArrayRef<uint8_t> data, size_t hashSize,
                        HashFn fn) {
  uint8_t out[20];
  computeHash(ctx, {out, hashSize}, data, fn);
  return toHex({out, hashSize});
}

static void testVectors(Ctx &ctx) {
  std::vector<uint8_t> a(cases[std::size(cases) - 1].size);
  uint64_t x = 1;
  for (uint8_t &b : a) {
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    b = uint8_t(x);
  }
  for (auto &c : cases) {
    ArrayRef<uint8_t> data(a.data(), c.size);
    uint8_t out[32];
    blake3(out, 32, data);
    CHECK(toHex(out) == c.blake3);
    CHECK(tree(ctx, data, 8, hashFast) == c.fast);
    CHECK(tree(ctx, data, 16, hashMd5) == c.md5);
    CHECK(tree(ctx, data, 20, hashSha1) == c.sha1);
  }
  uint8_t u[2][16] = {};
  CHECK(!getRandomBytes(u[0], 16) && !getRandomBytes(u[1], 16));
  CHECK(memcmp(u[0], u[1], 16) != 0);
}

// The descriptor of the NT_GNU_BUILD_ID note, located through the section
// headers.
static MutableArrayRef<uint8_t> findBuildId(MutableArrayRef<uint8_t> file) {
  for (const Elf_Shdr &sec : sectionHeaders(file)) {
    if (sec.sh_type != SHT_NOTE)
      continue;
    for (uint64_t off = sec.sh_offset, end = off + sec.sh_size; off < end;) {
      auto *nh = reinterpret_cast<const Elf_Nhdr *>(file.data() + off);
      uint64_t desc = off + alignToPowerOf2(sizeof(*nh) + nh->n_namesz, 4);
      if (nh->n_type == NT_GNU_BUILD_ID && nh->n_namesz == 4 &&
          memcmp(nh + 1, "GNU", 4) == 0)
        return file.slice(desc, nh->n_descsz);
      off += nh->getSize(4);
    }
  }
  return {};
}

// lld hashes the file while the descriptor is still zero. The style follows
// from the descriptor size: 8 fast, 16 md5, 20 sha1.
static void testFile(Ctx &ctx, const char *path,
                     MutableArrayRef<uint8_t> file) {
  MutableArrayRef<uint8_t> id = findBuildId(file);
  HashFn fn = id.size() == 8    ? hashFast
              : id.size() == 16 ? hashMd5
              : id.size() == 20 ? hashSha1
                                : nullptr;
  if (!fn) {
    fprintf(stderr, "%s: no fast, md5 or sha1 build ID\n", path);
    ++failures;
    return;
  }
  std::string expected = toHex(id);
  memset(id.data(), 0, id.size());

  // The first pass also faults the mapping in; report the fastest later one.
  uint8_t out[20];
  double best = 1e9;
  for (int i = 0; i != 6; ++i) {
    auto t0 = std::chrono::steady_clock::now();
    computeHash(ctx, {out, id.size()}, file, fn);
    std::chrono::duration<double> d = std::chrono::steady_clock::now() - t0;
    if (i)
      best = std::min(best, d.count());
  }
  bool ok = toHex({out, id.size()}) == expected;
  CHECK(ok);
  printf("%s: %s %s, %zu bytes, %u threads, %.2f ms, %.0f MB/s\n", path,
         expected.c_str(), ok ? "matches" : "DIFFERS", file.size(),
         ctx.pool.threadCount(), best * 1e3, file.size() / best / 1e6);
}

// ld.lld --build-id=sha1 -s -z noseparate-code -z nognustack b.o, where b.o
// holds a ret and the string "hello".
static const char tinySha1[] =
    "7f454c4602010100000000000000000002003e0001000000000000000000000040000000"
    "000000009801000000000000000000004000380004004000060005000600000004000000"
    "400000000000000040002000000000004000200000000000e000000000000000e0000000"
    "000000000800000000000000010000000400000000000000000000000000200000000000"
    "00002000000000004a010000000000004a01000000000000001000000000000001000000"
    "050000004c010000000000004c112000000000004c112000000000000100000000000000"
    "010000000000000000100000000000000400000004000000200100000000000020012000"
    "000000002001200000000000240000000000000024000000000000000400000000000000"
    "040000001400000003000000474e550090b81ad7840bba4ed15542c66ec643b4db7fe5c2"
    "68656c6c6f000000c34c696e6b65723a204c4c442032342e302e3000002e6e6f74652e67"
    "6e752e6275696c642d6964002e726f64617461002e74657874002e636f6d6d656e74002e"
    "736873747274616200000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000100000007000000020000000000000020012000000000002001000000000000"
    "240000000000000000000000000000000400000000000000000000000000000014000000"
    "010000003200000000000000440120000000000044010000000000000600000000000000"
    "0000000000000000010000000000000001000000000000001c0000000100000006000000"
    "000000004c112000000000004c0100000000000001000000000000000000000000000000"
    "040000000000000000000000000000002200000001000000300000000000000000000000"
    "000000004d01000000000000130000000000000000000000000000000100000000000000"
    "01000000000000002b000000030000000000000000000000000000000000000060010000"
    "000000003500000000000000000000000000000001000000000000000000000000000000";

int main(int argc, char **argv) {
  unsigned threads = 8;
  int i = 1;
  if (i < argc && StringRef(argv[i]).starts_with("--threads="))
    threads = atoi(argv[i++] + 10);
  Ctx &ctx = *new Ctx;
  ctx.pool.init(threads);
  if (i == argc) {
    testVectors(ctx);
    std::vector<uint8_t> tiny = fromHex(tinySha1);
    testFile(ctx, "embedded lld output", tiny);
  }
  for (; i < argc; ++i)
    testFile(ctx, argv[i], mapPrivate(argv[i]));
  return finish("build ID");
}
