//===- TarTests.cpp -------------------------------------------------------===//

// usage: auld-tar-tests [lld-reproduce.tar out.tar]. No file: digests of
// llvm::TarWriter's output. Files: rewrite lld's tarball and compare.

#include "BuildId.h"
#include "Support/Tar.h"
#include "TestSupport.h"

using namespace lld;

using namespace lld::elf;

struct Member {
  std::string path;
  size_t size;
};

// With the base directory "repro" every path gains 6 bytes.
static std::vector<Member> makeMembers() {
  auto rep = [](const char *s, size_t n) {
    std::string r;
    while (n--)
      r += s;
    return r;
  };
  return {
      {"a.o", 0},
      {"dir/b.o", 1},
      {"dir/c.o", 511},
      {"dir/d.o", 512},
      {"dir/e.o", 513},
      {"a.o", 5},                 // duplicate: ignored
      {std::string(93, 'x'), 3},  // 99 bytes: the name field
      {std::string(94, 'x'), 3},  // 100 bytes: prefix "repro"
      {std::string(100, 'x'), 3}, // a name of 100 bytes: pax
      {std::string(131, 'd') + "/f.o",
       3}, // '/' at offset 137: the longest prefix
      {std::string(132, 'd') + "/f.o", 3}, // '/' at offset 138: pax
      {rep("dir0123456789/", 12) + "file.o", 70000},
      {rep("dir0123456789/", 30) + "file.o", 3},
      {std::string(983, 'p'), 3}, // pax record of 999 bytes
      {std::string(984, 'p'), 3}, // 1001 bytes: the length gains a digit
      {std::string(985, 'p'), 3},
      {"dir\\f.o", 10},
      {"", 0},
  };
}

// File size and BLAKE3 (16 bytes) after each append, from llvm::TarWriter.
static const struct {
  size_t size;
  const char *hash;
} expected[] = {
    {1536, "e2ff54876bd958316cc9bd2225d52c09"},
    {2560, "b864536c6bfbf8f908b2e41f3bbc770d"},
    {3584, "163abde97ad4a0b9109b41f17d16e7a2"},
    {4608, "948c629b7ad23f19fe3e85550bee171d"},
    {6144, "9ad35d84fd345f2bc0aa471514387688"},
    {6144, "9ad35d84fd345f2bc0aa471514387688"},
    {7168, "c7e0f2a5f590dec95e23df7618b249b9"},
    {8192, "be3cf5629796cced1f65ec5b193e4173"},
    {10240, "93cf651d23fc54d015c70f78738c38f1"},
    {11264, "438eccc31c5ac6f4648603a0b6bf3596"},
    {13312, "65bfdd950a1c4db0197e221c8b4a34d9"},
    {83968, "6a6e2fbdf23498dc81333e5ec3374c3f"},
    {86016, "fb964245c705202ea18c07fda0c8966f"},
    {88576, "17668bc82d7f1c9425f7a6a4c6cc5e81"},
    {91136, "4db1e504d15e3708d996fa19301d7f69"},
    {93696, "121f2dc47efc2ce5cd4af0172ad26b34"},
    {94720, "731ab0a4ae6012d1b712b036f9cb08e8"},
    {95232, "3aa0c7d123d5a18bb8eb87028bbb83b9"},
};

static void testVectors() {
  char path[] = "/tmp/auld-tar-test-XXXXXX";
  close(mkstemp(path));
  std::unique_ptr<TarWriter> tar = TarWriter::create(path, "repro");
  CHECK(tar);
  size_t i = 0;
  for (const Member &m : makeMembers()) {
    std::string data(m.size, 0);
    for (size_t j = 0; j != m.size; ++j)
      data[j] = char(j * 131 + i * 17 + (j >> 8));
    tar->append(m.path, data);
    MutableArrayRef<uint8_t> file = mapPrivate(path);
    uint8_t hash[16];
    blake3(hash, 16, file);
    CHECK(file.size() == expected[i].size);
    CHECK(toHex(hash) == expected[i].hash);
    free(file.data());
    ++i;
  }
  CHECK(i == std::size(expected));
  unlink(path);
  CHECK(!TarWriter::create("/nonexistent-dir/x.tar", "repro"));
}

static uint64_t parseOctal(const char *p, size_t n) {
  uint64_t v = 0;
  for (; n && *p >= '0' && *p <= '7'; ++p, --n)
    v = v * 8 + (*p - '0');
  return v;
}

static void testFile(const char *refPath, const char *outPath) {
  ArrayRef<uint8_t> ref = mapPrivate(refPath);
  auto field = [](const char *p, size_t n) {
    return std::string(p, strnlen(p, n));
  };
  std::unique_ptr<TarWriter> tar;
  size_t members = 0;
  std::string paxPath;
  for (size_t off = 0; off + 512 <= ref.size() && ref[off + 257] == 'u';) {
    const char *hdr = reinterpret_cast<const char *>(ref.data() + off);
    uint64_t size = parseOctal(hdr + 124, 12);
    StringRef data(hdr + 512, size);
    off += 512 + alignToPowerOf2(size, 512);
    if (hdr[156] == 'x') {
      // "<length> path=<value>\n"
      paxPath = data.substr(data.find('=') + 1).drop_back().str();
      continue;
    }
    std::string full = paxPath;
    if (full.empty()) {
      std::string prefix = field(hdr + 345, 155);
      full = (prefix.empty() ? "" : prefix + "/") + field(hdr, 100);
    }
    paxPath.clear();
    size_t slash = full.find('/');
    if (!tar)
      tar = TarWriter::create(outPath, full.substr(0, slash));
    tar->append(full.substr(slash + 1), data);
    ++members;
  }
  ArrayRef<uint8_t> out = mapPrivate(outPath);
  bool same = out.size() == ref.size() &&
              memcmp(out.data(), ref.data(), ref.size()) == 0;
  CHECK(same);
  printf("%s: %zu members, %zu bytes, %s\n", refPath, members, ref.size(),
         same ? "identical" : "DIFFERENT");
}

int main(int argc, char **argv) {
  if (argc == 3)
    testFile(argv[1], argv[2]);
  else
    testVectors();
  return finish("tar");
}
