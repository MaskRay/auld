//===- CrelTests.cpp - LEB128.h and Crel.h --------------------------------===//

// usage: auld-crel-tests [crel.o [rela.o]]. No file: embedded vectors.
// crel.o: print its CREL records, or compare them with rela.o's SHT_RELA
// sections.

#include "Crel.h"
#include "TestSupport.h"
#include <cinttypes>

using namespace lld;

using namespace lld::elf;
using llvm::ELF::SHT_CREL;
using llvm::ELF::SHT_RELA;

static ArrayRef<uint8_t> bytes(const char *s, size_t n) {
  return {reinterpret_cast<const uint8_t *>(s), n};
}
// The string's bytes without the terminator, embedded NULs included.
#define B(s) bytes(s, sizeof(s) - 1)

static void testLEB128() {
  static const struct {
    ArrayRef<uint8_t> enc;
    int64_t value;
  } sleb[] = {
      {B("\x00"), 0},
      {B("\x01"), 1},
      {B("\x7f"), -1},
      {B("\x3f"), 63},
      {B("\x41"), -63},
      {B("\x40"), -64},
      {B("\xbf\x7f"), -65},
      {B("\xc0\x00"), 64},
      {B("\xc7\x9f\x7f"), -12345},
      {B("\x80\x80\x80\x80\x80\x80\x80\x80\x80\x7f"), INT64_MIN},
      {B("\xff\xff\xff\xff\xff\xff\xff\xff\xff\x00"), INT64_MAX},
  };
  for (auto &c : sleb) {
    uint8_t buf[16];
    unsigned n = encodeSLEB128(c.value, buf);
    CHECK(ArrayRef<uint8_t>(buf, n).vec() == c.enc.vec());
    const char *err = nullptr;
    CHECK(decodeSLEB128(c.enc.data(), &n, c.enc.end(), &err) == c.value);
    CHECK(n == c.enc.size() && !err);
    const uint8_t *p = c.enc.data();
    CHECK(readSLEB128(p) == c.value && p == c.enc.end());
  }

  static const struct {
    ArrayRef<uint8_t> enc;
    uint64_t value;
  } uleb[] = {
      {B("\x00"), 0},
      {B("\x01"), 1},
      {B("\x3f"), 63},
      {B("\x40"), 64},
      {B("\x7f"), 0x7f},
      {B("\x80\x01"), 0x80},
      {B("\x81\x01"), 0x81},
      {B("\x90\x01"), 0x90},
      {B("\xff\x01"), 0xff},
      {B("\x80\x02"), 0x100},
      {B("\x81\x02"), 0x101},
      {B("\x80\xc1\x80\x80\x10"), 4294975616ULL},
      {B("\x80\x80\x80\x80\x80\x80\x80\x80\x80\x01"), uint64_t(1) << 63},
      {B("\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01"), UINT64_MAX},
  };
  for (auto &c : uleb) {
    uint8_t buf[16];
    unsigned n = encodeULEB128(c.value, buf);
    CHECK(ArrayRef<uint8_t>(buf, n).vec() == c.enc.vec());
    const char *err = nullptr;
    CHECK(decodeULEB128(c.enc.data(), &n, c.enc.end(), &err) == c.value);
    CHECK(n == c.enc.size() && !err);
    const uint8_t *p = c.enc.data();
    CHECK(readULEB128(p) == c.value && p == c.enc.end());
    CHECK(getULEB128Size(c.value) == c.enc.size());
  }

  // Overlong encodings whose extension bytes push the shift to 64 and beyond.
  unsigned n;
  const char *err = nullptr;
  auto decodeU = [&](ArrayRef<uint8_t> a) {
    return decodeULEB128(a.data(), &n, a.end(), &err);
  };
  auto decodeS = [&](ArrayRef<uint8_t> a) {
    return decodeSLEB128(a.data(), &n, a.end(), &err);
  };
  CHECK(decodeU(B("\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x00")) == 0);
  CHECK(decodeU(B("\x81\x80\x80\x80\x80\x80\x80\x80\x80\x80\x00")) == 1);
  CHECK(decodeS(B("\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x00")) == 0);
  CHECK(decodeS(B("\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f")) == -1);
  CHECK(decodeS(B("\xfe\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f")) == -2);
  CHECK(!err);

  // Truncated, and too big for 64 bits: value 0, an error, and the offset.
  static const struct {
    ArrayRef<uint8_t> enc;
    unsigned offset;
    bool isSigned;
  } invalid[] = {
      {B(""), 0, false},
      {B("\x80"), 1, false},
      {B("\x80\x80\x80\x80\x80\x80\x80\x80\x80\x02"), 9, false},
      {B("\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x02"), 10, false},
      {B(""), 0, true},
      {B("\x80"), 1, true},
      {B("\x80\x80\x80\x80\x80\x80\x80\x80\x80\x01"), 9, true},
      {B("\x80\x80\x80\x80\x80\x80\x80\x80\x80\x7e"), 9, true},
      {B("\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x02"), 10, true},
      {B("\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7e"), 9, true},
      {B("\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01"), 9, true},
      {B("\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7e"), 10, true},
      {B("\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x00"), 10, true},
  };
  for (auto &c : invalid) {
    const char *err = nullptr;
    unsigned n = ~0u;
    uint64_t v = c.isSigned
                     ? decodeSLEB128(c.enc.data(), &n, c.enc.end(), &err)
                     : decodeULEB128(c.enc.data(), &n, c.enc.end(), &err);
    CHECK(v == 0 && err && n == c.offset);
  }

  // Around every power of two: sizes, and decode(encode(v)) == v.
  for (unsigned bit = 0; bit != 64; ++bit)
    for (int d = -1; d <= 1; ++d) {
      uint64_t v = (uint64_t(1) << bit) + d;
      for (uint64_t u : {v, ~v}) {
        uint8_t buf[16];
        unsigned n = encodeULEB128(u, buf), m = 0;
        CHECK(n == getULEB128Size(u) &&
              n == (64 - __builtin_clzll(u | 1) + 6) / 7u);
        CHECK(decodeULEB128(buf, &m, buf + n, &err) == u && m == n);
        const uint8_t *p = buf;
        CHECK(readULEB128(p) == u && p == buf + n);
        n = encodeSLEB128(int64_t(u), buf);
        CHECK(decodeSLEB128(buf, &m, buf + n, &err) == int64_t(u) && m == n);
        p = buf;
        CHECK(readSLEB128(p) == int64_t(u) && p == buf + n);
      }
    }
}

struct CrelCase {
  const char *name;
  bool hasAddend;
  const char *hex;
  std::vector<Elf_Crel> expected;
};

// `hex` is a .crel section from llvm-mc --crel and `expected` the .rela section
// of the same source; "without addends" is re-encoded, read by llvm-readelf.
static const CrelCase crelCases[] = {
    {"x86 .crel.text",
     true,
     "7c0f08047c3b01263b79582b0502891302377f7dc0b5e2b3c5c604df97227d01c0aa9dcc"
     "bab97b2f05028020283b7e123b017d2b0271a9ecb80b7d29012901",
     {
         {0x1, 8, 4, -4},
         {0x8, 9, 42, -4},
         {0xf, 2, 2, -4},
         {0x14, 7, 4, -4},
         {0x145, 9, 4, -4},
         {0x14b, 8, 1, 20015998343868},
         {0x112c6, 5, 2, -4100},
         {0x112cb, 10, 4, -4},
         {0x112d0, 10, 4, -4},
         {0x112d7, 8, 22, -4},
         {0x112de, 9, 19, -4},
         {0x112e3, 11, 4, -4},
         {0x2ed9a8, 8, 4, -4},
         {0x2ed9ad, 9, 4, -4},
         {0x2ed9b2, 10, 4, -4},
     }},
    {"x86 .crel.data",
     true,
     "44030801450181808080808060477f01ffffffffffff1f277f7f054501faffffffffffff"
     "ffff0045010185e3097c8080808080808080807f4d7cb7b3bb01",
     {
         {0x0, 8, 1, 0},
         {0x8, 9, 1, -140737488355327},
         {0x10, 8, 2, 0},
         {0x14, 7, 1, 5},
         {0x1c, 8, 1, 9223372036854775807},
         {0x24, 9, 1, INT64_MIN},
         {0x4e54, 5, 1, 0},
         {0x4e5d, 1, 1, 3070391},
     }},
    {"x86 .crel.debug_info",
     true,
     "1603060a0b0177",
     {
         {0x0, 6, 10, 0},
         {0x4, 7, 1, 0},
     }},
    {"a64 .crel.text",
     true,
     "5e030d9b020b01780a020b7f220a010b7f628b4002010f7b78c5c6040a028f8080010403"
     "bbb97b1f017a78",
     {
         {0x0, 13, 283, 0},
         {0x4, 14, 275, 0},
         {0x8, 14, 277, 0},
         {0xc, 13, 311, 0},
         {0x10, 13, 312, 0},
         {0x14, 12, 282, 0},
         {0x1018, 14, 283, 0},
         {0x101c, 9, 275, 74565},
         {0x1020, 9, 277, 74565},
         {0x101024, 13, 280, 0},
         {0x101030, 14, 274, -8},
     }},
    {"a64 .crel.data",
     true,
     "2c070d8102b424470104cc5b2f7e7c80808080706d75b4a0c080104508ccdfbf7f",
     {
         {0x0, 13, 257, 4660},
         {0x8, 14, 261, 0},
         {0xd, 12, 257, -4294967296},
         {0x1a, 1, 257, 1052724},
         {0x22, 9, 257, 0},
     }},
    {"a64 .crel.debug_info",
     true,
     "16030d82020f7f7f04",
     {
         {0x0, 13, 258, 0},
         {0x4, 12, 257, 4},
     }},
    {"x86 .crel.text without addends",
     false,
     "780708041f01261f7958170502c509021b7f7def8b117d01170502141f7e121f017d1702"
     "7195b6dc057d15011501",
     {
         {0x1, 8, 4, 0},
         {0x8, 9, 42, 0},
         {0xf, 2, 2, 0},
         {0x14, 7, 4, 0},
         {0x145, 9, 4, 0},
         {0x14b, 8, 1, 0},
         {0x112c6, 5, 2, 0},
         {0x112cb, 10, 4, 0},
         {0x112d0, 10, 4, 0},
         {0x112d7, 8, 22, 0},
         {0x112de, 9, 19, 0},
         {0x112e3, 11, 4, 0},
         {0x2ed9a8, 8, 4, 0},
         {0x2ed9ad, 9, 4, 0},
         {0x2ed9b2, 10, 4, 0},
     }},
    {"a64 .crel.text without addends",
     false,
     "5a030d9b020701780602077f220601077f6287200201077b78060287804004030f017a",
     {
         {0x0, 13, 283, 0},
         {0x4, 14, 275, 0},
         {0x8, 14, 277, 0},
         {0xc, 13, 311, 0},
         {0x10, 13, 312, 0},
         {0x14, 12, 282, 0},
         {0x1018, 14, 283, 0},
         {0x101c, 9, 275, 0},
         {0x1020, 9, 277, 0},
         {0x101024, 13, 280, 0},
         {0x101030, 14, 274, 0},
     }},
};

static bool equal(const Elf_Crel &a, const Elf_Crel &b) {
  return a.r_offset == b.r_offset && a.r_symidx == b.r_symidx &&
         a.r_type == b.r_type && a.r_addend == b.r_addend;
}

// Decodes content with RelocsCrel and with decodeCrel and compares both with
// expected.
static void checkCrel(const char *name, ArrayRef<uint8_t> content,
                      ArrayRef<Elf_Crel> expected, bool hasAddend) {
  size_t i = 0, bad = 0;
  RelocsCrel relocs(content.data());
  bad += relocs.size() != expected.size();
  auto it = relocs.begin();
  for (; it != relocs.end(); ++it, ++i)
    bad += i >= expected.size() || !equal(*it, expected[i]);
  // The iterator consumed the whole section and nothing more.
  bad += it.p != content.end();

  i = 0;
  size_t count = ~size_t(0);
  bool addend = !hasAddend;
  const char *err = decodeCrel(
      content,
      [&](uint64_t n, bool a) {
        count = n;
        addend = a;
      },
      [&](Elf_Crel r) {
        bad += i >= expected.size() || !equal(r, expected[i]);
        ++i;
      });
  bad += err || count != expected.size() || i != count || addend != hasAddend;

  // Without its last byte: an error, and the last record is not delivered.
  i = 0;
  err = decodeCrel(
      content.drop_back(), [](uint64_t, bool) {}, [&](Elf_Crel r) { ++i; });
  bad += !err || (i && i >= expected.size());
  if (bad) {
    fprintf(stderr, "%s: %zu mismatches in %zu relocations\n", name, bad,
            expected.size());
    ++failures;
  }
}

static void testCrel() {
  size_t n = 0;
  for (const CrelCase &c : crelCases) {
    checkCrel(c.name, fromHex(c.hex), c.expected, c.hasAddend);
    n += c.expected.size();
  }
  CHECK(n > 50);
  // An empty section header and an empty buffer.
  const uint8_t empty[] = {0};
  CHECK(RelocsCrel(empty).size() == 0);
  CHECK(RelocsCrel(empty).begin() == RelocsCrel(empty).end());
  CHECK(decodeCrel({}, [](uint64_t, bool) {}, [](Elf_Crel) {}) != nullptr);
}

static const Elf_Shdr *findSection(ArrayRef<uint8_t> file, StringRef name) {
  for (const Elf_Shdr &sec : sectionHeaders(file))
    if (sectionName(file, sec) == name)
      return &sec;
  return nullptr;
}

static void testFiles(const char *crelPath, const char *relaPath) {
  ArrayRef<uint8_t> crel = mapPrivate(crelPath), rela;
  if (relaPath)
    rela = mapPrivate(relaPath);
  size_t sections = 0, total = 0;
  for (const Elf_Shdr &sec : sectionHeaders(crel)) {
    if (sec.sh_type != SHT_CREL)
      continue;
    StringRef name = sectionName(crel, sec);
    ArrayRef<uint8_t> content = sectionContent(crel, sec);
    ++sections;
    if (!relaPath) {
      printf("%.*s\n", int(name.size()), name.data());
      for (const Elf_Crel &r : RelocsCrel(content.data()))
        printf("%016" PRIx64 " %016" PRIx64 " %" PRIx64 "\n", r.r_offset,
               uint64_t(r.r_symidx) << 32 | r.r_type, uint64_t(r.r_addend));
      continue;
    }
    std::string relaName = ".rela" + name.substr(5).str();
    const Elf_Shdr *ref = findSection(rela, relaName);
    if (!ref || ref->sh_type != SHT_RELA) {
      fprintf(stderr, "%s: no %s\n", relaPath, relaName.c_str());
      ++failures;
      continue;
    }
    ArrayRef<uint8_t> refContent = sectionContent(rela, *ref);
    std::vector<Elf_Crel> expected;
    for (size_t i = 0; i != ref->sh_size / sizeof(Elf_Rela); ++i) {
      auto &r = reinterpret_cast<const Elf_Rela *>(refContent.data())[i];
      expected.push_back({r.r_offset, r.getSymbol(), r.getType(), r.r_addend});
    }
    total += expected.size();
    checkCrel(relaName.c_str(), content, expected, true);
  }
  if (relaPath)
    printf("%s: %zu CREL sections, %zu relocations compared\n", crelPath,
           sections, total);
  CHECK(sections != 0);
}

int main(int argc, char **argv) {
  if (argc == 1) {
    testLEB128();
    testCrel();
    return finish("LEB128 and CREL");
  }
  testFiles(argv[1], argc > 2 ? argv[2] : nullptr);
  return failures != 0;
}
