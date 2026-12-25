//===- DWARFTests.cpp - DJB.h ---------------------------------------------===//

// The reader of DWARF.h is checked against llvm-dwarfdump by dwarf-compare.py.

#include "Support/DJB.h"
#include "TestSupport.h"

using namespace lld;

using namespace lld::elf;

// llvm/unittests/Support/DJBTest.cpp.
static void testCaseFolding() {
  static const struct {
    const char *one, *two;
  } tests[] = {
      {"ASDF", "asdf"},
      {"qWeR", "QwEr"},
      {"qqqqqqqqqqqqqqqqqqqq", "QQQQQQQQQQQQQQQQQQQQ"},
      {"I", "i"},
      // U+130 and U+131 fold to "i" in DWARF v5.
      {"\xc4\xb0", "i"},
      {"\xc4\xb1", "i"},
      // U+c0, U+100, U+139, U+415, U+1ea6 and their lower case.
      {"\xc3\x80", "\xc3\xa0"},
      {"\xc4\x80", "\xc4\x81"},
      {"\xc4\xb9", "\xc4\xba"},
      {"\xd0\x95", "\xd0\xb5"},
      {"\xe1\xba\xa6", "\xe1\xba\xa7"},
      // Kelvin sign.
      {"\xe2\x84\xaa", "k"},
      // U+2c1d, U+ff2d, U+10c92 and their lower case.
      {"\xe2\xb0\x9d", "\xe2\xb1\x8d"},
      {"\xef\xbc\xad", "\xef\xbd\x8d"},
      {"\xf0\x90\xb2\x92", "\xf0\x90\xb3\x92"},
  };
  for (const auto &t : tests)
    CHECK(caseFoldingDjbHash(t.one) == caseFoldingDjbHash(t.two));
}

static void testKnownValues() {
  static const struct {
    const char *text;
    uint32_t hash;
  } tests[] = {
      {"", 5381u},
      {"f", 177675u},
      {"fo", 5863386u},
      {"foo", 193491849u},
      {"foob", 2090263819u},
      {"fooba", 259229388u},
      {"foobar", 4259602622u},
      {"FOOBAR", 4259602622u},
      {"pneumonoultramicroscopicsilicovolcanoconiosis", 3999417781u},
      // Not UTF-8, as ld.lld hashes them: an ill-formed sequence is U+FFFD;
      // one that the input ends in is dropped unless it comes first.
      {"\xef\xbf\xbd", 193643760u},
      {"\xff", 193643760u},
      {"\xe2\xe2", 193643760u},
      {"\xf0\x9f\x98", 193643760u},
      {"\xf0\x9f\xe2", 193643760u},
      {"a\xe2\x82", 177670u},
      {"x\xc3", 177693u},
      {"\xc0\x80", 1129050363u},
      {"\xed\xa0\x80", 127116582u},
      {"\xf4\x8f\xbf\xbf", 2095404454u},
      {"\xf4\x90\x80\x80", 2638638449u},
      {"\xe2(\xa1", 2891824675u},
      {"\xf8\x88\x80\x80\x80", 462247388u},
  };
  for (const auto &t : tests)
    CHECK(caseFoldingDjbHash(t.text) == t.hash);
}

// Every string of 1 to 4 bytes where the UTF-8 rules change; the sum was
// computed with the port of LLVM's ConvertUTF code.
static void testIllFormed() {
  static const char bytes[] =
      "\x41\x7f\x80\x8f\x90\x9f\xa0\xbf\xc0\xc1\xc2\xc3"
      "\xdf\xe0\xe1\xed\xee\xf0\xf1\xf4\xf5\xf8\xfc\xfe\xff";
  constexpr unsigned base = sizeof(bytes) - 1;
  uint32_t sum = 0;
  char s[4];
  for (unsigned n = 1, total = base; n <= 4; ++n, total *= base)
    for (unsigned k = 0; k != total; ++k) {
      for (unsigned i = 0, x = k; i != n; ++i, x /= base)
        s[i] = bytes[x % base];
      sum = sum * 31 + caseFoldingDjbHash(StringRef(s, n));
    }
  CHECK(sum == 3493264621u);
}

int main() {
  testCaseFolding();
  testKnownValues();
  testIllFormed();
  return finish("dwarf");
}
