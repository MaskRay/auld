//===- DJB.cpp - port of llvm/lib/Support/DJB.cpp -------------------------===//

#include "Support/DJB.h"
#include <algorithm>
#include <bit>
#include <iterator>

using namespace lld;
using namespace lld::elf;

// The length of a sequence by its first byte, as ConvertUTF.cpp's table says.
static unsigned claimedLength(uint8_t b) {
  return b < 0xc0 ? 1 : std::min(std::countl_one(b), 6);
}

// The well-formed sequence at s, or U+FFFD for its maximal ill-formed prefix
// (Unicode D93b); n is the number of bytes read.
static uint32_t decodeUTF8(const uint8_t *s, const uint8_t *e, unsigned &n) {
  uint8_t b = s[0];
  n = 1;
  if (b < 0x80)
    return b;
  if (b < 0xc2 || b > 0xf4)
    return 0xfffd;
  unsigned len = b < 0xe0 ? 2 : b < 0xf0 ? 3 : 4;
  uint32_t c = b & (0x7f >> len);
  uint8_t lo = b == 0xe0 ? 0xa0 : b == 0xf0 ? 0x90 : 0x80;
  uint8_t hi = b == 0xed ? 0x9f : b == 0xf4 ? 0x8f : 0xbf;
  for (; n != len; ++n, lo = 0x80, hi = 0xbf) {
    if (s + n == e || s[n] < lo || s[n] > hi)
      return 0xfffd;
    c = c << 6 | (s[n] & 0x3f);
  }
  return c;
}

// Unicode 18.0.0 simple case folding (LLVM's generated UnicodeCaseFold.cpp)
// as ranges: c in [lo, hi] with (c - lo) % stride == 0 folds to c + delta.
static const struct FoldRange {
  int32_t lo, hi, delta, stride;
} foldRanges[] = {
    // clang-format off
    {0x41, 0x5a, 32, 1},            {0xb5, 0xb5, 775, 1},
    {0xc0, 0xd6, 32, 1},            {0xd8, 0xde, 32, 1},
    {0x100, 0x12e, 1, 2},           {0x132, 0x136, 1, 2},
    {0x139, 0x147, 1, 2},           {0x14a, 0x176, 1, 2},
    {0x178, 0x178, -121, 1},        {0x179, 0x17d, 1, 2},
    {0x17f, 0x17f, -268, 1},        {0x181, 0x181, 210, 1},
    {0x182, 0x184, 1, 2},           {0x186, 0x186, 206, 1},
    {0x187, 0x187, 1, 1},           {0x189, 0x18a, 205, 1},
    {0x18b, 0x18b, 1, 1},           {0x18e, 0x18e, 79, 1},
    {0x18f, 0x18f, 202, 1},         {0x190, 0x190, 203, 1},
    {0x191, 0x191, 1, 1},           {0x193, 0x193, 205, 1},
    {0x194, 0x194, 207, 1},         {0x196, 0x196, 211, 1},
    {0x197, 0x197, 209, 1},         {0x198, 0x198, 1, 1},
    {0x19c, 0x19c, 211, 1},         {0x19d, 0x19d, 213, 1},
    {0x19f, 0x19f, 214, 1},         {0x1a0, 0x1a4, 1, 2},
    {0x1a6, 0x1a6, 218, 1},         {0x1a7, 0x1a7, 1, 1},
    {0x1a9, 0x1a9, 218, 1},         {0x1ac, 0x1ac, 1, 1},
    {0x1ae, 0x1ae, 218, 1},         {0x1af, 0x1af, 1, 1},
    {0x1b1, 0x1b2, 217, 1},         {0x1b3, 0x1b5, 1, 2},
    {0x1b7, 0x1b7, 219, 1},         {0x1b8, 0x1bc, 1, 4},
    {0x1c4, 0x1c4, 2, 1},           {0x1c5, 0x1c5, 1, 1},
    {0x1c7, 0x1c7, 2, 1},           {0x1c8, 0x1c8, 1, 1},
    {0x1ca, 0x1ca, 2, 1},           {0x1cb, 0x1db, 1, 2},
    {0x1de, 0x1ee, 1, 2},           {0x1f1, 0x1f1, 2, 1},
    {0x1f2, 0x1f4, 1, 2},           {0x1f6, 0x1f6, -97, 1},
    {0x1f7, 0x1f7, -56, 1},         {0x1f8, 0x21e, 1, 2},
    {0x220, 0x220, -130, 1},        {0x222, 0x232, 1, 2},
    {0x23a, 0x23a, 10795, 1},       {0x23b, 0x23b, 1, 1},
    {0x23d, 0x23d, -163, 1},        {0x23e, 0x23e, 10792, 1},
    {0x241, 0x241, 1, 1},           {0x243, 0x243, -195, 1},
    {0x244, 0x244, 69, 1},          {0x245, 0x245, 71, 1},
    {0x246, 0x24e, 1, 2},           {0x345, 0x345, 116, 1},
    {0x370, 0x372, 1, 2},           {0x376, 0x376, 1, 1},
    {0x37f, 0x37f, 116, 1},         {0x386, 0x386, 38, 1},
    {0x388, 0x38a, 37, 1},          {0x38c, 0x38c, 64, 1},
    {0x38e, 0x38f, 63, 1},          {0x391, 0x3a1, 32, 1},
    {0x3a3, 0x3ab, 32, 1},          {0x3c2, 0x3c2, 1, 1},
    {0x3cf, 0x3cf, 8, 1},           {0x3d0, 0x3d0, -30, 1},
    {0x3d1, 0x3d1, -25, 1},         {0x3d5, 0x3d5, -15, 1},
    {0x3d6, 0x3d6, -22, 1},         {0x3d8, 0x3ee, 1, 2},
    {0x3f0, 0x3f0, -54, 1},         {0x3f1, 0x3f1, -48, 1},
    {0x3f4, 0x3f4, -60, 1},         {0x3f5, 0x3f5, -64, 1},
    {0x3f7, 0x3f7, 1, 1},           {0x3f9, 0x3f9, -7, 1},
    {0x3fa, 0x3fa, 1, 1},           {0x3fd, 0x3ff, -130, 1},
    {0x400, 0x40f, 80, 1},          {0x410, 0x42f, 32, 1},
    {0x460, 0x480, 1, 2},           {0x48a, 0x4be, 1, 2},
    {0x4c0, 0x4c0, 15, 1},          {0x4c1, 0x4cd, 1, 2},
    {0x4d0, 0x52e, 1, 2},           {0x531, 0x556, 48, 1},
    {0x10a0, 0x10c5, 7264, 1},      {0x10c7, 0x10cd, 7264, 6},
    {0x13f8, 0x13fd, -8, 1},        {0x1c80, 0x1c80, -6222, 1},
    {0x1c81, 0x1c81, -6221, 1},     {0x1c82, 0x1c82, -6212, 1},
    {0x1c83, 0x1c84, -6210, 1},     {0x1c85, 0x1c85, -6211, 1},
    {0x1c86, 0x1c86, -6204, 1},     {0x1c87, 0x1c87, -6180, 1},
    {0x1c88, 0x1c88, 35267, 1},     {0x1c89, 0x1c89, 1, 1},
    {0x1c90, 0x1cba, -3008, 1},     {0x1cbd, 0x1cbf, -3008, 1},
    {0x1e00, 0x1e94, 1, 2},         {0x1e9b, 0x1e9b, -58, 1},
    {0x1e9e, 0x1e9e, -7615, 1},     {0x1ea0, 0x1efe, 1, 2},
    {0x1f08, 0x1f0f, -8, 1},        {0x1f18, 0x1f1d, -8, 1},
    {0x1f28, 0x1f2f, -8, 1},        {0x1f38, 0x1f3f, -8, 1},
    {0x1f48, 0x1f4d, -8, 1},        {0x1f59, 0x1f5f, -8, 2},
    {0x1f68, 0x1f6f, -8, 1},        {0x1f88, 0x1f8f, -8, 1},
    {0x1f98, 0x1f9f, -8, 1},        {0x1fa8, 0x1faf, -8, 1},
    {0x1fb8, 0x1fb9, -8, 1},        {0x1fba, 0x1fbb, -74, 1},
    {0x1fbc, 0x1fbc, -9, 1},        {0x1fbe, 0x1fbe, -7173, 1},
    {0x1fc8, 0x1fcb, -86, 1},       {0x1fcc, 0x1fcc, -9, 1},
    {0x1fd3, 0x1fd3, -7235, 1},     {0x1fd8, 0x1fd9, -8, 1},
    {0x1fda, 0x1fdb, -100, 1},      {0x1fe3, 0x1fe3, -7219, 1},
    {0x1fe8, 0x1fe9, -8, 1},        {0x1fea, 0x1feb, -112, 1},
    {0x1fec, 0x1fec, -7, 1},        {0x1ff8, 0x1ff9, -128, 1},
    {0x1ffa, 0x1ffb, -126, 1},      {0x1ffc, 0x1ffc, -9, 1},
    {0x2126, 0x2126, -7517, 1},     {0x212a, 0x212a, -8383, 1},
    {0x212b, 0x212b, -8262, 1},     {0x2132, 0x2132, 28, 1},
    {0x2160, 0x216f, 16, 1},        {0x2183, 0x2183, 1, 1},
    {0x24b6, 0x24cf, 26, 1},        {0x2c00, 0x2c2f, 48, 1},
    {0x2c60, 0x2c60, 1, 1},         {0x2c62, 0x2c62, -10743, 1},
    {0x2c63, 0x2c63, -3814, 1},     {0x2c64, 0x2c64, -10727, 1},
    {0x2c67, 0x2c6b, 1, 2},         {0x2c6d, 0x2c6d, -10780, 1},
    {0x2c6e, 0x2c6e, -10749, 1},    {0x2c6f, 0x2c6f, -10783, 1},
    {0x2c70, 0x2c70, -10782, 1},    {0x2c72, 0x2c75, 1, 3},
    {0x2c7e, 0x2c7f, -10815, 1},    {0x2c80, 0x2ce2, 1, 2},
    {0x2ceb, 0x2ced, 1, 2},         {0x2cf2, 0xa640, 1, 31054},
    {0xa642, 0xa66c, 1, 2},         {0xa680, 0xa69a, 1, 2},
    {0xa722, 0xa72e, 1, 2},         {0xa732, 0xa76e, 1, 2},
    {0xa779, 0xa77b, 1, 2},         {0xa77d, 0xa77d, -35332, 1},
    {0xa77e, 0xa786, 1, 2},         {0xa78b, 0xa78b, 1, 1},
    {0xa78d, 0xa78d, -42280, 1},    {0xa790, 0xa792, 1, 2},
    {0xa796, 0xa7a8, 1, 2},         {0xa7aa, 0xa7aa, -42308, 1},
    {0xa7ab, 0xa7ab, -42319, 1},    {0xa7ac, 0xa7ac, -42315, 1},
    {0xa7ad, 0xa7ad, -42305, 1},    {0xa7ae, 0xa7ae, -42308, 1},
    {0xa7b0, 0xa7b0, -42258, 1},    {0xa7b1, 0xa7b1, -42282, 1},
    {0xa7b2, 0xa7b2, -42261, 1},    {0xa7b3, 0xa7b3, 928, 1},
    {0xa7b4, 0xa7c2, 1, 2},         {0xa7c4, 0xa7c4, -48, 1},
    {0xa7c5, 0xa7c5, -42307, 1},    {0xa7c6, 0xa7c6, -35384, 1},
    {0xa7c7, 0xa7c9, 1, 2},         {0xa7cb, 0xa7cb, -42343, 1},
    {0xa7cc, 0xa7da, 1, 2},         {0xa7dc, 0xa7dc, -42561, 1},
    {0xa7dd, 0xa7e2, -42342, 5},    {0xa7f5, 0xa7f5, 1, 1},
    {0xab6c, 0xab6d, -33, 1},       {0xab70, 0xabbf, -38864, 1},
    {0xfb05, 0xfb05, 1, 1},         {0xff21, 0xff3a, 32, 1},
    {0x10400, 0x10427, 40, 1},      {0x104b0, 0x104d3, 40, 1},
    {0x10570, 0x1057a, 39, 1},      {0x1057c, 0x1058a, 39, 1},
    {0x1058c, 0x10592, 39, 1},      {0x10594, 0x10595, 39, 1},
    {0x10c80, 0x10cb2, 64, 1},      {0x10d50, 0x10d65, 32, 1},
    {0x118a0, 0x118bf, 32, 1},      {0x16e40, 0x16e5f, 32, 1},
    {0x16ea0, 0x16eb8, 27, 1},      {0x1df40, 0x1df48, 1, 8},
    {0x1df4a, 0x1df4d, 1, 3},       {0x1df51, 0x1df68, 1, 23},
    {0x1df6a, 0x1df6e, 1, 2},       {0x1df72, 0x1df7e, 1, 2},
    {0x1df95, 0x1df95, -122550, 1}, {0x1e900, 0x1e921, 34, 1},
    // clang-format on
};

int elf::foldCharSimple(int c) {
  const FoldRange *r =
      std::partition_point(std::begin(foldRanges), std::end(foldRanges),
                           [=](const FoldRange &x) { return x.hi < c; });
  if (r != std::end(foldRanges) && r->lo <= c && (c - r->lo) % r->stride == 0)
    return c + r->delta;
  return c;
}

static uint32_t foldCharDwarf(uint32_t c) {
  // DWARF v5 addition to the unicode folding rules: fold "Latin Small Letter
  // Dotless I" and "Latin Capital Letter I With Dot Above" into "i".
  if (c == 0x130 || c == 0x131)
    return 'i';
  return foldCharSimple(c);
}

uint32_t elf::caseFoldingDjbHash(StringRef buffer, uint32_t h) {
  uint32_t fast = h;
  bool allASCII = true;
  for (unsigned char c : buffer) {
    fast = fast * 33 + ('A' <= c && c <= 'Z' ? c - 'A' + 'a' : c);
    allASCII &= c <= 0x7f;
  }
  if (allASCII)
    return fast;
  auto *s = reinterpret_cast<const uint8_t *>(buffer.data());
  const uint8_t *e = s + buffer.size();
  while (s != e) {
    unsigned n, len;
    uint32_t c = foldCharDwarf(decodeUTF8(s, e, n));
    // ld.lld converts one code point at a time; its converter also consumes
    // the truncated sequences that follow it.
    for (s += n; s != e && claimedLength(*s) > size_t(e - s); s += n)
      decodeUTF8(s, e, n);
    len = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    static constexpr uint8_t lead[] = {0, 0, 0xc0, 0xe0, 0xf0};
    h = h * 33 + uint8_t(c >> 6 * (len - 1) | lead[len]);
    for (unsigned i = len - 1; i--;)
      h = h * 33 + (0x80 | (c >> 6 * i & 0x3f));
  }
  return h;
}
