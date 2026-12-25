//===- Support.cpp - out-of-line pieces of StringRef.h and ADT.h ----------===//
#include "Support/ADT.h"
#include "Support/Hash.h"
#include <charconv>

using namespace lld;
using namespace lld::elf;

static unsigned getAutoSenseRadix(StringRef &str) {
  if (str.empty())
    return 10;
  if (str.consume_front_insensitive("0x"))
    return 16;
  if (str.consume_front_insensitive("0b"))
    return 2;
  if (str.consume_front("0o"))
    return 8;
  if (str[0] == '0' && str.size() > 1 && isDigit(str[1])) {
    str = str.substr(1);
    return 8;
  }
  return 10;
}

bool elf::consumeUnsignedInteger(StringRef &str, unsigned radix,
                                 unsigned long long &result) {
  // Autosense radix if not specified.
  if (radix == 0)
    radix = getAutoSenseRadix(str);
  // No digit, or a value that does not fit.
  auto [end, ec] = std::from_chars(str.begin(), str.end(), result, radix);
  if (ec != std::errc())
    return true;
  str = str.substr(end - str.begin());
  return false;
}

static bool consumeSignedInteger(StringRef &str, unsigned radix,
                                 long long &result) {
  unsigned long long ullVal;
  // Handle positive strings first.
  if (!str.starts_with("-")) {
    if (consumeUnsignedInteger(str, radix, ullVal) ||
        // Check for value so large it overflows a signed value.
        (long long)ullVal < 0)
      return true;
    result = ullVal;
    return false;
  }
  // Get the positive part of the value.
  StringRef str2 = str.drop_front(1);
  if (consumeUnsignedInteger(str2, radix, ullVal) ||
      // Reject values so large they'd overflow as negative signed, but allow
      // "-0".
      (long long)-ullVal > 0)
    return true;
  str = str2;
  result = -ullVal;
  return false;
}

bool elf::getAsUnsignedInteger(StringRef str, unsigned radix,
                               unsigned long long &result) {
  if (consumeUnsignedInteger(str, radix, result))
    return true;
  // For getAsUnsignedInteger, we require the whole string to be consumed or
  // else we consider it a failure.
  return !str.empty();
}

bool elf::getAsSignedInteger(StringRef str, unsigned radix, long long &result) {
  if (consumeSignedInteger(str, radix, result))
    return true;
  return !str.empty();
}

// llvm::ComputeEditDistance.
unsigned StringRef::edit_distance(StringRef other,
                                  unsigned maxEditDistance) const {
  size_t m = size(), n = other.size();
  if (maxEditDistance) {
    size_t absDiff = m > n ? m - n : n - m;
    if (absDiff > maxEditDistance)
      return maxEditDistance + 1;
  }
  std::vector<unsigned> row(n + 1);
  for (unsigned i = 1; i < row.size(); ++i)
    row[i] = i;
  for (size_t y = 1; y <= m; ++y) {
    row[0] = y;
    unsigned bestThisRow = row[0];
    unsigned previous = y - 1;
    char curItem = (*this)[y - 1];
    for (size_t x = 1; x <= n; ++x) {
      int oldRow = row[x];
      row[x] = std::min(previous + (curItem == other[x - 1] ? 0u : 1u),
                        std::min(row[x - 1], row[x]) + 1);
      previous = oldRow;
      bestThisRow = std::min(bestThisRow, row[x]);
    }
    if (maxEditDistance && bestThisRow > maxEditDistance)
      return maxEditDistance + 1;
  }
  return row[n];
}

std::string elf::utohexstr(uint64_t x, bool lowerCase, unsigned width) {
  char buffer[17];
  char *bufPtr = std::end(buffer);
  if (x == 0 && !width)
    *--bufPtr = '0';
  for (unsigned i = 0; width ? (i < width) : x; ++i) {
    unsigned char mod = static_cast<unsigned char>(x) & 15;
    *--bufPtr = (lowerCase ? "0123456789abcdef" : "0123456789ABCDEF")[mod];
    x >>= 4;
  }
  return std::string(bufPtr, std::end(buffer));
}

std::string elf::join(ArrayRef<StringRef> v, StringRef sep) {
  std::string r;
  for (size_t i = 0; i != v.size(); ++i) {
    if (i)
      r += sep;
    r += v[i];
  }
  return r;
}

unsigned DenseMapInfo<StringRef>::getHashValue(StringRef s) {
  return unsigned(xxh3_64bits(s) ^ 0xff51afd7ed558ccdULL);
}
