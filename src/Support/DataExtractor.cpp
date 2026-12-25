//===- DataExtractor.cpp - llvm/lib/Support/DataExtractor.cpp -------------===//
#include "Support/DataExtractor.h"
#include <cinttypes>
#include <cstdarg>
#include <cstdio>

using namespace lld;
using namespace lld::elf;

std::string elf::format(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(nullptr, 0, fmt, ap);
  va_end(ap);
  std::string s(n, '\0');
  va_start(ap, fmt);
  vsnprintf(s.data(), n + 1, fmt, ap);
  va_end(ap);
  return s;
}

std::string DataError::message() const {
  switch (kind) {
  case None:
    return "";
  case UnexpectedEnd:
    return format(
        "unexpected end of data at offset 0x%zx while reading [0x%" PRIx64
        ", 0x%" PRIx64 ")",
        size_t(a), b, c);
  case BeyondEnd:
    return format("offset 0x%" PRIx64 " is beyond the end of data at 0x%zx", a,
                  size_t(b));
  case NoNullTerminator:
    return format("no null terminated string at offset 0x%" PRIx64, a);
  case BadLEB128:
    return format("unable to decode LEB128 at offset 0x%8.8" PRIx64 ": %s", a,
                  s);
  case ReservedLength:
    return format("unsupported reserved unit length of value 0x%8.8" PRIx64, a);
  }
  return "";
}

StringRef DataExtractor::getCStrRef(uint64_t *off, DataError *err) const {
  if (err && *err)
    return StringRef();
  uint64_t start = *off;
  size_t pos = Data.find('\0', start);
  if (pos != StringRef::npos) {
    *off = pos + 1;
    return StringRef(Data.data() + start, pos - start);
  }
  if (err)
    *err = {DataError::NoNullTerminator, start};
  return StringRef();
}

StringRef DataExtractor::getBytes(uint64_t *off, uint64_t length,
                                  DataError *err) const {
  if ((err && *err) || !prepareRead(*off, length, err))
    return StringRef();
  StringRef result = Data.substr(*off, length);
  *off += length;
  return result;
}
