//===- DataExtractor.h - llvm::DataExtractor --------------------*- C++ -*-===//
#ifndef LLD_ELF_DATAEXTRACTOR_H
#define LLD_ELF_DATAEXTRACTOR_H

#include "ELFTypes.h"
#include "Support/LEB128.h"
#include "Support/StringRef.h"

namespace lld::elf {
// printf into a string.
__attribute__((format(printf, 1, 2))) std::string format(const char *fmt, ...);

// The error of a failed read; formatted only when reported.
struct DataError {
  enum Kind : uint8_t {
    None,
    UnexpectedEnd,
    BeyondEnd,
    NoNullTerminator,
    BadLEB128,
    ReservedLength
  };
  Kind kind = None;
  uint64_t a = 0, b = 0, c = 0;
  const char *s = nullptr;
  explicit operator bool() const { return kind != None; }
  std::string message() const;
};

// A failed read returns 0, leaves the offset alone and sets *err; a read with
// *err already set does nothing.
class DataExtractor {
protected:
  StringRef Data;
  bool BE;

public:
  DataExtractor(StringRef data, bool isBE) : Data(data), BE(isBE) {}
  StringRef getData() const { return Data; }
  size_t size() const { return Data.size(); }
  bool isBigEndian() const { return BE; }
  bool isValidOffset(uint64_t offset) const { return Data.size() > offset; }
  bool isValidOffsetForDataOfSize(uint64_t offset, uint64_t length) const {
    return offset + length >= offset && isValidOffset(offset + length - 1);
  }

  bool prepareRead(uint64_t offset, uint64_t size, DataError *err) const {
    if (LLVM_LIKELY(isValidOffsetForDataOfSize(offset, size)))
      return true;
    if (err) {
      if (offset <= Data.size())
        *err = {DataError::UnexpectedEnd, Data.size(), offset, offset + size};
      else
        *err = {DataError::BeyondEnd, offset, Data.size()};
    }
    return false;
  }
  template <class T> T getU(uint64_t *off, DataError *err) const {
    T val = 0;
    if ((err && *err) || !prepareRead(*off, sizeof(T), err))
      return val;
    memcpy(&val, Data.data() + *off, sizeof(T));
    if constexpr (sizeof(T) > 1)
      if (LLVM_UNLIKELY(BE))
        val = EInt<T, true>::swap(val);
    *off += sizeof(T);
    return val;
  }
  uint8_t getU8(uint64_t *off, DataError *err = nullptr) const {
    return getU<uint8_t>(off, err);
  }
  uint16_t getU16(uint64_t *off, DataError *err = nullptr) const {
    return getU<uint16_t>(off, err);
  }
  uint32_t getU32(uint64_t *off, DataError *err = nullptr) const {
    return getU<uint32_t>(off, err);
  }
  uint64_t getU64(uint64_t *off, DataError *err = nullptr) const {
    return getU<uint64_t>(off, err);
  }
  uint64_t getUnsigned(uint64_t *off, uint32_t byteSize,
                       DataError *err = nullptr) const {
    uint64_t val = 0;
    if ((err && *err) || !prepareRead(*off, byteSize, err))
      return val;
    if (LLVM_LIKELY(!BE))
      memcpy(&val, Data.data() + *off, std::min<uint32_t>(byteSize, 8));
    else
      for (uint32_t i = 0; i != byteSize; ++i)
        val = val << 8 | uint8_t(Data[*off + i]);
    *off += byteSize;
    return val;
  }
  template <class T>
  T getLEB128(uint64_t *off, DataError *err,
              T (*decode)(const uint8_t *, unsigned *, const uint8_t *,
                          const char **)) const {
    if (err && *err)
      return 0;
    auto *begin = reinterpret_cast<const uint8_t *>(Data.data());
    const char *error = nullptr;
    unsigned n = 0;
    T v = decode(begin + std::min<uint64_t>(*off, Data.size()), &n,
                 begin + Data.size(), &error);
    if (LLVM_UNLIKELY(error)) {
      if (err)
        *err = {DataError::BadLEB128, *off, 0, 0, error};
      return 0;
    }
    *off += n;
    return v;
  }
  uint64_t getULEB128(uint64_t *off, DataError *err = nullptr) const {
    return getLEB128<uint64_t>(off, err, decodeULEB128);
  }
  int64_t getSLEB128(uint64_t *off, DataError *err = nullptr) const {
    return getLEB128<int64_t>(off, err, decodeSLEB128);
  }
  StringRef getCStrRef(uint64_t *off, DataError *err = nullptr) const;
  const char *getCStr(uint64_t *off, DataError *err = nullptr) const {
    return getCStrRef(off, err).data();
  }
  StringRef getBytes(uint64_t *off, uint64_t length,
                     DataError *err = nullptr) const;
  void skip(uint64_t *off, uint64_t length, DataError *err) const {
    if (!*err && prepareRead(*off, length, err))
      *off += length;
  }
};
} // namespace lld::elf

#endif
