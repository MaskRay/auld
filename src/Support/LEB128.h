//===- LEB128.h - LEB128 encoding and decoding ------------------*- C++ -*-===//

// llvm/Support/LEB128.h's buffer functions, and the unchecked readers of
// lld/ELF/Relocations.h.
#ifndef LLD_ELF_LEB128_H
#define LLD_ELF_LEB128_H

#include "Support/ADT.h"

namespace lld::elf {
// Writes value to p and returns the encoded length.
inline unsigned encodeSLEB128(int64_t value, uint8_t *p) {
  uint8_t *origP = p;
  bool more;
  do {
    uint8_t byte = value & 0x7f;
    value >>= 7;
    more = value != ((byte & 0x40) ? -1 : 0);
    *p++ = byte | (more ? 0x80 : 0);
  } while (more);
  return unsigned(p - origP);
}

inline unsigned encodeULEB128(uint64_t value, uint8_t *p) {
  uint8_t *origP = p;
  do {
    uint8_t byte = value & 0x7f;
    value >>= 7;
    *p++ = byte | (value ? 0x80 : 0);
  } while (value);
  return unsigned(p - origP);
}

// Decodes at p without reading at or past end. *n receives the bytes read and,
// on failure only, *error a static message; the result is then 0.
inline uint64_t decodeULEB128(const uint8_t *p, unsigned *n, const uint8_t *end,
                              const char **error) {
  if (LLVM_LIKELY(p != end && *p < 128)) {
    *n = 1;
    return *p;
  }
  const uint8_t *origP = p;
  uint64_t value = 0;
  unsigned shift = 0;
  do {
    if (LLVM_UNLIKELY(p == end)) {
      *error = "malformed uleb128, extends past end";
      value = 0;
      break;
    }
    uint64_t slice = *p & 0x7f;
    if (LLVM_UNLIKELY(shift >= 63) &&
        ((shift == 63 && (slice << shift >> shift) != slice) ||
         (shift > 63 && slice != 0))) {
      *error = "uleb128 too big for uint64";
      value = 0;
      break;
    }
    // From shift 64 on, the bytes were checked above to be zero extension.
    if (LLVM_LIKELY(shift < 64))
      value += slice << shift;
    shift += 7;
  } while (*p++ >= 128);
  *n = unsigned(p - origP);
  return value;
}

inline int64_t decodeSLEB128(const uint8_t *p, unsigned *n, const uint8_t *end,
                             const char **error) {
  const uint8_t *origP = p;
  uint64_t value = 0;
  unsigned shift = 0;
  uint8_t byte;
  do {
    if (LLVM_UNLIKELY(p == end)) {
      *error = "malformed sleb128, extends past end";
      *n = unsigned(p - origP);
      return 0;
    }
    byte = *p;
    uint64_t slice = byte & 0x7f;
    if (LLVM_UNLIKELY(shift >= 63) &&
        ((shift == 63 && slice != 0 && slice != 0x7f) ||
         (shift > 63 && slice != (int64_t(value) < 0 ? 0x7f : 0x00)))) {
      *error = "sleb128 too big for int64";
      *n = unsigned(p - origP);
      return 0;
    }
    // From shift 64 on, the bytes were checked above to be sign extension.
    if (LLVM_LIKELY(shift < 64))
      value |= slice << shift;
    shift += 7;
    ++p;
  } while (byte >= 128);
  if (shift < 64 && (byte & 0x40))
    value |= UINT64_MAX << shift;
  *n = unsigned(p - origP);
  return int64_t(value);
}

/// Overwrite a ULEB128 value and keep the original length.
inline uint64_t overwriteULEB128(uint8_t *bufLoc, uint64_t val) {
  while (*bufLoc & 0x80) {
    *bufLoc++ = 0x80 | (val & 0x7f);
    val >>= 7;
  }
  *bufLoc = val;
  return val;
}

inline unsigned getULEB128Size(uint64_t value) {
  unsigned size = 0;
  do {
    value >>= 7;
    ++size;
  } while (value);
  return size;
}

// Decode without error checking and advance p. Only for input known to be
// well-formed and performance critical, like RelocsCrel.
inline uint64_t readLEB128(const uint8_t *&p, uint64_t leb) {
  uint64_t acc = 0, shift = 0, byte;
  do {
    byte = *p++;
    acc |= (byte - 128 * (byte >= leb)) << shift;
    shift += 7;
  } while (byte >= 128);
  return acc;
}
inline uint64_t readULEB128(const uint8_t *&p) { return readLEB128(p, 128); }
inline int64_t readSLEB128(const uint8_t *&p) { return readLEB128(p, 64); }
} // namespace lld::elf

#endif
