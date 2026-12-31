//===- Crel.h - SHT_CREL relocation decoding (ELF64) ------------*- C++ -*-===//
#ifndef LLD_ELF_CREL_H
#define LLD_ELF_CREL_H

#include "Support/LEB128.h"
#include <utility>

namespace lld::elf {
// In-memory CREL record, as llvm::object::Elf_Crel_Impl<true>. The serialized
// representation uses LEB128.
struct Elf_Crel {
  uint64_t r_offset;
  uint32_t r_symidx;
  uint32_t r_type;
  int64_t r_addend;
  uint32_t getType() const { return r_type; }
  uint32_t getSymbol() const { return r_symidx; }
};

// The records of a well-formed SHT_CREL section, decoded without allocations
// or checks: lld's RelocsCrel.
struct RelocsCrel {
  const uint8_t *p = nullptr;
  // The header: count * 8 + flags.
  uint32_t count = 0;
  uint8_t flags = 0;
  bool is32 = false;

  constexpr RelocsCrel() = default;
  RelocsCrel(const uint8_t *p, bool is32 = false) : is32(is32) {
    uint64_t hdr = readULEB128(p);
    count = hdr / 8;
    flags = hdr % 8;
    this->p = p;
  }
  size_t size() const { return count; }

  // Calls fn(record) for each record, in order.
  template <class F> void forEach(F fn) const {
    const unsigned flagBits = flags & 4 ? 3 : 2, shift = flags % 4;
    const uint8_t *p = this->p;
    Elf_Crel crel{};
    for (uint32_t i = 0; i != count; ++i) {
      // The first byte holds the flags of the deltas that follow and the low
      // bits of the offset delta; more ULEB128 bytes hold its other bits.
      const uint8_t b = *p++;
      crel.r_offset += b >> flagBits << shift;
      if (b >= 0x80)
        crel.r_offset +=
            ((readULEB128(p) << (7 - flagBits)) - (0x80 >> flagBits)) << shift;
      if (b & 1)
        crel.r_symidx += readSLEB128(p);
      if (b & 2)
        crel.r_type += readSLEB128(p);
      if (b & 4 && flagBits == 3)
        crel.r_addend += static_cast<uint64_t>(readSLEB128(p));
      // ELF32: r_offset and r_addend wrap to 32 bits.
      if (LLVM_UNLIKELY(is32)) {
        crel.r_offset = uint32_t(crel.r_offset);
        crel.r_addend = int32_t(crel.r_addend);
      }
      fn(std::as_const(crel));
    }
  }
};
} // namespace lld::elf

#endif
