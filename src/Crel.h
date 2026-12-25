//===- Crel.h - SHT_CREL relocation decoding (ELF64) ------------*- C++ -*-===//
#ifndef LLD_ELF_CREL_H
#define LLD_ELF_CREL_H

#include "Support/LEB128.h"
#include <iterator>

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

// A CREL iterator that allocates nothing and checks nothing: lld's RelocsCrel.
// p points to the content of a well-formed SHT_CREL section.
struct RelocsCrel {
  struct const_iterator {
    using iterator_category = std::forward_iterator_tag;
    using value_type = Elf_Crel;
    using difference_type = ptrdiff_t;
    using pointer = value_type *;
    using reference = const value_type &;
    uint32_t count;
    uint8_t flagBits, shift;
    // ELF32: r_offset and r_addend wrap to 32 bits (lld's RelocsCrel<false>).
    bool is32;
    const uint8_t *p;
    Elf_Crel crel{};
    const_iterator(uint32_t count, uint8_t flags, bool is32, const uint8_t *p)
        : count(count), flagBits(flags & 4 ? 3 : 2), shift(flags % 4),
          is32(is32), p(p) {
      if (count)
        step();
    }
    void step() {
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
      if (LLVM_UNLIKELY(is32)) {
        crel.r_offset = uint32_t(crel.r_offset);
        crel.r_addend = int32_t(crel.r_addend);
      }
    }
    Elf_Crel operator*() const { return crel; };
    const Elf_Crel *operator->() const { return &crel; }
    bool operator==(const const_iterator &r) const { return count == r.count; }
    bool operator!=(const const_iterator &r) const { return count != r.count; }
    const_iterator &operator++() {
      if (--count)
        step();
      return *this;
    }
  };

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
  const_iterator begin() const { return {count, flags, is32, p}; }
  const_iterator end() const { return {0, 0, false, nullptr}; }
};
} // namespace lld::elf

#endif
