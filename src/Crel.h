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
      // See decodeCrel.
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

// llvm::object::decodeCrel, bounds-checked: hdrHandler(count, hasAddend), then
// entryHandler(Elf_Crel) per record. Returns a static message if malformed:
// that of the LEB128 or, at the end of the data, of the byte at *errPos.
template <class HdrHandler, class EntryHandler>
const char *decodeCrel(ArrayRef<uint8_t> content, HdrHandler hdrHandler,
                       EntryHandler entryHandler, size_t *errPos = nullptr) {
  const uint8_t *p = content.data(), *end = p + content.size();
  const char *err = nullptr;
  // Like llvm's DataExtractor::Cursor: after an error nothing is read.
  auto leb = [&](auto decode) -> uint64_t {
    if (err)
      return 0;
    unsigned n = 0;
    uint64_t v = decode(p, &n, end, &err);
    if (err && errPos)
      *errPos = p - content.data();
    p += err ? 0 : n;
    return v;
  };
  auto uleb = [&] { return leb(decodeULEB128); };
  auto sleb = [&] { return leb(decodeSLEB128); };
  const uint64_t hdr = uleb();
  size_t count = hdr / 8;
  const size_t flagBits = hdr & 4 ? 3 : 2;
  const size_t shift = hdr % 4;
  uint64_t offset = 0, addend = 0;
  hdrHandler(count, bool(hdr & 4));
  uint32_t symIdx = 0, type = 0;
  for (; count; --count) {
    if (p == end) {
      if (errPos)
        *errPos = content.size();
      return "unexpected end of data";
    }
    // The delta offset and flags member may be larger than uint64_t. The first
    // byte holds the flags; the other ULEB128 bytes hold the remaining bits.
    const uint8_t b = *p++;
    offset += b >> flagBits;
    if (b >= 0x80)
      offset += (uleb() << (7 - flagBits)) - (0x80 >> flagBits);
    if (b & 1)
      symIdx += sleb();
    if (b & 2)
      type += sleb();
    if (b & 4 & hdr)
      addend += sleb();
    if (err)
      break;
    entryHandler(Elf_Crel{offset << shift, symIdx, type, int64_t(addend)});
  }
  return err;
}
} // namespace lld::elf

#endif
