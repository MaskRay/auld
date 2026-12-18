//===- Memtag.h - AArch64 MTE: notes and tagged globals ---------*- C++ -*-===//

#ifndef LLD_ELF_MEMTAG_H
#define LLD_ELF_MEMTAG_H

#include "SyntheticSections.h"

namespace lld::elf {
bool hasMemtag(Ctx &);
// Fully static executables don't support MTE globals: they need a dynamic
// loader to process relocations, and dynamic entries.
bool canHaveMemtagGlobals(Ctx &);

// Sets TAGGED on the symbols that every reference and the definition mark as
// tagged (SHT_AARCH64_MEMTAG_GLOBALS_STATIC), and drops those sections.
void createTaggedSymbols(Ctx &);

// .note.android.memtag: the MTE mode and the heap and stack flags, for the
// Android loader.
class MemtagAndroidNote final : public SyntheticSection {
public:
  MemtagAndroidNote(Ctx &ctx);
  void writeTo(uint8_t *buf, size_t) override;
};

// .memtag.globals.dynamic: the tagged symbols sorted by address, as
// ULEB128-encoded (distance from the previous one, size) pairs.
class MemtagGlobalDescriptors final : public SyntheticSection {
public:
  MemtagGlobalDescriptors(Ctx &ctx)
      : SyntheticSection(ctx, ".memtag.globals.dynamic",
                         llvm::ELF::SHT_AARCH64_MEMTAG_GLOBALS_DYNAMIC,
                         llvm::ELF::SHF_ALLOC, /*addralign=*/4) {}
  void addSymbol(SymRef ref) { symbols.push_back(ref); }
  bool isNeeded() const override { return !symbols.empty(); }
  // lld's getSize(): computed from the current addresses on every call, and
  // every call repeats the diagnostics.
  size_t getSize() const { return encode(nullptr); }
  // Before addresses are assigned: the section's size for this layout.
  void updateSize() { size = getSize(); }
  // The address loop: sorts the symbols by address; true if the size changed.
  bool updateAllocSize();
  void writeTo(uint8_t *buf, size_t) override;

private:
  size_t encode(uint8_t *buf) const;
  SmallVector<SymRef, 0> symbols;
};
} // namespace lld::elf

#endif
