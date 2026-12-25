//===- Relocatable.h - -r and --emit-relocs ---------------------*- C++ -*-===//
#ifndef LLD_ELF_RELOCATABLE_H
#define LLD_ELF_RELOCATABLE_H

#include "Config.h"
#include "Support/DenseMap.h"

namespace lld::elf {
// -r on RISC-V: the R_RISCV_ALIGN relocations that address assignment appends
// to a relocation section (TargetInfo::synthesizeAlign), by that section.
struct SynthesizedRelocs {
  struct Entry {
    // The size of the input's relocations in the output.
    uint64_t inputSize;
    SmallVector<Elf_Rela, 0> relas;
  };
  DenseMap<const InputSection *, Entry> map;
};

// True if -r or --emit-relocs has to mark the symbols of relocations as
// USED: .symtab filtering (--discard-*, --retain-symbols-file) is active.
bool needsUsedSymbols(Ctx &);
// Sets USED on the symbols that the relocations of `sec` refer to, so that
// .symtab keeps them; on global symbols only if `globals`.
void markUsedSymbols(InputSection &sec, bool globals);
// The same for every section, in a link without --gc-sections.
void markUsedSymbols(Ctx &);
// Creates a STT_SECTION symbol for each output section that a copied
// relocation may refer to.
void addSectionSymbols(Ctx &);
// sh_link, sh_info and size of a SHT_GROUP output section (-r).
void finalizeShtGroup(Ctx &, OutputSection &os, InputSection *section);
// -r: rewrites, in the bytes of SHF_ALLOC section `sec` at buf, the implicit
// addends of its SHT_REL relocations to section symbols.
void updateImplicitAddends(Ctx &, InputSection &sec, uint8_t *buf);
// Encodes the content of a non-SHF_ALLOC SHT_CREL output section of -r or
// --emit-relocs (OutputSection::crel) and sets its size.
void finalizeNonAllocCrel(Ctx &, OutputSection &os);
// Writes relocation section `sec` (lld's InputSection::copyRelocations) or
// SHT_GROUP section `sec` (copyShtGroup) to buf. False if it is neither.
bool writeRelocatableSection(Ctx &, InputSection &sec, uint8_t *buf);
} // namespace lld::elf

#endif
