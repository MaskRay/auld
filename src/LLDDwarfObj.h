//===- LLDDwarfObj.h - port of lld/ELF/DWARF.h ------------------*- C++ -*-===//
#ifndef LLD_ELF_LLDDWARFOBJ_H
#define LLD_ELF_LLDDWARFOBJ_H

#include "DWARF.h"
#include "ELFTypes.h"

namespace lld::elf {
class InputSection;
class ObjFile;

// The DWARF sections of one object file and their relocations. Of several
// sections with one name the last is read; .debug_info in a group never is.
struct LLDDwarfObj final : DWARFObject {
  struct Rels {
    ArrayRef<Elf_Rela> relas;
    // SHT_REL: the reader adds the addend from the section's bytes.
    bool implicitAddends = false;
  };
  // A DWARFSection's id is its index in `rels` and `secs`.
  enum : uint32_t {
    Addr,
    GnuPubnames,
    GnuPubtypes,
    Line,
    Names,
    Ranges,
    Rnglists,
    StrOffsets,
    Info,
    NumSections
  };

  const ObjFile &file;
  Rels rels[NumSections];
  InputSection *secs[NumSections] = {};

  explicit LLDDwarfObj(const ObjFile &file);
  bool find(const DWARFSection &sec, uint64_t pos,
            RelocAddrEntry &out) const override;
};
} // namespace lld::elf

#endif
