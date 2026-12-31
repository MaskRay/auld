//===- MapFile.h - port of lld/ELF/MapFile.h --------------------*- C++ -*-===//
#ifndef LLD_ELF_MAPFILE_H
#define LLD_ELF_MAPFILE_H

namespace lld::elf {
struct Ctx;
void writeMapAndCref(Ctx &);
} // namespace lld::elf

#endif
