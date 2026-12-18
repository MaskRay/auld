//===- MarkLive.h - port of lld/ELF/MarkLive.h ------------------*- C++ -*-===//
#ifndef LLD_ELF_MARKLIVE_H
#define LLD_ELF_MARKLIVE_H

namespace lld::elf {
struct Ctx;

// Sets InputSection::live: with --gc-sections only for the sections reachable
// from the GC roots. Also decides which shared objects are needed.
void markLive(Ctx &);
// Takes the sections --gc-sections found dead out of their files' tables.
// Until then the DWARF of a file reads as lld reads it for a debug index.
void dropDeadSections(Ctx &);
} // namespace lld::elf

#endif
