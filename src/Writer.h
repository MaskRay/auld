//===- Writer.h - port of lld/ELF/Writer.h ----------------------*- C++ -*-===//
#ifndef LLD_ELF_WRITER_H
#define LLD_ELF_WRITER_H

#include "Support/ADT.h"

namespace lld::elf {
struct Ctx;
class InputSection;
class OutputSection;
void addReservedSymbols(Ctx &ctx);
void writeResult(Ctx &ctx);
// Lays out the input sections of one command from `dot` on; returns the end.
uint64_t assignInputOffsets(OutputSection &sec,
                            MutableArrayRef<InputSection *> secs, uint64_t dot);
} // namespace lld::elf

#endif
