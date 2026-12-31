//===- ScriptParser.h - port of lld/ELF/ScriptParser.h ----------*- C++ -*-===//
#ifndef LLD_ELF_SCRIPTPARSER_H
#define LLD_ELF_SCRIPTPARSER_H

#include "Config.h"

namespace lld::elf {
// Parses a linker script. Calling this function updates
// lld::elf::config and lld::elf::script.
void readLinkerScript(Ctx &ctx, MemoryBufferRef mb);

// Read a version script.
void readVersionScript(Ctx &ctx, MemoryBufferRef mb);

void readDynamicList(Ctx &ctx, MemoryBufferRef mb);

// Parses the defsym expression.
void readDefsym(Ctx &ctx, MemoryBufferRef mb);
} // namespace lld::elf

#endif
