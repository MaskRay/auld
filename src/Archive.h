//===- Archive.h - ar member enumeration (llvm/Object/Archive) -*- C++ -*-===//
#ifndef LLD_ELF_ARCHIVE_H
#define LLD_ELF_ARCHIVE_H

#include "Support/Arena.h"
#include "Support/File.h"

namespace lld::elf {
struct ArchiveMember {
  MemoryBufferRef mb;
  uint64_t offset; // of the member header in the archive
  // A member of a thin archive: the path of its file, NUL-terminated.
  const char *thinPath = nullptr;
};

// lld's getArchiveMembers; on failure `err` is what lld prints after the
// archive name. numSymbols: the archive symbol table's entry count, or 0.
// The mb of a thin archive's member has no contents: openThinMember.
bool getArchiveMembers(MemoryBufferRef mb, ArenaVec<ArchiveMember> &out,
                       std::string &err, uint64_t &numSymbols);

// Maps the file of a thin archive's member; returns the error or "".
std::string openThinMember(const char *path, MemoryBufferRef &mb);
} // namespace lld::elf

#endif
