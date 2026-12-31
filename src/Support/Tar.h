//===- Tar.h - tar archive writer for --reproduce ---------------*- C++ -*-===//

// Port of llvm::TarWriter: ustar headers, and a pax "path" record for paths
// a ustar header cannot hold. Archives are byte-identical to LLVM's.
#ifndef LLD_ELF_TAR_H
#define LLD_ELF_TAR_H

#include "Support/ADT.h"

namespace lld::elf {
class TarWriter {
public:
  // Creates or truncates outputPath; null if it cannot be opened. lld reports
  // that as "--reproduce: cannot open <outputPath>".
  static std::unique_ptr<TarWriter> create(StringRef outputPath,
                                           StringRef baseDir);
  ~TarWriter();

  // Adds the member <baseDir>/<path> unless that path was added before, and
  // leaves a complete archive on disk. Not thread-safe: call in member order.
  void append(StringRef path, StringRef data);

private:
  TarWriter(int fd, StringRef baseDir);
  int fd;
  // Where the next member goes: the offset of the terminator.
  uint64_t pos = 0;
  std::string baseDir;
  DenseSet<std::string> files;
};
} // namespace lld::elf

#endif
