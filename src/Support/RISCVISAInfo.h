//===- RISCVISAInfo.h - port of llvm::RISCVISAInfo --------------*- C++ -*-===//

// The part of llvm/TargetParser/RISCVISAInfo.h that merging Tag_RISCV_arch
// needs: results and error texts equal LLVM's. The functions that LLVM has
// return an Expected or Error return the message, empty on success.
#ifndef LLD_ELF_RISCVISAINFO_H
#define LLD_ELF_RISCVISAINFO_H

#include "Support/ADT.h"
#include <compare>
#include <map>

namespace lld::elf {
struct RISCVISAInfo {
  struct Version {
    unsigned Major = 0, Minor = 0;
    auto operator<=>(const Version &) const = default;
  };
  // The canonical order of extension names.
  struct CompareExtension {
    using is_transparent = void;
    bool operator()(StringRef LHS, StringRef RHS) const;
  };

  unsigned XLen = 0;
  std::map<std::string, Version, CompareExtension> Exts;

  // Parses an arch string in the normalized form that the psABI defines.
  // Unknown extensions and versions are not an error.
  std::string parseNormalizedArchString(StringRef Arch);
  // createFromExtMap: adds what Exts implies, then checks the whole.
  std::string complete();
  // Like LLVM, ends the process with "LLVM ERROR: Y+E is not supported yet".
  std::string toString() const;

private:
  bool has(StringRef Ext) const { return Exts.count(Ext); }
  bool addDefault(StringRef ExtName);
  void updateImplication();
  void updateCombination();
  std::string checkDependency() const;
};
} // namespace lld::elf

#endif
