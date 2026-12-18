//===- RISCVISAInfo.h - port of llvm::RISCVISAInfo --------------*- C++ -*-===//

// The part of llvm/TargetParser/RISCVISAInfo.h and llvm/Support/RISCVISAUtils.h
// that merging Tag_RISCV_arch needs: results and error texts equal LLVM's.
#ifndef LLD_ELF_RISCVISAINFO_H
#define LLD_ELF_RISCVISAINFO_H

#include "Support/Glob.h"
#include <map>
#include <string>

namespace lld::elf {
namespace RISCVISAUtils {
constexpr StringRef AllStdExts = "mafdqlcbkjtvph";

/// Represents the major and version number components of a RISC-V extension.
struct ExtensionVersion {
  unsigned Major;
  unsigned Minor;
};

bool compareExtension(StringRef LHS, StringRef RHS);

/// Helper class for OrderedExtensionMap.
struct ExtensionComparator {
  using is_transparent = void;

  bool operator()(StringRef LHS, StringRef RHS) const {
    return compareExtension(LHS, RHS);
  }
};

/// OrderedExtensionMap is std::map, it's specialized to keep entries
/// in canonical order of extension.
using OrderedExtensionMap =
    std::map<std::string, ExtensionVersion, ExtensionComparator>;
} // namespace RISCVISAUtils

// llvm::Expected<std::unique_ptr<RISCVISAInfo>> becomes Expected<RISCVISAInfo>.
class RISCVISAInfo {
public:
  /// Parse RISC-V ISA info from an arch string that is already in normalized
  /// form (as defined in the psABI). Unlike parseArchString, this function
  /// will not error for unrecognized extension names or extension versions.
  static Expected<RISCVISAInfo> parseNormalizedArchString(StringRef Arch);

  static Expected<RISCVISAInfo>
  createFromExtMap(unsigned XLen,
                   const RISCVISAUtils::OrderedExtensionMap &Exts);

  const RISCVISAUtils::OrderedExtensionMap &getExtensions() const {
    return Exts;
  }

  unsigned getXLen() const { return XLen; }

  // Like LLVM, ends the process with "LLVM ERROR: Y+E is not supported yet".
  std::string toString() const;

private:
  RISCVISAInfo(unsigned XLen) : XLen(XLen) {}

  unsigned XLen;
  unsigned MinVLen = 0;

  RISCVISAUtils::OrderedExtensionMap Exts;

  std::string checkDependency();

  void updateImplication();
  void updateCombination();

  /// Update MinVLen, the only length checkDependency reads.
  void updateImpliedLengths();

  static Expected<RISCVISAInfo> postProcessAndChecking(RISCVISAInfo &&ISAInfo);
};
} // namespace lld::elf

#endif
