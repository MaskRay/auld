//===- RISCVISAInfo.cpp - port of llvm/lib/TargetParser/RISCVISAInfo.cpp --===//

// parseNormalizedArchString, createFromExtMap and toString, and
// llvm/lib/Support/RISCVISAUtils.cpp.

#include "Support/RISCVISAInfo.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>

using namespace lld;
using namespace lld::elf;

// We rank extensions in the following order:
// -Single letter extensions in canonical order.
// -Unknown single letter extensions in alphabetical order.
// -Multi-letter extensions starting with 'z' sorted by canonical order of
//  the second letter then sorted alphabetically.
// -Multi-letter extensions starting with 's' in alphabetical order.
// -(TODO) Multi-letter extensions starting with 'zxm' in alphabetical order.
// -X extensions in alphabetical order.
// -Unknown multi-letter extensions in alphabetical order.
// These flags are used to indicate the category. The first 6 bits store the
// single letter extension rank for single letter and multi-letter extensions
// starting with 'z'.
enum RankFlags {
  RF_BASE_I = 0,
  RF_BASE_E = 1,
  RF_BASE_Y = 2,
  RF_NUM_BASES = 3,
  RF_Z_EXTENSION = 1 << 6,
  RF_S_EXTENSION = 2 << 6,
  RF_X_EXTENSION = 3 << 6,
  RF_UNKNOWN_MULTILETTER_EXTENSION = 4 << 6,
};

// Get the rank for single-letter extension, lower value meaning higher
// priority.
static unsigned singleLetterExtensionRank(char Ext) {
  switch (Ext) {
  case 'i':
    return RF_BASE_I;
  case 'e':
    return RF_BASE_E;
  case 'y':
    return RF_BASE_Y;
  }

  size_t Pos = RISCVISAUtils::AllStdExts.find(Ext);
  if (Pos != StringRef::npos)
    return Pos + RF_NUM_BASES; // Skip 'e', 'i', and 'y' from above.

  // If we got an unknown extension letter, then give it an alphabetical
  // order, but after all known standard extensions.
  return RF_NUM_BASES + RISCVISAUtils::AllStdExts.size() + (Ext - 'a');
}

// Get the rank for multi-letter extension, lower value meaning higher
// priority/order in canonical order.
static unsigned getExtensionRank(StringRef ExtName) {
  switch (ExtName[0]) {
  case 's':
    return RF_S_EXTENSION;
  case 'z':
    // `z` extension must be sorted by canonical order of second letter.
    // e.g. zmx has higher rank than zax.
    return RF_Z_EXTENSION | singleLetterExtensionRank(ExtName[1]);
  case 'x':
    return RF_X_EXTENSION;
  default:
    if (ExtName.size() == 1)
      return singleLetterExtensionRank(ExtName[0]);
    return RF_UNKNOWN_MULTILETTER_EXTENSION;
  }
}

// Compare function for extension.
// Only compare the extension name, ignore version comparison.
bool elf::RISCVISAUtils::compareExtension(StringRef LHS, StringRef RHS) {
  unsigned LHSRank = getExtensionRank(LHS);
  unsigned RHSRank = getExtensionRank(RHS);

  // If the ranks differ, pick the lower rank.
  if (LHSRank != RHSRank)
    return LHSRank < RHSRank;

  // If the rank is same, it must be sorted by lexicographic order.
  return LHS < RHS;
}

namespace {
struct RISCVSupportedExtension {
  StringRef Name;
  /// Supported version.
  RISCVISAUtils::ExtensionVersion Version;
};

struct ImpliedExtsEntry {
  StringRef Name;
  StringRef ImpliedExt;
};

struct LessExtName {
  bool operator()(const RISCVSupportedExtension &LHS, StringRef RHS) const {
    return LHS.Name < RHS;
  }
  bool operator()(const ImpliedExtsEntry &LHS, StringRef RHS) const {
    return LHS.Name < RHS;
  }
  bool operator()(StringRef LHS, const ImpliedExtsEntry &RHS) const {
    return LHS < RHS.Name;
  }
};
} // namespace

// Regenerate with tools/gen-riscv-extensions.py (the gen-riscv-extensions
// target).
#include "Support/RISCVExtensions.inc"

static std::optional<RISCVISAUtils::ExtensionVersion>
findDefaultVersion(StringRef ExtName) {
  // Find default version of an extension.
  // TODO: We might set default version based on profile or ISA spec.
  for (auto &ExtInfo : {ArrayRef(SupportedExtensions),
                        ArrayRef(SupportedExperimentalExtensions)}) {
    auto I = std::lower_bound(ExtInfo.begin(), ExtInfo.end(), ExtName,
                              LessExtName());

    if (I == ExtInfo.end() || I->Name != ExtName)
      continue;

    return I->Version;
  }
  return std::nullopt;
}

static Expected<RISCVISAInfo> getError(std::string Message) {
  return makeError<RISCVISAInfo>(std::move(Message));
}

Expected<RISCVISAInfo>
RISCVISAInfo::createFromExtMap(unsigned XLen,
                               const RISCVISAUtils::OrderedExtensionMap &Exts) {
  assert(XLen == 32 || XLen == 64);
  RISCVISAInfo ISAInfo(XLen);

  ISAInfo.Exts = Exts;

  return RISCVISAInfo::postProcessAndChecking(std::move(ISAInfo));
}

Expected<RISCVISAInfo> RISCVISAInfo::parseNormalizedArchString(StringRef Arch) {
  // RISC-V ISA strings must be [a-z0-9_]
  if (!std::all_of(Arch.begin(), Arch.end(), [](char C) {
        return isDigit(C) || ('a' <= C && C <= 'z') || C == '_';
      }))
    return getError("string may only contain [a-z0-9_]");

  // Must start with a valid base ISA name.
  unsigned XLen = 0;
  if (Arch.consume_front("rv32"))
    XLen = 32;
  else if (Arch.consume_front("rv64"))
    XLen = 64;

  auto IsBaseISA = [](char C) { return C == 'i' || C == 'e' || C == 'y'; };
  if (XLen == 0 || Arch.empty() || !IsBaseISA(Arch[0]))
    return getError("arch string must begin with valid base ISA");
  char BaseISA = Arch[0];

  RISCVISAInfo ISAInfo(XLen);

  // Each extension is of the form ${name}${major_version}p${minor_version}
  // and separated by _. Split by _ and then extract the name and version
  // information for each extension.
  while (!Arch.empty()) {
    if (Arch[0] == '_') {
      if (Arch.size() == 1 || Arch[1] == '_')
        return getError("extension name missing after separator '_'");
      Arch = Arch.drop_front();
    }

    size_t Idx = Arch.find('_');
    StringRef Ext = Arch.slice(0, Idx);
    Arch = Arch.substr(Idx);

    // Ext.rsplit('p').
    size_t P = Ext.rfind('p');
    StringRef Prefix = P == StringRef::npos ? Ext : Ext.slice(0, P);
    StringRef MinorVersionStr =
        P == StringRef::npos ? StringRef() : Ext.substr(P + 1);
    if (MinorVersionStr.empty())
      return getError("extension lacks version in expected format");
    unsigned MajorVersion, MinorVersion;
    if (MinorVersionStr.getAsInteger(10, MinorVersion))
      return getError("failed to parse minor version number");

    // Split Prefix into the extension name and the major version number
    // (the trailing digits of Prefix).
    size_t VersionStart = Prefix.size();
    while (VersionStart != 0) {
      if (!isDigit(Prefix[VersionStart - 1]))
        break;
      --VersionStart;
    }
    if (VersionStart == Prefix.size())
      return getError("extension lacks version in expected format");

    if (VersionStart == 0)
      return getError("missing extension name");

    StringRef ExtName = Prefix.slice(0, VersionStart);
    StringRef MajorVersionStr = Prefix.substr(VersionStart);
    if (MajorVersionStr.getAsInteger(10, MajorVersion))
      return getError("failed to parse major version number");

    if (IsBaseISA(ExtName[0])) {
      if (ExtName.size() > 1)
        return getError("base ISA '" + std::string(1, ExtName[0]) +
                        "' is missing version number");
      if (ExtName[0] != BaseISA)
        return getError("conflicting base ISAs '" + std::string(1, BaseISA) +
                        "' and '" + ExtName + "'");
    } else if (RISCVISAUtils::AllStdExts.contains(ExtName[0]) &&
               ExtName.size() > 1) {
      return getError("extension '" + std::string(1, ExtName[0]) +
                      "' is missing version number");
    }

    if ((ExtName[0] == 'z' || ExtName[0] == 's' || ExtName[0] == 'x') &&
        (ExtName.size() == 1 || isDigit(ExtName[1])))
      return getError("'" + std::string(1, ExtName[0]) +
                      "' must be followed by a letter");

    if (!ISAInfo.Exts
             .emplace(
                 ExtName.str(),
                 RISCVISAUtils::ExtensionVersion{MajorVersion, MinorVersion})
             .second)
      return getError("duplicate extension '" + ExtName + "'");
  }
  // Plain 'y' always implies 'i' (which is omitted in the normalized arch
  // string). Y+E requires a long base name arch string.
  if (BaseISA == 'y')
    ISAInfo.Exts["i"] = *findDefaultVersion("i");
  return ISAInfo;
}

static std::string getIncompatibleError(StringRef Ext1, StringRef Ext2) {
  return "'" + Ext1 + "' and '" + Ext2 + "' extensions are incompatible";
}

static std::string getExtensionRequiresError(StringRef Ext, StringRef ReqExt) {
  return "'" + Ext + "' requires '" + ReqExt +
         "' extension to also be specified";
}

std::string RISCVISAInfo::checkDependency() {
  bool HasE = Exts.count("e") != 0;
  bool HasI = Exts.count("i") != 0;
  bool HasF = Exts.count("f") != 0;
  bool HasD = Exts.count("d") != 0;
  bool HasZfinx = Exts.count("zfinx") != 0;
  bool HasVector = Exts.count("zve32x") != 0;
  bool HasZvl = MinVLen != 0;
  bool HasZcmp = Exts.count("zcmp") != 0;
  bool HasXqccmp = Exts.count("xqccmp") != 0;
  bool HasZcmt = Exts.count("zcmt") != 0;
  bool HasXqccmt = Exts.count("xqccmt") != 0;

  static constexpr StringRef ZcdOverlaps[] = {
      {"zcmt"},   {"zcmp"},   {"xqccmi"}, {"xqccmp"},
      {"xqccmt"}, {"xqciac"}, {"xqcicm"},
  };
  static constexpr StringRef RV32Only[] = {
      {"zcf"},     {"zclsd"},   {"zilsd"},   {"xwchc"},    {"xqccmi"},
      {"xqci"},    {"xqcia"},   {"xqciac"},  {"xqcibi"},   {"xqcibm"},
      {"xqcicli"}, {"xqcicm"},  {"xqcics"},  {"xqcicsr"},  {"xqciint"},
      {"xqciio"},  {"xqcilb"},  {"xqcili"},  {"xqcilia"},  {"xqcilo"},
      {"xqcilsm"}, {"xqcisim"}, {"xqcisls"}, {"xqcisync"},
  };

  if (HasI && HasE)
    return getIncompatibleError("i", "e");

  if (HasF && HasZfinx)
    return getIncompatibleError("f", "zfinx");

  if (HasZvl && !HasVector)
    return getExtensionRequiresError("zvl*b", "v' or 'zve*");

  if (Exts.count("xsfvfbfexp16e") &&
      !(Exts.count("zvfbfmin") || Exts.count("zvfbfa")))
    return "'xsfvfbfexp16e' requires 'zvfbfmin' or "
           "'zvfbfa' extension to also be specified";

  if (Exts.count("zcd"))
    for (auto Ext : ZcdOverlaps)
      if (Exts.count(Ext))
        return getIncompatibleError(Ext, "zcd");

  if (XLen != 32)
    for (auto Ext : RV32Only)
      if (Exts.count(Ext))
        return "'" + Ext + "' is only supported for 'rv32'";

  if (Exts.count("xwchc") != 0) {
    if (HasD)
      return getIncompatibleError("d", "xwchc");

    if (Exts.count("zcb") != 0)
      return getIncompatibleError("xwchc", "zcb");
  }

  if (Exts.count("zclsd") != 0 && Exts.count("zcf") != 0)
    return getIncompatibleError("zclsd", "zcf");

  if (Exts.count("zcy") != 0) {
    if (!Exts.count("y"))
      return getExtensionRequiresError("zcy", "y");
    if (XLen == 32) {
      // On RV32Y, Zcy reuses the encodings of Zcf and Zclsd.
      if (Exts.count("zclsd") != 0)
        return getIncompatibleError("zclsd", "zcy");
      if (Exts.count("zcf") != 0)
        return getIncompatibleError("zcf", "zcy");
    } else {
      // On RV64Y, Zcy reuses the encodings of Zcd (and Zcmp/Zcmt/Xqccmp).
      if (Exts.count("zcd") != 0)
        return getIncompatibleError("zcd", "zcy");
      for (auto Ext : ZcdOverlaps)
        if (Exts.count(Ext))
          return getIncompatibleError(Ext, "zcy");
    }
  }

  if (HasZcmp && HasXqccmp)
    return getIncompatibleError("zcmp", "xqccmp");

  if (HasZcmt && HasXqccmt)
    return getIncompatibleError("zcmt", "xqccmt");

  return {};
}

void RISCVISAInfo::updateImplication() {
  // Zce implies Zcmp and Zcmt except on RV64Y (where they conflict with Zcy).
  // Handle this before the worklist loop so transitive implications (such as
  // Zcmt -> Zicsr) are expanded automatically.
  if (Exts.count("zce") && (XLen == 32 || !Exts.count("y")))
    for (StringRef Ext : {"zcmp", "zcmt"})
      Exts.try_emplace(Ext.str(), *findDefaultVersion(Ext));

  // This loop may execute over 1 iteration since implication can be layered
  // Exits loop if no more implication is applied
  std::vector<StringRef> WorkList;
  for (auto const &Ext : Exts)
    WorkList.push_back(Ext.first);

  while (!WorkList.empty()) {
    StringRef ExtName = WorkList.back();
    WorkList.pop_back();
    auto Range = std::equal_range(
        std::begin(ImpliedExts), std::end(ImpliedExts), ExtName, LessExtName());
    for (auto I = Range.first; I != Range.second; ++I) {
      StringRef ImpliedExt = I->ImpliedExt;
      auto [It, Inserted] = Exts.try_emplace(ImpliedExt.str());
      if (!Inserted)
        continue;
      auto Version = findDefaultVersion(ImpliedExt);
      It->second = *Version;
      WorkList.push_back(ImpliedExt);
    }
  }

  // Add Zcy if Y and C or Zce are enabled.
  if (Exts.count("y") && (Exts.count("c") || Exts.count("zce")) &&
      !Exts.count("zcy")) {
    auto Version = findDefaultVersion("zcy");
    Exts["zcy"] = *Version;
  }

  // Add Zcd if C and D are enabled and we aren't targeting 64-bit RVY.
  if (Exts.count("c") && Exts.count("d") && !Exts.count("zcd") &&
      (XLen == 32 || !Exts.count("y"))) {
    auto Version = findDefaultVersion("zcd");
    Exts["zcd"] = *Version;
  }

  // Add Zcf if C and F are enabled on RV32 and Y is not enabled.
  if (XLen == 32 && Exts.count("c") && Exts.count("f") && !Exts.count("zcf") &&
      !Exts.count("y")) {
    auto Version = findDefaultVersion("zcf");
    Exts["zcf"] = *Version;
  }

  // Add Zcf if Zce and F are enabled on RV32 and Y is not enabled.
  if (XLen == 32 && Exts.count("zce") && Exts.count("f") &&
      !Exts.count("zcf") && !Exts.count("y")) {
    auto Version = findDefaultVersion("zcf");
    Exts["zcf"] = *Version;
  }

  // Add C if Zca is enabled and the conditions are met.
  // This follows the RISC-V spec rules for MISA.C and matches GCC behavior
  // (PR119122). The rule is:
  // For RV32:
  //   - No F and no D: Zca alone implies C
  //   - F but no D: Zca + Zcf implies C
  //   - F and D: Zca + Zcf + Zcd implies C
  // For RV64:
  //   - No D: Zca alone implies C
  //   - D: Zca + Zcd implies C
  // For RV32Y:
  //   - No D (but maybe F): Zca + Zcy implies C
  //   - F and D: Zca + Zcy + Zcd implies C
  // For RV64Y:
  //   - Zca + Zcy implies C
  if (Exts.count("zca") && !Exts.count("c")) {
    bool ShouldAddC = false;
    if (Exts.count("y")) {
      ShouldAddC = Exts.count("zcy") &&
                   (XLen == 64 || !Exts.count("d") || Exts.count("zcd"));
    } else if (XLen == 32) {
      if (Exts.count("d"))
        ShouldAddC = Exts.count("zcd") && Exts.count("zcf");
      else if (Exts.count("f"))
        ShouldAddC = Exts.count("zcf");
      else
        ShouldAddC = true;
    } else if (XLen == 64) {
      if (Exts.count("d"))
        ShouldAddC = Exts.count("zcd");
      else
        ShouldAddC = true;
    }
    if (ShouldAddC) {
      auto Version = findDefaultVersion("c");
      Exts["c"] = *Version;
    }
  }

  // Add Zce if all its components are enabled: Zca + Zcb + Zcy on RV64Y, and
  // Zca + Zcb + Zcmp + Zcmt (+ Zcy on RV32Y, or Zcf on RV32 with F) otherwise.
  if (!Exts.count("zce") && Exts.count("zca") && Exts.count("zcb")) {
    bool ShouldAddZce = false;
    if (XLen == 64 && Exts.count("y"))
      ShouldAddZce = Exts.count("zcy");
    else if (Exts.count("zcmp") && Exts.count("zcmt"))
      ShouldAddZce = Exts.count("y") ? Exts.count("zcy")
                                     : (XLen == 64 || !Exts.count("f") ||
                                        Exts.count("zcf"));
    if (ShouldAddZce)
      Exts["zce"] = *findDefaultVersion("zce");
  }

  // Handle I/E after implications have been resolved, in case either
  // of them was implied by another extension.
  bool HasE = Exts.count("e") != 0;
  bool HasI = Exts.count("i") != 0;

  // If not in e extension and i extension does not exist, i extension is
  // implied
  if (!HasE && !HasI) {
    auto Version = findDefaultVersion("i");
    Exts["i"] = *Version;
  }

  if (HasE && HasI)
    Exts.erase("i");
}

static constexpr StringRef CombineIntoExts[] = {
    {"a"},     {"b"},     {"zk"},       {"zkn"},  {"zks"},
    {"zvkn"},  {"zvknc"}, {"zvkng"},    {"zvks"}, {"zvksc"},
    {"zvksg"}, {"xqci"},  {"xsfmm32a"},
};

void RISCVISAInfo::updateCombination() {
  bool MadeChange = false;
  do {
    MadeChange = false;
    for (StringRef CombineExt : CombineIntoExts) {
      if (Exts.count(CombineExt))
        continue;

      // Look up the extension in the ImpliesExt table to find everything it
      // depends on.
      auto Range =
          std::equal_range(std::begin(ImpliedExts), std::end(ImpliedExts),
                           CombineExt, LessExtName());
      bool HasAllRequiredFeatures = std::all_of(
          Range.first, Range.second, [&](const ImpliedExtsEntry &Implied) {
            return Exts.count(Implied.ImpliedExt);
          });
      if (HasAllRequiredFeatures) {
        auto Version = findDefaultVersion(CombineExt);
        Exts[CombineExt.str()] = *Version;
        MadeChange = true;
      }
    }
  } while (MadeChange);
}

void RISCVISAInfo::updateImpliedLengths() {
  for (auto const &Ext : Exts) {
    StringRef ExtName = Ext.first;
    // Infer MinVLen from zvl*b.
    if (ExtName.consume_front("zvl")) {
      unsigned long long ZvlLen;
      if (consumeUnsignedInteger(ExtName, 10, ZvlLen) || ZvlLen > ~0u)
        continue;

      if (ExtName != "b")
        continue;

      MinVLen = std::max(MinVLen, unsigned(ZvlLen));
      continue;
    }
  }
}

std::string RISCVISAInfo::toString() const {
  std::string Arch = "rv" + std::to_string(XLen);

  bool HasY = Exts.count("y") != 0;
  bool First = true;
  for (auto const &Ext : Exts) {
    StringRef ExtName = Ext.first;
    if (HasY) {
      // Plain 'y' always implies 'i' (which is omitted in the normalized arch
      // string). Y+E requires a long base name arch string.
      if (ExtName == "i")
        continue;
      if (ExtName == "e") {
        fputs("LLVM ERROR: Y+E is not supported yet\n", stderr);
        exit(1);
      }
    }
    auto ExtInfo = Ext.second;
    if (!First)
      Arch += '_';
    First = false;
    Arch += ExtName;
    Arch += std::to_string(ExtInfo.Major) + "p" + std::to_string(ExtInfo.Minor);
  }

  return Arch;
}

Expected<RISCVISAInfo>
RISCVISAInfo::postProcessAndChecking(RISCVISAInfo &&ISAInfo) {
  ISAInfo.updateImplication();
  ISAInfo.updateCombination();
  ISAInfo.updateImpliedLengths();

  std::string Result = ISAInfo.checkDependency();
  if (!Result.empty())
    return getError(std::move(Result));
  return std::move(ISAInfo);
}
