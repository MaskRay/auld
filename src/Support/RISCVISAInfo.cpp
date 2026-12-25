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
} // namespace

// Regenerate with tools/gen-riscv-extensions.py (the gen-riscv-extensions
// target).
#include "Support/RISCVExtensions.inc"

static Expected<RISCVISAInfo> getError(std::string Message) {
  return makeError<RISCVISAInfo>(std::move(Message));
}

// Adds an extension with its default version unless it is there.
bool RISCVISAInfo::addDefault(StringRef ExtName) {
  auto [It, Inserted] = Exts.try_emplace(ExtName.str());
  if (Inserted)
    for (ArrayRef<RISCVSupportedExtension> Table :
         {ArrayRef(SupportedExtensions),
          ArrayRef(SupportedExperimentalExtensions)})
      for (const RISCVSupportedExtension &Ext : Table)
        if (Ext.Name == ExtName)
          It->second = Ext.Version;
  return Inserted;
}

Expected<RISCVISAInfo>
RISCVISAInfo::createFromExtMap(unsigned XLen,
                               const RISCVISAUtils::OrderedExtensionMap &Exts) {
  assert(XLen == 32 || XLen == 64);
  RISCVISAInfo ISAInfo(XLen);

  ISAInfo.Exts = Exts;
  ISAInfo.updateImplication();
  ISAInfo.updateCombination();
  std::string Result = ISAInfo.checkDependency();
  if (!Result.empty())
    return getError(std::move(Result));
  return std::move(ISAInfo);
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
    ISAInfo.addDefault("i");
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
  auto Has = [&](StringRef Ext) { return Exts.count(Ext) != 0; };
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

  // A nonzero vector length from zvl*b.
  bool HasZvl = false;
  for (auto const &Ext : Exts) {
    StringRef ExtName = Ext.first;
    unsigned long long ZvlLen;
    if (ExtName.consume_front("zvl") &&
        !consumeUnsignedInteger(ExtName, 10, ZvlLen) && ZvlLen <= ~0u &&
        ExtName == "b")
      HasZvl |= ZvlLen != 0;
  }

  if (Has("i") && Has("e"))
    return getIncompatibleError("i", "e");

  if (Has("f") && Has("zfinx"))
    return getIncompatibleError("f", "zfinx");

  if (HasZvl && !Has("zve32x"))
    return getExtensionRequiresError("zvl*b", "v' or 'zve*");

  if (Has("xsfvfbfexp16e") && !(Has("zvfbfmin") || Has("zvfbfa")))
    return "'xsfvfbfexp16e' requires 'zvfbfmin' or "
           "'zvfbfa' extension to also be specified";

  if (Has("zcd"))
    for (auto Ext : ZcdOverlaps)
      if (Has(Ext))
        return getIncompatibleError(Ext, "zcd");

  if (XLen != 32)
    for (auto Ext : RV32Only)
      if (Has(Ext))
        return "'" + Ext + "' is only supported for 'rv32'";

  if (Has("xwchc")) {
    if (Has("d"))
      return getIncompatibleError("d", "xwchc");

    if (Has("zcb"))
      return getIncompatibleError("xwchc", "zcb");
  }

  if (Has("zclsd") && Has("zcf"))
    return getIncompatibleError("zclsd", "zcf");

  if (Has("zcy")) {
    if (!Has("y"))
      return getExtensionRequiresError("zcy", "y");
    if (XLen == 32) {
      // On RV32Y, Zcy reuses the encodings of Zcf and Zclsd.
      if (Has("zclsd"))
        return getIncompatibleError("zclsd", "zcy");
      if (Has("zcf"))
        return getIncompatibleError("zcf", "zcy");
    } else {
      // On RV64Y, Zcy reuses the encodings of Zcd (and Zcmp/Zcmt/Xqccmp).
      if (Has("zcd"))
        return getIncompatibleError("zcd", "zcy");
      for (auto Ext : ZcdOverlaps)
        if (Has(Ext))
          return getIncompatibleError(Ext, "zcy");
    }
  }

  if (Has("zcmp") && Has("xqccmp"))
    return getIncompatibleError("zcmp", "xqccmp");

  if (Has("zcmt") && Has("xqccmt"))
    return getIncompatibleError("zcmt", "xqccmt");

  return {};
}

void RISCVISAInfo::updateImplication() {
  // Zce implies Zcmp and Zcmt except on RV64Y (where they conflict with Zcy).
  // Handle this before the worklist loop so transitive implications (such as
  // Zcmt -> Zicsr) are expanded automatically.
  if (Exts.count("zce") && (XLen == 32 || !Exts.count("y")))
    for (StringRef Ext : {"zcmp", "zcmt"})
      addDefault(Ext);

  // This loop may execute over 1 iteration since implication can be layered
  // Exits loop if no more implication is applied
  std::vector<StringRef> WorkList;
  for (auto const &Ext : Exts)
    WorkList.push_back(Ext.first);

  while (!WorkList.empty()) {
    StringRef ExtName = WorkList.back();
    WorkList.pop_back();
    for (const ImpliedExtsEntry &E : ImpliedExts)
      if (E.Name == ExtName && addDefault(E.ImpliedExt))
        WorkList.push_back(E.ImpliedExt);
  }

  // Add Zcy if Y and C or Zce are enabled.
  if (Exts.count("y") && (Exts.count("c") || Exts.count("zce")))
    addDefault("zcy");

  // Add Zcd if C and D are enabled and we aren't targeting 64-bit RVY.
  if (Exts.count("c") && Exts.count("d") && (XLen == 32 || !Exts.count("y")))
    addDefault("zcd");

  // Add Zcf if F and C or Zce are enabled on RV32 and Y is not enabled.
  if (XLen == 32 && Exts.count("f") && (Exts.count("c") || Exts.count("zce")) &&
      !Exts.count("y"))
    addDefault("zcf");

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
    if (ShouldAddC)
      addDefault("c");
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
      addDefault("zce");
  }

  // Handle I/E after implications have been resolved, in case either
  // of them was implied by another extension: I is implied without E.
  if (Exts.count("e"))
    Exts.erase("i");
  else
    addDefault("i");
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

      bool HasAllRequiredFeatures =
          all_of(ImpliedExts, [&](const ImpliedExtsEntry &E) {
            return E.Name != CombineExt || Exts.count(E.ImpliedExt);
          });
      if (HasAllRequiredFeatures) {
        addDefault(CombineExt);
        MadeChange = true;
      }
    }
  } while (MadeChange);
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
