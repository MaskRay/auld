//===- RISCVISAInfo.cpp - port of llvm/lib/TargetParser/RISCVISAInfo.cpp --===//

// Also llvm/lib/Support/RISCVISAUtils.cpp.

#include "Support/RISCVISAInfo.h"
#include <cstdio>
#include <cstdlib>

using namespace lld;
using namespace lld::elf;

static constexpr StringRef AllStdExts = "mafdqlcbkjtvph";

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

  size_t Pos = AllStdExts.find(Ext);
  if (Pos != StringRef::npos)
    return Pos + RF_NUM_BASES; // Skip 'e', 'i', and 'y' from above.

  // If we got an unknown extension letter, then give it an alphabetical
  // order, but after all known standard extensions.
  return RF_NUM_BASES + AllStdExts.size() + (Ext - 'a');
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

bool RISCVISAInfo::CompareExtension::operator()(StringRef LHS,
                                                StringRef RHS) const {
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
  RISCVISAInfo::Version Version;
};

struct ImpliedExtsEntry {
  StringRef Name;
  StringRef ImpliedExt;
};
} // namespace

// Regenerate with tools/gen-riscv-extensions.py (the gen-riscv-extensions
// target).
#include "Support/RISCVExtensions.inc"

// Adds an extension with its default version. False if it is there already.
bool RISCVISAInfo::addDefault(StringRef ExtName) {
  auto [It, Inserted] = Exts.try_emplace(ExtName.str());
  if (Inserted)
    It->second = find_if(SupportedExtensions, [&](const auto &Ext) {
                   return Ext.Name == ExtName;
                 })->Version;
  return Inserted;
}

std::string RISCVISAInfo::parseNormalizedArchString(StringRef Arch) {
  // RISC-V ISA strings must be [a-z0-9_]
  if (!std::all_of(Arch.begin(), Arch.end(), [](char C) {
        return isDigit(C) || ('a' <= C && C <= 'z') || C == '_';
      }))
    return "string may only contain [a-z0-9_]";

  // Must start with a valid base ISA name.
  if (Arch.consume_front("rv32"))
    XLen = 32;
  else if (Arch.consume_front("rv64"))
    XLen = 64;

  auto IsBaseISA = [](char C) { return C == 'i' || C == 'e' || C == 'y'; };
  if (XLen == 0 || Arch.empty() || !IsBaseISA(Arch[0]))
    return "arch string must begin with valid base ISA";
  char BaseISA = Arch[0];

  // Each extension is of the form ${name}${major_version}p${minor_version}
  // and separated by _. Split by _ and then extract the name and version
  // information for each extension.
  while (!Arch.empty()) {
    if (Arch[0] == '_') {
      if (Arch.size() == 1 || Arch[1] == '_')
        return "extension name missing after separator '_'";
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
      return "extension lacks version in expected format";
    unsigned MajorVersion, MinorVersion;
    if (MinorVersionStr.getAsInteger(10, MinorVersion))
      return "failed to parse minor version number";

    // Split Prefix into the extension name and the major version number
    // (the trailing digits of Prefix).
    size_t VersionStart = Prefix.size();
    while (VersionStart != 0) {
      if (!isDigit(Prefix[VersionStart - 1]))
        break;
      --VersionStart;
    }
    if (VersionStart == Prefix.size())
      return "extension lacks version in expected format";

    if (VersionStart == 0)
      return "missing extension name";

    StringRef ExtName = Prefix.slice(0, VersionStart);
    StringRef MajorVersionStr = Prefix.substr(VersionStart);
    if (MajorVersionStr.getAsInteger(10, MajorVersion))
      return "failed to parse major version number";

    if (IsBaseISA(ExtName[0])) {
      if (ExtName.size() > 1)
        return "base ISA '" + std::string(1, ExtName[0]) +
               "' is missing version number";
      if (ExtName[0] != BaseISA)
        return "conflicting base ISAs '" + std::string(1, BaseISA) + "' and '" +
               ExtName + "'";
    } else if (AllStdExts.contains(ExtName[0]) && ExtName.size() > 1) {
      return "extension '" + std::string(1, ExtName[0]) +
             "' is missing version number";
    }

    if ((ExtName[0] == 'z' || ExtName[0] == 's' || ExtName[0] == 'x') &&
        (ExtName.size() == 1 || isDigit(ExtName[1])))
      return "'" + std::string(1, ExtName[0]) +
             "' must be followed by a letter";

    if (!Exts.emplace(ExtName.str(), Version{MajorVersion, MinorVersion})
             .second)
      return "duplicate extension '" + ExtName + "'";
  }
  // Plain 'y' always implies 'i' (which is omitted in the normalized arch
  // string). Y+E requires a long base name arch string.
  if (BaseISA == 'y')
    addDefault("i");
  return "";
}

void RISCVISAInfo::updateImplication() {
  const bool IsRV32 = XLen == 32;
  // Zce implies Zcmp and Zcmt except on RV64Y (where they conflict with Zcy).
  // Handle this before the worklist loop so transitive implications (such as
  // Zcmt -> Zicsr) are expanded automatically.
  if (has("zce") && (IsRV32 || !has("y")))
    for (StringRef Ext : {"zcmp", "zcmt"})
      addDefault(Ext);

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

  // Zcy takes the place of Zcf, and on RV64 also that of Zcd, Zcmp and Zcmt.
  const bool HasY = has("y"), HasRV64Y = HasY && !IsRV32;
  const bool HasCOrZce = has("c") || has("zce");
  if (HasY && HasCOrZce)
    addDefault("zcy");
  if (has("c") && has("d") && !HasRV64Y)
    addDefault("zcd");
  if (IsRV32 && has("f") && HasCOrZce && !HasY)
    addDefault("zcf");

  // C is Zca with the compressed instructions of Y, F (on RV32) and D as far
  // as these are there: the RISC-V spec's rule for MISA.C, which GCC follows
  // too (PR119122). Zce is Zca, Zcb, Zcmp and Zcmt with those of Y and F.
  const bool LacksZcy = HasY && !has("zcy");
  const bool LacksZcf = IsRV32 && !HasY && has("f") && !has("zcf");
  const bool LacksZcd = !HasRV64Y && has("d") && !has("zcd");
  if (has("zca") && !LacksZcy && !LacksZcf) {
    if (!LacksZcd)
      addDefault("c");
    if (has("zcb") && (HasRV64Y || (has("zcmp") && has("zcmt"))))
      addDefault("zce");
  }

  // Handle I/E after implications have been resolved, in case either
  // of them was implied by another extension: I is implied without E.
  if (has("e"))
    Exts.erase("i");
  else
    addDefault("i");
}

static constexpr StringRef CombineIntoExts[] = {
    "a",     "b",    "zk",    "zkn",   "zks",  "zvkn",     "zvknc",
    "zvkng", "zvks", "zvksc", "zvksg", "xqci", "xsfmm32a",
};

void RISCVISAInfo::updateCombination() {
  bool MadeChange;
  do {
    MadeChange = false;
    for (StringRef CombineExt : CombineIntoExts)
      if (all_of(ImpliedExts, [&](const ImpliedExtsEntry &E) {
            return E.Name != CombineExt || has(E.ImpliedExt);
          }))
        MadeChange |= addDefault(CombineExt);
  } while (MadeChange);
}

static std::string getIncompatibleError(StringRef Ext1, StringRef Ext2) {
  return "'" + Ext1 + "' and '" + Ext2 + "' extensions are incompatible";
}

static std::string getExtensionRequiresError(StringRef Ext, StringRef ReqExt) {
  return "'" + Ext + "' requires '" + ReqExt +
         "' extension to also be specified";
}

std::string RISCVISAInfo::checkDependency() const {
  static constexpr StringRef ZcdOverlaps[] = {
      "zcmt", "zcmp", "xqccmi", "xqccmp", "xqccmt", "xqciac", "xqcicm",
  };
  static constexpr StringRef RV32Only[] = {
      "zcf",     "zclsd",   "zilsd",   "xwchc",   "xqccmi",  "xqci",
      "xqcia",   "xqciac",  "xqcibi",  "xqcibm",  "xqcicli", "xqcicm",
      "xqcics",  "xqcicsr", "xqciint", "xqciio",  "xqcilb",  "xqcili",
      "xqcilia", "xqcilo",  "xqcilsm", "xqcisim", "xqcisls", "xqcisync",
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

  if (has("i") && has("e"))
    return getIncompatibleError("i", "e");

  if (has("f") && has("zfinx"))
    return getIncompatibleError("f", "zfinx");

  if (HasZvl && !has("zve32x"))
    return getExtensionRequiresError("zvl*b", "v' or 'zve*");

  if (has("xsfvfbfexp16e") && !(has("zvfbfmin") || has("zvfbfa")))
    return "'xsfvfbfexp16e' requires 'zvfbfmin' or "
           "'zvfbfa' extension to also be specified";

  if (has("zcd"))
    for (auto Ext : ZcdOverlaps)
      if (has(Ext))
        return getIncompatibleError(Ext, "zcd");

  if (XLen != 32)
    for (auto Ext : RV32Only)
      if (has(Ext))
        return "'" + Ext + "' is only supported for 'rv32'";

  if (has("xwchc")) {
    if (has("d"))
      return getIncompatibleError("d", "xwchc");

    if (has("zcb"))
      return getIncompatibleError("xwchc", "zcb");
  }

  if (has("zclsd") && has("zcf"))
    return getIncompatibleError("zclsd", "zcf");

  if (has("zcy")) {
    if (!has("y"))
      return getExtensionRequiresError("zcy", "y");
    if (XLen == 32) {
      // On RV32Y, Zcy reuses the encodings of Zcf and Zclsd.
      if (has("zclsd"))
        return getIncompatibleError("zclsd", "zcy");
      if (has("zcf"))
        return getIncompatibleError("zcf", "zcy");
    } else {
      // On RV64Y, Zcy reuses the encodings of Zcd (and Zcmp/Zcmt/Xqccmp).
      if (has("zcd"))
        return getIncompatibleError("zcd", "zcy");
      for (auto Ext : ZcdOverlaps)
        if (has(Ext))
          return getIncompatibleError(Ext, "zcy");
    }
  }

  if (has("zcmp") && has("xqccmp"))
    return getIncompatibleError("zcmp", "xqccmp");

  if (has("zcmt") && has("xqccmt"))
    return getIncompatibleError("zcmt", "xqccmt");

  return {};
}

std::string RISCVISAInfo::complete() {
  updateImplication();
  updateCombination();
  return checkDependency();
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
