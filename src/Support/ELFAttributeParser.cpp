//===- ELFAttributeParser.cpp - port of ELFAttrParserCompact.cpp ----------===//

// Also RISCVAttributeParser.cpp, RISCVAttributes.cpp and the DataExtractor
// reads they use.

#include "Support/ELFAttributeParser.h"
#include "Support/LEB128.h"
#include <cinttypes>
#include <cstdio>

using namespace lld;
using namespace lld::elf;

static constexpr TagNameItem tagData[] = {
    {RISCVAttrs::STACK_ALIGN},      {RISCVAttrs::ARCH},
    {RISCVAttrs::UNALIGNED_ACCESS}, {RISCVAttrs::PRIV_SPEC},
    {RISCVAttrs::PRIV_SPEC_MINOR},  {RISCVAttrs::PRIV_SPEC_REVISION},
    {RISCVAttrs::ATOMIC_ABI},
};

TagNameMap elf::RISCVAttrs::getRISCVAttributeTags() { return tagData; }

// The offset never exceeds the size, so LLVM's "beyond the end" error is moot.
bool ELFCompactAttrParser::prepareRead(uint64_t size) {
  if (!err.empty())
    return false;
  if (offset + size <= data.size())
    return true;
  err = "unexpected end of data at offset 0x" + utohexstr(data.size(), true) +
        " while reading [0x" + utohexstr(offset, true) + ", 0x" +
        utohexstr(offset + size, true) + ")";
  return false;
}

uint8_t ELFCompactAttrParser::getU8() {
  return prepareRead(1) ? data[offset++] : 0;
}

uint32_t ELFCompactAttrParser::getU32() {
  if (!prepareRead(4))
    return 0;
  const uint8_t *p = data.data() + offset;
  offset += 4;
  return isLE ? p[0] | p[1] << 8 | p[2] << 16 | uint32_t(p[3]) << 24
              : uint32_t(p[0]) << 24 | p[1] << 16 | p[2] << 8 | p[3];
}

uint64_t ELFCompactAttrParser::getULEB128() {
  if (!err.empty())
    return 0;
  const char *error = nullptr;
  unsigned n;
  uint64_t v = decodeULEB128(data.data() + offset, &n,
                             data.data() + data.size(), &error);
  if (error) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%8.8" PRIx64, offset);
    err = "unable to decode LEB128 at offset 0x" + std::string(buf) + ": " +
          error;
    return 0;
  }
  offset += n;
  return v;
}

StringRef ELFCompactAttrParser::getCStrRef() {
  if (!err.empty())
    return {};
  StringRef s(reinterpret_cast<const char *>(data.data()), data.size());
  size_t pos = s.find('\0', offset);
  if (pos != StringRef::npos) {
    StringRef r = s.slice(offset, pos);
    offset = pos + 1;
    return r;
  }
  err = "no null terminated string at offset 0x" + utohexstr(offset, true);
  return {};
}

std::string ELFCompactAttrParser::parseStringAttribute(const char *name,
                                                       unsigned tag,
                                                       size_t numStrings) {
  uint64_t value = getULEB128();
  attributes.try_emplace(tag, unsigned(value));
  if (value >= numStrings)
    return "unknown " + std::string(name) + " value: " + std::to_string(value);
  return {};
}

std::string ELFCompactAttrParser::integerAttribute(unsigned tag) {
  uint64_t value = getULEB128();
  attributes.try_emplace(tag, unsigned(value));
  return {};
}

std::string ELFCompactAttrParser::stringAttribute(unsigned tag) {
  StringRef desc = getCStrRef();
  attributesStr.try_emplace(tag, desc);
  return {};
}

void ELFCompactAttrParser::parseIndexList() {
  for (;;) {
    uint64_t value = getULEB128();
    if (!err.empty() || !value)
      break;
  }
}

std::string ELFCompactAttrParser::parseAttributeList(uint32_t length) {
  uint64_t pos;
  uint64_t end = offset + length;
  while ((pos = offset) < end) {
    uint64_t tag = getULEB128();
    bool handled;
    if (std::string e = handler(tag, handled); !e.empty())
      return e;

    if (!handled) {
      if (tag < 32) {
        return "invalid tag 0x" + utohexstr(tag, true) + " at offset 0x" +
               utohexstr(pos, true);
      }

      std::string e =
          tag % 2 == 0 ? integerAttribute(tag) : stringAttribute(tag);
      if (!e.empty())
        return e;
    }
  }
  return {};
}

std::string ELFCompactAttrParser::parseSubsection(uint32_t length) {
  uint64_t end = offset - sizeof(length) + length;
  StringRef vendorName = getCStrRef();

  // Handle a subsection with an unrecognized vendor-name by skipping
  // over it to the next subsection. ADDENDA32 in the Arm ABI defines
  // that vendor attribute sections must not affect compatibility, so
  // this should always be safe.
  if (vendorName.lower() != vendor) {
    offset = end;
    return {};
  }

  while (offset < end) {
    /// Tag_File | Tag_Section | Tag_Symbol   uleb128:byte-size
    uint8_t tag = getU8();
    uint32_t size = getU32();
    if (!err.empty())
      return err;

    if (size < 5)
      return "invalid attribute size " + std::to_string(size) +
             " at offset 0x" + utohexstr(offset - 5, true);

    switch (tag) {
    case ELFAttrs::File:
      break;
    case ELFAttrs::Section:
    case ELFAttrs::Symbol:
      parseIndexList();
      break;
    default:
      return "unrecognized tag 0x" + utohexstr(tag, true) + " at offset 0x" +
             utohexstr(offset - 5, true);
    }

    if (std::string e = parseAttributeList(size - 5); !e.empty())
      return e;
  }
  return {};
}

std::string ELFCompactAttrParser::parse(ArrayRef<uint8_t> section, bool le) {
  data = section;
  isLE = le;

  // Unrecognized format-version.
  uint8_t formatVersion = getU8();
  if (formatVersion != ELFAttrs::Format_Version)
    return "unrecognized format-version: 0x" + utohexstr(formatVersion);

  while (offset != data.size()) {
    uint32_t sectionLength = getU32();
    if (!err.empty())
      return err;

    if (sectionLength < 4 || offset - 4 + sectionLength > section.size())
      return "invalid section length " + std::to_string(sectionLength) +
             " at offset 0x" + utohexstr(offset - 4);

    if (std::string e = parseSubsection(sectionLength); !e.empty())
      return e;
  }

  return err;
}

std::string RISCVAttributeParser::handler(uint64_t tag, bool &handled) {
  handled = true;
  switch (tag) {
  case RISCVAttrs::ARCH:
    return stringAttribute(tag);
  case RISCVAttrs::UNALIGNED_ACCESS:
    // "No unaligned access", "Unaligned access"
    return parseStringAttribute("Unaligned_access", tag, 2);
  case RISCVAttrs::STACK_ALIGN:
  case RISCVAttrs::PRIV_SPEC:
  case RISCVAttrs::PRIV_SPEC_MINOR:
  case RISCVAttrs::PRIV_SPEC_REVISION:
  case RISCVAttrs::ATOMIC_ABI:
    return integerAttribute(tag);
  }
  handled = false;
  return {};
}

// ARMAttributeParser.cpp: the tags it reads with parseStringAttribute, and how
// many values each names.
namespace {
struct ARMTag {
  unsigned tag;
  const char *name;
  unsigned numValues;
};
} // namespace

static constexpr ARMTag armTags[] = {
    {ARMBuildAttrs::CPU_arch, "CPU_arch", 23},
    {ARMBuildAttrs::ARM_ISA_use, "ARM_ISA_use", 2},
    {ARMBuildAttrs::THUMB_ISA_use, "THUMB_ISA_use", 4},
    {10, "FP_arch", 9},
    {11, "WMMX_arch", 3},
    {12, "Advanced_SIMD_arch", 5},
    {48, "MVE_arch", 3},
    {13, "PCS_config", 8},
    {14, "ABI_PCS_R9_use", 4},
    {15, "ABI_PCS_RW_data", 4},
    {16, "ABI_PCS_RO_data", 3},
    {17, "ABI_PCS_GOT_use", 3},
    {18, "ABI_PCS_wchar_t", 5},
    {19, "ABI_FP_rounding", 2},
    {20, "ABI_FP_denormal", 3},
    {21, "ABI_FP_exceptions", 2},
    {22, "ABI_FP_user_exceptions", 2},
    {23, "ABI_FP_number_model", 4},
    {26, "ABI_enum_size", 4},
    {27, "ABI_HardFP_use", 4},
    {ARMBuildAttrs::ABI_VFP_args, "ABI_VFP_args", 4},
    {29, "ABI_WMMX_args", 3},
    {30, "ABI_optimization_goals", 7},
    {31, "ABI_FP_optimization_goals", 7},
    {34, "CPU_unaligned_access", 2},
    {36, "FP_HP_extension", 2},
    {38, "ABI_FP_16bit_format", 3},
    {42, "MPextension_use", 2},
    {44, "DIV_use", 3},
    {46, "DSP_extension", 2},
    {66, "T2EE_use", 2},
    {68, "Virtualization_use", 4},
    {50, "PAC_extension", 3},
    {52, "BTI_extension", 3},
    {76, "PACRET_use", 2},
    {74, "BTI_use", 2},
};

// ARMBuildAttributes.cpp's tagData: the tags that have a name.
static bool isARMTagName(uint64_t tag) {
  return (tag >= 1 && tag <= 32) || tag == 34 || tag == 36 || tag == 38 ||
         tag == 42 || tag == 44 || tag == 46 || tag == 48 || tag == 50 ||
         tag == 52 || tag == 74 || tag == 76 || (tag >= 64 && tag <= 68);
}

std::string ARMAttributeParser::alsoCompatibleWith() {
  // Parse value as a C string first in order to print it in escaped form later.
  // Then, parse it again to catch errors or to pretty print if Tag_CPU_arch.
  std::string ret;
  uint64_t initialOffset = offset;
  StringRef rawStringValue = getCStrRef();
  uint64_t finalOffset = offset;
  offset = initialOffset;
  uint64_t innerTag = getULEB128();
  if (!isARMTagName(innerTag)) {
    ret = std::to_string(innerTag) + " is not a valid tag number";
  } else {
    switch (innerTag) {
    case ARMBuildAttrs::CPU_arch:
      if (uint64_t v = getULEB128(); v >= 23)
        ret = std::to_string(v) + " is not a valid Tag_CPU_arch value";
      break;
    case ARMBuildAttrs::also_compatible_with:
      ret = "Tag_also_compatible_with cannot be recursively defined";
      break;
    case ARMBuildAttrs::CPU_raw_name:
    case ARMBuildAttrs::CPU_name:
    case ARMBuildAttrs::compatibility:
    case ARMBuildAttrs::conformance:
      getCStrRef();
      break;
    default:
      getULEB128();
    }
  }
  attributesStr.try_emplace(ARMBuildAttrs::also_compatible_with,
                            rawStringValue);
  offset = finalOffset;
  return ret;
}

std::string ARMAttributeParser::handler(uint64_t tag, bool &handled) {
  handled = true;
  switch (tag) {
  case ARMBuildAttrs::CPU_raw_name:
  case ARMBuildAttrs::CPU_name:
    getCStrRef();
    return {};
  case ARMBuildAttrs::CPU_arch_profile:
  case 24: // ABI_align_needed
  case 25: // ABI_align_preserved
  case ARMBuildAttrs::nodefaults:
    return integerAttribute(tag);
  case ARMBuildAttrs::compatibility:
    getULEB128();
    getCStrRef();
    return {};
  case ARMBuildAttrs::also_compatible_with:
    return alsoCompatibleWith();
  }
  for (const ARMTag &t : armTags)
    if (t.tag == tag)
      return parseStringAttribute(t.name, tag, t.numValues);
  handled = false;
  return {};
}
