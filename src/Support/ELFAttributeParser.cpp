//===- ELFAttributeParser.cpp - port of ELFAttrParserCompact.cpp ----------===//

// Also RISCVAttributeParser.cpp and ARMAttributeParser.cpp.

#include "Support/ELFAttributeParser.h"

using namespace lld;
using namespace lld::elf;

std::string ELFCompactAttrParser::parseStringAttribute(const char *name,
                                                       unsigned tag,
                                                       size_t numStrings) {
  uint64_t value = getULEB128();
  attributes.try_emplace(tag, unsigned(value));
  if (value >= numStrings)
    return "unknown " + std::string(name) + " value: " + std::to_string(value);
  return {};
}

void ELFCompactAttrParser::integerAttribute(unsigned tag) {
  attributes.try_emplace(tag, unsigned(getULEB128()));
}

void ELFCompactAttrParser::stringAttribute(unsigned tag) {
  attributesStr.try_emplace(tag, getCStrRef());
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

      if (tag % 2 == 0)
        integerAttribute(tag);
      else
        stringAttribute(tag);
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
    uint8_t tag = data.getU8(&offset, &err);
    uint32_t size = data.getU32(&offset, &err);
    if (err)
      return err.message();

    if (size < 5)
      return "invalid attribute size " + std::to_string(size) +
             " at offset 0x" + utohexstr(offset - 5, true);

    switch (tag) {
    case ELFAttrs::File:
      break;
    case ELFAttrs::Section:
    case ELFAttrs::Symbol:
      while (getULEB128()) // the indexes; 0 after an error
        ;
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
  data = DataExtractor(toStringRef(section), !le);

  // Unrecognized format-version.
  uint8_t formatVersion = data.getU8(&offset, &err);
  if (formatVersion != ELFAttrs::Format_Version)
    return "unrecognized format-version: 0x" + utohexstr(formatVersion);

  while (offset != data.size()) {
    uint32_t sectionLength = data.getU32(&offset, &err);
    if (err)
      return err.message();

    if (sectionLength < 4 || offset - 4 + sectionLength > section.size())
      return "invalid section length " + std::to_string(sectionLength) +
             " at offset 0x" + utohexstr(offset - 4);

    if (std::string e = parseSubsection(sectionLength); !e.empty())
      return e;
  }

  return err.message();
}

std::string RISCVAttributeParser::handler(uint64_t tag, bool &handled) {
  handled = true;
  switch (tag) {
  case RISCVAttrs::ARCH:
    stringAttribute(tag);
    return {};
  case RISCVAttrs::UNALIGNED_ACCESS:
    // "No unaligned access", "Unaligned access"
    return parseStringAttribute("Unaligned_access", tag, 2);
  case RISCVAttrs::STACK_ALIGN:
  case RISCVAttrs::PRIV_SPEC:
  case RISCVAttrs::PRIV_SPEC_MINOR:
  case RISCVAttrs::PRIV_SPEC_REVISION:
  case RISCVAttrs::ATOMIC_ABI:
    integerAttribute(tag);
    return {};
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
    integerAttribute(tag);
    return {};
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
