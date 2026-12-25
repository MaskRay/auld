//===- ELFAttributeParser.cpp - ELF build attributes ----------------------===//

#include "Support/ELFAttributeParser.h"

using namespace lld;
using namespace lld::elf;

namespace {
// A tag that a vendor defines. Tags below 32 must be defined; the type of the
// others follows from their parity.
struct KnownTag {
  uint8_t tag;
  // If a value has to be one of the first numValues: the tag's name in the
  // error message.
  const char *name = nullptr;
  uint8_t numValues = 0;
  bool isString = false;
};
} // namespace

static constexpr KnownTag riscvTags[] = {
    {RISCVAttrs::STACK_ALIGN},
    {.tag = RISCVAttrs::ARCH, .isString = true},
    {RISCVAttrs::UNALIGNED_ACCESS, "Unaligned_access", 2},
    {RISCVAttrs::PRIV_SPEC},
    {RISCVAttrs::PRIV_SPEC_MINOR},
    {RISCVAttrs::PRIV_SPEC_REVISION},
    {RISCVAttrs::ATOMIC_ABI},
};

static constexpr KnownTag armTags[] = {
    {.tag = 4, .isString = true}, // CPU_raw_name
    {.tag = 5, .isString = true}, // CPU_name
    {ARMBuildAttrs::CPU_arch, "CPU_arch", 23},
    {ARMBuildAttrs::CPU_arch_profile},
    {ARMBuildAttrs::ARM_ISA_use, "ARM_ISA_use", 2},
    {ARMBuildAttrs::THUMB_ISA_use, "THUMB_ISA_use", 4},
    {10, "FP_arch", 9},
    {11, "WMMX_arch", 3},
    {12, "Advanced_SIMD_arch", 5},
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
    {24}, // ABI_align_needed
    {25}, // ABI_align_preserved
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
    {48, "MVE_arch", 3},
    {50, "PAC_extension", 3},
    {52, "BTI_extension", 3},
    {64}, // nodefaults
    {66, "T2EE_use", 2},
    {.tag = 67, .isString = true}, // conformance
    {68, "Virtualization_use", 4},
    {74, "BTI_use", 2},
    {76, "PACRET_use", 2},
};

static const KnownTag *findTag(bool isARM, uint64_t tag) {
  for (const KnownTag &t :
       isARM ? ArrayRef<KnownTag>(armTags) : ArrayRef<KnownTag>(riscvTags))
    if (t.tag == tag)
      return &t;
  return nullptr;
}

// The value of Tag_also_compatible_with is a string that holds another tag and
// its value: reads them to check them, then skips the string.
std::string ELFAttributeParser::parseAlsoCompatibleWith() {
  const uint64_t begin = offset;
  getCStrRef();
  const uint64_t end = offset;
  offset = begin;
  std::string ret;
  const uint64_t tag = getULEB128();
  const KnownTag *known = findTag(true, tag);
  if (tag == ARMBuildAttrs::also_compatible_with) {
    ret = "Tag_also_compatible_with cannot be recursively defined";
  } else if (tag == ARMBuildAttrs::compatibility ||
             (known && known->isString)) {
    getCStrRef();
  } else if (known || (tag >= ELFAttrs::File && tag <= ELFAttrs::Symbol)) {
    const uint64_t value = getULEB128();
    if (tag == ARMBuildAttrs::CPU_arch && value >= known->numValues)
      ret = std::to_string(value) + " is not a valid Tag_CPU_arch value";
  } else {
    ret = std::to_string(tag) + " is not a valid tag number";
  }
  offset = end;
  return ret;
}

std::string ELFAttributeParser::parseAttributeList(uint32_t length) {
  const uint64_t end = offset + length;
  while (offset < end) {
    const uint64_t pos = offset;
    const uint64_t tag = getULEB128();
    if (isARM && tag == ARMBuildAttrs::compatibility) {
      getULEB128();
      getCStrRef();
      continue;
    }
    if (isARM && tag == ARMBuildAttrs::also_compatible_with) {
      if (std::string e = parseAlsoCompatibleWith(); !e.empty())
        return e;
      continue;
    }
    const KnownTag *known = findTag(isARM, tag);
    if (!known && tag < 32)
      return "invalid tag 0x" + utohexstr(tag, true) + " at offset 0x" +
             utohexstr(pos, true);
    if (known ? known->isString : tag % 2) {
      strings.try_emplace(tag, getCStrRef());
      continue;
    }
    const uint64_t value = getULEB128();
    values.try_emplace(tag, unsigned(value));
    if (known && known->name && value >= known->numValues)
      return "unknown " + std::string(known->name) +
             " value: " + std::to_string(value);
  }
  return {};
}

std::string ELFAttributeParser::parseSubsection(uint32_t length) {
  uint64_t end = offset - sizeof(length) + length;
  StringRef vendorName = getCStrRef();

  // Handle a subsection with an unrecognized vendor-name by skipping
  // over it to the next subsection. ADDENDA32 in the Arm ABI defines
  // that vendor attribute sections must not affect compatibility, so
  // this should always be safe.
  if (vendorName.lower() != (isARM ? "aeabi" : "riscv")) {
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

std::string ELFAttributeParser::parse(ArrayRef<uint8_t> section, bool le) {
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
