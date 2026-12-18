//===- ELFAttributeParser.h - ELF attribute section parsers -----*- C++ -*-===//

// llvm::ELFCompactAttrParser and llvm::RISCVAttributeParser without the
// ScopedPrinter: the parse results and error texts equal LLVM's.
#ifndef LLD_ELF_ELFATTRIBUTEPARSER_H
#define LLD_ELF_ELFATTRIBUTEPARSER_H

#include "Support/DenseMap.h"
#include <string>

namespace lld::elf {
// Tag to string: ELF compact build attribute section
struct TagNameItem {
  unsigned attr;
};

using TagNameMap = ArrayRef<TagNameItem>;

namespace ELFAttrs {
enum AttrType : unsigned { File = 1, Section = 2, Symbol = 3 };

// Magic numbers for ELF attributes.
enum AttrMagic { Format_Version = 0x41 };
} // namespace ELFAttrs

namespace RISCVAttrs {
TagNameMap getRISCVAttributeTags();

enum AttrType : unsigned {
  // Attribute types in ELF/.riscv.attributes.
  STACK_ALIGN = 4,
  ARCH = 5,
  UNALIGNED_ACCESS = 6,
  PRIV_SPEC = 8,
  PRIV_SPEC_MINOR = 10,
  PRIV_SPEC_REVISION = 12,
  ATOMIC_ABI = 14,
};

enum class RISCVAtomicAbiTag : unsigned {
  // Values for Tag_RISCV_atomic_abi
  // Defined at
  // https://github.com/riscv-non-isa/riscv-elf-psabi-doc/blob/master/riscv-elf.adoc#tag_riscv_atomic_abi-14-uleb128version
  UNKNOWN = 0,
  A6C = 1,
  A6S = 2,
  A7 = 3,
};
} // namespace RISCVAttrs

namespace ARMBuildAttrs {
enum AttrType : unsigned {
  CPU_raw_name = 4,
  CPU_name = 5,
  CPU_arch = 6,
  CPU_arch_profile = 7,
  ARM_ISA_use = 8,
  THUMB_ISA_use = 9,
  ABI_VFP_args = 28,
  compatibility = 32,
  nodefaults = 64,
  also_compatible_with = 65,
  conformance = 67,
};

// Legal Values for CPU_arch, (=6), uleb128
enum CPUArch {
  Pre_v4 = 0,
  v4 = 1,
  v4T = 2,
  v5T = 3,
  v5TE = 4,
  v5TEJ = 5,
  v6 = 6,
  v6KZ = 7,
  v6T2 = 8,
  v6K = 9,
  v7 = 10,
  v6_M = 11,
  v6S_M = 12,
  v7E_M = 13,
  v8_A = 14,
  v8_R = 15,
  v8_M_Base = 16,
};

enum CPUArchProfile { MicroControllerProfile = 'M' };
enum { Allowed = 1, AllowThumb32 = 2 };
// Tag_ABI_VFP_args values
enum {
  BaseAAPCS = 0,
  HardFPAAPCS = 1,
  ToolChainFPPCS = 2,
  CompatibleFPAAPCS = 3
};
} // namespace ARMBuildAttrs

// Errors are LLVM's messages; an empty string means success.
class ELFCompactAttrParser {
  StringRef vendor;

  virtual std::string handler(uint64_t tag, bool &handled) = 0;

protected:
  DenseMap<unsigned, unsigned> attributes;
  DenseMap<unsigned, StringRef> attributesStr;

  // llvm::DataExtractor with a Cursor: after an error, reads return 0 and do
  // not move the offset.
  ArrayRef<uint8_t> data;
  bool isLE = true;
  uint64_t offset = 0;
  std::string err;

  bool prepareRead(uint64_t size);
  uint8_t getU8();
  uint32_t getU32();
  uint64_t getULEB128();
  StringRef getCStrRef();

  // A value that indexes the numStrings names of the tag's values.
  std::string parseStringAttribute(const char *name, unsigned tag,
                                   size_t numStrings);
  std::string parseAttributeList(uint32_t length);
  void parseIndexList();
  std::string parseSubsection(uint32_t length);

public:
  ELFCompactAttrParser(StringRef vendor) : vendor(vendor) {}
  virtual ~ELFCompactAttrParser() = default;
  std::string integerAttribute(unsigned tag);
  std::string stringAttribute(unsigned tag);

  std::string parse(ArrayRef<uint8_t> section, bool isLE);

  std::optional<unsigned> getAttributeValue(unsigned tag) const {
    auto I = attributes.find(tag);
    if (I == attributes.end())
      return std::nullopt;
    return I->second;
  }
  std::optional<StringRef> getAttributeString(unsigned tag) const {
    auto I = attributesStr.find(tag);
    if (I == attributesStr.end())
      return std::nullopt;
    return I->second;
  }
};

class ARMAttributeParser : public ELFCompactAttrParser {
  std::string handler(uint64_t tag, bool &handled) override;
  std::string alsoCompatibleWith();

public:
  ARMAttributeParser() : ELFCompactAttrParser("aeabi") {}
};

class RISCVAttributeParser : public ELFCompactAttrParser {
  std::string handler(uint64_t tag, bool &handled) override;

public:
  RISCVAttributeParser() : ELFCompactAttrParser("riscv") {}
};
} // namespace lld::elf

#endif
