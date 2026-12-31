//===- ELFAttributeParser.h - ELF build attributes --------------*- C++ -*-===//

// llvm::ELFCompactAttrParser with the tags of RISCVAttributeParser and
// ARMAttributeParser, without the ScopedPrinter: the parse results and error
// texts equal LLVM's.
#ifndef LLD_ELF_ELFATTRIBUTEPARSER_H
#define LLD_ELF_ELFATTRIBUTEPARSER_H

#include "Support/DataExtractor.h"
#include "Support/DenseMap.h"
#include <string>

namespace lld::elf {
namespace ELFAttrs {
enum AttrType : unsigned { File = 1, Section = 2, Symbol = 3 };

// Magic numbers for ELF attributes.
enum AttrMagic { Format_Version = 0x41 };
} // namespace ELFAttrs

namespace RISCVAttrs {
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
  CPU_arch = 6,
  CPU_arch_profile = 7,
  ARM_ISA_use = 8,
  THUMB_ISA_use = 9,
  ABI_VFP_args = 28,
  compatibility = 32,
  also_compatible_with = 65,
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
  v6K = 9,
  v6_M = 11,
  v6S_M = 12,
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

// The attributes of one section. Of several with one tag the first counts.
class ELFAttributeParser {
  const bool isARM;
  DenseMap<unsigned, unsigned> values;
  DenseMap<unsigned, StringRef> strings;

  DataExtractor data{{}, false};
  uint64_t offset = 0;
  DataError err;

  uint64_t getULEB128() { return data.getULEB128(&offset, &err); }
  StringRef getCStrRef() { return data.getCStrRef(&offset, &err); }
  std::string parseAlsoCompatibleWith();
  std::string parseAttributeList(uint32_t length);
  std::string parseSubsection(uint32_t length);

public:
  // Reads the attributes of the vendor "aeabi", or else of "riscv".
  explicit ELFAttributeParser(bool isARM) : isARM(isARM) {}

  // Returns LLVM's error message, or an empty string.
  std::string parse(ArrayRef<uint8_t> section, bool isLE);

  std::optional<unsigned> getAttributeValue(unsigned tag) const {
    auto it = values.find(tag);
    return it == values.end() ? std::nullopt : std::optional(it->second);
  }
  std::optional<StringRef> getAttributeString(unsigned tag) const {
    auto it = strings.find(tag);
    return it == strings.end() ? std::nullopt : std::optional(it->second);
  }
};
} // namespace lld::elf

#endif
