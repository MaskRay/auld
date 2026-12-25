//===- DWARF.h - the DWARF reading lld needs --------------------*- C++ -*-===//

// A port of the parts of llvm/lib/DebugInfo/DWARF that lld/ELF reaches. Classes
// and functions keep their LLVM names; errors carry LLVM's message text.
#ifndef LLD_ELF_DWARF_H
#define LLD_ELF_DWARF_H

#include "Support/Arena.h"
#include "Support/DataExtractor.h"
#include "Support/DenseMap.h"
#include "Support/StringRef.h"
#include <map>
#include <optional>
#include <string>
#include <tuple>
#include <unordered_map>
#include <vector>

namespace lld::elf {
namespace dwarf {
enum Tag : uint16_t { DW_TAG_null = 0, DW_TAG_variable = 0x34 };
enum Attribute : uint16_t {
  DW_AT_name = 0x03,
  DW_AT_stmt_list = 0x10,
  DW_AT_low_pc = 0x11,
  DW_AT_high_pc = 0x12,
  DW_AT_decl_file = 0x3a,
  DW_AT_decl_line = 0x3b,
  DW_AT_external = 0x3f,
  DW_AT_entry_pc = 0x52,
  DW_AT_ranges = 0x55,
  DW_AT_linkage_name = 0x6e,
  DW_AT_str_offsets_base = 0x72,
  DW_AT_addr_base = 0x73,
  DW_AT_rnglists_base = 0x74,
  DW_AT_GNU_addr_base = 0x2133,
};
enum Form : uint16_t {
  DW_FORM_addr = 0x01,
  DW_FORM_block2 = 0x03,
  DW_FORM_block4 = 0x04,
  DW_FORM_data2 = 0x05,
  DW_FORM_data4 = 0x06,
  DW_FORM_data8 = 0x07,
  DW_FORM_string = 0x08,
  DW_FORM_block = 0x09,
  DW_FORM_block1 = 0x0a,
  DW_FORM_data1 = 0x0b,
  DW_FORM_flag = 0x0c,
  DW_FORM_sdata = 0x0d,
  DW_FORM_strp = 0x0e,
  DW_FORM_udata = 0x0f,
  DW_FORM_ref_addr = 0x10,
  DW_FORM_ref1 = 0x11,
  DW_FORM_ref2 = 0x12,
  DW_FORM_ref4 = 0x13,
  DW_FORM_ref8 = 0x14,
  DW_FORM_ref_udata = 0x15,
  DW_FORM_indirect = 0x16,
  DW_FORM_sec_offset = 0x17,
  DW_FORM_exprloc = 0x18,
  DW_FORM_flag_present = 0x19,
  DW_FORM_strx = 0x1a,
  DW_FORM_addrx = 0x1b,
  DW_FORM_ref_sup4 = 0x1c,
  DW_FORM_strp_sup = 0x1d,
  DW_FORM_data16 = 0x1e,
  DW_FORM_line_strp = 0x1f,
  DW_FORM_ref_sig8 = 0x20,
  DW_FORM_implicit_const = 0x21,
  DW_FORM_loclistx = 0x22,
  DW_FORM_rnglistx = 0x23,
  DW_FORM_ref_sup8 = 0x24,
  DW_FORM_strx1 = 0x25,
  DW_FORM_strx2 = 0x26,
  DW_FORM_strx3 = 0x27,
  DW_FORM_strx4 = 0x28,
  DW_FORM_addrx1 = 0x29,
  DW_FORM_addrx2 = 0x2a,
  DW_FORM_addrx3 = 0x2b,
  DW_FORM_addrx4 = 0x2c,
  DW_FORM_GNU_addr_index = 0x1f01,
  DW_FORM_GNU_str_index = 0x1f02,
  DW_FORM_GNU_ref_alt = 0x1f20,
  DW_FORM_GNU_strp_alt = 0x1f21,
  DW_FORM_LLVM_addrx_offset = 0x2001,
};
enum UnitType : uint8_t {
  DW_UT_compile = 0x01,
  DW_UT_type = 0x02,
  DW_UT_skeleton = 0x04,
  DW_UT_split_compile = 0x05,
  DW_UT_split_type = 0x06,
};
enum Index : uint32_t {
  DW_IDX_compile_unit = 0x01,
  DW_IDX_parent = 0x04,
};
enum DwarfFormat : uint8_t { DWARF32, DWARF64 };

constexpr uint64_t DW_LENGTH_lo_reserved = 0xfffffff0;
constexpr uint64_t DW_LENGTH_DWARF64 = 0xffffffff;

inline uint8_t getDwarfOffsetByteSize(DwarfFormat f) {
  return f == DWARF64 ? 8 : 4;
}
inline uint8_t getUnitLengthFieldByteSize(DwarfFormat f) {
  return f == DWARF64 ? 12 : 4;
}
inline uint64_t computeTombstoneAddress(uint8_t addressByteSize) {
  return UINT64_MAX >> (8 - addressByteSize) * 8;
}

struct FormParams {
  uint16_t Version = 0;
  uint8_t AddrSize = 0;
  DwarfFormat Format = DWARF32;
  uint8_t getRefAddrByteSize() const {
    return Version == 2 ? AddrSize : getDwarfOffsetByteSize();
  }
  uint8_t getDwarfOffsetByteSize() const {
    return dwarf::getDwarfOffsetByteSize(Format);
  }
  explicit operator bool() const { return Version && AddrSize; }
};

std::optional<uint8_t> getFixedFormByteSize(Form form, FormParams params);
} // namespace dwarf

// llvm::Error as a value: empty is success. Errors joined by LLVM's
// joinErrors are separated by '\n', as llvm::toString prints them.
struct Error {
  std::string msg;
  Error() = default;
  explicit Error(std::string m) : msg(std::move(m)) {}
  explicit operator bool() const { return !msg.empty(); }
  static Error success() { return {}; }
};

// One call of an LLVM error handler, in call order.
struct Diag {
  enum Kind : uint8_t {
    Warning,          // DWARFContext::getWarningHandler()
    RecoverableError, // DWARFContext::getRecoverableErrorHandler()
    Report,           // the handler the lld call site passes as an argument
  };
  Kind kind;
  std::string msg;
};
using Diags = std::vector<Diag>;

constexpr uint64_t UndefSection = UINT64_MAX;
struct SectionedAddress {
  uint64_t Address = 0;
  uint64_t SectionIndex = UndefSection;
};

// The section bytes plus an id the relocation callback gets back.
struct DWARFSection {
  StringRef Data;
  uint32_t id = 0;
};

// A relocation as LLDDwarfObj::find resolves it. The relocated value is Value
// (S + A for RELA, S for REL), plus the bytes at the location if AddLocData.
struct RelocAddrEntry {
  uint64_t SectionIndex = 0;
  uint64_t Value = 0;
  bool AddLocData = false;
};

// LLDDwarfObj: the named sections of one object file and its relocations.
struct DWARFObject {
  DWARFSection addrSection, gnuPubnamesSection, gnuPubtypesSection, infoSection,
      lineSection, namesSection, rangesSection, rnglistsSection,
      strOffsetsSection;
  StringRef abbrevSection, lineStrSection, strSection;
  // Fills `out` and returns true if a relocation applies at offset `pos`.
  virtual bool find(const DWARFSection &sec, uint64_t pos,
                    RelocAddrEntry &out) const = 0;
  // True if the sections are big-endian.
  bool isBE = false;
};

// llvm::DWARFDataExtractor.
class DWARFDataExtractor : public DataExtractor {
  const DWARFObject *Obj = nullptr;
  const DWARFSection *Section = nullptr;
  uint8_t AddressSize = 0;

public:
  DWARFDataExtractor(StringRef data) : DataExtractor(data, false) {}
  DWARFDataExtractor(const DWARFObject &obj, const DWARFSection &sec,
                     uint8_t addressSize)
      : DataExtractor(sec.Data, obj.isBE), Obj(&obj), Section(&sec),
        AddressSize(addressSize) {}
  // Truncating constructor.
  DWARFDataExtractor(const DWARFDataExtractor &other, size_t length)
      : DWARFDataExtractor(other) {
    Data = Data.substr(0, length);
  }

  uint8_t getAddressSize() const { return AddressSize; }
  void setAddressSize(uint8_t size) { AddressSize = size; }

  // Reads a value and applies the relocation at its offset, if there is one.
  uint64_t getRelocatedValue(uint32_t size, uint64_t *off,
                             uint64_t *sectionIndex = nullptr,
                             DataError *err = nullptr) const;
  uint64_t getRelocatedAddress(uint64_t *off,
                               uint64_t *sectionIndex = nullptr,
                               DataError *err = nullptr) const {
    return getRelocatedValue(AddressSize, off, sectionIndex, err);
  }
  // On an error returns {0, DWARF32} and leaves the offset unchanged.
  std::pair<uint64_t, dwarf::DwarfFormat>
  getInitialLength(uint64_t *off, DataError *err) const;
};

class DWARFContext;
class DWARFUnit;

class DWARFFormValue {
public:
  dwarf::Form Form = dwarf::Form(0);
  union {
    uint64_t uval = 0;
    int64_t sval;
    const char *cstr;
  };
  const uint8_t *data = nullptr;
  uint64_t SectionIndex = 0;
  const DWARFContext *C = nullptr;
  const DWARFUnit *U = nullptr;

  DWARFFormValue(dwarf::Form f = dwarf::Form(0)) : Form(f) {}
  DWARFFormValue(const char *s) : Form(dwarf::DW_FORM_string), cstr(s) {}
  static bool skipValue(dwarf::Form form, const DWARFDataExtractor &data,
                        uint64_t *offsetPtr, dwarf::FormParams params);
  bool extractValue(const DWARFDataExtractor &data, uint64_t *offsetPtr,
                    dwarf::FormParams fp, const DWARFContext *ctx,
                    const DWARFUnit *cu);
  std::optional<SectionedAddress> getAsSectionedAddress() const;
  std::optional<uint64_t> getAsSectionOffset() const;
  std::optional<uint64_t> getAsUnsignedConstant() const;
  // Null where LLVM returns an error.
  const char *getAsCString() const;
};

namespace dwarf {
const char *toString(const std::optional<DWARFFormValue> &v, const char *dflt);
inline uint64_t toUnsigned(const std::optional<DWARFFormValue> &v,
                           uint64_t dflt) {
  return (v ? v->getAsUnsignedConstant() : std::nullopt).value_or(dflt);
}
inline std::optional<uint64_t>
toSectionOffset(const std::optional<DWARFFormValue> &v) {
  return v ? v->getAsSectionOffset() : std::nullopt;
}
inline std::optional<SectionedAddress>
toSectionedAddress(const std::optional<DWARFFormValue> &v) {
  return v ? v->getAsSectionedAddress() : std::nullopt;
}
} // namespace dwarf

struct DWARFAbbreviationDeclaration {
  struct AttributeSpec {
    dwarf::Attribute Attr;
    dwarf::Form Form;
    // -1 if the size depends on the value.
    int8_t ByteSize;
    int64_t ImplicitConst;
  };
  uint32_t Code;
  dwarf::Tag Tag;
  uint8_t CodeByteSize;
  bool HasChildren, HasFixedAttributeSize = true;
  uint32_t FixedAttributeSize = 0;
  ArenaVec<AttributeSpec> AttributeSpecs;
};

// An abbreviation table with the form sizes of units with the same FormParams.
struct DWARFAbbreviationDeclarationSet {
  // The first code if the codes are consecutive, UINT32_MAX otherwise.
  uint32_t FirstAbbrCode = 0;
  ArenaVec<DWARFAbbreviationDeclaration> Decls;

  // Reads the set at `offset`; false if it is malformed.
  bool extract(const DWARFDataExtractor &data, uint64_t offset,
               dwarf::FormParams params);
  const DWARFAbbreviationDeclaration *
  getAbbreviationDeclaration(uint32_t abbrCode) const {
    if (LLVM_LIKELY(FirstAbbrCode != UINT32_MAX)) {
      if (abbrCode < FirstAbbrCode || abbrCode >= FirstAbbrCode + Decls.size)
        return nullptr;
      return &Decls[abbrCode - FirstAbbrCode];
    }
    for (const DWARFAbbreviationDeclaration &d : Decls)
      if (d.Code == abbrCode)
        return &d;
    return nullptr;
  }
  std::string getCodeRange() const;
};

struct DWARFAddressRange {
  uint64_t LowPC, HighPC, SectionIndex;
};
using DWARFAddressRangesVector = ArenaVec<DWARFAddressRange>;

struct DWARFUnitHeader {
  uint64_t Offset = 0, Length = 0, AbbrOffset = 0;
  dwarf::FormParams FormParams;
  uint8_t UnitType = 0, Size = 0;

  // Reads the header at Offset.
  Error extract(const DWARFDataExtractor &debugInfo);
  bool isTypeUnit() const {
    return UnitType == dwarf::DW_UT_type || UnitType == dwarf::DW_UT_split_type;
  }
  uint64_t getNextUnitOffset() const {
    return Offset + Length +
           dwarf::getUnitLengthFieldByteSize(FormParams.Format);
  }
};

struct DWARFDie {
  DWARFUnit *U = nullptr;
  uint64_t Offset = 0;
  // Null for a null DIE.
  const DWARFAbbreviationDeclaration *AbbrevDecl = nullptr;

  explicit operator bool() const { return U; }
  std::optional<DWARFFormValue> find(dwarf::Attribute attr) const;
};

class DWARFUnit : public DWARFUnitHeader {
  mutable const DWARFAbbreviationDeclarationSet *Abbrevs = nullptr;
  std::optional<uint64_t> AddrOffsetSectionBase, StrOffsetsBase;
  // The base of DW_FORM_rnglistx, or of DW_AT_ranges before DWARF v5.
  uint64_t RangeSectionBase = 0;
  // DieArray.size() and DieArray[0] of LLVM's unit; the DIEs are not kept.
  uint32_t NumDies = 0;
  const DWARFAbbreviationDeclaration *UnitDieAbbrev = nullptr;

  template <class V>
  uint32_t extractDIEsToVector(bool appendCUDie, bool appendNonCUDies,
                               bool warn, V &&visit);
  Error extractRangeList(uint64_t offset,
                         std::optional<SectionedAddress> baseAddr,
                         DWARFAddressRangesVector &ranges) const;
  Error extractRnglist(uint64_t offset,
                       std::optional<SectionedAddress> baseAddr,
                       DWARFAddressRangesVector &ranges) const;

public:
  DWARFContext *Context = nullptr;

  DWARFDataExtractor getDebugInfoExtractor() const;
  const DWARFAbbreviationDeclarationSet *getAbbreviations() const;

  // Walks the DIEs as DWARFUnit::extractDIEsToVector does, without keeping
  // them; a malformed DIE ends the walk with a Diag::Warning.
  Error tryExtractDIEsIfNeeded(bool cuDieOnly);
  void extractDIEsIfNeeded(bool cuDieOnly);
  DWARFDie getUnitDIE();
  // Calls visit(DWARFDie) for each DIE of dies(), null entries included.
  template <class V> void forEachDie(V &&visit);
  std::optional<SectionedAddress>
  getAddrOffsetSectionItem(uint32_t index) const;
  // False where LLVM returns an error.
  bool getStringOffsetSectionItem(uint32_t index, uint64_t &result) const;
  // Appends the ranges of the unit DIE: low_pc/high_pc, else DW_AT_ranges.
  Error collectAddressRanges(DWARFAddressRangesVector &ranges);
};

struct DILineInfo {
  std::string FileName;
  uint32_t Line;
};

struct DWARFDebugLine {
  struct FileNameEntry {
    DWARFFormValue Name;
    uint64_t DirIdx = 0;
  };

  // The registers lld reads, and OpIndex for the address advance.
  struct Row {
    SectionedAddress Address;
    uint32_t Line = 1;
    uint16_t File = 1;
    uint8_t OpIndex = 0;
    bool EndSequence = false;
  };

  struct Sequence {
    uint64_t LowPC, HighPC, SectionIndex;
    uint32_t FirstRowIndex, LastRowIndex;
  };

  class LineTable {
    // Leaves the offset at the line number program.
    Error parsePrologue(DWARFDataExtractor debugLineData, uint64_t *offsetPtr,
                        const DWARFContext &ctx, const DWARFUnit *u,
                        Diags &recoverable);

  public:
    uint64_t TotalLength = 0;
    dwarf::FormParams FormParams;
    uint8_t MinInstLength = 0, MaxOpsPerInst = 0;
    int8_t LineBase = 0;
    uint8_t LineRange = 0, OpcodeBase = 0;
    std::vector<uint8_t> StandardOpcodeLengths;
    std::vector<DWARFFormValue> IncludeDirectories;
    std::vector<FileNameEntry> FileNames;
    // In program order, as llvm-dwarfdump prints them.
    std::vector<Row> Rows;
    // Sorted by (SectionIndex, HighPC).
    std::vector<Sequence> Sequences;

    // Recoverable problems go to `recoverable` as Diag::Report.
    Error parse(const DWARFDataExtractor &debugLineData, uint64_t offset,
                const DWARFContext &ctx, const DWARFUnit *u,
                Diags &recoverable);
    // The row that covers the address, or null.
    const Row *lookupAddress(SectionedAddress address) const;
    bool hasFileAtIndex(uint64_t fileIndex) const;
    std::optional<DILineInfo> getLineInfo(uint64_t fileIndex,
                                          uint32_t line) const;
  };
};

// One object file's DWARF. Diagnostics the LLVM context would hand to its
// handlers are appended to `diags` in call order.
class DWARFContext {
  const DWARFObject &DObj;
  Diags &diags;
  // By offset, version, address size and format; null for a malformed set.
  std::map<std::array<uint64_t, 4>, const DWARFAbbreviationDeclarationSet *>
      AbbrDeclSets;
  ArenaVec<DWARFUnit> NormalUnits;
  ArenaVec<DWARFUnit *> CompileUnits;
  // By offset; a table that fails to parse stays, as in LLVM.
  std::map<uint64_t, DWARFDebugLine::LineTable> LineTables;

public:
  DWARFContext(const DWARFObject &obj, Diags &diags)
      : DObj(obj), diags(diags) {}
  DWARFContext(const DWARFContext &) = delete;
  const DWARFObject &getDWARFObj() const { return DObj; }
  void warn(std::string msg) {
    diags.push_back({Diag::Warning, std::move(msg)});
  }
  void recoverableError(std::string msg) {
    diags.push_back({Diag::RecoverableError, std::move(msg)});
  }

  const DWARFAbbreviationDeclarationSet *
  getAbbreviationDeclarationSet(uint64_t offset, dwarf::FormParams params);
  // The units of .debug_info that are not type units, in section order.
  ArrayRef<DWARFUnit *> compile_units();
  // Null if the unit has no line table; `err` is the error LLVM returns.
  const DWARFDebugLine::LineTable *getLineTableForUnit(DWARFUnit *u,
                                                       Error &err);
};

// lld/ELF/SyntheticSections.cpp readCuList and readAddressAreas, less the
// InputSection lookup: the caller drops ranges of dead or absent sections.
struct CuEntry {
  uint64_t cuOffset, cuLength;
};
ArenaVec<CuEntry> readCuList(DWARFContext &dwarf);
struct AddressEntry {
  uint64_t sectionIndex, lowAddress, highAddress;
  uint32_t cuIndex;
};
// On an error, which lld reports as a warning on the .debug_info section,
// `areas` is empty. Ranges with section index -1 or zero size are skipped.
Error readAddressAreas(DWARFContext &dwarf, ArenaVec<AddressEntry> &areas);

// An entry of .debug_gnu_pubnames or .debug_gnu_pubtypes.
struct PubTableEntry {
  StringRef Name;
  // The offset of the entry's unit in .debug_info.
  uint64_t CuOffset;
  // For the caller.
  uint32_t Hash;
  // PubIndexEntryDescriptor::toBits().
  uint8_t Descriptor;
};
// Appends to `entries`; problems go to `recoverable` as Report.
void parsePubTable(const DWARFDataExtractor &data,
                   ArenaVec<PubTableEntry> &entries, Diags &recoverable);

// A name of an index and its hash.
struct HashedName {
  const char *name;
  uint32_t hash;
};
template <> struct DenseMapInfo<HashedName> {
  static unsigned getHashValue(HashedName n) { return n.hash; }
  static bool isEqual(HashedName a, HashedName b) {
    return a.hash == b.hash && strcmp(a.name, b.name) == 0;
  }
};

// The name indexes of .debug_names: headers, table offsets and abbreviations.
struct DWARFDebugNames {
  struct Header {
    uint64_t UnitLength;
    dwarf::DwarfFormat Format;
    uint16_t Version;
    uint32_t CompUnitCount, LocalTypeUnitCount, ForeignTypeUnitCount,
        BucketCount, NameCount, AbbrevTableSize, AugmentationStringSize;
    StringRef AugmentationString;
    Error extract(const DWARFDataExtractor &as, uint64_t *offset);
  };
  struct AttributeEncoding {
    uint32_t Index;
    dwarf::Form Form;
  };
  struct Abbrev {
    uint32_t Code;
    dwarf::Tag Tag;
    ArrayRef<AttributeEncoding> Attributes;
    // The code in the merged index.
    uint32_t MergedCode = 0;
  };
  struct DWARFDebugNamesOffsets {
    uint64_t CUsBase, BucketsBase, HashesBase, StringOffsetsBase,
        EntryOffsetsBase, EntriesBase;
  };
  struct NameIndex {
    Header Hdr;
    uint64_t Base = 0;
    DWARFDebugNamesOffsets Offsets;
    // By code. It iterates as LLVM's DenseSet, whose order lld's output shows.
    DenseMap<uint32_t, Abbrev> Abbrevs;

    Error extract(const DWARFDataExtractor &as);
  };

  // The indexes before a malformed one stay in `indices`.
  static Error extract(const DWARFDataExtractor &as,
                       SmallVector<NameIndex, 0> &indices);
};

namespace dwarf {
DWARFDebugNames::DWARFDebugNamesOffsets
findDebugNamesOffsets(uint64_t endOfHeaderOffset,
                      const DWARFDebugNames::Header &hdr);
} // namespace dwarf

// lld/Common/DWARF.cpp: source locations for diagnostics.
class DWARFCache {
  struct VarLoc {
    const DWARFDebugLine::LineTable *lt;
    unsigned file, line;
  };
  DWARFContext dwarf;
  std::vector<const DWARFDebugLine::LineTable *> lineTables;
  std::unordered_map<std::string_view, VarLoc> variableLoc;

public:
  // Line table problems are Diag::Report: lld warns with the bare message,
  // once per '\n'-separated part. The others get the file name prefix.
  DWARFCache(const DWARFObject &obj, Diags &diags);
  std::optional<DILineInfo> getDILineInfo(uint64_t offset,
                                          uint64_t sectionIndex);
  std::optional<DILineInfo> getVariableLoc(StringRef name);
};
} // namespace lld::elf

#endif
