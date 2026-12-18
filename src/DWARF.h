//===- DWARF.h - the DWARF reading lld needs --------------------*- C++ -*-===//

// A port of the parts of llvm/lib/DebugInfo/DWARF that lld/ELF reaches. Classes
// and functions keep their LLVM names; errors carry LLVM's message text.
#ifndef LLD_ELF_DWARF_H
#define LLD_ELF_DWARF_H

#include "ELFTypes.h"
#include "Support/ADT.h"
#include "Support/Arena.h"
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
  DW_AT_comp_dir = 0x1b,
  DW_AT_decl_file = 0x3a,
  DW_AT_decl_line = 0x3b,
  DW_AT_external = 0x3f,
  DW_AT_entry_pc = 0x52,
  DW_AT_ranges = 0x55,
  DW_AT_linkage_name = 0x6e,
  DW_AT_str_offsets_base = 0x72,
  DW_AT_addr_base = 0x73,
  DW_AT_rnglists_base = 0x74,
  DW_AT_GNU_ranges_base = 0x2132,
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
  DW_UT_partial = 0x03,
  DW_UT_skeleton = 0x04,
  DW_UT_split_compile = 0x05,
  DW_UT_split_type = 0x06,
};
enum Index : uint32_t {
  DW_IDX_compile_unit = 0x01,
  DW_IDX_type_unit = 0x02,
  DW_IDX_die_offset = 0x03,
  DW_IDX_parent = 0x04,
  DW_IDX_type_hash = 0x05,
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
  bool (*find)(const void *ctx, const DWARFSection &sec, uint64_t pos,
               RelocAddrEntry &out) = nullptr;
  const void *ctx = nullptr;
  // True if the sections are big-endian.
  bool isBE = false;
};

// The error state of llvm::DataExtractor reads; formatted only when reported.
struct DataError {
  enum Kind : uint8_t {
    None,
    UnexpectedEnd,
    BeyondEnd,
    NoNullTerminator,
    BadLEB128,
    ReservedLength
  };
  Kind kind = None;
  uint64_t a = 0, b = 0, c = 0;
  const char *s = nullptr;
  explicit operator bool() const { return kind != None; }
  std::string message() const;
};

// llvm::DWARFDataExtractor. A failed read returns 0, leaves the offset alone
// and sets *err; a read with *err already set does nothing.
class DWARFDataExtractor {
  StringRef Data;
  const DWARFObject *Obj = nullptr;
  const DWARFSection *Section = nullptr;
  uint8_t AddressSize = 0;
  bool BE = false;

public:
  struct Cursor {
    uint64_t Offset;
    DataError Err;
    explicit Cursor(uint64_t offset) : Offset(offset) {}
    explicit operator bool() const { return !Err; }
    uint64_t tell() const { return Offset; }
    Error takeError() {
      Error e(Err ? Err.message() : std::string());
      Err = {};
      return e;
    }
  };

  DWARFDataExtractor(StringRef data, uint8_t addressSize = 0)
      : Data(data), AddressSize(addressSize) {}
  DWARFDataExtractor(const DWARFObject &obj, const DWARFSection &sec,
                     uint8_t addressSize)
      : Data(sec.Data), Obj(&obj), Section(&sec), AddressSize(addressSize),
        BE(obj.isBE) {}
  // Truncating constructor.
  DWARFDataExtractor(const DWARFDataExtractor &other, size_t length)
      : Data(other.Data.substr(0, length)), Obj(other.Obj),
        Section(other.Section), AddressSize(other.AddressSize), BE(other.BE) {}

  StringRef getData() const { return Data; }
  size_t size() const { return Data.size(); }
  uint8_t getAddressSize() const { return AddressSize; }
  bool isBigEndian() const { return BE; }
  void setAddressSize(uint8_t size) { AddressSize = size; }
  bool isValidOffset(uint64_t offset) const { return Data.size() > offset; }
  bool isValidOffsetForDataOfSize(uint64_t offset, uint64_t length) const {
    return offset + length >= offset && isValidOffset(offset + length - 1);
  }

  bool prepareRead(uint64_t offset, uint64_t size, DataError *err) const {
    if (LLVM_LIKELY(isValidOffsetForDataOfSize(offset, size)))
      return true;
    if (err) {
      if (offset <= Data.size())
        *err = {DataError::UnexpectedEnd, Data.size(), offset, offset + size};
      else
        *err = {DataError::BeyondEnd, offset, Data.size()};
    }
    return false;
  }
  template <class T> T getU(uint64_t *off, DataError *err) const {
    T val = 0;
    if ((err && *err) || !prepareRead(*off, sizeof(T), err))
      return val;
    memcpy(&val, Data.data() + *off, sizeof(T));
    if constexpr (sizeof(T) > 1)
      if (LLVM_UNLIKELY(BE))
        val = EInt<T, true>::swap(val);
    *off += sizeof(T);
    return val;
  }
  uint8_t getU8(uint64_t *off, DataError *err = nullptr) const {
    return getU<uint8_t>(off, err);
  }
  uint16_t getU16(uint64_t *off, DataError *err = nullptr) const {
    return getU<uint16_t>(off, err);
  }
  uint32_t getU32(uint64_t *off, DataError *err = nullptr) const {
    return getU<uint32_t>(off, err);
  }
  uint64_t getU64(uint64_t *off, DataError *err = nullptr) const {
    return getU<uint64_t>(off, err);
  }
  uint64_t getUnsigned(uint64_t *off, uint32_t byteSize,
                       DataError *err = nullptr) const {
    uint64_t val = 0;
    if ((err && *err) || !prepareRead(*off, byteSize, err))
      return val;
    if (LLVM_LIKELY(!BE))
      memcpy(&val, Data.data() + *off, std::min<uint32_t>(byteSize, 8));
    else
      for (uint32_t i = 0; i != byteSize; ++i)
        val = val << 8 | uint8_t(Data[*off + i]);
    *off += byteSize;
    return val;
  }
  uint64_t getULEB128(uint64_t *off, DataError *err = nullptr) const;
  int64_t getSLEB128(uint64_t *off, DataError *err = nullptr) const;
  StringRef getCStrRef(uint64_t *off, DataError *err = nullptr) const;
  const char *getCStr(uint64_t *off, DataError *err = nullptr) const {
    return getCStrRef(off, err).data();
  }
  StringRef getBytes(uint64_t *off, uint64_t length,
                     DataError *err = nullptr) const;

  // Reads a value and applies the relocation at its offset, if there is one.
  uint64_t getRelocatedValue(uint32_t size, uint64_t *off,
                             uint64_t *sectionIndex = nullptr,
                             DataError *err = nullptr) const;
  uint64_t getRelocatedAddress(uint64_t *off,
                               uint64_t *sectionIndex = nullptr) const {
    return getRelocatedValue(AddressSize, off, sectionIndex);
  }
  // On an error returns {0, DWARF32} and leaves the offset unchanged.
  std::pair<uint64_t, dwarf::DwarfFormat>
  getInitialLength(uint64_t *off, DataError *err = nullptr) const;

  uint8_t getU8(Cursor &c) const { return getU8(&c.Offset, &c.Err); }
  uint16_t getU16(Cursor &c) const { return getU16(&c.Offset, &c.Err); }
  uint32_t getU32(Cursor &c) const { return getU32(&c.Offset, &c.Err); }
  uint64_t getUnsigned(Cursor &c, uint32_t size) const {
    return getUnsigned(&c.Offset, size, &c.Err);
  }
  uint64_t getULEB128(Cursor &c) const { return getULEB128(&c.Offset, &c.Err); }
  int64_t getSLEB128(Cursor &c) const { return getSLEB128(&c.Offset, &c.Err); }
  StringRef getCStrRef(Cursor &c) const {
    return getCStrRef(&c.Offset, &c.Err);
  }
  const char *getCStr(Cursor &c) const { return getCStr(&c.Offset, &c.Err); }
  uint64_t getRelocatedValue(Cursor &c, uint32_t size,
                             uint64_t *sectionIndex = nullptr) const {
    return getRelocatedValue(size, &c.Offset, sectionIndex, &c.Err);
  }
  uint64_t getRelocatedAddress(Cursor &c,
                               uint64_t *sectionIndex = nullptr) const {
    return getRelocatedValue(AddressSize, &c.Offset, sectionIndex, &c.Err);
  }
  std::pair<uint64_t, dwarf::DwarfFormat> getInitialLength(Cursor &c) const {
    return getInitialLength(&c.Offset, &c.Err);
  }
  void skip(Cursor &c, uint64_t length) const {
    if (!c.Err && prepareRead(c.Offset, length, &c.Err))
      c.Offset += length;
  }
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
  static DWARFFormValue createFromSValue(dwarf::Form f, int64_t v);
  static DWARFFormValue createFromPValue(dwarf::Form f, const char *v);
  static bool skipValue(dwarf::Form form, const DWARFDataExtractor &data,
                        uint64_t *offsetPtr, dwarf::FormParams params);
  bool extractValue(const DWARFDataExtractor &data, uint64_t *offsetPtr,
                    dwarf::FormParams fp, const DWARFContext *ctx = nullptr,
                    const DWARFUnit *cu = nullptr);
  std::optional<SectionedAddress> getAsSectionedAddress() const;
  std::optional<uint64_t> getAsSectionOffset() const;
  std::optional<uint64_t> getAsUnsignedConstant() const;
  // Null where LLVM returns an error.
  const char *getAsCString() const;
};

namespace dwarf {
const char *toString(const std::optional<DWARFFormValue> &v, const char *dflt);
StringRef toStringRef(const std::optional<DWARFFormValue> &v,
                      StringRef dflt = {});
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

class DWARFAbbreviationDeclaration {
public:
  struct AttributeSpec {
    dwarf::Attribute Attr;
    dwarf::Form Form;
    bool HasByteSize, IsImplicitConst;
    uint8_t ByteSize;
    int64_t ImplicitConst;
    std::optional<int64_t> getByteSize(const DWARFUnit &u) const;
  };
  struct FixedSizeInfo {
    uint16_t NumBytes = 0;
    uint8_t NumAddrs = 0, NumRefAddrs = 0, NumDwarfOffsets = 0;
  };
  uint32_t Code;
  dwarf::Tag Tag;
  uint8_t CodeByteSize;
  bool HasChildren, HasFixedAttributeSize;
  FixedSizeInfo FixedAttributeSize;
  const AttributeSpec *AttributeSpecs;
  uint32_t NumAttributeSpecs;

  uint32_t getCode() const { return Code; }
  dwarf::Tag getTag() const { return Tag; }
  bool hasChildren() const { return HasChildren; }
  ArrayRef<AttributeSpec> attributes() const {
    return {AttributeSpecs, NumAttributeSpecs};
  }
  std::optional<size_t> getFixedAttributesByteSize(const DWARFUnit &u) const;
  std::optional<DWARFFormValue> getAttributeValue(uint64_t dieOffset,
                                                  dwarf::Attribute attr,
                                                  const DWARFUnit &u) const;
};

class DWARFAbbreviationDeclarationSet {
public:
  uint64_t Offset = 0;
  // The first code if the codes are consecutive, UINT32_MAX otherwise.
  uint32_t FirstAbbrCode = 0;
  ArenaVec<DWARFAbbreviationDeclaration> Decls;

  Error extract(const DWARFDataExtractor &data, uint64_t *offsetPtr);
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

// The sets of .debug_abbrev, parsed on first use and kept by offset.
class DWARFDebugAbbrev {
  StringRef Data;
  ArenaVec<DWARFAbbreviationDeclarationSet *> AbbrDeclSets;

public:
  void init(StringRef data) { Data = data; }
  // Null where LLVM returns an error (all its callers drop the message).
  const DWARFAbbreviationDeclarationSet *
  getAbbreviationDeclarationSet(uint64_t cuAbbrOffset);
};

struct DWARFAddressRange {
  uint64_t LowPC, HighPC, SectionIndex;
};
using DWARFAddressRangesVector = ArenaVec<DWARFAddressRange>;

struct StrOffsetsContributionDescriptor {
  uint64_t Base = 0, Size = 0;
  uint8_t Version = 4;
  dwarf::DwarfFormat Format = dwarf::DWARF32;
};

class DWARFUnitHeader {
public:
  uint64_t Offset = 0, Length = 0, AbbrOffset = 0, TypeOffset = 0;
  dwarf::FormParams FormParams;
  uint8_t UnitType = 0, Size = 0;

  Error extract(const DWARFDataExtractor &debugInfo, uint64_t *offsetPtr);
  bool isTypeUnit() const {
    return UnitType == dwarf::DW_UT_type || UnitType == dwarf::DW_UT_split_type;
  }
  uint8_t getUnitLengthFieldByteSize() const {
    return dwarf::getUnitLengthFieldByteSize(FormParams.Format);
  }
  uint64_t getNextUnitOffset() const {
    return Offset + Length + getUnitLengthFieldByteSize();
  }
};

class DWARFDie {
  DWARFUnit *U = nullptr;
  uint64_t Offset = 0;
  const DWARFAbbreviationDeclaration *AbbrevDecl = nullptr;

public:
  DWARFDie() = default;
  DWARFDie(DWARFUnit *u, uint64_t offset,
           const DWARFAbbreviationDeclaration *decl)
      : U(u), Offset(offset), AbbrevDecl(decl) {}
  bool isValid() const { return U; }
  explicit operator bool() const { return isValid(); }
  bool isNULL() const { return !AbbrevDecl; }
  uint64_t getOffset() const { return Offset; }
  dwarf::Tag getTag() const {
    return AbbrevDecl ? AbbrevDecl->Tag : dwarf::DW_TAG_null;
  }
  std::optional<DWARFFormValue> find(dwarf::Attribute attr) const;
  std::optional<DWARFFormValue>
  find(std::initializer_list<dwarf::Attribute> attrs) const;
  std::optional<uint64_t> getHighPC(uint64_t lowPC) const;
  bool getLowAndHighPC(uint64_t &lowPC, uint64_t &highPC,
                       uint64_t &sectionIndex) const;
  // Appends to `ranges`; on an error `ranges` is left as it was.
  Error getAddressRanges(DWARFAddressRangesVector &ranges) const;
};

class DWARFUnit {
  friend class DWARFContext;
  friend class DWARFCache;
  DWARFContext *Context = nullptr;
  DWARFUnitHeader Header;
  mutable const DWARFAbbreviationDeclarationSet *Abbrevs = nullptr;
  const DWARFSection *RangeSection = nullptr;
  uint64_t RangeSectionBase = 0;
  std::optional<uint64_t> AddrOffsetSectionBase;
  std::optional<SectionedAddress> BaseAddr;
  std::optional<StrOffsetsContributionDescriptor>
      StringOffsetsTableContribution;
  // DieArray.size() and DieArray[0] of LLVM's unit; the DIEs are not kept.
  uint32_t NumDies = 0;
  const DWARFAbbreviationDeclaration *UnitDieAbbrev = nullptr;

  template <class V>
  uint32_t extractDIEsToVector(bool appendCUDie, bool appendNonCUDies,
                               bool warn, V &&visit);
  // Calls visit(DWARFDie) for each DIE of dies(), null entries included.
  template <class V> void forEachDie(V &&visit);
  Error extractRangeList(uint64_t rangeListOffset,
                         std::optional<SectionedAddress> baseAddr,
                         DWARFAddressRangesVector &ranges) const;

public:
  DWARFContext &getContext() const { return *Context; }
  const DWARFUnitHeader &getHeader() const { return Header; }
  uint64_t getOffset() const { return Header.Offset; }
  uint64_t getLength() const { return Header.Length; }
  uint64_t getNextUnitOffset() const { return Header.getNextUnitOffset(); }
  uint8_t getHeaderSize() const { return Header.Size; }
  uint16_t getVersion() const { return Header.FormParams.Version; }
  dwarf::DwarfFormat getFormat() const { return Header.FormParams.Format; }
  uint8_t getAddressByteSize() const { return Header.FormParams.AddrSize; }
  uint8_t getRefAddrByteSize() const {
    return Header.FormParams.getRefAddrByteSize();
  }
  uint8_t getDwarfOffsetByteSize() const {
    return Header.FormParams.getDwarfOffsetByteSize();
  }
  const dwarf::FormParams &getFormParams() const { return Header.FormParams; }
  uint64_t getAbbreviationsOffset() const { return Header.AbbrOffset; }
  bool isTypeUnit() const { return Header.isTypeUnit(); }
  DWARFDataExtractor getDebugInfoExtractor() const;
  const DWARFAbbreviationDeclarationSet *getAbbreviations() const;

  // Walks the DIEs as DWARFUnit::extractDIEsToVector does, without keeping
  // them; a malformed DIE ends the walk with a Diag::Warning.
  Error tryExtractDIEsIfNeeded(bool cuDieOnly);
  void extractDIEsIfNeeded(bool cuDieOnly);
  DWARFDie getUnitDIE(bool extractUnitDIEOnly = true);
  std::optional<SectionedAddress>
  getAddrOffsetSectionItem(uint32_t index) const;
  // False where LLVM returns an error.
  bool getStringOffsetSectionItem(uint32_t index, uint64_t &result) const;
  std::optional<SectionedAddress> getBaseAddress();
  Error findRnglistFromOffset(uint64_t offset,
                              DWARFAddressRangesVector &ranges);
  Error findRnglistFromIndex(uint32_t index, DWARFAddressRangesVector &ranges);
  // The ranges of the unit DIE: low_pc/high_pc, else DW_AT_ranges.
  Error collectAddressRanges(DWARFAddressRangesVector &ranges);
};

class DWARFDebugLine {
public:
  struct FileNameEntry {
    DWARFFormValue Name;
    uint64_t DirIdx = 0;
  };
  struct Prologue {
    uint64_t TotalLength = 0, PrologueLength = 0;
    dwarf::FormParams FormParams;
    uint8_t MinInstLength = 0, MaxOpsPerInst = 0;
    int8_t LineBase = 0;
    uint8_t LineRange = 0, OpcodeBase = 0;
    std::vector<uint8_t> StandardOpcodeLengths;
    std::vector<DWARFFormValue> IncludeDirectories;
    std::vector<FileNameEntry> FileNames;

    uint16_t getVersion() const { return FormParams.Version; }
    uint8_t getAddressSize() const { return FormParams.AddrSize; }
    bool isDWARF64() const { return FormParams.Format == dwarf::DWARF64; }
    uint32_t sizeofTotalLength() const { return isDWARF64() ? 12 : 4; }
    uint32_t sizeofPrologueLength() const { return isDWARF64() ? 8 : 4; }
    // Length of the prologue in bytes.
    uint64_t getLength() const;
    bool hasFileAtIndex(uint64_t fileIndex) const;
    const FileNameEntry &getFileNameEntry(uint64_t index) const;
    bool getFileNameByIndex(uint64_t fileIndex, std::string &result) const;
    Error parse(DWARFDataExtractor debugLineData, uint64_t *offsetPtr,
                Diags &recoverable, const DWARFContext &ctx,
                const DWARFUnit *u = nullptr);
  };
  // The fields lld reads, and OpIndex for the address advance.
  struct Row {
    SectionedAddress Address;
    uint32_t Line = 1;
    uint16_t Column = 0, File = 1;
    uint8_t OpIndex = 0;
    bool EndSequence = false;
    static bool orderByAddress(const Row &l, const Row &r) {
      return std::tie(l.Address.SectionIndex, l.Address.Address) <
             std::tie(r.Address.SectionIndex, r.Address.Address);
    }
  };
  struct Sequence {
    uint64_t LowPC = 0, HighPC = 0, SectionIndex = UndefSection;
    uint32_t FirstRowIndex = 0, LastRowIndex = 0;
    bool Empty = true;
    static bool orderByHighPC(const Sequence &l, const Sequence &r) {
      return std::tie(l.SectionIndex, l.HighPC) <
             std::tie(r.SectionIndex, r.HighPC);
    }
    bool isValid() const {
      return !Empty && LowPC < HighPC && FirstRowIndex < LastRowIndex;
    }
    bool containsPC(SectionedAddress pc) const {
      return SectionIndex == pc.SectionIndex && LowPC <= pc.Address &&
             pc.Address < HighPC;
    }
  };
  struct LineTable {
    static constexpr uint32_t UnknownRowIndex = UINT32_MAX;
    struct Prologue Prologue;
    // In program order, as llvm-dwarfdump prints them.
    std::vector<Row> Rows;
    // Sorted by (SectionIndex, HighPC).
    std::vector<Sequence> Sequences;

    // Recoverable problems go to `recoverable` as Diag::Report.
    Error parse(DWARFDataExtractor &debugLineData, uint64_t *offsetPtr,
                const DWARFContext &ctx, const DWARFUnit *u,
                Diags &recoverable);
    uint32_t lookupAddress(SectionedAddress address) const;
    bool hasFileAtIndex(uint64_t fileIndex) const {
      return Prologue.hasFileAtIndex(fileIndex);
    }
    bool getFileNameByIndex(uint64_t fileIndex, std::string &result) const {
      return Prologue.getFileNameByIndex(fileIndex, result);
    }

  private:
    uint32_t findRowInSeq(const Sequence &seq, SectionedAddress address) const;
    uint32_t lookupAddressImpl(SectionedAddress address) const;
  };
};

// One object file's DWARF. Diagnostics the LLVM context would hand to its
// handlers are appended to `diags` in call order.
class DWARFContext {
  const DWARFObject &DObj;
  Diags &diags;
  DWARFDebugAbbrev Abbrev;
  ArenaVec<DWARFUnit> NormalUnits;
  ArenaVec<DWARFUnit *> CompileUnits;
  // By offset; a table that fails to parse stays, as in LLVM.
  std::map<uint64_t, DWARFDebugLine::LineTable> LineTables;

public:
  DWARFContext(const DWARFObject &obj, Diags &diags) : DObj(obj), diags(diags) {
    Abbrev.init(obj.abbrevSection);
  }
  DWARFContext(const DWARFContext &) = delete;
  const DWARFObject &getDWARFObj() const { return DObj; }
  DWARFDebugAbbrev &getDebugAbbrev() { return Abbrev; }
  void warn(std::string msg) {
    diags.push_back({Diag::Warning, std::move(msg)});
  }
  void recoverableError(std::string msg) {
    diags.push_back({Diag::RecoverableError, std::move(msg)});
  }
  Diags &getDiags() { return diags; }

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

// .debug_gnu_pubnames and .debug_gnu_pubtypes.
class DWARFDebugPubTable {
public:
  struct SetHeader {
    uint64_t Length;
    dwarf::DwarfFormat Format;
    uint16_t Version;
    uint64_t Offset, Size;
  };
  struct Entry {
    uint64_t SecOffset;
    StringRef Name;
    // Index into `sets` of the set the entry belongs to.
    uint32_t SetIndex;
    // PubIndexEntryDescriptor::toBits().
    uint8_t Descriptor;
  };
  // Appends to `sets` and `entries`; problems go to `recoverable` as Report.
  static void parse(const DWARFDataExtractor &data, bool gnuStyle,
                    ArenaVec<SetHeader> &sets, ArenaVec<Entry> &entries,
                    Diags &recoverable);
};

// The name indexes of .debug_names: headers, table offsets and abbreviations.
class DWARFDebugNames {
public:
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
    uint64_t AbbrevOffset;
    uint32_t Code;
    dwarf::Tag Tag;
    const AttributeEncoding *AttributeData;
    uint32_t NumAttributes;
    ArrayRef<AttributeEncoding> Attributes() const {
      return {AttributeData, NumAttributes};
    }
  };
  struct DWARFDebugNamesOffsets {
    uint64_t CUsBase, BucketsBase, HashesBase, StringOffsetsBase,
        EntryOffsetsBase, EntriesBase;
  };
  class NameIndex {
    friend class DWARFDebugNames;
    Header Hdr;
    uint64_t Base = 0;
    DWARFDebugNamesOffsets Offsets;
    // Slot i holds 1 + the index into AbbrevStore of a llvm::DenseSet bucket.
    ArenaVec<uint32_t> Buckets;
    ArenaVec<Abbrev> AbbrevStore, Abbrevs;
    bool insertAbbrev(const Abbrev &abbr);

  public:
    const Header &getHeader() const { return Hdr; }
    const DWARFDebugNamesOffsets &getOffsets() const { return Offsets; }
    uint64_t getUnitOffset() const { return Base; }
    uint64_t getNextUnitOffset() const {
      return Base + dwarf::getUnitLengthFieldByteSize(Hdr.Format) +
             Hdr.UnitLength;
    }
    // In the iteration order of LLVM's DenseSet, which lld's output shows.
    ArrayRef<Abbrev> getAbbrevs() const { return {Abbrevs.data, Abbrevs.size}; }
    const Abbrev *findAbbrev(uint32_t code) const;
    Error extract(const DWARFDataExtractor &as);
  };

  DWARFDataExtractor AccelSection;
  ArenaVec<NameIndex> NameIndices;

  explicit DWARFDebugNames(const DWARFDataExtractor &accelSection)
      : AccelSection(accelSection) {}
  // The indexes before a malformed one stay in NameIndices.
  Error extract();
};

namespace dwarf {
DWARFDebugNames::DWARFDebugNamesOffsets
findDebugNamesOffsets(uint64_t endOfHeaderOffset,
                      const DWARFDebugNames::Header &hdr);
} // namespace dwarf

struct DILineInfo {
  std::string FileName;
  uint32_t Line = 0, Column = 0;
};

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
  std::optional<std::pair<std::string, unsigned>>
  getVariableLoc(StringRef name);
  DWARFContext &getContext() { return dwarf; }
};
} // namespace lld::elf

#endif
