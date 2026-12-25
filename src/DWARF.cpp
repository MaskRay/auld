//===- DWARF.cpp ----------------------------------------------------------===//

// Ported from llvm/lib/DebugInfo/DWARF and lld/Common/DWARF.cpp. Function names
// and message texts are LLVM's.

#include "DWARF.h"
#include "Support/LEB128.h"
#include <cctype>
#include <cinttypes>
#include <tuple>

using namespace lld;

using namespace lld::elf;
using namespace lld::elf::dwarf;

//===----------------------------------------------------------------------===//
// DWARFDataExtractor
//===----------------------------------------------------------------------===//

uint64_t DWARFDataExtractor::getRelocatedValue(uint32_t size, uint64_t *off,
                                               uint64_t *sectionIndex,
                                               DataError *err) const {
  if (sectionIndex)
    *sectionIndex = UndefSection;
  if (!Section)
    return getUnsigned(off, size, err);
  RelocAddrEntry e;
  bool found = Obj->find(*Section, *off, e);
  uint64_t locData = getUnsigned(off, size, err);
  if (!found || (err && *err))
    return locData;
  if (sectionIndex)
    *sectionIndex = e.SectionIndex;
  return e.AddLocData ? e.Value + locData : e.Value;
}

std::pair<uint64_t, DwarfFormat>
DWARFDataExtractor::getInitialLength(uint64_t *off, DataError *err) const {
  if (*err)
    return {0, DWARF32};
  uint64_t pos = *off;
  uint64_t length = getRelocatedValue(4, &pos, nullptr, err);
  DwarfFormat format = DWARF32;
  if (length == DW_LENGTH_DWARF64) {
    length = getRelocatedValue(8, &pos, nullptr, err);
    format = DWARF64;
  } else if (length >= DW_LENGTH_lo_reserved) {
    *err = {DataError::ReservedLength, length};
  }
  if (*err)
    return {0, DWARF32};
  *off = pos;
  return {length, format};
}

//===----------------------------------------------------------------------===//
// DWARFFormValue
//===----------------------------------------------------------------------===//

std::optional<uint8_t> dwarf::getFixedFormByteSize(Form form,
                                                   FormParams params) {
  switch (form) {
  case DW_FORM_addr:
    if (params)
      return params.AddrSize;
    return std::nullopt;
  case DW_FORM_ref_addr:
    if (params)
      return params.getRefAddrByteSize();
    return std::nullopt;
  case DW_FORM_flag:
  case DW_FORM_data1:
  case DW_FORM_ref1:
  case DW_FORM_strx1:
  case DW_FORM_addrx1:
    return 1;
  case DW_FORM_data2:
  case DW_FORM_ref2:
  case DW_FORM_strx2:
  case DW_FORM_addrx2:
    return 2;
  case DW_FORM_strx3:
  case DW_FORM_addrx3:
    return 3;
  case DW_FORM_data4:
  case DW_FORM_ref4:
  case DW_FORM_ref_sup4:
  case DW_FORM_strx4:
  case DW_FORM_addrx4:
    return 4;
  case DW_FORM_strp:
  case DW_FORM_GNU_ref_alt:
  case DW_FORM_GNU_strp_alt:
  case DW_FORM_line_strp:
  case DW_FORM_sec_offset:
  case DW_FORM_strp_sup:
    if (params)
      return params.getDwarfOffsetByteSize();
    return std::nullopt;
  case DW_FORM_data8:
  case DW_FORM_ref8:
  case DW_FORM_ref_sig8:
  case DW_FORM_ref_sup8:
    return 8;
  case DW_FORM_flag_present:
  case DW_FORM_implicit_const:
    return 0;
  case DW_FORM_data16:
    return 16;
  default:
    return std::nullopt;
  }
}

bool DWARFFormValue::skipValue(dwarf::Form form, const DWARFDataExtractor &data,
                               uint64_t *offsetPtr, FormParams params) {
  for (;;) {
    switch (form) {
    case DW_FORM_exprloc:
    case DW_FORM_block:
      *offsetPtr += data.getULEB128(offsetPtr);
      return true;
    case DW_FORM_block1:
      *offsetPtr += data.getU8(offsetPtr);
      return true;
    case DW_FORM_block2:
      *offsetPtr += data.getU16(offsetPtr);
      return true;
    case DW_FORM_block4:
      *offsetPtr += data.getU32(offsetPtr);
      return true;
    case DW_FORM_string:
      data.getCStr(offsetPtr);
      return true;
    case DW_FORM_sdata:
      data.getSLEB128(offsetPtr);
      return true;
    case DW_FORM_udata:
    case DW_FORM_ref_udata:
    case DW_FORM_strx:
    case DW_FORM_addrx:
    case DW_FORM_loclistx:
    case DW_FORM_rnglistx:
    case DW_FORM_GNU_addr_index:
    case DW_FORM_GNU_str_index:
      data.getULEB128(offsetPtr);
      return true;
    case DW_FORM_LLVM_addrx_offset:
      data.getULEB128(offsetPtr);
      *offsetPtr += 4;
      return true;
    case DW_FORM_indirect:
      form = dwarf::Form(data.getULEB128(offsetPtr));
      break;
    default: // the forms of a fixed size, and unknown forms
      std::optional<uint8_t> fixedSize = getFixedFormByteSize(form, params);
      if (fixedSize)
        *offsetPtr += *fixedSize;
      return fixedSize.has_value();
    }
  }
}

bool DWARFFormValue::extractValue(const DWARFDataExtractor &d,
                                  uint64_t *offsetPtr, FormParams fp,
                                  const DWARFContext *ctx,
                                  const DWARFUnit *cu) {
  C = ctx;
  U = cu;
  bool indirect = false;
  bool isBlock = false;
  data = nullptr;
  DataError err;
  do {
    indirect = false;
    switch (Form) {
    case DW_FORM_addr:
    case DW_FORM_ref_addr: {
      uint16_t size =
          Form == DW_FORM_addr ? fp.AddrSize : fp.getRefAddrByteSize();
      uval = d.getRelocatedValue(size, offsetPtr, &SectionIndex, &err);
      break;
    }
    case DW_FORM_exprloc:
    case DW_FORM_block:
      uval = d.getULEB128(offsetPtr, &err);
      isBlock = true;
      break;
    case DW_FORM_block1:
    case DW_FORM_block2:
    case DW_FORM_block4:
      uval = d.getUnsigned(offsetPtr,
                           Form == DW_FORM_block1   ? 1
                           : Form == DW_FORM_block2 ? 2
                                                    : 4,
                           &err);
      isBlock = true;
      break;
    case DW_FORM_data16:
      uval = 16;
      isBlock = true;
      break;
    case DW_FORM_sdata:
      sval = d.getSLEB128(offsetPtr, &err);
      break;
    case DW_FORM_udata:
    case DW_FORM_ref_udata:
    case DW_FORM_rnglistx:
    case DW_FORM_loclistx:
    case DW_FORM_GNU_addr_index:
    case DW_FORM_GNU_str_index:
    case DW_FORM_addrx:
    case DW_FORM_strx:
      uval = d.getULEB128(offsetPtr, &err);
      break;
    case DW_FORM_LLVM_addrx_offset:
      uval = d.getULEB128(offsetPtr, &err) << 32;
      uval |= d.getU32(offsetPtr, &err);
      break;
    case DW_FORM_string:
      cstr = d.getCStr(offsetPtr, &err);
      break;
    case DW_FORM_indirect:
      Form = dwarf::Form(d.getULEB128(offsetPtr, &err));
      indirect = true;
      break;
    case DW_FORM_strp:
    case DW_FORM_sec_offset:
    case DW_FORM_GNU_ref_alt:
    case DW_FORM_GNU_strp_alt:
    case DW_FORM_line_strp:
    case DW_FORM_strp_sup:
      uval = d.getRelocatedValue(fp.getDwarfOffsetByteSize(), offsetPtr,
                                 nullptr, &err);
      break;
    case DW_FORM_flag_present:
      uval = 1;
      break;
    case DW_FORM_implicit_const:
      break;
    default: {
      // The other forms of a fixed size, which does not depend on fp.
      std::optional<uint8_t> size = getFixedFormByteSize(Form, fp);
      if (!size)
        return false; // llvm_unreachable in LLVM
      // Values of 4 and 8 bytes may be relocated; DW_FORM_ref_sig8 is a hash.
      uval = *size >= 4 && Form != DW_FORM_ref_sig8
                 ? d.getRelocatedValue(*size, offsetPtr, nullptr, &err)
                 : d.getUnsigned(offsetPtr, *size, &err);
    }
    }
  } while (indirect && !err);

  if (isBlock)
    data = reinterpret_cast<const uint8_t *>(
        d.getBytes(offsetPtr, uval, &err).data());
  return !err;
}

// The getAs* functions accept the forms of their DWARF 5 classes.
std::optional<SectionedAddress> DWARFFormValue::getAsSectionedAddress() const {
  switch (Form) {
  case DW_FORM_addr:
    return SectionedAddress{uval, SectionIndex};
  case DW_FORM_addrx:
  case DW_FORM_addrx1:
  case DW_FORM_addrx2:
  case DW_FORM_addrx3:
  case DW_FORM_addrx4:
  case DW_FORM_GNU_addr_index:
  case DW_FORM_LLVM_addrx_offset: {
    bool addrOffset = Form == DW_FORM_LLVM_addrx_offset;
    if (!U)
      return std::nullopt;
    std::optional<SectionedAddress> sa =
        U->getAddrOffsetSectionItem(addrOffset ? uval >> 32 : uval);
    if (sa && addrOffset)
      sa->Address += uval & 0xffffffff;
    return sa;
  }
  default:
    return std::nullopt;
  }
}

std::optional<uint64_t> DWARFFormValue::getAsSectionOffset() const {
  switch (Form) {
  case DW_FORM_data4:
  case DW_FORM_data8:
    // Section offsets before DWARF 4.
    if (U && U->FormParams.Version > 3)
      return std::nullopt;
    [[fallthrough]];
  case DW_FORM_sec_offset:
  case DW_FORM_loclistx:
  case DW_FORM_rnglistx:
  case DW_FORM_strp:
  case DW_FORM_line_strp:
    return uval;
  default:
    return std::nullopt;
  }
}

std::optional<uint64_t> DWARFFormValue::getAsUnsignedConstant() const {
  switch (Form) {
  case DW_FORM_data1:
  case DW_FORM_data2:
  case DW_FORM_data4:
  case DW_FORM_data8:
  case DW_FORM_data16:
  case DW_FORM_udata:
  case DW_FORM_implicit_const:
  case DW_FORM_flag:
  case DW_FORM_flag_present:
    return uval;
  default:
    return std::nullopt;
  }
}

const char *DWARFFormValue::getAsCString() const {
  uint64_t offset = uval;
  switch (Form) {
  case DW_FORM_string:
    return cstr;
  case DW_FORM_strx:
  case DW_FORM_strx1:
  case DW_FORM_strx2:
  case DW_FORM_strx3:
  case DW_FORM_strx4:
  case DW_FORM_GNU_str_index:
    if (!C || !U || !U->getStringOffsetSectionItem(uval, offset))
      return nullptr;
    break;
  case DW_FORM_strp:
  case DW_FORM_strp_sup:
  case DW_FORM_line_strp:
    if (!C)
      return nullptr;
    break;
  default:
    return nullptr;
  }
  const DWARFObject &obj = C->getDWARFObj();
  DWARFDataExtractor strData(Form == DW_FORM_line_strp ? obj.lineStrSection
                                                       : obj.strSection);
  return strData.getCStr(&offset);
}

const char *dwarf::toString(const std::optional<DWARFFormValue> &v,
                            const char *dflt) {
  if (v)
    if (const char *s = v->getAsCString())
      return s;
  return dflt;
}

//===----------------------------------------------------------------------===//
// DWARFAbbreviationDeclarationSet
//===----------------------------------------------------------------------===//

// All callers of LLVM's function drop its error message.
bool DWARFAbbreviationDeclarationSet::extract(const DWARFDataExtractor &data,
                                              uint64_t offset,
                                              FormParams params) {
  uint32_t prevAbbrCode = 0;
  for (;;) {
    DWARFAbbreviationDeclaration d;
    DataError err;
    const uint64_t codeOffset = offset;
    d.Code = data.getULEB128(&offset, &err);
    if (err)
      return false;
    if (d.Code == 0)
      return true;
    d.CodeByteSize = offset - codeOffset;
    d.Tag = Tag(data.getULEB128(&offset, &err));
    d.HasChildren = data.getU8(&offset, &err) == 1;
    if (err || d.Tag == DW_TAG_null)
      return false;

    for (;;) {
      auto a = Attribute(data.getULEB128(&offset, &err));
      auto f = Form(data.getULEB128(&offset, &err));
      if (err)
        return false;
      if (!a && !f)
        break;
      if (!a || !f)
        return false;
      DWARFAbbreviationDeclaration::AttributeSpec spec{a, f, -1, 0};
      if (f == DW_FORM_implicit_const)
        spec.ImplicitConst = data.getSLEB128(&offset);
      if (std::optional<uint8_t> size = getFixedFormByteSize(f, params)) {
        spec.ByteSize = *size;
        d.FixedAttributeSize += *size;
      } else {
        d.HasFixedAttributeSize = false;
      }
      d.AttributeSpecs.push_back(spec);
    }

    if (FirstAbbrCode == 0)
      FirstAbbrCode = d.Code;
    else if (prevAbbrCode + 1 != d.Code)
      FirstAbbrCode = UINT32_MAX;
    prevAbbrCode = d.Code;
    Decls.push_back(std::move(d));
  }
}

std::string DWARFAbbreviationDeclarationSet::getCodeRange() const {
  std::string buffer;
  for (const DWARFAbbreviationDeclaration *cur = Decls.begin(),
                                          *end = Decls.end();
       cur != end;) {
    uint32_t rangeStart = cur->Code;
    buffer += std::to_string(rangeStart);
    uint32_t rangeEnd = rangeStart;
    while (++cur != end && cur->Code == rangeEnd + 1)
      ++rangeEnd;
    if (rangeStart != rangeEnd)
      buffer += "-" + std::to_string(rangeEnd);
    if (cur != end)
      buffer += ", ";
  }
  return buffer;
}

//===----------------------------------------------------------------------===//
// DWARFUnit
//===----------------------------------------------------------------------===//

Error DWARFUnitHeader::extract(const DWARFDataExtractor &debugInfo) {
  uint64_t offset = Offset;
  DataError err;
  std::tie(Length, FormParams.Format) =
      debugInfo.getInitialLength(&offset, &err);
  FormParams.Version = debugInfo.getU16(&offset, &err);
  const unsigned offsetSize = FormParams.getDwarfOffsetByteSize();
  if (FormParams.Version >= 5) {
    UnitType = debugInfo.getU8(&offset, &err);
    FormParams.AddrSize = debugInfo.getU8(&offset, &err);
    AbbrOffset =
        debugInfo.getRelocatedValue(offsetSize, &offset, nullptr, &err);
  } else {
    AbbrOffset =
        debugInfo.getRelocatedValue(offsetSize, &offset, nullptr, &err);
    FormParams.AddrSize = debugInfo.getU8(&offset, &err);
    UnitType = DW_UT_compile;
  }
  uint64_t typeOffset = 0;
  if (isTypeUnit()) {
    debugInfo.getU64(&offset, &err); // type_signature
    typeOffset = debugInfo.getUnsigned(&offset, offsetSize, &err);
  } else if (UnitType == DW_UT_split_compile || UnitType == DW_UT_skeleton) {
    debugInfo.getU64(&offset, &err); // dwo_id
  }

  if (err)
    return Error(format("DWARF unit at 0x%8.8" PRIx64 " cannot be parsed:\n",
                        Offset) +
                 err.message());

  Size = uint8_t(offset - Offset);
  const uint64_t nextCUOffset = getNextUnitOffset();
  if (!debugInfo.isValidOffset(nextCUOffset - 1))
    return Error(format("DWARF unit from offset 0x%8.8" PRIx64 " incl. "
                        "to offset  0x%8.8" PRIx64 " excl. "
                        "extends past section size 0x%8.8zx",
                        Offset, nextCUOffset, debugInfo.size()));

  uint16_t version = FormParams.Version;
  if (version < 2 || version > 6)
    return Error(format("DWARF unit at offset 0x%8.8" PRIx64 " "
                        "has unsupported version %" PRIu16
                        ", supported are 2-%u",
                        Offset, version, 6u));

  if (isTypeUnit() && typeOffset < Size)
    return Error(format("DWARF type unit at offset "
                        "0x%8.8" PRIx64 " "
                        "has its relocated type_offset 0x%8.8" PRIx64 " "
                        "pointing inside the header",
                        Offset, Offset + typeOffset));

  if (isTypeUnit() && typeOffset >= nextCUOffset - Offset)
    return Error(format("DWARF type unit from offset 0x%8.8" PRIx64 " incl. "
                        "to offset 0x%8.8" PRIx64 " excl. has its "
                        "relocated type_offset 0x%8.8" PRIx64
                        " pointing past the unit end",
                        Offset, nextCUOffset, Offset + typeOffset));

  // DWARFContext::checkAddressSizeSupported
  uint8_t addrSize = FormParams.AddrSize;
  if (addrSize != 2 && addrSize != 4 && addrSize != 8)
    return Error(format("DWARF unit at offset 0x%8.8" PRIx64
                        " has unsupported address size: %u"
                        " (supported are 2, 4, 8)",
                        Offset, addrSize));
  return Error::success();
}

DWARFDataExtractor DWARFUnit::getDebugInfoExtractor() const {
  const DWARFObject &obj = Context->getDWARFObj();
  return DWARFDataExtractor(obj, obj.infoSection, FormParams.AddrSize);
}

const DWARFAbbreviationDeclarationSet *DWARFUnit::getAbbreviations() const {
  if (!Abbrevs)
    Abbrevs = Context->getAbbreviationDeclarationSet(AbbrOffset, FormParams);
  return Abbrevs;
}

// DWARFDebugInfoEntry::extractFast. Sets `abbrevDecl` to null for a null DIE.
static LLVM_ATTRIBUTE_ALWAYS_INLINE bool
extractFast(const DWARFUnit &u, uint64_t *offsetPtr,
            const DWARFDataExtractor &debugInfoData, uint64_t uEndOffset,
            bool warn, const DWARFAbbreviationDeclaration *&abbrevDecl) {
  uint64_t offset = *offsetPtr;
  if (LLVM_UNLIKELY(offset >= uEndOffset)) {
    if (warn)
      u.Context->warn(format("DWARF unit from offset 0x%8.8" PRIx64 " incl. "
                             "to offset 0x%8.8" PRIx64 " excl. "
                             "tries to read DIEs at offset 0x%8.8" PRIx64,
                             u.Offset, uEndOffset, offset));
    return false;
  }
  const uint8_t *begin =
      reinterpret_cast<const uint8_t *>(debugInfoData.getData().data());
  unsigned n = 0;
  const char *error = nullptr;
  uint64_t abbrCode =
      decodeULEB128(begin + offset, &n, begin + debugInfoData.size(), &error);
  // A code that fails to decode is a null DIE that does not advance.
  if (!error)
    *offsetPtr += n;
  if (abbrCode == 0) {
    abbrevDecl = nullptr;
    return true;
  }
  const DWARFAbbreviationDeclarationSet *abbrevSet = u.getAbbreviations();
  if (LLVM_UNLIKELY(!abbrevSet)) {
    if (warn)
      u.Context->warn(
          format("DWARF unit at offset 0x%8.8" PRIx64 " "
                 "contains invalid abbreviation set offset 0x%" PRIx64,
                 u.Offset, u.AbbrOffset));
    *offsetPtr = offset;
    return false;
  }
  abbrevDecl = abbrevSet->getAbbreviationDeclaration(abbrCode);
  if (LLVM_UNLIKELY(!abbrevDecl)) {
    if (warn)
      u.Context->warn(format("DWARF unit at offset 0x%8.8" PRIx64 " "
                             "contains invalid abbreviation %" PRIu64 " at "
                             "offset 0x%8.8" PRIx64
                             ", valid abbreviations are %s",
                             u.Offset, abbrCode, *offsetPtr,
                             abbrevSet->getCodeRange().c_str()));
    *offsetPtr = offset;
    return false;
  }
  if (LLVM_LIKELY(abbrevDecl->HasFixedAttributeSize)) {
    *offsetPtr += abbrevDecl->FixedAttributeSize;
    return true;
  }
  for (const DWARFAbbreviationDeclaration::AttributeSpec &spec :
       abbrevDecl->AttributeSpecs) {
    if (LLVM_LIKELY(spec.ByteSize >= 0)) {
      *offsetPtr += spec.ByteSize;
    } else if (!DWARFFormValue::skipValue(spec.Form, debugInfoData, offsetPtr,
                                          u.FormParams)) {
      if (warn)
        u.Context->warn(format(
            "DWARF unit at offset 0x%8.8" PRIx64 " "
            "contains invalid FORM_* 0x%" PRIx16 " at offset 0x%8.8" PRIx64,
            u.Offset, uint16_t(spec.Form), *offsetPtr));
      *offsetPtr = offset;
      return false;
    }
  }
  return true;
}

// Returns what Dies.size() would be; visit() runs at each Dies.push_back().
template <class V>
uint32_t DWARFUnit::extractDIEsToVector(bool appendCUDie, bool appendNonCUDies,
                                        bool warn, V &&visit) {
  uint32_t numDies = appendCUDie ? 0 : 1;
  if (!appendCUDie && !appendNonCUDies)
    return numDies;
  uint64_t dieOffset = Offset + Size;
  uint64_t nextCUOffset = getNextUnitOffset();
  DWARFDataExtractor debugInfoData = getDebugInfoExtractor();
  // Parents.size() of the LLVM loop.
  int64_t parents = appendCUDie ? 1 : 2;
  bool isCUDie = true;
  do {
    uint64_t offset = dieOffset;
    const DWARFAbbreviationDeclaration *abbrDecl;
    if (!extractFast(*this, &dieOffset, debugInfoData, nextCUOffset, warn,
                     abbrDecl))
      break;
    if (isCUDie) {
      if (appendCUDie) {
        UnitDieAbbrev = abbrDecl;
        visit(DWARFDie{this, offset, abbrDecl});
        ++numDies;
      }
      if (!appendNonCUDies)
        break;
    } else {
      visit(DWARFDie{this, offset, abbrDecl});
      ++numDies;
    }
    if (abbrDecl) {
      if (abbrDecl->HasChildren) {
        if (appendCUDie || !isCUDie)
          ++parents;
      } else if (isCUDie) {
        break;
      }
    } else {
      --parents;
    }
    isCUDie = false;
  } while (parents > 1);
  return numDies;
}

void DWARFUnit::extractDIEsIfNeeded(bool cuDieOnly) {
  if (Error e = tryExtractDIEsIfNeeded(cuDieOnly))
    Context->recoverableError(std::move(e.msg));
}

// Checks the contribution whose entries start at `offset`:
// parseDWARF{32,64}StringOffsetsTableHeader and validateContributionSize.
static Error checkStringOffsetsTable(const DWARFDataExtractor &da,
                                     const FormParams &params,
                                     uint64_t offset) {
  const bool is64 = params.Format == DWARF64;
  const unsigned headerSize = is64 ? 16 : 8;
  if (offset < headerSize)
    return Error(is64 ? "insufficient space for 64 bit header prefix"
                      : "insufficient space for 32 bit header prefix");
  uint64_t pos = offset - headerSize;
  if (!da.isValidOffsetForDataOfSize(pos, headerSize))
    return Error("section offset exceeds section size");
  uint64_t size = da.getU32(&pos);
  if (is64) {
    if (size != DW_LENGTH_DWARF64)
      return Error("32 bit contribution referenced from a 64 bit unit");
    size = da.getU64(&pos);
  } else if (size >= DW_LENGTH_lo_reserved) {
    return Error("invalid length");
  }
  // The length counts the version and the padding.
  size -= 4;
  uint64_t validationSize = alignTo(size, params.getDwarfOffsetByteSize());
  if (validationSize < size ||
      !da.isValidOffsetForDataOfSize(uint32_t(offset), validationSize))
    return Error("length exceeds section size");
  return Error::success();
}

Error DWARFUnit::tryExtractDIEsIfNeeded(bool cuDieOnly) {
  if ((cuDieOnly && NumDies != 0) || NumDies > 1)
    return Error::success();
  if (NumDies == 1 && !(UnitDieAbbrev && UnitDieAbbrev->HasChildren))
    return Error::success();

  bool hasCUDie = NumDies != 0;
  NumDies =
      extractDIEsToVector(!hasCUDie, !cuDieOnly, true, [](const DWARFDie &) {});

  if (NumDies == 0 || hasCUDie)
    return Error::success();

  DWARFDie unitDie{this, Offset + Size, UnitDieAbbrev};
  AddrOffsetSectionBase = toSectionOffset(unitDie.find(DW_AT_addr_base));
  if (!AddrOffsetSectionBase)
    AddrOffsetSectionBase = toSectionOffset(unitDie.find(DW_AT_GNU_addr_base));
  RangeSectionBase = toSectionOffset(unitDie.find(DW_AT_rnglists_base))
                         .value_or(FormParams.Version < 5            ? 0
                                   : FormParams.Format == DWARF64 ? 20
                                                                  : 12);

  if (FormParams.Version >= 5) {
    // determineStringOffsetsTableContribution
    if (std::optional<uint64_t> offset =
            toSectionOffset(unitDie.find(DW_AT_str_offsets_base))) {
      const DWARFObject &obj = Context->getDWARFObj();
      DWARFDataExtractor da(obj, obj.strOffsetsSection, 0);
      if (Error e = checkStringOffsetsTable(da, FormParams, *offset))
        return Error("invalid reference to or invalid content in "
                     ".debug_str_offsets[.dwo]: " +
                     e.msg);
      StrOffsetsBase = offset;
    }
  }
  return Error::success();
}

DWARFDie DWARFUnit::getUnitDIE() {
  extractDIEsIfNeeded(true);
  if (NumDies == 0)
    return DWARFDie();
  return DWARFDie{this, Offset + Size, UnitDieAbbrev};
}

template <class V> void DWARFUnit::forEachDie(V &&visit) {
  extractDIEsIfNeeded(false);
  if (NumDies != 0)
    extractDIEsToVector(true, NumDies > 1, false, visit);
}

std::optional<SectionedAddress>
DWARFUnit::getAddrOffsetSectionItem(uint32_t index) const {
  if (!AddrOffsetSectionBase)
    return std::nullopt;
  const DWARFObject &obj = Context->getDWARFObj();
  const uint8_t addrSize = FormParams.AddrSize;
  uint64_t offset = *AddrOffsetSectionBase + uint32_t(index * addrSize);
  if (obj.addrSection.Data.size() < offset + addrSize)
    return std::nullopt;
  DWARFDataExtractor da(obj, obj.addrSection, addrSize);
  uint64_t section;
  uint64_t address = da.getRelocatedAddress(&offset, &section);
  return SectionedAddress{address, section};
}

bool DWARFUnit::getStringOffsetSectionItem(uint32_t index,
                                           uint64_t &result) const {
  if (!StrOffsetsBase)
    return false;
  const DWARFObject &obj = Context->getDWARFObj();
  unsigned itemSize = FormParams.getDwarfOffsetByteSize();
  uint64_t offset = *StrOffsetsBase + uint32_t(index * itemSize);
  if (obj.strOffsetsSection.Data.size() < offset + itemSize)
    return false;
  DWARFDataExtractor da(obj, obj.strOffsetsSection, 0);
  result = da.getRelocatedValue(itemSize, &offset);
  return true;
}

// DWARFDebugRangeList::extract and getAbsoluteRanges in one pass.
Error DWARFUnit::extractRangeList(uint64_t offset,
                                  std::optional<SectionedAddress> baseAddr,
                                  DWARFAddressRangesVector &res) const {
  const DWARFObject &obj = Context->getDWARFObj();
  const uint8_t addressSize = FormParams.AddrSize;
  DWARFDataExtractor data(obj, obj.rangesSection, addressSize);
  if (!data.isValidOffset(offset))
    return Error(format("invalid range list offset 0x%" PRIx64, offset));
  const uint64_t baseSelection = computeTombstoneAddress(addressSize);
  const uint64_t tombstone = baseSelection - 1;
  for (;;) {
    uint64_t sectionIndex = UndefSection;
    uint64_t prevOffset = offset;
    uint64_t startAddress = data.getRelocatedAddress(&offset);
    uint64_t endAddress = data.getRelocatedAddress(&offset, &sectionIndex);
    if (offset != prevOffset + 2 * addressSize)
      return Error(
          format("invalid range list entry at offset 0x%" PRIx64, prevOffset));
    if (startAddress == 0 && endAddress == 0)
      return Error::success();
    if (startAddress == baseSelection) {
      baseAddr = SectionedAddress{endAddress, sectionIndex};
      continue;
    }
    if (startAddress == tombstone)
      continue;
    DWARFAddressRange e{startAddress, endAddress, sectionIndex};
    if (baseAddr) {
      if (baseAddr->Address == tombstone)
        continue;
      e.LowPC += baseAddr->Address;
      e.HighPC += baseAddr->Address;
      if (e.SectionIndex == UndefSection)
        e.SectionIndex = baseAddr->SectionIndex;
    }
    res.push_back(e);
  }
}

// DWARFListTableBase::findList on a table without a parsed header, and
// DWARFDebugRnglist::getAbsoluteRanges in one pass.
Error DWARFUnit::extractRnglist(uint64_t offset,
                                std::optional<SectionedAddress> baseAddr,
                                DWARFAddressRangesVector &res) const {
  const DWARFObject &obj = Context->getDWARFObj();
  DWARFDataExtractor data(obj, obj.rnglistsSection, FormParams.AddrSize);
  if (offset >= data.size())
    return Error(format("invalid range list offset 0x%" PRIx64, offset));
  static const char *const names[] = {
      "DW_RLE_end_of_list",   "DW_RLE_base_addressx", "DW_RLE_startx_endx",
      "DW_RLE_startx_length", "DW_RLE_offset_pair",   "DW_RLE_base_address",
      "DW_RLE_start_end",     "DW_RLE_start_length"};
  enum {
    end_of_list,
    base_addressx,
    startx_endx,
    startx_length,
    offset_pair,
    base_address,
    start_end,
    start_length
  };
  const uint64_t tombstone = computeTombstoneAddress(FormParams.AddrSize);
  auto addrx = [&](uint64_t index) {
    return getAddrOffsetSectionItem(index).value_or(SectionedAddress());
  };
  while (data.isValidOffset(offset)) {
    // RangeListEntry::extract
    const uint64_t entryOffset = offset;
    uint8_t encoding = data.getU8(&offset);
    DataError err;
    DWARFAddressRange e{0, 0, UndefSection};
    bool isRange = true;
    switch (encoding) {
    case end_of_list:
      return Error::success();
    case base_addressx: {
      uint64_t index = data.getULEB128(&offset, &err);
      baseAddr = getAddrOffsetSectionItem(index).value_or(
          SectionedAddress{index, UndefSection});
      isRange = false;
      break;
    }
    case base_address:
      e.LowPC = data.getRelocatedAddress(&offset, &e.SectionIndex, &err);
      baseAddr = SectionedAddress{e.LowPC, e.SectionIndex};
      isRange = false;
      break;
    case startx_endx:
    case startx_length: {
      SectionedAddress start = addrx(data.getULEB128(&offset, &err));
      uint64_t value = data.getULEB128(&offset, &err);
      e = {start.Address,
           encoding == startx_endx ? addrx(value).Address
                                   : start.Address + value,
           start.SectionIndex};
      break;
    }
    case offset_pair:
      e.LowPC = data.getULEB128(&offset, &err);
      e.HighPC = data.getULEB128(&offset, &err);
      if (baseAddr) {
        isRange = e.LowPC != tombstone && baseAddr->Address != tombstone;
        e.LowPC += baseAddr->Address;
        e.HighPC += baseAddr->Address;
        e.SectionIndex = baseAddr->SectionIndex;
      }
      break;
    case start_end:
      e.LowPC = data.getRelocatedAddress(&offset, &e.SectionIndex, &err);
      e.HighPC = data.getRelocatedAddress(&offset, nullptr, &err);
      break;
    case start_length:
      e.LowPC = data.getRelocatedAddress(&offset, &e.SectionIndex, &err);
      e.HighPC = e.LowPC + data.getULEB128(&offset, &err);
      break;
    default:
      return Error(format("unknown rnglists encoding 0x%" PRIx32
                          " at offset 0x%" PRIx64,
                          uint32_t(encoding), entryOffset));
    }
    if (err)
      return Error(format("read past end of table when reading %s encoding at "
                          "offset 0x%" PRIx64,
                          names[encoding], entryOffset));
    if (!isRange || e.LowPC == tombstone)
      continue;
    if ((encoding == start_end || encoding == start_length) && baseAddr &&
        e.SectionIndex == UndefSection)
      e.SectionIndex = baseAddr->SectionIndex;
    res.push_back(e);
  }
  return Error(format("no end of list marker detected at end of %s table "
                      "starting at offset 0x%" PRIx64,
                      ".debug_rnglists", uint64_t(0)));
}

Error DWARFUnit::collectAddressRanges(DWARFAddressRangesVector &ranges) {
  DWARFDie unitDie = getUnitDIE();
  if (!unitDie)
    return Error("No unit DIE");

  std::optional<DWARFFormValue> low = unitDie.find(DW_AT_low_pc);
  std::optional<SectionedAddress> lowPC = toSectionedAddress(low);
  if (lowPC && lowPC->Address != computeTombstoneAddress(FormParams.AddrSize)) {
    std::optional<DWARFFormValue> high = unitDie.find(DW_AT_high_pc);
    std::optional<uint64_t> highPC;
    if (std::optional<SectionedAddress> address = toSectionedAddress(high))
      highPC = address->Address;
    else if (high && (highPC = high->getAsUnsignedConstant()))
      *highPC += lowPC->Address;
    if (highPC) {
      ranges.push_back({lowPC->Address, *highPC, lowPC->SectionIndex});
      return Error::success();
    }
  }

  std::optional<DWARFFormValue> value = unitDie.find(DW_AT_ranges);
  if (!value)
    return Error::success();
  // LLVM dereferences an empty optional for a form of another class, which
  // reads the form.
  uint64_t offset = value->getAsSectionOffset().value_or(value->Form);
  // DWARF v5 describes address ranges in .debug_rnglists.
  const bool isV5 = FormParams.Version >= 5;
  const DWARFObject &obj = Context->getDWARFObj();
  const unsigned offsetSize = FormParams.getDwarfOffsetByteSize();
  if (value->Form == DW_FORM_rnglistx) {
    // getRnglistOffset: an offset entry past the end reads as 0.
    uint64_t entry = RangeSectionBase + uint32_t(offsetSize * uint32_t(offset));
    offset = RangeSectionBase +
             DWARFDataExtractor(
                        obj, isV5 ? obj.rnglistsSection : obj.rangesSection, 0)
                        .getUnsigned(&entry, offsetSize);
  }
  // getBaseAddress
  if (!low)
    lowPC = toSectionedAddress(unitDie.find(DW_AT_entry_pc));
  Error e = isV5 ? extractRnglist(offset, lowPC, ranges)
                 : extractRangeList(RangeSectionBase + offset, lowPC, ranges);
  if (e)
    e.msg = "decoding address ranges: " + e.msg;
  return e;
}

//===----------------------------------------------------------------------===//
// DWARFDie
//===----------------------------------------------------------------------===//

std::optional<DWARFFormValue> DWARFDie::find(Attribute attr) const {
  if (!AbbrevDecl)
    return std::nullopt;
  DWARFDataExtractor debugInfoData = U->getDebugInfoExtractor();
  uint64_t offset = Offset + AbbrevDecl->CodeByteSize;
  for (const DWARFAbbreviationDeclaration::AttributeSpec &spec :
       AbbrevDecl->AttributeSpecs) {
    if (spec.Attr != attr) {
      DWARFFormValue::skipValue(spec.Form, debugInfoData, &offset,
                                U->FormParams);
      continue;
    }
    DWARFFormValue value(spec.Form);
    value.sval = spec.ImplicitConst;
    if (value.extractValue(debugInfoData, &offset, U->FormParams, U->Context,
                           U))
      return value;
    break;
  }
  return std::nullopt;
}

//===----------------------------------------------------------------------===//
// DWARFDebugLine
//===----------------------------------------------------------------------===//

bool DWARFDebugLine::LineTable::hasFileAtIndex(uint64_t fileIndex) const {
  if (FormParams.Version >= 5)
    return fileIndex < FileNames.size();
  return fileIndex != 0 && fileIndex <= FileNames.size();
}

static Error
parseV2DirFileTables(const DWARFDataExtractor &debugLineData,
                     uint64_t *offsetPtr,
                     std::vector<DWARFFormValue> &includeDirectories,
                     std::vector<DWARFDebugLine::FileNameEntry> &fileNames) {
  DataError err;
  for (;;) {
    StringRef s = debugLineData.getCStrRef(offsetPtr, &err);
    if (err)
      return Error("include directories table was not null "
                   "terminated before the end of the prologue");
    if (s.empty())
      break;
    includeDirectories.push_back(s.data());
  }
  for (;;) {
    StringRef name = debugLineData.getCStrRef(offsetPtr, &err);
    if (!err && name.empty())
      return Error::success();
    uint64_t dirIdx = debugLineData.getULEB128(offsetPtr, &err);
    debugLineData.getULEB128(offsetPtr, &err); // modification time
    debugLineData.getULEB128(offsetPtr, &err); // length
    if (err)
      return Error("file names table was not null terminated before "
                   "the end of the prologue");
    fileNames.push_back({name.data(), dirIdx});
  }
}

namespace {
enum LineNumberEntryFormat : uint32_t {
  DW_LNCT_path = 0x01,
  DW_LNCT_directory_index = 0x02,
  DW_LNCT_MD5 = 0x05,
};
struct ContentDescriptor {
  uint32_t Type;
  Form Form;
};
} // namespace

static Error parseV5EntryFormat(const DWARFDataExtractor &debugLineData,
                                uint64_t *offsetPtr,
                                std::vector<ContentDescriptor> &descriptors) {
  DataError err;
  int formatCount = debugLineData.getU8(offsetPtr, &err);
  bool hasPath = false;
  for (int i = 0; i != formatCount && !err; ++i) {
    ContentDescriptor descriptor;
    descriptor.Type = debugLineData.getULEB128(offsetPtr, &err);
    descriptor.Form = Form(debugLineData.getULEB128(offsetPtr, &err));
    if (descriptor.Type == DW_LNCT_path)
      hasPath = true;
    descriptors.push_back(descriptor);
  }
  if (err)
    return Error("failed to parse entry content descriptors: " + err.message());
  if (!hasPath)
    return Error("failed to parse entry content descriptions"
                 " because no path was found");
  return Error::success();
}

static Error
parseV5DirFileTables(const DWARFDataExtractor &debugLineData,
                     uint64_t *offsetPtr, const FormParams &formParams,
                     const DWARFContext &ctx, const DWARFUnit *u,
                     std::vector<DWARFFormValue> &includeDirectories,
                     std::vector<DWARFDebugLine::FileNameEntry> &fileNames) {
  std::vector<ContentDescriptor> dirDescriptors;
  if (Error e = parseV5EntryFormat(debugLineData, offsetPtr, dirDescriptors))
    return e;
  uint64_t dirEntryCount = debugLineData.getULEB128(offsetPtr);
  for (uint64_t i = 0; i != dirEntryCount; ++i) {
    for (ContentDescriptor descriptor : dirDescriptors) {
      DWARFFormValue value(descriptor.Form);
      if (descriptor.Type == DW_LNCT_path) {
        if (!value.extractValue(debugLineData, offsetPtr, formParams, &ctx, u))
          return Error("failed to parse directory entry because "
                       "extracting the form value failed");
        includeDirectories.push_back(value);
      } else if (!DWARFFormValue::skipValue(descriptor.Form, debugLineData,
                                            offsetPtr, formParams)) {
        return Error("failed to parse directory entry because "
                     "skipping the form value failed");
      }
    }
  }

  std::vector<ContentDescriptor> fileDescriptors;
  if (Error e = parseV5EntryFormat(debugLineData, offsetPtr, fileDescriptors))
    return e;
  uint64_t fileEntryCount = debugLineData.getULEB128(offsetPtr);
  for (uint64_t i = 0; i != fileEntryCount; ++i) {
    DWARFDebugLine::FileNameEntry fileEntry;
    for (ContentDescriptor descriptor : fileDescriptors) {
      DWARFFormValue value(descriptor.Form);
      if (!value.extractValue(debugLineData, offsetPtr, formParams, &ctx, u))
        return Error("failed to parse file entry because "
                     "extracting the form value failed");
      switch (descriptor.Type) {
      case DW_LNCT_path:
        fileEntry.Name = value;
        break;
      case DW_LNCT_directory_index:
        fileEntry.DirIdx = value.getAsUnsignedConstant().value_or(0);
        break;
      case DW_LNCT_MD5:
        // getAsBlock() must give 16 bytes; `data` is set for block forms.
        if (!value.data || value.uval != 16)
          return Error(
              "failed to parse file entry because the MD5 hash is invalid");
        break;
      default:
        break;
      }
    }
    fileNames.push_back(fileEntry);
  }
  return Error::success();
}

static void report(Diags &diags, std::string msg) {
  diags.push_back({Diag::Report, std::move(msg)});
}

Error DWARFDebugLine::LineTable::parsePrologue(DWARFDataExtractor debugLineData,
                                               uint64_t *offsetPtr,
                                               const DWARFContext &ctx,
                                               const DWARFUnit *u,
                                               Diags &recoverable) {
  uint64_t offset = *offsetPtr;
  const std::string prefix =
      format("parsing line table prologue at offset 0x%8.8" PRIx64, offset);
  DataError err;
  std::tie(TotalLength, FormParams.Format) =
      debugLineData.getInitialLength(&offset, &err);
  debugLineData = DWARFDataExtractor(debugLineData, offset + TotalLength);
  const uint16_t version = debugLineData.getU16(&offset, &err);
  FormParams.Version = version;
  if (!err && !(version >= 2 && version <= 6))
    return Error(prefix + ": unsupported version " + std::to_string(version));

  if (version >= 5) {
    const uint8_t addrSize = debugLineData.getU8(&offset, &err);
    const uint8_t dataAddrSize = debugLineData.getAddressSize();
    FormParams.AddrSize = addrSize;
    if (!err && dataAddrSize == 0 && addrSize != 4 && addrSize != 8)
      report(recoverable,
             prefix + ": invalid address size " + std::to_string(addrSize));
    else if (!err && dataAddrSize != 0 && dataAddrSize != addrSize)
      report(recoverable,
             prefix + ": address size " + std::to_string(addrSize) +
                 " doesn't match architecture address size " +
                 std::to_string(dataAddrSize));
    debugLineData.getU8(&offset, &err); // segment_selector_size
  }

  const uint64_t prologueLength = debugLineData.getRelocatedValue(
      FormParams.getDwarfOffsetByteSize(), &offset, nullptr, &err);
  const uint64_t endPrologueOffset = prologueLength + offset;
  debugLineData = DWARFDataExtractor(debugLineData, endPrologueOffset);
  MinInstLength = debugLineData.getU8(&offset, &err);
  if (version >= 4)
    MaxOpsPerInst = debugLineData.getU8(&offset, &err);
  debugLineData.getU8(&offset, &err); // default_is_stmt
  LineBase = debugLineData.getU8(&offset, &err);
  LineRange = debugLineData.getU8(&offset, &err);
  OpcodeBase = debugLineData.getU8(&offset, &err);
  if (!err && OpcodeBase == 0)
    report(recoverable, prefix + " found opcode base of 0. Assuming no "
                                 "standard opcodes");
  for (uint32_t i = 1; i < OpcodeBase; ++i)
    StandardOpcodeLengths.push_back(debugLineData.getU8(&offset, &err));
  if (err)
    return Error(prefix + ": " + err.message());

  Error e = version >= 5
                ? parseV5DirFileTables(debugLineData, &offset, FormParams, ctx,
                                       u, IncludeDirectories, FileNames)
                : parseV2DirFileTables(debugLineData, &offset,
                                       IncludeDirectories, FileNames);
  if (e)
    report(recoverable,
           format("parsing line table prologue at 0x%8.8" PRIx64
                  " found an invalid directory or file table description at"
                  " 0x%8.8" PRIx64 "\n",
                  *offsetPtr, offset) +
               e.msg);
  else if (offset != endPrologueOffset)
    report(recoverable,
           format("unknown data in line table prologue at offset 0x%8.8" PRIx64
                  ": parsing ended (at offset 0x%8.8" PRIx64
                  ") before reaching the prologue end at offset 0x%8.8" PRIx64,
                  *offsetPtr, offset, endPrologueOffset));
  *offsetPtr = endPrologueOffset;
  return Error::success();
}

Error DWARFDebugLine::LineTable::parse(const DWARFDataExtractor &debugLineData,
                                       uint64_t offset, const DWARFContext &ctx,
                                       const DWARFUnit *u, Diags &recoverable) {
  enum {
    DW_LNS_copy = 1,
    DW_LNS_advance_pc,
    DW_LNS_advance_line,
    DW_LNS_set_file,
    DW_LNS_set_column,
    DW_LNS_negate_stmt,
    DW_LNS_set_basic_block,
    DW_LNS_const_add_pc,
    DW_LNS_fixed_advance_pc,
    DW_LNS_set_prologue_end,
    DW_LNS_set_epilogue_begin,
    DW_LNS_set_isa,
    DW_LNE_end_sequence = 1,
    DW_LNE_set_address,
    DW_LNE_define_file,
    DW_LNE_set_discriminator,
  };
  const uint64_t debugLineOffset = offset;
  if (Error e = parsePrologue(debugLineData, &offset, ctx, u, recoverable))
    return e;

  uint64_t programLength =
      TotalLength + getUnitLengthFieldByteSize(FormParams.Format);
  if (!debugLineData.isValidOffsetForDataOfSize(debugLineOffset,
                                                programLength)) {
    uint64_t bytesRemaining = debugLineData.size() - debugLineOffset;
    report(recoverable, format("line table program with offset 0x%8.8" PRIx64
                               " has length 0x%8.8" PRIx64
                               " but only 0x%8.8" PRIx64
                               " bytes are available",
                               debugLineOffset, programLength, bytesRemaining));
    programLength = bytesRemaining;
  }

  const uint64_t endOffset = debugLineOffset + programLength;
  DWARFDataExtractor tableData(debugLineData, endOffset);
  if (tableData.getAddressSize() == 0)
    tableData.setAddressSize(FormParams.AddrSize);

  // The state machine: DWARFDebugLine::ParsingState.
  Row row;
  Sequence sequence;
  bool inSequence = false, tombstonedAddress = false;
  bool reportAdvanceAddrProblem = true, reportBadLineRange = true;
  uint8_t opcode;
  uint64_t opcodeOffset;

  auto emitRow = [&] {
    if (tombstonedAddress)
      return;
    if (!inSequence) {
      inSequence = true;
      sequence.LowPC = row.Address.Address;
      sequence.FirstRowIndex = Rows.size();
    }
    Rows.push_back(row);
    if (!row.EndSequence)
      return;
    sequence.HighPC = row.Address.Address;
    sequence.LastRowIndex = Rows.size();
    sequence.SectionIndex = row.Address.SectionIndex;
    if (sequence.LowPC < sequence.HighPC)
      Sequences.push_back(sequence);
  };
  auto reportOpcode = [&](const std::string &problem) {
    static const char *const names[] = {
        "DW_LNS_extended_op",      "DW_LNS_copy",
        "DW_LNS_advance_pc",       "DW_LNS_advance_line",
        "DW_LNS_set_file",         "DW_LNS_set_column",
        "DW_LNS_negate_stmt",      "DW_LNS_set_basic_block",
        "DW_LNS_const_add_pc",     "DW_LNS_fixed_advance_pc",
        "DW_LNS_set_prologue_end", "DW_LNS_set_epilogue_begin",
        "DW_LNS_set_isa"};
    report(recoverable,
           format("line table program at offset 0x%8.8" PRIx64
                  " contains a %s opcode at offset 0x%8.8" PRIx64
                  ", but the prologue ",
                  debugLineOffset,
                  opcode >= OpcodeBase          ? "special"
                  : opcode < std::size(names) ? names[opcode]
                                              : "(null)",
                  opcodeOffset) +
               problem);
  };
  auto advanceAddrOpIndex = [&](uint64_t operationAdvance) {
    if (reportAdvanceAddrProblem) {
      reportAdvanceAddrProblem = false;
      if (FormParams.Version >= 4 && MaxOpsPerInst == 0)
        reportOpcode("maximum_operations_per_instruction value is 0, which is "
                     "invalid. Assuming a value of 1 instead");
      if (MaxOpsPerInst > 1)
        reportOpcode("maximum_operations_per_instruction value is " +
                     std::to_string(int8_t(MaxOpsPerInst)) +
                     ", which is experimentally supported, so line number "
                     "information may be incorrect");
      if (MinInstLength == 0)
        reportOpcode("minimum_instruction_length value is 0, which prevents "
                     "any address advancing");
    }
    uint8_t maxOpsPerInst = std::max(MaxOpsPerInst, uint8_t(1));
    row.Address.Address +=
        ((row.OpIndex + operationAdvance) / maxOpsPerInst) * MinInstLength;
    row.OpIndex = (row.OpIndex + operationAdvance) % maxOpsPerInst;
  };
  // Returns the adjusted opcode. As in LLVM, 8 stands for 255 even if the
  // opcode base makes it a special opcode.
  auto advanceForOpcode = [&] {
    if (reportBadLineRange && LineRange == 0) {
      reportBadLineRange = false;
      reportOpcode("line_range value is 0. The address and line will not be "
                   "adjusted");
    }
    uint8_t adjustedOpcode =
        (opcode == DW_LNS_const_add_pc ? 255 : opcode) - OpcodeBase;
    advanceAddrOpIndex(LineRange != 0 ? adjustedOpcode / LineRange : 0);
    return adjustedOpcode;
  };

  while (offset < endOffset) {
    DataError err;
    opcodeOffset = offset;
    opcode = tableData.getU8(&offset, &err);

    if (opcode == 0) {
      uint64_t len = tableData.getULEB128(&offset, &err);
      const uint64_t extOffset = offset;
      if (len == 0) {
        if (err)
          report(recoverable, err.message());
        continue;
      }

      switch (tableData.getU8(&offset, &err)) {
      case DW_LNE_end_sequence:
        row.EndSequence = true;
        emitRow();
        row = {};
        inSequence = false;
        break;

      case DW_LNE_set_address: {
        const uint8_t extractorAddressSize = tableData.getAddressSize();
        const uint64_t opcodeAddressSize = len - 1;
        if (extractorAddressSize != opcodeAddressSize &&
            extractorAddressSize != 0)
          report(recoverable,
                 format("mismatching address size at offset 0x%8.8" PRIx64
                        " expected 0x%2.2" PRIx8 " found 0x%2.2" PRIx64,
                        extOffset, extractorAddressSize, opcodeAddressSize));
        if (opcodeAddressSize != 1 && opcodeAddressSize != 2 &&
            opcodeAddressSize != 4 && opcodeAddressSize != 8) {
          report(recoverable,
                 format("address size 0x%2.2" PRIx64
                        " of DW_LNE_set_address opcode at offset 0x%8.8" PRIx64
                        " is unsupported",
                        opcodeAddressSize, extOffset));
          tableData.skip(&offset, opcodeAddressSize, &err);
        } else {
          row.Address.Address = tableData.getRelocatedValue(
              opcodeAddressSize, &offset, &row.Address.SectionIndex, &err);
          row.OpIndex = 0;
          tombstonedAddress =
              row.Address.Address == computeTombstoneAddress(opcodeAddressSize);
        }
        break;
      }

      case DW_LNE_define_file: {
        const char *name = tableData.getCStr(&offset, &err);
        uint64_t dirIdx = tableData.getULEB128(&offset, &err);
        tableData.getULEB128(&offset, &err); // modification time
        tableData.getULEB128(&offset, &err); // length
        FileNames.push_back({name, dirIdx});
        break;
      }

      case DW_LNE_set_discriminator:
        tableData.getULEB128(&offset, &err);
        break;

      default:
        tableData.skip(&offset, len - 1, &err);
        break;
      }
      if (err)
        report(recoverable, err.message());
      else if (offset != extOffset + len)
        report(recoverable,
               format("unexpected line op length at offset 0x%8.8" PRIx64
                      " expected 0x%2.2" PRIx64 " found 0x%2.2" PRIx64,
                      extOffset, len, offset - extOffset));
      offset = extOffset + len;
      continue;
    }

    if (opcode >= OpcodeBase) {
      uint8_t adjustedOpcode = advanceForOpcode();
      if (LineRange != 0)
        row.Line += LineBase + adjustedOpcode % LineRange;
      emitRow();
      continue;
    }

    switch (opcode) {
    case DW_LNS_copy:
      emitRow();
      break;
    case DW_LNS_advance_pc: {
      uint64_t operand = tableData.getULEB128(&offset, &err);
      if (!err)
        advanceAddrOpIndex(operand);
      break;
    }
    case DW_LNS_advance_line:
      row.Line += tableData.getSLEB128(&offset, &err);
      break;
    case DW_LNS_set_file:
      row.File = tableData.getULEB128(&offset, &err);
      break;
    case DW_LNS_const_add_pc:
      advanceForOpcode();
      break;
    case DW_LNS_fixed_advance_pc:
      row.Address.Address +=
          uint16_t(tableData.getRelocatedValue(2, &offset, nullptr, &err));
      row.OpIndex = 0;
      break;
    // State that lld does not read.
    case DW_LNS_negate_stmt:
    case DW_LNS_set_basic_block:
    case DW_LNS_set_prologue_end:
    case DW_LNS_set_epilogue_begin:
      break;
    case DW_LNS_set_column:
    case DW_LNS_set_isa:
      tableData.getULEB128(&offset, &err);
      break;
    default:
      // An unknown standard opcode: skip its operands.
      for (uint8_t i = StandardOpcodeLengths[opcode - 1]; i != 0 && !err; --i)
        tableData.getULEB128(&offset, &err);
      break;
    }
    if (err)
      return Error(err.message());
  }

  if (inSequence)
    report(recoverable,
           format("last sequence in debug line table at offset 0x%8.8" PRIx64
                  " is not terminated",
                  debugLineOffset));

  Rows.shrink_to_fit();
  std::stable_sort(Sequences.begin(), Sequences.end(),
                   [](const Sequence &l, const Sequence &r) {
                     return std::tie(l.SectionIndex, l.HighPC) <
                            std::tie(r.SectionIndex, r.HighPC);
                   });
  return Error::success();
}

const DWARFDebugLine::Row *
DWARFDebugLine::LineTable::lookupAddress(SectionedAddress address) const {
  // Search the sequences of the section, then those without a section.
  for (uint64_t section : {address.SectionIndex, UndefSection}) {
    const auto key = std::tie(section, address.Address);
    auto seq = std::partition_point(
        Sequences.begin(), Sequences.end(), [&](const Sequence &s) {
          return std::tie(s.SectionIndex, s.HighPC) <= key;
        });
    if (seq == Sequences.end() || seq->SectionIndex != section ||
        address.Address < seq->LowPC)
      continue;
    return &*std::partition_point(Rows.begin() + seq->FirstRowIndex + 1,
                                  Rows.begin() + seq->LastRowIndex - 1,
                                  [&](const Row &r) {
                                    return std::tie(r.Address.SectionIndex,
                                                    r.Address.Address) <= key;
                                  }) -
           1;
  }
  return nullptr;
}

// sys::path::is_absolute in posix style, or in windows style, which needs a
// root name before the separator: a network name, "C:" or a component "...:".
static bool isAbsolute(StringRef p, bool windows) {
  auto sep = [&](char c) { return c == '/' || (windows && c == '\\'); };
  if (p.size() > 2 && sep(p[0]) && p[1] == p[0] && !sep(p[2]))
    return p.find_first_of(windows ? "\\/" : "/", 2) != StringRef::npos;
  if (!windows)
    return p.starts_with('/');
  size_t i = p.size() >= 2 && isalpha(uint8_t(p[0])) && p[1] == ':'
                 ? 2
                 : p.find_first_of("\\/");
  return i != 0 && i < p.size() && p[i - 1] == ':' && sep(p[i]);
}

// The file name is FileLineInfoKind::AbsoluteFilePath without a compilation
// directory.
std::optional<DILineInfo>
DWARFDebugLine::LineTable::getLineInfo(uint64_t fileIndex,
                                       uint32_t line) const {
  if (!hasFileAtIndex(fileIndex))
    return std::nullopt;
  const bool isV5 = FormParams.Version >= 5;
  const FileNameEntry &entry = FileNames[isV5 ? fileIndex : fileIndex - 1];
  const char *e = entry.Name.getAsCString();
  if (!e)
    return std::nullopt;
  StringRef fileName = e;
  if (isAbsolute(fileName, false) || isAbsolute(fileName, true))
    return DILineInfo{fileName.str(), line};
  // sys::path::append of the include directory and the name, posix style.
  uint64_t dirIdx = isV5 ? entry.DirIdx : entry.DirIdx - 1;
  std::string path = dirIdx < IncludeDirectories.size()
                         ? toString(IncludeDirectories[dirIdx], "")
                         : "";
  if (!path.empty() && path.back() == '/')
    fileName = fileName.substr(fileName.find_first_not_of('/'));
  else if (!path.empty() && !fileName.starts_with('/'))
    path += '/';
  path.append(fileName.data(), fileName.size());
  return DILineInfo{path, line};
}

//===----------------------------------------------------------------------===//
// DWARFContext
//===----------------------------------------------------------------------===//

ArrayRef<DWARFUnit *> DWARFContext::compile_units() {
  // As long as no unit was found, LLVM parses again and warns again.
  if (NormalUnits.empty()) {
    // DWARFUnitVector::addUnitsImpl: a header that fails to parse ends the
    // section.
    DWARFDataExtractor data(DObj, DObj.infoSection, 0);
    uint64_t offset = 0;
    while (data.isValidOffset(offset)) {
      DWARFUnit u;
      u.Context = this;
      u.Offset = offset;
      if (Error e = u.extract(data)) {
        warn(std::move(e.msg));
        break;
      }
      NormalUnits.push_back(u);
      if (u.getNextUnitOffset() <= offset)
        break;
      offset = u.getNextUnitOffset();
    }
    for (DWARFUnit &u : NormalUnits)
      if (!u.isTypeUnit())
        CompileUnits.push_back(&u);
  }
  return {CompileUnits.data, CompileUnits.size};
}

const DWARFAbbreviationDeclarationSet *
DWARFContext::getAbbreviationDeclarationSet(uint64_t offset,
                                            FormParams params) {
  auto [it, inserted] = AbbrDeclSets.try_emplace(
      {offset, params.Version, params.AddrSize, params.Format});
  if (inserted && offset < DObj.abbrevSection.size()) {
    auto *set = make<DWARFAbbreviationDeclarationSet>();
    if (set->extract(DWARFDataExtractor(DObj.abbrevSection), offset, params))
      it->second = set;
  }
  return it->second;
}

const DWARFDebugLine::LineTable *DWARFContext::getLineTableForUnit(DWARFUnit *u,
                                                                   Error &err) {
  err = Error::success();
  DWARFDie unitDie = u->getUnitDIE();
  if (!unitDie)
    return nullptr;
  std::optional<uint64_t> offset =
      toSectionOffset(unitDie.find(DW_AT_stmt_list));
  if (!offset || *offset >= DObj.lineSection.Data.size())
    return nullptr;
  auto [it, inserted] = LineTables.try_emplace(*offset);
  if (inserted) {
    DWARFDataExtractor data(DObj, DObj.lineSection, u->FormParams.AddrSize);
    if ((err = it->second.parse(data, *offset, *this, u, diags)))
      return nullptr;
  }
  return &it->second;
}

//===----------------------------------------------------------------------===//
// .gdb_index readers
//===----------------------------------------------------------------------===//

ArenaVec<CuEntry> elf::readCuList(DWARFContext &dwarf) {
  ArenaVec<CuEntry> ret;
  for (DWARFUnit *cu : dwarf.compile_units())
    ret.push_back({cu->Offset, cu->Length + 4});
  return ret;
}

Error elf::readAddressAreas(DWARFContext &dwarf,
                            ArenaVec<AddressEntry> &areas) {
  uint32_t cuIdx = 0;
  DWARFAddressRangesVector ranges;
  for (DWARFUnit *cu : dwarf.compile_units()) {
    Error e = cu->tryExtractDIEsIfNeeded(false);
    ranges.size = 0;
    if (!e)
      e = cu->collectAddressRanges(ranges);
    if (e) {
      areas.size = 0;
      return e;
    }
    for (const DWARFAddressRange &r : ranges)
      if (r.SectionIndex != UndefSection && r.LowPC != r.HighPC)
        areas.push_back({r.SectionIndex, r.LowPC, r.HighPC, cuIdx});
    ++cuIdx;
  }
  return Error::success();
}

//===----------------------------------------------------------------------===//
// .debug_gnu_pubnames and .debug_gnu_pubtypes
//===----------------------------------------------------------------------===//

void elf::parsePubTable(const DWARFDataExtractor &data,
                        ArenaVec<PubTableEntry> &entries, Diags &recoverable) {
  uint64_t offset = 0;
  while (data.isValidOffset(offset)) {
    const std::string prefix =
        format("name lookup table at offset 0x%" PRIx64, offset);
    uint64_t pos = offset;
    DataError err;
    auto [length, dwarfFormat] = data.getInitialLength(&pos, &err);
    if (err) {
      report(recoverable, prefix + " parsing failed: " + err.message());
      return;
    }

    offset = pos + length;
    DWARFDataExtractor setData(data, offset);
    const unsigned offsetSize = getDwarfOffsetByteSize(dwarfFormat);
    setData.getU16(&pos, &err); // version
    const uint64_t cuOffset =
        setData.getRelocatedValue(offsetSize, &pos, nullptr, &err);
    setData.getUnsigned(&pos, offsetSize, &err); // the unit's size
    if (err) {
      report(recoverable,
             prefix + " does not have a complete header: " + err.message());
      continue;
    }

    while (setData.getUnsigned(&pos, offsetSize, &err) != 0) {
      uint8_t descriptor = setData.getU8(&pos, &err) & 0xf0;
      StringRef name = setData.getCStrRef(&pos, &err);
      if (!err)
        entries.push_back({name, cuOffset, 0, descriptor});
    }
    if (err)
      report(recoverable, prefix + " parsing failed: " + err.message());
    else if (pos != offset)
      report(recoverable,
             prefix + format(" has a terminator at offset 0x%" PRIx64
                             " before the expected end at 0x%" PRIx64,
                             pos - offsetSize, offset - offsetSize));
  }
}

//===----------------------------------------------------------------------===//
// DWARFDebugNames
//===----------------------------------------------------------------------===//

Error DWARFDebugNames::Header::extract(const DWARFDataExtractor &as,
                                       uint64_t *offset) {
  const std::string prefix =
      format("parsing .debug_names header at 0x%" PRIx64 ": ", *offset);
  DataError err;
  std::tie(UnitLength, Format) = as.getInitialLength(offset, &err);
  Version = as.getU16(offset, &err);
  as.getU16(offset, &err); // padding
  CompUnitCount = as.getU32(offset, &err);
  LocalTypeUnitCount = as.getU32(offset, &err);
  ForeignTypeUnitCount = as.getU32(offset, &err);
  BucketCount = as.getU32(offset, &err);
  NameCount = as.getU32(offset, &err);
  AbbrevTableSize = as.getU32(offset, &err);
  AugmentationStringSize = alignTo(uint64_t(as.getU32(offset, &err)), 4);
  if (err)
    return Error(prefix + err.message());
  if (!as.isValidOffsetForDataOfSize(*offset, AugmentationStringSize))
    return Error(prefix + "cannot read header augmentation");
  AugmentationString = as.getData().substr(*offset, AugmentationStringSize);
  *offset += AugmentationStringSize;
  return Error::success();
}

DWARFDebugNames::DWARFDebugNamesOffsets
dwarf::findDebugNamesOffsets(uint64_t endOfHeaderOffset,
                             const DWARFDebugNames::Header &hdr) {
  uint64_t dwarfSize = getDwarfOffsetByteSize(hdr.Format);
  DWARFDebugNames::DWARFDebugNamesOffsets ret;
  ret.CUsBase = endOfHeaderOffset;
  ret.BucketsBase = ret.CUsBase + hdr.CompUnitCount * dwarfSize +
                    hdr.LocalTypeUnitCount * dwarfSize +
                    hdr.ForeignTypeUnitCount * 8;
  ret.HashesBase = ret.BucketsBase + hdr.BucketCount * 4;
  ret.StringOffsetsBase =
      ret.HashesBase + (hdr.BucketCount > 0 ? hdr.NameCount * 4 : 0);
  ret.EntryOffsetsBase = ret.StringOffsetsBase + hdr.NameCount * dwarfSize;
  ret.EntriesBase =
      ret.EntryOffsetsBase + hdr.NameCount * dwarfSize + hdr.AbbrevTableSize;
  return ret;
}

Error DWARFDebugNames::NameIndex::extract(const DWARFDataExtractor &as) {
  uint64_t endOfHeaderOffset = Base;
  if (Error e = Hdr.extract(as, &endOfHeaderOffset))
    return e;

  const unsigned sectionOffsetSize = getDwarfOffsetByteSize(Hdr.Format);
  Offsets = findDebugNamesOffsets(endOfHeaderOffset, Hdr);
  uint64_t offset =
      Offsets.EntryOffsetsBase + Hdr.NameCount * sectionOffsetSize;
  if (!as.isValidOffsetForDataOfSize(offset, Hdr.AbbrevTableSize))
    return Error("Section too small: cannot read abbreviations.");
  Offsets.EntriesBase = offset + Hdr.AbbrevTableSize;

  for (;;) {
    // extractAbbrev
    if (offset >= Offsets.EntriesBase)
      return Error("Incorrectly terminated abbreviation table.");
    Abbrev abbr;
    abbr.Code = as.getULEB128(&offset);
    if (abbr.Code == 0)
      return Error::success();
    abbr.Tag = Tag(uint32_t(as.getULEB128(&offset)));
    // extractAttributeEncodings
    ArenaVec<AttributeEncoding> attrs;
    for (;;) {
      if (offset >= Offsets.EntriesBase)
        return Error("Incorrectly terminated abbreviation table.");
      uint32_t index = as.getULEB128(&offset);
      Form form = Form(uint32_t(as.getULEB128(&offset)));
      if (index == 0 && form == 0)
        break;
      attrs.push_back({index, form});
    }
    abbr.Attributes = {attrs.data, attrs.size};
    if (!Abbrevs.try_emplace(abbr.Code, abbr).second)
      return Error("Duplicate abbreviation code.");
  }
}

Error DWARFDebugNames::extract(const DWARFDataExtractor &as,
                               SmallVector<NameIndex, 0> &indices) {
  uint64_t offset = 0;
  while (as.isValidOffset(offset)) {
    NameIndex next;
    next.Base = offset;
    if (Error e = next.extract(as))
      return e;
    offset += getUnitLengthFieldByteSize(next.Hdr.Format) + next.Hdr.UnitLength;
    indices.push_back(std::move(next));
  }
  return Error::success();
}

//===----------------------------------------------------------------------===//
// DWARFCache
//===----------------------------------------------------------------------===//

DWARFCache::DWARFCache(const DWARFObject &obj, Diags &diags)
    : dwarf(obj, diags) {
  for (DWARFUnit *cu : dwarf.compile_units()) {
    Error err;
    const DWARFDebugLine::LineTable *lt = dwarf.getLineTableForUnit(cu, err);
    if (err)
      report(diags, std::move(err.msg));
    if (!lt)
      continue;
    lineTables.push_back(lt);

    // Loop over variable records and insert them to variableLoc.
    cu->forEachDie([&](const DWARFDie &die) {
      if (!die.AbbrevDecl || die.AbbrevDecl->Tag != DW_TAG_variable)
        return;
      // Skip local variables: only non-local symbols can fail to link.
      if (!toUnsigned(die.find(DW_AT_external), 0))
        return;
      unsigned file = toUnsigned(die.find(DW_AT_decl_file), 0);
      if (!lt->hasFileAtIndex(file))
        return;
      unsigned line = toUnsigned(die.find(DW_AT_decl_line), 0);
      // The linkage name tells apart variables of different namespaces.
      StringRef name = toString(die.find(DW_AT_linkage_name),
                                toString(die.find(DW_AT_name), ""));
      if (!name.empty())
        variableLoc.insert({name, {lt, file, line}});
    });
  }
}

std::optional<DILineInfo> DWARFCache::getVariableLoc(StringRef name) {
  auto it = variableLoc.find(name);
  if (it == variableLoc.end())
    return std::nullopt;
  return it->second.lt->getLineInfo(it->second.file, it->second.line);
}

std::optional<DILineInfo> DWARFCache::getDILineInfo(uint64_t offset,
                                                    uint64_t sectionIndex) {
  for (const DWARFDebugLine::LineTable *lt : lineTables)
    if (const DWARFDebugLine::Row *row =
            lt->lookupAddress({offset, sectionIndex}))
      if (auto info = lt->getLineInfo(row->File, row->Line))
        return info;
  return std::nullopt;
}
