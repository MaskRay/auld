//===- DWARF.cpp ----------------------------------------------------------===//

// Ported from llvm/lib/DebugInfo/DWARF, llvm/lib/Support/DataExtractor.cpp and
// lld/Common/DWARF.cpp. Function names and message texts are LLVM's.

#include "DWARF.h"
#include "Support/LEB128.h"
#include <cctype>
#include <cinttypes>
#include <cstdarg>
#include <cstdio>
#include <tuple>

using namespace lld;

using namespace lld::elf;
using namespace lld::elf::dwarf;

__attribute__((format(printf, 1, 2))) static std::string format(const char *fmt,
                                                                ...) {
  char buf[512];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  if (n < int(sizeof(buf)))
    return std::string(buf, n);
  std::string s(n, '\0');
  va_start(ap, fmt);
  vsnprintf(s.data(), n + 1, fmt, ap);
  va_end(ap);
  return s;
}

// llvm::joinErrors, as llvm::toString prints the result.
static Error joinErrors(std::string a, const std::string &b) {
  return Error(std::move(a) + "\n" + b);
}

//===----------------------------------------------------------------------===//
// DataExtractor
//===----------------------------------------------------------------------===//

std::string DataError::message() const {
  switch (kind) {
  case None:
    return "";
  case UnexpectedEnd:
    return format(
        "unexpected end of data at offset 0x%zx while reading [0x%" PRIx64
        ", 0x%" PRIx64 ")",
        size_t(a), b, c);
  case BeyondEnd:
    return format("offset 0x%" PRIx64 " is beyond the end of data at 0x%zx", a,
                  size_t(b));
  case NoNullTerminator:
    return format("no null terminated string at offset 0x%" PRIx64, a);
  case BadLEB128:
    return format("unable to decode LEB128 at offset 0x%8.8" PRIx64 ": %s", a,
                  s);
  case ReservedLength:
    return format("unsupported reserved unit length of value 0x%8.8" PRIx64, a);
  }
  return "";
}

template <class T>
static T getLEB128(StringRef data, uint64_t *off, DataError *err,
                   T (*decode)(const uint8_t *, unsigned *, const uint8_t *,
                               const char **)) {
  if (err && *err)
    return 0;
  auto *begin = reinterpret_cast<const uint8_t *>(data.data());
  const char *error = nullptr;
  unsigned n = 0;
  T v = decode(begin + std::min<uint64_t>(*off, data.size()), &n,
               begin + data.size(), &error);
  if (LLVM_UNLIKELY(error)) {
    if (err)
      *err = {DataError::BadLEB128, *off, 0, 0, error};
    return 0;
  }
  *off += n;
  return v;
}

uint64_t DWARFDataExtractor::getULEB128(uint64_t *off, DataError *err) const {
  return getLEB128<uint64_t>(Data, off, err, decodeULEB128);
}

int64_t DWARFDataExtractor::getSLEB128(uint64_t *off, DataError *err) const {
  return getLEB128<int64_t>(Data, off, err, decodeSLEB128);
}

StringRef DWARFDataExtractor::getCStrRef(uint64_t *off, DataError *err) const {
  if (err && *err)
    return StringRef();
  uint64_t start = *off;
  size_t pos = Data.find('\0', start);
  if (pos != StringRef::npos) {
    *off = pos + 1;
    return StringRef(Data.data() + start, pos - start);
  }
  if (err)
    *err = {DataError::NoNullTerminator, start};
  return StringRef();
}

StringRef DWARFDataExtractor::getBytes(uint64_t *off, uint64_t length,
                                       DataError *err) const {
  if ((err && *err) || !prepareRead(*off, length, err))
    return StringRef();
  StringRef result = Data.substr(*off, length);
  *off += length;
  return result;
}

uint64_t DWARFDataExtractor::getRelocatedValue(uint32_t size, uint64_t *off,
                                               uint64_t *sectionIndex,
                                               DataError *err) const {
  if (sectionIndex)
    *sectionIndex = UndefSection;
  if (!Section)
    return getUnsigned(off, size, err);
  RelocAddrEntry e;
  bool found = Obj->find && Obj->find(Obj->ctx, *Section, *off, e);
  uint64_t locData = getUnsigned(off, size, err);
  if (!found || (err && *err))
    return locData;
  if (sectionIndex)
    *sectionIndex = e.SectionIndex;
  return e.AddLocData ? e.Value + locData : e.Value;
}

std::pair<uint64_t, DwarfFormat>
DWARFDataExtractor::getInitialLength(uint64_t *off, DataError *err) const {
  if (err && *err)
    return {0, DWARF32};
  Cursor c(*off);
  uint64_t length = getRelocatedValue(c, 4);
  DwarfFormat format = DWARF32;
  if (length == DW_LENGTH_DWARF64) {
    length = getRelocatedValue(c, 8);
    format = DWARF64;
  } else if (length >= DW_LENGTH_lo_reserved) {
    if (err)
      *err = {DataError::ReservedLength, length};
    return {0, DWARF32};
  }
  if (c) {
    *off = c.tell();
    return {length, format};
  }
  if (err)
    *err = c.Err;
  return {0, DWARF32};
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

DWARFFormValue DWARFFormValue::createFromSValue(dwarf::Form f, int64_t v) {
  DWARFFormValue r(f);
  r.sval = v;
  return r;
}

DWARFFormValue DWARFFormValue::createFromPValue(dwarf::Form f, const char *v) {
  DWARFFormValue r(f);
  r.cstr = v;
  return r;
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
  if (!ctx && cu)
    ctx = &cu->getContext();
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
    if (U && U->getVersion() > 3)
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

StringRef dwarf::toStringRef(const std::optional<DWARFFormValue> &v,
                             StringRef dflt) {
  if (v)
    if (const char *s = v->getAsCString())
      return s;
  return dflt;
}

//===----------------------------------------------------------------------===//
// DWARFAbbreviationDeclaration, DWARFDebugAbbrev
//===----------------------------------------------------------------------===//

namespace {
enum class ExtractState { Complete, MoreItems };
}

// DWARFAbbreviationDeclaration::extract. The specs go to `specs`; the
// declaration records where they start as an index for the caller to fix up.
static Error
extractAbbrevDecl(const DWARFDataExtractor &data, uint64_t *offsetPtr,
                  DWARFAbbreviationDeclaration &d,
                  ArenaVec<DWARFAbbreviationDeclaration::AttributeSpec> &specs,
                  ExtractState &state) {
  const uint64_t offset = *offsetPtr;
  DataError err;
  d.Code = data.getULEB128(offsetPtr, &err);
  if (err)
    return Error(err.message());
  state = ExtractState::Complete;
  if (d.Code == 0)
    return Error::success();
  d.CodeByteSize = *offsetPtr - offset;
  d.Tag = Tag(data.getULEB128(offsetPtr, &err));
  if (err)
    return Error(err.message());
  if (d.Tag == DW_TAG_null)
    return Error("abbreviation declaration requires a non-null tag");
  uint8_t childrenByte = data.getU8(offsetPtr, &err);
  if (err)
    return Error(err.message());
  d.HasChildren = childrenByte == 1;
  d.HasFixedAttributeSize = true;
  d.FixedAttributeSize = {};
  d.AttributeSpecs =
      reinterpret_cast<DWARFAbbreviationDeclaration::AttributeSpec *>(
          uintptr_t(specs.size));
  d.NumAttributeSpecs = 0;

  while (data.isValidOffset(*offsetPtr)) {
    auto a = Attribute(data.getULEB128(offsetPtr, &err));
    if (err)
      return Error(err.message());
    auto f = Form(data.getULEB128(offsetPtr, &err));
    if (err)
      return Error(err.message());
    if (!a && !f) {
      state = ExtractState::MoreItems;
      return Error::success();
    }
    if (!a || !f)
      return Error(
          "malformed abbreviation declaration attribute. Either the attribute "
          "or the form is zero while the other is not");
    DWARFAbbreviationDeclaration::AttributeSpec spec{a, f, false, false, 0, 0};
    if (f == DW_FORM_implicit_const) {
      spec.IsImplicitConst = true;
      spec.ImplicitConst = data.getSLEB128(offsetPtr);
    } else {
      DWARFAbbreviationDeclaration::FixedSizeInfo &fixed = d.FixedAttributeSize;
      switch (f) {
      case DW_FORM_addr:
        ++fixed.NumAddrs;
        break;
      case DW_FORM_ref_addr:
        ++fixed.NumRefAddrs;
        break;
      case DW_FORM_strp:
      case DW_FORM_GNU_ref_alt:
      case DW_FORM_GNU_strp_alt:
      case DW_FORM_line_strp:
      case DW_FORM_sec_offset:
      case DW_FORM_strp_sup:
        ++fixed.NumDwarfOffsets;
        break;
      default:
        if (std::optional<uint8_t> byteSize =
                getFixedFormByteSize(f, FormParams())) {
          spec.HasByteSize = true;
          spec.ByteSize = *byteSize;
          fixed.NumBytes += *byteSize;
        } else {
          d.HasFixedAttributeSize = false;
        }
        break;
      }
    }
    specs.push_back(spec);
    ++d.NumAttributeSpecs;
  }
  return Error(
      "abbreviation declaration attribute list was not terminated with a null "
      "entry");
}

Error DWARFAbbreviationDeclarationSet::extract(const DWARFDataExtractor &data,
                                               uint64_t *offsetPtr) {
  Offset = *offsetPtr;
  FirstAbbrCode = 0;
  Decls = {};
  ArenaVec<DWARFAbbreviationDeclaration::AttributeSpec> specs;
  uint32_t prevAbbrCode = 0;
  for (;;) {
    DWARFAbbreviationDeclaration d;
    ExtractState state;
    if (Error e = extractAbbrevDecl(data, offsetPtr, d, specs, state)) {
      Decls = {};
      return e;
    }
    if (state == ExtractState::Complete)
      break;
    if (FirstAbbrCode == 0)
      FirstAbbrCode = d.Code;
    else if (prevAbbrCode + 1 != d.Code)
      FirstAbbrCode = UINT32_MAX;
    prevAbbrCode = d.Code;
    Decls.push_back(d);
  }
  for (DWARFAbbreviationDeclaration &d : Decls)
    d.AttributeSpecs =
        specs.data + reinterpret_cast<uintptr_t>(d.AttributeSpecs);
  return Error::success();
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

const DWARFAbbreviationDeclarationSet *
DWARFDebugAbbrev::getAbbreviationDeclarationSet(uint64_t cuAbbrOffset) {
  DWARFAbbreviationDeclarationSet **pos =
      std::lower_bound(AbbrDeclSets.begin(), AbbrDeclSets.end(), cuAbbrOffset,
                       [](const DWARFAbbreviationDeclarationSet *s,
                          uint64_t o) { return s->Offset < o; });
  if (pos != AbbrDeclSets.end() && (*pos)->Offset == cuAbbrOffset)
    return *pos;
  if (cuAbbrOffset >= Data.size())
    return nullptr;
  uint64_t offset = cuAbbrOffset;
  auto *set = make<DWARFAbbreviationDeclarationSet>();
  if (set->extract(DWARFDataExtractor(Data), &offset))
    return nullptr;
  size_t idx = pos - AbbrDeclSets.begin();
  AbbrDeclSets.push_back(set);
  std::rotate(AbbrDeclSets.begin() + idx, AbbrDeclSets.end() - 1,
              AbbrDeclSets.end());
  return set;
}

std::optional<int64_t> DWARFAbbreviationDeclaration::AttributeSpec::getByteSize(
    const DWARFUnit &u) const {
  if (IsImplicitConst)
    return 0;
  if (HasByteSize)
    return ByteSize;
  if (std::optional<uint8_t> s = getFixedFormByteSize(Form, u.getFormParams()))
    return *s;
  return std::nullopt;
}

std::optional<size_t> DWARFAbbreviationDeclaration::getFixedAttributesByteSize(
    const DWARFUnit &u) const {
  if (!HasFixedAttributeSize)
    return std::nullopt;
  return size_t(FixedAttributeSize.NumBytes) +
         FixedAttributeSize.NumAddrs * u.getAddressByteSize() +
         FixedAttributeSize.NumRefAddrs * u.getRefAddrByteSize() +
         FixedAttributeSize.NumDwarfOffsets * u.getDwarfOffsetByteSize();
}

std::optional<DWARFFormValue> DWARFAbbreviationDeclaration::getAttributeValue(
    uint64_t dieOffset, Attribute attr, const DWARFUnit &u) const {
  // findAttributeIndex
  uint32_t idx = 0;
  for (; idx != NumAttributeSpecs; ++idx)
    if (AttributeSpecs[idx].Attr == attr)
      break;
  if (idx == NumAttributeSpecs)
    return std::nullopt;

  // getAttributeOffsetFromIndex
  DWARFDataExtractor debugInfoData = u.getDebugInfoExtractor();
  uint64_t offset = dieOffset + CodeByteSize;
  for (uint32_t i = 0; i != idx; ++i) {
    if (std::optional<int64_t> fixedSize = AttributeSpecs[i].getByteSize(u))
      offset += *fixedSize;
    else
      DWARFFormValue::skipValue(AttributeSpecs[i].Form, debugInfoData, &offset,
                                u.getFormParams());
  }

  // getAttributeValueFromOffset
  const AttributeSpec &spec = AttributeSpecs[idx];
  if (spec.IsImplicitConst)
    return DWARFFormValue::createFromSValue(spec.Form, spec.ImplicitConst);
  DWARFFormValue formValue(spec.Form);
  if (formValue.extractValue(debugInfoData, &offset, u.getFormParams(), nullptr,
                             &u))
    return formValue;
  return std::nullopt;
}

//===----------------------------------------------------------------------===//
// DWARFUnit
//===----------------------------------------------------------------------===//

// DWARFContext::checkAddressSizeSupported
static Error checkAddressSizeSupported(unsigned addressSize,
                                       std::string prefix) {
  if (addressSize == 2 || addressSize == 4 || addressSize == 8)
    return Error::success();
  return Error(std::move(prefix) + " has unsupported address size: " +
               std::to_string(addressSize) + " (supported are 2, 4, 8)");
}

Error DWARFUnitHeader::extract(const DWARFDataExtractor &debugInfo,
                               uint64_t *offsetPtr) {
  Offset = *offsetPtr;
  DataError err;
  std::tie(Length, FormParams.Format) =
      debugInfo.getInitialLength(offsetPtr, &err);
  FormParams.Version = debugInfo.getU16(offsetPtr, &err);
  if (FormParams.Version >= 5) {
    UnitType = debugInfo.getU8(offsetPtr, &err);
    FormParams.AddrSize = debugInfo.getU8(offsetPtr, &err);
    AbbrOffset = debugInfo.getRelocatedValue(
        FormParams.getDwarfOffsetByteSize(), offsetPtr, nullptr, &err);
  } else {
    AbbrOffset = debugInfo.getRelocatedValue(
        FormParams.getDwarfOffsetByteSize(), offsetPtr, nullptr, &err);
    FormParams.AddrSize = debugInfo.getU8(offsetPtr, &err);
    UnitType = DW_UT_compile;
  }
  if (isTypeUnit()) {
    debugInfo.getU64(offsetPtr, &err); // type_signature
    TypeOffset = debugInfo.getUnsigned(
        offsetPtr, FormParams.getDwarfOffsetByteSize(), &err);
  } else if (UnitType == DW_UT_split_compile || UnitType == DW_UT_skeleton) {
    debugInfo.getU64(offsetPtr, &err); // dwo_id
  }

  if (err)
    return joinErrors(
        format("DWARF unit at 0x%8.8" PRIx64 " cannot be parsed:", Offset),
        err.message());

  Size = uint8_t(*offsetPtr - Offset);
  uint64_t nextCUOffset = Offset + getUnitLengthFieldByteSize() + Length;

  if (!debugInfo.isValidOffset(getNextUnitOffset() - 1))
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

  if (isTypeUnit() && TypeOffset < Size)
    return Error(format("DWARF type unit at offset "
                        "0x%8.8" PRIx64 " "
                        "has its relocated type_offset 0x%8.8" PRIx64 " "
                        "pointing inside the header",
                        Offset, Offset + TypeOffset));

  if (isTypeUnit() && TypeOffset >= getUnitLengthFieldByteSize() + Length)
    return Error(format("DWARF type unit from offset 0x%8.8" PRIx64 " incl. "
                        "to offset 0x%8.8" PRIx64 " excl. has its "
                        "relocated type_offset 0x%8.8" PRIx64
                        " pointing past the unit end",
                        Offset, nextCUOffset, Offset + TypeOffset));

  return checkAddressSizeSupported(
      FormParams.AddrSize,
      format("DWARF unit at offset 0x%8.8" PRIx64, Offset));
}

DWARFDataExtractor DWARFUnit::getDebugInfoExtractor() const {
  const DWARFObject &obj = Context->getDWARFObj();
  return DWARFDataExtractor(obj, obj.infoSection, getAddressByteSize());
}

const DWARFAbbreviationDeclarationSet *DWARFUnit::getAbbreviations() const {
  if (!Abbrevs)
    Abbrevs = Context->getDebugAbbrev().getAbbreviationDeclarationSet(
        getAbbreviationsOffset());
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
      u.getContext().warn(
          format("DWARF unit from offset 0x%8.8" PRIx64 " incl. "
                 "to offset 0x%8.8" PRIx64 " excl. "
                 "tries to read DIEs at offset 0x%8.8" PRIx64,
                 u.getOffset(), u.getNextUnitOffset(), *offsetPtr));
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
      u.getContext().warn(
          format("DWARF unit at offset 0x%8.8" PRIx64 " "
                 "contains invalid abbreviation set offset 0x%" PRIx64,
                 u.getOffset(), u.getAbbreviationsOffset()));
    *offsetPtr = offset;
    return false;
  }
  abbrevDecl = abbrevSet->getAbbreviationDeclaration(abbrCode);
  if (LLVM_UNLIKELY(!abbrevDecl)) {
    if (warn)
      u.getContext().warn(format("DWARF unit at offset 0x%8.8" PRIx64 " "
                                 "contains invalid abbreviation %" PRIu64 " at "
                                 "offset 0x%8.8" PRIx64
                                 ", valid abbreviations are %s",
                                 u.getOffset(), abbrCode, *offsetPtr,
                                 abbrevSet->getCodeRange().c_str()));
    *offsetPtr = offset;
    return false;
  }
  if (LLVM_LIKELY(abbrevDecl->HasFixedAttributeSize)) {
    *offsetPtr += *abbrevDecl->getFixedAttributesByteSize(u);
    return true;
  }
  for (const DWARFAbbreviationDeclaration::AttributeSpec &attrSpec :
       abbrevDecl->attributes()) {
    if (std::optional<int64_t> fixedSize = attrSpec.getByteSize(u)) {
      *offsetPtr += *fixedSize;
    } else if (!DWARFFormValue::skipValue(attrSpec.Form, debugInfoData,
                                          offsetPtr, u.getFormParams())) {
      if (warn)
        u.getContext().warn(format(
            "DWARF unit at offset 0x%8.8" PRIx64 " "
            "contains invalid FORM_* 0x%" PRIx16 " at offset 0x%8.8" PRIx64,
            u.getOffset(), uint16_t(attrSpec.Form), *offsetPtr));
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
  uint64_t dieOffset = getOffset() + getHeaderSize();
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
        visit(DWARFDie(this, offset, abbrDecl));
        ++numDies;
      }
      if (!appendNonCUDies)
        break;
    } else {
      visit(DWARFDie(this, offset, abbrDecl));
      ++numDies;
    }
    if (abbrDecl) {
      if (abbrDecl->hasChildren()) {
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

// validateContributionSize
static Error
validateContributionSize(const StrOffsetsContributionDescriptor &desc,
                         const DWARFDataExtractor &da) {
  uint8_t entrySize = getDwarfOffsetByteSize(desc.Format);
  uint64_t validationSize = (desc.Size + entrySize - 1) / entrySize * entrySize;
  if (validationSize >= desc.Size)
    if (da.isValidOffsetForDataOfSize(uint32_t(desc.Base), validationSize))
      return Error::success();
  return Error("length exceeds section size");
}

static Error
parseDWARFStringOffsetsTableHeader(const DWARFDataExtractor &da,
                                   DwarfFormat format, uint64_t offset,
                                   StrOffsetsContributionDescriptor &desc) {
  if (format == DWARF64) {
    if (offset < 16)
      return Error("insufficient space for 64 bit header prefix");
    offset -= 16;
    if (!da.isValidOffsetForDataOfSize(offset, 16))
      return Error("section offset exceeds section size");
    if (da.getU32(&offset) != DW_LENGTH_DWARF64)
      return Error("32 bit contribution referenced from a 64 bit unit");
    uint64_t size = da.getU64(&offset);
    uint8_t version = da.getU16(&offset);
    da.getU16(&offset);
    desc = {offset, size - 4, version, DWARF64};
  } else {
    if (offset < 8)
      return Error("insufficient space for 32 bit header prefix");
    offset -= 8;
    if (!da.isValidOffsetForDataOfSize(offset, 8))
      return Error("section offset exceeds section size");
    uint32_t contributionSize = da.getU32(&offset);
    if (contributionSize >= DW_LENGTH_lo_reserved)
      return Error("invalid length");
    uint8_t version = da.getU16(&offset);
    da.getU16(&offset);
    desc = {offset, uint64_t(contributionSize - 4), version, DWARF32};
  }
  return validateContributionSize(desc, da);
}

Error DWARFUnit::tryExtractDIEsIfNeeded(bool cuDieOnly) {
  if ((cuDieOnly && NumDies != 0) || NumDies > 1)
    return Error::success();
  if (NumDies == 1 && !(UnitDieAbbrev && UnitDieAbbrev->hasChildren()))
    return Error::success();

  bool hasCUDie = NumDies != 0;
  NumDies =
      extractDIEsToVector(!hasCUDie, !cuDieOnly, true, [](const DWARFDie &) {});

  if (NumDies == 0)
    return Error::success();
  if (hasCUDie)
    return Error::success();

  DWARFDie unitDie(this, getOffset() + getHeaderSize(), UnitDieAbbrev);
  AddrOffsetSectionBase = toSectionOffset(unitDie.find(DW_AT_addr_base));
  if (!AddrOffsetSectionBase)
    AddrOffsetSectionBase = toSectionOffset(unitDie.find(DW_AT_GNU_addr_base));
  RangeSectionBase =
      toSectionOffset(unitDie.find(DW_AT_rnglists_base)).value_or(0);

  const DWARFObject &obj = Context->getDWARFObj();
  if (getVersion() >= 5) {
    // determineStringOffsetsTableContribution
    if (std::optional<uint64_t> optOffset =
            toSectionOffset(unitDie.find(DW_AT_str_offsets_base))) {
      DWARFDataExtractor da(obj, obj.strOffsetsSection, 0);
      StrOffsetsContributionDescriptor desc;
      if (Error e = parseDWARFStringOffsetsTableHeader(da, getFormat(),
                                                       *optOffset, desc))
        return Error("invalid reference to or invalid content in "
                     ".debug_str_offsets[.dwo]: " +
                     e.msg);
      StringOffsetsTableContribution = desc;
    }
    // DWARF v5 describes address ranges in .debug_rnglists.
    RangeSection = &obj.rnglistsSection;
    RangeSectionBase = toSectionOffset(unitDie.find(DW_AT_rnglists_base))
                           .value_or(getFormat() == DWARF64 ? 20 : 12);
  }
  return Error::success();
}

DWARFDie DWARFUnit::getUnitDIE(bool extractUnitDIEOnly) {
  extractDIEsIfNeeded(extractUnitDIEOnly);
  if (NumDies == 0)
    return DWARFDie();
  return DWARFDie(this, getOffset() + getHeaderSize(), UnitDieAbbrev);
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
  uint64_t offset =
      *AddrOffsetSectionBase + uint32_t(index * getAddressByteSize());
  if (obj.addrSection.Data.size() < offset + getAddressByteSize())
    return std::nullopt;
  DWARFDataExtractor da(obj, obj.addrSection, getAddressByteSize());
  uint64_t section;
  uint64_t address = da.getRelocatedAddress(&offset, &section);
  return SectionedAddress{address, section};
}

bool DWARFUnit::getStringOffsetSectionItem(uint32_t index,
                                           uint64_t &result) const {
  if (!StringOffsetsTableContribution)
    return false;
  const DWARFObject &obj = Context->getDWARFObj();
  unsigned itemSize =
      dwarf::getDwarfOffsetByteSize(StringOffsetsTableContribution->Format);
  uint64_t offset =
      StringOffsetsTableContribution->Base + uint32_t(index * itemSize);
  if (obj.strOffsetsSection.Data.size() < offset + itemSize)
    return false;
  DWARFDataExtractor da(obj, obj.strOffsetsSection, 0);
  result = da.getRelocatedValue(itemSize, &offset);
  return true;
}

std::optional<SectionedAddress> DWARFUnit::getBaseAddress() {
  if (BaseAddr)
    return BaseAddr;
  DWARFDie unitDie = getUnitDIE();
  BaseAddr = toSectionedAddress(unitDie.find({DW_AT_low_pc, DW_AT_entry_pc}));
  return BaseAddr;
}

// DWARFDebugRangeList::extract and getAbsoluteRanges in one pass.
Error DWARFUnit::extractRangeList(uint64_t rangeListOffset,
                                  std::optional<SectionedAddress> baseAddr,
                                  DWARFAddressRangesVector &res) const {
  DWARFDataExtractor data(Context->getDWARFObj(), *RangeSection,
                          getAddressByteSize());
  uint64_t offset = RangeSectionBase + rangeListOffset;
  if (!data.isValidOffset(offset))
    return Error(format("invalid range list offset 0x%" PRIx64, offset));
  uint8_t addressSize = data.getAddressSize();
  if (Error e = checkAddressSizeSupported(
          addressSize, format("range list at offset 0x%" PRIx64, offset)))
    return e;
  const uint32_t mark = res.size;
  const uint64_t baseSelection = computeTombstoneAddress(addressSize);
  const uint64_t tombstone = baseSelection - 1;
  for (;;) {
    uint64_t sectionIndex = UndefSection;
    uint64_t prevOffset = offset;
    uint64_t startAddress = data.getRelocatedAddress(&offset);
    uint64_t endAddress = data.getRelocatedAddress(&offset, &sectionIndex);
    if (offset != prevOffset + 2 * addressSize) {
      res.size = mark;
      return Error(
          format("invalid range list entry at offset 0x%" PRIx64, prevOffset));
    }
    if (startAddress == 0 && endAddress == 0)
      break;
    if (startAddress == baseSelection) {
      baseAddr = SectionedAddress{endAddress, sectionIndex};
      continue;
    }
    DWARFAddressRange e;
    e.LowPC = startAddress;
    if (e.LowPC == tombstone)
      continue;
    e.HighPC = endAddress;
    e.SectionIndex = sectionIndex;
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
  return Error::success();
}

static const char *RLEString(unsigned rle) {
  static const char *const names[] = {
      "DW_RLE_end_of_list",   "DW_RLE_base_addressx", "DW_RLE_startx_endx",
      "DW_RLE_startx_length", "DW_RLE_offset_pair",   "DW_RLE_base_address",
      "DW_RLE_start_end",     "DW_RLE_start_length"};
  return rle < std::size(names) ? names[rle] : "";
}

Error DWARFUnit::findRnglistFromOffset(uint64_t offset,
                                       DWARFAddressRangesVector &res) {
  if (getVersion() <= 4)
    return extractRangeList(offset, getBaseAddress(), res);

  // DWARFListTableBase::findList on a table without a parsed header, then
  // DWARFDebugRnglist::getAbsoluteRanges.
  DWARFDataExtractor data(Context->getDWARFObj(), *RangeSection,
                          getAddressByteSize());
  if (offset >= data.size())
    return Error(format("invalid range list offset 0x%" PRIx64, offset));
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
  const uint32_t mark = res.size;
  const uint64_t tombstone = computeTombstoneAddress(getAddressByteSize());
  std::optional<SectionedAddress> baseAddr = getBaseAddress();
  bool ended = false;
  while (data.isValidOffset(offset)) {
    // RangeListEntry::extract
    uint64_t entryOffset = offset;
    uint64_t sectionIndex = UndefSection;
    uint64_t value0 = 0, value1 = 0;
    uint8_t encoding = data.getU8(&offset);
    DWARFDataExtractor::Cursor c(offset);
    switch (encoding) {
    case end_of_list:
      break;
    case base_addressx:
      value0 = data.getULEB128(c);
      break;
    case startx_endx:
    case startx_length:
    case offset_pair:
      value0 = data.getULEB128(c);
      value1 = data.getULEB128(c);
      break;
    case base_address:
      value0 = data.getRelocatedAddress(c, &sectionIndex);
      break;
    case start_end:
      value0 = data.getRelocatedAddress(c, &sectionIndex);
      value1 = data.getRelocatedAddress(c);
      break;
    case start_length:
      value0 = data.getRelocatedAddress(c, &sectionIndex);
      value1 = data.getULEB128(c);
      break;
    default:
      res.size = mark;
      return Error(format("unknown rnglists encoding 0x%" PRIx32
                          " at offset 0x%" PRIx64,
                          uint32_t(encoding), entryOffset));
    }
    if (!c) {
      res.size = mark;
      return Error(format("read past end of table when reading %s encoding at "
                          "offset 0x%" PRIx64,
                          RLEString(encoding), entryOffset));
    }
    offset = c.tell();

    // Entries after the end of the list are not looked at.
    if (encoding == end_of_list) {
      ended = true;
      break;
    }
    if (encoding == base_addressx) {
      baseAddr = getAddrOffsetSectionItem(value0);
      if (!baseAddr)
        baseAddr = SectionedAddress{value0, UndefSection};
      continue;
    }
    if (encoding == base_address) {
      baseAddr = SectionedAddress{value0, sectionIndex};
      continue;
    }
    DWARFAddressRange e;
    e.SectionIndex = sectionIndex;
    if (baseAddr && e.SectionIndex == UndefSection)
      e.SectionIndex = baseAddr->SectionIndex;
    switch (encoding) {
    case offset_pair:
      e.LowPC = value0;
      if (e.LowPC == tombstone)
        continue;
      e.HighPC = value1;
      if (baseAddr) {
        if (baseAddr->Address == tombstone)
          continue;
        e.LowPC += baseAddr->Address;
        e.HighPC += baseAddr->Address;
      }
      break;
    case start_end:
      e.LowPC = value0;
      e.HighPC = value1;
      break;
    case start_length:
      e.LowPC = value0;
      e.HighPC = e.LowPC + value1;
      break;
    case startx_length: {
      SectionedAddress start = getAddrOffsetSectionItem(value0).value_or(
          SectionedAddress{0, UndefSection});
      e.SectionIndex = start.SectionIndex;
      e.LowPC = start.Address;
      e.HighPC = e.LowPC + value1;
      break;
    }
    case startx_endx: {
      SectionedAddress start = getAddrOffsetSectionItem(value0).value_or(
          SectionedAddress{0, UndefSection});
      SectionedAddress end = getAddrOffsetSectionItem(value1).value_or(
          SectionedAddress{0, UndefSection});
      e.SectionIndex = start.SectionIndex;
      e.LowPC = start.Address;
      e.HighPC = end.Address;
      break;
    }
    }
    if (e.LowPC == tombstone)
      continue;
    res.push_back(e);
  }
  if (!ended) {
    res.size = mark;
    return Error(format("no end of list marker detected at end of %s table "
                        "starting at offset 0x%" PRIx64,
                        ".debug_rnglists", uint64_t(0)));
  }
  return Error::success();
}

Error DWARFUnit::findRnglistFromIndex(uint32_t index,
                                      DWARFAddressRangesVector &res) {
  // getRnglistOffset: an offset entry past the end reads as 0.
  uint8_t offsetByteSize = getFormat() == DWARF64 ? 8 : 4;
  uint64_t offset = RangeSectionBase + uint32_t(offsetByteSize * index);
  uint64_t entry = DWARFDataExtractor(Context->getDWARFObj(), *RangeSection, 0)
                       .getUnsigned(&offset, offsetByteSize);
  return findRnglistFromOffset(entry + RangeSectionBase, res);
}

Error DWARFUnit::collectAddressRanges(DWARFAddressRangesVector &ranges) {
  DWARFDie unitDie = getUnitDIE();
  if (!unitDie)
    return Error("No unit DIE");
  if (Error e = unitDie.getAddressRanges(ranges))
    return Error("decoding address ranges: " + e.msg);
  return Error::success();
}

//===----------------------------------------------------------------------===//
// DWARFDie
//===----------------------------------------------------------------------===//

std::optional<DWARFFormValue> DWARFDie::find(Attribute attr) const {
  if (!isValid() || !AbbrevDecl)
    return std::nullopt;
  return AbbrevDecl->getAttributeValue(Offset, attr, *U);
}

std::optional<DWARFFormValue>
DWARFDie::find(std::initializer_list<Attribute> attrs) const {
  if (!isValid() || !AbbrevDecl)
    return std::nullopt;
  for (Attribute attr : attrs)
    if (std::optional<DWARFFormValue> value =
            AbbrevDecl->getAttributeValue(Offset, attr, *U))
      return value;
  return std::nullopt;
}

std::optional<uint64_t> DWARFDie::getHighPC(uint64_t lowPC) const {
  uint64_t tombstone = computeTombstoneAddress(U->getAddressByteSize());
  if (lowPC == tombstone)
    return std::nullopt;
  if (std::optional<DWARFFormValue> formValue = find(DW_AT_high_pc)) {
    if (std::optional<SectionedAddress> address =
            formValue->getAsSectionedAddress())
      return address->Address;
    if (std::optional<uint64_t> offset = formValue->getAsUnsignedConstant())
      return lowPC + *offset;
  }
  return std::nullopt;
}

bool DWARFDie::getLowAndHighPC(uint64_t &lowPC, uint64_t &highPC,
                               uint64_t &sectionIndex) const {
  std::optional<SectionedAddress> lowPcAddr =
      toSectionedAddress(find(DW_AT_low_pc));
  if (!lowPcAddr)
    return false;
  if (std::optional<uint64_t> highPcAddr = getHighPC(lowPcAddr->Address)) {
    lowPC = lowPcAddr->Address;
    highPC = *highPcAddr;
    sectionIndex = lowPcAddr->SectionIndex;
    return true;
  }
  return false;
}

Error DWARFDie::getAddressRanges(DWARFAddressRangesVector &ranges) const {
  if (isNULL())
    return Error::success();
  uint64_t lowPC, highPC, index;
  if (getLowAndHighPC(lowPC, highPC, index)) {
    ranges.push_back({lowPC, highPC, index});
    return Error::success();
  }
  if (std::optional<DWARFFormValue> value = find(DW_AT_ranges)) {
    // LLVM dereferences an empty optional for a form of another class.
    uint64_t offset = value->getAsSectionOffset().value_or(value->uval);
    if (value->Form == DW_FORM_rnglistx)
      return U->findRnglistFromIndex(offset, ranges);
    return U->findRnglistFromOffset(offset, ranges);
  }
  return Error::success();
}

//===----------------------------------------------------------------------===//
// DWARFDebugLine
//===----------------------------------------------------------------------===//

bool DWARFDebugLine::Prologue::hasFileAtIndex(uint64_t fileIndex) const {
  if (getVersion() >= 5)
    return fileIndex < FileNames.size();
  return fileIndex != 0 && fileIndex <= FileNames.size();
}

const DWARFDebugLine::FileNameEntry &
DWARFDebugLine::Prologue::getFileNameEntry(uint64_t index) const {
  if (getVersion() >= 5)
    return FileNames[index];
  return FileNames[index - 1];
}

uint64_t DWARFDebugLine::Prologue::getLength() const {
  uint64_t length = PrologueLength + sizeofTotalLength() + sizeof(uint16_t) +
                    sizeofPrologueLength();
  if (getVersion() >= 5)
    length += 2;
  return length;
}

static Error
parseV2DirFileTables(const DWARFDataExtractor &debugLineData,
                     uint64_t *offsetPtr,
                     std::vector<DWARFFormValue> &includeDirectories,
                     std::vector<DWARFDebugLine::FileNameEntry> &fileNames) {
  for (;;) {
    DataError err;
    StringRef s = debugLineData.getCStrRef(offsetPtr, &err);
    if (err)
      return Error("include directories table was not null "
                   "terminated before the end of the prologue");
    if (s.empty())
      break;
    includeDirectories.push_back(
        DWARFFormValue::createFromPValue(DW_FORM_string, s.data()));
  }
  for (;;) {
    DataError err;
    StringRef name = debugLineData.getCStrRef(offsetPtr, &err);
    if (!err && name.empty())
      break;
    DWARFDebugLine::FileNameEntry fileEntry;
    fileEntry.Name =
        DWARFFormValue::createFromPValue(DW_FORM_string, name.data());
    fileEntry.DirIdx = debugLineData.getULEB128(offsetPtr, &err);
    debugLineData.getULEB128(offsetPtr, &err); // modification time
    debugLineData.getULEB128(offsetPtr, &err); // length
    if (err)
      return Error("file names table was not null terminated before "
                   "the end of the prologue");
    fileNames.push_back(fileEntry);
  }
  return Error::success();
}

namespace {
enum LineNumberEntryFormat : uint32_t {
  DW_LNCT_path = 0x01,
  DW_LNCT_directory_index = 0x02,
  DW_LNCT_timestamp = 0x03,
  DW_LNCT_size = 0x04,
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

Error DWARFDebugLine::Prologue::parse(DWARFDataExtractor debugLineData,
                                      uint64_t *offsetPtr, Diags &recoverable,
                                      const DWARFContext &ctx,
                                      const DWARFUnit *u) {
  const uint64_t prologueOffset = *offsetPtr;
  auto recoverableErrorHandler = [&](std::string msg) {
    recoverable.push_back({Diag::Report, std::move(msg)});
  };

  DWARFDataExtractor::Cursor cursor(*offsetPtr);
  std::tie(TotalLength, FormParams.Format) =
      debugLineData.getInitialLength(cursor);

  debugLineData =
      DWARFDataExtractor(debugLineData, cursor.tell() + TotalLength);
  FormParams.Version = debugLineData.getU16(cursor);
  if (cursor && !(getVersion() >= 2 && getVersion() <= 6)) {
    *offsetPtr = cursor.tell();
    return Error(format("parsing line table prologue at offset 0x%8.8" PRIx64
                        ": unsupported version %" PRIu16,
                        prologueOffset, getVersion()));
  }

  if (getVersion() >= 5) {
    FormParams.AddrSize = debugLineData.getU8(cursor);
    const uint8_t dataAddrSize = debugLineData.getAddressSize();
    const uint8_t prologueAddrSize = getAddressSize();
    if (cursor) {
      if (dataAddrSize == 0) {
        if (prologueAddrSize != 4 && prologueAddrSize != 8)
          recoverableErrorHandler(
              format("parsing line table prologue at offset 0x%8.8" PRIx64
                     ": invalid address size %" PRIu8,
                     prologueOffset, prologueAddrSize));
      } else if (dataAddrSize != prologueAddrSize) {
        recoverableErrorHandler(format(
            "parsing line table prologue at offset 0x%8.8" PRIx64 ": address "
            "size %" PRIu8 " doesn't match architecture address size %" PRIu8,
            prologueOffset, prologueAddrSize, dataAddrSize));
      }
    }
    debugLineData.getU8(cursor); // segment_selector_size
  }

  PrologueLength =
      debugLineData.getRelocatedValue(cursor, sizeofPrologueLength());
  const uint64_t endPrologueOffset = PrologueLength + cursor.tell();
  debugLineData = DWARFDataExtractor(debugLineData, endPrologueOffset);
  MinInstLength = debugLineData.getU8(cursor);
  if (getVersion() >= 4)
    MaxOpsPerInst = debugLineData.getU8(cursor);
  debugLineData.getU8(cursor); // default_is_stmt
  LineBase = debugLineData.getU8(cursor);
  LineRange = debugLineData.getU8(cursor);
  OpcodeBase = debugLineData.getU8(cursor);

  if (cursor && OpcodeBase == 0) {
    recoverableErrorHandler(
        format("parsing line table prologue at offset 0x%8.8" PRIx64
               " found opcode base of 0. Assuming no standard opcodes",
               prologueOffset));
  } else if (cursor) {
    StandardOpcodeLengths.reserve(OpcodeBase - 1);
    for (uint32_t i = 1; i < OpcodeBase; ++i)
      StandardOpcodeLengths.push_back(debugLineData.getU8(cursor));
  }

  *offsetPtr = cursor.tell();
  if (!cursor)
    return Error(format("parsing line table prologue at offset 0x%8.8" PRIx64
                        ": %s",
                        prologueOffset, cursor.takeError().msg.c_str()));

  Error e = getVersion() >= 5
                ? parseV5DirFileTables(debugLineData, offsetPtr, FormParams,
                                       ctx, u, IncludeDirectories, FileNames)
                : parseV2DirFileTables(debugLineData, offsetPtr,
                                       IncludeDirectories, FileNames);
  if (e) {
    recoverableErrorHandler(
        joinErrors(
            format("parsing line table prologue at 0x%8.8" PRIx64
                   " found an invalid directory or file table description at"
                   " 0x%8.8" PRIx64,
                   prologueOffset, *offsetPtr),
            e.msg)
            .msg);
    return Error::success();
  }

  if (*offsetPtr != endPrologueOffset)
    recoverableErrorHandler(
        format("unknown data in line table prologue at offset 0x%8.8" PRIx64
               ": parsing ended (at offset 0x%8.8" PRIx64
               ") before reaching the prologue end at offset 0x%8.8" PRIx64,
               prologueOffset, *offsetPtr, endPrologueOffset));
  return Error::success();
}

namespace {
// DWARFDebugLine::ParsingState
struct ParsingState {
  DWARFDebugLine::LineTable *LineTable;
  DWARFDebugLine::Row Row;
  DWARFDebugLine::Sequence Sequence;
  uint64_t LineTableOffset;
  Diags &Recoverable;
  bool ReportAdvanceAddrProblem = true;
  bool ReportBadLineRange = true;

  ParsingState(DWARFDebugLine::LineTable *lt, uint64_t tableOffset,
               Diags &recoverable)
      : LineTable(lt), LineTableOffset(tableOffset), Recoverable(recoverable) {}

  void errorHandler(std::string msg) {
    Recoverable.push_back({Diag::Report, std::move(msg)});
  }

  void resetRowAndSequence() {
    Row = {};
    Sequence = {};
  }

  void appendRowToMatrix() {
    unsigned rowNumber = LineTable->Rows.size();
    if (Sequence.Empty) {
      Sequence.Empty = false;
      Sequence.LowPC = Row.Address.Address;
      Sequence.FirstRowIndex = rowNumber;
    }
    LineTable->Rows.push_back(Row);
    if (Row.EndSequence) {
      Sequence.HighPC = Row.Address.Address;
      Sequence.LastRowIndex = rowNumber + 1;
      Sequence.SectionIndex = Row.Address.SectionIndex;
      if (Sequence.isValid())
        LineTable->Sequences.push_back(Sequence);
      Sequence = {};
    }
  }

  static const char *getOpcodeName(uint8_t opcode, uint8_t opcodeBase) {
    static const char *const names[] = {
        "DW_LNS_extended_op",      "DW_LNS_copy",
        "DW_LNS_advance_pc",       "DW_LNS_advance_line",
        "DW_LNS_set_file",         "DW_LNS_set_column",
        "DW_LNS_negate_stmt",      "DW_LNS_set_basic_block",
        "DW_LNS_const_add_pc",     "DW_LNS_fixed_advance_pc",
        "DW_LNS_set_prologue_end", "DW_LNS_set_epilogue_begin",
        "DW_LNS_set_isa"};
    if (opcode < opcodeBase)
      return opcode < std::size(names) ? names[opcode] : "(null)";
    return "special";
  }

  void advanceAddrOpIndex(uint64_t operationAdvance, uint8_t opcode,
                          uint64_t opcodeOffset) {
    const DWARFDebugLine::Prologue &p = LineTable->Prologue;
    const char *opcodeName = getOpcodeName(opcode, p.OpcodeBase);
    if (ReportAdvanceAddrProblem && p.getVersion() >= 4 && p.MaxOpsPerInst == 0)
      errorHandler(format(
          "line table program at offset 0x%8.8" PRIx64
          " contains a %s opcode at offset 0x%8.8" PRIx64
          ", but the prologue maximum_operations_per_instruction value is 0"
          ", which is invalid. Assuming a value of 1 instead",
          LineTableOffset, opcodeName, opcodeOffset));
    if (ReportAdvanceAddrProblem && p.MaxOpsPerInst > 1)
      errorHandler(format(
          "line table program at offset 0x%8.8" PRIx64
          " contains a %s opcode at offset 0x%8.8" PRIx64
          ", but the prologue maximum_operations_per_instruction value is "
          "%" PRId8
          ", which is experimentally supported, so line number information "
          "may be incorrect",
          LineTableOffset, opcodeName, opcodeOffset, int8_t(p.MaxOpsPerInst)));
    if (ReportAdvanceAddrProblem && p.MinInstLength == 0)
      errorHandler(format("line table program at offset 0x%8.8" PRIx64
                          " contains a %s opcode at offset 0x%8.8" PRIx64
                          ", but the prologue minimum_instruction_length value "
                          "is 0, which prevents any address advancing",
                          LineTableOffset, opcodeName, opcodeOffset));
    ReportAdvanceAddrProblem = false;

    uint8_t maxOpsPerInst = std::max(p.MaxOpsPerInst, uint8_t(1));
    uint64_t addrOffset =
        ((Row.OpIndex + operationAdvance) / maxOpsPerInst) * p.MinInstLength;
    Row.Address.Address += addrOffset;
    Row.OpIndex = (Row.OpIndex + operationAdvance) % maxOpsPerInst;
  }

  // Returns the adjusted opcode.
  uint8_t advanceForOpcode(uint8_t opcode, uint64_t opcodeOffset) {
    const DWARFDebugLine::Prologue &p = LineTable->Prologue;
    if (ReportBadLineRange && p.LineRange == 0) {
      errorHandler(format("line table program at offset 0x%8.8" PRIx64
                          " contains a %s opcode at offset 0x%8.8" PRIx64
                          ", but the prologue line_range value is 0. The "
                          "address and line will not be adjusted",
                          LineTableOffset, getOpcodeName(opcode, p.OpcodeBase),
                          opcodeOffset));
      ReportBadLineRange = false;
    }
    uint8_t opcodeValue = opcode;
    if (opcode == 0x08) // DW_LNS_const_add_pc
      opcodeValue = 255;
    uint8_t adjustedOpcode = opcodeValue - p.OpcodeBase;
    uint64_t operationAdvance =
        p.LineRange != 0 ? adjustedOpcode / p.LineRange : 0;
    advanceAddrOpIndex(operationAdvance, opcode, opcodeOffset);
    return adjustedOpcode;
  }

  void handleSpecialOpcode(uint8_t opcode, uint64_t opcodeOffset) {
    const DWARFDebugLine::Prologue &p = LineTable->Prologue;
    uint8_t adjustedOpcode = advanceForOpcode(opcode, opcodeOffset);
    if (p.LineRange != 0)
      Row.Line += p.LineBase + adjustedOpcode % p.LineRange;
  }
};
} // namespace

Error DWARFDebugLine::LineTable::parse(DWARFDataExtractor &debugLineData,
                                       uint64_t *offsetPtr,
                                       const DWARFContext &ctx,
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
  const uint64_t debugLineOffset = *offsetPtr;
  auto recoverableErrorHandler = [&](std::string msg) {
    recoverable.push_back({Diag::Report, std::move(msg)});
  };

  if (Error prologueErr =
          Prologue.parse(debugLineData, offsetPtr, recoverable, ctx, u))
    return prologueErr;

  uint64_t programLength = Prologue.TotalLength + Prologue.sizeofTotalLength();
  if (!debugLineData.isValidOffsetForDataOfSize(debugLineOffset,
                                                programLength)) {
    uint64_t bytesRemaining = debugLineData.size() - debugLineOffset;
    recoverableErrorHandler(
        format("line table program with offset 0x%8.8" PRIx64
               " has length 0x%8.8" PRIx64 " but only 0x%8.8" PRIx64
               " bytes are available",
               debugLineOffset, programLength, bytesRemaining));
    programLength = bytesRemaining;
  }

  const uint64_t endOffset = debugLineOffset + programLength;
  DWARFDataExtractor tableData(debugLineData, endOffset);
  if (tableData.getAddressSize() == 0)
    tableData.setAddressSize(Prologue.getAddressSize());

  ParsingState state(this, debugLineOffset, recoverable);
  *offsetPtr = debugLineOffset + Prologue.getLength();
  state.resetRowAndSequence();

  bool tombstonedAddress = false;
  auto emitRow = [&] {
    if (!tombstonedAddress)
      state.appendRowToMatrix();
  };
  while (*offsetPtr < endOffset) {
    DWARFDataExtractor::Cursor cursor(*offsetPtr);
    uint64_t opcodeOffset = *offsetPtr;
    uint8_t opcode = tableData.getU8(cursor);

    if (opcode == 0) {
      uint64_t len = tableData.getULEB128(cursor);
      uint64_t extOffset = cursor.tell();
      if (len == 0) {
        if (!cursor)
          recoverableErrorHandler(cursor.takeError().msg);
        *offsetPtr = cursor.tell();
        continue;
      }

      uint8_t subOpcode = tableData.getU8(cursor);
      switch (subOpcode) {
      case DW_LNE_end_sequence:
        state.Row.EndSequence = true;
        emitRow();
        state.resetRowAndSequence();
        break;

      case DW_LNE_set_address: {
        uint8_t extractorAddressSize = tableData.getAddressSize();
        uint64_t opcodeAddressSize = len - 1;
        if (extractorAddressSize != opcodeAddressSize &&
            extractorAddressSize != 0)
          recoverableErrorHandler(
              format("mismatching address size at offset 0x%8.8" PRIx64
                     " expected 0x%2.2" PRIx8 " found 0x%2.2" PRIx64,
                     extOffset, extractorAddressSize, len - 1));
        if (opcodeAddressSize != 1 && opcodeAddressSize != 2 &&
            opcodeAddressSize != 4 && opcodeAddressSize != 8) {
          recoverableErrorHandler(
              format("address size 0x%2.2" PRIx64
                     " of DW_LNE_set_address opcode at offset 0x%8.8" PRIx64
                     " is unsupported",
                     opcodeAddressSize, extOffset));
          tableData.skip(cursor, opcodeAddressSize);
        } else {
          tableData.setAddressSize(opcodeAddressSize);
          state.Row.Address.Address = tableData.getRelocatedAddress(
              cursor, &state.Row.Address.SectionIndex);
          state.Row.OpIndex = 0;
          tombstonedAddress = state.Row.Address.Address ==
                              computeTombstoneAddress(opcodeAddressSize);
          if (extractorAddressSize != 0)
            tableData.setAddressSize(extractorAddressSize);
        }
        break;
      }

      case DW_LNE_define_file: {
        FileNameEntry fileEntry;
        const char *name = tableData.getCStr(cursor);
        fileEntry.Name = DWARFFormValue::createFromPValue(DW_FORM_string, name);
        fileEntry.DirIdx = tableData.getULEB128(cursor);
        tableData.getULEB128(cursor); // modification time
        tableData.getULEB128(cursor); // length
        Prologue.FileNames.push_back(fileEntry);
        break;
      }

      case DW_LNE_set_discriminator:
        tableData.getULEB128(cursor);
        break;

      default:
        tableData.skip(cursor, len - 1);
        break;
      }
      uint64_t end = extOffset + len;
      if (cursor && cursor.tell() != end)
        recoverableErrorHandler(
            format("unexpected line op length at offset 0x%8.8" PRIx64
                   " expected 0x%2.2" PRIx64 " found 0x%2.2" PRIx64,
                   extOffset, len, cursor.tell() - extOffset));
      *offsetPtr = end;
    } else if (opcode < Prologue.OpcodeBase) {
      switch (opcode) {
      case DW_LNS_copy:
        emitRow();
        break;
      case DW_LNS_advance_pc: {
        uint64_t operand = tableData.getULEB128(cursor);
        if (cursor)
          state.advanceAddrOpIndex(operand, opcode, opcodeOffset);
        break;
      }
      case DW_LNS_advance_line: {
        int64_t lineDelta = tableData.getSLEB128(cursor);
        if (cursor)
          state.Row.Line += lineDelta;
        break;
      }
      case DW_LNS_set_file: {
        uint16_t file = tableData.getULEB128(cursor);
        if (cursor)
          state.Row.File = file;
        break;
      }
      case DW_LNS_set_column: {
        uint16_t column = tableData.getULEB128(cursor);
        if (cursor)
          state.Row.Column = column;
        break;
      }
      case DW_LNS_const_add_pc:
        state.advanceForOpcode(opcode, opcodeOffset);
        break;
      case DW_LNS_fixed_advance_pc: {
        uint16_t pcOffset = tableData.getRelocatedValue(cursor, 2);
        if (cursor) {
          state.Row.Address.Address += pcOffset;
          state.Row.OpIndex = 0;
        }
        break;
      }
      // Flags of a row that lld does not read.
      case DW_LNS_negate_stmt:
      case DW_LNS_set_basic_block:
      case DW_LNS_set_prologue_end:
      case DW_LNS_set_epilogue_begin:
        break;
      case DW_LNS_set_isa:
        tableData.getULEB128(cursor);
        break;
      default: {
        // An unknown standard opcode: skip its operands.
        uint8_t opcodeLength = Prologue.StandardOpcodeLengths[opcode - 1];
        for (uint8_t i = 0; i < opcodeLength; ++i) {
          tableData.getULEB128(cursor);
          if (!cursor)
            break;
        }
        break;
      }
      }
      *offsetPtr = cursor.tell();
    } else {
      state.handleSpecialOpcode(opcode, opcodeOffset);
      emitRow();
      *offsetPtr = cursor.tell();
    }

    if (!cursor && opcode != 0)
      return cursor.takeError();
    if (!cursor)
      recoverableErrorHandler(cursor.takeError().msg);
  }

  if (!state.Sequence.Empty)
    recoverableErrorHandler(
        format("last sequence in debug line table at offset 0x%8.8" PRIx64
               " is not terminated",
               debugLineOffset));

  Rows.shrink_to_fit();
  if (!Sequences.empty())
    std::stable_sort(Sequences.begin(), Sequences.end(),
                     Sequence::orderByHighPC);
  return Error::success();
}

uint32_t
DWARFDebugLine::LineTable::findRowInSeq(const Sequence &seq,
                                        SectionedAddress address) const {
  if (!seq.containsPC(address))
    return UnknownRowIndex;
  Row row;
  row.Address = address;
  auto firstRow = Rows.begin() + seq.FirstRowIndex;
  auto lastRow = Rows.begin() + seq.LastRowIndex;
  auto rowPos =
      std::upper_bound(firstRow + 1, lastRow - 1, row, Row::orderByAddress) - 1;
  return rowPos - Rows.begin();
}

uint32_t
DWARFDebugLine::LineTable::lookupAddressImpl(SectionedAddress address) const {
  Sequence sequence;
  sequence.SectionIndex = address.SectionIndex;
  sequence.HighPC = address.Address;
  auto it = std::upper_bound(Sequences.begin(), Sequences.end(), sequence,
                             Sequence::orderByHighPC);
  if (it == Sequences.end() || it->SectionIndex != address.SectionIndex)
    return UnknownRowIndex;
  return findRowInSeq(*it, address);
}

uint32_t
DWARFDebugLine::LineTable::lookupAddress(SectionedAddress address) const {
  uint32_t result = lookupAddressImpl(address);
  if (result != UnknownRowIndex || address.SectionIndex == UndefSection)
    return result;
  // Search for the address in sequences without a section.
  address.SectionIndex = UndefSection;
  return lookupAddressImpl(address);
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

// FileLineInfoKind::AbsoluteFilePath without a compilation directory.
bool DWARFDebugLine::Prologue::getFileNameByIndex(uint64_t fileIndex,
                                                  std::string &result) const {
  if (!hasFileAtIndex(fileIndex))
    return false;
  const FileNameEntry &entry = getFileNameEntry(fileIndex);
  const char *e = entry.Name.getAsCString();
  if (!e)
    return false;
  StringRef fileName = e;
  if (isAbsolute(fileName, false) || isAbsolute(fileName, true)) {
    result = fileName.str();
    return true;
  }
  // sys::path::append of the include directory and the name, posix style.
  uint64_t dirIdx = getVersion() >= 5 ? entry.DirIdx : entry.DirIdx - 1;
  result = dirIdx < IncludeDirectories.size()
               ? dwarf::toStringRef(IncludeDirectories[dirIdx]).str()
               : std::string();
  if (!result.empty() && result.back() == '/')
    fileName = fileName.substr(fileName.find_first_not_of('/'));
  else if (!result.empty() && !fileName.starts_with('/'))
    result += '/';
  result.append(fileName.data(), fileName.size());
  return true;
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
      u.RangeSection = &DObj.rangesSection;
      uint64_t off = offset;
      if (Error e = u.Header.extract(data, &off)) {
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
    DWARFDataExtractor data(DObj, DObj.lineSection, u->getAddressByteSize());
    uint64_t off = *offset;
    if ((err = it->second.parse(data, &off, *this, u, diags)))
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
    ret.push_back({cu->getOffset(), cu->getLength() + 4});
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
// DWARFDebugPubTable
//===----------------------------------------------------------------------===//

void DWARFDebugPubTable::parse(const DWARFDataExtractor &data, bool gnuStyle,
                               ArenaVec<SetHeader> &sets,
                               ArenaVec<Entry> &entries, Diags &recoverable) {
  auto recoverableErrorHandler = [&](std::string msg) {
    recoverable.push_back({Diag::Report, std::move(msg)});
  };
  uint64_t offset = 0;
  while (data.isValidOffset(offset)) {
    uint64_t setOffset = offset;
    SetHeader newSet;
    DWARFDataExtractor::Cursor c(offset);
    std::tie(newSet.Length, newSet.Format) = data.getInitialLength(c);
    if (!c) {
      recoverableErrorHandler(format("name lookup table at offset 0x%" PRIx64
                                     " parsing failed: %s",
                                     setOffset, c.takeError().msg.c_str()));
      return;
    }

    offset = c.tell() + newSet.Length;
    DWARFDataExtractor setData(data, offset);
    const unsigned offsetSize = getDwarfOffsetByteSize(newSet.Format);

    newSet.Version = setData.getU16(c);
    newSet.Offset = setData.getRelocatedValue(c, offsetSize);
    newSet.Size = setData.getUnsigned(c, offsetSize);
    uint32_t setIndex = sets.size;
    sets.push_back(newSet);

    if (!c) {
      recoverableErrorHandler(format("name lookup table at offset 0x%" PRIx64
                                     " does not have a complete header: %s",
                                     setOffset, c.takeError().msg.c_str()));
      continue;
    }

    while (c) {
      uint64_t dieRef = setData.getUnsigned(c, offsetSize);
      if (dieRef == 0)
        break;
      uint8_t indexEntryValue = gnuStyle ? setData.getU8(c) : 0;
      StringRef name = setData.getCStrRef(c);
      if (c)
        entries.push_back(
            {dieRef, name, setIndex, uint8_t(indexEntryValue & 0xf0)});
    }

    if (!c) {
      recoverableErrorHandler(format("name lookup table at offset 0x%" PRIx64
                                     " parsing failed: %s",
                                     setOffset, c.takeError().msg.c_str()));
      continue;
    }
    if (c.tell() != offset)
      recoverableErrorHandler(format("name lookup table at offset 0x%" PRIx64
                                     " has a terminator at offset 0x%" PRIx64
                                     " before the expected end at 0x%" PRIx64,
                                     setOffset, c.tell() - offsetSize,
                                     offset - offsetSize));
  }
}

//===----------------------------------------------------------------------===//
// DWARFDebugNames
//===----------------------------------------------------------------------===//

Error DWARFDebugNames::Header::extract(const DWARFDataExtractor &as,
                                       uint64_t *offset) {
  uint64_t headerOffset = *offset;
  auto headerError = [&](const std::string &msg) {
    return Error(format("parsing .debug_names header at 0x%" PRIx64 ": %s",
                        headerOffset, msg.c_str()));
  };

  DWARFDataExtractor::Cursor c(*offset);
  std::tie(UnitLength, Format) = as.getInitialLength(c);
  Version = as.getU16(c);
  as.skip(c, 2);
  CompUnitCount = as.getU32(c);
  LocalTypeUnitCount = as.getU32(c);
  ForeignTypeUnitCount = as.getU32(c);
  BucketCount = as.getU32(c);
  NameCount = as.getU32(c);
  AbbrevTableSize = as.getU32(c);
  AugmentationStringSize = (uint64_t(as.getU32(c)) + 3) & ~uint64_t(3);

  if (!c)
    return headerError(c.takeError().msg);
  if (!as.isValidOffsetForDataOfSize(c.tell(), AugmentationStringSize))
    return headerError("cannot read header augmentation");
  AugmentationString = as.getData().substr(c.tell(), AugmentationStringSize);
  // getU8(C, Dst, Count) checks the range once more, for a count of 0 too.
  as.skip(c, AugmentationStringSize);
  *offset = c.tell();
  return c.takeError();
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

// llvm::DenseSet<Abbrev>::insert: hash Code * 37, linear probing, 64 buckets
// at first, doubled when an insertion would fill three quarters.
bool DWARFDebugNames::NameIndex::insertAbbrev(const Abbrev &abbr) {
  auto place = [](ArenaVec<uint32_t> &buckets, uint32_t code, uint32_t value) {
    uint32_t mask = buckets.size - 1;
    uint32_t b = (code * 37u) & mask;
    while (buckets[b])
      b = (b + 1) & mask;
    buckets[b] = value;
  };
  uint32_t numBuckets = Buckets.size;
  if (numBuckets) {
    uint32_t mask = numBuckets - 1;
    for (uint32_t b = (abbr.Code * 37u) & mask; Buckets[b];
         b = (b + 1) & mask)
      if (AbbrevStore[Buckets[b] - 1].Code == abbr.Code)
        return false;
  }
  if ((AbbrevStore.size + 1) * 4 >= numBuckets * 3) {
    ArenaVec<uint32_t> grown;
    grown.size = grown.capacity = std::max(64u, numBuckets * 2);
    grown.data = allocN<uint32_t>(grown.size);
    memset(grown.data, 0, sizeof(uint32_t) * grown.size);
    for (uint32_t v : Buckets)
      if (v)
        place(grown, AbbrevStore[v - 1].Code, v);
    Buckets = std::move(grown);
  }
  AbbrevStore.push_back(abbr);
  place(Buckets, abbr.Code, AbbrevStore.size);
  return true;
}

const DWARFDebugNames::Abbrev *
DWARFDebugNames::NameIndex::findAbbrev(uint32_t code) const {
  if (!Buckets.size)
    return nullptr;
  uint32_t mask = Buckets.size - 1;
  for (uint32_t b = (code * 37u) & mask; Buckets[b]; b = (b + 1) & mask)
    if (AbbrevStore[Buckets[b] - 1].Code == code)
      return &AbbrevStore[Buckets[b] - 1];
  return nullptr;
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

  auto finish = [&](Error e) {
    for (uint32_t v : Buckets)
      if (v)
        Abbrevs.push_back(AbbrevStore[v - 1]);
    return e;
  };
  for (;;) {
    // extractAbbrev
    if (offset >= Offsets.EntriesBase)
      return finish(Error("Incorrectly terminated abbreviation table."));
    Abbrev abbr;
    abbr.AbbrevOffset = offset;
    abbr.Code = as.getULEB128(&offset);
    if (abbr.Code == 0)
      return finish(Error::success());
    abbr.Tag = Tag(uint32_t(as.getULEB128(&offset)));
    // extractAttributeEncodings
    ArenaVec<AttributeEncoding> attrs;
    for (;;) {
      if (offset >= Offsets.EntriesBase)
        return finish(Error("Incorrectly terminated abbreviation table."));
      uint32_t index = as.getULEB128(&offset);
      Form form = Form(uint32_t(as.getULEB128(&offset)));
      if (index == 0 && form == 0)
        break;
      attrs.push_back({index, form});
    }
    abbr.AttributeData = attrs.data;
    abbr.NumAttributes = attrs.size;
    if (!insertAbbrev(abbr))
      return finish(Error("Duplicate abbreviation code."));
  }
}

Error DWARFDebugNames::extract() {
  uint64_t offset = 0;
  while (AccelSection.isValidOffset(offset)) {
    NameIndex next;
    next.Base = offset;
    if (Error e = next.extract(AccelSection))
      return e;
    offset = next.getNextUnitOffset();
    NameIndices.push_back(std::move(next));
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
      diags.push_back({Diag::Report, std::move(err.msg)});
    if (!lt)
      continue;
    lineTables.push_back(lt);

    // Loop over variable records and insert them to variableLoc.
    cu->forEachDie([&](const DWARFDie &die) {
      if (die.getTag() != DW_TAG_variable)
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

std::optional<std::pair<std::string, unsigned>>
DWARFCache::getVariableLoc(StringRef name) {
  auto it = variableLoc.find(name);
  if (it == variableLoc.end())
    return std::nullopt;
  std::string fileName;
  if (!it->second.lt->getFileNameByIndex(it->second.file, fileName))
    return std::nullopt;
  return std::make_pair(fileName, it->second.line);
}

std::optional<DILineInfo> DWARFCache::getDILineInfo(uint64_t offset,
                                                    uint64_t sectionIndex) {
  DILineInfo info;
  for (const DWARFDebugLine::LineTable *lt : lineTables) {
    uint32_t rowIndex = lt->lookupAddress({offset, sectionIndex});
    if (rowIndex == DWARFDebugLine::LineTable::UnknownRowIndex)
      continue;
    const DWARFDebugLine::Row &row = lt->Rows[rowIndex];
    if (!lt->getFileNameByIndex(row.File, info.FileName))
      continue;
    info.Line = row.Line;
    info.Column = row.Column;
    return info;
  }
  return std::nullopt;
}
