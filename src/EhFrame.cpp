//===- EhFrame.cpp - port of lld/ELF/EhFrame.cpp --------------------------===//

// .eh_frame section contains information on how to unwind the stack when
// an exception is thrown. The section consists of sequence of CIE and FDE
// records. The linker needs to merge CIEs and associate FDEs to CIEs.
// That means the linker has to understand the format of the section.
//
// This file contains a few utility functions to read .eh_frame contents.

#include "InputFiles.h"
#include "Relocations.h"
#include "SyntheticSections.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

namespace {
class EhReader {
public:
  EhReader(const InputSection *s, ArrayRef<uint8_t> d) : isec(s), d(d) {}
  bool skipTo(char want);
  uint8_t readByte();

private:
  void errOn(const uint8_t *loc, const std::string &msg) {
    Ctx &ctx = isec->file->ctx;
    Err(ctx) << "corrupted .eh_frame: " << msg << "\n>>> defined in "
             << isec->getObjMsg(loc - isec->content().data());
  }

  void skipBytes(size_t count);
  StringRef readString();
  void skipLeb128();
  void skipAugP();
  StringRef getAugmentation();

  const InputSection *isec;
  ArrayRef<uint8_t> d;
};
} // namespace

// Read a byte and advance D by one byte.
uint8_t EhReader::readByte() {
  if (d.empty()) {
    errOn(d.data(), "unexpected end of CIE");
    return 0;
  }
  uint8_t b = d.front();
  d = d.slice(1);
  return b;
}

void EhReader::skipBytes(size_t count) {
  if (d.size() < count)
    errOn(d.data(), "CIE is too small");
  else
    d = d.slice(count);
}

// Read a null-terminated string.
StringRef EhReader::readString() {
  const uint8_t *end = std::find(d.begin(), d.end(), '\0');
  if (end == d.end()) {
    errOn(d.data(), "corrupted CIE (failed to read string)");
    return {};
  }
  StringRef s = toStringRef(d.slice(0, end - d.begin()));
  d = d.slice(s.size() + 1);
  return s;
}

// Skip an integer encoded in the LEB128 format.
// Actual number is not of interest because only the runtime needs it.
// But we need to be at least able to skip it so that we can read
// the field that follows a LEB128 number.
void EhReader::skipLeb128() {
  const uint8_t *errPos = d.data();
  while (!d.empty()) {
    uint8_t val = d.front();
    d = d.slice(1);
    if ((val & 0x80) == 0)
      return;
  }
  errOn(errPos, "corrupted CIE (failed to read LEB128)");
}

static size_t getAugPSize(Ctx &ctx, unsigned enc) {
  switch (enc & 0x0f) {
  case DW_EH_PE_absptr:
  case DW_EH_PE_signed:
    return ctx.arg.wordsize;
  case DW_EH_PE_udata2:
  case DW_EH_PE_sdata2:
    return 2;
  case DW_EH_PE_udata4:
  case DW_EH_PE_sdata4:
    return 4;
  case DW_EH_PE_udata8:
  case DW_EH_PE_sdata8:
    return 8;
  }
  return 0;
}

void EhReader::skipAugP() {
  uint8_t enc = readByte();
  if ((enc & 0xf0) == DW_EH_PE_aligned)
    return errOn(d.data() - 1, "DW_EH_PE_aligned encoding is not supported");
  size_t size = getAugPSize(isec->file->ctx, enc);
  if (size == 0)
    return errOn(d.data() - 1, "unknown FDE encoding");
  if (size >= d.size())
    return errOn(d.data() - 1, "corrupted CIE");
  d = d.slice(size);
}

uint8_t elf::getFdeEncoding(const EhInputSection &sec,
                            const EhSectionPiece &p) {
  EhReader r(&sec, sec.data(p));
  return r.skipTo('R') ? r.readByte() : uint8_t(DW_EH_PE_absptr);
}

bool elf::hasLSDA(const EhInputSection &sec, const EhSectionPiece &p) {
  return EhReader(&sec, sec.data(p)).skipTo('L');
}

// pc_range follows the 4-byte length, 4-byte CIE pointer, and pc_begin, and
// uses pc_begin's encoding.
bool elf::hasZeroPcRange(const EhInputSection &sec, const EhSectionPiece &p,
                         uint8_t enc) {
  size_t pSize = getAugPSize(sec.file->ctx, enc);
  ArrayRef<uint8_t> d = sec.data(p);
  if (pSize == 0 || d.size() < 8 + 2 * pSize)
    return false;
  ArrayRef<uint8_t> range = d.slice(8 + pSize, pSize);
  return std::all_of(range.begin(), range.end(), [](uint8_t c) { return !c; });
}

// With linker relaxation, pc_range is computed by an ADD/SUB relocation pair,
// which GNU as emits even for an empty function. The range is zero if both
// relocations resolve to the same address.
bool elf::hasZeroRelocatedPcRange(const EhInputSection &sec,
                                  const EhSectionPiece &p, uint8_t enc) {
  auto &f = *static_cast<const ObjFile *>(sec.file);
  size_t pSize = getAugPSize(f.ctx, enc);
  uint64_t off = p.inputOff + 8 + pSize;
  uint64_t vals[2];
  size_t n = 0;
  for (size_t i = p.firstRelocation;
       i < sec.numRels && sec.rels[i].r_offset < off + pSize; ++i)
    if (const Elf_Rela &r = sec.rels[i]; r.r_offset >= off) {
      if (n == 2)
        return false;
      vals[n++] = getRelocSymVA(f, r.getSymbol(), r.r_addend);
    }
  return n == 0 || (n == 2 && vals[0] == vals[1]);
}

StringRef EhReader::getAugmentation() {
  skipBytes(8);
  int version = readByte();
  if (version != 1 && version != 3) {
    errOn(d.data() - 1,
          "FDE version 1 or 3 expected, but got " + std::to_string(version));
    return {};
  }

  StringRef aug = readString();

  // Skip code and data alignment factors.
  skipLeb128();
  skipLeb128();

  // Skip the return address register. In CIE version 1 this is a single
  // byte. In CIE version 3 this is an unsigned LEB128.
  if (version == 1)
    readByte();
  else
    skipLeb128();
  return aug;
}

// Reads up to the data of augmentation character `want`; false if there is
// none.
bool EhReader::skipTo(char want) {
  // Records are not in TLV (type-length-value) format, so we need to teach
  // the linker how to skip records for each type.
  StringRef aug = getAugmentation();
  for (char c : aug) {
    if (c == want)
      return true;
    if (c == 'z')
      skipLeb128();
    else if (c == 'L' || c == 'R')
      readByte();
    else if (c == 'P')
      skipAugP();
    else if (c != 'B' && c != 'S' && c != 'G') {
      errOn(reinterpret_cast<const uint8_t *>(aug.data()),
            "unknown .eh_frame augmentation string: " + aug.str());
      break;
    }
  }
  return false;
}

// Splits the section into CIE and FDE records and finds the first relocation
// of each.
void EhInputSection::split() {
  Ctx &ctx = file->ctx;
  RelsOrRelas elfRels = relsOrRelas();
  ArrayRef<Elf_Rela> relas = elfRels.relas;
  // SHT_REL and SHT_CREL are decoded once, as lld's preprocessRelocs does.
  if (LLVM_UNLIKELY(!elfRels.isRela())) {
    auto *decoded = allocN<Elf_Rela>(elfRels.size());
    decodeRelas(*this, elfRels, decoded, true);
    relas = {decoded, elfRels.size()};
  }
  // The loop below expects the relocations to be sorted by offset; the
  // mapped input cannot be sorted, so an unsorted array is copied.
  auto cmp = [](const Elf_Rela &a, const Elf_Rela &b) {
    return a.r_offset < b.r_offset;
  };
  if (LLVM_UNLIKELY(!std::is_sorted(relas.begin(), relas.end(), cmp))) {
    auto *sorted = allocN<Elf_Rela>(relas.size());
    std::copy(relas.begin(), relas.end(), sorted);
    std::stable_sort(sorted, sorted + relas.size(), cmp);
    relas = {sorted, relas.size()};
  }

  // A few CIEs fit the first allocation: the FDEs then grow in place.
  ArenaVec<EhSectionPiece> cieVec, fdeVec;
  ArrayRef<uint8_t> content = this->content(), d = content;
  const char *msg = nullptr;
  const bool be = !ctx.arg.isLE;
  size_t relI = 0;
  while (!d.empty()) {
    if (d.size() < 4) {
      msg = "CIE/FDE too small";
      break;
    }
    uint64_t size = read32(d.data(), be);
    if (size == 0) // ZERO terminator
      break;
    uint32_t id = read32(d.data() + 4, be);
    size += 4;
    if (LLVM_UNLIKELY(size > d.size())) {
      // If it is 0xFFFFFFFF, the next 8 bytes contain the size instead,
      // but we do not support that format yet.
      msg = size == UINT32_MAX + uint64_t(4)
                ? "CIE/FDE too large"
                : "CIE/FDE ends past the end of the section";
      break;
    }

    // Find the first relocation that points to [off,off+size). Relocations
    // have been sorted by r_offset.
    const uint64_t off = d.data() - content.data();
    while (relI != relas.size() && relas[relI].r_offset < off)
      ++relI;
    uint32_t firstRel = -1;
    if (relI != relas.size() && relas[relI].r_offset < off + size)
      firstRel = relI;
    EhSectionPiece piece{
        uint32_t(off), uint32_t(size), uint32_t(-1), firstRel, {}};
    if (id == 0) {
      cieVec.push_back(piece);
    } else {
      uint64_t cieOff = off + 4 - id;
      EhSectionPiece *it = std::partition_point(
          cieVec.begin(), cieVec.end(),
          [=](const EhSectionPiece &p) { return p.inputOff < cieOff; });
      if (it == cieVec.end() || it->inputOff != cieOff) {
        msg = "invalid CIE reference";
        break;
      }
      piece.cie = it - cieVec.begin();
      fdeVec.push_back(piece);
    }
    d = d.slice(size);
  }
  if (msg)
    Err(ctx) << "corrupted .eh_frame: " << msg << "\n>>> defined in "
             << getObjMsg(d.data() - content.data());
  rels = relas.data();
  numRels = relas.size();
  cies = cieVec.data;
  numCies = cieVec.size;
  fdes = fdeVec.data;
  numFdes = fdeVec.size;
  arena().resizeLast(fdes, fdeVec.capacity * sizeof(*fdes),
                     numFdes * sizeof(*fdes));
}

uint64_t EhInputSection::getParentOffset(uint64_t offset) const {
  auto le = [=](const EhSectionPiece &p) { return p.inputOff <= offset; };
  const EhSectionPiece *it = std::partition_point(fdes, fdes + numFdes, le);
  uint64_t base = fdesOff;
  if (it == fdes || it[-1].inputOff + it[-1].size <= offset) {
    it = std::partition_point(cies, cies + numCies, le);
    if (it == cies) // invalid piece
      return offset;
    base = 0;
  }
  if (it[-1].outputOff == uint32_t(-1)) // invalid piece
    return offset - it[-1].inputOff;
  return base + it[-1].outputOff + (offset - it[-1].inputOff);
}
