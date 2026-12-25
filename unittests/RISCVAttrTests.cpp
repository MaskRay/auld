//===- RISCVAttrTests.cpp -------------------------------------------------===//

// RISCVISAInfo and ELFAttributeParser; the expected values are LLVM's.

#include "Support/ELFAttributeParser.h"
#include "Support/RISCVISAInfo.h"
#include "TestSupport.h"
#include <tuple>

using namespace lld;

using namespace lld::elf;

// parseNormalizedArchString, then createFromExtMap: the error or toString().
static std::string roundTrip(StringRef arch) {
  auto info = RISCVISAInfo::parseNormalizedArchString(arch);
  if (!info)
    return info.takeError();
  auto r =
      RISCVISAInfo::createFromExtMap(info->getXLen(), info->getExtensions());
  return r ? r->toString() : r.takeError();
}

static void testArch() {
  // Implied extensions, in canonical order.
  CHECK(roundTrip("rv64i2p1_m2p0_a2p1_c2p0_zbb1p0") ==
        "rv64i2p1_m2p0_a2p1_c2p0_zmmul1p0_zaamo1p0_zalrsc1p0_zca1p0_zbb1p0");
  // Base 'y' implies 'i', which toString omits; Zcy and Zca are added.
  CHECK(roundTrip("rv64y0p911_c2p0") == "rv64y0p911_c2p0_zca1p0_zcy0p911");
  CHECK(roundTrip("rv32i2p1_zfinx1p0_f2p2") ==
        "'f' and 'zfinx' extensions are incompatible");
  CHECK(roundTrip("rv64i2p1_zcf1p0") == "'zcf' is only supported for 'rv32'");
  CHECK(roundTrip("rv32i2p1_zvl64b1p0") ==
        "'zvl*b' requires 'v' or 'zve*' extension to also be specified");
  CHECK(roundTrip("rv32i2p1_m") ==
        "extension lacks version in expected format");
  CHECK(roundTrip("rv32i2p1__m2p0") ==
        "extension name missing after separator '_'");
  CHECK(roundTrip("rv32i2p1_m2p0_m2p0") == "duplicate extension 'm'");
  CHECK(roundTrip("rv64e2p0_i2p0") == "conflicting base ISAs 'e' and 'i'");
  CHECK(roundTrip("RV32I2P1") == "string may only contain [a-z0-9_]");

  // lld's mergeArch: the union, keeping the higher version.
  auto a = RISCVISAInfo::parseNormalizedArchString("rv32i2p0_m2p0");
  auto b = RISCVISAInfo::parseNormalizedArchString("rv32i2p1_a2p0_zba1p0");
  RISCVISAUtils::OrderedExtensionMap exts = a->getExtensions();
  for (const auto &ext : b->getExtensions()) {
    auto p = exts.insert(ext);
    if (!p.second && std::tie(p.first->second.Major, p.first->second.Minor) <
                         std::tie(ext.second.Major, ext.second.Minor))
      p.first->second = ext.second;
  }
  auto merged = RISCVISAInfo::createFromExtMap(32, exts);
  CHECK(merged && merged->toString() ==
                      "rv32i2p1_m2p0_a2p0_zmmul1p0_zaamo1p0_zalrsc1p0_zba1p0");
}

static void testAttributes() {
  // stack_align=16, arch, unaligned_access=1, priv_spec=2, atomic_abi=3,
  // tag 64 = 128 and tag 65 = "x".
  std::vector<uint8_t> sec = fromHex(
      "412c000000726973637600012200000004100572763332693270315f6d32703000060108"
      "020e03408001417800");
  ELFAttributeParser p(/*isARM=*/false);
  CHECK(p.parse(sec, /*isLE=*/true).empty());
  CHECK(p.getAttributeValue(RISCVAttrs::STACK_ALIGN) == 16u);
  CHECK(p.getAttributeString(RISCVAttrs::ARCH) == StringRef("rv32i2p1_m2p0"));
  CHECK(p.getAttributeValue(RISCVAttrs::UNALIGNED_ACCESS) == 1u);
  CHECK(p.getAttributeValue(RISCVAttrs::PRIV_SPEC) == 2u);
  CHECK(!p.getAttributeValue(RISCVAttrs::PRIV_SPEC_MINOR));
  CHECK(p.getAttributeValue(RISCVAttrs::ATOMIC_ABI) == 3u);
  CHECK(p.getAttributeValue(64) == 128u);
  CHECK(p.getAttributeString(65) == StringRef("x"));

  // Truncated: the section length exceeds the data.
  ELFAttributeParser t(false);
  CHECK(t.parse(ArrayRef<uint8_t>(sec.data(), sec.size() - 3), true) ==
        "invalid section length 44 at offset 0x1");
  // A length that ends at the end of the data; the vendor name has no NUL.
  ELFAttributeParser e(false);
  CHECK(e.parse(fromHex("4104000000"), true) ==
        "no null terminated string at offset 0x5");
  // The attribute size runs past the subsection; reads fail at the end.
  sec[13] = 7;
  ELFAttributeParser m(false);
  CHECK(m.parse(sec, true) == "invalid tag 0x0 at offset 0x2d");
}

int main() {
  testArch();
  testAttributes();
  return finish("riscvattr");
}
